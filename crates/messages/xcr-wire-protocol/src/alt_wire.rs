// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Pure, zero-I/O wire codecs for non-IP alternative transports (`XAL1`, `XRF1`, KISS, `XDTN`,
//! `XLB1`), multi-transport peer locators, and 80-byte conservation-checked locality bridge
//! commits (`docs/LONG_TERM_SUSTAINABILITY.md` #7).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: `XAL1` envelopes, `XRF1` radio fragments, KISS framing, `XDTN` v1
//!   bundles, `XLB1` loopback frames, 80-byte `LocalityBridgeCommit` layout, and their MAC/ID
//!   domains are live non-IP wire formats; incompatible edits break cross-version bridge links.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_crypto::{PublicKey, ct_eq_slice, domain_hash};
use xcr_primitives::{Address, Amount, EpochId, Hash32};

// ── Multi-Transport Peer Locators ───────────────────────────────────────────────────────────────

pub const MAX_DTN_ENDPOINT_LEN: usize = 128;
pub const MAX_LOCATORS_PER_PEER: usize = 8;

/// Multi-century physical or overlay transport endpoint (`docs/LONG_TERM_SUSTAINABILITY.md` #7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportLocator {
    UdpIpv4 {
        ip: [u8; 4],
        port: u16,
    },
    UdpIpv6 {
        ip: [u8; 16],
        port: u16,
    },
    /// DNS/BGP-free cryptographic overlay route (e.g. Yggdrasil / mesh public-key address).
    OverlayPubkeyRoute([u8; 32]),
    /// Off-grid sub-GHz LoRa disaster / regional radio relay slot.
    SubGhzLoRa {
        freq_khz: u32,
        slot: u16,
    },
    /// Short-range phone-to-phone Bluetooth LE mesh relay MAC/ephemeral tag.
    BleLocalMesh([u8; 6]),
    /// High-latency satellite, lunar, or interplanetary Delay-Tolerant Bundle endpoint (`dtn://...`).
    DelayTolerantBundle {
        endpoint_id: String,
        one_way_light_secs: u32,
    },
}

impl TransportLocator {
    pub fn encode_into(&self, out: &mut Vec<u8>) -> bool {
        match self {
            Self::UdpIpv4 { ip, port } => {
                out.push(1);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_le_bytes());
            }
            Self::UdpIpv6 { ip, port } => {
                out.push(2);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_le_bytes());
            }
            Self::OverlayPubkeyRoute(pk) => {
                out.push(3);
                out.extend_from_slice(pk);
            }
            Self::SubGhzLoRa { freq_khz, slot } => {
                out.push(4);
                out.extend_from_slice(&freq_khz.to_le_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
            }
            Self::BleLocalMesh(tag) => {
                out.push(5);
                out.extend_from_slice(tag);
            }
            Self::DelayTolerantBundle {
                endpoint_id,
                one_way_light_secs,
            } => {
                if endpoint_id.is_empty() || endpoint_id.len() > MAX_DTN_ENDPOINT_LEN {
                    return false;
                }
                let Ok(ep_len) = u8::try_from(endpoint_id.len()) else {
                    return false;
                };
                out.push(6);
                out.push(ep_len);
                out.extend_from_slice(endpoint_id.as_bytes());
                out.extend_from_slice(&one_way_light_secs.to_le_bytes());
            }
        }
        true
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let tag = *bytes.get(cur)?;
        cur = cur.checked_add(1)?;
        let out = match tag {
            1 => {
                let ip_end = cur.checked_add(4)?;
                let ip: [u8; 4] = bytes.get(cur..ip_end)?.try_into().ok()?;
                cur = ip_end;
                let port_end = cur.checked_add(2)?;
                let port = u16::from_le_bytes(bytes.get(cur..port_end)?.try_into().ok()?);
                cur = port_end;
                Self::UdpIpv4 { ip, port }
            }
            2 => {
                let ip_end = cur.checked_add(16)?;
                let ip: [u8; 16] = bytes.get(cur..ip_end)?.try_into().ok()?;
                cur = ip_end;
                let port_end = cur.checked_add(2)?;
                let port = u16::from_le_bytes(bytes.get(cur..port_end)?.try_into().ok()?);
                cur = port_end;
                Self::UdpIpv6 { ip, port }
            }
            3 => {
                let pk_end = cur.checked_add(32)?;
                let pk: [u8; 32] = bytes.get(cur..pk_end)?.try_into().ok()?;
                cur = pk_end;
                Self::OverlayPubkeyRoute(pk)
            }
            4 => {
                let freq_end = cur.checked_add(4)?;
                let freq_khz = u32::from_le_bytes(bytes.get(cur..freq_end)?.try_into().ok()?);
                cur = freq_end;
                let slot_end = cur.checked_add(2)?;
                let slot = u16::from_le_bytes(bytes.get(cur..slot_end)?.try_into().ok()?);
                cur = slot_end;
                Self::SubGhzLoRa { freq_khz, slot }
            }
            5 => {
                let mac_end = cur.checked_add(6)?;
                let mac: [u8; 6] = bytes.get(cur..mac_end)?.try_into().ok()?;
                cur = mac_end;
                Self::BleLocalMesh(mac)
            }
            6 => {
                let len = *bytes.get(cur)? as usize;
                cur = cur.checked_add(1)?;
                if len == 0 || len > MAX_DTN_ENDPOINT_LEN {
                    return None;
                }
                let ep_end = cur.checked_add(len)?;
                let ep = core::str::from_utf8(bytes.get(cur..ep_end)?)
                    .ok()?
                    .to_owned();
                cur = ep_end;
                let secs_end = cur.checked_add(4)?;
                let one_way_light_secs =
                    u32::from_le_bytes(bytes.get(cur..secs_end)?.try_into().ok()?);
                cur = secs_end;
                Self::DelayTolerantBundle {
                    endpoint_id: ep,
                    one_way_light_secs,
                }
            }
            _ => return None,
        };
        *pos = cur;
        Some(out)
    }
}

/// Multi-locator peer record surviving IPv4 retirement and supporting hybrid terrestrial/radio/DTN routing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiTransportPeerRecord {
    pub node_address: Address,
    pub locators: Vec<TransportLocator>,
}

impl MultiTransportPeerRecord {
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        if self.locators.is_empty() || self.locators.len() > MAX_LOCATORS_PER_PEER {
            return None;
        }
        let count = u8::try_from(self.locators.len()).ok()?;
        let mut out = Vec::with_capacity(33 + self.locators.len() * 20);
        out.extend_from_slice(self.node_address.as_bytes());
        out.push(count);
        for loc in &self.locators {
            if !loc.encode_into(&mut out) {
                return None;
            }
        }
        Some(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 34 {
            return None;
        }
        let node_address = Address::from_bytes(bytes[..32].try_into().ok()?);
        let count = bytes[32] as usize;
        if count == 0 || count > MAX_LOCATORS_PER_PEER {
            return None;
        }
        let mut pos = 33usize;
        let mut locators = Vec::with_capacity(count);
        for _ in 0..count {
            locators.push(TransportLocator::decode_from(bytes, &mut pos)?);
        }
        (pos == bytes.len()).then_some(Self {
            node_address,
            locators,
        })
    }
}

// ── Locality Bridge Commit (80-byte canonical Amount(u128) wire format) ─────────────────────────

/// Canonical wire size of a [`LocalityBridgeCommit`].
pub const BRIDGE_COMMIT_WIRE_LEN: usize = 80;

/// Domain tag for the replay-preventing nullifier of a [`LocalityBridgeCommit`].
pub const LOCALITY_BRIDGE_NULLIFIER_DOMAIN: &str = "XCR.NET.LOCALITY_BRIDGE_NULLIFIER.V1";

/// Asynchronous conservation-checked locality bridge bundle between two latency-isolated meshes
/// (e.g. Earth <-> Lunar / Mars habitats or severed continents).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalityBridgeCommit {
    pub source_zone_id: u32,
    pub target_zone_id: u32,
    pub source_epoch: EpochId,
    pub burned_on_source: Amount,
    pub claimable_on_target: Amount,
    pub stark_state_root: Hash32,
}

impl LocalityBridgeCommit {
    pub fn is_conservation_valid(&self) -> bool {
        self.source_zone_id != self.target_zone_id
            && !self.burned_on_source.is_zero()
            && self.burned_on_source == self.claimable_on_target
            && self.stark_state_root != Hash32::ZERO
    }

    pub fn bridge_nullifier(&self) -> Hash32 {
        domain_hash(
            LOCALITY_BRIDGE_NULLIFIER_DOMAIN,
            &[
                &self.source_zone_id.to_le_bytes(),
                &self.target_zone_id.to_le_bytes(),
                &self.source_epoch.0.to_le_bytes(),
                &self.burned_on_source.bits().to_le_bytes(),
                self.stark_state_root.as_bytes(),
            ],
        )
    }
}

/// Encodes `commit` into its canonical 80-byte little-endian wire representation.
pub fn encode_bridge_commit(commit: &LocalityBridgeCommit) -> [u8; BRIDGE_COMMIT_WIRE_LEN] {
    let mut out = [0u8; BRIDGE_COMMIT_WIRE_LEN];
    out[0..4].copy_from_slice(&commit.source_zone_id.to_le_bytes());
    out[4..8].copy_from_slice(&commit.target_zone_id.to_le_bytes());
    out[8..16].copy_from_slice(&commit.source_epoch.0.to_le_bytes());
    out[16..32].copy_from_slice(&commit.burned_on_source.bits().to_le_bytes());
    out[32..48].copy_from_slice(&commit.claimable_on_target.bits().to_le_bytes());
    out[48..80].copy_from_slice(commit.stark_state_root.as_bytes());
    out
}

/// Decodes a canonical 80-byte [`LocalityBridgeCommit`].
pub fn decode_bridge_commit(bytes: &[u8]) -> Option<LocalityBridgeCommit> {
    if bytes.len() != BRIDGE_COMMIT_WIRE_LEN {
        return None;
    }
    Some(LocalityBridgeCommit {
        source_zone_id: u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?),
        target_zone_id: u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?),
        source_epoch: EpochId(u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?)),
        burned_on_source: Amount::from_bits(u128::from_le_bytes(
            bytes.get(16..32)?.try_into().ok()?,
        )),
        claimable_on_target: Amount::from_bits(u128::from_le_bytes(
            bytes.get(32..48)?.try_into().ok()?,
        )),
        stark_state_root: Hash32::from_bytes(bytes.get(48..80)?.try_into().ok()?),
    })
}

// ── AltLinkEnvelope (XAL1) & Overlay / Radio / DTN Wire Codecs ──────────────────────────────────

/// Wire magic for authenticated alternative-transport link envelopes.
pub const ALT_LINK_MAGIC: [u8; 4] = *b"XAL1";
/// Domain separator for 16-byte truncated keyed MACs on [`AltLinkEnvelope`].
pub const ALT_LINK_MAC_DOMAIN: &str = "XCR.NET.ALT_LINK.V1";
/// Domain separator for deriving an authenticated symmetric overlay link key from an ECDH/KEM
/// or pre-shared secret plus both endpoints' public keys (`07 HIGH-03`, `10 F-01`).
pub const OVERLAY_AUTH_KEY_DOMAIN: &str = "XCR.NET.OVERLAY_AUTH_KEY.V2";
/// Length in bytes of the keyed authentication tag appended to every [`AltLinkEnvelope`].
pub const ALT_LINK_MAC_LEN: usize = 16;
/// Maximum payload carried inside one [`AltLinkEnvelope`] (`40 KiB`, accommodating
/// `SLH-DSA-256s`-signed `TransportLocatorRecord` and `DtnOfflineVoucher` payloads).
pub const MAX_ALT_ENVELOPE_PAYLOAD: usize = 40 * 1024;

/// Maximum datagram payload for overlay bridge frames.
pub const OVERLAY_MTU: usize = 1_200;
/// Maximum pre-KISS frame size for [`TransportLocator::SubGhzLoRa`].
pub const LORA_MTU: usize = 222;
/// Maximum pre-KISS frame size for [`TransportLocator::BleLocalMesh`].
pub const BLE_MTU: usize = 244;
/// Maximum authenticated envelope size carried inside one `XDTN` v1 bundle.
pub const DTN_MTU: usize = MAX_ALT_ENVELOPE_PAYLOAD + 256;
/// Fixed header size on the overlay UDP bridge wire: `[dest_pk: 32][src_pk: 32][len: u16]`.
pub const OVERLAY_BRIDGE_HEADER_LEN: usize = 32 + 32 + 2;

/// Standard KISS frame end delimiter (`0xC0`).
pub const KISS_FEND: u8 = 0xC0;
/// Standard KISS frame escape byte (`0xDB`).
pub const KISS_FESC: u8 = 0xDB;
/// Standard KISS transposed frame end (`0xDC`).
pub const KISS_TFEND: u8 = 0xDC;
/// Standard KISS transposed frame escape (`0xDD`).
pub const KISS_TFESC: u8 = 0xDD;
/// KISS command byte for data frames on TNC port 0 (`0x00`).
pub const KISS_DATA_CMD: u8 = 0x00;
/// Hard cap on one unescaped KISS frame buffered by [`KissDecoder`].
pub const MAX_KISS_DECODED_BYTES: usize = 1_500;

/// Wire magic for radio fragment payloads carried inside `AltMessageClass::Fragment`.
pub const RADIO_FRAG_MAGIC: [u8; 4] = *b"XRF1";
/// Radio fragment header size: `magic (4) + message_id (8) + index (1) + count (1)`.
pub const RADIO_FRAG_HEADER_LEN: usize = 4 + 8 + 1 + 1;
/// Hard cap on fragments per radio message.
pub const MAX_RADIO_FRAGMENTS: usize = 32;
/// Hard cap on the payload chunk carried inside one `XRF1` radio fragment
/// (`MAX_KISS_DECODED_BYTES - RADIO_FRAG_HEADER_LEN = 1,486` bytes, accommodating LoRa `222 B`,
/// BLE `244 B`, overlay `1,200 B`, and full Ethernet-MTU KISS frames).
pub const MAX_RADIO_FRAGMENT_BYTES: usize = MAX_KISS_DECODED_BYTES - RADIO_FRAG_HEADER_LEN;

const _: () = assert!(RADIO_FRAG_HEADER_LEN == 14);
const _: () = assert!(MAX_RADIO_FRAGMENT_BYTES == 1_486);

/// Binary magic for persistent Delay-Tolerant Network bundle files (`*.xdtn`).
pub const DTN_BUNDLE_MAGIC: [u8; 4] = *b"XDTN";
/// Current wire format version for persistent `XDTN` bundles.
pub const DTN_BUNDLE_VERSION: u8 = 1;
/// Domain tag for content-addressed `XDTN` bundle IDs.
pub const DTN_BUNDLE_ID_DOMAIN: &str = "XCR.NET.DTN_BUNDLE_ID.V1";
/// Default bundle time-to-live (7 days).
pub const DEFAULT_DTN_TTL_SECS: u64 = 7 * 24 * 3_600;

/// Payload class byte inside an [`AltLinkEnvelope`] (`XAL1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AltMessageClass {
    /// Opaque application/mesh payload bytes.
    RawPayload = 1,
    /// Fixed 80-byte canonical [`LocalityBridgeCommit`].
    LocalityBridgeCommit = 2,
    /// Serialized [`MultiTransportPeerRecord`].
    PeerLocatorRecord = 3,
    /// `XRF1` radio fragment payload carrying a slice of a larger frame.
    Fragment = 4,
}

impl AltMessageClass {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::RawPayload),
            2 => Some(Self::LocalityBridgeCommit),
            3 => Some(Self::PeerLocatorRecord),
            4 => Some(Self::Fragment),
            _ => None,
        }
    }
}

/// Wire tag for the four non-IP [`TransportLocator`] kinds (`3..=6`); returns `None` for IP/invalid locators.
pub fn non_ip_locator_tag(locator: &TransportLocator) -> Option<u8> {
    match locator {
        TransportLocator::OverlayPubkeyRoute(_) => Some(3),
        TransportLocator::SubGhzLoRa { .. } => Some(4),
        TransportLocator::BleLocalMesh(_) => Some(5),
        TransportLocator::DelayTolerantBundle { endpoint_id, .. }
            if !endpoint_id.is_empty() && endpoint_id.len() <= MAX_DTN_ENDPOINT_LEN =>
        {
            Some(6)
        }
        _ => None,
    }
}

/// Returns `true` iff `locator` is one of the four valid non-IP transport variants.
#[inline]
pub fn is_non_ip_locator(locator: &TransportLocator) -> bool {
    non_ip_locator_tag(locator).is_some()
}

/// Returns `true` iff `a` and `b` share the same valid non-IP locator kind.
#[inline]
pub fn same_non_ip_kind(a: &TransportLocator, b: &TransportLocator) -> bool {
    match (non_ip_locator_tag(a), non_ip_locator_tag(b)) {
        (Some(l), Some(r)) => l == r,
        _ => false,
    }
}

/// Computes the 16-byte keyed MAC authenticating `covered` under `link_key`.
pub fn compute_alt_link_mac(link_key: &[u8; 32], covered: &[u8]) -> [u8; ALT_LINK_MAC_LEN] {
    let digest = domain_hash(ALT_LINK_MAC_DOMAIN, &[link_key, covered]);
    let mut tag = [0u8; ALT_LINK_MAC_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..ALT_LINK_MAC_LEN]);
    tag
}

/// Derives an authenticated symmetric overlay link key from a 32-byte `shared_secret`
/// (established via X25519 + ML-KEM hybrid key exchange or operator pre-shared secret) bound to
/// the canonical sorted pair of endpoint [`PublicKey`]s (`XCR.NET.OVERLAY_AUTH_KEY.V2`).
///
/// Order-independent in `(local_pk, peer_pk)` so both sides derive the exact same MAC key while
/// binding both peer identities and requiring secret key material (`07 HIGH-03`, `10 F-01`).
#[must_use]
pub fn derive_overlay_link_key_from_shared_secret(
    shared_secret: &[u8; 32],
    local_pk: &PublicKey,
    peer_pk: &PublicKey,
) -> [u8; 32] {
    let mut a = [0u8; 33];
    a[0] = local_pk.scheme as u8;
    a[1..].copy_from_slice(local_pk.merkle_root.as_bytes());
    let mut b = [0u8; 33];
    b[0] = peer_pk.scheme as u8;
    b[1..].copy_from_slice(peer_pk.merkle_root.as_bytes());
    let (lo, hi) = if a <= b { (&a, &b) } else { (&b, &a) };
    domain_hash(OVERLAY_AUTH_KEY_DOMAIN, &[shared_secret, lo, hi]).0
}

/// Like [`derive_overlay_link_key_from_shared_secret`] for raw 32-byte overlay route public keys
/// (`TransportLocator::OverlayPubkeyRoute`), requiring a 32-byte `shared_secret`.
#[must_use]
pub fn derive_overlay_link_key_from_shared_secret_raw(
    shared_secret: &[u8; 32],
    pk_a: &[u8; 32],
    pk_b: &[u8; 32],
) -> [u8; 32] {
    let (lo, hi) = if pk_a <= pk_b {
        (pk_a, pk_b)
    } else {
        (pk_b, pk_a)
    };
    domain_hash(OVERLAY_AUTH_KEY_DOMAIN, &[shared_secret, lo, hi]).0
}

/// Encodes one overlay UDP bridge packet `[dest_pk: 32][src_pk: 32][len: u16 LE][frame]`.
pub fn encode_overlay_bridge_packet(
    dest_pk: &[u8; 32],
    src_pk: &[u8; 32],
    frame: &[u8],
) -> Option<Vec<u8>> {
    if frame.is_empty() || frame.len() > OVERLAY_MTU {
        return None;
    }
    let frame_len = u16::try_from(frame.len()).ok()?;
    let mut packet = Vec::with_capacity(OVERLAY_BRIDGE_HEADER_LEN + frame.len());
    packet.extend_from_slice(dest_pk);
    packet.extend_from_slice(src_pk);
    packet.extend_from_slice(&frame_len.to_le_bytes());
    packet.extend_from_slice(frame);
    Some(packet)
}

/// Decodes one overlay UDP bridge packet into `(dest_pk, src_pk, frame_slice)`.
pub fn decode_overlay_bridge_packet(raw: &[u8]) -> Option<([u8; 32], [u8; 32], &[u8])> {
    if raw.len() <= OVERLAY_BRIDGE_HEADER_LEN {
        return None;
    }
    let dest_pk: [u8; 32] = raw[0..32].try_into().ok()?;
    let src_pk: [u8; 32] = raw[32..64].try_into().ok()?;
    let declared_len = u16::from_le_bytes([raw[64], raw[65]]) as usize;
    if declared_len == 0
        || declared_len > OVERLAY_MTU
        || raw.len() != OVERLAY_BRIDGE_HEADER_LEN + declared_len
    {
        return None;
    }
    Some((dest_pk, src_pk, &raw[OVERLAY_BRIDGE_HEADER_LEN..]))
}

/// Keyed-MAC authenticated link frame (`XAL1`) shared across Overlay, LoRa, BLE, and DTN links.
///
/// # Examples
///
/// ```
/// use xcr_wire_protocol::alt_wire::{AltLinkEnvelope, TransportLocator};
///
/// let src = TransportLocator::SubGhzLoRa { freq_khz: 915_000, slot: 1 };
/// let key = [0x42u8; 32];
/// let sealed = AltLinkEnvelope::seal_payload(&src, &key, b"xcr-radio").unwrap();
/// let opened = AltLinkEnvelope::open(&sealed, &key).unwrap();
/// assert_eq!(opened.payload, b"xcr-radio");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AltLinkEnvelope {
    pub source: TransportLocator,
    pub class: AltMessageClass,
    pub payload: Vec<u8>,
}

impl AltLinkEnvelope {
    /// Seals this envelope with `link_key`, returning `None` if `source` is not a valid non-IP
    /// locator, `payload` is empty/oversized, or a `LocalityBridgeCommit` fails conservation.
    pub fn seal(&self, link_key: &[u8; 32]) -> Option<Vec<u8>> {
        if self.class == AltMessageClass::LocalityBridgeCommit {
            let commit = decode_bridge_commit(&self.payload)?;
            if !commit.is_conservation_valid() {
                return None;
            }
        }
        self.seal_inner(link_key)
    }

    fn seal_inner(&self, link_key: &[u8; 32]) -> Option<Vec<u8>> {
        if !is_non_ip_locator(&self.source)
            || self.payload.is_empty()
            || self.payload.len() > MAX_ALT_ENVELOPE_PAYLOAD
        {
            return None;
        }
        let payload_len = u16::try_from(self.payload.len()).ok()?;
        let mut frame = Vec::with_capacity(64 + self.payload.len());
        frame.extend_from_slice(&ALT_LINK_MAGIC);
        if !self.source.encode_into(&mut frame) {
            return None;
        }
        frame.push(self.class.as_u8());
        frame.extend_from_slice(&payload_len.to_le_bytes());
        frame.extend_from_slice(&self.payload);
        let mac = compute_alt_link_mac(link_key, &frame);
        frame.extend_from_slice(&mac);
        Some(frame)
    }

    /// Seals an envelope without validating `LocalityBridgeCommit` conservation (for negative tests).
    #[cfg(any(test, feature = "release-suite"))]
    pub fn seal_unchecked_commit(&self, link_key: &[u8; 32]) -> Option<Vec<u8>> {
        self.seal_inner(link_key)
    }

    pub fn seal_payload(
        source: &TransportLocator,
        link_key: &[u8; 32],
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        Self {
            source: source.clone(),
            class: AltMessageClass::RawPayload,
            payload: payload.to_vec(),
        }
        .seal(link_key)
    }

    pub fn seal_bridge_commit(
        source: &TransportLocator,
        link_key: &[u8; 32],
        commit: &LocalityBridgeCommit,
    ) -> Option<Vec<u8>> {
        if !commit.is_conservation_valid() {
            return None;
        }
        Self {
            source: source.clone(),
            class: AltMessageClass::LocalityBridgeCommit,
            payload: encode_bridge_commit(commit).to_vec(),
        }
        .seal(link_key)
    }

    pub fn seal_peer_locator_record(
        source: &TransportLocator,
        link_key: &[u8; 32],
        record_bytes: &[u8],
    ) -> Option<Vec<u8>> {
        Self {
            source: source.clone(),
            class: AltMessageClass::PeerLocatorRecord,
            payload: record_bytes.to_vec(),
        }
        .seal(link_key)
    }

    pub fn seal_fragment(
        source: &TransportLocator,
        link_key: &[u8; 32],
        frag_bytes: &[u8],
    ) -> Option<Vec<u8>> {
        Self {
            source: source.clone(),
            class: AltMessageClass::Fragment,
            payload: frag_bytes.to_vec(),
        }
        .seal(link_key)
    }

    /// Authenticates and decodes an `XAL1` envelope. Constant-time MAC verification runs before
    /// any inner decoding.
    pub fn open(bytes: &[u8], link_key: &[u8; 32]) -> Option<Self> {
        let min_len = ALT_LINK_MAGIC.len() + 1 + 1 + 2 + 1 + ALT_LINK_MAC_LEN;
        if bytes.len() < min_len || bytes[..4] != ALT_LINK_MAGIC {
            return None;
        }
        let body_len = bytes.len() - ALT_LINK_MAC_LEN;
        let body = &bytes[..body_len];
        let mac = &bytes[body_len..];
        let expected = compute_alt_link_mac(link_key, body);
        if !ct_eq_slice(mac, &expected) {
            return None;
        }

        let mut pos = 4usize;
        let source = TransportLocator::decode_from(body, &mut pos)?;
        if !is_non_ip_locator(&source) {
            return None;
        }
        let rest = body.get(pos..)?;
        if rest.len() < 3 {
            return None;
        }
        let class = AltMessageClass::from_u8(rest[0])?;
        let payload_len = u16::from_le_bytes(rest.get(1..3)?.try_into().ok()?) as usize;
        if payload_len == 0
            || payload_len > MAX_ALT_ENVELOPE_PAYLOAD
            || rest.len() != 3 + payload_len
        {
            return None;
        }
        let payload = rest[3..].to_vec();
        if class == AltMessageClass::LocalityBridgeCommit {
            let commit = decode_bridge_commit(&payload)?;
            if !commit.is_conservation_valid() {
                return None;
            }
        }
        Some(Self {
            source,
            class,
            payload,
        })
    }

    pub fn open_for_kind(
        bytes: &[u8],
        link_key: &[u8; 32],
        expected_local: &TransportLocator,
    ) -> Option<Self> {
        let env = Self::open(bytes, link_key)?;
        same_non_ip_kind(&env.source, expected_local).then_some(env)
    }

    pub fn bridge_commit(&self) -> Option<LocalityBridgeCommit> {
        if self.class != AltMessageClass::LocalityBridgeCommit {
            return None;
        }
        let commit = decode_bridge_commit(&self.payload)?;
        commit.is_conservation_valid().then_some(commit)
    }
}

// ── XRF1 Radio Fragmentation & KISS TNC Framing ─────────────────────────────────────────────────

/// Decoded `XRF1` radio fragment header and slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioFragment {
    pub message_id: u64,
    pub index: u8,
    pub count: u8,
    pub chunk: Vec<u8>,
}

/// Encodes one `XRF1` fragment body: `[b"XRF1"][message_id: u64 LE][index: u8][count: u8][chunk]`.
pub fn encode_radio_fragment(message_id: u64, index: u8, count: u8, chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RADIO_FRAG_HEADER_LEN + chunk.len());
    out.extend_from_slice(&RADIO_FRAG_MAGIC);
    out.extend_from_slice(&message_id.to_le_bytes());
    out.push(index);
    out.push(count);
    out.extend_from_slice(chunk);
    out
}

/// Decodes and validates one `XRF1` fragment body, enforcing
/// `1..=MAX_RADIO_FRAGMENT_BYTES` on the chunk payload.
///
/// # Examples
///
/// ```
/// use xcr_wire_protocol::alt_wire::{decode_radio_fragment, encode_radio_fragment};
///
/// let wire = encode_radio_fragment(7, 0, 2, b"chunk-0");
/// let frag = decode_radio_fragment(&wire).unwrap();
/// assert_eq!((frag.message_id, frag.index, frag.count), (7, 0, 2));
/// assert_eq!(frag.chunk, b"chunk-0");
/// ```
#[must_use]
pub fn decode_radio_fragment(bytes: &[u8]) -> Option<RadioFragment> {
    let chunk = bytes.get(RADIO_FRAG_HEADER_LEN..)?;
    if chunk.is_empty()
        || chunk.len() > MAX_RADIO_FRAGMENT_BYTES
        || bytes.get(0..4)? != RADIO_FRAG_MAGIC
    {
        return None;
    }
    let message_id = u64::from_le_bytes(bytes.get(4..12)?.try_into().ok()?);
    let index = *bytes.get(12)?;
    let count = *bytes.get(13)?;
    let count_usize = usize::from(count);
    if !(2..=MAX_RADIO_FRAGMENTS).contains(&count_usize) || usize::from(index) >= count_usize {
        return None;
    }
    Some(RadioFragment {
        message_id,
        index,
        count,
        chunk: chunk.to_vec(),
    })
}

/// Error returned by [`fragment_for_radio`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioFragmentError {
    EmptyFrame,
    InvalidSourceLocator,
    MtuTooSmall,
    TooManyFragments { frame_len: usize, count: usize },
    DoesNotNeedFragmentation,
    SealFailed,
}

impl fmt::Display for RadioFragmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFrame => f.write_str("cannot fragment an empty radio frame"),
            Self::InvalidSourceLocator => {
                f.write_str("invalid non-IP source locator for radio fragmentation")
            }
            Self::MtuTooSmall => {
                f.write_str("radio MTU too small for authenticated fragment header")
            }
            Self::TooManyFragments { frame_len, count } => write!(
                f,
                "frame of {frame_len} bytes requires {count} radio fragments (max {MAX_RADIO_FRAGMENTS})"
            ),
            Self::DoesNotNeedFragmentation => f.write_str("frame fits without radio fragmentation"),
            Self::SealFailed => f.write_str("failed to seal radio fragment"),
        }
    }
}

/// Splits `frame` into MAC-authenticated `XAL1(Fragment, XRF1)` radio packets, each guaranteed
/// `<= mtu` bytes before KISS framing.
pub fn fragment_for_radio(
    source: &TransportLocator,
    link_key: &[u8; 32],
    mtu: usize,
    message_id: u64,
    frame: &[u8],
) -> Result<Vec<Vec<u8>>, RadioFragmentError> {
    if frame.is_empty() {
        return Err(RadioFragmentError::EmptyFrame);
    }
    let mut encoded_src = Vec::new();
    if !is_non_ip_locator(source) || !source.encode_into(&mut encoded_src) {
        return Err(RadioFragmentError::InvalidSourceLocator);
    }
    let overhead =
        ALT_LINK_MAGIC.len() + encoded_src.len() + 1 + 2 + ALT_LINK_MAC_LEN + RADIO_FRAG_HEADER_LEN;
    let max_chunk = mtu
        .checked_sub(overhead)
        .filter(|&n| n > 0)
        .ok_or(RadioFragmentError::MtuTooSmall)?
        .min(MAX_RADIO_FRAGMENT_BYTES);
    let count = frame.len().div_ceil(max_chunk);
    if count > MAX_RADIO_FRAGMENTS {
        return Err(RadioFragmentError::TooManyFragments {
            frame_len: frame.len(),
            count,
        });
    }
    if count < 2 {
        return Err(RadioFragmentError::DoesNotNeedFragmentation);
    }
    let count_u8 = count as u8;
    let mut out = Vec::with_capacity(count);
    for (i, chunk) in frame.chunks(max_chunk).enumerate() {
        let xrf = encode_radio_fragment(message_id, i as u8, count_u8, chunk);
        let sealed = AltLinkEnvelope::seal_fragment(source, link_key, &xrf)
            .ok_or(RadioFragmentError::SealFailed)?;
        debug_assert!(sealed.len() <= mtu);
        out.push(sealed);
    }
    Ok(out)
}

/// Encodes `payload` into a standard KISS port-0 data frame (`FEND 0x00 <escaped> FEND`).
pub fn kiss_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(KISS_FEND);
    out.push(KISS_DATA_CMD);
    for &b in payload {
        match b {
            KISS_FEND => {
                out.push(KISS_FESC);
                out.push(KISS_TFEND);
            }
            KISS_FESC => {
                out.push(KISS_FESC);
                out.push(KISS_TFESC);
            }
            other => out.push(other),
        }
    }
    out.push(KISS_FEND);
    out
}

/// Decodes a single standalone KISS port-0 data frame.
pub fn kiss_decode_frame(wire: &[u8]) -> Option<Vec<u8>> {
    let mut dec = KissDecoder::default();
    let mut frames = dec.feed(wire);
    if frames.len() == 1 {
        frames.pop()
    } else {
        None
    }
}

/// Streaming KISS TNC decoder handling both datagram and byte-stream framing.
#[derive(Clone, Debug, Default)]
pub struct KissDecoder {
    in_frame: bool,
    seen_cmd: bool,
    is_data_frame: bool,
    escaped: bool,
    corrupt: bool,
    buf: Vec<u8>,
}

impl KissDecoder {
    /// Feeds raw bytes from a TNC link and returns all complete valid port-0 data frames.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut completed = Vec::new();
        for &b in bytes {
            if b == KISS_FEND {
                if self.in_frame
                    && self.seen_cmd
                    && self.is_data_frame
                    && !self.escaped
                    && !self.corrupt
                    && !self.buf.is_empty()
                {
                    completed.push(core::mem::take(&mut self.buf));
                } else {
                    self.buf.clear();
                }
                self.in_frame = true;
                self.seen_cmd = false;
                self.is_data_frame = false;
                self.escaped = false;
                self.corrupt = false;
                continue;
            }
            if !self.in_frame || self.corrupt {
                continue;
            }
            if !self.seen_cmd {
                self.seen_cmd = true;
                self.is_data_frame = b == KISS_DATA_CMD;
                continue;
            }
            if !self.is_data_frame {
                continue;
            }
            let decoded = if self.escaped {
                self.escaped = false;
                match b {
                    KISS_TFEND => KISS_FEND,
                    KISS_TFESC => KISS_FESC,
                    _ => {
                        self.corrupt = true;
                        self.buf.clear();
                        continue;
                    }
                }
            } else if b == KISS_FESC {
                self.escaped = true;
                continue;
            } else {
                b
            };
            if self.buf.len() >= MAX_KISS_DECODED_BYTES {
                self.corrupt = true;
                self.buf.clear();
                continue;
            }
            self.buf.push(decoded);
        }
        completed
    }
}

// ── XDTN v1 Delay-Tolerant Network Bundles ──────────────────────────────────────────────────────

/// Deterministic `XDTN` v1 Delay-Tolerant Network store-and-forward bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtnBundle {
    pub bundle_id: Hash32,
    pub source_endpoint: String,
    pub dest_endpoint: String,
    pub created_unix: u64,
    pub ttl_secs: u64,
    pub one_way_light_secs: u32,
    pub envelope_bytes: Vec<u8>,
}

impl DtnBundle {
    /// Computes the deterministic content-addressed `bundle_id` for the given fields.
    pub fn compute_id(
        source_endpoint: &str,
        dest_endpoint: &str,
        created_unix: u64,
        ttl_secs: u64,
        one_way_light_secs: u32,
        envelope_bytes: &[u8],
    ) -> Hash32 {
        domain_hash(
            DTN_BUNDLE_ID_DOMAIN,
            &[
                source_endpoint.as_bytes(),
                dest_endpoint.as_bytes(),
                &created_unix.to_le_bytes(),
                &ttl_secs.to_le_bytes(),
                &one_way_light_secs.to_le_bytes(),
                envelope_bytes,
            ],
        )
    }

    /// Constructs a new bundle with its canonical `bundle_id`.
    pub fn new(
        source_endpoint: String,
        dest_endpoint: String,
        created_unix: u64,
        ttl_secs: u64,
        one_way_light_secs: u32,
        envelope_bytes: Vec<u8>,
    ) -> Option<Self> {
        if source_endpoint.is_empty()
            || source_endpoint.len() > MAX_DTN_ENDPOINT_LEN
            || dest_endpoint.is_empty()
            || dest_endpoint.len() > MAX_DTN_ENDPOINT_LEN
            || envelope_bytes.is_empty()
            || envelope_bytes.len() > DTN_MTU
        {
            return None;
        }
        let bundle_id = Self::compute_id(
            &source_endpoint,
            &dest_endpoint,
            created_unix,
            ttl_secs,
            one_way_light_secs,
            &envelope_bytes,
        );
        Some(Self {
            bundle_id,
            source_endpoint,
            dest_endpoint,
            created_unix,
            ttl_secs,
            one_way_light_secs,
            envelope_bytes,
        })
    }

    #[inline]
    pub const fn is_expired(&self, now_unix: u64) -> bool {
        now_unix > self.created_unix.saturating_add(self.ttl_secs)
    }

    /// Encodes the bundle in deterministic `XDTN` v1 binary format.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.source_endpoint.is_empty()
            || self.source_endpoint.len() > MAX_DTN_ENDPOINT_LEN
            || self.dest_endpoint.is_empty()
            || self.dest_endpoint.len() > MAX_DTN_ENDPOINT_LEN
            || self.envelope_bytes.is_empty()
            || self.envelope_bytes.len() > DTN_MTU
        {
            return None;
        }
        let expected_id = Self::compute_id(
            &self.source_endpoint,
            &self.dest_endpoint,
            self.created_unix,
            self.ttl_secs,
            self.one_way_light_secs,
            &self.envelope_bytes,
        );
        if self.bundle_id != expected_id {
            return None;
        }
        let cap = 4
            + 1
            + 32
            + 1
            + self.source_endpoint.len()
            + 1
            + self.dest_endpoint.len()
            + 8
            + 8
            + 4
            + 4
            + self.envelope_bytes.len();
        let src_len = u8::try_from(self.source_endpoint.len()).ok()?;
        let dst_len = u8::try_from(self.dest_endpoint.len()).ok()?;
        let env_len = u32::try_from(self.envelope_bytes.len()).ok()?;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&DTN_BUNDLE_MAGIC);
        out.push(DTN_BUNDLE_VERSION);
        out.extend_from_slice(self.bundle_id.as_bytes());
        out.push(src_len);
        out.extend_from_slice(self.source_endpoint.as_bytes());
        out.push(dst_len);
        out.extend_from_slice(self.dest_endpoint.as_bytes());
        out.extend_from_slice(&self.created_unix.to_le_bytes());
        out.extend_from_slice(&self.ttl_secs.to_le_bytes());
        out.extend_from_slice(&self.one_way_light_secs.to_le_bytes());
        out.extend_from_slice(&env_len.to_le_bytes());
        out.extend_from_slice(&self.envelope_bytes);
        Some(out)
    }

    /// Decodes an `XDTN` v1 bundle and verifies its deterministic `bundle_id`.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 + 1 + 32 + 1 + 1 + 8 + 8 + 4 + 4
            || bytes[..4] != DTN_BUNDLE_MAGIC
            || bytes[4] != DTN_BUNDLE_VERSION
        {
            return None;
        }
        let bundle_id = Hash32::from_bytes(bytes.get(5..37)?.try_into().ok()?);
        let mut pos = 37usize;
        let src_len = usize::from(*bytes.get(pos)?);
        pos += 1;
        if src_len == 0 || src_len > MAX_DTN_ENDPOINT_LEN {
            return None;
        }
        let source_endpoint = core::str::from_utf8(bytes.get(pos..pos + src_len)?)
            .ok()?
            .to_owned();
        pos += src_len;

        let dst_len = usize::from(*bytes.get(pos)?);
        pos += 1;
        if dst_len == 0 || dst_len > MAX_DTN_ENDPOINT_LEN {
            return None;
        }
        let dest_endpoint = core::str::from_utf8(bytes.get(pos..pos + dst_len)?)
            .ok()?
            .to_owned();
        pos += dst_len;

        let created_unix = u64::from_le_bytes(bytes.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let ttl_secs = u64::from_le_bytes(bytes.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let one_way_light_secs = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
        pos += 4;
        let env_len = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        if env_len == 0 || env_len > DTN_MTU || bytes.len() != pos + env_len {
            return None;
        }
        let envelope_bytes = bytes[pos..].to_vec();
        let expected_id = Self::compute_id(
            &source_endpoint,
            &dest_endpoint,
            created_unix,
            ttl_secs,
            one_way_light_secs,
            &envelope_bytes,
        );
        if bundle_id != expected_id {
            return None;
        }
        Some(Self {
            bundle_id,
            source_endpoint,
            dest_endpoint,
            created_unix,
            ttl_secs,
            one_way_light_secs,
            envelope_bytes,
        })
    }
}

// ── XLB1 Loopback Link Codec ────────────────────────────────────────────────────────────────────

/// Largest application payload a loopback frame carries.
pub const MAX_LOOPBACK_PAYLOAD: usize = 255;

/// Wire magic for in-memory loopback link frames (`"XLB1"`).
pub const LOOPBACK_LINK_MAGIC: [u8; 4] = *b"XLB1";

/// Domain separator for 16-byte keyed MACs on `XLB1` loopback frames.
pub const LOOPBACK_LINK_MAC_DOMAIN: &str = "XCR.NET.LOOPBACK_LINK.V1";

/// Length of the truncated keyed MAC appended to every `XLB1` frame.
pub const LOOPBACK_MAC_LEN: usize = 16;

/// Opaque authenticated bytes class tag inside `XLB1`.
pub const LOOPBACK_CLASS_PAYLOAD: u8 = 1;

/// Fixed 80-byte [`LocalityBridgeCommit`] class tag inside `XLB1`.
pub const LOOPBACK_CLASS_BRIDGE: u8 = 2;

/// Computes the 16-byte keyed MAC authenticating `covered` for an `XLB1` loopback frame.
pub fn compute_loopback_mac(key: &[u8; 32], covered: &[u8]) -> [u8; LOOPBACK_MAC_LEN] {
    let digest = domain_hash(LOOPBACK_LINK_MAC_DOMAIN, &[key, covered]);
    let mut mac = [0u8; LOOPBACK_MAC_LEN];
    mac.copy_from_slice(&digest.as_bytes()[..LOOPBACK_MAC_LEN]);
    mac
}

/// Wire tag of a loopback kind (`SubGhzLoRa` = 4, `BleLocalMesh` = 5, `DelayTolerantBundle` = 6).
pub fn loopback_link_kind(locator: &TransportLocator) -> Option<u8> {
    match locator {
        TransportLocator::SubGhzLoRa { .. } => Some(4),
        TransportLocator::BleLocalMesh(_) => Some(5),
        TransportLocator::DelayTolerantBundle { .. } => Some(6),
        _ => None,
    }
}

/// Returns `true` iff `a` and `b` share one of the three valid loopback locator kinds.
pub fn same_loopback_link_kind(a: &TransportLocator, b: &TransportLocator) -> bool {
    match (loopback_link_kind(a), loopback_link_kind(b)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// What a loopback endpoint accepted from a well-formed `XLB1` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoopbackMessage {
    Payload(Vec<u8>),
    Bridge(LocalityBridgeCommit),
}

/// One in-memory end of a [`TransportLocator`] link that has no hardware driver.
pub struct LoopbackEndpoint {
    locator: TransportLocator,
    link_key: [u8; 32],
}

impl fmt::Debug for LoopbackEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackEndpoint")
            .field("locator", &self.locator)
            .finish_non_exhaustive()
    }
}

impl LoopbackEndpoint {
    pub fn open(locator: TransportLocator, link_key: [u8; 32]) -> Option<Self> {
        loopback_link_kind(&locator)?;
        let mut encoded = Vec::new();
        if !locator.encode_into(&mut encoded) {
            return None;
        }
        Some(Self { locator, link_key })
    }

    #[inline]
    pub const fn locator(&self) -> &TransportLocator {
        &self.locator
    }

    pub fn seal_payload(&self, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.is_empty() {
            return None;
        }
        self.seal_frame(LOOPBACK_CLASS_PAYLOAD, payload)
    }

    pub fn seal_bridge(&self, commit: &LocalityBridgeCommit) -> Option<Vec<u8>> {
        if !commit.is_conservation_valid() {
            return None;
        }
        self.seal_frame(LOOPBACK_CLASS_BRIDGE, &encode_bridge_commit(commit))
    }

    pub fn deliver_payload(&self, to: &Self, payload: &[u8]) -> Option<Vec<u8>> {
        if !same_loopback_link_kind(&self.locator, &to.locator) {
            return None;
        }
        let frame = self.seal_payload(payload)?;
        match to.open_frame(&frame)? {
            LoopbackMessage::Payload(bytes) => Some(bytes),
            LoopbackMessage::Bridge(_) => None,
        }
    }

    pub fn deliver_bridge(
        &self,
        to: &Self,
        commit: &LocalityBridgeCommit,
    ) -> Option<LocalityBridgeCommit> {
        if !same_loopback_link_kind(&self.locator, &to.locator) {
            return None;
        }
        let frame = self.seal_bridge(commit)?;
        match to.open_frame(&frame)? {
            LoopbackMessage::Bridge(decoded) => Some(decoded),
            LoopbackMessage::Payload(_) => None,
        }
    }

    pub fn open_frame(&self, frame: &[u8]) -> Option<LoopbackMessage> {
        if frame.len() < 4 + 1 + 1 + 2 + LOOPBACK_MAC_LEN || frame[..4] != LOOPBACK_LINK_MAGIC {
            return None;
        }
        // Verify MAC in constant time BEFORE decoding or allocating inner locator/payload fields.
        let body_len = frame.len() - LOOPBACK_MAC_LEN;
        let mac = &frame[body_len..];
        let expected = compute_loopback_mac(&self.link_key, &frame[..body_len]);
        if !ct_eq_slice(mac, &expected) {
            return None;
        }
        let body = &frame[..body_len];
        let mut pos = 4usize;
        let locator = TransportLocator::decode_from(body, &mut pos)?;
        let rest = body.get(pos..)?;
        if rest.len() < 3 {
            return None;
        }
        let payload_len = u16::from_le_bytes(rest.get(1..3)?.try_into().ok()?) as usize;
        if rest.len() != 3usize.checked_add(payload_len)? {
            return None;
        }
        if !same_loopback_link_kind(&locator, &self.locator) {
            return None;
        }
        let payload = rest.get(3..3 + payload_len)?;
        match rest[0] {
            LOOPBACK_CLASS_PAYLOAD => {
                if payload.is_empty() || payload.len() > MAX_LOOPBACK_PAYLOAD {
                    return None;
                }
                Some(LoopbackMessage::Payload(payload.to_vec()))
            }
            LOOPBACK_CLASS_BRIDGE => {
                let commit = decode_bridge_commit(payload)?;
                commit
                    .is_conservation_valid()
                    .then_some(LoopbackMessage::Bridge(commit))
            }
            _ => None,
        }
    }

    pub fn seal_frame(&self, class: u8, payload: &[u8]) -> Option<Vec<u8>> {
        if loopback_link_kind(&self.locator).is_none() || payload.len() > MAX_LOOPBACK_PAYLOAD {
            return None;
        }
        let mut frame = Vec::with_capacity(48 + payload.len());
        frame.extend_from_slice(&LOOPBACK_LINK_MAGIC);
        if !self.locator.encode_into(&mut frame) {
            return None;
        }
        frame.push(class);
        frame.extend_from_slice(&u16::try_from(payload.len()).ok()?.to_le_bytes());
        frame.extend_from_slice(payload);
        let mac = compute_loopback_mac(&self.link_key, &frame);
        frame.extend_from_slice(&mac);
        Some(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_commit() -> LocalityBridgeCommit {
        LocalityBridgeCommit {
            source_zone_id: 1,
            target_zone_id: 2,
            source_epoch: EpochId(1_000),
            burned_on_source: Amount::from_credits(250).unwrap(),
            claimable_on_target: Amount::from_credits(250).unwrap(),
            stark_state_root: Hash32::from_bytes([0x99; 32]),
        }
    }

    #[test]
    fn bridge_commit_80_byte_roundtrip_and_conservation() {
        let c = sample_commit();
        assert!(c.is_conservation_valid());
        let wire = encode_bridge_commit(&c);
        assert_eq!(wire.len(), BRIDGE_COMMIT_WIRE_LEN);
        assert_eq!(decode_bridge_commit(&wire), Some(c));
        assert!(decode_bridge_commit(&wire[..79]).is_none());
        assert_ne!(c.bridge_nullifier(), Hash32::ZERO);
    }

    #[test]
    fn xal1_envelope_kiss_xrf1_and_xdtn_roundtrip() {
        let secret = [0x9du8; 32];
        let pk_a = PublicKey {
            scheme: xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([0x11; 32]),
        };
        let pk_b = PublicKey {
            scheme: xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([0x22; 32]),
        };
        let key = derive_overlay_link_key_from_shared_secret(&secret, &pk_a, &pk_b);
        assert_eq!(
            key,
            derive_overlay_link_key_from_shared_secret(&secret, &pk_b, &pk_a)
        );
        // Distinct shared secret (or raw-only attacker without secret) yields a different key.
        assert_ne!(
            key,
            derive_overlay_link_key_from_shared_secret(&[0x00; 32], &pk_a, &pk_b)
        );
        let raw_key =
            derive_overlay_link_key_from_shared_secret_raw(&secret, &[0x11; 32], &[0x22; 32]);
        assert_eq!(
            raw_key,
            derive_overlay_link_key_from_shared_secret_raw(&secret, &[0x22; 32], &[0x11; 32])
        );
        assert_ne!(
            raw_key,
            derive_overlay_link_key_from_shared_secret_raw(&[0x01; 32], &[0x11; 32], &[0x22; 32])
        );

        let src = TransportLocator::SubGhzLoRa {
            freq_khz: 915_000,
            slot: 3,
        };
        let env_wire = AltLinkEnvelope::seal_bridge_commit(&src, &key, &sample_commit()).unwrap();
        assert_eq!(&env_wire[..4], &ALT_LINK_MAGIC);
        let opened = AltLinkEnvelope::open_for_kind(&env_wire, &key, &src).unwrap();
        assert_eq!(opened.bridge_commit(), Some(sample_commit()));

        // Tamper MAC
        let mut tampered = env_wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert!(AltLinkEnvelope::open(&tampered, &key).is_none());

        // Radio fragmentation + KISS roundtrip
        let big = vec![0x42; 500];
        let frags = fragment_for_radio(&src, &key, LORA_MTU, 77, &big).unwrap();
        assert!(frags.len() >= 2);
        let mut reassembled = Vec::new();
        for (i, frag_env) in frags.iter().enumerate() {
            assert!(frag_env.len() <= LORA_MTU);
            let kiss = kiss_encode(frag_env);
            let unkiss = kiss_decode_frame(&kiss).unwrap();
            assert_eq!(&unkiss, frag_env);
            let env = AltLinkEnvelope::open_for_kind(&unkiss, &key, &src).unwrap();
            let rf = decode_radio_fragment(&env.payload).unwrap();
            assert_eq!(rf.message_id, 77);
            assert_eq!(rf.index as usize, i);
            reassembled.extend_from_slice(&rf.chunk);
        }
        assert_eq!(reassembled, big);

        // XDTN bundle roundtrip + corruption rejection
        let bundle = DtnBundle::new(
            "dtn://earth.xcr/relay".to_owned(),
            "dtn://mars.xcr/relay".to_owned(),
            1_700_000_000,
            DEFAULT_DTN_TTL_SECS,
            740,
            env_wire,
        )
        .unwrap();
        let raw_bundle = bundle.encode().unwrap();
        assert_eq!(&raw_bundle[..4], &DTN_BUNDLE_MAGIC);
        assert_eq!(DtnBundle::decode(&raw_bundle), Some(bundle));
        let mut bad_bundle = raw_bundle.clone();
        let blen = bad_bundle.len();
        bad_bundle[blen - 1] ^= 0x01;
        assert!(DtnBundle::decode(&bad_bundle).is_none());
    }

    #[test]
    fn xlb1_loopback_roundtrip_and_non_conserving_drop() {
        let key = [0x6c; 32];
        let a = LoopbackEndpoint::open(TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]), key)
            .unwrap();
        let b = LoopbackEndpoint::open(TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 7]), key)
            .unwrap();
        assert_eq!(
            a.deliver_payload(&b, b"hello-mesh"),
            Some(b"hello-mesh".to_vec())
        );
        assert_eq!(
            a.deliver_bridge(&b, &sample_commit()),
            Some(sample_commit())
        );

        let mut bad = sample_commit();
        bad.claimable_on_target = Amount::from_credits(249).unwrap();
        assert!(a.seal_bridge(&bad).is_none());
        let raw_bad = a
            .seal_frame(LOOPBACK_CLASS_BRIDGE, &encode_bridge_commit(&bad))
            .unwrap();
        assert!(b.open_frame(&raw_bad).is_none());
    }

    #[test]
    fn xal1_and_xdtn_roundtrip_40kib_slh_dsa_256s_payloads_and_reject_oversized() {
        assert_eq!(MAX_ALT_ENVELOPE_PAYLOAD, 40_960);
        assert_eq!(DTN_MTU, 41_216);

        let key = [0xA7; 32];
        let src = TransportLocator::DelayTolerantBundle {
            endpoint_id: "dtn://earth.xcr/slh".to_owned(),
            one_way_light_secs: 180,
        };
        let payload_40k = vec![0x5D; MAX_ALT_ENVELOPE_PAYLOAD];
        let env_wire = AltLinkEnvelope::seal_payload(&src, &key, &payload_40k)
            .expect("40 KiB SLH-DSA-256s AltLinkEnvelope must seal");
        assert!(env_wire.len() <= DTN_MTU);
        let opened = AltLinkEnvelope::open(&env_wire, &key)
            .expect("40 KiB SLH-DSA-256s AltLinkEnvelope must open");
        assert_eq!(opened.payload, payload_40k);

        let bundle = DtnBundle::new(
            "dtn://earth.xcr/slh".to_owned(),
            "dtn://lunar.xcr/slh".to_owned(),
            1_800_000_000,
            DEFAULT_DTN_TTL_SECS,
            2,
            env_wire,
        )
        .expect("40 KiB XDTN bundle must construct");
        let raw_bundle = bundle.encode().expect("40 KiB XDTN bundle must encode");
        assert_eq!(DtnBundle::decode(&raw_bundle), Some(bundle));

        // Oversized payload (> MAX_ALT_ENVELOPE_PAYLOAD) and oversized DTN envelope (> DTN_MTU) fail closed.
        let oversized_payload = vec![0x5D; MAX_ALT_ENVELOPE_PAYLOAD + 1];
        assert!(AltLinkEnvelope::seal_payload(&src, &key, &oversized_payload).is_none());
        assert!(
            DtnBundle::new(
                "dtn://earth.xcr/slh".to_owned(),
                "dtn://lunar.xcr/slh".to_owned(),
                1_800_000_000,
                DEFAULT_DTN_TTL_SECS,
                2,
                vec![0x5E; DTN_MTU + 1],
            )
            .is_none()
        );
    }

    #[test]
    fn decode_radio_fragment_enforces_max_chunk_bytes_cap() {
        let exact = encode_radio_fragment(0x1234, 0, 2, &vec![0x55; MAX_RADIO_FRAGMENT_BYTES]);
        let decoded = decode_radio_fragment(&exact).expect("exact cap must decode");
        assert_eq!(decoded.chunk.len(), MAX_RADIO_FRAGMENT_BYTES);

        let over = encode_radio_fragment(0x1234, 0, 2, &vec![0x55; MAX_RADIO_FRAGMENT_BYTES + 1]);
        assert!(
            decode_radio_fragment(&over).is_none(),
            "radio fragment exceeding MAX_RADIO_FRAGMENT_BYTES must be rejected"
        );

        let empty = encode_radio_fragment(0x1234, 0, 2, &[]);
        assert!(decode_radio_fragment(&empty).is_none());
    }
}
