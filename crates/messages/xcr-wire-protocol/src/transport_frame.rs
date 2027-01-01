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

//! Pure, zero-I/O transport datagram framing (`XQ02`), packet fragmentation (`XQF2`/`XQF3`),
//! stateless return-routability cookie codecs (`XQC1`/`XQR1`), and inbound handshake ID
//! derivation.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: `XQ02` header layout, `XQF2`/`XQF3` fragment headers and MAC domains,
//!   `XQC1`/`XQR1` cookie frames, and `XCR.NET.INBOUND_HANDSHAKE_ID.V1` are live peer wire
//!   formats; incompatible edits partition the mesh or break multi-datagram traffic.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};

use xcr_codec::wire::WireError;
use xcr_crypto::{HandshakeInit, HandshakeInitV4, ct_eq_slice, domain_hash};
use xcr_primitives::Hash32;

use crate::{ChannelTag, MAX_FRAGMENTED_PACKET_BYTES, WireFrame};

// ── XQ02 1-RTT Datagram Header ──────────────────────────────────────────────────────────────────

/// 4-byte transport header magic (`"XQ02"`). `"XQ01"`, the header with acknowledgement fields,
/// is retired.
pub const QUIC_UDP_MAGIC: [u8; 4] = *b"XQ02";

/// The one packet type: an unacknowledged 1-RTT datagram carrying one frame.
pub const FLAG_DATAGRAM_1RTT: u8 = 0x01;

/// Fixed 21-byte `XQ02` header length: 4 magic + 1 packet type + 8 conn_id + 8 pkt_num.
pub const XQ02_HEADER_LEN: usize = 21;

const _: () = assert!(XQ02_HEADER_LEN == 21);

/// Fixed wire framing overhead of an `XQ02` packet wrapping one `XCR1` [`WireFrame`]:
/// `XQ02_HEADER_LEN` (`21`) + [`crate::frame::WIRE_FRAME_OVERHEAD_BYTES`] (`18`) = `39` bytes.
pub const XQ02_WIRE_FRAME_OVERHEAD_BYTES: usize =
    XQ02_HEADER_LEN + crate::frame::WIRE_FRAME_OVERHEAD_BYTES;

/// Largest encoded `XQ02` packet accepted by [`fragment_packet`] and
/// [`fragment_packet_authenticated`]: a full [`MAX_FRAGMENTED_PACKET_BYTES`] (`4 MiB`)
/// [`WireFrame`] payload plus its [`XQ02_WIRE_FRAME_OVERHEAD_BYTES`] (`39`-byte) framing
/// (`4,194,343` bytes).
pub const MAX_FRAGMENTED_XQ02_PACKET_BYTES: usize =
    MAX_FRAGMENTED_PACKET_BYTES + XQ02_WIRE_FRAME_OVERHEAD_BYTES;

/// Writes the 21-byte `XQ02` 1-RTT header into `out`.
#[inline]
pub fn write_quic_header(out: &mut Vec<u8>, connection_id: u64, packet_number: u64) {
    out.extend_from_slice(&QUIC_UDP_MAGIC);
    out.push(FLAG_DATAGRAM_1RTT);
    out.extend_from_slice(&connection_id.to_le_bytes());
    out.extend_from_slice(&packet_number.to_le_bytes());
}

/// Decoded UDP transport packet: one `XCR1` [`WireFrame`] behind the 21-byte `XQ02` header.
///
/// # Examples
///
/// ```
/// use xcr_wire_protocol::transport_frame::Xq02Header;
/// use xcr_wire_protocol::{ChannelTag, WireFrame};
///
/// let pkt = Xq02Header {
///     connection_id: 7,
///     packet_number: 42,
///     frame: WireFrame {
///         channel: ChannelTag::P2pEncryptedMesh,
///         payload: b"mesh".to_vec(),
///     },
/// };
/// let wire = pkt.try_encode().unwrap();
/// assert_eq!(Xq02Header::decode(&wire), Some(pkt));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xq02Header {
    pub connection_id: u64,
    pub packet_number: u64,
    pub frame: WireFrame,
}

impl Xq02Header {
    /// Fallible `XQ02` packet encoder returning [`WireError::LengthOverflow`] when the inner
    /// [`WireFrame`] payload exceeds [`MAX_FRAGMENTED_PACKET_BYTES`].
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(
            XQ02_HEADER_LEN
                .saturating_add(18)
                .saturating_add(self.frame.payload.len()),
        );
        write_quic_header(&mut out, self.connection_id, self.packet_number);
        WireFrame::try_encode_raw_into(self.frame.channel, &self.frame.payload, &mut out)?;
        Ok(out)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            XQ02_HEADER_LEN
                .saturating_add(18)
                .saturating_add(self.frame.payload.len()),
        );
        write_quic_header(&mut out, self.connection_id, self.packet_number);
        WireFrame::encode_raw_into(self.frame.channel, &self.frame.payload, &mut out);
        out
    }

    /// Parses one packet. Any packet type other than [`FLAG_DATAGRAM_1RTT`] is refused.
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < XQ02_HEADER_LEN
            || raw[0..4] != QUIC_UDP_MAGIC
            || raw[4] != FLAG_DATAGRAM_1RTT
        {
            return None;
        }
        Some(Self {
            connection_id: u64::from_le_bytes(raw[5..13].try_into().ok()?),
            packet_number: u64::from_le_bytes(raw[13..21].try_into().ok()?),
            frame: WireFrame::decode(&raw[XQ02_HEADER_LEN..])?,
        })
    }
}

/// Bytes of one `XQ02` datagram before fragmentation: 21-byte header, 18-byte `WireFrame`
/// envelope, and `payload_len`.
#[inline]
pub fn xq02_packet_len(payload_len: usize) -> Option<usize> {
    XQ02_HEADER_LEN.checked_add(18)?.checked_add(payload_len)
}

/// Extracts the inner `WireFrame` [`ChannelTag`] from an encoded `XQ02` packet.
#[inline]
pub fn packet_channel(packet: &[u8]) -> Option<ChannelTag> {
    packet
        .get(XQ02_HEADER_LEN + 5)
        .copied()
        .and_then(ChannelTag::from_u8)
}

// ── XQF2 / XQF3 Packet Fragmentation ────────────────────────────────────────────────────────────

/// Largest UDP payload sent as a single datagram: fits the IPv6 minimum MTU (1,280 bytes) after
/// IP and UDP headers, and common VPN and tunnel overheads.
pub const MAX_DATAGRAM_BYTES: usize = crate::MAX_SINGLE_UDP_DATAGRAM_BYTES;

/// `XQF2`: fragments with return-routability cookies. `XQF1`, without them, is retired.
pub const FRAG_MAGIC: [u8; 4] = *b"XQF2";

/// `XQF3`: fragments authenticated per-datagram with a 16-byte session MAC (`NODE-04`).
pub const FRAG_AUTH_MAGIC: [u8; 4] = *b"XQF3";

/// 32-byte fragment header: magic (4) + cookie/mac (16) + message_id (8) + index (2) + count (2).
pub const FRAG_HEADER_LEN: usize = 4 + 8 + 8 + 8 + 2 + 2;

const _: () = assert!(FRAG_HEADER_LEN == 32);
const _: () = assert!(MAX_DATAGRAM_BYTES == 1_200);

/// Payload bytes carried by every non-final fragment datagram.
pub const FRAG_CHUNK_BYTES: usize = MAX_DATAGRAM_BYTES - FRAG_HEADER_LEN;

/// Maximum fragments permitted for one [`MAX_FRAGMENTED_XQ02_PACKET_BYTES`] packet
/// (`4,194,343 / 1,168` = `3,592`, covering a full `4 MiB` `WireFrame` payload plus its
/// 39-byte `XQ02` + `XCR1` framing).
pub const MAX_FRAGMENTS: usize = MAX_FRAGMENTED_XQ02_PACKET_BYTES.div_ceil(FRAG_CHUNK_BYTES);

const _: () = assert!(MAX_FRAGMENTS * FRAG_CHUNK_BYTES >= MAX_FRAGMENTED_XQ02_PACKET_BYTES);

/// Incomplete reassemblies kept per sending address, and in segregated known-peer (`192`) vs
/// unknown-sender (`64`) pools.
pub const MAX_PENDING_PER_PEER: usize = 8;
pub const MAX_KNOWN_PEER_REASSEMBLIES: usize = 192;
pub const MAX_UNKNOWN_PEER_REASSEMBLIES: usize = 64;

/// Domain tag for the 16-byte `XQF3` per-fragment session MAC.
pub const XQF3_FRAG_MAC_DOMAIN: &str = "XCR.NET.XQF3_FRAG_MAC.V1";
/// Domain tag for deriving the initiator-to-responder `XQF3` fragment key.
pub const XQF3_KEY_DERIVE_I2R_DOMAIN: &str = "XCR.NET.XQF3_KEY_DERIVE.I2R.V1";
/// Domain tag for deriving the responder-to-initiator `XQF3` fragment key.
pub const XQF3_KEY_DERIVE_R2I_DOMAIN: &str = "XCR.NET.XQF3_KEY_DERIVE.R2I.V1";
/// Domain tag for deriving a symmetric (non-directional) `XQF3` fragment key.
pub const XQF3_KEY_DERIVE_DOMAIN: &str = "XCR.NET.XQF3_KEY_DERIVE.V1";

/// Derives `(tx_key, rx_key)` directional `XQF3` fragment MAC keys from a 32-byte session secret.
pub fn derive_xqf3_directional_keys(
    session_secret: &[u8; 32],
    is_initiator: bool,
) -> ([u8; 32], [u8; 32]) {
    let i2r = domain_hash(XQF3_KEY_DERIVE_I2R_DOMAIN, &[session_secret]).0;
    let r2i = domain_hash(XQF3_KEY_DERIVE_R2I_DOMAIN, &[session_secret]).0;
    if is_initiator { (i2r, r2i) } else { (r2i, i2r) }
}

/// Derives a symmetric `XQF3` fragment MAC key from a 32-byte session secret.
pub fn derive_xqf3_key(session_secret: &[u8; 32]) -> [u8; 32] {
    domain_hash(XQF3_KEY_DERIVE_DOMAIN, &[session_secret]).0
}

/// Computes the 16-byte truncated MAC for one `XQF3` fragment datagram.
pub fn compute_frag_mac(
    frag_key: &[u8; 32],
    message_id: u64,
    index: u16,
    count: u16,
    chunk: &[u8],
) -> [u8; 16] {
    let digest = domain_hash(
        XQF3_FRAG_MAC_DOMAIN,
        &[
            frag_key,
            &message_id.to_le_bytes(),
            &index.to_le_bytes(),
            &count.to_le_bytes(),
            chunk,
        ],
    );
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest.0[..16]);
    tag
}

/// Verifies the framing, bounds, and 16-byte MAC of an `XQF3` authenticated fragment datagram.
#[must_use]
pub fn verify_authenticated_fragment(datagram: &[u8], frag_key: &[u8; 32]) -> bool {
    let Some(parsed) = parse_fragment(datagram) else {
        return false;
    };
    if !parsed.is_authenticated {
        return false;
    }
    let expected = compute_frag_mac(
        frag_key,
        parsed.message_id,
        parsed.index,
        parsed.count,
        parsed.chunk,
    );
    ct_eq_slice(&parsed.mac, &expected)
}

/// Extracts the 64-bit `message_id` from a well-formed `XQF2`/`XQF3` fragment datagram.
pub fn fragment_message_id(datagram: &[u8]) -> Option<u64> {
    parse_fragment(datagram).map(|f| f.message_id)
}

/// Sliding replay window size in completed `XQF3` fragment `message_id`s (`4,096` IDs, `512 B`
/// per session, `S4-14`), preventing ~2,060-fragment `SLH-DSA-256s` seals from being dropped under
/// `1,000+` TPS concurrent traffic.
pub const FRAG_REPLAY_WINDOW_IDS: u64 = 4_096;

/// Sliding 4,096-bit (`[u64; 64]`, `512 B` per session) replay window for completed `XQF3`
/// fragment `message_id`s (`M-1`, `S4-14`), defeating on-path replay of authenticated fragments
/// without dropping large multi-thousand-fragment seals under high TPS concurrency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FragReplayWindow {
    initialized: bool,
    highest: u64,
    /// Bit `k` (`0..4_096`) at word `k >> 6`, bit `k & 63` is set iff
    /// `highest.wrapping_sub(k)` was already reassembled.
    bitmap: [u64; 64],
}

impl Default for FragReplayWindow {
    fn default() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: [0u64; 64],
        }
    }
}

impl FragReplayWindow {
    pub fn is_replayed(&self, message_id: u64) -> bool {
        if !self.initialized {
            return false;
        }
        let delta = message_id.wrapping_sub(self.highest) as i64;
        if delta > 0 {
            return false;
        }
        let behind = self.highest.wrapping_sub(message_id);
        if behind >= FRAG_REPLAY_WINDOW_IDS {
            return true;
        }
        let word = (behind >> 6) as usize;
        let bit = behind & 63;
        (self.bitmap[word] & (1u64 << bit)) != 0
    }

    pub fn mark_completed(&mut self, message_id: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = message_id;
            self.bitmap = [0u64; 64];
            self.bitmap[0] = 1;
            return;
        }
        let delta = message_id.wrapping_sub(self.highest) as i64;
        if delta > 0 {
            let shift = delta as u64;
            if shift >= FRAG_REPLAY_WINDOW_IDS {
                self.bitmap = [0u64; 64];
                self.bitmap[0] = 1;
            } else {
                let word_shift = (shift >> 6) as usize;
                let bit_shift = (shift & 63) as u32;
                for i in (0..64).rev() {
                    if i < word_shift {
                        self.bitmap[i] = 0;
                    } else {
                        let mut v = self.bitmap[i - word_shift] << bit_shift;
                        if bit_shift > 0 && i > word_shift {
                            v |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
                        }
                        self.bitmap[i] = v;
                    }
                }
                self.bitmap[0] |= 1;
            }
            self.highest = message_id;
        } else {
            let behind = self.highest.wrapping_sub(message_id);
            if behind < FRAG_REPLAY_WINDOW_IDS {
                self.bitmap[(behind >> 6) as usize] |= 1u64 << (behind & 63);
            }
        }
    }
}

/// The two cookies an `XQF2` fragment carries: the receiver's cookie for the sender (`echo`,
/// zero when the sender has none) and the sender's cookie for the receiver (`ret`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FragmentCookies {
    pub echo: [u8; 8],
    pub ret: [u8; 8],
}

/// Parsed fields from an `XQF2` or `XQF3` fragment header before reassembly state is allocated.
///
/// # Examples
///
/// ```
/// use xcr_wire_protocol::transport_frame::{FragmentCookies, FragmentHeader, fragment_packet};
///
/// let cookies = FragmentCookies { echo: [1; 8], ret: [2; 8] };
/// let frags = fragment_packet(9, cookies, &vec![0xaa; 2_500]).unwrap();
/// let hdr = FragmentHeader::parse(&frags[0]).unwrap();
/// assert_eq!(hdr.index, 0u16);
/// assert_eq!(hdr.cookies, cookies);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentHeader {
    pub cookies: FragmentCookies,
    pub index: u16,
}

impl FragmentHeader {
    #[must_use]
    pub fn parse(datagram: &[u8]) -> Option<Self> {
        if datagram.len() <= FRAG_HEADER_LEN
            || datagram.len() > MAX_DATAGRAM_BYTES
            || (datagram[0..4] != FRAG_MAGIC && datagram[0..4] != FRAG_AUTH_MAGIC)
        {
            return None;
        }
        let index = u16::from_le_bytes(datagram[28..30].try_into().ok()?);
        let count = u16::from_le_bytes(datagram[30..32].try_into().ok()?);
        if count == 0 || index >= count {
            return None;
        }
        Some(Self {
            cookies: FragmentCookies {
                echo: datagram[4..12].try_into().ok()?,
                ret: datagram[12..20].try_into().ok()?,
            },
            index,
        })
    }
}

/// Complete validated view of a single `XQF2` or `XQF3` fragment datagram (`10 F-15`), eliminating
/// duplicated header offset math in downstream transport reassemblers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedFragment<'a> {
    /// `true` for `XQF3` MAC-authenticated fragments, `false` for `XQF2` cookie-bearing fragments.
    pub is_authenticated: bool,
    /// Cookie pair carried in `XQF2` bytes `4..20` (zeroed when `is_authenticated == true`).
    pub cookies: FragmentCookies,
    /// 16-byte MAC carried in `XQF3` bytes `4..20` (zeroed when `is_authenticated == false`).
    pub mac: [u8; 16],
    pub message_id: u64,
    pub index: u16,
    pub count: u16,
    pub chunk: &'a [u8],
}

impl ParsedFragment<'_> {
    /// Returns `true` iff this fragment is the final chunk of its message.
    #[inline]
    #[must_use]
    pub const fn is_last(&self) -> bool {
        (self.index as usize) + 1 == (self.count as usize)
    }
}

/// Parses and validates an `XQF2` or `XQF3` fragment datagram header and chunk bounds without
/// allocating (`10 F-15`).
#[must_use]
pub fn parse_fragment(datagram: &[u8]) -> Option<ParsedFragment<'_>> {
    if datagram.len() <= FRAG_HEADER_LEN {
        return None;
    }
    let is_authenticated = if datagram[0..4] == FRAG_AUTH_MAGIC {
        true
    } else if datagram[0..4] == FRAG_MAGIC {
        false
    } else {
        return None;
    };
    let message_id = u64::from_le_bytes(datagram[20..28].try_into().ok()?);
    let index = u16::from_le_bytes(datagram[28..30].try_into().ok()?);
    let count = u16::from_le_bytes(datagram[30..32].try_into().ok()?);
    let chunk = &datagram[FRAG_HEADER_LEN..];
    let is_last = (index as usize) + 1 == (count as usize);
    if !(2..=MAX_FRAGMENTS).contains(&(count as usize))
        || (index as usize) >= (count as usize)
        || chunk.len() > FRAG_CHUNK_BYTES
        || (!is_last && chunk.len() != FRAG_CHUNK_BYTES)
    {
        return None;
    }
    let (cookies, mac) = if is_authenticated {
        (FragmentCookies::default(), datagram[4..20].try_into().ok()?)
    } else {
        (
            FragmentCookies {
                echo: datagram[4..12].try_into().ok()?,
                ret: datagram[12..20].try_into().ok()?,
            },
            [0u8; 16],
        )
    };
    Some(ParsedFragment {
        is_authenticated,
        cookies,
        mac,
        message_id,
        index,
        count,
        chunk,
    })
}

/// Encodes one `XQF2` cookie-bearing fragment datagram (`10 F-15`), returning `None` if fragment
/// indices or chunk bounds violate wire framing rules.
#[must_use]
pub fn encode_xqf2_fragment(
    cookies: FragmentCookies,
    message_id: u64,
    index: u16,
    count: u16,
    chunk: &[u8],
) -> Option<Vec<u8>> {
    let is_last = (index as usize) + 1 == (count as usize);
    if !(2..=MAX_FRAGMENTS).contains(&(count as usize))
        || (index as usize) >= (count as usize)
        || chunk.is_empty()
        || chunk.len() > FRAG_CHUNK_BYTES
        || (!is_last && chunk.len() != FRAG_CHUNK_BYTES)
    {
        return None;
    }
    let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
    d.extend_from_slice(&FRAG_MAGIC);
    d.extend_from_slice(&cookies.echo);
    d.extend_from_slice(&cookies.ret);
    d.extend_from_slice(&message_id.to_le_bytes());
    d.extend_from_slice(&index.to_le_bytes());
    d.extend_from_slice(&count.to_le_bytes());
    d.extend_from_slice(chunk);
    Some(d)
}

/// Encodes one `XQF3` MAC-authenticated fragment datagram (`10 F-15`), returning `None` if
/// fragment indices or chunk bounds violate wire framing rules.
#[must_use]
pub fn encode_xqf3_fragment(
    frag_key: &[u8; 32],
    message_id: u64,
    index: u16,
    count: u16,
    chunk: &[u8],
) -> Option<Vec<u8>> {
    let is_last = (index as usize) + 1 == (count as usize);
    if !(2..=MAX_FRAGMENTS).contains(&(count as usize))
        || (index as usize) >= (count as usize)
        || chunk.is_empty()
        || chunk.len() > FRAG_CHUNK_BYTES
        || (!is_last && chunk.len() != FRAG_CHUNK_BYTES)
    {
        return None;
    }
    let mac = compute_frag_mac(frag_key, message_id, index, count, chunk);
    let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
    d.extend_from_slice(&FRAG_AUTH_MAGIC);
    d.extend_from_slice(&mac);
    d.extend_from_slice(&message_id.to_le_bytes());
    d.extend_from_slice(&index.to_le_bytes());
    d.extend_from_slice(&count.to_le_bytes());
    d.extend_from_slice(chunk);
    Some(d)
}

/// Error returned when a packet exceeds [`MAX_FRAGMENTED_XQ02_PACKET_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketTooLarge {
    pub len: usize,
    pub max: usize,
}

impl fmt::Display for PacketTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "packet of {} bytes exceeds the {}-byte transport limit",
            self.len, self.max
        )
    }
}

/// Splits an encoded packet into `XQF3` session-authenticated fragment datagrams (`NODE-04`),
/// returning `[packet]` unchanged if it fits in a single [`MAX_DATAGRAM_BYTES`] datagram.
pub fn fragment_packet_authenticated(
    message_id: u64,
    frag_key: &[u8; 32],
    packet: &[u8],
) -> Result<Vec<Vec<u8>>, PacketTooLarge> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        return Ok(vec![packet.to_vec()]);
    }
    if packet.len() > MAX_FRAGMENTED_XQ02_PACKET_BYTES {
        return Err(PacketTooLarge {
            len: packet.len(),
            max: MAX_FRAGMENTED_XQ02_PACKET_BYTES,
        });
    }
    let count = packet.len().div_ceil(FRAG_CHUNK_BYTES) as u16;
    Ok(packet
        .chunks(FRAG_CHUNK_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            let idx = i as u16;
            let mac = compute_frag_mac(frag_key, message_id, idx, count, chunk);
            let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
            d.extend_from_slice(&FRAG_AUTH_MAGIC);
            d.extend_from_slice(&mac);
            d.extend_from_slice(&message_id.to_le_bytes());
            d.extend_from_slice(&idx.to_le_bytes());
            d.extend_from_slice(&count.to_le_bytes());
            d.extend_from_slice(chunk);
            d
        })
        .collect())
}

/// Splits an encoded packet into `XQF2` cookie-bearing fragment datagrams (one datagram,
/// unchanged, if it fits in [`MAX_DATAGRAM_BYTES`]).
pub fn fragment_packet(
    message_id: u64,
    cookies: FragmentCookies,
    packet: &[u8],
) -> Result<Vec<Vec<u8>>, PacketTooLarge> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        return Ok(vec![packet.to_vec()]);
    }
    if packet.len() > MAX_FRAGMENTED_XQ02_PACKET_BYTES {
        return Err(PacketTooLarge {
            len: packet.len(),
            max: MAX_FRAGMENTED_XQ02_PACKET_BYTES,
        });
    }
    let count = packet.len().div_ceil(FRAG_CHUNK_BYTES) as u16;
    Ok(packet
        .chunks(FRAG_CHUNK_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
            d.extend_from_slice(&FRAG_MAGIC);
            d.extend_from_slice(&cookies.echo);
            d.extend_from_slice(&cookies.ret);
            d.extend_from_slice(&message_id.to_le_bytes());
            d.extend_from_slice(&(i as u16).to_le_bytes());
            d.extend_from_slice(&count.to_le_bytes());
            d.extend_from_slice(chunk);
            d
        })
        .collect())
}

/// Total UDP payload bytes emitted on the wire for an encoded packet of `packet_len`.
pub fn datagrams_on_wire(packet_len: usize) -> u64 {
    if packet_len <= MAX_DATAGRAM_BYTES {
        return u64::try_from(packet_len).unwrap_or(u64::MAX);
    }
    let chunks = packet_len.div_ceil(FRAG_CHUNK_BYTES);
    let full = chunks.saturating_sub(1);
    let last_chunk = packet_len - full * FRAG_CHUNK_BYTES;
    let wire = full
        .saturating_mul(MAX_DATAGRAM_BYTES)
        .saturating_add(FRAG_HEADER_LEN)
        .saturating_add(last_chunk);
    u64::try_from(wire).unwrap_or(u64::MAX)
}

// ── Address Normalization & Dialing Eligibility ─────────────────────────────────────────────────

/// Formats `peer` for a dual-stack IPv6 socket (mapping IPv4 to `::ffff:a.b.c.d`) or IPv4 socket.
pub fn wire_peer_addr(socket_is_ipv6: bool, peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(v4) if socket_is_ipv6 => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        other => other,
    }
}

/// Canonical peer key: unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) back to native IPv4.
pub fn canonical_peer_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        v4 => v4,
    }
}

/// Whether `peer` is a routable unicast address with a non-zero port.
pub fn is_unicast_peer(peer: &SocketAddr) -> bool {
    let peer = canonical_peer_addr(*peer);
    if peer.port() == 0 {
        return false;
    }
    match peer.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && o[0] != 0
                && o[0] < 240
        }
        IpAddr::V6(v6) => !v6.is_multicast() && !v6.is_unspecified(),
    }
}

/// Whether a socket with the given IPv6 and dual-stack mode may dial `peer`.
pub fn can_dial_mode(socket_is_ipv6: bool, socket_is_dual_stack: bool, peer: SocketAddr) -> bool {
    let canonical = canonical_peer_addr(peer);
    let family_ok = if socket_is_dual_stack {
        true
    } else if socket_is_ipv6 {
        canonical.is_ipv6()
    } else {
        canonical.is_ipv4()
    };
    family_ok && peer.port() != 0 && is_unicast_peer(&canonical)
}

/// Whether a socket bound to `local_addr` may dial `peer`.
pub fn can_dial_from(local_addr: SocketAddr, peer: SocketAddr) -> bool {
    let socket_is_ipv6 = local_addr.is_ipv6();
    let socket_is_dual_stack = socket_is_ipv6 && local_addr.ip().is_unspecified();
    can_dial_mode(socket_is_ipv6, socket_is_dual_stack, peer)
}

/// Whether a dual-stack IPv6 (`true`) or IPv4 (`false`) socket may dial `peer`.
pub fn can_dial(socket_is_ipv6: bool, peer: SocketAddr) -> bool {
    can_dial_mode(socket_is_ipv6, socket_is_ipv6, peer)
}

/// Groups a source address into its IPv4 `/32` or IPv6 `/64` rate-limit bucket (`NODE-15`).
pub fn handshake_source_bucket(addr: SocketAddr) -> [u8; 9] {
    let addr = canonical_peer_addr(addr);
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], o[2], o[3], 0, 0, 0, 0]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            if v6.is_loopback() {
                [6, 0, 0, 0, 0, 0, 0, 0, 1]
            } else {
                [6, o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]
            }
        }
    }
}

// ── Stateless Retry Cookies (XQC1 / XQR1) & Pre-Auth Amplification Guard ────────────────────────

/// Domain tag for the 8-byte stateless return-routability source-address cookie.
pub const STATELESS_COOKIE_DOMAIN: &str = "XCR.NET.STATELESS_COOKIE.V1";

/// Computes the deterministic 8-byte return-routability cookie for `src` under `secret`.
pub fn compute_addr_cookie(secret: &[u8; 32], src: SocketAddr) -> [u8; 8] {
    let src = canonical_peer_addr(src);
    let mut addr_buf = [0u8; 19];
    let addr_len = match src {
        SocketAddr::V4(v4) => {
            addr_buf[0] = 4;
            addr_buf[1..5].copy_from_slice(&v4.ip().octets());
            addr_buf[5..7].copy_from_slice(&v4.port().to_le_bytes());
            7
        }
        SocketAddr::V6(v6) => {
            addr_buf[0] = 6;
            addr_buf[1..17].copy_from_slice(&v6.ip().octets());
            addr_buf[17..19].copy_from_slice(&v6.port().to_le_bytes());
            19
        }
    };
    let digest = domain_hash(STATELESS_COOKIE_DOMAIN, &[secret, &addr_buf[..addr_len]]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.0[..8]);
    out
}

/// `XQC1`: full-MTU cookie request (magic + 8-byte requester cookie + zero padding to 1,200 B).
pub const COOKIE_REQUEST_MAGIC: [u8; 4] = *b"XQC1";

/// `XQR1`: 20-byte stateless cookie reply (magic + 8-byte echo + 8-byte responder cookie).
pub const COOKIE_REPLY_MAGIC: [u8; 4] = *b"XQR1";

/// Fixed wire length of an `XQR1` cookie reply.
pub const COOKIE_REPLY_LEN: usize = 4 + 8 + 8;

/// Maximum bytes for a zero-receive retry cookie.
pub const PREAUTH_ZERO_RECEIVE_COOKIE_MAX: usize = 100;
const _: () = assert!(COOKIE_REPLY_LEN < PREAUTH_ZERO_RECEIVE_COOKIE_MAX);

/// Standard pre-authentication amplification cap (`3x`).
pub const PREAUTH_AMPLIFICATION: u64 = 3;

/// Maximum wire bytes of a single tiny unverified RPC probe reply (`Status`/`NetworkTelemetry`).
pub const PREAUTH_TINY_RPC_PROBE_MAX: u64 = 160;

/// Amplification cap for tiny fixed-size RPC probe replies (`<= 160 B`).
pub const PREAUTH_TINY_RPC_PROBE_AMPLIFICATION: u64 = 5;

/// Encodes an `XQC1` cookie request padded with zeros to [`MAX_DATAGRAM_BYTES`].
pub fn encode_cookie_request(requester_cookie: [u8; 8]) -> Vec<u8> {
    let mut out = vec![0u8; MAX_DATAGRAM_BYTES];
    out[..4].copy_from_slice(&COOKIE_REQUEST_MAGIC);
    out[4..12].copy_from_slice(&requester_cookie);
    out
}

/// Decodes the 8-byte requester cookie from an `XQC1` full-MTU zero-padded cookie request.
pub fn decode_cookie_request(datagram: &[u8]) -> Option<[u8; 8]> {
    if datagram.len() != MAX_DATAGRAM_BYTES
        || datagram[..4] != COOKIE_REQUEST_MAGIC
        || datagram[12..].iter().any(|&b| b != 0)
    {
        return None;
    }
    datagram[4..12].try_into().ok()
}

/// Encodes a 20-byte `XQR1` cookie reply.
pub fn encode_cookie_reply(echo: [u8; 8], cookie: [u8; 8]) -> [u8; COOKIE_REPLY_LEN] {
    let mut out = [0u8; COOKIE_REPLY_LEN];
    out[..4].copy_from_slice(&COOKIE_REPLY_MAGIC);
    out[4..12].copy_from_slice(&echo);
    out[12..].copy_from_slice(&cookie);
    out
}

/// Decodes `(echo, cookie)` from a 20-byte `XQR1` cookie reply.
pub fn decode_cookie_reply(datagram: &[u8]) -> Option<([u8; 8], [u8; 8])> {
    if datagram.len() != COOKIE_REPLY_LEN || datagram[..4] != COOKIE_REPLY_MAGIC {
        return None;
    }
    Some((
        datagram[4..12].try_into().ok()?,
        datagram[12..].try_into().ok()?,
    ))
}

/// Category of pre-authentication outbound datagram for amplification budgeting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreauthSend {
    RetryCookie,
    Handshake,
    RpcResponse,
}

/// Pure byte counter enforcing pre-authentication amplification bounds per source address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreauthByteCount {
    received: u64,
    sent: u64,
    zero_receive_cookie: bool,
}

impl PreauthByteCount {
    pub fn note_received(&mut self, nbytes: u64) {
        self.received = self.received.saturating_add(nbytes);
    }

    pub fn allow(&mut self, outgoing: u64, kind: PreauthSend) -> bool {
        if outgoing == 0 {
            return true;
        }
        if self.received == 0 {
            let first_cookie = kind == PreauthSend::RetryCookie
                && !self.zero_receive_cookie
                && outgoing < PREAUTH_ZERO_RECEIVE_COOKIE_MAX as u64;
            if !first_cookie {
                return false;
            }
            self.zero_receive_cookie = true;
            self.sent = self.sent.saturating_add(outgoing);
            return true;
        }
        let Some(sum) = self.sent.checked_add(outgoing) else {
            return false;
        };
        let factor = if kind == PreauthSend::RpcResponse && outgoing <= PREAUTH_TINY_RPC_PROBE_MAX {
            PREAUTH_TINY_RPC_PROBE_AMPLIFICATION
        } else {
            PREAUTH_AMPLIFICATION
        };
        let fits = match self.received.checked_mul(factor) {
            Some(limit) => sum <= limit,
            None => false,
        };
        if fits {
            self.sent = sum;
        }
        fits
    }
}

// ── Inbound Handshake Init ID ───────────────────────────────────────────────────────────────────

/// Domain tag for deduplicating retransmitted flight-1 `HandshakeInit` messages.
pub const INBOUND_HANDSHAKE_ID_DOMAIN: &str = "XCR.NET.INBOUND_HANDSHAKE_ID.V1";

/// Domain tag for deduplicating retransmitted flight-1 suite-agile [`HandshakeInitV4`] messages.
pub const INBOUND_HANDSHAKE_V4_ID: &str = "XCR.NET.INBOUND_HANDSHAKE_V4_ID.V1";

/// Pure deterministic identifier for a flight-1 [`HandshakeInit`] message.
pub fn inbound_handshake_init_id(init: &HandshakeInit) -> Hash32 {
    domain_hash(
        INBOUND_HANDSHAKE_ID_DOMAIN,
        &[
            init.network_id.as_bytes(),
            &init.ephemeral_pub,
            &init.kem_encapsulation_key,
        ],
    )
}

/// Pure deterministic identifier for a flight-1 suite-agile [`HandshakeInitV4`] message.
pub fn inbound_handshake_v4_id(init: &HandshakeInitV4) -> Hash32 {
    domain_hash(INBOUND_HANDSHAKE_V4_ID, &[&init.to_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    #[test]
    fn xq02_header_roundtrip_and_rejection() {
        let pkt = Xq02Header {
            connection_id: 0x0102_0304_0506_0708,
            packet_number: 42,
            frame: WireFrame {
                channel: ChannelTag::ShareDagGossip,
                payload: vec![1, 2, 3, 4, 5],
            },
        };
        let raw = pkt.encode();
        assert_eq!(&raw[0..4], &QUIC_UDP_MAGIC);
        assert_eq!(raw[4], FLAG_DATAGRAM_1RTT);
        assert_eq!(raw.len(), xq02_packet_len(5).unwrap());
        assert_eq!(packet_channel(&raw), Some(ChannelTag::ShareDagGossip));
        assert_eq!(Xq02Header::decode(&raw), Some(pkt));

        // Corrupt magic
        let mut bad_magic = raw.clone();
        bad_magic[3] = b'1';
        assert!(Xq02Header::decode(&bad_magic).is_none());

        // Retired packet flag
        let mut bad_flag = raw.clone();
        bad_flag[4] = 0x02;
        assert!(Xq02Header::decode(&bad_flag).is_none());

        // Truncated
        assert!(Xq02Header::decode(&raw[..XQ02_HEADER_LEN - 1]).is_none());
    }

    #[test]
    fn xqf2_and_xqf3_fragmentation_and_mac_verification() {
        let payload = vec![0xAB; 3_000];
        let cookies = FragmentCookies {
            echo: [1; 8],
            ret: [2; 8],
        };
        let frags = fragment_packet(99, cookies, &payload).unwrap();
        assert_eq!(frags.len(), 3);
        assert_eq!(
            datagrams_on_wire(payload.len()),
            frags.iter().map(|f| f.len() as u64).sum::<u64>()
        );
        for (i, frag) in frags.iter().enumerate() {
            assert_eq!(&frag[..4], &FRAG_MAGIC);
            let hdr = FragmentHeader::parse(frag).unwrap();
            assert_eq!(hdr.cookies, cookies);
            assert_eq!(hdr.index, i as u16);
            assert_eq!(fragment_message_id(frag), Some(99));
            let parsed = parse_fragment(frag).unwrap();
            assert!(!parsed.is_authenticated);
            assert_eq!(parsed.cookies, cookies);
            assert_eq!(parsed.message_id, 99);
            assert_eq!(parsed.index, i as u16);
            assert_eq!(parsed.count, 3);
            assert_eq!(parsed.is_last(), i == 2);
            let reencoded = encode_xqf2_fragment(
                parsed.cookies,
                parsed.message_id,
                parsed.index,
                parsed.count,
                parsed.chunk,
            )
            .unwrap();
            assert_eq!(reencoded, *frag);
        }

        // Tamper index >= count, count == 0, and oversized datagram (> MAX_DATAGRAM_BYTES):
        let mut zero_count = frags[0].clone();
        zero_count[30..32].copy_from_slice(&0u16.to_le_bytes());
        assert!(FragmentHeader::parse(&zero_count).is_none());

        let mut bad_index = frags[0].clone();
        bad_index[28..30].copy_from_slice(&3u16.to_le_bytes());
        assert!(FragmentHeader::parse(&bad_index).is_none());

        let mut oversized = frags[0].clone();
        oversized.resize(MAX_DATAGRAM_BYTES + 1, 0xCC);
        assert!(FragmentHeader::parse(&oversized).is_none());

        // XQF3 directional key derivation & MAC verification
        let secret = [0x55; 32];
        let (init_tx, init_rx) = derive_xqf3_directional_keys(&secret, true);
        let (resp_tx, resp_rx) = derive_xqf3_directional_keys(&secret, false);
        assert_eq!(init_tx, resp_rx);
        assert_eq!(init_rx, resp_tx);
        assert_ne!(init_tx, init_rx);
        assert_ne!(derive_xqf3_key(&secret), init_tx);

        let auth_frags = fragment_packet_authenticated(77, &init_tx, &payload).unwrap();
        assert_eq!(auth_frags.len(), 3);
        for (i, frag) in auth_frags.iter().enumerate() {
            assert_eq!(&frag[..4], &FRAG_AUTH_MAGIC);
            assert!(verify_authenticated_fragment(frag, &resp_rx));
            assert!(!verify_authenticated_fragment(frag, &resp_tx));
            let parsed = parse_fragment(frag).unwrap();
            assert!(parsed.is_authenticated);
            assert_eq!(parsed.message_id, 77);
            assert_eq!(parsed.index, i as u16);
            assert_eq!(parsed.count, 3);
            let reencoded = encode_xqf3_fragment(
                &init_tx,
                parsed.message_id,
                parsed.index,
                parsed.count,
                parsed.chunk,
            )
            .unwrap();
            assert_eq!(reencoded, *frag);
            let mut tampered = frag.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert!(!verify_authenticated_fragment(&tampered, &resp_rx));
        }

        // Invalid single-fragment / short non-last chunk rejected by parse_fragment & encoders.
        assert!(encode_xqf2_fragment(cookies, 1, 0, 1, &[1, 2, 3]).is_none());
        assert!(encode_xqf2_fragment(cookies, 1, 0, 2, &[1, 2, 3]).is_none());
        assert!(encode_xqf3_fragment(&init_tx, 1, 2, 2, &[1, 2, 3]).is_none());

        // Oversized packet rejected
        let err = fragment_packet(1, cookies, &vec![0u8; MAX_FRAGMENTED_XQ02_PACKET_BYTES + 1]);
        assert_eq!(
            err,
            Err(PacketTooLarge {
                len: MAX_FRAGMENTED_XQ02_PACKET_BYTES + 1,
                max: MAX_FRAGMENTED_XQ02_PACKET_BYTES,
            })
        );
    }

    #[test]
    fn max_payload_wire_frame_xq02_fragment_reassemble_roundtrip() {
        let mut payload = vec![0u8; MAX_FRAGMENTED_PACKET_BYTES];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xff) as u8;
        }
        let frame = WireFrame {
            channel: ChannelTag::P2pEncryptedMesh,
            payload,
        };
        let pkt = Xq02Header {
            connection_id: 0x1122_3344_5566_7788,
            packet_number: 99,
            frame,
        };
        let encoded = pkt.try_encode().expect("max 4 MiB WireFrame + Xq02Header");
        assert_eq!(encoded.len(), MAX_FRAGMENTED_XQ02_PACKET_BYTES);
        assert_eq!(encoded.len(), MAX_FRAGMENTED_PACKET_BYTES + 39);

        // XQF2 fragmentation -> parse_fragment -> reassemble -> Xq02Header::decode
        let cookies = FragmentCookies {
            echo: [0xaa; 8],
            ret: [0xbb; 8],
        };
        let frags_v2 = fragment_packet(500, cookies, &encoded)
            .expect("4 MiB + 39B Xq02Header must fragment under XQF2");
        assert_eq!(frags_v2.len(), MAX_FRAGMENTS);
        let mut rebuilt_v2 = Vec::with_capacity(encoded.len());
        for (i, d) in frags_v2.iter().enumerate() {
            assert!(d.len() <= MAX_DATAGRAM_BYTES);
            let parsed = parse_fragment(d).expect("valid XQF2 fragment");
            assert!(!parsed.is_authenticated);
            assert_eq!(parsed.index as usize, i);
            assert_eq!(parsed.count as usize, frags_v2.len());
            rebuilt_v2.extend_from_slice(parsed.chunk);
        }
        assert_eq!(rebuilt_v2, encoded);
        assert_eq!(Xq02Header::decode(&rebuilt_v2), Some(pkt.clone()));

        // XQF3 authenticated fragmentation -> verify MAC + parse_fragment -> reassemble -> Xq02Header::decode
        let (tx_key, rx_key) = derive_xqf3_directional_keys(&[0x77; 32], true);
        let (_, resp_rx) = derive_xqf3_directional_keys(&[0x77; 32], false);
        assert_eq!(tx_key, resp_rx);
        let _ = rx_key;
        let frags_v3 = fragment_packet_authenticated(501, &tx_key, &encoded)
            .expect("4 MiB + 39B Xq02Header must fragment under XQF3");
        assert_eq!(frags_v3.len(), MAX_FRAGMENTS);
        let mut rebuilt_v3 = Vec::with_capacity(encoded.len());
        for (i, d) in frags_v3.iter().enumerate() {
            assert!(d.len() <= MAX_DATAGRAM_BYTES);
            assert!(verify_authenticated_fragment(d, &resp_rx));
            let parsed = parse_fragment(d).expect("valid XQF3 fragment");
            assert!(parsed.is_authenticated);
            assert_eq!(parsed.index as usize, i);
            rebuilt_v3.extend_from_slice(parsed.chunk);
        }
        assert_eq!(rebuilt_v3, encoded);
        assert_eq!(Xq02Header::decode(&rebuilt_v3), Some(pkt));

        // 1 byte over `MAX_FRAGMENTED_PACKET_BYTES + 39` is strictly rejected by both paths.
        let mut over = encoded;
        over.push(0);
        assert_eq!(
            fragment_packet(502, cookies, &over),
            Err(PacketTooLarge {
                len: MAX_FRAGMENTED_XQ02_PACKET_BYTES + 1,
                max: MAX_FRAGMENTED_XQ02_PACKET_BYTES,
            })
        );
        assert_eq!(
            fragment_packet_authenticated(503, &tx_key, &over),
            Err(PacketTooLarge {
                len: MAX_FRAGMENTED_XQ02_PACKET_BYTES + 1,
                max: MAX_FRAGMENTED_XQ02_PACKET_BYTES,
            })
        );
    }

    #[test]
    fn frag_replay_window_tracks_4096_ids_and_handles_2500_id_gap() {
        let mut w = FragReplayWindow::default();
        assert!(!w.is_replayed(10));
        w.mark_completed(10);
        assert!(w.is_replayed(10));
        assert!(!w.is_replayed(11));

        // Gap of 2,500 concurrent IDs (e.g. ~2,060-fragment SLH-DSA-256s seal completing after
        // 2,500 smaller concurrent messages): out-of-order ID inside window is accepted once and
        // exact duplicates are rejected!
        w.mark_completed(2_510);
        assert!(w.is_replayed(2_510));
        assert!(w.is_replayed(10)); // previously marked, still tracked 2,500 behind highest
        assert!(!w.is_replayed(11)); // uncompleted ID 2,499 behind highest accepted cleanly!
        w.mark_completed(11);
        assert!(w.is_replayed(11)); // exact duplicate now rejected!

        // Boundary at 4,095 vs 4,096 behind highest.
        w.mark_completed(5_000);
        assert!(!w.is_replayed(5_000 - 4_095));
        w.mark_completed(5_000 - 4_095);
        assert!(w.is_replayed(5_000 - 4_095));
        assert!(w.is_replayed(5_000 - 4_096)); // strictly outside 4,096-ID window

        // Wrapping across u64::MAX works cleanly.
        let mut wrap = FragReplayWindow::default();
        wrap.mark_completed(u64::MAX - 10);
        wrap.mark_completed(2_490); // 2,501 ahead modulo 2^64
        assert!(wrap.is_replayed(u64::MAX - 10));
        assert!(!wrap.is_replayed(u64::MAX - 9));
        wrap.mark_completed(u64::MAX - 9);
        assert!(wrap.is_replayed(u64::MAX - 9));
    }

    #[test]
    fn cookie_wire_roundtrip_and_preauth_bounds() {
        let req = encode_cookie_request([7; 8]);
        assert_eq!(req.len(), MAX_DATAGRAM_BYTES);
        assert_eq!(decode_cookie_request(&req), Some([7; 8]));

        let mut non_zero_pad = req.clone();
        non_zero_pad[100] = 1;
        assert!(decode_cookie_request(&non_zero_pad).is_none());

        let rep = encode_cookie_reply([7; 8], [9; 8]);
        assert_eq!(rep.len(), COOKIE_REPLY_LEN);
        assert_eq!(decode_cookie_reply(&rep), Some(([7; 8], [9; 8])));

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 9400);
        let mapped = wire_peer_addr(true, addr);
        assert_eq!(canonical_peer_addr(mapped), addr);
        assert_eq!(
            compute_addr_cookie(&[0x33; 32], addr),
            compute_addr_cookie(&[0x33; 32], mapped)
        );

        let mut count = PreauthByteCount::default();
        assert!(count.allow(COOKIE_REPLY_LEN as u64, PreauthSend::RetryCookie));
        assert!(!count.allow(COOKIE_REPLY_LEN as u64, PreauthSend::RetryCookie));
        count.note_received(100);
        assert!(count.allow(280, PreauthSend::Handshake));
        assert!(!count.allow(1, PreauthSend::Handshake));
    }

    #[test]
    fn inbound_handshake_init_id_is_deterministic_and_domain_bound() {
        let alice = xcr_crypto::PeerIdentity::from_seed([0x11; 32]);
        let net_id = xcr_crypto::handshake_network_id("xcr-test", 1);
        let (_, init) = xcr_crypto::InitiatorHandshake::start(&alice, &net_id, &[0x22; 32]);
        let id1 = inbound_handshake_init_id(&init);
        let id2 = inbound_handshake_init_id(&init);
        assert_eq!(id1, id2);
        let expected = domain_hash(
            "XCR.NET.INBOUND_HANDSHAKE_ID.V1",
            &[
                init.network_id.as_bytes(),
                &init.ephemeral_pub,
                &init.kem_encapsulation_key,
            ],
        );
        assert_eq!(id1, expected);
    }

    #[test]
    fn inbound_handshake_v4_id_is_deterministic_and_domain_bound() {
        let alice = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
            [0x44; 32],
            xcr_crypto::SignatureScheme::SlhDsa256s,
        )
        .expect("SLH-DSA-256s identity");
        let net_id = xcr_crypto::handshake_network_id("xcr-test", 1);
        let (_, init_v4) = xcr_crypto::InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net_id,
            xcr_crypto::KemSuiteId::X25519MlKem1024Shake256,
            xcr_crypto::SUITE_MASK_V4_MLKEM1024_SLHDSA256S,
            &[0x55; 32],
        )
        .expect("start v4 handshake");
        let id1 = inbound_handshake_v4_id(&init_v4);
        let id2 = inbound_handshake_v4_id(&init_v4);
        assert_eq!(id1, id2);
        let expected = domain_hash(INBOUND_HANDSHAKE_V4_ID, &[&init_v4.to_bytes()]);
        assert_eq!(id1, expected);
    }
}
