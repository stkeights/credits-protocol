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

//! The `XCR1` frame every packet's payload travels in, and the relay receipt that credits an
//! edge node for carrying them.

use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_crypto::{Sha256, sha256};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

/// 4-byte wire protocol magic (`"XCR1"`).
pub const WIRE_MAGIC: [u8; 4] = *b"XCR1";

/// Minimum supported wire version for envelope negotiation.
pub const MIN_WIRE_VERSION: u8 = 1;

/// Maximum supported wire version for envelope negotiation.
pub const MAX_WIRE_VERSION: u8 = 2;

/// Protocol wire version emitted by encoders.
pub const WIRE_VERSION: u8 = MAX_WIRE_VERSION;

/// Fixed envelope overhead of one `XCR1` [`WireFrame`]: 4-byte magic + 1-byte version +
/// 1-byte channel + 4-byte payload length + 8-byte checksum = `18` bytes.
pub const WIRE_FRAME_OVERHEAD_BYTES: usize = 18;

/// Multiplexed QUIC stream message categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelTag {
    ShareDagGossip = 1,
    FastPathRequest = 2,
    FastPathVote = 3,
    FinalityCertificate = 4,
    BftDagVertex = 5,
    ClientRpcRequest = 6,
    ClientRpcResponse = 7,
    P2pHandshake = 8,
    P2pEncryptedMesh = 9,
}

const _: () = assert!(core::mem::size_of::<ChannelTag>() == 1);

impl ChannelTag {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ShareDagGossip),
            2 => Some(Self::FastPathRequest),
            3 => Some(Self::FastPathVote),
            4 => Some(Self::FinalityCertificate),
            5 => Some(Self::BftDagVertex),
            6 => Some(Self::ClientRpcRequest),
            7 => Some(Self::ClientRpcResponse),
            8 => Some(Self::P2pHandshake),
            9 => Some(Self::P2pEncryptedMesh),
            _ => None,
        }
    }
}

/// Checksummed / integrity-checked binary wire packet (`XCR1` + version + channel + length +
/// payload + 8-byte SHA-256 checksum; transport authentication is provided at the Noise/QUIC layer).
///
/// # Examples
///
/// ```
/// use xcr_wire_protocol::{ChannelTag, WireFrame};
///
/// let frame = WireFrame {
///     channel: ChannelTag::ClientRpcRequest,
///     payload: b"ping".to_vec(),
/// };
/// let wire = frame.try_encode().unwrap();
/// assert_eq!(WireFrame::decode(&wire), Some(frame));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub channel: ChannelTag,
    pub payload: Vec<u8>,
}

impl WireFrame {
    /// Checked encoder returning [`WireError`] when `payload` exceeds
    /// [`crate::MAX_FRAGMENTED_PACKET_BYTES`] or `u32::MAX`. Leaves `out` unchanged on error.
    pub fn try_encode_raw_into(
        channel: ChannelTag,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        let max = crate::MAX_FRAGMENTED_PACKET_BYTES.min(u32::MAX as usize);
        if payload.len() > max {
            return Err(WireError::LengthOverflow {
                len: payload.len(),
                max,
            });
        }
        let len_u32 = u32::try_from(payload.len()).map_err(|_| WireError::LengthOverflow {
            len: payload.len(),
            max: u32::MAX as usize,
        })?;
        let start = out.len();
        out.reserve(18 + payload.len());
        out.extend_from_slice(&WIRE_MAGIC);
        out.push(WIRE_VERSION);
        out.push(channel as u8);
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(payload);
        // 8-byte SHA-256 integrity checksum (not a cryptographic MAC).
        let checksum = sha256(&out[start..]);
        out.extend_from_slice(&checksum[..8]);
        Ok(())
    }

    /// Non-panicking raw encoder appending a framed packet to `out`.
    ///
    /// Prefer [`Self::try_encode_raw_into`] in production code so payloads exceeding
    /// [`crate::MAX_FRAGMENTED_PACKET_BYTES`] fail explicitly with [`WireError::LengthOverflow`];
    /// frames emitted with an oversized payload are strictly rejected by [`Self::decode`].
    pub fn encode_raw_into(channel: ChannelTag, payload: &[u8], out: &mut Vec<u8>) {
        let len = payload.len().min(u32::MAX as usize);
        let len_u32 = len as u32;
        let start = out.len();
        out.reserve(18usize.saturating_add(len));
        out.extend_from_slice(&WIRE_MAGIC);
        out.push(WIRE_VERSION);
        out.push(channel as u8);
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&payload[..len]);
        let checksum = sha256(&out[start..]);
        out.extend_from_slice(&checksum[..8]);
    }

    /// Fallible encoder returning [`WireError`] when `self.payload` exceeds
    /// [`crate::MAX_FRAGMENTED_PACKET_BYTES`] or `u32::MAX`.
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        let mut buf = Vec::with_capacity(18usize.saturating_add(self.payload.len()));
        Self::try_encode_raw_into(self.channel, &self.payload, &mut buf)?;
        Ok(buf)
    }

    /// Non-panicking convenience encoder; prefer [`Self::try_encode`] so oversized payloads fail
    /// explicitly with [`WireError::LengthOverflow`].
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(18usize.saturating_add(self.payload.len()));
        Self::encode_raw_into(self.channel, &self.payload, &mut buf);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 18
            || bytes[0..4] != WIRE_MAGIC
            || !(MIN_WIRE_VERSION..=MAX_WIRE_VERSION).contains(&bytes[4])
        {
            return None;
        }
        let channel = ChannelTag::from_u8(bytes[5])?;
        let payload_len =
            usize::try_from(u32::from_le_bytes(bytes[6..10].try_into().ok()?)).ok()?;
        if payload_len > crate::MAX_FRAGMENTED_PACKET_BYTES {
            return None;
        }
        // Checked: on a 32-bit target a declared length near `u32::MAX` would overflow.
        if Some(bytes.len()) != payload_len.checked_add(10 + 8) {
            return None;
        }
        let body = &bytes[..10 + payload_len];
        let expected_tag = sha256(body);
        if bytes[10 + payload_len..] != expected_tag[..8] {
            return None;
        }
        Some(Self {
            channel,
            payload: bytes[10..10 + payload_len].to_vec(),
        })
    }
}

/// Cryptographic receipt crediting an edge node for low-latency packet relay during an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayReceipt {
    pub epoch: EpochId,
    pub relay_node: Address,
    pub relayed_packets: u32,
    pub receipt_root: Hash32,
}

impl RelayReceipt {
    /// Computes the exact `chain_domain_hash("XCR.NET.RELAY_RECEIPT.V2", chain, &[epoch,
    /// relay_node, concat(packet_hashes)])` digest in streaming `O(1)` memory without allocating
    /// an intermediate `32 * N` buffer.
    fn streaming_receipt_root(
        chain: &ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        packet_hashes: &[Hash32],
    ) -> Hash32 {
        const DOMAIN: &str = "XCR.NET.RELAY_RECEIPT.V2";
        const _: () = assert!(DOMAIN.len() <= u32::MAX as usize);
        let mut hasher = Sha256::new();
        let domain_len = u32::try_from(DOMAIN.len()).unwrap_or(u32::MAX);
        hasher.update(&domain_len.to_le_bytes());
        hasher.update(DOMAIN.as_bytes());
        // 2 ChainDomain parts + 3 payload parts (`epoch`, `relay_node`, `concat(packet_hashes)`).
        hasher.update(&5u32.to_le_bytes());
        for part in [
            chain.chain_id.as_bytes(),
            chain.genesis_hash.as_bytes(),
            &epoch.0.to_le_bytes(),
            relay_node.as_bytes(),
        ] {
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        let raw_len = (packet_hashes.len() as u64).saturating_mul(32);
        hasher.update(&raw_len.to_le_bytes());
        for h in packet_hashes {
            hasher.update(h.as_bytes());
        }
        Hash32(hasher.finalize())
    }

    /// Fallible chain-domain-bound relay receipt constructor (`XCR.NET.RELAY_RECEIPT.V2`),
    /// returning [`WireError::LengthOverflow`] instead of panicking if `packet_hashes.len()`
    /// exceeds `u32::MAX` (`MD-10`).
    pub fn try_new_in_domain(
        chain: &ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        packet_hashes: &[Hash32],
    ) -> Result<Self, WireError> {
        let relayed_packets =
            u32::try_from(packet_hashes.len()).map_err(|_| WireError::LengthOverflow {
                len: packet_hashes.len(),
                max: u32::MAX as usize,
            })?;
        let receipt_root = Self::streaming_receipt_root(chain, epoch, relay_node, packet_hashes);
        Ok(Self {
            epoch,
            relay_node,
            relayed_packets,
            receipt_root,
        })
    }

    /// Creates a chain-domain-bound relay receipt (`XCR.NET.RELAY_RECEIPT.V2`).
    ///
    /// Prefer [`Self::try_new_in_domain`] in production code so inputs exceeding `u32::MAX`
    /// packets return [`WireError::LengthOverflow`] explicitly.
    pub fn new_in_domain(
        chain: &ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        packet_hashes: &[Hash32],
    ) -> Self {
        let count = packet_hashes.len().min(u32::MAX as usize);
        let slice = &packet_hashes[..count];
        let receipt_root = Self::streaming_receipt_root(chain, epoch, relay_node, slice);
        Self {
            epoch,
            relay_node,
            relayed_packets: count as u32,
            receipt_root,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_crypto::chain_domain_hash;

    #[test]
    fn wire_frame_roundtrip_and_corruption_detection() {
        let frame = WireFrame {
            channel: ChannelTag::FastPathRequest,
            payload: b"xcr-1rtt-payload".to_vec(),
        };
        let mut raw = frame.try_encode().expect("valid wire frame encodes");
        assert_eq!(raw, frame.encode());
        assert_eq!(WireFrame::decode(&raw).unwrap(), frame);

        // Flip 1 bit in payload: checksum must reject!
        raw[12] ^= 0x01;
        assert!(WireFrame::decode(&raw).is_none());
    }

    #[test]
    fn md10_wire_frame_and_relay_receipt_fallible_encoders_never_panic() {
        let huge = vec![0xab; crate::MAX_FRAGMENTED_PACKET_BYTES + 1];
        let mut out = vec![0x99; 4];
        assert_eq!(
            WireFrame::try_encode_raw_into(ChannelTag::P2pEncryptedMesh, &huge, &mut out),
            Err(WireError::LengthOverflow {
                len: huge.len(),
                max: crate::MAX_FRAGMENTED_PACKET_BYTES,
            })
        );
        // Output buffer stays untouched on error.
        assert_eq!(out, vec![0x99; 4]);

        let oversized_frame = WireFrame {
            channel: ChannelTag::P2pEncryptedMesh,
            payload: huge,
        };
        assert!(oversized_frame.try_encode().is_err());
        // Even legacy `encode()` never panics, and `decode()` strictly rejects the oversized frame.
        let oversized_bytes = oversized_frame.encode();
        assert!(WireFrame::decode(&oversized_bytes).is_none());

        // `RelayReceipt::try_new_in_domain` matches `chain_domain_hash` bit-for-bit.
        let chain = ChainDomain::new("xcr-mainnet-2027", Hash32([0x42; 32]));
        let relay = Address([0x11; 32]);
        let packets = [Hash32([0xaa; 32]), Hash32([0xbb; 32]), Hash32([0xcc; 32])];
        let receipt = RelayReceipt::try_new_in_domain(&chain, EpochId(99), relay, &packets)
            .expect("valid relay receipt");
        assert_eq!(receipt.relayed_packets, 3);
        let mut raw = Vec::new();
        for h in &packets {
            raw.extend_from_slice(h.as_bytes());
        }
        let expected_root = chain_domain_hash(
            "XCR.NET.RELAY_RECEIPT.V2",
            &chain,
            &[&99u64.to_le_bytes(), relay.as_bytes(), &raw],
        );
        assert_eq!(receipt.receipt_root, expected_root);
        assert_eq!(
            receipt,
            RelayReceipt::new_in_domain(&chain, EpochId(99), relay, &packets)
        );
    }
}
