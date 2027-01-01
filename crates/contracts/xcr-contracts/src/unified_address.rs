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

// Frozen. A change here breaks the network.
//! Bech32m TLV Unified Address encoding (`P-03` / `U-04`, `xcr1u...`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain unified address format (no L1 consensus fork); existing
//!   receiver tags (`0x01..=0x04`) and canonical ordering must remain stable across wallets and exchanges.
//!
//! A unified address carries one or more typed receivers in strictly ascending tag order
//! (`0x01..=0x04`) with no duplicate tags, encoded as canonical lowercase BIP-350 Bech32m
//! prefixed by the 5-bit type marker `'u'` (value `28`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::bech32m::{
    Bech32Error, MAX_HRP_LEN, convert_bits, decode_bech32m_u5, encode_bech32m_u5,
};
use xcr_codec::wire::{Codec, VarU64};
use xcr_primitives::ShardId;

/// Default mainnet human-readable part for unified addresses (`xcr1u...`).
pub const UNIFIED_HRP_MAINNET: &str = "xcr";

/// 5-bit Bech32m character `'u'` (index `28` in `qpzry9x8gf2tvdw0s3jn54khce6mua7l`), ensuring
/// every encoded unified address begins with `<hrp>1u...`.
pub const UNIFIED_TYPE_MARKER_U5: u8 = 28;

/// TLV tag for [`ReceiverItem::Transparent`] (exact 32 bytes).
pub const TAG_TRANSPARENT: u8 = 0x01;
/// TLV tag for [`ReceiverItem::Stealth`] (non-empty stealth meta-address payload).
pub const TAG_STEALTH: u8 = 0x02;
/// TLV tag for [`ReceiverItem::Shielded`] (non-empty shielded receiver payload).
pub const TAG_SHIELDED: u8 = 0x03;
/// TLV tag for [`ReceiverItem::ShardHint`] (exact 2-byte little-endian [`ShardId`]).
pub const TAG_SHARD_HINT: u8 = 0x04;

/// Maximum byte length of a single variable-length TLV receiver payload.
///
/// Accommodates a full ML-KEM-768 stealth meta-address ([`xcr_crypto::STEALTH_META_ADDRESS_BYTES`]
/// = `1_280` bytes) and post-quantum shielded receivers while bounding the worst-case Bech32m
/// length to [`MAX_UNIFIED_ADDRESS_CHARS`].
pub const MAX_RECEIVER_VALUE_BYTES: usize = 1_536;

/// Maximum TLV byte length across all four canonical tags (`0x01..=0x04`) at max payload size:
/// `Transparent (1+1+32) + Stealth (1+2+1536) + Shielded (1+2+1536) + ShardHint (1+1+2) = 3_116`.
pub const MAX_UNIFIED_TLV_BYTES: usize = 34 + (3 + MAX_RECEIVER_VALUE_BYTES) * 2 + 4;

/// Maximum Bech32m character length for a canonical unified address, aligned with
/// [`MAX_UNIFIED_TLV_BYTES`] and BIP-350 [`MAX_HRP_LEN`] so every valid max-size unified address
/// encodes and decodes cleanly.
pub const MAX_UNIFIED_ADDRESS_CHARS: usize =
    MAX_HRP_LEN + 1 + 1 + (MAX_UNIFIED_TLV_BYTES * 8).div_ceil(5) + 6;

/// One receiver entry inside a Bech32m TLV unified address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiverItem {
    /// Standard 32-byte transparent account address (`tag = 0x01`).
    Transparent([u8; 32]),
    /// Post-quantum stealth meta-address bytes (`tag = 0x02`).
    Stealth(Vec<u8>),
    /// Shielded pool receiver bytes (`tag = 0x03`).
    Shielded(Vec<u8>),
    /// Preferred destination execution shard hint (`tag = 0x04`).
    ShardHint(ShardId),
}

impl ReceiverItem {
    /// Canonical TLV discriminant tag (`0x01..=0x04`).
    #[inline]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Transparent(_) => TAG_TRANSPARENT,
            Self::Stealth(_) => TAG_STEALTH,
            Self::Shielded(_) => TAG_SHIELDED,
            Self::ShardHint(_) => TAG_SHARD_HINT,
        }
    }
}

/// Error returned when encoding or decoding a unified address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiedAddressError {
    Bech32(Bech32Error),
    EmptyReceivers,
    MissingTypeMarker,
    UnknownTag(u8),
    NonCanonicalTagOrder,
    InvalidItemLength { tag: u8, len: usize },
    Truncated,
}

impl From<Bech32Error> for UnifiedAddressError {
    fn from(err: Bech32Error) -> Self {
        Self::Bech32(err)
    }
}

impl fmt::Display for UnifiedAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bech32(e) => write!(f, "{e}"),
            Self::EmptyReceivers => {
                f.write_str("unified address must contain at least one receiver")
            }
            Self::MissingTypeMarker => f.write_str("unified address missing 'u' type marker"),
            Self::UnknownTag(t) => write!(f, "unknown unified address receiver tag 0x{t:02x}"),
            Self::NonCanonicalTagOrder => {
                f.write_str("unified address receiver tags must be strictly ascending and unique")
            }
            Self::InvalidItemLength { tag, len } => {
                write!(
                    f,
                    "invalid receiver payload length {len} for tag 0x{tag:02x}"
                )
            }
            Self::Truncated => f.write_str("truncated unified address TLV payload"),
        }
    }
}

impl core::error::Error for UnifiedAddressError {}

/// Encodes `receivers` into a canonical lowercase Bech32m unified address (`<hrp>1u...`).
///
/// Rejects uppercase characters in `hrp`, empty `receivers`, unsorted or duplicate tags, and
/// empty or oversize variable-length payloads.
pub fn encode_unified(
    hrp: &str,
    receivers: &[ReceiverItem],
) -> Result<String, UnifiedAddressError> {
    if hrp.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(UnifiedAddressError::Bech32(Bech32Error::NonCanonicalCase));
    }
    if receivers.is_empty() {
        return Err(UnifiedAddressError::EmptyReceivers);
    }
    let mut tlv = Vec::with_capacity(64);
    let mut prev_tag: Option<u8> = None;
    for item in receivers {
        let tag = item.tag();
        if let Some(prev) = prev_tag
            && tag <= prev
        {
            return Err(UnifiedAddressError::NonCanonicalTagOrder);
        }
        prev_tag = Some(tag);
        match item {
            ReceiverItem::Transparent(bytes) => {
                tlv.push(tag);
                VarU64.put(&32u64, &mut tlv);
                tlv.extend_from_slice(bytes);
            }
            ReceiverItem::Stealth(bytes) | ReceiverItem::Shielded(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_RECEIVER_VALUE_BYTES {
                    return Err(UnifiedAddressError::InvalidItemLength {
                        tag,
                        len: bytes.len(),
                    });
                }
                tlv.push(tag);
                VarU64.put(&(bytes.len() as u64), &mut tlv);
                tlv.extend_from_slice(bytes);
            }
            ReceiverItem::ShardHint(shard) => {
                tlv.push(tag);
                VarU64.put(&2u64, &mut tlv);
                tlv.extend_from_slice(&shard.to_le_bytes());
            }
        }
    }
    if !receivers
        .iter()
        .any(|item| !matches!(item, ReceiverItem::ShardHint(_)))
    {
        return Err(UnifiedAddressError::EmptyReceivers);
    }
    let payload_u5 = convert_bits(&tlv, 8, 5, true)?;
    let mut data_u5 = Vec::with_capacity(1 + payload_u5.len());
    data_u5.push(UNIFIED_TYPE_MARKER_U5);
    data_u5.extend_from_slice(&payload_u5);
    Ok(encode_bech32m_u5(hrp, &data_u5, MAX_UNIFIED_ADDRESS_CHARS)?)
}

/// Decodes a canonical lowercase Bech32m unified address into `(hrp, receivers)`.
///
/// Strictly rejects uppercase characters, legacy Bech32 checksums, missing `'u'` marker, unknown
/// tags, unsorted or duplicate tags, invalid item lengths, and truncated TLV streams.
pub fn decode_unified(s: &str) -> Result<(String, Vec<ReceiverItem>), UnifiedAddressError> {
    let (hrp, data_u5) = decode_bech32m_u5(s, MAX_UNIFIED_ADDRESS_CHARS, true)?;
    let (&marker, rest_u5) = data_u5
        .split_first()
        .ok_or(UnifiedAddressError::MissingTypeMarker)?;
    if marker != UNIFIED_TYPE_MARKER_U5 {
        return Err(UnifiedAddressError::MissingTypeMarker);
    }
    let tlv = convert_bits(rest_u5, 5, 8, false)?;
    let mut pos = 0usize;
    let mut prev_tag: Option<u8> = None;
    let mut items = Vec::with_capacity(4);
    while pos < tlv.len() {
        let tag = *tlv.get(pos).ok_or(UnifiedAddressError::Truncated)?;
        pos += 1;
        if let Some(prev) = prev_tag
            && tag <= prev
        {
            return Err(UnifiedAddressError::NonCanonicalTagOrder);
        }
        prev_tag = Some(tag);
        let len_u64 = VarU64
            .take(&tlv, &mut pos)
            .ok_or(UnifiedAddressError::Truncated)?;
        let len = usize::try_from(len_u64).map_err(|_| UnifiedAddressError::Truncated)?;
        if len > MAX_RECEIVER_VALUE_BYTES {
            return Err(UnifiedAddressError::InvalidItemLength { tag, len });
        }
        let end = pos.checked_add(len).ok_or(UnifiedAddressError::Truncated)?;
        let value = tlv.get(pos..end).ok_or(UnifiedAddressError::Truncated)?;
        pos = end;
        let item = match tag {
            TAG_TRANSPARENT => {
                let arr: [u8; 32] = value
                    .try_into()
                    .map_err(|_| UnifiedAddressError::InvalidItemLength { tag, len })?;
                ReceiverItem::Transparent(arr)
            }
            TAG_STEALTH => {
                if value.is_empty() {
                    return Err(UnifiedAddressError::InvalidItemLength { tag, len });
                }
                ReceiverItem::Stealth(value.to_vec())
            }
            TAG_SHIELDED => {
                if value.is_empty() {
                    return Err(UnifiedAddressError::InvalidItemLength { tag, len });
                }
                ReceiverItem::Shielded(value.to_vec())
            }
            TAG_SHARD_HINT => {
                let arr: [u8; 2] = value
                    .try_into()
                    .map_err(|_| UnifiedAddressError::InvalidItemLength { tag, len })?;
                ReceiverItem::ShardHint(ShardId::from_le_bytes(arr))
            }
            _ => return Err(UnifiedAddressError::UnknownTag(tag)),
        };
        items.push(item);
    }
    if !items
        .iter()
        .any(|item| !matches!(item, ReceiverItem::ShardHint(_)))
    {
        return Err(UnifiedAddressError::EmptyReceivers);
    }
    Ok((hrp, items))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_address_roundtrip_starts_with_xcr1u_and_enforces_canon() {
        let items = vec![
            ReceiverItem::Transparent([0x11; 32]),
            ReceiverItem::Stealth(vec![0x22; 48]),
            ReceiverItem::Shielded(vec![0x33; 32]),
            ReceiverItem::ShardHint(7),
        ];
        let encoded = encode_unified("xcr", &items).unwrap();
        assert!(encoded.starts_with("xcr1u"), "got {encoded}");
        let (hrp, decoded) = decode_unified(&encoded).unwrap();
        assert_eq!(hrp, "xcr");
        assert_eq!(decoded, items);

        // Strict lowercase required.
        assert_eq!(
            decode_unified(&encoded.to_ascii_uppercase()),
            Err(UnifiedAddressError::Bech32(Bech32Error::NonCanonicalCase))
        );
        assert_eq!(
            encode_unified("XCR", &items),
            Err(UnifiedAddressError::Bech32(Bech32Error::NonCanonicalCase))
        );

        // Unsorted and duplicate tags rejected.
        assert_eq!(
            encode_unified(
                "xcr",
                &[
                    ReceiverItem::ShardHint(1),
                    ReceiverItem::Transparent([0; 32])
                ]
            ),
            Err(UnifiedAddressError::NonCanonicalTagOrder)
        );
        assert_eq!(
            encode_unified(
                "xcr",
                &[ReceiverItem::ShardHint(1), ReceiverItem::ShardHint(2)]
            ),
            Err(UnifiedAddressError::NonCanonicalTagOrder)
        );
        assert_eq!(
            encode_unified("xcr", &[]),
            Err(UnifiedAddressError::EmptyReceivers)
        );
    }

    #[test]
    fn max_size_unified_address_always_encodes_and_decodes_cleanly() {
        const { assert!(MAX_RECEIVER_VALUE_BYTES >= xcr_crypto::STEALTH_META_ADDRESS_BYTES) };
        let items = vec![
            ReceiverItem::Transparent([0x11; 32]),
            ReceiverItem::Stealth(vec![0x22; MAX_RECEIVER_VALUE_BYTES]),
            ReceiverItem::Shielded(vec![0x33; MAX_RECEIVER_VALUE_BYTES]),
            ReceiverItem::ShardHint(u16::MAX),
        ];
        // Mainnet HRP ("xcr") and worst-case BIP-350 83-char HRP both round-trip cleanly.
        for hrp in ["xcr".to_owned(), "x".repeat(MAX_HRP_LEN)] {
            let encoded = encode_unified(&hrp, &items).expect("max-size unified address encodes");
            assert!(encoded.len() <= MAX_UNIFIED_ADDRESS_CHARS);
            let (dec_hrp, decoded) = decode_unified(&encoded).expect("max-size decodes");
            assert_eq!(dec_hrp, hrp);
            assert_eq!(decoded, items);
        }
        // Payload 1 byte over MAX_RECEIVER_VALUE_BYTES is rejected.
        assert_eq!(
            encode_unified(
                "xcr",
                &[ReceiverItem::Stealth(vec![
                    0x44;
                    MAX_RECEIVER_VALUE_BYTES + 1
                ])]
            ),
            Err(UnifiedAddressError::InvalidItemLength {
                tag: TAG_STEALTH,
                len: MAX_RECEIVER_VALUE_BYTES + 1,
            })
        );
    }
}
