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

//! Partially Signed Credits Transaction (`XPSBT`) binary TLV container (`U-01`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain partially-signed transaction container (no L1 consensus fork);
//!   existing magic, version, and TLV tags must stay compatible across signers (new tags are additive).
//!
//! ## Wire layout
//!
//! - `magic`: 5 bytes ([`XPSBT_MAGIC`] = `b"XPSBT"`)
//! - `version`: 1 byte ([`XPSBT_VERSION_V1`] = `1`)
//! - `entry_count`: canonical [`VarU64`] (`<= u32::MAX`)
//! - `entries`: `entry_count` TLV records, strictly ascending by `(tag, key)`:
//!   - `tag`: little-endian `u16`
//!   - `key_len`: canonical [`VarU64`] (`<= u32::MAX`), followed by `key_len` bytes
//!   - `value_len`: canonical [`VarU64`] (`<= u32::MAX`), followed by `value_len` bytes

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use crate::wire::{Codec, Raw, U8, U16, VarU64, WireError};

/// 5-byte container magic header.
pub const XPSBT_MAGIC: [u8; 5] = *b"XPSBT";

/// Supported XPSBT format version 1.
pub const XPSBT_VERSION_V1: u8 = 1;

const _: () = assert!(XPSBT_MAGIC.len() == 5);
const _: () = assert!(XPSBT_VERSION_V1 == 1);

/// Well-known tag: unsigned transaction payload.
pub const TAG_UNSIGNED_TX: u16 = 0x0001;
/// Well-known tag: partial signature entry.
pub const TAG_PARTIAL_SIG: u16 = 0x0002;
/// Well-known tag: Merkle inclusion witness.
pub const TAG_MERKLE_WITNESS: u16 = 0x0003;
/// Well-known tag: hierarchical key derivation path.
pub const TAG_DERIVATION_PATH: u16 = 0x0004;
/// Well-known tag: compact account reference.
pub const TAG_ACCOUNT_REF: u16 = 0x0005;
/// Well-known tag: public/auxiliary key bundle.
pub const TAG_KEY_BUNDLE: u16 = 0x0006;
/// Well-known tag: sponsored-fee paymaster voucher.
pub const TAG_PAYMASTER_VOUCHER: u16 = 0x0007;
/// Well-known tag: target shard routing hint.
pub const TAG_SHARD_HINT: u16 = 0x0008;

/// Minimum encoded size of a single TLV entry: `u16` tag + 1-byte `key_len` + 1-byte `value_len`.
const MIN_ENTRY_BYTES: usize = 2 + 1 + 1;

/// Cap on the initial `Vec::with_capacity` when decoding entries.
const MAX_INITIAL_CAPACITY: usize = 1024;

/// A single TLV entry inside an [`Xpsbt`] container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XpsbtEntry {
    /// Entry type tag.
    pub tag: u16,
    /// Optional subtype key (uniquely identifies entries sharing `tag`).
    pub key: Vec<u8>,
    /// Opaque entry value payload.
    pub value: Vec<u8>,
}

/// Canonical binary TLV container for partially signed XCR transactions.
///
/// # Examples
///
/// ```
/// use xcr_codec::xpsbt::{TAG_SHARD_HINT, TAG_UNSIGNED_TX, XPSBT_VERSION_V1, Xpsbt, XpsbtEntry};
///
/// let psbt = Xpsbt {
///     version: XPSBT_VERSION_V1,
///     entries: vec![
///         XpsbtEntry { tag: TAG_UNSIGNED_TX, key: vec![], value: vec![1, 2, 3] },
///         XpsbtEntry { tag: TAG_SHARD_HINT, key: vec![], value: vec![0, 0] },
///     ],
/// };
/// let wire = psbt.encode().unwrap();
/// assert_eq!(Xpsbt::decode(&wire, 16).unwrap(), psbt);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xpsbt {
    /// Container format version (currently [`XPSBT_VERSION_V1`]).
    pub version: u8,
    /// TLV entries, strictly sorted by `(tag, key)`.
    pub entries: Vec<XpsbtEntry>,
}

/// Error returned while decoding an [`Xpsbt`] container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XpsbtError {
    /// Input ended before the header, length prefix, or entry payload completed.
    Truncated,
    /// Leading 5 bytes did not match [`XPSBT_MAGIC`].
    InvalidMagic,
    /// Version byte was not supported (expected [`XPSBT_VERSION_V1`]).
    UnsupportedVersion(u8),
    /// A `VarU64` length prefix was non-canonical (overlong) or overflowed `u64`/`u32`.
    MalformedLength,
    /// Declared entry count exceeded the caller's `max_entries`.
    TooManyEntries { count: u64, max: usize },
    /// Two entries shared the same `(tag, key)`.
    DuplicateEntry { tag: u16 },
    /// Entries were not in strictly ascending `(tag, key)` order.
    NotStrictlySorted { tag: u16 },
    /// Unconsumed bytes remained after the declared entry count.
    TrailingBytes { count: usize },
}

impl fmt::Display for XpsbtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated XPSBT container"),
            Self::InvalidMagic => write!(f, "invalid XPSBT magic header"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported XPSBT version {v}"),
            Self::MalformedLength => write!(f, "malformed or out-of-range XPSBT length prefix"),
            Self::TooManyEntries { count, max } => {
                write!(f, "XPSBT entry count {count} exceeds maximum {max}")
            }
            Self::DuplicateEntry { tag } => {
                write!(f, "duplicate XPSBT entry for tag 0x{tag:04x}")
            }
            Self::NotStrictlySorted { tag } => {
                write!(
                    f,
                    "XPSBT entries are not strictly sorted by (tag, key) at tag 0x{tag:04x}"
                )
            }
            Self::TrailingBytes { count } => {
                write!(f, "XPSBT container has {count} trailing byte(s)")
            }
        }
    }
}

impl core::error::Error for XpsbtError {}

#[inline]
fn check_u32_len(len: usize) -> Result<u64, WireError> {
    let max = u32::MAX as usize;
    if len > max {
        Err(WireError::LengthOverflow { len, max })
    } else {
        Ok(len as u64)
    }
}

fn take_var_len(bytes: &[u8], pos: &mut usize) -> Result<u64, XpsbtError> {
    if *pos >= bytes.len() {
        return Err(XpsbtError::Truncated);
    }
    let val = VarU64.take(bytes, pos).ok_or_else(|| {
        // Distinguish truncated varint (all remaining bytes have continuation bit set) from
        // overlong or overflowing varint.
        if bytes.len() - *pos < 10 && bytes[*pos..].iter().all(|b| b & 0x80 != 0) {
            XpsbtError::Truncated
        } else {
            XpsbtError::MalformedLength
        }
    })?;
    Ok(val)
}

fn take_byte_vec(bytes: &[u8], pos: &mut usize) -> Result<Vec<u8>, XpsbtError> {
    let len_u64 = take_var_len(bytes, pos)?;
    if len_u64 > u64::from(u32::MAX) {
        return Err(XpsbtError::MalformedLength);
    }
    let len = usize::try_from(len_u64).map_err(|_| XpsbtError::MalformedLength)?;
    let end = pos.checked_add(len).ok_or(XpsbtError::Truncated)?;
    let slice = bytes.get(*pos..end).ok_or(XpsbtError::Truncated)?;
    *pos = end;
    Ok(slice.to_vec())
}

impl Xpsbt {
    /// Encodes the container in canonical binary form.
    ///
    /// Returns [`WireError::InvalidDiscriminant`] if `version != XPSBT_VERSION_V1`,
    /// [`WireError::NotStrictlySorted`] if `entries` are not strictly ascending by
    /// `(tag, key)` (including duplicates), or [`WireError::LengthOverflow`] if the entry count or
    /// any key/value length exceeds `u32::MAX`.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.version != XPSBT_VERSION_V1 {
            return Err(WireError::InvalidDiscriminant(self.version));
        }
        for pair in self.entries.windows(2) {
            let left = (pair[0].tag, pair[0].key.as_slice());
            let right = (pair[1].tag, pair[1].key.as_slice());
            if left >= right {
                return Err(WireError::NotStrictlySorted);
            }
        }

        let count = check_u32_len(self.entries.len())?;
        let mut total = XPSBT_MAGIC.len() + 1 + VarU64.len(&count);
        for entry in &self.entries {
            let klen = check_u32_len(entry.key.len())?;
            let vlen = check_u32_len(entry.value.len())?;
            total = total
                .saturating_add(2)
                .saturating_add(VarU64.len(&klen))
                .saturating_add(entry.key.len())
                .saturating_add(VarU64.len(&vlen))
                .saturating_add(entry.value.len());
        }

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&XPSBT_MAGIC);
        out.push(self.version);
        VarU64.put(&count, &mut out);
        for entry in &self.entries {
            let klen = entry.key.len() as u64;
            let vlen = entry.value.len() as u64;
            U16.put(&entry.tag, &mut out);
            VarU64.put(&klen, &mut out);
            out.extend_from_slice(&entry.key);
            VarU64.put(&vlen, &mut out);
            out.extend_from_slice(&entry.value);
        }
        Ok(out)
    }

    /// Decodes a canonical [`Xpsbt`] container, rejecting unknown versions, unsorted or duplicate
    /// `(tag, key)` pairs, trailing bytes, non-canonical varint lengths, and counts above
    /// `max_entries`.
    pub fn decode(bytes: &[u8], max_entries: usize) -> Result<Self, XpsbtError> {
        let mut pos = 0usize;
        let magic: [u8; 5] = Raw.take(bytes, &mut pos).ok_or(XpsbtError::Truncated)?;
        if magic != XPSBT_MAGIC {
            return Err(XpsbtError::InvalidMagic);
        }

        let version = U8.take(bytes, &mut pos).ok_or(XpsbtError::Truncated)?;
        if version != XPSBT_VERSION_V1 {
            return Err(XpsbtError::UnsupportedVersion(version));
        }

        let count_u64 = take_var_len(bytes, &mut pos)?;
        if count_u64 > max_entries as u64 {
            return Err(XpsbtError::TooManyEntries {
                count: count_u64,
                max: max_entries,
            });
        }
        if count_u64 > u64::from(u32::MAX) {
            return Err(XpsbtError::MalformedLength);
        }
        let count = usize::try_from(count_u64).map_err(|_| XpsbtError::MalformedLength)?;

        let remaining = bytes.len() - pos;
        if count > remaining / MIN_ENTRY_BYTES {
            return Err(XpsbtError::Truncated);
        }

        let mut entries: Vec<XpsbtEntry> = Vec::with_capacity(count.min(MAX_INITIAL_CAPACITY));
        for _ in 0..count {
            let tag = U16.take(bytes, &mut pos).ok_or(XpsbtError::Truncated)?;
            let key = take_byte_vec(bytes, &mut pos)?;
            let value = take_byte_vec(bytes, &mut pos)?;

            if let Some(prev) = entries.last() {
                match (prev.tag, prev.key.as_slice()).cmp(&(tag, key.as_slice())) {
                    Ordering::Less => {}
                    Ordering::Equal => return Err(XpsbtError::DuplicateEntry { tag }),
                    Ordering::Greater => return Err(XpsbtError::NotStrictlySorted { tag }),
                }
            }
            entries.push(XpsbtEntry { tag, key, value });
        }

        if pos != bytes.len() {
            return Err(XpsbtError::TrailingBytes {
                count: bytes.len() - pos,
            });
        }

        Ok(Self { version, entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(tag: u16, key: &[u8], value: &[u8]) -> XpsbtEntry {
        XpsbtEntry {
            tag,
            key: key.to_vec(),
            value: value.to_vec(),
        }
    }

    #[test]
    fn roundtrip_empty_and_well_known_tags() {
        let empty = Xpsbt {
            version: XPSBT_VERSION_V1,
            entries: vec![],
        };
        let enc = empty.encode().unwrap();
        assert_eq!(enc, b"XPSBT\x01\x00");
        assert_eq!(Xpsbt::decode(&enc, 0), Ok(empty));

        let full = Xpsbt {
            version: XPSBT_VERSION_V1,
            entries: vec![
                entry(TAG_UNSIGNED_TX, &[], &[1, 2, 3]),
                entry(TAG_PARTIAL_SIG, &[0x00], &[0xAA; 4]),
                entry(TAG_PARTIAL_SIG, &[0x01], &[0xBB; 4]),
                entry(TAG_MERKLE_WITNESS, b"leaf0", &[9]),
                entry(TAG_DERIVATION_PATH, b"m/44'", &[44]),
                entry(TAG_ACCOUNT_REF, &[], &[0x00, 0x05]),
                entry(TAG_KEY_BUNDLE, &[], &[0x10]),
                entry(TAG_PAYMASTER_VOUCHER, &[], &[0x20]),
                entry(TAG_SHARD_HINT, &[], &[0x03]),
            ],
        };
        let enc = full.encode().unwrap();
        assert_eq!(Xpsbt::decode(&enc, 9), Ok(full.clone()));
        assert_eq!(
            Xpsbt::decode(&enc, 8),
            Err(XpsbtError::TooManyEntries { count: 9, max: 8 })
        );

        // Every truncation fails.
        for cut in 0..enc.len() {
            assert_eq!(
                Xpsbt::decode(&enc[..cut], 16),
                Err(XpsbtError::Truncated),
                "cut at {cut} must fail"
            );
        }

        // Trailing byte fails.
        let mut extra = enc;
        extra.push(0x00);
        assert_eq!(
            Xpsbt::decode(&extra, 16),
            Err(XpsbtError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn rejects_unsorted_and_duplicate_entries() {
        let dup = Xpsbt {
            version: XPSBT_VERSION_V1,
            entries: vec![
                entry(TAG_PARTIAL_SIG, b"k", &[1]),
                entry(TAG_PARTIAL_SIG, b"k", &[2]),
            ],
        };
        assert_eq!(dup.encode(), Err(WireError::NotStrictlySorted));

        let unsorted_tag = Xpsbt {
            version: XPSBT_VERSION_V1,
            entries: vec![
                entry(TAG_PARTIAL_SIG, &[], &[1]),
                entry(TAG_UNSIGNED_TX, &[], &[2]),
            ],
        };
        assert_eq!(unsorted_tag.encode(), Err(WireError::NotStrictlySorted));

        let unsorted_key = Xpsbt {
            version: XPSBT_VERSION_V1,
            entries: vec![
                entry(TAG_PARTIAL_SIG, b"b", &[1]),
                entry(TAG_PARTIAL_SIG, b"a", &[2]),
            ],
        };
        assert_eq!(unsorted_key.encode(), Err(WireError::NotStrictlySorted));

        // Hand-crafted duplicate on wire.
        let wire_dup = [
            b'X', b'P', b'S', b'B', b'T', 1, 2, // magic, v1, count=2
            2, 0, 1, b'k', 0, // tag=2, key="k", val=""
            2, 0, 1, b'k', 1, 9, // tag=2, key="k", val=[9]
        ];
        assert_eq!(
            Xpsbt::decode(&wire_dup, 8),
            Err(XpsbtError::DuplicateEntry { tag: 2 })
        );

        // Hand-crafted unsorted on wire.
        let wire_unsorted = [
            b'X', b'P', b'S', b'B', b'T', 1, 2, // magic, v1, count=2
            2, 0, 0, 0, // tag=2
            1, 0, 0, 0, // tag=1
        ];
        assert_eq!(
            Xpsbt::decode(&wire_unsorted, 8),
            Err(XpsbtError::NotStrictlySorted { tag: 1 })
        );
    }

    #[test]
    fn rejects_bad_magic_version_overlong_and_impossible_count() {
        assert_eq!(
            Xpsbt::decode(b"XPSB?\x01\x00", 8),
            Err(XpsbtError::InvalidMagic)
        );
        assert_eq!(
            Xpsbt::decode(b"XPSBT\x02\x00", 8),
            Err(XpsbtError::UnsupportedVersion(2))
        );
        assert_eq!(
            Xpsbt::decode(b"XPSBT\x00\x00", 8),
            Err(XpsbtError::UnsupportedVersion(0))
        );

        // Overlong varint for count (0 encoded as 0x80 0x00).
        assert_eq!(
            Xpsbt::decode(b"XPSBT\x01\x80\x00", 8),
            Err(XpsbtError::MalformedLength)
        );

        // Huge claimed entry count with empty body rejected before allocating.
        let mut bomb = b"XPSBT\x01".to_vec();
        VarU64.put(&1_000_000_000, &mut bomb);
        assert_eq!(Xpsbt::decode(&bomb, usize::MAX), Err(XpsbtError::Truncated));

        // Count > u32::MAX with usize::MAX allowed.
        let mut over_u32 = b"XPSBT\x01".to_vec();
        VarU64.put(&(u64::from(u32::MAX) + 1), &mut over_u32);
        assert_eq!(
            Xpsbt::decode(&over_u32, usize::MAX),
            Err(XpsbtError::MalformedLength)
        );
    }
}
