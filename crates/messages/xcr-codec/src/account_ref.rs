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

//! Compact canonical account references (`T-01`).
//!
//! Encodes either a short canonical ledger index (`0x00` + [`VarU64`], 2–11 bytes; 2–6 bytes for
//! indices below `2^35`) or a full 32-byte account hash (`0x01` + 32 raw bytes, 33 bytes).

#![forbid(unsafe_code)]

use crate::wire::{Codec, Raw, SampleMode, Sampler, U8, VarU64};
use alloc::vec::Vec;

/// Discriminant tag for [`AccountRef::Index`].
pub const TAG_INDEX: u8 = 0x00;

/// Discriminant tag for [`AccountRef::Hash32`].
pub const TAG_HASH32: u8 = 0x01;

const _: () = assert!(TAG_INDEX == 0x00);
const _: () = assert!(TAG_HASH32 == 0x01);

/// Reference to an account by compact index or full 32-byte digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccountRef {
    /// Dense ledger account index.
    Index(u64),
    /// Full 32-byte account hash/address.
    Hash32([u8; 32]),
}

/// Canonical compact wire codec for [`AccountRef`].
///
/// - `0x00` followed by canonical unsigned LEB128 (`VarU64`) index (2–11 bytes).
/// - `0x01` followed by 32 raw bytes (33 bytes).
/// - Any tag `>= 0x02` is rejected on decode without advancing `pos`.
///
/// # Examples
///
/// ```
/// use xcr_codec::account_ref::{AccountRef, AccountRefCodec};
/// use xcr_codec::wire::Codec;
///
/// let wire = AccountRefCodec.try_encode(&AccountRef::Index(42)).unwrap();
/// assert_eq!(AccountRefCodec.decode_exact(&wire), Some(AccountRef::Index(42)));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountRefCodec;

impl Codec<AccountRef> for AccountRefCodec {
    fn put(&self, value: &AccountRef, out: &mut Vec<u8>) {
        match value {
            AccountRef::Index(index) => {
                out.push(TAG_INDEX);
                VarU64.put(index, out);
            }
            AccountRef::Hash32(hash) => {
                out.push(TAG_HASH32);
                Raw.put(hash, out);
            }
        }
    }

    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<AccountRef> {
        let mut cur = *pos;
        let tag = U8.take(bytes, &mut cur)?;
        let decoded = match tag {
            TAG_INDEX => VarU64.take(bytes, &mut cur).map(AccountRef::Index)?,
            TAG_HASH32 => Raw.take(bytes, &mut cur).map(AccountRef::Hash32)?,
            _ => return None,
        };
        *pos = cur;
        Some(decoded)
    }

    fn len(&self, value: &AccountRef) -> usize {
        match value {
            AccountRef::Index(index) => 1 + VarU64.len(index),
            AccountRef::Hash32(_) => 1 + 32,
        }
    }

    fn min_encoded_bytes(&self) -> usize {
        2
    }

    fn sample(&self, s: &mut Sampler) -> AccountRef {
        match s.mode {
            SampleMode::Smallest => AccountRef::Index(0),
            SampleMode::Largest => AccountRef::Hash32(Raw.sample(s)),
            SampleMode::Typical => {
                if s.next() & 1 == 0 {
                    AccountRef::Index(VarU64.sample(s))
                } else {
                    AccountRef::Hash32(Raw.sample(s))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_encoded_bytes_is_two() {
        assert_eq!(AccountRefCodec.min_encoded_bytes(), 2);
    }

    #[test]
    fn roundtrip_index_and_hash() {
        let cases = [
            AccountRef::Index(0),
            AccountRef::Index(1),
            AccountRef::Index(127),
            AccountRef::Index(128),
            AccountRef::Index(16_383),
            AccountRef::Index(16_384),
            AccountRef::Index((1u64 << 35) - 1),
            AccountRef::Index(u64::MAX),
            AccountRef::Hash32([0x00; 32]),
            AccountRef::Hash32([0xAB; 32]),
            AccountRef::Hash32([0xFF; 32]),
        ];

        for item in cases {
            let enc = AccountRefCodec.try_encode(&item).unwrap();
            assert_eq!(enc.len(), AccountRefCodec.len(&item));
            assert!(enc.len() >= AccountRefCodec.min_encoded_bytes());

            let mut with_tail = enc.clone();
            with_tail.push(0x99);
            let mut pos = 0;
            assert_eq!(AccountRefCodec.take(&with_tail, &mut pos), Some(item));
            assert_eq!(pos, enc.len());

            // Every truncation fails without advancing pos.
            for cut in 0..enc.len() {
                let mut p = 0;
                assert_eq!(AccountRefCodec.take(&enc[..cut], &mut p), None);
                assert_eq!(p, 0);
            }
        }

        // Exact compact lengths.
        assert_eq!(
            AccountRefCodec.try_encode(&AccountRef::Index(0)).unwrap(),
            vec![0x00, 0x00]
        );
        assert_eq!(
            AccountRefCodec
                .try_encode(&AccountRef::Index((1u64 << 35) - 1))
                .unwrap()
                .len(),
            6
        );
        assert_eq!(
            AccountRefCodec
                .try_encode(&AccountRef::Hash32([0x11; 32]))
                .unwrap()
                .len(),
            33
        );
    }

    #[test]
    fn rejects_unknown_tags_and_non_canonical_varint() {
        for tag in 2..=u8::MAX {
            let buf = [tag, 0x00, 0x01, 0x02];
            let mut pos = 0;
            assert_eq!(
                AccountRefCodec.take(&buf, &mut pos),
                None,
                "tag {tag} must be rejected"
            );
            assert_eq!(pos, 0);
        }

        // Empty buffer.
        let mut pos = 0;
        assert_eq!(AccountRefCodec.take(&[], &mut pos), None);
        assert_eq!(pos, 0);

        // Overlong VarU64 index (0 encoded as 0x80 0x00).
        let overlong = [TAG_INDEX, 0x80, 0x00];
        let mut pos = 0;
        assert_eq!(AccountRefCodec.take(&overlong, &mut pos), None);
        assert_eq!(pos, 0);

        // Overflowing VarU64 index (10th byte > 0x01).
        let overflow = [
            TAG_INDEX, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
        ];
        let mut pos = 0;
        assert_eq!(AccountRefCodec.take(&overflow, &mut pos), None);
        assert_eq!(pos, 0);
    }

    #[test]
    fn sampler_modes_roundtrip() {
        assert_eq!(
            AccountRefCodec.sample(&mut Sampler::new(1, SampleMode::Smallest)),
            AccountRef::Index(0)
        );
        let largest = AccountRefCodec.sample(&mut Sampler::new(1, SampleMode::Largest));
        assert!(matches!(largest, AccountRef::Hash32(_)));
        assert_eq!(AccountRefCodec.len(&largest), 33);

        for seed in 0..16 {
            let v = AccountRefCodec.sample(&mut Sampler::new(seed, SampleMode::Typical));
            let enc = AccountRefCodec.try_encode(&v).unwrap();
            let mut pos = 0;
            assert_eq!(AccountRefCodec.take(&enc, &mut pos), Some(v));
            assert_eq!(pos, enc.len());
        }
    }
}
