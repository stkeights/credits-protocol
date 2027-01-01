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

//! Field layouts that only the write-ahead log uses: its lists, text and byte strings.
//!
//! They differ from the RPC layouts in `xcr_contracts::wire` in two ways the log's bytes
//! depend on. A list of fixed-size items ([`Many`]) has a count of one byte, or five from 255
//! items up. And a length or count too big for its field is written as the largest number
//! the field holds, followed by every item; such a record is refused when read back.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::RangeInclusive;

use xcr_codec::wire::WireError;
use xcr_contracts::wire::{Addr, Amt, Codec, Hash, SampleMode, Sampler, U8, U16, U32, U64, U128};

use crate::wal_header::{decode_var_count, encode_var_count, encoded_var_count_len};
use crate::wal_record::MAX_WAL_COLLECTION_ITEMS;

/// No limit of its own: the field's width is the limit.
pub const ANY: usize = usize::MAX;

/// A codec whose values all take the same number of bytes.
pub(crate) trait Fixed {
    const BYTES: usize;
}

impl Fixed for Addr {
    const BYTES: usize = 32;
}
impl Fixed for Hash {
    const BYTES: usize = 32;
}
impl Fixed for Amt {
    const BYTES: usize = 16;
}
impl Fixed for U64 {
    const BYTES: usize = 8;
}
impl Fixed for U128 {
    const BYTES: usize = 16;
}
impl<A: Fixed, B: Fixed> Fixed for (A, B) {
    const BYTES: usize = A::BYTES + B::BYTES;
}
impl<A: Fixed, B: Fixed, C: Fixed> Fixed for (A, B, C) {
    const BYTES: usize = A::BYTES + B::BYTES + C::BYTES;
}

/// A list of fixed-size items, at most [`MAX_WAL_COLLECTION_ITEMS`]. The count is one byte
/// below 255 items; from there on it is the byte 255 and a `u32`. A count is refused if it is
/// written the long way when the short way would do, or if the bytes left cannot hold that
/// many items.
pub struct Many<C>(pub C);
/// Initial `Vec::with_capacity` ceiling when decoding variable-length WAL lists, preventing
/// oversized pre-allocations from adversarial count prefixes.
const INITIAL_DECODE_CAP: usize = 1_024;

impl<T, C: Codec<T> + Fixed> Codec<Vec<T>> for Many<C> {
    fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
        let max = MAX_WAL_COLLECTION_ITEMS.min(u32::MAX as usize);
        assert!(
            value.len() <= max && u32::try_from(value.len()).is_ok(),
            "Many list length {} exceeds MAX_WAL_COLLECTION_ITEMS ({})",
            value.len(),
            max
        );
        encode_var_count(out, value.len());
        for item in value {
            self.0.put(item, out);
        }
    }
    fn try_put(&self, value: &Vec<T>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let max = MAX_WAL_COLLECTION_ITEMS.min(u32::MAX as usize);
        if value.len() > max || u32::try_from(value.len()).is_err() {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max,
            });
        }
        let start = out.len();
        encode_var_count(out, value.len());
        for item in value {
            if let Err(err) = self.0.try_put(item, out) {
                out.truncate(start);
                return Err(err);
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
        let count = decode_var_count(bytes, pos, C::BYTES, MAX_WAL_COLLECTION_ITEMS)?;
        let rem = bytes.len().saturating_sub(*pos);
        let min_item = C::BYTES.max(1);
        let mut items = Vec::with_capacity(count.min(INITIAL_DECODE_CAP).min(rem / min_item));
        for _ in 0..count {
            items.push(self.0.take(bytes, pos)?);
        }
        Some(items)
    }
    fn len(&self, value: &Vec<T>) -> usize {
        encoded_var_count_len(value.len()).saturating_add(value.len().saturating_mul(C::BYTES))
    }
    fn min_encoded_bytes(&self) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> Vec<T> {
        let count = match s.mode {
            SampleMode::Largest => 300,
            _ => s.count(0, 3),
        };
        (0..count).map(|_| self.0.sample(s)).collect()
    }
}

/// Balances a record sets: `(address, new balance)`.
pub const ACCOUNTS: Many<(Addr, Amt)> = Many((Addr, Amt));
/// Token balances a record sets: `(owner, asset, units)`.
pub const ASSETS: Many<(Addr, Hash, U64)> = Many((Addr, Hash, U64));
/// AMM LP share balances a record sets: `(owner, pool_key, shares_u128)` (`S2-5.1`).
pub const LP_SHARES: Many<(Addr, Hash, U128)> = Many((Addr, Hash, U128));

/// How many items to sample for a counted list of at most `max`.
fn sample_count(s: &mut Sampler, max: usize) -> usize {
    match s.mode {
        SampleMode::Largest => max.min(40),
        _ => s.count(0, max),
    }
}

macro_rules! counted_list {
    ($(#[$doc:meta])* $name:ident, $count:ident, $int:ty) => {
        $(#[$doc])*
        pub struct $name<C>(pub usize, pub C);
        impl<C> $name<C> {
            #[inline]
            const fn effective_max(&self) -> usize {
                let prefix_cap = (<$int>::MAX as usize).saturating_sub(1);
                if self.0 == ANY {
                    prefix_cap
                } else if self.0 < (<$int>::MAX as usize) {
                    self.0
                } else {
                    <$int>::MAX as usize
                }
            }
            #[inline]
            const fn checked_count_prefix(&self, len: usize) -> Result<$int, WireError> {
                let max = self.effective_max();
                if len > max {
                    return Err(WireError::LengthOverflow { len, max });
                }
                if len > (<$int>::MAX as usize) {
                    return Err(WireError::LengthOverflow { len, max });
                }
                Ok(len as $int)
            }
        }
        impl<T, C: Codec<T>> Codec<Vec<T>> for $name<C> {
            fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
                match self.checked_count_prefix(value.len()) {
                    Ok(count) => {
                        $count.put(&count, out);
                        for item in value {
                            self.1.put(item, out);
                        }
                    }
                    Err(err) => panic!(concat!(stringify!($name), "::put: {}"), err),
                }
            }
            fn try_put(&self, value: &Vec<T>, out: &mut Vec<u8>) -> Result<(), WireError> {
                let count = self.checked_count_prefix(value.len())?;
                let start = out.len();
                $count.put(&count, out);
                for item in value {
                    if let Err(err) = self.1.try_put(item, out) {
                        out.truncate(start);
                        return Err(err);
                    }
                }
                Ok(())
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
                let count = $count.take(bytes, pos)? as usize;
                let max = self.effective_max();
                if count > max {
                    return None;
                }
                let min_item = self.1.min_encoded_bytes().max(1);
                let rem = bytes.len().saturating_sub(*pos);
                let max_by_bytes = rem / min_item;
                if count > max_by_bytes {
                    return None;
                }
                let mut items = Vec::with_capacity(count.min(INITIAL_DECODE_CAP).min(max_by_bytes));
                for _ in 0..count {
                    items.push(self.1.take(bytes, pos)?);
                }
                Some(items)
            }
            fn len(&self, value: &Vec<T>) -> usize {
                value
                    .iter()
                    .fold(size_of::<$int>(), |acc, v| acc.saturating_add(self.1.len(v)))
            }
            fn min_encoded_bytes(&self) -> usize {
                size_of::<$int>()
            }
            fn sample(&self, s: &mut Sampler) -> Vec<T> {
                let max = self.effective_max();
                let count = sample_count(s, max);
                (0..count).map(|_| self.1.sample(s)).collect()
            }
        }
    };
}

counted_list!(
    /// A list with a one-byte count, of at most the given number of items.
    Counted8,
    U8,
    u8
);
counted_list!(
    /// A list with a `u16` count, of at most the given number of items.
    Counted16,
    U16,
    u16
);
counted_list!(
    /// A list with a `u32` count, of at most the given number of items.
    Counted32,
    U32,
    u32
);

fn clamp_utf8_prefix(value: &str, max_bytes: usize) -> usize {
    let mut n = value.len().min(max_bytes);
    while !value.is_char_boundary(n) {
        n -= 1;
    }
    n
}

/// UTF-8 text with a one-byte length, which must fall in the given range.
pub struct Text8(pub RangeInclusive<usize>);
impl Codec<String> for Text8 {
    fn put(&self, value: &String, out: &mut Vec<u8>) {
        let n = clamp_utf8_prefix(value, usize::from(u8::MAX));
        out.push(n as u8);
        out.extend_from_slice(&value.as_bytes()[..n]);
    }
    fn try_put(&self, value: &String, out: &mut Vec<u8>) -> Result<(), WireError> {
        let len = value.len();
        let min = *self.0.start();
        let max = (*self.0.end()).min(usize::from(u8::MAX));
        if len < min {
            return Err(WireError::LengthUnderflow { len, min });
        }
        if len > max {
            return Err(WireError::LengthOverflow { len, max });
        }
        out.push(len as u8);
        out.extend_from_slice(value.as_bytes());
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<String> {
        let len = U8.take(bytes, pos)? as usize;
        if !self.0.contains(&len) {
            return None;
        }
        take_text(bytes, pos, len)
    }
    fn len(&self, value: &String) -> usize {
        1 + clamp_utf8_prefix(value, usize::from(u8::MAX))
    }
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(*self.0.start(), *self.0.end());
        s.text(len)
    }
}

/// UTF-8 text with a `u16` length, of at most the given number of bytes.
pub struct Text16(pub usize);
impl Codec<String> for Text16 {
    fn put(&self, value: &String, out: &mut Vec<u8>) {
        let n = clamp_utf8_prefix(value, usize::from(u16::MAX));
        U16.put(&(n as u16), out);
        out.extend_from_slice(&value.as_bytes()[..n]);
    }
    fn try_put(&self, value: &String, out: &mut Vec<u8>) -> Result<(), WireError> {
        let max = self.0.min(usize::from(u16::MAX));
        let len = value.len();
        if len > max {
            return Err(WireError::LengthOverflow { len, max });
        }
        U16.put(&(len as u16), out);
        out.extend_from_slice(value.as_bytes());
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<String> {
        let len = U16.take(bytes, pos)? as usize;
        if len > self.0 {
            return None;
        }
        take_text(bytes, pos, len)
    }
    fn len(&self, value: &String) -> usize {
        2 + clamp_utf8_prefix(value, usize::from(u16::MAX))
    }
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(0, self.0.min(usize::from(u16::MAX)));
        s.text(len)
    }
}

fn take_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn take_text(bytes: &[u8], pos: &mut usize, len: usize) -> Option<String> {
    let slice = take_slice(bytes, pos, len)?;
    core::str::from_utf8(slice).ok().map(str::to_owned)
}

/// Bytes with a `u16` length, of at most the given length.
pub struct Blob16(pub usize);
impl Codec<Vec<u8>> for Blob16 {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        let n = value.len().min(usize::from(u16::MAX));
        U16.put(&(n as u16), out);
        out.extend_from_slice(&value[..n]);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let max = self.0.min(usize::from(u16::MAX));
        let len = value.len();
        if len > max {
            return Err(WireError::LengthOverflow { len, max });
        }
        U16.put(&(len as u16), out);
        out.extend_from_slice(value);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        let len = U16.take(bytes, pos)? as usize;
        if len > self.0 {
            return None;
        }
        take_slice(bytes, pos, len).map(<[u8]>::to_vec)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        2 + value.len().min(usize::from(u16::MAX))
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(0, self.0.min(usize::from(u16::MAX)));
        s.bytes(len)
    }
}

/// A byte that may be at most the given value: a status, or a set of flags.
pub struct AtMost(pub u8);
impl Codec<u8> for AtMost {
    fn put(&self, value: &u8, out: &mut Vec<u8>) {
        out.push(*value);
    }
    fn try_put(&self, value: &u8, out: &mut Vec<u8>) -> Result<(), WireError> {
        if *value > self.0 {
            return Err(WireError::InvalidDiscriminant(*value));
        }
        out.push(*value);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u8> {
        U8.take(bytes, pos).filter(|v| *v <= self.0)
    }
    fn len(&self, _: &u8) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> u8 {
        (s.next() % (u64::from(self.0) + 1)) as u8
    }
}

#[cfg(test)]
mod state_09_tests {
    use super::*;

    #[test]
    fn counted16_try_put_rejects_oversized_without_writing_state_09() {
        let items: Vec<u8> = vec![0xAB; 65_540];
        let codec = Counted16(ANY, U8);
        let mut out = vec![0xDE, 0xAD];
        let err = codec.try_put(&items, &mut out).unwrap_err();
        assert_eq!(
            err,
            WireError::LengthOverflow {
                len: 65_540,
                max: u16::MAX as usize - 1
            }
        );
        assert_eq!(out, vec![0xDE, 0xAD]);

        // Bounded Counted8/Counted16/Counted32 also reject past explicit `max`.
        assert!(
            Counted8(3, U8)
                .try_put(&vec![1, 2, 3, 4], &mut out)
                .is_err()
        );
        assert!(Counted16(2, U8).try_put(&vec![1, 2, 3], &mut out).is_err());
        assert!(Counted32(1, U8).try_put(&vec![1, 2], &mut out).is_err());
        assert_eq!(out, vec![0xDE, 0xAD]);

        // Adversarial count prefix larger than remaining payload is rejected immediately.
        let mut fake = Vec::new();
        fake.extend_from_slice(&u32::MAX.to_le_bytes());
        fake.extend_from_slice(&[0u8; 8]);
        assert_eq!(Counted32(ANY, Hash).take(&fake, &mut 0), None);
    }

    #[test]
    #[should_panic(expected = "exceeds maximum")]
    fn counted16_put_panics_on_oversized_instead_of_clamping() {
        let items: Vec<u8> = vec![0xAB; 65_540];
        let mut out = Vec::new();
        Counted16(ANY, U8).put(&items, &mut out);
    }
}
