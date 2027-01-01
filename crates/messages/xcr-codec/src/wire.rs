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

//! Field codecs: the small set of byte layouts that messages and stored records are built from.
//!
//! A codec knows how to write one field, read it back with its bounds checked, and say how many
//! bytes it takes. A [`wire_table!`](crate::wire_table) names one codec per field, so a
//! message's encoder, decoder and size all come from the same line and cannot disagree.
//!
//! Integers are little-endian. Variable-length fields carry a length prefix and a hard maximum;
//! a longer field is refused on decode. Codecs for domain types (addresses, amounts, keys) are
//! in `xcr_contracts::wire`.
//!
//! [`struct_codec!`](crate::struct_codec) builds the codec of a struct from its fields, and
//! [`payload_table!`](crate::payload_table) is the table for records whose tag is stored
//! outside the payload.

use alloc::borrow::ToOwned;
mod collections;
mod payload_table;
mod sample;
mod structs;
mod table;

use alloc::string::String;
use alloc::vec::Vec;
pub use collections::{List8, List16, List32, Opt, Unique32, UniqueSorted32};
pub use sample::{SampleMode, Sampler};

/// Error returned when encoding a value that violates a codec's bounds or wire representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A byte slice, string, or list exceeded the codec's maximum length or count, or the
    /// capacity of its length prefix.
    LengthOverflow { len: usize, max: usize },
    /// A byte slice or list was shorter than the codec's minimum length or count.
    LengthUnderflow { len: usize, min: usize },
    /// A list encoded with [`UniqueSorted32`] was not in strictly ascending order (`prev < item`).
    NotStrictlySorted,
    /// A version, mode, or discriminant byte was not recognized by the codec.
    InvalidDiscriminant(u8),
    /// A value violated a structural codec invariant (e.g. duplicate elements in [`Unique32`]
    /// or a table-level `if` rule in `wire_table!`).
    InvalidStructure,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LengthOverflow { len, max } => {
                write!(f, "encoded length {len} exceeds maximum {max}")
            }
            Self::LengthUnderflow { len, min } => {
                write!(f, "encoded length {len} is below minimum {min}")
            }
            Self::NotStrictlySorted => {
                write!(f, "items must be strictly ascending and unique")
            }
            Self::InvalidDiscriminant(value) => {
                write!(f, "invalid or unsupported wire discriminant 0x{value:02x}")
            }
            Self::InvalidStructure => {
                write!(f, "wire value violates structural codec invariant")
            }
        }
    }
}

impl core::error::Error for WireError {}

/// One field layout for values of type `T`.
///
/// # Examples
///
/// ```
/// use xcr_codec::wire::{Bytes, Codec, U32, VarU64};
///
/// let encoded = VarU64.try_encode(&300u64).unwrap();
/// assert_eq!(VarU64.decode_exact(&encoded), Some(300));
///
/// // Trailing bytes are rejected by `decode_exact`.
/// let mut trailing = encoded.clone();
/// trailing.push(0x00);
/// assert_eq!(VarU64.decode_exact(&trailing), None);
///
/// // Length bounds are enforced without panicking by `try_encode`.
/// assert!(Bytes(4).try_encode(&vec![1u8, 2, 3, 4]).is_ok());
/// assert!(Bytes(4).try_encode(&vec![1u8; 5]).is_err());
///
/// let u32_bytes = U32.try_encode(&0x0102_0304u32).unwrap();
/// assert_eq!(U32.decode_exact(&u32_bytes), Some(0x0102_0304));
/// ```
pub trait Codec<T> {
    fn put(&self, value: &T, out: &mut Vec<u8>);
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<T>;
    /// Exact encoded length of `value`.
    fn len(&self, value: &T) -> usize;
    /// A deterministic sample value, for tests and pinned vectors (see [`Sampler`]).
    fn sample(&self, s: &mut Sampler) -> T;

    /// Minimum number of bytes any valid encoded value occupies on the wire.
    ///
    /// Collection codecs divide the remaining input length by `min_encoded_bytes().max(1)` to
    /// reject impossible element counts before allocating.
    fn min_encoded_bytes(&self) -> usize {
        1
    }

    /// Checked version of [`Codec::put`] that returns [`WireError`] instead of panicking when
    /// `value` violates the codec's bounds or wire prefix capacity.
    ///
    /// On error, `out` is left unchanged.
    fn try_put(&self, value: &T, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.put(value, out);
        Ok(())
    }

    /// Encodes `value` into a new `Vec<u8>`, returning [`WireError`] instead of panicking when
    /// `value` violates the codec's bounds or wire prefix capacity.
    fn try_encode(&self, value: &T) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        self.try_put(value, &mut out)?;
        Ok(out)
    }

    /// Decodes a value that must consume `bytes` in its entirety, rejecting trailing bytes.
    #[must_use]
    fn decode_exact(&self, bytes: &[u8]) -> Option<T> {
        let mut pos = 0usize;
        let value = self.take(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(value)
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Helper used by [`struct_codec!`](crate::struct_codec) to infer the field type `F` when
/// calling [`Codec::min_encoded_bytes`] on polymorphic codecs such as [`Raw`].
#[doc(hidden)]
#[inline]
pub fn min_encoded_bytes_of<S, F, C: Codec<F>>(_field: fn(&S) -> &F, codec: &C) -> usize {
    codec.min_encoded_bytes()
}

/// Wrapper used by [`wire_table!`](crate::wire_table) to evaluate `if $rule` guards inside
/// `try_encode_into(&T, ...)` without cloning non-`Copy` fields: `Copy` fields resolve by value
/// via [`IntoRuleBindingCopy`] while non-`Copy` fields stay borrowed via [`IntoRuleBindingRef`].
#[doc(hidden)]
pub struct CopyOrRef<'a, T>(pub &'a T);

impl<T> sealed::Sealed for CopyOrRef<'_, T> {}

#[doc(hidden)]
pub trait IntoRuleBindingCopy<T>: sealed::Sealed {
    fn rule_binding(self) -> T;
}

impl<T: Copy> IntoRuleBindingCopy<T> for CopyOrRef<'_, T> {
    #[inline]
    fn rule_binding(self) -> T {
        *self.0
    }
}

#[doc(hidden)]
pub trait IntoRuleBindingRef<'a, T>: sealed::Sealed {
    fn rule_binding(&self) -> &'a T;
}

impl<'a, T> IntoRuleBindingRef<'a, T> for CopyOrRef<'a, T> {
    #[inline]
    fn rule_binding(&self) -> &'a T {
        self.0
    }
}

const _: () = assert!(core::mem::size_of::<u8>() == 1);
const _: () = assert!(core::mem::size_of::<u16>() == 2);
const _: () = assert!(core::mem::size_of::<u32>() == 4);
const _: () = assert!(core::mem::size_of::<u64>() == 8);
const _: () = assert!(core::mem::size_of::<u128>() == 16);

/// Reads exactly `N` bytes.
pub fn take_n<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let end = pos.checked_add(N)?;
    let arr: [u8; N] = bytes.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(arr)
}

macro_rules! int_codec {
    ($(#[$doc:meta])* $name:ident, $ty:ty) => {
        $(#[$doc])*
        pub struct $name;
        impl Codec<$ty> for $name {
            fn put(&self, value: &$ty, out: &mut Vec<u8>) {
                out.extend_from_slice(&value.to_le_bytes());
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<$ty> {
                take_n(bytes, pos).map(<$ty>::from_le_bytes)
            }
            fn len(&self, _: &$ty) -> usize {
                size_of::<$ty>()
            }
            fn min_encoded_bytes(&self) -> usize {
                size_of::<$ty>()
            }
            fn sample(&self, s: &mut Sampler) -> $ty {
                s.next() as $ty
            }
        }
    };
}

int_codec!(
    /// One byte.
    U8,
    u8
);
int_codec!(
    /// `u16`, little-endian.
    U16,
    u16
);
int_codec!(
    /// `u32`, little-endian.
    U32,
    u32
);
int_codec!(
    /// `u64`, little-endian.
    U64,
    u64
);
int_codec!(
    /// `i64`, little-endian two's complement.
    I64,
    i64
);
int_codec!(
    /// `u128`, little-endian.
    U128,
    u128
);
int_codec!(
    /// `i128`, little-endian two's complement.
    I128,
    i128
);

macro_rules! varint_codec {
    ($(#[$doc:meta])* $name:ident, $ty:ty, $last_shift:expr, $last_max:expr, $typical:expr) => {
        $(#[$doc])*
        pub struct $name;
        impl Codec<$ty> for $name {
            fn put(&self, value: &$ty, out: &mut Vec<u8>) {
                let mut v = *value;
                loop {
                    let byte = (v & 0x7f) as u8;
                    v >>= 7;
                    if v == 0 {
                        out.push(byte);
                        break;
                    }
                    out.push(byte | 0x80);
                }
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<$ty> {
                let mut cur = *pos;
                let mut acc: $ty = 0;
                let mut shift: u32 = 0;
                loop {
                    let &byte = bytes.get(cur)?;
                    cur = cur.checked_add(1)?;
                    let low = byte & 0x7f;
                    let more = (byte & 0x80) != 0;
                    if shift == $last_shift && (more || low > $last_max) {
                        return None;
                    }
                    if !more && shift > 0 && low == 0 {
                        return None;
                    }
                    acc |= <$ty>::from(low) << shift;
                    if !more {
                        *pos = cur;
                        return Some(acc);
                    }
                    shift += 7;
                }
            }
            fn len(&self, value: &$ty) -> usize {
                let v = *value;
                if v == 0 {
                    1
                } else {
                    ((<$ty>::BITS - v.leading_zeros()) as usize).div_ceil(7)
                }
            }
            fn min_encoded_bytes(&self) -> usize {
                1
            }
            fn sample(&self, s: &mut Sampler) -> $ty {
                match s.mode {
                    SampleMode::Smallest => 0,
                    SampleMode::Largest => <$ty>::MAX,
                    SampleMode::Typical => {
                        let make: fn(&mut Sampler) -> $ty = $typical;
                        make(s)
                    }
                }
            }
        }
    };
}

varint_codec!(
    /// Canonical unsigned LEB128-encoded `u64` (1 to 10 bytes).
    ///
    /// Overlong encodings (trailing `0x00` continuation byte) and encodings whose 10th byte
    /// overflows `u64` are rejected on decode.
    VarU64,
    u64,
    63,
    0x01,
    |s| s.next()
);
varint_codec!(
    /// Canonical unsigned LEB128-encoded `u128` (1 to 19 bytes).
    ///
    /// Overlong encodings (trailing `0x00` continuation byte) and encodings whose 19th byte
    /// overflows `u128` are rejected on decode.
    VarU128,
    u128,
    126,
    0x03,
    |s| u128::from(s.next()) | (u128::from(s.next()) << 64)
);

/// A yes/no byte. Written as 1 or 0; must be exactly 0 or 1 when read back.
pub struct Flag;
impl Codec<bool> for Flag {
    fn put(&self, value: &bool, out: &mut Vec<u8>) {
        out.push(u8::from(*value));
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<bool> {
        match U8.take(bytes, pos)? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn len(&self, _: &bool) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> bool {
        s.next() & 1 == 1
    }
}

/// Alias for [`Flag`], preserved for compatibility.
pub type Flag01 = Flag;

/// Value-namespace alias for [`Flag`], so `Flag01` can be used as a unit-struct value as well
/// as a type.
#[allow(non_upper_case_globals)]
pub const Flag01: Flag = Flag;

/// A fixed-size byte array, written as is.
pub struct Raw;
impl<const N: usize> Codec<[u8; N]> for Raw {
    fn put(&self, value: &[u8; N], out: &mut Vec<u8>) {
        out.extend_from_slice(value);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
        take_n(bytes, pos)
    }
    fn len(&self, _: &[u8; N]) -> usize {
        N
    }
    fn min_encoded_bytes(&self) -> usize {
        N
    }
    fn sample(&self, s: &mut Sampler) -> [u8; N] {
        let mut a = [0u8; N];
        s.fill(&mut a);
        a
    }
}

fn try_put_len32(len: usize, out: &mut Vec<u8>) -> Result<(), WireError> {
    let Ok(n) = u32::try_from(len) else {
        return Err(WireError::LengthOverflow {
            len,
            max: u32::MAX as usize,
        });
    };
    out.extend_from_slice(&n.to_le_bytes());
    Ok(())
}

fn take_len32(bytes: &[u8], pos: &mut usize, max: usize) -> Option<usize> {
    let len = U32.take(bytes, pos)? as usize;
    (len <= max).then_some(len)
}

fn take_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

/// Bytes with a `u32` length prefix, at most the given length.
pub struct Bytes(pub usize);
impl Codec<Vec<u8>> for Bytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        if let Err(err) = self.try_put(value, out) {
            #[allow(clippy::panic)]
            // FAIL-CLOSED: infallible-signature Codec::put aborts on bounds violation rather than truncating; fallible callers use try_put.
            {
                panic!("Bytes::put: {err}");
            }
        }
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let max = self.0.min(u32::MAX as usize);
        if value.len() > max {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max,
            });
        }
        try_put_len32(value.len(), out)?;
        out.extend_from_slice(value);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        let len = take_len32(bytes, pos, self.0)?;
        take_slice(bytes, pos, len).map(<[u8]>::to_vec)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(0, self.0.min(u32::MAX as usize));
        s.bytes(len)
    }
}

/// Like [`Bytes`], and refused when empty.
pub struct NonEmptyBytes(pub usize);
impl Codec<Vec<u8>> for NonEmptyBytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        if let Err(err) = self.try_put(value, out) {
            #[allow(clippy::panic)]
            // FAIL-CLOSED: infallible-signature Codec::put aborts on bounds violation rather than truncating; fallible callers use try_put.
            {
                panic!("NonEmptyBytes::put: {err}");
            }
        }
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        Bytes(self.0).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(self.0).take(bytes, pos).filter(|v| !v.is_empty())
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        5
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(1, self.0.min(u32::MAX as usize));
        s.bytes(len)
    }
}

/// Bytes with a `u32` length prefix that must be exactly the given length.
pub struct ExactBytes(pub usize);
impl Codec<Vec<u8>> for ExactBytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        if let Err(err) = self.try_put(value, out) {
            #[allow(clippy::panic)]
            // FAIL-CLOSED: infallible-signature Codec::put aborts on bounds violation rather than truncating; fallible callers use try_put.
            {
                panic!("ExactBytes::put: {err}");
            }
        }
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.len() < self.0 {
            return Err(WireError::LengthUnderflow {
                len: value.len(),
                min: self.0,
            });
        }
        Bytes(self.0).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(self.0).take(bytes, pos).filter(|v| v.len() == self.0)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4usize.saturating_add(self.0)
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        s.bytes(self.0)
    }
}

/// Bytes with a `u16` length prefix, at most the given length.
pub struct Bytes16(pub usize);
impl Codec<Vec<u8>> for Bytes16 {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        if let Err(err) = self.try_put(value, out) {
            #[allow(clippy::panic)]
            // FAIL-CLOSED: infallible-signature Codec::put aborts on bounds violation rather than truncating; fallible callers use try_put.
            {
                panic!("Bytes16::put: {err}");
            }
        }
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let max = self.0.min(u16::MAX as usize);
        if value.len() > max {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max,
            });
        }
        let Ok(n) = u16::try_from(value.len()) else {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max,
            });
        };
        out.extend_from_slice(&n.to_le_bytes());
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
        2 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        2
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(0, self.0.min(u16::MAX as usize));
        s.bytes(len)
    }
}

/// UTF-8 text with a `u32` length prefix, at most the given number of bytes.
pub struct Str(pub usize);
impl Codec<String> for Str {
    fn put(&self, value: &String, out: &mut Vec<u8>) {
        if let Err(err) = self.try_put(value, out) {
            #[allow(clippy::panic)]
            // FAIL-CLOSED: infallible-signature Codec::put aborts on bounds violation rather than truncating; fallible callers use try_put.
            {
                panic!("Str::put: {err}");
            }
        }
    }
    fn try_put(&self, value: &String, out: &mut Vec<u8>) -> Result<(), WireError> {
        let max = self.0.min(u32::MAX as usize);
        if value.len() > max {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max,
            });
        }
        try_put_len32(value.len(), out)?;
        out.extend_from_slice(value.as_bytes());
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<String> {
        let len = take_len32(bytes, pos, self.0)?;
        let slice = take_slice(bytes, pos, len)?;
        core::str::from_utf8(slice).ok().map(str::to_owned)
    }
    fn len(&self, value: &String) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4
    }
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(0, self.0.min(u32::MAX as usize));
        s.text(len)
    }
}

#[cfg(test)]
mod state_11_tests {
    use super::*;

    #[test]
    fn flag_decode_rejects_non_canonical_bytes_state_11() {
        assert_eq!(Flag.take(&[0], &mut 0), Some(false));
        assert_eq!(Flag.take(&[1], &mut 0), Some(true));
        for b in 2..=u8::MAX {
            let mut pos = 0;
            assert_eq!(Flag.take(&[b], &mut pos), None, "byte {b} must fail");
        }
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn flag01_is_type_and_value_alias_for_flag() {
        let as_type: Flag01 = Flag;
        let as_flag: Flag = Flag01;
        let mut out = Vec::new();
        as_type.put(&true, &mut out);
        as_flag.put(&false, &mut out);
        let mut pos = 0;
        assert_eq!(Flag01.take(&out, &mut pos), Some(true));
        assert_eq!(Flag.take(&out, &mut pos), Some(false));
        assert_eq!(pos, 2);
    }

    #[test]
    fn varu64_roundtrip_and_canonical_rejection() {
        assert_eq!(VarU64.min_encoded_bytes(), 1);
        let values = [
            0u64,
            1,
            127,
            128,
            129,
            16_383,
            16_384,
            (1 << 21) - 1,
            1 << 21,
            (1 << 56) - 1,
            1 << 56,
            (1 << 63) - 1,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        for v in values {
            let mut out = Vec::new();
            VarU64.put(&v, &mut out);
            assert_eq!(out.len(), VarU64.len(&v), "len mismatch for {v}");
            assert!(out.len() <= 10);
            let mut with_tail = out.clone();
            with_tail.push(0xaa);
            let mut pos = 0;
            assert_eq!(VarU64.take(&with_tail, &mut pos), Some(v));
            assert_eq!(pos, out.len());
            // Truncation rejected without advancing pos.
            for cut in 0..out.len() {
                let mut p = 0;
                assert_eq!(VarU64.take(&out[..cut], &mut p), None);
                assert_eq!(p, 0);
            }
        }
        assert_eq!(VarU64.try_encode(&0).unwrap(), vec![0x00]);
        assert_eq!(VarU64.try_encode(&127).unwrap(), vec![0x7f]);
        assert_eq!(VarU64.try_encode(&128).unwrap(), vec![0x80, 0x01]);
        assert_eq!(
            VarU64.try_encode(&u64::MAX).unwrap(),
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]
        );

        // Overlong encodings rejected.
        for bad in [
            vec![],
            vec![0x80],
            vec![0x80, 0x00],
            vec![0x81, 0x00],
            vec![0x80, 0x80, 0x00],
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00],
            // Overflow on 10th byte (> 0x01) or continuation bit set.
            vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
            vec![
                0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x81, 0x01,
            ],
        ] {
            let mut pos = 0;
            assert_eq!(VarU64.take(&bad, &mut pos), None, "accepted {bad:02x?}");
            assert_eq!(pos, 0);
        }

        assert_eq!(VarU64.sample(&mut Sampler::new(1, SampleMode::Smallest)), 0);
        assert_eq!(
            VarU64.sample(&mut Sampler::new(1, SampleMode::Largest)),
            u64::MAX
        );
        let typical = VarU64.sample(&mut Sampler::new(7, SampleMode::Typical));
        let enc = VarU64.try_encode(&typical).unwrap();
        assert_eq!(VarU64.take(&enc, &mut 0), Some(typical));
    }

    #[test]
    fn varu128_roundtrip_and_canonical_rejection() {
        assert_eq!(VarU128.min_encoded_bytes(), 1);
        let values = [
            0u128,
            1,
            127,
            128,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            (1u128 << 126) - 1,
            1u128 << 126,
            (1u128 << 127) - 1,
            1u128 << 127,
            u128::MAX - 1,
            u128::MAX,
        ];
        for v in values {
            let enc = VarU128.try_encode(&v).unwrap();
            assert_eq!(enc.len(), VarU128.len(&v), "len mismatch for {v}");
            assert!(enc.len() <= 19);
            let mut pos = 0;
            assert_eq!(VarU128.take(&enc, &mut pos), Some(v));
            assert_eq!(pos, enc.len());
            for cut in 0..enc.len() {
                let mut p = 0;
                assert_eq!(VarU128.take(&enc[..cut], &mut p), None);
                assert_eq!(p, 0);
            }
        }
        let mut expected_max = vec![0xffu8; 18];
        expected_max.push(0x03);
        assert_eq!(VarU128.try_encode(&u128::MAX).unwrap(), expected_max);

        // Overlong 2-byte and 19-byte encodings rejected.
        let mut overlong_19 = vec![0x80u8; 18];
        overlong_19.push(0x00);
        // Overflow on 19th byte (>= 0x04) and 20-byte encoding.
        let mut overflow_19 = vec![0x80u8; 18];
        overflow_19.push(0x04);
        let mut cont_19 = vec![0x80u8; 19];
        cont_19.push(0x01);
        for bad in [vec![], vec![0x80, 0x00], overlong_19, overflow_19, cont_19] {
            let mut pos = 0;
            assert_eq!(VarU128.take(&bad, &mut pos), None, "accepted {bad:02x?}");
            assert_eq!(pos, 0);
        }

        assert_eq!(
            VarU128.sample(&mut Sampler::new(1, SampleMode::Smallest)),
            0
        );
        assert_eq!(
            VarU128.sample(&mut Sampler::new(1, SampleMode::Largest)),
            u128::MAX
        );
        let typical = VarU128.sample(&mut Sampler::new(7, SampleMode::Typical));
        let enc = VarU128.try_encode(&typical).unwrap();
        assert_eq!(VarU128.take(&enc, &mut 0), Some(typical));
    }

    #[test]
    fn unique_sorted32_enforces_strict_order_and_bounds() {
        let codec = UniqueSorted32(1..=4, U16);
        assert_eq!(codec.min_encoded_bytes(), 4 + 2);

        let valid = vec![1u16, 5, 9, 100];
        let enc = codec.try_encode(&valid).unwrap();
        assert_eq!(enc.len(), codec.len(&valid));
        let mut pos = 0;
        assert_eq!(codec.take(&enc, &mut pos), Some(valid));
        assert_eq!(pos, enc.len());

        // Reject unsorted and duplicate on encode, leaving `out` unchanged.
        let mut out = vec![0xde, 0xad];
        assert_eq!(
            codec.try_put(&vec![2, 1], &mut out),
            Err(WireError::NotStrictlySorted)
        );
        assert_eq!(
            codec.try_put(&vec![2, 2], &mut out),
            Err(WireError::NotStrictlySorted)
        );
        assert_eq!(
            codec.try_put(&vec![], &mut out),
            Err(WireError::LengthUnderflow { len: 0, min: 1 })
        );
        assert_eq!(
            codec.try_put(&vec![1, 2, 3, 4, 5], &mut out),
            Err(WireError::LengthOverflow { len: 5, max: 4 })
        );
        assert_eq!(out, vec![0xde, 0xad]);

        // Reject duplicate, unsorted, underflow, and overflow on decode.
        for bad in [
            vec![],
            vec![1u16, 1],
            vec![1, 3, 2],
            vec![5, 4],
            vec![1, 2, 3, 4, 5],
        ] {
            let wire = List32(0..=10, U16).try_encode(&bad).unwrap();
            assert_eq!(codec.take(&wire, &mut 0), None, "accepted {bad:?}");
        }

        // Empty allowed when range starts at 0.
        let empty_ok = UniqueSorted32(0..=4, U8);
        assert_eq!(empty_ok.min_encoded_bytes(), 4);
        let enc = empty_ok.try_encode(&vec![]).unwrap();
        assert_eq!(empty_ok.take(&enc, &mut 0), Some(vec![]));

        // Sampling yields strictly ascending items.
        for mode in [
            SampleMode::Smallest,
            SampleMode::Typical,
            SampleMode::Largest,
        ] {
            let s = UniqueSorted32(0..=5, U16).sample(&mut Sampler::new(42, mode));
            assert!(s.windows(2).all(|w| w[0] < w[1]));
            let wire = UniqueSorted32(0..=5, U16).try_encode(&s).unwrap();
            assert_eq!(UniqueSorted32(0..=5, U16).take(&wire, &mut 0), Some(s));
        }
    }

    #[test]
    #[should_panic(expected = "UniqueSorted32::put")]
    fn unique_sorted32_put_panics_on_unsorted() {
        UniqueSorted32(0..=4, U8).put(&vec![3, 2], &mut Vec::new());
    }

    #[test]
    fn min_encoded_bytes_and_prealloc_cap() {
        assert_eq!(U8.min_encoded_bytes(), 1);
        assert_eq!(U16.min_encoded_bytes(), 2);
        assert_eq!(U32.min_encoded_bytes(), 4);
        assert_eq!(U64.min_encoded_bytes(), 8);
        assert_eq!(I64.min_encoded_bytes(), 8);
        assert_eq!(U128.min_encoded_bytes(), 16);
        assert_eq!(I128.min_encoded_bytes(), 16);
        assert_eq!(Codec::<[u8; 0]>::min_encoded_bytes(&Raw), 0);
        assert_eq!(Codec::<[u8; 32]>::min_encoded_bytes(&Raw), 32);
        assert_eq!(Bytes(100).min_encoded_bytes(), 4);
        assert_eq!(NonEmptyBytes(100).min_encoded_bytes(), 5);
        assert_eq!(ExactBytes(16).min_encoded_bytes(), 20);
        assert_eq!(Bytes16(100).min_encoded_bytes(), 2);
        assert_eq!(Str(100).min_encoded_bytes(), 4);
        assert_eq!(Opt(U64).min_encoded_bytes(), 1);
        assert_eq!(List8(0..=10, U64).min_encoded_bytes(), 1);
        assert_eq!(List8(3..=10, U64).min_encoded_bytes(), 25);
        assert_eq!(List16(0..=10, U64).min_encoded_bytes(), 2);
        assert_eq!(List32(0..=10, U64).min_encoded_bytes(), 4);
        assert_eq!(Unique32(2..=10, U32).min_encoded_bytes(), 12);
        assert_eq!((U16, U64, Bytes(8)).min_encoded_bytes(), 14);

        // struct_codec! infers Raw<[u8; 16]> via min_encoded_bytes_of.
        struct Pair {
            id: [u8; 16],
            tag: u32,
        }
        crate::struct_codec! {
            PairCodec for Pair { id: Raw, tag: U32 }
        }
        assert_eq!(PairCodec.min_encoded_bytes(), 20);

        // Count exceeds remaining / min_encoded_bytes (15 / 8 == 1 < 2) -> rejected.
        let mut short_u64s = 2u32.to_le_bytes().to_vec();
        short_u64s.extend_from_slice(&[0u8; 15]);
        let mut pos = 0;
        assert_eq!(
            List32(0..=usize::MAX, U64).take(&short_u64s, &mut pos),
            None
        );

        // ExactBytes(16) has min_encoded_bytes == 20; 39 bytes cannot hold 2 items.
        let mut short_exact = 2u16.to_le_bytes().to_vec();
        short_exact.extend_from_slice(&[0u8; 39]);
        assert_eq!(
            List16(0..=usize::MAX, ExactBytes(16)).take(&short_exact, &mut 0),
            None
        );

        // Valid list larger than the initial 1024-element capacity cap grows naturally.
        let big: Vec<u8> = (0..5_000usize).map(|i| (i & 0xff) as u8).collect();
        let big_wire = List32(0..=10_000, U8).try_encode(&big).unwrap();
        assert_eq!(List32(0..=10_000, U8).take(&big_wire, &mut 0), Some(big));

        // Hostile 1-byte-per-item payload failing on the very first item is rejected cleanly.
        let mut hostile_flags = 50_000u32.to_le_bytes().to_vec();
        hostile_flags.resize(4 + 50_000, 0x02);
        assert_eq!(
            List32(0..=usize::MAX, Flag).take(&hostile_flags, &mut 0),
            None
        );

        // UniqueSorted32 refuses huge count before allocating.
        let mut huge = u32::MAX.to_le_bytes().to_vec();
        huge.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            UniqueSorted32(0..=usize::MAX, U64).take(&huge, &mut 0),
            None
        );
    }

    #[test]
    fn encode_length_rejection_and_buffer_rollback() {
        let mut out = vec![0x42];

        assert_eq!(
            Bytes(2).try_put(&vec![1, 2, 3], &mut out),
            Err(WireError::LengthOverflow { len: 3, max: 2 })
        );
        assert_eq!(
            NonEmptyBytes(4).try_put(&vec![], &mut out),
            Err(WireError::LengthUnderflow { len: 0, min: 1 })
        );
        assert_eq!(
            NonEmptyBytes(2).try_put(&vec![1, 2, 3], &mut out),
            Err(WireError::LengthOverflow { len: 3, max: 2 })
        );
        assert_eq!(
            ExactBytes(3).try_put(&vec![1, 2], &mut out),
            Err(WireError::LengthUnderflow { len: 2, min: 3 })
        );
        assert_eq!(
            ExactBytes(3).try_put(&vec![1, 2, 3, 4], &mut out),
            Err(WireError::LengthOverflow { len: 4, max: 3 })
        );
        assert_eq!(
            Bytes16(2).try_put(&vec![1, 2, 3], &mut out),
            Err(WireError::LengthOverflow { len: 3, max: 2 })
        );
        // Bytes16 must not silently truncate even when its configured max exceeds u16::MAX.
        assert_eq!(
            Bytes16(usize::MAX).try_put(&vec![0u8; u16::MAX as usize + 1], &mut out),
            Err(WireError::LengthOverflow {
                len: u16::MAX as usize + 1,
                max: u16::MAX as usize,
            })
        );
        assert_eq!(
            Str(2).try_put(&"abc".to_owned(), &mut out),
            Err(WireError::LengthOverflow { len: 3, max: 2 })
        );
        // List8 must not silently wrap 256 -> 0 even when its configured range allows 300.
        assert_eq!(
            List8(0..=300, U8).try_put(&vec![0u8; 256], &mut out),
            Err(WireError::LengthOverflow { len: 256, max: 255 })
        );
        assert_eq!(
            List8(1..=3, U8).try_put(&vec![], &mut out),
            Err(WireError::LengthUnderflow { len: 0, min: 1 })
        );
        assert_eq!(
            List16(0..=usize::MAX, U8).try_put(&vec![0u8; u16::MAX as usize + 1], &mut out),
            Err(WireError::LengthOverflow {
                len: u16::MAX as usize + 1,
                max: u16::MAX as usize,
            })
        );
        assert_eq!(
            List32(0..=1, U8).try_put(&vec![1, 2], &mut out),
            Err(WireError::LengthOverflow { len: 2, max: 1 })
        );
        assert_eq!(
            Unique32(1..=2, U8).try_put(&vec![1, 2, 3], &mut out),
            Err(WireError::LengthOverflow { len: 3, max: 2 })
        );

        // Nested failure rolls back partial writes (Opt, tuple, List32, struct_codec!).
        assert!(Opt(Bytes(1)).try_put(&Some(vec![1, 2]), &mut out).is_err());
        assert!(
            (U32, Bytes(1))
                .try_put(&(99, vec![1, 2]), &mut out)
                .is_err()
        );
        assert!(
            List32(0..=4, Bytes(1))
                .try_put(&vec![vec![1], vec![1, 2]], &mut out)
                .is_err()
        );
        struct Nested {
            head: u32,
            body: Vec<u8>,
        }
        crate::struct_codec! {
            NestedCodec for Nested { head: U32, body: Bytes(1) }
        }
        assert!(
            NestedCodec
                .try_put(
                    &Nested {
                        head: 7,
                        body: vec![1, 2]
                    },
                    &mut out
                )
                .is_err()
        );
        assert_eq!(out, vec![0x42]);
    }

    #[test]
    #[should_panic(expected = "Bytes16::put")]
    fn bytes16_put_panics_instead_of_truncating() {
        Bytes16(usize::MAX).put(&vec![0u8; u16::MAX as usize + 1], &mut Vec::new());
    }

    #[test]
    #[should_panic(expected = "List8::put")]
    fn list8_put_panics_instead_of_wrapping() {
        List8(0..=300, U8).put(&vec![0u8; 256], &mut Vec::new());
    }

    mod delegate_cursor_fixture {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub(super) enum Msg {
            Ping,
            Custom(u8),
        }

        pub(super) mod custom {
            use super::Msg;

            pub(super) fn hint(m: &Msg) -> usize {
                match m {
                    Msg::Custom(_) => 2,
                    Msg::Ping => 0,
                }
            }
            pub(super) fn enc(m: &Msg, out: &mut Vec<u8>) {
                if let Msg::Custom(v) = m {
                    out.push(9);
                    out.push(*v);
                }
            }
            pub(super) fn dec(tag: u8, bytes: &[u8]) -> Option<Msg> {
                let mut pos = 0;
                let msg = dec_from(tag, bytes, &mut pos)?;
                (pos == bytes.len()).then_some(msg)
            }
            pub(super) fn dec_from(tag: u8, bytes: &[u8], pos: &mut usize) -> Option<Msg> {
                if tag != 9 {
                    return None;
                }
                let start = *pos;
                if bytes.get(start) != Some(&9) {
                    return None;
                }
                let &v = bytes.get(start + 1)?;
                *pos = start + 2;
                Some(Msg::Custom(v))
            }
        }

        pub(super) mod per_arm {
            use super::{Msg, custom};
            crate::wire_table! {
                Msg, delegates(enc, dec, hint);
                1 => Ping,
                9 => [Custom] via custom { decode_from: dec_from },
            }
        }

        pub(super) mod table_wide {
            use super::{Msg, custom};
            crate::wire_table! {
                Msg, delegates(enc, dec, hint, dec_from);
                1 => Ping,
                9 => [Custom] via custom,
            }
        }
    }

    #[test]
    fn wire_table_decode_from_with_cursor_delegate_preserves_trailing_bytes() {
        use delegate_cursor_fixture::{Msg, per_arm, table_wide};

        let mut buf = Vec::new();
        per_arm::encode_into(&Msg::Custom(0x7a), &mut buf);
        per_arm::encode_into(&Msg::Ping, &mut buf);
        assert_eq!(buf, vec![9, 0x7a, 1]);

        let mut pos = 0;
        assert_eq!(
            per_arm::decode_from(&buf, &mut pos),
            Some(Msg::Custom(0x7a))
        );
        assert_eq!(pos, 2);
        assert_eq!(per_arm::decode_from(&buf, &mut pos), Some(Msg::Ping));
        assert_eq!(pos, 3);
        assert_eq!(per_arm::decode(&buf), None);
        assert_eq!(per_arm::decode(&buf[..2]), Some(Msg::Custom(0x7a)));

        let mut buf2 = Vec::new();
        table_wide::encode_into(&Msg::Custom(0x7a), &mut buf2);
        table_wide::encode_into(&Msg::Ping, &mut buf2);
        assert_eq!(buf2, buf);

        let mut pos = 0;
        assert_eq!(
            table_wide::decode_from(&buf2, &mut pos),
            Some(Msg::Custom(0x7a))
        );
        assert_eq!(pos, 2);
        assert_eq!(table_wide::decode_from(&buf2, &mut pos), Some(Msg::Ping));
        assert_eq!(pos, 3);
        assert_eq!(table_wide::decode(&buf2), None);
        assert_eq!(table_wide::decode(&buf2[..2]), Some(Msg::Custom(0x7a)));
    }

    mod try_encode_fixture {
        use alloc::string::String;
        use alloc::vec::Vec;

        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum Demo {
            Blob(Vec<u8>),
            Text(String),
            Delegated(Vec<u8>),
        }

        pub mod demo_delegate {
            use super::Demo;
            use crate::wire::{Bytes, Codec, WireError};
            use alloc::vec::Vec;

            pub fn hint(m: &Demo) -> usize {
                match m {
                    Demo::Delegated(b) => 1 + Bytes(2).len(b),
                    _ => 0,
                }
            }
            pub fn enc(m: &Demo, out: &mut Vec<u8>) {
                if let Demo::Delegated(b) = m {
                    out.push(9);
                    Bytes(2).put(b, out);
                }
            }
            pub fn try_enc(m: &Demo, out: &mut Vec<u8>) -> Result<(), WireError> {
                if let Demo::Delegated(b) = m {
                    out.push(9);
                    Bytes(2).try_put(b, out)?;
                }
                Ok(())
            }
            pub fn dec(tag: u8, bytes: &[u8]) -> Option<Demo> {
                if tag != 9 || bytes.first() != Some(&9) {
                    return None;
                }
                let mut pos = 1;
                let b = Bytes(2).take(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Demo::Delegated(b))
            }
        }

        pub mod tbl {
            use super::{Demo, demo_delegate};
            use crate::wire::{Bytes, Str};
            crate::wire_table! {
                Demo, delegates(enc, dec, hint, try_encode: try_enc);
                1 => Blob(data: Bytes(2)),
                2 => Text(msg: Str(3)),
                9 => [Delegated] via demo_delegate,
            }
        }

        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum Rec {
            Data(Vec<u8>),
        }

        pub mod ptab {
            use super::Rec;
            use crate::wire::Bytes;
            const TAG_DATA: u8 = 7;
            crate::payload_table! {
                Rec;
                TAG_DATA => Data(body: Bytes(2)),
            }
        }
    }

    #[test]
    fn wire_table_and_payload_table_try_encode_reject_overflow_without_panicking() {
        use try_encode_fixture::{Demo, Rec, ptab, tbl};

        let mut out = vec![0xaa];
        assert_eq!(
            tbl::try_encode_into(&Demo::Blob(vec![1, 2, 3]), &mut out),
            Err(WireError::LengthOverflow { len: 3, max: 2 })
        );
        assert_eq!(out, vec![0xaa], "failed try_encode_into must roll back out");
        assert_eq!(
            tbl::try_encode(&Demo::Text("abcd".to_owned())),
            Err(WireError::LengthOverflow { len: 4, max: 3 })
        );
        assert_eq!(
            tbl::try_encode_into(&Demo::Delegated(vec![1, 2, 3]), &mut out),
            Err(WireError::LengthOverflow { len: 3, max: 2 })
        );
        assert_eq!(
            out,
            vec![0xaa],
            "failed delegated try_encode must roll back out"
        );

        let ok_wire = tbl::try_encode(&Demo::Blob(vec![7, 8])).expect("valid blob");
        assert_eq!(tbl::decode(&ok_wire), Some(Demo::Blob(vec![7, 8])));
        let mut ok_wire_legacy = Vec::new();
        tbl::encode_into(&Demo::Blob(vec![7, 8]), &mut ok_wire_legacy);
        assert_eq!(ok_wire_legacy, ok_wire);
        assert_eq!(tbl::size_hint(&Demo::Blob(vec![7, 8])), ok_wire.len());
        let ok_del = tbl::try_encode(&Demo::Delegated(vec![9])).expect("valid delegate");
        assert_eq!(tbl::decode(&ok_del), Some(Demo::Delegated(vec![9])));
        let mut ok_del_legacy = Vec::new();
        tbl::encode_into(&Demo::Delegated(vec![9]), &mut ok_del_legacy);
        assert_eq!(ok_del_legacy, ok_del);
        assert_eq!(tbl::size_hint(&Demo::Delegated(vec![9])), ok_del.len());

        let mut pbuf = vec![0x55];
        assert_eq!(
            ptab::try_encode_into(&Rec::Data(vec![1, 2, 3]), &mut pbuf),
            Err(WireError::LengthOverflow { len: 3, max: 2 })
        );
        assert_eq!(pbuf, vec![0x55]);
        assert_eq!(
            ptab::try_encode_into(&Rec::Data(vec![1, 2]), &mut pbuf),
            Ok(7)
        );
        assert_eq!(ptab::decode(7, &pbuf[1..]), Some(Rec::Data(vec![1, 2])));
    }

    #[test]
    fn i128_roundtrip_extremes_and_truncation() {
        for v in [
            i128::MIN,
            -1_000_000_000_000_000_000_000_i128,
            -1,
            0,
            1,
            i128::from(i64::MAX) + 1,
            i128::MAX,
        ] {
            let enc = I128.try_encode(&v).unwrap();
            assert_eq!(enc.len(), 16);
            assert_eq!(I128.len(&v), 16);
            let mut pos = 0;
            assert_eq!(I128.take(&enc, &mut pos), Some(v));
            assert_eq!(pos, 16);
            for cut in 0..16 {
                let mut p = 0;
                assert_eq!(I128.take(&enc[..cut], &mut p), None);
                assert_eq!(p, 0);
            }
        }
    }

    mod rule_check_fixture {
        use alloc::vec::Vec;

        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum RuledMsg {
            Paged { page: u32, total: u32 },
            Digest { found: bool, data: Vec<u8> },
        }

        pub mod tbl {
            use super::RuledMsg;
            use crate::wire::{Bytes, Flag, U32};
            crate::wire_table! {
                RuledMsg, delegates(enc, dec, hint);
                1 => Paged { page: U32, total: U32 } if page < total,
                2 => Digest { found: Flag, data: Bytes(16) } if found == !data.is_empty(),
            }
            #[allow(dead_code)]
            fn enc(_: &RuledMsg, _: &mut alloc::vec::Vec<u8>) {}
            #[allow(dead_code)]
            fn dec(_: u8, _: &[u8]) -> Option<RuledMsg> {
                None
            }
            #[allow(dead_code)]
            fn hint(_: &RuledMsg) -> usize {
                0
            }
        }
    }

    #[test]
    fn unique32_and_wire_table_try_encode_enforce_structural_invariants() {
        use rule_check_fixture::{RuledMsg, tbl};

        // `Unique32::try_put` rejects duplicates with `WireError::InvalidStructure` without
        // mutating `out`, while accepting unique lists cleanly.
        let mut buf = vec![0xee];
        assert_eq!(
            Unique32(0..=4, U8).try_put(&vec![1u8, 2, 1], &mut buf),
            Err(WireError::InvalidStructure)
        );
        assert_eq!(buf, vec![0xee]);
        assert_eq!(
            Unique32(0..=4, U8).try_put(&vec![1u8, 2, 3], &mut buf),
            Ok(())
        );
        let mut pos = 1;
        assert_eq!(
            Unique32(0..=4, U8).take(&buf, &mut pos),
            Some(vec![1u8, 2, 3])
        );
        assert_eq!(pos, buf.len());

        // `wire_table!::try_encode_into` enforces `if $rule` guards for both `Copy` and mixed
        // `Copy`/`!Copy` fields, rolling back `out` on violation.
        let mut out = vec![0xaa];
        assert_eq!(
            tbl::try_encode_into(&RuledMsg::Paged { page: 5, total: 5 }, &mut out),
            Err(WireError::InvalidStructure)
        );
        assert_eq!(out, vec![0xaa]);
        assert_eq!(
            tbl::try_encode_into(
                &RuledMsg::Digest {
                    found: true,
                    data: Vec::new(),
                },
                &mut out,
            ),
            Err(WireError::InvalidStructure)
        );
        assert_eq!(out, vec![0xaa]);
        assert_eq!(
            tbl::try_encode_into(
                &RuledMsg::Digest {
                    found: false,
                    data: vec![1, 2],
                },
                &mut out,
            ),
            Err(WireError::InvalidStructure)
        );
        assert_eq!(out, vec![0xaa]);

        // Valid messages satisfying `if $rule` encode and round-trip cleanly:
        let ok1 = tbl::try_encode(&RuledMsg::Paged { page: 2, total: 5 }).unwrap();
        assert_eq!(
            tbl::decode(&ok1),
            Some(RuledMsg::Paged { page: 2, total: 5 })
        );
        let ok2 = tbl::try_encode(&RuledMsg::Digest {
            found: true,
            data: vec![9, 8],
        })
        .unwrap();
        assert_eq!(
            tbl::decode(&ok2),
            Some(RuledMsg::Digest {
                found: true,
                data: vec![9, 8],
            })
        );
    }

    #[test]
    fn decode_exact_accepts_exact_and_rejects_trailing_or_truncated() {
        let v_bytes = VarU64.try_encode(&16_384u64).unwrap();
        assert_eq!(VarU64.decode_exact(&v_bytes), Some(16_384));
        let mut trailing = v_bytes.clone();
        trailing.push(0x00);
        assert_eq!(VarU64.decode_exact(&trailing), None);
        assert_eq!(VarU64.decode_exact(&v_bytes[..v_bytes.len() - 1]), None);

        let b_bytes = Bytes(16).try_encode(&vec![0xaa, 0xbb, 0xcc]).unwrap();
        assert_eq!(
            Bytes(16).decode_exact(&b_bytes),
            Some(vec![0xaa, 0xbb, 0xcc])
        );
        let mut b_trailing = b_bytes.clone();
        b_trailing.push(0xff);
        assert_eq!(Bytes(16).decode_exact(&b_trailing), None);

        let list_codec = UniqueSorted32(1..=4, U16);
        let l_bytes = list_codec.try_encode(&vec![2u16, 7, 11]).unwrap();
        assert_eq!(list_codec.decode_exact(&l_bytes), Some(vec![2, 7, 11]));
        let mut l_trailing = l_bytes;
        l_trailing.push(0);
        assert_eq!(list_codec.decode_exact(&l_trailing), None);
    }
}
