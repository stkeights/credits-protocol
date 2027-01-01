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

//! Codecs built from other codecs: optional fields, counted lists and tuples.

use super::{Codec, SampleMode, Sampler, U8, U16, U32, WireError};
use alloc::vec::Vec;

/// Cap on the initial `Vec::with_capacity` when decoding a length-prefixed list.
///
/// Even after validating `count <= remaining / min_encoded_bytes`, capping the initial capacity
/// prevents a hostile payload of minimal-size bytes (that fail decoding on the first item) from
/// triggering a massive upfront allocation. Valid longer lists grow naturally as items decode.
const MAX_INITIAL_LIST_CAPACITY: usize = 1024;

#[inline]
fn is_strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

/// An optional field: a byte that must be 1 or 0, then the value when it is 1.
pub struct Opt<C>(pub C);
impl<T, C: Codec<T>> Codec<Option<T>> for Opt<C> {
    fn put(&self, value: &Option<T>, out: &mut Vec<u8>) {
        match value {
            Some(v) => {
                out.push(1);
                self.0.put(v, out);
            }
            None => out.push(0),
        }
    }
    fn try_put(&self, value: &Option<T>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        match value {
            Some(v) => {
                out.push(1);
                if let Err(err) = self.0.try_put(v, out) {
                    out.truncate(start);
                    return Err(err);
                }
            }
            None => out.push(0),
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Option<T>> {
        match U8.take(bytes, pos)? {
            0 => Some(None),
            1 => self.0.take(bytes, pos).map(Some),
            _ => None,
        }
    }
    fn len(&self, value: &Option<T>) -> usize {
        1 + value.as_ref().map_or(0, |v| self.0.len(v))
    }
    fn min_encoded_bytes(&self) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> Option<T> {
        match s.mode {
            SampleMode::Smallest => None,
            _ => Some(self.0.sample(s)),
        }
    }
}

macro_rules! list_codec {
    ($(#[$doc:meta])* $name:ident, $count:ident, $int:ty) => {
        $(#[$doc])*
        pub struct $name<C>(pub core::ops::RangeInclusive<usize>, pub C);
        impl<T, C: Codec<T>> Codec<Vec<T>> for $name<C> {
            fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
                if let Err(err) = self.try_put(value, out) {
                    panic!(concat!(stringify!($name), "::put: {}"), err);
                }
            }
            fn try_put(&self, value: &Vec<T>, out: &mut Vec<u8>) -> Result<(), WireError> {
                let min = *self.0.start();
                let max = (*self.0.end()).min(<$int>::MAX as usize);
                let len = value.len();
                if len > max {
                    return Err(WireError::LengthOverflow { len, max });
                }
                if len < min {
                    return Err(WireError::LengthUnderflow { len, min });
                }
                let start = out.len();
                let Ok(count) = <$int>::try_from(len) else {
                    return Err(WireError::LengthOverflow { len, max });
                };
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
                let remaining = bytes.len().saturating_sub(*pos);
                let min_item = self.1.min_encoded_bytes().max(1);
                if !self.0.contains(&count) || count > remaining / min_item {
                    return None;
                }
                let mut items = Vec::with_capacity(count.min(MAX_INITIAL_LIST_CAPACITY));
                for _ in 0..count {
                    items.push(self.1.take(bytes, pos)?);
                }
                Some(items)
            }
            fn len(&self, value: &Vec<T>) -> usize {
                $count.len(&0) + value.iter().map(|v| self.1.len(v)).sum::<usize>()
            }
            fn min_encoded_bytes(&self) -> usize {
                size_of::<$int>()
                    .saturating_add((*self.0.start()).saturating_mul(self.1.min_encoded_bytes()))
            }
            fn sample(&self, s: &mut Sampler) -> Vec<T> {
                let count = s.count(*self.0.start(), (*self.0.end()).min(<$int>::MAX as usize));
                (0..count).map(|_| self.1.sample(s)).collect()
            }
        }
    };
}

list_codec!(
    /// A list with a one-byte count that must fall in the given range.
    List8,
    U8,
    u8
);
list_codec!(
    /// A list with a `u16` count that must fall in the given range.
    List16,
    U16,
    u16
);
list_codec!(
    /// A list with a `u32` count that must fall in the given range.
    List32,
    U32,
    u32
);

/// A list with a `u32` count in the given range in which no item may appear twice.
pub struct Unique32<C>(pub core::ops::RangeInclusive<usize>, pub C);
impl<T: Ord + Clone, C: Codec<T>> Codec<Vec<T>> for Unique32<C> {
    fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
        if let Err(err) = self.try_put(value, out) {
            #[allow(clippy::panic)]
            // FAIL-CLOSED: infallible-signature Codec::put aborts on bounds/uniqueness violation rather than silently corrupting wire output; fallible callers use try_put.
            {
                panic!("Unique32::put: {err}");
            }
        }
    }
    fn try_put(&self, value: &Vec<T>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let min = *self.0.start();
        let max = (*self.0.end()).min(u32::MAX as usize);
        let len = value.len();
        if len > max {
            return Err(WireError::LengthOverflow { len, max });
        }
        if len < min {
            return Err(WireError::LengthUnderflow { len, min });
        }
        let mut seen = alloc::collections::BTreeSet::new();
        for item in value {
            if !seen.insert(item) {
                return Err(WireError::InvalidStructure);
            }
        }
        let start = out.len();
        let Ok(count) = u32::try_from(len) else {
            return Err(WireError::LengthOverflow { len, max });
        };
        U32.put(&count, out);
        for item in value {
            if let Err(err) = self.1.try_put(item, out) {
                out.truncate(start);
                return Err(err);
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
        let count = U32.take(bytes, pos)? as usize;
        let remaining = bytes.len().saturating_sub(*pos);
        let min_item = self.1.min_encoded_bytes().max(1);
        if !self.0.contains(&count) || count > remaining / min_item {
            return None;
        }
        let mut items = Vec::with_capacity(count.min(MAX_INITIAL_LIST_CAPACITY));
        let mut seen = alloc::collections::BTreeSet::new();
        for _ in 0..count {
            let item = self.1.take(bytes, pos)?;
            if !seen.insert(item.clone()) {
                return None;
            }
            items.push(item);
        }
        Some(items)
    }
    fn len(&self, value: &Vec<T>) -> usize {
        4 + value.iter().map(|v| self.1.len(v)).sum::<usize>()
    }
    fn min_encoded_bytes(&self) -> usize {
        4usize.saturating_add((*self.0.start()).saturating_mul(self.1.min_encoded_bytes()))
    }
    fn sample(&self, s: &mut Sampler) -> Vec<T> {
        let count = s.count(*self.0.start(), (*self.0.end()).min(u32::MAX as usize));
        let mut items = Vec::with_capacity(count);
        let mut seen = alloc::collections::BTreeSet::new();
        while items.len() < count {
            let item = self.1.sample(s);
            if seen.insert(item.clone()) {
                items.push(item);
            }
        }
        items
    }
}

/// A list with a `u32` count in the given range whose items must be in strictly ascending
/// canonical order (`prev < item`).
///
/// Rejects both duplicates and unsorted input in `O(n)` on decode without allocating a set,
/// and enforces strict ascending order and length bounds on encode.
pub struct UniqueSorted32<C>(pub core::ops::RangeInclusive<usize>, pub C);
impl<T: Ord, C: Codec<T>> Codec<Vec<T>> for UniqueSorted32<C> {
    fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
        if let Err(err) = self.try_put(value, out) {
            #[allow(clippy::panic)]
            // FAIL-CLOSED: infallible-signature Codec::put aborts on bounds/ordering violation rather than silently corrupting wire output; fallible callers use try_put.
            {
                panic!("UniqueSorted32::put: {err}");
            }
        }
    }
    fn try_put(&self, value: &Vec<T>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let min = *self.0.start();
        let max = (*self.0.end()).min(u32::MAX as usize);
        let len = value.len();
        if len > max {
            return Err(WireError::LengthOverflow { len, max });
        }
        if len < min {
            return Err(WireError::LengthUnderflow { len, min });
        }
        if !is_strictly_sorted(value) {
            return Err(WireError::NotStrictlySorted);
        }
        let start = out.len();
        let Ok(count) = u32::try_from(len) else {
            return Err(WireError::LengthOverflow { len, max });
        };
        U32.put(&count, out);
        for item in value {
            if let Err(err) = self.1.try_put(item, out) {
                out.truncate(start);
                return Err(err);
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
        let count = U32.take(bytes, pos)? as usize;
        let remaining = bytes.len().saturating_sub(*pos);
        let min_item = self.1.min_encoded_bytes().max(1);
        if !self.0.contains(&count) || count > remaining / min_item {
            return None;
        }
        let mut items: Vec<T> = Vec::with_capacity(count.min(MAX_INITIAL_LIST_CAPACITY));
        for _ in 0..count {
            let item = self.1.take(bytes, pos)?;
            if let Some(prev) = items.last()
                && item <= *prev
            {
                return None;
            }
            items.push(item);
        }
        Some(items)
    }
    fn len(&self, value: &Vec<T>) -> usize {
        4 + value.iter().map(|v| self.1.len(v)).sum::<usize>()
    }
    fn min_encoded_bytes(&self) -> usize {
        4usize.saturating_add((*self.0.start()).saturating_mul(self.1.min_encoded_bytes()))
    }
    fn sample(&self, s: &mut Sampler) -> Vec<T> {
        let count = s.count(*self.0.start(), (*self.0.end()).min(u32::MAX as usize));
        let mut set = alloc::collections::BTreeSet::new();
        while set.len() < count {
            set.insert(self.1.sample(s));
        }
        set.into_iter().collect()
    }
}

macro_rules! tuple_codec {
    ($($c:ident $t:ident $i:tt),+) => {
        impl<$($t, $c: Codec<$t>),+> Codec<($($t,)+)> for ($($c,)+) {
            fn put(&self, value: &($($t,)+), out: &mut Vec<u8>) {
                if let Err(err) = self.try_put(value, out) {
                    panic!("tuple::put: {err}");
                }
            }
            fn try_put(&self, value: &($($t,)+), out: &mut Vec<u8>) -> Result<(), WireError> {
                let start = out.len();
                $(if let Err(err) = self.$i.try_put(&value.$i, out) {
                    out.truncate(start);
                    return Err(err);
                })+
                Ok(())
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<($($t,)+)> {
                Some(($(self.$i.take(bytes, pos)?,)+))
            }
            fn len(&self, value: &($($t,)+)) -> usize {
                0 $(+ self.$i.len(&value.$i))+
            }
            fn min_encoded_bytes(&self) -> usize {
                0usize $(.saturating_add(self.$i.min_encoded_bytes()))+
            }
            fn sample(&self, s: &mut Sampler) -> ($($t,)+) {
                ($(self.$i.sample(s),)+)
            }
        }
    };
}

tuple_codec!(C0 T0 0, C1 T1 1);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6, C7 T7 7);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6, C7 T7 7, C8 T8 8);
tuple_codec!(
    C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6, C7 T7 7, C8 T8 8, C9 T9 9
);
tuple_codec!(
    C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6, C7 T7 7, C8 T8 8, C9 T9 9,
    C10 T10 10
);
tuple_codec!(
    C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6, C7 T7 7, C8 T8 8, C9 T9 9,
    C10 T10 10, C11 T11 11
);
