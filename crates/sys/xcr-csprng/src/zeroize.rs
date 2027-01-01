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

//! Canonical volatile memory zeroization primitives (`zeroize_bytes`, `zeroize_slice`,
//! `zeroize_vec`), the [`Zeroize`] trait, and the [`Zeroizing`] RAII wrapper, shared across
//! cryptographic and secret-handling crates so secret material is never eliminated by dead-store
//! optimisation.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{Ordering, compiler_fence};

/// Overwrites every byte of `buf` with zero using volatile writes, then a `SeqCst` compiler
/// fence, so the wipe cannot be optimised away or moved after the memory is freed or reused.
///
/// # Examples
///
/// ```
/// let mut secret = [0xAAu8; 32];
/// xcr_csprng::zeroize_bytes(&mut secret);
/// assert_eq!(secret, [0u8; 32]);
/// ```
#[allow(unsafe_code)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` comes from a `&mut [u8]`, so it is non-null, aligned, initialised and
        // exclusively borrowed for the duration of the write.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// [`zeroize_bytes`] for a slice of any plain value type (words of a hash state, polynomial
/// coefficients, memory blocks): each element is overwritten with `T::default()` (zero for the
/// integer types) by a volatile write, then a `SeqCst` compiler fence.
///
/// # Padding bytes
///
/// `write_volatile(item, T::default())` overwrites the typed value representation of `T` and does
/// **not** guarantee wiping alignment or trailing padding bytes inside composite `struct` types.
/// For secret data stored in structs with padding, prefer fixed-size byte arrays or padding-free
/// `#[repr(C)]` types.
#[allow(unsafe_code)]
pub fn zeroize_slice<T: Copy + Default>(buf: &mut [T]) {
    for item in buf.iter_mut() {
        // SAFETY: `item` comes from a `&mut [T]`, so it is non-null, aligned, initialised and
        // exclusively borrowed; `T: Copy` means no destructor is skipped by overwriting it.
        unsafe { core::ptr::write_volatile(item, T::default()) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Wipes the whole allocation of `bytes`, including any spare capacity beyond its length
/// (where earlier, longer contents may remain), then empties it. The allocation is kept.
pub fn zeroize_vec(bytes: &mut Vec<u8>) {
    // Filling up to the capacity never reallocates.
    bytes.resize(bytes.capacity(), 0);
    zeroize_bytes(bytes);
    bytes.clear();
}

/// Compatibility alias for [`zeroize_bytes`].
#[inline]
pub fn wipe_bytes(buf: &mut [u8]) {
    zeroize_bytes(buf);
}

/// Compatibility alias for [`zeroize_slice`].
#[inline]
pub fn wipe_slice<T: Copy + Default>(buf: &mut [T]) {
    zeroize_slice(buf);
}

/// Compatibility alias for [`zeroize_vec`].
#[inline]
pub fn wipe_vec(bytes: &mut Vec<u8>) {
    zeroize_vec(bytes);
}

/// Trait for types whose backing secret storage can be overwritten with zeros using volatile
/// writes followed by a `SeqCst` compiler fence.
pub trait Zeroize {
    /// Overwrites the value's backing storage with zeros so the compiler cannot optimize the wipe
    /// away.
    fn zeroize(&mut self);
}

macro_rules! impl_zeroize_scalar {
    ($($t:ty),* $(,)?) => {
        $(
            impl Zeroize for $t {
                #[inline]
                fn zeroize(&mut self) {
                    zeroize_slice(core::slice::from_mut(self));
                }
            }
        )*
    };
}

impl_zeroize_scalar!(u8, u32, u64, u128, i32, i64);

impl<const N: usize> Zeroize for [u8; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_bytes(self);
    }
}

impl<const N: usize> Zeroize for [u32; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_slice(self);
    }
}

impl<const N: usize> Zeroize for [u64; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_slice(self);
    }
}

impl<const N: usize> Zeroize for [i32; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_slice(self);
    }
}

impl Zeroize for Vec<u8> {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_vec(self);
    }
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        let mut bytes = core::mem::take(self).into_bytes();
        zeroize_vec(&mut bytes);
        // `zeroize_vec` clears `bytes` to length 0 while keeping its wiped allocation; an empty
        // byte vector is always valid UTF-8, so restoring it preserves capacity without `unsafe`.
        if let Ok(empty) = String::from_utf8(bytes) {
            *self = empty;
        }
    }
}

/// RAII wrapper that calls [`Zeroize::zeroize`] on its inner value when dropped and redacts its
/// contents as `"[REDACTED]"` in [`fmt::Debug`] output.
///
/// Intentionally does not implement `Clone`, `Copy`, or `Display` so secret material is not
/// silently duplicated or logged.
///
/// # Examples
///
/// ```
/// use xcr_csprng::{Zeroize, Zeroizing};
///
/// let mut secret = Zeroizing::new([0x5Au8; 32]);
/// assert_eq!(format!("{secret:?}"), "[REDACTED]");
/// assert_eq!(secret[0], 0x5A);
/// secret.zeroize();
/// assert_eq!(*secret, [0u8; 32]);
/// ```
#[repr(transparent)]
pub struct Zeroizing<T: Zeroize>(T);

const _: () = {
    assert!(core::mem::size_of::<Zeroizing<[u8; 32]>>() == 32);
    assert!(core::mem::size_of::<Zeroizing<[u8; 64]>>() == 64);
    assert!(core::mem::align_of::<Zeroizing<[u8; 32]>>() == 1);
};

impl<T: Zeroize> Zeroizing<T> {
    /// Wraps `value` so it is zeroized automatically on drop.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T: Zeroize> From<T> for Zeroizing<T> {
    #[inline]
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<T: Zeroize + Default> Default for Zeroizing<T> {
    #[inline]
    fn default() -> Self {
        Self(T::default())
    }
}

impl<T: Zeroize> Deref for Zeroizing<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for Zeroizing<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: Zeroize> Zeroize for Zeroizing<T> {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
#[allow(unsafe_code)]
mod wipe_tests {
    use super::*;
    use alloc::format;

    #[test]
    fn wipes_every_byte_and_the_spare_capacity() {
        let mut a = [0xa5u8; 37];
        wipe_bytes(&mut a);
        assert_eq!(a, [0; 37]);

        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&[0x5a; 64]);
        v.truncate(10);
        let (ptr, cap) = (v.as_ptr(), v.capacity());
        wipe_vec(&mut v);
        assert!(v.is_empty());
        assert_eq!((v.as_ptr(), v.capacity()), (ptr, cap), "same allocation");
        let spare = v.spare_capacity_mut();
        // SAFETY: `wipe_vec` initialised the whole capacity before clearing the length.
        assert!(spare.iter().all(|b| unsafe { b.assume_init() } == 0));

        let mut words = [u64::MAX; 25];
        wipe_slice(&mut words);
        assert_eq!(words, [0; 25]);
        let mut coeffs = [-7i32; 256];
        wipe_slice(&mut coeffs);
        assert!(coeffs.iter().all(|&c| c == 0));
    }

    #[test]
    fn zeroize_trait_wipes_all_supported_types() {
        let mut s_u8 = 0xfeu8;
        s_u8.zeroize();
        assert_eq!(s_u8, 0);

        let mut s_u32 = 0xdead_beefu32;
        s_u32.zeroize();
        assert_eq!(s_u32, 0);

        let mut s_u64 = u64::MAX;
        s_u64.zeroize();
        assert_eq!(s_u64, 0);

        let mut s_u128 = u128::MAX;
        s_u128.zeroize();
        assert_eq!(s_u128, 0);

        let mut s_i32 = -42i32;
        s_i32.zeroize();
        assert_eq!(s_i32, 0);

        let mut s_i64 = i64::MIN;
        s_i64.zeroize();
        assert_eq!(s_i64, 0);

        let mut arr_u8 = [0x55u8; 32];
        arr_u8.zeroize();
        assert_eq!(arr_u8, [0u8; 32]);

        let mut arr_u32 = [0x1234_5678u32; 8];
        arr_u32.zeroize();
        assert_eq!(arr_u32, [0u32; 8]);

        let mut arr_u64 = [0x0102_0304_0506_0708u64; 4];
        arr_u64.zeroize();
        assert_eq!(arr_u64, [0u64; 4]);

        let mut arr_i32 = [-99i32; 16];
        arr_i32.zeroize();
        assert_eq!(arr_i32, [0i32; 16]);

        let mut vec = Vec::with_capacity(32);
        vec.extend_from_slice(&[0xcc; 32]);
        vec.truncate(8);
        vec.zeroize();
        assert!(vec.is_empty());
        let vec_clean = vec.spare_capacity_mut().iter().all(|b| {
            // SAFETY: `zeroize` overwrote the entire capacity before clearing `vec`.
            unsafe { b.assume_init() == 0 }
        });
        assert!(vec_clean);

        let mut secret = String::with_capacity(48);
        secret.push_str("super-secret-passphrase-with-spare-capacity");
        secret.truncate(5);
        let (ptr, cap) = (secret.as_ptr(), secret.capacity());
        secret.zeroize();
        assert!(secret.is_empty());
        assert_eq!((secret.as_ptr(), secret.capacity()), (ptr, cap));
        let mut backing = secret.into_bytes();
        let str_clean = backing.spare_capacity_mut().iter().all(|b| {
            // SAFETY: `String::zeroize` delegates to `zeroize_vec`, initializing the whole capacity.
            unsafe { b.assume_init() == 0 }
        });
        assert!(str_clean);
    }

    #[test]
    fn zeroizing_redacts_debug_and_supports_deref() {
        let mut key = Zeroizing::new([0x41u8; 4]);
        assert_eq!(&*key, b"AAAA");
        key[0] = 0x42;
        assert_eq!(&*key, b"BAAA");
        assert_eq!(format!("{key:?}"), "[REDACTED]");
        assert_eq!(format!("{key:#?}"), "[REDACTED]");
        assert!(!format!("{key:?}").contains("66"));

        let pass = Zeroizing::from(String::from("my-top-secret-password"));
        assert_eq!(format!("{pass:?}"), "[REDACTED]");
        assert!(!format!("{pass:?}").contains("secret"));

        let def: Zeroizing<[u8; 16]> = Zeroizing::default();
        assert_eq!(*def, [0u8; 16]);
    }

    #[test]
    fn zeroizing_wipes_on_drop() {
        struct SpyBuffer<'a>(&'a mut [u8; 32], &'a mut bool);

        impl Zeroize for SpyBuffer<'_> {
            fn zeroize(&mut self) {
                zeroize_bytes(self.0);
                *self.1 = true;
            }
        }

        let mut buf = [0xabu8; 32];
        let mut dropped = false;
        {
            let guard = Zeroizing::new(SpyBuffer(&mut buf, &mut dropped));
            assert_eq!((*guard).0[0], 0xab);
        }
        assert!(dropped, "Drop must invoke Zeroize::zeroize");
        assert_eq!(buf, [0u8; 32], "Drop must wipe backing secret bytes");
    }

    #[test]
    fn zeroizing_explicit_zeroize_wipes_inner() {
        let mut key = Zeroizing::new([0x77u8; 32]);
        key.zeroize();
        assert_eq!(*key, [0u8; 32]);
    }
}
