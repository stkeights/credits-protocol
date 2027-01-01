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

//! **Backup Proof Suite `0x03`: Mersenne-31 (`M31` / `CM31` / `QM31`) + `SHAKE256-384` FRI STARK**
//! (`[E-06]`).
//!
//! Designed as a 100% algebraically and cryptographically independent backup STARK engine in case
//! Goldilocks (`p = 2^64 - 2^32 + 1`), RPO-256, or SHA-256 ever weakens:
//! - **Base field [`M31`]:** Mersenne-31 prime $p = 2^{31} - 1 = 2{,}147{,}483{,}647$.
//! - **FFT domain field [`CM31`]:** $\mathbb{F}_{p^2} = \text{M31}\[i\]/(i^2 + 1)$, whose
//!   multiplicative group has order $p^2 - 1 = 2^{32}(2^{30} - 1)$ (full 2-adicity `32`, enabling
//!   standard radix-2 NTT and disjoint cosets $\gamma \cdot H_{\text{lde}}$ for $\gamma = 2 + i$).
//! - **Challenge & FRI field [`QM31`]:** $\mathbb{F}_{p^4} = \text{CM31}\[u\]/(u^2 - (2 + i))$
//!   (field size $(2^{31} - 1)^4 \approx 2^{124}$ — >123.99-bit algebraic soundness).
//! - **Commitments & Fiat-Shamir:** FIPS 202 `SHAKE256` with `48`-byte (`384`-bit) digests
//!   (`128`-bit quantum BHT collision resistance, `192`-bit quantum Grover preimage resistance),
//!   completely independent of SHA-256 and RPO-256.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Debug;
use core::ops::{Add, AddAssign, Deref, DerefMut, Mul, MulAssign, Neg, Sub, SubAssign};

use xcr_crypto::{Shake256, zeroize_bytes, zeroize_slice, zeroize_vec};

use crate::par::{first_match, par_map, par_ranges};
use crate::proof::MAX_PROOF_BYTES;
use crate::verifier::{VerifyError, check_security_floor};
use crate::{PROOF_SUITE_BACKUP_M31_SHAKE256_V1, ProofEnvelope, StarkError, StarkParams};

/// Mersenne-31 prime $p = 2^{31} - 1 = 2{,}147{,}483{,}647$.
pub const P_M31: u32 = 0x7fff_ffff;

/// Two-adicity of `CM31*` ($|CM31^*| = 2^{32} \cdot (2^{30} - 1)$).
pub const CM31_TWO_ADICITY: u32 = 32;

/// 384-bit (`48`-byte) `SHAKE256` digest used by Suite `0x03` Merkle trees and transcripts.
pub type DigestShake384 = [u8; 48];

const M31_PROOF_VERSION: u8 = 1;
const LEAF_TAG: &str = "XCR.STARK.M31.MERKLE.LEAF.SHAKE256.V1";
const NODE_TAG: &str = "XCR.STARK.M31.MERKLE.NODE.SHAKE256.V1";
const TR_INIT_TAG: &str = "XCR.STARK.M31.TRANSCRIPT.SHAKE256.V1";
const TR_ABSORB_TAG: &str = "XCR.STARK.M31.ABSORB.SHAKE256.V1";
const TR_SQUEEZE_TAG: &str = "XCR.STARK.M31.SQUEEZE.SHAKE256.V1";
const TR_POW_TAG: &str = "XCR.STARK.M31.POW.SHAKE256.V1";
const RNG_TAG: &str = "XCR.STARK.M31.PROVER.RNG.SHAKE256.V1";

// ============================================================================================== //
// 1. Mersenne-31 (`M31`), Quadratic (`CM31`), and Quartic (`QM31`) fields                        //
// ============================================================================================== //

/// Element of the Mersenne-31 prime field $\mathbb{F}_{2^{31} - 1}$.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct M31(u32);

impl M31 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const TWO: Self = Self(2);
    pub const INV_TWO: Self = Self(P_M31.div_ceil(2)); // 2^30

    /// Reduces an arbitrary `u32` modulo `P_M31`.
    #[inline]
    pub const fn new(v: u32) -> Self {
        let s = (v & P_M31) + (v >> 31);
        Self(if s >= P_M31 { s - P_M31 } else { s })
    }

    /// Reduces an arbitrary `u64` modulo `P_M31`.
    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        let mut x = (v & (P_M31 as u64)) + (v >> 31);
        x = (x & (P_M31 as u64)) + (x >> 31);
        let r = x as u32;
        Self(if r >= P_M31 { r - P_M31 } else { r })
    }

    /// Parses a canonical `u32 < P_M31`, rejecting non-canonical inputs.
    #[inline]
    pub const fn from_canonical(v: u32) -> Option<Self> {
        if v < P_M31 { Some(Self(v)) } else { None }
    }

    #[inline]
    pub const fn value(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn add_const(self, rhs: Self) -> Self {
        let s = self.0 + rhs.0;
        Self(if s >= P_M31 { s - P_M31 } else { s })
    }

    #[inline]
    pub const fn sub_const(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(P_M31 - (rhs.0 - self.0))
        }
    }

    #[inline]
    pub const fn mul_const(self, rhs: Self) -> Self {
        let prod = (self.0 as u64) * (rhs.0 as u64);
        let lo = (prod & (P_M31 as u64)) as u32;
        let hi = (prod >> 31) as u32;
        let s = lo + hi;
        Self(if s >= P_M31 { s - P_M31 } else { s })
    }

    #[inline]
    pub const fn neg_const(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(P_M31 - self.0)
        }
    }

    #[inline]
    pub const fn pow_const(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc.mul_const(base);
            }
            base = base.mul_const(base);
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse ($a^{p-2}$). Panics on zero.
    #[inline]
    pub const fn inverse_const(self) -> Self {
        assert!(self.0 != 0, "M31 inverse of zero");
        self.pow_const((P_M31 - 2) as u64)
    }
}

impl Add for M31 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        self.add_const(rhs)
    }
}
impl AddAssign for M31 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = self.add_const(rhs);
    }
}
impl Sub for M31 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self.sub_const(rhs)
    }
}
impl SubAssign for M31 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = self.sub_const(rhs);
    }
}
impl Mul for M31 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_const(rhs)
    }
}
impl MulAssign for M31 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_const(rhs);
    }
}
impl Neg for M31 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        self.neg_const()
    }
}

/// Quadratic extension $\text{CM31} = \text{M31}\[i\]/(i^2 + 1)$ (`|CM31*| = 2^32 * (2^30 - 1)`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CM31 {
    pub re: M31,
    pub im: M31,
}

impl CM31 {
    pub const ZERO: Self = Self {
        re: M31::ZERO,
        im: M31::ZERO,
    };
    pub const ONE: Self = Self {
        re: M31::ONE,
        im: M31::ZERO,
    };
    /// Quadratic non-residue $\gamma = 2 + i$ (norm $5$, Legendre symbol $-1$ mod $2^{31}-1$).
    pub const NON_RESIDUE: Self = Self {
        re: M31::new(2),
        im: M31::ONE,
    };
    /// Coset offset $\delta = g_{2^{32}}$ (primitive $2^{32}$-th root of unity): disjoint from
    /// $H_{\text{lde}}$ for every $\text{lde} = 2^m \le 2^{31}$, and satisfies
    /// $\overline{u} = -u^{-1}$ at every coset point $u = \delta \cdot w^j$, enabling exact
    /// algebraic base-field `M31` membership verification on $H_n$.
    pub const COSET_OFFSET: Self = Self::TWO_ADIC_GENERATOR;
    /// Primitive $2^{32}$-th root of unity in `CM31*`: $\gamma^{2^{30} - 1}$.
    pub const TWO_ADIC_GENERATOR: Self = Self::NON_RESIDUE.pow_const((1u64 << 30) - 1);

    #[inline]
    pub const fn new(re: M31, im: M31) -> Self {
        Self { re, im }
    }

    #[inline]
    pub const fn from_m31(re: M31) -> Self {
        Self { re, im: M31::ZERO }
    }

    /// Frobenius complex conjugate $\overline{a + bi} = (a + bi)^p = a - bi$ in `CM31`.
    #[inline]
    pub const fn conj(self) -> Self {
        Self {
            re: self.re,
            im: self.im.neg_const(),
        }
    }

    #[inline]
    pub const fn add_const(self, rhs: Self) -> Self {
        Self {
            re: self.re.add_const(rhs.re),
            im: self.im.add_const(rhs.im),
        }
    }

    #[inline]
    pub const fn sub_const(self, rhs: Self) -> Self {
        Self {
            re: self.re.sub_const(rhs.re),
            im: self.im.sub_const(rhs.im),
        }
    }

    #[inline]
    pub const fn neg_const(self) -> Self {
        Self {
            re: self.re.neg_const(),
            im: self.im.neg_const(),
        }
    }

    #[inline]
    pub const fn mul_const(self, rhs: Self) -> Self {
        let ac = self.re.mul_const(rhs.re);
        let bd = self.im.mul_const(rhs.im);
        let ad = self.re.mul_const(rhs.im);
        let bc = self.im.mul_const(rhs.re);
        Self {
            re: ac.sub_const(bd),
            im: ad.add_const(bc),
        }
    }

    #[inline]
    pub const fn mul_non_residue(self) -> Self {
        // (re + im * i) * (2 + i) = (2*re - im) + (re + 2*im) * i
        let r2 = self.re.add_const(self.re);
        let i2 = self.im.add_const(self.im);
        Self {
            re: r2.sub_const(self.im),
            im: self.re.add_const(i2),
        }
    }

    #[inline]
    pub const fn pow_const(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc.mul_const(base);
            }
            base = base.mul_const(base);
            exp >>= 1;
        }
        acc
    }

    #[inline]
    pub const fn inverse_const(self) -> Self {
        let norm = self
            .re
            .mul_const(self.re)
            .add_const(self.im.mul_const(self.im));
        let inv = norm.inverse_const();
        Self {
            re: self.re.mul_const(inv),
            im: self.im.neg_const().mul_const(inv),
        }
    }
}

impl From<M31> for CM31 {
    #[inline]
    fn from(v: M31) -> Self {
        Self::from_m31(v)
    }
}
impl Add for CM31 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        self.add_const(rhs)
    }
}
impl AddAssign for CM31 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = self.add_const(rhs);
    }
}
impl Sub for CM31 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self.sub_const(rhs)
    }
}
impl SubAssign for CM31 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = self.sub_const(rhs);
    }
}
impl Mul for CM31 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_const(rhs)
    }
}
impl MulAssign for CM31 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_const(rhs);
    }
}
impl Neg for CM31 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        self.neg_const()
    }
}

/// Quartic extension $\text{QM31} = \text{CM31}\[u\]/(u^2 - (2 + i))$ (`~124`-bit field).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QM31 {
    pub c0: CM31,
    pub c1: CM31,
}

impl QM31 {
    pub const ZERO: Self = Self {
        c0: CM31::ZERO,
        c1: CM31::ZERO,
    };
    pub const ONE: Self = Self {
        c0: CM31::ONE,
        c1: CM31::ZERO,
    };

    #[inline]
    pub const fn new(c0: CM31, c1: CM31) -> Self {
        Self { c0, c1 }
    }

    #[inline]
    pub const fn from_m31_array(a: [M31; 4]) -> Self {
        Self {
            c0: CM31::new(a[0], a[1]),
            c1: CM31::new(a[2], a[3]),
        }
    }

    #[inline]
    pub const fn from_cm31(c0: CM31) -> Self {
        Self { c0, c1: CM31::ZERO }
    }

    #[inline]
    pub const fn mul_const(self, rhs: Self) -> Self {
        let ac = self.c0.mul_const(rhs.c0);
        let bd = self.c1.mul_const(rhs.c1).mul_non_residue();
        let ad = self.c0.mul_const(rhs.c1);
        let bc = self.c1.mul_const(rhs.c0);
        Self {
            c0: ac.add_const(bd),
            c1: ad.add_const(bc),
        }
    }

    #[inline]
    pub const fn inverse_const(self) -> Self {
        let a2 = self.c0.mul_const(self.c0);
        let b2 = self.c1.mul_const(self.c1).mul_non_residue();
        let denom = a2.sub_const(b2).inverse_const();
        Self {
            c0: self.c0.mul_const(denom),
            c1: self.c1.neg_const().mul_const(denom),
        }
    }
}

impl From<M31> for QM31 {
    #[inline]
    fn from(v: M31) -> Self {
        Self::from_cm31(CM31::from_m31(v))
    }
}
impl From<CM31> for QM31 {
    #[inline]
    fn from(v: CM31) -> Self {
        Self::from_cm31(v)
    }
}
impl Add for QM31 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 + rhs.c0,
            c1: self.c1 + rhs.c1,
        }
    }
}
impl AddAssign for QM31 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.c0 += rhs.c0;
        self.c1 += rhs.c1;
    }
}
impl Sub for QM31 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 - rhs.c0,
            c1: self.c1 - rhs.c1,
        }
    }
}
impl SubAssign for QM31 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        self.c0 -= rhs.c0;
        self.c1 -= rhs.c1;
    }
}
impl Mul for QM31 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_const(rhs)
    }
}
impl MulAssign for QM31 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_const(rhs);
    }
}
impl Neg for QM31 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self {
            c0: -self.c0,
            c1: -self.c1,
        }
    }
}

/// Trait shared across [`M31`], [`CM31`], and [`QM31`] so [`M31Air`] constraints evaluate
/// uniformly over base, domain, and quartic extension elements.
mod sealed {
    pub trait Sealed {}
    impl Sealed for super::M31 {}
    impl Sealed for super::CM31 {}
    impl Sealed for super::QM31 {}
}

pub trait M31FieldElement:
    sealed::Sealed
    + Copy
    + Clone
    + Debug
    + PartialEq
    + Eq
    + Default
    + Send
    + Sync
    + Add<Output = Self>
    + AddAssign
    + Sub<Output = Self>
    + SubAssign
    + Mul<Output = Self>
    + MulAssign
    + Neg<Output = Self>
    + From<M31>
{
    const ZERO: Self;
    const ONE: Self;
    const BYTES: usize;

    fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc *= base;
            }
            base *= base;
            exp >>= 1;
        }
        acc
    }

    fn inverse(self) -> Self;
    fn mul_m31(self, rhs: M31) -> Self;
    fn write_bytes(self, out: &mut Vec<u8>);
    fn read_bytes(bytes: &[u8]) -> Option<Self>;
}

impl M31FieldElement for M31 {
    const ZERO: Self = Self::ZERO;
    const ONE: Self = Self::ONE;
    const BYTES: usize = 4;

    #[inline]
    fn inverse(self) -> Self {
        self.inverse_const()
    }
    #[inline]
    fn mul_m31(self, rhs: M31) -> Self {
        self * rhs
    }
    #[inline]
    fn write_bytes(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
    #[inline]
    fn read_bytes(bytes: &[u8]) -> Option<Self> {
        let raw = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
        Self::from_canonical(raw)
    }
}

impl M31FieldElement for CM31 {
    const ZERO: Self = Self::ZERO;
    const ONE: Self = Self::ONE;
    const BYTES: usize = 8;

    #[inline]
    fn inverse(self) -> Self {
        self.inverse_const()
    }
    #[inline]
    fn mul_m31(self, rhs: M31) -> Self {
        Self::new(self.re * rhs, self.im * rhs)
    }
    #[inline]
    fn write_bytes(self, out: &mut Vec<u8>) {
        self.re.write_bytes(out);
        self.im.write_bytes(out);
    }
    #[inline]
    fn read_bytes(bytes: &[u8]) -> Option<Self> {
        let re = M31::read_bytes(bytes.get(..4)?)?;
        let im = M31::read_bytes(bytes.get(4..8)?)?;
        Some(Self::new(re, im))
    }
}

impl M31FieldElement for QM31 {
    const ZERO: Self = Self::ZERO;
    const ONE: Self = Self::ONE;
    const BYTES: usize = 16;

    #[inline]
    fn inverse(self) -> Self {
        self.inverse_const()
    }
    #[inline]
    fn mul_m31(self, rhs: M31) -> Self {
        Self::new(self.c0.mul_m31(rhs), self.c1.mul_m31(rhs))
    }
    #[inline]
    fn write_bytes(self, out: &mut Vec<u8>) {
        self.c0.write_bytes(out);
        self.c1.write_bytes(out);
    }
    #[inline]
    fn read_bytes(bytes: &[u8]) -> Option<Self> {
        let c0 = CM31::read_bytes(bytes.get(..8)?)?;
        let c1 = CM31::read_bytes(bytes.get(8..16)?)?;
        Some(Self::new(c0, c1))
    }
}

fn batch_inverse<E: M31FieldElement>(xs: &[E]) -> Vec<E> {
    if xs.is_empty() {
        return Vec::new();
    }
    let mut prefix = Vec::with_capacity(xs.len());
    let mut acc = E::ONE;
    for &x in xs {
        prefix.push(acc);
        acc *= x;
    }
    let mut inv = acc.inverse();
    let mut out = vec![E::ZERO; xs.len()];
    for i in (0..xs.len()).rev() {
        out[i] = inv * prefix[i];
        inv *= xs[i];
    }
    out
}

// ============================================================================================== //
// 2. Polynomial NTT / INTT over `CM31` and `QM31`                                                //
// ============================================================================================== //

/// Primitive `n`-th root of unity in `CM31*` (`n` power of two, `1 <= n <= 2^32`).
#[inline]
pub fn cm31_domain_root(n: usize) -> CM31 {
    assert!(n.is_power_of_two() && n.trailing_zeros() <= CM31_TWO_ADICITY);
    let shift = CM31_TWO_ADICITY - n.trailing_zeros();
    if shift == 32 {
        CM31::ONE
    } else {
        CM31::TWO_ADIC_GENERATOR.pow_const(1u64 << shift)
    }
}

fn bit_reverse<T>(a: &mut [T]) {
    let n = a.len();
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - bits);
        if i < j {
            a.swap(i, j);
        }
    }
}

fn ntt_cm31_in_place(a: &mut [CM31], invert: bool) {
    let n = a.len();
    if n <= 1 {
        return;
    }
    debug_assert!(n.is_power_of_two());
    bit_reverse(a);
    let mut len = 2usize;
    while len <= n {
        let wlen = if invert {
            cm31_domain_root(len).inverse_const()
        } else {
            cm31_domain_root(len)
        };
        let half = len / 2;
        for chunk in a.chunks_exact_mut(len) {
            let mut w = CM31::ONE;
            for j in 0..half {
                let u = chunk[j];
                let v = chunk[j + half] * w;
                chunk[j] = u + v;
                chunk[j + half] = u - v;
                w *= wlen;
            }
        }
        len <<= 1;
    }
    if invert {
        let inv_n = CM31::from_m31(M31::new(n as u32).inverse_const());
        for x in a.iter_mut() {
            *x *= inv_n;
        }
    }
}

fn ntt_qm31_in_place(a: &mut [QM31], invert: bool) {
    let n = a.len();
    if n <= 1 {
        return;
    }
    debug_assert!(n.is_power_of_two());
    bit_reverse(a);
    let mut len = 2usize;
    while len <= n {
        let wlen = QM31::from_cm31(if invert {
            cm31_domain_root(len).inverse_const()
        } else {
            cm31_domain_root(len)
        });
        let half = len / 2;
        for chunk in a.chunks_exact_mut(len) {
            let mut w = QM31::ONE;
            for j in 0..half {
                let u = chunk[j];
                let v = chunk[j + half] * w;
                chunk[j] = u + v;
                chunk[j + half] = u - v;
                w *= wlen;
            }
        }
        len <<= 1;
    }
    if invert {
        let inv_n = QM31::from(M31::new(n as u32).inverse_const());
        for x in a.iter_mut() {
            *x *= inv_n;
        }
    }
}

fn coset_interpolate_cm31(evals: &[CM31], offset: CM31) -> Vec<CM31> {
    let mut coeffs = evals.to_vec();
    ntt_cm31_in_place(&mut coeffs, true);
    if offset != CM31::ONE {
        let inv_off = offset.inverse_const();
        let mut scale = CM31::ONE;
        for c in &mut coeffs {
            *c *= scale;
            scale *= inv_off;
        }
    }
    coeffs
}

fn coset_evaluate_cm31(coeffs: &[CM31], offset: CM31, domain_len: usize) -> Vec<CM31> {
    let mut buf = vec![CM31::ZERO; domain_len];
    let mut scale = CM31::ONE;
    for (dst, &c) in buf.iter_mut().zip(coeffs) {
        *dst = c * scale;
        scale *= offset;
    }
    ntt_cm31_in_place(&mut buf, false);
    buf
}

fn coset_interpolate_qm31(evals: &[QM31], offset: CM31) -> Vec<QM31> {
    let mut coeffs = evals.to_vec();
    ntt_qm31_in_place(&mut coeffs, true);
    if offset != CM31::ONE {
        let inv_off = QM31::from_cm31(offset.inverse_const());
        let mut scale = QM31::ONE;
        for c in &mut coeffs {
            *c *= scale;
            scale *= inv_off;
        }
    }
    coeffs
}

fn coset_evaluate_qm31(coeffs: &[QM31], offset: CM31, domain_len: usize) -> Vec<QM31> {
    let mut buf = vec![QM31::ZERO; domain_len];
    let off = QM31::from_cm31(offset);
    let mut scale = QM31::ONE;
    for (dst, &c) in buf.iter_mut().zip(coeffs) {
        *dst = c * scale;
        scale *= off;
    }
    ntt_qm31_in_place(&mut buf, false);
    buf
}

fn eval_cm31_at_qm31(coeffs: &[CM31], x: QM31) -> QM31 {
    let mut acc = QM31::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + QM31::from_cm31(c);
    }
    acc
}

fn eval_qm31(coeffs: &[QM31], x: QM31) -> QM31 {
    let mut acc = QM31::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

// ============================================================================================== //
// 3. SHAKE256-384 Merkle Tree & Fiat-Shamir Transcript                                           //
// ============================================================================================== //

/// Domain-separated length-prefixed `SHAKE256` producing a 48-byte (`384`-bit) digest.
#[must_use]
pub fn shake256_384(tag: &str, parts: &[&[u8]]) -> DigestShake384 {
    let mut s = Shake256::new();
    let tag_len = u32::try_from(tag.len()).unwrap_or(u32::MAX);
    let parts_len = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    s.update(&tag_len.to_le_bytes());
    s.update(tag.as_bytes());
    s.update(&parts_len.to_le_bytes());
    for part in parts {
        s.update(&(part.len() as u64).to_le_bytes());
        s.update(part);
    }
    let mut out = [0u8; 48];
    s.finalize_xof().squeeze(&mut out);
    out
}

fn hash_leaf_shake(bytes: &[u8]) -> DigestShake384 {
    shake256_384(LEAF_TAG, &[bytes])
}

fn hash_node_shake(left: &DigestShake384, right: &DigestShake384) -> DigestShake384 {
    shake256_384(NODE_TAG, &[left, right])
}

/// Complete binary Merkle tree over `SHAKE256-384` digests (`128`-bit quantum BHT collision bound).
pub struct Shake256MerkleTree {
    layers: Vec<Vec<DigestShake384>>,
}

impl Shake256MerkleTree {
    /// Fallibly builds a `SHAKE256-384` Merkle tree, returning `None` if `leaves.len()` is not
    /// a power of two.
    pub fn try_new(leaves: Vec<DigestShake384>) -> Option<Self> {
        if !leaves.len().is_power_of_two() {
            return None;
        }
        let mut layers = vec![leaves];
        while let Some(prev) = layers.last() {
            if prev.len() <= 1 {
                break;
            }
            let next = prev
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| hash_node_shake(&p[0], &p[1]))
                .collect();
            layers.push(next);
        }
        Some(Self { layers })
    }

    pub fn new(leaves: Vec<DigestShake384>) -> Self {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_new.
        Self::try_new(leaves).expect("SHAKE256 Merkle leaf count must be a power of two")
    }

    pub fn root(&self) -> DigestShake384 {
        self.layers
            .last()
            .and_then(|l| l.first().copied())
            .unwrap_or([0u8; 48])
    }

    /// Deduplicated batch authentication path for sorted, distinct leaf indices.
    pub fn prove_batch(&self, indices: &[usize]) -> Vec<DigestShake384> {
        let mut proof = Vec::new();
        let mut level: Vec<usize> = indices.to_vec();
        for layer in &self.layers[..self.layers.len() - 1] {
            let mut next = Vec::with_capacity(level.len());
            let mut i = 0;
            while i < level.len() {
                let idx = level[i];
                if idx & 1 == 0 && level.get(i + 1) == Some(&(idx + 1)) {
                    i += 2;
                } else {
                    proof.push(layer[idx ^ 1]);
                    i += 1;
                }
                next.push(idx >> 1);
            }
            level = next;
        }
        proof
    }

    /// Verifies a deduplicated batch authentication path against `root`.
    #[must_use]
    pub fn verify_batch(
        root: &DigestShake384,
        depth: usize,
        leaves: &[(usize, &[u8])],
        proof: &[DigestShake384],
    ) -> bool {
        let Some(&(last_idx, _)) = leaves.last() else {
            return false;
        };
        if depth >= usize::BITS as usize
            || !leaves.windows(2).all(|w| w[0].0 < w[1].0)
            || last_idx >> depth != 0
        {
            return false;
        }
        let mut level: Vec<(usize, DigestShake384)> = leaves
            .iter()
            .map(|(i, b)| (*i, hash_leaf_shake(b)))
            .collect();
        let mut siblings = proof.iter();
        for _ in 0..depth {
            let mut next = Vec::with_capacity(level.len());
            let mut i = 0;
            while i < level.len() {
                let (idx, h) = level[i];
                let parent = if idx & 1 == 0 {
                    match level.get(i + 1) {
                        Some(&(j, right)) if j == idx + 1 => {
                            i += 1;
                            hash_node_shake(&h, &right)
                        }
                        _ => match siblings.next() {
                            Some(s) => hash_node_shake(&h, s),
                            None => return false,
                        },
                    }
                } else {
                    match siblings.next() {
                        Some(s) => hash_node_shake(s, &h),
                        None => return false,
                    }
                };
                next.push((idx >> 1, parent));
                i += 1;
            }
            level = next;
        }
        siblings.next().is_none() && level.len() == 1 && &level[0].1 == root
    }
}

/// Domain-separated Fiat-Shamir transcript backed by `SHAKE256-384`.
pub struct Shake256Transcript {
    state: DigestShake384,
    counter: u64,
}

impl Shake256Transcript {
    pub fn new(label: &[u8]) -> Self {
        Self {
            state: shake256_384(TR_INIT_TAG, &[label]),
            counter: 0,
        }
    }

    pub fn absorb(&mut self, bytes: &[u8]) {
        self.state = shake256_384(TR_ABSORB_TAG, &[&self.state, bytes]);
        self.counter = 0;
    }

    fn squeeze(&mut self) -> DigestShake384 {
        let block = shake256_384(TR_SQUEEZE_TAG, &[&self.state, &self.counter.to_le_bytes()]);
        self.counter += 1;
        block
    }

    pub(crate) fn draw_m31(&mut self) -> M31 {
        loop {
            let block = self.squeeze();
            for chunk in block.as_chunks::<4>().0 {
                let v = u32::from_le_bytes(*chunk) & P_M31;
                if v < P_M31 {
                    return M31(v);
                }
            }
        }
    }

    pub(crate) fn draw_qm31(&mut self) -> QM31 {
        QM31::from_m31_array([
            self.draw_m31(),
            self.draw_m31(),
            self.draw_m31(),
            self.draw_m31(),
        ])
    }

    pub(crate) fn draw_index(&mut self, bound: usize) -> usize {
        debug_assert!(bound.is_power_of_two());
        let block = self.squeeze();
        (u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]) as usize)
            & (bound - 1)
    }

    fn pow_ok(&self, nonce: u64, bits: u32) -> bool {
        let h = shake256_384(TR_POW_TAG, &[&self.state, &nonce.to_le_bytes()]);
        let lead =
            u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]).leading_zeros();
        lead >= bits
    }

    pub fn grind(&mut self, bits: u32) -> u64 {
        let nonce = first_match(|n| self.pow_ok(n, bits));
        self.absorb(&nonce.to_le_bytes());
        nonce
    }

    #[must_use]
    pub fn check_pow(&mut self, nonce: u64, bits: u32) -> bool {
        let ok = self.pow_ok(nonce, bits);
        self.absorb(&nonce.to_le_bytes());
        ok
    }
}

struct M31MaskPrf {
    seed: [u8; 32],
    counter: u64,
}

impl M31MaskPrf {
    fn m31(&mut self) -> M31 {
        loop {
            let h = shake256_384(RNG_TAG, &[&self.seed, &self.counter.to_le_bytes()]);
            self.counter += 1;
            let v = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) & P_M31;
            if v < P_M31 {
                return M31(v);
            }
        }
    }

    fn cm31(&mut self) -> CM31 {
        CM31::new(self.m31(), self.m31())
    }

    fn qm31(&mut self) -> QM31 {
        QM31::new(self.cm31(), self.cm31())
    }
}

impl Drop for M31MaskPrf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        zeroize_slice(core::slice::from_mut(&mut self.counter));
    }
}

/// RAII wrapper volatile-zeroizing a `Vec<T>` of field elements on drop (including early errors).
struct ZeroizeM31Vec<T: Copy + Default>(Vec<T>);

impl<T: Copy + Default> Deref for ZeroizeM31Vec<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Copy + Default> DerefMut for ZeroizeM31Vec<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Copy + Default> Drop for ZeroizeM31Vec<T> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

/// RAII wrapper volatile-zeroizing every row of a field-element matrix on drop.
struct ZeroizeM31Matrix<T: Copy + Default>(Vec<Vec<T>>);

impl<T: Copy + Default> Deref for ZeroizeM31Matrix<T> {
    type Target = [Vec<T>];
    #[inline]
    fn deref(&self) -> &[Vec<T>] {
        &self.0
    }
}

impl<T: Copy + Default> DerefMut for ZeroizeM31Matrix<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [Vec<T>] {
        &mut self.0
    }
}

impl<T: Copy + Default> Drop for ZeroizeM31Matrix<T> {
    fn drop(&mut self) {
        for row in &mut self.0 {
            zeroize_slice(row);
        }
    }
}

/// RAII wrapper volatile-zeroizing every serialized Merkle leaf byte buffer on drop.
struct ZeroizeM31BytesMatrix(Vec<Vec<u8>>);

impl Deref for ZeroizeM31BytesMatrix {
    type Target = [Vec<u8>];
    #[inline]
    fn deref(&self) -> &[Vec<u8>] {
        &self.0
    }
}

impl Drop for ZeroizeM31BytesMatrix {
    fn drop(&mut self) {
        for row in &mut self.0 {
            zeroize_vec(row);
        }
    }
}

// ============================================================================================== //
// 4. M31 AIR trait, Layout, Proof encoding, Prover, and Verifier                                 //
// ============================================================================================== //

/// Boundary constraint pinning `trace[column][row] == value` in an [`M31Air`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct M31BoundaryConstraint {
    pub column: usize,
    pub row: usize,
    pub value: M31,
}

/// Algebraic Intermediate Representation over the Mersenne-31 field ([`M31`]).
pub trait M31Air: crate::__sealed::Sealed + Sync {
    fn id(&self) -> &'static str;
    fn width(&self) -> usize;
    fn trace_rows(&self) -> usize;
    fn constraint_degree(&self) -> usize;
    fn num_constraints(&self) -> usize;

    fn periodic_columns(&self) -> Vec<Vec<M31>> {
        Vec::new()
    }

    fn evaluate<E: M31FieldElement>(
        &self,
        current: &[E],
        next: &[E],
        periodic: &[E],
        out: &mut [E],
    );

    fn boundaries(&self) -> Vec<M31BoundaryConstraint>;
    fn public_inputs(&self) -> Vec<u8>;
}

/// Recommended production parameter set for Suite `0x03` (`M31/QM31 + SHAKE256-384` FRI):
/// blowup `32`, `48` queries, `20` grinding bits, arity-2 FRI folding, remainder degree `16`.
pub const M31_BACKUP_PARAMS: StarkParams = StarkParams {
    blowup: 32,
    queries: 48,
    grinding_bits: 20,
    fri_arity: 2,
    remainder_degree: 16,
};

struct M31Layout {
    rows: usize,
    width: usize,
    n: usize,
    lde: usize,
    zk: usize,
    chunk_size: usize,
    chunks: usize,
    fri_layers: usize,
    remainder_len: usize,
    offset: CM31,
    g: CM31,
    w: CM31,
    periodic: Vec<Vec<M31>>,
    boundaries: Vec<M31BoundaryConstraint>,
    num_constraints: usize,
}

impl M31Layout {
    fn new<A: M31Air>(air: &A, params: &StarkParams) -> Result<Self, StarkError> {
        if !params.blowup.is_power_of_two() || params.blowup < 2 {
            return Err(StarkError::InvalidParams(
                "blowup must be power of two >= 2",
            ));
        }
        if air.constraint_degree() == 0 || air.constraint_degree() >= params.blowup {
            return Err(StarkError::InvalidParams(
                "constraint degree must be in 1..blowup",
            ));
        }
        if params.queries == 0 || params.queries > 255 || params.grinding_bits > 32 {
            return Err(StarkError::InvalidParams(
                "1..255 queries, <= 32 grinding bits",
            ));
        }
        if params.fri_arity != 2 {
            return Err(StarkError::InvalidParams(
                "M31 suite requires fri_arity == 2",
            ));
        }
        if !params.remainder_degree.is_power_of_two() || params.remainder_degree < 2 {
            return Err(StarkError::InvalidParams(
                "remainder degree must be power of two >= 2",
            ));
        }
        let rows = air.trace_rows();
        let width = air.width();
        if rows < 2 || width == 0 {
            return Err(StarkError::InvalidTrace("need >= 2 rows and >= 1 column"));
        }
        let periodic = air.periodic_columns();
        if periodic
            .iter()
            .any(|c| c.len() < 2 || !c.len().is_power_of_two())
        {
            return Err(StarkError::InvalidParams(
                "periodic columns need power-of-two length >= 2",
            ));
        }
        let boundaries = air.boundaries();
        if boundaries
            .iter()
            .any(|b| b.row >= rows || b.column >= width)
        {
            return Err(StarkError::InvalidParams("boundary outside trace"));
        }
        // Reserve `4 * queries + 10` random M31 rows per column (strictly exceeding the
        // `2 * queries + 9` independent M31 linear functionals revealed by trace openings,
        // `ood_trace`, `ood_trace_next`, and `trace_const_terms`).
        let zk = if params.queries == 0 {
            0
        } else {
            params.zk() + 4
        };
        let longest_period = periodic.iter().map(Vec::len).max().unwrap_or(0);
        let min_rows = rows
            .checked_add(zk)
            .ok_or(StarkError::InvalidParams("trace too long"))?;
        let min_rem = params
            .remainder_degree
            .checked_mul(2)
            .ok_or(StarkError::InvalidParams("remainder too large"))?;
        let n = min_rows
            .max(longest_period)
            .max(min_rem)
            .max(16)
            .checked_next_power_of_two()
            .ok_or(StarkError::InvalidParams("trace too long"))?;
        let lde = n
            .checked_mul(params.blowup)
            .ok_or(StarkError::InvalidParams("LDE overflow"))?;
        if lde.trailing_zeros() >= CM31_TWO_ADICITY {
            return Err(StarkError::InvalidParams("LDE exceeds CM31 2-adicity"));
        }
        let d = air.constraint_degree();
        let comp_bound = (d * (n - 1) + 2 - rows).max(n - 1);
        let chunk_size = n - zk;
        let chunks = comp_bound.div_ceil(chunk_size).max(2);
        let mut bound = n / 2;
        let mut size = lde / 2;
        let mut fri_layers = 0;
        while bound > params.remainder_degree {
            if bound < 2 || size < 2 {
                return Err(StarkError::InvalidParams("FRI fold exceeds domain"));
            }
            bound /= 2;
            size /= 2;
            fri_layers += 1;
        }
        Ok(Self {
            rows,
            width,
            n,
            lde,
            zk,
            chunk_size,
            chunks,
            fri_layers,
            remainder_len: bound,
            offset: CM31::COSET_OFFSET,
            g: cm31_domain_root(n),
            w: cm31_domain_root(lde),
            periodic,
            boundaries,
            num_constraints: air.num_constraints(),
        })
    }

    fn init_transcript<A: M31Air>(&self, air: &A, params: &StarkParams) -> Shake256Transcript {
        let mut tr = Shake256Transcript::new(air.id().as_bytes());
        tr.absorb(&air.public_inputs());
        tr.absorb(&params.to_bytes());
        let mut shape = Vec::with_capacity(24);
        shape.extend_from_slice(&(self.rows as u64).to_le_bytes());
        shape.extend_from_slice(&(self.width as u64).to_le_bytes());
        shape.extend_from_slice(&(self.num_constraints as u64).to_le_bytes());
        tr.absorb(&shape);
        tr
    }

    fn transition_zerofier_inv(&self, x: QM31) -> QM31 {
        let mut excluded = QM31::ONE;
        let mut gr = self.g.pow_const((self.rows - 1) as u64);
        for _ in (self.rows - 1)..self.n {
            excluded *= x - QM31::from_cm31(gr);
            gr *= self.g;
        }
        excluded * (x.pow(self.n as u64) - QM31::ONE).inverse()
    }

    fn periodic_polys(&self) -> Vec<Vec<CM31>> {
        self.periodic
            .iter()
            .map(|cycle| {
                let cm: Vec<CM31> = cycle.iter().copied().map(CM31::from_m31).collect();
                coset_interpolate_cm31(&cm, CM31::ONE)
            })
            .collect()
    }

    fn composition_at<A: M31Air>(
        &self,
        air: &A,
        alphas: &[QM31],
        betas: &[QM31],
        at_z: &[QM31],
        at_zg: &[QM31],
        z: QM31,
    ) -> QM31 {
        let periodic_at_z: Vec<QM31> = self
            .periodic_polys()
            .iter()
            .zip(&self.periodic)
            .map(|(coeffs, cycle)| eval_cm31_at_qm31(coeffs, z.pow((self.n / cycle.len()) as u64)))
            .collect();
        let mut out = vec![QM31::ZERO; self.num_constraints];
        air.evaluate(at_z, at_zg, &periodic_at_z, &mut out);
        let mut h = QM31::ZERO;
        for (a, v) in alphas.iter().zip(&out) {
            h += *a * *v;
        }
        h *= self.transition_zerofier_inv(z);
        if !self.boundaries.is_empty() {
            let denoms: Vec<QM31> = self
                .boundaries
                .iter()
                .map(|b| z - QM31::from_cm31(self.g.pow_const(b.row as u64)))
                .collect();
            let inv_d = batch_inverse(&denoms);
            for ((b, beta), id) in self.boundaries.iter().zip(betas).zip(inv_d) {
                h += *beta * (at_z[b.column] - QM31::from(b.value)) * id;
            }
        }
        h
    }
}

/// Batch Merkle opening for Suite `0x03` (`SHAKE256-384`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningM31<E> {
    pub values: Vec<E>,
    pub proof: Vec<DigestShake384>,
}

/// Complete Suite `0x03` (`M31` / `CM31` / `QM31` + `SHAKE256-384` FRI) STARK proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkProofM31 {
    pub trace_root: DigestShake384,
    /// Base-field constant term `a_0 in M31` of each trace polynomial on `H_n` (enforces exact
    /// Hermitian conjugate symmetry `T(-u) - u^n * conj(T(u)) == a_0 * (1 - u^n)` so every
    /// trace evaluation on `H_n` is cryptographically bound to `M31`, blocking `CM31 \ M31`
    /// witness forgery).
    pub trace_const_terms: Vec<M31>,
    pub composition_root: DigestShake384,
    pub ood_trace: Vec<QM31>,
    pub ood_trace_next: Vec<QM31>,
    pub ood_composition: Vec<QM31>,
    pub fri_roots: Vec<DigestShake384>,
    pub fri_remainder: Vec<QM31>,
    pub pow_nonce: u64,
    pub trace: OpeningM31<CM31>,
    pub composition: OpeningM31<QM31>,
    pub fri: Vec<OpeningM31<QM31>>,
}

impl StarkProofM31 {
    /// Serializes canonically into little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(M31_PROOF_VERSION);
        out.extend_from_slice(&self.trace_root);
        write_elem_vec(&self.trace_const_terms, &mut out);
        out.extend_from_slice(&self.composition_root);
        write_elem_vec(&self.ood_trace, &mut out);
        write_elem_vec(&self.ood_trace_next, &mut out);
        write_elem_vec(&self.ood_composition, &mut out);
        write_digest_vec(&self.fri_roots, &mut out);
        write_elem_vec(&self.fri_remainder, &mut out);
        out.extend_from_slice(&self.pow_nonce.to_le_bytes());
        write_opening(&self.trace, &mut out);
        write_opening(&self.composition, &mut out);
        let fri_len = u32::try_from(self.fri.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&fri_len.to_le_bytes());
        for o in &self.fri {
            write_opening(o, &mut out);
        }
        out
    }

    /// Decodes a canonical [`StarkProofM31`], enforcing [`MAX_PROOF_BYTES`], canonical `M31`
    /// limbs `< P_M31`, and exact byte consumption.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PROOF_BYTES || bytes.is_empty() {
            return None;
        }
        let mut r = bytes;
        if read_u8(&mut r)? != M31_PROOF_VERSION {
            return None;
        }
        let trace_root = read_digest(&mut r)?;
        let trace_const_terms = read_elem_vec(&mut r)?;
        let composition_root = read_digest(&mut r)?;
        let ood_trace = read_elem_vec(&mut r)?;
        let ood_trace_next = read_elem_vec(&mut r)?;
        let ood_composition = read_elem_vec(&mut r)?;
        let fri_roots = read_digest_vec(&mut r)?;
        let fri_remainder = read_elem_vec(&mut r)?;
        let pow_nonce = read_u64(&mut r)?;
        let trace = read_opening(&mut r)?;
        let composition = read_opening(&mut r)?;
        let fri_len = read_u32(&mut r)? as usize;
        if fri_len > 64 {
            return None;
        }
        let mut fri = Vec::with_capacity(fri_len);
        for _ in 0..fri_len {
            fri.push(read_opening(&mut r)?);
        }
        r.is_empty().then_some(Self {
            trace_root,
            trace_const_terms,
            composition_root,
            ood_trace,
            ood_trace_next,
            ood_composition,
            fri_roots,
            fri_remainder,
            pow_nonce,
            trace,
            composition,
            fri,
        })
    }

    /// Wraps this proof in a Suite `0x03` ([`PROOF_SUITE_BACKUP_M31_SHAKE256_V1`])
    /// [`ProofEnvelope`].
    #[must_use]
    pub fn to_envelope(&self) -> ProofEnvelope {
        ProofEnvelope::new(PROOF_SUITE_BACKUP_M31_SHAKE256_V1, self.to_bytes())
    }
}

fn write_elem_vec<E: M31FieldElement>(v: &[E], out: &mut Vec<u8>) {
    let len = u32::try_from(v.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    for &e in v {
        e.write_bytes(out);
    }
}

fn write_digest_vec(v: &[DigestShake384], out: &mut Vec<u8>) {
    let len = u32::try_from(v.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    for d in v {
        out.extend_from_slice(d);
    }
}

fn write_opening<E: M31FieldElement>(o: &OpeningM31<E>, out: &mut Vec<u8>) {
    write_elem_vec(&o.values, out);
    write_digest_vec(&o.proof, out);
}

fn read_u8(r: &mut &[u8]) -> Option<u8> {
    let (&b, rest) = r.split_first()?;
    *r = rest;
    Some(b)
}

fn read_u32(r: &mut &[u8]) -> Option<u32> {
    if r.len() < 4 {
        return None;
    }
    let (h, rest) = r.split_at(4);
    *r = rest;
    Some(u32::from_le_bytes(h.try_into().ok()?))
}

fn read_u64(r: &mut &[u8]) -> Option<u64> {
    if r.len() < 8 {
        return None;
    }
    let (h, rest) = r.split_at(8);
    *r = rest;
    Some(u64::from_le_bytes(h.try_into().ok()?))
}

fn read_digest(r: &mut &[u8]) -> Option<DigestShake384> {
    if r.len() < 48 {
        return None;
    }
    let (h, rest) = r.split_at(48);
    *r = rest;
    h.try_into().ok()
}

fn read_elem_vec<E: M31FieldElement>(r: &mut &[u8]) -> Option<Vec<E>> {
    let len = read_u32(r)? as usize;
    let byte_len = len.checked_mul(E::BYTES)?;
    if r.len() < byte_len {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let (h, rest) = r.split_at(E::BYTES);
        *r = rest;
        out.push(E::read_bytes(h)?);
    }
    Some(out)
}

fn read_digest_vec(r: &mut &[u8]) -> Option<Vec<DigestShake384>> {
    let len = read_u32(r)? as usize;
    let byte_len = len.checked_mul(48)?;
    if r.len() < byte_len {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(read_digest(r)?);
    }
    Some(out)
}

fn read_opening<E: M31FieldElement>(r: &mut &[u8]) -> Option<OpeningM31<E>> {
    let values = read_elem_vec(r)?;
    let proof = read_digest_vec(r)?;
    Some(OpeningM31 { values, proof })
}

fn row_bytes<E: M31FieldElement>(lo: &[E], hi: &[E]) -> Vec<u8> {
    let mut out = Vec::with_capacity((lo.len() + hi.len()) * E::BYTES);
    for &e in lo.iter().chain(hi) {
        e.write_bytes(&mut out);
    }
    out
}

fn commit_paired_cols<E: M31FieldElement>(
    cols: &[Vec<E>],
    lde: usize,
) -> (Shake256MerkleTree, ZeroizeM31BytesMatrix) {
    let half = lde / 2;
    let leaves = ZeroizeM31BytesMatrix(par_ranges(half, 256, |r| {
        r.map(|j| {
            let mut lo: Vec<E> = cols.iter().map(|c| c[j]).collect();
            let mut hi: Vec<E> = cols.iter().map(|c| c[j + half]).collect();
            let bytes = row_bytes(&lo, &hi);
            zeroize_slice(&mut lo);
            zeroize_slice(&mut hi);
            bytes
        })
        .collect()
    }));
    let tree = Shake256MerkleTree::new(par_map(&leaves, |l| hash_leaf_shake(l)));
    (tree, leaves)
}

fn sorted_unique(indices: &[usize]) -> Vec<usize> {
    let mut s = indices.to_vec();
    s.sort_unstable();
    s.dedup();
    s
}

/// Proves that `trace` (width columns × `air.trace_rows()` rows over `M31`) satisfies `air`
/// under Backup Proof Suite `0x03` (`M31/QM31` + `SHAKE256-384` FRI).
pub fn prove_m31<A: M31Air>(
    air: &A,
    trace: &[Vec<M31>],
    params: &StarkParams,
    mut seed: [u8; 32],
) -> Result<StarkProofM31, StarkError> {
    let mut rng = M31MaskPrf { seed, counter: 0 };
    zeroize_bytes(&mut seed);
    let lay = M31Layout::new(air, params)?;
    if trace.len() != lay.width || trace.iter().any(|c| c.len() != lay.rows) {
        return Err(StarkError::InvalidTrace(
            "trace dimensions do not match AIR",
        ));
    }

    // 1. Pad trace with random base-field `M31` rows for ZK so every evaluation on `H_n` stays
    //    strictly inside `M31`, interpolate over `H_n`, and LDE-evaluate on `offset * H_lde`.
    //    All witness-derived polynomials, LDEs, and composition buffers are held in volatile-
    //    zeroizing RAII guards so secrets are scrubbed on both `Ok` and `Err` paths.
    let trace_polys = ZeroizeM31Matrix(
        trace
            .iter()
            .map(|col| {
                let mut padded = ZeroizeM31Vec(Vec::with_capacity(lay.n));
                for &v in col {
                    padded.0.push(CM31::from_m31(v));
                }
                for _ in lay.rows..lay.n {
                    padded.0.push(CM31::from_m31(rng.m31()));
                }
                coset_interpolate_cm31(&padded, CM31::ONE)
            })
            .collect(),
    );
    let trace_const_terms: Vec<M31> = trace_polys
        .iter()
        .map(|p| {
            debug_assert_eq!(p[0].im, M31::ZERO);
            p[0].re
        })
        .collect();
    let trace_lde = ZeroizeM31Matrix(par_map(&trace_polys, |p| {
        coset_evaluate_cm31(p, lay.offset, lay.lde)
    }));
    let (trace_tree, _trace_leaves) = commit_paired_cols(&trace_lde, lay.lde);
    let trace_root = trace_tree.root();

    let mut tr = lay.init_transcript(air, params);
    tr.absorb(&trace_root);
    let mut const_bytes = Vec::with_capacity(trace_const_terms.len() * M31::BYTES);
    for &c in &trace_const_terms {
        c.write_bytes(&mut const_bytes);
    }
    tr.absorb(&const_bytes);
    let alphas: Vec<QM31> = (0..lay.num_constraints).map(|_| tr.draw_qm31()).collect();
    let betas: Vec<QM31> = (0..lay.boundaries.len()).map(|_| tr.draw_qm31()).collect();

    // 2. Evaluate composition polynomial H(x) over the LDE coset.
    let periodic_lde: Vec<Vec<CM31>> = lay
        .periodic_polys()
        .iter()
        .zip(&lay.periodic)
        .map(|(coeffs, cycle)| {
            let rep = lay.n / cycle.len();
            let off_p = lay.offset.pow_const(rep as u64);
            let mut sub = coset_evaluate_cm31(coeffs, off_p, lay.lde / rep);
            let sub_len = sub.len();
            sub.resize(lay.lde, CM31::ZERO);
            for i in sub_len..lay.lde {
                sub[i] = sub[i % sub_len];
            }
            sub
        })
        .collect();

    // Precompute domain points `x_j = offset * w^j`.
    let mut xs = Vec::with_capacity(lay.lde);
    let mut x = lay.offset;
    for _ in 0..lay.lde {
        xs.push(x);
        x *= lay.w;
    }

    // Zerofier inverses at every LDE point.
    let mut trans_num = Vec::with_capacity(lay.lde);
    let mut trans_den = Vec::with_capacity(lay.lde);
    let g_start = lay.g.pow_const((lay.rows - 1) as u64);
    for &xj in &xs {
        let mut excl = CM31::ONE;
        let mut gr = g_start;
        for _ in (lay.rows - 1)..lay.n {
            excl *= xj - gr;
            gr *= lay.g;
        }
        trans_num.push(excl);
        trans_den.push(xj.pow_const(lay.n as u64) - CM31::ONE);
    }
    let trans_den_inv = batch_inverse(&trans_den);
    let b_points: Vec<CM31> = lay
        .boundaries
        .iter()
        .map(|b| lay.g.pow_const(b.row as u64))
        .collect();

    let step_blowup = params.blowup;
    let h_lde = ZeroizeM31Vec(par_ranges(lay.lde, 256, |range| {
        let mut cur = ZeroizeM31Vec(vec![CM31::ZERO; lay.width]);
        let mut next = ZeroizeM31Vec(vec![CM31::ZERO; lay.width]);
        let mut per = vec![CM31::ZERO; periodic_lde.len()];
        let mut out = ZeroizeM31Vec(vec![CM31::ZERO; lay.num_constraints]);
        let mut b_denoms = vec![CM31::ZERO; lay.boundaries.len()];
        range
            .map(|j| {
                let j_next = (j + step_blowup) % lay.lde;
                for c in 0..lay.width {
                    cur[c] = trace_lde[c][j];
                    next[c] = trace_lde[c][j_next];
                }
                for (p, col) in per.iter_mut().zip(&periodic_lde) {
                    *p = col[j];
                }
                air.evaluate(&cur, &next, &per, &mut out);
                let mut acc = QM31::ZERO;
                for (a, &v) in alphas.iter().zip(out.iter()) {
                    acc += *a * QM31::from_cm31(v);
                }
                acc *= QM31::from_cm31(trans_num[j] * trans_den_inv[j]);
                if !lay.boundaries.is_empty() {
                    let xj = xs[j];
                    for (d, &bp) in b_denoms.iter_mut().zip(&b_points) {
                        *d = xj - bp;
                    }
                    let inv_d = batch_inverse(&b_denoms);
                    for ((b, beta), id) in lay.boundaries.iter().zip(&betas).zip(inv_d) {
                        let diff = cur[b.column] - CM31::from_m31(b.value);
                        acc += *beta * QM31::from_cm31(diff * id);
                    }
                }
                acc
            })
            .collect()
    }));

    // Interpolate H(X) and verify its degree is within `chunks * chunk_size` (catching broken traces!).
    let h_coeffs = ZeroizeM31Vec(coset_interpolate_qm31(&h_lde, lay.offset));
    let max_h_len = lay.chunks * lay.chunk_size;
    if h_coeffs.len() > max_h_len && h_coeffs[max_h_len..].iter().any(|&c| c != QM31::ZERO) {
        return Err(StarkError::ConstraintsNotSatisfied);
    }

    // 3. Split H(X) into `chunks` ZK-masked chunks of degree `< n`, plus 1 FRI blinding poly `R(X)`.
    let mut comp_polys = ZeroizeM31Matrix(Vec::with_capacity(lay.chunks + 1));
    for k in 0..lay.chunks {
        let start = k * lay.chunk_size;
        let end = (start + lay.chunk_size).min(h_coeffs.len());
        let mut poly = vec![QM31::ZERO; lay.n];
        if start < end {
            poly[..end - start].copy_from_slice(&h_coeffs[start..end]);
        }
        comp_polys.0.push(poly);
    }
    // Add cancelling ZK masks between adjacent chunks so `sum_k C_k(X) * X^(k * chunk_size) == H(X)`.
    if lay.zk > 0 {
        for k in 0..(lay.chunks - 1) {
            for r in 0..lay.zk {
                let m = rng.qm31();
                comp_polys[k][lay.chunk_size + r] += m;
                comp_polys[k + 1][r] -= m;
            }
        }
    }
    // Extra random blinding polynomial `R(X)` of degree `< n` for FRI zero-knowledge.
    let blind_poly: Vec<QM31> = (0..lay.n).map(|_| rng.qm31()).collect();
    comp_polys.0.push(blind_poly);

    let comp_lde = ZeroizeM31Matrix(par_map(&comp_polys, |p| {
        coset_evaluate_qm31(p, lay.offset, lay.lde)
    }));
    let (comp_tree, _comp_leaves) = commit_paired_cols(&comp_lde, lay.lde);
    let composition_root = comp_tree.root();
    tr.absorb(&composition_root);

    // 4. Out-of-domain point `z` in `QM31` and evaluations.
    let z = loop {
        let z = tr.draw_qm31();
        if z.pow(lay.n as u64) != QM31::ONE
            && z.pow(lay.lde as u64) != QM31::from_cm31(lay.offset.pow_const(lay.lde as u64))
        {
            break z;
        }
    };
    let zg = z * QM31::from_cm31(lay.g);
    let ood_trace: Vec<QM31> = trace_polys
        .iter()
        .map(|p| eval_cm31_at_qm31(p, z))
        .collect();
    let ood_trace_next: Vec<QM31> = trace_polys
        .iter()
        .map(|p| eval_cm31_at_qm31(p, zg))
        .collect();
    let ood_composition: Vec<QM31> = comp_polys.iter().map(|p| eval_qm31(p, z)).collect();

    let mut ood_bytes = Vec::new();
    for &e in ood_trace
        .iter()
        .chain(&ood_trace_next)
        .chain(&ood_composition)
    {
        e.write_bytes(&mut ood_bytes);
    }
    tr.absorb(&ood_bytes);

    // 5. Build DEEP composition polynomial (degree < n) over the LDE coset.
    let num_deep = 2 * lay.width + lay.chunks + 1;
    let gammas: Vec<QM31> = (0..num_deep).map(|_| tr.draw_qm31()).collect();
    let inv_xz: Vec<QM31> = batch_inverse(
        &xs.iter()
            .map(|&xj| QM31::from_cm31(xj) - z)
            .collect::<Vec<_>>(),
    );
    let inv_xzg: Vec<QM31> = batch_inverse(
        &xs.iter()
            .map(|&xj| QM31::from_cm31(xj) - zg)
            .collect::<Vec<_>>(),
    );

    let deep_evals = ZeroizeM31Vec(par_ranges(lay.lde, 256, |range| {
        range
            .map(|j| {
                let mut sum_z = QM31::ZERO;
                let mut sum_zg = QM31::ZERO;
                let mut g_idx = 0usize;
                for c in 0..lay.width {
                    let v = QM31::from_cm31(trace_lde[c][j]);
                    sum_z += gammas[g_idx] * (v - ood_trace[c]);
                    g_idx += 1;
                    sum_zg += gammas[g_idx] * (v - ood_trace_next[c]);
                    g_idx += 1;
                }
                for k in 0..(lay.chunks + 1) {
                    sum_z += gammas[g_idx] * (comp_lde[k][j] - ood_composition[k]);
                    g_idx += 1;
                }
                sum_z * inv_xz[j] + sum_zg * inv_xzg[j]
            })
            .collect()
    }));

    // 6. Arity-2 FRI folding over `QM31` with `SHAKE256-384` layer commitments.
    let inv_two = QM31::from(M31::INV_TWO);
    let fold_layer = |evals: &[QM31], domain_off: CM31, domain_w: CM31, alpha: QM31| -> Vec<QM31> {
        let half = evals.len() / 2;
        let mut pts = Vec::with_capacity(half);
        let mut p = domain_off;
        for _ in 0..half {
            pts.push(p);
            p *= domain_w;
        }
        let inv_pts = batch_inverse(&pts);
        (0..half)
            .map(|j| {
                let lo = evals[j];
                let hi = evals[j + half];
                let even = (lo + hi) * inv_two;
                let odd = (lo - hi) * inv_two * QM31::from_cm31(inv_pts[j]);
                even + alpha * odd
            })
            .collect()
    };

    // First fold (uncommitted, from DEEP pairs).
    let alpha0 = tr.draw_qm31();
    let mut cur_evals = ZeroizeM31Vec(fold_layer(&deep_evals, lay.offset, lay.w, alpha0));
    let mut cur_off = lay.offset * lay.offset;
    let mut cur_w = lay.w * lay.w;

    let mut fri_trees = Vec::with_capacity(lay.fri_layers);
    let mut fri_roots = Vec::with_capacity(lay.fri_layers);
    let mut fri_layers_evals = ZeroizeM31Matrix(Vec::with_capacity(lay.fri_layers));

    for _ in 0..lay.fri_layers {
        let half = cur_evals.len() / 2;
        let leaves = ZeroizeM31BytesMatrix(
            (0..half)
                .map(|j| row_bytes(&[cur_evals[j]], &[cur_evals[j + half]]))
                .collect(),
        );
        let tree = Shake256MerkleTree::new(par_map(&leaves, |l| hash_leaf_shake(l)));
        let root = tree.root();
        tr.absorb(&root);
        let alpha = tr.draw_qm31();
        let next_evals = ZeroizeM31Vec(fold_layer(&cur_evals, cur_off, cur_w, alpha));
        fri_trees.push(tree);
        fri_roots.push(root);
        let prev_evals = core::mem::replace(&mut cur_evals.0, next_evals.0.clone());
        drop(next_evals);
        fri_layers_evals.0.push(prev_evals);
        cur_off *= cur_off;
        cur_w *= cur_w;
    }

    let rem_full = ZeroizeM31Vec(coset_interpolate_qm31(&cur_evals, cur_off));
    if rem_full.len() > lay.remainder_len
        && rem_full[lay.remainder_len..]
            .iter()
            .any(|&c| c != QM31::ZERO)
    {
        return Err(StarkError::ConstraintsNotSatisfied);
    }
    let fri_remainder = rem_full[..lay.remainder_len].to_vec();
    let mut rem_bytes = Vec::with_capacity(fri_remainder.len() * QM31::BYTES);
    for &c in &fri_remainder {
        c.write_bytes(&mut rem_bytes);
    }
    tr.absorb(&rem_bytes);

    // 7. PoW grinding + query openings.
    let pow_nonce = tr.grind(params.grinding_bits);
    let half = lay.lde / 2;
    let raw_queries: Vec<usize> = (0..params.queries).map(|_| tr.draw_index(half)).collect();
    let base_indices = sorted_unique(&raw_queries);

    let mut trace_vals = Vec::with_capacity(base_indices.len() * 2 * lay.width);
    for &idx in &base_indices {
        for col in trace_lde.iter().take(lay.width) {
            trace_vals.push(col[idx]);
        }
        for col in trace_lde.iter().take(lay.width) {
            trace_vals.push(col[idx + half]);
        }
    }
    let trace_opening = OpeningM31 {
        values: trace_vals,
        proof: trace_tree.prove_batch(&base_indices),
    };

    let comp_cols = lay.chunks + 1;
    let mut comp_vals = Vec::with_capacity(base_indices.len() * 2 * comp_cols);
    for &idx in &base_indices {
        for col in comp_lde.iter().take(comp_cols) {
            comp_vals.push(col[idx]);
        }
        for col in comp_lde.iter().take(comp_cols) {
            comp_vals.push(col[idx + half]);
        }
    }
    let composition_opening = OpeningM31 {
        values: comp_vals,
        proof: comp_tree.prove_batch(&base_indices),
    };

    let mut fri_openings = Vec::with_capacity(lay.fri_layers);
    let mut cur_indices = base_indices;
    let mut cur_half = half;
    for (layer_evals, tree) in fri_layers_evals.iter().zip(&fri_trees) {
        cur_half /= 2;
        cur_indices = sorted_unique(
            &cur_indices
                .iter()
                .map(|&i| i % cur_half)
                .collect::<Vec<_>>(),
        );
        let mut vals = Vec::with_capacity(cur_indices.len() * 2);
        for &idx in &cur_indices {
            vals.push(layer_evals[idx]);
            vals.push(layer_evals[idx + cur_half]);
        }
        fri_openings.push(OpeningM31 {
            values: vals,
            proof: tree.prove_batch(&cur_indices),
        });
    }

    Ok(StarkProofM31 {
        trace_root,
        trace_const_terms,
        composition_root,
        ood_trace,
        ood_trace_next,
        ood_composition,
        fri_roots,
        fri_remainder,
        pow_nonce,
        trace: trace_opening,
        composition: composition_opening,
        fri: fri_openings,
    })
}

/// Proves `air` under Suite `0x03` and wraps it in a versioned [`ProofEnvelope`].
pub fn prove_m31_envelope<A: M31Air>(
    air: &A,
    trace: &[Vec<M31>],
    params: &StarkParams,
    seed: [u8; 32],
) -> Result<ProofEnvelope, StarkError> {
    Ok(prove_m31(air, trace, params, seed)?.to_envelope())
}

/// Verifies a Suite `0x03` ([`StarkProofM31`]) proof, enforcing [`crate::MIN_VERIFIER_QUERIES`]
/// and [`crate::MIN_VERIFIER_BLOWUP`].
pub fn verify_m31<A: M31Air>(
    air: &A,
    proof: &StarkProofM31,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    verify_m31_inner(air, proof, params)
}

/// Verifies a Suite `0x03` proof without enforcing security floors (strictly for tests).
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_m31_unchecked_params<A: M31Air>(
    air: &A,
    proof: &StarkProofM31,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_m31_inner(air, proof, params)
}

/// Verifies a Suite `0x03` [`ProofEnvelope`] (`suite_id == 0x03`), enforcing security floors.
pub fn verify_m31_envelope<A: M31Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    if envelope.suite_id != PROOF_SUITE_BACKUP_M31_SHAKE256_V1 {
        return Err(VerifyError::BadStatement);
    }
    let proof = StarkProofM31::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
    verify_m31(air, &proof, params)
}

fn verify_m31_inner<A: M31Air>(
    air: &A,
    proof: &StarkProofM31,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    let lay = M31Layout::new(air, params).map_err(|_| VerifyError::BadStatement)?;
    let comp_cols = lay.chunks + 1;
    if proof.trace_const_terms.len() != lay.width
        || proof.ood_trace.len() != lay.width
        || proof.ood_trace_next.len() != lay.width
        || proof.ood_composition.len() != comp_cols
        || proof.fri_roots.len() != lay.fri_layers
        || proof.fri.len() != lay.fri_layers
        || proof.fri_remainder.len() != lay.remainder_len
    {
        return Err(VerifyError::Malformed);
    }

    let mut tr = lay.init_transcript(air, params);
    tr.absorb(&proof.trace_root);
    let mut const_bytes = Vec::with_capacity(proof.trace_const_terms.len() * M31::BYTES);
    for &c in &proof.trace_const_terms {
        c.write_bytes(&mut const_bytes);
    }
    tr.absorb(&const_bytes);
    let alphas: Vec<QM31> = (0..lay.num_constraints).map(|_| tr.draw_qm31()).collect();
    let betas: Vec<QM31> = (0..lay.boundaries.len()).map(|_| tr.draw_qm31()).collect();
    tr.absorb(&proof.composition_root);

    let z = loop {
        let z = tr.draw_qm31();
        if z.pow(lay.n as u64) != QM31::ONE
            && z.pow(lay.lde as u64) != QM31::from_cm31(lay.offset.pow_const(lay.lde as u64))
        {
            break z;
        }
    };
    let zg = z * QM31::from_cm31(lay.g);

    // Replay the Fiat-Shamir transcript through PoW grinding BEFORE running `lay.composition_at`
    // (which runs periodic-column INTTs), preventing pre-PoW INTT CPU/memory DoS (`A1-M2`).
    let mut ood_bytes = Vec::new();
    for &e in proof
        .ood_trace
        .iter()
        .chain(&proof.ood_trace_next)
        .chain(&proof.ood_composition)
    {
        e.write_bytes(&mut ood_bytes);
    }
    tr.absorb(&ood_bytes);

    let num_deep = 2 * lay.width + comp_cols;
    let gammas: Vec<QM31> = (0..num_deep).map(|_| tr.draw_qm31()).collect();

    let mut fri_alphas = Vec::with_capacity(1 + lay.fri_layers);
    fri_alphas.push(tr.draw_qm31());
    for root in &proof.fri_roots {
        tr.absorb(root);
        fri_alphas.push(tr.draw_qm31());
    }
    let mut rem_bytes = Vec::with_capacity(proof.fri_remainder.len() * QM31::BYTES);
    for &c in &proof.fri_remainder {
        c.write_bytes(&mut rem_bytes);
    }
    tr.absorb(&rem_bytes);

    if !tr.check_pow(proof.pow_nonce, params.grinding_bits) {
        return Err(VerifyError::ProofOfWork);
    }

    // 1. Out-of-domain AIR composition check (the last composition column is the FRI blind poly).
    let expected_h = lay.composition_at(
        air,
        &alphas,
        &betas,
        &proof.ood_trace,
        &proof.ood_trace_next,
        z,
    );
    let z_chunk = z.pow(lay.chunk_size as u64);
    let mut claimed_h = QM31::ZERO;
    let mut zp = QM31::ONE;
    for &c in &proof.ood_composition[..lay.chunks] {
        claimed_h += c * zp;
        zp *= z_chunk;
    }
    if claimed_h != expected_h {
        return Err(VerifyError::OodMismatch);
    }

    // 2. Verify SHAKE256-384 Merkle openings for trace, composition, and all FRI layers.
    let half = lay.lde / 2;
    let raw_queries: Vec<usize> = (0..params.queries).map(|_| tr.draw_index(half)).collect();
    let base_indices = sorted_unique(&raw_queries);

    let trace_stride = 2 * lay.width;
    if proof.trace.values.len() != base_indices.len() * trace_stride {
        return Err(VerifyError::Malformed);
    }
    let trace_leaf_bufs: Vec<Vec<u8>> = proof
        .trace
        .values
        .chunks_exact(trace_stride)
        .map(|chunk| row_bytes(&chunk[..lay.width], &chunk[lay.width..]))
        .collect();
    let trace_leaves: Vec<(usize, &[u8])> = base_indices
        .iter()
        .zip(&trace_leaf_bufs)
        .map(|(&i, b)| (i, b.as_slice()))
        .collect();
    if !Shake256MerkleTree::verify_batch(
        &proof.trace_root,
        half.trailing_zeros() as usize,
        &trace_leaves,
        &proof.trace.proof,
    ) {
        return Err(VerifyError::BadOpening);
    }

    let comp_stride = 2 * comp_cols;
    if proof.composition.values.len() != base_indices.len() * comp_stride {
        return Err(VerifyError::Malformed);
    }
    let comp_leaf_bufs: Vec<Vec<u8>> = proof
        .composition
        .values
        .chunks_exact(comp_stride)
        .map(|chunk| row_bytes(&chunk[..comp_cols], &chunk[comp_cols..]))
        .collect();
    let comp_leaves: Vec<(usize, &[u8])> = base_indices
        .iter()
        .zip(&comp_leaf_bufs)
        .map(|(&i, b)| (i, b.as_slice()))
        .collect();
    if !Shake256MerkleTree::verify_batch(
        &proof.composition_root,
        half.trailing_zeros() as usize,
        &comp_leaves,
        &proof.composition.proof,
    ) {
        return Err(VerifyError::BadOpening);
    }

    let mut fri_layer_indices: Vec<Vec<usize>> = Vec::with_capacity(lay.fri_layers);
    let mut cur_indices = base_indices.clone();
    let mut cur_half = half;
    for (layer_idx, opening) in proof.fri.iter().enumerate() {
        cur_half /= 2;
        cur_indices = sorted_unique(
            &cur_indices
                .iter()
                .map(|&i| i % cur_half)
                .collect::<Vec<_>>(),
        );
        if opening.values.len() != cur_indices.len() * 2 {
            return Err(VerifyError::Malformed);
        }
        let bufs: Vec<Vec<u8>> = opening
            .values
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| row_bytes(&[p[0]], &[p[1]]))
            .collect();
        let leaves: Vec<(usize, &[u8])> = cur_indices
            .iter()
            .zip(&bufs)
            .map(|(&i, b)| (i, b.as_slice()))
            .collect();
        if !Shake256MerkleTree::verify_batch(
            &proof.fri_roots[layer_idx],
            cur_half.trailing_zeros() as usize,
            &leaves,
            &opening.proof,
        ) {
            return Err(VerifyError::BadOpening);
        }
        fri_layer_indices.push(cur_indices.clone());
    }

    // 3. Verify DEEP quotient computation and arity-2 FRI folding chain for every queried index.
    let inv_two = QM31::from(M31::INV_TWO);
    let eval_deep = |x_pt: CM31, t_row: &[CM31], c_row: &[QM31]| -> QM31 {
        let xq = QM31::from_cm31(x_pt);
        let mut sum_z = QM31::ZERO;
        let mut sum_zg = QM31::ZERO;
        let mut g_idx = 0usize;
        for c in 0..lay.width {
            let v = QM31::from_cm31(t_row[c]);
            sum_z += gammas[g_idx] * (v - proof.ood_trace[c]);
            g_idx += 1;
            sum_zg += gammas[g_idx] * (v - proof.ood_trace_next[c]);
            g_idx += 1;
        }
        for k in 0..comp_cols {
            sum_z += gammas[g_idx] * (c_row[k] - proof.ood_composition[k]);
            g_idx += 1;
        }
        sum_z * (xq - z).inverse() + sum_zg * (xq - zg).inverse()
    };

    for (pos, &idx) in base_indices.iter().enumerate() {
        let t_start = pos
            .checked_mul(trace_stride)
            .ok_or(VerifyError::Malformed)?;
        let t_end = t_start
            .checked_add(trace_stride)
            .ok_or(VerifyError::Malformed)?;
        let t_pair = proof
            .trace
            .values
            .get(t_start..t_end)
            .ok_or(VerifyError::Malformed)?;
        let c_start = pos.checked_mul(comp_stride).ok_or(VerifyError::Malformed)?;
        let c_end = c_start
            .checked_add(comp_stride)
            .ok_or(VerifyError::Malformed)?;
        let c_pair = proof
            .composition
            .values
            .get(c_start..c_end)
            .ok_or(VerifyError::Malformed)?;
        let x_lo = lay.offset * lay.w.pow_const(idx as u64);
        let x_hi = -x_lo;

        // Enforce base-field `M31` membership of every trace polynomial on `H_n` (`A1-H1`):
        // since `conj(x_lo) == -x_lo^-1`, a degree-< n polynomial `T` satisfies `T(x) in M31`
        // for all `x in H_n` iff `T(-x) - x^n * conj(T(x)) == a_0 * (1 - x^n)` for `a_0 in M31`.
        let x_n = x_lo.pow_const(lay.n as u64);
        let one_minus_xn = CM31::ONE - x_n;
        let t_lo_row = &t_pair[..lay.width];
        let t_hi_row = &t_pair[lay.width..];
        for c in 0..lay.width {
            let rhs = CM31::from_m31(proof.trace_const_terms[c]) * one_minus_xn;
            if t_hi_row[c] - x_n * t_lo_row[c].conj() != rhs
                || t_lo_row[c] - x_n * t_hi_row[c].conj() != rhs
            {
                return Err(VerifyError::FriMismatch);
            }
        }

        let d_lo = eval_deep(x_lo, t_lo_row, &c_pair[..comp_cols]);
        let d_hi = eval_deep(x_hi, t_hi_row, &c_pair[comp_cols..]);

        let even0 = (d_lo + d_hi) * inv_two;
        let odd0 = (d_lo - d_hi) * inv_two * QM31::from_cm31(x_lo.inverse_const());
        let mut folded = even0 + fri_alphas[0] * odd0;
        let mut cur_idx = idx;
        let mut cur_domain_half = half;
        let mut cur_x = x_lo * x_lo;

        for layer_idx in 0..lay.fri_layers {
            cur_domain_half /= 2;
            if cur_domain_half == 0 {
                return Err(VerifyError::Malformed);
            }
            let pair_idx = cur_idx % cur_domain_half;
            let is_hi = cur_idx >= cur_domain_half;
            let open_pos = fri_layer_indices
                .get(layer_idx)
                .ok_or(VerifyError::Malformed)?
                .binary_search(&pair_idx)
                .map_err(|_| VerifyError::Malformed)?;
            let pair_base = 2usize.checked_mul(open_pos).ok_or(VerifyError::Malformed)?;
            let fri_vals = &proof
                .fri
                .get(layer_idx)
                .ok_or(VerifyError::Malformed)?
                .values;
            let v_lo = *fri_vals.get(pair_base).ok_or(VerifyError::Malformed)?;
            let v_hi = *fri_vals
                .get(pair_base.checked_add(1).ok_or(VerifyError::Malformed)?)
                .ok_or(VerifyError::Malformed)?;
            let expected = if is_hi { v_hi } else { v_lo };
            if folded != expected {
                return Err(VerifyError::FriMismatch);
            }
            let x_pair_lo = if is_hi { -cur_x } else { cur_x };
            let even = (v_lo + v_hi) * inv_two;
            let odd = (v_lo - v_hi) * inv_two * QM31::from_cm31(x_pair_lo.inverse_const());
            folded = even + fri_alphas[layer_idx + 1] * odd;
            cur_idx = pair_idx;
            cur_x = x_pair_lo * x_pair_lo;
        }

        let expected_rem = eval_qm31(&proof.fri_remainder, QM31::from_cm31(cur_x));
        if folded != expected_rem {
            return Err(VerifyError::FriMismatch);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simple Fibonacci AIR over M31 (`a_{r+1} = b_r`, `b_{r+1} = a_r + b_r`).
    struct M31FibAir {
        rows: usize,
        end_val: M31,
    }

    impl crate::__sealed::Sealed for M31FibAir {}

    impl M31Air for M31FibAir {
        fn id(&self) -> &'static str {
            "xcr-stark-m31-fib-test-v1"
        }
        fn width(&self) -> usize {
            2
        }
        fn trace_rows(&self) -> usize {
            self.rows
        }
        fn constraint_degree(&self) -> usize {
            2
        }
        fn num_constraints(&self) -> usize {
            2
        }
        fn evaluate<E: M31FieldElement>(&self, cur: &[E], next: &[E], _per: &[E], out: &mut [E]) {
            out[0] = next[0] - cur[1];
            out[1] = next[1] - (cur[0] + cur[1]);
        }
        fn boundaries(&self) -> Vec<M31BoundaryConstraint> {
            vec![
                M31BoundaryConstraint {
                    column: 0,
                    row: 0,
                    value: M31::ONE,
                },
                M31BoundaryConstraint {
                    column: 1,
                    row: 0,
                    value: M31::ONE,
                },
                M31BoundaryConstraint {
                    column: 1,
                    row: self.rows - 1,
                    value: self.end_val,
                },
            ]
        }
        fn public_inputs(&self) -> Vec<u8> {
            let mut out = (self.rows as u64).to_le_bytes().to_vec();
            out.extend_from_slice(&self.end_val.value().to_le_bytes());
            out
        }
    }

    fn fib_trace(rows: usize) -> (Vec<Vec<M31>>, M31) {
        let mut a = Vec::with_capacity(rows);
        let mut b = Vec::with_capacity(rows);
        let (mut x, mut y) = (M31::ONE, M31::ONE);
        for _ in 0..rows {
            a.push(x);
            b.push(y);
            let nxt = x + y;
            x = y;
            y = nxt;
        }
        let end_val = *b.last().unwrap();
        (vec![a, b], end_val)
    }

    #[test]
    fn m31_cm31_qm31_field_axioms_and_roots_of_unity() {
        // M31 arithmetic edge cases:
        let max = M31::from_canonical(P_M31 - 1).unwrap();
        assert_eq!(M31::from_canonical(P_M31), None);
        assert_eq!(max + M31::ONE, M31::ZERO);
        assert_eq!(max * max, M31::ONE);
        for v in [1u32, 2, 7, 123_456_789, P_M31 - 1] {
            let a = M31::new(v);
            assert_eq!(a * a.inverse(), M31::ONE);
        }

        // CM31 primitive 2^32 root of unity:
        let g32 = CM31::TWO_ADIC_GENERATOR;
        assert_eq!(g32.pow_const(1u64 << 31), -CM31::ONE);
        assert_eq!(g32.pow_const(1u64 << 32), CM31::ONE);
        for k in 1..=16u32 {
            let n = 1usize << k;
            let w = cm31_domain_root(n);
            assert_eq!(w.pow_const((n / 2) as u64), -CM31::ONE);
            assert_eq!(w.pow_const(n as u64), CM31::ONE);
        }

        // QM31 inverse & round-trip:
        let q = QM31::from_m31_array([
            M31::new(11),
            M31::new(29),
            M31::new(47),
            M31::new(P_M31 - 5),
        ]);
        assert_eq!(q * q.inverse(), QM31::ONE);
        let mut buf = Vec::new();
        q.write_bytes(&mut buf);
        assert_eq!(QM31::read_bytes(&buf), Some(q));

        // Coset NTT round-trip:
        let poly: Vec<CM31> = (0..16u32)
            .map(|i| CM31::new(M31::new(i * 3 + 1), M31::new(i * 5 + 2)))
            .collect();
        let evals = coset_evaluate_cm31(&poly, CM31::COSET_OFFSET, 64);
        let recovered = coset_interpolate_cm31(&evals, CM31::COSET_OFFSET);
        assert_eq!(&recovered[..16], &poly[..]);
        assert!(recovered[16..].iter().all(|&c| c == CM31::ZERO));
    }

    #[test]
    fn suite_03_m31_shake256_round_trip_envelope_and_tamper_rejection() {
        let (trace, end_val) = fib_trace(64);
        let air = M31FibAir { rows: 64, end_val };
        let params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 8,
            fri_arity: 2,
            remainder_degree: 8,
        };

        let proof = prove_m31(&air, &trace, &params, [0x42; 32]).unwrap();
        assert_eq!(verify_m31(&air, &proof, &params), Ok(()));

        // Canonical wire & ProofEnvelope (suite 0x03) round-trip:
        let bytes = proof.to_bytes();
        let decoded = StarkProofM31::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, proof);
        assert_eq!(verify_m31(&air, &decoded, &params), Ok(()));

        let env = prove_m31_envelope(&air, &trace, &params, [0x42; 32]).unwrap();
        assert_eq!(env.suite_id, PROOF_SUITE_BACKUP_M31_SHAKE256_V1);
        assert_eq!(env.suite_id, 0x03);
        let env_wire = env.encode();
        let env_back = ProofEnvelope::decode(&env_wire).unwrap();
        assert_eq!(verify_m31_envelope(&air, &env_back, &params), Ok(()));

        // Wrong suite id rejected:
        let wrong_suite = ProofEnvelope::new(0x01, env.payload.clone());
        assert_eq!(
            verify_m31_envelope(&air, &wrong_suite, &params),
            Err(VerifyError::BadStatement)
        );

        // Tampered OOD (changes transcript -> PoW check rejects BEFORE running OOD INTTs!),
        // trace opening, composition opening, FRI layer, remainder, PoW, or public input ALL rejected!
        {
            let mut bad = proof.clone();
            bad.ood_trace[0] += QM31::ONE;
            assert!(matches!(
                verify_m31(&air, &bad, &params),
                Err(VerifyError::ProofOfWork | VerifyError::OodMismatch)
            ));
        }
        {
            let mut bad = proof.clone();
            bad.trace_const_terms[0] += M31::ONE;
            assert!(verify_m31(&air, &bad, &params).is_err());
        }
        {
            let mut bad = proof.clone();
            bad.trace.values[0] += CM31::ONE;
            assert_eq!(
                verify_m31(&air, &bad, &params),
                Err(VerifyError::BadOpening)
            );
        }
        {
            let mut bad = proof.clone();
            bad.composition.values[0] += QM31::ONE;
            assert_eq!(
                verify_m31(&air, &bad, &params),
                Err(VerifyError::BadOpening)
            );
        }
        if !proof.fri.is_empty() {
            let mut bad = proof.clone();
            bad.fri[0].values[0] += QM31::ONE;
            assert_eq!(
                verify_m31(&air, &bad, &params),
                Err(VerifyError::BadOpening)
            );
        }
        {
            let mut bad = proof.clone();
            bad.fri_remainder[0] += QM31::ONE;
            assert!(verify_m31(&air, &bad, &params).is_err());
        }
        {
            let mut bad = proof.clone();
            bad.pow_nonce ^= 1;
            assert!(verify_m31(&air, &bad, &params).is_err());
        }
        {
            let wrong_air = M31FibAir {
                rows: 64,
                end_val: end_val + M31::ONE,
            };
            assert!(verify_m31(&wrong_air, &proof, &params).is_err());
        }

        // Broken trace rejected by prover:
        let mut bad_trace = trace.clone();
        bad_trace[1][10] += M31::ONE;
        assert_eq!(
            prove_m31(&air, &bad_trace, &params, [0x43; 32]),
            Err(StarkError::ConstraintsNotSatisfied)
        );

        // Toy parameters rejected by security floor:
        let toy = StarkParams {
            blowup: 16,
            queries: 2,
            grinding_bits: 0,
            fri_arity: 2,
            remainder_degree: 8,
        };
        let toy_proof = prove_m31(&air, &trace, &toy, [0x44; 32]).unwrap();
        assert_eq!(
            verify_m31(&air, &toy_proof, &toy),
            Err(VerifyError::BadStatement)
        );
        assert_eq!(verify_m31_unchecked_params(&air, &toy_proof, &toy), Ok(()));
    }

    /// Adversarial AIR whose constraint `x^2 + 1 == 0` has NO root in `M31` (`p = 2^31 - 1 ≡ 3 mod 4`),
    /// but DOES have roots `±i` in `CM31 \ M31`!
    struct SqrtNegOneAir {
        rows: usize,
    }

    impl crate::__sealed::Sealed for SqrtNegOneAir {}

    impl M31Air for SqrtNegOneAir {
        fn id(&self) -> &'static str {
            "xcr-stark-m31-sqrt-neg-one-test-v1"
        }
        fn width(&self) -> usize {
            1
        }
        fn trace_rows(&self) -> usize {
            self.rows
        }
        fn constraint_degree(&self) -> usize {
            2
        }
        fn num_constraints(&self) -> usize {
            1
        }
        fn evaluate<E: M31FieldElement>(&self, cur: &[E], _next: &[E], _per: &[E], out: &mut [E]) {
            out[0] = cur[0] * cur[0] + E::ONE;
        }
        fn boundaries(&self) -> Vec<M31BoundaryConstraint> {
            Vec::new()
        }
        fn public_inputs(&self) -> Vec<u8> {
            (self.rows as u64).to_le_bytes().to_vec()
        }
    }

    /// Cheating prover that feeds an arbitrary `CM31` trace (with non-zero imaginary parts on `H_n`)
    /// through the exact DEEP-ALI + FRI + PoW pipeline, trying to smuggle `CM31 \ M31` witnesses.
    fn prove_m31_cheating_cm31_trace<A: M31Air>(
        air: &A,
        trace_cm31: &[Vec<CM31>],
        params: &StarkParams,
        seed: [u8; 32],
    ) -> StarkProofM31 {
        let lay = M31Layout::new(air, params).unwrap();
        let mut rng = M31MaskPrf { seed, counter: 0 };

        let trace_polys: Vec<Vec<CM31>> = trace_cm31
            .iter()
            .map(|col| {
                let mut padded = col.clone();
                for _ in lay.rows..lay.n {
                    padded.push(CM31::from_m31(rng.m31()));
                }
                coset_interpolate_cm31(&padded, CM31::ONE)
            })
            .collect();
        // Best-effort forged M31 constant term (takes real part of `p[0]`).
        let trace_const_terms: Vec<M31> = trace_polys.iter().map(|p| p[0].re).collect();
        let trace_lde: Vec<Vec<CM31>> = trace_polys
            .iter()
            .map(|p| coset_evaluate_cm31(p, lay.offset, lay.lde))
            .collect();
        let (trace_tree, _) = commit_paired_cols(&trace_lde, lay.lde);
        let trace_root = trace_tree.root();

        let mut tr = lay.init_transcript(air, params);
        tr.absorb(&trace_root);
        let mut const_bytes = Vec::new();
        for &c in &trace_const_terms {
            c.write_bytes(&mut const_bytes);
        }
        tr.absorb(&const_bytes);
        let alphas: Vec<QM31> = (0..lay.num_constraints).map(|_| tr.draw_qm31()).collect();
        let betas: Vec<QM31> = (0..lay.boundaries.len()).map(|_| tr.draw_qm31()).collect();

        let mut xs = Vec::with_capacity(lay.lde);
        let mut x = lay.offset;
        for _ in 0..lay.lde {
            xs.push(x);
            x *= lay.w;
        }
        let g_start = lay.g.pow_const((lay.rows - 1) as u64);
        let mut trans_num = Vec::with_capacity(lay.lde);
        let mut trans_den = Vec::with_capacity(lay.lde);
        for &xj in &xs {
            let mut excl = CM31::ONE;
            let mut gr = g_start;
            for _ in (lay.rows - 1)..lay.n {
                excl *= xj - gr;
                gr *= lay.g;
            }
            trans_num.push(excl);
            trans_den.push(xj.pow_const(lay.n as u64) - CM31::ONE);
        }
        let trans_den_inv = batch_inverse(&trans_den);
        let b_points: Vec<CM31> = lay
            .boundaries
            .iter()
            .map(|b| lay.g.pow_const(b.row as u64))
            .collect();
        let h_lde: Vec<QM31> = (0..lay.lde)
            .map(|j| {
                let j_next = (j + params.blowup) % lay.lde;
                let cur: Vec<CM31> = (0..lay.width).map(|c| trace_lde[c][j]).collect();
                let next: Vec<CM31> = (0..lay.width).map(|c| trace_lde[c][j_next]).collect();
                let mut out = vec![QM31::ZERO; lay.num_constraints];
                let cur_q: Vec<QM31> = cur.iter().copied().map(QM31::from_cm31).collect();
                let next_q: Vec<QM31> = next.iter().copied().map(QM31::from_cm31).collect();
                air.evaluate(&cur_q, &next_q, &[], &mut out);
                let mut acc = QM31::ZERO;
                for (a, &v) in alphas.iter().zip(&out) {
                    acc += *a * v;
                }
                acc *= QM31::from_cm31(trans_num[j] * trans_den_inv[j]);
                if !lay.boundaries.is_empty() {
                    let b_denoms: Vec<CM31> = b_points.iter().map(|&bp| xs[j] - bp).collect();
                    let inv_d = batch_inverse(&b_denoms);
                    for ((b, beta), id) in lay.boundaries.iter().zip(&betas).zip(inv_d) {
                        let diff = cur[b.column] - CM31::from_m31(b.value);
                        acc += *beta * QM31::from_cm31(diff * id);
                    }
                }
                acc
            })
            .collect();

        let h_coeffs = coset_interpolate_qm31(&h_lde, lay.offset);
        let mut comp_polys: Vec<Vec<QM31>> = (0..lay.chunks)
            .map(|k| {
                let start = k * lay.chunk_size;
                let end = (start + lay.chunk_size).min(h_coeffs.len());
                let mut poly = vec![QM31::ZERO; lay.n];
                if start < end {
                    poly[..end - start].copy_from_slice(&h_coeffs[start..end]);
                }
                poly
            })
            .collect();
        comp_polys.push((0..lay.n).map(|_| rng.qm31()).collect());

        let comp_lde: Vec<Vec<QM31>> = comp_polys
            .iter()
            .map(|p| coset_evaluate_qm31(p, lay.offset, lay.lde))
            .collect();
        let (comp_tree, _) = commit_paired_cols(&comp_lde, lay.lde);
        let composition_root = comp_tree.root();
        tr.absorb(&composition_root);

        let z = loop {
            let z = tr.draw_qm31();
            if z.pow(lay.n as u64) != QM31::ONE
                && z.pow(lay.lde as u64) != QM31::from_cm31(lay.offset.pow_const(lay.lde as u64))
            {
                break z;
            }
        };
        let zg = z * QM31::from_cm31(lay.g);
        let ood_trace: Vec<QM31> = trace_polys
            .iter()
            .map(|p| eval_cm31_at_qm31(p, z))
            .collect();
        let ood_trace_next: Vec<QM31> = trace_polys
            .iter()
            .map(|p| eval_cm31_at_qm31(p, zg))
            .collect();
        let ood_composition: Vec<QM31> = comp_polys.iter().map(|p| eval_qm31(p, z)).collect();
        let mut ood_bytes = Vec::new();
        for &e in ood_trace
            .iter()
            .chain(&ood_trace_next)
            .chain(&ood_composition)
        {
            e.write_bytes(&mut ood_bytes);
        }
        tr.absorb(&ood_bytes);

        let num_deep = 2 * lay.width + lay.chunks + 1;
        let gammas: Vec<QM31> = (0..num_deep).map(|_| tr.draw_qm31()).collect();
        let inv_xz = batch_inverse(
            &xs.iter()
                .map(|&xj| QM31::from_cm31(xj) - z)
                .collect::<Vec<_>>(),
        );
        let inv_xzg = batch_inverse(
            &xs.iter()
                .map(|&xj| QM31::from_cm31(xj) - zg)
                .collect::<Vec<_>>(),
        );
        let deep_evals: Vec<QM31> = (0..lay.lde)
            .map(|j| {
                let mut sum_z = QM31::ZERO;
                let mut sum_zg = QM31::ZERO;
                let mut g_idx = 0;
                for c in 0..lay.width {
                    let v = QM31::from_cm31(trace_lde[c][j]);
                    sum_z += gammas[g_idx] * (v - ood_trace[c]);
                    g_idx += 1;
                    sum_zg += gammas[g_idx] * (v - ood_trace_next[c]);
                    g_idx += 1;
                }
                for k in 0..(lay.chunks + 1) {
                    sum_z += gammas[g_idx] * (comp_lde[k][j] - ood_composition[k]);
                    g_idx += 1;
                }
                sum_z * inv_xz[j] + sum_zg * inv_xzg[j]
            })
            .collect();

        let inv_two = QM31::from(M31::INV_TWO);
        let fold_layer = |evals: &[QM31], off: CM31, w: CM31, alpha: QM31| -> Vec<QM31> {
            let half = evals.len() / 2;
            let mut pts = Vec::with_capacity(half);
            let mut p = off;
            for _ in 0..half {
                pts.push(p);
                p *= w;
            }
            let inv_pts = batch_inverse(&pts);
            (0..half)
                .map(|j| {
                    let lo = evals[j];
                    let hi = evals[j + half];
                    let even = (lo + hi) * inv_two;
                    let odd = (lo - hi) * inv_two * QM31::from_cm31(inv_pts[j]);
                    even + alpha * odd
                })
                .collect()
        };
        let alpha0 = tr.draw_qm31();
        let mut cur_evals = fold_layer(&deep_evals, lay.offset, lay.w, alpha0);
        let mut cur_off = lay.offset * lay.offset;
        let mut cur_w = lay.w * lay.w;
        let mut fri_trees = Vec::with_capacity(lay.fri_layers);
        let mut fri_roots = Vec::with_capacity(lay.fri_layers);
        let mut fri_layers_evals = Vec::with_capacity(lay.fri_layers);
        for _ in 0..lay.fri_layers {
            let half = cur_evals.len() / 2;
            let leaves: Vec<Vec<u8>> = (0..half)
                .map(|j| row_bytes(&[cur_evals[j]], &[cur_evals[j + half]]))
                .collect();
            let tree = Shake256MerkleTree::new(leaves.iter().map(|l| hash_leaf_shake(l)).collect());
            let root = tree.root();
            tr.absorb(&root);
            let alpha = tr.draw_qm31();
            let next_evals = fold_layer(&cur_evals, cur_off, cur_w, alpha);
            fri_trees.push(tree);
            fri_roots.push(root);
            fri_layers_evals.push(cur_evals);
            cur_evals = next_evals;
            cur_off *= cur_off;
            cur_w *= cur_w;
        }
        let rem_full = coset_interpolate_qm31(&cur_evals, cur_off);
        let fri_remainder = rem_full[..lay.remainder_len].to_vec();
        let mut rem_bytes = Vec::new();
        for &c in &fri_remainder {
            c.write_bytes(&mut rem_bytes);
        }
        tr.absorb(&rem_bytes);
        let pow_nonce = tr.grind(params.grinding_bits);
        let half = lay.lde / 2;
        let raw_queries: Vec<usize> = (0..params.queries).map(|_| tr.draw_index(half)).collect();
        let base_indices = sorted_unique(&raw_queries);

        let mut trace_vals = Vec::new();
        for &idx in &base_indices {
            for col in trace_lde.iter().take(lay.width) {
                trace_vals.push(col[idx]);
            }
            for col in trace_lde.iter().take(lay.width) {
                trace_vals.push(col[idx + half]);
            }
        }
        let comp_cols = lay.chunks + 1;
        let mut comp_vals = Vec::new();
        for &idx in &base_indices {
            for col in comp_lde.iter().take(comp_cols) {
                comp_vals.push(col[idx]);
            }
            for col in comp_lde.iter().take(comp_cols) {
                comp_vals.push(col[idx + half]);
            }
        }
        let mut fri_openings = Vec::with_capacity(lay.fri_layers);
        let mut cur_indices = base_indices.clone();
        let mut cur_half = half;
        for (layer_evals, tree) in fri_layers_evals.iter().zip(&fri_trees) {
            cur_half /= 2;
            cur_indices = sorted_unique(
                &cur_indices
                    .iter()
                    .map(|&i| i % cur_half)
                    .collect::<Vec<_>>(),
            );
            let mut vals = Vec::new();
            for &idx in &cur_indices {
                vals.push(layer_evals[idx]);
                vals.push(layer_evals[idx + cur_half]);
            }
            fri_openings.push(OpeningM31 {
                values: vals,
                proof: tree.prove_batch(&cur_indices),
            });
        }
        StarkProofM31 {
            trace_root,
            trace_const_terms,
            composition_root,
            ood_trace,
            ood_trace_next,
            ood_composition,
            fri_roots,
            fri_remainder,
            pow_nonce,
            trace: OpeningM31 {
                values: trace_vals,
                proof: trace_tree.prove_batch(&base_indices),
            },
            composition: OpeningM31 {
                values: comp_vals,
                proof: comp_tree.prove_batch(&base_indices),
            },
            fri: fri_openings,
        }
    }

    #[test]
    fn m31_rejects_cheating_cm31_non_base_field_trace_on_domain() {
        let params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 0,
            fri_arity: 2,
            remainder_degree: 8,
        };
        // 1. Constant pure-imaginary witness `x = i` satisfying `x^2 + 1 == 0` in `CM31 \ M31`:
        let air = SqrtNegOneAir { rows: 16 };
        let imag_trace = vec![vec![CM31::new(M31::ZERO, M31::ONE); 16]];
        let forged = prove_m31_cheating_cm31_trace(&air, &imag_trace, &params, [0x61; 32]);
        assert_eq!(
            verify_m31(&air, &forged, &params),
            Err(VerifyError::FriMismatch)
        );

        // 2. Single-row imaginary injection (`row 0 = i`, all other rows = `i`, or alternating `±i`
        //    so `a_0 = 0 in M31`!):
        let alt_trace = vec![
            (0..16)
                .map(|r| {
                    if r % 2 == 0 {
                        CM31::new(M31::ZERO, M31::ONE)
                    } else {
                        CM31::new(M31::ZERO, -M31::ONE)
                    }
                })
                .collect(),
        ];
        let forged_zero_const =
            prove_m31_cheating_cm31_trace(&air, &alt_trace, &params, [0x62; 32]);
        assert_eq!(
            verify_m31(&air, &forged_zero_const, &params),
            Err(VerifyError::FriMismatch)
        );
    }

    #[test]
    fn m31_checks_pow_before_ood_composition_and_rejects_non_arity2() {
        let (trace, end_val) = fib_trace(32);
        let air = M31FibAir { rows: 32, end_val };

        // Non-arity-2 params explicitly rejected by both prover and verifier:
        let bad_arity = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 0,
            fri_arity: 8,
            remainder_degree: 8,
        };
        assert!(matches!(
            prove_m31(&air, &trace, &bad_arity, [0x71; 32]),
            Err(StarkError::InvalidParams(_))
        ));

        let good_params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 12,
            fri_arity: 2,
            remainder_degree: 8,
        };
        let proof = prove_m31(&air, &trace, &good_params, [0x72; 32]).unwrap();
        assert_eq!(verify_m31(&air, &proof, &good_params), Ok(()));
        assert_eq!(
            verify_m31(&air, &proof, &bad_arity),
            Err(VerifyError::BadStatement)
        );

        // Pre-PoW INTT DoS check (`A1-M2`): corrupting BOTH `ood_trace` AND `pow_nonce` MUST return
        // `VerifyError::ProofOfWork` (proving `check_pow` executes BEFORE `lay.composition_at`!).
        let mut bad_pow_and_ood = proof.clone();
        bad_pow_and_ood.ood_trace[0] += QM31::ONE;
        bad_pow_and_ood.pow_nonce = proof.pow_nonce.wrapping_add(1);
        // Find a nonce guaranteed not to satisfy 12-bit PoW (at least one of +1/+2 fails with prob 1 - 2^-24).
        let res = verify_m31(&air, &bad_pow_and_ood, &good_params);
        assert_eq!(res, Err(VerifyError::ProofOfWork));

        // With `grinding_bits == 0` (PoW passes), corrupting `ood_trace` reaches `OodMismatch`:
        let no_pow_params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 0,
            fri_arity: 2,
            remainder_degree: 8,
        };
        let proof0 = prove_m31(&air, &trace, &no_pow_params, [0x73; 32]).unwrap();
        let mut bad_ood = proof0;
        bad_ood.ood_trace[0] += QM31::ONE;
        assert_eq!(
            verify_m31(&air, &bad_ood, &no_pow_params),
            Err(VerifyError::OodMismatch)
        );
    }
}
