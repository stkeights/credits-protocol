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

//! Pure safe Rust, constant-time **NIST P-256 (`secp256r1`) ECDSA** verification and **WebAuthn**
//! assertion verification (`U-02`, `SigSuiteId = 0x06`).
//!
//! **Security policy:** P-256 is **strictly for verification of delegated session keys and
//! WebAuthn passkeys**, never for root spend authorization (which requires post-quantum hybrid or
//! stateless hash-based signatures). No signing function is exposed outside unit tests.
//!
//! All prime-field (`mod p`) and scalar-field (`mod n`) arithmetic uses constant-time 4×64-bit
//! Montgomery multiplication and branch-free conditional selection backed by
//! [`core::hint::black_box`]. Jacobian projective point addition and scalar multiplication are
//! complete and branch-free.
//!
//! All public verification entrypoints ([`verify_low_s`], [`verify_prehash_low_s`], and
//! [`verify_webauthn_p256_strict`]) enforce **low-S normalization** (`1 <= s <= (n - 1) / 2`) to
//! eliminate ECDSA signature malleability. Callers accepting raw ASN.1 DER signatures from
//! WebAuthn browsers should decode with [`der_to_raw_rs`] and normalize with [`normalize_low_s`]
//! before passing the 64-byte `(r, s)` signature to [`verify_webauthn_p256_strict`].

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::hint::black_box;

use crate::constant_time::ct_eq_slice;
use crate::sha256::{Sha256, sha256};

/// Raw fixed-width ECDSA signature length (`r || s`, big-endian).
pub const P256_SIGNATURE_BYTES: usize = 64;

/// Compressed SEC1 public key length (`0x02`/`0x03 || x`).
pub const P256_COMPRESSED_PK_BYTES: usize = 33;

/// Uncompressed SEC1 public key length (`0x04 || x || y`).
pub const P256_UNCOMPRESSED_PK_BYTES: usize = 65;

/// Minimum WebAuthn `authenticatorData` length (`rpIdHash[32] || flags[1] || signCount[4]`).
pub const WEBAUTHN_MIN_AUTH_DATA_BYTES: usize = 37;

/// WebAuthn `authenticatorData` User Present (UP) flag bit (`flags & 0x01`).
pub const WEBAUTHN_FLAG_UP: u8 = 0x01;

/// WebAuthn `authenticatorData` User Verified (UV) flag bit (`flags & 0x04`).
pub const WEBAUTHN_FLAG_UV: u8 = 0x04;

const _: () = {
    assert!(P256_SIGNATURE_BYTES == 64);
    assert!(P256_COMPRESSED_PK_BYTES == 33);
    assert!(P256_UNCOMPRESSED_PK_BYTES == 65);
    assert!(WEBAUTHN_MIN_AUTH_DATA_BYTES == 37);
};

/// P-256 field prime `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (little-endian limbs).
const P_MOD: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// P-256 group order `n` (little-endian limbs).
const N_MOD: [u64; 4] = [
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

/// `(n - 1) / 2` (maximum canonical low-S scalar).
const HALF_N: [u64; 4] = [
    0x79DC_E561_7E31_92A8,
    0xDE73_7D56_D38B_CF42,
    0x7FFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_8000_0000,
];

/// P-256 curve constant `b` (little-endian limbs).
const CURVE_B_LIMBS: [u64; 4] = [
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
];

/// P-256 generator `G.x` (little-endian limbs).
const GX_LIMBS: [u64; 4] = [
    0xF4A1_3945_D898_C296,
    0x7703_7D81_2DEB_33A0,
    0xF8BC_E6E5_63A4_40F2,
    0x6B17_D1F2_E12C_4247,
];

/// P-256 generator `G.y` (little-endian limbs).
const GY_LIMBS: [u64; 4] = [
    0xCBB6_4068_37BF_51F5,
    0x2BCE_3357_6B31_5ECE,
    0x8EE7_EB4A_7C0F_9E16,
    0x4FE3_42E2_FE1A_7F9B,
];

/// `(p - 2)` for Fermat inversion `x^(p - 2) mod p`.
const P_MINUS_2: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFD,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// `(p + 1) / 4` for square root `x^((p + 1) / 4) mod p` (since `p ≡ 3 mod 4`).
const P_PLUS_1_DIV_4: [u64; 4] = [
    0x0000_0000_0000_0000,
    0x0000_0000_4000_0000,
    0x4000_0000_0000_0000,
    0x3FFF_FFFF_C000_0000,
];

/// `(n - 2)` for Fermat inversion `s^(n - 2) mod n`.
const N_MINUS_2: [u64; 4] = [
    0xF3B9_CAC2_FC63_254F,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

// --- Compile-time Montgomery parameter derivation ---

/// Computes `-m0^-1 mod 2^64` for odd `m0` via Newton-Raphson iteration.
const fn mont_inv64(m0: u64) -> u64 {
    let mut inv = 1u64;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

/// Computes `a + b` returning `(sum, carry)` (const helper).
const fn adc4(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let (s0, c0) = a[0].overflowing_add(b[0]);
    let (t1, c1a) = a[1].overflowing_add(b[1]);
    let (s1, c1b) = t1.overflowing_add(c0 as u64);
    let c1 = (c1a as u64) + (c1b as u64);
    let (t2, c2a) = a[2].overflowing_add(b[2]);
    let (s2, c2b) = t2.overflowing_add(c1);
    let c2 = (c2a as u64) + (c2b as u64);
    let (t3, c3a) = a[3].overflowing_add(b[3]);
    let (s3, c3b) = t3.overflowing_add(c2);
    ([s0, s1, s2, s3], (c3a as u64) + (c3b as u64))
}

/// Computes `a - b` returning `(diff, borrow)` where `borrow ∈ {0, 1}` (const helper).
const fn sbb4(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let (d0, b0) = a[0].overflowing_sub(b[0]);
    let (t1, b1a) = a[1].overflowing_sub(b[1]);
    let (d1, b1b) = t1.overflowing_sub(b0 as u64);
    let br1 = (b1a as u64) + (b1b as u64);
    let (t2, b2a) = a[2].overflowing_sub(b[2]);
    let (d2, b2b) = t2.overflowing_sub(br1);
    let br2 = (b2a as u64) + (b2b as u64);
    let (t3, b3a) = a[3].overflowing_sub(b[3]);
    let (d3, b3b) = t3.overflowing_sub(br2);
    ([d0, d1, d2, d3], (b3a as u64) + (b3b as u64))
}

/// Computes `2^256 - m` (`R mod m` for `2^255 < m < 2^256`).
const fn r_mod_m(m: [u64; 4]) -> [u64; 4] {
    let (diff, _borrow) = sbb4([0, 0, 0, 0], m);
    diff
}

/// Computes `R^2 mod m` by doubling `R mod m` 256 times modulo `m`.
const fn r2_mod_m(m: [u64; 4]) -> [u64; 4] {
    let mut acc = r_mod_m(m);
    let mut i = 0;
    while i < 256 {
        let (doubled, carry) = adc4(acc, acc);
        let (sub, borrow) = sbb4(doubled, m);
        acc = if carry != 0 || borrow == 0 {
            sub
        } else {
            doubled
        };
        i += 1;
    }
    acc
}

const P_INV: u64 = mont_inv64(P_MOD[0]);
const R_MOD_P: [u64; 4] = r_mod_m(P_MOD);
const R2_MOD_P: [u64; 4] = r2_mod_m(P_MOD);

const N_INV: u64 = mont_inv64(N_MOD[0]);
const R_MOD_N: [u64; 4] = r_mod_m(N_MOD);
const R2_MOD_N: [u64; 4] = r2_mod_m(N_MOD);

// --- Constant-time 4-limb arithmetic helpers ---

/// Converts a single-bit flag (`0` or `1`) into an all-zero or all-one mask via `black_box`.
#[inline]
fn ct_mask(flag: u64) -> u64 {
    black_box(0u64.wrapping_sub(flag & 1))
}

/// Constant-time select: returns `if_one` when `flag == 1`, `if_zero` when `flag == 0`.
#[inline]
fn ct_select4(if_zero: [u64; 4], if_one: [u64; 4], flag: u64) -> [u64; 4] {
    let mask = ct_mask(flag);
    [
        if_zero[0] ^ (mask & (if_zero[0] ^ if_one[0])),
        if_zero[1] ^ (mask & (if_zero[1] ^ if_one[1])),
        if_zero[2] ^ (mask & (if_zero[2] ^ if_one[2])),
        if_zero[3] ^ (mask & (if_zero[3] ^ if_one[3])),
    ]
}

/// Returns `1` iff all 4 limbs are zero, else `0` (constant-time).
#[inline]
fn ct_is_zero4(a: [u64; 4]) -> u64 {
    let or = a[0] | a[1] | a[2] | a[3];
    let is_nonzero = ((or | or.wrapping_neg()) >> 63) & 1;
    black_box(is_nonzero ^ 1)
}

/// Returns `1` iff `a < b`, else `0` (constant-time).
#[inline]
fn ct_lt4(a: [u64; 4], b: [u64; 4]) -> u64 {
    let (_diff, borrow) = sbb4(a, b);
    black_box(borrow)
}

#[inline]
fn limbs_from_be_bytes(bytes: &[u8]) -> [u64; 4] {
    [
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ]
}

#[inline]
fn limbs_to_be_bytes(a: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[3].to_be_bytes());
    out[8..16].copy_from_slice(&a[2].to_be_bytes());
    out[16..24].copy_from_slice(&a[1].to_be_bytes());
    out[24..32].copy_from_slice(&a[0].to_be_bytes());
    out
}

#[inline]
fn add_mod(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (sum, carry) = adc4(a, b);
    let (sub, borrow) = sbb4(sum, m);
    let use_sub = carry | (borrow ^ 1);
    ct_select4(sum, sub, use_sub)
}

#[inline]
fn sub_mod(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sbb4(a, b);
    let (added, _carry) = adc4(diff, m);
    ct_select4(diff, added, borrow)
}

#[inline]
fn neg_mod(a: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (neg, _borrow) = sbb4(m, a);
    ct_select4(neg, [0; 4], ct_is_zero4(a))
}

/// Constant-time separated operand scanning (SOS) Montgomery multiplication:
/// returns `a * b * R^-1 mod m` for `a, b < m`.
#[inline]
fn mont_mul(a: [u64; 4], b: [u64; 4], m: [u64; 4], m_inv: u64) -> [u64; 4] {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = (t[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            t[i + j] = v as u64;
            carry = v >> 64;
        }
        t[i + 4] = carry as u64;
    }

    let mut carry_hi = 0u64;
    for i in 0..4 {
        let u = t[i].wrapping_mul(m_inv);
        let mut carry = 0u128;
        for j in 0..4 {
            let v = (t[i + j] as u128) + (u as u128) * (m[j] as u128) + carry;
            t[i + j] = v as u64;
            carry = v >> 64;
        }
        for slot in t.iter_mut().skip(i + 4) {
            let v = (*slot as u128) + carry;
            *slot = v as u64;
            carry = v >> 64;
        }
        carry_hi = carry_hi.wrapping_add(carry as u64);
    }

    let res = [t[4], t[5], t[6], t[7]];
    let (sub, borrow) = sbb4(res, m);
    let use_sub = carry_hi | (borrow ^ 1);
    ct_select4(res, sub, use_sub)
}

/// Constant-time square-and-multiply in Montgomery form.
fn mont_pow(base: [u64; 4], exp: [u64; 4], one: [u64; 4], m: [u64; 4], m_inv: u64) -> [u64; 4] {
    let mut acc = one;
    for limb in exp.iter().rev() {
        for bit in (0..64).rev() {
            acc = mont_mul(acc, acc, m, m_inv);
            let prod = mont_mul(acc, base, m, m_inv);
            acc = ct_select4(acc, prod, (*limb >> bit) & 1);
        }
    }
    acc
}

// --- Prime field F_p (Montgomery representation) ---

#[derive(Clone, Copy)]
struct Fe([u64; 4]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self(R_MOD_P);

    #[inline]
    fn from_limbs(limbs: [u64; 4]) -> Self {
        Self(mont_mul(limbs, R2_MOD_P, P_MOD, P_INV))
    }

    #[inline]
    fn from_be_bytes_canonical(bytes: &[u8]) -> Option<Self> {
        let limbs = limbs_from_be_bytes(bytes);
        if ct_lt4(limbs, P_MOD) == 0 {
            return None;
        }
        Some(Self::from_limbs(limbs))
    }

    #[inline]
    fn to_limbs(self) -> [u64; 4] {
        mont_mul(self.0, [1, 0, 0, 0], P_MOD, P_INV)
    }

    #[inline]
    fn to_be_bytes(self) -> [u8; 32] {
        limbs_to_be_bytes(self.to_limbs())
    }

    #[inline]
    fn is_zero(self) -> u64 {
        ct_is_zero4(self.0)
    }

    #[inline]
    fn is_odd(self) -> u64 {
        self.to_limbs()[0] & 1
    }

    #[inline]
    fn select(if_zero: Self, if_one: Self, flag: u64) -> Self {
        Self(ct_select4(if_zero.0, if_one.0, flag))
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(add_mod(self.0, rhs.0, P_MOD))
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(sub_mod(self.0, rhs.0, P_MOD))
    }

    #[inline]
    fn neg(self) -> Self {
        Self(neg_mod(self.0, P_MOD))
    }

    #[inline]
    fn double(self) -> Self {
        self.add(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(self.0, rhs.0, P_MOD, P_INV))
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    #[inline]
    fn inv(self) -> Self {
        Self(mont_pow(self.0, P_MINUS_2, R_MOD_P, P_MOD, P_INV))
    }

    /// Returns a square root of `self` mod `p` if one exists.
    fn sqrt(self) -> Option<Self> {
        let candidate = Self(mont_pow(self.0, P_PLUS_1_DIV_4, R_MOD_P, P_MOD, P_INV));
        if candidate.square().sub(self).is_zero() == 1 {
            Some(candidate)
        } else {
            None
        }
    }

    #[inline]
    fn curve_b() -> Self {
        Self::from_limbs(CURVE_B_LIMBS)
    }
}

// --- Scalar field F_n (Montgomery representation) ---

#[derive(Clone, Copy)]
struct Scalar([u64; 4]);

impl Scalar {
    #[inline]
    fn from_limbs(limbs: [u64; 4]) -> Self {
        Self(mont_mul(limbs, R2_MOD_N, N_MOD, N_INV))
    }

    #[inline]
    fn from_be_bytes_nonzero(bytes: &[u8]) -> Option<Self> {
        let limbs = limbs_from_be_bytes(bytes);
        if ct_is_zero4(limbs) == 1 || ct_lt4(limbs, N_MOD) == 0 {
            return None;
        }
        Some(Self::from_limbs(limbs))
    }

    /// Reduces a 32-byte big-endian integer modulo `n` (since `2^256 < 2 * n`, at most one
    /// subtraction suffices).
    #[inline]
    fn from_be_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        let limbs = limbs_from_be_bytes(bytes);
        let (sub, borrow) = sbb4(limbs, N_MOD);
        Self::from_limbs(ct_select4(limbs, sub, borrow ^ 1))
    }

    #[inline]
    fn to_limbs(self) -> [u64; 4] {
        mont_mul(self.0, [1, 0, 0, 0], N_MOD, N_INV)
    }

    #[inline]
    fn to_be_bytes(self) -> [u8; 32] {
        limbs_to_be_bytes(self.to_limbs())
    }

    #[inline]
    fn is_low_s(self) -> bool {
        let limbs = self.to_limbs();
        ct_lt4(HALF_N, limbs) == 0
    }

    #[cfg(test)]
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(add_mod(self.0, rhs.0, N_MOD))
    }

    #[inline]
    fn neg(self) -> Self {
        Self(neg_mod(self.0, N_MOD))
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(self.0, rhs.0, N_MOD, N_INV))
    }

    #[inline]
    fn inv(self) -> Self {
        Self(mont_pow(self.0, N_MINUS_2, R_MOD_N, N_MOD, N_INV))
    }
}

// --- Jacobian projective point arithmetic (a = -3) ---

/// P-256 curve point in Jacobian projective coordinates `(X, Y, Z)`.
#[derive(Clone, Copy)]
pub struct P256Point {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl P256Point {
    /// Point at infinity (`Z = 0`).
    pub const IDENTITY: Self = Self {
        x: Fe::ONE,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    /// Standard NIST P-256 base point `G`.
    #[must_use]
    pub fn generator() -> Self {
        Self {
            x: Fe::from_limbs(GX_LIMBS),
            y: Fe::from_limbs(GY_LIMBS),
            z: Fe::ONE,
        }
    }

    #[inline]
    fn is_identity_flag(&self) -> u64 {
        self.z.is_zero()
    }

    /// Returns `true` if this point is the point at infinity.
    #[inline]
    #[must_use]
    pub fn is_identity(&self) -> bool {
        self.is_identity_flag() == 1
    }

    #[inline]
    fn select(if_zero: Self, if_one: Self, flag: u64) -> Self {
        Self {
            x: Fe::select(if_zero.x, if_one.x, flag),
            y: Fe::select(if_zero.y, if_one.y, flag),
            z: Fe::select(if_zero.z, if_one.z, flag),
        }
    }

    /// Decodes a SEC1 compressed (33-byte) or uncompressed (65-byte) P-256 public key.
    ///
    /// Rejects non-canonical coordinates (`>= p`), invalid prefixes, the point at infinity, and
    /// points not satisfying `y^2 = x^3 - 3x + b (mod p)`.
    #[must_use]
    pub fn from_sec1_bytes(bytes: &[u8]) -> Option<Self> {
        let b = Fe::curve_b();
        match bytes.first().copied()? {
            0x04 if bytes.len() == P256_UNCOMPRESSED_PK_BYTES => {
                let x = Fe::from_be_bytes_canonical(&bytes[1..33])?;
                let y = Fe::from_be_bytes_canonical(&bytes[33..65])?;
                let rhs = x.square().mul(x).sub(x.double().add(x)).add(b);
                if y.square().sub(rhs).is_zero() != 1 {
                    return None;
                }
                Some(Self { x, y, z: Fe::ONE })
            }
            tag @ (0x02 | 0x03) if bytes.len() == P256_COMPRESSED_PK_BYTES => {
                let x = Fe::from_be_bytes_canonical(&bytes[1..33])?;
                let rhs = x.square().mul(x).sub(x.double().add(x)).add(b);
                let y_cand = rhs.sqrt()?;
                let want_odd = (tag & 1) as u64;
                let flip = y_cand.is_odd() ^ want_odd;
                let y = Fe::select(y_cand, y_cand.neg(), flip);
                Some(Self { x, y, z: Fe::ONE })
            }
            _ => None,
        }
    }

    fn to_affine(self) -> Option<(Fe, Fe)> {
        if self.is_identity() {
            return None;
        }
        let z_inv = self.z.inv();
        let z_inv2 = z_inv.square();
        let z_inv3 = z_inv2.mul(z_inv);
        Some((self.x.mul(z_inv2), self.y.mul(z_inv3)))
    }

    /// Encodes a non-identity point as a 65-byte uncompressed SEC1 key (`0x04 || x || y`).
    #[must_use]
    pub fn to_sec1_uncompressed(&self) -> Option<[u8; P256_UNCOMPRESSED_PK_BYTES]> {
        let (x, y) = self.to_affine()?;
        let mut out = [0u8; P256_UNCOMPRESSED_PK_BYTES];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&x.to_be_bytes());
        out[33..65].copy_from_slice(&y.to_be_bytes());
        Some(out)
    }

    /// Encodes a non-identity point as a 33-byte compressed SEC1 key (`0x02`/`0x03 || x`).
    #[must_use]
    pub fn to_sec1_compressed(&self) -> Option<[u8; P256_COMPRESSED_PK_BYTES]> {
        let (x, y) = self.to_affine()?;
        let mut out = [0u8; P256_COMPRESSED_PK_BYTES];
        out[0] = 0x02 | (y.is_odd() as u8);
        out[1..33].copy_from_slice(&x.to_be_bytes());
        Some(out)
    }

    /// Jacobian doubling (`dbl-2001-b` for `a = -3`); preserves infinity (`Z = 0`).
    #[inline]
    fn double(self) -> Self {
        let delta = self.z.square();
        let gamma = self.y.square();
        let beta = self.x.mul(gamma);
        let alpha_base = self.x.sub(delta).mul(self.x.add(delta));
        let alpha = alpha_base.double().add(alpha_base); // 3 * (X - Z^2)(X + Z^2)

        let beta2 = beta.double();
        let beta4 = beta2.double();
        let beta8 = beta4.double();

        let x3 = alpha.square().sub(beta8);
        let z3 = self.y.add(self.z).square().sub(gamma).sub(delta);
        let gamma2_8 = gamma.square().double().double().double();
        let y3 = alpha.mul(beta4.sub(x3)).sub(gamma2_8);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete, constant-time Jacobian point addition.
    fn add(self, other: Self) -> Self {
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        let u1 = self.x.mul(z2z2);
        let u2 = other.x.mul(z1z1);
        let s1 = self.y.mul(other.z).mul(z2z2);
        let s2 = other.y.mul(self.z).mul(z1z1);
        let h = u2.sub(u1);
        let r = s2.sub(s1);

        let hh = h.square();
        let hhh = h.mul(hh);
        let v = u1.mul(hh);

        let x3 = r.square().sub(hhh).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(hhh));
        let z3 = self.z.mul(other.z).mul(h);

        let generic = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        let doubled = self.double();

        let h_zero = h.is_zero();
        let r_zero = r.is_zero();
        let p1_inf = self.is_identity_flag();
        let p2_inf = other.is_identity_flag();

        let mut res = Self::select(generic, Self::IDENTITY, h_zero & (r_zero ^ 1));
        res = Self::select(res, doubled, h_zero & r_zero);
        res = Self::select(res, self, p2_inf);
        Self::select(res, other, p1_inf)
    }

    /// Constant-time double-and-add scalar multiplication `scalar * self`.
    fn scalar_mul(self, scalar: Scalar) -> Self {
        let limbs = scalar.to_limbs();
        let mut acc = Self::IDENTITY;
        for limb in limbs.iter().rev() {
            for bit in (0..64).rev() {
                acc = acc.double();
                let added = acc.add(self);
                acc = Self::select(acc, added, (*limb >> bit) & 1);
            }
        }
        acc
    }
}

/// Validates that `pk_sec1` encodes a canonical, non-infinity, on-curve P-256 point.
#[inline]
#[must_use]
pub fn validate_public_key(pk_sec1: &[u8]) -> bool {
    P256Point::from_sec1_bytes(pk_sec1).is_some()
}

/// Derives the 65-byte uncompressed SEC1 public key `sk * G` for a secret scalar `1 <= sk < n`.
#[must_use]
pub fn p256_public_key_from_secret(sk: &[u8; 32]) -> Option<[u8; P256_UNCOMPRESSED_PK_BYTES]> {
    let scalar = Scalar::from_be_bytes_nonzero(sk)?;
    P256Point::generator()
        .scalar_mul(scalar)
        .to_sec1_uncompressed()
}

/// Normalizes a raw 64-byte `(r, s)` ECDSA signature to canonical low-S form (`s <= (n - 1) / 2`).
///
/// Returns `None` if `r` or `s` is zero or `>= n`.
#[must_use]
pub fn normalize_low_s(sig_rs: &[u8; P256_SIGNATURE_BYTES]) -> Option<[u8; P256_SIGNATURE_BYTES]> {
    let r = Scalar::from_be_bytes_nonzero(&sig_rs[0..32])?;
    let s = Scalar::from_be_bytes_nonzero(&sig_rs[32..64])?;
    let s_norm = if s.is_low_s() { s } else { s.neg() };
    let mut out = [0u8; P256_SIGNATURE_BYTES];
    out[0..32].copy_from_slice(&r.to_be_bytes());
    out[32..64].copy_from_slice(&s_norm.to_be_bytes());
    Some(out)
}

fn verify_prehash_inner(
    pk_sec1: &[u8],
    digest: &[u8; 32],
    sig_rs: &[u8; P256_SIGNATURE_BYTES],
    enforce_low_s: bool,
) -> bool {
    let Some(q) = P256Point::from_sec1_bytes(pk_sec1) else {
        return false;
    };
    let Some(r) = Scalar::from_be_bytes_nonzero(&sig_rs[0..32]) else {
        return false;
    };
    let Some(s) = Scalar::from_be_bytes_nonzero(&sig_rs[32..64]) else {
        return false;
    };
    if enforce_low_s && !s.is_low_s() {
        return false;
    }

    let z = Scalar::from_be_bytes_mod_n(digest);
    let w = s.inv();
    let u1 = z.mul(w);
    let u2 = r.mul(w);

    let r_pt = P256Point::generator().scalar_mul(u1).add(q.scalar_mul(u2));
    let Some((rx, _ry)) = r_pt.to_affine() else {
        return false;
    };

    let rx_mod_n = Scalar::from_be_bytes_mod_n(&rx.to_be_bytes());
    ct_eq_slice(&rx_mod_n.to_be_bytes(), &r.to_be_bytes())
}

/// Verifies a P-256 ECDSA signature over `SHA-256(msg)` allowing both low-S and high-S scalars
/// (unit-test helper only; production callers must use [`verify_low_s`]).
#[cfg(test)]
#[inline]
#[must_use]
fn verify_raw(pk_sec1: &[u8], msg: &[u8], sig_rs: &[u8; P256_SIGNATURE_BYTES]) -> bool {
    let digest = sha256(msg);
    verify_prehash_inner(pk_sec1, &digest, sig_rs, false)
}

/// Verifies a P-256 ECDSA signature over `SHA-256(msg)`, enforcing canonical low-S (`s <= n / 2`).
#[inline]
#[must_use]
pub fn verify_low_s(pk_sec1: &[u8], msg: &[u8], sig_rs: &[u8; P256_SIGNATURE_BYTES]) -> bool {
    let digest = sha256(msg);
    verify_prehash_inner(pk_sec1, &digest, sig_rs, true)
}

/// Verifies a P-256 ECDSA signature over a precomputed 32-byte digest allowing high-S scalars
/// (unit-test helper only; production callers must use [`verify_prehash_low_s`]).
#[cfg(test)]
#[inline]
#[must_use]
fn verify_prehash_raw(
    pk_sec1: &[u8],
    digest: &[u8; 32],
    sig_rs: &[u8; P256_SIGNATURE_BYTES],
) -> bool {
    verify_prehash_inner(pk_sec1, digest, sig_rs, false)
}

/// Verifies a P-256 ECDSA signature over a precomputed 32-byte digest, enforcing canonical low-S.
#[inline]
#[must_use]
pub fn verify_prehash_low_s(
    pk_sec1: &[u8],
    digest: &[u8; 32],
    sig_rs: &[u8; P256_SIGNATURE_BYTES],
) -> bool {
    verify_prehash_inner(pk_sec1, digest, sig_rs, true)
}

/// Strictly parses an ASN.1 DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (as
/// emitted by WebAuthn authenticators) into a fixed 64-byte big-endian `r || s` encoding.
///
/// Rejects indefinite/long-form lengths, negative integers, redundant leading `0x00` padding,
/// integers exceeding 32 bytes, and trailing garbage.
#[must_use]
pub fn der_to_raw_rs(der: &[u8]) -> Option<[u8; P256_SIGNATURE_BYTES]> {
    if der.len() < 8 || der[0] != 0x30 {
        return None;
    }
    let seq_len = der[1] as usize;
    if seq_len >= 0x80 || 2 + seq_len != der.len() {
        return None;
    }

    let (r_bytes, rest) = parse_der_uint_32(&der[2..])?;
    let (s_bytes, rest) = parse_der_uint_32(rest)?;
    if !rest.is_empty() {
        return None;
    }

    let mut out = [0u8; P256_SIGNATURE_BYTES];
    out[0..32].copy_from_slice(&r_bytes);
    out[32..64].copy_from_slice(&s_bytes);
    Some(out)
}

fn parse_der_uint_32(input: &[u8]) -> Option<([u8; 32], &[u8])> {
    if input.len() < 3 || input[0] != 0x02 {
        return None;
    }
    let len = input[1] as usize;
    if len == 0 || len >= 0x80 || 2 + len > input.len() {
        return None;
    }
    let int_bytes = &input[2..2 + len];
    // Reject negative two's-complement integers.
    if (int_bytes[0] & 0x80) != 0 {
        return None;
    }
    // Reject redundant leading zero: allowed only when the next byte has its high bit set.
    let trimmed = if int_bytes[0] == 0x00 {
        if len == 1 || (int_bytes[1] & 0x80) == 0 {
            return None;
        }
        &int_bytes[1..]
    } else {
        int_bytes
    };
    if trimmed.len() > 32 {
        return None;
    }

    let mut out = [0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    Some((out, &input[2 + len..]))
}

/// Internal low-level WebAuthn digest verifier invoked only after [`verify_webauthn_p256_strict`]
/// has validated `rpIdHash`, `UP`/`UV`, `"type"`, `"origin"`, `"crossOrigin"`, and `"challenge"`.
#[must_use]
fn verify_webauthn_digest(
    pk_sec1: &[u8],
    authenticator_data: &[u8],
    client_data_hash: &[u8; 32],
    sig_rs: &[u8; P256_SIGNATURE_BYTES],
) -> bool {
    if authenticator_data.len() < WEBAUTHN_MIN_AUTH_DATA_BYTES {
        return false;
    }
    if (authenticator_data[32] & WEBAUTHN_FLAG_UP) == 0 {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(authenticator_data);
    hasher.update(client_data_hash);
    let digest = hasher.finalize();
    verify_prehash_inner(pk_sec1, &digest, sig_rs, true)
}

/// Legacy test-only WebAuthn verifier (non-strict; production callers MUST use
/// [`verify_webauthn_p256_strict`]).
#[cfg(test)]
#[must_use]
fn verify_webauthn_p256(
    pk_sec1: &[u8],
    authenticator_data: &[u8],
    client_data_json: &[u8],
    expected_challenge: &[u8],
    sig_rs: &[u8; P256_SIGNATURE_BYTES],
) -> bool {
    if authenticator_data.len() < WEBAUTHN_MIN_AUTH_DATA_BYTES {
        return false;
    }
    if (authenticator_data[32] & WEBAUTHN_FLAG_UP) == 0 {
        return false;
    }
    let encoded_challenge = base64url_encode_nopad(expected_challenge);
    if !json_top_level_string_eq(client_data_json, b"challenge", &encoded_challenge) {
        return false;
    }
    let client_data_hash = sha256(client_data_json);
    verify_webauthn_digest(pk_sec1, authenticator_data, &client_data_hash, sig_rs)
}

/// Strictly verifies a WebAuthn P-256 assertion per W3C WebAuthn §7.2 (`M-05`).
///
/// Enforces:
/// - `authenticator_data.len() >= 37` and constant-time equality of `authenticator_data[0..32]`
///   against `expected_rp_id_hash`,
/// - the User Present (`UP`, `0x01`) flag bit (and User Verified `UV`, `0x04` when `require_uv`),
/// - strictly parsed RFC 8259 root JSON object with unique top-level string fields
///   `"type" == "webauthn.get"`, `"origin" == expected_origin`, and
///   `"challenge" == base64url_nopad(expected_challenge)` (no duplicate target keys, no `\u`
///   escapes in top-level keys, no trailing non-whitespace bytes),
/// - `"crossOrigin"` absent or explicitly `false` (rejects cross-origin iframe assertions),
/// - canonical low-S P-256 ECDSA verification over
///   `SHA-256(authenticator_data || SHA-256(client_data_json))`.
///
/// # Examples
///
/// ```
/// use xcr_crypto::{p256_public_key_from_secret, sha256, verify_webauthn_p256_strict};
///
/// let pk = p256_public_key_from_secret(&[1u8; 32]).expect("valid scalar");
/// let rp_hash = sha256(b"wallet.credits.example");
/// let mut auth_data = [0u8; 37];
/// auth_data[..32].copy_from_slice(&rp_hash);
/// auth_data[32] = 0x05; // UP | UV
/// let client_data = br#"{"type":"webauthn.create","challenge":"AAEC","origin":"https://wallet.credits.example"}"#;
///
/// // Ceremony confusion (`webauthn.create` instead of `webauthn.get`) is rejected immediately.
/// assert!(!verify_webauthn_p256_strict(
///     &pk,
///     &auth_data,
///     client_data,
///     &[0, 1, 2],
///     &rp_hash,
///     b"https://wallet.credits.example",
///     true,
///     &[1u8; 64],
/// ));
/// ```
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn verify_webauthn_p256_strict(
    pk_sec1: &[u8],
    authenticator_data: &[u8],
    client_data_json: &[u8],
    expected_challenge: &[u8],
    expected_rp_id_hash: &[u8; 32],
    expected_origin: &[u8],
    require_uv: bool,
    sig_rs: &[u8; P256_SIGNATURE_BYTES],
) -> bool {
    if authenticator_data.len() < WEBAUTHN_MIN_AUTH_DATA_BYTES {
        return false;
    }
    if !ct_eq_slice(&authenticator_data[0..32], expected_rp_id_hash) {
        return false;
    }
    let flags = authenticator_data[32];
    if (flags & WEBAUTHN_FLAG_UP) == 0 || (require_uv && (flags & WEBAUTHN_FLAG_UV) == 0) {
        return false;
    }
    if !json_top_level_string_eq(client_data_json, b"type", b"webauthn.get") {
        return false;
    }
    if !json_top_level_string_eq(client_data_json, b"origin", expected_origin) {
        return false;
    }
    if !json_top_level_bool_absent_or_false(client_data_json, b"crossOrigin") {
        return false;
    }
    let encoded_challenge = base64url_encode_nopad(expected_challenge);
    if !json_top_level_string_eq(client_data_json, b"challenge", &encoded_challenge) {
        return false;
    }
    let client_data_hash = sha256(client_data_json);
    verify_webauthn_digest(pk_sec1, authenticator_data, &client_data_hash, sig_rs)
}

fn base64url_encode_nopad(input: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(TABLE[(n & 0x3f) as usize]);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(TABLE[((n >> 12) & 0x3f) as usize]);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(TABLE[((n >> 6) & 0x3f) as usize]);
    }
    out
}

#[inline]
fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && is_json_ws(bytes[i]) {
        i += 1;
    }
    i
}

/// Scans an RFC 8259 JSON string literal starting at `bytes[i] == b'"'`, returning
/// `(raw_inner, next_idx)`. Rejects unescaped control characters and invalid escape sequences.
fn scan_json_string(bytes: &[u8], i: usize) -> Option<(&[u8], usize)> {
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    let start = i + 1;
    let mut j = start;
    while j < bytes.len() {
        match bytes[j] {
            b'"' => return Some((&bytes[start..j], j + 1)),
            b'\\' => {
                let &esc = bytes.get(j + 1)?;
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => j += 2,
                    b'u' => {
                        let hex = bytes.get(j + 2..j + 6)?;
                        if !hex.iter().all(u8::is_ascii_hexdigit) {
                            return None;
                        }
                        j += 6;
                    }
                    _ => return None,
                }
            }
            0x00..=0x1f => return None,
            _ => j += 1,
        }
    }
    None
}

/// Returns `true` if a validated raw JSON string body contains a `\uXXXX` escape sequence.
fn contains_unicode_escape(raw: &[u8]) -> bool {
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            if raw.get(i + 1) == Some(&b'u') {
                return true;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

/// Scans a valid RFC 8259 §6 JSON number starting at `bytes[i]`.
fn scan_json_number(bytes: &[u8], mut j: usize) -> Option<usize> {
    if bytes.get(j) == Some(&b'-') {
        j += 1;
    }
    match bytes.get(j).copied()? {
        b'0' => {
            j += 1;
            // Leading zeros (e.g. `01`) are forbidden by RFC 8259 §6.
            if bytes.get(j).is_some_and(u8::is_ascii_digit) {
                return None;
            }
        }
        b'1'..=b'9' => {
            j += 1;
            while bytes.get(j).is_some_and(u8::is_ascii_digit) {
                j += 1;
            }
        }
        _ => return None,
    }
    if bytes.get(j) == Some(&b'.') {
        j += 1;
        if !bytes.get(j).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        while bytes.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
    }
    if matches!(bytes.get(j), Some(&b'e' | &b'E')) {
        j += 1;
        if matches!(bytes.get(j), Some(&b'+' | &b'-')) {
            j += 1;
        }
        if !bytes.get(j).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        while bytes.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
    }
    Some(j)
}

/// Skips an arbitrary RFC 8259 JSON value starting at `i` (bounded nesting depth).
fn skip_json_value(bytes: &[u8], i: usize, depth: usize) -> Option<usize> {
    if depth > 16 || i >= bytes.len() {
        return None;
    }
    match bytes[i] {
        b'"' => scan_json_string(bytes, i).map(|(_, next)| next),
        b'{' => {
            let mut j = skip_json_ws(bytes, i + 1);
            if bytes.get(j) == Some(&b'}') {
                return Some(j + 1);
            }
            loop {
                let (_, after_key) = scan_json_string(bytes, j)?;
                j = skip_json_ws(bytes, after_key);
                if bytes.get(j) != Some(&b':') {
                    return None;
                }
                j = skip_json_ws(bytes, j + 1);
                j = skip_json_value(bytes, j, depth + 1)?;
                j = skip_json_ws(bytes, j);
                match bytes.get(j) {
                    Some(&b',') => j = skip_json_ws(bytes, j + 1),
                    Some(&b'}') => return Some(j + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            let mut j = skip_json_ws(bytes, i + 1);
            if bytes.get(j) == Some(&b']') {
                return Some(j + 1);
            }
            loop {
                j = skip_json_value(bytes, j, depth + 1)?;
                j = skip_json_ws(bytes, j);
                match bytes.get(j) {
                    Some(&b',') => j = skip_json_ws(bytes, j + 1),
                    Some(&b']') => return Some(j + 1),
                    _ => return None,
                }
            }
        }
        b't' => bytes[i..].starts_with(b"true").then_some(i + 4),
        b'f' => bytes[i..].starts_with(b"false").then_some(i + 5),
        b'n' => bytes[i..].starts_with(b"null").then_some(i + 4),
        b'-' | b'0'..=b'9' => scan_json_number(bytes, i),
        _ => None,
    }
}

/// Unescapes RFC 8259 slash/quote/backslash escapes (`\/`, `\\`, `\"`, and `\u002f`/`\u002F`)
/// inside a validated raw JSON string body for WebAuthn `clientDataJSON` field comparison.
/// Rejects arbitrary other escape sequences so security-critical fields fail closed.
fn unescape_json_string_for_compare(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            let &esc = raw.get(i + 1)?;
            match esc {
                b'/' => {
                    out.push(b'/');
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'u' => {
                    let hex = raw.get(i + 2..i + 6)?;
                    if hex.eq_ignore_ascii_case(b"002f") {
                        out.push(b'/');
                        i += 6;
                    } else {
                        return None;
                    }
                }
                _ => return None,
            }
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Returns `true` iff `json` is a strictly valid RFC 8259 UTF-8 JSON object containing a **unique**
/// top-level string member `key` whose unescaped value (handling `\/`, `\\`, `\"`, `\u002f`, and
/// `\u002F`) equals `expected`.
///
/// Scans the entire root object through the closing `}` and trailing whitespace to `json.len()`,
/// rejecting duplicate target keys, `\u` escapes in top-level keys, invalid escape sequences,
/// invalid primitive tokens, and trailing garbage.
fn json_top_level_string_eq(json: &[u8], key: &[u8], expected: &[u8]) -> bool {
    if core::str::from_utf8(json).is_err() {
        return false;
    }
    let mut i = skip_json_ws(json, 0);
    if json.get(i) != Some(&b'{') {
        return false;
    }
    i = skip_json_ws(json, i + 1);
    if json.get(i) == Some(&b'}') {
        return false;
    }
    let mut seen_target = false;
    let mut matched = false;
    loop {
        let Some((member_key, after_key)) = scan_json_string(json, i) else {
            return false;
        };
        if contains_unicode_escape(member_key) {
            return false;
        }
        i = skip_json_ws(json, after_key);
        if json.get(i) != Some(&b':') {
            return false;
        }
        i = skip_json_ws(json, i + 1);
        if member_key == key {
            if seen_target {
                return false;
            }
            seen_target = true;
            let Some((val, after_val)) = scan_json_string(json, i) else {
                return false;
            };
            let Some(unescaped) = unescape_json_string_for_compare(val) else {
                return false;
            };
            if !ct_eq_slice(&unescaped, expected) {
                return false;
            }
            matched = true;
            i = after_val;
        } else {
            let Some(next) = skip_json_value(json, i, 1) else {
                return false;
            };
            i = next;
        }
        i = skip_json_ws(json, i);
        match json.get(i) {
            Some(&b',') => i = skip_json_ws(json, i + 1),
            Some(&b'}') => {
                i = skip_json_ws(json, i + 1);
                return matched && i == json.len();
            }
            _ => return false,
        }
    }
}

/// Returns `true` iff `json` is a strictly valid RFC 8259 root JSON object where top-level `key`
/// is either absent or uniquely present with the boolean value `false`.
fn json_top_level_bool_absent_or_false(json: &[u8], key: &[u8]) -> bool {
    if core::str::from_utf8(json).is_err() {
        return false;
    }
    let mut i = skip_json_ws(json, 0);
    if json.get(i) != Some(&b'{') {
        return false;
    }
    i = skip_json_ws(json, i + 1);
    if json.get(i) == Some(&b'}') {
        return skip_json_ws(json, i + 1) == json.len();
    }
    let mut seen_target = false;
    loop {
        let Some((member_key, after_key)) = scan_json_string(json, i) else {
            return false;
        };
        if contains_unicode_escape(member_key) {
            return false;
        }
        i = skip_json_ws(json, after_key);
        if json.get(i) != Some(&b':') {
            return false;
        }
        i = skip_json_ws(json, i + 1);
        if member_key == key {
            if seen_target {
                return false;
            }
            seen_target = true;
            if !json[i..].starts_with(b"false") {
                return false;
            }
            i += 5;
        } else {
            let Some(next) = skip_json_value(json, i, 1) else {
                return false;
            };
            i = next;
        }
        i = skip_json_ws(json, i);
        match json.get(i) {
            Some(&b',') => i = skip_json_ws(json, i + 1),
            Some(&b'}') => {
                i = skip_json_ws(json, i + 1);
                return i == json.len();
            }
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut kb = [0u8; 64];
        if key.len() > 64 {
            kb[..32].copy_from_slice(&sha256(key));
        } else {
            kb[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= kb[i];
            opad[i] ^= kb[i];
        }
        let mut inner = Sha256::new();
        inner.update(&ipad);
        for p in parts {
            inner.update(p);
        }
        let id = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(&opad);
        outer.update(&id);
        outer.finalize()
    }

    /// RFC 6979 §3.2 deterministic ECDSA signing over P-256 + SHA-256 (test-only helper).
    fn p256_sign_deterministic(sk: &[u8; 32], msg: &[u8]) -> ([u8; 32], [u8; 64]) {
        let h1 = sha256(msg);
        let z = Scalar::from_be_bytes_mod_n(&h1);
        let z_bytes = z.to_be_bytes();
        let x = Scalar::from_be_bytes_nonzero(sk).unwrap();
        let x_bytes = x.to_be_bytes();

        let mut v = [0x01u8; 32];
        let mut k = [0x00u8; 32];
        k = hmac_sha256(&k, &[&v, &[0x00], &x_bytes, &z_bytes]);
        v = hmac_sha256(&k, &[&v]);
        k = hmac_sha256(&k, &[&v, &[0x01], &x_bytes, &z_bytes]);
        v = hmac_sha256(&k, &[&v]);

        loop {
            v = hmac_sha256(&k, &[&v]);
            if let Some(nonce) = Scalar::from_be_bytes_nonzero(&v) {
                let r_pt = P256Point::generator().scalar_mul(nonce);
                if let Some((rx, _)) = r_pt.to_affine() {
                    let r_bytes = Scalar::from_be_bytes_mod_n(&rx.to_be_bytes()).to_be_bytes();
                    if let Some(r) = Scalar::from_be_bytes_nonzero(&r_bytes) {
                        let s = nonce.inv().mul(z.add(r.mul(x)));
                        let s_bytes = s.to_be_bytes();
                        if Scalar::from_be_bytes_nonzero(&s_bytes).is_some() {
                            let mut sig = [0u8; 64];
                            sig[0..32].copy_from_slice(&r_bytes);
                            sig[32..64].copy_from_slice(&s_bytes);
                            return (v, sig);
                        }
                    }
                }
            }
            k = hmac_sha256(&k, &[&v, &[0x00]]);
            v = hmac_sha256(&k, &[&v]);
        }
    }

    #[test]
    fn generator_on_curve_and_has_order_n() {
        let g = P256Point::generator();
        let unc = g.to_sec1_uncompressed().unwrap();
        let cmp = g.to_sec1_compressed().unwrap();
        assert!(P256Point::from_sec1_bytes(&unc).is_some());
        assert_eq!(
            P256Point::from_sec1_bytes(&cmp)
                .unwrap()
                .to_sec1_uncompressed()
                .unwrap(),
            unc
        );

        // (n - 1) * G + G == O
        let n_minus_1 = Scalar::from_limbs([N_MOD[0] - 1, N_MOD[1], N_MOD[2], N_MOD[3]]);
        let neg_g = g.scalar_mul(n_minus_1);
        assert!(neg_g.add(g).is_identity());
        assert!(P256Point::IDENTITY.add(g).to_sec1_uncompressed() == Some(unc));
        assert!(g.add(P256Point::IDENTITY).to_sec1_uncompressed() == Some(unc));
        assert!(g.add(g).to_sec1_uncompressed() == g.double().to_sec1_uncompressed());
    }

    #[test]
    fn rfc6979_a25_p256_sha256_vectors() {
        let sk = from_hex_32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let expected_ux =
            from_hex_32("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
        let expected_uy =
            from_hex_32("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");

        let pk = p256_public_key_from_secret(&sk).unwrap();
        assert_eq!(pk[0], 0x04);
        assert_eq!(&pk[1..33], &expected_ux);
        assert_eq!(&pk[33..65], &expected_uy);
        let pk_cmp = P256Point::from_sec1_bytes(&pk)
            .unwrap()
            .to_sec1_compressed()
            .unwrap();

        // Message "sample" (RFC 6979 A.2.5) — produces a high-S signature!
        let (k_sample, sig_sample) = p256_sign_deterministic(&sk, b"sample");
        assert_eq!(
            k_sample,
            from_hex_32("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60")
        );
        assert_eq!(
            &sig_sample[0..32],
            &from_hex_32("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
        );
        assert_eq!(
            &sig_sample[32..64],
            &from_hex_32("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
        );
        assert!(verify_raw(&pk, b"sample", &sig_sample));
        assert!(verify_raw(&pk_cmp, b"sample", &sig_sample));
        // High-S is rejected by verify_low_s, accepted after normalize_low_s.
        assert!(!verify_low_s(&pk, b"sample", &sig_sample));
        let sig_sample_low = normalize_low_s(&sig_sample).unwrap();
        assert_ne!(sig_sample, sig_sample_low);
        assert!(verify_low_s(&pk, b"sample", &sig_sample_low));
        assert!(verify_low_s(&pk_cmp, b"sample", &sig_sample_low));
        assert!(!verify_low_s(&pk, b"sample!", &sig_sample_low));

        // Message "test" (RFC 6979 A.2.5) — already low-S.
        let (_k_test, sig_test) = p256_sign_deterministic(&sk, b"test");
        assert_eq!(
            &sig_test[0..32],
            &from_hex_32("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367")
        );
        assert_eq!(
            &sig_test[32..64],
            &from_hex_32("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083")
        );
        assert!(verify_low_s(&pk, b"test", &sig_test));
        assert_eq!(normalize_low_s(&sig_test).unwrap(), sig_test);
    }

    #[test]
    fn rejects_invalid_points_and_scalars() {
        let mut g = P256Point::generator().to_sec1_uncompressed().unwrap();
        assert!(validate_public_key(&g));

        // Off-curve point.
        g[64] ^= 0x01;
        assert!(!validate_public_key(&g));

        // Non-canonical x == p.
        let mut non_canon = [0u8; 33];
        non_canon[0] = 0x02;
        non_canon[1..33].copy_from_slice(&limbs_to_be_bytes(P_MOD));
        assert!(!validate_public_key(&non_canon));

        // Wrong tag / length.
        assert!(!validate_public_key(&[]));
        assert!(!validate_public_key(&[0x00; 33]));
        assert!(!validate_public_key(&[0x04; 33]));
        assert!(!validate_public_key(&[0x02; 65]));

        // Zero r/s or r/s >= n.
        let mut sig = [0u8; 64];
        sig[31] = 1;
        sig[63] = 1;
        assert!(normalize_low_s(&sig).is_some());
        sig[31] = 0;
        assert!(normalize_low_s(&sig).is_none());
        sig[31] = 1;
        sig[32..64].copy_from_slice(&limbs_to_be_bytes(N_MOD));
        assert!(normalize_low_s(&sig).is_none());
    }

    #[test]
    fn strict_der_parsing() {
        // r = 0x80 (needs leading 0x00), s = 0x01
        let der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01];
        let raw = der_to_raw_rs(&der).unwrap();
        assert_eq!(raw[31], 0x80);
        assert_eq!(raw[63], 0x01);

        // Redundant leading zero before 0x7f -> rejected.
        assert!(der_to_raw_rs(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x7f, 0x02, 0x01, 0x01]).is_none());
        // Negative integer (high bit set without 0x00) -> rejected.
        assert!(der_to_raw_rs(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]).is_none());
        // Trailing byte -> rejected.
        assert!(
            der_to_raw_rs(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01, 0x00]).is_none()
        );
        // Wrong outer tag -> rejected.
        assert!(der_to_raw_rs(&[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]).is_none());
    }

    #[test]
    fn webauthn_p256_verification_and_challenge_binding() {
        let sk = from_hex_32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let pk = p256_public_key_from_secret(&sk).unwrap();

        let challenge = b"xcr-session-challenge-0123456789";
        let b64 = String::from_utf8(base64url_encode_nopad(challenge)).unwrap();
        let client_data_json = format!(
            "{{\"type\":\"webauthn.get\",\"origin\":\"https://xcr.example\",\"challenge\": \"{b64}\",\"crossOrigin\":false}}"
        );

        let mut auth_data = [0u8; 37];
        auth_data[..32].copy_from_slice(&sha256(b"xcr.example"));
        auth_data[32] = WEBAUTHN_FLAG_UP;
        auth_data[33..37].copy_from_slice(&42u32.to_be_bytes());

        let cdh = sha256(client_data_json.as_bytes());
        let mut signed = Vec::from(auth_data);
        signed.extend_from_slice(&cdh);
        let (_k, raw_sig) = p256_sign_deterministic(&sk, &signed);
        let low_sig = normalize_low_s(&raw_sig).unwrap();

        assert!(verify_webauthn_digest(&pk, &auth_data, &cdh, &low_sig));
        assert!(verify_webauthn_p256(
            &pk,
            &auth_data,
            client_data_json.as_bytes(),
            challenge,
            &low_sig
        ));

        // Missing UP bit rejected.
        let mut no_up = auth_data;
        no_up[32] = 0x00;
        assert!(!verify_webauthn_digest(&pk, &no_up, &cdh, &low_sig));

        // Truncated authenticatorData rejected.
        assert!(!verify_webauthn_digest(
            &pk,
            &auth_data[..36],
            &cdh,
            &low_sig
        ));

        // Wrong challenge rejected.
        assert!(!verify_webauthn_p256(
            &pk,
            &auth_data,
            client_data_json.as_bytes(),
            b"xcr-session-challenge-WRONG",
            &low_sig
        ));

        // Nested "challenge" object must NOT satisfy top-level challenge check.
        let nested = format!("{{\"nested\":{{\"challenge\":\"{b64}\"}}}}");
        assert!(!json_top_level_string_eq(
            nested.as_bytes(),
            b"challenge",
            b64.as_bytes()
        ));

        // Strict JSON scanning checks:
        assert!(json_top_level_string_eq(
            format!(" {{\"challenge\":\"{b64}\",\"n\":-0.25e+3,\"ok\":true,\"no\":null}} \n")
                .as_bytes(),
            b"challenge",
            b64.as_bytes()
        ));
        // Duplicate target key rejected:
        assert!(!json_top_level_string_eq(
            format!("{{\"challenge\":\"{b64}\",\"challenge\":\"other\"}}").as_bytes(),
            b"challenge",
            b64.as_bytes()
        ));
        assert!(!json_top_level_string_eq(
            format!("{{\"challenge\":\"{b64}\",\"challenge\":\"{b64}\"}}").as_bytes(),
            b"challenge",
            b64.as_bytes()
        ));
        // Trailing garbage or truncated object rejected:
        assert!(!json_top_level_string_eq(
            format!("{{\"challenge\":\"{b64}\"}}garbage").as_bytes(),
            b"challenge",
            b64.as_bytes()
        ));
        assert!(!json_top_level_string_eq(
            format!("{{\"challenge\":\"{b64}\"").as_bytes(),
            b"challenge",
            b64.as_bytes()
        ));
        assert!(!json_top_level_string_eq(
            format!("{{\"challenge\":\"{b64}\",\"x\":tru}}").as_bytes(),
            b"challenge",
            b64.as_bytes()
        ));
        // Invalid numbers / primitives / escapes / `\u` key smuggling rejected:
        for bad_json in [
            format!("{{\"challenge\":\"{b64}\",\"x\":01}}"),
            format!("{{\"challenge\":\"{b64}\",\"x\":1.}}"),
            format!("{{\"challenge\":\"{b64}\",\"x\":1e}}"),
            format!("{{\"challenge\":\"{b64}\",\"x\":NaN}}"),
            format!("{{\"challenge\":\"{b64}\",\"x\":\"\\q\"}}"),
            format!("{{\"challenge\":\"{b64}\",\"x\":\"\\u123g\"}}"),
            format!("{{\"challenge\":\"{b64}\",\"ch\\u0061llenge\":\"evil\"}}"),
        ] {
            assert!(
                !json_top_level_string_eq(bad_json.as_bytes(), b"challenge", b64.as_bytes()),
                "accepted invalid JSON: {bad_json}"
            );
        }

        // Strict W3C §7.2 verification:
        let rp_hash = sha256(b"xcr.example");
        let origin = b"https://xcr.example";
        assert!(verify_webauthn_p256_strict(
            &pk,
            &auth_data,
            client_data_json.as_bytes(),
            challenge,
            &rp_hash,
            origin,
            false,
            &low_sig
        ));
        // UV required when UV bit is absent -> rejected.
        assert!(!verify_webauthn_p256_strict(
            &pk,
            &auth_data,
            client_data_json.as_bytes(),
            challenge,
            &rp_hash,
            origin,
            true,
            &low_sig
        ));
        // Wrong RP ID hash -> rejected.
        assert!(!verify_webauthn_p256_strict(
            &pk,
            &auth_data,
            client_data_json.as_bytes(),
            challenge,
            &sha256(b"evil.example"),
            origin,
            false,
            &low_sig
        ));
        // Wrong origin -> rejected.
        assert!(!verify_webauthn_p256_strict(
            &pk,
            &auth_data,
            client_data_json.as_bytes(),
            challenge,
            &rp_hash,
            b"https://evil.example",
            false,
            &low_sig
        ));
        // With UV bit set and signed:
        let mut uv_auth = auth_data;
        uv_auth[32] |= WEBAUTHN_FLAG_UV;
        let mut uv_signed = Vec::from(uv_auth);
        uv_signed.extend_from_slice(&cdh);
        let (_, uv_raw) = p256_sign_deterministic(&sk, &uv_signed);
        let uv_low = normalize_low_s(&uv_raw).unwrap();
        assert!(verify_webauthn_p256_strict(
            &pk,
            &uv_auth,
            client_data_json.as_bytes(),
            challenge,
            &rp_hash,
            origin,
            true,
            &uv_low
        ));
        // Wrong `type` (`webauthn.create`) -> rejected even with valid signature.
        let create_json = format!(
            "{{\"type\":\"webauthn.create\",\"origin\":\"https://xcr.example\",\"challenge\":\"{b64}\"}}"
        );
        let mut c_signed = Vec::from(uv_auth);
        c_signed.extend_from_slice(&sha256(create_json.as_bytes()));
        let (_, c_raw) = p256_sign_deterministic(&sk, &c_signed);
        let c_low = normalize_low_s(&c_raw).unwrap();
        assert!(!verify_webauthn_p256_strict(
            &pk,
            &uv_auth,
            create_json.as_bytes(),
            challenge,
            &rp_hash,
            origin,
            true,
            &c_low
        ));
        // `crossOrigin: true` -> rejected even with valid signature; `crossOrigin: false` -> accepted.
        for (cross, expect_ok) in [("true", false), ("false", true)] {
            let x_json = format!(
                "{{\"type\":\"webauthn.get\",\"origin\":\"https://xcr.example\",\"challenge\":\"{b64}\",\"crossOrigin\":{cross}}}"
            );
            let mut x_signed = Vec::from(uv_auth);
            x_signed.extend_from_slice(&sha256(x_json.as_bytes()));
            let (_, x_raw) = p256_sign_deterministic(&sk, &x_signed);
            let x_low = normalize_low_s(&x_raw).unwrap();
            assert_eq!(
                verify_webauthn_p256_strict(
                    &pk,
                    &uv_auth,
                    x_json.as_bytes(),
                    challenge,
                    &rp_hash,
                    origin,
                    true,
                    &x_low
                ),
                expect_ok,
                "crossOrigin={cross}"
            );
        }
    }

    #[test]
    fn p256_deterministic_negative_and_edge_cases() {
        let sk = from_hex_32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let pk = p256_public_key_from_secret(&sk).unwrap();
        let (_k, high_s_sig) = p256_sign_deterministic(&sk, b"sample");
        let low_s_sig = normalize_low_s(&high_s_sig).unwrap();

        // 1. Identity point & off-curve points rejected everywhere:
        assert!(P256Point::IDENTITY.to_sec1_uncompressed().is_none());
        assert!(P256Point::IDENTITY.to_sec1_compressed().is_none());
        assert!(!validate_public_key(&[0x00]));
        let mut zero_uncompressed = [0u8; 65];
        zero_uncompressed[0] = 0x04;
        assert!(!validate_public_key(&zero_uncompressed));
        assert!(!verify_low_s(&zero_uncompressed, b"sample", &low_s_sig));
        assert!(!verify_raw(&[0x00], b"sample", &low_s_sig));

        let mut off_curve = pk;
        off_curve[32] ^= 0x01;
        assert!(!validate_public_key(&off_curve));
        assert!(!verify_low_s(&off_curve, b"sample", &low_s_sig));

        // Invalid secret scalars (0, n, n+1, all-0xff) rejected by key derivation:
        assert!(p256_public_key_from_secret(&[0u8; 32]).is_none());
        assert!(p256_public_key_from_secret(&limbs_to_be_bytes(N_MOD)).is_none());
        assert!(p256_public_key_from_secret(&[0xffu8; 32]).is_none());

        // 2. High-S rejected by `verify_low_s` and `verify_prehash_low_s`, accepted by `verify_raw`:
        assert!(verify_raw(&pk, b"sample", &high_s_sig));
        assert!(!verify_low_s(&pk, b"sample", &high_s_sig));
        let digest = sha256(b"sample");
        assert!(verify_prehash_raw(&pk, &digest, &high_s_sig));
        assert!(!verify_prehash_low_s(&pk, &digest, &high_s_sig));
        assert!(verify_prehash_low_s(&pk, &digest, &low_s_sig));

        // 3. Out-of-range (r, s): r=0, s=0, r=n, s=n rejected by verify_raw & verify_low_s:
        let n_bytes = limbs_to_be_bytes(N_MOD);
        let mut bad_sigs = Vec::new();
        for (slot, val) in [(0, [0u8; 32]), (32, [0u8; 32]), (0, n_bytes), (32, n_bytes)] {
            let mut s = low_s_sig;
            s[slot..slot + 32].copy_from_slice(&val);
            bad_sigs.push(s);
        }
        for bad in &bad_sigs {
            assert!(!verify_raw(&pk, b"sample", bad));
            assert!(!verify_low_s(&pk, b"sample", bad));
        }

        // 4. Exhaustive non-DER rejections:
        let bad_ders: &[&[u8]] = &[
            &[],
            // Long-form SEQUENCE length (0x81 0x06):
            &[0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            // Indefinite length (0x80):
            &[0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00],
            // Long-form INTEGER length (0x81 0x01):
            &[0x30, 0x07, 0x02, 0x81, 0x01, 0x01, 0x02, 0x01, 0x01],
            // Zero-length INTEGER:
            &[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01],
            // Single zero byte integer (0x02 0x01 0x00) rejected by parse_der_uint_32:
            &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01],
            // Wrong inner INTEGER tag (0x03 instead of 0x02):
            &[0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01],
            // 33-byte positive integer (0x00 + 33 bytes -> trimmed 33 > 32):
            &[
                0x30, 0x28, 0x02, 0x22, 0x00, 0x80, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0x02, 0x01, 0x01,
            ],
            // Truncated sequence:
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01],
        ];
        for der in bad_ders {
            assert!(
                der_to_raw_rs(der).is_none(),
                "non-DER input {der:02x?} must be rejected"
            );
        }
    }

    #[test]
    fn webauthn_rfc8259_slash_escaped_origins_match_cleanly() {
        let sk = from_hex_32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let pk = p256_public_key_from_secret(&sk).unwrap();
        let challenge = b"xcr-aud03-slash-escape-challenge";
        let b64 = String::from_utf8(base64url_encode_nopad(challenge)).unwrap();

        let cases = [
            (
                "xcr-credits.com",
                b"https://xcr-credits.com".as_slice(),
                r"https:\/\/xcr-credits.com",
            ),
            (
                "xcr-credits.com",
                b"https://xcr-credits.com".as_slice(),
                r"https:\u002f\u002Fxcr-credits.com",
            ),
            (
                "127.0.0.1",
                b"http://127.0.0.1:8080".as_slice(),
                r"http:\/\/127.0.0.1:8080",
            ),
        ];

        for (rp_id, expected_origin, escaped_origin) in cases {
            let rp_hash = sha256(rp_id.as_bytes());
            let mut auth_data = [0u8; 37];
            auth_data[..32].copy_from_slice(&rp_hash);
            auth_data[32] = WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV;
            auth_data[33..37].copy_from_slice(&7u32.to_be_bytes());

            let client_data_json = format!(
                "{{\"type\":\"webauthn.get\",\"origin\":\"{escaped_origin}\",\"challenge\":\"{b64}\",\"crossOrigin\":false}}"
            );
            let cdh = sha256(client_data_json.as_bytes());
            let mut signed = Vec::from(auth_data);
            signed.extend_from_slice(&cdh);
            let (_, raw_sig) = p256_sign_deterministic(&sk, &signed);
            let low_sig = normalize_low_s(&raw_sig).unwrap();

            assert!(
                verify_webauthn_p256_strict(
                    &pk,
                    &auth_data,
                    client_data_json.as_bytes(),
                    challenge,
                    &rp_hash,
                    expected_origin,
                    true,
                    &low_sig,
                ),
                "escaped origin {escaped_origin} must match {:?}",
                core::str::from_utf8(expected_origin)
            );
        }

        // Backslash and quote unescaping also work for string comparison.
        assert!(json_top_level_string_eq(
            br#"{"k":"a\\b\"c\/d\u002fe\u002Ff"}"#,
            b"k",
            br#"a\b"c/d/e/f"#,
        ));
        // Unsupported unicode escapes in target field remain rejected.
        assert!(!json_top_level_string_eq(
            br#"{"origin":"https:\u002f\u002fxcr-\u0063redits.com"}"#,
            b"origin",
            b"https://xcr-credits.com",
        ));
    }
}
