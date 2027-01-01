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

//! Zero-dependency, pure safe Rust two-layer **PVW + RNS-BFV Oblivious Message Retrieval (OMR)**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain OMR clues, parameters (`OmrParams::PRODUCTION`), and bucket
//!   recovery (no L1 consensus fork), but changing layouts breaks wallet-to-OMR-server interop.
//!
//! # Architecture
//!
//! 1. **Negacyclic NTT & RNS Arithmetic**: Operates in `R_q = Z_q[X] / (X^N + 1)` over 50-bit
//!    NTT-friendly primes `q_k ≡ 1 (mod 2^15)` using exact `u128` modular products, Cooley–Tukey /
//!    Gentleman–Sande negacyclic NTTs, and a fixed-width 512-bit unsigned integer (`BigU`) for
//!    exact Garner CRT reconstruction and `round(t * x / Q)` scaling (zero floating point, zero
//!    heap bigints).
//! 2. **RNS-BFV Homomorphic Encryption**: Scale-invariant BFV with ternary secrets, centered
//!    binomial noise, exact HPS/BEHZ base-extended multiplication (`round(t/Q * (c * d))` via
//!    auxiliary 50-bit NTT primes with `P > N * Q / 2`), and single-prime hybrid `Q * p_0`
//!    RNS-CRT key-switching (relinearization and negacyclic Galois automorphisms).
//!    Uses **constant-term scalar encoding** (`m` placed in coefficient 0, all other plaintext
//!    coefficients 0), so any prime plaintext modulus `t >= 17` works without requiring
//!    `t ≡ 1 (mod 2N)` and scalar homomorphic products are preserved under `mul_ct`.
//! 3. **Key-Private PVW Clue & Paterson–Stockmeyer Range Indicator**: Senders attach a compact
//!    PVW ciphertext `(a, b) mod t` sampled with a sparse ternary weight-`w` vector `r`. The
//!    recipient's [`DetectionKey`] packs each PVW secret lane into a single BFV polynomial
//!    ciphertext plus `log2(N)` Galois trace keys; an untrusted server evaluates the PVW inner
//!    product in 1 `mul_plain` + `log2(N)` depth-0 Galois trace steps, applies the exact even
//!    Lagrange range-indicator polynomial `P(x) ∈ F_t[x]` (`P(x) = 1` iff `|x| <= r_max`, `0`
//!    otherwise) via depth-optimal recursive Paterson–Stockmeyer in `y = x^2`, then combines all
//!    `ell` lanes in a balanced product tree.
//! 4. **Oblivious Digest Compression & Recipient Recovery**: The server accumulates encrypted
//!    indicators, two-digit base-`t` indices `(i % t, i / t)`, quadratic check `((i + 1) mod t)^2`,
//!    and hybrid post-quantum (`X25519 + ML-KEM-768`) index-bound integrity-tagged payloads packed
//!    as polynomial coefficients into `C = max(4, 3 * k_max)` sparse buckets seeded by SHAKE128.
//!    The recipient decrypts only the `C` buckets, peels singletons, resolves small 2-core cycles
//!    with bounded backtracking plus **Gaussian elimination over `F_t`**, verifies 64-bit domain-
//!    separated hybrid PQ payload+index tags in constant time, and returns sorted `(index, payload)`
//!    pairs.
//!
//! # Security Parameters
//!
//! - [`OmrParams::PRODUCTION`]: `t = 257`, `N = 16384`, 7-limb 50-bit RNS (`log2 Q ≈ 350`,
//!   `log2(Q * p_0) ≈ 400 <= 411`), ternary BFV secret, `eta = 2` (>=128-bit post-quantum RLWE
//!   security). PVW `n = 512, m = 512, ell = 8, r_max = 28, pvw_r_weight = 48` (276.5-bit sparse
//!   ternary entropy, false-negative rate `≈ 1.5e-8 << 10^-6`, false-positive rate
//!   `(57/257)^8 ≈ 5.87e-6`, multiplicative depth `8 + 3 = 11`).
//! - [`OmrParams::PRODUCTION_LOW_FP`]: Same 7-limb RNS with `ell = 12` (depth `12`, FN rate
//!   `≈ 2.3e-8`, FP rate `≈ 1.42e-8`).
//! - [`OmrParams::TEST_FAST`]: **Toy parameters for unit testing only — NOT secure.**

#![forbid(unsafe_code)]

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::keccak::{Shake128, Shake256, ShakeReader};
use crate::ml_kem::{ML_KEM_768, PreparedMlKemDecapsKey};
use crate::os_random::os_random_32;
use crate::x25519::{is_canonical_high_order_x25519_point, x25519, x25519_basepoint};
use crate::zeroize::{zeroize_bytes, zeroize_slice};

/// Domain separator for expanding the PVW public matrix `A` from a 32-byte seed.
pub const DOMAIN_OMR_PK: &str = "XCR.OMR.PK.V1";
/// Domain separator for fingerprinting a serialized [`PvwClueKey`].
pub const DOMAIN_OMR_PK_ID: &str = "XCR.OMR.PK_ID.V1";
/// Domain separator for hybrid post-quantum (`X25519 + ML-KEM-768`) index-bound payload integrity
/// tags.
pub const DOMAIN_OMR_TAG: &str = "XCR.OMR.TAG.V3";
/// Domain separator for expanding the sparse recovery matrix `H`.
pub const DOMAIN_OMR_MATRIX: &str = "XCR.OMR.MATRIX.V1";
/// Domain separator for deterministic SHAKE256 PRG expansion during keygen/encryption.
pub const DOMAIN_OMR_PRG: &str = "XCR.OMR.PRG.V1";
/// Domain separator for deterministic SHAKE256 PRG expansion of uniform `a` polynomials inside
/// PRG-compressed [`DetectionKey`] wire frames (`XOMRK2`).
pub const DOMAIN_OMR_PRG_KEY_EXPAND: &str = "XCR.OMR.PRG_KEY_EXPAND.V1";

/// Wire magic header for PRG-seeded compressed [`DetectionKey`] encodings (`XOMRK2`).
pub const OMR_COMPRESSED_DK_MAGIC: [u8; 6] = *b"XOMRK2";
/// Maximum wire chunk size (`512 KiB`) for streaming large OMR detection keys and digests.
pub const OMR_WIRE_CHUNK_BYTES: usize = 524_288;
/// Maximum serialized byte length accepted for a PRG-compressed [`DetectionKey`] (`128 MiB`,
/// covering 7-limb `PRODUCTION` ~112.9 MiB and `PRODUCTION_LOW_FP` ~116.4 MiB with headroom).
pub const MAX_OMR_COMPRESSED_DK_BYTES: usize = 128 * 1024 * 1024;
/// Maximum serialized byte length accepted for a chunked [`OmrDigest`] (`16 MiB`).
pub const MAX_OMR_DIGEST_CHUNKED_BYTES: usize = 16 * 1024 * 1024;

/// Length in bytes of the ephemeral X25519 public key accompanying each secret-keyed OMR tag.
pub const OMR_TAG_EPHEMERAL_PK_BYTES: usize = 32;
/// Length in bytes of the recipient's static ML-KEM-768 encapsulation key in [`PvwClueKey`].
pub const OMR_TAG_KEM_EK_BYTES: usize = ML_KEM_768.encapsulation_key_bytes;
/// Length in bytes of the sender's per-item ML-KEM-768 ciphertext in [`OmrPayloadTag`].
pub const OMR_TAG_KEM_CT_BYTES: usize = ML_KEM_768.ciphertext_bytes;
/// Length in bytes of the truncated domain-separated payload integrity MAC (64 bits).
pub const OMR_TAG_BYTES: usize = 8;
/// Total per-item authentication trailer length carried inside compressed digest payloads
/// (`ephemeral_pk (32) || kem_ct (1088) || mac (8)`).
pub const OMR_AUTH_BYTES: usize = OMR_TAG_EPHEMERAL_PK_BYTES + OMR_TAG_KEM_CT_BYTES + OMR_TAG_BYTES;

/// Maximum supported BFV ring degree (`2^14 = 16384`).
pub const MAX_BFV_N: usize = 16_384;
/// Maximum number of primary 50-bit RNS limbs in `Q`.
pub const MAX_RNS_LIMBS: usize = 7;
/// Maximum payload byte length accepted during serialization/deserialization.
pub const MAX_PAYLOAD_BYTES: usize = 4096;
/// Maximum `k_max` accepted during serialization/deserialization.
pub const MAX_K_MAX: usize = 1024;
/// Maximum batch size accepted by `detect_and_compress`.
pub const MAX_BATCH_LEN: usize = 65_536;

/// Verified 50-bit NTT-friendly primes `q_k ≡ 1 (mod 2^15)` supporting all `N <= 16384`.
pub const CANONICAL_MODULI_50: [u64; 7] = [
    1_125_899_908_022_273,
    1_125_899_908_612_097,
    1_125_899_909_038_081,
    1_125_899_909_398_529,
    1_125_899_910_316_033,
    1_125_899_911_168_001,
    1_125_899_911_200_769,
];

const WIRE_MAGIC: [u8; 4] = *b"XOMR";
const WIRE_VERSION: u8 = 3;
const TAG_CLUE_KEY: u8 = 1;
const TAG_DETECTION_KEY: u8 = 2;
const TAG_CLUE: u8 = 3;
const TAG_DIGEST: u8 = 4;

/// Maximum backtracking guesses when resolving a stalled 2-core during recovery.
const MAX_BACKTRACK_GUESSES: usize = 2048;

/// Errors returned by OMR key generation, clue creation, detection, recovery, or decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OmrError {
    /// Invalid or unsupported parameter set.
    InvalidParams(&'static str),
    /// Input dimensions do not match the configured parameters or each other.
    DimensionMismatch(&'static str),
    /// Batch size is invalid (empty, exceeds `t^2 - 1`, or exceeds `MAX_BATCH_LEN`).
    InvalidBatchLen,
    /// `k_max` must be in `1..=MAX_K_MAX`.
    InvalidKMax,
    /// Malformed, truncated, oversized, or non-canonical serialized encoding.
    InvalidEncoding(&'static str),
    /// Digest could not be decoded into a consistent set of matching indices (e.g., corrupted
    /// buckets or `k > k_max`).
    RecoveryFailed(&'static str),
    /// Internal arithmetic invariant failed.
    Arithmetic(&'static str),
}

impl fmt::Display for OmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams(msg) => write!(f, "invalid OMR parameters: {msg}"),
            Self::DimensionMismatch(msg) => write!(f, "OMR dimension mismatch: {msg}"),
            Self::InvalidBatchLen => write!(f, "invalid OMR batch length"),
            Self::InvalidKMax => write!(f, "invalid OMR k_max"),
            Self::InvalidEncoding(msg) => write!(f, "invalid OMR encoding: {msg}"),
            Self::RecoveryFailed(msg) => write!(f, "OMR recovery failed: {msg}"),
            Self::Arithmetic(msg) => write!(f, "OMR arithmetic error: {msg}"),
        }
    }
}

impl core::error::Error for OmrError {}

// ============================================================================================== //
// 1. Modular Arithmetic, Fixed-Width 384-Bit Integer, Garner CRT, and Negacyclic NTT             //
// ============================================================================================== //

#[inline]
fn add_mod(a: u64, b: u64, q: u64) -> u64 {
    let s = a + b;
    if s >= q { s - q } else { s }
}

#[inline]
fn sub_mod(a: u64, b: u64, q: u64) -> u64 {
    if a >= b { a - b } else { a + q - b }
}

#[inline]
fn neg_mod(a: u64, q: u64) -> u64 {
    if a == 0 { 0 } else { q - a }
}

#[inline]
fn mul_mod(a: u64, b: u64, q: u64) -> u64 {
    ((a as u128 * b as u128) % q as u128) as u64
}

fn pow_mod(mut base: u64, mut exp: u64, q: u64) -> u64 {
    if q == 1 {
        return 0;
    }
    let mut acc = 1u64;
    base %= q;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mul_mod(acc, base, q);
        }
        base = mul_mod(base, base, q);
        exp >>= 1;
    }
    acc
}

/// Modular inverse for prime modulus `q` via Fermat's little theorem.
fn mod_inv_prime(a: u64, q: u64) -> u64 {
    debug_assert!(!a.is_multiple_of(q));
    pow_mod(a, q - 2, q)
}

/// Deterministic Miller–Rabin primality test valid for all `u64` (Sinclair 2011 bases).
fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    const SMALL: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for &p in &SMALL {
        if n == p {
            return true;
        }
        if n.is_multiple_of(p) {
            return false;
        }
    }
    let d_full = n - 1;
    let s = d_full.trailing_zeros();
    let d = d_full >> s;
    const BASES: [u64; 7] = [2, 325, 9375, 28_178, 450_775, 9_780_504, 1_795_265_022];
    'witness: for &a_raw in &BASES {
        let a = a_raw % n;
        if a == 0 {
            continue;
        }
        let mut x = pow_mod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 1..s {
            x = mul_mod(x, x, n);
            if x == n - 1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Finds a primitive `2n`-th root of unity modulo prime `q` (where `2n | q - 1` and `n` is a
/// power of two).
fn find_primitive_2n_root(n: usize, q: u64) -> Result<u64, OmrError> {
    let two_n = (n as u64)
        .checked_mul(2)
        .ok_or(OmrError::InvalidParams("ring degree overflow"))?;
    if !(q - 1).is_multiple_of(two_n) {
        return Err(OmrError::InvalidParams("modulus is not 1 mod 2N"));
    }
    let exp = (q - 1) / two_n;
    for g in 2..q {
        let psi = pow_mod(g, exp, q);
        if pow_mod(psi, n as u64, q) == q - 1 {
            return Ok(psi);
        }
    }
    Err(OmrError::Arithmetic("failed to find primitive 2N-th root"))
}

/// Fixed-width 512-bit unsigned integer (8 little-endian `u64` limbs).
///
/// Sufficient for 7 primary 50-bit primes (`Q ≈ 2^350`), 8 auxiliary 50-bit primes (`P ≈ 2^400`),
/// and `2 * t` rounding headroom without overflow.
const BIG_LIMBS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BigU([u64; BIG_LIMBS]);

impl Ord for BigU {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..BIG_LIMBS).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for BigU {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl BigU {
    const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0, 0, 0, 0, 0])
    }

    fn add(&self, rhs: &Self) -> Self {
        let mut out = [0u64; BIG_LIMBS];
        let mut carry = 0u128;
        for (o, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(rhs.0.iter())) {
            let s = a as u128 + b as u128 + carry;
            *o = s as u64;
            carry = s >> 64;
        }
        debug_assert_eq!(carry, 0, "BigU::add overflow");
        Self(out)
    }

    fn sub(&self, rhs: &Self) -> Self {
        let mut out = [0u64; BIG_LIMBS];
        let mut borrow = 0u128;
        for (o, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(rhs.0.iter())) {
            let sub = b as u128 + borrow;
            if (a as u128) >= sub {
                *o = (a as u128 - sub) as u64;
                borrow = 0;
            } else {
                *o = ((1u128 << 64) + a as u128 - sub) as u64;
                borrow = 1;
            }
        }
        debug_assert_eq!(borrow, 0, "BigU::sub underflow");
        Self(out)
    }

    fn mul_u64(&self, rhs: u64) -> Self {
        let mut out = [0u64; BIG_LIMBS];
        let mut carry = 0u128;
        let r = rhs as u128;
        for (o, &a) in out.iter_mut().zip(self.0.iter()) {
            let p = a as u128 * r + carry;
            *o = p as u64;
            carry = p >> 64;
        }
        debug_assert_eq!(carry, 0, "BigU::mul_u64 overflow");
        Self(out)
    }

    fn add_mul_u64(&mut self, rhs: &Self, k: u64) {
        let mut carry = 0u128;
        let ku = k as u128;
        for (a, &b) in self.0.iter_mut().zip(rhs.0.iter()) {
            let s = *a as u128 + b as u128 * ku + carry;
            *a = s as u64;
            carry = s >> 64;
        }
        debug_assert_eq!(carry, 0, "BigU::add_mul_u64 overflow");
    }

    fn div_rem_u64(&self, d: u64) -> (Self, u64) {
        let mut q = [0u64; BIG_LIMBS];
        let mut rem = 0u128;
        let du = d as u128;
        for i in (0..BIG_LIMBS).rev() {
            let cur = (rem << 64) | self.0[i] as u128;
            q[i] = (cur / du) as u64;
            rem = cur % du;
        }
        (Self(q), rem as u64)
    }

    #[inline]
    fn rem_u64(&self, d: u64) -> u64 {
        let mut rem = 0u128;
        let du = d as u128;
        for i in (0..BIG_LIMBS).rev() {
            rem = ((rem << 64) | self.0[i] as u128) % du;
        }
        rem as u64
    }

    fn bit_len(&self) -> u32 {
        for i in (0..BIG_LIMBS).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    fn shl(&self, bits: u32) -> Self {
        let mut out = [0u64; BIG_LIMBS];
        let word_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        for (i, &limb) in self.0.iter().enumerate() {
            let dst = i + word_shift;
            if dst < BIG_LIMBS {
                out[dst] |= limb << bit_shift;
                if bit_shift != 0 && dst + 1 < BIG_LIMBS {
                    out[dst + 1] |= limb >> (64 - bit_shift);
                }
            }
        }
        Self(out)
    }

    fn shr1(&mut self) {
        let mut carry = 0u64;
        for i in (0..BIG_LIMBS).rev() {
            let next_carry = self.0[i] << 63;
            self.0[i] = (self.0[i] >> 1) | carry;
            carry = next_carry;
        }
    }

    /// Computes `floor(self / divisor)` assuming the quotient fits in `u64`.
    fn div_small(&self, divisor: &Self) -> u64 {
        if self < divisor {
            return 0;
        }
        let mut shift = self.bit_len() - divisor.bit_len();
        debug_assert!(shift < 64);
        let mut rem = *self;
        let mut d = divisor.shl(shift);
        let mut q = 0u64;
        loop {
            if rem >= d {
                rem = rem.sub(&d);
                q |= 1u64 << shift;
            }
            if shift == 0 {
                break;
            }
            d.shr1();
            shift -= 1;
        }
        q
    }
}

/// Computes `round(t * u / modulus) = floor((2 * t * u + modulus) / (2 * modulus))`.
#[inline]
fn round_mul_div(u: &BigU, t: u64, modulus: &BigU) -> u64 {
    let num = u.mul_u64(t).shl(1).add(modulus);
    let den = modulus.shl(1);
    num.div_small(&den)
}

/// Precomputed Garner CRT context for up to 8 pairwise-coprime 50-bit primes.
#[derive(Clone, Debug)]
struct CrtBasis {
    moduli: Vec<u64>,
    inv_prod: Vec<u64>,
    prefix: Vec<BigU>,
    product: BigU,
    half_product: BigU,
}

impl CrtBasis {
    fn new(moduli: &[u64]) -> Self {
        let mut inv_prod = Vec::with_capacity(moduli.len());
        let mut prefix = Vec::with_capacity(moduli.len());
        let mut prod = BigU::from_u64(1);
        for &m in moduli {
            let p_mod = prod.rem_u64(m);
            inv_prod.push(mod_inv_prime(p_mod, m));
            prefix.push(prod);
            prod = prod.mul_u64(m);
        }
        let mut half = prod;
        half.shr1();
        Self {
            moduli: moduli.to_vec(),
            inv_prod,
            prefix,
            product: prod,
            half_product: half,
        }
    }

    /// Reconstructs the unique integer `u ∈ [0, product)` from its residues (one per modulus).
    fn reconstruct(&self, residues: &[u64]) -> BigU {
        let mut acc = BigU::from_u64(residues[0]);
        for i in 1..self.moduli.len() {
            let m = self.moduli[i];
            let acc_mod = acc.rem_u64(m);
            let diff = sub_mod(residues[i], acc_mod, m);
            let coeff = mul_mod(diff, self.inv_prod[i], m);
            acc.add_mul_u64(&self.prefix[i], coeff);
        }
        acc
    }

    /// Reconstructs the signed centered representative `(magnitude, is_negative)` in
    /// `[-(product - 1)/2, (product - 1)/2]`.
    fn reconstruct_centered(&self, residues: &[u64]) -> (BigU, bool) {
        let u = self.reconstruct(residues);
        if u > self.half_product {
            (self.product.sub(&u), true)
        } else {
            (u, false)
        }
    }
}

/// Reduces a signed `(magnitude, is_negative)` integer modulo `q`.
#[inline]
fn signed_big_rem(mag: &BigU, neg: bool, q: u64) -> u64 {
    let r = mag.rem_u64(q);
    if neg && r != 0 { q - r } else { r }
}

/// Precomputed negacyclic NTT tables for `Z_q[X] / (X^N + 1)`.
#[derive(Clone, Debug)]
struct NttTable {
    q: u64,
    n: usize,
    n_inv: u64,
    psi_rev: Vec<u64>,
    psi_inv_rev: Vec<u64>,
}

fn bit_reverse(mut x: usize, bits: u32) -> usize {
    let mut r = 0usize;
    for _ in 0..bits {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    r
}

impl NttTable {
    fn new(n: usize, q: u64) -> Result<Self, OmrError> {
        let psi = find_primitive_2n_root(n, q)?;
        let psi_inv = mod_inv_prime(psi, q);
        let n_inv = mod_inv_prime(n as u64, q);
        let log_n = n.trailing_zeros();

        let mut psi_pows = vec![1u64; n];
        let mut psi_inv_pows = vec![1u64; n];
        for i in 1..n {
            psi_pows[i] = mul_mod(psi_pows[i - 1], psi, q);
            psi_inv_pows[i] = mul_mod(psi_inv_pows[i - 1], psi_inv, q);
        }

        let mut psi_rev = vec![0u64; n];
        let mut psi_inv_rev = vec![0u64; n];
        for i in 0..n {
            let br = bit_reverse(i, log_n);
            psi_rev[i] = psi_pows[br];
            psi_inv_rev[i] = psi_inv_pows[br];
        }

        Ok(Self {
            q,
            n,
            n_inv,
            psi_rev,
            psi_inv_rev,
        })
    }

    /// In-place forward negacyclic NTT (Cooley–Tukey, standard -> bit-reversed order).
    fn forward(&self, a: &mut [u64]) {
        let n = self.n;
        let q = self.q;
        debug_assert_eq!(a.len(), n);
        let mut len = n >> 1;
        while len >= 1 {
            let step = len << 1;
            let mut k = n / step;
            let mut start = 0;
            while start < n {
                let zeta = self.psi_rev[k];
                k += 1;
                for j in start..start + len {
                    let t = mul_mod(zeta, a[j + len], q);
                    let u = a[j];
                    a[j + len] = sub_mod(u, t, q);
                    a[j] = add_mod(u, t, q);
                }
                start += step;
            }
            len >>= 1;
        }
    }

    /// In-place inverse negacyclic NTT (Gentleman–Sande, bit-reversed -> standard order).
    fn inverse(&self, a: &mut [u64]) {
        let n = self.n;
        let q = self.q;
        debug_assert_eq!(a.len(), n);
        let mut len = 1usize;
        while len < n {
            let step = len << 1;
            let mut k = n / step;
            let mut start = 0;
            while start < n {
                let zeta = self.psi_inv_rev[k];
                k += 1;
                for j in start..start + len {
                    let u = a[j];
                    let v = a[j + len];
                    a[j] = add_mod(u, v, q);
                    a[j + len] = mul_mod(sub_mod(u, v, q), zeta, q);
                }
                start += step;
            }
            len <<= 1;
        }
        for x in a.iter_mut() {
            *x = mul_mod(*x, self.n_inv, q);
        }
    }
}

/// Computes `ceil(log2(v))` exactly for any `u64` (`0` for `v <= 1`).
#[inline]
const fn ceil_log2_u64(v: u64) -> u32 {
    if v <= 1 {
        0
    } else {
        64 - (v - 1).leading_zeros()
    }
}

/// Finds `count` distinct 50-bit primes `p ≡ 1 (mod step)` not in `exclude`.
fn find_auxiliary_primes(exclude: &[u64], count: usize, step: u64) -> Result<Vec<u64>, OmrError> {
    let mut out = Vec::with_capacity(count);
    let max_excl = exclude.iter().copied().max().unwrap_or(1u64 << 50);
    let base = max_excl.max(1u64 << 50);
    // Align to first candidate strictly above `base` with `cand ≡ 1 (mod step)`.
    let rem = (base - 1) % step;
    let mut cand = base - rem + step;
    while out.len() < count {
        if cand >= (1u64 << 52) {
            return Err(OmrError::Arithmetic("exhausted auxiliary prime search"));
        }
        if !exclude.contains(&cand) && is_prime_u64(cand) {
            out.push(cand);
        }
        cand += step;
    }
    Ok(out)
}

/// Flat RNS polynomial stored in coefficient domain (`num_limbs * n` entries).
#[derive(Clone, Debug, PartialEq, Eq)]
struct RnsPoly {
    n: usize,
    num_limbs: usize,
    /// Limb `k` occupies `data[k * n .. (k + 1) * n]`.
    data: Vec<u64>,
}

impl RnsPoly {
    fn zero(n: usize, num_limbs: usize) -> Self {
        Self {
            n,
            num_limbs,
            data: vec![0u64; n * num_limbs],
        }
    }

    #[inline]
    fn matches_dims(&self, n: usize, num_limbs: usize) -> bool {
        self.n == n && self.num_limbs == num_limbs && self.data.len() == n.saturating_mul(num_limbs)
    }

    #[inline]
    fn limb(&self, k: usize) -> &[u64] {
        &self.data[k * self.n..(k + 1) * self.n]
    }

    #[inline]
    fn limb_mut(&mut self, k: usize) -> &mut [u64] {
        &mut self.data[k * self.n..(k + 1) * self.n]
    }

    fn from_small_signed(coeffs: &[i8], moduli: &[u64]) -> Self {
        let n = coeffs.len();
        let mut p = Self::zero(n, moduli.len());
        for (k, &q) in moduli.iter().enumerate() {
            let dst = p.limb_mut(k);
            for (d, &c) in dst.iter_mut().zip(coeffs.iter()) {
                *d = if c >= 0 {
                    c as u64
                } else {
                    q - (-(c as i64)) as u64
                };
            }
        }
        p
    }

    fn add(&self, rhs: &Self, moduli: &[u64]) -> Self {
        let mut out = Self::zero(self.n, self.num_limbs);
        for (k, &q) in moduli.iter().enumerate() {
            for ((o, &a), &b) in out
                .limb_mut(k)
                .iter_mut()
                .zip(self.limb(k))
                .zip(rhs.limb(k))
            {
                *o = add_mod(a, b, q);
            }
        }
        out
    }

    fn sub(&self, rhs: &Self, moduli: &[u64]) -> Self {
        let mut out = Self::zero(self.n, self.num_limbs);
        for (k, &q) in moduli.iter().enumerate() {
            for ((o, &a), &b) in out
                .limb_mut(k)
                .iter_mut()
                .zip(self.limb(k))
                .zip(rhs.limb(k))
            {
                *o = sub_mod(a, b, q);
            }
        }
        out
    }

    fn neg(&self, moduli: &[u64]) -> Self {
        let mut out = Self::zero(self.n, self.num_limbs);
        for (k, &q) in moduli.iter().enumerate() {
            for (o, &a) in out.limb_mut(k).iter_mut().zip(self.limb(k)) {
                *o = neg_mod(a, q);
            }
        }
        out
    }

    fn scale_signed(&self, s: i64, moduli: &[u64]) -> Self {
        let mut out = Self::zero(self.n, self.num_limbs);
        for (k, &q) in moduli.iter().enumerate() {
            let factor = if s >= 0 {
                (s as u64) % q
            } else {
                neg_mod(((-s) as u64) % q, q)
            };
            for (o, &a) in out.limb_mut(k).iter_mut().zip(self.limb(k)) {
                *o = mul_mod(a, factor, q);
            }
        }
        out
    }

    fn add_assign(&mut self, rhs: &Self, moduli: &[u64]) {
        for (k, &q) in moduli.iter().enumerate() {
            for (o, &b) in self.limb_mut(k).iter_mut().zip(rhs.limb(k)) {
                *o = add_mod(*o, b, q);
            }
        }
    }

    fn forward_ntt(&mut self, tables: &[NttTable]) {
        for (k, tbl) in tables.iter().enumerate() {
            tbl.forward(self.limb_mut(k));
        }
    }

    fn inverse_ntt(&mut self, tables: &[NttTable]) {
        for (k, tbl) in tables.iter().enumerate() {
            tbl.inverse(self.limb_mut(k));
        }
    }

    /// Multiplies two polynomials in coefficient domain modulo `Q`.
    fn mul_coeff(&self, rhs: &Self, tables: &[NttTable]) -> Self {
        let mut b = rhs.clone();
        b.forward_ntt(tables);
        self.mul_coeff_rhs_ntt(&b, tables)
    }

    /// Multiplies `self` (in coefficient domain) by `rhs_ntt` (already in forward NTT form).
    fn mul_coeff_rhs_ntt(&self, rhs_ntt: &Self, tables: &[NttTable]) -> Self {
        let mut a = self.clone();
        a.forward_ntt(tables);
        for (k, tbl) in tables.iter().enumerate() {
            let q = tbl.q;
            for (x, &y) in a.limb_mut(k).iter_mut().zip(rhs_ntt.limb(k)) {
                *x = mul_mod(*x, y, q);
            }
            tbl.inverse(a.limb_mut(k));
        }
        a
    }
}

// ============================================================================================== //
// 2. Deterministic PRG & Noise Samplers                                                          //
// ============================================================================================== //

fn prg_reader(tag: &[u8], seed: &[u8; 32]) -> ShakeReader {
    let mut xof = Shake256::new();
    xof.update(DOMAIN_OMR_PRG.as_bytes());
    xof.update(&[0u8]);
    xof.update(tag);
    xof.update(&[0u8]);
    xof.update(seed);
    xof.finalize_xof()
}

fn prg_key_expand_reader(
    a_seed: &[u8; 32],
    params: &OmrParams,
    component: &[u8],
    index_a: u32,
    index_b: u32,
) -> ShakeReader {
    let mut xof = Shake256::new();
    xof.update(DOMAIN_OMR_PRG_KEY_EXPAND.as_bytes());
    xof.update(&[0u8]);
    xof.update(component);
    xof.update(&[0u8]);
    xof.update(a_seed);
    xof.update(&(params.bfv.n as u32).to_le_bytes());
    xof.update(&params.bfv.t.to_le_bytes());
    xof.update(&(params.bfv.moduli.len() as u8).to_le_bytes());
    for &q in params.bfv.moduli {
        xof.update(&q.to_le_bytes());
    }
    xof.update(&index_a.to_le_bytes());
    xof.update(&index_b.to_le_bytes());
    xof.finalize_xof()
}

fn expand_pk_a(a_seed: &[u8; 32], params: &OmrParams) -> RnsPoly {
    let mut r = prg_key_expand_reader(a_seed, params, b"PK_A", 0, 0);
    sample_uniform_rns(&mut r, params.bfv.n, params.bfv.moduli)
}

fn expand_rlk_a(a_seed: &[u8; 32], params: &OmrParams, ext_moduli: &[u64], k: usize) -> RnsPoly {
    let mut r = prg_key_expand_reader(a_seed, params, b"RLK_A", k as u32, 0);
    sample_uniform_rns(&mut r, params.bfv.n, ext_moduli)
}

fn expand_galois_a(
    a_seed: &[u8; 32],
    params: &OmrParams,
    ext_moduli: &[u64],
    step: u32,
    k: usize,
) -> RnsPoly {
    let mut r = prg_key_expand_reader(a_seed, params, b"GALOIS_A", step, k as u32);
    sample_uniform_rns(&mut r, params.bfv.n, ext_moduli)
}

fn expand_dk_c1(a_seed: &[u8; 32], params: &OmrParams, idx: usize) -> RnsPoly {
    let mut r = prg_key_expand_reader(a_seed, params, b"DK_C1", idx as u32, 0);
    sample_uniform_rns(&mut r, params.bfv.n, params.bfv.moduli)
}

fn sample_uniform_u64(reader: &mut ShakeReader, modulus: u64) -> u64 {
    let bits = 64 - (modulus - 1).leading_zeros();
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let nbytes = bits.div_ceil(8) as usize;
    loop {
        let mut buf = [0u8; 8];
        reader.squeeze(&mut buf[..nbytes]);
        let v = u64::from_le_bytes(buf) & mask;
        if v < modulus {
            return v;
        }
    }
}

fn sample_uniform_rns(reader: &mut ShakeReader, n: usize, moduli: &[u64]) -> RnsPoly {
    let mut p = RnsPoly::zero(n, moduli.len());
    for (k, &q) in moduli.iter().enumerate() {
        for x in p.limb_mut(k).iter_mut() {
            *x = sample_uniform_u64(reader, q);
        }
    }
    p
}

/// Samples a centered binomial value in `[-eta, eta]` (`eta <= 8`).
fn sample_cbd(reader: &mut ShakeReader, eta: u8) -> i8 {
    if eta == 0 {
        return 0;
    }
    let mask = (1u16 << eta) - 1;
    let mut buf = [0u8; 2];
    if eta <= 4 {
        reader.squeeze(&mut buf[..1]);
        let b = buf[0] as u16;
        let a = (b & mask).count_ones() as i8;
        let c = ((b >> eta) & mask).count_ones() as i8;
        a - c
    } else {
        reader.squeeze(&mut buf);
        let a = (buf[0] as u16 & mask).count_ones() as i8;
        let c = (buf[1] as u16 & mask).count_ones() as i8;
        a - c
    }
}

/// Samples a uniform ternary value in `{-1, 0, 1}`.
fn sample_ternary(reader: &mut ShakeReader) -> i8 {
    let mut b = [0u8; 1];
    loop {
        reader.squeeze(&mut b);
        for shift in (0..8).step_by(2) {
            match (b[0] >> shift) & 0b11 {
                0 => return -1,
                1 => return 0,
                2 => return 1,
                _ => continue,
            }
        }
    }
}

fn sample_ternary_vec(reader: &mut ShakeReader, len: usize) -> Vec<i8> {
    (0..len).map(|_| sample_ternary(reader)).collect()
}

/// Samples a uniformly random sparse ternary vector `r ∈ {-1, 0, 1}^len` of exact Hamming weight
/// `weight` (`1 <= weight <= len`) via partial Fisher–Yates selection and independent random signs.
fn sample_sparse_ternary_vec(reader: &mut ShakeReader, len: usize, weight: usize) -> Vec<i8> {
    debug_assert!(weight > 0 && weight <= len);
    let mut indices: Vec<usize> = (0..len).collect();
    for i in 0..weight {
        let j = i + sample_uniform_u64(reader, (len - i) as u64) as usize;
        indices.swap(i, j);
    }
    let mut out = vec![0i8; len];
    let mut sign_byte = [0u8; 1];
    for (k, &idx) in indices[..weight].iter().enumerate() {
        let bit = k & 7;
        if bit == 0 {
            reader.squeeze(&mut sign_byte);
        }
        out[idx] = if (sign_byte[0] >> bit) & 1 == 0 {
            1
        } else {
            -1
        };
    }
    zeroize_bytes(&mut sign_byte);
    out
}

fn sample_cbd_vec(reader: &mut ShakeReader, len: usize, eta: u8) -> Vec<i8> {
    (0..len).map(|_| sample_cbd(reader, eta)).collect()
}

// ============================================================================================== //
// 3. RNS-BFV Homomorphic Encryption                                                              //
// ============================================================================================== //

/// Parameters for the RNS-BFV homomorphic encryption layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BfvParams {
    /// Power-of-two ring degree `N` (`2 <= N <= MAX_BFV_N`).
    pub n: usize,
    /// Prime plaintext modulus `t >= 17`.
    pub t: u64,
    /// Distinct 50-bit NTT-friendly ciphertext moduli `q_k ≡ 1 (mod 2N)`.
    pub moduli: &'static [u64],
    /// Centered binomial noise parameter `eta` (`1 <= eta <= 8`).
    pub eta: u8,
}

impl BfvParams {
    /// Validates all BFV parameter invariants.
    pub fn validate(&self) -> Result<(), OmrError> {
        if self.n < 2 || self.n > MAX_BFV_N || !self.n.is_power_of_two() {
            return Err(OmrError::InvalidParams(
                "BFV N must be a power of two in 2..=16384",
            ));
        }
        if self.t < 17 || self.t > u16::MAX as u64 || !is_prime_u64(self.t) {
            return Err(OmrError::InvalidParams(
                "BFV plaintext modulus t must be a prime in 17..=65535",
            ));
        }
        if self.moduli.is_empty() || self.moduli.len() > MAX_RNS_LIMBS {
            return Err(OmrError::InvalidParams("BFV moduli count must be in 1..=7"));
        }
        if self.eta == 0 || self.eta > 8 {
            return Err(OmrError::InvalidParams("BFV eta must be in 1..=8"));
        }
        let two_n = (self.n as u64) * 2;
        for (i, &q) in self.moduli.iter().enumerate() {
            if q <= self.t || q >= (1u64 << 52) {
                return Err(OmrError::InvalidParams("BFV modulus out of 50-bit range"));
            }
            if !(q - 1).is_multiple_of(two_n) || !is_prime_u64(q) {
                return Err(OmrError::InvalidParams(
                    "BFV modulus must be prime and 1 mod 2N",
                ));
            }
            if self.moduli[..i].contains(&q) {
                return Err(OmrError::InvalidParams("BFV moduli must be distinct"));
            }
        }
        Ok(())
    }
}

/// Applies the negacyclic Galois automorphism `X -> X^g` (`g` odd) in `R_Q = Z_Q[X] / (X^N + 1)`.
fn apply_automorphism_rns(poly: &RnsPoly, g: usize, moduli: &[u64]) -> RnsPoly {
    let n = poly.n;
    let mask = (n << 1) - 1;
    let mut out = RnsPoly::zero(n, moduli.len());
    for (k, &q) in moduli.iter().enumerate() {
        let src = poly.limb(k);
        let dst = out.limb_mut(k);
        for (i, &val) in src.iter().enumerate() {
            let idx = (i.wrapping_mul(g)) & mask;
            if idx < n {
                dst[idx] = val;
            } else {
                dst[idx - n] = neg_mod(val, q);
            }
        }
    }
    out
}

/// Precomputed NTT tables, Garner CRT bases, and scaling constants for a [`BfvParams`].
#[derive(Clone, Debug)]
pub struct BfvContext {
    params: BfvParams,
    q_tables: Vec<NttTable>,
    p_tables: Vec<NttTable>,
    /// Extended key-switching basis `Q ∪ {p_0}` (`L + 1` moduli, `p_0 = p_tables[0].q`).
    q_ext_moduli: Vec<u64>,
    q_ext_tables: Vec<NttTable>,
    p0: u64,
    /// `p_0 mod q_k`.
    p0_mod_q: Vec<u64>,
    /// `p_0^{-1} mod q_k`.
    p0_inv_mod_q: Vec<u64>,
    q_crt: CrtBasis,
    p_crt: CrtBasis,
    /// `floor(Q / t) mod q_k`.
    delta_mod_q: Vec<u64>,
    /// `Q^{-1} mod p_j`.
    q_inv_mod_p: Vec<u64>,
    /// `t mod q_k`.
    t_mod_q: Vec<u64>,
}

impl BfvContext {
    /// Builds and validates a BFV arithmetic context.
    pub fn new(params: BfvParams) -> Result<Self, OmrError> {
        params.validate()?;
        let n = params.n;
        let q_tables = params
            .moduli
            .iter()
            .map(|&q| NttTable::new(n, q))
            .collect::<Result<Vec<_>, _>>()?;
        let q_crt = CrtBasis::new(params.moduli);

        // Auxiliary basis `P` with `L + 1` 50-bit primes so `P > N * Q / 2` (for `N <= 2^14`,
        // each extra prime is `> 2^50 >> 2^13`). `p_0 = p_moduli[0]` also serves as the single
        // hybrid key-switching special prime (`Q * p_0`).
        let p_moduli = find_auxiliary_primes(params.moduli, params.moduli.len() + 1, 1u64 << 15)?;
        let p_tables = p_moduli
            .iter()
            .map(|&p| NttTable::new(n, p))
            .collect::<Result<Vec<_>, _>>()?;
        let p_crt = CrtBasis::new(&p_moduli);

        let p0 = p_moduli[0];
        let mut q_ext_moduli = Vec::with_capacity(params.moduli.len() + 1);
        q_ext_moduli.extend_from_slice(params.moduli);
        q_ext_moduli.push(p0);
        let mut q_ext_tables = Vec::with_capacity(q_tables.len() + 1);
        q_ext_tables.extend(q_tables.iter().cloned());
        q_ext_tables.push(p_tables[0].clone());
        let p0_mod_q = params.moduli.iter().map(|&q| p0 % q).collect();
        let p0_inv_mod_q = params
            .moduli
            .iter()
            .map(|&q| mod_inv_prime(p0 % q, q))
            .collect();

        let (delta, _) = q_crt.product.div_rem_u64(params.t);
        let delta_mod_q = params.moduli.iter().map(|&q| delta.rem_u64(q)).collect();
        let q_inv_mod_p = p_moduli
            .iter()
            .map(|&p| mod_inv_prime(q_crt.product.rem_u64(p), p))
            .collect();
        let t_mod_q = params.moduli.iter().map(|&q| params.t % q).collect();

        Ok(Self {
            params,
            q_tables,
            p_tables,
            q_ext_moduli,
            q_ext_tables,
            p0,
            p0_mod_q,
            p0_inv_mod_q,
            q_crt,
            p_crt,
            delta_mod_q,
            q_inv_mod_p,
            t_mod_q,
        })
    }

    /// Returns the underlying BFV parameters.
    #[must_use]
    pub const fn params(&self) -> BfvParams {
        self.params
    }

    /// Returns the extended moduli `Q ∪ {p_0}` used by hybrid key-switching keys.
    #[inline]
    fn ext_moduli(&self) -> &[u64] {
        &self.q_ext_moduli
    }

    /// Validates that a ciphertext's RNS polynomials match `(N, L)`.
    fn validate_ciphertext(&self, ct: &BfvCiphertext) -> Result<(), OmrError> {
        let n = self.params.n;
        let l = self.params.moduli.len();
        if !ct.c0.matches_dims(n, l) || !ct.c1.matches_dims(n, l) {
            return Err(OmrError::DimensionMismatch("ciphertext RNS dimensions"));
        }
        Ok(())
    }

    /// Validates that a key-switching key matches `(L, N, L + 1)`.
    fn validate_ksk(
        &self,
        keys: &[(RnsPoly, RnsPoly)],
        label: &'static str,
    ) -> Result<(), OmrError> {
        let n = self.params.n;
        let l = self.params.moduli.len();
        if keys.len() != l {
            return Err(OmrError::DimensionMismatch(label));
        }
        for (bk, ak) in keys {
            if !bk.matches_dims(n, l + 1) || !ak.matches_dims(n, l + 1) {
                return Err(OmrError::DimensionMismatch(label));
            }
        }
        Ok(())
    }

    /// Validates that `galois_keys` contains the exact `log2(N)` Galois trace keys
    /// `g_j = N / 2^j + 1` with valid `Q * p_0` RNS dimensions.
    fn validate_galois_keys(&self, galois_keys: &[GaloisKey]) -> Result<(), OmrError> {
        let log_n = self.params.n.trailing_zeros() as usize;
        if galois_keys.len() != log_n {
            return Err(OmrError::DimensionMismatch("galois_keys count mismatch"));
        }
        for (j, gk) in galois_keys.iter().enumerate() {
            let expected_step = ((self.params.n >> j) + 1) as u32;
            if gk.step != expected_step {
                return Err(OmrError::DimensionMismatch("galois key step mismatch"));
            }
            self.validate_ksk(&gk.keys, "galois key RNS dimensions")?;
        }
        Ok(())
    }

    /// Generates a single-prime hybrid `Q * p_0` RNS-CRT key-switching key mapping `s_in` to `s`.
    ///
    /// For each primary limb `k`, `ksk[k]` encrypts `p_0 * G_k * s_in (mod Q * p_0)`, where
    /// `G_k ≡ 1 (mod q_k)` and `G_k ≡ 0 (mod q_j)` for `j != k` (and `p_0 * G_k ≡ 0 (mod p_0)`).
    fn gen_key_switch_key(
        &self,
        s_ext: &RnsPoly,
        s_in_q: &RnsPoly,
        rng: &mut ShakeReader,
    ) -> Vec<(RnsPoly, RnsPoly)> {
        let mut s_ext_ntt = s_ext.clone();
        s_ext_ntt.forward_ntt(&self.q_ext_tables);
        let n = self.params.n;
        let ext_moduli = &self.q_ext_moduli;
        self.gen_key_switch_key_with_a(&s_ext_ntt, s_in_q, rng, |_k, r| {
            sample_uniform_rns(r, n, ext_moduli)
        })
    }

    fn gen_key_switch_key_with_a<F>(
        &self,
        s_ext_ntt: &RnsPoly,
        s_in_q: &RnsPoly,
        rng: &mut ShakeReader,
        mut make_a: F,
    ) -> Vec<(RnsPoly, RnsPoly)>
    where
        F: FnMut(usize, &mut ShakeReader) -> RnsPoly,
    {
        let n = self.params.n;
        let ext_moduli = &self.q_ext_moduli;
        let mut keys = Vec::with_capacity(self.params.moduli.len());
        for (k, &qk) in self.params.moduli.iter().enumerate() {
            let ak = make_a(k, rng);
            let mut ek = sample_cbd_vec(rng, n, self.params.eta);
            let ek_rns = RnsPoly::from_small_signed(&ek, ext_moduli);
            zeroize_slice(&mut ek);

            let ak_s = ak.mul_coeff_rhs_ntt(s_ext_ntt, &self.q_ext_tables);
            let mut bk = ak_s.add(&ek_rns, ext_moduli).neg(ext_moduli);
            let p0_k = self.p0_mod_q[k];
            for (dst, &sv) in bk.limb_mut(k).iter_mut().zip(s_in_q.limb(k)) {
                *dst = add_mod(*dst, mul_mod(p0_k, sv, qk), qk);
            }
            keys.push((bk, ak));
        }
        keys
    }

    /// Exact `ModDown` by special prime `p_0`: maps `c ∈ R_{Q * p_0}` to `round(c / p_0) ∈ R_Q`.
    fn mod_down_p0(&self, poly_ext: &RnsPoly) -> RnsPoly {
        let n = self.params.n;
        let l = self.params.moduli.len();
        let p0 = self.p0;
        let half_p0 = p0 >> 1;
        let p_limb = poly_ext.limb(l);
        let mut out = RnsPoly::zero(n, l);
        for (j, &qj) in self.params.moduli.iter().enumerate() {
            let inv = self.p0_inv_mod_q[j];
            let src = poly_ext.limb(j);
            let dst = out.limb_mut(j);
            for i in 0..n {
                let vp = p_limb[i];
                let num = if vp <= half_p0 {
                    sub_mod(src[i], vp % qj, qj)
                } else {
                    add_mod(src[i], (p0 - vp) % qj, qj)
                };
                dst[i] = mul_mod(num, inv, qj);
            }
        }
        out
    }

    /// Hybrid `Q * p_0` RNS-CRT key-switching of `d ∈ R_Q` using `ksk`.
    fn key_switch(
        &self,
        d: &RnsPoly,
        ksk: &[(RnsPoly, RnsPoly)],
    ) -> Result<(RnsPoly, RnsPoly), OmrError> {
        let n = self.params.n;
        let moduli = self.params.moduli;
        let l = moduli.len();
        if !d.matches_dims(n, l) {
            return Err(OmrError::DimensionMismatch("key_switch input polynomial"));
        }
        self.validate_ksk(ksk, "key_switch key")?;

        let ext_l = l + 1;
        let mut acc0 = RnsPoly::zero(n, ext_l);
        let mut acc1 = RnsPoly::zero(n, ext_l);
        let mut digit = RnsPoly::zero(n, ext_l);
        for (k, (&qk, (rk0, rk1))) in moduli.iter().zip(ksk.iter()).enumerate() {
            let half_qk = qk >> 1;
            let src = d.limb(k);
            for (j, &mj) in self.q_ext_moduli.iter().enumerate() {
                let dst = digit.limb_mut(j);
                for (dst_v, &v) in dst.iter_mut().zip(src.iter()) {
                    *dst_v = if v <= half_qk {
                        v % mj
                    } else {
                        let mag = (qk - v) % mj;
                        if mag == 0 { 0 } else { mj - mag }
                    };
                }
            }
            digit.forward_ntt(&self.q_ext_tables);

            let mut rk0_ntt = rk0.clone();
            let mut rk1_ntt = rk1.clone();
            rk0_ntt.forward_ntt(&self.q_ext_tables);
            rk1_ntt.forward_ntt(&self.q_ext_tables);
            for (j, tbl) in self.q_ext_tables.iter().enumerate() {
                let mj = tbl.q;
                let dj = digit.limb(j);
                let l0 = rk0_ntt.limb(j);
                let l1 = rk1_ntt.limb(j);
                let a0 = acc0.limb_mut(j);
                let a1 = acc1.limb_mut(j);
                for i in 0..n {
                    a0[i] = add_mod(a0[i], mul_mod(l0[i], dj[i], mj), mj);
                    a1[i] = add_mod(a1[i], mul_mod(l1[i], dj[i], mj), mj);
                }
            }
        }
        acc0.inverse_ntt(&self.q_ext_tables);
        acc1.inverse_ntt(&self.q_ext_tables);
        Ok((self.mod_down_p0(&acc0), self.mod_down_p0(&acc1)))
    }

    /// Generates the `log2(N)` Galois trace keys `g_j = N / 2^j + 1` for `sk` with PRG-seeded
    /// uniform `a` polynomials derived from `a_seed` under [`DOMAIN_OMR_PRG_KEY_EXPAND`].
    fn keygen_galois_trace_keys_with_a_seed(
        &self,
        sk: &BfvSecretKey,
        s_ext_ntt: &RnsPoly,
        rng: &mut ShakeReader,
        a_seed: &[u8; 32],
        params: &OmrParams,
    ) -> Vec<GaloisKey> {
        let log_n = self.params.n.trailing_zeros() as usize;
        let ext_moduli = &self.q_ext_moduli;
        let mut out = Vec::with_capacity(log_n);
        for j in 0..log_n {
            let g = (self.params.n >> j) + 1;
            let step = g as u32;
            let tau_s = apply_automorphism_rns(&sk.s_rns, g, self.params.moduli);
            let keys = self.gen_key_switch_key_with_a(s_ext_ntt, &tau_s, rng, |k, _| {
                expand_galois_a(a_seed, params, ext_moduli, step, k)
            });
            out.push(GaloisKey { step, keys });
        }
        out
    }

    /// Deterministically generates `(secret_key, public_key, relinearization_key, s_rns_ntt, s_ext_ntt)`
    /// with uniform `a` polynomials expanded from `a_seed` under [`DOMAIN_OMR_PRG_KEY_EXPAND`].
    fn keygen_from_seed_with_a_seed(
        &self,
        seed: [u8; 32],
        a_seed: &[u8; 32],
        params: &OmrParams,
    ) -> (
        BfvSecretKey,
        BfvPublicKey,
        RelinearizationKey,
        RnsPoly,
        RnsPoly,
    ) {
        let n = self.params.n;
        let moduli = self.params.moduli;
        let mut rng = prg_reader(b"BFV.KEYGEN", &seed);

        let s_vec = sample_ternary_vec(&mut rng, n);
        let s_rns = RnsPoly::from_small_signed(&s_vec, moduli);
        let mut s_rns_ntt = s_rns.clone();
        s_rns_ntt.forward_ntt(&self.q_tables);
        let mut s_ext_ntt = RnsPoly::from_small_signed(&s_vec, &self.q_ext_moduli);
        s_ext_ntt.forward_ntt(&self.q_ext_tables);

        let a = expand_pk_a(a_seed, params);
        let mut e_pk = sample_cbd_vec(&mut rng, n, self.params.eta);
        let e_pk_rns = RnsPoly::from_small_signed(&e_pk, moduli);
        zeroize_slice(&mut e_pk);

        let a_s = a.mul_coeff_rhs_ntt(&s_rns_ntt, &self.q_tables);
        let b = a_s.add(&e_pk_rns, moduli).neg(moduli);

        let s2 = s_rns.mul_coeff_rhs_ntt(&s_rns_ntt, &self.q_tables);
        let ext_moduli = &self.q_ext_moduli;
        let rlk_keys = self.gen_key_switch_key_with_a(&s_ext_ntt, &s2, &mut rng, |k, _| {
            expand_rlk_a(a_seed, params, ext_moduli, k)
        });

        (
            BfvSecretKey {
                n,
                coeffs: s_vec,
                s_rns,
            },
            BfvPublicKey { b, a },
            RelinearizationKey { keys: rlk_keys },
            s_rns_ntt,
            s_ext_ntt,
        )
    }

    /// Encodes a plaintext coefficient `m ∈ Z_t` into centered BFV scaled form modulo `q_k`:
    /// `Delta * mv` when `mv <= t / 2`, else `-Delta * (t - mv) mod q_k`.
    ///
    /// Centering eliminates `~7` bits of wrap noise on small negative plaintext values such as
    /// `s = -1 ≡ t - 1 (mod t)` with zero wire-format change.
    #[inline]
    fn encode_scaled_centered(&self, m: u64, limb_idx: usize) -> u64 {
        let t = self.params.t;
        let mv = m % t;
        let q = self.params.moduli[limb_idx];
        let delta = self.delta_mod_q[limb_idx];
        if mv <= t / 2 {
            mul_mod(delta, mv, q)
        } else {
            neg_mod(mul_mod(delta, t - mv, q), q)
        }
    }

    /// Secret-key BFV encryption using a PRG-expanded uniform `c1` polynomial so `c1` can be
    /// omitted from PRG-compressed [`DetectionKey`] encodings and re-expanded from `a_seed`.
    fn encrypt_pt_symmetric_with_a(
        &self,
        s_rns_ntt: &RnsPoly,
        pt: &BfvPlaintext,
        c1: RnsPoly,
        rng: &mut ShakeReader,
    ) -> BfvCiphertext {
        let n = self.params.n;
        let moduli = self.params.moduli;
        let mut e = sample_cbd_vec(rng, n, self.params.eta);
        let e_rns = RnsPoly::from_small_signed(&e, moduli);
        zeroize_slice(&mut e);

        let c1_s = c1.mul_coeff_rhs_ntt(s_rns_ntt, &self.q_tables);
        let mut c0 = c1_s.add(&e_rns, moduli).neg(moduli);
        for (k, &q) in moduli.iter().enumerate() {
            let limb = c0.limb_mut(k);
            for (dst, &m) in limb.iter_mut().zip(pt.coeffs.iter()) {
                *dst = add_mod(*dst, self.encode_scaled_centered(m, k), q);
            }
        }
        BfvCiphertext { c0, c1 }
    }

    /// Applies the negacyclic Galois automorphism `X -> X^{gk.step}` homomorphically.
    pub fn apply_galois(
        &self,
        ct: &BfvCiphertext,
        gk: &GaloisKey,
    ) -> Result<BfvCiphertext, OmrError> {
        self.validate_ciphertext(ct)?;
        let g = gk.step as usize;
        if g == 0 || g.is_multiple_of(2) || g >= 2 * self.params.n {
            return Err(OmrError::InvalidParams("galois step must be odd in 1..2N"));
        }
        let c0_rot = apply_automorphism_rns(&ct.c0, g, self.params.moduli);
        let c1_rot = apply_automorphism_rns(&ct.c1, g, self.params.moduli);
        let (ks0, ks1) = self.key_switch(&c1_rot, &gk.keys)?;
        Ok(BfvCiphertext {
            c0: c0_rot.add(&ks0, self.params.moduli),
            c1: ks1,
        })
    }

    /// Evaluates the negacyclic Galois trace `Tr(m) = N * m_0` (annihilating all non-constant
    /// coefficients `1..N` in `log2(N)` depth-0 automorphism + addition steps).
    pub fn galois_trace(
        &self,
        ct: &BfvCiphertext,
        galois_keys: &[GaloisKey],
    ) -> Result<BfvCiphertext, OmrError> {
        self.validate_ciphertext(ct)?;
        self.validate_galois_keys(galois_keys)?;
        let mut acc = ct.clone();
        for gk in galois_keys {
            let rot = self.apply_galois(&acc, gk)?;
            self.add_assign(&mut acc, &rot);
        }
        Ok(acc)
    }

    /// Generates a fresh `(secret_key, public_key, relinearization_key)` triple from OS entropy.
    #[must_use]
    pub fn keygen(&self) -> (BfvSecretKey, BfvPublicKey, RelinearizationKey) {
        let mut seed = os_random_32();
        let out = self.keygen_from_seed(seed);
        zeroize_bytes(&mut seed);
        out
    }

    /// Deterministically generates `(secret_key, public_key, relinearization_key)` from `seed`.
    #[must_use]
    pub fn keygen_from_seed(
        &self,
        seed: [u8; 32],
    ) -> (BfvSecretKey, BfvPublicKey, RelinearizationKey) {
        let n = self.params.n;
        let moduli = self.params.moduli;
        let mut rng = prg_reader(b"BFV.KEYGEN", &seed);

        let s_vec = sample_ternary_vec(&mut rng, n);
        let s_rns = RnsPoly::from_small_signed(&s_vec, moduli);
        let s_ext = RnsPoly::from_small_signed(&s_vec, &self.q_ext_moduli);

        let a = sample_uniform_rns(&mut rng, n, moduli);
        let mut e_pk = sample_cbd_vec(&mut rng, n, self.params.eta);
        let e_pk_rns = RnsPoly::from_small_signed(&e_pk, moduli);
        zeroize_slice(&mut e_pk);

        let a_s = a.mul_coeff(&s_rns, &self.q_tables);
        let b = a_s.add(&e_pk_rns, moduli).neg(moduli);

        // Single-prime hybrid `Q * p_0` RNS-CRT gadget relinearization key for `s^2`.
        let s2 = s_rns.mul_coeff(&s_rns, &self.q_tables);
        let rlk_keys = self.gen_key_switch_key(&s_ext, &s2, &mut rng);

        (
            BfvSecretKey {
                n,
                coeffs: s_vec,
                s_rns,
            },
            BfvPublicKey { b, a },
            RelinearizationKey { keys: rlk_keys },
        )
    }

    /// Encrypts a plaintext polynomial `pt` under `pk` using OS entropy.
    #[must_use]
    pub fn encrypt_pt(&self, pk: &BfvPublicKey, pt: &BfvPlaintext) -> BfvCiphertext {
        let mut seed = os_random_32();
        let ct = self.encrypt_pt_from_seed(pk, pt, seed);
        zeroize_bytes(&mut seed);
        ct
    }

    /// Deterministically encrypts `pt` under `pk` using `seed`.
    #[must_use]
    pub fn encrypt_pt_from_seed(
        &self,
        pk: &BfvPublicKey,
        pt: &BfvPlaintext,
        seed: [u8; 32],
    ) -> BfvCiphertext {
        let n = self.params.n;
        let moduli = self.params.moduli;
        let mut rng = prg_reader(b"BFV.ENC", &seed);

        let mut u = sample_ternary_vec(&mut rng, n);
        let mut e0 = sample_cbd_vec(&mut rng, n, self.params.eta);
        let mut e1 = sample_cbd_vec(&mut rng, n, self.params.eta);
        let u_rns = RnsPoly::from_small_signed(&u, moduli);
        let e0_rns = RnsPoly::from_small_signed(&e0, moduli);
        let e1_rns = RnsPoly::from_small_signed(&e1, moduli);
        zeroize_slice(&mut u);
        zeroize_slice(&mut e0);
        zeroize_slice(&mut e1);

        let mut c0 = pk.b.mul_coeff(&u_rns, &self.q_tables).add(&e0_rns, moduli);
        let c1 = pk.a.mul_coeff(&u_rns, &self.q_tables).add(&e1_rns, moduli);

        for (k, &q) in moduli.iter().enumerate() {
            let limb = c0.limb_mut(k);
            for (dst, &m) in limb.iter_mut().zip(pt.coeffs.iter()) {
                *dst = add_mod(*dst, self.encode_scaled_centered(m, k), q);
            }
        }
        BfvCiphertext { c0, c1 }
    }

    /// Encrypts a scalar `m ∈ F_t` in the constant term using OS entropy.
    #[must_use]
    pub fn encrypt_scalar(&self, pk: &BfvPublicKey, m: u64) -> BfvCiphertext {
        let mut seed = os_random_32();
        let ct = self.encrypt_scalar_from_seed(pk, m, seed);
        zeroize_bytes(&mut seed);
        ct
    }

    /// Deterministically encrypts a scalar `m ∈ F_t` in the constant term.
    #[must_use]
    pub fn encrypt_scalar_from_seed(
        &self,
        pk: &BfvPublicKey,
        m: u64,
        seed: [u8; 32],
    ) -> BfvCiphertext {
        let mut coeffs = vec![0u64; self.params.n];
        coeffs[0] = m % self.params.t;
        self.encrypt_pt_from_seed(pk, &BfvPlaintext { coeffs }, seed)
    }

    /// Returns a noiseless trivial encryption of scalar `m ∈ F_t` (`(±Delta * |m_centered|, 0)`).
    #[must_use]
    pub fn trivial_scalar(&self, m: u64) -> BfvCiphertext {
        let mut c0 = RnsPoly::zero(self.params.n, self.params.moduli.len());
        let c1 = RnsPoly::zero(self.params.n, self.params.moduli.len());
        for k in 0..self.params.moduli.len() {
            c0.limb_mut(k)[0] = self.encode_scaled_centered(m, k);
        }
        BfvCiphertext { c0, c1 }
    }

    /// Decrypts a ciphertext to a plaintext polynomial mod `t`.
    #[must_use]
    pub fn decrypt_pt(&self, sk: &BfvSecretKey, ct: &BfvCiphertext) -> BfvPlaintext {
        let n = self.params.n;
        let l = self.params.moduli.len();
        let phase = ct
            .c1
            .mul_coeff(&sk.s_rns, &self.q_tables)
            .add(&ct.c0, self.params.moduli);
        let mut coeffs = vec![0u64; n];
        let mut res = [0u64; MAX_RNS_LIMBS];
        for (i, dst) in coeffs.iter_mut().enumerate() {
            for (k, slot) in res[..l].iter_mut().enumerate() {
                *slot = phase.limb(k)[i];
            }
            let u = self.q_crt.reconstruct(&res[..l]);
            *dst = round_mul_div(&u, self.params.t, &self.q_crt.product) % self.params.t;
        }
        BfvPlaintext { coeffs }
    }

    /// Decrypts the constant-term scalar `m ∈ F_t` of a ciphertext.
    #[must_use]
    pub fn decrypt_scalar(&self, sk: &BfvSecretKey, ct: &BfvCiphertext) -> u64 {
        let l = self.params.moduli.len();
        let phase = ct
            .c1
            .mul_coeff(&sk.s_rns, &self.q_tables)
            .add(&ct.c0, self.params.moduli);
        let mut res = [0u64; MAX_RNS_LIMBS];
        for (k, slot) in res[..l].iter_mut().enumerate() {
            *slot = phase.limb(k)[0];
        }
        let u = self.q_crt.reconstruct(&res[..l]);
        round_mul_div(&u, self.params.t, &self.q_crt.product) % self.params.t
    }

    /// Homomorphic addition `ct1 + ct2`.
    #[must_use]
    pub fn add(&self, a: &BfvCiphertext, b: &BfvCiphertext) -> BfvCiphertext {
        BfvCiphertext {
            c0: a.c0.add(&b.c0, self.params.moduli),
            c1: a.c1.add(&b.c1, self.params.moduli),
        }
    }

    /// In-place homomorphic addition `a += b`.
    pub fn add_assign(&self, a: &mut BfvCiphertext, b: &BfvCiphertext) {
        a.c0.add_assign(&b.c0, self.params.moduli);
        a.c1.add_assign(&b.c1, self.params.moduli);
    }

    /// Homomorphic subtraction `a - b`.
    #[must_use]
    pub fn sub(&self, a: &BfvCiphertext, b: &BfvCiphertext) -> BfvCiphertext {
        BfvCiphertext {
            c0: a.c0.sub(&b.c0, self.params.moduli),
            c1: a.c1.sub(&b.c1, self.params.moduli),
        }
    }

    /// Homomorphic addition with a plaintext polynomial `ct + pt` (centered plaintext encoding).
    #[must_use]
    pub fn add_plain(&self, ct: &BfvCiphertext, pt: &BfvPlaintext) -> BfvCiphertext {
        let mut out = ct.clone();
        for (k, &q) in self.params.moduli.iter().enumerate() {
            for (dst, &m) in out.c0.limb_mut(k).iter_mut().zip(pt.coeffs.iter()) {
                *dst = add_mod(*dst, self.encode_scaled_centered(m, k), q);
            }
        }
        out
    }

    /// Homomorphic addition with a constant scalar `ct + s` (centered plaintext encoding).
    #[must_use]
    pub fn add_plain_scalar(&self, ct: &BfvCiphertext, s: u64) -> BfvCiphertext {
        let sv = s % self.params.t;
        if sv == 0 {
            return ct.clone();
        }
        let mut out = ct.clone();
        for (k, &q) in self.params.moduli.iter().enumerate() {
            let c00 = &mut out.c0.limb_mut(k)[0];
            *c00 = add_mod(*c00, self.encode_scaled_centered(sv, k), q);
        }
        out
    }

    /// Homomorphic `s - ct` for a constant scalar `s ∈ F_t` (centered plaintext encoding).
    #[must_use]
    pub fn sub_from_plain_scalar(&self, s: u64, ct: &BfvCiphertext) -> BfvCiphertext {
        let sv = s % self.params.t;
        let mut c0 = ct.c0.neg(self.params.moduli);
        let c1 = ct.c1.neg(self.params.moduli);
        if sv != 0 {
            for (k, &q) in self.params.moduli.iter().enumerate() {
                c0.limb_mut(k)[0] = add_mod(c0.limb(k)[0], self.encode_scaled_centered(sv, k), q);
            }
        }
        BfvCiphertext { c0, c1 }
    }

    /// Homomorphic multiplication with a plaintext polynomial `ct * pt` (centered for minimal noise).
    #[must_use]
    pub fn mul_plain(&self, ct: &BfvCiphertext, pt: &BfvPlaintext) -> BfvCiphertext {
        let n = self.params.n;
        let t = self.params.t;
        let half_t = t / 2;
        let mut pt_rns = RnsPoly::zero(n, self.params.moduli.len());
        for (k, &q) in self.params.moduli.iter().enumerate() {
            for (dst, &m_raw) in pt_rns.limb_mut(k).iter_mut().zip(pt.coeffs.iter()) {
                let m = m_raw % t;
                *dst = if m <= half_t { m } else { q - (t - m) };
            }
        }
        BfvCiphertext {
            c0: ct.c0.mul_coeff(&pt_rns, &self.q_tables),
            c1: ct.c1.mul_coeff(&pt_rns, &self.q_tables),
        }
    }

    /// Homomorphic multiplication by a scalar `s ∈ F_t` (centered in `[-(t-1)/2, (t-1)/2]`).
    #[must_use]
    pub fn mul_plain_scalar(&self, ct: &BfvCiphertext, s: u64) -> BfvCiphertext {
        let sv = s % self.params.t;
        if sv == 0 {
            return BfvCiphertext::zero(self.params.n, self.params.moduli.len());
        }
        if sv == 1 {
            return ct.clone();
        }
        let centered = if sv <= self.params.t / 2 {
            sv as i64
        } else {
            -((self.params.t - sv) as i64)
        };
        BfvCiphertext {
            c0: ct.c0.scale_signed(centered, self.params.moduli),
            c1: ct.c1.scale_signed(centered, self.params.moduli),
        }
    }

    /// Extends a polynomial in `R_Q` (coefficient domain) by lifting each centered coefficient in
    /// `(-(Q-1)/2, (Q-1)/2]` to the auxiliary RNS basis `P`.
    fn extend_q_to_p(&self, poly: &RnsPoly) -> RnsPoly {
        let n = self.params.n;
        let lq = self.q_tables.len();
        let lp = self.p_tables.len();
        let mut ext = RnsPoly::zero(n, lp);
        let mut res = [0u64; MAX_RNS_LIMBS];
        for i in 0..n {
            for (k, slot) in res[..lq].iter_mut().enumerate() {
                *slot = poly.limb(k)[i];
            }
            let (mag, neg) = self.q_crt.reconstruct_centered(&res[..lq]);
            for (j, tbl) in self.p_tables.iter().enumerate() {
                ext.limb_mut(j)[i] = signed_big_rem(&mag, neg, tbl.q);
            }
        }
        ext
    }

    /// Computes exact `round(t * z / Q) mod Q` for a polynomial `z` whose exact integer
    /// coefficients lie in `(-Q*P/2, Q*P/2)` given by residues `(z_q, z_p)` in coefficient domain.
    ///
    /// Uses the exact decomposition `z = u + v * Q` with `u = z mod Q ∈ [0, Q)` and
    /// `v = (z - u) / Q ∈ (-P/2, P/2)`, so `round(t * z / Q) = t * v + round(t * u / Q)`.
    fn exact_scale_round_t_over_q(&self, z_q: &RnsPoly, z_p: &RnsPoly) -> RnsPoly {
        let n = self.params.n;
        let lq = self.q_tables.len();
        let lp = self.p_tables.len();
        let mut out = RnsPoly::zero(n, lq);
        let mut res_q = [0u64; MAX_RNS_LIMBS];
        let mut res_p = [0u64; BIG_LIMBS];

        for i in 0..n {
            for (k, slot) in res_q[..lq].iter_mut().enumerate() {
                *slot = z_q.limb(k)[i];
            }
            let u = self.q_crt.reconstruct(&res_q[..lq]);
            let w = round_mul_div(&u, self.params.t, &self.q_crt.product);

            for (j, slot) in res_p[..lp].iter_mut().enumerate() {
                let pj = self.p_tables[j].q;
                let u_mod_p = u.rem_u64(pj);
                let diff = sub_mod(z_p.limb(j)[i], u_mod_p, pj);
                *slot = mul_mod(diff, self.q_inv_mod_p[j], pj);
            }
            let (v_mag, v_neg) = self.p_crt.reconstruct_centered(&res_p[..lp]);

            for (k, &qk) in self.params.moduli.iter().enumerate() {
                let v_mod_q = signed_big_rem(&v_mag, v_neg, qk);
                let tv = mul_mod(self.t_mod_q[k], v_mod_q, qk);
                out.limb_mut(k)[i] = add_mod(tv, w % qk, qk);
            }
        }
        out
    }

    /// Fallible homomorphic ciphertext multiplication `a * b` with exact `round(t/Q * ...)`
    /// scaling and hybrid `Q * p_0` RNS-CRT gadget relinearization back to `(c0, c1)`.
    pub fn try_mul_ct(
        &self,
        a: &BfvCiphertext,
        b: &BfvCiphertext,
        rlk: &RelinearizationKey,
    ) -> Result<BfvCiphertext, OmrError> {
        self.validate_ciphertext(a)?;
        self.validate_ciphertext(b)?;
        self.validate_ksk(&rlk.keys, "relinearization key")?;

        // 1. Lift centered coefficients of `a` and `b` into auxiliary basis `P`.
        let mut a0_q = a.c0.clone();
        let mut a1_q = a.c1.clone();
        let mut b0_q = b.c0.clone();
        let mut b1_q = b.c1.clone();
        let mut a0_p = self.extend_q_to_p(&a0_q);
        let mut a1_p = self.extend_q_to_p(&a1_q);
        let mut b0_p = self.extend_q_to_p(&b0_q);
        let mut b1_p = self.extend_q_to_p(&b1_q);

        // 2. Forward NTT and exact tensor product in `Q ∪ P`.
        let (z0_q, z1_q, z2_q) =
            tensor_mul_rns(&mut a0_q, &mut a1_q, &mut b0_q, &mut b1_q, &self.q_tables);
        let (z0_p, z1_p, z2_p) =
            tensor_mul_rns(&mut a0_p, &mut a1_p, &mut b0_p, &mut b1_p, &self.p_tables);

        // 3. Exact `round(t * z_i / Q) mod Q`.
        let mut r0 = self.exact_scale_round_t_over_q(&z0_q, &z0_p);
        let mut r1 = self.exact_scale_round_t_over_q(&z1_q, &z1_p);
        let r2 = self.exact_scale_round_t_over_q(&z2_q, &z2_p);

        // 4. Relinearize `r2` via single-prime hybrid `Q * p_0` RNS-CRT key-switching.
        let (ks0, ks1) = self.key_switch(&r2, &rlk.keys)?;
        r0.add_assign(&ks0, self.params.moduli);
        r1.add_assign(&ks1, self.params.moduli);

        Ok(BfvCiphertext { c0: r0, c1: r1 })
    }

    /// Homomorphic ciphertext multiplication `a * b` with exact `round(t/Q * ...)` scaling and
    /// hybrid `Q * p_0` RNS-CRT gadget relinearization back to `(c0, c1)`.
    #[must_use]
    pub fn mul_ct(
        &self,
        a: &BfvCiphertext,
        b: &BfvCiphertext,
        rlk: &RelinearizationKey,
    ) -> BfvCiphertext {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_mul_ct.
        self.try_mul_ct(a, b, rlk)
            .expect("mul_ct requires matching ciphertext and relinearization key dimensions")
    }
}

fn tensor_mul_rns(
    a0: &mut RnsPoly,
    a1: &mut RnsPoly,
    b0: &mut RnsPoly,
    b1: &mut RnsPoly,
    tables: &[NttTable],
) -> (RnsPoly, RnsPoly, RnsPoly) {
    a0.forward_ntt(tables);
    a1.forward_ntt(tables);
    b0.forward_ntt(tables);
    b1.forward_ntt(tables);
    let n = a0.n;
    let l = tables.len();
    let mut z0 = RnsPoly::zero(n, l);
    let mut z1 = RnsPoly::zero(n, l);
    let mut z2 = RnsPoly::zero(n, l);
    for (k, tbl) in tables.iter().enumerate() {
        let q = tbl.q;
        let la0 = a0.limb(k);
        let la1 = a1.limb(k);
        let lb0 = b0.limb(k);
        let lb1 = b1.limb(k);
        let lz0 = z0.limb_mut(k);
        let lz1 = z1.limb_mut(k);
        let lz2 = z2.limb_mut(k);
        for i in 0..n {
            lz0[i] = mul_mod(la0[i], lb0[i], q);
            lz1[i] = add_mod(mul_mod(la0[i], lb1[i], q), mul_mod(la1[i], lb0[i], q), q);
            lz2[i] = mul_mod(la1[i], lb1[i], q);
        }
        tbl.inverse(lz0);
        tbl.inverse(lz1);
        tbl.inverse(lz2);
    }
    (z0, z1, z2)
}

/// Ternary BFV secret key. Zeroized on drop, non-`Clone`, redacted `Debug`.
pub struct BfvSecretKey {
    n: usize,
    coeffs: Vec<i8>,
    s_rns: RnsPoly,
}

impl BfvSecretKey {
    /// Returns the ring degree `N`.
    #[must_use]
    pub const fn n(&self) -> usize {
        self.n
    }
}

impl fmt::Debug for BfvSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BfvSecretKey")
            .field("n", &self.n)
            .field("coeffs", &"[REDACTED]")
            .finish()
    }
}

impl Drop for BfvSecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.coeffs);
        zeroize_slice(&mut self.s_rns.data);
    }
}

/// BFV public key `(b = -(a * s + e), a)` in RNS coefficient form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfvPublicKey {
    b: RnsPoly,
    a: RnsPoly,
}

/// BFV relinearization key using hybrid `Q * p_0` RNS-CRT gadget decomposition (one key pair
/// per primary modulus `q_k`, each polynomial represented over `Q ∪ {p_0}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelinearizationKey {
    keys: Vec<(RnsPoly, RnsPoly)>,
}

/// BFV negacyclic Galois key switching `tau_step(s)` back to `s` over `Q ∪ {p_0}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GaloisKey {
    /// Odd Galois automorphism exponent `g ∈ (Z / 2NZ)^*`.
    pub step: u32,
    keys: Vec<(RnsPoly, RnsPoly)>,
}

/// BFV plaintext polynomial of degree `< N` with coefficients reduced mod `t`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfvPlaintext {
    /// Coefficients `m_0, ..., m_{N-1} ∈ [0, t)`.
    pub coeffs: Vec<u64>,
}

/// BFV ciphertext `(c0, c1)` in RNS coefficient form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfvCiphertext {
    c0: RnsPoly,
    c1: RnsPoly,
}

impl BfvCiphertext {
    fn zero(n: usize, num_limbs: usize) -> Self {
        Self {
            c0: RnsPoly::zero(n, num_limbs),
            c1: RnsPoly::zero(n, num_limbs),
        }
    }
}

// ============================================================================================== //
// 4. OMR Parameter Profiles, PVW Clues, and Paterson–Stockmeyer Range Indicator                  //
// ============================================================================================== //

/// Combined parameters for the 2-layer PVW + RNS-BFV OMR engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OmrParams {
    /// Underlying RNS-BFV parameters.
    pub bfv: BfvParams,
    /// PVW secret dimension `n`.
    pub pvw_n: usize,
    /// PVW public-key sample count `m` (rows of `A` and `B`).
    pub pvw_m: usize,
    /// PVW lane count `ell` (product of `ell` range-indicator checks).
    pub pvw_ell: usize,
    /// Range-indicator threshold `r_max`: `P(x) = 1` iff `|x| <= r_max` (centered in `F_t`).
    pub r_max: u16,
    /// Centered binomial parameter for PVW key-generation noise `E`.
    pub pvw_eta: u8,
    /// Centered binomial parameter for PVW clue noise `e2` (`0` omits `e2`).
    pub pvw_e2_eta: u8,
    /// Exact Hamming weight `||r||_1` of the sparse ternary PVW clue randomness vector `r`.
    ///
    /// A value of `0` selects a dense uniform ternary vector `r ∈ {-1, 0, 1}^m` (used for tiny
    /// test profiles). Production profiles use `pvw_r_weight = 48` (276.5 bits of entropy with
    /// `pvw_m = 512`), bounding honest residuals to `Binomial(98, 1/2) - 49` (`sigma = 4.950`,
    /// `r_max = 28` => `5.76 sigma`, false-negative rate `~1.5e-8 << 10^-6`).
    pub pvw_r_weight: usize,
}

impl OmrParams {
    /// Production parameters (>=128-bit post-quantum RLWE security, `< 10^-6` FN rate, `< 10^-5` FP
    /// rate).
    ///
    /// - BFV: `N = 16384`, `t = 257`, 7-limb 50-bit RNS (`log2 Q ≈ 350`, `log2(Q * p_0) ≈ 400 <=
    ///   411`), ternary `s`, `eta = 2`.
    /// - PVW: `n = 512`, `m = 512`, `ell = 8`, `r_max = 28`, `eta = 1`, `e2_eta = 1`,
    ///   `pvw_r_weight = 48` (276.5-bit clue randomness entropy).
    /// - Honest residual `r^T E + e_2 ~ Binomial(98, 1/2) - 49` (`sigma = 4.950`): per-lane FN
    ///   rate `1.9e-9`, 8-lane FN rate `1.5e-8 << 10^-6`.
    /// - False-positive rate per non-matching clue: `(57 / 257)^8 ≈ 5.87e-6` (~0.38 FPs per 65,536
    ///   items, filtered by hybrid `X25519 + ML-KEM-768` 64-bit integrity tags during recovery).
    /// - Multiplicative depth: `ceil(log2 128) + 1 + ceil(log2 8) = 11` (`~50+` bits of noise
    ///   headroom below `Q / (2t)` even at worst-case `M = 65,536, payload = 4,096 B, k_max = 1`).
    pub const PRODUCTION: Self = Self {
        bfv: BfvParams {
            n: 16_384,
            t: 257,
            moduli: &CANONICAL_MODULI_50,
            eta: 2,
        },
        pvw_n: 512,
        pvw_m: 512,
        pvw_ell: 8,
        r_max: 28,
        pvw_eta: 1,
        pvw_e2_eta: 1,
        pvw_r_weight: 48,
    };

    /// Production parameters with `ell = 12` for ultra-low false-positive rate (`≈ 1.42e-8`,
    /// FN rate `≈ 2.3e-8`, depth `12`, 7-limb RNS with `~30+` bits of noise headroom).
    pub const PRODUCTION_LOW_FP: Self = Self {
        pvw_ell: 12,
        ..Self::PRODUCTION
    };

    /// Toy parameters for unit testing ONLY — NOT cryptographically secure.
    ///
    /// `pvw_m = 8, pvw_eta = 1, pvw_e2_eta = 1, r_max = 9` guarantees `|r^T E + e2| <= 9`
    /// deterministically (zero false negatives), while `(19 / 101)^4 ≈ 1.25e-3` keeps false
    /// positives negligible and depth `7 + 2 = 9` fits 4-limb 200-bit RNS with >55 bits of margin.
    pub const TEST_FAST: Self = Self {
        bfv: BfvParams {
            n: 64,
            t: 101,
            moduli: &[
                CANONICAL_MODULI_50[0],
                CANONICAL_MODULI_50[1],
                CANONICAL_MODULI_50[2],
                CANONICAL_MODULI_50[3],
            ],
            eta: 2,
        },
        pvw_n: 8,
        pvw_m: 8,
        pvw_ell: 4,
        r_max: 9,
        pvw_eta: 1,
        pvw_e2_eta: 1,
        pvw_r_weight: 0,
    };

    /// Validates all structural OMR and BFV parameters.
    pub fn validate(&self) -> Result<(), OmrError> {
        self.bfv.validate()?;
        if self.pvw_n == 0 || self.pvw_n > 2048 {
            return Err(OmrError::InvalidParams("pvw_n must be in 1..=2048"));
        }
        if self.pvw_m == 0 || self.pvw_m > 4096 {
            return Err(OmrError::InvalidParams("pvw_m must be in 1..=4096"));
        }
        if self.pvw_ell == 0 || self.pvw_ell > 16 {
            return Err(OmrError::InvalidParams("pvw_ell must be in 1..=16"));
        }
        if (self.r_max as u64) >= self.bfv.t / 2 {
            return Err(OmrError::InvalidParams("r_max must be < (t - 1) / 2"));
        }
        if self.pvw_eta > 8 || self.pvw_e2_eta > 8 {
            return Err(OmrError::InvalidParams("PVW eta must be in 0..=8"));
        }
        if self.pvw_r_weight > self.pvw_m {
            return Err(OmrError::InvalidParams("pvw_r_weight must be <= pvw_m"));
        }
        Ok(())
    }

    /// Validates that `self` meets the production cryptographic security floor (rejects toy/weak
    /// downgrade profiles such as [`Self::TEST_FAST`] and under-dimensioned RLWE rings during
    /// untrusted wire deserialization).
    pub fn validate_production_security(&self) -> Result<(), OmrError> {
        if self.bfv.n < 16_384 {
            return Err(OmrError::InvalidParams(
                "production BFV ring degree N must be >= 16384",
            ));
        }
        if self.bfv.moduli.len() < 7 {
            return Err(OmrError::InvalidParams(
                "production BFV must have >= 7 RNS limbs",
            ));
        }
        // Explicit HE-Standard 128-bit RLWE security cap on `log2(Q * p_0)` vs ring degree `N`
        // (for ternary secret & `eta >= 2`, `N = 16384` caps `log2(Q * p_0) <= 411`).
        let max_q_ext_bits: u32 =
            ((self.bfv.n as u64).saturating_mul(411) / 16_384).min(u32::MAX as u64) as u32;
        let aux_bits: u32 = if self.bfv.moduli.iter().all(|&q| q > 1 && q < (1u64 << 52)) {
            find_auxiliary_primes(self.bfv.moduli, 1, 1u64 << 15)
                .ok()
                .and_then(|v| v.first().copied())
                .map(ceil_log2_u64)
                .unwrap_or(52)
        } else {
            52
        };
        let total_q_ext_bits: u32 = self
            .bfv
            .moduli
            .iter()
            .fold(aux_bits, |acc, &q| acc.saturating_add(ceil_log2_u64(q)));
        if total_q_ext_bits > max_q_ext_bits {
            return Err(OmrError::InvalidParams(
                "production BFV log2(Q * p_0) exceeds 128-bit RLWE security bound for N",
            ));
        }
        self.validate()?;
        if self.bfv.t < 257 {
            return Err(OmrError::InvalidParams(
                "production BFV plaintext modulus t must be >= 257",
            ));
        }
        if self.bfv.eta < 2 {
            return Err(OmrError::InvalidParams(
                "production BFV noise eta must be >= 2",
            ));
        }
        if self.pvw_n < 512 || self.pvw_m < 512 {
            return Err(OmrError::InvalidParams(
                "production PVW dimensions (n, m) must be >= 512",
            ));
        }
        if self.pvw_ell < 8 {
            return Err(OmrError::InvalidParams(
                "production PVW lane count ell must be >= 8",
            ));
        }
        if self.pvw_eta == 0 || self.pvw_e2_eta == 0 {
            return Err(OmrError::InvalidParams(
                "production PVW noise parameters must be >= 1",
            ));
        }
        if self.pvw_r_weight < 48 {
            return Err(OmrError::InvalidParams(
                "production PVW clue weight pvw_r_weight must be >= 48",
            ));
        }
        Ok(())
    }

    /// Number of BFV polynomial chunks required to pack `pvw_n` PVW secret rows (`1` when
    /// `pvw_n <= bfv.n`).
    #[inline]
    const fn dk_chunks(&self) -> usize {
        self.pvw_n.div_ceil(self.bfv.n)
    }

    /// Number of `F_t` symbols required to encode one payload byte.
    #[inline]
    const fn symbols_per_byte(&self) -> usize {
        if self.bfv.t >= 256 { 1 } else { 2 }
    }
}

/// PVW secret key matrix `S ∈ {-1, 0, 1}^{n x ell}`. Zeroized on drop, non-`Clone`, redacted `Debug`.
pub struct PvwSecretKey {
    n: usize,
    ell: usize,
    /// Row-major `S[r * ell + j]`.
    s: Vec<i8>,
}

impl fmt::Debug for PvwSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PvwSecretKey")
            .field("n", &self.n)
            .field("ell", &self.ell)
            .field("s", &"[REDACTED]")
            .finish()
    }
}

impl Drop for PvwSecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.s);
    }
}

/// Public PVW clue key `(seed, B = A * S + E mod t, tag_pk, tag_kem_ek)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PvwClueKey {
    /// OMR parameter profile.
    pub params: OmrParams,
    /// 32-byte seed expanding public matrix `A ∈ Z_t^{m x n}` via SHAKE128 + [`DOMAIN_OMR_PK`].
    pub seed: [u8; 32],
    /// Row-major matrix `B ∈ Z_t^{m x ell}` (`b[row * ell + j]`).
    pub b: Vec<u16>,
    /// Recipient static X25519 public key used with sender ephemeral keys to key [`OmrPayloadTag`]
    /// without revealing the recipient to passive observers or the untrusted OMR server.
    pub tag_pk: [u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    /// Recipient static ML-KEM-768 encapsulation key (`1184` bytes) combined with `tag_pk` so a
    /// quantum adversary cannot retroactively link or forge historical [`OmrPayloadTag`]s.
    pub tag_kem_ek: Vec<u8>,
}

impl PvwClueKey {
    /// Returns the 32-byte domain-separated fingerprint of this clue key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        let bytes = self.to_bytes();
        domain_hash(DOMAIN_OMR_PK_ID, &[&bytes]).0
    }

    /// Canonical binary encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(100 + self.tag_kem_ek.len() + self.b.len().saturating_mul(2));
        write_header(&mut out, TAG_CLUE_KEY, &self.params);
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&self.tag_pk);
        out.extend_from_slice(&(self.tag_kem_ek.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.tag_kem_ek);
        out.extend_from_slice(&(self.b.len() as u32).to_le_bytes());
        for &v in &self.b {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Strict canonical decoding enforcing [`OmrParams::validate_production_security`] (rejects
    /// weak/toy parameter downgrades, non-canonical X25519 keys, and invalid ML-KEM-768 keys).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OmrError> {
        Self::from_bytes_inner(bytes, None)
    }

    /// Strict canonical decoding pinned to an explicit `expected_params` profile (e.g.
    /// [`OmrParams::PRODUCTION`], [`OmrParams::PRODUCTION_LOW_FP`], or [`OmrParams::TEST_FAST`]).
    pub fn from_bytes_for_params(
        bytes: &[u8],
        expected_params: &OmrParams,
    ) -> Result<Self, OmrError> {
        expected_params.validate()?;
        Self::from_bytes_inner(bytes, Some(expected_params))
    }

    fn from_bytes_inner(
        bytes: &[u8],
        expected_params: Option<&OmrParams>,
    ) -> Result<Self, OmrError> {
        let mut r = Reader::new(bytes);
        let params = r.read_header(TAG_CLUE_KEY, expected_params)?;
        let expected_b = params
            .pvw_m
            .checked_mul(params.pvw_ell)
            .ok_or(OmrError::InvalidEncoding("clue key size overflow"))?;
        let expected_body_bytes = 32usize
            .checked_add(OMR_TAG_EPHEMERAL_PK_BYTES)
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(OMR_TAG_KEM_EK_BYTES))
            .and_then(|v| v.checked_add(4))
            .and_then(|v| {
                expected_b
                    .checked_mul(2)
                    .and_then(|b_bytes| v.checked_add(b_bytes))
            })
            .ok_or(OmrError::InvalidEncoding("clue key size overflow"))?;
        if r.remaining() != expected_body_bytes {
            return Err(OmrError::InvalidEncoding("clue key length mismatch"));
        }
        let seed = r.read_array::<32>()?;
        let tag_pk = r.read_array::<OMR_TAG_EPHEMERAL_PK_BYTES>()?;
        if !is_canonical_high_order_x25519_point(&tag_pk) {
            return Err(OmrError::InvalidEncoding(
                "non-canonical or low-order clue key tag_pk",
            ));
        }
        let kem_ek_len = r.read_u32()? as usize;
        if kem_ek_len != OMR_TAG_KEM_EK_BYTES {
            return Err(OmrError::InvalidEncoding("clue key tag_kem_ek length"));
        }
        let tag_kem_ek = r.take(kem_ek_len)?.to_vec();
        if !ML_KEM_768.check_encapsulation_key(&tag_kem_ek) {
            return Err(OmrError::InvalidEncoding(
                "invalid ML-KEM-768 encapsulation key in clue key",
            ));
        }
        let count = r.read_u32()? as usize;
        if count != expected_b {
            return Err(OmrError::InvalidEncoding("clue key B length mismatch"));
        }
        let b = r.read_u16_vec_bounded(count, params.bfv.t as u16)?;
        r.finish()?;
        Ok(Self {
            params,
            seed,
            b,
            tag_pk,
            tag_kem_ek,
        })
    }
}

/// Public detection key supplied to an untrusted server for oblivious scanning.
///
/// Packs each PVW secret lane `S_{*, j}` into polynomial coefficients (`ceil(pvw_n / N) * ell`
/// BFV ciphertexts; for [`OmrParams::PRODUCTION`] this is just `8` ciphertexts)
/// together with `log2(N)` negacyclic Galois trace keys over `Q * p_0`.
#[derive(Clone, Debug, Eq)]
pub struct DetectionKey {
    /// OMR parameter profile.
    pub params: OmrParams,
    /// Polynomial-packed BFV encryptions of `S_{c*N + r, j} mod t`
    /// (`dk[c * ell + j]`, length `params.dk_chunks() * params.pvw_ell`).
    pub dk: Vec<BfvCiphertext>,
    /// BFV hybrid `Q * p_0` relinearization key.
    pub rlk: RelinearizationKey,
    /// `log2(N)` negacyclic Galois trace keys (`g_j = N / 2^j + 1`) over `Q * p_0`.
    pub galois_keys: Vec<GaloisKey>,
    /// BFV public key.
    pub pk_bfv: BfvPublicKey,
    /// Optional 32-byte public PRG seed expanding `pk_bfv.a`, `rlk` `ak`, `galois_keys` `ak`,
    /// and `dk` `c1` under [`DOMAIN_OMR_PRG_KEY_EXPAND`] for ~2x smaller `XOMRK2` serialization.
    pub a_seed: Option<[u8; 32]>,
}

impl PartialEq for DetectionKey {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params
            && self.dk == other.dk
            && self.rlk == other.rlk
            && self.galois_keys == other.galois_keys
            && self.pk_bfv == other.pk_bfv
    }
}

impl DetectionKey {
    /// Canonical binary encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_header(&mut out, TAG_DETECTION_KEY, &self.params);
        write_rns(&mut out, &self.pk_bfv.b);
        write_rns(&mut out, &self.pk_bfv.a);
        out.extend_from_slice(&(self.rlk.keys.len() as u32).to_le_bytes());
        for (rk0, rk1) in &self.rlk.keys {
            write_rns(&mut out, rk0);
            write_rns(&mut out, rk1);
        }
        out.extend_from_slice(&(self.galois_keys.len() as u32).to_le_bytes());
        for gk in &self.galois_keys {
            out.extend_from_slice(&gk.step.to_le_bytes());
            out.extend_from_slice(&(gk.keys.len() as u32).to_le_bytes());
            for (k0, k1) in &gk.keys {
                write_rns(&mut out, k0);
                write_rns(&mut out, k1);
            }
        }
        out.extend_from_slice(&(self.dk.len() as u32).to_le_bytes());
        for ct in &self.dk {
            write_ct(&mut out, ct);
        }
        out
    }

    /// PRG-seeded compressed binary encoding (`XOMRK2`), storing `a_seed` (32 bytes) plus only
    /// the `b`/first-component polynomials (`pk_bfv.b`, `rlk` `rk0`, `galois_keys` `k0`, `dk` `c0`)
    /// and omitting all uniform `a` polynomials (~50% wire size reduction with bit-exact
    /// reconstruction).
    pub fn to_compressed_bytes(&self) -> Result<Vec<u8>, OmrError> {
        self.params.validate()?;
        let a_seed = self.a_seed.ok_or(OmrError::InvalidEncoding(
            "detection key lacks PRG a_seed for XOMRK2 compression",
        ))?;
        let n = self.params.bfv.n;
        let l = self.params.bfv.moduli.len();
        let ext_l = l + 1;
        let log_n = n.trailing_zeros() as usize;
        let expected_dk = self.params.dk_chunks() * self.params.pvw_ell;
        if !self.pk_bfv.b.matches_dims(n, l)
            || self.rlk.keys.len() != l
            || self.rlk.keys.iter().any(|(b, _)| !b.matches_dims(n, ext_l))
            || self.galois_keys.len() != log_n
            || self.galois_keys.iter().enumerate().any(|(j, gk)| {
                gk.step != ((n >> j) + 1) as u32
                    || gk.keys.len() != l
                    || gk.keys.iter().any(|(b, _)| !b.matches_dims(n, ext_l))
            })
            || self.dk.len() != expected_dk
            || self.dk.iter().any(|ct| !ct.c0.matches_dims(n, l))
        {
            return Err(OmrError::DimensionMismatch(
                "detection key dimensions invalid for XOMRK2 compression",
            ));
        }
        let body_len = Self::compressed_body_bytes(&self.params)?;
        let header_est = OMR_COMPRESSED_DK_MAGIC.len() + 25 + l * 8;
        let total = header_est
            .checked_add(body_len)
            .ok_or(OmrError::InvalidEncoding(
                "compressed detection key overflow",
            ))?;
        if total > MAX_OMR_COMPRESSED_DK_BYTES {
            return Err(OmrError::InvalidEncoding(
                "compressed detection key exceeds MAX_OMR_COMPRESSED_DK_BYTES",
            ));
        }

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&OMR_COMPRESSED_DK_MAGIC);
        write_params_body(&mut out, &self.params);
        out.extend_from_slice(&a_seed);
        write_rns(&mut out, &self.pk_bfv.b);
        out.extend_from_slice(&(self.rlk.keys.len() as u32).to_le_bytes());
        for (rk0, _) in &self.rlk.keys {
            write_rns(&mut out, rk0);
        }
        out.extend_from_slice(&(self.galois_keys.len() as u32).to_le_bytes());
        for gk in &self.galois_keys {
            out.extend_from_slice(&gk.step.to_le_bytes());
            out.extend_from_slice(&(gk.keys.len() as u32).to_le_bytes());
            for (k0, _) in &gk.keys {
                write_rns(&mut out, k0);
            }
        }
        out.extend_from_slice(&(self.dk.len() as u32).to_le_bytes());
        for ct in &self.dk {
            write_rns(&mut out, &ct.c0);
        }
        debug_assert_eq!(out.len(), total);
        Ok(out)
    }

    fn compressed_body_bytes(params: &OmrParams) -> Result<usize, OmrError> {
        let n = params.bfv.n;
        let l = params.bfv.moduli.len();
        let ext_l = l
            .checked_add(1)
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let log_n = n.trailing_zeros() as usize;
        let expected_dk = params
            .dk_chunks()
            .checked_mul(params.pvw_ell)
            .ok_or(OmrError::InvalidEncoding("dk size overflow"))?;
        let rns_base_bytes = n
            .checked_mul(l)
            .and_then(|v| v.checked_mul(8))
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let rns_ext_bytes = n
            .checked_mul(ext_l)
            .and_then(|v| v.checked_mul(8))
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let ksk_b_vec_bytes = l
            .checked_mul(rns_ext_bytes)
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let gk_entry_bytes = 8usize
            .checked_add(ksk_b_vec_bytes)
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        32usize // a_seed
            .checked_add(rns_base_bytes) // pk_b
            .and_then(|v| v.checked_add(4)) // rlk_len
            .and_then(|v| v.checked_add(ksk_b_vec_bytes)) // rlk rk0 entries
            .and_then(|v| v.checked_add(4)) // gk_count
            .and_then(|v| {
                log_n
                    .checked_mul(gk_entry_bytes)
                    .and_then(|gk_all| v.checked_add(gk_all))
            })
            .and_then(|v| v.checked_add(4)) // dk_len
            .and_then(|v| {
                expected_dk
                    .checked_mul(rns_base_bytes)
                    .and_then(|dk_all| v.checked_add(dk_all))
            })
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))
    }

    /// Strict canonical `XOMRK2` compressed decoding enforcing
    /// [`OmrParams::validate_production_security`] and [`MAX_OMR_COMPRESSED_DK_BYTES`].
    pub fn from_compressed_bytes(bytes: &[u8]) -> Result<Self, OmrError> {
        Self::from_compressed_bytes_inner(bytes, None)
    }

    /// Strict canonical `XOMRK2` compressed decoding pinned to an explicit `expected_params`
    /// profile (e.g., [`OmrParams::PRODUCTION`], [`OmrParams::PRODUCTION_LOW_FP`], or
    /// [`OmrParams::TEST_FAST`]).
    pub fn from_compressed_bytes_for_params(
        bytes: &[u8],
        expected_params: &OmrParams,
    ) -> Result<Self, OmrError> {
        expected_params.validate()?;
        Self::from_compressed_bytes_inner(bytes, Some(expected_params))
    }

    fn from_compressed_bytes_inner(
        bytes: &[u8],
        expected_params: Option<&OmrParams>,
    ) -> Result<Self, OmrError> {
        if bytes.len() > MAX_OMR_COMPRESSED_DK_BYTES {
            return Err(OmrError::InvalidEncoding(
                "compressed detection key exceeds MAX_OMR_COMPRESSED_DK_BYTES",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.read_array::<6>()? != OMR_COMPRESSED_DK_MAGIC {
            return Err(OmrError::InvalidEncoding("bad XOMRK2 magic"));
        }
        let params = r.read_params_body(expected_params)?;
        let expected_body_bytes = Self::compressed_body_bytes(&params)?;
        if r.remaining() != expected_body_bytes {
            return Err(OmrError::InvalidEncoding(
                "compressed detection key length mismatch",
            ));
        }

        let n = params.bfv.n;
        let moduli = params.bfv.moduli;
        let log_n = n.trailing_zeros() as usize;
        let expected_dk = params.dk_chunks() * params.pvw_ell;

        let ctx = BfvContext::new(params.bfv)?;
        let ext_moduli = ctx.ext_moduli();

        let a_seed = r.read_array::<32>()?;
        let pk_b = r.read_rns(n, moduli)?;
        let pk_a = expand_pk_a(&a_seed, &params);

        let rlk_len = r.read_u32()? as usize;
        if rlk_len != moduli.len() {
            return Err(OmrError::InvalidEncoding("rlk length mismatch"));
        }
        let mut keys = Vec::with_capacity(rlk_len);
        for k in 0..rlk_len {
            let rk0 = r.read_rns(n, ext_moduli)?;
            let rk1 = expand_rlk_a(&a_seed, &params, ext_moduli, k);
            keys.push((rk0, rk1));
        }

        let gk_count = r.read_u32()? as usize;
        if gk_count != log_n {
            return Err(OmrError::InvalidEncoding("galois key count mismatch"));
        }
        let mut galois_keys = Vec::with_capacity(gk_count);
        for j in 0..gk_count {
            let step = r.read_u32()?;
            let expected_step = ((n >> j) + 1) as u32;
            if step != expected_step {
                return Err(OmrError::InvalidEncoding("galois key step mismatch"));
            }
            let klen = r.read_u32()? as usize;
            if klen != moduli.len() {
                return Err(OmrError::InvalidEncoding("galois ksk length mismatch"));
            }
            let mut gkeys = Vec::with_capacity(klen);
            for k in 0..klen {
                let k0 = r.read_rns(n, ext_moduli)?;
                let k1 = expand_galois_a(&a_seed, &params, ext_moduli, step, k);
                gkeys.push((k0, k1));
            }
            galois_keys.push(GaloisKey { step, keys: gkeys });
        }

        let dk_len = r.read_u32()? as usize;
        if dk_len != expected_dk {
            return Err(OmrError::InvalidEncoding("dk length mismatch"));
        }
        let mut dk = Vec::with_capacity(dk_len);
        for idx in 0..dk_len {
            let c0 = r.read_rns(n, moduli)?;
            let c1 = expand_dk_c1(&a_seed, &params, idx);
            dk.push(BfvCiphertext { c0, c1 });
        }
        r.finish()?;
        Ok(Self {
            params,
            dk,
            rlk: RelinearizationKey { keys },
            galois_keys,
            pk_bfv: BfvPublicKey { b: pk_b, a: pk_a },
            a_seed: Some(a_seed),
        })
    }

    /// Strict canonical decoding enforcing [`OmrParams::validate_production_security`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OmrError> {
        Self::from_bytes_inner(bytes, None)
    }

    /// Strict canonical decoding pinned to an explicit `expected_params` profile.
    pub fn from_bytes_for_params(
        bytes: &[u8],
        expected_params: &OmrParams,
    ) -> Result<Self, OmrError> {
        expected_params.validate()?;
        Self::from_bytes_inner(bytes, Some(expected_params))
    }

    fn from_bytes_inner(
        bytes: &[u8],
        expected_params: Option<&OmrParams>,
    ) -> Result<Self, OmrError> {
        let mut r = Reader::new(bytes);
        let params = r.read_header(TAG_DETECTION_KEY, expected_params)?;
        let n = params.bfv.n;
        let moduli = params.bfv.moduli;
        let l = moduli.len();
        let ext_l = l
            .checked_add(1)
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let log_n = n.trailing_zeros() as usize;
        let expected_dk = params
            .dk_chunks()
            .checked_mul(params.pvw_ell)
            .ok_or(OmrError::InvalidEncoding("dk size overflow"))?;

        // Validate exact serialized body length BEFORE constructing `BfvContext::new` (which
        // allocates NTT tables and searches auxiliary primes) to kill pre-length-check DoS.
        let rns_base_bytes = n
            .checked_mul(l)
            .and_then(|v| v.checked_mul(8))
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let rns_ext_bytes = n
            .checked_mul(ext_l)
            .and_then(|v| v.checked_mul(8))
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let ct_bytes = rns_base_bytes
            .checked_mul(2)
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let ksk_pair_bytes = rns_ext_bytes
            .checked_mul(2)
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let ksk_vec_bytes = l
            .checked_mul(ksk_pair_bytes)
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let gk_entry_bytes = 8usize
            .checked_add(ksk_vec_bytes)
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        let expected_body_bytes = ct_bytes // pk_b + pk_a
            .checked_add(4) // rlk_len
            .and_then(|v| v.checked_add(ksk_vec_bytes)) // rlk entries
            .and_then(|v| v.checked_add(4)) // gk_count
            .and_then(|v| {
                log_n
                    .checked_mul(gk_entry_bytes)
                    .and_then(|gk_all| v.checked_add(gk_all))
            })
            .and_then(|v| v.checked_add(4)) // dk_len
            .and_then(|v| {
                expected_dk
                    .checked_mul(ct_bytes)
                    .and_then(|dk_all| v.checked_add(dk_all))
            })
            .ok_or(OmrError::InvalidEncoding("detection key size overflow"))?;
        if r.remaining() != expected_body_bytes {
            return Err(OmrError::InvalidEncoding("detection key length mismatch"));
        }

        let ctx = BfvContext::new(params.bfv)?;
        let ext_moduli = ctx.ext_moduli();
        let pk_b = r.read_rns(n, moduli)?;
        let pk_a = r.read_rns(n, moduli)?;
        let rlk_len = r.read_u32()? as usize;
        if rlk_len != moduli.len() {
            return Err(OmrError::InvalidEncoding("rlk length mismatch"));
        }
        let mut keys = Vec::with_capacity(rlk_len);
        for _ in 0..rlk_len {
            let rk0 = r.read_rns(n, ext_moduli)?;
            let rk1 = r.read_rns(n, ext_moduli)?;
            keys.push((rk0, rk1));
        }

        let gk_count = r.read_u32()? as usize;
        if gk_count != log_n {
            return Err(OmrError::InvalidEncoding("galois key count mismatch"));
        }
        let mut galois_keys = Vec::with_capacity(gk_count);
        for j in 0..gk_count {
            let step = r.read_u32()?;
            let expected_step = ((n >> j) + 1) as u32;
            if step != expected_step {
                return Err(OmrError::InvalidEncoding("galois key step mismatch"));
            }
            let klen = r.read_u32()? as usize;
            if klen != moduli.len() {
                return Err(OmrError::InvalidEncoding("galois ksk length mismatch"));
            }
            let mut gkeys = Vec::with_capacity(klen);
            for _ in 0..klen {
                let k0 = r.read_rns(n, ext_moduli)?;
                let k1 = r.read_rns(n, ext_moduli)?;
                gkeys.push((k0, k1));
            }
            galois_keys.push(GaloisKey { step, keys: gkeys });
        }

        let dk_len = r.read_u32()? as usize;
        if dk_len != expected_dk {
            return Err(OmrError::InvalidEncoding("dk length mismatch"));
        }
        let mut dk = Vec::with_capacity(dk_len);
        for _ in 0..dk_len {
            dk.push(r.read_ct(n, moduli)?);
        }
        r.finish()?;
        Ok(Self {
            params,
            dk,
            rlk: RelinearizationKey { keys },
            galois_keys,
            pk_bfv: BfvPublicKey { b: pk_b, a: pk_a },
            a_seed: None,
        })
    }
}

/// Recipient secret key for decrypting compressed OMR digests.
///
/// Zeroized on drop, non-`Clone`, redacted `Debug`.
pub struct OmrSecretKey {
    /// OMR parameter profile.
    pub params: OmrParams,
    /// Underlying BFV secret key.
    pub bfv_sk: BfvSecretKey,
    /// Underlying PVW secret key.
    pub pvw_sk: PvwSecretKey,
    /// Static X25519 secret key used to authenticate recovered [`OmrPayloadTag`]s.
    tag_sk: [u8; 32],
    /// Matching static X25519 public key (bound into the MAC transcript).
    tag_pk: [u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    /// Prepared static ML-KEM-768 decapsulation key (hybrid PQ defense for [`OmrPayloadTag`]).
    tag_kem_dk: PreparedMlKemDecapsKey,
    /// Matching static ML-KEM-768 encapsulation key (bound into the MAC transcript).
    tag_kem_ek: Vec<u8>,
    clue_key_hash: [u8; 32],
}

impl OmrSecretKey {
    /// Returns the recipient's clue-key fingerprint (public identifier; never used as a MAC key).
    #[must_use]
    pub const fn clue_key_fingerprint(&self) -> &[u8; 32] {
        &self.clue_key_hash
    }

    /// Decrypts a PVW clue's centered residual `b - a * S ∈ [-(t-1)/2, (t-1)/2]` per lane.
    pub fn decrypt_clue_residuals(&self, clue: &OmrClue) -> Result<Vec<i32>, OmrError> {
        let n = self.params.pvw_n;
        let ell = self.params.pvw_ell;
        let t = self.params.bfv.t;
        if clue.a.len() != n || clue.b.len() != ell {
            return Err(OmrError::DimensionMismatch("clue dimensions"));
        }
        let half = (t / 2) as i64;
        let mut out = Vec::with_capacity(ell);
        for j in 0..ell {
            let mut dot = 0i64;
            for r in 0..n {
                dot += (clue.a[r] as i64) * (self.pvw_sk.s[r * ell + j] as i64);
            }
            let diff = (clue.b[j] as i64 - dot).rem_euclid(t as i64);
            let centered = if diff <= half { diff } else { diff - t as i64 };
            out.push(centered as i32);
        }
        Ok(out)
    }
}

impl fmt::Debug for OmrSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OmrSecretKey")
            .field("params", &self.params)
            .field("bfv_sk", &self.bfv_sk)
            .field("pvw_sk", &self.pvw_sk)
            .field("tag_sk", &"[REDACTED]")
            .field("tag_kem_dk", &"[REDACTED]")
            .finish()
    }
}

impl Drop for OmrSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.tag_sk);
        zeroize_bytes(&mut self.clue_key_hash);
    }
}

/// Key-private PVW clue attached to a published message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrClue {
    /// Vector `a = r^T A mod t` (length `pvw_n`).
    pub a: Vec<u16>,
    /// Vector `b = r^T B + e2 mod t` (length `pvw_ell`).
    pub b: Vec<u16>,
}

impl OmrClue {
    /// Canonical binary encoding.
    #[must_use]
    pub fn to_bytes(&self, params: &OmrParams) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + (self.a.len() + self.b.len()) * 2);
        write_header(&mut out, TAG_CLUE, params);
        out.extend_from_slice(&(self.a.len() as u32).to_le_bytes());
        for &v in &self.a {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(self.b.len() as u32).to_le_bytes());
        for &v in &self.b {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Strict canonical decoding enforcing [`OmrParams::validate_production_security`].
    pub fn from_bytes(bytes: &[u8]) -> Result<(OmrParams, Self), OmrError> {
        Self::from_bytes_inner(bytes, None)
    }

    /// Strict canonical decoding pinned to an explicit `expected_params` profile.
    pub fn from_bytes_for_params(
        bytes: &[u8],
        expected_params: &OmrParams,
    ) -> Result<(OmrParams, Self), OmrError> {
        expected_params.validate()?;
        Self::from_bytes_inner(bytes, Some(expected_params))
    }

    fn from_bytes_inner(
        bytes: &[u8],
        expected_params: Option<&OmrParams>,
    ) -> Result<(OmrParams, Self), OmrError> {
        let mut r = Reader::new(bytes);
        let params = r.read_header(TAG_CLUE, expected_params)?;
        let expected_body_bytes = 4usize
            .checked_add(
                params
                    .pvw_n
                    .checked_mul(2)
                    .ok_or(OmrError::InvalidEncoding("clue size overflow"))?,
            )
            .and_then(|v| v.checked_add(4))
            .and_then(|v| {
                params
                    .pvw_ell
                    .checked_mul(2)
                    .and_then(|b_bytes| v.checked_add(b_bytes))
            })
            .ok_or(OmrError::InvalidEncoding("clue size overflow"))?;
        if r.remaining() != expected_body_bytes {
            return Err(OmrError::InvalidEncoding("clue length mismatch"));
        }
        let alen = r.read_u32()? as usize;
        if alen != params.pvw_n {
            return Err(OmrError::InvalidEncoding("clue a length mismatch"));
        }
        let a = r.read_u16_vec_bounded(alen, params.bfv.t as u16)?;
        let blen = r.read_u32()? as usize;
        if blen != params.pvw_ell {
            return Err(OmrError::InvalidEncoding("clue b length mismatch"));
        }
        let b = r.read_u16_vec_bounded(blen, params.bfv.t as u16)?;
        r.finish()?;
        Ok((params, Self { a, b }))
    }
}

/// Hybrid post-quantum (`X25519 + ML-KEM-768`), index-bound payload integrity tag.
///
/// Keyed by BOTH `x25519(ephemeral_sk, recipient_tag_pk)` AND `ML-KEM-768.Encaps(recipient_tag_kem_ek)`
/// and domain-bound to the item's batch `index` and `payload`:
/// - Neither passive observers nor a future quantum adversary (CRQC solving X25519 ECDLP) can
///   retroactively link historical items to recipients or forge tags (`ID-05`).
/// - An untrusted OMR server cannot shift or spoof [`RecoveredMessage::index`] without invalidating
///   the MAC (`ID-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrPayloadTag {
    /// Fresh sender ephemeral X25519 public key (`32` bytes).
    pub ephemeral_pk: [u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    /// Fresh sender ML-KEM-768 ciphertext (`1088` bytes).
    pub kem_ct: Vec<u8>,
    /// 64-bit domain-separated MAC keyed by `(x25519_shared, kem_shared)` and bound to `index`.
    pub mac: [u8; OMR_TAG_BYTES],
}

/// A published message item scanned by the OMR server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrItem {
    /// Key-private PVW clue.
    pub clue: OmrClue,
    /// Fixed-length payload bytes (all items in a batch must share the same length).
    pub payload: Vec<u8>,
    /// Secret-keyed integrity tag computed via [`compute_payload_tag`].
    pub tag: OmrPayloadTag,
}

/// A message recovered by the recipient after decrypting and authenticating an [`OmrDigest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredMessage {
    /// Zero-based index of the item in the scanned batch.
    pub index: usize,
    /// Authenticated payload bytes.
    pub payload: Vec<u8>,
}

/// Expands the public PVW matrix `A ∈ Z_t^{m x n}` deterministically from `seed`.
fn expand_pvw_a(params: &OmrParams, seed: &[u8; 32]) -> Vec<u16> {
    let mut xof = Shake128::new();
    xof.update(DOMAIN_OMR_PK.as_bytes());
    xof.update(&[0u8]);
    xof.update(seed);
    xof.update(&(params.pvw_m as u32).to_le_bytes());
    xof.update(&(params.pvw_n as u32).to_le_bytes());
    xof.update(&params.bfv.t.to_le_bytes());
    let mut reader = xof.finalize_xof();
    let total = params.pvw_m * params.pvw_n;
    let mut a = Vec::with_capacity(total);
    for _ in 0..total {
        a.push(sample_uniform_u64(&mut reader, params.bfv.t) as u16);
    }
    a
}

/// Generates a fresh `(OmrSecretKey, PvwClueKey, DetectionKey)` triple using OS entropy.
pub fn keygen(params: OmrParams) -> Result<(OmrSecretKey, PvwClueKey, DetectionKey), OmrError> {
    let mut seed = os_random_32();
    let out = keygen_from_seed(params, seed);
    zeroize_bytes(&mut seed);
    out
}

/// Deterministically generates `(OmrSecretKey, PvwClueKey, DetectionKey)` from `seed`.
pub fn keygen_from_seed(
    params: OmrParams,
    seed: [u8; 32],
) -> Result<(OmrSecretKey, PvwClueKey, DetectionKey), OmrError> {
    params.validate()?;
    let ctx = BfvContext::new(params.bfv)?;
    let mut rng = prg_reader(b"OMR.KEYGEN", &seed);

    let mut bfv_seed = [0u8; 32];
    let mut dk_a_seed = [0u8; 32];
    rng.squeeze(&mut bfv_seed);
    rng.squeeze(&mut dk_a_seed);
    let (bfv_sk, pk_bfv, rlk, s_rns_ntt, s_ext_ntt) =
        ctx.keygen_from_seed_with_a_seed(bfv_seed, &dk_a_seed, &params);
    zeroize_bytes(&mut bfv_seed);

    let mut a_seed = [0u8; 32];
    rng.squeeze(&mut a_seed);
    let a = expand_pvw_a(&params, &a_seed);

    let n = params.pvw_n;
    let m = params.pvw_m;
    let ell = params.pvw_ell;
    let t = params.bfv.t;
    let s = sample_ternary_vec(&mut rng, n * ell);

    let mut b = vec![0u16; m * ell];
    for row in 0..m {
        for j in 0..ell {
            let mut acc = 0i64;
            for r in 0..n {
                acc += (a[row * n + r] as i64) * (s[r * ell + j] as i64);
            }
            let e = sample_cbd(&mut rng, params.pvw_eta) as i64;
            b[row * ell + j] = (acc + e).rem_euclid(t as i64) as u16;
        }
    }

    let (tag_sk, tag_pk) = loop {
        let mut cand_sk = [0u8; 32];
        rng.squeeze(&mut cand_sk);
        let cand_pk = x25519_basepoint(&cand_sk);
        if is_canonical_high_order_x25519_point(&cand_pk) {
            break (cand_sk, cand_pk);
        }
        zeroize_bytes(&mut cand_sk);
    };

    let mut kem_d = [0u8; 32];
    let mut kem_z = [0u8; 32];
    rng.squeeze(&mut kem_d);
    rng.squeeze(&mut kem_z);
    let (tag_kem_ek, raw_kem_dk) = ML_KEM_768.keygen_internal(&kem_d, &kem_z);
    zeroize_bytes(&mut kem_d);
    zeroize_bytes(&mut kem_z);
    let tag_kem_dk = ML_KEM_768
        .prepare_decapsulation_key(&raw_kem_dk)
        .map_err(|_| OmrError::Arithmetic("failed to prepare ML-KEM-768 decapsulation key"))?;
    drop(raw_kem_dk);

    let galois_keys = ctx
        .keygen_galois_trace_keys_with_a_seed(&bfv_sk, &s_ext_ntt, &mut rng, &dk_a_seed, &params);
    zeroize_slice(&mut { s_ext_ntt }.data);

    let clue_key = PvwClueKey {
        params,
        seed: a_seed,
        b,
        tag_pk,
        tag_kem_ek: tag_kem_ek.clone(),
    };
    let clue_key_hash = clue_key.fingerprint();

    // Pack each PVW secret lane `S_{c*N + r, j}` into polynomial coefficients of `ceil(n/N)`
    // BFV ciphertexts (just `ell` ciphertexts whenever `pvw_n <= bfv.n`), using PRG-expanded
    // `c1` polynomials from `dk_a_seed` so `DetectionKey::to_compressed_bytes` cuts wire size 2x.
    let chunks = params.dk_chunks();
    let bfv_n = params.bfv.n;
    let mut dk = Vec::with_capacity(chunks * ell);
    for c in 0..chunks {
        let start = c * bfv_n;
        let end = (start + bfv_n).min(n);
        for j in 0..ell {
            let mut coeffs = vec![0u64; bfv_n];
            for r in start..end {
                coeffs[r - start] = (s[r * ell + j] as i64).rem_euclid(t as i64) as u64;
            }
            let dk_idx = c * ell + j;
            let c1 = expand_dk_c1(&dk_a_seed, &params, dk_idx);
            dk.push(ctx.encrypt_pt_symmetric_with_a(
                &s_rns_ntt,
                &BfvPlaintext { coeffs },
                c1,
                &mut rng,
            ));
        }
    }
    zeroize_slice(&mut { s_rns_ntt }.data);

    let sk = OmrSecretKey {
        params,
        bfv_sk,
        pvw_sk: PvwSecretKey { n, ell, s },
        tag_sk,
        tag_pk,
        tag_kem_dk,
        tag_kem_ek,
        clue_key_hash,
    };
    let detection_key = DetectionKey {
        params,
        dk,
        rlk,
        galois_keys,
        pk_bfv,
        a_seed: Some(dk_a_seed),
    };
    Ok((sk, clue_key, detection_key))
}

/// Generates a fresh PVW clue for `clue_key` using OS entropy.
pub fn generate_clue(clue_key: &PvwClueKey) -> Result<OmrClue, OmrError> {
    let mut seed = os_random_32();
    let clue = generate_clue_from_seed(clue_key, seed);
    zeroize_bytes(&mut seed);
    clue
}

/// Deterministically generates a PVW clue for `clue_key` from `seed`.
pub fn generate_clue_from_seed(clue_key: &PvwClueKey, seed: [u8; 32]) -> Result<OmrClue, OmrError> {
    let params = clue_key.params;
    params.validate()?;
    let n = params.pvw_n;
    let m = params.pvw_m;
    let ell = params.pvw_ell;
    let t = params.bfv.t as i64;
    if clue_key.b.len() != m * ell {
        return Err(OmrError::DimensionMismatch("clue_key.b"));
    }

    let mat_a = expand_pvw_a(&params, &clue_key.seed);
    let mut rng = prg_reader(b"OMR.CLUE", &seed);
    let mut r_vec = if params.pvw_r_weight > 0 {
        sample_sparse_ternary_vec(&mut rng, m, params.pvw_r_weight)
    } else {
        loop {
            let v = sample_ternary_vec(&mut rng, m);
            if v.iter().any(|&x| x != 0) {
                break v;
            }
        }
    };

    let mut a = vec![0i64; n];
    let mut b = vec![0i64; ell];
    for (row, &rv) in r_vec.iter().enumerate() {
        if rv == 0 {
            continue;
        }
        let sign = rv as i64;
        let a_row = &mat_a[row * n..(row + 1) * n];
        for (dst, &av) in a.iter_mut().zip(a_row.iter()) {
            *dst += sign * av as i64;
        }
        let b_row = &clue_key.b[row * ell..(row + 1) * ell];
        for (dst, &bv) in b.iter_mut().zip(b_row.iter()) {
            *dst += sign * bv as i64;
        }
    }
    zeroize_slice(&mut r_vec);

    if params.pvw_e2_eta > 0 {
        for dst in &mut b {
            *dst += sample_cbd(&mut rng, params.pvw_e2_eta) as i64;
        }
    }
    let a = a.into_iter().map(|v| v.rem_euclid(t) as u16).collect();
    let b = b.into_iter().map(|v| v.rem_euclid(t) as u16).collect();
    Ok(OmrClue { a, b })
}

#[allow(clippy::too_many_arguments)]
fn compute_mac_from_shared(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pk: &[u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    kem_ct: &[u8],
    recipient_tag_pk: &[u8; OMR_TAG_EPHEMERAL_PK_BYTES],
    recipient_tag_kem_ek: &[u8],
    index: usize,
    payload: &[u8],
) -> [u8; OMR_TAG_BYTES] {
    let index_le = (index as u64).to_le_bytes();
    let h = domain_hash(
        DOMAIN_OMR_TAG,
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pk,
            kem_ct,
            recipient_tag_pk,
            recipient_tag_kem_ek,
            &index_le,
            payload,
        ],
    );
    let mut mac = [0u8; OMR_TAG_BYTES];
    mac.copy_from_slice(&h.0[..OMR_TAG_BYTES]);
    mac
}

/// Computes a key-private, hybrid post-quantum (`X25519 + ML-KEM-768`), index-bound 64-bit payload
/// integrity tag for `clue_key` using fresh OS entropy.
pub fn compute_payload_tag(
    clue_key: &PvwClueKey,
    index: usize,
    payload: &[u8],
) -> Result<OmrPayloadTag, OmrError> {
    let mut seed = os_random_32();
    let tag = compute_payload_tag_from_seed(clue_key, index, payload, seed);
    zeroize_bytes(&mut seed);
    tag
}

/// Deterministic variant of [`compute_payload_tag`] deriving the ephemeral X25519 secret and
/// ML-KEM-768 encapsulation seed from `seed`.
pub fn compute_payload_tag_from_seed(
    clue_key: &PvwClueKey,
    index: usize,
    payload: &[u8],
    seed: [u8; 32],
) -> Result<OmrPayloadTag, OmrError> {
    if !is_canonical_high_order_x25519_point(&clue_key.tag_pk) {
        return Err(OmrError::InvalidParams(
            "non-canonical or low-order clue_key.tag_pk",
        ));
    }
    if !ML_KEM_768.check_encapsulation_key(&clue_key.tag_kem_ek) {
        return Err(OmrError::InvalidParams(
            "invalid ML-KEM-768 encapsulation key in clue_key.tag_kem_ek",
        ));
    }
    let mut rng = prg_reader(b"OMR.TAG_EPH", &seed);
    let mut eph_sk = [0u8; 32];
    let mut kem_m = [0u8; 32];
    rng.squeeze(&mut eph_sk);
    rng.squeeze(&mut kem_m);

    let ephemeral_pk = x25519_basepoint(&eph_sk);
    let mut x25519_shared = x25519(&eph_sk, &clue_key.tag_pk);
    zeroize_bytes(&mut eph_sk);
    if !is_canonical_high_order_x25519_point(&ephemeral_pk)
        || ct_eq_slice(&x25519_shared, &[0u8; 32])
    {
        zeroize_bytes(&mut x25519_shared);
        zeroize_bytes(&mut kem_m);
        return Err(OmrError::Arithmetic(
            "degenerate X25519 shared secret for OMR tag",
        ));
    }

    let (mut kem_shared, kem_ct) = ML_KEM_768
        .encapsulate_internal_unchecked(&clue_key.tag_kem_ek, &kem_m)
        .map_err(|_| {
            zeroize_bytes(&mut x25519_shared);
            zeroize_bytes(&mut kem_m);
            OmrError::InvalidParams("ML-KEM-768 encapsulation failed")
        })?;
    zeroize_bytes(&mut kem_m);

    let mac = compute_mac_from_shared(
        &x25519_shared,
        &kem_shared,
        &ephemeral_pk,
        &kem_ct,
        &clue_key.tag_pk,
        &clue_key.tag_kem_ek,
        index,
        payload,
    );
    zeroize_bytes(&mut x25519_shared);
    zeroize_bytes(&mut kem_shared);
    Ok(OmrPayloadTag {
        ephemeral_pk,
        kem_ct,
        mac,
    })
}

/// Constant-time verification of a hybrid PQ, index-bound payload integrity tag using [`OmrSecretKey`].
///
/// Requires both the recipient's X25519 secret key (`sk.tag_sk`) and ML-KEM-768 decapsulation key
/// (`sk.tag_kem_dk`), and verifies that `index` matches the exact batch position committed by the
/// sender.
#[must_use]
pub fn verify_payload_tag(
    sk: &OmrSecretKey,
    index: usize,
    payload: &[u8],
    tag: &OmrPayloadTag,
) -> bool {
    if !is_canonical_high_order_x25519_point(&tag.ephemeral_pk) {
        return false;
    }
    if tag.kem_ct.len() != OMR_TAG_KEM_CT_BYTES {
        return false;
    }
    let mut x25519_shared = x25519(&sk.tag_sk, &tag.ephemeral_pk);
    if ct_eq_slice(&x25519_shared, &[0u8; 32]) {
        zeroize_bytes(&mut x25519_shared);
        return false;
    }
    let Ok(mut kem_shared) = ML_KEM_768.decapsulate_prepared(&sk.tag_kem_dk, &tag.kem_ct) else {
        zeroize_bytes(&mut x25519_shared);
        return false;
    };
    let expected = compute_mac_from_shared(
        &x25519_shared,
        &kem_shared,
        &tag.ephemeral_pk,
        &tag.kem_ct,
        &sk.tag_pk,
        &sk.tag_kem_ek,
        index,
        payload,
    );
    zeroize_bytes(&mut x25519_shared);
    zeroize_bytes(&mut kem_shared);
    ct_eq_slice(&expected, &tag.mac)
}

/// Convenience helper constructing an [`OmrItem`] at batch position `index` with a fresh clue and
/// hybrid PQ index-bound integrity tag.
pub fn build_item(
    clue_key: &PvwClueKey,
    index: usize,
    payload: Vec<u8>,
) -> Result<OmrItem, OmrError> {
    let clue = generate_clue(clue_key)?;
    let tag = compute_payload_tag(clue_key, index, &payload)?;
    Ok(OmrItem { clue, payload, tag })
}

/// Deterministic variant of [`build_item`].
pub fn build_item_from_seed(
    clue_key: &PvwClueKey,
    index: usize,
    payload: Vec<u8>,
    seed: [u8; 32],
) -> Result<OmrItem, OmrError> {
    let clue = generate_clue_from_seed(clue_key, seed)?;
    let tag = compute_payload_tag_from_seed(clue_key, index, &payload, seed)?;
    Ok(OmrItem { clue, payload, tag })
}

/// Computes the even range-indicator polynomial `Q(y) ∈ F_t[y]` of degree `<= (t - 1) / 2` such
/// that `Q(x^2) = 1` iff `min(x, t - x) <= r_max`, else `0`, via exact Lagrange interpolation.
fn range_indicator_even_poly(t: u64, r_max: u16) -> Vec<u64> {
    let d = ((t - 1) / 2) as usize;
    let ys: Vec<u64> = (0..=d).map(|k| mul_mod(k as u64, k as u64, t)).collect();
    let mut poly = vec![0u64; d + 1];

    let max_k = (r_max as usize).min(d);
    for k in 0..=max_k {
        let mut basis = vec![0u64; d + 1];
        basis[0] = 1;
        let mut cur_deg = 0usize;
        let mut denom = 1u64;
        for (m, &ym) in ys.iter().enumerate() {
            if m == k {
                continue;
            }
            let neg_ym = neg_mod(ym, t);
            for j in (1..=cur_deg + 1).rev() {
                basis[j] = add_mod(basis[j - 1], mul_mod(basis[j], neg_ym, t), t);
            }
            basis[0] = mul_mod(basis[0], neg_ym, t);
            cur_deg += 1;
            denom = mul_mod(denom, sub_mod(ys[k], ym, t), t);
        }
        let inv_denom = mod_inv_prime(denom, t);
        for (dst, &bv) in poly.iter_mut().zip(basis.iter()) {
            *dst = add_mod(*dst, mul_mod(bv, inv_denom, t), t);
        }
    }

    while poly.len() > 1 && *poly.last().unwrap_or(&0) == 0 {
        poly.pop();
    }
    poly
}

/// Evaluates `Q(y)` homomorphically via depth-optimal recursive Paterson–Stockmeyer (BSGS).
fn eval_poly_paterson_stockmeyer(
    ctx: &BfvContext,
    rlk: &RelinearizationKey,
    ct_y: &BfvCiphertext,
    coeffs: &[u64],
) -> Result<BfvCiphertext, OmrError> {
    let mut len = coeffs.len();
    while len > 1 && coeffs[len - 1] == 0 {
        len -= 1;
    }
    let coeffs = &coeffs[..len];
    if coeffs.is_empty() || (len == 1 && coeffs[0] == 0) {
        return Ok(BfvCiphertext::zero(ctx.params.n, ctx.params.moduli.len()));
    }
    if len == 1 {
        return Ok(ctx.trivial_scalar(coeffs[0]));
    }
    if len == 2 {
        let mut out = ctx.mul_plain_scalar(ct_y, coeffs[1]);
        out = ctx.add_plain_scalar(&out, coeffs[0]);
        return Ok(out);
    }

    // Choose power-of-two baby-step size `b ≈ sqrt(len)`.
    let mut b = 2usize;
    while (b * 2) * (b * 2) <= len {
        b *= 2;
    }

    // Baby steps `baby[j] = y^j` for `j = 1..=b` in a balanced depth tree (`baby[0]` unused).
    let mut baby: Vec<BfvCiphertext> = Vec::with_capacity(b + 1);
    baby.push(BfvCiphertext::zero(ctx.params.n, ctx.params.moduli.len()));
    baby.push(ct_y.clone());
    for j in 2..=b {
        let left = j / 2;
        let right = j - left;
        let prod = ctx.try_mul_ct(&baby[left], &baby[right], rlk)?;
        baby.push(prod);
    }

    // Giant powers `giant[r] = y^{2^r * b}` while `2^r * b < len`.
    let mut giant = Vec::new();
    let mut cur = baby[b].clone();
    let mut stride = b;
    while stride < len {
        giant.push((stride, cur.clone()));
        stride <<= 1;
        if stride < len {
            cur = ctx.try_mul_ct(&cur, &cur, rlk)?;
        }
    }

    ps_recurse(ctx, rlk, &baby, &giant, coeffs, b)
}

fn ps_recurse(
    ctx: &BfvContext,
    rlk: &RelinearizationKey,
    baby: &[BfvCiphertext],
    giant: &[(usize, BfvCiphertext)],
    coeffs: &[u64],
    b: usize,
) -> Result<BfvCiphertext, OmrError> {
    let mut len = coeffs.len();
    while len > 0 && coeffs[len - 1] == 0 {
        len -= 1;
    }
    if len == 0 {
        return Ok(BfvCiphertext::zero(ctx.params.n, ctx.params.moduli.len()));
    }
    let coeffs = &coeffs[..len];
    if len <= b {
        let mut acc = ctx.trivial_scalar(coeffs[0]);
        for (j, &c) in coeffs.iter().enumerate().skip(1) {
            if c == 0 {
                continue;
            }
            let term = ctx.mul_plain_scalar(&baby[j], c);
            ctx.add_assign(&mut acc, &term);
        }
        return Ok(acc);
    }

    // Largest `s = 2^r * b < len`.
    let Some(&(s, ref ys)) = giant.iter().rev().find(|&&(stride, _)| stride < len) else {
        return Err(OmrError::DimensionMismatch(
            "paterson-stockmeyer giant stride",
        ));
    };
    let lo = &coeffs[..s];
    let hi = &coeffs[s..];

    let hi_term = if hi.len() == 1 {
        ctx.mul_plain_scalar(ys, hi[0])
    } else {
        let hi_val = ps_recurse(ctx, rlk, baby, giant, hi, b)?;
        ctx.try_mul_ct(ys, &hi_val, rlk)?
    };
    let lo_val = ps_recurse(ctx, rlk, baby, giant, lo, b)?;
    Ok(ctx.add(&lo_val, &hi_term))
}

/// Validates every structural and RNS dimension invariant of a [`DetectionKey`] before FHE ops.
fn validate_detection_key(ctx: &BfvContext, dk: &DetectionKey) -> Result<(), OmrError> {
    let params = dk.params;
    let n = params.bfv.n;
    let l = params.bfv.moduli.len();
    if !dk.pk_bfv.b.matches_dims(n, l) || !dk.pk_bfv.a.matches_dims(n, l) {
        return Err(OmrError::DimensionMismatch("detection_key.pk_bfv"));
    }
    ctx.validate_ksk(&dk.rlk.keys, "detection_key.rlk")?;
    ctx.validate_galois_keys(&dk.galois_keys)?;
    let expected_dk = params.dk_chunks() * params.pvw_ell;
    if dk.dk.len() != expected_dk {
        return Err(OmrError::DimensionMismatch("detection_key.dk"));
    }
    for ct in &dk.dk {
        ctx.validate_ciphertext(ct)?;
    }
    Ok(())
}

/// Evaluates the encrypted indicator bit `w ∈ {0, 1}` for a single PVW clue using polynomial-packed
/// negacyclic convolution + depth-0 Galois trace.
fn eval_clue_indicator(
    ctx: &BfvContext,
    dk: &DetectionKey,
    clue: &OmrClue,
    even_poly: &[u64],
) -> Result<BfvCiphertext, OmrError> {
    let n = dk.params.pvw_n;
    let ell = dk.params.pvw_ell;
    let t = dk.params.bfv.t;
    let bfv_n = dk.params.bfv.n;
    if clue.a.len() != n || clue.b.len() != ell {
        return Err(OmrError::DimensionMismatch("clue dimensions"));
    }

    // Precompute reversed negacyclic plaintext polynomials `A_rev_c(X)` scaled by `N^{-1} mod t`
    // so `(S_{c, j}(X) * A_rev_c(X))_0 = N^{-1} * sum_r a_{c*N+r} * S_{c*N+r, j} (mod t)`.
    let chunks = dk.params.dk_chunks();
    let inv_n = mod_inv_prime((bfv_n as u64) % t, t);
    let mut a_rev_chunks = Vec::with_capacity(chunks);
    for c in 0..chunks {
        let start = c * bfv_n;
        let end = (start + bfv_n).min(n);
        let mut coeffs = vec![0u64; bfv_n];
        coeffs[0] = mul_mod((clue.a[start] as u64) % t, inv_n, t);
        for r in 1..(end - start) {
            let scaled = mul_mod((clue.a[start + r] as u64) % t, inv_n, t);
            coeffs[bfv_n - r] = neg_mod(scaled, t);
        }
        a_rev_chunks.push(BfvPlaintext { coeffs });
    }

    let mut lane_bits = Vec::with_capacity(ell);
    for j in 0..ell {
        let mut dot_packed = ctx.mul_plain(&dk.dk[j], &a_rev_chunks[0]);
        for (c, a_rev) in a_rev_chunks.iter().enumerate().skip(1) {
            let term = ctx.mul_plain(&dk.dk[c * ell + j], a_rev);
            ctx.add_assign(&mut dot_packed, &term);
        }
        // Galois trace collapses `Tr(dot_packed) = N * (N^{-1} * dot_j) = dot_j` into coeff 0 and
        // annihilates all non-constant coefficients `1..N`.
        let dot = ctx.galois_trace(&dot_packed, &dk.galois_keys)?;
        let diff = ctx.sub_from_plain_scalar(clue.b[j] as u64, &dot);
        let y = ctx.try_mul_ct(&diff, &diff, &dk.rlk)?;
        let p_val = eval_poly_paterson_stockmeyer(ctx, &dk.rlk, &y, even_poly)?;
        lane_bits.push(p_val);
    }

    // Balanced product tree across the `ell` lanes.
    while lane_bits.len() > 1 {
        let mut next = Vec::with_capacity(lane_bits.len().div_ceil(2));
        let mut it = lane_bits.into_iter();
        while let Some(a) = it.next() {
            if let Some(b) = it.next() {
                next.push(ctx.try_mul_ct(&a, &b, &dk.rlk)?);
            } else {
                next.push(a);
            }
        }
        lane_bits = next;
    }
    lane_bits
        .pop()
        .ok_or(OmrError::DimensionMismatch("pvw_ell must be >= 1"))
}

// ============================================================================================== //
// 5. Oblivious Server Digest & Recipient Recovery                                                //
// ============================================================================================== //

/// Compressed encrypted digest produced by an untrusted OMR server.
///
/// Each of the `C = max(4, 3 * k_max)` sparse buckets packs `[cnt, idx_lo, idx_hi, idx_sq,
/// payload_and_auth_symbols...]` into the polynomial coefficients of `ceil((4 + sym_count) / N)`
/// BFV ciphertexts (exactly `1` ciphertext per bucket for [`OmrParams::PRODUCTION`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrDigest {
    /// OMR parameter profile.
    pub params: OmrParams,
    /// Number of scanned items `M`.
    pub batch_len: u32,
    /// Payload byte length (excluding the [`OMR_AUTH_BYTES`] hybrid PQ integrity trailer).
    pub payload_len: u32,
    /// Configured capacity bound `k_max`.
    pub k_max: u32,
    /// Public 32-byte seed defining the sparse matrix `H`.
    pub digest_seed: [u8; 32],
    /// Polynomial-packed buckets (`C` buckets, each `chunks_per_bucket` BFV ciphertexts).
    ///
    /// Flattening the decrypted coefficients of `buckets[u]` yields:
    /// - slot `0`: `D_cnt[u] = sum_i H[u, i] * w_i`
    /// - slot `1`: `D_idx_lo[u] = sum_i H[u, i] * (i % t) * w_i`
    /// - slot `2`: `D_idx_hi[u] = sum_i H[u, i] * (i / t) * w_i`
    /// - slot `3`: `D_idx_sq[u] = sum_i H[u, i] * ((i + 1) mod t)^2 * w_i`
    /// - slots `4..4 + sym_count`: `D_pay[u][s]`
    pub buckets: Vec<Vec<BfvCiphertext>>,
}

#[inline]
fn digest_chunks_per_bucket(params: &OmrParams, payload_len: usize) -> usize {
    let sym_count = (payload_len + OMR_AUTH_BYTES) * params.symbols_per_byte();
    (4 + sym_count).div_ceil(params.bfv.n)
}

impl OmrDigest {
    /// Canonical binary encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_header(&mut out, TAG_DIGEST, &self.params);
        out.extend_from_slice(&self.batch_len.to_le_bytes());
        out.extend_from_slice(&self.payload_len.to_le_bytes());
        out.extend_from_slice(&self.k_max.to_le_bytes());
        out.extend_from_slice(&self.digest_seed);
        for bucket in &self.buckets {
            for ct in bucket {
                write_ct(&mut out, ct);
            }
        }
        out
    }

    /// Strict canonical decoding enforcing [`OmrParams::validate_production_security`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OmrError> {
        Self::from_bytes_inner(bytes, None)
    }

    /// Strict canonical decoding pinned to an explicit `expected_params` profile.
    pub fn from_bytes_for_params(
        bytes: &[u8],
        expected_params: &OmrParams,
    ) -> Result<Self, OmrError> {
        expected_params.validate()?;
        Self::from_bytes_inner(bytes, Some(expected_params))
    }

    fn from_bytes_inner(
        bytes: &[u8],
        expected_params: Option<&OmrParams>,
    ) -> Result<Self, OmrError> {
        let mut r = Reader::new(bytes);
        let params = r.read_header(TAG_DIGEST, expected_params)?;
        let batch_len = r.read_u32()?;
        let payload_len = r.read_u32()?;
        let k_max = r.read_u32()?;
        let digest_seed = r.read_array::<32>()?;

        if k_max == 0 || k_max as usize > MAX_K_MAX {
            return Err(OmrError::InvalidEncoding("invalid k_max"));
        }
        if payload_len as usize > MAX_PAYLOAD_BYTES {
            return Err(OmrError::InvalidEncoding("payload_len exceeds limit"));
        }
        if batch_len == 0
            || batch_len as usize > MAX_BATCH_LEN
            || (batch_len as u64) >= params.bfv.t * params.bfv.t
        {
            return Err(OmrError::InvalidEncoding("invalid batch_len"));
        }
        let num_buckets = bucket_count(k_max as usize);
        let chunks = digest_chunks_per_bucket(&params, payload_len as usize);
        let total_cts = num_buckets
            .checked_mul(chunks)
            .ok_or(OmrError::InvalidEncoding("digest size overflow"))?;
        let ct_bytes = params
            .bfv
            .n
            .checked_mul(params.bfv.moduli.len())
            .and_then(|v| v.checked_mul(16))
            .ok_or(OmrError::InvalidEncoding("digest size overflow"))?;
        let expected_ct_bytes = total_cts
            .checked_mul(ct_bytes)
            .ok_or(OmrError::InvalidEncoding("digest size overflow"))?;
        if r.remaining() != expected_ct_bytes {
            return Err(OmrError::InvalidEncoding("digest length mismatch"));
        }

        let n = params.bfv.n;
        let moduli = params.bfv.moduli;
        let mut buckets = Vec::with_capacity(num_buckets);
        for _ in 0..num_buckets {
            buckets.push(r.read_ct_vec(chunks, n, moduli)?);
        }
        r.finish()?;

        Ok(Self {
            params,
            batch_len,
            payload_len,
            k_max,
            digest_seed,
            buckets,
        })
    }
}

#[inline]
fn bucket_count(k_max: usize) -> usize {
    4.max(k_max.saturating_mul(3))
}

/// Sparse column-weight-3 matrix `H ∈ F_t^{C x M}`.
struct SparseMatrix {
    rows: usize,
    cols: usize,
    /// `col_entries[i]` holds `(row, weight)` with `weight ∈ 1..t`.
    col_entries: Vec<Vec<(usize, u64)>>,
}

impl SparseMatrix {
    fn expand(rows: usize, cols: usize, t: u64, seed: &[u8; 32]) -> Self {
        let mut xof = Shake128::new();
        xof.update(DOMAIN_OMR_MATRIX.as_bytes());
        xof.update(&[0u8]);
        xof.update(seed);
        xof.update(&(rows as u32).to_le_bytes());
        xof.update(&(cols as u32).to_le_bytes());
        xof.update(&t.to_le_bytes());
        let mut reader = xof.finalize_xof();

        let col_weight = 3.min(rows);
        let mut col_entries = Vec::with_capacity(cols);
        for _ in 0..cols {
            let mut entries: Vec<(usize, u64)> = Vec::with_capacity(col_weight);
            while entries.len() < col_weight {
                let row = sample_uniform_u64(&mut reader, rows as u64) as usize;
                if entries.iter().any(|&(r, _)| r == row) {
                    continue;
                }
                let weight = 1 + sample_uniform_u64(&mut reader, t - 1);
                entries.push((row, weight));
            }
            col_entries.push(entries);
        }
        Self {
            rows,
            cols,
            col_entries,
        }
    }

    fn weight(&self, row: usize, col: usize) -> u64 {
        self.col_entries[col]
            .iter()
            .find_map(|&(r, w)| if r == row { Some(w) } else { None })
            .unwrap_or(0)
    }

    fn row_cols(&self) -> Vec<Vec<(usize, u64)>> {
        let mut rc = vec![Vec::new(); self.rows];
        for (col, entries) in self.col_entries.iter().enumerate() {
            for &(row, w) in entries {
                rc[row].push((col, w));
            }
        }
        rc
    }
}

fn encode_bytes_to_symbols(payload: &[u8], tag: &OmrPayloadTag, t: u64) -> Vec<u64> {
    let spb = if t >= 256 { 1 } else { 2 };
    let mut out = Vec::with_capacity((payload.len() + OMR_AUTH_BYTES) * spb);
    for &b in payload
        .iter()
        .chain(tag.ephemeral_pk.iter())
        .chain(tag.kem_ct.iter())
        .chain(tag.mac.iter())
    {
        if spb == 1 {
            out.push(b as u64);
        } else {
            out.push((b & 0x0f) as u64);
            out.push((b >> 4) as u64);
        }
    }
    out
}

fn decode_symbols_to_bytes(symbols: &[u64], t: u64) -> Option<Vec<u8>> {
    if t >= 256 {
        let mut out = Vec::with_capacity(symbols.len());
        for &s in symbols {
            if s > 255 {
                return None;
            }
            out.push(s as u8);
        }
        Some(out)
    } else {
        if !symbols.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Vec::with_capacity(symbols.len() / 2);
        for pair in symbols.as_chunks::<2>().0 {
            if pair[0] >= 16 || pair[1] >= 16 {
                return None;
            }
            out.push(((pair[1] << 4) | pair[0]) as u8);
        }
        Some(out)
    }
}

#[inline]
fn index_coords(i: usize, t: u64) -> (u64, u64, u64) {
    let iu = i as u64;
    let lo = iu % t;
    let hi = iu / t;
    let ip1 = (iu + 1) % t;
    let sq = mul_mod(ip1, ip1, t);
    (lo, hi, sq)
}

/// Runs oblivious detection and polynomial-packed sparse digest compression over `items`.
pub fn detect_and_compress(
    detection_key: &DetectionKey,
    items: &[OmrItem],
    k_max: usize,
    digest_seed: [u8; 32],
) -> Result<OmrDigest, OmrError> {
    let params = detection_key.params;
    params.validate()?;
    if items.is_empty()
        || items.len() > MAX_BATCH_LEN
        || (items.len() as u64) >= params.bfv.t * params.bfv.t
    {
        return Err(OmrError::InvalidBatchLen);
    }

    let ctx = BfvContext::new(params.bfv)?;
    validate_detection_key(&ctx, detection_key)?;
    let even_poly = range_indicator_even_poly(params.bfv.t, params.r_max);

    let mut indicators = Vec::with_capacity(items.len());
    for item in items {
        indicators.push(eval_clue_indicator(
            &ctx,
            detection_key,
            &item.clue,
            &even_poly,
        )?);
    }

    let payloads: Vec<&[u8]> = items.iter().map(|it| it.payload.as_slice()).collect();
    let tags: Vec<OmrPayloadTag> = items.iter().map(|it| it.tag.clone()).collect();
    compress_encrypted_indicators(
        detection_key,
        &indicators,
        &payloads,
        &tags,
        k_max,
        digest_seed,
    )
}

/// Depth-0 polynomial-packed sparse compression given precomputed encrypted indicator ciphertexts
/// `w_i ∈ {0, 1}`.
pub fn compress_encrypted_indicators(
    detection_key: &DetectionKey,
    indicators: &[BfvCiphertext],
    payloads: &[&[u8]],
    tags: &[OmrPayloadTag],
    k_max: usize,
    digest_seed: [u8; 32],
) -> Result<OmrDigest, OmrError> {
    let params = detection_key.params;
    params.validate()?;
    let m = indicators.len();
    if m == 0 || m > MAX_BATCH_LEN || (m as u64) >= params.bfv.t * params.bfv.t {
        return Err(OmrError::InvalidBatchLen);
    }
    if payloads.len() != m || tags.len() != m {
        return Err(OmrError::DimensionMismatch(
            "indicators/payloads/tags length mismatch",
        ));
    }
    if k_max == 0 || k_max > MAX_K_MAX {
        return Err(OmrError::InvalidKMax);
    }
    let payload_len = payloads[0].len();
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err(OmrError::DimensionMismatch("payload_len exceeds limit"));
    }
    if payloads.iter().any(|p| p.len() != payload_len) {
        return Err(OmrError::DimensionMismatch(
            "all items in batch must have equal payload length",
        ));
    }
    if tags
        .iter()
        .any(|tag| tag.kem_ct.len() != OMR_TAG_KEM_CT_BYTES)
    {
        return Err(OmrError::DimensionMismatch(
            "payload tag kem_ct length mismatch",
        ));
    }

    let ctx = BfvContext::new(params.bfv)?;
    validate_detection_key(&ctx, detection_key)?;
    for wi in indicators {
        ctx.validate_ciphertext(wi)?;
    }

    let n = params.bfv.n;
    let t = params.bfv.t;
    let c = bucket_count(k_max);
    let chunks = digest_chunks_per_bucket(&params, payload_len);
    let h = SparseMatrix::expand(c, m, t, &digest_seed);

    let zero = || BfvCiphertext::zero(n, params.bfv.moduli.len());
    let mut buckets = vec![vec![zero(); chunks]; c];

    for i in 0..m {
        let wi = &indicators[i];
        let (lo, hi, sq) = index_coords(i, t);
        let syms = encode_bytes_to_symbols(payloads[i], &tags[i], t);
        let mut flat = Vec::with_capacity(4 + syms.len());
        flat.push(1u64);
        flat.push(lo);
        flat.push(hi);
        flat.push(sq);
        flat.extend_from_slice(&syms);

        for &(u, hw) in &h.col_entries[i] {
            for (ch, bucket_ct) in buckets[u].iter_mut().enumerate().take(chunks) {
                let start = ch * n;
                let end = (start + n).min(flat.len());
                let mut coeffs = vec![0u64; n];
                let mut any_nonzero = false;
                for (dst, &val) in coeffs.iter_mut().zip(flat[start..end].iter()) {
                    let v = mul_mod(hw, val, t);
                    *dst = v;
                    if v != 0 {
                        any_nonzero = true;
                    }
                }
                if any_nonzero {
                    let term = ctx.mul_plain(wi, &BfvPlaintext { coeffs });
                    ctx.add_assign(bucket_ct, &term);
                }
            }
        }
    }

    Ok(OmrDigest {
        params,
        batch_len: m as u32,
        payload_len: payload_len as u32,
        k_max: k_max as u32,
        digest_seed,
        buckets,
    })
}

#[derive(Clone)]
struct IndexBuckets {
    cnt: Vec<u64>,
    lo: Vec<u64>,
    hi: Vec<u64>,
    sq: Vec<u64>,
}

impl IndexBuckets {
    fn is_all_zero(&self) -> bool {
        self.cnt.iter().all(|&x| x == 0)
            && self.lo.iter().all(|&x| x == 0)
            && self.hi.iter().all(|&x| x == 0)
            && self.sq.iter().all(|&x| x == 0)
    }

    fn subtract_col(&mut self, h: &SparseMatrix, col: usize, t: u64) {
        let (lo, hi, sq) = index_coords(col, t);
        for &(u, hw) in &h.col_entries[col] {
            self.cnt[u] = sub_mod(self.cnt[u], hw, t);
            self.lo[u] = sub_mod(self.lo[u], mul_mod(hw, lo, t), t);
            self.hi[u] = sub_mod(self.hi[u], mul_mod(hw, hi, t), t);
            self.sq[u] = sub_mod(self.sq[u], mul_mod(hw, sq, t), t);
        }
    }
}

/// Greedily peels all verifiable singleton buckets.
fn greedy_peel(buckets: &mut IndexBuckets, h: &SparseMatrix, t: u64, found: &mut Vec<usize>) {
    loop {
        let mut progress = false;
        for u in 0..h.rows {
            let cnt = buckets.cnt[u];
            if cnt == 0 {
                continue;
            }
            let inv = mod_inv_prime(cnt, t);
            let lo = mul_mod(buckets.lo[u], inv, t);
            let hi = mul_mod(buckets.hi[u], inv, t);
            let cand_u64 = hi * t + lo;
            if cand_u64 >= h.cols as u64 {
                continue;
            }
            let cand = cand_u64 as usize;
            if found.contains(&cand) || h.weight(u, cand) != cnt {
                continue;
            }
            let (_, _, expected_sq) = index_coords(cand, t);
            if mul_mod(buckets.sq[u], inv, t) != expected_sq {
                continue;
            }
            found.push(cand);
            buckets.subtract_col(h, cand, t);
            progress = true;
        }
        if !progress {
            break;
        }
    }
}

/// Resolves the support `S` of matching indices using greedy peeling + bounded backtracking.
fn recover_support(
    initial: &IndexBuckets,
    h: &SparseMatrix,
    t: u64,
    max_support: usize,
) -> Option<Vec<usize>> {
    let mut b = initial.clone();
    let mut found = Vec::new();
    greedy_peel(&mut b, h, t, &mut found);
    if b.is_all_zero() {
        return Some(found);
    }

    let row_cols = h.row_cols();
    let mut budget = MAX_BACKTRACK_GUESSES;

    #[allow(clippy::too_many_arguments)]
    fn backtrack(
        b: &IndexBuckets,
        found: &[usize],
        h: &SparseMatrix,
        row_cols: &[Vec<(usize, u64)>],
        t: u64,
        max_support: usize,
        depth: usize,
        budget: &mut usize,
    ) -> Option<Vec<usize>> {
        if *budget == 0 || found.len() >= max_support {
            return None;
        }
        // Pick the non-zero bucket with the fewest candidate columns.
        let target_u = (0..h.rows)
            .filter(|&u| b.cnt[u] != 0 || b.lo[u] != 0 || b.hi[u] != 0 || b.sq[u] != 0)
            .min_by_key(|&u| row_cols[u].len())?;

        for &(cand, _) in &row_cols[target_u] {
            if found.contains(&cand) {
                continue;
            }
            if *budget == 0 {
                return None;
            }
            *budget -= 1;

            let mut next_b = b.clone();
            next_b.subtract_col(h, cand, t);
            let mut next_found = found.to_vec();
            next_found.push(cand);
            greedy_peel(&mut next_b, h, t, &mut next_found);
            if next_b.is_all_zero() && next_found.len() <= max_support {
                return Some(next_found);
            }
            if depth > 1
                && let Some(sol) = backtrack(
                    &next_b,
                    &next_found,
                    h,
                    row_cols,
                    t,
                    max_support,
                    depth - 1,
                    budget,
                )
            {
                return Some(sol);
            }
        }
        None
    }

    for depth in 1..=2 {
        if let Some(sol) = backtrack(&b, &found, h, &row_cols, t, max_support, depth, &mut budget) {
            return Some(sol);
        }
    }
    None
}

/// Solves `A * X = B` over `F_t` via Gauss–Jordan elimination.
///
/// `a` must be rectangular (`rows x cols`) and `b` must be rectangular (`rows x rhs_cols`).
/// Returns `Ok(X)` (`cols x rhs_cols`) if the system has a unique solution (full column rank and
/// consistent), or `Err(...)` for ragged/invalid dimensions, non-prime `t`, or singular/inconsistent
/// systems without ever panicking.
pub fn solve_linear_system_mod_t(
    a: &[Vec<u64>],
    b: &[Vec<u64>],
    t: u64,
) -> Result<Vec<Vec<u64>>, OmrError> {
    if t < 2 || !is_prime_u64(t) {
        return Err(OmrError::InvalidParams(
            "linear system modulus must be prime",
        ));
    }
    let rows = a.len();
    if rows == 0 || b.len() != rows {
        return Err(OmrError::DimensionMismatch(
            "empty system or row-count mismatch between A and B",
        ));
    }
    let cols = a[0].len();
    if cols == 0 || rows < cols {
        return Err(OmrError::DimensionMismatch(
            "zero columns or underdetermined linear system",
        ));
    }
    if a.iter().any(|row| row.len() != cols) {
        return Err(OmrError::DimensionMismatch("ragged row in matrix A"));
    }
    let rhs_cols = b[0].len();
    if b.iter().any(|row| row.len() != rhs_cols) {
        return Err(OmrError::DimensionMismatch("ragged row in matrix B"));
    }
    let mut mat = a.to_vec();
    let mut rhs = b.to_vec();
    let mut pivot_row = 0usize;

    for col in 0..cols {
        let mut found = None;
        for (r, row) in mat.iter().enumerate().skip(pivot_row) {
            if row[col] % t != 0 {
                found = Some(r);
                break;
            }
        }
        let pr = found.ok_or(OmrError::RecoveryFailed("singular linear system"))?;
        mat.swap(pivot_row, pr);
        rhs.swap(pivot_row, pr);

        let inv = mod_inv_prime(mat[pivot_row][col] % t, t);
        for x in &mut mat[pivot_row][col..] {
            *x = mul_mod(*x % t, inv, t);
        }
        for y in &mut rhs[pivot_row] {
            *y = mul_mod(*y % t, inv, t);
        }

        let piv_a = mat[pivot_row][col..].to_vec();
        let piv_b = rhs[pivot_row].clone();
        for r in 0..rows {
            if r == pivot_row {
                continue;
            }
            let factor = mat[r][col] % t;
            if factor == 0 {
                continue;
            }
            for (j, &pa) in piv_a.iter().enumerate() {
                mat[r][col + j] = sub_mod(mat[r][col + j] % t, mul_mod(factor, pa, t), t);
            }
            for (j, &pb) in piv_b.iter().enumerate() {
                rhs[r][j] = sub_mod(rhs[r][j] % t, mul_mod(factor, pb, t), t);
            }
        }
        pivot_row += 1;
    }

    // Verify any remaining overdetermined rows are consistent (`0 == 0`).
    for row in rhs.iter().skip(cols) {
        if row.iter().any(|&v| v % t != 0) {
            return Err(OmrError::RecoveryFailed("inconsistent linear system"));
        }
    }
    Ok(rhs.into_iter().take(cols).collect())
}

/// Decrypts an [`OmrDigest`], recovers matching indices and payloads via peeling + Gaussian
/// elimination over `F_t`, verifies hybrid PQ (`X25519 + ML-KEM-768`) index-bound 64-bit
/// integrity tags in constant time, and returns sorted `(index, payload)` pairs.
pub fn recover(sk: &OmrSecretKey, digest: &OmrDigest) -> Result<Vec<RecoveredMessage>, OmrError> {
    if sk.params != digest.params {
        return Err(OmrError::DimensionMismatch("secret key / digest params"));
    }
    let params = digest.params;
    params.validate()?;
    let m = digest.batch_len as usize;
    let payload_len = digest.payload_len as usize;
    let k_max = digest.k_max as usize;
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err(OmrError::DimensionMismatch("payload_len exceeds limit"));
    }
    if k_max == 0 || k_max > MAX_K_MAX {
        return Err(OmrError::InvalidKMax);
    }
    if m == 0 || m > MAX_BATCH_LEN || (m as u64) >= params.bfv.t * params.bfv.t {
        return Err(OmrError::InvalidBatchLen);
    }
    let c = bucket_count(k_max);
    let sym_count = (payload_len + OMR_AUTH_BYTES) * params.symbols_per_byte();
    let chunks = digest_chunks_per_bucket(&params, payload_len);
    if digest.buckets.len() != c || digest.buckets.iter().any(|row| row.len() != chunks) {
        return Err(OmrError::DimensionMismatch("digest bucket dimensions"));
    }

    let ctx = BfvContext::new(params.bfv)?;
    for bucket in &digest.buckets {
        for ct in bucket {
            ctx.validate_ciphertext(ct)?;
        }
    }
    if !sk
        .bfv_sk
        .s_rns
        .matches_dims(params.bfv.n, params.bfv.moduli.len())
    {
        return Err(OmrError::DimensionMismatch("secret key RNS dimensions"));
    }

    let t = params.bfv.t;
    let total_slots = 4 + sym_count;
    let mut cnt = Vec::with_capacity(c);
    let mut lo = Vec::with_capacity(c);
    let mut hi = Vec::with_capacity(c);
    let mut sq = Vec::with_capacity(c);
    let mut pay_rhs = Vec::with_capacity(c);

    for bucket in &digest.buckets {
        let mut flat = Vec::with_capacity(chunks * params.bfv.n);
        for ct in bucket {
            let pt = ctx.decrypt_pt(&sk.bfv_sk, ct);
            flat.extend_from_slice(&pt.coeffs);
        }
        flat.truncate(total_slots);
        cnt.push(flat[0]);
        lo.push(flat[1]);
        hi.push(flat[2]);
        sq.push(flat[3]);
        pay_rhs.push(flat[4..total_slots].to_vec());
    }

    let buckets = IndexBuckets { cnt, lo, hi, sq };
    let h = SparseMatrix::expand(c, m, t, &digest.digest_seed);

    let mut support = recover_support(&buckets, &h, t, k_max + 2)
        .ok_or(OmrError::RecoveryFailed("unable to resolve bucket support"))?;
    if support.is_empty() {
        return Ok(Vec::new());
    }
    support.sort_unstable();

    let mut sub_h = vec![vec![0u64; support.len()]; c];
    for (col_pos, &orig_col) in support.iter().enumerate() {
        for &(row, w) in &h.col_entries[orig_col] {
            sub_h[row][col_pos] = w;
        }
    }

    let solved = solve_linear_system_mod_t(&sub_h, &pay_rhs, t)?;

    let mut recovered = Vec::new();
    for (&index, syms) in support.iter().zip(solved.iter()) {
        let Some(raw) = decode_symbols_to_bytes(syms, t) else {
            continue;
        };
        if raw.len() != payload_len + OMR_AUTH_BYTES {
            continue;
        }
        let (payload, auth_slice) = raw.split_at(payload_len);
        let Ok(ephemeral_pk) = auth_slice[..OMR_TAG_EPHEMERAL_PK_BYTES].try_into() else {
            continue;
        };
        let kem_end = OMR_TAG_EPHEMERAL_PK_BYTES + OMR_TAG_KEM_CT_BYTES;
        let kem_ct = auth_slice[OMR_TAG_EPHEMERAL_PK_BYTES..kem_end].to_vec();
        let Ok(mac) = auth_slice[kem_end..].try_into() else {
            continue;
        };
        let tag = OmrPayloadTag {
            ephemeral_pk,
            kem_ct,
            mac,
        };
        if verify_payload_tag(sk, index, payload, &tag) {
            recovered.push(RecoveredMessage {
                index,
                payload: payload.to_vec(),
            });
        }
    }
    Ok(recovered)
}

// ============================================================================================== //
// 6. Canonical Binary Serialization Helpers                                                      //
// ============================================================================================== //

fn write_params_body(out: &mut Vec<u8>, p: &OmrParams) {
    out.extend_from_slice(&(p.bfv.n as u32).to_le_bytes());
    out.extend_from_slice(&p.bfv.t.to_le_bytes());
    out.push(p.bfv.eta);
    out.push(p.bfv.moduli.len() as u8);
    for &q in p.bfv.moduli {
        out.extend_from_slice(&q.to_le_bytes());
    }
    out.extend_from_slice(&(p.pvw_n as u16).to_le_bytes());
    out.extend_from_slice(&(p.pvw_m as u16).to_le_bytes());
    out.push(p.pvw_ell as u8);
    out.extend_from_slice(&p.r_max.to_le_bytes());
    out.push(p.pvw_eta);
    out.push(p.pvw_e2_eta);
    out.extend_from_slice(&(p.pvw_r_weight as u16).to_le_bytes());
}

fn write_header(out: &mut Vec<u8>, tag: u8, p: &OmrParams) {
    out.extend_from_slice(&WIRE_MAGIC);
    out.push(WIRE_VERSION);
    out.push(tag);
    write_params_body(out, p);
}

fn write_rns(out: &mut Vec<u8>, p: &RnsPoly) {
    for &v in &p.data {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_ct(out: &mut Vec<u8>, ct: &BfvCiphertext) {
    write_rns(out, &ct.c0);
    write_rns(out, &ct.c1);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], OmrError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(OmrError::InvalidEncoding("offset overflow"))?;
        if end > self.buf.len() {
            return Err(OmrError::InvalidEncoding("unexpected EOF"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, OmrError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, OmrError> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| OmrError::InvalidEncoding("u16"))?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, OmrError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| OmrError::InvalidEncoding("u32"))?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, OmrError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| OmrError::InvalidEncoding("u64"))?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_array<const K: usize>(&mut self) -> Result<[u8; K], OmrError> {
        self.take(K)?
            .try_into()
            .map_err(|_| OmrError::InvalidEncoding("fixed array"))
    }

    fn read_header(
        &mut self,
        expected_tag: u8,
        expected_params: Option<&OmrParams>,
    ) -> Result<OmrParams, OmrError> {
        if self.read_array::<4>()? != WIRE_MAGIC {
            return Err(OmrError::InvalidEncoding("bad magic"));
        }
        if self.read_u8()? != WIRE_VERSION {
            return Err(OmrError::InvalidEncoding("unsupported version"));
        }
        if self.read_u8()? != expected_tag {
            return Err(OmrError::InvalidEncoding("unexpected object tag"));
        }
        self.read_params_body(expected_params)
    }

    fn read_params_body(
        &mut self,
        expected_params: Option<&OmrParams>,
    ) -> Result<OmrParams, OmrError> {
        let bfv_n = self.read_u32()? as usize;
        let bfv_t = self.read_u64()?;
        let bfv_eta = self.read_u8()?;
        let num_limbs = self.read_u8()? as usize;
        if num_limbs == 0 || num_limbs > MAX_RNS_LIMBS {
            return Err(OmrError::InvalidEncoding("invalid moduli count"));
        }
        for &canonical in &CANONICAL_MODULI_50[..num_limbs] {
            if self.read_u64()? != canonical {
                return Err(OmrError::InvalidEncoding("non-canonical BFV modulus"));
            }
        }
        let pvw_n = self.read_u16()? as usize;
        let pvw_m = self.read_u16()? as usize;
        let pvw_ell = self.read_u8()? as usize;
        let r_max = self.read_u16()?;
        let pvw_eta = self.read_u8()?;
        let pvw_e2_eta = self.read_u8()?;
        let pvw_r_weight = self.read_u16()? as usize;

        let params = OmrParams {
            bfv: BfvParams {
                n: bfv_n,
                t: bfv_t,
                moduli: &CANONICAL_MODULI_50[..num_limbs],
                eta: bfv_eta,
            },
            pvw_n,
            pvw_m,
            pvw_ell,
            r_max,
            pvw_eta,
            pvw_e2_eta,
            pvw_r_weight,
        };
        if let Some(expected) = expected_params {
            if &params != expected {
                return Err(OmrError::InvalidEncoding("OMR parameters mismatch"));
            }
            params.validate()?;
        } else {
            params.validate_production_security()?;
        }
        Ok(params)
    }

    fn read_u16_vec_bounded(&mut self, count: usize, bound: u16) -> Result<Vec<u16>, OmrError> {
        if self.remaining() < count.saturating_mul(2) {
            return Err(OmrError::InvalidEncoding("truncated u16 vector"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let v = self.read_u16()?;
            if v >= bound {
                return Err(OmrError::InvalidEncoding("coefficient out of range"));
            }
            out.push(v);
        }
        Ok(out)
    }

    fn read_rns(&mut self, n: usize, moduli: &[u64]) -> Result<RnsPoly, OmrError> {
        let total = n
            .checked_mul(moduli.len())
            .ok_or(OmrError::InvalidEncoding("rns size overflow"))?;
        if self.remaining() < total.saturating_mul(8) {
            return Err(OmrError::InvalidEncoding("truncated RNS polynomial"));
        }
        let mut p = RnsPoly::zero(n, moduli.len());
        for (k, &q) in moduli.iter().enumerate() {
            for dst in p.limb_mut(k).iter_mut() {
                let v = self.read_u64()?;
                if v >= q {
                    return Err(OmrError::InvalidEncoding("RNS coefficient >= modulus"));
                }
                *dst = v;
            }
        }
        Ok(p)
    }

    fn read_ct(&mut self, n: usize, moduli: &[u64]) -> Result<BfvCiphertext, OmrError> {
        let c0 = self.read_rns(n, moduli)?;
        let c1 = self.read_rns(n, moduli)?;
        Ok(BfvCiphertext { c0, c1 })
    }

    fn read_ct_vec(
        &mut self,
        count: usize,
        n: usize,
        moduli: &[u64],
    ) -> Result<Vec<BfvCiphertext>, OmrError> {
        let ct_bytes = 2 * n * moduli.len() * 8;
        if self.remaining() < count.saturating_mul(ct_bytes) {
            return Err(OmrError::InvalidEncoding("truncated ciphertext vector"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_ct(n, moduli)?);
        }
        Ok(out)
    }

    fn finish(self) -> Result<(), OmrError> {
        if self.remaining() != 0 {
            return Err(OmrError::InvalidEncoding("trailing bytes"));
        }
        Ok(())
    }
}

// ============================================================================================== //
// 7. Tests                                                                                       //
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;

    fn schoolbook_negacyclic_mul(a: &[u64], b: &[u64], q: u64) -> Vec<u64> {
        let n = a.len();
        let mut out = vec![0u64; n];
        for i in 0..n {
            for j in 0..n {
                let p = mul_mod(a[i], b[j], q);
                if i + j < n {
                    out[i + j] = add_mod(out[i + j], p, q);
                } else {
                    out[i + j - n] = sub_mod(out[i + j - n], p, q);
                }
            }
        }
        out
    }

    #[test]
    fn canonical_primes_are_prime_and_ntt_friendly() {
        OmrParams::PRODUCTION
            .validate_production_security()
            .unwrap();
        OmrParams::PRODUCTION_LOW_FP
            .validate_production_security()
            .unwrap();
        OmrParams::TEST_FAST.validate().unwrap();
        assert!(OmrParams::TEST_FAST.validate_production_security().is_err());
        assert_eq!(OmrParams::PRODUCTION.dk_chunks(), 1);
        assert_eq!(digest_chunks_per_bucket(&OmrParams::PRODUCTION, 64), 1);
        assert_eq!(
            digest_chunks_per_bucket(&OmrParams::PRODUCTION, MAX_PAYLOAD_BYTES),
            1
        );
        for &q in &CANONICAL_MODULI_50 {
            assert!(is_prime_u64(q), "{q} is not prime");
            assert_eq!((q - 1) % (1u64 << 15), 0, "{q} not 1 mod 2^15");
            assert!(find_primitive_2n_root(16_384, q).is_ok());
        }
    }

    #[test]
    fn ntt_matches_schoolbook_negacyclic_mul() {
        let mut rng = prg_reader(b"TEST.NTT", &[0x11; 32]);
        for &n in &[2usize, 4, 8, 64, 256] {
            for &q in &CANONICAL_MODULI_50[..2] {
                let tbl = NttTable::new(n, q).unwrap();
                let a: Vec<u64> = (0..n).map(|_| sample_uniform_u64(&mut rng, q)).collect();
                let b: Vec<u64> = (0..n).map(|_| sample_uniform_u64(&mut rng, q)).collect();

                let mut rt = a.clone();
                tbl.forward(&mut rt);
                tbl.inverse(&mut rt);
                assert_eq!(rt, a, "round-trip failed for n={n}");

                let mut fa = a.clone();
                let mut fb = b.clone();
                tbl.forward(&mut fa);
                tbl.forward(&mut fb);
                for (x, &y) in fa.iter_mut().zip(fb.iter()) {
                    *x = mul_mod(*x, y, q);
                }
                tbl.inverse(&mut fa);
                let expected = schoolbook_negacyclic_mul(&a, &b, q);
                assert_eq!(fa, expected, "negacyclic mul failed for n={n}");
            }
        }
    }

    #[test]
    fn bfv_ops_and_depth_5_mul_exact() {
        // Test both t = 17 (3 limbs) and t = 101 (4 limbs) across depth >= 5.
        for &(t, limbs) in &[(17u64, 3usize), (101u64, 4usize)] {
            let params = BfvParams {
                n: 64,
                t,
                moduli: &CANONICAL_MODULI_50[..limbs],
                eta: 2,
            };
            let ctx = BfvContext::new(params).unwrap();
            let (sk, pk, rlk) = ctx.keygen_from_seed([0x22; 32]);

            // Full polynomial round-trip & add/sub/add_plain/mul_plain.
            let pt_a = BfvPlaintext {
                coeffs: (0..64).map(|i| (i as u64 * 3 + 1) % t).collect(),
            };
            let pt_b = BfvPlaintext {
                coeffs: (0..64).map(|i| (i as u64 * 5 + 2) % t).collect(),
            };
            let ct_a = ctx.encrypt_pt_from_seed(&pk, &pt_a, [0x01; 32]);
            let ct_b = ctx.encrypt_pt_from_seed(&pk, &pt_b, [0x02; 32]);
            assert_eq!(ctx.decrypt_pt(&sk, &ct_a), pt_a);

            let sum = ctx.decrypt_pt(&sk, &ctx.add(&ct_a, &ct_b));
            let diff = ctx.decrypt_pt(&sk, &ctx.sub(&ct_a, &ct_b));
            let addp = ctx.decrypt_pt(&sk, &ctx.add_plain(&ct_a, &pt_b));
            let mulp = ctx.decrypt_pt(&sk, &ctx.mul_plain(&ct_a, &pt_b));
            let exp_mul = schoolbook_negacyclic_mul(&pt_a.coeffs, &pt_b.coeffs, t);
            for i in 0..64 {
                assert_eq!(sum.coeffs[i], (pt_a.coeffs[i] + pt_b.coeffs[i]) % t);
                assert_eq!(diff.coeffs[i], (pt_a.coeffs[i] + t - pt_b.coeffs[i]) % t);
                assert_eq!(addp.coeffs[i], (pt_a.coeffs[i] + pt_b.coeffs[i]) % t);
            }
            assert_eq!(mulp.coeffs, exp_mul);

            // Depth-5 scalar multiplication: repeated squaring x -> x^32 (depth 5).
            for x in [0u64, 1, 2, 3, t - 1] {
                let mut ct = ctx.encrypt_scalar_from_seed(&pk, x, [x as u8; 32]);
                let mut expected = x;
                for _ in 0..5 {
                    ct = ctx.mul_ct(&ct, &ct, &rlk);
                    expected = mul_mod(expected, expected, t);
                    assert_eq!(
                        ctx.decrypt_scalar(&sk, &ct),
                        expected,
                        "depth squaring failed for t={t}, x={x}"
                    );
                }
            }
        }
    }

    #[test]
    fn range_indicator_poly_exact_plaintext_and_homomorphic() {
        let t = 17u64;
        let r_max = 1u16;
        let poly = range_indicator_even_poly(t, r_max);
        let params = BfvParams {
            n: 64,
            t,
            moduli: &CANONICAL_MODULI_50[..3],
            eta: 2,
        };
        let ctx = BfvContext::new(params).unwrap();
        let (sk, pk, rlk) = ctx.keygen_from_seed([0x33; 32]);

        for x in 0..t {
            let y = mul_mod(x, x, t);
            let mut plain_val = 0u64;
            for &c in poly.iter().rev() {
                plain_val = add_mod(mul_mod(plain_val, y, t), c, t);
            }
            let dist = x.min(t - x);
            let expected = u64::from(dist <= r_max as u64);
            assert_eq!(plain_val, expected, "plain poly mismatch at x={x}");

            let ct_x = ctx.encrypt_scalar_from_seed(&pk, x, [x as u8; 32]);
            let ct_y = ctx.mul_ct(&ct_x, &ct_x, &rlk);
            let ct_p = eval_poly_paterson_stockmeyer(&ctx, &rlk, &ct_y, &poly).unwrap();
            assert_eq!(
                ctx.decrypt_scalar(&sk, &ct_p),
                expected,
                "FHE poly mismatch at x={x}"
            );
        }
    }

    #[test]
    fn pvw_clue_noise_bound_and_other_key_rejection() {
        let params = OmrParams::TEST_FAST;
        let (sk_a, ck_a, _) = keygen_from_seed(params, [0x41; 32]).unwrap();
        let (sk_b, _, _) = keygen_from_seed(params, [0x42; 32]).unwrap();

        let mut other_matched = 0usize;
        for i in 0u8..32 {
            let clue = generate_clue_from_seed(&ck_a, [i; 32]).unwrap();
            let res_a = sk_a.decrypt_clue_residuals(&clue).unwrap();
            for &v in &res_a {
                assert!(
                    v.unsigned_abs() <= params.r_max as u32,
                    "matching clue residual {v} exceeded r_max={}",
                    params.r_max
                );
            }
            let res_b = sk_b.decrypt_clue_residuals(&clue).unwrap();
            if res_b
                .iter()
                .all(|&v| v.unsigned_abs() <= params.r_max as u32)
            {
                other_matched += 1;
            }
        }
        assert_eq!(other_matched, 0, "unexpected false positive on other key");
    }

    #[test]
    fn end_to_end_multi_recipient_and_tamper_rejection() {
        let params = OmrParams::TEST_FAST;
        let (sk_alice, ck_alice, dk_alice) = keygen_from_seed(params, [0x51; 32]).unwrap();
        let (sk_bob, ck_bob, dk_bob) = keygen_from_seed(params, [0x52; 32]).unwrap();
        let (_, ck_charlie, _) = keygen_from_seed(params, [0x53; 32]).unwrap();

        // 16 items: 2 for Alice (indices 2, 11), 2 for Bob (indices 5, 14), 12 for Charlie.
        let mut items = Vec::with_capacity(16);
        let alice_p0 = b"alice-msg-zero!!".to_vec();
        let alice_p1 = b"alice-msg-one!!!".to_vec();
        let bob_p0 = b"bob-secret-00001".to_vec();
        let bob_p1 = b"bob-secret-00002".to_vec();

        for i in 0usize..16 {
            let seed = [0x80u8.wrapping_add(i as u8); 32];
            let item = match i {
                2 => build_item_from_seed(&ck_alice, i, alice_p0.clone(), seed).unwrap(),
                11 => build_item_from_seed(&ck_alice, i, alice_p1.clone(), seed).unwrap(),
                5 => build_item_from_seed(&ck_bob, i, bob_p0.clone(), seed).unwrap(),
                14 => build_item_from_seed(&ck_bob, i, bob_p1.clone(), seed).unwrap(),
                _ => build_item_from_seed(
                    &ck_charlie,
                    i,
                    format!("noise-item-{i:05}").into_bytes(),
                    seed,
                )
                .unwrap(),
            };
            items.push(item);
        }

        let digest_seed = [0x99; 32];
        let digest_alice = detect_and_compress(&dk_alice, &items, 4, digest_seed).unwrap();
        let digest_bob = detect_and_compress(&dk_bob, &items, 4, digest_seed).unwrap();

        let rec_alice = recover(&sk_alice, &digest_alice).unwrap();
        assert_eq!(
            rec_alice,
            vec![
                RecoveredMessage {
                    index: 2,
                    payload: alice_p0.clone(),
                },
                RecoveredMessage {
                    index: 11,
                    payload: alice_p1.clone(),
                },
            ]
        );

        let rec_bob = recover(&sk_bob, &digest_bob).unwrap();
        assert_eq!(
            rec_bob,
            vec![
                RecoveredMessage {
                    index: 5,
                    payload: bob_p0,
                },
                RecoveredMessage {
                    index: 14,
                    payload: bob_p1,
                },
            ]
        );

        // Tamper with a digest payload ciphertext -> recovery rejects (either inconsistent system
        // or failed integrity tag), never returning a corrupted payload for index 2 or 11.
        let mut tampered_digest = digest_alice.clone();
        let ctx = BfvContext::new(params.bfv).unwrap();
        let mut bump = vec![0u64; params.bfv.n];
        bump[4] = 1; // Slot 4 is the first payload symbol in chunk 0.
        tampered_digest.buckets[0][0] = ctx.add_plain(
            &tampered_digest.buckets[0][0],
            &BfvPlaintext { coeffs: bump },
        );
        match recover(&sk_alice, &tampered_digest) {
            Err(_) => {}
            Ok(msgs) => {
                assert!(msgs.len() < 2);
                for msg in &msgs {
                    assert!(msg.payload == alice_p0 || msg.payload == alice_p1);
                }
            }
        }

        // Tamper with Alice's clue at index 2 -> Alice must no longer receive it.
        let mut tampered_items = items.clone();
        tampered_items[2].clue.b[0] = (tampered_items[2].clue.b[0] + 40) % params.bfv.t as u16;
        let digest_tampered_clue =
            detect_and_compress(&dk_alice, &tampered_items, 4, digest_seed).unwrap();
        let rec_after_clue_tamper = recover(&sk_alice, &digest_tampered_clue).unwrap();
        assert_eq!(
            rec_after_clue_tamper,
            vec![RecoveredMessage {
                index: 11,
                payload: alice_p1,
            }]
        );
    }

    #[test]
    fn collision_peeling_and_gaussian_elimination_and_large_index() {
        // Use t = 17 with batch_len = 25 > t to exercise two-digit base-t indices `(i % t, i / t)`.
        const TINY: OmrParams = OmrParams {
            bfv: BfvParams {
                n: 64,
                t: 17,
                moduli: &[
                    CANONICAL_MODULI_50[0],
                    CANONICAL_MODULI_50[1],
                    CANONICAL_MODULI_50[2],
                ],
                eta: 2,
            },
            pvw_n: 4,
            pvw_m: 4,
            pvw_ell: 2,
            r_max: 1,
            pvw_eta: 0,
            pvw_e2_eta: 0,
            pvw_r_weight: 0,
        };
        let (sk, ck, dk) = keygen_from_seed(TINY, [0x61; 32]).unwrap();
        let ctx = BfvContext::new(TINY.bfv).unwrap();

        let m = 25usize;
        let k_max = 1usize; // C = 4 buckets -> 3 matches of weight 3 force a heavy collision!
        let active = [0usize, 17, 24];
        let mut indicators = Vec::with_capacity(m);
        let mut payload_vecs = Vec::with_capacity(m);
        let mut tags = Vec::with_capacity(m);
        for i in 0..m {
            let bit = u64::from(active.contains(&i));
            indicators.push(ctx.encrypt_scalar_from_seed(&dk.pk_bfv, bit, [i as u8; 32]));
            let p = format!("p{i:03}").into_bytes();
            let tag = compute_payload_tag_from_seed(&ck, i, &p, [0xA0u8.wrapping_add(i as u8); 32])
                .unwrap();
            payload_vecs.push(p);
            tags.push(tag);
        }
        let payload_refs: Vec<&[u8]> = payload_vecs.iter().map(|v| v.as_slice()).collect();

        // Pick a seed where `H` restricted to `active` has full rank 3 across the 4 buckets
        // and no singleton (pure 2-core) so backtracking + Gaussian elimination are exercised.
        let mut chosen_seed = None;
        for s in 0u8..=255 {
            let seed = [s; 32];
            let h = SparseMatrix::expand(4, m, 17, &seed);
            let mut row_deg = [0usize; 4];
            let mut sub = vec![vec![0u64; 3]; 4];
            for (c_idx, &col) in active.iter().enumerate() {
                for &(r, w) in &h.col_entries[col] {
                    row_deg[r] += 1;
                    sub[r][c_idx] = w;
                }
            }
            let has_singleton = row_deg.contains(&1);
            let mut rhs = vec![vec![0u64]; 4];
            for r in 0..4 {
                rhs[r][0] = (sub[r][0] + sub[r][1] + sub[r][2]) % 17;
            }
            if !has_singleton && solve_linear_system_mod_t(&sub, &rhs, 17).is_ok() {
                chosen_seed = Some(seed);
                break;
            }
        }
        let seed = chosen_seed.expect("found 2-core full-rank seed");

        let digest =
            compress_encrypted_indicators(&dk, &indicators, &payload_refs, &tags, k_max, seed)
                .unwrap();
        let rec = recover(&sk, &digest).unwrap();
        assert_eq!(rec.len(), 3);
        for (msg, &idx) in rec.iter().zip(active.iter()) {
            assert_eq!(msg.index, idx);
            assert_eq!(msg.payload, payload_vecs[idx]);
        }
    }

    #[test]
    fn serialization_roundtrip_and_malformed_rejection() {
        let params = OmrParams::TEST_FAST;
        let (_sk, ck, dk) = keygen_from_seed(params, [0x71; 32]).unwrap();
        let clue = generate_clue_from_seed(&ck, [0x72; 32]).unwrap();
        let item = build_item_from_seed(&ck, 0, b"hello!".to_vec(), [0x73; 32]).unwrap();
        let ctx = BfvContext::new(params.bfv).unwrap();
        let ind = ctx.encrypt_scalar_from_seed(&dk.pk_bfv, 1, [0x74; 32]);
        let digest = compress_encrypted_indicators(
            &dk,
            &[ind],
            &[item.payload.as_slice()],
            &[item.tag],
            2,
            [0x75; 32],
        )
        .unwrap();

        let ck_bytes = ck.to_bytes();
        // Default `from_bytes` rejects toy TEST_FAST downgrade; pinned profile succeeds.
        assert!(PvwClueKey::from_bytes(&ck_bytes).is_err());
        assert_eq!(
            PvwClueKey::from_bytes_for_params(&ck_bytes, &params).unwrap(),
            ck
        );
        assert!(
            PvwClueKey::from_bytes_for_params(&ck_bytes[..ck_bytes.len() - 1], &params).is_err()
        );
        let mut ck_extra = ck_bytes.clone();
        ck_extra.push(0);
        assert!(PvwClueKey::from_bytes_for_params(&ck_extra, &params).is_err());

        let dk_bytes = dk.to_bytes();
        assert!(DetectionKey::from_bytes(&dk_bytes).is_err());
        assert_eq!(
            DetectionKey::from_bytes_for_params(&dk_bytes, &params).unwrap(),
            dk
        );
        assert!(
            DetectionKey::from_bytes_for_params(&dk_bytes[..dk_bytes.len() - 1], &params).is_err()
        );

        let clue_bytes = clue.to_bytes(&params);
        assert!(OmrClue::from_bytes(&clue_bytes).is_err());
        let (dec_p, dec_clue) = OmrClue::from_bytes_for_params(&clue_bytes, &params).unwrap();
        assert_eq!(dec_p, params);
        assert_eq!(dec_clue, clue);
        // Non-canonical coefficient >= t.
        let mut bad_clue = clue_bytes.clone();
        let last = bad_clue.len() - 2;
        bad_clue[last..].copy_from_slice(&(params.bfv.t as u16).to_le_bytes());
        assert!(OmrClue::from_bytes_for_params(&bad_clue, &params).is_err());

        let dig_bytes = digest.to_bytes();
        assert!(OmrDigest::from_bytes(&dig_bytes).is_err());
        assert_eq!(
            OmrDigest::from_bytes_for_params(&dig_bytes, &params).unwrap(),
            digest
        );
        assert!(OmrDigest::from_bytes_for_params(&dig_bytes[..10], &params).is_err());
        assert!(OmrDigest::from_bytes_for_params(&[], &params).is_err());
    }

    #[test]
    fn secret_keys_redact_debug() {
        let (sk, _, _) = keygen_from_seed(OmrParams::TEST_FAST, [0x77; 32]).unwrap();
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn omr_item_leaks_zero_recipient_info_to_public_observer() {
        let params = OmrParams::TEST_FAST;
        let (sk_a, ck_a, dk_a) = keygen_from_seed(params, [0xA1; 32]).unwrap();
        let (sk_b, ck_b, _) = keygen_from_seed(params, [0xB2; 32]).unwrap();

        let payload = b"identical-payload".to_vec();
        let item_a1 = build_item_from_seed(&ck_a, 0, payload.clone(), [0x01; 32]).unwrap();
        let item_a2 = build_item_from_seed(&ck_a, 0, payload.clone(), [0x02; 32]).unwrap();
        let item_b = build_item_from_seed(&ck_b, 0, payload.clone(), [0x01; 32]).unwrap();

        // 1. Secret-keyed verification accepts only the intended recipient's OmrSecretKey + index.
        assert!(verify_payload_tag(&sk_a, 0, &item_a1.payload, &item_a1.tag));
        assert!(!verify_payload_tag(
            &sk_a,
            1,
            &item_a1.payload,
            &item_a1.tag
        ));
        assert!(!verify_payload_tag(
            &sk_b,
            0,
            &item_a1.payload,
            &item_a1.tag
        ));
        assert!(verify_payload_tag(&sk_b, 0, &item_b.payload, &item_b.tag));
        assert!(!verify_payload_tag(&sk_a, 0, &item_b.payload, &item_b.tag));

        // 2. Same recipient + identical payload with fresh randomness yields distinct ephemeral_pk,
        //    distinct ML-KEM ciphertext, and distinct MAC (unlinkable across items).
        assert_ne!(item_a1.tag.ephemeral_pk, item_a2.tag.ephemeral_pk);
        assert_ne!(item_a1.tag.kem_ct, item_a2.tag.kem_ct);
        assert_ne!(item_a1.tag.mac, item_a2.tag.mac);
        assert!(verify_payload_tag(&sk_a, 0, &item_a2.payload, &item_a2.tag));

        // 3. Even with the same seed, ephemeral_pk depends only on the sender's ephemeral key
        //    (identical distribution independent of ck_a vs ck_b), while kem_ct & MAC differ.
        assert_eq!(item_a1.tag.ephemeral_pk, item_b.tag.ephemeral_pk);
        assert_ne!(item_a1.tag.kem_ct, item_b.tag.kem_ct);
        assert_ne!(item_a1.tag.mac, item_b.tag.mac);

        // 4. An observer holding ONLY (ck_a, ck_b, item_a1, item_b) cannot recompute or match the
        //    tag from any public key material (fingerprint, tag_pk, tag_kem_ek, ephemeral_pk, payload).
        for (ck, item) in [(&ck_a, &item_a1), (&ck_b, &item_b)] {
            let fp = ck.fingerprint();
            let pub_hashes = [
                domain_hash("XCR.OMR.TAG.V1", &[&fp, &item.payload]).0,
                domain_hash(DOMAIN_OMR_TAG, &[&fp, &item.payload]).0,
                domain_hash(
                    DOMAIN_OMR_TAG,
                    &[
                        &ck.tag_pk,
                        &ck.tag_kem_ek,
                        &item.tag.ephemeral_pk,
                        &item.tag.kem_ct,
                        &item.payload,
                    ],
                )
                .0,
            ];
            for h in &pub_hashes {
                assert_ne!(
                    &h[..OMR_TAG_BYTES],
                    &item.tag.mac,
                    "tag must never be derivable from public clue_key material"
                );
            }
        }

        // 5. False-positive item belonging to B injected with indicator=1 into A's digest is
        //    rejected during A's recovery because B's secret-keyed tag fails under sk_a.
        let ctx = BfvContext::new(params.bfv).unwrap();
        let ind = ctx.encrypt_scalar_from_seed(&dk_a.pk_bfv, 1, [0x44; 32]);
        let fp_digest = compress_encrypted_indicators(
            &dk_a,
            &[ind],
            &[item_b.payload.as_slice()],
            &[item_b.tag],
            2,
            [0x55; 32],
        )
        .unwrap();
        assert!(recover(&sk_a, &fp_digest).unwrap().is_empty());
    }

    #[test]
    fn id04_production_pvw_zero_false_negatives_and_depth11_t257_fhe() {
        // Part A: Verify PRODUCTION PVW parameters (n=512, m=512, ell=8, r_max=28, weight=48)
        // achieve zero false negatives across 256 honest clues (2,048 lanes) and zero false
        // positives against a different recipient key.
        let prod = OmrParams::PRODUCTION;
        let mut rng = prg_reader(b"TEST.PROD.PVW", &[0xC1; 32]);
        let mut a_seed = [0u8; 32];
        rng.squeeze(&mut a_seed);
        let mat_a = expand_pvw_a(&prod, &a_seed);
        let s_a = sample_ternary_vec(&mut rng, prod.pvw_n * prod.pvw_ell);
        let s_b = sample_ternary_vec(&mut rng, prod.pvw_n * prod.pvw_ell);
        let t = prod.bfv.t as i64;
        let mut b_a = vec![0u16; prod.pvw_m * prod.pvw_ell];
        for row in 0..prod.pvw_m {
            for j in 0..prod.pvw_ell {
                let mut acc = 0i64;
                for r in 0..prod.pvw_n {
                    acc +=
                        (mat_a[row * prod.pvw_n + r] as i64) * (s_a[r * prod.pvw_ell + j] as i64);
                }
                let e = sample_cbd(&mut rng, prod.pvw_eta) as i64;
                b_a[row * prod.pvw_ell + j] = (acc + e).rem_euclid(t) as u16;
            }
        }
        let (kem_ek, _) = ML_KEM_768.keygen_internal(&[0xD1; 32], &[0xD2; 32]);
        let ck_prod = PvwClueKey {
            params: prod,
            seed: a_seed,
            b: b_a,
            tag_pk: x25519_basepoint(&[0xD3; 32]),
            tag_kem_ek: kem_ek,
        };
        let half = (prod.bfv.t / 2) as i64;
        let eval_res = |clue: &OmrClue, s: &[i8]| -> Vec<i32> {
            (0..prod.pvw_ell)
                .map(|j| {
                    let mut dot = 0i64;
                    for r in 0..prod.pvw_n {
                        dot += (clue.a[r] as i64) * (s[r * prod.pvw_ell + j] as i64);
                    }
                    let diff = (clue.b[j] as i64 - dot).rem_euclid(t);
                    (if diff <= half { diff } else { diff - t }) as i32
                })
                .collect()
        };
        let mut max_abs_residual = 0u32;
        for i in 0u32..256 {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let clue = generate_clue_from_seed(&ck_prod, seed).unwrap();
            let res_a = eval_res(&clue, &s_a);
            for &v in &res_a {
                max_abs_residual = max_abs_residual.max(v.unsigned_abs());
                assert!(
                    v.unsigned_abs() <= prod.r_max as u32,
                    "PRODUCTION honest clue residual {v} exceeded r_max={}",
                    prod.r_max
                );
            }
            let res_b = eval_res(&clue, &s_b);
            assert!(
                !res_b.iter().all(|&v| v.unsigned_abs() <= prod.r_max as u32),
                "unexpected PRODUCTION false positive on non-matching key"
            );
        }
        assert!(max_abs_residual > 0 && max_abs_residual <= prod.r_max as u32);

        // Part B: Verify full depth-11 FHE evaluation at `t = 257, ell = 8, r_max = 28` with
        // 6-limb `CANONICAL_MODULI_50` and hybrid `Q * p_0` Galois trace + packed digest!
        const DEPTH11_T257: OmrParams = OmrParams {
            bfv: BfvParams {
                n: 64,
                t: 257,
                moduli: &CANONICAL_MODULI_50,
                eta: 2,
            },
            pvw_n: 32,
            pvw_m: 64,
            pvw_ell: 8,
            r_max: 28,
            pvw_eta: 1,
            pvw_e2_eta: 1,
            pvw_r_weight: 24,
        };
        let (sk, ck, dk) = keygen_from_seed(DEPTH11_T257, [0xE1; 32]).unwrap();
        let (_, ck_other, _) = keygen_from_seed(DEPTH11_T257, [0xE2; 32]).unwrap();
        assert_eq!(dk.dk.len(), DEPTH11_T257.pvw_ell);
        let items = vec![
            build_item_from_seed(&ck_other, 0, b"other-00".to_vec(), [0x01; 32]).unwrap(),
            build_item_from_seed(&ck, 1, b"match-01".to_vec(), [0x02; 32]).unwrap(),
        ];
        let digest = detect_and_compress(&dk, &items, 2, [0xE3; 32]).unwrap();
        let recovered = recover(&sk, &digest).unwrap();
        assert_eq!(
            recovered,
            vec![RecoveredMessage {
                index: 1,
                payload: b"match-01".to_vec(),
            }]
        );
    }

    #[test]
    fn id05_hybrid_pq_payload_tag_rejects_kem_tampering() {
        let params = OmrParams::TEST_FAST;
        let (sk, ck, _) = keygen_from_seed(params, [0xF1; 32]).unwrap();
        let payload = b"quantum-safe-omr-tag";
        let tag = compute_payload_tag_from_seed(&ck, 7, payload, [0xF2; 32]).unwrap();
        assert!(verify_payload_tag(&sk, 7, payload, &tag));

        // Flipping a bit in `kem_ct` triggers ML-KEM implicit rejection -> MAC mismatch.
        let mut tampered_ct = tag.clone();
        tampered_ct.kem_ct[0] ^= 0x01;
        assert!(!verify_payload_tag(&sk, 7, payload, &tampered_ct));

        // Truncated `kem_ct` rejected cleanly.
        let mut short_ct = tag.clone();
        short_ct.kem_ct.pop();
        assert!(!verify_payload_tag(&sk, 7, payload, &short_ct));

        // Even a CRQC that extracts `sk.tag_sk` (X25519 secret) cannot recompute the MAC without
        // decapsulating `kem_ct` with `sk.tag_kem_dk`.
        let x25519_shared = x25519(&sk.tag_sk, &tag.ephemeral_pk);
        let forged_zero_kem = compute_mac_from_shared(
            &x25519_shared,
            &[0u8; 32],
            &tag.ephemeral_pk,
            &tag.kem_ct,
            &ck.tag_pk,
            &ck.tag_kem_ek,
            7,
            payload,
        );
        assert_ne!(forged_zero_kem, tag.mac);
    }

    #[test]
    fn id13_index_spoofing_non_canonical_x25519_and_malformed_rns_rejected() {
        let params = OmrParams::TEST_FAST;
        let (sk, ck, dk) = keygen_from_seed(params, [0x31; 32]).unwrap();
        let ctx = BfvContext::new(params.bfv).unwrap();

        // 1. Server index-spoofing attack: honest item built for index 0 is placed at index 1 in
        //    the compressed digest. `recover()` MUST reject it because index is authenticated.
        let item_idx0 = build_item_from_seed(&ck, 0, b"pay-zero".to_vec(), [0x32; 32]).unwrap();
        let item_noise = build_item_from_seed(&ck, 1, b"pay-one!".to_vec(), [0x33; 32]).unwrap();
        let ind0 = ctx.encrypt_scalar_from_seed(&dk.pk_bfv, 0, [0x34; 32]);
        let ind1 = ctx.encrypt_scalar_from_seed(&dk.pk_bfv, 1, [0x35; 32]);
        let spoofed_digest = compress_encrypted_indicators(
            &dk,
            &[ind0, ind1],
            &[item_noise.payload.as_slice(), item_idx0.payload.as_slice()],
            &[item_noise.tag, item_idx0.tag.clone()],
            2,
            [0x36; 32],
        )
        .unwrap();
        assert!(
            recover(&sk, &spoofed_digest).unwrap().is_empty(),
            "spoofed batch index must fail MAC verification"
        );

        // 2. Non-canonical X25519 points (`>= p` or bit 255 set) rejected in tag & clue key paths.
        let mut non_canon_tag = item_idx0.tag.clone();
        non_canon_tag.ephemeral_pk[31] |= 0x80;
        assert!(!verify_payload_tag(
            &sk,
            0,
            &item_idx0.payload,
            &non_canon_tag
        ));
        let mut bad_ck = ck.clone();
        bad_ck.tag_pk[31] |= 0x80;
        assert!(compute_payload_tag_from_seed(&bad_ck, 0, b"hi", [0x37; 32]).is_err());
        let bad_ck_bytes = bad_ck.to_bytes();
        assert!(PvwClueKey::from_bytes_for_params(&bad_ck_bytes, &params).is_err());

        // 3. Malformed DetectionKey (`rlk`, `galois_keys`, `dk`) and Digest RNS dimensions return
        //    `Err(DimensionMismatch)` without panicking.
        let mut bad_dk_rlk = dk.clone();
        bad_dk_rlk.rlk.keys.pop();
        assert!(matches!(
            detect_and_compress(
                &bad_dk_rlk,
                core::slice::from_ref(&item_idx0),
                2,
                [0x38; 32]
            ),
            Err(OmrError::DimensionMismatch(_))
        ));

        let mut bad_dk_gk = dk.clone();
        bad_dk_gk.galois_keys.pop();
        assert!(matches!(
            detect_and_compress(&bad_dk_gk, core::slice::from_ref(&item_idx0), 2, [0x38; 32]),
            Err(OmrError::DimensionMismatch(_))
        ));

        let mut bad_dk_rns = dk.clone();
        bad_dk_rns.dk[0].c0.data.pop();
        assert!(matches!(
            detect_and_compress(&bad_dk_rns, &[item_idx0], 2, [0x38; 32]),
            Err(OmrError::DimensionMismatch(_))
        ));

        let mut bad_digest = spoofed_digest;
        bad_digest.buckets[0][0].c1.data.pop();
        assert!(matches!(
            recover(&sk, &bad_digest),
            Err(OmrError::DimensionMismatch(_))
        ));
    }

    #[test]
    fn solve_linear_system_rejects_ragged_matrices_without_panicking() {
        // Ragged A (row 1 shorter than row 0).
        let ragged_a_short = vec![vec![1, 2], vec![3]];
        let ok_b = vec![vec![1], vec![2]];
        assert!(matches!(
            solve_linear_system_mod_t(&ragged_a_short, &ok_b, 17),
            Err(OmrError::DimensionMismatch(_))
        ));

        // Ragged A (row 1 longer than row 0).
        let ragged_a_long = vec![vec![1, 2], vec![3, 4, 5]];
        assert!(matches!(
            solve_linear_system_mod_t(&ragged_a_long, &ok_b, 17),
            Err(OmrError::DimensionMismatch(_))
        ));

        // Ragged B (row 1 shorter than row 0).
        let ok_a = vec![vec![1, 0], vec![0, 1]];
        let ragged_b_short = vec![vec![1, 2], vec![3]];
        assert!(matches!(
            solve_linear_system_mod_t(&ok_a, &ragged_b_short, 17),
            Err(OmrError::DimensionMismatch(_))
        ));

        // Ragged B (row 1 longer than row 0).
        let ragged_b_long = vec![vec![1], vec![2, 3]];
        assert!(matches!(
            solve_linear_system_mod_t(&ok_a, &ragged_b_long, 17),
            Err(OmrError::DimensionMismatch(_))
        ));

        // Empty / mismatched / non-prime modulus.
        assert!(solve_linear_system_mod_t(&[], &[], 17).is_err());
        assert!(solve_linear_system_mod_t(&ok_a, &[vec![1]], 17).is_err());
        assert!(matches!(
            solve_linear_system_mod_t(&ok_a, &ok_b, 15),
            Err(OmrError::InvalidParams(_))
        ));
    }

    #[test]
    fn from_bytes_validates_exact_body_length_before_bfv_context_or_allocations() {
        // Forged minimal PRODUCTION headers (only ~40 bytes): must fail immediately on exact
        // length check WITHOUT spending CPU/RAM building `BfvContext::new` for N=8192!
        let mut dk_hdr = Vec::new();
        write_header(&mut dk_hdr, TAG_DETECTION_KEY, &OmrParams::PRODUCTION);
        assert!(matches!(
            DetectionKey::from_bytes(&dk_hdr),
            Err(OmrError::InvalidEncoding("detection key length mismatch"))
        ));

        let mut ck_hdr = Vec::new();
        write_header(&mut ck_hdr, TAG_CLUE_KEY, &OmrParams::PRODUCTION);
        assert!(matches!(
            PvwClueKey::from_bytes(&ck_hdr),
            Err(OmrError::InvalidEncoding("clue key length mismatch"))
        ));

        let mut clue_hdr = Vec::new();
        write_header(&mut clue_hdr, TAG_CLUE, &OmrParams::PRODUCTION);
        assert!(matches!(
            OmrClue::from_bytes(&clue_hdr),
            Err(OmrError::InvalidEncoding("clue length mismatch"))
        ));

        let mut dig_hdr = Vec::new();
        write_header(&mut dig_hdr, TAG_DIGEST, &OmrParams::PRODUCTION);
        dig_hdr.extend_from_slice(&4u32.to_le_bytes());
        dig_hdr.extend_from_slice(&32u32.to_le_bytes());
        dig_hdr.extend_from_slice(&2u32.to_le_bytes());
        dig_hdr.extend_from_slice(&[0x11; 32]);
        assert!(matches!(
            OmrDigest::from_bytes(&dig_hdr),
            Err(OmrError::InvalidEncoding("digest length mismatch"))
        ));
    }

    #[test]
    fn cr12_production_compact_and_prg_compressed_detection_key_parity() {
        // 1. Validate PRODUCTION and PRODUCTION_LOW_FP security floor, RLWE 128-bit bound, and
        //    chunk framing constants (RA1-C2: unsafe N = 8192 compact profile removed).
        OmrParams::PRODUCTION
            .validate_production_security()
            .unwrap();
        OmrParams::PRODUCTION_LOW_FP
            .validate_production_security()
            .unwrap();
        assert_eq!(OmrParams::PRODUCTION.bfv.n, 16_384);
        assert_eq!(OmrParams::PRODUCTION.bfv.moduli.len(), 7);
        assert_eq!(OmrParams::PRODUCTION_LOW_FP.bfv.moduli.len(), 7);
        assert_eq!(OmrParams::PRODUCTION.bfv.t, 257);
        assert_eq!(OmrParams::PRODUCTION.bfv.eta, 2);
        assert_eq!(OmrParams::PRODUCTION.pvw_n, 512);
        assert_eq!(OmrParams::PRODUCTION.pvw_m, 512);
        assert_eq!(OmrParams::PRODUCTION.pvw_ell, 8);
        assert_eq!(OmrParams::PRODUCTION.pvw_r_weight, 48);
        assert_eq!(OMR_WIRE_CHUNK_BYTES, 524_288);
        assert_eq!(MAX_OMR_COMPRESSED_DK_BYTES, 128 * 1024 * 1024);
        assert_eq!(MAX_OMR_DIGEST_CHUNKED_BYTES, 16 * 1024 * 1024);

        // Reject N = 8192, L = 5 (fails both BFV noise budget and 128-bit RLWE security).
        const WEAK_N8192_L5: OmrParams = OmrParams {
            bfv: BfvParams {
                n: 8_192,
                t: 257,
                moduli: &[
                    CANONICAL_MODULI_50[0],
                    CANONICAL_MODULI_50[1],
                    CANONICAL_MODULI_50[2],
                    CANONICAL_MODULI_50[3],
                    CANONICAL_MODULI_50[4],
                ],
                eta: 2,
            },
            ..OmrParams::PRODUCTION
        };
        assert!(WEAK_N8192_L5.validate_production_security().is_err());

        // Reject N = 16384, L = 6 (DA-P1-1: 6 limbs overflows BFV noise budget at depth 11-12).
        const WEAK_N16384_L6: OmrParams = OmrParams {
            bfv: BfvParams {
                moduli: &[
                    CANONICAL_MODULI_50[0],
                    CANONICAL_MODULI_50[1],
                    CANONICAL_MODULI_50[2],
                    CANONICAL_MODULI_50[3],
                    CANONICAL_MODULI_50[4],
                    CANONICAL_MODULI_50[5],
                ],
                ..OmrParams::PRODUCTION.bfv
            },
            ..OmrParams::PRODUCTION
        };
        assert!(WEAK_N16384_L6.validate_production_security().is_err());

        // Reject N = 16384, L = 9 (excessive log2(Q * p_0) > 411 violates 128-bit RLWE bound!).
        const EXCESSIVE_MODULI_9: [u64; 9] = [
            CANONICAL_MODULI_50[0],
            CANONICAL_MODULI_50[1],
            CANONICAL_MODULI_50[2],
            CANONICAL_MODULI_50[3],
            CANONICAL_MODULI_50[4],
            CANONICAL_MODULI_50[5],
            CANONICAL_MODULI_50[6],
            1_125_899_911_364_609,
            1_125_899_912_052_737,
        ];
        const EXCESSIVE_N16384_L9: OmrParams = OmrParams {
            bfv: BfvParams {
                n: 16_384,
                t: 257,
                moduli: &EXCESSIVE_MODULI_9,
                eta: 2,
            },
            ..OmrParams::PRODUCTION
        };
        assert_eq!(
            EXCESSIVE_N16384_L9.validate_production_security(),
            Err(OmrError::InvalidParams(
                "production BFV log2(Q * p_0) exceeds 128-bit RLWE security bound for N"
            ))
        );

        // Verify compressed total byte size for PRODUCTION (~112.9 MiB) and PRODUCTION_LOW_FP
        // (~116.4 MiB) stay strictly below MAX_OMR_COMPRESSED_DK_BYTES (128 MiB).
        for prod in [OmrParams::PRODUCTION, OmrParams::PRODUCTION_LOW_FP] {
            let prod_body = DetectionKey::compressed_body_bytes(&prod).unwrap();
            let prod_total =
                OMR_COMPRESSED_DK_MAGIC.len() + 25 + prod.bfv.moduli.len() * 8 + prod_body;
            assert!(
                prod_total > 110 * 1024 * 1024 && prod_total < MAX_OMR_COMPRESSED_DK_BYTES,
                "production compressed total size {prod_total} out of expected range (< 128 MiB)"
            );
        }

        // 2. Verify 7-limb t=257 depth-11 BFV noise margin (real detect + recover) and exact
        //    XOMRK2 compressed byte count (`out.len() == header_est + body_len`).
        const DEPTH11_7LIMB: OmrParams = OmrParams {
            bfv: BfvParams {
                n: 64,
                t: 257,
                moduli: &CANONICAL_MODULI_50,
                eta: 2,
            },
            pvw_n: 32,
            pvw_m: 64,
            pvw_ell: 8,
            r_max: 28,
            pvw_eta: 1,
            pvw_e2_eta: 1,
            pvw_r_weight: 48,
        };
        let (sk6, ck6, dk6) = keygen_from_seed(DEPTH11_7LIMB, [0x91; 32]).unwrap();
        let (_, ck6_other, _) = keygen_from_seed(DEPTH11_7LIMB, [0x92; 32]).unwrap();
        let dk6_comp = dk6.to_compressed_bytes().unwrap();
        let dk6_uncomp = dk6.to_bytes();
        let expected_dk6_total = OMR_COMPRESSED_DK_MAGIC.len()
            + 25
            + DEPTH11_7LIMB.bfv.moduli.len() * 8
            + DetectionKey::compressed_body_bytes(&DEPTH11_7LIMB).unwrap();
        assert_eq!(dk6_comp.len(), expected_dk6_total);
        assert_eq!(&dk6_comp[..6], &OMR_COMPRESSED_DK_MAGIC);
        assert!(
            dk6_comp.len() * 2 < dk6_uncomp.len() + 256,
            "compressed DK ({}) should be ~half of uncompressed ({})",
            dk6_comp.len(),
            dk6_uncomp.len()
        );
        let dk6_rt =
            DetectionKey::from_compressed_bytes_for_params(&dk6_comp, &DEPTH11_7LIMB).unwrap();
        assert_eq!(dk6_rt, dk6);
        assert_eq!(dk6_rt.a_seed, dk6.a_seed);
        assert_eq!(dk6_rt.to_bytes(), dk6_uncomp);

        let items6 = vec![
            build_item_from_seed(&ck6_other, 0, b"prod-noise".to_vec(), [0x11; 32]).unwrap(),
            build_item_from_seed(&ck6, 1, b"prod-match".to_vec(), [0x22; 32]).unwrap(),
        ];
        let dig_orig = detect_and_compress(&dk6, &items6, 2, [0x93; 32]).unwrap();
        let dig_comp = detect_and_compress(&dk6_rt, &items6, 2, [0x93; 32]).unwrap();
        assert_eq!(dig_comp, dig_orig);
        assert_eq!(
            recover(&sk6, &dig_comp).unwrap(),
            vec![RecoveredMessage {
                index: 1,
                payload: b"prod-match".to_vec(),
            }]
        );

        // 3. Fast TEST_FAST PRG-compressed round-trip, exact length match, bit-for-bit
        //    detect/recover parity, downgrade rejection, truncation, bad magic, and missing-seed.
        let (sk_fast, ck_fast, dk_fast) =
            keygen_from_seed(OmrParams::TEST_FAST, [0x81; 32]).unwrap();
        let fast_comp = dk_fast.to_compressed_bytes().unwrap();
        let fast_uncomp = dk_fast.to_bytes();
        let expected_fast_total = OMR_COMPRESSED_DK_MAGIC.len()
            + 25
            + OmrParams::TEST_FAST.bfv.moduli.len() * 8
            + DetectionKey::compressed_body_bytes(&OmrParams::TEST_FAST).unwrap();
        assert_eq!(fast_comp.len(), expected_fast_total);
        assert!(fast_comp.len() * 2 < fast_uncomp.len() + 256);
        // Default `from_compressed_bytes` MUST reject toy TEST_FAST downgrade!
        assert!(DetectionKey::from_compressed_bytes(&fast_comp).is_err());
        let dk_fast_rt =
            DetectionKey::from_compressed_bytes_for_params(&fast_comp, &OmrParams::TEST_FAST)
                .unwrap();
        assert_eq!(dk_fast_rt, dk_fast);
        assert_eq!(dk_fast_rt.to_bytes(), fast_uncomp);
        // Bit-for-bit identical digest between original and decompressed DetectionKey:
        let item_fast =
            build_item_from_seed(&ck_fast, 0, b"fast-parity!!".to_vec(), [0x82; 32]).unwrap();
        let d_a = detect_and_compress(&dk_fast, core::slice::from_ref(&item_fast), 2, [0x83; 32])
            .unwrap();
        let d_b = detect_and_compress(&dk_fast_rt, &[item_fast], 2, [0x83; 32]).unwrap();
        assert_eq!(d_a, d_b);
        assert_eq!(
            recover(&sk_fast, &d_b).unwrap()[0].payload,
            b"fast-parity!!"
        );

        // Malformed XOMRK2 frames rejected cleanly before BfvContext allocation:
        assert!(
            DetectionKey::from_compressed_bytes_for_params(
                &fast_comp[..fast_comp.len() - 1],
                &OmrParams::TEST_FAST
            )
            .is_err()
        );
        let mut bad_magic = fast_comp.clone();
        bad_magic[5] = b'1';
        assert!(
            DetectionKey::from_compressed_bytes_for_params(&bad_magic, &OmrParams::TEST_FAST)
                .is_err()
        );
        // Uncompressed decode clears `a_seed`, so re-compressing without seed returns Err.
        let dk_no_seed =
            DetectionKey::from_bytes_for_params(&fast_uncomp, &OmrParams::TEST_FAST).unwrap();
        assert!(dk_no_seed.a_seed.is_none());
        assert!(dk_no_seed.to_compressed_bytes().is_err());

        // Fast pre-length-check DoS test on truncated PRODUCTION XOMRK2 header:
        let mut prod_hdr = OMR_COMPRESSED_DK_MAGIC.to_vec();
        write_params_body(&mut prod_hdr, &OmrParams::PRODUCTION);
        assert!(matches!(
            DetectionKey::from_compressed_bytes(&prod_hdr),
            Err(OmrError::InvalidEncoding(
                "compressed detection key length mismatch"
            ))
        ));
    }

    #[test]
    fn da_p1_tg2_production_n16384_l7_bfv_noise_margin_and_decryption_headroom() {
        // Real `N = 16,384, L = 7` BFV noise-margin & decryption regression test (`DA-P1-1` /
        // `DA-P1-TG2`): proves BOTH `OmrParams::PRODUCTION` (`ell = 8`, depth 11) and
        // `OmrParams::PRODUCTION_LOW_FP` (`ell = 12`, depth 12) decrypt cleanly through full
        // PVW dot-product -> 14-step Galois trace -> diff^2 -> degree-128 Paterson-Stockmeyer ->
        // lane product tree -> 4 KiB payload bucket compression, with `>= 20` bits of exact
        // invariant-noise headroom below `Q / (2t)` even after reserving worst-case `M = 65,536`
        // batch accumulation (`+8` bits for `sqrt(65,536) = 256`).
        let prod = OmrParams::PRODUCTION;
        let low_fp = OmrParams::PRODUCTION_LOW_FP;
        assert_eq!(prod.bfv, low_fp.bfv);
        assert_eq!(prod.bfv.n, 16_384);
        assert_eq!(prod.bfv.moduli.len(), 7);
        assert_eq!(prod.bfv.t, 257);

        let ctx = BfvContext::new(prod.bfv).unwrap();
        let n = prod.bfv.n;
        let t = prod.bfv.t;
        let l = prod.bfv.moduli.len();

        // Exact decryption threshold `floor(Q / (2t))`:
        let (q_over_2t, _) = ctx.q_crt.product.div_rem_u64(2 * t);
        let limit_bits = q_over_2t.bit_len();
        assert!(
            limit_bits >= 340,
            "7-limb 50-bit Q/(2t) must provide >= 340 bits, got {limit_bits}"
        );

        let mut rng = prg_reader(b"DA_P1_TG2_N16384", &[0x5a; 32]);
        let (bfv_sk, _pk_bfv, rlk, s_rns_ntt, s_ext_ntt) =
            ctx.keygen_from_seed_with_a_seed([0x11; 32], &[0x22; 32], &prod);
        let galois_keys = ctx.keygen_galois_trace_keys_with_a_seed(
            &bfv_sk,
            &s_ext_ntt,
            &mut rng,
            &[0x22; 32],
            &prod,
        );

        // Encrypt 1 full 512-row ternary PVW secret lane using exact production symmetric path
        // (with centered plaintext encoding `s = -1 -> -Delta`).
        let pvw_s = sample_ternary_vec(&mut rng, prod.pvw_n);
        let mut s_coeffs = vec![0u64; n];
        for r in 0..prod.pvw_n {
            s_coeffs[r] = (pvw_s[r] as i64).rem_euclid(t as i64) as u64;
        }
        let dk_lane0 = ctx.encrypt_pt_symmetric_with_a(
            &s_rns_ntt,
            &BfvPlaintext { coeffs: s_coeffs },
            expand_dk_c1(&[0x22; 32], &prod, 0),
            &mut rng,
        );

        // Helper measuring exact max invariant noise `||c0 + c1*s - Delta*m_centered||_inf` in bits
        // across all `N = 16,384` polynomial coefficients.
        let measure_noise_bits = |ct: &BfvCiphertext, expected_pt: &[u64]| -> u32 {
            let phase = ct
                .c1
                .mul_coeff(&bfv_sk.s_rns, &ctx.q_tables)
                .add(&ct.c0, ctx.params.moduli);
            let mut max_bits = 0u32;
            let mut res = [0u64; MAX_RNS_LIMBS];
            for (i, &exp_val) in expected_pt.iter().enumerate().take(n) {
                let m = exp_val % t;
                for (k, slot) in res[..l].iter_mut().enumerate() {
                    let q = ctx.params.moduli[k];
                    let scaled_m = ctx.encode_scaled_centered(m, k);
                    *slot = sub_mod(phase.limb(k)[i], scaled_m, q);
                }
                let (mag, _neg) = ctx.q_crt.reconstruct_centered(&res[..l]);
                let bits = mag.bit_len();
                if bits > max_bits {
                    max_bits = bits;
                }
            }
            max_bits
        };

        // Construct a realistic PVW clue vector `a` (`pvw_n = 512`) and matching residual `e = 12`
        // (`|e| <= r_max = 28`).
        let mut clue_a = Vec::with_capacity(prod.pvw_n);
        let mut true_dot: i64 = 0;
        for &sv in &pvw_s {
            let av = sample_uniform_u64(&mut rng, t);
            clue_a.push(av as u16);
            true_dot += (av as i64) * (sv as i64);
        }
        let residual_err: i64 = 12;
        let clue_b = (true_dot + residual_err).rem_euclid(t as i64) as u64;

        // Exact `eval_clue_indicator` step 1..5: reversed `a * N^{-1} mod t` -> mul_plain ->
        // 14-step Galois trace -> `b - dot` -> `diff^2` -> deg-128 Paterson-Stockmeyer.
        let inv_n = mod_inv_prime((n as u64) % t, t);
        let mut a_rev = vec![0u64; n];
        a_rev[0] = mul_mod((clue_a[0] as u64) % t, inv_n, t);
        for r in 1..prod.pvw_n {
            let scaled = mul_mod((clue_a[r] as u64) % t, inv_n, t);
            a_rev[n - r] = neg_mod(scaled, t);
        }
        let dot_packed = ctx.mul_plain(&dk_lane0, &BfvPlaintext { coeffs: a_rev });
        let dot = ctx.galois_trace(&dot_packed, &galois_keys).unwrap();
        let diff = ctx.sub_from_plain_scalar(clue_b, &dot);
        assert_eq!(ctx.decrypt_scalar(&bfv_sk, &diff), residual_err as u64);

        let even_poly = range_indicator_even_poly(t, prod.r_max);
        let y = ctx.try_mul_ct(&diff, &diff, &rlk).unwrap();
        let lane_bit = eval_poly_paterson_stockmeyer(&ctx, &rlk, &y, &even_poly).unwrap();
        assert_eq!(ctx.decrypt_scalar(&bfv_sk, &lane_bit), 1);

        // Depth-11 (`PRODUCTION`, `ell = 8`: 3 product-tree levels) and Depth-12
        // (`PRODUCTION_LOW_FP`, `ell = 12`: 4 product-tree levels; using `w_prod * w_prod` is an
        // upper bound on `ell = 12`'s `(depth-11 * depth-10)` final multiply!).
        let d9 = ctx.try_mul_ct(&lane_bit, &lane_bit, &rlk).unwrap();
        let d10 = ctx.try_mul_ct(&d9, &d9, &rlk).unwrap();
        let w_prod = ctx.try_mul_ct(&d10, &d10, &rlk).unwrap();
        let w_low_fp = ctx.try_mul_ct(&w_prod, &w_prod, &rlk).unwrap();

        assert_eq!(ctx.decrypt_scalar(&bfv_sk, &w_prod), 1);
        assert_eq!(ctx.decrypt_scalar(&bfv_sk, &w_low_fp), 1);

        // Apply worst-case 4 KiB payload + 1,128 B auth trailer bucket compression (`4 + 5,224`
        // full-scale centered `F_257` symbols, worst-case `|s| = 128`).
        let bucket_slots = 4 + MAX_PAYLOAD_BYTES + OMR_AUTH_BYTES;
        let mut bucket_coeffs = vec![0u64; n];
        for (i, slot) in bucket_coeffs[..bucket_slots].iter_mut().enumerate() {
            // Alternating max-magnitude centered symbols `+128` and `-128 ≡ 129 (mod 257)`.
            *slot = if i % 2 == 0 { 128 } else { 129 };
        }
        let bucket_pt = BfvPlaintext {
            coeffs: bucket_coeffs.clone(),
        };

        let bucket_prod = ctx.mul_plain(&w_prod, &bucket_pt);
        let bucket_low_fp = ctx.mul_plain(&w_low_fp, &bucket_pt);

        assert_eq!(ctx.decrypt_pt(&bfv_sk, &bucket_prod).coeffs, bucket_coeffs);
        assert_eq!(
            ctx.decrypt_pt(&bfv_sk, &bucket_low_fp).coeffs,
            bucket_coeffs
        );

        let noise_prod_bits = measure_noise_bits(&bucket_prod, &bucket_coeffs);
        let noise_low_fp_bits = measure_noise_bits(&bucket_low_fp, &bucket_coeffs);

        // Even after reserving `+8` bits for worst-case `M = 65,536` batch accumulation
        // (`sqrt(65,536) = 256` independent items summing into a bucket), BOTH profiles MUST
        // retain `>= 20` bits of invariant-noise headroom below `Q / (2t)`.
        let headroom_prod = limit_bits.saturating_sub(noise_prod_bits);
        let headroom_low_fp = limit_bits.saturating_sub(noise_low_fp_bits);
        assert!(
            headroom_prod >= 28,
            "PRODUCTION N=16384 L=7 4KiB headroom too small: noise={noise_prod_bits}b, limit={limit_bits}b, headroom={headroom_prod}b"
        );
        assert!(
            headroom_low_fp >= 28,
            "PRODUCTION_LOW_FP N=16384 L=7 4KiB headroom too small: noise={noise_low_fp_bits}b, limit={limit_bits}b, headroom={headroom_low_fp}b"
        );
    }
}
