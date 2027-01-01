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

//! **FIPS 205 SLH-DSA** (Stateless Hash-Based Digital Signature Algorithm) in pure safe Rust.
//!
//! Implements the SHAKE256 parameter sets at NIST security category 1 (`n = 16`) and category 5
//! (`n = 32`):
//! - [`SlhDsaParams::SHAKE_128S`] (`PK = 32 B`, `SK = 64 B`, `SIG = 7,856 B`) — compact signatures
//!   for cold-storage and escape hatches.
//! - [`SlhDsaParams::SHAKE_128F`] (`PK = 32 B`, `SK = 64 B`, `SIG = 17,088 B`) — fast signing for
//!   interactive escape hatches and tests.
//! - [`SlhDsaParams::SHAKE_256S`] (`PK = 64 B`, `SK = 128 B`, `SIG = 29,792 B`) — NIST Level-5
//!   post-lattice signatures (`SigSuiteId = 0x07`).
//!
//! All hash calls use [`crate::keccak::Shake256`] directly following FIPS 205 §11.1 (full 32-byte
//! `ADRS`). Pure-mode signing and verification apply FIPS 205 §10.2.1 context framing
//! `M' = 0x00 || len(ctx) || ctx || msg` (`ctx.len() <= 255`). Internal functions
//! ([`slh_keygen_internal`], [`slh_sign_internal`], [`slh_verify_internal`], and their
//! `slh_256s_*` counterparts) are also exported for NIST ACVP vector verification.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::fmt;

use xcr_csprng::{Zeroizing, zeroize_bytes};
use xcr_primitives::Hash32;

use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::keccak::Shake256;

/// Security parameter `n` in bytes for SLH-DSA-SHAKE-128{s,f}.
pub const SLH_DSA_N: usize = 16;

/// Public key length in bytes for `SLH-DSA-SHAKE-128{s,f}` (`2 * n = 32`).
pub const SLH_DSA_PK_BYTES: usize = 32;

/// Secret key length in bytes for `SLH-DSA-SHAKE-128{s,f}` (`4 * n = 64`:
/// `SK.seed || SK.prf || PK.seed || PK.root`).
pub const SLH_DSA_SK_BYTES: usize = 64;

/// Seed length in bytes for `SLH-DSA-SHAKE-128{s,f}` (`3 * n = 48`:
/// `SK.seed || SK.prf || PK.seed`).
pub const SLH_DSA_SEED_BYTES: usize = 48;

/// Security parameter `n` in bytes for `SLH-DSA-SHAKE-256s` (NIST Category 5).
pub const SLH_DSA_256S_N: usize = 32;

/// Public key length in bytes for `SLH-DSA-SHAKE-256s` (`2 * n = 64`).
pub const SLH_DSA_256S_PK_BYTES: usize = 64;

/// Secret key length in bytes for `SLH-DSA-SHAKE-256s` (`4 * n = 128`:
/// `SK.seed || SK.prf || PK.seed || PK.root`).
pub const SLH_DSA_256S_SK_BYTES: usize = 128;

/// Seed length in bytes for `SLH-DSA-SHAKE-256s` (`3 * n = 96`:
/// `SK.seed || SK.prf || PK.seed`).
pub const SLH_DSA_256S_SEED_BYTES: usize = 96;

/// Maximum pure-mode context length in bytes (FIPS 205 §10.2.1).
pub const SLH_DSA_MAX_CONTEXT_BYTES: usize = 255;

/// Signature length in bytes for `SLH-DSA-SHAKE-128s`.
pub const SLH_DSA_SHAKE_128S_SIG_BYTES: usize = 7_856;

/// Signature length in bytes for `SLH-DSA-SHAKE-128f`.
pub const SLH_DSA_SHAKE_128F_SIG_BYTES: usize = 17_088;

/// Signature length in bytes for `SLH-DSA-SHAKE-256s` (FIPS 205 Table 2).
pub const SLH_DSA_SHAKE_256S_SIG_BYTES: usize = 29_792;

/// Domain tag committing a 64-byte `SLH-DSA-SHAKE-256s` public key into a 32-byte `Hash32` root.
pub const SLH_DSA_256S_PK_COMMITMENT_DOMAIN: &str = "XCR.SLH_DSA_256S.PK.V1";

/// WOTS+ Winternitz parameters (`lg_w = 4`, `w = 16`).
const WOTS_LG_W: u32 = 4;
const WOTS_W: u32 = 16;
const WOTS_LEN2: usize = 3;

/// Maximum security parameter `n` across supported SHAKE parameter sets (`16` or `32`).
const MAX_N: usize = SLH_DSA_256S_N;

/// Maximum WOTS+ chains (`2 * MAX_N + len2 = 64 + 3 = 67` for `SHAKE-256s`).
const MAX_WOTS_LEN: usize = 2 * MAX_N + WOTS_LEN2;

/// Maximum WOTS+ signature length in bytes (`67 * 32 = 2,144` for `SHAKE-256s`).
const MAX_WOTS_SIG_BYTES: usize = MAX_WOTS_LEN * MAX_N;

/// Maximum XMSS subtree height `h'` across 128s (9), 128f (3), and 256s (8).
const MAX_HP: usize = 9;

/// Maximum `m` (message digest length) across 128s (30), 128f (34), and 256s (47).
const MAX_M_BYTES: usize = 47;

/// Maximum `k` (FORS trees) across 128s (14), 128f (33), and 256s (22).
const MAX_FORS_K: usize = 33;

/// FIPS 205 §4.2 address type constants.
const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

/// FIPS 205 SLH-DSA-SHAKE parameter set descriptor.
///
/// Fields are private so callers can only use the validated NIST parameter constants
/// ([`Self::SHAKE_128S`], [`Self::SHAKE_128F`], [`Self::SHAKE_256S`]); inspect them via the
/// `const fn` getters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlhDsaParams {
    name: &'static str,
    n: usize,
    h: usize,
    d: usize,
    hp: usize,
    a: usize,
    k: usize,
    m: usize,
    sig_bytes: usize,
}

/// Enumerated FIPS 205 SLH-DSA-SHAKE parameter sets supported by `xcr-crypto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SlhDsaParamSet {
    /// NIST Category 1 compact signatures (`SLH-DSA-SHAKE-128s`, `n = 16`, `sig = 7,856 B`).
    Shake128s = 0,
    /// NIST Category 1 fast signing (`SLH-DSA-SHAKE-128f`, `n = 16`, `sig = 17,088 B`).
    Shake128f = 1,
    /// NIST Category 5 compact signatures (`SLH-DSA-SHAKE-256s`, `n = 32`, `sig = 29,792 B`).
    Shake256s = 2,
}

const _: () = {
    assert!(core::mem::size_of::<SlhDsaParamSet>() == 1);
    assert!(SLH_DSA_PK_BYTES == 32);
    assert!(SLH_DSA_SK_BYTES == 64);
    assert!(SLH_DSA_SEED_BYTES == 48);
    assert!(SLH_DSA_SHAKE_128S_SIG_BYTES == 7_856);
    assert!(SLH_DSA_SHAKE_128F_SIG_BYTES == 17_088);
    assert!(SLH_DSA_256S_PK_BYTES == 64);
    assert!(SLH_DSA_256S_SK_BYTES == 128);
    assert!(SLH_DSA_256S_SEED_BYTES == 96);
    assert!(SLH_DSA_SHAKE_256S_SIG_BYTES == 29_792);
};

impl SlhDsaParamSet {
    /// Returns the validated FIPS 205 [`SlhDsaParams`] descriptor for this parameter set.
    #[inline]
    #[must_use]
    pub const fn params(self) -> SlhDsaParams {
        match self {
            Self::Shake128s => SlhDsaParams::SHAKE_128S,
            Self::Shake128f => SlhDsaParams::SHAKE_128F,
            Self::Shake256s => SlhDsaParams::SHAKE_256S,
        }
    }
}

impl SlhDsaParams {
    /// **SLH-DSA-SHAKE-128s** (`n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4, m=30`).
    ///
    /// Compact 7,856-byte signatures; ideal for cold-storage roots and escape hatches.
    pub const SHAKE_128S: Self = Self {
        name: "SLH-DSA-SHAKE-128s",
        n: SLH_DSA_N,
        h: 63,
        d: 7,
        hp: 9,
        a: 12,
        k: 14,
        m: 30,
        sig_bytes: SLH_DSA_SHAKE_128S_SIG_BYTES,
    };

    /// **SLH-DSA-SHAKE-128f** (`n=16, h=66, d=22, h'=3, a=6, k=33, lg_w=4, m=34`).
    ///
    /// Fast-signing 17,088-byte signatures.
    pub const SHAKE_128F: Self = Self {
        name: "SLH-DSA-SHAKE-128f",
        n: SLH_DSA_N,
        h: 66,
        d: 22,
        hp: 3,
        a: 6,
        k: 33,
        m: 34,
        sig_bytes: SLH_DSA_SHAKE_128F_SIG_BYTES,
    };

    /// **SLH-DSA-SHAKE-256s** (`n=32, h=64, d=8, h'=8, a=14, k=22, lg_w=4, m=47`).
    ///
    /// NIST Level-5 (Category 5) 29,792-byte post-lattice signatures (`PK = 64 B`, `SK = 128 B`).
    pub const SHAKE_256S: Self = Self {
        name: "SLH-DSA-SHAKE-256s",
        n: SLH_DSA_256S_N,
        h: 64,
        d: 8,
        hp: 8,
        a: 14,
        k: 22,
        m: 47,
        sig_bytes: SLH_DSA_SHAKE_256S_SIG_BYTES,
    };

    /// Human-readable NIST parameter set name.
    #[inline]
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Security parameter `n` in bytes (`16` or `32`).
    #[inline]
    #[must_use]
    pub const fn n(&self) -> usize {
        self.n
    }

    /// Public key length in bytes (`2 * n`).
    #[inline]
    #[must_use]
    pub const fn pk_bytes(&self) -> usize {
        2 * self.n
    }

    /// Secret key length in bytes (`4 * n`).
    #[inline]
    #[must_use]
    pub const fn sk_bytes(&self) -> usize {
        4 * self.n
    }

    /// Keygen seed length in bytes (`3 * n`).
    #[inline]
    #[must_use]
    pub const fn seed_bytes(&self) -> usize {
        3 * self.n
    }

    /// Total hypertree height `h`.
    #[inline]
    #[must_use]
    pub const fn h(&self) -> usize {
        self.h
    }

    /// Number of hypertree layers `d`.
    #[inline]
    #[must_use]
    pub const fn d(&self) -> usize {
        self.d
    }

    /// Height `h' = h / d` of each XMSS subtree.
    #[inline]
    #[must_use]
    pub const fn hp(&self) -> usize {
        self.hp
    }

    /// Height `a` of each FORS tree.
    #[inline]
    #[must_use]
    pub const fn a(&self) -> usize {
        self.a
    }

    /// Number `k` of FORS trees.
    #[inline]
    #[must_use]
    pub const fn k(&self) -> usize {
        self.k
    }

    /// Winternitz parameter `lg_w` (`4`).
    #[inline]
    #[must_use]
    pub const fn lg_w(&self) -> u32 {
        WOTS_LG_W
    }

    /// Message digest length `m` in bytes.
    #[inline]
    #[must_use]
    pub const fn m(&self) -> usize {
        self.m
    }

    /// Signature length in bytes.
    #[inline]
    #[must_use]
    pub const fn sig_bytes(&self) -> usize {
        self.sig_bytes
    }

    #[inline]
    const fn wots_len(self) -> usize {
        2 * self.n + WOTS_LEN2
    }

    #[inline]
    const fn wots_sig_bytes(self) -> usize {
        self.wots_len() * self.n
    }

    #[inline]
    const fn fors_msg_bytes(self) -> usize {
        (self.k * self.a).div_ceil(8)
    }

    #[inline]
    const fn tree_index_bytes(self) -> usize {
        (self.h - self.hp).div_ceil(8)
    }

    #[inline]
    const fn leaf_index_bytes(self) -> usize {
        self.hp.div_ceil(8)
    }

    #[inline]
    const fn fors_sig_bytes(self) -> usize {
        self.k * (1 + self.a) * self.n
    }

    #[inline]
    const fn xmss_sig_bytes(self) -> usize {
        self.wots_sig_bytes() + self.hp * self.n
    }
}

/// Convenience alias for [`SlhDsaParams::SHAKE_128S`].
pub const SLH_DSA_SHAKE_128S: SlhDsaParams = SlhDsaParams::SHAKE_128S;

/// Convenience alias for [`SlhDsaParams::SHAKE_128F`].
pub const SLH_DSA_SHAKE_128F: SlhDsaParams = SlhDsaParams::SHAKE_128F;

/// Convenience alias for [`SlhDsaParams::SHAKE_256S`].
pub const SLH_DSA_SHAKE_256S: SlhDsaParams = SlhDsaParams::SHAKE_256S;

/// Errors returned by SLH-DSA operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaError {
    /// Context string exceeds [`SLH_DSA_MAX_CONTEXT_BYTES`] (255 bytes).
    ContextTooLong,
    /// Parameter set `n` does not match the fixed-width key type (`n = 16` vs `n = 32`).
    InvalidParamSet,
}

impl fmt::Display for SlhDsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContextTooLong => {
                write!(
                    f,
                    "SLH-DSA context exceeds {SLH_DSA_MAX_CONTEXT_BYTES} bytes"
                )
            }
            Self::InvalidParamSet => f.write_str(
                "SLH-DSA parameter set n does not match this key type (use SlhDsa256sSecretKey for SHAKE-256s)",
            ),
        }
    }
}

impl core::error::Error for SlhDsaError {}

/// SLH-DSA public key (`PK.seed || PK.root`, 32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlhDsaPublicKey {
    params: SlhDsaParams,
    bytes: [u8; SLH_DSA_PK_BYTES],
}

impl SlhDsaPublicKey {
    /// Constructs a public key from its raw 32-byte encoding and parameter set.
    #[inline]
    #[must_use]
    pub const fn from_bytes(params: SlhDsaParams, bytes: [u8; SLH_DSA_PK_BYTES]) -> Self {
        Self { params, bytes }
    }

    /// Returns the raw 32-byte encoding (`PK.seed || PK.root`).
    #[inline]
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SLH_DSA_PK_BYTES] {
        self.bytes
    }

    /// Returns the parameter set associated with this key.
    #[inline]
    #[must_use]
    pub const fn params(&self) -> SlhDsaParams {
        self.params
    }

    /// Verifies a pure-mode SLH-DSA signature over `(msg, ctx)`.
    #[inline]
    #[must_use]
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        verify(self.params, &self.bytes, msg, ctx, sig)
    }
}

/// SLH-DSA secret key (`SK.seed || SK.prf || PK.seed || PK.root`, 64 bytes).
///
/// Zeroized on drop via [`xcr_csprng::zeroize_bytes`], intentionally does not implement `Clone`,
/// and redacts its [`fmt::Debug`] output.
pub struct SlhDsaSecretKey {
    params: SlhDsaParams,
    bytes: [u8; SLH_DSA_SK_BYTES],
}

impl Drop for SlhDsaSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl fmt::Debug for SlhDsaSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaSecretKey")
            .field("params", &self.params.name)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl SlhDsaSecretKey {
    /// Fallible deterministic SLH-DSA (`n = 16`) key generation from a 48-byte seed, returning
    /// [`SlhDsaError::InvalidParamSet`] if `params.n != SLH_DSA_N`.
    pub fn try_keygen_from_seed(
        params: SlhDsaParams,
        mut seed: [u8; SLH_DSA_SEED_BYTES],
    ) -> Result<Self, SlhDsaError> {
        if params.n != SLH_DSA_N {
            zeroize_bytes(&mut seed);
            return Err(SlhDsaError::InvalidParamSet);
        }
        let mut sk_seed = [0u8; SLH_DSA_N];
        let mut sk_prf = [0u8; SLH_DSA_N];
        let mut pk_seed = [0u8; SLH_DSA_N];
        sk_seed.copy_from_slice(&seed[0..16]);
        sk_prf.copy_from_slice(&seed[16..32]);
        pk_seed.copy_from_slice(&seed[32..48]);
        zeroize_bytes(&mut seed);

        let (sk, _pk) = try_slh_keygen_internal(params, &sk_seed, &sk_prf, &pk_seed)?;
        zeroize_bytes(&mut sk_seed);
        zeroize_bytes(&mut sk_prf);
        zeroize_bytes(&mut pk_seed);
        Ok(Self { params, bytes: sk })
    }

    /// Generates a deterministic SLH-DSA keypair from a 48-byte seed
    /// (`SK.seed || SK.prf || PK.seed`).
    #[must_use]
    pub fn keygen_from_seed(params: SlhDsaParams, seed: [u8; SLH_DSA_SEED_BYTES]) -> Self {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_keygen_from_seed.
        Self::try_keygen_from_seed(params, seed)
            .expect("SlhDsaSecretKey requires n=16 params; use SlhDsa256sSecretKey for SHAKE-256s")
    }

    /// Fallibly wraps a raw 64-byte secret key (`SK.seed || SK.prf || PK.seed || PK.root`),
    /// returning [`SlhDsaError::InvalidParamSet`] if `params.n != SLH_DSA_N`.
    #[inline]
    pub const fn try_from_bytes(
        params: SlhDsaParams,
        bytes: [u8; SLH_DSA_SK_BYTES],
    ) -> Result<Self, SlhDsaError> {
        if params.n != SLH_DSA_N {
            return Err(SlhDsaError::InvalidParamSet);
        }
        Ok(Self { params, bytes })
    }

    /// Wraps a raw 64-byte secret key (`SK.seed || SK.prf || PK.seed || PK.root`).
    #[inline]
    #[must_use]
    pub const fn from_bytes(params: SlhDsaParams, bytes: [u8; SLH_DSA_SK_BYTES]) -> Self {
        Self { params, bytes }
    }

    /// Exports the raw 64-byte secret key inside a [`Zeroizing`] guard.
    #[inline]
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; SLH_DSA_SK_BYTES]> {
        Zeroizing::new(self.bytes)
    }

    /// Returns the parameter set associated with this key.
    #[inline]
    #[must_use]
    pub const fn params(&self) -> SlhDsaParams {
        self.params
    }

    /// Extracts the corresponding 32-byte [`SlhDsaPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> SlhDsaPublicKey {
        let mut pk = [0u8; SLH_DSA_PK_BYTES];
        pk.copy_from_slice(&self.bytes[32..64]);
        SlhDsaPublicKey {
            params: self.params,
            bytes: pk,
        }
    }

    /// Signs `msg` with context `ctx` using pure-mode FIPS 205 §10.2.1 framing.
    ///
    /// Pass `opt_rand = Some(r)` for hedged signing or `None` for deterministic signing
    /// (`opt_rand = PK.seed`).
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: Option<[u8; SLH_DSA_N]>,
    ) -> Result<Vec<u8>, SlhDsaError> {
        if ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES {
            return Err(SlhDsaError::ContextTooLong);
        }
        if self.params.n != SLH_DSA_N {
            return Err(SlhDsaError::InvalidParamSet);
        }
        let header = [0x00u8, ctx.len() as u8];
        Ok(slh_sign_internal_parts_const::<SLH_DSA_N>(
            self.params,
            &[&header, ctx, msg],
            &self.bytes,
            opt_rand,
        ))
    }
}

/// SLH-DSA-SHAKE-256s public key (`PK.seed || PK.root`, 64 bytes, NIST Category 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlhDsa256sPublicKey {
    bytes: [u8; SLH_DSA_256S_PK_BYTES],
}

impl SlhDsa256sPublicKey {
    /// Constructs a `SLH-DSA-SHAKE-256s` public key from its raw 64-byte encoding.
    #[inline]
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SLH_DSA_256S_PK_BYTES]) -> Self {
        Self { bytes }
    }

    /// Constructs a `SLH-DSA-SHAKE-256s` public key from a byte slice, rejecting lengths `!= 64`.
    #[inline]
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; SLH_DSA_256S_PK_BYTES] = bytes.try_into().ok()?;
        Some(Self { bytes: arr })
    }

    /// Returns the raw 64-byte encoding (`PK.seed || PK.root`).
    #[inline]
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SLH_DSA_256S_PK_BYTES] {
        self.bytes
    }

    /// Returns the parameter set ([`SlhDsaParams::SHAKE_256S`]).
    #[inline]
    #[must_use]
    pub const fn params(&self) -> SlhDsaParams {
        SlhDsaParams::SHAKE_256S
    }

    /// Computes the canonical 32-byte domain-separated commitment for embedding in a
    /// [`crate::PublicKey`] (`SignatureScheme::SlhDsa256s`).
    #[must_use]
    pub fn commitment(&self) -> Hash32 {
        domain_hash(
            SLH_DSA_256S_PK_COMMITMENT_DOMAIN,
            &[
                &[crate::signing_keys::SignatureScheme::SlhDsa256s as u8],
                &self.bytes,
            ],
        )
    }

    /// Verifies a pure-mode `SLH-DSA-SHAKE-256s` signature over `(msg, ctx)`.
    #[inline]
    #[must_use]
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        verify_256s(&self.bytes, msg, ctx, sig)
    }
}

/// SLH-DSA-SHAKE-256s secret key (`SK.seed || SK.prf || PK.seed || PK.root`, 128 bytes).
///
/// Zeroized on drop via [`xcr_csprng::zeroize_bytes`], intentionally does not implement `Clone`,
/// and redacts its [`fmt::Debug`] output.
pub struct SlhDsa256sSecretKey {
    bytes: [u8; SLH_DSA_256S_SK_BYTES],
}

impl Drop for SlhDsa256sSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl fmt::Debug for SlhDsa256sSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsa256sSecretKey")
            .field("params", &SlhDsaParams::SHAKE_256S.name)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl SlhDsa256sSecretKey {
    /// Generates a deterministic `SLH-DSA-SHAKE-256s` keypair from a 96-byte seed
    /// (`SK.seed || SK.prf || PK.seed`).
    #[must_use]
    pub fn keygen_from_seed(mut seed: [u8; SLH_DSA_256S_SEED_BYTES]) -> Self {
        let mut sk_seed = [0u8; SLH_DSA_256S_N];
        let mut sk_prf = [0u8; SLH_DSA_256S_N];
        let mut pk_seed = [0u8; SLH_DSA_256S_N];
        sk_seed.copy_from_slice(&seed[0..32]);
        sk_prf.copy_from_slice(&seed[32..64]);
        pk_seed.copy_from_slice(&seed[64..96]);
        zeroize_bytes(&mut seed);

        let (sk, _pk) = slh_256s_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        zeroize_bytes(&mut sk_seed);
        zeroize_bytes(&mut sk_prf);
        zeroize_bytes(&mut pk_seed);
        Self { bytes: sk }
    }

    /// Wraps a raw 128-byte secret key (`SK.seed || SK.prf || PK.seed || PK.root`).
    #[inline]
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SLH_DSA_256S_SK_BYTES]) -> Self {
        Self { bytes }
    }

    /// Exports the raw 128-byte secret key inside a [`Zeroizing`] guard.
    #[inline]
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; SLH_DSA_256S_SK_BYTES]> {
        Zeroizing::new(self.bytes)
    }

    /// Returns the parameter set ([`SlhDsaParams::SHAKE_256S`]).
    #[inline]
    #[must_use]
    pub const fn params(&self) -> SlhDsaParams {
        SlhDsaParams::SHAKE_256S
    }

    /// Extracts the corresponding 64-byte [`SlhDsa256sPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> SlhDsa256sPublicKey {
        let mut pk = [0u8; SLH_DSA_256S_PK_BYTES];
        pk.copy_from_slice(&self.bytes[64..128]);
        SlhDsa256sPublicKey { bytes: pk }
    }

    /// Signs `msg` with context `ctx` using pure-mode FIPS 205 §10.2.1 framing.
    ///
    /// Pass `opt_rand = Some(r)` for hedged signing or `None` for deterministic signing
    /// (`opt_rand = PK.seed`).
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: Option<[u8; SLH_DSA_256S_N]>,
    ) -> Result<Vec<u8>, SlhDsaError> {
        if ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES {
            return Err(SlhDsaError::ContextTooLong);
        }
        let header = [0x00u8, ctx.len() as u8];
        Ok(slh_sign_internal_parts_const::<SLH_DSA_256S_N>(
            SlhDsaParams::SHAKE_256S,
            &[&header, ctx, msg],
            &self.bytes,
            opt_rand,
        ))
    }
}

/// Verifies a pure-mode FIPS 205 `SLH-DSA-SHAKE-128{s,f}` signature over `(msg, ctx)`.
#[must_use]
pub fn verify(
    params: SlhDsaParams,
    pk: &[u8; SLH_DSA_PK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
    if params.n != SLH_DSA_N || ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES {
        return false;
    }
    let header = [0x00u8, ctx.len() as u8];
    slh_verify_internal_parts_const::<SLH_DSA_N>(params, &[&header, ctx, msg], sig, pk)
}

/// Verifies a pure-mode FIPS 205 `SLH-DSA-SHAKE-256s` signature over `(msg, ctx)`.
#[must_use]
pub fn verify_256s(pk: &[u8; SLH_DSA_256S_PK_BYTES], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES {
        return false;
    }
    let header = [0x00u8, ctx.len() as u8];
    slh_verify_internal_parts_const::<SLH_DSA_256S_N>(
        SlhDsaParams::SHAKE_256S,
        &[&header, ctx, msg],
        sig,
        pk,
    )
}

/// Verifies a pure-mode FIPS 205 SLH-DSA signature for any supported SHAKE parameter set
/// (`SHAKE_128S`, `SHAKE_128F`, or `SHAKE_256S`), validating key and signature lengths.
#[must_use]
pub fn verify_any(params: SlhDsaParams, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > SLH_DSA_MAX_CONTEXT_BYTES || pk.len() != params.pk_bytes() {
        return false;
    }
    let header = [0x00u8, ctx.len() as u8];
    match params.n {
        SLH_DSA_N => {
            slh_verify_internal_parts_const::<SLH_DSA_N>(params, &[&header, ctx, msg], sig, pk)
        }
        SLH_DSA_256S_N => {
            slh_verify_internal_parts_const::<SLH_DSA_256S_N>(params, &[&header, ctx, msg], sig, pk)
        }
        _ => false,
    }
}

/// Fallible FIPS 205 Algorithm 18 for `n = 16`: returns [`SlhDsaError::InvalidParamSet`] if
/// `params.n != SLH_DSA_N`.
pub(crate) fn try_slh_keygen_internal(
    params: SlhDsaParams,
    sk_seed: &[u8; SLH_DSA_N],
    sk_prf: &[u8; SLH_DSA_N],
    pk_seed: &[u8; SLH_DSA_N],
) -> Result<([u8; SLH_DSA_SK_BYTES], [u8; SLH_DSA_PK_BYTES]), SlhDsaError> {
    if params.n != SLH_DSA_N {
        return Err(SlhDsaError::InvalidParamSet);
    }
    let pk_root = slh_keygen_root::<SLH_DSA_N>(params, sk_seed, pk_seed);

    let mut sk = [0u8; SLH_DSA_SK_BYTES];
    sk[0..16].copy_from_slice(sk_seed);
    sk[16..32].copy_from_slice(sk_prf);
    sk[32..48].copy_from_slice(pk_seed);
    sk[48..64].copy_from_slice(&pk_root);

    let mut pk = [0u8; SLH_DSA_PK_BYTES];
    pk[0..16].copy_from_slice(pk_seed);
    pk[16..32].copy_from_slice(&pk_root);
    Ok((sk, pk))
}

/// FIPS 205 Algorithm 18 for `n = 16`: `slh_keygen_internal(SK.seed, SK.prf, PK.seed) -> (SK, PK)`.
///
/// **NIST ACVP KAT hook only:** production callers MUST use [`SlhDsaSecretKey::keygen_from_seed`].
#[doc(hidden)]
#[must_use]
pub fn slh_keygen_internal(
    params: SlhDsaParams,
    sk_seed: &[u8; SLH_DSA_N],
    sk_prf: &[u8; SLH_DSA_N],
    pk_seed: &[u8; SLH_DSA_N],
) -> ([u8; SLH_DSA_SK_BYTES], [u8; SLH_DSA_PK_BYTES]) {
    #[allow(clippy::expect_used)]
    // FAIL-CLOSED: NIST ACVP KAT hook; fallible callers use try_slh_keygen_internal.
    try_slh_keygen_internal(params, sk_seed, sk_prf, pk_seed).expect(
        "slh_keygen_internal requires n=16 params; use slh_256s_keygen_internal for SHAKE-256s",
    )
}

/// FIPS 205 Algorithm 18 for `SLH-DSA-SHAKE-256s` (`n = 32`):
/// `slh_256s_keygen_internal(SK.seed, SK.prf, PK.seed) -> (SK, PK)`.
///
/// **NIST ACVP KAT hook only:** production callers MUST use [`SlhDsa256sSecretKey::keygen_from_seed`].
#[doc(hidden)]
#[must_use]
pub fn slh_256s_keygen_internal(
    sk_seed: &[u8; SLH_DSA_256S_N],
    sk_prf: &[u8; SLH_DSA_256S_N],
    pk_seed: &[u8; SLH_DSA_256S_N],
) -> ([u8; SLH_DSA_256S_SK_BYTES], [u8; SLH_DSA_256S_PK_BYTES]) {
    let pk_root = slh_keygen_root::<SLH_DSA_256S_N>(SlhDsaParams::SHAKE_256S, sk_seed, pk_seed);

    let mut sk = [0u8; SLH_DSA_256S_SK_BYTES];
    sk[0..32].copy_from_slice(sk_seed);
    sk[32..64].copy_from_slice(sk_prf);
    sk[64..96].copy_from_slice(pk_seed);
    sk[96..128].copy_from_slice(&pk_root);

    let mut pk = [0u8; SLH_DSA_256S_PK_BYTES];
    pk[0..32].copy_from_slice(pk_seed);
    pk[32..64].copy_from_slice(&pk_root);
    (sk, pk)
}

fn slh_keygen_root<const N: usize>(
    params: SlhDsaParams,
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
) -> [u8; N] {
    let mut adrs = Adrs::new();
    adrs.set_layer_address((params.d - 1) as u32);
    xmss_node::<N>(sk_seed, 0, params.hp as u32, pk_seed, &mut adrs)
}

/// Fallible FIPS 205 Algorithm 19 (`n = 16`): returns [`SlhDsaError::InvalidParamSet`] if
/// `params.n != SLH_DSA_N`.
pub(crate) fn try_slh_sign_internal(
    params: SlhDsaParams,
    msg: &[u8],
    sk: &[u8; SLH_DSA_SK_BYTES],
    addrnd: Option<[u8; SLH_DSA_N]>,
) -> Result<Vec<u8>, SlhDsaError> {
    if params.n != SLH_DSA_N {
        return Err(SlhDsaError::InvalidParamSet);
    }
    Ok(slh_sign_internal_parts_const::<SLH_DSA_N>(
        params,
        &[msg],
        sk,
        addrnd,
    ))
}

/// FIPS 205 Algorithm 19 (`n = 16`): `slh_sign_internal(M, SK, addrnd) -> SIG`.
///
/// **NIST ACVP KAT hook only:** bypasses FIPS 205 pure-mode context framing. Production callers
/// MUST use [`SlhDsaSecretKey::sign`].
#[doc(hidden)]
#[must_use]
pub fn slh_sign_internal(
    params: SlhDsaParams,
    msg: &[u8],
    sk: &[u8; SLH_DSA_SK_BYTES],
    addrnd: Option<[u8; SLH_DSA_N]>,
) -> Vec<u8> {
    #[allow(clippy::expect_used)]
    // FAIL-CLOSED: NIST ACVP KAT hook; fallible callers use try_slh_sign_internal.
    try_slh_sign_internal(params, msg, sk, addrnd)
        .expect("slh_sign_internal requires n=16 params; use slh_256s_sign_internal for SHAKE-256s")
}

/// FIPS 205 Algorithm 19 for `SLH-DSA-SHAKE-256s` (`n = 32`):
/// `slh_256s_sign_internal(M, SK, addrnd) -> SIG`.
///
/// **NIST ACVP KAT hook only:** bypasses FIPS 205 pure-mode context framing. Production callers
/// MUST use [`SlhDsa256sSecretKey::sign`].
#[doc(hidden)]
#[must_use]
pub fn slh_256s_sign_internal(
    msg: &[u8],
    sk: &[u8; SLH_DSA_256S_SK_BYTES],
    addrnd: Option<[u8; SLH_DSA_256S_N]>,
) -> Vec<u8> {
    slh_sign_internal_parts_const::<SLH_DSA_256S_N>(SlhDsaParams::SHAKE_256S, &[msg], sk, addrnd)
}

fn slh_sign_internal_parts_const<const N: usize>(
    params: SlhDsaParams,
    msg_parts: &[&[u8]],
    sk: &[u8],
    mut addrnd: Option<[u8; N]>,
) -> Vec<u8> {
    debug_assert_eq!(params.n, N);
    debug_assert_eq!(sk.len(), 4 * N);
    let sk_seed = &sk[0..N];
    let sk_prf = &sk[N..2 * N];
    let pk_seed = &sk[2 * N..3 * N];
    let pk_root = &sk[3 * N..4 * N];

    let mut opt_rand_buf = [0u8; N];
    let opt_rand = match &mut addrnd {
        Some(r) => {
            opt_rand_buf.copy_from_slice(r);
            zeroize_bytes(r);
            &opt_rand_buf[..]
        }
        None => pk_seed,
    };

    let r = prf_msg::<N>(sk_prf, opt_rand, msg_parts);
    zeroize_bytes(&mut opt_rand_buf);

    let mut digest = [0u8; MAX_M_BYTES];
    h_msg(&r, pk_seed, pk_root, msg_parts, &mut digest[..params.m]);
    let (md, idx_tree, idx_leaf) = split_digest(params, &digest[..params.m]);

    let mut sig = Vec::with_capacity(params.sig_bytes);
    sig.extend_from_slice(&r);

    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let fors_start = sig.len();
    fors_sign::<N>(
        md, sk_seed, pk_seed, &mut adrs, params.k, params.a, &mut sig,
    );
    let pk_fors = fors_pk_from_sig::<N>(
        &sig[fors_start..],
        md,
        pk_seed,
        &mut adrs,
        params.k,
        params.a,
    );

    ht_sign::<N>(
        &pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf, params, &mut sig,
    );
    debug_assert_eq!(sig.len(), params.sig_bytes);
    sig
}

/// FIPS 205 Algorithm 20 (`n = 16`): `slh_verify_internal(M, SIG, PK) -> bool`.
///
/// **NIST ACVP KAT hook only:** bypasses FIPS 205 pure-mode context framing. Production callers
/// MUST use [`verify`] or [`verify_any`].
#[doc(hidden)]
#[must_use]
pub fn slh_verify_internal(
    params: SlhDsaParams,
    msg: &[u8],
    sig: &[u8],
    pk: &[u8; SLH_DSA_PK_BYTES],
) -> bool {
    if params.n != SLH_DSA_N {
        return false;
    }
    slh_verify_internal_parts_const::<SLH_DSA_N>(params, &[msg], sig, pk)
}

/// FIPS 205 Algorithm 20 for `SLH-DSA-SHAKE-256s` (`n = 32`):
/// `slh_256s_verify_internal(M, SIG, PK) -> bool`.
///
/// **NIST ACVP KAT hook only:** bypasses FIPS 205 pure-mode context framing. Production callers
/// MUST use [`verify_256s`] or [`verify_any`].
#[doc(hidden)]
#[must_use]
pub fn slh_256s_verify_internal(msg: &[u8], sig: &[u8], pk: &[u8; SLH_DSA_256S_PK_BYTES]) -> bool {
    slh_verify_internal_parts_const::<SLH_DSA_256S_N>(SlhDsaParams::SHAKE_256S, &[msg], sig, pk)
}

fn slh_verify_internal_parts_const<const N: usize>(
    params: SlhDsaParams,
    msg_parts: &[&[u8]],
    sig: &[u8],
    pk: &[u8],
) -> bool {
    if params.n != N || pk.len() != 2 * N || sig.len() != params.sig_bytes {
        return false;
    }

    let pk_seed = &pk[0..N];
    let pk_root = &pk[N..2 * N];

    let r = &sig[0..N];
    let fors_len = params.fors_sig_bytes();
    let sig_fors = &sig[N..N + fors_len];
    let sig_ht = &sig[N + fors_len..];

    let mut digest = [0u8; MAX_M_BYTES];
    h_msg(r, pk_seed, pk_root, msg_parts, &mut digest[..params.m]);
    let (md, idx_tree, idx_leaf) = split_digest(params, &digest[..params.m]);

    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let pk_fors = fors_pk_from_sig::<N>(sig_fors, md, pk_seed, &mut adrs, params.k, params.a);
    ht_verify::<N>(
        &pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root, params,
    )
}

/// Splits the `m`-byte `H_msg` digest into `(md, idx_tree, idx_leaf)`.
#[inline]
fn split_digest(params: SlhDsaParams, digest: &[u8]) -> (&[u8], u64, u32) {
    let ka = params.fors_msg_bytes();
    let ht_bytes = params.tree_index_bytes();
    let hl_bytes = params.leaf_index_bytes();

    let md = &digest[..ka];
    let tmp_idx_tree = &digest[ka..ka + ht_bytes];
    let tmp_idx_leaf = &digest[ka + ht_bytes..ka + ht_bytes + hl_bytes];

    let tree_bits = params.h - params.hp;
    let tree_mask = (1u64 << tree_bits) - 1;
    let leaf_mask = (1u64 << params.hp) - 1;

    let idx_tree = to_int(tmp_idx_tree) & tree_mask;
    let idx_leaf = (to_int(tmp_idx_leaf) & leaf_mask) as u32;
    (md, idx_tree, idx_leaf)
}

/// FIPS 205 §4.4 Algorithm 2: `toInt(X, n)` (big-endian, up to 8 bytes).
#[inline]
fn to_int(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | (b as u64);
    }
    acc
}

/// FIPS 205 §4.4 Algorithm 4: `base_2b(X, b, out_len)` into `out`.
#[inline]
fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    let mut in_idx = 0usize;
    let mut bits = 0u32;
    let mut total = 0u64;
    let mask = (1u64 << b) - 1;
    for slot in out.iter_mut() {
        while bits < b {
            total = (total << 8) | (x[in_idx] as u64);
            in_idx += 1;
            bits += 8;
        }
        bits -= b;
        *slot = ((total >> bits) & mask) as u32;
    }
}

/// 32-byte FIPS 205 hash address (`ADRS`, SHAKE256 parameter sets).
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    #[inline]
    const fn new() -> Self {
        Self([0u8; 32])
    }

    #[inline]
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[inline]
    fn set_layer_address(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    #[inline]
    fn set_tree_address(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    #[inline]
    fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }

    #[inline]
    fn set_key_pair_address(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    #[inline]
    fn get_key_pair_address(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }

    #[inline]
    fn set_chain_address(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    #[inline]
    fn set_hash_address(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    #[inline]
    fn set_tree_height(&mut self, height: u32) {
        self.0[24..28].copy_from_slice(&height.to_be_bytes());
    }

    #[inline]
    fn set_tree_index(&mut self, index: u32) {
        self.0[28..32].copy_from_slice(&index.to_be_bytes());
    }

    #[inline]
    fn get_tree_index(&self) -> u32 {
        u32::from_be_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }
}

// --- FIPS 205 §11.1 SHAKE256 Tweakable Hash Functions ---

#[inline]
fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg_parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::new();
    xof.update(r).update(pk_seed).update(pk_root);
    for part in msg_parts {
        xof.update(part);
    }
    xof.finalize_xof().squeeze(out);
}

#[inline]
fn prf<const N: usize>(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.update(pk_seed).update(adrs.as_bytes()).update(sk_seed);
    let mut out = [0u8; N];
    xof.finalize_xof().squeeze(&mut out);
    out
}

#[inline]
fn prf_msg<const N: usize>(sk_prf: &[u8], opt_rand: &[u8], msg_parts: &[&[u8]]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.update(sk_prf).update(opt_rand);
    for part in msg_parts {
        xof.update(part);
    }
    let mut out = [0u8; N];
    xof.finalize_xof().squeeze(&mut out);
    out
}

#[inline]
fn hash_f<const N: usize>(pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.update(pk_seed).update(adrs.as_bytes()).update(m1);
    let mut out = [0u8; N];
    xof.finalize_xof().squeeze(&mut out);
    out
}

#[inline]
fn hash_h<const N: usize>(pk_seed: &[u8], adrs: &Adrs, left: &[u8], right: &[u8]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.update(pk_seed)
        .update(adrs.as_bytes())
        .update(left)
        .update(right);
    let mut out = [0u8; N];
    xof.finalize_xof().squeeze(&mut out);
    out
}

#[inline]
fn hash_tl<const N: usize>(pk_seed: &[u8], adrs: &Adrs, ml: &[u8]) -> [u8; N] {
    let mut xof = Shake256::new();
    xof.update(pk_seed).update(adrs.as_bytes()).update(ml);
    let mut out = [0u8; N];
    xof.finalize_xof().squeeze(&mut out);
    out
}

// --- FIPS 205 §5 WOTS+ ---

/// FIPS 205 Algorithm 5: `chain(X, i, s, PK.seed, ADRS)`.
#[inline]
fn wots_chain<const N: usize>(
    mut tmp: [u8; N],
    start: u32,
    steps: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> [u8; N] {
    for j in start..(start + steps) {
        adrs.set_hash_address(j);
        tmp = hash_f::<N>(pk_seed, adrs, &tmp);
    }
    tmp
}

/// Computes the base-16 WOTS+ message digits (`len1 = 2*N` + checksum `len2 = 3`).
fn wots_msg_digits<const N: usize>(msg: &[u8; N]) -> ([u32; MAX_WOTS_LEN], usize) {
    let len1 = 2 * N;
    let wots_len = len1 + WOTS_LEN2;
    let mut digits = [0u32; MAX_WOTS_LEN];
    base_2b(msg, WOTS_LG_W, &mut digits[..len1]);
    let mut csum = 0u32;
    for &d in &digits[..len1] {
        csum += (WOTS_W - 1) - d;
    }
    // `len2 * lg_w = 12`, so shift left by `(8 - (12 % 8)) % 8 = 4` bits.
    let csum_bytes = ((csum << 4) as u16).to_be_bytes();
    base_2b(&csum_bytes, WOTS_LG_W, &mut digits[len1..wots_len]);
    (digits, wots_len)
}

/// FIPS 205 Algorithm 6: `wots_PKgen(SK.seed, PK.seed, ADRS)`.
fn wots_gen_pk<const N: usize>(sk_seed: &[u8], pk_seed: &[u8], adrs: &mut Adrs) -> [u8; N] {
    let wots_len = 2 * N + WOTS_LEN2;
    let kp = adrs.get_key_pair_address();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_key_pair_address(kp);

    let mut tmp = [0u8; MAX_WOTS_SIG_BYTES];
    for i in 0..wots_len {
        sk_adrs.set_chain_address(i as u32);
        let mut sk = prf::<N>(pk_seed, sk_seed, &sk_adrs);
        adrs.set_chain_address(i as u32);
        let node = wots_chain::<N>(sk, 0, WOTS_W - 1, pk_seed, adrs);
        zeroize_bytes(&mut sk);
        tmp[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let mut wots_pk_adrs = *adrs;
    wots_pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    wots_pk_adrs.set_key_pair_address(kp);
    hash_tl::<N>(pk_seed, &wots_pk_adrs, &tmp[..wots_len * N])
}

/// FIPS 205 Algorithm 7: `wots_sign(M, SK.seed, PK.seed, ADRS)`, appending to `out`.
fn wots_sign_into<const N: usize>(
    msg: &[u8; N],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    out: &mut Vec<u8>,
) {
    let (digits, wots_len) = wots_msg_digits::<N>(msg);
    let kp = adrs.get_key_pair_address();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_key_pair_address(kp);

    for (i, &steps) in digits[..wots_len].iter().enumerate() {
        sk_adrs.set_chain_address(i as u32);
        let mut sk = prf::<N>(pk_seed, sk_seed, &sk_adrs);
        adrs.set_chain_address(i as u32);
        let node = wots_chain::<N>(sk, 0, steps, pk_seed, adrs);
        zeroize_bytes(&mut sk);
        out.extend_from_slice(&node);
    }
}

/// FIPS 205 Algorithm 8: `wots_PKFromSig(sig, M, PK.seed, ADRS)`.
fn wots_pk_from_sig<const N: usize>(
    sig: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> [u8; N] {
    let (digits, wots_len) = wots_msg_digits::<N>(msg);
    let kp = adrs.get_key_pair_address();

    let mut tmp = [0u8; MAX_WOTS_SIG_BYTES];
    for (i, &start) in digits[..wots_len].iter().enumerate() {
        adrs.set_chain_address(i as u32);
        let mut chunk = [0u8; N];
        chunk.copy_from_slice(&sig[i * N..(i + 1) * N]);
        let node = wots_chain::<N>(chunk, start, (WOTS_W - 1) - start, pk_seed, adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let mut wots_pk_adrs = *adrs;
    wots_pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    wots_pk_adrs.set_key_pair_address(kp);
    hash_tl::<N>(pk_seed, &wots_pk_adrs, &tmp[..wots_len * N])
}

// --- FIPS 205 §6 XMSS ---

/// FIPS 205 Algorithm 9: `xmss_node(SK.seed, i, z, PK.seed, ADRS)`.
fn xmss_node<const N: usize>(
    sk_seed: &[u8],
    i: u32,
    z: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> [u8; N] {
    if z == 0 {
        adrs.set_type_and_clear(ADRS_WOTS_HASH);
        adrs.set_key_pair_address(i);
        wots_gen_pk::<N>(sk_seed, pk_seed, adrs)
    } else {
        let lnode = xmss_node::<N>(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let rnode = xmss_node::<N>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        adrs.set_type_and_clear(ADRS_TREE);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        hash_h::<N>(pk_seed, adrs, &lnode, &rnode)
    }
}

/// FIPS 205 Algorithm 10: `xmss_sign(M, SK.seed, idx, PK.seed, ADRS)`, appending to `out`.
fn xmss_sign<const N: usize>(
    msg: &[u8; N],
    sk_seed: &[u8],
    idx: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
    hp: usize,
    out: &mut Vec<u8>,
) {
    let mut auth = [[0u8; N]; MAX_HP];
    for (j, slot) in auth.iter_mut().take(hp).enumerate() {
        let k = (idx >> j) ^ 1;
        *slot = xmss_node::<N>(sk_seed, k, j as u32, pk_seed, adrs);
    }

    adrs.set_type_and_clear(ADRS_WOTS_HASH);
    adrs.set_key_pair_address(idx);
    wots_sign_into::<N>(msg, sk_seed, pk_seed, adrs, out);
    for node in auth.iter().take(hp) {
        out.extend_from_slice(node);
    }
}

/// FIPS 205 Algorithm 11: `xmss_PKFromSig(idx, SIG_XMSS, M, PK.seed, ADRS)`.
fn xmss_pk_from_sig<const N: usize>(
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    hp: usize,
) -> [u8; N] {
    adrs.set_type_and_clear(ADRS_WOTS_HASH);
    adrs.set_key_pair_address(idx);
    let wots_sig_bytes = (2 * N + WOTS_LEN2) * N;
    let wots_sig = &sig_xmss[..wots_sig_bytes];
    let auth = &sig_xmss[wots_sig_bytes..];

    let mut node = wots_pk_from_sig::<N>(wots_sig, msg, pk_seed, adrs);
    adrs.set_type_and_clear(ADRS_TREE);
    adrs.set_tree_index(idx);

    for k in 0..hp {
        let auth_k = &auth[k * N..(k + 1) * N];
        adrs.set_tree_height((k + 1) as u32);
        let cur_idx = adrs.get_tree_index();
        if ((idx >> k) & 1) == 0 {
            adrs.set_tree_index(cur_idx >> 1);
            node = hash_h::<N>(pk_seed, adrs, &node, auth_k);
        } else {
            adrs.set_tree_index((cur_idx - 1) >> 1);
            node = hash_h::<N>(pk_seed, adrs, auth_k, &node);
        }
    }
    node
}

// --- FIPS 205 §7 Hypertree ---

/// FIPS 205 Algorithm 12: `ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf)`.
fn ht_sign<const N: usize>(
    msg: &[u8; N],
    sk_seed: &[u8],
    pk_seed: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    params: SlhDsaParams,
    out: &mut Vec<u8>,
) {
    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);

    let start = out.len();
    xmss_sign::<N>(msg, sk_seed, idx_leaf, pk_seed, &mut adrs, params.hp, out);
    let mut root =
        xmss_pk_from_sig::<N>(idx_leaf, &out[start..], msg, pk_seed, &mut adrs, params.hp);

    let leaf_mask = (1u64 << params.hp) - 1;
    for j in 1..params.d {
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= params.hp;
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);

        let layer_start = out.len();
        xmss_sign::<N>(&root, sk_seed, idx_leaf, pk_seed, &mut adrs, params.hp, out);
        if j < params.d - 1 {
            root = xmss_pk_from_sig::<N>(
                idx_leaf,
                &out[layer_start..],
                &root,
                pk_seed,
                &mut adrs,
                params.hp,
            );
        }
    }
}

/// FIPS 205 Algorithm 13: `ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root)`.
fn ht_verify<const N: usize>(
    msg: &[u8; N],
    sig_ht: &[u8],
    pk_seed: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8],
    params: SlhDsaParams,
) -> bool {
    let xmss_len = params.xmss_sig_bytes();
    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);

    let mut node = xmss_pk_from_sig::<N>(
        idx_leaf,
        &sig_ht[..xmss_len],
        msg,
        pk_seed,
        &mut adrs,
        params.hp,
    );

    let leaf_mask = (1u64 << params.hp) - 1;
    for j in 1..params.d {
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= params.hp;
        adrs.set_layer_address(j as u32);
        adrs.set_tree_address(idx_tree);

        let sig_tmp = &sig_ht[j * xmss_len..(j + 1) * xmss_len];
        node = xmss_pk_from_sig::<N>(idx_leaf, sig_tmp, &node, pk_seed, &mut adrs, params.hp);
    }

    ct_eq_slice(&node, pk_root)
}

// --- FIPS 205 §8 FORS ---

/// FIPS 205 Algorithm 14: `fors_SKgen(SK.seed, PK.seed, ADRS, idx)`.
#[inline]
fn fors_sk_gen<const N: usize>(sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs, idx: u32) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_FORS_PRF);
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address());
    sk_adrs.set_tree_index(idx);
    prf::<N>(pk_seed, sk_seed, &sk_adrs)
}

/// FIPS 205 Algorithm 15: `fors_node(SK.seed, i, z, PK.seed, ADRS)`.
fn fors_node<const N: usize>(
    sk_seed: &[u8],
    i: u32,
    z: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
) -> [u8; N] {
    if z == 0 {
        let mut sk = fors_sk_gen::<N>(sk_seed, pk_seed, adrs, i);
        adrs.set_tree_height(0);
        adrs.set_tree_index(i);
        let node = hash_f::<N>(pk_seed, adrs, &sk);
        zeroize_bytes(&mut sk);
        node
    } else {
        let lnode = fors_node::<N>(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let rnode = fors_node::<N>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        hash_h::<N>(pk_seed, adrs, &lnode, &rnode)
    }
}

/// FIPS 205 Algorithm 16: `fors_sign(md, SK.seed, PK.seed, ADRS)`, appending to `out`.
fn fors_sign<const N: usize>(
    md: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    k: usize,
    a: usize,
    out: &mut Vec<u8>,
) {
    let mut indices = [0u32; MAX_FORS_K];
    base_2b(md, a as u32, &mut indices[..k]);

    for (i, &idx) in indices.iter().take(k).enumerate() {
        let leaf_idx = ((i as u32) << a) + idx;
        let sk = fors_sk_gen::<N>(sk_seed, pk_seed, adrs, leaf_idx);
        out.extend_from_slice(&sk);

        for j in 0..a {
            let s = (idx >> j) ^ 1;
            let sibling_idx = ((i as u32) << (a - j)) + s;
            let node = fors_node::<N>(sk_seed, sibling_idx, j as u32, pk_seed, adrs);
            out.extend_from_slice(&node);
        }
    }
}

/// FIPS 205 Algorithm 17: `fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)`.
fn fors_pk_from_sig<const N: usize>(
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    k: usize,
    a: usize,
) -> [u8; N] {
    let mut indices = [0u32; MAX_FORS_K];
    base_2b(md, a as u32, &mut indices[..k]);

    let mut roots = [0u8; MAX_FORS_K * MAX_N];
    let tree_stride = (1 + a) * N;

    for (i, &idx) in indices.iter().take(k).enumerate() {
        let base = i * tree_stride;
        let sk = &sig_fors[base..base + N];

        adrs.set_tree_height(0);
        adrs.set_tree_index(((i as u32) << a) + idx);
        let mut node = hash_f::<N>(pk_seed, adrs, sk);

        for j in 0..a {
            let auth_j = &sig_fors[base + (1 + j) * N..base + (2 + j) * N];
            adrs.set_tree_height((j + 1) as u32);
            let cur_idx = adrs.get_tree_index();
            if ((idx >> j) & 1) == 0 {
                adrs.set_tree_index(cur_idx >> 1);
                node = hash_h::<N>(pk_seed, adrs, &node, auth_j);
            } else {
                adrs.set_tree_index((cur_idx - 1) >> 1);
                node = hash_h::<N>(pk_seed, adrs, auth_j, &node);
            }
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let mut fors_pk_adrs = *adrs;
    fors_pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address());
    hash_tl::<N>(pk_seed, &fors_pk_adrs, &roots[..k * N])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_sizes_match_fips205() {
        assert_eq!(SLH_DSA_PK_BYTES, 32);
        assert_eq!(SLH_DSA_SK_BYTES, 64);
        assert_eq!(SLH_DSA_256S_N, 32);
        assert_eq!(SLH_DSA_256S_PK_BYTES, 64);
        assert_eq!(SLH_DSA_256S_SK_BYTES, 128);
        assert_eq!(SLH_DSA_256S_SEED_BYTES, 96);
        assert_eq!(SLH_DSA_SHAKE_128S.sig_bytes, 7_856);
        assert_eq!(SLH_DSA_SHAKE_128F.sig_bytes, 17_088);
        assert_eq!(SLH_DSA_SHAKE_256S.sig_bytes, 29_792);
        assert_eq!(SlhDsaParamSet::Shake128s.params(), SLH_DSA_SHAKE_128S);
        assert_eq!(SlhDsaParamSet::Shake128f.params(), SLH_DSA_SHAKE_128F);
        assert_eq!(SlhDsaParamSet::Shake256s.params(), SLH_DSA_SHAKE_256S);
        assert_eq!(SLH_DSA_SHAKE_128S.fors_msg_bytes(), 21);
        assert_eq!(SLH_DSA_SHAKE_128S.tree_index_bytes(), 7);
        assert_eq!(SLH_DSA_SHAKE_128S.leaf_index_bytes(), 2);
        assert_eq!(SLH_DSA_SHAKE_128F.fors_msg_bytes(), 25);
        assert_eq!(SLH_DSA_SHAKE_128F.tree_index_bytes(), 8);
        assert_eq!(SLH_DSA_SHAKE_128F.leaf_index_bytes(), 1);
        assert_eq!(SLH_DSA_SHAKE_256S.n(), 32);
        assert_eq!(SLH_DSA_SHAKE_256S.h(), 64);
        assert_eq!(SLH_DSA_SHAKE_256S.d(), 8);
        assert_eq!(SLH_DSA_SHAKE_256S.hp(), 8);
        assert_eq!(SLH_DSA_SHAKE_256S.a(), 14);
        assert_eq!(SLH_DSA_SHAKE_256S.k(), 22);
        assert_eq!(SLH_DSA_SHAKE_256S.lg_w(), 4);
        assert_eq!(SLH_DSA_SHAKE_256S.m(), 47);
        assert_eq!(SLH_DSA_SHAKE_256S.pk_bytes(), 64);
        assert_eq!(SLH_DSA_SHAKE_256S.sk_bytes(), 128);
        assert_eq!(SLH_DSA_SHAKE_256S.seed_bytes(), 96);
        assert_eq!(SLH_DSA_SHAKE_256S.fors_msg_bytes(), 39);
        assert_eq!(SLH_DSA_SHAKE_256S.tree_index_bytes(), 7);
        assert_eq!(SLH_DSA_SHAKE_256S.leaf_index_bytes(), 1);
        assert_eq!(
            SLH_DSA_SHAKE_256S.n()
                + SLH_DSA_SHAKE_256S.fors_sig_bytes()
                + SLH_DSA_SHAKE_256S.d() * SLH_DSA_SHAKE_256S.xmss_sig_bytes(),
            SLH_DSA_SHAKE_256S_SIG_BYTES
        );
    }

    #[test]
    fn shake_128f_roundtrip_and_tamper_rejection() {
        let mut seed = [0u8; 48];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let sk = SlhDsaSecretKey::keygen_from_seed(SlhDsaParams::SHAKE_128F, seed);
        let pk = sk.public_key();
        let pk_bytes = pk.to_bytes();

        assert!(format!("{sk:?}").contains("[REDACTED]"));
        assert!(!format!("{sk:?}").contains(&format!("{}", seed[0])));

        let msg = b"credits-xcr-slh-dsa-escape-hatch-v1";
        let ctx = b"XCR.ESCAPE.V1";
        let sig = sk.sign(msg, ctx, None).unwrap();
        assert_eq!(sig.len(), SLH_DSA_SHAKE_128F_SIG_BYTES);
        assert!(pk.verify(msg, ctx, &sig));
        assert!(verify(SlhDsaParams::SHAKE_128F, &pk_bytes, msg, ctx, &sig));

        // Deterministic signing (None) matches explicit opt_rand = PK.seed.
        let mut pk_seed = [0u8; 16];
        pk_seed.copy_from_slice(&pk_bytes[..16]);
        let sig_det = sk.sign(msg, ctx, Some(pk_seed)).unwrap();
        assert_eq!(sig, sig_det);

        // Hedged signing with distinct opt_rand produces a different valid signature.
        let sig_hedged = sk.sign(msg, ctx, Some([0x5au8; 16])).unwrap();
        assert_ne!(sig, sig_hedged);
        assert!(pk.verify(msg, ctx, &sig_hedged));

        // Mutated message, context, public key, signature, and length all fail.
        assert!(!pk.verify(b"tampered", ctx, &sig));
        assert!(!pk.verify(msg, b"XCR.ESCAPE.V2", &sig));
        assert!(!pk.verify(msg, b"", &sig));

        let mut bad_pk = pk_bytes;
        bad_pk[31] ^= 0x01;
        assert!(!verify(SlhDsaParams::SHAKE_128F, &bad_pk, msg, ctx, &sig));

        let mut bad_sig_r = sig.clone();
        bad_sig_r[0] ^= 0x80;
        assert!(!pk.verify(msg, ctx, &bad_sig_r));

        let mut bad_sig_fors = sig.clone();
        bad_sig_fors[200] ^= 0x01;
        assert!(!pk.verify(msg, ctx, &bad_sig_fors));

        let mut bad_sig_ht = sig.clone();
        *bad_sig_ht.last_mut().unwrap() ^= 0x01;
        assert!(!pk.verify(msg, ctx, &bad_sig_ht));

        assert!(!pk.verify(msg, ctx, &sig[..sig.len() - 1]));

        // Oversized context rejected on both sign and verify.
        let long_ctx = [0x11u8; 256];
        assert_eq!(
            sk.sign(msg, &long_ctx, None),
            Err(SlhDsaError::ContextTooLong)
        );
        assert!(!pk.verify(msg, &long_ctx, &sig));
    }

    #[test]
    fn shake_128s_roundtrip() {
        let seed = [0x7cu8; 48];
        let sk = SlhDsaSecretKey::keygen_from_seed(SlhDsaParams::SHAKE_128S, seed);
        let pk = sk.public_key();
        let sig = sk.sign(b"cold-storage-root", b"", None).unwrap();
        assert_eq!(sig.len(), SLH_DSA_SHAKE_128S_SIG_BYTES);
        assert!(pk.verify(b"cold-storage-root", b"", &sig));
        assert!(!pk.verify(b"wrong-message", b"", &sig));
    }

    #[test]
    fn shake_256s_roundtrip_tamper_and_context_separation() {
        let mut seed = [0u8; SLH_DSA_256S_SEED_BYTES];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29).wrapping_add(11);
        }
        let sk = SlhDsa256sSecretKey::keygen_from_seed(seed);
        let pk = sk.public_key();
        let pk_bytes = pk.to_bytes();
        assert_eq!(pk_bytes.len(), SLH_DSA_256S_PK_BYTES);
        assert_eq!(sk.to_bytes().len(), SLH_DSA_256S_SK_BYTES);
        assert_eq!(SlhDsa256sPublicKey::from_slice(&pk_bytes), Some(pk));
        assert_eq!(SlhDsa256sPublicKey::from_slice(&pk_bytes[..63]), None);
        assert!(format!("{sk:?}").contains("[REDACTED]"));

        let msg = b"credits-xcr-slh-dsa-256s-level5-v1";
        let ctx = b"XCR.SLH_DSA_256S.ACCOUNT.V1";
        let sig = sk.sign(msg, ctx, None).unwrap();
        assert_eq!(sig.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
        assert!(pk.verify(msg, ctx, &sig));
        assert!(verify_256s(&pk_bytes, msg, ctx, &sig));
        assert!(verify_any(
            SlhDsaParams::SHAKE_256S,
            &pk_bytes,
            msg,
            ctx,
            &sig
        ));

        // Deterministic signing (None) matches explicit opt_rand = PK.seed.
        let mut pk_seed = [0u8; 32];
        pk_seed.copy_from_slice(&pk_bytes[..32]);
        let sig_det = sk.sign(msg, ctx, Some(pk_seed)).unwrap();
        assert_eq!(sig, sig_det);

        // Hedged signing with distinct opt_rand produces a different valid signature.
        let sig_hedged = sk.sign(msg, ctx, Some([0xa5u8; 32])).unwrap();
        assert_ne!(sig, sig_hedged);
        assert!(pk.verify(msg, ctx, &sig_hedged));

        // Context separation and message tamper rejection.
        assert!(!pk.verify(b"tampered", ctx, &sig));
        assert!(!pk.verify(msg, b"XCR.SLH_DSA.ACCOUNT.V1", &sig));
        assert!(!pk.verify(msg, b"", &sig));

        // Public key bit flip fails.
        let mut bad_pk = pk_bytes;
        bad_pk[63] ^= 0x01;
        assert!(!verify_256s(&bad_pk, msg, ctx, &sig));

        // Signature tamper in R, FORS, HT, and truncation all fail.
        let mut bad_r = sig.clone();
        bad_r[0] ^= 0x80;
        assert!(!pk.verify(msg, ctx, &bad_r));

        let mut bad_fors = sig.clone();
        bad_fors[512] ^= 0x01;
        assert!(!pk.verify(msg, ctx, &bad_fors));

        let mut bad_ht = sig.clone();
        *bad_ht.last_mut().unwrap() ^= 0x01;
        assert!(!pk.verify(msg, ctx, &bad_ht));

        assert!(!pk.verify(msg, ctx, &sig[..sig.len() - 1]));

        // Oversized context rejected on both sign and verify.
        let long_ctx = [0x22u8; 256];
        assert_eq!(
            sk.sign(msg, &long_ctx, None),
            Err(SlhDsaError::ContextTooLong)
        );
        assert!(!pk.verify(msg, &long_ctx, &sig));
        assert!(!verify_any(
            SlhDsaParams::SHAKE_128S,
            &pk_bytes,
            msg,
            ctx,
            &sig
        ));

        // Hedged signature tamper rejection (R, FORS auth path, HT WOTS+, HT auth path, extended):
        let fors_start = SLH_DSA_256S_N;
        let ht_start = fors_start + SlhDsaParams::SHAKE_256S.fors_sig_bytes();
        for offset in [
            0,
            fors_start,
            fors_start + 64,
            ht_start,
            sig_hedged.len() - 1,
        ] {
            let mut bad_h = sig_hedged.clone();
            bad_h[offset] ^= 0x04;
            assert!(
                !pk.verify(msg, ctx, &bad_h),
                "hedged SLH-DSA-256s sig bit flip at offset {offset} must fail"
            );
        }
        let mut extended = sig_hedged.clone();
        extended.push(0x00);
        assert!(!pk.verify(msg, ctx, &extended));
        assert!(!pk.verify(b"other-msg", ctx, &sig_hedged));
        assert!(!pk.verify(msg, b"other-ctx", &sig_hedged));
        // Wrong key length in `verify_any`:
        assert!(!verify_any(
            SlhDsaParams::SHAKE_256S,
            &pk_bytes[..32],
            msg,
            ctx,
            &sig_hedged
        ));
        // Deterministic `slh_256s_sign_internal` / `slh_256s_verify_internal` round-trip & tamper:
        let raw_sk = sk.to_bytes();
        let int_det = slh_256s_sign_internal(msg, &raw_sk, None);
        let int_hedged = slh_256s_sign_internal(msg, &raw_sk, Some([0x77; 32]));
        assert_ne!(int_det, int_hedged);
        assert!(slh_256s_verify_internal(msg, &int_det, &pk_bytes));
        assert!(slh_256s_verify_internal(msg, &int_hedged, &pk_bytes));
        assert!(!slh_256s_verify_internal(b"bad", &int_hedged, &pk_bytes));
    }
}
