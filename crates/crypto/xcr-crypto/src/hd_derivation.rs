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

//! Unified post-quantum hierarchical deterministic key derivation (`XCR-32/39`, `U-01`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Off-chain wallet key derivation (no L1 consensus fork), but
//!   changing derivation paths, domain tags, or KDF steps breaks recovery of existing user seeds.
//!
//! All derivations are **hardened-only** and built on **HMAC-SHA3-512** (RFC 2104 over FIPS 202
//! SHA3-512, 72-byte sponge block size) and **HKDF-SHA3-512** (RFC 5869). No non-hardened public
//! child derivation is exposed, avoiding lattice/elliptic cross-key leakage and keeping a single
//! domain-separated derivation hierarchy across hybrid ML-DSA, stealth X25519/ML-KEM, shielded,
//! SLH-DSA escape, P-256 session, and RPO-XMSS committee keys.
//!
//! Secret seeds are wrapped in [`Zeroizing`], redact their [`fmt::Debug`] output, and wipe all
//! intermediate HMAC/HKDF/PBKDF2 buffers on return and drop.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::fmt;

use xcr_csprng::{Zeroizing, zeroize_bytes, zeroize_vec};

use crate::keccak::{Sha3_512, sha3_512};

/// SHA3-512 internal sponge rate (block size) in bytes (`(1600 - 2 * 512) / 8 = 72`).
pub const HMAC_SHA3_512_BLOCK_BYTES: usize = 72;

/// SHA3-512 / HMAC-SHA3-512 digest length in bytes.
pub const HMAC_SHA3_512_OUTPUT_BYTES: usize = Sha3_512::OUTPUT_BYTES;

/// Maximum HKDF-SHA3-512 output length in bytes (`255 * 64 = 16,320`).
pub const HKDF_SHA3_512_MAX_OUTPUT_BYTES: usize = 255 * HMAC_SHA3_512_OUTPUT_BYTES;

/// Master seed length in bytes.
pub const MASTER_SEED_BYTES: usize = 64;

/// Hardened derivation bit (`2^31`), always forced onto both `account` and `index`.
pub const HARDENED_BIT: u32 = 0x8000_0000;

/// Domain tag for deriving a 64-byte master seed from 256-bit entropy + passphrase.
pub const HD_MASTER_DOMAIN: &[u8] = b"XCR.HD.MASTER.V1";

/// Domain tag for expanding a 32-byte seed slice into a 64-byte master seed.
const HD_MASTER32_DOMAIN: &[u8] = b"XCR.HD.MASTER32.V1";

/// Domain tag for hardened child key derivation.
pub const HD_DERIVE_DOMAIN: &[u8] = b"XCR.HD.DERIVE.V1";

/// Errors returned by HD derivation and KDF primitives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdError {
    /// Requested output length is empty or exceeds [`HKDF_SHA3_512_MAX_OUTPUT_BYTES`].
    InvalidOutputLength,
    /// Supplied master seed slice is neither 32 nor 64 bytes.
    InvalidSeedLength,
    /// PBKDF2 iteration count must be at least 1.
    ZeroIterations,
}

impl fmt::Display for HdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOutputLength => {
                write!(
                    f,
                    "invalid KDF output length (must be 1..={HKDF_SHA3_512_MAX_OUTPUT_BYTES} bytes)"
                )
            }
            Self::InvalidSeedLength => {
                f.write_str("invalid master seed length (expected 32 or 64 bytes)")
            }
            Self::ZeroIterations => f.write_str("PBKDF2 iteration count must be non-zero"),
        }
    }
}

impl core::error::Error for HdError {}

/// Domain-separated purpose tag (`XCR-32`) selecting an independent key subtree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyPurpose {
    HybridMlDsa65 = 1,
    HybridMlDsa87 = 2,
    StealthScanX25519 = 3,
    StealthScanMlKem = 4,
    StealthSpend = 5,
    ShieldedSpend = 6,
    ShieldedView = 7,
    ShieldedOvk = 8,
    SlhDsaEscape = 9,
    P256Session = 10,
    RpoXmssCommittee = 11,
}

impl KeyPurpose {
    /// Returns the canonical 1-byte purpose discriminant.
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a canonical 1-byte purpose discriminant.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::HybridMlDsa65),
            2 => Some(Self::HybridMlDsa87),
            3 => Some(Self::StealthScanX25519),
            4 => Some(Self::StealthScanMlKem),
            5 => Some(Self::StealthSpend),
            6 => Some(Self::ShieldedSpend),
            7 => Some(Self::ShieldedView),
            8 => Some(Self::ShieldedOvk),
            9 => Some(Self::SlhDsaEscape),
            10 => Some(Self::P256Session),
            11 => Some(Self::RpoXmssCommittee),
            _ => None,
        }
    }
}

/// Computes `HMAC-SHA3-512(key, parts[0] || parts[1] || ...)` without heap allocation.
fn hmac_sha3_512_parts(key: &[u8], parts: &[&[u8]]) -> [u8; HMAC_SHA3_512_OUTPUT_BYTES] {
    let mut key_block = [0u8; HMAC_SHA3_512_BLOCK_BYTES];
    if key.len() > HMAC_SHA3_512_BLOCK_BYTES {
        let mut hashed = sha3_512(key);
        key_block[..HMAC_SHA3_512_OUTPUT_BYTES].copy_from_slice(&hashed);
        zeroize_bytes(&mut hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; HMAC_SHA3_512_BLOCK_BYTES];
    let mut opad = [0x5cu8; HMAC_SHA3_512_BLOCK_BYTES];
    for i in 0..HMAC_SHA3_512_BLOCK_BYTES {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha3_512::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest = inner.finalize();

    let mut outer = Sha3_512::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    let out = outer.finalize();

    zeroize_bytes(&mut key_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner_digest);
    out
}

/// Computes RFC 2104 `HMAC-SHA3-512(key, data)` (72-byte SHA3-512 block size).
#[must_use]
pub fn hmac_sha3_512(key: &[u8], data: &[u8]) -> [u8; HMAC_SHA3_512_OUTPUT_BYTES] {
    hmac_sha3_512_parts(key, &[data])
}

/// Computes RFC 5869 `HKDF-Extract` using `HMAC-SHA3-512`.
///
/// An empty `salt` is normalized to 64 zero bytes (`HashLen`) per RFC 5869 §2.2.
#[must_use]
pub fn hkdf_extract_sha3_512(salt: &[u8], ikm: &[u8]) -> [u8; HMAC_SHA3_512_OUTPUT_BYTES] {
    const ZERO_SALT: [u8; HMAC_SHA3_512_OUTPUT_BYTES] = [0u8; HMAC_SHA3_512_OUTPUT_BYTES];
    let effective_salt = if salt.is_empty() {
        &ZERO_SALT[..]
    } else {
        salt
    };
    hmac_sha3_512(effective_salt, ikm)
}

/// Computes RFC 5869 `HKDF-Expand` using `HMAC-SHA3-512`, filling `okm`.
///
/// Rejects empty output slices and lengths exceeding [`HKDF_SHA3_512_MAX_OUTPUT_BYTES`].
pub fn hkdf_expand_sha3_512(
    prk: &[u8; HMAC_SHA3_512_OUTPUT_BYTES],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), HdError> {
    if okm.is_empty() || okm.len() > HKDF_SHA3_512_MAX_OUTPUT_BYTES {
        return Err(HdError::InvalidOutputLength);
    }

    let mut t = [0u8; HMAC_SHA3_512_OUTPUT_BYTES];
    let mut t_len = 0usize;
    let mut offset = 0usize;
    let mut counter = 1u8;

    while offset < okm.len() {
        let ctr = [counter];
        let prev = &t[..t_len];
        let next = hmac_sha3_512_parts(prk, &[prev, info, &ctr]);
        t.copy_from_slice(&next);
        t_len = HMAC_SHA3_512_OUTPUT_BYTES;

        let take = (okm.len() - offset).min(HMAC_SHA3_512_OUTPUT_BYTES);
        okm[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }

    zeroize_bytes(&mut t);
    Ok(())
}

/// Computes RFC 2898 `PBKDF2-HMAC-SHA3-512` (note: standard BIP-39 uses `PBKDF2-HMAC-SHA512`;
/// this helper uses SHA3-512 for full post-quantum Keccak alignment within `xcr-crypto`).
pub fn pbkdf2_hmac_sha3_512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), HdError> {
    if iterations == 0 {
        return Err(HdError::ZeroIterations);
    }
    if out.is_empty() || out.len() > HKDF_SHA3_512_MAX_OUTPUT_BYTES {
        return Err(HdError::InvalidOutputLength);
    }

    let mut u = [0u8; HMAC_SHA3_512_OUTPUT_BYTES];
    let mut acc = [0u8; HMAC_SHA3_512_OUTPUT_BYTES];
    let mut block_idx = 1u32;
    let mut offset = 0usize;

    while offset < out.len() {
        let idx_be = block_idx.to_be_bytes();
        let first = hmac_sha3_512_parts(password, &[salt, &idx_be]);
        u.copy_from_slice(&first);
        acc.copy_from_slice(&first);

        for _ in 1..iterations {
            let next = hmac_sha3_512_parts(password, &[&u]);
            u.copy_from_slice(&next);
            for i in 0..HMAC_SHA3_512_OUTPUT_BYTES {
                acc[i] ^= u[i];
            }
        }

        let take = (out.len() - offset).min(HMAC_SHA3_512_OUTPUT_BYTES);
        out[offset..offset + take].copy_from_slice(&acc[..take]);
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }

    zeroize_bytes(&mut u);
    zeroize_bytes(&mut acc);
    Ok(())
}

/// Derives a 64-byte master seed from 256-bit raw entropy and an optional passphrase using
/// `HKDF-Extract-SHA3-512` bound to domain [`HD_MASTER_DOMAIN`].
#[must_use]
pub fn derive_master_seed_from_entropy(
    entropy_256: &[u8; 32],
    passphrase: &str,
) -> [u8; MASTER_SEED_BYTES] {
    let pass_bytes = passphrase.as_bytes();
    let mut salt = Vec::with_capacity(HD_MASTER_DOMAIN.len() + 8 + pass_bytes.len());
    salt.extend_from_slice(HD_MASTER_DOMAIN);
    salt.extend_from_slice(&(pass_bytes.len() as u64).to_le_bytes());
    salt.extend_from_slice(pass_bytes);

    let seed = hkdf_extract_sha3_512(&salt, entropy_256);
    zeroize_vec(&mut salt);
    seed
}

/// Root master seed for `XCR-32` hardened-only PQ HD derivation.
///
/// Zeroized automatically on drop via [`Zeroizing`], intentionally omits `Clone`/`Copy`, and
/// prints `[REDACTED]` in [`fmt::Debug`].
pub struct MasterSeed(Zeroizing<[u8; MASTER_SEED_BYTES]>);

impl fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSeed([REDACTED])")
    }
}

impl MasterSeed {
    /// Wraps a 64-byte master seed (e.g., from [`derive_master_seed_from_entropy`] or a 24-word
    /// BIP-39 mnemonic).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; MASTER_SEED_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Constructs a [`MasterSeed`] from a fixed 32-byte seed via `HKDF-Extract-SHA3-512`.
    #[must_use]
    pub(crate) fn from_seed_32(seed: &[u8; 32]) -> Self {
        Self(Zeroizing::new(hkdf_extract_sha3_512(
            HD_MASTER32_DOMAIN,
            seed,
        )))
    }

    /// Constructs a [`MasterSeed`] from either a 32-byte or 64-byte seed slice.
    ///
    /// A 32-byte seed is expanded into 64 bytes via `HKDF-Extract-SHA3-512` under a dedicated
    /// domain tag; a 64-byte seed is copied verbatim.
    pub fn from_seed_slice(seed: &[u8]) -> Result<Self, HdError> {
        match seed.len() {
            32 => Ok(Self(Zeroizing::new(hkdf_extract_sha3_512(
                HD_MASTER32_DOMAIN,
                seed,
            )))),
            MASTER_SEED_BYTES => {
                let mut buf = Zeroizing::new([0u8; MASTER_SEED_BYTES]);
                buf.copy_from_slice(seed);
                Ok(Self(buf))
            }
            _ => Err(HdError::InvalidSeedLength),
        }
    }

    /// Derives a [`MasterSeed`] directly from 256-bit entropy and a passphrase.
    #[must_use]
    pub fn from_entropy(entropy_256: &[u8; 32], passphrase: &str) -> Self {
        let mut raw = derive_master_seed_from_entropy(entropy_256, passphrase);
        let wrapped = Self(Zeroizing::new(raw));
        zeroize_bytes(&mut raw);
        wrapped
    }

    /// Derives `out.len()` hardened child bytes for `(account', purpose, index')`.
    ///
    /// Both `account` and `index` have [`HARDENED_BIT`] (`0x8000_0000`) forced on, so indices in
    /// `0..2^31` map injectively. The output length is also encoded into the HKDF `info` string so
    /// 32-, 48-, and 64-byte outputs at the same path are cryptographically independent.
    pub fn derive_bytes(
        &self,
        account: u32,
        purpose: KeyPurpose,
        index: u32,
        out: &mut [u8],
    ) -> Result<(), HdError> {
        if out.is_empty() || out.len() > HKDF_SHA3_512_MAX_OUTPUT_BYTES {
            return Err(HdError::InvalidOutputLength);
        }

        let mut prk = hkdf_extract_sha3_512(HD_DERIVE_DOMAIN, &self.0[..]);
        let mut info = [0u8; 29];
        info[0..16].copy_from_slice(HD_DERIVE_DOMAIN);
        info[16..20].copy_from_slice(&(account | HARDENED_BIT).to_le_bytes());
        info[20] = purpose.as_u8();
        info[21..25].copy_from_slice(&(index | HARDENED_BIT).to_le_bytes());
        info[25..29].copy_from_slice(&(out.len() as u32).to_le_bytes());

        let res = hkdf_expand_sha3_512(&prk, &info, out);
        zeroize_bytes(&mut prk);
        res
    }

    /// Derives a 64-byte child seed for `(account', purpose, index')`.
    #[must_use]
    pub fn derive_key_seed(
        &self,
        account: u32,
        purpose: KeyPurpose,
        index: u32,
    ) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        let _ = self.derive_bytes(account, purpose, index, &mut out[..]);
        out
    }

    /// Derives a 32-byte child seed for `(account', purpose, index')`.
    #[must_use]
    pub fn derive_32(&self, account: u32, purpose: KeyPurpose, index: u32) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        let _ = self.derive_bytes(account, purpose, index, &mut out[..]);
        out
    }

    /// Derives a 48-byte child seed for `(account', purpose, index')` (e.g., FIPS 205 SLH-DSA
    /// `SK.seed || SK.prf || PK.seed`).
    #[must_use]
    pub fn derive_48(&self, account: u32, purpose: KeyPurpose, index: u32) -> Zeroizing<[u8; 48]> {
        let mut out = Zeroizing::new([0u8; 48]);
        let _ = self.derive_bytes(account, purpose, index, &mut out[..]);
        out
    }

    /// Derives a 96-byte child seed for `(account', purpose, index')` (e.g., FIPS 205
    /// `SLH-DSA-SHAKE-256s` `SK.seed || SK.prf || PK.seed`).
    #[must_use]
    pub(crate) fn derive_96(
        &self,
        account: u32,
        purpose: KeyPurpose,
        index: u32,
    ) -> Zeroizing<[u8; 96]> {
        let mut out = Zeroizing::new([0u8; 96]);
        let _ = self.derive_bytes(account, purpose, index, &mut out[..]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn hmac_sha3_512_nist_and_rfc_sanity() {
        // RFC 2104 / FIPS 202 HMAC-SHA3-512 (key = "Jefe", msg = "what do ya want for nothing?"),
        // independently cross-checked against OpenSSL / Python hashlib.sha3_512.
        let key = b"Jefe";
        let msg = b"what do ya want for nothing?";
        let mac = hmac_sha3_512(key, msg);
        assert_eq!(
            hex(&mac),
            "5a4bfeab6166427c7a3647b747292b8384537cdb89afb3bf5665e4c5e709350b287baec921fd7ca0ee7a0c31d022a95e1fc92ba9d77df883960275beb4e62024"
        );

        // Long key (> 72-byte block size) matches pre-hashed key.
        let long_key = [0xaau8; 131];
        let hashed_key = sha3_512(&long_key);
        assert_eq!(
            hmac_sha3_512(&long_key, b"payload"),
            hmac_sha3_512(&hashed_key, b"payload")
        );
    }

    #[test]
    fn hkdf_rejects_empty_and_oversized_outputs() {
        let prk = hkdf_extract_sha3_512(b"salt", b"ikm");
        assert_eq!(
            hkdf_expand_sha3_512(&prk, b"info", &mut []),
            Err(HdError::InvalidOutputLength)
        );
        let mut too_big = vec![0u8; HKDF_SHA3_512_MAX_OUTPUT_BYTES + 1];
        assert_eq!(
            hkdf_expand_sha3_512(&prk, b"info", &mut too_big),
            Err(HdError::InvalidOutputLength)
        );

        // Exact max boundary succeeds and is deterministic.
        let mut ok_64 = [0u8; 64];
        let mut ok_128 = [0u8; 128];
        hkdf_expand_sha3_512(&prk, b"info", &mut ok_64).unwrap();
        hkdf_expand_sha3_512(&prk, b"info", &mut ok_128).unwrap();
        assert_eq!(&ok_64[..], &ok_128[..64]);
        assert_ne!(&ok_128[..64], &ok_128[64..128]);
    }

    #[test]
    fn hkdf_empty_salt_matches_zero_salt() {
        let a = hkdf_extract_sha3_512(b"", b"input-key-material");
        let b = hkdf_extract_sha3_512(&[0u8; 64], b"input-key-material");
        assert_eq!(a, b);
    }

    #[test]
    fn master_seed_determinism_and_domain_isolation() {
        let entropy = [0x42u8; 32];
        let s1 = derive_master_seed_from_entropy(&entropy, "");
        let s2 = derive_master_seed_from_entropy(&entropy, "");
        let s3 = derive_master_seed_from_entropy(&entropy, "passphrase");
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);
        assert_ne!(s1, [0u8; 64]);

        let m = MasterSeed::from_bytes(s1);
        assert_eq!(format!("{m:?}"), "MasterSeed([REDACTED])");

        let a = m.derive_key_seed(0, KeyPurpose::HybridMlDsa65, 0);
        let a_again = m.derive_key_seed(0, KeyPurpose::HybridMlDsa65, 0);
        assert_eq!(*a, *a_again);
        assert_ne!(*a, [0u8; 64]);

        // Account, purpose, index, and output length are all strictly isolated.
        assert_ne!(*a, *m.derive_key_seed(1, KeyPurpose::HybridMlDsa65, 0));
        assert_ne!(*a, *m.derive_key_seed(0, KeyPurpose::HybridMlDsa87, 0));
        assert_ne!(*a, *m.derive_key_seed(0, KeyPurpose::SlhDsaEscape, 0));
        assert_ne!(*a, *m.derive_key_seed(0, KeyPurpose::HybridMlDsa65, 1));

        let d32 = m.derive_32(0, KeyPurpose::HybridMlDsa65, 0);
        let d48 = m.derive_48(0, KeyPurpose::HybridMlDsa65, 0);
        assert_ne!(&d32[..], &a[..32]);
        assert_ne!(&d48[..], &a[..48]);
        assert_ne!(&d32[..], &d48[..32]);

        // Hardened bit is forced.
        assert_eq!(
            *a,
            *m.derive_key_seed(HARDENED_BIT, KeyPurpose::HybridMlDsa65, HARDENED_BIT)
        );
    }

    #[test]
    fn master_seed_accepts_32_and_64_bytes_only() {
        let m32 = MasterSeed::from_seed_slice(&[0x11; 32]).unwrap();
        let m64 = MasterSeed::from_seed_slice(&[0x11; 64]).unwrap();
        assert_ne!(
            *m32.derive_32(0, KeyPurpose::P256Session, 0),
            *m64.derive_32(0, KeyPurpose::P256Session, 0)
        );
        assert_eq!(
            MasterSeed::from_seed_slice(&[0x11; 16]).unwrap_err(),
            HdError::InvalidSeedLength
        );
        assert_eq!(
            MasterSeed::from_seed_slice(&[0x11; 48]).unwrap_err(),
            HdError::InvalidSeedLength
        );
    }

    #[test]
    fn pbkdf2_hmac_sha3_512_basic() {
        let mut out1 = [0u8; 64];
        let mut out2 = [0u8; 64];
        pbkdf2_hmac_sha3_512(b"password", b"salt", 1, &mut out1).unwrap();
        assert_eq!(out1, hmac_sha3_512(b"password", b"salt\x00\x00\x00\x01"));

        pbkdf2_hmac_sha3_512(b"password", b"salt", 4, &mut out2).unwrap();
        assert_ne!(out1, out2);

        assert_eq!(
            pbkdf2_hmac_sha3_512(b"p", b"s", 0, &mut out1),
            Err(HdError::ZeroIterations)
        );
        assert_eq!(
            pbkdf2_hmac_sha3_512(b"p", b"s", 1, &mut []),
            Err(HdError::InvalidOutputLength)
        );
    }

    #[test]
    fn all_key_purposes_produce_distinct_seeds() {
        let m = MasterSeed::from_entropy(&[0x99u8; 32], "xcr");
        let purposes = [
            KeyPurpose::HybridMlDsa65,
            KeyPurpose::HybridMlDsa87,
            KeyPurpose::StealthScanX25519,
            KeyPurpose::StealthScanMlKem,
            KeyPurpose::StealthSpend,
            KeyPurpose::ShieldedSpend,
            KeyPurpose::ShieldedView,
            KeyPurpose::ShieldedOvk,
            KeyPurpose::SlhDsaEscape,
            KeyPurpose::P256Session,
            KeyPurpose::RpoXmssCommittee,
        ];
        let derived: Vec<[u8; 32]> = purposes
            .iter()
            .map(|&p| {
                assert_eq!(KeyPurpose::from_u8(p.as_u8()), Some(p));
                *m.derive_32(0, p, 0)
            })
            .collect();
        for i in 0..derived.len() {
            for j in (i + 1)..derived.len() {
                assert_ne!(derived[i], derived[j]);
            }
        }
        assert_eq!(KeyPurpose::from_u8(0), None);
        assert_eq!(KeyPurpose::from_u8(12), None);
    }
}
