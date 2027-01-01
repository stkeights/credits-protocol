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

//! Pluggable cryptographic backend abstraction (`Q-05`) with mandatory bit-exact parity gating.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Every registered [`CryptoBackend`] must produce bit-identical outputs
//!   to [`ScalarBackend`] across all primitives (`sha256`, `sha3_256`, `sha3_384`, `keccak_f1600`,
//!   and `chacha20_xor`); any 1-bit divergence between hardware-accelerated and scalar CPUs would
//!   fork consensus.
//! - `[SAFE-LOCAL]`: Local backend trait, dispatch, and parity vectors; safe to add hardware or
//!   SIMD backends only because [`register_verified_crypto_backend`] / [`register_crypto_backend`]
//!   enforce [`verify_backend_bit_exact`] before installation and refuse any diverging candidate,
//!   leaving the process on [`ScalarBackend`].
//!
//! [`CryptoBackend`] isolates low-level symmetric and sponge primitives behind a narrow,
//! `Send + Sync` trait so optional hardware-accelerated or vectorized backends can be swapped in
//! outside consensus while [`ScalarBackend`] remains the canonical, `#![forbid(unsafe_code)]`,
//! constant-time pure-Rust reference implementation.

#![forbid(unsafe_code)]

use core::fmt;
#[cfg(feature = "std")]
use std::sync::OnceLock;

use crate::chacha20poly1305;
use crate::keccak;
use crate::sha256;

/// Trait abstracting core symmetric hash, permutation, and stream-cipher primitives (`Q-05`).
pub trait CryptoBackend: Send + Sync {
    /// Computes RFC 6234 SHA-256 over `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    /// Computes FIPS 202 SHA3-256 over `data`.
    fn sha3_256(&self, data: &[u8]) -> [u8; 32];

    /// Computes FIPS 202 SHA3-384 over `data`.
    fn sha3_384(&self, data: &[u8]) -> [u8; 48];

    /// Applies the 24-round Keccak-f\[1600\] permutation to `state` in place.
    fn keccak_f1600(&self, state: &mut [u64; 25]);

    /// XORs `data` in place with the RFC 8439 ChaCha20 keystream starting at `counter`.
    fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]);
}

/// Canonical pure-scalar, `#![forbid(unsafe_code)]` [`CryptoBackend`] backed by `xcr-crypto`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScalarBackend;

impl CryptoBackend for ScalarBackend {
    #[inline]
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        sha256::sha256_scalar(data)
    }

    #[inline]
    fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
        keccak::sha3_256_scalar(data)
    }

    #[inline]
    fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
        keccak::sha3_384_scalar(data)
    }

    #[inline]
    fn keccak_f1600(&self, state: &mut [u64; 25]) {
        keccak::keccak_f1600_scalar(state);
    }

    #[inline]
    fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
        chacha20poly1305::chacha20_xor_scalar(key, counter, nonce, data);
    }
}

/// Reason a candidate [`CryptoBackend`] failed bit-exact parity verification or registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendParityError {
    /// Candidate [`CryptoBackend::sha256`] output diverged from [`ScalarBackend`].
    Sha256Mismatch,
    /// Candidate [`CryptoBackend::sha3_256`] output diverged from [`ScalarBackend`].
    Sha3_256Mismatch,
    /// Candidate [`CryptoBackend::sha3_384`] output diverged from [`ScalarBackend`].
    Sha3_384Mismatch,
    /// Candidate [`CryptoBackend::keccak_f1600`] output diverged from [`ScalarBackend`].
    KeccakMismatch,
    /// Candidate [`CryptoBackend::chacha20_xor`] output diverged from [`ScalarBackend`].
    ChaCha20Mismatch,
    /// A custom [`CryptoBackend`] has already been registered for this process.
    AlreadyRegistered,
    /// Dynamic global backend registration requires the `std` feature; `no_std` builds always use
    /// [`ScalarBackend`].
    UnsupportedInNoStd,
}

impl fmt::Display for BackendParityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256Mismatch => {
                f.write_str("candidate backend SHA-256 output diverged from ScalarBackend")
            }
            Self::Sha3_256Mismatch => {
                f.write_str("candidate backend SHA3-256 output diverged from ScalarBackend")
            }
            Self::Sha3_384Mismatch => {
                f.write_str("candidate backend SHA3-384 output diverged from ScalarBackend")
            }
            Self::KeccakMismatch => {
                f.write_str("candidate backend Keccak-f[1600] output diverged from ScalarBackend")
            }
            Self::ChaCha20Mismatch => {
                f.write_str("candidate backend ChaCha20 output diverged from ScalarBackend")
            }
            Self::AlreadyRegistered => f.write_str("a custom crypto backend is already registered"),
            Self::UnsupportedInNoStd => {
                f.write_str("global crypto backend registration requires the `std` feature")
            }
        }
    }
}

impl core::error::Error for BackendParityError {}

static SCALAR_BACKEND: ScalarBackend = ScalarBackend;

#[cfg(feature = "std")]
static ACTIVE_BACKEND: OnceLock<&'static dyn CryptoBackend> = OnceLock::new();

fn fill_deterministic(buf: &mut [u8], seed: u8) {
    for (i, byte) in buf.iter_mut().enumerate() {
        *byte = seed.wrapping_add((i as u8).wrapping_mul(37)) ^ ((i >> 8) as u8).wrapping_mul(17);
    }
}

/// Verifies that `candidate` is bit-for-bit identical to [`ScalarBackend`] across every method on
/// [`CryptoBackend`] using deterministic boundary, unaligned-offset, extremal bit-pattern, and
/// multi-block high-counter vectors (`H-03`).
///
/// Any single-bit discrepancy in `sha256`, `sha3_256`, `sha3_384`, `keccak_f1600`, or
/// `chacha20_xor` returns the corresponding [`BackendParityError`] variant.
pub fn verify_backend_bit_exact(candidate: &dyn CryptoBackend) -> Result<(), BackendParityError> {
    let reference = &SCALAR_BACKEND;

    // 1024 + 16 bytes lets us slice at unaligned offsets (0, 1, 3, 7, 15) up to 1,024 bytes.
    let mut input = [0u8; 1040];
    fill_deterministic(&mut input, 0x5a);
    let zeros = [0x00u8; 1024];
    let ones = [0xffu8; 1024];

    // 1. SHA-256: empty, single-byte, padding boundaries (55/56), block edges (63/64/65),
    //    multi-block double-padding tails (119/120/127/128/191/192), multi-block (1,024),
    //    unaligned slice start offsets, and extremal all-0x00 / all-0xff inputs.
    for len in [
        0usize, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 191, 192, 1024,
    ] {
        let slice = &input[..len];
        if candidate.sha256(slice) != reference.sha256(slice) {
            return Err(BackendParityError::Sha256Mismatch);
        }
    }
    for offset in [1usize, 3, 7, 15] {
        for len in [1usize, 55, 56, 64, 119, 120, 127, 128, 1024] {
            let slice = &input[offset..offset + len];
            if candidate.sha256(slice) != reference.sha256(slice) {
                return Err(BackendParityError::Sha256Mismatch);
            }
        }
    }
    for buf in [&zeros[..], &ones[..]] {
        for len in [55usize, 56, 119, 120, 128, 1024] {
            let slice = &buf[..len];
            if candidate.sha256(slice) != reference.sha256(slice) {
                return Err(BackendParityError::Sha256Mismatch);
            }
        }
    }

    // 2. SHA3-256 (rate = 136 bytes): empty, 1B, pad10*1 edges (135/136/137), two-rate edges
    //    (271/272/273), multi-block (1,024), unaligned offsets, and extremal patterns.
    for len in [0usize, 1, 135, 136, 137, 271, 272, 273, 1024] {
        let slice = &input[..len];
        if candidate.sha3_256(slice) != reference.sha3_256(slice) {
            return Err(BackendParityError::Sha3_256Mismatch);
        }
    }
    for offset in [1usize, 3, 7] {
        for len in [135usize, 136, 137, 272, 1024] {
            let slice = &input[offset..offset + len];
            if candidate.sha3_256(slice) != reference.sha3_256(slice) {
                return Err(BackendParityError::Sha3_256Mismatch);
            }
        }
    }
    for buf in [&zeros[..], &ones[..]] {
        for len in [135usize, 136, 272] {
            if candidate.sha3_256(&buf[..len]) != reference.sha3_256(&buf[..len]) {
                return Err(BackendParityError::Sha3_256Mismatch);
            }
        }
    }

    // 3. SHA3-384 (rate = 104 bytes): empty, 1B, pad10*1 edges (103/104/105), two-rate edges
    //    (207/208/209), multi-block (1,024), unaligned offsets, and extremal patterns.
    for len in [0usize, 1, 103, 104, 105, 207, 208, 209, 1024] {
        let slice = &input[..len];
        if candidate.sha3_384(slice) != reference.sha3_384(slice) {
            return Err(BackendParityError::Sha3_384Mismatch);
        }
    }
    for offset in [1usize, 3, 7] {
        for len in [103usize, 104, 105, 208, 1024] {
            let slice = &input[offset..offset + len];
            if candidate.sha3_384(slice) != reference.sha3_384(slice) {
                return Err(BackendParityError::Sha3_384Mismatch);
            }
        }
    }
    for buf in [&zeros[..], &ones[..]] {
        for len in [103usize, 104, 208] {
            if candidate.sha3_384(&buf[..len]) != reference.sha3_384(&buf[..len]) {
                return Err(BackendParityError::Sha3_384Mismatch);
            }
        }
    }

    // 4. Keccak-f[1600]: all-zero state, all-ones state, alternating bit-pattern state, and
    //    chained double-permutation state.
    {
        for init in [[0u64; 25], [u64::MAX; 25]] {
            let mut cand_state = init;
            let mut ref_state = init;
            candidate.keccak_f1600(&mut cand_state);
            reference.keccak_f1600(&mut ref_state);
            if cand_state != ref_state {
                return Err(BackendParityError::KeccakMismatch);
            }
        }

        let mut cand_alt = [0u64; 25];
        for (i, lane) in cand_alt.iter_mut().enumerate() {
            *lane = if i.is_multiple_of(2) {
                0x5555_5555_5555_5555
            } else {
                0xaaaa_aaaa_aaaa_aaaa
            };
        }
        let mut ref_alt = cand_alt;
        candidate.keccak_f1600(&mut cand_alt);
        reference.keccak_f1600(&mut ref_alt);
        if cand_alt != ref_alt {
            return Err(BackendParityError::KeccakMismatch);
        }

        let mut cand_chain = [0u64; 25];
        for (i, lane) in cand_chain.iter_mut().enumerate() {
            *lane = 0x0123_4567_89ab_cdefu64.wrapping_mul((i as u64) + 1)
                ^ 0xfedc_ba98_7654_3210u64.rotate_left((i as u32) * 3);
        }
        let mut ref_chain = cand_chain;
        candidate.keccak_f1600(&mut cand_chain);
        reference.keccak_f1600(&mut ref_chain);
        if cand_chain != ref_chain {
            return Err(BackendParityError::KeccakMismatch);
        }
        candidate.keccak_f1600(&mut cand_chain);
        reference.keccak_f1600(&mut ref_chain);
        if cand_chain != ref_chain {
            return Err(BackendParityError::KeccakMismatch);
        }
    }

    // 5. ChaCha20: counters 0, 1, signed-32-bit boundary (0x7fff_fffc), high multi-block SIMD
    //    boundaries (u32::MAX - 7 for 8-block AVX2, u32::MAX - 3 for 4-block SSE2/NEON),
    //    and u32::MAX single-block edge, including unaligned buffer offsets and >= 1,024 B at counter 0.
    let mut key = [0u8; 32];
    fill_deterministic(&mut key, 0x13);
    let mut nonce = [0u8; 12];
    fill_deterministic(&mut nonce, 0xa7);

    let mut cand_buf = [0u8; 1040];
    let mut ref_buf = [0u8; 1040];

    for counter in [0u32, 1u32] {
        for len in [0usize, 1, 63, 64, 65, 256, 320, 512, 577, 1024] {
            cand_buf[..len].copy_from_slice(&input[..len]);
            ref_buf[..len].copy_from_slice(&input[..len]);
            candidate.chacha20_xor(&key, counter, &nonce, &mut cand_buf[..len]);
            reference.chacha20_xor(&key, counter, &nonce, &mut ref_buf[..len]);
            if cand_buf[..len] != ref_buf[..len] {
                return Err(BackendParityError::ChaCha20Mismatch);
            }
        }
    }

    // Unaligned slice offsets (catches accidental aligned SIMD load/store instructions).
    for offset in [1usize, 3, 7, 15] {
        for len in [1usize, 64, 256, 512, 577, 1024] {
            cand_buf[offset..offset + len].copy_from_slice(&input[offset..offset + len]);
            ref_buf[offset..offset + len].copy_from_slice(&input[offset..offset + len]);
            candidate.chacha20_xor(&key, 0, &nonce, &mut cand_buf[offset..offset + len]);
            reference.chacha20_xor(&key, 0, &nonce, &mut ref_buf[offset..offset + len]);
            if cand_buf[offset..offset + len] != ref_buf[offset..offset + len] {
                return Err(BackendParityError::ChaCha20Mismatch);
            }
        }
    }

    // Multi-block high counters: exact 8-block AVX2 tail at u32::MAX - 7, 4-block SSE2/NEON tail
    // at u32::MAX - 3, and signed 32-bit crossing at 0x7fff_fffc -> 0x8000_0003.
    for (counter, len) in [
        (u32::MAX - 7, 512usize),
        (u32::MAX - 7, 511usize),
        (u32::MAX - 3, 256usize),
        (0x7fff_fffc, 512usize),
        (0x7fff_fffc, 577usize),
    ] {
        for offset in [0usize, 1] {
            cand_buf[offset..offset + len].copy_from_slice(&input[offset..offset + len]);
            ref_buf[offset..offset + len].copy_from_slice(&input[offset..offset + len]);
            candidate.chacha20_xor(&key, counter, &nonce, &mut cand_buf[offset..offset + len]);
            reference.chacha20_xor(&key, counter, &nonce, &mut ref_buf[offset..offset + len]);
            if cand_buf[offset..offset + len] != ref_buf[offset..offset + len] {
                return Err(BackendParityError::ChaCha20Mismatch);
            }
        }
    }

    // At counter = u32::MAX, RFC 8439 allows at most 1 block (<= 64 bytes) without counter wrap.
    for len in [1usize, 63, 64] {
        cand_buf[..len].copy_from_slice(&input[..len]);
        ref_buf[..len].copy_from_slice(&input[..len]);
        candidate.chacha20_xor(&key, u32::MAX, &nonce, &mut cand_buf[..len]);
        reference.chacha20_xor(&key, u32::MAX, &nonce, &mut ref_buf[..len]);
        if cand_buf[..len] != ref_buf[..len] {
            return Err(BackendParityError::ChaCha20Mismatch);
        }
    }

    Ok(())
}

/// Returns the active process-wide [`CryptoBackend`], defaulting to [`ScalarBackend`].
///
/// Uses a lock-free [`OnceLock`] read fast-path in `std` builds (zero `RwLock` contention on
/// consensus verification hot paths).
#[must_use]
#[inline]
pub fn active_crypto_backend() -> &'static dyn CryptoBackend {
    #[cfg(feature = "std")]
    {
        ACTIVE_BACKEND.get().copied().unwrap_or(&SCALAR_BACKEND)
    }
    #[cfg(not(feature = "std"))]
    {
        &SCALAR_BACKEND
    }
}

/// Verifies `backend` bit-for-bit against [`ScalarBackend`] via [`verify_backend_bit_exact`] and
/// registers it as the active process-wide [`CryptoBackend`].
///
/// Registration is refused if `backend` differs by even 1 bit on any test vector, if another
/// backend has already been registered, or in `no_std` builds without `std` synchronization.
/// On any error the active backend remains unchanged (defaulting to [`ScalarBackend`]).
pub fn register_verified_crypto_backend(
    backend: &'static dyn CryptoBackend,
) -> Result<(), BackendParityError> {
    verify_backend_bit_exact(backend)?;

    #[cfg(feature = "std")]
    {
        ACTIVE_BACKEND
            .set(backend)
            .map_err(|_| BackendParityError::AlreadyRegistered)
    }

    #[cfg(not(feature = "std"))]
    {
        Err(BackendParityError::UnsupportedInNoStd)
    }
}

/// Convenience wrapper around [`register_verified_crypto_backend`] returning `true` iff `backend`
/// passed bit-exact parity verification and was installed.
#[must_use]
pub fn register_crypto_backend(backend: &'static dyn CryptoBackend) -> bool {
    register_verified_crypto_backend(backend).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_backend_matches_free_functions() {
        let b: &dyn CryptoBackend = &ScalarBackend;
        let msg = b"xcr-crypto-backend-test";
        assert_eq!(b.sha256(msg), sha256::sha256(msg));
        assert_eq!(b.sha3_256(msg), keccak::sha3_256(msg));
        assert_eq!(b.sha3_384(msg), keccak::sha3_384(msg));

        let mut s1 = [0u64; 25];
        s1[0] = 0x0123_4567_89ab_cdef;
        let mut s2 = s1;
        b.keccak_f1600(&mut s1);
        keccak::keccak_f1600(&mut s2);
        assert_eq!(s1, s2);

        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let mut d1 = *msg;
        let mut d2 = *msg;
        b.chacha20_xor(&key, 1, &nonce, &mut d1);
        chacha20poly1305::chacha20_xor(&key, 1, &nonce, &mut d2);
        assert_eq!(d1, d2);
        assert_ne!(&d1, msg);
        b.chacha20_xor(&key, 1, &nonce, &mut d1);
        assert_eq!(&d1, msg);
    }

    #[test]
    fn scalar_backend_passes_bit_exact_parity() {
        assert_eq!(verify_backend_bit_exact(&ScalarBackend), Ok(()));
    }

    struct FaultySha256Backend;
    impl CryptoBackend for FaultySha256Backend {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            let mut out = ScalarBackend.sha256(data);
            if data.len() == 1024 {
                out[31] ^= 0x01;
            }
            out
        }
        fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
            ScalarBackend.sha3_256(data)
        }
        fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
            ScalarBackend.sha3_384(data)
        }
        fn keccak_f1600(&self, state: &mut [u64; 25]) {
            ScalarBackend.keccak_f1600(state);
        }
        fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
            ScalarBackend.chacha20_xor(key, counter, nonce, data);
        }
    }

    struct FaultySha3_256Backend;
    impl CryptoBackend for FaultySha3_256Backend {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            ScalarBackend.sha256(data)
        }
        fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
            let mut out = ScalarBackend.sha3_256(data);
            if data.len() == 135 {
                out[0] ^= 0x80;
            }
            out
        }
        fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
            ScalarBackend.sha3_384(data)
        }
        fn keccak_f1600(&self, state: &mut [u64; 25]) {
            ScalarBackend.keccak_f1600(state);
        }
        fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
            ScalarBackend.chacha20_xor(key, counter, nonce, data);
        }
    }

    struct FaultySha3_384Backend;
    impl CryptoBackend for FaultySha3_384Backend {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            ScalarBackend.sha256(data)
        }
        fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
            ScalarBackend.sha3_256(data)
        }
        fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
            let mut out = ScalarBackend.sha3_384(data);
            if data.len() == 104 {
                out[47] ^= 0x04;
            }
            out
        }
        fn keccak_f1600(&self, state: &mut [u64; 25]) {
            ScalarBackend.keccak_f1600(state);
        }
        fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
            ScalarBackend.chacha20_xor(key, counter, nonce, data);
        }
    }

    struct FaultyKeccakBackend;
    impl CryptoBackend for FaultyKeccakBackend {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            ScalarBackend.sha256(data)
        }
        fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
            ScalarBackend.sha3_256(data)
        }
        fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
            ScalarBackend.sha3_384(data)
        }
        fn keccak_f1600(&self, state: &mut [u64; 25]) {
            ScalarBackend.keccak_f1600(state);
            state[24] ^= 1u64 << 63;
        }
        fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
            ScalarBackend.chacha20_xor(key, counter, nonce, data);
        }
    }

    struct FaultyChaCha20Backend;
    impl CryptoBackend for FaultyChaCha20Backend {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            ScalarBackend.sha256(data)
        }
        fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
            ScalarBackend.sha3_256(data)
        }
        fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
            ScalarBackend.sha3_384(data)
        }
        fn keccak_f1600(&self, state: &mut [u64; 25]) {
            ScalarBackend.keccak_f1600(state);
        }
        fn chacha20_xor(&self, key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
            ScalarBackend.chacha20_xor(key, counter, nonce, data);
            if counter == u32::MAX && data.len() == 64 {
                data[63] ^= 0x02;
            }
        }
    }

    static FAULTY_SHA256: FaultySha256Backend = FaultySha256Backend;
    static FAULTY_SHA3_256: FaultySha3_256Backend = FaultySha3_256Backend;
    static FAULTY_SHA3_384: FaultySha3_384Backend = FaultySha3_384Backend;
    static FAULTY_KECCAK: FaultyKeccakBackend = FaultyKeccakBackend;
    static FAULTY_CHACHA20: FaultyChaCha20Backend = FaultyChaCha20Backend;

    #[test]
    fn fault_injected_backends_are_rejected_with_exact_error_variant() {
        assert_eq!(
            verify_backend_bit_exact(&FAULTY_SHA256),
            Err(BackendParityError::Sha256Mismatch)
        );
        assert_eq!(
            register_verified_crypto_backend(&FAULTY_SHA256),
            Err(BackendParityError::Sha256Mismatch)
        );
        assert!(!register_crypto_backend(&FAULTY_SHA256));

        assert_eq!(
            verify_backend_bit_exact(&FAULTY_SHA3_256),
            Err(BackendParityError::Sha3_256Mismatch)
        );
        assert_eq!(
            register_verified_crypto_backend(&FAULTY_SHA3_256),
            Err(BackendParityError::Sha3_256Mismatch)
        );
        assert!(!register_crypto_backend(&FAULTY_SHA3_256));

        assert_eq!(
            verify_backend_bit_exact(&FAULTY_SHA3_384),
            Err(BackendParityError::Sha3_384Mismatch)
        );
        assert_eq!(
            register_verified_crypto_backend(&FAULTY_SHA3_384),
            Err(BackendParityError::Sha3_384Mismatch)
        );
        assert!(!register_crypto_backend(&FAULTY_SHA3_384));

        assert_eq!(
            verify_backend_bit_exact(&FAULTY_KECCAK),
            Err(BackendParityError::KeccakMismatch)
        );
        assert_eq!(
            register_verified_crypto_backend(&FAULTY_KECCAK),
            Err(BackendParityError::KeccakMismatch)
        );
        assert!(!register_crypto_backend(&FAULTY_KECCAK));

        assert_eq!(
            verify_backend_bit_exact(&FAULTY_CHACHA20),
            Err(BackendParityError::ChaCha20Mismatch)
        );
        assert_eq!(
            register_verified_crypto_backend(&FAULTY_CHACHA20),
            Err(BackendParityError::ChaCha20Mismatch)
        );
        assert!(!register_crypto_backend(&FAULTY_CHACHA20));
    }

    #[test]
    fn verified_backend_registers_once_and_active_backend_stays_consistent() {
        assert_eq!(
            active_crypto_backend().sha256(b"parity-check"),
            ScalarBackend.sha256(b"parity-check")
        );

        #[cfg(feature = "std")]
        {
            assert_eq!(register_verified_crypto_backend(&SCALAR_BACKEND), Ok(()));
            assert_eq!(
                register_verified_crypto_backend(&SCALAR_BACKEND),
                Err(BackendParityError::AlreadyRegistered)
            );
            assert!(!register_crypto_backend(&SCALAR_BACKEND));
            assert_eq!(
                active_crypto_backend().sha256(b"parity-check"),
                ScalarBackend.sha256(b"parity-check")
            );
        }

        #[cfg(not(feature = "std"))]
        {
            assert_eq!(
                register_verified_crypto_backend(&SCALAR_BACKEND),
                Err(BackendParityError::UnsupportedInNoStd)
            );
            assert!(!register_crypto_backend(&SCALAR_BACKEND));
        }
    }

    #[test]
    fn parity_gate_catches_unaligned_double_padding_and_high_chacha_counter_bugs() {
        struct UnalignedSha256Fault;
        impl CryptoBackend for UnalignedSha256Fault {
            fn sha256(&self, data: &[u8]) -> [u8; 32] {
                let mut out = ScalarBackend.sha256(data);
                if data.len() == 119 && (data.as_ptr() as usize) % 2 == 1 {
                    out[0] ^= 0x01;
                }
                out
            }
            fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
                ScalarBackend.sha3_256(data)
            }
            fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
                ScalarBackend.sha3_384(data)
            }
            fn keccak_f1600(&self, state: &mut [u64; 25]) {
                ScalarBackend.keccak_f1600(state);
            }
            fn chacha20_xor(
                &self,
                key: &[u8; 32],
                counter: u32,
                nonce: &[u8; 12],
                data: &mut [u8],
            ) {
                ScalarBackend.chacha20_xor(key, counter, nonce, data);
            }
        }

        struct SignedBoundaryChaChaFault;
        impl CryptoBackend for SignedBoundaryChaChaFault {
            fn sha256(&self, data: &[u8]) -> [u8; 32] {
                ScalarBackend.sha256(data)
            }
            fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
                ScalarBackend.sha3_256(data)
            }
            fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
                ScalarBackend.sha3_384(data)
            }
            fn keccak_f1600(&self, state: &mut [u64; 25]) {
                ScalarBackend.keccak_f1600(state);
            }
            fn chacha20_xor(
                &self,
                key: &[u8; 32],
                counter: u32,
                nonce: &[u8; 12],
                data: &mut [u8],
            ) {
                ScalarBackend.chacha20_xor(key, counter, nonce, data);
                if counter == 0x7fff_fffc && data.len() == 512 {
                    data[256] ^= 0x40;
                }
            }
        }

        struct HighCounterChaChaFault;
        impl CryptoBackend for HighCounterChaChaFault {
            fn sha256(&self, data: &[u8]) -> [u8; 32] {
                ScalarBackend.sha256(data)
            }
            fn sha3_256(&self, data: &[u8]) -> [u8; 32] {
                ScalarBackend.sha3_256(data)
            }
            fn sha3_384(&self, data: &[u8]) -> [u8; 48] {
                ScalarBackend.sha3_384(data)
            }
            fn keccak_f1600(&self, state: &mut [u64; 25]) {
                ScalarBackend.keccak_f1600(state);
            }
            fn chacha20_xor(
                &self,
                key: &[u8; 32],
                counter: u32,
                nonce: &[u8; 12],
                data: &mut [u8],
            ) {
                ScalarBackend.chacha20_xor(key, counter, nonce, data);
                if counter == u32::MAX - 7 && data.len() == 512 {
                    data[511] ^= 0x80;
                }
            }
        }

        assert_eq!(
            verify_backend_bit_exact(&UnalignedSha256Fault),
            Err(BackendParityError::Sha256Mismatch)
        );
        assert_eq!(
            verify_backend_bit_exact(&SignedBoundaryChaChaFault),
            Err(BackendParityError::ChaCha20Mismatch)
        );
        assert_eq!(
            verify_backend_bit_exact(&HighCounterChaChaFault),
            Err(BackendParityError::ChaCha20Mismatch)
        );
    }
}
