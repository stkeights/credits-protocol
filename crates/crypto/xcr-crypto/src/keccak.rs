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

//! **FIPS 202 SHA-3 and SHAKE** (`Keccak-f[1600]` sponge) in pure safe Rust.
//!
//! Provides the fixed-output hashes `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512` and the
//! extendable-output functions `SHAKE128` and `SHAKE256`, all with streaming
//! (`update` / `finalize`) interfaces. ML-DSA (FIPS 204) and ML-KEM (FIPS 203) are built on
//! these primitives.
//!
//! Correctness is checked against every official NIST CAVP byte-oriented test vector
//! (`tests/fips202_nist_vectors.rs`), including the Monte Carlo tests. The round constants and
//! rotation tables below are also re-derived from their FIPS 202 definitions in unit tests.
//!
//! Internal state is wiped on drop because these sponges also absorb secret key material.

/// Keccak-f[1600] round constants `RC[i]` (FIPS 202 §3.2.5).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Combined ρ (rotation) and π (lane permutation) walk, starting from lane `(x, y) = (1, 0)`.
/// `RHO[i]` is the rotation applied to the lane moving to index `PI[i]` (lane index `x + 5y`).
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Pure-scalar Keccak-f[1600] permutation (24 rounds of θ, ρ, π, χ, ι) over 25 little-endian
/// lanes indexed `x + 5y`. Called directly by [`crate::backend::ScalarBackend`].
#[allow(clippy::needless_range_loop)]
pub(crate) fn keccak_f1600_scalar(a: &mut [u64; 25]) {
    for rc in RC {
        // θ
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // ρ and π
        let mut moving = a[1];
        for i in 0..24 {
            let j = PI[i];
            let displaced = a[j];
            a[j] = moving.rotate_left(RHO[i]);
            moving = displaced;
        }
        // χ
        for y in 0..5 {
            let row = [
                a[5 * y],
                a[5 * y + 1],
                a[5 * y + 2],
                a[5 * y + 3],
                a[5 * y + 4],
            ];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // ι
        a[0] ^= rc;
    }
}

/// The `Keccak-f[1600]` permutation (24 rounds of θ, ρ, π, χ, ι) over 25 little-endian lanes
/// indexed `x + 5y`, dispatching through [`crate::backend::active_crypto_backend`].
#[inline]
pub fn keccak_f1600(a: &mut [u64; 25]) {
    crate::backend::active_crypto_backend().keccak_f1600(a);
}

/// SHA-3 domain separation suffix `01` followed by the first padding bit.
const SHA3_SUFFIX: u8 = 0x06;
/// SHAKE domain separation suffix `1111` followed by the first padding bit.
const SHAKE_SUFFIX: u8 = 0x1f;

/// Keccak sponge with byte-granular absorb and squeeze.
#[derive(Clone)]
struct Sponge {
    state: [u64; 25],
    /// Rate in bytes (always a multiple of 8 for the FIPS 202 functions).
    rate: usize,
    /// Absorb position before padding; squeeze position after.
    pos: usize,
    suffix: u8,
}

impl Sponge {
    const fn new(rate: usize, suffix: u8) -> Self {
        Self {
            state: [0; 25],
            rate,
            pos: 0,
            suffix,
        }
    }

    #[inline]
    fn xor_byte(&mut self, i: usize, b: u8) {
        self.state[i / 8] ^= (b as u64) << (8 * (i % 8));
    }

    fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.pos == 0 && data.len() >= self.rate {
                let (block, rest) = data.split_at(self.rate);
                for (lane, chunk) in self.state.iter_mut().zip(block.as_chunks::<8>().0) {
                    *lane ^= u64::from_le_bytes(*chunk);
                }
                keccak_f1600(&mut self.state);
                data = rest;
                continue;
            }
            let take = (self.rate - self.pos).min(data.len());
            for (k, &b) in data[..take].iter().enumerate() {
                self.xor_byte(self.pos + k, b);
            }
            self.pos += take;
            data = &data[take..];
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// Applies domain suffix + `pad10*1` and switches the sponge to squeezing.
    fn pad(&mut self) {
        self.xor_byte(self.pos, self.suffix);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for b in out {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            *b = (self.state[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
            self.pos += 1;
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        crate::zeroize_slice(&mut self.state);
    }
}

/// Pure-scalar one-shot FIPS 202 SHA-3 sponge helper that never re-enters `active_crypto_backend`.
fn sha3_sponge_scalar<const RATE: usize, const OUT: usize>(data: &[u8]) -> [u8; OUT] {
    let mut state = [0u64; 25];
    let (blocks, rem) = data.as_chunks::<RATE>();
    for block in blocks {
        for (lane, chunk) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600_scalar(&mut state);
    }
    for (i, &b) in rem.iter().enumerate() {
        state[i / 8] ^= u64::from(b) << (8 * (i % 8));
    }
    state[rem.len() / 8] ^= u64::from(SHA3_SUFFIX) << (8 * (rem.len() % 8));
    state[(RATE - 1) / 8] ^= 0x80u64 << (8 * ((RATE - 1) % 8));
    keccak_f1600_scalar(&mut state);
    let mut out = [0u8; OUT];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (state[i / 8] >> (8 * (i % 8))) as u8;
    }
    crate::zeroize_slice(&mut state);
    out
}

/// Pure-scalar one-shot SHA3-256 digest used by [`crate::backend::ScalarBackend`].
#[inline]
pub(crate) fn sha3_256_scalar(data: &[u8]) -> [u8; 32] {
    sha3_sponge_scalar::<136, 32>(data)
}

/// Pure-scalar one-shot SHA3-384 digest used by [`crate::backend::ScalarBackend`].
#[inline]
pub(crate) fn sha3_384_scalar(data: &[u8]) -> [u8; 48] {
    sha3_sponge_scalar::<104, 48>(data)
}

macro_rules! sha3_fixed {
    ($name:ident, $bytes:literal, $label:literal) => {
        #[doc = concat!("Streaming ", $label, " hasher (FIPS 202).")]
        #[derive(Clone)]
        pub struct $name(Sponge);

        impl $name {
            /// Digest length in bytes.
            pub const OUTPUT_BYTES: usize = $bytes;

            pub const fn new() -> Self {
                Self(Sponge::new(200 - 2 * $bytes, SHA3_SUFFIX))
            }

            pub fn update(&mut self, data: &[u8]) -> &mut Self {
                self.0.absorb(data);
                self
            }

            pub fn finalize(mut self) -> [u8; $bytes] {
                self.0.pad();
                let mut out = [0u8; $bytes];
                self.0.squeeze(&mut out);
                out
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

sha3_fixed!(Sha3_224, 28, "SHA3-224");
sha3_fixed!(Sha3_256, 32, "SHA3-256");
sha3_fixed!(Sha3_384, 48, "SHA3-384");
sha3_fixed!(Sha3_512, 64, "SHA3-512");

/// One-shot SHA3-224 digest of `data`.
pub fn sha3_224(data: &[u8]) -> [u8; 28] {
    let mut h = Sha3_224::new();
    h.update(data);
    h.finalize()
}

/// One-shot SHA3-256 digest of `data`, dispatching through
/// [`crate::backend::active_crypto_backend`].
#[inline]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    crate::backend::active_crypto_backend().sha3_256(data)
}

/// One-shot SHA3-384 digest of `data`, dispatching through
/// [`crate::backend::active_crypto_backend`].
#[inline]
pub fn sha3_384(data: &[u8]) -> [u8; 48] {
    crate::backend::active_crypto_backend().sha3_384(data)
}

/// One-shot SHA3-512 digest of `data`.
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(data);
    h.finalize()
}

/// Output stream of a finalized SHAKE instance. Successive [`ShakeReader::squeeze`] calls
/// continue the same output: squeezing 10 then 20 bytes equals squeezing 30 at once.
#[derive(Clone)]
pub struct ShakeReader(Sponge);

impl ShakeReader {
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

macro_rules! shake_xof {
    ($name:ident, $func:ident, $rate:literal, $label:literal) => {
        #[doc = concat!("Streaming ", $label, " extendable-output function (FIPS 202).")]
        #[derive(Clone)]
        pub struct $name(Sponge);

        impl $name {
            /// Sponge rate in bytes (one squeeze block).
            pub const RATE_BYTES: usize = $rate;

            pub const fn new() -> Self {
                Self(Sponge::new($rate, SHAKE_SUFFIX))
            }

            pub fn update(&mut self, data: &[u8]) -> &mut Self {
                self.0.absorb(data);
                self
            }

            /// Stops absorbing and returns a reader that produces output of any length.
            pub fn finalize_xof(mut self) -> ShakeReader {
                self.0.pad();
                ShakeReader(self.0)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        #[doc = concat!("One-shot ", $label, ": fills `out` with output for `data`.")]
        pub fn $func(data: &[u8], out: &mut [u8]) {
            let mut x = $name::new();
            x.update(data);
            x.finalize_xof().squeeze(out);
        }
    };
}

shake_xof!(Shake128, shake128, 168, "SHAKE128");
shake_xof!(Shake256, shake256, 136, "SHAKE256");

/// Output byte length of `SHA3-384` (`48` bytes = `384` bits).
pub const SHA3_384_BYTES: usize = Sha3_384::OUTPUT_BYTES;

/// Fixed 256-bit (`32`-byte) output length for [`shake256_256`].
pub const SHAKE256_256_BYTES: usize = 32;

/// Fixed 384-bit (`48`-byte) output length for [`shake256_384`] (192-bit quantum collision margin).
pub const SHAKE256_384_BYTES: usize = 48;

/// One-shot 256-bit (`32`-byte) `SHAKE256` digest of `data` (`no_std`, zero allocations).
#[inline]
#[must_use]
pub fn shake256_256(data: &[u8]) -> [u8; SHAKE256_256_BYTES] {
    let mut out = [0u8; SHAKE256_256_BYTES];
    shake256(data, &mut out);
    out
}

/// One-shot 384-bit (`48`-byte) `SHAKE256` digest of `data` (`no_std`, zero allocations).
///
/// Provides `192`-bit collision security against a Year-150 SHA-256 break (`[E-06]`).
#[inline]
#[must_use]
pub fn shake256_384(data: &[u8]) -> [u8; SHAKE256_384_BYTES] {
    let mut out = [0u8; SHAKE256_384_BYTES];
    shake256(data, &mut out);
    out
}

/// One-shot `SHAKE256` extendable-output reader initialized from `data`.
#[inline]
#[must_use]
pub fn shake256_xof(data: &[u8]) -> ShakeReader {
    let mut x = Shake256::new();
    x.update(data);
    x.finalize_xof()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 202 Algorithm 5: the round-constant LFSR bit `rc(t)`.
    fn rc_bit(t: usize) -> u64 {
        if t.is_multiple_of(255) {
            return 1;
        }
        let mut r: u16 = 0b1; // R = 10000000, with R[0] as bit 0
        for _ in 1..=(t % 255) {
            r <<= 1;
            let r8 = (r >> 8) & 1;
            r ^= r8 | (r8 << 4) | (r8 << 5) | (r8 << 6);
            r &= 0xff;
        }
        (r & 1) as u64
    }

    #[test]
    fn round_constants_match_fips202_lfsr_definition() {
        for (ir, &rc) in RC.iter().enumerate() {
            let mut expected = 0u64;
            for j in 0..=6 {
                expected |= rc_bit(j + 7 * ir) << ((1usize << j) - 1);
            }
            assert_eq!(rc, expected, "round {ir}");
        }
    }

    #[test]
    fn rho_and_pi_tables_match_fips202_definitions() {
        // FIPS 202 Algorithms 2 and 3: walk (x, y) -> (y, 2x + 3y mod 5) from (1, 0).
        let (mut x, mut y) = (1usize, 0usize);
        for t in 0..24 {
            let rho = (((t + 1) * (t + 2) / 2) % 64) as u32;
            let (nx, ny) = (y, (2 * x + 3 * y) % 5);
            assert_eq!(RHO[t], rho, "rho step {t}");
            assert_eq!(PI[t], nx + 5 * ny, "pi step {t}");
            (x, y) = (nx, ny);
        }
    }

    #[test]
    fn permutation_of_zero_state_matches_keccak_team_reference() {
        // KeccakF-1600-IntermediateValues.txt: first lanes after one permutation of zeros.
        let mut s = [0u64; 25];
        keccak_f1600(&mut s);
        assert_eq!(s[0], 0xf125_8f79_40e1_dde7);
        assert_eq!(s[1], 0x84d5_ccf9_33c0_478a);
    }

    #[test]
    fn streaming_matches_one_shot_at_every_split() {
        let msg: Vec<u8> = (0..500u32).map(|i| (i * 31 + 7) as u8).collect();
        let whole = sha3_256(&msg);
        let mut xof_whole = [0u8; 400];
        shake128(&msg, &mut xof_whole);
        for split in [0, 1, 7, 135, 136, 137, 167, 168, 169, 272, 499, 500] {
            let mut h = Sha3_256::new();
            h.update(&msg[..split]).update(&msg[split..]);
            assert_eq!(h.finalize(), whole, "split {split}");

            let mut x = Shake128::new();
            x.update(&msg[..split]).update(&msg[split..]);
            let mut reader = x.finalize_xof();
            let mut out = [0u8; 400];
            let cut = split.min(400);
            let (a, b) = out.split_at_mut(cut);
            reader.squeeze(a);
            reader.squeeze(b);
            assert_eq!(out, xof_whole, "split {split}");
        }
    }

    #[test]
    fn shake256_fixed_and_xof_and_sha3_384_helpers_match_fips202_vectors() {
        assert_eq!(SHA3_384_BYTES, 48);
        assert_eq!(SHAKE256_256_BYTES, 32);
        assert_eq!(SHAKE256_384_BYTES, 48);

        // NIST FIPS 202 empty-string SHA3-384 and SHAKE256 prefixes:
        let empty_sha3_384 = sha3_384(b"");
        assert_eq!(
            &empty_sha3_384[..8],
            &[0x0c, 0x63, 0xa7, 0x5b, 0x84, 0x5e, 0x4f, 0x7d]
        );
        let empty_s256 = shake256_256(b"");
        let empty_s384 = shake256_384(b"");
        assert_eq!(
            &empty_s256[..8],
            &[0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13]
        );
        assert_eq!(&empty_s384[..32], &empty_s256);

        // Streaming XOF reader produces identical prefix and continues seamlessly beyond 48 bytes.
        let mut reader = shake256_xof(b"year-150-migration");
        let mut first_48 = [0u8; 48];
        let mut next_16 = [0u8; 16];
        reader.squeeze(&mut first_48);
        reader.squeeze(&mut next_16);
        assert_eq!(first_48, shake256_384(b"year-150-migration"));
        assert_eq!(&first_48[..32], &shake256_256(b"year-150-migration"));

        let mut full_64 = [0u8; 64];
        shake256(b"year-150-migration", &mut full_64);
        assert_eq!(&full_64[..48], &first_48);
        assert_eq!(&full_64[48..], &next_16);
        assert_ne!(sha3_384(b"year-150-migration"), first_48);
    }
}
