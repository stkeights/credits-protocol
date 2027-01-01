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

//! RFC 6234 / FIPS 180-4 SHA-256 and SHA-512 streaming hashers, compression functions, and
//! RFC 2104 HMAC-SHA512.

use crate::zeroize::{zeroize_bytes, zeroize_slice};

pub(crate) const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[doc(hidden)]
pub const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming RFC 6234 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    pub(crate) state: [u32; 8],
    pub(crate) buf: [u8; 64],
    pub(crate) buf_len: usize,
    pub(crate) total_bytes: u64,
}

impl Default for Sha256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                compress_state(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            compress_state(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            compress_state(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_state(&mut self.state, &self.buf);

        state_to_bytes(&self.state)
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize_slice(&mut self.state[..]);
        zeroize_bytes(&mut self.buf);
        self.buf_len = 0;
        self.total_bytes = 0;
    }
}

#[doc(hidden)]
#[inline]
pub fn sha256_compress_words(state: &mut [u32; 8], w: &mut [u32; 16]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    macro_rules! rnd {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $wi:expr) => {{
            let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
            let ch = $g ^ ($e & ($f ^ $g));
            let temp1 = $h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add($k)
                .wrapping_add($wi);
            let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
            let maj = ($a & $b) ^ ($c & ($a ^ $b));
            let temp2 = s0.wrapping_add(maj);
            $d = $d.wrapping_add(temp1);
            $h = temp1.wrapping_add(temp2);
        }};
    }

    macro_rules! sched {
        ($i:expr) => {{
            let w15 = w[($i + 1) & 15];
            let w2 = w[($i + 14) & 15];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            let wi = w[$i & 15]
                .wrapping_add(s0)
                .wrapping_add(w[($i + 9) & 15])
                .wrapping_add(s1);
            w[$i & 15] = wi;
            wi
        }};
    }

    macro_rules! rounds8_init {
        ($base:expr) => {{
            rnd!(a, b, c, d, e, f, g, h, SHA256_K[$base], w[$base]);
            rnd!(h, a, b, c, d, e, f, g, SHA256_K[$base + 1], w[$base + 1]);
            rnd!(g, h, a, b, c, d, e, f, SHA256_K[$base + 2], w[$base + 2]);
            rnd!(f, g, h, a, b, c, d, e, SHA256_K[$base + 3], w[$base + 3]);
            rnd!(e, f, g, h, a, b, c, d, SHA256_K[$base + 4], w[$base + 4]);
            rnd!(d, e, f, g, h, a, b, c, SHA256_K[$base + 5], w[$base + 5]);
            rnd!(c, d, e, f, g, h, a, b, SHA256_K[$base + 6], w[$base + 6]);
            rnd!(b, c, d, e, f, g, h, a, SHA256_K[$base + 7], w[$base + 7]);
        }};
    }

    macro_rules! rounds8_sched {
        ($base:expr) => {{
            let w0 = sched!($base);
            rnd!(a, b, c, d, e, f, g, h, SHA256_K[$base], w0);
            let w1 = sched!($base + 1);
            rnd!(h, a, b, c, d, e, f, g, SHA256_K[$base + 1], w1);
            let w2 = sched!($base + 2);
            rnd!(g, h, a, b, c, d, e, f, SHA256_K[$base + 2], w2);
            let w3 = sched!($base + 3);
            rnd!(f, g, h, a, b, c, d, e, SHA256_K[$base + 3], w3);
            let w4 = sched!($base + 4);
            rnd!(e, f, g, h, a, b, c, d, SHA256_K[$base + 4], w4);
            let w5 = sched!($base + 5);
            rnd!(d, e, f, g, h, a, b, c, SHA256_K[$base + 5], w5);
            let w6 = sched!($base + 6);
            rnd!(c, d, e, f, g, h, a, b, SHA256_K[$base + 6], w6);
            let w7 = sched!($base + 7);
            rnd!(b, c, d, e, f, g, h, a, SHA256_K[$base + 7], w7);
        }};
    }

    rounds8_init!(0);
    rounds8_init!(8);
    rounds8_sched!(16);
    rounds8_sched!(24);
    rounds8_sched!(32);
    rounds8_sched!(40);
    rounds8_sched!(48);
    rounds8_sched!(56);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[inline]
pub(crate) fn compress_state(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (dst, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
        *dst = u32::from_be_bytes(*chunk);
    }
    sha256_compress_words(state, &mut w);
    zeroize_slice(&mut w);
}

#[inline]
pub(crate) fn state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *dst = word.to_be_bytes();
    }
    out
}

/// Pure-scalar RFC 6234 SHA-256 used directly by [`crate::backend::ScalarBackend`] and
/// bit-exact parity verification.
#[inline]
pub(crate) fn sha256_scalar(data: &[u8]) -> [u8; 32] {
    if data.len() <= 55 {
        let mut block = [0u8; 64];
        block[..data.len()].copy_from_slice(data);
        block[data.len()] = 0x80;
        block[56..64].copy_from_slice(&((data.len() as u64) * 8).to_be_bytes());
        let mut state = SHA256_IV;
        compress_state(&mut state, &block);
        let out = state_to_bytes(&state);
        zeroize_bytes(&mut block);
        zeroize_slice(&mut state);
        return out;
    }
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes RFC 6234 SHA-256 over `data`, dispatching through
/// [`crate::backend::active_crypto_backend`].
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    crate::backend::active_crypto_backend().sha256(data)
}

pub use crate::domain_hash::{chain_domain_hash, domain_hash};

/// FIPS 180-4 / RFC 6234 SHA-512 round constants.
const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// Streaming RFC 6234 / FIPS 180-4 SHA-512 hasher. State and block buffer are wiped on drop.
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_bytes: u128,
}

impl Default for Sha512 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// Block size in bytes (1024 bits).
    pub const BLOCK_BYTES: usize = 128;
    /// Digest length in bytes (512 bits).
    pub const OUTPUT_BYTES: usize = 64;

    #[inline]
    pub const fn new() -> Self {
        Self {
            state: SHA512_IV,
            buf: [0u8; 128],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                sha512_compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        let (blocks, rem) = data.as_chunks::<128>();
        for block in blocks {
            sha512_compress(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            sha512_compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..112].fill(0);
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        sha512_compress(&mut self.state, &self.buf);

        let mut out = [0u8; 64];
        for (dst, &word) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.state.iter()) {
            *dst = word.to_be_bytes();
        }
        out
    }
}

impl Drop for Sha512 {
    fn drop(&mut self) {
        zeroize_slice(&mut self.state);
        zeroize_bytes(&mut self.buf);
        self.buf_len = 0;
        self.total_bytes = 0;
    }
}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (dst, chunk) in w[..16].iter_mut().zip(block.as_chunks::<8>().0.iter()) {
        *dst = u64::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
    zeroize_slice(&mut w);
}

/// Computes RFC 6234 / FIPS 180-4 SHA-512 over `data`.
#[inline]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes the first 32 bytes of SHA-512 over `data` (XRP Ledger's `SHA-512Half`).
#[inline]
pub fn sha512_half(data: &[u8]) -> [u8; 32] {
    let mut full = sha512(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    zeroize_bytes(&mut full);
    out
}

/// SHA-256 HMAC block size in bytes (`512` bits).
pub const HMAC_SHA256_BLOCK_BYTES: usize = 64;

/// SHA-256 / HMAC-SHA256 output length in bytes (`256` bits).
pub const HMAC_SHA256_OUTPUT_BYTES: usize = 32;

/// Maximum RFC 5869 HKDF-SHA256 output length (`255 * 32 = 8,160` bytes).
pub const HKDF_SHA256_MAX_OUTPUT_BYTES: usize = 255 * HMAC_SHA256_OUTPUT_BYTES;

fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; HMAC_SHA256_OUTPUT_BYTES] {
    let mut key_block = [0u8; HMAC_SHA256_BLOCK_BYTES];
    if key.len() > HMAC_SHA256_BLOCK_BYTES {
        let mut hashed = sha256(key);
        key_block[..HMAC_SHA256_OUTPUT_BYTES].copy_from_slice(&hashed);
        zeroize_bytes(&mut hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; HMAC_SHA256_BLOCK_BYTES];
    let mut opad = [0x5cu8; HMAC_SHA256_BLOCK_BYTES];
    for i in 0..HMAC_SHA256_BLOCK_BYTES {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    let out = outer.finalize();

    zeroize_bytes(&mut key_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner_digest);
    out
}

/// Computes RFC 2104 / RFC 4231 `HMAC-SHA256(key, data)` (64-byte block size).
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HMAC_SHA256_OUTPUT_BYTES] {
    hmac_sha256_parts(key, &[data])
}

/// Computes RFC 5869 `HKDF-Extract` using `HMAC-SHA256`.
///
/// An empty `salt` is normalized to 32 zero bytes (`HashLen`) per RFC 5869 §2.2.
#[must_use]
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; HMAC_SHA256_OUTPUT_BYTES] {
    const ZERO_SALT: [u8; HMAC_SHA256_OUTPUT_BYTES] = [0u8; HMAC_SHA256_OUTPUT_BYTES];
    let effective_salt = if salt.is_empty() {
        &ZERO_SALT[..]
    } else {
        salt
    };
    hmac_sha256(effective_salt, ikm)
}

/// Computes RFC 5869 `HKDF-Expand` using `HMAC-SHA256`, filling `okm`.
///
/// Returns `false` if `okm.len() > HKDF_SHA256_MAX_OUTPUT_BYTES` (`8,160` bytes).
#[must_use]
pub fn hkdf_expand_sha256(
    prk: &[u8; HMAC_SHA256_OUTPUT_BYTES],
    info: &[u8],
    okm: &mut [u8],
) -> bool {
    if okm.len() > HKDF_SHA256_MAX_OUTPUT_BYTES {
        return false;
    }
    if okm.is_empty() {
        return true;
    }
    let mut t = [0u8; HMAC_SHA256_OUTPUT_BYTES];
    let mut t_len = 0usize;
    let mut offset = 0usize;
    let mut counter = 1u8;
    while offset < okm.len() {
        let ctr = [counter];
        let next = hmac_sha256_parts(prk, &[&t[..t_len], info, &ctr]);
        t.copy_from_slice(&next);
        t_len = HMAC_SHA256_OUTPUT_BYTES;
        let take = (okm.len() - offset).min(HMAC_SHA256_OUTPUT_BYTES);
        okm[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }
    zeroize_bytes(&mut t);
    true
}

/// Computes RFC 2104 / RFC 4231 `HMAC-SHA512(key, data)` (128-byte block size).
#[must_use]
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut key_block = [0u8; Sha512::BLOCK_BYTES];
    if key.len() > Sha512::BLOCK_BYTES {
        let mut hashed = sha512(key);
        key_block[..64].copy_from_slice(&hashed);
        zeroize_bytes(&mut hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; Sha512::BLOCK_BYTES];
    let mut opad = [0x5cu8; Sha512::BLOCK_BYTES];
    for i in 0..Sha512::BLOCK_BYTES {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha512::new();
    inner.update(&ipad);
    inner.update(data);
    let mut inner_digest = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    let out = outer.finalize();

    zeroize_bytes(&mut key_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner_digest);
    out
}

#[cfg(test)]
mod sha512_tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn fips_180_4_sha512_vectors() {
        assert_eq!(
            hex(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        // FIPS 180-4 896-bit (two-block) vector.
        let msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                    ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            hex(&sha512(msg)),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
        // Streaming chunked update matches one-shot.
        let mut h = Sha512::new();
        h.update(&msg[..13]);
        h.update(&msg[13..77]);
        h.update(&msg[77..]);
        assert_eq!(h.finalize(), sha512(msg));
    }

    #[test]
    fn rfc4231_hmac_sha512_vectors() {
        // Test Case 2.
        assert_eq!(
            hex(&hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
        // Test Case 6 (key > 128-byte block size: 131 bytes of 0xaa).
        assert_eq!(
            hex(&hmac_sha512(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
             6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        );
    }
}
