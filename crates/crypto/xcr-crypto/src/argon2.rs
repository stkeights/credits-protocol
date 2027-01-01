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

//! Argon2 (RFC 9106, version `0x13`), in safe Rust: the memory-hard password hash behind wallet
//! keystores and cash-link PINs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Off-chain password KDF for wallet keystores and cash-link PINs
//!   (no L1 consensus fork), but altering outputs breaks decryption of existing encrypted keystores.
//!
//! Argon2id is the variant to use ([`argon2id`]); Argon2d and Argon2i are here only so the
//! implementation can be checked against all three RFC 9106 §5 test vectors. Lanes are filled one
//! after another on the calling thread, so `p` changes the result but not the wall-clock time.
//!
//! Why Argon2id and not a home-made scratchpad: every block of `m` KiB is written in full with
//! BLAKE2b-based compression and read back `t` times along a data-dependent path, so an attacker
//! cannot trade memory for time (or checkpoint a cheap generator, as with the earlier
//! `XCRENC03` mixer) without paying the RFC's proven penalty.

use crate::blake2b::{Blake2b, try_blake2b_into};
use alloc::vec::Vec;

/// Argon2 version implemented (RFC 9106 §3.1: `0x13`).
pub const ARGON2_VERSION: u32 = 0x13;
/// Defensive upper bound on `m_kib` (`2 GiB = 2 * 1024 * 1024 KiB`), preventing OOM process aborts
/// on untrusted keystore or envelope headers.
pub const MAX_ARGON2_MEMORY_KIB: u32 = 2 * 1024 * 1024;
/// Defensive upper bound on time cost `t` (`256` passes).
pub const MAX_ARGON2_PASSES: u32 = 256;
/// Defensive upper bound on parallelism `p` (`64` lanes).
pub const MAX_ARGON2_LANES: u32 = 64;
/// Words in one 1 KiB block.
const QWORDS: usize = 128;
/// Slices per pass (`SL` in RFC 9106).
const SYNC_POINTS: u32 = 4;
/// Pseudo-random addresses per address block (Argon2i/Argon2id).
const ADDRESSES_IN_BLOCK: usize = 128;

type Block = [u64; QWORDS];

/// Which Argon2 variant (RFC 9106 §3.1 type `y`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Argon2Variant {
    /// Data-dependent addressing throughout (`y = 0`). Test vectors only.
    D = 0,
    /// Data-independent addressing throughout (`y = 1`). Test vectors only.
    I = 1,
    /// Independent for the first half of the first pass, dependent after (`y = 2`). Use this.
    Id = 2,
}

const _: () = {
    assert!(core::mem::size_of::<Argon2Variant>() == 1);
};

/// Cost parameters: memory in KiB (`m`), passes (`t`) and lanes (`p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// Why Argon2 refused its inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Argon2Error {
    /// `p` is 0 or above [`MAX_ARGON2_LANES`].
    Lanes,
    /// `t` is 0 or above [`MAX_ARGON2_PASSES`].
    Passes,
    /// `m` is below `8 * p` KiB or above [`MAX_ARGON2_MEMORY_KIB`].
    Memory,
    /// The salt is shorter than 8 bytes.
    SaltTooShort,
    /// The tag is shorter than 4 bytes.
    OutputTooShort,
    /// Internal BLAKE2b output length rejected during `H0` / `H'` hashing.
    InvalidOutputLen,
}

impl core::fmt::Display for Argon2Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Lanes => "Argon2 lanes must be 1..=64",
            Self::Passes => "Argon2 passes must be 1..=256",
            Self::Memory => "Argon2 memory must be at least 8 KiB per lane and at most 2 GiB",
            Self::SaltTooShort => "Argon2 salt must be at least 8 bytes",
            Self::OutputTooShort => "Argon2 tag must be at least 4 bytes",
            Self::InvalidOutputLen => "Argon2 BLAKE2b output length is invalid",
        })
    }
}

impl Argon2Params {
    /// Checks RFC 9106 §3.1 minimums and defensive upper caps (`m_kib <= 2 GiB`, `t <= 256`, `p <= 64`).
    pub fn validate(&self) -> Result<(), Argon2Error> {
        if self.p == 0 || self.p > MAX_ARGON2_LANES {
            return Err(Argon2Error::Lanes);
        }
        if self.t == 0 || self.t > MAX_ARGON2_PASSES {
            return Err(Argon2Error::Passes);
        }
        let min_m = u64::from(self.p)
            .checked_mul(8)
            .ok_or(Argon2Error::Memory)?;
        if u64::from(self.m_kib) < min_m || self.m_kib > MAX_ARGON2_MEMORY_KIB {
            return Err(Argon2Error::Memory);
        }
        Ok(())
    }
}

/// `H'` (RFC 9106 §3.3): BLAKE2b stretched to any output length (`out.len() >= 4`).
fn h_prime(out: &mut [u8], input: &[&[u8]]) -> Result<(), Argon2Error> {
    if out.len() < 4 || u32::try_from(out.len()).is_err() {
        return Err(Argon2Error::InvalidOutputLen);
    }
    let len = (out.len() as u32).to_le_bytes();
    if out.len() <= 64 {
        let mut h = Blake2b::try_new(out.len()).map_err(|_| Argon2Error::InvalidOutputLen)?;
        h.update(&len);
        for p in input {
            h.update(p);
        }
        h.try_finalize_into(out)
            .map_err(|_| Argon2Error::InvalidOutputLen)?;
        return Ok(());
    }
    let r = out.len().div_ceil(32) - 2;
    let mut v = [0u8; 64];
    let mut prev = [0u8; 64];
    let res = (|| -> Result<(), Argon2Error> {
        let mut h = Blake2b::try_new(64).map_err(|_| Argon2Error::InvalidOutputLen)?;
        h.update(&len);
        for p in input {
            h.update(p);
        }
        h.try_finalize_into(&mut v)
            .map_err(|_| Argon2Error::InvalidOutputLen)?;
        out[..32].copy_from_slice(&v[..32]);
        for i in 1..r {
            prev.copy_from_slice(&v);
            try_blake2b_into(&[&prev], &mut v).map_err(|_| Argon2Error::InvalidOutputLen)?;
            out[i * 32..i * 32 + 32].copy_from_slice(&v[..32]);
        }
        let tail = out.len() - 32 * r;
        prev.copy_from_slice(&v);
        try_blake2b_into(&[&prev], &mut out[32 * r..32 * r + tail])
            .map_err(|_| Argon2Error::InvalidOutputLen)?;
        Ok(())
    })();
    crate::zeroize_bytes(&mut prev);
    crate::zeroize_bytes(&mut v);
    res
}

#[inline(always)]
fn bla_mka(x: u64, y: u64) -> u64 {
    let m = 0xffff_ffffu64;
    x.wrapping_add(y)
        .wrapping_add(2u64.wrapping_mul((x & m).wrapping_mul(y & m)))
}

#[inline(always)]
fn gb(v: &mut Block, a: usize, b: usize, c: usize, d: usize) {
    v[a] = bla_mka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = bla_mka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = bla_mka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = bla_mka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The permutation `P` on sixteen words given by their indices.
#[inline(always)]
fn round(v: &mut Block, i: [usize; 16]) {
    gb(v, i[0], i[4], i[8], i[12]);
    gb(v, i[1], i[5], i[9], i[13]);
    gb(v, i[2], i[6], i[10], i[14]);
    gb(v, i[3], i[7], i[11], i[15]);
    gb(v, i[0], i[5], i[10], i[15]);
    gb(v, i[1], i[6], i[11], i[12]);
    gb(v, i[2], i[7], i[8], i[13]);
    gb(v, i[3], i[4], i[9], i[14]);
}

/// Compression `G` (RFC 9106 §3.5). Writes `G(x, y)` into `out`, or `out ^ G(x, y)` when `xor`.
fn fill_block(x: &Block, y: &Block, out: &mut Block, xor: bool) {
    let mut r = [0u64; QWORDS];
    for k in 0..QWORDS {
        r[k] = x[k] ^ y[k];
    }
    let mut tmp = r;
    if xor {
        for k in 0..QWORDS {
            tmp[k] ^= out[k];
        }
    }
    // Rows: eight 16-word rows.
    for i in 0..8 {
        let b = 16 * i;
        round(&mut r, core::array::from_fn(|k| b + k));
    }
    // Columns: words 2i, 2i+1, 2i+16, 2i+17, ... 2i+112, 2i+113.
    for i in 0..8 {
        let b = 2 * i;
        round(&mut r, core::array::from_fn(|k| b + (k / 2) * 16 + (k % 2)));
    }
    for k in 0..QWORDS {
        out[k] = tmp[k] ^ r[k];
    }
    crate::zeroize_slice(&mut r);
    crate::zeroize_slice(&mut tmp);
}

fn block_from_bytes(bytes: &[u8; 1024]) -> Block {
    let (chunks, _) = bytes.as_chunks::<8>();
    core::array::from_fn(|k| u64::from_le_bytes(chunks[k]))
}

struct Instance {
    memory: Vec<Block>,
    lanes: u32,
    lane_length: u32,
    segment_length: u32,
    passes: u32,
    variant: Argon2Variant,
}

impl Instance {
    fn index_alpha(&self, pass: u32, slice: u32, index: u32, pseudo: u32, same_lane: bool) -> u32 {
        let seg = self.segment_length;
        let area: u32 = if pass == 0 {
            if slice == 0 {
                index - 1
            } else if same_lane {
                slice * seg + index - 1
            } else if index == 0 {
                slice * seg - 1
            } else {
                slice * seg
            }
        } else if same_lane {
            self.lane_length - seg + index - 1
        } else if index == 0 {
            self.lane_length - seg - 1
        } else {
            self.lane_length - seg
        };
        let mut rel = u64::from(pseudo);
        rel = (rel * rel) >> 32;
        let rel = u64::from(area) - 1 - ((u64::from(area) * rel) >> 32);
        let start = if pass != 0 && slice != SYNC_POINTS - 1 {
            (slice + 1) * seg
        } else {
            0
        };
        ((u64::from(start) + rel) % u64::from(self.lane_length)) as u32
    }

    fn fill_segment(&mut self, pass: u32, lane: u32, slice: u32) {
        let independent = match self.variant {
            Argon2Variant::I => true,
            Argon2Variant::D => false,
            Argon2Variant::Id => pass == 0 && slice < SYNC_POINTS / 2,
        };
        let zero: Block = [0; QWORDS];
        let mut input: Block = [0; QWORDS];
        let mut address: Block = [0; QWORDS];
        if independent {
            input[0] = u64::from(pass);
            input[1] = u64::from(lane);
            input[2] = u64::from(slice);
            input[3] = self.memory.len() as u64;
            input[4] = u64::from(self.passes);
            input[5] = self.variant as u64;
        }
        let next_addresses = |input: &mut Block, address: &mut Block| {
            input[6] += 1;
            let mut tmp = [0u64; QWORDS];
            fill_block(&zero, input, &mut tmp, false);
            fill_block(&zero, &tmp, address, false);
            crate::zeroize_slice(&mut tmp);
        };
        let mut start = 0u32;
        if pass == 0 && slice == 0 {
            start = 2;
            if independent {
                next_addresses(&mut input, &mut address);
            }
        }
        let lane_len = self.lane_length as usize;
        let lane_base = lane as usize * lane_len;
        for i in start..self.segment_length {
            // Column of this block in its lane; the previous block wraps to the lane's last.
            let col = (slice * self.segment_length + i) as usize;
            let curr = lane_base + col;
            let prev = lane_base + (col + lane_len - 1) % lane_len;
            let pseudo = if independent {
                if (i as usize).is_multiple_of(ADDRESSES_IN_BLOCK) {
                    next_addresses(&mut input, &mut address);
                }
                address[i as usize % ADDRESSES_IN_BLOCK]
            } else {
                self.memory[prev][0]
            };
            let ref_lane = if pass == 0 && slice == 0 {
                lane
            } else {
                ((pseudo >> 32) % u64::from(self.lanes)) as u32
            };
            let ref_index = self.index_alpha(pass, slice, i, pseudo as u32, ref_lane == lane);
            let r = ref_lane as usize * lane_len + ref_index as usize;
            let mut prev_block = self.memory[prev];
            let mut ref_block = self.memory[r];
            fill_block(&prev_block, &ref_block, &mut self.memory[curr], pass != 0);
            crate::zeroize_slice(&mut prev_block);
            crate::zeroize_slice(&mut ref_block);
        }
        crate::zeroize_slice(&mut input);
        crate::zeroize_slice(&mut address);
    }
}

/// Argon2 of `password` with `salt`, optional `secret` (`K`) and associated data (`X`), filling
/// `out` (the tag, at least 4 bytes). The memory is wiped before returning.
pub fn argon2(
    variant: Argon2Variant,
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<(), Argon2Error> {
    params.validate()?;
    if salt.len() < 8 {
        return Err(Argon2Error::SaltTooShort);
    }
    if out.len() < 4 || u32::try_from(out.len()).is_err() {
        return Err(Argon2Error::OutputTooShort);
    }
    if u32::try_from(password.len()).is_err()
        || u32::try_from(salt.len()).is_err()
        || u32::try_from(secret.len()).is_err()
        || u32::try_from(ad.len()).is_err()
    {
        return Err(Argon2Error::Memory);
    }
    let lanes = params.p;
    let lanes_sync = lanes.checked_mul(SYNC_POINTS).ok_or(Argon2Error::Lanes)?;
    let segment_length = params.m_kib / lanes_sync;
    if segment_length < 2 {
        return Err(Argon2Error::Memory);
    }
    let lane_length = segment_length
        .checked_mul(SYNC_POINTS)
        .ok_or(Argon2Error::Memory)?;
    let blocks_u32 = lane_length.checked_mul(lanes).ok_or(Argon2Error::Memory)?;
    let blocks = usize::try_from(blocks_u32).map_err(|_| Argon2Error::Memory)?;

    // Allocate memory before computing H0 so OOM never leaves sensitive H0 bytes unzeroized.
    let mut memory = Vec::new();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| Argon2Error::Memory)?;
    memory.resize(blocks, [0u64; QWORDS]);

    // H0 (RFC 9106 §3.2).
    let le = |x: usize| (x as u32).to_le_bytes();
    let mut h0 = [0u8; 72];
    if try_blake2b_into(
        &[
            &lanes.to_le_bytes(),
            &le(out.len()),
            &params.m_kib.to_le_bytes(),
            &params.t.to_le_bytes(),
            &ARGON2_VERSION.to_le_bytes(),
            &(variant as u32).to_le_bytes(),
            &le(password.len()),
            password,
            &le(salt.len()),
            salt,
            &le(secret.len()),
            secret,
            &le(ad.len()),
            ad,
        ],
        &mut h0[..64],
    )
    .is_err()
    {
        crate::zeroize_bytes(&mut h0);
        return Err(Argon2Error::InvalidOutputLen);
    }

    let mut inst = Instance {
        memory,
        lanes,
        lane_length,
        segment_length,
        passes: params.t,
        variant,
    };
    let mut bytes = [0u8; 1024];
    let mut init_err = None;
    'init: for l in 0..lanes {
        for j in 0..2u32 {
            if let Err(err) = h_prime(&mut bytes, &[&h0[..64], &j.to_le_bytes(), &l.to_le_bytes()])
            {
                init_err = Some(err);
                break 'init;
            }
            inst.memory[(l * lane_length + j) as usize] = block_from_bytes(&bytes);
        }
    }
    crate::zeroize_bytes(&mut h0);
    if let Some(err) = init_err {
        crate::zeroize_bytes(&mut bytes);
        for b in inst.memory.iter_mut() {
            crate::zeroize_slice(b);
        }
        return Err(err);
    }

    for pass in 0..params.t {
        for slice in 0..SYNC_POINTS {
            for lane in 0..lanes {
                inst.fill_segment(pass, lane, slice);
            }
        }
    }

    let mut c = inst.memory[(lane_length - 1) as usize];
    for l in 1..lanes {
        let last = &inst.memory[(l * lane_length + lane_length - 1) as usize];
        for k in 0..QWORDS {
            c[k] ^= last[k];
        }
    }
    for (k, w) in c.iter().enumerate() {
        bytes[k * 8..k * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let res = h_prime(out, &[&bytes]);
    crate::zeroize_bytes(&mut bytes);
    for b in inst.memory.iter_mut() {
        crate::zeroize_slice(b);
    }
    crate::zeroize_slice(&mut c);
    res
}

/// Argon2id (RFC 9106) of `password` and `salt` with no secret or associated data, `N` bytes long.
pub fn argon2id<const N: usize>(
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
) -> Result<[u8; N], Argon2Error> {
    let mut out = [0u8; N];
    argon2(
        Argon2Variant::Id,
        params,
        password,
        salt,
        &[],
        &[],
        &mut out,
    )?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// RFC 9106 §5: m = 32 KiB, t = 3, p = 4, P = 32 x 0x01, S = 16 x 0x02, K = 8 x 0x03,
    /// X = 12 x 0x04, 32-byte tag.
    fn rfc_vector(variant: Argon2Variant) -> String {
        let mut out = [0u8; 32];
        argon2(
            variant,
            Argon2Params {
                m_kib: 32,
                t: 3,
                p: 4,
            },
            &[1; 32],
            &[2; 16],
            &[3; 8],
            &[4; 12],
            &mut out,
        )
        .unwrap();
        hex(&out)
    }

    #[test]
    fn rfc9106_argon2d_vector() {
        assert_eq!(
            rfc_vector(Argon2Variant::D),
            "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"
        );
    }

    #[test]
    fn rfc9106_argon2i_vector() {
        assert_eq!(
            rfc_vector(Argon2Variant::I),
            "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"
        );
    }

    #[test]
    fn rfc9106_argon2id_vector() {
        assert_eq!(
            rfc_vector(Argon2Variant::Id),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn long_tags_use_the_variable_length_hash() {
        // A 100-byte tag exercises H' past 64 bytes; it must start differently from a 32-byte tag
        // (the length is hashed into H0) and be stable.
        let p = Argon2Params {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        let mut long = [0u8; 100];
        argon2(
            Argon2Variant::Id,
            p,
            b"pw",
            b"saltsalt",
            &[],
            &[],
            &mut long,
        )
        .unwrap();
        let short: [u8; 32] = argon2id(p, b"pw", b"saltsalt").unwrap();
        assert_ne!(&long[..32], &short[..]);
        let mut again = [0u8; 100];
        argon2(
            Argon2Variant::Id,
            p,
            b"pw",
            b"saltsalt",
            &[],
            &[],
            &mut again,
        )
        .unwrap();
        assert_eq!(long, again);
    }

    #[test]
    fn refuses_out_of_range_parameters() {
        let ok = Argon2Params {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        assert!(argon2id::<32>(ok, b"pw", b"12345678").is_ok());
        assert_eq!(
            argon2id::<32>(ok, b"pw", b"1234567").err(),
            Some(Argon2Error::SaltTooShort)
        );
        assert_eq!(
            argon2id::<32>(Argon2Params { t: 0, ..ok }, b"pw", b"12345678").err(),
            Some(Argon2Error::Passes)
        );
        assert_eq!(
            argon2id::<32>(Argon2Params { p: 0, ..ok }, b"pw", b"12345678").err(),
            Some(Argon2Error::Lanes)
        );
        assert_eq!(
            argon2id::<32>(
                Argon2Params {
                    m_kib: 15,
                    p: 2,
                    t: 1
                },
                b"pw",
                b"12345678"
            )
            .err(),
            Some(Argon2Error::Memory)
        );
        assert_eq!(
            argon2id::<3>(ok, b"pw", b"12345678").err(),
            Some(Argon2Error::OutputTooShort)
        );

        // Defensive upper bounds reject OOM/CPU-DoS parameters before allocating:
        assert_eq!(
            (Argon2Params {
                m_kib: MAX_ARGON2_MEMORY_KIB,
                t: MAX_ARGON2_PASSES,
                p: MAX_ARGON2_LANES,
            })
            .validate(),
            Ok(())
        );
        assert_eq!(
            (Argon2Params {
                m_kib: MAX_ARGON2_MEMORY_KIB + 1,
                ..ok
            })
            .validate(),
            Err(Argon2Error::Memory)
        );
        assert_eq!(
            (Argon2Params {
                m_kib: u32::MAX,
                ..ok
            })
            .validate(),
            Err(Argon2Error::Memory)
        );
        assert_eq!(
            (Argon2Params {
                t: MAX_ARGON2_PASSES + 1,
                ..ok
            })
            .validate(),
            Err(Argon2Error::Passes)
        );
        assert_eq!(
            (Argon2Params {
                p: MAX_ARGON2_LANES + 1,
                m_kib: 1024,
                t: 1,
            })
            .validate(),
            Err(Argon2Error::Lanes)
        );
    }

    #[test]
    fn h_prime_fails_closed_on_invalid_output_length() {
        let mut empty = [];
        assert_eq!(
            h_prime(&mut empty, &[b"abc"]),
            Err(Argon2Error::InvalidOutputLen)
        );
        let mut too_short = [0u8; 3];
        assert_eq!(
            h_prime(&mut too_short, &[b"abc"]),
            Err(Argon2Error::InvalidOutputLen)
        );
    }
}
