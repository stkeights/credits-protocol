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

//! RAID-6 `GF(2^8)` ECC math and `XCRSCRB1` / `XCRSCRB2` WAL parity sidecar codecs.

use alloc::vec::Vec;

use xcr_crypto::{domain_hash, sha256};

use super::DiskFormatError;
use super::wal_frame::wal_is_intact_xcrwal;

// ============================================================================================== //
// 3. RAID-6 `GF(2^8)` ECC Math & Parity Sidecar Codec (`XCRSCRB1` / `XCRSCRB2`)
// ============================================================================================== //

/// V1 WAL RAID-6 parity sidecar magic (20-byte header without full-file WAL digest).
pub const SCRUB_MAGIC: [u8; 8] = *b"XCRSCRB1";
/// V2 WAL RAID-6 parity sidecar magic (52-byte header with `u32` stripe_groups + 32-byte digest).
pub const SCRUB_MAGIC_V2: [u8; 8] = *b"XCRSCRB2";
/// V3 WAL RAID-6 parity sidecar magic (56-byte header with `u64` `stripe_groups` supporting
/// `> 256 TiB` WALs up to exabytes + 32-byte full-file SHA-256 WAL digest, `S3-01`).
pub const SCRUB_MAGIC_V3: [u8; 8] = *b"XCRSCRB3";
/// Fixed sector size (`4 KiB`) protected by RAID-6 `P + Q` parity.
pub const SCRUB_SECTOR_BYTES: usize = 4_096;
/// Maximum number of `4 KiB` data sectors per RAID-6 stripe group (`64 KiB` per stripe).
pub const SCRUB_STRIPE_SECTORS: usize = 16;
/// Domain-separation tag authenticating `.parity` sidecars.
pub const WAL_SCRUB_MAC_DOMAIN: &str = "XCR.STORAGE.WAL_SCRUB_MAC.V1";
/// Reduction byte of the RAID-6 `GF(2^8)` primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
pub const RAID6_GF_POLY: u8 = 0x1d;

/// Constant-time multiplication in `GF(2^8)` modulo `0x11D` (`x^8 + x^4 + x^3 + x^2 + 1`).
#[inline]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = (b & 1).wrapping_neg();
        p ^= a & mask;
        let hi = a & 0x80;
        a <<= 1;
        let red = (hi >> 7).wrapping_neg();
        a ^= RAID6_GF_POLY & red;
        b >>= 1;
        i += 1;
    }
    p
}

/// Computes `2^exp` in `GF(2^8)` modulo `0x11D` (the RAID-6 `Q`-syndrome weight for sector `exp`).
#[inline]
pub const fn gf256_pow2(exp: usize) -> u8 {
    let mut acc = 1u8;
    let mut i = 0;
    while i < exp {
        acc = gf256_mul(acc, 2);
        i += 1;
    }
    acc
}

/// Multiplicative inverse in `GF(2^8)` modulo `0x11D` via `base^254` (`0` maps to `0`).
#[inline]
pub const fn gf256_inv(mut base: u8) -> u8 {
    let mut exp = 254u8;
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf256_mul(acc, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    acc
}

/// Computes RAID-6 `P` (XOR) and `Q` (`2^i`-weighted `GF(2^8)`) `4 KiB` parity blocks for a
/// stripe of up to [`SCRUB_STRIPE_SECTORS`] data sectors.
pub fn compute_raid6_stripe_pq(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
) -> ([u8; SCRUB_SECTOR_BYTES], [u8; SCRUB_SECTOR_BYTES]) {
    let mut p = [0u8; SCRUB_SECTOR_BYTES];
    let mut q = [0u8; SCRUB_SECTOR_BYTES];
    for (idx, sec) in sectors.iter().enumerate() {
        let coeff = gf256_pow2(idx);
        for b in 0..SCRUB_SECTOR_BYTES {
            p[b] ^= sec[b];
            q[b] ^= gf256_mul(coeff, sec[b]);
        }
    }
    (p, q)
}

/// Recovers a single erased sector `bad_idx` from the remaining stripe sectors and `P` parity.
pub fn heal_raid6_stripe_single_p(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
    p_blk: &[u8; SCRUB_SECTOR_BYTES],
    bad_idx: usize,
) -> [u8; SCRUB_SECTOR_BYTES] {
    let mut rec = *p_blk;
    for (idx, sec) in sectors.iter().enumerate() {
        if idx != bad_idx {
            for b in 0..SCRUB_SECTOR_BYTES {
                rec[b] ^= sec[b];
            }
        }
    }
    rec
}

/// Recovers a single erased sector `bad_idx` from the remaining stripe sectors and `Q` parity
/// (used when `P` itself suffered bit-rot).
pub fn heal_raid6_stripe_single_q(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
    q_blk: &[u8; SCRUB_SECTOR_BYTES],
    bad_idx: usize,
) -> [u8; SCRUB_SECTOR_BYTES] {
    let inv_gi = gf256_inv(gf256_pow2(bad_idx));
    let mut rec = [0u8; SCRUB_SECTOR_BYTES];
    for b in 0..SCRUB_SECTOR_BYTES {
        let mut q_rem = q_blk[b];
        for (idx, sec) in sectors.iter().enumerate() {
            if idx != bad_idx {
                q_rem ^= gf256_mul(gf256_pow2(idx), sec[b]);
            }
        }
        rec[b] = gf256_mul(q_rem, inv_gi);
    }
    rec
}

/// Recovers two simultaneously erased sectors `(bad_i, bad_j)` (`bad_i != bad_j`) by solving the
/// `2x2` linear system over `GF(2^8)`:
/// `D_i ^ D_j = S_p` and `g^i * D_i ^ g^j * D_j = S_q` => `(g^i ^ g^j) * D_i = S_q ^ (g^j * S_p)`.
pub fn heal_raid6_stripe_dual(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
    p_blk: &[u8; SCRUB_SECTOR_BYTES],
    q_blk: &[u8; SCRUB_SECTOR_BYTES],
    bad_i: usize,
    bad_j: usize,
) -> ([u8; SCRUB_SECTOR_BYTES], [u8; SCRUB_SECTOR_BYTES]) {
    let gi = gf256_pow2(bad_i);
    let gj = gf256_pow2(bad_j);
    let inv_denom = gf256_inv(gi ^ gj);
    let mut rec_i = [0u8; SCRUB_SECTOR_BYTES];
    let mut rec_j = [0u8; SCRUB_SECTOR_BYTES];
    for b in 0..SCRUB_SECTOR_BYTES {
        let mut sp = p_blk[b];
        let mut sq = q_blk[b];
        for (idx, sec) in sectors.iter().enumerate() {
            if idx != bad_i && idx != bad_j {
                sp ^= sec[b];
                sq ^= gf256_mul(gf256_pow2(idx), sec[b]);
            }
        }
        let di = gf256_mul(sq ^ gf256_mul(gj, sp), inv_denom);
        let dj = sp ^ di;
        rec_i[b] = di;
        rec_j[b] = dj;
    }
    (rec_i, rec_j)
}

/// Parsed header of a verified `XCRSCRB1`, `XCRSCRB2`, or `XCRSCRB3` (`u64` `stripe_groups`)
/// parity sidecar (`S3-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalParityHeader {
    pub is_v2: bool,
    pub is_v3: bool,
    pub wal_len: u64,
    pub stripe_groups: u64,
    pub wal_digest: Option<[u8; 32]>,
    pub stripes_offset: usize,
    pub body_end: usize,
}

/// Verifies the trailing `XCR.STORAGE.WAL_SCRUB_MAC.V1` authenticator and parses the header of a
/// V1 (`XCRSCRB1`), V2 (`XCRSCRB2`), or V3 (`XCRSCRB3`, `u64` `stripe_groups`) WAL parity sidecar.
pub fn parse_wal_parity_header(parity_bytes: &[u8]) -> Result<WalParityHeader, DiskFormatError> {
    let is_v3 = parity_bytes.len() >= 56 + 32 && parity_bytes[..8] == SCRUB_MAGIC_V3;
    let is_v2 = parity_bytes.len() >= 52 + 32 && parity_bytes[..8] == SCRUB_MAGIC_V2;
    let is_v1 = parity_bytes.len() >= 20 + 32 && parity_bytes[..8] == SCRUB_MAGIC;
    if !is_v3 && !is_v2 && !is_v1 {
        return Err(DiskFormatError::InvalidData(
            "corrupt WAL parity sidecar header",
        ));
    }
    let body_end = parity_bytes.len() - 32;
    let expected_checksum = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[&parity_bytes[..body_end]]);
    if expected_checksum.as_bytes() != &parity_bytes[body_end..] {
        return Err(DiskFormatError::InvalidData(
            "WAL parity sidecar failed SHA-256 authentication",
        ));
    }
    let wal_len = u64::from_le_bytes([
        parity_bytes[8],
        parity_bytes[9],
        parity_bytes[10],
        parity_bytes[11],
        parity_bytes[12],
        parity_bytes[13],
        parity_bytes[14],
        parity_bytes[15],
    ]);
    let (stripe_groups, wal_digest, stripes_offset) = if is_v3 {
        let groups = u64::from_le_bytes([
            parity_bytes[16],
            parity_bytes[17],
            parity_bytes[18],
            parity_bytes[19],
            parity_bytes[20],
            parity_bytes[21],
            parity_bytes[22],
            parity_bytes[23],
        ]);
        let mut d = [0u8; 32];
        d.copy_from_slice(&parity_bytes[24..56]);
        (groups, Some(d), 56)
    } else if is_v2 {
        let groups = u64::from(u32::from_le_bytes([
            parity_bytes[16],
            parity_bytes[17],
            parity_bytes[18],
            parity_bytes[19],
        ]));
        let mut d = [0u8; 32];
        d.copy_from_slice(&parity_bytes[20..52]);
        (groups, Some(d), 52)
    } else {
        let groups = u64::from(u32::from_le_bytes([
            parity_bytes[16],
            parity_bytes[17],
            parity_bytes[18],
            parity_bytes[19],
        ]));
        (groups, None, 20)
    };
    Ok(WalParityHeader {
        is_v2,
        is_v3,
        wal_len,
        stripe_groups,
        wal_digest,
        stripes_offset,
        body_end,
    })
}

/// Encodes the 56-byte `XCRSCRB3` parity sidecar header carrying a `u64` `stripe_groups` count
/// (`S3-01`), supporting WAL sizes above `256 TiB`.
#[inline]
#[must_use]
pub fn encode_wal_parity_header_v3(
    wal_len: u64,
    stripe_groups: u64,
    wal_digest: [u8; 32],
) -> [u8; 56] {
    let mut hdr = [0u8; 56];
    hdr[0..8].copy_from_slice(&SCRUB_MAGIC_V3);
    hdr[8..16].copy_from_slice(&wal_len.to_le_bytes());
    hdr[16..24].copy_from_slice(&stripe_groups.to_le_bytes());
    hdr[24..56].copy_from_slice(&wal_digest);
    hdr
}

fn encode_wal_parity_stripes(
    wal_raw: &[u8],
    total_sectors: usize,
    stripe_groups: usize,
    out: &mut Vec<u8>,
) {
    for g in 0..stripe_groups {
        let start_sec = g * SCRUB_STRIPE_SECTORS;
        let count = (total_sectors - start_sec).min(SCRUB_STRIPE_SECTORS);
        let mut secs = Vec::with_capacity(count);
        out.push(count as u8);
        for s in 0..count {
            let byte_off = (start_sec + s) * SCRUB_SECTOR_BYTES;
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(wal_raw.len());
            let mut block = [0u8; SCRUB_SECTOR_BYTES];
            block[..end_off - byte_off].copy_from_slice(&wal_raw[byte_off..end_off]);
            out.extend_from_slice(&sha256(&block));
            secs.push(block);
        }
        let (p, q) = compute_raid6_stripe_pq(&secs);
        out.extend_from_slice(&sha256(&p));
        out.extend_from_slice(&sha256(&q));
        out.extend_from_slice(&p);
        out.extend_from_slice(&q);
    }
    let tag = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[out.as_slice()]);
    out.extend_from_slice(tag.as_bytes());
}

/// Encodes a complete authenticated `XCRSCRB2` (auto-upgrading to `XCRSCRB3` above `u32::MAX`
/// stripe groups) RAID-6 parity sidecar covering all bytes of `wal_raw` (`S3-01`).
pub fn encode_wal_parity_sidecar(wal_raw: &[u8]) -> Vec<u8> {
    let total_sectors = wal_raw.len().div_ceil(SCRUB_SECTOR_BYTES);
    let stripe_groups = total_sectors.div_ceil(SCRUB_STRIPE_SECTORS);
    if u32::try_from(stripe_groups).is_err() {
        return encode_wal_parity_sidecar_v3(wal_raw);
    }
    let total_len = wal_raw.len() as u64;
    let wal_digest = sha256(wal_raw);
    let mut out = Vec::with_capacity(
        64 + stripe_groups * (1 + SCRUB_STRIPE_SECTORS * 32 + 2 * SCRUB_SECTOR_BYTES + 64),
    );
    out.extend_from_slice(&SCRUB_MAGIC_V2);
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&(stripe_groups as u32).to_le_bytes());
    out.extend_from_slice(&wal_digest);
    encode_wal_parity_stripes(wal_raw, total_sectors, stripe_groups, &mut out);
    out
}

/// Encodes a complete authenticated `XCRSCRB3` (`u64` `stripe_groups`) RAID-6 parity sidecar
/// covering all bytes of `wal_raw` (`S3-01`).
pub fn encode_wal_parity_sidecar_v3(wal_raw: &[u8]) -> Vec<u8> {
    let total_len = wal_raw.len() as u64;
    let wal_digest = sha256(wal_raw);
    let total_sectors = wal_raw.len().div_ceil(SCRUB_SECTOR_BYTES);
    let stripe_groups = total_sectors.div_ceil(SCRUB_STRIPE_SECTORS);
    let mut out = Vec::with_capacity(
        68 + stripe_groups * (1 + SCRUB_STRIPE_SECTORS * 32 + 2 * SCRUB_SECTOR_BYTES + 64),
    );
    out.extend_from_slice(&encode_wal_parity_header_v3(
        total_len,
        stripe_groups as u64,
        wal_digest,
    ));
    encode_wal_parity_stripes(wal_raw, total_sectors, stripe_groups, &mut out);
    out
}

/// Pure in-memory RAID-6 WAL scrub and heal (`XCRSCRB1` / `XCRSCRB2`).
///
/// Verifies `parity_bytes`, heals up to 2 corrupted `4 KiB` sectors per 16-sector (`64 KiB`)
/// stripe group, verifies every healed sector digest and the full-file V2 digest, and commits the
/// healed bytes back into `wal_raw` atomically only if the entire scrub succeeds.
///
/// Returns the number of healed `4 KiB` sectors (`0` if `wal_raw` is already healthy, longer/
/// shorter than the parity snapshot, or already a 100% intact `XCRWAL02` log per `NODE-05`).
pub fn verify_and_heal_wal_bytes(
    wal_raw: &mut [u8],
    parity_bytes: &[u8],
) -> Result<usize, DiskFormatError> {
    let header = parse_wal_parity_header(parity_bytes)?;
    let Ok(expected_wal_len) = usize::try_from(header.wal_len) else {
        return Ok(0);
    };
    if wal_raw.len() != expected_wal_len {
        return Ok(0);
    }

    let expected_groups = wal_raw
        .len()
        .div_ceil(SCRUB_SECTOR_BYTES)
        .div_ceil(SCRUB_STRIPE_SECTORS);
    if header.stripe_groups != expected_groups as u64 {
        return Err(DiskFormatError::InvalidData(
            "WAL parity sidecar stripe group count mismatch",
        ));
    }

    if let Some(expected_digest) = header.wal_digest {
        if sha256(wal_raw) == expected_digest {
            return Ok(0);
        }
        if wal_is_intact_xcrwal(wal_raw) {
            return Ok(0);
        }
    } else if wal_is_intact_xcrwal(wal_raw) {
        return Ok(0);
    }

    let mut pos = header.stripes_offset;
    let body_end = header.body_end;
    let mut healed_total = 0usize;
    let mut staged: Option<Vec<u8>> = None;

    for g in 0..expected_groups {
        if pos >= body_end {
            return Err(DiskFormatError::InvalidData("truncated parity sidecar"));
        }
        let count = parity_bytes[pos] as usize;
        pos += 1;
        if count == 0 || count > SCRUB_STRIPE_SECTORS {
            return Err(DiskFormatError::InvalidData("invalid stripe sector count"));
        }
        let needed = count * 32 + 64 + 2 * SCRUB_SECTOR_BYTES;
        if pos + needed > body_end {
            return Err(DiskFormatError::InvalidData(
                "truncated stripe parity entry",
            ));
        }

        let mut sec_hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let mut h = [0u8; 32];
            h.copy_from_slice(&parity_bytes[pos..pos + 32]);
            pos += 32;
            sec_hashes.push(h);
        }
        let mut p_hash = [0u8; 32];
        p_hash.copy_from_slice(&parity_bytes[pos..pos + 32]);
        pos += 32;
        let mut q_hash = [0u8; 32];
        q_hash.copy_from_slice(&parity_bytes[pos..pos + 32]);
        pos += 32;

        let mut p_blk = [0u8; SCRUB_SECTOR_BYTES];
        p_blk.copy_from_slice(&parity_bytes[pos..pos + SCRUB_SECTOR_BYTES]);
        pos += SCRUB_SECTOR_BYTES;
        let mut q_blk = [0u8; SCRUB_SECTOR_BYTES];
        q_blk.copy_from_slice(&parity_bytes[pos..pos + SCRUB_SECTOR_BYTES]);
        pos += SCRUB_SECTOR_BYTES;

        let p_ok = sha256(&p_blk) == p_hash;
        let q_ok = sha256(&q_blk) == q_hash;

        let start_sec = g * SCRUB_STRIPE_SECTORS;
        let expected_count =
            (wal_raw.len().div_ceil(SCRUB_SECTOR_BYTES) - start_sec).min(SCRUB_STRIPE_SECTORS);
        if count != expected_count {
            return Err(DiskFormatError::InvalidData(
                "stripe sector count disagrees with WAL length",
            ));
        }

        let source: &[u8] = staged.as_deref().unwrap_or(wal_raw);
        let mut secs = Vec::with_capacity(count);
        let mut bad_indices = Vec::new();
        for (s, expected_h) in sec_hashes.iter().enumerate() {
            let byte_off = (start_sec + s) * SCRUB_SECTOR_BYTES;
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(source.len());
            let mut blk = [0u8; SCRUB_SECTOR_BYTES];
            blk[..end_off - byte_off].copy_from_slice(&source[byte_off..end_off]);
            if &sha256(&blk) != expected_h {
                bad_indices.push(s);
            }
            secs.push(blk);
        }

        if bad_indices.is_empty() {
            continue;
        }
        if bad_indices.len() == 1 && p_ok {
            let i = bad_indices[0];
            let rec = heal_raid6_stripe_single_p(&secs, &p_blk, i);
            if sha256(&rec) != sec_hashes[i] {
                return Err(DiskFormatError::InvalidData("RAID-6 P heal failed SHA-256"));
            }
            secs[i] = rec;
            healed_total += 1;
        } else if bad_indices.len() == 1 && q_ok {
            let i = bad_indices[0];
            let rec = heal_raid6_stripe_single_q(&secs, &q_blk, i);
            if sha256(&rec) != sec_hashes[i] {
                return Err(DiskFormatError::InvalidData("RAID-6 Q heal failed SHA-256"));
            }
            secs[i] = rec;
            healed_total += 1;
        } else if bad_indices.len() == 2 && p_ok && q_ok {
            let (i, j) = (bad_indices[0], bad_indices[1]);
            let (rec_i, rec_j) = heal_raid6_stripe_dual(&secs, &p_blk, &q_blk, i, j);
            if sha256(&rec_i) != sec_hashes[i] || sha256(&rec_j) != sec_hashes[j] {
                return Err(DiskFormatError::InvalidData(
                    "RAID-6 dual-sector heal failed SHA-256",
                ));
            }
            secs[i] = rec_i;
            secs[j] = rec_j;
            healed_total += 2;
        } else {
            return Err(DiskFormatError::InvalidData(
                "WAL bit-rot exceeds 2 sectors per 64 KiB stripe group",
            ));
        }

        let buf = staged.get_or_insert_with(|| wal_raw.to_vec());
        for &s in &bad_indices {
            let byte_off = (start_sec + s) * SCRUB_SECTOR_BYTES;
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(buf.len());
            buf[byte_off..end_off].copy_from_slice(&secs[s][..end_off - byte_off]);
        }
    }

    if pos != body_end {
        return Err(DiskFormatError::InvalidData(
            "WAL parity sidecar contains unexpected trailing bytes",
        ));
    }

    if healed_total > 0
        && let Some(healed_buf) = staged
    {
        if let Some(expected_digest) = header.wal_digest
            && sha256(&healed_buf) != expected_digest
        {
            return Err(DiskFormatError::InvalidData(
                "healed WAL failed full-file digest check",
            ));
        }
        wal_raw.copy_from_slice(&healed_buf);
    }
    Ok(healed_total)
}

// ============================================================================================== //
