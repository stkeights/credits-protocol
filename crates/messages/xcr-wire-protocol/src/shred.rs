// Frozen. A change here breaks the network.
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

//! `S-03` / `[E-06]`: Pure-Rust systematic Reed-Solomon erasure coding over `GF(2^8)` (primitive
//! polynomial `0x11D`: `x^8 + x^4 + x^3 + x^2 + 1`) with per-shred **SHAKE256-256** Merkle
//! authentication (`domain_hash_shake256_256`) so 1D/2D Data Availability survives a Year-150
//! SHA-256 break.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Cauchy matrix construction, `GF(2^8)` polynomial (`0x11D`), SHAKE256
//!   Merkle domains (`XCR.SHRED.LEAF.SHAKE256.V2` / `XCR.SHRED.NODE.SHAKE256.V2`), and [`Shred`]
//!   wire layout must stay identical across peers for authenticated erasure-coded blob
//!   reconstruction.
//!
//! Splits a blob into `k` systematic data shreds and `m` Cauchy parity shreds (`k + m <= 255`)
//! bound to a canonical batch `merkle_root`. Every [`Shred`] carries its Merkle inclusion proof
//! and is verified against the expected `merkle_root` BEFORE being used in [`reconstruct`]; any
//! forged or corrupted shred is discarded so reconstruction still succeeds from any `k` valid
//! shreds.

use alloc::vec;
use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_crypto::{ct_eq_slice, domain_hash_shake256_256};

/// Primitive polynomial for `GF(2^8)`: `x^8 + x^4 + x^3 + x^2 + 1`.
const GF_POLY: u16 = 0x11D;

/// Maximum total shreds (`k + m`) supported by `GF(2^8)` Cauchy Reed-Solomon coding.
pub const MAX_TOTAL_SHREDS: usize = 255;

/// Canonical wire format version for [`Shred`] (`V2`: SHAKE256-256 Merkle commitments, `[E-06]`).
pub const SHRED_WIRE_VERSION: u8 = 2;

/// Cryptographic hash suite identifier for SHAKE256-256 shred & 2D DA commitments (`[E-06]`).
pub const SHRED_HASH_SUITE_SHAKE256: u8 = 0x02;

/// Domain-separation tag for shred Merkle tree leaves (`SHAKE256-256` via [`domain_hash_shake256_256`]).
pub const SHRED_LEAF_DOMAIN: &str = "XCR.SHRED.LEAF.SHAKE256.V2";

/// Domain-separation tag for shred Merkle tree internal nodes (`SHAKE256-256` via
/// [`domain_hash_shake256_256`]).
pub const SHRED_NODE_DOMAIN: &str = "XCR.SHRED.NODE.SHAKE256.V2";

/// Maximum Merkle proof depth (`ceil(log2(MAX_TOTAL_SHREDS)) = 8`).
pub const MAX_MERKLE_PROOF_DEPTH: usize = 8;

/// Hard decode bound on a single shred's payload bytes.
pub const MAX_SHRED_PAYLOAD_BYTES: usize = crate::MAX_FRAGMENTED_PACKET_BYTES;

/// Fixed wire header size before variable `merkle_proof` and `payload`:
/// `version(1) + index(1) + k(1) + m(1) + total_len(4) + merkle_root(32) + proof_len(1)`.
const SHRED_FIXED_HEADER_BYTES: usize = 1 + 1 + 1 + 1 + 4 + 32 + 1;

/// An authenticated Cauchy Reed-Solomon shred bound to its batch `merkle_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shred {
    /// Shred position in the batch (`0..k` systematic data, `k..k+m` Cauchy parity).
    pub index: u8,
    /// Number of systematic data shreds (`k >= 1`).
    pub k: u8,
    /// Number of Cauchy parity shreds (`k + m <= MAX_TOTAL_SHREDS`).
    pub m: u8,
    /// Original unpadded blob byte length.
    pub total_len: u32,
    /// Canonical SHA-256 Merkle root committing to all `k + m` shreds in the batch.
    pub merkle_root: [u8; 32],
    /// Canonical Merkle inclusion proof from this shred's leaf to `merkle_root`.
    pub merkle_proof: Vec<[u8; 32]>,
    /// Erasure-coded shard bytes (exact length `expected_shard_len(total_len, k)`).
    pub payload: Vec<u8>,
}

#[inline]
const fn expected_shard_len(total_len: usize, k: usize) -> usize {
    if total_len == 0 {
        0
    } else {
        total_len.div_ceil(k)
    }
}

#[inline]
const fn expected_merkle_depth(total: usize) -> usize {
    if total <= 1 {
        0
    } else {
        (total - 1).ilog2() as usize + 1
    }
}

/// Computes the domain-separated SHAKE256-256 leaf hash (`XCR.SHRED.LEAF.SHAKE256.V2`) binding
/// the shred's index, batch parameters `(k, m, total_len)`, and `payload`.
#[inline]
pub fn shred_leaf_hash(index: u8, k: u8, m: u8, total_len: u32, payload: &[u8]) -> [u8; 32] {
    domain_hash_shake256_256(
        SHRED_LEAF_DOMAIN,
        &[&[index], &[k], &[m], &total_len.to_le_bytes(), payload],
    )
    .0
}

/// Computes the domain-separated SHAKE256-256 internal node hash (`XCR.SHRED.NODE.SHAKE256.V2`).
#[inline]
pub fn shred_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256(SHRED_NODE_DOMAIN, &[left, right]).0
}

/// Builds all levels of the canonical binary SHA-256 Merkle tree over `leaves` (`!leaves.is_empty()`).
fn build_merkle_levels(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves];
    while let Some(cur) = levels.last() {
        if cur.len() <= 1 {
            break;
        }
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        for pair in cur.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(shred_node_hash(left, right));
        }
        levels.push(next);
    }
    levels
}

#[inline]
fn merkle_levels_root(levels: &[Vec<[u8; 32]>]) -> Option<[u8; 32]> {
    levels.last().and_then(|l| l.first().copied())
}

fn merkle_proof_for(levels: &[Vec<[u8; 32]>], leaf_index: usize) -> Vec<[u8; 32]> {
    let mut idx = leaf_index;
    let mut proof = Vec::with_capacity(levels.len().saturating_sub(1));
    for level in &levels[..levels.len() - 1] {
        let sib_idx = if idx.is_multiple_of(2) {
            (idx + 1).min(level.len() - 1)
        } else {
            idx - 1
        };
        proof.push(level[sib_idx]);
        idx /= 2;
    }
    proof
}

impl Shred {
    /// Exact canonical wire byte length of this shred.
    pub fn encoded_len(&self) -> usize {
        SHRED_FIXED_HEADER_BYTES
            .saturating_add(self.merkle_proof.len().saturating_mul(32))
            .saturating_add(4)
            .saturating_add(self.payload.len())
    }

    /// Fallible canonical wire encoder appending this shred into `out`, enforcing every
    /// [`Self::decode`] structural invariant (`1 <= k`, `k + m <= MAX_TOTAL_SHREDS`,
    /// `index < k + m`, `merkle_proof.len() == expected_merkle_depth(k + m) <= MAX_MERKLE_PROOF_DEPTH`,
    /// and `payload.len() == expected_shard_len(total_len, k) <= MAX_SHRED_PAYLOAD_BYTES`).
    /// Leaves `out` unchanged on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let k = usize::from(self.k);
        let m = usize::from(self.m);
        let total = k.checked_add(m).ok_or(WireError::LengthOverflow {
            len: usize::MAX,
            max: MAX_TOTAL_SHREDS,
        })?;
        if k == 0 {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if total > MAX_TOTAL_SHREDS {
            return Err(WireError::LengthOverflow {
                len: total,
                max: MAX_TOTAL_SHREDS,
            });
        }
        if usize::from(self.index) >= total {
            return Err(WireError::InvalidDiscriminant(self.index));
        }
        if self.merkle_proof.len() > MAX_MERKLE_PROOF_DEPTH {
            return Err(WireError::LengthOverflow {
                len: self.merkle_proof.len(),
                max: MAX_MERKLE_PROOF_DEPTH,
            });
        }
        let expected_depth = expected_merkle_depth(total);
        if self.merkle_proof.len() < expected_depth {
            return Err(WireError::LengthUnderflow {
                len: self.merkle_proof.len(),
                min: expected_depth,
            });
        }
        if self.merkle_proof.len() > expected_depth {
            return Err(WireError::LengthOverflow {
                len: self.merkle_proof.len(),
                max: expected_depth,
            });
        }
        if self.payload.len() > MAX_SHRED_PAYLOAD_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.payload.len(),
                max: MAX_SHRED_PAYLOAD_BYTES,
            });
        }
        let expected_payload_len = expected_shard_len(self.total_len as usize, k);
        if self.payload.len() < expected_payload_len {
            return Err(WireError::LengthUnderflow {
                len: self.payload.len(),
                min: expected_payload_len,
            });
        }
        if self.payload.len() > expected_payload_len {
            return Err(WireError::LengthOverflow {
                len: self.payload.len(),
                max: expected_payload_len,
            });
        }
        let proof_len =
            u8::try_from(self.merkle_proof.len()).map_err(|_| WireError::LengthOverflow {
                len: self.merkle_proof.len(),
                max: MAX_MERKLE_PROOF_DEPTH,
            })?;
        let payload_len =
            u32::try_from(self.payload.len()).map_err(|_| WireError::LengthOverflow {
                len: self.payload.len(),
                max: MAX_SHRED_PAYLOAD_BYTES,
            })?;
        out.reserve(self.encoded_len());
        out.push(SHRED_WIRE_VERSION);
        out.push(self.index);
        out.push(self.k);
        out.push(self.m);
        out.extend_from_slice(&self.total_len.to_le_bytes());
        out.extend_from_slice(&self.merkle_root);
        out.push(proof_len);
        for node in &self.merkle_proof {
            out.extend_from_slice(node);
        }
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    /// Fallible canonical wire encoder returning [`WireError`] if any shred invariant is violated.
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.try_encode_into(&mut out)?;
        Ok(out)
    }

    /// Appends the canonical wire encoding of this shred into `out`:
    /// `version(1) | index(1) | k(1) | m(1) | total_len(4 LE) | merkle_root(32) | proof_len(1) | proof(32 * proof_len) | payload_len(4 LE) | payload`.
    ///
    /// Non-panicking convenience encoder; prefer [`Self::try_encode_into`] so structurally invalid
    /// shreds fail explicitly with [`WireError`].
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let proof_count = self.merkle_proof.len().min(usize::from(u8::MAX));
        let payload_count = self.payload.len().min(u32::MAX as usize);
        out.reserve(
            SHRED_FIXED_HEADER_BYTES
                .saturating_add(proof_count.saturating_mul(32))
                .saturating_add(4)
                .saturating_add(payload_count),
        );
        out.push(SHRED_WIRE_VERSION);
        out.push(self.index);
        out.push(self.k);
        out.push(self.m);
        out.extend_from_slice(&self.total_len.to_le_bytes());
        out.extend_from_slice(&self.merkle_root);
        out.push(proof_count as u8);
        for node in self.merkle_proof.iter().take(proof_count) {
            out.extend_from_slice(node);
        }
        out.extend_from_slice(&(payload_count as u32).to_le_bytes());
        out.extend_from_slice(&self.payload[..payload_count]);
    }

    /// Encodes this shred into its canonical wire bytes; prefer [`Self::try_encode`].
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    /// Decodes a canonical wire-encoded [`Shred`], enforcing structural and allocation bounds.
    ///
    /// Call [`verify_shred`] (or [`Self::verify`]) to authenticate the decoded shred against a
    /// trusted batch `merkle_root`.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < SHRED_FIXED_HEADER_BYTES + 4 {
            return None;
        }
        let version = bytes[0];
        if version != SHRED_WIRE_VERSION {
            return None;
        }
        let index = bytes[1];
        let k = bytes[2];
        let m = bytes[3];
        let total = usize::from(k).checked_add(usize::from(m))?;
        if k == 0 || total > MAX_TOTAL_SHREDS || usize::from(index) >= total {
            return None;
        }
        let total_len = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        let merkle_root: [u8; 32] = bytes[8..40].try_into().ok()?;
        let proof_len = usize::from(bytes[40]);
        let expected_depth = expected_merkle_depth(total);
        if proof_len > MAX_MERKLE_PROOF_DEPTH || proof_len != expected_depth {
            return None;
        }
        let mut pos = SHRED_FIXED_HEADER_BYTES;
        let proof_bytes = proof_len.checked_mul(32)?;
        let proof_end = pos.checked_add(proof_bytes)?;
        if proof_end.checked_add(4)? > bytes.len() {
            return None;
        }
        let proof_slice = bytes.get(pos..proof_end)?;
        let (proof_chunks, proof_rem) = proof_slice.as_chunks::<32>();
        if !proof_rem.is_empty() {
            return None;
        }
        let merkle_proof = proof_chunks.to_vec();
        pos = proof_end;
        let len_end = pos.checked_add(4)?;
        let payload_len = u32::from_le_bytes(bytes.get(pos..len_end)?.try_into().ok()?) as usize;
        pos = len_end;
        let expected_payload_len = expected_shard_len(total_len as usize, usize::from(k));
        let payload_end = pos.checked_add(payload_len)?;
        if payload_len > MAX_SHRED_PAYLOAD_BYTES
            || payload_len != expected_payload_len
            || payload_end != bytes.len()
        {
            return None;
        }
        let payload = bytes.get(pos..payload_end)?.to_vec();
        Some(Self {
            index,
            k,
            m,
            total_len,
            merkle_root,
            merkle_proof,
            payload,
        })
    }

    /// Verifies this shred's Merkle proof against `expected_root`.
    #[inline]
    #[must_use]
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        verify_shred(self, expected_root)
    }
}

/// Verifies a single [`Shred`]'s structural invariants and Merkle inclusion proof against the
/// batch's `expected_root`.
#[must_use]
pub fn verify_shred(shred: &Shred, expected_root: &[u8; 32]) -> bool {
    let k = usize::from(shred.k);
    let m = usize::from(shred.m);
    let Some(total) = k.checked_add(m) else {
        return false;
    };
    if k == 0 || total > MAX_TOTAL_SHREDS || usize::from(shred.index) >= total {
        return false;
    }
    let expected_len = expected_shard_len(shred.total_len as usize, k);
    if shred.payload.len() != expected_len || shred.payload.len() > MAX_SHRED_PAYLOAD_BYTES {
        return false;
    }
    let expected_depth = expected_merkle_depth(total);
    if shred.merkle_proof.len() != expected_depth
        || shred.merkle_proof.len() > MAX_MERKLE_PROOF_DEPTH
    {
        return false;
    }
    if !ct_eq_slice(&shred.merkle_root, expected_root) {
        return false;
    }

    let mut cur = shred_leaf_hash(
        shred.index,
        shred.k,
        shred.m,
        shred.total_len,
        &shred.payload,
    );
    let mut idx = usize::from(shred.index);
    let mut level_len = total;
    for sib in &shred.merkle_proof {
        if idx.is_multiple_of(2) {
            if idx + 1 >= level_len && !ct_eq_slice(sib, &cur) {
                return false;
            }
            cur = shred_node_hash(&cur, sib);
        } else {
            cur = shred_node_hash(sib, &cur);
        }
        idx /= 2;
        level_len = level_len.div_ceil(2);
    }
    ct_eq_slice(&cur, expected_root)
}

const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= GF_POLY;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();
const GF_EXP: [u8; 512] = GF_TABLES.0;
const GF_LOG: [u8; 256] = GF_TABLES.1;

#[inline]
const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}

#[inline]
const fn gf_inv(a: u8) -> u8 {
    // Caller guarantees `a != 0`.
    GF_EXP[255 - GF_LOG[a as usize] as usize]
}

/// Entry `(row, col)` of the systematic Cauchy generator matrix `G = [I_k ; C]`,
/// where `y_j = j` (`0..k`) and `x_i = k + i` (`0..m`).
///
/// Every square `k x k` submatrix of `G` is guaranteed invertible over `GF(2^8)` whenever
/// `k + m <= 255`.
#[inline]
const fn gen_entry(row: usize, col: usize, k: usize) -> u8 {
    if row < k {
        if row == col { 1 } else { 0 }
    } else {
        // `row >= k` and `col < k`, so `row != col` and `(row ^ col) != 0`.
        gf_inv((row as u8) ^ (col as u8))
    }
}

#[inline]
fn xor_mul_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let log_c = GF_LOG[coeff as usize] as usize;
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        if s != 0 {
            *d ^= GF_EXP[log_c + GF_LOG[s as usize] as usize];
        }
    }
}

/// Encodes raw `k` systematic data shards followed by `m` Cauchy parity shards.
fn encode_raw_shards(data: &[u8], k: usize, m: usize) -> Option<Vec<Vec<u8>>> {
    let total = k.checked_add(m)?;
    if k == 0 || total > MAX_TOTAL_SHREDS {
        return None;
    }
    let shard_len = expected_shard_len(data.len(), k);
    if shard_len > MAX_SHRED_PAYLOAD_BYTES {
        return None;
    }
    let mut shards = Vec::with_capacity(total);
    for i in 0..k {
        let mut shard = vec![0u8; shard_len];
        let start = i * shard_len;
        if start < data.len() {
            let end = (start + shard_len).min(data.len());
            shard[..end - start].copy_from_slice(&data[start..end]);
        }
        shards.push(shard);
    }
    for row in k..total {
        let mut parity = vec![0u8; shard_len];
        if shard_len > 0 {
            for (col, data_shard) in shards.iter().take(k).enumerate() {
                let coeff = gen_entry(row, col, k);
                xor_mul_slice(&mut parity, data_shard, coeff);
            }
        }
        shards.push(parity);
    }
    Some(shards)
}

/// Encodes `data` into `k` systematic data [`Shred`]s followed by `m` Cauchy parity [`Shred`]s,
/// each authenticated against the batch's canonical SHA-256 Merkle root.
///
/// Returns `None` if `k == 0`, `k + m > MAX_TOTAL_SHREDS` (255), `data.len() > u32::MAX`, or
/// `shard_len > MAX_SHRED_PAYLOAD_BYTES`. When `data` is empty, returns `k + m` authenticated
/// empty-payload shreds.
///
/// # Examples
///
/// ```
/// use xcr_wire_protocol::shred::{Shred, encode, reconstruct};
///
/// let shreds = encode(b"credits-erasure-coded-payload", 2, 1).unwrap();
/// let root = shreds[0].merkle_root;
/// let wire = shreds[2].try_encode().unwrap();
/// let parity = Shred::decode(&wire).unwrap();
/// assert!(parity.verify(&root));
/// assert_eq!(reconstruct(&[shreds[0].clone(), parity], &root).unwrap(), b"credits-erasure-coded-payload");
/// ```
pub fn encode(data: &[u8], k: usize, m: usize) -> Option<Vec<Shred>> {
    let total_len = u32::try_from(data.len()).ok()?;
    let raw_shards = encode_raw_shards(data, k, m)?;
    let k_u8 = k as u8;
    let m_u8 = m as u8;
    let leaves: Vec<[u8; 32]> = raw_shards
        .iter()
        .enumerate()
        .map(|(idx, shard)| shred_leaf_hash(idx as u8, k_u8, m_u8, total_len, shard))
        .collect();
    let levels = build_merkle_levels(leaves);
    let merkle_root = merkle_levels_root(&levels)?;

    let shreds = raw_shards
        .into_iter()
        .enumerate()
        .map(|(idx, payload)| Shred {
            index: idx as u8,
            k: k_u8,
            m: m_u8,
            total_len,
            merkle_root,
            merkle_proof: merkle_proof_for(&levels, idx),
            payload,
        })
        .collect();
    Some(shreds)
}

/// Inverts a `k x k` matrix over `GF(2^8)` stored in row-major order via Gauss-Jordan elimination.
fn invert_matrix(mat: &mut [u8], k: usize) -> Option<Vec<u8>> {
    let mut inv = vec![0u8; k * k];
    for i in 0..k {
        inv[i * k + i] = 1;
    }
    for col in 0..k {
        let pivot_row = (col..k).find(|&r| mat[r * k + col] != 0)?;
        if pivot_row != col {
            for c in 0..k {
                mat.swap(col * k + c, pivot_row * k + c);
                inv.swap(col * k + c, pivot_row * k + c);
            }
        }
        let pivot = mat[col * k + col];
        if pivot != 1 {
            let inv_pivot = gf_inv(pivot);
            for c in 0..k {
                mat[col * k + c] = gf_mul(mat[col * k + c], inv_pivot);
                inv[col * k + c] = gf_mul(inv[col * k + c], inv_pivot);
            }
        }
        for row in 0..k {
            if row == col {
                continue;
            }
            let factor = mat[row * k + col];
            if factor != 0 {
                for c in 0..k {
                    let m_val = mat[col * k + c];
                    if m_val != 0 {
                        mat[row * k + c] ^= gf_mul(factor, m_val);
                    }
                    let i_val = inv[col * k + c];
                    if i_val != 0 {
                        inv[row * k + c] ^= gf_mul(factor, i_val);
                    }
                }
            }
        }
    }
    Some(inv)
}

/// Reconstructs the original blob from an arbitrary collection of received [`Shred`]s bound to
/// `expected_root`.
///
/// Every shred is cryptographically verified via [`verify_shred`] BEFORE it is accepted; forged,
/// corrupted, wrong-root, or duplicate shreds are discarded rather than blindly taking the first
/// `k`. After Cauchy RS reconstruction, the recovered blob is re-encoded and its batch Merkle root
/// is checked against `expected_root` to prevent malicious encoder codeword equivocation.
pub fn reconstruct(shreds: &[Shred], expected_root: &[u8; 32]) -> Option<Vec<u8>> {
    let mut batch_params: Option<(u8, u8, u32, usize)> = None;
    let mut seen = [false; MAX_TOTAL_SHREDS];
    let mut verified: Vec<(usize, &[u8])> = Vec::new();

    for shred in shreds {
        if !verify_shred(shred, expected_root) {
            continue;
        }
        let idx = usize::from(shred.index);
        if seen[idx] {
            continue;
        }
        let params = (shred.k, shred.m, shred.total_len, shred.payload.len());
        match batch_params {
            None => batch_params = Some(params),
            Some(expected) if expected != params => continue,
            Some(_) => {}
        }
        seen[idx] = true;
        verified.push((idx, shred.payload.as_slice()));
        if verified.len() == usize::from(params.0) {
            break;
        }
    }

    let (k_u8, m_u8, total_len_u32, shard_len) = batch_params?;
    let k = usize::from(k_u8);
    let m = usize::from(m_u8);
    let total_len = total_len_u32 as usize;
    if verified.len() < k || total_len > k.checked_mul(shard_len)? {
        return None;
    }

    verified.sort_unstable_by_key(|&(idx, _)| idx);

    let out = if total_len == 0 {
        Vec::new()
    } else if verified.iter().enumerate().all(|(i, &(idx, _))| idx == i) {
        // Fast path: all `k` systematic data shreds are verified and present.
        let mut out = Vec::with_capacity(total_len);
        for &(_, shard) in &verified {
            let take = shard_len.min(total_len - out.len());
            out.extend_from_slice(&shard[..take]);
            if out.len() == total_len {
                break;
            }
        }
        out
    } else {
        let mut sub = Vec::with_capacity(k * k);
        for &(row, _) in &verified {
            for col in 0..k {
                sub.push(gen_entry(row, col, k));
            }
        }
        let inv = invert_matrix(&mut sub, k)?;

        let mut out = Vec::with_capacity(total_len);
        for data_row in 0..k {
            let remaining = total_len - out.len();
            if remaining == 0 {
                break;
            }
            let take = shard_len.min(remaining);
            let mut recovered = vec![0u8; take];
            for (c, &(_, shard)) in verified.iter().enumerate() {
                let coeff = inv[data_row * k + c];
                xor_mul_slice(&mut recovered, &shard[..take], coeff);
            }
            out.extend_from_slice(&recovered);
        }
        out
    };

    // Defense-in-depth: confirm the reconstructed blob re-encodes to the exact `expected_root`
    // so a malicious batch creator cannot equivocate with non-RS-consistent leaves.
    let reencoded = encode_raw_shards(&out, k, m)?;
    let leaves: Vec<[u8; 32]> = reencoded
        .iter()
        .enumerate()
        .map(|(idx, shard)| shred_leaf_hash(idx as u8, k_u8, m_u8, total_len_u32, shard))
        .collect();
    let recomputed_root = merkle_levels_root(&build_merkle_levels(leaves))?;
    ct_eq_slice(&recomputed_root, expected_root).then_some(out)
}

// ── 2D Reed-Solomon Data Availability Matrix & Light Sampling ────────────────────────────────────

/// Maximum systematic dimension `k` for a 2D Reed-Solomon DA matrix.
///
/// The extended matrix is `2k x 2k` (up to `128 x 128`), keeping every row and column codeword
/// length `2k <= 128` strictly within `GF(2^8)`'s [`MAX_TOTAL_SHREDS`] (`255`).
pub const MAX_DA_2D_K: usize = 64;

/// Maximum Merkle proof depth for a 2D DA row, column, or root tree (`ceil(log2(128)) = 7`).
pub const MAX_DA_2D_MERKLE_PROOF_DEPTH: usize = 7;

/// Domain-separation tag for 2D DA row Merkle leaves (`SHAKE256-256` via
/// [`domain_hash_shake256_256`]).
pub const DA2D_ROW_LEAF_DOMAIN: &str = "XCR.DA2D.ROW_LEAF.SHAKE256.V2";

/// Domain-separation tag for 2D DA column Merkle leaves (`SHAKE256-256` via
/// [`domain_hash_shake256_256`]).
pub const DA2D_COL_LEAF_DOMAIN: &str = "XCR.DA2D.COL_LEAF.SHAKE256.V2";

/// Domain-separation tag for leaves of the 2D DA row-roots Merkle tree (`SHAKE256-256`).
pub const DA2D_ROW_ROOT_LEAF_DOMAIN: &str = "XCR.DA2D.ROW_ROOT_LEAF.SHAKE256.V2";

/// Domain-separation tag for leaves of the 2D DA column-roots Merkle tree (`SHAKE256-256`).
pub const DA2D_COL_ROOT_LEAF_DOMAIN: &str = "XCR.DA2D.COL_ROOT_LEAF.SHAKE256.V2";

/// Domain-separation tag for internal nodes of all 2D DA Merkle trees (`SHAKE256-256`).
pub const DA2D_NODE_DOMAIN: &str = "XCR.DA2D.NODE.SHAKE256.V2";

/// Domain-separation tag for the 2D DA matrix root commitment (`SHAKE256-256`).
pub const DA2D_COMMIT_DOMAIN: &str = "XCR.DA2D.COMMIT.SHAKE256.V2";

/// Computes the domain-separated SHAKE256-256 leaf hash (`XCR.DA2D.ROW_LEAF.SHAKE256.V2`) for
/// cell `(row, col)` inside row `row`'s Merkle tree.
#[inline]
pub fn da2d_row_leaf_hash(k: usize, row: u16, col: u16, cell: &[u8]) -> [u8; 32] {
    domain_hash_shake256_256(
        DA2D_ROW_LEAF_DOMAIN,
        &[
            &(k as u16).to_le_bytes(),
            &row.to_le_bytes(),
            &col.to_le_bytes(),
            cell,
        ],
    )
    .0
}

/// Computes the domain-separated SHAKE256-256 leaf hash (`XCR.DA2D.COL_LEAF.SHAKE256.V2`) for
/// cell `(row, col)` inside column `col`'s Merkle tree.
#[inline]
pub fn da2d_col_leaf_hash(k: usize, row: u16, col: u16, cell: &[u8]) -> [u8; 32] {
    domain_hash_shake256_256(
        DA2D_COL_LEAF_DOMAIN,
        &[
            &(k as u16).to_le_bytes(),
            &row.to_le_bytes(),
            &col.to_le_bytes(),
            cell,
        ],
    )
    .0
}

/// Computes the domain-separated SHAKE256-256 leaf hash (`XCR.DA2D.ROW_ROOT_LEAF.SHAKE256.V2`)
/// for `row_roots[row]`.
#[inline]
pub fn da2d_row_root_leaf_hash(k: usize, row: u16, row_root: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256(
        DA2D_ROW_ROOT_LEAF_DOMAIN,
        &[&(k as u16).to_le_bytes(), &row.to_le_bytes(), row_root],
    )
    .0
}

/// Computes the domain-separated SHAKE256-256 leaf hash (`XCR.DA2D.COL_ROOT_LEAF.SHAKE256.V2`)
/// for `col_roots[col]`.
#[inline]
pub fn da2d_col_root_leaf_hash(k: usize, col: u16, col_root: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256(
        DA2D_COL_ROOT_LEAF_DOMAIN,
        &[&(k as u16).to_le_bytes(), &col.to_le_bytes(), col_root],
    )
    .0
}

/// Computes the domain-separated SHAKE256-256 internal node hash (`XCR.DA2D.NODE.SHAKE256.V2`)
/// for 2D DA trees.
#[inline]
pub fn da2d_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256(DA2D_NODE_DOMAIN, &[left, right]).0
}

/// Computes the 2D DA matrix commitment (`XCR.DA2D.COMMIT.SHAKE256.V2`) from `k` and the Merkle
/// roots of the `2k` row roots and `2k` column roots.
#[inline]
pub fn da2d_commitment(
    k: usize,
    row_roots_merkle_root: &[u8; 32],
    col_roots_merkle_root: &[u8; 32],
) -> [u8; 32] {
    domain_hash_shake256_256(
        DA2D_COMMIT_DOMAIN,
        &[
            &(k as u16).to_le_bytes(),
            row_roots_merkle_root,
            col_roots_merkle_root,
        ],
    )
    .0
}

fn build_da2d_merkle_levels(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves];
    while let Some(cur) = levels.last() {
        if cur.len() <= 1 {
            break;
        }
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        for pair in cur.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(da2d_node_hash(left, right));
        }
        levels.push(next);
    }
    levels
}

fn verify_da2d_merkle_proof(
    leaf: [u8; 32],
    leaf_index: usize,
    total_leaves: usize,
    proof: &[[u8; 32]],
) -> Option<[u8; 32]> {
    if total_leaves == 0 || leaf_index >= total_leaves {
        return None;
    }
    let expected_depth = expected_merkle_depth(total_leaves);
    if proof.len() != expected_depth || proof.len() > MAX_DA_2D_MERKLE_PROOF_DEPTH {
        return None;
    }
    let mut cur = leaf;
    let mut idx = leaf_index;
    let mut level_len = total_leaves;
    for sib in proof {
        if idx.is_multiple_of(2) {
            if idx + 1 >= level_len && !ct_eq_slice(sib, &cur) {
                return None;
            }
            cur = da2d_node_hash(&cur, sib);
        } else {
            cur = da2d_node_hash(sib, &cur);
        }
        idx /= 2;
        level_len = level_len.div_ceil(2);
    }
    Some(cur)
}

fn da2d_row_roots_levels(k: usize, row_roots: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let leaves: Vec<[u8; 32]> = row_roots
        .iter()
        .enumerate()
        .map(|(r, root)| da2d_row_root_leaf_hash(k, r as u16, root))
        .collect();
    build_da2d_merkle_levels(leaves)
}

fn da2d_col_roots_levels(k: usize, col_roots: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let leaves: Vec<[u8; 32]> = col_roots
        .iter()
        .enumerate()
        .map(|(c, root)| da2d_col_root_leaf_hash(k, c as u16, root))
        .collect();
    build_da2d_merkle_levels(leaves)
}

/// Deterministically computes the [`Da2DMatrix::commitment`] from `k`, all `2k` `row_roots`, and
/// all `2k` `col_roots`.
pub fn compute_da2d_commitment(
    k: usize,
    row_roots: &[[u8; 32]],
    col_roots: &[[u8; 32]],
) -> Option<[u8; 32]> {
    if k == 0 || k > MAX_DA_2D_K {
        return None;
    }
    let n = 2 * k;
    if row_roots.len() != n || col_roots.len() != n {
        return None;
    }
    let rr_root = merkle_levels_root(&da2d_row_roots_levels(k, row_roots))?;
    let cr_root = merkle_levels_root(&da2d_col_roots_levels(k, col_roots))?;
    Some(da2d_commitment(k, &rr_root, &cr_root))
}

/// Extends `k` systematic cells of length `cell_bytes` into a `2k`-cell Cauchy RS codeword over
/// `GF(2^8)`.
fn rs_extend_line(systematic: &[Vec<u8>], k: usize, cell_bytes: usize) -> Vec<Vec<u8>> {
    let n = 2 * k;
    let mut line = Vec::with_capacity(n);
    for cell in systematic.iter().take(k) {
        line.push(cell.clone());
    }
    for row in k..n {
        let mut parity = vec![0u8; cell_bytes];
        for (col, data_cell) in systematic.iter().take(k).enumerate() {
            let coeff = gen_entry(row, col, k);
            xor_mul_slice(&mut parity, data_cell, coeff);
        }
        line.push(parity);
    }
    line
}

/// Recovers a full `2k`-cell Cauchy RS row or column from at least `k` distinct known cells
/// `(index, cell_bytes)` and checks every provided cell against the recovered codeword.
fn rs_reconstruct_line(k: usize, known: &[(usize, &[u8])]) -> Option<Vec<Vec<u8>>> {
    if k == 0 || k > MAX_DA_2D_K {
        return None;
    }
    let n = 2 * k;
    let mut cell_bytes: Option<usize> = None;
    let mut seen = [false; 2 * MAX_DA_2D_K];
    let mut selected: Vec<(usize, &[u8])> = Vec::with_capacity(k);

    for &(idx, slice) in known {
        if idx >= n || slice.is_empty() || slice.len() > MAX_SHRED_PAYLOAD_BYTES {
            return None;
        }
        match cell_bytes {
            None => cell_bytes = Some(slice.len()),
            Some(expected) if expected != slice.len() => return None,
            Some(_) => {}
        }
        if !seen[idx] && selected.len() < k {
            seen[idx] = true;
            selected.push((idx, slice));
        }
    }

    let cell_bytes = cell_bytes?;
    if selected.len() < k {
        return None;
    }
    selected.sort_unstable_by_key(|&(idx, _)| idx);

    let systematic: Vec<Vec<u8>> = if selected.iter().enumerate().all(|(i, &(idx, _))| idx == i) {
        selected.iter().map(|&(_, s)| s.to_vec()).collect()
    } else {
        let mut sub = Vec::with_capacity(k * k);
        for &(row, _) in &selected {
            for col in 0..k {
                sub.push(gen_entry(row, col, k));
            }
        }
        let inv = invert_matrix(&mut sub, k)?;
        let mut data_cells = Vec::with_capacity(k);
        for data_row in 0..k {
            let mut recovered = vec![0u8; cell_bytes];
            for (c, &(_, shard)) in selected.iter().enumerate() {
                let coeff = inv[data_row * k + c];
                xor_mul_slice(&mut recovered, shard, coeff);
            }
            data_cells.push(recovered);
        }
        data_cells
    };

    let full_line = rs_extend_line(&systematic, k, cell_bytes);
    for &(idx, slice) in known {
        if full_line[idx].as_slice() != slice {
            return None;
        }
    }
    Some(full_line)
}

/// 2D systematic Cauchy Reed-Solomon Data Availability matrix (`2k x 2k` cells over `GF(2^8)`).
///
/// The systematic data occupies quadrant `0..k x 0..k`. Every row `0..2k` and every column
/// `0..2k` is a valid `(2k, k)` Cauchy RS codeword committed under domain-separated SHA-256
/// Merkle roots (`row_roots`, `col_roots`) aggregated into `commitment`, enabling `O(log k)`
/// light-client data availability sampling via [`Da2DCellSample`] and [`verify_2d_da_cell_sample`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Da2DMatrix {
    /// Systematic grid dimension `k` (`1 <= k <= MAX_DA_2D_K`); extended grid is `2k x 2k`.
    pub k: usize,
    /// Extended `2k x 2k` cell grid (`cells[row][col]`, each `cell_bytes` long).
    pub cells: Vec<Vec<Vec<u8>>>,
    /// Domain-separated SHA-256 Merkle root (`XCR.DA2D.ROW_LEAF.V1`) for each row `0..2k`.
    pub row_roots: Vec<[u8; 32]>,
    /// Domain-separated SHA-256 Merkle root (`XCR.DA2D.COL_LEAF.V1`) for each column `0..2k`.
    pub col_roots: Vec<[u8; 32]>,
    /// Root commitment (`XCR.DA2D.COMMIT.V1`) binding `k`, the Merkle root of `row_roots`, and
    /// the Merkle root of `col_roots`.
    pub commitment: [u8; 32],
}

/// Authenticated single-cell sample from a [`Da2DMatrix`], verifiable in `O(log k)` against only
/// `(commitment, k)` without downloading the blob or the `2k` row/column roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Da2DCellSample {
    /// Cell row index in `0..2k`.
    pub row: u16,
    /// Cell column index in `0..2k`.
    pub col: u16,
    /// Raw cell bytes (length `cell_bytes`).
    pub cell: Vec<u8>,
    /// Merkle inclusion proof for `cell` in row `row`'s tree (`row_root`).
    pub row_proof: Vec<[u8; 32]>,
    /// Merkle inclusion proof for `cell` in column `col`'s tree (`col_root`).
    pub col_proof: Vec<[u8; 32]>,
    /// Authenticated Merkle root of row `row`.
    pub row_root: [u8; 32],
    /// Authenticated Merkle root of column `col`.
    pub col_root: [u8; 32],
    /// Merkle inclusion proof for `row_root` inside the `row_roots` tree committed by `commitment`.
    pub row_roots_proof: Vec<[u8; 32]>,
    /// Merkle inclusion proof for `col_root` inside the `col_roots` tree committed by `commitment`.
    pub col_roots_proof: Vec<[u8; 32]>,
}

impl Da2DCellSample {
    /// Verifies this cell sample in `O(log k)` against the matrix `commitment` and dimension `k`.
    #[inline]
    #[must_use]
    pub fn verify(&self, commitment: &[u8; 32], k: usize) -> bool {
        verify_2d_da_cell_sample(commitment, k, self)
    }
}

/// Verifies a single [`Da2DCellSample`] in `O(log k)` against the matrix `commitment` and
/// systematic dimension `k`, without downloading the full blob or root vectors.
#[must_use]
pub fn verify_2d_da_cell_sample(commitment: &[u8; 32], k: usize, sample: &Da2DCellSample) -> bool {
    if k == 0 || k > MAX_DA_2D_K {
        return false;
    }
    let n = 2 * k;
    let row = usize::from(sample.row);
    let col = usize::from(sample.col);
    if row >= n || col >= n {
        return false;
    }
    if sample.cell.is_empty() || sample.cell.len() > MAX_SHRED_PAYLOAD_BYTES {
        return false;
    }

    let row_leaf = da2d_row_leaf_hash(k, sample.row, sample.col, &sample.cell);
    let Some(computed_row_root) = verify_da2d_merkle_proof(row_leaf, col, n, &sample.row_proof)
    else {
        return false;
    };
    if !ct_eq_slice(&computed_row_root, &sample.row_root) {
        return false;
    }

    let col_leaf = da2d_col_leaf_hash(k, sample.row, sample.col, &sample.cell);
    let Some(computed_col_root) = verify_da2d_merkle_proof(col_leaf, row, n, &sample.col_proof)
    else {
        return false;
    };
    if !ct_eq_slice(&computed_col_root, &sample.col_root) {
        return false;
    }

    let row_root_leaf = da2d_row_root_leaf_hash(k, sample.row, &sample.row_root);
    let Some(row_roots_root) =
        verify_da2d_merkle_proof(row_root_leaf, row, n, &sample.row_roots_proof)
    else {
        return false;
    };

    let col_root_leaf = da2d_col_root_leaf_hash(k, sample.col, &sample.col_root);
    let Some(col_roots_root) =
        verify_da2d_merkle_proof(col_root_leaf, col, n, &sample.col_roots_proof)
    else {
        return false;
    };

    let expected_commitment = da2d_commitment(k, &row_roots_root, &col_roots_root);
    ct_eq_slice(&expected_commitment, commitment)
}

impl Da2DMatrix {
    fn from_systematic_cells(k: usize, data_cells: Vec<Vec<Vec<u8>>>) -> Option<Self> {
        if k == 0 || k > MAX_DA_2D_K || data_cells.len() != k {
            return None;
        }
        let cell_bytes = data_cells.first()?.first()?.len();
        if cell_bytes == 0 || cell_bytes > MAX_SHRED_PAYLOAD_BYTES {
            return None;
        }
        for row in &data_cells {
            if row.len() != k || row.iter().any(|c| c.len() != cell_bytes) {
                return None;
            }
        }

        let n = 2 * k;
        // 1. RS-extend every systematic row `0..k` horizontally (`k -> 2k`).
        let mut cells: Vec<Vec<Vec<u8>>> = Vec::with_capacity(n);
        for data_row in &data_cells {
            cells.push(rs_extend_line(data_row, k, cell_bytes));
        }
        for _ in k..n {
            cells.push(vec![Vec::new(); n]);
        }

        // 2. RS-extend every column `0..2k` vertically (`k -> 2k`). Associativity of matrix
        //    multiplication over `GF(2^8)` guarantees `G * (D * G^T) = (G * D) * G^T`, so all
        //    `2k` rows and all `2k` columns are valid `(2k, k)` Cauchy RS codewords.
        for col in 0..n {
            for row in k..n {
                let mut parity = vec![0u8; cell_bytes];
                for (src_row, grid_row) in cells.iter().take(k).enumerate() {
                    let coeff = gen_entry(row, src_row, k);
                    xor_mul_slice(&mut parity, &grid_row[col], coeff);
                }
                cells[row][col] = parity;
            }
        }

        // 3. Domain-separated SHA-256 Merkle root for each row (`XCR.DA2D.ROW_LEAF.V1`).
        let mut row_roots = Vec::with_capacity(n);
        for (r, row_cells) in cells.iter().enumerate() {
            let leaves: Vec<[u8; 32]> = row_cells
                .iter()
                .enumerate()
                .map(|(c, cell)| da2d_row_leaf_hash(k, r as u16, c as u16, cell))
                .collect();
            let levels = build_da2d_merkle_levels(leaves);
            row_roots.push(merkle_levels_root(&levels)?);
        }

        // 4. Domain-separated SHA-256 Merkle root for each column (`XCR.DA2D.COL_LEAF.V1`).
        let mut col_roots = Vec::with_capacity(n);
        for c in 0..n {
            let leaves: Vec<[u8; 32]> = cells
                .iter()
                .enumerate()
                .map(|(r, row)| da2d_col_leaf_hash(k, r as u16, c as u16, &row[c]))
                .collect();
            let levels = build_da2d_merkle_levels(leaves);
            col_roots.push(merkle_levels_root(&levels)?);
        }

        // 5. Commit to `(k, MerkleRoot(row_roots), MerkleRoot(col_roots))`.
        let commitment = compute_da2d_commitment(k, &row_roots, &col_roots)?;

        Some(Self {
            k,
            cells,
            row_roots,
            col_roots,
            commitment,
        })
    }

    /// Pads `blob` into a `k x k` grid of `cell_bytes`-byte cells, Cauchy RS-extends every row
    /// (`k -> 2k`) and every column (`k -> 2k`), builds domain-separated SHA-256 Merkle roots for
    /// every row and column, and commits `commitment`.
    ///
    /// Returns `None` if `k == 0`, `k > MAX_DA_2D_K`, `cell_bytes == 0`,
    /// `cell_bytes > MAX_SHRED_PAYLOAD_BYTES`, or `blob.len() > k * k * cell_bytes`.
    pub fn encode(blob: &[u8], k: usize, cell_bytes: usize) -> Option<Self> {
        if k == 0 || k > MAX_DA_2D_K || cell_bytes == 0 || cell_bytes > MAX_SHRED_PAYLOAD_BYTES {
            return None;
        }
        let capacity = k.checked_mul(k)?.checked_mul(cell_bytes)?;
        if blob.len() > capacity {
            return None;
        }

        let mut data_cells = Vec::with_capacity(k);
        for r in 0..k {
            let mut row = Vec::with_capacity(k);
            for c in 0..k {
                let mut cell = vec![0u8; cell_bytes];
                let start = (r * k + c) * cell_bytes;
                if start < blob.len() {
                    let end = (start + cell_bytes).min(blob.len());
                    cell[..end - start].copy_from_slice(&blob[start..end]);
                }
                row.push(cell);
            }
            data_cells.push(row);
        }
        Self::from_systematic_cells(k, data_cells)
    }

    /// Concatenates the `k x k` systematic data cells in row-major order (including any trailing
    /// zero padding up to `k * k * cell_bytes`).
    pub fn data_bytes(&self) -> Vec<u8> {
        let cell_bytes = self
            .cells
            .first()
            .and_then(|r| r.first())
            .map_or(0, Vec::len);
        let mut out = Vec::with_capacity(self.k * self.k * cell_bytes);
        for row in self.cells.iter().take(self.k) {
            for cell in row.iter().take(self.k) {
                out.extend_from_slice(cell);
            }
        }
        out
    }

    /// Extracts an authenticated [`Da2DCellSample`] for cell `(row, col)` with `O(log k)` Merkle
    /// inclusion proofs to `self.commitment`.
    pub fn sample(&self, row: usize, col: usize) -> Option<Da2DCellSample> {
        if self.k == 0 || self.k > MAX_DA_2D_K {
            return None;
        }
        let n = 2 * self.k;
        if row >= n
            || col >= n
            || self.cells.len() != n
            || self.row_roots.len() != n
            || self.col_roots.len() != n
            || self.cells.iter().any(|r| r.len() != n)
        {
            return None;
        }

        let row_leaves: Vec<[u8; 32]> = self.cells[row]
            .iter()
            .enumerate()
            .map(|(c, cell)| da2d_row_leaf_hash(self.k, row as u16, c as u16, cell))
            .collect();
        let row_levels = build_da2d_merkle_levels(row_leaves);
        let row_proof = merkle_proof_for(&row_levels, col);

        let col_leaves: Vec<[u8; 32]> = (0..n)
            .map(|r| da2d_col_leaf_hash(self.k, r as u16, col as u16, &self.cells[r][col]))
            .collect();
        let col_levels = build_da2d_merkle_levels(col_leaves);
        let col_proof = merkle_proof_for(&col_levels, row);

        let row_roots_levels = da2d_row_roots_levels(self.k, &self.row_roots);
        let row_roots_proof = merkle_proof_for(&row_roots_levels, row);

        let col_roots_levels = da2d_col_roots_levels(self.k, &self.col_roots);
        let col_roots_proof = merkle_proof_for(&col_roots_levels, col);

        Some(Da2DCellSample {
            row: row as u16,
            col: col as u16,
            cell: self.cells[row][col].clone(),
            row_proof,
            col_proof,
            row_root: self.row_roots[row],
            col_root: self.col_roots[col],
            row_roots_proof,
            col_roots_proof,
        })
    }

    /// Recovers all `2k` cells of a single row `row` from any `k` (or more) valid
    /// [`Da2DCellSample`]s belonging to `row`, rejecting invalid/tampered samples and verifying
    /// the recovered row against its authenticated Merkle `row_root`.
    pub fn reconstruct_row_from_samples(
        commitment: &[u8; 32],
        k: usize,
        row: usize,
        samples: &[Da2DCellSample],
    ) -> Option<Vec<Vec<u8>>> {
        if k == 0 || k > MAX_DA_2D_K {
            return None;
        }
        let n = 2 * k;
        if row >= n {
            return None;
        }
        let mut expected_row_root: Option<[u8; 32]> = None;
        let mut cell_bytes: Option<usize> = None;
        let mut known_cells: Vec<Option<&[u8]>> = vec![None; n];

        for sample in samples {
            if usize::from(sample.row) != row || !verify_2d_da_cell_sample(commitment, k, sample) {
                continue;
            }
            let col = usize::from(sample.col);
            match expected_row_root {
                None => expected_row_root = Some(sample.row_root),
                Some(prev) if !ct_eq_slice(&prev, &sample.row_root) => return None,
                Some(_) => {}
            }
            match cell_bytes {
                None => cell_bytes = Some(sample.cell.len()),
                Some(len) if len != sample.cell.len() => return None,
                Some(_) => {}
            }
            if let Some(prev) = known_cells[col] {
                if prev != sample.cell.as_slice() {
                    return None;
                }
            } else {
                known_cells[col] = Some(sample.cell.as_slice());
            }
        }

        let expected_row_root = expected_row_root?;
        let known: Vec<(usize, &[u8])> = known_cells
            .into_iter()
            .enumerate()
            .filter_map(|(c, cell)| cell.map(|bytes| (c, bytes)))
            .collect();
        let full_row = rs_reconstruct_line(k, &known)?;

        let leaves: Vec<[u8; 32]> = full_row
            .iter()
            .enumerate()
            .map(|(c, cell)| da2d_row_leaf_hash(k, row as u16, c as u16, cell))
            .collect();
        let recomputed_root = merkle_levels_root(&build_da2d_merkle_levels(leaves))?;
        ct_eq_slice(&recomputed_root, &expected_row_root).then_some(full_row)
    }

    /// Recovers all `2k` cells of a single column `col` from any `k` (or more) valid
    /// [`Da2DCellSample`]s belonging to `col`, rejecting invalid/tampered samples and verifying
    /// the recovered column against its authenticated Merkle `col_root`.
    pub fn reconstruct_col_from_samples(
        commitment: &[u8; 32],
        k: usize,
        col: usize,
        samples: &[Da2DCellSample],
    ) -> Option<Vec<Vec<u8>>> {
        if k == 0 || k > MAX_DA_2D_K {
            return None;
        }
        let n = 2 * k;
        if col >= n {
            return None;
        }
        let mut expected_col_root: Option<[u8; 32]> = None;
        let mut cell_bytes: Option<usize> = None;
        let mut known_cells: Vec<Option<&[u8]>> = vec![None; n];

        for sample in samples {
            if usize::from(sample.col) != col || !verify_2d_da_cell_sample(commitment, k, sample) {
                continue;
            }
            let row = usize::from(sample.row);
            match expected_col_root {
                None => expected_col_root = Some(sample.col_root),
                Some(prev) if !ct_eq_slice(&prev, &sample.col_root) => return None,
                Some(_) => {}
            }
            match cell_bytes {
                None => cell_bytes = Some(sample.cell.len()),
                Some(len) if len != sample.cell.len() => return None,
                Some(_) => {}
            }
            if let Some(prev) = known_cells[row] {
                if prev != sample.cell.as_slice() {
                    return None;
                }
            } else {
                known_cells[row] = Some(sample.cell.as_slice());
            }
        }

        let expected_col_root = expected_col_root?;
        let known: Vec<(usize, &[u8])> = known_cells
            .into_iter()
            .enumerate()
            .filter_map(|(r, cell)| cell.map(|bytes| (r, bytes)))
            .collect();
        let full_col = rs_reconstruct_line(k, &known)?;

        let leaves: Vec<[u8; 32]> = full_col
            .iter()
            .enumerate()
            .map(|(r, cell)| da2d_col_leaf_hash(k, r as u16, col as u16, cell))
            .collect();
        let recomputed_root = merkle_levels_root(&build_da2d_merkle_levels(leaves))?;
        ct_eq_slice(&recomputed_root, &expected_col_root).then_some(full_col)
    }

    /// Reconstructs the complete `2k x 2k` [`Da2DMatrix`] from an arbitrary collection of
    /// [`Da2DCellSample`]s using iterative 2D Cauchy RS row/column repair.
    ///
    /// Every sample is cryptographically verified against `(commitment, k)` via
    /// [`verify_2d_da_cell_sample`] BEFORE entering the repair grid; forged or corrupted samples
    /// are discarded. After iterative row/column recovery completes, the systematic `k x k`
    /// quadrant is re-encoded and checked against `commitment` to prevent Byzantine equivocation.
    pub fn reconstruct_from_samples(
        commitment: &[u8; 32],
        k: usize,
        samples: &[Da2DCellSample],
    ) -> Option<Self> {
        if k == 0 || k > MAX_DA_2D_K {
            return None;
        }
        let n = 2 * k;
        let mut cell_bytes: Option<usize> = None;
        let mut grid: Vec<Vec<Option<Vec<u8>>>> = vec![vec![None; n]; n];
        let mut known_row_roots: Vec<Option<[u8; 32]>> = vec![None; n];
        let mut known_col_roots: Vec<Option<[u8; 32]>> = vec![None; n];

        for sample in samples {
            if !verify_2d_da_cell_sample(commitment, k, sample) {
                continue;
            }
            let r = usize::from(sample.row);
            let c = usize::from(sample.col);
            match cell_bytes {
                None => cell_bytes = Some(sample.cell.len()),
                Some(len) if len != sample.cell.len() => return None,
                Some(_) => {}
            }
            match known_row_roots[r] {
                None => known_row_roots[r] = Some(sample.row_root),
                Some(prev) if !ct_eq_slice(&prev, &sample.row_root) => return None,
                Some(_) => {}
            }
            match known_col_roots[c] {
                None => known_col_roots[c] = Some(sample.col_root),
                Some(prev) if !ct_eq_slice(&prev, &sample.col_root) => return None,
                Some(_) => {}
            }
            if let Some(existing) = &grid[r][c] {
                if existing != &sample.cell {
                    return None;
                }
            } else {
                grid[r][c] = Some(sample.cell.clone());
            }
        }

        cell_bytes?;

        // Iteratively repair rows and columns whenever any line has at least `k` known cells.
        loop {
            let mut progress = false;

            for r in 0..n {
                let known_count = grid[r].iter().filter(|cell| cell.is_some()).count();
                if known_count >= k && known_count < n {
                    let known: Vec<(usize, &[u8])> = grid[r]
                        .iter()
                        .enumerate()
                        .filter_map(|(c, cell)| cell.as_deref().map(|bytes| (c, bytes)))
                        .collect();
                    let full_row = rs_reconstruct_line(k, &known)?;
                    if let Some(expected_rr) = known_row_roots[r] {
                        let leaves: Vec<[u8; 32]> = full_row
                            .iter()
                            .enumerate()
                            .map(|(c, cell)| da2d_row_leaf_hash(k, r as u16, c as u16, cell))
                            .collect();
                        let computed_rr = merkle_levels_root(&build_da2d_merkle_levels(leaves))?;
                        if !ct_eq_slice(&computed_rr, &expected_rr) {
                            return None;
                        }
                    }
                    for (c, cell) in full_row.into_iter().enumerate() {
                        if let Some(existing) = &grid[r][c] {
                            if existing != &cell {
                                return None;
                            }
                        } else {
                            grid[r][c] = Some(cell);
                            progress = true;
                        }
                    }
                }
            }

            for c in 0..n {
                let known_count = (0..n).filter(|&r| grid[r][c].is_some()).count();
                if known_count >= k && known_count < n {
                    let known: Vec<(usize, &[u8])> = (0..n)
                        .filter_map(|r| grid[r][c].as_deref().map(|bytes| (r, bytes)))
                        .collect();
                    let full_col = rs_reconstruct_line(k, &known)?;
                    if let Some(expected_cr) = known_col_roots[c] {
                        let leaves: Vec<[u8; 32]> = full_col
                            .iter()
                            .enumerate()
                            .map(|(r, cell)| da2d_col_leaf_hash(k, r as u16, c as u16, cell))
                            .collect();
                        let computed_cr = merkle_levels_root(&build_da2d_merkle_levels(leaves))?;
                        if !ct_eq_slice(&computed_cr, &expected_cr) {
                            return None;
                        }
                    }
                    for (r, cell) in full_col.into_iter().enumerate() {
                        if let Some(existing) = &grid[r][c] {
                            if existing != &cell {
                                return None;
                            }
                        } else {
                            grid[r][c] = Some(cell);
                            progress = true;
                        }
                    }
                }
            }

            if !progress {
                break;
            }
        }

        let mut recovered_cells: Vec<Vec<Vec<u8>>> = Vec::with_capacity(n);
        for row in grid {
            let mut recovered_row = Vec::with_capacity(n);
            for cell in row {
                recovered_row.push(cell?);
            }
            recovered_cells.push(recovered_row);
        }

        let data_cells: Vec<Vec<Vec<u8>>> = recovered_cells[..k]
            .iter()
            .map(|row| row[..k].to_vec())
            .collect();
        let rebuilt = Self::from_systematic_cells(k, data_cells)?;
        if rebuilt.cells != recovered_cells || !ct_eq_slice(&rebuilt.commitment, commitment) {
            return None;
        }
        Some(rebuilt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_reconstruct_all_erasure_patterns() {
        let data: Vec<u8> = (0..1_003).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
        let k = 5;
        let m = 4;
        let shreds = encode(&data, k, m).expect("encode");
        assert_eq!(shreds.len(), k + m);
        let root = shreds[0].merkle_root;
        assert!(
            shreds
                .iter()
                .all(|s| s.merkle_root == root && verify_shred(s, &root))
        );

        // Fast path: all shreds present.
        assert_eq!(
            reconstruct(&shreds, &root).as_deref(),
            Some(data.as_slice())
        );

        // Out-of-order systematic shreds still take fast path cleanly.
        let mut reversed_data: Vec<Shred> = shreds[..k].to_vec();
        reversed_data.reverse();
        assert_eq!(
            reconstruct(&reversed_data, &root).as_deref(),
            Some(data.as_slice())
        );

        // Drop first `m` data shreds (reconstruct using all parity shreds + 1 data shred).
        let dropped: Vec<Shred> = shreds[m..].to_vec();
        assert_eq!(
            reconstruct(&dropped, &root).as_deref(),
            Some(data.as_slice())
        );

        // Mixed drops: keep indices 1, 3, 5, 7, 8.
        let mut mixed: Vec<Shred> = [1, 3, 5, 7, 8]
            .into_iter()
            .map(|idx| shreds[idx].clone())
            .collect();
        assert_eq!(reconstruct(&mixed, &root).as_deref(), Some(data.as_slice()));

        // Fewer than `k` shreds must fail.
        mixed.pop();
        assert_eq!(reconstruct(&mixed, &root), None);
    }

    #[test]
    fn forged_or_corrupted_shred_is_rejected_and_parity_reconstructs() {
        let data: Vec<u8> = (0..1_500).map(|i| ((i * 53 + 7) & 0xff) as u8).collect();
        let k = 5;
        let m = 4;
        let shreds = encode(&data, k, m).expect("encode");
        let root = shreds[0].merkle_root;

        // 1. Poison data shred #0 (first slot!) with a 1-bit flip.
        // Without Merkle authentication, taking the first `k` shreds silently corrupted the blob.
        let mut with_one_poisoned = shreds.clone();
        with_one_poisoned[0].payload[0] ^= 0x01;
        assert!(!verify_shred(&with_one_poisoned[0], &root));
        assert_eq!(
            reconstruct(&with_one_poisoned, &root).as_deref(),
            Some(data.as_slice()),
            "forged shred #0 must be discarded and parity must reconstruct exact payload"
        );

        // 2. Poison all `m` first data shreds in distinct ways: payload bitflip, tampered proof,
        //    wrong merkle_root, and forged index swap. Remaining `k` shreds still succeed!
        let mut multi_poisoned = shreds.clone();
        multi_poisoned[0].payload[17] ^= 0x80;
        multi_poisoned[1].merkle_proof[0][0] ^= 0x01;
        multi_poisoned[2].merkle_root[31] ^= 0xff;
        multi_poisoned[3].index = 4; // valid payload for #3, claimed as #4
        for poisoned in multi_poisoned.iter().take(m) {
            assert!(!verify_shred(poisoned, &root));
        }
        assert_eq!(
            reconstruct(&multi_poisoned, &root).as_deref(),
            Some(data.as_slice())
        );

        // 3. Poison one more shred (m + 1 total invalid -> only k - 1 valid remain): must fail!
        multi_poisoned[4].payload[0] ^= 0x40;
        assert!(!verify_shred(&multi_poisoned[4], &root));
        assert_eq!(reconstruct(&multi_poisoned, &root), None);

        // 4. Duplicate valid shreds cannot spoof `k` distinct shreds.
        let dupes = vec![shreds[0].clone(); k + 2];
        assert_eq!(reconstruct(&dupes, &root), None);

        // 5. Odd-leaf count proof malleability: for k + m = 9, index 8 is paired with itself at
        //    level 0; mutating sibling 0 must be rejected.
        let mut malleable = shreds[8].clone();
        malleable.merkle_proof[0][0] ^= 0x01;
        assert!(!verify_shred(&malleable, &root));

        // 6. Byzantine RS equivocation: valid Merkle tree over non-RS-consistent payloads is
        //    rejected by `reconstruct`.
        let fake_shards = vec![vec![0x11u8; 4], vec![0x22u8; 4], vec![0xffu8; 4]];
        let fake_leaves: Vec<[u8; 32]> = fake_shards
            .iter()
            .enumerate()
            .map(|(i, s)| shred_leaf_hash(i as u8, 2, 1, 8, s))
            .collect();
        let fake_levels = build_merkle_levels(fake_leaves);
        let fake_root = fake_levels.last().unwrap()[0];
        let fake_shreds: Vec<Shred> = fake_shards
            .into_iter()
            .enumerate()
            .map(|(i, payload)| Shred {
                index: i as u8,
                k: 2,
                m: 1,
                total_len: 8,
                merkle_root: fake_root,
                merkle_proof: merkle_proof_for(&fake_levels, i),
                payload,
            })
            .collect();
        assert!(fake_shreds.iter().all(|s| verify_shred(s, &fake_root)));
        assert_eq!(reconstruct(&fake_shreds, &fake_root), None);
    }

    #[test]
    fn empty_data_and_boundary_sizes() {
        let shreds = encode(&[], 3, 2).expect("empty");
        assert_eq!(shreds.len(), 5);
        assert!(shreds.iter().all(|s| s.payload.is_empty()));
        let empty_root = shreds[0].merkle_root;
        let subset = vec![shreds[0].clone(), shreds[2].clone(), shreds[3].clone()];
        assert_eq!(reconstruct(&subset, &empty_root), Some(Vec::new()));
        let wrong_root = [0xffu8; 32];
        assert_eq!(reconstruct(&subset, &wrong_root), None);

        // Single-shred batch (k = 1, m = 0 -> proof depth 0).
        let single = encode(b"hello", 1, 0).expect("single");
        assert_eq!(single.len(), 1);
        assert!(single[0].merkle_proof.is_empty());
        assert!(verify_shred(&single[0], &single[0].merkle_root));
        assert_eq!(
            reconstruct(&single, &single[0].merkle_root).as_deref(),
            Some(&b"hello"[..])
        );

        // Max total shreds = 255.
        let payload = vec![0x5au8; 200];
        let max_shreds = encode(&payload, 200, 55).expect("max shreds");
        assert_eq!(max_shreds.len(), 255);
        let max_root = max_shreds[0].merkle_root;
        let partial = &max_shreds[55..];
        assert_eq!(
            reconstruct(partial, &max_root).as_deref(),
            Some(payload.as_slice())
        );

        // Invalid parameters.
        assert!(encode(&payload, 0, 1).is_none());
        assert!(encode(&payload, 200, 56).is_none());
        assert!(encode(&payload, usize::MAX, 1).is_none());
        assert!(reconstruct(&[], &[0u8; 32]).is_none());
    }

    #[test]
    fn shred_wire_encode_decode_roundtrip_and_hostile_rejection() {
        let data: Vec<u8> = (0..777).map(|i| (i * 19 + 3) as u8).collect();
        let shreds = encode(&data, 4, 3).expect("encode");
        for shred in &shreds {
            let wire = shred.encode();
            assert_eq!(wire.len(), shred.encoded_len());
            let decoded = Shred::decode(&wire).expect("decode");
            assert_eq!(&decoded, shred);
            assert!(decoded.verify(&shred.merkle_root));

            // Truncation and trailing bytes rejected.
            assert!(Shred::decode(&wire[..wire.len() - 1]).is_none());
            let mut trailing = wire.clone();
            trailing.push(0);
            assert!(Shred::decode(&trailing).is_none());

            // Wrong wire version rejected.
            let mut bad_ver = wire.clone();
            bad_ver[0] = SHRED_WIRE_VERSION.wrapping_add(1);
            assert!(Shred::decode(&bad_ver).is_none());

            // Out-of-range index rejected.
            let mut bad_idx = wire.clone();
            bad_idx[1] = 7;
            assert!(Shred::decode(&bad_idx).is_none());

            // Wrong proof depth rejected.
            let mut bad_depth = wire.clone();
            bad_depth[40] = 2;
            assert!(Shred::decode(&bad_depth).is_none());
        }

        // Forged huge payload length in tiny packet never allocates or panics.
        let mut bomb = vec![SHRED_WIRE_VERSION, 0, 1, 0];
        bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        bomb.extend_from_slice(&[0u8; 32]);
        bomb.push(0); // depth 0 for k=1, m=0
        bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Shred::decode(&bomb).is_none());
    }

    #[test]
    fn shred_try_encode_enforces_all_decode_invariants_and_leaves_out_unchanged() {
        let data: Vec<u8> = (0..500).map(|i| ((i * 23 + 9) & 0xff) as u8).collect();
        let shreds = encode(&data, 4, 3).expect("encode");
        for shred in &shreds {
            let checked = shred.try_encode().expect("valid shred try_encode");
            assert_eq!(checked, shred.encode());
            let mut out = vec![0xde, 0xad];
            shred.try_encode_into(&mut out).expect("try_encode_into");
            assert_eq!(&out[..2], &[0xde, 0xad]);
            assert_eq!(&out[2..], checked.as_slice());
        }

        let valid = shreds[0].clone();
        let assert_rejected = |bad: Shred| {
            assert!(bad.try_encode().is_err());
            let mut out = vec![0xde, 0xad];
            assert!(bad.try_encode_into(&mut out).is_err());
            assert_eq!(out, vec![0xde, 0xad], "out must stay untouched on error");
        };

        // k == 0
        let mut bad_k0 = valid.clone();
        bad_k0.k = 0;
        assert_rejected(bad_k0);

        // k + m > MAX_TOTAL_SHREDS (255)
        let mut bad_total = valid.clone();
        bad_total.k = 200;
        bad_total.m = 56;
        assert_rejected(bad_total);

        // index >= k + m
        let mut bad_index = valid.clone();
        bad_index.index = valid.k + valid.m;
        assert_rejected(bad_index);

        // merkle_proof > MAX_MERKLE_PROOF_DEPTH
        let mut bad_proof_over_max = valid.clone();
        bad_proof_over_max.merkle_proof = vec![[0u8; 32]; MAX_MERKLE_PROOF_DEPTH + 1];
        assert_rejected(bad_proof_over_max);

        // merkle_proof shorter / longer than expected_merkle_depth(k + m)
        let mut bad_proof_short = valid.clone();
        bad_proof_short.merkle_proof.pop();
        assert_rejected(bad_proof_short);

        let mut bad_proof_long = valid.clone();
        bad_proof_long.merkle_proof.push([0u8; 32]);
        assert_rejected(bad_proof_long);

        // payload shorter / longer than expected_shard_len(total_len, k)
        let mut bad_payload_short = valid.clone();
        bad_payload_short.payload.pop();
        assert_rejected(bad_payload_short);

        let mut bad_payload_long = valid.clone();
        bad_payload_long.payload.push(0);
        assert_rejected(bad_payload_long);

        // payload exceeding MAX_SHRED_PAYLOAD_BYTES
        let mut bad_payload_huge = valid;
        bad_payload_huge.total_len = (MAX_SHRED_PAYLOAD_BYTES as u32 + 1) * 4;
        bad_payload_huge.payload = vec![0u8; MAX_SHRED_PAYLOAD_BYTES + 1];
        assert_rejected(bad_payload_huge);
    }

    #[test]
    fn da2d_encode_verify_random_samples_and_reject_tampering() {
        let blob: Vec<u8> = (0..250).map(|i| ((i * 41 + 17) & 0xff) as u8).collect();
        let k = 4;
        let cell_bytes = 16; // capacity = 4 * 4 * 16 = 256 >= 250 (6 zero pad bytes)
        let matrix = Da2DMatrix::encode(&blob, k, cell_bytes).expect("2D encode");
        assert_eq!(matrix.k, k);
        assert_eq!(matrix.cells.len(), 2 * k);
        assert!(matrix.cells.iter().all(|r| r.len() == 2 * k));
        assert_eq!(matrix.row_roots.len(), 2 * k);
        assert_eq!(matrix.col_roots.len(), 2 * k);
        assert_eq!(&matrix.data_bytes()[..blob.len()], blob.as_slice());
        assert!(matrix.data_bytes()[blob.len()..].iter().all(|&b| b == 0));

        // Verify all 64 cells across all 4 quadrants and check O(log k) proof depth = 3.
        for r in 0..(2 * k) {
            for c in 0..(2 * k) {
                let sample = matrix.sample(r, c).expect("sample");
                assert_eq!(sample.row, r as u16);
                assert_eq!(sample.col, c as u16);
                assert_eq!(sample.row_proof.len(), 3);
                assert_eq!(sample.col_proof.len(), 3);
                assert_eq!(sample.row_roots_proof.len(), 3);
                assert_eq!(sample.col_roots_proof.len(), 3);
                assert!(verify_2d_da_cell_sample(&matrix.commitment, k, &sample));
                assert!(sample.verify(&matrix.commitment, k));
            }
        }

        // Deterministic pseudo-random sample audit + tampering checks across every proof component.
        let sample = matrix.sample(5, 6).expect("parity-of-parity cell sample");
        assert!(verify_2d_da_cell_sample(&matrix.commitment, k, &sample));

        // 1. Tampered cell byte.
        let mut bad_cell = sample.clone();
        bad_cell.cell[0] ^= 0x01;
        assert!(!verify_2d_da_cell_sample(&matrix.commitment, k, &bad_cell));

        // 2. Tampered row_proof.
        let mut bad_row_proof = sample.clone();
        bad_row_proof.row_proof[0][0] ^= 0x80;
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k,
            &bad_row_proof
        ));

        // 3. Tampered col_proof.
        let mut bad_col_proof = sample.clone();
        bad_col_proof.col_proof[1][31] ^= 0x04;
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k,
            &bad_col_proof
        ));

        // 4. Tampered row_root / col_root.
        let mut bad_row_root = sample.clone();
        bad_row_root.row_root[0] ^= 0xff;
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k,
            &bad_row_root
        ));
        let mut bad_col_root = sample.clone();
        bad_col_root.col_root[15] ^= 0xff;
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k,
            &bad_col_root
        ));

        // 5. Tampered row_roots_proof / col_roots_proof.
        let mut bad_rr_proof = sample.clone();
        bad_rr_proof.row_roots_proof[2][7] ^= 0x10;
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k,
            &bad_rr_proof
        ));
        let mut bad_cr_proof = sample.clone();
        bad_cr_proof.col_roots_proof[0][3] ^= 0x20;
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k,
            &bad_cr_proof
        ));

        // 6. Wrong coordinates, wrong k, wrong commitment, truncated proof, empty cell.
        let mut bad_coord = sample.clone();
        bad_coord.row = 6;
        assert!(!verify_2d_da_cell_sample(&matrix.commitment, k, &bad_coord));
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k - 1,
            &sample
        ));
        let mut bad_commit = matrix.commitment;
        bad_commit[0] ^= 0x01;
        assert!(!verify_2d_da_cell_sample(&bad_commit, k, &sample));
        let mut short_proof = sample.clone();
        short_proof.row_proof.pop();
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k,
            &short_proof
        ));
        let mut empty_cell = sample;
        empty_cell.cell.clear();
        assert!(!verify_2d_da_cell_sample(
            &matrix.commitment,
            k,
            &empty_cell
        ));
    }

    #[test]
    fn da2d_row_col_and_full_matrix_recovery_from_k_cells() {
        // Non-power-of-2 k = 3 tests odd internal Merkle levels (6 -> 3 -> 2 -> 1) and cross-repair.
        let blob: Vec<u8> = (0..100).map(|i| ((i * 29 + 11) & 0xff) as u8).collect();
        let k = 3;
        let cell_bytes = 12; // capacity = 9 * 12 = 108 >= 100
        let matrix = Da2DMatrix::encode(&blob, k, cell_bytes).expect("encode k=3");

        // Odd-level proof malleability check on index 5 (level 1 has 3 nodes -> index 2 paired with self).
        let mut malleable = matrix.sample(5, 5).expect("sample (5,5)");
        assert!(verify_2d_da_cell_sample(&matrix.commitment, k, &malleable));
        malleable.row_proof[1][0] ^= 0x01;
        assert!(!verify_2d_da_cell_sample(&matrix.commitment, k, &malleable));

        // Single-row recovery for parity row 4 using 3 non-systematic cells (cols 1, 3, 5) plus
        // one forged sample mixed in that must be discarded.
        let mut row_samples = vec![
            matrix.sample(4, 1).unwrap(),
            matrix.sample(4, 3).unwrap(),
            matrix.sample(4, 5).unwrap(),
        ];
        let mut forged = matrix.sample(4, 0).unwrap();
        forged.cell[0] ^= 0xff;
        row_samples.insert(0, forged);
        let recovered_row =
            Da2DMatrix::reconstruct_row_from_samples(&matrix.commitment, k, 4, &row_samples)
                .expect("recover row 4 from k=3 valid cells");
        assert_eq!(recovered_row, matrix.cells[4]);
        // Only k - 1 valid cells must fail.
        assert!(
            Da2DMatrix::reconstruct_row_from_samples(&matrix.commitment, k, 4, &row_samples[..3])
                .is_none()
        );

        // Single-column recovery for parity column 5 using pure parity rows (3, 4, 5).
        let col_samples = vec![
            matrix.sample(3, 5).unwrap(),
            matrix.sample(4, 5).unwrap(),
            matrix.sample(5, 5).unwrap(),
        ];
        let recovered_col =
            Da2DMatrix::reconstruct_col_from_samples(&matrix.commitment, k, 5, &col_samples)
                .expect("recover col 5 from k=3 parity cells");
        let expected_col: Vec<Vec<u8>> = (0..(2 * k)).map(|r| matrix.cells[r][5].clone()).collect();
        assert_eq!(recovered_col, expected_col);

        // Full 2D recovery from ONLY the k x k parity-of-parity quadrant (Q4: 25% of matrix) plus
        // poisoned samples mixed in!
        let mut q4_samples = Vec::new();
        let mut poison = matrix.sample(0, 0).unwrap();
        poison.cell[0] ^= 0x55;
        q4_samples.push(poison);
        for r in k..(2 * k) {
            for c in k..(2 * k) {
                q4_samples.push(matrix.sample(r, c).unwrap());
            }
        }
        let reconstructed =
            Da2DMatrix::reconstruct_from_samples(&matrix.commitment, k, &q4_samples)
                .expect("reconstruct full 2D matrix from 25% parity-of-parity samples");
        assert_eq!(reconstructed, matrix);
        assert_eq!(&reconstructed.data_bytes()[..blob.len()], blob.as_slice());

        // Missing one cell from Q4 leaves only k*k - 1 = 8 samples -> cannot recover full matrix.
        q4_samples.pop();
        assert!(Da2DMatrix::reconstruct_from_samples(&matrix.commitment, k, &q4_samples).is_none());

        // Multi-round iterative cross-repair pattern for k = 2 (4x4):
        // Row 0 has (0,0), (0,2) -> repairs row 0 -> now col 1 has (0,1)+(2,1) -> repairs col 1 ->
        // now row 3 has (3,1)+(3,3) -> repairs row 3 -> now all cols have >=2 -> repairs entire 4x4!
        let m2 = Da2DMatrix::encode(b"cross-repair-2d!", 2, 4).expect("k=2");
        let cross_samples = vec![
            m2.sample(0, 0).unwrap(),
            m2.sample(0, 2).unwrap(),
            m2.sample(2, 1).unwrap(),
            m2.sample(3, 3).unwrap(),
        ];
        assert_eq!(
            Da2DMatrix::reconstruct_from_samples(&m2.commitment, 2, &cross_samples),
            Some(m2)
        );
    }

    #[test]
    fn da2d_boundaries_and_byzantine_equivocation_rejection() {
        // Boundary k = 1 (2x2 extended matrix, depth 1).
        let m1 = Da2DMatrix::encode(b"ok", 1, 4).expect("k=1");
        let s11 = m1.sample(1, 1).unwrap();
        assert_eq!(s11.row_proof.len(), 1);
        assert!(verify_2d_da_cell_sample(&m1.commitment, 1, &s11));
        assert_eq!(
            Da2DMatrix::reconstruct_from_samples(&m1.commitment, 1, &[s11]),
            Some(m1)
        );

        // Max dimension k = MAX_DA_2D_K (64 -> 128x128 extended matrix, proof depth = 7).
        let big_blob = vec![0xab; 128];
        let m_max = Da2DMatrix::encode(&big_blob, MAX_DA_2D_K, 4).expect("k=64");
        assert_eq!(m_max.cells.len(), 128);
        let corner = m_max.sample(127, 127).unwrap();
        assert_eq!(corner.row_proof.len(), MAX_DA_2D_MERKLE_PROOF_DEPTH);
        assert!(verify_2d_da_cell_sample(
            &m_max.commitment,
            MAX_DA_2D_K,
            &corner
        ));

        // Invalid parameters rejected.
        assert!(Da2DMatrix::encode(b"a", 0, 4).is_none());
        assert!(Da2DMatrix::encode(b"a", MAX_DA_2D_K + 1, 4).is_none());
        assert!(Da2DMatrix::encode(b"a", 2, 0).is_none());
        assert!(Da2DMatrix::encode(&[0u8; 17], 2, 4).is_none()); // exceeds k*k*cell_bytes = 16

        // Byzantine RS equivocation: construct a valid Merkle commitment over a 2x2 grid where
        // parity cells do NOT match Cauchy RS; individual samples verify, but recovery rejects!
        let mut fake = Da2DMatrix::encode(b"ABCD", 1, 4).unwrap();
        fake.cells[0][1][0] ^= 0xff; // break RS relation in row 0
        for r in 0..2 {
            let leaves: Vec<[u8; 32]> = (0..2)
                .map(|c| da2d_row_leaf_hash(1, r as u16, c as u16, &fake.cells[r][c]))
                .collect();
            fake.row_roots[r] = build_da2d_merkle_levels(leaves).last().unwrap()[0];
        }
        for c in 0..2 {
            let leaves: Vec<[u8; 32]> = (0..2)
                .map(|r| da2d_col_leaf_hash(1, r as u16, c as u16, &fake.cells[r][c]))
                .collect();
            fake.col_roots[c] = build_da2d_merkle_levels(leaves).last().unwrap()[0];
        }
        fake.commitment = compute_da2d_commitment(1, &fake.row_roots, &fake.col_roots).unwrap();
        let fake_s00 = fake.sample(0, 0).unwrap();
        assert!(verify_2d_da_cell_sample(&fake.commitment, 1, &fake_s00));
        assert!(
            Da2DMatrix::reconstruct_row_from_samples(
                &fake.commitment,
                1,
                0,
                core::slice::from_ref(&fake_s00),
            )
            .is_none()
        );
        assert!(
            Da2DMatrix::reconstruct_from_samples(
                &fake.commitment,
                1,
                core::slice::from_ref(&fake_s00),
            )
            .is_none()
        );
    }

    #[test]
    fn shred_and_da2d_commitments_use_shake256_not_sha256() {
        assert_eq!(SHRED_WIRE_VERSION, 2);
        assert_eq!(SHRED_HASH_SUITE_SHAKE256, 0x02);

        let payload = b"post-sha256-shake256-shred-payload";
        let leaf = shred_leaf_hash(0, 2, 1, payload.len() as u32, payload);
        let expected_shake = domain_hash_shake256_256(
            SHRED_LEAF_DOMAIN,
            &[
                &[0u8],
                &[2u8],
                &[1u8],
                &(payload.len() as u32).to_le_bytes(),
                payload,
            ],
        )
        .0;
        let legacy_sha256 = xcr_crypto::domain_hash(
            SHRED_LEAF_DOMAIN,
            &[
                &[0u8],
                &[2u8],
                &[1u8],
                &(payload.len() as u32).to_le_bytes(),
                payload,
            ],
        )
        .0;
        assert_eq!(leaf, expected_shake);
        assert_ne!(leaf, legacy_sha256);

        let shreds = encode(payload, 2, 1).unwrap();
        let wire = shreds[0].encode();
        assert_eq!(wire[0], SHRED_WIRE_VERSION);
        let mut v1_wire = wire;
        v1_wire[0] = 1;
        assert!(Shred::decode(&v1_wire).is_none());

        let m = Da2DMatrix::encode(payload, 2, 16).unwrap();
        let row_leaf = da2d_row_leaf_hash(2, 0, 0, &m.cells[0][0]);
        let expected_row_shake = domain_hash_shake256_256(
            DA2D_ROW_LEAF_DOMAIN,
            &[
                &2u16.to_le_bytes(),
                &0u16.to_le_bytes(),
                &0u16.to_le_bytes(),
                &m.cells[0][0],
            ],
        )
        .0;
        let legacy_row_sha256 = xcr_crypto::domain_hash(
            DA2D_ROW_LEAF_DOMAIN,
            &[
                &2u16.to_le_bytes(),
                &0u16.to_le_bytes(),
                &0u16.to_le_bytes(),
                &m.cells[0][0],
            ],
        )
        .0;
        assert_eq!(row_leaf, expected_row_shake);
        assert_ne!(row_leaf, legacy_row_sha256);
    }
}
