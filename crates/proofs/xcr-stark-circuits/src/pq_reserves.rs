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

//! **Quantum-Binding `RPO-256` Merkle-Sum Tree + STARK Proof-of-Reserves**
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #8, `CLAIM-SAFE-08`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain Proof-of-Reserves tree and solvency STARK (no L1 consensus
//!   fork), but altering domains, constraints, or proof layouts breaks custodian/auditor verification.
//!
//! Replaces Curve25519 Pedersen commitments (whose **binding** property breaks once Shor's
//! algorithm computes $\log_G(H)$, allowing an insolvent exchange to open a commitment to a
//! negative debt) with **100% hash-based `RPO-256` Merkle-sum commitments and a deterministic
//! Goldilocks STARK solvency AIR**:
//!
//! 1. **Quantum-Binding Customer Merkle-Sum Tree ([`PqCustomerTree`]):**
//!    - Every leaf `(customer_tag, balance_bits, salt)` commits via `RPO-256` in
//!      [`PQ_RES_LEAF_DOMAIN`] with `balance_bits in [0, 2^60)` and distinct `customer_tag`s.
//!    - Every internal node hashes its child digests in [`PQ_RES_NODE_DOMAIN`] and then commits
//!      to `(children_digest, [left_sum, right_sum, left_sum + right_sum, 0])` in
//!      [`PQ_RES_SUM_DOMAIN`], enforcing `0 <= left_sum, right_sum, parent_sum < 2^60` at every
//!      step verified by customers ([`PqCustomerReserveEntry::verify_against_root`]).
//! 2. **Algebraically-Bound Zero-Knowledge STARK Solvency Circuit (`PqSolvencyAir`):**
//!    Proves via `xcr_stark::prove` (`DEEP-ALI + FRI` over Goldilocks $p = 2^{64} - 2^{32} + 1$)
//!    that the custodian knows secret `(root_children_digest, left_sum, right_sum, surplus,
//!    blind[3])` such that:
//!    - **Cycle 0 (`rows 0..=7`):** `RPO_merge(root_children_digest, [left_sum, right_sum,
//!      left_sum + right_sum, 0]; PQ_RES_SUM_DOMAIN) == statement.customer_tree_root`, binding the
//!      Merkle-sum root directly to `total_liabilities = left_sum + right_sum`,
//!    - **Cycle 1 (`rows 8..=15`):** `RPO_merge([left_sum + right_sum, blind0, blind1, blind2],
//!      [public_assets_bits, 0, 0, 0]; PQ_SOLVENCY_DOMAIN) == statement.liability_commitment`,
//!    - **60-bit Range Proofs (`rows 0..=60`):** `left_sum`, `right_sum`, and `surplus` each
//!      decompose into 60 boolean bits (`in [0, 2^60)`), preventing negative modular wraparound,
//!    - **Exact Integer Solvency (`row 60`):** `left_sum + right_sum + surplus ==
//!      public_assets_bits` (exact over $\mathbb{Z}$ because $3 \cdot (2^{60} - 1) < 2^{62} < p$).
//! 3. **Byte-for-Byte Determinism:** All blinding field elements (via unbiased rejection sampling)
//!    and STARK zero-knowledge masks are derived deterministically from `blind_seed`, producing
//!    byte-for-byte identical proofs across runs, core counts, and platforms.
//! 4. **Privacy & Soundness Trade-off (Maxwell-style Sum Tree):** Because verifying customers check
//!    `left_sum + right_sum == parent_sum` and `rpo_merge_sum` all the way to `customer_tree_root`,
//!    a customer's opening reveals its sibling subtree totals along the `O(log N)` authentication
//!    path (while the STARK solvency proof itself hides `total_liabilities` and the root's child
//!    sums from third-party verifiers). **Soundness is never sacrificed for hiding:** blinding
//!    sibling sums with a non-homomorphic hash would decouple customer leaves from
//!    `customer_tree_root`. Sibling-sum hiding is deferred to a Phase-2 per-node recursive ZK sum
//!    tree.

use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::{ct_eq_slice, domain_hash, zeroize_bytes, zeroize_slice};

use crate::association_set_air::empty_stark_proof;
use crate::pool::{
    MAX_NOTE_VALUE, NF_DOMAIN, VALUE_BITS, digest_bytes, digest_from_bytes, zeroize_fp4,
};
use xcr_stark::air::{Air, BoundaryConstraint};
use xcr_stark::field::{FieldElement, Fp, P};
use xcr_stark::proof::{StarkProof, StarkProof384};
use xcr_stark::rpo::{self, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
use xcr_stark::rpo_air::{CYCLE, round_constraints, round_periodic_columns};
use xcr_stark::{
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope,
    StarkError, StarkParams, VerifyError, prove, prove_384, verify, verify_384,
};

/// Unambiguous 18-byte wire prefix identifying a suite `0x02` (PQ-128 SHA3-384) proof payload
/// following the canonical 128-byte solvency statement.
const PQ_SOLVENCY_SUITE_384_TAG: [u8; 18] = *b"XCR.STARK.S384.V1\0";

pub const PQ_RES_LEAF_DOMAIN: u64 = 0x5051_5231;
pub const PQ_RES_NODE_DOMAIN: u64 = 0x5051_5232;
pub const PQ_SOLVENCY_DOMAIN: u64 = 0x5051_5233;
pub const PQ_RES_SUM_DOMAIN: u64 = 0x5051_5234;

// Preserve the pool-wide domain-separation invariant (`notes.rs`): every non-nullifier RPO domain
// tag stays strictly below `NF_DOMAIN` (`2^32`).
const _: () = assert!(PQ_RES_LEAF_DOMAIN < NF_DOMAIN);
const _: () = assert!(PQ_RES_NODE_DOMAIN < NF_DOMAIN);
const _: () = assert!(PQ_SOLVENCY_DOMAIN < NF_DOMAIN);
const _: () = assert!(PQ_RES_SUM_DOMAIN < NF_DOMAIN);

/// Maximum Merkle-sum tree height (`2^60` leaves, matching `leaf_index: u64` — eliminates the
/// `2^32` 4.29B-account cliff `[H-01]`).
pub const MAX_CUSTOMER_TREE_DEPTH: usize = 60;

const TRACE_ROWS: usize = 64;
const COL_ACC_LEFT: usize = 12;
const COL_BIT_LEFT: usize = 13;
const COL_ACC_RIGHT: usize = 14;
const COL_BIT_RIGHT: usize = 15;
const COL_ACC_S: usize = 16;
const COL_BIT_S: usize = 17;
const COL_LEFT_CONST: usize = 18;
const COL_RIGHT_CONST: usize = 19;
const TRACE_WIDTH: usize = 20;

/// Periodic selector indices after the 25 `rpo_air::round_periodic_columns()` (`0..25`).
const P_RPO_ACTIVE: usize = 25;
const P_BITS_ACTIVE: usize = 26;
const P_AT_ROW0: usize = 27;
const P_AT_ROW8: usize = 28;
const P_AT_ROW60: usize = 29;

/// Encoded byte length of [`PqSolvencyStatement`]:
/// `customer_tree_root (32) || liability_commitment (32) || public_assets_bits (16, u128 LE) ||
///  timestamp_unix (8) || epoch (8) || custodian_id (32) = 128`.
pub const PQ_SOLVENCY_STATEMENT_BYTES: usize = 32 + 32 + 16 + 8 + 8 + 32;

/// Computes the RPO commitment to `(total_liabilities, blind, public_assets_bits)`.
pub fn solvency_liability_commitment(
    total_liabilities: u64,
    blind: &[Fp; 3],
    public_assets_bits: u64,
) -> Digest {
    let left = [Fp::new(total_liabilities), blind[0], blind[1], blind[2]];
    let right = [Fp::new(public_assets_bits), Fp::ZERO, Fp::ZERO, Fp::ZERO];
    rpo::merge_in_domain(&left, &right, Fp::new(PQ_SOLVENCY_DOMAIN))
}

/// Computes a single customer's quantum-binding `RPO-256` leaf commitment.
pub fn customer_leaf_commitment(
    customer_tag: &Digest,
    balance_bits: u64,
    salt: &[Fp; 3],
) -> Digest {
    let right = [Fp::new(balance_bits), salt[0], salt[1], salt[2]];
    rpo::merge_in_domain(customer_tag, &right, Fp::new(PQ_RES_LEAF_DOMAIN))
}

/// Compresses two child node hashes in [`PQ_RES_NODE_DOMAIN`].
#[inline]
pub fn merge_customer_nodes(left: &Digest, right: &Digest) -> Digest {
    rpo::merge_in_domain(left, right, Fp::new(PQ_RES_NODE_DOMAIN))
}

/// Merges two Merkle-sum child nodes `(left_hash, left_sum_bits)` and
/// `(right_hash, right_sum_bits)` into `(parent_hash, parent_sum_bits)`, rejecting any negative/
/// overflowing sum past [`MAX_NOTE_VALUE`] (`2^60 - 1`).
#[inline]
pub fn merge_customer_sum_nodes(
    left_hash: &Digest,
    left_sum_bits: u64,
    right_hash: &Digest,
    right_sum_bits: u64,
) -> Option<(Digest, u64)> {
    if left_sum_bits > MAX_NOTE_VALUE || right_sum_bits > MAX_NOTE_VALUE {
        return None;
    }
    let parent_sum_bits = left_sum_bits.checked_add(right_sum_bits)?;
    if parent_sum_bits > MAX_NOTE_VALUE {
        return None;
    }
    let children_digest = merge_customer_nodes(left_hash, right_hash);
    let sum_block = [
        Fp::new(left_sum_bits),
        Fp::new(right_sum_bits),
        Fp::new(parent_sum_bits),
        Fp::ZERO,
    ];
    let parent_hash =
        rpo::merge_in_domain(&children_digest, &sum_block, Fp::new(PQ_RES_SUM_DOMAIN));
    Some((parent_hash, parent_sum_bits))
}

/// Alias for [`merge_customer_sum_nodes`]: merges two `(hash, sum_u64)` Merkle-sum nodes with
/// checked addition and 60-bit overflow rejection.
#[inline]
pub fn rpo_merge_sum(
    left_hash: &Digest,
    left_sum_bits: u64,
    right_hash: &Digest,
    right_sum_bits: u64,
) -> Option<(Digest, u64)> {
    merge_customer_sum_nodes(left_hash, left_sum_bits, right_hash, right_sum_bits)
}

/// Sibling hash and plaintext subtree liability sum along a customer's Maxwell-style Merkle-sum
/// opening path.
///
/// **Privacy note:** Sibling subtree totals (`sum_bits`) are revealed to the verifying customer so
/// every parent hash and checked sum (`left_sum + right_sum == parent_sum`) is verified directly
/// against `customer_tree_root`. Soundness is never sacrificed for hiding; hiding sibling totals
/// requires a Phase-2 per-node recursive ZK sum tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqCustomerSumSibling {
    pub hash: Digest,
    pub sum_bits: u64,
}

/// Individual customer Merkle-sum opening inside a post-quantum [`PqCustomerTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCustomerReserveEntry {
    pub leaf_index: u64,
    pub customer_tag: Digest,
    pub balance_bits: u64,
    pub salt: [Fp; 3],
    pub siblings: Vec<PqCustomerSumSibling>,
}

impl PqCustomerReserveEntry {
    /// Verifies that this customer's `(customer_tag, balance_bits, salt)` is committed at its
    /// canonical `leaf_index` inside `expected_root`
    /// ([`PqSolvencyStatement::customer_tree_root`]), checking `left_sum + right_sum == parent_sum`
    /// (with 60-bit overflow rejection) and [`rpo_merge_sum`] at every level up to the root.
    #[must_use]
    pub fn verify_against_root(&self, expected_root: &Digest) -> bool {
        let Ok(depth_u32) = u32::try_from(self.siblings.len()) else {
            return false;
        };
        if self.customer_tag == [Fp::ZERO; 4]
            || self.balance_bits > MAX_NOTE_VALUE
            || !(1..=MAX_CUSTOMER_TREE_DEPTH).contains(&self.siblings.len())
            || self.siblings.len() > 64
            || self.leaf_index.checked_shr(depth_u32).unwrap_or(0) != 0
        {
            return false;
        }
        let mut cur_hash =
            customer_leaf_commitment(&self.customer_tag, self.balance_bits, &self.salt);
        let mut cur_sum = self.balance_bits;
        let mut idx = self.leaf_index;
        for sib in &self.siblings {
            let merged = if (idx & 1) == 0 {
                rpo_merge_sum(&cur_hash, cur_sum, &sib.hash, sib.sum_bits)
            } else {
                rpo_merge_sum(&sib.hash, sib.sum_bits, &cur_hash, cur_sum)
            };
            let Some((parent_hash, parent_sum)) = merged else {
                return false;
            };
            cur_hash = parent_hash;
            cur_sum = parent_sum;
            idx >>= 1;
        }
        if idx != 0 {
            return false;
        }
        let actual = digest_bytes(&cur_hash);
        let expected = digest_bytes(expected_root);
        ct_eq_slice(&actual, &expected)
    }
}

/// Built `RPO-256` Merkle-sum customer liability tree, carrying the public `root` (verified by
/// customers via [`PqCustomerReserveEntry::verify_against_root`] and bound directly into
/// `PqSolvencyAir`) and `total_liabilities` (`u128` for 12-decimal `Amount`). Supports on-demand
/// proof generation via [`PqCustomerTree::prove_index`] without materializing all `N` sibling
/// paths at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCustomerTree {
    pub root: Digest,
    pub total_liabilities: u128,
    root_children_digest: Digest,
    left_sum_bits: u64,
    right_sum_bits: u64,
    customer_count: usize,
    levels: Vec<Vec<(Digest, u64)>>,
}

impl PqCustomerTree {
    /// Builds the customer tree without materializing all `N` individual opening proofs.
    /// Call [`Self::prove_index`] on demand to serve any customer's opening in `O(log N)`.
    pub fn build(customers: &[(Digest, u64, [Fp; 3])]) -> Result<Self, &'static str> {
        if customers.is_empty() {
            return Err("at least one customer liability entry is required");
        }
        if customers.len() > (1usize << 31) {
            return Err("customer count exceeds canonical Merkle-sum tree capacity");
        }
        if customers.iter().any(|(tag, _, _)| *tag == [Fp::ZERO; 4]) {
            return Err("all-zero customer tag is reserved for internal tree padding");
        }

        // Deterministically reject duplicate `customer_tag` entries without HashMap nondeterminism.
        let mut sorted_tags: Vec<[u8; 32]> = customers
            .iter()
            .map(|(tag, _, _)| digest_bytes(tag))
            .collect();
        sorted_tags.sort_unstable();
        if sorted_tags.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate customer tag in liability tree");
        }

        let mut total: u128 = 0;
        for &(_, bal, _) in customers {
            if bal > MAX_NOTE_VALUE {
                return Err("customer balance exceeds 60-bit bound");
            }
            total = total
                .checked_add(u128::from(bal))
                .ok_or("total customer liabilities overflow u128")?;
        }
        let total_u64 = u64::try_from(total)
            .ok()
            .filter(|&v| v <= MAX_NOTE_VALUE)
            .ok_or("total customer liabilities exceed 60-bit STARK bound")?;

        let padded = customers.len().max(2).next_power_of_two();
        let mut leaf_level = Vec::with_capacity(padded);
        for &(tag, bal, salt) in customers {
            leaf_level.push((customer_leaf_commitment(&tag, bal, &salt), bal));
        }
        let empty_leaf = customer_leaf_commitment(&[Fp::ZERO; 4], 0, &[Fp::ZERO; 3]);
        leaf_level.resize(padded, (empty_leaf, 0));

        let mut levels = vec![leaf_level];
        let mut root_children_digest = [Fp::ZERO; 4];
        let mut left_sum_bits = 0u64;
        let mut right_sum_bits = 0u64;
        while let Some(prev) = levels.last() {
            if prev.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                let (l_hash, l_sum) = pair[0];
                let (r_hash, r_sum) = pair[1];
                let (p_hash, p_sum) = merge_customer_sum_nodes(&l_hash, l_sum, &r_hash, r_sum)
                    .ok_or("Merkle-sum node overflowed 60-bit STARK bound")?;
                if prev.len() == 2 {
                    root_children_digest = merge_customer_nodes(&l_hash, &r_hash);
                    left_sum_bits = l_sum;
                    right_sum_bits = r_sum;
                }
                next.push((p_hash, p_sum));
            }
            levels.push(next);
        }

        let (root, root_sum) = levels
            .last()
            .and_then(|lvl| lvl.first().copied())
            .ok_or("customer liability tree is empty")?;
        debug_assert_eq!(root_sum, total_u64);
        Ok(Self {
            root,
            total_liabilities: total,
            root_children_digest,
            left_sum_bits,
            right_sum_bits,
            customer_count: customers.len(),
            levels,
        })
    }

    /// Generates the Merkle-sum inclusion proof for customer `index` on demand in `O(log N)`
    /// without materializing proofs for the entire tree.
    pub fn prove_index(
        &self,
        index: usize,
        customer_tag: Digest,
        balance_bits: u64,
        salt: [Fp; 3],
    ) -> Option<PqCustomerReserveEntry> {
        if index >= self.customer_count || self.levels.len() < 2 {
            return None;
        }
        let leaf_hash = customer_leaf_commitment(&customer_tag, balance_bits, &salt);
        if self.levels[0][index] != (leaf_hash, balance_bits) {
            return None;
        }
        let depth = self.levels.len() - 1;
        let mut siblings = Vec::with_capacity(depth);
        let mut idx = index;
        for level in self.levels.iter().take(depth) {
            let (hash, sum_bits) = level[idx ^ 1];
            siblings.push(PqCustomerSumSibling { hash, sum_bits });
            idx >>= 1;
        }
        Some(PqCustomerReserveEntry {
            leaf_index: u64::try_from(index).ok()?,
            customer_tag,
            balance_bits,
            salt,
            siblings,
        })
    }
}

/// Builds a binary `RPO-256` Merkle-sum customer liability tree and returns
/// `(tree, customer_entries)`. For large customer sets, prefer [`PqCustomerTree::build`] paired
/// with on-demand [`PqCustomerTree::prove_index`].
pub fn build_pq_customer_tree(
    customers: &[(Digest, u64, [Fp; 3])],
) -> Result<(PqCustomerTree, Vec<PqCustomerReserveEntry>), &'static str> {
    let tree = PqCustomerTree::build(customers)?;
    let mut entries = Vec::with_capacity(customers.len());
    for (i, &(tag, bal, salt)) in customers.iter().enumerate() {
        entries.push(
            tree.prove_index(i, tag, bal, salt)
                .ok_or("failed to build customer inclusion entry")?,
        );
    }
    Ok((tree, entries))
}

/// Public statement proven by [`PqSolvencyProof`]. Binds `timestamp_unix`, `epoch`, and
/// `custodian_id` directly into the STARK transcript to prevent cross-snapshot replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSolvencyStatement {
    pub customer_tree_root: Digest,
    pub liability_commitment: Digest,
    pub public_assets_bits: u128,
    pub timestamp_unix: u64,
    pub epoch: u64,
    pub custodian_id: [u8; 32],
}

impl PqSolvencyStatement {
    /// Canonical 128-byte encoding.
    pub fn to_bytes(&self) -> [u8; PQ_SOLVENCY_STATEMENT_BYTES] {
        let mut out = [0u8; PQ_SOLVENCY_STATEMENT_BYTES];
        out[0..32].copy_from_slice(&digest_bytes(&self.customer_tree_root));
        out[32..64].copy_from_slice(&digest_bytes(&self.liability_commitment));
        out[64..80].copy_from_slice(&self.public_assets_bits.to_le_bytes());
        out[80..88].copy_from_slice(&self.timestamp_unix.to_le_bytes());
        out[88..96].copy_from_slice(&self.epoch.to_le_bytes());
        out[96..128].copy_from_slice(&self.custodian_id);
        out
    }

    /// Parses a canonical 128-byte statement, rejecting non-canonical field elements or
    /// `public_assets_bits > MAX_NOTE_VALUE`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PQ_SOLVENCY_STATEMENT_BYTES {
            return None;
        }
        let customer_tree_root = digest_from_bytes(&bytes[0..32])?;
        let liability_commitment = digest_from_bytes(&bytes[32..64])?;
        let public_assets_bits = u128::from_le_bytes(bytes[64..80].try_into().ok()?);
        if public_assets_bits > u128::from(MAX_NOTE_VALUE) {
            return None;
        }
        let timestamp_unix = u64::from_le_bytes(bytes[80..88].try_into().ok()?);
        let epoch = u64::from_le_bytes(bytes[88..96].try_into().ok()?);
        let custodian_id: [u8; 32] = bytes[96..128].try_into().ok()?;
        Some(Self {
            customer_tree_root,
            liability_commitment,
            public_assets_bits,
            timestamp_unix,
            epoch,
            custodian_id,
        })
    }
}

/// Post-quantum STARK proof that the Merkle-sum root `customer_tree_root` has
/// `0 <= total_liabilities <= public_assets_bits` (supporting both suite `0x01` SHA-256 and
/// PQ-128 suite `0x02` SHA3-384).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSolvencyProof {
    pub statement: PqSolvencyStatement,
    pub stark_proof: StarkProof,
    /// Optional PQ-128 suite `0x02` (SHA3-384, `StarkParams::PQ_128`) proof.
    pub stark_proof_384: Option<StarkProof384>,
}

impl PqSolvencyProof {
    /// Active proof suite identifier (`0x01` SHA-256 or `0x02` SHA3-384).
    pub fn suite_id(&self) -> u8 {
        if self.stark_proof_384.is_some() {
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        } else {
            PROOF_SUITE_GOLDILOCKS_SHA256_V1
        }
    }

    /// Wraps the inner STARK proof in a versioned [`ProofEnvelope`].
    pub fn to_envelope(&self) -> ProofEnvelope {
        if let Some(ref p384) = self.stark_proof_384 {
            ProofEnvelope::from_stark_proof_384(p384)
        } else {
            ProofEnvelope::from_stark_proof(&self.stark_proof)
        }
    }

    /// Deterministic byte encoding (`128-byte statement || StarkProof::to_bytes()` for suite `0x01`,
    /// or `128-byte statement || PQ_SOLVENCY_SUITE_384_TAG || StarkProof384::to_bytes()` for
    /// suite `0x02`).
    pub fn to_bytes(&self) -> Vec<u8> {
        if let Some(ref p384) = self.stark_proof_384 {
            let proof_bytes = p384.to_bytes();
            let mut out = Vec::with_capacity(
                PQ_SOLVENCY_STATEMENT_BYTES + PQ_SOLVENCY_SUITE_384_TAG.len() + proof_bytes.len(),
            );
            out.extend_from_slice(&self.statement.to_bytes());
            out.extend_from_slice(&PQ_SOLVENCY_SUITE_384_TAG);
            out.extend_from_slice(&proof_bytes);
            out
        } else {
            let proof_bytes = self.stark_proof.to_bytes();
            let mut out = Vec::with_capacity(PQ_SOLVENCY_STATEMENT_BYTES + proof_bytes.len());
            out.extend_from_slice(&self.statement.to_bytes());
            out.extend_from_slice(&proof_bytes);
            out
        }
    }

    /// Parses a [`PqSolvencyProof`] encoded by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < PQ_SOLVENCY_STATEMENT_BYTES {
            return None;
        }
        let statement = PqSolvencyStatement::from_bytes(&bytes[..PQ_SOLVENCY_STATEMENT_BYTES])?;
        let rest = &bytes[PQ_SOLVENCY_STATEMENT_BYTES..];
        if let Some(tail) = rest.strip_prefix(&PQ_SOLVENCY_SUITE_384_TAG) {
            let p384 = StarkProof384::from_bytes(tail)?;
            return Some(Self {
                statement,
                stark_proof: empty_stark_proof(),
                stark_proof_384: Some(p384),
            });
        }
        let stark_proof = StarkProof::from_bytes(rest)?;
        Some(Self {
            statement,
            stark_proof,
            stark_proof_384: None,
        })
    }
}

struct PqSolvencyAir {
    statement: PqSolvencyStatement,
}

impl xcr_stark::__sealed::Sealed for PqSolvencyAir {}

impl Air for PqSolvencyAir {
    fn id(&self) -> &'static str {
        crate::closed_pool_freeze::PQ_SOLVENCY_AIR_ID
    }

    fn width(&self) -> usize {
        TRACE_WIDTH
    }

    fn trace_rows(&self) -> usize {
        TRACE_ROWS
    }

    fn constraint_degree(&self) -> usize {
        8
    }

    fn num_constraints(&self) -> usize {
        // 12 RPO round constraints
        // + 3 booleanity (`left_sum`, `right_sum`, `surplus` bits)
        // + 3 60-bit MSB-to-LSB accumulators
        // + 2 constant witness columns (`COL_LEFT_CONST`, `COL_RIGHT_CONST`)
        // + 3 row-0 Merkle-sum root input links (`left_sum`, `right_sum`, `left_sum + right_sum`)
        // + 1 row-8 liability-commitment input link (`left_sum + right_sum`)
        // + 3 row-60 range & solvency checks
        // = 27 constraints.
        27
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();

        // Cycle 0 (`0..7`) hashes the Merkle-sum root; Cycle 1 (`8..15`) hashes `liability_commitment`.
        let mut rpo_active = vec![Fp::ZERO; TRACE_ROWS];
        for slot in rpo_active.iter_mut().take(NUM_ROUNDS) {
            *slot = Fp::ONE;
        }
        for slot in rpo_active.iter_mut().skip(CYCLE).take(NUM_ROUNDS) {
            *slot = Fp::ONE;
        }

        let mut bits_active = vec![Fp::ZERO; TRACE_ROWS];
        for slot in bits_active.iter_mut().take(VALUE_BITS) {
            *slot = Fp::ONE;
        }

        let mut at_row0 = vec![Fp::ZERO; TRACE_ROWS];
        at_row0[0] = Fp::ONE;
        let mut at_row8 = vec![Fp::ZERO; TRACE_ROWS];
        at_row8[CYCLE] = Fp::ONE;
        let mut at_row60 = vec![Fp::ZERO; TRACE_ROWS];
        at_row60[VALUE_BITS] = Fp::ONE;

        cols.push(rpo_active);
        cols.push(bits_active);
        cols.push(at_row0);
        cols.push(at_row8);
        cols.push(at_row60);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], periodic: &[E], out: &mut [E]) {
        let ark1 = &periodic[1..1 + STATE_WIDTH];
        let ark2 = &periodic[1 + STATE_WIDTH..1 + 2 * STATE_WIDTH];
        let k_rpo = periodic[P_RPO_ACTIVE];
        let k_bits = periodic[P_BITS_ACTIVE];
        let k_row0 = periodic[P_AT_ROW0];
        let k_row8 = periodic[P_AT_ROW8];
        let k_row60 = periodic[P_AT_ROW60];

        let rpo_c = round_constraints(cur, next, ark1, ark2);
        for j in 0..STATE_WIDTH {
            out[j] = rpo_c[j] * k_rpo;
        }

        let one = E::from(Fp::ONE);
        let two = E::from(Fp::new(2));

        // Booleanity on all three bit columns across every row:
        out[12] = cur[COL_BIT_LEFT] * (cur[COL_BIT_LEFT] - one);
        out[13] = cur[COL_BIT_RIGHT] * (cur[COL_BIT_RIGHT] - one);
        out[14] = cur[COL_BIT_S] * (cur[COL_BIT_S] - one);

        // 60-bit MSB-to-LSB accumulation on rows `0..60`, held constant on `60..64`:
        let hold_bits = one - k_bits;
        out[15] = k_bits * (next[COL_ACC_LEFT] - (cur[COL_ACC_LEFT] * two + cur[COL_BIT_LEFT]))
            + hold_bits * (next[COL_ACC_LEFT] - cur[COL_ACC_LEFT]);
        out[16] = k_bits * (next[COL_ACC_RIGHT] - (cur[COL_ACC_RIGHT] * two + cur[COL_BIT_RIGHT]))
            + hold_bits * (next[COL_ACC_RIGHT] - cur[COL_ACC_RIGHT]);
        out[17] = k_bits * (next[COL_ACC_S] - (cur[COL_ACC_S] * two + cur[COL_BIT_S]))
            + hold_bits * (next[COL_ACC_S] - cur[COL_ACC_S]);

        // Constant root child sum columns across all rows:
        out[18] = next[COL_LEFT_CONST] - cur[COL_LEFT_CONST];
        out[19] = next[COL_RIGHT_CONST] - cur[COL_RIGHT_CONST];

        // Row 0 links Cycle 0's `sum_block = [left_sum, right_sum, left_sum + right_sum, 0]`:
        let total_const = cur[COL_LEFT_CONST] + cur[COL_RIGHT_CONST];
        out[20] = k_row0 * (cur[4] - cur[COL_LEFT_CONST]);
        out[21] = k_row0 * (cur[5] - cur[COL_RIGHT_CONST]);
        out[22] = k_row0 * (cur[6] - total_const);

        // Row 8 links Cycle 1's `solvency_liability_commitment` input `cur[0]` to `left_sum + right_sum`:
        out[23] = k_row8 * (cur[0] - total_const);

        // Row 60 proves `left_sum, right_sum in [0, 2^60)` and `left_sum + right_sum + surplus == public_assets`:
        let pub_assets = E::from(Fp::new(self.statement.public_assets_bits as u64));
        out[24] = k_row60 * (cur[COL_ACC_LEFT] - cur[COL_LEFT_CONST]);
        out[25] = k_row60 * (cur[COL_ACC_RIGHT] - cur[COL_RIGHT_CONST]);
        out[26] = k_row60 * (cur[COL_ACC_LEFT] + cur[COL_ACC_RIGHT] + cur[COL_ACC_S] - pub_assets);
    }

    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let mut b = Vec::with_capacity(24);

        // Cycle 0 (`row 0`): Merkle-sum root padding element `cur[7] = 0` and domain `PQ_RES_SUM_DOMAIN`:
        for col in [7, CAPACITY_START, CAPACITY_START + 2, CAPACITY_START + 3] {
            b.push(BoundaryConstraint {
                column: col,
                row: 0,
                value: Fp::ZERO,
            });
        }
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 1,
            row: 0,
            value: Fp::new(PQ_RES_SUM_DOMAIN),
        });

        // Cycle 0 (`row 7`): RPO digest output MUST equal `statement.customer_tree_root`:
        for (j, &val) in self.statement.customer_tree_root.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: j,
                row: NUM_ROUNDS,
                value: val,
            });
        }

        // Cycle 1 (`row 8`): right rate `[public_assets, 0, 0, 0]` and domain `PQ_SOLVENCY_DOMAIN`:
        b.push(BoundaryConstraint {
            column: 4,
            row: CYCLE,
            value: Fp::new(self.statement.public_assets_bits as u64),
        });
        for col in [
            5,
            6,
            7,
            CAPACITY_START,
            CAPACITY_START + 2,
            CAPACITY_START + 3,
        ] {
            b.push(BoundaryConstraint {
                column: col,
                row: CYCLE,
                value: Fp::ZERO,
            });
        }
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 1,
            row: CYCLE,
            value: Fp::new(PQ_SOLVENCY_DOMAIN),
        });

        // Cycle 1 (`row 15`): RPO digest output MUST equal `statement.liability_commitment`:
        for (j, &val) in self.statement.liability_commitment.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: j,
                row: CYCLE + NUM_ROUNDS,
                value: val,
            });
        }

        // Accumulators start at 0 at row 0:
        for col in [COL_ACC_LEFT, COL_ACC_RIGHT, COL_ACC_S] {
            b.push(BoundaryConstraint {
                column: col,
                row: 0,
                value: Fp::ZERO,
            });
        }
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        self.statement.to_bytes().to_vec()
    }
}

/// Unbiased rejection-sampled derivation of 3 Goldilocks blinding field elements from `blind_seed`.
fn derive_unbiased_blind(blind_seed: &[u8; 32]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    let mut counter = 0u64;
    let mut idx = 0usize;
    while idx < 3 {
        let mut digest = domain_hash(
            "XCR.PQ_RESERVES.BLIND.V2",
            &[blind_seed, &counter.to_le_bytes()],
        );
        counter += 1;
        for chunk in digest.0.as_chunks::<8>().0 {
            let candidate = u64::from_le_bytes(*chunk);
            if candidate < P && idx < 3 {
                out[idx] = Fp::new(candidate);
                idx += 1;
            }
        }
        zeroize_bytes(&mut digest.0);
    }
    out
}

/// Populates the 20-column execution trace for `PqSolvencyAir`.
fn build_solvency_trace(
    root_children_digest: &Digest,
    left_sum_bits: u64,
    right_sum_bits: u64,
    total_liabilities: u64,
    surplus: u64,
    blind: &[Fp; 3],
    public_assets_bits: u64,
) -> Vec<Vec<Fp>> {
    let mut cols: Vec<Vec<Fp>> = (0..TRACE_WIDTH)
        .map(|_| vec![Fp::ZERO; TRACE_ROWS])
        .collect();

    let mut row_states = [[Fp::ZERO; STATE_WIDTH]; TRACE_ROWS];

    // Cycle 0 (`rows 0..=7`): Merkle-sum root compression in `PQ_RES_SUM_DOMAIN`.
    let mut state0 = [Fp::ZERO; STATE_WIDTH];
    state0[..4].copy_from_slice(root_children_digest);
    state0[4] = Fp::new(left_sum_bits);
    state0[5] = Fp::new(right_sum_bits);
    state0[6] = Fp::new(total_liabilities);
    state0[CAPACITY_START + 1] = Fp::new(PQ_RES_SUM_DOMAIN);
    for (r, slot) in row_states[..CYCLE].iter_mut().enumerate() {
        *slot = state0;
        if r < NUM_ROUNDS {
            rpo::apply_round(&mut state0, r);
        }
    }
    zeroize_slice(&mut state0);

    // Cycle 1 (`rows 8..=15`, held across `15..64`): `solvency_liability_commitment` in `PQ_SOLVENCY_DOMAIN`.
    let mut state1 = [Fp::ZERO; STATE_WIDTH];
    state1[0] = Fp::new(total_liabilities);
    state1[1] = blind[0];
    state1[2] = blind[1];
    state1[3] = blind[2];
    state1[4] = Fp::new(public_assets_bits);
    state1[CAPACITY_START + 1] = Fp::new(PQ_SOLVENCY_DOMAIN);
    for (offset, slot) in row_states[CYCLE..].iter_mut().enumerate() {
        *slot = state1;
        if offset < NUM_ROUNDS {
            rpo::apply_round(&mut state1, offset);
        }
    }
    zeroize_slice(&mut state1);

    for (j, col) in cols[..STATE_WIDTH].iter_mut().enumerate() {
        for (cell, row) in col.iter_mut().zip(row_states.iter()) {
            *cell = row[j];
        }
    }
    for row in &mut row_states {
        zeroize_slice(row);
    }

    // Fill 60-bit MSB-to-LSB accumulators across rows `0..60`:
    let mut acc_left = 0u64;
    let mut acc_right = 0u64;
    let mut acc_s = 0u64;
    for r in 0..TRACE_ROWS {
        cols[COL_ACC_LEFT][r] = Fp::new(acc_left);
        cols[COL_ACC_RIGHT][r] = Fp::new(acc_right);
        cols[COL_ACC_S][r] = Fp::new(acc_s);
        cols[COL_LEFT_CONST][r] = Fp::new(left_sum_bits);
        cols[COL_RIGHT_CONST][r] = Fp::new(right_sum_bits);
        if r < VALUE_BITS {
            let shift = VALUE_BITS - 1 - r;
            let bit_l = (left_sum_bits >> shift) & 1;
            let bit_r = (right_sum_bits >> shift) & 1;
            let bit_s = (surplus >> shift) & 1;
            cols[COL_BIT_LEFT][r] = Fp::new(bit_l);
            cols[COL_BIT_RIGHT][r] = Fp::new(bit_r);
            cols[COL_BIT_S][r] = Fp::new(bit_s);
            acc_left = (acc_left << 1) | bit_l;
            acc_right = (acc_right << 1) | bit_r;
            acc_s = (acc_s << 1) | bit_s;
        }
    }

    cols
}

/// Generates a deterministic, post-quantum zero-knowledge STARK solvency proof that the
/// Merkle-sum liability tree `customer_tree` satisfies `total_liabilities <= public_assets_bits`,
/// bound to `(timestamp_unix, epoch, custodian_id)` to prevent cross-snapshot replay.
fn prove_pq_solvency_inner(
    customer_tree: &PqCustomerTree,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    blind_seed: &[u8; 32],
    pq128: bool,
) -> Result<PqSolvencyProof, StarkError> {
    let total_u64 = u64::try_from(customer_tree.total_liabilities)
        .ok()
        .filter(|&v| v <= MAX_NOTE_VALUE)
        .ok_or(StarkError::InvalidTrace(
            "total customer liabilities exceed 60-bit STARK bound",
        ))?;
    let assets_u64 = u64::try_from(public_assets_bits)
        .ok()
        .filter(|&v| v <= MAX_NOTE_VALUE)
        .ok_or(StarkError::InvalidTrace(
            "public assets exceed 60-bit STARK bound",
        ))?;
    if customer_tree.left_sum_bits > MAX_NOTE_VALUE
        || customer_tree.right_sum_bits > MAX_NOTE_VALUE
        || customer_tree
            .left_sum_bits
            .checked_add(customer_tree.right_sum_bits)
            != Some(total_u64)
    {
        return Err(StarkError::InvalidTrace(
            "customer Merkle-sum witness sums are inconsistent or exceed 60-bit bound",
        ));
    }
    let expected_root = rpo::merge_in_domain(
        &customer_tree.root_children_digest,
        &[
            Fp::new(customer_tree.left_sum_bits),
            Fp::new(customer_tree.right_sum_bits),
            Fp::new(total_u64),
            Fp::ZERO,
        ],
        Fp::new(PQ_RES_SUM_DOMAIN),
    );
    if !ct_eq_slice(
        &digest_bytes(&expected_root),
        &digest_bytes(&customer_tree.root),
    ) {
        return Err(StarkError::InvalidTrace(
            "customer Merkle-sum root does not match its root compression witness",
        ));
    }
    if total_u64 > assets_u64 {
        return Err(StarkError::InvalidTrace(
            "insolvent (`total_liabilities > public_assets_bits`)",
        ));
    }

    let surplus = assets_u64 - total_u64;
    let mut blind_fp4 = derive_unbiased_blind(blind_seed);
    let mut blind = [blind_fp4[0], blind_fp4[1], blind_fp4[2]];
    let liability_commitment = solvency_liability_commitment(total_u64, &blind, assets_u64);

    let statement = PqSolvencyStatement {
        customer_tree_root: customer_tree.root,
        liability_commitment,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
    };

    let mut cols = build_solvency_trace(
        &customer_tree.root_children_digest,
        customer_tree.left_sum_bits,
        customer_tree.right_sum_bits,
        total_u64,
        surplus,
        &blind,
        assets_u64,
    );
    zeroize_fp4(&mut blind_fp4);
    zeroize_slice(&mut blind);

    let stmt_bytes = statement.to_bytes();
    let mut stark_seed = domain_hash("XCR.PQ_RESERVES.STARK_MASK.V2", &[blind_seed, &stmt_bytes]);
    let air = PqSolvencyAir { statement };

    let out = if pq128 {
        let res = prove_384(&air, &cols, &StarkParams::PQ_128, stark_seed.0);
        zeroize_bytes(&mut stark_seed.0);
        for col in &mut cols {
            zeroize_slice(col);
        }
        let p384 = res?;
        PqSolvencyProof {
            statement,
            stark_proof: empty_stark_proof(),
            stark_proof_384: Some(p384),
        }
    } else {
        let res = prove(&air, &cols, &StarkParams::DEFAULT, stark_seed.0);
        // Volatile-wipe every secret witness trace column and seed buffer before returning.
        zeroize_bytes(&mut stark_seed.0);
        for col in &mut cols {
            zeroize_slice(col);
        }
        let stark_proof = res?;
        PqSolvencyProof {
            statement,
            stark_proof,
            stark_proof_384: None,
        }
    };
    Ok(out)
}

pub fn prove_pq_solvency(
    customer_tree: &PqCustomerTree,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    blind_seed: &[u8; 32],
) -> Result<PqSolvencyProof, StarkError> {
    prove_pq_solvency_inner(
        customer_tree,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
        blind_seed,
        false,
    )
}

/// PQ-128 (suite `0x02`, SHA3-384, `StarkParams::PQ_128`) variant of [`prove_pq_solvency`].
pub fn prove_pq_solvency_pq128(
    customer_tree: &PqCustomerTree,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    blind_seed: &[u8; 32],
) -> Result<PqSolvencyProof, StarkError> {
    prove_pq_solvency_inner(
        customer_tree,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
        blind_seed,
        true,
    )
}

fn prove_pq_solvency_seeded(
    customer_tree: &PqCustomerTree,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    mut seed: [u8; 32],
) -> Result<PqSolvencyProof, StarkError> {
    let out = prove_pq_solvency(
        customer_tree,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
        &seed,
    );
    zeroize_bytes(&mut seed);
    out
}

/// Convenience wrapper around [`prove_pq_solvency`] drawing a fresh 32-byte blinding seed from
/// the operating-system CSPRNG (`xcr_crypto::os_random_32`).
pub fn prove_pq_solvency_with_os_rng(
    customer_tree: &PqCustomerTree,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
) -> Result<PqSolvencyProof, StarkError> {
    prove_pq_solvency_seeded(
        customer_tree,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
        xcr_crypto::os_random_32(),
    )
}

/// Verifies a post-quantum STARK solvency proof (`PqSolvencyProof`) in `< 1 ms`, dispatching
/// suite `0x01` (`StarkParams::DEFAULT`) and PQ-128 suite `0x02` (`StarkParams::PQ_128`).
pub fn verify_pq_solvency(proof: &PqSolvencyProof) -> Result<(), VerifyError> {
    if proof.statement.public_assets_bits > u128::from(MAX_NOTE_VALUE) {
        return Err(VerifyError::BadStatement);
    }
    let air = PqSolvencyAir {
        statement: proof.statement,
    };
    if let Some(ref p384) = proof.stark_proof_384 {
        verify_384(&air, p384, &StarkParams::PQ_128)
    } else {
        verify(&air, &proof.stark_proof, &StarkParams::DEFAULT)
    }
}

/// Suite-pinned verifier requiring a PQ-128 (suite `0x02`, SHA3-384, `StarkParams::PQ_128`)
/// `PqSolvencyProof`; rejects suite `0x01` downgrades with [`VerifyError::BadStatement`].
pub fn verify_pq_solvency_pq128(proof: &PqSolvencyProof) -> Result<(), VerifyError> {
    let p384 = proof
        .stark_proof_384
        .as_ref()
        .ok_or(VerifyError::BadStatement)?;
    if proof.statement.public_assets_bits > u128::from(MAX_NOTE_VALUE) {
        return Err(VerifyError::BadStatement);
    }
    let air = PqSolvencyAir {
        statement: proof.statement,
    };
    verify_384(&air, p384, &StarkParams::PQ_128)
}

// ============================================================================================== //
// V3 (`XCR.STARK.PQ_SOLVENCY_RESERVES.V3`): 2x60-bit limbs (`0..2^120`)                         //
// ============================================================================================== //

/// V3 successor AIR identity (`"XCR.STARK.PQ_SOLVENCY_RESERVES.V3"`).
pub use crate::pq_reserves_freeze::PQ_SOLVENCY_AIR_ID_NEXT;

pub const PQ_RES_LEAF_DOMAIN_V3: u64 = 0x5051_5241;
pub const PQ_RES_NODE_DOMAIN_V3: u64 = 0x5051_5242;
pub const PQ_SOLVENCY_DOMAIN_V3: u64 = 0x5051_5243;
pub const PQ_RES_SUM_DOMAIN_V3: u64 = 0x5051_5244;

const _: () = assert!(PQ_RES_LEAF_DOMAIN_V3 < NF_DOMAIN);
const _: () = assert!(PQ_RES_NODE_DOMAIN_V3 < NF_DOMAIN);
const _: () = assert!(PQ_SOLVENCY_DOMAIN_V3 < NF_DOMAIN);
const _: () = assert!(PQ_RES_SUM_DOMAIN_V3 < NF_DOMAIN);
const _: () = assert!(PQ_RES_LEAF_DOMAIN_V3 != PQ_RES_NODE_DOMAIN_V3);
const _: () = assert!(PQ_RES_LEAF_DOMAIN_V3 != PQ_SOLVENCY_DOMAIN_V3);
const _: () = assert!(PQ_RES_LEAF_DOMAIN_V3 != PQ_RES_SUM_DOMAIN_V3);
const _: () = assert!(PQ_RES_NODE_DOMAIN_V3 != PQ_SOLVENCY_DOMAIN_V3);
const _: () = assert!(PQ_RES_NODE_DOMAIN_V3 != PQ_RES_SUM_DOMAIN_V3);
const _: () = assert!(PQ_SOLVENCY_DOMAIN_V3 != PQ_RES_SUM_DOMAIN_V3);

/// Maximum balance, subtree liability sum, or public asset total supported by V3 (`2^120 - 1`,
/// split into two 60-bit limbs). At 12 decimal places this exceeds `1.32 * 10^24` XCR.
pub const MAX_SOLVENCY_VALUE: u128 = (1u128 << 120) - 1;

/// Encoded byte length of [`PqCustomerSumSiblingV3`]: `hash (32) || sum_bits (16, u128 LE)`.
pub const PQ_CUSTOMER_SUM_SIBLING_V3_BYTES: usize = 32 + 16;

const CUSTOMER_ENTRY_V3_HEADER_BYTES: usize = 8 + 32 + 16 + 24 + 4;

const LIMB_MASK: u128 = (1u128 << 60) - 1;
const TWO_POW_60: u64 = 1u64 << 60;

const COL_V3_ACC_L_LO: usize = 12;
const COL_V3_BIT_L_LO: usize = 13;
const COL_V3_ACC_L_HI: usize = 14;
const COL_V3_BIT_L_HI: usize = 15;
const COL_V3_ACC_R_LO: usize = 16;
const COL_V3_BIT_R_LO: usize = 17;
const COL_V3_ACC_R_HI: usize = 18;
const COL_V3_BIT_R_HI: usize = 19;
const COL_V3_ACC_P_LO: usize = 20;
const COL_V3_BIT_P_LO: usize = 21;
const COL_V3_ACC_S_LO: usize = 22;
const COL_V3_BIT_S_LO: usize = 23;
const COL_V3_ACC_S_HI: usize = 24;
const COL_V3_BIT_S_HI: usize = 25;
const COL_V3_L_LO_CONST: usize = 26;
const COL_V3_L_HI_CONST: usize = 27;
const COL_V3_R_LO_CONST: usize = 28;
const COL_V3_R_HI_CONST: usize = 29;
const COL_V3_C_SUM: usize = 30;
const COL_V3_C_SOLV: usize = 31;
const TRACE_WIDTH_V3: usize = 32;

const P_V3_RPO_ACTIVE: usize = 25;
const P_V3_BITS_ACTIVE: usize = 26;
const P_V3_AT_ROW0: usize = 27;
const P_V3_AT_ROW7: usize = 28;
const P_V3_AT_ROW8: usize = 29;
const P_V3_AT_ROW16: usize = 30;
const P_V3_AT_ROW60: usize = 31;

const V3_LIMB_COLS: [(usize, usize); 7] = [
    (COL_V3_ACC_L_LO, COL_V3_BIT_L_LO),
    (COL_V3_ACC_L_HI, COL_V3_BIT_L_HI),
    (COL_V3_ACC_R_LO, COL_V3_BIT_R_LO),
    (COL_V3_ACC_R_HI, COL_V3_BIT_R_HI),
    (COL_V3_ACC_P_LO, COL_V3_BIT_P_LO),
    (COL_V3_ACC_S_LO, COL_V3_BIT_S_LO),
    (COL_V3_ACC_S_HI, COL_V3_BIT_S_HI),
];

const V3_CONST_COLS: [usize; 5] = [
    COL_V3_L_LO_CONST,
    COL_V3_L_HI_CONST,
    COL_V3_R_LO_CONST,
    COL_V3_R_HI_CONST,
    COL_V3_C_SUM,
];

#[inline]
fn split_120_u64(v: u128) -> (u64, u64) {
    assert!(
        v <= MAX_SOLVENCY_VALUE,
        "solvency value exceeds 120-bit MAX_SOLVENCY_VALUE"
    );
    ((v & LIMB_MASK) as u64, (v >> 60) as u64)
}

#[inline]
fn split_120(v: u128) -> (Fp, Fp) {
    let (lo, hi) = split_120_u64(v);
    (Fp::new(lo), Fp::new(hi))
}

#[inline]
fn hash_sum_node_v3(
    children_digest: &Digest,
    left_sum_bits: u128,
    right_sum_bits: u128,
    parent_sum_bits: u128,
) -> Digest {
    let (l_lo, l_hi) = split_120(left_sum_bits);
    let (r_lo, r_hi) = split_120(right_sum_bits);
    let (p_lo, p_hi) = split_120(parent_sum_bits);
    rpo::hash_elements_in_domain(
        &[
            children_digest[0],
            children_digest[1],
            children_digest[2],
            children_digest[3],
            l_lo,
            l_hi,
            r_lo,
            r_hi,
            p_lo,
            p_hi,
        ],
        Fp::new(PQ_RES_SUM_DOMAIN_V3),
    )
}

/// Computes the V3 RPO commitment to `(total_liabilities, blind, public_assets_bits)` using
/// `2×60-bit` limbs, returning `None` if either value exceeds [`MAX_SOLVENCY_VALUE`].
pub fn solvency_liability_commitment_v3(
    total_liabilities: u128,
    blind: &[Fp; 3],
    public_assets_bits: u128,
) -> Option<Digest> {
    if total_liabilities > MAX_SOLVENCY_VALUE || public_assets_bits > MAX_SOLVENCY_VALUE {
        return None;
    }
    let (p_lo, p_hi) = split_120(total_liabilities);
    let (assets_lo, assets_hi) = split_120(public_assets_bits);
    Some(rpo::hash_elements_in_domain(
        &[
            p_lo, p_hi, blind[0], blind[1], blind[2], assets_lo, assets_hi,
        ],
        Fp::new(PQ_SOLVENCY_DOMAIN_V3),
    ))
}

/// Computes a single customer's V3 quantum-binding `RPO-256` leaf commitment using `2×60-bit`
/// balance limbs, returning `None` if `balance_bits > MAX_SOLVENCY_VALUE`.
pub fn customer_leaf_commitment_v3(
    customer_tag: &Digest,
    balance_bits: u128,
    salt: &[Fp; 3],
) -> Option<Digest> {
    if balance_bits > MAX_SOLVENCY_VALUE {
        return None;
    }
    let (bal_lo, bal_hi) = split_120(balance_bits);
    Some(rpo::hash_elements_in_domain(
        &[
            customer_tag[0],
            customer_tag[1],
            customer_tag[2],
            customer_tag[3],
            bal_lo,
            bal_hi,
            salt[0],
            salt[1],
            salt[2],
        ],
        Fp::new(PQ_RES_LEAF_DOMAIN_V3),
    ))
}

/// Compresses two V3 child node hashes in [`PQ_RES_NODE_DOMAIN_V3`].
#[inline]
pub fn merge_customer_nodes_v3(left: &Digest, right: &Digest) -> Digest {
    rpo::merge_in_domain(left, right, Fp::new(PQ_RES_NODE_DOMAIN_V3))
}

/// Merges two V3 Merkle-sum child nodes `(left_hash, left_sum_bits)` and
/// `(right_hash, right_sum_bits)` into `(parent_hash, parent_sum_bits)`, rejecting any value or
/// sum exceeding [`MAX_SOLVENCY_VALUE`] (`2^120 - 1`).
#[inline]
pub fn merge_customer_sum_nodes_v3(
    left_hash: &Digest,
    left_sum_bits: u128,
    right_hash: &Digest,
    right_sum_bits: u128,
) -> Option<(Digest, u128)> {
    if left_sum_bits > MAX_SOLVENCY_VALUE || right_sum_bits > MAX_SOLVENCY_VALUE {
        return None;
    }
    let parent_sum_bits = left_sum_bits.checked_add(right_sum_bits)?;
    if parent_sum_bits > MAX_SOLVENCY_VALUE {
        return None;
    }
    let children_digest = merge_customer_nodes_v3(left_hash, right_hash);
    let parent_hash = hash_sum_node_v3(
        &children_digest,
        left_sum_bits,
        right_sum_bits,
        parent_sum_bits,
    );
    Some((parent_hash, parent_sum_bits))
}

/// Alias for [`merge_customer_sum_nodes_v3`].
#[inline]
pub fn rpo_merge_sum_v3(
    left_hash: &Digest,
    left_sum_bits: u128,
    right_hash: &Digest,
    right_sum_bits: u128,
) -> Option<(Digest, u128)> {
    merge_customer_sum_nodes_v3(left_hash, left_sum_bits, right_hash, right_sum_bits)
}

/// V3 sibling hash and plaintext `u128` subtree liability sum along a customer's opening path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqCustomerSumSiblingV3 {
    pub hash: Digest,
    pub sum_bits: u128,
}

impl PqCustomerSumSiblingV3 {
    /// Canonical 48-byte encoding (`hash (32) || sum_bits (16, u128 LE)`).
    pub fn to_bytes(&self) -> [u8; PQ_CUSTOMER_SUM_SIBLING_V3_BYTES] {
        let mut out = [0u8; PQ_CUSTOMER_SUM_SIBLING_V3_BYTES];
        out[0..32].copy_from_slice(&digest_bytes(&self.hash));
        out[32..48].copy_from_slice(&self.sum_bits.to_le_bytes());
        out
    }

    /// Parses a canonical 48-byte sibling, rejecting non-canonical field elements or
    /// `sum_bits > MAX_SOLVENCY_VALUE`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PQ_CUSTOMER_SUM_SIBLING_V3_BYTES {
            return None;
        }
        let hash = digest_from_bytes(&bytes[0..32])?;
        let sum_bits = u128::from_le_bytes(bytes[32..48].try_into().ok()?);
        if sum_bits > MAX_SOLVENCY_VALUE {
            return None;
        }
        Some(Self { hash, sum_bits })
    }
}

/// Individual customer Merkle-sum opening inside a V3 [`PqCustomerTreeV3`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCustomerReserveEntryV3 {
    pub leaf_index: u64,
    pub customer_tag: Digest,
    pub balance_bits: u128,
    pub salt: [Fp; 3],
    pub siblings: Vec<PqCustomerSumSiblingV3>,
}

impl PqCustomerReserveEntryV3 {
    /// Canonical deterministic encoding:
    /// `leaf_index (8) || customer_tag (32) || balance_bits (16) || salt (24) || depth (4) || siblings`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            CUSTOMER_ENTRY_V3_HEADER_BYTES + self.siblings.len() * PQ_CUSTOMER_SUM_SIBLING_V3_BYTES,
        );
        out.extend_from_slice(&self.leaf_index.to_le_bytes());
        out.extend_from_slice(&digest_bytes(&self.customer_tag));
        out.extend_from_slice(&self.balance_bits.to_le_bytes());
        for s in self.salt {
            out.extend_from_slice(&s.value().to_le_bytes());
        }
        let depth_u32 = u32::try_from(self.siblings.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&depth_u32.to_le_bytes());
        for sib in &self.siblings {
            out.extend_from_slice(&sib.to_bytes());
        }
        out
    }

    /// Parses a V3 customer entry, rejecting non-canonical field elements, all-zero tags,
    /// `balance_bits > MAX_SOLVENCY_VALUE`, out-of-range tree depth, aliased `leaf_index`, or
    /// trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < CUSTOMER_ENTRY_V3_HEADER_BYTES {
            return None;
        }
        let leaf_index = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let customer_tag = digest_from_bytes(&bytes[8..40])?;
        if customer_tag == [Fp::ZERO; 4] {
            return None;
        }
        let balance_bits = u128::from_le_bytes(bytes[40..56].try_into().ok()?);
        if balance_bits > MAX_SOLVENCY_VALUE {
            return None;
        }
        let mut salt = [Fp::ZERO; 3];
        for (i, slot) in salt.iter_mut().enumerate() {
            let start = 56usize.checked_add(i.checked_mul(8)?)?;
            let end = start.checked_add(8)?;
            let raw = u64::from_le_bytes(bytes.get(start..end)?.try_into().ok()?);
            if raw >= P {
                return None;
            }
            *slot = Fp::new(raw);
        }
        let depth_u32 = u32::from_le_bytes(bytes.get(80..84)?.try_into().ok()?);
        let depth = depth_u32 as usize;
        if !(1..=MAX_CUSTOMER_TREE_DEPTH).contains(&depth) {
            return None;
        }
        if leaf_index.checked_shr(depth_u32).unwrap_or(0) != 0 {
            return None;
        }
        let expected_len = CUSTOMER_ENTRY_V3_HEADER_BYTES
            .checked_add(depth.checked_mul(PQ_CUSTOMER_SUM_SIBLING_V3_BYTES)?)?;
        if bytes.len() != expected_len {
            return None;
        }
        let mut siblings = Vec::with_capacity(depth);
        for i in 0..depth {
            let start = CUSTOMER_ENTRY_V3_HEADER_BYTES
                .checked_add(i.checked_mul(PQ_CUSTOMER_SUM_SIBLING_V3_BYTES)?)?;
            let end = start.checked_add(PQ_CUSTOMER_SUM_SIBLING_V3_BYTES)?;
            siblings.push(PqCustomerSumSiblingV3::from_bytes(bytes.get(start..end)?)?);
        }
        Some(Self {
            leaf_index,
            customer_tag,
            balance_bits,
            salt,
            siblings,
        })
    }

    /// Verifies that this customer's `(customer_tag, balance_bits, salt)` is committed at its
    /// canonical `leaf_index` inside `expected_root`, enforcing [`MAX_SOLVENCY_VALUE`] and exact
    /// checked addition at every level.
    #[must_use]
    pub fn verify_against_root(&self, expected_root: &Digest) -> bool {
        let Ok(depth_u32) = u32::try_from(self.siblings.len()) else {
            return false;
        };
        if self.customer_tag == [Fp::ZERO; 4]
            || self.balance_bits > MAX_SOLVENCY_VALUE
            || !(1..=MAX_CUSTOMER_TREE_DEPTH).contains(&self.siblings.len())
            || self.leaf_index.checked_shr(depth_u32).unwrap_or(0) != 0
        {
            return false;
        }
        let Some(mut cur_hash) =
            customer_leaf_commitment_v3(&self.customer_tag, self.balance_bits, &self.salt)
        else {
            return false;
        };
        let mut cur_sum = self.balance_bits;
        let mut idx = self.leaf_index;
        for sib in &self.siblings {
            let merged = if (idx & 1) == 0 {
                rpo_merge_sum_v3(&cur_hash, cur_sum, &sib.hash, sib.sum_bits)
            } else {
                rpo_merge_sum_v3(&sib.hash, sib.sum_bits, &cur_hash, cur_sum)
            };
            let Some((parent_hash, parent_sum)) = merged else {
                return false;
            };
            cur_hash = parent_hash;
            cur_sum = parent_sum;
            idx >>= 1;
        }
        if idx != 0 {
            return false;
        }
        let actual = digest_bytes(&cur_hash);
        let expected = digest_bytes(expected_root);
        ct_eq_slice(&actual, &expected)
    }
}

/// Verifies a V3 customer Merkle-sum inclusion proof against `expected_root`.
#[inline]
#[must_use]
pub fn verify_customer_inclusion_v3(
    entry: &PqCustomerReserveEntryV3,
    expected_root: &Digest,
) -> bool {
    entry.verify_against_root(expected_root)
}

/// Built V3 `RPO-256` Merkle-sum customer liability tree supporting `u128` balances up to
/// [`MAX_SOLVENCY_VALUE`] (`2^120 - 1`).
///
/// # Examples
///
/// ```
/// use xcr_stark::field::Fp;
/// use xcr_stark_circuits::pq_reserves::{PqCustomerTreeV3, verify_customer_inclusion_v3};
///
/// let customers = [
///     ([Fp::new(1); 4], 1_000u128, [Fp::new(11); 3]),
///     ([Fp::new(2); 4], 2_500u128, [Fp::new(22); 3]),
/// ];
/// let tree = PqCustomerTreeV3::build(&customers).unwrap();
/// assert_eq!(tree.total_liabilities, 3_500);
/// let proof = tree.prove_index(0, customers[0].0, customers[0].1, customers[0].2).unwrap();
/// assert!(verify_customer_inclusion_v3(&proof, &tree.root));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCustomerTreeV3 {
    pub root: Digest,
    pub total_liabilities: u128,
    root_children_digest: Digest,
    left_sum_bits: u128,
    right_sum_bits: u128,
    customer_count: usize,
    levels: Vec<Vec<(Digest, u128)>>,
}

impl PqCustomerTreeV3 {
    /// Builds the V3 customer tree without materializing all `N` individual opening proofs.
    /// Call [`Self::prove_index`] on demand to serve any customer's opening in `O(log N)`.
    pub fn build(customers: &[(Digest, u128, [Fp; 3])]) -> Result<Self, &'static str> {
        if customers.is_empty() {
            return Err("at least one customer liability entry is required");
        }
        if customers.len() > (1usize << 31) {
            return Err("customer count exceeds canonical Merkle-sum tree capacity");
        }
        if customers.iter().any(|(tag, _, _)| *tag == [Fp::ZERO; 4]) {
            return Err("all-zero customer tag is reserved for internal tree padding");
        }

        let mut sorted_tags: Vec<[u8; 32]> = customers
            .iter()
            .map(|(tag, _, _)| digest_bytes(tag))
            .collect();
        sorted_tags.sort_unstable();
        if sorted_tags.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate customer tag in liability tree");
        }

        let mut total: u128 = 0;
        for &(_, bal, _) in customers {
            if bal > MAX_SOLVENCY_VALUE {
                return Err("customer balance exceeds 120-bit bound");
            }
            total = total
                .checked_add(bal)
                .filter(|&v| v <= MAX_SOLVENCY_VALUE)
                .ok_or("total customer liabilities exceed 120-bit STARK bound")?;
        }

        let padded = customers.len().max(2).next_power_of_two();
        let mut leaf_level = Vec::with_capacity(padded);
        for &(tag, bal, salt) in customers {
            let leaf = customer_leaf_commitment_v3(&tag, bal, &salt)
                .ok_or("customer balance exceeds 120-bit bound")?;
            leaf_level.push((leaf, bal));
        }
        let empty_leaf = customer_leaf_commitment_v3(&[Fp::ZERO; 4], 0, &[Fp::ZERO; 3])
            .ok_or("failed to compute empty leaf commitment")?;
        leaf_level.resize(padded, (empty_leaf, 0));

        let mut levels = vec![leaf_level];
        let mut root_children_digest = [Fp::ZERO; 4];
        let mut left_sum_bits = 0u128;
        let mut right_sum_bits = 0u128;
        while let Some(prev) = levels.last() {
            if prev.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                let (l_hash, l_sum) = pair[0];
                let (r_hash, r_sum) = pair[1];
                let (p_hash, p_sum) = merge_customer_sum_nodes_v3(&l_hash, l_sum, &r_hash, r_sum)
                    .ok_or("Merkle-sum node overflowed 120-bit STARK bound")?;
                if prev.len() == 2 {
                    root_children_digest = merge_customer_nodes_v3(&l_hash, &r_hash);
                    left_sum_bits = l_sum;
                    right_sum_bits = r_sum;
                }
                next.push((p_hash, p_sum));
            }
            levels.push(next);
        }

        let (root, root_sum) = levels
            .last()
            .and_then(|lvl| lvl.first().copied())
            .ok_or("customer liability tree is empty")?;
        debug_assert_eq!(root_sum, total);
        Ok(Self {
            root,
            total_liabilities: total,
            root_children_digest,
            left_sum_bits,
            right_sum_bits,
            customer_count: customers.len(),
            levels,
        })
    }

    /// Generates the V3 Merkle-sum inclusion proof for customer `index` on demand in `O(log N)`.
    pub fn prove_index(
        &self,
        index: usize,
        customer_tag: Digest,
        balance_bits: u128,
        salt: [Fp; 3],
    ) -> Option<PqCustomerReserveEntryV3> {
        if index >= self.customer_count || self.levels.len() < 2 {
            return None;
        }
        let leaf_hash = customer_leaf_commitment_v3(&customer_tag, balance_bits, &salt)?;
        if self.levels[0][index] != (leaf_hash, balance_bits) {
            return None;
        }
        let depth = self.levels.len() - 1;
        let mut siblings = Vec::with_capacity(depth);
        let mut idx = index;
        for level in self.levels.iter().take(depth) {
            let (hash, sum_bits) = level[idx ^ 1];
            siblings.push(PqCustomerSumSiblingV3 { hash, sum_bits });
            idx >>= 1;
        }
        Some(PqCustomerReserveEntryV3 {
            leaf_index: u64::try_from(index).ok()?,
            customer_tag,
            balance_bits,
            salt,
            siblings,
        })
    }
}

/// Builds a V3 binary `RPO-256` Merkle-sum customer liability tree and returns
/// `(tree, customer_entries)`.
pub fn build_pq_customer_tree_v3(
    customers: &[(Digest, u128, [Fp; 3])],
) -> Result<(PqCustomerTreeV3, Vec<PqCustomerReserveEntryV3>), &'static str> {
    let tree = PqCustomerTreeV3::build(customers)?;
    let mut entries = Vec::with_capacity(customers.len());
    for (i, &(tag, bal, salt)) in customers.iter().enumerate() {
        entries.push(
            tree.prove_index(i, tag, bal, salt)
                .ok_or("failed to build customer inclusion entry")?,
        );
    }
    Ok((tree, entries))
}

/// Public statement proven by [`PqSolvencyProofV3`]. Uses the same 128-byte layout as V2 while
/// allowing `public_assets_bits` up to [`MAX_SOLVENCY_VALUE`] (`2^120 - 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSolvencyStatementV3 {
    pub customer_tree_root: Digest,
    pub liability_commitment: Digest,
    pub public_assets_bits: u128,
    pub timestamp_unix: u64,
    pub epoch: u64,
    pub custodian_id: [u8; 32],
}

impl PqSolvencyStatementV3 {
    /// Canonical 128-byte encoding.
    pub fn to_bytes(&self) -> [u8; PQ_SOLVENCY_STATEMENT_BYTES] {
        let mut out = [0u8; PQ_SOLVENCY_STATEMENT_BYTES];
        out[0..32].copy_from_slice(&digest_bytes(&self.customer_tree_root));
        out[32..64].copy_from_slice(&digest_bytes(&self.liability_commitment));
        out[64..80].copy_from_slice(&self.public_assets_bits.to_le_bytes());
        out[80..88].copy_from_slice(&self.timestamp_unix.to_le_bytes());
        out[88..96].copy_from_slice(&self.epoch.to_le_bytes());
        out[96..128].copy_from_slice(&self.custodian_id);
        out
    }

    /// Parses a canonical 128-byte statement, rejecting non-canonical field elements or
    /// `public_assets_bits > MAX_SOLVENCY_VALUE`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PQ_SOLVENCY_STATEMENT_BYTES {
            return None;
        }
        let customer_tree_root = digest_from_bytes(&bytes[0..32])?;
        let liability_commitment = digest_from_bytes(&bytes[32..64])?;
        let public_assets_bits = u128::from_le_bytes(bytes[64..80].try_into().ok()?);
        if public_assets_bits > MAX_SOLVENCY_VALUE {
            return None;
        }
        let timestamp_unix = u64::from_le_bytes(bytes[80..88].try_into().ok()?);
        let epoch = u64::from_le_bytes(bytes[88..96].try_into().ok()?);
        let custodian_id: [u8; 32] = bytes[96..128].try_into().ok()?;
        Some(Self {
            customer_tree_root,
            liability_commitment,
            public_assets_bits,
            timestamp_unix,
            epoch,
            custodian_id,
        })
    }
}

/// V3 post-quantum STARK proof that the Merkle-sum root `customer_tree_root` satisfies
/// `0 <= total_liabilities <= public_assets_bits <= MAX_SOLVENCY_VALUE` (supporting both suite
/// `0x01` SHA-256 and PQ-128 suite `0x02` SHA3-384).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSolvencyProofV3 {
    pub statement: PqSolvencyStatementV3,
    pub stark_proof: StarkProof,
    /// Optional PQ-128 suite `0x02` (SHA3-384, `StarkParams::PQ_128`) proof.
    pub stark_proof_384: Option<StarkProof384>,
}

impl PqSolvencyProofV3 {
    /// Active proof suite identifier (`0x01` SHA-256 or `0x02` SHA3-384).
    pub fn suite_id(&self) -> u8 {
        if self.stark_proof_384.is_some() {
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        } else {
            PROOF_SUITE_GOLDILOCKS_SHA256_V1
        }
    }

    /// Wraps the inner STARK proof in a versioned [`ProofEnvelope`].
    pub fn to_envelope(&self) -> ProofEnvelope {
        if let Some(ref p384) = self.stark_proof_384 {
            ProofEnvelope::from_stark_proof_384(p384)
        } else {
            ProofEnvelope::from_stark_proof(&self.stark_proof)
        }
    }

    /// Deterministic byte encoding (`128-byte statement || StarkProof::to_bytes()` for suite `0x01`,
    /// or `128-byte statement || PQ_SOLVENCY_SUITE_384_TAG || StarkProof384::to_bytes()` for
    /// suite `0x02`).
    pub fn to_bytes(&self) -> Vec<u8> {
        if let Some(ref p384) = self.stark_proof_384 {
            let proof_bytes = p384.to_bytes();
            let mut out = Vec::with_capacity(
                PQ_SOLVENCY_STATEMENT_BYTES + PQ_SOLVENCY_SUITE_384_TAG.len() + proof_bytes.len(),
            );
            out.extend_from_slice(&self.statement.to_bytes());
            out.extend_from_slice(&PQ_SOLVENCY_SUITE_384_TAG);
            out.extend_from_slice(&proof_bytes);
            out
        } else {
            let proof_bytes = self.stark_proof.to_bytes();
            let mut out = Vec::with_capacity(PQ_SOLVENCY_STATEMENT_BYTES + proof_bytes.len());
            out.extend_from_slice(&self.statement.to_bytes());
            out.extend_from_slice(&proof_bytes);
            out
        }
    }

    /// Parses a [`PqSolvencyProofV3`] encoded by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < PQ_SOLVENCY_STATEMENT_BYTES {
            return None;
        }
        let statement = PqSolvencyStatementV3::from_bytes(&bytes[..PQ_SOLVENCY_STATEMENT_BYTES])?;
        let rest = &bytes[PQ_SOLVENCY_STATEMENT_BYTES..];
        if let Some(tail) = rest.strip_prefix(&PQ_SOLVENCY_SUITE_384_TAG) {
            let p384 = StarkProof384::from_bytes(tail)?;
            return Some(Self {
                statement,
                stark_proof: empty_stark_proof(),
                stark_proof_384: Some(p384),
            });
        }
        let stark_proof = StarkProof::from_bytes(rest)?;
        Some(Self {
            statement,
            stark_proof,
            stark_proof_384: None,
        })
    }
}

/// Post-quantum STARK solvency AIR (V3) proving exact 120-bit solvency via `2×60-bit` limbs
/// (`32` columns, `64` trace rows, `52` degree-`8` constraints).
///
/// Construct via [`PqSolvencyAirV3::new`] so `public_assets_bits <= MAX_SOLVENCY_VALUE` is
/// enforced before entering [`Air::evaluate`] or [`Air::boundaries`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSolvencyAirV3 {
    statement: PqSolvencyStatementV3,
}

impl PqSolvencyAirV3 {
    /// Validates `statement.public_assets_bits <= MAX_SOLVENCY_VALUE` and constructs the V3 AIR.
    pub fn new(statement: PqSolvencyStatementV3) -> Option<Self> {
        if statement.public_assets_bits > MAX_SOLVENCY_VALUE {
            return None;
        }
        Some(Self { statement })
    }

    /// Returns the validated public statement bound into this AIR.
    pub const fn statement(&self) -> &PqSolvencyStatementV3 {
        &self.statement
    }
}

impl xcr_stark::__sealed::Sealed for PqSolvencyAirV3 {}

impl Air for PqSolvencyAirV3 {
    fn id(&self) -> &'static str {
        PQ_SOLVENCY_AIR_ID_NEXT
    }

    fn width(&self) -> usize {
        TRACE_WIDTH_V3
    }

    fn trace_rows(&self) -> usize {
        TRACE_ROWS
    }

    fn constraint_degree(&self) -> usize {
        8
    }

    fn num_constraints(&self) -> usize {
        // 12 RPO round constraints (Cycles 0, 1, 2)
        // + 4 Cycle 0 -> Cycle 1 capacity carry (`row 7 -> row 8`)
        // + 7 bit booleanity (`l_lo, l_hi, r_lo, r_hi, p_lo, s_lo, s_hi`)
        // + 7 60-bit MSB-to-LSB accumulators
        // + 5 constant holds (`l_lo, l_hi, r_lo, r_hi, c_sum`)
        // + 2 carry booleanity (`c_sum` everywhere, `c_solv` at row 60)
        // + 4 row-0 links (`cur[4..8] == l_lo, l_hi, r_lo, r_hi`)
        // + 2 row-8 links (`cur[0..2] == p_lo_expr, p_hi_expr`)
        // + 2 row-16 links (`cur[0..2] == p_lo_expr, p_hi_expr`)
        // + 7 row-60 links (5 accumulator-to-const + 2 limb solvency equations)
        // = 52 constraints.
        52
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();

        // Cycle 0 (`0..7`) + Cycle 1 (`8..15`) hash the 10-element Merkle-sum root;
        // Cycle 2 (`16..23`) hashes the 7-element liability commitment.
        let mut rpo_active = vec![Fp::ZERO; TRACE_ROWS];
        for cycle_idx in 0..3 {
            let start = cycle_idx * CYCLE;
            for slot in rpo_active.iter_mut().skip(start).take(NUM_ROUNDS) {
                *slot = Fp::ONE;
            }
        }

        let mut bits_active = vec![Fp::ZERO; TRACE_ROWS];
        for slot in bits_active.iter_mut().take(VALUE_BITS) {
            *slot = Fp::ONE;
        }

        let mut at_row0 = vec![Fp::ZERO; TRACE_ROWS];
        at_row0[0] = Fp::ONE;
        let mut at_row7 = vec![Fp::ZERO; TRACE_ROWS];
        at_row7[NUM_ROUNDS] = Fp::ONE;
        let mut at_row8 = vec![Fp::ZERO; TRACE_ROWS];
        at_row8[CYCLE] = Fp::ONE;
        let mut at_row16 = vec![Fp::ZERO; TRACE_ROWS];
        at_row16[2 * CYCLE] = Fp::ONE;
        let mut at_row60 = vec![Fp::ZERO; TRACE_ROWS];
        at_row60[VALUE_BITS] = Fp::ONE;

        cols.push(rpo_active);
        cols.push(bits_active);
        cols.push(at_row0);
        cols.push(at_row7);
        cols.push(at_row8);
        cols.push(at_row16);
        cols.push(at_row60);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], periodic: &[E], out: &mut [E]) {
        let ark1 = &periodic[1..1 + STATE_WIDTH];
        let ark2 = &periodic[1 + STATE_WIDTH..1 + 2 * STATE_WIDTH];
        let k_rpo = periodic[P_V3_RPO_ACTIVE];
        let k_bits = periodic[P_V3_BITS_ACTIVE];
        let k_row0 = periodic[P_V3_AT_ROW0];
        let k_row7 = periodic[P_V3_AT_ROW7];
        let k_row8 = periodic[P_V3_AT_ROW8];
        let k_row16 = periodic[P_V3_AT_ROW16];
        let k_row60 = periodic[P_V3_AT_ROW60];

        let rpo_c = round_constraints(cur, next, ark1, ark2);
        for j in 0..STATE_WIDTH {
            out[j] = rpo_c[j] * k_rpo;
        }

        // Carry RPO capacity `[8..12]` across the Cycle 0 -> Cycle 1 overwrite boundary (`row 7 -> 8`).
        for j in 0..4 {
            out[12 + j] = k_row7 * (next[CAPACITY_START + j] - cur[CAPACITY_START + j]);
        }

        let one = E::from(Fp::ONE);
        let two = E::from(Fp::new(2));
        let two_pow_60 = E::from(Fp::new(TWO_POW_60));
        let hold_bits = one - k_bits;

        for (idx, &(acc, bit)) in V3_LIMB_COLS.iter().enumerate() {
            out[16 + idx] = cur[bit] * (cur[bit] - one);
            out[23 + idx] = k_bits * (next[acc] - (cur[acc] * two + cur[bit]))
                + hold_bits * (next[acc] - cur[acc]);
        }

        for (idx, &col) in V3_CONST_COLS.iter().enumerate() {
            out[30 + idx] = next[col] - cur[col];
        }

        out[35] = cur[COL_V3_C_SUM] * (cur[COL_V3_C_SUM] - one);
        out[36] = k_row60 * cur[COL_V3_C_SOLV] * (cur[COL_V3_C_SOLV] - one);

        let p_lo_expr =
            cur[COL_V3_L_LO_CONST] + cur[COL_V3_R_LO_CONST] - cur[COL_V3_C_SUM] * two_pow_60;
        let p_hi_expr = cur[COL_V3_L_HI_CONST] + cur[COL_V3_R_HI_CONST] + cur[COL_V3_C_SUM];

        // Row 0 links Cycle 0 rate `[4..8]` to `[l_lo, l_hi, r_lo, r_hi]`.
        out[37] = k_row0 * (cur[4] - cur[COL_V3_L_LO_CONST]);
        out[38] = k_row0 * (cur[5] - cur[COL_V3_L_HI_CONST]);
        out[39] = k_row0 * (cur[6] - cur[COL_V3_R_LO_CONST]);
        out[40] = k_row0 * (cur[7] - cur[COL_V3_R_HI_CONST]);

        // Row 8 links Cycle 1 overwritten rate `[0..2]` to `[p_lo, p_hi]`.
        out[41] = k_row8 * (cur[0] - p_lo_expr);
        out[42] = k_row8 * (cur[1] - p_hi_expr);

        // Row 16 links Cycle 2 liability commitment input `[0..2]` to `[p_lo, p_hi]`.
        out[43] = k_row16 * (cur[0] - p_lo_expr);
        out[44] = k_row16 * (cur[1] - p_hi_expr);

        // Row 60 links 60-bit accumulators and enforces exact solvency over Z:
        //   l_lo + r_lo = p_lo + c_sum * 2^60  (both sides <= 2^61 - 1 < p)
        //   p_hi = l_hi + r_hi + c_sum         (<= 2^61 - 1 < p)
        //   p_lo + s_lo = assets_lo + c_solv * 2^60
        //   p_hi + s_hi + c_solv = assets_hi   (<= 3 * 2^60 - 1 < p, forcing p_hi < 2^60)
        let (assets_lo_fp, assets_hi_fp) = split_120(self.statement.public_assets_bits);
        let assets_lo = E::from(assets_lo_fp);
        let assets_hi = E::from(assets_hi_fp);
        out[45] = k_row60 * (cur[COL_V3_ACC_L_LO] - cur[COL_V3_L_LO_CONST]);
        out[46] = k_row60 * (cur[COL_V3_ACC_L_HI] - cur[COL_V3_L_HI_CONST]);
        out[47] = k_row60 * (cur[COL_V3_ACC_R_LO] - cur[COL_V3_R_LO_CONST]);
        out[48] = k_row60 * (cur[COL_V3_ACC_R_HI] - cur[COL_V3_R_HI_CONST]);
        out[49] = k_row60 * (cur[COL_V3_ACC_P_LO] - p_lo_expr);
        out[50] = k_row60
            * (p_lo_expr + cur[COL_V3_ACC_S_LO] - assets_lo - cur[COL_V3_C_SOLV] * two_pow_60);
        out[51] = k_row60 * (p_hi_expr + cur[COL_V3_ACC_S_HI] + cur[COL_V3_C_SOLV] - assets_hi);
    }

    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let mut b = Vec::with_capacity(32);

        // Cycle 0 (`row 0`): `hash_elements_in_domain` for 10 elements sets `cap = [2, DOMAIN, 1, 0]`.
        b.push(BoundaryConstraint {
            column: CAPACITY_START,
            row: 0,
            value: Fp::new(2),
        });
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 1,
            row: 0,
            value: Fp::new(PQ_RES_SUM_DOMAIN_V3),
        });
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 2,
            row: 0,
            value: Fp::ONE,
        });
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 3,
            row: 0,
            value: Fp::ZERO,
        });

        // Cycle 1 (`row 8`): trailing zero padding on rate `[2..8]` after overwriting `[p_lo, p_hi]`.
        for col in 2..rpo::RATE_WIDTH {
            b.push(BoundaryConstraint {
                column: col,
                row: CYCLE,
                value: Fp::ZERO,
            });
        }

        // Cycle 1 output (`row 15`): MUST equal `statement.customer_tree_root`.
        for (j, &val) in self.statement.customer_tree_root.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: j,
                row: CYCLE + NUM_ROUNDS,
                value: val,
            });
        }

        // Cycle 2 (`row 16`): `hash_elements_in_domain` for 7 elements sets `cap = [7, DOMAIN, 1, 0]`
        // and rate `[p_lo, p_hi, blind0, blind1, blind2, assets_lo, assets_hi, 0]`.
        let (assets_lo, assets_hi) = split_120(self.statement.public_assets_bits);
        b.push(BoundaryConstraint {
            column: 5,
            row: 2 * CYCLE,
            value: assets_lo,
        });
        b.push(BoundaryConstraint {
            column: 6,
            row: 2 * CYCLE,
            value: assets_hi,
        });
        b.push(BoundaryConstraint {
            column: 7,
            row: 2 * CYCLE,
            value: Fp::ZERO,
        });
        b.push(BoundaryConstraint {
            column: CAPACITY_START,
            row: 2 * CYCLE,
            value: Fp::new(7),
        });
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 1,
            row: 2 * CYCLE,
            value: Fp::new(PQ_SOLVENCY_DOMAIN_V3),
        });
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 2,
            row: 2 * CYCLE,
            value: Fp::ONE,
        });
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 3,
            row: 2 * CYCLE,
            value: Fp::ZERO,
        });

        // Cycle 2 output (`row 23`): MUST equal `statement.liability_commitment`.
        for (j, &val) in self.statement.liability_commitment.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: j,
                row: 2 * CYCLE + NUM_ROUNDS,
                value: val,
            });
        }

        // All 7 accumulators start at 0 at row 0.
        for &(acc, _) in &V3_LIMB_COLS {
            b.push(BoundaryConstraint {
                column: acc,
                row: 0,
                value: Fp::ZERO,
            });
        }

        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        self.statement.to_bytes().to_vec()
    }
}

/// Unbiased rejection-sampled derivation of 3 Goldilocks blinding field elements for V3,
/// domain-separated from V2 via the length-prefixed `PQ_SOLVENCY_AIR_ID_NEXT` part.
fn derive_unbiased_blind_v3(blind_seed: &[u8; 32]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    let mut counter = 0u64;
    let mut idx = 0usize;
    while idx < 3 {
        let mut digest = domain_hash(
            "XCR.PQ_RESERVES.BLIND.V2",
            &[
                PQ_SOLVENCY_AIR_ID_NEXT.as_bytes(),
                blind_seed,
                &counter.to_le_bytes(),
            ],
        );
        counter += 1;
        for chunk in digest.0.as_chunks::<8>().0 {
            let candidate = u64::from_le_bytes(*chunk);
            if candidate < P && idx < 3 {
                out[idx] = Fp::new(candidate);
                idx += 1;
            }
        }
        zeroize_bytes(&mut digest.0);
    }
    out
}

struct TraceWitnessV3<'a> {
    root_children_digest: &'a Digest,
    l_lo: u64,
    l_hi: u64,
    r_lo: u64,
    r_hi: u64,
    p_lo: u64,
    p_hi: u64,
    s_lo: u64,
    s_hi: u64,
    c_sum: u64,
    c_solv: u64,
    blind: &'a [Fp; 3],
    assets_lo: u64,
    assets_hi: u64,
}

fn build_solvency_trace_v3(w: &TraceWitnessV3<'_>) -> Vec<Vec<Fp>> {
    let mut cols: Vec<Vec<Fp>> = (0..TRACE_WIDTH_V3)
        .map(|_| vec![Fp::ZERO; TRACE_ROWS])
        .collect();

    let mut row_states = [[Fp::ZERO; STATE_WIDTH]; TRACE_ROWS];

    // Cycle 0 (`rows 0..=7`): first permutation of 10-element `hash_sum_node_v3`.
    let mut state0 = [Fp::ZERO; STATE_WIDTH];
    state0[..4].copy_from_slice(w.root_children_digest);
    state0[4] = Fp::new(w.l_lo);
    state0[5] = Fp::new(w.l_hi);
    state0[6] = Fp::new(w.r_lo);
    state0[7] = Fp::new(w.r_hi);
    state0[CAPACITY_START] = Fp::new(2);
    state0[CAPACITY_START + 1] = Fp::new(PQ_RES_SUM_DOMAIN_V3);
    state0[CAPACITY_START + 2] = Fp::ONE;
    for (r, slot) in row_states[..CYCLE].iter_mut().enumerate() {
        *slot = state0;
        if r < NUM_ROUNDS {
            rpo::apply_round(&mut state0, r);
        }
    }

    // Cycle 1 (`rows 8..=15`): overwrite rate with `[p_lo, p_hi, 0, 0, 0, 0, 0, 0]`, keep `cap[8..12]`.
    let mut state1 = state0;
    zeroize_slice(&mut state0);
    state1[0] = Fp::new(w.p_lo);
    state1[1] = Fp::new(w.p_hi);
    state1[2..rpo::RATE_WIDTH].fill(Fp::ZERO);
    for (r, slot) in row_states[CYCLE..2 * CYCLE].iter_mut().enumerate() {
        *slot = state1;
        if r < NUM_ROUNDS {
            rpo::apply_round(&mut state1, r);
        }
    }
    zeroize_slice(&mut state1);

    // Cycle 2 (`rows 16..=23`, held across `23..64`): 7-element `solvency_liability_commitment_v3`.
    let mut state2 = [Fp::ZERO; STATE_WIDTH];
    state2[0] = Fp::new(w.p_lo);
    state2[1] = Fp::new(w.p_hi);
    state2[2] = w.blind[0];
    state2[3] = w.blind[1];
    state2[4] = w.blind[2];
    state2[5] = Fp::new(w.assets_lo);
    state2[6] = Fp::new(w.assets_hi);
    state2[CAPACITY_START] = Fp::new(7);
    state2[CAPACITY_START + 1] = Fp::new(PQ_SOLVENCY_DOMAIN_V3);
    state2[CAPACITY_START + 2] = Fp::ONE;
    for (offset, slot) in row_states[2 * CYCLE..].iter_mut().enumerate() {
        *slot = state2;
        if offset < NUM_ROUNDS {
            rpo::apply_round(&mut state2, offset);
        }
    }
    zeroize_slice(&mut state2);

    for (j, col) in cols[..STATE_WIDTH].iter_mut().enumerate() {
        for (cell, row) in col.iter_mut().zip(row_states.iter()) {
            *cell = row[j];
        }
    }
    for row in &mut row_states {
        zeroize_slice(row);
    }

    let limbs = [w.l_lo, w.l_hi, w.r_lo, w.r_hi, w.p_lo, w.s_lo, w.s_hi];
    let mut accs = [0u64; 7];
    for r in 0..TRACE_ROWS {
        for (idx, &(acc_col, bit_col)) in V3_LIMB_COLS.iter().enumerate() {
            cols[acc_col][r] = Fp::new(accs[idx]);
            if r < VALUE_BITS {
                let shift = VALUE_BITS - 1 - r;
                let bit = (limbs[idx] >> shift) & 1;
                cols[bit_col][r] = Fp::new(bit);
                accs[idx] = (accs[idx] << 1) | bit;
            }
        }
        cols[COL_V3_L_LO_CONST][r] = Fp::new(w.l_lo);
        cols[COL_V3_L_HI_CONST][r] = Fp::new(w.l_hi);
        cols[COL_V3_R_LO_CONST][r] = Fp::new(w.r_lo);
        cols[COL_V3_R_HI_CONST][r] = Fp::new(w.r_hi);
        cols[COL_V3_C_SUM][r] = Fp::new(w.c_sum);
        cols[COL_V3_C_SOLV][r] = Fp::new(w.c_solv);
    }

    cols
}

#[allow(clippy::too_many_arguments)]
fn prove_solvency_v3_inner(
    customer_tree: &PqCustomerTreeV3,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    blind_seed: &[u8; 32],
    params: &StarkParams,
    pq128: bool,
) -> Result<PqSolvencyProofV3, StarkError> {
    let total = customer_tree.total_liabilities;
    if total > MAX_SOLVENCY_VALUE {
        return Err(StarkError::InvalidTrace(
            "total customer liabilities exceed 120-bit STARK bound",
        ));
    }
    if public_assets_bits > MAX_SOLVENCY_VALUE {
        return Err(StarkError::InvalidTrace(
            "public assets exceed 120-bit STARK bound",
        ));
    }
    if customer_tree.left_sum_bits > MAX_SOLVENCY_VALUE
        || customer_tree.right_sum_bits > MAX_SOLVENCY_VALUE
        || customer_tree
            .left_sum_bits
            .checked_add(customer_tree.right_sum_bits)
            != Some(total)
    {
        return Err(StarkError::InvalidTrace(
            "customer Merkle-sum witness sums are inconsistent or exceed 120-bit bound",
        ));
    }
    let expected_root = hash_sum_node_v3(
        &customer_tree.root_children_digest,
        customer_tree.left_sum_bits,
        customer_tree.right_sum_bits,
        total,
    );
    if !ct_eq_slice(
        &digest_bytes(&expected_root),
        &digest_bytes(&customer_tree.root),
    ) {
        return Err(StarkError::InvalidTrace(
            "customer Merkle-sum root does not match its root compression witness",
        ));
    }
    if total > public_assets_bits {
        return Err(StarkError::InvalidTrace(
            "insolvent (`total_liabilities > public_assets_bits`)",
        ));
    }

    let surplus = public_assets_bits - total;
    let mut blind_fp4 = derive_unbiased_blind_v3(blind_seed);
    let mut blind = [blind_fp4[0], blind_fp4[1], blind_fp4[2]];
    let liability_commitment = solvency_liability_commitment_v3(total, &blind, public_assets_bits)
        .ok_or(StarkError::InvalidTrace(
            "solvency inputs exceed 120-bit STARK bound",
        ))?;

    let statement = PqSolvencyStatementV3 {
        customer_tree_root: customer_tree.root,
        liability_commitment,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
    };

    let (l_lo, l_hi) = split_120_u64(customer_tree.left_sum_bits);
    let (r_lo, r_hi) = split_120_u64(customer_tree.right_sum_bits);
    let (p_lo, p_hi) = split_120_u64(total);
    let (s_lo, s_hi) = split_120_u64(surplus);
    let (assets_lo, assets_hi) = split_120_u64(public_assets_bits);
    let c_sum = u64::from(l_lo + r_lo >= TWO_POW_60);
    let c_solv = u64::from(p_lo + s_lo >= TWO_POW_60);

    debug_assert_eq!(l_lo + r_lo, p_lo + c_sum * TWO_POW_60);
    debug_assert_eq!(l_hi + r_hi + c_sum, p_hi);
    debug_assert_eq!(p_lo + s_lo, assets_lo + c_solv * TWO_POW_60);
    debug_assert_eq!(p_hi + s_hi + c_solv, assets_hi);

    let mut cols = build_solvency_trace_v3(&TraceWitnessV3 {
        root_children_digest: &customer_tree.root_children_digest,
        l_lo,
        l_hi,
        r_lo,
        r_hi,
        p_lo,
        p_hi,
        s_lo,
        s_hi,
        c_sum,
        c_solv,
        blind: &blind,
        assets_lo,
        assets_hi,
    });
    zeroize_fp4(&mut blind_fp4);
    zeroize_slice(&mut blind);

    let stmt_bytes = statement.to_bytes();
    let mut stark_seed = domain_hash(
        "XCR.PQ_RESERVES.STARK_MASK.V2",
        &[PQ_SOLVENCY_AIR_ID_NEXT.as_bytes(), blind_seed, &stmt_bytes],
    );
    let air = PqSolvencyAirV3::new(statement).ok_or(StarkError::InvalidTrace(
        "public assets exceed 120-bit STARK bound",
    ))?;

    let out = if pq128 {
        let res = prove_384(&air, &cols, params, stark_seed.0);
        zeroize_bytes(&mut stark_seed.0);
        for col in &mut cols {
            zeroize_slice(col);
        }
        let p384 = res?;
        PqSolvencyProofV3 {
            statement,
            stark_proof: empty_stark_proof(),
            stark_proof_384: Some(p384),
        }
    } else {
        let res = prove(&air, &cols, params, stark_seed.0);
        zeroize_bytes(&mut stark_seed.0);
        for col in &mut cols {
            zeroize_slice(col);
        }
        let stark_proof = res?;
        PqSolvencyProofV3 {
            statement,
            stark_proof,
            stark_proof_384: None,
        }
    };
    Ok(out)
}

/// Generates a deterministic V3 post-quantum STARK solvency proof (suite `0x01`) under explicit
/// [`StarkParams`], proving `0 <= total_liabilities <= public_assets_bits <= MAX_SOLVENCY_VALUE`.
pub fn prove_solvency_v3_with_params(
    customer_tree: &PqCustomerTreeV3,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    blind_seed: &[u8; 32],
    params: &StarkParams,
) -> Result<PqSolvencyProofV3, StarkError> {
    prove_solvency_v3_inner(
        customer_tree,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
        blind_seed,
        params,
        false,
    )
}

/// Generates a deterministic V3 post-quantum STARK solvency proof (PQ-128 suite `0x02`, SHA3-384)
/// under explicit [`StarkParams`].
pub fn prove_solvency_v3_pq128_with_params(
    customer_tree: &PqCustomerTreeV3,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    blind_seed: &[u8; 32],
    params: &StarkParams,
) -> Result<PqSolvencyProofV3, StarkError> {
    prove_solvency_v3_inner(
        customer_tree,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
        blind_seed,
        params,
        true,
    )
}

/// Generates a deterministic V3 post-quantum STARK solvency proof (suite `0x01`) under
/// [`StarkParams::DEFAULT`].
pub fn prove_solvency_v3(
    customer_tree: &PqCustomerTreeV3,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    blind_seed: &[u8; 32],
) -> Result<PqSolvencyProofV3, StarkError> {
    prove_solvency_v3_with_params(
        customer_tree,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
        blind_seed,
        &StarkParams::DEFAULT,
    )
}

/// Generates a deterministic V3 post-quantum STARK solvency proof (PQ-128 suite `0x02`, SHA3-384)
/// under [`StarkParams::PQ_128`].
pub fn prove_solvency_v3_pq128(
    customer_tree: &PqCustomerTreeV3,
    public_assets_bits: u128,
    timestamp_unix: u64,
    epoch: u64,
    custodian_id: [u8; 32],
    blind_seed: &[u8; 32],
) -> Result<PqSolvencyProofV3, StarkError> {
    prove_solvency_v3_pq128_with_params(
        customer_tree,
        public_assets_bits,
        timestamp_unix,
        epoch,
        custodian_id,
        blind_seed,
        &StarkParams::PQ_128,
    )
}

/// Verifies a V3 post-quantum STARK solvency proof under explicit [`StarkParams`], dispatching
/// suite `0x01` (SHA-256) and suite `0x02` (SHA3-384).
pub fn verify_solvency_v3_with_params(
    proof: &PqSolvencyProofV3,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    let air = PqSolvencyAirV3::new(proof.statement).ok_or(VerifyError::BadStatement)?;
    if let Some(ref p384) = proof.stark_proof_384 {
        verify_384(&air, p384, params)
    } else {
        verify(&air, &proof.stark_proof, params)
    }
}

/// Verifies a V3 post-quantum STARK solvency proof, dispatching suite `0x01`
/// (`StarkParams::DEFAULT`) and PQ-128 suite `0x02` (`StarkParams::PQ_128`).
pub fn verify_solvency_v3(proof: &PqSolvencyProofV3) -> Result<(), VerifyError> {
    if proof.stark_proof_384.is_some() {
        verify_solvency_v3_with_params(proof, &StarkParams::PQ_128)
    } else {
        verify_solvency_v3_with_params(proof, &StarkParams::DEFAULT)
    }
}

/// Suite-pinned verifier requiring a PQ-128 (suite `0x02`, SHA3-384, `StarkParams::PQ_128`)
/// `PqSolvencyProofV3`; rejects suite `0x01` downgrades with [`VerifyError::BadStatement`].
pub fn verify_solvency_v3_pq128(proof: &PqSolvencyProofV3) -> Result<(), VerifyError> {
    let p384 = proof
        .stark_proof_384
        .as_ref()
        .ok_or(VerifyError::BadStatement)?;
    let air = PqSolvencyAirV3::new(proof.statement).ok_or(VerifyError::BadStatement)?;
    verify_384(&air, p384, &StarkParams::PQ_128)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_customers() -> Vec<(Digest, u64, [Fp; 3])> {
        vec![
            (
                [Fp::new(101), Fp::new(1), Fp::ZERO, Fp::ZERO],
                40_000_000,
                [Fp::new(7); 3],
            ),
            (
                [Fp::new(202), Fp::new(2), Fp::ZERO, Fp::ZERO],
                55_000_000,
                [Fp::new(9); 3],
            ),
            (
                [Fp::new(303), Fp::new(3), Fp::ZERO, Fp::ZERO],
                25_000_000,
                [Fp::new(11); 3],
            ),
        ]
    }

    /// XCR-21: upgraded Merkle-sum solvency proofs have at least 100 bits of proven soundness.
    #[cfg(feature = "release-suite")]
    #[test]
    fn solvency_proofs_have_100_proven_bits() {
        let air = PqSolvencyAir {
            statement: PqSolvencyStatement {
                customer_tree_root: [Fp::ONE; 4],
                liability_commitment: [Fp::ONE; 4],
                public_assets_bits: 1,
                timestamp_unix: 1_700_000_000,
                epoch: 10,
                custodian_id: [0xAB; 32],
            },
        };
        #[cfg(feature = "release-suite")]
        {
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "{r:?}");
        }
    }

    #[test]
    fn merkle_sum_tree_rejects_duplicates_tampered_sums_and_index_aliasing() {
        let mut dup = sample_customers();
        dup.push((dup[0].0, 1_000, [Fp::new(99); 3]));
        assert!(build_pq_customer_tree(&dup).is_err());
        assert!(build_pq_customer_tree(&[([Fp::ZERO; 4], 0, [Fp::ZERO; 3])]).is_err());

        let (tree, entries) = build_pq_customer_tree(&sample_customers()).unwrap();
        assert_eq!(tree.total_liabilities, 120_000_000);
        for (i, entry) in entries.iter().enumerate() {
            assert!(entry.verify_against_root(&tree.root));
            assert_eq!(
                tree.prove_index(i, entry.customer_tag, entry.balance_bits, entry.salt),
                Some(entry.clone())
            );
        }
        assert!(
            tree.prove_index(entries.len(), [Fp::ONE; 4], 0, [Fp::ZERO; 3])
                .is_none()
        );

        // Tampering with a sibling's `sum_bits` fails verification:
        let mut bad_sum = entries[0].clone();
        bad_sum.siblings[0].sum_bits ^= 1;
        assert!(!bad_sum.verify_against_root(&tree.root));

        // Overflowing sibling `sum_bits` fails checked addition:
        let mut overflow_sum = entries[0].clone();
        overflow_sum.siblings[0].sum_bits = u64::MAX;
        assert!(!overflow_sum.verify_against_root(&tree.root));

        // Non-canonical high bits in `leaf_index` (`leaf_index >= 2^depth`) are rejected:
        let mut aliased_idx = entries[0].clone();
        aliased_idx.leaf_index |= 1 << entries[0].siblings.len();
        assert!(!aliased_idx.verify_against_root(&tree.root));

        // Empty or over-deep sibling paths are rejected:
        let mut empty_path = entries[0].clone();
        empty_path.siblings.clear();
        assert!(!empty_path.verify_against_root(&tree.root));
    }

    #[test]
    fn insolvent_exchange_cannot_decouple_customer_root_or_wrap_negative_liabilities() {
        let (real_tree, real_entries) = build_pq_customer_tree(&sample_customers()).unwrap();
        assert_eq!(real_tree.total_liabilities, 120_000_000);

        let ts = 1_700_000_123u64;
        let epoch = 42u64;
        let cid = [0x99u8; 32];

        // Solvent custodian (`150` >= `120`) succeeds, and proofs are byte-for-byte deterministic:
        let seed = [0x3c; 32];
        let proof_a = prove_pq_solvency(&real_tree, 150_000_000, ts, epoch, cid, &seed).unwrap();
        let proof_b = prove_pq_solvency(&real_tree, 150_000_000, ts, epoch, cid, &seed).unwrap();
        let bytes_a = proof_a.to_bytes();
        assert_eq!(bytes_a, proof_b.to_bytes());
        assert_eq!(
            PqSolvencyProof::from_bytes(&bytes_a).as_ref(),
            Some(&proof_a)
        );
        assert_eq!(verify_pq_solvency(&proof_a), Ok(()));

        // Cross-snapshot replay (modifying timestamp, epoch, or custodian_id) is rejected:
        let mut replayed = proof_a.clone();
        replayed.statement.epoch += 1;
        assert!(verify_pq_solvency(&replayed).is_err());
        let mut replayed = proof_a.clone();
        replayed.statement.timestamp_unix += 1;
        assert!(verify_pq_solvency(&replayed).is_err());
        let mut replayed = proof_a.clone();
        replayed.statement.custodian_id[0] ^= 1;
        assert!(verify_pq_solvency(&replayed).is_err());

        // Direct shortfall (`100` < `120`) is rejected:
        assert!(prove_pq_solvency(&real_tree, 100_000_000, ts, epoch, cid, &seed).is_err());

        // Regression for Audit Finding F-01 (`CLAIM-SAFE-08`):
        let mut forged_tree = real_tree.clone();
        forged_tree.total_liabilities = 0;
        forged_tree.left_sum_bits = 0;
        forged_tree.right_sum_bits = 0;
        assert!(prove_pq_solvency(&forged_tree, 50_000_000, ts, epoch, cid, &seed).is_err());

        let blind = [Fp::new(11), Fp::new(22), Fp::new(33)];
        let bad_stmt = PqSolvencyStatement {
            customer_tree_root: real_tree.root,
            liability_commitment: solvency_liability_commitment(0, &blind, 50_000_000),
            public_assets_bits: 50_000_000,
            timestamp_unix: ts,
            epoch,
            custodian_id: cid,
        };
        let bad_cols = build_solvency_trace(
            &real_tree.root_children_digest,
            0,
            0,
            0,
            50_000_000,
            &blind,
            50_000_000,
        );
        assert_eq!(
            prove(
                &PqSolvencyAir {
                    statement: bad_stmt
                },
                &bad_cols,
                &StarkParams::DEFAULT,
                [0x55; 32]
            ),
            Err(StarkError::ConstraintsNotSatisfied)
        );

        // Proving against a dummy zero-sum tree and splicing `real_tree.root` onto the statement
        // is rejected:
        let (zero_tree, _) =
            build_pq_customer_tree(&[([Fp::new(999); 4], 0, [Fp::new(1); 3])]).unwrap();
        let zero_proof = prove_pq_solvency(&zero_tree, 50_000_000, ts, epoch, cid, &seed).unwrap();
        assert_eq!(verify_pq_solvency(&zero_proof), Ok(()));
        for entry in &real_entries {
            assert!(!entry.verify_against_root(&zero_proof.statement.customer_tree_root));
        }
        let mut spliced = zero_proof;
        spliced.statement.customer_tree_root = real_tree.root;
        assert!(verify_pq_solvency(&spliced).is_err());
    }

    #[test]
    fn wrong_liability_total_and_swapped_customer_leaf_are_rejected() {
        let (tree, entries) = build_pq_customer_tree(&sample_customers()).unwrap();
        let seed = [0x11; 32];

        let mut short = tree.clone();
        short.total_liabilities = tree.total_liabilities - 1;
        assert!(prove_pq_solvency(&short, 150_000_000, 1, 1, [0; 32], &seed).is_err());

        // Sums that add up, but not to the published root, are still a wrong total.
        let mut rewritten = tree.clone();
        rewritten.total_liabilities = 1;
        rewritten.left_sum_bits = 1;
        rewritten.right_sum_bits = 0;
        assert!(prove_pq_solvency(&rewritten, 1_000, 1, 1, [0; 32], &seed).is_err());

        let mut swapped = entries[0].clone();
        swapped.customer_tag = entries[1].customer_tag;
        swapped.balance_bits = entries[1].balance_bits;
        swapped.salt = entries[1].salt;
        assert!(!swapped.verify_against_root(&tree.root));

        let mut swapped_index = entries[0].clone();
        swapped_index.leaf_index = entries[1].leaf_index;
        assert!(!swapped_index.verify_against_root(&tree.root));

        assert!(entries[0].verify_against_root(&tree.root));
        assert!(entries[1].verify_against_root(&tree.root));
    }

    #[test]
    fn solvency_v3_proofs_have_100_proven_bits() {
        let air = PqSolvencyAirV3::new(PqSolvencyStatementV3 {
            customer_tree_root: [Fp::ONE; 4],
            liability_commitment: [Fp::ONE; 4],
            public_assets_bits: MAX_SOLVENCY_VALUE,
            timestamp_unix: 1_700_000_000,
            epoch: 10,
            custodian_id: [0xAB; 32],
        })
        .unwrap();
        assert_eq!(air.id(), "XCR.STARK.PQ_SOLVENCY_RESERVES.V3");
        assert_eq!(air.width(), 32);
        assert_eq!(air.trace_rows(), 64);
        assert_eq!(air.constraint_degree(), 8);
        assert_eq!(air.num_constraints(), 52);
        #[cfg(feature = "release-suite")]
        {
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "{r:?}");
        }
    }

    #[test]
    fn solvency_v3_large_balances_and_carry_boundaries() {
        // 10M XCR at 12 decimals exceeds `2^60 - 1` (~1.15e18).
        let ten_million_xcr: u128 = 10_000_000u128 * 1_000_000_000_000u128;
        assert!(ten_million_xcr > u128::from(MAX_NOTE_VALUE));

        // Force `c_sum = 1` by setting the right balance's low 60 bits to `2^60 - 1`.
        let right_bal: u128 = (3u128 << 60) | LIMB_MASK;
        let left_bal: u128 = ten_million_xcr;
        assert!((left_bal & LIMB_MASK) + (right_bal & LIMB_MASK) >= u128::from(TWO_POW_60));

        let customers = vec![
            (
                [Fp::new(101), Fp::new(1), Fp::ZERO, Fp::ZERO],
                left_bal,
                [Fp::new(7); 3],
            ),
            (
                [Fp::new(202), Fp::new(2), Fp::ZERO, Fp::ZERO],
                right_bal,
                [Fp::new(9); 3],
            ),
        ];
        let (tree, entries) = build_pq_customer_tree_v3(&customers).unwrap();
        let total = left_bal + right_bal;
        assert_eq!(tree.total_liabilities, total);

        for (i, entry) in entries.iter().enumerate() {
            assert!(verify_customer_inclusion_v3(entry, &tree.root));
            assert_eq!(
                tree.prove_index(i, entry.customer_tag, entry.balance_bits, entry.salt),
                Some(entry.clone())
            );
            let encoded = entry.to_bytes();
            assert_eq!(
                PqCustomerReserveEntryV3::from_bytes(&encoded).as_ref(),
                Some(entry)
            );
        }

        // Force `c_solv = 1` by choosing surplus with `lo = 2^60 - 1` (since `total_lo > 0`).
        let surplus: u128 = (5u128 << 60) | LIMB_MASK;
        assert!((total & LIMB_MASK) + (surplus & LIMB_MASK) >= u128::from(TWO_POW_60));
        let assets = total + surplus;
        assert!(assets <= MAX_SOLVENCY_VALUE);

        let ts = 1_700_000_999u64;
        let epoch = 77u64;
        let cid = [0x42u8; 32];
        let seed = [0x5Au8; 32];

        let proof_a = prove_solvency_v3(&tree, assets, ts, epoch, cid, &seed).unwrap();
        let proof_b = prove_solvency_v3(&tree, assets, ts, epoch, cid, &seed).unwrap();
        let bytes_a = proof_a.to_bytes();
        assert_eq!(bytes_a, proof_b.to_bytes());
        assert_eq!(
            PqSolvencyProofV3::from_bytes(&bytes_a).as_ref(),
            Some(&proof_a)
        );
        assert_eq!(verify_solvency_v3(&proof_a), Ok(()));

        // Cross-snapshot replay and root/asset splicing are rejected.
        let mut bad = proof_a.clone();
        bad.statement.epoch += 1;
        assert!(verify_solvency_v3(&bad).is_err());
        let mut bad = proof_a.clone();
        bad.statement.timestamp_unix += 1;
        assert!(verify_solvency_v3(&bad).is_err());
        let mut bad = proof_a.clone();
        bad.statement.custodian_id[0] ^= 1;
        assert!(verify_solvency_v3(&bad).is_err());
        let mut bad = proof_a.clone();
        bad.statement.public_assets_bits += 1;
        assert!(verify_solvency_v3(&bad).is_err());
        let mut bad = proof_a;
        bad.statement.customer_tree_root[0] += Fp::ONE;
        assert!(verify_solvency_v3(&bad).is_err());

        // Exact `MAX_SOLVENCY_VALUE` (`2^120 - 1`) with `c_sum = 1` and zero surplus (`c_solv = 0`).
        let a_max = LIMB_MASK;
        let b_max = MAX_SOLVENCY_VALUE - a_max;
        let (max_tree, max_entries) = build_pq_customer_tree_v3(&[
            ([Fp::new(1); 4], a_max, [Fp::new(3); 3]),
            ([Fp::new(2); 4], b_max, [Fp::new(4); 3]),
        ])
        .unwrap();
        assert_eq!(max_tree.total_liabilities, MAX_SOLVENCY_VALUE);
        assert!(
            max_entries
                .iter()
                .all(|e| verify_customer_inclusion_v3(e, &max_tree.root))
        );
        let max_proof =
            prove_solvency_v3(&max_tree, MAX_SOLVENCY_VALUE, ts, epoch + 1, cid, &seed).unwrap();
        assert_eq!(verify_solvency_v3(&max_proof), Ok(()));

        // Single-customer tree and 3-customer (padded to 4) tree.
        let (single_tree, single_entries) =
            build_pq_customer_tree_v3(&[([Fp::new(10); 4], ten_million_xcr, [Fp::new(1); 3])])
                .unwrap();
        assert!(verify_customer_inclusion_v3(
            &single_entries[0],
            &single_tree.root
        ));
        let single_proof =
            prove_solvency_v3(&single_tree, ten_million_xcr, ts, epoch + 2, cid, &seed).unwrap();
        assert_eq!(verify_solvency_v3(&single_proof), Ok(()));

        let (tri_tree, tri_entries) = build_pq_customer_tree_v3(&[
            ([Fp::new(11); 4], LIMB_MASK, [Fp::new(1); 3]),
            ([Fp::new(12); 4], LIMB_MASK, [Fp::new(2); 3]),
            ([Fp::new(13); 4], ten_million_xcr, [Fp::new(3); 3]),
        ])
        .unwrap();
        assert_eq!(tri_entries[0].siblings.len(), 2);
        assert!(
            tri_entries
                .iter()
                .all(|e| verify_customer_inclusion_v3(e, &tri_tree.root))
        );
    }

    #[test]
    fn solvency_v3_rejects_overflow_insolvency_and_bad_encodings() {
        let overflow = 1u128 << 120;
        let tag_a = [Fp::new(1); 4];
        let tag_b = [Fp::new(2); 4];
        let salt = [Fp::new(5); 3];

        // Bound enforcement at `2^120`.
        assert!(customer_leaf_commitment_v3(&tag_a, overflow, &salt).is_none());
        assert!(solvency_liability_commitment_v3(overflow, &salt, overflow).is_none());
        assert!(solvency_liability_commitment_v3(0, &salt, overflow).is_none());
        assert!(merge_customer_sum_nodes_v3(&tag_a, overflow, &tag_b, 0).is_none());
        assert!(merge_customer_sum_nodes_v3(&tag_a, MAX_SOLVENCY_VALUE, &tag_b, 1).is_none());
        assert!(PqCustomerTreeV3::build(&[(tag_a, overflow, salt)]).is_err());
        assert!(
            PqCustomerTreeV3::build(&[(tag_a, MAX_SOLVENCY_VALUE, salt), (tag_b, 1, salt),])
                .is_err()
        );
        assert!(PqCustomerTreeV3::build(&[]).is_err());
        assert!(PqCustomerTreeV3::build(&[([Fp::ZERO; 4], 1, salt)]).is_err());
        assert!(PqCustomerTreeV3::build(&[(tag_a, 1, salt), (tag_a, 2, salt)]).is_err());

        // Insolvent by 1 bit across the 60-bit carry boundary (`2^60 - 1` vs `2^60`).
        let (carry_tree, carry_entries) =
            build_pq_customer_tree_v3(&[(tag_a, LIMB_MASK, salt), (tag_b, 1, [Fp::new(6); 3])])
                .unwrap();
        assert_eq!(carry_tree.total_liabilities, 1u128 << 60);
        assert!(prove_solvency_v3(&carry_tree, LIMB_MASK, 1, 1, [0; 32], &[0; 32]).is_err());
        assert!(prove_solvency_v3(&carry_tree, overflow, 1, 1, [0; 32], &[0; 32]).is_err());

        // Verifier rejects `public_assets_bits > MAX_SOLVENCY_VALUE` as `BadStatement`.
        let bad_stmt = PqSolvencyStatementV3 {
            customer_tree_root: carry_tree.root,
            liability_commitment: [Fp::ONE; 4],
            public_assets_bits: overflow,
            timestamp_unix: 1,
            epoch: 1,
            custodian_id: [0; 32],
        };
        assert!(PqSolvencyStatementV3::from_bytes(&bad_stmt.to_bytes()).is_none());
        assert_eq!(
            verify_solvency_v3(&PqSolvencyProofV3 {
                statement: bad_stmt,
                stark_proof: prove_solvency_v3(&carry_tree, 1u128 << 60, 1, 1, [0; 32], &[0; 32])
                    .unwrap()
                    .stark_proof,
                stark_proof_384: None,
            }),
            Err(VerifyError::BadStatement)
        );

        // Tampered sibling sum, overflow sibling sum, and aliased index rejected.
        let mut bad_sib = carry_entries[0].clone();
        bad_sib.siblings[0].sum_bits ^= 1;
        assert!(!verify_customer_inclusion_v3(&bad_sib, &carry_tree.root));

        let mut overflow_sib = carry_entries[0].clone();
        overflow_sib.siblings[0].sum_bits = overflow;
        assert!(!verify_customer_inclusion_v3(
            &overflow_sib,
            &carry_tree.root
        ));
        assert!(PqCustomerSumSiblingV3::from_bytes(&overflow_sib.siblings[0].to_bytes()).is_none());
        assert!(PqCustomerReserveEntryV3::from_bytes(&overflow_sib.to_bytes()).is_none());

        let mut aliased = carry_entries[0].clone();
        aliased.leaf_index |= 1 << aliased.siblings.len();
        assert!(!verify_customer_inclusion_v3(&aliased, &carry_tree.root));
        assert!(PqCustomerReserveEntryV3::from_bytes(&aliased.to_bytes()).is_none());

        // Non-canonical salt (`P`), zero depth, over-max depth, and trailing bytes rejected.
        let valid_bytes = carry_entries[0].to_bytes();
        let mut bad_salt = valid_bytes.clone();
        bad_salt[56..64].copy_from_slice(&P.to_le_bytes());
        assert!(PqCustomerReserveEntryV3::from_bytes(&bad_salt).is_none());

        let mut bad_depth = valid_bytes.clone();
        bad_depth[80..84].copy_from_slice(&0u32.to_le_bytes());
        assert!(PqCustomerReserveEntryV3::from_bytes(&bad_depth).is_none());

        let mut over_depth = valid_bytes.clone();
        over_depth[80..84].copy_from_slice(&((MAX_CUSTOMER_TREE_DEPTH as u32) + 1).to_le_bytes());
        assert!(PqCustomerReserveEntryV3::from_bytes(&over_depth).is_none());

        let mut trailing = valid_bytes;
        trailing.push(0);
        assert!(PqCustomerReserveEntryV3::from_bytes(&trailing).is_none());

        // [H-01] 64-bit `leaf_index > u32::MAX` (`5_000_000_000`) at depth 34 verifies & roundtrips cleanly!
        let large_idx: u64 = 5_000_000_000;
        let depth = 34usize;
        let sibs: Vec<PqCustomerSumSiblingV3> = (0..depth)
            .map(|d| PqCustomerSumSiblingV3 {
                hash: [Fp::new((d as u64) + 77); 4],
                sum_bits: 100,
            })
            .collect();
        let mut root_h = customer_leaf_commitment_v3(&tag_a, 500, &salt).unwrap();
        let mut root_s = 500u128;
        let mut idx = large_idx;
        for sib in &sibs {
            let (ph, ps) = if idx & 1 == 0 {
                rpo_merge_sum_v3(&root_h, root_s, &sib.hash, sib.sum_bits).unwrap()
            } else {
                rpo_merge_sum_v3(&sib.hash, sib.sum_bits, &root_h, root_s).unwrap()
            };
            root_h = ph;
            root_s = ps;
            idx >>= 1;
        }
        let big_entry = PqCustomerReserveEntryV3 {
            leaf_index: large_idx,
            customer_tag: tag_a,
            balance_bits: 500,
            salt,
            siblings: sibs,
        };
        assert!(verify_customer_inclusion_v3(&big_entry, &root_h));
        let encoded_big = big_entry.to_bytes();
        assert_eq!(
            PqCustomerReserveEntryV3::from_bytes(&encoded_big),
            Some(big_entry)
        );

        // Domain separation between V2 and V3 for identical small balances.
        let v2_tree = PqCustomerTree::build(&[(tag_a, 100, salt)]).unwrap();
        let v3_tree = PqCustomerTreeV3::build(&[(tag_a, 100, salt)]).unwrap();
        assert_ne!(v2_tree.root, v3_tree.root);
    }

    #[test]
    fn solvency_v3_air_rejects_tampered_carries_limbs_and_assets() {
        let l: u128 = (2u128 << 60) | LIMB_MASK;
        let r: u128 = (3u128 << 60) | 10;
        let p = l + r; // `c_sum = 1`, `p_lo = 9`, `p_hi = 6`
        let s: u128 = (1u128 << 60) | (LIMB_MASK - 2);
        let assets = p + s; // `c_solv = 1`
        let (tree, _) = build_pq_customer_tree_v3(&[
            ([Fp::new(10); 4], l, [Fp::new(1); 3]),
            ([Fp::new(20); 4], r, [Fp::new(2); 3]),
        ])
        .unwrap();
        let blind = [Fp::new(11), Fp::new(22), Fp::new(33)];
        let stmt = PqSolvencyStatementV3 {
            customer_tree_root: tree.root,
            liability_commitment: solvency_liability_commitment_v3(p, &blind, assets).unwrap(),
            public_assets_bits: assets,
            timestamp_unix: 100,
            epoch: 2,
            custodian_id: [0x77; 32],
        };
        let (l_lo, l_hi) = split_120_u64(l);
        let (r_lo, r_hi) = split_120_u64(r);
        let (p_lo, p_hi) = split_120_u64(p);
        let (s_lo, s_hi) = split_120_u64(s);
        let (a_lo, a_hi) = split_120_u64(assets);
        let base_cols = build_solvency_trace_v3(&TraceWitnessV3 {
            root_children_digest: &tree.root_children_digest,
            l_lo,
            l_hi,
            r_lo,
            r_hi,
            p_lo,
            p_hi,
            s_lo,
            s_hi,
            c_sum: 1,
            c_solv: 1,
            blind: &blind,
            assets_lo: a_lo,
            assets_hi: a_hi,
        });

        let assert_unsat = |s: PqSolvencyStatementV3, cols: Vec<Vec<Fp>>| {
            assert_eq!(
                prove(
                    &PqSolvencyAirV3::new(s).unwrap(),
                    &cols,
                    &StarkParams::DEFAULT,
                    [0x33; 32]
                ),
                Err(StarkError::ConstraintsNotSatisfied)
            );
        };

        // 1. Flip `c_sum` from 1 to 0 across all rows.
        let mut c = base_cols.clone();
        c[COL_V3_C_SUM].fill(Fp::ZERO);
        assert_unsat(stmt, c);

        // 2. Non-boolean `c_sum = 2`.
        let mut c = base_cols.clone();
        c[COL_V3_C_SUM].fill(Fp::new(2));
        assert_unsat(stmt, c);

        // 3. Flip `c_solv` from 1 to 0 at row 60.
        let mut c = base_cols.clone();
        c[COL_V3_C_SOLV][VALUE_BITS] = Fp::ZERO;
        assert_unsat(stmt, c);

        // 4. Non-boolean `c_solv = 2` at row 60.
        let mut c = base_cols.clone();
        c[COL_V3_C_SOLV][VALUE_BITS] = Fp::new(2);
        assert_unsat(stmt, c);

        // 5. Tamper `p_lo` at row 8, row 16, and `ACC_P_LO` at row 60.
        for (col, row) in [
            (0, CYCLE),
            (0, 2 * CYCLE),
            (COL_V3_ACC_P_LO, VALUE_BITS),
            (1, CYCLE),
            (1, 2 * CYCLE),
            (COL_V3_ACC_S_LO, VALUE_BITS),
            (COL_V3_ACC_S_HI, VALUE_BITS),
            (CAPACITY_START, CYCLE),
        ] {
            let mut c = base_cols.clone();
            c[col][row] += Fp::ONE;
            assert_unsat(stmt, c);
        }

        // 6. Tamper `public_assets_bits` in the statement.
        let mut bad_assets = stmt;
        bad_assets.public_assets_bits -= 1;
        assert_unsat(bad_assets, base_cols);

        // 7. Insolvent prover trying to decouple `liability_commitment` to a smaller total.
        let fake_p = p - 1;
        let fake_assets = fake_p;
        let (fl_lo, fl_hi) = split_120_u64(l - 1);
        let (fp_lo, fp_hi) = split_120_u64(fake_p);
        let fake_stmt = PqSolvencyStatementV3 {
            customer_tree_root: tree.root,
            liability_commitment: solvency_liability_commitment_v3(fake_p, &blind, fake_assets)
                .unwrap(),
            public_assets_bits: fake_assets,
            timestamp_unix: 100,
            epoch: 2,
            custodian_id: [0x77; 32],
        };
        let fake_cols = build_solvency_trace_v3(&TraceWitnessV3 {
            root_children_digest: &tree.root_children_digest,
            l_lo: fl_lo,
            l_hi: fl_hi,
            r_lo,
            r_hi,
            p_lo: fp_lo,
            p_hi: fp_hi,
            s_lo: 0,
            s_hi: 0,
            c_sum: u64::from(fl_lo + r_lo >= TWO_POW_60),
            c_solv: 0,
            blind: &blind,
            assets_lo: fp_lo,
            assets_hi: fp_hi,
        });
        assert_unsat(fake_stmt, fake_cols);
    }

    /// Regression test for STARK-M02 and STARK-M05:
    /// - `PqSolvencyAirV3::new` rejects `public_assets_bits > MAX_SOLVENCY_VALUE`.
    /// - Both V2 (`PqSolvencyProof`) and V3 (`PqSolvencyProofV3`) prove, round-trip, verify under
    ///   PQ-128 (suite 0x02, SHA3-384), and block suite 0x01 downgrade under suite-pinned
    ///   `verify_pq_solvency_pq128` / `verify_solvency_v3_pq128`.
    #[test]
    fn solvency_v3_checked_air_and_pq128_v2_v3_roundtrip_and_downgrade_rejection() {
        let bad_stmt = PqSolvencyStatementV3 {
            customer_tree_root: [Fp::ONE; 4],
            liability_commitment: [Fp::ONE; 4],
            public_assets_bits: MAX_SOLVENCY_VALUE + 1,
            timestamp_unix: 1,
            epoch: 1,
            custodian_id: [0; 32],
        };
        assert!(PqSolvencyAirV3::new(bad_stmt).is_none());

        let ok_stmt = PqSolvencyStatementV3 {
            public_assets_bits: MAX_SOLVENCY_VALUE,
            ..bad_stmt
        };
        assert_eq!(PqSolvencyAirV3::new(ok_stmt).unwrap().statement(), &ok_stmt);

        // V2 PQ-128 prove + wire round-trip + verify + downgrade block:
        let (tree_v2, _) = build_pq_customer_tree(&sample_customers()).unwrap();
        let seed = [0x66; 32];
        let v2_pq128 =
            prove_pq_solvency_pq128(&tree_v2, 150_000_000, 1_700_000_001, 10, [0x22; 32], &seed)
                .expect("V2 PQ-128 solvency proves");
        assert_eq!(v2_pq128.suite_id(), PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
        let v2_wire = v2_pq128.to_bytes();
        let v2_decoded = PqSolvencyProof::from_bytes(&v2_wire).expect("V2 PQ-128 decodes");
        assert_eq!(v2_decoded, v2_pq128);
        assert_eq!(verify_pq_solvency(&v2_decoded), Ok(()));
        assert_eq!(verify_pq_solvency_pq128(&v2_decoded), Ok(()));

        let v2_01 =
            prove_pq_solvency(&tree_v2, 150_000_000, 1_700_000_001, 10, [0x22; 32], &seed).unwrap();
        assert_eq!(verify_pq_solvency(&v2_01), Ok(()));
        assert_eq!(
            verify_pq_solvency_pq128(&v2_01),
            Err(VerifyError::BadStatement)
        );

        // V3 PQ-128 prove + wire round-trip + verify + downgrade block:
        let large_bal = (2u128 << 60) | LIMB_MASK;
        let (tree_v3, _) = build_pq_customer_tree_v3(&[
            ([Fp::new(101); 4], large_bal, [Fp::new(3); 3]),
            ([Fp::new(202); 4], 999, [Fp::new(4); 3]),
        ])
        .unwrap();
        let assets_v3 = tree_v3.total_liabilities + (1u128 << 60);
        let v3_pq128 =
            prove_solvency_v3_pq128(&tree_v3, assets_v3, 1_700_000_002, 11, [0x33; 32], &seed)
                .expect("V3 PQ-128 solvency proves");
        assert_eq!(v3_pq128.suite_id(), PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
        let v3_wire = v3_pq128.to_bytes();
        let v3_decoded = PqSolvencyProofV3::from_bytes(&v3_wire).expect("V3 PQ-128 decodes");
        assert_eq!(v3_decoded, v3_pq128);
        assert_eq!(verify_solvency_v3(&v3_decoded), Ok(()));
        assert_eq!(verify_solvency_v3_pq128(&v3_decoded), Ok(()));

        let v3_01 =
            prove_solvency_v3(&tree_v3, assets_v3, 1_700_000_002, 11, [0x33; 32], &seed).unwrap();
        assert_eq!(verify_solvency_v3(&v3_01), Ok(()));
        assert_eq!(
            verify_solvency_v3_pq128(&v3_01),
            Err(VerifyError::BadStatement)
        );
    }

    #[test]
    #[should_panic(expected = "solvency value exceeds 120-bit MAX_SOLVENCY_VALUE")]
    fn split_120_u64_panics_at_runtime_above_max_solvency_value() {
        let _ = split_120_u64(MAX_SOLVENCY_VALUE + 1);
    }
}
