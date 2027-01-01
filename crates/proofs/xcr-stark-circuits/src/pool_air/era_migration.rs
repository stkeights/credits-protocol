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

//! **Shielded-Pool Era-Migration & Unspent-Note Revival STARK Circuit** (`[E-05]`, `[S5-E1]`).
//!
//! Solves the 1,000-year nullifier-pruning paradox permanently: once a historical shielded-pool
//! era closes and its grace window ([`crate::pool::EraCompactionPolicy`]) elapses, nodes compact
//! that retired era's spent nullifiers into a 32-byte sorted non-membership Merkle root
//! (`retired_nullifier_root` inside [`crate::pool::RetiredEraArchiveRoot`]) and prune the retired
//! era's RAM nullifier table — **without ever destroying unspent cold-storage notes**.
//!
//! Any holder of an unspent note from a retired era proves in zero knowledge with
//! [`EraMigrationRevivalProof`]:
//! 1. **Authority:** knowledge of `(ask, nk)` with `old_owner = H_OWNER(H_AK(ask), H_NKC(nk))`.
//! 2. **Retired-Era Inclusion:** `old_cm = note_commitment_with_asset(old_owner, value, old_r, asset_id)`
//!    is a leaf of `retired_era_note_root` at a secret in-era index `pos in 0..2^32`.
//! 3. **128-Bit Sorted Non-Membership:** the derived retired spend nullifier
//!    `old_nf = H(old_cm, nk; NF_DOMAIN + retired_era * 2^32 + pos)` has its 128-bit key
//!    `(old_nf[0], old_nf[1])` strictly inside an authenticated gap `(low, next)` of
//!    `retired_nullifier_root` (`low < old_nf_key < next`, preventing already-spent notes from
//!    ever reviving while reducing false-positive key collisions to `2^-96` across a 4.29B-note era).
//! 4. **Anti-Double-Revival Binding:** derives the unique, deterministic
//!    `revival_nullifier = H(old_nf, [retired_era, 0, 0, 0]; REVIVAL_NF_DOMAIN)` so the retired
//!    note can be revived at most ONCE across all future eras.
//! 5. **Active-Era Re-Emission & Exact Conservation:** emits a fresh active-era note commitment
//!    `new_commitment = note_commitment_with_asset(new_owner, value, new_r, asset_id)` preserving
//!    the **exact same `value < 2^60`** and **exact same `asset_id`**.

use alloc::vec;
use alloc::vec::Vec;

use xcr_crypto::chain_domain_hash;
use xcr_primitives::{Amount, ChainDomain, Hash32};
use xcr_stark::air::{Air, BoundaryConstraint};
use xcr_stark::field::{FieldElement, Fp, P};
use xcr_stark::proof::{MAX_PROOF_BYTES, StarkProof, StarkProof384};
use xcr_stark::rpo::{self, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
use xcr_stark::rpo_air::{CYCLE, round_constraints, round_periodic_columns};
use xcr_stark::{
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope,
    StarkError, StarkParams, VerifyError,
};

use crate::association_set_air::GAP_TREE_DEPTH;
use crate::pool::{
    AK_DOMAIN, ASSET_CM_DOMAIN, CM_DOMAIN, DEFAULT_SCRIPT_ROOT, DIVERSIFIER_BYTES,
    DIVERSIFY_OWNER_RPO_DOMAIN, LK_DOMAIN, MAX_NOTE_ERA, MAX_NOTE_VALUE, NATIVE_ASSET_ID,
    NF_DOMAIN, NKC_DOMAIN, Note, NoteTree, OWNER_DOMAIN, TREE_DEPTH, VALUE_BITS, asset_digest,
    digest_bytes, digest_from_bytes, diversifier_to_fps, diversify_owner, global_position,
    legacy_auth_key, nullifier_domain, nullifier_global, nullifier_key_commitment, owner_of,
    spend_auth_key, split_global_position, zeroize_fp4,
};

/// AIR identifier for [`EraMigrationRevivalAir`].
pub const ERA_MIGRATION_REVIVAL_AIR_ID: &str = "xcr-pool-era-migration-revival-v1";

/// RPO domain separating [`compute_revival_nullifier`] (`< NF_DOMAIN`).
pub const REVIVAL_NF_DOMAIN: u64 = 0x5245_5631;

/// RPO domain separating 128-bit sorted non-membership gap leaves (`< NF_DOMAIN`).
pub const REVIVAL_GAP_LEAF_DOMAIN: u64 = 0x5245_5632;

/// Domain tag binding a `NodeRpcRequest::SubmitEraMigrationRevival` payload into
/// [`EraMigrationRevivalStatement::binding`].
pub const ERA_MIGRATION_REVIVAL_BINDING_DOMAIN: &str = "XCR.POOL.ERA_MIGRATION_REVIVAL.BINDING.V1";

/// Canonical transcript binding for a shielded-pool retired-era note revival proof (`[E-05]`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn era_migration_revival_binding(
    chain: &ChainDomain,
    tx_id: &Hash32,
    source_era: u32,
    note_position: u64,
    nullifier: &Hash32,
    archive_root: &Hash32,
    new_encrypted_note: &[u8],
    fee: Amount,
) -> [u8; 32] {
    chain_domain_hash(
        ERA_MIGRATION_REVIVAL_BINDING_DOMAIN,
        chain,
        &[
            tx_id.as_bytes(),
            &source_era.to_le_bytes(),
            &note_position.to_le_bytes(),
            nullifier.as_bytes(),
            archive_root.as_bytes(),
            new_encrypted_note,
            &fee.bits().to_le_bytes(),
        ],
    )
    .0
}

const _: () = assert!(REVIVAL_NF_DOMAIN < NF_DOMAIN);
const _: () = assert!(REVIVAL_GAP_LEAF_DOMAIN < NF_DOMAIN);

/// Maximum supported Merkle depth for the compacted retired-era nullifier gap tree (`2^48` gaps).
pub const MAX_REVIVAL_GAP_DEPTH: usize = GAP_TREE_DEPTH;

/// Canonical wire byte length of [`EraMigrationRevivalStatement`]:
/// `8 + 8 + 32 + 32 + 32 + 32 + 32 + 32 = 208` bytes.
pub const ERA_MIGRATION_REVIVAL_STATEMENT_BYTES: usize = 208;

const TWO_POW_32: Fp = Fp::new(1u64 << 32);
const U32_MAX_FP: Fp = Fp::new(u32::MAX as u64);

// ============================================================================================== //
// 1. 128-bit Sorted Nullifier Non-Membership Tree (`RetiredEraNullifierSet`)                     //
// ============================================================================================== //

/// Extracts the 128-bit lexicographical key `(nf[0].value(), nf[1].value())` of a spend nullifier.
///
/// Security bound (`Z-08`): Because each pool era holds at most `2^32` notes (`PQ_POOL_ERA_CAPACITY`)
/// and an unspent note's nullifier depends on the holder's secret `nk`, the probability that an
/// unspent note collides on 128 bits with any spent nullifier in the same era is at most
/// `2^32 / 2^128 = 2^-96`, and targeted blocking requires `2^64` Grover preimage queries per note
/// (liveness only; double-spending remains protected by full 256-bit nullifier verification).
#[inline]
pub const fn revival_nullifier_key(nf: &Digest) -> (u64, u64) {
    (nf[0].value(), nf[1].value())
}

/// Computes the deterministic, unique revival nullifier for a retired-era spend nullifier:
/// `H(old_spend_nf, [retired_era, 0, 0, 0]; REVIVAL_NF_DOMAIN)`.
///
/// Independent of `active_era` so a retired note can never be revived twice into different eras.
#[must_use]
pub fn compute_revival_nullifier(old_spend_nf: &Digest, retired_era: u64) -> Digest {
    rpo::merge_in_domain(
        old_spend_nf,
        &[Fp::new(retired_era), Fp::ZERO, Fp::ZERO, Fp::ZERO],
        Fp::new(REVIVAL_NF_DOMAIN),
    )
}

/// Leaf hash of a 128-bit sorted nullifier gap `((low0, low1), (next0, next1))`.
#[must_use]
pub fn revival_gap_leaf(low: (u64, u64), next: (u64, u64)) -> Digest {
    rpo::merge_in_domain(
        &[
            Fp::new(low.0),
            Fp::new(low.1),
            Fp::new(next.0),
            Fp::new(next.1),
        ],
        &[Fp::ZERO; 4],
        Fp::new(REVIVAL_GAP_LEAF_DOMAIN),
    )
}

/// Authenticated 128-bit sorted non-membership witness showing `low < nf_key < next` in
/// `retired_nullifier_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NullifierGapWitness {
    pub low: (u64, u64),
    pub next: (u64, u64),
    pub position: u64,
    pub siblings: Vec<Digest>,
}

/// Compacted sorted non-membership tree over all spent nullifiers of a retired pool era.
///
/// Every leaf commits an adjacent pair `(low, next)` of sorted 128-bit keys `(nf[0], nf[1])`,
/// bounded by sentinels `(0, 0)` and `(P - 1, P - 1)`. Full nodes persist ONLY the 32-byte
/// `root()` inside [`crate::pool::RetiredEraArchiveRoot::unspent_archive_root`] and drop the
/// full nullifier table from RAM.
pub struct RetiredEraNullifierSet {
    keys: Vec<(u64, u64)>,
    tree: NoteTree,
}

impl RetiredEraNullifierSet {
    /// Builds a depth-48 ([`MAX_REVIVAL_GAP_DEPTH`]) sorted non-membership tree from spent
    /// nullifier digests.
    pub fn new<'a>(spent: impl IntoIterator<Item = &'a Digest>) -> Self {
        Self::with_depth(MAX_REVIVAL_GAP_DEPTH, spent)
    }

    /// Fallibly builds a sorted non-membership tree with explicit Merkle `depth` in `1..=48`,
    /// returning `None` if `depth` is out of range or the gap count exceeds `2^depth`.
    pub fn try_with_depth<'a>(
        depth: usize,
        spent: impl IntoIterator<Item = &'a Digest>,
    ) -> Option<Self> {
        if !(1..=MAX_REVIVAL_GAP_DEPTH).contains(&depth) {
            return None;
        }
        let mut keys: Vec<(u64, u64)> = spent.into_iter().map(revival_nullifier_key).collect();
        keys.push((0, 0));
        keys.push((P - 1, P - 1));
        keys.sort_unstable();
        keys.dedup();
        let mut tree = NoteTree::try_with_depth(depth)?;
        for w in keys.windows(2) {
            tree.append(revival_gap_leaf(w[0], w[1])).ok()?;
        }
        Some(Self { keys, tree })
    }

    /// Builds a sorted non-membership tree with explicit Merkle `depth` in `1..=48`.
    pub fn with_depth<'a>(depth: usize, spent: impl IntoIterator<Item = &'a Digest>) -> Self {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_with_depth.
        Self::try_with_depth(depth, spent)
            .expect("revival gap tree depth must be in 1..=48 and hold all gaps")
    }

    /// Builds from raw 32-byte little-endian spent nullifiers as stored in ledger state.
    pub fn from_spent_bytes<'a>(
        depth: usize,
        spent: impl IntoIterator<Item = &'a [u8; 32]>,
    ) -> Self {
        let digests: Vec<Digest> = spent
            .into_iter()
            .filter_map(|b| digest_from_bytes(b))
            .collect();
        Self::with_depth(depth, digests.iter())
    }

    #[inline]
    pub fn depth(&self) -> usize {
        self.tree.depth()
    }

    /// The 32-byte RPO Merkle root stored in `RetiredEraArchiveRoot::unspent_archive_root`.
    #[inline]
    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// Returns a [`NullifierGapWitness`] proving `nf` is **NOT** in this retired era's spent set,
    /// or `None` if `nf` was already spent (or hits a sentinel).
    pub fn prove_non_membership(&self, nf: &Digest) -> Option<NullifierGapWitness> {
        let key = revival_nullifier_key(nf);
        let idx = match self.keys.binary_search(&key) {
            Ok(_) => return None, // Already spent!
            Err(i) => i.checked_sub(1)?,
        };
        let next = *self.keys.get(idx + 1)?;
        let position = u64::try_from(idx).ok()?;
        Some(NullifierGapWitness {
            low: self.keys[idx],
            next,
            position,
            siblings: self.tree.path(position)?,
        })
    }
}

// ============================================================================================== //
// 2. Public Statement, Private Witness, and Proof Envelope                                       //
// ============================================================================================== //

/// Public statement proven by [`EraMigrationRevivalProof`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EraMigrationRevivalStatement {
    pub retired_era: u64,
    pub active_era: u64,
    pub retired_era_note_root: Digest,
    pub retired_nullifier_root: Digest,
    pub asset_id: Hash32,
    pub revival_nullifier: Digest,
    pub new_commitment: Digest,
    pub binding: [u8; 32],
}

impl EraMigrationRevivalStatement {
    #[inline]
    #[must_use]
    pub fn check_invariants(&self) -> bool {
        self.retired_era <= u64::from(MAX_NOTE_ERA)
            && self.active_era <= u64::from(MAX_NOTE_ERA)
            && self.active_era > self.retired_era
    }

    /// Canonical [`ERA_MIGRATION_REVIVAL_STATEMENT_BYTES`] (`208`)-byte encoding.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ERA_MIGRATION_REVIVAL_STATEMENT_BYTES] {
        let mut out = [0u8; ERA_MIGRATION_REVIVAL_STATEMENT_BYTES];
        out[0..8].copy_from_slice(&self.retired_era.to_le_bytes());
        out[8..16].copy_from_slice(&self.active_era.to_le_bytes());
        out[16..48].copy_from_slice(&digest_bytes(&self.retired_era_note_root));
        out[48..80].copy_from_slice(&digest_bytes(&self.retired_nullifier_root));
        out[80..112].copy_from_slice(self.asset_id.as_bytes());
        out[112..144].copy_from_slice(&digest_bytes(&self.revival_nullifier));
        out[144..176].copy_from_slice(&digest_bytes(&self.new_commitment));
        out[176..208].copy_from_slice(&self.binding);
        out
    }

    /// Parses a canonical 208-byte [`EraMigrationRevivalStatement`].
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ERA_MIGRATION_REVIVAL_STATEMENT_BYTES {
            return None;
        }
        let stmt = Self {
            retired_era: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            active_era: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            retired_era_note_root: digest_from_bytes(&bytes[16..48])?,
            retired_nullifier_root: digest_from_bytes(&bytes[48..80])?,
            asset_id: Hash32::from_bytes(bytes[80..112].try_into().ok()?),
            revival_nullifier: digest_from_bytes(&bytes[112..144])?,
            new_commitment: digest_from_bytes(&bytes[144..176])?,
            binding: bytes[176..208].try_into().ok()?,
        };
        stmt.check_invariants().then_some(stmt)
    }
}

/// Private witness for reviving one unspent retired-era note into the active era.
/// Secrets are redacted in `Debug` and zeroized on `Drop`.
#[derive(Clone)]
pub struct EraMigrationRevivalWitness {
    pub old_note: Note,
    /// Full 64-bit global note position in the retired era (`retired_era << 32 | local_idx`).
    pub retired_global_position: u64,
    /// Depth-32 Merkle inclusion path in `retired_era_note_root`.
    pub note_merkle_path: Vec<Digest>,
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
    /// Non-membership gap witness against `retired_nullifier_root`.
    pub gap_witness: NullifierGapWitness,
    /// Destination active-era note (must carry the EXACT same `value` and `asset_id`).
    pub new_note: Note,
}

impl core::fmt::Debug for EraMigrationRevivalWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EraMigrationRevivalWitness")
            .field("retired_global_position", &self.retired_global_position)
            .field("note_path_len", &self.note_merkle_path.len())
            .field("gap_depth", &self.gap_witness.siblings.len())
            .field("ask", &"[REDACTED]")
            .field("nk", &"[REDACTED]")
            .finish()
    }
}

impl Drop for EraMigrationRevivalWitness {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.ask);
        zeroize_fp4(&mut self.nk);
    }
}

/// Authorization mode for [`EraMigrationRevivalAir`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EraMigrationAuth {
    /// Standard owner authorization proving knowledge of `ask` (zero-knowledge: `owner` and `lk`
    /// remain private, and `new_note.owner` may be any destination address).
    Owner,
    /// Restricted estate / legacy executor authorization using a [`crate::pool::LegacySweepKey`]
    /// (requires no `ask`): proves `H_LK(lsk) == lk` and `H_OWNER(ak, H_NKC(nk)) == owner`,
    /// commits `(owner, lk)` in public inputs, and locks `new_note.owner == owner` in-circuit so
    /// an heir/executor can NEVER divert retired-era funds away from the owner's finalized
    /// `LegacySplitPolicy`.
    LegacySweep { owner: Digest, lk: Digest },
}

/// Private witness for reviving one unspent retired-era note using a restricted
/// [`crate::pool::LegacySweepKey`] (requires no `ask`). Secrets are redacted in `Debug` and
/// zeroized on `Drop`.
#[derive(Clone)]
pub struct EraMigrationLegacyRevivalWitness {
    pub old_note: Note,
    /// Full 64-bit global note position in the retired era (`retired_era << 32 | local_idx`).
    pub retired_global_position: u64,
    /// Depth-32 Merkle inclusion path in `retired_era_note_root`.
    pub note_merkle_path: Vec<Digest>,
    pub ak: Digest,
    pub nk: [Fp; 4],
    pub lsk: [Fp; 4],
    /// Non-membership gap witness against `retired_nullifier_root`.
    pub gap_witness: NullifierGapWitness,
    /// Destination active-era note (must carry the EXACT same `value`, `asset_id`, and `owner`).
    pub new_note: Note,
}

impl core::fmt::Debug for EraMigrationLegacyRevivalWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EraMigrationLegacyRevivalWitness")
            .field("retired_global_position", &self.retired_global_position)
            .field("note_path_len", &self.note_merkle_path.len())
            .field("gap_depth", &self.gap_witness.siblings.len())
            .field("ak", &self.ak)
            .field("nk", &"[REDACTED]")
            .field("lsk", &"[REDACTED]")
            .finish()
    }
}

impl Drop for EraMigrationLegacyRevivalWitness {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.nk);
        zeroize_fp4(&mut self.lsk);
    }
}

/// Complete STARK proof for an [`EraMigrationRevivalStatement`] (supports suite `0x01` SHA-256
/// and suite `0x02` SHA3-384 via [`ProofEnvelope`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EraMigrationRevivalProof {
    pub gap_tree_depth: u8,
    pub envelope: ProofEnvelope,
}

impl EraMigrationRevivalProof {
    /// Fallibly serializes canonically as `[gap_tree_depth: u8][envelope_bytes]` (`P-09`),
    /// returning `None` if the envelope length exceeds `u32::MAX`.
    pub fn try_to_bytes(&self) -> Option<Vec<u8>> {
        let env = self.envelope.try_encode()?;
        let mut out = Vec::with_capacity(1 + env.len());
        out.push(self.gap_tree_depth);
        out.extend_from_slice(&env);
        Some(out)
    }

    /// Serializes canonically as `[gap_tree_depth: u8][envelope_bytes]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.try_to_bytes().unwrap_or_default()
    }

    /// Parses a canonical [`EraMigrationRevivalProof`].
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 6 || bytes.len() > MAX_PROOF_BYTES + 16 {
            return None;
        }
        let gap_tree_depth = bytes[0];
        if gap_tree_depth == 0 || usize::from(gap_tree_depth) > MAX_REVIVAL_GAP_DEPTH {
            return None;
        }
        let envelope = ProofEnvelope::decode(&bytes[1..])?;
        Some(Self {
            gap_tree_depth,
            envelope,
        })
    }
}

// ============================================================================================== //
// 3. EraMigrationRevivalAir (45 trace columns, degree 8)                                         //
// ============================================================================================== //

const COL_RPO: usize = 0; // 12
const COL_NK: usize = 12; // 4
const COL_CMR: usize = 16; // 4
const COL_POS: usize = 20; // 1
const COL_BIT: usize = 21; // 1
const COL_VAL: usize = 22; // 1
const COL_L: usize = 23; // 4 (low key 4x32-bit limbs: L3, L2, L1, L0)
const COL_F: usize = 27; // 4 (nf  key 4x32-bit limbs: F3, F2, F1, F0)
const COL_N: usize = 31; // 4 (nxt key 4x32-bit limbs: N3, N2, N1, N0)
const COL_CMP_S: usize = 35; // 4 (one-hot lexicographical limb selectors)
const COL_CAN_BIT: usize = 39; // 1 (is_max_hi for < P canonicality check)
const COL_CAN_INV: usize = 40; // 1 ((U32_MAX - hi)^-1)
const COL_RC_A: usize = 41; // 1
const COL_RB_A: usize = 42; // 1
const COL_RC_B: usize = 43; // 1
const COL_RB_B: usize = 44; // 1
const TRACE_WIDTH: usize = 45;

// Periodic selector columns after the 25 RPO round columns:
const P_BASE: usize = 25;
const P_AK: usize = P_BASE;
const P_NKC: usize = P_BASE + 1;
const P_OWNER: usize = P_BASE + 2;
const P_OLD_CM: usize = P_BASE + 3;
const P_ASSET: usize = P_BASE + 4;
const P_NOTE_PATH: usize = P_BASE + 5;
const P_LVL: usize = P_BASE + 6;
const P_OLD_NF: usize = P_BASE + 7;
const P_REV_NF: usize = P_BASE + 8;
const P_GAP_LEAF: usize = P_BASE + 9;
const P_GAP_PATH: usize = P_BASE + 10;
const P_NEW_CM: usize = P_BASE + 11;
const P_LOAD_CMR: usize = P_BASE + 12;
const P_RC_A_WIN: usize = P_BASE + 13;
const P_RC_A_END: usize = P_BASE + 14;
const P_RC_B_WIN: usize = P_BASE + 15;
const P_RC_B_END: usize = P_BASE + 16;
const P_LOAD_0: usize = P_BASE + 17; // row 0: A=L3, B=F1
const P_LOAD_1: usize = P_BASE + 18; // row 33: A=L2, B=F0
const P_LOAD_2: usize = P_BASE + 19; // row 66: A=L1, B=N3
const P_LOAD_3: usize = P_BASE + 20; // row 99: A=L0, B=N2
const P_LOAD_4: usize = P_BASE + 21; // row 132: A=F3, B=N1
const P_LOAD_5: usize = P_BASE + 22; // row 165: A=F2, B=N0
const P_CMP_LO: usize = P_BASE + 23; // row 198: check LOW < NF, load A=diff_lo
const P_CMP_HI: usize = P_BASE + 24; // row 199: check NF < NEXT, load B=diff_hi
const P_LOAD_VAL: usize = P_BASE + 25; // row 231: load A=VAL (60-bit check)
const P_CAN_0: usize = P_BASE + 26; // row 1: (L3, L2) < P
const P_CAN_1: usize = P_BASE + 27; // row 2: (L1, L0) < P
const P_CAN_2: usize = P_BASE + 28; // row 3: (F3, F2) < P
const P_CAN_3: usize = P_BASE + 29; // row 4: (F1, F0) < P
const P_CAN_4: usize = P_BASE + 30; // row 5: (N3, N2) < P
const P_CAN_5: usize = P_BASE + 31; // row 6: (N1, N0) < P
const P_DIV: usize = P_BASE + 32; // in-circuit V2 address diversifier (`Kind::Diversify`)
const NUM_SEL: usize = 33;

const NUM_CONSTRAINTS: usize = 56;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Dummy,
    Ak,
    Nkc,
    Owner,
    Diversify,
    OldCm,
    OldAsset,
    NotePath(usize),
    OldNf,
    RevNf,
    GapLeaf,
    GapPath(usize),
    NewCm,
    NewAsset,
}

fn build_schedule(has_asset: bool, gap_depth: usize) -> Vec<Kind> {
    let mut s = vec![
        Kind::Dummy,
        Kind::Ak,
        Kind::Nkc,
        Kind::Owner,
        Kind::Diversify,
        Kind::OldCm,
    ];
    if has_asset {
        s.push(Kind::OldAsset);
    }
    for l in 0..TREE_DEPTH {
        s.push(Kind::NotePath(l));
    }
    s.push(Kind::OldNf);
    s.push(Kind::RevNf);
    s.push(Kind::GapLeaf);
    for l in 0..gap_depth {
        s.push(Kind::GapPath(l));
    }
    s.push(Kind::NewCm);
    if has_asset {
        s.push(Kind::NewAsset);
    }
    s
}

/// STARK AIR proving retired-era note membership (including V2 diversified notes), 128-bit sorted
/// nullifier non-membership, anti-double-revival nullifier derivation, and active-era value/asset
/// conservation under either standard owner authorization or restricted `LegacySweep` estate
/// executor authorization.
pub struct EraMigrationRevivalAir {
    pub statement: EraMigrationRevivalStatement,
    auth: EraMigrationAuth,
    gap_tree_depth: usize,
    asset_dig: Option<Digest>,
    sched: Vec<Kind>,
}

enum AuthSecret<'a> {
    Owner { ask: &'a [Fp; 4] },
    LegacySweep { ak: &'a Digest, lsk: &'a [Fp; 4] },
}

impl EraMigrationRevivalAir {
    #[must_use]
    pub fn new(statement: EraMigrationRevivalStatement, gap_tree_depth: usize) -> Option<Self> {
        Self::new_with_auth(statement, gap_tree_depth, EraMigrationAuth::Owner)
    }

    #[must_use]
    pub fn new_with_auth(
        statement: EraMigrationRevivalStatement,
        gap_tree_depth: usize,
        auth: EraMigrationAuth,
    ) -> Option<Self> {
        if !statement.check_invariants() || !(1..=MAX_REVIVAL_GAP_DEPTH).contains(&gap_tree_depth) {
            return None;
        }
        let asset_dig =
            (statement.asset_id.0 != NATIVE_ASSET_ID).then(|| asset_digest(&statement.asset_id));
        let sched = build_schedule(asset_dig.is_some(), gap_tree_depth);
        Some(Self {
            statement,
            auth,
            gap_tree_depth,
            asset_dig,
            sched,
        })
    }

    #[inline]
    pub const fn auth(&self) -> EraMigrationAuth {
        self.auth
    }

    fn rows(&self) -> usize {
        CYCLE * self.sched.len()
    }

    fn retired_nf_base(&self) -> Fp {
        let era = self.statement.retired_era as u32;
        nullifier_domain(global_position(era, 0)).unwrap_or(Fp::new(NF_DOMAIN))
    }

    /// Builds the execution trace for a standard owner `witness`, checking all witness invariants
    /// up front (supports both canonical base and V2 diversified retired notes).
    pub fn build_trace(
        &self,
        witness: &EraMigrationRevivalWitness,
    ) -> Result<Vec<Vec<Fp>>, StarkError> {
        if !matches!(self.auth, EraMigrationAuth::Owner) {
            return Err(StarkError::InvalidTrace(
                "build_trace requires EraMigrationAuth::Owner",
            ));
        }
        self.build_trace_inner(
            &witness.old_note,
            witness.retired_global_position,
            &witness.note_merkle_path,
            &witness.nk,
            &witness.gap_witness,
            &witness.new_note,
            AuthSecret::Owner { ask: &witness.ask },
        )
    }

    /// Builds the execution trace for a restricted `LegacySweep` heir/executor `witness` (no `ask`
    /// required; supports both canonical base and V2 diversified retired notes and locks
    /// `new_note.owner == owner`).
    pub fn build_legacy_sweep_trace(
        &self,
        witness: &EraMigrationLegacyRevivalWitness,
    ) -> Result<Vec<Vec<Fp>>, StarkError> {
        if !matches!(self.auth, EraMigrationAuth::LegacySweep { .. }) {
            return Err(StarkError::InvalidTrace(
                "build_legacy_sweep_trace requires EraMigrationAuth::LegacySweep",
            ));
        }
        self.build_trace_inner(
            &witness.old_note,
            witness.retired_global_position,
            &witness.note_merkle_path,
            &witness.nk,
            &witness.gap_witness,
            &witness.new_note,
            AuthSecret::LegacySweep {
                ak: &witness.ak,
                lsk: &witness.lsk,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_trace_inner(
        &self,
        old_note: &Note,
        retired_global_position: u64,
        note_merkle_path: &[Digest],
        nk: &[Fp; 4],
        gap_witness: &NullifierGapWitness,
        new_note: &Note,
        auth_secret: AuthSecret<'_>,
    ) -> Result<Vec<Vec<Fp>>, StarkError> {
        let bad = StarkError::InvalidTrace;
        if old_note.script_root != DEFAULT_SCRIPT_ROOT
            || new_note.script_root != DEFAULT_SCRIPT_ROOT
        {
            return Err(bad("custom script_root unsupported in revival v1"));
        }
        if old_note.asset_id != self.statement.asset_id.0
            || new_note.asset_id != self.statement.asset_id.0
        {
            return Err(bad("asset_id mismatch between witness notes and statement"));
        }
        if old_note.value != new_note.value || old_note.value > MAX_NOTE_VALUE {
            return Err(bad("revival must conserve exact value <= MAX_NOTE_VALUE"));
        }
        let (era_u32, local_pos) = split_global_position(retired_global_position)
            .ok_or(bad("retired_global_position exceeds MAX_NOTE_ERA"))?;
        if u64::from(era_u32) != self.statement.retired_era {
            return Err(bad("retired_global_position era mismatch"));
        }
        if note_merkle_path.len() != TREE_DEPTH || gap_witness.siblings.len() != self.gap_tree_depth
        {
            return Err(bad("Merkle path depth mismatch"));
        }
        let nkc = nullifier_key_commitment(nk);
        match (self.auth, &auth_secret) {
            (EraMigrationAuth::Owner, AuthSecret::Owner { ask }) => {
                let base_owner = owner_of(&spend_auth_key(ask), &nkc);
                let expected_owner = diversify_owner(&base_owner, &old_note.diversifier);
                if expected_owner != old_note.owner {
                    return Err(bad("spending keys do not own retired note"));
                }
            }
            (EraMigrationAuth::LegacySweep { owner, lk }, AuthSecret::LegacySweep { ak, lsk }) => {
                if legacy_auth_key(lsk) != lk {
                    return Err(bad("legacy sweep lsk does not match lk"));
                }
                let base_owner = owner_of(ak, &nkc);
                if base_owner != owner {
                    return Err(bad("legacy sweep (ak, nk) does not match owner"));
                }
                let expected_owner = diversify_owner(&base_owner, &old_note.diversifier);
                if expected_owner != old_note.owner {
                    return Err(bad("legacy sweep keys do not own retired note"));
                }
                if new_note.owner != owner {
                    return Err(bad(
                        "legacy sweep revival must keep new_note.owner locked to deceased owner",
                    ));
                }
            }
            _ => return Err(bad("mismatched revival authorization mode")),
        }
        let old_cm = old_note.commitment();
        let old_nf = nullifier_global(&old_cm, nk, retired_global_position)
            .ok_or(bad("invalid global position"))?;
        let rev_nf = compute_revival_nullifier(&old_nf, self.statement.retired_era);
        if rev_nf != self.statement.revival_nullifier {
            return Err(StarkError::ConstraintsNotSatisfied);
        }
        if new_note.commitment() != self.statement.new_commitment {
            return Err(StarkError::ConstraintsNotSatisfied);
        }
        let nf_key = revival_nullifier_key(&old_nf);
        if !(gap_witness.low < nf_key && nf_key < gap_witness.next) {
            return Err(StarkError::ConstraintsNotSatisfied);
        }

        let rows = self.rows();
        let mut t = vec![vec![Fp::ZERO; rows]; TRACE_WIDTH];

        let l_limbs = split_u128_pair(gap_witness.low);
        let f_limbs = split_u128_pair(nf_key);
        let n_limbs = split_u128_pair(gap_witness.next);
        let val_fp = Fp::new(old_note.value);

        // Fill constant witness columns (`NK`, `VAL`, `L`, `F`, `N`) across all rows.
        for row in 0..rows {
            for j in 0..4 {
                t[COL_NK + j][row] = nk[j];
                t[COL_L + j][row] = Fp::new(l_limbs[j]);
                t[COL_F + j][row] = Fp::new(f_limbs[j]);
                t[COL_N + j][row] = Fp::new(n_limbs[j]);
            }
            t[COL_VAL][row] = val_fp;
        }

        // Fill canonical `< P` witnesses on rows 1..=6.
        let can_pairs = [
            (l_limbs[0], l_limbs[1]),
            (l_limbs[2], l_limbs[3]),
            (f_limbs[0], f_limbs[1]),
            (f_limbs[2], f_limbs[3]),
            (n_limbs[0], n_limbs[1]),
            (n_limbs[2], n_limbs[3]),
        ];
        for (i, &(hi, _lo)) in can_pairs.iter().enumerate() {
            let row = 1 + i;
            if hi == u64::from(u32::MAX) {
                t[COL_CAN_BIT][row] = Fp::ONE;
                t[COL_CAN_INV][row] = Fp::ZERO;
            } else {
                t[COL_CAN_BIT][row] = Fp::ZERO;
                t[COL_CAN_INV][row] = (U32_MAX_FP - Fp::new(hi)).inverse();
            }
        }

        // Compute one-hot lexicographical selectors and strict 32-bit differences.
        let (s_lo, diff_lo) =
            lex_lt_witness(&l_limbs, &f_limbs).ok_or(StarkError::ConstraintsNotSatisfied)?;
        let (s_hi, diff_hi) =
            lex_lt_witness(&f_limbs, &n_limbs).ok_or(StarkError::ConstraintsNotSatisfied)?;
        for j in 0..4 {
            t[COL_CMP_S + j][198] = Fp::new(s_lo[j]);
            t[COL_CMP_S + j][199] = Fp::new(s_hi[j]);
        }

        // Populate range-check lanes A and B.
        let fill_rc =
            |t: &mut [Vec<Fp>], rc: usize, rb: usize, start: usize, bits: usize, mut v: u64| {
                for k in 0..bits {
                    t[rc][start + k] = Fp::new(v);
                    t[rb][start + k] = Fp::new(v & 1);
                    v >>= 1;
                }
                t[rc][start + bits] = Fp::new(v);
                debug_assert_eq!(v, 0);
            };
        // Lane A: L3, L2, L1, L0, F3, F2, diff_lo (32b each), VAL (60b).
        fill_rc(&mut t, COL_RC_A, COL_RB_A, 1, 32, l_limbs[0]);
        fill_rc(&mut t, COL_RC_A, COL_RB_A, 34, 32, l_limbs[1]);
        fill_rc(&mut t, COL_RC_A, COL_RB_A, 67, 32, l_limbs[2]);
        fill_rc(&mut t, COL_RC_A, COL_RB_A, 100, 32, l_limbs[3]);
        fill_rc(&mut t, COL_RC_A, COL_RB_A, 133, 32, f_limbs[0]);
        fill_rc(&mut t, COL_RC_A, COL_RB_A, 166, 32, f_limbs[1]);
        fill_rc(&mut t, COL_RC_A, COL_RB_A, 199, 32, diff_lo);
        fill_rc(&mut t, COL_RC_A, COL_RB_A, 232, VALUE_BITS, old_note.value);
        // Lane B: F1, F0, N3, N2, N1, N0, diff_hi (32b each).
        fill_rc(&mut t, COL_RC_B, COL_RB_B, 1, 32, f_limbs[2]);
        fill_rc(&mut t, COL_RC_B, COL_RB_B, 34, 32, f_limbs[3]);
        fill_rc(&mut t, COL_RC_B, COL_RB_B, 67, 32, n_limbs[0]);
        fill_rc(&mut t, COL_RC_B, COL_RB_B, 100, 32, n_limbs[1]);
        fill_rc(&mut t, COL_RC_B, COL_RB_B, 133, 32, n_limbs[2]);
        fill_rc(&mut t, COL_RC_B, COL_RB_B, 166, 32, n_limbs[3]);
        fill_rc(&mut t, COL_RC_B, COL_RB_B, 200, 32, diff_hi);

        // Execute RPO permutation cycles.
        let mut cmr = [Fp::ZERO; 4];
        let mut pos = Fp::ZERO;
        let mut prev = [Fp::ZERO; STATE_WIDTH];
        let has_asset = self.asset_dig.is_some();

        for (c_idx, &kind) in self.sched.iter().enumerate() {
            let dig = rpo::digest_of(&prev);
            let mut s = [Fp::ZERO; STATE_WIDTH];
            let mut bit = Fp::ZERO;
            let mut set = |l: &[Fp], r: &[Fp], len: u64, dom: Fp, is_hash: bool| {
                s[0..4].copy_from_slice(l);
                s[4..8].copy_from_slice(r);
                s[CAPACITY_START] = Fp::new(len);
                s[CAPACITY_START + 1] = dom;
                s[CAPACITY_START + 2] = if is_hash { Fp::ONE } else { Fp::ZERO };
            };
            match kind {
                Kind::Dummy => {}
                Kind::Ak => {
                    pos = Fp::ZERO;
                    match &auth_secret {
                        AuthSecret::Owner { ask } => {
                            set(*ask, &[Fp::ZERO; 4], 4, Fp::new(AK_DOMAIN), true);
                        }
                        AuthSecret::LegacySweep { lsk, .. } => {
                            set(*lsk, &[Fp::ZERO; 4], 4, Fp::new(LK_DOMAIN), true);
                        }
                    }
                }
                Kind::Nkc => set(nk, &[Fp::ZERO; 4], 4, Fp::new(NKC_DOMAIN), true),
                Kind::Owner => match &auth_secret {
                    AuthSecret::Owner { .. } => {
                        set(&cmr, &dig, 0, Fp::new(OWNER_DOMAIN), false);
                    }
                    AuthSecret::LegacySweep { ak, .. } => {
                        set(*ak, &dig, 0, Fp::new(OWNER_DOMAIN), false);
                    }
                },
                Kind::Diversify => {
                    let d = &old_note.diversifier;
                    if *d != [0u8; DIVERSIFIER_BYTES] {
                        bit = Fp::ONE;
                    }
                    let d_fps = diversifier_to_fps(d);
                    set(&dig, &d_fps, 0, Fp::new(DIVERSIFY_OWNER_RPO_DOMAIN), false);
                }
                Kind::OldCm => {
                    let eff_owner = if old_note.diversifier == [0u8; DIVERSIFIER_BYTES] {
                        cmr
                    } else {
                        dig
                    };
                    set(
                        &eff_owner,
                        &[
                            Fp::new(old_note.value),
                            old_note.r[0],
                            old_note.r[1],
                            old_note.r[2],
                        ],
                        0,
                        Fp::new(CM_DOMAIN),
                        false,
                    );
                }
                Kind::OldAsset | Kind::NewAsset => {
                    let ad = self.asset_dig.ok_or(StarkError::InvalidTrace(
                        "missing asset_dig for non-native asset",
                    ))?;
                    set(&dig, &ad, 0, Fp::new(ASSET_CM_DOMAIN), false);
                }
                Kind::NotePath(l) => {
                    let sib = note_merkle_path[l];
                    if (local_pos >> l) & 1 == 1 {
                        bit = Fp::ONE;
                        pos += Fp::new(1u64 << l);
                        set(&sib, &dig, 0, Fp::ZERO, false);
                    } else {
                        set(&dig, &sib, 0, Fp::ZERO, false);
                    }
                }
                Kind::OldNf => set(&cmr, nk, 0, self.retired_nf_base() + pos, false),
                Kind::RevNf => set(
                    &dig,
                    &[
                        Fp::new(self.statement.retired_era),
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO,
                    ],
                    0,
                    Fp::new(REVIVAL_NF_DOMAIN),
                    false,
                ),
                Kind::GapLeaf => set(
                    &[
                        Fp::new(gap_witness.low.0),
                        Fp::new(gap_witness.low.1),
                        Fp::new(gap_witness.next.0),
                        Fp::new(gap_witness.next.1),
                    ],
                    &[Fp::ZERO; 4],
                    0,
                    Fp::new(REVIVAL_GAP_LEAF_DOMAIN),
                    false,
                ),
                Kind::GapPath(l) => {
                    let sib = gap_witness.siblings[l];
                    if (gap_witness.position >> l) & 1 == 1 {
                        bit = Fp::ONE;
                        set(&sib, &dig, 0, Fp::ZERO, false);
                    } else {
                        set(&dig, &sib, 0, Fp::ZERO, false);
                    }
                }
                Kind::NewCm => {
                    set(
                        &new_note.owner,
                        &[
                            Fp::new(new_note.value),
                            new_note.r[0],
                            new_note.r[1],
                            new_note.r[2],
                        ],
                        0,
                        Fp::new(CM_DOMAIN),
                        false,
                    );
                }
            }

            let load_cmr = if has_asset {
                matches!(kind, Kind::Ak | Kind::Owner | Kind::OldAsset)
            } else {
                matches!(kind, Kind::Ak | Kind::Owner | Kind::OldCm)
            };

            for r in 0..CYCLE {
                let row = CYCLE * c_idx + r;
                for j in 0..STATE_WIDTH {
                    t[COL_RPO + j][row] = s[j];
                }
                for j in 0..4 {
                    t[COL_CMR + j][row] = cmr[j];
                }
                t[COL_POS][row] = pos;
                t[COL_BIT][row] = bit;
                if r < NUM_ROUNDS {
                    rpo::apply_round(&mut s, r);
                }
            }
            if load_cmr {
                cmr = rpo::digest_of(&s);
            }
            prev = s;
        }

        Ok(t)
    }
}

impl xcr_stark::__sealed::Sealed for EraMigrationRevivalAir {}

impl Air for EraMigrationRevivalAir {
    fn id(&self) -> &'static str {
        ERA_MIGRATION_REVIVAL_AIR_ID
    }
    fn width(&self) -> usize {
        TRACE_WIDTH
    }
    fn trace_rows(&self) -> usize {
        self.rows()
    }
    fn constraint_degree(&self) -> usize {
        8
    }
    fn num_constraints(&self) -> usize {
        NUM_CONSTRAINTS
    }

    fn longest_periodic_column_len(&self) -> usize {
        self.rows().next_power_of_two().max(CYCLE)
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();
        let len = self.rows().next_power_of_two();
        let mut sel = vec![vec![Fp::ZERO; len]; NUM_SEL];
        let mut set = |p: usize, row: usize, v: Fp| sel[p - P_BASE][row] = v;
        let has_asset = self.asset_dig.is_some();

        for (c_idx, &kind) in self.sched.iter().enumerate() {
            let t = CYCLE * c_idx;
            let t_end = t + CYCLE - 1;
            match kind {
                Kind::Dummy => {}
                Kind::Ak => {
                    set(P_AK, t - 1, Fp::ONE);
                    set(P_LOAD_CMR, t_end, Fp::ONE);
                }
                Kind::Nkc => set(P_NKC, t - 1, Fp::ONE),
                Kind::Owner => {
                    set(P_OWNER, t - 1, Fp::ONE);
                    set(P_LOAD_CMR, t_end, Fp::ONE);
                }
                Kind::Diversify => set(P_DIV, t - 1, Fp::ONE),
                Kind::OldCm => {
                    set(P_OLD_CM, t - 1, Fp::ONE);
                    if !has_asset {
                        set(P_LOAD_CMR, t_end, Fp::ONE);
                    }
                }
                Kind::OldAsset => {
                    set(P_ASSET, t - 1, Fp::ONE);
                    set(P_LOAD_CMR, t_end, Fp::ONE);
                }
                Kind::NotePath(l) => {
                    set(P_NOTE_PATH, t - 1, Fp::ONE);
                    set(P_LVL, t - 1, Fp::new(1u64 << l));
                }
                Kind::OldNf => set(P_OLD_NF, t - 1, Fp::ONE),
                Kind::RevNf => set(P_REV_NF, t - 1, Fp::ONE),
                Kind::GapLeaf => set(P_GAP_LEAF, t - 1, Fp::ONE),
                Kind::GapPath(_) => set(P_GAP_PATH, t - 1, Fp::ONE),
                Kind::NewCm => set(P_NEW_CM, t - 1, Fp::ONE),
                Kind::NewAsset => set(P_ASSET, t - 1, Fp::ONE),
            }
        }

        // Fixed range-check windows on Lanes A & B:
        for &(start, bits) in &[
            (1usize, 32usize),
            (34, 32),
            (67, 32),
            (100, 32),
            (133, 32),
            (166, 32),
            (199, 32),
            (232, VALUE_BITS),
        ] {
            for k in 0..bits {
                set(P_RC_A_WIN, start + k, Fp::ONE);
            }
            set(P_RC_A_END, start + bits, Fp::ONE);
        }
        for &(start, bits) in &[
            (1usize, 32usize),
            (34, 32),
            (67, 32),
            (100, 32),
            (133, 32),
            (166, 32),
            (200, 32),
        ] {
            for k in 0..bits {
                set(P_RC_B_WIN, start + k, Fp::ONE);
            }
            set(P_RC_B_END, start + bits, Fp::ONE);
        }
        set(P_LOAD_0, 0, Fp::ONE);
        set(P_LOAD_1, 33, Fp::ONE);
        set(P_LOAD_2, 66, Fp::ONE);
        set(P_LOAD_3, 99, Fp::ONE);
        set(P_LOAD_4, 132, Fp::ONE);
        set(P_LOAD_5, 165, Fp::ONE);
        set(P_CMP_LO, 198, Fp::ONE);
        set(P_CMP_HI, 199, Fp::ONE);
        set(P_LOAD_VAL, 231, Fp::ONE);

        set(P_CAN_0, 1, Fp::ONE);
        set(P_CAN_1, 2, Fp::ONE);
        set(P_CAN_2, 3, Fp::ONE);
        set(P_CAN_3, 4, Fp::ONE);
        set(P_CAN_4, 5, Fp::ONE);
        set(P_CAN_5, 6, Fp::ONE);

        cols.extend(sel);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let one = E::ONE;
        let zero = E::ZERO;
        let two = E::from(Fp::new(2));
        let two_pow_32 = E::from(TWO_POW_32);
        let u32_max = E::from(U32_MAX_FP);
        let f = per[0];
        let round = round_constraints(cur, next, &per[1..13], &per[13..25]);

        let k_ak = per[P_AK];
        let k_nkc = per[P_NKC];
        let k_owner = per[P_OWNER];
        let k_div = per[P_DIV];
        let k_old_cm = per[P_OLD_CM];
        let k_asset = per[P_ASSET];
        let k_npath = per[P_NOTE_PATH];
        let lvl = per[P_LVL];
        let k_old_nf = per[P_OLD_NF];
        let k_rev_nf = per[P_REV_NF];
        let k_gleaf = per[P_GAP_LEAF];
        let k_gpath = per[P_GAP_PATH];
        let k_new_cm = per[P_NEW_CM];
        let load_cmr = per[P_LOAD_CMR];
        let b = next[COL_BIT];

        let low0 = cur[COL_L] * two_pow_32 + cur[COL_L + 1];
        let low1 = cur[COL_L + 2] * two_pow_32 + cur[COL_L + 3];
        let nf0 = cur[COL_F] * two_pow_32 + cur[COL_F + 1];
        let nf1 = cur[COL_F + 2] * two_pow_32 + cur[COL_F + 3];
        let nxt0 = cur[COL_N] * two_pow_32 + cur[COL_N + 1];
        let nxt1 = cur[COL_N + 2] * two_pow_32 + cur[COL_N + 3];

        // 1. RPO 12 state columns (slots 0..12).
        let retired_era_e = E::from(Fp::new(self.statement.retired_era));
        let nf_base_e = E::from(self.retired_nf_base());
        let is_legacy = matches!(self.auth, EraMigrationAuth::LegacySweep { .. });
        let ak_or_lk_domain = if is_legacy { LK_DOMAIN } else { AK_DOMAIN };
        for j in 0..STATE_WIDTH {
            let n = next[j];
            let cap = |len: u64, dom: E, is_hash: bool| -> E {
                match j - CAPACITY_START {
                    0 => n - E::from(Fp::new(len)),
                    1 => n - dom,
                    2 if is_hash => n - one,
                    _ => n,
                }
            };
            let ak = if j < 4 {
                zero
            } else if j < CAPACITY_START {
                n
            } else {
                cap(4, E::from(Fp::new(ak_or_lk_domain)), true)
            };
            let nkc = if j < 4 {
                n - cur[COL_NK + j]
            } else if j < CAPACITY_START {
                n
            } else {
                cap(4, E::from(Fp::new(NKC_DOMAIN)), true)
            };
            let owner = if j < 4 {
                if is_legacy {
                    // Free-witnessed `ak` locked by the `Kind::Owner` output boundary `== owner`.
                    zero
                } else {
                    n - cur[COL_CMR + j]
                }
            } else if j < CAPACITY_START {
                n - cur[j - 4]
            } else {
                cap(0, E::from(Fp::new(OWNER_DOMAIN)), false)
            };
            let div_step = if j < 4 {
                n - cur[j]
            } else if j < CAPACITY_START {
                zero
            } else {
                cap(0, E::from(Fp::new(DIVERSIFY_OWNER_RPO_DOMAIN)), false)
            };
            let old_cm = if j < 4 {
                let eff_owner = cur[COL_CMR + j] + cur[COL_BIT] * (cur[j] - cur[COL_CMR + j]);
                n - eff_owner
            } else if j == 4 {
                n - cur[COL_VAL]
            } else if j < CAPACITY_START {
                zero
            } else {
                cap(0, E::from(Fp::new(CM_DOMAIN)), false)
            };
            let path = if j < 4 {
                (one - b) * (n - cur[j])
            } else if j < CAPACITY_START {
                b * (n - cur[j - 4])
            } else {
                n
            };
            let old_nf = if j < 4 {
                n - cur[COL_CMR + j]
            } else if j < CAPACITY_START {
                n - cur[COL_NK + (j - 4)]
            } else {
                cap(0, nf_base_e + cur[COL_POS], false)
            };
            let rev_nf = if j < 4 {
                n - cur[j]
            } else if j == 4 {
                n - retired_era_e
            } else if j < CAPACITY_START {
                n
            } else {
                cap(0, E::from(Fp::new(REVIVAL_NF_DOMAIN)), false)
            };
            let gleaf = match j {
                0 => n - low0,
                1 => n - low1,
                2 => n - nxt0,
                3 => n - nxt1,
                4..=7 => n,
                _ => cap(0, E::from(Fp::new(REVIVAL_GAP_LEAF_DOMAIN)), false),
            };
            let new_cm = if j < 4 {
                zero
            } else if j == 4 {
                // Exact value conservation: new note value MUST equal retired note value!
                n - cur[COL_VAL]
            } else if j < CAPACITY_START {
                zero
            } else {
                cap(0, E::from(Fp::new(CM_DOMAIN)), false)
            };

            let mut term = f * round[j]
                + k_ak * ak
                + k_nkc * nkc
                + k_owner * owner
                + k_div * div_step
                + k_old_cm * old_cm
                + (k_npath + k_gpath) * path
                + k_old_nf * old_nf
                + k_rev_nf * rev_nf
                + k_gleaf * gleaf
                + k_new_cm * new_cm;
            if let Some(ad) = self.asset_dig {
                let abind = if j < 4 {
                    n - cur[j]
                } else if j < CAPACITY_START {
                    n - E::from(ad[j - 4])
                } else {
                    cap(0, E::from(Fp::new(ASSET_CM_DOMAIN)), false)
                };
                term += k_asset * abind;
            }
            out[j] = term;
        }
        let mut c = 12;

        // 2. Constant witness columns: NK(4), VAL(1), L(4), F(4), N(4) (17 slots -> c=29)
        for j in 0..4 {
            out[c] = next[COL_NK + j] - cur[COL_NK + j];
            c += 1;
        }
        out[c] = next[COL_VAL] - cur[COL_VAL];
        c += 1;
        for j in 0..4 {
            out[c] = next[COL_L + j] - cur[COL_L + j];
            c += 1;
        }
        for j in 0..4 {
            out[c] = next[COL_F + j] - cur[COL_F + j];
            c += 1;
        }
        for j in 0..4 {
            out[c] = next[COL_N + j] - cur[COL_N + j];
            c += 1;
        }

        // 3. CMR(4), POS(1), BIT(2) (7 slots -> c=36)
        for j in 0..4 {
            out[c] = (one - load_cmr) * (next[COL_CMR + j] - cur[COL_CMR + j])
                + load_cmr * (next[COL_CMR + j] - cur[j]);
            c += 1;
        }
        out[c] = k_ak * next[COL_POS]
            + k_npath * (next[COL_POS] - cur[COL_POS] - b * lvl)
            + (one - k_ak - k_npath) * (next[COL_POS] - cur[COL_POS]);
        c += 1;
        out[c] = cur[COL_BIT] * (cur[COL_BIT] - one);
        c += 1;
        out[c] = f * (next[COL_BIT] - cur[COL_BIT]);
        c += 1;

        // 4. Bind `old_spend_nf[0..2]` (output of OldNf, right before RevNf!) to `(nf0, nf1)` (2 slots -> c=38)
        out[c] = k_rev_nf * (cur[0] - nf0);
        c += 1;
        out[c] = k_rev_nf * (cur[1] - nf1);
        c += 1;

        // 5. Canonical `< P` checks across rows 1..=6 (4 slots -> c=42)
        let cb = cur[COL_CAN_BIT];
        out[c] = cb * (cb - one);
        c += 1;
        let p_can =
            per[P_CAN_0] + per[P_CAN_1] + per[P_CAN_2] + per[P_CAN_3] + per[P_CAN_4] + per[P_CAN_5];
        let can_hi = per[P_CAN_0] * cur[COL_L]
            + per[P_CAN_1] * cur[COL_L + 2]
            + per[P_CAN_2] * cur[COL_F]
            + per[P_CAN_3] * cur[COL_F + 2]
            + per[P_CAN_4] * cur[COL_N]
            + per[P_CAN_5] * cur[COL_N + 2];
        let can_lo = per[P_CAN_0] * cur[COL_L + 1]
            + per[P_CAN_1] * cur[COL_L + 3]
            + per[P_CAN_2] * cur[COL_F + 1]
            + per[P_CAN_3] * cur[COL_F + 3]
            + per[P_CAN_4] * cur[COL_N + 1]
            + per[P_CAN_5] * cur[COL_N + 3];
        out[c] = p_can * cb * (can_hi - u32_max);
        c += 1;
        out[c] = p_can * cb * can_lo;
        c += 1;
        out[c] = p_can * (one - cb) * ((u32_max - can_hi) * cur[COL_CAN_INV] - one);
        c += 1;

        // 6. 128-bit strict lexicographical ordering `LOW < NF` (row 198) and `NF < NEXT` (row 199) (9 slots -> c=51)
        let p_cmp_lo = per[P_CMP_LO];
        let p_cmp_hi = per[P_CMP_HI];
        let p_cmp = p_cmp_lo + p_cmp_hi;
        let s3 = cur[COL_CMP_S];
        let s2 = cur[COL_CMP_S + 1];
        let s1 = cur[COL_CMP_S + 2];
        let s0 = cur[COL_CMP_S + 3];
        out[c] = s3 * (s3 - one);
        c += 1;
        out[c] = s2 * (s2 - one);
        c += 1;
        out[c] = s1 * (s1 - one);
        c += 1;
        out[c] = s0 * (s0 - one);
        c += 1;
        out[c] = p_cmp * (s3 + s2 + s1 + s0 - one);
        c += 1;

        let eq3 = s2 + s1 + s0;
        let eq2 = s1 + s0;
        let eq1 = s0;
        // Equality of higher limbs on row 198 (L == F) and row 199 (F == N):
        out[c] =
            p_cmp_lo * eq3 * (cur[COL_F] - cur[COL_L]) + p_cmp_hi * eq3 * (cur[COL_N] - cur[COL_F]);
        c += 1;
        out[c] = p_cmp_lo * eq2 * (cur[COL_F + 1] - cur[COL_L + 1])
            + p_cmp_hi * eq2 * (cur[COL_N + 1] - cur[COL_F + 1]);
        c += 1;
        out[c] = p_cmp_lo * eq1 * (cur[COL_F + 2] - cur[COL_L + 2])
            + p_cmp_hi * eq1 * (cur[COL_N + 2] - cur[COL_F + 2]);
        c += 1;

        // 7. Range-check lanes A & B (6 slots -> c=57)
        let diff_lo_expr = s3 * (cur[COL_F] - cur[COL_L] - one)
            + s2 * (cur[COL_F + 1] - cur[COL_L + 1] - one)
            + s1 * (cur[COL_F + 2] - cur[COL_L + 2] - one)
            + s0 * (cur[COL_F + 3] - cur[COL_L + 3] - one);
        let diff_hi_expr = s3 * (cur[COL_N] - cur[COL_F] - one)
            + s2 * (cur[COL_N + 1] - cur[COL_F + 1] - one)
            + s1 * (cur[COL_N + 2] - cur[COL_F + 2] - one)
            + s0 * (cur[COL_N + 3] - cur[COL_F + 3] - one);

        out[c] = cur[COL_RB_A] * (cur[COL_RB_A] - one);
        c += 1;
        out[c] = cur[COL_RB_B] * (cur[COL_RB_B] - one);
        c += 1;
        out[c] = per[P_RC_A_END] * cur[COL_RC_A];
        c += 1;
        out[c] = per[P_RC_B_END] * cur[COL_RC_B];
        c += 1;
        out[c] = per[P_RC_A_WIN] * (cur[COL_RC_A] - cur[COL_RB_A] - two * next[COL_RC_A])
            + per[P_LOAD_0] * (next[COL_RC_A] - cur[COL_L])
            + per[P_LOAD_1] * (next[COL_RC_A] - cur[COL_L + 1])
            + per[P_LOAD_2] * (next[COL_RC_A] - cur[COL_L + 2])
            + per[P_LOAD_3] * (next[COL_RC_A] - cur[COL_L + 3])
            + per[P_LOAD_4] * (next[COL_RC_A] - cur[COL_F])
            + per[P_LOAD_5] * (next[COL_RC_A] - cur[COL_F + 1])
            + p_cmp_lo * (next[COL_RC_A] - diff_lo_expr)
            + per[P_LOAD_VAL] * (next[COL_RC_A] - cur[COL_VAL]);
        c += 1;
        out[c] = per[P_RC_B_WIN] * (cur[COL_RC_B] - cur[COL_RB_B] - two * next[COL_RC_B])
            + per[P_LOAD_0] * (next[COL_RC_B] - cur[COL_F + 2])
            + per[P_LOAD_1] * (next[COL_RC_B] - cur[COL_F + 3])
            + per[P_LOAD_2] * (next[COL_RC_B] - cur[COL_N])
            + per[P_LOAD_3] * (next[COL_RC_B] - cur[COL_N + 1])
            + per[P_LOAD_4] * (next[COL_RC_B] - cur[COL_N + 2])
            + per[P_LOAD_5] * (next[COL_RC_B] - cur[COL_N + 3])
            + p_cmp_hi * (next[COL_RC_B] - diff_hi_expr);
        c += 1;
        debug_assert_eq!(c, NUM_CONSTRAINTS);
    }

    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let mut b = Vec::new();
        let pin = |b: &mut Vec<BoundaryConstraint>, row: usize, d: &Digest| {
            for (col, &val) in d.iter().enumerate() {
                b.push(BoundaryConstraint {
                    column: col,
                    row,
                    value: val,
                });
            }
        };
        let has_asset = self.asset_dig.is_some();
        for (c_idx, &kind) in self.sched.iter().enumerate() {
            let start = CYCLE * c_idx;
            let end = start + CYCLE - 1;
            match kind {
                Kind::Ak => {
                    if let EraMigrationAuth::LegacySweep { lk, .. } = self.auth {
                        pin(&mut b, end, &lk);
                    }
                }
                Kind::Owner => {
                    if let EraMigrationAuth::LegacySweep { owner, .. } = self.auth {
                        pin(&mut b, end, &owner);
                    }
                }
                Kind::NotePath(l) if l == TREE_DEPTH - 1 => {
                    pin(&mut b, end, &self.statement.retired_era_note_root);
                }
                Kind::RevNf => pin(&mut b, end, &self.statement.revival_nullifier),
                Kind::GapPath(l) if l == self.gap_tree_depth - 1 => {
                    pin(&mut b, end, &self.statement.retired_nullifier_root);
                }
                Kind::NewCm => {
                    if let EraMigrationAuth::LegacySweep { owner, .. } = self.auth {
                        // Lock active-era destination note owner to the deceased owner's canonical
                        // address so heirs can only sweep via the finalized `LegacySplitPolicy`.
                        pin(&mut b, start, &owner);
                    }
                    if !has_asset {
                        pin(&mut b, end, &self.statement.new_commitment);
                    }
                }
                Kind::NewAsset if has_asset => pin(&mut b, end, &self.statement.new_commitment),
                _ => {}
            }
        }
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + ERA_MIGRATION_REVIVAL_STATEMENT_BYTES + 65);
        out.push(self.gap_tree_depth as u8);
        out.extend_from_slice(&self.statement.to_bytes());
        if let EraMigrationAuth::LegacySweep { owner, lk } = self.auth {
            out.push(1);
            out.extend_from_slice(&digest_bytes(&owner));
            out.extend_from_slice(&digest_bytes(&lk));
        }
        out
    }
}

// ============================================================================================== //
// 4. Prover & Verifier Entrypoints                                                               //
// ============================================================================================== //

/// Proves revival of an unspent retired-era note into `active_era` using suite `0x01`
/// ([`StarkParams::DEFAULT`], SHA-256).
pub fn prove_era_migration_revival(
    statement: &EraMigrationRevivalStatement,
    witness: &EraMigrationRevivalWitness,
    seed: [u8; 32],
) -> Result<EraMigrationRevivalProof, StarkError> {
    prove_era_migration_revival_with_suite(
        statement,
        witness,
        PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        &StarkParams::DEFAULT,
        seed,
    )
}

/// Proves revival of an unspent retired-era note into `active_era` using suite `0x02`
/// ([`StarkParams::PQ_128`], SHA3-384, 128-bit quantum BHT collision resistance).
pub fn prove_era_migration_revival_pq128(
    statement: &EraMigrationRevivalStatement,
    witness: &EraMigrationRevivalWitness,
    seed: [u8; 32],
) -> Result<EraMigrationRevivalProof, StarkError> {
    prove_era_migration_revival_with_suite(
        statement,
        witness,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        &StarkParams::PQ_128,
        seed,
    )
}

/// Proves revival under explicit `suite_id` (`0x01` or `0x02`) and `params`.
pub fn prove_era_migration_revival_with_suite(
    statement: &EraMigrationRevivalStatement,
    witness: &EraMigrationRevivalWitness,
    suite_id: u8,
    params: &StarkParams,
    seed: [u8; 32],
) -> Result<EraMigrationRevivalProof, StarkError> {
    let depth = witness.gap_witness.siblings.len();
    let air = EraMigrationRevivalAir::new(statement.clone(), depth).ok_or(
        StarkError::InvalidParams("invalid era migration revival statement"),
    )?;
    let trace = crate::pool::ZeroizeMatrix(air.build_trace(witness)?);
    let envelope = match suite_id {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
            ProofEnvelope::from_stark_proof(&xcr_stark::prove(&air, &trace, params, seed)?)
        }
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            ProofEnvelope::from_stark_proof_384(&xcr_stark::prove_384(&air, &trace, params, seed)?)
        }
        _ => return Err(StarkError::InvalidParams("unsupported revival proof suite")),
    };
    Ok(EraMigrationRevivalProof {
        gap_tree_depth: depth as u8,
        envelope,
    })
}

/// Verifies an [`EraMigrationRevivalProof`] under consensus parameters (`DEFAULT` for suite `0x01`,
/// `PQ_128` for suite `0x02`).
pub fn verify_era_migration_revival(
    statement: &EraMigrationRevivalStatement,
    proof: &EraMigrationRevivalProof,
) -> Result<(), VerifyError> {
    let air = EraMigrationRevivalAir::new(statement.clone(), usize::from(proof.gap_tree_depth))
        .ok_or(VerifyError::BadStatement)?;
    match proof.envelope.suite_id {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
            let sp =
                StarkProof::from_bytes(&proof.envelope.payload).ok_or(VerifyError::Malformed)?;
            xcr_stark::verify(&air, &sp, &StarkParams::DEFAULT)
        }
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            let sp =
                StarkProof384::from_bytes(&proof.envelope.payload).ok_or(VerifyError::Malformed)?;
            xcr_stark::verify_384(&air, &sp, &StarkParams::PQ_128)
        }
        _ => Err(VerifyError::BadStatement),
    }
}

/// Verifies a post-quantum 128-bit BHT-hardened (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`,
/// [`StarkParams::PQ_128`]) [`EraMigrationRevivalProof`], rejecting any suite-`0x01` downgrade.
pub fn verify_era_migration_revival_pq128(
    statement: &EraMigrationRevivalStatement,
    proof: &EraMigrationRevivalProof,
) -> Result<(), VerifyError> {
    if proof.envelope.suite_id != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 {
        return Err(VerifyError::BadStatement);
    }
    let air = EraMigrationRevivalAir::new(statement.clone(), usize::from(proof.gap_tree_depth))
        .ok_or(VerifyError::BadStatement)?;
    let sp = StarkProof384::from_bytes(&proof.envelope.payload).ok_or(VerifyError::Malformed)?;
    xcr_stark::verify_384(&air, &sp, &StarkParams::PQ_128)
}

/// Proves revival of an unspent retired-era note using a restricted [`crate::pool::LegacySweepKey`]
/// (no `ask` required) under suite `0x01` ([`StarkParams::DEFAULT`], SHA-256).
pub fn prove_era_migration_revival_legacy_sweep(
    statement: &EraMigrationRevivalStatement,
    owner: Digest,
    lk: Digest,
    witness: &EraMigrationLegacyRevivalWitness,
    seed: [u8; 32],
) -> Result<EraMigrationRevivalProof, StarkError> {
    prove_era_migration_revival_legacy_sweep_with_suite(
        statement,
        owner,
        lk,
        witness,
        PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        &StarkParams::DEFAULT,
        seed,
    )
}

/// Proves revival of an unspent retired-era note using a restricted [`crate::pool::LegacySweepKey`]
/// (no `ask` required) under suite `0x02` ([`StarkParams::PQ_128`], SHA3-384).
pub fn prove_era_migration_revival_legacy_sweep_pq128(
    statement: &EraMigrationRevivalStatement,
    owner: Digest,
    lk: Digest,
    witness: &EraMigrationLegacyRevivalWitness,
    seed: [u8; 32],
) -> Result<EraMigrationRevivalProof, StarkError> {
    prove_era_migration_revival_legacy_sweep_with_suite(
        statement,
        owner,
        lk,
        witness,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        &StarkParams::PQ_128,
        seed,
    )
}

/// Proves a restricted `LegacySweep` revival under explicit `suite_id` (`0x01` or `0x02`) and
/// `params`.
pub fn prove_era_migration_revival_legacy_sweep_with_suite(
    statement: &EraMigrationRevivalStatement,
    owner: Digest,
    lk: Digest,
    witness: &EraMigrationLegacyRevivalWitness,
    suite_id: u8,
    params: &StarkParams,
    seed: [u8; 32],
) -> Result<EraMigrationRevivalProof, StarkError> {
    let depth = witness.gap_witness.siblings.len();
    let air = EraMigrationRevivalAir::new_with_auth(
        statement.clone(),
        depth,
        EraMigrationAuth::LegacySweep { owner, lk },
    )
    .ok_or(StarkError::InvalidParams(
        "invalid legacy sweep era migration revival statement",
    ))?;
    let trace = crate::pool::ZeroizeMatrix(air.build_legacy_sweep_trace(witness)?);
    let envelope = match suite_id {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
            ProofEnvelope::from_stark_proof(&xcr_stark::prove(&air, &trace, params, seed)?)
        }
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            ProofEnvelope::from_stark_proof_384(&xcr_stark::prove_384(&air, &trace, params, seed)?)
        }
        _ => return Err(StarkError::InvalidParams("unsupported revival proof suite")),
    };
    Ok(EraMigrationRevivalProof {
        gap_tree_depth: depth as u8,
        envelope,
    })
}

/// Verifies a restricted `LegacySweep` [`EraMigrationRevivalProof`] under consensus parameters
/// (`DEFAULT` for suite `0x01`, `PQ_128` for suite `0x02`).
pub fn verify_era_migration_revival_legacy_sweep(
    statement: &EraMigrationRevivalStatement,
    owner: Digest,
    lk: Digest,
    proof: &EraMigrationRevivalProof,
) -> Result<(), VerifyError> {
    let air = EraMigrationRevivalAir::new_with_auth(
        statement.clone(),
        usize::from(proof.gap_tree_depth),
        EraMigrationAuth::LegacySweep { owner, lk },
    )
    .ok_or(VerifyError::BadStatement)?;
    match proof.envelope.suite_id {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
            let sp =
                StarkProof::from_bytes(&proof.envelope.payload).ok_or(VerifyError::Malformed)?;
            xcr_stark::verify(&air, &sp, &StarkParams::DEFAULT)
        }
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            let sp =
                StarkProof384::from_bytes(&proof.envelope.payload).ok_or(VerifyError::Malformed)?;
            xcr_stark::verify_384(&air, &sp, &StarkParams::PQ_128)
        }
        _ => Err(VerifyError::BadStatement),
    }
}

/// Suite-`0x02`-pinned (`StarkParams::PQ_128`, SHA3-384) companion to
/// [`verify_era_migration_revival_legacy_sweep`].
pub fn verify_era_migration_revival_legacy_sweep_pq128(
    statement: &EraMigrationRevivalStatement,
    owner: Digest,
    lk: Digest,
    proof: &EraMigrationRevivalProof,
) -> Result<(), VerifyError> {
    if proof.envelope.suite_id != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 {
        return Err(VerifyError::BadStatement);
    }
    let air = EraMigrationRevivalAir::new_with_auth(
        statement.clone(),
        usize::from(proof.gap_tree_depth),
        EraMigrationAuth::LegacySweep { owner, lk },
    )
    .ok_or(VerifyError::BadStatement)?;
    let sp = StarkProof384::from_bytes(&proof.envelope.payload).ok_or(VerifyError::Malformed)?;
    xcr_stark::verify_384(&air, &sp, &StarkParams::PQ_128)
}

#[inline]
fn split_u128_pair(pair: (u64, u64)) -> [u64; 4] {
    [
        pair.0 >> 32,
        pair.0 & 0xffff_ffff,
        pair.1 >> 32,
        pair.1 & 0xffff_ffff,
    ]
}

fn lex_lt_witness(a: &[u64; 4], b: &[u64; 4]) -> Option<([u64; 4], u64)> {
    for i in 0..4 {
        if a[i] < b[i] {
            let mut s = [0u64; 4];
            s[i] = 1;
            return Some((s, b[i] - a[i] - 1));
        }
        if a[i] > b[i] {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::{NoteTree, SpendingKey, create_note, create_note_with_asset};

    fn assert_air_satisfied<A: Air>(air: &A, trace: &[Vec<Fp>]) {
        let rows = air.trace_rows();
        let w = air.width();
        let periodic = air.periodic_columns();
        let mut cur = vec![Fp::ZERO; w];
        let mut next = vec![Fp::ZERO; w];
        let mut per = vec![Fp::ZERO; periodic.len()];
        let mut out = vec![Fp::ZERO; air.num_constraints()];
        for r in 0..rows - 1 {
            for c in 0..w {
                cur[c] = trace[c][r];
                next[c] = trace[c][r + 1];
            }
            for (p, col) in per.iter_mut().zip(&periodic) {
                *p = col[r % col.len()];
            }
            air.evaluate(&cur, &next, &per, &mut out);
            if let Some((ci, &val)) = out.iter().enumerate().find(|(_, v)| **v != Fp::ZERO) {
                panic!(
                    "EraMigrationRevivalAir constraint {ci} failed at row {r} (cycle={}, mod8={}, val={val:?})",
                    r / CYCLE,
                    r % CYCLE
                );
            }
        }
        for b in air.boundaries() {
            assert_eq!(
                trace[b.column][b.row], b.value,
                "EraMigrationRevivalAir boundary failed at row {} col {}",
                b.row, b.column
            );
        }
    }

    #[test]
    fn era_migration_revival_proves_unspent_retired_note_and_rejects_spent_or_tampered() {
        let alice = SpendingKey::from_seed(&[0x11; 32]);
        let bob = SpendingKey::from_seed(&[0x22; 32]);

        // Simulate Era 1 (`retired_era = 1`, so global positions are > u32::MAX!).
        let retired_era: u64 = 1;
        let active_era: u64 = 5;
        let mut retired_tree = NoteTree::new();

        let (spent_note, _) = create_note(&alice.address(), 777, b"spent", &[0x01; 32]).unwrap();
        let (unspent_note, _) =
            create_note(&alice.address(), 123_456, b"cold-storage", &[0x02; 32]).unwrap();
        let spent_local = retired_tree.append(spent_note.commitment()).unwrap() as u32;
        let unspent_local = retired_tree.append(unspent_note.commitment()).unwrap() as u32;

        let spent_global = global_position(retired_era as u32, spent_local);
        let unspent_global = global_position(retired_era as u32, unspent_local);
        assert!(unspent_global > u64::from(u32::MAX));

        let spent_nf = nullifier_global(&spent_note.commitment(), &alice.nk, spent_global).unwrap();
        let unspent_nf =
            nullifier_global(&unspent_note.commitment(), &alice.nk, unspent_global).unwrap();

        // Compact Era 1 spent nullifiers into a depth-16 non-membership root.
        let retired_nf_set = RetiredEraNullifierSet::with_depth(16, [&spent_nf]);
        assert!(retired_nf_set.prove_non_membership(&spent_nf).is_none());
        let gap_witness = retired_nf_set
            .prove_non_membership(&unspent_nf)
            .expect("unspent note is in a gap");

        // Fresh active-era note conserving exact value (123_456) for Bob.
        let (revived_note, _) =
            create_note(&bob.address(), 123_456, b"revived", &[0x03; 32]).unwrap();

        let stmt = EraMigrationRevivalStatement {
            retired_era,
            active_era,
            retired_era_note_root: retired_tree.root(),
            retired_nullifier_root: retired_nf_set.root(),
            asset_id: Hash32::ZERO,
            revival_nullifier: compute_revival_nullifier(&unspent_nf, retired_era),
            new_commitment: revived_note.commitment(),
            binding: [0x55; 32],
        };
        let witness = EraMigrationRevivalWitness {
            old_note: unspent_note.clone(),
            retired_global_position: unspent_global,
            note_merkle_path: retired_tree.path(u64::from(unspent_local)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
            gap_witness: gap_witness.clone(),
            new_note: revived_note.clone(),
        };

        // 1. Direct row-by-row AIR check + full consensus STARK proof + wire round-trip.
        let air = EraMigrationRevivalAir::new(stmt.clone(), 16).unwrap();
        let trace = air.build_trace(&witness).unwrap();
        assert_air_satisfied(&air, &trace);

        #[cfg(feature = "release-suite")]
        {
            let report = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(report.proven_bits >= 100.0, "{report:?}");
        }

        let proof = prove_era_migration_revival(&stmt, &witness, [0x77; 32]).unwrap();
        assert_eq!(verify_era_migration_revival(&stmt, &proof), Ok(()));
        let wire = proof.to_bytes();
        assert_eq!(
            EraMigrationRevivalProof::from_bytes(&wire),
            Some(proof.clone())
        );
        assert_eq!(
            EraMigrationRevivalStatement::from_bytes(&stmt.to_bytes()),
            Some(stmt.clone())
        );

        // 2. Reject already-spent nullifier! Even if attacker supplies a valid OTHER gap witness.
        let spent_stmt = EraMigrationRevivalStatement {
            revival_nullifier: compute_revival_nullifier(&spent_nf, retired_era),
            ..stmt.clone()
        };
        let spent_witness = EraMigrationRevivalWitness {
            old_note: spent_note,
            retired_global_position: spent_global,
            note_merkle_path: retired_tree.path(u64::from(spent_local)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
            gap_witness: gap_witness.clone(), // gap does NOT contain spent_nf!
            new_note: create_note(&bob.address(), 777, b"", &[0x04; 32])
                .unwrap()
                .0,
        };
        assert!(prove_era_migration_revival(&spent_stmt, &spent_witness, [0x78; 32]).is_err());

        // 3. Reject value inflation (old value 123_456 -> new value 123_457)!
        let (inflated_note, _) =
            create_note(&bob.address(), 123_457, b"inflate", &[0x05; 32]).unwrap();
        let inflated_stmt = EraMigrationRevivalStatement {
            new_commitment: inflated_note.commitment(),
            ..stmt.clone()
        };
        let mut inflated_witness = witness.clone();
        inflated_witness.new_note = inflated_note;
        assert!(
            prove_era_migration_revival(&inflated_stmt, &inflated_witness, [0x79; 32]).is_err()
        );

        // 4. Reject tampered statement fields against valid proof:
        let mut bad_root = stmt.clone();
        bad_root.retired_nullifier_root[0] += Fp::ONE;
        assert!(verify_era_migration_revival(&bad_root, &proof).is_err());

        let mut bad_new_cm = stmt.clone();
        bad_new_cm.new_commitment[0] += Fp::ONE;
        assert!(verify_era_migration_revival(&bad_new_cm, &proof).is_err());

        let mut bad_asset = stmt.clone();
        bad_asset.asset_id = Hash32([0xaa; 32]);
        assert!(verify_era_migration_revival(&bad_asset, &proof).is_err());

        // 5. Non-native PQ-MASP asset revival ALSO proves & verifies cleanly (and rejects cross-asset)!
        let token_id = Hash32([0x99; 32]);
        let (tok_old, _) =
            create_note_with_asset(&alice.address(), 50_000, token_id, b"tok", &[0x12; 32])
                .unwrap();
        let (tok_new, _) =
            create_note_with_asset(&bob.address(), 50_000, token_id, b"tok2", &[0x13; 32]).unwrap();
        let tok_local = retired_tree.append(tok_old.commitment()).unwrap() as u32;
        let tok_global = global_position(retired_era as u32, tok_local);
        let tok_nf = nullifier_global(&tok_old.commitment(), &alice.nk, tok_global).unwrap();
        let tok_gap = retired_nf_set.prove_non_membership(&tok_nf).unwrap();
        let tok_stmt = EraMigrationRevivalStatement {
            retired_era,
            active_era,
            retired_era_note_root: retired_tree.root(),
            retired_nullifier_root: retired_nf_set.root(),
            asset_id: token_id,
            revival_nullifier: compute_revival_nullifier(&tok_nf, retired_era),
            new_commitment: tok_new.commitment(),
            binding: [0x66; 32],
        };
        let tok_witness = EraMigrationRevivalWitness {
            old_note: tok_old,
            retired_global_position: tok_global,
            note_merkle_path: retired_tree.path(u64::from(tok_local)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
            gap_witness: tok_gap,
            new_note: tok_new,
        };
        let tok_proof =
            prove_era_migration_revival_pq128(&tok_stmt, &tok_witness, [0x7a; 32]).unwrap();
        assert_eq!(verify_era_migration_revival(&tok_stmt, &tok_proof), Ok(()));
        assert_eq!(
            verify_era_migration_revival_pq128(&tok_stmt, &tok_proof),
            Ok(())
        );
        // Suite-0x01 proof MUST be rejected by `verify_era_migration_revival_pq128` (anti-downgrade!):
        assert_eq!(
            verify_era_migration_revival_pq128(&stmt, &proof),
            Err(VerifyError::BadStatement)
        );
    }

    #[test]
    fn era_migration_revival_supports_diversified_v2_notes_and_legacy_sweep_heirs() {
        let alice = SpendingKey::from_seed(&[0x31; 32]);
        let bob = SpendingKey::from_seed(&[0x42; 32]);
        let heir_lsk = alice.legacy_sweep_key();

        let retired_era: u64 = 2;
        let active_era: u64 = 7;
        let mut retired_tree = NoteTree::new();

        // Diversified V2 note received by Alice in retired Era 2!
        let div_a = [0x9a; DIVERSIFIER_BYTES];
        let div_b = [0x4c; DIVERSIFIER_BYTES];
        let (div_note_a, _) = create_note(
            &alice.diversified_address(div_a),
            90_000,
            b"div-owner",
            &[0x21; 32],
        )
        .unwrap();
        let (div_note_b, _) = create_note(
            &alice.diversified_address(div_b),
            45_000,
            b"div-heir",
            &[0x22; 32],
        )
        .unwrap();
        let local_a = retired_tree.append(div_note_a.commitment()).unwrap() as u32;
        let local_b = retired_tree.append(div_note_b.commitment()).unwrap() as u32;

        let global_a = global_position(retired_era as u32, local_a);
        let global_b = global_position(retired_era as u32, local_b);
        let nf_a = nullifier_global(&div_note_a.commitment(), &alice.nk, global_a).unwrap();
        let nf_b = nullifier_global(&div_note_b.commitment(), &alice.nk, global_b).unwrap();

        let spent_dummy = [Fp::new(999), Fp::new(888), Fp::new(777), Fp::new(666)];
        let retired_nf_set = RetiredEraNullifierSet::with_depth(16, [&spent_dummy]);
        let gap_a = retired_nf_set.prove_non_membership(&nf_a).unwrap();
        let gap_b = retired_nf_set.prove_non_membership(&nf_b).unwrap();

        // 1. Owner revives diversified V2 note (`Kind::Diversify`, `A1-H4`) with PQ-128 proof:
        let (revived_a, _) =
            create_note(&bob.address(), 90_000, b"revived-div", &[0x23; 32]).unwrap();
        let stmt_a = EraMigrationRevivalStatement {
            retired_era,
            active_era,
            retired_era_note_root: retired_tree.root(),
            retired_nullifier_root: retired_nf_set.root(),
            asset_id: Hash32::ZERO,
            revival_nullifier: compute_revival_nullifier(&nf_a, retired_era),
            new_commitment: revived_a.commitment(),
            binding: [0xaa; 32],
        };
        let witness_a = EraMigrationRevivalWitness {
            old_note: div_note_a.clone(),
            retired_global_position: global_a,
            note_merkle_path: retired_tree.path(u64::from(local_a)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
            gap_witness: gap_a,
            new_note: revived_a,
        };
        let air_a = EraMigrationRevivalAir::new(stmt_a.clone(), 16).unwrap();
        let trace_a = air_a.build_trace(&witness_a).unwrap();
        assert_air_satisfied(&air_a, &trace_a);

        let proof_a = prove_era_migration_revival_pq128(&stmt_a, &witness_a, [0x81; 32]).unwrap();
        assert_eq!(
            verify_era_migration_revival_pq128(&stmt_a, &proof_a),
            Ok(())
        );
        assert_eq!(verify_era_migration_revival(&stmt_a, &proof_a), Ok(()));

        // Wrong diversifier in witness MUST fail trace construction:
        let mut bad_div_witness = witness_a;
        bad_div_witness.old_note.diversifier[0] ^= 1;
        assert!(air_a.build_trace(&bad_div_witness).is_err());

        // 2. Heir holding `LegacySweepKey` (NO `ask`!) revives Alice's diversified retired-era note
        //    into Alice's canonical active-era address (`A7-HIGH-3`)!
        let (revived_for_alice, _) =
            create_note(&alice.address(), 45_000, b"heir-revived", &[0x24; 32]).unwrap();
        let stmt_b = EraMigrationRevivalStatement {
            retired_era,
            active_era,
            retired_era_note_root: retired_tree.root(),
            retired_nullifier_root: retired_nf_set.root(),
            asset_id: Hash32::ZERO,
            revival_nullifier: compute_revival_nullifier(&nf_b, retired_era),
            new_commitment: revived_for_alice.commitment(),
            binding: [0xbb; 32],
        };
        let legacy_witness = EraMigrationLegacyRevivalWitness {
            old_note: div_note_b.clone(),
            retired_global_position: global_b,
            note_merkle_path: retired_tree.path(u64::from(local_b)).unwrap(),
            ak: heir_lsk.ak,
            nk: heir_lsk.fvk.nk,
            lsk: heir_lsk.lsk,
            gap_witness: gap_b.clone(),
            new_note: revived_for_alice,
        };
        let owner = alice.owner();
        let lk = heir_lsk.lk();
        let air_b = EraMigrationRevivalAir::new_with_auth(
            stmt_b.clone(),
            16,
            EraMigrationAuth::LegacySweep { owner, lk },
        )
        .unwrap();
        let trace_b = air_b.build_legacy_sweep_trace(&legacy_witness).unwrap();
        assert_air_satisfied(&air_b, &trace_b);

        let legacy_proof = prove_era_migration_revival_legacy_sweep_pq128(
            &stmt_b,
            owner,
            lk,
            &legacy_witness,
            [0x82; 32],
        )
        .unwrap();
        assert_eq!(
            verify_era_migration_revival_legacy_sweep_pq128(&stmt_b, owner, lk, &legacy_proof),
            Ok(())
        );
        assert_eq!(
            verify_era_migration_revival_legacy_sweep(&stmt_b, owner, lk, &legacy_proof),
            Ok(())
        );

        // Cross-mode replay: LegacySweep proof MUST NOT verify under Owner verifier!
        assert!(verify_era_migration_revival(&stmt_b, &legacy_proof).is_err());
        // Tampered `lk` or `owner` MUST fail verification!
        let mut bad_lk = lk;
        bad_lk[0] += Fp::ONE;
        assert!(
            verify_era_migration_revival_legacy_sweep_pq128(&stmt_b, owner, bad_lk, &legacy_proof)
                .is_err()
        );
        let mut bad_owner = owner;
        bad_owner[0] += Fp::ONE;
        assert!(
            verify_era_migration_revival_legacy_sweep_pq128(&stmt_b, bad_owner, lk, &legacy_proof)
                .is_err()
        );

        // Malicious heir trying to divert revived note to heir's OWN address (bypassing LegacySplitPolicy!)
        // MUST be rejected in-circuit!
        let (diverted_note, _) =
            create_note(&bob.address(), 45_000, b"steal", &[0x25; 32]).unwrap();
        let diverted_stmt = EraMigrationRevivalStatement {
            new_commitment: diverted_note.commitment(),
            ..stmt_b.clone()
        };
        let mut diverted_witness = legacy_witness.clone();
        diverted_witness.new_note = diverted_note;
        assert!(
            prove_era_migration_revival_legacy_sweep_pq128(
                &diverted_stmt,
                owner,
                lk,
                &diverted_witness,
                [0x83; 32]
            )
            .is_err()
        );

        // Wrong `lsk` (unauthorized stranger) MUST fail!
        let mut bad_lsk_witness = legacy_witness;
        bad_lsk_witness.lsk[0] += Fp::ONE;
        assert!(
            prove_era_migration_revival_legacy_sweep_pq128(
                &stmt_b,
                owner,
                lk,
                &bad_lsk_witness,
                [0x84; 32]
            )
            .is_err()
        );
    }

    #[test]
    fn da_p2_tg3_full_statement_mutation_matrix_wire_corruption_and_cheating_traces() {
        fn air_has_violation(air: &EraMigrationRevivalAir, trace: &[Vec<Fp>]) -> bool {
            let rows = air.trace_rows();
            let w = air.width();
            let periodic = air.periodic_columns();
            let mut cur = vec![Fp::ZERO; w];
            let mut next = vec![Fp::ZERO; w];
            let mut per = vec![Fp::ZERO; periodic.len()];
            let mut out = vec![Fp::ZERO; air.num_constraints()];
            for r in 0..rows - 1 {
                for c in 0..w {
                    cur[c] = trace[c][r];
                    next[c] = trace[c][r + 1];
                }
                for (p, col) in per.iter_mut().zip(&periodic) {
                    *p = col[r % col.len()];
                }
                air.evaluate(&cur, &next, &per, &mut out);
                if out.iter().any(|&v| v != Fp::ZERO) {
                    return true;
                }
            }
            air.boundaries()
                .iter()
                .any(|b| trace[b.column][b.row] != b.value)
        }

        let alice = SpendingKey::from_seed(&[0x61; 32]);
        let bob = SpendingKey::from_seed(&[0x62; 32]);
        let retired_era: u64 = 1;
        let active_era: u64 = 5;
        let mut retired_tree = NoteTree::new();

        let (spent_note, _) = create_note(&alice.address(), 500, b"sp", &[0x63; 32]).unwrap();
        let (unspent_note, _) = create_note(&alice.address(), 77_777, b"un", &[0x64; 32]).unwrap();
        let spent_local = retired_tree.append(spent_note.commitment()).unwrap() as u32;
        let unspent_local = retired_tree.append(unspent_note.commitment()).unwrap() as u32;
        let spent_global = global_position(retired_era as u32, spent_local);
        let unspent_global = global_position(retired_era as u32, unspent_local);
        let spent_nf = nullifier_global(&spent_note.commitment(), &alice.nk, spent_global).unwrap();
        let unspent_nf =
            nullifier_global(&unspent_note.commitment(), &alice.nk, unspent_global).unwrap();

        let retired_nf_set = RetiredEraNullifierSet::with_depth(16, [&spent_nf]);
        let gap_witness = retired_nf_set.prove_non_membership(&unspent_nf).unwrap();
        let (revived_note, _) = create_note(&bob.address(), 77_777, b"rv", &[0x65; 32]).unwrap();

        let stmt = EraMigrationRevivalStatement {
            retired_era,
            active_era,
            retired_era_note_root: retired_tree.root(),
            retired_nullifier_root: retired_nf_set.root(),
            asset_id: Hash32::ZERO,
            revival_nullifier: compute_revival_nullifier(&unspent_nf, retired_era),
            new_commitment: revived_note.commitment(),
            binding: [0x66; 32],
        };
        let witness = EraMigrationRevivalWitness {
            old_note: unspent_note,
            retired_global_position: unspent_global,
            note_merkle_path: retired_tree.path(u64::from(unspent_local)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
            gap_witness,
            new_note: revived_note,
        };
        let air = EraMigrationRevivalAir::new(stmt.clone(), 16).unwrap();
        let honest_trace = air.build_trace(&witness).unwrap();
        assert!(!air_has_violation(&air, &honest_trace));

        let proof = prove_era_migration_revival(&stmt, &witness, [0x67; 32]).unwrap();
        assert_eq!(verify_era_migration_revival(&stmt, &proof), Ok(()));

        // 1. Full 8-field `EraMigrationRevivalStatement` mutation matrix:
        let mut s_retired = stmt.clone();
        s_retired.retired_era += 1;
        let mut s_active = stmt.clone();
        s_active.active_era += 1;
        let mut s_note_root = stmt.clone();
        s_note_root.retired_era_note_root[0] += Fp::ONE;
        let mut s_nf_root = stmt.clone();
        s_nf_root.retired_nullifier_root[0] += Fp::ONE;
        let mut s_asset = stmt.clone();
        s_asset.asset_id = Hash32([0xab; 32]);
        let mut s_rev_nf = stmt.clone();
        s_rev_nf.revival_nullifier[0] += Fp::ONE;
        let mut s_new_cm = stmt.clone();
        s_new_cm.new_commitment[0] += Fp::ONE;
        let mut s_binding = stmt.clone();
        s_binding.binding[0] ^= 0x01;

        for (name, mutated) in [
            ("retired_era", s_retired),
            ("active_era", s_active),
            ("retired_era_note_root", s_note_root),
            ("retired_nullifier_root", s_nf_root),
            ("asset_id", s_asset),
            ("revival_nullifier", s_rev_nf),
            ("new_commitment", s_new_cm),
            ("binding", s_binding),
        ] {
            assert!(
                verify_era_migration_revival(&mutated, &proof).is_err(),
                "mutated statement field `{name}` must fail verification"
            );
        }

        // 2. Non-canonical `>= P` limb & invariant rejections on `EraMigrationRevivalStatement::from_bytes`:
        let stmt_wire = stmt.to_bytes();
        assert!(
            EraMigrationRevivalStatement::from_bytes(&stmt_wire[..stmt_wire.len() - 1]).is_none()
        );
        let mut stmt_long = stmt_wire.to_vec();
        stmt_long.push(0);
        assert!(EraMigrationRevivalStatement::from_bytes(&stmt_long).is_none());
        for digest_off in [16usize, 48, 112, 144] {
            for limb in 0..4 {
                for bad_val in [P, P + 1, u64::MAX] {
                    let mut b = stmt_wire;
                    b[digest_off + limb * 8..digest_off + (limb + 1) * 8]
                        .copy_from_slice(&bad_val.to_le_bytes());
                    assert!(
                        EraMigrationRevivalStatement::from_bytes(&b).is_none(),
                        "non-canonical limb {bad_val} at offset {digest_off}+{limb} must be rejected"
                    );
                }
            }
        }
        // Invalid era ordering (`active_era == retired_era`) rejected on decode:
        let mut bad_era_wire = stmt_wire;
        bad_era_wire[8..16].copy_from_slice(&retired_era.to_le_bytes());
        assert!(EraMigrationRevivalStatement::from_bytes(&bad_era_wire).is_none());

        // 3. Strided byte-corruption & malformed decode tests on `EraMigrationRevivalProof`:
        let proof_wire = proof.to_bytes();
        assert!(EraMigrationRevivalProof::from_bytes(&[]).is_none());
        assert!(
            EraMigrationRevivalProof::from_bytes(&proof_wire[..proof_wire.len() - 1]).is_none()
        );
        let mut bad_depth0 = proof_wire.clone();
        bad_depth0[0] = 0;
        assert!(EraMigrationRevivalProof::from_bytes(&bad_depth0).is_none());
        let mut bad_depth_hi = proof_wire.clone();
        bad_depth_hi[0] = (MAX_REVIVAL_GAP_DEPTH as u8) + 1;
        assert!(EraMigrationRevivalProof::from_bytes(&bad_depth_hi).is_none());
        let mut trailing_proof = proof_wire.clone();
        trailing_proof.push(0x00);
        assert!(
            EraMigrationRevivalProof::from_bytes(&trailing_proof)
                .is_none_or(|p| verify_era_migration_revival(&stmt, &p).is_err())
        );

        let stride = (proof_wire.len() / 64).max(1);
        for off in (0..proof_wire.len())
            .step_by(stride)
            .chain(core::iter::once(proof_wire.len() - 1))
        {
            let mut corrupted = proof_wire.clone();
            corrupted[off] ^= 0x01;
            if let Some(decoded) = EraMigrationRevivalProof::from_bytes(&corrupted) {
                assert!(
                    verify_era_migration_revival(&stmt, &decoded).is_err(),
                    "corrupted EraMigrationRevivalProof byte at offset {off} verified!"
                );
            }
        }

        // 4. Direct cheating-trace tests on `EraMigrationRevivalAir`:
        // 4a. Non-canonical `< P` (`hi = u32::MAX, lo = 1`, which wraps `hi * 2^32 + lo == P == 0`):
        for can_bit in [Fp::ZERO, Fp::ONE] {
            let mut forged = honest_trace.clone();
            for row in 0..air.trace_rows() {
                forged[COL_L][row] = U32_MAX_FP;
                forged[COL_L + 1][row] = Fp::ONE;
            }
            forged[COL_CAN_BIT][1] = can_bit;
            forged[COL_CAN_INV][1] = Fp::new(42);
            assert!(
                air_has_violation(&air, &forged),
                "non-canonical < P (hi=u32::MAX, lo=1) must fail AIR for can_bit={can_bit:?}"
            );
        }

        // 4b. 128-bit lex gap violation (`LOW == NF` on row 198, and `NF == NEXT` on row 199,
        //     plus invalid non-one-hot `COL_CMP_S`):
        {
            let mut forged_eq_lo = honest_trace.clone();
            for row in 0..air.trace_rows() {
                for j in 0..4 {
                    forged_eq_lo[COL_L + j][row] = forged_eq_lo[COL_F + j][row];
                }
            }
            assert!(
                air_has_violation(&air, &forged_eq_lo),
                "128-bit lex violation LOW == NF must fail AIR"
            );

            let mut forged_eq_hi = honest_trace.clone();
            for row in 0..air.trace_rows() {
                for j in 0..4 {
                    forged_eq_hi[COL_N + j][row] = forged_eq_hi[COL_F + j][row];
                }
            }
            assert!(
                air_has_violation(&air, &forged_eq_hi),
                "128-bit lex violation NF == NEXT must fail AIR"
            );

            let mut forged_onehot = honest_trace.clone();
            for j in 0..4 {
                forged_onehot[COL_CMP_S + j][198] = Fp::ZERO;
            }
            assert!(
                air_has_violation(&air, &forged_onehot),
                "zeroed one-hot COL_CMP_S must fail AIR"
            );
        }

        // 4c. `NewCm` value conservation violation (minting `old_val + 1` in `NewCm` while
        //     updating `statement.new_commitment` to match the forged commitment):
        {
            let mut forged = honest_trace;
            let new_cm_c = air
                .sched
                .iter()
                .position(|&k| k == Kind::NewCm)
                .expect("Kind::NewCm present");
            let start = CYCLE * new_cm_c;
            let mut s = [Fp::ZERO; STATE_WIDTH];
            for j in 0..STATE_WIDTH {
                s[j] = forged[COL_RPO + j][start];
            }
            s[4] += Fp::ONE; // inflate NewCm value by +1 without changing COL_VAL!
            for r in 0..CYCLE {
                for j in 0..STATE_WIDTH {
                    forged[COL_RPO + j][start + r] = s[j];
                }
                if r < NUM_ROUNDS {
                    rpo::apply_round(&mut s, r);
                }
            }
            let forged_cm = rpo::digest_of(&s);
            let mut inflated_stmt = stmt;
            inflated_stmt.new_commitment = forged_cm;
            let inflated_air = EraMigrationRevivalAir::new(inflated_stmt, 16).unwrap();
            assert!(
                air_has_violation(&inflated_air, &forged),
                "NewCm value inflation must violate value-conservation AIR constraint"
            );
        }
    }
}
