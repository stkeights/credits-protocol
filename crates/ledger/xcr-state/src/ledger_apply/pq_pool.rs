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

//! SetPqPoolFastState, RecordSpentNullifiers, and UpsertPqPool.

use alloc::vec::Vec;
use xcr_crypto::PublicKey;
use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};
use xcr_stark::field::{Fp, P};
use xcr_stark::rpo::{self, Digest};

use crate::archival::RetiredEraRecord;
use crate::ledger_state::LedgerState;
use crate::records::{BackupNoteFrontier384, StoredAccount};
use crate::state_leaves::{
    null_leaf_hash, pq_bal_leaf_hash, pq_frontier_leaf_hash, pq_nullifier_key,
    pq_pool_clean_frontier_leaf_hash, pq_pool_era_nullifier_leaf_hash,
    pq_pool_era_retired_at_leaf_hash, pq_pool_frozen_era_root_leaf_hash,
    pq_pool_live_root_leaf_hash, pq_pool_meta_leaf_hash, pq_pool_note_acc_step,
    pq_pool_raw_nullifier_leaf_hash, pq_recent_root_edge_leaf_hash, pq_recent_root_head_leaf_hash,
    pq_recent_root_tail_leaf_hash, pq_root_leaf_hash, retired_era_backup_root_384_leaf_hash,
    retired_era_note_root_leaf_hash, retired_era_nullifier_root_leaf_hash,
    revival_nullifier_leaf_hash,
};

/// Maximum number of rolling per-transaction note-tree anchor roots retained in
/// [`LedgerState::pq_pool_roots`]. Permanent frozen Era roots are retained alongside this window
/// so consensus RAM stays bounded at 1M/1B users.
pub const MAX_RECENT_PQ_POOL_ROOTS: usize = 4_096;

const _: () = assert!(MAX_RECENT_PQ_POOL_ROOTS > 0);

/// Maximum number of encrypted shielded-pool note ciphertexts retained in hot
/// [`LedgerState::pq_pool_notes`] sliding DA cache (`[E-05]`). Consensus tracks the authoritative
/// global count in [`LedgerState::pq_pool_total_notes`] and active era in
/// [`LedgerState::pq_pool_active_era`], keeping hot RAM strictly `O(1)` across 100B+ notes.
pub const MAX_HOT_POOL_NOTE_CIPHERTEXTS: usize = 4_096;

/// Capacity of a single shielded-pool note era (`2^32` notes, matching `TREE_DEPTH = 32`).
pub const PQ_POOL_ERA_CAPACITY: u64 = 1u64 << 32;

/// Canonical encoded byte length of a depth-32 `NoteFrontier` (`len: u64 (8 B) || 32 × 32 B`).
pub const PQ_POOL_FRONTIER_ENCODED_LEN: usize = 8 + 32 * 32;

/// Extracts the leaf count (`len: u64`) from an encoded `NoteFrontier` byte slice, returning `0`
/// for the empty slice (`NoteFrontier::default()`), or `None` if malformed (`RA2-CRIT-01`).
#[inline]
pub fn pq_pool_frontier_len(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return Some(0);
    }
    if bytes.len() != PQ_POOL_FRONTIER_ENCODED_LEN {
        return None;
    }
    Some(u64::from_le_bytes(bytes[..8].try_into().ok()?))
}

/// Computes the canonical spend-anchor lookup key stored in [`LedgerState::pq_pool_roots`] and
/// [`LedgerState::pq_pool_frozen_era_roots`] for `(era, raw_note_root)` (`RA2-HIGH-01`).
///
/// Matches `xcr_stark_circuits::pool::anchor_key` bit-for-bit: Era 0 uses the raw 32-byte RPO
/// digest directly; Era `>= 1` hashes `(era, raw_note_root)` under `"XCR.POOL.ERA_ANCHOR.V1"`.
#[inline]
pub fn pq_pool_era_anchor_key(era: u32, raw_note_root: &Hash32) -> Hash32 {
    if era == 0 {
        *raw_note_root
    } else {
        xcr_crypto::domain_hash(
            "XCR.POOL.ERA_ANCHOR.V1",
            &[&era.to_le_bytes(), raw_note_root.as_bytes()],
        )
    }
}

/// Maximum valid shielded-pool era index (`u32::MAX - 2`, matching `MAX_NOTE_ERA`).
pub const MAX_PQ_POOL_ERA: u32 = u32::MAX - 2;

/// Default depth of the compacted 128-bit sorted retired-era nullifier gap tree (`2^48` gaps),
/// bit-identical to `xcr_stark_circuits::pool_air::era_migration::MAX_REVIVAL_GAP_DEPTH`.
pub const REVIVAL_GAP_TREE_DEPTH: usize = 48;

/// RPO-256 domain tag for 128-bit sorted retired-era nullifier gap leaves (`< NF_DOMAIN`),
/// bit-identical to `xcr_stark_circuits::pool_air::era_migration::REVIVAL_GAP_LEAF_DOMAIN`.
pub const REVIVAL_GAP_LEAF_DOMAIN: u64 = 0x5245_5632;

/// RPO-256 domain tag for holder-signal spent-key gap leaves (`RA1-C1` / `RA2-CRIT-01`),
/// bit-identical to `xcr_stark_circuits::holder_signal::GAP_LEAF_DOMAIN`.
pub const HOLDER_SIGNAL_GAP_LEAF_DOMAIN: u64 = 0x5349_4734;

/// Sentinel key stride for the holder-signal spent-key gap tree (`2^61`), bit-identical to
/// `xcr_stark_circuits::holder_signal::GAP_SENTINEL_STEP`.
pub const HOLDER_SIGNAL_GAP_SENTINEL_STEP: u64 = 1 << 61;

/// Depth of the holder-signal spent-key gap tree (`2^48` gaps), bit-identical to
/// `xcr_stark_circuits::association_set_air::GAP_TREE_DEPTH`.
pub const HOLDER_SIGNAL_GAP_TREE_DEPTH: usize = 48;

/// RPO-256 domain tag for clean-origin shielded-pool note leaves (`CR-05`), bit-identical to
/// `xcr_stark_circuits::association_set_air::CLEAN_LEAF_DOMAIN`.
pub const CLEAN_LEAF_DOMAIN: u64 = 0x434C_4E34;

#[inline]
fn rpo_digest_from_bytes(bytes: &[u8; 32]) -> Option<Digest> {
    let mut out = [Fp::ZERO; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let v = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().ok()?);
        if v >= P {
            return None;
        }
        *slot = Fp::new(v);
    }
    Some(out)
}

#[inline]
fn rpo_digest_to_bytes(d: &Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, fp) in d.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&fp.value().to_le_bytes());
    }
    out
}

/// Computes `H_LEAF(cm, [global_position(era, local_pos), 0, 0, 0])` bit-identically to
/// `xcr_stark_circuits::association_set_air::try_clean_leaf_in_era`, returning `None` if
/// `era > MAX_PQ_POOL_ERA` (`CR-05`).
#[inline]
pub(crate) fn try_clean_leaf_in_era_digest(
    cm: &Digest,
    era: u32,
    local_pos: u32,
) -> Option<Digest> {
    if era > MAX_PQ_POOL_ERA {
        return None;
    }
    let global_pos = (u64::from(era) << 32) | u64::from(local_pos);
    Some(rpo::merge_in_domain(
        cm,
        &[Fp::new(global_pos), Fp::ZERO, Fp::ZERO, Fp::ZERO],
        Fp::new(CLEAN_LEAF_DOMAIN),
    ))
}

/// Byte-level clean-origin leaf helper returning canonical 32-byte RPO digest bytes, or `None` if
/// `cm` is non-canonical (`>= P`) or `era > MAX_PQ_POOL_ERA` (`CR-05`).
#[inline]
pub fn try_clean_leaf_in_era_bytes(cm: &[u8; 32], era: u32, local_pos: u32) -> Option<[u8; 32]> {
    let cm_d = rpo_digest_from_bytes(cm)?;
    let leaf = try_clean_leaf_in_era_digest(&cm_d, era, local_pos)?;
    Some(rpo_digest_to_bytes(&leaf))
}

/// Pure `#![no_std]` depth-32 RPO-256 `NoteFrontier` mirror maintaining
/// [`LedgerState::pq_pool_clean_frontier`] in `O(32)` without depending on `xcr-stark-circuits`
/// (`CR-05`). Wire format is bit-identical to `xcr_stark_circuits::pool::NoteFrontier`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CleanNoteFrontier {
    len: u64,
    filled: [Digest; 32],
}

impl Default for CleanNoteFrontier {
    fn default() -> Self {
        Self {
            len: 0,
            filled: [[Fp::ZERO; 4]; 32],
        }
    }
}

impl CleanNoteFrontier {
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::default());
        }
        if bytes.len() != PQ_POOL_FRONTIER_ENCODED_LEN {
            return None;
        }
        let len = u64::from_le_bytes(bytes[..8].try_into().ok()?);
        if len > PQ_POOL_ERA_CAPACITY {
            return None;
        }
        let mut filled = [[Fp::ZERO; 4]; 32];
        for (slot, chunk) in filled.iter_mut().zip(bytes[8..].as_chunks::<32>().0) {
            *slot = rpo_digest_from_bytes(chunk)?;
        }
        if len == PQ_POOL_ERA_CAPACITY && filled[1..].iter().any(|d| *d != [Fp::ZERO; 4]) {
            return None;
        }
        Some(Self { len, filled })
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_POOL_FRONTIER_ENCODED_LEN);
        out.extend_from_slice(&self.len.to_le_bytes());
        for d in &self.filled {
            out.extend_from_slice(&rpo_digest_to_bytes(d));
        }
        out
    }

    fn append(&mut self, leaf: Digest) -> Option<u32> {
        let pos = u32::try_from(self.len).ok()?;
        let next_len = self.len.checked_add(1)?;
        let mut node = leaf;
        let mut idx = self.len;
        for filled in &mut self.filled {
            if idx & 1 == 0 {
                *filled = node;
                self.len = next_len;
                return Some(pos);
            }
            node = rpo::merge(filled, &node);
            idx >>= 1;
        }
        self.filled = [[Fp::ZERO; 4]; 32];
        self.filled[0] = node;
        self.len = next_len;
        Some(pos)
    }

    fn root(&self) -> Digest {
        if self.len == PQ_POOL_ERA_CAPACITY {
            return self.filled[0];
        }
        let mut empty = [[Fp::ZERO; 4]; 33];
        for i in 0..32 {
            empty[i + 1] = rpo::merge(&empty[i], &empty[i]);
        }
        let mut node = empty[0];
        for (d, e) in empty.iter().enumerate().take(32) {
            node = if (self.len >> d) & 1 == 1 {
                rpo::merge(&self.filled[d], &node)
            } else {
                rpo::merge(&node, e)
            };
        }
        node
    }
}

/// Computes the canonical 32-byte RPO Merkle root of an encoded depth-32 `NoteFrontier`
/// (`pq_pool_clean_frontier` or `pq_pool_frontier`), returning `None` if empty (`len == 0`) or
/// malformed (`CR-05`).
pub fn compute_clean_frontier_root(frontier_bytes: &[u8]) -> Option<[u8; 32]> {
    if frontier_bytes.is_empty() {
        return None;
    }
    let f = CleanNoteFrontier::from_bytes(frontier_bytes)?;
    if f.len == 0 {
        return None;
    }
    Some(rpo_digest_to_bytes(&f.root()))
}

/// Computes the canonical depth-`depth` (`1..=48`) RPO-256 sorted 128-bit non-membership gap root
/// over a retired era's spent nullifiers (`[E-05]`).
///
/// Produces the **exact bit-identical root** as
/// `xcr_stark_circuits::pool_air::era_migration::RetiredEraNullifierSet::from_spent_bytes(depth, spent).root()`
/// without pulling `xcr-stark-circuits` into `xcr-state`.
pub fn compute_retired_era_nullifier_gap_root<'a>(
    depth: usize,
    raw_nullifiers: impl IntoIterator<Item = &'a [u8; 32]>,
) -> [u8; 32] {
    let depth = depth.clamp(1, REVIVAL_GAP_TREE_DEPTH);
    let mut keys: Vec<(u64, u64)> = raw_nullifiers
        .into_iter()
        .filter_map(rpo_digest_from_bytes)
        .map(|d| (d[0].value(), d[1].value()))
        .collect();
    keys.push((0, 0));
    keys.push((P - 1, P - 1));
    keys.sort_unstable();
    keys.dedup();

    let mut empty = Vec::with_capacity(depth + 1);
    empty.push([Fp::ZERO; 4]);
    for d in 0..depth {
        let prev = empty[d];
        empty.push(rpo::merge(&prev, &prev));
    }

    let mut level: Vec<Digest> = keys
        .windows(2)
        .map(|w| {
            rpo::merge_in_domain(
                &[
                    Fp::new(w[0].0),
                    Fp::new(w[0].1),
                    Fp::new(w[1].0),
                    Fp::new(w[1].1),
                ],
                &[Fp::ZERO; 4],
                Fp::new(REVIVAL_GAP_LEAF_DOMAIN),
            )
        })
        .collect();

    if level.is_empty() {
        return rpo_digest_to_bytes(&empty[depth]);
    }

    for empty_at_lvl in empty.iter().take(depth) {
        let next_len = level.len().div_ceil(2);
        let mut next = Vec::with_capacity(next_len);
        let mut idx = 0usize;
        while idx < level.len() {
            let left = level[idx];
            let right = if idx + 1 < level.len() {
                level[idx + 1]
            } else {
                *empty_at_lvl
            };
            next.push(rpo::merge(&left, &right));
            idx += 2;
        }
        level = next;
    }

    rpo_digest_to_bytes(&level[0])
}

/// Computes the canonical depth-48 RPO-256 holder-signal spent-key gap tree root over canonical
/// raw 32-byte RPO-256 pool spend nullifiers (`RA1-C1` / `RA2-CRIT-01`).
///
/// Produces the **exact bit-identical 32-byte root** as
/// `xcr_stark_circuits::holder_signal::SpentKeyGaps::try_from_pool_nullifier_bytes(nullifiers).root()`
/// (and `SpentKeyGaps::from_spent_nullifiers(nullifiers).root()`):
/// - extracts `spent_key = nf[0].value()` from every canonical 4-limb Goldilocks digest (`< P`),
/// - inserts all `2^61`-spaced sentinels (`0, 2^61, ..., 7 * 2^61`) plus `P - 1`,
/// - sorts and deduplicates keys,
/// - hashes each adjacent gap `(low, next)` as
///   `rpo::merge_in_domain(&[Fp::new(low), Fp::new(next), Fp::ZERO, Fp::ZERO], &[Fp::ZERO; 4], Fp::new(0x5349_4734))`,
/// - folds all gap leaves into a depth-48 RPO-256 Merkle tree padded with zero-leaf empty roots.
pub fn compute_holder_signal_unspent_gap_root<'a>(
    nullifiers: impl IntoIterator<Item = &'a [u8; 32]>,
) -> [u8; 32] {
    let mut keys: Vec<u64> = nullifiers
        .into_iter()
        .filter_map(rpo_digest_from_bytes)
        .map(|d| d[0].value())
        .collect();
    keys.extend(
        (0..=(P - 1) / HOLDER_SIGNAL_GAP_SENTINEL_STEP)
            .map(|i| i * HOLDER_SIGNAL_GAP_SENTINEL_STEP),
    );
    keys.push(P - 1);
    keys.sort_unstable();
    keys.dedup();

    let mut empty = [[Fp::ZERO; 4]; HOLDER_SIGNAL_GAP_TREE_DEPTH + 1];
    for d in 0..HOLDER_SIGNAL_GAP_TREE_DEPTH {
        empty[d + 1] = rpo::merge(&empty[d], &empty[d]);
    }

    let mut level: Vec<Digest> = keys
        .windows(2)
        .map(|w| {
            rpo::merge_in_domain(
                &[Fp::new(w[0]), Fp::new(w[1]), Fp::ZERO, Fp::ZERO],
                &[Fp::ZERO; 4],
                Fp::new(HOLDER_SIGNAL_GAP_LEAF_DOMAIN),
            )
        })
        .collect();

    if level.is_empty() {
        return rpo_digest_to_bytes(&empty[HOLDER_SIGNAL_GAP_TREE_DEPTH]);
    }

    for empty_at_lvl in empty.iter().take(HOLDER_SIGNAL_GAP_TREE_DEPTH) {
        let next_len = level.len().div_ceil(2);
        let mut next = Vec::with_capacity(next_len);
        let mut idx = 0usize;
        while idx < level.len() {
            let left = level[idx];
            let right = if idx + 1 < level.len() {
                level[idx + 1]
            } else {
                *empty_at_lvl
            };
            next.push(rpo::merge(&left, &right));
            idx += 2;
        }
        level = next;
    }

    rpo_digest_to_bytes(&level[0])
}

impl LedgerState {
    /// Derives the deterministic active shielded-pool era index from `total_notes` (`[E-05]`).
    #[inline]
    pub const fn active_pq_pool_era_for_total_notes(total_notes: u64) -> u32 {
        let era = total_notes / PQ_POOL_ERA_CAPACITY;
        if era > MAX_PQ_POOL_ERA as u64 {
            MAX_PQ_POOL_ERA
        } else {
            era as u32
        }
    }

    /// Returns `true` when any decoupled shielded-pool metadata field is non-default.
    #[inline]
    pub fn has_pq_pool_meta(&self) -> bool {
        self.pq_pool_total_notes > 0
            || self.pq_pool_active_era > 0
            || self.pq_pool_note_acc != Hash32::ZERO
            || self.pq_pool_backup_root_384 != [0u8; 48]
    }

    /// Returns the `O(1)` consensus metadata leaf for the shielded pool, or `None` while empty.
    #[inline]
    pub fn pq_pool_meta_leaf(&self) -> Option<Hash32> {
        self.has_pq_pool_meta().then(|| {
            pq_pool_meta_leaf_hash(
                self.pq_pool_total_notes,
                self.pq_pool_active_era,
                &self.pq_pool_note_acc,
                &self.pq_pool_backup_root_384,
            )
        })
    }

    /// Returns the `state_tree` leaf for [`Self::pq_pool_clean_frontier`], or `None` while empty
    /// (`CR-05`).
    #[inline]
    pub fn pq_pool_clean_frontier_leaf(&self) -> Option<Hash32> {
        (!self.pq_pool_clean_frontier.is_empty())
            .then(|| pq_pool_clean_frontier_leaf_hash(&self.pq_pool_clean_frontier))
    }

    /// Computes the canonical 32-byte RPO Merkle root of [`Self::pq_pool_clean_frontier`] in
    /// `O(32)` for `HolderSignalAir` proposal snapshots (`CR-05`, `RA2-HIGH-03`), returning `None`
    /// if empty or malformed.
    ///
    /// At an exact `2^32` era rollover boundary (before the first note of the new active era
    /// arrives), [`Self::pq_pool_clean_frontier`] preserves the completed retired era's full
    /// `len == PQ_POOL_ERA_CAPACITY` frontier so this method continues returning that completed
    /// era's valid clean-origin Merkle root instead of `None`. Once the first note of the new era
    /// (`local_pos == 0`) arrives, [`Self::pq_pool_clean_frontier`] rolls over cleanly to the new
    /// active era (`len == 1`).
    #[inline]
    pub fn pq_pool_clean_frontier_root(&self) -> Option<[u8; 32]> {
        compute_clean_frontier_root(&self.pq_pool_clean_frontier)
    }

    /// Returns the shielded-pool era index committed by [`Self::pq_pool_clean_frontier_root`], or
    /// `None` if [`Self::pq_pool_clean_frontier`] is empty, zero-length, or malformed
    /// (`RA2-HIGH-03`):
    /// - When `pq_pool_clean_frontier` holds a completed retired era (`len == PQ_POOL_ERA_CAPACITY`)
    ///   immediately after an exact `2^32` rollover (0 notes in the new active era), returns the
    ///   completed era index (`pq_pool_active_era - 1`).
    /// - When `0 < len < PQ_POOL_ERA_CAPACITY`, returns `pq_pool_active_era`.
    #[inline]
    pub fn pq_pool_clean_frontier_era(&self) -> Option<u32> {
        if self.pq_pool_clean_frontier.is_empty() {
            return None;
        }
        let len = pq_pool_frontier_len(&self.pq_pool_clean_frontier)?;
        if len == 0 {
            None
        } else if len == PQ_POOL_ERA_CAPACITY {
            if self.pq_pool_total_notes / PQ_POOL_ERA_CAPACITY > u64::from(self.pq_pool_active_era)
            {
                Some(self.pq_pool_active_era)
            } else {
                self.pq_pool_active_era.checked_sub(1)
            }
        } else {
            Some(self.pq_pool_active_era)
        }
    }

    /// Applies [`crate::WalRecord::SetPqPoolCleanFrontier`] (`CR-05`), validating that `frontier`
    /// is either empty or a canonical depth-32 encoded `NoteFrontier` and updating `state_tree`.
    #[must_use]
    pub fn apply_set_pq_pool_clean_frontier(
        &mut self,
        frontier: Vec<u8>,
        update_acc: bool,
    ) -> bool {
        if !frontier.is_empty() && CleanNoteFrontier::from_bytes(&frontier).is_none() {
            return false;
        }
        if update_acc && self.pq_pool_clean_frontier != frontier {
            let old_h = self.pq_pool_clean_frontier_leaf();
            let new_h = (!frontier.is_empty()).then(|| pq_pool_clean_frontier_leaf_hash(&frontier));
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.pq_pool_clean_frontier = frontier;
        true
    }

    /// Updates the parallel `SHAKE256-384` `BackupNoteTree384` root for Year-200 Suite `0x03`
    /// emergency pool exit (`[E-05]`, `[E-06]`).
    pub fn set_pq_pool_backup_root_384(&mut self, backup_root_384: [u8; 48], update_acc: bool) {
        if self.pq_pool_backup_root_384 == backup_root_384 {
            return;
        }
        let old_leaf = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
        self.pq_pool_backup_root_384 = backup_root_384;
        if update_acc {
            let new_leaf = self.pq_pool_meta_leaf();
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Appends one 48-byte `SHAKE256-384` backup note commitment to
    /// [`Self::pq_pool_backup_frontier_384`], advancing
    /// [`Self::pq_pool_backup_tree_384_leaves_count`] and [`Self::pq_pool_backup_root_384`]
    /// atomically (`P-C03`), returning `(global_position, new_backup_root_384)`.
    pub fn append_pq_pool_backup_note_384(
        &mut self,
        backup_cm: [u8; 48],
        update_acc: bool,
    ) -> Result<(u64, [u8; 48]), &'static str> {
        let old_frontier_leaf = (update_acc && !self.pq_pool_backup_frontier_384.is_empty())
            .then(|| self.pq_pool_backup_frontier_384.leaf_hash());
        let pos = self.pq_pool_backup_frontier_384.append(backup_cm)?;
        self.pq_pool_backup_tree_384_leaves_count = self.pq_pool_backup_frontier_384.leaves_count;
        let new_root = self.pq_pool_backup_frontier_384.root();
        self.set_pq_pool_backup_root_384(new_root, update_acc);
        if update_acc {
            let new_frontier_leaf = Some(self.pq_pool_backup_frontier_384.leaf_hash());
            self.state_tree
                .replace(old_frontier_leaf.as_ref(), new_frontier_leaf);
        }
        Ok((pos, new_root))
    }

    /// Appends a batch of 48-byte `SHAKE256-384` backup note commitments atomically (`P-C03`),
    /// returning the updated [`Self::pq_pool_backup_root_384`].
    pub fn append_pq_pool_backup_notes_384(
        &mut self,
        backup_cms: &[[u8; 48]],
        update_acc: bool,
    ) -> Result<[u8; 48], &'static str> {
        if backup_cms.is_empty() {
            return Ok(self.pq_pool_backup_root_384);
        }
        let mut staged = self.pq_pool_backup_frontier_384.clone();
        for &cm in backup_cms {
            let _ = staged.append(cm)?;
        }
        let new_root = staged.root();
        self.set_pq_pool_backup_frontier_384_mem(staged, update_acc);
        Ok(new_root)
    }

    /// Records `backup_root_384` as the frozen depth-32 `SHAKE256-384` backup note root for
    /// retired shielded-pool `era` (`S3-04`), updating [`Self::retired_era_backup_roots_384`] and
    /// `state_tree`.
    pub fn record_retired_era_backup_root_384_mem(
        &mut self,
        era: u32,
        backup_root_384: [u8; 48],
        update_acc: bool,
    ) {
        if backup_root_384 == [0u8; 48] {
            return;
        }
        let old = self
            .retired_era_backup_roots_384
            .insert(era, backup_root_384);
        if update_acc && old != Some(backup_root_384) {
            let old_leaf = old
                .as_ref()
                .map(|r| retired_era_backup_root_384_leaf_hash(era, r));
            let new_leaf = retired_era_backup_root_384_leaf_hash(era, &backup_root_384);
            self.state_tree.replace(old_leaf.as_ref(), Some(new_leaf));
        }
    }

    /// Freezes the active era's `SHAKE256-384` backup note root into
    /// [`Self::retired_era_backup_roots_384`] for `retired_era` and resets
    /// [`Self::pq_pool_backup_frontier_384`] cleanly to empty for the next era (`S3-04`),
    /// eliminating the Year-385.6 global `2^48` ceiling at 1B users.
    pub fn rollover_pq_pool_backup_frontier_384(
        &mut self,
        retired_era: u32,
        update_acc: bool,
    ) -> [u8; 48] {
        self.rollover_pq_pool_backup_frontier_384_inner(retired_era, update_acc, update_acc)
    }

    fn rollover_pq_pool_backup_frontier_384_inner(
        &mut self,
        retired_era: u32,
        update_acc: bool,
        update_meta_leaf: bool,
    ) -> [u8; 48] {
        let frozen = if self.pq_pool_backup_root_384 != [0u8; 48] {
            self.pq_pool_backup_root_384
        } else if !self.pq_pool_backup_frontier_384.is_empty() {
            self.pq_pool_backup_frontier_384.era_root()
        } else {
            [0u8; 48]
        };
        if frozen != [0u8; 48] {
            self.record_retired_era_backup_root_384_mem(retired_era, frozen, update_acc);
        }
        if !self.pq_pool_backup_frontier_384.is_empty() {
            let old_frontier_leaf =
                update_acc.then(|| self.pq_pool_backup_frontier_384.leaf_hash());
            self.pq_pool_backup_frontier_384 = BackupNoteFrontier384::default();
            self.pq_pool_backup_tree_384_leaves_count = 0;
            if let Some(old_h) = old_frontier_leaf {
                self.state_tree.remove(&old_h);
            }
        } else {
            self.pq_pool_backup_tree_384_leaves_count = 0;
        }
        if update_meta_leaf {
            self.set_pq_pool_backup_root_384([0u8; 48], true);
        } else {
            self.pq_pool_backup_root_384 = [0u8; 48];
        }
        frozen
    }

    /// Appends one 48-byte `SHAKE256-384` backup note commitment in depth-32 per-era mode
    /// (`S3-04`), automatically freezing the completed era's 48-byte root into
    /// [`Self::retired_era_backup_roots_384`] and resetting the frontier on the `2^32`-th leaf.
    /// Returns `(pos_in_era, active_backup_root_384, rolled_frozen_era_root_384)`.
    pub fn append_pq_pool_backup_note_384_for_era(
        &mut self,
        backup_cm: [u8; 48],
        update_acc: bool,
    ) -> Result<crate::records::BackupNoteEraAppendOutcome, &'static str> {
        let old_frontier_leaf = (update_acc && !self.pq_pool_backup_frontier_384.is_empty())
            .then(|| self.pq_pool_backup_frontier_384.leaf_hash());
        let (pos, active_root, rolled_frozen) =
            self.pq_pool_backup_frontier_384.append_for_era(backup_cm)?;
        self.pq_pool_backup_tree_384_leaves_count = self.pq_pool_backup_frontier_384.leaves_count;
        if let Some(frozen) = rolled_frozen {
            self.record_retired_era_backup_root_384_mem(
                self.pq_pool_active_era,
                frozen,
                update_acc,
            );
            self.set_pq_pool_backup_root_384([0u8; 48], update_acc);
            if let Some(old_h) = old_frontier_leaf {
                self.state_tree.remove(&old_h);
            }
        } else {
            self.set_pq_pool_backup_root_384(active_root, update_acc);
            if update_acc {
                let new_frontier_leaf = Some(self.pq_pool_backup_frontier_384.leaf_hash());
                self.state_tree
                    .replace(old_frontier_leaf.as_ref(), new_frontier_leaf);
            }
        }
        Ok((pos, active_root, rolled_frozen))
    }

    /// Restores or sets [`Self::pq_pool_backup_frontier_384`], synchronizing
    /// [`Self::pq_pool_backup_tree_384_leaves_count`] and (when non-empty)
    /// [`Self::pq_pool_backup_root_384`] (`P-C03`, `S3-04`).
    pub fn set_pq_pool_backup_frontier_384_mem(
        &mut self,
        frontier: BackupNoteFrontier384,
        update_acc: bool,
    ) {
        if !frontier.is_valid() {
            return;
        }
        let old_leaf = (update_acc && !self.pq_pool_backup_frontier_384.is_empty())
            .then(|| self.pq_pool_backup_frontier_384.leaf_hash());
        let new_leaf = (update_acc && !frontier.is_empty()).then(|| frontier.leaf_hash());
        self.pq_pool_backup_tree_384_leaves_count = frontier.leaves_count;
        // Preserve a depth-32 per-era root already restored by `SetPqPoolMeta` (`S3-04`);
        // otherwise compute the canonical root from `frontier`.
        let computed_root = (!frontier.is_empty()).then(|| {
            if frontier.is_valid_for_depth(crate::records::BACKUP_NOTE_ERA_DEPTH)
                && self.pq_pool_backup_root_384 != [0u8; 48]
                && self.pq_pool_backup_root_384 == frontier.era_root()
            {
                self.pq_pool_backup_root_384
            } else {
                frontier.root()
            }
        });
        self.pq_pool_backup_frontier_384 = frontier;
        if update_acc && old_leaf != new_leaf {
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
        if let Some(root) = computed_root {
            self.set_pq_pool_backup_root_384(root, update_acc);
        }
    }

    /// Appends [`crate::WalRecord::SetPqPoolBackupFrontier384`] when the incremental 384-bit
    /// backup note frontier is non-empty.
    pub fn push_pq_pool_backup_frontier_384_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if !self.pq_pool_backup_frontier_384.is_empty() {
            out.push(crate::WalRecord::SetPqPoolBackupFrontier384 {
                frontier: self.pq_pool_backup_frontier_384.clone(),
            });
        }
    }

    /// Records `note_root` as the frozen note-tree root for retired shielded-pool `era` (`P-C07`),
    /// updating [`Self::retired_era_note_roots`] and `state_tree` when non-zero.
    pub fn record_retired_era_note_root_mem(
        &mut self,
        era: u32,
        note_root: [u8; 32],
        update_acc: bool,
    ) {
        if note_root == [0u8; 32] {
            return;
        }
        let old = self.retired_era_note_roots.insert(era, note_root);
        if update_acc && old != Some(note_root) {
            let old_leaf = old
                .as_ref()
                .map(|r| retired_era_note_root_leaf_hash(era, r));
            let new_leaf = retired_era_note_root_leaf_hash(era, &note_root);
            self.state_tree.replace(old_leaf.as_ref(), Some(new_leaf));
        }
    }

    /// Records a raw 32-byte RPO shielded-pool spend nullifier for `era`, indexing the raw digest
    /// in both [`Self::pq_pool_raw_nullifiers`] (canonical pool-only RPO set for `SpentKeyGaps`,
    /// `[C-15]`) and [`Self::pq_pool_era_raw_nullifiers`] (for exact `RetiredEraNullifierSet`
    /// gap-root compaction, `[E-05]`), plus its keyed [`pq_nullifier_key`] entry in
    /// `pq_pool_era_nullifiers` and `spent_nullifiers`.
    pub fn record_era_raw_nullifier(&mut self, era: u32, raw_nf: [u8; 32], update_acc: bool) {
        if self.retired_era_archives.contains_key(&era) {
            return;
        }
        self.pq_pool_era_raw_nullifiers
            .entry(era)
            .or_default()
            .insert(raw_nf);
        if self.pq_pool_raw_nullifiers.insert(raw_nf) && update_acc {
            let _ = self
                .state_tree
                .try_insert(pq_pool_raw_nullifier_leaf_hash(&raw_nf));
        }
        let key = pq_nullifier_key(&raw_nf);
        self.record_era_nullifier_mem(era, key, update_acc);
    }

    /// Records a shielded-pool spent nullifier tagged with its `era` in both
    /// [`Self::pq_pool_era_nullifiers`] and hot [`Self::spent_nullifiers`] + [`Self::state_tree`]
    /// (`Upgrade #15b`). Ignored if `era` has already been compacted.
    pub fn record_era_nullifier(&mut self, era: u32, nf: Hash32) {
        let was_in_era = self
            .pq_pool_era_nullifiers
            .get(&era)
            .is_some_and(|s| s.contains(&nf));
        if self.record_era_nullifier_mem(era, nf, true) {
            self.epoch_mutated_keys.insert(null_leaf_hash(&nf));
        }
        if !was_in_era
            && self
                .pq_pool_era_nullifiers
                .get(&era)
                .is_some_and(|s| s.contains(&nf))
        {
            self.epoch_mutated_keys
                .insert(pq_pool_era_nullifier_leaf_hash(era, &nf));
        }
    }

    /// Like [`Self::record_era_nullifier`], with explicit `update_acc` control (does not touch
    /// `epoch_mutated_keys` directly so `apply_record_in_memory` tracking / undo stays exact).
    /// Returns `true` iff `nf` was newly inserted into `spent_nullifiers`.
    pub(crate) fn record_era_nullifier_mem(
        &mut self,
        era: u32,
        nf: Hash32,
        update_acc: bool,
    ) -> bool {
        if self.retired_era_archives.contains_key(&era) {
            return false;
        }
        if self
            .pq_pool_era_nullifiers
            .entry(era)
            .or_default()
            .insert(nf)
            && update_acc
        {
            let _ = self
                .state_tree
                .try_insert(pq_pool_era_nullifier_leaf_hash(era, &nf));
        }
        if self.spent_nullifiers.insert(nf) {
            if update_acc {
                let _ = self.state_tree.try_insert(null_leaf_hash(&nf));
            }
            return true;
        }
        false
    }

    /// Marks shielded-pool `era` as retired at `retired_at_epoch`, starting the post-retirement
    /// grace period enforced by [`Self::compact_retired_era_nullifiers`] (`Upgrade #15b`) and
    /// committing the retirement epoch to `state_tree` (`06 MED-05`).
    pub fn mark_era_retired(&mut self, era: u32, retired_at_epoch: u64) {
        if self.mark_era_retired_mem(era, retired_at_epoch, true) {
            self.epoch_mutated_keys
                .insert(pq_pool_era_retired_at_leaf_hash(era, retired_at_epoch));
        }
    }

    /// Like [`Self::mark_era_retired`], with explicit `update_acc` control. Returns `true` iff
    /// `era` was newly marked retired.
    pub(crate) fn mark_era_retired_mem(
        &mut self,
        era: u32,
        retired_at_epoch: u64,
        update_acc: bool,
    ) -> bool {
        if self.retired_era_archives.contains_key(&era)
            || self.pq_pool_era_retired_at.contains_key(&era)
        {
            return false;
        }
        self.pq_pool_era_retired_at.insert(era, retired_at_epoch);
        if update_acc {
            let _ = self
                .state_tree
                .try_insert(pq_pool_era_retired_at_leaf_hash(era, retired_at_epoch));
        }
        true
    }

    /// Returns the compact [`RetiredEraRecord`] for a compacted shielded-pool era, if any.
    #[inline]
    pub fn retired_era_archive(&self, era: u32) -> Option<&RetiredEraRecord> {
        self.retired_era_archives.get(&era)
    }

    /// Returns `true` iff shielded-pool `era` has been compacted into [`Self::retired_era_archives`].
    #[inline]
    pub fn is_era_compacted(&self, era: u32) -> bool {
        self.retired_era_archives.contains_key(&era)
    }

    /// Compacts all hot spent nullifiers belonging to a retired shielded-pool `era` once
    /// `current_epoch >= retired_at_epoch + grace_epochs` (`Upgrade #15b`):
    /// - Enforces that `era` was marked retired via [`Self::mark_era_retired`] and its grace
    ///   window has elapsed (and rejects duplicate compaction or zero `frozen_note_root`).
    /// - Evicts every nullifier of `era` from [`Self::pq_pool_era_nullifiers`], hot
    ///   [`Self::spent_nullifiers`], and [`Self::state_tree`] (and retires `frozen_note_root`
    ///   from active `pq_pool_roots` if present).
    /// - Commits a single compact [`RetiredEraRecord`] into [`Self::retired_era_archives`] and
    ///   [`Self::state_tree`], returning the exact number of evicted hot nullifiers.
    pub fn compact_retired_era_nullifiers(
        &mut self,
        era: u32,
        current_epoch: u64,
        grace_epochs: u64,
        frozen_note_root: Hash32,
        unspent_archive_root: Hash32,
    ) -> Result<u64, &'static str> {
        if self.retired_era_archives.contains_key(&era) {
            return Err("era already compacted");
        }
        if frozen_note_root == Hash32::ZERO {
            return Err("frozen_note_root must be non-zero");
        }
        let Some(&retired_at_epoch) = self.pq_pool_era_retired_at.get(&era) else {
            return Err("era has not been marked retired");
        };
        let Some(eligible_epoch) = retired_at_epoch.checked_add(grace_epochs) else {
            return Err("era grace period epoch overflow");
        };
        if current_epoch < eligible_epoch {
            return Err("era retirement grace period has not elapsed");
        }
        self.compact_retired_era_inner(
            era,
            retired_at_epoch,
            frozen_note_root,
            unspent_archive_root,
            true,
            true,
        )
    }

    /// Applies [`crate::WalRecord::CompactRetiredEra`] (`EX-05`): deterministically compacts
    /// retired shielded-pool `era`'s hot nullifiers into `retired_era_nullifier_roots` and
    /// `retired_era_archives`, clears stale anchors (including `pq_pool_live_root`), and updates
    /// `state_tree` identically across live execution and WAL replay.
    ///
    /// Fails closed (returns `false`) if `era` is already compacted, not marked retired in
    /// [`Self::pq_pool_era_retired_at`], missing a non-zero [`Self::retired_era_note_roots`]
    /// entry, or missing raw RPO nullifiers required for exact gap-root derivation.
    #[must_use]
    pub fn apply_compact_retired_era(&mut self, era: u32, update_acc: bool) -> bool {
        if self.retired_era_archives.contains_key(&era) {
            return false;
        }
        let Some(&retired_at_epoch) = self.pq_pool_era_retired_at.get(&era) else {
            return false;
        };
        let Some(&raw_note_root) = self.retired_era_note_roots.get(&era) else {
            return false;
        };
        let frozen_note_root = Hash32(raw_note_root);
        if frozen_note_root == Hash32::ZERO {
            return false;
        }
        self.compact_retired_era_inner(
            era,
            retired_at_epoch,
            frozen_note_root,
            Hash32::ZERO,
            update_acc,
            false,
        )
        .is_ok()
    }

    fn compact_retired_era_inner(
        &mut self,
        era: u32,
        retired_at_epoch: u64,
        frozen_note_root: Hash32,
        unspent_archive_root: Hash32,
        update_acc: bool,
        record_epoch_mutated: bool,
    ) -> Result<u64, &'static str> {
        // Validate raw RPO nullifier completeness BEFORE mutating any state (`P-C07`): never fall
        // back to SHA-256 `keyed_nfs`, which would build a corrupted gap tree letting spent notes
        // pass revival non-membership proofs.
        let effective_unspent_archive_root = if unspent_archive_root != Hash32::ZERO {
            unspent_archive_root
        } else {
            let keyed_opt = self.pq_pool_era_nullifiers.get(&era);
            let raw_opt = self.pq_pool_era_raw_nullifiers.get(&era);
            let has_keyed = keyed_opt.is_some_and(|k| !k.is_empty());
            if has_keyed {
                let Some(raw) = raw_opt.filter(|r| !r.is_empty()) else {
                    return Err("missing raw RPO nullifiers for retired era gap-root derivation");
                };
                let raw_keys: alloc::collections::BTreeSet<Hash32> =
                    raw.iter().map(pq_nullifier_key).collect();
                if keyed_opt.is_some_and(|keyed| keyed.iter().any(|k| !raw_keys.contains(k))) {
                    return Err(
                        "incomplete raw RPO nullifiers for retired era gap-root derivation",
                    );
                }
                Hash32(compute_retired_era_nullifier_gap_root(
                    REVIVAL_GAP_TREE_DEPTH,
                    raw.iter(),
                ))
            } else if let Some(raw) = raw_opt.filter(|r| !r.is_empty()) {
                Hash32(compute_retired_era_nullifier_gap_root(
                    REVIVAL_GAP_TREE_DEPTH,
                    raw.iter(),
                ))
            } else {
                Hash32(compute_retired_era_nullifier_gap_root(
                    REVIVAL_GAP_TREE_DEPTH,
                    core::iter::empty::<&[u8; 32]>(),
                ))
            }
        };

        let mut evicted = 0u64;
        let raw_nfs = self.pq_pool_era_raw_nullifiers.remove(&era);
        let keyed_nfs = self.pq_pool_era_nullifiers.remove(&era);

        if let Some(era_raw_nfs) = raw_nfs {
            for raw_nf in era_raw_nfs {
                let still_in_other_era = self
                    .pq_pool_era_raw_nullifiers
                    .values()
                    .any(|other| other.contains(&raw_nf));
                if !still_in_other_era && self.pq_pool_raw_nullifiers.remove(&raw_nf) && update_acc
                {
                    let raw_leaf = pq_pool_raw_nullifier_leaf_hash(&raw_nf);
                    self.state_tree.remove(&raw_leaf);
                    if record_epoch_mutated {
                        self.epoch_mutated_keys.insert(raw_leaf);
                    }
                }
            }
        }

        if let Some(era_nfs) = keyed_nfs {
            for nf in era_nfs {
                if update_acc {
                    let era_leaf = pq_pool_era_nullifier_leaf_hash(era, &nf);
                    self.state_tree.remove(&era_leaf);
                    if record_epoch_mutated {
                        self.epoch_mutated_keys.insert(era_leaf);
                    }
                }
                let still_in_other_era = self
                    .pq_pool_era_nullifiers
                    .values()
                    .any(|other| other.contains(&nf));
                if !still_in_other_era && self.spent_nullifiers.remove(&nf) {
                    if update_acc {
                        let leaf = null_leaf_hash(&nf);
                        self.state_tree.remove(&leaf);
                        if record_epoch_mutated {
                            self.epoch_mutated_keys.insert(leaf);
                        }
                    }
                    evicted = evicted.saturating_add(1);
                }
            }
        }

        // Deactivate `era`'s spend anchor from active anchors so spent notes from the compacted
        // era cannot be replayed once their hot nullifiers are evicted (`RA2-HIGH-01`: Era 0 uses
        // the raw RPO root directly; Era >= 1 keys active anchors under `XCR.POOL.ERA_ANCHOR.V1`).
        let anchor = pq_pool_era_anchor_key(era, &frozen_note_root);
        if self.pq_pool_frozen_era_roots.remove(&anchor) && update_acc {
            let frozen_leaf = pq_pool_frozen_era_root_leaf_hash(&anchor);
            self.state_tree.remove(&frozen_leaf);
            if record_epoch_mutated {
                self.epoch_mutated_keys.insert(frozen_leaf);
            }
        }
        if self.pq_pool_live_root == Some(anchor) {
            self.pq_pool_live_root = None;
            if update_acc {
                let live_leaf = pq_pool_live_root_leaf_hash(&anchor);
                self.state_tree.remove(&live_leaf);
                if record_epoch_mutated {
                    self.epoch_mutated_keys.insert(live_leaf);
                }
            }
        }
        self.remove_from_recent_pq_pool_roots(&anchor, update_acc);
        if self.pq_pool_roots.remove(&anchor) && update_acc {
            let root_leaf = pq_root_leaf_hash(&anchor);
            self.state_tree.remove(&root_leaf);
            if record_epoch_mutated {
                self.epoch_mutated_keys.insert(root_leaf);
            }
        }

        // `RA3-M1`: If `pq_pool_clean_frontier` still holds this compacted era's completed
        // `2^32`-note frontier (because no note in the next era has arrived yet), clear it
        // atomically alongside evicting `era`'s hot raw nullifiers so a future
        // `HolderProposalSnapshot` can never pair `era`'s note tree with an unspent gap tree
        // whose Era `era` spent nullifiers were already evicted.
        if self.pq_pool_clean_frontier_era() == Some(era) {
            if update_acc && let Some(clean_leaf) = self.pq_pool_clean_frontier_leaf() {
                self.state_tree.remove(&clean_leaf);
                if record_epoch_mutated {
                    self.epoch_mutated_keys.insert(clean_leaf);
                }
            }
            self.pq_pool_clean_frontier.clear();
        }

        let retired_backup_root_384 = self
            .retired_era_backup_roots_384
            .get(&era)
            .copied()
            .unwrap_or([0u8; 48]);
        let record = RetiredEraRecord {
            era,
            frozen_note_root,
            retired_at_epoch,
            unspent_archive_root: effective_unspent_archive_root,
            evicted_nullifier_count: evicted,
            retired_backup_root_384,
        };
        let rec_leaf = record.leaf_hash();
        self.retired_era_archives.insert(era, record);
        if update_acc {
            let _ = self.state_tree.try_insert(rec_leaf);
            if record_epoch_mutated {
                self.epoch_mutated_keys.insert(rec_leaf);
            }
        }

        let old_note_root = self.retired_era_note_roots.insert(era, frozen_note_root.0);
        if update_acc {
            let new_note_leaf = retired_era_note_root_leaf_hash(era, &frozen_note_root.0);
            let old_note_leaf = old_note_root
                .as_ref()
                .map(|r| retired_era_note_root_leaf_hash(era, r));
            self.state_tree
                .replace(old_note_leaf.as_ref(), Some(new_note_leaf));
            if record_epoch_mutated {
                self.epoch_mutated_keys.insert(new_note_leaf);
            }
        }

        let old_nf_root = self
            .retired_era_nullifier_roots
            .insert(era, effective_unspent_archive_root.0);
        if update_acc {
            let new_nf_leaf =
                retired_era_nullifier_root_leaf_hash(era, &effective_unspent_archive_root.0);
            let old_nf_leaf = old_nf_root
                .as_ref()
                .map(|r| retired_era_nullifier_root_leaf_hash(era, r));
            self.state_tree
                .replace(old_nf_leaf.as_ref(), Some(new_nf_leaf));
            if record_epoch_mutated {
                self.epoch_mutated_keys.insert(new_nf_leaf);
            }
        }

        if let Some(prev_retired_at) = self.pq_pool_era_retired_at.remove(&era)
            && update_acc
        {
            let retired_leaf = pq_pool_era_retired_at_leaf_hash(era, prev_retired_at);
            self.state_tree.remove(&retired_leaf);
            if record_epoch_mutated {
                self.epoch_mutated_keys.insert(retired_leaf);
            }
        }
        Ok(evicted)
    }

    /// Compacts a retired shielded-pool era and automatically derives its canonical depth-48
    /// `RetiredEraNullifierSet` sorted non-membership gap root from the era's recorded nullifiers,
    /// returning `(evicted_nullifier_count, retired_nullifier_root)` (`[E-05]`).
    pub fn compact_retired_era_nullifiers_auto(
        &mut self,
        era: u32,
        current_epoch: u64,
        grace_epochs: u64,
        frozen_note_root: Hash32,
    ) -> Result<(u64, [u8; 32]), &'static str> {
        let evicted = self.compact_retired_era_nullifiers(
            era,
            current_epoch,
            grace_epochs,
            frozen_note_root,
            Hash32::ZERO,
        )?;
        let nf_root = self
            .retired_era_nullifier_roots
            .get(&era)
            .copied()
            .unwrap_or([0u8; 32]);
        Ok((evicted, nf_root))
    }

    /// Applies a verified zero-knowledge Era-Migration Revival (`[E-05]`): migrates an unspent
    /// cold-storage note from a compacted `retired_era` into [`Self::pq_pool_active_era`] while
    /// keeping `pq_pool_balance` strictly conserved (1:1 value preservation inside the turnstile).
    ///
    /// Callers (`xcr-state-transition`) MUST verify `EraMigrationRevivalProof` against
    /// `(retired_era_note_roots[retired_era], retired_era_nullifier_roots[retired_era],
    /// pq_pool_active_era)` before invoking this mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_era_migration_revival(
        &mut self,
        retired_era: u32,
        expected_retired_note_root: [u8; 32],
        expected_retired_nullifier_root: [u8; 32],
        revival_nullifier: [u8; 32],
        new_encrypted_note: Vec<u8>,
        new_pool_root: Hash32,
        new_frontier: Vec<u8>,
        new_backup_root_384: Option<[u8; 48]>,
        update_acc: bool,
    ) -> Result<u64, &'static str> {
        if retired_era >= self.pq_pool_active_era {
            return Err("retired_era must be strictly less than active era");
        }
        if expected_retired_note_root == [0u8; 32] || expected_retired_nullifier_root == [0u8; 32] {
            return Err("retired era roots must be non-zero");
        }
        if self.retired_era_note_roots.get(&retired_era) != Some(&expected_retired_note_root) {
            return Err("retired_era_note_root mismatch");
        }
        if self.retired_era_nullifier_roots.get(&retired_era)
            != Some(&expected_retired_nullifier_root)
        {
            return Err("retired_era_nullifier_root mismatch");
        }
        if revival_nullifier == [0u8; 32] {
            return Err("revival_nullifier must be non-zero");
        }
        if self.revival_nullifiers.contains(&revival_nullifier) {
            return Err("revival_nullifier already spent");
        }
        if new_pool_root == Hash32::ZERO {
            return Err("new_pool_root must be non-zero");
        }

        self.revival_nullifiers.insert(revival_nullifier);
        if update_acc {
            let nf_leaf = revival_nullifier_leaf_hash(&revival_nullifier);
            let _ = self.state_tree.try_insert(nf_leaf);
            self.epoch_mutated_keys.insert(nf_leaf);
        }

        let pre_era = self.pq_pool_active_era;
        let old_meta = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
        let old_clean = update_acc
            .then(|| self.pq_pool_clean_frontier_leaf())
            .flatten();
        let new_note_idx = self.append_pool_note_decoupled(new_encrypted_note, update_acc);
        if let Some(backup_root) = new_backup_root_384 {
            self.pq_pool_backup_root_384 = backup_root;
        }
        if update_acc {
            let new_meta = self.pq_pool_meta_leaf();
            self.state_tree.replace(old_meta.as_ref(), new_meta);
            if let Some(leaf) = new_meta {
                self.epoch_mutated_keys.insert(leaf);
            }
            let new_clean = self.pq_pool_clean_frontier_leaf();
            if old_clean != new_clean {
                self.state_tree.replace(old_clean.as_ref(), new_clean);
                if let Some(leaf) = old_clean {
                    self.epoch_mutated_keys.insert(leaf);
                }
                if let Some(leaf) = new_clean {
                    self.epoch_mutated_keys.insert(leaf);
                }
            }
        }

        let completed_exact_era_boundary = pq_pool_frontier_len(&new_frontier)
            == Some(PQ_POOL_ERA_CAPACITY)
            || (self.pq_pool_active_era > pre_era
                && self
                    .pq_pool_total_notes
                    .is_multiple_of(PQ_POOL_ERA_CAPACITY));
        if completed_exact_era_boundary {
            if update_acc && !self.pq_pool_frontier.is_empty() {
                let old_h = pq_frontier_leaf_hash(&self.pq_pool_frontier);
                self.state_tree.remove(&old_h);
                self.epoch_mutated_keys.insert(old_h);
            }
            self.pq_pool_frontier.clear();
        } else if !new_frontier.is_empty() {
            if update_acc && self.pq_pool_frontier != new_frontier {
                let old_h = (!self.pq_pool_frontier.is_empty())
                    .then(|| pq_frontier_leaf_hash(&self.pq_pool_frontier));
                let new_h = pq_frontier_leaf_hash(&new_frontier);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
                self.epoch_mutated_keys.insert(new_h);
            }
            self.pq_pool_frontier = new_frontier;
        }
        let prev_rec = update_acc.then(|| self.state_tree.set_mutation_recording(true));
        self.record_pq_pool_live_root(new_pool_root, update_acc);
        if let Some(prev) = prev_rec {
            self.state_tree.set_mutation_recording(prev);
            self.flush_state_tree_mutations();
        }
        Ok(new_note_idx)
    }

    /// Applies a verified Suite `0x03` (`M31` + `SHAKE256-384`) Emergency Pool Exit (`[E-05]`,
    /// `[E-06]`): burns the one-time `exit_nullifier`, deducts `exit_amount` from
    /// [`Self::pq_pool_balance`] (strict turnstile cap), and credits `recipient` on Layer 1.
    ///
    /// Callers (`xcr-state-transition`) MUST verify `EmergencyExitProof` against
    /// `self.pq_pool_backup_root_384` (or a frozen RPO root) before invoking this mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_emergency_pool_exit(
        &mut self,
        exit_nullifier: [u8; 32],
        recipient: Address,
        recipient_pubkey: Option<PublicKey>,
        exit_amount: Amount,
        expected_backup_root_384: Option<[u8; 48]>,
        update_acc: bool,
    ) -> Result<Amount, &'static str> {
        if exit_nullifier == [0u8; 32] {
            return Err("exit_nullifier must be non-zero");
        }
        if self.revival_nullifiers.contains(&exit_nullifier) {
            return Err("emergency exit nullifier already spent");
        }
        if exit_amount.is_zero() {
            return Err("emergency exit amount must be positive");
        }
        let Some(next_pool_bal) = self.pq_pool_balance.checked_sub(exit_amount) else {
            return Err("emergency exit exceeds shielded pool turnstile balance");
        };
        if let Some(expected_backup) = expected_backup_root_384 {
            let matches_active =
                expected_backup != [0u8; 48] && self.pq_pool_backup_root_384 == expected_backup;
            let matches_retired = expected_backup != [0u8; 48]
                && (self
                    .retired_era_backup_roots_384
                    .values()
                    .any(|r| *r == expected_backup)
                    || self
                        .retired_era_archives
                        .values()
                        .any(|rec| rec.retired_backup_root_384 == expected_backup));
            if !matches_active && !matches_retired {
                return Err("pq_pool_backup_root_384 mismatch");
            }
        }

        let next_stored = match self.accounts.get(&recipient) {
            Some(existing) => {
                let next_bal = existing
                    .state
                    .balance
                    .checked_add(exit_amount)
                    .ok_or("recipient balance overflow on emergency pool exit")?;
                let mut state = existing.state.clone();
                state.balance = next_bal;
                StoredAccount {
                    public_key: existing.public_key,
                    state,
                }
            }
            None => {
                let pk = if let Some(kr) = self.key_records.get(&recipient) {
                    kr.active_pubkey
                } else {
                    let supplied = recipient_pubkey
                        .ok_or("recipient_pubkey required to onboard absent exit recipient")?;
                    if supplied.to_address() != recipient {
                        return Err("recipient_pubkey does not derive recipient address");
                    }
                    supplied
                };
                StoredAccount {
                    public_key: pk,
                    state: AccountState::new(exit_amount, Amount::ZERO),
                }
            }
        };

        self.revival_nullifiers.insert(exit_nullifier);
        if update_acc {
            let nf_leaf = revival_nullifier_leaf_hash(&exit_nullifier);
            let _ = self.state_tree.try_insert(nf_leaf);
            self.epoch_mutated_keys.insert(nf_leaf);
        }

        let old_pool_bal = self.pq_pool_balance;
        self.pq_pool_balance = next_pool_bal;
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(exit_amount.bits());
        if update_acc {
            let old_h = (!old_pool_bal.is_zero()).then(|| pq_bal_leaf_hash(old_pool_bal));
            let new_h = (!next_pool_bal.is_zero()).then(|| pq_bal_leaf_hash(next_pool_bal));
            self.state_tree.replace(old_h.as_ref(), new_h);
            if let Some(h) = new_h {
                self.epoch_mutated_keys.insert(h);
            }
        }

        self.upsert_account_mem(recipient, next_stored, update_acc);
        Ok(next_pool_bal)
    }

    /// Applies a [`crate::WalRecord::SetPqPoolMeta`] record restoring decoupled shielded-pool
    /// consensus metadata (`[E-05]`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_set_pq_pool_meta(
        &mut self,
        total_notes: u64,
        active_era: u32,
        note_acc: Hash32,
        backup_root_384: [u8; 48],
        retired_era_note_roots: Vec<(u32, Hash32)>,
        retired_era_nullifier_roots: Vec<(u32, Hash32)>,
        revival_nullifiers: Vec<Hash32>,
        update_acc: bool,
    ) {
        let old_meta = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
        self.pq_pool_total_notes = total_notes;
        self.pq_pool_active_era = active_era;
        self.pq_pool_note_acc = note_acc;
        self.pq_pool_backup_root_384 = backup_root_384;
        self.pq_pool_notes_window_start =
            total_notes.saturating_sub(self.pq_pool_notes.len() as u64);
        if update_acc {
            let new_meta = self.pq_pool_meta_leaf();
            self.state_tree.replace(old_meta.as_ref(), new_meta);
        }
        for (era, root) in retired_era_note_roots {
            let old = self.retired_era_note_roots.insert(era, root.0);
            if update_acc {
                let old_h = old
                    .as_ref()
                    .map(|r| retired_era_note_root_leaf_hash(era, r));
                let new_h = retired_era_note_root_leaf_hash(era, &root.0);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
        }
        for (era, root) in retired_era_nullifier_roots {
            let old = self.retired_era_nullifier_roots.insert(era, root.0);
            if update_acc {
                let old_h = old
                    .as_ref()
                    .map(|r| retired_era_nullifier_root_leaf_hash(era, r));
                let new_h = retired_era_nullifier_root_leaf_hash(era, &root.0);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
        }
        for nf in revival_nullifiers {
            if self.revival_nullifiers.insert(nf.0) && update_acc {
                let _ = self
                    .state_tree
                    .try_insert(revival_nullifier_leaf_hash(&nf.0));
            }
        }
    }

    /// Appends [`crate::WalRecord::RecordPqPoolEraNullifiers`] snapshot records covering every
    /// uncompacted era's raw RPO spend nullifiers (`[C-15]`) and keyed era nullifiers
    /// (`06 MED-05`).
    pub fn push_pq_pool_era_nullifiers_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        use alloc::collections::BTreeSet;
        const CHUNK: usize = 768;
        let mut eras: BTreeSet<u32> = BTreeSet::new();
        for &era in self.pq_pool_era_nullifiers.keys() {
            if !self.retired_era_archives.contains_key(&era) {
                eras.insert(era);
            }
        }
        for &era in self.pq_pool_era_raw_nullifiers.keys() {
            if !self.retired_era_archives.contains_key(&era) {
                eras.insert(era);
            }
        }
        let mut covered_raw: BTreeSet<[u8; 32]> = BTreeSet::new();
        for era in eras {
            let raw_list: Vec<Hash32> = self
                .pq_pool_era_raw_nullifiers
                .get(&era)
                .map(|set| {
                    set.iter()
                        .map(|&raw| {
                            covered_raw.insert(raw);
                            Hash32(raw)
                        })
                        .collect()
                })
                .unwrap_or_default();
            let raw_keys: BTreeSet<Hash32> =
                raw_list.iter().map(|r| pq_nullifier_key(&r.0)).collect();
            let keyed_only: Vec<Hash32> = self
                .pq_pool_era_nullifiers
                .get(&era)
                .map(|set| {
                    set.iter()
                        .filter(|nf| !raw_keys.contains(*nf))
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            if raw_list.is_empty() && keyed_only.is_empty() {
                continue;
            }
            let raw_chunks: Vec<&[Hash32]> = raw_list.chunks(CHUNK).collect();
            let keyed_chunks: Vec<&[Hash32]> = keyed_only.chunks(CHUNK).collect();
            let count = raw_chunks.len().max(keyed_chunks.len());
            for i in 0..count {
                out.push(crate::WalRecord::RecordPqPoolEraNullifiers {
                    era,
                    keyed_nullifiers: keyed_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                    raw_nullifiers: raw_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                });
            }
        }
        let orphan_raw: Vec<Hash32> = self
            .pq_pool_raw_nullifiers
            .iter()
            .filter(|raw| !covered_raw.contains(*raw))
            .map(|&raw| Hash32(raw))
            .collect();
        for chunk in orphan_raw.chunks(CHUNK) {
            out.push(crate::WalRecord::RecordPqPoolEraNullifiers {
                era: self.pq_pool_active_era,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: chunk.to_vec(),
            });
        }
    }

    /// Appends one or more [`crate::WalRecord::SetPqPoolMeta`] snapshot records whenever decoupled
    /// shielded-pool metadata or retired-era revival state is present (`[E-05]`), followed by
    /// [`Self::push_pq_pool_era_nullifiers_snapshot`] (`[C-15]` / `06 MED-05`).
    pub fn push_pq_pool_meta_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if self.has_pq_pool_meta()
            || !self.retired_era_note_roots.is_empty()
            || !self.retired_era_nullifier_roots.is_empty()
            || !self.revival_nullifiers.is_empty()
        {
            const CHUNK: usize = 512;
            let note_roots: Vec<(u32, Hash32)> = self
                .retired_era_note_roots
                .iter()
                .map(|(&era, &r)| (era, Hash32(r)))
                .collect();
            let nf_roots: Vec<(u32, Hash32)> = self
                .retired_era_nullifier_roots
                .iter()
                .map(|(&era, &r)| (era, Hash32(r)))
                .collect();
            let rev_nfs: Vec<Hash32> = self.revival_nullifiers.iter().map(|&r| Hash32(r)).collect();
            let note_chunks: Vec<&[(u32, Hash32)]> = note_roots.chunks(CHUNK).collect();
            let nf_chunks: Vec<&[(u32, Hash32)]> = nf_roots.chunks(CHUNK).collect();
            let rev_chunks: Vec<&[Hash32]> = rev_nfs.chunks(CHUNK).collect();
            let count = note_chunks
                .len()
                .max(nf_chunks.len())
                .max(rev_chunks.len())
                .max(1);
            for i in 0..count {
                out.push(crate::WalRecord::SetPqPoolMeta {
                    total_notes: self.pq_pool_total_notes,
                    active_era: self.pq_pool_active_era,
                    note_acc: self.pq_pool_note_acc,
                    backup_root_384: self.pq_pool_backup_root_384,
                    retired_era_note_roots: note_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                    retired_era_nullifier_roots: nf_chunks
                        .get(i)
                        .map_or(Vec::new(), |c| c.to_vec()),
                    revival_nullifiers: rev_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                });
            }
        }
        self.push_pq_pool_era_nullifiers_snapshot(out);
    }

    /// Applies [`crate::WalRecord::RecordPqPoolEraNullifiers`] (`[C-15]` / `06 MED-05`).
    pub(crate) fn apply_record_pq_pool_era_nullifiers(
        &mut self,
        era: u32,
        keyed_nullifiers: Vec<Hash32>,
        raw_nullifiers: Vec<Hash32>,
        update_acc: bool,
    ) {
        if self.retired_era_archives.contains_key(&era) {
            return;
        }
        for raw in raw_nullifiers {
            self.record_era_raw_nullifier(era, raw.0, update_acc);
        }
        for nf in keyed_nullifiers {
            let _ = self.record_era_nullifier_mem(era, nf, update_acc);
        }
    }

    /// Appends a single encrypted note ciphertext to the decoupled bounded hot window while
    /// advancing authoritative `pq_pool_total_notes`, `pq_pool_active_era`, `pq_pool_note_acc`,
    /// and the `O(32)` incremental [`Self::pq_pool_clean_frontier`] (`CR-05`, `RA2-HIGH-03`).
    ///
    /// Multi-era clean-frontier rollover invariant (`RA2-HIGH-03`):
    /// - At `local_pos == 0` (start of any era), a fresh `CleanNoteFrontier::default()` is
    ///   initialized unconditionally for `note_era` and updated with the note's clean leaf so
    ///   `pq_pool_clean_frontier` can never stay stuck empty or pinned to a retired era's full
    ///   frontier once the new era receives its first note.
    /// - On the `2^32`-th note completing `prev_era` (`next_era > pq_pool_active_era`), if
    ///   `pq_pool_clean_frontier` reached exact `PQ_POOL_ERA_CAPACITY`, it is preserved intact
    ///   (`filled[0] == completed_era_clean_root`, `len == PQ_POOL_ERA_CAPACITY`) until the first
    ///   note of `next_era` arrives, so [`Self::pq_pool_clean_frontier_root`] returns the valid
    ///   completed-era root instead of `None` across the rollover boundary.
    fn append_pool_note_decoupled(&mut self, note: Vec<u8>, update_acc: bool) -> u64 {
        let idx = self.pq_pool_total_notes;
        let note_era = (idx >> 32) as u32;
        let local_pos = (idx & 0xffff_ffff) as u32;
        let clean_leaf_opt = note
            .get(..32)
            .and_then(|cm_slice| <[u8; 32]>::try_from(cm_slice).ok())
            .and_then(|cm_bytes| rpo_digest_from_bytes(&cm_bytes))
            .and_then(|cm_digest| try_clean_leaf_in_era_digest(&cm_digest, note_era, local_pos));
        if local_pos == 0 {
            if let Some(clean_leaf) = clean_leaf_opt {
                let mut cf = CleanNoteFrontier::default();
                if cf.append(clean_leaf).is_some() {
                    self.pq_pool_clean_frontier = cf.to_bytes();
                }
            } else {
                self.pq_pool_clean_frontier.clear();
            }
        } else if let Some(clean_leaf) = clean_leaf_opt
            && let Some(mut cf) = CleanNoteFrontier::from_bytes(&self.pq_pool_clean_frontier)
            && cf.len == u64::from(local_pos)
            && cf.append(clean_leaf).is_some()
        {
            self.pq_pool_clean_frontier = cf.to_bytes();
        }
        self.pq_pool_note_acc = pq_pool_note_acc_step(&self.pq_pool_note_acc, idx, &note);
        self.pq_pool_total_notes = self.pq_pool_total_notes.saturating_add(1);
        let next_era = Self::active_pq_pool_era_for_total_notes(self.pq_pool_total_notes);
        if next_era > self.pq_pool_active_era {
            let active_epoch = self.seal_clock.map_or(self.latest_epoch.0, |c| c.epoch.0);
            let prev_era = self.pq_pool_active_era;
            for retired in prev_era..next_era {
                let _ = self.mark_era_retired_mem(retired, active_epoch, update_acc);
            }
            // `S3-04`: Roll over the parallel depth-32 `BackupNoteFrontier384` cleanly into
            // `retired_era_backup_roots_384[prev_era]` when advancing shielded-pool eras.
            // Callers (`apply_pq_pool_mutations`, `apply_era_migration_revival`) wrap this call
            // with an atomic `old_meta` -> `new_meta` replacement, so pass `update_meta_leaf = false`.
            if !self.pq_pool_backup_frontier_384.is_empty()
                || self.pq_pool_backup_root_384 != [0u8; 48]
            {
                let _ =
                    self.rollover_pq_pool_backup_frontier_384_inner(prev_era, update_acc, false);
            }
            // `CR-05` / `RA2-HIGH-03`: Preserve a completed `PQ_POOL_ERA_CAPACITY` clean frontier
            // across the exact rollover boundary (when `next_era` still has `0` notes) so
            // `pq_pool_clean_frontier_root()` stays valid; clear only partial/stale frontiers.
            // Callers wrap this call with atomic `old_clean` -> `new_clean` `state_tree` updates.
            if pq_pool_frontier_len(&self.pq_pool_clean_frontier) != Some(PQ_POOL_ERA_CAPACITY) {
                self.pq_pool_clean_frontier.clear();
            }
            self.pq_pool_active_era = next_era;
        }
        self.pq_pool_notes.push(note);
        if self.pq_pool_notes.len() > MAX_HOT_POOL_NOTE_CIPHERTEXTS {
            let excess = self
                .pq_pool_notes
                .len()
                .saturating_sub(MAX_HOT_POOL_NOTE_CIPHERTEXTS);
            self.pq_pool_notes.drain(..excess);
            self.pq_pool_notes_window_start = self
                .pq_pool_notes_window_start
                .saturating_add(excess as u64);
        }
        idx
    }

    /// Removes any occurrences of `root` from [`Self::pq_pool_recent_roots`] while maintaining the
    /// `O(1)` FIFO order leaves (`HEAD`/`EDGE`/`TAIL`) in `state_tree` (`[C-08]`).
    fn remove_from_recent_pq_pool_roots(&mut self, root: &Hash32, update_acc: bool) {
        while let Some(idx) = self.pq_pool_recent_roots.iter().position(|r| r == root) {
            let prev = idx
                .checked_sub(1)
                .and_then(|i| self.pq_pool_recent_roots.get(i).copied());
            let next = self.pq_pool_recent_roots.get(idx + 1).copied();
            self.pq_pool_recent_roots.remove(idx);
            if update_acc {
                match (prev, next) {
                    (None, None) => {
                        self.state_tree.remove(&pq_recent_root_head_leaf_hash(root));
                        self.state_tree.remove(&pq_recent_root_tail_leaf_hash(root));
                    }
                    (None, Some(n)) => {
                        self.state_tree.remove(&pq_recent_root_head_leaf_hash(root));
                        self.state_tree
                            .remove(&pq_recent_root_edge_leaf_hash(root, &n));
                        let _ = self
                            .state_tree
                            .try_insert(pq_recent_root_head_leaf_hash(&n));
                    }
                    (Some(p), None) => {
                        self.state_tree
                            .remove(&pq_recent_root_edge_leaf_hash(&p, root));
                        self.state_tree.remove(&pq_recent_root_tail_leaf_hash(root));
                        let _ = self
                            .state_tree
                            .try_insert(pq_recent_root_tail_leaf_hash(&p));
                    }
                    (Some(p), Some(n)) => {
                        self.state_tree
                            .remove(&pq_recent_root_edge_leaf_hash(&p, root));
                        self.state_tree
                            .remove(&pq_recent_root_edge_leaf_hash(root, &n));
                        let _ = self
                            .state_tree
                            .try_insert(pq_recent_root_edge_leaf_hash(&p, &n));
                    }
                }
            }
        }
    }

    /// Permanently records a frozen Era anchor root in [`Self::pq_pool_roots`], exempting it from
    /// rolling FIFO eviction and committing its dedicated `"XCR.STATE.PQ_POOL_FROZEN_ERA_ROOT.V1"`
    /// leaf (`CR-06`).
    pub fn record_pq_pool_frozen_era_root(&mut self, root: Hash32, update_acc: bool) {
        let newly_frozen = self.pq_pool_frozen_era_roots.insert(root);
        let newly_inserted = self.pq_pool_roots.insert(root);
        if self.pq_pool_live_root == Some(root) {
            self.pq_pool_live_root = None;
            if update_acc {
                self.state_tree.remove(&pq_pool_live_root_leaf_hash(&root));
            }
        }
        if newly_frozen {
            if update_acc {
                let _ = self
                    .state_tree
                    .try_insert(pq_pool_frozen_era_root_leaf_hash(&root));
            }
            if !newly_inserted {
                self.remove_from_recent_pq_pool_roots(&root, update_acc);
            }
        }
        if newly_inserted && update_acc {
            let _ = self.state_tree.try_insert(pq_root_leaf_hash(&root));
        }
    }

    /// Updates the active intra-epoch shielded-pool anchor ([`Self::pq_pool_live_root`]) without
    /// evicting any epoch-seal anchor in [`Self::pq_pool_recent_roots`] (`S3-08`), committing its
    /// dedicated `"XCR.STATE.PQ_POOL_LIVE_ROOT.V1"` leaf (`CR-06`).
    ///
    /// Guarantees that all `MAX_RECENT_PQ_POOL_ROOTS` (`4,096`) epoch-seal anchors remain valid
    /// for `2.84 days` at ANY shielded TPS (`1 TPS` or `100,000 TPS`), while spends referencing
    /// the live intra-epoch root still verify immediately.
    pub fn record_pq_pool_live_root(&mut self, root: Hash32, update_acc: bool) {
        if self.pq_pool_frozen_era_roots.contains(&root) {
            if self.pq_pool_roots.insert(root) && update_acc {
                let _ = self.state_tree.try_insert(pq_root_leaf_hash(&root));
            }
            return;
        }
        if self.pq_pool_live_root == Some(root) {
            if self.pq_pool_roots.insert(root) && update_acc {
                let _ = self.state_tree.try_insert(pq_root_leaf_hash(&root));
            }
            return;
        }
        if let Some(old_live) = self.pq_pool_live_root.replace(root) {
            if update_acc {
                self.state_tree
                    .remove(&pq_pool_live_root_leaf_hash(&old_live));
            }
            if old_live != root
                && !self.pq_pool_frozen_era_roots.contains(&old_live)
                && !self.pq_pool_recent_roots.contains(&old_live)
                && self.pq_pool_roots.remove(&old_live)
                && update_acc
            {
                self.state_tree.remove(&pq_root_leaf_hash(&old_live));
            }
        }
        if update_acc {
            let _ = self
                .state_tree
                .try_insert(pq_pool_live_root_leaf_hash(&root));
        }
        if self.pq_pool_roots.insert(root) && update_acc {
            let _ = self.state_tree.try_insert(pq_root_leaf_hash(&root));
        }
    }

    /// Promotes the current intra-epoch [`Self::pq_pool_live_root`] into the `4,096`-epoch seal
    /// anchor ring ([`Self::pq_pool_recent_roots`]) at epoch seal (`S3-08`), returning the
    /// promoted anchor if one was pending.
    pub fn record_pq_pool_epoch_anchor(&mut self, update_acc: bool) -> Option<Hash32> {
        let root = self.pq_pool_live_root.take()?;
        if update_acc {
            self.state_tree.remove(&pq_pool_live_root_leaf_hash(&root));
        }
        self.record_pq_pool_root(root, update_acc);
        Some(root)
    }

    /// Applies [`crate::WalRecord::SetPqPoolLiveRoot`] restoring the intra-epoch live root
    /// (`S3-08`).
    pub(crate) fn apply_set_pq_pool_live_root(&mut self, root: Hash32, update_acc: bool) {
        self.record_pq_pool_live_root(root, update_acc);
    }

    /// Records an epoch-seal note-tree anchor root in [`Self::pq_pool_roots`] and
    /// [`Self::pq_pool_recent_roots`], evicting the oldest non-frozen epoch-seal anchor once more
    /// than [`MAX_RECENT_PQ_POOL_ROOTS`] (`4,096`) epoch-seal anchors are tracked (`S3-08`).
    pub fn record_pq_pool_root(&mut self, root: Hash32, update_acc: bool) {
        if self.pq_pool_frozen_era_roots.contains(&root) {
            if self.pq_pool_roots.insert(root) && update_acc {
                let _ = self.state_tree.try_insert(pq_root_leaf_hash(&root));
            }
            return;
        }
        if self.pq_pool_recent_roots.contains(&root) {
            if self.pq_pool_roots.insert(root) && update_acc {
                let _ = self.state_tree.try_insert(pq_root_leaf_hash(&root));
            }
            return;
        }
        let newly_inserted = self.pq_pool_roots.insert(root);
        let prev_tail = self.pq_pool_recent_roots.back().copied();
        self.pq_pool_recent_roots.push_back(root);
        if update_acc {
            if newly_inserted {
                let _ = self.state_tree.try_insert(pq_root_leaf_hash(&root));
            }
            match prev_tail {
                None => {
                    let _ = self
                        .state_tree
                        .try_insert(pq_recent_root_head_leaf_hash(&root));
                    let _ = self
                        .state_tree
                        .try_insert(pq_recent_root_tail_leaf_hash(&root));
                }
                Some(prev) => {
                    self.state_tree
                        .remove(&pq_recent_root_tail_leaf_hash(&prev));
                    let _ = self
                        .state_tree
                        .try_insert(pq_recent_root_edge_leaf_hash(&prev, &root));
                    let _ = self
                        .state_tree
                        .try_insert(pq_recent_root_tail_leaf_hash(&root));
                }
            }
        }
        while self.pq_pool_recent_roots.len() > MAX_RECENT_PQ_POOL_ROOTS {
            if let Some(evicted) = self.pq_pool_recent_roots.pop_front() {
                if update_acc {
                    self.state_tree
                        .remove(&pq_recent_root_head_leaf_hash(&evicted));
                    match self.pq_pool_recent_roots.front().copied() {
                        Some(next) => {
                            self.state_tree
                                .remove(&pq_recent_root_edge_leaf_hash(&evicted, &next));
                            let _ = self
                                .state_tree
                                .try_insert(pq_recent_root_head_leaf_hash(&next));
                        }
                        None => {
                            self.state_tree
                                .remove(&pq_recent_root_tail_leaf_hash(&evicted));
                        }
                    }
                }
                if !self.pq_pool_frozen_era_roots.contains(&evicted)
                    && self.pq_pool_live_root != Some(evicted)
                    && self.pq_pool_roots.remove(&evicted)
                    && update_acc
                {
                    self.state_tree.remove(&pq_root_leaf_hash(&evicted));
                }
            }
        }
    }
    pub(super) fn apply_set_pq_pool_fast_state(
        &mut self,
        anchors: Vec<Hash32>,
        mut frozen: Vec<(Hash32, EpochId, Hash32)>,
        update_acc: bool,
    ) {
        // Strict atomic-replace semantics (`RP-2` Defect 1): never infer additive merge from
        // `anchors.is_empty()`, because legitimate thaws with empty `anchors` MUST overwrite prior
        // frozen rows. Chunked snapshot continuations use explicit `AppendPqPoolFastFrozen`.
        frozen.sort_unstable();
        frozen.dedup();
        frozen.truncate(crate::wal_record::MAX_PQ_POOL_FROZEN_ROWS);
        let next = crate::PqPoolFastState { anchors, frozen };
        if update_acc && self.pq_pool_fast != next {
            let old_h = (!self.pq_pool_fast.is_empty()).then(|| self.pq_pool_fast.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.pq_pool_fast = next;
    }

    pub(super) fn apply_append_pq_pool_fast_frozen(
        &mut self,
        mut frozen: Vec<(Hash32, EpochId, Hash32)>,
        update_acc: bool,
    ) {
        let mut merged_frozen = self.pq_pool_fast.frozen.clone();
        merged_frozen.append(&mut frozen);
        merged_frozen.sort_unstable();
        merged_frozen.dedup();
        merged_frozen.truncate(crate::wal_record::MAX_PQ_POOL_FROZEN_ROWS);
        let next = crate::PqPoolFastState {
            anchors: self.pq_pool_fast.anchors.clone(),
            frozen: merged_frozen,
        };
        if update_acc && self.pq_pool_fast != next {
            let old_h = (!self.pq_pool_fast.is_empty()).then(|| self.pq_pool_fast.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.pq_pool_fast = next;
    }

    pub(super) fn apply_record_spent_nullifiers(
        &mut self,
        nullifiers: Vec<Hash32>,
        update_acc: bool,
    ) {
        for nf in nullifiers {
            self.insert_nullifier_mem(nf, update_acc);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_upsert_pq_pool(
        &mut self,
        tx_id: Hash32,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        frontier: Vec<u8>,
        new_pool_balance: Amount,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) -> bool {
        if self.spent_nullifiers.contains(&tx_id) {
            return false;
        }
        let check_rec = crate::WalRecord::UpsertPqPool {
            tx_id,
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance,
            account_updates: account_updates.clone(),
            fee_burned,
        };
        if self.check_pq_pool_record(&check_rec).is_err() {
            return false;
        }
        self.apply_pq_pool_mutations(
            nullifiers,
            notes,
            roots,
            frontier,
            new_pool_balance,
            true,
            update_acc,
        );
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.record_finalized_tx_mem(tx_id, update_acc);
        true
    }

    /// Snapshot-only shielded pool restore (bypasses turnstile delta check; never invoked by
    /// `apply_in_memory`).
    pub(super) fn apply_snapshot_pq_pool(
        &mut self,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        frontier: Vec<u8>,
        pool_balance: Amount,
        update_acc: bool,
    ) {
        self.apply_pq_pool_mutations(
            nullifiers,
            notes,
            roots,
            frontier,
            pool_balance,
            false,
            update_acc,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_pq_pool_mutations(
        &mut self,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        frontier: Vec<u8>,
        new_pool_balance: Amount,
        freeze_prefix_eras: bool,
        update_acc: bool,
    ) {
        // Snapshot `pq_pool_active_era` BEFORE appending `notes` (`P-C07`), because crossing
        // `PQ_POOL_ERA_CAPACITY` (`2^32`) advances `pq_pool_active_era` (`0 -> 1`) during note
        // append; prefix-freezing MUST retire `pre_notes_active_era` (never brand-new Era 1!).
        let pre_notes_active_era = self.pq_pool_active_era;

        // `RA2-CRIT-02`: Record `UpsertPqPool.nullifiers` / `SnapshotPqPool.nullifiers` into global
        // `spent_nullifiers` ONLY — NEVER blindly file them into `pq_pool_era_nullifiers[active_era]`,
        // which would misfile cross-era Era 0 spends during Era 1's grace period and non-RPO
        // emergency-exit / revival markers and brick Era 1 compaction! Explicit era-scoped
        // attribution arrives canonically via `WalRecord::RecordPqPoolEraNullifiers`.
        for nf in nullifiers {
            self.insert_nullifier_mem(nf, update_acc);
        }

        if !notes.is_empty() {
            let old_meta = update_acc.then(|| self.pq_pool_meta_leaf()).flatten();
            let old_clean = update_acc
                .then(|| self.pq_pool_clean_frontier_leaf())
                .flatten();
            for n in notes {
                let _ = self.append_pool_note_decoupled(n, update_acc);
            }
            if update_acc {
                let new_meta = self.pq_pool_meta_leaf();
                self.state_tree.replace(old_meta.as_ref(), new_meta);
                let new_clean = self.pq_pool_clean_frontier_leaf();
                if old_clean != new_clean {
                    self.state_tree.replace(old_clean.as_ref(), new_clean);
                }
            }
        }

        // `RA2-CRIT-01`: Enforce ONE canonical invariant across exact `2^32` note boundaries:
        // `pq_pool_active_era == total_notes / 2^32` ALWAYS matches
        // `pq_pool_frontier.len() == total_notes % 2^32`. Whenever an era reaches its exact
        // `2^32`-th note, eagerly reset `pq_pool_frontier` to empty (`NoteFrontier::default()`).
        let completed_exact_era_boundary = freeze_prefix_eras
            && (pq_pool_frontier_len(&frontier) == Some(PQ_POOL_ERA_CAPACITY)
                || (self.pq_pool_active_era > pre_notes_active_era
                    && self
                        .pq_pool_total_notes
                        .is_multiple_of(PQ_POOL_ERA_CAPACITY)));
        if completed_exact_era_boundary {
            if update_acc && !self.pq_pool_frontier.is_empty() {
                let old_h = pq_frontier_leaf_hash(&self.pq_pool_frontier);
                self.state_tree.remove(&old_h);
            }
            self.pq_pool_frontier.clear();
        } else if !frontier.is_empty() {
            if update_acc && self.pq_pool_frontier != frontier {
                let old_h = (!self.pq_pool_frontier.is_empty())
                    .then(|| pq_frontier_leaf_hash(&self.pq_pool_frontier));
                let new_h = pq_frontier_leaf_hash(&frontier);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
            self.pq_pool_frontier = frontier;
        }

        if freeze_prefix_eras
            && let Some((&last_root, frozen_prefix)) = roots.split_last()
            && !frozen_prefix.is_empty()
        {
            // In `UpsertPqPool`, any roots before the last are frozen completed Era roots; the
            // final root becomes the active intra-epoch live root (`S3-08`), promoted into the
            // `4,096`-epoch seal anchor ring at epoch seal.
            let active_epoch = self.seal_clock.map_or(self.latest_epoch.0, |c| c.epoch.0);
            for (era_offset, &r) in frozen_prefix.iter().enumerate() {
                let retired_era = pre_notes_active_era
                    .saturating_add(u32::try_from(era_offset).unwrap_or(u32::MAX));
                self.record_pq_pool_frozen_era_root(r, update_acc);
                let _ = self.mark_era_retired_mem(retired_era, active_epoch, update_acc);
                // `RA2-HIGH-01`: Only Era 0 uses raw RPO `Digest` directly as its anchor key;
                // Era >= 1 stores a BLAKE3 `XCR.POOL.ERA_ANCHOR.V1` key in `roots`, so raw RPO
                // `retired_era_note_roots[retired_era]` for Era >= 1 MUST come from `SetPqPoolMeta`.
                if retired_era == 0 && r != Hash32::ZERO {
                    self.record_retired_era_note_root_mem(0, r.0, update_acc);
                }
            }
            self.record_pq_pool_live_root(last_root, update_acc);
        } else if freeze_prefix_eras
            && roots.len() == 1
            && self.pq_pool_active_era > pre_notes_active_era
            && self.pq_pool_total_notes
                == u64::from(self.pq_pool_active_era).saturating_mul(PQ_POOL_ERA_CAPACITY)
            && let Some(completed_era) = self.pq_pool_active_era.checked_sub(1)
            && let Some(&r) = roots.first()
        {
            // Exact boundary note (`2^32`-th note): `roots[0]` is the completed frozen era's
            // anchor key (`completed_era = active_era - 1`). Record its raw RPO root directly
            // ONLY for Era 0 (`RA2-HIGH-01`); Era >= 1 supplies raw RPO via `SetPqPoolMeta`.
            self.record_pq_pool_frozen_era_root(r, update_acc);
            if completed_era == 0 && r != Hash32::ZERO {
                self.record_retired_era_note_root_mem(0, r.0, update_acc);
            }
        } else if freeze_prefix_eras {
            // `S3-08`: Intra-epoch `UpsertPqPool` updates `pq_pool_live_root` without evicting
            // epoch-seal anchors from `pq_pool_recent_roots`.
            for r in roots {
                self.record_pq_pool_live_root(r, update_acc);
            }
        } else {
            // `SnapshotPqPool`: restore the persisted `4,096`-epoch seal anchor ring in exact
            // FIFO insertion order.
            for r in roots {
                self.record_pq_pool_root(r, update_acc);
            }
        }
        if self.pq_pool_balance != new_pool_balance {
            let old_pool = self.pq_pool_balance;
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(old_pool.bits())
                .saturating_add(new_pool_balance.bits());
            self.pq_pool_balance = new_pool_balance;
            if update_acc {
                let old_h = (!old_pool.is_zero()).then(|| pq_bal_leaf_hash(old_pool));
                let new_h =
                    (!new_pool_balance.is_zero()).then(|| pq_bal_leaf_hash(new_pool_balance));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }
}

#[cfg(test)]
mod bounded_root_tests {
    use super::*;
    use crate::WalRecord;

    fn hash_from_u64(v: u64) -> Hash32 {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&v.to_le_bytes());
        Hash32(bytes)
    }

    #[test]
    fn pq_pool_roots_caps_rolling_anchors_preserves_frozen_eras_and_matches_recompute() {
        let mut st = LedgerState::new();
        let frozen_era_0 = hash_from_u64(0xFFFF_0000);
        let frozen_era_1 = hash_from_u64(0xFFFF_0001);

        // Apply an era-rollover `UpsertPqPool`: prefix roots are permanently frozen Era roots,
        // last root is rolling.
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(999_999),
                nullifiers: Vec::new(),
                notes: Vec::new(),
                roots: vec![frozen_era_0, frozen_era_1, hash_from_u64(0)],
                frontier: Vec::new(),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert!(st.pq_pool_frozen_era_roots.contains(&frozen_era_0));
        assert!(st.pq_pool_frozen_era_roots.contains(&frozen_era_1));
        // Promote the intra-epoch live root into the epoch-seal anchor ring (`S3-08`).
        assert_eq!(st.record_pq_pool_epoch_anchor(true), Some(hash_from_u64(0)));

        // Insert `MAX_RECENT_PQ_POOL_ROOTS + 128` distinct rolling anchors.
        let total_rolling = (MAX_RECENT_PQ_POOL_ROOTS + 128) as u64;
        for i in 1..total_rolling {
            st.record_pq_pool_root(hash_from_u64(i), true);
        }

        // Rolling anchors are strictly capped at `MAX_RECENT_PQ_POOL_ROOTS`, while both permanent
        // frozen era roots remain present.
        assert_eq!(st.pq_pool_recent_roots.len(), MAX_RECENT_PQ_POOL_ROOTS);
        assert_eq!(st.pq_pool_roots.len(), MAX_RECENT_PQ_POOL_ROOTS + 2);
        assert!(st.pq_pool_roots.contains(&frozen_era_0));
        assert!(st.pq_pool_roots.contains(&frozen_era_1));
        // Oldest 128 rolling roots (0..128) were evicted; newest 4_096 remain.
        assert!(!st.pq_pool_roots.contains(&hash_from_u64(0)));
        assert!(!st.pq_pool_roots.contains(&hash_from_u64(127)));
        assert!(st.pq_pool_roots.contains(&hash_from_u64(128)));
        assert!(st.pq_pool_roots.contains(&hash_from_u64(total_rolling - 1)));

        // Incremental state root matches full recompute bit-for-bit.
        let inc_root = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), inc_root);
    }

    #[test]
    fn rolling_era_nullifier_compaction_evicts_hot_nullifiers_and_commits_retired_record() {
        let mut st = LedgerState::new();
        let era0_root = hash_from_u64(0xE0_0001);
        let era0_unspent = hash_from_u64(0xE0_9999);
        let era1_root = hash_from_u64(0xE1_0001);

        st.record_pq_pool_frozen_era_root(era0_root, true);
        st.record_pq_pool_frozen_era_root(era1_root, true);

        // Record 64 nullifiers in Era 0 and 8 nullifiers in active Era 1.
        for i in 0..64u64 {
            st.record_era_nullifier(0, hash_from_u64(1_000 + i));
        }
        for i in 0..8u64 {
            st.record_era_nullifier(1, hash_from_u64(2_000 + i));
        }
        assert_eq!(st.spent_nullifiers.len(), 72);
        assert_eq!(st.pq_pool_era_nullifiers[&0].len(), 64);
        assert_eq!(st.pq_pool_era_nullifiers[&1].len(), 8);
        let root_before = st.state_merkle_root();

        // Compaction MUST fail while Era 0 is not marked retired.
        assert!(
            st.compact_retired_era_nullifiers(0, 10_000, 100, era0_root, era0_unspent)
                .is_err()
        );
        assert_eq!(st.spent_nullifiers.len(), 72);
        assert_eq!(st.state_merkle_root(), root_before);

        // Mark Era 0 retired at epoch 500; grace window is 200 epochs (eligible at epoch 700).
        st.mark_era_retired(0, 500);
        let root_after_retire = st.state_merkle_root();
        assert_ne!(root_after_retire, root_before);
        assert!(
            st.compact_retired_era_nullifiers(0, 699, 200, era0_root, era0_unspent)
                .is_err()
        );
        assert_eq!(st.spent_nullifiers.len(), 72);
        assert_eq!(st.state_merkle_root(), root_after_retire);

        // Zero frozen_note_root MUST be rejected.
        assert!(
            st.compact_retired_era_nullifiers(0, 700, 200, Hash32::ZERO, era0_unspent)
                .is_err()
        );

        // At epoch 700 (`700 >= 500 + 200`), compaction succeeds!
        let evicted = st
            .compact_retired_era_nullifiers(0, 700, 200, era0_root, era0_unspent)
            .expect("compaction after grace period");
        assert_eq!(evicted, 64);
        assert!(st.is_era_compacted(0));
        assert!(!st.pq_pool_era_nullifiers.contains_key(&0));
        assert!(!st.pq_pool_roots.contains(&era0_root));
        assert!(st.pq_pool_roots.contains(&era1_root));

        // All 64 Era-0 nullifiers were evicted from hot `spent_nullifiers`; only Era 1's 8 remain!
        assert_eq!(st.spent_nullifiers.len(), 8);
        for i in 0..64u64 {
            assert!(!st.spent_nullifiers.contains(&hash_from_u64(1_000 + i)));
        }
        for i in 0..8u64 {
            assert!(st.spent_nullifiers.contains(&hash_from_u64(2_000 + i)));
        }

        // Compact `RetiredEraRecord` is stored and committed in `state_merkle_root()`.
        let rec = *st.retired_era_archive(0).expect("retired era record");
        assert_eq!(
            rec,
            RetiredEraRecord {
                era: 0,
                frozen_note_root: era0_root,
                retired_at_epoch: 500,
                unspent_archive_root: era0_unspent,
                evicted_nullifier_count: 64,
                retired_backup_root_384: [0u8; 48],
            }
        );
        assert!(st.state_tree.contains(&rec.leaf_hash()));
        let compacted_root = st.state_merkle_root();
        assert_ne!(compacted_root, root_before);

        // Full `recompute_state_tree()` matches incremental compacted root bit-for-bit!
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), compacted_root);

        // Duplicate compaction is rejected, and recording new nullifiers into compacted Era 0 is ignored.
        assert!(
            st.compact_retired_era_nullifiers(0, 800, 200, era0_root, era0_unspent)
                .is_err()
        );
        st.record_era_nullifier(0, hash_from_u64(9_999));
        assert!(!st.spent_nullifiers.contains(&hash_from_u64(9_999)));

        // Compacting Era 1 shrinks hot `spent_nullifiers` all the way to 0!
        st.mark_era_retired(1, 750);
        let evicted_1 = st
            .compact_retired_era_nullifiers(1, 950, 200, era1_root, hash_from_u64(0xE1_9999))
            .expect("compact era 1");
        assert_eq!(evicted_1, 8);
        assert!(st.spent_nullifiers.is_empty());
        assert_eq!(st.retired_era_archives.len(), 2);
        let zero_hot_root = st.state_merkle_root();
        assert_ne!(zero_hot_root, compacted_root);
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), zero_hot_root);
    }

    fn make_frontier_bytes(len: u64, fill_byte: u8) -> Vec<u8> {
        let mut out = vec![0u8; PQ_POOL_FRONTIER_ENCODED_LEN];
        out[..8].copy_from_slice(&len.to_le_bytes());
        if len > 0 {
            out[8..40].fill(fill_byte);
        }
        out
    }

    #[test]
    fn ra2_crit01_exact_2_32_boundary_resets_frontier_and_preserves_era1() {
        let mut st = LedgerState::new();
        st.latest_epoch = EpochId(200);
        st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
        st.pq_pool_active_era = 0;
        st.pq_pool_frontier = make_frontier_bytes(PQ_POOL_ERA_CAPACITY - 1, 0x33);
        st.recompute_state_tree();

        // Exact 2^32-th note completes Era 0 and MUST eagerly reset `pq_pool_frontier` to empty
        // (`NoteFrontier::default()`, `len() == 0`) so `active_era == total_notes / 2^32` ALWAYS
        // agrees with `frontier.len() == total_notes % 2^32`.
        let era0_frozen_root = hash_from_u64(0xAA00_0001);
        let boundary_rec = WalRecord::UpsertPqPool {
            tx_id: hash_from_u64(0xBB00_0001),
            nullifiers: Vec::new(),
            notes: vec![vec![0x01; 16]],
            roots: vec![era0_frozen_root],
            frontier: make_frontier_bytes(PQ_POOL_ERA_CAPACITY, 0x44),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        };
        let pre_root = st.state_merkle_root();
        let mut undo = crate::LedgerUndoLog::begin(&st);
        undo.apply_in_memory(&mut st, boundary_rec.clone(), true);

        assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
        assert_eq!(st.pq_pool_active_era, 1);
        assert!(st.pq_pool_frontier.is_empty());
        assert_eq!(pq_pool_frontier_len(&st.pq_pool_frontier), Some(0));
        assert_eq!(st.pq_pool_era_retired_at.get(&0), Some(&200));
        assert!(!st.pq_pool_era_retired_at.contains_key(&1));
        assert_eq!(st.retired_era_note_roots.get(&0), Some(&era0_frozen_root.0));
        let boundary_inc_root = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), boundary_inc_root);

        // Undo rollback restores full pre-boundary frontier and Era 0 state bit-for-bit.
        undo.rollback(&mut st);
        assert_eq!(st.pq_pool_active_era, 0);
        assert_eq!(
            pq_pool_frontier_len(&st.pq_pool_frontier),
            Some(PQ_POOL_ERA_CAPACITY - 1)
        );
        assert_eq!(st.state_merkle_root(), pre_root);

        // Re-apply boundary note, then apply the (2^32 + 1)-th note in Era 1.
        st.apply_in_memory(boundary_rec, true);
        let era1_anchor_1 = pq_pool_era_anchor_key(1, &hash_from_u64(0xAA01_0001));
        let next_rec = WalRecord::UpsertPqPool {
            tx_id: hash_from_u64(0xBB00_0002),
            nullifiers: Vec::new(),
            notes: vec![vec![0x02; 16]],
            roots: vec![era1_anchor_1],
            frontier: make_frontier_bytes(1, 0x55),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        };
        st.apply_in_memory(next_rec, true);

        assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY + 1);
        assert_eq!(st.pq_pool_active_era, 1);
        assert_eq!(pq_pool_frontier_len(&st.pq_pool_frontier), Some(1));
        assert!(
            !st.pq_pool_era_retired_at.contains_key(&1),
            "Era 1 must NOT be prematurely retired after (2^32 + 1)-th note"
        );
        assert!(st.pq_pool_roots.contains(&era1_anchor_1));
        assert!(!st.pq_pool_frozen_era_roots.contains(&era1_anchor_1));
        let inc2 = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), inc2);
    }

    #[test]
    fn ra2_crit02_cross_era_spend_and_emergency_exit_do_not_poison_active_era_compaction() {
        let mut st = LedgerState::new();
        st.latest_epoch = EpochId(300);
        st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY + 5;
        st.pq_pool_active_era = 1;
        let era0_root = hash_from_u64(0xE0_AA00);
        let era1_raw_root = hash_from_u64(0xE1_BB00);
        let era1_anchor = pq_pool_era_anchor_key(1, &era1_raw_root);
        st.record_pq_pool_frozen_era_root(era0_root, true);
        st.mark_era_retired(0, 250);
        st.record_pq_pool_frozen_era_root(era1_anchor, true);
        st.recompute_state_tree();

        // Spend an Era 0 note during Era 1's grace period: `UpsertPqPool` carries the keyed
        // nullifier + `RecordPqPoolEraNullifiers` explicitly attributes it to `era: 0`.
        let era0_raw_nf = [0x11u8; 32];
        let era0_keyed_nf = pq_nullifier_key(&era0_raw_nf);
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xCC01),
                nullifiers: vec![era0_keyed_nf],
                notes: Vec::new(),
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        st.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: vec![Hash32(era0_raw_nf)],
            },
            true,
        );

        // Also record a non-RPO emergency-exit / revival marker inside `UpsertPqPool.nullifiers`:
        // it must stay in global `spent_nullifiers` and NEVER pollute `pq_pool_era_nullifiers[1]`.
        let emergency_marker = hash_from_u64(0xDEAD_BEEF);
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xCC02),
                nullifiers: vec![emergency_marker],
                notes: Vec::new(),
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        // Record an authentic Era 1 spend via `RecordPqPoolEraNullifiers { era: 1, ... }`.
        let era1_raw_nf = [0x22u8; 32];
        let era1_keyed_nf = pq_nullifier_key(&era1_raw_nf);
        st.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 1,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: vec![Hash32(era1_raw_nf)],
            },
            true,
        );

        assert!(!st.pq_pool_era_nullifiers[&1].contains(&era0_keyed_nf));
        assert!(!st.pq_pool_era_nullifiers[&1].contains(&emergency_marker));
        assert!(st.pq_pool_era_nullifiers[&0].contains(&era0_keyed_nf));
        assert!(st.pq_pool_era_nullifiers[&1].contains(&era1_keyed_nf));

        // Era 0 compacts cleanly and evicts `era0_keyed_nf` from hot `spent_nullifiers`.
        let (ev0, _) = st
            .compact_retired_era_nullifiers_auto(0, 400, 100, era0_root)
            .expect("Era 0 must compact cleanly");
        assert_eq!(ev0, 1);
        assert!(!st.spent_nullifiers.contains(&era0_keyed_nf));
        assert!(st.spent_nullifiers.contains(&emergency_marker));

        // Era 1 also compacts cleanly with zero poisoning from Era 0 or emergency markers!
        st.mark_era_retired(1, 450);
        let (ev1, _) = st
            .compact_retired_era_nullifiers_auto(1, 600, 100, era1_raw_root)
            .expect("Era 1 must compact cleanly without misfiled nullifier poisoning");
        assert_eq!(ev1, 1);
        assert!(!st.spent_nullifiers.contains(&era1_keyed_nf));
        assert!(st.spent_nullifiers.contains(&emergency_marker));
        let inc = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), inc);
    }

    #[test]
    fn ra2_high01_era1_compaction_deactivates_anchor_key_and_preserves_raw_rpo_root() {
        let mut st = LedgerState::new();
        st.latest_epoch = EpochId(500);
        st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY * 2 - 1;
        st.pq_pool_active_era = 1;
        st.recompute_state_tree();

        // Roll over Era 1 -> Era 2 with BLAKE3 `anchor_key(1, era1_raw_rpo)` in `UpsertPqPool.roots`.
        let era1_raw_rpo = hash_from_u64(0x1111_2222);
        let era1_anchor = pq_pool_era_anchor_key(1, &era1_raw_rpo);
        assert_ne!(era1_anchor, era1_raw_rpo);
        let era2_anchor = pq_pool_era_anchor_key(2, &hash_from_u64(0x2222_3333));

        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xDD01),
                nullifiers: Vec::new(),
                notes: vec![vec![0xA1; 16], vec![0xA2; 16]],
                roots: vec![era1_anchor, era2_anchor],
                frontier: make_frontier_bytes(1, 0x77),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        // `apply_pq_pool_mutations` MUST NOT pollute `retired_era_note_roots[1]` with BLAKE3 `anchor_key`!
        assert!(st.pq_pool_frozen_era_roots.contains(&era1_anchor));
        assert!(st.pq_pool_roots.contains(&era1_anchor));
        assert_eq!(st.pq_pool_era_retired_at.get(&1), Some(&500));
        assert!(
            !st.retired_era_note_roots.contains_key(&1),
            "BLAKE3 anchor_key(1, r) must NEVER be written into retired_era_note_roots[1]"
        );

        // Supply canonical raw RPO root via `SetPqPoolMeta` and compact Era 1 after grace window.
        st.apply_in_memory(
            WalRecord::SetPqPoolMeta {
                total_notes: st.pq_pool_total_notes,
                active_era: st.pq_pool_active_era,
                note_acc: st.pq_pool_note_acc,
                backup_root_384: st.pq_pool_backup_root_384,
                retired_era_note_roots: vec![(1, era1_raw_rpo)],
                retired_era_nullifier_roots: Vec::new(),
                revival_nullifiers: Vec::new(),
            },
            true,
        );
        assert_eq!(st.retired_era_note_roots.get(&1), Some(&era1_raw_rpo.0));

        let (evicted, _) = st
            .compact_retired_era_nullifiers_auto(1, 700, 100, era1_raw_rpo)
            .expect("Era 1 compaction");
        assert_eq!(evicted, 0);
        // Active BLAKE3 spend anchor MUST be deactivated, while raw RPO root stays in `retired_era_note_roots[1]`.
        assert!(!st.pq_pool_roots.contains(&era1_anchor));
        assert!(!st.pq_pool_frozen_era_roots.contains(&era1_anchor));
        assert!(st.pq_pool_roots.contains(&era2_anchor));
        assert_eq!(st.retired_era_note_roots.get(&1), Some(&era1_raw_rpo.0));
        assert_eq!(
            st.retired_era_archive(1).unwrap().frozen_note_root,
            era1_raw_rpo
        );
        let inc = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), inc);
    }

    /// Independent reference implementation matching `xcr_stark_circuits::holder_signal::SpentKeyGaps`
    /// (`GAP_LEAF_DOMAIN = 0x5349_4734`, `GAP_SENTINEL_STEP = 1 << 61`, `GAP_TREE_DEPTH = 48`).
    fn reference_spent_key_gaps_root(spent_keys: &[u64]) -> [u8; 32] {
        let mut keys: Vec<u64> = spent_keys.iter().copied().filter(|&k| k < P).collect();
        for i in 0..=(P - 1) / (1u64 << 61) {
            keys.push(i * (1u64 << 61));
        }
        keys.push(P - 1);
        keys.sort_unstable();
        keys.dedup();
        let leaves: Vec<Digest> = keys
            .windows(2)
            .map(|w| {
                rpo::merge_in_domain(
                    &[Fp::new(w[0]), Fp::new(w[1]), Fp::ZERO, Fp::ZERO],
                    &[Fp::ZERO; 4],
                    Fp::new(0x5349_4734),
                )
            })
            .collect();
        let mut empty = vec![[Fp::ZERO; 4]];
        for d in 0..48 {
            empty.push(rpo::merge(&empty[d], &empty[d]));
        }
        let mut cur = leaves;
        for empty_at_lvl in empty.iter().take(48) {
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            for j in 0..cur.len().div_ceil(2) {
                let left = cur[2 * j];
                let right = cur.get(2 * j + 1).copied().unwrap_or(*empty_at_lvl);
                next.push(rpo::merge(&left, &right));
            }
            cur = next;
        }
        rpo_digest_to_bytes(&cur[0])
    }

    fn canonical_rpo_nf(k0: u64, k1: u64, k2: u64, k3: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&k0.to_le_bytes());
        out[8..16].copy_from_slice(&k1.to_le_bytes());
        out[16..24].copy_from_slice(&k2.to_le_bytes());
        out[24..32].copy_from_slice(&k3.to_le_bytes());
        out
    }

    #[test]
    fn ra1_c1_holder_signal_unspent_gap_root_matches_spent_key_gaps_empty_and_populated() {
        assert_eq!(HOLDER_SIGNAL_GAP_LEAF_DOMAIN, 0x5349_4734);
        assert_eq!(HOLDER_SIGNAL_GAP_SENTINEL_STEP, 1 << 61);
        assert_eq!(HOLDER_SIGNAL_GAP_TREE_DEPTH, 48);

        // 1. Empty nullifier set matches the 9-sentinel (8-gap) `SpentKeyGaps` root bit-for-bit
        // and MUST NOT equal the retired-era revival gap root (`0x5245_5632`).
        let empty_root = compute_holder_signal_unspent_gap_root(core::iter::empty::<&[u8; 32]>());
        let expected_empty = reference_spent_key_gaps_root(&[]);
        assert_eq!(empty_root, expected_empty);
        assert_ne!(
            empty_root,
            compute_retired_era_nullifier_gap_root(
                REVIVAL_GAP_TREE_DEPTH,
                core::iter::empty::<&[u8; 32]>()
            )
        );

        // 2. Single canonical nullifier.
        let nf1 = canonical_rpo_nf(42, 7, 11, 13);
        assert_eq!(
            compute_holder_signal_unspent_gap_root([&nf1]),
            reference_spent_key_gaps_root(&[42])
        );
        assert_ne!(compute_holder_signal_unspent_gap_root([&nf1]), empty_root);

        // 3. Multiple unsorted nullifiers + duplicates + sentinel-colliding keys (`0`, `1<<61`,
        // `P - 1`) + distinct secondary limbs sharing `nf[0]` match `SpentKeyGaps` bit-for-bit.
        let nf2 = canonical_rpo_nf((1u64 << 61) + 999, 1, 2, 3);
        let nf3 = canonical_rpo_nf(10, 5, 6, 7);
        let nf3_dup_key = canonical_rpo_nf(10, 999, 888, 777);
        let nf_sentinel_0 = canonical_rpo_nf(0, 1, 2, 3);
        let nf_sentinel_step = canonical_rpo_nf(1u64 << 61, 4, 5, 6);
        let nf_sentinel_max = canonical_rpo_nf(P - 1, 7, 8, 9);
        let nf_high = canonical_rpo_nf(P - 77, 1, 1, 1);

        let set_a = [
            &nf2,
            &nf1,
            &nf_sentinel_max,
            &nf3,
            &nf3_dup_key,
            &nf_sentinel_0,
            &nf_high,
            &nf_sentinel_step,
        ];
        let set_b = [&nf_high, &nf3, &nf2, &nf1];
        let root_a = compute_holder_signal_unspent_gap_root(set_a);
        let root_b = compute_holder_signal_unspent_gap_root(set_b);
        let expected_pop = reference_spent_key_gaps_root(&[42, (1u64 << 61) + 999, 10, P - 77]);
        assert_eq!(root_a, expected_pop);
        assert_eq!(root_b, expected_pop);
        assert_ne!(
            root_a,
            compute_retired_era_nullifier_gap_root(REVIVAL_GAP_TREE_DEPTH, set_b)
        );

        // 4. Non-canonical 32-byte entries (`>= P` in limb 0 or limb 1) are safely skipped.
        let bad_limb0 = canonical_rpo_nf(P, 1, 2, 3);
        let bad_limb1 = canonical_rpo_nf(12345, P, 2, 3);
        assert_eq!(
            compute_holder_signal_unspent_gap_root([&nf1, &bad_limb0, &bad_limb1]),
            reference_spent_key_gaps_root(&[42])
        );
    }

    fn canonical_note_for_cm(cm: &Digest) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&rpo_digest_to_bytes(cm));
        out.extend_from_slice(&[0x5A; 32]);
        out
    }

    #[test]
    fn ra2_high03_clean_frontier_multi_era_rollover_and_local_pos_zero_init() {
        // 1. Clean initialization at `local_pos == 0` works even if `pq_pool_clean_frontier`
        // previously held a zero-length encoded frontier (`len == 0`) or stale bytes.
        let cm0 = [Fp::new(101), Fp::new(202), Fp::new(303), Fp::new(404)];
        let leaf0 = try_clean_leaf_in_era_digest(&cm0, 0, 0).unwrap();
        let mut init_cf = CleanNoteFrontier::default();
        init_cf.append(leaf0).unwrap();
        let expected_era0_first_root = rpo_digest_to_bytes(&init_cf.root());

        let mut st_zeroed = LedgerState::new();
        st_zeroed.pq_pool_clean_frontier = CleanNoteFrontier::default().to_bytes();
        st_zeroed.recompute_state_tree();
        assert_eq!(st_zeroed.pq_pool_clean_frontier_root(), None);
        assert_eq!(st_zeroed.pq_pool_clean_frontier_era(), None);
        st_zeroed.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xE001),
                nullifiers: Vec::new(),
                notes: vec![canonical_note_for_cm(&cm0)],
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_eq!(
            st_zeroed.pq_pool_clean_frontier_root(),
            Some(expected_era0_first_root)
        );
        assert_eq!(st_zeroed.pq_pool_clean_frontier_era(), Some(0));
        let zeroed_inc = st_zeroed.state_merkle_root();
        st_zeroed.recompute_state_tree();
        assert_eq!(st_zeroed.state_merkle_root(), zeroed_inc);

        // 2. Construct an Era 0 clean frontier at exact `len = 2^32 - 1` (`0xFFFF_FFFF`), then
        // apply the `2^32`-th note completing Era 0 (`total_notes = 2^32`, `active_era = 1`,
        // 0 notes in Era 1 yet).
        let mut pre_rollover_cf = CleanNoteFrontier {
            len: PQ_POOL_ERA_CAPACITY - 1,
            filled: [[Fp::ZERO; 4]; 32],
        };
        for (d, slot) in pre_rollover_cf.filled.iter_mut().enumerate() {
            *slot = [
                Fp::new((d as u64) + 1),
                Fp::new((d as u64) * 3 + 7),
                Fp::new(11),
                Fp::new(19),
            ];
        }
        let cm_last_era0 = [Fp::new(9001), Fp::new(9002), Fp::new(9003), Fp::new(9004)];
        let leaf_last_era0 = try_clean_leaf_in_era_digest(&cm_last_era0, 0, u32::MAX).unwrap();
        let mut expected_completed_root = leaf_last_era0;
        for sibling in &pre_rollover_cf.filled {
            expected_completed_root = rpo::merge(sibling, &expected_completed_root);
        }
        let expected_completed_root_bytes = rpo_digest_to_bytes(&expected_completed_root);

        let mut st = LedgerState::new();
        st.latest_epoch = EpochId(700);
        st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
        st.pq_pool_active_era = 0;
        st.pq_pool_clean_frontier = pre_rollover_cf.to_bytes();
        st.pq_pool_frontier = make_frontier_bytes(PQ_POOL_ERA_CAPACITY - 1, 0x22);
        st.recompute_state_tree();
        let pre_root = st.state_merkle_root();
        let pre_wide = st.state_commitment_true_384();

        let boundary_rec = WalRecord::UpsertPqPool {
            tx_id: hash_from_u64(0xE002),
            nullifiers: Vec::new(),
            notes: vec![canonical_note_for_cm(&cm_last_era0)],
            roots: vec![hash_from_u64(0xAA00_0001)],
            frontier: make_frontier_bytes(PQ_POOL_ERA_CAPACITY, 0x33),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        };
        let mut undo_boundary = crate::LedgerUndoLog::begin(&st);
        undo_boundary.apply_in_memory(&mut st, boundary_rec.clone(), true);

        // Immediately after the `2^32`-th note: `active_era == 1`, `pq_pool_frontier` is eagerly
        // reset to empty (`RA2-CRIT-01`), while `pq_pool_clean_frontier` preserves the completed
        // Era 0 clean-origin root (`RA2-HIGH-03`) so `pq_pool_clean_frontier_root()` stays valid!
        assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
        assert_eq!(st.pq_pool_active_era, 1);
        assert!(st.pq_pool_frontier.is_empty());
        assert_eq!(
            pq_pool_frontier_len(&st.pq_pool_clean_frontier),
            Some(PQ_POOL_ERA_CAPACITY)
        );
        assert_eq!(
            st.pq_pool_clean_frontier_root(),
            Some(expected_completed_root_bytes)
        );
        assert_eq!(st.pq_pool_clean_frontier_era(), Some(0));
        let boundary_root = st.state_merkle_root();
        let boundary_wide = st.state_commitment_true_384();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), boundary_root);
        assert_eq!(st.state_commitment_true_384(), boundary_wide);

        // Rollback restores pre-rollover Era 0 clean frontier bit-for-bit.
        undo_boundary.rollback(&mut st);
        assert_eq!(st.pq_pool_active_era, 0);
        assert_eq!(
            pq_pool_frontier_len(&st.pq_pool_clean_frontier),
            Some(PQ_POOL_ERA_CAPACITY - 1)
        );
        assert_eq!(st.pq_pool_clean_frontier_era(), Some(0));
        assert_eq!(st.state_merkle_root(), pre_root);
        assert_eq!(st.state_commitment_true_384(), pre_wide);

        // Re-apply boundary note, verify snapshot round-trip at the exact rollover boundary,
        // then apply the first two notes of Era 1 (`local_pos == 0` and `local_pos == 1`).
        st.apply_in_memory(boundary_rec, true);
        let mut snap = LedgerState::new();
        snap.latest_epoch = st.latest_epoch;
        for &nf in &st.spent_nullifiers {
            snap.insert_nullifier_mem(nf, true);
        }
        for rec in st.contract_snapshot_records(st.default_snapshot_anchor()) {
            let decoded = WalRecord::from_tagged_bytes(&rec.to_tagged_bytes()).unwrap();
            snap.apply_snapshot_record(decoded, true);
        }
        assert_eq!(snap.pq_pool_clean_frontier, st.pq_pool_clean_frontier);
        assert_eq!(
            snap.pq_pool_clean_frontier_root(),
            Some(expected_completed_root_bytes)
        );
        assert_eq!(snap.pq_pool_clean_frontier_era(), Some(0));
        assert_eq!(snap.state_merkle_root(), boundary_root);
        assert_eq!(snap.state_commitment_true_384(), boundary_wide);

        let cm_era1_0 = [Fp::new(111), Fp::new(222), Fp::new(333), Fp::new(444)];
        let cm_era1_1 = [Fp::new(555), Fp::new(666), Fp::new(777), Fp::new(888)];
        let leaf_era1_0 = try_clean_leaf_in_era_digest(&cm_era1_0, 1, 0).unwrap();
        let leaf_era1_1 = try_clean_leaf_in_era_digest(&cm_era1_1, 1, 1).unwrap();
        let mut expected_era1_cf = CleanNoteFrontier::default();
        expected_era1_cf.append(leaf_era1_0).unwrap();
        let expected_era1_root_1 = rpo_digest_to_bytes(&expected_era1_cf.root());
        expected_era1_cf.append(leaf_era1_1).unwrap();
        let expected_era1_root_2 = rpo_digest_to_bytes(&expected_era1_cf.root());

        let mut undo_era1 = crate::LedgerUndoLog::begin(&st);
        undo_era1.apply_in_memory(
            &mut st,
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xE003),
                nullifiers: Vec::new(),
                notes: vec![canonical_note_for_cm(&cm_era1_0)],
                roots: vec![pq_pool_era_anchor_key(1, &hash_from_u64(0xAA01_0001))],
                frontier: make_frontier_bytes(1, 0x44),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_eq!(pq_pool_frontier_len(&st.pq_pool_clean_frontier), Some(1));
        assert_eq!(st.pq_pool_clean_frontier_root(), Some(expected_era1_root_1));
        assert_eq!(st.pq_pool_clean_frontier_era(), Some(1));
        let era1_1_root = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), era1_1_root);

        // Appending `local_pos == 1` advances Era 1 cleanly.
        undo_era1.apply_in_memory(
            &mut st,
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xE004),
                nullifiers: Vec::new(),
                notes: vec![canonical_note_for_cm(&cm_era1_1)],
                roots: vec![pq_pool_era_anchor_key(1, &hash_from_u64(0xAA01_0002))],
                frontier: make_frontier_bytes(2, 0x55),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_eq!(pq_pool_frontier_len(&st.pq_pool_clean_frontier), Some(2));
        assert_eq!(st.pq_pool_clean_frontier_root(), Some(expected_era1_root_2));
        assert_eq!(st.pq_pool_clean_frontier_era(), Some(1));
        let era1_2_root = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), era1_2_root);

        // Rolling back Era 1 notes restores the completed Era 0 clean frontier bit-for-bit!
        undo_era1.rollback(&mut st);
        assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
        assert_eq!(st.pq_pool_active_era, 1);
        assert_eq!(
            pq_pool_frontier_len(&st.pq_pool_clean_frontier),
            Some(PQ_POOL_ERA_CAPACITY)
        );
        assert_eq!(
            st.pq_pool_clean_frontier_root(),
            Some(expected_completed_root_bytes)
        );
        assert_eq!(st.pq_pool_clean_frontier_era(), Some(0));
        assert_eq!(st.state_merkle_root(), boundary_root);
        assert_eq!(st.state_commitment_true_384(), boundary_wide);
    }

    #[test]
    fn ra3_m1_compact_retired_era_clears_rollover_clean_frontier_and_rolls_back_bit_identically() {
        // Position Era 0 at exact `2^32 - 1` with a canonical clean frontier, then deposit the
        // `2^32`-th note so Era 0 retires while `pq_pool_clean_frontier` preserves Era 0's
        // completed `2^32`-note clean frontier (`pq_pool_clean_frontier_era() == Some(0)`).
        let mut pre_rollover_cf = CleanNoteFrontier {
            len: PQ_POOL_ERA_CAPACITY - 1,
            filled: [[Fp::ZERO; 4]; 32],
        };
        for (d, slot) in pre_rollover_cf.filled.iter_mut().enumerate() {
            *slot = [
                Fp::new((d as u64) + 5),
                Fp::new((d as u64) * 7 + 3),
                Fp::new(13),
                Fp::new(29),
            ];
        }
        let cm_last_era0 = [Fp::new(4001), Fp::new(4002), Fp::new(4003), Fp::new(4004)];

        let mut st = LedgerState::new();
        st.latest_epoch = EpochId(800);
        st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
        st.pq_pool_active_era = 0;
        st.pq_pool_clean_frontier = pre_rollover_cf.to_bytes();
        st.pq_pool_frontier = make_frontier_bytes(PQ_POOL_ERA_CAPACITY - 1, 0x22);
        st.recompute_state_tree();

        let era0_frozen_root = hash_from_u64(0xBB00_0001);
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: hash_from_u64(0xF001),
                nullifiers: Vec::new(),
                notes: vec![canonical_note_for_cm(&cm_last_era0)],
                roots: vec![era0_frozen_root],
                frontier: make_frontier_bytes(PQ_POOL_ERA_CAPACITY, 0x33),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        // Record a canonical raw RPO + keyed Era 0 spent nullifier and ensure `retired_era_note_roots[0]` is set.
        let mut raw_nf = [0u8; 32];
        raw_nf[0] = 0x41;
        raw_nf[8] = 0x52;
        let keyed_nf = pq_nullifier_key(&raw_nf);
        st.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: vec![keyed_nf],
                raw_nullifiers: vec![Hash32(raw_nf)],
            },
            true,
        );
        st.record_retired_era_note_root_mem(0, era0_frozen_root.0, true);

        assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
        assert_eq!(st.pq_pool_active_era, 1);
        assert_eq!(st.pq_pool_clean_frontier_era(), Some(0));
        let pre_clean_root = st
            .pq_pool_clean_frontier_root()
            .expect("completed Era 0 clean frontier root must be present before compaction");
        let pre_clean_leaf = st
            .pq_pool_clean_frontier_leaf()
            .expect("clean frontier leaf must be present before compaction");
        let pre_root = st.state_merkle_root();
        let pre_wide = st.state_commitment_true_384();
        let mut pre_recomp = st.clone();
        pre_recomp.recompute_state_tree();
        assert_eq!(pre_recomp.state_merkle_root(), pre_root);
        assert_eq!(pre_recomp.state_commitment_true_384(), pre_wide);

        // 1. Apply `WalRecord::CompactRetiredEra { era: 0 }` inside `LedgerUndoLog`:
        //    MUST clear `pq_pool_clean_frontier` AND update `state_tree` incrementally!
        let mut undo = crate::LedgerUndoLog::begin(&st);
        undo.apply_in_memory(&mut st, WalRecord::CompactRetiredEra { era: 0 }, true);

        assert!(st.is_era_compacted(0));
        assert!(
            st.pq_pool_clean_frontier.is_empty(),
            "RA3-M1: CompactRetiredEra(0) at exact 2^32 rollover MUST clear pq_pool_clean_frontier"
        );
        assert_eq!(st.pq_pool_clean_frontier_root(), None);
        assert_eq!(st.pq_pool_clean_frontier_era(), None);
        assert!(!st.pq_pool_raw_nullifiers.contains(&raw_nf));
        assert!(!st.spent_nullifiers.contains(&keyed_nf));

        let post_root = st.state_merkle_root();
        let post_wide = st.state_commitment_true_384();
        assert_ne!(post_root, pre_root);
        let mut post_recomp = st.clone();
        post_recomp.recompute_state_tree();
        assert_eq!(
            post_recomp.state_merkle_root(),
            post_root,
            "incremental state_merkle_root after CompactRetiredEra must match fresh recompute"
        );
        assert_eq!(
            post_recomp.state_commitment_true_384(),
            post_wide,
            "384-bit state commitment after CompactRetiredEra must match fresh recompute"
        );

        // Snapshot round-trip after compaction preserves cleared `pq_pool_clean_frontier` & roots!
        let mut snap = LedgerState::new();
        snap.latest_epoch = st.latest_epoch;
        for &nf in &st.spent_nullifiers {
            snap.insert_nullifier_mem(nf, true);
        }
        for rec in st.contract_snapshot_records(st.default_snapshot_anchor()) {
            let decoded = WalRecord::from_tagged_bytes(&rec.to_tagged_bytes()).unwrap();
            snap.apply_snapshot_record(decoded, true);
        }
        assert!(snap.pq_pool_clean_frontier.is_empty());
        assert_eq!(snap.pq_pool_clean_frontier_root(), None);
        assert_eq!(snap.state_merkle_root(), post_root);
        assert_eq!(snap.state_commitment_true_384(), post_wide);

        // 2. Roll back via `LedgerUndoLog`: MUST restore `pq_pool_clean_frontier` AND both
        //    256-bit and 384-bit state commitments bit-for-bit!
        undo.rollback(&mut st);
        assert!(!st.is_era_compacted(0));
        assert_eq!(
            pq_pool_frontier_len(&st.pq_pool_clean_frontier),
            Some(PQ_POOL_ERA_CAPACITY)
        );
        assert_eq!(st.pq_pool_clean_frontier_era(), Some(0));
        assert_eq!(st.pq_pool_clean_frontier_root(), Some(pre_clean_root));
        assert!(st.pq_pool_raw_nullifiers.contains(&raw_nf));
        assert!(st.spent_nullifiers.contains(&keyed_nf));
        assert_eq!(
            st.state_merkle_root(),
            pre_root,
            "RA3-M1: LedgerUndoLog rollback of CompactRetiredEra MUST restore 256-bit state_merkle_root bit-for-bit"
        );
        assert_eq!(
            st.state_commitment_true_384(),
            pre_wide,
            "RA3-M1: LedgerUndoLog rollback of CompactRetiredEra MUST restore 384-bit state commitment bit-for-bit"
        );

        // 3. Direct `compact_retired_era_nullifiers(...)` path ALSO clears `pq_pool_clean_frontier`
        //    and records the removed clean-frontier leaf in `epoch_mutated_keys`!
        st.epoch_mutated_keys.clear();
        let evicted = st
            .compact_retired_era_nullifiers(0, 900, 10, era0_frozen_root, Hash32::ZERO)
            .expect("direct compact_retired_era_nullifiers succeeds after grace window");
        assert_eq!(evicted, 1);
        assert!(st.pq_pool_clean_frontier.is_empty());
        assert!(
            st.epoch_mutated_keys.contains(&pre_clean_leaf),
            "RA3-M1: compact_retired_era_nullifiers must record removed pq_pool_clean_frontier_leaf in epoch_mutated_keys"
        );
        assert_eq!(st.state_merkle_root(), post_root);
        assert_eq!(st.state_commitment_true_384(), post_wide);
    }
}
