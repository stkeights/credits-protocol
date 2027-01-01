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

//! Protocol-Native **Multi-Recipient Heartbeat Legacy Splits** Ledger Storage (`TAG_UPSERT_LEGACY_STATE = 45`).
//!
//! Stores per-account [`StoredLegacyState`] (`policy`, `last_active_epoch`, `claim_started_epoch`,
//! `finalized_epoch`) inside [`LedgerState::legacy_states`]:
//! - While an owner is active or inside the grace window (`finalized_epoch.is_none()`), recipient
//!   allocations use one-time stealth destinations + quantum-encrypted `540`-byte personal notes,
//!   and [`LedgerState::finalized_legacies`] strictly excludes every unfinalized policy so
//!   recipient wallets never scan or learn about living plans.
//! - Every `StoredLegacyState` is committed into the ledger's [`RadixMerkleSet`] (`legacy_leaf_hash`)
//!   and survives WAL replay and `compact_checkpoint()`.

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_codec::wire::WireError;
use xcr_contracts::wire::{
    Addr, Codec, Flag01, Hash, Opt, Raw, SampleMode, Sampler, U8, U16, U64, U128,
};
use xcr_crypto::domain_hash;
use xcr_primitives::{
    Address, EpochId, Hash32, KEM_ALG_ML_KEM_768, KEM_ALG_ML_KEM_1024, LEGACY_BPS_TOTAL,
    LEGACY_KEM_CT_BYTES, LEGACY_KEM_CT_ML_KEM_1024_BYTES, LegacyAllocation, LegacySplitPolicy,
    MAX_LEGACY_RECIPIENTS,
};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::{ANY, Blob16, Counted8};
use crate::{LedgerState, WalRecord};

/// WAL record tag for [`WalRecord::UpsertLegacyState`].
pub const TAG_UPSERT_LEGACY_STATE: u8 = 45;

/// Bounded per-seal maximum number of settled finalized Heartbeat Legacy Split entries compacted
/// into `compacted_legacy_root` during [`WalRecord::RecordEpochSettlement`] (`S3-11`).
pub const POST_SEAL_LEGACY_COMPACTION_BATCH: usize = 512;

/// Bounded per-seal maximum number of already-cascaded [`CascadingEstateEscrow`] entries pruned
/// from hot RAM during [`WalRecord::RecordEpochSettlement`] (`S3-11`).
pub const POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH: usize = 512;

/// Materialized Heartbeat Legacy Split state for an account owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLegacyState {
    /// Active or finalized multi-recipient split configuration (`None` if cleared/unconfigured).
    pub policy: Option<LegacySplitPolicy>,
    /// Latest epoch in which `owner` proved liveness on-chain.
    pub last_active_epoch: u64,
    /// Epoch when the inactivity threshold elapsed and the grace window began (`None` while active).
    pub claim_started_epoch: Option<u64>,
    /// Epoch when the grace window completed and estate distribution finalized (`None` until finalized).
    pub finalized_epoch: Option<u64>,
}

impl StoredLegacyState {
    /// Creates an active [`StoredLegacyState`] anchored at `last_active_epoch`.
    #[inline]
    pub const fn new(policy: Option<LegacySplitPolicy>, last_active_epoch: u64) -> Self {
        Self {
            policy,
            last_active_epoch,
            claim_started_epoch: None,
            finalized_epoch: None,
        }
    }

    /// Returns `true` once estate distribution has finalized (`finalized_epoch.is_some()`).
    #[inline]
    pub const fn is_finalized(&self) -> bool {
        self.finalized_epoch.is_some()
    }

    /// Returns `true` if this legacy policy commits a non-zero shielded-pool owner binding
    /// (`EX-02`), meaning `legacy_states[owner]` MUST stay alive in hot RAM so shielded-pool heirs
    /// can execute `LegacySweep` / `SubmitEraMigrationRevival` without burning shielded funds.
    #[inline]
    pub fn has_shielded_pool_inheritance(&self) -> bool {
        self.policy
            .as_ref()
            .is_some_and(|p| p.pool_owner_commitment != Hash32::ZERO)
    }

    /// Returns `true` if a claim has entered its grace period and has not yet finalized.
    #[inline]
    pub const fn is_claim_in_grace(&self) -> bool {
        self.claim_started_epoch.is_some() && self.finalized_epoch.is_none()
    }

    /// Returns `true` if `policy` is configured, no claim is active or finalized, and
    /// `current_epoch >= last_active_epoch + inactivity_epochs`.
    pub fn can_start_claim(&self, current_epoch: u64) -> bool {
        let Some(policy) = &self.policy else {
            return false;
        };
        self.claim_started_epoch.is_none()
            && self.finalized_epoch.is_none()
            && current_epoch
                >= self
                    .last_active_epoch
                    .saturating_add(policy.inactivity_epochs)
    }

    /// Returns `true` if a grace-period claim is in progress and
    /// `current_epoch >= claim_started_epoch + grace_epochs`.
    pub fn can_finalize(&self, current_epoch: u64) -> bool {
        let (Some(policy), Some(started), None) =
            (&self.policy, self.claim_started_epoch, self.finalized_epoch)
        else {
            return false;
        };
        current_epoch >= started.saturating_add(policy.grace_epochs)
    }

    /// Records that the owner spent at `epoch` (a payment certified then, or an operation of a
    /// seal of that epoch), advancing `last_active_epoch`. A claim in its grace window is
    /// cancelled only if it could not have started had this spend been known: nodes apply a
    /// payment at different moments, some before the seal that started the claim and some
    /// after, and both must end the same. Returns `true` if mutated.
    pub fn record_activity(&mut self, epoch: u64) -> bool {
        if self.finalized_epoch.is_some() {
            return false;
        }
        let mut changed = false;
        if epoch > self.last_active_epoch {
            self.last_active_epoch = epoch;
            changed = true;
        }
        if let (Some(started), Some(policy)) = (self.claim_started_epoch, &self.policy)
            && self
                .last_active_epoch
                .saturating_add(policy.inactivity_epochs)
                > started
        {
            self.claim_started_epoch = None;
            changed = true;
        }
        changed
    }

    /// Records owner liveness at `epoch`, advancing `last_active_epoch` and cancelling any
    /// in-progress grace-window claim if not yet finalized. Returns `true` if mutated.
    pub fn record_heartbeat(&mut self, epoch: u64) -> bool {
        if self.finalized_epoch.is_some() {
            return false;
        }
        let mut changed = false;
        if epoch > self.last_active_epoch {
            self.last_active_epoch = epoch;
            changed = true;
        }
        if self.claim_started_epoch.take().is_some() {
            changed = true;
        }
        changed
    }
}

/// An allocation's ML-KEM ciphertext: a `u16` length, then the bytes. It is absent (`0` B),
/// ML-KEM-768 ([`LEGACY_KEM_CT_BYTES`], `1,088` B), or ML-KEM-1024
/// ([`LEGACY_KEM_CT_ML_KEM_1024_BYTES`], `1,568` B); any other length is refused (`DA-P5-2`).
struct KemCiphertext;
impl Codec<Vec<u8>> for KemCiphertext {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Blob16(ANY).put(value, out);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let len = value.len();
        if len != 0 && len != LEGACY_KEM_CT_BYTES && len != LEGACY_KEM_CT_ML_KEM_1024_BYTES {
            return Err(if len > LEGACY_KEM_CT_ML_KEM_1024_BYTES {
                WireError::LengthOverflow {
                    len,
                    max: LEGACY_KEM_CT_ML_KEM_1024_BYTES,
                }
            } else if len > LEGACY_KEM_CT_BYTES {
                WireError::LengthUnderflow {
                    len,
                    min: LEGACY_KEM_CT_ML_KEM_1024_BYTES,
                }
            } else {
                WireError::LengthUnderflow {
                    len,
                    min: LEGACY_KEM_CT_BYTES,
                }
            });
        }
        Blob16(LEGACY_KEM_CT_ML_KEM_1024_BYTES).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Blob16(LEGACY_KEM_CT_ML_KEM_1024_BYTES)
            .take(bytes, pos)
            .filter(|v| {
                v.is_empty()
                    || v.len() == LEGACY_KEM_CT_BYTES
                    || v.len() == LEGACY_KEM_CT_ML_KEM_1024_BYTES
            })
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        2 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => match s.next() % 3 {
                0 => 0,
                1 => LEGACY_KEM_CT_BYTES,
                _ => LEGACY_KEM_CT_ML_KEM_1024_BYTES,
            },
            SampleMode::Largest => LEGACY_KEM_CT_ML_KEM_1024_BYTES,
        };
        s.bytes(len)
    }
}

struct_codec! {
    AllocationFields for LegacyAllocation {
        destination: Addr, share_bps: U16, kem_alg: U8, ephemeral_pub: Raw, view_tag: U8,
        kem_ciphertext: KemCiphertext, sealed_note: Raw,
    }
}

/// Validates share non-zero and `(kem_alg, kem_ciphertext.len())` consistency (`DA-P5-2`).
fn allocation_valid(a: &LegacyAllocation) -> bool {
    if a.share_bps == 0 {
        return false;
    }
    match a.kem_ciphertext.len() {
        0 => matches!(a.kem_alg, 0 | KEM_ALG_ML_KEM_768 | KEM_ALG_ML_KEM_1024),
        LEGACY_KEM_CT_BYTES => a.kem_alg == KEM_ALG_ML_KEM_768,
        LEGACY_KEM_CT_ML_KEM_1024_BYTES => a.kem_alg == KEM_ALG_ML_KEM_1024,
        _ => false,
    }
}

/// One recipient's share: rejects zero shares and mismatched `(kem_alg, kem_ciphertext)` lengths,
/// and produces consistent KEM algorithm/ciphertext pairs in [`Codec::sample`].
struct Allocation;
impl Codec<LegacyAllocation> for Allocation {
    fn put(&self, value: &LegacyAllocation, out: &mut Vec<u8>) {
        AllocationFields.put(value, out);
    }
    fn try_put(&self, value: &LegacyAllocation, out: &mut Vec<u8>) -> Result<(), WireError> {
        if !allocation_valid(value) {
            return Err(WireError::InvalidDiscriminant(value.kem_alg));
        }
        AllocationFields.try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<LegacyAllocation> {
        let start = *pos;
        let alloc = AllocationFields.take(bytes, pos)?;
        if !allocation_valid(&alloc) {
            *pos = start;
            return None;
        }
        Some(alloc)
    }
    fn len(&self, value: &LegacyAllocation) -> usize {
        AllocationFields.len(value)
    }
    fn sample(&self, s: &mut Sampler) -> LegacyAllocation {
        let mut a = AllocationFields.sample(s);
        if a.share_bps == 0 {
            a.share_bps = 1;
        }
        a.kem_alg = match a.kem_ciphertext.len() {
            LEGACY_KEM_CT_ML_KEM_1024_BYTES => KEM_ALG_ML_KEM_1024,
            _ => KEM_ALG_ML_KEM_768,
        };
        a
    }
}

struct_codec! {
    PolicyFields for LegacySplitPolicy {
        version: U8, owner: Addr, inactivity_epochs: U64, grace_epochs: U64,
        deeds_recipient_index: U8, pool_owner_commitment: Hash,
        allocations: Counted8(MAX_LEGACY_RECIPIENTS, Allocation),
    }
}

/// A split policy. Its fields are those of [`PolicyFields`]; it is refused unless it has a
/// recipient, the deeds go to one of its recipients, and the shares add up to the whole.
/// Written by hand for those checks, and so that samples have shares that add up.
struct Policy;
impl Codec<LegacySplitPolicy> for Policy {
    fn put(&self, value: &LegacySplitPolicy, out: &mut Vec<u8>) {
        PolicyFields.put(value, out);
    }
    fn try_put(&self, value: &LegacySplitPolicy, out: &mut Vec<u8>) -> Result<(), WireError> {
        let shares: u32 = value
            .allocations
            .iter()
            .map(|a| u32::from(a.share_bps))
            .sum();
        if value.allocations.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if usize::from(value.deeds_recipient_index) >= value.allocations.len()
            || shares != u32::from(LEGACY_BPS_TOTAL)
        {
            return Err(WireError::InvalidDiscriminant(value.deeds_recipient_index));
        }
        let start = out.len();
        if let Err(err) = PolicyFields.try_put(value, out) {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<LegacySplitPolicy> {
        let policy = PolicyFields.take(bytes, pos)?;
        let shares: u32 = policy
            .allocations
            .iter()
            .map(|a| u32::from(a.share_bps))
            .sum();
        let valid = usize::from(policy.deeds_recipient_index) < policy.allocations.len()
            && shares == u32::from(LEGACY_BPS_TOTAL);
        valid.then_some(policy)
    }
    fn len(&self, value: &LegacySplitPolicy) -> usize {
        PolicyFields.len(value)
    }
    fn sample(&self, s: &mut Sampler) -> LegacySplitPolicy {
        let mut policy = PolicyFields.sample(s);
        if policy.allocations.is_empty() {
            policy.allocations.push(Allocation.sample(s));
        }
        let count = policy.allocations.len() as u16;
        for a in &mut policy.allocations {
            a.share_bps = LEGACY_BPS_TOTAL / count;
        }
        policy.allocations[0].share_bps += LEGACY_BPS_TOTAL % count;
        policy.deeds_recipient_index %= count as u8;
        policy
    }
}

struct_codec! {
    /// An owner's legacy state as a log record stores it, after the owner's address.
    pub LegacyState for StoredLegacyState {
        last_active_epoch: U64, claim_started_epoch: Opt(U64), finalized_epoch: Opt(U64),
        policy: Opt(Policy),
    }
}

/// Computes the canonical state-tree leaf digest for `(owner, state)`.
pub fn legacy_leaf_hash(owner: &Address, state: &StoredLegacyState) -> Hash32 {
    let mut encoded = Vec::with_capacity(32 + LegacyState.len(state));
    Addr.put(owner, &mut encoded);
    LegacyState.put(state, &mut encoded);
    domain_hash("XCR.STATE.LEGACY_SPLIT.V1", &[&encoded])
}

/// Canonical deterministic identifier for a finalized legacy estate (`[S5-E4]`, `[C-06]`).
#[inline]
pub fn finalized_legacy_id(owner: &Address, finalized_epoch: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.FINALIZED_LEGACY_ID.V1",
        &[owner.as_bytes(), &finalized_epoch.to_le_bytes()],
    )
}

impl LedgerState {
    /// Applies a [`StoredLegacyState`] update in memory, maintaining both
    /// [`Self::finalized_legacy_owners`] and the `O(log N)` [`Self::finalized_legacies_by_owner`]
    /// secondary index (`[S5-E4]`) alongside the [`RadixMerkleSet`] state commitment.
    pub fn apply_legacy_state_mem(
        &mut self,
        owner: Address,
        state: StoredLegacyState,
        update_tree: bool,
    ) {
        if let Some(fin_ep) = state.finalized_epoch {
            self.finalized_legacy_owners.insert(owner);
            let lid = finalized_legacy_id(&owner, fin_ep);
            let entry = self.finalized_legacies_by_owner.entry(owner).or_default();
            if !entry.contains(&lid) {
                entry.push(lid);
            }
        } else {
            self.finalized_legacy_owners.remove(&owner);
            self.finalized_legacies_by_owner.remove(&owner);
        }
        let new_leaf = update_tree.then(|| legacy_leaf_hash(&owner, &state));
        let old = self.legacy_states.insert(owner, state);
        let new_ref = self.legacy_states.get(&owner).cloned();
        self.adjust_legacy_due_indices(owner, old.as_ref(), new_ref.as_ref());
        self.refresh_finalized_legacy_indices(owner);
        if update_tree {
            let old_leaf = old.as_ref().map(|o| legacy_leaf_hash(&owner, o));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Recomputes `owner`'s membership in [`Self::compactable_legacy_owners`] and
    /// [`Self::finalized_legacy_with_xcr`] in `O(log N)` (`DA-P4-HIGH-04`).
    pub fn refresh_finalized_legacy_indices(&mut self, owner: Address) {
        let Some(st) = self
            .legacy_states
            .get(&owner)
            .filter(|s| s.finalized_epoch.is_some())
        else {
            self.compactable_legacy_owners.remove(&owner);
            self.finalized_legacy_with_xcr.remove(&owner);
            return;
        };
        let holds_xcr = self.holds_xcr_for_legacy(&owner);
        if holds_xcr {
            self.finalized_legacy_with_xcr.insert(owner);
        } else {
            self.finalized_legacy_with_xcr.remove(&owner);
        }
        let active_escrow = self.estate_escrows.get(&owner).is_some_and(|e| !e.cascaded);
        let compactable = !st.has_shielded_pool_inheritance()
            && !active_escrow
            && !(st.policy.is_some() && holds_xcr);
        if compactable {
            self.compactable_legacy_owners.insert(owner);
        } else {
            self.compactable_legacy_owners.remove(&owner);
        }
    }

    /// Rebuilds [`Self::finalized_legacies_by_owner`], [`Self::compactable_legacy_owners`], and
    /// [`Self::finalized_legacy_with_xcr`] from [`Self::finalized_legacy_owners`] and
    /// [`Self::legacy_states`].
    pub fn rebuild_finalized_legacies_index(&mut self) {
        self.finalized_legacies_by_owner.clear();
        self.compactable_legacy_owners.clear();
        self.finalized_legacy_with_xcr.clear();
        let owners: Vec<Address> = self.finalized_legacy_owners.iter().copied().collect();
        for owner in owners {
            if let Some(st) = self.legacy_states.get(&owner)
                && let Some(fin_ep) = st.finalized_epoch
            {
                self.finalized_legacies_by_owner
                    .insert(owner, vec![finalized_legacy_id(&owner, fin_ep)]);
                self.refresh_finalized_legacy_indices(owner);
            }
        }
    }

    /// `O(log N)` lookup of a finalized [`StoredLegacyState`] by `owner` (`GetFinalizedLegacyByOwner`,
    /// eliminating the 4,096-estate scan brick `[S5-E4]`). Returns `None` for living or
    /// grace-period policies to preserve privacy.
    #[inline]
    pub fn finalized_legacy_by_owner(&self, owner: &Address) -> Option<&StoredLegacyState> {
        if !self.finalized_legacies_by_owner.contains_key(owner)
            && !self.finalized_legacy_owners.contains(owner)
        {
            return None;
        }
        self.legacy_states
            .get(owner)
            .filter(|s| s.finalized_epoch.is_some())
    }

    /// Returns the finalized legacy IDs indexed for `owner` in `O(log N)` (`[S5-E4]`).
    #[inline]
    pub fn finalized_legacy_ids_by_owner(&self, owner: &Address) -> &[Hash32] {
        self.finalized_legacies_by_owner
            .get(owner)
            .map_or(&[], Vec::as_slice)
    }

    /// Total number of finalized legacies (live in hot RAM + compacted settled estates) as `u64`
    /// (`[H-01]`).
    #[inline]
    pub fn finalized_legacy_count(&self) -> u64 {
        (self.finalized_legacy_owners.len() as u64).saturating_add(self.compacted_legacy_count)
    }

    /// Paginates hot finalized legacies using `u64` offsets (`[H-01]`), returning
    /// `(page_entries, total_finalized_count_u64)`.
    pub fn finalized_legacies_page(
        &self,
        start_index: u64,
        limit: usize,
    ) -> (Vec<(Address, &StoredLegacyState)>, u64) {
        let total = self.finalized_legacy_count();
        let Ok(skip) = usize::try_from(start_index) else {
            return (Vec::new(), total);
        };
        if limit == 0 || skip >= self.finalized_legacy_owners.len() {
            return (Vec::new(), total);
        }
        let page = self
            .finalized_legacy_owners
            .iter()
            .skip(skip)
            .take(limit)
            .filter_map(|&owner| {
                self.legacy_states
                    .get(&owner)
                    .filter(|s| s.finalized_epoch.is_some())
                    .map(|s| (owner, s))
            })
            .collect();
        (page, total)
    }

    /// Compacts a fully settled finalized legacy out of hot RAM (`legacy_states`,
    /// `finalized_legacy_owners`, `finalized_legacies_by_owner`) into the single `O(1)`
    /// `(compacted_legacy_root, compacted_legacy_count)` commitment (`[C-06]`).
    ///
    /// Refuses to compact while an active (non-cascaded) `CascadingEstateEscrow` still exists for
    /// `owner`, if the policy is not yet finalized, or if the policy carries a non-zero
    /// `pool_owner_commitment` (`EX-02`: shielded-pool heirs require `legacy_states[owner]` alive
    /// for `LegacySweep` / `SubmitEraMigrationRevival`).
    pub fn compact_settled_finalized_legacy(&mut self, owner: &Address, update_tree: bool) -> bool {
        if let Some(escrow) = self.estate_escrows.get(owner)
            && !escrow.cascaded
        {
            return false;
        }
        let Some(state) = self.legacy_states.get(owner) else {
            return false;
        };
        if state.finalized_epoch.is_none() || state.has_shielded_pool_inheritance() {
            return false;
        }
        let old_legacy_leaf = legacy_leaf_hash(owner, state);
        let prev_compacted = (self.compacted_legacy_count > 0).then(|| {
            crate::state_leaves::compacted_legacy_leaf_hash(
                &self.compacted_legacy_root,
                self.compacted_legacy_count,
            )
        });

        let removed_legacy = self.legacy_states.remove(owner);
        self.adjust_legacy_due_indices(*owner, removed_legacy.as_ref(), None);
        self.finalized_legacy_owners.remove(owner);
        self.finalized_legacies_by_owner.remove(owner);
        self.compactable_legacy_owners.remove(owner);
        self.finalized_legacy_with_xcr.remove(owner);

        // `S3-11`: Also evict any fully settled (`cascaded == true`) estate escrow for `owner`
        // so `estate_escrows` never accumulates forever across centuries.
        if let Some(escrow) = self.estate_escrows.remove(owner) {
            self.adjust_estate_escrow_due_index(*owner, Some(&escrow), None);
            if update_tree {
                self.state_tree
                    .remove(&estate_escrow_leaf_hash(owner, &escrow));
            }
        }

        self.compacted_legacy_root = domain_hash(
            "XCR.STATE.COMPACTED_LEGACY_STEP.V1",
            &[
                self.compacted_legacy_root.as_bytes(),
                owner.as_bytes(),
                old_legacy_leaf.as_bytes(),
            ],
        );
        self.compacted_legacy_count = self.compacted_legacy_count.saturating_add(1);

        if update_tree {
            self.state_tree.remove(&old_legacy_leaf);
            let next_compacted = crate::state_leaves::compacted_legacy_leaf_hash(
                &self.compacted_legacy_root,
                self.compacted_legacy_count,
            );
            self.state_tree
                .replace(prev_compacted.as_ref(), Some(next_compacted));
        }
        true
    }

    /// Refreshes `owner`'s `last_active_epoch` when `owner` spends at `cur_epoch` (a payment's
    /// certified epoch, or the epoch of the seal an operation ran in), and cancels a claim in
    /// its grace window that this spend shows should not have started
    /// ([`StoredLegacyState::record_activity`]).
    pub(crate) fn touch_legacy_activity_mem(
        &mut self,
        owner: &Address,
        cur_epoch: u64,
        update_tree: bool,
    ) {
        let old_state = {
            let Some(existing) = self.legacy_states.get(owner) else {
                return;
            };
            if existing.finalized_epoch.is_some()
                || (cur_epoch <= existing.last_active_epoch
                    && existing.claim_started_epoch.is_none())
            {
                return;
            }
            existing.clone()
        };
        let old_leaf = update_tree.then(|| legacy_leaf_hash(owner, &old_state));
        let mut updated = old_state.clone();
        if updated.record_activity(cur_epoch) {
            if update_tree {
                let new_leaf = legacy_leaf_hash(owner, &updated);
                self.state_tree.replace(old_leaf.as_ref(), Some(new_leaf));
            }
            self.legacy_states.insert(*owner, updated.clone());
            self.adjust_legacy_due_indices(*owner, Some(&old_state), Some(&updated));
        }
    }

    /// The record of a standalone heartbeat for `owner` at `epoch`, if `owner` has an
    /// unfinalized legacy entry whose `last_active_epoch < epoch` or `claim_started_epoch.is_some()`.
    pub fn legacy_heartbeat_record(&self, owner: &Address, epoch: u64) -> Option<WalRecord> {
        let mut next_state = self.legacy_states.get(owner).cloned()?;
        if !next_state.record_heartbeat(epoch) {
            return None;
        }
        Some(WalRecord::UpsertLegacyState {
            owner: *owner,
            state: next_state,
        })
    }

    /// Looks up the [`StoredLegacyState`] for `owner`, if any.
    #[inline]
    pub fn legacy_state(&self, owner: &Address) -> Option<&StoredLegacyState> {
        self.legacy_states.get(owner)
    }

    /// Returns **only** finalized [`StoredLegacyState`] entries (`finalized_epoch.is_some()`)
    /// using the `O(|finalized|)` index, enforcing the privacy rule that wallets never scan
    /// living or grace-period policies.
    pub fn finalized_legacies(&self) -> Vec<&StoredLegacyState> {
        self.finalized_legacy_owners
            .iter()
            .filter_map(|owner| {
                self.legacy_states
                    .get(owner)
                    .filter(|s| s.finalized_epoch.is_some())
            })
            .collect()
    }

    /// Returns unfinalized legacy entries whose inactivity threshold has elapsed at `current_epoch`,
    /// using the `O(log N + k)` [`Self::legacy_claim_due_index`] (`S3-11`).
    pub fn legacies_ready_for_claim(
        &self,
        current_epoch: u64,
    ) -> Vec<(Address, &StoredLegacyState)> {
        if self.legacy_due_index_in_sync() {
            let min_addr = Address::from_bytes([0x00; 32]);
            let max_addr = Address::from_bytes([0xFF; 32]);
            let mut out: Vec<(Address, &StoredLegacyState)> = self
                .legacy_claim_due_index
                .range((0u64, min_addr)..=(current_epoch, max_addr))
                .filter_map(|&(_, owner)| {
                    self.legacy_states
                        .get(&owner)
                        .filter(|s| s.can_start_claim(current_epoch))
                        .map(|s| (owner, s))
                })
                .collect();
            out.sort_by_key(|(owner, _)| *owner);
            return out;
        }
        self.legacy_states
            .iter()
            .filter(|(_, s)| s.can_start_claim(current_epoch))
            .map(|(&owner, s)| (owner, s))
            .collect()
    }

    /// Bounded `O(log N + max_batch)` selector of legacy entries due to start claim at
    /// `current_epoch`, ordered oldest-due first (`S3-11`).
    pub fn legacies_ready_for_claim_capped(
        &self,
        current_epoch: u64,
        max_batch: usize,
    ) -> Vec<(Address, &StoredLegacyState)> {
        if max_batch == 0 {
            return Vec::new();
        }
        if self.legacy_due_index_in_sync() {
            let min_addr = Address::from_bytes([0x00; 32]);
            let max_addr = Address::from_bytes([0xFF; 32]);
            return self
                .legacy_claim_due_index
                .range((0u64, min_addr)..=(current_epoch, max_addr))
                .filter_map(|&(_, owner)| {
                    self.legacy_states
                        .get(&owner)
                        .filter(|s| s.can_start_claim(current_epoch))
                        .map(|s| (owner, s))
                })
                .take(max_batch)
                .collect();
        }
        self.legacy_states
            .iter()
            .filter(|(_, s)| s.can_start_claim(current_epoch))
            .take(max_batch)
            .map(|(&owner, s)| (owner, s))
            .collect()
    }

    /// Returns grace-period legacy entries ready to finalize distribution at `current_epoch`,
    /// using the `O(log N + k)` [`Self::legacy_finalize_due_index`] (`S3-11`).
    pub fn legacies_ready_to_finalize(
        &self,
        current_epoch: u64,
    ) -> Vec<(Address, &StoredLegacyState)> {
        if self.legacy_due_index_in_sync() {
            let min_addr = Address::from_bytes([0x00; 32]);
            let max_addr = Address::from_bytes([0xFF; 32]);
            let mut out: Vec<(Address, &StoredLegacyState)> = self
                .legacy_finalize_due_index
                .range((0u64, min_addr)..=(current_epoch, max_addr))
                .filter_map(|&(_, owner)| {
                    self.legacy_states
                        .get(&owner)
                        .filter(|s| s.can_finalize(current_epoch))
                        .map(|s| (owner, s))
                })
                .collect();
            out.sort_by_key(|(owner, _)| *owner);
            return out;
        }
        self.legacy_states
            .iter()
            .filter(|(_, s)| s.can_finalize(current_epoch))
            .map(|(&owner, s)| (owner, s))
            .collect()
    }

    /// Bounded `O(log N + max_batch)` selector of grace-period legacy entries ready to finalize
    /// at `current_epoch`, ordered oldest-due first (`S3-11`).
    pub fn legacies_ready_to_finalize_capped(
        &self,
        current_epoch: u64,
        max_batch: usize,
    ) -> Vec<(Address, &StoredLegacyState)> {
        if max_batch == 0 {
            return Vec::new();
        }
        if self.legacy_due_index_in_sync() {
            let min_addr = Address::from_bytes([0x00; 32]);
            let max_addr = Address::from_bytes([0xFF; 32]);
            return self
                .legacy_finalize_due_index
                .range((0u64, min_addr)..=(current_epoch, max_addr))
                .filter_map(|&(_, owner)| {
                    self.legacy_states
                        .get(&owner)
                        .filter(|s| s.can_finalize(current_epoch))
                        .map(|s| (owner, s))
                })
                .take(max_batch)
                .collect();
        }
        self.legacy_states
            .iter()
            .filter(|(_, s)| s.can_finalize(current_epoch))
            .take(max_batch)
            .map(|(&owner, s)| (owner, s))
            .collect()
    }

    /// Bounded `O(log N + max_batch)` selector of cascading estate escrows whose claim window
    /// closes at or before `current_epoch`, ordered oldest-due first (`S3-11`).
    pub fn due_estate_escrows_capped(
        &self,
        current_epoch: u64,
        max_batch: usize,
    ) -> Vec<(Address, &CascadingEstateEscrow)> {
        if max_batch == 0 {
            return Vec::new();
        }
        if self.estate_escrow_due_index_in_sync() {
            let min_addr = Address::from_bytes([0x00; 32]);
            let max_addr = Address::from_bytes([0xFF; 32]);
            return self
                .estate_escrow_due_index
                .range((0u64, min_addr)..=(current_epoch, max_addr))
                .filter_map(|&(_, owner)| {
                    self.estate_escrows
                        .get(&owner)
                        .filter(|e| e.is_due(current_epoch))
                        .map(|e| (owner, e))
                })
                .take(max_batch)
                .collect();
        }
        self.estate_escrows
            .iter()
            .filter(|(_, e)| e.is_due(current_epoch))
            .take(max_batch)
            .map(|(&owner, e)| (owner, e))
            .collect()
    }

    /// Returns `true` iff `owner` currently holds positive XCR in `accounts` or `vaults`
    /// (including pending vault withdrawals), meaning a finalized legacy with a policy may still
    /// have late inflows awaiting distribution.
    #[inline]
    fn holds_xcr_for_legacy(&self, owner: &Address) -> bool {
        self.accounts
            .get(owner)
            .is_some_and(|sp| !sp.state.balance.is_zero())
            || self.vaults.get(owner).is_some_and(|v| {
                !v.balance.is_zero() || v.pending.iter().any(|w| !w.amount.is_zero())
            })
    }

    /// Selects up to `max_batch` fully settled finalized legacy owners eligible for deterministic
    /// compaction during an epoch seal at `seal_epoch` (`S3-11`, `DA-P4-HIGH-04`):
    /// - finalized on or before `seal_epoch` (`fin_ep <= seal_epoch.0`),
    /// - no shielded-pool inheritance commitment,
    /// - no active (non-cascaded) [`CascadingEstateEscrow`], and
    /// - no remaining XCR awaiting late-inflow sweep when `policy.is_some()`.
    ///
    /// Runs in `O(k_compactable)` via [`Self::compactable_legacy_owners`] (`O(1)` when all hot
    /// finalized legacies are shielded-pool inheritances or still hold XCR/active escrows).
    pub fn settled_legacy_compaction_candidates_for_seal(
        &self,
        seal_epoch: EpochId,
        max_batch: usize,
    ) -> Vec<Address> {
        if max_batch == 0 || self.finalized_legacy_owners.is_empty() {
            return Vec::new();
        }
        if self.finalized_legacy_indices_in_sync() {
            if self.compactable_legacy_owners.is_empty() {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(max_batch.min(self.compactable_legacy_owners.len()));
            for &owner in &self.compactable_legacy_owners {
                if out.len() >= max_batch {
                    break;
                }
                if let Some(st) = self.legacy_states.get(&owner)
                    && st
                        .finalized_epoch
                        .is_some_and(|fin_ep| fin_ep <= seal_epoch.0)
                    && !st.has_shielded_pool_inheritance()
                    && self.estate_escrows.get(&owner).is_none_or(|e| e.cascaded)
                    && !(st.policy.is_some() && self.holds_xcr_for_legacy(&owner))
                {
                    out.push(owner);
                }
            }
            return out;
        }
        let mut out = Vec::with_capacity(max_batch.min(self.finalized_legacy_owners.len()));
        for &owner in &self.finalized_legacy_owners {
            if out.len() >= max_batch {
                break;
            }
            if let Some(escrow) = self.estate_escrows.get(&owner)
                && !escrow.cascaded
            {
                continue;
            }
            if let Some(st) = self.legacy_states.get(&owner)
                && st
                    .finalized_epoch
                    .is_some_and(|fin_ep| fin_ep <= seal_epoch.0)
                && !st.has_shielded_pool_inheritance()
                && !(st.policy.is_some() && self.holds_xcr_for_legacy(&owner))
            {
                out.push(owner);
            }
        }
        out
    }

    /// Selects up to `max_prune` already-cascaded [`CascadingEstateEscrow`] owners in strictly
    /// `O(k_cascaded)` (`O(1)` when [`Self::cascaded_estate_escrows`] is empty), skipping any
    /// addresses in `skip`.
    pub(crate) fn cascaded_estate_escrow_prune_candidates(
        &self,
        max_prune: usize,
        skip: &BTreeSet<Address>,
    ) -> Vec<Address> {
        if max_prune == 0 {
            return Vec::new();
        }
        if self.estate_escrow_due_index_in_sync() {
            if self.cascaded_estate_escrows.is_empty() {
                return Vec::new();
            }
            return self
                .cascaded_estate_escrows
                .iter()
                .copied()
                .filter(|owner| {
                    !skip.contains(owner)
                        && self.estate_escrows.get(owner).is_some_and(|e| e.cascaded)
                })
                .take(max_prune)
                .collect();
        }
        self.estate_escrows
            .iter()
            .filter(|(owner, e)| e.cascaded && !skip.contains(owner))
            .take(max_prune)
            .map(|(&owner, _)| owner)
            .collect()
    }

    /// Removes up to `max_prune` settled (`cascaded == true`) entries from
    /// [`Self::estate_escrows`] (and `state_tree`) in strictly `O(k_cascaded)` (`O(1)` when
    /// [`Self::cascaded_estate_escrows`] is empty), preventing unbounded estate-escrow RAM growth
    /// over centuries (`S3-11`). Returns the number of escrows pruned.
    pub fn prune_cascaded_estate_escrows(&mut self, max_prune: usize, update_tree: bool) -> usize {
        if max_prune == 0 {
            return 0;
        }
        let victims: Vec<Address> = if self.estate_escrow_due_index_in_sync() {
            if self.cascaded_estate_escrows.is_empty() {
                return 0;
            }
            self.cascaded_estate_escrows
                .iter()
                .copied()
                .filter(|owner| self.estate_escrows.get(owner).is_some_and(|e| e.cascaded))
                .take(max_prune)
                .collect()
        } else {
            self.estate_escrows
                .iter()
                .filter(|(_, e)| e.cascaded)
                .take(max_prune)
                .map(|(&owner, _)| owner)
                .collect()
        };
        let mut pruned = 0usize;
        for owner in victims {
            if let Some(escrow) = self.estate_escrows.remove(&owner) {
                self.adjust_estate_escrow_due_index(owner, Some(&escrow), None);
                if self.finalized_legacy_owners.contains(&owner) {
                    self.refresh_finalized_legacy_indices(owner);
                }
                if update_tree {
                    self.state_tree
                        .remove(&estate_escrow_leaf_hash(&owner, &escrow));
                }
                pruned += 1;
            }
        }
        pruned
    }

    /// Deterministically compacts the named eligible settled finalized `legacy_states` into
    /// `(compacted_legacy_root, compacted_legacy_count)` (refusing any shielded-pool inheritance
    /// entry with `pool_owner_commitment != Hash32::ZERO`, `EX-02`) and removes the named eligible
    /// cascaded `estate_escrows`, keeping `state_tree` and secondary indices synchronized
    /// (`EX-05`, [`WalRecord::CompactSettledLegacy`]).
    pub(crate) fn apply_compact_settled_legacy_mem(
        &mut self,
        owners: &[Address],
        pruned_cascaded_escrows: &[Address],
        update_tree: bool,
    ) -> (usize, usize) {
        let mut compacted = 0usize;
        for owner in owners {
            if self.compact_settled_finalized_legacy(owner, update_tree) {
                compacted += 1;
            }
        }
        let mut pruned = 0usize;
        for owner in pruned_cascaded_escrows {
            if self.estate_escrows.get(owner).is_some_and(|e| e.cascaded)
                && let Some(escrow) = self.estate_escrows.remove(owner)
            {
                self.adjust_estate_escrow_due_index(*owner, Some(&escrow), None);
                if self.finalized_legacy_owners.contains(owner) {
                    self.refresh_finalized_legacy_indices(*owner);
                }
                if update_tree {
                    self.state_tree
                        .remove(&estate_escrow_leaf_hash(owner, &escrow));
                }
                pruned += 1;
            }
        }
        (compacted, pruned)
    }

    /// Deterministically compacts up to `max_compact` settled finalized legacies and prunes up to
    /// `max_prune_escrows` already-cascaded estate escrows during an epoch seal at `seal_epoch`
    /// (`S3-11`). Invoked when applying [`WalRecord::RecordEpochSettlement`] so live execution
    /// and WAL replay always produce bit-identical `state_merkle_root()`.
    pub(crate) fn apply_seal_legacy_and_escrow_hygiene_mem(
        &mut self,
        seal_epoch: EpochId,
        max_compact: usize,
        max_prune_escrows: usize,
        update_tree: bool,
    ) -> (usize, usize) {
        let candidates =
            self.settled_legacy_compaction_candidates_for_seal(seal_epoch, max_compact);
        let mut compacted = 0usize;
        for owner in candidates {
            if self.compact_settled_finalized_legacy(&owner, update_tree) {
                compacted += 1;
            }
        }
        let pruned = self.prune_cascaded_estate_escrows(max_prune_escrows, update_tree);
        (compacted, pruned)
    }

    pub fn add_legacy_leaves(&self, tree: &mut RadixMerkleSet) {
        for (owner, state) in &self.legacy_states {
            let _ = tree.try_insert(legacy_leaf_hash(owner, state));
        }
    }

    pub fn push_legacy_snapshot(&self, out: &mut Vec<WalRecord>) {
        for (&owner, state) in &self.legacy_states {
            out.push(WalRecord::UpsertLegacyState {
                owner,
                state: state.clone(),
            });
        }
    }

    /// Applies [`WalRecord::SetCompactedLegacies`] restoring the compacted settled-legacy rolling
    /// root and count (`[C-06]`).
    pub(crate) fn apply_set_compacted_legacies_mem(
        &mut self,
        compacted_root: Hash32,
        compacted_count: u64,
        update_tree: bool,
    ) {
        if update_tree
            && (self.compacted_legacy_root != compacted_root
                || self.compacted_legacy_count != compacted_count)
        {
            let old_h = (self.compacted_legacy_count > 0).then(|| {
                crate::state_leaves::compacted_legacy_leaf_hash(
                    &self.compacted_legacy_root,
                    self.compacted_legacy_count,
                )
            });
            let new_h = (compacted_count > 0).then(|| {
                crate::state_leaves::compacted_legacy_leaf_hash(&compacted_root, compacted_count)
            });
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.compacted_legacy_root = compacted_root;
        self.compacted_legacy_count = compacted_count;
    }

    /// Emits [`WalRecord::SetCompactedLegacies`] in snapshots when any settled legacies have been
    /// compacted out of hot RAM (`[C-06]`).
    pub fn push_compacted_legacies_snapshot(&self, out: &mut Vec<WalRecord>) {
        if self.compacted_legacy_count > 0 {
            out.push(WalRecord::SetCompactedLegacies {
                compacted_root: self.compacted_legacy_root,
                compacted_count: self.compacted_legacy_count,
            });
        }
    }
}

/// Default post-finalization window (`2 years` = `1,051,200` 1-minute epochs) for named heirs to
/// claim before unclaimed (pre-deceased / lost-key) shares cascade pro-rata to surviving heirs
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #19). The rule table carries it as
/// `ProtocolRules::heir_claim_window_epochs`.
pub const DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS: u64 = 1_051_200;

/// WAL record tag for [`WalRecord::UpsertEstateEscrow`].
pub const TAG_UPSERT_ESTATE_ESCROW: u8 = 56;

/// Claimable cascading estate distribution tracker preventing pre-deceased or co-disaster heir
/// allocations from burning permanently into unspendable black-hole addresses.
///
/// The node keeps one for every estate distributed while the rule table's
/// `heir_claim_window_epochs` is non-zero. Each heir's share is paid where only that heir can
/// take it (their one-time stealth output, or a held payment to their address), and taking it
/// proves the heir alive. When the window closes (`finalized_epoch + claim_window_epochs`), what
/// was paid to the heirs who never claimed goes to those who did, pro rata to their shares, and
/// everything the estate receives afterwards goes to them alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CascadingEstateEscrow {
    /// Epoch the estate was first distributed.
    pub finalized_epoch: u64,
    /// Epochs after `finalized_epoch` the heirs have to claim.
    pub claim_window_epochs: u64,
    /// Each heir's share, in the plan's order.
    pub shares_bps: Vec<u16>,
    /// Which heirs claimed: filled in when the window closes.
    pub claimed: Vec<bool>,
    /// Bits of the estate paid into each heir's one-time stealth output before the window
    /// closed. Anyone can pay into such an output, and those payments reach nodes at different
    /// moments, so at the close only these bits are taken back from an heir who never claimed.
    pub stealth_paid_bits: Vec<u128>,
    /// The window has closed and any cascade was paid.
    pub cascaded: bool,
}

impl CascadingEstateEscrow {
    pub fn new(
        finalized_epoch: u64,
        claim_window_epochs: u64,
        shares_bps: Vec<u16>,
    ) -> Option<Self> {
        if shares_bps.is_empty()
            || shares_bps.len() > MAX_LEGACY_RECIPIENTS
            || claim_window_epochs == 0
            || shares_bps.iter().map(|&b| b as u32).sum::<u32>() != LEGACY_BPS_TOTAL as u32
        {
            return None;
        }
        let n = shares_bps.len();
        Some(Self {
            finalized_epoch,
            claim_window_epochs,
            shares_bps,
            claimed: vec![false; n],
            stealth_paid_bits: vec![0; n],
            cascaded: false,
        })
    }

    /// The first epoch at which the window is closed.
    pub const fn window_closes_at(&self) -> u64 {
        self.finalized_epoch
            .saturating_add(self.claim_window_epochs)
    }

    /// Whether the window closes at `current_epoch` (it has not closed already).
    pub const fn is_due(&self, current_epoch: u64) -> bool {
        !self.cascaded && current_epoch >= self.window_closes_at()
    }

    /// Records `bits` of the estate paid into heir `recipient_index`'s stealth output while the
    /// window is open.
    pub fn record_stealth_payment(&mut self, recipient_index: usize, bits: u128) {
        if !self.cascaded
            && let Some(paid) = self.stealth_paid_bits.get_mut(recipient_index)
        {
            *paid = paid.saturating_add(bits);
        }
    }

    /// Closes the window at `current_epoch`, recording which heirs claimed. `false` (and
    /// nothing changes) if it is not due or `claimed` does not name every heir.
    pub fn close_window(&mut self, current_epoch: u64, claimed: &[bool]) -> bool {
        if !self.is_due(current_epoch) || claimed.len() != self.shares_bps.len() {
            return false;
        }
        self.claimed = claimed.to_vec();
        self.cascaded = true;
        true
    }

    /// Splits `amount` between the heirs who claimed, pro rata to their shares, with any
    /// rounding remainder to the first of them; every other heir gets zero. `None` if nobody
    /// claimed.
    pub fn survivor_split(
        &self,
        amount: xcr_primitives::Amount,
    ) -> Option<Vec<xcr_primitives::Amount>> {
        let weight: u128 = self
            .shares_bps
            .iter()
            .zip(&self.claimed)
            .filter(|&(_, &c)| c)
            .map(|(&b, _)| b as u128)
            .sum();
        if weight == 0 {
            return None;
        }
        let mut split: Vec<xcr_primitives::Amount> = self
            .shares_bps
            .iter()
            .zip(&self.claimed)
            .map(|(&b, &c)| {
                let bits = if c {
                    amount.bits().checked_mul(u128::from(b)).map_or_else(
                        || {
                            (amount.bits() / weight) * u128::from(b)
                                + ((amount.bits() % weight) * u128::from(b)) / weight
                        },
                        |p| p / weight,
                    )
                } else {
                    0
                };
                xcr_primitives::Amount::from_bits(bits)
            })
            .collect();
        let allocated: u128 = split
            .iter()
            .fold(0u128, |acc, a| acc.saturating_add(a.bits()));
        let rem = amount.bits().saturating_sub(allocated);
        if let Some(first) = self.claimed.iter().position(|&c| c) {
            split[first] = split[first].saturating_add(xcr_primitives::Amount::from_bits(rem));
        }
        Some(split)
    }

    pub fn claim_initial_share(
        &mut self,
        recipient_index: usize,
        total_estate: xcr_primitives::Amount,
    ) -> Option<xcr_primitives::Amount> {
        if self.cascaded || *self.claimed.get(recipient_index)? {
            return None;
        }
        self.claimed[recipient_index] = true;
        let bps = u128::from(self.shares_bps[recipient_index]);
        let denom = u128::from(LEGACY_BPS_TOTAL);
        let bits = total_estate.bits().checked_mul(bps).map_or_else(
            || (total_estate.bits() / denom) * bps + ((total_estate.bits() % denom) * bps) / denom,
            |p| p / denom,
        );
        Some(xcr_primitives::Amount::from_bits(bits))
    }

    /// After `finalized_epoch + claim_window_epochs`, distributes 100% of remaining unclaimed
    /// estate bits pro-rata across all surviving heirs who proved liveness (`claimed[i] == true`).
    pub fn cascade_unclaimed_to_survivors(
        &mut self,
        current_epoch: u64,
        total_estate: xcr_primitives::Amount,
    ) -> Option<Vec<(usize, xcr_primitives::Amount)>> {
        if !self.is_due(current_epoch) {
            return None;
        }
        let denom = u128::from(LEGACY_BPS_TOTAL);
        let already_paid_bits: u128 = self
            .shares_bps
            .iter()
            .zip(&self.claimed)
            .filter(|&(_, &c)| c)
            .fold(0u128, |acc, (&bps, _)| {
                let b = u128::from(bps);
                let share = total_estate.bits().checked_mul(b).map_or_else(
                    || {
                        (total_estate.bits() / denom) * b
                            + ((total_estate.bits() % denom) * b) / denom
                    },
                    |p| p / denom,
                );
                acc.saturating_add(share)
            });
        let remaining = xcr_primitives::Amount::from_bits(
            total_estate.bits().saturating_sub(already_paid_bits),
        );
        let split = self.survivor_split(remaining)?;
        self.cascaded = true;
        if remaining.is_zero() {
            return Some(Vec::new());
        }
        Some(
            split
                .into_iter()
                .enumerate()
                .filter(|(i, _)| self.claimed[*i])
                .collect(),
        )
    }
}

/// An estate escrow as a log record stores it, after the deceased owner's address. Refused
/// unless it names at least one heir, the shares add up to the whole and the window is not
/// zero.
pub struct EstateEscrow;
impl Codec<CascadingEstateEscrow> for EstateEscrow {
    fn put(&self, value: &CascadingEstateEscrow, out: &mut Vec<u8>) {
        U64.put(&value.finalized_epoch, out);
        U64.put(&value.claim_window_epochs, out);
        Flag01.put(&value.cascaded, out);
        // Each heir: share, whether they claimed, and the estate bits paid into their output.
        Counted8(MAX_LEGACY_RECIPIENTS, (U16, Flag01, U128)).put(&heirs(value), out);
    }
    fn try_put(&self, value: &CascadingEstateEscrow, out: &mut Vec<u8>) -> Result<(), WireError> {
        let entries = heirs(value);
        if entries.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let shares: u32 = entries.iter().map(|h| u32::from(h.0)).sum();
        if value.claim_window_epochs == 0
            || value.shares_bps.len() != value.claimed.len()
            || value.shares_bps.len() != value.stealth_paid_bits.len()
            || shares != u32::from(LEGACY_BPS_TOTAL)
        {
            return Err(WireError::InvalidDiscriminant(0));
        }
        let start = out.len();
        let res = (|| {
            U64.try_put(&value.finalized_epoch, out)?;
            U64.try_put(&value.claim_window_epochs, out)?;
            Flag01.try_put(&value.cascaded, out)?;
            Counted8(MAX_LEGACY_RECIPIENTS, (U16, Flag01, U128)).try_put(&entries, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start);
        }
        res
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<CascadingEstateEscrow> {
        let finalized_epoch = U64.take(bytes, pos)?;
        let claim_window_epochs = U64.take(bytes, pos)?;
        let cascaded = Flag01.take(bytes, pos)?;
        let heirs: Vec<(u16, bool, u128)> =
            Counted8(MAX_LEGACY_RECIPIENTS, (U16, Flag01, U128)).take(bytes, pos)?;
        let mut escrow = CascadingEstateEscrow::new(
            finalized_epoch,
            claim_window_epochs,
            heirs.iter().map(|h| h.0).collect(),
        )?;
        escrow.claimed = heirs.iter().map(|h| h.1).collect();
        escrow.stealth_paid_bits = heirs.iter().map(|h| h.2).collect();
        escrow.cascaded = cascaded;
        Some(escrow)
    }
    fn len(&self, value: &CascadingEstateEscrow) -> usize {
        8 + 8 + 1 + 1 + value.shares_bps.len() * 19
    }
    fn sample(&self, s: &mut Sampler) -> CascadingEstateEscrow {
        let heirs: Vec<(u16, bool, u128)> =
            Counted8(MAX_LEGACY_RECIPIENTS, (U16, Flag01, U128)).sample(s);
        let count = heirs.len().max(1);
        let mut shares = vec![LEGACY_BPS_TOTAL / count as u16; count];
        shares[0] += LEGACY_BPS_TOTAL % count as u16;
        #[allow(clippy::expect_used)]
        // INVARIANT: sample shares sum to LEGACY_BPS_TOTAL and claim_window >= 1.
        let mut escrow = CascadingEstateEscrow::new(U64.sample(s), U64.sample(s).max(1), shares)
            .expect("sampled shares add up");
        for (i, h) in heirs.iter().enumerate() {
            escrow.claimed[i] = h.1;
            escrow.stealth_paid_bits[i] = h.2;
        }
        escrow.cascaded = Flag01.sample(s);
        escrow
    }
}

fn heirs(e: &CascadingEstateEscrow) -> Vec<(u16, bool, u128)> {
    e.shares_bps
        .iter()
        .zip(&e.claimed)
        .zip(&e.stealth_paid_bits)
        .map(|((&b, &c), &p)| (b, c, p))
        .collect()
}

/// Computes the canonical state-tree leaf digest for `(owner, escrow)`.
pub fn estate_escrow_leaf_hash(owner: &Address, escrow: &CascadingEstateEscrow) -> Hash32 {
    let mut encoded = Vec::with_capacity(32 + EstateEscrow.len(escrow));
    Addr.put(owner, &mut encoded);
    EstateEscrow.put(escrow, &mut encoded);
    domain_hash("XCR.STATE.ESTATE_ESCROW.V1", &[&encoded])
}

impl LedgerState {
    /// Applies an estate escrow update in memory, keeping the state tree and due index in step.
    pub(crate) fn apply_estate_escrow_mem(
        &mut self,
        owner: Address,
        escrow: CascadingEstateEscrow,
        update_tree: bool,
    ) {
        let new_leaf = update_tree.then(|| estate_escrow_leaf_hash(&owner, &escrow));
        let old = self.estate_escrows.insert(owner, escrow);
        let new_ref = self.estate_escrows.get(&owner).cloned();
        self.adjust_estate_escrow_due_index(owner, old.as_ref(), new_ref.as_ref());
        if self.finalized_legacy_owners.contains(&owner) {
            self.refresh_finalized_legacy_indices(owner);
        }
        if update_tree {
            let old_leaf = old.as_ref().map(|o| estate_escrow_leaf_hash(&owner, o));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    pub fn add_estate_escrow_leaves(&self, tree: &mut RadixMerkleSet) {
        for (owner, escrow) in &self.estate_escrows {
            let _ = tree.try_insert(estate_escrow_leaf_hash(owner, escrow));
        }
    }

    pub fn push_estate_escrow_snapshot(&self, out: &mut Vec<WalRecord>) {
        for (&owner, escrow) in &self.estate_escrows {
            out.push(WalRecord::UpsertEstateEscrow {
                owner,
                escrow: escrow.clone(),
            });
        }
    }
}
