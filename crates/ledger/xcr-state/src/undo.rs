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

//! `O(k)` undo-log staging and atomic rollback for [`LedgerState`] (`WAL Audit C-1`).
//!
//! Replaces deep `O(|State|)` [`LedgerState::clone`] backups during dry runs, batch pre-validation,
//! and atomic multi-record execution with a lightweight undo log that records only the touched
//! pre-image entries and invertible [`crate::RadixMerkleSet`] leaf operations, restoring the exact
//! state and `state_merkle_root()` bit-for-bit in `O(k log N)` on rollback.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Deref;

use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_contracts::key_rotation::KeyRecord;
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_primitives::{Address, Amount, EpochId, Hash32, VaultState};

use crate::account_spending::SealClock;
use crate::archival::{ArchiveRecord, ArchivedAccountStub, ArchivedBatchRoot, RetiredEraRecord};
use crate::cancellable_sends::StoredCancellableSend;
use crate::cosigner_cancel::StoredCopilot;
use crate::family::{StoredLimitedKeyLimits, StoredLimitedKeySpend};
use crate::guardian::StoredGuardianKey;
use crate::inheritance::{CascadingEstateEscrow, StoredLegacyState};
use crate::ledger_apply::{MAX_ACTIVE_PRICE_FEEDS, MAX_REPORTERS_PER_FEED};
use crate::ledger_state::LedgerState;
use crate::milestone_pledges::StoredMilestonePledge;
use crate::offline_allowances::StoredOfflineAllowance;
use crate::radix_merkle::RadixUndoOp;
use crate::records::{
    BackupNoteFrontier384, HolderProposalSnapshot, HolderTallyState, PoolSunsetState,
    PqPoolFastState, SignalTallyState, StoredAccount, StoredDeed, StoredDepositFilter, StoredDrop,
    StoredEndorsement, StoredGroupPledge, StoredHeldPayment, StoredHtlc, StoredLaneFeeMarket,
    StoredLiquidityPool, StoredOnchainHandle, StoredOrder, StoredPayChannel, StoredPoll,
    StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::recurring_mandates::StoredRecurringMandate;
use crate::release_handover::ReleaseHandoverState;
use crate::state_leaves::{fast_nullifier_key, htlc_opened_marker, pq_nullifier_key};
use crate::store::MAX_CACHED_KEY_BUNDLES;
use crate::trade_keys::StoredTradeKey;
use crate::wal_record::WalRecord;

type PqPoolRootsBackup = (BTreeSet<Hash32>, VecDeque<Hash32>, BTreeSet<Hash32>);

enum UndoOp {
    Account(Address, Option<StoredAccount>),
    KeyBundle(Address, Option<Box<HybridKeyBundle>>, Option<u64>),
    StealthUtxo(Address, Option<Amount>),
    MinerBalance(Address, Option<Amount>),
    Vault(Address, Option<VaultState>),
    Htlc(Hash32, Option<StoredHtlc>),
    SwapOffer(Hash32, Option<AtomicSwapOffer>),
    PayChannel(Hash32, Option<StoredPayChannel>),
    ScriptVault(Hash32, Option<StoredScriptVault>),
    SessionState(Hash32, Option<StoredSessionState>),
    Token(Hash32, Option<StoredToken>),
    AssetBalance((Address, Hash32), Option<u64>),
    GroupPledge(Hash32, Option<StoredGroupPledge>),
    BookOrder(Hash32, Option<StoredOrder>),
    Handle(String, Option<StoredOnchainHandle>),
    LaneNonce((Address, u32), Option<u64>),
    Deed(Hash32, Option<StoredDeed>),
    Endorsement(Hash32, Option<StoredEndorsement>),
    Poll(Hash32, Option<StoredPoll>),
    PollDelegation(Address, Option<Address>),
    DepositFilter(Address, Option<StoredDepositFilter>),
    LiquidityPool(Hash32, Option<StoredLiquidityPool>),
    AmmLpShares((Address, Hash32), Option<u128>),
    PriceFeedWhole(String, Option<BTreeMap<Address, (u64, u64)>>),
    PriceFeedReporter(String, Address, Option<(u64, u64)>),
    FreeTransfer((Address, u64), Option<u8>),
    HeldPayment(Hash32, Option<StoredHeldPayment>),
    DropEntry(Hash32, Option<StoredDrop>),
    OfflineAllowance(Hash32, Option<StoredOfflineAllowance>),
    CancellableSend(Hash32, Option<StoredCancellableSend>),
    MilestonePledge(Hash32, Option<StoredMilestonePledge>),
    RecurringMandate(Hash32, Option<StoredRecurringMandate>),
    CancelCopilot(Address, Option<StoredCopilot>),
    LegacyState(Address, Option<StoredLegacyState>, bool),
    KeyRecord(Address, Option<KeyRecord>),
    EstateEscrow(Address, Option<CascadingEstateEscrow>),
    ArchivedStub(Address, Option<ArchivedAccountStub>),
    ArchiveRoot(Hash32, Option<u32>),
    ArchivedBatchRoot(Hash32, Option<ArchivedBatchRoot>),
    Extension(Hash32, Option<ExtensionRegistryEntry>),
    ExtensionLocked((Hash32, Hash32), Option<Amount>),
    RoleProxy((Address, Address), Option<(PublicKey, u8, Hash32)>),
    TradeKey((Address, Address), Option<StoredTradeKey>),
    GuardianKey(Address, Option<StoredGuardianKey>),
    LimitedKeyLimits(Hash32, Option<StoredLimitedKeyLimits>),
    LimitedKeySpends(Hash32, Option<VecDeque<StoredLimitedKeySpend>>),
    RetiredEraArchive(u32, Option<RetiredEraRecord>),
    PqPoolEraRetiredAt(u32, Option<u64>),
    PqPoolEraNullifier(u32, Hash32),
    PqPoolEraRawNullifier(u32, [u8; 32]),
    RestorePqPoolEraNullifiers(u32, Option<BTreeSet<Hash32>>),
    RestorePqPoolEraRawNullifiers(u32, Option<BTreeSet<[u8; 32]>>),
    RemovePqPoolRawNullifier([u8; 32]),
    InsertPqPoolRawNullifier([u8; 32]),
    RetiredEraNoteRoot(u32, Option<[u8; 32]>),
    RetiredEraNullifierRoot(u32, Option<[u8; 32]>),
    RetiredEraBackupRoot384(u32, Option<[u8; 48]>),
    RemoveRevivalNullifier([u8; 32]),
    StateBondLock(Hash32, Option<u128>),
    StateBondLockOwner(Hash32, Option<Address>),
    AgentQuotaPolicy((Address, Address), Option<AgentQuotaPolicy>),
    AgentQuotaSpend((Address, Address), Option<(EpochId, u128)>),
    HolderProposalSnapshot(u16, Option<HolderProposalSnapshot>),
    CrossShardLocked((u32, u32, Hash32), Option<u128>),
    RevivedAccountNonce(Address, Option<(EpochId, u64)>),
    RemoveNullifier(Hash32),
    InsertNullifier(Hash32),
    RemoveFinalizedTx(Hash32),
    InsertFinalizedTx(Hash32),
    RemoveFinalizedTxOrder(EpochId, Hash32),
    InsertFinalizedTxOrder(EpochId, Hash32),
}

/// Lightweight `O(k)` undo log capturing only the scalar header, touched pre-image entries, and
/// invertible [`crate::RadixMerkleSet`] operations mutated while staged on a [`LedgerState`].
pub struct LedgerUndoLog {
    // O(1) scalar header snapshot (zero collection clones).
    seal_clock: Option<SealClock>,
    accounts_total_bits: u128,
    stealth_utxos_total_bits: u128,
    miner_balances_total_bits: u128,
    locked_contracts_total_bits: u128,
    state_bonds_total_bits: u128,
    open_script_vaults_count: u64,
    max_order_seq: u64,
    latest_epoch: EpochId,
    settled_any: bool,
    circulating_supply: Amount,
    total_burned: Amount,
    pq_pool_balance: Amount,
    pq_pool_live_root: Option<Hash32>,
    pq_pool_total_notes: u64,
    pq_pool_active_era: u32,
    pq_pool_note_acc: Hash32,
    pq_pool_backup_root_384: [u8; 48],
    pq_pool_backup_tree_384_leaves_count: u64,
    pq_pool_sunset: Option<PoolSunsetState>,
    pq_pool_notes_window_start: u64,
    trailing_fee_ems_bits: u128,
    unreplenished_archived_bits: u128,
    work_per_credit_micros_ema: u128,
    last_epoch_verified_work: u128,
    last_epoch_distributed_bits: u128,
    forwarding_phi_bytes: Option<[u8; 44]>,
    last_epoch_difficulty_q8: u32,
    lane_fee_market: Option<StoredLaneFeeMarket>,
    root_only_min_post_archive_nonce: u64,
    root_only_archive_epoch_waterline: EpochId,
    dust_swept_bits: u128,
    dust_swept_dripped_bits: u128,
    next_archive_seq: u64,
    archived_total_bits: u128,
    compacted_legacy_root: Hash32,
    compacted_legacy_count: u64,
    last_epoch_state_diff_root: Hash32,
    account_index_next: u64,
    pq_pool_notes_len: usize,
    key_bundle_lru_tick: u64,

    // Touched pre-images in forward chronological order (replayed in reverse on rollback).
    ops: Vec<UndoOp>,
    tree_ops: Vec<RadixUndoOp>,
    added_epoch_mutated_keys: Vec<Hash32>,

    // Lazy bulk snapshots (allocated ONLY if a record actually mutates the corresponding field).
    epoch_mutated_keys_backup: Option<BTreeSet<Hash32>>,
    pq_pool_notes_backup: Option<Vec<Vec<u8>>>,
    pq_pool_frontier: Option<Vec<u8>>,
    pq_pool_clean_frontier: Option<Vec<u8>>,
    pq_pool_backup_frontier_384: Option<BackupNoteFrontier384>,
    pq_pool_roots_backup: Option<PqPoolRootsBackup>,
    pq_pool_fast: Option<PqPoolFastState>,
    signal_tally: Option<SignalTallyState>,
    holder_tally: Option<HolderTallyState>,
    release_handover: Option<ReleaseHandoverState>,
}

impl LedgerUndoLog {
    /// Captures the `O(1)` scalar baseline of `state` without cloning any collection.
    pub fn begin(state: &LedgerState) -> Self {
        Self {
            seal_clock: state.seal_clock,
            accounts_total_bits: state.accounts_total_bits,
            stealth_utxos_total_bits: state.stealth_utxos_total_bits,
            miner_balances_total_bits: state.miner_balances_total_bits,
            locked_contracts_total_bits: state.locked_contracts_total_bits,
            state_bonds_total_bits: state.state_bonds_total_bits,
            open_script_vaults_count: state.open_script_vaults_count,
            max_order_seq: state.max_order_seq,
            latest_epoch: state.latest_epoch,
            settled_any: state.settled_any,
            circulating_supply: state.circulating_supply,
            total_burned: state.total_burned,
            pq_pool_balance: state.pq_pool_balance,
            pq_pool_live_root: state.pq_pool_live_root,
            pq_pool_total_notes: state.pq_pool_total_notes,
            pq_pool_active_era: state.pq_pool_active_era,
            pq_pool_note_acc: state.pq_pool_note_acc,
            pq_pool_backup_root_384: state.pq_pool_backup_root_384,
            pq_pool_backup_tree_384_leaves_count: state.pq_pool_backup_tree_384_leaves_count,
            pq_pool_sunset: state.pq_pool_sunset,
            pq_pool_notes_window_start: state.pq_pool_notes_window_start,
            trailing_fee_ems_bits: state.trailing_fee_ems_bits,
            unreplenished_archived_bits: state.unreplenished_archived_bits,
            work_per_credit_micros_ema: state.work_per_credit_micros_ema,
            last_epoch_verified_work: state.last_epoch_verified_work,
            last_epoch_distributed_bits: state.last_epoch_distributed_bits,
            forwarding_phi_bytes: state.forwarding_phi_bytes,
            last_epoch_difficulty_q8: state.last_epoch_difficulty_q8,
            lane_fee_market: state.lane_fee_market,
            root_only_min_post_archive_nonce: state.root_only_min_post_archive_nonce,
            root_only_archive_epoch_waterline: state.root_only_archive_epoch_waterline,
            dust_swept_bits: state.dust_swept_bits,
            dust_swept_dripped_bits: state.dust_swept_dripped_bits,
            next_archive_seq: state.next_archive_seq,
            archived_total_bits: state.archived_total_bits,
            compacted_legacy_root: state.compacted_legacy_root,
            compacted_legacy_count: state.compacted_legacy_count,
            last_epoch_state_diff_root: state.last_epoch_state_diff_root,
            account_index_next: state.account_index.next_index,
            pq_pool_notes_len: state.pq_pool_notes.len(),
            key_bundle_lru_tick: state.key_bundle_lru.current_tick(),
            ops: Vec::new(),
            tree_ops: Vec::new(),
            added_epoch_mutated_keys: Vec::new(),
            epoch_mutated_keys_backup: None,
            pq_pool_notes_backup: None,
            pq_pool_frontier: None,
            pq_pool_clean_frontier: None,
            pq_pool_backup_frontier_384: None,
            pq_pool_roots_backup: None,
            pq_pool_fast: None,
            signal_tally: None,
            holder_tally: None,
            release_handover: None,
        }
    }

    /// Number of recorded undo entries (map pre-images, tree ops, epoch diff keys, and lazy
    /// bulk saves).
    #[inline]
    pub fn entry_count(&self) -> usize {
        self.ops.len()
            + self.tree_ops.len()
            + self.added_epoch_mutated_keys.len()
            + usize::from(self.epoch_mutated_keys_backup.is_some())
            + usize::from(self.pq_pool_notes_backup.is_some())
            + usize::from(self.pq_pool_frontier.is_some())
            + usize::from(self.pq_pool_clean_frontier.is_some())
            + usize::from(self.pq_pool_backup_frontier_384.is_some())
            + usize::from(self.pq_pool_roots_backup.is_some())
            + usize::from(self.pq_pool_fast.is_some())
            + usize::from(self.signal_tally.is_some())
            + usize::from(self.holder_tally.is_some())
            + usize::from(self.release_handover.is_some())
    }

    /// Returns `true` when no state mutations have been recorded.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entry_count() == 0
    }

    /// Commits all staged mutations by discarding this undo log in `O(1)`.
    #[inline]
    pub fn commit(self) {}

    /// Records the touched pre-images of `record`, then applies `record` via
    /// [`LedgerState::apply_in_memory`].
    pub fn apply_in_memory(
        &mut self,
        state: &mut LedgerState,
        record: WalRecord,
        update_acc: bool,
    ) {
        let _ = self.apply_in_memory_checked(state, record, update_acc);
    }

    /// Records the touched pre-images of `record`, then applies `record` via
    /// [`LedgerState::apply_in_memory_checked`], returning `false` when `record` was refused
    /// (`B-10`).
    #[must_use]
    pub fn apply_in_memory_checked(
        &mut self,
        state: &mut LedgerState,
        record: WalRecord,
        update_acc: bool,
    ) -> bool {
        self.record_preimages(state, &record, false);
        let prev_undo = update_acc.then(|| state.state_tree.set_undo_recording(true));
        let applied =
            state.apply_in_memory_tracking(record, update_acc, &mut self.added_epoch_mutated_keys);
        if let Some(prev) = prev_undo {
            state.state_tree.set_undo_recording(prev);
            self.tree_ops.extend(state.state_tree.drain_undo_ops());
        }
        applied
    }

    /// Records the touched pre-images of `record`, then applies `record` via
    /// [`LedgerState::apply_snapshot_record`].
    pub fn apply_snapshot_record(
        &mut self,
        state: &mut LedgerState,
        record: WalRecord,
        update_acc: bool,
    ) -> bool {
        self.record_preimages(state, &record, true);
        let prev_undo = update_acc.then(|| state.state_tree.set_undo_recording(true));
        let applied = state.apply_snapshot_record_tracking(
            record,
            update_acc,
            &mut self.added_epoch_mutated_keys,
        );
        if let Some(prev) = prev_undo {
            state.state_tree.set_undo_recording(prev);
            self.tree_ops.extend(state.state_tree.drain_undo_ops());
        }
        applied
    }

    /// Restores `state` (including `state_tree`, `state_merkle_root()`, `open_order_index`,
    /// `account_index`, `key_bundle_lru`, `epoch_mutated_keys`, nullifiers, finalized tx sets,
    /// contracts, and scalars) bit-for-bit to its pre-staging snapshot in `O(k log N)`.
    pub fn rollback(self, state: &mut LedgerState) {
        // 1. Revert `state_tree` leaf operations in reverse with recording disabled.
        let prev_rec = state.state_tree.set_mutation_recording(false);
        let prev_undo = state.state_tree.set_undo_recording(false);
        for op in self.tree_ops.into_iter().rev() {
            match op {
                RadixUndoOp::Inserted(key) => {
                    state.state_tree.remove(&key);
                }
                RadixUndoOp::Removed(key) => {
                    let _ = state.state_tree.try_insert(key);
                }
            }
        }
        state.state_tree.set_undo_recording(prev_undo);
        state.state_tree.set_mutation_recording(prev_rec);

        // 2. Revert `epoch_mutated_keys`.
        if let Some(backup) = self.epoch_mutated_keys_backup {
            state.epoch_mutated_keys = backup;
        } else {
            for key in self.added_epoch_mutated_keys {
                state.epoch_mutated_keys.remove(&key);
            }
        }

        // 3. Revert all touched collection entries in reverse chronological order.
        for op in self.ops.into_iter().rev() {
            match op {
                UndoOp::Account(addr, prev) => {
                    let cur_info = state
                        .accounts
                        .get(&addr)
                        .map(|sp| (sp.state.balance, sp.state.last_touched_epoch));
                    let prev_info = prev
                        .as_ref()
                        .map(|sp| (sp.state.balance, sp.state.last_touched_epoch));
                    match prev {
                        Some(v) => {
                            state.accounts.insert(addr, v);
                        }
                        None => {
                            state.accounts.remove(&addr);
                        }
                    }
                    state.update_dormancy_index(addr, cur_info, prev_info);
                    if !state.finalized_legacy_owners.is_empty()
                        && state.finalized_legacy_owners.contains(&addr)
                    {
                        state.refresh_finalized_legacy_indices(addr);
                    }
                }
                UndoOp::KeyBundle(addr, prev_bundle, prev_tick) => {
                    match prev_bundle {
                        Some(b) => {
                            state.key_bundles.insert(addr, *b);
                        }
                        None => {
                            state.key_bundles.remove(&addr);
                        }
                    }
                    state.key_bundle_lru.restore_entry(addr, prev_tick);
                }
                UndoOp::StealthUtxo(addr, prev) => match prev {
                    Some(v) => {
                        state.stealth_utxos.insert(addr, v);
                    }
                    None => {
                        state.stealth_utxos.remove(&addr);
                    }
                },
                UndoOp::MinerBalance(addr, prev) => match prev {
                    Some(v) => {
                        state.miner_balances.insert(addr, v);
                    }
                    None => {
                        state.miner_balances.remove(&addr);
                    }
                },
                UndoOp::Vault(owner, prev) => {
                    let cur = match prev {
                        Some(v) => state.vaults.insert(owner, v),
                        None => state.vaults.remove(&owner),
                    };
                    let restored = state.vaults.get(&owner).cloned();
                    state.adjust_vault_pending_index(owner, cur.as_ref(), restored.as_ref());
                    if !state.finalized_legacy_owners.is_empty()
                        && state.finalized_legacy_owners.contains(&owner)
                    {
                        state.refresh_finalized_legacy_indices(owner);
                    }
                }
                UndoOp::Htlc(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.htlcs.insert(id, v),
                        None => state.htlcs.remove(&id),
                    };
                    let restored = state.htlcs.get(&id).cloned();
                    state.adjust_htlc_indices(cur.as_ref(), restored.as_ref());
                }
                UndoOp::SwapOffer(id, prev) => {
                    let new_maker = prev.as_ref().map(|v| v.maker_address);
                    let cur = match prev {
                        Some(v) => state.swap_offers.insert(id, v),
                        None => state.swap_offers.remove(&id),
                    };
                    state.adjust_swap_offer_protection(cur.as_ref(), new_maker);
                }
                UndoOp::PayChannel(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.pay_channels.insert(id, v),
                        None => state.pay_channels.remove(&id),
                    };
                    let restored = state.pay_channels.get(&id).cloned();
                    state.adjust_pay_channel_indices(cur.as_ref(), restored.as_ref());
                }
                UndoOp::ScriptVault(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.script_vaults.insert(id, v),
                        None => state.script_vaults.remove(&id),
                    };
                    let restored = state.script_vaults.get(&id).cloned();
                    state.adjust_script_vault_protection(cur.as_ref(), restored.as_ref());
                }
                UndoOp::SessionState(id, prev) => match prev {
                    Some(v) => {
                        state.session_states.insert(id, v);
                    }
                    None => {
                        state.session_states.remove(&id);
                    }
                },
                UndoOp::Token(id, prev) => {
                    let new_issuer = prev.as_ref().map(|v| v.issuer);
                    let cur = match prev {
                        Some(v) => state.tokens.insert(id, v),
                        None => state.tokens.remove(&id),
                    };
                    state.adjust_token_protection(cur.as_ref(), new_issuer);
                }
                UndoOp::AssetBalance(key, prev) => {
                    let cur = match prev {
                        Some(v) => state.asset_balances.insert(key, v),
                        None => state.asset_balances.remove(&key),
                    };
                    state.adjust_asset_balance_protection(key.0, cur, prev);
                }
                UndoOp::GroupPledge(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.group_pledges.insert(id, v),
                        None => state.group_pledges.remove(&id),
                    };
                    let restored = state.group_pledges.get(&id).cloned();
                    state.adjust_group_pledge_protection(cur.as_ref(), restored.as_ref());
                }
                UndoOp::BookOrder(id, prev) => {
                    let cur = state.book_orders.remove(&id);
                    if let Some(ref c) = cur
                        && !c.closed
                        && c.remaining_units > 0
                    {
                        state
                            .open_order_index
                            .remove(&LedgerState::order_index_key(c));
                    }
                    if let Some(p) = prev {
                        if !p.closed && p.remaining_units > 0 {
                            state
                                .open_order_index
                                .insert(LedgerState::order_index_key(&p), ());
                        }
                        state.book_orders.insert(id, p);
                    }
                    let restored = state.book_orders.get(&id).cloned();
                    state.adjust_book_order_indices(cur.as_ref(), restored.as_ref());
                }
                UndoOp::Handle(name, prev) => {
                    let cur = match prev {
                        Some(v) => state.handles.insert(name.clone(), v),
                        None => state.handles.remove(&name),
                    };
                    let restored = state.handles.get(&name).cloned();
                    state.adjust_handle_indices(cur.as_ref(), restored.as_ref());
                }
                UndoOp::LaneNonce(key, prev) => match prev {
                    Some(v) => {
                        state.lane_nonces.insert(key, v);
                    }
                    None => {
                        state.lane_nonces.remove(&key);
                    }
                },
                UndoOp::Deed(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.deeds.insert(id, v),
                        None => state.deeds.remove(&id),
                    };
                    let restored = state.deeds.get(&id).cloned();
                    state.adjust_deed_protection(cur.as_ref(), restored.as_ref());
                    state.adjust_deed_owner_index(
                        id,
                        cur.as_ref().map(|d| d.owner),
                        restored.as_ref().map(|d| d.owner),
                    );
                }
                UndoOp::Endorsement(id, prev) => match prev {
                    Some(v) => {
                        state.endorsements.insert(id, v);
                    }
                    None => {
                        state.endorsements.remove(&id);
                    }
                },
                UndoOp::Poll(id, prev) => match prev {
                    Some(v) => {
                        state.polls.insert(id, v);
                    }
                    None => {
                        state.polls.remove(&id);
                    }
                },
                UndoOp::PollDelegation(del, prev) => match prev {
                    Some(v) => {
                        state.poll_delegations.insert(del, v);
                    }
                    None => {
                        state.poll_delegations.remove(&del);
                    }
                },
                UndoOp::DepositFilter(owner, prev) => {
                    let cur = match prev {
                        Some(v) => state.deposit_filters.insert(owner, v),
                        None => state.deposit_filters.remove(&owner),
                    };
                    let restored = state.deposit_filters.get(&owner).cloned();
                    state.adjust_deposit_filter_protection(owner, cur.as_ref(), restored.as_ref());
                }
                UndoOp::LiquidityPool(id, prev) => match prev {
                    Some(v) => {
                        state.liquidity_pools.insert(id, v);
                    }
                    None => {
                        state.liquidity_pools.remove(&id);
                    }
                },
                UndoOp::AmmLpShares(key, prev) => {
                    let cur = match prev {
                        Some(v) => state.amm_lp_shares.insert(key, v),
                        None => state.amm_lp_shares.remove(&key),
                    };
                    state.adjust_amm_lp_protection(key.0, cur, prev);
                }
                UndoOp::PriceFeedWhole(feed, prev) => match prev {
                    Some(map) => {
                        state.price_feeds.insert(feed, map);
                    }
                    None => {
                        state.price_feeds.remove(&feed);
                    }
                },
                UndoOp::PriceFeedReporter(feed, rep, prev) => match prev {
                    Some(val) => {
                        state.price_feeds.entry(feed).or_default().insert(rep, val);
                    }
                    None => {
                        if let Some(reps) = state.price_feeds.get_mut(&feed) {
                            reps.remove(&rep);
                        }
                    }
                },
                UndoOp::FreeTransfer(key, prev) => {
                    let cur = match prev {
                        Some(v) => state.free_transfers_used_today.insert(key, v),
                        None => state.free_transfers_used_today.remove(&key),
                    };
                    state.adjust_free_transfer_index(key, cur.is_some(), prev.is_some());
                }
                UndoOp::HeldPayment(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.held_payments.insert(id, v),
                        None => state.held_payments.remove(&id),
                    };
                    let restored = state.held_payments.get(&id).cloned();
                    state.adjust_held_payment_protection(cur.as_ref(), restored.as_ref());
                }
                UndoOp::DropEntry(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.drops.insert(id, v),
                        None => state.drops.remove(&id),
                    };
                    let restored = state.drops.get(&id).cloned();
                    state.adjust_drop_protection(cur.as_ref(), restored.as_ref());
                }
                UndoOp::OfflineAllowance(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.offline_allowances.insert(id, v),
                        None => state.offline_allowances.remove(&id),
                    };
                    let restored = state.offline_allowances.get(&id).cloned();
                    state.adjust_offline_allowance_protection(cur.as_ref(), restored.as_ref());
                }
                UndoOp::CancellableSend(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.cancellable_sends.insert(id, v),
                        None => state.cancellable_sends.remove(&id),
                    };
                    let restored = state.cancellable_sends.get(&id).cloned();
                    state.adjust_cancellable_send_protection(cur.as_ref(), restored.as_ref());
                    state.adjust_cancellable_send_expiry_index(id, cur.as_ref(), restored.as_ref());
                }
                UndoOp::MilestonePledge(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.milestone_pledges.insert(id, v),
                        None => state.milestone_pledges.remove(&id),
                    };
                    let restored = state.milestone_pledges.get(&id).cloned();
                    state.adjust_milestone_pledge_protection(cur.as_ref(), restored.as_ref());
                    state.adjust_milestone_pledge_due_index(id, cur.as_ref(), restored.as_ref());
                }
                UndoOp::RecurringMandate(id, prev) => {
                    let cur = match prev {
                        Some(v) => state.recurring_mandates.insert(id, v),
                        None => state.recurring_mandates.remove(&id),
                    };
                    let restored = state.recurring_mandates.get(&id).cloned();
                    state.adjust_recurring_mandate_protection(cur.as_ref(), restored.as_ref());
                }
                UndoOp::CancelCopilot(owner, prev) => {
                    let cur = match prev {
                        Some(v) => state.cancel_copilots.insert(owner, v),
                        None => state.cancel_copilots.remove(&owner),
                    };
                    let restored = state.cancel_copilots.get(&owner).copied();
                    state.adjust_cancel_copilot_protection(owner, cur.as_ref(), restored.as_ref());
                }
                UndoOp::LegacyState(owner, prev, was_finalized) => {
                    let prev_fin_ep = prev.as_ref().and_then(|v| v.finalized_epoch);
                    let cur = match prev {
                        Some(v) => state.legacy_states.insert(owner, v),
                        None => state.legacy_states.remove(&owner),
                    };
                    let restored = state.legacy_states.get(&owner).cloned();
                    state.adjust_legacy_due_indices(owner, cur.as_ref(), restored.as_ref());
                    if was_finalized {
                        state.finalized_legacy_owners.insert(owner);
                        if let Some(ep) = prev_fin_ep {
                            state.finalized_legacies_by_owner.insert(
                                owner,
                                alloc::vec![crate::inheritance::finalized_legacy_id(&owner, ep)],
                            );
                        }
                    } else {
                        state.finalized_legacy_owners.remove(&owner);
                        state.finalized_legacies_by_owner.remove(&owner);
                    }
                    state.refresh_finalized_legacy_indices(owner);
                }
                UndoOp::KeyRecord(addr, prev) => {
                    let cur = match prev {
                        Some(v) => state.key_records.insert(addr, v),
                        None => state.key_records.remove(&addr),
                    };
                    state.adjust_active_pubkey_index(addr, cur.as_ref(), prev.as_ref());
                }
                UndoOp::EstateEscrow(owner, prev) => {
                    let cur = match prev {
                        Some(v) => state.estate_escrows.insert(owner, v),
                        None => state.estate_escrows.remove(&owner),
                    };
                    let restored = state.estate_escrows.get(&owner).cloned();
                    state.adjust_estate_escrow_due_index(owner, cur.as_ref(), restored.as_ref());
                    if !state.finalized_legacy_owners.is_empty()
                        && state.finalized_legacy_owners.contains(&owner)
                    {
                        state.refresh_finalized_legacy_indices(owner);
                    }
                }
                UndoOp::ArchivedStub(addr, prev) => match prev {
                    Some(v) => {
                        state.archived_stubs.insert(addr, v);
                    }
                    None => {
                        state.archived_stubs.remove(&addr);
                    }
                },
                UndoOp::ArchiveRoot(root, prev) => match prev {
                    Some(v) => {
                        state.archive_roots.insert(root, v);
                    }
                    None => {
                        state.archive_roots.remove(&root);
                    }
                },
                UndoOp::ArchivedBatchRoot(root, prev) => match prev {
                    Some(v) => {
                        state.archived_batch_roots.insert(root, v);
                    }
                    None => {
                        state.archived_batch_roots.remove(&root);
                    }
                },
                UndoOp::Extension(id, prev) => {
                    let new_owner = prev.as_ref().map(|v| v.owner);
                    let cur = match prev {
                        Some(v) => state.extensions.insert(id, v),
                        None => state.extensions.remove(&id),
                    };
                    state.adjust_extension_protection(cur.as_ref(), new_owner);
                }
                UndoOp::ExtensionLocked(key, prev) => match prev {
                    Some(v) => {
                        state.extension_locked.insert(key, v);
                    }
                    None => {
                        state.extension_locked.remove(&key);
                    }
                },
                UndoOp::RoleProxy(key, prev) => match prev {
                    Some(v) => {
                        state.role_proxies.insert(key, v);
                    }
                    None => {
                        state.role_proxies.remove(&key);
                    }
                },
                UndoOp::TradeKey(key, prev) => match prev {
                    Some(v) => {
                        state.trade_keys.insert(key, v);
                    }
                    None => {
                        state.trade_keys.remove(&key);
                    }
                },
                UndoOp::GuardianKey(owner, prev) => {
                    let cur = match prev {
                        Some(v) => state.guardian_keys.insert(owner, v),
                        None => state.guardian_keys.remove(&owner),
                    };
                    let restored = state.guardian_keys.get(&owner).copied();
                    state.adjust_guardian_key_protection(owner, cur.as_ref(), restored.as_ref());
                }
                UndoOp::LimitedKeyLimits(id, prev) => match prev {
                    Some(v) => {
                        state.limited_key_limits.insert(id, v);
                    }
                    None => {
                        state.limited_key_limits.remove(&id);
                    }
                },
                UndoOp::LimitedKeySpends(id, prev) => match prev {
                    Some(v) => {
                        state.limited_key_spends.insert(id, v);
                    }
                    None => {
                        state.limited_key_spends.remove(&id);
                    }
                },
                UndoOp::RetiredEraArchive(era, prev) => match prev {
                    Some(v) => {
                        state.retired_era_archives.insert(era, v);
                    }
                    None => {
                        state.retired_era_archives.remove(&era);
                    }
                },
                UndoOp::PqPoolEraRetiredAt(era, prev) => match prev {
                    Some(v) => {
                        state.pq_pool_era_retired_at.insert(era, v);
                    }
                    None => {
                        state.pq_pool_era_retired_at.remove(&era);
                    }
                },
                UndoOp::PqPoolEraNullifier(era, nf) => {
                    if let Some(set) = state.pq_pool_era_nullifiers.get_mut(&era) {
                        set.remove(&nf);
                        if set.is_empty() {
                            state.pq_pool_era_nullifiers.remove(&era);
                        }
                    }
                }
                UndoOp::PqPoolEraRawNullifier(era, raw_nf) => {
                    if let Some(set) = state.pq_pool_era_raw_nullifiers.get_mut(&era) {
                        set.remove(&raw_nf);
                        if set.is_empty() {
                            state.pq_pool_era_raw_nullifiers.remove(&era);
                        }
                    }
                }
                UndoOp::RestorePqPoolEraNullifiers(era, prev) => match prev {
                    Some(set) => {
                        state.pq_pool_era_nullifiers.insert(era, set);
                    }
                    None => {
                        state.pq_pool_era_nullifiers.remove(&era);
                    }
                },
                UndoOp::RestorePqPoolEraRawNullifiers(era, prev) => match prev {
                    Some(set) => {
                        state.pq_pool_era_raw_nullifiers.insert(era, set);
                    }
                    None => {
                        state.pq_pool_era_raw_nullifiers.remove(&era);
                    }
                },
                UndoOp::RemovePqPoolRawNullifier(raw_nf) => {
                    state.pq_pool_raw_nullifiers.remove(&raw_nf);
                }
                UndoOp::InsertPqPoolRawNullifier(raw_nf) => {
                    state.pq_pool_raw_nullifiers.insert(raw_nf);
                }
                UndoOp::RetiredEraNoteRoot(era, prev) => match prev {
                    Some(v) => {
                        state.retired_era_note_roots.insert(era, v);
                    }
                    None => {
                        state.retired_era_note_roots.remove(&era);
                    }
                },
                UndoOp::RetiredEraNullifierRoot(era, prev) => match prev {
                    Some(v) => {
                        state.retired_era_nullifier_roots.insert(era, v);
                    }
                    None => {
                        state.retired_era_nullifier_roots.remove(&era);
                    }
                },
                UndoOp::RetiredEraBackupRoot384(era, prev) => match prev {
                    Some(v) => {
                        state.retired_era_backup_roots_384.insert(era, v);
                    }
                    None => {
                        state.retired_era_backup_roots_384.remove(&era);
                    }
                },
                UndoOp::RemoveRevivalNullifier(nf) => {
                    state.revival_nullifiers.remove(&nf);
                }
                UndoOp::StateBondLock(obj_id, prev) => {
                    let old_active_owner = state
                        .state_bond_locks
                        .get(&obj_id)
                        .copied()
                        .filter(|&b| b > 0)
                        .and_then(|_| state.state_bond_lock_owners.get(&obj_id).copied());
                    match prev {
                        Some(v) => {
                            state.state_bond_locks.insert(obj_id, v);
                        }
                        None => {
                            state.state_bond_locks.remove(&obj_id);
                        }
                    }
                    let new_active_owner = prev
                        .filter(|&b| b > 0)
                        .and_then(|_| state.state_bond_lock_owners.get(&obj_id).copied());
                    state.adjust_state_bond_owner_protection(old_active_owner, new_active_owner);
                }
                UndoOp::StateBondLockOwner(obj_id, prev) => {
                    let is_locked = state.state_bond_locks.get(&obj_id).copied().unwrap_or(0) > 0;
                    let cur = match prev {
                        Some(v) => state.state_bond_lock_owners.insert(obj_id, v),
                        None => state.state_bond_lock_owners.remove(&obj_id),
                    };
                    LedgerState::adjust_obj_count(
                        &mut state.account_protection_indexed_objects,
                        cur.is_some(),
                        prev.is_some(),
                    );
                    let old_active = is_locked.then_some(cur).flatten();
                    let new_active = is_locked.then_some(prev).flatten();
                    state.adjust_state_bond_owner_protection(old_active, new_active);
                }
                UndoOp::AgentQuotaPolicy(key, prev) => {
                    let new_active = prev.as_ref().map(|p| !p.revoked_by_owner);
                    let cur = match prev {
                        Some(v) => state.agent_quota_policies.insert(key, v),
                        None => state.agent_quota_policies.remove(&key),
                    };
                    state.adjust_agent_quota_protection(key.0, cur.as_ref(), new_active);
                }
                UndoOp::AgentQuotaSpend(key, prev) => match prev {
                    Some(v) => {
                        state.agent_quota_epoch_spends.insert(key, v);
                    }
                    None => {
                        state.agent_quota_epoch_spends.remove(&key);
                    }
                },
                UndoOp::HolderProposalSnapshot(version, prev) => match prev {
                    Some(v) => {
                        state.holder_proposal_snapshots.insert(version, v);
                    }
                    None => {
                        state.holder_proposal_snapshots.remove(&version);
                    }
                },
                UndoOp::CrossShardLocked(key, prev) => match prev {
                    Some(v) => {
                        state.cross_shard_locked.insert(key, v);
                    }
                    None => {
                        state.cross_shard_locked.remove(&key);
                    }
                },
                UndoOp::RevivedAccountNonce(addr, prev) => match prev {
                    Some(v) => {
                        state.revived_account_nonces.insert(addr, v);
                    }
                    None => {
                        state.revived_account_nonces.remove(&addr);
                    }
                },
                UndoOp::RemoveNullifier(nf) => {
                    state.spent_nullifiers.remove(&nf);
                }
                UndoOp::InsertNullifier(nf) => {
                    state.spent_nullifiers.insert(nf);
                }
                UndoOp::RemoveFinalizedTx(tx_id) => {
                    state.finalized_txs.remove(&tx_id);
                }
                UndoOp::InsertFinalizedTx(tx_id) => {
                    state.finalized_txs.insert(tx_id);
                }
                UndoOp::RemoveFinalizedTxOrder(ep, tx_id) => {
                    state.finalized_tx_order.remove(&(ep, tx_id));
                }
                UndoOp::InsertFinalizedTxOrder(ep, tx_id) => {
                    state.finalized_tx_order.insert((ep, tx_id));
                }
            }
        }

        // 4. Unwind append-only account_index and pq_pool_notes in O(delta).
        while state.account_index.next_index > self.account_index_next {
            state.account_index.next_index -= 1;
            let idx = state.account_index.next_index;
            if let Some(addr) = state.account_index.index_to_addr.remove(&idx) {
                state.account_index.addr_to_index.remove(&addr);
            }
        }
        if let Some(notes_backup) = self.pq_pool_notes_backup {
            state.pq_pool_notes = notes_backup;
        } else {
            state.pq_pool_notes.truncate(self.pq_pool_notes_len);
        }
        state.key_bundle_lru.set_tick(self.key_bundle_lru_tick);

        // 5. Restore any lazily captured bulk structures.
        if let Some(frontier) = self.pq_pool_frontier {
            state.pq_pool_frontier = frontier;
        }
        if let Some(clean_frontier) = self.pq_pool_clean_frontier {
            state.pq_pool_clean_frontier = clean_frontier;
        }
        if let Some(backup_frontier) = self.pq_pool_backup_frontier_384 {
            state.pq_pool_backup_frontier_384 = backup_frontier;
        }
        if let Some((roots, recent, frozen)) = self.pq_pool_roots_backup {
            state.pq_pool_roots = roots;
            state.pq_pool_recent_roots = recent;
            state.pq_pool_frozen_era_roots = frozen;
        }
        if let Some(fast) = self.pq_pool_fast {
            state.pq_pool_fast = fast;
        }
        if let Some(tally) = self.signal_tally {
            state.signal_tally = tally;
        }
        if let Some(tally) = self.holder_tally {
            state.holder_tally = tally;
        }
        if let Some(handover) = self.release_handover {
            state.release_handover = handover;
        }

        // 6. Restore scalar header fields.
        state.seal_clock = self.seal_clock;
        state.accounts_total_bits = self.accounts_total_bits;
        state.stealth_utxos_total_bits = self.stealth_utxos_total_bits;
        state.miner_balances_total_bits = self.miner_balances_total_bits;
        state.locked_contracts_total_bits = self.locked_contracts_total_bits;
        state.state_bonds_total_bits = self.state_bonds_total_bits;
        state.open_script_vaults_count = self.open_script_vaults_count;
        state.max_order_seq = self.max_order_seq;
        state.latest_epoch = self.latest_epoch;
        state.settled_any = self.settled_any;
        state.circulating_supply = self.circulating_supply;
        state.total_burned = self.total_burned;
        state.pq_pool_balance = self.pq_pool_balance;
        state.pq_pool_live_root = self.pq_pool_live_root;
        state.pq_pool_total_notes = self.pq_pool_total_notes;
        state.pq_pool_active_era = self.pq_pool_active_era;
        state.pq_pool_note_acc = self.pq_pool_note_acc;
        state.pq_pool_backup_root_384 = self.pq_pool_backup_root_384;
        state.pq_pool_backup_tree_384_leaves_count = self.pq_pool_backup_tree_384_leaves_count;
        state.pq_pool_sunset = self.pq_pool_sunset;
        state.pq_pool_notes_window_start = self.pq_pool_notes_window_start;
        state.trailing_fee_ems_bits = self.trailing_fee_ems_bits;
        state.unreplenished_archived_bits = self.unreplenished_archived_bits;
        state.work_per_credit_micros_ema = self.work_per_credit_micros_ema;
        state.last_epoch_verified_work = self.last_epoch_verified_work;
        state.last_epoch_distributed_bits = self.last_epoch_distributed_bits;
        state.forwarding_phi_bytes = self.forwarding_phi_bytes;
        state.last_epoch_difficulty_q8 = self.last_epoch_difficulty_q8;
        state.lane_fee_market = self.lane_fee_market;
        state.root_only_min_post_archive_nonce = self.root_only_min_post_archive_nonce;
        state.root_only_archive_epoch_waterline = self.root_only_archive_epoch_waterline;
        state.dust_swept_bits = self.dust_swept_bits;
        state.dust_swept_dripped_bits = self.dust_swept_dripped_bits;
        state.next_archive_seq = self.next_archive_seq;
        state.archived_total_bits = self.archived_total_bits;
        state.compacted_legacy_root = self.compacted_legacy_root;
        state.compacted_legacy_count = self.compacted_legacy_count;
        state.last_epoch_state_diff_root = self.last_epoch_state_diff_root;
    }

    #[inline]
    fn save_account(&mut self, state: &LedgerState, addr: Address) {
        self.ops
            .push(UndoOp::Account(addr, state.accounts.get(&addr).cloned()));
    }

    #[inline]
    fn save_legacy(&mut self, state: &LedgerState, owner: Address) {
        self.ops.push(UndoOp::LegacyState(
            owner,
            state.legacy_states.get(&owner).cloned(),
            state.finalized_legacy_owners.contains(&owner),
        ));
    }

    fn save_account_updates(&mut self, state: &LedgerState, updates: &[(Address, Amount)]) {
        for &(addr, _) in updates {
            self.save_account(state, addr);
            // `charge_contract_debits` may advance `legacy_states` for debited accounts.
            if state.legacy_states.contains_key(&addr) {
                self.save_legacy(state, addr);
            }
        }
    }

    fn save_key_bundle(&mut self, state: &LedgerState, addr: Address) {
        self.ops.push(UndoOp::KeyBundle(
            addr,
            state.key_bundles.get(&addr).cloned().map(Box::new),
            state.key_bundle_lru.last_used_tick(&addr),
        ));
    }

    #[inline]
    fn save_nullifier(&mut self, state: &LedgerState, nf: Hash32) {
        if !state.spent_nullifiers.contains(&nf) {
            self.ops.push(UndoOp::RemoveNullifier(nf));
        }
    }

    #[inline]
    fn save_finalized_tx(&mut self, state: &LedgerState, tx_id: Hash32) {
        let epoch = state.seal_clock.map_or(state.latest_epoch, |c| c.epoch);
        self.save_recorded_finalized_tx(state, tx_id, epoch);
    }

    #[inline]
    fn save_recorded_finalized_tx(&mut self, state: &LedgerState, tx_id: Hash32, epoch: EpochId) {
        if !state.finalized_txs.contains(&tx_id) {
            self.ops.push(UndoOp::RemoveFinalizedTx(tx_id));
            if !state.finalized_tx_order.contains(&(epoch, tx_id)) {
                self.ops.push(UndoOp::RemoveFinalizedTxOrder(epoch, tx_id));
            }
        }
    }

    fn save_dex_and_asset_updates(
        &mut self,
        state: &LedgerState,
        order_updates: &[StoredOrder],
        asset_updates: &[(Address, Hash32, u64)],
    ) {
        for ord in order_updates {
            if ord.order_id == Hash32::ZERO
                && ord.closed
                && ord.remaining_units == 0
                && ord.escrowed_xcr.is_zero()
            {
                continue;
            }
            self.ops.push(UndoOp::BookOrder(
                ord.order_id,
                state.book_orders.get(&ord.order_id).cloned(),
            ));
        }
        for &(owner, aid, _) in asset_updates {
            self.ops.push(UndoOp::AssetBalance(
                (owner, aid),
                state.asset_balances.get(&(owner, aid)).copied(),
            ));
        }
    }

    fn save_pq_pool_roots_if_needed(&mut self, state: &LedgerState) {
        if self.pq_pool_roots_backup.is_none() {
            self.pq_pool_roots_backup = Some((
                state.pq_pool_roots.clone(),
                state.pq_pool_recent_roots.clone(),
                state.pq_pool_frozen_era_roots.clone(),
            ));
        }
    }

    fn record_preimages(&mut self, state: &LedgerState, record: &WalRecord, allow_snapshot: bool) {
        let active_epoch = state.seal_clock.map_or(state.latest_epoch, |c| c.epoch);

        // Exhaustive match over EVERY `WalRecord` variant (no `_ => {}` wildcard) so future WAL
        // additions cannot silently bypass undo capture.
        match record {
            WalRecord::OpenSeal { epoch, .. } => {
                if let Some(prev) = state.seal_clock
                    && *epoch > prev.epoch
                    && !state.epoch_mutated_keys.is_empty()
                    && self.epoch_mutated_keys_backup.is_none()
                {
                    self.epoch_mutated_keys_backup = Some(state.epoch_mutated_keys.clone());
                }
            }
            WalRecord::SetTrailingFeeEms { .. }
            | WalRecord::SetWorkRate { .. }
            | WalRecord::SetForwardingPhi { .. }
            | WalRecord::RecordPayoutRoot { .. }
            | WalRecord::RecordHolderTallyRoot { .. }
            | WalRecord::SetCompactedLegacies { .. }
            | WalRecord::SetEpochDifficulty { .. }
            | WalRecord::SetLaneFeeMarket { .. }
            | WalRecord::SetDustSweptDripped { .. }
            | WalRecord::SetPqPoolSunset { .. } => {
                // Pure scalar or commitment-only records (scalars are already captured in `begin`).
            }
            WalRecord::SetPqPoolBackupFrontier384 { .. } => {
                if self.pq_pool_backup_frontier_384.is_none() {
                    self.pq_pool_backup_frontier_384 =
                        Some(state.pq_pool_backup_frontier_384.clone());
                }
            }
            WalRecord::SetRevivedAccountNonces { entries } => {
                for &(addr, _, _) in entries {
                    self.ops.push(UndoOp::RevivedAccountNonce(
                        addr,
                        state.revived_account_nonces.get(&addr).copied(),
                    ));
                }
            }
            WalRecord::RestoreFinalizedTxOrder { entries } => {
                for &(epoch, tx_id) in entries {
                    if !state.finalized_txs.contains(&tx_id) {
                        self.ops.push(UndoOp::RemoveFinalizedTx(tx_id));
                    }
                    if !state.finalized_tx_order.contains(&(epoch, tx_id)) {
                        self.ops.push(UndoOp::RemoveFinalizedTxOrder(epoch, tx_id));
                    }
                }
            }
            WalRecord::RecordPqPoolEraNullifiers {
                era,
                keyed_nullifiers,
                raw_nullifiers,
            } => {
                if !state.retired_era_archives.contains_key(era) {
                    for raw in raw_nullifiers {
                        if !state
                            .pq_pool_era_raw_nullifiers
                            .get(era)
                            .is_some_and(|s| s.contains(&raw.0))
                        {
                            self.ops.push(UndoOp::PqPoolEraRawNullifier(*era, raw.0));
                        }
                        if !state.pq_pool_raw_nullifiers.contains(&raw.0) {
                            self.ops.push(UndoOp::RemovePqPoolRawNullifier(raw.0));
                        }
                        let keyed = pq_nullifier_key(&raw.0);
                        if !state
                            .pq_pool_era_nullifiers
                            .get(era)
                            .is_some_and(|s| s.contains(&keyed))
                        {
                            self.ops.push(UndoOp::PqPoolEraNullifier(*era, keyed));
                        }
                        self.save_nullifier(state, keyed);
                    }
                    for &nf in keyed_nullifiers {
                        if !state
                            .pq_pool_era_nullifiers
                            .get(era)
                            .is_some_and(|s| s.contains(&nf))
                        {
                            self.ops.push(UndoOp::PqPoolEraNullifier(*era, nf));
                        }
                        self.save_nullifier(state, nf);
                    }
                }
            }
            WalRecord::RecordSealCompute { .. } | WalRecord::RestoreReleaseHandover { .. } => {
                if self.release_handover.is_none() {
                    self.release_handover = Some(state.release_handover.clone());
                }
            }
            WalRecord::UpsertAccount { address, .. } => {
                self.save_account(state, *address);
            }
            WalRecord::PublishKeyBundle { address, .. } => {
                self.save_key_bundle(state, *address);
                let new_len =
                    state.key_bundles.len() + usize::from(!state.key_bundles.contains_key(address));
                let evict_count = new_len.saturating_sub(MAX_CACHED_KEY_BUNDLES);
                if evict_count > 0 {
                    let lru_victims = state
                        .key_bundle_lru
                        .oldest_addrs_excluding(evict_count, address);
                    for &victim in &lru_victims {
                        self.save_key_bundle(state, victim);
                    }
                    let remaining = evict_count.saturating_sub(lru_victims.len());
                    if remaining > 0 {
                        for &fallback in state
                            .key_bundles
                            .keys()
                            .filter(|&&k| k != *address && !lru_victims.contains(&k))
                            .take(remaining)
                        {
                            self.save_key_bundle(state, fallback);
                        }
                    }
                }
            }
            WalRecord::RecordFastFinality {
                tx_id,
                sender,
                recipient_stealth,
                stealth_amount,
                nullifier,
                epoch,
                ..
            } => {
                self.save_account(state, *sender);
                if !stealth_amount.is_zero() {
                    self.ops.push(UndoOp::StealthUtxo(
                        *recipient_stealth,
                        state.stealth_utxos.get(recipient_stealth).copied(),
                    ));
                }
                if let Some(nf) = nullifier {
                    let stored_nf = if *sender != Address::from_bytes([0u8; 32]) {
                        fast_nullifier_key(nf)
                    } else {
                        *nf
                    };
                    self.save_nullifier(state, stored_nf);
                }
                if state.legacy_states.contains_key(sender) {
                    self.save_legacy(state, *sender);
                }
                self.save_recorded_finalized_tx(state, *tx_id, *epoch);
            }
            WalRecord::RecordEpochSettlement {
                epoch,
                minted_emission,
                burned_fees,
                payouts,
                ..
            } => {
                for &(addr, _) in payouts {
                    self.ops.push(UndoOp::MinerBalance(
                        addr,
                        state.miner_balances.get(&addr).copied(),
                    ));
                }
                let is_payout_continuation = state.settled_any
                    && *epoch == state.latest_epoch
                    && minted_emission.is_zero()
                    && burned_fees.is_zero()
                    && !payouts.is_empty();
                if !is_payout_continuation {
                    // `S3-08`: Epoch seal promotes any pending `pq_pool_live_root` into
                    // `pq_pool_recent_roots`.
                    if state.pq_pool_live_root.is_some() {
                        self.save_pq_pool_roots_if_needed(state);
                    }
                    // `S3-11`: Epoch seal deterministically compacts settled finalized legacies
                    // (and their cascaded escrows) and prunes remaining cascaded estate escrows.
                    let legacy_victims = state.settled_legacy_compaction_candidates_for_seal(
                        *epoch,
                        crate::POST_SEAL_LEGACY_COMPACTION_BATCH,
                    );
                    let mut saved_escrow_owners = BTreeSet::new();
                    for &owner in &legacy_victims {
                        self.save_legacy(state, owner);
                        if let Some(escrow) = state.estate_escrows.get(&owner) {
                            self.ops
                                .push(UndoOp::EstateEscrow(owner, Some(escrow.clone())));
                            saved_escrow_owners.insert(owner);
                        }
                    }
                    let escrow_victims = state.cascaded_estate_escrow_prune_candidates(
                        crate::POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH,
                        &saved_escrow_owners,
                    );
                    for owner in escrow_victims {
                        if let Some(escrow) = state.estate_escrows.get(&owner) {
                            self.ops
                                .push(UndoOp::EstateEscrow(owner, Some(escrow.clone())));
                        }
                    }
                    // `DA-P3-3`: Deterministic daily pruning of superseded fast-payment tx IDs.
                    if epoch
                        .0
                        .saturating_add(1)
                        .is_multiple_of(crate::archival::DAILY_ARCHIVAL_INTERVAL)
                    {
                        let (ordered, fallback) = state.preview_prune_superseded_fast_tx_ids(
                            crate::archival::MAX_RECENT_FAST_TX_IDS,
                        );
                        for (ep, tx_id) in ordered {
                            self.ops.push(UndoOp::InsertFinalizedTxOrder(ep, tx_id));
                            self.ops.push(UndoOp::InsertFinalizedTx(tx_id));
                        }
                        for tx_id in fallback {
                            self.ops.push(UndoOp::InsertFinalizedTx(tx_id));
                        }
                        // `H-09`: Preview bounded inactive dust miner pruning so rollback restores
                        // any evicted `miner_balances` entries bit-for-bit.
                        for (addr, amt) in state.preview_prune_inactive_miner_balances(
                            LedgerState::MAX_HOT_MINER_BALANCES,
                            Amount::from_bits(crate::archival::DUST_ACCOUNT_THRESHOLD_BITS),
                            LedgerState::MAX_DAILY_MINER_PRUNE,
                        ) {
                            self.ops.push(UndoOp::MinerBalance(addr, Some(amt)));
                        }
                    }
                }
            }
            WalRecord::SetPqPoolFastState { .. } | WalRecord::AppendPqPoolFastFrozen { .. } => {
                if self.pq_pool_fast.is_none() {
                    self.pq_pool_fast = Some(state.pq_pool_fast.clone());
                }
            }
            WalRecord::SetSignalTally { .. } => {
                if self.signal_tally.is_none() {
                    self.signal_tally = Some(state.signal_tally.clone());
                }
            }
            WalRecord::SetHolderTally { .. } => {
                if self.holder_tally.is_none() {
                    self.holder_tally = Some(state.holder_tally.clone());
                }
            }
            WalRecord::RecordHolderSignal {
                version, nullifier, ..
            } => {
                if self.holder_tally.is_none() {
                    self.holder_tally = Some(state.holder_tally.clone());
                }
                self.save_nullifier(
                    state,
                    crate::state_leaves::holder_signal_nullifier_key(*version, nullifier),
                );
            }
            WalRecord::SetPqPoolLiveRoot { .. } => {
                self.save_pq_pool_roots_if_needed(state);
            }
            WalRecord::CompactSettledLegacy {
                owners,
                pruned_cascaded_escrows,
            } => {
                let mut saved_escrow_owners = BTreeSet::new();
                for &owner in owners {
                    self.save_legacy(state, owner);
                    if let Some(escrow) = state.estate_escrows.get(&owner) {
                        self.ops
                            .push(UndoOp::EstateEscrow(owner, Some(escrow.clone())));
                        saved_escrow_owners.insert(owner);
                    }
                }
                for &owner in pruned_cascaded_escrows {
                    if !saved_escrow_owners.contains(&owner)
                        && let Some(escrow) = state.estate_escrows.get(&owner)
                    {
                        self.ops
                            .push(UndoOp::EstateEscrow(owner, Some(escrow.clone())));
                        saved_escrow_owners.insert(owner);
                    }
                }
            }
            WalRecord::PruneFreeTransfersBeforeDay { min_keep_day } => {
                for (key, used) in state.free_transfers_before_day_capped(
                    *min_keep_day,
                    crate::MAX_FREE_TRANSFERS_PRUNE_PER_SEAL,
                ) {
                    self.ops.push(UndoOp::FreeTransfer(key, Some(used)));
                }
            }
            WalRecord::CompactRetiredEra { era } => {
                if !state.retired_era_archives.contains_key(era) {
                    if let Some(era_raw) = state.pq_pool_era_raw_nullifiers.get(era) {
                        self.ops.push(UndoOp::RestorePqPoolEraRawNullifiers(
                            *era,
                            Some(era_raw.clone()),
                        ));
                        for &raw_nf in era_raw {
                            if state.pq_pool_raw_nullifiers.contains(&raw_nf) {
                                self.ops.push(UndoOp::InsertPqPoolRawNullifier(raw_nf));
                            }
                        }
                    }
                    if let Some(era_nfs) = state.pq_pool_era_nullifiers.get(era) {
                        self.ops.push(UndoOp::RestorePqPoolEraNullifiers(
                            *era,
                            Some(era_nfs.clone()),
                        ));
                        for &nf in era_nfs {
                            if state.spent_nullifiers.contains(&nf) {
                                self.ops.push(UndoOp::InsertNullifier(nf));
                            }
                        }
                    }
                    self.save_pq_pool_roots_if_needed(state);
                    if self.pq_pool_clean_frontier.is_none() {
                        self.pq_pool_clean_frontier = Some(state.pq_pool_clean_frontier.clone());
                    }
                    self.ops.push(UndoOp::RetiredEraArchive(
                        *era,
                        state.retired_era_archives.get(era).copied(),
                    ));
                    self.ops.push(UndoOp::RetiredEraNoteRoot(
                        *era,
                        state.retired_era_note_roots.get(era).copied(),
                    ));
                    self.ops.push(UndoOp::RetiredEraNullifierRoot(
                        *era,
                        state.retired_era_nullifier_roots.get(era).copied(),
                    ));
                    self.ops.push(UndoOp::PqPoolEraRetiredAt(
                        *era,
                        state.pq_pool_era_retired_at.get(era).copied(),
                    ));
                }
            }
            WalRecord::SetPqPoolCleanFrontier { .. } => {
                if self.pq_pool_clean_frontier.is_none() {
                    self.pq_pool_clean_frontier = Some(state.pq_pool_clean_frontier.clone());
                }
            }
            WalRecord::UpsertVault { owner, .. } => {
                self.ops
                    .push(UndoOp::Vault(*owner, state.vaults.get(owner).cloned()));
            }
            WalRecord::UpsertVaultState {
                tx_id,
                owner,
                account_updates,
                ..
            } => {
                self.ops
                    .push(UndoOp::Vault(*owner, state.vaults.get(owner).cloned()));
                self.save_account_updates(state, account_updates);
                if let Some(id) = tx_id {
                    self.save_nullifier(state, *id);
                    self.save_finalized_tx(state, *id);
                }
            }
            WalRecord::KeepStealthRemainder {
                one_time_address, ..
            } => {
                self.ops.push(UndoOp::StealthUtxo(
                    *one_time_address,
                    state.stealth_utxos.get(one_time_address).copied(),
                ));
            }
            WalRecord::ClaimStealthUtxo {
                tx_id,
                one_time_address,
                claimant_account,
                claim_nullifier,
                ..
            } => {
                self.ops.push(UndoOp::StealthUtxo(
                    *one_time_address,
                    state.stealth_utxos.get(one_time_address).copied(),
                ));
                self.save_account(state, *claimant_account);
                self.save_nullifier(state, *claim_nullifier);
                if state.legacy_states.contains_key(claimant_account) {
                    self.save_legacy(state, *claimant_account);
                }
                self.save_recorded_finalized_tx(state, *tx_id, active_epoch);
            }
            WalRecord::UpsertHtlc {
                htlc,
                account_updates,
                ..
            } => {
                let eid = htlc.escrow_id;
                self.ops
                    .push(UndoOp::Htlc(eid, state.htlcs.get(&eid).cloned()));
                self.save_nullifier(state, htlc_opened_marker(eid.as_bytes()));
                self.save_account_updates(state, account_updates);
                self.save_recorded_finalized_tx(state, eid, active_epoch);
            }
            WalRecord::UpsertPayChan {
                channel,
                account_updates,
                ..
            } => {
                let cid = channel.channel_id;
                self.ops.push(UndoOp::PayChannel(
                    cid,
                    state.pay_channels.get(&cid).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                if channel.closed {
                    self.save_nullifier(state, cid);
                }
                self.save_recorded_finalized_tx(state, cid, active_epoch);
            }
            WalRecord::SettleCheck {
                check_id,
                account_updates,
                auto_onboard_account,
                ..
            } => {
                if let Some((addr, _, _)) = auto_onboard_account {
                    self.save_account(state, *addr);
                }
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *check_id);
                self.save_finalized_tx(state, *check_id);
            }
            WalRecord::UpsertScriptVault {
                vault,
                account_updates,
                ..
            } => {
                let vid = vault.vault_id;
                self.ops.push(UndoOp::ScriptVault(
                    vid,
                    state.script_vaults.get(&vid).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_finalized_tx(state, vid);
            }
            WalRecord::UpsertSessionState {
                tx_id,
                state: sess,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::SessionState(
                    sess.session_id,
                    state.session_states.get(&sess.session_id).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertToken {
                tx_id,
                asset,
                balance_updates,
                account_updates,
                ..
            } => {
                if let Some(tok) = asset {
                    self.ops.push(UndoOp::Token(
                        tok.asset_id,
                        state.tokens.get(&tok.asset_id).cloned(),
                    ));
                }
                for &(owner, aid, _) in balance_updates {
                    self.ops.push(UndoOp::AssetBalance(
                        (owner, aid),
                        state.asset_balances.get(&(owner, aid)).copied(),
                    ));
                }
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertGroupPledge {
                tx_id,
                group_pledge,
                account_updates,
                ..
            } => {
                let cid = group_pledge.group_pledge_id;
                self.ops.push(UndoOp::GroupPledge(
                    cid,
                    state.group_pledges.get(&cid).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertOrderBook {
                tx_id,
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                self.save_dex_and_asset_updates(state, order_updates, asset_updates);
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertHandle {
                tx_id,
                handle,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::Handle(
                    handle.name.clone(),
                    state.handles.get(&handle.name).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::ReleaseHandle {
                tx_id,
                name,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::Handle(
                    name.clone(),
                    state.handles.get(name).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertLaneOrBundle {
                tx_id,
                lane_update,
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                if let Some((owner, lid, _)) = lane_update {
                    self.ops.push(UndoOp::LaneNonce(
                        (*owner, *lid),
                        state.lane_nonces.get(&(*owner, *lid)).copied(),
                    ));
                }
                self.save_dex_and_asset_updates(state, order_updates, asset_updates);
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertDeedOrEndorsement {
                tx_id,
                deed,
                endorsement,
                account_updates,
                ..
            } => {
                if let Some(d) = deed {
                    self.ops.push(UndoOp::Deed(
                        d.deed_id,
                        state.deeds.get(&d.deed_id).cloned(),
                    ));
                }
                if let Some(e) = endorsement {
                    self.ops.push(UndoOp::Endorsement(
                        e.endorsement_id,
                        state.endorsements.get(&e.endorsement_id).cloned(),
                    ));
                }
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertGovOrShield {
                tx_id,
                poll,
                delegate_update,
                shield,
                account_updates,
                ..
            } => {
                if let Some(p) = poll {
                    self.ops.push(UndoOp::Poll(
                        p.poll_id,
                        state.polls.get(&p.poll_id).cloned(),
                    ));
                }
                if let Some((del, _)) = delegate_update {
                    self.ops.push(UndoOp::PollDelegation(
                        *del,
                        state.poll_delegations.get(del).copied(),
                    ));
                }
                if let Some(sh) = shield {
                    self.ops.push(UndoOp::DepositFilter(
                        sh.owner,
                        state.deposit_filters.get(&sh.owner).cloned(),
                    ));
                }
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertLiquidityPool {
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertLiquidityPoolV2 {
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                if let Some(p) = pool {
                    self.ops.push(UndoOp::LiquidityPool(
                        p.asset_id,
                        state.liquidity_pools.get(&p.asset_id).cloned(),
                    ));
                }
                for &(owner, aid, _) in lp_updates {
                    self.ops.push(UndoOp::AmmLpShares(
                        (owner, aid),
                        state.amm_lp_shares.get(&(owner, aid)).copied(),
                    ));
                }
                self.save_dex_and_asset_updates(state, order_updates, asset_updates);
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id,
                oracle_report,
                free_slot,
                account_updates,
                ..
            } => {
                if let Some((feed, rep, _, ts)) = oracle_report {
                    if !state.price_feeds.contains_key(feed) {
                        if state.price_feeds.len() >= MAX_ACTIVE_PRICE_FEEDS
                            && let Some(stale_feed) = state.evictable_oracle_feed(*ts)
                        {
                            self.ops.push(UndoOp::PriceFeedWhole(
                                stale_feed.clone(),
                                state.price_feeds.get(&stale_feed).cloned(),
                            ));
                        }
                        self.ops.push(UndoOp::PriceFeedWhole(feed.clone(), None));
                    } else if let Some(reps) = state.price_feeds.get(feed) {
                        if !reps.contains_key(rep)
                            && reps.len() >= MAX_REPORTERS_PER_FEED
                            && let Some(victim) = state.evictable_oracle_reporter(feed, *ts)
                        {
                            self.ops.push(UndoOp::PriceFeedReporter(
                                feed.clone(),
                                victim,
                                reps.get(&victim).copied(),
                            ));
                        }
                        self.ops.push(UndoOp::PriceFeedReporter(
                            feed.clone(),
                            *rep,
                            reps.get(rep).copied(),
                        ));
                    }
                }
                if let Some((snd, day, _)) = free_slot {
                    self.ops.push(UndoOp::FreeTransfer(
                        (*snd, *day),
                        state.free_transfers_used_today.get(&(*snd, *day)).copied(),
                    ));
                }
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id,
                held_payment,
                drop_entry,
                auto_onboard_account,
                asset_supply_update,
                asset_updates,
                account_updates,
                ..
            } => {
                if let Some((addr, _, _)) = auto_onboard_account {
                    self.save_account(state, *addr);
                }
                if let Some(hp) = held_payment {
                    self.ops.push(UndoOp::HeldPayment(
                        hp.claim_id,
                        state.held_payments.get(&hp.claim_id).cloned(),
                    ));
                }
                if let Some(d) = drop_entry {
                    self.ops.push(UndoOp::DropEntry(
                        d.drop_id,
                        state.drops.get(&d.drop_id).cloned(),
                    ));
                }
                if let Some((aid, _)) = asset_supply_update {
                    self.ops
                        .push(UndoOp::Token(*aid, state.tokens.get(aid).cloned()));
                }
                self.save_dex_and_asset_updates(state, &[], asset_updates);
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertRestrictedKey {
                tx_id,
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                if let Some((owner, pk, _, _)) = proxy_bind {
                    let del = pk.to_address();
                    self.ops.push(UndoOp::TradeKey(
                        (*owner, del),
                        state.trade_keys.get(&(*owner, del)).cloned(),
                    ));
                    self.ops.push(UndoOp::RoleProxy(
                        (*owner, del),
                        state.role_proxies.get(&(*owner, del)).copied(),
                    ));
                }
                if let Some(p) = poll {
                    self.ops.push(UndoOp::Poll(
                        p.poll_id,
                        state.polls.get(&p.poll_id).cloned(),
                    ));
                }
                self.save_dex_and_asset_updates(state, order_updates, asset_updates);
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertTradeKey {
                tx_id,
                key,
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                let del = key.proxy_pubkey.to_address();
                self.ops.push(UndoOp::RoleProxy(
                    (key.owner, del),
                    state.role_proxies.get(&(key.owner, del)).copied(),
                ));
                self.ops.push(UndoOp::TradeKey(
                    (key.owner, del),
                    state.trade_keys.get(&(key.owner, del)).cloned(),
                ));
                self.save_dex_and_asset_updates(state, order_updates, asset_updates);
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                account_updates,
                ..
            } => {
                let post_era = if !notes.is_empty() {
                    if state.pq_pool_notes.len().saturating_add(notes.len())
                        > crate::MAX_HOT_POOL_NOTE_CIPHERTEXTS
                        && self.pq_pool_notes_backup.is_none()
                    {
                        self.pq_pool_notes_backup = Some(state.pq_pool_notes.clone());
                    }
                    if self.pq_pool_clean_frontier.is_none() {
                        self.pq_pool_clean_frontier = Some(state.pq_pool_clean_frontier.clone());
                    }
                    // `P-C07` / `S3-04`: Unconditionally capture `pq_pool_era_retired_at`,
                    // `retired_era_note_roots`, `retired_era_backup_roots_384`, and
                    // `pq_pool_backup_frontier_384` for every era that note appends may cross (`2^32`).
                    let post_total = state.pq_pool_total_notes.saturating_add(notes.len() as u64);
                    let post_era = LedgerState::active_pq_pool_era_for_total_notes(post_total);
                    if post_era > state.pq_pool_active_era
                        && self.pq_pool_backup_frontier_384.is_none()
                    {
                        self.pq_pool_backup_frontier_384 =
                            Some(state.pq_pool_backup_frontier_384.clone());
                    }
                    for era in state.pq_pool_active_era..post_era {
                        self.ops.push(UndoOp::PqPoolEraRetiredAt(
                            era,
                            state.pq_pool_era_retired_at.get(&era).copied(),
                        ));
                        self.ops.push(UndoOp::RetiredEraNoteRoot(
                            era,
                            state.retired_era_note_roots.get(&era).copied(),
                        ));
                        self.ops.push(UndoOp::RetiredEraBackupRoot384(
                            era,
                            state.retired_era_backup_roots_384.get(&era).copied(),
                        ));
                    }
                    post_era
                } else {
                    state.pq_pool_active_era
                };
                if (!frontier.is_empty() || post_era > state.pq_pool_active_era)
                    && self.pq_pool_frontier.is_none()
                {
                    self.pq_pool_frontier = Some(state.pq_pool_frontier.clone());
                }
                if !roots.is_empty() {
                    self.save_pq_pool_roots_if_needed(state);
                    if roots.len() > 1 {
                        let base_era = state.pq_pool_active_era;
                        for offset in 0..(roots.len() - 1) {
                            let era = base_era.saturating_add(offset as u32);
                            self.ops.push(UndoOp::PqPoolEraRetiredAt(
                                era,
                                state.pq_pool_era_retired_at.get(&era).copied(),
                            ));
                            self.ops.push(UndoOp::RetiredEraNoteRoot(
                                era,
                                state.retired_era_note_roots.get(&era).copied(),
                            ));
                        }
                    }
                }
                for &nf in nullifiers {
                    self.save_nullifier(state, nf);
                }
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_recorded_finalized_tx(state, *tx_id, active_epoch);
            }
            WalRecord::SnapshotPqPool {
                nullifiers,
                notes,
                roots,
                frontier,
                ..
            } => {
                if allow_snapshot {
                    if !notes.is_empty() {
                        if state.pq_pool_notes.len().saturating_add(notes.len())
                            > crate::MAX_HOT_POOL_NOTE_CIPHERTEXTS
                            && self.pq_pool_notes_backup.is_none()
                        {
                            self.pq_pool_notes_backup = Some(state.pq_pool_notes.clone());
                        }
                        if self.pq_pool_clean_frontier.is_none() {
                            self.pq_pool_clean_frontier =
                                Some(state.pq_pool_clean_frontier.clone());
                        }
                        // `HI-07` / `S3-04`: Mirror `UpsertPqPool`'s era-rollover capture of
                        // `pq_pool_backup_frontier_384` and `RetiredEraBackupRoot384` for every
                        // crossed era.
                        let post_total =
                            state.pq_pool_total_notes.saturating_add(notes.len() as u64);
                        let post_era = LedgerState::active_pq_pool_era_for_total_notes(post_total);
                        if post_era > state.pq_pool_active_era
                            && self.pq_pool_backup_frontier_384.is_none()
                        {
                            self.pq_pool_backup_frontier_384 =
                                Some(state.pq_pool_backup_frontier_384.clone());
                        }
                        for era in state.pq_pool_active_era..post_era {
                            self.ops.push(UndoOp::PqPoolEraRetiredAt(
                                era,
                                state.pq_pool_era_retired_at.get(&era).copied(),
                            ));
                            self.ops.push(UndoOp::RetiredEraBackupRoot384(
                                era,
                                state.retired_era_backup_roots_384.get(&era).copied(),
                            ));
                        }
                    }
                    if !frontier.is_empty() && self.pq_pool_frontier.is_none() {
                        self.pq_pool_frontier = Some(state.pq_pool_frontier.clone());
                    }
                    if !roots.is_empty() {
                        self.save_pq_pool_roots_if_needed(state);
                    }
                    for &nf in nullifiers {
                        self.save_nullifier(state, nf);
                    }
                }
            }
            WalRecord::RecordSpentNullifiers { nullifiers } => {
                for &nf in nullifiers {
                    self.save_nullifier(state, nf);
                }
            }
            WalRecord::UpsertOfflineAllowance {
                tx_id,
                allowance,
                auto_onboard_account,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::OfflineAllowance(
                    allowance.allowance_id,
                    state
                        .offline_allowances
                        .get(&allowance.allowance_id)
                        .cloned(),
                ));
                if let Some((addr, _, _)) = auto_onboard_account {
                    self.save_account(state, *addr);
                }
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_recorded_finalized_tx(state, *tx_id, active_epoch);
            }
            WalRecord::UpsertGuardianKey { tx_id, key } => {
                self.ops.push(UndoOp::GuardianKey(
                    key.owner,
                    state.guardian_keys.get(&key.owner).copied(),
                ));
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertLimitedKeyLimits { tx_id, limits } => {
                self.ops.push(UndoOp::LimitedKeyLimits(
                    limits.session_id,
                    state.limited_key_limits.get(&limits.session_id).copied(),
                ));
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::LimitedKeySpendNote(s) => {
                self.ops.push(UndoOp::LimitedKeySpends(
                    s.session_id,
                    state.limited_key_spends.get(&s.session_id).cloned(),
                ));
            }
            WalRecord::UpsertCancellableSend {
                tx_id,
                send,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::CancellableSend(
                    send.send_id,
                    state.cancellable_sends.get(&send.send_id).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertCopilot {
                tx_id,
                copilot,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::CancelCopilot(
                    copilot.owner,
                    state.cancel_copilots.get(&copilot.owner).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertMilestonePledge {
                tx_id,
                pledge,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::MilestonePledge(
                    pledge.group_pledge_id,
                    state
                        .milestone_pledges
                        .get(&pledge.group_pledge_id)
                        .cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertRecurringMandate {
                tx_id,
                mandate,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::RecurringMandate(
                    mandate.mandate_id,
                    state.recurring_mandates.get(&mandate.mandate_id).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                self.save_nullifier(state, *tx_id);
                self.save_finalized_tx(state, *tx_id);
            }
            WalRecord::UpsertLegacyState { owner, .. } => {
                self.save_legacy(state, *owner);
            }
            WalRecord::UpsertEstateEscrow { owner, .. } => {
                self.ops.push(UndoOp::EstateEscrow(
                    *owner,
                    state.estate_escrows.get(owner).cloned(),
                ));
            }
            WalRecord::SetKeyRecord {
                tx_id,
                address,
                record,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::KeyRecord(
                    *address,
                    state.key_records.get(address).copied(),
                ));
                self.save_account(state, *address);
                self.save_key_bundle(state, *address);
                if state.handles_by_owner_in_sync() {
                    if let Some(names) = state.handles_by_owner.get(address) {
                        for name in names {
                            if let Some(h) = state.handles.get(name.as_str())
                                && h.owner == *address
                                && h.owner_pubkey != record.active_pubkey
                            {
                                self.ops
                                    .push(UndoOp::Handle(h.name.clone(), Some(h.clone())));
                            }
                        }
                    }
                } else {
                    for h in state.handles.values() {
                        if h.owner == *address && h.owner_pubkey != record.active_pubkey {
                            self.ops
                                .push(UndoOp::Handle(h.name.clone(), Some(h.clone())));
                        }
                    }
                }
                self.save_account_updates(state, account_updates);
                if let Some(id) = tx_id {
                    self.save_nullifier(state, *id);
                    self.save_finalized_tx(state, *id);
                }
            }
            WalRecord::Archive(archive_rec) => match archive_rec {
                ArchiveRecord::Archive {
                    archive_root,
                    evict_key_bundles,
                    addresses,
                } => {
                    for &addr in addresses {
                        self.save_account(state, addr);
                        self.ops.push(UndoOp::RevivedAccountNonce(
                            addr,
                            state.revived_account_nonces.get(&addr).copied(),
                        ));
                        for (&(_, lane), &seq) in
                            state.lane_nonces.range((addr, 0u32)..=(addr, u32::MAX))
                        {
                            self.ops.push(UndoOp::LaneNonce((addr, lane), Some(seq)));
                        }
                        if *evict_key_bundles {
                            self.save_key_bundle(state, addr);
                        }
                        self.ops.push(UndoOp::ArchivedStub(
                            addr,
                            state.archived_stubs.get(&addr).copied(),
                        ));
                    }
                    self.ops.push(UndoOp::ArchiveRoot(
                        *archive_root,
                        state.archive_roots.get(archive_root).copied(),
                    ));
                }
                ArchiveRecord::Revive { archive_root, leaf } => {
                    self.save_account(state, leaf.address);
                    self.ops.push(UndoOp::ArchivedStub(
                        leaf.address,
                        state.archived_stubs.get(&leaf.address).copied(),
                    ));
                    self.ops.push(UndoOp::ArchiveRoot(
                        *archive_root,
                        state.archive_roots.get(archive_root).copied(),
                    ));
                    self.save_nullifier(state, leaf.revival_nullifier(archive_root));
                }
                ArchiveRecord::Snapshot { roots, stubs } => {
                    for &(root, _) in roots {
                        self.ops.push(UndoOp::ArchiveRoot(
                            root,
                            state.archive_roots.get(&root).copied(),
                        ));
                    }
                    for &(addr, _) in stubs {
                        self.ops.push(UndoOp::ArchivedStub(
                            addr,
                            state.archived_stubs.get(&addr).copied(),
                        ));
                    }
                }
                ArchiveRecord::StateSnapshot {
                    retired_era_archives,
                    pq_pool_frozen_era_roots,
                    pq_pool_era_retired_at,
                    retired_era_backup_roots_384,
                    ..
                } => {
                    for rec in retired_era_archives {
                        self.ops.push(UndoOp::RetiredEraArchive(
                            rec.era,
                            state.retired_era_archives.get(&rec.era).copied(),
                        ));
                        self.ops.push(UndoOp::RetiredEraNoteRoot(
                            rec.era,
                            state.retired_era_note_roots.get(&rec.era).copied(),
                        ));
                        self.ops.push(UndoOp::RetiredEraNullifierRoot(
                            rec.era,
                            state.retired_era_nullifier_roots.get(&rec.era).copied(),
                        ));
                        self.ops.push(UndoOp::RetiredEraBackupRoot384(
                            rec.era,
                            state.retired_era_backup_roots_384.get(&rec.era).copied(),
                        ));
                        self.ops.push(UndoOp::PqPoolEraRetiredAt(
                            rec.era,
                            state.pq_pool_era_retired_at.get(&rec.era).copied(),
                        ));
                    }
                    for &(era, _) in retired_era_backup_roots_384 {
                        self.ops.push(UndoOp::RetiredEraBackupRoot384(
                            era,
                            state.retired_era_backup_roots_384.get(&era).copied(),
                        ));
                    }
                    if !pq_pool_frozen_era_roots.is_empty() {
                        self.save_pq_pool_roots_if_needed(state);
                    }
                    for &(era, _) in pq_pool_era_retired_at {
                        self.ops.push(UndoOp::PqPoolEraRetiredAt(
                            era,
                            state.pq_pool_era_retired_at.get(&era).copied(),
                        ));
                    }
                }
            },
            WalRecord::RecordArchivedBatchRoot { batch } => {
                self.ops.push(UndoOp::ArchivedBatchRoot(
                    batch.root,
                    state.archived_batch_roots.get(&batch.root).copied(),
                ));
            }
            WalRecord::RecordExtensionEntry { entry } => {
                self.ops.push(UndoOp::Extension(
                    entry.extension_id,
                    state.extensions.get(&entry.extension_id).copied(),
                ));
            }
            WalRecord::UpsertSwapOffer { offer } => {
                self.ops.push(UndoOp::SwapOffer(
                    offer.offer_id,
                    state.swap_offers.get(&offer.offer_id).cloned(),
                ));
            }
            WalRecord::RemoveSwapOffer { offer_id } => {
                self.ops.push(UndoOp::SwapOffer(
                    *offer_id,
                    state.swap_offers.get(offer_id).cloned(),
                ));
            }
            WalRecord::SetExtensionLocked {
                extension_id,
                asset_id,
                ..
            } => {
                self.ops.push(UndoOp::ExtensionLocked(
                    (*extension_id, *asset_id),
                    state
                        .extension_locked
                        .get(&(*extension_id, *asset_id))
                        .copied(),
                ));
            }
            WalRecord::SetPqPoolMeta {
                retired_era_note_roots,
                retired_era_nullifier_roots,
                revival_nullifiers,
                ..
            } => {
                for &(era, _) in retired_era_note_roots {
                    self.ops.push(UndoOp::RetiredEraNoteRoot(
                        era,
                        state.retired_era_note_roots.get(&era).copied(),
                    ));
                }
                for &(era, _) in retired_era_nullifier_roots {
                    self.ops.push(UndoOp::RetiredEraNullifierRoot(
                        era,
                        state.retired_era_nullifier_roots.get(&era).copied(),
                    ));
                }
                for nf in revival_nullifiers {
                    if !state.revival_nullifiers.contains(&nf.0) {
                        self.ops.push(UndoOp::RemoveRevivalNullifier(nf.0));
                    }
                }
            }
            WalRecord::SetStateBondLock { object_id, .. } => {
                self.ops.push(UndoOp::StateBondLock(
                    *object_id,
                    state.state_bond_locks.get(object_id).copied(),
                ));
                self.ops.push(UndoOp::StateBondLockOwner(
                    *object_id,
                    state.state_bond_lock_owners.get(object_id).copied(),
                ));
            }
            WalRecord::SetStateBondLockWithOwner { object_id, .. } => {
                self.ops.push(UndoOp::StateBondLock(
                    *object_id,
                    state.state_bond_locks.get(object_id).copied(),
                ));
                self.ops.push(UndoOp::StateBondLockOwner(
                    *object_id,
                    state.state_bond_lock_owners.get(object_id).copied(),
                ));
            }
            WalRecord::ArchiveRootOnly {
                archive_root,
                epoch,
                min_resurrection_fee,
                evict_key_bundles,
                addresses,
            } => {
                for &addr in addresses {
                    self.save_account(state, addr);
                    self.ops.push(UndoOp::RevivedAccountNonce(
                        addr,
                        state.revived_account_nonces.get(&addr).copied(),
                    ));
                    for (&(_, lane), &seq) in
                        state.lane_nonces.range((addr, 0u32)..=(addr, u32::MAX))
                    {
                        self.ops.push(UndoOp::LaneNonce((addr, lane), Some(seq)));
                    }
                    if *evict_key_bundles {
                        self.save_key_bundle(state, addr);
                    }
                }
                self.ops.push(UndoOp::ArchivedBatchRoot(
                    *archive_root,
                    state.archived_batch_roots.get(archive_root).copied(),
                ));
                if let Ok(Some((_, Some(plan_batch), _))) =
                    state.archive_root_only_plan(addresses, *epoch, *min_resurrection_fee, false)
                {
                    let computed_root = plan_batch.tree.root();
                    if computed_root != *archive_root {
                        self.ops.push(UndoOp::ArchivedBatchRoot(
                            computed_root,
                            state.archived_batch_roots.get(&computed_root).copied(),
                        ));
                    }
                }
            }
            WalRecord::ReviveRootOnly {
                archive_root, leaf, ..
            } => {
                self.save_account(state, leaf.address);
                self.ops.push(UndoOp::RevivedAccountNonce(
                    leaf.address,
                    state.revived_account_nonces.get(&leaf.address).copied(),
                ));
                self.ops.push(UndoOp::ArchivedBatchRoot(
                    *archive_root,
                    state.archived_batch_roots.get(archive_root).copied(),
                ));
                self.save_nullifier(state, leaf.revival_nullifier(archive_root));
            }
            WalRecord::UpsertAgentQuotaPolicy {
                tx_id,
                owner,
                policy,
                account_updates,
                ..
            } => {
                let agent = policy.agent_key.to_address();
                self.ops.push(UndoOp::AgentQuotaPolicy(
                    (*owner, agent),
                    state.agent_quota_policies.get(&(*owner, agent)).cloned(),
                ));
                self.save_account_updates(state, account_updates);
                if let Some(id) = tx_id {
                    self.save_nullifier(state, *id);
                    self.save_finalized_tx(state, *id);
                }
            }
            WalRecord::RecordAgentQuotaSpend {
                tx_id,
                owner,
                agent,
                account_updates,
                ..
            } => {
                self.ops.push(UndoOp::AgentQuotaSpend(
                    (*owner, *agent),
                    state
                        .agent_quota_epoch_spends
                        .get(&(*owner, *agent))
                        .copied(),
                ));
                self.save_account_updates(state, account_updates);
                if let Some(id) = tx_id {
                    self.save_nullifier(state, *id);
                    self.save_finalized_tx(state, *id);
                }
            }
            WalRecord::SetHolderProposalSnapshot { version, .. } => {
                self.ops.push(UndoOp::HolderProposalSnapshot(
                    *version,
                    state.holder_proposal_snapshots.get(version).copied(),
                ));
            }
            WalRecord::SetCrossShardLocked {
                source_shard,
                dest_shard,
                asset_id,
                ..
            } => {
                let key = (*source_shard, *dest_shard, *asset_id);
                self.ops.push(UndoOp::CrossShardLocked(
                    key,
                    state.cross_shard_locked.get(&key).copied(),
                ));
            }
        }
    }
}

/// Scoped staging handle passed to [`LedgerState::with_rollback`] and [`LedgerState::dry_run`].
///
/// Dereferences to `&LedgerState` for read-only validation checks while routing all mutations
/// through an `O(k)` [`LedgerUndoLog`].
pub struct LedgerStage<'a> {
    state: &'a mut LedgerState,
    undo: LedgerUndoLog,
}

impl<'a> LedgerStage<'a> {
    /// Returns a read-only reference to the live staged [`LedgerState`].
    #[inline]
    pub fn state(&self) -> &LedgerState {
        self.state
    }

    /// Applies `record` through the backing [`LedgerUndoLog`].
    #[inline]
    pub fn apply_in_memory(&mut self, record: WalRecord, update_acc: bool) {
        self.undo.apply_in_memory(self.state, record, update_acc);
    }

    /// Applies snapshot `record` through the backing [`LedgerUndoLog`].
    #[inline]
    pub fn apply_snapshot_record(&mut self, record: WalRecord, update_acc: bool) -> bool {
        self.undo
            .apply_snapshot_record(self.state, record, update_acc)
    }

    /// Number of undo entries currently tracked by this stage.
    #[inline]
    pub fn undo_entry_count(&self) -> usize {
        self.undo.entry_count()
    }
}

impl Deref for LedgerStage<'_> {
    type Target = LedgerState;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.state
    }
}

impl LedgerState {
    /// Starts an explicit `O(k)` [`LedgerUndoLog`] over this ledger state without cloning any
    /// collection.
    #[inline]
    pub fn begin_undo_log(&self) -> LedgerUndoLog {
        LedgerUndoLog::begin(self)
    }

    /// Executes `f` against an `O(k)` undo-logged [`LedgerStage`]: commits in `O(1)` when `f`
    /// returns `Ok`, or restores the exact pre-call state and `state_merkle_root()` bit-for-bit
    /// in `O(k log N)` when `f` returns `Err`.
    pub fn with_rollback<R, E, F>(&mut self, f: F) -> Result<R, E>
    where
        F: FnOnce(&mut LedgerStage<'_>) -> Result<R, E>,
    {
        let undo = LedgerUndoLog::begin(self);
        let mut stage = LedgerStage { state: self, undo };
        match f(&mut stage) {
            Ok(val) => {
                stage.undo.commit();
                Ok(val)
            }
            Err(err) => {
                let LedgerStage { state, undo } = stage;
                undo.rollback(state);
                Err(err)
            }
        }
    }

    /// Evaluates `f` against an `O(k)` undo-logged [`LedgerStage`] and unconditionally rolls back
    /// every mutation before returning `R`.
    pub fn dry_run<R, F>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut LedgerStage<'_>) -> R,
    {
        let undo = LedgerUndoLog::begin(self);
        let mut stage = LedgerStage { state: self, undo };
        let out = f(&mut stage);
        let LedgerStage { state, undo } = stage;
        undo.rollback(state);
        out
    }

    /// Atomically validates and applies every record in `records` using an `O(k)`
    /// [`LedgerUndoLog`]. For each record, `validate` observes the cumulative state produced by
    /// all preceding records; if `validate` fails on any record, all earlier mutations in the
    /// batch are rolled back bit-for-bit in `O(k log N)`.
    pub fn try_apply_batch_atomic<E, V>(
        &mut self,
        records: &[WalRecord],
        update_acc: bool,
        mut validate: V,
    ) -> Result<(), E>
    where
        V: FnMut(&LedgerState, &WalRecord) -> Result<(), E>,
    {
        self.with_rollback(|stage| {
            for rec in records {
                validate(stage.state(), rec)?;
                stage.apply_in_memory(rec.clone(), update_acc);
            }
            Ok(())
        })
    }

    /// Owned-vector variant of [`Self::try_apply_batch_atomic`] avoiding per-record clones.
    pub fn try_apply_batch_atomic_owned<E, V>(
        &mut self,
        records: Vec<WalRecord>,
        update_acc: bool,
        mut validate: V,
    ) -> Result<(), E>
    where
        V: FnMut(&LedgerState, &WalRecord) -> Result<(), E>,
    {
        self.with_rollback(|stage| {
            for rec in records {
                validate(stage.state(), &rec)?;
                stage.apply_in_memory(rec, update_acc);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
    use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
    use xcr_contracts::key_rotation::KeyRecord;
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};

    use super::*;
    use crate::archival::{ArchiveRecord, ArchivedBatchRoot, RetiredEraRecord};
    use crate::inheritance::StoredLegacyState;
    use crate::records::{
        StoredHtlc, StoredOnchainHandle, StoredOrder, StoredPayChannel, StoredScriptVault,
        StoredToken,
    };

    fn hash_u64(v: u64) -> Hash32 {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&v.to_le_bytes());
        Hash32(b)
    }

    fn assert_states_identical(actual: &LedgerState, expected: &LedgerState) {
        assert_eq!(actual.state_merkle_root(), expected.state_merkle_root());
        assert_eq!(actual.state_tree.len(), expected.state_tree.len());
        assert_eq!(
            actual.compute_epoch_state_diff_root(),
            expected.compute_epoch_state_diff_root()
        );
        assert_eq!(actual.epoch_mutated_keys, expected.epoch_mutated_keys);
        assert_eq!(actual.seal_clock, expected.seal_clock);
        assert_eq!(actual.accounts_total_bits, expected.accounts_total_bits);
        assert_eq!(
            actual.stealth_utxos_total_bits,
            expected.stealth_utxos_total_bits
        );
        assert_eq!(
            actual.miner_balances_total_bits,
            expected.miner_balances_total_bits
        );
        assert_eq!(
            actual.locked_contracts_total_bits,
            expected.locked_contracts_total_bits
        );
        assert_eq!(
            actual.open_script_vaults_count,
            expected.open_script_vaults_count
        );
        assert_eq!(actual.max_order_seq, expected.max_order_seq);
        assert_eq!(actual.latest_epoch, expected.latest_epoch);
        assert_eq!(actual.settled_any, expected.settled_any);
        assert_eq!(actual.circulating_supply, expected.circulating_supply);
        assert_eq!(actual.total_burned, expected.total_burned);
        assert_eq!(actual.accounts, expected.accounts);
        assert_eq!(actual.dormancy_index, expected.dormancy_index);
        assert_eq!(actual.state_bond_locks, expected.state_bond_locks);
        assert_eq!(
            actual.state_bond_lock_owners,
            expected.state_bond_lock_owners
        );
        assert_eq!(actual.agent_quota_policies, expected.agent_quota_policies);
        assert_eq!(
            actual.agent_quota_epoch_spends,
            expected.agent_quota_epoch_spends
        );
        assert_eq!(
            actual.state_bonds_total_bits,
            expected.state_bonds_total_bits
        );
        assert_eq!(actual.key_bundles, expected.key_bundles);
        assert_eq!(actual.key_bundle_lru, expected.key_bundle_lru);
        assert_eq!(actual.account_index, expected.account_index);
        assert_eq!(actual.stealth_utxos, expected.stealth_utxos);
        assert_eq!(actual.miner_balances, expected.miner_balances);
        assert_eq!(actual.vaults, expected.vaults);
        assert_eq!(actual.htlcs, expected.htlcs);
        assert_eq!(actual.swap_offers, expected.swap_offers);
        assert_eq!(actual.pay_channels, expected.pay_channels);
        assert_eq!(actual.script_vaults, expected.script_vaults);
        assert_eq!(actual.tokens, expected.tokens);
        assert_eq!(actual.asset_balances, expected.asset_balances);
        assert_eq!(actual.book_orders, expected.book_orders);
        assert_eq!(actual.open_order_index, expected.open_order_index);
        assert_eq!(actual.handles, expected.handles);
        assert_eq!(actual.price_feeds, expected.price_feeds);
        assert_eq!(
            actual.free_transfers_used_today,
            expected.free_transfers_used_today
        );
        assert_eq!(actual.free_transfers_by_day, expected.free_transfers_by_day);
        assert_eq!(actual.deeds_by_owner, expected.deeds_by_owner);
        assert_eq!(
            actual.vaults_with_pending_withdrawals,
            expected.vaults_with_pending_withdrawals
        );
        assert_eq!(
            actual.cancellable_sends_by_expiry,
            expected.cancellable_sends_by_expiry
        );
        assert_eq!(
            actual.milestone_pledges_due_index,
            expected.milestone_pledges_due_index
        );
        assert_eq!(actual.legacy_states, expected.legacy_states);
        assert_eq!(
            actual.finalized_legacy_owners,
            expected.finalized_legacy_owners
        );
        assert_eq!(
            actual.finalized_legacies_by_owner,
            expected.finalized_legacies_by_owner
        );
        assert_eq!(
            actual.compactable_legacy_owners,
            expected.compactable_legacy_owners
        );
        assert_eq!(
            actual.finalized_legacy_with_xcr,
            expected.finalized_legacy_with_xcr
        );
        assert_eq!(actual.compacted_legacy_root, expected.compacted_legacy_root);
        assert_eq!(
            actual.compacted_legacy_count,
            expected.compacted_legacy_count
        );
        assert_eq!(actual.estate_escrows, expected.estate_escrows);
        assert_eq!(
            actual.cascaded_estate_escrows,
            expected.cascaded_estate_escrows
        );
        assert_eq!(
            actual.estate_escrow_due_index,
            expected.estate_escrow_due_index
        );
        assert_eq!(
            actual.account_protection_refcount,
            expected.account_protection_refcount
        );
        assert_eq!(
            actual.account_protection_indexed_objects,
            expected.account_protection_indexed_objects
        );
        assert_eq!(
            actual.revived_account_nonces,
            expected.revived_account_nonces
        );
        assert_eq!(actual.key_records, expected.key_records);
        assert_eq!(
            actual.active_pubkey_to_account,
            expected.active_pubkey_to_account
        );
        assert_eq!(actual.archived_stubs, expected.archived_stubs);
        assert_eq!(actual.archive_roots, expected.archive_roots);
        assert_eq!(actual.archived_batch_roots, expected.archived_batch_roots);
        assert_eq!(
            actual.root_only_min_post_archive_nonce,
            expected.root_only_min_post_archive_nonce
        );
        assert_eq!(
            actual.root_only_archive_epoch_waterline,
            expected.root_only_archive_epoch_waterline
        );
        assert_eq!(actual.dust_swept_bits, expected.dust_swept_bits);
        assert_eq!(
            actual.dust_swept_dripped_bits,
            expected.dust_swept_dripped_bits
        );
        assert_eq!(actual.next_archive_seq, expected.next_archive_seq);
        assert_eq!(actual.archived_total_bits, expected.archived_total_bits);
        assert_eq!(actual.extensions, expected.extensions);
        assert_eq!(actual.extension_locked, expected.extension_locked);
        assert_eq!(actual.pq_pool_notes, expected.pq_pool_notes);
        assert_eq!(actual.pq_pool_total_notes, expected.pq_pool_total_notes);
        assert_eq!(actual.pq_pool_active_era, expected.pq_pool_active_era);
        assert_eq!(actual.pq_pool_note_acc, expected.pq_pool_note_acc);
        assert_eq!(
            actual.pq_pool_backup_root_384,
            expected.pq_pool_backup_root_384
        );
        assert_eq!(
            actual.pq_pool_backup_tree_384_leaves_count,
            expected.pq_pool_backup_tree_384_leaves_count
        );
        assert_eq!(
            actual.pq_pool_backup_frontier_384,
            expected.pq_pool_backup_frontier_384
        );
        assert_eq!(actual.pq_pool_sunset, expected.pq_pool_sunset);
        assert_eq!(
            actual.retired_era_note_roots,
            expected.retired_era_note_roots
        );
        assert_eq!(
            actual.retired_era_nullifier_roots,
            expected.retired_era_nullifier_roots
        );
        assert_eq!(actual.revival_nullifiers, expected.revival_nullifiers);
        assert_eq!(
            actual.pq_pool_era_nullifiers,
            expected.pq_pool_era_nullifiers
        );
        assert_eq!(
            actual.last_epoch_state_diff_root,
            expected.last_epoch_state_diff_root
        );
        assert_eq!(actual.pq_pool_roots, expected.pq_pool_roots);
        assert_eq!(actual.pq_pool_recent_roots, expected.pq_pool_recent_roots);
        assert_eq!(
            actual.pq_pool_frozen_era_roots,
            expected.pq_pool_frozen_era_roots
        );
        assert_eq!(actual.pq_pool_balance, expected.pq_pool_balance);
        assert_eq!(actual.pq_pool_frontier, expected.pq_pool_frontier);
        assert_eq!(
            actual.pq_pool_clean_frontier,
            expected.pq_pool_clean_frontier
        );
        assert_eq!(actual.pq_pool_fast, expected.pq_pool_fast);
        assert_eq!(actual.signal_tally, expected.signal_tally);
        assert_eq!(actual.holder_tally, expected.holder_tally);
        assert_eq!(
            actual.holder_proposal_snapshots,
            expected.holder_proposal_snapshots
        );
        assert_eq!(actual.cross_shard_locked, expected.cross_shard_locked);
        assert_eq!(actual.release_handover, expected.release_handover);
        assert_eq!(actual.trailing_fee_ems_bits, expected.trailing_fee_ems_bits);
        assert_eq!(
            actual.unreplenished_archived_bits,
            expected.unreplenished_archived_bits
        );
        assert_eq!(
            actual.work_per_credit_micros_ema,
            expected.work_per_credit_micros_ema
        );
        assert_eq!(actual.forwarding_phi_bytes, expected.forwarding_phi_bytes);
        assert_eq!(
            actual.last_epoch_difficulty_q8,
            expected.last_epoch_difficulty_q8
        );
        assert_eq!(actual.lane_fee_market, expected.lane_fee_market);
        assert_eq!(
            actual.pq_pool_raw_nullifiers,
            expected.pq_pool_raw_nullifiers
        );
        assert_eq!(
            actual.pq_pool_era_raw_nullifiers,
            expected.pq_pool_era_raw_nullifiers
        );
        assert_eq!(actual.retired_era_archives, expected.retired_era_archives);
        assert_eq!(
            actual.pq_pool_era_retired_at,
            expected.pq_pool_era_retired_at
        );
        assert_eq!(actual.spent_nullifiers, expected.spent_nullifiers);
        assert_eq!(actual.finalized_txs, expected.finalized_txs);
        assert_eq!(actual.finalized_tx_order, expected.finalized_tx_order);
    }

    #[test]
    fn undo_log_restores_exact_state_and_merkle_root_across_all_subsystems() {
        let mut state = LedgerState::new();
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let carol = account_keypair(&[0x33; 32]);
        let rotated = account_keypair(&[0x44; 32]);
        let asset = Hash32([0xA1; 32]);
        let ext_id = Hash32([0xE1; 32]);

        // Seed baseline ledger state.
        state.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(1_000_000),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(alice.address(), Amount::from_bits(10_000))],
            },
            true,
        );
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(Amount::from_bits(100_000), Amount::from_bits(50_000)),
                },
                true,
            );
        }
        state.apply_in_memory(
            WalRecord::PublishKeyBundle {
                address: alice.address(),
                bundle: alice.hybrid_key_bundle().unwrap().clone(),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertHandle {
                tx_id: hash_u64(1),
                handle: StoredOnchainHandle {
                    name: String::from("alice"),
                    owner: alice.address(),
                    owner_pubkey: alice.public_key(),
                    stealth_uri: String::from("xcr:stealth:alice"),
                    owner_since_epoch: 1,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner: alice.address(),
                state: StoredLegacyState::new(None, 1),
            },
            true,
        );
        let existing_order = StoredOrder {
            order_id: Hash32([0x51; 32]),
            seq_priority: 5,
            maker: alice.address(),
            asset_id: asset,
            is_sell_asset: false,
            remaining_units: 10,
            price_bits_per_unit: 200,
            escrowed_xcr: Amount::from_bits(2_000),
            closed: false,
        };
        state.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: hash_u64(2),
                order_updates: vec![existing_order.clone()],
                asset_updates: vec![(alice.address(), asset, 500)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: hash_u64(3),
                oracle_report: Some((String::from("XCR/USD"), alice.address(), 900, 1_700_000_000)),
                free_slot: Some((alice.address(), 19_000, 1)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        let baseline = state.clone();

        // Build a heavy mutation batch spanning accounts, fast finality, settlement, contracts,
        // DEX orders + index, key rotation (updating handles & evicting old key bundle),
        // extensions, swap offers, PQ pool, archival, nullifiers, and scalars.
        let mut closed_existing = existing_order;
        closed_existing.closed = true;
        closed_existing.remaining_units = 0;
        closed_existing.escrowed_xcr = Amount::ZERO;

        let new_order = StoredOrder {
            order_id: Hash32([0x52; 32]),
            seq_priority: 12,
            maker: bob.address(),
            asset_id: asset,
            is_sell_asset: true,
            remaining_units: 4,
            price_bits_per_unit: 210,
            escrowed_xcr: Amount::ZERO,
            closed: false,
        };

        let batch = vec![
            WalRecord::OpenSeal {
                epoch: EpochId(5),
                time_unix: 19_005 * 86_400 + 123,
            },
            WalRecord::UpsertAccount {
                address: carol.address(),
                public_key: carol.public_key(),
                state: AccountState::new(Amount::from_bits(25_000), Amount::from_bits(10_000)),
            },
            WalRecord::PublishKeyBundle {
                address: carol.address(),
                bundle: carol.hybrid_key_bundle().unwrap().clone(),
            },
            WalRecord::RecordFastFinality {
                tx_id: hash_u64(200),
                sender: alice.address(),
                new_nonce: 1,
                new_balance: Amount::from_bits(90_000),
                new_daily_spent: Amount::from_bits(10_000),
                day_index: 19_005,
                recipient_stealth: Address::from_bytes([0x99; 32]),
                stealth_amount: Amount::from_bits(9_900),
                fee_worker: Amount::from_bits(50),
                fee_burned: Amount::from_bits(50),
                nullifier: Some(hash_u64(201)),
                epoch: EpochId(5),
            },
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(5),
                minted_emission: Amount::from_bits(5_000),
                worker_fees: Amount::from_bits(50),
                burned_fees: Amount::from_bits(100),
                payouts: vec![(bob.address(), Amount::from_bits(5_000))],
            },
            WalRecord::UpsertVault {
                owner: bob.address(),
                timelock_ms: 86_400_000,
                balance: Amount::from_bits(12_000),
                guardian_threshold: 0,
                pq_guardian_root: Hash32::ZERO,
            },
            WalRecord::UpsertHtlc {
                htlc: StoredHtlc {
                    escrow_id: hash_u64(202),
                    sender: bob.address(),
                    recipient: carol.address(),
                    amount: Amount::from_bits(500),
                    hashlock: hash_u64(203),
                    expiry_unix: 2_000_000_000,
                    status: 0,
                    revealed_preimage: None,
                },
                account_updates: vec![(bob.address(), Amount::from_bits(99_500))],
                fee_burned: Amount::ZERO,
            },
            WalRecord::UpsertPayChan {
                channel: StoredPayChannel {
                    channel_id: hash_u64(204),
                    payer: bob.address(),
                    payer_pubkey: bob.public_key(),
                    payee: carol.address(),
                    deposit: Amount::from_bits(700),
                    expiry_unix: 2_000_000_000,
                    closed: false,
                    settled_amount: Amount::ZERO,
                },
                account_updates: vec![(bob.address(), Amount::from_bits(98_800))],
                fee_burned: Amount::ZERO,
            },
            WalRecord::UpsertScriptVault {
                vault: StoredScriptVault {
                    vault_id: hash_u64(205),
                    depositor: carol.address(),
                    amount: Amount::from_bits(300),
                    script_hash: hash_u64(206),
                    spent: false,
                },
                account_updates: vec![(carol.address(), Amount::from_bits(24_700))],
                fee_burned: Amount::ZERO,
            },
            WalRecord::UpsertToken {
                tx_id: hash_u64(207),
                asset: Some(StoredToken {
                    asset_id: asset,
                    issuer: alice.address(),
                    ticker: String::from("TKN"),
                    total_supply: 5_000,
                    decimals: 6,
                }),
                balance_updates: vec![(alice.address(), asset, 300), (bob.address(), asset, 200)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            WalRecord::UpsertOrderBook {
                tx_id: hash_u64(208),
                order_updates: vec![closed_existing, new_order],
                asset_updates: vec![(alice.address(), asset, 0)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: hash_u64(209),
                oracle_report: Some((String::from("XCR/BTC"), bob.address(), 42, 1_700_000_500)),
                free_slot: Some((bob.address(), 19_005, 1)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            WalRecord::SetKeyRecord {
                tx_id: Some(hash_u64(210)),
                address: alice.address(),
                record: KeyRecord {
                    generation: 1,
                    active_pubkey: rotated.public_key(),
                    escape_root: Some(hash_u64(211)),
                    escape_signed_only: false,
                },
                fee_burned: Amount::from_bits(10),
                account_updates: vec![(alice.address(), Amount::from_bits(89_990))],
            },
            WalRecord::RecordExtensionEntry {
                entry: ExtensionRegistryEntry::new(
                    ext_id,
                    0x02,
                    hash_u64(212),
                    bob.address(),
                    Amount::from_bits(1_000),
                ),
            },
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::from_bits(2_000),
            },
            WalRecord::UpsertSwapOffer {
                offer: AtomicSwapOffer {
                    offer_id: hash_u64(213),
                    maker_address: bob.address(),
                    maker_pubkey: bob.public_key(),
                    xcr_amount: Amount::from_bits(1_500),
                    counter_asset: String::from("BTC"),
                    counter_amount: String::from("0.01"),
                    hashlock: hash_u64(214),
                    timelock_secs: 3_600,
                    expiry_unix: 2_000_000_000,
                    signature_bytes: vec![0x55; 64],
                },
            },
            WalRecord::RecordArchivedBatchRoot {
                batch: ArchivedBatchRoot {
                    epoch: EpochId(5),
                    root: hash_u64(215),
                    leaf_count: 3,
                    total_archived_bits: 9_000,
                },
            },
            WalRecord::Archive(ArchiveRecord::StateSnapshot {
                root_only_min_post_archive_nonce: 42,
                root_only_archive_epoch_waterline: EpochId(5),
                dust_swept_bits: 777,
                next_archive_seq: 19,
                retired_era_archives: vec![RetiredEraRecord {
                    era: 0,
                    frozen_note_root: hash_u64(216),
                    retired_at_epoch: 3,
                    unspent_archive_root: hash_u64(217),
                    evicted_nullifier_count: 10,
                    retired_backup_root_384: [0x38; 48],
                }],
                pq_pool_frozen_era_roots: vec![hash_u64(218)],
                pq_pool_era_retired_at: vec![(1, 5)],
                retired_era_backup_roots_384: vec![(0, [0x38; 48])],
            }),
            WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: 55_555,
                unreplenished_archived_bits: 4_444,
            },
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 3_000_000,
                last_verified_work: 12,
                last_distributed_bits: 7_777,
            },
            WalRecord::SetForwardingPhi {
                phi_bytes: [0x2A; 44],
            },
            WalRecord::SetPqPoolFastState {
                anchors: vec![hash_u64(219)],
                frozen: vec![(hash_u64(220), EpochId(5), hash_u64(221))],
            },
            WalRecord::AppendPqPoolFastFrozen {
                frozen: vec![(hash_u64(229), EpochId(6), hash_u64(230))],
            },
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(5)),
                rows: vec![(2, 10, 20, None, None)],
            },
            WalRecord::SetHolderTally {
                rows: vec![(2, 5, 1, 100)],
                nullifiers: vec![(2, hash_u64(222))],
            },
            WalRecord::RecordSealCompute {
                epoch: EpochId(5),
                settled_fees: Amount::from_bits(500),
                authors: vec![(bob.address(), 100)],
            },
        ];

        // 1. `dry_run`: observe mutated root inside closure, then verify exact bit-for-bit rollback.
        let mutated_root = state.dry_run(|stage| {
            for rec in &batch {
                stage.apply_in_memory(rec.clone(), true);
            }
            stage.apply_snapshot_record(
                WalRecord::SnapshotPqPool {
                    nullifiers: vec![hash_u64(223)],
                    notes: vec![vec![9, 8, 7]],
                    roots: vec![hash_u64(224)],
                    frontier: vec![0x77; 32],
                    pool_balance: Amount::from_bits(4_000),
                },
                true,
            );
            assert_ne!(stage.state_merkle_root(), baseline.state_merkle_root());
            stage.state_merkle_root()
        });
        assert_ne!(mutated_root, baseline.state_merkle_root());
        assert_states_identical(&state, &baseline);

        // 2. `try_apply_batch_atomic` failing validation on the very last record rolls back all prior records.
        let last_idx = batch.len() - 1;
        let mut seen = 0usize;
        let res: Result<(), usize> = state.try_apply_batch_atomic(&batch, true, |st, _| {
            if seen == last_idx {
                // Verify validation sees cumulative intermediate mutations from prior records!
                assert!(st.accounts.contains_key(&carol.address()));
                assert!(st.extensions.contains_key(&ext_id));
                return Err(seen);
            }
            seen += 1;
            Ok(())
        });
        assert_eq!(res, Err(last_idx));
        assert_states_identical(&state, &baseline);

        // 3. `try_apply_batch_atomic_owned` succeeding commits cleanly and matches recompute.
        state
            .try_apply_batch_atomic_owned::<(), _>(batch, true, |_, _| Ok(()))
            .unwrap();
        assert_ne!(state.state_merkle_root(), baseline.state_merkle_root());
        let committed_root = state.state_merkle_root();
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), committed_root);
    }

    #[test]
    fn undo_log_scales_with_touched_keys_not_total_state_size() {
        let mut state = LedgerState::new();
        let mut first_kp = None;
        for i in 0..500u16 {
            let mut seed = [0u8; 32];
            seed[..2].copy_from_slice(&i.to_le_bytes());
            let kp = account_keypair(&seed);
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(5_000)),
                },
                true,
            );
            if first_kp.is_none() {
                first_kp = Some(kp);
            }
        }
        let target = first_kp.unwrap();
        let root_before = state.state_merkle_root();

        let entries = state.dry_run(|stage| {
            stage.apply_in_memory(
                WalRecord::RecordFastFinality {
                    tx_id: hash_u64(999),
                    sender: target.address(),
                    new_nonce: 1,
                    new_balance: Amount::from_bits(900),
                    new_daily_spent: Amount::from_bits(100),
                    day_index: 1,
                    recipient_stealth: Address::from_bytes([0xCC; 32]),
                    stealth_amount: Amount::from_bits(100),
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: Some(hash_u64(1000)),
                    epoch: EpochId(1),
                },
                true,
            );
            stage.undo_entry_count()
        });
        // O(k) touched entries, completely independent of the 500 untouched accounts!
        assert!(entries < 20, "expected O(k) undo entries, got {entries}");
        assert_eq!(state.state_merkle_root(), root_before);
        assert_eq!(state.accounts.len(), 500);
        assert_eq!(
            state.accounts[&target.address()].state.balance,
            Amount::from_bits(1_000)
        );
    }

    #[test]
    fn incremental_state_bond_lock_undo_restores_protection_indices_bit_exact() {
        let mut state = LedgerState::new();
        let alice = Address::from_bytes([0xA1; 32]);
        let bob = Address::from_bytes([0xB2; 32]);
        let obj1 = hash_u64(101);
        let obj2 = hash_u64(102);
        let obj3 = hash_u64(103);

        // Pre-existing owner-bound bond on obj1 (alice) and legacy unowned bond on obj2.
        state.apply_in_memory(
            WalRecord::SetStateBondLockWithOwner {
                object_id: obj1,
                owner: alice,
                locked_bond_bits: 5_000,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::SetStateBondLock {
                object_id: obj2,
                locked_bond_bits: 2_000,
            },
            true,
        );
        assert!(state.account_protection_index_in_sync());
        assert!(state.is_account_protected_fast(&alice));
        assert!(!state.is_account_protected_fast(&bob));

        let baseline = state.clone();
        let root_before = state.state_merkle_root();

        // Stage a sequence covering: reassign owner (alice -> bob), release (obj1 -> 0),
        // add owner to unowned bond (obj2 -> bob), and create new bond (obj3 -> alice), then roll back!
        let mut undo = LedgerUndoLog::begin(&state);
        undo.apply_in_memory(
            &mut state,
            WalRecord::SetStateBondLockWithOwner {
                object_id: obj1,
                owner: bob,
                locked_bond_bits: 7_500,
            },
            true,
        );
        assert!(!state.is_account_protected_fast(&alice));
        assert!(state.is_account_protected_fast(&bob));
        undo.apply_in_memory(
            &mut state,
            WalRecord::SetStateBondLock {
                object_id: obj1,
                locked_bond_bits: 0,
            },
            true,
        );
        undo.apply_in_memory(
            &mut state,
            WalRecord::SetStateBondLockWithOwner {
                object_id: obj2,
                owner: bob,
                locked_bond_bits: 3_000,
            },
            true,
        );
        undo.apply_in_memory(
            &mut state,
            WalRecord::SetStateBondLockWithOwner {
                object_id: obj3,
                owner: alice,
                locked_bond_bits: 9_000,
            },
            true,
        );
        assert!(state.account_protection_index_in_sync());
        assert_ne!(state.state_merkle_root(), root_before);

        undo.rollback(&mut state);
        assert!(state.account_protection_index_in_sync());
        assert!(state.is_account_protected_fast(&alice));
        assert!(!state.is_account_protected_fast(&bob));
        assert_states_identical(&state, &baseline);
    }

    #[test]
    fn record_epoch_settlement_undo_restores_compacted_legacies_and_cascaded_escrows() {
        let mut state = LedgerState::new();
        let settled_owner = Address::from_bytes([0x61; 32]);
        let standalone_cascaded = Address::from_bytes([0x62; 32]);
        let active_owner = Address::from_bytes([0x63; 32]);

        state.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner: settled_owner,
                state: StoredLegacyState {
                    policy: None,
                    last_active_epoch: 0,
                    claim_started_epoch: Some(5),
                    finalized_epoch: Some(10),
                },
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertEstateEscrow {
                owner: settled_owner,
                escrow: CascadingEstateEscrow {
                    finalized_epoch: 10,
                    claim_window_epochs: 5,
                    shares_bps: alloc::vec![10_000],
                    claimed: alloc::vec![true],
                    stealth_paid_bits: alloc::vec![100],
                    cascaded: true,
                },
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertEstateEscrow {
                owner: standalone_cascaded,
                escrow: CascadingEstateEscrow {
                    finalized_epoch: 8,
                    claim_window_epochs: 4,
                    shares_bps: alloc::vec![10_000],
                    claimed: alloc::vec![true],
                    stealth_paid_bits: alloc::vec![200],
                    cascaded: true,
                },
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertEstateEscrow {
                owner: active_owner,
                escrow: CascadingEstateEscrow {
                    finalized_epoch: 12,
                    claim_window_epochs: 50,
                    shares_bps: alloc::vec![10_000],
                    claimed: alloc::vec![false],
                    stealth_paid_bits: alloc::vec![300],
                    cascaded: false,
                },
            },
            true,
        );

        assert!(state.cascaded_estate_escrows.contains(&settled_owner));
        assert!(state.cascaded_estate_escrows.contains(&standalone_cascaded));
        assert!(!state.cascaded_estate_escrows.contains(&active_owner));

        let baseline = state.clone();
        let root_before = state.state_merkle_root();

        let mut undo = LedgerUndoLog::begin(&state);
        undo.apply_in_memory(
            &mut state,
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(20),
                minted_emission: Amount::from_bits(1_000),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: alloc::vec![(Address::from_bytes([0x77; 32]), Amount::from_bits(1_000))],
            },
            true,
        );
        assert!(!state.legacy_states.contains_key(&settled_owner));
        assert!(!state.estate_escrows.contains_key(&settled_owner));
        assert!(!state.estate_escrows.contains_key(&standalone_cascaded));
        assert!(state.cascaded_estate_escrows.is_empty());
        assert!(state.estate_escrows.contains_key(&active_owner));
        assert_eq!(state.compacted_legacy_count, 1);
        assert_ne!(state.compacted_legacy_root, Hash32::ZERO);
        let root_after = state.state_merkle_root();
        assert_ne!(root_after, root_before);
        let mut recomputed = state.clone();
        recomputed.recompute_state_tree();
        assert_eq!(recomputed.state_merkle_root(), root_after);

        undo.rollback(&mut state);
        assert_states_identical(&state, &baseline);
    }
}
