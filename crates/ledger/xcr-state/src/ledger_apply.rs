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

//! Applying a log record to the in-memory state.

mod accounts;
mod amm_pools;
mod cancellable_sends;
mod cheques;
mod cosigner_cancel;
mod deeds;
mod deposit_filters;
mod drops;
mod endorsements;
mod free_transfers;
mod group_pledges;
mod handles;
mod held_payments;
mod htlc;
mod inheritance;
mod keys;
mod lanes;
mod milestone_pledges;
mod offline_allowance;
mod orders;
mod paychan;
mod polls;
mod pq_pool;
pub use free_transfers::MAX_FREE_TRANSFERS_PRUNE_PER_SEAL;
pub use pq_pool::{
    CLEAN_LEAF_DOMAIN, HOLDER_SIGNAL_GAP_LEAF_DOMAIN, HOLDER_SIGNAL_GAP_SENTINEL_STEP,
    HOLDER_SIGNAL_GAP_TREE_DEPTH, MAX_HOT_POOL_NOTE_CIPHERTEXTS, MAX_PQ_POOL_ERA,
    MAX_RECENT_PQ_POOL_ROOTS, PQ_POOL_ERA_CAPACITY, PQ_POOL_FRONTIER_ENCODED_LEN,
    REVIVAL_GAP_LEAF_DOMAIN, REVIVAL_GAP_TREE_DEPTH, compute_clean_frontier_root,
    compute_holder_signal_unspent_gap_root, compute_retired_era_nullifier_gap_root,
    pq_pool_era_anchor_key, pq_pool_frontier_len, try_clean_leaf_in_era_bytes,
};
mod prices;
use alloc::vec;
use alloc::vec::Vec;
pub use prices::{
    MAX_ACTIVE_PRICE_FEEDS, MAX_ORACLE_AGE_SECS, MAX_REPORTERS_PER_FEED,
    ORACLE_MIN_REPORTER_BALANCE_BITS,
};
mod recurring_mandates;
mod script_vaults;
mod seal;
pub use seal::EpochSettlementRefused;
mod session_keys;
mod tokens;
mod vault;

use xcr_primitives::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredOrder;
use crate::state_leaves::{
    account_leaf_hash, asset_bal_leaf_hash, max_order_seq_leaf_hash, null_leaf_hash,
    order_leaf_hash,
};
use crate::wal_record::WalRecord;

impl LedgerState {
    pub fn insert_nullifier_mem(&mut self, n: Hash32, update_acc: bool) {
        if n == crate::snapshot::SNAPSHOT_NO_ANCHOR_TX_ID {
            return;
        }
        if self.spent_nullifiers.insert(n) && update_acc {
            let _ = self.state_tree.try_insert(null_leaf_hash(&n));
        }
    }

    /// Drains any leaf keys recorded by `state_tree` into [`Self::epoch_mutated_keys`].
    #[inline]
    pub(crate) fn flush_state_tree_mutations(&mut self) {
        self.epoch_mutated_keys
            .extend(self.state_tree.drain_recorded_mutations());
    }

    /// Like [`Self::flush_state_tree_mutations`], also recording every leaf key newly inserted
    /// into [`Self::epoch_mutated_keys`] so [`crate::LedgerUndoLog`] can revert it in `O(k log N)`.
    #[inline]
    pub(crate) fn flush_state_tree_mutations_tracking(&mut self, newly_added: &mut Vec<Hash32>) {
        for key in self.state_tree.drain_recorded_mutations() {
            if self.epoch_mutated_keys.insert(key) {
                newly_added.push(key);
            }
        }
    }

    pub fn apply_in_memory(&mut self, record: WalRecord, update_acc: bool) {
        let _ = self.apply_in_memory_checked(record, update_acc);
    }

    /// Applies `record` to memory and returns `true` iff it succeeded (`B-10`: callers on
    /// replay, sync, and WAL validation MUST fail closed on `false`).
    #[must_use]
    pub fn apply_in_memory_checked(&mut self, record: WalRecord, update_acc: bool) -> bool {
        let debits = crate::account_spending::contract_debits(&self.accounts, &record);
        let applied = self.apply_record_in_memory(record, update_acc, None);
        if applied && !debits.is_empty() {
            let prev_rec = update_acc.then(|| self.state_tree.set_mutation_recording(true));
            self.charge_contract_debits(debits, update_acc);
            if let Some(prev) = prev_rec {
                self.state_tree.set_mutation_recording(prev);
                self.flush_state_tree_mutations();
            }
        }
        applied
    }

    /// Like [`Self::apply_in_memory_checked`], recording leaf keys newly added to
    /// [`Self::epoch_mutated_keys`] into `newly_mutated` for `O(k)` undo rollback.
    #[must_use]
    pub(crate) fn apply_in_memory_tracking(
        &mut self,
        record: WalRecord,
        update_acc: bool,
        newly_mutated: &mut Vec<Hash32>,
    ) -> bool {
        let debits = crate::account_spending::contract_debits(&self.accounts, &record);
        let applied = self.apply_record_in_memory(record, update_acc, Some(newly_mutated));
        if applied && !debits.is_empty() {
            let prev_rec = update_acc.then(|| self.state_tree.set_mutation_recording(true));
            self.charge_contract_debits(debits, update_acc);
            if let Some(prev) = prev_rec {
                self.state_tree.set_mutation_recording(prev);
                self.flush_state_tree_mutations_tracking(newly_mutated);
            }
        }
        applied
    }

    /// Applies a snapshot record during explicit snapshot restoration. Unlike
    /// [`Self::apply_in_memory`], this accepts [`WalRecord::SnapshotPqPool`].
    pub fn apply_snapshot_record(&mut self, record: WalRecord, update_acc: bool) -> bool {
        match record {
            WalRecord::SnapshotPqPool {
                nullifiers,
                notes,
                roots,
                frontier,
                pool_balance,
            } => {
                let prev_rec = update_acc.then(|| self.state_tree.set_mutation_recording(true));
                self.apply_snapshot_pq_pool(
                    nullifiers,
                    notes,
                    roots,
                    frontier,
                    pool_balance,
                    update_acc,
                );
                if let Some(prev) = prev_rec {
                    self.state_tree.set_mutation_recording(prev);
                    self.flush_state_tree_mutations();
                }
                true
            }
            other => self.apply_in_memory_checked(other, update_acc),
        }
    }

    /// Like [`Self::apply_snapshot_record`], recording leaf keys newly added to
    /// [`Self::epoch_mutated_keys`] into `newly_mutated` for `O(k)` undo rollback.
    pub(crate) fn apply_snapshot_record_tracking(
        &mut self,
        record: WalRecord,
        update_acc: bool,
        newly_mutated: &mut Vec<Hash32>,
    ) -> bool {
        match record {
            WalRecord::SnapshotPqPool {
                nullifiers,
                notes,
                roots,
                frontier,
                pool_balance,
            } => {
                let prev_rec = update_acc.then(|| self.state_tree.set_mutation_recording(true));
                self.apply_snapshot_pq_pool(
                    nullifiers,
                    notes,
                    roots,
                    frontier,
                    pool_balance,
                    update_acc,
                );
                if let Some(prev) = prev_rec {
                    self.state_tree.set_mutation_recording(prev);
                    self.flush_state_tree_mutations_tracking(newly_mutated);
                }
                true
            }
            other => self.apply_in_memory_tracking(other, update_acc, newly_mutated),
        }
    }

    fn apply_record_in_memory(
        &mut self,
        record: WalRecord,
        update_acc: bool,
        newly_mutated: Option<&mut Vec<Hash32>>,
    ) -> bool {
        let prev_rec = update_acc.then(|| self.state_tree.set_mutation_recording(true));
        let applied = self.apply_record_in_memory_inner(record, update_acc);
        if let Some(prev) = prev_rec {
            self.state_tree.set_mutation_recording(prev);
            match newly_mutated {
                Some(out) => self.flush_state_tree_mutations_tracking(out),
                None => self.flush_state_tree_mutations(),
            }
        }
        applied
    }

    fn apply_record_in_memory_inner(&mut self, record: WalRecord, update_acc: bool) -> bool {
        // `S-05`: `SNAPSHOT_NO_ANCHOR_TX_ID` is strictly reserved for zero-value snapshot upserts
        // when `spent_nullifiers` is empty; refuse any balance updates, burns, or onboarding under
        // this sentinel anchor.
        let is_snapshot_no_anchor = match &record {
            WalRecord::UpsertSessionState { tx_id, .. }
            | WalRecord::UpsertToken { tx_id, .. }
            | WalRecord::UpsertGroupPledge { tx_id, .. }
            | WalRecord::UpsertOrderBook { tx_id, .. }
            | WalRecord::UpsertHandle { tx_id, .. }
            | WalRecord::UpsertDeedOrEndorsement { tx_id, .. }
            | WalRecord::UpsertGovOrShield { tx_id, .. }
            | WalRecord::UpsertLiquidityPool { tx_id, .. }
            | WalRecord::UpsertLiquidityPoolV2 { tx_id, .. }
            | WalRecord::UpsertPriceOrFreeTransfer { tx_id, .. }
            | WalRecord::UpsertHeldFundsOrBurn { tx_id, .. }
            | WalRecord::UpsertOfflineAllowance { tx_id, .. }
            | WalRecord::UpsertRestrictedKey { tx_id, .. }
            | WalRecord::UpsertTradeKey { tx_id, .. }
            | WalRecord::UpsertCancellableSend { tx_id, .. }
            | WalRecord::UpsertCopilot { tx_id, .. }
            | WalRecord::UpsertMilestonePledge { tx_id, .. }
            | WalRecord::UpsertRecurringMandate { tx_id, .. }
            | WalRecord::UpsertGuardianKey { tx_id, .. }
            | WalRecord::UpsertLimitedKeyLimits { tx_id, .. } => {
                *tx_id == crate::snapshot::SNAPSHOT_NO_ANCHOR_TX_ID
            }
            _ => false,
        };
        if is_snapshot_no_anchor {
            let has_onboard = matches!(
                &record,
                WalRecord::UpsertHeldFundsOrBurn {
                    auto_onboard_account: Some(_),
                    ..
                } | WalRecord::UpsertOfflineAllowance {
                    auto_onboard_account: Some(_),
                    ..
                }
            );
            if has_onboard
                || !record.account_updates().is_empty()
                || !record.immediate_burn_amount().is_zero()
            {
                return false;
            }
        }
        // `06 HIGH-05`: enforce burn preconditions atomically BEFORE mutating any contract,
        // account, stealth UTXO, or nullifier state so `circulating_supply` can never
        // desynchronize from holder balances.
        if !self.can_apply_record_burn(&record) {
            return false;
        }
        match record {
            WalRecord::OpenSeal { epoch, time_unix } => {
                self.apply_open_seal(epoch, time_unix);
                true
            }
            WalRecord::RecordSealCompute {
                epoch,
                settled_fees,
                authors,
            } => {
                self.apply_record_seal_compute(epoch, settled_fees, authors, update_acc);
                true
            }
            WalRecord::RestoreReleaseHandover {
                summary,
                day_compute,
            } => {
                self.apply_restore_release_handover(summary, day_compute, update_acc);
                true
            }
            WalRecord::UpsertAccount {
                address,
                public_key,
                state,
            } => {
                self.apply_upsert_account(address, public_key, state, update_acc);
                true
            }
            WalRecord::PublishKeyBundle { address, bundle } => {
                self.apply_publish_key_bundle(address, bundle);
                true
            }
            WalRecord::RecordFastFinality {
                tx_id,
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                recipient_stealth,
                stealth_amount,
                fee_worker: _,
                fee_burned,
                nullifier,
                epoch,
            } => self.apply_record_fast_finality(
                tx_id,
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                recipient_stealth,
                stealth_amount,
                fee_burned,
                nullifier,
                epoch,
                update_acc,
            ),
            WalRecord::RecordEpochSettlement {
                epoch,
                minted_emission,
                worker_fees: _,
                burned_fees,
                payouts,
            } => self.apply_record_epoch_settlement(
                epoch,
                minted_emission,
                burned_fees,
                payouts,
                update_acc,
            ),
            WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits,
                unreplenished_archived_bits,
            } => {
                self.apply_set_fee_year(
                    trailing_fee_ems_bits,
                    unreplenished_archived_bits,
                    update_acc,
                );
                true
            }
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema,
                last_verified_work,
                last_distributed_bits,
            } => {
                self.apply_set_work_rate(
                    work_per_credit_micros_ema,
                    last_verified_work,
                    last_distributed_bits,
                    update_acc,
                );
                true
            }
            WalRecord::SetForwardingPhi { phi_bytes } => {
                self.apply_set_forwarding_phi(phi_bytes, update_acc);
                true
            }
            WalRecord::SnapshotPqPool { .. } => {
                // Refused during normal replay; only accepted via `apply_snapshot_record`.
                false
            }
            WalRecord::RecordPayoutRoot { .. } | WalRecord::RecordHolderTallyRoot { .. } => true,
            WalRecord::RecordArchivedBatchRoot { batch } => {
                self.apply_archived_batch_root_mem(batch, update_acc);
                true
            }
            WalRecord::RecordExtensionEntry { entry } => {
                self.apply_extension_entry_mem(entry, update_acc);
                true
            }
            WalRecord::UpsertSwapOffer { offer } => {
                self.apply_upsert_swap_offer_mem(offer, update_acc)
            }
            WalRecord::RemoveSwapOffer { offer_id } => {
                self.apply_remove_swap_offer_mem(&offer_id, update_acc);
                true
            }
            WalRecord::SetExtensionLocked {
                extension_id,
                asset_id,
                amount,
            } => {
                self.set_extension_locked_mem(extension_id, asset_id, amount, update_acc);
                true
            }
            WalRecord::SetPqPoolMeta {
                total_notes,
                active_era,
                note_acc,
                backup_root_384,
                retired_era_note_roots,
                retired_era_nullifier_roots,
                revival_nullifiers,
            } => {
                self.apply_set_pq_pool_meta(
                    total_notes,
                    active_era,
                    note_acc,
                    backup_root_384,
                    retired_era_note_roots,
                    retired_era_nullifier_roots,
                    revival_nullifiers,
                    update_acc,
                );
                true
            }
            WalRecord::SetStateBondLock {
                object_id,
                locked_bond_bits,
            } => {
                let _ = self.set_state_bond_lock_mem(object_id, locked_bond_bits, update_acc);
                true
            }
            WalRecord::SetCompactedLegacies {
                compacted_root,
                compacted_count,
            } => {
                self.apply_set_compacted_legacies_mem(compacted_root, compacted_count, update_acc);
                true
            }
            WalRecord::SetEpochDifficulty { difficulty_q8 } => {
                self.apply_set_epoch_difficulty(difficulty_q8, update_acc);
                true
            }
            WalRecord::SetLaneFeeMarket { market } => {
                self.apply_set_lane_fee_market(market, update_acc);
                true
            }
            WalRecord::RestoreFinalizedTxOrder { entries } => {
                self.apply_restore_finalized_tx_order(entries, update_acc);
                true
            }
            WalRecord::RecordPqPoolEraNullifiers {
                era,
                keyed_nullifiers,
                raw_nullifiers,
            } => {
                self.apply_record_pq_pool_era_nullifiers(
                    era,
                    keyed_nullifiers,
                    raw_nullifiers,
                    update_acc,
                );
                true
            }
            WalRecord::SetDustSweptDripped {
                dust_swept_dripped_bits,
            } => {
                self.set_dust_swept_dripped_mem(dust_swept_dripped_bits, update_acc);
                true
            }
            WalRecord::SetPqPoolSunset { sunset } => {
                self.activate_pq_pool_sunset_mem(sunset, update_acc);
                true
            }
            WalRecord::SetPqPoolBackupFrontier384 { frontier } => {
                self.set_pq_pool_backup_frontier_384_mem(frontier, update_acc);
                true
            }
            WalRecord::SetRevivedAccountNonces { entries } => {
                self.apply_set_revived_account_nonces_mem(entries, update_acc);
                true
            }
            WalRecord::ArchiveRootOnly {
                archive_root,
                epoch,
                min_resurrection_fee,
                evict_key_bundles,
                addresses,
            } => self.apply_archive_root_only_mem(
                archive_root,
                epoch,
                min_resurrection_fee,
                evict_key_bundles,
                addresses,
                update_acc,
            ),
            WalRecord::ReviveRootOnly {
                archive_root,
                leaf,
                proof,
            } => self.apply_revive_root_only_mem(archive_root, leaf, &proof, update_acc),
            WalRecord::SetStateBondLockWithOwner {
                object_id,
                owner,
                locked_bond_bits,
            } => {
                let _ = self.set_state_bond_lock_with_owner_mem(
                    object_id,
                    owner,
                    locked_bond_bits,
                    update_acc,
                );
                true
            }
            WalRecord::SetHolderProposalSnapshot { version, snapshot } => {
                self.set_holder_proposal_snapshot_mem(version, snapshot, update_acc);
                true
            }
            WalRecord::SetCrossShardLocked {
                source_shard,
                dest_shard,
                asset_id,
                locked_bits,
            } => {
                self.set_cross_shard_locked_mem(
                    source_shard,
                    dest_shard,
                    asset_id,
                    locked_bits,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertAgentQuotaPolicy {
                tx_id,
                owner,
                policy,
                account_updates,
                fee_burned,
            } => {
                if let Some(id) = tx_id
                    && self.spent_nullifiers.contains(&id)
                {
                    return false;
                }
                if !self.upsert_agent_quota_policy_mem(owner, policy, update_acc) {
                    return false;
                }
                self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
                if let Some(id) = tx_id {
                    self.insert_nullifier_mem(id, update_acc);
                    self.record_finalized_tx_mem(id, update_acc);
                }
                true
            }
            WalRecord::RecordAgentQuotaSpend {
                tx_id,
                owner,
                agent,
                epoch,
                epoch_spent_bits,
                account_updates,
                fee_burned,
            } => {
                if let Some(id) = tx_id
                    && self.spent_nullifiers.contains(&id)
                {
                    return false;
                }
                self.record_agent_quota_spend_mem(
                    owner,
                    agent,
                    epoch,
                    epoch_spent_bits,
                    update_acc,
                );
                self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
                if let Some(id) = tx_id {
                    self.insert_nullifier_mem(id, update_acc);
                    self.record_finalized_tx_mem(id, update_acc);
                }
                true
            }
            WalRecord::UpsertVault {
                owner,
                timelock_ms,
                balance,
                guardian_threshold,
                pq_guardian_root,
            } => {
                self.apply_upsert_vault(
                    owner,
                    timelock_ms,
                    balance,
                    guardian_threshold,
                    pq_guardian_root,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertVaultState {
                tx_id,
                owner,
                vault,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_vault_state(
                    tx_id,
                    owner,
                    vault,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::KeepStealthRemainder {
                one_time_address,
                amount,
            } => self.apply_keep_stealth_remainder(one_time_address, amount, update_acc),
            WalRecord::ClaimStealthUtxo {
                tx_id,
                one_time_address,
                claimant_account,
                new_account_balance,
                fee_burned,
                claim_nullifier,
            } => self.apply_claim_stealth_utxo(
                tx_id,
                one_time_address,
                claimant_account,
                new_account_balance,
                fee_burned,
                claim_nullifier,
                update_acc,
            ),
            WalRecord::UpsertHtlc {
                htlc,
                account_updates,
                fee_burned,
            } => self.apply_upsert_htlc(htlc, account_updates, fee_burned, update_acc),
            WalRecord::UpsertPayChan {
                channel,
                account_updates,
                fee_burned,
            } => self.apply_upsert_pay_chan(channel, account_updates, fee_burned, update_acc),
            WalRecord::SettleCheck {
                check_id,
                account_updates,
                fee_burned,
                auto_onboard_account,
            } => {
                self.apply_settle_check(
                    check_id,
                    account_updates,
                    fee_burned,
                    auto_onboard_account,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertScriptVault {
                vault,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_script_vault(vault, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::UpsertSessionState {
                tx_id,
                state,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_session_state(
                    tx_id,
                    state,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertToken {
                tx_id,
                asset,
                balance_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_token(
                    tx_id,
                    asset,
                    balance_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertGroupPledge {
                tx_id,
                group_pledge,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_group_pledge(
                    tx_id,
                    group_pledge,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertOrderBook {
                tx_id,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_order_book(
                    tx_id,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertHandle {
                tx_id,
                handle,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_handle(tx_id, handle, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::ReleaseHandle {
                tx_id,
                name,
                account_updates,
                fee_burned,
            } => {
                self.apply_release_handle(tx_id, name, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::UpsertLaneOrBundle {
                tx_id,
                lane_update,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_lane_or_bundle(
                    tx_id,
                    lane_update,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertDeedOrEndorsement {
                tx_id,
                deed,
                endorsement,
                account_updates,
                fee_burned,
            } => {
                self.apply_deed(deed, update_acc);
                self.apply_endorsement(endorsement, update_acc);
                self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.record_finalized_tx_mem(tx_id, update_acc);
                true
            }
            WalRecord::UpsertGovOrShield {
                tx_id,
                poll,
                delegate_update,
                shield,
                account_updates,
                fee_burned,
            } => {
                self.apply_poll_and_delegate(poll, delegate_update, update_acc);
                self.apply_shield(shield, update_acc);
                self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.record_finalized_tx_mem(tx_id, update_acc);
                true
            }
            WalRecord::UpsertOfflineAllowance {
                tx_id,
                allowance,
                auto_onboard_account,
                account_updates,
                fee_burned,
            } => self.apply_upsert_offline_allowance(
                tx_id,
                allowance,
                auto_onboard_account,
                account_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertCancellableSend {
                tx_id,
                send,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_cancellable_send(
                    tx_id,
                    send,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertCopilot {
                tx_id,
                copilot,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_copilot(tx_id, copilot, account_updates, fee_burned, update_acc);
                true
            }
            WalRecord::UpsertMilestonePledge {
                tx_id,
                pledge,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_milestone_pledge(
                    tx_id,
                    pledge,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertRecurringMandate {
                tx_id,
                mandate,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_recurring_mandate(
                    tx_id,
                    mandate,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertLegacyState { owner, state } => {
                self.apply_upsert_legacy_state(owner, state, update_acc);
                true
            }
            WalRecord::UpsertEstateEscrow { owner, escrow } => {
                self.apply_upsert_estate_escrow(owner, escrow, update_acc);
                true
            }
            WalRecord::SetKeyRecord {
                tx_id,
                address,
                record,
                fee_burned,
                account_updates,
            } => {
                self.apply_set_key_record(
                    tx_id,
                    address,
                    record,
                    fee_burned,
                    account_updates,
                    update_acc,
                );
                true
            }
            WalRecord::Archive(rec) => {
                self.apply_archive_mem(rec, update_acc);
                true
            }
            WalRecord::SetPqPoolFastState { anchors, frozen } => {
                self.apply_set_pq_pool_fast_state(anchors, frozen, update_acc);
                true
            }
            WalRecord::AppendPqPoolFastFrozen { frozen } => {
                self.apply_append_pq_pool_fast_frozen(frozen, update_acc);
                true
            }
            WalRecord::SetSignalTally { last_epoch, rows } => {
                self.apply_set_signal_tally(last_epoch, rows, update_acc);
                true
            }
            WalRecord::SetHolderTally { rows, nullifiers } => {
                self.apply_set_holder_tally(rows, nullifiers, update_acc);
                true
            }
            WalRecord::RecordHolderSignal {
                version,
                choice_yes,
                weight_bits,
                nullifier,
                snapshot_pool_bits,
            } => self.apply_record_holder_signal(
                version,
                choice_yes,
                weight_bits,
                nullifier,
                snapshot_pool_bits,
                update_acc,
            ),
            WalRecord::SetPqPoolLiveRoot { root } => {
                self.apply_set_pq_pool_live_root(root, update_acc);
                true
            }
            WalRecord::CompactSettledLegacy {
                owners,
                pruned_cascaded_escrows,
            } => {
                self.apply_compact_settled_legacy(owners, pruned_cascaded_escrows, update_acc);
                true
            }
            WalRecord::PruneFreeTransfersBeforeDay { min_keep_day } => {
                let _ = self.apply_prune_free_transfers_before_day(min_keep_day, update_acc);
                true
            }
            WalRecord::CompactRetiredEra { era } => self.apply_compact_retired_era(era, update_acc),
            WalRecord::SetPqPoolCleanFrontier { frontier } => {
                self.apply_set_pq_pool_clean_frontier(frontier, update_acc)
            }
            WalRecord::RecordSpentNullifiers { nullifiers } => {
                self.apply_record_spent_nullifiers(nullifiers, update_acc);
                true
            }
            rec @ WalRecord::UpsertGuardianKey { .. } => {
                self.apply_upsert_guardian_key(rec, update_acc);
                true
            }
            rec
            @ (WalRecord::UpsertLimitedKeyLimits { .. } | WalRecord::LimitedKeySpendNote(_)) => {
                self.apply_limited_key_records(rec, update_acc);
                true
            }
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                new_pool_balance,
                account_updates,
                fee_burned,
            } => self.apply_upsert_pq_pool(
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                new_pool_balance,
                account_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertLiquidityPool {
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            }
            | WalRecord::UpsertLiquidityPoolV2 {
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_liquidity_pool(
                    tx_id,
                    pool,
                    lp_updates,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id,
                oracle_report,
                free_slot,
                account_updates,
                fee_burned,
            } => {
                self.apply_oracle_report(oracle_report, update_acc);
                self.apply_free_slot(free_slot, update_acc);
                self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.record_finalized_tx_mem(tx_id, update_acc);
                true
            }
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id,
                held_payment,
                drop_entry,
                auto_onboard_account,
                asset_supply_update,
                asset_updates,
                account_updates,
                total_burned_delta,
            } => {
                self.apply_auto_onboard_account(auto_onboard_account, update_acc);
                self.apply_held_payment(held_payment, update_acc);
                self.apply_drop(drop_entry, update_acc);
                self.apply_asset_supply_update(asset_supply_update, update_acc);
                self.apply_dex_and_asset_updates(Vec::new(), asset_updates, update_acc);
                self.apply_account_and_burn_updates(
                    account_updates,
                    total_burned_delta,
                    update_acc,
                );
                self.insert_nullifier_mem(tx_id, update_acc);
                self.record_finalized_tx_mem(tx_id, update_acc);
                true
            }
            WalRecord::UpsertTradeKey {
                tx_id,
                key,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_trade_key(
                    tx_id,
                    key,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
            WalRecord::UpsertRestrictedKey {
                tx_id,
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                account_updates,
                fee_burned,
            } => {
                self.apply_upsert_restricted_key(
                    tx_id,
                    proxy_bind,
                    poll,
                    order_updates,
                    asset_updates,
                    account_updates,
                    fee_burned,
                    update_acc,
                );
                true
            }
        }
    }

    pub fn apply_dex_and_asset_updates(
        &mut self,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        update_acc: bool,
    ) {
        let prev_max_seq = self.max_order_seq;
        for ord in order_updates {
            let oid = ord.order_id;
            let ord_seq = ord.seq_priority;
            // Closed zero-id sentinel carries `max_order_seq` across snapshots without polluting `book_orders`.
            if oid == Hash32::ZERO
                && ord.closed
                && ord.remaining_units == 0
                && ord.escrowed_xcr.is_zero()
            {
                if ord_seq > self.max_order_seq {
                    self.max_order_seq = ord_seq;
                }
                continue;
            }
            let new_active = !ord.closed && ord.remaining_units > 0;
            let new_locked = if new_active {
                ord.escrowed_xcr.bits()
            } else {
                if !ord.closed {
                    debug_assert!(
                        ord.escrowed_xcr.is_zero(),
                        "open order with remaining_units == 0 must have escrowed_xcr == 0"
                    );
                }
                0
            };
            let new_h = (update_acc && new_active).then(|| order_leaf_hash(&ord));
            let new_index_key = new_active.then(|| Self::order_index_key(&ord));
            let old = if new_active {
                self.book_orders.insert(oid, ord)
            } else {
                // Prune closed / zero-remaining orders from hot RAM; `max_order_seq` is retained
                // separately and closed orders do not enter `state_tree`.
                self.book_orders.remove(&oid)
            };
            let new_stored = new_active
                .then(|| self.book_orders.get(&oid).cloned())
                .flatten();
            self.adjust_book_order_indices(old.as_ref(), new_stored.as_ref());
            if let Some(prev) = old.as_ref().filter(|o| !o.closed && o.remaining_units > 0) {
                self.open_order_index.remove(&Self::order_index_key(prev));
            }
            if let Some(key) = new_index_key {
                self.open_order_index.insert(key, ());
            }
            let old_locked = old
                .as_ref()
                .filter(|o| !o.closed && o.remaining_units > 0)
                .map_or(0, |o| o.escrowed_xcr.bits());
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(old_locked)
                .saturating_add(new_locked);
            if ord_seq > self.max_order_seq {
                self.max_order_seq = ord_seq;
            }
            if update_acc {
                let old_h = old
                    .as_ref()
                    .filter(|o| !o.closed && o.remaining_units > 0)
                    .map(order_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        if update_acc && self.max_order_seq != prev_max_seq {
            let old_seq_h = (prev_max_seq > 0).then(|| max_order_seq_leaf_hash(prev_max_seq));
            let new_seq_h =
                (self.max_order_seq > 0).then(|| max_order_seq_leaf_hash(self.max_order_seq));
            self.state_tree.replace(old_seq_h.as_ref(), new_seq_h);
        }
        for (owner, aid, new_units) in asset_updates {
            let new_entry = (new_units > 0).then_some(new_units);
            let old_units = if new_units == 0 {
                self.asset_balances.remove(&(owner, aid))
            } else {
                self.asset_balances.insert((owner, aid), new_units)
            };
            self.adjust_asset_balance_protection(owner, old_units, new_entry);
            if update_acc {
                let old_h = old_units
                    .filter(|&u| u > 0)
                    .map(|u| asset_bal_leaf_hash(&owner, &aid, u));
                let new_h = (new_units > 0).then(|| asset_bal_leaf_hash(&owner, &aid, new_units));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }

    /// Snapshot record preserving `max_order_seq` when no open order carries the high-water mark (`STATE-04`).
    pub fn order_seq_snapshot_record(&self, anchor_tx: Hash32) -> Option<WalRecord> {
        if self.max_order_seq == 0 {
            return None;
        }
        let open_max = self
            .book_orders
            .values()
            .filter(|o| !o.closed && o.remaining_units > 0)
            .map(|o| o.seq_priority)
            .max()
            .unwrap_or(0);
        if open_max >= self.max_order_seq {
            return None;
        }
        Some(WalRecord::UpsertOrderBook {
            tx_id: anchor_tx,
            order_updates: vec![StoredOrder {
                order_id: Hash32::ZERO,
                seq_priority: self.max_order_seq,
                maker: Address::from_bytes([0u8; 32]),
                asset_id: Hash32::ZERO,
                is_sell_asset: true,
                remaining_units: 0,
                price_bits_per_unit: 0,
                escrowed_xcr: Amount::ZERO,
                closed: true,
            }],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
    }

    pub(crate) fn apply_account_and_burn_updates(
        &mut self,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        let _ =
            self.apply_account_and_burn_updates_checked(account_updates, fee_burned, update_acc);
    }

    /// Applies `account_updates` and `fee_burned` atomically: checks [`Self::can_burn`] BEFORE
    /// mutating any account balance whenever supply tracking or a supply floor is active
    /// (`06 HIGH-05`), returning `false` with zero mutations if the burn would fail.
    #[must_use]
    pub fn apply_account_and_burn_updates_checked(
        &mut self,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) -> bool {
        let active_epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
        let enforce_burn = !fee_burned.is_zero() && self.burn_supply_enforced(active_epoch);
        if enforce_burn && !self.can_burn(active_epoch, fee_burned) {
            return false;
        }
        for (addr, new_bal) in account_updates {
            if let Some(sp) = self.accounts.get_mut(&addr) {
                let old_bal = sp.state.balance;
                let old_touched = sp.state.last_touched_epoch;
                let old_p = account_leaf_hash(&addr, &sp.public_key, &sp.state);
                sp.state.balance = new_bal;
                sp.state.touch(active_epoch);
                let new_touched = sp.state.last_touched_epoch;
                self.accounts_total_bits = self
                    .accounts_total_bits
                    .saturating_sub(old_bal.bits())
                    .saturating_add(new_bal.bits());
                if update_acc {
                    let new_p = account_leaf_hash(&addr, &sp.public_key, &sp.state);
                    self.state_tree.replace(Some(&old_p), Some(new_p));
                }
                self.update_dormancy_index(
                    addr,
                    Some((old_bal, old_touched)),
                    Some((new_bal, new_touched)),
                );
                if !self.finalized_legacy_owners.is_empty()
                    && self.finalized_legacy_owners.contains(&addr)
                {
                    self.refresh_finalized_legacy_indices(addr);
                }
            }
        }
        !enforce_burn || self.apply_burn(active_epoch, fee_burned)
    }
}

#[cfg(test)]
mod ram_bounding_tests {
    use super::*;
    use crate::records::{StoredDrop, StoredHeldPayment, StoredPayChannel, StoredSessionState};
    use xcr_crypto::{PublicKey, SignatureScheme};

    #[allow(clippy::too_many_arguments)]
    fn test_order(
        tag: u8,
        seq: u64,
        asset_id: Hash32,
        is_sell_asset: bool,
        price: u128,
        remaining_units: u64,
        escrowed_xcr: Amount,
        closed: bool,
    ) -> StoredOrder {
        StoredOrder {
            order_id: Hash32([tag; 32]),
            seq_priority: seq,
            maker: Address::from_bytes([0x10; 32]),
            asset_id,
            is_sell_asset,
            remaining_units,
            price_bits_per_unit: price,
            escrowed_xcr,
            closed,
        }
    }

    #[test]
    fn closed_orders_and_zero_asset_balances_are_pruned_with_consistent_state_root() {
        let mut st = LedgerState::new();
        let owner = Address::from_bytes([0x11; 32]);
        let asset = Hash32([0xAA; 32]);
        let oid = Hash32([0x01; 32]);

        st.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: Hash32([0x50; 32]),
                order_updates: vec![test_order(
                    0x01,
                    10,
                    asset,
                    false,
                    500,
                    20,
                    Amount::from_bits(10_000),
                    false,
                )],
                asset_updates: vec![(owner, asset, 100)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert!(st.book_orders.contains_key(&oid));
        assert_eq!(st.open_order_index.len(), 1);
        assert_eq!(st.asset_balances.get(&(owner, asset)), Some(&100));
        assert_eq!(st.locked_contracts_total_bits, 10_000);
        let root_open = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), root_open);

        // Close order and zero out asset balance: both must be pruned from hot RAM while
        // preserving `max_order_seq` and state-root consistency.
        st.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: Hash32([0x51; 32]),
                order_updates: vec![test_order(
                    0x01,
                    10,
                    asset,
                    false,
                    500,
                    0,
                    Amount::ZERO,
                    true,
                )],
                asset_updates: vec![(owner, asset, 0)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert!(!st.book_orders.contains_key(&oid));
        assert!(st.open_order_index.is_empty());
        assert!(!st.asset_balances.contains_key(&(owner, asset)));
        assert_eq!(st.locked_contracts_total_bits, 0);
        assert_eq!(st.max_order_seq, 10);
        let root_closed = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), root_closed);

        // Zeroing via `UpsertToken` also prunes `asset_balances`.
        st.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: Hash32([0x52; 32]),
                asset: None,
                balance_updates: vec![(owner, asset, 50)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_eq!(st.asset_balances.get(&(owner, asset)), Some(&50));
        st.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: Hash32([0x53; 32]),
                asset: None,
                balance_updates: vec![(owner, asset, 0)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert!(!st.asset_balances.contains_key(&(owner, asset)));
        let root_tok = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), root_tok);
    }

    #[test]
    fn open_order_index_returns_best_bids_and_asks_in_price_time_order() {
        let mut st = LedgerState::new();
        let asset_a = Hash32([0xA1; 32]);
        let asset_b = Hash32([0xB2; 32]);

        st.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: Hash32([0x60; 32]),
                order_updates: vec![
                    // Bids on asset_a: best is price 200 (seq 2 before seq 5), then price 150.
                    test_order(
                        0x11,
                        5,
                        asset_a,
                        false,
                        200,
                        10,
                        Amount::from_bits(2_000),
                        false,
                    ),
                    test_order(
                        0x12,
                        2,
                        asset_a,
                        false,
                        200,
                        10,
                        Amount::from_bits(2_000),
                        false,
                    ),
                    test_order(
                        0x13,
                        1,
                        asset_a,
                        false,
                        150,
                        10,
                        Amount::from_bits(1_500),
                        false,
                    ),
                    // Asks on asset_a: best is price 210 (seq 3 before seq 7), then price 250.
                    test_order(0x21, 7, asset_a, true, 210, 10, Amount::ZERO, false),
                    test_order(0x22, 3, asset_a, true, 210, 10, Amount::ZERO, false),
                    test_order(0x23, 4, asset_a, true, 250, 10, Amount::ZERO, false),
                    // Different asset must be isolated.
                    test_order(
                        0x31,
                        1,
                        asset_b,
                        false,
                        999,
                        10,
                        Amount::from_bits(9_990),
                        false,
                    ),
                    test_order(0x32, 1, asset_b, true, 1, 10, Amount::ZERO, false),
                ],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        let bids: Vec<Hash32> = st
            .best_open_bids(&asset_a, 10)
            .into_iter()
            .map(|o| o.order_id)
            .collect();
        assert_eq!(
            bids,
            vec![Hash32([0x12; 32]), Hash32([0x11; 32]), Hash32([0x13; 32])]
        );

        let top_bid = st.best_open_bids(&asset_a, 1);
        assert_eq!(top_bid.len(), 1);
        assert_eq!(top_bid[0].order_id, Hash32([0x12; 32]));

        let asks: Vec<Hash32> = st
            .best_open_asks(&asset_a, 10)
            .into_iter()
            .map(|o| o.order_id)
            .collect();
        assert_eq!(
            asks,
            vec![Hash32([0x22; 32]), Hash32([0x21; 32]), Hash32([0x23; 32])]
        );

        // Closing the top bid and top ask removes them from the index immediately.
        st.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: Hash32([0x61; 32]),
                order_updates: vec![
                    test_order(0x12, 2, asset_a, false, 200, 0, Amount::ZERO, true),
                    test_order(0x22, 3, asset_a, true, 210, 0, Amount::ZERO, true),
                ],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        let bids_after: Vec<Hash32> = st
            .best_open_bids(&asset_a, 10)
            .into_iter()
            .map(|o| o.order_id)
            .collect();
        assert_eq!(bids_after, vec![Hash32([0x11; 32]), Hash32([0x13; 32])]);
        let asks_after: Vec<Hash32> = st
            .best_open_asks(&asset_a, 10)
            .into_iter()
            .map(|o| o.order_id)
            .collect();
        assert_eq!(asks_after, vec![Hash32([0x21; 32]), Hash32([0x23; 32])]);

        // Recomputing state tree also rebuilds `open_order_index` identically.
        st.open_order_index.clear();
        st.recompute_state_tree();
        assert_eq!(st.best_open_bids(&asset_a, 10).len(), 2);
        assert_eq!(st.best_open_asks(&asset_a, 10).len(), 2);
    }

    #[test]
    fn terminal_paychan_held_payment_drop_pruned_and_revoked_session_retained() {
        let mut st = LedgerState::new();
        let alice = Address::from_bytes([0x01; 32]);
        let bob = Address::from_bytes([0x02; 32]);
        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([0x03; 32]),
        };

        // PayChan open -> close prunes from `pay_channels` while nullifier blocks replay.
        let cid = Hash32([0x71; 32]);
        let ch = StoredPayChannel {
            channel_id: cid,
            payer: alice,
            payer_pubkey: pk,
            payee: bob,
            deposit: Amount::from_bits(500),
            expiry_unix: 2_000,
            closed: false,
            settled_amount: Amount::ZERO,
        };
        st.apply_in_memory(
            WalRecord::UpsertPayChan {
                channel: ch.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert!(st.pay_channels.contains_key(&cid));
        let mut closed_ch = ch.clone();
        closed_ch.closed = true;
        st.apply_in_memory(
            WalRecord::UpsertPayChan {
                channel: closed_ch,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert!(!st.pay_channels.contains_key(&cid));
        assert!(st.spent_nullifiers.contains(&cid));
        // Reopening a pruned closed channel must be rejected via `spent_nullifiers`.
        assert!(!st.apply_upsert_pay_chan(ch, Vec::new(), Amount::ZERO, true));

        // HeldPayment open -> close prunes from `held_payments`.
        let hpid = Hash32([0x72; 32]);
        let hp = StoredHeldPayment {
            claim_id: hpid,
            sender: alice,
            recipient: bob,
            amount: Amount::from_bits(300),
            expiry_unix: 2_000,
            closed: false,
        };
        st.apply_in_memory(
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id: Hash32([0x73; 32]),
                held_payment: Some(hp.clone()),
                drop_entry: None,
                auto_onboard_account: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            },
            true,
        );
        assert!(st.held_payments.contains_key(&hpid));
        let mut closed_hp = hp;
        closed_hp.closed = true;
        st.apply_in_memory(
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id: Hash32([0x74; 32]),
                held_payment: Some(closed_hp),
                drop_entry: None,
                auto_onboard_account: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            },
            true,
        );
        assert!(!st.held_payments.contains_key(&hpid));

        // Drop open -> exhausted (`remaining_claims == 0`) prunes from `drops`.
        let did = Hash32([0x75; 32]);
        let drop = StoredDrop {
            drop_id: did,
            creator: alice,
            each_amount: Amount::from_bits(100),
            remaining_claims: 2,
            claim_key_root: Hash32([0x76; 32]),
            expiry_unix: 2_000,
            claimants: Vec::new(),
        };
        st.apply_in_memory(
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id: Hash32([0x77; 32]),
                held_payment: None,
                drop_entry: Some(drop.clone()),
                auto_onboard_account: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            },
            true,
        );
        assert!(st.drops.contains_key(&did));
        let mut empty_drop = drop;
        empty_drop.remaining_claims = 0;
        st.apply_in_memory(
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id: Hash32([0x78; 32]),
                held_payment: None,
                drop_entry: Some(empty_drop),
                auto_onboard_account: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            },
            true,
        );
        assert!(!st.drops.contains_key(&did));

        // Revoked session state MUST be retained so revoked limited keys cannot be un-revoked.
        let sid = Hash32([0x79; 32]);
        st.apply_in_memory(
            WalRecord::UpsertSessionState {
                tx_id: Hash32([0x7A; 32]),
                state: StoredSessionState {
                    session_id: sid,
                    cumulative_spent: Amount::from_bits(40),
                    revoked: true,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert!(st.session_states.get(&sid).is_some_and(|s| s.revoked));

        assert_eq!(st.locked_contracts_total_bits, 0);
        let root_inc = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), root_inc);
    }
}
