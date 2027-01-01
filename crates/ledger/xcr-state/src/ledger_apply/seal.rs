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

//! OpenSeal, RecordSealCompute, RestoreReleaseHandover, RecordFastFinality, RecordEpochSettlement, and SetSignalTally.

use alloc::vec::Vec;
use xcr_primitives::{Address, Amount, EpochId, Hash32};

use crate::ledger_state::LedgerState;
use crate::release_handover::HandoverSummary;
use crate::state_leaves::{account_leaf_hash, fast_nullifier_key, miner_balance_leaf_hash};

impl LedgerState {
    pub(super) fn apply_open_seal(&mut self, epoch: EpochId, time_unix: u64) {
        // `[C-06]`: deterministically consume and clear `epoch_mutated_keys` whenever a seal
        // advances to a new epoch so per-epoch mutation tracking never leaks across epochs.
        if let Some(prev) = self.seal_clock
            && epoch > prev.epoch
            && !self.epoch_mutated_keys.is_empty()
        {
            let _ = self.take_epoch_state_diff_root();
        }
        self.seal_clock = Some(crate::account_spending::SealClock::at(epoch, time_unix));
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(super) fn apply_record_seal_compute(
        &mut self,
        epoch: EpochId,
        settled_fees: Amount,
        authors: Vec<(Address, u64)>,
        update_acc: bool,
    ) {
        self.apply_seal_compute_mem(epoch.0, settled_fees.bits(), &authors, update_acc);
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(super) fn apply_restore_release_handover(
        &mut self,
        summary: HandoverSummary,
        day_compute: Vec<(Address, u64)>,
        update_acc: bool,
    ) {
        self.apply_restore_release_handover_mem(summary, &day_compute, update_acc);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_record_fast_finality(
        &mut self,
        tx_id: Hash32,
        sender: Address,
        new_nonce: u64,
        new_balance: Amount,
        new_daily_spent: Amount,
        day_index: u64,
        recipient_stealth: Address,
        stealth_amount: Amount,
        fee_burned: Amount,
        nullifier: Option<Hash32>,
        epoch: EpochId,
        update_acc: bool,
    ) -> bool {
        if !fee_burned.is_zero() && !self.can_burn(epoch, fee_burned) {
            return false;
        }
        // `S-06`: Verify recipient stealth UTXO addition cannot overflow BEFORE mutating sender.
        if !stealth_amount.is_zero()
            && let Some(existing) = self.stealth_utxos.get(&recipient_stealth)
            && existing.checked_add(stealth_amount).is_none()
        {
            return false;
        }
        if let Some(sp) = self.accounts.get_mut(&sender) {
            let old_bal = sp.state.balance;
            let old_touched = sp.state.last_touched_epoch;
            let old_h = account_leaf_hash(&sender, &sp.public_key, &sp.state);
            sp.state.nonce = new_nonce;
            sp.state.balance = new_balance;
            sp.state.daily_spent = new_daily_spent;
            sp.state.current_day = day_index;
            sp.state.touch(epoch);
            let new_touched = sp.state.last_touched_epoch;
            self.accounts_total_bits = self
                .accounts_total_bits
                .saturating_sub(old_bal.bits())
                .saturating_add(new_balance.bits());
            if update_acc {
                let new_h = account_leaf_hash(&sender, &sp.public_key, &sp.state);
                self.state_tree.replace(Some(&old_h), Some(new_h));
            }
            self.update_dormancy_index(
                sender,
                Some((old_bal, old_touched)),
                Some((new_balance, new_touched)),
            );
            if !self.finalized_legacy_owners.is_empty()
                && self.finalized_legacy_owners.contains(&sender)
            {
                self.refresh_finalized_legacy_indices(sender);
            }
        }
        if !stealth_amount.is_zero()
            && !self.add_stealth_utxo_mem(recipient_stealth, stealth_amount, update_acc)
        {
            return false;
        }
        if !fee_burned.is_zero() && !self.apply_burn(epoch, fee_burned) {
            unreachable!("burn preconditions were verified before mutation");
        }
        if let Some(n) = nullifier {
            // Real fast-path payments (`sender != Address::ZERO`) namespace their
            // `innocence_nullifier` under `"XCR.STATE.FAST_NULLIFIER.V1"` (`08 CRIT-02`) so a
            // fast-path nullifier can never collide with vault, WOTS+, FORS, stealth, pool, or
            // contract nullifiers in `spent_nullifiers`. Synthetic compaction records emitted
            // with `sender == Address::ZERO` carry already-namespaced keys verbatim.
            let stored_nf = if sender != Address::from_bytes([0u8; 32]) {
                fast_nullifier_key(&n)
            } else {
                n
            };
            self.insert_nullifier_mem(stored_nf, update_acc);
        }
        if sender != Address::from_bytes([0u8; 32]) {
            // The epoch the payment was certified in, never the epoch this node has
            // reached: nodes apply a payment at different moments.
            self.touch_legacy_activity_mem(&sender, epoch.0, update_acc);
        }
        self.record_finalized_tx_at_mem(tx_id, epoch, update_acc);
        true
    }

    /// Returns `true` iff supply-tracked burn enforcement applies to direct `apply_in_memory`
    /// mutations (always `true` once any supply floor is active, any epoch has settled, or any
    /// supply/burn counter is non-zero).
    #[inline]
    pub(crate) fn burn_supply_enforced(&self, epoch: EpochId) -> bool {
        self.supply_floor_in_force(epoch)
            || self.settled_any
            || !self.circulating_supply.is_zero()
            || !self.total_burned.is_zero()
    }

    /// Returns `true` iff `record`'s immediate burn can be applied atomically to this ledger.
    pub(crate) fn can_apply_record_burn(&self, record: &crate::WalRecord) -> bool {
        let burn = record.immediate_burn_amount();
        if burn.is_zero() {
            return true;
        }
        match record {
            crate::WalRecord::RecordFastFinality { epoch, .. } => self.can_burn(*epoch, burn),
            _ => {
                let active_epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
                !self.burn_supply_enforced(active_epoch) || self.can_burn(active_epoch, burn)
            }
        }
    }

    /// Refuses any burn-bearing `WalRecord` whose immediate burn violates `legacy_supply_floor_bps`
    /// or would underflow `circulating_supply` / overflow `total_burned` (`06 HIGH-05`).
    ///
    /// Called by [`crate::WalEngine::validate_and_append_batch`] and WAL replay before any state
    /// mutation or frame write occurs.
    pub fn refuse_unburnable_record(
        &self,
        record: &crate::WalRecord,
    ) -> Result<(), EpochSettlementRefused> {
        let burn = record.immediate_burn_amount();
        if burn.is_zero() {
            return Ok(());
        }
        let epoch = match record {
            crate::WalRecord::RecordFastFinality { epoch, .. } => *epoch,
            _ => self.seal_clock.map_or(self.latest_epoch, |c| c.epoch),
        };
        if self.supply_floor_in_force(epoch) {
            self.guard_epoch_settlement(epoch, Amount::ZERO, burn)?;
        }
        if self.circulating_supply.checked_sub(burn).is_none()
            || self.total_burned.checked_add(burn).is_none()
        {
            return Err(EpochSettlementRefused(
                "record burn would underflow circulating supply or overflow total_burned",
            ));
        }
        Ok(())
    }

    /// Returns `true` iff `apply_burn` would succeed without modifying state.
    pub fn can_burn(&self, epoch: EpochId, fee_burned: Amount) -> bool {
        if fee_burned.is_zero() {
            return true;
        }
        if self.supply_floor_in_force(epoch)
            && self
                .guard_epoch_settlement(epoch, Amount::ZERO, fee_burned)
                .is_err()
        {
            return false;
        }
        self.circulating_supply.checked_sub(fee_burned).is_some()
            && self.total_burned.checked_add(fee_burned).is_some()
    }

    /// Applies `fee_burned` against `circulating_supply` and `total_burned` while enforcing the
    /// active `legacy_supply_floor_bps` and checked subtraction. Never clamps `circulating_supply`
    /// to zero while still incrementing `total_burned`. Returns `false` (leaving both counters
    /// untouched) if the burn would breach the supply floor or overflow/underflow.
    pub(crate) fn apply_burn(&mut self, epoch: EpochId, fee_burned: Amount) -> bool {
        if fee_burned.is_zero() {
            return true;
        }
        if self.supply_floor_in_force(epoch)
            && self
                .guard_epoch_settlement(epoch, Amount::ZERO, fee_burned)
                .is_err()
        {
            return false;
        }
        let (Some(next_circ), Some(next_burned)) = (
            self.circulating_supply.checked_sub(fee_burned),
            self.total_burned.checked_add(fee_burned),
        ) else {
            return false;
        };
        self.circulating_supply = next_circ;
        self.total_burned = next_burned;
        true
    }

    pub(super) fn apply_record_epoch_settlement(
        &mut self,
        epoch: EpochId,
        minted_emission: Amount,
        burned_fees: Amount,
        payouts: Vec<(Address, Amount)>,
        update_acc: bool,
    ) -> bool {
        let is_payout_continuation = self.settled_any
            && epoch == self.latest_epoch
            && minted_emission.is_zero()
            && burned_fees.is_zero()
            && !payouts.is_empty();
        if (self.settled_any || self.latest_epoch.0 > 0)
            && epoch <= self.latest_epoch
            && !is_payout_continuation
        {
            return false;
        }
        let Some(next_miner_balances) = self.checked_miner_payouts(&payouts) else {
            return false;
        };
        let (next_circulating, next_burned) = if self.supply_floor_in_force(epoch) {
            // A settlement that would burn through the floor, or that cannot conserve
            // minted and burned supply, is not applied. Callers that append refuse it first.
            if self
                .guard_epoch_settlement(epoch, minted_emission, burned_fees)
                .is_err()
            {
                return false;
            }
            let Some(next_circulating) = self
                .circulating_supply
                .checked_add(minted_emission)
                .and_then(|supply| supply.checked_sub(burned_fees))
            else {
                return false;
            };
            let Some(next_burned) = self.total_burned.checked_add(burned_fees) else {
                return false;
            };
            (next_circulating, next_burned)
        } else {
            let Some(gross) = self.circulating_supply.checked_add(minted_emission) else {
                return false;
            };
            let Some(next_circulating) = gross.checked_sub(burned_fees) else {
                return false;
            };
            let Some(next_burned) = self.total_burned.checked_add(burned_fees) else {
                return false;
            };
            (next_circulating, next_burned)
        };
        self.latest_epoch = epoch;
        self.settled_any = true;
        self.circulating_supply = next_circulating;
        self.total_burned = next_burned;
        for (addr, new_amt) in next_miner_balances {
            let old_amt = if new_amt.is_zero() {
                self.miner_balances.remove(&addr).unwrap_or(Amount::ZERO)
            } else {
                self.miner_balances
                    .insert(addr, new_amt)
                    .unwrap_or(Amount::ZERO)
            };
            self.miner_balances_total_bits = self
                .miner_balances_total_bits
                .saturating_sub(old_amt.bits())
                .saturating_add(new_amt.bits());
            if update_acc && new_amt != old_amt {
                let old_h = (!old_amt.is_zero()).then(|| miner_balance_leaf_hash(&addr, old_amt));
                let new_h = (!new_amt.is_zero()).then(|| miner_balance_leaf_hash(&addr, new_amt));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        // `S3-08`, `S3-11`, & `DA-P3-3`: Promote any pending intra-epoch shielded-pool live root
        // into the 4,096-epoch seal anchor ring, run deterministic bounded settled-legacy
        // compaction + cascaded estate-escrow pruning, and prune superseded fast-payment tx IDs on
        // the canonical `DAILY_ARCHIVAL_INTERVAL` cadence (not on payout continuation records) so
        // live seal execution and WAL replay always compute bit-identical `state_merkle_root()`
        // and `attested_snapshot_root`.
        if !is_payout_continuation {
            let _ = self.record_pq_pool_epoch_anchor(update_acc);
            let _ = self.apply_seal_legacy_and_escrow_hygiene_mem(
                epoch,
                crate::POST_SEAL_LEGACY_COMPACTION_BATCH,
                crate::POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH,
                update_acc,
            );
            if epoch
                .0
                .saturating_add(1)
                .is_multiple_of(crate::archival::DAILY_ARCHIVAL_INTERVAL)
            {
                let _ = self.prune_superseded_fast_tx_ids_mem(
                    crate::archival::MAX_RECENT_FAST_TX_IDS,
                    update_acc,
                );
                // `H-09`: Deterministic bounded daily pruning of inactive dust `miner_balances`
                // whenever `miner_balances` exceeds `MAX_HOT_MINER_BALANCES`, routing swept dust
                // into `dust_swept_bits` (which drips into the Security Endurance Pool) with zero
                // supply loss.
                let (_, swept_miner_bits) = self.prune_inactive_miner_balances(
                    Self::MAX_HOT_MINER_BALANCES,
                    Amount::from_bits(crate::archival::DUST_ACCOUNT_THRESHOLD_BITS),
                    Self::MAX_DAILY_MINER_PRUNE,
                    update_acc,
                );
                if swept_miner_bits > 0 {
                    let prev_dust = self.dust_swept_bits;
                    self.dust_swept_bits = prev_dust.saturating_add(swept_miner_bits);
                    if update_acc && self.dust_swept_bits != prev_dust {
                        let old_leaf = (prev_dust > 0)
                            .then(|| crate::archival::dust_swept_leaf_hash(prev_dust));
                        let new_leaf =
                            Some(crate::archival::dust_swept_leaf_hash(self.dust_swept_bits));
                        self.state_tree.replace(old_leaf.as_ref(), new_leaf);
                    }
                }
            }
        }
        true
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn apply_set_signal_tally(
        &mut self,
        last_epoch: Option<EpochId>,
        rows: Vec<(u16, u128, u128, Option<u64>, Option<u64>)>,
        update_acc: bool,
    ) {
        let next = crate::SignalTallyState { last_epoch, rows };
        if update_acc && self.signal_tally != next {
            let old_h = (!self.signal_tally.is_empty()).then(|| self.signal_tally.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.signal_tally = next;
    }

    pub(super) fn apply_set_holder_tally(
        &mut self,
        rows: Vec<(u16, u128, u128, u128)>,
        nullifiers: Vec<(u16, Hash32)>,
        update_acc: bool,
    ) {
        let next = crate::HolderTallyState { rows, nullifiers };
        if update_acc && self.holder_tally != next {
            let old_h = (!self.holder_tally.is_empty()).then(|| self.holder_tally.leaf_hash());
            let new_h = (!next.is_empty()).then(|| next.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.holder_tally = next;
    }

    /// Returns `true` iff `(version, nullifier)` has already voted in holder signalling via either
    /// `O(1)` incremental [`crate::WalRecord::RecordHolderSignal`] (`spent_nullifiers`) or legacy
    /// `holder_tally.nullifiers` (`S2-4.2`).
    #[inline]
    pub fn holder_signal_recorded(&self, version: u16, nullifier: &Hash32) -> bool {
        let key = crate::state_leaves::holder_signal_nullifier_key(version, nullifier);
        self.spent_nullifiers.contains(&key)
            || self
                .holder_tally
                .nullifiers
                .iter()
                .any(|&(v, nf)| v == version && nf == *nullifier)
    }

    /// Applies an `O(1)` incremental [`crate::WalRecord::RecordHolderSignal`] vote (`S2-4.2`),
    /// recording the domain-namespaced nullifier in `spent_nullifiers` and updating `holder_tally`
    /// with zero `1,024`/proposal or `8,192` lifetime voter caps.
    pub(super) fn apply_record_holder_signal(
        &mut self,
        version: u16,
        choice_yes: bool,
        weight_bits: u128,
        nullifier: Hash32,
        snapshot_pool_bits: u128,
        update_acc: bool,
    ) -> bool {
        if version == 0 || weight_bits == 0 || nullifier == Hash32::ZERO {
            return false;
        }
        if self.holder_signal_recorded(version, &nullifier) {
            return false;
        }
        let old_h =
            (update_acc && !self.holder_tally.is_empty()).then(|| self.holder_tally.leaf_hash());
        if let Some(row) = self.holder_tally.rows.iter_mut().find(|r| r.0 == version) {
            if choice_yes {
                row.1 = row.1.saturating_add(weight_bits);
            } else {
                row.2 = row.2.saturating_add(weight_bits);
            }
            if row.3 == 0 && snapshot_pool_bits > 0 {
                row.3 = snapshot_pool_bits;
            }
        } else {
            if self.holder_tally.rows.len() >= crate::wal_record::MAX_HOLDER_TALLY_ROWS {
                return false;
            }
            let (yes, no) = if choice_yes {
                (weight_bits, 0u128)
            } else {
                (0u128, weight_bits)
            };
            self.holder_tally
                .rows
                .push((version, yes, no, snapshot_pool_bits));
        }
        if update_acc {
            let new_h = Some(self.holder_tally.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        let key = crate::state_leaves::holder_signal_nullifier_key(version, &nullifier);
        self.insert_nullifier_mem(key, update_acc);
        true
    }

    pub(super) fn apply_set_fee_year(
        &mut self,
        trailing_fee_ems_bits: u128,
        unreplenished_archived_bits: u128,
        update_acc: bool,
    ) {
        if update_acc
            && (self.trailing_fee_ems_bits != trailing_fee_ems_bits
                || self.unreplenished_archived_bits != unreplenished_archived_bits)
        {
            let old_h = self.fee_year_leaf();
            let new_h = Self::fee_year_leaf_of(trailing_fee_ems_bits, unreplenished_archived_bits);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.trailing_fee_ems_bits = trailing_fee_ems_bits;
        self.unreplenished_archived_bits = unreplenished_archived_bits;
    }

    pub(super) fn apply_set_work_rate(
        &mut self,
        work_per_credit_micros_ema: u128,
        last_verified_work: u128,
        last_distributed_bits: u128,
        update_acc: bool,
    ) {
        if update_acc
            && (self.work_per_credit_micros_ema != work_per_credit_micros_ema
                || self.last_epoch_verified_work != last_verified_work
                || self.last_epoch_distributed_bits != last_distributed_bits)
        {
            let old_h = self.work_rate_leaf();
            let new_h = Self::work_rate_leaf_of(
                work_per_credit_micros_ema,
                last_verified_work,
                last_distributed_bits,
            );
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.work_per_credit_micros_ema = work_per_credit_micros_ema;
        self.last_epoch_verified_work = last_verified_work;
        self.last_epoch_distributed_bits = last_distributed_bits;
    }

    pub(super) fn apply_set_forwarding_phi(&mut self, phi_bytes: [u8; 44], update_acc: bool) {
        let next = Some(phi_bytes);
        if update_acc && self.forwarding_phi_bytes != next {
            let old_h = self.forwarding_phi_leaf();
            let new_h = Self::forwarding_phi_leaf_of(next.as_ref());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.forwarding_phi_bytes = next;
    }

    pub(super) fn apply_set_epoch_difficulty(&mut self, difficulty_q8: u32, update_acc: bool) {
        if update_acc && self.last_epoch_difficulty_q8 != difficulty_q8 {
            let old_h = self.epoch_difficulty_leaf();
            let new_h = Self::epoch_difficulty_leaf_of(difficulty_q8);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.last_epoch_difficulty_q8 = difficulty_q8;
    }

    pub(super) fn apply_set_lane_fee_market(
        &mut self,
        market: crate::StoredLaneFeeMarket,
        update_acc: bool,
    ) {
        let next = Some(market);
        if update_acc && self.lane_fee_market != next {
            let old_h = self.lane_fee_market_leaf();
            let new_h = Some(market.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.lane_fee_market = next;
    }

    pub(super) fn apply_restore_finalized_tx_order(
        &mut self,
        entries: Vec<(EpochId, Hash32)>,
        update_acc: bool,
    ) {
        for (epoch, tx_id) in entries {
            if tx_id == crate::snapshot::SNAPSHOT_NO_ANCHOR_TX_ID {
                continue;
            }
            self.finalized_txs.insert(tx_id);
            if self.finalized_tx_order.insert((epoch, tx_id)) && update_acc {
                let _ =
                    self.state_tree
                        .try_insert(crate::state_leaves::finalized_tx_order_leaf_hash(
                            epoch, &tx_id,
                        ));
            }
        }
    }
}

/// A settlement the supply floor refused: it would not conserve minted and burned supply, or it
/// would burn circulating supply through the floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochSettlementRefused(&'static str);

impl core::fmt::Display for EpochSettlementRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for EpochSettlementRefused {}

impl LedgerState {
    fn supply_floor_in_force(&self, epoch: EpochId) -> bool {
        self.legacy_supply_floor_bps != 0 && epoch.0 >= self.legacy_supply_floor_from_epoch
    }

    fn checked_miner_payouts(
        &self,
        payouts: &[(Address, Amount)],
    ) -> Option<alloc::collections::BTreeMap<Address, Amount>> {
        let mut next = alloc::collections::BTreeMap::new();
        for &(addr, amt) in payouts {
            let cur = next
                .get(&addr)
                .copied()
                .or_else(|| self.miner_balances.get(&addr).copied())
                .unwrap_or(Amount::ZERO);
            next.insert(addr, cur.checked_add(amt)?);
        }
        Some(next)
    }

    /// Refuses `record` when it is a settlement the supply floor will not apply, or when any
    /// miner payout or supply counter would overflow. Other records pass.
    pub fn refuse_epoch_settlement(
        &self,
        record: &crate::WalRecord,
    ) -> Result<(), EpochSettlementRefused> {
        let crate::WalRecord::RecordEpochSettlement {
            epoch,
            minted_emission,
            burned_fees,
            payouts,
            ..
        } = record
        else {
            return Ok(());
        };
        let is_payout_continuation = self.settled_any
            && *epoch == self.latest_epoch
            && minted_emission.is_zero()
            && burned_fees.is_zero()
            && !payouts.is_empty();
        if (self.settled_any || self.latest_epoch.0 > 0)
            && *epoch <= self.latest_epoch
            && !is_payout_continuation
        {
            return Err(EpochSettlementRefused(
                "epoch settlement epoch must strictly advance",
            ));
        }
        let gross = self.circulating_supply.checked_add(*minted_emission);
        if self.checked_miner_payouts(payouts).is_none()
            || gross.is_none()
            || gross.and_then(|g| g.checked_sub(*burned_fees)).is_none()
            || self.total_burned.checked_add(*burned_fees).is_none()
        {
            return Err(EpochSettlementRefused(
                "epoch settlement balance or supply overflow",
            ));
        }
        self.guard_epoch_settlement(*epoch, *minted_emission, *burned_fees)
    }

    fn guard_epoch_settlement(
        &self,
        epoch: EpochId,
        minted_emission: Amount,
        burned_fees: Amount,
    ) -> Result<(), EpochSettlementRefused> {
        if !self.supply_floor_in_force(epoch) {
            return Ok(());
        }
        let circulating = self.circulating_supply.bits();
        let burned_before = self.total_burned.bits();
        let minted = minted_emission.bits();
        let burn = burned_fees.bits();
        let Some(gross) = circulating.checked_add(minted) else {
            return Err(EpochSettlementRefused(
                "epoch settlement does not conserve supply",
            ));
        };
        if burn > gross
            || self
                .circulating_supply
                .checked_add(minted_emission)
                .is_none()
            || self.total_burned.checked_add(burned_fees).is_none()
        {
            return Err(EpochSettlementRefused(
                "epoch settlement does not conserve supply",
            ));
        }
        let circulating_after = gross - burn;
        let Some(issued_after) = gross.checked_add(burned_before) else {
            return Err(EpochSettlementRefused(
                "epoch settlement does not conserve supply",
            ));
        };
        let floor = xcr_primitives::U256::mul_div_floor_saturating(
            issued_after,
            u128::from(self.legacy_supply_floor_bps),
            10_000,
        );
        if burn > 0 && circulating_after < floor {
            return Err(EpochSettlementRefused(
                "epoch settlement would push circulating supply through the floor",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod supply_floor_tests {
    use xcr_primitives::{Amount, EpochId};

    use crate::LedgerState;
    use crate::WalRecord;

    fn settlement(minted: u128, burned: u128) -> WalRecord {
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(minted),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::from_bits(burned),
            payouts: Vec::new(),
        }
    }

    #[test]
    fn over_burn_and_backward_epoch_are_rejected_without_clamping() {
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10);
        assert!(ledger.refuse_epoch_settlement(&settlement(5, 100)).is_err());
        assert!(!ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(5),
            Amount::from_bits(100),
            Vec::new(),
            false,
        ));
        assert_eq!(ledger.circulating_supply, Amount::from_bits(10));
        assert!(ledger.total_burned.is_zero());
        assert_eq!(ledger.latest_epoch, EpochId(0));

        assert!(ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(5),
            Amount::from_bits(5),
            Vec::new(),
            false,
        ));
        assert_eq!(ledger.latest_epoch, EpochId(1));
        assert!(!ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(1),
            Amount::ZERO,
            Vec::new(),
            false,
        ));
        assert!(!ledger.apply_record_epoch_settlement(
            EpochId(0),
            Amount::from_bits(1),
            Amount::ZERO,
            Vec::new(),
            false,
        ));
    }

    #[test]
    fn floor_rejects_a_burn_through_half_without_zeroing_supply() {
        let mut ledger = LedgerState::new();
        ledger.legacy_supply_floor_bps = 5_000;
        ledger.circulating_supply = Amount::from_bits(100);
        ledger.total_burned = Amount::from_bits(100);
        let refused = ledger.refuse_epoch_settlement(&settlement(10, 80));
        assert_eq!(
            refused,
            Err(super::EpochSettlementRefused(
                "epoch settlement would push circulating supply through the floor",
            ))
        );
        ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(10),
            Amount::from_bits(80),
            Vec::new(),
            false,
        );
        assert_eq!(ledger.circulating_supply, Amount::from_bits(100));
        assert_eq!(ledger.total_burned, Amount::from_bits(100));
        assert_eq!(ledger.latest_epoch, EpochId(0));
    }

    #[test]
    fn floor_rejects_a_burn_that_does_not_conserve_supply() {
        let mut ledger = LedgerState::new();
        ledger.legacy_supply_floor_bps = 5_000;
        ledger.circulating_supply = Amount::from_bits(40);
        assert!(
            ledger
                .refuse_epoch_settlement(&settlement(10, 1_000))
                .is_err()
        );
        ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::from_bits(10),
            Amount::from_bits(1_000),
            Vec::new(),
            false,
        );
        assert_eq!(ledger.circulating_supply, Amount::from_bits(40));
        assert!(ledger.total_burned.is_zero());
    }

    #[test]
    fn floor_allows_a_burn_that_stays_at_or_above_half() {
        let mut ledger = LedgerState::new();
        ledger.legacy_supply_floor_bps = 5_000;
        ledger.circulating_supply = Amount::from_bits(100);
        assert!(ledger.refuse_epoch_settlement(&settlement(0, 40)).is_ok());
        ledger.apply_record_epoch_settlement(
            EpochId(1),
            Amount::ZERO,
            Amount::from_bits(40),
            Vec::new(),
            false,
        );
        assert_eq!(ledger.circulating_supply, Amount::from_bits(60));
        assert_eq!(ledger.total_burned, Amount::from_bits(40));
    }

    #[test]
    fn floor_guard_handles_u128_extremes_without_panicking() {
        // Case 1: `issued_after * legacy_supply_floor_bps` would overflow `u128` (`1 << 116 * 5000 > u128::MAX`).
        let mut ledger = LedgerState::new();
        ledger.legacy_supply_floor_bps = 5_000;
        let huge = 1u128 << 116;
        assert_eq!(
            ledger.refuse_epoch_settlement(&settlement(huge, huge - 1)),
            Err(super::EpochSettlementRefused(
                "epoch settlement would push circulating supply through the floor",
            ))
        );
        assert!(
            ledger
                .refuse_epoch_settlement(&settlement(huge, huge / 2))
                .is_ok()
        );

        // Case 2: `gross + burned_before > u128::MAX` while `circulating + minted` and `burned + burn` fit.
        let mut overflow_issued = LedgerState::new();
        overflow_issued.legacy_supply_floor_bps = 5_000;
        overflow_issued.circulating_supply = Amount::from_bits(u128::MAX - 10);
        overflow_issued.total_burned = Amount::from_bits(100);
        assert_eq!(
            overflow_issued.refuse_epoch_settlement(&settlement(5, 1)),
            Err(super::EpochSettlementRefused(
                "epoch settlement does not conserve supply",
            ))
        );

        // Case 3: `bps > 10_000` at `u128::MAX` saturates floor cleanly without overflow.
        let mut over_bps = LedgerState::new();
        over_bps.legacy_supply_floor_bps = u16::MAX;
        over_bps.circulating_supply = Amount::from_bits(u128::MAX);
        assert_eq!(
            over_bps.refuse_epoch_settlement(&settlement(0, 1)),
            Err(super::EpochSettlementRefused(
                "epoch settlement would push circulating supply through the floor",
            ))
        );

        // Case 4: Hostile WAL bytes replayed via `from_replayed_wal_bytes_with_supply_floor` fail closed.
        let mut wal_bytes = crate::WAL_MAGIC.to_vec();
        crate::disk_formats::encode_wal_record_frame_into(
            &settlement(huge, huge - 1),
            1,
            &mut wal_bytes,
        )
        .expect("encode settlement record");
        let replay =
            crate::WalEngine::from_replayed_wal_bytes_with_supply_floor(&wal_bytes, None, 5_000, 0);
        assert!(matches!(
            replay,
            Err(crate::WalReplayError::EpochSettlementRefused { .. })
        ));
    }

    #[test]
    fn fast_path_nullifiers_are_domain_namespaced_and_rollback_cleanly_crit_02() {
        use xcr_primitives::{Address, Hash32};

        let mut ledger = LedgerState::new();
        let sender = Address::from_bytes([0x31; 32]);
        let shared_nf = Hash32([0xAB; 32]);
        let namespaced_nf = crate::fast_nullifier_key(&shared_nf);
        assert_ne!(namespaced_nf, shared_nf);

        let fast_rec = WalRecord::RecordFastFinality {
            tx_id: Hash32([0x41; 32]),
            sender,
            new_nonce: 1,
            new_balance: Amount::ZERO,
            new_daily_spent: Amount::ZERO,
            day_index: 1,
            recipient_stealth: Address::from_bytes([0x32; 32]),
            stealth_amount: Amount::ZERO,
            fee_burned: Amount::ZERO,
            fee_worker: Amount::ZERO,
            nullifier: Some(shared_nf),
            epoch: EpochId(5),
        };

        // Undo rollback MUST remove the domain-namespaced fast nullifier bit-for-bit.
        let root_before = ledger.state_merkle_root();
        let mut undo = crate::LedgerUndoLog::begin(&ledger);
        undo.apply_in_memory(&mut ledger, fast_rec.clone(), true);
        assert!(ledger.spent_nullifiers.contains(&namespaced_nf));
        assert!(!ledger.spent_nullifiers.contains(&shared_nf));
        assert_ne!(ledger.state_merkle_root(), root_before);
        undo.rollback(&mut ledger);
        assert!(!ledger.spent_nullifiers.contains(&namespaced_nf));
        assert_eq!(ledger.state_merkle_root(), root_before);

        // Apply for real and verify zero collision with a raw/contract/pool nullifier sharing
        // the same 32-byte digest!
        ledger.apply_in_memory(fast_rec, true);
        assert!(ledger.spent_nullifiers.contains(&namespaced_nf));
        assert!(!ledger.spent_nullifiers.contains(&shared_nf));

        ledger.insert_nullifier_mem(shared_nf, true);
        assert!(ledger.spent_nullifiers.contains(&namespaced_nf));
        assert!(ledger.spent_nullifiers.contains(&shared_nf));

        // Synthetic compaction record (`sender == Address::ZERO`) preserves an already-namespaced
        // key verbatim (never double-hashing!).
        let synthetic_key = Hash32([0xCD; 32]);
        ledger.apply_in_memory(
            WalRecord::RecordFastFinality {
                tx_id: Hash32([0x42; 32]),
                sender: Address::from_bytes([0u8; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: Address::from_bytes([0u8; 32]),
                stealth_amount: Amount::ZERO,
                fee_burned: Amount::ZERO,
                fee_worker: Amount::ZERO,
                nullifier: Some(synthetic_key),
                epoch: EpochId(5),
            },
            true,
        );
        assert!(ledger.spent_nullifiers.contains(&synthetic_key));
        assert!(
            !ledger
                .spent_nullifiers
                .contains(&crate::fast_nullifier_key(&synthetic_key))
        );

        let expected = ledger.state_merkle_root();
        ledger.recompute_state_tree();
        assert_eq!(ledger.state_merkle_root(), expected);
    }
}
