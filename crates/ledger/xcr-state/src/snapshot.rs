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

//! Consensus-critical snapshot serialization, closed-contract pruning, and account-debit analysis.
//!
//! Keeping these rules inside `xcr-state` ensures that WAL compaction, catch-up sync, attested
//! snapshot commitments, and spend-guard enforcement all share one canonical implementation.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_primitives::{Address, Amount, Hash32};

use crate::archival::ArchiveRecord;
use crate::ledger_state::LedgerState;
use crate::records::{StoredAccount, StoredOrder};
use crate::wal_record::WalRecord;

/// Retention window (`30 days`) for closed channels, pledges, and offline allowances before
/// pruning from hot RAM.
pub const CLOSED_CONTRACT_RETENTION_SECS: u64 = 30 * 86_400;

/// Non-polluting sentinel `tx_id` used ONLY when snapshotting anchored contract tables on a
/// ledger whose `spent_nullifiers` set is empty (`S-05`). Never inserted into `spent_nullifiers`
/// or `finalized_txs`, and rejected on replay if paired with any balance update, burn, or
/// auto-onboard.
pub const SNAPSHOT_NO_ANCHOR_TX_ID: Hash32 = Hash32(*b"XCR.SNAPSHOT.NO_ANCHOR.SENTINEL!");

/// Grace window (`1 hour`) after HTLC expiry during which settled HTLC records remain in hot RAM
/// so counterparties can inspect revealed preimages before pruning.
pub const HTLC_PREIMAGE_GRACE_SECS: u64 = 3_600;

impl LedgerState {
    /// Returns the deterministic default anchor transaction ID used to bind anchored contract
    /// snapshot records during WAL compaction and catch-up sync (preferring an ID present in both
    /// `finalized_txs` and `spent_nullifiers`, falling back to the lowest `spent_nullifiers` entry).
    #[inline]
    pub fn default_snapshot_anchor(&self) -> Option<Hash32> {
        self.finalized_txs
            .iter()
            .find(|tx| self.spent_nullifiers.contains(tx))
            .copied()
            .or_else(|| self.spent_nullifiers.iter().next().copied())
    }

    /// Evicts settled/expired contract records (`closed orders`, `closed PayChans`, `spent
    /// ScriptVaults`, `finalized GroupPledges`, `0-unit AssetBalances`, and `settled HTLCs` past
    /// `htlc_preimage_grace_secs`) from hot RAM while preserving the exact 256-bit
    /// `state_merkle_root()` and keeping [`Self::open_order_index`] strictly synchronized with
    /// [`Self::book_orders`] (`WAL Audit M-5`).
    pub fn prune_closed_contracts(
        &mut self,
        now_unix: u64,
        htlc_preimage_grace_secs: u64,
    ) -> usize {
        let mut evicted = 0usize;

        let before = self.htlcs.len();
        let bonds = &self.state_bond_locks;
        self.htlcs.retain(|id, h| {
            h.status == 0
                || now_unix < h.expiry_unix.saturating_add(htlc_preimage_grace_secs)
                || bonds.get(id).copied().unwrap_or(0) > 0
        });
        evicted += before - self.htlcs.len();

        let before = self.pay_channels.len();
        let bonds = &self.state_bond_locks;
        self.pay_channels.retain(|id, ch| {
            !ch.closed
                || now_unix
                    < ch.expiry_unix
                        .saturating_add(CLOSED_CONTRACT_RETENTION_SECS)
                || bonds.get(id).copied().unwrap_or(0) > 0
        });
        evicted += before - self.pay_channels.len();

        let before = self.script_vaults.len();
        let bonds = &self.state_bond_locks;
        self.script_vaults
            .retain(|id, sv| !sv.spent || bonds.get(id).copied().unwrap_or(0) > 0);
        evicted += before - self.script_vaults.len();

        let before = self.asset_balances.len();
        self.asset_balances.retain(|_, &mut u| u > 0);
        evicted += before - self.asset_balances.len();

        let before = self.group_pledges.len();
        let bonds = &self.state_bond_locks;
        self.group_pledges.retain(|id, c| {
            c.status == 0
                || now_unix
                    < c.deadline_unix
                        .saturating_add(CLOSED_CONTRACT_RETENTION_SECS)
                || bonds.get(id).copied().unwrap_or(0) > 0
        });
        evicted += before - self.group_pledges.len();
        evicted += self.prune_milestone_pledges(now_unix, CLOSED_CONTRACT_RETENTION_SECS);

        let before = self.book_orders.len();
        let mut pruned_dex_escrow = 0u128;
        let open_order_index = &mut self.open_order_index;
        let bonds = &self.state_bond_locks;
        self.book_orders.retain(|id, o| {
            let keep =
                (!o.closed && o.remaining_units > 0) || bonds.get(id).copied().unwrap_or(0) > 0;
            if !keep {
                // WAL Audit M-5: remove pruned orders from the `O(log N)` price-time index so
                // `open_order_index` can never retain stale keys for evicted `book_orders`.
                open_order_index.remove(&Self::order_index_key(o));
                if !o.closed {
                    pruned_dex_escrow = pruned_dex_escrow.saturating_add(o.escrowed_xcr.bits());
                }
            }
            keep
        });
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(pruned_dex_escrow);
        let dex_evicted = before - self.book_orders.len();
        if dex_evicted > 0 {
            let highest_live = self
                .book_orders
                .values()
                .map(|o| o.seq_priority)
                .max()
                .unwrap_or(0);
            // Never reset `max_order_seq` downward when closed orders are evicted (`STATE-04`).
            self.max_order_seq = self.max_order_seq.max(highest_live);
        }
        // Rebuild `open_order_index` if any active-count drift occurred.
        let active_order_count = self
            .book_orders
            .values()
            .filter(|o| !o.closed && o.remaining_units > 0)
            .count();
        if self.open_order_index.len() != active_order_count {
            self.rebuild_open_order_index();
        }
        evicted += dex_evicted;

        let before = self.amm_lp_shares.len();
        self.amm_lp_shares.retain(|_, &mut s| s > 0);
        evicted += before - self.amm_lp_shares.len();

        let cur_day = now_unix / 86_400;
        // Prune expired free-transfer slots through `LedgerState` so `state_tree` stays synchronized (`STATE-01`).
        evicted += self.prune_free_transfers_before_day(cur_day);

        let before = self.held_payments.len();
        let bonds = &self.state_bond_locks;
        self.held_payments
            .retain(|id, c| !c.closed || bonds.get(id).copied().unwrap_or(0) > 0);
        evicted += before - self.held_payments.len();

        let before = self.drops.len();
        let bonds = &self.state_bond_locks;
        self.drops
            .retain(|id, rp| rp.remaining_claims > 0 || bonds.get(id).copied().unwrap_or(0) > 0);
        evicted += before - self.drops.len();

        // Closed allowances stay a month for wallets checking on their payments.
        evicted += self.prune_offline_allowances(now_unix, CLOSED_CONTRACT_RETENTION_SECS);

        let before = self.cancellable_sends.len();
        let bonds = &self.state_bond_locks;
        self.cancellable_sends
            .retain(|id, s| s.is_pending() || bonds.get(id).copied().unwrap_or(0) > 0);
        let sends_evicted = before - self.cancellable_sends.len();
        if sends_evicted > 0 {
            self.rebuild_cancellable_sends_index();
        }
        evicted += sends_evicted;

        let before = self.recurring_mandates.len();
        let bonds = &self.state_bond_locks;
        self.recurring_mandates
            .retain(|id, m| !m.closed || bonds.get(id).copied().unwrap_or(0) > 0);
        evicted += before - self.recurring_mandates.len();

        if evicted > 0 {
            self.rebuild_contract_secondary_indices();
        }

        evicted
    }

    /// Appends canonical [`WalRecord::RecordExtensionEntry`] snapshot records for every registered
    /// extension rollup in ascending `extension_id` order.
    pub fn push_extensions_snapshot(&self, out: &mut Vec<WalRecord>) {
        for &entry in self.extensions.values() {
            out.push(WalRecord::RecordExtensionEntry { entry });
        }
    }

    /// Appends canonical [`WalRecord::SetExtensionLocked`] snapshot records for every non-zero
    /// turnstile locked balance in ascending `(extension_id, asset_id)` order.
    pub fn push_extension_locked_snapshot(&self, out: &mut Vec<WalRecord>) {
        for (&(extension_id, asset_id), &amount) in &self.extension_locked {
            if !amount.is_zero() {
                out.push(WalRecord::SetExtensionLocked {
                    extension_id,
                    asset_id,
                    amount,
                });
            }
        }
    }

    /// Streams every contract, shielded-pool, archival, and state-extension snapshot
    /// [`WalRecord`] in canonical order using `O(1)` extra RAM (`HI-16` / `DM-A3`).
    ///
    /// Applying the emitted records (via [`Self::apply_snapshot_record`]) to a ledger that already
    /// holds the accounts, stealth UTXOs, miner balances, and spent nullifiers rebuilds the full
    /// contract, archival, shielded-pool, and extension state with bit-identical
    /// `state_merkle_root()` and `state_commitment_true_384()`.
    pub fn for_each_contract_snapshot_record<E, F>(
        &self,
        anchor: Option<Hash32>,
        mut emit: F,
    ) -> Result<(), E>
    where
        F: FnMut(WalRecord) -> Result<(), E>,
    {
        const CONTRACT_CHUNK: usize = 32;
        let mut sub_buf: Vec<WalRecord> = Vec::new();
        let flush_sub = |buf: &mut Vec<WalRecord>, emit: &mut F| -> Result<(), E> {
            for rec in buf.drain(..) {
                emit(rec)?;
            }
            Ok(())
        };

        for (&owner, vault) in &self.vaults {
            let rec = if vault.pending.is_empty() && vault.next_withdrawal_id == 1 {
                WalRecord::UpsertVault {
                    owner,
                    timelock_ms: vault.timelock_ms,
                    balance: vault.balance,
                    guardian_threshold: vault.guardian_threshold,
                    pq_guardian_root: vault.pq_guardian_root,
                }
            } else {
                WalRecord::UpsertVaultState {
                    tx_id: None,
                    owner,
                    vault: vault.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                }
            };
            emit(rec)?;
        }
        for htlc in self.htlcs.values() {
            emit(WalRecord::UpsertHtlc {
                htlc: htlc.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
        for ch in self.pay_channels.values().filter(|c| !c.closed) {
            emit(WalRecord::UpsertPayChan {
                channel: ch.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
        for sv in self.script_vaults.values().filter(|v| !v.spent) {
            emit(WalRecord::UpsertScriptVault {
                vault: sv.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
        if !self.pq_pool_fast.is_empty() {
            for rec in self.pq_pool_fast.to_snapshot_records() {
                emit(rec)?;
            }
        }
        if !self.signal_tally.is_empty() {
            emit(self.signal_tally.to_record())?;
        }
        if !self.holder_tally.is_empty() {
            emit(self.holder_tally.to_record())?;
        }
        let anchor_tx = anchor.unwrap_or(SNAPSHOT_NO_ANCHOR_TX_ID);
        {
            for st in self.session_states.values() {
                emit(WalRecord::UpsertSessionState {
                    tx_id: anchor_tx,
                    state: st.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for a in self.tokens.values() {
                emit(WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: Some(a.clone()),
                    balance_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            let mut bal_chunk: Vec<(Address, Hash32, u64)> = Vec::with_capacity(CONTRACT_CHUNK);
            for (&(o, aid), &u) in self.asset_balances.iter().filter(|&(_, &u)| u > 0) {
                bal_chunk.push((o, aid, u));
                if bal_chunk.len() == CONTRACT_CHUNK {
                    emit(WalRecord::UpsertToken {
                        tx_id: anchor_tx,
                        asset: None,
                        balance_updates: core::mem::take(&mut bal_chunk),
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    })?;
                    bal_chunk.reserve(CONTRACT_CHUNK);
                }
            }
            if !bal_chunk.is_empty() {
                emit(WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: None,
                    balance_updates: bal_chunk,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for c in self.group_pledges.values().filter(|c| c.status == 0) {
                emit(WalRecord::UpsertGroupPledge {
                    tx_id: anchor_tx,
                    group_pledge: c.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            let mut order_chunk: Vec<StoredOrder> = Vec::with_capacity(CONTRACT_CHUNK);
            for ord in self
                .book_orders
                .values()
                .filter(|o| !o.closed && o.remaining_units > 0)
            {
                order_chunk.push(ord.clone());
                if order_chunk.len() == CONTRACT_CHUNK {
                    emit(WalRecord::UpsertOrderBook {
                        tx_id: anchor_tx,
                        order_updates: core::mem::take(&mut order_chunk),
                        asset_updates: Vec::new(),
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    })?;
                    order_chunk.reserve(CONTRACT_CHUNK);
                }
            }
            if !order_chunk.is_empty() {
                emit(WalRecord::UpsertOrderBook {
                    tx_id: anchor_tx,
                    order_updates: order_chunk,
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            if let Some(rec) = self.order_seq_snapshot_record(anchor_tx) {
                emit(rec)?;
            }
            for h in self.handles.values() {
                emit(WalRecord::UpsertHandle {
                    tx_id: anchor_tx,
                    handle: h.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for (&(owner, lid), &lseq) in &self.lane_nonces {
                emit(WalRecord::UpsertLaneOrBundle {
                    tx_id: anchor_tx,
                    lane_update: Some((owner, lid, lseq)),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for art in self.deeds.values() {
                emit(WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: Some(art.clone()),
                    endorsement: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for att in self.endorsements.values() {
                emit(WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: None,
                    endorsement: Some(att.clone()),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for prop in self.polls.values() {
                emit(WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: Some(prop.clone()),
                    delegate_update: None,
                    shield: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for (&del, &delegate) in &self.poll_delegations {
                emit(WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: Some((del, delegate)),
                    shield: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for sh in self.deposit_filters.values() {
                emit(WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: None,
                    shield: Some(sh.clone()),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
        }
        // `SnapshotPqPool` requires no anchor transaction ID; emit it in its exact canonical slot
        // (right after `deposit_filters`, right before `liquidity_pools`). Only non-frozen rolling
        // anchors are emitted here in exact FIFO insertion order (`[C-08]`) because frozen era
        // roots are carried losslessly by `push_archive_snapshot` (`ArchiveRecord::StateSnapshot`),
        // ensuring post-compaction and snapshot-synced nodes perform identical FIFO eviction on
        // shielded tx #4,097.
        let rolling_roots: Vec<Hash32> = self.rolling_pq_pool_roots_fifo();
        if !self.pq_pool_notes.is_empty()
            || !self.pq_pool_balance.is_zero()
            || !self.pq_pool_frontier.is_empty()
            || !rolling_roots.is_empty()
        {
            // `DA-P5-1`: Emit `notes` (`chunks(8)`, `<= 34 KiB` even with 4,096-B V3 OMR notes)
            // and `roots` (`chunks(1024)`, `<= 34 KiB`) as SEPARATE records — NEVER zip both into
            // the same `SnapshotPqPool` record — so every emitted record stays `<= 64 KiB`.
            if self.pq_pool_notes.is_empty() && rolling_roots.is_empty() {
                emit(WalRecord::SnapshotPqPool {
                    nullifiers: Vec::new(),
                    notes: Vec::new(),
                    roots: Vec::new(),
                    frontier: self.pq_pool_frontier.clone(),
                    pool_balance: self.pq_pool_balance,
                })?;
            } else {
                for note_chunk in self.pq_pool_notes.chunks(8) {
                    emit(WalRecord::SnapshotPqPool {
                        nullifiers: Vec::new(),
                        notes: note_chunk.to_vec(),
                        roots: Vec::new(),
                        frontier: self.pq_pool_frontier.clone(),
                        pool_balance: self.pq_pool_balance,
                    })?;
                }
                for root_chunk in rolling_roots.chunks(1_024) {
                    emit(WalRecord::SnapshotPqPool {
                        nullifiers: Vec::new(),
                        notes: Vec::new(),
                        roots: root_chunk.to_vec(),
                        frontier: self.pq_pool_frontier.clone(),
                        pool_balance: self.pq_pool_balance,
                    })?;
                }
            }
        }
        // Emit any pending intra-epoch live root (`S3-08`, `CR-06`) separately so it restores into
        // `pq_pool_live_root` + `pq_pool_roots` + its dedicated `PQ_POOL_LIVE_ROOT` leaf without
        // occupying an extra slot in the `4,096`-epoch seal anchor ring (`pq_pool_recent_roots`).
        if let Some(live_root) = self.pq_pool_live_root
            && !self.pq_pool_frozen_era_roots.contains(&live_root)
        {
            emit(WalRecord::SetPqPoolLiveRoot { root: live_root })?;
        }
        // Emit decoupled shielded-pool metadata (`total_notes`, `active_era`, `note_acc`,
        // `backup_root_384`, retired era roots, revival nullifiers) AFTER `SnapshotPqPool` so
        // replay sets exact `pq_pool_total_notes` even when old notes were pruned from hot RAM.
        self.push_pq_pool_meta_snapshot(&mut sub_buf);
        flush_sub(&mut sub_buf, &mut emit)?;
        // Emit the active-era incremental `O(32)` clean-origin `NoteFrontier` (`CR-05`, `RA1-L4`)
        // AFTER `SnapshotPqPool` + `SetPqPoolMeta` whenever either `pq_pool_clean_frontier` OR
        // `pq_pool_notes` is non-empty, so an explicitly cleared clean frontier round-trips with
        // identical `state_merkle_root()` after `SnapshotPqPool` replays its hot notes.
        if !self.pq_pool_clean_frontier.is_empty() || !self.pq_pool_notes.is_empty() {
            emit(WalRecord::SetPqPoolCleanFrontier {
                frontier: self.pq_pool_clean_frontier.clone(),
            })?;
        }
        {
            for pool in self.liquidity_pools.values() {
                if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0
                {
                    match pool.curve {
                        xcr_contracts::amm_pools::PoolCurve::ConstantProduct => {
                            emit(WalRecord::UpsertLiquidityPool {
                                tx_id: anchor_tx,
                                pool: Some(pool.clone()),
                                lp_updates: Vec::new(),
                                order_updates: Vec::new(),
                                asset_updates: Vec::new(),
                                account_updates: Vec::new(),
                                fee_burned: Amount::ZERO,
                            })?;
                        }
                        xcr_contracts::amm_pools::PoolCurve::StableSwap { .. } => {
                            emit(WalRecord::UpsertLiquidityPoolV2 {
                                tx_id: anchor_tx,
                                pool: Some(pool.clone()),
                                lp_updates: Vec::new(),
                                order_updates: Vec::new(),
                                asset_updates: Vec::new(),
                                account_updates: Vec::new(),
                                fee_burned: Amount::ZERO,
                            })?;
                        }
                    }
                }
            }
            let mut lp_chunk: Vec<(Address, Hash32, u128)> = Vec::with_capacity(CONTRACT_CHUNK);
            for (&(o, aid), &s) in self.amm_lp_shares.iter().filter(|&(_, &s)| s > 0) {
                lp_chunk.push((o, aid, s));
                if lp_chunk.len() == CONTRACT_CHUNK {
                    emit(WalRecord::UpsertLiquidityPool {
                        tx_id: anchor_tx,
                        pool: None,
                        lp_updates: core::mem::take(&mut lp_chunk),
                        order_updates: Vec::new(),
                        asset_updates: Vec::new(),
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    })?;
                    lp_chunk.reserve(CONTRACT_CHUNK);
                }
            }
            if !lp_chunk.is_empty() {
                emit(WalRecord::UpsertLiquidityPool {
                    tx_id: anchor_tx,
                    pool: None,
                    lp_updates: lp_chunk,
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for (feed, reps) in &self.price_feeds {
                for (&rep, &(price, ts)) in reps {
                    emit(WalRecord::UpsertPriceOrFreeTransfer {
                        tx_id: anchor_tx,
                        oracle_report: Some((feed.clone(), rep, price, ts)),
                        free_slot: None,
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    })?;
                }
            }
            for (&(snd, day), &used) in &self.free_transfers_used_today {
                emit(WalRecord::UpsertPriceOrFreeTransfer {
                    tx_id: anchor_tx,
                    oracle_report: None,
                    free_slot: Some((snd, day, used)),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for cl in self.held_payments.values().filter(|c| !c.closed) {
                emit(WalRecord::UpsertHeldFundsOrBurn {
                    tx_id: anchor_tx,
                    held_payment: Some(cl.clone()),
                    drop_entry: None,
                    auto_onboard_account: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                })?;
            }
            for a in self.offline_allowances.values().filter(|a| !a.closed) {
                emit(WalRecord::UpsertOfflineAllowance {
                    tx_id: anchor_tx,
                    allowance: a.clone(),
                    auto_onboard_account: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for rp in self.drops.values().filter(|r| r.remaining_claims > 0) {
                emit(WalRecord::UpsertHeldFundsOrBurn {
                    tx_id: anchor_tx,
                    held_payment: None,
                    drop_entry: Some(rp.clone()),
                    auto_onboard_account: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                })?;
            }
            for (&(owner, _), &(pk, role, bind_id)) in &self.role_proxies {
                if role > 0 {
                    emit(WalRecord::UpsertRestrictedKey {
                        tx_id: anchor_tx,
                        proxy_bind: Some((owner, pk, role, bind_id)),
                        poll: None,
                        order_updates: Vec::new(),
                        asset_updates: Vec::new(),
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    })?;
                }
            }
            for key in self.trade_keys.values() {
                emit(WalRecord::UpsertTradeKey {
                    tx_id: anchor_tx,
                    key: key.clone(),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for send in self.cancellable_sends.values().filter(|s| s.is_pending()) {
                emit(WalRecord::UpsertCancellableSend {
                    tx_id: anchor_tx,
                    send: send.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for &copilot in self.cancel_copilots.values() {
                emit(WalRecord::UpsertCopilot {
                    tx_id: anchor_tx,
                    copilot,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for pledge in self.milestone_pledges.values().filter(|p| p.is_live()) {
                emit(WalRecord::UpsertMilestonePledge {
                    tx_id: anchor_tx,
                    pledge: pledge.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for mandate in self.recurring_mandates.values().filter(|m| !m.closed) {
                emit(WalRecord::UpsertRecurringMandate {
                    tx_id: anchor_tx,
                    mandate: mandate.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
        }
        {
            for &key in self.guardian_keys.values() {
                emit(WalRecord::UpsertGuardianKey {
                    tx_id: anchor_tx,
                    key,
                })?;
            }
            for &limits in self.limited_key_limits.values() {
                emit(WalRecord::UpsertLimitedKeyLimits {
                    tx_id: anchor_tx,
                    limits,
                })?;
            }
        }
        for notes in self.limited_key_spends.values() {
            for &n in notes.iter().rev() {
                emit(WalRecord::LimitedKeySpendNote(n))?;
            }
        }
        for (&owner, state) in &self.legacy_states {
            emit(WalRecord::UpsertLegacyState {
                owner,
                state: state.clone(),
            })?;
        }
        for (&owner, escrow) in &self.estate_escrows {
            emit(WalRecord::UpsertEstateEscrow {
                owner,
                escrow: escrow.clone(),
            })?;
        }
        for (&address, &record) in &self.key_records {
            emit(WalRecord::SetKeyRecord {
                tx_id: None,
                address,
                record,
                fee_burned: Amount::ZERO,
                account_updates: Vec::new(),
            })?;
        }
        self.push_archive_snapshot(&mut sub_buf);
        flush_sub(&mut sub_buf, &mut emit)?;
        self.push_release_handover_snapshot(&mut sub_buf);
        flush_sub(&mut sub_buf, &mut emit)?;
        self.push_fee_year_snapshot(&mut sub_buf);
        flush_sub(&mut sub_buf, &mut emit)?;
        self.push_work_rate_snapshot(&mut sub_buf);
        flush_sub(&mut sub_buf, &mut emit)?;
        self.push_forwarding_phi_snapshot(&mut sub_buf);
        flush_sub(&mut sub_buf, &mut emit)?;
        for &entry in self.extensions.values() {
            emit(WalRecord::RecordExtensionEntry { entry })?;
        }
        for (&(extension_id, asset_id), &amount) in &self.extension_locked {
            if !amount.is_zero() {
                emit(WalRecord::SetExtensionLocked {
                    extension_id,
                    asset_id,
                    amount,
                })?;
            }
        }
        for (&(source_shard, dest_shard, asset_id), &locked_bits) in &self.cross_shard_locked {
            if locked_bits > 0 {
                emit(WalRecord::SetCrossShardLocked {
                    source_shard,
                    dest_shard,
                    asset_id,
                    locked_bits,
                })?;
            }
        }
        for (&version, &snapshot) in &self.holder_proposal_snapshots {
            emit(WalRecord::SetHolderProposalSnapshot { version, snapshot })?;
        }
        for offer in self.swap_offers.values() {
            emit(WalRecord::UpsertSwapOffer {
                offer: offer.clone(),
            })?;
        }
        for (&object_id, &locked_bond_bits) in &self.state_bond_locks {
            if locked_bond_bits > 0 {
                if let Some(&owner) = self.state_bond_lock_owners.get(&object_id) {
                    emit(WalRecord::SetStateBondLockWithOwner {
                        object_id,
                        owner,
                        locked_bond_bits,
                    })?;
                } else {
                    emit(WalRecord::SetStateBondLock {
                        object_id,
                        locked_bond_bits,
                    })?;
                }
            }
        }
        if self.compacted_legacy_count > 0 {
            emit(WalRecord::SetCompactedLegacies {
                compacted_root: self.compacted_legacy_root,
                compacted_count: self.compacted_legacy_count,
            })?;
        }
        if self.last_epoch_difficulty_q8 > 0 {
            emit(WalRecord::SetEpochDifficulty {
                difficulty_q8: self.last_epoch_difficulty_q8,
            })?;
        }
        if let Some(market) = self.lane_fee_market {
            emit(WalRecord::SetLaneFeeMarket { market })?;
        }
        let mut tx_order_chunk: Vec<(xcr_primitives::EpochId, Hash32)> = Vec::new();
        for &(epoch, tx_id) in self.finalized_tx_order.iter() {
            if self.finalized_txs.contains(&tx_id) && !self.spent_nullifiers.contains(&tx_id) {
                tx_order_chunk.push((epoch, tx_id));
                if tx_order_chunk.len() == crate::ledger_state::SNAPSHOT_FINALIZED_TX_ORDER_CHUNK {
                    emit(WalRecord::RestoreFinalizedTxOrder {
                        entries: core::mem::take(&mut tx_order_chunk),
                    })?;
                }
            }
        }
        if !tx_order_chunk.is_empty() {
            emit(WalRecord::RestoreFinalizedTxOrder {
                entries: tx_order_chunk,
            })?;
        }
        if self.dust_swept_dripped_bits > 0 {
            emit(WalRecord::SetDustSweptDripped {
                dust_swept_dripped_bits: self.dust_swept_dripped_bits,
            })?;
        }
        if let Some(sunset) = self.pq_pool_sunset {
            emit(WalRecord::SetPqPoolSunset { sunset })?;
        }
        if !self.pq_pool_backup_frontier_384.is_empty() {
            emit(WalRecord::SetPqPoolBackupFrontier384 {
                frontier: self.pq_pool_backup_frontier_384.clone(),
            })?;
        }
        for (&(owner, _), policy) in &self.agent_quota_policies {
            emit(WalRecord::UpsertAgentQuotaPolicy {
                tx_id: None,
                owner,
                policy: policy.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
        for (&(owner, agent), &(epoch, epoch_spent_bits)) in &self.agent_quota_epoch_spends {
            if epoch_spent_bits > 0 {
                emit(WalRecord::RecordAgentQuotaSpend {
                    tx_id: None,
                    owner,
                    agent,
                    epoch,
                    epoch_spent_bits,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
        }

        Ok(())
    }

    /// Serializes every contract and state-extension subsystem into canonical [`WalRecord`]s.
    ///
    /// Delegates directly to [`Self::for_each_contract_snapshot_record`] so streaming and
    /// materialized snapshots are guaranteed bit-identical (`HI-16` / `DM-A3`).
    pub fn contract_snapshot_records(&self, anchor: Option<Hash32>) -> Vec<WalRecord> {
        let mut out = Vec::new();
        let Ok(()) = self.for_each_contract_snapshot_record(
            anchor,
            |rec| -> Result<(), core::convert::Infallible> {
                out.push(rec);
                Ok(())
            },
        );
        out
    }

    /// Convenience wrapper around [`debited_accounts_of_record`].
    #[inline]
    pub fn debited_accounts_of(&self, record: &WalRecord) -> Vec<Address> {
        debited_accounts_of_record(self, record)
    }

    /// Convenience wrapper around [`debited_accounts_of_records`].
    #[inline]
    pub fn debited_accounts_of_batch(&self, records: &[WalRecord]) -> Vec<Address> {
        debited_accounts_of_records(self, records)
    }
}

/// Read-only view of the small subset of [`LedgerState`] fields needed by debit detection.
trait DebitStateLookup {
    fn account(&self, addr: &Address) -> Option<&StoredAccount>;
    fn has_account(&self, addr: &Address) -> bool {
        self.account(addr).is_some()
    }
    fn asset_balance(&self, owner: &Address, asset_id: &Hash32) -> u64;
    fn lp_shares(&self, owner: &Address, asset_id: &Hash32) -> u128;
    fn order_is_open(&self, order_id: &Hash32) -> bool;
    fn swap_offer(&self, offer_id: &Hash32) -> Option<&AtomicSwapOffer>;
    fn extension(&self, extension_id: &Hash32) -> Option<&ExtensionRegistryEntry>;
    fn extension_locked(&self, extension_id: &Hash32, asset_id: &Hash32) -> Amount;
}

impl DebitStateLookup for LedgerState {
    #[inline]
    fn account(&self, addr: &Address) -> Option<&StoredAccount> {
        self.accounts.get(addr)
    }

    #[inline]
    fn asset_balance(&self, owner: &Address, asset_id: &Hash32) -> u64 {
        self.asset_balances
            .get(&(*owner, *asset_id))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    fn lp_shares(&self, owner: &Address, asset_id: &Hash32) -> u128 {
        self.amm_lp_shares
            .get(&(*owner, *asset_id))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    fn order_is_open(&self, order_id: &Hash32) -> bool {
        self.book_orders
            .get(order_id)
            .is_some_and(|prev| !prev.closed)
    }

    #[inline]
    fn swap_offer(&self, offer_id: &Hash32) -> Option<&AtomicSwapOffer> {
        self.swap_offers.get(offer_id)
    }

    #[inline]
    fn extension(&self, extension_id: &Hash32) -> Option<&ExtensionRegistryEntry> {
        self.extensions.get(extension_id)
    }

    #[inline]
    fn extension_locked(&self, extension_id: &Hash32, asset_id: &Hash32) -> Amount {
        self.extension_locked
            .get(&(*extension_id, *asset_id))
            .copied()
            .unwrap_or(Amount::ZERO)
    }
}

/// Zero-full-clone read-through overlay used by [`debited_accounts_of_records`] so multi-record
/// batches see intermediate balance/asset/order/offer/extension mutations in `O(touched keys)`.
struct DebitOverlay<'a> {
    base: &'a LedgerState,
    accounts: BTreeMap<Address, Option<StoredAccount>>,
    asset_balances: BTreeMap<(Address, Hash32), u64>,
    amm_lp_shares: BTreeMap<(Address, Hash32), u128>,
    book_orders: BTreeMap<Hash32, bool>,
    swap_offers: BTreeMap<Hash32, Option<AtomicSwapOffer>>,
    extensions: BTreeMap<Hash32, ExtensionRegistryEntry>,
    extension_locked: BTreeMap<(Hash32, Hash32), Amount>,
}

impl<'a> DebitOverlay<'a> {
    fn new(base: &'a LedgerState) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            asset_balances: BTreeMap::new(),
            amm_lp_shares: BTreeMap::new(),
            book_orders: BTreeMap::new(),
            swap_offers: BTreeMap::new(),
            extensions: BTreeMap::new(),
            extension_locked: BTreeMap::new(),
        }
    }

    fn apply_account_balance(&mut self, addr: Address, new_balance: Amount) {
        let current = match self.accounts.get(&addr) {
            Some(opt) => opt.clone(),
            None => self.base.accounts.get(&addr).cloned(),
        };
        if let Some(mut stored) = current {
            stored.state.balance = new_balance;
            self.accounts.insert(addr, Some(stored));
        }
    }

    fn apply_asset_updates(&mut self, updates: &[(Address, Hash32, u64)]) {
        for &(owner, asset_id, new_units) in updates {
            self.asset_balances.insert((owner, asset_id), new_units);
        }
    }

    fn apply_order_updates(&mut self, orders: &[StoredOrder]) {
        for ord in orders {
            if ord.order_id == Hash32::ZERO
                && ord.closed
                && ord.remaining_units == 0
                && ord.escrowed_xcr.is_zero()
            {
                continue;
            }
            let open = !ord.closed && ord.remaining_units > 0;
            self.book_orders.insert(ord.order_id, open);
        }
    }

    fn advance(&mut self, rec: &WalRecord) {
        match rec {
            WalRecord::UpsertAccount {
                address,
                public_key,
                state,
            } => {
                self.accounts.insert(
                    *address,
                    Some(StoredAccount {
                        public_key: *public_key,
                        state: state.clone(),
                    }),
                );
            }
            WalRecord::RecordFastFinality {
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                ..
            } => {
                let current = match self.accounts.get(sender) {
                    Some(opt) => opt.clone(),
                    None => self.base.accounts.get(sender).cloned(),
                };
                if let Some(mut stored) = current {
                    stored.state.nonce = *new_nonce;
                    stored.state.balance = *new_balance;
                    stored.state.daily_spent = *new_daily_spent;
                    stored.state.current_day = *day_index;
                    self.accounts.insert(*sender, Some(stored));
                }
            }
            WalRecord::ClaimStealthUtxo {
                claimant_account,
                new_account_balance,
                ..
            } => {
                self.apply_account_balance(*claimant_account, *new_account_balance);
            }
            WalRecord::SettleCheck {
                auto_onboard_account,
                account_updates,
                ..
            }
            | WalRecord::UpsertOfflineAllowance {
                auto_onboard_account,
                account_updates,
                ..
            } => {
                if let Some((addr, pk, st)) = auto_onboard_account {
                    self.accounts.insert(
                        *addr,
                        Some(StoredAccount {
                            public_key: *pk,
                            state: st.clone(),
                        }),
                    );
                }
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::UpsertHeldFundsOrBurn {
                auto_onboard_account,
                asset_updates,
                account_updates,
                ..
            } => {
                if let Some((addr, pk, st)) = auto_onboard_account {
                    self.accounts.insert(
                        *addr,
                        Some(StoredAccount {
                            public_key: *pk,
                            state: st.clone(),
                        }),
                    );
                }
                self.apply_asset_updates(asset_updates);
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::UpsertToken {
                balance_updates,
                account_updates,
                ..
            } => {
                self.apply_asset_updates(balance_updates);
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::UpsertOrderBook {
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertLaneOrBundle {
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertRestrictedKey {
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertTradeKey {
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                self.apply_order_updates(order_updates);
                self.apply_asset_updates(asset_updates);
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::UpsertLiquidityPool {
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                ..
            }
            | WalRecord::UpsertLiquidityPoolV2 {
                lp_updates,
                order_updates,
                asset_updates,
                account_updates,
                ..
            } => {
                for &(owner, asset_id, shares) in lp_updates {
                    self.amm_lp_shares.insert((owner, asset_id), shares);
                }
                self.apply_order_updates(order_updates);
                self.apply_asset_updates(asset_updates);
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::SetKeyRecord {
                address,
                record,
                account_updates,
                ..
            } => {
                let current = match self.accounts.get(address) {
                    Some(opt) => opt.clone(),
                    None => self.base.accounts.get(address).cloned(),
                };
                if let Some(mut stored) = current {
                    stored.public_key = record.active_pubkey;
                    stored.state.aux_commitment =
                        xcr_contracts::key_rotation::key_record_commitment(address, Some(record));
                    self.accounts.insert(*address, Some(stored));
                }
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::Archive(ArchiveRecord::Archive { addresses, .. }) => {
                for &addr in addresses {
                    self.accounts.insert(addr, None);
                }
            }
            WalRecord::Archive(ArchiveRecord::Revive { leaf, .. }) => {
                let current = match self.accounts.get(&leaf.address) {
                    Some(opt) => opt.clone(),
                    None => self.base.accounts.get(&leaf.address).cloned(),
                };
                let next = match current {
                    Some(mut stored) => {
                        stored.state.balance = stored.state.balance.saturating_add(leaf.balance);
                        stored.state.nonce = stored.state.nonce.max(leaf.nonce);
                        stored
                    }
                    None => StoredAccount {
                        public_key: leaf.public_key,
                        state: xcr_primitives::AccountState {
                            balance: leaf.balance,
                            nonce: leaf.nonce,
                            daily_spent: Amount::ZERO,
                            daily_limit: leaf.daily_limit,
                            current_day: 0,
                            last_touched_epoch: leaf.archived_at_epoch,
                            aux_commitment: leaf.aux_commitment,
                        },
                    },
                };
                self.accounts.insert(leaf.address, Some(next));
            }
            WalRecord::RecordExtensionEntry { entry } => {
                self.extensions.insert(entry.extension_id, *entry);
            }
            WalRecord::SetExtensionLocked {
                extension_id,
                asset_id,
                amount,
            } => {
                self.extension_locked
                    .insert((*extension_id, *asset_id), *amount);
            }
            WalRecord::UpsertSwapOffer { offer } => {
                self.swap_offers.insert(offer.offer_id, Some(offer.clone()));
            }
            WalRecord::RemoveSwapOffer { offer_id } => {
                self.swap_offers.insert(*offer_id, None);
            }
            WalRecord::UpsertHtlc {
                account_updates, ..
            }
            | WalRecord::UpsertPayChan {
                account_updates, ..
            }
            | WalRecord::UpsertScriptVault {
                account_updates, ..
            }
            | WalRecord::UpsertSessionState {
                account_updates, ..
            }
            | WalRecord::UpsertGroupPledge {
                account_updates, ..
            }
            | WalRecord::UpsertHandle {
                account_updates, ..
            }
            | WalRecord::ReleaseHandle {
                account_updates, ..
            }
            | WalRecord::UpsertDeedOrEndorsement {
                account_updates, ..
            }
            | WalRecord::UpsertGovOrShield {
                account_updates, ..
            }
            | WalRecord::UpsertPriceOrFreeTransfer {
                account_updates, ..
            }
            | WalRecord::UpsertPqPool {
                account_updates, ..
            }
            | WalRecord::UpsertCancellableSend {
                account_updates, ..
            }
            | WalRecord::UpsertCopilot {
                account_updates, ..
            }
            | WalRecord::UpsertMilestonePledge {
                account_updates, ..
            }
            | WalRecord::UpsertRecurringMandate {
                account_updates, ..
            }
            | WalRecord::UpsertVaultState {
                account_updates, ..
            }
            | WalRecord::UpsertAgentQuotaPolicy {
                account_updates, ..
            }
            | WalRecord::RecordAgentQuotaSpend {
                account_updates, ..
            } => {
                for &(addr, bal) in account_updates {
                    self.apply_account_balance(addr, bal);
                }
            }
            WalRecord::ArchiveRootOnly { addresses, .. } => {
                for addr in addresses {
                    self.accounts.insert(*addr, None);
                }
            }
            WalRecord::ReviveRootOnly { leaf, .. } => {
                let current = match self.accounts.get(&leaf.address) {
                    Some(opt) => opt.clone(),
                    None => self.base.accounts.get(&leaf.address).cloned(),
                };
                match current {
                    Some(mut stored) => {
                        stored.state.balance = stored.state.balance.saturating_add(leaf.balance);
                        stored.state.nonce = stored.state.nonce.max(leaf.nonce);
                        self.accounts.insert(leaf.address, Some(stored));
                    }
                    None => {
                        let pk = self
                            .base
                            .key_records
                            .get(&leaf.address)
                            .map_or(leaf.public_key, |r| r.active_pubkey);
                        let mut st =
                            xcr_primitives::AccountState::new(leaf.balance, leaf.daily_limit);
                        st.nonce = leaf.nonce;
                        st.aux_commitment = leaf.aux_commitment;
                        self.accounts.insert(
                            leaf.address,
                            Some(StoredAccount {
                                public_key: pk,
                                state: st,
                            }),
                        );
                    }
                }
            }
            WalRecord::PublishKeyBundle { .. }
            | WalRecord::OpenSeal { .. }
            | WalRecord::RecordSealCompute { .. }
            | WalRecord::RestoreReleaseHandover { .. }
            | WalRecord::SetPqPoolFastState { .. }
            | WalRecord::AppendPqPoolFastFrozen { .. }
            | WalRecord::SetSignalTally { .. }
            | WalRecord::SetHolderTally { .. }
            | WalRecord::SetTrailingFeeEms { .. }
            | WalRecord::RecordEpochSettlement { .. }
            | WalRecord::UpsertVault { .. }
            | WalRecord::KeepStealthRemainder { .. }
            | WalRecord::RecordSpentNullifiers { .. }
            | WalRecord::UpsertGuardianKey { .. }
            | WalRecord::UpsertLimitedKeyLimits { .. }
            | WalRecord::LimitedKeySpendNote(_)
            | WalRecord::UpsertLegacyState { .. }
            | WalRecord::UpsertEstateEscrow { .. }
            | WalRecord::Archive(ArchiveRecord::Snapshot { .. })
            | WalRecord::Archive(ArchiveRecord::StateSnapshot { .. })
            | WalRecord::SetWorkRate { .. }
            | WalRecord::SetForwardingPhi { .. }
            | WalRecord::SnapshotPqPool { .. }
            | WalRecord::RecordPayoutRoot { .. }
            | WalRecord::RecordArchivedBatchRoot { .. }
            | WalRecord::RecordHolderTallyRoot { .. }
            | WalRecord::SetPqPoolMeta { .. }
            | WalRecord::SetStateBondLock { .. }
            | WalRecord::SetStateBondLockWithOwner { .. }
            | WalRecord::SetCompactedLegacies { .. }
            | WalRecord::SetEpochDifficulty { .. }
            | WalRecord::SetLaneFeeMarket { .. }
            | WalRecord::RestoreFinalizedTxOrder { .. }
            | WalRecord::RecordPqPoolEraNullifiers { .. }
            | WalRecord::SetDustSweptDripped { .. }
            | WalRecord::SetPqPoolSunset { .. }
            | WalRecord::SetPqPoolBackupFrontier384 { .. }
            | WalRecord::SetRevivedAccountNonces { .. }
            | WalRecord::SetHolderProposalSnapshot { .. }
            | WalRecord::SetCrossShardLocked { .. }
            | WalRecord::RecordHolderSignal { .. }
            | WalRecord::SetPqPoolLiveRoot { .. }
            | WalRecord::CompactSettledLegacy { .. }
            | WalRecord::PruneFreeTransfersBeforeDay { .. }
            | WalRecord::CompactRetiredEra { .. }
            | WalRecord::SetPqPoolCleanFrontier { .. } => {}
        }
    }
}

impl DebitStateLookup for DebitOverlay<'_> {
    fn account(&self, addr: &Address) -> Option<&StoredAccount> {
        match self.accounts.get(addr) {
            Some(opt) => opt.as_ref(),
            None => self.base.accounts.get(addr),
        }
    }

    fn asset_balance(&self, owner: &Address, asset_id: &Hash32) -> u64 {
        self.asset_balances
            .get(&(*owner, *asset_id))
            .copied()
            .unwrap_or_else(|| self.base.asset_balance(owner, asset_id))
    }

    fn lp_shares(&self, owner: &Address, asset_id: &Hash32) -> u128 {
        self.amm_lp_shares
            .get(&(*owner, *asset_id))
            .copied()
            .unwrap_or_else(|| self.base.lp_shares(owner, asset_id))
    }

    fn order_is_open(&self, order_id: &Hash32) -> bool {
        self.book_orders
            .get(order_id)
            .copied()
            .unwrap_or_else(|| self.base.order_is_open(order_id))
    }

    fn swap_offer(&self, offer_id: &Hash32) -> Option<&AtomicSwapOffer> {
        match self.swap_offers.get(offer_id) {
            Some(opt) => opt.as_ref(),
            None => self.base.swap_offers.get(offer_id),
        }
    }

    fn extension(&self, extension_id: &Hash32) -> Option<&ExtensionRegistryEntry> {
        self.extensions
            .get(extension_id)
            .or_else(|| self.base.extensions.get(extension_id))
    }

    fn extension_locked(&self, extension_id: &Hash32, asset_id: &Hash32) -> Amount {
        self.extension_locked
            .get(&(*extension_id, *asset_id))
            .copied()
            .unwrap_or_else(|| self.base.extension_locked(extension_id, asset_id))
    }
}

fn push_unique_addr(out: &mut Vec<Address>, addr: Address) {
    if !out.contains(&addr) {
        out.push(addr);
    }
}

fn collect_asset_and_order_debits<S: DebitStateLookup>(
    state: &S,
    asset_updates: &[(Address, Hash32, u64)],
    order_updates: &[StoredOrder],
    out: &mut Vec<Address>,
) {
    for (owner, asset_id, new_units) in asset_updates {
        if *new_units < state.asset_balance(owner, asset_id) && state.has_account(owner) {
            push_unique_addr(out, *owner);
        }
    }
    for ord in order_updates {
        if ord.closed && state.order_is_open(&ord.order_id) && state.has_account(&ord.maker) {
            push_unique_addr(out, ord.maker);
        }
    }
}

fn collect_debited_accounts<S: DebitStateLookup>(
    state: &S,
    record: &WalRecord,
    out: &mut Vec<Address>,
) {
    for (address, new_balance) in record.account_updates() {
        if state
            .account(address)
            .is_some_and(|held| *new_balance < held.state.balance)
        {
            push_unique_addr(out, *address);
        }
    }

    // Exhaustive match over EVERY `WalRecord` variant (no `_ => {}` wildcard) so adding any new
    // WAL variant requires explicitly deciding its spend-guard debit semantics.
    match record {
        WalRecord::UpsertAccount {
            address,
            public_key,
            state: new_pstate,
        } => {
            if let Some(held) = state.account(address) {
                let only_credited = *public_key == held.public_key
                    && new_pstate.balance >= held.state.balance
                    && new_pstate.nonce == held.state.nonce
                    && new_pstate.daily_spent == held.state.daily_spent
                    && new_pstate.daily_limit == held.state.daily_limit
                    && new_pstate.current_day == held.state.current_day
                    && new_pstate.aux_commitment == held.state.aux_commitment;
                if !only_credited {
                    push_unique_addr(out, *address);
                }
            }
        }
        WalRecord::RecordFastFinality {
            sender,
            new_nonce,
            new_balance,
            new_daily_spent,
            ..
        } => {
            if let Some(held) = state.account(sender)
                && (*new_balance < held.state.balance
                    || *new_daily_spent > held.state.daily_spent
                    || *new_nonce != held.state.nonce)
            {
                push_unique_addr(out, *sender);
            }
        }
        WalRecord::ClaimStealthUtxo {
            claimant_account,
            new_account_balance,
            ..
        } => {
            if state
                .account(claimant_account)
                .is_some_and(|held| *new_account_balance < held.state.balance)
            {
                push_unique_addr(out, *claimant_account);
            }
        }
        WalRecord::SetKeyRecord { tx_id, address, .. } => {
            // A live key change alters who may spend from the account and must be reserved by the
            // seal (`docs/CONSENSUS_PONC.md` §4.2.2, `docs/KEY_ROTATION_PLAN.md` §4).
            if tx_id.is_some() && state.has_account(address) {
                push_unique_addr(out, *address);
            }
        }
        WalRecord::UpsertLaneOrBundle {
            lane_update,
            order_updates,
            asset_updates,
            account_updates,
            fee_burned,
            ..
        } => {
            if let Some((owner, _, _)) = lane_update
                && state.has_account(owner)
            {
                push_unique_addr(out, *owner);
            }
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
            if !fee_burned.is_zero()
                && account_updates.len() == 1
                && state.has_account(&account_updates[0].0)
            {
                push_unique_addr(out, account_updates[0].0);
            }
        }
        WalRecord::UpsertLiquidityPool {
            lp_updates,
            order_updates,
            asset_updates,
            ..
        }
        | WalRecord::UpsertLiquidityPoolV2 {
            lp_updates,
            order_updates,
            asset_updates,
            ..
        } => {
            for (owner, asset_id, new_lp) in lp_updates {
                if *new_lp < state.lp_shares(owner, asset_id) && state.has_account(owner) {
                    push_unique_addr(out, *owner);
                }
            }
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
        }
        WalRecord::UpsertOrderBook {
            order_updates,
            asset_updates,
            ..
        } => {
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
        }
        WalRecord::UpsertToken {
            balance_updates, ..
        } => {
            collect_asset_and_order_debits(state, balance_updates, &[], out);
        }
        WalRecord::UpsertHeldFundsOrBurn { asset_updates, .. } => {
            collect_asset_and_order_debits(state, asset_updates, &[], out);
        }
        WalRecord::UpsertTradeKey {
            key,
            order_updates,
            asset_updates,
            ..
        } => {
            if state.has_account(&key.owner) {
                push_unique_addr(out, key.owner);
            }
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
        }
        WalRecord::UpsertRestrictedKey {
            proxy_bind,
            order_updates,
            asset_updates,
            ..
        } => {
            if let Some((owner, _, _, _)) = proxy_bind
                && state.has_account(owner)
            {
                push_unique_addr(out, *owner);
            }
            collect_asset_and_order_debits(state, asset_updates, order_updates, out);
        }
        WalRecord::UpsertPriceOrFreeTransfer {
            oracle_report,
            free_slot,
            ..
        } => {
            if let Some((_, reporter, _, _)) = oracle_report
                && state.has_account(reporter)
            {
                push_unique_addr(out, *reporter);
            }
            if let Some((sender, _, _)) = free_slot
                && state.has_account(sender)
            {
                push_unique_addr(out, *sender);
            }
        }
        WalRecord::UpsertSwapOffer { offer } => {
            let prev_amt = state
                .swap_offer(&offer.offer_id)
                .map_or(Amount::ZERO, |o| o.xcr_amount);
            if offer.xcr_amount > prev_amt && state.has_account(&offer.maker_address) {
                push_unique_addr(out, offer.maker_address);
            }
        }
        WalRecord::RemoveSwapOffer { offer_id } => {
            if let Some(prev) = state.swap_offer(offer_id)
                && state.has_account(&prev.maker_address)
            {
                push_unique_addr(out, prev.maker_address);
            }
        }
        WalRecord::RecordExtensionEntry { entry } => {
            let prev_bond = state
                .extension(&entry.extension_id)
                .map_or(Amount::ZERO, |e| e.bond);
            if entry.bond > prev_bond && state.has_account(&entry.owner) {
                push_unique_addr(out, entry.owner);
            }
        }
        WalRecord::SetExtensionLocked {
            extension_id,
            asset_id,
            amount,
        } => {
            // Reducing a turnstile's locked asset balance draws from the extension's vault
            // controlled by `entry.owner`. Increasing it is backed by a separate depositor debit.
            let prev_locked = state.extension_locked(extension_id, asset_id);
            if *amount < prev_locked
                && let Some(entry) = state.extension(extension_id)
                && state.has_account(&entry.owner)
            {
                push_unique_addr(out, entry.owner);
            }
        }
        WalRecord::Archive(ArchiveRecord::Archive { addresses, .. })
        | WalRecord::ArchiveRootOnly { addresses, .. } => {
            for addr in addresses {
                if state.has_account(addr) {
                    push_unique_addr(out, *addr);
                }
            }
        }
        WalRecord::UpsertAgentQuotaPolicy { tx_id, owner, .. } => {
            if tx_id.is_some() && state.has_account(owner) {
                push_unique_addr(out, *owner);
            }
        }
        WalRecord::RecordAgentQuotaSpend { tx_id, owner, .. } => {
            if tx_id.is_some() && state.has_account(owner) {
                push_unique_addr(out, *owner);
            }
        }
        WalRecord::Archive(
            ArchiveRecord::Revive { .. }
            | ArchiveRecord::Snapshot { .. }
            | ArchiveRecord::StateSnapshot { .. },
        )
        | WalRecord::ReviveRootOnly { .. } => {}
        // Variants whose only possible account debits are carried in `account_updates()` (already
        // checked above):
        WalRecord::UpsertHtlc { .. }
        | WalRecord::UpsertPayChan { .. }
        | WalRecord::SettleCheck { .. }
        | WalRecord::UpsertScriptVault { .. }
        | WalRecord::UpsertSessionState { .. }
        | WalRecord::UpsertGroupPledge { .. }
        | WalRecord::UpsertHandle { .. }
        | WalRecord::ReleaseHandle { .. }
        | WalRecord::UpsertDeedOrEndorsement { .. }
        | WalRecord::UpsertGovOrShield { .. }
        | WalRecord::UpsertPqPool { .. }
        | WalRecord::UpsertOfflineAllowance { .. }
        | WalRecord::UpsertCancellableSend { .. }
        | WalRecord::UpsertCopilot { .. }
        | WalRecord::UpsertMilestonePledge { .. }
        | WalRecord::UpsertRecurringMandate { .. }
        | WalRecord::UpsertVaultState { .. } => {}
        // Variants that never debit a hot account:
        WalRecord::PublishKeyBundle { .. }
        | WalRecord::OpenSeal { .. }
        | WalRecord::RecordSealCompute { .. }
        | WalRecord::RestoreReleaseHandover { .. }
        | WalRecord::SetPqPoolFastState { .. }
        | WalRecord::AppendPqPoolFastFrozen { .. }
        | WalRecord::SetSignalTally { .. }
        | WalRecord::SetHolderTally { .. }
        | WalRecord::SetTrailingFeeEms { .. }
        | WalRecord::RecordEpochSettlement { .. }
        | WalRecord::UpsertVault { .. }
        | WalRecord::KeepStealthRemainder { .. }
        | WalRecord::RecordSpentNullifiers { .. }
        | WalRecord::UpsertGuardianKey { .. }
        | WalRecord::UpsertLimitedKeyLimits { .. }
        | WalRecord::LimitedKeySpendNote(_)
        | WalRecord::UpsertLegacyState { .. }
        | WalRecord::UpsertEstateEscrow { .. }
        | WalRecord::SetWorkRate { .. }
        | WalRecord::SetForwardingPhi { .. }
        | WalRecord::SnapshotPqPool { .. }
        | WalRecord::RecordPayoutRoot { .. }
        | WalRecord::RecordArchivedBatchRoot { .. }
        | WalRecord::RecordHolderTallyRoot { .. }
        | WalRecord::SetPqPoolMeta { .. }
        | WalRecord::SetStateBondLock { .. }
        | WalRecord::SetStateBondLockWithOwner { .. }
        | WalRecord::SetCompactedLegacies { .. }
        | WalRecord::SetEpochDifficulty { .. }
        | WalRecord::SetLaneFeeMarket { .. }
        | WalRecord::RestoreFinalizedTxOrder { .. }
        | WalRecord::RecordPqPoolEraNullifiers { .. }
        | WalRecord::SetDustSweptDripped { .. }
        | WalRecord::SetPqPoolSunset { .. }
        | WalRecord::SetPqPoolBackupFrontier384 { .. }
        | WalRecord::SetRevivedAccountNonces { .. }
        | WalRecord::SetHolderProposalSnapshot { .. }
        | WalRecord::SetCrossShardLocked { .. }
        | WalRecord::RecordHolderSignal { .. }
        | WalRecord::SetPqPoolLiveRoot { .. }
        | WalRecord::CompactSettledLegacy { .. }
        | WalRecord::PruneFreeTransfersBeforeDay { .. }
        | WalRecord::CompactRetiredEra { .. }
        | WalRecord::SetPqPoolCleanFrontier { .. } => {}
    }
}

/// Returns every account debited or spending-authority-modified by `rec` relative to `state`
/// (`NODE-01`), deduplicated in deterministic first-seen order.
pub fn debited_accounts_of_record(state: &LedgerState, rec: &WalRecord) -> Vec<Address> {
    let mut out = Vec::new();
    collect_debited_accounts(state, rec, &mut out);
    out
}

/// Returns every account debited or spending-authority-modified across an ordered slice of
/// `records` relative to `state`, tracking intermediate balances, assets, LP shares, orders,
/// swap offers, and extension state in an `O(touched keys)` read-through overlay without cloning
/// `state`.
pub fn debited_accounts_of_records(state: &LedgerState, records: &[WalRecord]) -> Vec<Address> {
    let mut out = Vec::new();
    if records.is_empty() {
        return out;
    }
    if records.len() == 1 {
        collect_debited_accounts(state, &records[0], &mut out);
        return out;
    }
    let mut overlay = DebitOverlay::new(state);
    for rec in records {
        collect_debited_accounts(&overlay, rec, &mut out);
        overlay.advance(rec);
    }
    out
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
    use xcr_contracts::restricted_keys::{KEY_ROLE_TRADE_ONLY, TradeKeyBand, TradeKeyUsage};
    use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32, VaultState};

    use super::*;
    use crate::archival::ArchiveRecord;
    use crate::cancellable_sends::{
        CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, StoredCancellableSend,
    };
    use crate::cosigner_cancel::StoredCopilot;
    use crate::family::{StoredLimitedKeyLimits, StoredLimitedKeySpend};
    use crate::guardian::StoredGuardianKey;
    use crate::inheritance::StoredLegacyState;
    use crate::ledger_apply::MAX_RECENT_PQ_POOL_ROOTS;
    use crate::records::{
        StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge,
        StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder,
        StoredPayChannel, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
    };
    use crate::recurring_mandates::StoredRecurringMandate;
    use crate::trade_keys::StoredTradeKey;

    fn hash_u64(v: u64) -> Hash32 {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&v.to_le_bytes());
        Hash32(b)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_order(
        tag: u8,
        seq: u64,
        maker: Address,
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
            maker,
            asset_id,
            is_sell_asset,
            remaining_units,
            price_bits_per_unit: price,
            escrowed_xcr,
            closed,
        }
    }

    fn make_swap_offer(tag: u8, maker_kp: &xcr_crypto::Keypair, xcr: u128) -> AtomicSwapOffer {
        AtomicSwapOffer {
            offer_id: Hash32([tag; 32]),
            maker_address: maker_kp.address(),
            maker_pubkey: maker_kp.public_key(),
            xcr_amount: Amount::from_bits(xcr),
            counter_asset: String::from("BTC"),
            counter_amount: String::from("0.1"),
            hashlock: Hash32([tag.wrapping_add(1); 32]),
            timelock_secs: 3_600,
            expiry_unix: 2_000_000_000,
            signature_bytes: vec![0xAB; 64],
        }
    }

    #[test]
    fn prune_closed_contracts_keeps_open_order_index_and_state_root_in_sync() {
        let mut state = LedgerState::new();
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let asset = Hash32([0xAA; 32]);

        let open_bid = make_order(
            0x01,
            10,
            alice.address(),
            asset,
            false,
            500,
            5,
            Amount::from_bits(2_500),
            false,
        );
        let closed_bid = make_order(
            0x02,
            25,
            alice.address(),
            asset,
            false,
            600,
            0,
            Amount::ZERO,
            true,
        );
        let zero_rem_bid = make_order(
            0x03,
            30,
            alice.address(),
            asset,
            false,
            700,
            0,
            Amount::ZERO,
            false,
        );
        let open_ask = make_order(
            0x04,
            15,
            bob.address(),
            asset,
            true,
            520,
            8,
            Amount::ZERO,
            false,
        );

        // Insert open orders via WAL so `state_tree` and `open_order_index` stay canonical.
        state.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: hash_u64(1),
                order_updates: vec![open_bid.clone(), open_ask.clone()],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        // Simulate legacy/desynced closed & zero-remaining orders still sitting in both
        // `book_orders` and `open_order_index`, plus a ghost key in `open_order_index`.
        state
            .book_orders
            .insert(closed_bid.order_id, closed_bid.clone());
        state
            .open_order_index
            .insert(LedgerState::order_index_key(&closed_bid), ());
        state
            .book_orders
            .insert(zero_rem_bid.order_id, zero_rem_bid.clone());
        state.max_order_seq = 30;
        // Sync `state_tree` with the manually raised `max_order_seq` high-water mark before pruning,
        // then re-introduce stale keys in `open_order_index` to verify M-5 removal + self-healing.
        state.recompute_state_tree();
        state
            .open_order_index
            .insert(LedgerState::order_index_key(&closed_bid), ());
        state
            .open_order_index
            .insert(LedgerState::order_index_key(&zero_rem_bid), ());
        let ghost_key = (asset, true, 0u128, 99u64, Hash32([0xFF; 32]));
        state.open_order_index.insert(ghost_key, ());

        // Add closed/expired contracts of other kinds as well.
        state.htlcs.insert(
            hash_u64(10),
            StoredHtlc {
                escrow_id: hash_u64(10),
                sender: alice.address(),
                recipient: bob.address(),
                amount: Amount::from_bits(100),
                hashlock: hash_u64(11),
                expiry_unix: 1_000,
                status: 1,
                revealed_preimage: Some([0x77; 32]),
            },
        );
        state.htlcs.insert(
            hash_u64(12),
            StoredHtlc {
                escrow_id: hash_u64(12),
                sender: alice.address(),
                recipient: bob.address(),
                amount: Amount::from_bits(100),
                hashlock: hash_u64(13),
                expiry_unix: 5_000,
                status: 1,
                revealed_preimage: Some([0x88; 32]),
            },
        );
        state.asset_balances.insert((alice.address(), asset), 0);
        state.amm_lp_shares.insert((alice.address(), asset), 0);
        state.script_vaults.insert(
            hash_u64(14),
            StoredScriptVault {
                vault_id: hash_u64(14),
                depositor: alice.address(),
                amount: Amount::from_bits(50),
                script_hash: hash_u64(15),
                spent: true,
            },
        );
        state.cancellable_sends.insert(
            hash_u64(16),
            StoredCancellableSend {
                send_id: hash_u64(16),
                sender: alice.address(),
                recipient: bob.address(),
                amount: Amount::from_bits(20),
                cancel_until_unix: 100,
                status: CANCELLABLE_CANCELLED,
                copilot_at_creation: None,
            },
        );

        let root_before = state.state_merkle_root();
        let evicted = state
            .prune_closed_contracts(1_000 + HTLC_PREIMAGE_GRACE_SECS, HTLC_PREIMAGE_GRACE_SECS);
        // 2 book orders + 1 expired HTLC + 1 zero asset + 1 zero LP + 1 spent script vault + 1 cancelled send = 7
        assert_eq!(evicted, 7);
        assert_eq!(state.book_orders.len(), 2);
        assert_eq!(state.open_order_index.len(), 2);
        assert!(!state.open_order_index.contains_key(&ghost_key));
        assert!(
            !state
                .open_order_index
                .contains_key(&LedgerState::order_index_key(&closed_bid))
        );
        assert!(
            !state
                .open_order_index
                .contains_key(&LedgerState::order_index_key(&zero_rem_bid))
        );
        assert_eq!(state.best_open_bids(&asset, 10).len(), 1);
        assert_eq!(
            state.best_open_bids(&asset, 10)[0].order_id,
            open_bid.order_id
        );
        assert_eq!(state.best_open_asks(&asset, 10).len(), 1);
        assert_eq!(
            state.best_open_asks(&asset, 10)[0].order_id,
            open_ask.order_id
        );
        // `max_order_seq` high-water mark preserved (`STATE-04`).
        assert_eq!(state.max_order_seq, 30);
        // Settled HTLC still inside grace period retained; expired one evicted.
        assert!(!state.htlcs.contains_key(&hash_u64(10)));
        assert!(state.htlcs.contains_key(&hash_u64(12)));
        assert_eq!(state.locked_contracts_total_bits, 2_500);
        assert_eq!(state.state_merkle_root(), root_before);

        let root_after = state.state_merkle_root();
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), root_after);
    }

    #[test]
    fn contract_snapshot_records_roundtrips_all_state_maps_and_archival_fields_losslessly() {
        let mut src = LedgerState::new();
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let carol = account_keypair(&[0x33; 32]);
        let dave = account_keypair(&[0x44; 32]);
        let asset = Hash32([0xA5; 32]);
        let ext_id = Hash32([0xE7; 32]);

        for kp in [&alice, &bob, &carol, &dave] {
            src.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(1_000_000),
                        Amount::from_bits(500_000),
                    ),
                },
                true,
            );
        }
        let anchor = hash_u64(0xCAFE);
        src.insert_nullifier_mem(anchor, true);
        src.record_finalized_tx(anchor);

        // Populate core contracts + newer maps (`extensions`, `extension_locked`, `swap_offers`).
        src.apply_in_memory(
            WalRecord::UpsertVault {
                owner: alice.address(),
                timelock_ms: 86_400_000,
                balance: Amount::from_bits(40_000),
                guardian_threshold: 1,
                pq_guardian_root: Hash32([0x05; 32]),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertHtlc {
                htlc: StoredHtlc {
                    escrow_id: hash_u64(100),
                    sender: alice.address(),
                    recipient: bob.address(),
                    amount: Amount::from_bits(1_500),
                    hashlock: hash_u64(101),
                    expiry_unix: 2_000_000_000,
                    status: 0,
                    revealed_preimage: None,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertPayChan {
                channel: StoredPayChannel {
                    channel_id: hash_u64(102),
                    payer: alice.address(),
                    payer_pubkey: alice.public_key(),
                    payee: bob.address(),
                    deposit: Amount::from_bits(2_000),
                    expiry_unix: 2_000_000_000,
                    closed: false,
                    settled_amount: Amount::ZERO,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertScriptVault {
                vault: StoredScriptVault {
                    vault_id: hash_u64(103),
                    depositor: alice.address(),
                    amount: Amount::from_bits(3_000),
                    script_hash: hash_u64(104),
                    spent: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertSessionState {
                tx_id: hash_u64(105),
                state: StoredSessionState {
                    session_id: hash_u64(106),
                    cumulative_spent: Amount::from_bits(77),
                    revoked: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: hash_u64(107),
                asset: Some(StoredToken {
                    asset_id: asset,
                    issuer: alice.address(),
                    ticker: String::from("TKN"),
                    total_supply: 10_000,
                    decimals: 6,
                }),
                balance_updates: vec![
                    (alice.address(), asset, 6_000),
                    (bob.address(), asset, 4_000),
                ],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertGroupPledge {
                tx_id: hash_u64(108),
                group_pledge: StoredGroupPledge {
                    group_pledge_id: hash_u64(109),
                    creator: alice.address(),
                    beneficiary: bob.address(),
                    title: String::from("Pledge"),
                    goal_amount: Amount::from_bits(10_000),
                    deadline_unix: 2_000_000_000,
                    status: 0,
                    pledges: vec![(alice.address(), Amount::from_bits(2_500))],
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: hash_u64(110),
                order_updates: vec![make_order(
                    0x21,
                    7,
                    alice.address(),
                    asset,
                    false,
                    100,
                    10,
                    Amount::from_bits(1_000),
                    false,
                )],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertHandle {
                tx_id: hash_u64(111),
                handle: StoredOnchainHandle {
                    name: String::from("alice"),
                    owner: alice.address(),
                    owner_pubkey: alice.public_key(),
                    stealth_uri: String::from("xcr:stealth:alice"),
                    owner_since_epoch: 10,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertLaneOrBundle {
                tx_id: hash_u64(112),
                lane_update: Some((alice.address(), 1, 9)),
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertDeedOrEndorsement {
                tx_id: hash_u64(113),
                deed: Some(StoredDeed {
                    deed_id: hash_u64(114),
                    issuer: alice.address(),
                    owner: alice.address(),
                    collection: String::from("col"),
                    title: String::from("deed"),
                    content_hash: hash_u64(115),
                }),
                endorsement: Some(StoredEndorsement {
                    endorsement_id: hash_u64(116),
                    endorser: bob.address(),
                    subject: alice.address(),
                    schema: String::from("kyc"),
                    claim_commitment: hash_u64(117),
                    expiry_unix: 2_000_000_000,
                    revoked: false,
                }),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertGovOrShield {
                tx_id: hash_u64(118),
                poll: Some(StoredPoll {
                    poll_id: hash_u64(119),
                    proposer: alice.address(),
                    title: String::from("Upgrade"),
                    param_key: String::from("fee_bps"),
                    param_value: 25,
                    deadline_unix: 2_000_000_000,
                    votes: vec![(alice.address(), 1)],
                }),
                delegate_update: Some((bob.address(), alice.address())),
                shield: Some(StoredDepositFilter {
                    owner: bob.address(),
                    min_deposit: Amount::from_bits(500),
                    allowlist: vec![alice.address()],
                    strict_allowlist_only: false,
                }),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertLiquidityPool {
                tx_id: hash_u64(121),
                pool: Some(StoredLiquidityPool {
                    asset_id: asset,
                    base_asset_id: Hash32::ZERO,
                    fee_bps: 30,
                    reserve_xcr: Amount::from_bits(50_000),
                    reserve_asset: 500,
                    total_lp_shares: 1_000,
                    curve: xcr_contracts::amm_pools::PoolCurve::ConstantProduct,
                }),
                lp_updates: vec![(alice.address(), asset, 1_000)],
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: hash_u64(122),
                oracle_report: Some((
                    String::from("XCR/USD"),
                    alice.address(),
                    1_000_000,
                    1_700_000_000,
                )),
                free_slot: Some((alice.address(), 19_000, 2)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id: hash_u64(123),
                held_payment: Some(StoredHeldPayment {
                    claim_id: hash_u64(124),
                    sender: alice.address(),
                    recipient: bob.address(),
                    amount: Amount::from_bits(750),
                    expiry_unix: 2_000_000_000,
                    closed: false,
                }),
                drop_entry: Some(StoredDrop {
                    drop_id: hash_u64(125),
                    creator: alice.address(),
                    each_amount: Amount::from_bits(100),
                    remaining_claims: 3,
                    claim_key_root: hash_u64(126),
                    expiry_unix: 2_000_000_000,
                    claimants: Vec::new(),
                }),
                auto_onboard_account: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertTradeKey {
                tx_id: hash_u64(127),
                key: StoredTradeKey {
                    owner: alice.address(),
                    proxy_pubkey: bob.public_key(),
                    band: TradeKeyBand {
                        asset_id: asset,
                        min_sell_price_bits: 90,
                        max_buy_price_bits: 110,
                        max_units_per_order: Some(100),
                        max_units_per_day: 500,
                        max_fee_bits_per_order: 1_000,
                        max_fee_bits_per_day: 5_000,
                    },
                    usage: TradeKeyUsage {
                        day: 19_000,
                        units: 10,
                        fee_bits: 50,
                    },
                    bind_id: hash_u64(128),
                },
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertCancellableSend {
                tx_id: hash_u64(129),
                send: StoredCancellableSend {
                    send_id: hash_u64(130),
                    sender: alice.address(),
                    recipient: bob.address(),
                    amount: Amount::from_bits(300),
                    cancel_until_unix: 2_000_000_000,
                    status: CANCELLABLE_PENDING,
                    copilot_at_creation: None,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertCopilot {
                tx_id: hash_u64(131),
                copilot: StoredCopilot {
                    owner: alice.address(),
                    current: Some(bob.public_key()),
                    pending: None,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertRecurringMandate {
                tx_id: hash_u64(132),
                mandate: StoredRecurringMandate {
                    mandate_id: hash_u64(133),
                    payer: alice.address(),
                    payer_pubkey: alice.public_key(),
                    payee: bob.address(),
                    max_amount_per_period: Amount::from_bits(500),
                    period_secs: 86_400,
                    created_unix: 1_700_000_000,
                    expires_unix: 2_000_000_000,
                    undo_window_secs: 3_600,
                    deposit_bond: Amount::from_bits(200),
                    last_pulled_period: None,
                    escrowed_pull: None,
                    closed: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertGuardianKey {
                tx_id: hash_u64(134),
                key: StoredGuardianKey {
                    owner: alice.address(),
                    generation: 1,
                    root: hash_u64(135),
                    active_from_unix: 1_700_000_000,
                    previous_root: Hash32::ZERO,
                },
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertLimitedKeyLimits {
                tx_id: hash_u64(136),
                limits: StoredLimitedKeyLimits {
                    session_id: hash_u64(106),
                    max_spend: Amount::from_bits(5_000),
                    expiry_unix: 2_000_000_000,
                    version: 1,
                },
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
                session_id: hash_u64(106),
                spend_id: hash_u64(137),
                recipient: bob.address(),
                amount: Amount::from_bits(77),
                fee: Amount::from_bits(3),
                unix: 1_700_000_010,
            }),
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner: alice.address(),
                state: StoredLegacyState::new(None, 42),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetKeyRecord {
                tx_id: Some(hash_u64(138)),
                address: bob.address(),
                record: KeyRecord {
                    generation: 1,
                    active_pubkey: bob.public_key(),
                    escape_root: Some(hash_u64(139)),
                    escape_signed_only: false,
                },
                fee_burned: Amount::ZERO,
                account_updates: Vec::new(),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: 99_999,
                unreplenished_archived_bits: 12_345,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 2_500_000,
                last_verified_work: 88,
                last_distributed_bits: 44_000,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetForwardingPhi {
                phi_bytes: [0x3C; 44],
            },
            true,
        );

        // Newer state maps: `extensions`, `extension_locked`, `swap_offers`!
        let ext_entry = ExtensionRegistryEntry::new(
            ext_id,
            0x02,
            hash_u64(140),
            alice.address(),
            Amount::from_bits(25_000),
        );
        src.apply_in_memory(WalRecord::RecordExtensionEntry { entry: ext_entry }, true);
        src.apply_in_memory(
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::from_bits(15_000),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: asset,
                amount: Amount::from_bits(8_000),
            },
            true,
        );
        let offer1 = make_swap_offer(0x91, &alice, 12_000);
        let offer2 = make_swap_offer(0x92, &bob, 7_500);
        src.apply_in_memory(WalRecord::UpsertSwapOffer { offer: offer1 }, true);
        src.apply_in_memory(WalRecord::UpsertSwapOffer { offer: offer2 }, true);

        // Archival & era fields: stub archive, root-only archive + dust sweep, retired era + frozen roots!
        let (stub_arc, _) = src
            .archive_plan(&[carol.address()], EpochId(100), false)
            .unwrap()
            .unwrap();
        src.apply_in_memory(stub_arc, true);

        // Reduce Dave's balance to dust and archive him root-only alongside a non-dust account.
        let eve = account_keypair(&[0x55; 32]);
        let mut eve_st = AccountState::new(Amount::from_bits(50_000), Amount::from_bits(100_000));
        eve_st.nonce = 19;
        src.upsert_account_mem(
            eve.address(),
            StoredAccount {
                public_key: eve.public_key(),
                state: eve_st,
            },
            true,
        );
        src.accounts.get_mut(&dave.address()).unwrap().state.balance = Amount::from_bits(42);
        src.recompute_state_tree();
        src.archive_accounts_root_only(
            &[dave.address(), eve.address()],
            EpochId(220),
            Amount::from_bits(1_000),
            false,
            true,
        )
        .unwrap();

        // Shielded pool notes, frontier, rolling roots, frozen era roots, retired era archive.
        let frozen_era0 = hash_u64(0xF000);
        let frozen_era1 = hash_u64(0xF001);
        src.apply_snapshot_record(
            WalRecord::SnapshotPqPool {
                nullifiers: Vec::new(),
                notes: vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]],
                roots: vec![hash_u64(0xB001), hash_u64(0xB002)],
                frontier: vec![0xEE; 32],
                pool_balance: Amount::from_bits(9_500),
            },
            true,
        );
        src.record_pq_pool_frozen_era_root(frozen_era0, true);
        src.record_pq_pool_frozen_era_root(frozen_era1, true);
        src.record_era_nullifier(0, hash_u64(0xD001));
        src.mark_era_retired(0, 150);
        src.compact_retired_era_nullifiers(0, 300, 100, frozen_era0, hash_u64(0xD999))
            .unwrap();
        src.mark_era_retired(1, 280);

        // Emit snapshot records and wire-roundtrip EVERY record into a fresh `LedgerState`!
        let snap_anchor = src.default_snapshot_anchor();
        assert!(snap_anchor.is_some());
        let records = src.contract_snapshot_records(snap_anchor);

        let mut dst = LedgerState::new();
        for (addr, sp) in &src.accounts {
            dst.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: *addr,
                    public_key: sp.public_key,
                    state: sp.state.clone(),
                },
                true,
            );
        }
        // Apply contract snapshot records before remaining spent nullifiers (open HTLC snapshot
        // records re-insert their `htlc_opened_marker` nullifiers, matching `compact_checkpoint`).
        for rec in records {
            let wire = rec.to_tagged_bytes();
            let decoded = WalRecord::from_tagged_bytes(&wire).expect("valid snapshot record wire");
            assert_eq!(decoded, rec);
            dst.apply_snapshot_record(decoded, true);
        }
        let nfs: Vec<Hash32> = src.spent_nullifiers.iter().copied().collect();
        dst.apply_in_memory(WalRecord::RecordSpentNullifiers { nullifiers: nfs }, true);

        // Verify ALL consensus maps and archival fields roundtripped losslessly!
        assert_eq!(dst.vaults, src.vaults);
        assert_eq!(dst.htlcs, src.htlcs);
        assert_eq!(dst.pay_channels, src.pay_channels);
        assert_eq!(dst.script_vaults, src.script_vaults);
        assert_eq!(dst.session_states, src.session_states);
        assert_eq!(dst.tokens, src.tokens);
        assert_eq!(dst.asset_balances, src.asset_balances);
        assert_eq!(dst.group_pledges, src.group_pledges);
        assert_eq!(dst.book_orders, src.book_orders);
        assert_eq!(dst.open_order_index, src.open_order_index);
        assert_eq!(dst.max_order_seq, src.max_order_seq);
        assert_eq!(dst.handles, src.handles);
        assert_eq!(dst.lane_nonces, src.lane_nonces);
        assert_eq!(dst.deeds, src.deeds);
        assert_eq!(dst.endorsements, src.endorsements);
        assert_eq!(dst.polls, src.polls);
        assert_eq!(dst.poll_delegations, src.poll_delegations);
        assert_eq!(dst.deposit_filters, src.deposit_filters);
        assert_eq!(dst.liquidity_pools, src.liquidity_pools);
        assert_eq!(dst.amm_lp_shares, src.amm_lp_shares);
        assert_eq!(dst.price_feeds, src.price_feeds);
        assert_eq!(dst.free_transfers_used_today, src.free_transfers_used_today);
        assert_eq!(dst.held_payments, src.held_payments);
        assert_eq!(dst.drops, src.drops);
        assert_eq!(dst.role_proxies, src.role_proxies);
        assert_eq!(dst.trade_keys, src.trade_keys);
        assert_eq!(dst.cancellable_sends, src.cancellable_sends);
        assert_eq!(dst.cancel_copilots, src.cancel_copilots);
        assert_eq!(dst.recurring_mandates, src.recurring_mandates);
        assert_eq!(dst.guardian_keys, src.guardian_keys);
        assert_eq!(dst.limited_key_limits, src.limited_key_limits);
        assert_eq!(dst.limited_key_spends, src.limited_key_spends);
        assert_eq!(dst.legacy_states, src.legacy_states);
        assert_eq!(dst.key_records, src.key_records);
        assert_eq!(dst.extensions, src.extensions);
        assert_eq!(dst.extension_locked, src.extension_locked);
        assert_eq!(dst.swap_offers, src.swap_offers);
        assert_eq!(dst.archive_roots, src.archive_roots);
        assert_eq!(dst.archived_stubs, src.archived_stubs);
        assert_eq!(dst.archived_batch_roots, src.archived_batch_roots);
        assert_eq!(
            dst.root_only_min_post_archive_nonce,
            src.root_only_min_post_archive_nonce
        );
        assert_eq!(
            dst.root_only_archive_epoch_waterline,
            src.root_only_archive_epoch_waterline
        );
        assert_eq!(dst.dust_swept_bits, src.dust_swept_bits);
        assert_eq!(dst.next_archive_seq, src.next_archive_seq);
        assert_eq!(dst.retired_era_archives, src.retired_era_archives);
        assert_eq!(dst.pq_pool_frozen_era_roots, src.pq_pool_frozen_era_roots);
        assert_eq!(dst.pq_pool_era_retired_at, src.pq_pool_era_retired_at);
        assert_eq!(dst.pq_pool_roots, src.pq_pool_roots);
        assert_eq!(dst.pq_pool_notes, src.pq_pool_notes);
        assert_eq!(dst.pq_pool_frontier, src.pq_pool_frontier);
        assert_eq!(dst.pq_pool_balance, src.pq_pool_balance);
        assert_eq!(dst.trailing_fee_ems_bits, src.trailing_fee_ems_bits);
        assert_eq!(
            dst.unreplenished_archived_bits,
            src.unreplenished_archived_bits
        );
        assert_eq!(
            dst.work_per_credit_micros_ema,
            src.work_per_credit_micros_ema
        );
        assert_eq!(dst.forwarding_phi_bytes, src.forwarding_phi_bytes);
        assert_eq!(
            dst.locked_contracts_total_bits,
            src.locked_contracts_total_bits
        );
        assert_eq!(dst.archived_total_bits, src.archived_total_bits);
        assert_eq!(dst.state_merkle_root(), src.state_merkle_root());

        let expected_root = dst.state_merkle_root();
        dst.recompute_state_tree();
        assert_eq!(dst.state_merkle_root(), expected_root);
    }

    #[test]
    fn contract_snapshot_preserves_full_rolling_pq_roots_alongside_frozen_era_roots_without_anchor()
    {
        let mut src = LedgerState::new();
        for i in 0..MAX_RECENT_PQ_POOL_ROOTS as u64 {
            src.record_pq_pool_root(hash_u64(1_000 + i), true);
        }
        let f0 = hash_u64(0xFFFF_0001);
        let f1 = hash_u64(0xFFFF_0002);
        src.record_pq_pool_frozen_era_root(f0, true);
        src.record_pq_pool_frozen_era_root(f1, true);
        assert_eq!(src.pq_pool_roots.len(), MAX_RECENT_PQ_POOL_ROOTS + 2);

        // Even with `anchor = None`, SnapshotPqPool and Archive::StateSnapshot both emit!
        let recs = src.contract_snapshot_records(None);
        let mut dst = LedgerState::new();
        for rec in recs {
            dst.apply_snapshot_record(rec, true);
        }
        assert_eq!(dst.pq_pool_roots, src.pq_pool_roots);
        assert_eq!(dst.pq_pool_frozen_era_roots, src.pq_pool_frozen_era_roots);
        assert_eq!(dst.state_merkle_root(), src.state_merkle_root());
    }

    #[test]
    fn debited_accounts_covers_single_and_multi_record_variants_exhaustively() {
        let mut state = LedgerState::new();
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let carol = account_keypair(&[0x33; 32]);
        let asset = Hash32([0xA1; 32]);
        let ext_id = Hash32([0xE1; 32]);

        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(5_000)),
                },
                true,
            );
        }

        // 1. UpsertAccount credit-only vs debit / aux change.
        let mut credit_st = state.accounts[&alice.address()].state.clone();
        credit_st.balance = Amount::from_bits(1_500);
        assert!(
            debited_accounts_of_record(
                &state,
                &WalRecord::UpsertAccount {
                    address: alice.address(),
                    public_key: alice.public_key(),
                    state: credit_st.clone(),
                }
            )
            .is_empty()
        );
        credit_st.aux_commitment = Hash32([0x5A; 32]);
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::UpsertAccount {
                    address: alice.address(),
                    public_key: alice.public_key(),
                    state: credit_st,
                }
            ),
            vec![alice.address()]
        );

        // 2. UpsertSwapOffer & RemoveSwapOffer.
        let offer = make_swap_offer(0x31, &alice, 400);
        let upsert_offer = WalRecord::UpsertSwapOffer {
            offer: offer.clone(),
        };
        assert_eq!(
            debited_accounts_of_record(&state, &upsert_offer),
            vec![alice.address()]
        );
        state.apply_in_memory(upsert_offer, true);
        // Same amount re-upsert is not a new debit.
        assert!(
            debited_accounts_of_record(
                &state,
                &WalRecord::UpsertSwapOffer {
                    offer: offer.clone()
                }
            )
            .is_empty()
        );
        // Removing an active swap offer flags maker.
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::RemoveSwapOffer {
                    offer_id: offer.offer_id,
                }
            ),
            vec![alice.address()]
        );

        // 3. RecordExtensionEntry & SetExtensionLocked (deposit vs withdrawal).
        let ext = ExtensionRegistryEntry::new(
            ext_id,
            0x02,
            hash_u64(5),
            bob.address(),
            Amount::from_bits(200),
        );
        let reg_ext = WalRecord::RecordExtensionEntry { entry: ext };
        assert_eq!(
            debited_accounts_of_record(&state, &reg_ext),
            vec![bob.address()]
        );
        state.apply_in_memory(reg_ext, true);

        // Increasing turnstile locked balance (deposit by arbitrary user) must NOT falsely flag owner.
        let lock_up = WalRecord::SetExtensionLocked {
            extension_id: ext_id,
            asset_id: Hash32::ZERO,
            amount: Amount::from_bits(500),
        };
        assert!(debited_accounts_of_record(&state, &lock_up).is_empty());
        state.apply_in_memory(lock_up, true);

        // Decreasing turnstile locked balance (withdrawal) flags extension owner.
        let lock_down = WalRecord::SetExtensionLocked {
            extension_id: ext_id,
            asset_id: Hash32::ZERO,
            amount: Amount::from_bits(300),
        };
        assert_eq!(
            debited_accounts_of_record(&state, &lock_down),
            vec![bob.address()]
        );

        // 4. SetKeyRecord live vs snapshot.
        let key_rec = KeyRecord {
            generation: 1,
            active_pubkey: alice.public_key(),
            escape_root: None,
            escape_signed_only: false,
        };
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::SetKeyRecord {
                    tx_id: Some(hash_u64(50)),
                    address: alice.address(),
                    record: key_rec,
                    fee_burned: Amount::ZERO,
                    account_updates: Vec::new(),
                }
            ),
            vec![alice.address()]
        );
        assert!(
            debited_accounts_of_record(
                &state,
                &WalRecord::SetKeyRecord {
                    tx_id: None,
                    address: alice.address(),
                    record: key_rec,
                    fee_burned: Amount::ZERO,
                    account_updates: Vec::new(),
                }
            )
            .is_empty()
        );

        // 5. Multi-record batch:
        //    Rec 1 debits Alice (1000 -> 400);
        //    Rec 2 credits Alice back (400 -> 1200) and onboards Carol with 500;
        //    Rec 3 debits Carol (500 -> 300) and lowers Bob's extension locked balance (500 -> 200).
        //    `debited_accounts_of_records` must catch [Alice, Carol, Bob] without cloning `state`!
        let batch = vec![
            WalRecord::UpsertVaultState {
                tx_id: Some(hash_u64(60)),
                owner: alice.address(),
                vault: VaultState::new(Amount::from_bits(600), 1_000, 0, Hash32::ZERO),
                account_updates: vec![(alice.address(), Amount::from_bits(400))],
                fee_burned: Amount::ZERO,
            },
            WalRecord::SettleCheck {
                check_id: hash_u64(61),
                account_updates: vec![(alice.address(), Amount::from_bits(1_200))],
                fee_burned: Amount::ZERO,
                auto_onboard_account: Some((
                    carol.address(),
                    carol.public_key(),
                    AccountState::new(Amount::from_bits(500), Amount::from_bits(5_000)),
                )),
            },
            WalRecord::UpsertToken {
                tx_id: hash_u64(62),
                asset: None,
                balance_updates: vec![(alice.address(), asset, 10)],
                account_updates: vec![(carol.address(), Amount::from_bits(300))],
                fee_burned: Amount::ZERO,
            },
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::from_bits(200),
            },
        ];
        assert_eq!(
            debited_accounts_of_records(&state, &batch),
            vec![alice.address(), carol.address(), bob.address()]
        );

        // 6. Archive::Archive flags archived hot accounts; Archive::Snapshot does not.
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::Archive(ArchiveRecord::Archive {
                    archive_root: hash_u64(70),
                    evict_key_bundles: false,
                    addresses: vec![alice.address()],
                })
            ),
            vec![alice.address()]
        );
        assert!(
            debited_accounts_of_record(
                &state,
                &WalRecord::Archive(ArchiveRecord::Snapshot {
                    roots: Vec::new(),
                    stubs: Vec::new(),
                })
            )
            .is_empty()
        );

        // 7. UpsertRestrictedKey bind flags owner.
        assert_eq!(
            debited_accounts_of_record(
                &state,
                &WalRecord::UpsertRestrictedKey {
                    tx_id: hash_u64(71),
                    proxy_bind: Some((
                        alice.address(),
                        bob.public_key(),
                        KEY_ROLE_TRADE_ONLY,
                        hash_u64(72)
                    )),
                    poll: None,
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                }
            ),
            vec![alice.address()]
        );
    }

    #[test]
    fn c08_snapshot_preserves_pq_pool_recent_roots_fifo_order_and_4097_eviction() {
        let mut src = LedgerState::new();
        let frozen_root = Hash32([0x00; 32]);
        src.record_pq_pool_frozen_era_root(frozen_root, true);

        // Push MAX_RECENT_PQ_POOL_ROOTS (4,096) non-monotonic hashes (explicitly descending in
        // leading byte order so lexicographical BTreeSet iteration is the exact reverse of FIFO!).
        let count = crate::MAX_RECENT_PQ_POOL_ROOTS;
        let mut inserted_fifo = Vec::with_capacity(count);
        for i in 0..count {
            let mut raw = [0u8; 32];
            let desc = u64::MAX - (i as u64);
            raw[..8].copy_from_slice(&desc.to_be_bytes());
            raw[8..16].copy_from_slice(&(i as u64).to_le_bytes());
            let r = Hash32(raw);
            inserted_fifo.push(r);
            src.record_pq_pool_root(r, true);
        }
        assert_eq!(src.pq_pool_recent_roots.len(), count);
        let sorted_order: Vec<Hash32> = src
            .pq_pool_roots
            .iter()
            .filter(|r| !src.pq_pool_frozen_era_roots.contains(*r))
            .copied()
            .collect();
        assert_ne!(
            src.rolling_pq_pool_roots_fifo(),
            sorted_order,
            "test precondition: FIFO order must differ from lexicographical BTreeSet order"
        );

        let root_before_recompute = src.state_merkle_root();
        let wide_src = src.state_commitment_true_384();
        src.recompute_state_tree();
        assert_eq!(
            src.state_merkle_root(),
            root_before_recompute,
            "incremental FIFO order leaves must match recompute_state_tree"
        );

        // Export snapshot and restore into a fresh LedgerState.
        let snapshot_records = src.contract_snapshot_records(None);
        let mut fresh = LedgerState::new();
        for rec in &snapshot_records {
            assert!(fresh.apply_snapshot_record(rec.clone(), true));
        }
        assert_eq!(fresh.pq_pool_recent_roots, src.pq_pool_recent_roots);
        assert_eq!(fresh.pq_pool_roots, src.pq_pool_roots);
        assert_eq!(fresh.state_merkle_root(), src.state_merkle_root());
        assert_eq!(fresh.state_commitment_true_384(), wide_src);

        // Adversarial check: a scrambled (lexicographically sorted) rolling_roots snapshot
        // MUST immediately diverge in `state_merkle_root()` and `state_commitment_true_384()`.
        let mut scrambled = LedgerState::new();
        for rec in &snapshot_records {
            let tampered = match rec {
                WalRecord::SnapshotPqPool {
                    nullifiers,
                    notes,
                    frontier,
                    pool_balance,
                    ..
                } => WalRecord::SnapshotPqPool {
                    nullifiers: nullifiers.clone(),
                    notes: notes.clone(),
                    roots: sorted_order.clone(),
                    frontier: frontier.clone(),
                    pool_balance: *pool_balance,
                },
                other => other.clone(),
            };
            assert!(scrambled.apply_snapshot_record(tampered, true));
        }
        assert_ne!(
            scrambled.state_merkle_root(),
            src.state_merkle_root(),
            "permuted rolling_roots must be rejected by state_merkle_root()"
        );

        // Insert shielded tx root #4,097 into BOTH src and fresh: both must evict the EXACT
        // chronological oldest root (`inserted_fifo[0]`), NOT the lexicographical minimum!
        let root_4097 = Hash32([0x55; 32]);
        src.record_pq_pool_root(root_4097, true);
        fresh.record_pq_pool_root(root_4097, true);

        assert!(!src.pq_pool_roots.contains(&inserted_fifo[0]));
        assert!(!fresh.pq_pool_roots.contains(&inserted_fifo[0]));
        assert!(src.pq_pool_roots.contains(&inserted_fifo[count - 1]));
        assert!(fresh.pq_pool_roots.contains(&inserted_fifo[count - 1]));
        assert!(src.pq_pool_roots.contains(&frozen_root));
        assert!(fresh.pq_pool_roots.contains(&frozen_root));
        assert_eq!(fresh.pq_pool_recent_roots, src.pq_pool_recent_roots);
        assert_eq!(fresh.pq_pool_roots, src.pq_pool_roots);
        assert_eq!(fresh.state_merkle_root(), src.state_merkle_root());
        assert_eq!(
            fresh.state_commitment_true_384(),
            src.state_commitment_true_384()
        );
        let expected_after = src.state_merkle_root();
        src.recompute_state_tree();
        assert_eq!(src.state_merkle_root(), expected_after);
    }

    #[test]
    fn c09_c24_c02_c15_med05_consensus_state_snapshots_roots_and_undo() {
        let mut src = LedgerState::new();
        let alice = account_keypair(&[0xA1; 32]);
        let bob = account_keypair(&[0xB2; 32]);
        let carol = account_keypair(&[0xC3; 32]);
        let dave = account_keypair(&[0xD4; 32]);
        let erin = account_keypair(&[0xE5; 32]);

        src.apply_in_memory(
            WalRecord::OpenSeal {
                epoch: EpochId(10),
                time_unix: 1_800_000_000,
            },
            true,
        );
        for kp in [&alice, &bob, &carol, &dave, &erin] {
            src.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(5_000)),
                },
                true,
            );
        }

        // 1. C-09: Fast-path txs record their canonical settled `epoch` (ignoring local seal_clock
        //    = EpochId(10)), survive snapshot export/import via RestoreFinalizedTxOrder, and evict
        //    oldest-epoch first identically on both original and snapshot-synced nodes.
        let tx_ep1_high = Hash32([0xFF; 32]);
        let tx_ep2_mid = Hash32([0x80; 32]);
        let tx_ep3_low = Hash32([0x01; 32]);
        for (i, (tx_id, ep)) in [
            (tx_ep1_high, EpochId(1)),
            (tx_ep2_mid, EpochId(2)),
            (tx_ep3_low, EpochId(3)),
        ]
        .into_iter()
        .enumerate()
        {
            src.apply_in_memory(
                WalRecord::RecordFastFinality {
                    tx_id,
                    sender: alice.address(),
                    new_nonce: (i as u64) + 1,
                    new_balance: Amount::from_bits(1_000 - ((i as u128) + 1) * 10),
                    new_daily_spent: Amount::from_bits(((i as u128) + 1) * 10),
                    day_index: 1,
                    recipient_stealth: Address::from_bytes([0x90 + i as u8; 32]),
                    stealth_amount: Amount::from_bits(10),
                    fee_burned: Amount::ZERO,
                    fee_worker: Amount::ZERO,
                    nullifier: None,
                    epoch: ep,
                },
                true,
            );
        }
        assert!(src.finalized_tx_order.contains(&(EpochId(1), tx_ep1_high)));
        assert!(src.finalized_tx_order.contains(&(EpochId(2), tx_ep2_mid)));
        assert!(src.finalized_tx_order.contains(&(EpochId(3), tx_ep3_low)));

        // 2. C-02 & C-24: Persisted last_epoch_difficulty_q8 and StoredLaneFeeMarket commit to
        //    state_merkle_root(), state_commitment_true_384(), snapshots, and undo rollback.
        let r0 = src.state_merkle_root();
        let diff_rec = WalRecord::SetEpochDifficulty {
            difficulty_q8: 15 * 256 + 128,
        };
        let mut undo = crate::LedgerUndoLog::begin(&src);
        undo.apply_in_memory(&mut src, diff_rec.clone(), true);
        let r1 = src.state_merkle_root();
        assert_ne!(r1, r0);
        assert_eq!(src.last_epoch_difficulty_q8, 15 * 256 + 128);
        undo.rollback(&mut src);
        assert_eq!(src.last_epoch_difficulty_q8, 0);
        assert_eq!(src.state_merkle_root(), r0);
        src.apply_in_memory(diff_rec, true);

        let mut market =
            crate::StoredLaneFeeMarket::new_with_capacities(1_000, true, 100, 1_000, 500);
        market.on_epoch_sealed(900, 80, 750);
        let fee_rec = WalRecord::SetLaneFeeMarket { market };
        let mut undo = crate::LedgerUndoLog::begin(&src);
        undo.apply_in_memory(&mut src, fee_rec.clone(), true);
        let r2 = src.state_merkle_root();
        assert_ne!(r2, r1);
        assert_eq!(src.lane_fee_market, Some(market));
        undo.rollback(&mut src);
        assert_eq!(src.lane_fee_market, None);
        assert_eq!(src.state_merkle_root(), r1);
        src.apply_in_memory(fee_rec, true);

        // 3. C-15: Canonical raw 32-byte RPO pool nullifiers stay separated from contract nullifiers,
        //    commit to state_merkle_root(), round-trip through snapshots, and roll back via undo.
        let raw_nf_1 = [0x11u8; 32];
        let raw_nf_2 = [0x22u8; 32];
        let unrelated_contract_nf = Hash32([0x99; 32]);
        src.insert_nullifier_mem(unrelated_contract_nf, true);

        let nf_rec = WalRecord::RecordPqPoolEraNullifiers {
            era: 0,
            keyed_nullifiers: Vec::new(),
            raw_nullifiers: vec![Hash32(raw_nf_1), Hash32(raw_nf_2)],
        };
        let r_before_nf = src.state_merkle_root();
        let mut undo = crate::LedgerUndoLog::begin(&src);
        undo.apply_in_memory(&mut src, nf_rec.clone(), true);
        assert_ne!(src.state_merkle_root(), r_before_nf);
        assert_eq!(src.pq_pool_raw_nullifiers.len(), 2);
        assert!(src.pq_pool_raw_nullifiers.contains(&raw_nf_1));
        assert!(src.pq_pool_raw_nullifiers.contains(&raw_nf_2));
        assert!(
            !src.pq_pool_raw_nullifiers
                .contains(&unrelated_contract_nf.0)
        );
        undo.rollback(&mut src);
        assert!(src.pq_pool_raw_nullifiers.is_empty());
        assert_eq!(src.state_merkle_root(), r_before_nf);
        src.apply_in_memory(nf_rec, true);

        // 4. 06 MED-05: `pq_pool_era_retired_at`, `next_archive_seq`, and
        //    `StoredOfflineAllowance::owner_pubkey` all commit into state_merkle_root().
        let r_pre_retire = src.state_merkle_root();
        src.mark_era_retired(0, 10);
        assert_ne!(src.state_merkle_root(), r_pre_retire);

        let r_pre_allow = src.state_merkle_root();
        let allow_id = Hash32([0x77; 32]);
        let mut allow = crate::StoredOfflineAllowance {
            allowance_id: allow_id,
            owner: alice.address(),
            owner_pubkey: alice.public_key(),
            amount: Amount::from_bits(100),
            pay_until_unix: 2_000_000_000,
            claims_until_unix: 2_000_000_100,
            paid_out: Amount::ZERO,
            double_spent: false,
            closed: false,
            claims: Vec::new(),
        };
        src.apply_in_memory(
            WalRecord::UpsertOfflineAllowance {
                tx_id: Hash32([0x78; 32]),
                allowance: allow.clone(),
                auto_onboard_account: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        let r_allow_pk1 = src.state_merkle_root();
        assert_ne!(r_allow_pk1, r_pre_allow);
        // Rotating `owner_pubkey` on the same `owner` address MUST change state_merkle_root()!
        allow.owner_pubkey = bob.public_key();
        src.apply_in_memory(
            WalRecord::UpsertOfflineAllowance {
                tx_id: Hash32([0x79; 32]),
                allowance: allow,
                auto_onboard_account: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_ne!(src.state_merkle_root(), r_allow_pk1);

        // Next archive seq committed via root-only archival.
        let r_pre_arch = src.state_merkle_root();
        let archived_res = src
            .archive_accounts_root_only(
                &[erin.address()],
                EpochId(10),
                Amount::from_bits(1),
                false,
                true,
            )
            .unwrap();
        assert!(archived_res.is_some());
        assert_eq!(src.next_archive_seq, 1);
        assert_ne!(src.state_merkle_root(), r_pre_arch);

        // Verify incremental state_tree matches full recompute_state_tree AND snapshot round-trip.
        let expected_root = src.state_merkle_root();
        let expected_wide = src.state_commitment_true_384();
        let mut recomputed = src.clone();
        recomputed.recompute_state_tree();
        assert_eq!(recomputed.state_merkle_root(), expected_root);

        let snap = src.contract_snapshot_records(Some(unrelated_contract_nf));
        let mut fresh = LedgerState::new();
        // Mirror snapshot_server + sync_handlers: restore hot accounts, stealth UTXOs, and
        // spent_nullifiers before replaying contract_snapshot_records.
        for (&addr, sp) in &src.accounts {
            fresh.upsert_account_mem(addr, sp.clone(), true);
        }
        for (&addr, &amt) in &src.stealth_utxos {
            let _ = fresh.add_stealth_utxo_mem(addr, amt, true);
        }
        for &nf in &src.spent_nullifiers {
            fresh.insert_nullifier_mem(nf, true);
        }
        for rec in snap {
            assert!(fresh.apply_snapshot_record(rec, true));
        }
        assert_eq!(fresh.last_epoch_difficulty_q8, src.last_epoch_difficulty_q8);
        assert_eq!(fresh.lane_fee_market, src.lane_fee_market);
        assert_eq!(fresh.pq_pool_raw_nullifiers, src.pq_pool_raw_nullifiers);
        assert_eq!(fresh.pq_pool_era_nullifiers, src.pq_pool_era_nullifiers);
        assert_eq!(fresh.pq_pool_era_retired_at, src.pq_pool_era_retired_at);
        assert_eq!(fresh.next_archive_seq, src.next_archive_seq);
        assert_eq!(
            fresh.offline_allowances[&allow_id].owner_pubkey,
            src.offline_allowances[&allow_id].owner_pubkey
        );
        let src_non_nf_order: Vec<(EpochId, Hash32)> = src
            .finalized_tx_order
            .iter()
            .filter(|(_, tx_id)| !src.spent_nullifiers.contains(tx_id))
            .copied()
            .collect();
        let fresh_non_nf_order: Vec<(EpochId, Hash32)> = fresh
            .finalized_tx_order
            .iter()
            .filter(|(_, tx_id)| !fresh.spent_nullifiers.contains(tx_id))
            .copied()
            .collect();
        assert_eq!(fresh_non_nf_order, src_non_nf_order);
        assert_eq!(fresh.state_merkle_root(), expected_root);
        assert_eq!(fresh.state_commitment_true_384(), expected_wide);

        // Prune fast tx IDs on BOTH src and fresh: oldest epoch (EpochId(1)) evicted first!
        let mut src_pruned = src.clone();
        let mut fresh_pruned = fresh.clone();
        assert_eq!(src_pruned.prune_superseded_fast_tx_ids(2), 1);
        assert_eq!(fresh_pruned.prune_superseded_fast_tx_ids(2), 1);
        assert!(!src_pruned.finalized_txs.contains(&tx_ep1_high));
        assert!(!fresh_pruned.finalized_txs.contains(&tx_ep1_high));
        assert!(src_pruned.finalized_txs.contains(&tx_ep2_mid));
        assert!(fresh_pruned.finalized_txs.contains(&tx_ep2_mid));
        assert!(src_pruned.finalized_txs.contains(&tx_ep3_low));
        assert!(fresh_pruned.finalized_txs.contains(&tx_ep3_low));
        let src_after_order: Vec<(EpochId, Hash32)> = src_pruned
            .finalized_tx_order
            .iter()
            .filter(|(_, tx_id)| !src_pruned.spent_nullifiers.contains(tx_id))
            .copied()
            .collect();
        let fresh_after_order: Vec<(EpochId, Hash32)> = fresh_pruned
            .finalized_tx_order
            .iter()
            .filter(|(_, tx_id)| !fresh_pruned.spent_nullifiers.contains(tx_id))
            .copied()
            .collect();
        assert_eq!(src_after_order, fresh_after_order);

        // 5. 06 MED-05: `collect_protected_accounts` / `dormant_archivable_accounts` protects
        //    0-balance dormant accounts owning script_vaults, deeds, swap_offers, extensions, tokens.
        let mut prot = LedgerState::new();
        let sv_dep = account_keypair(&[0x11; 32]);
        let deed_own = account_keypair(&[0x12; 32]);
        let swap_maker = account_keypair(&[0x13; 32]);
        let ext_own = account_keypair(&[0x14; 32]);
        let tok_iss = account_keypair(&[0x15; 32]);
        let unprotected = account_keypair(&[0x16; 32]);
        for kp in [
            &sv_dep,
            &deed_own,
            &swap_maker,
            &ext_own,
            &tok_iss,
            &unprotected,
        ] {
            prot.upsert_account_mem(
                kp.address(),
                StoredAccount {
                    public_key: kp.public_key(),
                    state: AccountState::new(Amount::ZERO, Amount::ZERO),
                },
                true,
            );
        }
        prot.apply_in_memory(
            WalRecord::UpsertScriptVault {
                vault: crate::StoredScriptVault {
                    vault_id: hash_u64(101),
                    depositor: sv_dep.address(),
                    amount: Amount::from_bits(50),
                    script_hash: hash_u64(102),
                    spent: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        prot.apply_in_memory(
            WalRecord::UpsertDeedOrEndorsement {
                tx_id: hash_u64(103),
                deed: Some(crate::StoredDeed {
                    deed_id: hash_u64(104),
                    issuer: deed_own.address(),
                    owner: deed_own.address(),
                    collection: "art".to_owned(),
                    title: "one".to_owned(),
                    content_hash: hash_u64(105),
                }),
                endorsement: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        prot.apply_in_memory(
            WalRecord::UpsertSwapOffer {
                offer: make_swap_offer(0x41, &swap_maker, 50),
            },
            true,
        );
        prot.apply_in_memory(
            WalRecord::RecordExtensionEntry {
                entry: ExtensionRegistryEntry::new(
                    hash_u64(106),
                    1,
                    hash_u64(107),
                    ext_own.address(),
                    Amount::from_bits(100),
                ),
            },
            true,
        );
        prot.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: hash_u64(108),
                asset: Some(crate::StoredToken {
                    asset_id: hash_u64(109),
                    issuer: tok_iss.address(),
                    ticker: "TST".to_owned(),
                    total_supply: 1_000,
                    decimals: 6,
                }),
                balance_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        let archivable = prot.dormant_archivable_accounts(
            crate::archival::DEFAULT_DORMANT_THRESHOLD_EPOCHS + 10,
            2_000_000_000,
            crate::archival::DEFAULT_DORMANT_THRESHOLD_EPOCHS,
            16,
            &alloc::collections::BTreeSet::new(),
        );
        assert_eq!(archivable, vec![unprotected.address()]);
    }

    #[test]
    fn da_p5_1_every_contract_snapshot_record_stays_under_80kib_worst_case_and_roundtrips() {
        const MAX_EXPECTED_BYTES: usize = 80 * 1024;
        const MAX_SYNC_CONTRACT_RECORD_BYTES: usize = 98_304;
        let mut src = LedgerState::new();
        let anchor = hash_u64(0xA0_0001);
        src.insert_nullifier_mem(anchor, true);

        // 1. 16 x 4,092-B V3 OMR shielded notes + 2,048 rolling pool roots + 1,032-B frontier.
        for i in 0..16u64 {
            src.pq_pool_notes
                .push(vec![(i as u8).wrapping_add(1); 4_092]);
        }
        src.pq_pool_total_notes = 16;
        src.pq_pool_frontier = vec![0x42; 1_032];
        src.pq_pool_balance = Amount::from_bits(500_000_000_000);
        for i in 0..2_048u64 {
            src.record_pq_pool_root(hash_u64(0x10_0000 + i), true);
        }

        // 2. 3,000 finalized fast-payment tx IDs in finalized_txs + finalized_tx_order.
        for i in 0..3_000u64 {
            src.record_finalized_tx_at(hash_u64(0x20_0000 + i), EpochId(100 + (i % 50)));
        }

        // 3. 3,000 daily handover authors in release_handover.day_compute.
        let authors: Vec<(Address, u64)> = (0..3_000u64)
            .map(|i| {
                let mut b = [0u8; 32];
                b[..8].copy_from_slice(&(0x30_0000 + i).to_le_bytes());
                (Address::from_bytes(b), 10 + (i % 100))
            })
            .collect();
        src.apply_in_memory(
            WalRecord::RecordSealCompute {
                epoch: EpochId(1_440),
                settled_fees: Amount::from_bits(1_000_000),
                authors,
            },
            true,
        );

        // 4. 2,000 frozen pool spends + 64 anchors in pq_pool_fast.
        let fast_anchors: Vec<Hash32> = (0..64u64).map(|i| hash_u64(0x40_0000 + i)).collect();
        let fast_frozen: Vec<(Hash32, EpochId, Hash32)> = (0..2_000u64)
            .map(|i| {
                (
                    hash_u64(0x50_0000 + i),
                    EpochId(500 + (i % 10)),
                    hash_u64(0x60_0000 + i),
                )
            })
            .collect();
        src.apply_in_memory(
            WalRecord::SetPqPoolFastState {
                anchors: fast_anchors,
                frozen: fast_frozen,
            },
            true,
        );

        // 5. 600 compacted retired pool eras + 600 uncompacted retired eras across all
        //    ArchiveRecord::StateSnapshot + SetPqPoolMeta maps.
        for era in 0..600u32 {
            let note_root = [((era & 0xff) as u8).wrapping_add(1); 32];
            let nf_root = [((era & 0xff) as u8).wrapping_add(7); 32];
            let backup_root = [((era & 0xff) as u8).wrapping_add(13); 48];
            let rec = crate::RetiredEraRecord {
                era,
                frozen_note_root: Hash32(note_root),
                retired_at_epoch: u64::from(era) * 100,
                unspent_archive_root: Hash32(nf_root),
                evicted_nullifier_count: u64::from(era) + 1,
                retired_backup_root_384: backup_root,
            };
            src.retired_era_archives.insert(era, rec);
            src.record_pq_pool_frozen_era_root(hash_u64(0x70_0000 + u64::from(era)), false);
            src.pq_pool_era_retired_at
                .insert(600 + era, u64::from(600 + era) * 100);
            src.retired_era_backup_roots_384.insert(era, backup_root);
            src.retired_era_note_roots.insert(era, note_root);
            src.retired_era_nullifier_roots.insert(era, nf_root);
            src.revival_nullifiers
                .insert(hash_u64(0x80_0000 + u64::from(era)).0);
        }
        src.recompute_state_tree();

        // Stream EVERY snapshot record, assert strict byte bound, and replay into fresh state.
        let mut fresh = LedgerState::new();
        fresh.insert_nullifier_mem(anchor, true);
        let mut max_seen = 0usize;
        let mut count = 0usize;
        src.for_each_contract_snapshot_record(Some(anchor), |rec| -> Result<(), ()> {
            let bytes = rec.to_tagged_bytes();
            let len = bytes.len();
            max_seen = max_seen.max(len);
            count += 1;
            assert!(
                len <= MAX_EXPECTED_BYTES,
                "snapshot record #{count} exceeded 80 KiB cap ({MAX_SYNC_CONTRACT_RECORD_BYTES} B sync limit): {len} B (tag={})",
                bytes[0]
            );
            let decoded = WalRecord::decode(bytes[0], &bytes[1..])
                .expect("every emitted snapshot record must decode cleanly");
            assert!(fresh.apply_snapshot_record(decoded, true));
            Ok(())
        })
        .unwrap();

        assert!(count > 10, "expected chunked snapshot records");
        assert!(max_seen <= MAX_EXPECTED_BYTES);
        assert_eq!(fresh.pq_pool_notes, src.pq_pool_notes);
        assert_eq!(fresh.pq_pool_recent_roots, src.pq_pool_recent_roots);
        assert_eq!(fresh.pq_pool_fast, src.pq_pool_fast);
        assert_eq!(fresh.release_handover, src.release_handover);
        assert_eq!(fresh.finalized_tx_order, src.finalized_tx_order);
        assert_eq!(fresh.retired_era_archives, src.retired_era_archives);
        assert_eq!(fresh.state_merkle_root(), src.state_merkle_root());
        assert_eq!(
            fresh.state_commitment_true_384(),
            src.state_commitment_true_384()
        );

        // RP-2 Defect 1: strict atomic replace on `SetPqPoolFastState` even when `anchors` is
        // empty, and clean multi-chunk `AppendPqPoolFastFrozen` overwrite onto non-empty state!
        let f1 = (hash_u64(0x90_0001), EpochId(10), hash_u64(0x91_0001));
        let f2 = (hash_u64(0x90_0002), EpochId(10), hash_u64(0x91_0002));
        let mut s = LedgerState::new();
        s.apply_in_memory(
            WalRecord::SetPqPoolFastState {
                anchors: vec![hash_u64(0xAA01)],
                frozen: vec![f1, f2],
            },
            true,
        );
        s.apply_in_memory(
            WalRecord::SetPqPoolFastState {
                anchors: Vec::new(),
                frozen: vec![f2],
            },
            true,
        );
        assert!(s.pq_pool_fast.anchors.is_empty());
        assert_eq!(s.pq_pool_fast.frozen, vec![f2]);

        let mut empty_anchor_large = crate::PqPoolFastState {
            anchors: Vec::new(),
            frozen: (0..2_100u64)
                .map(|i| {
                    (
                        hash_u64(0xB0_0000 + i),
                        EpochId(20),
                        hash_u64(0xC0_0000 + i),
                    )
                })
                .collect(),
        };
        empty_anchor_large.frozen.sort_unstable();
        let snap_recs = empty_anchor_large.to_snapshot_records();
        assert_eq!(snap_recs.len(), 3);
        assert!(matches!(snap_recs[0], WalRecord::SetPqPoolFastState { .. }));
        assert!(matches!(
            snap_recs[1],
            WalRecord::AppendPqPoolFastFrozen { .. }
        ));
        assert!(matches!(
            snap_recs[2],
            WalRecord::AppendPqPoolFastFrozen { .. }
        ));
        // Replay onto a state that already has stale anchors & stale frozen rows: chunk 0 MUST
        // wipe stale state and chunks 1..2 MUST append the remaining rows cleanly.
        let mut target = LedgerState::new();
        target.apply_in_memory(
            WalRecord::SetPqPoolFastState {
                anchors: vec![hash_u64(0xDEAD)],
                frozen: vec![f1],
            },
            true,
        );
        for rec in snap_recs {
            let wire = rec.to_tagged_bytes();
            assert!(wire.len() <= MAX_EXPECTED_BYTES);
            let decoded = WalRecord::decode(wire[0], &wire[1..]).unwrap();
            assert!(target.apply_snapshot_record(decoded, true));
        }
        assert_eq!(target.pq_pool_fast, empty_anchor_large);
        let mut expected = LedgerState::new();
        expected.apply_in_memory(empty_anchor_large.to_record(), true);
        assert_eq!(target.state_merkle_root(), expected.state_merkle_root());
    }

    #[test]
    fn tg01_full_ledger_state_snapshot_roundtrips_256_and_384_roots() {
        let mut src = LedgerState::new();
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let carol = account_keypair(&[0x33; 32]);
        let anchor = hash_u64(0xFA01);

        src.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(1_000_000_000_000),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(alice.address(), Amount::from_bits(5_000))],
            },
            true,
        );
        for kp in [&alice, &bob, &carol] {
            src.upsert_account_mem(
                kp.address(),
                StoredAccount {
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(100_000_000),
                        Amount::from_bits(50_000_000),
                    ),
                },
                true,
            );
        }
        src.insert_nullifier_mem(anchor, true);

        // pq_pool_fast, signal_tally, holder_tally, holder_proposal_snapshots
        src.apply_in_memory(
            WalRecord::SetPqPoolFastState {
                anchors: vec![hash_u64(1), hash_u64(2)],
                frozen: vec![(hash_u64(3), EpochId(5), hash_u64(4))],
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(5)),
                rows: vec![(2, 1_000, 2_000, Some(10), None)],
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetHolderTally {
                rows: vec![(2, 500, 5, 1_000)],
                nullifiers: vec![(2, hash_u64(5))],
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetHolderProposalSnapshot {
                version: 2,
                snapshot: crate::HolderProposalSnapshot {
                    snapshot_root: hash_u64(6).0,
                    unspent_root: hash_u64(7).0,
                    pool_value_at_snapshot: 100_000,
                    snapshot_epoch: EpochId(5),
                },
            },
            true,
        );

        // cross_shard_locked, state_bond_locks + owners, compacted_legacy_root/count
        src.apply_in_memory(
            WalRecord::SetCrossShardLocked {
                source_shard: 0,
                dest_shard: 1,
                asset_id: Hash32::ZERO,
                locked_bits: 77_777,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetStateBondLockWithOwner {
                object_id: hash_u64(8),
                owner: alice.address(),
                locked_bond_bits: 25_000,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetCompactedLegacies {
                compacted_root: hash_u64(9),
                compacted_count: 14,
            },
            true,
        );

        // last_epoch_difficulty_q8, lane_fee_market, finalized_tx_order, dust_swept_dripped_bits
        src.apply_in_memory(
            WalRecord::SetEpochDifficulty {
                difficulty_q8: 4_096,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetLaneFeeMarket {
                market: crate::StoredLaneFeeMarket::new_with_capacities(
                    10_000_000, true, 1_000, 500, 250,
                ),
            },
            true,
        );
        src.record_finalized_tx_at(hash_u64(10), EpochId(3));
        src.record_finalized_tx_at(hash_u64(11), EpochId(4));
        src.apply_in_memory(
            WalRecord::SetDustSweptDripped {
                dust_swept_dripped_bits: 12_345,
            },
            true,
        );

        // pq_pool_sunset, backup_frontier_384, pq_pool_live_root, pq_pool_clean_frontier,
        // retired_era_backup_roots_384, pq_pool_era_raw_nullifiers, revival_nullifiers
        let mut bf = crate::BackupNoteFrontier384::default();
        bf.append([0xAB; 48]).unwrap();
        src.apply_in_memory(
            WalRecord::SetPqPoolBackupFrontier384 {
                frontier: bf.clone(),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetPqPoolSunset {
                sunset: crate::PoolSunsetState {
                    frozen_rpo_era: 0,
                    activated_epoch: EpochId(99),
                    frozen_pool_balance_bits: 500_000,
                    reason_code: 1,
                },
            },
            true,
        );
        src.apply_in_memory(WalRecord::SetPqPoolLiveRoot { root: hash_u64(13) }, true);
        src.apply_in_memory(
            WalRecord::SetPqPoolCleanFrontier {
                frontier: vec![0x01; 1_032],
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: vec![hash_u64(14)],
                raw_nullifiers: vec![hash_u64(15)],
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetPqPoolMeta {
                total_notes: 5,
                active_era: 0,
                note_acc: hash_u64(16),
                backup_root_384: bf.root(),
                retired_era_note_roots: vec![(0, hash_u64(17))],
                retired_era_nullifier_roots: vec![(0, hash_u64(18))],
                revival_nullifiers: vec![hash_u64(19)],
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::Archive(crate::ArchiveRecord::StateSnapshot {
                root_only_min_post_archive_nonce: 0,
                root_only_archive_epoch_waterline: EpochId(10),
                dust_swept_bits: 50_000,
                next_archive_seq: 2,
                retired_era_archives: Vec::new(),
                pq_pool_frozen_era_roots: vec![hash_u64(20)],
                pq_pool_era_retired_at: vec![(0, 50)],
                retired_era_backup_roots_384: vec![(0, [0xCD; 48])],
            }),
            true,
        );

        // agent_quota_policies & spends, milestone_pledges, offline_allowances, estate_escrows,
        // release_handover, revived_account_nonces, StableSwap pool
        src.apply_in_memory(
            WalRecord::UpsertAgentQuotaPolicy {
                tx_id: None,
                owner: alice.address(),
                policy: xcr_contracts::restricted_keys::AgentQuotaPolicy {
                    agent_key: bob.public_key(),
                    max_bits_per_tx: 5_000,
                    max_bits_per_epoch: 20_000,
                    allowed_recipients: vec![carol.address()],
                    expiry_epoch: Some(500),
                    revoked_by_owner: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::RecordAgentQuotaSpend {
                tx_id: None,
                owner: alice.address(),
                agent: bob.address(),
                epoch: EpochId(5),
                epoch_spent_bits: 3_000,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertMilestonePledge {
                tx_id: hash_u64(21),
                pledge: crate::milestone_pledges::StoredMilestonePledge {
                    group_pledge_id: hash_u64(22),
                    creator: alice.address(),
                    beneficiary: bob.address(),
                    title: "Milestone".to_owned(),
                    goal_amount: Amount::from_bits(10_000),
                    deadline_unix: 1_900_000_000,
                    status: crate::milestone_pledges::MILESTONE_OPEN,
                    tranches: vec![
                        xcr_contracts::milestone_pledges::Tranche {
                            share_bps: 5_000,
                            unlock_unix: 1_900_010_000,
                        },
                        xcr_contracts::milestone_pledges::Tranche {
                            share_bps: 5_000,
                            unlock_unix: 1_900_020_000,
                        },
                    ],
                    released_tranches: 0,
                    pledges: vec![(carol.address(), Amount::from_bits(5_000))],
                    vetoes: Vec::new(),
                    owed: Vec::new(),
                    closed_unix: 0,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertOfflineAllowance {
                tx_id: hash_u64(23),
                allowance: crate::offline_allowances::StoredOfflineAllowance {
                    allowance_id: hash_u64(24),
                    owner: alice.address(),
                    owner_pubkey: alice.public_key(),
                    amount: Amount::from_bits(10_000),
                    pay_until_unix: 1_900_000_000,
                    claims_until_unix: 1_900_086_400,
                    paid_out: Amount::ZERO,
                    double_spent: false,
                    closed: false,
                    claims: Vec::new(),
                },
                auto_onboard_account: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::UpsertEstateEscrow {
                owner: bob.address(),
                escrow: crate::CascadingEstateEscrow::new(10, 100, vec![6_000, 4_000]).unwrap(),
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::RecordSealCompute {
                epoch: EpochId(10),
                settled_fees: Amount::from_bits(50_000),
                authors: vec![(alice.address(), 100)],
            },
            true,
        );
        src.apply_in_memory(
            WalRecord::SetRevivedAccountNonces {
                entries: vec![(carol.address(), EpochId(9), 42)],
            },
            true,
        );
        let stable_pool = crate::StoredLiquidityPool::stable_swap(
            hash_u64(25),
            Amount::from_bits(50_000),
            50_000,
            50_000,
            100,
        );
        src.apply_in_memory(
            WalRecord::UpsertLiquidityPoolV2 {
                tx_id: hash_u64(26),
                pool: Some(stable_pool),
                lp_updates: Vec::new(),
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        let expected_256 = src.state_merkle_root();
        let expected_384 = src.state_commitment_true_384();

        let mut fresh = LedgerState::new();
        fresh.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(1_000_000_000_000),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(alice.address(), Amount::from_bits(5_000))],
            },
            true,
        );
        for (&addr, sp) in &src.accounts {
            fresh.upsert_account_mem(addr, sp.clone(), true);
        }
        for &nf in &src.spent_nullifiers {
            fresh.insert_nullifier_mem(nf, true);
        }
        for rec in src.contract_snapshot_records(Some(anchor)) {
            assert!(fresh.apply_snapshot_record(rec, true));
        }

        assert_eq!(fresh.state_merkle_root(), expected_256);
        assert_eq!(fresh.state_commitment_true_384(), expected_384);
        assert_eq!(fresh.pq_pool_fast, src.pq_pool_fast);
        assert_eq!(fresh.signal_tally, src.signal_tally);
        assert_eq!(fresh.holder_tally, src.holder_tally);
        assert_eq!(
            fresh.holder_proposal_snapshots,
            src.holder_proposal_snapshots
        );
        assert_eq!(fresh.cross_shard_locked, src.cross_shard_locked);
        assert_eq!(fresh.state_bond_locks, src.state_bond_locks);
        assert_eq!(fresh.state_bond_lock_owners, src.state_bond_lock_owners);
        assert_eq!(fresh.compacted_legacy_root, src.compacted_legacy_root);
        assert_eq!(fresh.compacted_legacy_count, src.compacted_legacy_count);
        assert_eq!(fresh.last_epoch_difficulty_q8, src.last_epoch_difficulty_q8);
        assert_eq!(fresh.lane_fee_market, src.lane_fee_market);
        assert_eq!(fresh.finalized_tx_order, src.finalized_tx_order);
        assert_eq!(fresh.dust_swept_dripped_bits, src.dust_swept_dripped_bits);
        assert_eq!(fresh.pq_pool_sunset, src.pq_pool_sunset);
        assert_eq!(
            fresh.pq_pool_backup_frontier_384,
            src.pq_pool_backup_frontier_384
        );
        assert_eq!(fresh.pq_pool_live_root, src.pq_pool_live_root);
        assert_eq!(fresh.pq_pool_clean_frontier, src.pq_pool_clean_frontier);
        assert_eq!(fresh.agent_quota_policies, src.agent_quota_policies);
        assert_eq!(fresh.agent_quota_epoch_spends, src.agent_quota_epoch_spends);
        assert_eq!(fresh.milestone_pledges, src.milestone_pledges);
        assert_eq!(fresh.offline_allowances, src.offline_allowances);
        assert_eq!(fresh.estate_escrows, src.estate_escrows);
        assert_eq!(fresh.release_handover, src.release_handover);
        assert_eq!(fresh.revived_account_nonces, src.revived_account_nonces);
        assert_eq!(
            fresh.retired_era_backup_roots_384,
            src.retired_era_backup_roots_384
        );
        assert_eq!(
            fresh.pq_pool_era_raw_nullifiers,
            src.pq_pool_era_raw_nullifiers
        );
        assert_eq!(fresh.revival_nullifiers, src.revival_nullifiers);
        assert_eq!(fresh.liquidity_pools, src.liquidity_pools);
    }

    #[test]
    fn da_p5_2_upsert_legacy_state_roundtrips_ml_kem_1024_and_rejects_mismatched_alg() {
        use xcr_primitives::{
            KEM_ALG_ML_KEM_768, KEM_ALG_ML_KEM_1024, LEGACY_KEM_CT_BYTES,
            LEGACY_KEM_CT_ML_KEM_1024_BYTES, LEGACY_NOTE_SEALED_BYTES, LEGACY_POLICY_VERSION_V1,
            LegacyAllocation, LegacySplitPolicy,
        };
        let owner = Address::from_bytes([0xA5; 32]);
        let make_rec = |kem_alg: u8, ct_len: usize| WalRecord::UpsertLegacyState {
            owner,
            state: crate::StoredLegacyState::new(
                Some(LegacySplitPolicy {
                    version: LEGACY_POLICY_VERSION_V1,
                    owner,
                    allocations: vec![LegacyAllocation {
                        destination: Address::from_bytes([0xB6; 32]),
                        share_bps: 10_000,
                        kem_alg,
                        ephemeral_pub: [0x11; 32],
                        view_tag: 7,
                        kem_ciphertext: vec![0x99; ct_len],
                        sealed_note: [0x22; LEGACY_NOTE_SEALED_BYTES],
                    }],
                    inactivity_epochs: 1_000,
                    grace_epochs: 100,
                    deeds_recipient_index: 0,
                    pool_owner_commitment: Hash32::ZERO,
                }),
                50,
            ),
        };

        // Valid ML-KEM-1024 (1,568 B) encodes, decodes, applies, and snapshots losslessly.
        let valid_1024 = make_rec(KEM_ALG_ML_KEM_1024, LEGACY_KEM_CT_ML_KEM_1024_BYTES);
        let mut payload = Vec::new();
        let tag = valid_1024
            .try_encode_payload_into(&mut payload)
            .expect("ML-KEM-1024 legacy state must encode cleanly");
        assert_eq!(WalRecord::decode(tag, &payload), Some(valid_1024.clone()));

        let mut st = LedgerState::new();
        st.apply_in_memory(valid_1024.clone(), true);
        let mut fresh = LedgerState::new();
        for rec in st.contract_snapshot_records(None) {
            assert!(fresh.apply_snapshot_record(rec, true));
        }
        assert_eq!(fresh.state_merkle_root(), st.state_merkle_root());
        assert_eq!(
            fresh.state_commitment_true_384(),
            st.state_commitment_true_384()
        );

        // Mismatched (ML-KEM-768 with 1,568 B), (ML-KEM-1024 with 1,088 B), and bad length fail closed!
        for bad in [
            make_rec(KEM_ALG_ML_KEM_768, LEGACY_KEM_CT_ML_KEM_1024_BYTES),
            make_rec(KEM_ALG_ML_KEM_1024, LEGACY_KEM_CT_BYTES),
            make_rec(KEM_ALG_ML_KEM_1024, 512),
            make_rec(99, 0),
        ] {
            let mut out = Vec::new();
            assert!(
                bad.try_encode_payload_into(&mut out).is_err(),
                "invalid KEM alg/ciphertext pair must be rejected on encode"
            );
            let raw = bad.to_tagged_bytes();
            assert!(
                WalRecord::decode(raw[0], &raw[1..]).is_none(),
                "invalid KEM alg/ciphertext pair must be rejected on decode"
            );
        }
    }

    #[test]
    fn da_p3_3_daily_settlement_prunes_fast_tx_ids_deterministically_with_exact_undo_and_no_contract_leak()
     {
        let mut st = LedgerState::new();
        // 1. 10,000 contract tx_ids recorded in spent_nullifiers NEVER enter finalized_txs!
        for i in 0..10_000u64 {
            let tx_id = hash_u64(0xC0_0000 + i);
            st.insert_nullifier_mem(tx_id, true);
            st.record_finalized_tx_at(tx_id, EpochId(1));
        }
        assert!(st.finalized_txs.is_empty());
        assert!(st.finalized_tx_order.is_empty());
        assert!(st.is_tx_finalized(&hash_u64(0xC0_0000)));
        assert!(st.is_tx_finalized(&hash_u64(0xC0_0000 + 9_999)));

        // 2. Populate MAX_RECENT_FAST_TX_IDS + 200 pure fast-payment tx_ids.
        let total_fast = (crate::MAX_RECENT_FAST_TX_IDS + 200) as u64;
        for i in 0..total_fast {
            st.record_finalized_tx_at(hash_u64(0xD0_0000 + i), EpochId(i / 100));
        }
        assert_eq!(st.finalized_txs.len(), total_fast as usize);

        let before = st.clone();
        let daily_settlement = WalRecord::RecordEpochSettlement {
            epoch: EpochId(crate::DAILY_ARCHIVAL_INTERVAL - 1),
            minted_emission: Amount::from_bits(1_000_000),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        };

        // Undo dry_run restores every single pruned fast tx ID bit-for-bit!
        st.dry_run(|stage| {
            stage.apply_in_memory(daily_settlement.clone(), true);
            assert_eq!(stage.finalized_txs.len(), crate::MAX_RECENT_FAST_TX_IDS);
            assert_eq!(
                stage.finalized_tx_order.len(),
                crate::MAX_RECENT_FAST_TX_IDS
            );
            assert!(!stage.finalized_txs.contains(&hash_u64(0xD0_0000)));
            assert!(
                stage
                    .finalized_txs
                    .contains(&hash_u64(0xD0_0000 + total_fast - 1))
            );
        });
        assert_eq!(st.finalized_txs, before.finalized_txs);
        assert_eq!(st.finalized_tx_order, before.finalized_tx_order);
        assert_eq!(st.state_merkle_root(), before.state_merkle_root());

        // Applying live vs replaying into a clone yields bit-identical finalized_txs + roots!
        let mut replayed = before.clone();
        st.apply_in_memory(daily_settlement.clone(), true);
        replayed.apply_in_memory(daily_settlement, true);
        assert_eq!(st.finalized_txs.len(), crate::MAX_RECENT_FAST_TX_IDS);
        assert_eq!(st.finalized_txs, replayed.finalized_txs);
        assert_eq!(st.finalized_tx_order, replayed.finalized_tx_order);
        assert_eq!(st.state_merkle_root(), replayed.state_merkle_root());
    }
}
