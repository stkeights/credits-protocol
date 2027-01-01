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

//! A scratch view of the ledger that collects an operation's changes before any of them is
//! written: the order book, converting payments, fees paid in tokens, lane payments and bundles
//! compute their whole effect here and then write it as one record, or refuse with nothing
//! written.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use xcr_primitives::{AccountState, Address, Amount, Hash32};
use xcr_state::{ArchiveRecord, ArchivedAccountStub, LedgerState, StoredOrder, WalRecord};

use crate::MAX_ORDER_FILLS_PER_TX;

/// Transactional staging buffer ensuring bundle, order-book and fee-in-token operations
/// either succeed 100% with exact delta conservation or revert with zero partial state.
///
/// Supports `E-03` flash accounting: multi-hop debits and credits net in-memory and only final
/// non-zero deltas are emitted by [`StagedLedger::into_deltas_with_archive`].
pub(crate) struct StagedLedger<'a> {
    pub(crate) base: &'a LedgerState,
    pub(crate) accounts: BTreeMap<Address, Amount>,
    pub(crate) archived_stubs: BTreeMap<Address, ArchivedAccountStub>,
    pub(crate) assets: BTreeMap<(Address, Hash32), u64>,
    pub(crate) orders: BTreeMap<Hash32, StoredOrder>,
    pub(crate) next_seq: u64,
    /// Net signed `XCR` deltas for accounts mutated via flash accounting (`E-03`).
    pub(crate) flash_xcr_deltas: BTreeMap<Address, i128>,
    /// Owner-bound state bonds released when resting orders fill completely (`A3-HIGH-07`).
    pub(crate) released_state_bonds: Vec<(Hash32, Address)>,
}

/// The order, token-balance and Account updates a staged operation writes.
pub(crate) type StagedDeltas = (
    Vec<StoredOrder>,
    Vec<(Address, Hash32, u64)>,
    Vec<(Address, Amount)>,
);

/// Credits `amt` to `addr`'s live Account in `accounts`, or to its cold-archived stub in
/// `archived_stubs` when no live Account exists (`STATE-17`).
pub(crate) fn credit_account_or_archived(
    state: &LedgerState,
    accounts: &mut BTreeMap<Address, Amount>,
    archived_stubs: &mut BTreeMap<Address, ArchivedAccountStub>,
    addr: &Address,
    amt: Amount,
) -> Result<(), &'static str> {
    if amt.is_zero() {
        return Ok(());
    }
    if let Some(cur) = accounts
        .get(addr)
        .copied()
        .or_else(|| state.accounts.get(addr).map(|p| p.state.balance))
    {
        let next = cur.checked_add(amt).ok_or("XCR balance overflow")?;
        accounts.insert(*addr, next);
        return Ok(());
    }
    if let Some(mut stub) = archived_stubs
        .get(addr)
        .copied()
        .or_else(|| state.archived_stubs.get(addr).copied())
    {
        stub.archived_bits = stub
            .archived_bits
            .checked_add(amt.bits())
            .ok_or("XCR balance overflow")?;
        archived_stubs.insert(*addr, stub);
        return Ok(());
    }
    Err("recipient Pocket not found")
}

pub(crate) fn archive_stub_record(
    archived_stubs: BTreeMap<Address, ArchivedAccountStub>,
) -> Option<WalRecord> {
    (!archived_stubs.is_empty()).then(|| {
        WalRecord::Archive(ArchiveRecord::Snapshot {
            roots: Vec::new(),
            stubs: archived_stubs.into_iter().collect(),
        })
    })
}

/// Builds a newly auto-onboarded [`AccountState`] for `addr` (not currently in `state.accounts`).
///
/// If `addr` has a cold-archived stub in `state.archived_stubs`, folds `archived_bits` into the
/// new balance, inherits `nonce_floor`, touches `last_touched_epoch`, and returns a clearing
/// [`WalRecord::Archive`] snapshot so live and archived state are never split.
pub(crate) fn auto_onboard_account(
    state: &LedgerState,
    addr: &Address,
    initial_amount: Amount,
    daily_limit: Amount,
) -> Result<(AccountState, Option<WalRecord>), &'static str> {
    let epoch = state.seal_clock().map_or(state.latest_epoch, |c| c.epoch);
    let (total_balance, nonce_floor, clear_rec) = if let Some(stub) = state.archived_stubs.get(addr)
    {
        let total = initial_amount
            .checked_add(Amount::from_bits(stub.archived_bits))
            .ok_or("XCR balance overflow")?;
        let rec = WalRecord::Archive(ArchiveRecord::Snapshot {
            roots: Vec::new(),
            stubs: vec![(
                *addr,
                ArchivedAccountStub {
                    nonce_floor: 0,
                    outstanding: 0,
                    archived_bits: 0,
                },
            )],
        });
        (total, stub.nonce_floor, Some(rec))
    } else {
        (initial_amount, 0, None)
    };
    let mut st = AccountState::new(total_balance, daily_limit);
    st.nonce = nonce_floor;
    st.touch(epoch);
    Ok((st, clear_rec))
}

/// Checked `u128` quote calculation for `units * price_bits_per_unit`.
#[inline]
pub(crate) fn checked_quote_bits_u128(units: u64, price_bits_per_unit: u128) -> Option<u128> {
    u128::from(units).checked_mul(price_bits_per_unit)
}

impl<'a> StagedLedger<'a> {
    pub(crate) fn new(base: &'a LedgerState) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            archived_stubs: BTreeMap::new(),
            assets: BTreeMap::new(),
            orders: BTreeMap::new(),
            next_seq: base.max_order_seq + 1,
            flash_xcr_deltas: BTreeMap::new(),
            released_state_bonds: Vec::new(),
        }
    }

    pub(crate) fn get_order(&self, oid: &Hash32) -> Option<&StoredOrder> {
        self.orders
            .get(oid)
            .or_else(|| self.base.book_orders.get(oid))
    }

    pub(crate) fn get_order_mut(&mut self, oid: &Hash32) -> Option<&mut StoredOrder> {
        if !self.orders.contains_key(oid) {
            let cloned = self.base.book_orders.get(oid)?.clone();
            self.orders.insert(*oid, cloned);
        }
        self.orders.get_mut(oid)
    }

    pub(crate) fn account_exists(&self, addr: &Address) -> bool {
        self.base.accounts.contains_key(addr)
    }

    pub(crate) fn account_bal(&self, addr: &Address) -> Option<Amount> {
        if let Some(&b) = self.accounts.get(addr) {
            Some(b)
        } else {
            self.base.accounts.get(addr).map(|p| p.state.balance)
        }
    }

    pub(crate) fn debit_xcr(&mut self, addr: &Address, amt: Amount) -> Result<(), &'static str> {
        let cur = self.account_bal(addr).ok_or("Pocket not found")?;
        let new_bal = cur.checked_sub(amt).ok_or("insufficient XCR balance")?;
        self.accounts.insert(*addr, new_bal);
        Ok(())
    }

    pub(crate) fn credit_xcr(&mut self, addr: &Address, amt: Amount) -> Result<(), &'static str> {
        credit_account_or_archived(
            self.base,
            &mut self.accounts,
            &mut self.archived_stubs,
            addr,
            amt,
        )
    }

    pub(crate) fn asset_bal(&self, owner: &Address, aid: &Hash32) -> u64 {
        if let Some(&u) = self.assets.get(&(*owner, *aid)) {
            u
        } else {
            self.base
                .asset_balances
                .get(&(*owner, *aid))
                .copied()
                .unwrap_or(0)
        }
    }

    pub(crate) fn debit_asset(
        &mut self,
        owner: &Address,
        aid: &Hash32,
        units: u64,
    ) -> Result<(), &'static str> {
        let cur = self.asset_bal(owner, aid);
        if cur < units {
            return Err("insufficient token units");
        }
        self.assets.insert((*owner, *aid), cur - units);
        Ok(())
    }

    /// Records a signed `XCR` flash-accounting delta (`E-03`) for `addr`.
    #[allow(dead_code)]
    pub(crate) fn apply_flash_xcr_delta(
        &mut self,
        addr: &Address,
        delta: i128,
    ) -> Result<(), &'static str> {
        if delta == 0 {
            return Ok(());
        }
        let cur = self.flash_xcr_deltas.get(addr).copied().unwrap_or(0);
        let next = cur.checked_add(delta).ok_or("XCR delta overflow")?;
        if next == 0 {
            self.flash_xcr_deltas.remove(addr);
        } else {
            self.flash_xcr_deltas.insert(*addr, next);
        }
        Ok(())
    }

    /// Settles all accumulated `E-03` flash-accounting deltas into `accounts` / `archived_stubs`.
    #[allow(dead_code)]
    pub(crate) fn settle_flash_deltas(&mut self) -> Result<(), &'static str> {
        let pending = core::mem::take(&mut self.flash_xcr_deltas);
        for (addr, delta) in pending {
            if delta > 0 {
                self.credit_xcr(&addr, Amount::from_bits(delta as u128))?;
            } else if delta < 0 {
                self.debit_xcr(&addr, Amount::from_bits(delta.unsigned_abs()))?;
            }
        }
        Ok(())
    }

    pub(crate) fn credit_asset(
        &mut self,
        owner: &Address,
        aid: &Hash32,
        units: u64,
    ) -> Result<(), &'static str> {
        if units == 0 {
            return Ok(());
        }
        let cur = self.asset_bal(owner, aid);
        let next = cur.checked_add(units).ok_or("token balance overflow")?;
        self.assets.insert((*owner, *aid), next);
        Ok(())
    }

    /// Returns up to `limit` best resting bids (`price >= min_price_bits`) for `asset_id`,
    /// ordered highest price first, then earliest `seq_priority`, then lowest `order_id`.
    ///
    /// Uses `self.base.open_order_index` in `O(log N + limit)` to skip closed orders and merges
    /// any newly staged open orders in `self.orders`.
    pub(crate) fn best_bids(
        &self,
        asset_id: &Hash32,
        min_price_bits: u128,
        limit: usize,
    ) -> Vec<(u128, u64, Hash32)> {
        if limit == 0 {
            return Vec::new();
        }
        let mut out: Vec<(u128, u64, Hash32)> =
            Vec::with_capacity(limit.min(MAX_ORDER_FILLS_PER_TX));
        let cmp = |a: &(u128, u64, Hash32), b: &(u128, u64, Hash32)| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        };
        let insert_bounded = |out: &mut Vec<(u128, u64, Hash32)>, entry: (u128, u64, Hash32)| {
            if out.iter().any(|e| e.2 == entry.2) {
                return;
            }
            let pos = out
                .binary_search_by(|e| cmp(e, &entry))
                .unwrap_or_else(|i| i);
            if pos < limit {
                out.insert(pos, entry);
                if out.len() > limit {
                    out.pop();
                }
            }
        };

        // Scan `open_order_index` in exact best-bid order (`sort_price = u128::MAX - price`).
        let max_sort_price = u128::MAX.saturating_sub(min_price_bits);
        let start = (*asset_id, true, 0u128, 0u64, Hash32::ZERO);
        let end = (
            *asset_id,
            true,
            max_sort_price,
            u64::MAX,
            Hash32([0xFF; 32]),
        );
        for (&(_, _, _, _, oid), _) in self.base.open_order_index.range(start..=end) {
            let Some(o) = self.get_order(&oid) else {
                continue;
            };
            if o.closed
                || o.is_sell_asset
                || o.asset_id != *asset_id
                || o.remaining_units == 0
                || o.price_bits_per_unit == 0
                || o.price_bits_per_unit < min_price_bits
            {
                continue;
            }
            insert_bounded(
                &mut out,
                (o.price_bits_per_unit, o.seq_priority, o.order_id),
            );
            if out.len() >= limit {
                break;
            }
        }

        // Merge any open orders created or modified in `self.orders`.
        for o in self.orders.values() {
            if o.closed
                || o.is_sell_asset
                || o.asset_id != *asset_id
                || o.remaining_units == 0
                || o.price_bits_per_unit == 0
                || o.price_bits_per_unit < min_price_bits
            {
                continue;
            }
            insert_bounded(
                &mut out,
                (o.price_bits_per_unit, o.seq_priority, o.order_id),
            );
        }
        out
    }

    /// Returns up to `limit` best resting asks (`price <= max_price_bits`) for `asset_id`,
    /// ordered lowest price first, then earliest `seq_priority`, then lowest `order_id`.
    ///
    /// Uses `self.base.open_order_index` in `O(log N + limit)` to skip closed orders and merges
    /// any newly staged open orders in `self.orders`.
    pub(crate) fn best_asks(
        &self,
        asset_id: &Hash32,
        max_price_bits: u128,
        limit: usize,
    ) -> Vec<(u128, u64, Hash32)> {
        if limit == 0 || max_price_bits == 0 {
            return Vec::new();
        }
        let mut out: Vec<(u128, u64, Hash32)> =
            Vec::with_capacity(limit.min(MAX_ORDER_FILLS_PER_TX));
        let cmp = |a: &(u128, u64, Hash32), b: &(u128, u64, Hash32)| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        };
        let insert_bounded = |out: &mut Vec<(u128, u64, Hash32)>, entry: (u128, u64, Hash32)| {
            if out.iter().any(|e| e.2 == entry.2) {
                return;
            }
            let pos = out
                .binary_search_by(|e| cmp(e, &entry))
                .unwrap_or_else(|i| i);
            if pos < limit {
                out.insert(pos, entry);
                if out.len() > limit {
                    out.pop();
                }
            }
        };

        // Scan `open_order_index` in exact best-ask order (`sort_price = price >= 1`).
        let start = (*asset_id, false, 1u128, 0u64, Hash32::ZERO);
        let end = (
            *asset_id,
            false,
            max_price_bits,
            u64::MAX,
            Hash32([0xFF; 32]),
        );
        for (&(_, _, _, _, oid), _) in self.base.open_order_index.range(start..=end) {
            let Some(o) = self.get_order(&oid) else {
                continue;
            };
            if o.closed
                || !o.is_sell_asset
                || o.asset_id != *asset_id
                || o.remaining_units == 0
                || o.price_bits_per_unit == 0
                || o.price_bits_per_unit > max_price_bits
            {
                continue;
            }
            insert_bounded(
                &mut out,
                (o.price_bits_per_unit, o.seq_priority, o.order_id),
            );
            if out.len() >= limit {
                break;
            }
        }

        // Merge any open orders created or modified in `self.orders`.
        for o in self.orders.values() {
            if o.closed
                || !o.is_sell_asset
                || o.asset_id != *asset_id
                || o.remaining_units == 0
                || o.price_bits_per_unit == 0
                || o.price_bits_per_unit > max_price_bits
            {
                continue;
            }
            insert_bounded(
                &mut out,
                (o.price_bits_per_unit, o.seq_priority, o.order_id),
            );
        }
        out
    }

    /// Sells up to `rem_units` of `asset_id` into resting `Bid`s (`price >= min_price_bits`),
    /// capped at [`MAX_ORDER_FILLS_PER_TX`] fills. Returns `(units_sold, xcr_proceeds_bits)`.
    pub(crate) fn sell_into_bids(
        &mut self,
        asset_id: &Hash32,
        rem_units: u64,
        min_price_bits: u128,
    ) -> Result<(u64, u128), &'static str> {
        self.sell_into_bids_up_to_xcr(asset_id, rem_units, min_price_bits, None)
    }

    /// Sells up to `rem_units` of `asset_id` into resting `Bid`s (`price >= min_price_bits`),
    /// stopping early once `target_xcr_bits` (if `Some`) is covered, and capped at
    /// [`MAX_ORDER_FILLS_PER_TX`] fills. Returns `(units_sold, xcr_proceeds_bits)`.
    pub(crate) fn sell_into_bids_up_to_xcr(
        &mut self,
        asset_id: &Hash32,
        mut rem_units: u64,
        min_price_bits: u128,
        target_xcr_bits: Option<u128>,
    ) -> Result<(u64, u128), &'static str> {
        let candidate_ids = self.best_bids(asset_id, min_price_bits, MAX_ORDER_FILLS_PER_TX);

        let mut total_sold = 0u64;
        let mut total_xcr_bits = 0u128;
        let mut fills = 0usize;
        for (_, _, oid) in candidate_ids {
            if rem_units == 0 || fills >= MAX_ORDER_FILLS_PER_TX {
                break;
            }
            if let Some(target) = target_xcr_bits
                && total_xcr_bits >= target
            {
                break;
            }
            let ord = self.get_order_mut(&oid).ok_or("order missing")?;
            if ord.closed || ord.remaining_units == 0 {
                continue;
            }
            let mut fill = rem_units.min(ord.remaining_units);
            if let Some(target) = target_xcr_bits {
                let needed_bits = target - total_xcr_bits;
                if ord.price_bits_per_unit == 0 {
                    continue;
                }
                let needed_units_u128 = needed_bits.div_ceil(ord.price_bits_per_unit);
                let needed_units = u64::try_from(needed_units_u128).unwrap_or(u64::MAX);
                fill = fill.min(needed_units);
                if fill == 0 {
                    break;
                }
            }
            let trade_bits = checked_quote_bits_u128(fill, ord.price_bits_per_unit)
                .ok_or("order quote overflow")?;
            let new_esc = ord
                .escrowed_xcr
                .checked_sub(Amount::from_bits(trade_bits))
                .ok_or("corrupt bid escrow")?;
            let bid_maker = ord.maker;
            ord.remaining_units -= fill;
            ord.escrowed_xcr = new_esc;
            if ord.remaining_units == 0 {
                ord.closed = true;
                let bond_refund = ord.escrowed_xcr;
                ord.escrowed_xcr = Amount::ZERO;
                self.credit_xcr(&bid_maker, bond_refund)?;
                if let Some((bond_owner, state_bond_bits)) =
                    self.base.locked_state_bond_with_owner(&oid)
                    && !self.released_state_bonds.iter().any(|(id, _)| *id == oid)
                {
                    self.credit_xcr(&bond_owner, Amount::from_bits(state_bond_bits))?;
                    self.released_state_bonds.push((oid, bond_owner));
                }
            }
            self.credit_asset(&bid_maker, asset_id, fill)?;
            rem_units -= fill;
            total_sold = total_sold.checked_add(fill).ok_or("token units overflow")?;
            total_xcr_bits = total_xcr_bits
                .checked_add(trade_bits)
                .ok_or("XCR proceeds overflow")?;
            fills += 1;
        }
        Ok((total_sold, total_xcr_bits))
    }

    /// Buys up to `rem_units` of `asset_id` from resting `Ask`s (`price <= max_price_bits`),
    /// spending at most `rem_budget_bits`, capped at [`MAX_ORDER_FILLS_PER_TX`] fills.
    /// Returns `(units_bought, xcr_spent_bits)`.
    pub(crate) fn buy_from_asks(
        &mut self,
        asset_id: &Hash32,
        mut rem_units: u64,
        max_price_bits: u128,
        mut rem_budget_bits: u128,
    ) -> Result<(u64, u128), &'static str> {
        let candidate_ids = self.best_asks(asset_id, max_price_bits, MAX_ORDER_FILLS_PER_TX);

        let mut total_bought = 0u64;
        let mut total_spent_bits = 0u128;
        let mut fills = 0usize;
        for (_, _, oid) in candidate_ids {
            if rem_units == 0 || fills >= MAX_ORDER_FILLS_PER_TX {
                break;
            }
            let Some(ord_ref) = self.get_order(&oid) else {
                continue;
            };
            if ord_ref.closed || ord_ref.remaining_units == 0 {
                continue;
            }
            let price = ord_ref.price_bits_per_unit;
            let Some(affordable_u128) = rem_budget_bits.checked_div(price) else {
                continue;
            };
            let affordable = u64::try_from(affordable_u128).unwrap_or(u64::MAX);
            if affordable == 0 {
                break;
            }
            let ord = self.get_order_mut(&oid).ok_or("order missing")?;
            let fill = rem_units.min(ord.remaining_units).min(affordable);
            let cost_bits = checked_quote_bits_u128(fill, price).ok_or("order quote overflow")?;
            let ask_maker = ord.maker;
            ord.remaining_units -= fill;
            let mut ask_payout = Amount::from_bits(cost_bits);
            let mut state_bond_release = None;
            if ord.remaining_units == 0 {
                ord.closed = true;
                let bond_refund = ord.escrowed_xcr;
                ord.escrowed_xcr = Amount::ZERO;
                ask_payout = ask_payout
                    .checked_add(bond_refund)
                    .ok_or("XCR proceeds overflow")?;
                if let Some((bond_owner, state_bond_bits)) =
                    self.base.locked_state_bond_with_owner(&oid)
                    && !self.released_state_bonds.iter().any(|(id, _)| *id == oid)
                {
                    state_bond_release = Some((bond_owner, state_bond_bits));
                }
            }
            self.credit_xcr(&ask_maker, ask_payout)?;
            if let Some((bond_owner, state_bond_bits)) = state_bond_release {
                self.credit_xcr(&bond_owner, Amount::from_bits(state_bond_bits))?;
                self.released_state_bonds.push((oid, bond_owner));
            }
            rem_units -= fill;
            rem_budget_bits -= cost_bits;
            total_bought = total_bought
                .checked_add(fill)
                .ok_or("token units overflow")?;
            total_spent_bits = total_spent_bits
                .checked_add(cost_bits)
                .ok_or("XCR spend overflow")?;
            fills += 1;
        }
        Ok((total_bought, total_spent_bits))
    }

    pub(crate) fn into_deltas_with_archive(self) -> (StagedDeltas, Vec<WalRecord>) {
        let base = self.base;
        let order_updates = self.orders.into_values().collect();
        let asset_updates = self
            .assets
            .into_iter()
            .filter(|((o, a), u)| base.asset_balances.get(&(*o, *a)).copied().unwrap_or(0) != *u)
            .map(|((o, a), u)| (o, a, u))
            .collect();
        let account_updates = self
            .accounts
            .into_iter()
            .filter(|(addr, bal)| base.accounts.get(addr).map(|p| p.state.balance) != Some(*bal))
            .collect();
        let mut extra_records: Vec<WalRecord> = self
            .released_state_bonds
            .into_iter()
            .map(|(object_id, owner)| WalRecord::SetStateBondLockWithOwner {
                object_id,
                owner,
                locked_bond_bits: 0,
            })
            .collect();
        if let Some(archive_rec) = archive_stub_record(self.archived_stubs) {
            extra_records.push(archive_rec);
        }
        (
            (order_updates, asset_updates, account_updates),
            extra_records,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_state::WalRecord;

    fn make_order(
        id_byte: u8,
        asset_id: Hash32,
        is_sell_asset: bool,
        price_bits_per_unit: u128,
        seq_priority: u64,
        closed: bool,
    ) -> StoredOrder {
        StoredOrder {
            order_id: Hash32([id_byte; 32]),
            seq_priority,
            maker: Address::from_bytes([0x11; 32]),
            asset_id,
            is_sell_asset,
            remaining_units: if closed { 0 } else { 10 },
            price_bits_per_unit,
            escrowed_xcr: if !is_sell_asset && !closed {
                Amount::from_bits(price_bits_per_unit * 10)
            } else {
                Amount::ZERO
            },
            closed,
        }
    }

    #[test]
    fn best_bids_and_asks_skip_closed_base_and_staged_orders_and_merge_new_staged() {
        let asset_id = Hash32([0xAA; 32]);
        let mut base = LedgerState::new();

        // Populate base with closed bids/asks and open bids/asks via WAL so `open_order_index`
        // is maintained identically to production.
        let closed_bid = make_order(1, asset_id, false, 999, 1, true);
        let open_bid_high = make_order(2, asset_id, false, 500, 2, false);
        let open_bid_mid = make_order(3, asset_id, false, 400, 3, false);
        let closed_ask = make_order(4, asset_id, true, 1, 1, true);
        let open_ask_low = make_order(5, asset_id, true, 100, 2, false);
        let open_ask_mid = make_order(6, asset_id, true, 200, 3, false);

        base.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: Hash32([0x99; 32]),
                order_updates: vec![
                    closed_bid.clone(),
                    open_bid_high.clone(),
                    open_bid_mid.clone(),
                    closed_ask.clone(),
                    open_ask_low.clone(),
                    open_ask_mid.clone(),
                ],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        let mut stage = StagedLedger::new(&base);
        // Close `open_bid_high` and `open_ask_low` in the staged layer.
        let mut closing_bid = open_bid_high.clone();
        closing_bid.closed = true;
        closing_bid.remaining_units = 0;
        stage.orders.insert(closing_bid.order_id, closing_bid);

        let mut closing_ask = open_ask_low.clone();
        closing_ask.closed = true;
        closing_ask.remaining_units = 0;
        stage.orders.insert(closing_ask.order_id, closing_ask);

        // Insert a brand-new staged open bid and staged open ask.
        let staged_bid = make_order(7, asset_id, false, 450, 4, false);
        let staged_ask = make_order(8, asset_id, true, 150, 4, false);
        stage.orders.insert(staged_bid.order_id, staged_bid.clone());
        stage.orders.insert(staged_ask.order_id, staged_ask.clone());

        let bids = stage.best_bids(&asset_id, 100, 10);
        assert_eq!(
            bids,
            vec![
                (450, 4, staged_bid.order_id),
                (400, 3, open_bid_mid.order_id),
            ]
        );

        let asks = stage.best_asks(&asset_id, 1_000, 10);
        assert_eq!(
            asks,
            vec![
                (150, 4, staged_ask.order_id),
                (200, 3, open_ask_mid.order_id),
            ]
        );
    }
}
