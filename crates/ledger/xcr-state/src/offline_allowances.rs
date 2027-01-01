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

//! Offline allowances in the ledger (`docs/OFFLINE.md`): money an account locked so that only
//! payments its owner signed offline can spend it, and the payments handed in against it.
//!
//! One WAL record, [`WalRecord::UpsertOfflineAllowance`] (tag 36), carries the whole allowance
//! after each change, plus the balance changes that came with it. An open allowance is one leaf
//! of the state root and counts towards the locked-contracts total; a closed one counts for
//! neither, like a closed held payment.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_codec::struct_codec;
use xcr_codec::wire::WireError;
use xcr_contracts::wire::{Addr, Amt, Codec, Hash, Pubkey, SampleMode, Sampler, U32, U64};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_primitives::{AccountState, Address, Amount, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::{AtMost, Counted16};
use crate::{LedgerState, StoredAccount, WalRecord};

pub const TAG_UPSERT_OFFLINE_ALLOWANCE: u8 = 36;

/// Most payments recorded against one allowance (`xcr_sdk::offline_allowance`).
pub const MAX_STORED_OFFLINE_CLAIMS: usize = 200;

/// A payment handed in against an allowance.
pub const CLAIM_HELD: u8 = 0;
/// Paid in full when it was handed in.
pub const CLAIM_PAID: u8 = 1;
/// Settled when the allowance closed: `paid` is what it got (in full, in part, or nothing).
pub const CLAIM_SETTLED_AT_CLOSE: u8 = 2;

/// One offline payment the network recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOfflineClaim {
    pub payment_id: Hash32,
    pub recipient: Address,
    pub counter: u32,
    pub slice_start: Amount,
    pub amount: Amount,
    /// [`CLAIM_HELD`], [`CLAIM_PAID`] or [`CLAIM_SETTLED_AT_CLOSE`].
    pub status: u8,
    pub paid: Amount,
}

/// An offline allowance and the payments handed in against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOfflineAllowance {
    pub allowance_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub amount: Amount,
    pub pay_until_unix: u64,
    pub claims_until_unix: u64,
    /// Everything paid to recipients so far.
    pub paid_out: Amount,
    /// The owner signed two conflicting payments; later payments wait for the close.
    pub double_spent: bool,
    pub closed: bool,
    /// Sorted by `payment_id`, so the record (and the state root) doesn't depend on the order
    /// payments arrived in.
    pub claims: Vec<StoredOfflineClaim>,
}

impl StoredOfflineAllowance {
    /// What the allowance still holds: everything not paid out yet, until it closes.
    pub fn locked(&self) -> Amount {
        if self.closed {
            Amount::ZERO
        } else {
            self.amount
                .checked_sub(self.paid_out)
                .unwrap_or(Amount::ZERO)
        }
    }

    /// The allowance's leaf in the state root, while it's open.
    pub fn leaf_hash(&self) -> Option<Hash32> {
        if self.closed {
            return None;
        }
        let mut claims = Vec::with_capacity(CLAIMS.len(&self.claims));
        for c in &self.claims {
            Claim.put(c, &mut claims);
        }
        let flags = [u8::from(self.double_spent)];
        Some(domain_hash(
            "XCR.STATE.OFFLINE_ALLOWANCE.V1",
            &[
                self.allowance_id.as_bytes(),
                self.owner.as_bytes(),
                &self.amount.bits().to_le_bytes(),
                &self.paid_out.bits().to_le_bytes(),
                &self.pay_until_unix.to_le_bytes(),
                &self.claims_until_unix.to_le_bytes(),
                &flags,
                &claims,
            ],
        ))
    }

    /// Companion state-root leaf committing [`Self::owner_pubkey`] while the allowance is open
    /// (`06 MED-05`), ensuring two replicas with differing rotated `owner_pubkey` never share the
    /// same `state_merkle_root()` while preserving the frozen [`Self::leaf_hash`] vector.
    #[inline]
    pub fn owner_pubkey_leaf_hash(&self) -> Option<Hash32> {
        if self.closed {
            return None;
        }
        Some(domain_hash(
            "XCR.STATE.OFFLINE_ALLOWANCE_PK.V1",
            &[
                self.allowance_id.as_bytes(),
                &[self.owner_pubkey.scheme as u8],
                self.owner_pubkey.merkle_root.as_bytes(),
            ],
        ))
    }

    /// The claim recorded for `payment_id`.
    pub fn claim(&self, payment_id: &Hash32) -> Option<&StoredOfflineClaim> {
        self.claims
            .binary_search_by(|c| c.payment_id.cmp(payment_id))
            .ok()
            .map(|i| &self.claims[i])
    }

    /// Records a claim, keeping the list sorted. Returns `false` if it was already there.
    pub fn insert_claim(&mut self, claim: StoredOfflineClaim) -> bool {
        match self
            .claims
            .binary_search_by(|c| c.payment_id.cmp(&claim.payment_id))
        {
            Ok(_) => false,
            Err(i) => {
                self.claims.insert(i, claim);
                true
            }
        }
    }
}

struct_codec! {
    /// One recorded payment. A status past [`CLAIM_SETTLED_AT_CLOSE`] is refused.
    pub Claim for StoredOfflineClaim {
        payment_id: Hash, recipient: Addr, counter: U32, slice_start: Amt, amount: Amt,
        status: AtMost(CLAIM_SETTLED_AT_CLOSE), paid: Amt,
    }
}

const CLAIMS: Counted16<Claim> = Counted16(MAX_STORED_OFFLINE_CLAIMS, Claim);
/// The flags byte: bit 0 is `double_spent`, bit 1 is `closed`; any other bit is refused.
const FLAGS: AtMost = AtMost(3);

/// An allowance as a log record stores it. Written by hand because its two yes/no fields
/// share one byte, and because its claims must be in order of payment id with no two alike.
pub struct Allowance;
impl Codec<StoredOfflineAllowance> for Allowance {
    fn put(&self, a: &StoredOfflineAllowance, out: &mut Vec<u8>) {
        Hash.put(&a.allowance_id, out);
        Addr.put(&a.owner, out);
        Pubkey.put(&a.owner_pubkey, out);
        Amt.put(&a.amount, out);
        U64.put(&a.pay_until_unix, out);
        U64.put(&a.claims_until_unix, out);
        Amt.put(&a.paid_out, out);
        FLAGS.put(&(u8::from(a.double_spent) | u8::from(a.closed) << 1), out);
        CLAIMS.put(&a.claims, out);
    }
    fn try_put(&self, a: &StoredOfflineAllowance, out: &mut Vec<u8>) -> Result<(), WireError> {
        if !a.claims.is_sorted_by(|x, y| x.payment_id < y.payment_id) {
            return Err(WireError::NotStrictlySorted);
        }
        let start = out.len();
        let res = (|| {
            Hash.try_put(&a.allowance_id, out)?;
            Addr.try_put(&a.owner, out)?;
            Pubkey.try_put(&a.owner_pubkey, out)?;
            Amt.try_put(&a.amount, out)?;
            U64.try_put(&a.pay_until_unix, out)?;
            U64.try_put(&a.claims_until_unix, out)?;
            Amt.try_put(&a.paid_out, out)?;
            FLAGS.try_put(&(u8::from(a.double_spent) | u8::from(a.closed) << 1), out)?;
            CLAIMS.try_put(&a.claims, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start);
        }
        res
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<StoredOfflineAllowance> {
        let allowance_id = Hash.take(bytes, pos)?;
        let owner = Addr.take(bytes, pos)?;
        let owner_pubkey = Pubkey.take(bytes, pos)?;
        let amount = Amt.take(bytes, pos)?;
        let pay_until_unix = U64.take(bytes, pos)?;
        let claims_until_unix = U64.take(bytes, pos)?;
        let paid_out = Amt.take(bytes, pos)?;
        let flags = FLAGS.take(bytes, pos)?;
        let claims = CLAIMS.take(bytes, pos)?;
        if !claims.is_sorted_by(|a, b| a.payment_id < b.payment_id) {
            return None;
        }
        Some(StoredOfflineAllowance {
            allowance_id,
            owner,
            owner_pubkey,
            amount,
            pay_until_unix,
            claims_until_unix,
            paid_out,
            double_spent: flags & 1 != 0,
            closed: flags & 2 != 0,
            claims,
        })
    }
    fn len(&self, a: &StoredOfflineAllowance) -> usize {
        32 + 32 + 33 + 16 + 8 + 8 + 16 + 1 + CLAIMS.len(&a.claims)
    }
    fn sample(&self, s: &mut Sampler) -> StoredOfflineAllowance {
        let flags = FLAGS.sample(s);
        let mut claims = match s.mode {
            SampleMode::Largest => (0..MAX_STORED_OFFLINE_CLAIMS)
                .map(|_| Claim.sample(s))
                .collect(),
            _ => CLAIMS.sample(s),
        };
        claims.sort_by_key(|c| c.payment_id);
        claims.dedup_by_key(|c| c.payment_id);
        StoredOfflineAllowance {
            allowance_id: Hash.sample(s),
            owner: Addr.sample(s),
            owner_pubkey: Pubkey.sample(s),
            amount: Amt.sample(s),
            pay_until_unix: U64.sample(s),
            claims_until_unix: U64.sample(s),
            paid_out: Amt.sample(s),
            double_spent: flags & 1 != 0,
            closed: flags & 2 != 0,
            claims,
        }
    }
}

impl LedgerState {
    /// Applies an [`WalRecord::UpsertOfflineAllowance`] in memory.
    ///
    /// Account updates and the fee are posted only for a new allowance, a later body whose
    /// claims include every claim already stored (a superset or the same set, including a
    /// close), or a heal of two replicas that succeeds. A closed allowance stays closed. A
    /// stale subset, a terms mismatch, and a failed heal leave the stored allowance and do
    /// not credit accounts or burn the fee.
    ///
    /// A `tx_id` already in `finalized_txs` that also onboards an account, sets balances, or
    /// burns a fee is skipped whole, so that record cannot pay twice. A record that does none
    /// of those can still install an allowance this ledger does not have, or replace one with
    /// a body that adds claims or closes it: a snapshot is anchored to a transaction that was
    /// finalized for another reason, and that anchor must not become a second credit.
    #[must_use]
    pub fn apply_offline_allowance(
        &mut self,
        tx_id: Hash32,
        allowance: StoredOfflineAllowance,
        auto_onboard_account: Option<(Address, PublicKey, AccountState)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) -> bool {
        self.apply_offline_allowance_checked(
            tx_id,
            allowance,
            auto_onboard_account,
            account_updates,
            fee_burned,
            update_acc,
        )
    }

    /// Like [`Self::apply_offline_allowance`], returning `true` only when the record was actually
    /// applied with its balance updates (and `false` when skipped or refused).
    #[must_use]
    pub fn apply_offline_allowance_checked(
        &mut self,
        tx_id: Hash32,
        allowance: StoredOfflineAllowance,
        auto_onboard_account: Option<(Address, PublicKey, AccountState)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) -> bool {
        let id = allowance.allowance_id;
        let credits_accounts =
            auto_onboard_account.is_some() || !account_updates.is_empty() || !fee_burned.is_zero();
        if self.is_tx_finalized(&tx_id) {
            if credits_accounts {
                return false;
            }
            let Some(next) =
                zero_value_allowance_to_store(self.offline_allowances.get(&id), allowance)
            else {
                return false;
            };
            self.store_offline_allowance(id, next, update_acc);
            self.insert_nullifier_mem(tx_id, update_acc);
            self.record_finalized_tx_mem(tx_id, update_acc);
            return true;
        }
        let Some(next) = allowance_to_apply(self.offline_allowances.get(&id), allowance) else {
            // The record was seen. It must not move money, and it must not be applied
            // again after this allowance is gone.
            self.insert_nullifier_mem(tx_id, update_acc);
            self.record_finalized_tx_mem(tx_id, update_acc);
            return false;
        };
        if let Some((addr, public_key, state)) = auto_onboard_account {
            self.upsert_account_mem(addr, StoredAccount { public_key, state }, update_acc);
        }
        self.store_offline_allowance(id, next, update_acc);
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.record_finalized_tx_mem(tx_id, update_acc);
        true
    }

    fn store_offline_allowance(
        &mut self,
        id: Hash32,
        allowance: StoredOfflineAllowance,
        update_acc: bool,
    ) {
        let new_locked = allowance.locked().bits();
        let new_leaf = allowance.leaf_hash();
        let new_pk_leaf = allowance.owner_pubkey_leaf_hash();
        let old = self.offline_allowances.insert(id, allowance);
        let new_stored = self.offline_allowances.get(&id).cloned();
        self.adjust_offline_allowance_protection(old.as_ref(), new_stored.as_ref());
        let old_locked = old.as_ref().map_or(0, |o| o.locked().bits());
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_locked)
            .saturating_add(new_locked);
        if update_acc {
            let old_leaf = old.as_ref().and_then(StoredOfflineAllowance::leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
            let old_pk_leaf = old
                .as_ref()
                .and_then(StoredOfflineAllowance::owner_pubkey_leaf_hash);
            self.state_tree.replace(old_pk_leaf.as_ref(), new_pk_leaf);
        }
    }

    /// Adds every open allowance to a state tree and returns what they hold, for a
    /// full recomputation.
    pub fn offline_allowances_into_tree(&self, tree: &mut RadixMerkleSet) -> u128 {
        let mut locked = 0u128;
        for a in self.offline_allowances.values() {
            locked = locked.saturating_add(a.locked().bits());
            if let Some(h) = a.leaf_hash() {
                let _ = tree.try_insert(h);
            }
            if let Some(pk_h) = a.owner_pubkey_leaf_hash() {
                let _ = tree.try_insert(pk_h);
            }
        }
        locked
    }

    /// Forgets allowances that closed more than `keep_secs` ago, skipping any allowance that still
    /// holds an unrefunded state bond (`DA-P4-HIGH-02`). Closed allowances are not in the state
    /// root, so this doesn't change it; wallets asking about a forgotten one are told it isn't
    /// found.
    pub fn prune_offline_allowances(&mut self, now_unix: u64, keep_secs: u64) -> usize {
        let before = self.offline_allowances.len();
        let bonds = &self.state_bond_locks;
        self.offline_allowances.retain(|id, a| {
            !a.closed
                || now_unix < a.claims_until_unix.saturating_add(keep_secs)
                || bonds.get(id).copied().unwrap_or(0) > 0
        });
        before - self.offline_allowances.len()
    }

    /// Open allowances as records for a snapshot, anchored to `anchor_tx`.
    pub fn offline_allowance_snapshot(&self, anchor_tx: Hash32, out: &mut Vec<WalRecord>) {
        for a in self.offline_allowances.values().filter(|a| !a.closed) {
            out.push(WalRecord::UpsertOfflineAllowance {
                tx_id: anchor_tx,
                allowance: a.clone(),
                auto_onboard_account: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            });
        }
    }
}

/// Deterministic commutative join lattice for two claims sharing the same `payment_id`.
/// Returns `(merged_claim, conflicted)` where `conflicted` is `true` if immutable spend terms
/// (`recipient`, `counter`, `slice_start`, `amount`) disagreed.
fn merge_claim_lattice(
    x: &StoredOfflineClaim,
    y: &StoredOfflineClaim,
) -> (StoredOfflineClaim, bool) {
    let key_x = (x.recipient, x.counter, x.slice_start, x.amount);
    let key_y = (y.recipient, y.counter, y.slice_start, y.amount);
    let conflicted = key_x != key_y;
    let base = if key_x >= key_y { x } else { y };
    let merged = StoredOfflineClaim {
        payment_id: x.payment_id,
        recipient: base.recipient,
        counter: base.counter,
        slice_start: base.slice_start,
        amount: base.amount,
        status: x.status.max(y.status),
        paid: x.paid.max(y.paid),
    };
    (merged, conflicted)
}

/// State-based CRDT merge for two [`StoredOfflineAllowance`] replicas recorded independently across
/// disconnected network partitions (`docs/LONG_TERM_SUSTAINABILITY.md` #26).
///
/// Strictly commutative (`merge(a, b) == merge(b, a)`), associative, and idempotent: unions all
/// distinct `payment_id` claims in a `BTreeMap` via a deterministic lattice join, checks duplicate
/// counters and overlapping `[slice_start, slice_start + amount)` intervals across all merged
/// claims, and then truncates canonically to [`MAX_STORED_OFFLINE_CLAIMS`].
pub fn merge_partitioned_allowances(
    a: &StoredOfflineAllowance,
    b: &StoredOfflineAllowance,
) -> Option<StoredOfflineAllowance> {
    if a.allowance_id != b.allowance_id
        || a.owner != b.owner
        || a.owner_pubkey != b.owner_pubkey
        || a.amount != b.amount
        || a.pay_until_unix != b.pay_until_unix
        || a.claims_until_unix != b.claims_until_unix
    {
        return None;
    }
    let mut by_id: BTreeMap<Hash32, StoredOfflineClaim> = BTreeMap::new();
    let mut double_spent = a.double_spent || b.double_spent;

    for c in a.claims.iter().chain(b.claims.iter()) {
        if let Some(existing) = by_id.get(&c.payment_id) {
            let (joined, conflicted) = merge_claim_lattice(existing, c);
            if conflicted {
                double_spent = true;
            }
            by_id.insert(c.payment_id, joined);
        } else {
            by_id.insert(c.payment_id, c.clone());
        }
    }

    // Detect duplicate counters, overlapping `[slice_start, slice_start + amount)` intervals,
    // and total over-commitment across ALL merged claims before canonical truncation.
    let mut seen_counters: BTreeSet<u32> = BTreeSet::new();
    let mut intervals: Vec<(u128, u128)> = Vec::with_capacity(by_id.len());
    let mut total_claimed = 0u128;
    for c in by_id.values() {
        if !seen_counters.insert(c.counter) {
            double_spent = true;
        }
        let start = c.slice_start.bits();
        let Some(end) = start.checked_add(c.amount.bits()) else {
            double_spent = true;
            continue;
        };
        if !c.amount.is_zero() {
            intervals.push((start, end));
        }
        total_claimed = total_claimed.saturating_add(c.amount.bits());
    }
    intervals.sort_unstable();
    let mut max_end = 0u128;
    let mut has_prev = false;
    for (start, end) in intervals {
        if has_prev && start < max_end {
            double_spent = true;
        }
        if end > max_end || !has_prev {
            max_end = end;
            has_prev = true;
        }
    }
    if total_claimed > a.amount.bits() {
        double_spent = true;
    }

    let raw_paid_out = if !double_spent {
        by_id
            .values()
            .fold(0u128, |acc, c| acc.saturating_add(c.paid.bits()))
    } else {
        by_id.values().fold(0u128, |acc, c| {
            if c.status == CLAIM_PAID || c.status == CLAIM_SETTLED_AT_CLOSE {
                acc.saturating_add(c.paid.bits())
            } else {
                acc
            }
        })
    };
    let paid_out = Amount::from_bits(
        raw_paid_out
            .max(a.paid_out.bits())
            .max(b.paid_out.bits())
            .min(a.amount.bits()),
    );

    let mut claims: Vec<StoredOfflineClaim> = by_id.into_values().collect();
    claims.truncate(MAX_STORED_OFFLINE_CLAIMS);

    Some(StoredOfflineAllowance {
        allowance_id: a.allowance_id,
        owner: a.owner,
        owner_pubkey: a.owner_pubkey,
        amount: a.amount,
        pay_until_unix: a.pay_until_unix,
        claims_until_unix: a.claims_until_unix,
        paid_out,
        double_spent,
        closed: a.closed || b.closed,
        claims,
    })
}

/// Network cap on one offline allowance at genesis: 100 XCR.
///
/// The same number as `xcr_consensus::rules::MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS`. This crate
/// does not depend on `xcr-consensus`. A merge never accepts a total above this, even when both
/// sides name a larger allowance.
pub const MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS: u128 = 100 * xcr_primitives::BITS_PER_CREDIT;

/// One offline spend observed on one side of a partition.
///
/// `nonce` is the payment counter. `payment_id` is that payment's id, and `slice_start_bits` +
/// `amount_bits` locate its half-open slice `[slice_start_bits, slice_start_bits + amount_bits)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OfflineAllowanceSpend {
    pub nonce: u32,
    pub payment_id: Hash32,
    pub slice_start_bits: u128,
    pub amount_bits: u128,
}

/// The spends one side of a partition recorded against one allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineAllowancePartition {
    /// The allowance both sides must name, in bits. The merge enforces this or
    /// [`MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS`], whichever is smaller.
    pub allowance_bits: u128,
    pub spends: Vec<OfflineAllowanceSpend>,
}

/// Spends both sides can keep after a long partition heals.
///
/// `spends` is sorted by nonce. Each nonce appears once and slices are pairwise disjoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedOfflineAllowances {
    /// The bound that was enforced.
    pub allowance_bits: u128,
    pub spends: Vec<OfflineAllowanceSpend>,
    pub spent_bits: u128,
}

/// Why two partitioned offline spend sets cannot be merged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfflineAllowanceMergeReject {
    /// The two sides did not lock the same allowance, so there is no single bound.
    AllowanceMismatch,
    /// A side, or the two sides together, spent more than the allowance.
    OverAllowance,
    /// One nonce was used for two different spends.
    NonceReuse,
    /// Two distinct spends claim overlapping `[slice_start, slice_start + amount)` intervals.
    SliceOverlap,
}

/// Merge the offline spends two sides of a long partition recorded for one allowance
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #26).
///
/// Accepts when both sides name the same allowance, each side's spends fit in it, and every
/// nonce was used for only one spend. The same spend (same nonce, payment id and amount) may
/// appear on both sides, or twice on one side: it is counted once, not dropped and not treated
/// as a second payment. A nonce used for two different spends is rejected, and so is a total
/// above the allowance. The allowance cannot exceed [`MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS`].
///
/// Spends are sorted by nonce before they are compared, so the same inputs always produce the
/// same output, whichever side is listed first and whatever order equal nonces were given in.
/// This does not credit accounts. [`merge_partitioned_allowances`] still flags a conflict and
/// keeps the claims; this function is the rule that refuses the merge instead.
pub fn merge_offline_allowances(
    local: &OfflineAllowancePartition,
    remote: &OfflineAllowancePartition,
) -> Result<MergedOfflineAllowances, OfflineAllowanceMergeReject> {
    if local.allowance_bits != remote.allowance_bits {
        return Err(OfflineAllowanceMergeReject::AllowanceMismatch);
    }
    let allowance_bits = local
        .allowance_bits
        .min(MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS);
    let (local_spends, local_spent) = canonical_spends(&local.spends)?;
    let (remote_spends, remote_spent) = canonical_spends(&remote.spends)?;
    if local_spent > allowance_bits || remote_spent > allowance_bits {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    let mut combined = local_spends;
    combined.extend(remote_spends);
    let (spends, spent_bits) = canonical_spends(&combined)?;
    if spent_bits > allowance_bits {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    Ok(MergedOfflineAllowances {
        allowance_bits,
        spends,
        spent_bits,
    })
}

/// Sort spends by nonce, count a repeated identical spend once, and reject a nonce that was
/// used for two different spends or overlapping `[slice_start, slice_start + amount)` intervals.
fn canonical_spends(
    spends: &[OfflineAllowanceSpend],
) -> Result<(Vec<OfflineAllowanceSpend>, u128), OfflineAllowanceMergeReject> {
    let mut ordered = spends.to_vec();
    ordered.sort();
    let mut unique: Vec<OfflineAllowanceSpend> = Vec::with_capacity(ordered.len());
    let mut spent = 0u128;
    for spend in ordered {
        if let Some(prev) = unique.last()
            && prev.nonce == spend.nonce
        {
            if prev.payment_id == spend.payment_id
                && prev.amount_bits == spend.amount_bits
                && prev.slice_start_bits == spend.slice_start_bits
            {
                continue;
            }
            return Err(OfflineAllowanceMergeReject::NonceReuse);
        }
        spent = spent
            .checked_add(spend.amount_bits)
            .ok_or(OfflineAllowanceMergeReject::OverAllowance)?;
        unique.push(spend);
    }
    // Check overlapping half-open slices `[slice_start_bits, slice_start_bits + amount_bits)`.
    let mut intervals: Vec<(u128, u128)> = Vec::with_capacity(unique.len());
    for s in &unique {
        let end = s
            .slice_start_bits
            .checked_add(s.amount_bits)
            .ok_or(OfflineAllowanceMergeReject::OverAllowance)?;
        if s.amount_bits > 0 {
            intervals.push((s.slice_start_bits, end));
        }
    }
    intervals.sort_unstable();
    let mut max_end = 0u128;
    let mut has_prev = false;
    for (start, end) in intervals {
        if has_prev && start < max_end {
            return Err(OfflineAllowanceMergeReject::SliceOverlap);
        }
        if end > max_end || !has_prev {
            max_end = end;
            has_prev = true;
        }
    }
    Ok((unique, spent))
}

fn same_allowance_terms(a: &StoredOfflineAllowance, b: &StoredOfflineAllowance) -> bool {
    a.allowance_id == b.allowance_id
        && a.owner == b.owner
        && a.owner_pubkey == b.owner_pubkey
        && a.amount == b.amount
        && a.pay_until_unix == b.pay_until_unix
        && a.claims_until_unix == b.claims_until_unix
}

fn claim_only_on(left: &[StoredOfflineClaim], right: &[StoredOfflineClaim]) -> bool {
    left.iter()
        .any(|c| right.iter().all(|o| o.payment_id != c.payment_id))
}

/// How [`reconcile_applied_allowance`] treats `incoming` relative to the stored allowance.
enum ReconcileApplied {
    /// Store this allowance. The caller posts the record's account updates and fee only when
    /// the transaction has not already been finalized.
    Apply(StoredOfflineAllowance),
    /// Leave the stored allowance unchanged and post no account update or fee.
    Keep,
}

/// The allowance a ledger keeps when `incoming` is applied over `old`.
///
/// A later record replaces `old` when its claims include every claim already stored, and a
/// close is that kind of record. A stale replica that only repeats a subset is ignored. Two
/// open replicas that each recorded spends the other has not seen are healed with
/// [`heal_allowance_replicas`] when that succeeds. A closed allowance stays closed: the
/// incoming body is ignored, so an open replica cannot replace it after the owner was
/// refunded. A heal that fails (a reused nonce, a spend past the allowance, or a mismatch)
/// leaves `old` unchanged instead of keeping both claim sets.
pub fn reconcile_applied_allowance(
    old: &StoredOfflineAllowance,
    incoming: StoredOfflineAllowance,
) -> StoredOfflineAllowance {
    match reconcile_applied(old, incoming) {
        ReconcileApplied::Apply(next) => next,
        ReconcileApplied::Keep => old.clone(),
    }
}

fn reconcile_applied(
    old: &StoredOfflineAllowance,
    incoming: StoredOfflineAllowance,
) -> ReconcileApplied {
    // `closed` is terminal. A later open body must not reopen it, even when `closed` is the
    // only field that differs: that used to take the mismatch path and install `incoming`.
    if old.closed || !same_allowance_terms(old, &incoming) {
        return ReconcileApplied::Keep;
    }
    // Reject altered or downgraded fields on any claim already recorded in `old`.
    let incoming_by_id: BTreeMap<Hash32, &StoredOfflineClaim> =
        incoming.claims.iter().map(|c| (c.payment_id, c)).collect();
    for old_c in &old.claims {
        if let Some(inc_c) = incoming_by_id.get(&old_c.payment_id)
            && (inc_c.recipient != old_c.recipient
                || inc_c.counter != old_c.counter
                || inc_c.slice_start != old_c.slice_start
                || inc_c.amount != old_c.amount
                || inc_c.status < old_c.status
                || inc_c.paid < old_c.paid
                || (old_c.status == CLAIM_PAID && inc_c.paid != old_c.paid))
        {
            return ReconcileApplied::Keep;
        }
    }
    let stored_has_other = claim_only_on(&old.claims, &incoming.claims);
    let incoming_has_other = claim_only_on(&incoming.claims, &old.claims);
    if !stored_has_other {
        // `incoming` is a linear successor (superset of `old.claims`): reject scalar downgrades.
        if incoming.paid_out < old.paid_out || (old.double_spent && !incoming.double_spent) {
            return ReconcileApplied::Keep;
        }
        return ReconcileApplied::Apply(incoming);
    }
    if !incoming_has_other {
        return ReconcileApplied::Keep;
    }
    if incoming.closed
        && old
            .claims
            .iter()
            .any(|c| c.status == CLAIM_HELD && !incoming_by_id.contains_key(&c.payment_id))
    {
        return ReconcileApplied::Keep;
    }
    match heal_allowance_replicas(old, &incoming) {
        Ok(healed) => ReconcileApplied::Apply(healed.allowance),
        Err(_) => ReconcileApplied::Keep,
    }
}

/// Whether `next` is a later body of `old`: it records a claim `old` lacks, or it closes `old`.
fn moves_allowance_forward(old: &StoredOfflineAllowance, next: &StoredOfflineAllowance) -> bool {
    claim_only_on(&next.claims, &old.claims) || (next.closed && !old.closed)
}

fn allowance_to_apply(
    old: Option<&StoredOfflineAllowance>,
    incoming: StoredOfflineAllowance,
) -> Option<StoredOfflineAllowance> {
    let Some(old) = old else {
        return Some(incoming);
    };
    match reconcile_applied(old, incoming) {
        ReconcileApplied::Apply(next) => Some(next),
        ReconcileApplied::Keep => None,
    }
}

/// A finalized transaction that carries no credit can still restore a missing allowance, or
/// move one forward. It cannot rewind claims, reopen a closed allowance, or repeat an equal body.
fn zero_value_allowance_to_store(
    old: Option<&StoredOfflineAllowance>,
    incoming: StoredOfflineAllowance,
) -> Option<StoredOfflineAllowance> {
    let Some(old) = old else {
        return Some(incoming);
    };
    match reconcile_applied(old, incoming) {
        ReconcileApplied::Apply(next) if moves_allowance_forward(old, &next) => Some(next),
        _ => None,
    }
}

/// Output of [`heal_allowance_replicas`]: the merged allowance plus the remote paid claims not
/// yet credited on `local`, so callers (`partition_heal`) can credit recipients atomically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealedOfflineAllowance {
    pub allowance: StoredOfflineAllowance,
    pub newly_paid_claims: Vec<(Address, Amount)>,
}

/// The allowance both sides of a long partition can keep, together with remote claims that `local`
/// must credit atomically.
///
/// Allows merging when `local.closed != remote.closed` (`closed = local.closed || remote.closed`).
pub fn heal_allowance_replicas(
    local: &StoredOfflineAllowance,
    remote: &StoredOfflineAllowance,
) -> Result<HealedOfflineAllowance, OfflineAllowanceMergeReject> {
    if !same_allowance_terms(local, remote) {
        return Err(OfflineAllowanceMergeReject::AllowanceMismatch);
    }
    let local_part = OfflineAllowancePartition {
        allowance_bits: local.amount.bits(),
        spends: spends_of(local),
    };
    let remote_part = OfflineAllowancePartition {
        allowance_bits: remote.amount.bits(),
        spends: spends_of(remote),
    };
    let merged = merge_offline_allowances(&local_part, &remote_part)?;
    let claims = union_replica_claims(&local.claims, &remote.claims)?;
    let mut paid = 0u128;
    let mut spent = 0u128;
    for claim in &claims {
        paid = paid
            .checked_add(claim.paid.bits())
            .ok_or(OfflineAllowanceMergeReject::OverAllowance)?;
        spent = spent
            .checked_add(claim.amount.bits())
            .ok_or(OfflineAllowanceMergeReject::OverAllowance)?;
    }
    if spent != merged.spent_bits || paid > local.amount.bits() {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    let local_paid: BTreeMap<Hash32, u128> = local
        .claims
        .iter()
        .map(|c| (c.payment_id, c.paid.bits()))
        .collect();
    let mut newly_paid_claims = Vec::new();
    for claim in &remote.claims {
        let already = local_paid.get(&claim.payment_id).copied().unwrap_or(0);
        let delta = claim.paid.bits().saturating_sub(already);
        if delta > 0 {
            newly_paid_claims.push((claim.recipient, Amount::from_bits(delta)));
        }
    }
    Ok(HealedOfflineAllowance {
        allowance: StoredOfflineAllowance {
            allowance_id: local.allowance_id,
            owner: local.owner,
            owner_pubkey: local.owner_pubkey,
            amount: local.amount,
            pay_until_unix: local.pay_until_unix,
            claims_until_unix: local.claims_until_unix,
            paid_out: Amount::from_bits(paid),
            double_spent: local.double_spent || remote.double_spent,
            closed: local.closed || remote.closed,
            claims,
        },
        newly_paid_claims,
    })
}

fn spends_of(allowance: &StoredOfflineAllowance) -> Vec<OfflineAllowanceSpend> {
    allowance
        .claims
        .iter()
        .map(|claim| OfflineAllowanceSpend {
            nonce: claim.counter,
            payment_id: claim.payment_id,
            slice_start_bits: claim.slice_start.bits(),
            amount_bits: claim.amount.bits(),
        })
        .collect()
}

fn union_replica_claims(
    local: &[StoredOfflineClaim],
    remote: &[StoredOfflineClaim],
) -> Result<Vec<StoredOfflineClaim>, OfflineAllowanceMergeReject> {
    let mut all: Vec<StoredOfflineClaim> = local.iter().chain(remote.iter()).cloned().collect();
    all.sort_by_key(|claim| claim.payment_id);
    let mut out: Vec<StoredOfflineClaim> = Vec::with_capacity(all.len());
    for claim in all {
        if let Some(prev) = out.last()
            && prev.payment_id == claim.payment_id
        {
            if prev == &claim {
                continue;
            }
            return Err(OfflineAllowanceMergeReject::NonceReuse);
        }
        out.push(claim);
    }
    if out.len() > MAX_STORED_OFFLINE_CLAIMS {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use xcr_crypto::SignatureScheme;

    use super::*;

    fn spend(nonce: u32, amount_bits: u128, payment: u8) -> OfflineAllowanceSpend {
        OfflineAllowanceSpend {
            nonce,
            payment_id: Hash32::from_bytes([payment; 32]),
            slice_start_bits: u128::from(nonce) * 1_000_000_000_000_000_000u128,
            amount_bits,
        }
    }

    fn side(allowance_bits: u128, spends: &[OfflineAllowanceSpend]) -> OfflineAllowancePartition {
        OfflineAllowancePartition {
            allowance_bits,
            spends: spends.to_vec(),
        }
    }

    #[test]
    fn disjoint_spends_under_the_cap_merge() {
        let cap = 100u128;
        let local = side(cap, &[spend(2, 10, 2), spend(1, 40, 1)]);
        let remote = side(cap, &[spend(3, 50, 3)]);
        let merged = merge_offline_allowances(&local, &remote).unwrap();
        assert_eq!(merged.allowance_bits, cap);
        assert_eq!(merged.spent_bits, 100);
        assert_eq!(
            merged.spends,
            vec![spend(1, 40, 1), spend(2, 10, 2), spend(3, 50, 3)]
        );
        // Filling the allowance exactly is still inside the bound.
        assert_eq!(
            merge_offline_allowances(&side(cap, &[spend(1, cap, 1)]), &side(cap, &[])).unwrap(),
            MergedOfflineAllowances {
                allowance_bits: cap,
                spends: vec![spend(1, cap, 1)],
                spent_bits: cap,
            }
        );
    }

    #[test]
    fn overlapping_nonce_rejects() {
        let cap = 100u128;
        // Same nonce, same amount, different payments: two people were given that counter.
        let cross = merge_offline_allowances(
            &side(cap, &[spend(1, 10, 1)]),
            &side(cap, &[spend(1, 10, 2)]),
        );
        assert_eq!(cross, Err(OfflineAllowanceMergeReject::NonceReuse));
        // The conflict can sit entirely on one side.
        let within = merge_offline_allowances(
            &side(cap, &[spend(4, 10, 4), spend(4, 12, 5)]),
            &side(cap, &[]),
        );
        assert_eq!(within, Err(OfflineAllowanceMergeReject::NonceReuse));
        // Same nonce and different amounts, listed from either side.
        assert_eq!(
            merge_offline_allowances(&side(cap, &[spend(7, 3, 7)]), &side(cap, &[spend(7, 4, 8)])),
            Err(OfflineAllowanceMergeReject::NonceReuse)
        );
    }

    #[test]
    fn over_allowance_rejects() {
        let cap = 100u128;
        // Each side is inside the allowance; together they are not.
        assert_eq!(
            merge_offline_allowances(
                &side(cap, &[spend(1, 60, 1)]),
                &side(cap, &[spend(2, 50, 2)])
            ),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
        // One side already spent more than the allowance it locked.
        assert_eq!(
            merge_offline_allowances(&side(cap, &[spend(1, 101, 1)]), &side(cap, &[])),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
        // A smaller locked allowance binds, not only the genesis cap.
        assert_eq!(
            merge_offline_allowances(&side(30, &[spend(1, 20, 1)]), &side(30, &[spend(2, 15, 2)])),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
        // Naming an allowance above the genesis cap does not raise it.
        let genesis = MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS;
        assert_eq!(genesis, 100 * xcr_primitives::BITS_PER_CREDIT);
        assert_eq!(
            merge_offline_allowances(
                &side(u128::MAX, &[spend(1, genesis, 1)]),
                &side(u128::MAX, &[spend(2, 1, 2)]),
            ),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
        assert_eq!(
            merge_offline_allowances(
                &side(u128::MAX, &[spend(1, genesis.saturating_add(1), 1)]),
                &side(u128::MAX, &[]),
            ),
            Err(OfflineAllowanceMergeReject::OverAllowance)
        );
    }

    #[test]
    fn merge_is_independent_of_order() {
        let cap = 100u128;
        let local = [spend(2, 10, 2), spend(1, 20, 1)];
        let remote = [spend(4, 5, 4), spend(3, 7, 3)];
        let forward = merge_offline_allowances(&side(cap, &local), &side(cap, &remote)).unwrap();
        let backward = merge_offline_allowances(&side(cap, &remote), &side(cap, &local)).unwrap();
        assert_eq!(forward, backward);
        let local_reversed = [spend(1, 20, 1), spend(2, 10, 2)];
        assert_eq!(
            merge_offline_allowances(&side(cap, &local_reversed), &side(cap, &remote)).unwrap(),
            forward
        );
        assert_eq!(
            forward.spends.iter().map(|s| s.nonce).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(forward.spent_bits, 42);

        // The same spend repeated, in either order and on either side, is one spend.
        let repeated = [spend(5, 7, 9), spend(5, 7, 9)];
        let once = [spend(5, 7, 9)];
        let counted = merge_offline_allowances(&side(cap, &repeated), &side(cap, &once)).unwrap();
        let counted_swapped =
            merge_offline_allowances(&side(cap, &once), &side(cap, &repeated)).unwrap();
        assert_eq!(counted, counted_swapped);
        assert_eq!(counted.spends, vec![spend(5, 7, 9)]);
        assert_eq!(counted.spent_bits, 7);

        // Equal nonces that are different spends reject the same way in every order.
        let low_high = [spend(5, 7, 1), spend(5, 8, 2)];
        let high_low = [spend(5, 8, 2), spend(5, 7, 1)];
        assert_eq!(
            merge_offline_allowances(&side(cap, &low_high), &side(cap, &[])),
            merge_offline_allowances(&side(cap, &high_low), &side(cap, &[]))
        );
        assert_eq!(
            merge_offline_allowances(&side(cap, &low_high), &side(cap, &[])),
            Err(OfflineAllowanceMergeReject::NonceReuse)
        );
        // Overlap with distinct nonces is rejected.
        let overlap = merge_offline_allowances(
            &side(
                100,
                &[OfflineAllowanceSpend {
                    nonce: 1,
                    payment_id: Hash32([1; 32]),
                    slice_start_bits: 0,
                    amount_bits: 40,
                }],
            ),
            &side(
                100,
                &[OfflineAllowanceSpend {
                    nonce: 2,
                    payment_id: Hash32([2; 32]),
                    slice_start_bits: 30,
                    amount_bits: 20,
                }],
            ),
        );
        assert_eq!(overlap, Err(OfflineAllowanceMergeReject::SliceOverlap));

        // merge_partitioned_allowances is strictly commutative even with >200 total claims,
        // and heal_allowance_replicas returns newly_paid_claims and allows closed mismatch.
        let a = replica(1_000, vec![paid_claim(0x10, 1, 100)], false);
        let b = replica(1_000, vec![paid_claim(0x20, 2, 200)], true);
        let ab = merge_partitioned_allowances(&a, &b).unwrap();
        let ba = merge_partitioned_allowances(&b, &a).unwrap();
        assert_eq!(ab, ba);
        assert!(ab.closed);

        let healed = heal_allowance_replicas(&a, &b).unwrap();
        assert!(healed.allowance.closed);
        assert_eq!(
            healed.newly_paid_claims,
            vec![(Address::from_bytes([0x20; 32]), Amount::from_bits(200))]
        );
    }

    fn pk() -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([0x33; 32]),
        }
    }

    fn paid_claim(payment: u8, nonce: u32, amount_bits: u128) -> StoredOfflineClaim {
        StoredOfflineClaim {
            payment_id: Hash32::from_bytes([payment; 32]),
            recipient: Address::from_bytes([payment; 32]),
            counter: nonce,
            slice_start: Amount::from_bits(u128::from(nonce) * 1_000_000_000_000_000_000u128),
            amount: Amount::from_bits(amount_bits),
            status: CLAIM_PAID,
            paid: Amount::from_bits(amount_bits),
        }
    }

    fn replica(
        amount_bits: u128,
        claims: Vec<StoredOfflineClaim>,
        closed: bool,
    ) -> StoredOfflineAllowance {
        let paid = claims.iter().fold(0u128, |acc, c| acc + c.paid.bits());
        StoredOfflineAllowance {
            allowance_id: Hash32::from_bytes([0x77; 32]),
            owner: Address::from_bytes([0x01; 32]),
            owner_pubkey: pk(),
            amount: Amount::from_bits(amount_bits),
            pay_until_unix: 2_000_000_000,
            claims_until_unix: 2_000_086_400,
            paid_out: Amount::from_bits(paid),
            double_spent: false,
            closed,
            claims,
        }
    }

    fn fund(ledger: &mut LedgerState, addr: Address, balance: u128) {
        ledger.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: pk(),
                state: AccountState::new(Amount::from_bits(balance), Amount::from_bits(1_000_000)),
            },
            false,
        );
    }

    fn balance(ledger: &LedgerState, addr: Address) -> Amount {
        ledger.accounts.get(&addr).unwrap().state.balance
    }

    fn apply(
        ledger: &mut LedgerState,
        tag: u8,
        allowance: StoredOfflineAllowance,
        updates: Vec<(Address, Amount)>,
        fee: u128,
    ) {
        let _ = ledger.apply_offline_allowance(
            Hash32::from_bytes([tag; 32]),
            allowance,
            None,
            updates,
            Amount::from_bits(fee),
            false,
        );
    }

    #[test]
    fn reconcile_applied_allowance_merges_disjoint_replicas() {
        let recipient_a = Address::from_bytes([0x10; 32]);
        let recipient_b = Address::from_bytes([0x20; 32]);
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10_000);
        fund(&mut ledger, recipient_a, 1_000);
        fund(&mut ledger, recipient_b, 1_000);
        apply(
            &mut ledger,
            1,
            replica(1_000, vec![paid_claim(0x10, 1, 300)], false),
            vec![(recipient_a, Amount::from_bits(1_300))],
            0,
        );
        apply(
            &mut ledger,
            2,
            replica(1_000, vec![paid_claim(0x20, 2, 450)], false),
            vec![(recipient_b, Amount::from_bits(1_450))],
            0,
        );
        let stored = &ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])];
        assert_eq!(stored.claims.len(), 2);
        assert_eq!(stored.paid_out, Amount::from_bits(750));
        assert!(!stored.double_spent);
        assert!(!stored.closed);
        assert_eq!(balance(&ledger, recipient_a), Amount::from_bits(1_300));
        assert_eq!(balance(&ledger, recipient_b), Amount::from_bits(1_450));

        let mut other = LedgerState::new();
        apply(
            &mut other,
            2,
            replica(1_000, vec![paid_claim(0x20, 2, 450)], false),
            Vec::new(),
            0,
        );
        apply(
            &mut other,
            1,
            replica(1_000, vec![paid_claim(0x10, 1, 300)], false),
            Vec::new(),
            0,
        );
        assert_eq!(
            other.offline_allowances[&Hash32::from_bytes([0x77; 32])].claims,
            stored.claims
        );
    }

    #[test]
    fn reconcile_applied_allowance_does_not_pay_a_failed_heal() {
        let owner = Address::from_bytes([0x01; 32]);
        let first = Address::from_bytes([0x10; 32]);
        let second = Address::from_bytes([0x20; 32]);
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10_000);
        fund(&mut ledger, owner, 5_000);
        fund(&mut ledger, first, 100);
        fund(&mut ledger, second, 100);
        apply(
            &mut ledger,
            1,
            replica(100, vec![paid_claim(0x10, 1, 60)], false),
            vec![(first, Amount::from_bits(160))],
            1,
        );
        let stored_before = ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])].clone();
        // Same nonce, different payment: heal rejects, and the second spend must not be paid.
        apply(
            &mut ledger,
            2,
            replica(100, vec![paid_claim(0x20, 1, 60)], false),
            vec![
                (second, Amount::from_bits(9_999)),
                (owner, Amount::from_bits(9_999)),
            ],
            40,
        );
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            stored_before
        );
        assert!(!stored_before.double_spent);
        assert_eq!(balance(&ledger, first), Amount::from_bits(160));
        assert_eq!(balance(&ledger, second), Amount::from_bits(100));
        assert_eq!(balance(&ledger, owner), Amount::from_bits(5_000));
        assert_eq!(ledger.total_burned, Amount::from_bits(1));
        assert_eq!(ledger.circulating_supply, Amount::from_bits(9_999));

        // Each side fits; together they pass the allowance. Same refusal, no second credit.
        let mut over = LedgerState::new();
        over.circulating_supply = Amount::from_bits(10_000);
        fund(&mut over, first, 100);
        fund(&mut over, second, 100);
        apply(
            &mut over,
            3,
            replica(100, vec![paid_claim(0x10, 1, 60)], false),
            vec![(first, Amount::from_bits(160))],
            0,
        );
        apply(
            &mut over,
            4,
            replica(100, vec![paid_claim(0x20, 2, 50)], false),
            vec![(second, Amount::from_bits(9_999))],
            7,
        );
        assert_eq!(
            over.offline_allowances[&Hash32::from_bytes([0x77; 32])]
                .claims
                .len(),
            1
        );
        assert!(!over.offline_allowances[&Hash32::from_bytes([0x77; 32])].double_spent);
        assert_eq!(balance(&over, second), Amount::from_bits(100));
        assert!(over.total_burned.is_zero());

        // A different allowance amount is a mismatch, not a second copy of the claims.
        let mut mismatched = over.offline_allowances[&Hash32::from_bytes([0x77; 32])].clone();
        mismatched.amount = Amount::from_bits(1_000);
        let before = over.offline_allowances[&Hash32::from_bytes([0x77; 32])].clone();
        apply(
            &mut over,
            5,
            mismatched,
            vec![(second, Amount::from_bits(9_999))],
            3,
        );
        assert_eq!(
            over.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            before
        );
        assert_eq!(balance(&over, second), Amount::from_bits(100));
        assert!(over.total_burned.is_zero());
    }

    #[test]
    fn reconcile_applied_allowance_does_not_reopen_a_closed_allowance() {
        let owner = Address::from_bytes([0x01; 32]);
        let recipient = Address::from_bytes([0x10; 32]);
        let stranger = Address::from_bytes([0x20; 32]);
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10_000);
        fund(&mut ledger, owner, 400);
        fund(&mut ledger, recipient, 100);
        let mut closed = replica(1_000, vec![paid_claim(0x10, 1, 300)], true);
        closed.paid_out = Amount::from_bits(300);
        apply(&mut ledger, 1, closed.clone(), Vec::new(), 0);
        let open = replica(
            1_000,
            vec![paid_claim(0x10, 1, 300), paid_claim(0x20, 2, 450)],
            false,
        );
        let _ = ledger.apply_offline_allowance(
            Hash32::from_bytes([2; 32]),
            open,
            Some((
                stranger,
                pk(),
                AccountState::new(Amount::from_bits(450), Amount::from_bits(1)),
            )),
            vec![
                (owner, Amount::from_bits(9_000)),
                (recipient, Amount::from_bits(9_000)),
            ],
            Amount::from_bits(15),
            false,
        );
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            closed
        );
        assert!(ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])].closed);
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])].locked(),
            Amount::ZERO
        );
        assert_eq!(balance(&ledger, owner), Amount::from_bits(400));
        assert_eq!(balance(&ledger, recipient), Amount::from_bits(100));
        assert!(!ledger.accounts.contains_key(&stranger));
        assert!(ledger.total_burned.is_zero());
        assert_eq!(ledger.circulating_supply, Amount::from_bits(10_000));
    }

    #[test]
    fn reconcile_applied_allowance_does_not_replay_a_stale_subset() {
        let recipient = Address::from_bytes([0x10; 32]);
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10_000);
        fund(&mut ledger, recipient, 500);
        let full = replica(
            1_000,
            vec![paid_claim(0x10, 1, 300), paid_claim(0x20, 2, 450)],
            false,
        );
        apply(
            &mut ledger,
            1,
            full.clone(),
            vec![(recipient, Amount::from_bits(800))],
            4,
        );
        let stale = replica(1_000, vec![paid_claim(0x10, 1, 300)], false);
        apply(
            &mut ledger,
            2,
            stale,
            vec![(recipient, Amount::from_bits(50))],
            9,
        );
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            full
        );
        assert_eq!(balance(&ledger, recipient), Amount::from_bits(800));
        assert_eq!(ledger.total_burned, Amount::from_bits(4));
        assert_eq!(ledger.circulating_supply, Amount::from_bits(9_996));
    }

    #[test]
    fn reconcile_applied_allowance_applies_a_later_superset() {
        let owner = Address::from_bytes([0x01; 32]);
        let recipient = Address::from_bytes([0x10; 32]);
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10_000);
        fund(&mut ledger, owner, 1_000);
        fund(&mut ledger, recipient, 100);
        apply(
            &mut ledger,
            1,
            replica(1_000, vec![paid_claim(0x10, 1, 300)], false),
            vec![(recipient, Amount::from_bits(400))],
            2,
        );
        let later = replica(
            1_000,
            vec![paid_claim(0x10, 1, 300), paid_claim(0x20, 2, 100)],
            false,
        );
        apply(
            &mut ledger,
            2,
            later.clone(),
            vec![(recipient, Amount::from_bits(500))],
            3,
        );
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            later
        );
        assert_eq!(balance(&ledger, recipient), Amount::from_bits(500));
        assert_eq!(ledger.total_burned, Amount::from_bits(5));

        // Downgrading `paid_out` on an equal claim set is refused (no rollback).
        let mut downgraded = later.clone();
        downgraded.paid_out = Amount::from_bits(350);
        apply(
            &mut ledger,
            30,
            downgraded,
            vec![(owner, Amount::from_bits(9_999))],
            1,
        );
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            later
        );
        assert_eq!(balance(&ledger, owner), Amount::from_bits(1_000));
        assert_eq!(ledger.total_burned, Amount::from_bits(5));

        // A monotonic update on the same claim set still replaces and posts its accounts.
        let mut equal = later.clone();
        equal.paid_out = Amount::from_bits(400);
        apply(
            &mut ledger,
            3,
            equal.clone(),
            vec![(owner, Amount::from_bits(1_250))],
            1,
        );
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            equal
        );
        assert_eq!(balance(&ledger, owner), Amount::from_bits(1_250));
        assert_eq!(ledger.total_burned, Amount::from_bits(6));

        // A close carries every stored claim, so it replaces the open allowance and pays.
        let mut closed = equal.clone();
        closed.closed = true;
        closed.paid_out = Amount::from_bits(400);
        apply(
            &mut ledger,
            4,
            closed.clone(),
            vec![(owner, Amount::from_bits(1_800))],
            8,
        );
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            closed
        );
        assert!(closed.closed);
        assert_eq!(balance(&ledger, owner), Amount::from_bits(1_800));
        assert_eq!(ledger.total_burned, Amount::from_bits(14));
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])].locked(),
            Amount::ZERO
        );
    }

    #[test]
    fn reconcile_applied_allowance_skips_a_finalized_tx_that_moves_money() {
        let owner = Address::from_bytes([0x01; 32]);
        let recipient = Address::from_bytes([0x10; 32]);
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10_000);
        fund(&mut ledger, owner, 700);
        fund(&mut ledger, recipient, 100);
        let original = replica(1_000, vec![paid_claim(0x10, 1, 300)], false);
        apply(
            &mut ledger,
            1,
            original.clone(),
            vec![(recipient, Amount::from_bits(400))],
            5,
        );
        let tx = Hash32::from_bytes([1; 32]);
        assert!(ledger.is_tx_finalized(&tx));

        let mut replay = replica(
            1_000,
            vec![paid_claim(0x10, 1, 300), paid_claim(0x20, 2, 450)],
            false,
        );
        replay.closed = false;
        let _ = ledger.apply_offline_allowance(
            tx,
            replay,
            Some((
                Address::from_bytes([0x44; 32]),
                pk(),
                AccountState::new(Amount::from_bits(450), Amount::from_bits(1)),
            )),
            vec![
                (recipient, Amount::from_bits(9_999)),
                (owner, Amount::from_bits(9_999)),
            ],
            Amount::from_bits(20),
            false,
        );
        assert_eq!(
            ledger.offline_allowances[&Hash32::from_bytes([0x77; 32])],
            original
        );
        assert_eq!(balance(&ledger, recipient), Amount::from_bits(400));
        assert_eq!(balance(&ledger, owner), Amount::from_bits(700));
        assert!(
            !ledger
                .accounts
                .contains_key(&Address::from_bytes([0x44; 32]))
        );
        assert_eq!(ledger.total_burned, Amount::from_bits(5));
        assert_eq!(ledger.circulating_supply, Amount::from_bits(9_995));

        // A new allowance id on a transaction that was already finalized does not mint.
        let mut other = replica(1_000, vec![paid_claim(0x30, 1, 10)], false);
        other.allowance_id = Hash32::from_bytes([0x88; 32]);
        ledger.record_finalized_tx(Hash32::from_bytes([9; 32]));
        let _ = ledger.apply_offline_allowance(
            Hash32::from_bytes([9; 32]),
            other,
            None,
            vec![(owner, Amount::from_bits(50_000))],
            Amount::from_bits(12),
            false,
        );
        assert!(
            !ledger
                .offline_allowances
                .contains_key(&Hash32::from_bytes([0x88; 32]))
        );
        assert_eq!(balance(&ledger, owner), Amount::from_bits(700));
        assert_eq!(ledger.total_burned, Amount::from_bits(5));
    }

    #[test]
    fn reconcile_applied_allowance_restores_a_zero_value_later_body() {
        // A snapshot and a leaf update reuse a transaction finalized for another reason.
        // They carry no credit, so the allowance body is still stored.
        let mut ledger = LedgerState::new();
        ledger.circulating_supply = Amount::from_bits(10_000);
        let anchor = Hash32::from_bytes([0xab; 32]);
        ledger.record_finalized_tx(anchor);
        let open = replica(1_000, Vec::new(), false);
        let _ = ledger.apply_offline_allowance(
            anchor,
            open.clone(),
            None,
            Vec::new(),
            Amount::ZERO,
            true,
        );
        assert_eq!(ledger.offline_allowances[&open.allowance_id], open);
        assert!(ledger.total_burned.is_zero());
        assert_eq!(ledger.locked_contracts_total_bits, 1_000);

        let claimed = replica(1_000, vec![paid_claim(0x10, 1, 300)], false);
        let _ = ledger.apply_offline_allowance(
            anchor,
            claimed.clone(),
            None,
            Vec::new(),
            Amount::ZERO,
            true,
        );
        assert_eq!(ledger.offline_allowances[&open.allowance_id], claimed);
        assert_eq!(ledger.locked_contracts_total_bits, 700);
        assert!(ledger.total_burned.is_zero());
        assert_eq!(ledger.circulating_supply, Amount::from_bits(10_000));

        // The same body again does not rewind or burn.
        let mut tweaked = claimed.clone();
        tweaked.paid_out = Amount::ZERO;
        let _ =
            ledger.apply_offline_allowance(anchor, tweaked, None, Vec::new(), Amount::ZERO, true);
        assert_eq!(ledger.offline_allowances[&open.allowance_id], claimed);
        assert_eq!(ledger.locked_contracts_total_bits, 700);
    }
}
