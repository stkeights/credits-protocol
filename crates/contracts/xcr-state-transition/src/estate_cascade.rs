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

//! Pure deterministic heirs' claim-window and cascading estate escrow rules
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #19).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Estate claim-window payouts, proof-of-life claim detection, and
//!   pro-rata unclaimed-share redistribution at seal close mutate ledger balances identically on
//!   every node; any unilateral edit forks Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::ProtocolRules;
use xcr_contracts::held_payments::held_payment_claim_digest;
pub use xcr_contracts::inheritance::heir_escrow_claim_id;
use xcr_crypto::domain_hash;
use xcr_primitives::{
    Address, Amount, ChainDomain, EpochId, Hash32, KEM_ALG_ML_KEM_768, KEM_ALG_ML_KEM_1024,
    LEGACY_KEM_CT_BYTES, LEGACY_KEM_CT_ML_KEM_1024_BYTES, LegacyAllocation, LegacySplitPolicy,
    VaultState,
};
use xcr_state::{
    CascadingEstateEscrow, LedgerState, StoredDeed, StoredHeldPayment, StoredLegacyState, WalRecord,
};

use crate::MAX_SWEEP_ITEMS_PER_SEAL;

use crate::fast_pay::stealth_claim_nullifier_v1;
use crate::legacy_distribution::{
    distribute_to_legacy_allocations_records_in, held_share_record, pay_stealth_share_record,
};

/// Domain-separation tag for topping up an existing unclaimed heir escrow wave.
pub const LEGACY_HEIR_ESCROW_TOPUP_DOMAIN: &str = "XCR.LEGACY.HEIR_ESCROW_TOPUP.V1";
/// Domain-separation tag for the cascade redistribution anchor when an estate window closes.
pub const LEGACY_CASCADE_DOMAIN: &str = "XCR.LEGACY.CASCADE.V1";
/// Domain-separation tag for taking back an unclaimed heir's share at window close.
pub const LEGACY_CASCADE_TAKE_BACK_DOMAIN: &str = "XCR.LEGACY.CASCADE_TAKE_BACK.V1";
/// Domain-separation tag for the stealth take-back nullifier at window close.
pub const LEGACY_CASCADE_TAKE_BACK_NULL_DOMAIN: &str = "XCR.LEGACY.CASCADE_TAKE_BACK_NULL.V1";

/// Announcement payload `(ephemeral_pub, view_tag, kem_ciphertext)` emitted for a stealth payout.
pub type StealthAnnouncement = ([u8; 32], u8, Vec<u8>);

/// Pure deterministic output of estate payout, window close, or epoch legacy advancement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EstateCascadeOutput {
    /// Ordered WAL records to append to the ledger.
    pub records: Vec<WalRecord>,
    /// New stealth announcements to publish / persist alongside the WAL records.
    pub new_announcements: Vec<(Address, StealthAnnouncement)>,
    /// Stealth one-time addresses whose outputs were emptied by cascade take-back and whose
    /// announcements should be removed from local announcement indices.
    pub removed_announcements: Vec<Address>,
}

/// Computes the deterministic `tx_id` for topping up heir `idx`'s held escrow payment.
#[inline]
pub fn heir_escrow_topup_tx_id(tx_anchor: &Hash32, idx: usize) -> Hash32 {
    domain_hash(
        LEGACY_HEIR_ESCROW_TOPUP_DOMAIN,
        &[tx_anchor.as_bytes(), &(idx as u32).to_le_bytes()],
    )
}

/// Computes the deterministic redistribution anchor when `owner`'s claim window closes.
#[inline]
pub fn cascade_anchor(owner: &Address) -> Hash32 {
    domain_hash(LEGACY_CASCADE_DOMAIN, &[owner.as_bytes()])
}

/// Computes the deterministic `tx_id` for taking back heir `idx`'s unclaimed share of `owner`'s
/// estate.
#[inline]
pub fn cascade_take_back_tx_id(owner: &Address, idx: usize) -> Hash32 {
    domain_hash(
        LEGACY_CASCADE_TAKE_BACK_DOMAIN,
        &[owner.as_bytes(), &(idx as u32).to_le_bytes()],
    )
}

/// Computes the deterministic nullifier for taking back heir `idx`'s unclaimed stealth share of
/// `owner`'s estate.
#[inline]
pub fn cascade_take_back_nullifier(owner: &Address, idx: usize) -> Hash32 {
    domain_hash(
        LEGACY_CASCADE_TAKE_BACK_NULL_DOMAIN,
        &[owner.as_bytes(), &(idx as u32).to_le_bytes()],
    )
}

/// Returns `true` when `len` is a valid ML-KEM stealth ciphertext length
/// (`ML-KEM-768` = `1,088 B` or `ML-KEM-1024` = `1,568 B`, `08 HIGH-03`).
#[inline]
pub const fn is_valid_kem_ct_len(len: usize) -> bool {
    len == LEGACY_KEM_CT_BYTES || len == LEGACY_KEM_CT_ML_KEM_1024_BYTES
}

/// Returns `true` when `alloc` carries a full ML-KEM-768 (`1,088 B`) or ML-KEM-1024 (`1,568 B`)
/// stealth ciphertext and therefore pays into a one-time stealth output (`08 HIGH-03`).
#[inline]
pub fn is_stealth_allocation(alloc: &LegacyAllocation) -> bool {
    match alloc.kem_alg {
        KEM_ALG_ML_KEM_768 => alloc.kem_ciphertext.len() == LEGACY_KEM_CT_BYTES,
        KEM_ALG_ML_KEM_1024 => alloc.kem_ciphertext.len() == LEGACY_KEM_CT_ML_KEM_1024_BYTES,
        _ => is_valid_kem_ct_len(alloc.kem_ciphertext.len()),
    }
}

/// Zero-clone lightweight overlay over [`LedgerState`] tracking only the entries touched during
/// estate payouts, claim-window closes, legacy finalizations, and shielded legacy sweeps
/// (`O(touched)` instead of `O(|State|)`).
pub(crate) struct EstateOverlay<'a> {
    pub(crate) base: &'a LedgerState,
    accounts: BTreeMap<Address, Amount>,
    vaults: BTreeMap<Address, VaultState>,
    stealth_utxos: BTreeMap<Address, Option<Amount>>,
    held_payments: BTreeMap<Hash32, Option<StoredHeldPayment>>,
    spent_nullifiers: BTreeSet<Hash32>,
    estate_escrows: BTreeMap<Address, CascadingEstateEscrow>,
    legacy_states: BTreeMap<Address, StoredLegacyState>,
    asset_balances: BTreeMap<(Address, Hash32), u64>,
    deeds: BTreeMap<Hash32, StoredDeed>,
    pq_pool_balance: Option<Amount>,
}

impl<'a> EstateOverlay<'a> {
    #[inline]
    pub(crate) fn new(base: &'a LedgerState) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            vaults: BTreeMap::new(),
            stealth_utxos: BTreeMap::new(),
            held_payments: BTreeMap::new(),
            spent_nullifiers: BTreeSet::new(),
            estate_escrows: BTreeMap::new(),
            legacy_states: BTreeMap::new(),
            asset_balances: BTreeMap::new(),
            deeds: BTreeMap::new(),
            pq_pool_balance: None,
        }
    }

    #[inline]
    pub(crate) fn account_exists(&self, addr: &Address) -> bool {
        self.accounts.contains_key(addr) || self.base.accounts.contains_key(addr)
    }

    #[inline]
    pub(crate) fn account_balance(&self, addr: &Address) -> Option<Amount> {
        self.accounts
            .get(addr)
            .copied()
            .or_else(|| self.base.accounts.get(addr).map(|p| p.state.balance))
    }

    #[inline]
    pub(crate) fn vault(&self, owner: &Address) -> Option<&VaultState> {
        self.vaults
            .get(owner)
            .or_else(|| self.base.vaults.get(owner))
    }

    #[inline]
    pub(crate) fn stealth_utxo(&self, addr: &Address) -> Amount {
        match self.stealth_utxos.get(addr) {
            Some(Some(amt)) => *amt,
            Some(None) => Amount::ZERO,
            None => self
                .base
                .stealth_utxos
                .get(addr)
                .copied()
                .unwrap_or(Amount::ZERO),
        }
    }

    #[inline]
    pub(crate) fn open_held_payment(&self, id: &Hash32) -> Option<&StoredHeldPayment> {
        match self.held_payments.get(id) {
            Some(Some(hp)) if !hp.closed => Some(hp),
            Some(_) => None,
            None => self.base.held_payments.get(id).filter(|h| !h.closed),
        }
    }

    #[inline]
    pub(crate) fn has_nullifier(&self, nf: &Hash32) -> bool {
        self.spent_nullifiers.contains(nf) || self.base.spent_nullifiers.contains(nf)
    }

    #[inline]
    pub(crate) fn estate_escrow(&self, owner: &Address) -> Option<&CascadingEstateEscrow> {
        self.estate_escrows
            .get(owner)
            .or_else(|| self.base.estate_escrows.get(owner))
    }

    #[inline]
    pub(crate) fn legacy_state(&self, owner: &Address) -> Option<&StoredLegacyState> {
        self.legacy_states
            .get(owner)
            .or_else(|| self.base.legacy_states.get(owner))
    }

    #[inline]
    pub(crate) fn asset_balance(&self, owner: &Address, asset_id: &Hash32) -> u64 {
        self.asset_balances
            .get(&(*owner, *asset_id))
            .copied()
            .or_else(|| self.base.asset_balances.get(&(*owner, *asset_id)).copied())
            .unwrap_or(0)
    }

    /// Returns all non-zero `(asset_id, units)` held by `owner` in ascending `asset_id` order
    /// using an `O(log |asset_balances| + k)` range query rather than scanning the full map.
    pub(crate) fn owned_assets(&self, owner: &Address) -> Vec<(Hash32, u64)> {
        let start = (*owner, Hash32::ZERO);
        let end = (*owner, Hash32([0xFF; 32]));
        let mut owned: BTreeMap<Hash32, u64> = BTreeMap::new();
        for (&(_, asset_id), &units) in self.base.asset_balances.range(start..=end) {
            if units > 0 {
                owned.insert(asset_id, units);
            }
        }
        for (&(_, asset_id), &units) in self.asset_balances.range(start..=end) {
            if units == 0 {
                owned.remove(&asset_id);
            } else {
                owned.insert(asset_id, units);
            }
        }
        owned.into_iter().collect()
    }

    /// Returns all deeds currently owned by `owner` in ascending `deed_id` order (`O(log N + k)`).
    pub(crate) fn owned_deeds(&self, owner: &Address) -> Vec<StoredDeed> {
        let mut owned: BTreeMap<Hash32, StoredDeed> = BTreeMap::new();
        for deed_id in self.base.deeds_owned_by(owner) {
            if let Some(base_deed) = self.base.deeds.get(&deed_id) {
                let current = self.deeds.get(&deed_id).unwrap_or(base_deed);
                if current.owner == *owner {
                    owned.insert(deed_id, current.clone());
                }
            }
        }
        for (&deed_id, deed) in &self.deeds {
            if deed.owner == *owner {
                owned.insert(deed_id, deed.clone());
            } else {
                owned.remove(&deed_id);
            }
        }
        owned.into_values().collect()
    }

    /// Returns up to `MAX_SWEEP_ITEMS_PER_SEAL` estate escrow owners whose claim window is due
    /// at `epoch`, in ascending `Address` order, using the `O(log N + k_due)`
    /// [`LedgerState::due_estate_escrows_capped`] index (`S2-3.6`).
    pub(crate) fn due_estate_windows(&self, epoch: u64) -> Vec<Address> {
        let mut due: BTreeSet<Address> = BTreeSet::new();
        let cap = MAX_SWEEP_ITEMS_PER_SEAL.saturating_add(self.estate_escrows.len());
        for (owner, escrow) in self.base.due_estate_escrows_capped(epoch, cap) {
            let current = self.estate_escrows.get(&owner).unwrap_or(escrow);
            if current.is_due(epoch) {
                due.insert(owner);
            }
        }
        for (&owner, escrow) in &self.estate_escrows {
            if escrow.is_due(epoch) {
                due.insert(owner);
            }
        }
        due.into_iter().collect()
    }

    /// Whether `owner` holds XCR in its Account or Safety Vault (including queued withdrawals).
    pub(crate) fn holds_xcr(&self, owner: &Address) -> bool {
        self.account_balance(owner).is_some_and(|b| !b.is_zero())
            || self.vault(owner).is_some_and(|v| {
                !v.balance.is_zero() || v.pending.iter().any(|w| !w.amount.is_zero())
            })
    }

    /// Returns legacy policy owners due for finalization or late-inflow sweep at `next_epoch`,
    /// using the `O(log N + k_due)` [`LedgerState::legacies_ready_to_finalize_capped`] and
    /// [`LedgerState::finalized_legacy_with_xcr`] indices, in ascending `Address` order
    /// (`S2-3.6`, `DA-P4-HIGH-04`).
    pub(crate) fn due_estates(&self, next_epoch: EpochId) -> Vec<Address> {
        let mut due: BTreeSet<Address> = BTreeSet::new();
        let cap = MAX_SWEEP_ITEMS_PER_SEAL.saturating_add(self.legacy_states.len());
        for (owner, st) in self
            .base
            .legacies_ready_to_finalize_capped(next_epoch.0, cap)
        {
            let current = self.legacy_states.get(&owner).unwrap_or(st);
            if current.can_finalize(next_epoch.0) {
                due.insert(owner);
            }
        }
        let finalized_candidates = if self.base.finalized_legacy_indices_in_sync() {
            &self.base.finalized_legacy_with_xcr
        } else {
            &self.base.finalized_legacy_owners
        };
        for &owner in finalized_candidates {
            if due.len() >= cap {
                break;
            }
            if let Some(current) = self.legacy_state(&owner)
                && current.is_finalized()
                && current.policy.is_some()
                && self.holds_xcr(&owner)
            {
                due.insert(owner);
            }
        }
        for (&owner, st) in &self.legacy_states {
            if st.can_finalize(next_epoch.0)
                || (st.is_finalized() && st.policy.is_some() && self.holds_xcr(&owner))
            {
                due.insert(owner);
            }
        }
        // Any finalized estate whose balance was newly credited inside this overlay also qualifies.
        for &owner in self.accounts.keys().chain(self.vaults.keys()) {
            if let Some(current) = self.legacy_state(&owner)
                && current.is_finalized()
                && current.policy.is_some()
                && self.holds_xcr(&owner)
            {
                due.insert(owner);
            }
        }
        due.into_iter().collect()
    }

    fn add_stealth_utxo(&mut self, addr: Address, delta: Amount) {
        if delta.is_zero() {
            return;
        }
        let cur = self.stealth_utxo(&addr);
        if let Some(next) = cur.checked_add(delta) {
            self.stealth_utxos.insert(addr, Some(next));
        }
    }

    fn apply_account_updates(&mut self, updates: &[(Address, Amount)]) {
        for &(addr, new_bal) in updates {
            if self.account_exists(&addr) {
                self.accounts.insert(addr, new_bal);
            }
        }
    }

    /// Applies the state-relevant effects of `record` into this overlay, matching
    /// [`LedgerState::apply_in_memory`] without cloning `base`.
    pub(crate) fn apply_record(&mut self, record: &WalRecord) {
        match record {
            WalRecord::UpsertAccount { address, state, .. } => {
                self.accounts.insert(*address, state.balance);
            }
            WalRecord::RecordFastFinality {
                sender,
                new_balance,
                recipient_stealth,
                stealth_amount,
                nullifier,
                ..
            } => {
                if self.account_exists(sender) {
                    self.accounts.insert(*sender, *new_balance);
                }
                if !stealth_amount.is_zero() {
                    self.add_stealth_utxo(*recipient_stealth, *stealth_amount);
                }
                if let Some(n) = nullifier {
                    self.spent_nullifiers.insert(*n);
                }
            }
            WalRecord::KeepStealthRemainder {
                one_time_address,
                amount,
            } => {
                self.add_stealth_utxo(*one_time_address, *amount);
            }
            WalRecord::ClaimStealthUtxo {
                one_time_address,
                claimant_account,
                new_account_balance,
                claim_nullifier,
                ..
            } => {
                self.stealth_utxos.insert(*one_time_address, None);
                if self.account_exists(claimant_account) {
                    self.accounts
                        .insert(*claimant_account, *new_account_balance);
                }
                self.spent_nullifiers.insert(*claim_nullifier);
            }
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id,
                account_updates,
                ..
            } => {
                self.apply_account_updates(account_updates);
                self.spent_nullifiers.insert(*tx_id);
            }
            WalRecord::UpsertHeldFundsOrBurn {
                tx_id,
                held_payment,
                auto_onboard_account,
                asset_updates,
                account_updates,
                ..
            } => {
                if let Some((addr, _, st)) = auto_onboard_account {
                    self.accounts.insert(*addr, st.balance);
                }
                if let Some(hp) = held_payment {
                    if hp.closed {
                        self.held_payments.insert(hp.claim_id, None);
                    } else {
                        self.held_payments.insert(hp.claim_id, Some(hp.clone()));
                    }
                }
                for &(owner, aid, new_units) in asset_updates {
                    self.asset_balances.insert((owner, aid), new_units);
                }
                self.apply_account_updates(account_updates);
                self.spent_nullifiers.insert(*tx_id);
            }
            WalRecord::UpsertEstateEscrow { owner, escrow } => {
                self.estate_escrows.insert(*owner, escrow.clone());
            }
            WalRecord::UpsertLegacyState { owner, state } => {
                self.legacy_states.insert(*owner, state.clone());
            }
            WalRecord::UpsertVaultState {
                tx_id,
                owner,
                vault,
                account_updates,
                ..
            } => {
                self.vaults.insert(*owner, vault.clone());
                self.apply_account_updates(account_updates);
                if let Some(id) = tx_id {
                    self.spent_nullifiers.insert(*id);
                }
            }
            WalRecord::UpsertToken {
                tx_id,
                balance_updates,
                account_updates,
                ..
            } => {
                for &(owner, aid, new_units) in balance_updates {
                    self.asset_balances.insert((owner, aid), new_units);
                }
                self.apply_account_updates(account_updates);
                self.spent_nullifiers.insert(*tx_id);
            }
            WalRecord::UpsertDeedOrEndorsement {
                tx_id,
                deed,
                account_updates,
                ..
            } => {
                if let Some(d) = deed {
                    self.deeds.insert(d.deed_id, d.clone());
                }
                self.apply_account_updates(account_updates);
                self.spent_nullifiers.insert(*tx_id);
            }
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers,
                new_pool_balance,
                account_updates,
                fee_burned,
                ..
            } => {
                if self.has_nullifier(tx_id) {
                    return;
                }
                let mut after: BTreeMap<Address, Amount> = BTreeMap::new();
                for &(addr, bal) in account_updates {
                    if self.account_exists(&addr) {
                        after.insert(addr, bal);
                    }
                }
                let mut accounts_before = 0u128;
                for addr in after.keys() {
                    let bal = self.account_balance(addr).map_or(0, Amount::bits);
                    let Some(sum) = accounts_before.checked_add(bal) else {
                        return;
                    };
                    accounts_before = sum;
                }
                let mut accounts_after = 0u128;
                for bal in after.values() {
                    let Some(sum) = accounts_after.checked_add(bal.bits()) else {
                        return;
                    };
                    accounts_after = sum;
                }
                let cur_pool = self.pq_pool_balance.unwrap_or(self.base.pq_pool_balance);
                let Some(before_bits) = cur_pool.bits().checked_add(accounts_before) else {
                    return;
                };
                let Some(after_bits) = new_pool_balance
                    .bits()
                    .checked_add(accounts_after)
                    .and_then(|v| v.checked_add(fee_burned.bits()))
                else {
                    return;
                };
                if after_bits > before_bits {
                    return;
                }
                self.pq_pool_balance = Some(*new_pool_balance);
                for &nf in nullifiers {
                    self.spent_nullifiers.insert(nf);
                }
                self.apply_account_updates(account_updates);
                self.spent_nullifiers.insert(*tx_id);
            }
            WalRecord::RecordSpentNullifiers { nullifiers } => {
                for &nf in nullifiers {
                    self.spent_nullifiers.insert(nf);
                }
            }
            WalRecord::PublishKeyBundle { .. }
            | WalRecord::OpenSeal { .. }
            | WalRecord::RecordSealCompute { .. }
            | WalRecord::RestoreReleaseHandover { .. }
            | WalRecord::SetPqPoolFastState { .. }
            | WalRecord::SetSignalTally { .. }
            | WalRecord::SetHolderTally { .. }
            | WalRecord::SetTrailingFeeEms { .. }
            | WalRecord::RecordEpochSettlement { .. }
            | WalRecord::UpsertVault { .. }
            | WalRecord::UpsertHtlc { .. }
            | WalRecord::UpsertPayChan { .. }
            | WalRecord::SettleCheck { .. }
            | WalRecord::UpsertScriptVault { .. }
            | WalRecord::UpsertSessionState { .. }
            | WalRecord::UpsertGroupPledge { .. }
            | WalRecord::UpsertOrderBook { .. }
            | WalRecord::UpsertHandle { .. }
            | WalRecord::ReleaseHandle { .. }
            | WalRecord::UpsertLaneOrBundle { .. }
            | WalRecord::UpsertGovOrShield { .. }
            | WalRecord::UpsertLiquidityPool { .. }
            | WalRecord::UpsertRestrictedKey { .. }
            | WalRecord::UpsertTradeKey { .. }
            | WalRecord::UpsertOfflineAllowance { .. }
            | WalRecord::UpsertGuardianKey { .. }
            | WalRecord::UpsertLimitedKeyLimits { .. }
            | WalRecord::LimitedKeySpendNote(_)
            | WalRecord::UpsertCancellableSend { .. }
            | WalRecord::UpsertCopilot { .. }
            | WalRecord::UpsertMilestonePledge { .. }
            | WalRecord::SetKeyRecord { .. }
            | WalRecord::Archive(_)
            | WalRecord::UpsertRecurringMandate { .. }
            | WalRecord::SetWorkRate { .. }
            | WalRecord::SetForwardingPhi { .. }
            | WalRecord::SnapshotPqPool { .. }
            | WalRecord::RecordPayoutRoot { .. }
            | WalRecord::RecordArchivedBatchRoot { .. }
            | WalRecord::RecordExtensionEntry { .. }
            | WalRecord::RecordHolderTallyRoot { .. }
            | WalRecord::UpsertSwapOffer { .. }
            | WalRecord::RemoveSwapOffer { .. }
            | WalRecord::SetExtensionLocked { .. }
            | WalRecord::SetPqPoolMeta { .. }
            | WalRecord::UpsertLiquidityPoolV2 { .. }
            | WalRecord::SetStateBondLock { .. }
            | WalRecord::SetCompactedLegacies { .. }
            | WalRecord::SetEpochDifficulty { .. }
            | WalRecord::SetLaneFeeMarket { .. }
            | WalRecord::RestoreFinalizedTxOrder { .. }
            | WalRecord::RecordPqPoolEraNullifiers { .. }
            | WalRecord::SetDustSweptDripped { .. }
            | WalRecord::SetPqPoolSunset { .. }
            | WalRecord::SetPqPoolBackupFrontier384 { .. }
            | WalRecord::SetRevivedAccountNonces { .. }
            | WalRecord::ArchiveRootOnly { .. }
            | WalRecord::ReviveRootOnly { .. }
            | WalRecord::SetStateBondLockWithOwner { .. }
            | WalRecord::UpsertAgentQuotaPolicy { .. }
            | WalRecord::RecordAgentQuotaSpend { .. }
            | WalRecord::SetHolderProposalSnapshot { .. }
            | WalRecord::SetCrossShardLocked { .. }
            | WalRecord::RecordHolderSignal { .. }
            | WalRecord::SetPqPoolLiveRoot { .. }
            | WalRecord::CompactSettledLegacy { .. }
            | WalRecord::PruneFreeTransfersBeforeDay { .. }
            | WalRecord::CompactRetiredEra { .. }
            | WalRecord::SetPqPoolCleanFrontier { .. }
            | WalRecord::AppendPqPoolFastFrozen { .. } => {}
        }
    }
}

/// Whether heir `idx` of `owner`'s plan has claimed what the estate paid them, reading through
/// `overlay`.
pub(crate) fn heir_has_claimed_in(
    chain: &ChainDomain,
    overlay: &EstateOverlay<'_>,
    owner: &Address,
    idx: usize,
    alloc: &LegacyAllocation,
) -> bool {
    let proof = if is_stealth_allocation(alloc) {
        stealth_claim_nullifier_v1(&alloc.destination)
    } else {
        held_payment_claim_digest(
            chain,
            &heir_escrow_claim_id(owner, idx, 0),
            &alloc.destination,
        )
    };
    overlay.has_nullifier(&proof)
}

/// Whether heir `idx` of `owner`'s plan has claimed what the estate paid them.
pub fn heir_has_claimed(
    chain: &ChainDomain,
    state: &LedgerState,
    owner: &Address,
    idx: usize,
    alloc: &LegacyAllocation,
) -> bool {
    let overlay = EstateOverlay::new(state);
    heir_has_claimed_in(chain, &overlay, owner, idx, alloc)
}

/// Builds the [`WalRecord::UpsertEstateEscrow`] against `overlay` if `rules.heir_claim_window_epochs > 0`
/// and no escrow exists yet.
pub(crate) fn open_estate_escrow_record_in(
    rules: &ProtocolRules,
    overlay: &EstateOverlay<'_>,
    owner: &Address,
    policy: &LegacySplitPolicy,
    epoch: EpochId,
) -> Option<WalRecord> {
    if rules.heir_claim_window_epochs == 0 || overlay.estate_escrow(owner).is_some() {
        return None;
    }
    let shares = policy.allocations.iter().map(|a| a.share_bps).collect();
    let escrow = CascadingEstateEscrow::new(epoch.0, rules.heir_claim_window_epochs, shares)?;
    Some(WalRecord::UpsertEstateEscrow {
        owner: *owner,
        escrow,
    })
}

/// Builds the [`WalRecord::UpsertEstateEscrow`] that opens the heirs' claim window of `owner`'s
/// estate at `epoch`, if `rules.heir_claim_window_epochs > 0` and no escrow exists yet.
pub fn open_estate_escrow_record(
    rules: &ProtocolRules,
    state: &LedgerState,
    owner: &Address,
    policy: &LegacySplitPolicy,
    epoch: EpochId,
) -> Option<WalRecord> {
    let overlay = EstateOverlay::new(state);
    open_estate_escrow_record_in(rules, &overlay, owner, policy, epoch)
}

/// Zero-clone internal core of [`pay_estate_records`] operating directly on `overlay` and applying
/// every emitted record into `overlay`.
pub(crate) fn pay_estate_records_in(
    tx_anchor: Hash32,
    owner: Address,
    policy: &LegacySplitPolicy,
    amount: Amount,
    overlay: &mut EstateOverlay<'_>,
) -> EstateCascadeOutput {
    let Some(mut escrow) = overlay.estate_escrow(&owner).cloned() else {
        let Some(splits) = policy.split_amount(amount) else {
            return EstateCascadeOutput::default();
        };
        let out = distribute_to_legacy_allocations_records_in(
            tx_anchor,
            owner,
            &policy.allocations,
            splits,
            overlay,
        );
        for rec in &out.records {
            overlay.apply_record(rec);
        }
        return out;
    };
    let survivors = if escrow.cascaded {
        escrow.survivor_split(amount)
    } else {
        None
    };
    let shares: Vec<Amount> = match survivors {
        Some(shares) => shares,
        None => match policy.split_amount(amount) {
            Some(splits) => splits.into_iter().map(|(_, a)| a).collect(),
            None => return EstateCascadeOutput::default(),
        },
    };
    let before = escrow.clone();
    let mut out = EstateCascadeOutput::default();

    for (idx, (alloc, share)) in policy.allocations.iter().zip(shares).enumerate() {
        if share.is_zero() {
            continue;
        }
        if is_stealth_allocation(alloc) {
            let (rec, ann) = pay_stealth_share_record(tx_anchor, idx, alloc, share);
            overlay.apply_record(&rec);
            out.records.push(rec);
            out.new_announcements.push(ann);
            escrow.record_stealth_payment(idx, share.bits());
            continue;
        }
        // First wave the heir has not claimed: top up if waiting, else open.
        let mut wave = 0u32;
        let record = loop {
            let id = heir_escrow_claim_id(&owner, idx, wave);
            if let Some(mut held) = overlay.open_held_payment(&id).cloned() {
                held.amount = held.amount.saturating_add(share);
                break held_share_record(heir_escrow_topup_tx_id(&tx_anchor, idx), held);
            }
            if !overlay.has_nullifier(&id) {
                break held_share_record(
                    id,
                    StoredHeldPayment {
                        claim_id: id,
                        sender: owner,
                        recipient: alloc.destination,
                        amount: share,
                        expiry_unix: u64::MAX,
                        closed: false,
                    },
                );
            }
            wave += 1;
        };
        overlay.apply_record(&record);
        out.records.push(record);
    }

    if escrow != before {
        let rec = WalRecord::UpsertEstateEscrow { owner, escrow };
        overlay.apply_record(&rec);
        out.records.push(rec);
    }
    out
}

/// Builds the exact deterministic [`WalRecord`]s and stealth announcements to pay `amount` of
/// `owner`'s estate to the heirs of `policy`.
///
/// An estate without a claim window pays directly via
/// [`crate::legacy_distribution::distribute_to_legacy_allocations_records`].
/// One with a window pays each heir's share into their stealth output or wave-indexed held escrow
/// while open, and after closing pays only surviving heirs pro rata (or all heirs if nobody
/// claimed).
pub fn pay_estate_records(
    tx_anchor: Hash32,
    owner: Address,
    policy: &LegacySplitPolicy,
    amount: Amount,
    state: &LedgerState,
) -> EstateCascadeOutput {
    let mut overlay = EstateOverlay::new(state);
    pay_estate_records_in(tx_anchor, owner, policy, amount, &mut overlay)
}

/// Zero-clone internal core of [`close_due_estate_windows_records`] operating directly on
/// `overlay` and applying every emitted record into `overlay`.
pub(crate) fn close_due_estate_windows_records_in(
    chain: &ChainDomain,
    overlay: &mut EstateOverlay<'_>,
    epoch: EpochId,
) -> EstateCascadeOutput {
    let mut out = EstateCascadeOutput::default();
    let due = overlay.due_estate_windows(epoch.0);

    for owner in due.into_iter().take(MAX_SWEEP_ITEMS_PER_SEAL) {
        let Some(mut escrow) = overlay.estate_escrow(&owner).cloned() else {
            continue;
        };
        let Some(policy) = overlay
            .legacy_state(&owner)
            .and_then(|st| st.policy.clone())
            .filter(|p| p.allocations.len() == escrow.shares_bps.len())
        else {
            let nobody = vec![false; escrow.shares_bps.len()];
            escrow.close_window(epoch.0, &nobody);
            let rec = WalRecord::UpsertEstateEscrow { owner, escrow };
            overlay.apply_record(&rec);
            out.records.push(rec);
            continue;
        };
        let claimed: Vec<bool> = policy
            .allocations
            .iter()
            .enumerate()
            .map(|(idx, alloc)| heir_has_claimed_in(chain, overlay, &owner, idx, alloc))
            .collect();
        escrow.close_window(epoch.0, &claimed);
        let anyone_claimed = claimed.iter().any(|&c| c);
        let mut unclaimed = Amount::ZERO;
        // `S-12`: Prove up-front that the sum of every unclaimed share's paid bits fits in `u128`
        // before emitting ANY take-back records, so take-back totals can never be silently clipped
        // (fail closed: an overflowing escrow takes nothing back and pays nothing out).
        let take_back_fits = policy
            .allocations
            .iter()
            .enumerate()
            .filter(|(idx, _)| !claimed[*idx])
            .try_fold(0u128, |acc, (idx, _)| {
                acc.checked_add(escrow.stealth_paid_bits.get(idx).copied().unwrap_or(0))
            })
            .is_some();
        if anyone_claimed && take_back_fits {
            for (idx, alloc) in policy.allocations.iter().enumerate() {
                if claimed[idx] {
                    continue;
                }
                let taken = take_back_unclaimed_share_records_in(
                    &owner,
                    idx,
                    alloc,
                    escrow.stealth_paid_bits[idx],
                    overlay,
                    &mut out,
                );
                // Bounded by `take_back_fits` above (`taken <= stealth_paid_bits[idx]`).
                unclaimed = unclaimed.saturating_add(taken);
            }
        }
        let close_rec = WalRecord::UpsertEstateEscrow { owner, escrow };
        overlay.apply_record(&close_rec);
        out.records.push(close_rec);

        if !unclaimed.is_zero() {
            let anchor = cascade_anchor(&owner);
            let paid = pay_estate_records_in(anchor, owner, &policy, unclaimed, overlay);
            out.records.extend(paid.records);
            out.new_announcements.extend(paid.new_announcements);
            out.removed_announcements.extend(paid.removed_announcements);
        }
    }

    out
}

/// Closes every heirs' claim window due at `epoch`, returning the exact deterministic
/// [`WalRecord`]s and announcement mutations without touching disk.
pub fn close_due_estate_windows_records(
    chain: &ChainDomain,
    state: &LedgerState,
    epoch: EpochId,
) -> EstateCascadeOutput {
    let mut overlay = EstateOverlay::new(state);
    close_due_estate_windows_records_in(chain, &mut overlay, epoch)
}

/// Takes back what `owner`'s estate paid heir `idx`, who never claimed it, mutating `overlay`,
/// appending emitted records / removed announcements to `out`, and returning how much was taken.
fn take_back_unclaimed_share_records_in(
    owner: &Address,
    idx: usize,
    alloc: &LegacyAllocation,
    stealth_paid_bits: u128,
    overlay: &mut EstateOverlay<'_>,
    out: &mut EstateCascadeOutput,
) -> Amount {
    let tx_id = cascade_take_back_tx_id(owner, idx);
    if is_stealth_allocation(alloc) {
        let held = overlay.stealth_utxo(&alloc.destination);
        let taken = Amount::from_bits(stealth_paid_bits.min(held.bits()));
        if taken.is_zero() {
            return Amount::ZERO;
        }
        let claim_rec = WalRecord::ClaimStealthUtxo {
            tx_id,
            one_time_address: alloc.destination,
            claimant_account: Address::from_bytes([0u8; 32]),
            new_account_balance: Amount::ZERO,
            fee_burned: Amount::ZERO,
            claim_nullifier: cascade_take_back_nullifier(owner, idx),
        };
        overlay.apply_record(&claim_rec);
        out.records.push(claim_rec);

        let rest = held.checked_sub(taken).unwrap_or(Amount::ZERO);
        if rest.is_zero() {
            out.removed_announcements.push(alloc.destination);
        } else {
            let rem_rec = WalRecord::KeepStealthRemainder {
                one_time_address: alloc.destination,
                amount: rest,
            };
            overlay.apply_record(&rem_rec);
            out.records.push(rem_rec);
        }
        return taken;
    }
    let escrow_id = heir_escrow_claim_id(owner, idx, 0);
    let Some(mut held) = overlay.open_held_payment(&escrow_id).cloned() else {
        return Amount::ZERO;
    };
    let taken = held.amount;
    held.closed = true;
    let rec = held_share_record(tx_id, held);
    overlay.apply_record(&rec);
    out.records.push(rec);
    taken
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, ProtocolRules};
    use xcr_state::StoredLegacyState;

    fn test_chain() -> ChainDomain {
        NetworkProfile::LocalDevnet.chain_domain()
    }

    fn stealth_alloc(seed: u8, share_bps: u16) -> LegacyAllocation {
        LegacyAllocation {
            destination: Address::from_bytes([seed; 32]),
            share_bps,
            kem_alg: 1,
            ephemeral_pub: [seed ^ 0x11; 32],
            view_tag: seed,
            kem_ciphertext: vec![seed; LEGACY_KEM_CT_BYTES],
            sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
        }
    }

    fn direct_alloc(seed: u8, share_bps: u16) -> LegacyAllocation {
        LegacyAllocation {
            destination: Address::from_bytes([seed; 32]),
            share_bps,
            kem_alg: 1,
            ephemeral_pub: [0u8; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
        }
    }

    #[test]
    fn estate_cascade_domain_hashes_match_canonical_strings() {
        let owner = Address::from_bytes([0x12; 32]);
        let anchor = Hash32([0x34; 32]);
        assert_eq!(
            heir_escrow_topup_tx_id(&anchor, 3),
            domain_hash(
                "XCR.LEGACY.HEIR_ESCROW_TOPUP.V1",
                &[anchor.as_bytes(), &3u32.to_le_bytes()]
            )
        );
        assert_eq!(
            cascade_anchor(&owner),
            domain_hash("XCR.LEGACY.CASCADE.V1", &[owner.as_bytes()])
        );
        assert_eq!(
            cascade_take_back_tx_id(&owner, 2),
            domain_hash(
                "XCR.LEGACY.CASCADE_TAKE_BACK.V1",
                &[owner.as_bytes(), &2u32.to_le_bytes()]
            )
        );
        assert_eq!(
            cascade_take_back_nullifier(&owner, 2),
            domain_hash(
                "XCR.LEGACY.CASCADE_TAKE_BACK_NULL.V1",
                &[owner.as_bytes(), &2u32.to_le_bytes()]
            )
        );
    }

    #[test]
    fn unclaimed_heir_share_cascades_to_claiming_heir_on_window_close() {
        let chain = test_chain();
        let owner = Address::from_bytes([0xAA; 32]);
        let heir_a = direct_alloc(0xA1, 6_000);
        let heir_b = stealth_alloc(0xB2, 4_000);
        let policy = LegacySplitPolicy {
            version: 1,
            owner,
            inactivity_epochs: 10,
            grace_epochs: 5,
            allocations: vec![heir_a.clone(), heir_b.clone()],
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::ZERO,
        };
        let mut state = LedgerState::new();
        let mut legacy = StoredLegacyState::new(Some(policy.clone()), 1);
        legacy.finalized_epoch = Some(10);
        state.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner,
                state: legacy,
            },
            true,
        );

        let rules = ProtocolRules {
            heir_claim_window_epochs: 20,
            ..*xcr_consensus::RuleSchedule::for_network(NetworkProfile::LocalDevnet)
                .rules_at(EpochId(10))
        };
        let open_rec =
            open_estate_escrow_record(&rules, &state, &owner, &policy, EpochId(10)).unwrap();
        state.apply_in_memory(open_rec, true);

        let payout = Amount::from_bits(10_000);
        let paid = pay_estate_records(Hash32([0x55; 32]), owner, &policy, payout, &state);
        assert_eq!(paid.new_announcements.len(), 1);
        for rec in paid.records {
            state.apply_in_memory(rec, true);
        }
        let wave0_id = heir_escrow_claim_id(&owner, 0, 0);
        assert_eq!(
            state.held_payments.get(&wave0_id).unwrap().amount,
            Amount::from_bits(6_000)
        );
        assert_eq!(
            state.stealth_utxos.get(&heir_b.destination),
            Some(&Amount::from_bits(4_000))
        );

        // Stranger adds 500 bits to heir_b's stealth output: cascade must NOT take stranger funds.
        state.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: heir_b.destination,
                amount: Amount::from_bits(500),
            },
            true,
        );

        // Heir A claims wave 0; Heir B never claims.
        let claim_proof = held_payment_claim_digest(&chain, &wave0_id, &heir_a.destination);
        state.insert_nullifier_mem(claim_proof, true);
        state.held_payments.get_mut(&wave0_id).unwrap().closed = true;
        assert!(heir_has_claimed(&chain, &state, &owner, 0, &heir_a));
        assert!(!heir_has_claimed(&chain, &state, &owner, 1, &heir_b));

        // Close window at epoch 30 (10 + 20).
        let closed = close_due_estate_windows_records(&chain, &state, EpochId(30));
        assert!(closed.removed_announcements.is_empty());
        for rec in closed.records {
            state.apply_in_memory(rec, true);
        }
        // Heir B's stealth output keeps the stranger's 500 bits; Heir A receives 4,000 in wave 1.
        assert_eq!(
            state.stealth_utxos.get(&heir_b.destination),
            Some(&Amount::from_bits(500))
        );
        let wave1_id = heir_escrow_claim_id(&owner, 0, 1);
        assert_eq!(
            state.held_payments.get(&wave1_id).unwrap().amount,
            Amount::from_bits(4_000)
        );
    }

    #[test]
    fn zero_clone_estate_cascade_matches_full_clone_across_multi_wave_and_shared_heirs() {
        let chain = test_chain();
        let owner1 = Address::from_bytes([0x11; 32]);
        let owner2 = Address::from_bytes([0x22; 32]);
        let owner_no_policy = Address::from_bytes([0x33; 32]);
        let shared_stealth = stealth_alloc(0xE1, 5_000);
        let heir_direct1 = direct_alloc(0xD1, 5_000);
        let heir_direct2 = direct_alloc(0xD2, 5_000);

        let policy1 = LegacySplitPolicy {
            version: 1,
            owner: owner1,
            inactivity_epochs: 10,
            grace_epochs: 5,
            allocations: vec![heir_direct1.clone(), shared_stealth.clone()],
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::ZERO,
        };
        let policy2 = LegacySplitPolicy {
            version: 1,
            owner: owner2,
            inactivity_epochs: 10,
            grace_epochs: 5,
            allocations: vec![heir_direct2.clone(), shared_stealth.clone()],
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::ZERO,
        };

        let mut state = LedgerState::new();
        for (owner, pol) in [(owner1, &policy1), (owner2, &policy2)] {
            let mut legacy = StoredLegacyState::new(Some(pol.clone()), 1);
            legacy.finalized_epoch = Some(10);
            state.apply_in_memory(
                WalRecord::UpsertLegacyState {
                    owner,
                    state: legacy,
                },
                true,
            );
        }
        let rules = ProtocolRules {
            heir_claim_window_epochs: 20,
            ..*xcr_consensus::RuleSchedule::for_network(NetworkProfile::LocalDevnet)
                .rules_at(EpochId(10))
        };
        for (owner, pol) in [(owner1, &policy1), (owner2, &policy2)] {
            let open_rec =
                open_estate_escrow_record(&rules, &state, &owner, pol, EpochId(10)).unwrap();
            state.apply_in_memory(open_rec, true);
        }
        // Third escrow with no matching policy tests fallback window close.
        let orphan_escrow = CascadingEstateEscrow::new(10, 20, vec![10_000]).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertEstateEscrow {
                owner: owner_no_policy,
                escrow: orphan_escrow,
            },
            true,
        );

        // Two sequential payout waves (second tops up existing wave-0 held payment).
        for (anchor_byte, amt) in [(0x51u8, 6_000u128), (0x52u8, 4_000u128)] {
            for (owner, pol) in [(owner1, &policy1), (owner2, &policy2)] {
                let paid = pay_estate_records(
                    Hash32([anchor_byte; 32]),
                    owner,
                    pol,
                    Amount::from_bits(amt),
                    &state,
                );
                for rec in paid.records {
                    state.apply_in_memory(rec, true);
                }
            }
        }
        // Direct heir 1 claimed wave 0; direct heir 2 did not; shared_stealth did not claim.
        let w0_1 = heir_escrow_claim_id(&owner1, 0, 0);
        assert_eq!(state.held_payments[&w0_1].amount, Amount::from_bits(5_000));
        state.insert_nullifier_mem(
            held_payment_claim_digest(&chain, &w0_1, &heir_direct1.destination),
            true,
        );
        state.held_payments.get_mut(&w0_1).unwrap().closed = true;

        // Direct heir 2 claims wave 0 as well so BOTH estates take back from `shared_stealth`.
        let w0_2 = heir_escrow_claim_id(&owner2, 0, 0);
        state.insert_nullifier_mem(
            held_payment_claim_digest(&chain, &w0_2, &heir_direct2.destination),
            true,
        );
        state.held_payments.get_mut(&w0_2).unwrap().closed = true;

        // Reference full-clone evaluation applying each estate window close sequentially.
        let mut ref_state = state.clone();
        let mut ref_out = EstateCascadeOutput::default();
        // Compare closing on `state` (zero-clone overlay) vs step-by-step full-clone reference:
        let zero_clone_out = close_due_estate_windows_records(&chain, &state, EpochId(30));

        // Full-clone reference reproducing the exact pre-overlay algorithm step by step.
        let due_owners: Vec<Address> = ref_state
            .estate_escrows
            .iter()
            .filter(|(_, e)| e.is_due(30))
            .map(|(&o, _)| o)
            .collect();
        for owner in due_owners {
            let mut escrow = ref_state.estate_escrows[&owner].clone();
            let Some(policy) = ref_state
                .legacy_states
                .get(&owner)
                .and_then(|s| s.policy.clone())
                .filter(|p| p.allocations.len() == escrow.shares_bps.len())
            else {
                let nobody = vec![false; escrow.shares_bps.len()];
                escrow.close_window(30, &nobody);
                let rec = WalRecord::UpsertEstateEscrow { owner, escrow };
                ref_state.apply_in_memory(rec.clone(), false);
                ref_out.records.push(rec);
                continue;
            };
            let claimed: Vec<bool> = policy
                .allocations
                .iter()
                .enumerate()
                .map(|(i, a)| heir_has_claimed(&chain, &ref_state, &owner, i, a))
                .collect();
            escrow.close_window(30, &claimed);
            let mut unclaimed = Amount::ZERO;
            if claimed.iter().any(|&c| c) {
                for (idx, alloc) in policy.allocations.iter().enumerate() {
                    if claimed[idx] {
                        continue;
                    }
                    let tx_id = cascade_take_back_tx_id(&owner, idx);
                    let held = ref_state
                        .stealth_utxos
                        .get(&alloc.destination)
                        .copied()
                        .unwrap_or(Amount::ZERO);
                    let taken = Amount::from_bits(escrow.stealth_paid_bits[idx].min(held.bits()));
                    if !taken.is_zero() {
                        let claim_rec = WalRecord::ClaimStealthUtxo {
                            tx_id,
                            one_time_address: alloc.destination,
                            claimant_account: Address::from_bytes([0u8; 32]),
                            new_account_balance: Amount::ZERO,
                            fee_burned: Amount::ZERO,
                            claim_nullifier: cascade_take_back_nullifier(&owner, idx),
                        };
                        ref_state.apply_in_memory(claim_rec.clone(), false);
                        ref_out.records.push(claim_rec);
                        let rest = held.checked_sub(taken).unwrap_or(Amount::ZERO);
                        if rest.is_zero() {
                            ref_out.removed_announcements.push(alloc.destination);
                        } else {
                            let rem_rec = WalRecord::KeepStealthRemainder {
                                one_time_address: alloc.destination,
                                amount: rest,
                            };
                            ref_state.apply_in_memory(rem_rec.clone(), false);
                            ref_out.records.push(rem_rec);
                        }
                        unclaimed = unclaimed.saturating_add(taken);
                    }
                }
            }
            let close_rec = WalRecord::UpsertEstateEscrow { owner, escrow };
            ref_state.apply_in_memory(close_rec.clone(), false);
            ref_out.records.push(close_rec);
            if !unclaimed.is_zero() {
                let paid = pay_estate_records(
                    cascade_anchor(&owner),
                    owner,
                    &policy,
                    unclaimed,
                    &ref_state,
                );
                for rec in paid.records {
                    ref_state.apply_in_memory(rec.clone(), false);
                    ref_out.records.push(rec);
                }
                ref_out.new_announcements.extend(paid.new_announcements);
                ref_out
                    .removed_announcements
                    .extend(paid.removed_announcements);
            }
        }

        assert_eq!(zero_clone_out, ref_out);
        // Shared stealth output must be completely drained across both estates (5_000 + 5_000).
        assert_eq!(
            zero_clone_out.removed_announcements,
            vec![shared_stealth.destination]
        );

        let mut apply_zero = state.clone();
        for rec in zero_clone_out.records {
            apply_zero.apply_in_memory(rec, true);
        }
        let mut apply_ref = state;
        for rec in ref_out.records {
            apply_ref.apply_in_memory(rec, true);
        }
        assert_eq!(
            apply_zero.state_merkle_root(),
            apply_ref.state_merkle_root()
        );
        assert!(
            !apply_zero
                .stealth_utxos
                .contains_key(&shared_stealth.destination)
        );
        assert_eq!(
            apply_zero.held_payments[&heir_escrow_claim_id(&owner1, 0, 1)].amount,
            Amount::from_bits(5_000)
        );
        assert_eq!(
            apply_zero.held_payments[&heir_escrow_claim_id(&owner2, 0, 1)].amount,
            Amount::from_bits(5_000)
        );
    }
}
