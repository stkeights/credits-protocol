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

//! UpsertAccount, PublishKeyBundle, KeepStealthRemainder, ClaimStealthUtxo, and auto-onboard accounts.

use alloc::collections::btree_map::Entry;

use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_primitives::{AccountState, Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredAccount;
use crate::state_leaves::{account_leaf_hash, utxo_leaf_hash};

impl LedgerState {
    /// Resolves a compact [`xcr_codec::account_ref::AccountRef`] under consensus rules (`[E-03]`):
    /// resolves canonical 32-byte addresses (`Hash32`) directly and rejects retired `Index` refs.
    #[inline]
    pub fn resolve_account_ref(
        &self,
        account_ref: xcr_codec::account_ref::AccountRef,
    ) -> Option<Address> {
        crate::store::resolve_consensus_account_ref(account_ref)
    }

    /// Takes `address` out of hot `accounts`, keeping the totals and (with `update_acc`) the
    /// state tree in step. Only archiving removes an account (`archive_plan` / `archive_accounts_root_only`).
    pub(crate) fn remove_account_mem(
        &mut self,
        address: &Address,
        update_acc: bool,
    ) -> Option<StoredAccount> {
        let old = self.accounts.remove(address)?;
        self.update_dormancy_index(
            *address,
            Some((old.state.balance, old.state.last_touched_epoch)),
            None,
        );
        self.accounts_total_bits = self
            .accounts_total_bits
            .saturating_sub(old.state.balance.bits());
        if !self.finalized_legacy_owners.is_empty()
            && self.finalized_legacy_owners.contains(address)
        {
            self.refresh_finalized_legacy_indices(*address);
        }
        if update_acc {
            self.state_tree
                .remove(&account_leaf_hash(address, &old.public_key, &old.state));
        }
        Some(old)
    }

    /// The only place an account enters hot state. An address with archived accounts awaiting
    /// revival never gets an account below its archived nonce floor here, whoever creates it and
    /// for whatever reason (a payment in, a reward, a registration): starting it at `0` would
    /// let every payment its owner signed before the archive be replayed (`archival`).
    pub fn upsert_account_mem(
        &mut self,
        address: Address,
        mut stored: StoredAccount,
        update_acc: bool,
    ) {
        let floor = self.archived_nonce_floor(&address);
        if stored.state.nonce < floor {
            stored.state.nonce = floor;
        }
        // An address with a key record answers to the record's key, whatever wrote its Account:
        // an Account created again by a reward, a claim or a revival never comes back under the
        // address's first key (`key_records`).
        if let Some(record) = self.key_records.get(&address) {
            stored.public_key = record.active_pubkey;
            stored.state.aux_commitment =
                xcr_contracts::key_rotation::key_record_commitment(&address, Some(record));
        }
        if let Some(clock) = self.seal_clock {
            stored.state.touch(clock.epoch);
        }
        let new_bal = stored.state.balance;
        let new_touched = stored.state.last_touched_epoch;
        let new_h =
            update_acc.then(|| account_leaf_hash(&address, &stored.public_key, &stored.state));
        let old = self.accounts.insert(address, stored);
        self.update_dormancy_index(
            address,
            old.as_ref()
                .map(|o| (o.state.balance, o.state.last_touched_epoch)),
            Some((new_bal, new_touched)),
        );
        if !self.finalized_legacy_owners.is_empty()
            && self.finalized_legacy_owners.contains(&address)
        {
            self.refresh_finalized_legacy_indices(address);
        }
        if let Some(ref old) = old {
            self.accounts_total_bits = self
                .accounts_total_bits
                .saturating_sub(old.state.balance.bits())
                .saturating_add(new_bal.bits());
        } else {
            self.accounts_total_bits = self.accounts_total_bits.saturating_add(new_bal.bits());
        }
        if let Some(new_h) = new_h {
            let old_h = old
                .as_ref()
                .map(|o| account_leaf_hash(&address, &o.public_key, &o.state));
            self.state_tree.replace(old_h.as_ref(), Some(new_h));
        }
    }

    #[must_use]
    pub fn add_stealth_utxo_mem(&mut self, addr: Address, delta: Amount, update_acc: bool) -> bool {
        if delta.is_zero() {
            return true;
        }
        match self.stealth_utxos.entry(addr) {
            Entry::Occupied(mut occ) => {
                let old_amt = *occ.get();
                let Some(new_amt) = old_amt.checked_add(delta) else {
                    return false;
                };
                *occ.get_mut() = new_amt;
                self.stealth_utxos_total_bits = self
                    .stealth_utxos_total_bits
                    .saturating_sub(old_amt.bits())
                    .saturating_add(new_amt.bits());
                if update_acc {
                    let old_h = (!old_amt.is_zero()).then(|| utxo_leaf_hash(&addr, old_amt));
                    let new_h = (!new_amt.is_zero()).then(|| utxo_leaf_hash(&addr, new_amt));
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                true
            }
            Entry::Vacant(vac) => {
                vac.insert(delta);
                self.stealth_utxos_total_bits =
                    self.stealth_utxos_total_bits.saturating_add(delta.bits());
                if update_acc {
                    let _ = self.state_tree.try_insert(utxo_leaf_hash(&addr, delta));
                }
                true
            }
        }
    }

    pub(crate) fn remove_stealth_utxo_mem(&mut self, addr: &Address, update_acc: bool) {
        if let Some(old_amt) = self.stealth_utxos.remove(addr) {
            self.stealth_utxos_total_bits =
                self.stealth_utxos_total_bits.saturating_sub(old_amt.bits());
            if update_acc && !old_amt.is_zero() {
                self.state_tree.remove(&utxo_leaf_hash(addr, old_amt));
            }
        }
    }

    pub(super) fn apply_upsert_account(
        &mut self,
        address: Address,
        public_key: PublicKey,
        state: AccountState,
        update_acc: bool,
    ) {
        self.upsert_account_mem(address, StoredAccount { public_key, state }, update_acc);
    }

    pub(super) fn apply_publish_key_bundle(&mut self, address: Address, bundle: HybridKeyBundle) {
        if self.key_bundle_fits(&address, &bundle) {
            self.cache_key_bundle(address, bundle);
        }
    }

    #[must_use]
    pub(super) fn apply_keep_stealth_remainder(
        &mut self,
        one_time_address: Address,
        amount: Amount,
        update_acc: bool,
    ) -> bool {
        self.add_stealth_utxo_mem(one_time_address, amount, update_acc)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_claim_stealth_utxo(
        &mut self,
        tx_id: Hash32,
        one_time_address: Address,
        claimant_account: Address,
        new_account_balance: Amount,
        fee_burned: Amount,
        claim_nullifier: Hash32,
        update_acc: bool,
    ) -> bool {
        let active_epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
        let enforce_burn = !fee_burned.is_zero() && self.burn_supply_enforced(active_epoch);
        if enforce_burn && !self.can_burn(active_epoch, fee_burned) {
            return false;
        }
        self.remove_stealth_utxo_mem(&one_time_address, update_acc);
        if let Some(sp) = self.accounts.get_mut(&claimant_account) {
            let old_bal = sp.state.balance;
            let old_touched = sp.state.last_touched_epoch;
            let old_h = account_leaf_hash(&claimant_account, &sp.public_key, &sp.state);
            sp.state.balance = new_account_balance;
            sp.state.touch(active_epoch);
            let new_touched = sp.state.last_touched_epoch;
            self.accounts_total_bits = self
                .accounts_total_bits
                .saturating_sub(old_bal.bits())
                .saturating_add(new_account_balance.bits());
            if update_acc {
                let new_h = account_leaf_hash(&claimant_account, &sp.public_key, &sp.state);
                self.state_tree.replace(Some(&old_h), Some(new_h));
            }
            self.update_dormancy_index(
                claimant_account,
                Some((old_bal, old_touched)),
                Some((new_account_balance, new_touched)),
            );
            if !self.finalized_legacy_owners.is_empty()
                && self.finalized_legacy_owners.contains(&claimant_account)
            {
                self.refresh_finalized_legacy_indices(claimant_account);
            }
        }
        if enforce_burn && !self.apply_burn(active_epoch, fee_burned) {
            return false;
        }
        self.insert_nullifier_mem(claim_nullifier, update_acc);
        // A claim runs only at a seal, so it shows its claimant alive at the seal's epoch.
        if let Some(clock) = self.seal_clock {
            self.touch_legacy_activity_mem(&claimant_account, clock.epoch.0, update_acc);
        }
        self.record_finalized_tx_mem(tx_id, update_acc);
        true
    }

    pub(super) fn apply_auto_onboard_account(
        &mut self,
        auto_onboard_account: Option<(Address, PublicKey, AccountState)>,
        update_acc: bool,
    ) {
        if let Some((addr, public_key, state)) = auto_onboard_account {
            self.upsert_account_mem(addr, StoredAccount { public_key, state }, update_acc);
        }
    }
}
