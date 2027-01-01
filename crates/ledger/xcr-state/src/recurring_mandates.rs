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

//! **Recurring mandates** (`IFR-18`) held by the ledger (`WalRecord::UpsertRecurringMandate`,
//! tag 64).
//!
//! While a mandate is open (`!closed`), its refundable `deposit_bond` plus any escrowed pull
//! waiting out `undo_window_secs` is counted in `locked_contracts_total_bits` and committed as a
//! leaf in the state root. Closing (cancelling) a mandate releases its locked funds and removes
//! its state-root leaf.

use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Codec, Flag, Hash, Opt, Pubkey, U64};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_primitives::{Address, Amount, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::{LedgerState, WalRecord};

/// An installment pulled by `payee` that is currently held in escrow during `undo_window_secs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingMandatePull {
    pub pull_id: Hash32,
    pub period_index: u64,
    pub amount: Amount,
    pub pulled_at_unix: u64,
}

/// A bounded recurring pull subscription mandate as stored in [`LedgerState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRecurringMandate {
    pub mandate_id: Hash32,
    pub payer: Address,
    pub payer_pubkey: PublicKey,
    pub payee: Address,
    pub max_amount_per_period: Amount,
    pub period_secs: u64,
    pub created_unix: u64,
    pub expires_unix: u64,
    pub undo_window_secs: u64,
    pub deposit_bond: Amount,
    pub last_pulled_period: Option<u64>,
    pub escrowed_pull: Option<PendingMandatePull>,
    pub closed: bool,
}

struct_codec! {
    /// Wire/WAL codec for an escrowed mandate pull.
    pub MandatePull for PendingMandatePull {
        pull_id: Hash, period_index: U64, amount: Amt, pulled_at_unix: U64,
    }
}

struct_codec! {
    /// Wire/WAL codec for a stored recurring mandate.
    pub RecurringMandate for StoredRecurringMandate {
        mandate_id: Hash, payer: Addr, payer_pubkey: Pubkey, payee: Addr,
        max_amount_per_period: Amt, period_secs: U64, created_unix: U64, expires_unix: U64,
        undo_window_secs: U64, deposit_bond: Amt, last_pulled_period: Opt(U64),
        escrowed_pull: Opt(MandatePull), closed: Flag,
    }
}

impl StoredRecurringMandate {
    /// Exact locked XCR bits (`0` when closed, otherwise `deposit_bond + escrowed_pull.amount`
    /// summed in `u128` without `u64` saturation).
    pub fn locked_bits(&self) -> u128 {
        if self.closed {
            0
        } else {
            self.deposit_bond.bits().saturating_add(
                self.escrowed_pull
                    .as_ref()
                    .map_or(0u128, |p| p.amount.bits()),
            )
        }
    }

    /// Total XCR currently locked on-chain by this mandate: `0` when closed, otherwise
    /// `deposit_bond + escrowed_pull.amount`.
    pub fn locked(&self) -> Amount {
        Amount::from_bits(self.locked_bits())
    }

    /// Deterministic state-root leaf commitment for an open mandate (`None` when `closed`).
    pub fn leaf_hash(&self) -> Option<Hash32> {
        if self.closed {
            return None;
        }
        let mut bytes = Vec::with_capacity(RecurringMandate.len(self));
        RecurringMandate.put(self, &mut bytes);
        Some(domain_hash("XCR.STATE.RECURRING_MANDATE.V1", &[&bytes]))
    }
}

impl LedgerState {
    /// Updates a mandate in memory, maintaining `locked_contracts_total_bits` and `state_tree`.
    pub(crate) fn apply_recurring_mandate_mem(
        &mut self,
        mandate: StoredRecurringMandate,
        update_acc: bool,
    ) {
        let new_locked = mandate.locked_bits();
        let new_leaf = if update_acc {
            mandate.leaf_hash()
        } else {
            None
        };
        let id = mandate.mandate_id;
        let old = self.recurring_mandates.insert(id, mandate);
        let new_stored = self.recurring_mandates.get(&id).cloned();
        self.adjust_recurring_mandate_protection(old.as_ref(), new_stored.as_ref());
        let old_locked = old.as_ref().map_or(0, StoredRecurringMandate::locked_bits);
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_locked)
            .saturating_add(new_locked);
        if update_acc {
            let old_leaf = old.as_ref().and_then(StoredRecurringMandate::leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Inserts all open recurring mandate leaves during a full state-tree rebuild and returns
    /// their total locked XCR bits.
    pub fn recurring_mandates_into_tree(&self, tree: &mut RadixMerkleSet) -> u128 {
        let mut locked = 0u128;
        for m in self.recurring_mandates.values() {
            locked = locked.saturating_add(m.locked_bits());
            if let Some(h) = m.leaf_hash() {
                let _ = tree.try_insert(h);
            }
        }
        locked
    }

    /// Appends snapshot WAL records for all open mandates during compaction or catch-up sync.
    pub fn push_recurring_mandate_snapshot(&self, anchor_tx: Hash32, out: &mut Vec<WalRecord>) {
        for m in self.recurring_mandates.values().filter(|m| !m.closed) {
            out.push(WalRecord::UpsertRecurringMandate {
                tx_id: anchor_tx,
                mandate: m.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            });
        }
    }

    /// Evicts closed mandates past `keep_secs` without affecting `state_merkle_root()`.
    pub fn prune_recurring_mandates(&mut self, now_unix: u64, keep_secs: u64) -> usize {
        let before = self.recurring_mandates.len();
        self.recurring_mandates
            .retain(|_, m| !m.closed || now_unix < m.expires_unix.saturating_add(keep_secs));
        before - self.recurring_mandates.len()
    }
}
