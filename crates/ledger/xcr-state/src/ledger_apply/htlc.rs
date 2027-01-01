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

//! UpsertHtlc.

use alloc::vec::Vec;
use xcr_primitives::{Address, Amount};

use crate::ledger_state::LedgerState;
use crate::records::StoredHtlc;
use crate::state_leaves::{htlc_leaf_hash, htlc_opened_marker};

/// What a claim or refund may do to balances.
enum SettlementEffect {
    /// The stored escrow is open and the credit fits: apply the record.
    Apply,
    /// Nothing is stored yet (a closed snapshot or a pruned replay): keep the HTLC, pay nothing.
    RecordOnly,
    /// Already settled, or the credit would overflow: leave the ledger untouched.
    Refuse,
}

impl LedgerState {
    /// A claim (`status == 1`) or refund (`status == 2`) may move balances only while the stored
    /// escrow is still open, and only for the exact checked credit of the locked amount — plus,
    /// when the payee is also the recorded owner of the HTLC's state-rent bond lock (`RA3-CRIT-06`),
    /// the exact locked bond amount (`state_bond_locks[escrow_id]`).
    fn htlc_settlement_effect(
        &self,
        htlc: &StoredHtlc,
        account_updates: &[(Address, Amount)],
    ) -> SettlementEffect {
        let Some(stored) = self.htlcs.get(&htlc.escrow_id) else {
            return SettlementEffect::RecordOnly;
        };
        if stored.status != 0 {
            return SettlementEffect::Refuse;
        }
        let payee = match htlc.status {
            1 => stored.recipient,
            2 => stored.sender,
            _ => return SettlementEffect::Refuse,
        };
        let Some(&(_, new_bal)) = account_updates
            .iter()
            .rev()
            .find(|(addr, _)| *addr == payee)
        else {
            return SettlementEffect::Apply;
        };
        let Some(current) = self.accounts.get(&payee).map(|pocket| pocket.state.balance) else {
            return SettlementEffect::Refuse;
        };
        let Some(exact_no_bond) = current.checked_add(stored.amount) else {
            return SettlementEffect::Refuse;
        };
        if new_bal == exact_no_bond {
            return SettlementEffect::Apply;
        }
        if self.state_bond_lock_owners.get(&htlc.escrow_id) == Some(&payee) {
            let locked_bond_for_payee = self
                .state_bond_locks
                .get(&htlc.escrow_id)
                .copied()
                .unwrap_or(0);
            if locked_bond_for_payee > 0
                && exact_no_bond.checked_add(Amount::from_bits(locked_bond_for_payee))
                    == Some(new_bal)
            {
                return SettlementEffect::Apply;
            }
        }
        SettlementEffect::Refuse
    }

    pub(super) fn apply_upsert_htlc(
        &mut self,
        htlc: StoredHtlc,
        mut account_updates: Vec<(Address, Amount)>,
        mut fee_burned: Amount,
        update_acc: bool,
    ) -> bool {
        let eid = htlc.escrow_id;
        let is_open = htlc.status == 0;
        let marker = htlc_opened_marker(eid.as_bytes());
        if is_open && !self.htlcs.contains_key(&eid) && self.spent_nullifiers.contains(&marker) {
            return false;
        }
        let mut applied_balance_updates = true;
        if !is_open {
            // Pay a settlement only while the stored escrow is open. A later claim or refund
            // must not pay again, and a credit that does not fit is refused whole.
            match self.htlc_settlement_effect(&htlc, &account_updates) {
                SettlementEffect::Refuse => return false,
                SettlementEffect::RecordOnly => {
                    account_updates.clear();
                    fee_burned = Amount::ZERO;
                    applied_balance_updates = false;
                }
                SettlementEffect::Apply => {}
            }
        }
        let new_locked = if is_open { htlc.amount.bits() } else { 0 };
        let new_h = (update_acc && is_open).then(|| htlc_leaf_hash(&htlc));
        // Terminal HTLCs (`status != 0`: claimed or refunded) do not enter `state_tree` and
        // replay is already blocked by `htlc_opened_marker` in `spent_nullifiers` + `RecordOnly`,
        // so remove them from hot RAM instead of leaking settled escrows.
        let old = if is_open {
            self.htlcs.insert(eid, htlc)
        } else {
            self.htlcs.remove(&eid)
        };
        let new_stored = is_open.then(|| self.htlcs.get(&eid).cloned()).flatten();
        self.adjust_htlc_indices(old.as_ref(), new_stored.as_ref());
        if is_open && old.is_none() {
            self.insert_nullifier_mem(marker, update_acc);
        }
        let old_locked = old
            .as_ref()
            .filter(|o| o.status == 0)
            .map_or(0, |o| o.amount.bits());
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_locked)
            .saturating_add(new_locked);
        if update_acc {
            let old_h = old.as_ref().filter(|o| o.status == 0).map(htlc_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.record_finalized_tx_mem(eid, update_acc);
        applied_balance_updates
    }
}

#[cfg(test)]
mod tests {
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, Address, Amount, Hash32};

    use crate::{LedgerState, StoredHtlc, WalRecord};

    fn pocket(state: &mut LedgerState, seed: &[u8; 32], balance: Amount) -> Address {
        let kp = account_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(balance, Amount::from_bits(u128::MAX)),
            },
            true,
        );
        kp.address()
    }

    fn balance(state: &LedgerState, addr: &Address) -> Amount {
        state.accounts.get(addr).expect("pocket").state.balance
    }

    fn escrow(
        id: Hash32,
        sender: Address,
        recipient: Address,
        amount: Amount,
        status: u8,
    ) -> StoredHtlc {
        StoredHtlc {
            escrow_id: id,
            sender,
            recipient,
            amount,
            hashlock: Hash32::from_bytes([0x22; 32]),
            expiry_unix: 1_900_000_000,
            status,
            revealed_preimage: (status == 1).then_some([0x55; 32]),
        }
    }

    fn apply(
        state: &mut LedgerState,
        htlc: StoredHtlc,
        updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    ) {
        state.apply_in_memory(
            WalRecord::UpsertHtlc {
                htlc,
                account_updates: updates,
                fee_burned,
            },
            true,
        );
    }

    #[test]
    fn htlc_settlement_pays_once_and_refuses_a_second_record() {
        let amount = Amount::from_bits(100);
        let mut state = LedgerState::new();
        let alice = pocket(&mut state, &[0x11; 32], Amount::from_bits(1_000));
        let bob = pocket(&mut state, &[0x22; 32], Amount::from_bits(1_000));
        let id = Hash32::from_bytes([0xAB; 32]);
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 0),
            vec![(alice, Amount::from_bits(900))],
            Amount::ZERO,
        );
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 1),
            vec![(bob, Amount::from_bits(1_100))],
            Amount::ZERO,
        );
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 2),
            vec![(alice, Amount::from_bits(1_000))],
            Amount::from_bits(7),
        );
        assert_eq!(balance(&state, &alice), Amount::from_bits(900));
        assert_eq!(balance(&state, &bob), Amount::from_bits(1_100));
        assert!(
            !state.htlcs.contains_key(&id),
            "claimed HTLC must be pruned from hot RAM"
        );
        assert_eq!(state.total_burned, Amount::ZERO);
        assert_eq!(state.locked_contracts_total_bits, 0);
        let root_inc = state.state_merkle_root();
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), root_inc);

        let mut state = LedgerState::new();
        let alice = pocket(&mut state, &[0x11; 32], Amount::from_bits(1_000));
        let bob = pocket(&mut state, &[0x22; 32], Amount::from_bits(1_000));
        let id = Hash32::from_bytes([0xAC; 32]);
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 0),
            vec![(alice, Amount::from_bits(900))],
            Amount::ZERO,
        );
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 2),
            vec![(alice, Amount::from_bits(1_000))],
            Amount::ZERO,
        );
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 1),
            vec![(bob, Amount::from_bits(1_100))],
            Amount::ZERO,
        );
        assert_eq!(balance(&state, &alice), Amount::from_bits(1_000));
        assert_eq!(balance(&state, &bob), Amount::from_bits(1_000));
        assert!(
            !state.htlcs.contains_key(&id),
            "refunded HTLC must be pruned from hot RAM"
        );
    }

    #[test]
    fn htlc_settlement_refuses_a_truncated_credit_and_does_not_burn_it() {
        let amount = Amount::from_bits(100);
        let bob_balance = Amount::from_bits(u128::MAX - 50);
        let mut state = LedgerState::new();
        let alice = pocket(&mut state, &[0x11; 32], Amount::from_bits(1_000));
        let bob = pocket(&mut state, &[0x22; 32], bob_balance);
        let id = Hash32::from_bytes([0xAD; 32]);
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 0),
            vec![(alice, Amount::from_bits(900))],
            Amount::ZERO,
        );
        let burned = state.total_burned;
        let locked = state.locked_contracts_total_bits;
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 1),
            vec![(bob, bob_balance.saturating_add(amount))],
            Amount::from_bits(7),
        );
        assert_eq!(balance(&state, &bob), bob_balance);
        assert_eq!(balance(&state, &alice), Amount::from_bits(900));
        assert_eq!(state.htlcs[&id].status, 0);
        assert_eq!(state.total_burned, burned);
        assert_eq!(state.locked_contracts_total_bits, locked);
    }

    #[test]
    fn htlc_settlement_without_an_open_escrow_moves_no_balances() {
        let amount = Amount::from_bits(100);
        let mut state = LedgerState::new();
        let alice = pocket(&mut state, &[0x11; 32], Amount::from_bits(1_000));
        let bob = pocket(&mut state, &[0x22; 32], Amount::from_bits(500));
        let id = Hash32::from_bytes([0xAE; 32]);
        apply(
            &mut state,
            escrow(id, alice, bob, amount, 1),
            vec![(bob, Amount::from_bits(600))],
            Amount::from_bits(7),
        );
        assert_eq!(balance(&state, &bob), Amount::from_bits(500));
        assert_eq!(balance(&state, &alice), Amount::from_bits(1_000));
        assert!(!state.htlcs.contains_key(&id));
        assert_eq!(state.total_burned, Amount::ZERO);
        assert_eq!(state.locked_contracts_total_bits, 0);
    }

    #[test]
    fn ra3_crit06_bonded_htlc_refund_and_claim_conserve_supply_and_reject_overcredit() {
        let amount = Amount::from_bits(1_000);
        let bond = 250u128;

        // 1. Bonded RefundHtlc: sender == bond_owner receives `current + amount + bond` in one
        //    `UpsertHtlc`, followed by `SetStateBondLockWithOwner { locked_bond_bits: 0 }`.
        let mut state = LedgerState::new();
        let alice = pocket(&mut state, &[0x31; 32], Amount::from_bits(5_000));
        let bob = pocket(&mut state, &[0x32; 32], Amount::from_bits(2_000));
        let id_ref = Hash32::from_bytes([0xB1; 32]);
        apply(
            &mut state,
            escrow(id_ref, alice, bob, amount, 0),
            vec![(alice, Amount::from_bits(5_000 - 1_000 - bond))],
            Amount::ZERO,
        );
        state.apply_in_memory(
            WalRecord::SetStateBondLockWithOwner {
                object_id: id_ref,
                owner: alice,
                locked_bond_bits: bond,
            },
            true,
        );
        assert_eq!(state.locked_contracts_total_bits, 1_000 + bond);

        // Forged over-credit (+1 bit beyond amount + bond) MUST still be refused!
        apply(
            &mut state,
            escrow(id_ref, alice, bob, amount, 2),
            vec![(alice, Amount::from_bits(5_000 + 1))],
            Amount::ZERO,
        );
        assert!(state.htlcs.contains_key(&id_ref));
        assert_eq!(
            balance(&state, &alice),
            Amount::from_bits(5_000 - 1_000 - bond)
        );

        // Exact bonded refund succeeds cleanly!
        apply(
            &mut state,
            escrow(id_ref, alice, bob, amount, 2),
            vec![(alice, Amount::from_bits(5_000))],
            Amount::ZERO,
        );
        state.apply_in_memory(
            WalRecord::SetStateBondLockWithOwner {
                object_id: id_ref,
                owner: alice,
                locked_bond_bits: 0,
            },
            true,
        );
        assert!(!state.htlcs.contains_key(&id_ref));
        assert_eq!(balance(&state, &alice), Amount::from_bits(5_000));
        assert_eq!(state.locked_contracts_total_bits, 0);
        assert_eq!(state.accounts_total_bits, 7_000);

        // 2. Bonded ClaimHtlc: sender == bond_owner, recipient == bob.
        //    Bob receives `current + amount`, Alice receives `current + bond`.
        //    Bob MUST NOT be allowed to steal Alice's bond (`current_bob + amount + bond` refused!).
        let id_claim = Hash32::from_bytes([0xB2; 32]);
        apply(
            &mut state,
            escrow(id_claim, alice, bob, amount, 0),
            vec![(alice, Amount::from_bits(5_000 - 1_000 - bond))],
            Amount::ZERO,
        );
        state.apply_in_memory(
            WalRecord::SetStateBondLockWithOwner {
                object_id: id_claim,
                owner: alice,
                locked_bond_bits: bond,
            },
            true,
        );
        // Bob is NOT the bond owner, so crediting Bob with `amount + bond` is refused.
        apply(
            &mut state,
            escrow(id_claim, alice, bob, amount, 1),
            vec![(bob, Amount::from_bits(2_000 + 1_000 + bond))],
            Amount::ZERO,
        );
        assert!(state.htlcs.contains_key(&id_claim));

        // Exact split claim (bob += amount, alice += bond) succeeds!
        apply(
            &mut state,
            escrow(id_claim, alice, bob, amount, 1),
            vec![
                (bob, Amount::from_bits(2_000 + 1_000)),
                (alice, Amount::from_bits(5_000 - 1_000)),
            ],
            Amount::ZERO,
        );
        state.apply_in_memory(
            WalRecord::SetStateBondLockWithOwner {
                object_id: id_claim,
                owner: alice,
                locked_bond_bits: 0,
            },
            true,
        );
        assert!(!state.htlcs.contains_key(&id_claim));
        assert_eq!(balance(&state, &alice), Amount::from_bits(4_000));
        assert_eq!(balance(&state, &bob), Amount::from_bits(3_000));
        assert_eq!(state.locked_contracts_total_bits, 0);
        assert_eq!(state.accounts_total_bits, 7_000);
        let inc = state.state_merkle_root();
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), inc);
    }
}
