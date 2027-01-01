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

//! **What a contract operation may spend from an Account**, enforced by the ledger itself.
//!
//! Every contract record that lowers an Account's balance is a spend from that Account. The ledger
//! charges each one against the Account's daily limit, on the day of the seal the operation runs
//! in, and counts it as a sign of the owner's life at that seal's epoch (Heartbeat Legacy
//! Splits). It does so for every handler alike: a handler builds its record with the balances
//! it computes, and the ledger refuses the record if it would take more than the Account may
//! still spend today. No handler can forget the limit, and none needs its own copy of it.
//!
//! The seal's day and epoch come from the [`WalRecord::OpenSeal`] record a node writes before
//! a seal's operations, so a node replaying its log, or one applying the same seal at another
//! moment of its own clock, charges exactly the same day and refreshes exactly the same epoch.
//!
//! One spend is not charged: moving money from an Account into its owner's own Safety Vault
//! ([`WalRecord::UpsertVaultState`] lowering the vault owner's own Account). An Account whose daily
//! limit has fallen below what it must move can always rescue its money into its own vault
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #25), and an estate being distributed is cleared the same
//! way.
//!
//! Instant payments are not contract records: each carries its own new daily spend, day and
//! certified epoch ([`WalRecord::RecordFastFinality`]).

use alloc::vec::Vec;
use xcr_primitives::{AccountError, AccountState, Address, Amount, EpochId};

use crate::ledger_state::LedgerState;
use crate::records::StoredAccount;
use crate::state_leaves::account_leaf_hash;
use crate::wal_record::WalRecord;

/// The seal whose operations are being applied: its epoch and its UTC day (its time divided by
/// 86,400). Set by [`WalRecord::OpenSeal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealClock {
    pub epoch: EpochId,
    pub day: u64,
}

impl SealClock {
    pub const fn at(epoch: EpochId, time_unix: u64) -> Self {
        Self {
            epoch,
            day: time_unix / 86_400,
        }
    }
}

/// The error an append returns when a record would take more from an Account than its daily
/// limit still allows today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyLimitExceeded {
    pub address: Address,
    pub remaining_today: Amount,
    pub requested: Amount,
}

impl core::fmt::Display for DailyLimitExceeded {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Pocket {} may spend {} more today; this needs {}",
            self.address.short_hex(),
            self.remaining_today.format_symbolic(),
            self.requested.format_symbolic()
        )
    }
}

impl core::error::Error for DailyLimitExceeded {}

/// The error an append returns when a free transfer names another day than the seal it runs
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeTransferOffSealDay {
    pub sender: Address,
    pub day: u64,
    pub seal_day: u64,
}

impl core::fmt::Display for FreeTransferOffSealDay {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "a free transfer for day {} cannot run in a seal of day {}: sign it again for that day",
            self.day, self.seal_day
        )
    }
}

impl core::error::Error for FreeTransferOffSealDay {}

/// Minimum cooling timelock (`24 hours` = `86,400,000 ms`) for a Safety Vault
/// deposit to be exempt from the Account's `daily_limit` (`STATE-05`).
pub const MIN_DAILY_LIMIT_EXEMPT_VAULT_TIMELOCK_MS: u64 = 86_400_000;

/// What `record` takes from each Account it spends from: every Account whose balance it lowers,
/// with how much, except an Account moving money into its owner's own Safety Vault when that
/// vault enforces a `>= 24h` cooling timelock (or when an estate distribution clears both
/// Account and Vault to zero).
///
/// Duplicate addresses in `record.account_updates()` are collapsed to each address's final
/// balance (matching [`LedgerState::apply_account_and_burn_updates`]) so one record can never
/// double-charge an Account's daily limit.
pub fn contract_debits(
    accounts: &alloc::collections::BTreeMap<Address, StoredAccount>,
    record: &WalRecord,
) -> Vec<(Address, Amount)> {
    let own_vault = match record {
        WalRecord::UpsertVaultState { owner, vault, .. }
            if vault.timelock_ms >= MIN_DAILY_LIMIT_EXEMPT_VAULT_TIMELOCK_MS
                || (vault.balance.is_zero() && vault.pending.is_empty()) =>
        {
            Some(*owner)
        }
        _ => None,
    };
    let mut final_balances = alloc::collections::BTreeMap::new();
    for &(address, new_balance) in record.account_updates() {
        if own_vault != Some(address) {
            final_balances.insert(address, new_balance);
        }
    }
    final_balances
        .into_iter()
        .filter_map(|(address, new_balance)| {
            let held = accounts.get(&address)?.state.balance;
            held.checked_sub(new_balance)
                .filter(|taken| !taken.is_zero())
                .map(|taken| (address, taken))
        })
        .collect()
}

impl LedgerState {
    /// The seal whose operations are being applied, if any (see [`SealClock`]).
    pub const fn seal_clock(&self) -> Option<SealClock> {
        self.seal_clock
    }

    /// The day a spend from `state` is charged to: the seal's, or the Account's own current day
    /// when no seal is being applied.
    fn spending_day(&self, state: &AccountState) -> u64 {
        self.seal_clock.map_or(state.current_day, |clock| clock.day)
    }

    /// How `address`'s Account would stand after spending `amount` now: the one rule for every
    /// contract spend ([`AccountState::debit_contract`] on the seal's day). Handlers may call it
    /// to word a refusal; the ledger applies it to every record whatever the handler did.
    pub fn contract_debit_preview(
        &self,
        address: &Address,
        amount: Amount,
    ) -> Result<AccountState, AccountError> {
        let Some(account) = self.accounts.get(address) else {
            return Err(AccountError::InsufficientBalance {
                available: Amount::ZERO,
                requested: amount,
            });
        };
        let mut next = account.state.clone();
        next.debit_contract(amount, self.spending_day(&account.state))?;
        Ok(next)
    }

    /// Refuses `record` if it takes more from an Account than the Account's daily limit still
    /// allows on the seal's day.
    pub fn refuse_over_daily_limit(&self, record: &WalRecord) -> Result<(), DailyLimitExceeded> {
        for (address, taken) in contract_debits(&self.accounts, record) {
            if let Err(AccountError::DailyAccountLimitExceeded {
                remaining_today,
                requested,
            }) = self.contract_debit_preview(&address, taken)
            {
                return Err(DailyLimitExceeded {
                    address,
                    remaining_today,
                    requested,
                });
            }
        }
        Ok(())
    }

    /// Refuses a free transfer whose day is not the day of the seal it runs in. Each sender has
    /// three free transfers a day, counted per signed day; a handler that took any day near
    /// the seal's let a sender use the slots of yesterday, today and tomorrow on one day (nine
    /// in all). Outside a seal nothing is checked: a record read back from the log or a state
    /// imported by sync was checked when it was first written.
    pub fn refuse_free_transfer_off_seal_day(
        &self,
        record: &WalRecord,
    ) -> Result<(), FreeTransferOffSealDay> {
        if let (
            Some(clock),
            WalRecord::UpsertPriceOrFreeTransfer {
                free_slot: Some((sender, day, _)),
                ..
            },
        ) = (self.seal_clock, record)
            && *day != clock.day
        {
            return Err(FreeTransferOffSealDay {
                sender: *sender,
                day: *day,
                seal_day: clock.day,
            });
        }
        Ok(())
    }

    /// Centralized checked debit helper for state-transition modules: verifies balance and
    /// `daily_limit` on the active seal day, deducts `amount`, advances `current_day`,
    /// `daily_spent`, and `last_touched_epoch`, updates `accounts_total_bits` and `state_tree`,
    /// and touches legacy-plan liveness.
    pub fn apply_checked_debit(
        &mut self,
        address: &Address,
        amount: Amount,
        update_acc: bool,
    ) -> Result<AccountState, AccountError> {
        let next = self.contract_debit_preview(address, amount)?;
        let active_epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
        let account = self
            .accounts
            .get_mut(address)
            .ok_or(AccountError::InsufficientBalance {
                available: Amount::ZERO,
                requested: amount,
            })?;
        let old_bal = account.state.balance;
        let old_touched = account.state.last_touched_epoch;
        let old_leaf = account_leaf_hash(address, &account.public_key, &account.state);
        account.state = next;
        account.state.touch(active_epoch);
        let new_bal = account.state.balance;
        let new_touched = account.state.last_touched_epoch;
        self.accounts_total_bits = self.accounts_total_bits - old_bal.bits() + new_bal.bits();
        let new_leaf = account_leaf_hash(address, &account.public_key, &account.state);
        let result = account.state.clone();
        if update_acc && new_leaf != old_leaf {
            self.state_tree.replace(Some(&old_leaf), Some(new_leaf));
        }
        self.update_dormancy_index(
            *address,
            Some((old_bal, old_touched)),
            Some((new_bal, new_touched)),
        );
        if let Some(clock) = self.seal_clock {
            self.touch_legacy_activity_mem(address, clock.epoch.0, update_acc);
        }
        Ok(result)
    }

    /// Charges what `record` takes from each Account to that Account's daily spend, after the
    /// record itself has set the new balances, and counts it as a sign of life at the seal's
    /// epoch. `debits` is [`contract_debits`] of the record, taken before it was applied.
    pub fn charge_contract_debits(&mut self, debits: Vec<(Address, Amount)>, update_acc: bool) {
        let active_epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
        for (address, taken) in debits {
            let Some(account) = self.accounts.get(&address) else {
                continue;
            };
            let day = self.spending_day(&account.state);
            let old_leaf = account_leaf_hash(&address, &account.public_key, &account.state);
            let Some(account) = self.accounts.get_mut(&address) else {
                continue;
            };
            let state = &mut account.state;
            let old_bal = state.balance;
            let old_touched = state.last_touched_epoch;
            if day > state.current_day {
                state.current_day = day;
                state.daily_spent = Amount::ZERO;
            }
            // Checked when the record was appended; a record read back from the log was too.
            state.daily_spent = state.daily_spent.saturating_add(taken);
            state.touch(active_epoch);
            let new_touched = state.last_touched_epoch;
            let new_leaf = account_leaf_hash(&address, &account.public_key, state);
            if update_acc && new_leaf != old_leaf {
                self.state_tree.replace(Some(&old_leaf), Some(new_leaf));
            }
            self.update_dormancy_index(
                address,
                Some((old_bal, old_touched)),
                Some((old_bal, new_touched)),
            );
            if let Some(clock) = self.seal_clock {
                self.touch_legacy_activity_mem(&address, clock.epoch.0, update_acc);
            }
        }
    }
}

#[cfg(test)]
mod h3_tests {
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, Amount, EpochId, Hash32};

    use super::contract_debits;
    use crate::{LedgerState, StoredHtlc, StoredLegacyState, StoredOfflineAllowance, WalRecord};

    #[test]
    fn refused_records_do_not_charge_daily_spent_or_touch_legacy_liveness_and_debits_deduplicate() {
        let mut state = LedgerState::new();
        let alice_kp = account_keypair(&[0x11; 32]);
        let bob_kp = account_keypair(&[0x22; 32]);
        let alice = alice_kp.address();
        let bob = bob_kp.address();
        for kp in [&alice_kp, &bob_kp] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(500)),
                },
                true,
            );
        }
        state.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner: alice,
                state: StoredLegacyState::new(None, 1),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::OpenSeal {
                epoch: EpochId(50),
                time_unix: 20_000 * 86_400 + 100,
            },
            true,
        );

        // 1. Duplicate addresses in `account_updates` collapse to the final balance only once.
        let dup_record = WalRecord::UpsertPayChan {
            channel: crate::StoredPayChannel {
                channel_id: Hash32([0x01; 32]),
                payer: alice,
                payer_pubkey: alice_kp.public_key(),
                payee: bob,
                deposit: Amount::from_bits(100),
                expiry_unix: 2_000_000_000,
                closed: false,
                settled_amount: Amount::ZERO,
            },
            account_updates: vec![
                (alice, Amount::from_bits(900)),
                (alice, Amount::from_bits(900)),
            ],
            fee_burned: Amount::ZERO,
        };
        assert_eq!(
            contract_debits(&state.accounts, &dup_record),
            vec![(alice, Amount::from_bits(100))]
        );

        // 2. Refused/replayed HTLC must NOT charge daily_spent or bump legacy liveness.
        let eid = Hash32([0xAA; 32]);
        let marker = crate::htlc_opened_marker(eid.as_bytes());
        state.insert_nullifier_mem(marker, true);
        state.apply_in_memory(
            WalRecord::UpsertHtlc {
                htlc: StoredHtlc {
                    escrow_id: eid,
                    sender: alice,
                    recipient: bob,
                    amount: Amount::from_bits(200),
                    hashlock: Hash32([0x33; 32]),
                    expiry_unix: 2_000_000_000,
                    status: 0,
                    revealed_preimage: None,
                },
                account_updates: vec![(alice, Amount::from_bits(800))],
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_eq!(
            state.accounts[&alice].state.balance,
            Amount::from_bits(1_000)
        );
        assert_eq!(state.accounts[&alice].state.daily_spent, Amount::ZERO);
        assert_eq!(state.legacy_states[&alice].last_active_epoch, 1);

        // 3. Refused/replayed OfflineAllowance must NOT charge daily_spent or bump legacy liveness.
        let aid = Hash32([0xBB; 32]);
        state.record_finalized_tx(aid);
        state.apply_in_memory(
            WalRecord::UpsertOfflineAllowance {
                tx_id: aid,
                allowance: StoredOfflineAllowance {
                    allowance_id: aid,
                    owner: alice,
                    owner_pubkey: alice_kp.public_key(),
                    amount: Amount::from_bits(200),
                    pay_until_unix: 2_000_000_000,
                    claims_until_unix: 2_000_000_000,
                    paid_out: Amount::ZERO,
                    double_spent: false,
                    closed: false,
                    claims: Vec::new(),
                },
                auto_onboard_account: None,
                account_updates: vec![(alice, Amount::from_bits(800))],
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_eq!(
            state.accounts[&alice].state.balance,
            Amount::from_bits(1_000)
        );
        assert_eq!(state.accounts[&alice].state.daily_spent, Amount::ZERO);
        assert_eq!(state.legacy_states[&alice].last_active_epoch, 1);
    }
}
