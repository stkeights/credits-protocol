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

//! **The shielded pool never creates money**, checked by the ledger itself (E18).
//!
//! A shielded-pool record (`WalRecord::UpsertPqPool`) moves value between the pool and Accounts
//! and burns part of a fee. The node's pool handler already refuses any transaction that would
//! take the pool below zero or whose public amounts do not add up; this is the ledger's own,
//! independent check of the same rule, applied when a record is appended *and* when the WAL is
//! read back at start-up:
//!
//! `pool_after + sum(accounts_after) + fee_burned <= pool_before + sum(accounts_before)`
//!
//! over the Accounts the record updates. A deposit moves value from an Account into the pool, a
//! withdrawal the other way, and the fee leaves both (part burned now, the rest paid out by the
//! seal), so the total can only fall. A legacy sweep leaves the pool here and is credited to the
//! heirs by the records that follow.
//!
//! A record anchored to an already-spent transaction id is a *restatement* of the pool written
//! by WAL compaction or sent by catch-up sync (`contract_snapshot_records`): it sets the pool's
//! state on a ledger that is being rebuilt, and may therefore set any balance, but it must not
//! move an Account's balance or burn anything.

use alloc::collections::BTreeMap;
use xcr_primitives::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::wal_record::WalRecord;

/// Why a shielded-pool record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPoolNotConserved {
    pub before_bits: u128,
    pub after_bits: u128,
    pub fee_burned: Amount,
}

impl core::fmt::Display for PqPoolNotConserved {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "shielded pool record creates money: pool and Pockets held {} bits before and {} \
             after, with {} burned",
            self.before_bits,
            self.after_bits,
            self.fee_burned.bits()
        )
    }
}

impl core::error::Error for PqPoolNotConserved {}

/// Why a shielded-pool record was refused ([`LedgerState::check_pq_pool_record`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqPoolRecordRefused {
    /// The record's `tx_id` is already in `spent_nullifiers` (replay / duplicate note insertion).
    AlreadySpent(Hash32),
    /// A snapshot-only pool record ([`WalRecord::SnapshotPqPool`]) was submitted during normal replay.
    SnapshotOnlyRecord,
    /// A record restated for a spent transaction moves Account balances or burns a fee.
    RestatedWithChanges,
    /// The record would create money (or overflow `u128` summation).
    NotConserved(PqPoolNotConserved),
}

impl core::fmt::Display for PqPoolRecordRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AlreadySpent(tx_id) => {
                write!(
                    f,
                    "shielded pool record tx_id {} is already spent",
                    tx_id.to_hex()
                )
            }
            Self::SnapshotOnlyRecord => {
                f.write_str("SnapshotPqPool is only accepted during snapshot restore")
            }
            Self::RestatedWithChanges => {
                f.write_str("a restated shielded pool record moves Pocket balances or burns a fee")
            }
            Self::NotConserved(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for PqPoolRecordRefused {}

impl LedgerState {
    /// Refuses a shielded-pool record that would create money or replay a spent `tx_id`.
    /// [`WalRecord::SnapshotPqPool`] is always refused here and may only be applied via
    /// [`Self::apply_snapshot_record`]. Other records pass.
    pub fn check_pq_pool_record(&self, record: &WalRecord) -> Result<(), PqPoolRecordRefused> {
        if matches!(record, WalRecord::SnapshotPqPool { .. }) {
            return Err(PqPoolRecordRefused::SnapshotOnlyRecord);
        }
        let WalRecord::UpsertPqPool {
            tx_id,
            new_pool_balance,
            account_updates,
            fee_burned,
            ..
        } = record
        else {
            return Ok(());
        };
        if self.spent_nullifiers.contains(tx_id) {
            return Err(PqPoolRecordRefused::AlreadySpent(*tx_id));
        }
        // Updates to Accounts the ledger does not hold are not applied; the last update to an
        // Account is the one that stands.
        let mut after: BTreeMap<Address, Amount> = BTreeMap::new();
        for (address, balance) in account_updates {
            if self.accounts.contains_key(address) {
                after.insert(*address, *balance);
            }
        }
        let mut accounts_before = 0u128;
        for a in after.keys() {
            let Some(sum) = accounts_before.checked_add(self.accounts[a].state.balance.bits())
            else {
                return Err(PqPoolRecordRefused::NotConserved(PqPoolNotConserved {
                    before_bits: u128::MAX,
                    after_bits: u128::MAX,
                    fee_burned: *fee_burned,
                }));
            };
            accounts_before = sum;
        }
        let mut accounts_after = 0u128;
        for b in after.values() {
            let Some(sum) = accounts_after.checked_add(b.bits()) else {
                return Err(PqPoolRecordRefused::NotConserved(PqPoolNotConserved {
                    before_bits: u128::MAX,
                    after_bits: u128::MAX,
                    fee_burned: *fee_burned,
                }));
            };
            accounts_after = sum;
        }
        let Some(before_bits) = self.pq_pool_balance.bits().checked_add(accounts_before) else {
            return Err(PqPoolRecordRefused::NotConserved(PqPoolNotConserved {
                before_bits: u128::MAX,
                after_bits: accounts_after,
                fee_burned: *fee_burned,
            }));
        };
        let Some(after_bits) = new_pool_balance.bits().checked_add(accounts_after) else {
            return Err(PqPoolRecordRefused::NotConserved(PqPoolNotConserved {
                before_bits,
                after_bits: u128::MAX,
                fee_burned: *fee_burned,
            }));
        };
        let Some(after_plus_fee) = after_bits.checked_add(fee_burned.bits()) else {
            return Err(PqPoolRecordRefused::NotConserved(PqPoolNotConserved {
                before_bits,
                after_bits,
                fee_burned: *fee_burned,
            }));
        };
        if after_plus_fee > before_bits {
            return Err(PqPoolRecordRefused::NotConserved(PqPoolNotConserved {
                before_bits,
                after_bits,
                fee_burned: *fee_burned,
            }));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::AccountState;

    #[test]
    fn pq_pool_rejects_spent_tx_replay_and_gates_snapshot_record() {
        let mut ledger = LedgerState::new();
        let alice = Address::from_bytes([0x11; 32]);
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: PublicKey {
                    scheme: SignatureScheme::Ed25519,
                    merkle_root: Hash32([0x11; 32]),
                },
                state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(1_000)),
            },
            true,
        );

        let tx1 = Hash32([0xAA; 32]);
        let deposit = WalRecord::UpsertPqPool {
            tx_id: tx1,
            nullifiers: vec![],
            notes: vec![vec![1, 2, 3]],
            roots: vec![Hash32([0xBB; 32])],
            frontier: vec![9],
            new_pool_balance: Amount::from_bits(400),
            account_updates: vec![(alice, Amount::from_bits(600))],
            fee_burned: Amount::ZERO,
        };
        assert!(ledger.check_pq_pool_record(&deposit).is_ok());
        ledger.apply_in_memory(deposit, true);
        assert_eq!(ledger.pq_pool_balance, Amount::from_bits(400));
        assert_eq!(ledger.pq_pool_notes.len(), 1);

        // Replaying tx1 with empty account_updates and 0 fee_burned MUST be refused (no E18 bypass).
        let replay = WalRecord::UpsertPqPool {
            tx_id: tx1,
            nullifiers: vec![],
            notes: vec![vec![4, 5, 6]],
            roots: vec![],
            frontier: vec![],
            new_pool_balance: Amount::from_bits(999_999),
            account_updates: vec![],
            fee_burned: Amount::ZERO,
        };
        assert_eq!(
            ledger.check_pq_pool_record(&replay),
            Err(PqPoolRecordRefused::AlreadySpent(tx1))
        );
        ledger.apply_in_memory(replay, true);
        assert_eq!(ledger.pq_pool_balance, Amount::from_bits(400));
        assert_eq!(ledger.pq_pool_notes.len(), 1);

        // SnapshotPqPool is refused by check_pq_pool_record and apply_in_memory, accepted by apply_snapshot_record.
        let snap = WalRecord::SnapshotPqPool {
            nullifiers: vec![],
            notes: vec![vec![7, 8]],
            roots: vec![Hash32([0xCC; 32])],
            frontier: vec![10],
            pool_balance: Amount::from_bits(5_000),
        };
        assert_eq!(
            ledger.check_pq_pool_record(&snap),
            Err(PqPoolRecordRefused::SnapshotOnlyRecord)
        );
        ledger.apply_in_memory(snap.clone(), true);
        assert_eq!(ledger.pq_pool_balance, Amount::from_bits(400));
        assert!(ledger.apply_snapshot_record(snap, true));
        assert_eq!(ledger.pq_pool_balance, Amount::from_bits(5_000));
        assert_eq!(ledger.pq_pool_notes.len(), 2);
    }
}
