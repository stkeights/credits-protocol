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

//! Wrench-attack-resistant Savings Vault timelock queue and guardian state.

use super::*;
use alloc::vec::Vec;

/// Maximum concurrent unmatured withdrawals queued inside a single `VaultState`.
pub const MAX_PENDING_VAULT_WITHDRAWALS: usize = 64;

/// Time-locked withdrawal queued inside a user's `Savings Vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWithdrawal {
    pub id: u64,
    pub destination: Address,
    pub amount: Amount,
    pub unlock_at_ms: u64,
}

/// Current schema version for [`VaultState`].
pub const VAULT_STATE_VERSION_V1: u8 = 1;

/// Wrench-attack-resistant `Savings Vault` with protocol-enforced cooling window
/// and hash-based WOTS+ guardian Merkle root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultState {
    pub version: u8,
    pub balance: Amount,
    pub timelock_ms: u64,
    pub guardian_threshold: u8,
    pub pq_guardian_root: Hash32,
    pub next_withdrawal_id: u64,
    pub pending: Vec<PendingWithdrawal>,
}

impl VaultState {
    pub const fn new(
        balance: Amount,
        timelock_ms: u64,
        guardian_threshold: u8,
        pq_guardian_root: Hash32,
    ) -> Self {
        Self {
            version: VAULT_STATE_VERSION_V1,
            balance,
            timelock_ms,
            guardian_threshold,
            pq_guardian_root,
            next_withdrawal_id: 1,
            pending: Vec::new(),
        }
    }

    /// Escrows `amount` into a time-locked withdrawal maturing at `now_ms + timelock_ms`.
    pub fn queue_withdrawal(
        &mut self,
        destination: Address,
        amount: Amount,
        now_ms: u64,
    ) -> Result<u64, AccountError> {
        if amount.is_zero() {
            return Err(AccountError::ZeroWithdrawalAmount);
        }
        if self.pending.len() >= MAX_PENDING_VAULT_WITHDRAWALS {
            return Err(AccountError::PendingWithdrawalLimitExceeded {
                max_pending: MAX_PENDING_VAULT_WITHDRAWALS,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(amount)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: amount,
                })?;
        let unlock_at_ms = now_ms
            .checked_add(self.timelock_ms)
            .ok_or(AccountError::AmountOverflow)?;
        let id = self.next_withdrawal_id;
        self.next_withdrawal_id = self
            .next_withdrawal_id
            .checked_add(1)
            .ok_or(AccountError::AmountOverflow)?;
        self.balance = next_balance;
        self.pending.push(PendingWithdrawal {
            id,
            destination,
            amount,
            unlock_at_ms,
        });
        Ok(id)
    }

    /// Cancels an unmatured withdrawal under duress/phishing recovery, restoring `Vault` funds.
    pub fn emergency_cancel(&mut self, withdrawal_id: u64) -> Result<Amount, AccountError> {
        let pos = self
            .pending
            .iter()
            .position(|w| w.id == withdrawal_id)
            .ok_or(AccountError::WithdrawalNotFound(withdrawal_id))?;
        // Add first. Removing the withdrawal and then failing the add would drop the escrowed bits.
        let next_balance = self
            .balance
            .checked_add(self.pending[pos].amount)
            .ok_or(AccountError::AmountOverflow)?;
        let cancelled = self.pending.remove(pos);
        self.balance = next_balance;
        Ok(cancelled.amount)
    }

    /// Releases all queued withdrawals whose cooling window has elapsed (`unlock_at_ms <= now_ms`).
    pub fn release_matured(&mut self, now_ms: u64) -> Vec<PendingWithdrawal> {
        let mut matured = Vec::new();
        let mut remaining = Vec::with_capacity(self.pending.len());
        for item in self.pending.drain(..) {
            if item.unlock_at_ms <= now_ms {
                matured.push(item);
            } else {
                remaining.push(item);
            }
        }
        self.pending = remaining;
        matured
    }
}
