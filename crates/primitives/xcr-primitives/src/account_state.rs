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

//! Instant-tap Spending Account state machine and account transition errors.

use super::*;

/// Errors produced by `Account` and `Vault` sovereign account transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    InsufficientBalance {
        available: Amount,
        requested: Amount,
    },
    DailyAccountLimitExceeded {
        remaining_today: Amount,
        requested: Amount,
    },
    InvalidNonce {
        expected: u64,
        actual: u64,
    },
    NonceOverflow,
    FeeExceedsRescueCap {
        max_fee: Amount,
        fee: Amount,
    },
    AmountOverflow,
    WithdrawalNotFound(u64),
    ZeroWithdrawalAmount,
    PendingWithdrawalLimitExceeded {
        max_pending: usize,
    },
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientBalance {
                available,
                requested,
            } => {
                write!(
                    f,
                    "insufficient balance: available {available}, requested {requested}"
                )
            }
            Self::DailyAccountLimitExceeded {
                remaining_today,
                requested,
            } => {
                write!(
                    f,
                    "daily Account tap limit exceeded: remaining {remaining_today}, requested {requested}"
                )
            }
            Self::InvalidNonce { expected, actual } => {
                write!(
                    f,
                    "invalid account nonce: expected {expected}, got {actual}"
                )
            }
            Self::NonceOverflow => f.write_str("account nonce overflow"),
            Self::FeeExceedsRescueCap { max_fee, fee } => {
                write!(
                    f,
                    "rescue fee {fee} exceeds maximum permitted rescue fee {max_fee}"
                )
            }
            Self::AmountOverflow => f.write_str("fixed-point XCR amount overflow"),
            Self::WithdrawalNotFound(id) => write!(f, "pending Vault withdrawal #{id} not found"),
            Self::ZeroWithdrawalAmount => {
                f.write_str("Vault withdrawal amount must be greater than zero")
            }
            Self::PendingWithdrawalLimitExceeded { max_pending } => {
                write!(
                    f,
                    "maximum pending Vault withdrawals ({max_pending}) reached"
                )
            }
        }
    }
}

impl core::error::Error for AccountError {}

/// Maximum base fee permitted on `AccountState::rescue_to_own_vault` when the lane base fee is at
/// or below `MAX_RESCUE_FEE_BITS / 2` (`1_000 * MIN_BASE_FEE_BITS = 10,000,000,000 bits = 0.01
/// XCR`), preventing a compromised hot `Account` key from draining balance past `daily_limit` to a
/// colluding epoch miner via an inflated rescue fee (`CONS-09`).
pub const MAX_RESCUE_FEE_BITS: u128 = 1_000 * MIN_BASE_FEE_BITS;

/// Computes the effective rescue fee ceiling for a lane currently charging `lane_base_fee_bits`:
/// `max(MAX_RESCUE_FEE_BITS, 2 * lane_base_fee_bits)` (saturating).
///
/// Preserves the `CONS-09` anti-drain cap during normal traffic while ensuring compromised-key
/// vault rescues can never deadlock if extreme congestion drives `lane_base_fee_bits` above
/// [`MAX_RESCUE_FEE_BITS`].
#[inline]
#[must_use]
pub const fn max_rescue_fee_bits_for_lane(lane_base_fee_bits: u128) -> u128 {
    let doubled = lane_base_fee_bits.saturating_mul(2);
    if doubled > MAX_RESCUE_FEE_BITS {
        doubled
    } else {
        MAX_RESCUE_FEE_BITS
    }
}

/// The daily limit of an Account the protocol opens while crediting it: a claimed stealth output,
/// held payment or drop, a cashed cheque, or a miner's reward Account. It is the same for every
/// such Account, so whoever sends the credit has no say in it. An owner who wants another limit
/// opens the Account first with a registration signed by its own key (`RegisterAccount`).
pub const DEFAULT_ACCOUNT_DAILY_LIMIT: Amount = Amount::from_bits(250 * BITS_PER_CREDIT);

const _: () = assert!(250u128.checked_mul(BITS_PER_CREDIT).is_some());

/// Instant-tap `Spending Account`, signed with an edwards25519 Schnorr key
/// (`SignatureScheme::AccountSchnorr25519`) and bounded by a daily limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountState {
    pub balance: Amount,
    pub nonce: u64,
    pub daily_spent: Amount,
    pub daily_limit: Amount,
    pub current_day: u64,
    /// Last epoch in which this account was touched (credit, debit, or state mutation).
    /// Replaces using `current_day == 0` as a dormancy/archival exemption.
    pub last_touched_epoch: EpochId,
    /// A spare 32-byte commitment, [`Hash32::ZERO`] while unset. No operation sets it yet. It
    /// is kept for an upgrade that lets an account commit to a second key (a quantum-safe
    /// escape key, or the record of a key rotation) without changing how an Account is stored
    /// or hashed into the state root: the Account leaf always commits to the slot, so setting it
    /// changes only that Account's leaf, and one proof of an Account also proves whether its slot
    /// is set.
    pub aux_commitment: Hash32,
}

impl AccountState {
    pub const fn new(balance: Amount, daily_limit: Amount) -> Self {
        Self {
            balance,
            nonce: 0,
            daily_spent: Amount::ZERO,
            daily_limit,
            current_day: 0,
            last_touched_epoch: EpochId(0),
            aux_commitment: Hash32::ZERO,
        }
    }

    /// Advances `last_touched_epoch` monotonically when `epoch` is newer than the recorded epoch.
    #[inline]
    pub const fn touch(&mut self, epoch: EpochId) {
        if epoch.0 > self.last_touched_epoch.0 {
            self.last_touched_epoch = epoch;
        }
    }

    /// Executes a 1-RTT single-owner debit, enforcing nonce sequence and daily tap cap.
    pub fn spend_fast(
        &mut self,
        total_debit: Amount,
        nonce: u64,
        day_index: u64,
    ) -> Result<(), AccountError> {
        if nonce != self.nonce {
            return Err(AccountError::InvalidNonce {
                expected: self.nonce,
                actual: nonce,
            });
        }
        let (eff_day, eff_daily_spent) = if day_index > self.current_day {
            (day_index, Amount::ZERO)
        } else {
            (self.current_day, self.daily_spent)
        };
        let remaining_today = self
            .daily_limit
            .checked_sub(eff_daily_spent)
            .unwrap_or(Amount::ZERO);
        if total_debit > remaining_today {
            return Err(AccountError::DailyAccountLimitExceeded {
                remaining_today,
                requested: total_debit,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        let next_daily = eff_daily_spent
            .checked_add(total_debit)
            .ok_or(AccountError::AmountOverflow)?;
        let next_nonce = self
            .nonce
            .checked_add(1)
            .ok_or(AccountError::NonceOverflow)?;

        self.current_day = eff_day;
        self.balance = next_balance;
        self.daily_spent = next_daily;
        self.nonce = next_nonce;
        Ok(())
    }

    /// Executes a contract or shielded-pool debit from a `Account` without incrementing the
    /// fast-path sequence `nonce` (contracts carry their own signed domain IDs), while strictly
    /// enforcing `daily_limit` and advancing `current_day`. The ledger applies this rule to every
    /// contract record that lowers an Account's balance, on the day of the seal it runs in
    /// (`xcr_state::account_spending`).
    pub fn debit_contract(
        &mut self,
        total_debit: Amount,
        day_index: u64,
    ) -> Result<(), AccountError> {
        let (eff_day, eff_daily_spent) = if day_index > self.current_day {
            (day_index, Amount::ZERO)
        } else {
            (self.current_day, self.daily_spent)
        };
        let remaining_today = self
            .daily_limit
            .checked_sub(eff_daily_spent)
            .unwrap_or(Amount::ZERO);
        if total_debit > remaining_today {
            return Err(AccountError::DailyAccountLimitExceeded {
                remaining_today,
                requested: total_debit,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        let next_daily = eff_daily_spent
            .checked_add(total_debit)
            .ok_or(AccountError::AmountOverflow)?;
        self.current_day = eff_day;
        self.balance = next_balance;
        self.daily_spent = next_daily;
        Ok(())
    }

    pub fn credit(&mut self, incoming: Amount) -> Result<(), AccountError> {
        self.balance = self
            .balance
            .checked_add(incoming)
            .ok_or(AccountError::AmountOverflow)?;
        Ok(())
    }

    /// Sweeps `amount` (paying `fee`) from this `Account` into the **same owner's** time-locked
    /// `Savings Vault` (`docs/LONG_TERM_SUSTAINABILITY.md` #25), bypassing `daily_limit` so a
    /// dormant account whose historical `daily_limit` fell below a future century's `base_fee` can
    /// always rescue its own funds into Vault custody.
    pub fn rescue_to_own_vault(
        &mut self,
        amount: Amount,
        fee: Amount,
        nonce: u64,
    ) -> Result<(), AccountError> {
        self.rescue_to_own_vault_with_lane_fee(amount, fee, nonce, 0)
    }

    /// Congestion-aware [`Self::rescue_to_own_vault`] that enforces
    /// [`max_rescue_fee_bits_for_lane`]`(lane_base_fee_bits)` so vault rescue never deadlocks
    /// during fee spikes while still capping compromised-key fee drain.
    pub fn rescue_to_own_vault_with_lane_fee(
        &mut self,
        amount: Amount,
        fee: Amount,
        nonce: u64,
        lane_base_fee_bits: u128,
    ) -> Result<(), AccountError> {
        if nonce != self.nonce {
            return Err(AccountError::InvalidNonce {
                expected: self.nonce,
                actual: nonce,
            });
        }
        if amount.is_zero() {
            return Err(AccountError::ZeroWithdrawalAmount);
        }
        let max_fee_bits = max_rescue_fee_bits_for_lane(lane_base_fee_bits);
        if fee.bits() > max_fee_bits {
            return Err(AccountError::FeeExceedsRescueCap {
                max_fee: Amount::from_bits(max_fee_bits),
                fee,
            });
        }
        let total_debit = amount
            .checked_add(fee)
            .ok_or(AccountError::AmountOverflow)?;
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        let next_nonce = self
            .nonce
            .checked_add(1)
            .ok_or(AccountError::NonceOverflow)?;
        self.balance = next_balance;
        self.nonce = next_nonce;
        Ok(())
    }
}
