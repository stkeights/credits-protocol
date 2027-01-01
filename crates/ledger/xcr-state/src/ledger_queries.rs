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

//! Read-only questions about ledger state: supply, counts and admission checks.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Read-only telemetry, counts, and supply reports.
//! - `[CONSENSUS-FROZEN]`: `check_deposit_filter_allowed` is consensus-enforced during transaction
//!   validation; changing its rules forks mainnet.

use xcr_crypto::{HybridKeyBundle, PublicKey, SignatureScheme};
use xcr_primitives::{Address, Amount};

use crate::ledger_state::LedgerState;
use crate::records::SupplyCheckReport;

impl LedgerState {
    /// Returns the live count of unspent `CredScript` smart vaults in `O(1)` (`u64`, `[H-01]`).
    #[inline]
    pub const fn open_script_vaults_count(&self) -> u64 {
        self.open_script_vaults_count
    }

    /// Enforces a recipient's opt-in `DepositFilter` (`min_deposit` and sender allowlist).
    pub fn check_deposit_filter_allowed(
        &self,
        sender: &Address,
        recipient: &Address,
        amount: Amount,
    ) -> Result<(), &'static str> {
        if sender == recipient {
            return Ok(());
        }
        let Some(sh) = self.deposit_filters.get(recipient) else {
            return Ok(());
        };
        if sh.allowlist.contains(sender) {
            return Ok(());
        }
        if sh.strict_allowlist_only {
            return Err(xcr_primitives::DEPOSIT_FILTER_NOT_APPROVED);
        }
        if amount < sh.min_deposit {
            return Err(xcr_primitives::DEPOSIT_FILTER_BELOW_MINIMUM);
        }
        Ok(())
    }

    /// Computes exact 128-bit sum of all live user-held, archived, swept, and contract-locked
    /// `XCR` bits for Delta-conservation check across every transaction (`O(1)`).
    ///
    /// Note: `miner_balances` is a cumulative lifetime reward ledger (never decremented on spend;
    /// spendable payouts are credited to `accounts`), so it is intentionally excluded to prevent
    /// double-counting epoch payouts.
    #[inline]
    pub const fn total_live_accounted_bits(&self) -> u128 {
        self.accounts_total_bits
            .saturating_add(self.stealth_utxos_total_bits)
            .saturating_add(self.locked_contracts_total_bits)
            .saturating_add(self.archived_total_bits)
            .saturating_add(self.dust_swept_bits)
    }

    /// Computes the exact checked 128-bit sum of all conserved supply accounted for on-chain:
    /// live accounts, stealth outputs, locked contracts, archived accounts, swept dust, and
    /// cumulative burned bits (`O(1)`).
    ///
    /// Uses checked `u128` arithmetic throughout (zero narrowing casts) so release builds can
    /// verify monetary conservation without overflow or silent saturation (`Boundary Audit P2.6`).
    /// Returns `None` if the sum would overflow `u128::MAX`.
    #[inline]
    pub const fn conserved_supply_bits(&self) -> Option<u128> {
        let Some(sum) = self
            .accounts_total_bits
            .checked_add(self.stealth_utxos_total_bits)
        else {
            return None;
        };
        let Some(sum) = sum.checked_add(self.locked_contracts_total_bits) else {
            return None;
        };
        let Some(sum) = sum.checked_add(self.archived_total_bits) else {
            return None;
        };
        let Some(sum) = sum.checked_add(self.dust_swept_bits) else {
            return None;
        };
        sum.checked_add(self.total_burned.bits())
    }

    /// Computes [`Self::conserved_supply_bits`] adjusted by signed `unsettled_fee_bits` awaiting
    /// epoch-seal settlement, using checked `u128`/`i128` arithmetic with zero narrowing casts.
    /// Returns `None` on overflow above `u128::MAX` or underflow below `0`.
    #[inline]
    pub const fn conserved_supply_bits_with_unsettled(
        &self,
        unsettled_fee_bits: i128,
    ) -> Option<u128> {
        let Some(base) = self.conserved_supply_bits() else {
            return None;
        };
        let mag = unsettled_fee_bits.unsigned_abs();
        if unsettled_fee_bits >= 0 {
            base.checked_add(mag)
        } else {
            base.checked_sub(mag)
        }
    }

    /// Produces a live supply check: supply and contract conservation breakdown (`O(1)`).
    #[inline]
    pub fn supply_check_report(&self) -> SupplyCheckReport {
        let checked_total = self
            .accounts_total_bits
            .checked_add(self.stealth_utxos_total_bits)
            .and_then(|s| s.checked_add(self.locked_contracts_total_bits))
            .and_then(|s| s.checked_add(self.archived_total_bits))
            .and_then(|s| s.checked_add(self.dust_swept_bits));
        let delta_conservation_verified =
            checked_total.is_some_and(|total| total <= self.circulating_supply.bits());
        SupplyCheckReport {
            accounts_total: Amount::from_bits(self.accounts_total_bits),
            stealth_utxos_total: Amount::from_bits(self.stealth_utxos_total_bits),
            locked_contracts_total: Amount::from_bits(self.locked_contracts_total_bits),
            archived_accounts_total: Amount::from_bits(self.archived_total_bits),
            circulating_supply: self.circulating_supply,
            total_burned: self.total_burned,
            delta_conservation_verified,
        }
    }

    /// `true` if `bundle` may be recorded for `address`: the account exists, is a hybrid account
    /// whose commitment `bundle` hashes to, and has no bundle on record yet.
    pub fn key_bundle_fits(&self, address: &Address, bundle: &HybridKeyBundle) -> bool {
        !self.key_bundles.contains_key(address)
            && self
                .accounts
                .get(address)
                .is_some_and(|p| key_bundle_matches(&p.public_key, bundle))
    }
}

/// `true` if `bundle` is the key material committed to by the hybrid account key `public_key`.
pub fn key_bundle_matches(public_key: &PublicKey, bundle: &HybridKeyBundle) -> bool {
    public_key.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
        && bundle.commitment() == public_key.merkle_root
}

#[cfg(test)]
mod supply_check_tests {
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, Amount, EpochId};

    use crate::{LedgerState, WalRecord};

    #[test]
    fn supply_check_report_detects_real_conservation_and_inflation() {
        let mut state = LedgerState::new();
        assert!(state.supply_check_report().delta_conservation_verified);

        let kp = account_keypair(&[0x44; 32]);
        state.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(10).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_credits(10).unwrap(),
                ),
            },
            true,
        );
        assert!(state.supply_check_report().delta_conservation_verified);

        // Unauthorized balance inflation past circulating_supply must fail verification!
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(11).unwrap(),
                    Amount::from_credits(11).unwrap(),
                ),
            },
            true,
        );
        assert!(!state.supply_check_report().delta_conservation_verified);
    }

    #[test]
    fn conserved_supply_bits_uses_checked_u128_i128_without_truncation() {
        let mut state = LedgerState::new();
        assert_eq!(state.conserved_supply_bits(), Some(0));
        assert_eq!(state.conserved_supply_bits_with_unsettled(0), Some(0));
        assert_eq!(state.conserved_supply_bits_with_unsettled(-1), None);

        // Values strictly exceeding `i64::MAX` must not truncate or wrap.
        let big = u128::from(u64::MAX) + 123_456_789;
        state.accounts_total_bits = big;
        state.stealth_utxos_total_bits = 1_000;
        state.locked_contracts_total_bits = 2_000;
        state.archived_total_bits = 3_000;
        state.dust_swept_bits = 4_000;
        state.total_burned = Amount::from_bits(5_000);

        let expected = big + 15_000;
        assert_eq!(state.conserved_supply_bits(), Some(expected));

        // Positive and negative unsettled fees above i64::MAX remain exact.
        let large_unsettled = i128::from(i64::MAX) + 999;
        assert_eq!(
            state.conserved_supply_bits_with_unsettled(large_unsettled),
            Some(expected + large_unsettled.unsigned_abs())
        );
        assert_eq!(
            state.conserved_supply_bits_with_unsettled(-5_000),
            Some(expected - 5_000)
        );
        // Crossing zero with a fee charge preserves total conserved bits.
        let before = state.conserved_supply_bits_with_unsettled(-5_000).unwrap();
        state.accounts_total_bits -= 8_000;
        state.total_burned = Amount::from_bits(state.total_burned.bits() + 2_000);
        let after = state
            .conserved_supply_bits_with_unsettled(-5_000 + 6_000)
            .unwrap();
        assert_eq!(after, before);

        // Overflow must return `None` rather than silently saturating.
        state.accounts_total_bits = u128::MAX;
        assert_eq!(state.conserved_supply_bits(), None);
        assert_eq!(state.conserved_supply_bits_with_unsettled(0), None);

        state.accounts_total_bits = u128::MAX - 10;
        state.stealth_utxos_total_bits = 0;
        state.locked_contracts_total_bits = 0;
        state.archived_total_bits = 0;
        state.dust_swept_bits = 0;
        state.total_burned = Amount::ZERO;
        assert_eq!(state.conserved_supply_bits(), Some(u128::MAX - 10));
        assert_eq!(
            state.conserved_supply_bits_with_unsettled(10),
            Some(u128::MAX)
        );
        assert_eq!(state.conserved_supply_bits_with_unsettled(11), None);
    }
}
