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

//! **When the network frees an `@name.xcr` handle** (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
//!
//! A handle stays with its wallet until the owner releases it. The network frees it only when
//! the wallet holding it has no XCR, in its Account or its Savings Vault, **and** has shown no
//! signed activity for the rule table's dormancy period plus its grace period (or holds at most
//! `0.01 XCR` of dust with zero signed activity for `25 years` where `SR-12` is active). A wallet
//! with funds, cold storage included, keeps its handle indefinitely without renewing.
//!
//! "Signed activity" is read from state every node already agrees on, so no new record is
//! needed to keep it:
//! - the day of the Account's latest spend (`AccountState::current_day`): every payment and
//!   every contract operation that charges the Account, fees included, sets it to the day of
//!   the seal it ran in or the payment was certified in;
//! - the epoch the owner took the handle (`StoredOnchainHandle::owner_since_epoch`);
//! - the owner's legacy-plan liveness (`StoredLegacyState::last_active_epoch`), which also
//!   counts heartbeats.
//!
//! Receiving money is not activity, but it gives the wallet a balance, which keeps the handle
//! on its own. A payment that empties the wallet is itself activity, certified at a known epoch,
//! so nodes that have applied it and nodes that have not yet both keep the handle.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_primitives::Address;

use crate::LedgerState;
use crate::records::StoredOnchainHandle;

/// Seconds in a nominal epoch, for comparing an Account's last spending day with epoch counts.
const EPOCH_SECS: u64 = 60;

/// Default maximum abandoned handles returned in a single scan pass.
pub const DEFAULT_MAX_ABANDONED_HANDLES_BATCH: usize = 1_024;

/// Maximum handles inspected in a single bounded per-epoch expiry sweep (`S2-3.6`).
pub const MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH: usize = 8_192;

/// Dust balance ceiling (`0.01 XCR` = `BITS_PER_CHIP` = `10^10 bits`): a handle whose owner wallet
/// holds at most this dust amount and shows zero signed activity for `dust_max_dormancy_epochs`
/// (`25 years`) is freed (`docs/SELF_REGULATION.md` §3.4 `SR-12`), preventing dust from locking
/// handles for a millennium while wallets holding `> 0.01 XCR` keep their handles forever.
pub const DUST_HANDLE_BALANCE_CEILING_BITS: u128 = xcr_primitives::BITS_PER_CHIP;

impl LedgerState {
    /// Total XCR (in bits) held across `owner`'s Account, Savings Vault (including pending
    /// withdrawals), miner balance, open HTLCs, open payment channels, active order-book bids,
    /// and cold-archived Account stubs.
    ///
    /// Runs in `O(log N)` using [`Self::account_locked_contract_bits`] (`S2-3.6`), falling back
    /// to scanning open contracts only if contract maps were mutated directly outside
    /// [`Self::apply_in_memory`] / [`Self::recompute_state_tree`].
    pub fn wallet_xcr_bits(&self, owner: &Address) -> u128 {
        let locked_override = self.account_locked_index_in_sync().then(|| {
            self.account_locked_contract_bits
                .get(owner)
                .copied()
                .unwrap_or(0)
        });
        self.wallet_xcr_bits_with_locked(owner, locked_override)
    }

    fn wallet_xcr_bits_with_locked(&self, owner: &Address, locked_override: Option<u128>) -> u128 {
        let mut total = self
            .accounts
            .get(owner)
            .map_or(0u128, |p| p.state.balance.bits());
        if let Some(v) = self.vaults.get(owner) {
            total = total.saturating_add(v.balance.bits());
            for w in &v.pending {
                total = total.saturating_add(w.amount.bits());
            }
        }
        if let Some(s) = self.archived_stubs.get(owner) {
            total = total.saturating_add(s.archived_bits);
        }
        if let Some(m) = self.miner_balances.get(owner) {
            total = total.saturating_add(m.bits());
        }
        if let Some(locked) = locked_override {
            return total.saturating_add(locked);
        }
        for h in self.htlcs.values() {
            if h.status == 0 && &h.sender == owner {
                total = total.saturating_add(h.amount.bits());
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed && &ch.payer == owner {
                total = total.saturating_add(ch.deposit.bits());
            }
        }
        for o in self.book_orders.values() {
            if !o.closed && o.remaining_units > 0 && &o.maker == owner {
                total = total.saturating_add(o.escrowed_xcr.bits());
            }
        }
        total
    }

    fn aggregate_locked_contract_bits(&self) -> BTreeMap<Address, u128> {
        let mut locked = BTreeMap::new();
        for h in self.htlcs.values() {
            if h.status == 0 {
                let entry = locked.entry(h.sender).or_insert(0u128);
                *entry = entry.saturating_add(h.amount.bits());
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                let entry = locked.entry(ch.payer).or_insert(0u128);
                *entry = entry.saturating_add(ch.deposit.bits());
            }
        }
        for o in self.book_orders.values() {
            if !o.closed && o.remaining_units > 0 {
                let entry = locked.entry(o.maker).or_insert(0u128);
                *entry = entry.saturating_add(o.escrowed_xcr.bits());
            }
        }
        locked
    }

    /// Whether `owner` holds any XCR across its Account, Vault, miner balance, open contracts, or
    /// cold-archived stub.
    pub fn wallet_holds_xcr(&self, owner: &Address) -> bool {
        self.wallet_xcr_bits(owner) > 0
    }

    /// Whether the handle `name` is due to be freed at a seal of `epoch` carrying
    /// `seal_time_unix`: its wallet holds no XCR and has shown no signed activity for
    /// `inactive_epochs` (dormancy plus grace). `false` for a handle that does not exist.
    pub fn handle_is_abandoned(
        &self,
        name: &str,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
    ) -> bool {
        self.handle_is_abandoned_with_dust(name, epoch, seal_time_unix, inactive_epochs, 0)
    }

    /// [`Self::handle_is_abandoned`] extended with the `25-year` dust-parking horizon
    /// (`dust_max_dormancy_epochs`, `SR-12`).
    pub fn handle_is_abandoned_with_dust(
        &self,
        name: &str,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
        dust_max_dormancy_epochs: u64,
    ) -> bool {
        let Some(handle) = self.handles.get(name) else {
            return false;
        };
        self.handle_entry_is_abandoned_with_dust(
            handle,
            epoch,
            seal_time_unix,
            inactive_epochs,
            dust_max_dormancy_epochs,
        )
    }

    fn handle_entry_is_abandoned_with_dust_and_locked(
        &self,
        handle: &StoredOnchainHandle,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
        dust_max_dormancy_epochs: u64,
        locked_override: Option<u128>,
    ) -> bool {
        let owner = handle.owner;
        let held_bits = self.wallet_xcr_bits_with_locked(&owner, locked_override);
        let required_inactive = if held_bits == 0 {
            inactive_epochs
        } else if dust_max_dormancy_epochs > 0 && held_bits <= DUST_HANDLE_BALANCE_CEILING_BITS {
            dust_max_dormancy_epochs.max(inactive_epochs)
        } else {
            return false;
        };
        let last_active_epoch = self
            .legacy_states
            .get(&owner)
            .map_or(0, |l| l.last_active_epoch)
            .max(handle.owner_since_epoch);
        if epoch < last_active_epoch.saturating_add(required_inactive) {
            return false;
        }
        // The Account's latest spend happened at the latest at the end of its day.
        let last_spend_ends_unix = self.accounts.get(&owner).map_or(0, |p| {
            p.state.current_day.saturating_add(1).saturating_mul(86_400)
        });
        seal_time_unix
            >= last_spend_ends_unix.saturating_add(required_inactive.saturating_mul(EPOCH_SECS))
    }

    fn handle_entry_is_abandoned_with_dust(
        &self,
        handle: &StoredOnchainHandle,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
        dust_max_dormancy_epochs: u64,
    ) -> bool {
        let locked_override = self.account_locked_index_in_sync().then(|| {
            self.account_locked_contract_bits
                .get(&handle.owner)
                .copied()
                .unwrap_or(0)
        });
        self.handle_entry_is_abandoned_with_dust_and_locked(
            handle,
            epoch,
            seal_time_unix,
            inactive_epochs,
            dust_max_dormancy_epochs,
            locked_override,
        )
    }

    /// Up to [`DEFAULT_MAX_ABANDONED_HANDLES_BATCH`] handles due to be freed at a seal of `epoch`
    /// carrying `seal_time_unix` ([`Self::handle_is_abandoned`]), in name order.
    pub fn abandoned_handles(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
    ) -> Vec<String> {
        self.abandoned_handles_with_dust(
            epoch,
            seal_time_unix,
            inactive_epochs,
            0,
            DEFAULT_MAX_ABANDONED_HANDLES_BATCH,
        )
    }

    /// Up to `max_batch` handles due to be freed at a seal of `epoch` carrying `seal_time_unix`
    /// under both empty-wallet dormancy (`inactive_epochs`) and dust-wallet dormancy
    /// (`dust_max_dormancy_epochs`, `SR-12`), in name order.
    ///
    /// Uses [`Self::account_locked_contract_bits`] (`O(log N)` per handle) or a single pre-pass
    /// aggregation if the index is out of sync, eliminating quadratic
    /// `O(|handles| * (|htlcs| + |pay_channels| + |book_orders|))` scans (`S2-3.6`).
    pub fn abandoned_handles_with_dust(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
        dust_max_dormancy_epochs: u64,
        max_batch: usize,
    ) -> Vec<String> {
        let (out, _) = self.abandoned_handles_with_dust_capped(
            epoch,
            seal_time_unix,
            inactive_epochs,
            dust_max_dormancy_epochs,
            max_batch,
            usize::MAX,
            None,
        );
        out
    }

    /// Bounded cursor-paginated variant of [`Self::abandoned_handles_with_dust`] (`S2-3.6`),
    /// inspecting at most `max_handles_per_epoch` handles strictly after `cursor` (in canonical
    /// name order) and returning `(abandoned_names, next_cursor)`.
    #[allow(clippy::too_many_arguments)]
    pub fn abandoned_handles_with_dust_capped(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
        dust_max_dormancy_epochs: u64,
        max_batch: usize,
        max_handles_per_epoch: usize,
        cursor: Option<&str>,
    ) -> (Vec<String>, Option<String>) {
        if max_batch == 0 || max_handles_per_epoch == 0 || self.handles.is_empty() {
            return (Vec::new(), None);
        }
        let indexed_locked = self.account_locked_index_in_sync();
        let mut fallback_locked: Option<BTreeMap<Address, u128>> = None;
        let range = match cursor {
            Some(c) => self
                .handles
                .range::<str, _>((core::ops::Bound::Excluded(c), core::ops::Bound::Unbounded)),
            None => self.handles.range::<str, _>(..),
        };
        let mut out = Vec::new();
        let mut scanned = 0usize;
        let mut last_seen: Option<&str> = None;

        for (name, h) in range {
            if out.len() >= max_batch || scanned >= max_handles_per_epoch {
                break;
            }
            scanned += 1;
            last_seen = Some(name.as_str());
            if epoch < h.owner_since_epoch.saturating_add(inactive_epochs) {
                continue;
            }
            let locked = if indexed_locked {
                self.account_locked_contract_bits
                    .get(&h.owner)
                    .copied()
                    .unwrap_or(0)
            } else {
                let agg =
                    fallback_locked.get_or_insert_with(|| self.aggregate_locked_contract_bits());
                agg.get(&h.owner).copied().unwrap_or(0)
            };
            if self.handle_entry_is_abandoned_with_dust_and_locked(
                h,
                epoch,
                seal_time_unix,
                inactive_epochs,
                dust_max_dormancy_epochs,
                Some(locked),
            ) {
                out.push(h.name.clone());
            }
        }
        let next_cursor = if scanned >= max_handles_per_epoch || out.len() >= max_batch {
            last_seen.map(String::from)
        } else {
            None
        };
        (out, next_cursor)
    }
}

#[cfg(test)]
mod state_10_tests {
    use super::*;
    use crate::archival::ArchivedAccountStub;
    use crate::records::StoredOnchainHandle;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::Hash32;

    #[test]
    fn archived_account_with_balance_retains_handle_state_10() {
        let mut st = LedgerState::new();
        let owner = Address::from_bytes([0x88; 32]);
        st.handles.insert(
            "alice".to_owned(),
            StoredOnchainHandle {
                name: "alice".to_owned(),
                owner,
                owner_pubkey: PublicKey {
                    scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                    merkle_root: Hash32([0x88; 32]),
                },
                stealth_uri: String::new(),
                owner_since_epoch: 1,
            },
        );
        assert!(!st.wallet_holds_xcr(&owner));
        assert!(st.handle_is_abandoned("alice", 100_000, 10_000_000, 1_000));

        st.archived_stubs.insert(
            owner,
            ArchivedAccountStub {
                nonce_floor: 5,
                outstanding: 1,
                archived_bits: 50_000,
            },
        );
        assert!(st.wallet_holds_xcr(&owner));
        assert!(!st.handle_is_abandoned("alice", 100_000, 10_000_000, 1_000));
        assert!(st.abandoned_handles(100_000, 10_000_000, 1_000).is_empty());
    }
}
