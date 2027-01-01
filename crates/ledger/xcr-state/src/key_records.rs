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

//! Who may act for an account once its key can change (WAL tag 57,
//! `docs/KEY_ROTATION_PLAN.md`, `docs/FORMAL_SPECIFICATION.md` §8.5).
//!
//! An address is the hash of the key it was opened with. An account that has changed its key,
//! or registered an escape key, has a [`KeyRecord`] instead, and from then on only the record's
//! active key may act for it ([`xcr_contracts::key_rotation::authorised_spend_key`]).
//!
//! - **Committed through the Account.** The record is not a leaf of its own: its hash
//!   ([`key_record_commitment`]) fills the Account's reserved slot, `AccountState::aux_commitment`,
//!   so the Account's leaf, and with it the state root, commits to who may act for the account.
//!   An account with no record keeps the slot at zero, as every Account did before.
//! - **It outlives the Account.** Archiving an Account keeps the record, and the archived leaf
//!   carries the slot. Any Account that is written at an address with a record, including one
//!   created again by a reward, a claim or a revival, takes the record's key and commitment
//!   ([`LedgerState::upsert_account_mem`]), so a rotated account can never answer to its first
//!   key again.
//! - **It travels.** The log keeps it ([`WalRecord::SetKeyRecord`]), compaction and catch-up
//!   sync carry it as that record, and a joining node checks each synced Account against it.
//!
//! No record exists until a signalled upgrade switches key rotation on
//! (`xcr_consensus::KeyRotationRules`); until then this module changes nothing.

use alloc::string::String;
use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_contracts::key_rotation::{AccountKeys, KeyRecord, key_record_commitment};
use xcr_contracts::wire::{Flag, Hash, Opt, Pubkey, U32};
use xcr_crypto::PublicKey;
use xcr_primitives::{Address, Hash32};

use crate::state_leaves::{handle_leaf_hash, key_record_leaf_hash};
use crate::{LedgerState, WalRecord};

/// WAL record tag for [`WalRecord::SetKeyRecord`].
pub const TAG_SET_KEY_RECORD: u8 = 57;

struct_codec! {
    /// An account's key record: its rotation count, the one key that may act for it, its
    /// escape key's root, and whether it accepts only escape-signed key changes.
    pub KeyRec for KeyRecord {
        generation: U32, active_pubkey: Pubkey, escape_root: Opt(Hash), escape_signed_only: Flag,
    }
}

impl AccountKeys for LedgerState {
    fn key_record(&self, account: &Address) -> Option<KeyRecord> {
        self.key_records.get(account).copied()
    }
}

impl LedgerState {
    /// Updates [`Self::active_pubkey_to_account`] when `key_records[account]` transitions from
    /// `old` to `new` (`CR-09`, `RA1-H1`), maintaining an order-independent `BTreeSet` of owners
    /// per derived active-key address so rotating away or rolling back one account never erases
    /// another account sharing the same active key.
    pub(crate) fn adjust_active_pubkey_index(
        &mut self,
        account: Address,
        old: Option<&KeyRecord>,
        new: Option<&KeyRecord>,
    ) {
        if let Some(old_rec) = old {
            let old_active_addr = old_rec.active_pubkey.to_address();
            if let Some(owners) = self.active_pubkey_to_account.get_mut(&old_active_addr) {
                owners.remove(&account);
                if owners.is_empty() {
                    self.active_pubkey_to_account.remove(&old_active_addr);
                }
            }
        }
        if let Some(new_rec) = new {
            self.active_pubkey_to_account
                .entry(new_rec.active_pubkey.to_address())
                .or_default()
                .insert(account);
        }
    }

    /// Rebuilds [`Self::active_pubkey_to_account`] from [`Self::key_records`] (`CR-09`, `RA1-H1`).
    pub fn rebuild_active_pubkey_index(&mut self) {
        self.active_pubkey_to_account.clear();
        for (&account, rec) in &self.key_records {
            self.active_pubkey_to_account
                .entry(rec.active_pubkey.to_address())
                .or_default()
                .insert(account);
        }
    }

    /// Resolves `pk` to its canonical genesis account address (`CR-09`, `RA1-H1`), deterministically
    /// returning the lexicographically smallest genesis account whose active key derives to
    /// `pk.to_address()` (matching [`Self::rebuild_active_pubkey_index`] identically), or
    /// `pk.to_address()` when no rotated account claims `pk`.
    #[inline]
    pub fn canonical_account_for_pubkey(&self, pk: &PublicKey) -> Address {
        let derived = pk.to_address();
        if let Some(genesis) = self
            .active_pubkey_to_account
            .get(&derived)
            .and_then(|owners| owners.iter().next().copied())
        {
            return genesis;
        }
        if !self.key_records.is_empty() && self.active_pubkey_to_account.is_empty() {
            for (&account, rec) in &self.key_records {
                if rec.active_pubkey.to_address() == derived {
                    return account;
                }
            }
        }
        derived
    }

    /// Returns `true` iff `pk` is already claimed as an active key or genesis account address by
    /// any account other than `account` (`RA1-H1`), preventing key-rotation collisions where two
    /// accounts share an `active_pubkey` or one account rotates onto another account's genesis key.
    #[inline]
    pub fn is_active_pubkey_claimed_by_other(&self, pk: &PublicKey, account: &Address) -> bool {
        let derived = pk.to_address();
        if let Some(owners) = self.active_pubkey_to_account.get(&derived) {
            if owners.iter().any(|other| other != account) {
                return true;
            }
        } else if !self.key_records.is_empty()
            && self.active_pubkey_to_account.is_empty()
            && self
                .key_records
                .iter()
                .any(|(other, rec)| other != account && rec.active_pubkey.to_address() == derived)
        {
            return true;
        }
        derived != *account
            && (self.accounts.contains_key(&derived)
                || self.key_records.contains_key(&derived)
                || self.archived_stubs.contains_key(&derived))
    }

    /// Returns the canonical authorized public key stored on `key_records` / `accounts` for
    /// `addr` (resolving through [`Self::active_pubkey_to_account`] if `addr` is the derived
    /// address of a rotated active key, `CR-09`, `RA1-H1`).
    #[inline]
    pub fn canonical_genesis_pubkey_for_account(&self, addr: &Address) -> Option<PublicKey> {
        let genesis = if let Some(g) = self
            .active_pubkey_to_account
            .get(addr)
            .and_then(|owners| owners.iter().next().copied())
        {
            g
        } else if !self.key_records.is_empty() && self.active_pubkey_to_account.is_empty() {
            self.key_records
                .iter()
                .find(|(_, rec)| rec.active_pubkey.to_address() == *addr)
                .map(|(&account, _)| account)
                .unwrap_or(*addr)
        } else {
            *addr
        };
        self.key_records
            .get(&genesis)
            .map(|r| r.active_pubkey)
            .or_else(|| self.accounts.get(&genesis).map(|sp| sp.public_key))
    }

    /// What `account`'s Account must hold in its reserved slot: the hash of its key record, or
    /// zero without one.
    pub fn key_commitment(&self, account: &Address) -> Hash32 {
        key_record_commitment(account, self.key_records.get(account))
    }

    /// Applies a [`WalRecord::SetKeyRecord`]: stores the record and brings everything that
    /// names the account's key into line with it.
    ///
    /// - The Account, if there is one, takes the record's active key and commitment.
    /// - A key bundle that is not the active key's is dropped, so the new key can publish its
    ///   own (`docs/KEY_ROTATION_PLAN.md` §4, problem 5).
    /// - Every `@name.xcr` handle the account owns names the active key from now on.
    pub(crate) fn apply_key_record_mem(
        &mut self,
        address: Address,
        record: KeyRecord,
        update_acc: bool,
    ) {
        let old_rec = self.key_records.insert(address, record);
        self.adjust_active_pubkey_index(address, old_rec.as_ref(), Some(&record));
        if update_acc {
            let old_h = old_rec.as_ref().map(|r| key_record_leaf_hash(&address, r));
            let new_h = key_record_leaf_hash(&address, &record);
            self.state_tree.replace(old_h.as_ref(), Some(new_h));
        }
        if let Some(stored) = self.accounts.get(&address).cloned() {
            self.upsert_account_mem(address, stored, update_acc);
        }
        if self
            .key_bundles
            .get(&address)
            .is_some_and(|b| !crate::ledger_queries::key_bundle_matches(&record.active_pubkey, b))
        {
            self.remove_cached_key_bundle(&address);
        }
        let owned: Vec<String> = if self.handles_by_owner_in_sync() {
            self.handles_by_owner
                .get(&address)
                .map(|names| {
                    names
                        .iter()
                        .filter(|name| {
                            self.handles.get(name.as_str()).is_some_and(|h| {
                                h.owner == address && h.owner_pubkey != record.active_pubkey
                            })
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        } else {
            self.handles
                .values()
                .filter(|h| h.owner == address && h.owner_pubkey != record.active_pubkey)
                .map(|h| h.name.clone())
                .collect()
        };
        for name in owned {
            let Some(old) = self.handles.get(&name).cloned() else {
                continue;
            };
            let mut new = old.clone();
            new.owner_pubkey = record.active_pubkey;
            if update_acc {
                self.state_tree
                    .replace(Some(&handle_leaf_hash(&old)), Some(handle_leaf_hash(&new)));
            }
            self.handles.insert(name, new);
        }
    }

    /// Snapshot records for compaction and catch-up sync: one per account with a record.
    pub fn push_key_record_snapshot(&self, out: &mut Vec<WalRecord>) {
        out.extend(
            self.key_records
                .iter()
                .map(|(&address, &record)| WalRecord::SetKeyRecord {
                    tx_id: None,
                    address,
                    record,
                    fee_burned: xcr_primitives::Amount::ZERO,
                    account_updates: Vec::new(),
                }),
        );
    }
}
