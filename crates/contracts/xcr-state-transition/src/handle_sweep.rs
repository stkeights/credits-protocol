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

//! Pure deterministic abandoned-handle sweep rules run at epoch seals
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #9, `docs/SELF_REGULATION.md` §3.4 `SR-12`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Abandoned-handle sweep cadence ([`HANDLE_SWEEP_EVERY_EPOCHS`]), batch
//!   cap ([`MAX_ABANDONED_HANDLES_PER_SWEEP`]), release transaction ID domain
//!   ([`HANDLE_FREED_DOMAIN`]), and deterministic release ordering run at epoch seals; any
//!   unilateral edit forks Mainnet.

use alloc::string::String;
use alloc::vec::Vec;

use xcr_consensus::ProtocolRules;
use xcr_crypto::domain_hash;
use xcr_primitives::{Amount, Hash32};
use xcr_state::{LedgerState, WalRecord};

/// Maximum abandoned handles swept in a single pass, matching
/// `xcr_state::handle_expiry::DEFAULT_MAX_ABANDONED_HANDLES_BATCH`.
pub const MAX_ABANDONED_HANDLES_PER_SWEEP: usize = 1_024;

/// How often, in epochs, a seal sweeps abandoned handles (`1,440` epochs = once per nominal day).
pub const HANDLE_SWEEP_EVERY_EPOCHS: u64 = 1_440;

/// Domain-separation tag for deterministic epoch-seal abandoned-handle release records.
pub const HANDLE_FREED_DOMAIN: &str = "XCR.HANDLE.FREED.V1";

/// Computes the deterministic release `tx_id` for freeing `name` at `next_epoch`
/// (`XCR.HANDLE.FREED.V1`).
#[inline]
pub fn handle_freed_tx_id(name: &str, next_epoch: u64) -> Hash32 {
    domain_hash(
        HANDLE_FREED_DOMAIN,
        &[name.as_bytes(), &next_epoch.to_le_bytes()],
    )
}

/// Pure deterministic result of sweeping abandoned handles at an epoch seal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbandonedHandleSweep {
    /// Handle names freed in canonical `BTreeMap` order.
    pub freed_names: Vec<String>,
    /// Exact [`WalRecord::ReleaseHandle`] records to append in order.
    pub records: Vec<WalRecord>,
}

/// Builds the exact deterministic [`WalRecord::ReleaseHandle`] records freeing abandoned handles
/// at the seal moving the network to `next_epoch` at `seal_time_unix`.
///
/// Uses [`LedgerState::abandoned_handles_with_dust_capped`] capped at
/// [`xcr_state::MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH`] handles per sweep with an epoch-derived
/// deterministic rotating cursor when `state.handles.len() > MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH`
/// (`DA-P4-HIGH-05`), guaranteeing strictly `O(log N + MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH)` work.
///
/// Returns an empty [`AbandonedHandleSweep`] when handle expiry is disabled in `rules` or
/// `next_epoch` is not a multiple of [`HANDLE_SWEEP_EVERY_EPOCHS`].
pub fn build_abandoned_handle_release_records(
    rules: &ProtocolRules,
    state: &LedgerState,
    next_epoch: u64,
    seal_time_unix: u64,
) -> AbandonedHandleSweep {
    if !rules.handle_expiry.is_on() || !next_epoch.is_multiple_of(HANDLE_SWEEP_EVERY_EPOCHS) {
        return AbandonedHandleSweep::default();
    }
    let scan_cap = xcr_state::MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH;
    let cursor_buf: Option<[u8; 2]> = if state.handles.len() > scan_cap {
        const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let cycle = next_epoch / HANDLE_SWEEP_EVERY_EPOCHS;
        let slot = (cycle % (36 * 36 + 1)) as usize;
        if slot == 0 {
            None
        } else {
            let idx = slot - 1;
            Some([ALPHABET[idx / 36], ALPHABET[idx % 36]])
        }
    } else {
        None
    };
    let cursor_str = cursor_buf
        .as_ref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let (mut freed_names, next_cursor) = state.abandoned_handles_with_dust_capped(
        next_epoch,
        seal_time_unix,
        rules.handle_expiry.total_epochs(),
        rules.state_hygiene.dust_handle_max_dormancy_epochs,
        MAX_ABANDONED_HANDLES_PER_SWEEP,
        scan_cap,
        cursor_str,
    );
    // If the rotating cursor landed past the lexicographically largest handle, wrap once from
    // the beginning of the table while keeping total scanned handles strictly bounded by `scan_cap`.
    if freed_names.is_empty() && cursor_str.is_some() && next_cursor.is_none() {
        let (wrapped, _) = state.abandoned_handles_with_dust_capped(
            next_epoch,
            seal_time_unix,
            rules.handle_expiry.total_epochs(),
            rules.state_hygiene.dust_handle_max_dormancy_epochs,
            MAX_ABANDONED_HANDLES_PER_SWEEP,
            scan_cap,
            None,
        );
        freed_names = wrapped;
    }
    let records = freed_names
        .iter()
        .map(|name| WalRecord::ReleaseHandle {
            tx_id: handle_freed_tx_id(name, next_epoch),
            name: name.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .collect();
    AbandonedHandleSweep {
        freed_names,
        records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::ToOwned;
    use alloc::vec;
    use xcr_consensus::{HandleExpiryRules, NetworkProfile, RuleSchedule};
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{AccountState, Address};
    use xcr_state::StoredOnchainHandle;

    #[test]
    fn handle_freed_tx_id_matches_canonical_domain() {
        assert_eq!(
            handle_freed_tx_id("alice", 2_880),
            domain_hash("XCR.HANDLE.FREED.V1", &[b"alice", &2_880u64.to_le_bytes()])
        );
    }

    #[test]
    fn sweep_respects_cadence_and_releases_empty_dormant_handle() {
        let mut rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .rules_at(xcr_primitives::EpochId(1));
        rules.handle_expiry = HandleExpiryRules {
            dormancy_epochs: 1_000,
            grace_epochs: 440,
        };

        let owner = Address::from_bytes([0x51; 32]);
        let mut state = LedgerState::new();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: owner,
                public_key: PublicKey {
                    scheme: SignatureScheme::Ed25519,
                    merkle_root: Hash32([0x51; 32]),
                },
                state: AccountState::new(Amount::ZERO, Amount::from_credits(10).unwrap()),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertHandle {
                tx_id: Hash32([0x61; 32]),
                handle: StoredOnchainHandle {
                    name: "dormant".to_owned(),
                    owner,
                    owner_pubkey: PublicKey {
                        scheme: SignatureScheme::Ed25519,
                        merkle_root: Hash32([0x51; 32]),
                    },
                    stealth_uri: String::new(),
                    owner_since_epoch: 0,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        // Off-cadence epoch does nothing.
        let off = build_abandoned_handle_release_records(&rules, &state, 1_441, 200_000);
        assert!(off.freed_names.is_empty());
        assert!(off.records.is_empty());

        // On-cadence epoch (1,440 >= dormancy + grace) and seal_time_unix >= 86_400 + 1_440 * 60
        // releases the handle with exact tx_id.
        let on = build_abandoned_handle_release_records(&rules, &state, 1_440, 200_000);
        assert_eq!(on.freed_names, vec!["dormant".to_owned()]);
        assert_eq!(on.records.len(), 1);
        assert_eq!(
            on.records[0],
            WalRecord::ReleaseHandle {
                tx_id: handle_freed_tx_id("dormant", 1_440),
                name: "dormant".to_owned(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            }
        );
    }
}
