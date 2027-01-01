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

//! Pure deterministic legacy estate distribution and per-epoch legacy policy advancement
//! (`docs/CONSENSUS_PONC.md` §4.2.2, `docs/LONG_TERM_SUSTAINABILITY.md` #19).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Deterministic `share_bps` estate splitting, recipient payout routing,
//!   finalization record emission, and per-epoch legacy advances must conserve balances
//!   bit-for-bit identically on every node; any unilateral edit forks Mainnet.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::ProtocolRules;
use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, LegacyAllocation, VaultState};
use xcr_state::{LedgerState, StoredHeldPayment, WalRecord};

use crate::estate_cascade::{
    EstateCascadeOutput, EstateOverlay, StealthAnnouncement, close_due_estate_windows_records_in,
    is_stealth_allocation, open_estate_escrow_record_in, pay_estate_records_in,
};
use crate::{MAX_SWEEP_ITEMS_PER_SEAL, Outcome};

/// Domain-separation tag for direct held-payment onboarding payouts on estates without a claim
/// window.
pub const LEGACY_HELD_PAYOUT_DOMAIN: &str = "XCR.LEGACY.HELD_PAYOUT.V1";
/// Domain-separation tag for direct Account credit batches on estates without a claim window.
pub const LEGACY_DIRECT_POCKETS_DOMAIN: &str = "XCR.LEGACY.DIRECT_POCKETS.V1";
/// Domain-separation tag for one-time stealth output payouts from an estate.
pub const LEGACY_STEALTH_PAYOUT_DOMAIN: &str = "XCR.LEGACY.STEALTH_PAYOUT.V1";
/// Domain-separation tag for non-mutating legacy finalization receipt identifiers.
pub const LEGACY_FINALIZE_DOMAIN: &str = "XCR.LEGACY.FINALIZE.V1";
/// Domain-separation tag for mutating legacy finalization execution transaction identifiers.
pub const LEGACY_FINALIZE_EXEC_DOMAIN: &str = "XCR.LEGACY.FINALIZE_EXEC.V1";
/// Domain-separation tag for per-asset native token split records during legacy finalization.
pub const LEGACY_TOKEN_SPLIT_DOMAIN: &str = "XCR.LEGACY.TOKEN_SPLIT.V1";
/// Domain-separation tag for indivisible 1-of-1 deed transfer records during legacy finalization.
pub const LEGACY_DEED_TRANSFER_DOMAIN: &str = "XCR.LEGACY.DEED_TRANSFER.V1";

/// Computes the deterministic held-payment claim id for allocation `idx` (`XCR.LEGACY.HELD_PAYOUT.V1`).
#[inline]
pub fn legacy_held_payout_id(tx_anchor: &Hash32, idx: usize) -> Hash32 {
    domain_hash(
        LEGACY_HELD_PAYOUT_DOMAIN,
        &[tx_anchor.as_bytes(), &(idx as u32).to_le_bytes()],
    )
}

/// Computes the deterministic `tx_id` for direct Account credit batches (`XCR.LEGACY.DIRECT_POCKETS.V1`).
#[inline]
pub fn legacy_direct_pockets_tx_id(tx_anchor: &Hash32) -> Hash32 {
    domain_hash(LEGACY_DIRECT_POCKETS_DOMAIN, &[tx_anchor.as_bytes()])
}

/// Computes the deterministic `tx_id` for stealth share payout `idx` (`XCR.LEGACY.STEALTH_PAYOUT.V1`).
#[inline]
pub fn legacy_stealth_payout_tx_id(tx_anchor: &Hash32, idx: usize) -> Hash32 {
    domain_hash(
        LEGACY_STEALTH_PAYOUT_DOMAIN,
        &[tx_anchor.as_bytes(), &(idx as u32).to_le_bytes()],
    )
}

/// Computes the deterministic status id for a non-mutating legacy finalization answer
/// (`XCR.LEGACY.FINALIZE.V1`).
#[inline]
pub fn legacy_finalize_status_id(target_owner: &Address, finalized_epoch: Option<u64>) -> Hash32 {
    match finalized_epoch {
        Some(ep) => domain_hash(
            LEGACY_FINALIZE_DOMAIN,
            &[target_owner.as_bytes(), &ep.to_le_bytes()],
        ),
        None => domain_hash(LEGACY_FINALIZE_DOMAIN, &[target_owner.as_bytes()]),
    }
}

/// Computes the deterministic execution `tx_id` for finalizing `target_owner`'s estate at
/// `active_epoch` with `total_xcr` (`XCR.LEGACY.FINALIZE_EXEC.V1`).
#[inline]
pub fn legacy_finalize_exec_tx_id(
    target_owner: &Address,
    active_epoch: EpochId,
    total_xcr: Amount,
) -> Hash32 {
    domain_hash(
        LEGACY_FINALIZE_EXEC_DOMAIN,
        &[
            target_owner.as_bytes(),
            &active_epoch.0.to_le_bytes(),
            &total_xcr.bits().to_le_bytes(),
        ],
    )
}

/// Computes the deterministic `tx_id` for splitting `asset_id` during legacy finalization
/// (`XCR.LEGACY.TOKEN_SPLIT.V1`).
#[inline]
pub fn legacy_token_split_tx_id(dist_tx_id: &Hash32, asset_id: &Hash32) -> Hash32 {
    domain_hash(
        LEGACY_TOKEN_SPLIT_DOMAIN,
        &[dist_tx_id.as_bytes(), asset_id.as_bytes()],
    )
}

/// Computes the deterministic `tx_id` for transferring `deed_id` during legacy finalization
/// (`XCR.LEGACY.DEED_TRANSFER.V1`).
#[inline]
pub fn legacy_deed_transfer_tx_id(dist_tx_id: &Hash32, deed_id: &Hash32) -> Hash32 {
    domain_hash(
        LEGACY_DEED_TRANSFER_DOMAIN,
        &[dist_tx_id.as_bytes(), deed_id.as_bytes()],
    )
}

/// Builds the [`WalRecord`] that pays `share` into allocation `idx`'s one-time stealth output
/// along with its [`StealthAnnouncement`] metadata.
pub fn pay_stealth_share_record(
    tx_anchor: Hash32,
    idx: usize,
    alloc: &LegacyAllocation,
    share: Amount,
) -> (WalRecord, (Address, StealthAnnouncement)) {
    let sub_tx = legacy_stealth_payout_tx_id(&tx_anchor, idx);
    let record = WalRecord::RecordFastFinality {
        tx_id: sub_tx,
        sender: Address::from_bytes([0u8; 32]),
        new_nonce: 0,
        new_balance: Amount::ZERO,
        new_daily_spent: Amount::ZERO,
        day_index: 0,
        recipient_stealth: alloc.destination,
        stealth_amount: share,
        fee_worker: Amount::ZERO,
        fee_burned: Amount::ZERO,
        nullifier: None,
        epoch: EpochId(0),
    };
    let ann = (
        alloc.ephemeral_pub,
        alloc.view_tag,
        alloc.kem_ciphertext.clone(),
    );
    (record, (alloc.destination, ann))
}

/// Builds the [`WalRecord`] that writes `held` (an estate share waiting for its heir, or closed
/// on take-back) under `tx_id`.
pub fn held_share_record(tx_id: Hash32, held: StoredHeldPayment) -> WalRecord {
    WalRecord::UpsertHeldFundsOrBurn {
        tx_id,
        held_payment: Some(held),
        drop_entry: None,
        auto_onboard_account: None,
        asset_supply_update: None,
        asset_updates: Vec::new(),
        account_updates: Vec::new(),
        total_burned_delta: Amount::ZERO,
    }
}

/// Zero-clone internal core of [`distribute_to_legacy_allocations_records`] reading balances
/// through `overlay`.
pub(crate) fn distribute_to_legacy_allocations_records_in(
    tx_anchor: Hash32,
    deceased_owner: Address,
    allocations: &[LegacyAllocation],
    splits: Vec<(Address, Amount)>,
    overlay: &EstateOverlay<'_>,
) -> EstateCascadeOutput {
    let mut out = EstateCascadeOutput::default();
    let mut direct_account_credits: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut held_onboards: Vec<(Hash32, StoredHeldPayment)> = Vec::new();

    for (idx, (alloc, (_dest_addr, share_amt))) in allocations.iter().zip(splits).enumerate() {
        if share_amt.is_zero() {
            continue;
        }
        if is_stealth_allocation(alloc) {
            let (rec, ann) = pay_stealth_share_record(tx_anchor, idx, alloc, share_amt);
            out.records.push(rec);
            out.new_announcements.push(ann);
        } else if let Some(cur) = direct_account_credits
            .get(&alloc.destination)
            .copied()
            .or_else(|| overlay.account_balance(&alloc.destination))
        {
            direct_account_credits.insert(alloc.destination, cur.saturating_add(share_amt));
        } else {
            let claim_id = legacy_held_payout_id(&tx_anchor, idx);
            held_onboards.push((
                claim_id,
                StoredHeldPayment {
                    claim_id,
                    sender: deceased_owner,
                    recipient: alloc.destination,
                    amount: share_amt,
                    expiry_unix: u64::MAX,
                    closed: false,
                },
            ));
        }
    }

    if !direct_account_credits.is_empty() {
        let credit_tx = legacy_direct_pockets_tx_id(&tx_anchor);
        out.records.push(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: credit_tx,
            oracle_report: None,
            free_slot: None,
            account_updates: direct_account_credits.into_iter().collect(),
            fee_burned: Amount::ZERO,
        });
    }
    for (claim_id, hp) in held_onboards {
        out.records.push(held_share_record(claim_id, hp));
    }

    out
}

/// Builds the deterministic [`WalRecord`]s and stealth announcements crediting `splits` across
/// `allocations` (used for estates without an open claim window).
pub fn distribute_to_legacy_allocations_records(
    tx_anchor: Hash32,
    deceased_owner: Address,
    allocations: &[LegacyAllocation],
    splits: Vec<(Address, Amount)>,
    state: &LedgerState,
) -> EstateCascadeOutput {
    let overlay = EstateOverlay::new(state);
    distribute_to_legacy_allocations_records_in(
        tx_anchor,
        deceased_owner,
        allocations,
        splits,
        &overlay,
    )
}

/// Whether `owner` holds XCR in its Account or Safety Vault (including queued withdrawals).
fn holds_xcr(state: &LedgerState, owner: &Address) -> bool {
    state
        .accounts
        .get(owner)
        .is_some_and(|p| !p.state.balance.is_zero())
        || state
            .vaults
            .get(owner)
            .is_some_and(|v| !v.balance.is_zero() || v.pending.iter().any(|w| !w.amount.is_zero()))
}

/// The owners whose estates the seal opening `next_epoch` pays out: plans whose grace window has
/// ended (selected in `O(log N + k_due)` via [`LedgerState::legacies_ready_to_finalize_capped`]),
/// and finalized estates that have received XCR since (`S2-3.6`, `DA-P4-HIGH-04` via
/// [`LedgerState::finalized_legacy_with_xcr`]).
pub fn estates_due_at(state: &LedgerState, next_epoch: EpochId) -> Vec<Address> {
    let mut due: BTreeSet<Address> = state
        .legacies_ready_to_finalize_capped(next_epoch.0, MAX_SWEEP_ITEMS_PER_SEAL)
        .into_iter()
        .map(|(owner, _)| owner)
        .collect();
    let candidate_owners = if state.finalized_legacy_indices_in_sync() {
        &state.finalized_legacy_with_xcr
    } else {
        &state.finalized_legacy_owners
    };
    for &owner in candidate_owners {
        if due.len() >= MAX_SWEEP_ITEMS_PER_SEAL {
            break;
        }
        if let Some(st) = state.legacy_states.get(&owner)
            && st.is_finalized()
            && st.policy.is_some()
            && holds_xcr(state, &owner)
        {
            due.insert(owner);
        }
    }
    due.into_iter().collect()
}

/// Pure deterministic result of finalizing a single owner's legacy estate distribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizeLegacyResult {
    pub records: Vec<WalRecord>,
    pub new_announcements: Vec<(Address, StealthAnnouncement)>,
    pub accepted: bool,
    pub mutated: bool,
    pub tx_id: Hash32,
    pub total_xcr: Amount,
    pub message: String,
}

/// Zero-clone internal core of [`finalize_legacy_distribution_records`] operating directly on
/// `overlay` and applying every emitted record into `overlay`.
pub(crate) fn finalize_legacy_distribution_records_in(
    rules: &ProtocolRules,
    target_owner: &Address,
    overlay: &mut EstateOverlay<'_>,
    active_epoch: EpochId,
) -> FinalizeLegacyResult {
    let Some(mut st) = overlay.legacy_state(target_owner).cloned() else {
        return FinalizeLegacyResult {
            records: Vec::new(),
            new_announcements: Vec::new(),
            accepted: false,
            mutated: false,
            tx_id: legacy_finalize_status_id(target_owner, None),
            total_xcr: Amount::ZERO,
            message: "no Legacy Split state found for account".to_owned(),
        };
    };
    let Some(policy) = st.policy.clone() else {
        return FinalizeLegacyResult {
            records: Vec::new(),
            new_announcements: Vec::new(),
            accepted: false,
            mutated: false,
            tx_id: legacy_finalize_status_id(target_owner, None),
            total_xcr: Amount::ZERO,
            message: "account has no active LegacySplitPolicy".to_owned(),
        };
    };

    let account_bal = overlay
        .account_balance(target_owner)
        .unwrap_or(Amount::ZERO);
    let vault_total = overlay.vault(target_owner).map_or(Amount::ZERO, |v| {
        v.pending
            .iter()
            .fold(v.balance, |acc, w| acc.saturating_add(w.amount))
    });
    let total_xcr = account_bal.saturating_add(vault_total);

    if st.is_finalized() && total_xcr.is_zero() {
        return FinalizeLegacyResult {
            records: Vec::new(),
            new_announcements: Vec::new(),
            accepted: true,
            mutated: false,
            tx_id: legacy_finalize_status_id(target_owner, Some(st.finalized_epoch.unwrap_or(0))),
            total_xcr: Amount::ZERO,
            message: "Legacy Split distribution already finalized".to_owned(),
        };
    }
    if !st.is_finalized() && !st.can_finalize(active_epoch.0) {
        return FinalizeLegacyResult {
            records: Vec::new(),
            new_announcements: Vec::new(),
            accepted: false,
            mutated: false,
            tx_id: legacy_finalize_status_id(target_owner, None),
            total_xcr: Amount::ZERO,
            message: "grace window has not completed yet".to_owned(),
        };
    }

    let first_finalization = !st.is_finalized();
    let dist_tx_id = legacy_finalize_exec_tx_id(target_owner, active_epoch, total_xcr);
    let mut records = Vec::new();

    // 1. Zero out deceased owner's Account and Safety Vault in one record.
    if overlay.vault(target_owner).is_some() || !account_bal.is_zero() {
        let tl = overlay.vault(target_owner).map_or(0, |v| v.timelock_ms);
        let cleared_vault = VaultState::new(Amount::ZERO, tl, 0, Hash32::ZERO);
        let account_updates = if overlay.account_exists(target_owner) {
            vec![(*target_owner, Amount::ZERO)]
        } else {
            Vec::new()
        };
        let rec = WalRecord::UpsertVaultState {
            tx_id: Some(dist_tx_id),
            owner: *target_owner,
            vault: cleared_vault,
            account_updates,
            fee_burned: Amount::ZERO,
        };
        overlay.apply_record(&rec);
        records.push(rec);
    }

    if first_finalization {
        st.finalized_epoch = Some(active_epoch.0);
        let legacy_rec = WalRecord::UpsertLegacyState {
            owner: *target_owner,
            state: st,
        };
        overlay.apply_record(&legacy_rec);
        records.push(legacy_rec);

        if let Some(escrow_rec) =
            open_estate_escrow_record_in(rules, overlay, target_owner, &policy, active_epoch)
        {
            overlay.apply_record(&escrow_rec);
            records.push(escrow_rec);
        }
    }

    // 2. Distribute 100% of divisible XCR across heirs (respecting claim window if open/closed).
    let mut new_announcements = Vec::new();
    if !total_xcr.is_zero() {
        let paid = pay_estate_records_in(dist_tx_id, *target_owner, &policy, total_xcr, overlay);
        records.extend(paid.records);
        new_announcements = paid.new_announcements;
    }

    // 3. Distribute 100% of native Token balances by exact proportional basis points across
    //    claimable non-stealth heirs (`08 HIGH-03`): stealth allocations pay to one-time stealth
    //    addresses that cannot sign `SendToken`, so tokens must NEVER be burned onto stealth
    //    destinations. If every allocation is stealth-only, tokens remain safely on `target_owner`.
    let claimable_heirs: Vec<&LegacyAllocation> = policy
        .allocations
        .iter()
        .filter(|a| !is_stealth_allocation(a))
        .collect();
    let total_claimable_bps: u128 = claimable_heirs
        .iter()
        .map(|a| u128::from(a.share_bps))
        .sum();
    if total_claimable_bps > 0 {
        let owned_assets = overlay.owned_assets(target_owner);
        for (asset_id, units) in owned_assets {
            let total_units = u128::from(units);
            let mut shares: Vec<u128> = Vec::with_capacity(claimable_heirs.len());
            let mut allocated = 0u128;
            for alloc in &claimable_heirs {
                let share = total_units
                    .saturating_mul(u128::from(alloc.share_bps))
                    .checked_div(total_claimable_bps)
                    .unwrap_or(0);
                allocated = allocated.saturating_add(share);
                shares.push(share);
            }
            if let Some(first) = shares.first_mut() {
                *first = first.saturating_add(total_units.saturating_sub(allocated));
            }
            let mut updates_map: BTreeMap<Address, u64> = BTreeMap::from([(*target_owner, 0)]);
            for (alloc, share_units) in claimable_heirs.iter().zip(shares) {
                if share_units == 0 {
                    continue;
                }
                let cur = updates_map
                    .get(&alloc.destination)
                    .copied()
                    .unwrap_or_else(|| overlay.asset_balance(&alloc.destination, &asset_id));
                updates_map.insert(
                    alloc.destination,
                    cur.saturating_add(u64::try_from(share_units).unwrap_or(u64::MAX)),
                );
            }
            let balance_updates: Vec<(Address, Hash32, u64)> = updates_map
                .into_iter()
                .map(|(addr, u)| (addr, asset_id, u))
                .collect();
            let tok_tx = legacy_token_split_tx_id(&dist_tx_id, &asset_id);
            let rec = WalRecord::UpsertToken {
                tx_id: tok_tx,
                asset: None,
                balance_updates,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            overlay.apply_record(&rec);
            records.push(rec);
        }
    }

    // 4. Transfer indivisible 1-of-1 Deeds to a claimable non-stealth heir (`08 HIGH-03`):
    //    prefer `policy.deeds_recipient_index` when non-stealth, otherwise fall back to the first
    //    claimable non-stealth heir rather than stranding the deed at an unspendable stealth address.
    if first_finalization
        && let Some(deed_recipient) = policy
            .allocations
            .get(policy.deeds_recipient_index as usize)
            .filter(|a| !is_stealth_allocation(a))
            .or_else(|| claimable_heirs.first().copied())
            .map(|a| a.destination)
    {
        let owned_deeds = overlay.owned_deeds(target_owner);
        for mut deed in owned_deeds {
            deed.owner = deed_recipient;
            let deed_tx = legacy_deed_transfer_tx_id(&dist_tx_id, &deed.deed_id);
            let rec = WalRecord::UpsertDeedOrEndorsement {
                tx_id: deed_tx,
                deed: Some(deed),
                endorsement: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            overlay.apply_record(&rec);
            records.push(rec);
        }
    }

    FinalizeLegacyResult {
        records,
        new_announcements,
        accepted: true,
        mutated: true,
        tx_id: dist_tx_id,
        total_xcr,
        message: format!(
            "finalized Legacy Split distribution of {} across {} recipient(s)",
            total_xcr.format_symbolic(),
            policy.allocations.len()
        ),
    }
}

/// Pure deterministic finalization (or late-inflow sweep) of `target_owner`'s legacy estate at
/// `active_epoch`, emitting the exact [`WalRecord`] sequence and stealth announcements without
/// touching disk.
pub fn finalize_legacy_distribution_records(
    rules: &ProtocolRules,
    target_owner: &Address,
    state: &LedgerState,
    active_epoch: EpochId,
) -> FinalizeLegacyResult {
    let mut overlay = EstateOverlay::new(state);
    finalize_legacy_distribution_records_in(rules, target_owner, &mut overlay, active_epoch)
}

/// Pure deterministic per-epoch advancement of all due legacy policies and estate claim windows
/// at `next_epoch` (`docs/CONSENSUS_PONC.md` §4.2.2).
///
/// An estate whose owner holds a live Account is finalized only when `reserved` contains that
/// owner's Account; owners without a live Account finalize unconditionally.
pub fn advance_legacy_policies_records(
    chain: &ChainDomain,
    rules: &ProtocolRules,
    state: &LedgerState,
    next_epoch: EpochId,
    reserved: &BTreeSet<Address>,
) -> EstateCascadeOutput {
    let mut overlay = EstateOverlay::new(state);
    let mut out = EstateCascadeOutput::default();

    let due_claims: Vec<Address> = state
        .legacies_ready_for_claim_capped(next_epoch.0, MAX_SWEEP_ITEMS_PER_SEAL)
        .into_iter()
        .map(|(owner, _)| owner)
        .collect();
    for owner in due_claims {
        if let Outcome::Write(change) = crate::inheritance::begin_claim(&owner, state, next_epoch) {
            for rec in change.records {
                overlay.apply_record(&rec);
                out.records.push(rec);
            }
        }
    }

    let due_finalizations: Vec<Address> = overlay
        .due_estates(next_epoch)
        .into_iter()
        .filter(|owner| reserved.contains(owner) || !overlay.account_exists(owner))
        .take(MAX_SWEEP_ITEMS_PER_SEAL)
        .collect();
    for owner in due_finalizations {
        let fin = finalize_legacy_distribution_records_in(rules, &owner, &mut overlay, next_epoch);
        out.records.extend(fin.records);
        out.new_announcements.extend(fin.new_announcements);
    }

    let closed = close_due_estate_windows_records_in(chain, &mut overlay, next_epoch);
    out.records.extend(closed.records);
    out.new_announcements.extend(closed.new_announcements);
    out.removed_announcements
        .extend(closed.removed_announcements);

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{AccountState, LegacySplitPolicy};
    use xcr_state::StoredLegacyState;

    fn dummy_pk(b: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::Ed25519,
            merkle_root: Hash32([b; 32]),
        }
    }

    #[test]
    fn legacy_distribution_domain_hashes_match_canonical_strings() {
        let anchor = Hash32([0x11; 32]);
        let owner = Address::from_bytes([0x22; 32]);
        let asset = Hash32([0x33; 32]);
        let deed = Hash32([0x44; 32]);
        assert_eq!(
            legacy_held_payout_id(&anchor, 1),
            domain_hash(
                "XCR.LEGACY.HELD_PAYOUT.V1",
                &[anchor.as_bytes(), &1u32.to_le_bytes()]
            )
        );
        assert_eq!(
            legacy_direct_pockets_tx_id(&anchor),
            domain_hash("XCR.LEGACY.DIRECT_POCKETS.V1", &[anchor.as_bytes()])
        );
        assert_eq!(
            legacy_stealth_payout_tx_id(&anchor, 4),
            domain_hash(
                "XCR.LEGACY.STEALTH_PAYOUT.V1",
                &[anchor.as_bytes(), &4u32.to_le_bytes()]
            )
        );
        assert_eq!(
            legacy_finalize_exec_tx_id(&owner, EpochId(9), Amount::from_bits(500)),
            domain_hash(
                "XCR.LEGACY.FINALIZE_EXEC.V1",
                &[
                    owner.as_bytes(),
                    &9u64.to_le_bytes(),
                    &500u128.to_le_bytes()
                ]
            )
        );
        assert_eq!(
            legacy_token_split_tx_id(&anchor, &asset),
            domain_hash(
                "XCR.LEGACY.TOKEN_SPLIT.V1",
                &[anchor.as_bytes(), asset.as_bytes()]
            )
        );
        assert_eq!(
            legacy_deed_transfer_tx_id(&anchor, &deed),
            domain_hash(
                "XCR.LEGACY.DEED_TRANSFER.V1",
                &[anchor.as_bytes(), deed.as_bytes()]
            )
        );
    }

    #[test]
    fn advance_legacy_policies_starts_claim_and_finalizes_reserved_estate() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let mut rules =
            *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(1));
        rules.heir_claim_window_epochs = 0; // direct payout mode

        let owner = Address::from_bytes([0x01; 32]);
        let heir_live = Address::from_bytes([0x02; 32]);
        let heir_unregistered = Address::from_bytes([0x03; 32]);
        let heir_stealth = Address::from_bytes([0x04; 32]);

        let mut state = LedgerState::new();
        for (addr, bal) in [
            (owner, Amount::from_bits(10_000)),
            (heir_live, Amount::from_bits(1_000)),
        ] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: dummy_pk(addr.as_bytes()[0]),
                    state: AccountState::new(bal, Amount::from_bits(100_000)),
                },
                true,
            );
        }

        let policy = LegacySplitPolicy {
            version: 1,
            owner,
            inactivity_epochs: 10,
            grace_epochs: 5,
            allocations: vec![
                LegacyAllocation {
                    destination: heir_live,
                    share_bps: 5_000,
                    kem_alg: 1,
                    ephemeral_pub: [0u8; 32],
                    view_tag: 0,
                    kem_ciphertext: Vec::new(),
                    sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
                },
                LegacyAllocation {
                    destination: heir_unregistered,
                    share_bps: 2_500,
                    kem_alg: 1,
                    ephemeral_pub: [0u8; 32],
                    view_tag: 0,
                    kem_ciphertext: Vec::new(),
                    sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
                },
                LegacyAllocation {
                    destination: heir_stealth,
                    share_bps: 2_500,
                    kem_alg: 1,
                    ephemeral_pub: [0x99; 32],
                    view_tag: 7,
                    kem_ciphertext: vec![0x88; xcr_primitives::LEGACY_KEM_CT_BYTES],
                    sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
                },
            ],
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::ZERO,
        };
        state.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner,
                state: StoredLegacyState::new(Some(policy), 0),
            },
            true,
        );

        // Epoch 10: starts grace countdown.
        let step1 =
            advance_legacy_policies_records(&chain, &rules, &state, EpochId(10), &BTreeSet::new());
        assert_eq!(step1.records.len(), 1);
        for rec in step1.records {
            state.apply_in_memory(rec, true);
        }
        assert_eq!(state.legacy_states[&owner].claim_started_epoch, Some(10));

        // Epoch 15 without reserving owner: estate is due, but skipped because owner wasn't reserved.
        assert_eq!(estates_due_at(&state, EpochId(15)), vec![owner]);
        let skipped =
            advance_legacy_policies_records(&chain, &rules, &state, EpochId(15), &BTreeSet::new());
        assert!(skipped.records.is_empty());

        // Epoch 15 with owner reserved: finalizes and distributes 100% conserving every bit.
        let fin = advance_legacy_policies_records(
            &chain,
            &rules,
            &state,
            EpochId(15),
            &BTreeSet::from([owner]),
        );
        assert_eq!(fin.new_announcements.len(), 1);
        for rec in fin.records {
            state.apply_in_memory(rec, true);
        }
        assert_eq!(state.accounts[&owner].state.balance, Amount::ZERO);
        assert_eq!(
            state.accounts[&heir_live].state.balance,
            Amount::from_bits(6_000)
        );
        assert_eq!(
            state.stealth_utxos.get(&heir_stealth),
            Some(&Amount::from_bits(2_500))
        );
        let dist_tx_id = legacy_finalize_exec_tx_id(&owner, EpochId(15), Amount::from_bits(10_000));
        let held_id = legacy_held_payout_id(&dist_tx_id, 1);
        assert_eq!(
            state.held_payments[&held_id].amount,
            Amount::from_bits(2_500)
        );
    }

    #[test]
    fn zero_clone_multi_estate_advance_matches_sequential_full_clone_with_tokens_and_deeds() {
        use xcr_state::StoredDeed;

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let mut rules =
            *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(1));
        rules.heir_claim_window_epochs = 0;

        // Owner 1 < Owner 2 in Address order; Owner 1 leaves 50% XCR + 50% tokens + Deed to Owner 2
        // and 50% to shared_heir, while Owner 2 ALSO finalizes in the same epoch and passes
        // everything on to shared_heir! Plus unrelated accounts/asset_balances verify range queries.
        let owner1 = Address::from_bytes([0x10; 32]);
        let owner2 = Address::from_bytes([0x20; 32]);
        let owner3_zero_grace = Address::from_bytes([0x30; 32]);
        let shared_heir = Address::from_bytes([0x40; 32]);
        let asset_a = Hash32([0xA1; 32]);
        let asset_b = Hash32([0xB2; 32]);
        let deed_id = Hash32([0xD1; 32]);

        let mut state = LedgerState::new();
        for (addr, bal) in [
            (owner1, Amount::from_bits(4_000)),
            (owner2, Amount::from_bits(2_000)),
            (owner3_zero_grace, Amount::from_bits(1_000)),
            (shared_heir, Amount::from_bits(500)),
        ] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: dummy_pk(addr.as_bytes()[0]),
                    state: AccountState::new(bal, Amount::from_bits(100_000)),
                },
                true,
            );
        }
        // Populate unrelated accounts and token rows before and after owner1/owner2 in BTreeMap order.
        let mut bg_asset_updates = vec![
            (owner1, asset_a, 1_000),
            (owner1, asset_b, 200),
            (owner2, asset_a, 400),
        ];
        for i in 1u8..=40 {
            let bystander = Address::from_bytes([i; 32]);
            if bystander == owner1 || bystander == owner2 || bystander == owner3_zero_grace {
                continue;
            }
            bg_asset_updates.push((bystander, asset_a, u64::from(i) * 10));
        }
        state.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: Hash32([0x91; 32]),
                asset: None,
                balance_updates: bg_asset_updates,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertDeedOrEndorsement {
                tx_id: Hash32([0x92; 32]),
                deed: Some(StoredDeed {
                    deed_id,
                    issuer: owner1,
                    owner: owner1,
                    collection: "estates".to_owned(),
                    title: "heirloom".to_owned(),
                    content_hash: Hash32([0xEE; 32]),
                }),
                endorsement: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        let direct = |destination: Address, share_bps: u16| LegacyAllocation {
            destination,
            share_bps,
            kem_alg: 1,
            ephemeral_pub: [0u8; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
        };
        let pol1 = LegacySplitPolicy {
            version: 1,
            owner: owner1,
            inactivity_epochs: 10,
            grace_epochs: 5,
            allocations: vec![direct(owner2, 5_000), direct(shared_heir, 5_000)],
            deeds_recipient_index: 0, // deed goes to owner2 first
            pool_owner_commitment: Hash32::ZERO,
        };
        let pol2 = LegacySplitPolicy {
            version: 1,
            owner: owner2,
            inactivity_epochs: 10,
            grace_epochs: 5,
            allocations: vec![direct(shared_heir, 10_000)],
            deeds_recipient_index: 0, // owner2 cascades deed on to shared_heir
            pool_owner_commitment: Hash32::ZERO,
        };
        let pol3 = LegacySplitPolicy {
            version: 1,
            owner: owner3_zero_grace,
            inactivity_epochs: 10,
            grace_epochs: 0, // begins claim and finalizes in the same epoch!
            allocations: vec![direct(shared_heir, 10_000)],
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::ZERO,
        };

        let mut st1 = StoredLegacyState::new(Some(pol1), 0);
        st1.claim_started_epoch = Some(10);
        let mut st2 = StoredLegacyState::new(Some(pol2), 0);
        st2.claim_started_epoch = Some(10);
        let st3 = StoredLegacyState::new(Some(pol3), 0);

        for (o, s) in [(owner1, st1), (owner2, st2), (owner3_zero_grace, st3)] {
            state.apply_in_memory(WalRecord::UpsertLegacyState { owner: o, state: s }, true);
        }

        let reserved = BTreeSet::from([owner1, owner2, owner3_zero_grace]);
        let zero_clone_out =
            advance_legacy_policies_records(&chain, &rules, &state, EpochId(15), &reserved);

        // Reference step-by-step full-clone execution.
        let mut ref_state = state.clone();
        let mut ref_records = Vec::new();
        let due_claims: Vec<Address> = ref_state
            .legacy_states
            .iter()
            .filter(|(_, s)| s.can_start_claim(15))
            .map(|(&o, _)| o)
            .collect();
        for o in due_claims {
            if let Outcome::Write(ch) = crate::inheritance::begin_claim(&o, &ref_state, EpochId(15))
            {
                for r in ch.records {
                    ref_state.apply_in_memory(r.clone(), false);
                    ref_records.push(r);
                }
            }
        }
        let due_fin: Vec<Address> = estates_due_at(&ref_state, EpochId(15))
            .into_iter()
            .filter(|o| reserved.contains(o) || !ref_state.accounts.contains_key(o))
            .collect();
        for o in due_fin {
            let fin = finalize_legacy_distribution_records(&rules, &o, &ref_state, EpochId(15));
            for r in fin.records {
                ref_state.apply_in_memory(r.clone(), false);
                ref_records.push(r);
            }
        }
        let closed = crate::estate_cascade::close_due_estate_windows_records(
            &chain,
            &ref_state,
            EpochId(15),
        );
        ref_records.extend(closed.records);

        assert_eq!(zero_clone_out.records, ref_records);

        let mut apply_zero = state.clone();
        for rec in zero_clone_out.records {
            apply_zero.apply_in_memory(rec, true);
        }
        let mut apply_ref = state;
        for rec in ref_records {
            apply_ref.apply_in_memory(rec, true);
        }
        assert_eq!(
            apply_zero.state_merkle_root(),
            apply_ref.state_merkle_root()
        );
        // 500 + 4_000 + 2_000 + 1_000 = 7_500 bits all reach shared_heir cleanly!
        assert_eq!(
            apply_zero.accounts[&shared_heir].state.balance,
            Amount::from_bits(7_500)
        );
        // Tokens: owner1(1000 A, 200 B) + owner2(400 A) -> all 1400 A + 200 B reach shared_heir!
        assert_eq!(
            apply_zero.asset_balances.get(&(shared_heir, asset_a)),
            Some(&1_400)
        );
        assert_eq!(
            apply_zero.asset_balances.get(&(shared_heir, asset_b)),
            Some(&200)
        );
        assert!(!apply_zero.asset_balances.contains_key(&(owner1, asset_a)));
        assert!(!apply_zero.asset_balances.contains_key(&(owner2, asset_a)));
        // Bystander token balances remain untouched.
        assert_eq!(
            apply_zero
                .asset_balances
                .get(&(Address::from_bytes([0x05; 32]), asset_a)),
            Some(&50)
        );
        // Deed cascaded owner1 -> owner2 -> shared_heir in the same epoch!
        assert_eq!(apply_zero.deeds[&deed_id].owner, shared_heir);
    }

    #[test]
    fn high03_supports_ml_kem_1024_stealth_and_never_strands_tokens_or_deeds_on_stealth_addresses()
    {
        use crate::estate_cascade::{is_stealth_allocation, is_valid_kem_ct_len};
        use xcr_primitives::{
            KEM_ALG_ML_KEM_768, KEM_ALG_ML_KEM_1024, LEGACY_KEM_CT_BYTES,
            LEGACY_KEM_CT_ML_KEM_1024_BYTES,
        };
        use xcr_state::{StoredDeed, StoredToken};

        assert!(is_valid_kem_ct_len(LEGACY_KEM_CT_BYTES));
        assert!(is_valid_kem_ct_len(LEGACY_KEM_CT_ML_KEM_1024_BYTES));
        assert!(!is_valid_kem_ct_len(0));
        assert!(!is_valid_kem_ct_len(128));

        let mut rules =
            *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(1));
        rules.heir_claim_window_epochs = 0;

        let owner = Address::from_bytes([0x61; 32]);
        let stealth_1024_heir = Address::from_bytes([0x62; 32]);
        let claimable_heir = Address::from_bytes([0x63; 32]);
        let asset_id = Hash32([0x64; 32]);
        let deed_id = Hash32([0x65; 32]);

        let mut state = LedgerState::new();
        for (addr, bal) in [
            (owner, Amount::from_bits(10_000)),
            (claimable_heir, Amount::from_bits(500)),
        ] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: dummy_pk(addr.as_bytes()[0]),
                    state: AccountState::new(bal, Amount::from_bits(100_000)),
                },
                true,
            );
        }
        state.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: Hash32([0x66; 32]),
                asset: Some(StoredToken {
                    asset_id,
                    issuer: owner,
                    ticker: "GOLD".into(),
                    total_supply: 1_000,
                    decimals: 2,
                }),
                balance_updates: vec![(owner, asset_id, 1_000)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertDeedOrEndorsement {
                tx_id: Hash32([0x67; 32]),
                deed: Some(StoredDeed {
                    deed_id,
                    issuer: owner,
                    owner,
                    collection: "RealEstate".into(),
                    title: "House".into(),
                    content_hash: Hash32([0x68; 32]),
                }),
                endorsement: None,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );

        let stealth_alloc = LegacyAllocation {
            destination: stealth_1024_heir,
            share_bps: 6_000,
            kem_alg: KEM_ALG_ML_KEM_1024,
            ephemeral_pub: [0x99; 32],
            view_tag: 0x2A,
            kem_ciphertext: vec![0xAB; LEGACY_KEM_CT_ML_KEM_1024_BYTES],
            sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
        };
        let direct_alloc = LegacyAllocation {
            destination: claimable_heir,
            share_bps: 4_000,
            kem_alg: KEM_ALG_ML_KEM_768,
            ephemeral_pub: [0u8; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
        };
        assert!(is_stealth_allocation(&stealth_alloc));
        assert!(!is_stealth_allocation(&direct_alloc));

        // Note: `deeds_recipient_index = 0` points to the stealth allocation; `08 HIGH-03` must
        // fall back to `claimable_heir` rather than stranding the deed on `stealth_1024_heir`!
        let policy = LegacySplitPolicy {
            version: 1,
            owner,
            inactivity_epochs: 10,
            grace_epochs: 5,
            allocations: vec![stealth_alloc, direct_alloc],
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::ZERO,
        };
        policy
            .validate(1, 100, 1, 100)
            .expect("ML-KEM-1024 legacy policy valid");
        state.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner,
                state: StoredLegacyState {
                    policy: Some(policy),
                    last_active_epoch: 0,
                    claim_started_epoch: Some(10),
                    finalized_epoch: None,
                },
            },
            true,
        );

        let fin = finalize_legacy_distribution_records(&rules, &owner, &state, EpochId(15));
        assert!(fin.accepted && fin.mutated);
        assert_eq!(fin.new_announcements.len(), 1);
        assert_eq!(fin.new_announcements[0].0, stealth_1024_heir);
        assert_eq!(
            fin.new_announcements[0].1.2.len(),
            LEGACY_KEM_CT_ML_KEM_1024_BYTES
        );
        for rec in fin.records {
            state.apply_in_memory(rec, true);
        }
        // 1. ML-KEM-1024 stealth heir got its 60% XCR into `stealth_utxos` (NOT held_payments!).
        assert_eq!(
            state.stealth_utxos.get(&stealth_1024_heir),
            Some(&Amount::from_bits(6_000))
        );
        // 2. Direct heir got its 40% XCR into its live Account (500 + 4_000 = 4_500).
        assert_eq!(
            state.accounts[&claimable_heir].state.balance,
            Amount::from_bits(4_500)
        );
        // 3. Tokens routed ONLY to claimable non-stealth heir (never stranded on stealth address!).
        assert_eq!(
            state.asset_balances.get(&(claimable_heir, asset_id)),
            Some(&1_000)
        );
        assert!(
            !state
                .asset_balances
                .contains_key(&(stealth_1024_heir, asset_id))
        );
        // 4. Deed routed to claimable non-stealth heir (never stranded on stealth address!).
        assert_eq!(state.deeds[&deed_id].owner, claimable_heir);
    }
}
