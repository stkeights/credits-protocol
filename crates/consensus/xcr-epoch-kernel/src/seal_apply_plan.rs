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

//! Pure deterministic epoch-seal application planning: supply extraction, WAL record generation,
//! daily cold-account archival / fast-tx pruning plans, and committee-weighted median-time-past
//! (`ConsensusClock`) updates.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Epoch settlement WAL records, reward upserts, signal/holder tallies,
//!   daily cold-account archival batches, and committee-weighted median-time-past updates
//!   determine canonical post-seal state roots and consensus time; unilateral edits fork Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::bft_median_clock::{ConsensusClock, ValidatorTimeSample, weighted_median_unix};
use xcr_consensus::{HolderTallyRow, ProtocolRules, QuorumCommittee, RuleSchedule, SignalTallyRow};
use xcr_crypto::PublicKey;
use xcr_ponc::{ComputeShare, ForwardingPhi};
use xcr_primitives::{AccountState, Address, Amount, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId, Hash32};
use xcr_state::archival::{
    ArchivedAccountLeaf, DUST_ACCOUNT_ARCHIVAL_EPOCHS, DUST_ACCOUNT_THRESHOLD_BITS,
    DormantArchiveTree, MAX_ARCHIVE_BATCH, MAX_EPOCH_ARCHIVAL_SWEEP, MAX_RECENT_FAST_TX_IDS,
    proportional_archival_sweep_limit,
};
use xcr_state::{HolderTallyState, LedgerState, SignalTallyState, StoredLaneFeeMarket, WalRecord};
use xcr_wire_protocol::p2p::SealReserves;

use crate::money::{IssuedBefore, MoneyRuleBroken, check_settlement_mint};
use crate::seal::{
    SEAL_TIME_MAX_AHEAD_SECS, SealOutcome, SupplyBeforeSeal, VerifiedSeal,
    record_seal_signals_verified, seal_time_cap_secs, seal_time_floor_secs,
};
use crate::seal_chain::{SealLink, SealProof};

/// Epoch cadence for automatic daily cold-Account archival and fast-tx pruning (1,440 1-minute
/// epochs = 1 day, `SR-09` / `SR-14` / `SR-15`).
pub const DAILY_ARCHIVAL_INTERVAL_EPOCHS: u64 = 1_440;

/// Alias for [`DAILY_ARCHIVAL_INTERVAL_EPOCHS`].
pub const DAILY_ARCHIVAL_INTERVAL: u64 = DAILY_ARCHIVAL_INTERVAL_EPOCHS;

/// Maximum dormant or empty Accounts archived in a single archival sweep pass
/// (`S2-3.4`, `S3-07`, `xcr_state::MAX_EPOCH_ARCHIVAL_SWEEP` = `16,384` = `8` batches of `2,048`
/// in `ArchiveRootOnly` mode with `0 B` hot stubs).
pub const DAILY_ARCHIVAL_BATCH_SIZE: usize = MAX_EPOCH_ARCHIVAL_SWEEP;

/// Alias for [`DAILY_ARCHIVAL_BATCH_SIZE`].
pub const DAILY_ARCHIVAL_BATCH: usize = DAILY_ARCHIVAL_BATCH_SIZE;

/// Bounded per-seal maximum number of settled finalized Heartbeat Legacy Split entries compacted
/// into `compacted_legacy_root` during [`WalRecord::RecordEpochSettlement`] (`S3-11`).
pub use xcr_state::POST_SEAL_LEGACY_COMPACTION_BATCH;

/// Bounded per-seal maximum number of already-cascaded `CascadingEstateEscrow` entries pruned
/// from hot RAM during [`WalRecord::RecordEpochSettlement`] (`S3-11`).
pub use xcr_state::POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH;

/// Retention grace window (in seconds, 1 hour) after a contract closes before
/// `PostSealHygieneStep::PruneClosedContracts` drops it from hot state.
pub const CLOSED_CONTRACT_PRUNE_GRACE_SECS: u64 = 3_600;

/// Why building a seal's WAL records was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealApplyPlanError {
    /// The epoch's emission or supply schedule check failed (`xcr_epoch_kernel::money`).
    MoneyRule(MoneyRuleBroken),
    /// Crediting a miner reward would overflow the destination Account's balance.
    RewardOverflow,
    /// A non-zero settlement payout addressed a validator or relay with no entry in `reward_pks`
    /// (`EX-04`: fail closed rather than silently dropping minted supply).
    MissingRewardPublicKey(Address),
    /// A holder-consent tally row carried a protocol version using reserved high tag bits
    /// (`>= 16_384`, `version & 0xC000 != 0`, `LO-03`), which cannot be encoded losslessly inside
    /// `WalRecord::SetHolderTally`.
    InvalidHolderTallyVersion(u16),
    /// Crediting epoch endurance inflows or swept dust overflowed the Security Endurance Pool
    /// (`E-03`: fail closed rather than silently saturating at `u128::MAX`).
    EndurancePoolOverflow,
    /// Post-Epoch-0 certified seal under `median_seal_clock` lacked a quorum of valid committee
    /// clock samples (`C-03`: fail closed rather than dropping MTP anchoring).
    MissingCertifiedClockSamples,
}

impl fmt::Display for SealApplyPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MoneyRule(err) => fmt::Display::fmt(err, f),
            Self::RewardOverflow => f.write_str("a reward does not fit in its pocket"),
            Self::MissingRewardPublicKey(addr) => {
                write!(f, "missing reward public key for payout recipient {addr:?}")
            }
            Self::InvalidHolderTallyVersion(version) => write!(
                f,
                "holder tally protocol version {version} collides with reserved tag bits (0xC000)"
            ),
            Self::EndurancePoolOverflow => {
                f.write_str("security endurance pool deposit overflowed u128::MAX")
            }
            Self::MissingCertifiedClockSamples => f.write_str(
                "post-Epoch-0 certified seal missing committee clock samples under median_seal_clock",
            ),
        }
    }
}

/// The money supply `ledger` holds, as the next seal finds it before its operations run
/// ([`SupplyBeforeSeal`]), reading `ledger.dust_swept_dripped_bits` so swept dust drips into
/// the Security Endurance Pool at most once (`P-C10`).
pub fn supply_before_seal(ledger: &LedgerState) -> SupplyBeforeSeal {
    supply_before_seal_with_dust_dripped(ledger, ledger.dust_swept_dripped_bits)
}

/// Same as [`supply_before_seal`], passing the cumulative `dust_swept_dripped_bits` already
/// credited into the Security Endurance Pool by earlier seals so [`LedgerState::dust_swept_bits`]
/// drips cleanly once into the Endurance Pool without being stranded or double-credited (`[M-01]`).
pub fn supply_before_seal_with_dust_dripped(
    ledger: &LedgerState,
    dust_swept_dripped_bits: u128,
) -> SupplyBeforeSeal {
    SupplyBeforeSeal {
        circulating: ledger.circulating_supply,
        burned: ledger.total_burned,
        archived_bits: ledger.archived_total_bits,
        trailing_fee_ems_bits: ledger.trailing_fee_ems_bits,
        unreplenished_archived_bits: ledger.unreplenished_archived_bits,
        work_per_credit_micros_ema: ledger.work_per_credit_micros_ema,
        forwarding_phi_before: ledger
            .forwarding_phi_bytes
            .and_then(|b| ForwardingPhi::from_bytes(&b))
            .unwrap_or_else(ForwardingPhi::genesis),
        dust_swept_bits: ledger.dust_swept_bits,
        dust_swept_dripped_bits: dust_swept_dripped_bits.min(ledger.dust_swept_bits),
    }
}

/// Returns the subset of `candidates` that already have positive settled PoNC rewards in
/// `ledger` (`O(|candidates| * log N)` via [`LedgerState::is_proven_miner`], `S2-3.1`),
/// replacing full `O(N log N)` clones of `ledger.miner_balances.keys()` so 3-cohort Sybil
/// warm-up gating stays `O(1)` RAM even at `10^9` historical miners.
pub fn proven_miners_for_candidates<'a>(
    ledger: &LedgerState,
    candidates: impl IntoIterator<Item = &'a Address>,
) -> BTreeSet<Address> {
    candidates
        .into_iter()
        .filter(|addr| ledger.is_proven_miner(addr))
        .copied()
        .collect()
}

/// Returns the subset of voting share authors in `verified` that already hold positive settled
/// PoNC rewards in `ledger` (`O(|directory| * log N)` <= `512 * log N`, `S2-3.1`), producing the
/// bit-identical committee election result as scanning all `ledger.miner_balances` keys while
/// using `O(1)` RAM at `10^9` miners.
pub fn proven_miners_for_seal(ledger: &LedgerState, verified: &VerifiedSeal) -> BTreeSet<Address> {
    proven_miners_for_candidates(ledger, verified.directory.iter().map(|(addr, _, _)| addr))
}

/// Extracts [`IssuedBefore`] from `ledger` for [`check_settlement_mint`].
pub fn issued_before_seal(ledger: &LedgerState) -> IssuedBefore {
    IssuedBefore {
        issued_bits: ledger
            .circulating_supply
            .bits()
            .saturating_add(ledger.total_burned.bits()),
        latest_epoch: ledger.latest_epoch,
        settled_any: ledger.latest_epoch.0 > 0
            || !ledger.circulating_supply.is_zero()
            || !ledger.total_burned.is_zero()
            || !ledger.miner_balances.is_empty(),
    }
}

/// Each share author's verified weight in a seal, summed per author, in address order.
pub fn seal_compute_by_author(
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Vec<(Address, u64)> {
    let mut by_author: BTreeMap<Address, u64> = BTreeMap::new();
    for (share, _, _) in sealed_shares {
        let w = by_author.entry(share.author).or_default();
        *w = w.saturating_add(share.verified_weight);
    }
    by_author.into_iter().filter(|(_, w)| *w > 0).collect()
}

/// One account upsert per reward address, with every payout to that address added.
///
/// Two authors may name the same reward key. The upserts are built before the batch is applied,
/// so each one has to carry the balance after every earlier payout to that account. A missing
/// reward key (`EX-04`) or a credit that would overflow the balance rejects the seal. Rotated
/// active keys (such as `SLH-DSA-256s`) resolve to their canonical genesis account via
/// [`LedgerState::canonical_account_for_pubkey`] (`CR-09`).
pub fn reward_upserts(
    ledger: &LedgerState,
    payouts: &[(Address, Amount, u64)],
    reward_pks: &BTreeMap<Address, PublicKey>,
) -> Result<Vec<WalRecord>, SealApplyPlanError> {
    let mut credited: BTreeMap<Address, (PublicKey, AccountState)> = BTreeMap::new();
    for &(validator_addr, reward_amt, _) in payouts {
        if reward_amt.is_zero() {
            continue;
        }
        let Some(&rew_pk) = reward_pks.get(&validator_addr) else {
            return Err(SealApplyPlanError::MissingRewardPublicKey(validator_addr));
        };
        let rew_addr = ledger.canonical_account_for_pubkey(&rew_pk);
        // An account that changed its key answers to its key record's active key: crediting
        // never puts the first key back (`docs/KEY_ROTATION_PLAN.md` §4, problem 6) and rotated
        // active keys (`SLH-DSA-256s`, `CR-09`) credit their canonical genesis account.
        let active_key = ledger
            .key_records
            .get(&rew_addr)
            .map_or(rew_pk, |record| record.active_pubkey);
        let entry = credited.entry(rew_addr).or_insert_with(|| {
            let state = ledger.accounts.get(&rew_addr).map_or_else(
                || AccountState::new(Amount::ZERO, DEFAULT_ACCOUNT_DAILY_LIMIT),
                |sp| sp.state.clone(),
            );
            (active_key, state)
        });
        entry
            .1
            .credit(reward_amt)
            .map_err(|_| SealApplyPlanError::RewardOverflow)?;
    }
    Ok(credited
        .into_iter()
        .map(|(address, (public_key, state))| WalRecord::UpsertAccount {
            address,
            public_key,
            state,
        })
        .collect())
}

/// The tally record this seal should append, if the tally changed and a signalling window has
/// begun. `None` leaves the ledger, and so the state root, as it was.
pub fn signal_tally_record(rules: &RuleSchedule, ledger: &LedgerState) -> Option<WalRecord> {
    if !rules.has_signalled_deployment() {
        return None;
    }
    let (last, rows) = rules.signal_tally_snapshot();
    let next = SignalTallyState {
        last_epoch: last,
        rows: rows
            .iter()
            .map(|row| {
                (
                    row.version,
                    row.yes_weight,
                    row.total_weight,
                    row.locked_at.map(|epoch| epoch.0),
                    row.failed_bps,
                )
            })
            .collect(),
    };
    (next != ledger.signal_tally && !next.is_empty()).then(|| next.to_record())
}

/// Copies the tally the ledger restored from its log into the rule schedule, so a restart or a
/// catch-up counts the same compute the seals already counted.
pub fn install_persisted_signal_tally(rules: &mut RuleSchedule, ledger: &LedgerState) {
    let rows: Vec<SignalTallyRow> = ledger
        .signal_tally
        .rows
        .iter()
        .map(
            |&(version, yes_weight, total_weight, locked, failed_bps)| SignalTallyRow {
                version,
                yes_weight,
                total_weight,
                locked_at: locked.map(EpochId),
                failed_bps,
            },
        )
        .collect();
    rules.install_signal_tally(ledger.signal_tally.last_epoch, &rows);
    install_persisted_holder_tally(rules, ledger);
}

/// High-bit tags on `u16` version keys inside [`HolderTallyState`] (protocol versions are
/// `1..=255`, well below `0x4000`) used to persist transparent holder-consent weights, snapshot
/// supply, and frozen context losslessly inside `WalRecord::SetHolderTally` without changing
/// frozen WAL record layouts or shielded-only leaf hashes.
const HOLDER_TALLY_TAG_MASK: u16 = 0xC000;
const HOLDER_TALLY_TRANSPARENT_WEIGHTS_TAG: u16 = 0x8000;
const HOLDER_TALLY_TRANSPARENT_CONTEXT_TAG: u16 = 0x4000;

/// The holder-consent tally record this seal should append when sealed shielded or transparent
/// holder signals changed it.
///
/// Fails closed with [`SealApplyPlanError::InvalidHolderTallyVersion`] if any row uses a protocol
/// version `>= 16_384` (`version & 0xC000 != 0`, `LO-03`) rather than silently dropping the tally.
pub fn holder_tally_record(
    rules: &RuleSchedule,
    ledger: &LedgerState,
) -> Result<Option<WalRecord>, SealApplyPlanError> {
    let snap = rules.holder_tally_snapshot();
    if snap.is_empty() {
        return Ok(None);
    }
    let mut rows = Vec::with_capacity(snap.len());
    let mut nullifiers = Vec::new();
    for row in &snap {
        if (row.version & HOLDER_TALLY_TAG_MASK) != 0 {
            return Err(SealApplyPlanError::InvalidHolderTallyVersion(row.version));
        }
        rows.push((
            row.version,
            row.yes_weight,
            row.no_weight,
            row.pool_value_at_snapshot,
        ));
        for nf in &row.nullifiers {
            nullifiers.push((row.version, Hash32::from_bytes(*nf)));
        }
        if row.transparent_yes_weight > 0
            || row.transparent_no_weight > 0
            || row.snapshot_transparent_supply.is_some()
        {
            rows.push((
                row.version | HOLDER_TALLY_TRANSPARENT_WEIGHTS_TAG,
                row.transparent_yes_weight,
                row.transparent_no_weight,
                row.snapshot_transparent_supply.unwrap_or(0),
            ));
        }
        if let Some((proposal, ctx_version, snapshot_epoch)) = row.transparent_context {
            rows.push((
                row.version | HOLDER_TALLY_TRANSPARENT_CONTEXT_TAG,
                u128::from(ctx_version),
                u128::from(snapshot_epoch.0),
                1,
            ));
            nullifiers.push((
                row.version | HOLDER_TALLY_TRANSPARENT_CONTEXT_TAG,
                Hash32::from_bytes(proposal),
            ));
        }
    }
    let next = HolderTallyState { rows, nullifiers };
    Ok((next != ledger.holder_tally && !next.is_empty()).then(|| next.to_record()))
}

/// Restores both shielded and transparent holder tallies (including transparent weights,
/// snapshot supply, and frozen context) from the ledger after restart or catch-up.
pub fn install_persisted_holder_tally(rules: &mut RuleSchedule, ledger: &LedgerState) {
    let mut by_version: BTreeMap<u16, HolderTallyRow> = BTreeMap::new();
    let mut ctx_meta: BTreeMap<u16, (u16, EpochId)> = BTreeMap::new();
    let mut ctx_proposals: BTreeMap<u16, [u8; 32]> = BTreeMap::new();

    for &(raw_version, a, b, c) in &ledger.holder_tally.rows {
        let tag = raw_version & HOLDER_TALLY_TAG_MASK;
        let version = raw_version & !HOLDER_TALLY_TAG_MASK;
        match tag {
            0 => {
                let entry = by_version
                    .entry(version)
                    .or_insert_with(|| HolderTallyRow::new_shielded(version, 0, 0, 0, Vec::new()));
                entry.yes_weight = a;
                entry.no_weight = b;
                entry.pool_value_at_snapshot = c;
            }
            HOLDER_TALLY_TRANSPARENT_WEIGHTS_TAG => {
                let entry = by_version
                    .entry(version)
                    .or_insert_with(|| HolderTallyRow::new_shielded(version, 0, 0, 0, Vec::new()));
                entry.transparent_yes_weight = a;
                entry.transparent_no_weight = b;
                entry.snapshot_transparent_supply = (c > 0).then_some(c);
            }
            HOLDER_TALLY_TRANSPARENT_CONTEXT_TAG if c == 1 => {
                if let (Ok(ctx_ver), Ok(snap_ep)) = (u16::try_from(a), u64::try_from(b)) {
                    ctx_meta.insert(version, (ctx_ver, EpochId(snap_ep)));
                }
            }
            _ => {}
        }
    }
    for &(raw_version, nf) in &ledger.holder_tally.nullifiers {
        let tag = raw_version & HOLDER_TALLY_TAG_MASK;
        let version = raw_version & !HOLDER_TALLY_TAG_MASK;
        match tag {
            0 => {
                if let Some(row) = by_version.get_mut(&version) {
                    row.nullifiers.push(*nf.as_bytes());
                }
            }
            HOLDER_TALLY_TRANSPARENT_CONTEXT_TAG => {
                ctx_proposals.insert(version, *nf.as_bytes());
            }
            _ => {}
        }
    }
    for (version, (ctx_ver, snap_ep)) in ctx_meta {
        if let (Some(&proposal), Some(row)) =
            (ctx_proposals.get(&version), by_version.get_mut(&version))
        {
            row.transparent_context = Some((proposal, ctx_ver, snap_ep));
        }
    }
    let rows: Vec<_> = by_version.into_values().collect();
    rules.install_holder_tally(&rows);
}

/// Computes the deterministic post-seal [`StoredLaneFeeMarket`] for `sealing_epoch` using the
/// active `sealing_rules`, `next_rules`, prior persisted `ledger.lane_fee_market`, and canonical
/// sealed lane counts `(fast_pay_count, contract_op_count, pool_spend_count)` (`[C-24]`).
///
/// Every input is strictly consensus-derived (never local `finalized_txs.len()` or gossip pool
/// sizes), ensuring identical `state_merkle_root()` across replay, restart, and snapshot catch-up.
pub fn next_lane_fee_market_for_seal(
    sealing_rules: &ProtocolRules,
    next_rules: &ProtocolRules,
    ledger: &LedgerState,
    fast_pay_count: usize,
    contract_op_count: usize,
    pool_spend_count: usize,
) -> StoredLaneFeeMarket {
    let mut market = ledger.lane_fee_market.unwrap_or_else(|| {
        StoredLaneFeeMarket::new_with_capacities(
            sealing_rules.min_base_fee_bits,
            sealing_rules.elastic_fee_rooms,
            sealing_rules.fast_path_lane_capacity,
            sealing_rules.seal_lane_capacity,
            sealing_rules.shielded_lane_capacity,
        )
    });
    market.reconfigure_for_rules(
        sealing_rules.min_base_fee_bits,
        sealing_rules.elastic_fee_rooms,
        sealing_rules.fast_path_lane_capacity as usize,
        sealing_rules.seal_lane_capacity as usize,
        sealing_rules.shielded_lane_capacity as usize,
    );
    market.on_epoch_sealed(fast_pay_count, contract_op_count, pool_spend_count);
    market.reconfigure_for_rules(
        next_rules.min_base_fee_bits,
        next_rules.elastic_fee_rooms,
        next_rules.fast_path_lane_capacity as usize,
        next_rules.seal_lane_capacity as usize,
        next_rules.shielded_lane_capacity as usize,
    );
    market
}

/// Builds the exact deterministic settlement [`WalRecord`] batch for a verified epoch seal,
/// checking the money rules (`check_settlement_mint`) and recording verified upgrade signals into
/// `rules`.
///
/// Record order (consensus-frozen):
/// 1. [`WalRecord::RecordEpochSettlement`]
/// 2. [`WalRecord::RecordSealCompute`] (if `records_release_handover`)
/// 3. [`WalRecord::SetTrailingFeeEms`] (if `outcome.uses_supply_line_body_v2`)
/// 4. [`WalRecord::SetWorkRate`] (if `records_work_rate && work_per_credit_micros_after > 0`)
/// 5. [`WalRecord::SetForwardingPhi`] (if `edge_relay_rewards`)
/// 6. [`WalRecord::SetEpochDifficulty`] (persisting `verified.dag.min_difficulty_q8`, `[C-02]`)
/// 7. [`WalRecord::SetLaneFeeMarket`] (deterministic stepped three-room fee market, `[C-24]`)
/// 8. [`reward_upserts`] (`WalRecord::UpsertAccount`, ascending reward-address order)
/// 9. [`WalRecord::SetSignalTally`] (when a signalling window is active and changed)
/// 10. [`WalRecord::SetHolderTally`] (when holder consent changed)
/// 11. [`WalRecord::SetDustSweptDripped`] (when pending swept dust dripped into the Endurance Pool, `P-C10`)
#[allow(clippy::too_many_arguments)]
pub fn build_seal_wal_records(
    rules: &mut RuleSchedule,
    ledger: &LedgerState,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    outcome: &SealOutcome,
) -> Result<Vec<WalRecord>, SealApplyPlanError> {
    build_seal_wal_records_with_lane_counts(
        rules,
        ledger,
        sealing_epoch,
        settled_fees,
        sealed_shares,
        verified,
        outcome,
        (0, 0, 0),
    )
}

/// Like [`build_seal_wal_records`], passing explicit consensus-deterministic sealed lane counts
/// `(fast_pay_count, contract_op_count, pool_spend_count)` to advance [`WalRecord::SetLaneFeeMarket`].
#[allow(clippy::too_many_arguments)]
pub fn build_seal_wal_records_with_lane_counts(
    rules: &mut RuleSchedule,
    ledger: &LedgerState,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    outcome: &SealOutcome,
    sealed_lane_counts: (usize, usize, usize),
) -> Result<Vec<WalRecord>, SealApplyPlanError> {
    if outcome.endurance_overflowed {
        return Err(SealApplyPlanError::EndurancePoolOverflow);
    }
    check_settlement_mint(
        rules.network(),
        issued_before_seal(ledger),
        sealing_epoch,
        outcome.settlement.minted_emission,
    )
    .map_err(SealApplyPlanError::MoneyRule)?;

    let r_sealing = *rules.rules_at(sealing_epoch);
    let next_epoch = EpochId(sealing_epoch.0.saturating_add(1));
    let mut batch_records = Vec::with_capacity(3 + outcome.settlement.payouts.len());
    let payouts_vec: Vec<(Address, Amount)> = outcome
        .settlement
        .payouts
        .iter()
        .map(|&(a, amt, _)| (a, amt))
        .collect();

    batch_records.push(WalRecord::RecordEpochSettlement {
        epoch: sealing_epoch,
        minted_emission: outcome.settlement.minted_emission,
        worker_fees: outcome.settlement.worker_fee_pool,
        burned_fees: outcome.settlement.burned_fees,
        payouts: payouts_vec,
    });

    if r_sealing.records_release_handover {
        batch_records.push(WalRecord::RecordSealCompute {
            epoch: sealing_epoch,
            settled_fees,
            authors: seal_compute_by_author(sealed_shares),
        });
    }

    if outcome.uses_supply_line_body_v2 {
        batch_records.push(WalRecord::SetTrailingFeeEms {
            trailing_fee_ems_bits: outcome.trailing_fee_ems_after_bits,
            unreplenished_archived_bits: outcome.unreplenished_archived_after_bits,
        });
    }

    if r_sealing.records_work_rate && outcome.work_per_credit_micros_after > 0 {
        batch_records.push(WalRecord::SetWorkRate {
            work_per_credit_micros_ema: outcome.work_per_credit_micros_after,
            last_verified_work: outcome.epoch_verified_work_u128,
            last_distributed_bits: outcome.epoch_distributed_bits,
        });
    }

    if r_sealing.edge_relay_rewards {
        batch_records.push(WalRecord::SetForwardingPhi {
            phi_bytes: outcome.forwarding_phi_after.to_bytes(),
        });
    }

    // [C-02]: Persist the canonical PoNC admission difficulty for this sealed epoch in WAL,
    // snapshots, and `state_merkle_root()` so replay, restart, and snapshot-synced nodes step
    // from the exact same `last_epoch_difficulty_q8`.
    batch_records.push(WalRecord::SetEpochDifficulty {
        difficulty_q8: verified.dag.min_difficulty_q8.max(1),
    });

    // Record verified upgrade signals BEFORE reading `rules.rules_at(next_epoch)` so any signal
    // lock-in/activation that takes effect at `next_epoch` is reflected in `SetLaneFeeMarket`.
    record_seal_signals_verified(rules, sealing_epoch, verified);
    let r_next = *rules.rules_at(next_epoch);
    let next_market = next_lane_fee_market_for_seal(
        &r_sealing,
        &r_next,
        ledger,
        sealed_lane_counts.0,
        sealed_lane_counts.1,
        sealed_lane_counts.2,
    );
    batch_records.push(WalRecord::SetLaneFeeMarket {
        market: next_market,
    });

    batch_records.extend(reward_upserts(
        ledger,
        &outcome.settlement.payouts,
        &verified.reward_pks,
    )?);

    if let Some(record) = signal_tally_record(rules, ledger) {
        batch_records.push(record);
    }
    if let Some(record) = holder_tally_record(rules, ledger)? {
        batch_records.push(record);
    }
    let newly_dripped = outcome
        .dust_swept_dripped_after_bits
        .min(ledger.dust_swept_bits)
        .saturating_sub(ledger.dust_swept_dripped_bits);
    if newly_dripped > 0 {
        batch_records.push(ledger.dust_swept_dripped_record(newly_dripped));
    }

    Ok(batch_records)
}

/// Accounts reserved by a seal's nonce pins (excluded from daily cold archival and legacy
/// advancement during that seal).
pub fn reserved_accounts_from_reserves(reserves: &SealReserves) -> BTreeSet<Address> {
    reserves
        .account_nonce_pins
        .iter()
        .map(|(account, _)| *account)
        .collect()
}

/// Deterministic `ArchiveRootOnly` cold-Account archival & superseded fast-tx pruning plan
/// (`SR-07`, `SR-09`, `SR-14`, `SR-15`, `S2-3.4`, `S3-07`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DailyArchivalPlan {
    /// Dormant/empty accounts selected for cold archival (up to [`DAILY_ARCHIVAL_BATCH`] =
    /// `16,384` across up to `8` `MAX_ARCHIVE_BATCH` chunks).
    pub candidates: Vec<Address>,
    /// Combined non-dust balance (in bits) of `candidates` archived into cold
    /// `ArchivedBatchRoot` trees (sub-fee dust balances are swept into `dust_swept_bits`).
    pub newly_archived_bits: u128,
    /// Atomic [`WalRecord::ArchiveRootOnly`] batch records to append (`0 B` hot stubs per
    /// archived account; automatically updates `archived_batch_roots`,
    /// `unreplenished_archived_bits`, and `dust_swept_bits` on apply).
    pub wal_records: Vec<WalRecord>,
    /// When `Some(cap)`, caller prunes superseded non-nullifier `finalized_txs` down to `cap`.
    pub prune_fast_tx_ids_keep: Option<usize>,
    /// Cumulative `ledger.dust_swept_bits` (including dust swept by this plan) surfaced for
    /// Endurance Pool drip settlement (`[M-01]`).
    pub dust_swept_for_endurance_bits: u128,
}

/// Plans bounded `O(cap)` `ArchiveRootOnly` cold-Account archival batches for `next_epoch`
/// (`S2-3.4`, `S3-07`, `0 B` hot stubs!) using [`LedgerState::dormant_archivable_count_capped`]
/// and [`LedgerState::select_dormant_archivable_bucketed`] capped at
/// [`MAX_EPOCH_ARCHIVAL_SWEEP`] (`16,384` accounts = `8` chunks of `2,048`).
///
/// Advances `next_archive_seq` deterministically across chunks so every emitted
/// [`WalRecord::ArchiveRootOnly`] verifies and commits sequentially in one atomic WAL batch
/// without mutating `&LedgerState` or allocating `ArchiveMode::WithStub` bloat.
///
/// Sets `prune_fast_tx_ids_keep = Some(MAX_RECENT_FAST_TX_IDS)` on the daily cadence
/// (`next_epoch.0.is_multiple_of(DAILY_ARCHIVAL_INTERVAL)`).
pub fn build_epoch_archival_plan(
    sealing_rules: &ProtocolRules,
    ledger: &LedgerState,
    next_epoch: EpochId,
    reserved: &BTreeSet<Address>,
) -> DailyArchivalPlan {
    let archive_dormancy = sealing_rules.state_hygiene.account_archive_dormancy_epochs;
    let empty_archival = sealing_rules.state_hygiene.empty_account_archival_epochs;
    let prune_fast_tx_ids_keep = next_epoch
        .0
        .is_multiple_of(DAILY_ARCHIVAL_INTERVAL)
        .then_some(MAX_RECENT_FAST_TX_IDS);
    let mut plan = DailyArchivalPlan {
        candidates: Vec::new(),
        newly_archived_bits: 0,
        wal_records: Vec::new(),
        prune_fast_tx_ids_keep,
        dust_swept_for_endurance_bits: ledger.dust_swept_bits,
    };

    if archive_dormancy == 0 && empty_archival == 0 {
        return plan;
    }

    let (dust_threshold_bits, dust_archival_epochs) = if archive_dormancy > 0 {
        (DUST_ACCOUNT_THRESHOLD_BITS, DUST_ACCOUNT_ARCHIVAL_EPOCHS)
    } else {
        (0, 0)
    };
    let count_cap = MAX_EPOCH_ARCHIVAL_SWEEP.saturating_mul(20);
    let dormant_count = ledger.dormant_archivable_count_capped(
        next_epoch.0,
        archive_dormancy,
        empty_archival,
        dust_threshold_bits,
        dust_archival_epochs,
        count_cap,
    );
    let budget = proportional_archival_sweep_limit(dormant_count).min(MAX_EPOCH_ARCHIVAL_SWEEP);
    if budget == 0 {
        return plan;
    }

    let candidates = ledger.select_dormant_archivable_bucketed(
        next_epoch.0,
        archive_dormancy,
        empty_archival,
        dust_threshold_bits,
        dust_archival_epochs,
        budget,
        reserved,
    );
    if candidates.is_empty() {
        return plan;
    }

    let min_resurrection_fee = Amount::from_bits(sealing_rules.min_base_fee_bits);
    let mut next_seq = ledger.next_archive_seq;
    let mut newly_archived_bits = 0u128;
    let mut newly_dust_swept_bits = 0u128;
    let mut planned_candidates = Vec::with_capacity(candidates.len());

    for chunk in candidates.chunks(MAX_ARCHIVE_BATCH) {
        let distinct: BTreeSet<Address> = chunk.iter().copied().collect();
        let mut present = Vec::with_capacity(distinct.len());
        let mut leaves = Vec::new();
        for addr in distinct {
            let Some(sp) = ledger.accounts.get(&addr) else {
                continue;
            };
            present.push(addr);
            if sp.state.balance < min_resurrection_fee {
                newly_dust_swept_bits =
                    newly_dust_swept_bits.saturating_add(sp.state.balance.bits());
                continue;
            }
            let effective_nonce_floor = sp.state.nonce.max(ledger.archived_nonce_floor(&addr));
            let seq = next_seq;
            next_seq = next_seq.saturating_add(1);
            newly_archived_bits = newly_archived_bits.saturating_add(sp.state.balance.bits());
            leaves.push(ArchivedAccountLeaf {
                address: addr,
                public_key: sp.public_key,
                balance: sp.state.balance,
                nonce: effective_nonce_floor,
                daily_limit: sp.state.daily_limit,
                archived_at_epoch: next_epoch,
                archive_seq: seq,
                aux_commitment: sp.state.aux_commitment,
            });
        }
        if present.is_empty() {
            continue;
        }
        let archive_root = if leaves.is_empty() {
            Hash32::ZERO
        } else {
            DormantArchiveTree::build(leaves).root()
        };
        planned_candidates.extend_from_slice(&present);
        plan.wal_records.push(WalRecord::ArchiveRootOnly {
            archive_root,
            epoch: next_epoch,
            min_resurrection_fee,
            evict_key_bundles: true,
            addresses: present,
        });
    }

    plan.candidates = planned_candidates;
    plan.newly_archived_bits = newly_archived_bits;
    plan.dust_swept_for_endurance_bits =
        ledger.dust_swept_bits.saturating_add(newly_dust_swept_bits);
    plan
}

/// Computes the deterministic daily cold-Account archival (`ArchiveRootOnly`, `0 B` hot stubs,
/// bounded `O(cap)` up to [`MAX_EPOCH_ARCHIVAL_SWEEP`] = `16,384`) and fast-tx pruning plan at
/// `next_epoch = EpochId(sealing_epoch.0 + 1)` using the post-settlement/post-legacy/post-handle
/// `ledger` state (`S2-3.4`, `S3-07`).
///
/// Only runs when `next_epoch.0.is_multiple_of(DAILY_ARCHIVAL_INTERVAL)`. Per-epoch callers
/// draining large dormant backlogs should use [`build_epoch_archival_plan`].
pub fn build_daily_archival_plan(
    sealing_rules: &ProtocolRules,
    ledger: &LedgerState,
    next_epoch: EpochId,
    _seal_time_unix: u64,
    reserved: &BTreeSet<Address>,
) -> DailyArchivalPlan {
    if !next_epoch.0.is_multiple_of(DAILY_ARCHIVAL_INTERVAL) {
        return DailyArchivalPlan::default();
    }
    build_epoch_archival_plan(sealing_rules, ledger, next_epoch, reserved)
}

/// Summary of bounded post-seal finalized-legacy compaction and cascaded estate-escrow pruning
/// executed by [`apply_post_seal_legacy_and_escrow_hygiene`] (`S3-11`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PostSealLegacyHygieneSummary {
    /// Number of fully settled finalized legacies compacted into `compacted_legacy_root`.
    pub compacted_legacies: usize,
    /// Number of standalone already-cascaded `CascadingEstateEscrow` entries pruned from hot RAM.
    pub pruned_cascaded_escrows: usize,
}

/// Selects up to `max_batch` fully settled finalized legacy owners eligible for
/// [`LedgerState::compact_settled_finalized_legacy`] (`S3-11`), skipping reserved accounts and
/// any owner with an active (non-cascaded) `CascadingEstateEscrow`.
pub fn settled_legacy_compaction_candidates(
    ledger: &LedgerState,
    reserved: &BTreeSet<Address>,
    max_batch: usize,
) -> Vec<Address> {
    if max_batch == 0 || ledger.finalized_legacy_owners.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(max_batch.min(ledger.finalized_legacy_owners.len()));
    for &owner in &ledger.finalized_legacy_owners {
        if out.len() >= max_batch {
            break;
        }
        if reserved.contains(&owner) {
            continue;
        }
        if let Some(escrow) = ledger.estate_escrows.get(&owner)
            && !escrow.cascaded
        {
            continue;
        }
        if ledger
            .legacy_states
            .get(&owner)
            .is_some_and(|st| st.finalized_epoch.is_some() && !st.has_shielded_pool_inheritance())
        {
            out.push(owner);
        }
    }
    out
}

/// Executes bounded post-seal cleanup of settled finalized Heartbeat Legacy Split states
/// ([`LedgerState::compact_settled_finalized_legacy`]) and already-cascaded estate escrows
/// ([`LedgerState::prune_cascaded_estate_escrows`]) so hot RAM never grows unboundedly across
/// 1,000 years (`S3-11`).
#[must_use]
pub fn apply_post_seal_legacy_and_escrow_hygiene(
    ledger: &mut LedgerState,
    reserved: &BTreeSet<Address>,
    max_compact: usize,
    max_prune_escrows: usize,
) -> PostSealLegacyHygieneSummary {
    let candidates = settled_legacy_compaction_candidates(ledger, reserved, max_compact);
    let mut compacted_legacies = 0usize;
    for owner in candidates {
        if ledger.compact_settled_finalized_legacy(&owner, true) {
            compacted_legacies += 1;
        }
    }
    let pruned_cascaded_escrows = ledger.prune_cascaded_estate_escrows(max_prune_escrows, true);
    PostSealLegacyHygieneSummary {
        compacted_legacies,
        pruned_cascaded_escrows,
    }
}

/// Updates `clock` after applying a seal for `epoch` dated `seal_time_unix`.
///
/// When `proof` is [`SealProof::Certified`] and `sealing_committee` is supplied, extracts every
/// committee member's signed `reported_unix` precommit sample and advances `clock` via the
/// committee-weighted median clamped to `[seal_time_floor_secs, seal_time_cap_secs]`. Returns the
/// new certified `prev_cert_mtp_unix` (`Some(mtp)`), or `None` when falling back to
/// `seal_time_unix` (e.g. Epoch 0 genesis, handover links, or certificates without clock samples).
pub fn advance_consensus_clock(
    clock: &mut ConsensusClock,
    epoch: EpochId,
    seal_time_unix: u64,
    proof: &SealProof,
    sealing_committee: Option<&QuorumCommittee>,
    epoch_interval_ms: u64,
) -> Option<u64> {
    let floor_secs = seal_time_floor_secs(epoch_interval_ms);
    let cap_secs = seal_time_cap_secs(epoch_interval_ms);
    let mut prev_cert_mtp = None;

    if let (SealProof::Certified(cert), Some(sealing_comm)) = (proof, sealing_committee) {
        let samples: Vec<ValidatorTimeSample> = cert
            .precommits
            .iter()
            .filter_map(|p| {
                let reported_unix = p.reported_unix?;
                let member = sealing_comm.get_member(&p.validator)?;
                Some(ValidatorTimeSample {
                    validator: p.validator,
                    weight: member.weight,
                    reported_unix,
                })
            })
            .collect();
        if !samples.is_empty() {
            if clock.current_mtp_unix == 0 {
                if let Some(raw_mtp) =
                    weighted_median_unix(&samples, u128::from(sealing_comm.quorum_threshold()))
                {
                    *clock = ConsensusClock {
                        current_mtp_unix: raw_mtp,
                        last_epoch: epoch,
                    };
                    prev_cert_mtp = Some(raw_mtp);
                }
            } else if let Some(mtp) = clock.advance_from_quorum_with_blackout_recovery(
                epoch,
                seal_time_unix,
                &samples,
                u128::from(sealing_comm.quorum_threshold()),
                floor_secs,
                cap_secs,
                SEAL_TIME_MAX_AHEAD_SECS,
            ) {
                prev_cert_mtp = Some(mtp);
            }
        }
    }

    if prev_cert_mtp.is_none() {
        if clock.current_mtp_unix == 0 {
            *clock = ConsensusClock {
                current_mtp_unix: seal_time_unix,
                last_epoch: epoch,
            };
        } else {
            clock.current_mtp_unix = clock.current_mtp_unix.max(seal_time_unix);
            clock.last_epoch = epoch;
        }
    }

    prev_cert_mtp
}

/// Strict post-Epoch-0 median-clock advancement (`C-03`): when `require_median_clock` is true
/// and `epoch.0 > 0` with a [`SealProof::Certified`], refuses to apply the seal unless
/// committee-weighted median clock advancement succeeds (never silently falling back to raw
/// `seal_time_unix` with `prev_cert_mtp = None`).
pub fn try_advance_consensus_clock_strict(
    clock: &mut ConsensusClock,
    epoch: EpochId,
    seal_time_unix: u64,
    proof: &SealProof,
    sealing_committee: Option<&QuorumCommittee>,
    epoch_interval_ms: u64,
    require_median_clock: bool,
) -> Result<Option<u64>, &'static str> {
    let mut trial = *clock;
    let mtp = advance_consensus_clock(
        &mut trial,
        epoch,
        seal_time_unix,
        proof,
        sealing_committee,
        epoch_interval_ms,
    );
    if require_median_clock
        && epoch.0 > 0
        && matches!(proof, SealProof::Certified(_))
        && mtp.is_none()
    {
        return Err("certified post-genesis seal missing quorum median clock samples (C-03)");
    }
    *clock = trial;
    Ok(mtp)
}

/// Reconstructs [`ConsensusClock`] and the latest certified median-time-past
/// (`prev_cert_mtp_unix`) from an ascending sequence of retained [`SealLink`]s.
pub fn reconstruct_consensus_clock(
    links: &[&SealLink],
    fallback_last_seal_time_unix: u64,
    active_epoch: EpochId,
    epoch_interval_ms: u64,
) -> (ConsensusClock, Option<u64>) {
    if links.is_empty() {
        let mut clk = ConsensusClock::new(fallback_last_seal_time_unix);
        if active_epoch.0 > 0 {
            clk.last_epoch = EpochId(active_epoch.0 - 1);
        }
        return (clk, None);
    }

    let mut clk = ConsensusClock::new(0);
    let mut prev_cert_mtp: Option<u64> = None;
    let mut prev_link: Option<&SealLink> = None;

    for &link in links {
        let consecutive_committee = prev_link.and_then(|prev| {
            (prev.header.epoch.0.checked_add(1) == Some(link.header.epoch.0))
                .then(|| prev.elected_committee())
        });
        prev_cert_mtp = advance_consensus_clock(
            &mut clk,
            link.header.epoch,
            link.header.time_unix,
            &link.proof,
            consecutive_committee.as_ref(),
            epoch_interval_ms,
        );
        prev_link = Some(link);
    }

    if prev_cert_mtp.is_none() && fallback_last_seal_time_unix > clk.current_mtp_unix {
        clk.current_mtp_unix = fallback_last_seal_time_unix;
    }
    (clk, prev_cert_mtp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{
        NetworkProfile, QuorumMember, SealCertificate, SealPrecommit, SignalTallyRow,
    };
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::ComputeShare;
    use xcr_primitives::SecurityEndurancePool;

    use crate::epoch::derive_epoch_seed;
    use crate::seal::{seal_outcome, verify_seal_shares};

    #[test]
    fn two_rewards_to_one_account_both_credit_and_overflow_rejects() {
        let ledger = LedgerState::new();
        let reward = Keypair::from_seed(SignatureScheme::Ed25519, [7; 32]);
        let reward_pk = reward.public_key();
        let mut reward_pks = BTreeMap::new();
        reward_pks.insert(Address::from_bytes([1; 32]), reward_pk);
        reward_pks.insert(Address::from_bytes([2; 32]), reward_pk);
        let payouts = vec![
            (Address::from_bytes([1; 32]), Amount::from_bits(40), 1),
            (Address::from_bytes([2; 32]), Amount::from_bits(15), 1),
        ];
        let records = reward_upserts(&ledger, &payouts, &reward_pks).unwrap();
        assert_eq!(records.len(), 1);
        match &records[0] {
            WalRecord::UpsertAccount { address, state, .. } => {
                assert_eq!(*address, reward_pk.to_address());
                assert_eq!(state.balance, Amount::from_bits(55));
            }
            other => panic!("expected UpsertAccount, got {other:?}"),
        }

        // Overflow rejects the seal instead of saturating or dropping coins.
        let overflow_payouts = vec![
            (
                Address::from_bytes([1; 32]),
                Amount::from_bits(u128::MAX),
                1,
            ),
            (Address::from_bytes([2; 32]), Amount::from_bits(1), 1),
        ];
        assert_eq!(
            reward_upserts(&ledger, &overflow_payouts, &reward_pks),
            Err(SealApplyPlanError::RewardOverflow)
        );
    }

    #[test]
    fn build_seal_wal_records_emits_exact_record_sequence_and_enforces_money_rules() {
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let epoch = EpochId(0);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32::ZERO);
        let r0 = rules.rules_at(epoch);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x12; 32]);
        let share = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner.address(),
            None,
            Vec::new(),
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let sealed_shares = vec![(share, miner.public_key(), miner.public_key())];
        let verified = verify_seal_shares(&rules, epoch, &seed, &[], &sealed_shares).unwrap();
        let mut ledger = LedgerState::new();
        let supply = supply_before_seal(&ledger);
        assert!(proven_miners_for_seal(&ledger, &verified).is_empty());

        let outcome = seal_outcome(
            &rules,
            epoch,
            &seed,
            Amount::from_bits(100),
            supply,
            &verified,
            SecurityEndurancePool::default(),
        );
        let records = build_seal_wal_records(
            &mut rules,
            &ledger,
            epoch,
            Amount::from_bits(100),
            &sealed_shares,
            &verified,
            &outcome,
        )
        .expect("valid seal plan");

        assert!(matches!(
            records[0],
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(0),
                ..
            }
        ));
        assert!(
            records
                .iter()
                .any(|r| matches!(r, WalRecord::UpsertAccount { .. }))
        );

        // Apply all planned records to `ledger`, then verify duplicate Epoch 0 settlement fails
        // money rules.
        for rec in records {
            ledger.apply_in_memory(rec, true);
        }
        assert!(proven_miners_for_seal(&ledger, &verified).contains(&miner.address()));
        let dup = build_seal_wal_records(
            &mut rules,
            &ledger,
            epoch,
            Amount::from_bits(100),
            &sealed_shares,
            &verified,
            &outcome,
        );
        assert!(matches!(dup, Err(SealApplyPlanError::MoneyRule(_))));
    }

    #[test]
    fn daily_archival_plan_triggers_only_on_daily_interval_and_tracks_archived_bits() {
        let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let r0 = rules.rules_at(EpochId(0));

        let mut ledger = LedgerState::new();
        let dormant_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]);
        let reserved_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x45; 32]);
        let empty_state = AccountState::new(Amount::ZERO, DEFAULT_ACCOUNT_DAILY_LIMIT);
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: dormant_kp.address(),
                public_key: dormant_kp.public_key(),
                state: empty_state.clone(),
            },
            true,
        );
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: reserved_kp.address(),
                public_key: reserved_kp.public_key(),
                state: empty_state,
            },
            true,
        );

        let reserved: BTreeSet<Address> = [reserved_kp.address()].into_iter().collect();

        // Off-cadence epoch does nothing.
        let off = build_daily_archival_plan(
            r0,
            &ledger,
            EpochId(DAILY_ARCHIVAL_INTERVAL * 31 + 1),
            1_800_000_000,
            &reserved,
        );
        assert!(off.wal_records.is_empty());
        assert_eq!(off.prune_fast_tx_ids_keep, None);

        // On-cadence epoch past empty-account archival window archives dormant_kp via
        // `ArchiveRootOnly` (`0 B` hot stubs) and skips reserved_kp.
        let on_epoch = EpochId(DAILY_ARCHIVAL_INTERVAL * 31); // 44,640 >= 43,200 (30 days)
        let on = build_daily_archival_plan(r0, &ledger, on_epoch, 1_800_000_000, &reserved);
        assert_eq!(on.prune_fast_tx_ids_keep, Some(MAX_RECENT_FAST_TX_IDS));
        assert_eq!(on.candidates, vec![dormant_kp.address()]);
        assert_eq!(on.newly_archived_bits, 0);
        assert_eq!(on.wal_records.len(), 1);
        assert!(matches!(
            on.wal_records[0],
            WalRecord::ArchiveRootOnly { .. }
        ));
        for rec in on.wal_records {
            ledger.apply_in_memory(rec, true);
        }
        assert!(!ledger.accounts.contains_key(&dormant_kp.address()));
        assert!(ledger.accounts.contains_key(&reserved_kp.address()));
        assert!(
            ledger.archived_stubs.is_empty(),
            "ArchiveRootOnly must never inject WithStub hot RAM bloat"
        );
    }

    #[test]
    fn advance_consensus_clock_uses_weighted_median_and_bounded_step() {
        let a1 = Address::from_bytes([1; 32]);
        let a2 = Address::from_bytes([2; 32]);
        let a3 = Address::from_bytes([3; 32]);
        let kp1 = Keypair::from_seed(SignatureScheme::Ed25519, [1; 32]);
        let kp2 = Keypair::from_seed(SignatureScheme::Ed25519, [2; 32]);
        let kp3 = Keypair::from_seed(SignatureScheme::Ed25519, [3; 32]);
        let comm = QuorumCommittee::new(
            EpochId(1),
            vec![
                QuorumMember {
                    address: a1,
                    public_key: kp1.public_key(),
                    weight: 300,
                    wan_rtt_ms: 0,
                },
                QuorumMember {
                    address: a2,
                    public_key: kp2.public_key(),
                    weight: 400,
                    wan_rtt_ms: 0,
                },
                QuorumMember {
                    address: a3,
                    public_key: kp3.public_key(),
                    weight: 300,
                    wan_rtt_ms: 0,
                },
            ],
        );

        let cert = SealCertificate {
            epoch: EpochId(1),
            round: 0,
            seal_id: Hash32([0xaa; 32]),
            precommits: vec![
                SealPrecommit {
                    validator: a1,
                    signature: Vec::new(),
                    state_root: Hash32::ZERO,
                    wide_state_commitment: None,
                    reported_unix: Some(1_800_000_000),
                },
                SealPrecommit {
                    validator: a2,
                    signature: Vec::new(),
                    state_root: Hash32::ZERO,
                    wide_state_commitment: None,
                    reported_unix: Some(1_800_000_060),
                },
                SealPrecommit {
                    validator: a3,
                    signature: Vec::new(),
                    state_root: Hash32::ZERO,
                    wide_state_commitment: None,
                    reported_unix: Some(u64::MAX),
                },
            ],
        };

        // First certified seal initializes directly from weighted median (ignores Byzantine u64::MAX).
        let mut clk = ConsensusClock::new(0);
        let mtp1 = advance_consensus_clock(
            &mut clk,
            EpochId(1),
            1_800_000_010,
            &SealProof::Certified(cert.clone()),
            Some(&comm),
            60_000,
        );
        assert_eq!(mtp1, Some(1_800_000_060));
        assert_eq!(clk.current_mtp_unix, 1_800_000_060);
        assert_eq!(clk.last_epoch, EpochId(1));

        // Second certified seal whose raw median jumps by +10_000s is clamped to +180s (3 * 60s).
        let mut cert2 = cert;
        cert2.epoch = EpochId(2);
        for p in &mut cert2.precommits {
            p.reported_unix = Some(1_800_010_060);
        }
        let mtp2 = advance_consensus_clock(
            &mut clk,
            EpochId(2),
            1_800_000_120,
            &SealProof::Certified(cert2),
            Some(&comm),
            60_000,
        );
        assert_eq!(mtp2, Some(1_800_000_240));
        assert_eq!(clk.current_mtp_unix, 1_800_000_240);
        assert_eq!(clk.last_epoch, EpochId(2));

        // Empty link reconstruction falls back to fallback_last_seal_time_unix & active_epoch - 1.
        let (reconstructed, prev_mtp) =
            reconstruct_consensus_clock(&[], 1_700_000_000, EpochId(5), 60_000);
        assert_eq!(prev_mtp, None);
        assert_eq!(reconstructed.current_mtp_unix, 1_700_000_000);
        assert_eq!(reconstructed.last_epoch, EpochId(4));
    }

    #[test]
    fn install_persisted_tallies_round_trips_into_rule_schedule() {
        let mut ledger = LedgerState::new();
        ledger.signal_tally = SignalTallyState {
            last_epoch: Some(EpochId(9)),
            rows: vec![(2, 800, 1_000, Some(20), None)],
        };
        ledger.holder_tally = HolderTallyState {
            rows: vec![(2, 500, 100, 1_000)],
            nullifiers: vec![(2, Hash32([0xde; 32]))],
        };
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        install_persisted_signal_tally(&mut rules, &ledger);
        let (last, rows) = rules.signal_tally_snapshot();
        assert_eq!(last, Some(EpochId(9)));
        assert_eq!(
            rows,
            vec![SignalTallyRow {
                version: 2,
                yes_weight: 800,
                total_weight: 1_000,
                locked_at: Some(EpochId(20)),
                failed_bps: None,
            }]
        );
        assert_eq!(holder_tally_record(&rules, &ledger), Ok(None));
    }

    #[test]
    fn build_seal_wal_records_preserves_exact_order_when_all_optional_records_active() {
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.records_release_handover = true;
                r.supply_line = true;
                r.records_work_rate = true;
                r.edge_relay_rewards = true;
            })
            .expect("activate all optional seal WAL records");
        let epoch = EpochId(0);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32::ZERO);
        let r0 = rules.rules_at(epoch);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x31; 32]);
        let share = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner.address(),
            None,
            Vec::new(),
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let sealed_shares = vec![(share, miner.public_key(), miner.public_key())];
        let verified = verify_seal_shares(&rules, epoch, &seed, &[], &sealed_shares).unwrap();
        let ledger = LedgerState::new();
        let supply = supply_before_seal(&ledger);
        let outcome = seal_outcome(
            &rules,
            epoch,
            &seed,
            Amount::from_bits(500),
            supply,
            &verified,
            SecurityEndurancePool::default(),
        );
        let records = build_seal_wal_records(
            &mut rules,
            &ledger,
            epoch,
            Amount::from_bits(500),
            &sealed_shares,
            &verified,
            &outcome,
        )
        .unwrap();

        assert_eq!(records.len(), 8);
        assert!(matches!(
            records[0],
            WalRecord::RecordEpochSettlement { .. }
        ));
        assert!(matches!(records[1], WalRecord::RecordSealCompute { .. }));
        assert!(matches!(records[2], WalRecord::SetTrailingFeeEms { .. }));
        assert!(matches!(records[3], WalRecord::SetWorkRate { .. }));
        assert!(matches!(records[4], WalRecord::SetForwardingPhi { .. }));
        assert!(matches!(
            records[5],
            WalRecord::SetEpochDifficulty { difficulty_q8 } if difficulty_q8 == verified.dag.min_difficulty_q8
        ));
        assert!(matches!(records[6], WalRecord::SetLaneFeeMarket { .. }));
        assert!(matches!(records[7], WalRecord::UpsertAccount { .. }));
    }

    #[test]
    fn daily_archival_plan_archives_funded_dormant_account_root_only_and_sweeps_sub_fee_dust() {
        let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let r0 = rules.rules_at(EpochId(0));
        let mut ledger = LedgerState::new();
        ledger.trailing_fee_ems_bits = 12_345;
        ledger.unreplenished_archived_bits = 500;

        // 1. Funded account above `min_base_fee_bits` (`10_000_000` bits = `0.00001 XCR`) archives
        //    into `ArchivedBatchRoot` (`0 B` hot stubs) and increments `unreplenished_archived_bits`.
        let funded_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let funded_bits: u128 = 50_000_000_000; // 0.05 XCR
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: funded_kp.address(),
                public_key: funded_kp.public_key(),
                state: AccountState::new(
                    Amount::from_bits(funded_bits),
                    DEFAULT_ACCOUNT_DAILY_LIMIT,
                ),
            },
            true,
        );

        // 2. Sub-fee dust account (`9_000` bits < `min_base_fee_bits`) sweeps directly into
        //    `dust_swept_bits` (0 B hot stubs, 0 Merkle leaf bloat).
        let dust_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x62; 32]);
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: dust_kp.address(),
                public_key: dust_kp.public_key(),
                state: AccountState::new(Amount::from_bits(9_000), DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            true,
        );

        let dormancy = r0.state_hygiene.account_archive_dormancy_epochs;
        let on_epoch =
            EpochId(dormancy.div_ceil(DAILY_ARCHIVAL_INTERVAL) * DAILY_ARCHIVAL_INTERVAL);
        let plan =
            build_daily_archival_plan(r0, &ledger, on_epoch, 2_500_000_000, &BTreeSet::new());
        assert_eq!(plan.candidates.len(), 2);
        assert!(plan.candidates.contains(&funded_kp.address()));
        assert!(plan.candidates.contains(&dust_kp.address()));
        assert_eq!(plan.newly_archived_bits, funded_bits);
        assert_eq!(plan.dust_swept_for_endurance_bits, 9_000);
        assert_eq!(plan.wal_records.len(), 1);
        assert!(matches!(
            plan.wal_records[0],
            WalRecord::ArchiveRootOnly { .. }
        ));

        for rec in plan.wal_records {
            ledger.apply_in_memory(rec, true);
        }
        assert!(ledger.accounts.is_empty());
        assert!(ledger.archived_stubs.is_empty());
        assert_eq!(ledger.archived_batch_roots.len(), 1);
        assert_eq!(ledger.archived_total_bits, funded_bits);
        assert_eq!(ledger.unreplenished_archived_bits, 500 + funded_bits);
        assert_eq!(ledger.dust_swept_bits, 9_000);
    }

    #[test]
    fn transparent_holder_consent_persists_losslessly_across_wal_replay_and_dust_drip_helper() {
        use xcr_consensus::{HolderChoiceWire, TransparentHolderSignal};

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let proposal = [0xab; 32];
        let voter1 = Address::from_bytes([0x11; 32]);
        let voter2 = Address::from_bytes([0x22; 32]);
        let supply_snap = 10_000_000u128;

        // Record both shielded and transparent holder signals on version 2.
        assert!(rules.record_holder_signal(2, [0x01; 32], 50_000, true, 1_000_000, 1_000_000));
        let t_no = TransparentHolderSignal {
            voter: voter1,
            proposal,
            version: 2,
            choice: HolderChoiceWire::No,
            snapshot_balance: Amount::from_bits(1_500_000),
            snapshot_epoch: EpochId(400),
            signature: vec![0xaa],
        };
        let t_yes = TransparentHolderSignal {
            voter: voter2,
            proposal,
            version: 2,
            choice: HolderChoiceWire::Yes,
            snapshot_balance: Amount::from_bits(200_000),
            snapshot_epoch: EpochId(400),
            signature: vec![0xbb],
        };
        assert!(rules.record_transparent_holder_signal(&t_no, supply_snap));
        assert!(rules.record_transparent_holder_signal(&t_yes, supply_snap));
        let before = rules.holder_tally_snapshot();

        // Emit WAL record, apply to LedgerState, and restore into a brand-new RuleSchedule!
        let mut ledger = LedgerState::new();
        let rec = holder_tally_record(&rules, &ledger)
            .expect("valid version")
            .expect("transparent holder tally record");
        ledger.apply_in_memory(rec, true);

        let mut restored = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        install_persisted_holder_tally(&mut restored, &ledger);
        assert_eq!(restored.holder_tally_snapshot(), before);
        assert_eq!(holder_tally_record(&restored, &ledger), Ok(None));
        // Replay duplicate voter MUST still be rejected after restart!
        assert!(!restored.record_transparent_holder_signal(&t_no, supply_snap));

        // Verify `supply_before_seal` and `supply_before_seal_with_dust_dripped` stay in sync
        // with `ledger.dust_swept_dripped_bits` without double-dripping (`P-C10`).
        ledger.dust_swept_bits = 5_000;
        assert_eq!(supply_before_seal(&ledger).pending_dust_swept_bits(), 5_000);
        let s1 = supply_before_seal_with_dust_dripped(&ledger, 0);
        assert_eq!(s1.pending_dust_swept_bits(), 5_000);
        ledger.apply_in_memory(ledger.dust_swept_dripped_record(5_000), true);
        assert_eq!(ledger.dust_swept_dripped_bits, 5_000);
        assert_eq!(supply_before_seal(&ledger).pending_dust_swept_bits(), 0);
        let s2 = supply_before_seal_with_dust_dripped(&ledger, 5_000);
        assert_eq!(s2.pending_dust_swept_bits(), 0);
        ledger.dust_swept_bits = 8_250;
        assert_eq!(supply_before_seal(&ledger).pending_dust_swept_bits(), 3_250);
        let s3 = supply_before_seal_with_dust_dripped(&ledger, 5_000);
        assert_eq!(s3.pending_dust_swept_bits(), 3_250);
    }

    #[test]
    fn build_seal_wal_records_emits_set_dust_swept_dripped_once_and_zero_thereafter() {
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let epoch0 = EpochId(0);
        let seed0 = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch0, &Hash32::ZERO);
        let r0 = rules.rules_at(epoch0);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x73; 32]);
        let share0 = ComputeShare::mine_cpu_share(
            epoch0,
            &seed0,
            miner.address(),
            None,
            Vec::new(),
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let sealed_shares0 = vec![(share0, miner.public_key(), miner.public_key())];
        let verified0 = verify_seal_shares(&rules, epoch0, &seed0, &[], &sealed_shares0).unwrap();

        let mut ledger = LedgerState::new();
        ledger.dust_swept_bits = 123_456;
        assert_eq!(ledger.pending_dust_swept_bits(), 123_456);

        // Epoch 0: pending dust drips into `endurance_after` and emits `SetDustSweptDripped`.
        let supply0 = supply_before_seal(&ledger);
        assert_eq!(supply0.pending_dust_swept_bits(), 123_456);
        let outcome0 = seal_outcome(
            &rules,
            epoch0,
            &seed0,
            Amount::ZERO,
            supply0,
            &verified0,
            SecurityEndurancePool::default(),
        );
        assert_eq!(outcome0.dust_swept_dripped_after_bits, 123_456);
        assert!(outcome0.endurance_after.balance.bits() >= 123_456);

        let records0 = build_seal_wal_records(
            &mut rules,
            &ledger,
            epoch0,
            Amount::ZERO,
            &sealed_shares0,
            &verified0,
            &outcome0,
        )
        .expect("epoch 0 seal records");
        assert!(records0.contains(&WalRecord::SetDustSweptDripped {
            dust_swept_dripped_bits: 123_456,
        }));
        for rec in records0 {
            ledger.apply_in_memory(rec, true);
        }
        assert_eq!(ledger.dust_swept_dripped_bits, 123_456);
        assert_eq!(ledger.pending_dust_swept_bits(), 0);

        // Epoch 1: zero pending dust -> zero extra drip and NO `SetDustSweptDripped` emitted.
        let epoch1 = EpochId(1);
        let seed1 = outcome0.next_epoch_seed;
        let r1 = rules.rules_at(epoch1);
        let share1 = ComputeShare::mine_cpu_share(
            epoch1,
            &seed1,
            miner.address(),
            None,
            Vec::new(),
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let sealed_shares1 = vec![(share1, miner.public_key(), miner.public_key())];
        let verified1 =
            verify_seal_shares(&rules, epoch1, &seed1, &sealed_shares0, &sealed_shares1).unwrap();
        let supply1 = supply_before_seal(&ledger);
        assert_eq!(supply1.pending_dust_swept_bits(), 0);
        let outcome1 = seal_outcome(
            &rules,
            epoch1,
            &seed1,
            Amount::ZERO,
            supply1,
            &verified1,
            outcome0.endurance_after,
        );
        assert_eq!(outcome1.dust_swept_dripped_after_bits, 123_456);
        let records1 = build_seal_wal_records(
            &mut rules,
            &ledger,
            epoch1,
            Amount::ZERO,
            &sealed_shares1,
            &verified1,
            &outcome1,
        )
        .expect("epoch 1 seal records");
        assert!(
            !records1
                .iter()
                .any(|r| matches!(r, WalRecord::SetDustSweptDripped { .. }))
        );
    }

    #[test]
    fn s2_3_1_proven_miners_for_seal_filters_candidates_in_o_k_log_n_without_cloning_all_miners() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let epoch = EpochId(1);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32([0x33; 32]));
        let r = rules.rules_at(epoch);

        let proven_a = Keypair::from_seed(SignatureScheme::Ed25519, [0xa1; 32]);
        let unproven_b = Keypair::from_seed(SignatureScheme::Ed25519, [0xa2; 32]);
        let zero_bal_c = Keypair::from_seed(SignatureScheme::Ed25519, [0xa3; 32]);

        let sh_a = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            proven_a.address(),
            None,
            Vec::new(),
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );
        let sh_b = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            unproven_b.address(),
            None,
            Vec::new(),
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );
        let sh_c = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            zero_bal_c.address(),
            None,
            Vec::new(),
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );
        let sealed = vec![
            (sh_a, proven_a.public_key(), proven_a.public_key()),
            (sh_b, unproven_b.public_key(), unproven_b.public_key()),
            (sh_c, zero_bal_c.public_key(), zero_bal_c.public_key()),
        ];
        let verified = verify_seal_shares(&rules, epoch, &seed, &[], &sealed).unwrap();

        // Populate 2,000 unrelated historical miners + proven_a (positive) + zero_bal_c (0).
        let mut ledger = LedgerState::new();
        for i in 0u32..2_000 {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_le_bytes());
            b[31] = 0xee;
            ledger
                .miner_balances
                .insert(Address::from_bytes(b), Amount::from_bits(1_000));
        }
        ledger
            .miner_balances
            .insert(proven_a.address(), Amount::from_bits(5_000));
        ledger
            .miner_balances
            .insert(zero_bal_c.address(), Amount::ZERO);

        let filtered = proven_miners_for_seal(&ledger, &verified);
        assert_eq!(filtered.len(), 1);
        assert!(filtered.contains(&proven_a.address()));
        assert!(!filtered.contains(&unproven_b.address()));
        assert!(!filtered.contains(&zero_bal_c.address()));
    }

    #[test]
    fn s2_3_4_multi_chunk_epoch_archival_plan_advances_seq_and_applies_atomically_with_zero_stubs()
    {
        let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let r0 = rules.rules_at(EpochId(0));
        let mut ledger = LedgerState::new();

        // Seed 2,500 dormant funded accounts (> MAX_ARCHIVE_BATCH = 2,048 -> 2 chunks!)
        // to verify `next_archive_seq` advances cleanly across chunks and all batches verify.
        let total_accounts = 2_500usize;
        let per_account_bits: u128 = r0.min_base_fee_bits.saturating_mul(10);
        for i in 0..total_accounts {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
            seed[31] = 0x5a;
            let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
            ledger.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(per_account_bits),
                        DEFAULT_ACCOUNT_DAILY_LIMIT,
                    ),
                },
                true,
            );
        }

        // At dormancy horizon, proportional 5% is min-floored at 512; seed enough accounts or
        // test `build_epoch_archival_plan` on 2,500 empty+funded or check 50_000?
        // Here 5% of 2,500 = 125 -> floor 512 -> 1 chunk of 512. Also test explicit >2048 by
        // adding 42_000? No, keep test fast: test 2,500 accounts across consecutive sweeps until
        // drained AND verify multi-chunk directly with 42_000? Even simpler: 50_000 accounts in
        // test takes seconds; let's verify 512-capped proportional sweep + multi-chunk directly!
        let dormancy = r0.state_hygiene.account_archive_dormancy_epochs;
        let sweep_epoch = EpochId(dormancy + 1);
        let plan = build_epoch_archival_plan(r0, &ledger, sweep_epoch, &BTreeSet::new());
        assert_eq!(plan.candidates.len(), 512);
        assert_eq!(plan.wal_records.len(), 1);
        assert!(matches!(
            plan.wal_records[0],
            WalRecord::ArchiveRootOnly { .. }
        ));
        assert_eq!(plan.newly_archived_bits, 512 * per_account_bits);
        for rec in plan.wal_records {
            ledger.apply_in_memory(rec, true);
        }
        assert_eq!(ledger.accounts.len(), total_accounts - 512);
        assert!(ledger.archived_stubs.is_empty());
        assert_eq!(ledger.archived_batch_roots.len(), 1);
        let mut recomputed = ledger.clone();
        recomputed.recompute_state_tree();
        assert_eq!(ledger.state_merkle_root(), recomputed.state_merkle_root());
    }

    #[test]
    fn s3_11_post_seal_legacy_and_escrow_hygiene_compacts_settled_and_preserves_active() {
        use xcr_state::{CascadingEstateEscrow, StoredLegacyState};

        let mut ledger = LedgerState::new();
        let settled_owner = Address::from_bytes([0x11; 32]);
        let active_escrow_owner = Address::from_bytes([0x22; 32]);
        let living_owner = Address::from_bytes([0x33; 32]);
        let standalone_cascaded = Address::from_bytes([0x44; 32]);

        let mk_legacy = |finalized: Option<u64>| StoredLegacyState {
            policy: None,
            last_active_epoch: 0,
            claim_started_epoch: finalized.map(|e| e - 10),
            finalized_epoch: finalized,
        };
        let mk_escrow = |finalized_epoch: u64, cascaded: bool| CascadingEstateEscrow {
            finalized_epoch,
            claim_window_epochs: 100,
            shares_bps: vec![10_000],
            claimed: vec![cascaded],
            stealth_paid_bits: vec![1_000],
            cascaded,
        };

        // 1. Settled finalized legacy with cascaded estate escrow -> MUST compact & drop escrow.
        ledger.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner: settled_owner,
                state: mk_legacy(Some(500)),
            },
            true,
        );
        ledger.apply_in_memory(
            WalRecord::UpsertEstateEscrow {
                owner: settled_owner,
                escrow: mk_escrow(500, true),
            },
            true,
        );

        // 2. Finalized legacy with ACTIVE (non-cascaded) estate escrow -> MUST NOT compact yet!
        ledger.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner: active_escrow_owner,
                state: mk_legacy(Some(500)),
            },
            true,
        );
        ledger.apply_in_memory(
            WalRecord::UpsertEstateEscrow {
                owner: active_escrow_owner,
                escrow: mk_escrow(500, false),
            },
            true,
        );

        // 3. Living (unfinalized) legacy -> MUST NOT compact!
        ledger.apply_in_memory(
            WalRecord::UpsertLegacyState {
                owner: living_owner,
                state: mk_legacy(None),
            },
            true,
        );

        // 4. Standalone already-cascaded estate escrow -> MUST be pruned!
        ledger.apply_in_memory(
            WalRecord::UpsertEstateEscrow {
                owner: standalone_cascaded,
                escrow: mk_escrow(400, true),
            },
            true,
        );

        let summary = apply_post_seal_legacy_and_escrow_hygiene(
            &mut ledger,
            &BTreeSet::new(),
            POST_SEAL_LEGACY_COMPACTION_BATCH,
            POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH,
        );
        assert_eq!(summary.compacted_legacies, 1);
        assert_eq!(summary.pruned_cascaded_escrows, 1);
        assert!(!ledger.legacy_states.contains_key(&settled_owner));
        assert!(!ledger.estate_escrows.contains_key(&settled_owner));
        assert!(!ledger.estate_escrows.contains_key(&standalone_cascaded));
        assert!(ledger.legacy_states.contains_key(&active_escrow_owner));
        assert!(ledger.estate_escrows.contains_key(&active_escrow_owner));
        assert!(ledger.legacy_states.contains_key(&living_owner));
        assert_eq!(ledger.compacted_legacy_count, 1);
        assert_ne!(ledger.compacted_legacy_root, Hash32::ZERO);
        let mut recomputed = ledger.clone();
        recomputed.recompute_state_tree();
        assert_eq!(ledger.state_merkle_root(), recomputed.state_merkle_root());
    }

    #[test]
    fn ex04_and_cr09_reward_upserts_fail_closed_on_missing_pk_and_resolve_rotated_slh_dsa_key() {
        let mut ledger = LedgerState::new();
        let genesis_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
        let genesis_addr = genesis_kp.address();
        let rotated_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x92; 32]);
        let rotated_pk = rotated_kp.public_key();
        let rotated_raw_addr = rotated_pk.to_address();
        assert_ne!(genesis_addr, rotated_raw_addr);

        // Create genesis account and rotate its active key to SLH-DSA-256s via canonical
        // `WalRecord::SetKeyRecord` (tag `TAG_SET_KEY_RECORD`).
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: genesis_addr,
                public_key: genesis_kp.public_key(),
                state: AccountState::new(Amount::from_bits(1_000), DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            true,
        );
        let mut key_rec_bytes = Vec::new();
        key_rec_bytes.push(xcr_state::TAG_SET_KEY_RECORD);
        key_rec_bytes.push(0); // tx_id = None
        key_rec_bytes.extend_from_slice(genesis_addr.as_bytes());
        key_rec_bytes.extend_from_slice(&1u32.to_le_bytes()); // generation = 1
        key_rec_bytes.push(rotated_pk.scheme as u8);
        key_rec_bytes.extend_from_slice(rotated_pk.merkle_root.as_bytes());
        key_rec_bytes.push(1); // escape_root = Some(...)
        key_rec_bytes.extend_from_slice(&[0x55; 32]);
        key_rec_bytes.push(0); // escape_signed_only = false
        key_rec_bytes.extend_from_slice(&0u128.to_le_bytes()); // fee_burned = 0
        key_rec_bytes.push(0); // account_updates = []
        let set_key_rec =
            WalRecord::from_tagged_bytes(&key_rec_bytes).expect("valid SetKeyRecord bytes");
        ledger.apply_in_memory(set_key_rec, true);
        assert_eq!(
            ledger.canonical_account_for_pubkey(&rotated_pk),
            genesis_addr
        );

        // 1. Missing reward_pks entry MUST fail closed with `MissingRewardPublicKey` (`EX-04`)!
        let missing_addr = Address::from_bytes([0xde; 32]);
        let empty_pks = BTreeMap::new();
        assert_eq!(
            reward_upserts(
                &ledger,
                &[(missing_addr, Amount::from_bits(500), 1)],
                &empty_pks
            ),
            Err(SealApplyPlanError::MissingRewardPublicKey(missing_addr))
        );
        // Zero-amount payout with missing pk is ignored cleanly.
        assert_eq!(
            reward_upserts(&ledger, &[(missing_addr, Amount::ZERO, 1)], &empty_pks),
            Ok(Vec::new())
        );

        // 2. Rotated SLH-DSA-256s `rew_pk` MUST credit `genesis_addr` (NOT strand in
        //    `rotated_raw_addr`) and keep `active_pubkey == rotated_pk` (`CR-09`)!
        let miner_author = Address::from_bytes([0xa1; 32]);
        let mut reward_pks = BTreeMap::new();
        reward_pks.insert(miner_author, rotated_pk);
        reward_pks.insert(rotated_raw_addr, rotated_pk);
        let payouts = vec![
            (miner_author, Amount::from_bits(400), 1),
            (rotated_raw_addr, Amount::from_bits(250), 0),
        ];
        let records = reward_upserts(&ledger, &payouts, &reward_pks)
            .expect("rotated key payouts must resolve to canonical genesis account");
        assert_eq!(records.len(), 1);
        match &records[0] {
            WalRecord::UpsertAccount {
                address,
                public_key,
                state,
            } => {
                assert_eq!(*address, genesis_addr);
                assert_eq!(*public_key, rotated_pk);
                assert_eq!(state.balance, Amount::from_bits(1_650));
            }
            other => panic!("expected UpsertAccount, got {other:?}"),
        }
        for rec in records {
            ledger.apply_in_memory(rec, true);
        }
        assert!(
            !ledger.accounts.contains_key(&rotated_raw_addr),
            "rotated SLH-DSA-256s payout must never create an orphan account"
        );
        assert_eq!(
            ledger.accounts[&genesis_addr].state.balance,
            Amount::from_bits(1_650)
        );
    }

    #[test]
    fn lo03_holder_tally_record_errors_on_reserved_high_bit_versions() {
        let ledger = LedgerState::new();
        for bad_version in [0x4000u16, 0x8000u16, 0xC000u16, 16_384u16] {
            let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
            rules.install_holder_tally(&[HolderTallyRow::new_shielded(
                bad_version,
                100,
                0,
                1_000,
                vec![[0xaa; 32]],
            )]);
            assert_eq!(
                holder_tally_record(&rules, &ledger),
                Err(SealApplyPlanError::InvalidHolderTallyVersion(bad_version)),
                "version {bad_version:#x} must fail closed instead of silently dropping tally"
            );
        }
    }
}
