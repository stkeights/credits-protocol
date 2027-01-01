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

//! Indivisible pure `#![no_std]` Sans-I/O consensus drivers for validator pre-vote seal judgment,
//! atomic epoch-seal WAL application, and canonical protocol constitution self-audit.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pre-vote seal judgment order, atomic epoch-seal WAL application order,
//!   money-rule supply conservation checks, and constitutional self-audit gates are consensus
//!   rules shared identically by every node; unilateral edits fork Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::{
    Activation, BOOTSTRAP_SUNSET_EPOCHS, ConsensusClock,
    DEFAULT_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS, DagOrderCertificate, LAUNCH_EQUAL_SEAT_EPOCHS,
    MAINNET_GENESIS_CPU_ZERO_BITS, MAINNET_MAX_ZK_WORK_SHARE_BPS, MAX_BOOTSTRAP_SUNSET_EPOCHS,
    NetworkProfile, QuorumCommittee, RuleSchedule, SignalledDeploymentStatus, is_core_module,
    mainnet_recursive_zk_class_is_capped, seed_delay_digests_match_pins,
};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_ponc::{ComputeShare, SignedRelayReceipt, ZkFoldBatchProof};
use xcr_primitives::{Address, Amount, EpochId, Hash32, SecurityEndurancePool};
use xcr_state::{
    HolderProposalSnapshot, MAX_COMPACT_LEGACY_BATCH, MAX_PQ_POOL_ANCHORS,
    POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH, POST_SEAL_LEGACY_COMPACTION_BATCH, PoolSunsetState,
    WalByteSink, WalEngine, WalEngineError, WalRecord, compute_holder_signal_unspent_gap_root,
    pq_nullifier_key,
};
use xcr_wire_protocol::p2p::{MAX_SEAL_RESERVED_ACCOUNTS, MAX_SEAL_RESERVED_STEALTH, SealReserves};

use crate::bft_dag_order::{
    DagOrderRefCheck, check_seal_dag_order_ref_with_voted_waves, verify_certified_op_order,
};
use crate::constitution::{
    NETWORKS, check_successor_report, money_report, pool_turnstile_guard_lines,
    verify_pool_turnstile_guards,
};
use crate::money::check_settlement_mint;
use crate::relay_bundle::judge_seal_relay_commitments_with_observed_latency;
use crate::seal::{
    RelaySealContext, SealOutcome, SealToJudge, ValidatorView, Verdict, VerifiedSeal,
    judge_seal_with_ops_and_unsettled_fees, seal_outcome_with_relay_context_and_exclusions,
    verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays,
};
use crate::seal_apply_plan::{
    SealApplyPlanError, build_epoch_archival_plan, build_seal_wal_records_with_lane_counts,
    issued_before_seal, proven_miners_for_seal, reserved_accounts_from_reserves,
    supply_before_seal, try_advance_consensus_clock_strict,
};
use crate::seal_chain::SealProof;
use crate::seal_shares::author_shares;

// ============================================================================================== //
// 1. Indivisible validator pre-vote seal judgment
// ============================================================================================== //

/// Complete pure inputs to [`judge_proposed_seal_step`].
pub struct ProposedSealJudgeInput<'a> {
    /// Active protocol rule schedule.
    pub rules: &'a RuleSchedule,
    /// Epoch being sealed.
    pub sealing_epoch: EpochId,
    /// Active epoch seed.
    pub epoch_seed: &'a Hash32,
    /// Prior tracked Q8.8 PoNC difficulty for the upward `+1 bit/epoch` step cap.
    pub prev_difficulty_q8: Option<u32>,
    /// Shares from the last applied seal (for dynamic PoNC difficulty derivation).
    pub last_seal_shares: &'a [(ComputeShare, PublicKey, PublicKey)],
    /// Consensus-verifiable silent intervals for Dead-Man difficulty decay (`0` normally).
    pub max_silent_intervals: u64,
    /// Proposed seal timestamp (Unix seconds).
    pub time_unix: u64,
    /// Fees claimed to settle in the proposed seal.
    pub settled_fees: Amount,
    /// Proposed seal shares `(share, author_pubkey, reward_pubkey)`.
    pub sealed_shares: &'a [(ComputeShare, PublicKey, PublicKey)],
    /// Proposed contract operation IDs in execution order.
    pub ops: &'a [Hash32],
    /// Proposed seal reserves (account nonce pins, stealth reservations, pool/relay/DAG refs).
    pub reserves: &'a SealReserves,
    /// Whether this seal is proposed for the first time (vs. re-proposed in a later round).
    pub first_proposal: bool,
    /// Validator's local view (clock, last seal time, MTP, settled work, Share-DAG, unsettled fees).
    pub view: &'a ValidatorView<'a>,
    /// Locally held verified BFT DAG certified waves for `sealing_epoch`.
    pub certified_waves: &'a BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
    /// Runnable subset of certified BFT DAG ops (`None` if any certified op body is missing).
    pub runnable_certified_ops: Option<&'a BTreeSet<Hash32>>,
    /// Locally held verified `EdgeRelay` receipt bundles keyed by `(relay_node, receipt_root)`.
    pub relay_bundles_by_root: &'a BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
    /// Accounts that currently hold an unapplied locked fast-path payment vote on this validator.
    pub locked_payment_accounts: &'a BTreeSet<Address>,
    /// Stealth outputs that currently hold an unapplied locked fast-path payment vote on this validator.
    pub locked_payment_stealth: &'a BTreeSet<Address>,
    /// Verified Suite-`0x02` STARK batch proofs backing any `WorkProof::RecursiveZkState` shares
    /// included in `sealed_shares` (`CR-04`, `HI-05`).
    pub zk_batch_proofs: &'a [ZkFoldBatchProof],
    /// Authoritative previous epoch ledger `state_root` pinned into every `ZkFoldBatchProof`
    /// when `Some(root)` (`root != Hash32::ZERO`, `C-01`).
    pub expected_prev_state_root: Option<Hash32>,
    /// Authoritative epoch transaction-batch root pinned into every `ZkFoldBatchProof` when
    /// `Some(tx_root)` (`RA1-M1`).
    pub expected_tx_batch_root: Option<Hash32>,
    /// Optional set of slashed / equivocating validators excluded from next-epoch committee
    /// election (`HI-03`).
    pub excluded_validators: Option<&'a BTreeSet<Address>>,
    /// Incumbent committee for `sealing_epoch` (`None` at Epoch 0 genesis), whose members are
    /// consensus-eligible to submit PoW-authenticated `EdgeRelay` shares even without a
    /// current-epoch `CpuVm` share (`DA-P3-1`).
    pub current_committee: Option<&'a QuorumCommittee>,
    /// Optional additional consensus-deterministic PoNC-eligible `EdgeRelay` addresses permitted
    /// alongside `current_committee` members and verified `CpuVm`/`RecursiveZkState` authors and
    /// reward addresses (`DA-P3-1`).
    pub eligible_edge_relays: Option<&'a BTreeSet<Address>>,
    /// BFT DAG wave IDs this validator has already signed order votes for in `sealing_epoch`
    /// (from its durable `DagVoteSafetyGuard`). A seal omitting any of them is refused with
    /// `AwaitingOps` until synced (`C-04`). `None` disables the check (non-validators).
    pub voted_wave_ids: Option<&'a BTreeSet<u64>>,
    /// Validator's locally observed epoch confirmation latency in milliseconds; when `Some`, the
    /// proposer's `reserves.relay.confirm_ms` must lie within a `4x` band of it (`E-01`).
    pub local_observed_confirm_ms: Option<u64>,
}

/// Pure verdict and mandatory payment-guard freeze sets returned by [`judge_proposed_seal_step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealJudgeOutcome {
    /// Final canonical validator verdict on the proposed seal.
    pub verdict: Verdict,
    /// Accounts the validator must freeze in its payment guard before casting a vote (empty
    /// whenever `verdict != Verdict::Valid`).
    pub required_frozen_accounts: BTreeSet<Address>,
    /// Stealth outputs the validator must freeze in its payment guard before casting a vote
    /// (empty whenever `verdict != Verdict::Valid`).
    pub required_frozen_stealth: BTreeSet<Address>,
}

impl SealJudgeOutcome {
    /// Returns `true` iff every pre-vote check passed (`self.verdict == Verdict::Valid`).
    #[must_use]
    #[inline]
    pub const fn is_valid(&self) -> bool {
        matches!(self.verdict, Verdict::Valid)
    }
}

#[inline]
fn reject_seal(verdict: Verdict) -> SealJudgeOutcome {
    SealJudgeOutcome {
        verdict,
        required_frozen_accounts: BTreeSet::new(),
        required_frozen_stealth: BTreeSet::new(),
    }
}

fn reserves_lists_are_well_formed(reserves: &SealReserves) -> bool {
    if reserves.account_nonce_pins.len() > MAX_SEAL_RESERVED_ACCOUNTS
        || reserves.stealth.len() > MAX_SEAL_RESERVED_STEALTH
    {
        return false;
    }
    if !reserves
        .account_nonce_pins
        .windows(2)
        .all(|w| w[0].0 < w[1].0)
    {
        return false;
    }
    if reserves.stealth.iter().any(|(_, amt)| amt.is_zero())
        || !reserves.stealth.windows(2).all(|w| w[0].0 < w[1].0)
    {
        return false;
    }
    true
}

/// Executes EVERY validator pre-vote seal check in one indivisible locked canonical sequence:
///
/// 1. Verify seal shares (including pinned worker-bound Suite-`0x02` STARK `ZkFoldBatchProof`s
///    for any `RecursiveZkState` shares, `CR-04` / `HI-05`, and `current_committee` / explicit
///    `eligible_edge_relays`, `DA-P3-1`) and derive per-author weights
///    ([`verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays`] + [`author_shares`]).
/// 2. Check MTP clock tolerance, known-work grace coverage, and fee floor
///    ([`judge_seal_with_ops_and_unsettled_fees`]).
/// 3. Check BFT DAG order reference and certified operation prefix/order/anti-omission rules
///    ([`check_seal_dag_order_ref`] + [`verify_certified_op_order`]).
/// 4. Check `EdgeRelay` commitments and receipt bundle availability
///    ([`judge_seal_relay_commitments`]).
/// 5. Check `SealReserves` structural invariants and cross-path payment-guard freeze
///    compatibility (refuses to vote with [`Verdict::AwaitingReserves`] if any account or stealth
///    output reserved by `reserves` has an unapplied locked fast-path payment vote).
#[must_use]
pub fn judge_proposed_seal_step(input: &ProposedSealJudgeInput<'_>) -> SealJudgeOutcome {
    // 1. Verify seal shares (including worker-bound ZK batch proofs & consensus-eligible
    //    `EdgeRelay` addresses seeded from `current_committee` + `eligible_edge_relays`, `DA-P3-1`)
    //    and compute per-author weights.
    let merged_eligible_relays: Option<BTreeSet<Address>> =
        match (input.current_committee, input.eligible_edge_relays) {
            (None, None) => None,
            (committee, explicit) => {
                let mut set = BTreeSet::new();
                if let Some(c) = committee {
                    for member in c.members() {
                        set.insert(member.address);
                    }
                }
                if let Some(extra) = explicit {
                    set.extend(extra.iter().copied());
                }
                Some(set)
            }
        };
    let Ok(verified) = verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays(
        input.rules,
        input.sealing_epoch,
        input.epoch_seed,
        input.prev_difficulty_q8,
        input.expected_prev_state_root,
        input.expected_tx_batch_root.as_ref(),
        input.last_seal_shares,
        input.sealed_shares,
        input.max_silent_intervals,
        input.zk_batch_proofs,
        merged_eligible_relays.as_ref(),
    ) else {
        return reject_seal(Verdict::Invalid);
    };
    let authors = author_shares(input.sealed_shares, |addr| verified.author_weight(addr));

    // 2. Check MTP clock tolerance, known-work grace coverage, and fee floor.
    let seal_to_judge = SealToJudge {
        time_unix: input.time_unix,
        settled_fees: input.settled_fees,
        verified: &verified,
        authors: &authors,
    };
    let base_verdict = judge_seal_with_ops_and_unsettled_fees(
        &seal_to_judge,
        input.first_proposal,
        input.view,
        input.ops.len(),
    );
    if base_verdict != Verdict::Valid {
        return reject_seal(base_verdict);
    }

    // 3. Check BFT DAG order reference and certified op ordering.
    let r_sealing = input.rules.rules_at(input.sealing_epoch);
    match check_seal_dag_order_ref_with_voted_waves(
        r_sealing.certified_bft_dag_ordering,
        input.sealing_epoch,
        input.reserves,
        input.certified_waves,
        input.voted_wave_ids,
    ) {
        DagOrderRefCheck::ValidNoWaves => {}
        DagOrderRefCheck::AwaitingWaves(_) => return reject_seal(Verdict::AwaitingOps),
        DagOrderRefCheck::MismatchNeedsSync(_)
        | DagOrderRefCheck::MissingCommitment
        | DagOrderRefCheck::Invalid => return reject_seal(Verdict::Invalid),
        DagOrderRefCheck::CheckOps { certified_ops } => {
            let Some(runnable) = input.runnable_certified_ops else {
                return reject_seal(Verdict::AwaitingOps);
            };
            if !verify_certified_op_order(input.ops, &certified_ops, runnable) {
                return reject_seal(Verdict::Invalid);
            }
        }
    }

    // 4. Check EdgeRelay commitments and receipt bundle availability.
    let edge_relay_active = r_sealing.edge_relay_rewards && xcr_ponc::edge_relay_accepted();
    let commitments = verified.dag.edge_relay_commitments();
    if let Some(relay_verdict) = judge_seal_relay_commitments_with_observed_latency(
        edge_relay_active,
        input.sealing_epoch,
        &commitments,
        input.reserves,
        input.relay_bundles_by_root,
        input.local_observed_confirm_ms,
    ) {
        return reject_seal(relay_verdict);
    }

    // 5. Check reserves structural well-formedness & cross-path payment-guard freeze compatibility.
    if !reserves_lists_are_well_formed(input.reserves) {
        return reject_seal(Verdict::Invalid);
    }
    let required_frozen_accounts = reserved_accounts_from_reserves(input.reserves);
    let required_frozen_stealth: BTreeSet<Address> =
        input.reserves.stealth.iter().map(|&(a, _)| a).collect();

    let account_conflict = required_frozen_accounts
        .iter()
        .any(|a| input.locked_payment_accounts.contains(a));
    let stealth_conflict = required_frozen_stealth
        .iter()
        .any(|s| input.locked_payment_stealth.contains(s));
    if account_conflict || stealth_conflict {
        return reject_seal(Verdict::AwaitingReserves);
    }

    // 6. All checks passed; return Valid with exact freeze sets.
    SealJudgeOutcome {
        verdict: Verdict::Valid,
        required_frozen_accounts,
        required_frozen_stealth,
    }
}

// ============================================================================================== //
// 2. Indivisible atomic epoch-seal WAL application
// ============================================================================================== //

/// Compile-time required consensus-deterministic lane counts for `WalRecord::SetLaneFeeMarket`
/// (`DM-A2`), making it impossible to construct [`VerifiedSealApplyInput`] without explicitly
/// supplying the sealing epoch's fast-path payment count and sealed contract operation count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsensusLaneCounts {
    /// Consensus-deterministic fast-path payment count for `sealing_epoch`.
    pub fast_pay_count: usize,
    /// Number of contract operations included in the sealing epoch's `ops` slice (combined with
    /// `reserves.dag_batches.op_count` via `max` inside [`EpochSealCommitPlan`]).
    pub sealed_ops_count: usize,
}

impl ConsensusLaneCounts {
    /// Explicit zero lane counts (for quiet epochs or unit tests with no fast payments or ops).
    #[must_use]
    #[inline]
    pub const fn zero() -> Self {
        Self {
            fast_pay_count: 0,
            sealed_ops_count: 0,
        }
    }

    /// Constructs explicit compile-time consensus lane counts.
    #[must_use]
    #[inline]
    pub const fn new(fast_pay_count: usize, sealed_ops_count: usize) -> Self {
        Self {
            fast_pay_count,
            sealed_ops_count,
        }
    }
}

/// Complete pure inputs to [`apply_verified_seal_step`] and [`EpochSealCommitPlan`].
pub struct VerifiedSealApplyInput<'a> {
    /// Epoch being sealed.
    pub sealing_epoch: EpochId,
    /// Active epoch seed.
    pub epoch_seed: &'a Hash32,
    /// Seal timestamp (Unix seconds).
    pub seal_time_unix: u64,
    /// Fees settled by this seal.
    pub settled_fees: Amount,
    /// Verified shares carried in the seal.
    pub sealed_shares: &'a [(ComputeShare, PublicKey, PublicKey)],
    /// Pre-verified [`VerifiedSeal`] corresponding to `sealed_shares`.
    pub verified: &'a VerifiedSeal,
    /// Seal reserves (for excluding reserved accounts from daily archival sweeps).
    pub reserves: &'a SealReserves,
    /// Security Endurance Pool balance entering this seal.
    pub endurance_before: SecurityEndurancePool,
    /// Incumbent committee for `sealing_epoch` (`None` at Epoch 0 genesis).
    pub current_committee: Option<&'a QuorumCommittee>,
    /// Optional EdgeRelay receipt and latency context when `edge_relay_rewards` is active.
    pub relay_context: Option<&'a RelaySealContext>,
    /// Seal finality proof used to advance the committee-weighted median clock.
    pub proof: &'a SealProof,
    /// Consensus MTP clock state before applying this seal.
    pub clock_before: ConsensusClock,
    /// Epoch interval in milliseconds (for bounded MTP clock advancement).
    pub epoch_interval_ms: u64,
    /// Optional post-seal shielded-pool anchor root to record in `PqPoolFastState` when
    /// `ProtocolRules::fast_pool_spends` is active.
    pub seal_pool_anchor: Option<Hash32>,
    /// Optional additional post-settlement hygiene WAL records (e.g. legacy policy or abandoned
    /// handle updates) to commit atomically inside the same WAL batch.
    pub extra_wal_records: &'a [WalRecord],
    /// Compile-time required consensus-deterministic lane counts (`DM-A2`).
    pub lane_counts: ConsensusLaneCounts,
    /// Optional set of slashed / equivocating validators excluded from next-epoch committee
    /// election (`HI-03`).
    pub excluded_validators: Option<&'a BTreeSet<Address>>,
}

/// Deterministic output returned by [`apply_verified_seal_step`] once the WAL batch commits.
pub struct SealApplyOutput {
    /// Deterministic epoch settlement, next committee, next seed, and updated pools/EMA/phi.
    pub outcome: SealOutcome,
    /// Updated committee-weighted median-time-past [`ConsensusClock`].
    pub new_clock: ConsensusClock,
    /// New certified `prev_cert_mtp_unix` (`Some(mtp)` when derived from certified precommit
    /// clock samples, `None` when falling back to `seal_time_unix`).
    pub prev_cert_mtp_unix: Option<u64>,
    /// Canonical post-seal `LedgerState::state_merkle_root()`.
    pub new_state_root: Hash32,
    /// Total number of [`WalRecord`]s atomically validated and committed in this seal batch.
    pub applied_record_count: usize,
}

/// Deterministic refusal reason returned by [`apply_verified_seal_step`].
/// On any error, `engine`, `rules`, and the caller's clock remain completely unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealApplyStepError<E> {
    /// Epoch-seal planning failed (money-rule schedule violation or reward balance overflow).
    Plan(SealApplyPlanError),
    /// Atomic WAL batch validation or durable sink commit failed (engine rolled back).
    Wal(WalEngineError<E>),
}

impl<E: fmt::Display> fmt::Display for SealApplyStepError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plan(err) => write!(f, "seal apply plan refused: {err}"),
            Self::Wal(err) => write!(f, "seal WAL batch commit failed: {err}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for SealApplyStepError<E> {}

/// Deep-module commit plan (`P4`) unifying verified seal settlement inputs, consensus-deterministic
/// three-room lane counts (`fast_pay_count`, `sealed_ops_count`, `pool_spend_count`), pre-seal
/// dust-drip tracking, consensus-only daily-archival hygiene exclusion sets, and atomic WAL commit
/// execution via [`Self::commit_into`].
///
/// Existing callers using [`VerifiedSealApplyInput`] + [`apply_verified_seal_step`] remain
/// source-compatible and delegate directly through [`EpochSealCommitPlan`].
pub struct EpochSealCommitPlan<'a> {
    /// Core verified seal inputs (epoch, seed, shares, reserves, committee, relay, proof, clock).
    pub input: &'a VerifiedSealApplyInput<'a>,
    /// Consensus-deterministic fast-path payment count for `sealing_epoch` (fed into
    /// `WalRecord::SetLaneFeeMarket` instead of hardcoding `0`).
    pub fast_pay_count: usize,
    /// Number of contract operations included in the sealing epoch's `ops` slice (combined with
    /// `reserves.dag_batches.op_count` via `max` so non-DAG sealed ops are never undercounted).
    pub sealed_ops_count: usize,
}

impl<'a> EpochSealCommitPlan<'a> {
    /// Builds a commit plan from a [`VerifiedSealApplyInput`], inheriting its compile-time
    /// required [`ConsensusLaneCounts`] (`DM-A2`).
    #[must_use]
    pub const fn from_apply_input(input: &'a VerifiedSealApplyInput<'a>) -> Self {
        Self {
            input,
            fast_pay_count: input.lane_counts.fast_pay_count,
            sealed_ops_count: input.lane_counts.sealed_ops_count,
        }
    }

    /// Sets the consensus-deterministic `fast_pay_count` observed for the sealing epoch.
    #[must_use]
    pub const fn with_fast_pay_count(mut self, fast_pay_count: usize) -> Self {
        self.fast_pay_count = fast_pay_count;
        self
    }

    /// Sets the sealed contract operation count from `ops.len()`.
    #[must_use]
    pub const fn with_sealed_ops_count(mut self, sealed_ops_count: usize) -> Self {
        self.sealed_ops_count = sealed_ops_count;
        self
    }

    /// Sets the sealed contract operation count directly from `ops`.
    #[must_use]
    pub const fn with_sealed_ops(mut self, ops: &[Hash32]) -> Self {
        self.sealed_ops_count = ops.len();
        self
    }

    /// Sets both `fast_pay_count` and `sealed_ops_count` (`ops.len()`).
    #[must_use]
    pub const fn with_lane_counts(
        mut self,
        fast_pay_count: usize,
        sealed_ops_count: usize,
    ) -> Self {
        self.fast_pay_count = fast_pay_count;
        self.sealed_ops_count = sealed_ops_count;
        self
    }

    /// Computes the canonical consensus-deterministic three-room lane counts
    /// `(fast_pay_count, contract_op_count, pool_spend_count)` for `WalRecord::SetLaneFeeMarket`.
    #[must_use]
    pub fn sealed_lane_counts(&self) -> (usize, usize, usize) {
        let dag_op_count = self
            .input
            .reserves
            .dag_batches
            .map_or(0, |dag_ref| dag_ref.op_count as usize);
        let pool_spend_count = self
            .input
            .reserves
            .pool
            .map_or(0, |pool_ref| pool_ref.spends as usize);
        (
            self.fast_pay_count,
            self.sealed_ops_count.max(dag_op_count),
            pool_spend_count,
        )
    }

    /// Computes the canonical consensus-only account exclusion set for daily cold-account archival:
    /// every account reserved in `reserves.account_nonce_pins`, every account credited in
    /// `settlement_records`, and every account mutated in `input.extra_wal_records`.
    #[must_use]
    pub fn hygiene_excluded_accounts(&self, settlement_records: &[WalRecord]) -> BTreeSet<Address> {
        let mut excluded = reserved_accounts_from_reserves(self.input.reserves);
        for rec in settlement_records {
            if let WalRecord::UpsertAccount { address, .. } = rec {
                excluded.insert(*address);
            }
        }
        for rec in self.input.extra_wal_records {
            for (addr, _) in rec.account_updates() {
                excluded.insert(*addr);
            }
            if let WalRecord::UpsertAccount { address, .. } = rec {
                excluded.insert(*address);
            }
        }
        excluded
    }

    /// Executes the entire indivisible atomic epoch-seal WAL application pipeline strictly
    /// following [`crate::seal_apply_order::POST_SEAL_HYGIENE_ORDER`].
    pub fn commit_into<S: WalByteSink>(
        &self,
        engine: &mut WalEngine,
        sink: &mut S,
        rules: &mut RuleSchedule,
    ) -> Result<SealApplyOutput, SealApplyStepError<S::Error>> {
        let input = self.input;

        // 1. Extract pre-seal supply (strictly anchored to `engine.dust_swept_dripped_bits` with
        //    zero caller override so swept dust drips into the Security Endurance Pool at most
        //    once, `P-C10`, `RA2-MED-03`) and `O(|directory| * log N)` candidate-filtered proven
        //    multi-epoch miners (`S2-3.1`, zero `O(N log N)` full-map clone at `10^9` miners).
        let supply = supply_before_seal(engine);
        let proven_miners = proven_miners_for_seal(engine, input.verified);

        // 2. Compute deterministic seal outcome (settlement, next committee with equivocator
        //    exclusions, next seed, EMA, phi).
        let outcome = seal_outcome_with_relay_context_and_exclusions(
            rules,
            input.sealing_epoch,
            input.epoch_seed,
            input.settled_fees,
            supply,
            input.verified,
            input.endurance_before,
            input.current_committee,
            Some(&proven_miners),
            input.relay_context,
            input.excluded_validators,
        );

        // 3. Enforce endurance non-overflow (`E-03`) and money-rule supply-conservation invariant
        //    before staging or writing WAL records.
        if outcome.endurance_overflowed {
            return Err(SealApplyStepError::Plan(
                SealApplyPlanError::EndurancePoolOverflow,
            ));
        }
        // 3a. `C-03`: Pre-compute the committee-weighted median clock advancement BEFORE any WAL
        //     write, failing closed when a post-Epoch-0 certified seal under `median_seal_clock`
        //     lacks valid committee clock samples (never silently falling back to raw time).
        let mut new_clock = input.clock_before;
        let prev_cert_mtp_unix = try_advance_consensus_clock_strict(
            &mut new_clock,
            input.sealing_epoch,
            input.seal_time_unix,
            input.proof,
            input.current_committee,
            input.epoch_interval_ms,
            rules.rules_at(input.sealing_epoch).median_seal_clock,
        )
        .map_err(|_| SealApplyStepError::Plan(SealApplyPlanError::MissingCertifiedClockSamples))?;
        check_settlement_mint(
            rules.network(),
            issued_before_seal(engine),
            input.sealing_epoch,
            outcome.settlement.minted_emission,
        )
        .map_err(|err| SealApplyStepError::Plan(SealApplyPlanError::MoneyRule(err)))?;

        // 4. Build the canonical settlement WAL batch against a cloned candidate RuleSchedule so
        //    any validation or sink error leaves `rules` bit-for-bit untouched.
        let mut candidate_rules = rules.clone();
        let sealed_lane_counts = self.sealed_lane_counts();
        let settlement_records = build_seal_wal_records_with_lane_counts(
            &mut candidate_rules,
            engine,
            input.sealing_epoch,
            input.settled_fees,
            input.sealed_shares,
            input.verified,
            &outcome,
            sealed_lane_counts,
        )
        .map_err(SealApplyStepError::Plan)?;

        let archival_excluded = self.hygiene_excluded_accounts(&settlement_records);

        // Open an indivisible `O(k)` undo-log stage so post-settlement hygiene steps observe the
        // exact post-apply `LedgerState` (`POST_SEAL_HYGIENE_ORDER`) while rolling back atomically
        // on any error (`06 HIGH-06`).
        engine
            .begin_stage()
            .map_err(|err| SealApplyStepError::Wal(err.widen()))?;

        // Step 1 (POST_SEAL_HYGIENE_ORDER): Append settlement batch (including SetEpochDifficulty
        // + SetLaneFeeMarket) into the open stage.
        if let Err(err) = engine.validate_and_append_batch(sink, settlement_records, false) {
            let _ = engine.abort_stage();
            return Err(SealApplyStepError::Wal(err));
        }

        // Steps 2-3 (POST_SEAL_HYGIENE_ORDER): Stage caller-provided post-settlement hygiene
        // records (legacy advancement and abandoned handle release) before daily archival inspects
        // state.
        if !input.extra_wal_records.is_empty()
            && let Err(err) =
                engine.validate_and_append_batch(sink, input.extra_wal_records.to_vec(), false)
        {
            let _ = engine.abort_stage();
            return Err(SealApplyStepError::Wal(err));
        }

        // Step 4a (POST_SEAL_HYGIENE_ORDER): Run bounded `O(cap)` `ArchiveRootOnly` archival
        // (`S2-3.4`, `S3-07`, up to `MAX_EPOCH_ARCHIVAL_SWEEP = 16,384` accounts, `0 B` hot stubs)
        // directly on the POST-settlement / POST-extra `engine.state()`.
        let sealing_rules = *rules.rules_at(input.sealing_epoch);
        let next_epoch = EpochId(input.sealing_epoch.0.saturating_add(1));
        let next_rules = *candidate_rules.rules_at(next_epoch);
        let archival_plan = build_epoch_archival_plan(
            &sealing_rules,
            engine.state(),
            next_epoch,
            &archival_excluded,
        );
        if !archival_plan.wal_records.is_empty()
            && let Err(err) =
                engine.validate_and_append_batch(sink, archival_plan.wal_records, false)
        {
            let _ = engine.abort_stage();
            return Err(SealApplyStepError::Wal(err));
        }

        // Step 4b (`EX-02`, `EX-05`): Stage WAL-atomic settled-legacy compaction (skipping any
        // shielded-pool inheritance policy via `settled_legacy_compaction_candidates_for_seal`)
        // and cascaded estate-escrow pruning BEFORE `commit_stage_into` so post-extra hygiene is
        // 100% WAL-persisted and replays bit-for-bit identically.
        let compact_owners = engine
            .state()
            .settled_legacy_compaction_candidates_for_seal(
                next_epoch,
                POST_SEAL_LEGACY_COMPACTION_BATCH.min(MAX_COMPACT_LEGACY_BATCH),
            );
        let compact_owner_set: BTreeSet<Address> = compact_owners.iter().copied().collect();
        let pruned_cascaded_escrows: Vec<Address> = engine
            .state()
            .cascaded_estate_escrows
            .iter()
            .copied()
            .filter(|owner| {
                !compact_owner_set.contains(owner)
                    && engine
                        .state()
                        .estate_escrows
                        .get(owner)
                        .is_some_and(|e| e.cascaded)
            })
            .take(POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH.min(MAX_COMPACT_LEGACY_BATCH))
            .collect();
        if (!compact_owners.is_empty() || !pruned_cascaded_escrows.is_empty())
            && let Err(err) = engine.validate_and_append_batch(
                sink,
                alloc::vec![WalRecord::CompactSettledLegacy {
                    owners: compact_owners,
                    pruned_cascaded_escrows,
                }],
                false,
            )
        {
            let _ = engine.abort_stage();
            return Err(SealApplyStepError::Wal(err));
        }

        // Step 4c (`EX-05`, `DA-P4-HIGH-05`): Stage WAL-atomic pruning of expired daily
        // free-transfer slots strictly older than `cur_day - 1` (preserving the `+-1` day
        // safety margin) using the `O(1)` `free_transfers_by_day` check.
        let cur_day = input.seal_time_unix / 86_400;
        if cur_day >= 2 {
            let min_keep_day = cur_day - 1;
            if engine.state().has_free_transfers_before_day(min_keep_day)
                && let Err(err) = engine.validate_and_append_batch(
                    sink,
                    alloc::vec![WalRecord::PruneFreeTransfersBeforeDay { min_keep_day }],
                    false,
                )
            {
                let _ = engine.abort_stage();
                return Err(SealApplyStepError::Wal(err));
            }
        }

        // Step 4d (`EX-05`): Stage WAL-atomic retired shielded-pool era nullifier compaction for
        // every retired era whose `retired_era_nullifier_grace_epochs` window has elapsed and
        // whose rollover note root and raw RPO nullifiers are populated.
        let retired_era_records: Vec<WalRecord> = {
            let st = engine.state();
            let grace = sealing_rules.retired_era_nullifier_grace_epochs;
            st.pq_pool_era_retired_at
                .iter()
                .filter_map(|(&era, &retired_at)| {
                    if era >= st.pq_pool_active_era || st.is_era_compacted(era) {
                        return None;
                    }
                    if !retired_at
                        .checked_add(grace)
                        .is_some_and(|elig| input.sealing_epoch.0 >= elig)
                    {
                        return None;
                    }
                    if !st
                        .retired_era_note_roots
                        .get(&era)
                        .is_some_and(|root| *root != [0u8; 32])
                    {
                        return None;
                    }
                    if let Some(keyed) = st.pq_pool_era_nullifiers.get(&era)
                        && !keyed.is_empty()
                    {
                        let raw = st.pq_pool_era_raw_nullifiers.get(&era)?;
                        if raw.is_empty() {
                            return None;
                        }
                        let raw_keys: BTreeSet<Hash32> = raw.iter().map(pq_nullifier_key).collect();
                        if keyed.iter().any(|k| !raw_keys.contains(k)) {
                            return None;
                        }
                    }
                    Some(WalRecord::CompactRetiredEra { era })
                })
                .collect()
        };
        if !retired_era_records.is_empty()
            && let Err(err) = engine.validate_and_append_batch(sink, retired_era_records, false)
        {
            let _ = engine.abort_stage();
            return Err(SealApplyStepError::Wal(err));
        }

        // Step 4e (`CR-05`, `RA1-C1` / `RA2-CRIT-01`, `RA2-HIGH-03`): Capture immutable on-chain
        // `HolderProposalSnapshot` once for every `Activation::Signalled` entry in
        // `candidate_rules` once `input.sealing_epoch` reaches
        // `holder_snapshot_epoch(start_epoch)` (and before `window_end_epoch`), whenever the
        // shielded pool holds live notes (`pq_pool_total_notes > 0`, `pq_pool_balance > 0`, and
        // non-zero `O(32)` clean frontier root — preserved across exact `2^32` rollovers!).
        let holder_snapshot_records: Vec<WalRecord> = {
            let st = engine.state();
            let pool_bits = st.pq_pool_balance.bits();
            if st.pq_pool_total_notes > 0
                && pool_bits > 0
                && !st
                    .pq_pool_clean_frontier_era()
                    .is_some_and(|era| st.is_era_compacted(era))
                && let Some(snapshot_root) = st.pq_pool_clean_frontier_root()
                && snapshot_root != [0u8; 32]
            {
                let pending_versions: Vec<u16> = candidate_rules
                    .signalled_statuses(input.sealing_epoch)
                    .into_iter()
                    .filter_map(|status| match status {
                        SignalledDeploymentStatus::Pending {
                            version,
                            start_epoch,
                            window_end_epoch,
                            ..
                        } => (version > 0
                            && input.sealing_epoch
                                >= xcr_consensus::holder_snapshot_epoch(start_epoch)
                            && input.sealing_epoch < window_end_epoch
                            && st.holder_proposal_snapshot(version).is_none())
                        .then_some(version),
                        SignalledDeploymentStatus::Signaling {
                            version,
                            window_end_epoch,
                            ..
                        } => (version > 0
                            && input.sealing_epoch < window_end_epoch
                            && st.holder_proposal_snapshot(version).is_none())
                        .then_some(version),
                        SignalledDeploymentStatus::LockedIn {
                            version,
                            activates_at,
                            ..
                        } => (version > 0
                            && input.sealing_epoch < activates_at
                            && st.holder_proposal_snapshot(version).is_none())
                        .then_some(version),
                        SignalledDeploymentStatus::Failed { .. } => None,
                    })
                    .collect();
                if pending_versions.is_empty() {
                    Vec::new()
                } else {
                    let unspent_root =
                        compute_holder_signal_unspent_gap_root(st.pq_pool_raw_nullifiers.iter());
                    pending_versions
                        .into_iter()
                        .map(|version| WalRecord::SetHolderProposalSnapshot {
                            version,
                            snapshot: HolderProposalSnapshot {
                                snapshot_root,
                                unspent_root,
                                pool_value_at_snapshot: pool_bits,
                                snapshot_epoch: input.sealing_epoch,
                            },
                        })
                        .collect()
                }
            } else {
                Vec::new()
            }
        };
        if !holder_snapshot_records.is_empty()
            && let Err(err) = engine.validate_and_append_batch(sink, holder_snapshot_records, false)
        {
            let _ = engine.abort_stage();
            return Err(SealApplyStepError::Wal(err));
        }

        // Step 4f (`CR-10`): Activate consensus-gated shielded-pool sunset in WAL when
        // `next_rules.pq_pool_sunset_active` turns true and `pq_pool_sunset` is not yet frozen.
        if next_rules.pq_pool_sunset_active && engine.state().pq_pool_sunset.is_none() {
            let sunset = PoolSunsetState {
                frozen_rpo_era: engine.state().pq_pool_active_era,
                activated_epoch: next_epoch,
                frozen_pool_balance_bits: engine.state().pq_pool_balance.bits(),
                reason_code: 1, // SunsetTrigger::CryptographicSunset
            };
            if let Err(err) = engine.validate_and_append_batch(
                sink,
                alloc::vec![WalRecord::SetPqPoolSunset { sunset }],
                false,
            ) {
                let _ = engine.abort_stage();
                return Err(SealApplyStepError::Wal(err));
            }
        }

        // Step 6 (POST_SEAL_HYGIENE_ORDER): Record post-seal shielded-pool anchor against
        // `next_rules.fast_pool_spends` (`candidate_rules.rules_at(next_epoch)`) and POST-extra
        // `engine.pq_pool_fast`.
        if next_rules.fast_pool_spends
            && let Some(anchor) = input.seal_pool_anchor
            && anchor != Hash32::ZERO
            && engine.pq_pool_fast.anchors.last() != Some(&anchor)
        {
            let mut next_fast = engine.pq_pool_fast.clone();
            next_fast.anchors.push(anchor);
            if next_fast.anchors.len() > MAX_PQ_POOL_ANCHORS {
                let excess = next_fast.anchors.len() - MAX_PQ_POOL_ANCHORS;
                next_fast.anchors.drain(..excess);
            }
            if let Err(err) =
                engine.validate_and_append_batch(sink, alloc::vec![next_fast.to_record()], false)
            {
                let _ = engine.abort_stage();
                return Err(SealApplyStepError::Wal(err));
            }
        }

        // 5. Commit the ENTIRE staged batch atomically via WalEngine (`sync_now = true`; full
        //    `O(k)` undo-log rollback on any sink/encode error).
        let applied_record_count = engine.staged_record_count();
        engine
            .commit_stage_into(sink, true)
            .map_err(SealApplyStepError::Wal)?;

        // Commit updated signal/holder tallies into `rules` ONLY after WAL durability succeeded.
        *rules = candidate_rules;

        // Step 5 (POST_SEAL_HYGIENE_ORDER / DA-P3-3): Zero unlogged post-commit RAM mutations.
        // Settled finalized-legacy compaction, cascaded estate-escrow pruning, and daily
        // `prune_superseded_fast_tx_ids(MAX_RECENT_FAST_TX_IDS)` all execute deterministically
        // inside `WalRecord::RecordEpochSettlement` so live execution and WAL replay produce
        // bit-identical `state_merkle_root()` and `attested_snapshot_root`.

        // 6. The consensus MTP clock advancement was computed (fail-closed) in step 3a.

        // 7. Return deterministic post-seal output.
        let new_state_root = engine.state().state_merkle_root();
        Ok(SealApplyOutput {
            outcome,
            new_clock,
            prev_cert_mtp_unix,
            new_state_root,
            applied_record_count,
        })
    }
}

/// Executes the ENTIRE canonical epoch-seal application pipeline in one indivisible atomic step
/// via [`EpochSealCommitPlan::from_apply_input`].
///
/// Callers with non-zero fast-path payments or sealed contract ops should prefer
/// [`apply_verified_seal_step_with_lanes`] or [`EpochSealCommitPlan`].
pub fn apply_verified_seal_step<S: WalByteSink>(
    engine: &mut WalEngine,
    sink: &mut S,
    rules: &mut RuleSchedule,
    input: &VerifiedSealApplyInput<'_>,
) -> Result<SealApplyOutput, SealApplyStepError<S::Error>> {
    EpochSealCommitPlan::from_apply_input(input).commit_into(engine, sink, rules)
}

/// Like [`apply_verified_seal_step`], supplying real consensus-deterministic `fast_pay_count` and
/// `sealed_ops_count` (`ops.len()`) into [`EpochSealCommitPlan`] so all three rooms of
/// `LaneFeeMarket` step accurately on every epoch seal.
pub fn apply_verified_seal_step_with_lanes<S: WalByteSink>(
    engine: &mut WalEngine,
    sink: &mut S,
    rules: &mut RuleSchedule,
    input: &VerifiedSealApplyInput<'_>,
    fast_pay_count: usize,
    sealed_ops_count: usize,
) -> Result<SealApplyOutput, SealApplyStepError<S::Error>> {
    EpochSealCommitPlan::from_apply_input(input)
        .with_lane_counts(fast_pay_count, sealed_ops_count)
        .commit_into(engine, sink, rules)
}

// ============================================================================================== //
// 3. Canonical protocol constitution & cryptographic pin self-audit
// ============================================================================================== //

/// Deterministic audit report returned by [`verify_protocol_constitution_and_pins`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolAuditReport {
    /// Total number of constitutional lines generated for the challenge (money report + pool guards).
    pub report_line_count: usize,
    /// `true` once `xcr_crypto::verify_backend_bit_exact` succeeded on the active backend.
    pub backend_parity_verified: bool,
    /// `true` once Mainnet `RuleSchedule`, core module protection, and sunset bounds verified.
    pub mainnet_schedule_verified: bool,
    /// `true` once shielded-pool turnstile conservation guards passed.
    pub pool_turnstile_verified: bool,
    /// Deterministic SHA3-256 digest over the challenge, every money-report line, and the pool guard lines.
    pub constitution_digest: Hash32,
}

/// Runs the single canonical in-protocol self-audit verifying:
///
/// 1. Active cryptographic backend bit-exact parity against [`xcr_crypto::ScalarBackend`].
/// 2. Canonical Mainnet [`RuleSchedule`] launch invariants, frozen core module IDs (`0..16`),
///    [`BOOTSTRAP_SUNSET_EPOCHS`] ceiling, ZK work-share cap, and sequential seed-delay pins.
/// 3. [`money_report`] + [`check_successor_report`] self-consistency across all networks and
///    shielded-pool turnstile guard verification ([`verify_pool_turnstile_guards`]).
///
/// Returns a deterministic [`ProtocolAuditReport`] containing the line count, verification flags,
/// and SHA3-256 constitution digest for `challenge`.
pub fn verify_protocol_constitution_and_pins(
    challenge: &Hash32,
) -> Result<ProtocolAuditReport, &'static str> {
    // 1. Hardware / SIMD cryptographic backend bit-exact parity gate.
    xcr_crypto::verify_backend_bit_exact(xcr_crypto::active_crypto_backend())
        .map_err(|_| "active crypto backend failed bit-exact parity against ScalarBackend")?;

    // 2. Canonical RuleSchedule invariants (all networks + Mainnet launch/core/sunset guards).
    for (network, _) in NETWORKS {
        RuleSchedule::for_network(network).check()?;
    }

    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let Some(genesis_entry) = mainnet.entries().first() else {
        return Err("mainnet rule schedule is empty");
    };
    if genesis_entry.activation != Activation::Genesis || genesis_entry.rules.version != 1 {
        return Err("mainnet rule schedule must start with version-1 genesis");
    }
    let r0 = mainnet.rules_at(EpochId(0));
    if r0.min_cpu_zero_bits != MAINNET_GENESIS_CPU_ZERO_BITS {
        return Err("mainnet genesis min_cpu_zero_bits drifted from launch floor");
    }
    if r0.launch_equal_seat_epochs != LAUNCH_EQUAL_SEAT_EPOCHS {
        return Err("mainnet launch_equal_seat_epochs drifted from launch constant");
    }
    if !r0.hybrid_accounts_only
        || r0.polls_enabled
        || r0.demo_fiat_mediator_enabled
        || !r0.reward_bound_shares
        || !r0.recursive_zk_fold_enabled
        || !r0.dynamic_ponc_difficulty
        || !r0.stateless_guardian_keys
        || !r0.pool_note_eras
        || !r0.seal_time_cap
        || !r0.key_rotation.enabled
        || !r0.shielded_pool_deposits
        || !r0.records_release_handover
        || !r0.fast_pool_spends
        || !r0.supply_line
        || !r0.elastic_fee_rooms
        || !r0.cohort_committee_rotation
        || !r0.edge_relay_rewards
        || !r0.certified_bft_dag_ordering
        || !r0.records_work_rate
        || !r0.median_seal_clock
        || r0.retired_era_nullifier_grace_epochs != DEFAULT_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS
        || r0.pq_pool_sunset_active
        || r0.ponc_vm != xcr_ponc::PoncVmConfig::laptop_l3_profile()
        || r0.max_zk_work_share_bps != MAINNET_MAX_ZK_WORK_SHARE_BPS
    {
        return Err("mainnet genesis rule flags violate constitutional safety invariants");
    }
    if !mainnet_recursive_zk_class_is_capped() {
        return Err("mainnet recursive ZK work share cap pin check failed");
    }
    if !seed_delay_digests_match_pins() {
        return Err("sequential seed-delay pin digests diverged");
    }
    for module_id in 0u16..16 {
        if !is_core_module(module_id) {
            return Err("frozen core module ID is not protected by is_core_module");
        }
    }
    if is_core_module(16) {
        return Err("non-core module ID 16 wrongly classified as a frozen core module");
    }
    if BOOTSTRAP_SUNSET_EPOCHS == 0 || BOOTSTRAP_SUNSET_EPOCHS > MAX_BOOTSTRAP_SUNSET_EPOCHS {
        return Err("BOOTSTRAP_SUNSET_EPOCHS violates constitutional sunset bounds");
    }

    // 3. Constitution money report self-consistency + shielded-pool turnstile conservation check.
    let report_lines = money_report(challenge);
    if report_lines.is_empty() {
        return Err("constitution money report is empty");
    }
    for (network, _) in NETWORKS {
        check_successor_report(&report_lines, &report_lines, network, 0)
            .map_err(|_| "constitution money report failed self-consistency verification")?;
    }
    verify_pool_turnstile_guards()?;
    let guard_lines = pool_turnstile_guard_lines();

    // 4. Compute domain-separated, length-prefixed constitution digest over challenge + all lines.
    let total_lines = report_lines.len().saturating_add(guard_lines.len());
    let total_lines_le = (total_lines as u64).to_le_bytes();
    let report_len_le = (report_lines.len() as u64).to_le_bytes();
    let guard_len_le = (guard_lines.len() as u64).to_le_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(4usize.saturating_add(total_lines));
    parts.push(challenge.as_bytes());
    parts.push(&total_lines_le);
    parts.push(&report_len_le);
    for line in &report_lines {
        parts.push(line.as_bytes());
    }
    parts.push(&guard_len_le);
    for line in &guard_lines {
        parts.push(line.as_bytes());
    }
    let constitution_digest = domain_hash("XCR.KERNEL.AUDIT_CHALLENGE.V1", &parts);

    Ok(ProtocolAuditReport {
        report_line_count: total_lines,
        backend_parity_verified: true,
        mainnet_schedule_verified: true,
        pool_turnstile_verified: true,
        constitution_digest,
    })
}

// ============================================================================================== //
// Unit tests
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_consensus::{
        QuorumMember, SealCertificate, SealPrecommit, compute_batch_digest, dag_order_vote_message,
    };
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::{EpochShareDag, RelayTrafficKind, SignedRelayReceipt, compute_receipt_root};
    use xcr_state::WAL_MAGIC;
    use xcr_wire_protocol::p2p::{SealDagOrderRef, SealRelayRef};

    use crate::bft_dag_order::compute_dag_order_ref;
    use crate::epoch::{derive_epoch_seed, new_share_dag};
    use crate::relay_bundle::{build_seal_relay_ref, relay_packet_digest};
    use crate::seal::{verify_seal_shares, verify_seal_shares_with_zk_proofs_pinned};

    struct MemWalSink {
        bytes: Vec<u8>,
        sync_calls: usize,
        fail_next_append: bool,
    }

    impl MemWalSink {
        fn new() -> Self {
            Self {
                bytes: WAL_MAGIC.to_vec(),
                sync_calls: 0,
                fail_next_append: false,
            }
        }
    }

    impl WalByteSink for MemWalSink {
        type Error = &'static str;

        fn append_bytes(&mut self, bytes: &[u8], sync_now: bool) -> Result<(), Self::Error> {
            let pre_len = self.bytes.len();
            self.bytes.extend_from_slice(bytes);
            if self.fail_next_append {
                self.fail_next_append = false;
                self.bytes.truncate(pre_len);
                return Err("injected WAL sink failure");
            }
            if sync_now {
                self.sync_calls += 1;
            }
            Ok(())
        }

        fn sync_durably(&mut self) -> Result<(), Self::Error> {
            self.sync_calls += 1;
            Ok(())
        }
    }

    fn mine_single_cpu_share(
        rules: &RuleSchedule,
        epoch: EpochId,
        seed: &Hash32,
        kp: &Keypair,
    ) -> ComputeShare {
        let r = rules.rules_at(epoch);
        ComputeShare::mine_cpu_share(
            epoch,
            seed,
            kp.address(),
            None,
            Vec::new(),
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        )
    }

    #[test]
    fn judge_proposed_seal_step_runs_all_five_checks_in_canonical_order() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.certified_bft_dag_ordering = true;
            })
            .expect("test schedule");
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(1);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32([0x07; 32]));

        let mut miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x21; 32]);
        let mut peer = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let relay_addr = miner.address();

        // Build verified relay receipt bundle and EdgeRelay commitment share.
        let pkt = relay_packet_digest(1, &Hash32([0x99; 32]));
        let receipt = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            pkt,
            &mut peer,
        )
        .unwrap();
        let receipts = vec![receipt];
        let receipt_root = compute_receipt_root(epoch, relay_addr, &receipts);
        let cpu_share = mine_single_cpu_share(&rules, epoch, &seed, &miner);
        let relay_pow_bits = new_share_dag(&rules, epoch, seed).effective_edge_relay_pow_bits();
        let relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_addr,
            vec![],
            1,
            receipt_root,
            relay_pow_bits,
        )
        .expect("valid authenticated relay share");

        let sealed_shares = vec![
            (cpu_share.clone(), miner.public_key(), miner.public_key()),
            (relay_share, miner.public_key(), miner.public_key()),
        ];

        // Build local Share-DAG and share_meta matching the proposal.
        let mut dag: EpochShareDag = new_share_dag(&rules, epoch, seed);
        dag.submit_share(cpu_share).unwrap();
        let mut share_meta = BTreeMap::new();
        share_meta.insert(miner.address(), (miner.public_key(), miner.public_key()));
        let settled_work = vec![(miner.address(), dag.worker_weight(&miner.address()))];

        // Build certified BFT DAG wave for ops = [op_a].
        let op_a = Hash32([0xa1; 32]);
        let anchor_id = Hash32([0x55; 32]);
        let batch_digest = compute_batch_digest(epoch, 0, anchor_id, &[op_a]);
        let vote_msg = dag_order_vote_message(&chain, epoch, 0, anchor_id, batch_digest);
        let mut comm = QuorumCommittee::new(
            epoch,
            vec![QuorumMember {
                address: miner.address(),
                public_key: miner.public_key(),
                weight: 100,
                wan_rtt_ms: 0,
            }],
        );
        comm.attach_key_bundle(miner.hybrid_key_bundle().unwrap());
        let cert = DagOrderCertificate {
            epoch,
            wave: 0,
            anchor_id,
            batch_digest,
            votes: vec![(miner.address(), miner.sign(vote_msg.as_bytes()).to_bytes())],
        };
        let mut certified_waves = BTreeMap::new();
        certified_waves.insert(0u64, (cert, vec![op_a]));
        let dag_ref = compute_dag_order_ref(epoch, &certified_waves).unwrap();
        let runnable_ops: BTreeSet<Hash32> = [op_a].into_iter().collect();

        // Build SealReserves with account pin, stealth reservation, relay ref, and DAG ref.
        let reserved_acct = Address::from_bytes([0x71; 32]);
        let reserved_stealth = Address::from_bytes([0x72; 32]);
        let commitments = vec![(relay_addr, 1u32, receipt_root)];
        let relay_ref = build_seal_relay_ref(epoch, &commitments, 250);
        let reserves = SealReserves {
            account_nonce_pins: vec![(reserved_acct, 3)],
            stealth: vec![(reserved_stealth, Amount::from_bits(500))],
            pool: None,
            relay: Some(relay_ref),
            dag_batches: Some(dag_ref),
        };

        let mut relay_bundles = BTreeMap::new();
        relay_bundles.insert((relay_addr, receipt_root), receipts);

        let view = ValidatorView {
            now_unix: 1_800_000_060,
            last_seal_time_unix: 1_800_000_000,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: Some(1_800_000_060),
            settled_work: &settled_work,
            dag: &dag,
            share_meta: &share_meta,
            unsettled_fee_bits: 1_000,
        };
        let empty_locks = BTreeSet::new();

        // Happy path: all 5 checks pass and return exact required freeze sets.
        let ok_outcome = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(ok_outcome.verdict, Verdict::Valid);
        assert!(ok_outcome.is_valid());
        assert_eq!(
            ok_outcome.required_frozen_accounts,
            [reserved_acct].into_iter().collect()
        );
        assert_eq!(
            ok_outcome.required_frozen_stealth,
            [reserved_stealth].into_iter().collect()
        );

        // Step 1 failure: bad share (empty sealed_shares -> zero voting authors / invalid).
        let bad_shares = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &[],
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(bad_shares.verdict, Verdict::Invalid);
        assert!(bad_shares.required_frozen_accounts.is_empty());

        // Step 2 failure: MTP clock tolerance exceeded (> 30s off expected MTP).
        let bad_clock = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_010, // 50s behind expected MTP 1_800_000_060
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(bad_clock.verdict, Verdict::Invalid);

        // Step 3 failure: mismatched BFT DAG order reference.
        let bad_dag_reserves = SealReserves {
            dag_batches: Some(SealDagOrderRef {
                digest: Hash32([0xff; 32]),
                wave_count: 1,
                op_count: 1,
            }),
            ..reserves.clone()
        };
        let bad_dag = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &bad_dag_reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(bad_dag.verdict, Verdict::Invalid);

        // Step 4 failure: missing local EdgeRelay receipt bundle -> AwaitingOps, and bad ref -> Invalid.
        let empty_bundles = BTreeMap::new();
        let awaiting_relay = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &empty_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(awaiting_relay.verdict, Verdict::AwaitingOps);

        let bad_relay_reserves = SealReserves {
            relay: Some(SealRelayRef {
                receipt_bundle_digest: Hash32([0xee; 32]),
                confirm_ms: 250,
                relay_count: 1,
            }),
            ..reserves.clone()
        };
        let bad_relay = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &bad_relay_reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(bad_relay.verdict, Verdict::Invalid);

        // Step 5 failure: unapplied locked payment vote on a reserved account or stealth output.
        let locked_acct: BTreeSet<Address> = [reserved_acct].into_iter().collect();
        let conflict_acct = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &locked_acct,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(conflict_acct.verdict, Verdict::AwaitingReserves);
        assert!(conflict_acct.required_frozen_accounts.is_empty());
        assert!(conflict_acct.required_frozen_stealth.is_empty());

        let locked_stealth: BTreeSet<Address> = [reserved_stealth].into_iter().collect();
        let conflict_stealth = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::from_bits(1_000),
            sealed_shares: &sealed_shares,
            ops: &[op_a],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: Some(&runnable_ops),
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &locked_stealth,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(conflict_stealth.verdict, Verdict::AwaitingReserves);
    }

    #[test]
    fn apply_verified_seal_step_commits_atomically_advances_clock_and_rolls_back_on_sink_error() {
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let epoch0 = EpochId(0);
        let seed0 = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch0, &Hash32::ZERO);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x31; 32]);
        let share0 = mine_single_cpu_share(&rules, epoch0, &seed0, &miner);
        let sealed_shares0 = vec![(share0, miner.public_key(), miner.public_key())];
        let verified0 = verify_seal_shares(&rules, epoch0, &seed0, &[], &sealed_shares0).unwrap();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();
        let root_before = engine.state().state_merkle_root();
        let seq_before = engine.next_seq();
        let rules_before = rules.clone();
        let reserves = SealReserves::default();

        // 1. Inject sink failure -> atomic rollback: engine state root, next_seq, sink bytes, and
        //    RuleSchedule remain bit-for-bit untouched (zero half-applied seals).
        sink.fail_next_append = true;
        let err = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::from_bits(250),
                sealed_shares: &sealed_shares0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: Some(Hash32([0xaa; 32])),
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        )
        .err()
        .expect("sink error must abort seal application");
        assert!(matches!(
            err,
            SealApplyStepError::Wal(WalEngineError::Sink("injected WAL sink failure"))
        ));
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert_eq!(sink.bytes, WAL_MAGIC);
        assert_eq!(rules, rules_before);
        assert!(proven_miners_for_seal(&engine, &verified0).is_empty());

        // 2. Retry with healthy sink -> full atomic commit + pool anchor + clock advancement.
        let out0 = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::from_bits(250),
                sealed_shares: &sealed_shares0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: Some(Hash32([0xaa; 32])),
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        )
        .expect("epoch 0 seal applies cleanly");
        assert_ne!(out0.new_state_root, root_before);
        assert_eq!(out0.new_state_root, engine.state().state_merkle_root());
        assert!(out0.applied_record_count >= 3);
        assert_eq!(sink.sync_calls, 1);
        assert_eq!(out0.new_clock.current_mtp_unix, 1_800_000_000);
        assert_eq!(out0.new_clock.last_epoch, EpochId(0));
        assert_eq!(out0.prev_cert_mtp_unix, None);
        assert!(proven_miners_for_seal(&engine, &verified0).contains(&miner.address()));
        assert!(engine.pq_pool_fast.is_anchor(&Hash32([0xaa; 32])));

        // 3. Re-applying Epoch 0 is refused by money rules before touching sink.
        let dup_err = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::from_bits(250),
                sealed_shares: &sealed_shares0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: out0.new_clock,
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        )
        .err()
        .expect("duplicate epoch 0 must violate money rules");
        assert!(matches!(
            dup_err,
            SealApplyStepError::Plan(SealApplyPlanError::MoneyRule(_))
        ));
        assert_eq!(sink.sync_calls, 1);

        // 4. Epoch 1 with certified precommit clock samples advances ConsensusClock via weighted median.
        let epoch1 = EpochId(1);
        let seed1 = out0.outcome.next_epoch_seed;
        let share1 = mine_single_cpu_share(&rules, epoch1, &seed1, &miner);
        let sealed_shares1 = vec![(share1, miner.public_key(), miner.public_key())];
        let verified1 =
            verify_seal_shares(&rules, epoch1, &seed1, &sealed_shares0, &sealed_shares1).unwrap();
        let comm1 = QuorumCommittee::new(
            epoch1,
            vec![QuorumMember {
                address: miner.address(),
                public_key: miner.public_key(),
                weight: 100,
                wan_rtt_ms: 0,
            }],
        );
        let cert1 = SealCertificate {
            epoch: epoch1,
            round: 0,
            seal_id: Hash32([0xbb; 32]),
            precommits: vec![SealPrecommit {
                validator: miner.address(),
                state_root: out0.new_state_root,
                signature: Vec::new(),
                reported_unix: Some(1_800_000_060),
                wide_state_commitment: None,
            }],
        };
        let out1 = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch1,
                epoch_seed: &seed1,
                seal_time_unix: 1_800_000_060,
                settled_fees: Amount::from_bits(500),
                sealed_shares: &sealed_shares1,
                verified: &verified1,
                reserves: &reserves,
                endurance_before: out0.outcome.endurance_after,
                current_committee: Some(&comm1),
                relay_context: None,
                proof: &SealProof::Certified(cert1),
                clock_before: out0.new_clock,
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        )
        .expect("epoch 1 certified seal applies cleanly");
        assert_eq!(out1.prev_cert_mtp_unix, Some(1_800_000_060));
        assert_eq!(out1.new_clock.current_mtp_unix, 1_800_000_060);
        assert_eq!(out1.new_clock.last_epoch, EpochId(1));
        assert_eq!(sink.sync_calls, 2);
        // [C-02] / [C-24]: Verify SetEpochDifficulty and SetLaneFeeMarket were durably persisted.
        assert_eq!(
            engine.state().last_epoch_difficulty_q8_opt(),
            Some(verified1.dag.min_difficulty_q8)
        );
        assert!(engine.state().lane_fee_market.is_some());
    }

    #[test]
    fn high06_apply_verified_seal_step_runs_post_apply_hygiene_prunes_fast_txs_and_checks_next_rules()
     {
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};
        use xcr_state::archival::MAX_RECENT_FAST_TX_IDS;

        // Enable `fast_pool_spends` strictly at `next_epoch` (not `sealing_epoch`) to prove
        // `apply_verified_seal_step` checks `candidate_rules.rules_at(next_epoch).fast_pool_spends`.
        let sealing_epoch = EpochId(crate::seal_apply_plan::DAILY_ARCHIVAL_INTERVAL - 1);
        let next_epoch = EpochId(crate::seal_apply_plan::DAILY_ARCHIVAL_INTERVAL);
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.fast_pool_spends = false;
                r.state_hygiene.empty_account_archival_epochs = 1;
            })
            .unwrap()
            .with_local_test_activation(next_epoch, |r| {
                r.fast_pool_spends = true;
            })
            .unwrap();
        let seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            sealing_epoch,
            &Hash32([0x44; 32]),
        );
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x81; 32]);
        let share = mine_single_cpu_share(&rules, sealing_epoch, &seed, &miner);
        let sealed_shares = vec![(share, miner.public_key(), miner.public_key())];
        let verified =
            verify_seal_shares(&rules, sealing_epoch, &seed, &[], &sealed_shares).unwrap();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();
        // Seed > MAX_RECENT_FAST_TX_IDS finalized non-nullifier tx IDs so daily pruning fires.
        for i in 0..(MAX_RECENT_FAST_TX_IDS + 5) {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&(i as u64).to_le_bytes());
            engine
                .state_mut()
                .record_finalized_tx_at(Hash32(h), EpochId(i as u64));
        }
        // Seed a dormant empty account created at epoch 0 that becomes archivable on daily cadence.
        let dormant = Keypair::from_seed(SignatureScheme::Ed25519, [0x82; 32]);
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: dormant.address(),
                    public_key: dormant.public_key(),
                    state: AccountState::new(Amount::ZERO, DEFAULT_ACCOUNT_DAILY_LIMIT),
                },
                false,
            )
            .unwrap();
        let reserves = SealReserves::default();
        let anchor = Hash32([0xcd; 32]);
        let out = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch,
                epoch_seed: &seed,
                seal_time_unix: 1_900_000_000,
                settled_fees: Amount::from_bits(100),
                sealed_shares: &sealed_shares,
                verified: &verified,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: Some(anchor),
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        )
        .expect("daily archival seal step must commit atomically");

        assert_eq!(out.new_state_root, engine.state().state_merkle_root());
        assert!(
            engine.pq_pool_fast.is_anchor(&anchor),
            "fast_pool_spends activating at next_epoch must record seal_pool_anchor"
        );
        assert!(
            !engine.state().accounts.contains_key(&dormant.address()),
            "daily archival sweep must archive dormant empty account on post-apply state"
        );
        assert!(
            engine.state().archived_stubs.is_empty(),
            "S2-3.4: consensus_driver archival must use ArchiveRootOnly (0 B hot stubs)"
        );
        assert_eq!(
            engine.state().finalized_txs.len(),
            MAX_RECENT_FAST_TX_IDS,
            "daily archival step must execute prune_superseded_fast_tx_ids"
        );
        assert_eq!(
            engine.state().last_epoch_difficulty_q8_opt(),
            Some(verified.dag.min_difficulty_q8)
        );
        assert!(engine.state().lane_fee_market.is_some());
    }

    #[test]
    fn verify_protocol_constitution_and_pins_succeeds_and_is_deterministic() {
        let challenge_a = Hash32([0x42; 32]);
        let challenge_b = Hash32([0x43; 32]);

        let report_a1 = verify_protocol_constitution_and_pins(&challenge_a)
            .expect("canonical protocol self-audit must pass");
        let report_a2 = verify_protocol_constitution_and_pins(&challenge_a)
            .expect("repeat self-audit must pass identically");
        let report_b = verify_protocol_constitution_and_pins(&challenge_b)
            .expect("second challenge self-audit must pass");

        assert!(report_a1.backend_parity_verified);
        assert!(report_a1.mainnet_schedule_verified);
        assert!(report_a1.pool_turnstile_verified);
        assert!(report_a1.report_line_count > 4_000);
        assert_ne!(report_a1.constitution_digest, Hash32::ZERO);
        assert_eq!(report_a1, report_a2);
        assert_ne!(report_a1.constitution_digest, report_b.constitution_digest);
    }

    #[test]
    fn epoch_seal_commit_plan_wires_real_fast_pay_and_ops_counts_into_lane_fee_market() {
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.elastic_fee_rooms = true;
                r.fast_path_lane_capacity = 10;
                r.seal_lane_capacity = 10;
            })
            .unwrap();
        let epoch0 = EpochId(0);
        let seed0 = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch0, &Hash32::ZERO);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x91; 32]);
        let share0 = mine_single_cpu_share(&rules, epoch0, &seed0, &miner);
        let sealed_shares0 = vec![(share0, miner.public_key(), miner.public_key())];
        let verified0 = verify_seal_shares(&rules, epoch0, &seed0, &[], &sealed_shares0).unwrap();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();
        let reserves = SealReserves::default();
        let input = VerifiedSealApplyInput {
            sealing_epoch: epoch0,
            epoch_seed: &seed0,
            seal_time_unix: 1_800_000_000,
            settled_fees: Amount::from_bits(100),
            sealed_shares: &sealed_shares0,
            verified: &verified0,
            reserves: &reserves,
            endurance_before: SecurityEndurancePool::default(),
            current_committee: None,
            relay_context: None,
            proof: &SealProof::Genesis(Vec::new()),
            clock_before: ConsensusClock::new(0),
            epoch_interval_ms: 60_000,
            seal_pool_anchor: None,
            extra_wal_records: &[],
            lane_counts: ConsensusLaneCounts::zero(),
            excluded_validators: None,
        };

        // Pass 100% congested fast-pay count (10/10) and contract ops (10/10) via EpochSealCommitPlan!
        let plan = EpochSealCommitPlan::from_apply_input(&input).with_lane_counts(10, 10);
        assert_eq!(plan.sealed_lane_counts(), (10, 10, 0));
        plan.commit_into(&mut engine, &mut sink, &mut rules)
            .expect("commit plan succeeds");
        let market_congested = engine.state().lane_fee_market.expect("market persisted");

        // Compare against an uncongested (0, 0) seal: congested base fees MUST strictly exceed quiet fees!
        let mut quiet_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.elastic_fee_rooms = true;
                r.fast_path_lane_capacity = 10;
                r.seal_lane_capacity = 10;
            })
            .unwrap();
        let mut quiet_engine = WalEngine::new_empty();
        let mut quiet_sink = MemWalSink::new();
        apply_verified_seal_step(&mut quiet_engine, &mut quiet_sink, &mut quiet_rules, &input)
            .expect("quiet seal succeeds");
        let market_quiet = quiet_engine
            .state()
            .lane_fee_market
            .expect("quiet market persisted");

        assert!(
            market_congested.fast_pay_base_fee_bits > market_quiet.fast_pay_base_fee_bits,
            "real fast_pay_count=10 must raise fast_pay_base_fee_bits ({} vs {})",
            market_congested.fast_pay_base_fee_bits,
            market_quiet.fast_pay_base_fee_bits
        );
        assert!(
            market_congested.contract_seal_base_fee_bits > market_quiet.contract_seal_base_fee_bits,
            "real ops_count=10 must raise contract_seal_base_fee_bits ({} vs {})",
            market_congested.contract_seal_base_fee_bits,
            market_quiet.contract_seal_base_fee_bits
        );
    }

    #[test]
    fn pc10_dust_swept_drips_exactly_once_across_multi_epoch_seals_and_wal_replay() {
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x95; 32]);
        let dust_acct_1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x96; 32]);
        let dust_acct_2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x97; 32]);
        let reserves = SealReserves::default();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();

        // Seed and sweep D = 250_000 dust bits via real `ArchiveRootOnly` WAL record before Epoch 0.
        let d1: u128 = 250_000;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: dust_acct_1.address(),
                    public_key: dust_acct_1.public_key(),
                    state: AccountState::new(Amount::from_bits(d1), DEFAULT_ACCOUNT_DAILY_LIMIT),
                },
                false,
            )
            .expect("seed dust account 1");
        let (arch_rec1, _, dust_delta1) = engine
            .state()
            .archive_root_only_plan(
                &[dust_acct_1.address()],
                EpochId(0),
                Amount::from_bits(1_000_000),
                false,
            )
            .expect("archive plan 1")
            .expect("present");
        assert_eq!(dust_delta1, d1);
        engine
            .validate_and_append(&mut sink, arch_rec1, true)
            .expect("commit archive 1");
        assert_eq!(engine.state().dust_swept_bits, d1);
        assert_eq!(engine.state().dust_swept_dripped_bits, 0);
        assert_eq!(engine.state().pending_dust_swept_bits(), d1);

        // Compute expected Endurance Pool transition on Epoch 0 WITHOUT dust for exact conservation comparison.
        let epoch0 = EpochId(0);
        let seed0 = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch0, &Hash32::ZERO);
        let share0 = mine_single_cpu_share(&rules, epoch0, &seed0, &miner);
        let sealed0 = vec![(share0, miner.public_key(), miner.public_key())];
        let verified0 = verify_seal_shares(&rules, epoch0, &seed0, &[], &sealed0).unwrap();

        // First verify atomic rollback preserves `dust_swept_dripped_bits == 0` on WAL sink error!
        sink.fail_next_append = true;
        let rollback_err = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::ZERO,
                sealed_shares: &sealed0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        );
        assert!(rollback_err.is_err());
        assert_eq!(engine.state().dust_swept_dripped_bits, 0);
        assert_eq!(engine.state().pending_dust_swept_bits(), d1);

        // Apply Epoch 0 cleanly: +D1 MUST drip into `endurance_after` and persist `SetDustSweptDripped(D1)`.
        let out0 = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch0,
                epoch_seed: &seed0,
                seal_time_unix: 1_800_000_000,
                settled_fees: Amount::ZERO,
                sealed_shares: &sealed0,
                verified: &verified0,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        )
        .expect("epoch 0 seal commits");
        assert_eq!(out0.outcome.dust_swept_dripped_after_bits, d1);
        assert_eq!(
            out0.outcome.endurance_after.balance.bits(),
            out0.outcome.settlement.endurance_deposited.bits() + d1,
            "Epoch 0 must credit +D1 swept dust into endurance_after"
        );
        assert_eq!(engine.state().dust_swept_dripped_bits, d1);
        assert_eq!(engine.state().pending_dust_swept_bits(), 0);

        // Epochs 1, 2, 3: ZERO extra dust inflation! Every epoch must satisfy exact pool conservation:
        // `endurance_after == endurance_before - settlement.endurance_drip + settlement.endurance_deposited`.
        let mut prev_shares = sealed0;
        let mut prev_seed = out0.outcome.next_epoch_seed;
        let mut endurance = out0.outcome.endurance_after;
        let mut clock = out0.new_clock;
        for ep in 1u64..=3u64 {
            let epoch = EpochId(ep);
            let share = mine_single_cpu_share(&rules, epoch, &prev_seed, &miner);
            let sealed = vec![(share, miner.public_key(), miner.public_key())];
            let verified =
                verify_seal_shares(&rules, epoch, &prev_seed, &prev_shares, &sealed).unwrap();
            let endurance_before_bits = endurance.balance.bits();
            let out = apply_verified_seal_step(
                &mut engine,
                &mut sink,
                &mut rules,
                &VerifiedSealApplyInput {
                    sealing_epoch: epoch,
                    epoch_seed: &prev_seed,
                    seal_time_unix: 1_800_000_000 + ep * 60,
                    settled_fees: Amount::ZERO,
                    sealed_shares: &sealed,
                    verified: &verified,
                    reserves: &reserves,
                    endurance_before: endurance,
                    current_committee: None,
                    relay_context: None,
                    proof: &SealProof::Genesis(Vec::new()),
                    clock_before: clock,
                    epoch_interval_ms: 60_000,
                    seal_pool_anchor: None,
                    extra_wal_records: &[],
                    lane_counts: ConsensusLaneCounts::zero(),
                    excluded_validators: None,
                },
            )
            .expect("subsequent epoch seal commits");

            let expected_endurance = endurance_before_bits
                - out.outcome.settlement.endurance_drip.bits()
                + out.outcome.settlement.endurance_deposited.bits();
            assert_eq!(
                out.outcome.endurance_after.balance.bits(),
                expected_endurance,
                "Epoch {ep} must NOT re-drip swept dust (zero recurring inflation)"
            );
            assert_eq!(out.outcome.dust_swept_dripped_after_bits, d1);
            assert_eq!(engine.state().dust_swept_dripped_bits, d1);
            assert_eq!(engine.state().pending_dust_swept_bits(), 0);

            prev_shares = sealed;
            prev_seed = out.outcome.next_epoch_seed;
            endurance = out.outcome.endurance_after;
            clock = out.new_clock;
        }

        // Sweep a second batch D2 = 75_000 before Epoch 4: Epoch 4 must drip ONLY +D2 (not D1+D2),
        // and Epoch 5 must drip 0.
        let d2: u128 = 75_000;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: dust_acct_2.address(),
                    public_key: dust_acct_2.public_key(),
                    state: AccountState::new(Amount::from_bits(d2), DEFAULT_ACCOUNT_DAILY_LIMIT),
                },
                false,
            )
            .expect("seed dust account 2");
        let (arch_rec2, _, dust_delta2) = engine
            .state()
            .archive_root_only_plan(
                &[dust_acct_2.address()],
                EpochId(4),
                Amount::from_bits(1_000_000),
                false,
            )
            .expect("archive plan 2")
            .expect("present");
        assert_eq!(dust_delta2, d2);
        engine
            .validate_and_append(&mut sink, arch_rec2, true)
            .expect("commit archive 2");
        assert_eq!(engine.state().dust_swept_bits, d1 + d2);
        assert_eq!(engine.state().pending_dust_swept_bits(), d2);

        let epoch4 = EpochId(4);
        let share4 = mine_single_cpu_share(&rules, epoch4, &prev_seed, &miner);
        let sealed4 = vec![(share4, miner.public_key(), miner.public_key())];
        let verified4 =
            verify_seal_shares(&rules, epoch4, &prev_seed, &prev_shares, &sealed4).unwrap();
        let endurance_before_4 = endurance.balance.bits();
        let out4 = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch: epoch4,
                epoch_seed: &prev_seed,
                seal_time_unix: 1_800_000_240,
                settled_fees: Amount::ZERO,
                sealed_shares: &sealed4,
                verified: &verified4,
                reserves: &reserves,
                endurance_before: endurance,
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: clock,
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        )
        .expect("epoch 4 seal commits");
        assert_eq!(
            out4.outcome.endurance_after.balance.bits(),
            endurance_before_4 - out4.outcome.settlement.endurance_drip.bits()
                + out4.outcome.settlement.endurance_deposited.bits()
                + d2,
            "Epoch 4 must drip ONLY incremental +D2"
        );
        assert_eq!(out4.outcome.dust_swept_dripped_after_bits, d1 + d2);
        assert_eq!(engine.state().dust_swept_dripped_bits, d1 + d2);
        assert_eq!(engine.state().pending_dust_swept_bits(), 0);

        // Full WAL replay from `sink.bytes` MUST reproduce exact `dust_swept_bits`,
        // `dust_swept_dripped_bits`, `state_merkle_root()`, and `state_merkle_root_384()`.
        let replay =
            WalEngine::from_replayed_wal_bytes(&sink.bytes, None).expect("WAL replay succeeds");
        assert_eq!(replay.engine.state().dust_swept_bits, d1 + d2);
        assert_eq!(replay.engine.state().dust_swept_dripped_bits, d1 + d2);
        assert_eq!(replay.engine.state().pending_dust_swept_bits(), 0);
        assert_eq!(
            replay.engine.state().state_merkle_root(),
            engine.state().state_merkle_root()
        );
        assert_eq!(
            replay.engine.state().build_state_tree_384().unwrap().root(),
            engine.state().build_state_tree_384().unwrap().root()
        );
    }

    #[test]
    fn s2_3_4_and_s3_11_apply_verified_seal_step_uses_root_only_archival_and_compacts_legacies() {
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};
        use xcr_state::{CascadingEstateEscrow, StoredLegacyState};

        let sealing_epoch = EpochId(100);
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.state_hygiene.account_archive_dormancy_epochs = 50;
                r.state_hygiene.empty_account_archival_epochs = 10;
            })
            .unwrap();
        let seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            sealing_epoch,
            &Hash32([0x51; 32]),
        );
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x52; 32]);
        let share = mine_single_cpu_share(&rules, sealing_epoch, &seed, &miner);
        let sealed_shares = vec![(share, miner.public_key(), miner.public_key())];
        let verified =
            verify_seal_shares(&rules, sealing_epoch, &seed, &[], &sealed_shares).unwrap();

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();
        let min_fee = rules.rules_at(sealing_epoch).min_base_fee_bits;

        // Seed a dormant funded account (above min_fee -> ArchiveRootOnly batch root, 0 stubs).
        let dormant_funded = Keypair::from_seed(SignatureScheme::Ed25519, [0x53; 32]);
        let funded_bits = min_fee.saturating_mul(20).max(1_000_000_000);
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: dormant_funded.address(),
                    public_key: dormant_funded.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(funded_bits),
                        DEFAULT_ACCOUNT_DAILY_LIMIT,
                    ),
                },
                false,
            )
            .unwrap();

        // Seed a settled finalized legacy + cascaded estate escrow, a standalone cascaded estate
        // escrow, AND an active non-cascaded estate escrow to verify deterministic S3-11 cleanup
        // runs inside `WalRecord::RecordEpochSettlement` and replays bit-for-bit from WAL.
        let settled_owner = Address::from_bytes([0x54; 32]);
        let standalone_cascaded = Address::from_bytes([0x55; 32]);
        let active_escrow_owner = Address::from_bytes([0x56; 32]);
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertLegacyState {
                    owner: settled_owner,
                    state: StoredLegacyState {
                        policy: None,
                        last_active_epoch: 0,
                        claim_started_epoch: Some(10),
                        finalized_epoch: Some(20),
                    },
                },
                false,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertEstateEscrow {
                    owner: settled_owner,
                    escrow: CascadingEstateEscrow {
                        finalized_epoch: 20,
                        claim_window_epochs: 10,
                        shares_bps: vec![10_000],
                        claimed: vec![true],
                        stealth_paid_bits: vec![1_000],
                        cascaded: true,
                    },
                },
                false,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertEstateEscrow {
                    owner: standalone_cascaded,
                    escrow: CascadingEstateEscrow {
                        finalized_epoch: 15,
                        claim_window_epochs: 10,
                        shares_bps: vec![10_000],
                        claimed: vec![true],
                        stealth_paid_bits: vec![500],
                        cascaded: true,
                    },
                },
                false,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertEstateEscrow {
                    owner: active_escrow_owner,
                    escrow: CascadingEstateEscrow {
                        finalized_epoch: 90,
                        claim_window_epochs: 1_000,
                        shares_bps: vec![10_000],
                        claimed: vec![false],
                        stealth_paid_bits: vec![2_000],
                        cascaded: false,
                    },
                },
                false,
            )
            .unwrap();

        let pre_seal_root = engine.state().state_merkle_root();
        let pre_seal_root_384 = engine.state().build_state_tree_384().unwrap().root();

        let reserves = SealReserves::default();
        let seal_input = VerifiedSealApplyInput {
            sealing_epoch,
            epoch_seed: &seed,
            seal_time_unix: 1_900_000_000,
            settled_fees: Amount::ZERO,
            sealed_shares: &sealed_shares,
            verified: &verified,
            reserves: &reserves,
            endurance_before: SecurityEndurancePool::default(),
            current_committee: None,
            relay_context: None,
            proof: &SealProof::Genesis(Vec::new()),
            clock_before: ConsensusClock::new(0),
            epoch_interval_ms: 60_000,
            seal_pool_anchor: None,
            extra_wal_records: &[],
            lane_counts: ConsensusLaneCounts::zero(),
            excluded_validators: None,
        };

        // 1. Failing durability sink MUST roll back staged `RecordEpochSettlement` (including
        //    legacy compaction + cascaded escrow pruning) bit-for-bit!
        sink.fail_next_append = true;
        let mut rules_clone = rules.clone();
        assert!(matches!(
            apply_verified_seal_step(&mut engine, &mut sink, &mut rules_clone, &seal_input),
            Err(SealApplyStepError::Wal(WalEngineError::Sink(
                "injected WAL sink failure"
            )))
        ));
        assert_eq!(engine.state().state_merkle_root(), pre_seal_root);
        assert_eq!(
            engine.state().build_state_tree_384().unwrap().root(),
            pre_seal_root_384
        );
        assert!(engine.state().legacy_states.contains_key(&settled_owner));
        assert!(engine.state().estate_escrows.contains_key(&settled_owner));
        assert!(
            engine
                .state()
                .estate_escrows
                .contains_key(&standalone_cascaded)
        );
        assert!(
            engine
                .state()
                .cascaded_estate_escrows
                .contains(&settled_owner)
        );
        assert!(
            engine
                .state()
                .cascaded_estate_escrows
                .contains(&standalone_cascaded)
        );
        assert_eq!(engine.state().compacted_legacy_count, 0);
        assert_eq!(engine.state().compacted_legacy_root, Hash32::ZERO);

        // 2. Real commit compacts settled legacy + prunes both cascaded escrows atomically inside
        //    `WalRecord::RecordEpochSettlement`, leaving the active escrow untouched.
        let out = apply_verified_seal_step(&mut engine, &mut sink, &mut rules, &seal_input)
            .expect("seal step commits cleanly");

        // Dormant account archived via `ArchiveRootOnly` with ZERO hot stubs!
        assert!(
            !engine
                .state()
                .accounts
                .contains_key(&dormant_funded.address())
        );
        assert!(engine.state().archived_stubs.is_empty());
        assert_eq!(engine.state().archived_batch_roots.len(), 1);
        assert_eq!(engine.state().archived_total_bits, funded_bits);

        // Settled finalized legacy & cascaded escrows compacted/pruned cleanly; active retained!
        assert!(!engine.state().legacy_states.contains_key(&settled_owner));
        assert!(!engine.state().estate_escrows.contains_key(&settled_owner));
        assert!(
            !engine
                .state()
                .estate_escrows
                .contains_key(&standalone_cascaded)
        );
        assert!(engine.state().cascaded_estate_escrows.is_empty());
        assert!(
            engine
                .state()
                .estate_escrows
                .contains_key(&active_escrow_owner)
        );
        assert_eq!(engine.state().compacted_legacy_count, 1);
        assert_ne!(engine.state().compacted_legacy_root, Hash32::ZERO);
        assert_eq!(out.new_state_root, engine.state().state_merkle_root());
        let mut recomputed = engine.state().clone();
        recomputed.recompute_state_tree();
        assert_eq!(out.new_state_root, recomputed.state_merkle_root());

        // 3. Full crash/restart WAL replay from persisted `sink.bytes` MUST produce the EXACT
        //    same `state_merkle_root()`, 384-bit tree root, compacted legacy commitment, and
        //    cascaded escrow index (zero post-seal divergence!).
        let replayed =
            WalEngine::from_replayed_wal_bytes(&sink.bytes, None).expect("WAL replay succeeds");
        assert_eq!(
            replayed.engine.state().state_merkle_root(),
            out.new_state_root
        );
        assert_eq!(
            replayed
                .engine
                .state()
                .build_state_tree_384()
                .unwrap()
                .root(),
            engine.state().build_state_tree_384().unwrap().root()
        );
        assert!(
            !replayed
                .engine
                .state()
                .legacy_states
                .contains_key(&settled_owner)
        );
        assert!(
            !replayed
                .engine
                .state()
                .estate_escrows
                .contains_key(&settled_owner)
        );
        assert!(
            !replayed
                .engine
                .state()
                .estate_escrows
                .contains_key(&standalone_cascaded)
        );
        assert!(replayed.engine.state().cascaded_estate_escrows.is_empty());
        assert!(
            replayed
                .engine
                .state()
                .estate_escrows
                .contains_key(&active_escrow_owner)
        );
        assert_eq!(replayed.engine.state().compacted_legacy_count, 1);
        assert_eq!(
            replayed.engine.state().compacted_legacy_root,
            engine.state().compacted_legacy_root
        );
    }

    #[test]
    fn cr04_and_hi05_judge_proposed_seal_step_verifies_worker_bound_zk_batch_proofs_under_mainnet_rules()
     {
        let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let epoch = EpochId(1);
        let r1 = mainnet.rules_at(epoch);
        assert!(r1.recursive_zk_fold_enabled);
        let seed = derive_epoch_seed(NetworkProfile::Mainnet, epoch, &Hash32([0x41; 32]));

        let cpu_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x71; 32]);
        let zk_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x72; 32]);
        let thief_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x73; 32]);

        // Use 10 blackout-silence intervals under unmodified Mainnet rules so CPU share mining
        // runs at `EMERGENCY_DIFFICULTY_FLOOR_Q8` (fast in dev-profile tests) while preserving
        // every Mainnet rule flag (`recursive_zk_fold_enabled`, `seal_time_cap`, `median_seal_clock`).
        let silent_intervals = 10u64;
        let base_q8 = crate::epoch::derive_decayed_difficulty_bounded_q8(r1, None, &[], 0);
        let decayed_q8 =
            crate::epoch::derive_decayed_difficulty_bounded_q8(r1, None, &[], silent_intervals);
        let cpu_sh = ComputeShare::mine_cpu_share_with_baseline(
            epoch,
            &seed,
            cpu_kp.address(),
            None,
            Vec::new(),
            0,
            0,
            decayed_q8,
            base_q8,
            &r1.ponc_vm,
        );
        let prev_state_root = Hash32([0x1a; 32]);
        let tx_digests = [Hash32([0x2b; 32]), Hash32([0x2c; 32])];
        let worker = xcr_ponc::share_worker(&zk_kp.address(), None);
        let valid_bp =
            ZkFoldBatchProof::prove(epoch, worker, seed, prev_state_root, &tx_digests, 0, None)
                .expect("valid Suite-0x02 worker-bound ZkFoldBatchProof");
        let dag = new_share_dag(&mainnet, epoch, seed)
            .with_min_difficulty_q8(decayed_q8)
            .with_weight_base_q8(base_q8);
        let required_zk_bits =
            dag.effective_zk_min_zero_bits_for_tx_count(valid_bp.verified_tx_count);
        let zk_sh = ComputeShare::new_zk_prover_share_with_difficulty(
            epoch,
            &seed,
            zk_kp.address(),
            None,
            Vec::new(),
            valid_bp.verified_tx_count,
            valid_bp.new_state_root,
            required_zk_bits,
        );

        // Plagiarized share: attacker `thief_kp` copies `zk_kp`'s verified proof_digest / state_root!
        let thief_sh = ComputeShare::new_zk_prover_share_with_difficulty(
            epoch,
            &seed,
            thief_kp.address(),
            None,
            Vec::new(),
            valid_bp.verified_tx_count,
            valid_bp.new_state_root,
            required_zk_bits,
        );

        let honest_shares = vec![
            (cpu_sh.clone(), cpu_kp.public_key(), cpu_kp.public_key()),
            (zk_sh, zk_kp.public_key(), zk_kp.public_key()),
        ];
        let plagiarized_shares = vec![
            (cpu_sh, cpu_kp.public_key(), cpu_kp.public_key()),
            (thief_sh, thief_kp.public_key(), thief_kp.public_key()),
        ];

        let meta = BTreeMap::new();
        let reserves = SealReserves {
            relay: Some(xcr_wire_protocol::p2p::SealRelayRef {
                confirm_ms: 1_500,
                relay_count: 0,
                receipt_bundle_digest: crate::relay_bundle::compute_seal_relay_bundle_digest(
                    epoch,
                    &[],
                ),
            }),
            ..SealReserves::default()
        };
        let certified_waves = BTreeMap::new();
        let relay_bundles = BTreeMap::new();
        let empty_locks = BTreeSet::new();
        let last_time = 1_800_000_000u64;
        let recovery_time = last_time + (silent_intervals + 1) * 60;
        let view = ValidatorView {
            now_unix: recovery_time,
            last_seal_time_unix: last_time,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: Some(last_time),
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };

        // 1. Valid worker-bound ZK batch proof pinned to `(prev_state_root, tx_batch_root)` -> Valid!
        verify_seal_shares_with_zk_proofs_pinned(
            &mainnet,
            epoch,
            &seed,
            None,
            Some(prev_state_root),
            Some(&valid_bp.tx_batch_root),
            &[],
            &honest_shares,
            silent_intervals,
            core::slice::from_ref(&valid_bp),
        )
        .expect("honest_shares with valid worker-bound ZK proof must verify");
        let ok = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &mainnet,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: silent_intervals,
            time_unix: recovery_time,
            settled_fees: Amount::ZERO,
            sealed_shares: &honest_shares,
            ops: &[],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: None,
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: core::slice::from_ref(&valid_bp),
            expected_prev_state_root: Some(prev_state_root),
            expected_tx_batch_root: Some(valid_bp.tx_batch_root),
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(ok.verdict, Verdict::Valid);

        // 2. Missing ZK batch proof (`&[]`) -> Verdict::Invalid!
        let missing = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &mainnet,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: silent_intervals,
            time_unix: recovery_time,
            settled_fees: Amount::ZERO,
            sealed_shares: &honest_shares,
            ops: &[],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: None,
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: Some(prev_state_root),
            expected_tx_batch_root: Some(valid_bp.tx_batch_root),
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(missing.verdict, Verdict::Invalid);

        // 3. Cross-worker plagiarized ZK proof (`thief_kp` reuses `zk_kp`'s batch proof) -> Invalid!
        let plagiarized = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &mainnet,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: silent_intervals,
            time_unix: recovery_time,
            settled_fees: Amount::ZERO,
            sealed_shares: &plagiarized_shares,
            ops: &[],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: None,
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: core::slice::from_ref(&valid_bp),
            expected_prev_state_root: Some(prev_state_root),
            expected_tx_batch_root: Some(valid_bp.tx_batch_root),
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(plagiarized.verdict, Verdict::Invalid);

        // 4. Mismatched `expected_tx_batch_root` -> Verdict::Invalid!
        let wrong_tx_root = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &mainnet,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: silent_intervals,
            time_unix: recovery_time,
            settled_fees: Amount::ZERO,
            sealed_shares: &honest_shares,
            ops: &[],
            reserves: &reserves,
            first_proposal: true,
            view: &view,
            certified_waves: &certified_waves,
            runnable_certified_ops: None,
            relay_bundles_by_root: &relay_bundles,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: core::slice::from_ref(&valid_bp),
            expected_prev_state_root: Some(prev_state_root),
            expected_tx_batch_root: Some(Hash32([0xee; 32])),
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(wrong_tx_root.verdict, Verdict::Invalid);
    }

    #[test]
    fn ex02_ex05_cr05_cr10_dm_a2_commit_into_atomic_wal_replay_determinism_all_hygiene_paths() {
        use xcr_primitives::{
            AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT, LegacyAllocation, LegacySplitPolicy,
        };
        use xcr_state::{CascadingEstateEscrow, PQ_POOL_ERA_CAPACITY, StoredLegacyState};

        // Configure schedule so:
        // - Sealing epoch 100 has `retired_era_nullifier_grace_epochs = 10` (so Era 0 retired at
        //   epoch 0 is past grace!),
        // - Next epoch 101 activates `pq_pool_sunset_active = true` (`CR-10`),
        // - A pending `Activation::Signalled` entry at version 3 triggers `CR-05` snapshot capture!
        let sealing_epoch = EpochId(100);
        let next_epoch = EpochId(101);
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.elastic_fee_rooms = true;
                r.fast_path_lane_capacity = 10;
                r.seal_lane_capacity = 10;
                r.retired_era_nullifier_grace_epochs = 10;
                r.pq_pool_sunset_active = false;
            })
            .unwrap()
            .with_local_test_activation(next_epoch, |r| {
                r.pq_pool_sunset_active = true;
            })
            .unwrap()
            .with_local_test_signalled_activation(1, EpochId(120), 20, 10, |_| {})
            .unwrap();
        let signalled_version = rules.entries().last().unwrap().rules.version;

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();

        // 1. Seed a depositor account + Era 0 rollover -> Era 1 with canonical note (populating
        //    `pq_pool_clean_frontier`, `pq_pool_balance > 0`, `pq_pool_era_retired_at[0] = 0`,
        //    `retired_era_note_roots[0] != 0`) AND raw + keyed Era 0 nullifiers via real WAL records!
        let depositor = Keypair::from_seed(SignatureScheme::Ed25519, [0xb1; 32]);
        let pool_deposit_bits: u128 = 5_000_000;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: depositor.address(),
                    public_key: depositor.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(10_000_000),
                        DEFAULT_ACCOUNT_DAILY_LIMIT,
                    ),
                },
                false,
            )
            .unwrap();
        // Position pool at `PQ_POOL_ERA_CAPACITY - 1` so inserting 2 notes rolls Era 0 -> Era 1.
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::SetPqPoolMeta {
                    total_notes: PQ_POOL_ERA_CAPACITY - 1,
                    active_era: 0,
                    note_acc: Hash32([0x11; 32]),
                    backup_root_384: [0x22; 48],
                    retired_era_note_roots: Vec::new(),
                    retired_era_nullifier_roots: Vec::new(),
                    revival_nullifiers: Vec::new(),
                },
                false,
            )
            .unwrap();
        let era0_frozen_root = Hash32([0x05; 32]);
        let era1_live_root = Hash32([0x06; 32]);
        // Canonical Goldilocks note commitment (all 4 u64 limbs < P = 0xFFFF_FFFF_0000_0001).
        let mut valid_note = vec![0u8; 64];
        valid_note[0] = 0x07;
        valid_note[8] = 0x09;
        valid_note[16] = 0x0b;
        valid_note[24] = 0x0d;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertPqPool {
                    tx_id: Hash32([0xc1; 32]),
                    nullifiers: Vec::new(),
                    notes: vec![valid_note.clone(), valid_note],
                    roots: vec![era0_frozen_root, era1_live_root],
                    frontier: Vec::new(),
                    new_pool_balance: Amount::from_bits(pool_deposit_bits),
                    account_updates: vec![(
                        depositor.address(),
                        Amount::from_bits(10_000_000 - pool_deposit_bits),
                    )],
                    fee_burned: Amount::ZERO,
                },
                false,
            )
            .unwrap();
        assert_eq!(engine.state().pq_pool_active_era, 1);
        assert!(engine.state().pq_pool_era_retired_at.contains_key(&0));
        assert!(engine.state().retired_era_note_roots.contains_key(&0));
        assert!(engine.state().pq_pool_clean_frontier_root().is_some());

        // Record canonical raw RPO + keyed Era 0 nullifier so `CompactRetiredEra { era: 0 }` fires!
        let mut raw_nf = [0u8; 32];
        raw_nf[0] = 0x13;
        raw_nf[8] = 0x17;
        let keyed_nf = pq_nullifier_key(&raw_nf);
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::RecordSpentNullifiers {
                    nullifiers: vec![keyed_nf],
                },
                false,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::RecordPqPoolEraNullifiers {
                    era: 0,
                    keyed_nullifiers: vec![keyed_nf],
                    raw_nullifiers: vec![Hash32(raw_nf)],
                },
                false,
            )
            .unwrap();

        // 2. Seed expired (`day = 5`) and fresh (`day = 99`, `day = 100`) free-transfer slots.
        let seal_day = 100u64;
        let seal_time_unix = seal_day * 86_400 + 3_600;
        let ft_old = Address::from_bytes([0xd1; 32]);
        let ft_keep = Address::from_bytes([0xd2; 32]);
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertPriceOrFreeTransfer {
                    tx_id: Hash32([0xc2; 32]),
                    oracle_report: None,
                    free_slot: Some((ft_old, 5, 2)),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                },
                false,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertPriceOrFreeTransfer {
                    tx_id: Hash32([0xc3; 32]),
                    oracle_report: None,
                    free_slot: Some((ft_keep, seal_day - 1, 1)),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                },
                false,
            )
            .unwrap();

        // 3. Pass post-settlement `extra_wal_records` finalizing:
        //    - a plain settled legacy (MUST be compacted via `CompactSettledLegacy`),
        //    - a shielded-pool inheritance legacy (`EX-02`, MUST be preserved untouched!), and
        //    - a standalone cascaded estate escrow (MUST be pruned via `CompactSettledLegacy`).
        let plain_legacy_owner = Address::from_bytes([0xe1; 32]);
        let shielded_legacy_owner = Address::from_bytes([0xe2; 32]);
        let cascaded_escrow_owner = Address::from_bytes([0xe3; 32]);
        let shielded_policy = LegacySplitPolicy {
            version: 1,
            owner: shielded_legacy_owner,
            inactivity_epochs: 10,
            grace_epochs: 5,
            deeds_recipient_index: 0,
            allocations: vec![LegacyAllocation {
                destination: Address::from_bytes([0x11; 32]),
                share_bps: 10_000,
                kem_alg: 1,
                ephemeral_pub: [0u8; 32],
                view_tag: 0,
                kem_ciphertext: Vec::new(),
                sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
            }],
            pool_owner_commitment: Hash32([0xaa; 32]),
        };
        let extra_wal_records = vec![
            WalRecord::UpsertLegacyState {
                owner: plain_legacy_owner,
                state: StoredLegacyState {
                    policy: None,
                    last_active_epoch: 0,
                    claim_started_epoch: Some(80),
                    finalized_epoch: Some(next_epoch.0),
                },
            },
            WalRecord::UpsertLegacyState {
                owner: shielded_legacy_owner,
                state: StoredLegacyState {
                    policy: Some(shielded_policy),
                    last_active_epoch: 0,
                    claim_started_epoch: Some(80),
                    finalized_epoch: Some(next_epoch.0),
                },
            },
            WalRecord::UpsertEstateEscrow {
                owner: cascaded_escrow_owner,
                escrow: CascadingEstateEscrow {
                    finalized_epoch: 50,
                    claim_window_epochs: 10,
                    shares_bps: vec![10_000],
                    claimed: vec![true],
                    stealth_paid_bits: vec![500],
                    cascaded: true,
                },
            },
        ];

        // Build verified Epoch 100 seal with explicit non-zero `ConsensusLaneCounts` (`DM-A2`).
        let seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            sealing_epoch,
            &Hash32([0xf1; 32]),
        );
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0xf2; 32]);
        let share = mine_single_cpu_share(&rules, sealing_epoch, &seed, &miner);
        let sealed_shares = vec![(share, miner.public_key(), miner.public_key())];
        let verified =
            verify_seal_shares(&rules, sealing_epoch, &seed, &[], &sealed_shares).unwrap();
        let reserves = SealReserves::default();
        let input = VerifiedSealApplyInput {
            sealing_epoch,
            epoch_seed: &seed,
            seal_time_unix,
            settled_fees: Amount::ZERO,
            sealed_shares: &sealed_shares,
            verified: &verified,
            reserves: &reserves,
            endurance_before: SecurityEndurancePool::default(),
            current_committee: None,
            relay_context: None,
            proof: &SealProof::Genesis(Vec::new()),
            clock_before: ConsensusClock::new(0),
            epoch_interval_ms: 60_000,
            seal_pool_anchor: None,
            extra_wal_records: &extra_wal_records,
            lane_counts: ConsensusLaneCounts::new(10, 10),
            excluded_validators: None,
        };

        // 4. Injected sink error MUST roll back ALL 6 staged hygiene records bit-for-bit!
        let pre_root = engine.state().state_merkle_root();
        let pre_wide = engine.state().state_commitment_true_384();
        let mut rollback_rules = rules.clone();
        sink.fail_next_append = true;
        assert!(
            EpochSealCommitPlan::from_apply_input(&input)
                .commit_into(&mut engine, &mut sink, &mut rollback_rules)
                .is_err()
        );
        assert_eq!(engine.state().state_merkle_root(), pre_root);
        assert_eq!(engine.state().state_commitment_true_384(), pre_wide);
        assert!(!engine.state().is_era_compacted(0));
        assert!(engine.state().pq_pool_sunset.is_none());
        assert!(
            engine
                .state()
                .holder_proposal_snapshot(signalled_version)
                .is_none()
        );

        // 5. Real atomic commit executes ALL 6 hygiene paths inside the WAL stage!
        let plan = EpochSealCommitPlan::from_apply_input(&input);
        assert_eq!(plan.sealed_lane_counts(), (10, 10, 0));
        let out = plan
            .commit_into(&mut engine, &mut sink, &mut rules)
            .expect("atomic commit with all 6 hygiene paths succeeds");

        // Verify every single hygiene effect on live `engine.state()`:
        // (a) Plain settled legacy compacted; shielded-pool legacy PRESERVED (`EX-02`); cascaded escrow pruned!
        assert!(
            !engine
                .state()
                .legacy_states
                .contains_key(&plain_legacy_owner)
        );
        assert!(
            engine
                .state()
                .legacy_states
                .contains_key(&shielded_legacy_owner),
            "EX-02: shielded-pool inheritance legacy MUST never be compacted"
        );
        assert!(
            !engine
                .state()
                .estate_escrows
                .contains_key(&cascaded_escrow_owner)
        );
        assert_eq!(engine.state().compacted_legacy_count, 1);

        // (b) Expired free-transfer slot pruned (`day = 5 < 99`), fresh slot (`day = 99`) retained!
        assert!(
            !engine
                .state()
                .free_transfers_used_today
                .contains_key(&(ft_old, 5))
        );
        assert_eq!(
            engine
                .state()
                .free_transfers_used_today
                .get(&(ft_keep, seal_day - 1)),
            Some(&1)
        );

        // (c) Retired Era 0 compacted cleanly via `WalRecord::CompactRetiredEra { era: 0 }`!
        assert!(engine.state().is_era_compacted(0));
        assert!(!engine.state().spent_nullifiers.contains(&keyed_nf));

        // (d) Pending `Activation::Signalled` proposal captured immutable `HolderProposalSnapshot`
        //     (`CR-05`, `RA1-C1` / `RA2-CRIT-01`) in the exact `SpentKeyGaps` (`0x5349_4734`) domain!
        let snap = engine
            .state()
            .holder_proposal_snapshot(signalled_version)
            .expect("CR-05: pending signalled proposal must have captured snapshot");
        assert_eq!(snap.snapshot_epoch, sealing_epoch);
        assert_eq!(snap.pool_value_at_snapshot, pool_deposit_bits);
        assert_eq!(
            Some(snap.snapshot_root),
            engine.state().pq_pool_clean_frontier_root()
        );
        assert_eq!(
            snap.unspent_root,
            compute_holder_signal_unspent_gap_root(engine.state().pq_pool_raw_nullifiers.iter()),
            "RA1-C1 / RA2-CRIT-01: unspent_root MUST match exact SpentKeyGaps 0x5349_4734 root"
        );
        assert_ne!(snap.unspent_root, [0u8; 32]);

        // (e) `next_rules.pq_pool_sunset_active` triggered `WalRecord::SetPqPoolSunset` (`CR-10`)!
        let sunset = engine
            .state()
            .pq_pool_sunset
            .expect("CR-10: pq_pool_sunset must activate when next_rules.pq_pool_sunset_active");
        assert_eq!(sunset.activated_epoch, next_epoch);
        assert_eq!(sunset.frozen_rpo_era, 1);
        assert_eq!(sunset.frozen_pool_balance_bits, pool_deposit_bits);
        assert_eq!(sunset.reason_code, 1);

        // (f) Both 256-bit `state_merkle_root()` and 384-bit `state_commitment_true_384()` match
        //     fresh `recompute_state_tree()` AND bit-for-bit WAL replay from `sink.bytes`!
        let live_root = engine.state().state_merkle_root();
        let live_wide = engine.state().state_commitment_true_384();
        assert_eq!(out.new_state_root, live_root);
        let mut recomputed = engine.state().clone();
        recomputed.recompute_state_tree();
        assert_eq!(recomputed.state_merkle_root(), live_root);
        assert_eq!(recomputed.state_commitment_true_384(), live_wide);

        let replayed = WalEngine::from_replayed_wal_bytes(&sink.bytes, None)
            .expect("WAL replay of atomic seal commit must succeed");
        assert_eq!(
            replayed.engine.state().state_merkle_root(),
            live_root,
            "WAL replay 256-bit state_merkle_root MUST match live EpochSealCommitPlan::commit_into bit-for-bit"
        );
        assert_eq!(
            replayed.engine.state().state_commitment_true_384(),
            live_wide,
            "WAL replay 384-bit state_commitment_true_384 MUST match live EpochSealCommitPlan::commit_into bit-for-bit"
        );
        assert!(
            replayed
                .engine
                .state()
                .legacy_states
                .contains_key(&shielded_legacy_owner)
        );
        assert!(replayed.engine.state().is_era_compacted(0));
        assert_eq!(
            replayed
                .engine
                .state()
                .holder_proposal_snapshot(signalled_version),
            Some(snap)
        );
        assert_eq!(replayed.engine.state().pq_pool_sunset, Some(sunset));
    }

    #[test]
    fn ra1_c1_and_ra2_high_03_holder_snapshot_gates_on_snapshot_epoch_uses_sig4_domain_and_survives_rollover()
     {
        use xcr_consensus::{HOLDER_SNAPSHOT_EPOCHS, holder_snapshot_epoch};
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};
        use xcr_state::{
            PQ_POOL_ERA_CAPACITY, REVIVAL_GAP_TREE_DEPTH, compute_retired_era_nullifier_gap_root,
        };

        // Schedule a future `Activation::Signalled` proposal whose signaling window opens at
        // `start_epoch = HOLDER_SNAPSHOT_EPOCHS + 500`, so `holder_snapshot_epoch(start_epoch) == 500`.
        let start_epoch = EpochId(HOLDER_SNAPSHOT_EPOCHS + 500);
        let expected_snap_epoch = holder_snapshot_epoch(start_epoch);
        assert_eq!(expected_snap_epoch, EpochId(500));

        // Keep Era 0 inside its active uncompacted grace window across Epochs 499..=500 (like
        // Mainnet's 525,600-epoch grace period; `RA3-M1` intentionally clears Era 0's rollover
        // clean frontier once Era 0 compacts after its grace window expires).
        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.retired_era_nullifier_grace_epochs = 1_000;
            })
            .unwrap()
            .with_local_test_signalled_activation(2, start_epoch, 200, 50, |_| {})
            .unwrap();
        let signalled_version = rules.entries().last().unwrap().rules.version;

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();

        // Seed shielded pool AT THE EXACT `2^32` rollover boundary (`total_notes == PQ_POOL_ERA_CAPACITY`
        // after depositing 1 note from `PQ_POOL_ERA_CAPACITY - 1` -> Era 1 has 0 notes yet!),
        // PLUS a canonical raw RPO nullifier so `unspent_root` distinguishes `SpentKeyGaps`
        // (`0x5349_4734`) from `compute_retired_era_nullifier_gap_root`!
        let depositor = Keypair::from_seed(SignatureScheme::Ed25519, [0xa4; 32]);
        let pool_deposit_bits: u128 = 2_500_000;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: depositor.address(),
                    public_key: depositor.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(10_000_000),
                        DEFAULT_ACCOUNT_DAILY_LIMIT,
                    ),
                },
                false,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::SetPqPoolMeta {
                    total_notes: PQ_POOL_ERA_CAPACITY - 1,
                    active_era: 0,
                    note_acc: Hash32([0x31; 32]),
                    backup_root_384: [0x32; 48],
                    retired_era_note_roots: Vec::new(),
                    retired_era_nullifier_roots: Vec::new(),
                    revival_nullifiers: Vec::new(),
                },
                false,
            )
            .unwrap();
        // Populate a canonical 1,032-byte Era 0 clean frontier at exact `len = 2^32 - 1`
        // (`8-byte len` + `32 * 32-byte` canonical Goldilocks sibling slots) so inserting the
        // `2^32`-th note completes Era 0 and exercises W1P2's exact rollover preservation!
        let mut pre_rollover_cf = alloc::vec![0u8; xcr_state::PQ_POOL_FRONTIER_ENCODED_LEN];
        pre_rollover_cf[0..8].copy_from_slice(&(PQ_POOL_ERA_CAPACITY - 1).to_le_bytes());
        for d in 0..32usize {
            let off = 8 + d * 32;
            pre_rollover_cf[off..off + 8].copy_from_slice(&((d as u64) + 1).to_le_bytes());
            pre_rollover_cf[off + 8..off + 16].copy_from_slice(&((d as u64) * 3 + 7).to_le_bytes());
            pre_rollover_cf[off + 16..off + 24].copy_from_slice(&11u64.to_le_bytes());
            pre_rollover_cf[off + 24..off + 32].copy_from_slice(&19u64.to_le_bytes());
        }
        engine.state_mut().pq_pool_clean_frontier = pre_rollover_cf;
        engine.state_mut().recompute_state_tree();

        let mut valid_note = vec![0u8; 64];
        valid_note[0] = 0x15;
        valid_note[8] = 0x19;
        valid_note[16] = 0x1d;
        valid_note[24] = 0x21;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertPqPool {
                    tx_id: Hash32([0xc9; 32]),
                    nullifiers: Vec::new(),
                    notes: vec![valid_note],
                    roots: vec![Hash32([0x44; 32])],
                    frontier: Vec::new(),
                    new_pool_balance: Amount::from_bits(pool_deposit_bits),
                    account_updates: vec![(
                        depositor.address(),
                        Amount::from_bits(10_000_000 - pool_deposit_bits),
                    )],
                    fee_burned: Amount::ZERO,
                },
                false,
            )
            .unwrap();
        // Verify W1P2 rollover preservation: exact `2^32` rollover (`active_era == 1`, 0 Era-1 notes)
        // STILL yields a valid non-zero `pq_pool_clean_frontier_root()`!
        assert_eq!(engine.state().pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
        assert_eq!(engine.state().pq_pool_active_era, 1);
        let rollover_root = engine
            .state()
            .pq_pool_clean_frontier_root()
            .expect("W1P2 rollover preservation: clean frontier root MUST NOT be None at exact 2^32 rollover");
        assert_ne!(rollover_root, [0u8; 32]);

        let mut raw_nf = [0u8; 32];
        raw_nf[0] = 0x2a;
        raw_nf[8] = 0x3b;
        let keyed_nf = pq_nullifier_key(&raw_nf);
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::RecordPqPoolEraNullifiers {
                    era: 1,
                    keyed_nullifiers: vec![keyed_nf],
                    raw_nullifiers: vec![Hash32(raw_nf)],
                },
                false,
            )
            .unwrap();

        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0xa5; 32]);
        let reserves = SealReserves::default();

        // (a) Sealing at `EpochId(499)` (1 epoch BEFORE `holder_snapshot_epoch(start_epoch) == 500`):
        //     MUST NOT capture `HolderProposalSnapshot` prematurely!
        let early_epoch = EpochId(499);
        let early_seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            early_epoch,
            &Hash32([0xa6; 32]),
        );
        let early_sh = mine_single_cpu_share(&rules, early_epoch, &early_seed, &miner);
        let early_shares = vec![(early_sh, miner.public_key(), miner.public_key())];
        let early_verified =
            verify_seal_shares(&rules, early_epoch, &early_seed, &[], &early_shares).unwrap();
        let early_input = VerifiedSealApplyInput {
            sealing_epoch: early_epoch,
            epoch_seed: &early_seed,
            seal_time_unix: 1_800_030_000,
            settled_fees: Amount::ZERO,
            sealed_shares: &early_shares,
            verified: &early_verified,
            reserves: &reserves,
            endurance_before: SecurityEndurancePool::default(),
            current_committee: None,
            relay_context: None,
            proof: &SealProof::Genesis(Vec::new()),
            clock_before: ConsensusClock::new(0),
            epoch_interval_ms: 60_000,
            seal_pool_anchor: None,
            extra_wal_records: &[],
            lane_counts: ConsensusLaneCounts::default(),
            excluded_validators: None,
        };
        EpochSealCommitPlan::from_apply_input(&early_input)
            .commit_into(&mut engine, &mut sink, &mut rules)
            .expect("early seal commits");
        assert!(
            engine
                .state()
                .holder_proposal_snapshot(signalled_version)
                .is_none(),
            "RA2-HIGH-03: MUST NOT capture HolderProposalSnapshot before holder_snapshot_epoch(start_epoch)"
        );

        // (b) Sealing at exact `EpochId(500) == holder_snapshot_epoch(start_epoch)`:
        //     MUST capture `HolderProposalSnapshot` across the exact `2^32` rollover frontier with
        //     `unspent_root == compute_holder_signal_unspent_gap_root(...)` (`0x5349_4734` domain)!
        let snap_seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            expected_snap_epoch,
            &Hash32([0xa7; 32]),
        );
        let snap_sh = mine_single_cpu_share(&rules, expected_snap_epoch, &snap_seed, &miner);
        let snap_shares = vec![(snap_sh, miner.public_key(), miner.public_key())];
        let snap_verified = verify_seal_shares(
            &rules,
            expected_snap_epoch,
            &snap_seed,
            &early_shares,
            &snap_shares,
        )
        .unwrap();
        let snap_input = VerifiedSealApplyInput {
            sealing_epoch: expected_snap_epoch,
            epoch_seed: &snap_seed,
            seal_time_unix: 1_800_030_060,
            settled_fees: Amount::ZERO,
            sealed_shares: &snap_shares,
            verified: &snap_verified,
            reserves: &reserves,
            endurance_before: SecurityEndurancePool::default(),
            current_committee: None,
            relay_context: None,
            proof: &SealProof::Genesis(Vec::new()),
            clock_before: ConsensusClock::new(1_800_030_000),
            epoch_interval_ms: 60_000,
            seal_pool_anchor: None,
            extra_wal_records: &[],
            lane_counts: ConsensusLaneCounts::default(),
            excluded_validators: None,
        };
        EpochSealCommitPlan::from_apply_input(&snap_input)
            .commit_into(&mut engine, &mut sink, &mut rules)
            .expect("snapshot-epoch seal commits");

        let expected_sig4_root =
            compute_holder_signal_unspent_gap_root(engine.state().pq_pool_raw_nullifiers.iter());
        let wrong_revival_root = compute_retired_era_nullifier_gap_root(
            REVIVAL_GAP_TREE_DEPTH,
            engine.state().pq_pool_raw_nullifiers.iter(),
        );
        assert_ne!(
            expected_sig4_root, wrong_revival_root,
            "SpentKeyGaps (0x5349_4734) root must differ from revival gap root"
        );

        let snap = engine
            .state()
            .holder_proposal_snapshot(signalled_version)
            .expect("RA2-HIGH-03: snapshot MUST be captured at exact holder_snapshot_epoch(start_epoch)");
        assert_eq!(snap.snapshot_epoch, expected_snap_epoch);
        assert_eq!(snap.snapshot_root, rollover_root);
        assert_eq!(snap.unspent_root, expected_sig4_root);
        assert_eq!(snap.pool_value_at_snapshot, pool_deposit_bits);
    }

    #[test]
    fn ra3_m1_compact_retired_era_at_rollover_clears_frontier_and_refuses_holder_snapshot() {
        use xcr_consensus::{HOLDER_SNAPSHOT_EPOCHS, holder_snapshot_epoch};
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};
        use xcr_state::PQ_POOL_ERA_CAPACITY;

        // Schedule a signalled proposal whose snapshot opens at `EpochId(600)` while Era 0's
        // grace period is `10` epochs so Step 4d (`CompactRetiredEra { era: 0 }`) fires in the
        // SAME epoch commit immediately before Step 4e (`SetHolderProposalSnapshot`).
        let start_epoch = EpochId(HOLDER_SNAPSHOT_EPOCHS + 600);
        let sealing_epoch = holder_snapshot_epoch(start_epoch);
        assert_eq!(sealing_epoch, EpochId(600));

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.retired_era_nullifier_grace_epochs = 10;
            })
            .unwrap()
            .with_local_test_signalled_activation(3, start_epoch, 200, 50, |_| {})
            .unwrap();
        let signalled_version = rules.entries().last().unwrap().rules.version;

        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();

        let depositor = Keypair::from_seed(SignatureScheme::Ed25519, [0xb4; 32]);
        let pool_deposit_bits: u128 = 3_000_000;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: depositor.address(),
                    public_key: depositor.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(10_000_000),
                        DEFAULT_ACCOUNT_DAILY_LIMIT,
                    ),
                },
                false,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::SetPqPoolMeta {
                    total_notes: PQ_POOL_ERA_CAPACITY - 1,
                    active_era: 0,
                    note_acc: Hash32([0x41; 32]),
                    backup_root_384: [0x42; 48],
                    retired_era_note_roots: Vec::new(),
                    retired_era_nullifier_roots: Vec::new(),
                    revival_nullifiers: Vec::new(),
                },
                false,
            )
            .unwrap();
        let mut pre_rollover_cf = alloc::vec![0u8; xcr_state::PQ_POOL_FRONTIER_ENCODED_LEN];
        pre_rollover_cf[0..8].copy_from_slice(&(PQ_POOL_ERA_CAPACITY - 1).to_le_bytes());
        for d in 0..32usize {
            let off = 8 + d * 32;
            pre_rollover_cf[off..off + 8].copy_from_slice(&((d as u64) + 2).to_le_bytes());
            pre_rollover_cf[off + 8..off + 16].copy_from_slice(&((d as u64) * 5 + 3).to_le_bytes());
            pre_rollover_cf[off + 16..off + 24].copy_from_slice(&17u64.to_le_bytes());
            pre_rollover_cf[off + 24..off + 32].copy_from_slice(&23u64.to_le_bytes());
        }
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::SetPqPoolCleanFrontier {
                    frontier: pre_rollover_cf,
                },
                false,
            )
            .unwrap();

        // Deposit exact `2^32`-th note completing Era 0 (0 notes in Era 1 yet) + record a spent
        // Era 0 raw RPO nullifier and non-zero `retired_era_note_roots[0]`.
        let era0_frozen_root = Hash32([0x55; 32]);
        let mut valid_note = vec![0u8; 64];
        valid_note[0] = 0x21;
        valid_note[8] = 0x25;
        valid_note[16] = 0x29;
        valid_note[24] = 0x2d;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertPqPool {
                    tx_id: Hash32([0xd1; 32]),
                    nullifiers: Vec::new(),
                    notes: vec![valid_note],
                    roots: vec![era0_frozen_root],
                    frontier: Vec::new(),
                    new_pool_balance: Amount::from_bits(pool_deposit_bits),
                    account_updates: vec![(
                        depositor.address(),
                        Amount::from_bits(10_000_000 - pool_deposit_bits),
                    )],
                    fee_burned: Amount::ZERO,
                },
                false,
            )
            .unwrap();
        let mut raw_nf = [0u8; 32];
        raw_nf[0] = 0x37;
        raw_nf[8] = 0x48;
        let keyed_nf = pq_nullifier_key(&raw_nf);
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::RecordPqPoolEraNullifiers {
                    era: 0,
                    keyed_nullifiers: vec![keyed_nf],
                    raw_nullifiers: vec![Hash32(raw_nf)],
                },
                false,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::SetPqPoolMeta {
                    total_notes: engine.state().pq_pool_total_notes,
                    active_era: engine.state().pq_pool_active_era,
                    note_acc: engine.state().pq_pool_note_acc,
                    backup_root_384: engine.state().pq_pool_backup_root_384,
                    retired_era_note_roots: vec![(0, era0_frozen_root)],
                    retired_era_nullifier_roots: Vec::new(),
                    revival_nullifiers: Vec::new(),
                },
                false,
            )
            .unwrap();
        let saved_era0_clean_frontier = engine.state().pq_pool_clean_frontier.clone();
        assert_eq!(engine.state().pq_pool_clean_frontier_era(), Some(0));
        assert!(engine.state().pq_pool_clean_frontier_root().is_some());

        // Commit Epoch 600: Step 4d compacts Era 0 (evicting `raw_nf` AND clearing
        // `pq_pool_clean_frontier`), so Step 4e MUST NOT capture `HolderProposalSnapshot`!
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0xb5; 32]);
        let seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            sealing_epoch,
            &Hash32([0xb6; 32]),
        );
        let sh = mine_single_cpu_share(&rules, sealing_epoch, &seed, &miner);
        let shares = vec![(sh, miner.public_key(), miner.public_key())];
        let verified = verify_seal_shares(&rules, sealing_epoch, &seed, &[], &shares).unwrap();
        let reserves = SealReserves::default();
        let input = VerifiedSealApplyInput {
            sealing_epoch,
            epoch_seed: &seed,
            seal_time_unix: 1_800_036_000,
            settled_fees: Amount::ZERO,
            sealed_shares: &shares,
            verified: &verified,
            reserves: &reserves,
            endurance_before: SecurityEndurancePool::default(),
            current_committee: None,
            relay_context: None,
            proof: &SealProof::Genesis(Vec::new()),
            clock_before: ConsensusClock::new(0),
            epoch_interval_ms: 60_000,
            seal_pool_anchor: None,
            extra_wal_records: &[],
            lane_counts: ConsensusLaneCounts::default(),
            excluded_validators: None,
        };
        EpochSealCommitPlan::from_apply_input(&input)
            .commit_into(&mut engine, &mut sink, &mut rules)
            .expect("Epoch 600 seal commits");

        assert!(engine.state().is_era_compacted(0));
        assert!(engine.state().pq_pool_clean_frontier.is_empty());
        assert_eq!(engine.state().pq_pool_clean_frontier_root(), None);
        assert!(
            engine
                .state()
                .holder_proposal_snapshot(signalled_version)
                .is_none(),
            "RA3-M1: MUST NOT capture HolderProposalSnapshot for compacted Era 0 after its nullifiers were evicted"
        );

        // Verify WAL replay matches live 256-bit and 384-bit state commitments bit-for-bit!
        let replayed = WalEngine::from_replayed_wal_bytes(&sink.bytes, None)
            .expect("WAL replay after CompactRetiredEra succeeds");
        assert_eq!(
            replayed.engine.state().state_merkle_root(),
            engine.state().state_merkle_root()
        );
        assert_eq!(
            replayed.engine.state().state_commitment_true_384(),
            engine.state().state_commitment_true_384()
        );
        assert!(replayed.engine.state().pq_pool_clean_frontier.is_empty());

        // Defense-in-depth check: even if Era 0's completed clean frontier were artificially
        // present alongside `is_era_compacted(0) == true`, Step 4e STILL refuses snapshot capture!
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::SetPqPoolCleanFrontier {
                    frontier: saved_era0_clean_frontier,
                },
                false,
            )
            .unwrap();
        assert_eq!(engine.state().pq_pool_clean_frontier_era(), Some(0));
        assert!(engine.state().is_era_compacted(0));

        let ep601 = EpochId(601);
        let seed601 = derive_epoch_seed(NetworkProfile::LocalDevnet, ep601, &Hash32([0xb7; 32]));
        let sh601 = mine_single_cpu_share(&rules, ep601, &seed601, &miner);
        let shares601 = vec![(sh601, miner.public_key(), miner.public_key())];
        let verified601 = verify_seal_shares(&rules, ep601, &seed601, &shares, &shares601).unwrap();
        let input601 = VerifiedSealApplyInput {
            sealing_epoch: ep601,
            epoch_seed: &seed601,
            seal_time_unix: 1_800_036_060,
            settled_fees: Amount::ZERO,
            sealed_shares: &shares601,
            verified: &verified601,
            reserves: &reserves,
            endurance_before: SecurityEndurancePool::default(),
            current_committee: None,
            relay_context: None,
            proof: &SealProof::Genesis(Vec::new()),
            clock_before: ConsensusClock::new(1_800_036_000),
            epoch_interval_ms: 60_000,
            seal_pool_anchor: None,
            extra_wal_records: &[],
            lane_counts: ConsensusLaneCounts::default(),
            excluded_validators: None,
        };
        EpochSealCommitPlan::from_apply_input(&input601)
            .commit_into(&mut engine, &mut sink, &mut rules)
            .expect("Epoch 601 seal commits");
        assert!(
            engine
                .state()
                .holder_proposal_snapshot(signalled_version)
                .is_none(),
            "RA3-M1 defense-in-depth: Step 4e MUST refuse HolderProposalSnapshot whenever pq_pool_clean_frontier_era() is compacted"
        );
    }

    /// `DA-P3-1` / `TG-1`: Verifies BOTH Mode 1A (`current_committee` `EdgeRelay`-only share
    /// without a simultaneous `CpuVm` share) AND Mode 1B (parent-closed `CpuVm` referencing an
    /// `EdgeRelay` share in `parents`, both self-authored and `reward`-paid), plus negative tests
    /// rejecting unauthenticated non-committee `EdgeRelay` shares even when accompanied by an
    /// invalid `CpuVm` share.
    #[test]
    fn da_p3_1_tg1_edge_relay_committee_auth_parent_ordering_and_invalid_cpu_rejection() {
        use crate::seal::{
            verify_seal_shares_with_eligible_relays,
            verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays,
        };

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.reward_bound_shares = true;
            })
            .expect("test schedule");
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(1);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32([0x7a; 32]));
        let r1 = rules.rules_at(epoch);

        let miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let committee_relay =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x12; 32]);
        let mut peer_rx =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x13; 32]);
        let rogue_relay =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x14; 32]);
        let pay_to_relay =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x15; 32]);

        let committee = QuorumCommittee::new(
            epoch,
            vec![
                QuorumMember {
                    address: miner.address(),
                    public_key: miner.public_key(),
                    weight: 100,
                    wan_rtt_ms: 0,
                },
                QuorumMember {
                    address: committee_relay.address(),
                    public_key: committee_relay.public_key(),
                    weight: 100,
                    wan_rtt_ms: 0,
                },
            ],
        );
        let eligible_set: BTreeSet<Address> =
            committee.members().iter().map(|m| m.address).collect();

        let pow_bits = new_share_dag(&rules, epoch, seed).effective_edge_relay_pow_bits();

        // --- Mode 1A: `committee_relay` submits an `EdgeRelay`-only share (NO CpuVm share!) ---
        let pkt = relay_packet_digest(1, &Hash32([0x31; 32]));
        let rcpt = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            committee_relay.address(),
            RelayTrafficKind::FastPayment,
            pkt,
            &mut peer_rx,
        )
        .unwrap();
        let rcpts = vec![rcpt];
        let rcpt_root = compute_receipt_root(epoch, committee_relay.address(), &rcpts);
        let committee_relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            committee_relay.address(),
            Vec::new(),
            1,
            rcpt_root,
            pow_bits,
        )
        .expect("committee relay share");
        let miner_cpu_share = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner.address(),
            Some(miner.address()),
            Vec::new(),
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let mode_1a_shares = vec![
            (
                miner_cpu_share.clone(),
                miner.public_key(),
                miner.public_key(),
            ),
            (
                committee_relay_share.clone(),
                committee_relay.public_key(),
                committee_relay.public_key(),
            ),
        ];

        // Without committee / eligible_edge_relays -> MUST fail (UnauthenticatedEdgeRelay).
        assert!(verify_seal_shares(&rules, epoch, &seed, &[], &mode_1a_shares).is_err());

        // With `eligible_set` -> verify_seal_shares_with_eligible_relays succeeds cleanly!
        let verified_1a = verify_seal_shares_with_eligible_relays(
            &rules,
            epoch,
            &seed,
            &[],
            &mode_1a_shares,
            Some(&eligible_set),
        )
        .expect("Mode 1A: current_committee EdgeRelay-only share must verify");
        assert_eq!(
            verified_1a.dag.edge_relay_commitments(),
            vec![(committee_relay.address(), 1, rcpt_root)]
        );
        assert_eq!(verified_1a.author_weight(&committee_relay.address()), 0);

        // And through `judge_proposed_seal_step`:
        let mut dag_1a = new_share_dag(&rules, epoch, seed)
            .with_eligible_edge_relays(eligible_set.iter().copied());
        dag_1a.submit_share(miner_cpu_share.clone()).unwrap();
        dag_1a.submit_share(committee_relay_share).unwrap();
        let mut share_meta_1a = BTreeMap::new();
        share_meta_1a.insert(miner.address(), (miner.public_key(), miner.public_key()));
        share_meta_1a.insert(
            committee_relay.address(),
            (committee_relay.public_key(), committee_relay.public_key()),
        );
        let settled_work_1a = vec![(miner.address(), dag_1a.worker_weight(&miner.address()))];
        let mut relay_bundles_1a = BTreeMap::new();
        relay_bundles_1a.insert((committee_relay.address(), rcpt_root), rcpts);
        let reserves_1a = SealReserves {
            relay: Some(build_seal_relay_ref(
                epoch,
                &verified_1a.dag.edge_relay_commitments(),
                250,
            )),
            ..SealReserves::default()
        };
        let empty_waves = BTreeMap::new();
        let empty_locks = BTreeSet::new();
        let view_1a = ValidatorView {
            now_unix: 1_800_000_060,
            last_seal_time_unix: 1_800_000_000,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: Some(1_800_000_060),
            settled_work: &settled_work_1a,
            dag: &dag_1a,
            share_meta: &share_meta_1a,
            unsettled_fee_bits: 0,
        };
        let rejected_without_committee = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::ZERO,
            sealed_shares: &mode_1a_shares,
            ops: &[],
            reserves: &reserves_1a,
            first_proposal: true,
            view: &view_1a,
            certified_waves: &empty_waves,
            runnable_certified_ops: None,
            relay_bundles_by_root: &relay_bundles_1a,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(rejected_without_committee.verdict, Verdict::Invalid);

        let accepted_with_committee = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::ZERO,
            sealed_shares: &mode_1a_shares,
            ops: &[],
            reserves: &reserves_1a,
            first_proposal: true,
            view: &view_1a,
            certified_waves: &empty_waves,
            runnable_certified_ops: None,
            relay_bundles_by_root: &relay_bundles_1a,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: Some(&committee),
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(accepted_with_committee.verdict, Verdict::Valid);

        // --- Mode 1B: Parent-closed `CpuVm` referencing `EdgeRelay` in `parents` ---
        // (Tests BOTH self-authored relay AND `sh.reward` pay-to relay wallet!)
        let pkt_b = relay_packet_digest(2, &Hash32([0x32; 32]));
        let rcpt_b = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            pay_to_relay.address(),
            RelayTrafficKind::FastPayment,
            pkt_b,
            &mut peer_rx,
        )
        .unwrap();
        let rcpts_b = vec![rcpt_b];
        let rcpt_root_b = compute_receipt_root(epoch, pay_to_relay.address(), &rcpts_b);
        let pay_to_relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            pay_to_relay.address(),
            Vec::new(),
            1,
            rcpt_root_b,
            pow_bits,
        )
        .expect("pay-to relay share");
        // `miner` mines a `CpuVm` share whose parent IS `pay_to_relay_share.id` and whose reward
        // pays `pay_to_relay.address()` (NOT in `current_committee`!).
        let cpu_after_relay = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner.address(),
            Some(pay_to_relay.address()),
            vec![pay_to_relay_share.id],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let mode_1b_shares = vec![
            (
                cpu_after_relay.clone(),
                miner.public_key(),
                pay_to_relay.public_key(),
            ),
            (
                pay_to_relay_share.clone(),
                pay_to_relay.public_key(),
                pay_to_relay.public_key(),
            ),
        ];
        // Even with NO `eligible_edge_relays` (`None`), Mode 1B verifies cleanly because
        // `cpu_after_relay` cryptographically verifies and authorizes its `sh.reward` pay-to!
        let verified_1b = verify_seal_shares(&rules, epoch, &seed, &[], &mode_1b_shares)
            .expect("Mode 1B: parent-closed CpuVm referencing EdgeRelay parent must verify");
        assert_eq!(
            verified_1b.dag.edge_relay_commitments(),
            vec![(pay_to_relay.address(), 1, rcpt_root_b)]
        );
        let mut dag_1b =
            new_share_dag(&rules, epoch, seed).with_eligible_edge_relays([pay_to_relay.address()]);
        dag_1b.submit_share(pay_to_relay_share).unwrap();
        dag_1b.submit_share(cpu_after_relay).unwrap();
        let mut share_meta_1b = BTreeMap::new();
        share_meta_1b.insert(
            miner.address(),
            (miner.public_key(), pay_to_relay.public_key()),
        );
        share_meta_1b.insert(
            pay_to_relay.address(),
            (pay_to_relay.public_key(), pay_to_relay.public_key()),
        );
        let settled_work_1b = vec![(miner.address(), dag_1b.worker_weight(&miner.address()))];
        let mut relay_bundles_1b = BTreeMap::new();
        relay_bundles_1b.insert((pay_to_relay.address(), rcpt_root_b), rcpts_b);
        let reserves_1b = SealReserves {
            relay: Some(build_seal_relay_ref(
                epoch,
                &verified_1b.dag.edge_relay_commitments(),
                250,
            )),
            ..SealReserves::default()
        };
        let view_1b = ValidatorView {
            now_unix: 1_800_000_060,
            last_seal_time_unix: 1_800_000_000,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: Some(1_800_000_060),
            settled_work: &settled_work_1b,
            dag: &dag_1b,
            share_meta: &share_meta_1b,
            unsettled_fee_bits: 0,
        };
        let outcome_1b = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::ZERO,
            sealed_shares: &mode_1b_shares,
            ops: &[],
            reserves: &reserves_1b,
            first_proposal: true,
            view: &view_1b,
            certified_waves: &empty_waves,
            runnable_certified_ops: None,
            relay_bundles_by_root: &relay_bundles_1b,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: None,
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(outcome_1b.verdict, Verdict::Valid);

        // --- Negative test: Unauthenticated non-committee EdgeRelay paired with INVALID CpuVm ---
        let rogue_relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            rogue_relay.address(),
            Vec::new(),
            1,
            Hash32([0x9a; 32]),
            pow_bits,
        )
        .expect("rogue relay share");
        let mut forged_cpu = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            rogue_relay.address(),
            Some(rogue_relay.address()),
            vec![rogue_relay_share.id],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        // Corrupt the PoNC VM nonce so `forged_cpu` fails cryptographic verification while still
        // referencing `rogue_relay_share.id` as its parent!
        if let xcr_ponc::WorkProof::CpuVm { ref mut nonce, .. } = forged_cpu.work {
            *nonce = nonce.wrapping_add(1);
        }
        let forged_shares = vec![
            (miner_cpu_share, miner.public_key(), miner.public_key()),
            (
                rogue_relay_share,
                rogue_relay.public_key(),
                rogue_relay.public_key(),
            ),
            (
                forged_cpu,
                rogue_relay.public_key(),
                rogue_relay.public_key(),
            ),
        ];
        assert!(
            verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays(
                &rules,
                epoch,
                &seed,
                None,
                None,
                None,
                &[],
                &forged_shares,
                0,
                &[],
                Some(&eligible_set),
            )
            .is_err(),
            "TG-1 negative: invalid CpuVm share must NEVER grant EdgeRelay eligibility"
        );
        let rejected_forged = judge_proposed_seal_step(&ProposedSealJudgeInput {
            rules: &rules,
            sealing_epoch: epoch,
            epoch_seed: &seed,
            prev_difficulty_q8: None,
            last_seal_shares: &[],
            max_silent_intervals: 0,
            time_unix: 1_800_000_060,
            settled_fees: Amount::ZERO,
            sealed_shares: &forged_shares,
            ops: &[],
            reserves: &reserves_1a,
            first_proposal: true,
            view: &view_1a,
            certified_waves: &empty_waves,
            runnable_certified_ops: None,
            relay_bundles_by_root: &relay_bundles_1a,
            locked_payment_accounts: &empty_locks,
            locked_payment_stealth: &empty_locks,
            zk_batch_proofs: &[],
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            excluded_validators: None,
            current_committee: Some(&committee),
            eligible_edge_relays: None,
            voted_wave_ids: None,
            local_observed_confirm_ms: None,
        });
        assert_eq!(rejected_forged.verdict, Verdict::Invalid);
    }

    /// `DA-P3-3` / `TG-3`: Live `apply_verified_seal_step` across `DAILY_ARCHIVAL_INTERVAL`
    /// (`sealing_epoch = EpochId(1439)` -> `next_epoch = EpochId(1440)`) with more than
    /// `MAX_RECENT_FAST_TX_IDS` finalized fast-path txs MUST match WAL replay bit-for-bit on BOTH
    /// `state_merkle_root()` AND `digest_seal_snapshot_for_width`!
    #[test]
    fn da_p3_tg3_wal_replay_matches_live_digest_seal_snapshot_across_daily_archival() {
        use crate::seal_apply_plan::DAILY_ARCHIVAL_INTERVAL;
        use crate::snapshot_commitment::digest_seal_snapshot_for_width;
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT, DigestWidth};
        use xcr_state::archival::MAX_RECENT_FAST_TX_IDS;
        use xcr_wire_protocol::p2p::SyncItem;

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new();

        // Seed a funded sender account and `MAX_RECENT_FAST_TX_IDS + 20` WAL-logged fast-path
        // finalized transactions across earlier epochs so daily archival prunes superseded tx IDs.
        let sender = Keypair::from_seed(SignatureScheme::Ed25519, [0x9c; 32]);
        let initial_bal = 1_000_000_000u128;
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::UpsertAccount {
                    address: sender.address(),
                    public_key: sender.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(initial_bal),
                        DEFAULT_ACCOUNT_DAILY_LIMIT,
                    ),
                },
                false,
            )
            .expect("seed sender account");

        let total_fast = MAX_RECENT_FAST_TX_IDS + 20;
        let mut fast_records = Vec::with_capacity(total_fast);
        for i in 0..total_fast {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&(i as u64).to_le_bytes());
            b[8] = 0x55;
            let mut stealth = [0u8; 32];
            stealth[..8].copy_from_slice(&(i as u64).to_le_bytes());
            stealth[8] = 0x66;
            let spent = (i as u128) + 1;
            fast_records.push(WalRecord::RecordFastFinality {
                tx_id: Hash32(b),
                sender: sender.address(),
                new_nonce: (i as u64) + 1,
                new_balance: Amount::from_bits(initial_bal - spent),
                new_daily_spent: Amount::from_bits(spent),
                day_index: 1,
                recipient_stealth: Address::from_bytes(stealth),
                stealth_amount: Amount::from_bits(1),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
                epoch: EpochId((i as u64) / 2),
            });
        }
        engine
            .validate_and_append_batch(&mut sink, fast_records, false)
            .expect("seed fast finality WAL records");
        assert_eq!(engine.state().finalized_txs.len(), total_fast);

        let sealing_epoch = EpochId(DAILY_ARCHIVAL_INTERVAL - 1);
        let seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            sealing_epoch,
            &Hash32([0x9d; 32]),
        );
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x9e; 32]);
        let share = mine_single_cpu_share(&rules, sealing_epoch, &seed, &miner);
        let sealed_shares = vec![(share, miner.public_key(), miner.public_key())];
        let verified =
            verify_seal_shares(&rules, sealing_epoch, &seed, &[], &sealed_shares).unwrap();
        let reserves = SealReserves::default();

        let out = apply_verified_seal_step(
            &mut engine,
            &mut sink,
            &mut rules,
            &VerifiedSealApplyInput {
                sealing_epoch,
                epoch_seed: &seed,
                seal_time_unix: 1_900_000_000,
                settled_fees: Amount::from_bits(100),
                sealed_shares: &sealed_shares,
                verified: &verified,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            },
        )
        .expect("daily archival seal step must commit");

        let replayed = WalEngine::from_replayed_wal_bytes(&sink.bytes, None)
            .expect("WAL replay across daily archival must succeed");

        assert_eq!(
            replayed.engine.state().state_merkle_root(),
            engine.state().state_merkle_root(),
            "TG-3: replayed state_merkle_root must match live state_merkle_root"
        );
        assert_eq!(out.new_state_root, engine.state().state_merkle_root());

        let body = SyncItem::FinalizedTx(Hash32([0xaa; 32]));
        let live_digest = digest_seal_snapshot_for_width(
            DigestWidth::Bits256,
            EpochId(DAILY_ARCHIVAL_INTERVAL),
            out.outcome.next_epoch_seed,
            &out.outcome.endurance_after,
            0,
            1_900_000_000,
            engine.state(),
            &body,
            &[],
        );
        let replayed_digest = digest_seal_snapshot_for_width(
            DigestWidth::Bits256,
            EpochId(DAILY_ARCHIVAL_INTERVAL),
            out.outcome.next_epoch_seed,
            &out.outcome.endurance_after,
            0,
            1_900_000_000,
            replayed.engine.state(),
            &body,
            &[],
        );
        assert_eq!(
            replayed.engine.state().finalized_txs.len(),
            engine.state().finalized_txs.len(),
            "DA-P3-3 / TG-3: replayed finalized_txs must match live pruned count"
        );
        assert_eq!(
            replayed_digest, live_digest,
            "DA-P3-3 / TG-3: replayed digest_seal_snapshot_for_width must match live bit-for-bit"
        );
    }

    /// `TG-4`: Year-3027 `EpochId(525_600_000)` & `EpochId(u64::MAX / 2)` full seal pipeline
    /// (`verify_seal_shares -> seal_outcome -> build_seal_wal_records -> commit_into`) plus
    /// extreme difficulty `q8` (`0`, `108 * 256`, `u32::MAX`) overflow/panic immunity.
    #[test]
    fn da_p3_tg4_millennium_and_half_max_epoch_pipeline_and_extreme_difficulty_q8() {
        use crate::epoch::{
            derive_decayed_difficulty_bounded_q8, derive_epoch_difficulty_bounded_q8,
        };
        use crate::seal::seal_outcome_with_relay_context;
        use crate::seal_apply_plan::build_seal_wal_records;
        use xcr_ponc::{
            DIFFICULTY_Q8_ONE_BIT, TAIL_EPOCH_EMISSION_BITS,
            canonical_cpu_share_weight_at_q8_with_baseline, effective_edge_relay_pow_bits,
            effective_zk_min_zero_bits,
        };

        // 1. Full seal pipeline at Year-3027 (`525_600_000`) and `u64::MAX / 2`:
        for target_epoch in [EpochId(525_600_000), EpochId(u64::MAX / 2)] {
            let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
            let seed = derive_epoch_seed(
                NetworkProfile::LocalDevnet,
                target_epoch,
                &Hash32([0x77; 32]),
            );
            let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x78; 32]);
            let share = mine_single_cpu_share(&rules, target_epoch, &seed, &miner);
            let sealed_shares = vec![(share, miner.public_key(), miner.public_key())];

            let verified = verify_seal_shares(&rules, target_epoch, &seed, &[], &sealed_shares)
                .expect("millennium / half-max epoch shares verify");

            let mut engine = WalEngine::new_empty();
            let mut sink = MemWalSink::new();
            let supply = supply_before_seal(&engine);
            let outcome = seal_outcome_with_relay_context(
                &rules,
                target_epoch,
                &seed,
                Amount::from_bits(500),
                supply,
                &verified,
                SecurityEndurancePool::default(),
                None,
                None,
                None,
            );
            assert_eq!(
                outcome.settlement.minted_emission.bits(),
                TAIL_EPOCH_EMISSION_BITS,
                "epoch {} must mint exact tail emission without overflow",
                target_epoch.0
            );
            assert!(!outcome.settlement.payouts.is_empty());

            let mut dry_rules = rules.clone();
            let wal_recs = build_seal_wal_records(
                &mut dry_rules,
                &engine,
                target_epoch,
                Amount::from_bits(500),
                &sealed_shares,
                &verified,
                &outcome,
            )
            .expect("build_seal_wal_records must succeed at extreme epoch");
            assert!(!wal_recs.is_empty());

            let reserves = SealReserves::default();
            let apply_input = VerifiedSealApplyInput {
                sealing_epoch: target_epoch,
                epoch_seed: &seed,
                seal_time_unix: 33_356_000_000,
                settled_fees: Amount::from_bits(500),
                sealed_shares: &sealed_shares,
                verified: &verified,
                reserves: &reserves,
                endurance_before: SecurityEndurancePool::default(),
                current_committee: None,
                relay_context: None,
                proof: &SealProof::Genesis(Vec::new()),
                clock_before: ConsensusClock::new(0),
                epoch_interval_ms: 60_000,
                seal_pool_anchor: None,
                extra_wal_records: &[],
                lane_counts: ConsensusLaneCounts::zero(),
                excluded_validators: None,
            };
            let out = EpochSealCommitPlan::from_apply_input(&apply_input)
                .commit_into(&mut engine, &mut sink, &mut rules)
                .expect("commit_into must succeed at extreme epoch");
            assert_eq!(out.new_state_root, engine.state().state_merkle_root());
            assert_eq!(engine.state().latest_epoch, target_epoch);
            assert_eq!(out.new_clock.last_epoch, target_epoch);
        }

        // 2. Extreme difficulty `q8` (`0`, `108 * 256`, `u32::MAX`) across difficulty & weight math:
        let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let r_main = mainnet.rules_at(EpochId(525_600_000));
        for extreme_q8 in [0u32, 108 * DIFFICULTY_Q8_ONE_BIT, u32::MAX] {
            let bounded = derive_epoch_difficulty_bounded_q8(r_main, Some(extreme_q8), &[]);
            let decayed =
                derive_decayed_difficulty_bounded_q8(r_main, Some(extreme_q8), &[], 1_000);
            assert!(decayed <= bounded);
            let zk_bits = effective_zk_min_zero_bits(extreme_q8);
            let relay_bits = effective_edge_relay_pow_bits(extreme_q8);
            assert!(zk_bits <= xcr_ponc::MAX_ZK_ZERO_BITS);
            assert!(relay_bits <= xcr_ponc::EDGE_RELAY_POW_MAX_ZERO_BITS);
            // Weight evaluation must never panic or overflow at extreme q8.
            let _w_zero = canonical_cpu_share_weight_at_q8_with_baseline(
                &Hash32::ZERO,
                extreme_q8,
                extreme_q8,
            );
            let _w_ff = canonical_cpu_share_weight_at_q8_with_baseline(
                &Hash32([0xff; 32]),
                extreme_q8,
                extreme_q8,
            );
        }
    }
}
