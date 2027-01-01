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

//! Pure `#![no_std]` canonical node consensus helpers consolidated inside `xcr-protocol`
//! (`11 HIGH-08`):
//!
//! 1. **Vote-batch planning & quorum certificate assembly** (`plan_vote_batches`,
//!    `sign_vote_batches_with`, `committee_for_epoch`, `assemble_batch_vote_certificate`).
//! 2. **BFT DAG quorum parent selection & bounded per-member vote-bucket aggregator**
//!    ([`DagOrderVotePool`], `select_next_dag_round_parents`, closing `11 HIGH-01` Byzantine
//!    vote-bucket exhaustion by enforcing `<= 1` vote per `(wave, validator)`).
//! 3. **Genesis seal turn / convergence / judgment & monotonic-millisecond [`KnownWorkTracker`]**
//!    (`genesis_seal_rank`, `is_genesis_seal_turn`, `in_genesis_convergence_window`,
//!    `judge_genesis_seal_pure`).
//! 4. **Share gossip quotas & top-K admission floors** ([`EDGE_RELAY_GOSSIP_QUOTA_BPS`],
//!    `edge_relay_gossip_cap`, `zk_share_tx_claim_plausible`, `author_passes_top_k_gossip_floor`,
//!    `edge_relay_passes_top_k_gossip_floor`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Vote-batch Merkle assembly, BFT DAG vote-bucket anti-equivocation,
//!   genesis turn/convergence windows, known-work settlement rules, and gossip top-K admission
//!   floors govern validator agreement across the network; unilateral edits risk stalls or splits.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_consensus::{
    BatchVote, BftDagEngine, DagOrderCertificate, DagOrderVote, InclusionProof,
    MAX_COMMITTEE_MEMBERS, MAX_DAG_VERTEX_PARENTS, MAX_VOTE_BATCH, NetworkProfile,
    QuorumCertificate, QuorumCommittee, VerifiedVoteCache, VoteBatch, batch_vote_message,
};
use xcr_crypto::PublicKey;
use xcr_ponc::{ComputeShare, EpochShareDag, WorkProof};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_wire_protocol::p2p::MAX_EPOCH_SEAL_SHARES;

use crate::bft_dag_order::{MAX_DAG_WAVES_PER_EPOCH, verify_certified_wave};
use crate::seal::{
    SealToJudge, ValidatorView, Verdict, VerifiedSeal, genesis_turn_delay_secs, judge_seal,
};
use crate::seal_chain::{
    MAINNET_GENESIS_SEAL_ID, validate_genesis_open_window, validate_genesis_open_window_at,
};
use crate::seal_shares::AuthorShares;

// ============================================================================================== //
// 1. Vote-batch signing & quorum certificate assembly (`vote_batch_signer`)
// ============================================================================================== //

/// Number of recent historical committees kept for checking fast-path certificates that lag behind
/// an epoch rotation.
pub const COMMITTEE_HISTORY_EPOCHS: usize = 4;

/// Maximum unindexed validator hybrid key bundles cached for unknown validators (known committee
/// members are always retained).
pub const MAX_VALIDATOR_BUNDLES_CACHE: usize = 4_096;

/// Deduplicates `tx_ids` in first-seen order and partitions them into canonical [`VoteBatch`]es of
/// at most [`MAX_VOTE_BATCH`] leaves each.
#[must_use]
pub fn plan_vote_batches(tx_ids: &[Hash32]) -> Vec<VoteBatch> {
    let mut distinct: Vec<Hash32> = Vec::new();
    let mut seen: BTreeSet<Hash32> = BTreeSet::new();
    for &tx_id in tx_ids {
        if seen.insert(tx_id) {
            distinct.push(tx_id);
        }
    }
    let mut batches = Vec::new();
    for chunk in distinct.chunks(MAX_VOTE_BATCH) {
        if let Some(batch) = VoteBatch::new(chunk.to_vec()) {
            batches.push(batch);
        }
    }
    batches
}

/// Plans canonical [`VoteBatch`]es for `tx_ids`, computes each batch's canonical signing digest
/// (`batch_vote_message(chain, epoch, &batch.root)`), invokes `signer` once per batch, and
/// returns `tx_id -> (InclusionProof, signature)` for every deduplicated transaction.
pub fn sign_vote_batches_with(
    tx_ids: &[Hash32],
    chain: &ChainDomain,
    epoch: EpochId,
    mut signer: impl FnMut(&Hash32) -> Vec<u8>,
) -> BTreeMap<Hash32, (InclusionProof, Vec<u8>)> {
    let batches = plan_vote_batches(tx_ids);
    let mut signed_for = BTreeMap::new();
    for batch in batches {
        let msg = batch_vote_message(chain, epoch, &batch.root());
        let signature = signer(&msg);
        for (i, &tx_id) in batch.tx_ids().iter().enumerate() {
            if let Some(proof) = batch.proof(i) {
                signed_for.insert(tx_id, (proof, signature.clone()));
            }
        }
    }
    signed_for
}

/// Resolves the [`QuorumCommittee`] authoritative for `epoch` from `current` and an ordered
/// history slice (searching newest-first).
#[must_use]
pub fn committee_for_epoch<'a>(
    current: Option<&'a QuorumCommittee>,
    history: &'a [QuorumCommittee],
    epoch: EpochId,
) -> Option<&'a QuorumCommittee> {
    current
        .filter(|c| c.epoch == epoch)
        .or_else(|| history.iter().rev().find(|c| c.epoch == epoch))
}

/// Iterator-generic variant of [`committee_for_epoch`] accepting `VecDeque::iter().rev()` or any
/// iterator of `&QuorumCommittee`.
#[must_use]
pub fn committee_for_epoch_iter<'a>(
    current: Option<&'a QuorumCommittee>,
    history_newest_first: impl Iterator<Item = &'a QuorumCommittee>,
    epoch: EpochId,
) -> Option<&'a QuorumCommittee> {
    current
        .filter(|c| c.epoch == epoch)
        .or_else(|| history_newest_first.into_iter().find(|c| c.epoch == epoch))
}

/// Verifies a slice of candidate [`BatchVote`]s for `(epoch, tx_id)` against `committee`,
/// deduplicating by validator address, and assembles a canonical [`QuorumCertificate`] once
/// verified voting weight reaches `committee.quorum_threshold()`.
pub fn assemble_batch_vote_certificate(
    epoch: EpochId,
    tx_id: &Hash32,
    chain: &ChainDomain,
    committee: &QuorumCommittee,
    votes: &[BatchVote],
    mut cache: Option<&mut VerifiedVoteCache>,
) -> Option<QuorumCertificate> {
    if committee.epoch != epoch {
        return None;
    }
    let mut seen: BTreeSet<Address> = BTreeSet::new();
    let mut verified_votes: Vec<BatchVote> = Vec::new();
    let mut signed_weight: u128 = 0;
    for vote in votes {
        if !seen.insert(vote.validator) {
            continue;
        }
        let Some(weight) = vote.verify(chain, committee, tx_id, cache.as_deref_mut()) else {
            continue;
        };
        signed_weight = signed_weight.saturating_add(u128::from(weight));
        verified_votes.push(vote.clone());
        if signed_weight >= u128::from(committee.quorum_threshold()) {
            return Some(QuorumCertificate {
                epoch,
                votes: verified_votes,
            });
        }
    }
    None
}

// ============================================================================================== //
// 2. BFT DAG quorum parent selection & bounded vote-bucket aggregator (`11 HIGH-01` / `HIGH-08`)
// ============================================================================================== //

/// Maximum distinct `(anchor_id, batch_digest)` vote buckets possible in a single wave:
/// strictly bounded by distinct committee members (`MAX_COMMITTEE_MEMBERS`) because
/// [`DagOrderVotePool`] accepts at most ONE vote per `(wave, validator)` (`11 HIGH-01`).
/// A single Byzantine validator can NEVER open 64 buckets or evict an honest quorum bucket.
pub const MAX_DAG_ORDER_VOTE_BUCKETS_PER_WAVE: usize = MAX_COMMITTEE_MEMBERS;

/// Deterministic ingestion outcome returned by [`DagOrderVotePool::ingest_vote`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DagOrderVoteIngestOutcome {
    /// Authentic first vote from this committee member for `wave`; added to its bucket.
    Accepted,
    /// Exact duplicate of a vote already recorded for `(wave, validator)`.
    Duplicate,
    /// Same committee member cast a second, conflicting `(anchor_id, batch_digest)` vote in the
    /// same wave; refused without opening a new bucket (`11 HIGH-01`).
    Equivocation,
    /// Invalid epoch, out-of-bounds wave, non-member, or invalid signature.
    Rejected,
    /// Wave has already been certified; pending vote state is closed.
    WaveAlreadyCertified,
}

type DagVoteBucketKey = (u64, Hash32, Hash32);
type DagVoteBucket = BTreeMap<Address, (Vec<u8>, u64)>;

/// Pure `#![no_std]` per-epoch BFT DAG order-vote aggregator enforcing per-`(wave, validator)`
/// anti-equivocation so total buckets per wave are bounded by distinct committee members
/// (`<= MAX_DAG_ORDER_VOTE_BUCKETS_PER_WAVE`) and 1 Byzantine validator can NEVER evict an honest
/// wave's votes (`11 HIGH-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagOrderVotePool {
    epoch: EpochId,
    certified_waves: BTreeSet<u64>,
    voter_slot: BTreeMap<(u64, Address), (Hash32, Hash32)>,
    buckets: BTreeMap<DagVoteBucketKey, DagVoteBucket>,
}

impl DagOrderVotePool {
    /// Creates a fresh empty order-vote pool for `epoch`.
    #[must_use]
    pub fn new(epoch: EpochId) -> Self {
        Self {
            epoch,
            certified_waves: BTreeSet::new(),
            voter_slot: BTreeMap::new(),
            buckets: BTreeMap::new(),
        }
    }

    #[must_use]
    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.epoch
    }

    /// Marks `wave` as certified and prunes all pending vote buckets and voter slots for it.
    pub fn mark_wave_certified(&mut self, wave: u64) {
        self.certified_waves.insert(wave);
        self.voter_slot.retain(|&(w, _), _| w != wave);
        self.buckets.retain(|&(w, _, _), _| w != wave);
    }

    /// Number of active distinct `(anchor_id, batch_digest)` vote buckets currently tracked for `wave`.
    #[must_use]
    pub fn wave_bucket_count(&self, wave: u64) -> usize {
        self.buckets.keys().filter(|&&(w, _, _)| w == wave).count()
    }

    /// Cumulative verified voting weight currently accumulated for `(wave, anchor_id, batch_digest)`.
    #[must_use]
    pub fn bucket_weight(&self, wave: u64, anchor_id: Hash32, batch_digest: Hash32) -> u128 {
        self.buckets
            .get(&(wave, anchor_id, batch_digest))
            .map_or(0, |voters| {
                voters
                    .values()
                    .fold(0u128, |acc, &(_, w)| acc.saturating_add(u128::from(w)))
            })
    }

    /// Verifies and ingests one [`DagOrderVote`] under strict `(wave, validator)` anti-equivocation.
    pub fn ingest_vote(
        &mut self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        vote: DagOrderVote,
    ) -> DagOrderVoteIngestOutcome {
        if vote.epoch != self.epoch
            || committee.epoch != self.epoch
            || vote.wave >= MAX_DAG_WAVES_PER_EPOCH
        {
            return DagOrderVoteIngestOutcome::Rejected;
        }
        if self.certified_waves.contains(&vote.wave) {
            return DagOrderVoteIngestOutcome::WaveAlreadyCertified;
        }
        let Some(weight) = vote.verify(chain, committee) else {
            return DagOrderVoteIngestOutcome::Rejected;
        };
        if weight == 0 {
            return DagOrderVoteIngestOutcome::Rejected;
        }

        let target = (vote.anchor_id, vote.batch_digest);
        if let Some(&existing) = self.voter_slot.get(&(vote.wave, vote.validator)) {
            return if existing == target {
                DagOrderVoteIngestOutcome::Duplicate
            } else {
                DagOrderVoteIngestOutcome::Equivocation
            };
        }

        let bucket_key = (vote.wave, vote.anchor_id, vote.batch_digest);
        let max_buckets = committee
            .members()
            .len()
            .min(MAX_DAG_ORDER_VOTE_BUCKETS_PER_WAVE);
        if !self.buckets.contains_key(&bucket_key)
            && self.wave_bucket_count(vote.wave) >= max_buckets
        {
            return DagOrderVoteIngestOutcome::Rejected;
        }

        self.voter_slot.insert((vote.wave, vote.validator), target);
        self.buckets
            .entry(bucket_key)
            .or_default()
            .insert(vote.validator, (vote.signature, weight));
        DagOrderVoteIngestOutcome::Accepted
    }

    /// Attempts to assemble and cryptographically verify a [`DagOrderCertificate`] for
    /// `(wave, anchor_id, batch_digest, ordered_ops)` once accumulated voting weight reaches
    /// `committee.quorum_threshold()`. Marks `wave` certified on success.
    pub fn try_assemble_certificate(
        &mut self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        wave: u64,
        anchor_id: Hash32,
        batch_digest: Hash32,
        ordered_ops: &[Hash32],
    ) -> Option<DagOrderCertificate> {
        if committee.epoch != self.epoch || self.certified_waves.contains(&wave) {
            return None;
        }
        if self.bucket_weight(wave, anchor_id, batch_digest)
            < u128::from(committee.quorum_threshold())
        {
            return None;
        }
        let bucket = self.buckets.get(&(wave, anchor_id, batch_digest))?;
        let votes: Vec<(Address, Vec<u8>)> = bucket
            .iter()
            .map(|(&addr, (sig, _))| (addr, sig.clone()))
            .collect();
        let cert = DagOrderCertificate {
            epoch: self.epoch,
            wave,
            anchor_id,
            batch_digest,
            votes,
        };
        if !verify_certified_wave(self.epoch, chain, committee, &cert, ordered_ops) {
            return None;
        }
        self.mark_wave_certified(wave);
        Some(cert)
    }
}

/// Pure quorum-weight parent selector for advancing to `next_round` inside [`BftDagEngine`]
/// (`11 HIGH-08`): collects distinct committee authors from `next_round - 1` up to `max_parents`
/// (capped at [`MAX_DAG_VERTEX_PARENTS`]) and returns `Some(parents)` only once prior-round
/// verified author weight reaches `committee.quorum_threshold()`.
#[must_use]
pub fn select_next_dag_round_parents(
    engine: &BftDagEngine,
    next_round: u64,
    max_parents: usize,
) -> Option<Vec<Hash32>> {
    if next_round == 0 {
        return Some(Vec::new());
    }
    let prev_round = next_round - 1;
    let prev_ids = engine.round_vertices(prev_round);
    if prev_ids.is_empty() {
        return None;
    }
    let committee = engine.committee();
    let cap = max_parents.min(MAX_DAG_VERTEX_PARENTS);
    let mut authors = BTreeSet::new();
    let mut weight: u128 = 0;
    let mut parents = Vec::new();
    for &pid in prev_ids {
        if let Some(pv) = engine.vertex(&pid)
            && let Some(member) = committee.get_member(&pv.author)
            && authors.insert(pv.author)
        {
            weight = weight.saturating_add(u128::from(member.weight));
            if parents.len() < cap {
                parents.push(pid);
            }
        }
    }
    if weight < u128::from(committee.quorum_threshold()) {
        return None;
    }
    Some(parents)
}

// ============================================================================================== //
// 3. Genesis seal turn / convergence / judgment & `KnownWorkTracker` (`11 HIGH-08`)
// ============================================================================================== //

/// `author`'s zero-based rank in ascending address order among Epoch 0 share authors.
#[must_use]
pub fn genesis_seal_rank(author: &Address, authors: &BTreeSet<Address>) -> Option<usize> {
    authors.iter().position(|a| a == author)
}

/// Convenience overload of [`genesis_seal_rank`] operating directly on `share_meta`.
#[must_use]
pub fn genesis_seal_rank_from_meta(
    author: &Address,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Option<usize> {
    share_meta.keys().position(|a| a == author)
}

/// Pure deterministic check of whether an Epoch 0 author at `rank` may seal Epoch 0 now:
/// - A standalone solo dev/test node (`runs_alone == true`) seals immediately.
/// - Otherwise enforces [`validate_genesis_open_window`] (when `network.min_genesis_open_secs() > 0`)
///   and requires `open_for_ms >= epoch_interval_ms + genesis_turn_delay_secs(rank) * 1_000`.
#[must_use]
pub fn is_genesis_seal_turn(
    rank: usize,
    runs_alone: bool,
    network: NetworkProfile,
    now_unix: u64,
    btc_genesis_unlock_unix: Option<u64>,
    open_for_ms: u64,
    epoch_interval_ms: u64,
) -> bool {
    if runs_alone {
        return true;
    }
    if network.min_genesis_open_secs() > 0
        && validate_genesis_open_window(network, now_unix, btc_genesis_unlock_unix).is_err()
    {
        return false;
    }
    let delay_ms = genesis_turn_delay_secs(rank).saturating_mul(1_000);
    open_for_ms >= epoch_interval_ms.saturating_add(delay_ms)
}

/// Whether `active_epoch` on `network` is still inside the unpinned Genesis Convergence Window
/// (`[LB-1]`) where disjoint zero-seed islands converge onto the strictly heavier physical PoNC
/// work chain.
#[must_use]
pub fn in_genesis_convergence_window(network: NetworkProfile, active_epoch: EpochId) -> bool {
    let pin = if network == NetworkProfile::Mainnet {
        MAINNET_GENESIS_SEAL_ID
    } else {
        None
    };
    let window = network.genesis_convergence_epochs();
    pin.is_none() && window > 0 && active_epoch > EpochId(0) && active_epoch.0 <= window
}

/// Pure `#![no_std]` judgment of an incoming Epoch 0 `GenesisSeal` against `known_settled_work`,
/// `now_unix`, the local Epoch 0 open duration (`open_for_ms >= epoch_interval_ms`), and CPU-eligible
/// author presence.
///
/// For public networks (`Mainnet`, `TestnetBeta`), callers MUST use
/// [`judge_genesis_seal_pure_with_window`] so [`validate_genesis_open_window_at`] is enforced
/// directly against `(network, btc_genesis_unlock_unix)` (`P-C02`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn judge_genesis_seal_pure(
    time_unix: u64,
    verified: &VerifiedSeal,
    authors: &BTreeMap<Address, AuthorShares>,
    now_unix: u64,
    open_for_ms: u64,
    epoch_interval_ms: u64,
    settled_work: &[(Address, u64)],
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Verdict {
    if verified.cpu_voting_author_count() == 0 {
        return Verdict::Invalid;
    }
    let seal = SealToJudge {
        time_unix,
        settled_fees: Amount::ZERO,
        verified,
        authors,
    };
    let view = ValidatorView {
        now_unix,
        last_seal_time_unix: 0,
        seal_time_cap_epoch_ms: None,
        prev_cert_mtp_unix: None,
        settled_work,
        dag,
        share_meta,
        unsettled_fee_bits: 0,
    };
    let verdict = judge_seal(&seal, true, &view);
    if verdict != Verdict::Valid {
        return verdict;
    }
    if open_for_ms < epoch_interval_ms {
        Verdict::Invalid
    } else {
        Verdict::Valid
    }
}

/// Primary `#![no_std]` Epoch 0 `GenesisSeal` judgment enforcing
/// [`validate_genesis_open_window_at`] (`P-C02`) directly before [`judge_genesis_seal_pure`]:
/// - Refuses Mainnet seals when `btc_genesis_unlock_unix` is `None`.
/// - Refuses seals dated ahead of `now_unix + SEAL_TIME_MAX_AHEAD_SECS`.
/// - Refuses seals before `unlock_unix + network.min_genesis_open_secs()` has elapsed on BOTH
///   `time_unix` and `now_unix`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn judge_genesis_seal_pure_with_window(
    network: NetworkProfile,
    btc_genesis_unlock_unix: Option<u64>,
    time_unix: u64,
    verified: &VerifiedSeal,
    authors: &BTreeMap<Address, AuthorShares>,
    now_unix: u64,
    open_for_ms: u64,
    epoch_interval_ms: u64,
    settled_work: &[(Address, u64)],
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Verdict {
    if validate_genesis_open_window_at(network, time_unix, now_unix, btc_genesis_unlock_unix)
        .is_err()
    {
        return Verdict::Invalid;
    }
    judge_genesis_seal_pure(
        time_unix,
        verified,
        authors,
        now_unix,
        open_for_ms,
        epoch_interval_ms,
        settled_work,
        dag,
        share_meta,
    )
}

/// Hard upper bound on authors tracked inside [`KnownWorkTracker`] (`4x` epoch seal cap = `2,048`).
pub const MAX_KNOWN_WORK_AUTHORS: usize = MAX_EPOCH_SEAL_SHARES * 4;

/// Per-author work settlement record tracked in monotonic milliseconds (`#![no_std]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorWorkRecord {
    /// Highest weight known for at least the gossip grace window.
    pub settled: u64,
    /// Latest observed weight in the active epoch's Share-DAG.
    pub latest: u64,
    /// Monotonic millisecond timestamp when `latest` was first observed.
    pub latest_since_ms: u64,
}

/// Pure `#![no_std]` monotonic-millisecond state machine tracking per-author settled PoNC work
/// and anti-livelock Epoch 0 settlement expiration (`H-4` / `H-5` / `11 HIGH-08`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KnownWorkTracker {
    pub epoch: EpochId,
    pub authors: BTreeMap<Address, AuthorWorkRecord>,
    /// Monotonic millisecond timestamp when `authors.len() >= needed` was first reached in this
    /// epoch (`H-5`), preventing newcomer churn from livelocking Epoch 0 sealing.
    pub quorum_reached_at_ms: Option<u64>,
}

impl KnownWorkTracker {
    /// Each tracked author's settled work weight `(author, settled)`.
    #[must_use]
    pub fn settled(&self) -> Vec<(Address, u64)> {
        self.authors
            .iter()
            .map(|(author, work)| (*author, work.settled))
            .collect()
    }

    /// Whether every currently tracked positive-weight author has settled past the grace window.
    #[must_use]
    pub fn all_settled(&self) -> bool {
        self.authors
            .values()
            .all(|work| work.settled > 0 || work.latest == 0)
    }

    /// Bounded settlement gate for Epoch 0 sealing (`H-5`): returns `true` once all tracked
    /// authors have settled OR once `max_settle_wait_ms` has elapsed since `needed` distinct
    /// authors were first observed in this epoch.
    pub fn all_settled_or_expired(
        &mut self,
        needed: usize,
        now_ms: u64,
        max_settle_wait_ms: u64,
    ) -> bool {
        if self.all_settled() {
            return true;
        }
        if self.authors.len() < needed {
            return false;
        }
        let reached = *self.quorum_reached_at_ms.get_or_insert(now_ms);
        now_ms.saturating_sub(reached) >= max_settle_wait_ms
    }

    /// Refreshes tracked author weights from `dag` and `share_meta` at monotonic timestamp
    /// `now_ms`, promoting `latest` into `settled` once `grace_ms` has elapsed and capping total
    /// tracked authors at [`MAX_KNOWN_WORK_AUTHORS`].
    pub fn refresh(
        &mut self,
        epoch: EpochId,
        dag: &EpochShareDag,
        share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
        now_ms: u64,
        grace_ms: u64,
    ) {
        if self.epoch != epoch {
            self.epoch = epoch;
            self.authors.clear();
            self.quorum_reached_at_ms = None;
        }
        self.authors
            .retain(|author, _| share_meta.contains_key(author));
        for author in share_meta.keys() {
            let weight = dag.worker_weight(author);
            let entry = self.authors.entry(*author).or_insert(AuthorWorkRecord {
                settled: 0,
                latest: weight,
                latest_since_ms: now_ms,
            });
            if now_ms.saturating_sub(entry.latest_since_ms) >= grace_ms {
                entry.settled = entry.settled.max(entry.latest);
            }
            if weight != entry.latest {
                entry.latest = weight;
                entry.latest_since_ms = now_ms;
            }
        }
        if self.authors.len() > MAX_KNOWN_WORK_AUTHORS {
            let mut ranked: Vec<(u64, Address)> = self
                .authors
                .iter()
                .map(|(&addr, work)| (work.latest.max(work.settled), addr))
                .collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let keep: BTreeSet<Address> = ranked
                .into_iter()
                .take(MAX_KNOWN_WORK_AUTHORS)
                .map(|(_, addr)| addr)
                .collect();
            self.authors.retain(|addr, _| keep.contains(addr));
        }
    }
}

// ============================================================================================== //
// 4. Share gossip quotas & top-K admission floors (`share_gossip`, `11 HIGH-08` & `[C-07]`)
// ============================================================================================== //

/// Canonical `EdgeRelay` gossip admission quota in basis points (`1_500 bps = 15%`, matching
/// [`crate::seal_shares::EDGE_RELAY_SEAL_QUOTA_BPS`], replacing hardcoded `15%` in `xcr-node`).
pub const EDGE_RELAY_GOSSIP_QUOTA_BPS: usize = 1_500;

/// Maximum `EdgeRelay` authors admitted at hop-1 gossip for a given epoch seal share cap
/// (`MAX_EPOCH_SEAL_SHARES = 512` -> `76` slots).
#[must_use]
pub const fn edge_relay_gossip_cap(seal_cap: usize) -> usize {
    if seal_cap == 0 {
        return 0;
    }
    let slots = seal_cap.saturating_mul(EDGE_RELAY_GOSSIP_QUOTA_BPS) / 10_000;
    if slots == 0 { 1 } else { slots }
}

/// Checks whether a gossiped `ComputeShare`'s `RecursiveZkState` transaction count claim is
/// plausible against the local ledger's `finalized_tx_count` (`share_gossip.rs:71`).
#[must_use]
pub const fn zk_share_tx_claim_plausible(share: &ComputeShare, finalized_tx_count: usize) -> bool {
    match share.work {
        WorkProof::RecursiveZkState {
            verified_tx_count, ..
        } => {
            let cap = if finalized_tx_count == 0 {
                1
            } else {
                finalized_tx_count
            };
            verified_tx_count > 0 && (verified_tx_count as usize) <= cap
        }
        WorkProof::CpuVm { .. } | WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => {
            true
        }
    }
}

/// Returns `true` when `author`'s verified PoNC work in `share_dag` makes the top-`cap` gossip
/// admission cutoff (dropping sub-cutoff shares at hop 1 at large miner populations).
#[must_use]
pub fn author_passes_top_k_gossip_floor(
    share_dag: &EpochShareDag,
    author: &Address,
    cap: usize,
) -> bool {
    if cap == 0 {
        return false;
    }
    let author_weight = share_dag.worker_weight(author);
    if author_weight == 0 {
        return false;
    }
    let mut seen = BTreeSet::new();
    let mut weights = Vec::new();
    for sh in share_dag.shares() {
        if seen.insert(sh.author) {
            let w = share_dag.worker_weight(&sh.author);
            if w > 0 {
                weights.push(w);
            }
        }
    }
    if weights.len() <= cap {
        return true;
    }
    weights.sort_unstable_by(|a, b| b.cmp(a));
    author_weight >= weights[cap - 1]
}

/// Top-K gossip admission floor for `WorkProof::EdgeRelay` shares respecting
/// [`EDGE_RELAY_GOSSIP_QUOTA_BPS`] (`15%` of `cap`) and ranking strictly by verified receipt-bundle
/// credit (when provided), PoW authentication (`vrf_anchor != [0; 32]`), and verified PoNC weight
/// — NEVER untrusted raw `relayed_packets` (`[C-07]`, `11 HIGH-08`).
#[must_use]
pub fn edge_relay_passes_top_k_gossip_floor(
    share_dag: &EpochShareDag,
    author: &Address,
    cap: usize,
    verified_credits: Option<&BTreeMap<Address, u32>>,
) -> bool {
    let relay_cap = edge_relay_gossip_cap(cap);
    if relay_cap == 0 {
        return false;
    }
    // Collect distinct EdgeRelay authors present in `share_dag` with their authentic rank key:
    // `(has_verified_bundle, verified_credit, has_pow_auth, po_nc_weight)`.
    let mut relay_pow: BTreeMap<Address, bool> = BTreeMap::new();
    for sh in share_dag.shares() {
        if matches!(sh.work, WorkProof::EdgeRelay { .. }) {
            let entry = relay_pow.entry(sh.author).or_insert(false);
            *entry |= sh.vrf_anchor != [0u8; 32];
        }
    }
    let Some(&author_has_pow) = relay_pow.get(author) else {
        return false;
    };
    if relay_pow.len() <= relay_cap {
        return true;
    }
    let rank_of = |addr: &Address, has_pow: bool| -> (bool, u32, bool, u64) {
        let credit = verified_credits
            .and_then(|m| m.get(addr).copied())
            .unwrap_or(0);
        (credit > 0, credit, has_pow, share_dag.worker_weight(addr))
    };
    let author_rank = rank_of(author, author_has_pow);
    let mut ranks: Vec<(bool, u32, bool, u64)> = relay_pow
        .iter()
        .map(|(addr, &has_pow)| rank_of(addr, has_pow))
        .collect();
    ranks.sort_unstable_by(|a, b| b.cmp(a));
    author_rank >= ranks[relay_cap - 1]
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use xcr_consensus::{QuorumMember, RuleSchedule, compute_batch_digest, dag_order_vote_message};
    use xcr_crypto::{Keypair, SignatureScheme};

    #[test]
    fn vote_batch_planning_signing_and_quorum_certificate_assembly() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(3);
        let mut kps: Vec<Keypair> = (0..4)
            .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x10 + i; 32]))
            .collect();
        let mut comm = QuorumCommittee::new(
            epoch,
            kps.iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 0,
                })
                .collect(),
        );
        for kp in &kps {
            comm.attach_key_bundle(kp.hybrid_key_bundle().unwrap());
        }

        let tx_a = Hash32([0xa1; 32]);
        let tx_b = Hash32([0xb2; 32]);
        let batches = plan_vote_batches(&[tx_a, tx_b, tx_a]);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].tx_ids(), &[tx_a, tx_b]);

        let mut votes_a = Vec::new();
        for kp in kps.iter_mut().take(3) {
            let signed = sign_vote_batches_with(&[tx_a, tx_b], &chain, epoch, |msg| {
                kp.sign(msg.as_bytes()).to_bytes()
            });
            let (proof, signature) = signed.get(&tx_a).unwrap().clone();
            votes_a.push(BatchVote {
                validator: kp.address(),
                proof,
                signature,
            });
        }

        // 2 votes (weight 200 < 267) cannot form a certificate.
        assert!(
            assemble_batch_vote_certificate(epoch, &tx_a, &chain, &comm, &votes_a[..2], None)
                .is_none()
        );
        // 3 votes (weight 300 >= 267) assemble a verified QuorumCertificate.
        let mut cache = VerifiedVoteCache::default();
        let cert = assemble_batch_vote_certificate(
            epoch,
            &tx_a,
            &chain,
            &comm,
            &votes_a,
            Some(&mut cache),
        )
        .expect("3 of 4 votes assemble quorum certificate");
        assert!(cert.verify(&chain, &comm, &tx_a, Some(&mut cache)));

        // Committee history lookup prefers newest matching epoch.
        let old = QuorumCommittee::new(EpochId(2), Vec::new());
        let found = committee_for_epoch(Some(&comm), core::slice::from_ref(&old), EpochId(2));
        assert_eq!(found.map(|c| c.epoch), Some(EpochId(2)));
        assert_eq!(
            committee_for_epoch(Some(&comm), core::slice::from_ref(&old), EpochId(3))
                .map(|c| c.epoch),
            Some(EpochId(3))
        );
    }

    #[test]
    fn high01_dag_order_vote_pool_blocks_single_byzantine_bucket_flood() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(5);
        let mut kps: Vec<Keypair> = (0..4)
            .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x30 + i; 32]))
            .collect();
        let mut comm = QuorumCommittee::new(
            epoch,
            kps.iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 0,
                })
                .collect(),
        );
        for kp in &kps {
            comm.attach_key_bundle(kp.hybrid_key_bundle().unwrap());
        }

        let mut pool = DagOrderVotePool::new(epoch);
        let wave = 0u64;
        let ops = vec![Hash32([0x55; 32])];
        let honest_anchor = Hash32([0x01; 32]);
        let honest_digest = compute_batch_digest(epoch, wave, honest_anchor, &ops);

        // Byzantine validator 0 attempts to spam 100 distinct bogus buckets in wave 0!
        for i in 0u8..100 {
            let fake_anchor = Hash32([0x80u8.wrapping_add(i); 32]);
            let fake_digest = Hash32([0x90u8.wrapping_add(i); 32]);
            let msg = dag_order_vote_message(&chain, epoch, wave, fake_anchor, fake_digest);
            let vote = DagOrderVote {
                epoch,
                wave,
                anchor_id: fake_anchor,
                batch_digest: fake_digest,
                validator: kps[0].address(),
                signature: kps[0].sign(msg.as_bytes()).to_bytes(),
            };
            let outcome = pool.ingest_vote(&chain, &comm, vote);
            if i == 0 {
                assert_eq!(outcome, DagOrderVoteIngestOutcome::Accepted);
            } else {
                assert_eq!(
                    outcome,
                    DagOrderVoteIngestOutcome::Equivocation,
                    "Byzantine validator must not open more than 1 bucket per wave"
                );
            }
        }
        assert_eq!(
            pool.wave_bucket_count(wave),
            1,
            "1 Byzantine validator can occupy at most 1 bucket"
        );

        // Honest validators 1, 2, 3 still assemble the certified wave unimpeded!
        let honest_msg = dag_order_vote_message(&chain, epoch, wave, honest_anchor, honest_digest);
        for kp in kps.iter_mut().skip(1) {
            let vote = DagOrderVote {
                epoch,
                wave,
                anchor_id: honest_anchor,
                batch_digest: honest_digest,
                validator: kp.address(),
                signature: kp.sign(honest_msg.as_bytes()).to_bytes(),
            };
            assert_eq!(
                pool.ingest_vote(&chain, &comm, vote),
                DagOrderVoteIngestOutcome::Accepted
            );
        }
        let cert = pool
            .try_assemble_certificate(&chain, &comm, wave, honest_anchor, honest_digest, &ops)
            .expect("honest 3-of-4 quorum certifies wave despite Byzantine flood");
        assert!(verify_certified_wave(epoch, &chain, &comm, &cert, &ops));
        assert_eq!(pool.wave_bucket_count(wave), 0);
    }

    #[test]
    fn genesis_turn_known_work_tracker_and_edge_relay_gossip_quota_invariants() {
        // Canonical EdgeRelay gossip quota = 1_500 bps (15% of 512 = 76).
        assert_eq!(EDGE_RELAY_GOSSIP_QUOTA_BPS, 1_500);
        assert_eq!(edge_relay_gossip_cap(MAX_EPOCH_SEAL_SHARES), 76);
        assert_eq!(edge_relay_gossip_cap(0), 0);

        // Genesis turn staggering respects epoch_interval + rank delay.
        assert!(is_genesis_seal_turn(
            5,
            true,
            NetworkProfile::LocalDevnet,
            1_800_000_000,
            None,
            0,
            60_000
        ));
        assert!(!is_genesis_seal_turn(
            1,
            false,
            NetworkProfile::LocalDevnet,
            1_800_000_000,
            None,
            60_000,
            60_000
        ));
        assert!(is_genesis_seal_turn(
            1,
            false,
            NetworkProfile::LocalDevnet,
            1_800_000_000,
            None,
            60_000 + genesis_turn_delay_secs(1) * 1_000,
            60_000
        ));
        assert!(in_genesis_convergence_window(
            NetworkProfile::Mainnet,
            EpochId(1)
        ));
        assert!(!in_genesis_convergence_window(
            NetworkProfile::LocalDevnet,
            EpochId(1)
        ));

        // KnownWorkTracker prevents newcomer livelock in pure monotonic milliseconds.
        let mut kw = KnownWorkTracker::default();
        kw.authors.insert(
            Address::from_bytes([1u8; 32]),
            AuthorWorkRecord {
                settled: 0,
                latest: 100,
                latest_since_ms: 1_000,
            },
        );
        assert!(!kw.all_settled_or_expired(2, 30_000, 8_000));
        assert!(kw.quorum_reached_at_ms.is_none());
        kw.authors.insert(
            Address::from_bytes([2u8; 32]),
            AuthorWorkRecord {
                settled: 0,
                latest: 100,
                latest_since_ms: 31_000,
            },
        );
        assert!(!kw.all_settled_or_expired(2, 31_000, 8_000));
        assert!(!kw.all_settled_or_expired(2, 38_999, 8_000));
        assert!(kw.all_settled_or_expired(2, 39_000, 8_000));

        // EdgeRelay gossip floor ranks by verified credit, NOT untrusted raw `relayed_packets`.
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
            })
            .unwrap();
        let r1 = rules.rules_at(EpochId(1));
        let seed = Hash32([0x44; 32]);
        let mut dag = EpochShareDag::new(EpochId(1), seed, r1.min_cpu_zero_bits, r1.ponc_vm)
            .with_edge_relay(true);
        let honest = Address::from_bytes([0x01; 32]);
        let spammer = Address::from_bytes([0x02; 32]);
        let root_h = Hash32([0xa1; 32]);
        let root_s = Hash32([0xa2; 32]);
        dag.register_verified_relay_bundle(honest, root_h, 1);
        dag.register_verified_relay_bundle(spammer, root_s, 100);
        let sh_honest =
            ComputeShare::new_edge_relay_share(EpochId(1), honest, vec![], 1, root_h).unwrap();
        let sh_spam =
            ComputeShare::new_edge_relay_share(EpochId(1), spammer, vec![], 100, root_s).unwrap();
        dag.submit_share(sh_honest).unwrap();
        dag.submit_share(sh_spam).unwrap();
        let mut verified_credits = BTreeMap::new();
        verified_credits.insert(honest, 5);
        // With cap=5 -> relay_cap=1, honest (verified credit 5, raw packets 1) MUST beat spammer
        // (verified credit 0, raw packets 100)!
        assert!(edge_relay_passes_top_k_gossip_floor(
            &dag,
            &honest,
            5,
            Some(&verified_credits)
        ));
        assert!(!edge_relay_passes_top_k_gossip_floor(
            &dag,
            &spammer,
            5,
            Some(&verified_credits)
        ));
    }

    #[test]
    fn pc02_judge_genesis_seal_pure_rejects_premature_future_dated_and_missing_mainnet_unlock() {
        use crate::seal::verify_seal_shares;
        use crate::seal_shares::author_shares;
        use xcr_consensus::{MAINNET_GENESIS_UNIX, MAINNET_MIN_GENESIS_OPEN_SECS};

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let r0 = rules.rules_at(EpochId(0));
        let seed = Hash32([0x51; 32]);
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x77; 32]);
        let share = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let sealed_shares = vec![(share.clone(), kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares(&rules, EpochId(0), &seed, &[], &sealed_shares)
            .expect("honest devnet share verifies");
        let authors = author_shares(&sealed_shares, |a| verified.author_weight(a));
        let mut dag = EpochShareDag::new(EpochId(0), seed, r0.min_cpu_zero_bits, r0.ponc_vm);
        dag.submit_share(share).unwrap();
        let mut share_meta = BTreeMap::new();
        share_meta.insert(kp.address(), (kp.public_key(), kp.public_key()));
        let settled_work = vec![(kp.address(), dag.worker_weight(&kp.address()))];

        let t_conf = MAINNET_GENESIS_UNIX + 3_600;

        // 1. Premature open_for_ms < epoch_interval_ms rejected by `judge_genesis_seal_pure`.
        assert_eq!(
            judge_genesis_seal_pure(
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS,
                &verified,
                &authors,
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS,
                59_999,
                60_000,
                &settled_work,
                &dag,
                &share_meta,
            ),
            Verdict::Invalid
        );

        // 2. P-C02 attack: 3 Sybils forge `time_unix = T_conf + 1_800` at `now_unix = T_conf + 1`
        //    -> REJECTED by BOTH `judge_genesis_seal_pure` and `judge_genesis_seal_pure_with_window`!
        assert_eq!(
            judge_genesis_seal_pure(
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS,
                &verified,
                &authors,
                t_conf + 1,
                60_000,
                60_000,
                &settled_work,
                &dag,
                &share_meta,
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_genesis_seal_pure_with_window(
                NetworkProfile::Mainnet,
                Some(t_conf),
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS,
                &verified,
                &authors,
                t_conf + 1,
                60_000,
                60_000,
                &settled_work,
                &dag,
                &share_meta,
            ),
            Verdict::Invalid
        );

        // 3. Mainnet with `btc_genesis_unlock_unix == None` MUST fail closed -> Verdict::Invalid!
        assert_eq!(
            judge_genesis_seal_pure_with_window(
                NetworkProfile::Mainnet,
                None,
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS,
                &verified,
                &authors,
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS,
                60_000,
                60_000,
                &settled_work,
                &dag,
                &share_meta,
            ),
            Verdict::Invalid
        );

        // 4. Premature seal on Mainnet (`T_conf + 1_799`) rejected even when clock matches!
        assert_eq!(
            judge_genesis_seal_pure_with_window(
                NetworkProfile::Mainnet,
                Some(t_conf),
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS - 1,
                &verified,
                &authors,
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS - 1,
                60_000,
                60_000,
                &settled_work,
                &dag,
                &share_meta,
            ),
            Verdict::Invalid
        );

        // 5. Legal seal at `T_conf + 1_800` with `now_unix == T_conf + 1_800` and `open_for_ms >= 60_000`: VALID!
        assert_eq!(
            judge_genesis_seal_pure_with_window(
                NetworkProfile::Mainnet,
                Some(t_conf),
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS,
                &verified,
                &authors,
                t_conf + MAINNET_MIN_GENESIS_OPEN_SECS,
                60_000,
                60_000,
                &settled_work,
                &dag,
                &share_meta,
            ),
            Verdict::Valid
        );
    }
}
