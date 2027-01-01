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

//! The seal engine: one epoch's vote, driven by the proposals, votes, timeouts and certificates
//! its host feeds it.

use super::*;
use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
pub(super) struct StoredVote {
    pub(super) seal_id: Option<Hash32>,
    pub(super) state_root: Hash32,
    pub(super) reported_unix: Option<u64>,
    pub(super) wide_state_commitment: Option<StateCommitment>,
    pub(super) signature: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct VoteSet {
    /// Each validator's vote: the seal (or nil), state root, optional clock/wide extensions, signature.
    pub(super) votes: BTreeMap<Address, StoredVote>,
    pub(super) weight_for: BTreeMap<Option<Hash32>, u128>,
    pub(super) total: u128,
}

impl VoteSet {
    pub(super) fn insert(&mut self, validator: Address, vote: StoredVote, weight: u64) {
        let seal_id = vote.seal_id;
        if self.votes.insert(validator, vote).is_none() {
            let w = u128::from(weight);
            let entry = self.weight_for.entry(seal_id).or_insert(0);
            *entry = entry.saturating_add(w);
            self.total = self.total.saturating_add(w);
        }
    }

    pub(super) fn remove(&mut self, validator: &Address, weight: u64) {
        if let Some(removed) = self.votes.remove(validator) {
            let w = u128::from(weight);
            if let Some(entry) = self.weight_for.get_mut(&removed.seal_id) {
                *entry = entry.saturating_sub(w);
                if *entry == 0 {
                    self.weight_for.remove(&removed.seal_id);
                }
            }
            self.total = self.total.saturating_sub(w);
        }
    }

    pub(super) fn weight_for(&self, seal_id: &Option<Hash32>) -> u128 {
        self.weight_for.get(seal_id).copied().unwrap_or(0)
    }
}

#[derive(Clone, Debug)]
pub(super) struct ProposalEntry {
    pub(super) proposal: SealProposal,
    pub(super) valid: bool,
}

/// The agreement state machine for one epoch's seal. See the module documentation.
#[derive(Clone, Debug)]
pub struct SealEngine {
    pub(super) chain: ChainDomain,
    pub(super) committee: QuorumCommittee,
    pub(super) proposer_order: Vec<Address>,
    /// This node's validator address, if it is a member of the committee.
    pub(super) me: Option<Address>,
    pub(super) timeouts: SealTimeouts,
    pub(super) started: bool,
    pub(super) round: u32,
    pub(super) step: SealStep,
    pub(super) locked: Option<(u32, Hash32)>,
    pub(super) valid: Option<(u32, Hash32)>,
    pub(super) proposals: BTreeMap<u32, ProposalEntry>,
    pub(super) votes: BTreeMap<(u32, SealVoteKind), VoteSet>,
    /// Highest round each member has been seen voting in.
    pub(super) highest_round: BTreeMap<Address, u32>,
    /// Rounds ahead of ours for which each member's votes are held.
    pub(super) future_rounds: BTreeMap<Address, BTreeSet<u32>>,
    pub(super) signed: BTreeMap<(u32, SealVoteKind), Option<Hash32>>,
    pub(super) signed_metadata:
        BTreeMap<(u32, SealVoteKind), (Option<u64>, Option<StateCommitment>)>,
    /// Proposals this validator has already signed in this epoch (`round -> (valid_round, seal_id)`)
    /// so a crash before prevoting never causes proposal equivocation (`HIGH-01`).
    pub(super) proposed: BTreeMap<u32, (Option<u32>, Hash32)>,
    /// Compact verified polka cache (`round -> {seal_id}`) retained across round advances in this
    /// epoch so `valid_round < round - 2` proposals never livelock (`C-03`).
    pub(super) verified_polkas: BTreeMap<u32, BTreeSet<Hash32>>,
    /// Compact verified [`PolkaCertificate`]s retained for re-gossiping and direct `valid_round`
    /// justification across round gaps (`C-03`).
    pub(super) polka_certs: BTreeMap<(u32, Hash32), PolkaCertificate>,
    pub(super) pending_reported_unix: Option<u64>,
    pub(super) pending_wide_state_commitment: Option<StateCommitment>,
    pub(super) require_clock_samples: bool,
    pub(super) commitment_width: DigestWidth,
    pub(super) prevote_timeout_armed: BTreeSet<u32>,
    pub(super) precommit_timeout_armed: BTreeSet<u32>,
    pub(super) quorum_prevote_handled: BTreeSet<u32>,
    pub(super) decided: Option<SealCertificate>,
}

impl SealEngine {
    /// Creates the engine for the epoch `committee` serves. `proposer_seed` fixes the order in
    /// which members take the proposer's turn (every node must use the same seed, normally the
    /// previous seal's id). `me` is this node's validator address; a node that isn't a member
    /// only follows the votes and learns the decision. Every message is bound to `chain`, the
    /// network and its genesis. Returns `None` for an empty committee, which can never certify
    /// anything.
    pub fn new(
        chain: ChainDomain,
        committee: QuorumCommittee,
        proposer_seed: &Hash32,
        me: Option<Address>,
        timeouts: SealTimeouts,
    ) -> Option<Self> {
        if committee.members().is_empty() || committee.total_weight() == 0 {
            return None;
        }
        let mut keyed: Vec<(Hash32, Address)> = committee
            .members()
            .iter()
            .map(|m| {
                (
                    domain_hash(
                        PROPOSER_ORDER_TAG,
                        &[
                            proposer_seed.as_bytes(),
                            &committee.epoch.0.to_le_bytes(),
                            m.address.as_bytes(),
                        ],
                    ),
                    m.address,
                )
            })
            .collect();
        keyed.sort();
        keyed.dedup_by_key(|(_, address)| *address);
        let proposer_order = keyed.into_iter().map(|(_, address)| address).collect();
        let me = me.filter(|address| committee.get_member(address).is_some());
        Some(Self {
            chain,
            committee,
            proposer_order,
            me,
            timeouts,
            started: false,
            round: 0,
            step: SealStep::Propose,
            locked: None,
            valid: None,
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            highest_round: BTreeMap::new(),
            future_rounds: BTreeMap::new(),
            signed: BTreeMap::new(),
            signed_metadata: BTreeMap::new(),
            proposed: BTreeMap::new(),
            verified_polkas: BTreeMap::new(),
            polka_certs: BTreeMap::new(),
            pending_reported_unix: None,
            pending_wide_state_commitment: None,
            require_clock_samples: false,
            commitment_width: DigestWidth::Bits256,
            prevote_timeout_armed: BTreeSet::new(),
            precommit_timeout_armed: BTreeSet::new(),
            quorum_prevote_handled: BTreeSet::new(),
            decided: None,
        })
    }

    /// Constructs a [`SealEngine`] with safe network-derived defaults (`C-05`): on
    /// [`crate::NetworkProfile::Mainnet`], `require_clock_samples` defaults to `true` even if the
    /// caller omits `.with_clock_policy(...)`.
    pub fn new_for_network(
        network: crate::NetworkProfile,
        chain: ChainDomain,
        committee: QuorumCommittee,
        proposer_seed: &Hash32,
        me: Option<Address>,
        timeouts: SealTimeouts,
    ) -> Option<Self> {
        let engine = Self::new(chain, committee, proposer_seed, me, timeouts)?;
        Some(engine.with_clock_policy(network == crate::NetworkProfile::Mainnet))
    }

    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.committee.epoch
    }

    #[inline]
    pub const fn round(&self) -> u32 {
        self.round
    }

    #[inline]
    pub const fn step(&self) -> SealStep {
        self.step
    }

    #[inline]
    pub const fn committee(&self) -> &QuorumCommittee {
        &self.committee
    }

    #[inline]
    pub const fn is_validator(&self) -> bool {
        self.me.is_some()
    }

    /// The seal this validator is locked on, with the round it locked in.
    #[inline]
    pub const fn locked(&self) -> Option<(u32, Hash32)> {
        self.locked
    }

    /// The latest polka-certified valid seal this validator may re-propose (`CONS-05`).
    #[inline]
    pub const fn valid(&self) -> Option<(u32, Hash32)> {
        self.valid
    }

    /// The decision, once reached.
    #[inline]
    pub const fn decided(&self) -> Option<&SealCertificate> {
        self.decided.as_ref()
    }

    /// The member whose turn it is to propose in `round`.
    pub fn proposer(&self, round: u32) -> Address {
        self.proposer_order[round as usize % self.proposer_order.len()]
    }

    /// Records a hybrid member's key bundle so its votes can be verified.
    pub fn attach_key_bundle(&mut self, bundle: &xcr_crypto::HybridKeyBundle) -> bool {
        self.committee.attach_key_bundle(bundle)
    }

    /// Configures whether `Precommit` votes and certificates require signed validator clock
    /// samples (`ProtocolRules::median_seal_clock`). Defaults to `false`.
    #[inline]
    pub const fn with_clock_policy(mut self, require_clock_samples: bool) -> Self {
        self.require_clock_samples = require_clock_samples;
        self
    }

    /// Configures the required state-commitment width on `Precommit` votes and certificates
    /// (`ProtocolRules::state_commitment_width`). Defaults to `Bits256`.
    #[inline]
    pub const fn with_commitment_width(mut self, width: DigestWidth) -> Self {
        self.commitment_width = width;
        self
    }

    #[inline]
    pub const fn require_clock_samples(&self) -> bool {
        self.require_clock_samples
    }

    #[inline]
    pub const fn commitment_width(&self) -> DigestWidth {
        self.commitment_width
    }

    /// Returns the persisted `(reported_unix, wide_state_commitment)` metadata for a vote signed
    /// in `(round, kind)` so a restarted host re-signs the exact same payload.
    pub fn signed_vote_metadata(
        &self,
        round: u32,
        kind: SealVoteKind,
    ) -> Option<(Option<u64>, Option<StateCommitment>)> {
        if let Some(&meta) = self.signed_metadata.get(&(round, kind)) {
            return Some(meta);
        }
        self.signed
            .contains_key(&(round, kind))
            .then_some((None, None))
    }

    /// Records the `(reported_unix, wide_state_commitment)` metadata this validator used when
    /// signing `(round, kind)`, preserving the first recorded value to prevent self-equivocation.
    pub fn record_signed_vote_metadata(
        &mut self,
        round: u32,
        kind: SealVoteKind,
        reported_unix: Option<u64>,
        wide_state_commitment: Option<StateCommitment>,
    ) {
        if matches!(wide_state_commitment, Some(StateCommitment::V1_256(_))) {
            return;
        }
        if reported_unix.is_some() || wide_state_commitment.is_some() {
            self.signed_metadata
                .entry((round, kind))
                .or_insert((reported_unix, wide_state_commitment));
        }
    }

    /// Sets the `(reported_unix, wide_state_commitment)` metadata that will be atomically recorded
    /// into [`SealSafetyState`] *before* emitting [`SealAction::Vote`], preventing self-equivocation
    /// if the host crashes between casting a vote and feeding it back through [`Self::on_vote`].
    pub fn set_vote_metadata(
        &mut self,
        reported_unix: Option<u64>,
        wide_state_commitment: Option<StateCommitment>,
    ) {
        self.pending_reported_unix = reported_unix;
        self.pending_wide_state_commitment =
            wide_state_commitment.filter(|c| !matches!(c, StateCommitment::V1_256(_)));
    }

    /// Atomically records this validator's vote and optional V3 metadata for `(round, kind)` before
    /// signing or gossiping. Returns `false` if a conflicting `seal_id` was already signed for
    /// `(round, kind)`.
    pub fn record_own_vote(
        &mut self,
        round: u32,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
        reported_unix: Option<u64>,
        wide_state_commitment: Option<StateCommitment>,
    ) -> bool {
        let key = (round, kind);
        if let Some(&existing) = self.signed.get(&key)
            && existing != seal_id
        {
            return false;
        }
        self.signed.insert(key, seal_id);
        self.record_signed_vote_metadata(round, kind, reported_unix, wide_state_commitment);
        true
    }

    /// Returns the persisted `(valid_round, seal_id)` this validator already proposed for `round`,
    /// if any (`HIGH-01`).
    pub fn signed_proposal(&self, round: u32) -> Option<(Option<u32>, Hash32)> {
        self.proposed.get(&round).copied()
    }

    /// Atomically records this validator's signed proposal `(valid_round, seal_id)` for `round`
    /// BEFORE gossiping it (`HIGH-01`). Returns `false` if a conflicting proposal was already
    /// recorded for `round`.
    pub fn record_own_proposal(
        &mut self,
        round: u32,
        valid_round: Option<u32>,
        seal_id: Hash32,
    ) -> bool {
        if let Some(&existing) = self.proposed.get(&round)
            && existing != (valid_round, seal_id)
        {
            return false;
        }
        self.proposed.insert(round, (valid_round, seal_id));
        true
    }

    /// Returns a compact verified [`PolkaCertificate`] proving `seal_id` gathered a `>= 2f + 1`
    /// prevote quorum in `round`, if this engine holds one (`C-03`).
    pub fn polka_certificate(&self, round: u32, seal_id: &Hash32) -> Option<PolkaCertificate> {
        if let Some(cert) = self.polka_certs.get(&(round, *seal_id)) {
            return Some(cert.clone());
        }
        self.build_polka_certificate(round, *seal_id)
    }

    /// What must be on disk before a proposal or vote from this engine is gossiped (`HIGH-01`).
    pub fn safety_state(&self) -> SealSafetyState {
        SealSafetyState {
            epoch: self.committee.epoch,
            locked: self.locked,
            valid: self.valid,
            signed: self.signed.clone(),
            signed_metadata: self.signed_metadata.clone(),
            proposed: self.proposed.clone(),
        }
    }

    /// `true` if this exact vote (same validator, round, step, seal, state root, and extensions)
    /// is already held. A host relays a vote only when this turns from `false` to `true` across
    /// [`SealEngine::on_vote`].
    pub fn holds_vote(&self, vote: &SealVote) -> bool {
        self.votes
            .get(&(vote.round, vote.kind))
            .and_then(|set| set.votes.get(&vote.validator))
            .is_some_and(|stored| {
                stored.seal_id == vote.seal_id
                    && stored.state_root == vote.state_root
                    && stored.reported_unix == vote.reported_unix
                    && stored.wide_state_commitment == vote.wide_state_commitment
            })
    }

    /// The proposal held for `round`, if one from that round's proposer has arrived.
    pub fn proposal(&self, round: u32) -> Option<&SealProposal> {
        self.proposals.get(&round).map(|entry| &entry.proposal)
    }

    /// The messages peers need in order to follow this engine's current round: the round's
    /// proposal, every vote held for the round, and the prevotes that back the seal this
    /// validator would re-propose. The host gossips them again at intervals, because the
    /// protocol only stays live if a message one honest validator has seen eventually reaches
    /// them all (a validator that was offline, or cut off, catches up this way).
    pub fn gossip_messages(&self) -> (Option<SealProposal>, Vec<SealVote>) {
        let proposal = self
            .proposals
            .get(&self.round)
            .map(|entry| entry.proposal.clone());
        let mut keys = vec![
            (self.round, SealVoteKind::Prevote),
            (self.round, SealVoteKind::Precommit),
        ];
        let mut push_prevote_round = |r: u32| {
            let key = (r, SealVoteKind::Prevote);
            if !keys.contains(&key) {
                keys.push(key);
            }
        };
        if let Some((valid_round, _)) = self.valid {
            push_prevote_round(valid_round);
        }
        if let Some((locked_round, _)) = self.locked {
            push_prevote_round(locked_round);
        }
        if let Some(ref p) = proposal
            && let Some(vr) = p.valid_round
        {
            push_prevote_round(vr);
        }
        let mut votes = Vec::new();
        for (round, kind) in keys {
            if let Some(set) = self.votes.get(&(round, kind)) {
                for (validator, stored) in &set.votes {
                    votes.push(SealVote {
                        epoch: self.committee.epoch,
                        round,
                        kind,
                        seal_id: stored.seal_id,
                        state_root: stored.state_root,
                        validator: *validator,
                        signature: stored.signature.clone(),
                        reported_unix: stored.reported_unix,
                        wide_state_commitment: stored.wide_state_commitment,
                    });
                }
            } else if kind == SealVoteKind::Prevote {
                // Re-emit prevotes from retained compact PolkaCertificates even after older raw
                // vote sets were pruned, so lagging peers always receive `valid_round` polkas (`C-03`).
                for ((cert_round, _), cert) in &self.polka_certs {
                    if *cert_round != round {
                        continue;
                    }
                    for pv in &cert.prevotes {
                        votes.push(SealVote {
                            epoch: cert.epoch,
                            round: cert.round,
                            kind: SealVoteKind::Prevote,
                            seal_id: Some(cert.seal_id),
                            state_root: pv.state_root,
                            validator: pv.validator,
                            signature: pv.signature.clone(),
                            reported_unix: pv.reported_unix,
                            wide_state_commitment: pv.wide_state_commitment,
                        });
                    }
                }
            }
        }
        (proposal, votes)
    }

    /// Begins round 0. Call once, when the epoch is ready to be sealed.
    pub fn start(&mut self) -> Vec<SealAction> {
        if self.started {
            return Vec::new();
        }
        self.started = true;
        let mut actions = Vec::new();
        self.start_round(0, &mut actions);
        self.evaluate(&mut actions);
        actions
    }

    /// Begins from the state a previous run of this validator persisted, instead of
    /// [`SealEngine::start`]. The engine re-enters the last round it signed in, keeps its lock,
    /// asks for its already-signed votes of that round to be gossiped again, and will never
    /// sign a vote that differs from one in `state`. A state for another epoch is ignored.
    pub fn resume(&mut self, state: &SealSafetyState) -> Vec<SealAction> {
        if self.started {
            return Vec::new();
        }
        if state.epoch != self.committee.epoch || self.me.is_none() {
            return self.start();
        }
        self.started = true;
        self.locked = state.locked;
        self.valid = state.valid.or(state.locked);
        let signed_max = state.signed.keys().map(|(r, _)| *r).max().unwrap_or(0);
        let proposed_max = state.proposed.keys().copied().max().unwrap_or(0);
        let round = signed_max.max(proposed_max);
        // H-3 & HIGH-01: Retain only the latest signed/proposed round (`<= 2` vote entries, `<= 1`
        // proposal entry) and keep `self.round` monotonic so a restarted proposer/validator never
        // equivocates across restarts.
        self.signed = state
            .signed
            .iter()
            .filter(|&(&(r, _), _)| r >= round)
            .map(|(&k, &v)| (k, v))
            .collect();
        self.signed_metadata = state
            .signed_metadata
            .iter()
            .filter(|&(&k, _)| self.signed.contains_key(&k))
            .map(|(&k, &v)| (k, v))
            .collect();
        self.proposed = state
            .proposed
            .iter()
            .filter(|&(&r, _)| r >= round)
            .map(|(&r, &v)| (r, v))
            .collect();
        let mut actions = Vec::new();
        self.round = self.round.max(round);
        let prevote = self.signed.get(&(round, SealVoteKind::Prevote)).copied();
        let precommit = self.signed.get(&(round, SealVoteKind::Precommit)).copied();
        self.step = if precommit.is_some() {
            SealStep::Precommit
        } else if prevote.is_some() {
            SealStep::Prevote
        } else {
            SealStep::Propose
        };
        for (kind, seal_id) in [
            (SealVoteKind::Prevote, prevote),
            (SealVoteKind::Precommit, precommit),
        ] {
            if let Some(seal_id) = seal_id {
                actions.push(SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                });
            }
        }
        // Whatever step we stopped in, make sure the round can't wait forever on messages that
        // were sent while this validator was down.
        match self.step {
            SealStep::Propose => {
                if self.me.is_some_and(|me| self.proposer(round) == me) {
                    let (valid_round, seal_id) =
                        if let Some(&(prev_vr, prev_id)) = self.proposed.get(&round) {
                            (prev_vr, Some(prev_id))
                        } else {
                            (self.valid.map(|(r, _)| r), self.valid.map(|(_, id)| id))
                        };
                    actions.push(SealAction::Propose {
                        round,
                        valid_round,
                        seal_id,
                    });
                }
                self.schedule(round, SealStep::Propose, &mut actions);
            }
            SealStep::Prevote => {
                self.prevote_timeout_armed.insert(round);
                self.schedule(round, SealStep::Prevote, &mut actions);
            }
            SealStep::Precommit | SealStep::Decided => {
                self.precommit_timeout_armed.insert(round);
                self.schedule(round, SealStep::Precommit, &mut actions);
            }
        }
        self.evaluate(&mut actions);
        actions
    }

    /// Handles a proposal. `valid` is the host's verdict on the proposed seal's contents (the
    /// host calls this only once it has the contents and has checked them). Proposals from
    /// anyone but the round's proposer, or with a bad signature, are ignored.
    pub fn on_proposal(&mut self, proposal: SealProposal, valid: bool) -> Vec<SealAction> {
        let mut actions = Vec::new();
        if self.decided.is_some()
            || proposal.epoch != self.committee.epoch
            || proposal.proposer != self.proposer(proposal.round)
            || proposal.valid_round.is_some_and(|vr| vr >= proposal.round)
            || proposal.round > self.round.saturating_add(MAX_PROPOSAL_ROUNDS_AHEAD)
            || self.is_pruned_past_round(proposal.round)
        {
            return actions;
        }
        if let Some(existing) = self.proposals.get(&proposal.round) {
            if existing.proposal.seal_id == proposal.seal_id
                && existing.proposal.valid_round == proposal.valid_round
            {
                return actions;
            }
            if proposal.verify_signature(&self.chain, &self.committee) {
                actions.push(SealAction::Equivocation(SealEquivocation::Proposal {
                    first: existing.proposal.clone(),
                    second: proposal,
                }));
            }
            return actions;
        }
        if !proposal.verify_signature(&self.chain, &self.committee) {
            return actions;
        }
        if self.me == Some(proposal.proposer) {
            self.proposed
                .entry(proposal.round)
                .or_insert((proposal.valid_round, proposal.seal_id));
        }
        self.proposals
            .insert(proposal.round, ProposalEntry { proposal, valid });
        self.evaluate(&mut actions);
        actions
    }

    /// Accepts a verified [`PolkaCertificate`] justifying a prior round's prevote quorum even when
    /// `certificate.round < self.round - 2` (`C-03`), allowing unlocked or older-locked validators
    /// to unlock and prevote a re-proposed seal without epoch livelock.
    pub fn on_polka_certificate(&mut self, certificate: PolkaCertificate) -> Vec<SealAction> {
        let mut actions = Vec::new();
        if self.decided.is_some() || !certificate.verify(&self.chain, &self.committee) {
            return actions;
        }
        let round = certificate.round;
        let seal_id = certificate.seal_id;
        self.record_verified_polka(round, seal_id, Some(certificate));
        self.evaluate(&mut actions);
        actions
    }

    /// Handles a proposal together with an optional [`PolkaCertificate`] justifying
    /// `proposal.valid_round` (`C-03`).
    pub fn on_proposal_with_polka(
        &mut self,
        proposal: SealProposal,
        valid: bool,
        polka: Option<PolkaCertificate>,
    ) -> Vec<SealAction> {
        let mut actions = Vec::new();
        if let Some(cert) = polka {
            actions.extend(self.on_polka_certificate(cert));
        }
        actions.extend(self.on_proposal(proposal, valid));
        actions
    }

    /// Handles a prevote or precommit, including this validator's own once the host has signed
    /// it. Votes from non-members, or with a bad signature, are ignored.
    pub fn on_vote(&mut self, vote: SealVote) -> Vec<SealAction> {
        let mut actions = Vec::new();
        if self.decided.is_some()
            || vote.epoch != self.committee.epoch
            || self.is_pruned_past_round_for(vote.round, vote.kind)
        {
            return actions;
        }
        let key = (vote.round, vote.kind);
        if let Some(existing) = self
            .votes
            .get(&key)
            .and_then(|set| set.votes.get(&vote.validator))
        {
            if existing.seal_id == vote.seal_id
                && existing.state_root == vote.state_root
                && existing.reported_unix == vote.reported_unix
                && existing.wide_state_commitment == vote.wide_state_commitment
            {
                return actions;
            }
            if vote.verify(&self.chain, &self.committee).is_some() {
                let first = SealVote {
                    epoch: vote.epoch,
                    round: vote.round,
                    kind: vote.kind,
                    seal_id: existing.seal_id,
                    state_root: existing.state_root,
                    validator: vote.validator,
                    signature: existing.signature.clone(),
                    reported_unix: existing.reported_unix,
                    wide_state_commitment: existing.wide_state_commitment,
                };
                actions.push(SealAction::Equivocation(SealEquivocation::Vote {
                    first,
                    second: vote,
                }));
            }
            return actions;
        }
        // Check policy BEFORE expensive ML-DSA-65 signature verification.
        if vote.kind == SealVoteKind::Precommit
            && !vote.matches_policy(self.require_clock_samples, self.commitment_width)
        {
            return actions;
        }
        let Some(weight) = vote.verify(&self.chain, &self.committee) else {
            return actions;
        };
        if vote.round > self.round && !self.admit_future_round(&vote.validator, vote.round) {
            return actions;
        }
        if self.me == Some(vote.validator) && self.signed.contains_key(&key) {
            self.record_signed_vote_metadata(
                vote.round,
                vote.kind,
                vote.reported_unix,
                vote.wide_state_commitment,
            );
        }
        let highest = self.highest_round.entry(vote.validator).or_insert(0);
        *highest = (*highest).max(vote.round);
        self.votes.entry(key).or_default().insert(
            vote.validator,
            StoredVote {
                seal_id: vote.seal_id,
                state_root: vote.state_root,
                reported_unix: vote.reported_unix,
                wide_state_commitment: vote.wide_state_commitment,
                signature: vote.signature,
            },
            weight,
        );
        if vote.kind == SealVoteKind::Prevote
            && let Some(sid) = vote.seal_id
        {
            let threshold = u128::from(self.committee.quorum_threshold());
            if self.weight_for(vote.round, SealVoteKind::Prevote, &Some(sid)) >= threshold {
                self.record_verified_polka(vote.round, sid, None);
            }
        }
        self.evaluate(&mut actions);
        actions
    }

    /// Handles a timeout armed by an earlier [`SealAction::ScheduleTimeout`].
    pub fn on_timeout(&mut self, round: u32, step: SealStep) -> Vec<SealAction> {
        let mut actions = Vec::new();
        if self.decided.is_some() || !self.started || self.me.is_none() || round != self.round {
            return actions;
        }
        match step {
            SealStep::Propose if self.step == SealStep::Propose => {
                self.cast(SealVoteKind::Prevote, None, &mut actions);
                self.step = SealStep::Prevote;
            }
            SealStep::Prevote if self.step == SealStep::Prevote => {
                self.cast(SealVoteKind::Precommit, None, &mut actions);
                self.step = SealStep::Precommit;
            }
            SealStep::Precommit => {
                self.start_round(round.saturating_add(1), &mut actions);
            }
            SealStep::Propose | SealStep::Prevote | SealStep::Decided => return actions,
        }
        self.evaluate(&mut actions);
        actions
    }

    /// Accepts a certificate produced elsewhere (a node that fell behind learns the decision
    /// this way). Returns [`SealAction::Decided`] if the certificate verifies under this engine's
    /// clock and state-commitment width policy.
    pub fn on_certificate(&mut self, certificate: SealCertificate) -> Vec<SealAction> {
        if self.decided.is_some()
            || !certificate.verify_with_policy(
                &self.chain,
                &self.committee,
                self.require_clock_samples,
                self.commitment_width,
            )
        {
            return Vec::new();
        }
        self.step = SealStep::Decided;
        self.decided = Some(certificate.clone());
        vec![SealAction::Decided(certificate)]
    }
}
