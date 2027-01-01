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

//! Inside the engine: starting a round, casting this validator's vote, counting weight, and
//! deciding.

use super::*;
use alloc::vec::Vec;

/// Maximum distinct polka rounds retained in [`SealEngine::verified_polkas`] per epoch (`C-03`).
const MAX_VERIFIED_POLKA_ROUNDS: usize = 256;
/// Maximum full [`PolkaCertificate`]s cached in [`SealEngine::polka_certs`] for gossip re-emission.
const MAX_CACHED_POLKA_CERTS: usize = 8;

impl SealEngine {
    #[inline]
    pub(super) fn is_needed_valid_round(&self, round: u32) -> bool {
        self.locked.map(|(r, _)| r) == Some(round)
            || self.valid.map(|(r, _)| r) == Some(round)
            || self
                .proposals
                .values()
                .any(|entry| entry.proposal.valid_round == Some(round))
    }

    #[inline]
    pub(super) fn is_pruned_past_round(&self, round: u32) -> bool {
        let keep_floor = self.round.saturating_sub(2);
        round < keep_floor
            && self.locked.map(|(r, _)| r) != Some(round)
            && self.valid.map(|(r, _)| r) != Some(round)
    }

    /// Never prunes past-round `Prevote`s that justify any retained proposal's `valid_round`
    /// (`C-03`), so unlocked or older-locked nodes can still receive and verify `vr < round - 2`
    /// prevote quorums without permanent epoch livelock.
    #[inline]
    pub(super) fn is_pruned_past_round_for(&self, round: u32, kind: SealVoteKind) -> bool {
        let keep_floor = self.round.saturating_sub(2);
        if round >= keep_floor {
            return false;
        }
        if kind == SealVoteKind::Prevote {
            !self.is_needed_valid_round(round)
        } else {
            self.is_pruned_past_round(round)
        }
    }

    pub(super) fn has_verified_polka(&self, round: u32, seal_id: &Hash32) -> bool {
        let threshold = u128::from(self.committee.quorum_threshold());
        self.valid == Some((round, *seal_id))
            || self.locked == Some((round, *seal_id))
            || self
                .verified_polkas
                .get(&round)
                .is_some_and(|set| set.contains(seal_id))
            || self.weight_for(round, SealVoteKind::Prevote, &Some(*seal_id)) >= threshold
    }

    pub(super) fn build_polka_certificate(
        &self,
        round: u32,
        seal_id: Hash32,
    ) -> Option<PolkaCertificate> {
        let threshold = u128::from(self.committee.quorum_threshold());
        let set = self.votes.get(&(round, SealVoteKind::Prevote))?;
        if set.weight_for(&Some(seal_id)) < threshold {
            return None;
        }
        let mut signers: Vec<(u64, Address, &StoredVote)> = set
            .votes
            .iter()
            .filter(|(_, stored)| stored.seal_id == Some(seal_id))
            .filter_map(|(validator, stored)| {
                let member = self.committee.get_member(validator)?;
                Some((member.weight, *validator, stored))
            })
            .collect();
        signers.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut prevotes = Vec::new();
        let mut weight: u128 = 0;
        for (w, validator, stored) in signers {
            if weight >= threshold {
                break;
            }
            weight += u128::from(w);
            prevotes.push(SealPolkaVote {
                validator,
                state_root: stored.state_root,
                signature: stored.signature.clone(),
                reported_unix: stored.reported_unix,
                wide_state_commitment: stored.wide_state_commitment,
            });
        }
        (weight >= threshold).then_some(PolkaCertificate {
            epoch: self.committee.epoch,
            round,
            seal_id,
            prevotes,
        })
    }

    pub(super) fn record_verified_polka(
        &mut self,
        round: u32,
        seal_id: Hash32,
        cert: Option<PolkaCertificate>,
    ) {
        self.verified_polkas
            .entry(round)
            .or_default()
            .insert(seal_id);
        while self.verified_polkas.len() > MAX_VERIFIED_POLKA_ROUNDS {
            let evict_r = self
                .verified_polkas
                .keys()
                .copied()
                .find(|&r| !self.is_needed_valid_round(r));
            let Some(r) = evict_r else {
                break;
            };
            self.verified_polkas.remove(&r);
        }
        let cert = cert.or_else(|| self.build_polka_certificate(round, seal_id));
        if let Some(c) = cert {
            self.polka_certs.insert((round, seal_id), c);
            while self.polka_certs.len() > MAX_CACHED_POLKA_CERTS {
                let evict_key = self
                    .polka_certs
                    .keys()
                    .copied()
                    .find(|&(r, _)| !self.is_needed_valid_round(r));
                let Some(k) = evict_key else {
                    break;
                };
                self.polka_certs.remove(&k);
            }
        }
    }

    pub(super) fn schedule(&self, round: u32, step: SealStep, actions: &mut Vec<SealAction>) {
        actions.push(SealAction::ScheduleTimeout {
            round,
            step,
            after_ms: self.timeouts.for_step(step, round),
        });
    }

    pub(super) fn start_round(&mut self, round: u32, actions: &mut Vec<SealAction>) {
        if round < self.round {
            return;
        }
        self.round = round;
        self.step = SealStep::Propose;
        // Prune proposals strictly below `round - 2`, always retaining locked/valid rounds and
        // any `valid_round` prevote sets referenced by retained proposals (`C-03`). Verified polka
        // summaries stay retained in `verified_polkas` across round advances in the active epoch.
        let keep_round = round.saturating_sub(2);
        let locked_r = self.locked.map(|(r, _)| r);
        let valid_r = self.valid.map(|(r, _)| r);
        self.proposals
            .retain(|&r, _| r >= keep_round || locked_r == Some(r) || valid_r == Some(r));
        let needed_prevote_rounds: BTreeSet<u32> = self
            .proposals
            .values()
            .filter_map(|entry| entry.proposal.valid_round)
            .chain(locked_r)
            .chain(valid_r)
            .collect();
        self.votes.retain(|&(r, kind), _| {
            r >= keep_round
                || locked_r == Some(r)
                || valid_r == Some(r)
                || (kind == SealVoteKind::Prevote && needed_prevote_rounds.contains(&r))
        });
        // H-3 & HIGH-01: Keep only the highest signed/proposed round so `signed` and `proposed`
        // stay bounded while never rolling back `resume()` or allowing proposal equivocation.
        if let Some(keep_floor) = self
            .signed
            .keys()
            .map(|(r, _)| *r)
            .chain(self.proposed.keys().copied())
            .max()
        {
            self.signed.retain(|&(r, _), _| r >= keep_floor);
            self.signed_metadata
                .retain(|k, _| self.signed.contains_key(k));
            self.proposed.retain(|&r, _| r >= keep_floor);
        }
        self.prevote_timeout_armed.retain(|r| *r >= round);
        self.precommit_timeout_armed.retain(|r| *r >= round);
        self.quorum_prevote_handled.retain(|r| *r >= round);
        for rounds in self.future_rounds.values_mut() {
            rounds.retain(|r| *r > round);
        }
        self.future_rounds.retain(|_, rounds| !rounds.is_empty());
        let Some(me) = self.me else {
            return;
        };
        if self.proposer(round) == me && !self.proposals.contains_key(&round) {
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
        self.schedule(round, SealStep::Propose, actions);
    }

    /// Emits a vote for the current round unless this validator already signed a different one
    /// for the same round and step (which it must never do).
    pub(super) fn cast(
        &mut self,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
        actions: &mut Vec<SealAction>,
    ) {
        if self.me.is_none() {
            return;
        }
        let key = (self.round, kind);
        match self.signed.get(&key) {
            Some(previous) if *previous != seal_id => return,
            _ => {}
        }
        let cur_round = self.round;
        self.signed.retain(|&(r, _), _| r >= cur_round);
        self.signed.insert(key, seal_id);
        self.signed_metadata
            .retain(|k, _| self.signed.contains_key(k));
        // Atomically persist V3 vote metadata (`reported_unix`, `wide_state_commitment`) inside
        // `signed_metadata` BEFORE emitting `SealAction::Vote` so a host crash between signing
        // and `on_vote` cannot cause self-equivocation on restart.
        let pending_unix = self.pending_reported_unix;
        let pending_wide = self.pending_wide_state_commitment;
        self.record_signed_vote_metadata(cur_round, kind, pending_unix, pending_wide);
        actions.push(SealAction::Vote {
            round: self.round,
            kind,
            seal_id,
        });
    }

    /// Decides whether to hold `validator`'s vote for a round ahead of ours, keeping only its
    /// latest [`MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR`] future rounds.
    pub(super) fn admit_future_round(&mut self, validator: &Address, round: u32) -> bool {
        let weight = self
            .committee
            .get_member(validator)
            .map_or(0, |member| member.weight);
        let rounds = self.future_rounds.entry(*validator).or_default();
        if rounds.contains(&round) {
            return true;
        }
        if rounds.len() >= MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR
            && let Some(&oldest) = rounds.iter().next()
        {
            if round < oldest {
                return false;
            }
            rounds.remove(&oldest);
            for kind in [SealVoteKind::Prevote, SealVoteKind::Precommit] {
                if let Some(set) = self.votes.get_mut(&(oldest, kind)) {
                    set.remove(validator, weight);
                }
            }
        }
        rounds.insert(round);
        true
    }

    pub(super) fn weight_for(
        &self,
        round: u32,
        kind: SealVoteKind,
        seal_id: &Option<Hash32>,
    ) -> u128 {
        self.votes
            .get(&(round, kind))
            .map_or(0, |set| set.weight_for(seal_id))
    }

    pub(super) fn total_weight_in(&self, round: u32, kind: SealVoteKind) -> u128 {
        self.votes.get(&(round, kind)).map_or(0, |set| set.total)
    }

    /// A seal that has a quorum of precommits in some round, with the smallest certificate.
    pub(super) fn find_decision(&self) -> Option<SealCertificate> {
        let threshold = u128::from(self.committee.quorum_threshold());
        for ((round, kind), set) in &self.votes {
            if *kind != SealVoteKind::Precommit {
                continue;
            }
            let Some(seal_id) = set
                .weight_for
                .iter()
                .find_map(|(id, weight)| id.filter(|_| *weight >= threshold))
            else {
                continue;
            };
            let mut signers: Vec<(u64, Address, &StoredVote)> = set
                .votes
                .iter()
                .filter(|(_, stored)| stored.seal_id == Some(seal_id))
                .filter_map(|(validator, stored)| {
                    let member = self.committee.get_member(validator)?;
                    Some((member.weight, *validator, stored))
                })
                .collect();
            signers.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            let mut precommits = Vec::new();
            let mut weight: u128 = 0;
            for (w, validator, stored) in signers {
                if weight >= threshold {
                    break;
                }
                weight += u128::from(w);
                precommits.push(SealPrecommit {
                    validator,
                    state_root: stored.state_root,
                    signature: stored.signature.clone(),
                    reported_unix: stored.reported_unix,
                    wide_state_commitment: stored.wide_state_commitment,
                });
            }
            if weight >= threshold {
                return Some(SealCertificate {
                    epoch: self.committee.epoch,
                    round: *round,
                    seal_id,
                    precommits,
                });
            }
        }
        None
    }

    /// The highest round above ours in which members holding more than a third of the weight
    /// have voted. At least one of them is honest, so that round has really begun.
    pub(super) fn round_to_skip_to(&self) -> Option<u32> {
        let total = u128::from(self.committee.total_weight());
        let mut ahead: Vec<(u32, u64)> = self
            .highest_round
            .iter()
            .filter(|(_, round)| **round > self.round)
            .filter_map(|(validator, round)| {
                Some((*round, self.committee.get_member(validator)?.weight))
            })
            .collect();
        ahead.sort_by_key(|(round, _)| core::cmp::Reverse(*round));
        let mut weight = 0u128;
        for (round, w) in ahead {
            weight += u128::from(w);
            if weight * 3 > total {
                return Some(round);
            }
        }
        None
    }

    /// Applies every rule of the algorithm that the current state enables, until none does.
    pub(super) fn evaluate(&mut self, actions: &mut Vec<SealAction>) {
        loop {
            if self.decided.is_some() {
                return;
            }
            if let Some(certificate) = self.find_decision() {
                self.step = SealStep::Decided;
                self.decided = Some(certificate.clone());
                actions.push(SealAction::Decided(certificate));
                return;
            }
            if !self.started || self.me.is_none() {
                return;
            }
            if let Some(round) = self.round_to_skip_to() {
                self.start_round(round, actions);
                continue;
            }

            let round = self.round;
            let threshold = u128::from(self.committee.quorum_threshold());
            let proposal = self.proposals.get(&round).map(|entry| {
                (
                    entry.proposal.seal_id,
                    entry.proposal.valid_round,
                    entry.valid,
                )
            });

            // A proposal arrives while we wait for one: prevote it, or nil.
            if self.step == SealStep::Propose
                && let Some((seal_id, valid_round, valid)) = proposal
                && valid_round.is_none_or(|vr| self.has_verified_polka(vr, &seal_id))
            {
                let lock_allows = match (self.locked, valid_round) {
                    (None, _) => true,
                    (Some((_, locked_id)), None) => locked_id == seal_id,
                    (Some((locked_round, locked_id)), Some(vr)) => {
                        locked_round <= vr || locked_id == seal_id
                    }
                };
                let choice = (valid && lock_allows).then_some(seal_id);
                self.cast(SealVoteKind::Prevote, choice, actions);
                self.step = SealStep::Prevote;
                continue;
            }

            // A quorum has prevoted something: don't wait for the rest forever.
            if self.step == SealStep::Prevote
                && self.total_weight_in(round, SealVoteKind::Prevote) >= threshold
                && self.prevote_timeout_armed.insert(round)
            {
                self.schedule(round, SealStep::Prevote, actions);
            }

            // A quorum has prevoted the round's valid proposal: lock and precommit it.
            if matches!(self.step, SealStep::Prevote | SealStep::Precommit)
                && !self.quorum_prevote_handled.contains(&round)
                && let Some((seal_id, _, true)) = proposal
                && self.has_verified_polka(round, &seal_id)
            {
                self.quorum_prevote_handled.insert(round);
                self.valid = Some((round, seal_id));
                self.record_verified_polka(round, seal_id, None);
                if self.step == SealStep::Prevote {
                    self.locked = Some((round, seal_id));
                    self.cast(SealVoteKind::Precommit, Some(seal_id), actions);
                    self.step = SealStep::Precommit;
                }
                continue;
            }

            // A quorum has prevoted nil: this round can't decide.
            if self.step == SealStep::Prevote
                && self.weight_for(round, SealVoteKind::Prevote, &None) >= threshold
            {
                self.cast(SealVoteKind::Precommit, None, actions);
                self.step = SealStep::Precommit;
                continue;
            }

            // A quorum has precommitted without agreeing: move on after a short wait.
            if self.total_weight_in(round, SealVoteKind::Precommit) >= threshold
                && self.precommit_timeout_armed.insert(round)
            {
                self.schedule(round, SealStep::Precommit, actions);
            }
            return;
        }
    }
}
