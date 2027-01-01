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

//! Tests for [`super::SealEngine`]: a small simulated network of validators with real keys,
//! which can lose validators, split, reorder messages and contain a faulty member.

use std::collections::{BTreeSet, VecDeque};

use xcr_crypto::{Keypair, SignatureScheme, domain_hash};
use xcr_primitives::{Address, EpochId, Hash32};

use super::*;
use crate::{QuorumCommittee, QuorumMember};

const CHAIN: ChainDomain = ChainDomain::new("xcr-seal-test", Hash32::ZERO);
const EPOCH: EpochId = EpochId(7);

fn keypair(i: usize) -> Keypair {
    let mut seed = [0u8; 32];
    seed[0] = i as u8 + 1;
    seed[31] = 0xA5;
    Keypair::from_seed(SignatureScheme::Ed25519, seed)
}

fn seal(tag: &str) -> Hash32 {
    domain_hash("XCR.TEST.SEAL", &[tag.as_bytes()])
}

fn committee_of(keys: &[Keypair], weights: &[u64]) -> QuorumCommittee {
    let members = keys
        .iter()
        .zip(weights)
        .map(|(kp, weight)| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: *weight,
            wan_rtt_ms: 20,
        })
        .collect();
    QuorumCommittee::new(EPOCH, members)
}

fn sign_vote(
    kp: &mut Keypair,
    round: u32,
    kind: SealVoteKind,
    seal_id: Option<Hash32>,
) -> SealVote {
    let msg = seal_vote_message(&CHAIN, EPOCH, round, kind, seal_id.as_ref(), &Hash32::ZERO);
    SealVote {
        epoch: EPOCH,
        round,
        kind,
        seal_id,
        state_root: Hash32::ZERO,
        validator: kp.address(),
        signature: kp.sign(msg.as_bytes()).to_bytes(),
        reported_unix: None,
        wide_state_commitment: None,
    }
}

fn sign_proposal(
    kp: &mut Keypair,
    round: u32,
    valid_round: Option<u32>,
    seal_id: Hash32,
) -> SealProposal {
    let msg = seal_proposal_message(&CHAIN, EPOCH, round, valid_round, &seal_id);
    SealProposal {
        epoch: EPOCH,
        round,
        valid_round,
        seal_id,
        proposer: kp.address(),
        signature: kp.sign(msg.as_bytes()).to_bytes(),
    }
}

#[derive(Clone, Debug)]
enum Wire {
    Proposal(SealProposal),
    Vote(SealVote),
    /// A validator that decides announces the certified seal, as the node does.
    Certificate(SealCertificate),
}

/// A simulated network. Honest validators run a [`SealEngine`]; a validator whose engine is
/// `None` is driven by the test (a faulty or silent member).
struct Sim {
    keys: Vec<Keypair>,
    committee: QuorumCommittee,
    engines: Vec<Option<SealEngine>>,
    online: Vec<bool>,
    /// Network side of each validator. Messages between different sides are held until `heal`.
    side: Vec<u8>,
    queue: VecDeque<(usize, Wire)>,
    held: Vec<(usize, Wire)>,
    timers: Vec<(u64, usize, u32, SealStep)>,
    now: u64,
    decided: Vec<Option<SealCertificate>>,
    evidence: Vec<SealEquivocation>,
    cast: Vec<Vec<(u32, SealVoteKind, Option<Hash32>)>>,
    invalid: BTreeSet<Hash32>,
    /// What each validator has already received (it relays a message the first time only).
    seen: Vec<BTreeSet<Hash32>>,
    /// Pseudo-random delivery order when set.
    shuffle: Option<u64>,
    highest_round: u32,
}

impl Sim {
    fn new(weights: &[u64], faulty: &[usize]) -> Self {
        let keys: Vec<Keypair> = (0..weights.len()).map(keypair).collect();
        let committee = committee_of(&keys, weights);
        let seed = seal("proposer-seed");
        let engines = keys
            .iter()
            .enumerate()
            .map(|(i, kp)| {
                (!faulty.contains(&i)).then(|| {
                    SealEngine::new(
                        CHAIN,
                        committee.clone(),
                        &seed,
                        Some(kp.address()),
                        SealTimeouts::default(),
                    )
                    .expect("engine")
                })
            })
            .collect();
        let n = weights.len();
        Self {
            keys,
            committee,
            engines,
            online: vec![true; n],
            side: vec![0; n],
            queue: VecDeque::new(),
            held: Vec::new(),
            timers: Vec::new(),
            now: 0,
            decided: vec![None; n],
            evidence: Vec::new(),
            cast: vec![Vec::new(); n],
            invalid: BTreeSet::new(),
            seen: vec![BTreeSet::new(); n],
            shuffle: None,
            highest_round: 0,
        }
    }

    fn n(&self) -> usize {
        self.keys.len()
    }

    fn addr(&self, i: usize) -> Address {
        self.keys[i].address()
    }

    fn index_of(&self, address: &Address) -> usize {
        (0..self.n())
            .find(|i| self.addr(*i) == *address)
            .expect("member")
    }

    /// The validator whose turn it is to propose in `round`.
    fn proposer(&self, round: u32) -> usize {
        let any = self.engines.iter().flatten().next().expect("an engine");
        self.index_of(&any.proposer(round))
    }

    fn next_random(&mut self) -> u64 {
        let state = self.shuffle.as_mut().expect("shuffle on");
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn start_all(&mut self) {
        for i in 0..self.n() {
            self.start(i);
        }
    }

    fn start(&mut self, i: usize) {
        if !self.online[i] {
            return;
        }
        if let Some(engine) = self.engines[i].as_mut() {
            let actions = engine.start();
            self.apply(i, actions);
        }
    }

    fn send(&mut self, from: usize, to: usize, wire: Wire) {
        if self.side[from] != self.side[to] {
            self.held.push((to, wire));
        } else {
            self.queue.push_back((to, wire));
        }
    }

    fn broadcast(&mut self, from: usize, wire: Wire) {
        for to in 0..self.n() {
            self.send(from, to, wire.clone());
        }
    }

    fn split(&mut self, sides: &[u8]) {
        self.side = sides.to_vec();
    }

    fn heal(&mut self) {
        self.side = vec![0; self.n()];
        for (to, wire) in std::mem::take(&mut self.held) {
            self.queue.push_back((to, wire));
        }
    }

    fn apply(&mut self, node: usize, actions: Vec<SealAction>) {
        for action in actions {
            match action {
                SealAction::Propose {
                    round,
                    valid_round,
                    seal_id,
                } => {
                    let id = seal_id.unwrap_or_else(|| seal(&format!("seal-{node}-{round}")));
                    let proposal = sign_proposal(&mut self.keys[node], round, valid_round, id);
                    self.broadcast(node, Wire::Proposal(proposal));
                }
                SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                } => {
                    self.highest_round = self.highest_round.max(round);
                    self.cast[node].push((round, kind, seal_id));
                    let vote = sign_vote(&mut self.keys[node], round, kind, seal_id);
                    self.broadcast(node, Wire::Vote(vote));
                }
                SealAction::ScheduleTimeout {
                    round,
                    step,
                    after_ms,
                } => self.timers.push((self.now + after_ms, node, round, step)),
                SealAction::Decided(certificate) => {
                    assert!(certificate.verify(&CHAIN, &self.committee));
                    self.decided[node] = Some(certificate.clone());
                    self.broadcast(node, Wire::Certificate(certificate));
                }
                SealAction::Equivocation(evidence) => {
                    assert!(evidence.verify(&CHAIN, &self.committee).is_some());
                    self.evidence.push(evidence);
                }
            }
        }
    }

    fn deliver(&mut self, to: usize, wire: Wire) {
        if !self.online[to] || self.engines[to].is_none() {
            return;
        }
        let mut bytes = Vec::new();
        match &wire {
            Wire::Proposal(proposal) => proposal.encode_into(&mut bytes),
            Wire::Vote(vote) => vote.encode_into(&mut bytes),
            Wire::Certificate(certificate) => certificate.encode_into(&mut bytes),
        }
        if !self.seen[to].insert(domain_hash("XCR.TEST.WIRE", &[&bytes])) {
            return;
        }
        let engine = self.engines[to].as_mut().expect("checked");
        let actions = match wire.clone() {
            Wire::Proposal(proposal) => {
                let valid = !self.invalid.contains(&proposal.seal_id);
                engine.on_proposal(proposal, valid)
            }
            Wire::Vote(vote) => engine.on_vote(vote),
            Wire::Certificate(certificate) => engine.on_certificate(certificate),
        };
        self.apply(to, actions);
        // Gossip: pass on what was new to this validator.
        for other in (0..self.n()).filter(|other| *other != to) {
            self.send(to, other, wire.clone());
        }
    }

    /// Every honest online validator re-sends what it holds for its current round.
    fn regossip(&mut self) {
        for from in self.honest_online() {
            let (proposal, votes) = self.engines[from]
                .as_ref()
                .expect("honest")
                .gossip_messages();
            for wire in proposal
                .into_iter()
                .map(Wire::Proposal)
                .chain(votes.into_iter().map(Wire::Vote))
            {
                for to in (0..self.n()).filter(|to| *to != from) {
                    self.send(from, to, wire.clone());
                }
            }
        }
    }

    /// Delivers one message, or if none is waiting fires the next timeout. `false` when the
    /// network is completely idle.
    fn step(&mut self) -> bool {
        if !self.queue.is_empty() {
            let index = if self.shuffle.is_some() {
                (self.next_random() % self.queue.len() as u64) as usize
            } else {
                0
            };
            let (to, wire) = self.queue.remove(index).expect("in range");
            self.deliver(to, wire);
            return true;
        }
        let Some(position) = (0..self.timers.len()).min_by_key(|i| self.timers[*i].0) else {
            return false;
        };
        let (due, node, round, step) = self.timers.remove(position);
        self.now = self.now.max(due);
        if self.online[node]
            && let Some(engine) = self.engines[node].as_mut()
        {
            let actions = engine.on_timeout(round, step);
            self.apply(node, actions);
        }
        true
    }

    fn honest_online(&self) -> Vec<usize> {
        (0..self.n())
            .filter(|i| self.online[*i] && self.engines[*i].is_some())
            .collect()
    }

    fn all_decided(&self) -> bool {
        self.honest_online()
            .iter()
            .all(|i| self.decided[*i].is_some())
    }

    /// Runs until every honest online validator has decided, or `max_steps` pass.
    fn run(&mut self, max_steps: usize) -> bool {
        for _ in 0..max_steps {
            if self.all_decided() {
                return true;
            }
            if !self.step() {
                break;
            }
        }
        self.all_decided()
    }

    /// Runs for `steps` events whatever happens.
    fn run_for(&mut self, steps: usize) {
        for _ in 0..steps {
            if !self.step() {
                break;
            }
        }
    }

    /// Every decision reached so far is for the same seal; returns it.
    fn agreed_seal(&self) -> Option<Hash32> {
        let ids: BTreeSet<Hash32> = self.decided.iter().flatten().map(|c| c.seal_id).collect();
        assert!(
            ids.len() <= 1,
            "validators decided different seals: {ids:?}"
        );
        ids.into_iter().next()
    }
}

#[test]
fn four_honest_validators_decide_in_the_first_round() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    sim.start_all();
    assert!(sim.run(10_000));
    let proposer = sim.proposer(0);
    assert_eq!(sim.agreed_seal(), Some(seal(&format!("seal-{proposer}-0"))));
    for certificate in sim.decided.iter().flatten() {
        assert_eq!(certificate.round, 0);
        assert!(certificate.verify(&CHAIN, &sim.committee));
        // The smallest certificate that reaches the threshold: three of four equal members.
        assert_eq!(certificate.precommits.len(), 3);
    }
    assert!(sim.evidence.is_empty());
}

#[test]
fn an_offline_proposer_costs_one_round() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let first = sim.proposer(0);
    sim.online[first] = false;
    sim.start_all();
    assert!(sim.run(10_000));
    let second = sim.proposer(1);
    assert_ne!(first, second);
    assert_eq!(sim.agreed_seal(), Some(seal(&format!("seal-{second}-1"))));
    assert!(sim.decided.iter().flatten().all(|c| c.round == 1));
}

/// Proves CLAIM-SAFE-12.
/// XCR-18: the quorum never steps down. With half the committee gone the survivors vote, hear
/// no quorum and wait: there is no timer that lets them seal on their own, however long the
/// outage lasts. Sealing resumes when enough weight returns.
#[test]
fn survivors_below_quorum_never_seal() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    sim.online[2] = false;
    sim.online[3] = false;
    sim.start_all();
    sim.run_for(5_000);
    assert!(sim.decided.iter().all(Option::is_none));
    // Nothing is left to happen: no message in flight and no timeout armed.
    assert!(!sim.step());
    for i in [0, 1] {
        let engine = sim.engines[i].as_ref().expect("engine");
        assert_eq!(engine.round(), 0);
        assert!(engine.decided().is_none());
    }

    sim.online[2] = true;
    sim.start(2);
    sim.regossip();
    assert!(sim.run(20_000));
    assert!(sim.agreed_seal().is_some());
    assert!(sim.decided[..3].iter().all(Option::is_some));
    assert!(sim.decided[3].is_none());
}

#[test]
fn quorum_is_by_weight_not_by_head_count() {
    // Total 9, threshold 7. Three small members (3) can't seal without the heavy ones.
    let mut sim = Sim::new(&[3, 3, 1, 1, 1], &[]);
    sim.online[0] = false;
    sim.online[1] = false;
    sim.start_all();
    sim.run_for(3_000);
    assert!(sim.decided.iter().all(Option::is_none));

    // Both heavy members and one small one (7) can.
    let mut sim = Sim::new(&[3, 3, 1, 1, 1], &[]);
    sim.online[3] = false;
    sim.online[4] = false;
    sim.start_all();
    assert!(sim.run(20_000));
    let certificate = sim.decided[0].clone().expect("decided");
    assert_eq!(certificate.precommits.len(), 3);
}

#[test]
fn a_single_validator_committee_seals_alone() {
    let mut sim = Sim::new(&[5], &[]);
    sim.start_all();
    assert!(sim.run(100));
    assert_eq!(
        sim.decided[0].as_ref().expect("decided").precommits.len(),
        1
    );
}

#[test]
fn a_split_network_seals_nothing_until_it_heals() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    sim.split(&[0, 0, 1, 1]);
    sim.start_all();
    sim.run_for(3_000);
    assert!(sim.decided.iter().all(Option::is_none));
    sim.heal();
    assert!(sim.run(50_000));
    assert!(sim.agreed_seal().is_some());
    assert!(sim.decided.iter().all(Option::is_some));
}

/// A proposer that shows different seals to different validators can't get both certified.
#[test]
fn an_equivocating_proposer_cannot_split_the_committee() {
    let probe = Sim::new(&[1, 1, 1, 1], &[]);
    let faulty = probe.proposer(0);
    let mut sim = Sim::new(&[1, 1, 1, 1], &[faulty]);
    sim.start_all();
    let honest = sim.honest_online();
    let a = sign_proposal(&mut sim.keys[faulty], 0, None, seal("fork-a"));
    let b = sign_proposal(&mut sim.keys[faulty], 0, None, seal("fork-b"));
    sim.send(faulty, honest[0], Wire::Proposal(a.clone()));
    sim.send(faulty, honest[1], Wire::Proposal(a.clone()));
    sim.send(faulty, honest[2], Wire::Proposal(b.clone()));
    // The faulty member also votes for both.
    for id in [seal("fork-a"), seal("fork-b")] {
        for kind in [SealVoteKind::Prevote, SealVoteKind::Precommit] {
            let vote = sign_vote(&mut sim.keys[faulty], 0, kind, Some(id));
            let targets = if id == seal("fork-a") {
                [honest[0], honest[1]]
            } else {
                [honest[2], honest[2]]
            };
            for to in targets {
                sim.send(faulty, to, Wire::Vote(vote.clone()));
            }
        }
    }
    assert!(sim.run(50_000));
    // Whatever was decided, all three honest validators decided the same seal...
    sim.agreed_seal().expect("decided");
    assert_eq!(sim.decided.iter().flatten().count(), 3);
    // ...and the gossip that carried both versions around exposed the faulty member.
    assert!(!sim.evidence.is_empty());
    for evidence in &sim.evidence {
        assert_eq!(
            evidence.verify(&CHAIN, &sim.committee),
            Some(sim.addr(faulty))
        );
    }

    // Anyone shown both proposals holds proof against the proposer.
    let mut fresh = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        None,
        SealTimeouts::default(),
    )
    .expect("engine");
    assert!(fresh.on_proposal(a, true).is_empty());
    let actions = fresh.on_proposal(b, true);
    let [SealAction::Equivocation(evidence)] = actions.as_slice() else {
        panic!("expected evidence, got {actions:?}");
    };
    assert_eq!(
        evidence.verify(&CHAIN, &sim.committee),
        Some(sim.addr(faulty))
    );
    // A decided engine ignores further traffic.
    let mut done = sim.engines[honest[0]].clone().expect("engine");
    assert!(
        done.on_timeout(done.round(), SealStep::Precommit)
            .is_empty()
    );
}

/// One validator's engine driven by hand: the test plays every other member of the committee.
struct Driver {
    engine: SealEngine,
    me: usize,
    keys: Vec<Keypair>,
    /// Members other than `me`.
    others: Vec<usize>,
    votes: Vec<(u32, SealVoteKind, Option<Hash32>)>,
    decided: Option<SealCertificate>,
}

impl Driver {
    /// A committee of `n` equal members; this validator proposes only in round `n - 1`.
    fn new(n: usize) -> Self {
        let keys: Vec<Keypair> = (0..n).map(keypair).collect();
        let committee = committee_of(&keys, &vec![1; n]);
        let seed = seal("proposer-seed");
        let probe = SealEngine::new(
            CHAIN,
            committee.clone(),
            &seed,
            None,
            SealTimeouts::default(),
        )
        .expect("engine");
        let last = probe.proposer(n as u32 - 1);
        let me = keys
            .iter()
            .position(|kp| kp.address() == last)
            .expect("member");
        let engine = SealEngine::new(CHAIN, committee, &seed, Some(last), SealTimeouts::default())
            .expect("engine");
        let others = (0..n).filter(|i| *i != me).collect();
        let mut driver = Self {
            engine,
            me,
            keys,
            others,
            votes: Vec::new(),
            decided: None,
        };
        let actions = driver.engine.start();
        driver.absorb(actions);
        driver
    }

    /// Signs and feeds back this validator's own votes, as the host would.
    fn absorb(&mut self, actions: Vec<SealAction>) {
        let mut pending: VecDeque<SealAction> = actions.into();
        while let Some(action) = pending.pop_front() {
            match action {
                SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                } => {
                    self.votes.push((round, kind, seal_id));
                    let vote = sign_vote(&mut self.keys[self.me], round, kind, seal_id);
                    pending.extend(self.engine.on_vote(vote));
                }
                SealAction::Decided(certificate) => self.decided = Some(certificate),
                _ => {}
            }
        }
    }

    fn proposer(&self, round: u32) -> usize {
        let address = self.engine.proposer(round);
        self.keys
            .iter()
            .position(|kp| kp.address() == address)
            .expect("member")
    }

    fn propose(&mut self, round: u32, valid_round: Option<u32>, id: Hash32) {
        let proposer = self.proposer(round);
        assert_ne!(proposer, self.me);
        let proposal = sign_proposal(&mut self.keys[proposer], round, valid_round, id);
        let actions = self.engine.on_proposal(proposal, true);
        self.absorb(actions);
    }

    /// `count` of the other members cast the same vote.
    fn others_vote(&mut self, count: usize, round: u32, kind: SealVoteKind, id: Option<Hash32>) {
        for i in self.others.clone().into_iter().take(count) {
            let vote = sign_vote(&mut self.keys[i], round, kind, id);
            let actions = self.engine.on_vote(vote);
            self.absorb(actions);
        }
    }

    fn timeout(&mut self, round: u32, step: SealStep) {
        let actions = self.engine.on_timeout(round, step);
        self.absorb(actions);
    }

    /// What this validator voted in `round`.
    fn my_vote(&self, round: u32, kind: SealVoteKind) -> Option<Option<Hash32>> {
        let cast: Vec<_> = self
            .votes
            .iter()
            .filter(|(r, k, _)| *r == round && *k == kind)
            .map(|(_, _, id)| *id)
            .collect();
        assert!(cast.len() <= 1, "voted twice in round {round}: {cast:?}");
        cast.first().copied()
    }

    /// The rest of the committee gives up on `round`, and this validator follows.
    fn abandon_round(&mut self, round: u32) {
        let quorum = self.others.len() - 1;
        self.others_vote(quorum, round, SealVoteKind::Precommit, None);
        self.timeout(round, SealStep::Precommit);
        assert_eq!(self.engine.round(), round + 1);
    }
}

/// The locking rules that make the protocol safe. A validator that has precommitted a seal keeps
/// voting only for that seal in later rounds, because it may already be certified somewhere. It
/// moves to another seal only on proof that a quorum prevoted that seal in a later round, which
/// can't exist if the first one was certified.
#[test]
fn a_lock_yields_only_to_a_later_prevote_quorum() {
    // Seven equal members: the quorum is five.
    let mut d = Driver::new(7);
    let (v0, v1, x, w) = (seal("v0"), seal("v1"), seal("x"), seal("w"));

    // Round 0: a quorum prevotes v0, so this validator locks on it and precommits it.
    d.propose(0, None, v0);
    assert_eq!(d.my_vote(0, SealVoteKind::Prevote), Some(Some(v0)));
    d.others_vote(4, 0, SealVoteKind::Prevote, Some(v0));
    assert_eq!(d.engine.locked(), Some((0, v0)));
    assert_eq!(d.my_vote(0, SealVoteKind::Precommit), Some(Some(v0)));
    // The others' precommits don't arrive in time and the round is abandoned.
    d.abandon_round(0);

    // Round 1: a different seal is proposed. Locked, so the prevote is nil.
    d.propose(1, None, v1);
    assert_eq!(d.my_vote(1, SealVoteKind::Prevote), Some(None));
    d.abandon_round(1);

    // Round 2: a seal is proposed with a claim that it had a prevote quorum in round 1. No such
    // quorum was seen, so the proposal isn't voted on at all, and the timeout prevotes nil.
    d.propose(2, Some(1), x);
    assert_eq!(d.my_vote(2, SealVoteKind::Prevote), None);
    d.timeout(2, SealStep::Propose);
    assert_eq!(d.my_vote(2, SealVoteKind::Prevote), Some(None));
    d.abandon_round(2);

    // Round 3: w is proposed. Still locked on v0: nil. The round is abandoned, and only then do
    // the others' prevotes for w arrive: a quorum did prevote w in round 3.
    d.propose(3, None, w);
    assert_eq!(d.my_vote(3, SealVoteKind::Prevote), Some(None));
    d.abandon_round(3);
    d.others_vote(5, 3, SealVoteKind::Prevote, Some(w));
    assert_eq!(
        d.engine.locked(),
        Some((0, v0)),
        "a past round never moves the lock by itself"
    );

    // Round 4: w is proposed again, citing its round-3 quorum, which is newer than the lock.
    // Now, and only now, this validator may prevote something other than v0.
    d.propose(4, Some(3), w);
    assert_eq!(d.my_vote(4, SealVoteKind::Prevote), Some(Some(w)));
    d.others_vote(4, 4, SealVoteKind::Prevote, Some(w));
    assert_eq!(d.engine.locked(), Some((4, w)));
    assert_eq!(d.my_vote(4, SealVoteKind::Precommit), Some(Some(w)));
    d.others_vote(4, 4, SealVoteKind::Precommit, Some(w));
    let certificate = d.decided.clone().expect("decided");
    assert_eq!((certificate.round, certificate.seal_id), (4, w));
    assert!(certificate.verify(&CHAIN, d.engine.committee()));

    // Across the whole run it never signed two votes for one round and step.
    let mut seen = BTreeSet::new();
    assert!(
        d.votes
            .iter()
            .all(|(round, kind, _)| seen.insert((*round, *kind)))
    );
}

/// A locked validator does prevote its own locked seal when that seal is proposed again.
#[test]
fn a_locked_validator_votes_again_for_its_locked_seal() {
    let mut d = Driver::new(7);
    let v0 = seal("v0");
    d.propose(0, None, v0);
    d.others_vote(4, 0, SealVoteKind::Prevote, Some(v0));
    assert_eq!(d.engine.locked(), Some((0, v0)));
    d.abandon_round(0);
    d.propose(1, Some(0), v0);
    assert_eq!(d.my_vote(1, SealVoteKind::Prevote), Some(Some(v0)));
    d.abandon_round(1);
    // Even when the proposer doesn't cite the earlier quorum.
    d.propose(2, None, v0);
    assert_eq!(d.my_vote(2, SealVoteKind::Prevote), Some(Some(v0)));
}

/// A proposer that has seen a prevote quorum for a seal proposes that seal again.
#[test]
fn a_proposer_re_proposes_the_seal_with_a_prevote_quorum() {
    let mut d = Driver::new(4);
    let v0 = seal("v0");
    d.propose(0, None, v0);
    d.others_vote(2, 0, SealVoteKind::Prevote, Some(v0));
    assert_eq!(d.engine.locked(), Some((0, v0)));
    d.abandon_round(0);
    d.timeout(1, SealStep::Propose);
    d.abandon_round(1);
    d.timeout(2, SealStep::Propose);
    // This validator proposes in round 3 (the last of four).
    d.others_vote(2, 2, SealVoteKind::Precommit, None);
    let actions = d.engine.on_timeout(2, SealStep::Precommit);
    assert!(
        actions.contains(&SealAction::Propose {
            round: 3,
            valid_round: Some(0),
            seal_id: Some(v0)
        }),
        "{actions:?}"
    );
}

#[test]
fn an_invalid_seal_is_never_certified() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let p0 = sim.proposer(0);
    sim.invalid.insert(seal(&format!("seal-{p0}-0")));
    sim.start_all();
    assert!(sim.run(50_000));
    let p1 = sim.proposer(1);
    assert_eq!(sim.agreed_seal(), Some(seal(&format!("seal-{p1}-1"))));
}

/// Random delivery order with one faulty member that equivocates constantly: honest validators
/// never certify two different seals, and always finish.
#[test]
fn agreement_holds_under_random_scheduling_with_a_faulty_member() {
    for run in 0..40u64 {
        let faulty = (run % 4) as usize;
        let mut sim = Sim::new(&[1, 1, 1, 1], &[faulty]);
        sim.shuffle = Some(0x9E37_79B9_7F4A_7C15 ^ (run + 1).wrapping_mul(0xD6E8_FEB8_6659_FD93));
        sim.start_all();
        let honest = sim.honest_online();
        for step in 0..60_000usize {
            if sim.all_decided() {
                break;
            }
            // For a while the faulty member sprays conflicting messages at random validators.
            if step < 400 && step % 3 == 0 {
                let round = (sim.next_random() % (u64::from(sim.highest_round) + 2)) as u32;
                let ids = [
                    Some(seal(&format!("seal-{}-{round}", sim.proposer(round)))),
                    Some(seal(&format!("byz-{}", sim.next_random() % 2))),
                    None,
                ];
                let id = ids[(sim.next_random() % 3) as usize];
                let kind = if sim.next_random().is_multiple_of(2) {
                    SealVoteKind::Prevote
                } else {
                    SealVoteKind::Precommit
                };
                let to = honest[(sim.next_random() % 3) as usize];
                let vote = sign_vote(&mut sim.keys[faulty], round, kind, id);
                sim.send(faulty, to, Wire::Vote(vote));
                if sim.proposer(round) == faulty {
                    let fork = seal(&format!("byz-{}", sim.next_random() % 2));
                    let proposal = sign_proposal(&mut sim.keys[faulty], round, None, fork);
                    let to = honest[(sim.next_random() % 3) as usize];
                    sim.send(faulty, to, Wire::Proposal(proposal));
                }
            }
            if !sim.step() {
                break;
            }
            sim.agreed_seal();
        }
        assert!(sim.all_decided(), "run {run} did not finish");
        assert!(sim.agreed_seal().is_some());
    }
}

#[test]
fn a_node_outside_the_committee_follows_the_votes_and_the_certificate() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let seed = seal("proposer-seed");
    let mut follower = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seed,
        None,
        SealTimeouts::default(),
    )
    .expect("engine");
    assert!(!follower.is_validator());
    assert!(follower.start().is_empty());
    sim.start_all();
    assert!(sim.run(10_000));
    let certificate = sim.decided[0].clone().expect("decided");

    // From the precommits themselves.
    let mut from_votes = follower.clone();
    let mut decided = None;
    for precommit in &certificate.precommits {
        let vote = SealVote {
            epoch: EPOCH,
            round: certificate.round,
            kind: SealVoteKind::Precommit,
            seal_id: Some(certificate.seal_id),
            state_root: precommit.state_root,
            validator: precommit.validator,
            signature: precommit.signature.clone(),
            reported_unix: precommit.reported_unix,
            wide_state_commitment: precommit.wide_state_commitment,
        };
        for action in from_votes.on_vote(vote) {
            if let SealAction::Decided(c) = action {
                decided = Some(c);
            }
        }
    }
    assert_eq!(decided.expect("decided").seal_id, certificate.seal_id);

    // Or from the finished certificate.
    let actions = follower.on_certificate(certificate.clone());
    assert_eq!(actions, vec![SealAction::Decided(certificate)]);
    assert_eq!(follower.step(), SealStep::Decided);
}

#[test]
fn a_certificate_must_carry_a_real_quorum() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    sim.start_all();
    assert!(sim.run(10_000));
    let good = sim.decided[0].clone().expect("decided");
    assert!(good.verify(&CHAIN, &sim.committee));

    // Round trip.
    let mut bytes = Vec::new();
    good.encode_into(&mut bytes);
    assert_eq!(bytes.len(), good.encoded_len());
    let mut pos = 0;
    assert_eq!(
        SealCertificate::decode_from(&bytes, &mut pos),
        Some(good.clone())
    );
    assert_eq!(pos, bytes.len());

    // Too little weight.
    let mut short = good.clone();
    short.precommits.pop();
    assert!(!short.verify(&CHAIN, &sim.committee));

    // One member counted twice.
    let mut doubled = short.clone();
    doubled.precommits.push(doubled.precommits[0].clone());
    assert!(!doubled.verify(&CHAIN, &sim.committee));

    // Another seal, round, chain or epoch.
    let mut other_seal = good.clone();
    other_seal.seal_id = seal("something else");
    assert!(!other_seal.verify(&CHAIN, &sim.committee));
    let mut other_round = good.clone();
    other_round.round += 1;
    assert!(!other_round.verify(&CHAIN, &sim.committee));
    assert!(!good.verify(
        &ChainDomain::new("another-chain", Hash32::ZERO),
        &sim.committee
    ));
    let mut other_epoch = good.clone();
    other_epoch.epoch = EpochId(EPOCH.0 + 1);
    assert!(!other_epoch.verify(&CHAIN, &sim.committee));

    // Prevotes are not precommits.
    let prevotes = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: good.seal_id,
        precommits: (0..3)
            .map(|i| {
                let vote = sign_vote(
                    &mut sim.keys[i],
                    0,
                    SealVoteKind::Prevote,
                    Some(good.seal_id),
                );
                SealPrecommit {
                    validator: vote.validator,
                    state_root: vote.state_root,
                    signature: vote.signature,
                    reported_unix: None,
                    wide_state_commitment: None,
                }
            })
            .collect(),
    };
    assert!(!prevotes.verify(&CHAIN, &sim.committee));

    // Signers from outside the committee.
    let mut outsiders: Vec<Keypair> = (10..14).map(keypair).collect();
    let forged = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: good.seal_id,
        precommits: outsiders
            .iter_mut()
            .map(|kp| {
                let vote = sign_vote(kp, 0, SealVoteKind::Precommit, Some(good.seal_id));
                SealPrecommit {
                    validator: vote.validator,
                    state_root: vote.state_root,
                    signature: vote.signature,
                    reported_unix: None,
                    wide_state_commitment: None,
                }
            })
            .collect(),
    };
    assert!(!forged.verify(&CHAIN, &sim.committee));

    // An empty certificate, and an engine handed a bad one.
    let empty = SealCertificate {
        precommits: Vec::new(),
        ..good.clone()
    };
    assert!(!empty.verify(&CHAIN, &sim.committee));
    let mut follower = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        None,
        SealTimeouts::default(),
    )
    .expect("engine");
    assert!(follower.on_certificate(short).is_empty());
    assert!(follower.decided().is_none());
}

#[test]
fn messages_round_trip_and_reject_malformed_bytes() {
    let mut kp = keypair(0);
    let proposal = sign_proposal(&mut kp, 3, Some(1), seal("x"));
    let mut bytes = Vec::new();
    proposal.encode_into(&mut bytes);
    assert_eq!(bytes.len(), proposal.encoded_len());
    let mut pos = 0;
    assert_eq!(SealProposal::decode_from(&bytes, &mut pos), Some(proposal));
    assert_eq!(pos, bytes.len());

    for seal_id in [Some(seal("x")), None] {
        let vote = sign_vote(&mut kp, 2, SealVoteKind::Precommit, seal_id);
        let mut bytes = Vec::new();
        vote.encode_into(&mut bytes);
        assert_eq!(bytes.len(), vote.encoded_len());
        let mut pos = 0;
        assert_eq!(SealVote::decode_from(&bytes, &mut pos), Some(vote));
        // Truncated input never decodes.
        for len in 0..bytes.len() {
            let mut pos = 0;
            assert!(SealVote::decode_from(&bytes[..len], &mut pos).is_none());
        }
    }

    // A nil vote must not smuggle a seal id, and the vote kind must be known.
    let vote = sign_vote(&mut kp, 2, SealVoteKind::Prevote, None);
    let mut bytes = Vec::new();
    vote.encode_into(&mut bytes);
    let mut smuggled = bytes.clone();
    smuggled[14] = 0xFF;
    assert!(SealVote::decode_from(&smuggled, &mut 0).is_none());
    let mut bad_kind = bytes.clone();
    bad_kind[12] = 9;
    assert!(SealVote::decode_from(&bad_kind, &mut 0).is_none());

    // Reserved median ConsensusClock field: always present on the wire; None today.
    let vote = sign_vote(&mut kp, 0, SealVoteKind::Precommit, Some(seal("x")));
    let absent = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: seal("x"),
        precommits: vec![SealPrecommit {
            validator: vote.validator,
            state_root: vote.state_root,
            signature: vote.signature.clone(),
            reported_unix: None,
            wide_state_commitment: None,
        }],
    };
    let mut absent_bytes = Vec::new();
    absent.encode_into(&mut absent_bytes);
    assert_eq!(absent_bytes.len(), absent.encoded_len());
    assert_eq!(absent_bytes.last().copied(), Some(0));
    let mut pos = 0;
    assert_eq!(
        SealCertificate::decode_from(&absent_bytes, &mut pos),
        Some(absent.clone())
    );
    assert_eq!(pos, absent_bytes.len());
    for len in 0..absent_bytes.len() {
        assert!(SealCertificate::decode_from(&absent_bytes[..len], &mut 0).is_none());
    }

    let mut present = absent.clone();
    present.precommits[0].reported_unix = Some(1_796_849_482);
    let mut present_bytes = Vec::new();
    present.encode_into(&mut present_bytes);
    assert_eq!(present_bytes.len(), absent_bytes.len() + 8);
    assert_eq!(present_bytes[absent_bytes.len() - 1], 1);
    let mut pos = 0;
    assert_eq!(
        SealCertificate::decode_from(&present_bytes, &mut pos),
        Some(present)
    );
    assert_eq!(pos, present_bytes.len());
    let mut bad_flag = absent_bytes.clone();
    *bad_flag.last_mut().expect("flag") = 2;
    assert!(SealCertificate::decode_from(&bad_flag, &mut 0).is_none());
}

#[test]
fn votes_from_strangers_and_forged_votes_are_ignored() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let mut engine = sim.engines[0].clone().expect("engine");
    engine.start();
    let id = seal("x");

    let mut stranger = keypair(42);
    for _ in 0..3 {
        assert!(
            engine
                .on_vote(sign_vote(
                    &mut stranger,
                    0,
                    SealVoteKind::Precommit,
                    Some(id)
                ))
                .is_empty()
        );
    }
    // A member's address on a stranger's signature.
    let mut forged = sign_vote(&mut stranger, 0, SealVoteKind::Precommit, Some(id));
    forged.validator = sim.addr(1);
    assert!(engine.on_vote(forged).is_empty());
    // A vote for another epoch.
    let mut member = keypair(1);
    let mut wrong_epoch = sign_vote(&mut member, 0, SealVoteKind::Precommit, Some(id));
    wrong_epoch.epoch = EpochId(EPOCH.0 + 1);
    assert!(engine.on_vote(wrong_epoch).is_empty());
    assert!(engine.decided().is_none());

    // A proposal from a member whose turn it isn't.
    let not_proposer = (0..4).find(|i| *i != sim.proposer(0)).expect("some");
    let mut kp = keypair(not_proposer);
    let before = engine.step();
    assert!(
        engine
            .on_proposal(sign_proposal(&mut kp, 0, None, id), true)
            .is_empty()
    );
    assert_eq!(engine.step(), before);
}

#[test]
fn a_double_vote_is_reported_and_counted_once() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let mut engine = sim.engines[0].clone().expect("engine");
    engine.start();
    let mut kp = keypair(1);
    let first = sign_vote(&mut kp, 0, SealVoteKind::Precommit, Some(seal("a")));
    let second = sign_vote(&mut kp, 0, SealVoteKind::Precommit, Some(seal("b")));
    engine.on_vote(first.clone());
    // The same vote again is not evidence.
    assert!(engine.on_vote(first.clone()).is_empty());
    let actions = engine.on_vote(second.clone());
    assert_eq!(
        actions,
        vec![SealAction::Equivocation(SealEquivocation::Vote {
            first: first.clone(),
            second: second.clone()
        })]
    );
    let SealAction::Equivocation(evidence) = &actions[0] else {
        unreachable!()
    };
    assert_eq!(evidence.verify(&CHAIN, &sim.committee), Some(kp.address()));

    // Evidence must be two genuinely conflicting, genuinely signed votes.
    let same = SealEquivocation::Vote {
        first: first.clone(),
        second: first.clone(),
    };
    assert_eq!(same.verify(&CHAIN, &sim.committee), None);
    let mut tampered = second;
    tampered.seal_id = Some(seal("c"));
    let fake = SealEquivocation::Vote {
        first,
        second: tampered,
    };
    assert_eq!(fake.verify(&CHAIN, &sim.committee), None);
}

/// A validator that restarts in the middle of a round must not sign a second, different vote.
#[test]
fn a_restarted_validator_never_signs_a_conflicting_vote() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let p0 = sim.proposer(0);
    let victim = (0..4).find(|i| *i != p0).expect("some");
    let first = seal(&format!("seal-{p0}-0"));
    sim.start_all();
    // Run until the victim has locked and precommitted the first seal.
    for _ in 0..10_000 {
        if sim.engines[victim]
            .as_ref()
            .expect("engine")
            .locked()
            .is_some()
        {
            break;
        }
        sim.step();
    }
    let state = sim.engines[victim].as_ref().expect("engine").safety_state();
    assert_eq!(state.locked, Some((0, first)));
    assert_eq!(
        state.signed.get(&(0, SealVoteKind::Precommit)),
        Some(&Some(first))
    );
    let restored = SealSafetyState::decode(&state.encode()).expect("decodes");
    assert_eq!(restored, state);

    // Restart: a new engine resumed from disk.
    let mut engine = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        Some(sim.addr(victim)),
        SealTimeouts::default(),
    )
    .expect("engine");
    let actions = engine.resume(&restored);
    assert_eq!(engine.round(), 0);
    assert_eq!(engine.step(), SealStep::Precommit);
    assert_eq!(engine.locked(), Some((0, first)));
    // It re-announces exactly what it signed before.
    let votes: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            SealAction::Vote {
                round,
                kind,
                seal_id,
            } => Some((*round, *kind, *seal_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        votes,
        vec![
            (0, SealVoteKind::Prevote, Some(first)),
            (0, SealVoteKind::Precommit, Some(first)),
        ]
    );
    // Timeouts for the round it already voted in can't make it vote nil there.
    assert!(
        engine
            .on_timeout(0, SealStep::Propose)
            .iter()
            .chain(engine.on_timeout(0, SealStep::Prevote).iter())
            .all(|a| !matches!(a, SealAction::Vote { .. }))
    );
    // In round 1 a different seal is proposed: the lock makes it prevote nil.
    let mut next = Vec::new();
    next.extend(engine.on_timeout(0, SealStep::Precommit));
    assert_eq!(engine.round(), 1);
    let p1 = sim.proposer(1);
    let other = sign_proposal(&mut sim.keys[p1], 1, None, seal("other"));
    next.extend(engine.on_proposal(other, true));
    let prevotes: Vec<_> = next
        .iter()
        .filter_map(|a| match a {
            SealAction::Vote {
                round: 1,
                kind: SealVoteKind::Prevote,
                seal_id,
            } => Some(*seal_id),
            _ => None,
        })
        .collect();
    if p1 == victim {
        // As proposer it has no valid seal to re-propose from disk, so it builds a new one,
        // but its own lock still stops it prevoting anything except the locked seal.
        assert!(prevotes.iter().all(Option::is_none));
    } else {
        assert_eq!(prevotes, vec![None]);
    }

    // A state file from another epoch is not applied.
    let mut stale = state.clone();
    stale.epoch = EpochId(EPOCH.0 - 1);
    let mut engine = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        Some(sim.addr(victim)),
        SealTimeouts::default(),
    )
    .expect("engine");
    engine.resume(&stale);
    assert_eq!(engine.locked(), None);

    // Damaged state files don't decode.
    let bytes = state.encode();
    assert!(SealSafetyState::decode(&bytes[..bytes.len() - 1]).is_none());
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(SealSafetyState::decode(&extra).is_none());
}

/// The last line of defence: whatever state the engine is in, it never emits a vote that
/// differs from one it has already signed for the same round and step.
#[test]
fn the_engine_never_emits_a_second_different_vote_for_a_round() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let proposer = sim.proposer(0);
    let me = (0..4).find(|i| *i != proposer).expect("some");
    let mut engine = sim.engines[me].clone().expect("engine");
    engine.start();
    // As if a prevote for another seal had been signed in this round already.
    engine
        .signed
        .insert((0, SealVoteKind::Prevote), Some(seal("signed-earlier")));
    let mut kp = keypair(proposer);
    let actions = engine.on_proposal(sign_proposal(&mut kp, 0, None, seal("b")), true);
    assert!(
        actions
            .iter()
            .all(|a| !matches!(a, SealAction::Vote { .. })),
        "{actions:?}"
    );
    assert_eq!(engine.step(), SealStep::Prevote);
    assert_eq!(
        engine
            .safety_state()
            .signed
            .get(&(0, SealVoteKind::Prevote)),
        Some(&Some(seal("signed-earlier")))
    );
}

/// A member that signs votes for thousands of future rounds can't make an engine hold them all.
#[test]
fn future_round_votes_are_bounded_per_validator() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let mut engine = sim.engines[0].clone().expect("engine");
    engine.start();
    let mut kp = keypair(1);
    for round in 1..200u32 {
        engine.on_vote(sign_vote(&mut kp, round, SealVoteKind::Prevote, None));
    }
    let held: usize = engine.votes.values().map(|set| set.votes.len()).sum();
    assert!(
        held <= MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR,
        "held {held} votes"
    );
    // One member (a quarter of the weight) can't drag the engine to a later round on its own.
    assert_eq!(engine.round(), 0);
    // A second member can: together they hold more than a third.
    let mut kp2 = keypair(2);
    engine.on_vote(sign_vote(&mut kp2, 150, SealVoteKind::Prevote, None));
    assert_eq!(engine.round(), 150);
}

#[test]
fn an_empty_committee_has_no_engine() {
    let committee = QuorumCommittee::new(EPOCH, Vec::new());
    assert!(SealEngine::new(CHAIN, committee, &seal("s"), None, SealTimeouts::default()).is_none());
}

#[test]
fn every_member_gets_a_turn_as_proposer() {
    let sim = Sim::new(&[1, 1, 1, 1, 1, 1, 1], &[]);
    let turns: BTreeSet<usize> = (0..7).map(|round| sim.proposer(round)).collect();
    assert_eq!(turns.len(), 7);
    assert_eq!(sim.proposer(0), sim.proposer(7));
    // A different seed gives a different order (with overwhelming probability for 7 members).
    let other = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("another-seed"),
        None,
        SealTimeouts::default(),
    )
    .expect("engine");
    let order_a: Vec<Address> = (0..7)
        .map(|r| sim.engines[0].as_ref().expect("e").proposer(r))
        .collect();
    let order_b: Vec<Address> = (0..7).map(|r| other.proposer(r)).collect();
    assert_ne!(order_a, order_b);
}

#[test]
fn timeouts_grow_with_the_round_and_are_capped() {
    let t = SealTimeouts::default();
    assert_eq!(t.for_step(SealStep::Propose, 0), 3_000);
    assert_eq!(t.for_step(SealStep::Propose, 4), 5_000);
    assert_eq!(t.for_step(SealStep::Prevote, 2), 2_000);
    assert_eq!(
        t.for_step(SealStep::Precommit, u32::MAX),
        MAX_SEAL_TIMEOUT_MS
    );
}

/// Quantum-safe (hybrid) validators: votes verify through the committee's key bundles, and a
/// member whose bundle is unknown can't be counted.
#[test]
fn hybrid_validator_precommits_need_their_key_bundle() {
    let mut keys: Vec<Keypair> = (0..3)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = i as u8 + 1;
            seed[1] = 0x51;
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed)
        })
        .collect();
    let mut committee = committee_of(&keys, &[1, 1, 1]);
    let id = seal("hybrid");
    let precommits: Vec<SealPrecommit> = keys
        .iter_mut()
        .map(|kp| {
            let vote = sign_vote(kp, 0, SealVoteKind::Precommit, Some(id));
            SealPrecommit {
                validator: vote.validator,
                state_root: vote.state_root,
                signature: vote.signature,
                reported_unix: None,
                wide_state_commitment: None,
            }
        })
        .collect();
    let certificate = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: id,
        precommits,
    };
    assert!(!certificate.verify(&CHAIN, &committee));
    for kp in &keys {
        assert!(committee.attach_key_bundle(kp.hybrid_key_bundle().expect("hybrid")));
    }
    assert!(certificate.verify(&CHAIN, &committee));
    let mut bytes = Vec::new();
    certificate.encode_into(&mut bytes);
    assert_eq!(
        SealCertificate::decode_from(&bytes, &mut 0),
        Some(certificate)
    );
}

fn precommit_with_root(
    kp: &mut Keypair,
    chain: &ChainDomain,
    seal_id: &Hash32,
    root: Hash32,
) -> SealPrecommit {
    let msg = seal_vote_message(
        chain,
        EPOCH,
        0,
        SealVoteKind::Precommit,
        Some(seal_id),
        &root,
    );
    SealPrecommit {
        validator: kp.address(),
        state_root: root,
        signature: kp.sign(msg.as_bytes()).to_bytes(),
        reported_unix: None,
        wide_state_commitment: None,
    }
}

/// A certificate signed for another network, or for another genesis of this one, proves
/// nothing here, and changing the state root a precommit names breaks its signature.
#[test]
fn seal_certificates_are_bound_to_the_network_its_genesis_and_each_state_root() {
    let mut keys: Vec<Keypair> = (0..4).map(keypair).collect();
    let committee = committee_of(&keys, &[1, 1, 1, 1]);
    let id = seal("domain");
    let root = seal("root");
    let other_genesis = ChainDomain::new(CHAIN.chain_id, seal("another run"));
    let other_network = ChainDomain::new("xcr-other", Hash32::ZERO);
    for (chain, valid) in [
        (CHAIN, true),
        (other_genesis, false),
        (other_network, false),
    ] {
        let certificate = SealCertificate {
            epoch: EPOCH,
            round: 0,
            seal_id: id,
            precommits: keys
                .iter_mut()
                .map(|kp| precommit_with_root(kp, &chain, &id, root))
                .collect(),
        };
        assert_eq!(certificate.verify(&CHAIN, &committee), valid);
    }
    let mut certificate = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: id,
        precommits: keys
            .iter_mut()
            .map(|kp| precommit_with_root(kp, &CHAIN, &id, root))
            .collect(),
    };
    assert!(certificate.verify(&CHAIN, &committee));
    certificate.precommits[0].state_root = seal("a state its signer never held");
    assert!(!certificate.verify(&CHAIN, &committee));
}

/// A state root is attested only by precommits holding more than a third of the committee's
/// weight: fewer could all come from faulty members.
#[test]
fn a_state_root_is_attested_only_by_more_than_a_third_of_the_weight() {
    let mut keys: Vec<Keypair> = (0..6).map(keypair).collect();
    let committee = committee_of(&keys, &[1, 1, 1, 1, 1, 1]);
    let id = seal("attest");
    let (honest, other) = (seal("honest"), seal("other"));
    let roots = [honest, honest, honest, other, other, Hash32::ZERO];
    let precommits: Vec<SealPrecommit> = keys
        .iter_mut()
        .zip(roots)
        .map(|(kp, root)| precommit_with_root(kp, &CHAIN, &id, root))
        .collect();
    let certificate = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: id,
        precommits,
    };
    assert!(certificate.verify(&CHAIN, &committee));
    // Three of six is a half: attested. Two of six is exactly a third: not attested.
    assert!(certificate.attests_state_root(&committee, &honest));
    assert!(!certificate.attests_state_root(&committee, &other));
    assert!(!certificate.attests_state_root(&committee, &Hash32::ZERO));
    assert!(!certificate.attests_state_root(&committee, &seal("never named")));
}

/// CONS-05: Full-committee restart after locking on `(0, first)` preserves `valid` on disk
/// (both V2 and legacy V1 `seal_safety.bin` bytes) so Round 1 re-proposes `first` with
/// `valid_round = Some(0)` and recovers liveness immediately instead of deadlocking!
#[test]
fn locked_committee_recovers_liveness_after_restart_via_persisted_valid() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let p0 = sim.proposer(0);
    let first = seal(&format!("seal-{p0}-0"));
    sim.start_all();
    for _ in 0..10_000 {
        if (0..4).all(|i| sim.engines[i].as_ref().expect("engine").locked().is_some()) {
            break;
        }
        sim.step();
    }
    for eng in sim.engines.iter().take(4) {
        assert_eq!(eng.as_ref().unwrap().locked(), Some((0, first)));
        assert_eq!(eng.as_ref().unwrap().valid(), Some((0, first)));
    }

    // Legacy V1 `seal_safety.bin` layout (`flag = 1`, no `valid` bytes) decodes with `valid = locked`:
    let mut legacy_v1 = Vec::new();
    legacy_v1.extend_from_slice(&EPOCH.0.to_le_bytes());
    legacy_v1.push(1u8);
    legacy_v1.extend_from_slice(&0u32.to_le_bytes());
    legacy_v1.extend_from_slice(first.as_bytes());
    legacy_v1.extend_from_slice(&0u32.to_le_bytes());
    let decoded_legacy = SealSafetyState::decode(&legacy_v1).expect("legacy v1 decodes");
    assert_eq!(decoded_legacy.locked, Some((0, first)));
    assert_eq!(decoded_legacy.valid, Some((0, first)));

    // Crash and restart ALL 4 validators from their persisted `SealSafetyState` before decision:
    let mut restarted: Vec<SealEngine> = (0..4)
        .map(|i| {
            let saved = sim.engines[i].as_ref().unwrap().safety_state().encode();
            let state = SealSafetyState::decode(&saved).expect("v2 safety state decodes");
            assert_eq!(state.valid, Some((0, first)));
            let mut eng = SealEngine::new(
                CHAIN,
                sim.committee.clone(),
                &seal("proposer-seed"),
                Some(sim.addr(i)),
                SealTimeouts::default(),
            )
            .expect("engine");
            let _ = eng.resume(&state);
            eng
        })
        .collect();

    // Advance all 4 restarted validators past Round 0 Precommit timeout into Round 1:
    let mut r1_propose_action = None;
    for (i, eng) in restarted.iter_mut().enumerate() {
        let actions = eng.on_timeout(0, SealStep::Precommit);
        assert_eq!(eng.round(), 1);
        for act in actions {
            if let SealAction::Propose {
                round: 1,
                valid_round,
                seal_id,
            } = act
            {
                r1_propose_action = Some((i, valid_round, seal_id));
            }
        }
    }
    let (p1, vr, sid) = r1_propose_action.expect("round 1 proposer emitted Propose");
    assert_eq!(vr, Some(0));
    assert_eq!(sid, Some(first));

    // Proposer 1 signs and broadcasts the re-proposed `(round=1, valid_round=Some(0), first)`:
    let r1_prop = sign_proposal(&mut sim.keys[p1], 1, Some(0), first);
    let mut pending_votes = Vec::new();
    for (i, eng) in restarted.iter_mut().enumerate() {
        for act in eng.on_proposal(r1_prop.clone(), true) {
            if let SealAction::Vote {
                round,
                kind,
                seal_id,
            } = act
            {
                pending_votes.push(sign_vote(&mut sim.keys[i], round, kind, seal_id));
            }
        }
    }
    while let Some(v) = pending_votes.pop() {
        for (i, eng) in restarted.iter_mut().enumerate() {
            for act in eng.on_vote(v.clone()) {
                if let SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                } = act
                {
                    pending_votes.push(sign_vote(&mut sim.keys[i], round, kind, seal_id));
                }
            }
        }
    }
    for eng in &restarted {
        assert_eq!(eng.decided().map(|c| c.seal_id), Some(first));
    }
}

#[test]
fn h3_safety_state_stays_bounded_across_five_thousand_rounds_and_resumes_monotonically() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let mut engine = sim.engines[0].clone().expect("engine");
    engine.start();

    for r in 0..5_000u32 {
        assert_eq!(engine.round(), r);
        let _ = engine.on_timeout(r, SealStep::Propose);
        let _ = engine.on_timeout(r, SealStep::Prevote);
        assert!(
            engine.safety_state().signed.len() <= 2,
            "signed votes grew past 2 at round {r}"
        );
        let _ = engine.on_timeout(r, SealStep::Precommit);
        // Even immediately after advancing rounds (before voting in r+1), signed stays <= 2
        // and non-empty so a restart never drops back to round 0!
        let st = engine.safety_state();
        assert!(!st.signed.is_empty() && st.signed.len() <= 2);
    }

    let persisted = engine.safety_state();
    let encoded = persisted.encode();
    let decoded = SealSafetyState::decode(&encoded).expect("bounded safety state decodes");
    assert_eq!(decoded, persisted);

    let mut resumed = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        Some(sim.addr(0)),
        SealTimeouts::default(),
    )
    .expect("engine");
    let _ = resumed.resume(&decoded);
    assert!(
        resumed.round() >= 4_999,
        "resumed round regressed to {}",
        resumed.round()
    );
    assert!(resumed.safety_state().signed.len() <= 2);

    // Even a manually overstuffed SealSafetyState (> MAX_SAFETY_STATE_VOTES) encodes to decodable
    // bytes keeping the newest rounds.
    let mut bloated = SealSafetyState {
        epoch: EPOCH,
        ..SealSafetyState::default()
    };
    for r in 0..3_000u32 {
        bloated.signed.insert((r, SealVoteKind::Prevote), None);
        bloated.signed.insert((r, SealVoteKind::Precommit), None);
    }
    assert!(bloated.signed.len() > 4_096);
    let capped = SealSafetyState::decode(&bloated.encode())
        .expect("encode must cap signed entries to MAX_SAFETY_STATE_VOTES");
    assert_eq!(capped.signed.len(), 4_096);
    assert!(
        capped
            .signed
            .contains_key(&(2_999, SealVoteKind::Precommit))
    );
}

#[test]
fn h6_certificates_decode_up_to_committee_decode_bound_and_reject_above() {
    let make_cert = |n: usize| -> SealCertificate {
        SealCertificate {
            epoch: EPOCH,
            round: 0,
            seal_id: seal("big-committee"),
            precommits: (0..n)
                .map(|i| SealPrecommit {
                    validator: Address::from_bytes([i as u8; 32]),
                    state_root: Hash32::ZERO,
                    signature: vec![0xaa; 65],
                    reported_unix: None,
                    wide_state_commitment: None,
                })
                .collect(),
        }
    };
    let cert_32 = make_cert(32);
    let mut bytes = Vec::new();
    cert_32.encode_into(&mut bytes);
    let mut pos = 0;
    assert_eq!(
        SealCertificate::decode_from(&bytes, &mut pos),
        Some(cert_32)
    );
    assert_eq!(pos, bytes.len());

    let cert_65 = make_cert(crate::COMMITTEE_DECODE_BOUND + 1);
    let mut bad_bytes = Vec::new();
    cert_65.encode_into(&mut bad_bytes);
    assert!(SealCertificate::decode_from(&bad_bytes, &mut 0).is_none());

    let make_handover = |n: usize| -> HandoverCertificate {
        HandoverCertificate {
            from_epoch: EpochId(0),
            from_seal_id: seal("from"),
            to_epoch: EpochId(8),
            to_seal_id: seal("to"),
            signatures: (0..n)
                .map(|i| HandoverSignature {
                    validator: Address::from_bytes([i as u8; 32]),
                    signature: vec![0xbb; 65],
                })
                .collect(),
        }
    };
    let h_32 = make_handover(32);
    let mut h_bytes = Vec::new();
    h_32.encode_into(&mut h_bytes);
    let mut h_pos = 0;
    assert_eq!(
        HandoverCertificate::decode_from(&h_bytes, &mut h_pos),
        Some(h_32)
    );
    assert_eq!(h_pos, h_bytes.len());

    let h_65 = make_handover(crate::COMMITTEE_DECODE_BOUND + 1);
    let mut bad_h_bytes = Vec::new();
    h_65.encode_into(&mut bad_h_bytes);
    assert!(HandoverCertificate::decode_from(&bad_h_bytes, &mut 0).is_none());
}

#[test]
fn m3_certificate_rejects_uncommitted_reported_unix_and_m9_detects_state_root_equivocation() {
    let mut kp = keypair(1);
    let comm = QuorumCommittee::new(
        EPOCH,
        vec![QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 40,
        }],
    );
    let s_id = seal("s1");
    let root_a = seal("root-a");
    let root_b = seal("root-b");

    let msg_a = seal_vote_message(
        &CHAIN,
        EPOCH,
        0,
        SealVoteKind::Precommit,
        Some(&s_id),
        &root_a,
    );
    let sig_a = kp.sign(msg_a.as_bytes()).to_bytes();
    let valid_cert = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: s_id,
        precommits: vec![SealPrecommit {
            validator: kp.address(),
            state_root: root_a,
            signature: sig_a.clone(),
            reported_unix: None,
            wide_state_commitment: None,
        }],
    };
    assert!(valid_cert.verify(&CHAIN, &comm));
    assert_eq!(valid_cert.signers_in(&CHAIN, &comm).len(), 1);

    // M-3: Setting uncommitted `reported_unix: Some(...)` causes `verify` to reject and `signers_in` to skip!
    let mut with_clock = valid_cert.clone();
    with_clock.precommits[0].reported_unix = Some(1_800_000_000);
    assert!(!with_clock.verify(&CHAIN, &comm));
    assert!(with_clock.signers_in(&CHAIN, &comm).is_empty());

    // M-9: Two valid votes for the SAME `seal_id` with DIFFERENT `state_root`s are equivocation!
    let msg_b = seal_vote_message(
        &CHAIN,
        EPOCH,
        0,
        SealVoteKind::Precommit,
        Some(&s_id),
        &root_b,
    );
    let sig_b = kp.sign(msg_b.as_bytes()).to_bytes();
    let v1 = SealVote {
        epoch: EPOCH,
        round: 0,
        kind: SealVoteKind::Precommit,
        seal_id: Some(s_id),
        state_root: root_a,
        validator: kp.address(),
        signature: sig_a,
        reported_unix: None,
        wide_state_commitment: None,
    };
    let v2 = SealVote {
        epoch: EPOCH,
        round: 0,
        kind: SealVoteKind::Precommit,
        seal_id: Some(s_id),
        state_root: root_b,
        validator: kp.address(),
        signature: sig_b,
        reported_unix: None,
        wide_state_commitment: None,
    };
    let equiv = SealEquivocation::Vote {
        first: v1.clone(),
        second: v2.clone(),
    };
    assert_eq!(equiv.verify(&CHAIN, &comm), Some(kp.address()));

    // Verify `SealEngine::on_vote` emits `SealAction::Equivocation` on same seal_id + differing state_root!
    let mut sim = Sim::new(&[100, 100, 100, 100], &[]);
    let mut watcher = sim.engines[1].clone().expect("engine");
    let kp0 = &mut sim.keys[0];
    let p_a = seal_vote_message(
        &CHAIN,
        EPOCH,
        0,
        SealVoteKind::Prevote,
        Some(&s_id),
        &root_a,
    );
    let p_b = seal_vote_message(
        &CHAIN,
        EPOCH,
        0,
        SealVoteKind::Prevote,
        Some(&s_id),
        &root_b,
    );
    let pv1 = SealVote {
        epoch: EPOCH,
        round: 0,
        kind: SealVoteKind::Prevote,
        seal_id: Some(s_id),
        state_root: root_a,
        validator: kp0.address(),
        signature: kp0.sign(p_a.as_bytes()).to_bytes(),
        reported_unix: None,
        wide_state_commitment: None,
    };
    let pv2 = SealVote {
        epoch: EPOCH,
        round: 0,
        kind: SealVoteKind::Prevote,
        seal_id: Some(s_id),
        state_root: root_b,
        validator: kp0.address(),
        signature: kp0.sign(p_b.as_bytes()).to_bytes(),
        reported_unix: None,
        wide_state_commitment: None,
    };
    let _ = watcher.on_vote(pv1.clone());
    assert!(watcher.holds_vote(&pv1));
    assert!(!watcher.holds_vote(&pv2));
    let actions = watcher.on_vote(pv2.clone());
    assert!(actions.iter().any(|a| matches!(
        a,
        SealAction::Equivocation(SealEquivocation::Vote { first, second })
        if first.state_root == root_a && second.state_root == root_b
    )));
}

#[test]
fn v3_votes_certificates_safety_state_and_engine_enforce_clock_and_wide_commitments() {
    use xcr_primitives::{DigestWidth, StateCommitment};

    let mut keys: Vec<Keypair> = (0..4)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = i as u8 + 1;
            seed[1] = 0x77;
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed)
        })
        .collect();
    let mut committee = committee_of(&keys, &[100, 100, 100, 100]);
    for kp in &keys {
        assert!(committee.attach_key_bundle(kp.hybrid_key_bundle().expect("hybrid")));
    }

    let seal_id = seal("v3-seal");
    let root256 = seal("root-256");
    let wide384 = StateCommitment::V2_384([0x38; 48]);
    let wide512 = StateCommitment::V3_512([0x51; 64]);

    // 1. Signing byte widths: V2=32B, V3 clock-only=32B, V3 384-bit=48B, V3 512-bit=64B.
    assert_eq!(
        seal_vote_signing_bytes(
            &CHAIN,
            EPOCH,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            root256,
            None,
            None
        )
        .len(),
        32
    );
    assert_eq!(
        seal_vote_signing_bytes(
            &CHAIN,
            EPOCH,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            root256,
            Some(1_800_000_000),
            None
        )
        .len(),
        32
    );
    assert_eq!(
        seal_vote_signing_bytes(
            &CHAIN,
            EPOCH,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            root256,
            Some(1_800_000_000),
            Some(wide384)
        )
        .len(),
        48
    );
    assert_eq!(
        seal_vote_signing_bytes(
            &CHAIN,
            EPOCH,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            root256,
            Some(1_800_000_000),
            Some(wide512)
        )
        .len(),
        64
    );

    let make_vote = |kp: &mut Keypair,
                     round: u32,
                     kind: SealVoteKind,
                     ts: Option<u64>,
                     wide: Option<StateCommitment>|
     -> SealVote {
        let msg =
            seal_vote_signing_bytes(&CHAIN, EPOCH, round, kind, Some(seal_id), root256, ts, wide);
        SealVote {
            epoch: EPOCH,
            round,
            kind,
            seal_id: Some(seal_id),
            state_root: root256,
            validator: kp.address(),
            signature: kp.sign(&msg).to_bytes(),
            reported_unix: ts,
            wide_state_commitment: wide,
        }
    };

    // 2. Hybrid signatures verify over 48B and 64B V3 digests, and extended vote wire codec
    //    round-trips all 4 flag combinations (0x00..=0x03) while rejecting V1_256 and > 0x03.
    for (ts, wide) in [
        (None, None),
        (Some(1_800_000_010), None),
        (None, Some(wide384)),
        (Some(1_800_000_020), Some(wide384)),
        (Some(1_800_000_030), Some(wide512)),
    ] {
        let v = make_vote(&mut keys[0], 0, SealVoteKind::Precommit, ts, wide);
        assert_eq!(v.verify(&CHAIN, &committee), Some(100));
        let mut ext_bytes = Vec::new();
        v.encode_extended_into(&mut ext_bytes);
        assert_eq!(ext_bytes.len(), v.encoded_extended_len());
        let mut pos = 0;
        assert_eq!(
            SealVote::decode_extended_from(&ext_bytes, &mut pos),
            Some(v)
        );
        assert_eq!(pos, ext_bytes.len());
    }
    // Reject V1_256 inside wide_state_commitment on both verify and decode.
    let bad_v1_wide = make_vote(
        &mut keys[0],
        0,
        SealVoteKind::Precommit,
        Some(1_800_000_000),
        Some(StateCommitment::v1(root256)),
    );
    assert!(bad_v1_wide.verify(&CHAIN, &committee).is_none());
    let mut bad_v1_bytes = Vec::new();
    bad_v1_wide.encode_extended_into(&mut bad_v1_bytes);
    assert!(SealVote::decode_extended_from(&bad_v1_bytes, &mut 0).is_none());

    // Reject unknown ext_flags > 0x03.
    let plain_vote = make_vote(&mut keys[0], 0, SealVoteKind::Precommit, None, None);
    let mut bad_flag_vote = Vec::new();
    plain_vote.encode_extended_into(&mut bad_flag_vote);
    *bad_flag_vote.last_mut().unwrap() = 0x04;
    assert!(SealVote::decode_extended_from(&bad_flag_vote, &mut 0).is_none());

    // 3. Equivocation catches conflicting `reported_unix` and conflicting `wide_state_commitment`.
    let v_ts_a = make_vote(
        &mut keys[0],
        0,
        SealVoteKind::Precommit,
        Some(1_800_000_010),
        None,
    );
    let v_ts_b = make_vote(
        &mut keys[0],
        0,
        SealVoteKind::Precommit,
        Some(1_800_000_099),
        None,
    );
    assert_eq!(
        SealEquivocation::Vote {
            first: v_ts_a,
            second: v_ts_b,
        }
        .verify(&CHAIN, &committee),
        Some(keys[0].address())
    );
    let v_w_a = make_vote(
        &mut keys[0],
        0,
        SealVoteKind::Precommit,
        Some(1_800_000_010),
        Some(wide384),
    );
    let v_w_b = make_vote(
        &mut keys[0],
        0,
        SealVoteKind::Precommit,
        Some(1_800_000_010),
        Some(StateCommitment::V2_384([0x39; 48])),
    );
    assert_eq!(
        SealEquivocation::Vote {
            first: v_w_a,
            second: v_w_b,
        }
        .verify(&CHAIN, &committee),
        Some(keys[0].address())
    );

    // 4. SealEngine policy enforcement (`with_clock_policy(true).with_commitment_width(Bits384)`):
    //    rejects non-conforming precommits, decides conforming quorum, preserves extensions in
    //    `gossip_messages` and `SealCertificate`, and computes Byzantine-resistant weighted median!
    let mut engine = SealEngine::new(
        CHAIN,
        committee.clone(),
        &seal("proposer-seed"),
        Some(keys[0].address()),
        SealTimeouts::default(),
    )
    .expect("engine")
    .with_clock_policy(true)
    .with_commitment_width(DigestWidth::Bits384);

    // Precommit missing clock or using 256-bit width is rejected by policy.
    let v_no_clock = make_vote(
        &mut keys[0],
        0,
        SealVoteKind::Precommit,
        None,
        Some(wide384),
    );
    assert!(engine.on_vote(v_no_clock.clone()).is_empty());
    assert!(!engine.holds_vote(&v_no_clock));
    let v_wrong_width = make_vote(
        &mut keys[0],
        0,
        SealVoteKind::Precommit,
        Some(1_800_000_060),
        None,
    );
    assert!(engine.on_vote(v_wrong_width.clone()).is_empty());
    assert!(!engine.holds_vote(&v_wrong_width));

    // Three conforming precommits (one Byzantine extreme timestamp, two honest timestamps):
    let timestamps = [1_800_000_060u64, 1_800_000_062, u64::MAX];
    let mut decided_cert = None;
    for (idx, &ts) in timestamps.iter().enumerate() {
        let vote = make_vote(
            &mut keys[idx],
            0,
            SealVoteKind::Precommit,
            Some(ts),
            Some(wide384),
        );
        for act in engine.on_vote(vote.clone()) {
            if let SealAction::Decided(cert) = act {
                decided_cert = Some(cert);
            }
        }
        assert!(engine.holds_vote(&vote));
    }
    let cert = decided_cert.expect("quorum of 384-bit clock-carrying precommits decides");
    assert!(cert.verify_with_policy(&CHAIN, &committee, true, DigestWidth::Bits384));
    assert!(!cert.verify_with_policy(&CHAIN, &committee, false, DigestWidth::Bits384));
    assert!(!cert.verify_with_policy(&CHAIN, &committee, true, DigestWidth::Bits256));
    assert!(!cert.verify_with_policy(&CHAIN, &committee, true, DigestWidth::Bits512));
    assert_eq!(cert.weighted_median_unix(&committee), Some(1_800_000_062));
    assert!(cert.attests_state_commitment(&committee, &wide384));
    assert!(!cert.attests_state_commitment(&committee, &StateCommitment::v1(root256)));
    assert!(!cert.attests_state_commitment(&committee, &StateCommitment::V2_384([0u8; 48])));
    assert!(!cert.attests_state_commitment(&committee, &wide512));

    // Certificate wire round-trip with both clock + 384-bit commitment (`flags == 0x03`).
    let mut cert_bytes = Vec::new();
    cert.encode_into(&mut cert_bytes);
    assert_eq!(cert_bytes.len(), cert.encoded_len());
    let mut pos = 0;
    assert_eq!(
        SealCertificate::decode_from(&cert_bytes, &mut pos),
        Some(cert.clone())
    );
    assert_eq!(pos, cert_bytes.len());

    // `gossip_messages` preserves `reported_unix` and `wide_state_commitment`.
    let (_, gossip_votes) = engine.gossip_messages();
    assert_eq!(gossip_votes.len(), 3);
    assert!(
        gossip_votes
            .iter()
            .all(|v| v.reported_unix.is_some() && v.wide_state_commitment == Some(wide384))
    );

    // 5. SealSafetyState V3 persistence + legacy V2 decode + crash-restart metadata reuse.
    let mut restart_eng = SealEngine::new(
        CHAIN,
        committee.clone(),
        &seal("proposer-seed"),
        Some(keys[0].address()),
        SealTimeouts::default(),
    )
    .expect("engine")
    .with_clock_policy(true)
    .with_commitment_width(DigestWidth::Bits512);
    let _ = restart_eng.start();
    let _ = restart_eng.on_timeout(0, SealStep::Propose);
    let _ = restart_eng.on_timeout(0, SealStep::Prevote);
    restart_eng.record_signed_vote_metadata(
        0,
        SealVoteKind::Precommit,
        Some(1_800_000_123),
        Some(wide512),
    );
    // Attempting to overwrite the recorded timestamp for the same `(round, kind)` is ignored!
    restart_eng.record_signed_vote_metadata(
        0,
        SealVoteKind::Precommit,
        Some(1_999_999_999),
        Some(wide384),
    );
    let saved = restart_eng.safety_state();
    assert_eq!(
        saved.signed_vote_metadata(0, SealVoteKind::Precommit),
        Some((Some(1_800_000_123), Some(wide512)))
    );
    let saved_bytes = saved.encode();
    let restored = SealSafetyState::decode(&saved_bytes).expect("v3 safety state decodes");
    assert_eq!(restored, saved);

    let mut after_crash = SealEngine::new(
        CHAIN,
        committee,
        &seal("proposer-seed"),
        Some(keys[0].address()),
        SealTimeouts::default(),
    )
    .expect("engine")
    .with_clock_policy(true)
    .with_commitment_width(DigestWidth::Bits512);
    let _ = after_crash.resume(&restored);
    assert_eq!(
        after_crash.signed_vote_metadata(0, SealVoteKind::Precommit),
        Some((Some(1_800_000_123), Some(wide512)))
    );

    // Legacy V2 bytes (`0x80` without `0x40` and without per-vote ext_flags) still decode cleanly.
    let mut legacy_v2 = Vec::new();
    legacy_v2.extend_from_slice(&EPOCH.0.to_le_bytes());
    legacy_v2.push(0x80 | 1); // V2 + locked
    legacy_v2.extend_from_slice(&0u32.to_le_bytes());
    legacy_v2.extend_from_slice(seal_id.as_bytes());
    legacy_v2.push(1); // valid
    legacy_v2.extend_from_slice(&0u32.to_le_bytes());
    legacy_v2.extend_from_slice(seal_id.as_bytes());
    legacy_v2.extend_from_slice(&1u32.to_le_bytes()); // 1 vote
    legacy_v2.extend_from_slice(&0u32.to_le_bytes());
    legacy_v2.push(SealVoteKind::Precommit as u8);
    legacy_v2.push(1);
    legacy_v2.extend_from_slice(seal_id.as_bytes());
    let decoded_v2 = SealSafetyState::decode(&legacy_v2).expect("legacy v2 decodes");
    assert_eq!(decoded_v2.locked, Some((0, seal_id)));
    assert_eq!(decoded_v2.valid, Some((0, seal_id)));
    assert_eq!(
        decoded_v2.signed_vote_metadata(0, SealVoteKind::Precommit),
        Some((None, None))
    );
}

#[test]
fn e04_slh_dsa_256s_bft_votes_seals_handover_and_dag_verify_and_roundtrip() {
    const { assert!(MAX_SEAL_SIGNATURE_BYTES >= 36_864) };
    let mut keys: Vec<Keypair> = (0..4u8)
        .map(|i| Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x90 + i; 32]))
        .collect();
    let members: Vec<QuorumMember> = keys
        .iter()
        .map(|kp| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 40,
        })
        .collect();
    let comm = QuorumCommittee::new(EPOCH, members);
    let seal_id = seal("slh-dsa-256s-seal");
    let state_root = seal("slh-dsa-256s-state");

    // 1. SealProposal encode/decode + verify with SLH-DSA-256s (29,857 B).
    let prop_msg = seal_proposal_message(&CHAIN, EPOCH, 0, None, &seal_id);
    let prop_sig = keys[0].sign(prop_msg.as_bytes()).to_bytes();
    assert_eq!(prop_sig.len(), 29_857);
    let prop = SealProposal {
        epoch: EPOCH,
        round: 0,
        proposer: keys[0].address(),
        valid_round: None,
        seal_id,
        signature: prop_sig,
    };
    assert!(prop.verify_signature(&CHAIN, &comm));
    let mut prop_wire = Vec::new();
    prop.encode_into(&mut prop_wire);
    let mut pos = 0;
    assert_eq!(SealProposal::decode_from(&prop_wire, &mut pos), Some(prop));
    assert_eq!(pos, prop_wire.len());

    // 2. SealVote & SealCertificate (3-of-4 quorum = 300 >= 267) encode/decode + verify.
    let mut precommits = Vec::new();
    for kp in &mut keys[..3] {
        let vote_msg = seal_vote_signing_bytes(
            &CHAIN,
            EPOCH,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            state_root,
            Some(1_800_000_000),
            None,
        );
        let sig = kp.sign(&vote_msg).to_bytes();
        assert_eq!(sig.len(), 29_857);
        let vote = SealVote {
            epoch: EPOCH,
            round: 0,
            kind: SealVoteKind::Precommit,
            validator: kp.address(),
            seal_id: Some(seal_id),
            state_root,
            signature: sig.clone(),
            reported_unix: Some(1_800_000_000),
            wide_state_commitment: None,
        };
        assert_eq!(vote.verify(&CHAIN, &comm), Some(100));
        let mut vote_wire = Vec::new();
        vote.encode_extended_into(&mut vote_wire);
        let mut vpos = 0;
        assert_eq!(
            SealVote::decode_extended_from(&vote_wire, &mut vpos),
            Some(vote)
        );
        assert_eq!(vpos, vote_wire.len());
        precommits.push(SealPrecommit {
            validator: kp.address(),
            state_root,
            signature: sig,
            reported_unix: Some(1_800_000_000),
            wide_state_commitment: None,
        });
    }
    let cert = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id,
        precommits,
    };
    assert!(cert.verify(&CHAIN, &comm));
    let mut cert_wire = Vec::new();
    cert.encode_into(&mut cert_wire);
    let mut cpos = 0;
    let decoded_cert =
        SealCertificate::decode_from(&cert_wire, &mut cpos).expect("SLH-DSA-256s cert decodes");
    assert_eq!(cpos, cert_wire.len());
    assert_eq!(decoded_cert, cert);
    assert!(decoded_cert.verify(&CHAIN, &comm));

    // 3. HandoverCertificate with SLH-DSA-256s signatures encode/decode + verify.
    let from_epoch = EpochId(EPOCH.0 - 1);
    let to_epoch = EpochId(from_epoch.0 + 8);
    let from_seal = seal("from-cp");
    let to_seal = seal("to-cp");
    let hmsg = seal_handover_message(&CHAIN, from_epoch, &from_seal, to_epoch, &to_seal);
    let hvotes: Vec<HandoverVote> = keys[..3]
        .iter_mut()
        .map(|kp| HandoverVote {
            from_epoch,
            from_seal_id: from_seal,
            to_epoch,
            to_seal_id: to_seal,
            validator: kp.address(),
            signature: kp.sign(hmsg.as_bytes()).to_bytes(),
        })
        .collect();
    let hcert = HandoverCertificate::from_votes(&CHAIN, &comm, &hvotes)
        .expect("SLH-DSA-256s handover certificate builds");
    assert!(hcert.verify_with_interval(&CHAIN, &comm, 8));
    let mut hwire = Vec::new();
    hcert.encode_into(&mut hwire);
    let mut hpos = 0;
    let decoded_h =
        HandoverCertificate::decode_from(&hwire, &mut hpos).expect("SLH-DSA-256s handover decodes");
    assert_eq!(hpos, hwire.len());
    assert!(decoded_h.verify_with_interval(&CHAIN, &comm, 8));

    // 4. BFT-DAG vertex & DagOrderVote signed by SLH-DSA-256s verify & roundtrip.
    let vertex = crate::DagVertex::sign(
        CHAIN,
        EPOCH,
        0,
        &mut keys[0],
        vec![],
        vec![seal("dag-tx-1")],
    )
    .expect("SLH-DSA-256s DagVertex signs");
    assert!(vertex.verify(&CHAIN, &comm));

    let batch_digest = seal("dag-batch");
    let dag_msg = crate::dag_order_vote_message(&CHAIN, EPOCH, 1, vertex.id, batch_digest);
    let dag_vote = crate::DagOrderVote {
        epoch: EPOCH,
        wave: 1,
        anchor_id: vertex.id,
        batch_digest,
        validator: keys[0].address(),
        signature: keys[0].sign(dag_msg.as_bytes()).to_bytes(),
    };
    assert_eq!(dag_vote.signature.len(), 29_857);
    assert_eq!(dag_vote.verify(&CHAIN, &comm), Some(100));
    let mut dag_wire = Vec::new();
    dag_vote.encode_into(&mut dag_wire);
    let mut dpos = 0;
    let decoded_dv = crate::DagOrderVote::decode_from(&dag_wire, &mut dpos)
        .expect("SLH-DSA-256s DagOrderVote decodes");
    assert_eq!(dpos, dag_wire.len());
    assert_eq!(decoded_dv.verify(&CHAIN, &comm), Some(100));
}

/// Regression test for `C-03`: an unlocked or older-locked validator that has advanced to
/// `round = 6` (`keep_floor = 4`) MUST NOT livelock when a re-proposal carries `valid_round = 0`
/// (`vr < round - 2`). Both re-gossiped round-0 prevotes AND compact `PolkaCertificate`s must
/// justify the proposal and let the validator prevote `Some(s0)`!
#[test]
fn c03_old_valid_round_polka_past_pruning_window_does_not_livelock() {
    let mut keys: Vec<Keypair> = (0..4).map(keypair).collect();
    let comm = committee_of(&keys, &[100, 100, 100, 100]);
    let seed = seal("c03-seed");
    let s0 = seal("polka-round-0");

    // Helper: sign a round-0 polka from validators 0, 1, 2 (weight 300 >= 267).
    let r0_prevotes: Vec<SealVote> = (0..3)
        .map(|i| sign_vote(&mut keys[i], 0, SealVoteKind::Prevote, Some(s0)))
        .collect();

    // Build a PolkaCertificate using an observer engine that witnessed round 0.
    let mut holder = SealEngine::new(
        CHAIN,
        comm.clone(),
        &seed,
        Some(keys[0].address()),
        SealTimeouts::default(),
    )
    .unwrap();
    let _ = holder.start();
    for v in &r0_prevotes {
        let _ = holder.on_vote(v.clone());
    }
    let polka_cert = holder
        .polka_certificate(0, &s0)
        .expect("holder must produce compact PolkaCertificate for round 0");
    assert!(polka_cert.verify(&CHAIN, &comm));
    let mut cert_bytes = Vec::new();
    polka_cert.encode_into(&mut cert_bytes);
    let mut pos = 0;
    let decoded_cert = PolkaCertificate::decode_from(&cert_bytes, &mut pos).expect("decode polka");
    assert_eq!(pos, cert_bytes.len());
    assert_eq!(decoded_cert, polka_cert);

    // Path 1: Unlocked validator at round 6 receives proposal(round=6, valid_round=Some(0), s0)
    // followed by re-gossiped round-0 prevotes (which old `is_pruned_past_round` dropped!).
    let mut victim_gossip = SealEngine::new(
        CHAIN,
        comm.clone(),
        &seed,
        Some(keys[3].address()),
        SealTimeouts::default(),
    )
    .unwrap();
    let _ = victim_gossip.start();
    for r in 0..6u32 {
        let _ = victim_gossip.on_timeout(r, SealStep::Propose);
        let _ = victim_gossip.on_timeout(r, SealStep::Prevote);
        let _ = victim_gossip.on_timeout(r, SealStep::Precommit);
    }
    assert_eq!(victim_gossip.round(), 6);
    assert_eq!(victim_gossip.step(), SealStep::Propose);

    let prop6_addr = victim_gossip.proposer(6);
    let prop6_idx = keys.iter().position(|k| k.address() == prop6_addr).unwrap();
    let prop6_msg = seal_proposal_message(&CHAIN, EPOCH, 6, Some(0), &s0);
    let prop6 = SealProposal {
        epoch: EPOCH,
        round: 6,
        valid_round: Some(0),
        seal_id: s0,
        proposer: prop6_addr,
        signature: keys[prop6_idx].sign(prop6_msg.as_bytes()).to_bytes(),
    };

    // Feed proposal first: victim cannot prevote yet without round-0 polka.
    let acts = victim_gossip.on_proposal(prop6.clone(), true);
    assert!(acts.is_empty());
    // Now feed round-0 prevotes (vr = 0 < 6 - 2 = 4): victim MUST accept them and prevote `Some(s0)`!
    let mut prevoted_s0 = false;
    for v in &r0_prevotes {
        for act in victim_gossip.on_vote(v.clone()) {
            if act
                == (SealAction::Vote {
                    round: 6,
                    kind: SealVoteKind::Prevote,
                    seal_id: Some(s0),
                })
            {
                prevoted_s0 = true;
            }
        }
    }
    assert!(
        prevoted_s0,
        "unlocked node at round 6 must accept valid_round=0 prevotes and prevote Some(s0)"
    );

    // Path 2: Validator at round 10 receives proposal(round=10, valid_round=Some(0), s0) paired
    // with `PolkaCertificate` via `on_proposal_with_polka` -> immediately prevotes `Some(s0)`!
    let mut victim_cert = SealEngine::new(
        CHAIN,
        comm.clone(),
        &seed,
        Some(keys[3].address()),
        SealTimeouts::default(),
    )
    .unwrap();
    let _ = victim_cert.start();
    for r in 0..10u32 {
        let _ = victim_cert.on_timeout(r, SealStep::Propose);
        let _ = victim_cert.on_timeout(r, SealStep::Prevote);
        let _ = victim_cert.on_timeout(r, SealStep::Precommit);
    }
    assert_eq!(victim_cert.round(), 10);
    let prop10_addr = victim_cert.proposer(10);
    let prop10_idx = keys
        .iter()
        .position(|k| k.address() == prop10_addr)
        .unwrap();
    let prop10_msg = seal_proposal_message(&CHAIN, EPOCH, 10, Some(0), &s0);
    let prop10 = SealProposal {
        epoch: EPOCH,
        round: 10,
        valid_round: Some(0),
        seal_id: s0,
        proposer: prop10_addr,
        signature: keys[prop10_idx].sign(prop10_msg.as_bytes()).to_bytes(),
    };
    let acts = victim_cert.on_proposal_with_polka(prop10, true, Some(decoded_cert));
    assert!(acts.contains(&SealAction::Vote {
        round: 10,
        kind: SealVoteKind::Prevote,
        seal_id: Some(s0),
    }));
}

/// Regression test for `05 HIGH-01`: persisting signed `SealProposal` inside `SealSafetyState`
/// prevents an honest proposer that crashes before prevoting from proposing a conflicting seal
/// on restart!
#[test]
fn high01_persisted_proposal_prevents_proposer_equivocation_on_crash_before_prevote() {
    let mut keys: Vec<Keypair> = (0..4).map(keypair).collect();
    let comm = committee_of(&keys, &[100, 100, 100, 100]);
    let seed = seal("high01-seed");

    let probe = SealEngine::new(CHAIN, comm.clone(), &seed, None, SealTimeouts::default()).unwrap();
    let r0_proposer = probe.proposer(0);
    let prop_idx = keys
        .iter()
        .position(|k| k.address() == r0_proposer)
        .unwrap();

    let mut engine = SealEngine::new(
        CHAIN,
        comm.clone(),
        &seed,
        Some(r0_proposer),
        SealTimeouts::default(),
    )
    .unwrap();
    let start_acts = engine.start();
    assert!(start_acts.contains(&SealAction::Propose {
        round: 0,
        valid_round: None,
        seal_id: None,
    }));

    // Proposer builds seal `s_first`, records it into safety state BEFORE gossiping, and crashes
    // BEFORE prevoting!
    let s_first = seal("first-proposed-seal");
    let s_second = seal("conflicting-seal");
    assert!(engine.record_own_proposal(0, None, s_first));
    assert!(!engine.record_own_proposal(0, None, s_second));
    assert_eq!(engine.signed_proposal(0), Some((None, s_first)));

    let safety = engine.safety_state();
    assert!(safety.signed.is_empty(), "crashed before prevoting");
    assert_eq!(safety.signed_proposal(0), Some((None, s_first)));
    let encoded = safety.encode();
    let decoded = SealSafetyState::decode(&encoded).expect("V4 safety state decodes");
    assert_eq!(decoded, safety);

    // On restart, `resume()` MUST instruct the proposer to re-emit the exact same `Some(s_first)`
    // instead of `None` (which would cause proposal equivocation!).
    let mut restarted = SealEngine::new(
        CHAIN,
        comm,
        &seed,
        Some(r0_proposer),
        SealTimeouts::default(),
    )
    .unwrap();
    let resume_acts = restarted.resume(&decoded);
    assert!(
        resume_acts.contains(&SealAction::Propose {
            round: 0,
            valid_round: None,
            seal_id: Some(s_first),
        }),
        "restarted proposer must re-propose persisted s_first, got {resume_acts:?}"
    );
    assert!(!restarted.record_own_proposal(0, None, s_second));
    let _ = &mut keys[prop_idx];
}

/// Regression test for `05 MED-02`: a poisoned `votes[0]` (forged, wrong-seal, or wrong-epoch)
/// MUST NOT abort `HandoverCertificate::from_votes` when a valid quorum exists in `votes[1..]`.
#[test]
fn med02_handover_certificate_from_votes_ignores_poisoned_first_vote() {
    let mut keys: Vec<Keypair> = (0..4).map(keypair).collect();
    let comm = committee_of(&keys, &[100, 100, 100, 100]); // epoch 7 => from_epoch = 6
    let from_epoch = EpochId(EPOCH.0 - 1);
    let to_epoch = EpochId(from_epoch.0 + 16);
    let from_seal = seal("from-cp");
    let to_seal = seal("to-cp");
    let fake_to = seal("poisoned-cp");

    let forged_first = HandoverVote {
        from_epoch,
        from_seal_id: from_seal,
        to_epoch,
        to_seal_id: fake_to,
        validator: keys[3].address(),
        signature: vec![0xde; 64], // invalid signature & wrong seal
    };
    let msg = seal_handover_message(&CHAIN, from_epoch, &from_seal, to_epoch, &to_seal);
    let mut votes = vec![forged_first];
    for kp in keys.iter_mut().take(3) {
        votes.push(HandoverVote {
            from_epoch,
            from_seal_id: from_seal,
            to_epoch,
            to_seal_id: to_seal,
            validator: kp.address(),
            signature: kp.sign(msg.as_bytes()).to_bytes(),
        });
    }
    // Also test a VALID minority conflicting `votes[0]` (signed by Byzantine validator 3):
    let bad_msg = seal_handover_message(&CHAIN, from_epoch, &from_seal, to_epoch, &fake_to);
    let signed_minority_first = HandoverVote {
        from_epoch,
        from_seal_id: from_seal,
        to_epoch,
        to_seal_id: fake_to,
        validator: keys[3].address(),
        signature: keys[3].sign(bad_msg.as_bytes()).to_bytes(),
    };
    let mut votes_with_signed_minority = vec![signed_minority_first];
    votes_with_signed_minority.extend(votes[1..].iter().cloned());

    for case in [&votes, &votes_with_signed_minority] {
        let cert = HandoverCertificate::from_votes(&CHAIN, &comm, case)
            .expect("valid quorum in votes[1..] must assemble despite poisoned votes[0]");
        assert_eq!(cert.to_seal_id, to_seal);
        assert_eq!(cert.signatures.len(), 3);
        assert!(cert.verify(&CHAIN, &comm));
    }
}
