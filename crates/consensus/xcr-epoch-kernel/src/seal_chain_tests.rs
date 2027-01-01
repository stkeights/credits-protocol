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

//! Tests for [`crate::seal_chain`]: a node that catches up adopts a peer's chain and ledger only
//! when certified seals prove them (audit finding XCR-04).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use xcr_consensus::{
    HandoverCertificate, HandoverVote, NetworkProfile, QuorumCommittee, RuleSchedule,
    SealCertificate, SealPrecommit, SealVoteKind, seal_handover_message, seal_vote_signing_bytes,
};
use xcr_crypto::{HybridKeyBundle, Keypair, SignatureScheme, domain_hash};
use xcr_ponc::{ComputeShare, WorkProof};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, SecurityEndurancePool};
use xcr_wire_protocol::p2p::{SealHeader, SealReserves};

use crate::seal::{SealShares, committee_root, seal_header, seal_outcome, verify_seal_shares};
use crate::seal_chain::{
    ChainRejected, ChainTip, SealLink, SealProof, backs_rival_genesis, check_certified_snapshot,
    check_seal_chain, checkpoint_interval,
};

const CHAIN: ChainDomain = ChainDomain::new("xcr-chain-test", Hash32::ZERO);
const MIN_AUTHORS: usize = 3;

fn hash(tag: &str) -> Hash32 {
    domain_hash("XCR.TEST.SEAL_CHAIN", &[tag.as_bytes()])
}

fn keypair(i: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::Ed25519, [0x40 + i; 32])
}

/// A chain built honestly: Epoch 0's seal mined by four authors, then certified seals whose
/// committee is the one Epoch 0 elected.
struct Fixture {
    rules: RuleSchedule,
    epoch0_seed: Hash32,
    keys: BTreeMap<Address, Keypair>,
    links: Vec<SealLink>,
    bundles: BTreeMap<Address, HybridKeyBundle>,
}

fn mine_shares(rules: &RuleSchedule, seed: &Hash32, keys: &[Keypair]) -> SealShares {
    let r0 = rules.rules_at(EpochId(0));
    keys.iter()
        .map(|kp| {
            let share = ComputeShare::mine_cpu_share(
                EpochId(0),
                seed,
                kp.address(),
                None,
                vec![],
                0,
                r0.min_cpu_zero_bits,
                &r0.ponc_vm,
            );
            (share, kp.public_key(), kp.public_key())
        })
        .collect()
}

fn genesis_link(rules: &RuleSchedule, seed: &Hash32, shares: SealShares) -> SealLink {
    let verified =
        verify_seal_shares(rules, EpochId(0), seed, &[], &shares).expect("honest shares verify");
    let outcome = seal_outcome(
        rules,
        EpochId(0),
        seed,
        Amount::ZERO,
        crate::seal::SupplyBeforeSeal::default(),
        &verified,
        SecurityEndurancePool::new(),
    );
    let header = seal_header(
        EpochId(0),
        seed,
        &Hash32::ZERO,
        1_000,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares,
        &outcome,
    );
    SealLink {
        header,
        next_committee: SealLink::seats_of(&outcome.next_committee),
        proof: SealProof::Genesis(shares),
    }
}

/// Signs a certificate for `link` by `signers`, each precommit naming `root` and signing
/// `reported_unix: Some(link.header.time_unix)` for Devnet's active `median_seal_clock`.
fn certify(
    keys: &mut BTreeMap<Address, Keypair>,
    signers: &[Address],
    link: &SealLink,
    roots: &[Hash32],
) -> SealCertificate {
    let id = link.seal_id(&CHAIN);
    let epoch = link.header.epoch;
    let reported_unix = Some(link.header.time_unix);
    SealCertificate {
        epoch,
        round: 0,
        seal_id: id,
        precommits: signers
            .iter()
            .zip(roots.iter().cycle())
            .map(|(address, root)| {
                let kp = keys.get_mut(address).expect("a signer's key");
                let msg = seal_vote_signing_bytes(
                    &CHAIN,
                    epoch,
                    0,
                    SealVoteKind::Precommit,
                    Some(id),
                    *root,
                    reported_unix,
                    None,
                );
                SealPrecommit {
                    validator: *address,
                    state_root: *root,
                    signature: kp.sign(&msg).to_bytes(),
                    reported_unix,
                    wide_state_commitment: None,
                }
            })
            .collect(),
    }
}

/// A certified seal for `tip.next_epoch` that keeps the same committee, with every member's
/// precommit naming `root`.
fn certified_link(keys: &mut BTreeMap<Address, Keypair>, tip: &ChainTip, root: Hash32) -> SealLink {
    let committee = tip.committee.as_ref().expect("a committee");
    let epoch = tip.next_epoch;
    let mut link = SealLink {
        header: SealHeader {
            epoch,
            epoch_seed: tip.next_epoch_seed,
            prev_seal_id: tip.seal_id,
            time_unix: tip.time_unix + 60,
            cumulative_ponc_work: tip.claimed_header_work.max(tip.cumulative_work),
            body_digest: hash(&format!("body {}", epoch.0)),
            next_epoch_seed: hash(&format!("seed {}", epoch.0 + 1)),
            next_committee_root: Hash32::ZERO,
            endurance_after: tip.endurance,
            ..SealHeader::default()
        },
        proof: SealProof::Genesis(Vec::new()),
        next_committee: SealLink::seats_of(committee),
    };
    link.header.next_committee_root = committee_root(&link.elected_committee());
    let signers: Vec<Address> = committee.members().iter().map(|m| m.address).collect();
    link.proof = SealProof::Certified(certify(keys, &signers, &link, &[root]));
    link
}

/// Epoch 0's seal and `certified` certified seals after it; the last one's precommits name
/// `root`, the others a root of their own.
fn fixture(certified: usize, root: Hash32) -> Fixture {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let epoch0_seed = hash("epoch 0");
    let miners: Vec<Keypair> = (0..4).map(keypair).collect();
    let shares = mine_shares(&rules, &epoch0_seed, &miners);
    let mut keys: BTreeMap<Address, Keypair> =
        miners.into_iter().map(|kp| (kp.address(), kp)).collect();
    let mut links = vec![genesis_link(&rules, &epoch0_seed, shares)];
    let mut tip = ChainTip::after(&CHAIN, &links[0]);
    for i in 0..certified {
        let named = if i + 1 == certified {
            root
        } else {
            hash(&format!("root {i}"))
        };
        let link = certified_link(&mut keys, &tip, named);
        tip = ChainTip::after(&CHAIN, &link);
        links.push(link);
    }
    Fixture {
        rules,
        epoch0_seed,
        keys,
        links,
        bundles: BTreeMap::new(),
    }
}

impl Fixture {
    fn genesis(&self) -> ChainTip {
        ChainTip::genesis(self.epoch0_seed)
    }

    fn chain(&self, from: &ChainTip, links: &[SealLink]) -> Result<Vec<ChainTip>, ChainRejected> {
        self.chain_from(std::slice::from_ref(from), links)
    }

    fn chain_from(
        &self,
        trusted: &[ChainTip],
        links: &[SealLink],
    ) -> Result<Vec<ChainTip>, ChainRejected> {
        check_seal_chain(
            &CHAIN,
            &self.rules,
            MIN_AUTHORS,
            trusted,
            links,
            &self.bundles,
        )
    }

    fn snapshot(
        &self,
        from: &ChainTip,
        links: &[SealLink],
        root: &Hash32,
    ) -> Result<(ChainTip, Vec<ChainTip>), ChainRejected> {
        check_certified_snapshot(
            &CHAIN,
            &self.rules,
            MIN_AUTHORS,
            std::slice::from_ref(from),
            links,
            &self.bundles,
            root,
        )
    }

    fn committee(&self) -> QuorumCommittee {
        self.links[0].elected_committee()
    }
}

#[cfg_attr(test, test)]
fn an_honest_chain_from_genesis_and_its_snapshot_are_adopted() {
    let root = hash("the ledger after seal 1");
    let f = fixture(2, root);
    let tips = f.chain(&f.genesis(), &f.links).expect("an honest chain");
    assert_eq!(tips.len(), 3);
    assert_eq!(tips[2].next_epoch, EpochId(3));
    assert_eq!(tips[2].seal_id, f.links[2].seal_id(&CHAIN));
    let (at, tips) = f
        .snapshot(&f.genesis(), &f.links, &root)
        .expect("the attested snapshot");
    assert_eq!(at.next_epoch, EpochId(2));
    assert_eq!(at.seal_id, f.links[1].seal_id(&CHAIN));
    assert_eq!(tips.len(), 3);
}

#[cfg_attr(test, test)]
fn a_node_checks_the_chain_from_its_own_latest_seal() {
    let root = hash("root");
    let f = fixture(3, root);
    let own = ChainTip::after(&CHAIN, &f.links[0]);
    let tips = f
        .chain(&own, &f.links)
        .expect("the chain past its own seal");
    assert_eq!(tips.len(), 3);
    let (at, _) = f.snapshot(&own, &f.links, &root).expect("attested");
    assert_eq!(at.next_epoch, EpochId(3));

    // A chain that forks from the seal it applied is refused, as is one that never reaches it.
    let forked = ChainTip {
        seal_id: hash("another seal 0"),
        ..own.clone()
    };
    assert_eq!(
        f.chain(&forked, &f.links).unwrap_err(),
        ChainRejected("the chain forks from the seals this node has applied")
    );
    let ahead = ChainTip {
        next_epoch: EpochId(9),
        ..own.clone()
    };
    assert_eq!(
        f.chain(&ahead, &f.links).unwrap_err(),
        ChainRejected("the chain does not reach the last seal this node trusts")
    );
    // Nothing past the node's own tip: nothing to adopt.
    let tip = ChainTip::after(&CHAIN, &f.links[3]);
    assert!(f.snapshot(&tip, &f.links, &root).is_err());
    let one_past = ChainTip::after(&CHAIN, &f.links[2]);
    assert_eq!(
        f.snapshot(&one_past, &f.links, &root).unwrap_err(),
        ChainRejected("the chain does not reach past the seals this node has applied")
    );
}

/// A forged Epoch 0 seal is refused whatever work it claims: invented digests, inflated
/// weight, too few authors, or an outcome its shares do not lead to.
#[cfg_attr(test, test)]
fn a_forged_genesis_seal_is_refused_whatever_work_it_claims() {
    let root = hash("root");
    let f = fixture(1, root);
    let SealProof::Genesis(shares) = &f.links[0].proof else {
        unreachable!("Epoch 0 is proven by work")
    };

    let refused = |shares: SealShares| {
        let mut links = f.links.clone();
        links[0].proof = SealProof::Genesis(shares);
        f.chain(&f.genesis(), &links).is_err()
    };
    // An invented work digest.
    let mut forged = shares.clone();
    if let WorkProof::CpuVm { digest, .. } = &mut forged[0].0.work {
        *digest = hash("invented work");
    }
    assert!(refused(forged));
    // Any amount of claimed work.
    let mut forged = shares.clone();
    for (share, _, _) in &mut forged {
        share.verified_weight = u64::MAX / 8;
    }
    assert!(refused(forged));
    // A share from a different author than its key.
    let mut forged = shares.clone();
    forged[1].1 = keypair(9).public_key();
    assert!(refused(forged));

    // Honest work from too few authors: refused, even with a header that matches it.
    let few = mine_shares(&f.rules, &f.epoch0_seed, &[keypair(0), keypair(1)]);
    let link = genesis_link(&f.rules, &f.epoch0_seed, few);
    assert_eq!(
        f.chain(&f.genesis(), &[link]).unwrap_err(),
        ChainRejected("Epoch 0's seal carries work from too few authors")
    );

    // Honest shares, but a header electing the forger's own committee.
    let mut link = f.links[0].clone();
    let outsiders: Vec<Keypair> = (20..24).map(keypair).collect();
    let committee = QuorumCommittee::new(
        EpochId(1),
        outsiders
            .iter()
            .map(|kp| xcr_consensus::QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 1,
                wan_rtt_ms: 165,
            })
            .collect(),
    );
    link.next_committee = SealLink::seats_of(&committee);
    link.header.next_committee_root = committee_root(&link.elected_committee());
    assert_eq!(
        f.chain(&f.genesis(), &[link.clone()]).unwrap_err(),
        ChainRejected("Epoch 0's seal does not lead where its header says")
    );
    // Or a different next seed, or a different body.
    let mut link = f.links[0].clone();
    link.header.next_epoch_seed = hash("a seed the forger likes");
    assert!(f.chain(&f.genesis(), &[link]).is_err());
    let mut link = f.links[0].clone();
    link.header.body_digest = hash("another body");
    assert!(f.chain(&f.genesis(), &[link]).is_err());
}

#[cfg_attr(test, test)]
fn only_epoch_0_is_proven_by_work() {
    let root = hash("root");
    let f = fixture(2, root);
    let mut links = f.links.clone();
    links[1].proof = f.links[0].proof.clone();
    assert_eq!(
        f.chain(&f.genesis(), &links).unwrap_err(),
        ChainRejected("only Epoch 0's seal is proven by work")
    );
    // And Epoch 0 cannot be certified instead.
    let mut links = f.links.clone();
    links[0].proof = f.links[1].proof.clone();
    assert_eq!(
        f.chain(&f.genesis(), &links).unwrap_err(),
        ChainRejected("Epoch 0's seal must be proven by its work")
    );
}

#[cfg_attr(test, test)]
fn a_certificate_signed_by_keys_outside_the_committee_is_refused() {
    let root = hash("root");
    let mut f = fixture(2, root);
    let outsiders: Vec<Keypair> = (20..24).map(keypair).collect();
    let addresses: Vec<Address> = outsiders.iter().map(Keypair::address).collect();
    f.keys
        .extend(outsiders.into_iter().map(|kp| (kp.address(), kp)));
    let mut links = f.links.clone();
    links[2].proof = SealProof::Certified(certify(&mut f.keys, &addresses, &links[2], &[root]));
    assert_eq!(
        f.chain(&f.genesis(), &links).unwrap_err(),
        ChainRejected("a seal's certificate is not signed by a quorum of its committee")
    );
    assert!(f.snapshot(&f.genesis(), &links, &root).is_err());

    // Members short of a quorum are refused too.
    let members: Vec<Address> = f.committee().members().iter().map(|m| m.address).collect();
    let committee = f.committee();
    let mut weight = 0;
    let short: Vec<Address> = members
        .iter()
        .copied()
        .take_while(|a| {
            weight += committee.get_member(a).expect("member").weight;
            weight < committee.quorum_threshold()
        })
        .collect();
    let mut links = f.links.clone();
    links[2].proof = SealProof::Certified(certify(&mut f.keys, &short, &links[2], &[root]));
    assert!(f.chain(&f.genesis(), &links).is_err());

    // A valid certificate of another seal is refused.
    let mut links = f.links.clone();
    links[2].proof = f.links[1].proof.clone();
    assert_eq!(
        f.chain(&f.genesis(), &links).unwrap_err(),
        ChainRejected("a certificate is for another seal")
    );
}

#[cfg_attr(test, test)]
fn a_gap_or_a_broken_link_refuses_the_chain() {
    let root = hash("root");
    let mut f = fixture(3, root);
    // A missing seal.
    let mut gap = f.links.clone();
    gap.remove(2);
    assert_eq!(
        f.chain(&f.genesis(), &gap).unwrap_err(),
        ChainRejected("a seal is missing from the chain")
    );
    // Links out of order.
    let mut swapped = f.links.clone();
    swapped.swap(1, 2);
    assert!(f.chain(&f.genesis(), &swapped).is_err());

    // A seal re-certified by the committee but following another seal.
    let mut broken = f.links.clone();
    broken[2].header.prev_seal_id = hash("a seal that never was");
    let signers: Vec<Address> = f.committee().members().iter().map(|m| m.address).collect();
    broken[2].proof =
        SealProof::Certified(certify(&mut f.keys, &signers, &broken[2], &[hash("x")]));
    assert_eq!(
        f.chain(&f.genesis(), &broken).unwrap_err(),
        ChainRejected("a seal does not follow the seal before it")
    );
    // Or naming another epoch seed.
    let mut broken = f.links.clone();
    broken[2].header.epoch_seed = hash("a seed of its own");
    broken[2].proof =
        SealProof::Certified(certify(&mut f.keys, &signers, &broken[2], &[hash("x")]));
    assert_eq!(
        f.chain(&f.genesis(), &broken).unwrap_err(),
        ChainRejected("a seal names the wrong epoch seed")
    );

    // Any header field changed after certification breaks the certificate.
    let mut changed = f.links.clone();
    changed[2].header.endurance_after = changed[2]
        .header
        .endurance_after
        .saturating_add(Amount::from_bits(1));
    assert_eq!(
        f.chain(&f.genesis(), &changed).unwrap_err(),
        ChainRejected("a certificate is for another seal")
    );
    // A committee swapped in without changing the header's root.
    let mut swapped = f.links.clone();
    swapped[1].next_committee[0].2 += 1_000;
    assert_eq!(
        f.chain(&f.genesis(), &swapped).unwrap_err(),
        ChainRejected("the committee a seal elects is not the one its header names")
    );
    // A committee whose keys do not match its addresses.
    let mut mislabelled = f.links.clone();
    mislabelled[1].next_committee[0].1 = keypair(30).public_key();
    assert_eq!(
        f.chain(&f.genesis(), &mislabelled).unwrap_err(),
        ChainRejected("a seal elects a malformed committee")
    );
}

#[cfg_attr(test, test)]
fn a_state_whose_root_differs_from_the_certified_root_is_refused() {
    let root = hash("the honest ledger");
    let mut f = fixture(2, root);
    assert_eq!(
        f.snapshot(&f.genesis(), &f.links, &hash("a forged ledger"))
            .unwrap_err(),
        ChainRejected("the snapshot's state root is not the one the committee attests")
    );
    assert!(f.snapshot(&f.genesis(), &f.links, &Hash32::ZERO).is_err());

    // A third of the weight or less naming the root does not attest it: they may all be faulty.
    let committee = f.committee();
    let members: Vec<Address> = committee.members().iter().map(|m| m.address).collect();
    let forged = hash("a forged ledger");
    let total = committee.total_weight();
    let mut named = 0u64;
    let roots: Vec<Hash32> = members
        .iter()
        .map(|a| {
            let w = committee.get_member(a).expect("member").weight;
            if (named + w) * 3 <= total {
                named += w;
                forged
            } else {
                root
            }
        })
        .collect();
    assert!(
        named > 0,
        "the fixture's committee has a member below a third"
    );
    let mut links = f.links.clone();
    let last = links.len() - 1;
    links[last].proof = SealProof::Certified(certify(&mut f.keys, &members, &links[last], &roots));
    assert!(f.chain(&f.genesis(), &links).is_ok());
    assert!(f.snapshot(&f.genesis(), &links, &root).is_ok());
    assert!(f.snapshot(&f.genesis(), &links, &forged).is_err());

    // The snapshot must be attested by a certificate after it, not by Epoch 0's work alone.
    assert_eq!(
        f.snapshot(&f.genesis(), &f.links[..1], &root).unwrap_err(),
        ChainRejected("the chain does not reach past the seals this node has applied")
    );
}

/// The handover from checkpoint link `from` to checkpoint link `to`, signed by `signers`.
fn handover(
    keys: &mut BTreeMap<Address, Keypair>,
    signers: &[Address],
    from: &SealLink,
    to: &SealLink,
) -> HandoverCertificate {
    let votes: Vec<HandoverVote> = signers
        .iter()
        .map(|address| {
            let message = seal_handover_message(
                &CHAIN,
                from.header.epoch,
                &from.seal_id(&CHAIN),
                to.header.epoch,
                &to.seal_id(&CHAIN),
            );
            HandoverVote {
                from_epoch: from.header.epoch,
                from_seal_id: from.seal_id(&CHAIN),
                to_epoch: to.header.epoch,
                to_seal_id: to.seal_id(&CHAIN),
                validator: *address,
                signature: keys
                    .get_mut(address)
                    .expect("a signer's key")
                    .sign(message.as_bytes())
                    .to_bytes(),
            }
        })
        .collect();
    HandoverCertificate {
        from_epoch: votes[0].from_epoch,
        from_seal_id: votes[0].from_seal_id,
        to_epoch: votes[0].to_epoch,
        to_seal_id: votes[0].to_seal_id,
        signatures: votes
            .into_iter()
            .map(|vote| xcr_consensus::HandoverSignature {
                validator: vote.validator,
                signature: vote.signature,
            })
            .collect(),
    }
}

impl Fixture {
    /// The chain a server keeps once every checkpoint has its handover: Epoch 0's seal, one
    /// skip link per later checkpoint up to `last_checkpoint`, then every seal after it.
    fn skip_chain(&mut self, last_checkpoint: u64) -> Vec<SealLink> {
        let interval = checkpoint_interval(self.rules.network());
        let members: Vec<Address> = self
            .committee()
            .members()
            .iter()
            .map(|m| m.address)
            .collect();
        let mut out = vec![self.links[0].clone()];
        let mut at = interval;
        while at <= last_checkpoint {
            let from = self.links[(at - interval) as usize].clone();
            let mut to = self.links[at as usize].clone();
            to.proof = SealProof::Handover(handover(
                &mut self.keys,
                &members,
                &from,
                &self.links[at as usize],
            ));
            out.push(to);
            at += interval;
        }
        out.extend(self.links[last_checkpoint as usize + 1..].iter().cloned());
        out
    }
}

/// A node far behind, even a brand-new one starting from Epoch 0, checks one link per
/// checkpoint interval and the seals since the last checkpoint, not every seal.
#[cfg_attr(test, test)]
fn a_joiner_far_behind_checks_one_link_per_checkpoint() {
    let root = hash("the ledger after seal 42");
    let mut f = fixture(43, root);
    let interval = checkpoint_interval(f.rules.network());
    assert_eq!(interval, 8);
    let skip = f.skip_chain(40);
    assert_eq!(
        skip.len(),
        1 + 5 + 3,
        "Epoch 0, five checkpoints, seals 41 to 43"
    );
    assert!(skip.len() * 4 < f.links.len());

    let (at, tips) = f
        .snapshot(&f.genesis(), &skip, &root)
        .expect("the skip chain proves the snapshot");
    assert_eq!(at.next_epoch, EpochId(43));
    assert_eq!(at.seal_id, f.links[42].seal_id(&CHAIN));
    let full = f.chain(&f.genesis(), &f.links).expect("the full chain");
    let last = tips.last().expect("tips");
    let full_last = full.last().expect("tips");
    assert_eq!(
        (last.next_epoch, last.seal_id, last.next_epoch_seed),
        (
            full_last.next_epoch,
            full_last.seal_id,
            full_last.next_epoch_seed
        )
    );
    assert_eq!(
        last.committee.as_ref().map(committee_root),
        full_last.committee.as_ref().map(committee_root)
    );

    // A node that applied seal 19 itself, which the skip chain does not hold, checks it from
    // its last checkpoint (seal 16) instead, never from Epoch 0.
    let own = ChainTip::after(&CHAIN, &f.links[19]);
    let own_checkpoint = ChainTip::after(&CHAIN, &f.links[16]);
    let tips = f
        .chain_from(&[own.clone(), own_checkpoint, f.genesis()], &skip)
        .expect("from its own checkpoint");
    assert_eq!(tips.first().map(|t| t.next_epoch), Some(EpochId(25)));
    // A node whose own checkpoint seal differs from the chain's refuses it.
    let forked_checkpoint = ChainTip {
        seal_id: hash("another seal 16"),
        ..ChainTip::after(&CHAIN, &f.links[16])
    };
    assert_eq!(
        f.chain_from(&[own.clone(), forked_checkpoint, f.genesis()], &skip)
            .unwrap_err(),
        ChainRejected("the chain forks from the seals this node has applied")
    );
    // A node that applied seal 41 checks only the seals after it.
    let recent = ChainTip::after(&CHAIN, &f.links[41]);
    let tips = f
        .chain_from(&[recent, f.genesis()], &skip)
        .expect("from its own seal");
    assert_eq!(tips.len(), 2);
}

/// A skip link is refused unless a quorum of the committee the previous checkpoint elected
/// signed a handover to exactly that seal, from exactly that checkpoint.
#[cfg_attr(test, test)]
fn a_forged_skip_link_is_refused() {
    let root = hash("root");
    let mut f = fixture(27, root);
    let skip = f.skip_chain(24);
    assert!(f.snapshot(&f.genesis(), &skip, &root).is_ok());
    let members: Vec<Address> = f.committee().members().iter().map(|m| m.address).collect();

    // Signed by keys outside the checkpoint committee.
    let outsiders: Vec<Keypair> = (20..24).map(keypair).collect();
    let addresses: Vec<Address> = outsiders.iter().map(Keypair::address).collect();
    f.keys
        .extend(outsiders.into_iter().map(|kp| (kp.address(), kp)));
    let mut forged = skip.clone();
    forged[2].proof =
        SealProof::Handover(handover(&mut f.keys, &addresses, &f.links[8], &f.links[16]));
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover is not signed by a quorum of the checkpoint committee")
    );

    // Members short of a quorum.
    let committee = f.committee();
    let mut weight = 0;
    let short: Vec<Address> = members
        .iter()
        .copied()
        .take_while(|a| {
            weight += committee.get_member(a).expect("member").weight;
            weight < committee.quorum_threshold()
        })
        .collect();
    let mut forged = skip.clone();
    forged[2].proof = SealProof::Handover(handover(&mut f.keys, &short, &f.links[8], &f.links[16]));
    assert!(f.chain(&f.genesis(), &forged).is_err());

    // A forged checkpoint seal: its header changed (another committee, another seed) after
    // the handover was signed, or a handover the committee signed for another seal.
    let mut forged = skip.clone();
    forged[2].header.next_epoch_seed = hash("a seed the forger likes");
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover is for another seal")
    );
    let mut forged = skip.clone();
    let mut fake = f.links[16].clone();
    fake.header.body_digest = hash("a body the committee never decided");
    forged[2] = fake.clone();
    forged[2].proof =
        SealProof::Handover(handover(&mut f.keys, &members, &f.links[8], &f.links[16]));
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover is for another seal")
    );
    // A handover from another checkpoint seal than the one the chain is at.
    let mut other_from = f.links[8].clone();
    other_from.header.time_unix += 1;
    let mut forged = skip.clone();
    forged[2].proof =
        SealProof::Handover(handover(&mut f.keys, &members, &other_from, &f.links[16]));
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover is for another seal")
    );

    // A skip that does not go from one checkpoint to the next: over two intervals, or from a
    // seal that is not a checkpoint.
    let mut forged = vec![skip[0].clone(), skip[2].clone()];
    forged[1].proof =
        SealProof::Handover(handover(&mut f.keys, &members, &f.links[0], &f.links[16]));
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover does not lead from one checkpoint to the next")
    );
    let mut forged: Vec<SealLink> = f.links[..=9].to_vec();
    let mut to = f.links[17].clone();
    to.proof = SealProof::Handover(handover(&mut f.keys, &members, &f.links[9], &f.links[17]));
    forged.push(to);
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover does not lead from one checkpoint to the next")
    );
    // Epoch 0's seal cannot be replaced by a handover.
    let mut forged = skip.clone();
    forged[0].proof = forged[1].proof.clone();
    assert!(f.chain(&f.genesis(), &forged).is_err());
}

/// A chain from an Epoch 0 mined by `miners` (indexes for [`keypair`]), with `certified`
/// certified seals after it, each signed by the whole committee that Epoch 0 elected.
fn chain_mined_by(
    rules: &RuleSchedule,
    seed: &Hash32,
    miners: &[u8],
    certified: usize,
) -> Vec<SealLink> {
    let miners: Vec<Keypair> = miners.iter().map(|&i| keypair(i)).collect();
    let shares = mine_shares(rules, seed, &miners);
    let mut keys: BTreeMap<Address, Keypair> =
        miners.into_iter().map(|kp| (kp.address(), kp)).collect();
    let mut links = vec![genesis_link(rules, seed, shares)];
    let mut tip = ChainTip::after(&CHAIN, &links[0]);
    for i in 0..certified {
        let link = certified_link(&mut keys, &tip, hash(&format!("rival root {i}")));
        tip = ChainTip::after(&CHAIN, &link);
        links.push(link);
    }
    links
}

/// The weight in `committee` of the members among `miners`, as a share of its whole weight.
fn weight_of(committee: &QuorumCommittee, miners: &[u8]) -> (u128, u128) {
    let held: u128 = miners
        .iter()
        .filter_map(|&i| committee.get_member(&keypair(i).address()))
        .map(|m| u128::from(m.weight))
        .sum();
    (held, u128::from(committee.total_weight()))
}

/// Proves CLAIM-ATK-04: a node whose only seal is an Epoch 0 that no certificate has followed
/// leaves it for a chain from another Epoch 0 only when members of its own committee holding
/// more than a third of that committee's weight signed the chain's seals. A minority that sealed
/// an Epoch 0 of its own, and certified seals after it among itself, is refused even when one
/// member of the node's committee signs with it; the chain the node's committee went on with is
/// taken, checked from Epoch 0 like any chain.
#[cfg_attr(test, test)]
fn a_minority_epoch_0_cannot_pull_a_node_off_its_own() {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = hash("epoch 0");
    // The node's own Epoch 0, mined by miners 0 to 3: their committee is the node's.
    let own = chain_mined_by(&rules, &seed, &[0, 1, 2, 3], 0);
    let committee = own[0].elected_committee();

    // Most of the node's committee went on from an Epoch 0 that also credits miner 4.
    let majority = chain_mined_by(&rules, &seed, &[0, 1, 2, 4], 2);
    let (held, total) = weight_of(&committee, &[0, 1, 2]);
    assert!(
        held * 3 > total,
        "three of four members hold more than a third"
    );
    assert!(backs_rival_genesis(&CHAIN, &committee, &majority));
    // Checked from Epoch 0, the chain holds; from the node's own seal it is a fork, which is
    // why the node may start from Epoch 0 only when its committee backs the chain.
    let genesis = ChainTip::genesis(seed);
    let bundles = BTreeMap::new();
    let tips = check_seal_chain(
        &CHAIN,
        &rules,
        MIN_AUTHORS,
        std::slice::from_ref(&genesis),
        &majority,
        &bundles,
    )
    .expect("the majority's chain checks from Epoch 0");
    assert_eq!(tips.len(), 3);
    let own_tip = ChainTip::after(&CHAIN, &own[0]);
    assert_eq!(
        check_seal_chain(
            &CHAIN,
            &rules,
            MIN_AUTHORS,
            &[own_tip, genesis],
            &majority,
            &bundles
        )
        .unwrap_err(),
        ChainRejected("the chain forks from the seals this node has applied")
    );

    // A minority of its own: miners 7, 8 and 9 seal an Epoch 0 and certify seals after it.
    // Valid by work, certified by its own committee, and longer than the node's chain, yet none
    // of the node's committee signed it.
    let minority = chain_mined_by(&rules, &seed, &[7, 8, 9], 4);
    tips_check(&rules, &seed, &minority);
    assert!(!backs_rival_genesis(&CHAIN, &committee, &minority));

    // With one member of the node's committee among them, the minority still holds a third of
    // its weight or less (no member may hold more than a third).
    let with_one = chain_mined_by(&rules, &seed, &[3, 7, 8, 9], 4);
    let (held, total) = weight_of(&committee, &[3]);
    assert!(held * 3 <= total);
    assert!(!backs_rival_genesis(&CHAIN, &committee, &with_one));

    // Signatures that do not verify count for nothing: the majority's certificates with their
    // signatures swapped between members.
    let mut forged = majority.clone();
    for link in &mut forged {
        if let SealProof::Certified(certificate) = &mut link.proof {
            let first = certificate.precommits[0].signature.clone();
            let n = certificate.precommits.len();
            for i in 0..n {
                let next = if i + 1 < n {
                    certificate.precommits[i + 1].signature.clone()
                } else {
                    first.clone()
                };
                certificate.precommits[i].signature = next;
            }
        }
    }
    assert!(!backs_rival_genesis(&CHAIN, &committee, &forged));
}

/// The chain checks from Epoch 0.
fn tips_check(rules: &RuleSchedule, seed: &Hash32, links: &[SealLink]) {
    check_seal_chain(
        &CHAIN,
        rules,
        MIN_AUTHORS,
        &[ChainTip::genesis(*seed)],
        links,
        &BTreeMap::new(),
    )
    .expect("the chain checks from Epoch 0");
}

/// Every chain case, run by the pre-sign suite as well as by `cargo test`.
pub(crate) fn run_release_cases() -> Result<(), String> {
    let cases: &[(&str, fn())] = &[
        (
            "honest_chain",
            an_honest_chain_from_genesis_and_its_snapshot_are_adopted,
        ),
        (
            "from_own_seal",
            a_node_checks_the_chain_from_its_own_latest_seal,
        ),
        (
            "forged_genesis",
            a_forged_genesis_seal_is_refused_whatever_work_it_claims,
        ),
        ("only_epoch_0_by_work", only_epoch_0_is_proven_by_work),
        (
            "outside_committee",
            a_certificate_signed_by_keys_outside_the_committee_is_refused,
        ),
        (
            "gap_or_broken_link",
            a_gap_or_a_broken_link_refuses_the_chain,
        ),
        (
            "wrong_root",
            a_state_whose_root_differs_from_the_certified_root_is_refused,
        ),
        (
            "checkpoint_skip",
            a_joiner_far_behind_checks_one_link_per_checkpoint,
        ),
        ("forged_skip", a_forged_skip_link_is_refused),
        (
            "minority_epoch_0",
            a_minority_epoch_0_cannot_pull_a_node_off_its_own,
        ),
        (
            "rival_handover",
            handover_signatures_of_the_own_committee_back_a_rival_epoch_0,
        ),
    ];
    for (name, case) in cases {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(case)).is_err() {
            return Err(format!("kernel.seal_chain {name} failed"));
        }
    }
    Ok(())
}

/// Proves CLAIM-ATK-04 for handovers: they count as signatures of the node's committee too. A
/// chain that keeps only a checkpoint link signed by members of the node's committee backs the
/// move; one signed only by others does not.
#[cfg_attr(test, test)]
fn handover_signatures_of_the_own_committee_back_a_rival_epoch_0() {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = hash("epoch 0");
    let own = chain_mined_by(&rules, &seed, &[0, 1, 2, 3], 0);
    let committee = own[0].elected_committee();
    let rival = chain_mined_by(&rules, &seed, &[0, 1, 2, 4], 1);
    let mut keys: BTreeMap<Address, Keypair> = [0u8, 1, 2, 4]
        .iter()
        .map(|&i| (keypair(i).address(), keypair(i)))
        .collect();
    let signers: Vec<Address> = [0u8, 1, 2].iter().map(|&i| keypair(i).address()).collect();
    let mut skip = rival[1].clone();
    skip.proof = SealProof::Handover(handover(&mut keys, &signers, &rival[0], &rival[1]));
    assert!(backs_rival_genesis(
        &CHAIN,
        &committee,
        &[rival[0].clone(), skip.clone()]
    ));
    let outsiders: Vec<Address> = [4u8].iter().map(|&i| keypair(i).address()).collect();
    skip.proof = SealProof::Handover(handover(&mut keys, &outsiders, &rival[0], &rival[1]));
    assert!(!backs_rival_genesis(
        &CHAIN,
        &committee,
        &[rival[0].clone(), skip]
    ));
}

#[cfg(test)]
mod remediation_tests {
    use super::*;
    use crate::seal_chain::SealChain;
    use xcr_consensus::QuorumMember;

    #[test]
    fn expected_genesis_pin_and_unfinalized_epoch0_heavier_handover_reorg() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let seed = hash("epoch 0 cons-02");
        let own_links = chain_mined_by(&rules, &seed, &[0, 1, 2], 0);
        // Disjoint rival with more authors and certified follow-ups (lacks `own_backs`!).
        let disjoint_links = chain_mined_by(&rules, &seed, &[3, 4, 5, 6, 7], 2);
        // Backed rival: > 1/3 of `own` (`[0, 1]` out of `[0, 1, 2]`) signed its certified links!
        let backed_links = chain_mined_by(&rules, &seed, &[0, 1, 3, 4, 5], 2);
        let weaker_links = chain_mined_by(&rules, &seed, &[8, 9], 2);

        // 1. Pinned genesis seal rejects any valid-work Epoch 0 with a different seal_id.
        let expected_id = backed_links[0].seal_id(&CHAIN);
        let mut pinned = SealChain::new(CHAIN, rules.clone(), MIN_AUTHORS, seed)
            .with_expected_genesis_seal(Some(expected_id));
        let err = pinned
            .accept_handover_batch(&own_links, &BTreeMap::new())
            .expect_err("wrong genesis seal_id must be rejected when pinned");
        assert_eq!(
            err,
            ChainRejected("Epoch 0's seal does not match the pinned genesis seal")
        );
        pinned
            .accept_handover_batch(&backed_links, &BTreeMap::new())
            .expect("matching pinned genesis chain must be accepted");
        assert_eq!(pinned.expected_genesis_seal_id(), Some(expected_id));
        assert!(!pinned.is_unfinalized_epoch0_only());

        // 2. Unpinned bootstrap node with an unfinalized Epoch-0-only seal rejects weaker chains
        //    AND disjoint chains with no own-committee backing (`C-6`), then yields ONLY when > 1/3
        //    of its own Epoch 0 committee backs the rival chain (`backs_rival_genesis`).
        let mut unpinned = SealChain::new(CHAIN, rules.clone(), MIN_AUTHORS, seed);
        unpinned
            .accept_handover_batch(&own_links, &BTreeMap::new())
            .expect("initial provisional Epoch 0 seal accepted");
        assert!(unpinned.is_unfinalized_epoch0_only());
        let initial_work = unpinned.cumulative_work();
        assert!(initial_work > 0);

        assert!(
            unpinned
                .accept_handover_batch(&weaker_links, &BTreeMap::new())
                .is_err(),
            "2-author chain below min_authors must be rejected"
        );
        assert!(
            unpinned
                .accept_handover_batch(&disjoint_links, &BTreeMap::new())
                .is_err(),
            "disjoint rival genesis without >1/3 own-committee backing must be rejected (C-6)"
        );
        assert!(unpinned.is_unfinalized_epoch0_only());

        unpinned
            .accept_handover_batch(&backed_links, &BTreeMap::new())
            .expect(
                "unfinalized Epoch-0-only chain must yield when >1/3 of own committee backs rival",
            );
        assert!(!unpinned.is_unfinalized_epoch0_only());
        assert_eq!(unpinned.latest_tip().next_epoch, EpochId(3));

        // 3. Once finalized past Epoch 0, even a rival backed by own committee is rejected.
        let heaviest_rival = chain_mined_by(&rules, &seed, &[0, 1, 10, 11, 12, 13, 14], 3);
        let err = unpinned
            .accept_handover_batch(&heaviest_rival, &BTreeMap::new())
            .expect_err("finalized chain must never reorg Epoch 0");
        assert_eq!(
            err,
            ChainRejected("the chain forks from the seals this node has applied")
        );
    }

    #[test]
    fn c6_sybil_epoch0_with_fabricated_u64_max_committee_weights_cannot_hijack_provisional_chain() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let seed = hash("epoch 0 c-6 sybil");

        // Honest node holds a provisional Epoch 0 seal mined by honest participants `[0, 1, 2, 3]`.
        let honest_links = chain_mined_by(&rules, &seed, &[0, 1, 2, 3], 0);
        let mut honest_chain = SealChain::new(CHAIN, rules.clone(), MIN_AUTHORS, seed);
        honest_chain
            .accept_handover_batch(&honest_links, &BTreeMap::new())
            .expect("honest provisional Epoch 0 accepted");
        assert!(honest_chain.is_unfinalized_epoch0_only());
        let honest_genesis_id = honest_chain.latest_tip().seal_id;

        // Attacker builds a rival Epoch 0 with 3 Sybil keys `[20, 21, 22]`, then signs Epoch 1
        // electing themselves with fabricated weights `u64::MAX / 4` each, and signs Epoch 2!
        let sybil_miners: Vec<Keypair> = [20u8, 21, 22].into_iter().map(keypair).collect();
        let sybil_shares = mine_shares(&rules, &seed, &sybil_miners);
        let sybil_vm = rules.rules_at(EpochId(0)).ponc_vm;
        let sybil_epoch0_work: u128 = sybil_shares
            .iter()
            .map(|(sh, _, _)| xcr_ponc::physical_share_work_u128(sh, &sybil_vm))
            .sum();
        let mut sybil_keys: BTreeMap<Address, Keypair> = sybil_miners
            .into_iter()
            .map(|kp| (kp.address(), kp))
            .collect();
        let sybil_e0 = genesis_link(&rules, &seed, sybil_shares);
        let tip0 = ChainTip::after(&CHAIN, &sybil_e0);

        // Epoch 1: Sybils self-certify a fabricated next_committee with weight `u64::MAX / 4` each.
        let inflated_weight = u64::MAX / 4;
        let fabricated_comm = QuorumCommittee::new(
            EpochId(2),
            sybil_keys
                .values()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: inflated_weight,
                    wan_rtt_ms: 50,
                })
                .collect(),
        );
        let mut sybil_e1 = SealLink {
            header: SealHeader {
                epoch: EpochId(1),
                epoch_seed: tip0.next_epoch_seed,
                prev_seal_id: tip0.seal_id,
                time_unix: tip0.time_unix + 60,
                cumulative_ponc_work: tip0.cumulative_work,
                body_digest: hash("sybil-e1-body"),
                next_epoch_seed: hash("sybil-e2-seed"),
                next_committee_root: committee_root(&fabricated_comm),
                endurance_after: tip0.endurance,
                ..SealHeader::default()
            },
            proof: SealProof::Genesis(Vec::new()),
            next_committee: SealLink::seats_of(&fabricated_comm),
        };
        let e0_signers: Vec<Address> = tip0
            .committee
            .as_ref()
            .unwrap()
            .members()
            .iter()
            .map(|m| m.address)
            .collect();
        sybil_e1.proof = SealProof::Certified(certify(
            &mut sybil_keys,
            &e0_signers,
            &sybil_e1,
            &[hash("sybil-r1")],
        ));
        let tip1 = check_seal_chain(
            &CHAIN,
            &rules,
            MIN_AUTHORS,
            &[ChainTip::genesis(seed)],
            &[sybil_e0.clone(), sybil_e1.clone()],
            &BTreeMap::new(),
        )
        .expect("sybil e0+e1 valid internally")
        .pop()
        .unwrap();

        // Epoch 2: Certified by the fabricated `3 * (u64::MAX / 4)` committee!
        let sybil_e2 = certified_link(&mut sybil_keys, &tip1, hash("sybil-r2"));
        let sybil_links = vec![sybil_e0, sybil_e1, sybil_e2];

        // 1. Verify cumulative_work is NOT inflated by fabricated `u64::MAX / 4` committee weights.
        let verified_sybil_tips = check_seal_chain(
            &CHAIN,
            &rules,
            MIN_AUTHORS,
            &[ChainTip::genesis(seed)],
            &sybil_links,
            &BTreeMap::new(),
        )
        .expect("sybil chain checks from genesis");
        assert_eq!(
            verified_sybil_tips.last().unwrap().cumulative_work,
            sybil_epoch0_work,
            "certified links must never inflate cumulative_work with unchecked committee weights"
        );

        // 2. Verify the Sybil chain CANNOT hijack the honest node's provisional Epoch 0 chain!
        assert!(
            honest_chain
                .accept_handover_batch(&sybil_links, &BTreeMap::new())
                .is_err(),
            "3 Sybil Epoch 0 shares with fabricated u64::MAX/4 weights must not hijack honest Epoch 0"
        );
        assert_eq!(honest_chain.latest_tip().seal_id, honest_genesis_id);
        assert!(honest_chain.is_unfinalized_epoch0_only());
    }

    #[test]
    fn epoch_u64_max_overflow_and_malformed_committee_overflow_are_rejected_without_panic() {
        let f = fixture(2, hash("cons-03-06-08"));

        // 1. CONS-03: EpochId(u64::MAX) header in check_seal_chain returns Err cleanly without panic.
        let max_tip = ChainTip {
            next_epoch: EpochId(u64::MAX),
            seal_id: hash("maxprev"),
            next_epoch_seed: hash("maxseed"),
            time_unix: 10_000,
            committee: Some(f.committee()),
            endurance: Amount::ZERO,
            cumulative_work: 1,
            claimed_header_work: 1,
        };
        let mut overflow_link = f.links[1].clone();
        overflow_link.header.epoch = EpochId(u64::MAX);
        overflow_link.header.prev_seal_id = max_tip.seal_id;
        overflow_link.header.epoch_seed = max_tip.next_epoch_seed;
        let err = check_seal_chain(
            &CHAIN,
            &f.rules,
            MIN_AUTHORS,
            &[max_tip],
            &[overflow_link],
            &f.bundles,
        )
        .expect_err("EpochId(u64::MAX) link must be rejected cleanly");
        assert_eq!(err, ChainRejected("seal epoch overflow"));

        // Also check verify_seal_shares at EpochId(u64::MAX) returns Err cleanly.
        match verify_seal_shares(&f.rules, EpochId(u64::MAX), &f.epoch0_seed, &[], &[]) {
            Err(share_err) => assert_eq!(share_err.0, "seal epoch overflow"),
            Ok(_) => panic!("EpochId(u64::MAX) seal shares must fail cleanly"),
        }

        // 2. CONS-06: Malformed next_committee with [u64::MAX, u64::MAX] weights or 0 weight is
        //    rejected before panicking or collapsing quorum.
        let mut bad_comm_chain = f.links.clone();
        bad_comm_chain[1].next_committee[0].2 = u64::MAX;
        bad_comm_chain[1].next_committee[1].2 = u64::MAX;
        let err = f
            .chain(&f.genesis(), &bad_comm_chain)
            .expect_err("overflowing committee weights must be rejected");
        assert_eq!(err, ChainRejected("a seal elects a malformed committee"));

        let mut zero_weight_chain = f.links.clone();
        zero_weight_chain[1].next_committee[0].2 = 0;
        let err = f
            .chain(&f.genesis(), &zero_weight_chain)
            .expect_err("zero-weight committee seat must be rejected");
        assert_eq!(err, ChainRejected("a seal elects a malformed committee"));

        // 3. CONS-08: Signalled max_committee_members upgrade across a Handover skip-link is
        //    accepted without replaying intermediate epoch signal tallies, while sequential
        //    Certified links enforce exact active RuleSchedule limits.
        let custom_schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| r.max_committee_members = 4)
            .expect("fixed tight cap")
            .with_local_test_signalled_activation(1, EpochId(2), 4, 2, |r| {
                r.max_committee_members = 6;
            })
            .expect("signalled cap expansion");

        let mut f_skip = fixture(16, hash("skip-root"));
        f_skip.rules = custom_schedule;
        // Expand link[16]'s elected committee to 5 seats (> genesis 4, <= signalled 6), kept
        // strictly sorted by validator address as required on SealLink::next_committee.
        let extra_kp = keypair(25);
        let mut five_members = f_skip.committee().members().to_vec();
        five_members.push(QuorumMember {
            address: extra_kp.address(),
            public_key: extra_kp.public_key(),
            weight: 10,
            wan_rtt_ms: 10,
        });
        let five_comm = QuorumCommittee::new(EpochId(17), five_members);
        f_skip.links[16].next_committee = SealLink::seats_of(&five_comm);
        f_skip.links[16].header.next_committee_root = committee_root(&five_comm);
        let signers: Vec<Address> = f_skip
            .committee()
            .members()
            .iter()
            .map(|m| m.address)
            .collect();
        f_skip.links[16].proof = SealProof::Certified(certify(
            &mut f_skip.keys,
            &signers,
            &f_skip.links[16],
            &[hash("skip-root")],
        ));

        // Sequential verification without signal tally rejects the 5-member committee.
        let seq_err = f_skip
            .chain(&f_skip.genesis(), &f_skip.links)
            .expect_err("sequential Certified link without signal tally must reject 5 > 4");
        assert_eq!(
            seq_err,
            ChainRejected("a seal elects a malformed committee")
        );

        // Handover skip-link from checkpoint 8 -> checkpoint 16 accepts up to signalled bound (6).
        let skip = f_skip.skip_chain(16);
        let skip_tips = f_skip
            .chain(&f_skip.genesis(), &skip)
            .expect("Handover skip-link must allow signalled max_committee_members upgrade");
        assert_eq!(skip_tips.last().unwrap().next_epoch, EpochId(17));
        assert_eq!(
            skip_tips
                .last()
                .unwrap()
                .committee
                .as_ref()
                .unwrap()
                .members()
                .len(),
            5
        );
    }

    #[test]
    fn seal_chain_enforces_median_clock_policy_and_wide_state_commitments() {
        use crate::seal_chain::check_certified_snapshot_commitment;
        use xcr_primitives::{DigestWidth, StateCommitment};

        // 1. On LocalDevnet (`median_seal_clock == true`), a certificate missing `reported_unix`
        //    is rejected even with valid V2 signatures!
        let root = hash("policy-root");
        let mut f = fixture(2, root);
        let id1 = f.links[1].seal_id(&CHAIN);
        let signers: Vec<Address> = f.committee().members().iter().map(|m| m.address).collect();
        let no_clock_cert = SealCertificate {
            epoch: EpochId(1),
            round: 0,
            seal_id: id1,
            precommits: signers
                .iter()
                .map(|addr| {
                    let kp = f.keys.get_mut(addr).unwrap();
                    let msg = xcr_consensus::seal_vote_message(
                        &CHAIN,
                        EpochId(1),
                        0,
                        SealVoteKind::Precommit,
                        Some(&id1),
                        &root,
                    );
                    SealPrecommit {
                        validator: *addr,
                        state_root: root,
                        signature: kp.sign(msg.as_bytes()).to_bytes(),
                        reported_unix: None,
                        wide_state_commitment: None,
                    }
                })
                .collect(),
        };
        let mut missing_clock_links = f.links.clone();
        missing_clock_links[1].proof = SealProof::Certified(no_clock_cert.clone());
        assert_eq!(
            f.chain(&f.genesis(), &missing_clock_links).unwrap_err(),
            ChainRejected("a seal's certificate is not signed by a quorum of its committee")
        );

        // 2. On TestnetBeta v1 (`median_seal_clock == false`), V2 certificates without
        //    `reported_unix` are accepted while clock-carrying certificates are rejected.
        let tn_rules = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let tip0 = ChainTip::after(&CHAIN, &f.links[0]);
        let mut tn_links = f.links[..2].to_vec();
        tn_links[1].proof = SealProof::Certified(no_clock_cert);
        assert!(
            check_seal_chain(
                &CHAIN,
                &tn_rules,
                MIN_AUTHORS,
                std::slice::from_ref(&tip0),
                &tn_links,
                &f.bundles,
            )
            .is_ok()
        );
        assert!(
            check_seal_chain(
                &CHAIN,
                &tn_rules,
                MIN_AUTHORS,
                std::slice::from_ref(&tip0),
                &f.links[..2],
                &f.bundles,
            )
            .is_err()
        );

        // 3. CLAIM-SAFE-14: Widening `state_commitment_width` to `Bits384` and `Bits512` at
        //    Epochs 2 and 3 enforces exact width on certificates and snapshot verification!
        let wide_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(2), |r| {
                r.state_commitment_width = DigestWidth::Bits384;
            })
            .unwrap()
            .with_local_test_activation(EpochId(3), |r| {
                r.state_commitment_width = DigestWidth::Bits512;
            })
            .unwrap();

        let epoch0_seed = hash("wide-epoch-0");
        let miners: Vec<Keypair> = (0..4)
            .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x60 + i; 32]))
            .collect();
        let shares = mine_shares(&wide_rules, &epoch0_seed, &miners);
        let bundles: BTreeMap<Address, HybridKeyBundle> = miners
            .iter()
            .map(|kp| (kp.address(), kp.hybrid_key_bundle().unwrap().clone()))
            .collect();
        let mut keys: BTreeMap<Address, Keypair> =
            miners.into_iter().map(|kp| (kp.address(), kp)).collect();

        let l0 = genesis_link(&wide_rules, &epoch0_seed, shares);
        let tip0 = ChainTip::after(&CHAIN, &l0);
        let l1 = certified_link(&mut keys, &tip0, hash("e1-root-256"));
        let tip1 = ChainTip::after(&CHAIN, &l1);

        let sign_wide_link = |keys: &mut BTreeMap<Address, Keypair>,
                              tip: &ChainTip,
                              wide: StateCommitment|
         -> SealLink {
            let committee = tip.committee.as_ref().unwrap();
            let epoch = tip.next_epoch;
            let mut link = SealLink {
                header: SealHeader {
                    epoch,
                    epoch_seed: tip.next_epoch_seed,
                    prev_seal_id: tip.seal_id,
                    time_unix: tip.time_unix + 60,
                    cumulative_ponc_work: tip.claimed_header_work.max(tip.cumulative_work),
                    body_digest: hash(&format!("wide-body-{}", epoch.0)),
                    next_epoch_seed: hash(&format!("wide-seed-{}", epoch.0 + 1)),
                    next_committee_root: Hash32::ZERO,
                    endurance_after: tip.endurance,
                    ..SealHeader::default()
                },
                proof: SealProof::Genesis(Vec::new()),
                next_committee: SealLink::seats_of(committee),
            };
            link.header.next_committee_root = committee_root(&link.elected_committee());
            let sid = link.seal_id(&CHAIN);
            let ts = Some(link.header.time_unix);
            let precommits = committee
                .members()
                .iter()
                .map(|m| {
                    let kp = keys.get_mut(&m.address).unwrap();
                    let msg = seal_vote_signing_bytes(
                        &CHAIN,
                        epoch,
                        0,
                        SealVoteKind::Precommit,
                        Some(sid),
                        Hash32::ZERO,
                        ts,
                        Some(wide),
                    );
                    SealPrecommit {
                        validator: m.address,
                        state_root: Hash32::ZERO,
                        signature: kp.sign(&msg).to_bytes(),
                        reported_unix: ts,
                        wide_state_commitment: Some(wide),
                    }
                })
                .collect();
            link.proof = SealProof::Certified(SealCertificate {
                epoch,
                round: 0,
                seal_id: sid,
                precommits,
            });
            link
        };

        let c384 = StateCommitment::V2_384([0x38; 48]);
        let c512 = StateCommitment::V3_512([0x51; 64]);
        let l2 = sign_wide_link(&mut keys, &tip1, c384);
        let tip2 = ChainTip::after(&CHAIN, &l2);
        let l3 = sign_wide_link(&mut keys, &tip2, c512);

        let gen_tip = ChainTip::genesis(epoch0_seed);
        // Epoch 2 (`Bits384`): accepts matching V2_384 commitment, rejects V1_256 and wrong V2_384.
        let (at2, _) = check_certified_snapshot_commitment(
            &CHAIN,
            &wide_rules,
            MIN_AUTHORS,
            std::slice::from_ref(&gen_tip),
            &[l0.clone(), l1.clone(), l2.clone()],
            &bundles,
            &c384,
        )
        .expect("384-bit certified snapshot must verify");
        assert_eq!(at2.next_epoch, EpochId(2));
        assert!(
            check_certified_snapshot(
                &CHAIN,
                &wide_rules,
                MIN_AUTHORS,
                std::slice::from_ref(&gen_tip),
                &[l0.clone(), l1.clone(), l2.clone()],
                &bundles,
                &hash("wrong-256"),
            )
            .is_err()
        );
        assert!(
            check_certified_snapshot_commitment(
                &CHAIN,
                &wide_rules,
                MIN_AUTHORS,
                std::slice::from_ref(&gen_tip),
                &[l0.clone(), l1.clone(), l2.clone()],
                &bundles,
                &StateCommitment::V2_384([0x99; 48]),
            )
            .is_err()
        );

        // Epoch 3 (`Bits512`): accepts matching V3_512 commitment, rejects V2_384!
        let (at3, _) = check_certified_snapshot_commitment(
            &CHAIN,
            &wide_rules,
            MIN_AUTHORS,
            std::slice::from_ref(&gen_tip),
            &[l0.clone(), l1.clone(), l2.clone(), l3.clone()],
            &bundles,
            &c512,
        )
        .expect("512-bit certified snapshot must verify");
        assert_eq!(at3.next_epoch, EpochId(3));
        assert!(
            check_certified_snapshot_commitment(
                &CHAIN,
                &wide_rules,
                MIN_AUTHORS,
                std::slice::from_ref(&gen_tip),
                &[l0.clone(), l1.clone(), l2.clone(), l3],
                &bundles,
                &c384,
            )
            .is_err()
        );

        // A 256-bit certificate submitted at Epoch 2 (where Bits384 is required) is rejected!
        let bad_l2_256 = certified_link(&mut keys, &tip1, hash("downgraded-256"));
        assert!(
            check_seal_chain(
                &CHAIN,
                &wide_rules,
                MIN_AUTHORS,
                std::slice::from_ref(&gen_tip),
                &[l0, l1, bad_l2_256],
                &bundles,
            )
            .is_err()
        );
    }

    #[test]
    fn accept_handover_batch_truncates_stale_links_when_joining_at_checkpoint() {
        let root = hash("truncate-root");
        let mut f = fixture(27, root);
        // Apply seals 0..=19 sequentially (checkpoint at 16, plus 3 intermediate links 17, 18, 19).
        let mut chain = SealChain::new(CHAIN, f.rules.clone(), MIN_AUTHORS, f.epoch0_seed);
        chain
            .accept_handover_batch(&f.links[..=19], &f.bundles)
            .expect("initial 0..=19 accepted");
        assert_eq!(chain.links().len(), 20);
        assert_eq!(chain.latest_tip().next_epoch, EpochId(20));

        // Incoming skip chain holds 0, 8, 16, 24, 25, 26, 27 (omits 17..=19, joins at checkpoint 16).
        let skip = f.skip_chain(24);
        let tip = chain
            .accept_handover_batch(&skip, &f.bundles)
            .expect("skip chain joining at checkpoint 16 accepted");
        assert_eq!(tip.next_epoch, EpochId(28));
        // Intermediate links 17, 18, 19 must be truncated before extending with 24, 25, 26, 27.
        let epochs: Vec<u64> = chain.links().iter().map(|l| l.header.epoch.0).collect();
        let expected: Vec<u64> = (0..=16).chain([24, 25, 26, 27]).collect();
        assert_eq!(epochs, expected);
    }

    #[test]
    fn cumulative_ponc_work_tracks_across_certified_and_handover_and_rejects_decrease() {
        let root = hash("c04-work-root");
        let mut f = fixture(9, root);
        let base_work = f.links[0].header.cumulative_ponc_work;
        let members: Vec<Address> = f.committee().members().iter().map(|m| m.address).collect();
        // Increase cumulative_ponc_work on each certified link and re-sign the chain.
        for i in 1..f.links.len() {
            f.links[i].header.prev_seal_id = f.links[i - 1].seal_id(&CHAIN);
            f.links[i].header.cumulative_ponc_work = base_work + (i as u128) * 1_000;
            f.links[i].proof = SealProof::Certified(certify(
                &mut f.keys,
                &members,
                &f.links[i],
                &[hash(&format!("wroot {i}"))],
            ));
        }
        let tips = f.chain(&f.genesis(), &f.links).expect("increasing work ok");
        assert_eq!(tips.last().unwrap().claimed_header_work, base_work + 9_000);
        // P-C01: Without share witnesses, certified links NEVER inflate verified `cumulative_work`!
        assert_eq!(tips.last().unwrap().cumulative_work, base_work);

        let skip = f.skip_chain(8);
        let skip_tips = f.chain(&f.genesis(), &skip).expect("skip increasing ok");
        assert_eq!(
            skip_tips.last().unwrap().claimed_header_work,
            base_work + 9_000
        );
        assert_eq!(skip_tips.last().unwrap().cumulative_work, base_work);

        // Decreasing cumulative_ponc_work on a certified link is rejected.
        let mut bad = f.links[..=2].to_vec();
        bad[2].header.cumulative_ponc_work = bad[1].header.cumulative_ponc_work - 1;
        bad[2].proof = SealProof::Certified(certify(&mut f.keys, &members, &bad[2], &[root]));
        assert_eq!(
            f.chain(&f.genesis(), &bad).unwrap_err(),
            ChainRejected("a seal's cumulative PoNC work decreased")
        );
    }

    #[test]
    fn lb2_mainnet_3_sybil_early_epoch0_seal_rejected_and_min_open_window_enforced() {
        use crate::seal_chain::{
            check_seal_link_with_genesis_unlock_time, validate_genesis_open_window,
        };
        use xcr_consensus::MAINNET_GENESIS_UNIX;

        let btc_6th_conf = MAINNET_GENESIS_UNIX + 3_600;
        // 3 Sybils sealing Epoch 0 at btc_6th_conf + 1s or +1799s on Mainnet MUST be REJECTED!
        assert_eq!(
            validate_genesis_open_window(
                NetworkProfile::Mainnet,
                btc_6th_conf + 1,
                Some(btc_6th_conf)
            ),
            Err(ChainRejected(
                "Epoch 0's seal closed before the minimum genesis open mining window elapsed"
            ))
        );
        assert!(
            validate_genesis_open_window(
                NetworkProfile::Mainnet,
                btc_6th_conf + 1_799,
                Some(btc_6th_conf)
            )
            .is_err()
        );
        // At btc_6th_conf + 1_800s (30 minutes elapsed): ACCEPTED!
        assert_eq!(
            validate_genesis_open_window(
                NetworkProfile::Mainnet,
                btc_6th_conf + 1_800,
                Some(btc_6th_conf)
            ),
            Ok(())
        );
        // P-C02: On Mainnet, missing `btc_genesis_unlock_unix` (`None`) MUST fail closed
        // (NEVER silently fall back to `MAINNET_GENESIS_UNIX + 1_800`!).
        assert_eq!(
            validate_genesis_open_window(NetworkProfile::Mainnet, MAINNET_GENESIS_UNIX + 60, None),
            Err(ChainRejected(
                "Mainnet Epoch 0 requires a verified Bitcoin genesis unlock timestamp"
            ))
        );
        assert_eq!(
            validate_genesis_open_window(
                NetworkProfile::Mainnet,
                MAINNET_GENESIS_UNIX + 1_800,
                None
            ),
            Err(ChainRejected(
                "Mainnet Epoch 0 requires a verified Bitcoin genesis unlock timestamp"
            ))
        );

        // Full end-to-end SealLink rejection on TestnetBeta (`min_genesis_open_secs = 120`):
        let tn_rules = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let tn_chain = NetworkProfile::TestnetBeta.chain_domain();
        let seed = hash("lb2-testnet-e0");
        let sybils: Vec<Keypair> = [30u8, 31, 32].into_iter().map(keypair).collect();
        let shares = mine_shares(&tn_rules, &seed, &sybils);
        let verified = verify_seal_shares(&tn_rules, EpochId(0), &seed, &[], &shares).unwrap();
        let outcome = seal_outcome(
            &tn_rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            crate::seal::SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::new(),
        );
        let unlock_t = 1_800_000_000u64;
        let early_hdr = seal_header(
            EpochId(0),
            &seed,
            &Hash32::ZERO,
            unlock_t + 1, // 1 second after unlock (< 120s minimum!)
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &shares,
            &outcome,
        );
        let early_link = SealLink {
            header: early_hdr,
            next_committee: SealLink::seats_of(&outcome.next_committee),
            proof: SealProof::Genesis(shares.clone()),
        };
        let err = check_seal_link_with_genesis_unlock_time(
            &tn_chain,
            &tn_rules,
            3,
            None,
            Some(unlock_t),
            &ChainTip::genesis(seed),
            &early_link,
            &BTreeMap::new(),
        )
        .expect_err("3 Sybils snap-sealing at T+1s must be rejected");
        assert_eq!(
            err,
            ChainRejected(
                "Epoch 0's seal closed before the minimum genesis open mining window elapsed"
            )
        );

        // Sealing at unlock_t + 120s passes cleanly!
        let legal_hdr = seal_header(
            EpochId(0),
            &seed,
            &Hash32::ZERO,
            unlock_t + 120,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &shares,
            &outcome,
        );
        let legal_link = SealLink {
            header: legal_hdr,
            next_committee: SealLink::seats_of(&outcome.next_committee),
            proof: SealProof::Genesis(shares),
        };
        check_seal_link_with_genesis_unlock_time(
            &tn_chain,
            &tn_rules,
            3,
            None,
            Some(unlock_t),
            &ChainTip::genesis(seed),
            &legal_link,
            &BTreeMap::new(),
        )
        .expect("Epoch 0 seal after min_genesis_open_secs must be accepted");
    }

    #[test]
    fn lb1_disjoint_zero_seed_islands_converge_by_physical_work_and_lock_post_convergence() {
        use crate::seal_chain::{
            GENESIS_CONVERGENCE_EPOCHS, rival_chain_beats_local_in_convergence,
        };

        assert_eq!(GENESIS_CONVERGENCE_EPOCHS, 60);

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let seed = hash("lb1-multi-island");

        // Two completely DISJOINT islands (ZERO committee overlap!):
        // Island A: miners [0, 1, 2], finalized through Epoch 2.
        // Island B: miners [10, 11, 12, 13, 14, 15, 16, 17], finalized through Epoch 2 (heavier!).
        let island_a_links = chain_mined_by(&rules, &seed, &[0, 1, 2], 2);
        let island_b_links = chain_mined_by(&rules, &seed, &[10, 11, 12, 13, 14, 15, 16, 17], 2);

        let work_a = island_a_links.last().unwrap().header.cumulative_ponc_work;
        let work_b = island_b_links.last().unwrap().header.cumulative_ponc_work;
        let (heavy_links, light_links) = if work_b > work_a {
            (&island_b_links, &island_a_links)
        } else {
            (&island_a_links, &island_b_links)
        };
        assert!(
            heavy_links.last().unwrap().header.cumulative_ponc_work
                > light_links.last().unwrap().header.cumulative_ponc_work
        );

        // Node 1 starts on the lighter island; Node 2 starts on the heavier island.
        let mut node_light = SealChain::new(CHAIN, rules.clone(), MIN_AUTHORS, seed)
            .with_genesis_convergence_epochs(GENESIS_CONVERGENCE_EPOCHS);
        let mut node_heavy = SealChain::new(CHAIN, rules.clone(), MIN_AUTHORS, seed)
            .with_genesis_convergence_epochs(GENESIS_CONVERGENCE_EPOCHS);

        assert!(
            node_light
                .replace_chain_if_better(light_links, &BTreeMap::new(), 0)
                .unwrap()
        );
        assert!(
            node_heavy
                .replace_chain_if_better(heavy_links, &BTreeMap::new(), 0)
                .unwrap()
        );
        assert!(node_light.holds_provisional_genesis());
        assert!(node_light.is_in_genesis_convergence_window());
        assert_ne!(node_light.epoch0_seal_id(), node_heavy.epoch0_seal_id());

        // When the two disjoint islands discover each other inside the convergence window:
        // - Lighter island converges onto heavier island (NO >1/3 overlap required!).
        // - Heavier island rejects switching to lighter island (`Ok(false)`).
        // - Both converge to the EXACT same `epoch0_seal_id` and `latest_tip().seal_id`!
        assert!(
            node_light
                .replace_chain_if_better(heavy_links, &BTreeMap::new(), 0)
                .unwrap()
        );
        assert!(
            !node_heavy
                .replace_chain_if_better(light_links, &BTreeMap::new(), 0)
                .unwrap()
        );
        assert_eq!(node_light.epoch0_seal_id(), node_heavy.epoch0_seal_id());
        assert_eq!(
            node_light.latest_tip().seal_id,
            node_heavy.latest_tip().seal_id
        );

        // Exact work tie breaks deterministically and symmetrically on lowest `epoch_0_seal_id`:
        let low_id = Hash32([0x01; 32]);
        let high_id = Hash32([0xfe; 32]);
        assert!(rival_chain_beats_local_in_convergence(
            10_000, &high_id, 10_000, &low_id
        ));
        assert!(!rival_chain_beats_local_in_convergence(
            10_000, &low_id, 10_000, &high_id
        ));

        // Post-convergence (`next_epoch > genesis_convergence_epochs`): long-range rival genesis
        // reorg is strictly REJECTED even if the rival has higher cumulative physical work!
        let mut post_conv = SealChain::new(CHAIN, rules.clone(), MIN_AUTHORS, seed)
            .with_genesis_convergence_epochs(2); // tip next_epoch == 3 > 2 -> post-convergence!
        post_conv
            .replace_chain_if_better(light_links, &BTreeMap::new(), 0)
            .unwrap();
        assert!(!post_conv.is_in_genesis_convergence_window());
        assert!(
            post_conv
                .replace_chain_if_better(heavy_links, &BTreeMap::new(), 0)
                .is_err(),
            "post-convergence rival genesis fork must be rejected"
        );

        // Post-convergence MESS check (`mess_required_work`) scales quadratically with delay and
        // enforces strictly `>` (`A2-MED-01`)!
        let local_w = post_conv.cumulative_work();
        assert!(!post_conv.post_convergence_fork_meets_mess(local_w, 0));
        assert!(post_conv.post_convergence_fork_meets_mess(local_w + 1, 0));
        assert!(!post_conv.post_convergence_fork_meets_mess(local_w * 5, 5)); // 5s / 1s -> 26x needed on Devnet
        assert!(!post_conv.post_convergence_fork_meets_mess(local_w * 26, 5));
        assert!(post_conv.post_convergence_fork_meets_mess(local_w * 26 + 1, 5));
    }

    #[test]
    fn c03_silence_decayed_attacker_fork_with_16384x_less_physical_work_loses_fork_choice() {
        use crate::seal::seal_header_v2;
        use crate::seal_chain::EpochWorkWitness;

        // Build real verified Epoch 0 + Epoch 1 chains WITH cryptographic `EpochWorkWitness`es
        // so both forks' physical PoNC work is cryptographically verified against `body_digest`!
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let seed = hash("c03-silence-fork-attack");

        let build_verified_2_epoch_chain =
            |miner_ids: &[u8],
             extra_min_zero_bits: u32,
             root_tag: &str|
             -> (Vec<SealLink>, BTreeMap<EpochId, EpochWorkWitness>) {
                let miners: Vec<Keypair> = miner_ids.iter().map(|&i| keypair(i)).collect();
                let shares0 = mine_shares(&rules, &seed, &miners);
                let mut keys: BTreeMap<Address, Keypair> = miners
                    .iter()
                    .map(|kp| (kp.address(), kp.try_clone().unwrap()))
                    .collect();
                let l0 = genesis_link(&rules, &seed, shares0.clone());
                let tip0 = ChainTip::after_with_rules(&CHAIN, &rules, &l0);

                // Mine real Epoch 1 shares at `extra_min_zero_bits` (`>= min_cpu_zero_bits`).
                let r1 = rules.rules_at(EpochId(1));
                let shares1: SealShares = miners
                    .iter()
                    .map(|kp| {
                        let sh = ComputeShare::mine_cpu_share(
                            EpochId(1),
                            &tip0.next_epoch_seed,
                            kp.address(),
                            None,
                            vec![],
                            0,
                            extra_min_zero_bits.max(r1.min_cpu_zero_bits),
                            &r1.ponc_vm,
                        );
                        (sh, kp.public_key(), kp.public_key())
                    })
                    .collect();
                let verified1 = verify_seal_shares(
                    &rules,
                    EpochId(1),
                    &tip0.next_epoch_seed,
                    &shares0,
                    &shares1,
                )
                .expect("e1 shares verify");
                let outcome1 = seal_outcome(
                    &rules,
                    EpochId(1),
                    &tip0.next_epoch_seed,
                    Amount::ZERO,
                    crate::seal::SupplyBeforeSeal::default(),
                    &verified1,
                    SecurityEndurancePool {
                        balance: tip0.endurance,
                    },
                );
                let hdr1 = seal_header_v2(
                    &CHAIN,
                    0,
                    EpochId(1),
                    &tip0.next_epoch_seed,
                    &tip0.seal_id,
                    tip0.time_unix + 60,
                    Hash32::ZERO,
                    tip0.cumulative_work,
                    &[],
                    &SealReserves::default(),
                    Amount::ZERO,
                    &shares1,
                    &outcome1,
                );
                let mut l1 = SealLink {
                    header: hdr1,
                    proof: SealProof::Genesis(Vec::new()),
                    next_committee: SealLink::seats_of(&outcome1.next_committee),
                };
                let signers: Vec<Address> = l0.next_committee.iter().map(|(a, _, _)| *a).collect();
                l1.proof =
                    SealProof::Certified(certify(&mut keys, &signers, &l1, &[hash(root_tag)]));

                let mut witnesses = BTreeMap::new();
                witnesses.insert(
                    EpochId(1),
                    EpochWorkWitness {
                        ops: Vec::new(),
                        reserves: SealReserves::default(),
                        settled_fees: Amount::ZERO,
                        shares: shares1,
                        trailing_fee_ems_after_bits: outcome1
                            .uses_supply_line_body_v2
                            .then_some(outcome1.trailing_fee_ems_after_bits),
                        prev_difficulty_q8: None,
                        prev_seal_shares: shares0,
                        silent_intervals: 0,
                    },
                );
                (vec![l0, l1], witnesses)
            };

        // Honest chain mines real high-difficulty shares (`z >= 10`) on Epoch 1;
        // silence-decayed attacker mines minimal `z >= 3` shares (128x less physical work!).
        let (honest_links, honest_witnesses) =
            build_verified_2_epoch_chain(&[0, 1, 2, 3], 10, "honest-high-phys");
        let (attacker_links, attacker_witnesses) =
            build_verified_2_epoch_chain(&[20, 21, 22], 3, "attacker-low-phys");
        assert!(
            honest_links[1].header.cumulative_ponc_work
                > attacker_links[1].header.cumulative_ponc_work
        );

        let now_unix = 2_000;
        let mut node = SealChain::new(CHAIN, rules.clone(), MIN_AUTHORS, seed)
            .with_genesis_convergence_epochs(60);
        assert!(
            node.replace_chain_if_better_with_witnesses_at(
                &attacker_links,
                &attacker_witnesses,
                &BTreeMap::new(),
                0,
                now_unix,
            )
            .unwrap()
        );
        assert!(
            node.replace_chain_if_better_with_witnesses_at(
                &honest_links,
                &honest_witnesses,
                &BTreeMap::new(),
                0,
                now_unix,
            )
            .unwrap(),
            "honest high-physical-work chain with verified witness must beat low-work attacker fork"
        );
        assert_eq!(node.epoch0_seal_id(), Some(honest_links[0].seal_id(&CHAIN)));
        // Re-offering the low-work attacker fork MUST NOT dislodge honest Mainnet!
        assert!(
            !node
                .replace_chain_if_better_with_witnesses_at(
                    &attacker_links,
                    &attacker_witnesses,
                    &BTreeMap::new(),
                    0,
                    now_unix,
                )
                .unwrap()
        );
        assert_eq!(node.epoch0_seal_id(), Some(honest_links[0].seal_id(&CHAIN)));
    }

    #[test]
    fn pc01_forged_u128_max_and_unverified_cumulative_work_cannot_hijack_convergence() {
        use crate::seal_chain::{
            EpochWorkWitness, check_seal_link, check_seal_link_with_witness_at,
        };

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let seed = hash("pc01-sybil-convergence-hijack");

        // Honest Mainnet-like island: 10 miners `[0..10]`.
        let honest_links = chain_mined_by(&rules, &seed, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 2);
        let mut honest_node = SealChain::new(CHAIN, rules.clone(), MIN_AUTHORS, seed)
            .with_genesis_convergence_epochs(60);
        assert!(
            honest_node
                .replace_chain_if_better(&honest_links, &BTreeMap::new(), 0)
                .unwrap()
        );
        let honest_e0 = honest_node.epoch0_seal_id();
        let honest_work = honest_node.cumulative_work();

        // 3 Sybils `[40, 41, 42]` mine a trivial Epoch 0 (`W_sybil < W_honest`).
        let sybil_links = chain_mined_by(&rules, &seed, &[40, 41, 42], 2);
        let mut sybil_keys: BTreeMap<Address, Keypair> = [40u8, 41, 42]
            .into_iter()
            .map(keypair)
            .map(|kp| (kp.address(), kp))
            .collect();
        let sybil_signers: Vec<Address> = sybil_links[0]
            .next_committee
            .iter()
            .map(|(a, _, _)| *a)
            .collect();
        assert!(sybil_links[0].header.cumulative_ponc_work < honest_work);

        // Attack 1: 3 Sybils self-certify Epoch 1 with `cumulative_ponc_work = u128::MAX`!
        let mut max_attack = sybil_links.clone();
        max_attack[1].header.cumulative_ponc_work = u128::MAX;
        max_attack[1].proof = SealProof::Certified(certify(
            &mut sybil_keys,
            &sybil_signers,
            &max_attack[1],
            &[hash("sybil-max-state")],
        ));
        let tip0 = ChainTip::after_with_rules(&CHAIN, &rules, &max_attack[0]);
        assert_eq!(
            check_seal_link(
                &CHAIN,
                &rules,
                MIN_AUTHORS,
                &tip0,
                &max_attack[1],
                &BTreeMap::new(),
            )
            .unwrap_err(),
            ChainRejected("a seal's cumulative PoNC work exceeds the physical epoch upper bound")
        );
        assert!(
            honest_node
                .replace_chain_if_better(&max_attack[..=1], &BTreeMap::new(), 0)
                .is_err(),
            "3-Sybil u128::MAX convergence-window hijack MUST be rejected!"
        );
        assert_eq!(honest_node.epoch0_seal_id(), honest_e0);

        // Attack 2: 3 Sybils forge a sub-cap `cumulative_ponc_work = honest_work + 1_000_000_000`
        // (below physical epoch cap, WITHOUT real shares!) and attempt to hijack convergence!
        let mut sneaky_attack = sybil_links.clone();
        sneaky_attack[1].header.cumulative_ponc_work = honest_work + 1_000_000_000;
        sneaky_attack[1].proof = SealProof::Certified(certify(
            &mut sybil_keys,
            &sybil_signers,
            &sneaky_attack[1],
            &[hash("sybil-sneaky-state")],
        ));
        let switched = honest_node
            .replace_chain_if_better(&sneaky_attack[..=1], &BTreeMap::new(), 0)
            .expect("returns Ok(false) because verified work is strictly weaker than honest");
        assert!(
            !switched,
            "unverified self-asserted cumulative_ponc_work on Certified link MUST add 0 verified work and NEVER beat honest chain!"
        );
        assert_eq!(honest_node.epoch0_seal_id(), honest_e0);

        // Attack 3: 3 Sybils supply an EpochWorkWitness whose real shares do NOT match the
        // inflated `cumulative_ponc_work` -> strictly REJECTED!
        let r1 = rules.rules_at(EpochId(1));
        let tiny_e1_shares: SealShares = [40u8, 41, 42]
            .into_iter()
            .map(keypair)
            .map(|kp| {
                let sh = ComputeShare::mine_cpu_share(
                    EpochId(1),
                    &tip0.next_epoch_seed,
                    kp.address(),
                    None,
                    vec![],
                    0,
                    r1.min_cpu_zero_bits,
                    &r1.ponc_vm,
                );
                (sh, kp.public_key(), kp.public_key())
            })
            .collect();
        let bad_witness = EpochWorkWitness {
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees: Amount::ZERO,
            shares: tiny_e1_shares,
            trailing_fee_ems_after_bits: None,
            prev_difficulty_q8: None,
            prev_seal_shares: Vec::new(),
            silent_intervals: 0,
        };
        assert_eq!(
            check_seal_link_with_witness_at(
                &CHAIN,
                &rules,
                MIN_AUTHORS,
                None,
                None,
                5_000,
                Some(&bad_witness),
                &tip0,
                &sneaky_attack[1],
                &BTreeMap::new(),
            )
            .unwrap_err(),
            ChainRejected(
                "a certified seal's cumulative PoNC work does not match its verified shares"
            )
        );
    }

    #[test]
    fn pc02_and_a2_med02_future_dated_genesis_bypass_rejected_and_handover_batch_uses_real_delay() {
        use crate::seal_chain::check_seal_link_with_clock;
        use xcr_consensus::{MAINNET_GENESIS_UNIX, TESTNET_MIN_GENESIS_OPEN_SECS};

        // 1. P-C02: 3 Sybils on TestnetBeta set `header.time_unix = T_conf + 120` at
        //    `now_unix = T_conf + 1` to bypass `min_genesis_open_secs` -> REJECTED fail-closed!
        let tn_rules = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let tn_chain = NetworkProfile::TestnetBeta.chain_domain();
        let seed = hash("pc02-future-date-attack");
        let sybils: Vec<Keypair> = [50u8, 51, 52].into_iter().map(keypair).collect();
        let shares = mine_shares(&tn_rules, &seed, &sybils);
        let verified = verify_seal_shares(&tn_rules, EpochId(0), &seed, &[], &shares).unwrap();
        let outcome = seal_outcome(
            &tn_rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            crate::seal::SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::new(),
        );
        let t_conf = MAINNET_GENESIS_UNIX + 3_600;
        let future_hdr = seal_header(
            EpochId(0),
            &seed,
            &Hash32::ZERO,
            t_conf + TESTNET_MIN_GENESIS_OPEN_SECS,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &shares,
            &outcome,
        );
        let future_link = SealLink {
            header: future_hdr,
            next_committee: SealLink::seats_of(&outcome.next_committee),
            proof: SealProof::Genesis(shares),
        };
        assert_eq!(
            check_seal_link_with_clock(
                &tn_chain,
                &tn_rules,
                3,
                None,
                Some(t_conf),
                t_conf + 1, // local clock is only 1 second past unlock!
                &ChainTip::genesis(seed),
                &future_link,
                &BTreeMap::new(),
            )
            .unwrap_err(),
            ChainRejected("a seal is dated ahead of the local wall clock")
        );

        // And `SealChain::replace_chain_if_better_at` rejects the same future-dated genesis!
        let mut tn_seal_chain = SealChain::new(tn_chain, tn_rules.clone(), 3, seed)
            .with_btc_genesis_unlock_unix(t_conf);
        assert_eq!(
            tn_seal_chain
                .replace_chain_if_better_at(
                    std::slice::from_ref(&future_link),
                    &BTreeMap::new(),
                    0,
                    t_conf + 1,
                )
                .unwrap_err(),
            ChainRejected("a seal is dated ahead of the local wall clock")
        );
        // Once real wall-clock reaches `t_conf + TESTNET_MIN_GENESIS_OPEN_SECS`, it succeeds!
        assert!(
            tn_seal_chain
                .replace_chain_if_better_at(
                    std::slice::from_ref(&future_link),
                    &BTreeMap::new(),
                    0,
                    t_conf + TESTNET_MIN_GENESIS_OPEN_SECS,
                )
                .unwrap()
        );

        // 2. A2-MED-02: `accept_handover_batch_at` passes real `delay_secs = max(local, now) - incoming_tip`
        //    so a stale surprise rival chain (even backed by >1/3 of own Epoch 0 committee!) fails
        //    MESS when delayed by 60 seconds without 32x work!
        let dev_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let dev_seed = hash("a2-med02-real-delay");
        let own_links = chain_mined_by(&dev_rules, &dev_seed, &[0, 1, 2], 0);
        let backed_rival = chain_mined_by(&dev_rules, &dev_seed, &[0, 1, 3, 4], 1);
        let rival_tip_time = backed_rival.last().unwrap().header.time_unix;

        let mut chain = SealChain::new(CHAIN, dev_rules, MIN_AUTHORS, dev_seed);
        chain
            .accept_handover_batch_at(&own_links, &BTreeMap::new(), own_links[0].header.time_unix)
            .unwrap();
        // Presenting `backed_rival` 60 seconds late (delay_secs = 60 -> 32x MESS on 1s Devnet!)
        // MUST be rejected by `accept_handover_batch_at`!
        assert!(
            chain
                .accept_handover_batch_at(&backed_rival, &BTreeMap::new(), rival_tip_time + 60)
                .is_err(),
            "accept_handover_batch_at must pass real delay_secs and reject stale delayed rival under MESS"
        );
    }

    #[test]
    fn ra2_med01_withheld_rival_stamping_tip_to_now_unix_still_triggers_mess_and_ra2_low01_tip_work()
     {
        let dev_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let dev_seed = hash("ra2-med01-withheld-fork-now-stamp");
        let own_links = chain_mined_by(&dev_rules, &dev_seed, &[0, 1, 2], 0);
        let mut rival_links = chain_mined_by(&dev_rules, &dev_seed, &[0, 1, 3, 4], 1);

        // `RA2-LOW-01`: `ChainTip::after_with_vm` NEVER copies unverified self-asserted
        // `cumulative_ponc_work` from Certified / Handover links into `cumulative_work`.
        let mut forged_cert = rival_links[1].clone();
        forged_cert.header.cumulative_ponc_work = 999_999_999_999;
        let tip_cert = ChainTip::after_with_rules(&CHAIN, &dev_rules, &forged_cert);
        assert_eq!(tip_cert.cumulative_work, 0);
        assert_eq!(tip_cert.claimed_header_work, 999_999_999_999);

        // `RA2-MED-01`: Attacker withholds a rival fork for 60s and stamps
        // `rival_links.last().header.time_unix = now_unix` so `now_unix - incoming_tip_time == 0`.
        let now_unix = own_links[0].header.time_unix + 60;
        let mut rival_keys: BTreeMap<Address, Keypair> = [0u8, 1, 3, 4]
            .into_iter()
            .map(|s| {
                let kp = keypair(s);
                (kp.address(), kp)
            })
            .collect();
        let rival_signers: Vec<Address> = rival_links[0]
            .next_committee
            .iter()
            .map(|(a, _, _)| *a)
            .collect();
        rival_links[1].header.time_unix = now_unix;
        rival_links[1].proof = SealProof::Certified(certify(
            &mut rival_keys,
            &rival_signers,
            &rival_links[1],
            &[hash("ra2-med01-state")],
        ));

        let mut chain = SealChain::new(CHAIN, dev_rules, MIN_AUTHORS, dev_seed);
        chain
            .accept_handover_batch_at(&own_links, &BTreeMap::new(), own_links[0].header.time_unix)
            .unwrap();
        assert_eq!(
            now_unix.saturating_sub(rival_links.last().unwrap().header.time_unix),
            0,
            "attacker zeroed out naive tip_delay"
        );
        // Fork-point-anchored `delay_secs` is STILL 60s -> MESS 32x penalty REJECTS the withheld fork!
        assert!(
            chain
                .accept_handover_batch_at(&rival_links, &BTreeMap::new(), now_unix)
                .is_err(),
            "withheld rival fork stamping incoming.last().time_unix = now_unix MUST still trigger MESS penalty"
        );
    }
}
