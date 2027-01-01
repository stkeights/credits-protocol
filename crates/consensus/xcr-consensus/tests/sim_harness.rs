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

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Leapfrog `C-06`: deterministic discrete-event fault-injection simulator driving `21` virtual
//! `BftDagEngine` nodes (`15` honest + `f = 6` Byzantine equivocators) through random message
//! drops, reorderings, partitions, and partition healing across `20` deterministic seeds.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::OnceLock;

use xcr_consensus::{
    BftDagEngine, CommittedDagWave, DagVertex, QuorumCommittee, QuorumMember, wave_leader,
};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

const NUM_NODES: usize = 21;
const NUM_BYZ: usize = 6; // f = 6, 3f + 1 = 19 <= 21
const NUM_HONEST: usize = NUM_NODES - NUM_BYZ; // 15 == quorum (floor(2*2100/3)+1 = 1401 -> 15)
const FAULT_PHASE_MAX_ROUND: u64 = 2; // Wave 0 under drops/reordering/partition
const CHAIN: ChainDomain = ChainDomain::new("xcr-sim-c06", Hash32([0xc6; 32]));
const EPOCH: EpochId = EpochId(1);

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Event {
    deliver_at: u64,
    seq: u64,
    target: usize,
    vertex_id: Hash32,
}

fn schedule_broadcast(
    queue: &mut BinaryHeap<Reverse<Event>>,
    seq: &mut u64,
    now: u64,
    from: usize,
    vid: Hash32,
    partitioned: bool,
    rng: &mut Rng,
) {
    for target in 0..NUM_HONEST {
        if target == from {
            continue;
        }
        // During partition window, split honest nodes into [0..7] and [7..15].
        if partitioned && ((from < 7) != (target < 7)) {
            continue;
        }
        // 15% random message drop during active fault-injection phase.
        if rng.gen_range(100) < 15 {
            continue;
        }
        let delay = 1 + rng.gen_range(35);
        *seq += 1;
        queue.push(Reverse(Event {
            deliver_at: now + delay,
            seq: *seq,
            target,
            vertex_id: vid,
        }));
    }
}

/// Linear-time `O(V + E)` causal-ancestor delivery into `engine`, recording permanently rejected
/// vertices (e.g. beyond `MAX_EQUIVOCATION_VERTICES_PER_SLOT`) so they are never re-verified.
fn deliver_with_ancestors(
    engine: &mut BftDagEngine,
    rejected: &mut BTreeSet<Hash32>,
    pool: &BTreeMap<Hash32, DagVertex>,
    root_id: Hash32,
) -> Vec<u64> {
    if engine.vertex(&root_id).is_some() || rejected.contains(&root_id) {
        return Vec::new();
    }
    let mut visited = BTreeSet::new();
    let mut stack = vec![(root_id, false)];
    visited.insert(root_id);
    let mut inserted_rounds = Vec::new();

    while let Some((cur, expanded)) = stack.pop() {
        if engine.vertex(&cur).is_some() || rejected.contains(&cur) {
            continue;
        }
        let Some(v) = pool.get(&cur) else {
            continue;
        };
        if expanded {
            if engine.insert_vertex(v.clone()) {
                inserted_rounds.push(v.round);
            } else {
                rejected.insert(cur);
            }
        } else {
            stack.push((cur, true));
            for &p in &v.parents {
                if engine.vertex(&p).is_none() && !rejected.contains(&p) && visited.insert(p) {
                    stack.push((p, false));
                }
            }
        }
    }
    inserted_rounds
}

fn try_linearize_wave(
    engine: &mut BftDagEngine,
    committed: &mut BTreeMap<u64, CommittedDagWave>,
    epoch_seed: Hash32,
    wave: u64,
) {
    for cw in engine.linearize_committed_waves(epoch_seed, wave, 64) {
        if let Some(prev) = committed.insert(cw.wave, cw.clone()) {
            assert_eq!(
                prev, cw,
                "local node re-committed wave {} differently",
                cw.wave
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn advance_honest_fault_phase(
    node_idx: usize,
    kp: &mut Keypair,
    engine: &mut BftDagEngine,
    next_round: &mut u64,
    pool: &mut BTreeMap<Hash32, DagVertex>,
    pool_by_round: &mut BTreeMap<u64, Vec<Hash32>>,
    epoch_seed: Hash32,
    rng: &mut Rng,
) -> Vec<Hash32> {
    let mut created = Vec::new();
    while *next_round <= FAULT_PHASE_MAX_ROUND {
        let r = *next_round;
        let parents = if r == 0 {
            Vec::new()
        } else {
            let mut by_author: BTreeMap<Address, Hash32> = BTreeMap::new();
            for &vid in engine.round_vertices(r - 1) {
                if let Some(v) = engine.vertex(&vid) {
                    by_author.entry(v.author).or_insert(vid);
                }
            }
            if by_author.len() < NUM_HONEST {
                break;
            }
            by_author.into_values().collect()
        };
        let mut tx = [0u8; 32];
        tx[0] = node_idx as u8;
        tx[1..9].copy_from_slice(&r.to_le_bytes());
        tx[9..17].copy_from_slice(&epoch_seed.0[..8]);
        let ts = 1_000_000 + r * 200 + rng.gen_range(25);
        let v = DagVertex::sign_with_timestamp(CHAIN, EPOCH, r, kp, parents, vec![Hash32(tx)], ts)
            .expect("sign honest vertex");
        let vid = v.id;
        assert!(engine.insert_vertex(v.clone()));
        pool.insert(vid, v);
        pool_by_round.entry(r).or_default().push(vid);
        created.push(vid);
        *next_round += 1;
    }
    created
}

fn check_no_conflicts(
    seed_idx: u64,
    committed: &[BTreeMap<u64, CommittedDagWave>],
    engines: &[BftDagEngine],
    max_wave: u64,
) {
    let mut global_waves: BTreeMap<u64, &CommittedDagWave> = BTreeMap::new();
    let mut global_decisions: BTreeMap<u64, Option<Hash32>> = BTreeMap::new();
    for i in 0..NUM_HONEST {
        for (&w, cw) in &committed[i] {
            if let Some(&first) = global_waves.get(&w) {
                assert_eq!(
                    cw.anchor_id, first.anchor_id,
                    "seed {seed_idx}: conflicting anchor for wave {w} on node {i}"
                );
                assert_eq!(
                    cw.batch_digest, first.batch_digest,
                    "seed {seed_idx}: conflicting batch_digest for wave {w} on node {i}"
                );
            } else {
                global_waves.insert(w, cw);
            }
        }
        for w in 0..=max_wave {
            if let Some(dec) = engines[i].decided_wave(w) {
                if let Some(&first_dec) = global_decisions.get(&w) {
                    assert_eq!(
                        dec, first_dec,
                        "seed {seed_idx}: conflicting decision (commit vs skip) for wave {w} on node {i}"
                    );
                } else {
                    global_decisions.insert(w, dec);
                }
            }
        }
    }
}

fn shared_fixture() -> &'static (Vec<Keypair>, BTreeSet<Address>, QuorumCommittee) {
    static FIXTURE: OnceLock<(Vec<Keypair>, BTreeSet<Address>, QuorumCommittee)> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let base_kps: Vec<Keypair> = (0..NUM_NODES)
            .map(|i| {
                let mut seed = [0u8; 32];
                seed[0] = (i as u8) + 1;
                seed[31] = 0xc6;
                Keypair::from_seed(SignatureScheme::Ed25519, seed)
            })
            .collect();
        let honest_addrs: BTreeSet<Address> = base_kps[..NUM_HONEST]
            .iter()
            .map(Keypair::address)
            .collect();
        let members: Vec<QuorumMember> = base_kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 40,
            })
            .collect();
        let committee = QuorumCommittee::new(EPOCH, members);
        assert_eq!(committee.quorum_threshold(), 1_401);
        (base_kps, honest_addrs, committee)
    })
}

fn run_seed(seed_idx: u64) {
    let (base_kps, honest_addrs, committee) = shared_fixture();
    {
        let mut rng = Rng(0x5eed_0000_0000_0000u64 ^ (seed_idx * 0x9e37_79b9));
        let mut epoch_seed_bytes = [0u8; 32];
        epoch_seed_bytes[..8].copy_from_slice(&seed_idx.to_le_bytes());
        let mut epoch_seed = Hash32(epoch_seed_bytes);
        // Keep wave 0's leader unconstrained (including Byzantine equivocating leaders) while
        // selecting a deterministic post-heal wave 1 honest leader so every seed heals within 6 rounds.
        while !wave_leader(committee, epoch_seed, 1).is_some_and(|l| honest_addrs.contains(&l)) {
            epoch_seed_bytes[8..16].copy_from_slice(&rng.next_u64().to_le_bytes());
            epoch_seed = Hash32(epoch_seed_bytes);
        }

        let mut kps: Vec<Keypair> = base_kps
            .iter()
            .map(|kp| kp.try_clone().expect("ed25519 clone"))
            .collect();
        let mut engines: Vec<BftDagEngine> = (0..NUM_HONEST)
            .map(|_| BftDagEngine::new(committee.clone(), CHAIN))
            .collect();
        let mut rejected: Vec<BTreeSet<Hash32>> = vec![BTreeSet::new(); NUM_HONEST];
        let mut next_rounds = [0u64; NUM_HONEST];
        let mut committed: Vec<BTreeMap<u64, CommittedDagWave>> = vec![BTreeMap::new(); NUM_HONEST];
        let mut pool: BTreeMap<Hash32, DagVertex> = BTreeMap::new();
        let mut pool_by_round: BTreeMap<u64, Vec<Hash32>> = BTreeMap::new();
        let mut queue: BinaryHeap<Reverse<Event>> = BinaryHeap::new();
        let mut seq = 0u64;

        let partition_start = 15u64;
        let partition_end = 75u64;

        // Round 0: honest nodes emit initial vertices.
        for i in 0..NUM_HONEST {
            let created = advance_honest_fault_phase(
                i,
                &mut kps[i],
                &mut engines[i],
                &mut next_rounds[i],
                &mut pool,
                &mut pool_by_round,
                epoch_seed,
                &mut rng,
            );
            for vid in created {
                schedule_broadcast(&mut queue, &mut seq, 0, i, vid, false, &mut rng);
            }
        }

        // Byzantine nodes (15..21) equivocate in round 0 with 2 conflicting variants each
        // (split across opposite halves of the honest nodes) and extreme `u64::MAX` timestamps.
        for (byz, byz_kp) in kps.iter_mut().enumerate().take(NUM_NODES).skip(NUM_HONEST) {
            for var in 0..2usize {
                let mut tx = [0u8; 32];
                tx[0] = byz as u8;
                tx[1] = var as u8;
                tx[2..10].copy_from_slice(&seed_idx.to_le_bytes());
                let ts = if var.is_multiple_of(2) {
                    u64::MAX
                } else {
                    1_000_000
                };
                let v = DagVertex::sign_with_timestamp(
                    CHAIN,
                    EPOCH,
                    0,
                    byz_kp,
                    vec![],
                    vec![Hash32(tx)],
                    ts,
                )
                .expect("sign byz r0");
                let vid = v.id;
                pool.insert(vid, v);
                pool_by_round.entry(0).or_default().push(vid);
                for target in 0..NUM_HONEST {
                    if ((target < 7) != (var == 0)) && rng.gen_range(100) < 80 {
                        continue;
                    }
                    seq += 1;
                    queue.push(Reverse(Event {
                        deliver_at: 1 + rng.gen_range(25),
                        seq,
                        target,
                        vertex_id: vid,
                    }));
                }
            }
        }

        let mut byz_emitted_round = 0u64;

        // Phase 1: fault-injected discrete-event delivery (drops, reordering, partition).
        while let Some(Reverse(ev)) = queue.pop() {
            let now = ev.deliver_at;
            let partitioned = (partition_start..partition_end).contains(&now);
            let inserted_rounds = deliver_with_ancestors(
                &mut engines[ev.target],
                &mut rejected[ev.target],
                &pool,
                ev.vertex_id,
            );
            if inserted_rounds.is_empty() {
                continue;
            }
            let created = advance_honest_fault_phase(
                ev.target,
                &mut kps[ev.target],
                &mut engines[ev.target],
                &mut next_rounds[ev.target],
                &mut pool,
                &mut pool_by_round,
                epoch_seed,
                &mut rng,
            );
            for vid in &created {
                schedule_broadcast(
                    &mut queue,
                    &mut seq,
                    now,
                    ev.target,
                    *vid,
                    partitioned,
                    &mut rng,
                );
            }
            // Even-indexed honest nodes linearize eagerly during Phase 1; odd-indexed nodes defer
            // to Phase 2 to exercise direct vs indirect decision determinism.
            if ev.target.is_multiple_of(2) {
                for r in inserted_rounds {
                    if r % 3 == 2 && engines[ev.target].round_vertices(r).len() >= NUM_HONEST {
                        try_linearize_wave(
                            &mut engines[ev.target],
                            &mut committed[ev.target],
                            epoch_seed,
                            r / 3,
                        );
                    }
                }
            }

            let next_byz_r = byz_emitted_round + 1;
            if next_byz_r <= FAULT_PHASE_MAX_ROUND
                && let Some(prev_ids) = pool_by_round.get(&byz_emitted_round)
            {
                let mut by_author: BTreeMap<Address, Hash32> = BTreeMap::new();
                for &pid in prev_ids {
                    if let Some(pv) = pool.get(&pid) {
                        by_author.entry(pv.author).or_insert(pid);
                    }
                }
                if by_author.len() >= NUM_HONEST {
                    let all_p: Vec<Hash32> = by_author.values().copied().collect();
                    let alt_p: Vec<Hash32> =
                        by_author.values().rev().copied().take(NUM_HONEST).collect();
                    for (byz, byz_kp) in kps.iter_mut().enumerate().take(NUM_NODES).skip(NUM_HONEST)
                    {
                        for (var, pset) in [&all_p, &alt_p].into_iter().enumerate() {
                            let mut tx = [0u8; 32];
                            tx[0] = byz as u8;
                            tx[1] = var as u8;
                            tx[2..10].copy_from_slice(&next_byz_r.to_le_bytes());
                            let v = DagVertex::sign_with_timestamp(
                                CHAIN,
                                EPOCH,
                                next_byz_r,
                                byz_kp,
                                pset.clone(),
                                vec![Hash32(tx)],
                                if var == 0 {
                                    u64::MAX
                                } else {
                                    1_000_000 + next_byz_r * 200
                                },
                            )
                            .expect("sign byz");
                            let vid = v.id;
                            pool.insert(vid, v);
                            pool_by_round.entry(next_byz_r).or_default().push(vid);
                            for target in 0..NUM_HONEST {
                                if ((target < 7) != (var == 0)) && rng.gen_range(100) < 75 {
                                    continue;
                                }
                                seq += 1;
                                queue.push(Reverse(Event {
                                    deliver_at: now + 1 + rng.gen_range(25),
                                    seq,
                                    target,
                                    vertex_id: vid,
                                }));
                            }
                        }
                    }
                    byz_emitted_round = next_byz_r;
                }
            }
        }

        // Verify no conflicting commits occurred during the fault-injection phase.
        check_no_conflicts(seed_idx, &committed, &engines, FAULT_PHASE_MAX_ROUND / 3);

        // Phase 2: Partition healing — pick the first wave `>= 2` whose leader is honest so we
        // guarantee at least one post-heal hard-final wave commits, then sync and advance cleanly.
        let heal_wave = (FAULT_PHASE_MAX_ROUND / 3) + 1;
        assert!(
            wave_leader(committee, epoch_seed, heal_wave)
                .is_some_and(|l| honest_addrs.contains(&l))
        );
        let target_round = heal_wave * 3 + 2;

        // First heal all existing rounds `0..=FAULT_PHASE_MAX_ROUND` so every honest node produces
        // any missing vertices in those rounds, then advance cleanly round-by-round to `target_round`.
        for r in 0..=target_round {
            if r > 0 {
                let prev_list = pool_by_round.get(&(r - 1)).cloned().unwrap_or_default();
                for i in 0..NUM_HONEST {
                    for &pid in &prev_list {
                        deliver_with_ancestors(&mut engines[i], &mut rejected[i], &pool, pid);
                    }
                }
            }
            for i in 0..NUM_HONEST {
                if next_rounds[i] > r {
                    continue;
                }
                let parents = if r == 0 {
                    Vec::new()
                } else {
                    let mut by_author: BTreeMap<Address, Hash32> = BTreeMap::new();
                    for &vid in engines[i].round_vertices(r - 1) {
                        if let Some(v) = engines[i].vertex(&vid) {
                            by_author.entry(v.author).or_insert(vid);
                        }
                    }
                    assert!(
                        by_author.len() >= NUM_HONEST,
                        "seed {seed_idx}: healed node {i} missing round {} quorum",
                        r - 1
                    );
                    by_author.into_values().collect()
                };
                let mut tx = [0u8; 32];
                tx[0] = i as u8;
                tx[1..9].copy_from_slice(&r.to_le_bytes());
                tx[9..17].copy_from_slice(&epoch_seed.0[..8]);
                let v = DagVertex::sign_with_timestamp(
                    CHAIN,
                    EPOCH,
                    r,
                    &mut kps[i],
                    parents,
                    vec![Hash32(tx)],
                    1_000_000 + r * 200,
                )
                .expect("sign post-heal vertex");
                let vid = v.id;
                assert!(engines[i].insert_vertex(v.clone()));
                pool.insert(vid, v);
                pool_by_round.entry(r).or_default().push(vid);
                next_rounds[i] = r + 1;
            }
        }
        // Final delivery of `target_round` vertices to every honest node, then linearize `heal_wave`.
        let final_list = pool_by_round
            .get(&target_round)
            .cloned()
            .unwrap_or_default();
        for i in 0..NUM_HONEST {
            for &vid in &final_list {
                deliver_with_ancestors(&mut engines[i], &mut rejected[i], &pool, vid);
            }
            for w in 0..=heal_wave {
                try_linearize_wave(&mut engines[i], &mut committed[i], epoch_seed, w);
            }
        }

        // Verify:
        // 1. At least `heal_wave` committed on node 0 (liveness after heal).
        assert!(
            committed[0].contains_key(&heal_wave),
            "seed {seed_idx}: expected heal_wave {heal_wave} to commit"
        );
        // 2. Zero conflicting commits & identical `batch_digest`s across all 15 honest nodes.
        check_no_conflicts(seed_idx, &committed, &engines, heal_wave);
        for i in 1..NUM_HONEST {
            assert_eq!(
                committed[i], committed[0],
                "seed {seed_idx}: honest node {i} diverged from node 0 after healing"
            );
        }
    }
}

macro_rules! sim_seeds {
    ($($name:ident => $seed:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                run_seed($seed);
            }
        )*
    };
}

sim_seeds!(
    c06_sim_seed_00 => 0,
    c06_sim_seed_01 => 1,
    c06_sim_seed_02 => 2,
    c06_sim_seed_03 => 3,
    c06_sim_seed_04 => 4,
    c06_sim_seed_05 => 5,
    c06_sim_seed_06 => 6,
    c06_sim_seed_07 => 7,
    c06_sim_seed_08 => 8,
    c06_sim_seed_09 => 9,
    c06_sim_seed_10 => 10,
    c06_sim_seed_11 => 11,
    c06_sim_seed_12 => 12,
    c06_sim_seed_13 => 13,
    c06_sim_seed_14 => 14,
    c06_sim_seed_15 => 15,
    c06_sim_seed_16 => 16,
    c06_sim_seed_17 => 17,
    c06_sim_seed_18 => 18,
    c06_sim_seed_19 => 19,
);
