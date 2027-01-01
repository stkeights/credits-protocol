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

//! Every accept, refuse, and numeric decision in this crate, on fixed inputs.
//!
//! Mining uses the devnet virtual machine at one leading-zero bit, so a share appears after a
//! handful of hashes. Nothing here opens a socket or reads a wallet file.

use alloc::sync::Arc;

use xcr_primitives::{Address, Amount, EpochId, Hash32};

use crate::difficulty::digest_difficulty_q8;
use crate::epoch_dag::EpochShareDag;
use crate::share::{
    ComputeShare, DIFFICULTY_Q8_ONE_BIT, EMERGENCY_MIN_DIFFICULTY_Q8, ShareError, WorkProof,
    compute_share_id, share_worker,
};
use crate::vm::{PoncVmConfig, execute_ponc_vm, execute_ponc_vm_with_buf};
use crate::zk_fold_vm::{
    CanonicalZkFoldVerifier, ZkFoldBatchProof, ZkFoldShareProof, ZkStateVerifier,
    compute_zk_fold_final_state_for_epoch, compute_zk_tx_batch_root_for_epoch,
    min_zk_zero_bits_for_tx_count,
};
use crate::{INITIAL_EPOCH_EMISSION_BITS, TAIL_EPOCH_EMISSION_BITS};
use crate::{
    canonical_cpu_share_weight, canonical_cpu_share_weight_at_q8,
    canonical_cpu_share_weight_at_q8_with_baseline, canonical_zk_share_weight,
    execute_zk_fold_from_context, execute_zk_fold_vm, fold_digests_match_pins,
    zk_fold_context_hash,
};

struct ProbeAcceptAllZkVerifier;

impl ZkStateVerifier for ProbeAcceptAllZkVerifier {
    fn verify_state_proof(
        &self,
        _epoch: EpochId,
        _worker: &Address,
        _state_root: &Hash32,
        _verified_tx_count: u32,
        _signal_bits: u32,
        _release_digest: Option<&Hash32>,
        _proof_digest: &Hash32,
    ) -> bool {
        true
    }
}

/// The crate's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let mut lines =
        vec!["component xcr-ponc cpu=devnet-1bit dag=accept earn_only=refuse".to_owned()];
    lines.push(difficulty_line()?);
    lines.push(vm_line()?);
    lines.push(weight_line()?);
    lines.push(share_line()?);
    lines.push(zk_fold_stark_line()?);
    lines.push(forwarding_pay_line()?);
    Ok(lines)
}

fn zk_fold_stark_line() -> Result<String, String> {
    use xcr_stark::{PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, ProofEnvelope};

    let cfg = PoncVmConfig::devnet_profile();
    let epoch = EpochId(1);
    let seed = Hash32([0x19; 32]);
    let prev_root = Hash32([0x29; 32]);
    let prover = Address::from_bytes([0x39; 32]);
    let txs = [Hash32([0xa1; 32]), Hash32([0xa2; 32]), Hash32([0xa3; 32])];

    let batch = ZkFoldBatchProof::prove(epoch, prover, seed, prev_root, &txs, 0, None)
        .ok_or_else(|| "ponc.zk_fold_stark failed to prove 3-tx Suite-0x02 STARK".to_owned())?;
    if !batch.verify() {
        return Err("ponc.zk_fold_stark honest Suite-0x02 STARK proof failed to verify".into());
    }
    let Some(env) = ProofEnvelope::decode(&batch.proof_bytes) else {
        return Err(
            "ponc.zk_fold_stark proof_bytes did not decode as a STARK ProofEnvelope".into(),
        );
    };
    if env.suite_id != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 {
        return Err("ponc.zk_fold_stark proof envelope did not use Suite 0x02".into());
    }
    if batch.tx_batch_root != compute_zk_tx_batch_root_for_epoch(epoch, &seed, &txs)
        || batch.new_state_root
            != compute_zk_fold_final_state_for_epoch(epoch, &seed, &prev_root, &txs)
    {
        return Err("ponc.zk_fold_stark statement roots disagreed with RPO-256 helpers".into());
    }

    // Flipping any single tx digest must break verification against original STARK proof.
    let mut flipped_txs = txs;
    flipped_txs[1].0[7] ^= 0x01;
    let mut bad_tx_root = batch.clone();
    bad_tx_root.tx_batch_root = compute_zk_tx_batch_root_for_epoch(epoch, &seed, &flipped_txs);
    bad_tx_root.step_commitments[0] = bad_tx_root.tx_batch_root;
    if bad_tx_root.verify() {
        return Err("ponc.zk_fold_stark accepted a proof with a mutated tx_batch_root".into());
    }

    let mut bad_state = batch.clone();
    bad_state.new_state_root =
        compute_zk_fold_final_state_for_epoch(epoch, &seed, &prev_root, &flipped_txs);
    bad_state.step_commitments[1] = bad_state.new_state_root;
    if bad_state.verify() {
        return Err("ponc.zk_fold_stark accepted a proof with a mutated new_state_root".into());
    }

    let mut bad_bytes = batch.clone();
    let mid = bad_bytes.proof_bytes.len() / 2;
    bad_bytes.proof_bytes[mid] ^= 0x40;
    if bad_bytes.verify() {
        return Err("ponc.zk_fold_stark accepted tampered STARK proof_bytes".into());
    }

    let mut bad_count = batch.clone();
    bad_count.verified_tx_count = 4;
    if bad_count.verify() {
        return Err("ponc.zk_fold_stark accepted a mutated verified_tx_count".into());
    }

    let share_proof = ZkFoldShareProof::prove_and_mine(
        batch.clone(),
        prover,
        0,
        min_zk_zero_bits_for_tx_count(batch.verified_tx_count),
    )
    .ok_or_else(|| "ponc.zk_fold_stark failed to mine share proof".to_owned())?;
    let verifier =
        CanonicalZkFoldVerifier::from_share_proof(share_proof.clone()).ok_or_else(|| {
            "ponc.zk_fold_stark CanonicalZkFoldVerifier rejected valid share".to_owned()
        })?;
    if !verifier.verify_state_proof(
        epoch,
        &prover,
        &batch.new_state_root,
        batch.verified_tx_count,
        0,
        None,
        &share_proof.proof_digest,
    ) {
        return Err("ponc.zk_fold_stark CanonicalZkFoldVerifier failed verify_state_proof".into());
    }

    let mut dag = EpochShareDag::new(epoch, seed, 1, cfg).with_recursive_zk(true);
    let share = ComputeShare {
        id: compute_share_id(epoch, &prover, &[], &share_proof.proof_digest, 0),
        epoch,
        author: prover,
        parents: vec![],
        work: WorkProof::RecursiveZkState {
            verified_tx_count: batch.verified_tx_count,
            zk_nonce: share_proof.zk_nonce,
            state_root: batch.new_state_root,
            proof_digest: share_proof.proof_digest,
        },
        verified_weight: crate::canonical_zk_share_weight(
            &share_proof.proof_digest,
            batch.verified_tx_count,
            dag.effective_zk_min_zero_bits(),
        ),
        signal_bits: 0,
        reward: None,
        vrf_anchor: [0u8; 32],
        shard_id: 0,
        extra_nonce: 0,
        release_digest: None,
    };
    if dag.submit_share(share.clone()) != Err(ShareError::InvalidZkProof) {
        return Err("ponc.zk_fold_stark accepted a bare ZK share without a STARK proof".into());
    }
    if dag.submit_verified_zk_share(share.clone(), &bad_bytes) != Err(ShareError::InvalidZkProof) {
        return Err("ponc.zk_fold_stark accepted a ZK share with a tampered STARK proof".into());
    }
    if dag.submit_verified_zk_share(share, &batch).is_err() {
        return Err("ponc.zk_fold_stark refused a valid STARK-backed ZK share".into());
    }

    Ok(
        "ponc.zk_fold_stark suite=0x02 prove=accept verify=accept tamper=refuse forged=refuse"
            .to_owned(),
    )
}

fn forwarding_pay_line() -> Result<String, String> {
    use crate::forwarding_pay::{
        EDGE_RELAY_ACTIVATED, FORWARDING_PAY_SIMS_GREEN, ForwardingPhi, PHI_GENESIS_BPS,
        PHI_HARD_CAP_BPS, edge_relay_accepted, forwarding_weight, pin_state, refuse_edge_relay,
        split_reward_pools,
    };
    if !FORWARDING_PAY_SIMS_GREEN {
        return Err("ponc.forwarding_pay sims were not marked green".into());
    }
    if !EDGE_RELAY_ACTIVATED || !edge_relay_accepted() {
        return Err("ponc.forwarding_pay EdgeRelay activation latch must be open".into());
    }
    if refuse_edge_relay() != Err(crate::ShareError::EdgeRelayDisabled) {
        return Err(
            "ponc.forwarding_pay refuse_edge_relay did not return EdgeRelayDisabled".into(),
        );
    }
    let (fwd, work) = split_reward_pools(10_000, PHI_HARD_CAP_BPS);
    if fwd != 5_000 || work != 5_000 {
        return Err("ponc.forwarding_pay the half-cap reward split drifted".into());
    }
    let (over_fwd, _) = split_reward_pools(10_000, PHI_HARD_CAP_BPS.saturating_add(1));
    if over_fwd != 5_000 {
        return Err("ponc.forwarding_pay φ above half was not clamped".into());
    }
    if forwarding_weight(10_000) != 100 || forwarding_weight(100) != 10 {
        return Err("ponc.forwarding_pay √-credit weights drifted".into());
    }
    let g = ForwardingPhi::genesis();
    if pin_state(&g).0 != PHI_GENESIS_BPS {
        return Err("ponc.forwarding_pay genesis φ drifted".into());
    }
    let mut attack = ForwardingPhi::genesis();
    for _ in 0..(365 * 30) {
        let slow = attack
            .target_ms
            .saturating_mul(4)
            .max(attack.target_ms.saturating_add(1));
        attack.observe_day(slow);
        if attack.phi_bps > PHI_HARD_CAP_BPS {
            return Err("ponc.forwarding_pay a slow-raise attack breached ½".into());
        }
    }
    if attack.phi_bps != PHI_HARD_CAP_BPS || attack.ceiling_bps != PHI_HARD_CAP_BPS {
        return Err("ponc.forwarding_pay a long slow-raise did not pin at the hard cap".into());
    }
    Ok(
        "ponc.forwarding_pay sims=green edge_relay=enabled phi_cap=half sqrt=pinned thermostat=pinned"
            .to_owned(),
    )
}

fn difficulty_line() -> Result<String, String> {
    let zero = Hash32::ZERO;
    let mut ff = Hash32([0xff; 32]);
    let high = digest_difficulty_q8(&zero);
    let low = digest_difficulty_q8(&ff);
    if high != 256 * DIFFICULTY_Q8_ONE_BIT {
        return Err("ponc.difficulty an all-zero digest was not the high score".into());
    }
    if low != 0 {
        return Err("ponc.difficulty an all-ones digest was not the low score".into());
    }
    ff.0[0] = 0x7f;
    let one_bit = digest_difficulty_q8(&ff);
    if !(DIFFICULTY_Q8_ONE_BIT..2 * DIFFICULTY_Q8_ONE_BIT).contains(&one_bit) {
        return Err("ponc.difficulty a one-bit digest was outside that band".into());
    }
    let mut exact_one = Hash32([0x00; 32]);
    exact_one.0[0] = 0x40; // 1 leading zero, followed by 0s -> highest score in the 1-bit band
    let one_bit_top = digest_difficulty_q8(&exact_one);
    if one_bit_top != 2 * DIFFICULTY_Q8_ONE_BIT - 1 {
        return Err("ponc.difficulty the top of the one-bit band drifted".into());
    }
    if !(low < one_bit && one_bit < one_bit_top && one_bit_top < high) {
        return Err("ponc.difficulty the scores were not strictly ordered".into());
    }

    // Verify integer boundary alignment across 0..32 bits and silence-decay weight invariance.
    for k in 0..32usize {
        let mut easiest = [0xffu8; 32];
        for bit in 0..k {
            easiest[bit >> 3] &= !(1u8 << (7 - (bit & 7)));
        }
        if digest_difficulty_q8(&Hash32(easiest)) != (k as u32) * DIFFICULTY_Q8_ONE_BIT {
            return Err("ponc.difficulty integer boundary alignment drifted".into());
        }
    }
    if EMERGENCY_MIN_DIFFICULTY_Q8 != 3 * DIFFICULTY_Q8_ONE_BIT {
        return Err("ponc.difficulty emergency silence floor drifted".into());
    }
    let base_q8 = 10 * DIFFICULTY_Q8_ONE_BIT;
    let mut d12 = [0u8; 32];
    d12[1] = 0x08; // 12 leading zero bits
    let w_before = canonical_cpu_share_weight_at_q8_with_baseline(&Hash32(d12), base_q8, base_q8);
    let w_after = canonical_cpu_share_weight_at_q8_with_baseline(
        &Hash32(d12),
        EMERGENCY_MIN_DIFFICULTY_Q8,
        base_q8,
    );
    if w_before == 0 || w_before != w_after {
        return Err("ponc.difficulty silence decay shifted an already-mined share weight".into());
    }
    let cap = 250 * DIFFICULTY_Q8_ONE_BIT;

    Ok(format!(
        "ponc.difficulty zero_digest_q8={high} ff_digest_q8={low} cap_q8={cap} silence=emergency"
    ))
}

fn vm_line() -> Result<String, String> {
    let cfg = PoncVmConfig::devnet_profile();
    let seed = Hash32([0x11; 32]);
    let worker = Address::from_bytes([0x22; 32]);
    let full = execute_ponc_vm(&seed, &worker, 0, 0, &cfg);
    let mut pad = vec![0u64; 4_096];
    let with_buf = execute_ponc_vm_with_buf(&seed, &worker, 0, 0, &cfg, &mut pad);
    let short = execute_ponc_vm_with_buf(&seed, &worker, 0, 0, &cfg, &mut [0u64; 1]);
    if full != with_buf || full != short {
        return Err("ponc.vm a short scratch pad did not match the devnet profile".into());
    }
    if execute_ponc_vm(&seed, &worker, 1, 0, &cfg) == full {
        return Err("ponc.vm nonce 0 and nonce 1 hashed the same".into());
    }
    if execute_ponc_vm(&seed, &worker, 0, 1, &cfg) == full {
        return Err("ponc.vm a signal bit left the hash unchanged".into());
    }
    let tiny = PoncVmConfig {
        scratchpad_words: 0,
        rounds: 0,
    };
    if execute_ponc_vm(&seed, &worker, 0, 0, &tiny) == full {
        return Err("ponc.vm a zero-round machine matched the devnet profile".into());
    }
    let one_round = PoncVmConfig {
        scratchpad_words: 0,
        rounds: 1,
    };
    if execute_ponc_vm(&seed, &worker, 0, 0, &one_round)
        == execute_ponc_vm(&seed, &worker, 0, 0, &tiny)
    {
        return Err("ponc.vm zero rounds and one round hashed the same".into());
    }
    Ok("ponc.vm devnet=stable nonce=changes signal=changes rounds=0-and-1".into())
}

fn weight_line() -> Result<String, String> {
    let zero = Hash32::ZERO;
    let ff = Hash32([0xff; 32]);
    let top = 256 * DIFFICULTY_Q8_ONE_BIT;
    if canonical_cpu_share_weight(&zero, 0) == 0
        || canonical_cpu_share_weight(&zero, 256) == 0
        || canonical_cpu_share_weight_at_q8(&zero, top) == 0
    {
        return Err("ponc.weights an all-zero digest meeting the floor weighed nothing".into());
    }
    if canonical_cpu_share_weight(&zero, 257) != 0
        || canonical_cpu_share_weight_at_q8(&zero, top + 1) != 0
    {
        return Err("ponc.weights an all-zero digest above its own score still weighed".into());
    }
    if canonical_cpu_share_weight(&ff, 0) == 0 {
        return Err("ponc.weights an all-ones digest at a zero floor weighed nothing".into());
    }
    if canonical_cpu_share_weight(&ff, 1) != 0 || canonical_cpu_share_weight_at_q8(&ff, 1) != 0 {
        return Err("ponc.weights an all-ones digest below a one-unit floor still weighed".into());
    }
    if canonical_zk_share_weight(&zero, 0, 0) != 0 {
        return Err("ponc.weights a zero transaction count still earned zk weight".into());
    }
    if canonical_zk_share_weight(&ff, 1, 6) != 0 {
        return Err("ponc.weights an all-ones zk digest met a six-bit floor".into());
    }
    if canonical_zk_share_weight(&zero, 1, 6) == 0 {
        return Err("ponc.weights an all-zero zk digest missed a six-bit floor".into());
    }
    if canonical_zk_share_weight(&zero, 10_000, 6) != canonical_zk_share_weight(&zero, 10_001, 6) {
        return Err("ponc.weights transaction counts past the cap changed the weight".into());
    }
    if canonical_zk_share_weight(&zero, 10_000, 6) <= canonical_zk_share_weight(&zero, 9_999, 6) {
        return Err(
            "ponc.weights the transaction cap was not above the count just under it".into(),
        );
    }

    let seed = Hash32([0x11; 32]);
    let author = Address::from_bytes([0x22; 32]);
    let root = Hash32([0x33; 32]);
    let ctx0 = zk_fold_context_hash(EpochId(0), &seed, &author, &root, 1, 0);
    let ctx1 = zk_fold_context_hash(EpochId(0), &seed, &author, &root, 0, 0);
    if ctx0 == ctx1 {
        return Err("ponc.weights a zero transaction count left the zk context unchanged".into());
    }
    if execute_zk_fold_from_context(&ctx0, 0) == execute_zk_fold_from_context(&ctx0, 1) {
        return Err("ponc.weights zk nonce 0 and nonce 1 folded the same".into());
    }
    if execute_zk_fold_vm(EpochId(0), &seed, &author, &root, 1, 0, 0)
        != execute_zk_fold_from_context(&ctx0, 0)
    {
        return Err("ponc.weights the full zk fold disagreed with the context fold".into());
    }
    if !fold_digests_match_pins() {
        return Err("ponc.weights RecursiveZk fold digests drifted from the freeze pins".into());
    }
    Ok("ponc.weights zero_digest=high ff_digest=low zk_tx=0-refused cap=10000 fold=pinned".into())
}

fn share_line() -> Result<String, String> {
    let cfg = PoncVmConfig::devnet_profile();
    let seed = Hash32([0x11; 32]);
    let author = Address::from_bytes([0x22; 32]);
    let other = Address::from_bytes([0x23; 32]);
    let reward = Address::from_bytes([0x24; 32]);
    let epoch = EpochId(0);
    if share_worker(&author, None) != author {
        return Err("ponc.share a share with no reward address was not the author's".into());
    }
    if share_worker(&author, Some(&reward)) == author {
        return Err("ponc.share a reward address left the worker equal to the author".into());
    }

    if ComputeShare::try_mine_cpu_share_budget(
        epoch,
        &seed,
        author,
        None,
        vec![],
        0,
        0,
        0,
        DIFFICULTY_Q8_ONE_BIT,
        &cfg,
    ) != (None, 0)
    {
        return Err("ponc.share a budget of zero hashes mined a share or moved the nonce".into());
    }

    let share = ComputeShare::mine_cpu_share(epoch, &seed, author, None, vec![], 0, 1, &cfg);
    if share.verified_weight == 0 || !share.has_canonical_id() {
        return Err("ponc.share the mined devnet share had no weight or a non-canonical id".into());
    }
    let WorkProof::CpuVm { nonce, digest } = share.work.clone() else {
        return Err("ponc.share the mined share was not cpu work".into());
    };
    if ComputeShare::try_cpu_share_at_nonce(epoch, &seed, author, None, vec![], nonce, 1, &cfg)
        .as_ref()
        .is_none_or(|found| found.id != share.id)
    {
        return Err("ponc.share the mined nonce did not reproduce the share".into());
    }
    let mut missed = false;
    for n in 0..64 {
        if n != nonce
            && ComputeShare::try_cpu_share_at_nonce(epoch, &seed, author, None, vec![], n, 1, &cfg)
                .is_none()
        {
            missed = true;
            break;
        }
    }
    if !missed {
        return Err("ponc.share every nonce in the first 64 met a one-bit floor".into());
    }

    let mut dag = EpochShareDag::new(epoch, seed, 1, cfg);
    if dag.precheck_share_header(&share).is_err() {
        return Err("ponc.dag the header of a fresh mined share was refused".into());
    }
    if dag.submit_share(share.clone()).is_err() {
        return Err("ponc.dag a mined share was refused".into());
    }
    if dag.worker_weight(&author) != share.verified_weight || dag.worker_weight(&other) != 0 {
        return Err(
            "ponc.dag the author's weight was not the share, or a stranger had weight".into(),
        );
    }
    if dag.tip_ids(0) != vec![] || dag.tip_ids(1) != vec![share.id] {
        return Err("ponc.dag tip limits of zero and one were wrong".into());
    }
    if !matches!(
        dag.precheck_share_header(&share),
        Err(ShareError::DuplicateShare(_))
    ) || !matches!(
        dag.submit_share(share.clone()),
        Err(ShareError::DuplicateShare(_))
    ) {
        return Err("ponc.dag submitting the same share twice was accepted".into());
    }

    let mut tampered = share.clone();
    tampered.id.0[0] ^= 1;
    let mut id_dag = EpochShareDag::new(epoch, seed, 1, cfg);
    if tampered.has_canonical_id()
        || !matches!(
            id_dag.precheck_share_header(&tampered),
            Err(ShareError::IdMismatch)
        )
        || !matches!(id_dag.submit_share(tampered), Err(ShareError::IdMismatch))
    {
        return Err("ponc.dag a share with one id byte flipped was accepted".into());
    }

    let mut hard =
        EpochShareDag::new(epoch, seed, 1, cfg).with_min_difficulty_q8(40 * DIFFICULTY_Q8_ONE_BIT);
    if hard.min_cpu_zero_bits != 40 {
        return Err("ponc.dag setting a fractional floor did not set the whole-bit floor".into());
    }
    if !matches!(
        hard.precheck_share_header(&share),
        Err(ShareError::InsufficientDifficulty { .. })
    ) || !matches!(
        hard.submit_share(share.clone()),
        Err(ShareError::InsufficientDifficulty { .. })
    ) {
        return Err("ponc.dag a share below the floor was accepted".into());
    }
    hard.set_min_difficulty_q8(DIFFICULTY_Q8_ONE_BIT);
    if hard.min_cpu_zero_bits != 1 {
        return Err("ponc.dag lowering the floor did not restore one bit".into());
    }

    let mut light = share.clone();
    light.verified_weight = 0;
    if !matches!(
        dag.precheck_share_header(&light),
        Err(ShareError::DuplicateShare(_))
    ) {
        return Err("ponc.dag a second copy was not caught before its weight was read".into());
    }
    let mut fresh = EpochShareDag::new(epoch, seed, 1, cfg);
    if !matches!(
        fresh.precheck_share_header(&light),
        Err(ShareError::InvalidWeight { .. })
    ) || !matches!(
        fresh.submit_share(light),
        Err(ShareError::InvalidWeight { .. })
    ) {
        return Err("ponc.dag a share claiming zero weight was accepted".into());
    }
    let mut heavy = share.clone();
    heavy.verified_weight = share.verified_weight.saturating_add(1);
    if !matches!(
        fresh.submit_share(heavy),
        Err(ShareError::InvalidWeight { .. })
    ) {
        return Err("ponc.dag a share claiming one extra unit of weight was accepted".into());
    }

    let mut wrong_epoch = share.clone();
    wrong_epoch.epoch = EpochId(1);
    let wrong = ShareError::WrongEpoch {
        expected: epoch,
        actual: EpochId(1),
    };
    if fresh.precheck_share_header(&wrong_epoch) != Err(wrong.clone())
        || fresh.submit_share(wrong_epoch.clone()) != Err(wrong.clone())
        || fresh.upsert_best_cpu_share(wrong_epoch.clone()) != Err(wrong.clone())
        || fresh.upsert_best_zk_share(wrong_epoch) != Err(wrong)
    {
        return Err("ponc.dag a share from another epoch was accepted".into());
    }

    let unknown = Hash32([0x5a; 32]);
    let mut orphan = share.clone();
    orphan.parents = vec![unknown];
    orphan.id = compute_share_id(epoch, &author, &orphan.parents, &digest, 0);
    if !matches!(
        fresh.precheck_share_header(&orphan),
        Err(ShareError::UnknownParent(_))
    ) || !matches!(
        fresh.submit_share(orphan),
        Err(ShareError::UnknownParent(_))
    ) {
        return Err("ponc.dag a share naming an unknown parent was accepted".into());
    }
    let child = ComputeShare::mine_cpu_share(
        epoch,
        &seed,
        author,
        None,
        vec![share.id],
        nonce.wrapping_add(1),
        1,
        &cfg,
    );
    let mut flipped_child = child.clone();
    flipped_child.id.0[1] ^= 1;
    if fresh.submit_share(share.clone()).is_err() {
        return Err("ponc.dag a child of an accepted share was refused".into());
    }
    if !matches!(
        fresh.submit_share(flipped_child),
        Err(ShareError::IdMismatch)
    ) {
        return Err("ponc.dag a child with a flipped id was accepted".into());
    }
    if fresh.submit_share(child.clone()).is_err() {
        return Err("ponc.dag a child of an accepted share was refused".into());
    }
    let same_nonce =
        ComputeShare::mine_cpu_share(epoch, &seed, author, None, vec![share.id], nonce, 1, &cfg);
    if !matches!(
        fresh.submit_share(same_nonce),
        Err(ShareError::DuplicateShare(_))
    ) {
        return Err("ponc.dag the same nonce under new parents was accepted".into());
    }

    let forged_id = compute_share_id(epoch, &other, &[], &Hash32::ZERO, 0);
    let forged_weight = canonical_cpu_share_weight_at_q8(&Hash32::ZERO, DIFFICULTY_Q8_ONE_BIT);
    let forged = ComputeShare {
        id: forged_id,
        epoch,
        author: other,
        parents: vec![],
        work: WorkProof::CpuVm {
            nonce: 0,
            digest: Hash32::ZERO,
        },
        verified_weight: forged_weight,
        signal_bits: 0,
        reward: None,
        vrf_anchor: [0u8; 32],
        shard_id: 0,
        extra_nonce: 0,
        release_digest: None,
    };
    if !matches!(fresh.submit_share(forged), Err(ShareError::InvalidDigest)) {
        return Err(
            "ponc.dag an all-zero digest that the machine did not compute was accepted".into(),
        );
    }

    let earn = ComputeShare {
        work: WorkProof::EarnOnlyCpu { nonce, digest },
        ..share.clone()
    };
    let mut earn_dag = EpochShareDag::new(epoch, seed, 1, cfg);
    if earn.has_canonical_id()
        || earn_dag.precheck_share_header(&earn) != Err(ShareError::EarnOnlyRefused)
        || earn_dag.submit_share(earn.clone()) != Err(ShareError::EarnOnlyRefused)
        || earn_dag.upsert_best_cpu_share(earn) != Err(ShareError::EarnOnlyRefused)
    {
        return Err("ponc.dag earn-only work was accepted".into());
    }

    let receipt = Hash32([0x44; 32]);
    let edge_id = compute_share_id(epoch, &author, &[], &receipt, 0);
    let edge = ComputeShare {
        id: edge_id,
        epoch,
        author,
        parents: vec![],
        work: WorkProof::EdgeRelay {
            relayed_packets: 1,
            receipt_root: receipt,
        },
        verified_weight: 1,
        signal_bits: 0,
        reward: None,
        vrf_anchor: [0u8; 32],
        shard_id: 0,
        extra_nonce: 0,
        release_digest: None,
    };
    if edge.has_canonical_id() {
        return Err("ponc.share an edge-relay share reported a canonical id".into());
    }
    if fresh.precheck_share_header(&edge) != Err(ShareError::EdgeRelayDisabled)
        || fresh.submit_share(edge.clone()) != Err(ShareError::EdgeRelayDisabled)
        || fresh.upsert_best_cpu_share(edge.clone()) != Err(ShareError::EdgeRelayDisabled)
    {
        return Err("ponc.dag a well-formed edge-relay share was accepted".into());
    }
    let mut edge_empty = edge.clone();
    edge_empty.work = WorkProof::EdgeRelay {
        relayed_packets: 0,
        receipt_root: receipt,
    };
    if fresh.precheck_share_header(&edge_empty) != Err(ShareError::InvalidDigest) {
        return Err("ponc.dag an edge share with no packets was not an invalid digest".into());
    }
    let mut edge_zero = edge.clone();
    edge_zero.work = WorkProof::EdgeRelay {
        relayed_packets: 1,
        receipt_root: Hash32::ZERO,
    };
    if fresh.precheck_share_header(&edge_zero) != Err(ShareError::InvalidDigest) {
        return Err("ponc.dag an edge share with a zero receipt was not an invalid digest".into());
    }
    let mut edge_signal = edge.clone();
    edge_signal.signal_bits = 1;
    edge_signal.id = compute_share_id(epoch, &author, &[], &receipt, 1);
    if fresh.precheck_share_header(&edge_signal) != Err(ShareError::UnboundSignalBits) {
        return Err("ponc.dag an edge share carrying signal bits was accepted".into());
    }
    let mut edge_reward = edge.clone();
    edge_reward.reward = Some(reward);
    if fresh.precheck_share_header(&edge_reward) != Err(ShareError::UnboundReward) {
        return Err("ponc.dag an edge share naming a reward address was accepted".into());
    }
    let mut edge_id_bad = edge.clone();
    edge_id_bad.id = Hash32::ZERO;
    if fresh.precheck_share_header(&edge_id_bad) != Err(ShareError::IdMismatch) {
        return Err("ponc.dag an edge share with a zero id was not an id mismatch".into());
    }

    let signaled = ComputeShare::mine_cpu_share_with_signals(
        epoch,
        &seed,
        other,
        Some(reward),
        vec![],
        0,
        1,
        1,
        &cfg,
    );
    if signaled.signal_bits != 1
        || signaled.reward != Some(reward)
        || signaled.verified_weight == 0
        || fresh.submit_share(signaled).is_err()
    {
        return Err("ponc.dag a rewarded share with a signal bit was refused".into());
    }

    let upgrader = Address::from_bytes([0x30; 32]);
    let mut ranked = Vec::new();
    let mut cursor = 0u64;
    for _ in 0..16 {
        let (found, next) = ComputeShare::try_mine_cpu_share_budget(
            epoch,
            &seed,
            upgrader,
            None,
            vec![],
            cursor,
            16,
            0,
            DIFFICULTY_Q8_ONE_BIT,
            &cfg,
        );
        cursor = next;
        if let Some(found) = found {
            ranked.push(found);
        }
    }
    ranked.sort_by_key(|s| s.verified_weight);
    if ranked.len() < 3 {
        return Err("ponc.dag fewer than three cpu shares were mined".into());
    }
    let weak = ranked[0].clone();
    let best = ranked[ranked.len() - 1].clone();
    let Some(mid) = ranked
        .iter()
        .find(|s| {
            s.verified_weight > weak.verified_weight && s.verified_weight < best.verified_weight
        })
        .cloned()
    else {
        return Err("ponc.dag cpu shares of three different weights were not found".into());
    };
    let mut held = EpochShareDag::new(epoch, seed, 1, cfg);
    if held.upsert_best_cpu_share(mid.clone()) != Ok(true)
        || held.upsert_best_cpu_share(best.clone()) != Ok(true)
        || held.upsert_best_cpu_share(weak.clone()) != Ok(false)
    {
        return Err(
            "ponc.dag a cpu share no heavier than the lightest full slot replaced it".into(),
        );
    }
    let mut ups = EpochShareDag::new(epoch, seed, 1, cfg);
    if ups.upsert_best_cpu_share(weak.clone()) != Ok(true)
        || ups.upsert_best_cpu_share(mid) != Ok(true)
    {
        return Err("ponc.dag the first two cpu slots were not filled".into());
    }
    if ups.upsert_best_cpu_share(weak.clone()) != Ok(false) {
        return Err("ponc.dag upserting the same cpu share reported a change".into());
    }
    if ups.upsert_best_cpu_share(best) != Ok(true) {
        return Err("ponc.dag a heavier cpu share did not replace the lighter one".into());
    }
    if !matches!(ups.submit_share(weak), Err(ShareError::DuplicateShare(_))) {
        return Err("ponc.dag a replaced share id was not kept as a duplicate".into());
    }
    let _ = cursor;

    let mut zk_share = None;
    for n in 0..4_096u64 {
        if let Some(found) = ComputeShare::try_zk_prover_share_at_nonce(
            epoch,
            &seed,
            Address::from_bytes([0x40; 32]),
            None,
            vec![],
            1,
            Hash32([0x41; 32]),
            n,
        ) {
            zk_share = Some(found);
            break;
        }
    }
    let Some(zk_share) = zk_share else {
        return Err("ponc.dag no zk share met six leading zero bits in 4096 nonces".into());
    };
    if zk_share.verified_weight == 0 || !zk_share.has_canonical_id() {
        return Err("ponc.dag the zk share had no weight or a non-canonical id".into());
    }
    if ComputeShare::try_zk_prover_share_at_nonce(
        epoch,
        &seed,
        zk_share.author,
        None,
        vec![],
        0,
        Hash32([0x41; 32]),
        0,
    )
    .is_some()
    {
        return Err("ponc.share a zk share with zero transactions was built".into());
    }
    let mut zk_dag = EpochShareDag::new(epoch, seed, 1, cfg);
    if zk_dag.precheck_share_header(&zk_share) != Err(ShareError::RecursiveZkDisabled)
        || zk_dag.submit_share(zk_share.clone()) != Err(ShareError::RecursiveZkDisabled)
        || zk_dag.upsert_best_zk_share(zk_share.clone()) != Err(ShareError::RecursiveZkDisabled)
    {
        return Err("ponc.dag a zk share was accepted while zk work is off".into());
    }
    let mut zk_no_verifier = EpochShareDag::new(epoch, seed, 1, cfg).with_recursive_zk(true);
    if !zk_no_verifier.has_zk_verifier() {
        return Err("ponc.dag default CanonicalZkFoldVerifier was not installed".into());
    }
    zk_no_verifier.set_zk_verifier(None);
    if zk_no_verifier.precheck_share_header(&zk_share) != Err(ShareError::RecursiveZkDisabled) {
        return Err("ponc.dag a zk share was accepted without an installed verifier".into());
    }
    let verifier: Arc<dyn ZkStateVerifier> = Arc::new(ProbeAcceptAllZkVerifier);
    let mut zk_on = EpochShareDag::new(epoch, seed, 1, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::clone(&verifier));
    if zk_on.precheck_share_header(&zk_share).is_err()
        || zk_on.submit_share(zk_share.clone()).is_err()
    {
        return Err("ponc.dag a zk share that meets six bits was refused".into());
    }
    if zk_on.upsert_best_cpu_share(share.clone()) != Ok(true) {
        return Err("ponc.dag upsert treated a cpu share as something else".into());
    }
    if zk_on.upsert_best_zk_share(share.clone()) != Err(ShareError::EdgeRelayDisabled) {
        return Err("ponc.dag upsert of a cpu share through the zk gate was not refused".into());
    }
    let mut zk_bad_id = zk_share.clone();
    zk_bad_id.id.0[0] ^= 1;
    let mut zk_fresh = EpochShareDag::new(epoch, seed, 1, cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::clone(&verifier));
    if zk_fresh.precheck_share_header(&zk_bad_id) != Err(ShareError::IdMismatch) {
        return Err("ponc.dag a zk share with a flipped id was accepted".into());
    }
    let WorkProof::RecursiveZkState {
        verified_tx_count,
        zk_nonce,
        state_root,
        ..
    } = zk_share.work.clone()
    else {
        return Err("ponc.dag the zk share was not zk work".into());
    };
    let zero_proof = Hash32::ZERO;
    let mut zk_forged = zk_share.clone();
    zk_forged.work = WorkProof::RecursiveZkState {
        verified_tx_count,
        zk_nonce,
        state_root,
        proof_digest: zero_proof,
    };
    zk_forged.verified_weight = canonical_zk_share_weight(&zero_proof, verified_tx_count, 6);
    zk_forged.id = compute_share_id(epoch, &zk_share.author, &[], &zero_proof, 0);
    if zk_fresh.submit_share(zk_forged) != Err(ShareError::InvalidDigest) {
        return Err("ponc.dag a zk digest the fold did not compute was accepted".into());
    }
    let mut zk_low = zk_share.clone();
    let low_digest = Hash32([0xff; 32]);
    zk_low.work = WorkProof::RecursiveZkState {
        verified_tx_count,
        zk_nonce,
        state_root,
        proof_digest: low_digest,
    };
    zk_low.id = compute_share_id(epoch, &zk_share.author, &[], &low_digest, 0);
    zk_low.verified_weight = 1;
    if !matches!(
        zk_fresh.precheck_share_header(&zk_low),
        Err(ShareError::InsufficientDifficulty { .. })
    ) {
        return Err("ponc.dag a zk share missing six bits was accepted".into());
    }
    let mut zk_zero_tx = zk_share.clone();
    zk_zero_tx.work = WorkProof::RecursiveZkState {
        verified_tx_count: 0,
        zk_nonce,
        state_root,
        proof_digest: zero_proof,
    };
    if zk_fresh.precheck_share_header(&zk_zero_tx) != Err(ShareError::InvalidDigest) {
        return Err("ponc.dag a zk share with zero transactions was not an invalid digest".into());
    }
    let mut zk_weight = zk_share.clone();
    zk_weight.verified_weight = zk_share.verified_weight.saturating_add(1);
    if !matches!(
        zk_fresh.precheck_share_header(&zk_weight),
        Err(ShareError::InvalidWeight { .. })
    ) {
        return Err("ponc.dag a zk share claiming extra weight was accepted".into());
    }
    if zk_fresh.upsert_best_zk_share(zk_share.clone()) != Ok(true)
        || zk_fresh.upsert_best_zk_share(zk_share) != Ok(false)
    {
        return Err(
            "ponc.dag the first zk share did not stick, or a repeat changed the dag".into(),
        );
    }

    settle_lines(&cfg, epoch, seed)?;
    Ok("ponc.share mine=accept weight=nonzero id-flip=refuse low-difficulty=refuse earn-only=refuse edge=refuse zk=accept".into())
}

fn settle_lines(cfg: &PoncVmConfig, epoch: EpochId, seed: Hash32) -> Result<(), String> {
    let empty = EpochShareDag::new(epoch, seed, 1, *cfg);
    let fee = Amount::from_bits(10_000);
    let drip = Amount::from_bits(10);
    let bare = empty.settle_epoch(Amount::ZERO);
    if bare.minted_emission != Amount::ZERO
        || !bare.payouts.is_empty()
        || bare.burned_fees != Amount::ZERO
    {
        return Err("ponc.settle an empty dag with no fees minted or paid".into());
    }
    let parked = empty.settle_epoch_with_endurance(fee, drip);
    if parked.minted_emission != Amount::ZERO
        || parked.worker_fee_pool != Amount::ZERO
        || parked.burned_fees != Amount::from_bits(1_500)
        || parked.endurance_deposited != Amount::from_bits(1_500 + 7_000 + 10)
        || !parked.payouts.is_empty()
    {
        return Err("ponc.settle an empty dag did not park the unburned fees and the drip".into());
    }
    if EpochShareDag::phase1_epoch_emission(EpochId(0)).bits() != INITIAL_EPOCH_EMISSION_BITS {
        return Err("ponc.settle epoch 0 did not emit the initial amount".into());
    }
    let far = EpochId(525_600 * 63);
    if EpochShareDag::phase1_epoch_emission(far).bits() != TAIL_EPOCH_EMISSION_BITS {
        return Err("ponc.settle the last halving did not leave the tail emission".into());
    }
    if EpochShareDag::phase1_epoch_emission(EpochId(0)).bits()
        <= EpochShareDag::phase1_epoch_emission(far).bits()
    {
        return Err("ponc.settle the tail was not below the initial emission".into());
    }

    let author = Address::from_bytes([0x61; 32]);
    let share = ComputeShare::mine_cpu_share(epoch, &seed, author, None, vec![], 0, 1, cfg);
    let mut dag = EpochShareDag::new(epoch, seed, 1, *cfg);
    dag.submit_share(share)
        .map_err(|_| "ponc.settle the paying share was refused".to_owned())?;
    let paid = dag.settle_epoch_with_endurance(fee, drip);
    let emission = EpochShareDag::phase1_epoch_emission(epoch).bits();
    let paid_bits: u128 = paid
        .payouts
        .iter()
        .map(|(_, amount, _)| amount.bits())
        .sum();
    if paid.payouts.len() != 1
        || paid.payouts[0].0 != author
        || paid.minted_emission.bits() != emission
        || paid.worker_fee_pool != Amount::from_bits(7_000)
        || paid.burned_fees != Amount::from_bits(1_500)
        || paid.endurance_deposited != Amount::from_bits(1_500)
        || paid.endurance_drip != drip
        || paid_bits != emission + 7_000 + 10
    {
        return Err(
            "ponc.settle one worker was not paid the emission, the fee share, and the drip".into(),
        );
    }
    let unburned = dag.settle_epoch_unburned(Amount::from_bits(8_500), Amount::ZERO);
    if unburned.burned_fees != Amount::ZERO
        || unburned.worker_fee_pool != Amount::from_bits(7_000)
        || unburned.endurance_deposited != Amount::from_bits(1_500)
    {
        return Err("ponc.settle an already-burned fee was burned again".into());
    }
    let guarded = dag.settle_epoch_with_legacy_supply_floor(
        fee,
        Amount::ZERO,
        Amount::from_bits(1),
        Amount::ZERO,
    );
    if guarded.burned_fees != Amount::ZERO
        || guarded.endurance_deposited != Amount::from_bits(3_000)
        || guarded.worker_fee_pool != Amount::from_bits(7_000)
    {
        return Err("ponc.settle a supply below the floor still burned fees".into());
    }
    let open = dag.settle_epoch_with_legacy_supply_floor(
        fee,
        Amount::from_bits(100),
        Amount::from_bits(1),
        Amount::ZERO,
    );
    if open.burned_fees != Amount::from_bits(1_500)
        || open.worker_fee_pool != Amount::from_bits(7_000)
    {
        return Err("ponc.settle a supply above the floor did not burn the usual share".into());
    }

    let zk_author = Address::from_bytes([0x62; 32]);
    let mut zk_share = None;
    for n in 0..4_096u64 {
        if let Some(found) = ComputeShare::try_zk_prover_share_at_nonce(
            epoch,
            &seed,
            zk_author,
            None,
            vec![],
            1,
            Hash32([0x63; 32]),
            n,
        ) {
            zk_share = Some(found);
            break;
        }
    }
    let Some(zk_share) = zk_share else {
        return Err("ponc.settle no second zk share met six bits".into());
    };
    let verifier: Arc<dyn ZkStateVerifier> = Arc::new(ProbeAcceptAllZkVerifier);
    let mut zero_cap = EpochShareDag::new(epoch, seed, 1, *cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(Arc::clone(&verifier))
        .with_max_zk_share_bps(0);
    let cpu = ComputeShare::mine_cpu_share(epoch, &seed, author, None, vec![], 7, 1, cfg);
    zero_cap
        .submit_share(cpu.clone())
        .map_err(|_| "ponc.settle the cpu share was refused".to_owned())?;
    if !matches!(
        zero_cap.submit_share(zk_share.clone()),
        Err(ShareError::DagFull { .. })
    ) {
        return Err("ponc.settle a zero zk cap admitted a zk share into the dag".into());
    }
    let zero_cap_settled = zero_cap.settle_epoch(Amount::ZERO);
    if zero_cap_settled.payouts.len() != 1 || zero_cap_settled.payouts[0].0 != author {
        return Err("ponc.settle a zero zk cap did not pay only the cpu worker".into());
    }
    let mut uncapped = EpochShareDag::new(epoch, seed, 1, *cfg)
        .with_recursive_zk(true)
        .with_zk_verifier(verifier)
        .with_max_zk_share_bps(10_000);
    uncapped.submit_share(cpu).map_err(|_| {
        "ponc.settle replaying the cpu share into an uncapped dag failed".to_owned()
    })?;
    uncapped
        .submit_share(zk_share)
        .map_err(|_| "ponc.settle the zk share was refused in an uncapped dag".to_owned())?;
    let capped = uncapped
        .clone()
        .with_max_zk_share_bps(0)
        .settle_epoch(Amount::ZERO);
    if capped.payouts.len() != 1 || capped.payouts[0].0 != author {
        return Err("ponc.settle a zero zk cap still paid the zk worker".into());
    }
    let mut wide = uncapped.clone().with_max_zk_share_bps(10_001);
    if wide.max_zk_share_bps != 10_000 {
        return Err("ponc.settle a zk cap above 10000 was not clamped".into());
    }
    wide.set_min_difficulty_q8(wide.min_difficulty_q8);
    let both_paid = uncapped.settle_epoch(Amount::ZERO);
    if both_paid.payouts.len() != 2 {
        return Err("ponc.settle an uncapped dag dropped one of the two workers".into());
    }
    let _ = wide;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
