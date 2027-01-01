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

//! Sequential iterated-SHA-256 epoch-seed anti-grinding delay (`VdfSeedProof`).

use alloc::vec::Vec;
use xcr_crypto::domain_hash;
use xcr_primitives::{EpochId, Hash32};

pub const DEFAULT_SEED_VDF_ITERATIONS: u32 = 4_096;
/// Mainnet Genesis target sequential VDF iteration count (`B-19` / `H-06`: `262,144` sequential
/// SHA-256 steps at Genesis, scaling deterministically with measured PoNC difficulty over time).
pub const MAINNET_SEED_VDF_ITERATIONS: u32 = 262_144;
/// Hard upper cap on accepted VDF iteration counts in [`verify_ungrindable_epoch_seed`]
/// (`16,777,216` = `64x` Genesis headroom across future hardware generations while blocking
/// attacker `u32::MAX` CPU DoS, `H-06`).
pub const MAX_SEED_VDF_ITERATIONS: u32 = 16_777_216;
/// Nominal checkpoint count for [`MAINNET_SEED_VDF_ITERATIONS`].
pub const MAINNET_SEED_VDF_CHECKPOINTS: u32 = 512;
pub const SEED_VDF_CHECKPOINT_STRIDE: u32 = 512;

/// Returns the canonical Genesis sequential seed VDF iteration count for `network`:
/// [`MAINNET_SEED_VDF_ITERATIONS`] (`262,144`) on Mainnet, [`DEFAULT_SEED_VDF_ITERATIONS`]
/// (`4,096`) on TestnetBeta and LocalDevnet (`B-19` / `H-06`).
#[inline]
pub const fn seed_vdf_iterations_for_network(network: crate::NetworkProfile) -> u32 {
    match network {
        crate::NetworkProfile::Mainnet => MAINNET_SEED_VDF_ITERATIONS,
        crate::NetworkProfile::TestnetBeta | crate::NetworkProfile::LocalDevnet => {
            DEFAULT_SEED_VDF_ITERATIONS
        }
    }
}

/// Deterministic work-calibrated sequential VDF iteration count for an epoch given the prior
/// sealed PoNC difficulty (`prev_difficulty_q8`, Q8 fixed-point zero bits, `H-06`).
///
/// On Mainnet, starts at [`MAINNET_SEED_VDF_ITERATIONS`] at Genesis difficulty (`13 << 8`) and
/// doubles once per `+4` sustained bits of PoNC difficulty growth (capped at
/// [`MAX_SEED_VDF_ITERATIONS`]), automatically adapting to multi-century hardware speedups
/// without needing a post-freeze rule change. Testnet/Devnet stay at
/// [`DEFAULT_SEED_VDF_ITERATIONS`].
#[inline]
#[must_use]
pub const fn seed_vdf_iterations_for_epoch(
    network: crate::NetworkProfile,
    prev_difficulty_q8: u32,
) -> u32 {
    match network {
        crate::NetworkProfile::Mainnet => {
            let genesis_q8 = crate::MAINNET_GENESIS_CPU_ZERO_BITS << 8;
            let extra_q8 = prev_difficulty_q8.saturating_sub(genesis_q8);
            // Each +4 bits (+1024 in Q8) doubles VDF work, up to 6 doublings (64x -> 16,777,216).
            let doublings = extra_q8 >> 10;
            let shift = if doublings > 6 { 6 } else { doublings };
            let scaled = MAINNET_SEED_VDF_ITERATIONS.saturating_mul(1u32 << shift);
            if scaled > MAX_SEED_VDF_ITERATIONS {
                MAX_SEED_VDF_ITERATIONS
            } else {
                scaled
            }
        }
        crate::NetworkProfile::TestnetBeta | crate::NetworkProfile::LocalDevnet => {
            DEFAULT_SEED_VDF_ITERATIONS
        }
    }
}

/// Timestamp observation signed by an active validator during epoch sealing.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdfSeedProof {
    pub epoch: EpochId,
    pub pre_delay_seed: Hash32,
    pub iterations: u32,
    pub checkpoints: Vec<Hash32>,
    pub output_seed: Hash32,
}

#[inline]
fn vdf_step(epoch: EpochId, step_index: u32, state: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.SEED.VDF_STEP.V1",
        &[
            &epoch.0.to_le_bytes(),
            &step_index.to_le_bytes(),
            state.as_bytes(),
        ],
    )
}

/// Evaluates the sequential delay beacon over `(prev_seed, next_epoch, quorum_cert_digest, sorted_share_root)`.
pub fn prove_ungrindable_epoch_seed(
    prev_seed: &Hash32,
    next_epoch: EpochId,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    iterations: u32,
) -> VdfSeedProof {
    let pre_delay_seed = domain_hash(
        "XCR.SEED.PRE_VDF.V1",
        &[
            prev_seed.as_bytes(),
            &next_epoch.0.to_le_bytes(),
            quorum_cert_digest.as_bytes(),
            sorted_share_root.as_bytes(),
        ],
    );
    let mut cur = pre_delay_seed;
    let mut checkpoints = Vec::new();
    for step in 0..iterations {
        cur = vdf_step(next_epoch, step, &cur);
        if (step + 1) % SEED_VDF_CHECKPOINT_STRIDE == 0 && step + 1 < iterations {
            checkpoints.push(cur);
        }
    }
    VdfSeedProof {
        epoch: next_epoch,
        pre_delay_seed,
        iterations,
        checkpoints,
        output_seed: cur,
    }
}

/// Combines `>= 2f + 1` committee hash-chain VRF reveals via XOR (`Q-03`).
///
/// Order-independent (commutative and associative). Returns `[0u8; 32]` if `reveals` is empty.
pub fn combine_vrf_reveals(reveals: &[[u8; 32]]) -> [u8; 32] {
    let mut acc = [0u8; 32];
    for r in reveals {
        for (a, b) in acc.iter_mut().zip(r.iter()) {
            *a ^= *b;
        }
    }
    acc
}

/// Verifies a [`VdfSeedProof`] against its public inputs and intermediate segment checkpoints.
/// Rejects `proof.iterations == 0` (skipped delay) and `proof.iterations > MAX_SEED_VDF_ITERATIONS`
/// (unbounded CPU DoS, `HIGH-05`).
#[must_use]
pub fn verify_ungrindable_epoch_seed(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
) -> bool {
    if proof.iterations == 0 || proof.iterations > MAX_SEED_VDF_ITERATIONS {
        return false;
    }
    let expected_pre = domain_hash(
        "XCR.SEED.PRE_VDF.V1",
        &[
            prev_seed.as_bytes(),
            &proof.epoch.0.to_le_bytes(),
            quorum_cert_digest.as_bytes(),
            sorted_share_root.as_bytes(),
        ],
    );
    if proof.pre_delay_seed != expected_pre {
        return false;
    }
    let expected_ckpt_count = ((proof.iterations - 1) / SEED_VDF_CHECKPOINT_STRIDE) as usize;
    if proof.checkpoints.len() != expected_ckpt_count {
        return false;
    }
    let mut cur = expected_pre;
    let mut ckpt_idx = 0usize;
    for step in 0..proof.iterations {
        cur = vdf_step(proof.epoch, step, &cur);
        if (step + 1) % SEED_VDF_CHECKPOINT_STRIDE == 0 && step + 1 < proof.iterations {
            if proof.checkpoints[ckpt_idx] != cur {
                return false;
            }
            ckpt_idx += 1;
        }
    }
    cur == proof.output_seed
}

/// Verifies a [`VdfSeedProof`] and enforces `proof.iterations == expected_iterations` (rejecting
/// `expected_iterations == 0` or `expected_iterations > MAX_SEED_VDF_ITERATIONS`, `HIGH-05`).
#[must_use]
pub fn verify_ungrindable_epoch_seed_exact(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
    expected_iterations: u32,
) -> bool {
    if expected_iterations == 0
        || expected_iterations > MAX_SEED_VDF_ITERATIONS
        || proof.iterations != expected_iterations
    {
        return false;
    }
    verify_ungrindable_epoch_seed(prev_seed, quorum_cert_digest, sorted_share_root, proof)
}

/// Output of a full sequential delay bound to the outgoing certificate and the sorted Share-DAG
/// root, enforcing the canonical Mainnet delay ([`MAINNET_SEED_VDF_ITERATIONS`] = `65,536`,
/// `HIGH-05`).
pub fn committed_seed_after_mainnet_delay(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
) -> Option<Hash32> {
    if !verify_ungrindable_epoch_seed_exact(
        prev_seed,
        quorum_cert_digest,
        sorted_share_root,
        proof,
        MAINNET_SEED_VDF_ITERATIONS,
    ) {
        return None;
    }
    Some(proof.output_seed)
}

/// Output of a full sequential delay enforcing [`seed_vdf_iterations_for_network`] (`65,536` on
/// Mainnet, `4,096` on TestnetBeta/LocalDevnet, `HIGH-05`).
pub fn committed_seed_after_delay_for_network(
    network: crate::NetworkProfile,
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
) -> Option<Hash32> {
    let expected = seed_vdf_iterations_for_network(network);
    if !verify_ungrindable_epoch_seed_exact(
        prev_seed,
        quorum_cert_digest,
        sorted_share_root,
        proof,
        expected,
    ) {
        return None;
    }
    Some(proof.output_seed)
}

/// Output of a full sequential delay bound to the outgoing certificate and the sorted Share-DAG root.
///
/// `None` when `proof.iterations` is not [`DEFAULT_SEED_VDF_ITERATIONS`] or
/// [`verify_ungrindable_epoch_seed`] rejects the proof. Verification recomputes every step and
/// checks the checkpoint saved every [`SEED_VDF_CHECKPOINT_STRIDE`] steps. A shorter proof,
/// including a zero-step proof, is a skipped delay: its output is fixed as soon as the share
/// set is, so withholding a share could grind the next committee seed.
pub fn committed_seed_after_delay(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
) -> Option<Hash32> {
    if proof.iterations != DEFAULT_SEED_VDF_ITERATIONS {
        return None;
    }
    if !verify_ungrindable_epoch_seed(prev_seed, quorum_cert_digest, sorted_share_root, proof) {
        return None;
    }
    Some(proof.output_seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ungrindable_vdf_epoch_seed_verifies_checkpoints_and_rejects_tampering() {
        let prev = Hash32::from_bytes([0x11; 32]);
        let qc = Hash32::from_bytes([0x22; 32]);
        let shares = Hash32::from_bytes([0x33; 32]);
        let proof = prove_ungrindable_epoch_seed(
            &prev,
            EpochId(42),
            &qc,
            &shares,
            DEFAULT_SEED_VDF_ITERATIONS,
        );
        assert_eq!(proof.checkpoints.len(), 7);
        assert!(verify_ungrindable_epoch_seed(&prev, &qc, &shares, &proof));

        let mut bad = proof;
        bad.checkpoints[3].0[0] ^= 1;
        assert!(!verify_ungrindable_epoch_seed(&prev, &qc, &shares, &bad));
    }

    /// Two full delay proofs commit two seeds. A proof that skips the iteration, a proof
    /// checked against the other share root, and a tampered checkpoint do not commit the
    /// undelayed output. The same inputs always commit the same seed.
    #[test]
    fn sequential_seed_two_delay_proofs_cannot_skip_the_delay() {
        let prev = Hash32::from_bytes([0x11; 32]);
        let qc = Hash32::from_bytes([0x22; 32]);
        let shares_a = Hash32::from_bytes([0x33; 32]);
        let shares_b = Hash32::from_bytes([0x44; 32]);
        let epoch = EpochId(7);
        let proof_a =
            prove_ungrindable_epoch_seed(&prev, epoch, &qc, &shares_a, DEFAULT_SEED_VDF_ITERATIONS);
        let proof_a_again =
            prove_ungrindable_epoch_seed(&prev, epoch, &qc, &shares_a, DEFAULT_SEED_VDF_ITERATIONS);
        let proof_b =
            prove_ungrindable_epoch_seed(&prev, epoch, &qc, &shares_b, DEFAULT_SEED_VDF_ITERATIONS);
        let seed_a = committed_seed_after_delay(&prev, &qc, &shares_a, &proof_a)
            .expect("a full delay proof commits a seed");
        let seed_a_again = committed_seed_after_delay(&prev, &qc, &shares_a, &proof_a_again)
            .expect("the same delay inputs commit the same seed");
        let seed_b = committed_seed_after_delay(&prev, &qc, &shares_b, &proof_b)
            .expect("a second full delay proof commits a seed");
        assert_eq!(seed_a, seed_a_again);
        assert_eq!(seed_a, proof_a.output_seed);
        assert_eq!(
            committed_seed_after_delay(&prev, &qc, &shares_a, &proof_a),
            Some(seed_a)
        );
        assert_ne!(seed_a, seed_b);
        assert_ne!(seed_a, proof_a.pre_delay_seed);
        assert_ne!(seed_b, proof_b.pre_delay_seed);
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &proof_b).is_none());
        assert!(committed_seed_after_delay(&prev, &qc, &shares_b, &proof_a).is_none());

        let skipped = prove_ungrindable_epoch_seed(&prev, epoch, &qc, &shares_a, 0);
        assert!(!verify_ungrindable_epoch_seed(
            &prev, &qc, &shares_a, &skipped
        ));
        assert!(!verify_ungrindable_epoch_seed_exact(
            &prev, &qc, &shares_a, &skipped, 0
        ));
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &skipped).is_none());
        assert_ne!(seed_a, skipped.output_seed);

        let short = prove_ungrindable_epoch_seed(
            &prev,
            epoch,
            &qc,
            &shares_a,
            SEED_VDF_CHECKPOINT_STRIDE + 1,
        );
        assert!(verify_ungrindable_epoch_seed(&prev, &qc, &shares_a, &short));
        assert!(verify_ungrindable_epoch_seed_exact(
            &prev,
            &qc,
            &shares_a,
            &short,
            SEED_VDF_CHECKPOINT_STRIDE + 1
        ));
        assert!(!verify_ungrindable_epoch_seed_exact(
            &prev,
            &qc,
            &shares_a,
            &short,
            DEFAULT_SEED_VDF_ITERATIONS
        ));
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &short).is_none());
        assert_ne!(seed_a, short.output_seed);

        let mut tampered = proof_a;
        tampered.checkpoints[3].0[0] ^= 1;
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &tampered).is_none());
        tampered.checkpoints = proof_a_again.checkpoints.clone();
        tampered.output_seed.0[0] ^= 1;
        assert!(committed_seed_after_delay(&prev, &qc, &shares_a, &tampered).is_none());
    }

    #[test]
    fn high05_b19_mainnet_uses_262144_vdf_iterations_scales_with_difficulty_and_caps_cpu_dos() {
        assert_eq!(
            seed_vdf_iterations_for_network(crate::NetworkProfile::Mainnet),
            MAINNET_SEED_VDF_ITERATIONS
        );
        assert_eq!(MAINNET_SEED_VDF_ITERATIONS, 262_144);
        assert_eq!(
            seed_vdf_iterations_for_network(crate::NetworkProfile::LocalDevnet),
            DEFAULT_SEED_VDF_ITERATIONS
        );
        assert_eq!(MAX_SEED_VDF_ITERATIONS, 16_777_216);
        // `H-06`: work-calibrated iterations double per +4 bits of sustained difficulty growth.
        let genesis_q8 = crate::MAINNET_GENESIS_CPU_ZERO_BITS << 8;
        let mainnet = crate::NetworkProfile::Mainnet;
        assert_eq!(seed_vdf_iterations_for_epoch(mainnet, genesis_q8), 262_144);
        assert_eq!(seed_vdf_iterations_for_epoch(mainnet, 0), 262_144);
        assert_eq!(
            seed_vdf_iterations_for_epoch(mainnet, genesis_q8 + 1024),
            524_288
        );
        assert_eq!(
            seed_vdf_iterations_for_epoch(mainnet, genesis_q8 + 6 * 1024),
            16_777_216
        );
        assert_eq!(
            seed_vdf_iterations_for_epoch(mainnet, u32::MAX),
            MAX_SEED_VDF_ITERATIONS
        );
        assert_eq!(
            seed_vdf_iterations_for_epoch(crate::NetworkProfile::LocalDevnet, u32::MAX),
            DEFAULT_SEED_VDF_ITERATIONS
        );

        let prev = Hash32::from_bytes([0x51; 32]);
        let qc = Hash32::from_bytes([0x52; 32]);
        let shares = Hash32::from_bytes([0x53; 32]);

        // Unbounded iteration count (`MAX_SEED_VDF_ITERATIONS + 1` or `u32::MAX`) fails in O(1)!
        let dos_proof = VdfSeedProof {
            epoch: EpochId(9),
            pre_delay_seed: Hash32::ZERO,
            iterations: u32::MAX,
            checkpoints: Vec::new(),
            output_seed: Hash32::ZERO,
        };
        assert!(!verify_ungrindable_epoch_seed(
            &prev, &qc, &shares, &dos_proof
        ));
        assert!(!verify_ungrindable_epoch_seed_exact(
            &prev,
            &qc,
            &shares,
            &dos_proof,
            u32::MAX
        ));
        let just_over = VdfSeedProof {
            iterations: MAX_SEED_VDF_ITERATIONS + 1,
            ..dos_proof
        };
        assert!(!verify_ungrindable_epoch_seed(
            &prev, &qc, &shares, &just_over
        ));

        // 4,096-step devnet proof is rejected by Mainnet delay verifier, while 65,536-step passes!
        let dev_proof = prove_ungrindable_epoch_seed(
            &prev,
            EpochId(9),
            &qc,
            &shares,
            DEFAULT_SEED_VDF_ITERATIONS,
        );
        assert!(committed_seed_after_mainnet_delay(&prev, &qc, &shares, &dev_proof).is_none());
        assert!(
            committed_seed_after_delay_for_network(
                crate::NetworkProfile::Mainnet,
                &prev,
                &qc,
                &shares,
                &dev_proof,
            )
            .is_none()
        );
        assert!(
            committed_seed_after_delay_for_network(
                crate::NetworkProfile::LocalDevnet,
                &prev,
                &qc,
                &shares,
                &dev_proof,
            )
            .is_some()
        );

        let mainnet_proof = prove_ungrindable_epoch_seed(
            &prev,
            EpochId(9),
            &qc,
            &shares,
            MAINNET_SEED_VDF_ITERATIONS,
        );
        assert_eq!(
            committed_seed_after_mainnet_delay(&prev, &qc, &shares, &mainnet_proof),
            Some(mainnet_proof.output_seed)
        );
        assert_eq!(
            committed_seed_after_delay_for_network(
                crate::NetworkProfile::Mainnet,
                &prev,
                &qc,
                &shares,
                &mainnet_proof,
            ),
            Some(mainnet_proof.output_seed)
        );
    }
}
