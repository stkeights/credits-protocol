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

//! End-to-end tests for suite `0x05` (RPO-256 STARK proving) and suite `0x04` (recursive STARK
//! aggregation of multiple `RpoStatementAir` proofs).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Instant;

use xcr_stark::field::P;
use xcr_stark::proof::MAX_PROOF_BYTES;
#[cfg(feature = "release-suite")]
use xcr_stark::recursive::{AGGREGATED_PROOF_VERSION, compute_public_inputs_digest};
use xcr_stark::rpo::{self, Digest};
#[cfg(feature = "release-suite")]
use xcr_stark::{
    AggregatedProof, Air, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, RecursiveVerifierAir, StarkError,
    aggregate_rpo_proofs, prove, verify_aggregated_envelope, verify_aggregated_proof,
};
use xcr_stark::{
    DOMAIN_RPO_STARK_STMT, DigestMode, FieldElement, Fp, Fp3,
    PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1, PROOF_SUITE_GOLDILOCKS_RPO256_V1,
    PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope, RpoStatement, RpoStatementAir, StarkParams,
    StarkProofRpo, VerifyError, prove_envelope, prove_rpo, rpo_statement_trace, verify_envelope,
    verify_rpo,
};

fn sample_digest(seed: u64) -> Digest {
    [
        Fp::new(seed + 1),
        Fp::new(seed * 3 + 7),
        Fp::new(seed * 11 + 13),
        Fp::new(seed * 29 + 31),
    ]
}

fn make_statement(seed: u64, steps: usize) -> (Vec<Vec<Fp>>, RpoStatement) {
    let start = sample_digest(seed);
    let inputs: Vec<Digest> = (0..steps)
        .map(|i| sample_digest(seed * 100 + (i as u64) + 1))
        .collect();
    let (trace, stmt) = rpo_statement_trace(start, &inputs);
    // Cross-check against direct `rpo::merge_in_domain`.
    let mut acc = start;
    for inp in &inputs {
        acc = rpo::merge_in_domain(&acc, inp, Fp::new(DOMAIN_RPO_STARK_STMT));
    }
    assert_eq!(stmt.end_digest, acc);
    assert_eq!(stmt.steps as usize, steps);
    (trace, stmt)
}

/// Checks every single row's transition and boundary constraints directly over `Fp`.
#[cfg(feature = "release-suite")]
fn assert_air_satisfied<A: Air>(air: &A, trace: &[Vec<Fp>]) {
    let rows = air.trace_rows();
    let w = air.width();
    let periodic = air.periodic_columns();
    let mut cur = vec![Fp::ZERO; w];
    let mut next = vec![Fp::ZERO; w];
    let mut per = vec![Fp::ZERO; periodic.len()];
    let mut out = vec![Fp::ZERO; air.num_constraints()];
    for r in 0..rows - 1 {
        for c in 0..w {
            cur[c] = trace[c][r];
            next[c] = trace[c][r + 1];
        }
        for (p, col) in per.iter_mut().zip(&periodic) {
            *p = col[r % col.len()];
        }
        air.evaluate(&cur, &next, &per, &mut out);
        if let Some((ci, &val)) = out.iter().enumerate().find(|(_, v)| **v != Fp::ZERO) {
            panic!(
                "AIR transition constraint {ci} failed at row {r} (val={val:?}, mod8={})",
                r % 8
            );
        }
    }
    for b in air.boundaries() {
        assert_eq!(
            trace[b.column][b.row], b.value,
            "AIR boundary failed at row {} col {}",
            b.row, b.column
        );
    }
}

#[test]
fn suite_05_rpo256_round_trip_soundness_and_tamper() {
    assert_eq!(PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1, 0x04);
    assert_eq!(PROOF_SUITE_GOLDILOCKS_RPO256_V1, 0x05);
    assert_eq!(DigestMode::Rpo256.suite_id(), 0x05);
    assert_eq!(DigestMode::from_suite_id(0x05), Some(DigestMode::Rpo256));
    assert_eq!(DigestMode::Rpo256.digest_bytes(), 32);

    let (trace, stmt) = make_statement(42, 4);
    let air = RpoStatementAir { statement: stmt };
    let params = StarkParams::RECURSION_INNER;
    #[cfg(feature = "release-suite")]
    {
        let report = params
            .proven_security_with_mode(&air, DigestMode::Rpo256)
            .unwrap();
        assert!(report.proven_bits > 85.0, "{report:?}");
        assert!((report.quantum_proven_bits - (256.0 / 3.0)).abs() < 1e-6);
    }

    let t0 = Instant::now();
    let proof = prove_rpo(&air, &trace, &params, [0x11; 32]).unwrap();
    assert_eq!(verify_rpo(&air, &proof, &params), Ok(()));
    eprintln!(
        "suite 0x05 RECURSION_INNER prove+verify: {:?}",
        t0.elapsed()
    );

    // Canonical serialization round-trip.
    let bytes = proof.to_bytes();
    let decoded = StarkProofRpo::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, proof);
    assert_eq!(verify_rpo(&air, &decoded, &params), Ok(()));

    // Reject truncation, trailing bytes, oversized, and non-canonical root limb.
    assert!(StarkProofRpo::from_bytes(&bytes[..bytes.len() - 1]).is_none());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(StarkProofRpo::from_bytes(&trailing).is_none());
    assert!(StarkProofRpo::from_bytes(&vec![0u8; MAX_PROOF_BYTES + 1]).is_none());
    let mut non_canon = bytes.clone();
    non_canon[0..8].copy_from_slice(&P.to_le_bytes());
    assert!(StarkProofRpo::from_bytes(&non_canon).is_none());

    // Non-canonical root in Rust struct is rejected cleanly without panicking.
    let mut bad_root_struct = proof.clone();
    bad_root_struct.trace_root[0..8].copy_from_slice(&P.to_le_bytes());
    assert_eq!(
        verify_rpo(&air, &bad_root_struct, &params),
        Err(VerifyError::Malformed)
    );

    // ProofEnvelope dispatch.
    let env = prove_envelope(&air, &trace, &params, [0x11; 32], DigestMode::Rpo256).unwrap();
    assert_eq!(env.suite_id, PROOF_SUITE_GOLDILOCKS_RPO256_V1);
    assert_eq!(env.payload, bytes);
    let wire = env.encode();
    let env_back = ProofEnvelope::decode(&wire).unwrap();
    assert_eq!(verify_envelope(&air, &env_back, &params), Ok(()));

    // Cross-suite confusion rejected.
    let wrong_tag = ProofEnvelope::new(PROOF_SUITE_GOLDILOCKS_SHA256_V1, env.payload);
    assert!(verify_envelope(&air, &wrong_tag, &params).is_err());

    // Tamper checks.
    {
        let mut bad = proof.clone();
        bad.ood_trace[0] += Fp3::ONE;
        assert_eq!(
            verify_rpo(&air, &bad, &params),
            Err(VerifyError::OodMismatch)
        );
    }
    {
        let mut bad = proof.clone();
        bad.trace.values[0] += Fp::ONE;
        assert_eq!(
            verify_rpo(&air, &bad, &params),
            Err(VerifyError::BadOpening)
        );
    }
    {
        let mut bad = proof.clone();
        bad.composition.values[0] += Fp3::ONE;
        assert_eq!(
            verify_rpo(&air, &bad, &params),
            Err(VerifyError::BadOpening)
        );
    }
    if !proof.fri.is_empty() {
        let mut bad = proof.clone();
        bad.fri[0].values[0] += Fp3::ONE;
        assert_eq!(
            verify_rpo(&air, &bad, &params),
            Err(VerifyError::BadOpening)
        );
    }
    {
        let mut bad = proof.clone();
        bad.fri_remainder[0] += Fp3::ONE;
        assert!(verify_rpo(&air, &bad, &params).is_err());
    }
    {
        let mut bad_stmt = stmt;
        bad_stmt.end_digest[0] += Fp::ONE;
        let bad_air = RpoStatementAir {
            statement: bad_stmt,
        };
        assert!(verify_rpo(&bad_air, &proof, &params).is_err());
    }

    // Security floor rejected.
    let toy = StarkParams {
        blowup: 16,
        queries: 2,
        grinding_bits: 0,
        fri_arity: 2,
        remainder_degree: 16,
    };
    let toy_proof = prove_rpo(&air, &trace, &toy, [0x22; 32]).unwrap();
    assert_eq!(
        verify_rpo(&air, &toy_proof, &toy),
        Err(VerifyError::BadStatement)
    );
}

#[cfg(feature = "release-suite")]
#[test]
fn suite_04_recursive_aggregation_end_to_end_and_negative_soundness() {
    // Note: `RpoStatementAir` and `RecursiveVerifierAir` have constraint degree 8, so minimum
    // valid power-of-two blowup is 16 (`constraint_degree < blowup`).
    let test_inner_params = StarkParams {
        blowup: 16,
        queries: 2,
        grinding_bits: 0,
        fri_arity: 2,
        remainder_degree: 16,
    };
    let test_outer_params = StarkParams {
        blowup: 16,
        queries: 2,
        grinding_bits: 0,
        fri_arity: 8,
        remainder_degree: 16,
    };

    let (t1, s1) = make_statement(10, 4);
    let (t2, s2) = make_statement(20, 4);
    let p1 = prove_rpo(
        &RpoStatementAir { statement: s1 },
        &t1,
        &test_inner_params,
        [0x31; 32],
    )
    .unwrap();
    let p2 = prove_rpo(
        &RpoStatementAir { statement: s2 },
        &t2,
        &test_inner_params,
        [0x32; 32],
    )
    .unwrap();
    assert_eq!(
        xcr_stark::verify_rpo_unchecked_params(
            &RpoStatementAir { statement: s1 },
            &p1,
            &test_inner_params
        ),
        Ok(())
    );
    assert_eq!(
        xcr_stark::verify_rpo_unchecked_params(
            &RpoStatementAir { statement: s2 },
            &p2,
            &test_inner_params
        ),
        Ok(())
    );

    // 1. Direct row-by-row AIR satisfaction check on the 2-proof recursive trace.
    let stmts = vec![s1, s2];
    let inner_proofs = vec![p1.clone(), p2.clone()];
    let rec_air = RecursiveVerifierAir::new(stmts.clone(), test_inner_params).unwrap();
    let rec_trace = rec_air.build_trace(&inner_proofs).unwrap();
    eprintln!(
        "RecursiveVerifierAir (M=2, steps=4, q=2): width={}, rows={}, raw_len={}, period={}, constraints={}, degree={}, periodic={}",
        rec_air.width(),
        rec_air.trace_rows(),
        rec_air.raw_len(),
        rec_air.period_len(),
        rec_air.num_constraints(),
        rec_air.constraint_degree(),
        rec_air.periodic_columns().len()
    );
    assert_eq!(rec_air.constraint_degree(), 8);
    assert_air_satisfied(&rec_air, &rec_trace);

    // 2. End-to-end 2-proof aggregation + verification + serialization round-trip.
    let t_agg = Instant::now();
    let agg = aggregate_rpo_proofs(
        &stmts,
        &inner_proofs,
        &test_inner_params,
        &test_outer_params,
        [0x44; 32],
    )
    .unwrap();
    let agg_dur = t_agg.elapsed();
    let t_ver = Instant::now();
    assert_eq!(
        xcr_stark::verify_aggregated_proof_unchecked_params(
            &agg,
            &test_inner_params,
            &test_outer_params
        ),
        Ok(())
    );
    eprintln!(
        "2-proof aggregate: prove={agg_dur:?}, verify={:?}, agg_bytes={}",
        t_ver.elapsed(),
        agg.to_bytes().len()
    );

    let wire = agg.to_bytes();
    let agg_back = AggregatedProof::from_bytes(&wire).unwrap();
    assert_eq!(agg_back, agg);
    assert_eq!(
        xcr_stark::verify_aggregated_proof_unchecked_params(
            &agg_back,
            &test_inner_params,
            &test_outer_params
        ),
        Ok(())
    );

    // Envelope round-trip (suite 0x04).
    let env = agg.to_envelope();
    assert_eq!(env.suite_id, PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1);
    assert_eq!(ProofEnvelope::decode(&env.encode()), Some(env.clone()));
    // Rejects under full security floor.
    assert_eq!(
        verify_aggregated_envelope(&env, &test_inner_params, &test_outer_params),
        Err(VerifyError::BadStatement)
    );

    // 3. Negative soundness: tamper with `start_digest` / `end_digest` (even after recomputing
    //    `public_inputs_digest` so only the outer STARK proof can catch it!).
    for (idx, flip_end) in [(0, false), (0, true), (1, false), (1, true)] {
        let mut bad = agg.clone();
        if flip_end {
            bad.statements[idx].end_digest[0] += Fp::ONE;
        } else {
            bad.statements[idx].start_digest[0] += Fp::ONE;
        }
        assert_eq!(
            xcr_stark::verify_aggregated_proof_unchecked_params(
                &bad,
                &test_inner_params,
                &test_outer_params
            ),
            Err(VerifyError::BadStatement)
        );
        bad.public_inputs_digest = compute_public_inputs_digest(
            AGGREGATED_PROOF_VERSION,
            bad.inner_steps,
            bad.outer_suite,
            &bad.statements,
            &test_inner_params,
        );
        assert!(
            xcr_stark::verify_aggregated_proof_unchecked_params(
                &bad,
                &test_inner_params,
                &test_outer_params
            )
            .is_err(),
            "statement {idx} flip_end={flip_end} was not caught by outer STARK"
        );
    }

    // 4. Negative soundness: tamper with outer proof byte, inner_count, wrong inner proof.
    {
        let mut bad = agg.clone();
        let mid = bad.outer_proof_bytes.len() / 2;
        bad.outer_proof_bytes[mid] ^= 0x01;
        assert!(
            xcr_stark::verify_aggregated_proof_unchecked_params(
                &bad,
                &test_inner_params,
                &test_outer_params
            )
            .is_err()
        );
    }
    {
        let mut bad = agg.clone();
        bad.inner_count = 3;
        assert_eq!(
            xcr_stark::verify_aggregated_proof_unchecked_params(
                &bad,
                &test_inner_params,
                &test_outer_params
            ),
            Err(VerifyError::Malformed)
        );
    }
    {
        let mut forged = p1.clone();
        forged.trace.values[0] += Fp::ONE;
        assert_eq!(
            aggregate_rpo_proofs(
                &stmts,
                &[forged, p2.clone()],
                &test_inner_params,
                &test_outer_params,
                [0x55; 32]
            ),
            Err(StarkError::ConstraintsNotSatisfied)
        );
    }

    // 5. Negative soundness: tamper directly with the raw `RecursiveVerifierAir` trace
    //    (Merkle leaf/sibling, OOD/FRI witness, bit flag, and latched `z` challenge) and verify
    //    `prove` rejects with `ConstraintsNotSatisfied`!
    let (col_wit, col_buf, col_bit, col_z) = RecursiveVerifierAir::trace_debug_columns();
    // Use a single-proof trace so the 4 negative `prove` calls finish quickly.
    let single_air = RecursiveVerifierAir::new(vec![s1], test_inner_params).unwrap();
    let single_trace = single_air.build_trace(&[p1]).unwrap();
    assert_air_satisfied(&single_air, &single_trace);

    // Find a non-zero row in each column near different phases of the trace.
    let find_nz = |col: usize, start: usize| -> usize {
        (start..single_air.trace_rows())
            .find(|&r| single_trace[col][r] != Fp::ZERO)
            .expect("expected non-zero cell in trace column")
    };
    let wit_row = find_nz(col_wit, 100);
    let buf_row = find_nz(col_buf, single_air.raw_len() / 2);
    let bit_row = find_nz(col_bit, 100);
    let z_row = find_nz(col_z, 100);

    for (label, col, row) in [
        ("wit (OOD/leaf)", col_wit, wit_row),
        ("buf (Merkle sibling/leaf)", col_buf, buf_row),
        ("bit (query/Merkle bit)", col_bit, bit_row),
        ("z (OOD challenge)", col_z, z_row),
    ] {
        let mut bad_trace = single_trace.clone();
        bad_trace[col][row] += Fp::ONE;
        assert_eq!(
            prove(&single_air, &bad_trace, &test_outer_params, [0x66; 32]).unwrap_err(),
            StarkError::ConstraintsNotSatisfied,
            "tampering {label} at col={col} row={row} was not rejected"
        );
    }

    // 6. Security floor enforcement and suite-pinning on `verify_aggregated_proof*`.
    assert_eq!(
        verify_aggregated_proof(&agg, &test_inner_params, &StarkParams::DEFAULT),
        Err(VerifyError::BadStatement)
    );
    assert_eq!(
        verify_aggregated_proof(&agg, &StarkParams::RECURSION_INNER, &test_outer_params),
        Err(VerifyError::BadStatement)
    );
    // Regression test (03 H-03): suite-pinned verifier rejects 0x01 when 0x02 is expected, and
    // `compute_public_inputs_digest` binds `outer_suite` directly.
    assert_eq!(
        xcr_stark::verify_aggregated_proof_with_suite_unchecked_params(
            &agg,
            &test_inner_params,
            &test_outer_params,
            PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        ),
        Ok(())
    );
    assert_eq!(
        xcr_stark::verify_aggregated_proof_with_suite_unchecked_params(
            &agg,
            &test_inner_params,
            &test_outer_params,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        ),
        Err(VerifyError::BadStatement)
    );
    assert_ne!(
        compute_public_inputs_digest(
            AGGREGATED_PROOF_VERSION,
            agg.inner_steps,
            PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            &agg.statements,
            &test_inner_params,
        ),
        compute_public_inputs_digest(
            AGGREGATED_PROOF_VERSION,
            agg.inner_steps,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &agg.statements,
            &test_inner_params,
        ),
    );

    // 7. Serialization bounds.
    assert!(AggregatedProof::from_bytes(&wire[..wire.len() - 1]).is_none());
    let mut extra = wire;
    extra.push(0);
    assert!(AggregatedProof::from_bytes(&extra).is_none());
    assert!(AggregatedProof::from_bytes(&vec![0u8; MAX_PROOF_BYTES + 1]).is_none());
}
