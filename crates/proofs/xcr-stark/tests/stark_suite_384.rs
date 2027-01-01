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

//! End-to-end tests for proof suite `0x02` (Goldilocks + DEEP-ALI/FRI + SHA3-384 Merkle trees
//! and transcript, 48-byte digests) and [`ProofEnvelope`] dispatch alongside suite `0x01`.

use xcr_stark::field::P;
use xcr_stark::proof::MAX_PROOF_BYTES;
use xcr_stark::{
    Air, BoundaryConstraint, DigestMode, FieldElement, Fp, Fp3, MIN_VERIFIER_BLOWUP,
    MIN_VERIFIER_QUERIES, PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
    PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
    PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope, StarkError, StarkParams, StarkProof,
    StarkProof384, VerifyError, prove, prove_384, prove_envelope, verify, verify_384,
    verify_envelope,
};

const PARAMS: StarkParams = StarkParams::DEFAULT;

/// Fast parameters that still satisfy `MIN_VERIFIER_QUERIES` and `MIN_VERIFIER_BLOWUP` for
/// high-volume mutation/negative tests (while `DEFAULT` and `PQ_128` are exercised directly).
const FAST_FLOOR_PARAMS: StarkParams = StarkParams {
    blowup: 32,
    queries: MIN_VERIFIER_QUERIES,
    grinding_bits: 0,
    fri_arity: 8,
    remainder_degree: 16,
};

struct Fib {
    rows: usize,
    output: Fp,
    lax: bool,
}

impl xcr_stark::__sealed::Sealed for Fib {}

impl Air for Fib {
    fn id(&self) -> &'static str {
        "xcr-stark-test-fib-384"
    }
    fn width(&self) -> usize {
        2
    }
    fn trace_rows(&self) -> usize {
        self.rows
    }
    fn constraint_degree(&self) -> usize {
        1
    }
    fn num_constraints(&self) -> usize {
        2
    }
    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], _: &[E], out: &mut [E]) {
        if self.lax {
            out.fill(E::ZERO);
            return;
        }
        out[0] = next[0] - cur[1];
        out[1] = next[1] - cur[0] - cur[1];
    }
    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        vec![
            BoundaryConstraint {
                column: 0,
                row: 0,
                value: Fp::ONE,
            },
            BoundaryConstraint {
                column: 1,
                row: 0,
                value: Fp::ONE,
            },
            BoundaryConstraint {
                column: 1,
                row: self.rows - 1,
                value: self.output,
            },
        ]
    }
    fn public_inputs(&self) -> Vec<u8> {
        let mut v = (self.rows as u64).to_le_bytes().to_vec();
        v.extend_from_slice(&self.output.value().to_le_bytes());
        v
    }
}

fn fib_trace(rows: usize) -> Vec<Vec<Fp>> {
    let (mut a, mut b) = (vec![Fp::ONE], vec![Fp::ONE]);
    for i in 1..rows {
        let (pa, pb) = (a[i - 1], b[i - 1]);
        a.push(pb);
        b.push(pa + pb);
    }
    vec![a, b]
}

const ROUND: [u64; 8] = [3, 1, 4, 1, 5, 9, 2, 6];

struct Cube {
    rows: usize,
    input: Fp,
    output: Fp,
}

impl xcr_stark::__sealed::Sealed for Cube {}

impl Air for Cube {
    fn id(&self) -> &'static str {
        "xcr-stark-test-cube-384"
    }
    fn width(&self) -> usize {
        1
    }
    fn trace_rows(&self) -> usize {
        self.rows
    }
    fn constraint_degree(&self) -> usize {
        3
    }
    fn num_constraints(&self) -> usize {
        1
    }
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        vec![ROUND.iter().map(|&k| Fp::new(k)).collect()]
    }
    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        out[0] = next[0] - cur[0] * cur[0] * cur[0] - per[0];
    }
    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        vec![
            BoundaryConstraint {
                column: 0,
                row: 0,
                value: self.input,
            },
            BoundaryConstraint {
                column: 0,
                row: self.rows - 1,
                value: self.output,
            },
        ]
    }
    fn public_inputs(&self) -> Vec<u8> {
        [self.input.value(), self.output.value()]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect()
    }
}

fn cube_trace(rows: usize, input: Fp) -> Vec<Fp> {
    let mut x = vec![input];
    for r in 0..rows - 1 {
        let v = x[r];
        x.push(v * v * v + Fp::new(ROUND[r % 8]));
    }
    x
}

#[test]
fn digest_mode_suite_id_mapping() {
    assert_eq!(
        DigestMode::from_suite_id(PROOF_SUITE_GOLDILOCKS_SHA256_V1),
        Some(DigestMode::Sha256)
    );
    assert_eq!(
        DigestMode::from_suite_id(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1),
        Some(DigestMode::Sha3_384)
    );
    for unknown in [
        0x00,
        PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1,
        0xff,
    ] {
        assert_eq!(DigestMode::from_suite_id(unknown), None);
    }
}

#[test]
fn suite_384_round_trip_and_envelope_dispatch() {
    let trace = fib_trace(64);
    let air = Fib {
        rows: 64,
        output: trace[1][63],
        lax: false,
    };

    let proof384 = prove_384(&air, &trace, &PARAMS, [0x11; 32]).unwrap();
    assert_eq!(proof384.trace_root.len(), 48);
    assert_eq!(proof384.composition_root.len(), 48);
    assert!(!proof384.fri_roots.is_empty());
    assert_eq!(verify_384(&air, &proof384, &PARAMS), Ok(()));

    let bytes384 = proof384.to_bytes();
    let decoded384 = StarkProof384::from_bytes(&bytes384).unwrap();
    assert_eq!(decoded384, proof384);
    assert_eq!(verify_384(&air, &decoded384, &PARAMS), Ok(()));

    // Envelope round-trip for suite 0x02 matches `prove_envelope`.
    let env384 = prove_envelope(&air, &trace, &PARAMS, [0x11; 32], DigestMode::Sha3_384).unwrap();
    assert_eq!(env384.suite_id, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
    assert_eq!(env384.payload, bytes384);
    let wire384 = env384.encode();
    let env384_back = ProofEnvelope::decode(&wire384).unwrap();
    assert_eq!(env384_back, env384);
    assert_eq!(verify_envelope(&air, &env384_back, &PARAMS), Ok(()));

    // Envelope round-trip for suite 0x01 matches `prove` bit-for-bit.
    let proof256 = prove(&air, &trace, &PARAMS, [0x11; 32]).unwrap();
    assert_eq!(verify(&air, &proof256, &PARAMS), Ok(()));
    let env256 = prove_envelope(&air, &trace, &PARAMS, [0x11; 32], DigestMode::Sha256).unwrap();
    assert_eq!(env256.suite_id, PROOF_SUITE_GOLDILOCKS_SHA256_V1);
    assert_eq!(env256.payload, proof256.to_bytes());
    assert_eq!(verify_envelope(&air, &env256, &PARAMS), Ok(()));

    // Suite-tag confusion: 0x01 bytes labelled 0x02 and vice versa are rejected.
    let confused_01_as_02 = ProofEnvelope::new(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, env256.payload);
    assert!(verify_envelope(&air, &confused_01_as_02, &PARAMS).is_err());

    let confused_02_as_01 =
        ProofEnvelope::new(PROOF_SUITE_GOLDILOCKS_SHA256_V1, env384.payload.clone());
    assert!(verify_envelope(&air, &confused_02_as_01, &PARAMS).is_err());

    // Cross-suite decoding also fails cleanly.
    assert!(StarkProof::from_bytes(&bytes384).is_none());
    assert!(StarkProof384::from_bytes(&proof256.to_bytes()).is_none());

    // Non-Goldilocks / non-single-proof / unknown suite IDs return BadStatement.
    for bad_suite in [
        0x00,
        PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1,
        0x7f,
        0xff,
    ] {
        let bad_env = ProofEnvelope::new(bad_suite, env384.payload.clone());
        assert_eq!(
            verify_envelope(&air, &bad_env, &PARAMS),
            Err(VerifyError::BadStatement)
        );
    }

    // Fresh prover randomness yields distinct 48-byte commitments and OOD values; both verify.
    let other = prove_384(&air, &trace, &FAST_FLOOR_PARAMS, [0x22; 32]).unwrap();
    let first = prove_384(&air, &trace, &FAST_FLOOR_PARAMS, [0x11; 32]).unwrap();
    assert_ne!(other.trace_root, first.trace_root);
    assert_ne!(other.composition_root, first.composition_root);
    assert_ne!(other.ood_trace, first.ood_trace);
    assert_eq!(verify_384(&air, &other, &FAST_FLOOR_PARAMS), Ok(()));
}

#[test]
fn suite_384_tamper_rejection_on_every_field_and_node() {
    let trace = fib_trace(40);
    let air = Fib {
        rows: 40,
        output: trace[1][39],
        lax: false,
    };
    let proof = prove_384(&air, &trace, &PARAMS, [0x33; 32]).unwrap();
    assert_eq!(verify_384(&air, &proof, &PARAMS), Ok(()));

    // 1. 48-byte trace_root (first and last byte).
    for idx in [0usize, 31, 32, 47] {
        let mut bad = proof.clone();
        bad.trace_root[idx] ^= 0x01;
        assert!(
            verify_384(&air, &bad, &PARAMS).is_err(),
            "trace_root[{idx}]"
        );
    }

    // 2. 48-byte composition_root (first and last byte).
    for idx in [0usize, 31, 32, 47] {
        let mut bad = proof.clone();
        bad.composition_root[idx] ^= 0x01;
        assert!(
            verify_384(&air, &bad, &PARAMS).is_err(),
            "composition_root[{idx}]"
        );
    }

    // 3. OOD values: because `PARAMS.grinding_bits == 20`, mutating OOD values invalidates the
    //    transcript prior to grinding PoW and is rejected immediately at the pre-INTT PoW gate
    //    (`03 H-02`). Under `grinding_bits == 0` (see `suite_0x02_pq128_air_constraints`), OOD
    //    mismatch is reported directly.
    {
        let mut bad = proof.clone();
        bad.ood_trace[0] += Fp3::ONE;
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::ProofOfWork)
        );
    }
    {
        let mut bad = proof.clone();
        bad.ood_trace_next[0] += Fp3::ONE;
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::ProofOfWork)
        );
    }
    {
        let mut bad = proof.clone();
        bad.ood_composition[0] += Fp3::ONE;
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::ProofOfWork)
        );
    }

    // 4. Every 48-byte FRI layer root.
    assert!(!proof.fri_roots.is_empty());
    for (k, _) in proof.fri_roots.iter().enumerate() {
        for idx in [0usize, 47] {
            let mut bad = proof.clone();
            bad.fri_roots[k][idx] ^= 0x80;
            assert!(
                verify_384(&air, &bad, &PARAMS).is_err(),
                "fri_roots[{k}][{idx}]"
            );
        }
    }

    // 5. FRI remainder.
    {
        let mut bad = proof.clone();
        bad.fri_remainder[0] += Fp3::ONE;
        assert!(verify_384(&air, &bad, &PARAMS).is_err());
    }

    // 6. PoW nonce (grinding_bits = 20 in DEFAULT, so flipping bit 0 rejects PoW).
    {
        let mut bad = proof.clone();
        bad.pow_nonce ^= 1;
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::ProofOfWork)
        );
    }

    // 7. Trace opening node and value + oversized opening.
    assert!(!proof.trace.proof.is_empty());
    for idx in [0usize, 32, 47] {
        let mut bad = proof.clone();
        bad.trace.proof[0][idx] ^= 0x01;
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::BadOpening),
            "trace.proof[0][{idx}]"
        );
    }
    {
        let mut bad = proof.clone();
        bad.trace.values[0] += Fp::ONE;
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::BadOpening)
        );
    }
    {
        let mut bad = proof.clone();
        bad.trace.values.push(Fp::ZERO);
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::BadOpening)
        );
    }

    // 8. Composition opening node and value + oversized opening.
    assert!(!proof.composition.proof.is_empty());
    for idx in [0usize, 32, 47] {
        let mut bad = proof.clone();
        bad.composition.proof[0][idx] ^= 0x01;
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::BadOpening),
            "composition.proof[0][{idx}]"
        );
    }
    {
        let mut bad = proof.clone();
        bad.composition.values[0] += Fp3::ONE;
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::BadOpening)
        );
    }
    {
        let mut bad = proof.clone();
        bad.composition.values.push(Fp3::ZERO);
        assert_eq!(
            verify_384(&air, &bad, &PARAMS),
            Err(VerifyError::BadOpening)
        );
    }

    // 9. FRI layer opening nodes, values, oversized, and missing layer.
    for k in 0..proof.fri.len() {
        if !proof.fri[k].proof.is_empty() {
            for idx in [0usize, 47] {
                let mut bad = proof.clone();
                bad.fri[k].proof[0][idx] ^= 0x01;
                assert_eq!(
                    verify_384(&air, &bad, &PARAMS),
                    Err(VerifyError::BadOpening),
                    "fri[{k}].proof[0][{idx}]"
                );
            }
        }
        let mut bad_val = proof.clone();
        bad_val.fri[k].values[0] += Fp3::ONE;
        assert_eq!(
            verify_384(&air, &bad_val, &PARAMS),
            Err(VerifyError::BadOpening)
        );
        let mut bad_len = proof.clone();
        bad_len.fri[k].values.push(Fp3::ZERO);
        assert_eq!(
            verify_384(&air, &bad_len, &PARAMS),
            Err(VerifyError::BadOpening)
        );
    }
    {
        let mut short_fri = proof.clone();
        short_fri.fri.pop();
        assert_eq!(
            verify_384(&air, &short_fri, &PARAMS),
            Err(VerifyError::BadOpening)
        );
    }

    // 10. Strided byte-level tamper sweep over serialized proof bytes.
    let bytes = proof.to_bytes();
    let mut checked = 0;
    for pos in (0..bytes.len())
        .step_by(113)
        .chain([0, 47, 48, 95, 96, bytes.len() - 1])
    {
        let mut bad = bytes.clone();
        bad[pos] ^= 0x01;
        if let Some(p) = StarkProof384::from_bytes(&bad) {
            assert!(
                verify_384(&air, &p, &PARAMS).is_err(),
                "byte {pos} not bound"
            );
            checked += 1;
        }
    }
    assert!(checked > 100, "only {checked} tampered proofs decoded");

    // 11. Truncation, trailing byte, non-canonical field element, and MAX_PROOF_BYTES bound.
    assert!(StarkProof384::from_bytes(&bytes[..bytes.len() - 1]).is_none());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(StarkProof384::from_bytes(&trailing).is_none());

    // Overwrite the first Fp limb of `ood_trace[0]` (starts after 2 * 48-byte roots + 4-byte len)
    // with `P` (non-canonical).
    let mut non_canon = bytes;
    non_canon[100..108].copy_from_slice(&P.to_le_bytes());
    assert!(StarkProof384::from_bytes(&non_canon).is_none());

    let oversized = vec![0u8; MAX_PROOF_BYTES + 1];
    assert!(StarkProof384::from_bytes(&oversized).is_none());
}

#[test]
fn suite_384_security_floors_and_pq_128() {
    let trace = fib_trace(16);
    let air = Fib {
        rows: 16,
        output: trace[1][15],
        lax: false,
    };

    // Below MIN_VERIFIER_QUERIES.
    let low_queries = StarkParams {
        queries: MIN_VERIFIER_QUERIES - 1,
        ..FAST_FLOOR_PARAMS
    };
    let proof_lq = prove_384(&air, &trace, &low_queries, [0x44; 32]).unwrap();
    assert_eq!(
        verify_384(&air, &proof_lq, &low_queries),
        Err(VerifyError::BadStatement)
    );
    assert_eq!(
        verify_envelope(
            &air,
            &ProofEnvelope::from_stark_proof_384(&proof_lq),
            &low_queries
        ),
        Err(VerifyError::BadStatement)
    );

    // Below MIN_VERIFIER_BLOWUP.
    let low_blowup = StarkParams {
        blowup: MIN_VERIFIER_BLOWUP / 2,
        ..FAST_FLOOR_PARAMS
    };
    let proof_lb = prove_384(&air, &trace, &low_blowup, [0x45; 32]).unwrap();
    assert_eq!(
        verify_384(&air, &proof_lb, &low_blowup),
        Err(VerifyError::BadStatement)
    );
    assert_eq!(
        verify_envelope(
            &air,
            &ProofEnvelope::from_stark_proof_384(&proof_lb),
            &low_blowup
        ),
        Err(VerifyError::BadStatement)
    );

    // Full StarkParams::PQ_128 round-trip under suite 0x02.
    let pq = StarkParams::PQ_128;
    #[cfg(feature = "release-suite")]
    {
        let report = pq
            .proven_security_with_mode(&air, DigestMode::Sha3_384)
            .unwrap();
        assert!(report.quantum_proven_bits > 100.0, "{report:?}");
    }
    let proof_pq = prove_384(&air, &trace, &pq, [0x55; 32]).unwrap();
    assert_eq!(verify_384(&air, &proof_pq, &pq), Ok(()));
    let env_pq = ProofEnvelope::from_stark_proof_384(&proof_pq);
    assert_eq!(verify_envelope(&air, &env_pq, &pq), Ok(()));
}

#[cfg(feature = "release-suite")]
#[test]
fn suite_384_unchecked_params_accepts_toy_proof_in_release_suite() {
    let trace = fib_trace(8);
    let air = Fib {
        rows: 8,
        output: trace[1][7],
        lax: false,
    };
    let toy = StarkParams {
        blowup: 4,
        queries: 2,
        grinding_bits: 0,
        fri_arity: 4,
        remainder_degree: 4,
    };
    let proof = prove_384(&air, &trace, &toy, [0x66; 32]).unwrap();
    assert_eq!(
        xcr_stark::verify_384_unchecked_params(&air, &proof, &toy),
        Ok(())
    );
    let env = ProofEnvelope::from_stark_proof_384(&proof);
    assert_eq!(
        xcr_stark::verify_envelope_unchecked_params(&air, &env, &toy),
        Ok(())
    );
}

#[test]
fn suite_384_periodic_air_cheater_and_statement_binding() {
    let input = Fp::new(12345);
    let x = cube_trace(128, input);
    let air = Cube {
        rows: 128,
        input,
        output: x[127],
    };
    let proof = prove_384(
        &air,
        std::slice::from_ref(&x),
        &FAST_FLOOR_PARAMS,
        [0x77; 32],
    )
    .unwrap();
    assert_eq!(verify_384(&air, &proof, &FAST_FLOOR_PARAMS), Ok(()));

    let wrong = Cube {
        rows: 128,
        input,
        output: x[127] + Fp::ONE,
    };
    assert!(verify_384(&wrong, &proof, &FAST_FLOOR_PARAMS).is_err());

    // Invalid trace is refused by prove_384.
    let mut bad_x = x;
    bad_x[10] += Fp::ONE;
    assert_eq!(
        prove_384(&air, &[bad_x], &FAST_FLOOR_PARAMS, [0x77; 32]).unwrap_err(),
        StarkError::ConstraintsNotSatisfied
    );

    // Cheater proving a lax AIR fails OodMismatch against the real AIR.
    let mut fib = fib_trace(32);
    fib[1][31] = Fp::new(7);
    let lax = Fib {
        rows: 32,
        output: Fp::new(7),
        lax: true,
    };
    let real = Fib {
        rows: 32,
        output: Fp::new(7),
        lax: false,
    };
    let cheat = prove_384(&lax, &fib, &FAST_FLOOR_PARAMS, [0x88; 32]).unwrap();
    assert_eq!(
        verify_384(&real, &cheat, &FAST_FLOOR_PARAMS),
        Err(VerifyError::OodMismatch)
    );

    // Regression test (03 H-03): `verify_envelope_with_expected_suite` blocks silent PQ
    // downgrade from suite `0x02` (SHA3-384) to `0x01` (SHA-256) or `0x05` (RPO-256).
    let fib_valid = fib_trace(32);
    let fib_air = Fib {
        rows: 32,
        output: fib_valid[1][31],
        lax: false,
    };
    let env_01 = prove_envelope(
        &fib_air,
        &fib_valid,
        &FAST_FLOOR_PARAMS,
        [0x91; 32],
        xcr_stark::DigestMode::Sha256,
    )
    .unwrap();
    let env_02 = prove_envelope(
        &fib_air,
        &fib_valid,
        &FAST_FLOOR_PARAMS,
        [0x92; 32],
        xcr_stark::DigestMode::Sha3_384,
    )
    .unwrap();
    let env_05 = prove_envelope(
        &fib_air,
        &fib_valid,
        &FAST_FLOOR_PARAMS,
        [0x93; 32],
        xcr_stark::DigestMode::Rpo256,
    )
    .unwrap();
    assert_eq!(
        xcr_stark::verify_envelope_with_expected_suite(
            &fib_air,
            &env_02,
            &FAST_FLOOR_PARAMS,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        ),
        Ok(())
    );
    assert_eq!(
        xcr_stark::verify_envelope_with_expected_suite(
            &fib_air,
            &env_01,
            &FAST_FLOOR_PARAMS,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        ),
        Err(VerifyError::BadStatement)
    );
    assert_eq!(
        xcr_stark::verify_envelope_with_expected_suite(
            &fib_air,
            &env_05,
            &FAST_FLOOR_PARAMS,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        ),
        Err(VerifyError::BadStatement)
    );
}
