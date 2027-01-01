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

//! Fixed-input accept and refuse checks for every pure STARK engine decision.
//! A full STARK prove is not run: those paths are named `full_prove_not_in_suite`.

use xcr_primitives::Hash32;

use crate::field::{FieldElement, Fp, Fp3, P, batch_inverse};
use crate::fri::{coset_values, fold_coset, fold_layer};
use crate::merkle::{
    MerkleTree, MerkleTree384, hash_leaf, hash_leaf_384, verify_batch, verify_batch_384,
    verify_path, verify_path_384,
};
use crate::par::{first_match, threads};
use crate::poly::{coset_evaluate, coset_interpolate, domain_root, eval, intt, ntt};
use crate::proof::{Opening, Opening384, StarkProof, StarkProof384};
use crate::rpo_air::RpoChainAir;
use crate::transcript::{Transcript, Transcript384};
use crate::{
    Layout, PROOF_SUITE_BACKUP_M31_SHAKE256_V1, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
    PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope, StarkError, StarkParams, VerifyError, verify,
    verify_384, verify_envelope,
};

fn yes(cond: bool, what: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(what.to_owned()) }
}

fn empty_proof() -> StarkProof {
    StarkProof {
        trace_root: Hash32::ZERO,
        composition_root: Hash32::ZERO,
        ood_trace: Vec::new(),
        ood_trace_next: Vec::new(),
        ood_composition: Vec::new(),
        fri_roots: Vec::new(),
        fri_remainder: Vec::new(),
        pow_nonce: 0,
        trace: Opening::default(),
        composition: Opening::default(),
        fri: Vec::new(),
    }
}

fn empty_proof_384() -> StarkProof384 {
    StarkProof384 {
        trace_root: [0u8; 48],
        composition_root: [0u8; 48],
        ood_trace: Vec::new(),
        ood_trace_next: Vec::new(),
        ood_composition: Vec::new(),
        fri_roots: Vec::new(),
        fri_remainder: Vec::new(),
        pow_nonce: 0,
        trace: Opening384::default(),
        composition: Opening384::default(),
        fri: Vec::new(),
    }
}

fn tiny_params() -> StarkParams {
    StarkParams {
        blowup: 16,
        queries: 1,
        grinding_bits: 0,
        fri_arity: 2,
        remainder_degree: 2,
    }
}

fn chain_air(steps: usize) -> RpoChainAir {
    RpoChainAir {
        steps,
        digest: [Fp::ONE; 4],
    }
}

/// The STARK engine pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let mut lines = vec![
        "component xcr-stark full_prove_not_in_suite field merkle fri poly transcript verifier"
            .to_owned(),
    ];
    lines.push(field()?);
    lines.push(merkle()?);
    lines.push(fri_and_poly()?);
    lines.push(transcript_and_soundness()?);
    Ok(lines)
}

fn field() -> Result<String, String> {
    yes(
        Fp::new(P) == Fp::ZERO && Fp::new(P - 1).value() == P - 1,
        "stark.field the modulus did not reduce, or the last element did",
    )?;
    yes(
        Fp::from_canonical(P).is_none()
            && Fp::from_canonical(0) == Some(Fp::ZERO)
            && Fp::from_canonical(P - 1) == Some(Fp::new(P - 1)),
        "stark.field canonical decoding accepted p or refused a field element",
    )?;
    yes(
        Fp::new(P - 1) + Fp::ONE == Fp::ZERO && Fp::ZERO - Fp::ONE == Fp::new(P - 1),
        "stark.field addition or subtraction missed the field boundary",
    )?;
    yes(
        Fp::ZERO.inverse() == Fp::ZERO && Fp::ONE.inverse() == Fp::ONE,
        "stark.field zero did not invert to zero, or one did not invert to one",
    )?;
    yes(
        Fp::new(2) * Fp::new(2).inverse() == Fp::ONE,
        "stark.field two times its inverse was not one",
    )?;
    yes(
        Fp::read_bytes(&[]).is_none() && Fp::read_bytes(&P.to_le_bytes()).is_none(),
        "stark.field a short or non-canonical encoding was read",
    )?;
    yes(
        Fp::read_bytes(&1u64.to_le_bytes()) == Some(Fp::ONE),
        "stark.field the encoding of one was refused",
    )?;
    yes(
        Fp3::new(Fp::ONE, Fp::ZERO, Fp::ZERO).is_base()
            && !Fp3::new(Fp::ZERO, Fp::ONE, Fp::ZERO).is_base(),
        "stark.field the base-field test was wrong",
    )?;
    yes(
        Fp3::read_bytes(&[0u8; 8]).is_none() && Fp3::read_bytes(&Fp3::ONE.write_owned()).is_some(),
        "stark.field an extension element round-trip failed",
    )?;
    let values = [Fp::new(1), Fp::new(2), Fp::new(4)];
    let inv = batch_inverse(&values);
    yes(
        values.iter().zip(&inv).all(|(v, i)| *v * *i == Fp::ONE)
            && batch_inverse::<Fp>(&[]).is_empty(),
        "stark.field a batch inverse was wrong, or the empty batch was not empty",
    )?;
    yes(
        domain_root(1) == Fp::ONE && domain_root(2) == Fp::new(P - 1),
        "stark.field the order-1 or order-2 root of unity was wrong",
    )?;
    Ok("stark.field p_reduces canonical=both_sides inv_zero=zero batch_inv=accept".to_owned())
}

trait WriteOwned {
    fn write_owned(&self) -> Vec<u8>;
}

impl WriteOwned for Fp3 {
    fn write_owned(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_bytes(&mut out);
        out
    }
}

fn merkle() -> Result<String, String> {
    let leaf = b"probe-leaf";
    let alone = hash_leaf(leaf);
    yes(
        verify_path(&alone, 0, leaf, &[]),
        "stark.merkle an empty path refused its own leaf",
    )?;
    yes(
        !verify_path(&Hash32::from_bytes([1; 32]), 0, leaf, &[]),
        "stark.merkle an empty path accepted a different root",
    )?;
    yes(
        !verify_batch(&alone, 0, &[], &[]),
        "stark.merkle an empty leaf list verified",
    )?;
    let one = MerkleTree::new(vec![alone]);
    let path = one.prove(0);
    yes(
        path.is_empty() && verify_path(&one.root(), 0, leaf, &path),
        "stark.merkle a one-leaf tree did not open",
    )?;
    yes(
        !verify_path(&one.root(), 0, b"tampered", &path),
        "stark.merkle a tampered one-leaf opening was accepted",
    )?;
    let leaves: [&[u8]; 2] = [b"left", b"right"];
    let tree = MerkleTree::new(leaves.iter().copied().map(hash_leaf).collect());
    let proof = tree.prove_batch(&[0]);
    let opened = [(0usize, leaves[0])];
    yes(
        verify_batch(&tree.root(), 1, &opened, &proof),
        "stark.merkle a one-leaf batch opening was refused",
    )?;
    let tampered = [(0usize, b"tampered".as_slice())];
    yes(
        !verify_batch(&tree.root(), 1, &tampered, &proof),
        "stark.merkle a tampered batch opening was accepted",
    )?;
    yes(
        !verify_path(&tree.root(), 2, leaves[0], &tree.prove(0)),
        "stark.merkle an index past the depth was accepted",
    )?;
    let tree384 = MerkleTree384::new(leaves.iter().copied().map(hash_leaf_384).collect());
    let path384 = tree384.prove(0);
    let batch384 = tree384.prove_batch(&[0]);
    yes(
        verify_path_384(&tree384.root(), 0, leaves[0], &path384)
            && !verify_path_384(&tree384.root(), 0, b"tampered", &path384)
            && verify_batch_384(&tree384.root(), 1, &opened, &batch384)
            && !verify_batch_384(&tree384.root(), 1, &tampered, &batch384),
        "stark.merkle384 path or batch check failed",
    )?;
    Ok("stark.merkle empty=refuse one_leaf=accept tampered=refuse sha3_384=ok".to_owned())
}

fn fri_and_poly() -> Result<String, String> {
    let beta = Fp3::new(Fp::new(3), Fp::ZERO, Fp::ZERO);
    let left = fold_coset(&[Fp3::ONE, Fp3::from(Fp::new(2))], Fp::ONE, beta);
    let right = fold_coset(&[Fp3::ONE, Fp3::from(Fp::new(4))], Fp::ONE, beta);
    yes(
        left != right,
        "stark.fri folding ignored a changed coset value",
    )?;
    let layer = [Fp3::ONE, Fp3::from(Fp::new(2))];
    let folded = fold_layer(&layer, 2, Fp::ONE, domain_root(2), beta);
    yes(
        folded.len() == 1 && coset_values(&layer, 2, 0) == layer,
        "stark.fri a two-value layer did not fold to one value",
    )?;
    yes(
        fold_layer(&[], 2, Fp::ONE, domain_root(2), beta).is_empty(),
        "stark.fri an empty layer did not fold to nothing",
    )?;
    yes(
        eval::<Fp>(&[], Fp::new(9)) == Fp::ZERO,
        "stark.poly an empty polynomial was not zero",
    )?;
    yes(
        eval(&[Fp::new(5), Fp::new(7)], Fp::new(3)) == Fp::new(26),
        "stark.poly horner evaluation of 5+7x at 3 was not 26",
    )?;
    let coeffs = vec![Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
    let root = domain_root(4);
    yes(
        root != Fp::ONE && root.pow(4) == Fp::ONE,
        "stark.poly the order-4 root was not a primitive fourth root",
    )?;
    let mut forward = coeffs.clone();
    ntt(&mut forward, root);
    intt(&mut forward, root);
    yes(
        forward == coeffs,
        "stark.poly the inverse transform did not restore the coefficients",
    )?;
    let back = coset_interpolate(&coset_evaluate(&coeffs, Fp::new(3), 4), Fp::new(3));
    yes(
        back == coeffs,
        "stark.poly interpolation did not restore the coefficients",
    )?;
    Ok(
        "stark.fri fold=depends_on_input empty=empty stark.poly eval=boundary ntt=roundtrip"
            .to_owned(),
    )
}

fn transcript_and_soundness() -> Result<String, String> {
    let mut a = Transcript::new(b"xcr-stark-probe");
    let mut b = Transcript::new(b"xcr-stark-probe");
    yes(
        a.draw_fp() == b.draw_fp(),
        "stark.transcript the same label drew different field elements",
    )?;
    let mut pow = Transcript::new(b"xcr-stark-probe");
    yes(
        pow.check_pow(0, 0),
        "stark.transcript zero grinding bits refused nonce 0",
    )?;
    let mut hard = Transcript::new(b"xcr-stark-probe");
    yes(
        !hard.check_pow(0, 40),
        "stark.transcript nonce 0 passed 40 grinding bits",
    )?;
    let mut grind = Transcript::new(b"xcr-stark-probe");
    yes(
        grind.grind(0) == 0,
        "stark.transcript grinding zero bits did not return nonce 0",
    )?;
    yes(
        threads() >= 1 && first_match(|n| n == 2) == 2,
        "stark.par the first match was not 2",
    )?;
    let air = chain_air(1);
    let params = tiny_params();
    let lay = Layout::new(&air, &params)
        .map_err(|e| format!("stark.layout a small valid AIR was refused: {e}"))?;
    yes(
        lay.rows >= 2 && lay.width > 0,
        "stark.layout a valid layout had no rows",
    )?;
    yes(
        Layout::new(
            &air,
            &StarkParams {
                blowup: 3,
                ..params
            },
        )
        .is_err(),
        "stark.layout a blowup that is not a power of two was accepted",
    )?;
    yes(
        Layout::new(
            &air,
            &StarkParams {
                queries: 0,
                ..params
            },
        )
        .is_err(),
        "stark.layout zero queries were accepted",
    )?;
    yes(
        Layout::new(&chain_air(0), &params).is_err(),
        "stark.layout an empty trace was accepted",
    )?;
    let report = params
        .proven_security(&air)
        .map_err(|e| format!("stark.soundness a valid shape had no bound: {e}"))?;
    yes(
        report.proven_bits.is_finite(),
        "stark.soundness the proven bound was not a finite number",
    )?;
    yes(
        matches!(
            params.proven_security(&chain_air(0)),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.soundness an empty trace produced a bound",
    )?;
    yes(
        verify(&air, &empty_proof(), &params) == Err(VerifyError::BadStatement),
        "stark.verifier toy parameters below the minimum floor were accepted",
    )?;
    yes(
        verify(&air, &empty_proof(), &StarkParams::DEFAULT) == Err(VerifyError::Malformed),
        "stark.verifier an empty proof was not malformed",
    )?;
    let bytes = empty_proof().to_bytes();
    yes(
        StarkProof::from_bytes(&bytes).as_ref() == Some(&empty_proof())
            && StarkProof::from_bytes(&[]).is_none()
            && StarkProof::from_bytes(&bytes[..bytes.len().saturating_sub(1)]).is_none(),
        "stark.proof an empty proof did not round-trip, or a short encoding was accepted",
    )?;
    let mut t384_a = Transcript384::new(b"xcr-stark-probe");
    let mut t384_b = Transcript384::new(b"xcr-stark-probe");
    yes(
        t384_a.draw_fp() == t384_b.draw_fp() && t384_a.check_pow(0, 0),
        "stark.transcript384 determinism or zero-bit PoW failed",
    )?;
    let bytes384 = empty_proof_384().to_bytes();
    yes(
        verify_384(&air, &empty_proof_384(), &params) == Err(VerifyError::BadStatement)
            && verify_384(&air, &empty_proof_384(), &StarkParams::DEFAULT)
                == Err(VerifyError::Malformed)
            && StarkProof384::from_bytes(&bytes384).as_ref() == Some(&empty_proof_384())
            && StarkProof384::from_bytes(&[]).is_none()
            && StarkProof384::from_bytes(&bytes384[..bytes384.len().saturating_sub(1)]).is_none(),
        "stark.proof384 floor, malformed, or round-trip check failed",
    )?;
    yes(
        verify_envelope(
            &air,
            &ProofEnvelope::new(PROOF_SUITE_BACKUP_M31_SHAKE256_V1, bytes384.clone()),
            &StarkParams::DEFAULT,
        ) == Err(VerifyError::BadStatement)
            && verify_envelope(
                &air,
                &ProofEnvelope::new(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, bytes),
                &StarkParams::DEFAULT,
            ) == Err(VerifyError::Malformed)
            && verify_envelope(
                &air,
                &ProofEnvelope::new(PROOF_SUITE_GOLDILOCKS_SHA256_V1, bytes384),
                &StarkParams::DEFAULT,
            ) == Err(VerifyError::Malformed),
        "stark.envelope suite dispatch failed to reject reserved or mismatched suites",
    )?;
    Ok("stark.transcript pow=both_sides stark.layout accept=small refuse=bad_params stark.verifier malformed=refuse suite384=ok full_prove_not_in_suite".to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
