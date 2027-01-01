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

//! The STARK verifier.

use crate::field::{FieldElement, Fp, Fp3, try_batch_inverse};
use crate::fri;
use crate::merkle::{DigestTree, MerkleTree, MerkleTree384};
use crate::poly::eval;
use crate::proof::{ProofRef, StarkProof, StarkProof384, StarkProofRpo, query_leaves, row_bytes};
use crate::rpo_merkle::{RpoMerkleTree, digest_from_bytes};
use crate::rpo_transcript::RpoTranscript;
use crate::transcript::{FiatShamirTranscript, Transcript, Transcript384};
use crate::{Air, DigestMode, Layout, LayoutDims, ProofEnvelope, StarkParams};
use alloc::vec::Vec;

/// Why a proof was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The AIR or parameters are unusable.
    BadStatement,
    /// The proof has the wrong number of values somewhere.
    Malformed,
    /// The out-of-domain values don't satisfy the constraints.
    OodMismatch,
    ProofOfWork,
    /// A Merkle opening doesn't match its commitment.
    BadOpening,
    /// FRI folding is inconsistent: the committed polynomial is not of low degree.
    FriMismatch,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let m = match self {
            Self::BadStatement => "unusable statement or parameters",
            Self::Malformed => "malformed proof",
            Self::OodMismatch => "constraints fail at the out-of-domain point",
            Self::ProofOfWork => "insufficient proof of work",
            Self::BadOpening => "opening does not match its commitment",
            Self::FriMismatch => "low-degree test failed",
        };
        f.write_str(m)
    }
}

/// Minimum number of FRI queries accepted by [`verify`]. Prevents callers from accidentally
/// validating proofs under toy parameter sets (e.g. `queries = 1`).
pub const MIN_VERIFIER_QUERIES: usize = 32;

/// Minimum LDE blowup factor accepted by [`verify`]. Prevents callers from accidentally
/// validating proofs under toy parameter sets (e.g. `blowup = 2`).
pub const MIN_VERIFIER_BLOWUP: usize = 16;

pub(crate) fn check_security_floor(params: &StarkParams) -> Result<(), VerifyError> {
    if params.queries < MIN_VERIFIER_QUERIES || params.blowup < MIN_VERIFIER_BLOWUP {
        return Err(VerifyError::BadStatement);
    }
    Ok(())
}

/// Checks `proof` for the statement `air` under `params`, enforcing the minimum security floors
/// [`MIN_VERIFIER_QUERIES`] and [`MIN_VERIFIER_BLOWUP`].
pub fn verify<A: Air>(
    air: &A,
    proof: &StarkProof,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    verify_inner::<A, MerkleTree, Transcript>(air, &proof.as_ref(), params)
}

/// Checks `proof` without enforcing [`MIN_VERIFIER_QUERIES`] / [`MIN_VERIFIER_BLOWUP`].
/// Exposed strictly for unit tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_unchecked_params<A: Air>(
    air: &A,
    proof: &StarkProof,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_inner::<A, MerkleTree, Transcript>(air, &proof.as_ref(), params)
}

/// Checks a suite `0x02` (SHA3-384) `proof` for `air` under `params`, enforcing the minimum
/// security floors [`MIN_VERIFIER_QUERIES`] and [`MIN_VERIFIER_BLOWUP`].
pub fn verify_384<A: Air>(
    air: &A,
    proof: &StarkProof384,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    verify_inner::<A, MerkleTree384, Transcript384>(air, &proof.as_ref(), params)
}

/// Checks a suite `0x02` (SHA3-384) `proof` without enforcing [`MIN_VERIFIER_QUERIES`] /
/// [`MIN_VERIFIER_BLOWUP`]. Exposed strictly for unit tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_384_unchecked_params<A: Air>(
    air: &A,
    proof: &StarkProof384,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_inner::<A, MerkleTree384, Transcript384>(air, &proof.as_ref(), params)
}

pub(crate) fn check_rpo_roots(proof: &StarkProofRpo) -> Result<(), VerifyError> {
    if digest_from_bytes(&proof.trace_root).is_none()
        || digest_from_bytes(&proof.composition_root).is_none()
        || proof
            .fri_roots
            .iter()
            .any(|r| digest_from_bytes(r).is_none())
        || proof
            .trace
            .proof
            .iter()
            .any(|n| digest_from_bytes(n).is_none())
        || proof
            .composition
            .proof
            .iter()
            .any(|n| digest_from_bytes(n).is_none())
        || proof
            .fri
            .iter()
            .flat_map(|o| o.proof.iter())
            .any(|n| digest_from_bytes(n).is_none())
        || Fp::from_canonical(proof.pow_nonce).is_none()
    {
        return Err(VerifyError::Malformed);
    }
    Ok(())
}

/// Checks a suite `0x05` (RPO-256) `proof` for `air` under `params`, enforcing the minimum
/// security floors [`MIN_VERIFIER_QUERIES`] and [`MIN_VERIFIER_BLOWUP`].
pub fn verify_rpo<A: Air>(
    air: &A,
    proof: &StarkProofRpo,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    check_rpo_roots(proof)?;
    verify_inner::<A, RpoMerkleTree, RpoTranscript>(air, &proof.as_ref(), params)
}

/// Checks a suite `0x05` (RPO-256) `proof` without enforcing [`MIN_VERIFIER_QUERIES`] /
/// [`MIN_VERIFIER_BLOWUP`]. Exposed strictly for unit tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_rpo_unchecked_params<A: Air>(
    air: &A,
    proof: &StarkProofRpo,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_rpo_roots(proof)?;
    verify_inner::<A, RpoMerkleTree, RpoTranscript>(air, &proof.as_ref(), params)
}

/// Verifies a [`ProofEnvelope`] by dispatching on `envelope.suite_id` (`0x01` SHA-256, `0x02`
/// SHA3-384, or `0x05` RPO-256), enforcing [`MIN_VERIFIER_QUERIES`] and [`MIN_VERIFIER_BLOWUP`].
///
/// Prefer [`verify_envelope_with_expected_suite`] whenever policy mandates a specific suite (e.g.,
/// pinning suite `0x02` SHA3-384 to prevent silent post-quantum downgrade to `0x01` / `0x05`).
pub fn verify_envelope<A: Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    verify_envelope_inner(air, envelope, params)
}

/// Verifies a [`ProofEnvelope`] pinned strictly to `expected_suite`, rejecting any mismatched
/// suite tag with [`VerifyError::BadStatement`] before parsing or verifying the payload.
pub fn verify_envelope_with_expected_suite<A: Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
    expected_suite: u8,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    if envelope.suite_id != expected_suite {
        return Err(VerifyError::BadStatement);
    }
    verify_envelope_inner(air, envelope, params)
}

/// Verifies a [`ProofEnvelope`] without enforcing [`MIN_VERIFIER_QUERIES`] /
/// [`MIN_VERIFIER_BLOWUP`]. Exposed strictly for unit tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_envelope_unchecked_params<A: Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_envelope_inner(air, envelope, params)
}

/// Suite-pinned companion to [`verify_envelope_unchecked_params`] for tests and release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_envelope_with_expected_suite_unchecked_params<A: Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
    expected_suite: u8,
) -> Result<(), VerifyError> {
    if envelope.suite_id != expected_suite {
        return Err(VerifyError::BadStatement);
    }
    verify_envelope_inner(air, envelope, params)
}

/// Pre-validates outer proof vector lengths and grinding proof-of-work using only lightweight
/// [`LayoutDims`] metadata — BEFORE compiling multi-megabyte periodic schedules or running INTTs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn precheck_outer_proof_pow<M: DigestTree, T: FiatShamirTranscript>(
    air_id: &str,
    public_inputs: &[u8],
    dims: &LayoutDims,
    boundaries_len: usize,
    proof: &ProofRef<'_, M::Digest>,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    let (n, lde, w) = (dims.n, dims.lde, dims.width);
    if proof.ood_trace.len() != w
        || proof.ood_trace_next.len() != w
        || proof.ood_composition.len() != dims.chunks
        || proof.fri_roots.len() != dims.fri_layers
        || proof.fri_remainder.len() != dims.remainder_len
    {
        return Err(VerifyError::Malformed);
    }

    let mut tr = T::new(air_id.as_bytes());
    tr.absorb(public_inputs);
    tr.absorb(&params.to_bytes());
    let mut shape = Vec::with_capacity(24);
    shape.extend_from_slice(&(dims.rows as u64).to_le_bytes());
    shape.extend_from_slice(&(dims.width as u64).to_le_bytes());
    shape.extend_from_slice(&(dims.num_constraints as u64).to_le_bytes());
    tr.absorb(&shape);

    M::absorb_digest(proof.trace_root, &mut tr)?;
    for _ in 0..dims.num_constraints + boundaries_len {
        let _ = tr.draw_fp3();
    }
    M::absorb_digest(proof.composition_root, &mut tr)?;
    let offset_lde = Fp3::from(dims.offset.pow(lde as u64));
    loop {
        let z = tr.draw_fp3();
        if z.pow(n as u64) != Fp3::ONE && z.pow(lde as u64) != offset_lde {
            break;
        }
    }
    let mut ood_elems = Vec::with_capacity(
        (proof.ood_trace.len() + proof.ood_trace_next.len() + proof.ood_composition.len()) * 3,
    );
    for e in proof
        .ood_trace
        .iter()
        .chain(proof.ood_trace_next)
        .chain(proof.ood_composition)
    {
        ood_elems.extend_from_slice(&e.0);
    }
    tr.absorb_elements(&ood_elems);
    for _ in 0..(2 * w + dims.chunks) {
        let _ = tr.draw_fp3();
    }
    for root in proof.fri_roots {
        let _ = tr.draw_fp3();
        M::absorb_digest(root, &mut tr)?;
    }
    let _ = tr.draw_fp3();
    let mut rem_elems = Vec::with_capacity(proof.fri_remainder.len() * 3);
    proof
        .fri_remainder
        .iter()
        .for_each(|c| rem_elems.extend_from_slice(&c.0));
    tr.absorb_elements(&rem_elems);
    if !tr.check_pow(proof.pow_nonce, params.grinding_bits) {
        return Err(VerifyError::ProofOfWork);
    }
    Ok(())
}

fn verify_envelope_inner<A: Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    match DigestMode::from_suite_id(envelope.suite_id) {
        Some(DigestMode::Sha256) => {
            let proof = StarkProof::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
            verify_inner::<A, MerkleTree, Transcript>(air, &proof.as_ref(), params)
        }
        Some(DigestMode::Sha3_384) => {
            let proof =
                StarkProof384::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
            verify_inner::<A, MerkleTree384, Transcript384>(air, &proof.as_ref(), params)
        }
        Some(DigestMode::Rpo256) => {
            let proof =
                StarkProofRpo::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
            check_rpo_roots(&proof)?;
            verify_inner::<A, RpoMerkleTree, RpoTranscript>(air, &proof.as_ref(), params)
        }
        None => Err(VerifyError::BadStatement),
    }
}

pub(crate) fn verify_inner<A: Air, M: DigestTree, T: FiatShamirTranscript>(
    air: &A,
    proof: &ProofRef<'_, M::Digest>,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    // `Z-05`: Check structural dimensions and Proof-of-Work grinding BEFORE calling `Layout::new`
    // (which allocates `air.periodic_columns()`), blocking bad-PoW memory/CPU DoS.
    let rows = air.trace_rows();
    let width = air.width();
    if rows < 2 || width == 0 {
        return Err(VerifyError::BadStatement);
    }
    let boundaries_len = air.boundaries().len();
    let pre_dims = LayoutDims::compute(
        rows,
        width,
        air.num_constraints(),
        air.constraint_degree(),
        air.longest_periodic_column_len(),
        params,
    )
    .map_err(|_| VerifyError::BadStatement)?;
    let pub_inputs = air.public_inputs();
    precheck_outer_proof_pow::<M, T>(
        air.id(),
        &pub_inputs,
        &pre_dims,
        boundaries_len,
        proof,
        params,
    )?;

    let lay = Layout::new(air, params).map_err(|_| VerifyError::BadStatement)?;
    let (n, lde, w) = (lay.n, lay.lde, lay.width);
    let half = lde / 2;
    if proof.ood_trace.len() != w
        || proof.ood_trace_next.len() != w
        || proof.ood_composition.len() != lay.chunks
        || proof.fri_roots.len() != lay.fri_layers
        || proof.fri_remainder.len() != lay.remainder_len
    {
        return Err(VerifyError::Malformed);
    }

    let mut tr = lay.init_transcript::<_, T>(air, params);
    M::absorb_digest(proof.trace_root, &mut tr)?;
    let alphas: Vec<Fp3> = (0..lay.num_constraints).map(|_| tr.draw_fp3()).collect();
    let betas: Vec<Fp3> = (0..lay.boundaries.len()).map(|_| tr.draw_fp3()).collect();
    M::absorb_digest(proof.composition_root, &mut tr)?;
    let z = loop {
        let z = tr.draw_fp3();
        if z.pow(n as u64) != Fp3::ONE && z.pow(lde as u64) != Fp3::from(lay.offset.pow(lde as u64))
        {
            break z;
        }
    };
    let zg = z.mul_base(lay.g);

    // Replay the Fiat-Shamir transcript through PoW grinding BEFORE calling `lay.composition_at`
    // (which interpolates all periodic columns via INTT). That prevents zero-PoW / bad-PoW
    // payloads from triggering heavy periodic-column INTTs and allocations (03 H-02).
    let mut ood_elems = Vec::with_capacity(
        (proof.ood_trace.len() + proof.ood_trace_next.len() + proof.ood_composition.len()) * 3,
    );
    for e in proof
        .ood_trace
        .iter()
        .chain(proof.ood_trace_next)
        .chain(proof.ood_composition)
    {
        ood_elems.extend_from_slice(&e.0);
    }
    tr.absorb_elements(&ood_elems);

    let a: Vec<Fp3> = (0..w).map(|_| tr.draw_fp3()).collect();
    let a_next: Vec<Fp3> = (0..w).map(|_| tr.draw_fp3()).collect();
    let b: Vec<Fp3> = (0..lay.chunks).map(|_| tr.draw_fp3()).collect();
    let mut fri_betas = Vec::with_capacity(lay.fri_layers + 1);
    for root in proof.fri_roots {
        fri_betas.push(tr.draw_fp3());
        M::absorb_digest(root, &mut tr)?;
    }
    fri_betas.push(tr.draw_fp3());
    let mut rem_elems = Vec::with_capacity(proof.fri_remainder.len() * 3);
    proof
        .fri_remainder
        .iter()
        .for_each(|c| rem_elems.extend_from_slice(&c.0));
    tr.absorb_elements(&rem_elems);
    if !tr.check_pow(proof.pow_nonce, params.grinding_bits) {
        return Err(VerifyError::ProofOfWork);
    }

    // The constraints, evaluated at z from the claimed trace values, must match the claimed
    // composition chunks: H(z) = sum_j z^(j * chunk_size) H_j(z).
    let h = lay.composition_at(
        air,
        &alphas,
        &betas,
        proof.ood_trace,
        proof.ood_trace_next,
        z,
    );
    let z_chunk = z.pow(lay.chunk_size as u64);
    let claimed = eval(proof.ood_composition, z_chunk);
    if h != claimed {
        return Err(VerifyError::OodMismatch);
    }
    let positions: Vec<usize> = (0..params.queries).map(|_| tr.draw_index(half)).collect();

    // Layer sizes: the uncommitted layer 0 (pairs), then each committed FRI layer (cosets).
    let arity = lay.fri_arity;
    let mut layer_leaves = Vec::with_capacity(lay.fri_layers);
    let mut size = half;
    for _ in 0..lay.fri_layers {
        layer_leaves.push(size / arity);
        size /= arity;
    }
    let leaves = query_leaves(&positions, &layer_leaves);

    // Check every batched opening shape BEFORE allocating/serializing opening bytes.
    let comp_width = lay.chunks + 1;
    let expected_trace_vals = leaves[0]
        .len()
        .checked_mul(2)
        .and_then(|v| v.checked_mul(w));
    let expected_comp_vals = leaves[0]
        .len()
        .checked_mul(2)
        .and_then(|v| v.checked_mul(comp_width));
    if proof.fri.len() != lay.fri_layers
        || expected_trace_vals != Some(proof.trace.values.len())
        || expected_comp_vals != Some(proof.composition.values.len())
        || proof.fri.iter().enumerate().any(|(k, opening)| {
            leaves[k + 1].len().checked_mul(arity) != Some(opening.values.len())
        })
    {
        return Err(VerifyError::BadOpening);
    }

    // Check every batched opening against its commitment.
    let check = |root: &M::Digest,
                 depth: usize,
                 idx: &[usize],
                 values: &[u8],
                 per_leaf: usize,
                 batch_proof: &[M::Digest]| {
        values.len() == idx.len() * per_leaf
            && M::verify_batch(
                root,
                depth,
                &idx.iter()
                    .zip(values.chunks_exact(per_leaf.max(1)))
                    .map(|(&i, v)| (i, v))
                    .collect::<Vec<_>>(),
                batch_proof,
            )
    };
    let elem_bytes = |es: &[Fp3]| row_bytes(es, &[]);
    let trace_bytes = row_bytes(proof.trace.values, &[]);
    let comp_bytes = elem_bytes(proof.composition.values);
    let depth0 = half.trailing_zeros() as usize;
    if !check(
        proof.trace_root,
        depth0,
        &leaves[0],
        &trace_bytes,
        2 * w * Fp::BYTES,
        proof.trace.proof,
    ) || !check(
        proof.composition_root,
        depth0,
        &leaves[0],
        &comp_bytes,
        2 * comp_width * Fp3::BYTES,
        proof.composition.proof,
    ) {
        return Err(VerifyError::BadOpening);
    }
    for (k, opening) in proof.fri.iter().enumerate() {
        if !check(
            &proof.fri_roots[k],
            layer_leaves[k].trailing_zeros() as usize,
            &leaves[k + 1],
            &elem_bytes(opening.values),
            arity * Fp3::BYTES,
            opening.proof,
        ) {
            return Err(VerifyError::BadOpening);
        }
    }
    let find = |idx: &[usize], i: usize| -> Result<usize, VerifyError> {
        idx.binary_search(&i).map_err(|_| VerifyError::Malformed)
    };

    let deep_with_inv = |row: &[Fp], comp: &[Fp3], inv_xe_z: Fp3, inv_xe_zg: Fp3| -> Fp3 {
        let mut at_z = Fp3::ZERO;
        let mut at_zg = Fp3::ZERO;
        for c in 0..w {
            let t = Fp3::from(row[c]);
            at_z += a[c] * (t - proof.ood_trace[c]);
            at_zg += a_next[c] * (t - proof.ood_trace_next[c]);
        }
        for j in 0..lay.chunks {
            at_z += b[j] * (comp[j] - proof.ood_composition[j]);
        }
        at_z * inv_xe_z + at_zg * inv_xe_zg + comp[lay.chunks]
    };

    // Precompute `x = offset * w^p` and invert all `4 * queries` `(+-xe - z)`, `(+-xe - zg)`
    // extension-field denominators with a single Montgomery `batch_inverse` pass:
    let mut query_xs = Vec::with_capacity(positions.len());
    let mut deep_denoms = Vec::with_capacity(positions.len() * 4);
    for &p in &positions {
        let x = lay.offset * lay.w.pow(p as u64);
        let xe = Fp3::from(x);
        let neg_xe = Fp3::from(-x);
        query_xs.push(x);
        deep_denoms.push(xe - z);
        deep_denoms.push(xe - zg);
        deep_denoms.push(neg_xe - z);
        deep_denoms.push(neg_xe - zg);
    }
    let inv_deep_denoms = try_batch_inverse(&deep_denoms).ok_or(VerifyError::Malformed)?;

    let trace_stride = 2usize.checked_mul(w).ok_or(VerifyError::Malformed)?;
    let comp_stride = 2usize
        .checked_mul(comp_width)
        .ok_or(VerifyError::Malformed)?;
    for (q, &p) in positions.iter().enumerate() {
        // Layer 0: the DEEP polynomial at x and -x, from the trace and composition openings.
        let i = find(leaves.first().ok_or(VerifyError::Malformed)?, p)?;
        let row_start = i.checked_mul(trace_stride).ok_or(VerifyError::Malformed)?;
        let row_end = row_start
            .checked_add(trace_stride)
            .ok_or(VerifyError::Malformed)?;
        let row = proof
            .trace
            .values
            .get(row_start..row_end)
            .ok_or(VerifyError::Malformed)?;
        let comp_start = i.checked_mul(comp_stride).ok_or(VerifyError::Malformed)?;
        let comp_end = comp_start
            .checked_add(comp_stride)
            .ok_or(VerifyError::Malformed)?;
        let comp = proof
            .composition
            .values
            .get(comp_start..comp_end)
            .ok_or(VerifyError::Malformed)?;
        let x = *query_xs.get(q).ok_or(VerifyError::Malformed)?;
        let inv_base = 4usize.checked_mul(q).ok_or(VerifyError::Malformed)?;
        let inv_slice = inv_deep_denoms
            .get(inv_base..inv_base.checked_add(4).ok_or(VerifyError::Malformed)?)
            .ok_or(VerifyError::Malformed)?;
        let pair = [
            deep_with_inv(&row[..w], &comp[..comp_width], inv_slice[0], inv_slice[1]),
            deep_with_inv(&row[w..], &comp[comp_width..], inv_slice[2], inv_slice[3]),
        ];
        let mut value = fri::fold_coset(&pair, x, fri_betas[0]);
        let mut layer_offset = lay.offset.square();
        let mut layer_root = lay.w.square();
        let mut pos = p;
        for k in 0..lay.fri_layers {
            let cosets = *layer_leaves.get(k).ok_or(VerifyError::Malformed)?;
            if cosets == 0 {
                return Err(VerifyError::Malformed);
            }
            let leaf = pos % cosets;
            let j = find(leaves.get(k + 1).ok_or(VerifyError::Malformed)?, leaf)?;
            let coset_start = j.checked_mul(arity).ok_or(VerifyError::Malformed)?;
            let coset_end = coset_start
                .checked_add(arity)
                .ok_or(VerifyError::Malformed)?;
            let coset = proof
                .fri
                .get(k)
                .and_then(|o| o.values.get(coset_start..coset_end))
                .ok_or(VerifyError::Malformed)?;
            if coset.get(pos / cosets).copied() != Some(value) {
                return Err(VerifyError::FriMismatch);
            }
            let x = layer_offset * layer_root.pow(leaf as u64);
            value = fri::fold_coset(coset, x, fri_betas[k + 1]);
            layer_offset = layer_offset.pow(arity as u64);
            layer_root = layer_root.pow(arity as u64);
            pos = leaf;
        }
        let y = layer_offset * layer_root.pow(pos as u64);
        if eval(proof.fri_remainder, Fp3::from(y)) != value {
            return Err(VerifyError::FriMismatch);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::P;
    use crate::prover::prove_rpo;
    use crate::recursive::{RpoStatementAir, rpo_statement_trace};

    #[test]
    fn verify_rpo_rejects_non_canonical_goldilocks_limbs_upfront() {
        let start = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
        let steps = [[Fp::new(5), Fp::new(6), Fp::new(7), Fp::new(8)]];
        let (trace, stmt) = rpo_statement_trace(start, &steps);
        let air = RpoStatementAir { statement: stmt };
        let params = StarkParams::RECURSION_INNER;
        let proof = prove_rpo(&air, &trace, &params, [0x2a; 32]).unwrap();
        assert_eq!(verify_rpo(&air, &proof, &params), Ok(()));

        let mut non_canon_digest = [0u8; 32];
        non_canon_digest[..8].copy_from_slice(&P.to_le_bytes());

        // Non-canonical root limbs rejected upfront as Malformed:
        let mut bad_trace_root = proof.clone();
        bad_trace_root.trace_root = non_canon_digest;
        assert_eq!(
            verify_rpo(&air, &bad_trace_root, &params),
            Err(VerifyError::Malformed)
        );

        let mut bad_comp_root = proof.clone();
        bad_comp_root.composition_root = non_canon_digest;
        assert_eq!(
            verify_rpo(&air, &bad_comp_root, &params),
            Err(VerifyError::Malformed)
        );

        if !proof.fri_roots.is_empty() {
            let mut bad_fri_root = proof.clone();
            bad_fri_root.fri_roots[0] = non_canon_digest;
            assert_eq!(
                verify_rpo(&air, &bad_fri_root, &params),
                Err(VerifyError::Malformed)
            );
        }

        // Non-canonical opening Merkle auth path limbs rejected upfront as Malformed:
        if !proof.trace.proof.is_empty() {
            let mut bad_trace_open = proof.clone();
            bad_trace_open.trace.proof[0] = non_canon_digest;
            assert_eq!(
                verify_rpo(&air, &bad_trace_open, &params),
                Err(VerifyError::Malformed)
            );
        }
        if !proof.composition.proof.is_empty() {
            let mut bad_comp_open = proof.clone();
            bad_comp_open.composition.proof[0] = non_canon_digest;
            assert_eq!(
                verify_rpo(&air, &bad_comp_open, &params),
                Err(VerifyError::Malformed)
            );
        }
        if let Some(fri_layer) = proof.fri.first()
            && !fri_layer.proof.is_empty()
        {
            let mut bad_fri_open = proof.clone();
            bad_fri_open.fri[0].proof[0] = non_canon_digest;
            assert_eq!(
                verify_rpo(&air, &bad_fri_open, &params),
                Err(VerifyError::Malformed)
            );
        }

        // Non-canonical pow_nonce (>= P) rejected upfront as Malformed:
        let mut bad_nonce = proof;
        bad_nonce.pow_nonce = P;
        assert_eq!(
            verify_rpo(&air, &bad_nonce, &params),
            Err(VerifyError::Malformed)
        );
    }
}
