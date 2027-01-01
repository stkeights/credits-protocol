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

//! The STARK prover.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Prover-side execution and performance optimizations are safe locally (never
//!   fork mainnet) as long as emitted proofs remain valid under the `[CONSENSUS-FROZEN]` verifier,
//!   transcript, and proof encoding.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

use xcr_crypto::{domain_hash, zeroize_bytes, zeroize_slice, zeroize_vec};

use crate::field::{FieldElement, Fp, Fp3, P, batch_inverse};
use crate::fri;
use crate::merkle::{DigestTree, MerkleTree, MerkleTree384};
use crate::par::{par_map, par_ranges};
use crate::poly::{coset_evaluate, coset_interpolate, domain_root, eval, eval_base, intt};
use crate::proof::{
    RawOpening, RawProof, StarkProof, StarkProof384, StarkProofRpo, query_leaves, row_bytes,
};
use crate::rpo_merkle::RpoMerkleTree;
use crate::rpo_transcript::RpoTranscript;
use crate::transcript::{FiatShamirTranscript, Transcript, Transcript384};
use crate::{Air, DigestMode, Layout, ProofEnvelope, StarkError, StarkParams};

/// Prover randomness (random trace rows and masks), expanded from a secret seed.
struct ZkMaskPrf {
    seed: [u8; 32],
    counter: u64,
}

impl ZkMaskPrf {
    fn fp(&mut self) -> Fp {
        loop {
            let h = domain_hash(
                "XCR.STARK.PROVER.RNG.V1",
                &[&self.seed, &self.counter.to_le_bytes()],
            );
            self.counter += 1;
            let v = u64::from_le_bytes([
                h.0[0], h.0[1], h.0[2], h.0[3], h.0[4], h.0[5], h.0[6], h.0[7],
            ]);
            if v < P {
                return Fp::new(v);
            }
        }
    }
    fn fp3(&mut self) -> Fp3 {
        Fp3::new(self.fp(), self.fp(), self.fp())
    }
    fn zeroize(&mut self) {
        zeroize_bytes(&mut self.seed);
        zeroize_slice(core::slice::from_mut(&mut self.counter));
    }
}

impl Drop for ZkMaskPrf {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// RAII wrapper zeroizing a `Vec<T>` of field elements on drop (including early error returns).
struct ZeroizeSliceVec<T: Copy + Default>(Vec<T>);

impl<T: Copy + Default> ZeroizeSliceVec<T> {
    fn zeroize(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

impl<T: Copy + Default> Deref for ZeroizeSliceVec<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Copy + Default> DerefMut for ZeroizeSliceVec<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Copy + Default> Drop for ZeroizeSliceVec<T> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// RAII wrapper zeroizing every row of a field-element matrix on drop.
struct ZeroizeMatrix<T: Copy + Default>(Vec<Vec<T>>);

impl<T: Copy + Default> ZeroizeMatrix<T> {
    fn zeroize(&mut self) {
        for row in &mut self.0 {
            zeroize_slice(row);
        }
    }
}

impl<T: Copy + Default> Deref for ZeroizeMatrix<T> {
    type Target = [Vec<T>];
    #[inline]
    fn deref(&self) -> &[Vec<T>] {
        &self.0
    }
}

impl<T: Copy + Default> Drop for ZeroizeMatrix<T> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// RAII wrapper zeroizing every serialized row buffer (including spare capacity) on drop.
struct ZeroizeBytesMatrix(Vec<Vec<u8>>);

impl ZeroizeBytesMatrix {
    fn zeroize(&mut self) {
        for row in &mut self.0 {
            zeroize_vec(row);
        }
    }
}

impl Deref for ZeroizeBytesMatrix {
    type Target = [Vec<u8>];
    #[inline]
    fn deref(&self) -> &[Vec<u8>] {
        &self.0
    }
}

impl Drop for ZeroizeBytesMatrix {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn commit_rows<E: FieldElement + Default, M: DigestTree>(
    cols: &[Vec<E>],
    lde: usize,
) -> (M, ZeroizeBytesMatrix) {
    let half = lde / 2;
    let leaves = ZeroizeBytesMatrix(par_ranges(half, 256, |r| {
        r.map(|j| {
            let mut lo: Vec<E> = cols.iter().map(|c| c[j]).collect();
            let mut hi: Vec<E> = cols.iter().map(|c| c[j + half]).collect();
            let bytes = row_bytes(&lo, &hi);
            zeroize_slice(&mut lo);
            zeroize_slice(&mut hi);
            bytes
        })
        .collect()
    }));
    let tree = M::new(par_map(&leaves, |l| M::hash_leaf(l)));
    (tree, leaves)
}

fn decode_row<E: FieldElement>(bytes: &[u8]) -> Option<Vec<E>> {
    bytes.chunks_exact(E::BYTES).map(E::read_bytes).collect()
}

/// Proves that `trace` (one `Vec` per column, each `air.trace_rows()` long) satisfies `air`.
///
/// `seed` must be fresh secret randomness (for example `xcr_crypto::os_random_32()`): it
/// generates the random rows and masks that make the proof zero knowledge.
pub fn prove<A: Air>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    seed: [u8; 32],
) -> Result<StarkProof, StarkError> {
    prove_with(air, trace, params, seed, None::<&A>, false)
}

/// Proves that `trace` (one `Vec` per column, each `air.trace_rows()` long) satisfies `air`
/// using suite `0x02` ([`crate::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]: SHA3-384 Merkle trees and
/// transcript, 48-byte digests, 128-bit quantum BHT collision resistance).
///
/// `seed` must be fresh secret randomness (for example `xcr_crypto::os_random_32()`): it
/// generates the random rows and masks that make the proof zero knowledge.
pub fn prove_384<A: Air>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    seed: [u8; 32],
) -> Result<StarkProof384, StarkError> {
    prove_with_backend::<A, A, MerkleTree384, Transcript384>(air, trace, params, seed, None, false)
        .map(StarkProof384::from)
}

/// Proves that `trace` (one `Vec` per column, each `air.trace_rows()` long) satisfies `air`
/// using suite `0x05` ([`crate::PROOF_SUITE_GOLDILOCKS_RPO256_V1`]: RPO-256 Merkle trees and
/// sponge transcript, 32-byte digests of 4 canonical Goldilocks limbs).
pub fn prove_rpo<A: Air>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    seed: [u8; 32],
) -> Result<StarkProofRpo, StarkError> {
    prove_with_backend::<A, A, RpoMerkleTree, RpoTranscript>(air, trace, params, seed, None, false)
        .map(StarkProofRpo::from)
}

/// Proves that `trace` satisfies `air` under the requested [`DigestMode`] (`0x01` SHA-256,
/// `0x02` SHA3-384, or `0x05` RPO-256) and wraps the canonical proof bytes in a [`ProofEnvelope`].
pub fn prove_envelope<A: Air>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    seed: [u8; 32],
    mode: DigestMode,
) -> Result<ProofEnvelope, StarkError> {
    match mode {
        DigestMode::Sha256 => {
            prove(air, trace, params, seed).map(|p| ProofEnvelope::from_stark_proof(&p))
        }
        DigestMode::Sha3_384 => {
            prove_384(air, trace, params, seed).map(|p| ProofEnvelope::from_stark_proof_384(&p))
        }
        DigestMode::Rpo256 => {
            prove_rpo(air, trace, params, seed).map(|p| ProofEnvelope::from_stark_proof_rpo(&p))
        }
    }
}

/// The prover, with an optional fault for soundness tests: if `lie_for` is set, the claimed
/// out-of-domain composition is altered to satisfy that AIR's constraints at `z`, while the
/// committed polynomials stay those of `air`. Only the low-degree test can then catch it.
pub(crate) fn prove_with<A: Air, B: Air>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    seed: [u8; 32],
    lie_for: Option<&B>,
    project_first_layer: bool,
) -> Result<StarkProof, StarkError> {
    prove_with_backend::<A, B, MerkleTree, Transcript>(
        air,
        trace,
        params,
        seed,
        lie_for,
        project_first_layer,
    )
    .map(StarkProof::from)
}

#[cfg(test)]
pub(crate) fn prove_with_384<A: Air, B: Air>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    seed: [u8; 32],
    lie_for: Option<&B>,
    project_first_layer: bool,
) -> Result<StarkProof384, StarkError> {
    prove_with_backend::<A, B, MerkleTree384, Transcript384>(
        air,
        trace,
        params,
        seed,
        lie_for,
        project_first_layer,
    )
    .map(StarkProof384::from)
}

fn prove_with_backend<A: Air, B: Air, M: DigestTree, T: FiatShamirTranscript>(
    air: &A,
    trace: &[Vec<Fp>],
    params: &StarkParams,
    mut seed: [u8; 32],
    lie_for: Option<&B>,
    project_first_layer: bool,
) -> Result<RawProof<M::Digest>, StarkError> {
    let mut rng = ZkMaskPrf { seed, counter: 0 };
    zeroize_bytes(&mut seed);
    let lay = Layout::new(air, params)?;
    if trace.len() != lay.width || trace.iter().any(|c| c.len() != lay.rows) {
        return Err(StarkError::InvalidTrace(
            "trace shape does not match the AIR",
        ));
    }
    let (n, lde, blowup) = (lay.n, lay.lde, params.blowup);
    let half = lde / 2;

    // 1. Pad with random rows, interpolate and extend each column.
    //    The random padding is drawn in column order, then the columns are extended in
    //    parallel.
    let padded = ZeroizeMatrix(
        trace
            .iter()
            .map(|col| {
                let mut c = col.clone();
                c.extend((lay.rows..n).map(|_| rng.fp()));
                c
            })
            .collect(),
    );
    let (trace_coeffs, trace_lde): (Vec<Vec<Fp>>, Vec<Vec<Fp>>) = par_map(&padded, |c| {
        let mut c = c.clone();
        intt(&mut c, lay.g);
        let extended = coset_evaluate(&c, lay.offset, lde);
        (c, extended)
    })
    .into_iter()
    .unzip();
    let trace_coeffs = ZeroizeMatrix(trace_coeffs);
    let trace_lde = ZeroizeMatrix(trace_lde);
    let (trace_tree, trace_leaves) = commit_rows::<Fp, M>(&trace_lde, lde);
    let trace_root = trace_tree.root();
    let mut tr = lay.init_transcript::<_, T>(air, params);
    M::absorb_digest(&trace_root, &mut tr)
        .map_err(|_| StarkError::InvalidTrace("non-canonical trace root"))?;

    // 2. Composition polynomial: random combination of constraint and boundary quotients.
    let alphas: Vec<Fp3> = (0..lay.num_constraints).map(|_| tr.draw_fp3()).collect();
    let betas: Vec<Fp3> = (0..lay.boundaries.len()).map(|_| tr.draw_fp3()).collect();

    let xs: Vec<Fp> = {
        let mut x = lay.offset;
        (0..lde)
            .map(|_| {
                let v = x;
                x *= lay.w;
                v
            })
            .collect()
    };
    let periodic_lde: Vec<Vec<Fp>> = lay
        .periodic_polys()
        .iter()
        .zip(&lay.periodic)
        .map(|(coeffs, cycle)| {
            let k = cycle.len();
            coset_evaluate(coeffs, lay.offset.pow((n / k) as u64), k * blowup)
        })
        .collect();
    let zerofier_inv: Vec<Fp> = {
        let excluded_pts: Vec<Fp> = {
            let mut pts = Vec::with_capacity(n - (lay.rows - 1));
            let mut gr = lay.g.pow((lay.rows - 1) as u64);
            for _ in lay.rows - 1..n {
                pts.push(gr);
                gr *= lay.g;
            }
            pts
        };
        par_ranges(lde, 512, |range| {
            let slice = &xs[range];
            let vanishing: Vec<Fp> = slice.iter().map(|&x| x.pow(n as u64) - Fp::ONE).collect();
            batch_inverse(&vanishing)
                .into_iter()
                .zip(slice)
                .map(|(v_inv, &x)| {
                    let mut acc = Fp::ONE;
                    for &gr in &excluded_pts {
                        acc *= x - gr;
                    }
                    v_inv * acc
                })
                .collect()
        })
    };
    let mut comp = ZeroizeSliceVec(par_ranges(lde, 512, |range| {
        let mut cur = vec![Fp::ZERO; lay.width];
        let mut next = vec![Fp::ZERO; lay.width];
        let mut per = vec![Fp::ZERO; lay.periodic.len()];
        let mut out = vec![Fp::ZERO; lay.num_constraints];
        range
            .map(|i| {
                let ni = (i + blowup) % lde;
                for c in 0..lay.width {
                    cur[c] = trace_lde[c][i];
                    next[c] = trace_lde[c][ni];
                }
                for (p, vals) in per.iter_mut().zip(&periodic_lde) {
                    *p = vals[i % vals.len()];
                }
                air.evaluate(&cur, &next, &per, &mut out);
                let mut acc = Fp3::ZERO;
                for (a, &v) in alphas.iter().zip(&out) {
                    acc += a.mul_base(v);
                }
                acc.mul_base(zerofier_inv[i])
            })
            .collect()
    }));
    for (b, beta) in lay.boundaries.iter().zip(&betas) {
        let gr = lay.g.pow(b.row as u64);
        let denoms: Vec<Fp> = xs.iter().map(|&x| x - gr).collect();
        for (i, inv) in batch_inverse(&denoms).into_iter().enumerate() {
            comp[i] += beta.mul_base((trace_lde[b.column][i] - b.value) * inv);
        }
    }
    let comp_coeffs = ZeroizeSliceVec(coset_interpolate(&comp, lay.offset));
    let bound = lay.chunks * lay.chunk_size;
    if comp_coeffs.iter().skip(bound).any(|c| *c != Fp3::ZERO) {
        return Err(StarkError::ConstraintsNotSatisfied);
    }

    // 3. Split into chunks of `chunk_size` coefficients, masked by random polynomials of degree
    //    < zk that cancel in sum_j x^(j * chunk_size) H_j(x); add the random FRI mask.
    let masks = ZeroizeMatrix(
        (0..=lay.chunks)
            .map(|j| {
                if j == 0 || j == lay.chunks {
                    vec![Fp3::ZERO; lay.zk]
                } else {
                    (0..lay.zk).map(|_| rng.fp3()).collect()
                }
            })
            .collect(),
    );
    let mut comp_polys_raw: Vec<Vec<Fp3>> = (0..lay.chunks)
        .map(|j| {
            let mut h = vec![Fp3::ZERO; n];
            let start = (j * lay.chunk_size).min(comp_coeffs.len());
            let end = ((j + 1) * lay.chunk_size).min(comp_coeffs.len());
            h[..end - start].copy_from_slice(&comp_coeffs[start..end]);
            for t in 0..lay.zk {
                h[t] += masks[j][t];
                h[lay.chunk_size + t] -= masks[j + 1][t];
            }
            h
        })
        .collect();
    comp_polys_raw.push((0..n - 1).map(|_| rng.fp3()).collect());
    let comp_polys = ZeroizeMatrix(comp_polys_raw);
    let comp_lde = ZeroizeMatrix(par_map(&comp_polys, |c| coset_evaluate(c, lay.offset, lde)));
    let (comp_tree, comp_leaves) = commit_rows::<Fp3, M>(&comp_lde, lde);
    let comp_root = comp_tree.root();
    M::absorb_digest(&comp_root, &mut tr)
        .map_err(|_| StarkError::InvalidTrace("non-canonical composition root"))?;

    // 4. Out-of-domain evaluations.
    let z = loop {
        let z = tr.draw_fp3();
        if z.pow(n as u64) != Fp3::ONE && z.pow(lde as u64) != Fp3::from(lay.offset.pow(lde as u64))
        {
            break z;
        }
    };
    let zg = z.mul_base(lay.g);
    let ood_trace: Vec<Fp3> = trace_coeffs.iter().map(|c| eval_base(c, z)).collect();
    let ood_trace_next: Vec<Fp3> = trace_coeffs.iter().map(|c| eval_base(c, zg)).collect();
    let mut ood_composition: Vec<Fp3> = comp_polys[..lay.chunks]
        .iter()
        .map(|c| eval(c, z))
        .collect();
    if let Some(target) = lie_for {
        let want = lay.composition_at(target, &alphas, &betas, &ood_trace, &ood_trace_next, z);
        let have = eval(&ood_composition, z.pow(lay.chunk_size as u64));
        ood_composition[0] += want - have;
    }
    let mut ood_elems =
        Vec::with_capacity((ood_trace.len() + ood_trace_next.len() + ood_composition.len()) * 3);
    for e in ood_trace
        .iter()
        .chain(&ood_trace_next)
        .chain(&ood_composition)
    {
        ood_elems.extend_from_slice(&e.0);
    }
    tr.absorb_elements(&ood_elems);

    // 5. DEEP composition: one polynomial of degree < n - 1 whose low degree implies all of the
    //    above, plus the random mask.
    let a: Vec<Fp3> = (0..lay.width).map(|_| tr.draw_fp3()).collect();
    let a_next: Vec<Fp3> = (0..lay.width).map(|_| tr.draw_fp3()).collect();
    let b: Vec<Fp3> = (0..lay.chunks).map(|_| tr.draw_fp3()).collect();
    let inv_pairs: Vec<(Fp3, Fp3)> = par_ranges(lde, 512, |range| {
        let mut denoms = Vec::with_capacity(range.len() * 2);
        for &x in &xs[range] {
            let xe = Fp3::from(x);
            denoms.push(xe - z);
            denoms.push(xe - zg);
        }
        let invs = batch_inverse(&denoms);
        invs.as_chunks::<2>()
            .0
            .iter()
            .map(|p| (p[0], p[1]))
            .collect()
    });
    let mut layer: Vec<Fp3> = par_ranges(lde, 512, |range| {
        range
            .map(|i| {
                let mut at_z = Fp3::ZERO;
                let mut at_zg = Fp3::ZERO;
                for c in 0..lay.width {
                    let t = Fp3::from(trace_lde[c][i]);
                    at_z += a[c] * (t - ood_trace[c]);
                    at_zg += a_next[c] * (t - ood_trace_next[c]);
                }
                for j in 0..lay.chunks {
                    at_z += b[j] * (comp_lde[j][i] - ood_composition[j]);
                }
                let (iz, izg) = inv_pairs[i];
                at_z * iz + at_zg * izg + comp_lde[lay.chunks][i]
            })
            .collect()
    });

    // 6. FRI: fold by 2 (pairs line up with the trace openings), then by `fri_arity` per
    //    committed layer, until the degree bound reaches the remainder.
    let mut fri_layers: Vec<(M, Vec<Fp3>)> = Vec::new();
    let mut fri_roots = Vec::new();
    let mut layer_offset = lay.offset;
    let mut layer_root = lay.w;
    let mut arity = 2;
    for k in 0..=lay.fri_layers {
        let beta = tr.draw_fp3();
        layer = fri::fold_layer(&layer, arity, layer_offset, layer_root, beta);
        if project_first_layer && k == 0 {
            // Fault: replace the first committed layer by the nearest low-degree function, so
            // every later layer and the remainder look honest.
            let mut c = coset_interpolate(&layer, layer_offset.pow(2));
            c[lay.n / 2..].iter_mut().for_each(|v| *v = Fp3::ZERO);
            layer = coset_evaluate(&c, layer_offset.pow(2), layer.len());
        }
        layer_offset = layer_offset.pow(arity as u64);
        layer_root = layer_root.pow(arity as u64);
        arity = lay.fri_arity;
        if k < lay.fri_layers {
            let leaves = layer.len() / arity;
            let tree = M::new(par_ranges(leaves, 256, |range| {
                let mut leaf_buf = Vec::with_capacity(arity * Fp3::BYTES);
                range
                    .map(|j| {
                        leaf_buf.clear();
                        for t in 0..arity {
                            layer[j + t * leaves].write_bytes(&mut leaf_buf);
                        }
                        M::hash_leaf(&leaf_buf)
                    })
                    .collect()
            }));
            let root = tree.root();
            M::absorb_digest(&root, &mut tr)
                .map_err(|_| StarkError::InvalidTrace("non-canonical FRI root"))?;
            fri_roots.push(root);
            fri_layers.push((tree, layer.clone()));
        }
    }
    debug_assert_eq!(layer_root, domain_root(layer.len()));
    let coeffs = coset_interpolate(&layer, layer_offset);
    if lie_for.is_none() && coeffs[lay.remainder_len..].iter().any(|c| *c != Fp3::ZERO) {
        return Err(StarkError::ConstraintsNotSatisfied);
    }
    let fri_remainder = coeffs[..lay.remainder_len].to_vec();
    let mut rem_elems = Vec::with_capacity(fri_remainder.len() * 3);
    fri_remainder
        .iter()
        .for_each(|c| rem_elems.extend_from_slice(&c.0));
    tr.absorb_elements(&rem_elems);

    // 7. Proof of work, then the query openings, batched per tree.
    let pow_nonce = tr.grind(params.grinding_bits);
    let positions: Vec<usize> = (0..params.queries).map(|_| tr.draw_index(half)).collect();
    let layer_leaves: Vec<usize> = fri_layers
        .iter()
        .map(|(_, l)| l.len() / lay.fri_arity)
        .collect();
    let leaves = query_leaves(&positions, &layer_leaves);
    let mut trace_vals = Vec::with_capacity(leaves[0].len() * 2 * lay.width);
    for &p in &leaves[0] {
        let row = decode_row::<Fp>(&trace_leaves[p])
            .ok_or(StarkError::InvalidTrace("non-canonical trace leaf"))?;
        trace_vals.extend(row);
    }
    let trace_open = RawOpening {
        values: trace_vals,
        proof: trace_tree.prove_batch(&leaves[0]),
    };
    let mut comp_vals = Vec::with_capacity(leaves[0].len() * 2 * (lay.chunks + 1));
    for &p in &leaves[0] {
        let row = decode_row::<Fp3>(&comp_leaves[p])
            .ok_or(StarkError::InvalidTrace("non-canonical composition leaf"))?;
        comp_vals.extend(row);
    }
    let comp_open = RawOpening {
        values: comp_vals,
        proof: comp_tree.prove_batch(&leaves[0]),
    };
    let fri_open = fri_layers
        .iter()
        .zip(&leaves[1..])
        .map(|((tree, values), idx)| RawOpening {
            values: idx
                .iter()
                .flat_map(|&j| fri::coset_values(values, lay.fri_arity, j))
                .collect(),
            proof: tree.prove_batch(idx),
        })
        .collect();

    Ok(RawProof {
        trace_root,
        composition_root: comp_root,
        ood_trace,
        ood_trace_next,
        ood_composition,
        fri_roots,
        fri_remainder,
        pow_nonce,
        trace: trace_open,
        composition: comp_open,
        fri: fri_open,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BoundaryConstraint, VerifyError, verify};

    struct Fib {
        output: Fp,
        lax: bool,
    }

    impl crate::__sealed::Sealed for Fib {}

    impl Air for Fib {
        fn id(&self) -> &'static str {
            "xcr-stark-unit-fib"
        }
        fn width(&self) -> usize {
            2
        }
        fn trace_rows(&self) -> usize {
            64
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
            } else {
                out[0] = next[0] - cur[1];
                out[1] = next[1] - cur[0] - cur[1];
            }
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
                    row: 63,
                    value: self.output,
                },
            ]
        }
        fn public_inputs(&self) -> Vec<u8> {
            self.output.value().to_le_bytes().to_vec()
        }
    }

    #[test]
    fn lying_at_the_out_of_domain_point_is_caught_by_fri() {
        // A trace that meets the boundaries for a false output but breaks the rule.
        let output = Fp::new(7);
        let mut a = vec![Fp::ONE; 64];
        let mut b = vec![Fp::ONE; 64];
        for i in 1..64 {
            a[i] = b[i - 1];
            b[i] = a[i - 1] + b[i - 1];
        }
        b[63] = output;
        let lax = Fib { output, lax: true };
        let real = Fib { output, lax: false };
        let params = StarkParams::DEFAULT;
        let proof = prove_with(
            &lax,
            &[a.clone(), b.clone()],
            &params,
            [9; 32],
            Some(&real),
            false,
        )
        .unwrap();
        // The lie passes the out-of-domain check, so only FRI stands in the way.
        assert_eq!(
            verify(&real, &proof, &params),
            Err(VerifyError::FriMismatch)
        );

        // A cheater who also makes the first FRI layer low degree passes the remainder
        // check; the fold from layer 0 to layer 1 still doesn't match.
        let proof = prove_with(&lax, &[a, b], &params, [9; 32], Some(&real), true).unwrap();
        assert_eq!(
            verify(&real, &proof, &params),
            Err(VerifyError::FriMismatch)
        );
    }

    #[test]
    fn lying_at_the_out_of_domain_point_is_caught_by_fri_384() {
        let output = Fp::new(7);
        let mut a = vec![Fp::ONE; 64];
        let mut b = vec![Fp::ONE; 64];
        for i in 1..64 {
            a[i] = b[i - 1];
            b[i] = a[i - 1] + b[i - 1];
        }
        b[63] = output;
        let lax = Fib { output, lax: true };
        let real = Fib { output, lax: false };
        let params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 0,
            fri_arity: 8,
            remainder_degree: 16,
        };
        let proof = prove_with_384(
            &lax,
            &[a.clone(), b.clone()],
            &params,
            [9; 32],
            Some(&real),
            false,
        )
        .unwrap();
        assert_eq!(
            crate::verify_384(&real, &proof, &params),
            Err(VerifyError::FriMismatch)
        );

        let proof = prove_with_384(&lax, &[a, b], &params, [9; 32], Some(&real), true).unwrap();
        assert_eq!(
            crate::verify_384(&real, &proof, &params),
            Err(VerifyError::FriMismatch)
        );
    }

    #[test]
    fn unchecked_params_verifiers_accept_valid_toy_proof_384() {
        let mut a = vec![Fp::ONE; 16];
        let mut b = vec![Fp::ONE; 16];
        for i in 1..16 {
            a[i] = b[i - 1];
            b[i] = a[i - 1] + b[i - 1];
        }
        // `Fib` has 64 fixed rows; build a 64-row honest trace.
        for i in 16..64 {
            let na = b[i - 1];
            let nb = a[i - 1] + b[i - 1];
            a.push(na);
            b.push(nb);
        }
        let air = Fib {
            output: b[63],
            lax: false,
        };
        let toy = StarkParams {
            blowup: 4,
            queries: 2,
            grinding_bits: 0,
            fri_arity: 4,
            remainder_degree: 4,
        };
        let proof = prove_384(&air, &[a, b], &toy, [0x21; 32]).unwrap();
        assert_eq!(
            crate::verify_384(&air, &proof, &toy),
            Err(VerifyError::BadStatement)
        );
        assert_eq!(
            crate::verify_384_unchecked_params(&air, &proof, &toy),
            Ok(())
        );
        let env = ProofEnvelope::from_stark_proof_384(&proof);
        assert_eq!(
            crate::verify_envelope(&air, &env, &toy),
            Err(VerifyError::BadStatement)
        );
        assert_eq!(
            crate::verify_envelope_unchecked_params(&air, &env, &toy),
            Ok(())
        );
    }

    #[test]
    fn sensitive_prover_buffers_zeroize() {
        let mut prf = ZkMaskPrf {
            seed: [0xa5; 32],
            counter: 42,
        };
        let _ = prf.fp3();
        assert_ne!(prf.counter, 0);
        prf.zeroize();
        assert_eq!(prf.seed, [0u8; 32]);
        assert_eq!(prf.counter, 0);

        let mut vec_buf = ZeroizeSliceVec(vec![Fp::new(7), Fp::new(99)]);
        vec_buf.zeroize();
        assert!(vec_buf.iter().all(|&x| x == Fp::ZERO));

        let mut mat_buf = ZeroizeMatrix(vec![vec![Fp3::ONE, Fp3::from(Fp::new(13))]]);
        mat_buf.zeroize();
        assert!(mat_buf[0].iter().all(|&x| x == Fp3::ZERO));

        let mut bytes_buf = ZeroizeBytesMatrix(vec![vec![0x5a; 48]]);
        bytes_buf.zeroize();
        assert!(bytes_buf[0].is_empty());
    }
}
