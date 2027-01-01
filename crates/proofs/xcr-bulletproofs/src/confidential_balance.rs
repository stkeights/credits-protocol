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

//! Zero-knowledge homomorphic Pedersen balance-conservation proofs (`ConfidentialTransferProof`).

use alloc::vec::Vec;
use xcr_crypto::{EdwardsPoint, Scalar, domain_hash};
use xcr_primitives::Amount;

use crate::borromean_range::RangeProof64;
use crate::pedersen::{PedersenCommitment, scalar_from_u128};

/// Zero-knowledge homomorphic Curve25519 Pedersen balance-conservation proof.
///
/// # Quantum-Inflation L1 Prohibition (`[M-04]`)
///
/// Computationally binding ONLY under classical Curve25519 ECDLP. **FORBIDDEN** on post-quantum
/// Layer-1 Mainnet consensus. Use [`Self::verify_in_domain`] / [`Self::verify_for_chain`] /
/// [`Self::verify_rejects_pq_l1_domain`] to enforce the runtime L1 domain fence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialTransferProof {
    pub inputs: Vec<PedersenCommitment>,
    pub outputs: Vec<(PedersenCommitment, RangeProof64)>,
    pub public_fee: Amount,
    pub excess_nonce_point: [u8; 32],
    pub excess_response: Scalar,
}

/// Hashes all confidential transfer input commitments, output commitments, and AOS range-proof
/// components into a collision-resistant Fiat-Shamir transcript digest.
fn ct_io_transcript_digest(
    inputs: &[PedersenCommitment],
    outputs: &[(PedersenCommitment, RangeProof64)],
) -> Option<[u8; 32]> {
    let inputs_len = u32::try_from(inputs.len()).ok()?;
    let outputs_len = u32::try_from(outputs.len()).ok()?;
    let mut pts = Vec::with_capacity(inputs.len().checked_add(outputs.len())?);
    pts.extend(inputs.iter().map(|c| c.0));
    pts.extend(outputs.iter().map(|(c, _)| c.0));
    let compressed = EdwardsPoint::batch_to_bytes(&pts);
    let (in_bytes, out_bytes) = compressed.split_at(inputs.len());

    let mut buf = Vec::with_capacity(8 + compressed.len() * 32 + outputs.len() * 133);
    buf.extend_from_slice(&inputs_len.to_le_bytes());
    for b in in_bytes {
        buf.extend_from_slice(b);
    }
    buf.extend_from_slice(&outputs_len.to_le_bytes());
    for (c_bytes, (_, rp)) in out_bytes.iter().zip(outputs.iter()) {
        let bits_len = u32::try_from(rp.bits.len()).ok()?;
        buf.extend_from_slice(c_bytes);
        buf.push(rp.bit_width);
        buf.extend_from_slice(&bits_len.to_le_bytes());
        for bp in &rp.bits {
            buf.extend_from_slice(&bp.bit_commitment);
            buf.extend_from_slice(&bp.e0.0);
            buf.extend_from_slice(&bp.s0.0);
            buf.extend_from_slice(&bp.s1.0);
        }
    }
    Some(domain_hash("XCR.ZK.CT_IO_TRANSCRIPT.V1", &[&buf]).0)
}

impl ConfidentialTransferProof {
    /// Explicit marker that Curve25519 Pedersen balance proofs are classical-only and prohibited
    /// on post-quantum L1 consensus (`[M-04]`).
    pub const DEPRECATED_CLASSICAL_ONLY: bool = crate::DEPRECATED_CLASSICAL_ONLY;

    /// Constructs a full confidential transfer proof from secret input `(amount, blinding)` notes
    /// and desired `(output_amount, bit_width)` targets plus `public_fee`.
    ///
    /// Prefer [`Self::create_with_blinds`] when the caller must retain or transmit the derived
    /// output blinding scalars to recipients so the outputs remain spendable.
    pub fn create(
        inputs: &[(Amount, Scalar)],
        outputs: &[(Amount, u8)],
        public_fee: Amount,
        entropy_seed: &[u8; 32],
    ) -> Option<Self> {
        let (proof, mut blinds) =
            Self::create_with_blinds(inputs, outputs, public_fee, entropy_seed)?;
        for b in &mut blinds {
            xcr_crypto::zeroize_bytes(&mut b.0);
        }
        Some(proof)
    }

    /// Constructs a confidential transfer proof and returns the derived output blinding scalars
    /// in the same order as `outputs`. The caller is responsible for zeroizing the returned
    /// scalars once encoded/transmitted.
    pub fn create_with_blinds(
        inputs: &[(Amount, Scalar)],
        outputs: &[(Amount, u8)],
        public_fee: Amount,
        entropy_seed: &[u8; 32],
    ) -> Option<(Self, Vec<Scalar>)> {
        let zeroize_vec_scalars = |vs: &mut Vec<Scalar>| {
            for s in vs.iter_mut() {
                xcr_crypto::zeroize_bytes(&mut s.0);
            }
            vs.clear();
        };
        if inputs.is_empty() || outputs.is_empty() {
            return None;
        }
        let mut in_sum: u128 = 0;
        let mut in_blind_sum = Scalar::ZERO;
        let mut input_commits = Vec::with_capacity(inputs.len());
        for &(amt, blind) in inputs {
            let Some(next) = in_sum.checked_add(amt.bits()) else {
                xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
                return None;
            };
            in_sum = next;
            in_blind_sum = in_blind_sum + blind;
            input_commits.push(PedersenCommitment::commit(amt, blind));
        }

        // Hedge output blinding and range-proof seed derivation against `entropy_seed` reuse
        // by binding all input commitments, all output `(amount, bit_width)` specs, and
        // `public_fee` alongside `in_blind_sum`.
        struct ZeroizeBuf(Vec<u8>);
        impl Drop for ZeroizeBuf {
            fn drop(&mut self) {
                xcr_crypto::zeroize_bytes(&mut self.0);
            }
        }
        let in_pts: Vec<EdwardsPoint> = input_commits.iter().map(|c| c.0).collect();
        let in_compressed = EdwardsPoint::batch_to_bytes(&in_pts);
        let mut ctx_buf = ZeroizeBuf(Vec::with_capacity(
            4 + in_compressed.len() * 32 + 4 + outputs.len() * 17 + 16,
        ));
        let (Ok(in_len_u32), Ok(out_len_u32)) = (
            u32::try_from(input_commits.len()),
            u32::try_from(outputs.len()),
        ) else {
            xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
            return None;
        };
        ctx_buf.0.extend_from_slice(&in_len_u32.to_le_bytes());
        for b in &in_compressed {
            ctx_buf.0.extend_from_slice(b);
        }
        ctx_buf.0.extend_from_slice(&out_len_u32.to_le_bytes());
        for &(out_amt, out_bw) in outputs {
            ctx_buf.0.extend_from_slice(&out_amt.bits().to_le_bytes());
            ctx_buf.0.push(out_bw);
        }
        ctx_buf
            .0
            .extend_from_slice(&public_fee.bits().to_le_bytes());

        let mut out_sum: u128 = public_fee.bits();
        let mut out_blind_sum = Scalar::ZERO;
        let mut output_bundles = Vec::with_capacity(outputs.len());
        let mut out_blinds = Vec::with_capacity(outputs.len());
        for (idx, &(amt, bit_width)) in outputs.iter().enumerate() {
            let Some(next) = out_sum.checked_add(amt.bits()) else {
                xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
                xcr_crypto::zeroize_bytes(&mut out_blind_sum.0);
                zeroize_vec_scalars(&mut out_blinds);
                return None;
            };
            out_sum = next;
            let idx_bytes = (idx as u32).to_le_bytes();
            let amt_bytes = amt.bits().to_le_bytes();
            let bw_byte = [bit_width];
            let out_blind = Scalar::hash_from_parts(
                "XCR.ZK.CT_OUT_BLIND.V1",
                &[
                    entropy_seed,
                    &idx_bytes,
                    in_blind_sum.as_bytes(),
                    &ctx_buf.0,
                    &amt_bytes,
                    &bw_byte,
                ],
            );
            out_blind_sum = out_blind_sum + out_blind;
            let mut sub_seed = Scalar::hash_from_parts(
                "XCR.ZK.CT_RANGE_SEED.V1",
                &[
                    entropy_seed,
                    &idx_bytes,
                    in_blind_sum.as_bytes(),
                    &ctx_buf.0,
                    &amt_bytes,
                    &bw_byte,
                ],
            )
            .0;
            let proved = RangeProof64::prove(amt, out_blind, bit_width, &sub_seed);
            xcr_crypto::zeroize_bytes(&mut sub_seed);
            let Some((commit, range_proof)) = proved else {
                let mut ob = out_blind;
                xcr_crypto::zeroize_bytes(&mut ob.0);
                xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
                xcr_crypto::zeroize_bytes(&mut out_blind_sum.0);
                zeroize_vec_scalars(&mut out_blinds);
                return None;
            };
            out_blinds.push(out_blind);
            output_bundles.push((commit, range_proof));
        }

        // Exact conservation check:
        if in_sum != out_sum {
            xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
            xcr_crypto::zeroize_bytes(&mut out_blind_sum.0);
            zeroize_vec_scalars(&mut out_blinds);
            return None;
        }

        // Excess blinding `r_excess = sum(r_in) - sum(r_out)` satisfies `P_excess == r_excess * H`.
        let mut r_excess = in_blind_sum - out_blind_sum;
        xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
        xcr_crypto::zeroize_bytes(&mut out_blind_sum.0);
        let excess_pt = EdwardsPoint::mul_pedersen_h_ct(&r_excess);

        let Some(io_digest) = ct_io_transcript_digest(&input_commits, &output_bundles) else {
            xcr_crypto::zeroize_bytes(&mut r_excess.0);
            zeroize_vec_scalars(&mut out_blinds);
            return None;
        };
        let mut k = Scalar::hash_from_parts(
            "XCR.ZK.CT_EXCESS_NONCE.V1",
            &[
                &r_excess.0,
                &io_digest,
                &public_fee.bits().to_le_bytes(),
                entropy_seed,
            ],
        );
        let r_pt = EdwardsPoint::mul_pedersen_h_ct(&k);
        let packed = EdwardsPoint::batch_to_bytes(&[excess_pt, r_pt]);
        let excess_bytes = packed[0];
        let r_bytes = packed[1];

        let e = Scalar::hash_from_parts(
            "XCR.ZK.CT_EXCESS_CHAL.V1",
            &[
                &excess_bytes,
                &r_bytes,
                &public_fee.bits().to_le_bytes(),
                &io_digest,
            ],
        );
        let s = k + (e * r_excess);
        xcr_crypto::zeroize_bytes(&mut k.0);
        xcr_crypto::zeroize_bytes(&mut r_excess.0);

        Some((
            Self {
                inputs: input_commits,
                outputs: output_bundles,
                public_fee,
                excess_nonce_point: r_bytes,
                excess_response: s,
            },
            out_blinds,
        ))
    }

    /// Public validator verification: checks every output's zero-knowledge range proof AND
    /// verifies homomorphic balance conservation `sum(C_in) - sum(C_out) - fee*B == r_excess*H`.
    #[must_use]
    pub fn verify(&self) -> bool {
        if self.inputs.is_empty() || self.outputs.is_empty() {
            return false;
        }
        // Inputs are not range-proved here; refuse any carrying a torsion component (XCR-20).
        // Outputs are checked inside `RangeProof64::verify`.
        if !self.inputs.iter().all(PedersenCommitment::is_torsion_free) {
            return false;
        }
        for (commit, range_proof) in &self.outputs {
            if !range_proof.verify(commit) {
                return false;
            }
        }

        let mut sum_in = EdwardsPoint::identity();
        for c in &self.inputs {
            sum_in = sum_in + c.0;
        }
        let mut sum_out = EdwardsPoint::identity();
        for (c, _) in &self.outputs {
            sum_out = sum_out + c.0;
        }

        let fee_pt = EdwardsPoint::mul_basepoint_ct(&scalar_from_u128(self.public_fee.bits()));
        let excess_pt = sum_in - sum_out - fee_pt;

        let Some(excess_s) = Scalar::from_canonical_bytes(&self.excess_response.0) else {
            return false;
        };
        let Some(r_pt) = EdwardsPoint::from_bytes_torsion_free(&self.excess_nonce_point) else {
            return false;
        };
        let Some(io_digest) = ct_io_transcript_digest(&self.inputs, &self.outputs) else {
            return false;
        };
        let e = Scalar::hash_from_parts(
            "XCR.ZK.CT_EXCESS_CHAL.V1",
            &[
                &excess_pt.to_bytes(),
                &self.excess_nonce_point,
                &self.public_fee.bits().to_le_bytes(),
                &io_digest,
            ],
        );

        #[cfg(feature = "std")]
        let h_tbl = EdwardsPoint::pedersen_h_table();
        #[cfg(not(feature = "std"))]
        let h_tbl_owned =
            xcr_crypto::PrecomputedPointTable::new(&EdwardsPoint::pedersen_generator_h());
        #[cfg(not(feature = "std"))]
        let h_tbl = &h_tbl_owned;
        EdwardsPoint::vartime_multiscalar_mul_with_tables(&[(excess_s, h_tbl)], &[(-e, excess_pt)])
            == r_pt
    }

    /// Domain-fenced verification (`[M-04]`): rejects any Mainnet / PQ-L1 / consensus domain with
    /// `Err(PedersenDomainError::ProhibitedPqL1Domain)` before verifying the Pedersen balance proof.
    pub fn verify_in_domain(&self, domain: &str) -> Result<bool, crate::PedersenDomainError> {
        crate::verify_rejects_pq_l1_domain(domain)?;
        Ok(self.verify())
    }

    /// Chain-fenced verification (`[M-04]`): rejects Mainnet / PQ-L1 [`xcr_primitives::ChainDomain`]s
    /// with `Err(PedersenDomainError::ProhibitedPqL1Domain)` so Pedersen commitments can never be
    /// activated silently on L1 consensus.
    pub fn verify_for_chain(
        &self,
        chain: &xcr_primitives::ChainDomain,
    ) -> Result<bool, crate::PedersenDomainError> {
        crate::assert_not_mainnet_l1(chain)?;
        Ok(self.verify())
    }

    /// Fail-closed boolean verification under a caller-supplied domain string (`[M-04]`):
    /// always returns `false` on any Mainnet / PQ-L1 / consensus domain, even for a mathematically
    /// valid Curve25519 proof.
    #[must_use]
    pub fn verify_rejects_pq_l1_domain(&self, domain: &str) -> bool {
        self.verify_in_domain(domain).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::borromean_range::RangeProof64;

    #[test]
    fn confidential_transfer_binds_inputs_outputs_and_rejects_non_canonical_scalars() {
        let b1 = Scalar::hash_from_parts("TEST.CT.BIND", &[b"in1"]);
        let b2 = Scalar::hash_from_parts("TEST.CT.BIND", &[b"in2"]);
        let ct = ConfidentialTransferProof::create(
            &[(Amount::from_bits(120), b1), (Amount::from_bits(80), b2)],
            &[(Amount::from_bits(110), 8), (Amount::from_bits(80), 8)],
            Amount::from_bits(10),
            &[0x5a; 32],
        )
        .unwrap();
        assert!(ct.verify());

        // Reordering inputs preserves `sum(C_in)` and `excess_pt`, but MUST fail verification:
        let mut swapped_in = ct.clone();
        swapped_in.inputs.swap(0, 1);
        assert!(!swapped_in.verify());

        // Reordering outputs preserves `sum(C_out)` and `excess_pt`, but MUST fail verification:
        let mut swapped_out = ct.clone();
        swapped_out.outputs.swap(0, 1);
        assert!(!swapped_out.verify());

        // Injecting a matched `(C*, rp*)` into BOTH inputs and outputs (`C* - C* == O`) MUST fail:
        let b_star = Scalar::hash_from_parts("TEST.CT.BIND", &[b"star"]);
        let (c_star, rp_star) =
            RangeProof64::prove(Amount::from_bits(42), b_star, 8, &[0x99; 32]).unwrap();
        let mut injected = ct.clone();
        injected.inputs.push(c_star);
        injected.outputs.push((c_star, rp_star));
        assert!(!injected.verify());

        // Non-canonical `Scalar([0xff; 32])` (`>= l`) in excess_response or range proof MUST fail:
        let mut non_canon_excess = ct.clone();
        non_canon_excess.excess_response = Scalar([0xff; 32]);
        assert!(!non_canon_excess.verify());

        let mut non_canon_bit_s0 = ct.clone();
        non_canon_bit_s0.outputs[0].1.bits[0].s0 = Scalar([0xff; 32]);
        assert!(!non_canon_bit_s0.verify());

        // Hedged Schnorr excess nonce must NOT repeat if the same `entropy_seed` is reused
        // across transfers with different statements/fees:
        let ct_alt_fee = ConfidentialTransferProof::create(
            &[(Amount::from_bits(120), b1), (Amount::from_bits(80), b2)],
            &[(Amount::from_bits(105), 8), (Amount::from_bits(80), 8)],
            Amount::from_bits(15),
            &[0x5a; 32],
        )
        .unwrap();
        assert!(ct_alt_fee.verify());
        assert_ne!(ct.excess_nonce_point, ct_alt_fee.excess_nonce_point);
    }

    #[test]
    fn create_with_blinds_returns_matching_output_blindings() {
        let b_in = Scalar::hash_from_parts("TEST.CT.BLIND", &[b"in"]);
        let (proof, blinds) = ConfidentialTransferProof::create_with_blinds(
            &[(Amount::from_bits(200), b_in)],
            &[(Amount::from_bits(120), 8), (Amount::from_bits(70), 8)],
            Amount::from_bits(10),
            &[0x33; 32],
        )
        .unwrap();
        assert!(proof.verify());
        assert_eq!(blinds.len(), 2);
        assert_eq!(
            proof.outputs[0].0,
            PedersenCommitment::commit(Amount::from_bits(120), blinds[0])
        );
        assert_eq!(
            proof.outputs[1].0,
            PedersenCommitment::commit(Amount::from_bits(70), blinds[1])
        );
    }

    #[test]
    fn create_with_blinds_hedges_output_blinds_against_entropy_seed_reuse() {
        let b1 = Scalar::hash_from_parts("TEST.CT.HEDGE", &[b"in1"]);
        let b2 = Scalar::hash_from_parts("TEST.CT.HEDGE", &[b"in2"]);
        let reused_seed = [0x5a; 32];

        // 1. Different fee & one output changed; second output amount (80) stays identical.
        let (ct_a, blinds_a) = ConfidentialTransferProof::create_with_blinds(
            &[(Amount::from_bits(120), b1), (Amount::from_bits(80), b2)],
            &[(Amount::from_bits(110), 8), (Amount::from_bits(80), 8)],
            Amount::from_bits(10),
            &reused_seed,
        )
        .unwrap();
        let (ct_b, blinds_b) = ConfidentialTransferProof::create_with_blinds(
            &[(Amount::from_bits(120), b1), (Amount::from_bits(80), b2)],
            &[(Amount::from_bits(105), 8), (Amount::from_bits(80), 8)],
            Amount::from_bits(15),
            &reused_seed,
        )
        .unwrap();
        assert!(ct_a.verify() && ct_b.verify());
        assert_ne!(blinds_a[0], blinds_b[0]);
        assert_ne!(blinds_a[1], blinds_b[1]);
        // Equal output amounts (80) must NOT produce identical commitments under seed reuse.
        assert_ne!(ct_a.outputs[1].0, ct_b.outputs[1].0);

        // 2. Same inputs and fee, different output split: output 0 (amount 100) must still differ.
        let (ct_c, blinds_c) = ConfidentialTransferProof::create_with_blinds(
            &[(Amount::from_bits(200), b1)],
            &[(Amount::from_bits(100), 8), (Amount::from_bits(90), 8)],
            Amount::from_bits(10),
            &reused_seed,
        )
        .unwrap();
        let (ct_d, blinds_d) = ConfidentialTransferProof::create_with_blinds(
            &[(Amount::from_bits(200), b1)],
            &[
                (Amount::from_bits(100), 8),
                (Amount::from_bits(50), 8),
                (Amount::from_bits(40), 8),
            ],
            Amount::from_bits(10),
            &reused_seed,
        )
        .unwrap();
        assert!(ct_c.verify() && ct_d.verify());
        assert_ne!(blinds_c[0], blinds_d[0]);
        assert_ne!(ct_c.outputs[0].0, ct_d.outputs[0].0);

        // 3. Different input blinding with identical amounts and fee must also yield distinct blinds.
        let (ct_e, blinds_e) = ConfidentialTransferProof::create_with_blinds(
            &[(Amount::from_bits(200), b2)],
            &[(Amount::from_bits(100), 8), (Amount::from_bits(90), 8)],
            Amount::from_bits(10),
            &reused_seed,
        )
        .unwrap();
        assert!(ct_e.verify());
        assert_ne!(blinds_c[0], blinds_e[0]);
        assert_ne!(ct_c.outputs[0].0, ct_e.outputs[0].0);
    }

    #[test]
    fn confidential_transfer_rejects_pq_l1_and_mainnet_domains() {
        let b_in = Scalar::hash_from_parts("TEST.CT.L1GUARD", &[b"in"]);
        let proof = ConfidentialTransferProof::create(
            &[(Amount::from_bits(200), b_in)],
            &[(Amount::from_bits(120), 8), (Amount::from_bits(70), 8)],
            Amount::from_bits(10),
            &[0x44; 32],
        )
        .unwrap();
        const { assert!(ConfidentialTransferProof::DEPRECATED_CLASSICAL_ONLY) };
        assert!(proof.verify());

        let mainnet = xcr_primitives::ChainDomain::new(
            "xcr-mainnet-2027",
            xcr_primitives::Hash32([0x11; 32]),
        );
        assert_eq!(
            proof.verify_for_chain(&mainnet),
            Err(crate::PedersenDomainError::ProhibitedPqL1Domain)
        );
        assert_eq!(
            proof.verify_in_domain("XCR.PQ.L1.TRANSFER.V1"),
            Err(crate::PedersenDomainError::ProhibitedPqL1Domain)
        );
        assert!(!proof.verify_rejects_pq_l1_domain("xcr-mainnet-2027"));
        assert!(!proof.verify_rejects_pq_l1_domain("xcr.l1.consensus"));
        assert!(!proof.verify_rejects_pq_l1_domain(""));

        let classical_ui = xcr_primitives::ChainDomain::new(
            "xcr-classical-auditor-offchain",
            xcr_primitives::Hash32([0x22; 32]),
        );
        assert_eq!(proof.verify_for_chain(&classical_ui), Ok(true));
        assert_eq!(
            proof.verify_in_domain("xcr.classical.ui.receipt.v1"),
            Ok(true)
        );
        assert!(proof.verify_rejects_pq_l1_domain("xcr.classical.ui.receipt.v1"));
    }
}
