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

//! Borromean 2-ring bit-decomposition non-interactive zero-knowledge range proofs (`BitOrProof`,
//! `RangeProof64`).

use alloc::vec::Vec;
use xcr_crypto::{EdwardsPoint, Scalar};
use xcr_primitives::Amount;

use crate::pedersen::PedersenCommitment;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitOrProof {
    pub bit_commitment: [u8; 32],
    pub e0: Scalar,
    pub s0: Scalar,
    pub s1: Scalar,
}

#[inline]
fn ct_select_scalar(a: Scalar, b: Scalar, bit: u8) -> Scalar {
    let mask = bit.wrapping_neg();
    let mut out = [0u8; 32];
    for j in 0..32 {
        out[j] = a.0[j] ^ (mask & (a.0[j] ^ b.0[j]));
    }
    Scalar(out)
}

struct RangeProverSecrets {
    total_blinding: Scalar,
    r_bits: [Scalar; 64],
    weighted_tail: Scalar,
    ks: [Scalar; 64],
    fake_ss: [Scalar; 64],
}

impl RangeProverSecrets {
    fn new(total_blinding: Scalar) -> Self {
        Self {
            total_blinding,
            r_bits: [Scalar::ZERO; 64],
            weighted_tail: Scalar::ZERO,
            ks: [Scalar::ZERO; 64],
            fake_ss: [Scalar::ZERO; 64],
        }
    }

    fn zeroize_all(&mut self) {
        xcr_crypto::zeroize_bytes(&mut self.total_blinding.0);
        xcr_crypto::zeroize_bytes(&mut self.weighted_tail.0);
        for s in &mut self.r_bits {
            xcr_crypto::zeroize_bytes(&mut s.0);
        }
        for s in &mut self.ks {
            xcr_crypto::zeroize_bytes(&mut s.0);
        }
        for s in &mut self.fake_ss {
            xcr_crypto::zeroize_bytes(&mut s.0);
        }
    }
}

impl Drop for RangeProverSecrets {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

/// Zero-knowledge range proof attesting `amount in [0, 2^bit_width)` (`bit_width <= 64`)
/// for a `PedersenCommitment`.
///
/// # Quantum-Inflation L1 Prohibition (`[M-04]`)
///
/// Classical Curve25519 Pedersen primitive; **FORBIDDEN** on post-quantum L1 Mainnet consensus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeProof64 {
    pub bit_width: u8,
    pub bits: Vec<BitOrProof>,
}

impl RangeProof64 {
    /// Explicit marker that Borromean Pedersen range proofs are classical-only and prohibited on
    /// post-quantum L1 consensus (`[M-04]`).
    pub const DEPRECATED_CLASSICAL_ONLY: bool = crate::DEPRECATED_CLASSICAL_ONLY;

    /// Generates a zero-knowledge range proof for `amount < 2^bit_width` (`1 <= bit_width <= 64`).
    pub fn prove(
        amount: Amount,
        total_blinding: Scalar,
        bit_width: u8,
        entropy_seed: &[u8; 32],
    ) -> Option<(PedersenCommitment, Self)> {
        if !(1..=64).contains(&bit_width) {
            return None;
        }
        let val = u64::try_from(amount.bits()).ok()?;
        if bit_width < 64 && (val >> bit_width) != 0 {
            return None;
        }

        let b_gen = EdwardsPoint::basepoint_b();
        let total_commitment = PedersenCommitment::commit(amount, total_blinding);
        let total_bytes = total_commitment.to_bytes();

        let width = bit_width as usize;
        let mut secrets = RangeProverSecrets::new(total_blinding);
        for (i, r_slot) in secrets.r_bits[..width].iter_mut().enumerate().skip(1) {
            *r_slot = Scalar::hash_from_parts(
                "XCR.ZK.RANGE_BIT_BLIND.V1",
                &[entropy_seed, &total_bytes, &(i as u8).to_le_bytes()],
            );
            let two_pow_i = Scalar::from_u64(1u64 << i);
            secrets.weighted_tail = secrets.weighted_tail + (two_pow_i * *r_slot);
        }
        // Choose `r_0 = total_blinding - sum_{i=1..w-1} 2^i * r_i (mod l)` so `sum_{i=0..w-1} 2^i * C_i == C`!
        secrets.r_bits[0] = secrets.total_blinding - secrets.weighted_tail;

        // 1. Constant-time bit commitments `C_i = b_i * B + r_i * H` + batch Z-inversion:
        let mut ci_pts = [EdwardsPoint::identity(); 64];
        for (i, (ci_slot, ri)) in ci_pts[..width]
            .iter_mut()
            .zip(secrets.r_bits[..width].iter())
            .enumerate()
        {
            let bit = (val >> i) & 1;
            let rh = EdwardsPoint::mul_pedersen_h_ct(ri);
            let b_plus_rh = b_gen + rh;
            *ci_slot = EdwardsPoint::ct_select(&rh, &b_plus_rh, bit);
        }
        let ci_bytes_all = EdwardsPoint::batch_to_bytes(&ci_pts[..width]);

        // 2. Real-branch nonces `k_i * H` + batch Z-inversion:
        let mut k_pts = [EdwardsPoint::identity(); 64];
        for (i, ci_bytes) in ci_bytes_all.iter().enumerate() {
            let idx_bytes = (i as u8).to_le_bytes();
            secrets.ks[i] = Scalar::hash_from_parts(
                "XCR.ZK.RANGE_NONCE.V1",
                &[entropy_seed, ci_bytes, &idx_bytes, b"k"],
            );
            secrets.fake_ss[i] = Scalar::hash_from_parts(
                "XCR.ZK.RANGE_NONCE.V1",
                &[entropy_seed, ci_bytes, &idx_bytes, b"fake_s"],
            );
            k_pts[i] = EdwardsPoint::mul_pedersen_h_ct(&secrets.ks[i]);
        }
        let k_bytes_all = EdwardsPoint::batch_to_bytes(&k_pts[..width]);

        // 3. Simulated-branch points + batch Z-inversion (branchless on secret `bit`):
        let mut e_firsts = [Scalar::ZERO; 64];
        let mut second_pts = [EdwardsPoint::identity(); 64];
        for (i, (ci_bytes, k_bytes)) in ci_bytes_all.iter().zip(k_bytes_all.iter()).enumerate() {
            let bit = ((val >> i) & 1) as u8;
            let idx_byte = [i as u8];
            let mut dom_first = *b"XCR.ZK.AOS_E1.V1";
            dom_first[12] ^= bit; // '1' when bit==0, '0' when bit==1
            let dom_str = core::str::from_utf8(&dom_first).ok()?;
            let e_first =
                Scalar::hash_from_parts(dom_str, &[&total_bytes, &idx_byte, ci_bytes, k_bytes]);
            e_firsts[i] = e_first;
            let c_minus_b = ci_pts[i] - b_gen;
            let target_pt = EdwardsPoint::ct_select(&c_minus_b, &ci_pts[i], bit as u64);
            second_pts[i] =
                EdwardsPoint::mul_pedersen_h_ct(&secrets.fake_ss[i]) - (e_first * &target_pt);
        }
        let second_bytes_all = EdwardsPoint::batch_to_bytes(&second_pts[..width]);

        // 4. Close the AOS ring in constant time:
        let mut proofs = Vec::with_capacity(width);
        for (i, (ci_bytes, second_bytes)) in
            ci_bytes_all.iter().zip(second_bytes_all.iter()).enumerate()
        {
            let bit = ((val >> i) & 1) as u8;
            let idx_byte = [i as u8];
            let mut dom_second = *b"XCR.ZK.AOS_E0.V1";
            dom_second[12] ^= bit; // '0' when bit==0, '1' when bit==1
            let dom_str = core::str::from_utf8(&dom_second).ok()?;
            let e_second = Scalar::hash_from_parts(
                dom_str,
                &[&total_bytes, &idx_byte, ci_bytes, second_bytes],
            );
            let mut real_s = secrets.ks[i] + (e_second * secrets.r_bits[i]);
            let e0 = ct_select_scalar(e_second, e_firsts[i], bit);
            let s0 = ct_select_scalar(real_s, secrets.fake_ss[i], bit);
            let s1 = ct_select_scalar(secrets.fake_ss[i], real_s, bit);
            xcr_crypto::zeroize_bytes(&mut real_s.0);

            proofs.push(BitOrProof {
                bit_commitment: ci_bytes_all[i],
                e0,
                s0,
                s1,
            });
        }

        drop(secrets);
        Some((
            total_commitment,
            Self {
                bit_width,
                bits: proofs,
            },
        ))
    }

    /// Verifies both bit-wise AOS zero-knowledge proofs AND homomorphic reconstruction of `commitment`.
    #[must_use]
    pub fn verify(&self, commitment: &PedersenCommitment) -> bool {
        let width = self.bit_width as usize;
        if !(1..=64).contains(&self.bit_width) || self.bits.len() != width {
            return false;
        }

        if !commitment.is_torsion_free() {
            return false;
        }

        let b_gen = EdwardsPoint::basepoint_b();
        #[cfg(feature = "std")]
        let h_tbl = EdwardsPoint::pedersen_h_table();
        #[cfg(not(feature = "std"))]
        let h_tbl_owned =
            xcr_crypto::PrecomputedPointTable::new(&EdwardsPoint::pedersen_generator_h());
        #[cfg(not(feature = "std"))]
        let h_tbl = &h_tbl_owned;
        let total_bytes = commitment.to_bytes();

        let mut ci_pts = [EdwardsPoint::identity(); 64];
        let mut r0_pts = [EdwardsPoint::identity(); 64];
        for (i, bp) in self.bits.iter().enumerate() {
            let (Some(e0), Some(s0), Some(_s1)) = (
                Scalar::from_canonical_bytes(&bp.e0.0),
                Scalar::from_canonical_bytes(&bp.s0.0),
                Scalar::from_canonical_bytes(&bp.s1.0),
            ) else {
                return false;
            };
            let Some(ci_pt) = EdwardsPoint::from_bytes_torsion_free(&bp.bit_commitment) else {
                return false;
            };
            ci_pts[i] = ci_pt;
            r0_pts[i] =
                EdwardsPoint::vartime_multiscalar_mul_with_tables(&[(s0, h_tbl)], &[(-e0, ci_pt)]);
        }
        let r0_bytes_all = EdwardsPoint::batch_to_bytes(&r0_pts[..width]);

        let mut r1_pts = [EdwardsPoint::identity(); 64];
        for (i, bp) in self.bits.iter().enumerate() {
            let idx_byte = [i as u8];
            let e1 = Scalar::hash_from_parts(
                "XCR.ZK.AOS_E1.V1",
                &[
                    &total_bytes,
                    &idx_byte,
                    &bp.bit_commitment,
                    &r0_bytes_all[i],
                ],
            );
            let c_minus_b = ci_pts[i] - b_gen;
            r1_pts[i] = EdwardsPoint::vartime_multiscalar_mul_with_tables(
                &[(bp.s1, h_tbl)],
                &[(-e1, c_minus_b)],
            );
        }
        let r1_bytes_all = EdwardsPoint::batch_to_bytes(&r1_pts[..width]);

        for (i, bp) in self.bits.iter().enumerate() {
            let idx_byte = [i as u8];
            let expected_e0 = Scalar::hash_from_parts(
                "XCR.ZK.AOS_E0.V1",
                &[
                    &total_bytes,
                    &idx_byte,
                    &bp.bit_commitment,
                    &r1_bytes_all[i],
                ],
            );
            if expected_e0 != bp.e0 {
                return false;
            }
        }

        // Reverse Horner doubling (`sum_{i=0..width-1} 2^i * C_i` in `width - 1` doublings instead of `256 * width`):
        let mut reconstructed = ci_pts[width - 1];
        for i in (0..width - 1).rev() {
            reconstructed = reconstructed.double() + ci_pts[i];
        }

        reconstructed == commitment.0
    }

    /// Domain-fenced verification (`[M-04]`): rejects any Mainnet / PQ-L1 / consensus domain with
    /// `Err(PedersenDomainError::ProhibitedPqL1Domain)`.
    pub fn verify_in_domain(
        &self,
        commitment: &PedersenCommitment,
        domain: &str,
    ) -> Result<bool, crate::PedersenDomainError> {
        crate::verify_rejects_pq_l1_domain(domain)?;
        Ok(self.verify(commitment))
    }

    /// Fail-closed boolean verification under a domain string (`[M-04]`): returns `false` on any
    /// Mainnet / PQ-L1 / consensus domain.
    #[must_use]
    pub fn verify_rejects_pq_l1_domain(
        &self,
        commitment: &PedersenCommitment,
        domain: &str,
    ) -> bool {
        self.verify_in_domain(commitment, domain).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confidential_balance::ConfidentialTransferProof;

    fn legacy_range_prove(
        amount: Amount,
        total_blinding: Scalar,
        bit_width: u8,
        entropy_seed: &[u8; 32],
    ) -> Option<(PedersenCommitment, RangeProof64)> {
        if !(1..=64).contains(&bit_width) {
            return None;
        }
        let val = u64::try_from(amount.bits()).ok()?;
        if bit_width < 64 && (val >> bit_width) != 0 {
            return None;
        }
        let b_gen = EdwardsPoint::basepoint_b();
        let h_gen = EdwardsPoint::pedersen_generator_h();
        let total_commitment =
            PedersenCommitment((Scalar::from_u64(val) * &b_gen) + (total_blinding * &h_gen));
        let total_bytes = total_commitment.to_bytes();

        let width = bit_width as usize;
        let mut r_bits = vec![Scalar::ZERO; width];
        let mut weighted_tail = Scalar::ZERO;
        for (i, r_slot) in r_bits.iter_mut().enumerate().skip(1) {
            let ri = Scalar::hash_from_parts(
                "XCR.ZK.RANGE_BIT_BLIND.V1",
                &[entropy_seed, &total_bytes, &(i as u8).to_le_bytes()],
            );
            *r_slot = ri;
            weighted_tail = weighted_tail + (Scalar::from_u64(1u64 << i) * ri);
        }
        r_bits[0] = total_blinding - weighted_tail;

        let mut proofs = Vec::with_capacity(width);
        for (i, &ri) in r_bits.iter().enumerate() {
            let bit = ((val >> i) & 1) as u8;
            let ci_pt = if bit == 0 {
                ri * &h_gen
            } else {
                b_gen + (ri * &h_gen)
            };
            let ci_bytes = ci_pt.to_bytes();
            let k = Scalar::hash_from_parts(
                "XCR.ZK.RANGE_NONCE.V1",
                &[entropy_seed, &ci_bytes, &(i as u8).to_le_bytes(), b"k"],
            );
            let fake_s = Scalar::hash_from_parts(
                "XCR.ZK.RANGE_NONCE.V1",
                &[entropy_seed, &ci_bytes, &(i as u8).to_le_bytes(), b"fake_s"],
            );
            let idx_byte = [i as u8];
            let (e0, s0, s1) = if bit == 0 {
                let r0_pt = k * &h_gen;
                let e1 = Scalar::hash_from_parts(
                    "XCR.ZK.AOS_E1.V1",
                    &[&total_bytes, &idx_byte, &ci_bytes, &r0_pt.to_bytes()],
                );
                let r1_pt = (fake_s * &h_gen) - (e1 * &(ci_pt - b_gen));
                let e0 = Scalar::hash_from_parts(
                    "XCR.ZK.AOS_E0.V1",
                    &[&total_bytes, &idx_byte, &ci_bytes, &r1_pt.to_bytes()],
                );
                (e0, k + (e0 * ri), fake_s)
            } else {
                let r1_pt = k * &h_gen;
                let e0 = Scalar::hash_from_parts(
                    "XCR.ZK.AOS_E0.V1",
                    &[&total_bytes, &idx_byte, &ci_bytes, &r1_pt.to_bytes()],
                );
                let r0_pt = (fake_s * &h_gen) - (e0 * &ci_pt);
                let e1 = Scalar::hash_from_parts(
                    "XCR.ZK.AOS_E1.V1",
                    &[&total_bytes, &idx_byte, &ci_bytes, &r0_pt.to_bytes()],
                );
                (e0, fake_s, k + (e1 * ri))
            };
            proofs.push(BitOrProof {
                bit_commitment: ci_bytes,
                e0,
                s0,
                s1,
            });
        }
        Some((
            total_commitment,
            RangeProof64 {
                bit_width,
                bits: proofs,
            },
        ))
    }

    #[test]
    fn confidential_pedersen_range_proof_and_homomorphic_conservation() {
        let in_blind = Scalar::hash_from_parts("TEST", &[b"in-note-1"]);
        // With 12 decimals (1 XCR = 10^12 bits), 50 XCR = 50_000_000_000_000 bits (< 2^64).
        let in_amt = Amount::from_credits(50).unwrap();

        // Assert 100% bit-for-bit proof equivalence against legacy implementation:
        let (c_new, p_new) = RangeProof64::prove(in_amt, in_blind, 64, &[0x42; 32]).unwrap();
        let (c_old, p_old) = legacy_range_prove(in_amt, in_blind, 64, &[0x42; 32]).unwrap();
        assert_eq!(c_new.to_bytes(), c_old.to_bytes());
        assert_eq!(p_new, p_old);
        assert!(p_new.verify(&c_new));

        // Amounts >= 2^64 are cleanly rejected by RangeProof64:
        assert!(
            RangeProof64::prove(
                Amount::from_bits(u128::from(u64::MAX) + 1),
                in_blind,
                64,
                &[0x42; 32]
            )
            .is_none()
        );

        let out_recipient = Amount::from_chips(1_995).unwrap(); // 19.95 XCR
        let fee = Amount::from_chips(5).unwrap(); // 0.05 XCR
        let out_change = in_amt
            .checked_sub(out_recipient)
            .unwrap()
            .checked_sub(fee)
            .unwrap();

        // Use 64-bit range width to cover 12-decimal XCR amounts:
        let mut proof = ConfidentialTransferProof::create(
            &[(in_amt, in_blind)],
            &[(out_recipient, 64), (out_change, 64)],
            fee,
            &[0xab; 32],
        )
        .expect("balanced confidential transfer");
        assert!(proof.verify());

        // Tamper public fee by 1 bit (`10^-12 XCR`): homomorphic excess equation MUST fail!
        proof.public_fee = Amount::from_bits(fee.bits() - 1);
        assert!(!proof.verify());
    }

    /// XCR-20: commitments, AOS bit commitments and the excess nonce refuse small-order,
    /// mixed and non-canonical encodings.
    #[test]
    fn torsion_and_non_canonical_points_refused_at_every_decode_site() {
        use crate::torsion_vectors::{ORDER2, malleated, torsion_points};

        let blind = Scalar::hash_from_parts("TEST.XCR20", &[b"blind"]);
        let amt = Amount::from_bits(173);
        let (c, p) = RangeProof64::prove(amt, blind, 8, &[0x20; 32]).unwrap();
        assert!(p.verify(&c));

        // PedersenCommitment::from_bytes:
        assert_eq!(PedersenCommitment::from_bytes(&c.to_bytes()), Some(c));
        for bad in malleated(&c.to_bytes()) {
            assert!(PedersenCommitment::from_bytes(&bad).is_none());
        }
        // A commitment built in memory with a torsion component is refused by the verifier:
        for t in torsion_points() {
            assert!(!p.verify(&PedersenCommitment(c.0 + t)));
        }

        // AOS bit commitments (bit 0 and bit 1; `2 * T2 == O` so bit 1 + T2 keeps the
        // homomorphic reconstruction `sum 2^i C_i == C` intact):
        for i in [0usize, 1] {
            for bad in malleated(&p.bits[i].bit_commitment) {
                let mut forged = p.clone();
                forged.bits[i].bit_commitment = bad;
                assert!(!forged.verify(&c));
            }
        }

        // Confidential transfer with two inputs: adding the order-2 point to BOTH inputs leaves
        // `sum(C_in)` unchanged, so a cofactor-blind verifier would accept a second, distinct
        // byte encoding of the same transfer.
        let b1 = Scalar::hash_from_parts("TEST.XCR20", &[b"in1"]);
        let b2 = Scalar::hash_from_parts("TEST.XCR20", &[b"in2"]);
        let ct = ConfidentialTransferProof::create(
            &[(Amount::from_bits(100), b1), (Amount::from_bits(60), b2)],
            &[(Amount::from_bits(150), 8)],
            Amount::from_bits(10),
            &[0x21; 32],
        )
        .unwrap();
        assert!(ct.verify());
        let t2 = EdwardsPoint::from_bytes(&ORDER2).unwrap();
        let mut forged = ct.clone();
        forged.inputs[0] = PedersenCommitment(ct.inputs[0].0 + t2);
        forged.inputs[1] = PedersenCommitment(ct.inputs[1].0 + t2);
        assert_eq!(
            forged.inputs[0].0 + forged.inputs[1].0,
            ct.inputs[0].0 + ct.inputs[1].0
        );
        assert_ne!(forged.inputs[0].to_bytes(), ct.inputs[0].to_bytes());
        assert!(!forged.verify());
        // The same forgery cannot be decoded from bytes either:
        assert!(PedersenCommitment::from_bytes(&forged.inputs[0].to_bytes()).is_none());

        // Excess nonce:
        for bad in malleated(&ct.excess_nonce_point) {
            let mut forged = ct.clone();
            forged.excess_nonce_point = bad;
            assert!(!forged.verify());
        }
    }

    #[test]
    fn range_prover_secrets_zeroizes_all_secret_arrays() {
        let mut secrets = RangeProverSecrets::new(Scalar::from_u64(0x1234_5678));
        secrets.weighted_tail = Scalar::from_u64(0xdead_beef);
        for i in 0..64 {
            secrets.r_bits[i] = Scalar::from_u64((i as u64) + 1);
            secrets.ks[i] = Scalar::from_u64((i as u64) + 101);
            secrets.fake_ss[i] = Scalar::from_u64((i as u64) + 201);
        }
        secrets.zeroize_all();
        assert_eq!(secrets.total_blinding, Scalar::ZERO);
        assert_eq!(secrets.weighted_tail, Scalar::ZERO);
        assert!(secrets.r_bits.iter().all(|s| *s == Scalar::ZERO));
        assert!(secrets.ks.iter().all(|s| *s == Scalar::ZERO));
        assert!(secrets.fake_ss.iter().all(|s| *s == Scalar::ZERO));
    }
}
