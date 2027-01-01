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

//! Deterministic and hedged Schnorr signatures over twisted Edwards Curve25519 with SHA-256
//! challenges (`XCR.SCHNORR.*`).

use crate::constant_time::ct_eq_slice;
use crate::edwards25519::{EdwardsPoint, Scalar};

pub fn schnorr_sign(secret: &Scalar, pub_bytes: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut nonce_r = Scalar::hash_from_parts(
        "XCR.SCHNORR.NONCE.V1",
        &[secret.as_bytes(), pub_bytes, message],
    );
    let r_bytes = EdwardsPoint::mul_basepoint_ct(&nonce_r).to_bytes();
    let e = Scalar::hash_from_parts("XCR.SCHNORR.CHAL.V1", &[&r_bytes, pub_bytes, message]);
    let mut es = e * *secret;
    let s = nonce_r + es;
    crate::zeroize_bytes(&mut es.0);
    crate::zeroize_bytes(&mut nonce_r.0);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(s.as_bytes());
    sig
}

/// Produces a **hedged** 64-byte Curve25519 Schnorr signature mixing `secret`, `pub_bytes`,
/// `message`, and 32 bytes of fresh entropy (`aux_rand`).
///
/// Defends simultaneously against:
/// 1. **VM-snapshot / broken-RNG nonce reuse:** even if `aux_rand` repeats identically across two
///    different messages (`m1 != m2`), binding `secret` and `message` keeps `nonce_r` unique.
/// 2. **Physical fault-injection / Rowhammer glitches:** even if `message` is signed twice under a
///    transient fault, fresh `aux_rand` prevents differential nonce-cancellation key recovery.
pub fn schnorr_sign_hedged(
    secret: &Scalar,
    pub_bytes: &[u8; 32],
    message: &[u8],
    aux_rand: &[u8; 32],
) -> [u8; 64] {
    let mut nonce_r = Scalar::hash_from_parts(
        "XCR.SCHNORR.HEDGED.V1",
        &[secret.as_bytes(), pub_bytes, message, aux_rand],
    );
    let r_bytes = EdwardsPoint::mul_basepoint_ct(&nonce_r).to_bytes();
    let e = Scalar::hash_from_parts("XCR.SCHNORR.CHAL.V1", &[&r_bytes, pub_bytes, message]);
    let mut es = e * *secret;
    let s = nonce_r + es;
    crate::zeroize_bytes(&mut es.0);
    crate::zeroize_bytes(&mut nonce_r.0);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(s.as_bytes());
    sig
}

/// Verifies a 64-byte Curve25519 Schnorr signature (`s * B - e * PK == R`) via Straus MSM,
/// rejecting the identity point and any `pk` outside the prime-order subgroup (`!is_prime_order()`).
///
/// Because `B` and `pk` both have prime order `l`, `s * B - e * pk == R` implies `l * R == O`,
/// so rejecting `R == identity()` guarantees `R` has exact prime order `l` without a redundant
/// scalar multiplication by `l`.
#[must_use]
pub fn schnorr_verify(pub_bytes: &[u8; 32], message: &[u8], sig64: &[u8; 64]) -> bool {
    let Some(pk) = EdwardsPoint::from_bytes(pub_bytes) else {
        return false;
    };
    if !pk.is_prime_order() {
        return false;
    }
    schnorr_verify_with_prime_order_point(pub_bytes, pk, message, sig64)
}

/// Verifies a Schnorr signature against `pub_bytes` that has already been validated to be a
/// prime-order Edwards25519 point (e.g. inside `HybridKeyBundle::from_parts`).
pub(crate) fn schnorr_verify_validated_pk(
    pub_bytes: &[u8; 32],
    message: &[u8],
    sig64: &[u8; 64],
) -> bool {
    let Some(pk) = EdwardsPoint::from_bytes(pub_bytes) else {
        return false;
    };
    schnorr_verify_with_prime_order_point(pub_bytes, pk, message, sig64)
}

fn schnorr_verify_with_prime_order_point(
    pub_bytes: &[u8; 32],
    pk: EdwardsPoint,
    message: &[u8],
    sig64: &[u8; 64],
) -> bool {
    let mut r_arr = [0u8; 32];
    r_arr.copy_from_slice(&sig64[..32]);
    let mut s_arr = [0u8; 32];
    s_arr.copy_from_slice(&sig64[32..]);
    let Some(r_pt) = EdwardsPoint::from_bytes(&r_arr) else {
        return false;
    };
    if r_pt == EdwardsPoint::identity() {
        return false;
    }
    let Some(s) = Scalar::from_canonical_bytes(&s_arr) else {
        return false;
    };
    let e = Scalar::hash_from_parts("XCR.SCHNORR.CHAL.V1", &[&r_arr, pub_bytes, message]);
    #[cfg(feature = "std")]
    let b_tbl = EdwardsPoint::basepoint_table();
    #[cfg(not(feature = "std"))]
    let b_tbl_owned = crate::PrecomputedPointTable::new(&EdwardsPoint::basepoint_b());
    #[cfg(not(feature = "std"))]
    let b_tbl = &b_tbl_owned;
    let calc_r = EdwardsPoint::vartime_multiscalar_mul_with_tables(&[(s, b_tbl)], &[(-e, pk)]);
    ct_eq_slice(&calc_r.to_bytes(), &r_arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schnorr_verify_rejects_identity_public_key_and_identity_nonce() {
        let id_bytes = EdwardsPoint::identity().to_bytes();
        assert_eq!(id_bytes[0], 1);
        assert!(id_bytes[1..].iter().all(|&b| b == 0));

        // Keyless forgery `(pk = O, R = O, s = 0)` MUST return false:
        let mut zero_sig = [0u8; 64];
        zero_sig[..32].copy_from_slice(&id_bytes);
        assert!(!schnorr_verify(&id_bytes, b"arbitrary-msg", &zero_sig));

        // Keyless forgery `(pk = O, R = B, s = 1)` (prime-order R, identity PK) MUST return false:
        let mut one_sig = [0u8; 64];
        one_sig[..32].copy_from_slice(&EdwardsPoint::basepoint_b().to_bytes());
        one_sig[32] = 1;
        assert!(!schnorr_verify(&id_bytes, b"arbitrary-msg", &one_sig));

        // Valid prime-order PK with identity nonce `R = O` MUST return false:
        let sk = Scalar::from_u64(42);
        let pk_bytes = EdwardsPoint::mul_basepoint_ct(&sk).to_bytes();
        assert!(!schnorr_verify(&pk_bytes, b"arbitrary-msg", &zero_sig));
    }
}
