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

//! Freeze golden verify vectors for hybrid spend-auth **AND** policy.
//!
//! Classical-only material must not authorize a hybrid account spend. Vectors are regenerated
//! with [`Keypair::sign_hybrid_with_aux`] under fixed hedge inputs (seed `0x42…`, Schnorr aux
//! `0x11…`, ML-DSA OS rnd `0x22…`, message `XCR.FREEZE.HYBRID.AND.GOLDEN.V1`).

use xcr_crypto::{
    HYBRID_SPEND_AUTH_POLICY, HybridKeyBundle, Keypair, Signature, SignatureScheme,
    SpendSignatureError, verify_account_spend,
};
use xcr_primitives::Hash32;

const HYBRID: SignatureScheme = SignatureScheme::HybridSchnorr25519MlDsa65;
const SEED: [u8; 32] = [0x42; 32];
const SCHNORR_AUX: [u8; 32] = [0x11; 32];
const ML_RND: [u8; 32] = [0x22; 32];
const MSG: &[u8] = b"XCR.FREEZE.HYBRID.AND.GOLDEN.V1";

const PINNED_COMMITMENT: &[u8] = include_bytes!("vectors/hybrid_and_commitment.bin");
const PINNED_BUNDLE: &[u8] = include_bytes!("vectors/hybrid_and_bundle.bin");
const PINNED_PUBLISHED: &[u8] = include_bytes!("vectors/hybrid_and_published.sig");
const PINNED_BARE: &[u8] = include_bytes!("vectors/hybrid_and_bare.sig");

#[test]
fn hybrid_spend_auth_policy_is_and() {
    assert_eq!(HYBRID_SPEND_AUTH_POLICY, "AND");
}

#[test]
fn golden_hybrid_and_vectors_verify_and_classical_only_does_not_authorize() {
    let kp = Keypair::from_seed(HYBRID, SEED);
    let pk = kp.public_key();
    let bundle = kp.hybrid_key_bundle().expect("hybrid bundle");

    assert_eq!(pk.merkle_root.as_bytes(), PINNED_COMMITMENT);
    assert_eq!(bundle.to_bytes().as_slice(), PINNED_BUNDLE);
    assert_eq!(
        HybridKeyBundle::from_bytes(PINNED_BUNDLE).as_ref(),
        Some(bundle)
    );

    let regenerated_pub = kp
        .sign_hybrid_with_aux(MSG, &SCHNORR_AUX, &ML_RND, true)
        .expect("hybrid");
    let regenerated_bare = kp
        .sign_hybrid_with_aux(MSG, &SCHNORR_AUX, &ML_RND, false)
        .expect("hybrid");
    assert_eq!(regenerated_pub.to_bytes().as_slice(), PINNED_PUBLISHED);
    assert_eq!(regenerated_bare.to_bytes().as_slice(), PINNED_BARE);

    let published = Signature::from_bytes(PINNED_PUBLISHED).expect("published decodes");
    let bare = Signature::from_bytes(PINNED_BARE).expect("bare decodes");

    // Full hybrid AND verifies.
    assert!(pk.verify(MSG, &published));
    assert!(pk.verify_with_key_bundle(MSG, &bare, bundle));
    assert_eq!(
        verify_account_spend(&pk, MSG, &published, None),
        Ok(Some(bundle))
    );
    assert_eq!(
        verify_account_spend(&pk, MSG, &bare, Some(bundle)),
        Ok(None)
    );

    // Classical-only FastSchnorr carrying the hybrid scheme tag must not authorize.
    let Signature::Hybrid { sig64, .. } = &bare else {
        panic!("expected hybrid bare signature");
    };
    let classical_only = Signature::FastSchnorr {
        scheme: HYBRID,
        sig64: *sig64,
    };
    assert!(!pk.verify(MSG, &classical_only));
    assert!(!pk.verify_with_key_bundle(MSG, &classical_only, bundle));
    assert_eq!(
        verify_account_spend(&pk, MSG, &classical_only, Some(bundle)),
        Err(SpendSignatureError::Invalid)
    );

    // Truncated "scheme + Schnorr" encoding is not a hybrid signature at all.
    let mut short = vec![HYBRID as u8];
    short.extend_from_slice(sig64);
    assert!(Signature::from_bytes(&short).is_none());

    // Schnorr-only half of the golden (ML-DSA zeroed) fails AND verify.
    let Signature::Hybrid {
        sig64, key_bundle, ..
    } = published.clone()
    else {
        panic!("expected hybrid published signature");
    };
    let schnorr_only = Signature::Hybrid {
        sig64,
        ml_dsa_sig: vec![0u8; xcr_crypto::HYBRID_ML_DSA_SIG_BYTES].into_boxed_slice(),
        key_bundle,
    };
    assert!(!pk.verify(MSG, &schnorr_only));
    assert_eq!(
        verify_account_spend(&pk, MSG, &schnorr_only, None),
        Err(SpendSignatureError::Invalid)
    );

    // Commitment pin is the address-forming hash, not ZERO.
    assert_ne!(
        Hash32::from_bytes(PINNED_COMMITMENT.try_into().unwrap()),
        Hash32::ZERO
    );
}
