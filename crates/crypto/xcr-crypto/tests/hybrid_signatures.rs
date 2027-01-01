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

//! Hybrid Schnorr25519 + ML-DSA-65 account signatures (`docs/QUANTUM_READINESS.md` item 6, D2/D4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use xcr_crypto::{
    HYBRID_KEY_BUNDLE_BYTES, HYBRID_ML_DSA_CONTEXT, HYBRID_SIGNATURE_BYTES,
    HYBRID_SIGNATURE_WITH_KEY_BYTES, HybridKeyBundle, Keypair, ML_DSA_65, Signature,
    SignatureScheme, SpendSignatureError, verify_account_spend,
};

const HYBRID: SignatureScheme = SignatureScheme::HybridSchnorr25519MlDsa65;

fn hybrid_kp(seed_byte: u8) -> Keypair {
    Keypair::from_seed(HYBRID, [seed_byte; 32])
}

fn parts(sig: &Signature) -> ([u8; 64], Box<[u8]>, Option<Box<HybridKeyBundle>>) {
    match sig {
        Signature::Hybrid {
            sig64,
            ml_dsa_sig,
            key_bundle,
        } => (*sig64, ml_dsa_sig.clone(), key_bundle.clone()),
        other => panic!("expected a hybrid signature, got {other:?}"),
    }
}

#[test]
fn scheme_id_and_sizes_match_the_readiness_plan() {
    assert_eq!(HYBRID as u8, 4);
    assert_eq!(SignatureScheme::from_u8(4), Some(HYBRID));
    assert_eq!(HYBRID_KEY_BUNDLE_BYTES, 1_984);
    assert_eq!(HYBRID_SIGNATURE_BYTES, 3_375);
    assert_eq!(HYBRID_SIGNATURE_WITH_KEY_BYTES, 5_359);
}

#[test]
fn keys_are_deterministic_and_the_address_commits_to_the_bundle() {
    let a1 = hybrid_kp(7);
    let a2 = hybrid_kp(7);
    let b = hybrid_kp(8);
    let bundle = a1.hybrid_key_bundle().expect("hybrid key has a bundle");

    assert_eq!(a1.public_key(), a2.public_key());
    assert_eq!(a1.hybrid_key_bundle(), a2.hybrid_key_bundle());
    assert_ne!(a1.public_key(), b.public_key());

    let pk = a1.public_key();
    assert_eq!(pk.scheme, HYBRID);
    assert_eq!(pk.merkle_root, bundle.commitment());
    assert_eq!(a1.address(), pk.to_address());

    // Same seed, different scheme: unrelated keys and addresses.
    let account = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [7; 32]);
    assert_ne!(account.address(), a1.address());
    assert_ne!(
        account.public_key().merkle_root.as_bytes(),
        bundle.schnorr_public_key()
    );

    // Bundle encoding round-trips.
    let encoded = bundle.to_bytes();
    assert_eq!(encoded.len(), HYBRID_KEY_BUNDLE_BYTES);
    assert_eq!(HybridKeyBundle::from_bytes(&encoded).as_ref(), Some(bundle));

    // Non-hybrid keys expose no bundle and refuse to publish one.
    let mut account = account;
    assert!(account.hybrid_key_bundle().is_none());
    assert!(account.sign_publishing_key_bundle(b"x").is_none());
}

#[test]
fn first_spend_signature_publishes_the_bundle_and_verifies_alone() {
    let mut kp = hybrid_kp(1);
    let pk = kp.public_key();
    let msg = b"XCR fast transfer digest";

    let sig = kp.sign_publishing_key_bundle(msg).unwrap();
    let bytes = sig.to_bytes();
    assert_eq!(bytes.len(), HYBRID_SIGNATURE_WITH_KEY_BYTES);
    let decoded = Signature::from_bytes(&bytes).expect("decodes");
    assert_eq!(decoded, sig);
    assert_eq!(decoded.hybrid_key_bundle(), kp.hybrid_key_bundle());

    assert!(pk.verify(msg, &decoded));
    assert!(!pk.verify(b"a different message", &decoded));
}

#[test]
fn later_signatures_omit_the_bundle_and_need_it_from_chain_state() {
    let mut kp = hybrid_kp(2);
    let pk = kp.public_key();
    let bundle = kp.hybrid_key_bundle().unwrap().clone();
    let msg = b"second spend";

    let sig = kp.sign(msg);
    let bytes = sig.to_bytes();
    assert_eq!(bytes.len(), HYBRID_SIGNATURE_BYTES);
    let decoded = Signature::from_bytes(&bytes).unwrap();
    assert!(decoded.hybrid_key_bundle().is_none());

    // No key material available: must not verify.
    assert!(!pk.verify(msg, &decoded));
    // With the stored bundle it does.
    assert!(pk.verify_with_key_bundle(msg, &decoded, &bundle));
    assert!(!pk.verify_with_key_bundle(b"tampered", &decoded, &bundle));
}

#[test]
fn both_halves_are_required() {
    let mut kp = hybrid_kp(3);
    let pk = kp.public_key();
    let msg = b"both or nothing";
    let sig = kp.sign_publishing_key_bundle(msg).unwrap();
    assert!(pk.verify(msg, &sig));
    let (sig64, ml_dsa_sig, bundle) = parts(&sig);

    // Corrupt only the Schnorr half.
    let mut bad64 = sig64;
    bad64[40] ^= 0x01;
    let schnorr_broken = Signature::Hybrid {
        sig64: bad64,
        ml_dsa_sig: ml_dsa_sig.clone(),
        key_bundle: bundle.clone(),
    };
    assert!(!pk.verify(msg, &schnorr_broken));

    // Corrupt only the ML-DSA half.
    let mut bad_ml = ml_dsa_sig.to_vec();
    bad_ml[100] ^= 0x01;
    let ml_dsa_broken = Signature::Hybrid {
        sig64,
        ml_dsa_sig: bad_ml.into_boxed_slice(),
        key_bundle: bundle.clone(),
    };
    assert!(!pk.verify(msg, &ml_dsa_broken));

    // Valid halves taken from signatures over two different messages don't combine.
    let other = kp.sign(b"some other message");
    let (other64, other_ml, _) = parts(&other);
    let mixed_a = Signature::Hybrid {
        sig64: other64,
        ml_dsa_sig: ml_dsa_sig.clone(),
        key_bundle: bundle.clone(),
    };
    let mixed_b = Signature::Hybrid {
        sig64,
        ml_dsa_sig: other_ml,
        key_bundle: bundle,
    };
    assert!(!pk.verify(msg, &mixed_a));
    assert!(!pk.verify(msg, &mixed_b));
}

#[test]
fn signatures_are_bound_to_the_right_bundle_and_key() {
    let mut alice = hybrid_kp(10);
    let bob = hybrid_kp(11);
    let alice_pk = alice.public_key();
    let bob_pk = bob.public_key();
    let alice_bundle = alice.hybrid_key_bundle().unwrap().clone();
    let bob_bundle = bob.hybrid_key_bundle().unwrap().clone();
    let msg = b"pay 5 XCR";

    let sig = alice.sign(msg);
    // Wrong stored bundle for this account.
    assert!(!alice_pk.verify_with_key_bundle(msg, &sig, &bob_bundle));
    // Alice's signature is not Bob's.
    assert!(!bob_pk.verify_with_key_bundle(msg, &sig, &alice_bundle));
    assert!(!bob_pk.verify_with_key_bundle(msg, &sig, &bob_bundle));

    // An embedded bundle that disagrees with chain state is rejected.
    let (sig64, ml_dsa_sig, _) = parts(&sig);
    let lying = Signature::Hybrid {
        sig64,
        ml_dsa_sig,
        key_bundle: Some(Box::new(bob_bundle.clone())),
    };
    assert!(!alice_pk.verify(msg, &lying));
    assert!(!alice_pk.verify_with_key_bundle(msg, &lying, &alice_bundle));

    // An Account key with the same commitment bytes but another scheme never accepts it.
    let mut fake = alice_pk;
    fake.scheme = SignatureScheme::AccountSchnorr25519;
    let published = alice.sign_publishing_key_bundle(msg).unwrap();
    assert!(!fake.verify(msg, &published));
    assert!(!fake.verify_with_key_bundle(msg, &published, &alice_bundle));
}

#[test]
fn a_bare_schnorr_signature_cannot_pose_as_hybrid() {
    let mut kp = hybrid_kp(4);
    let pk = kp.public_key();
    let msg = b"downgrade attempt";
    let (sig64, _, _) = parts(&kp.sign(msg));

    // A 65-byte "scheme 4 + Schnorr" encoding is not a valid signature at all.
    let mut short = vec![HYBRID as u8];
    short.extend_from_slice(&sig64);
    assert!(Signature::from_bytes(&short).is_none());

    // Nor is a FastSchnorr value carrying the hybrid scheme tag.
    let downgraded = Signature::FastSchnorr {
        scheme: HYBRID,
        sig64,
    };
    assert!(!pk.verify(msg, &downgraded));
    assert!(!pk.verify_with_key_bundle(msg, &downgraded, kp.hybrid_key_bundle().unwrap()));
}

#[test]
fn malformed_encodings_are_rejected() {
    let mut kp = hybrid_kp(5);
    let with_key = kp.sign_publishing_key_bundle(b"m").unwrap().to_bytes();
    let without = kp.sign(b"m").to_bytes();
    let flag_at = HYBRID_SIGNATURE_BYTES - 1;

    for len in [0, 1, 65, 66, flag_at] {
        assert!(
            Signature::from_bytes(&without[..len]).is_none(),
            "len {len}"
        );
    }
    let mut extended = without.clone();
    extended.push(0);
    assert!(Signature::from_bytes(&extended).is_none());

    // Flag says "bundle follows" but none does, and vice versa.
    let mut bad_flag = without.clone();
    bad_flag[flag_at] = 1;
    assert!(Signature::from_bytes(&bad_flag).is_none());
    let mut bad_flag = with_key.clone();
    bad_flag[flag_at] = 0;
    assert!(Signature::from_bytes(&bad_flag).is_none());
    let mut bad_flag = without;
    bad_flag[flag_at] = 2;
    assert!(Signature::from_bytes(&bad_flag).is_none());

    // Truncated bundle.
    assert!(Signature::from_bytes(&with_key[..with_key.len() - 1]).is_none());

    // A bundle whose Schnorr key isn't a curve point.
    let mut bad_point = with_key;
    let schnorr_pk_at = HYBRID_SIGNATURE_BYTES;
    bad_point[schnorr_pk_at..schnorr_pk_at + 32].fill(0xff);
    assert!(Signature::from_bytes(&bad_point).is_none());
    assert!(HybridKeyBundle::from_parts([0xff; 32], &[0u8; 1_952]).is_none());
    assert!(HybridKeyBundle::from_parts([0u8; 32], &[0u8; 1_951]).is_none());
}

#[test]
fn ml_dsa_half_is_plain_fips_204_over_the_bound_message() {
    let mut kp = hybrid_kp(6);
    let bundle = kp.hybrid_key_bundle().unwrap().clone();
    let msg = b"interop";
    let sig = kp.sign(msg);
    let (sig64, ml_dsa_sig, _) = parts(&sig);

    let mut bound = bundle.commitment().as_bytes().to_vec();
    bound.extend_from_slice(&sig64);
    bound.extend_from_slice(msg);
    assert!(ML_DSA_65.verify(
        bundle.ml_dsa_public_key(),
        &bound,
        HYBRID_ML_DSA_CONTEXT,
        &ml_dsa_sig
    ));
    // The context string is part of what is signed.
    assert!(!ML_DSA_65.verify(bundle.ml_dsa_public_key(), &bound, b"", &ml_dsa_sig));

    // PQ strong unforgeability: swapping in a different valid Schnorr signature from the same
    // key over the same message MUST fail verification because ML-DSA commits to `sig64`.
    let (other_sig64, _, _) = parts(&kp.sign(msg));
    assert_ne!(sig64, other_sig64);
    let malleated = Signature::Hybrid {
        sig64: other_sig64,
        ml_dsa_sig,
        key_bundle: Some(Box::new(bundle.clone())),
    };
    assert!(!kp.public_key().verify(msg, &malleated));

    // Bounded LRU cache verification agrees with uncached verification.
    let cache = xcr_crypto::PreparedKeyCache::with_capacity(4);
    assert!(xcr_crypto::verify_hybrid_with_cache(
        &bundle, msg, &sig, &cache
    ));
    assert_eq!(cache.len(), 1);
    assert!(!xcr_crypto::verify_hybrid_with_cache(
        &bundle, msg, &malleated, &cache
    ));
}

/// Proves CLAIM-SAFE-27.
#[test]
fn hedged_signing_differs_per_call_but_always_verifies() {
    let mut kp = hybrid_kp(9);
    let pk = kp.public_key();
    let bundle = kp.hybrid_key_bundle().unwrap().clone();
    let s1 = kp.sign(b"same");
    let s2 = kp.sign(b"same");
    assert_ne!(
        s1, s2,
        "ML-DSA signing should be hedged with fresh OS randomness"
    );
    assert!(pk.verify_with_key_bundle(b"same", &s1, &bundle));
    assert!(pk.verify_with_key_bundle(b"same", &s2, &bundle));
}

#[test]
fn verify_account_spend_applies_the_d4_rule() {
    let mut alice = hybrid_kp(20);
    let bob = hybrid_kp(21);
    let pk = alice.public_key();
    let bundle = alice.hybrid_key_bundle().unwrap().clone();
    let msg = b"spend";
    let bare = alice.sign(msg);
    let published = alice.sign_publishing_key_bundle(msg).unwrap();

    // No bundle on record: only a publishing signature passes, and it hands back the bundle.
    assert_eq!(
        verify_account_spend(&pk, msg, &bare, None),
        Err(SpendSignatureError::KeyBundleRequired)
    );
    assert_eq!(
        verify_account_spend(&pk, msg, &published, None),
        Ok(Some(&bundle))
    );
    assert_eq!(
        verify_account_spend(&pk, b"other", &published, None),
        Err(SpendSignatureError::Invalid)
    );

    // Bundle on record: either form verifies and nothing new needs storing.
    assert_eq!(
        verify_account_spend(&pk, msg, &bare, Some(&bundle)),
        Ok(None)
    );
    assert_eq!(
        verify_account_spend(&pk, msg, &published, Some(&bundle)),
        Ok(None)
    );
    assert_eq!(
        verify_account_spend(&pk, msg, &bare, bob.hybrid_key_bundle()),
        Err(SpendSignatureError::Invalid)
    );

    // Non-hybrid accounts are unaffected.
    let mut account = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [22; 32]);
    let account_sig = account.sign(msg);
    assert_eq!(
        verify_account_spend(&account.public_key(), msg, &account_sig, None),
        Ok(None)
    );
    assert_eq!(
        verify_account_spend(&account.public_key(), msg, &bare, None),
        Err(SpendSignatureError::Invalid)
    );
}

/// `sig` with only its Schnorr half (`schnorr = true`) or only its ML-DSA-65 half broken.
fn with_one_half_broken(sig: &Signature, schnorr: bool) -> Signature {
    let (mut sig64, ml_dsa_sig, key_bundle) = parts(sig);
    let mut ml = ml_dsa_sig.to_vec();
    if schnorr {
        sig64[33] ^= 0x01;
    } else {
        ml[7] ^= 0x01;
    }
    Signature::Hybrid {
        sig64,
        ml_dsa_sig: ml.into_boxed_slice(),
        key_bundle,
    }
}

#[test]
fn every_account_path_needs_both_halves() {
    let mut kp = hybrid_kp(30);
    let pk = kp.public_key();
    let bundle = kp.hybrid_key_bundle().unwrap().clone();
    let msg = b"AND, never OR";
    let bare = kp.sign(msg);
    let published = kp.sign_publishing_key_bundle(msg).unwrap();
    assert!(pk.verify_with_key_bundle(msg, &bare, &bundle));
    assert_eq!(
        verify_account_spend(&pk, msg, &bare, Some(&bundle)),
        Ok(None)
    );
    assert!(verify_account_spend(&pk, msg, &published, None).is_ok());

    for schnorr in [true, false] {
        // Valid classical half with a broken ML-DSA-65 half, and the reverse, through every
        // way a node checks an account signature: embedded bundle, bundle from chain state,
        // and the D4 spend rule with and without a stored bundle.
        let bare_broken = with_one_half_broken(&bare, schnorr);
        let published_broken = with_one_half_broken(&published, schnorr);
        assert!(
            !pk.verify(msg, &published_broken),
            "schnorr broken: {schnorr}"
        );
        assert!(!pk.verify_with_key_bundle(msg, &bare_broken, &bundle));
        assert!(!pk.verify_with_key_bundle(msg, &published_broken, &bundle));
        assert_eq!(
            verify_account_spend(&pk, msg, &bare_broken, Some(&bundle)),
            Err(SpendSignatureError::Invalid)
        );
        assert_eq!(
            verify_account_spend(&pk, msg, &published_broken, None),
            Err(SpendSignatureError::Invalid)
        );
        // The broken signature also fails after an encode/decode round trip.
        let decoded = Signature::from_bytes(&published_broken.to_bytes()).unwrap();
        assert!(!pk.verify(msg, &decoded));
    }
}

#[test]
fn hybrid_ml_dsa_87_and_sig_suite_id_behave_as_specified() {
    use xcr_crypto::{
        HYBRID87_KEY_BUNDLE_BYTES, HYBRID87_SIGNATURE_BYTES, HYBRID87_SIGNATURE_WITH_KEY_BYTES,
        PreparedKeyCache, SigSuiteId,
    };

    assert_eq!(SigSuiteId::from_u8(0x01), Some(SigSuiteId::HybridMlDsa65));
    assert_eq!(SigSuiteId::from_u8(0x02), Some(SigSuiteId::HybridMlDsa87));
    assert_eq!(SigSuiteId::from_u8(0x03), Some(SigSuiteId::SlhDsaShake128s));
    assert_eq!(SigSuiteId::from_u8(0x04), Some(SigSuiteId::RpoXmss));
    assert_eq!(SigSuiteId::from_u8(0x05), Some(SigSuiteId::ReservedFnDsa));
    assert_eq!(
        SigSuiteId::from_u8(0x06),
        Some(SigSuiteId::P256WebAuthnSession)
    );
    assert_eq!(SigSuiteId::from_u8(0x07), Some(SigSuiteId::SlhDsaShake256s));
    assert_eq!(SigSuiteId::from_u8(0x08), None);
    assert!(SigSuiteId::HybridMlDsa65.is_root_pq_safe());
    assert!(SigSuiteId::HybridMlDsa87.is_root_pq_safe());
    assert!(SigSuiteId::SlhDsaShake128s.is_root_pq_safe());
    assert!(SigSuiteId::RpoXmss.is_root_pq_safe());
    assert!(SigSuiteId::SlhDsaShake256s.is_root_pq_safe());
    assert!(!SigSuiteId::ReservedFnDsa.is_root_pq_safe());
    assert!(!SigSuiteId::P256WebAuthnSession.is_root_pq_safe());
    assert!(SigSuiteId::SlhDsaShake128s.is_hash_based());
    assert!(SigSuiteId::RpoXmss.is_hash_based());
    assert!(SigSuiteId::SlhDsaShake256s.is_hash_based());
    assert!(!SigSuiteId::HybridMlDsa87.is_hash_based());
    assert!(SigSuiteId::P256WebAuthnSession.is_session_only());
    assert!(!SigSuiteId::SlhDsaShake256s.is_session_only());
    assert_eq!(
        SigSuiteId::SlhDsaShake256s.to_signature_scheme(),
        Some(SignatureScheme::SlhDsa256s)
    );
    assert_eq!(
        SignatureScheme::SlhDsa256s.sig_suite_id(),
        Some(SigSuiteId::SlhDsaShake256s)
    );

    assert!(SignatureScheme::SlhDsa.is_pq_safe());
    assert!(SignatureScheme::SlhDsa.is_post_lattice_safe());
    assert!(SignatureScheme::SlhDsa256s.is_pq_safe());
    assert!(SignatureScheme::SlhDsa256s.is_post_lattice_safe());
    assert!(SignatureScheme::HybridMlDsa87.is_pq_safe());
    assert!(!SignatureScheme::HybridMlDsa87.is_post_lattice_safe());
    assert!(!SignatureScheme::WotsPlusMerkle.is_pq_safe());

    // NIST Level-5 SLH-DSA-SHAKE-256s account suite dispatch (`SigSuiteId = 0x07`).
    let mut slh256 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x77; 32]);
    let slh256_pk = slh256.public_key();
    assert_eq!(slh256_pk.scheme(), SignatureScheme::SlhDsa256s);
    let raw_pk = slh256.slh_dsa_256s_public_key().unwrap();
    assert_eq!(slh256_pk, xcr_crypto::PublicKey::from_slh_dsa_256s(&raw_pk));
    let slh256_sig = slh256.sign(b"level5-post-lattice");
    let wire = slh256_sig.to_bytes();
    assert_eq!(wire[0], SignatureScheme::SlhDsa256s as u8);
    assert_eq!(wire.len(), 1 + xcr_crypto::SLH_DSA_256S_SIG_WITH_PK_BYTES);
    let decoded = Signature::from_bytes(&wire).unwrap();
    assert_eq!(decoded, slh256_sig);
    assert!(slh256_pk.verify(b"level5-post-lattice", &decoded));
    assert!(!slh256_pk.verify(b"tampered", &decoded));
    // Raw 29,792-byte signature verification with stored 64-byte public key + context separation.
    let raw_sig = &wire[1 + xcr_crypto::SLH_DSA_256S_PK_BYTES..];
    assert!(slh256_pk.verify_with_slh_dsa_256s_pk(b"level5-post-lattice", raw_sig, &raw_pk));
    assert!(xcr_crypto::verify_hash_signature(
        &raw_pk.to_bytes(),
        b"level5-post-lattice",
        raw_sig
    ));
    assert!(!raw_pk.verify(
        b"level5-post-lattice",
        xcr_crypto::SLH_DSA_ACCOUNT_CONTEXT,
        raw_sig
    ));
    // Re-tagging as SlhDsa (128s/128f) must fail decoding.
    let mut retagged = wire.clone();
    retagged[0] = SignatureScheme::SlhDsa as u8;
    assert!(Signature::from_bytes(&retagged).is_none());
    // Cloning stateless SlhDsa256s keypair works.
    assert!(slh256.try_clone().is_some());

    let mut kp = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x87; 32]);
    let pk = kp.public_key();
    let bundle = kp.hybrid_key_bundle87().unwrap().clone();
    assert_eq!(bundle.to_bytes().len(), HYBRID87_KEY_BUNDLE_BYTES);
    let pub_sig = kp.sign_publishing_key_bundle(b"cat5").unwrap();
    assert_eq!(pub_sig.to_bytes().len(), HYBRID87_SIGNATURE_WITH_KEY_BYTES);
    assert!(pk.verify(
        b"cat5",
        &Signature::from_bytes(&pub_sig.to_bytes()).unwrap()
    ));

    let bare = kp.sign(b"cat5");
    assert_eq!(bare.to_bytes().len(), HYBRID87_SIGNATURE_BYTES);
    let cache = PreparedKeyCache::with_capacity(4);
    assert!(pk.verify_with_key_bundle87(b"cat5", &bare, &bundle, Some(&cache)));
    assert!(!pk.verify_with_key_bundle87(b"other", &bare, &bundle, Some(&cache)));
}

#[test]
fn canonical_agile_signature_verifier_accepts_all_pq_suites_including_slh_dsa_256s() {
    use xcr_crypto::{
        AgileSigError, AgileStoredKey, MAX_AGILE_SIG_BYTES, PreparedKeyCache,
        SLH_DSA_256S_WIRE_SIG_BYTES, SlhDsaParams, sign_agile_envelope, verify_agile_signature,
        verify_agile_signature_bytes,
    };

    assert_eq!(MAX_AGILE_SIG_BYTES, 36_864);
    assert_eq!(SLH_DSA_256S_WIRE_SIG_BYTES, 29_857);

    let msg = b"bft-seal-vote|edge-relay-receipt|archival-revive|release-manifest";
    let cache = PreparedKeyCache::with_capacity(8);

    // 1. HybridSchnorr25519MlDsa65
    let mut h65 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
    let h65_env = sign_agile_envelope(&mut h65, msg).unwrap();
    assert!(verify_agile_signature(&h65.public_key(), msg, &h65_env));
    assert!(!verify_agile_signature(
        &h65.public_key(),
        b"tampered",
        &h65_env
    ));
    let h65_bare = h65.sign(msg).to_bytes();
    assert_eq!(
        verify_agile_signature_bytes(&h65.public_key(), msg, &h65_bare, None, None),
        Err(AgileSigError::KeyMaterialRequired)
    );
    assert_eq!(
        verify_agile_signature_bytes(
            &h65.public_key(),
            msg,
            &h65_bare,
            Some(AgileStoredKey::Hybrid65(h65.hybrid_key_bundle().unwrap())),
            Some(&cache),
        ),
        Ok(())
    );

    // 2. HybridMlDsa87
    let mut h87 = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x22; 32]);
    let h87_env = sign_agile_envelope(&mut h87, msg).unwrap();
    assert!(verify_agile_signature(&h87.public_key(), msg, &h87_env));
    let h87_bare = h87.sign(msg).to_bytes();
    assert_eq!(
        verify_agile_signature_bytes(
            &h87.public_key(),
            msg,
            &h87_bare,
            Some(AgileStoredKey::Hybrid87(h87.hybrid_key_bundle87().unwrap())),
            Some(&cache),
        ),
        Ok(())
    );

    // 3. SLH-DSA-SHAKE-128f (`0x03`)
    let mut slh128 = Keypair::from_slh_dsa_seed(SlhDsaParams::SHAKE_128F, [0x33; 48]);
    let slh128_env = sign_agile_envelope(&mut slh128, msg).unwrap();
    assert!(verify_agile_signature(
        &slh128.public_key(),
        msg,
        &slh128_env
    ));

    // 4. SLH-DSA-SHAKE-256s (`0x07`, 29,857 B self-contained + raw 29,792 B with stored key)
    let mut slh256 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x44; 32]);
    let slh256_env = sign_agile_envelope(&mut slh256, msg).unwrap();
    assert_eq!(slh256_env.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
    assert!(verify_agile_signature(
        &slh256.public_key(),
        msg,
        &slh256_env
    ));
    assert!(!verify_agile_signature(
        &slh256.public_key(),
        b"tampered",
        &slh256_env
    ));
    let raw_pk = slh256.slh_dsa_256s_public_key().unwrap();
    let raw_sig = &slh256_env[1 + xcr_crypto::SLH_DSA_256S_PK_BYTES..];
    assert_eq!(
        verify_agile_signature_bytes(
            &slh256.public_key(),
            msg,
            raw_sig,
            Some(AgileStoredKey::SlhDsa256s(&raw_pk)),
            None,
        ),
        Ok(())
    );

    // 5. Classical schemes and oversized payloads are strictly rejected.
    let mut classical = Keypair::from_seed(SignatureScheme::Ed25519, [0x55; 32]);
    assert_eq!(
        sign_agile_envelope(&mut classical, msg),
        Err(AgileSigError::UnsupportedScheme)
    );
    let oversized = vec![0u8; MAX_AGILE_SIG_BYTES + 1];
    assert_eq!(
        verify_agile_signature_bytes(&slh256.public_key(), msg, &oversized, None, None),
        Err(AgileSigError::TooLarge)
    );
}
