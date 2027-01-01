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

//! CAVP / ACVP / FIPS 140-inspired in-repo verification for Credits crypto.
//!
//! Inspired by NIST CAVP test method families (KAT / AFT, MCT, and FIPS 140 pairwise
//! consistency) and by fail-closed negative testing. This suite is **not** a NIST
//! certificate, does not talk to ACVTS, and must never be described as CAVP/CMVP
//! validation. See `docs/nist-crypto-verification.md` in the Project store for the mapping.
//!
//! Covered here (complements the dedicated FIPS 180/202/203/204 and Wycheproof files):
//! - SHA-256 boundary lengths + FIPS 180-4 example KATs (deterministic)
//! - Pairwise consistency (PCT-style) for ML-KEM-768, ML-DSA-65, Schnorr25519, X25519
//! - ChaCha20-Poly1305 wrong-key / truncated / malformed / empty-boundary
//! - Session-cipher wrong-key, truncated, replay, and deterministic seal replay
//! - Fail-closed decode for hybrid signatures and ML-KEM key lengths

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{
    EdwardsPoint, HybridKeyBundle, Keypair, ML_DSA_65, ML_KEM_512, ML_KEM_768, ML_KEM_1024, Scalar,
    SessionCipher, Signature, SignatureScheme, schnorr_sign, schnorr_verify, sha256, x25519,
    x25519_basepoint,
};
use xcr_primitives::Hash32;

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    assert_eq!(s.len(), 64);
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Known-answer / boundary (SHA-256) — complements fips180_nist_vectors.rs
// ---------------------------------------------------------------------------------------------

#[test]
fn sha256_fips1804_examples_and_boundary_lengths() {
    // FIPS 180-4 §B.1 / common SHS examples.
    assert_eq!(
        sha256(b""),
        hex32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        sha256(b"abc"),
        hex32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        hex32("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );

    // Boundary lengths around the 64-byte compression block and padding edge (56 bytes).
    for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 127, 128, 129, 1024, 1025] {
        let msg = vec![0x5au8; len];
        let one = sha256(&msg);
        let mut hasher = xcr_crypto::Sha256::new();
        // Uneven chunking must match one-shot (streaming / MCT-adjacent robustness).
        let mid = len / 3;
        hasher.update(&msg[..mid]);
        hasher.update(&msg[mid..]);
        assert_eq!(hasher.finalize(), one, "len={len}");
    }
}

// ---------------------------------------------------------------------------------------------
// Pairwise consistency (FIPS 140-3 / ISO-inspired PCT) — deterministic seeds
// ---------------------------------------------------------------------------------------------

#[test]
fn pairwise_consistency_ml_kem_768() {
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];
    let (ek, dk) = ML_KEM_768.keygen_internal(&d, &z);
    let (ss_enc, ct) = ML_KEM_768.encapsulate_internal(&ek, &m).expect("encaps");
    let ss_dec = ML_KEM_768.decapsulate(&dk, &ct).expect("decaps");
    assert_eq!(ss_enc, ss_dec);

    // Wrong ciphertext length is refused (fail-closed), not silently accepted.
    assert!(ML_KEM_768.decapsulate(&dk, &ct[..ct.len() - 1]).is_err());
    assert!(ML_KEM_768.decapsulate(&dk, &[]).is_err());

    // Truncated / extended encapsulation keys are refused by encapsulate_internal.
    assert!(
        ML_KEM_768
            .encapsulate_internal(&ek[..ek.len() - 1], &m)
            .is_err()
    );
    let mut long_ek = ek.clone();
    long_ek.push(0);
    assert!(ML_KEM_768.encapsulate_internal(&long_ek, &m).is_err());

    // All three parameter sets share the code path; PCT each with fixed seeds.
    for params in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
        let (ek, dk) = params.keygen_internal(&d, &z);
        let (ss_enc, ct) = params.encapsulate_internal(&ek, &m).expect(params.name);
        let ss_dec = params.decapsulate(&dk, &ct).expect(params.name);
        assert_eq!(ss_enc, ss_dec, "{}", params.name);
    }
}

#[test]
fn pairwise_consistency_ml_dsa_65() {
    let xi = [0x44u8; 32];
    let rnd = [0u8; 32]; // deterministic signing
    let (pk, sk) = ML_DSA_65.keygen_internal(&xi);
    let msg = b"XCR.PCT.ML-DSA-65.V1";
    let ctx = b"XCR.PCT";
    let sig = ML_DSA_65.sign(sk.as_bytes(), msg, ctx, &rnd).expect("sign");
    assert!(ML_DSA_65.verify(&pk, msg, ctx, &sig));
    assert!(!ML_DSA_65.verify(&pk, b"tampered", ctx, &sig));
    assert!(!ML_DSA_65.verify(&pk, msg, b"other-ctx", &sig));

    // Truncated / extended signatures fail closed.
    assert!(!ML_DSA_65.verify(&pk, msg, ctx, &sig[..sig.len() - 1]));
    let mut long = sig.clone();
    long.push(0);
    assert!(!ML_DSA_65.verify(&pk, msg, ctx, &long));

    // Wrong public key length fails closed.
    assert!(!ML_DSA_65.verify(&pk[..pk.len() - 1], msg, ctx, &sig));
}

#[test]
fn pairwise_consistency_schnorr25519_and_x25519() {
    // Deterministic Schnorr (not the OS-hedged Keypair::sign path): same secret ⇒ same sig.
    let secret = Scalar::hash_from_parts("XCR.PCT.SCHNORR.SEED.V1", &[b"seed-55"]);
    let pub_bytes = EdwardsPoint::mul_basepoint_ct(&secret).to_bytes();
    let msg = b"XCR.PCT.SCHNORR.V1";
    let sig = schnorr_sign(&secret, &pub_bytes, msg);
    let sig_again = schnorr_sign(&secret, &pub_bytes, msg);
    assert_eq!(sig, sig_again);
    assert!(schnorr_verify(&pub_bytes, msg, &sig));
    assert!(!schnorr_verify(&pub_bytes, b"wrong", &sig));

    // Account-path Keypair still verifies and refuses truncated / relabelled encodings.
    let mut kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x55; 32]);
    let pk = kp.public_key();
    let account_sig = kp.sign(msg);
    assert!(pk.verify(msg, &account_sig));
    let bytes = account_sig.to_bytes();
    assert!(Signature::from_bytes(&bytes[..bytes.len() - 1]).is_none());
    let mut relabelled = bytes.clone();
    relabelled[0] = SignatureScheme::HybridSchnorr25519MlDsa65 as u8;
    assert!(Signature::from_bytes(&relabelled).is_none());

    // X25519 ECDH pairwise: Alice/Bob share the same secret; wrong peer key differs.
    let alice = [0x66u8; 32];
    let bob = [0x77u8; 32];
    let alice_pub = x25519_basepoint(&alice);
    let bob_pub = x25519_basepoint(&bob);
    let ab = x25519(&alice, &bob_pub);
    let ba = x25519(&bob, &alice_pub);
    assert_eq!(ab, ba);
    let wrong = x25519(&alice, &x25519_basepoint(&[0x88; 32]));
    assert_ne!(ab, wrong);
}

// ---------------------------------------------------------------------------------------------
// AEAD negative / boundary (complements Wycheproof ChaCha20-Poly1305)
// ---------------------------------------------------------------------------------------------

#[test]
fn chacha20poly1305_wrong_key_truncated_and_boundaries() {
    let key = [0x9au8; 32];
    let wrong_key = [0x9bu8; 32];
    let nonce = [0x01u8; 12];
    let aad = b"XCR.AEAD.AAD";
    let mut data = b"payload-bytes".to_vec();
    let tag = seal_in_place(&key, &nonce, aad, &mut data);

    // Correct open.
    let mut good = data.clone();
    assert!(open_in_place(&key, &nonce, aad, &mut good, &tag));
    assert_eq!(good, b"payload-bytes");

    // Wrong key leaves ciphertext unchanged and refuses.
    let mut bad = data.clone();
    let before = bad.clone();
    assert!(!open_in_place(&wrong_key, &nonce, aad, &mut bad, &tag));
    assert_eq!(bad, before);

    // Wrong AAD / nonce / flipped tag bit refuse.
    let mut bad = data.clone();
    assert!(!open_in_place(&key, &nonce, b"other-aad", &mut bad, &tag));
    let mut other_nonce = nonce;
    other_nonce[0] ^= 1;
    let mut bad = data.clone();
    assert!(!open_in_place(&key, &other_nonce, aad, &mut bad, &tag));
    let mut flipped = tag;
    flipped[0] ^= 1;
    let mut bad = data.clone();
    assert!(!open_in_place(&key, &nonce, aad, &mut bad, &flipped));

    // Empty plaintext and empty AAD are valid boundaries.
    let mut empty = Vec::new();
    let empty_tag = seal_in_place(&key, &nonce, b"", &mut empty);
    assert!(empty.is_empty());
    assert!(open_in_place(&key, &nonce, b"", &mut empty, &empty_tag));
}

// ---------------------------------------------------------------------------------------------
// Session cipher: wrong-key, truncated, replay, deterministic seal
// ---------------------------------------------------------------------------------------------

#[test]
fn session_cipher_fail_closed_and_deterministic_replay() {
    let sid = Hash32::from_bytes([0xab; 32]);
    let tx_key = [0x11u8; 32];
    let rx_key = [0x22u8; 32];

    let mut tx_a = SessionCipher::new(sid, tx_key, rx_key);
    let mut tx_b = SessionCipher::new(sid, tx_key, rx_key);
    let pkt_a = tx_a.seal(b"hello-session");
    let pkt_b = tx_b.seal(b"hello-session");
    // Same keys + same starting nonce ⇒ identical ciphertext (deterministic replay).
    assert_eq!(pkt_a, pkt_b);

    let mut rx = SessionCipher::new(sid, rx_key, tx_key);
    assert_eq!(rx.open(&pkt_a).as_deref(), Some(&b"hello-session"[..]));
    // Replay of the same packet is refused.
    assert!(rx.open(&pkt_a).is_none());

    // Truncated / empty packets refuse.
    assert!(rx.open(&[]).is_none());
    assert!(rx.open(&pkt_b[..23]).is_none());

    // Wrong directional key refuses authentication.
    let mut wrong_rx = SessionCipher::new(sid, rx_key, [0x33; 32]);
    let mut tx = SessionCipher::new(sid, tx_key, rx_key);
    let pkt = tx.seal(b"auth-check");
    assert!(wrong_rx.open(&pkt).is_none());

    // Wrong session id (AAD) refuses.
    let other_sid = Hash32::from_bytes([0xcd; 32]);
    let mut other_rx = SessionCipher::new(other_sid, rx_key, tx_key);
    let mut tx = SessionCipher::new(sid, tx_key, rx_key);
    let pkt = tx.seal(b"sid-bound");
    assert!(other_rx.open(&pkt).is_none());
}

// ---------------------------------------------------------------------------------------------
// Fail-closed hybrid / ML-KEM structural decode
// ---------------------------------------------------------------------------------------------

#[test]
fn hybrid_and_ml_kem_structural_decode_fail_closed() {
    // Empty / truncated hybrid bundles never decode.
    assert!(HybridKeyBundle::from_bytes(&[]).is_none());
    assert!(HybridKeyBundle::from_bytes(&[0u8; 16]).is_none());

    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xce; 32]);
    let bundle = kp.hybrid_key_bundle().expect("hybrid").clone();
    let encoded = bundle.to_bytes();
    assert_eq!(
        HybridKeyBundle::from_bytes(&encoded).as_ref(),
        Some(&bundle)
    );
    assert!(HybridKeyBundle::from_bytes(&encoded[..encoded.len() - 1]).is_none());
    let mut long = encoded.clone();
    long.push(0);
    assert!(HybridKeyBundle::from_bytes(&long).is_none());

    // Hybrid signature truncated encodings refuse (scheme tag alone is not enough).
    let sig = kp.sign(b"pct-hybrid");
    let bytes = sig.to_bytes();
    assert!(Signature::from_bytes(&bytes[..1]).is_none());
    assert!(Signature::from_bytes(&bytes[..bytes.len() - 8]).is_none());

    // ML-KEM length checks refuse wrong-sized ciphertexts for every parameter set.
    for params in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
        let (ek, dk) = params.keygen_internal(&[1; 32], &[2; 32]);
        let (_ss, ct) = params.encapsulate_internal(&ek, &[3; 32]).unwrap();
        assert!(params.decapsulate(&dk, &ct[..0]).is_err());
        assert!(
            params
                .decapsulate(&dk, &ct[..ct.len().saturating_sub(1)])
                .is_err()
        );
        let mut long_ct = ct.clone();
        long_ct.push(0);
        assert!(params.decapsulate(&dk, &long_ct).is_err());
    }
}
