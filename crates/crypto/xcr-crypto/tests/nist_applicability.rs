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

//! NIST applicability map for `xcr-crypto`.
//!
//! This file records which NIST publications apply to code in this crate, and which
//! algorithms live here and are intentionally outside NIST. It does not re-run the ACVP or
//! CAVP suites. Those already run in `fips203_nist_vectors.rs`, `fips204_nist_vectors.rs`,
//! `fips202_nist_vectors.rs`, and `wycheproof_vectors.rs`.
//!
//! Each of those harnesses is pulled in with `include_str!`, and the test checks its first
//! line, so deleting the harness fails the build. Each vendored vector file is hashed with
//! this crate's SHA-256 and compared to the digest published in that directory's README, so
//! deleting or editing a vector file fails the test. The digests below are those README values.
//!
//! # FIPS 203 ML-KEM-768
//!
//! ACVP `keyGen` AFT, and `encapDecap` encapsulation AFT plus decapsulation VAL. Decapsulation
//! VAL includes implicit rejection of a modified ciphertext. The same two JSON files also carry
//! ML-KEM-512 and ML-KEM-1024, and `fips203_nist_vectors.rs` runs every case, including the
//! FIPS 203 §7.2 and §7.3 key checks. Official ML-KEM-768 keys and ciphertexts are 1,184 and
//! 1,088 bytes, so this file does not paste a known answer. It pins the files and calls the
//! public API once: encapsulate and decapsulate agree, and flipping one ciphertext byte returns
//! a different, stable secret (implicit rejection) instead of an error.
//!
//! # FIPS 204 ML-DSA-65
//!
//! ACVP `keyGen`, `sigGen`, and `sigVer`. `sigGen` is an exact-signature AFT, including the
//! rejection-path KATs: the published signature matches only when signing follows FIPS 204's
//! rejection-sampling retry. The same files also carry ML-DSA-44 and ML-DSA-87.
//! `fips204_nist_vectors.rs` runs those groups. HashML-DSA (`preHash`) is skipped there because
//! this crate does not implement pre-hashed signing. This file only pins the three JSON files
//! and the harness.
//!
//! # FIPS 202 SHA-3 / SHAKE
//!
//! NIST CAVP byte-oriented SHA3VS and SHAKEVS files: ShortMsg and LongMsg (AFT-style known
//! answers), Monte Carlo, and SHAKE VariableOut. `fips202_nist_vectors.rs` runs every record,
//! one-shot and streaming. This file pins those `.rsp` files and checks four short CAVP
//! ShortMsg answers through `shake128` and `shake256`: the empty message and the one-byte
//! message, for SHAKE128 (`Outputlen = 128`) and SHAKE256 (`Outputlen = 256`).
//!
//! # FIPS 180-4 SHA-256
//!
//! The empty message (`e3b0c442...`) and `"abc"` (`ba7816bf...`), the same two NIST vectors as
//! `sha256_matches_nist_vectors` in `src/tests.rs`, called here through `sha256`.
//!
//! # SP 800-186 / Wycheproof X25519
//!
//! X25519 is the RFC 7748 Diffie-Hellman function on Curve25519, the curve in SP 800-186.
//! `wycheproof_vectors.rs` runs every case in `tests/vectors/wycheproof/x25519_test.json`.
//! This file pins that JSON and the harness. It does not reimplement the cases.
//!
//! # Intentionally outside NIST
//!
//! These implementations are in this crate. They are not NIST algorithms, and nothing in this
//! file treats them as FIPS or SP 800 validations:
//!
//! - Argon2id (`argon2`) is RFC 9106.
//! - ChaCha20-Poly1305 (`chacha20poly1305`) is RFC 8439. `wycheproof_vectors.rs` already runs
//!   `chacha20_poly1305_test.json` for that RFC. That suite is not a NIST validation file, so
//!   it is not pinned here.
//! - Schnorr over edwards25519 (`schnorr25519`) is Credits' own signature. It is not Ed25519
//!   (RFC 8032) and it is not FIPS 186-5 EdDSA.
//! - The OS CSPRNG (`os_random`) takes its entropy from the operating system. SP 800-90B
//!   describes entropy sources; this crate has no NIST DRBG (SP 800-90A) and therefore no
//!   DRBG known-answer test.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use xcr_crypto::{ML_KEM_768, ML_KEM_SHARED_SECRET_BYTES, sha256, shake128, shake256};

/// First line shared by the harnesses this map depends on.
const HARNESS_FIRST_LINE: &str = "// ============================================================================================== //";

/// FIPS 203 ACVP files. Digests match `tests/vectors/fips203/README.md`.
const FIPS203_VECTORS: &[(&str, &str)] = &[
    (
        "tests/vectors/fips203/ML-KEM-keyGen-FIPS203-internalProjection.json",
        "d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b",
    ),
    (
        "tests/vectors/fips203/ML-KEM-encapDecap-FIPS203-internalProjection.json",
        "a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f",
    ),
];

/// FIPS 204 ACVP files. Digests match `tests/vectors/fips204/README.md`.
const FIPS204_VECTORS: &[(&str, &str)] = &[
    (
        "tests/vectors/fips204/ML-DSA-keyGen-FIPS204-internalProjection.json",
        "e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf",
    ),
    (
        "tests/vectors/fips204/ML-DSA-sigGen-FIPS204-internalProjection.json",
        "72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22",
    ),
    (
        "tests/vectors/fips204/ML-DSA-sigVer-FIPS204-internalProjection.json",
        "47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437",
    ),
];

/// FIPS 202 CAVP files. Digests match `tests/vectors/fips202/README.md`.
const FIPS202_VECTORS: &[(&str, &str)] = &[
    (
        "tests/vectors/fips202/SHA3_224ShortMsg.rsp",
        "c2c57e8090b270a7ca154602803c8a30859e737ca65729701df02080dd6c75fd",
    ),
    (
        "tests/vectors/fips202/SHA3_224LongMsg.rsp",
        "8b70888c4b0936ec4232e14b448a06b3b5d2461c25de3da84e9e270d957efc0f",
    ),
    (
        "tests/vectors/fips202/SHA3_224Monte.rsp",
        "d6b61e4fabc9b5f12770b2a6060915086b4f8814ef0ba594bbc1ef56f7a993c3",
    ),
    (
        "tests/vectors/fips202/SHA3_256ShortMsg.rsp",
        "e75b1ded16e9862eaaef9ad9b89402b9832f86fe818292634b2e54dc6b3540ff",
    ),
    (
        "tests/vectors/fips202/SHA3_256LongMsg.rsp",
        "741b75d093aeb1de3536681b5e7e65090a5eca8015eb75c5f9be0feda47660d5",
    ),
    (
        "tests/vectors/fips202/SHA3_256Monte.rsp",
        "0b387d75eb7bb96070007ae570601675d4527f50295f41c9d0fbc6c03ec48ca4",
    ),
    (
        "tests/vectors/fips202/SHA3_384ShortMsg.rsp",
        "0e15aa35474c85084a0a1682c28ae9d4ebde61daa130ea0b408f51a1e9ec3150",
    ),
    (
        "tests/vectors/fips202/SHA3_384LongMsg.rsp",
        "d7e1e35d90c46617869b7819a8c1ebc113f583dd4de63f6ee2f97f0d98f80531",
    ),
    (
        "tests/vectors/fips202/SHA3_384Monte.rsp",
        "1de2e1a352d4f53412bd2236c39125da802ec3f4f89f65cef1837e7e3ff6a5c9",
    ),
    (
        "tests/vectors/fips202/SHA3_512ShortMsg.rsp",
        "f73a39d8091d58c9225cfad8e6d8cfa3e8d67532c7029bf376baef0d0d86d5b6",
    ),
    (
        "tests/vectors/fips202/SHA3_512LongMsg.rsp",
        "142aab2fc0fd41809b1efdf48819e4f863985fb8d5cb30694acf7c8e7080d20e",
    ),
    (
        "tests/vectors/fips202/SHA3_512Monte.rsp",
        "2e07ae80620d566a77f4c3cb2d5b465454100b3984e7e661030c942db9804c89",
    ),
    (
        "tests/vectors/fips202/SHAKE128ShortMsg.rsp",
        "c7384e3f84247d90e6b0af9ac618a968bb65f5dcbe9c2ee7e8a66475c551764b",
    ),
    (
        "tests/vectors/fips202/SHAKE128LongMsg.rsp",
        "826b319c265448f5268c7e36f432de31315dd8155eaa038ba76d1acd0d03736f",
    ),
    (
        "tests/vectors/fips202/SHAKE128Monte.rsp",
        "78b0e751fd8c8eb455ec8f98debb2f2c2e39f04f5241850e190326238baf83dc",
    ),
    (
        "tests/vectors/fips202/SHAKE128VariableOut.rsp",
        "56ac04dd47c8063bdd08fd7744aef55c22c22946d722012460703bcae0b2583f",
    ),
    (
        "tests/vectors/fips202/SHAKE256ShortMsg.rsp",
        "a21dd9180a0f0139fa8d4056919f8194ddaca2f36dc5aafa70723682099d64f5",
    ),
    (
        "tests/vectors/fips202/SHAKE256LongMsg.rsp",
        "f7881838fa013853993bf7e0814de0ab53ee93a4dbc2b7bce5bed7cc81e6985f",
    ),
    (
        "tests/vectors/fips202/SHAKE256Monte.rsp",
        "95e5929344f4309e70f16e42620bd393d7a69b3f2577231ff5adcda1b395c6c8",
    ),
    (
        "tests/vectors/fips202/SHAKE256VariableOut.rsp",
        "90fb72336900b22284477b76d0868fc2822ae42a114079c6c8a7fbda12eb52ca",
    ),
];

/// SP 800-186 / RFC 7748 X25519 via Wycheproof. Digest matches `tests/vectors/wycheproof/README.md`.
const X25519_WYCHEPROOF: (&str, &str) = (
    "tests/vectors/wycheproof/x25519_test.json",
    "35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d",
);

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn pin_harness(source: &str, marker: &str) {
    assert_eq!(
        source.lines().next(),
        Some(HARNESS_FIRST_LINE),
        "{marker}: harness missing or its first line changed"
    );
    assert!(
        source.contains(marker),
        "{marker}: harness no longer contains that comment"
    );
}

fn pin_sha256(rel: &str, expected: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    let bytes =
        fs::read(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
    assert_eq!(to_hex(&sha256(&bytes)), expected, "{}", path.display());
}

fn pin_all(files: &[(&str, &str)]) {
    for (rel, expected) in files {
        pin_sha256(rel, expected);
    }
}

#[test]
fn fips203_ml_kem_acvp_files_are_present() {
    pin_harness(
        include_str!("fips203_nist_vectors.rs"),
        "from-scratch ML-KEM (FIPS 203)",
    );
    pin_all(FIPS203_VECTORS);
}

/// Public-API consistency check only. The ACVP bytes stay in the pinned FIPS 203 files.
#[test]
fn ml_kem_768_encaps_agrees_and_modified_ciphertext_is_rejected() {
    assert_eq!(ML_KEM_768.name, "ML-KEM-768");
    let d = [0xA5; 32];
    let z = [0x5A; 32];
    let message = [0x3C; 32];
    let (ek, dk) = ML_KEM_768.keygen_internal(&d, &z);
    assert_eq!(ek.len(), ML_KEM_768.encapsulation_key_bytes);
    assert_eq!(dk.as_bytes().len(), ML_KEM_768.decapsulation_key_bytes);

    let (secret, ciphertext) = ML_KEM_768
        .encapsulate_internal(&ek, &message)
        .expect("ML-KEM-768 encapsulate");
    assert_eq!(secret.len(), ML_KEM_SHARED_SECRET_BYTES);
    assert_eq!(ciphertext.len(), ML_KEM_768.ciphertext_bytes);
    assert_eq!(
        ML_KEM_768
            .decapsulate(&dk, &ciphertext)
            .expect("ML-KEM-768 decapsulate"),
        secret
    );

    let mut modified = ciphertext.clone();
    modified[5] ^= 1;
    let rejected = ML_KEM_768
        .decapsulate(&dk, &modified)
        .expect("modified ciphertext is implicitly rejected");
    assert_ne!(rejected, secret);
    assert_eq!(
        ML_KEM_768
            .decapsulate(&dk, &modified)
            .expect("implicit rejection is deterministic"),
        rejected
    );
}

#[test]
fn fips204_ml_dsa_acvp_files_are_present() {
    pin_harness(
        include_str!("fips204_nist_vectors.rs"),
        "from-scratch ML-DSA (FIPS 204)",
    );
    pin_all(FIPS204_VECTORS);
}

#[test]
fn fips202_sha3_shake_cavp_files_are_present() {
    pin_harness(
        include_str!("fips202_nist_vectors.rs"),
        "from-scratch SHA-3 and SHAKE",
    );
    pin_all(FIPS202_VECTORS);
}

/// CAVP SHAKEVS ShortMsg (FIPS 202). `Len` is in bits. `Len = 0` is the empty message:
/// the file's `Msg = 00` placeholder is not hashed. `Len = 8` is the one-byte message
/// on that record. SHAKE128's file fixes `Outputlen = 128`; SHAKE256's fixes `Outputlen = 256`.
#[test]
fn shake128_and_shake256_match_fips202_empty_and_short_messages() {
    let mut shake128_out = [0u8; 16];
    shake128(b"", &mut shake128_out);
    assert_eq!(to_hex(&shake128_out), "7f9c2ba4e88f827d616045507605853e");
    shake128(&[0x0e], &mut shake128_out);
    assert_eq!(to_hex(&shake128_out), "fa996dafaa208d72287c23bc4ed4bfd5");

    let mut shake256_out = [0u8; 32];
    shake256(b"", &mut shake256_out);
    assert_eq!(
        to_hex(&shake256_out),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    );
    shake256(&[0x0f], &mut shake256_out);
    assert_eq!(
        to_hex(&shake256_out),
        "aabb07488ff9edd05d6a603b7791b60a16d45093608f1badc0c9cc9a9154f215"
    );
}

/// FIPS 180-4 SHA-256 of the empty message and of `"abc"`.
#[test]
fn sha256_matches_fips180_4_empty_and_abc() {
    assert_eq!(
        to_hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        to_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sp800_186_x25519_wycheproof_file_is_present() {
    pin_harness(include_str!("wycheproof_vectors.rs"), "x25519_test.json");
    pin_sha256(X25519_WYCHEPROOF.0, X25519_WYCHEPROOF.1);
}
