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

//! Checks `xcr-crypto` against the C2SP Wycheproof test vectors (`tests/vectors/wycheproof/`,
//! Apache-2.0, see its README for provenance and checksums). Wycheproof vectors are built to
//! catch known implementation mistakes: malformed and non-canonical inputs, boundary values,
//! malleable ciphertexts and signatures. Every case of every vendored file runs, and each
//! case's expected result must match:
//! - `valid`: the operation succeeds and gives exactly the expected output.
//! - `invalid`: the operation is refused (an error, `false`, or a type that cannot hold the
//!   input, e.g. a 12-byte nonce or a 64-byte seed).
//! - `acceptable` (X25519 only, low-order and non-canonical public keys): the raw function
//!   gives the RFC 7748 output, and Credits' callers refuse the all-zero shared secret.
//!
//! The files' SHA-256 digests are checked before use, so an edited copy fails the test.
//!
//! Sets run: ML-KEM-768 (`mlkem_768_*`: seed key generation, encapsulation with modulus
//! checks, decapsulation, semi-expanded decapsulation keys), ML-DSA-65 verification
//! (`mldsa_65_verify_test.json`), X25519 (`x25519_test.json`), ChaCha20-Poly1305
//! (`chacha20_poly1305_test.json`). `ed25519_test.json` is not run: `xcr-crypto` has no
//! RFC 8032 Ed25519 (its Curve25519 signatures are Credits' own Schnorr construction, see
//! `account_keys.rs`), so those vectors have nothing to test.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{
    HKDF_SHA3_512_MAX_OUTPUT_BYTES, HKDF_SHA256_MAX_OUTPUT_BYTES, HdError, KemSuiteId, ML_DSA_65,
    ML_DSA_87, ML_KEM_768, ML_KEM_1024, MlKemDecapsulationKey, P256_SIGNATURE_BYTES, P256Point,
    StealthKeypair, StealthKeypairV4, VersionedKemEnvelope, der_to_raw_rs, derive_stealth_output,
    derive_stealth_output_v4, hkdf_expand_sha3_512, hkdf_expand_sha256, hkdf_extract_sha3_512,
    hkdf_extract_sha256, hmac_sha3_512, hmac_sha256, hmac_sha512, normalize_low_s,
    p256_public_key_from_secret, sha3_512, sha256, validate_p256_public_key, verify_p256_low_s,
    verify_p256_prehash_low_s, verify_webauthn_p256_strict, x25519,
};

// ---------------------------------------------------------------------------------------------
// Minimal JSON reader (same as fips203_nist_vectors.rs; the crate has no dependencies)
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
enum Json {
    Null,
    Bool(#[allow(dead_code)] bool), // parsed, but no Wycheproof field read here is a bool
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn field(&self, key: &str) -> &Json {
        self.get(key)
            .unwrap_or_else(|| panic!("missing JSON field {key}"))
    }
    fn str(&self, key: &str) -> &str {
        match self.field(key) {
            Json::Str(s) => s,
            other => panic!("{key} is not a string: {other:?}"),
        }
    }
    fn num(&self, key: &str) -> u64 {
        match self.field(key) {
            Json::Num(n) => *n as u64,
            other => panic!("{key} is not a number: {other:?}"),
        }
    }
    fn arr(&self, key: &str) -> &[Json] {
        match self.field(key) {
            Json::Arr(a) => a,
            other => panic!("{key} is not an array: {other:?}"),
        }
    }
    fn hex(&self, key: &str) -> Vec<u8> {
        hex(self.str(key))
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn expect(&mut self, c: u8) {
        self.ws();
        assert_eq!(
            self.s[self.i], c,
            "JSON: expected '{}' at {}",
            c as char, self.i
        );
        self.i += 1;
    }
    fn value(&mut self) -> Json {
        self.ws();
        match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut fields = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(fields);
                }
                loop {
                    self.ws();
                    let key = self.string();
                    self.expect(b':');
                    let v = self.value();
                    fields.push((key, v));
                    self.ws();
                    match self.s[self.i] {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Json::Obj(fields);
                        }
                        c => panic!("JSON: unexpected '{}' at {}", c as char, self.i),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(items);
                }
                loop {
                    items.push(self.value());
                    self.ws();
                    match self.s[self.i] {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Json::Arr(items);
                        }
                        c => panic!("JSON: unexpected '{}' at {}", c as char, self.i),
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => {
                self.i += 4;
                Json::Bool(true)
            }
            b'f' => {
                self.i += 5;
                Json::Bool(false)
            }
            b'n' => {
                self.i += 4;
                Json::Null
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.s[start..self.i]).unwrap();
                Json::Num(
                    text.parse()
                        .unwrap_or_else(|_| panic!("JSON: bad number {text}")),
                )
            }
        }
    }
    fn string(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return out,
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'u' => {
                            let code = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                            self.i += 4;
                            out.push(
                                char::from_u32(u32::from_str_radix(code, 16).unwrap())
                                    .unwrap_or('\u{fffd}'),
                            );
                        }
                        _ => panic!("JSON: bad escape at {}", self.i),
                    }
                }
                _ => {
                    // Copy a run of plain bytes at once (keeps UTF-8 intact).
                    let start = self.i - 1;
                    while self.s[self.i] != b'"' && self.s[self.i] != b'\\' {
                        self.i += 1;
                    }
                    out.push_str(std::str::from_utf8(&self.s[start..self.i]).unwrap());
                }
            }
        }
    }
}

/// Vendored files and their SHA-256 digests (same values as the README table).
const FILES: [(&str, &str); 7] = [
    (
        "mlkem_768_test.json",
        "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90",
    ),
    (
        "mlkem_768_encaps_test.json",
        "9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713",
    ),
    (
        "mlkem_768_keygen_seed_test.json",
        "fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4",
    ),
    (
        "mlkem_768_semi_expanded_decaps_test.json",
        "e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a",
    ),
    (
        "mldsa_65_verify_test.json",
        "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
    ),
    (
        "x25519_test.json",
        "35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d",
    ),
    (
        "chacha20_poly1305_test.json",
        "fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d",
    ),
];

fn load(name: &str) -> Json {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/wycheproof")
        .join(name);
    let text = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let expected = FILES
        .iter()
        .find(|(file, _)| *file == name)
        .unwrap_or_else(|| panic!("{name} is not in FILES"))
        .1;
    let digest: String = sha256(&text).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        digest, expected,
        "{name} differs from the vendored upstream file"
    );
    let mut p = Parser { s: &text, i: 0 };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, text.len(), "trailing data in {name}");
    v
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("bad hex"))
        .collect()
}

/// The expected result of one case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Valid,
    Invalid,
    Acceptable,
}

fn expect(t: &Json) -> Expect {
    match t.str("result") {
        "valid" => Expect::Valid,
        "invalid" => Expect::Invalid,
        "acceptable" => Expect::Acceptable,
        other => panic!("unknown Wycheproof result {other}"),
    }
}

/// Every test case of a file, with its group, after checking the header's count.
fn cases(doc: &Json) -> Vec<(&Json, &Json)> {
    let all: Vec<_> = doc
        .arr("testGroups")
        .iter()
        .flat_map(|g| g.arr("tests").iter().map(move |t| (g, t)))
        .collect();
    assert_eq!(all.len() as u64, doc.num("numberOfTests"), "case count");
    all
}

fn comment(t: &Json) -> &str {
    match t.get("comment") {
        Some(Json::Str(s)) => s,
        _ => "",
    }
}

fn flags(t: &Json) -> Vec<&str> {
    match t.get("flags") {
        Some(Json::Arr(items)) => items
            .iter()
            .map(|f| match f {
                Json::Str(s) => s.as_str(),
                other => panic!("flag is not a string: {other:?}"),
            })
            .collect(),
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------------
// ML-KEM-768
// ---------------------------------------------------------------------------------------------

/// `seed` is `d ‖ z` (64 bytes). Any other length cannot reach `keygen_internal`, whose
/// arguments are two `[u8; 32]`.
fn split_seed(seed: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    (seed.len() == 64).then(|| {
        (
            seed[..32].try_into().unwrap(),
            seed[32..].try_into().unwrap(),
        )
    })
}

#[test]
fn wycheproof_ml_kem_768_seed_keygen_and_decapsulation() {
    let doc = load("mlkem_768_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (group, t) in cases(&doc) {
        assert_eq!(group.str("parameterSet"), "ML-KEM-768");
        let id = t.num("tcId");
        let outcome = split_seed(&t.hex("seed")).and_then(|(d, z)| {
            let (ek, dk) = ML_KEM_768.keygen_internal(&d, &z);
            if !t.str("ek").is_empty() {
                assert_eq!(ek, t.hex("ek"), "tc {id}: ek");
            }
            ML_KEM_768.decapsulate(&dk, &t.hex("c")).ok()
        });
        match expect(t) {
            Expect::Valid => {
                let k = outcome.unwrap_or_else(|| panic!("tc {id}: valid case refused"));
                assert_eq!(k.to_vec(), t.hex("K"), "tc {id}: K");
                valid += 1;
            }
            Expect::Invalid => {
                assert!(outcome.is_none(), "tc {id}: invalid case accepted");
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (161, 40));
}

#[test]
fn wycheproof_ml_kem_768_seed_keygen() {
    let doc = load("mlkem_768_keygen_seed_test.json");
    let mut n = 0;
    for (_, t) in cases(&doc) {
        let id = t.num("tcId");
        assert_eq!(expect(t), Expect::Valid);
        let (d, z) = split_seed(&t.hex("seed")).expect("64-byte seed");
        let (ek, dk) = ML_KEM_768.keygen_internal(&d, &z);
        assert_eq!(ek, t.hex("ek"), "tc {id}: ek");
        assert_eq!(dk.as_bytes(), &t.hex("dk")[..], "tc {id}: dk");
        n += 1;
    }
    assert_eq!(n, 100);
}

#[test]
fn wycheproof_ml_kem_768_encapsulation_and_modulus_check() {
    let doc = load("mlkem_768_encaps_test.json");
    // A stealth meta-address whose ML-KEM key we swap for each invalid key: Credits' own
    // caller must refuse it too, not just the primitive.
    let meta = StealthKeypair::from_seed(&[0x5a; 32]).meta_address();
    let (mut valid, mut invalid) = (0, 0);
    for (_, t) in cases(&doc) {
        let id = t.num("tcId");
        let ek = t.hex("ek");
        let m: [u8; 32] = t.hex("m").try_into().expect("32-byte m");
        let outcome = ML_KEM_768.encapsulate_internal(&ek, &m);
        match expect(t) {
            Expect::Valid => {
                let (k, c) = outcome.unwrap_or_else(|e| panic!("tc {id}: valid case refused: {e}"));
                assert_eq!(c, t.hex("c"), "tc {id}: c");
                assert_eq!(k.to_vec(), t.hex("K"), "tc {id}: K");
                assert!(ML_KEM_768.check_encapsulation_key(&ek), "tc {id}: ek check");
                valid += 1;
            }
            Expect::Invalid => {
                assert!(outcome.is_err(), "tc {id}: invalid ek accepted");
                assert!(
                    !ML_KEM_768.check_encapsulation_key(&ek),
                    "tc {id}: ek check"
                );
                let mut bad = meta.clone();
                bad.scan_kem_ek = ek;
                assert!(
                    derive_stealth_output(&bad, &[7; 32]).is_none(),
                    "tc {id}: stealth payment to an invalid ML-KEM key"
                );
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (133, 132));
}

#[test]
fn wycheproof_ml_kem_768_semi_expanded_decapsulation() {
    let doc = load("mlkem_768_semi_expanded_decaps_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (_, t) in cases(&doc) {
        let id = t.num("tcId");
        let dk = MlKemDecapsulationKey::from_bytes(&t.hex("dk"));
        let direct = ML_KEM_768.decapsulate(&dk, &t.hex("c")).ok();
        let prepared = ML_KEM_768
            .prepare_decapsulation_key(&dk)
            .and_then(|p| p.decapsulate(&t.hex("c")))
            .ok();
        assert_eq!(
            direct, prepared,
            "tc {id}: prepared and direct paths disagree"
        );
        match expect(t) {
            Expect::Valid => {
                let k = direct.unwrap_or_else(|| panic!("tc {id}: valid case refused"));
                assert_eq!(k.to_vec(), t.hex("K"), "tc {id}: K");
                valid += 1;
            }
            Expect::Invalid => {
                assert!(
                    direct.is_none(),
                    "tc {id}: invalid case accepted ({:?})",
                    flags(t)
                );
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (3, 6));
}

// ---------------------------------------------------------------------------------------------
// ML-DSA-65 verification
// ---------------------------------------------------------------------------------------------

#[test]
fn wycheproof_ml_dsa_65_verify() {
    let doc = load("mldsa_65_verify_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (group, t) in cases(&doc) {
        let id = t.num("tcId");
        let pk = group.hex("publicKey");
        let msg = t.hex("msg");
        let ctx = match t.get("ctx") {
            Some(Json::Str(s)) => hex(s),
            _ => Vec::new(),
        };
        let sig = t.hex("sig");
        let ok = ML_DSA_65.verify(&pk, &msg, &ctx, &sig);
        // The prepared-key path (used by account and handshake verification) must agree.
        let ok_prepared = ML_DSA_65
            .prepare_public_key(&pk)
            .is_some_and(|p| ML_DSA_65.verify_prepared(&p, &msg, &ctx, &sig));
        assert_eq!(
            ok, ok_prepared,
            "tc {id}: prepared and direct paths disagree"
        );
        match expect(t) {
            Expect::Valid => {
                assert!(ok, "tc {id}: valid signature refused ({})", comment(t));
                valid += 1;
            }
            Expect::Invalid => {
                assert!(!ok, "tc {id}: invalid signature accepted ({})", comment(t));
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (79, 131));
}

// ---------------------------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------------------------

#[test]
fn wycheproof_x25519() {
    let doc = load("x25519_test.json");
    let meta = StealthKeypair::from_seed(&[0x3c; 32]).meta_address();
    let (mut valid, mut acceptable, mut zero_refused) = (0, 0, 0);
    for (group, t) in cases(&doc) {
        assert_eq!(group.str("curve"), "curve25519");
        let id = t.num("tcId");
        let private: [u8; 32] = t.hex("private").try_into().expect("32-byte private key");
        let public: [u8; 32] = t.hex("public").try_into().expect("32-byte public key");
        let shared = x25519(&private, &public);
        // RFC 7748 output, including the reduction of non-canonical u-coordinates and the
        // masking of bit 255, for valid and acceptable cases alike.
        assert_eq!(
            shared.to_vec(),
            t.hex("shared"),
            "tc {id}: shared ({:?})",
            flags(t)
        );
        match expect(t) {
            Expect::Valid => valid += 1,
            Expect::Acceptable => acceptable += 1,
            Expect::Invalid => panic!("tc {id}: X25519 set has no invalid cases"),
        }
        if shared == [0u8; 32] {
            // Low-order point: every clamped scalar gives zero, so Credits' stealth sender
            // (and, by the same check, the network handshake) must refuse it.
            let mut bad = meta.clone();
            bad.scan_pub = public;
            assert!(
                derive_stealth_output(&bad, &[9; 32]).is_none(),
                "tc {id}: stealth payment to a low-order X25519 key"
            );
            zero_refused += 1;
        }
    }
    assert_eq!((valid, acceptable), (264, 254));
    assert!(zero_refused > 0);
}

// ---------------------------------------------------------------------------------------------
// ChaCha20-Poly1305
// ---------------------------------------------------------------------------------------------

#[test]
fn wycheproof_chacha20_poly1305() {
    let doc = load("chacha20_poly1305_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (group, t) in cases(&doc) {
        assert_eq!(
            (group.num("keySize"), group.num("tagSize")),
            (256, 128),
            "only 256-bit keys and 128-bit tags exist in this set"
        );
        let id = t.num("tcId");
        let key: [u8; 32] = t.hex("key").try_into().expect("32-byte key");
        // Cases with a wrong-size nonce carry no tag.
        let tag: Option<[u8; 16]> = t.hex("tag").try_into().ok();
        let (aad, msg, ct) = (t.hex("aad"), t.hex("msg"), t.hex("ct"));
        // A nonce that is not 12 bytes cannot be passed at all (`&[u8; 12]`).
        let nonce: Option<[u8; 12]> = t.hex("iv").try_into().ok();
        let opened = nonce.zip(tag).and_then(|(nonce, tag)| {
            let mut data = ct.clone();
            open_in_place(&key, &nonce, &aad, &mut data, &tag).then_some(data)
        });
        match expect(t) {
            Expect::Valid => {
                let nonce = nonce.expect("valid cases use 12-byte nonces");
                let mut data = msg.clone();
                let sealed_tag = seal_in_place(&key, &nonce, &aad, &mut data);
                assert_eq!(data, ct, "tc {id}: ct");
                assert_eq!(Some(sealed_tag), tag, "tc {id}: tag");
                assert_eq!(opened.as_deref(), Some(&msg[..]), "tc {id}: open");
                valid += 1;
            }
            Expect::Invalid => {
                assert!(
                    opened.is_none(),
                    "tc {id}: invalid case opened ({:?})",
                    flags(t)
                );
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (256, 69));
}

// ---------------------------------------------------------------------------------------------
// P-256 ECDSA & WebAuthn Strict Adversarial Wycheproof-Class Suite
// ---------------------------------------------------------------------------------------------

/// Minimal big-int helper (mod P-256 group order `n`) for constructing cryptographically valid
/// P-256 test signatures over arbitrary `(authData, clientDataJSON)` payloads with fixed `k = 1`
/// (`R = 1 * G`, `r = G.x`, `s = (z + r * d) mod n`), verifying that WebAuthn strict rejections
/// stem from policy checks rather than invalid ECDSA math.
fn p256_test_sign_digest_k1(sk_scalar: u64, digest: &[u8; 32]) -> ([u8; 64], [u8; 64]) {
    // P-256 group order n (big-endian bytes -> little-endian u64 limbs):
    const N: [u64; 4] = [
        0xF3B9_CAC2_FC63_2551,
        0xBCE6_FAAD_A717_9E84,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_0000_0000,
    ];
    // Generator G.x (< n):
    const GX: [u64; 4] = [
        0xF4A1_3945_D898_C296,
        0x7703_7D81_2DEB_33A0,
        0xF8BC_E6E5_63A4_40F2,
        0x6B17_D1F2_E12C_4247,
    ];
    fn add_mod_n(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
        let mut s = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = u128::from(a[i]) + u128::from(b[i]) + carry;
            s[i] = v as u64;
            carry = v >> 64;
        }
        sub_if_ge_n(s, carry != 0)
    }
    fn sub_if_ge_n(a: [u64; 4], force: bool) -> [u64; 4] {
        let mut d = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (t1, b1) = a[i].overflowing_sub(N[i]);
            let (t2, b2) = t1.overflowing_sub(borrow);
            d[i] = t2;
            borrow = u64::from(b1) + u64::from(b2);
        }
        if force || borrow == 0 { d } else { a }
    }
    fn sub_n(a: [u64; 4]) -> [u64; 4] {
        let mut d = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (t1, b1) = N[i].overflowing_sub(a[i]);
            let (t2, b2) = t1.overflowing_sub(borrow);
            d[i] = t2;
            borrow = u64::from(b1) + u64::from(b2);
        }
        d
    }
    fn to_be(a: [u64; 4]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&a[3].to_be_bytes());
        out[8..16].copy_from_slice(&a[2].to_be_bytes());
        out[16..24].copy_from_slice(&a[1].to_be_bytes());
        out[24..32].copy_from_slice(&a[0].to_be_bytes());
        out
    }
    let z_raw = [
        u64::from_be_bytes(digest[24..32].try_into().unwrap()),
        u64::from_be_bytes(digest[16..24].try_into().unwrap()),
        u64::from_be_bytes(digest[8..16].try_into().unwrap()),
        u64::from_be_bytes(digest[0..8].try_into().unwrap()),
    ];
    let z = sub_if_ge_n(z_raw, false);
    // Compute r * d mod n via repeated addition (small test scalar `sk_scalar`):
    let mut rd = [0u64; 4];
    for _ in 0..sk_scalar {
        rd = add_mod_n(rd, GX);
    }
    let s = add_mod_n(z, rd);
    let mut raw = [0u8; 64];
    raw[0..32].copy_from_slice(&to_be(GX));
    raw[32..64].copy_from_slice(&to_be(s));
    let low = normalize_low_s(&raw).expect("non-zero s");
    let low_s = [
        u64::from_be_bytes(low[56..64].try_into().unwrap()),
        u64::from_be_bytes(low[48..56].try_into().unwrap()),
        u64::from_be_bytes(low[40..48].try_into().unwrap()),
        u64::from_be_bytes(low[32..40].try_into().unwrap()),
    ];
    let mut high = low;
    high[32..64].copy_from_slice(&to_be(sub_n(low_s)));
    (low, high)
}

#[test]
fn wycheproof_p256_ecdsa_and_webauthn_adversarial() {
    // 1. Official RFC 6979 Appendix A.2.5 P-256 SHA-256 KATs:
    let sk_6979: [u8; 32] = hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
        .try_into()
        .unwrap();
    let pk_6979 = p256_public_key_from_secret(&sk_6979).expect("valid P-256 secret");
    assert!(validate_p256_public_key(&pk_6979));
    let pk_6979_cmp = P256Point::from_sec1_bytes(&pk_6979)
        .unwrap()
        .to_sec1_compressed()
        .unwrap();
    assert!(validate_p256_public_key(&pk_6979_cmp));

    // "sample" vector has high-S in RFC 6979: MUST be rejected by verify_p256_low_s until normalized!
    let mut sig_sample_high = [0u8; P256_SIGNATURE_BYTES];
    sig_sample_high[..32].copy_from_slice(&hex(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
    ));
    sig_sample_high[32..].copy_from_slice(&hex(
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    ));
    let digest_sample = sha256(b"sample");
    assert!(
        !verify_p256_low_s(&pk_6979, b"sample", &sig_sample_high),
        "malleable high-S must be rejected"
    );
    assert!(
        !verify_p256_prehash_low_s(&pk_6979, &digest_sample, &sig_sample_high),
        "malleable high-S prehash must be rejected"
    );
    let sig_sample_low = normalize_low_s(&sig_sample_high).unwrap();
    assert_ne!(sig_sample_low, sig_sample_high);
    assert!(verify_p256_low_s(&pk_6979, b"sample", &sig_sample_low));
    assert!(verify_p256_low_s(&pk_6979_cmp, b"sample", &sig_sample_low));
    assert!(verify_p256_prehash_low_s(
        &pk_6979,
        &digest_sample,
        &sig_sample_low
    ));

    // "test" vector is already low-S:
    let mut sig_test = [0u8; P256_SIGNATURE_BYTES];
    sig_test[..32].copy_from_slice(&hex(
        "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
    ));
    sig_test[32..].copy_from_slice(&hex(
        "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
    ));
    assert_eq!(normalize_low_s(&sig_test), Some(sig_test));
    assert!(verify_p256_low_s(&pk_6979, b"test", &sig_test));

    // 2. Out-of-range (r, s): r=0, s=0, r=n, s=n, r=n+1, s=n+1, r=0xff..ff, s=0xff..ff:
    let n_be = hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    let n_plus_1_be = hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632552");
    for bad_val in [
        [0u8; 32].to_vec(),
        n_be.clone(),
        n_plus_1_be.clone(),
        [0xffu8; 32].to_vec(),
    ] {
        let mut bad_r = sig_sample_low;
        bad_r[..32].copy_from_slice(&bad_val);
        assert!(normalize_low_s(&bad_r).is_none());
        assert!(!verify_p256_low_s(&pk_6979, b"sample", &bad_r));

        let mut bad_s = sig_sample_low;
        bad_s[32..].copy_from_slice(&bad_val);
        assert!(normalize_low_s(&bad_s).is_none());
        assert!(!verify_p256_low_s(&pk_6979, b"sample", &bad_s));
    }

    // 3. Non-canonical ASN.1 DER rejection matrix:
    // Valid canonical DER encoding of (r = 0x80 || [1; 31], s = [0x01; 32]):
    let mut valid_der = vec![0x30, 0x45, 0x02, 0x21, 0x00, 0x80];
    valid_der.extend_from_slice(&[0x01; 31]);
    valid_der.extend_from_slice(&[0x02, 0x20]);
    valid_der.extend_from_slice(&[0x02; 32]);
    let parsed_valid = der_to_raw_rs(&valid_der).expect("canonical DER must decode");
    assert_eq!(parsed_valid[0], 0x80);
    assert_eq!(parsed_valid[32], 0x02);

    let bad_ders: Vec<Vec<u8>> = vec![
        // Wrong outer tag (0x31 SET instead of 0x30 SEQUENCE)
        vec![0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        // Indefinite length (0x80)
        vec![0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00],
        // Non-minimal long-form outer length (0x81 0x06)
        vec![0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        // Trailing garbage byte
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00],
        // Overlong outer length
        vec![0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        // Negative integer r (MSB set without leading 0x00)
        vec![0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01],
        // Negative integer s (MSB set without leading 0x00)
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0xFF],
        // Redundant leading 0x00 when next byte has MSB == 0
        vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x7F, 0x02, 0x01, 0x01],
        // Single zero byte integer (0x00) rejected by DER uint helper (r=0)
        vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01],
        // Zero-length integer
        vec![0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01],
        // 33-byte positive integer without leading 0x00 (exceeds 256 bits)
        {
            let mut v = vec![0x30, 0x26, 0x02, 0x21, 0x01];
            v.extend_from_slice(&[0x01; 32]);
            v.extend_from_slice(&[0x02, 0x01, 0x01]);
            v
        },
    ];
    for (idx, bad) in bad_ders.iter().enumerate() {
        assert!(
            der_to_raw_rs(bad).is_none(),
            "non-canonical DER case #{idx} must be rejected"
        );
    }

    // 4. Invalid SEC1 public keys (infinity, invalid prefix, off-curve, non-canonical >= p, QNR):
    let p_be = hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
    let mut off_curve = pk_6979;
    off_curve[64] ^= 0x01;
    let mut x_eq_p = pk_6979;
    x_eq_p[1..33].copy_from_slice(&p_be);
    let mut y_eq_p = pk_6979;
    y_eq_p[33..65].copy_from_slice(&p_be);
    let mut bad_prefix = pk_6979;
    bad_prefix[0] = 0x06; // hybrid SEC1 forbidden
    // x = 1 and x = 2: x^3 - 3x + b are quadratic non-residues mod p on NIST P-256
    // (Legendre symbol == -1), so compressed SEC1 keys with either 0x02 or 0x03 prefix must fail:
    let mut qnr_cmp_even = [0u8; 33];
    qnr_cmp_even[0] = 0x02;
    qnr_cmp_even[32] = 1;
    let mut qnr_cmp_odd = [0u8; 33];
    qnr_cmp_odd[0] = 0x03;
    qnr_cmp_odd[32] = 2;
    // x = 5 IS a quadratic residue on NIST P-256; verify valid decompression as a positive control:
    let mut qr_cmp = [0u8; 33];
    qr_cmp[0] = 0x02;
    qr_cmp[32] = 5;
    assert!(validate_p256_public_key(&qr_cmp));
    let bad_pks: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0x00; 33],
        &[0x00; 65],
        &[0x01; 33],
        &[0x05; 65],
        &bad_prefix,
        &off_curve,
        &x_eq_p,
        &y_eq_p,
        &qnr_cmp_even,
        &qnr_cmp_odd,
        &pk_6979[..64],
    ];
    for (idx, &bad_pk) in bad_pks.iter().enumerate() {
        assert!(
            !validate_p256_public_key(bad_pk)
                && P256Point::from_sec1_bytes(bad_pk).is_none()
                && !verify_p256_low_s(bad_pk, b"sample", &sig_sample_low),
            "invalid SEC1 public key case #{idx} must be rejected"
        );
    }

    // 5. WebAuthn `verify_webauthn_p256_strict` full adversarial matrix with genuine ECDSA sigs:
    let mut sk_wa = [0u8; 32];
    sk_wa[31] = 7;
    let pk_wa = p256_public_key_from_secret(&sk_wa).expect("valid scalar 7");
    let origin = b"https://wallet.credits.example";
    let rp_hash = sha256(b"wallet.credits.example");
    let challenge = b"xcr-session-challenge-2027";
    // base64url_nopad(b"xcr-session-challenge-2027") == "eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc"
    let good_client_json = br#"{"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example","crossOrigin":false}"#;
    let mut good_auth = [0u8; 37];
    good_auth[..32].copy_from_slice(&rp_hash);
    good_auth[32] = 0x05; // UP | UV

    let sign_webauthn = |auth: &[u8], client_json: &[u8]| -> ([u8; 64], [u8; 64]) {
        let cdh = sha256(client_json);
        let mut msg = Vec::with_capacity(auth.len() + 32);
        msg.extend_from_slice(auth);
        msg.extend_from_slice(&cdh);
        let digest = sha256(&msg);
        p256_test_sign_digest_k1(7, &digest)
    };

    let (good_low_sig, good_high_sig) = sign_webauthn(&good_auth, good_client_json);
    assert!(verify_webauthn_p256_strict(
        &pk_wa,
        &good_auth,
        good_client_json,
        challenge,
        &rp_hash,
        origin,
        true,
        &good_low_sig,
    ));
    // High-S signature on otherwise 100% valid WebAuthn assertion MUST be rejected:
    assert!(!verify_webauthn_p256_strict(
        &pk_wa,
        &good_auth,
        good_client_json,
        challenge,
        &rp_hash,
        origin,
        true,
        &good_high_sig,
    ));

    // Wrong rpIdHash:
    let mut wrong_rp_auth = good_auth;
    wrong_rp_auth[0] ^= 0x01;
    let (sig_wrong_rp, _) = sign_webauthn(&wrong_rp_auth, good_client_json);
    assert!(!verify_webauthn_p256_strict(
        &pk_wa,
        &wrong_rp_auth,
        good_client_json,
        challenge,
        &rp_hash,
        origin,
        true,
        &sig_wrong_rp,
    ));

    // Missing UV when require_uv == true (UP=1, UV=0):
    let mut no_uv_auth = good_auth;
    no_uv_auth[32] = 0x01;
    let (sig_no_uv, _) = sign_webauthn(&no_uv_auth, good_client_json);
    assert!(verify_webauthn_p256_strict(
        &pk_wa,
        &no_uv_auth,
        good_client_json,
        challenge,
        &rp_hash,
        origin,
        false,
        &sig_no_uv,
    ));
    assert!(!verify_webauthn_p256_strict(
        &pk_wa,
        &no_uv_auth,
        good_client_json,
        challenge,
        &rp_hash,
        origin,
        true,
        &sig_no_uv,
    ));

    // Missing UP (UV=1, UP=0) and truncated authData (36 bytes):
    let mut no_up_auth = good_auth;
    no_up_auth[32] = 0x04;
    let (sig_no_up, _) = sign_webauthn(&no_up_auth, good_client_json);
    assert!(!verify_webauthn_p256_strict(
        &pk_wa,
        &no_up_auth,
        good_client_json,
        challenge,
        &rp_hash,
        origin,
        false,
        &sig_no_up,
    ));
    let (sig_short_auth, _) = sign_webauthn(&good_auth[..36], good_client_json);
    assert!(!verify_webauthn_p256_strict(
        &pk_wa,
        &good_auth[..36],
        good_client_json,
        challenge,
        &rp_hash,
        origin,
        false,
        &sig_short_auth,
    ));

    // Adversarial clientDataJSON bypass payloads (each carrying a cryptographically valid sig!):
    let hostile_jsons: &[(&str, &[u8])] = &[
        (
            "wrong origin",
            br#"{"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://evil.credits.example"}"#,
        ),
        (
            "ceremony confusion webauthn.create",
            br#"{"type":"webauthn.create","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example"}"#,
        ),
        (
            "crossOrigin true",
            br#"{"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example","crossOrigin":true}"#,
        ),
        (
            "crossOrigin string false",
            br#"{"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example","crossOrigin":"false"}"#,
        ),
        (
            "duplicate type key",
            br#"{"type":"webauthn.get","type":"webauthn.create","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example"}"#,
        ),
        (
            "duplicate origin key",
            br#"{"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example","origin":"https://evil.example"}"#,
        ),
        (
            "duplicate crossOrigin key",
            br#"{"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example","crossOrigin":false,"crossOrigin":true}"#,
        ),
        (
            "escaped unicode key bypass for type",
            br#"{"\u0074ype":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example"}"#,
        ),
        (
            "escaped unicode key bypass for crossOrigin",
            br#"{"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example","cross\u004frig\u0069n":true}"#,
        ),
        (
            "nested object origin smuggling",
            br#"{"nested":{"origin":"https://wallet.credits.example"},"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://evil.example"}"#,
        ),
        (
            "trailing garbage after root object",
            br#"{"type":"webauthn.get","challenge":"eGNyLXNlc3Npb24tY2hhbGxlbmdlLTIwMjc","origin":"https://wallet.credits.example"}EXTRA"#,
        ),
    ];
    for &(label, hostile) in hostile_jsons {
        let (sig, _) = sign_webauthn(&good_auth, hostile);
        assert!(
            !verify_webauthn_p256_strict(
                &pk_wa, &good_auth, hostile, challenge, &rp_hash, origin, true, &sig,
            ),
            "hostile WebAuthn clientDataJSON must be rejected: {label}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// ML-KEM-1024 Adversarial Wycheproof-Class Suite
// ---------------------------------------------------------------------------------------------

#[test]
fn wycheproof_ml_kem_1024_adversarial() {
    let (ek, dk) = ML_KEM_1024.keygen_internal(&[0x19; 32], &[0x2A; 32]);
    assert!(ML_KEM_1024.check_encapsulation_key(&ek));
    assert!(ML_KEM_1024.check_decapsulation_key(dk.as_bytes()));
    let (ss, ct) = ML_KEM_1024
        .encapsulate_internal(&ek, &[0x3B; 32])
        .expect("valid ML-KEM-1024 encaps");
    let prepared = ML_KEM_1024
        .prepare_decapsulation_key(&dk)
        .expect("valid ML-KEM-1024 dk");
    assert_eq!(ML_KEM_1024.decapsulate(&dk, &ct).unwrap(), ss);
    assert_eq!(prepared.decapsulate(&ct).unwrap(), ss);

    // 1. Non-canonical coefficients >= q (3329 = 0x0D01) across all 4 polynomials in ek:
    let meta_v4 = StealthKeypairV4::from_seed(&[0x44; 32]).meta_address();
    for poly_idx in 0..4usize {
        for &(c0, c1) in &[(3329u16, 0u16), (0u16, 3329u16), (4095u16, 4095u16)] {
            let mut bad_ek = ek.clone();
            let off = poly_idx * 384;
            bad_ek[off] = (c0 & 0xff) as u8;
            bad_ek[off + 1] = ((c0 >> 8) as u8) | (((c1 & 0x0f) as u8) << 4);
            bad_ek[off + 2] = (c1 >> 4) as u8;
            assert!(!ML_KEM_1024.check_encapsulation_key(&bad_ek));
            assert!(
                ML_KEM_1024
                    .encapsulate_internal(&bad_ek, &[0x3B; 32])
                    .is_err()
            );

            let mut bad_meta = meta_v4.clone();
            bad_meta.scan_kem_ek = VersionedKemEnvelope {
                suite: KemSuiteId::X25519MlKem1024Shake256,
                payload: bad_ek,
            };
            assert!(
                derive_stealth_output_v4(&bad_meta, &[0x77; 32], None).is_none(),
                "StealthV4 must refuse non-canonical ML-KEM-1024 ek"
            );
        }
    }

    // 2. Wrong lengths & ML-KEM-768 cross-parameter confusion:
    let (ek768, dk768) = ML_KEM_768.keygen_internal(&[0x19; 32], &[0x2A; 32]);
    let (_, ct768) = ML_KEM_768
        .encapsulate_internal(&ek768, &[0x3B; 32])
        .unwrap();
    assert!(!ML_KEM_1024.check_encapsulation_key(&ek768));
    assert!(!ML_KEM_1024.check_encapsulation_key(&ek[..ek.len() - 1]));
    assert!(
        ML_KEM_1024
            .encapsulate_internal(&ek768, &[0x3B; 32])
            .is_err()
    );
    assert!(ML_KEM_1024.decapsulate(&dk768, &ct).is_err());
    assert!(ML_KEM_1024.prepare_decapsulation_key(&dk768).is_err());
    assert!(ML_KEM_1024.decapsulate(&dk, &ct768).is_err());
    assert!(prepared.decapsulate(&ct768).is_err());
    assert!(ML_KEM_1024.decapsulate(&dk, &ct[..ct.len() - 1]).is_err());

    // 3. Corrupted H(ek) and corrupted embedded ek inside dk rejected identically:
    let mut bad_h_bytes = dk.as_bytes().to_vec();
    let h_off = 768 * 4 + 32;
    bad_h_bytes[h_off] ^= 0x01;
    let bad_h_dk = MlKemDecapsulationKey::from_bytes(&bad_h_bytes);
    assert!(!ML_KEM_1024.check_decapsulation_key(bad_h_dk.as_bytes()));
    assert!(ML_KEM_1024.decapsulate(&bad_h_dk, &ct).is_err());
    assert!(ML_KEM_1024.prepare_decapsulation_key(&bad_h_dk).is_err());

    let mut bad_emb_bytes = dk.as_bytes().to_vec();
    bad_emb_bytes[384 * 4] ^= 0x80;
    let bad_emb_dk = MlKemDecapsulationKey::from_bytes(&bad_emb_bytes);
    assert!(ML_KEM_1024.decapsulate(&bad_emb_dk, &ct).is_err());
    assert!(ML_KEM_1024.prepare_decapsulation_key(&bad_emb_dk).is_err());

    // 4. Implicit rejection on malleated ciphertexts matches bit-for-bit across direct & prepared:
    for bad_ct in [
        {
            let mut c = ct.clone();
            c[0] ^= 0x01;
            c
        },
        {
            let mut c = ct.clone();
            let last = c.len() - 1;
            c[last] ^= 0x80;
            c
        },
        vec![0x00u8; ML_KEM_1024.ciphertext_bytes],
        vec![0xffu8; ML_KEM_1024.ciphertext_bytes],
    ] {
        let rej_direct = ML_KEM_1024.decapsulate(&dk, &bad_ct).unwrap();
        let rej_prep = prepared.decapsulate(&bad_ct).unwrap();
        assert_eq!(rej_direct, rej_prep);
        assert_ne!(rej_direct, ss);
    }
}

// ---------------------------------------------------------------------------------------------
// ML-DSA-87 Adversarial Wycheproof-Class Suite
// ---------------------------------------------------------------------------------------------

#[test]
fn wycheproof_ml_dsa_87_adversarial() {
    let (pk, sk) = ML_DSA_87.keygen_internal(&[0x87; 32]);
    let prepared = ML_DSA_87
        .prepare_public_key(&pk)
        .expect("valid ML-DSA-87 pk");
    let msg = b"ML-DSA-87-Category-5-Adversarial-Vector";
    let ctx = b"XCR.HYBRID.ACCOUNT.V1";
    let sig = ML_DSA_87
        .sign(sk.as_bytes(), msg, ctx, &[0x11; 32])
        .unwrap();
    assert_eq!(sig.len(), ML_DSA_87.signature_bytes);
    assert!(ML_DSA_87.verify(&pk, msg, ctx, &sig));
    assert!(prepared.verify(msg, ctx, &sig));

    // Max 255-byte context accepted; 256-byte context rejected on both sign & verify:
    let max_ctx = [0x66u8; 255];
    let sig_max = ML_DSA_87
        .sign(sk.as_bytes(), msg, &max_ctx, &[0x22; 32])
        .unwrap();
    assert!(ML_DSA_87.verify(&pk, msg, &max_ctx, &sig_max));
    assert!(prepared.verify(msg, &max_ctx, &sig_max));
    let over_ctx = [0x66u8; 256];
    assert!(
        ML_DSA_87
            .sign(sk.as_bytes(), msg, &over_ctx, &[0x22; 32])
            .is_err()
    );
    assert!(!ML_DSA_87.verify(&pk, msg, &over_ctx, &sig_max));
    assert!(!prepared.verify(msg, &over_ctx, &sig_max));

    // Bit flips across c_tilde (0..64), z (64..64+7*640=4544), and hint h (4544..4627):
    for &off in &[0usize, 31, 63, 64, 2000, 4543, 4544, 4626] {
        let mut bad = sig.clone();
        bad[off] ^= 0x01;
        assert!(!ML_DSA_87.verify(&pk, msg, ctx, &bad), "flip at {off}");
        assert!(!prepared.verify(msg, ctx, &bad), "prepared flip at {off}");
    }

    // Non-canonical ML-DSA-87 hint encodings (`omega = 75`, `k = 8`, hint bytes = `4544..4627`):
    let hint_start = ML_DSA_87.signature_bytes - (75 + 8);
    // (a) Overflowing cumulative count > omega (76 > 75):
    let mut bad_omega = sig.clone();
    bad_omega[hint_start + 75 + 7] = 76;
    assert!(!ML_DSA_87.verify(&pk, msg, ctx, &bad_omega));
    assert!(!prepared.verify(msg, ctx, &bad_omega));
    // (b) Non-monotonic cumulative counts k_0 = 2, k_1 = 1:
    let mut bad_mono = sig.clone();
    bad_mono[hint_start..].fill(0);
    bad_mono[hint_start] = 1;
    bad_mono[hint_start + 1] = 2;
    bad_mono[hint_start + 75] = 2;
    bad_mono[hint_start + 76] = 1;
    assert!(!ML_DSA_87.verify(&pk, msg, ctx, &bad_mono));
    assert!(!prepared.verify(msg, ctx, &bad_mono));
    // (c) Non-increasing indices within a single polynomial row (5, 5):
    let mut bad_dup_idx = sig.clone();
    bad_dup_idx[hint_start..].fill(0);
    bad_dup_idx[hint_start] = 5;
    bad_dup_idx[hint_start + 1] = 5;
    for b in &mut bad_dup_idx[hint_start + 75..] {
        *b = 2;
    }
    assert!(!ML_DSA_87.verify(&pk, msg, ctx, &bad_dup_idx));
    assert!(!prepared.verify(msg, ctx, &bad_dup_idx));
    // (d) Non-zero trailing padding after last hint index:
    let mut bad_pad = sig.clone();
    bad_pad[hint_start..].fill(0);
    bad_pad[hint_start + 74] = 0x01; // non-zero beyond k_7 = 0
    assert!(!ML_DSA_87.verify(&pk, msg, ctx, &bad_pad));
    assert!(!prepared.verify(msg, ctx, &bad_pad));

    // Cross-parameter & wrong-length rejections:
    let (pk65, sk65) = ML_DSA_65.keygen_internal(&[0x65; 32]);
    let sig65 = ML_DSA_65
        .sign(sk65.as_bytes(), msg, ctx, &[0x11; 32])
        .unwrap();
    assert!(ML_DSA_87.prepare_public_key(&pk65).is_none());
    assert!(!ML_DSA_87.verify(&pk65, msg, ctx, &sig));
    assert!(!ML_DSA_87.verify(&pk, msg, ctx, &sig65));
    assert!(!prepared.verify(msg, ctx, &sig65));
    assert!(!ML_DSA_87.verify(&pk, msg, ctx, &sig[..sig.len() - 1]));
    assert!(!prepared.verify(msg, ctx, &sig[..sig.len() - 1]));
}

// ---------------------------------------------------------------------------------------------
// RFC 4231 (HMAC-SHA256 & HMAC-SHA512) and RFC 5869 (HKDF-SHA256) + HKDF-SHA3-512 Vectors
// ---------------------------------------------------------------------------------------------

#[test]
fn rfc4231_hmac_sha256_sha512_and_rfc5869_hkdf_vectors() {
    // --- RFC 4231 Section 4: ALL 7 official Test Cases for HMAC-SHA-256 and HMAC-SHA-512 ---
    let rfc4231_cases: &[(&[u8], &[u8], &str, &str)] = &[
        // TC 1:
        (
            &[0x0bu8; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        // TC 2:
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        // TC 3:
        (
            &[0xaau8; 20],
            &[0xddu8; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39\
             bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
        ),
        // TC 4:
        (
            &[
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
            ],
            &[0xcdu8; 50],
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db\
             a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
        ),
        // TC 5 (full untruncated digests; RFC 4231 specifies 128-bit truncation = first 16 bytes):
        (
            &[0x0cu8; 20],
            b"Test With Truncation",
            "a3b6167473100ee06e0c796c2955552b",
            "415fad6271580a531d4179bc891d87a6",
        ),
        // TC 6 (131-byte key > both 64B SHA-256 and 128B SHA-512 block sizes):
        (
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
             6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        ),
        // TC 7 (131-byte key + 152-byte data):
        (
            &[0xaau8; 131],
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944\
             b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
        ),
    ];

    for (idx, &(key, data, want256, want512)) in rfc4231_cases.iter().enumerate() {
        let mac256 = hmac_sha256(key, data);
        let mac512 = hmac_sha512(key, data);
        let exp256 = hex(want256);
        let exp512 = hex(want512);
        assert_eq!(
            &mac256[..exp256.len()],
            exp256.as_slice(),
            "RFC 4231 HMAC-SHA256 TC {}",
            idx + 1
        );
        assert_eq!(
            &mac512[..exp512.len()],
            exp512.as_slice(),
            "RFC 4231 HMAC-SHA512 TC {}",
            idx + 1
        );
    }

    // --- RFC 5869 Appendix A: ALL 3 official HKDF-SHA-256 Test Cases ---
    // A.1 Basic:
    let ikm1 = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt1 = hex("000102030405060708090a0b0c");
    let info1 = hex("f0f1f2f3f4f5f6f7f8f9");
    let prk1 = hkdf_extract_sha256(&salt1, &ikm1);
    assert_eq!(
        prk1.as_slice(),
        hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5").as_slice()
    );
    let mut okm1 = [0u8; 42];
    assert!(hkdf_expand_sha256(&prk1, &info1, &mut okm1));
    assert_eq!(
        okm1.as_slice(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
            .as_slice()
    );

    // A.2 Longer inputs/outputs (80-byte IKM/salt/info, 82-byte OKM):
    let ikm2: Vec<u8> = (0x00u8..=0x4f).collect();
    let salt2: Vec<u8> = (0x60u8..=0xaf).collect();
    let info2: Vec<u8> = (0xb0u8..=0xff).collect();
    let prk2 = hkdf_extract_sha256(&salt2, &ikm2);
    assert_eq!(
        prk2.as_slice(),
        hex("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244").as_slice()
    );
    let mut okm2 = [0u8; 82];
    assert!(hkdf_expand_sha256(&prk2, &info2, &mut okm2));
    assert_eq!(
        okm2.as_slice(),
        hex(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f1d87"
        )
        .as_slice()
    );

    // A.3 Zero-length salt and info:
    let prk3 = hkdf_extract_sha256(&[], &ikm1);
    assert_eq!(
        prk3.as_slice(),
        hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04").as_slice()
    );
    let mut okm3 = [0u8; 42];
    assert!(hkdf_expand_sha256(&prk3, &[], &mut okm3));
    assert_eq!(
        okm3.as_slice(),
        hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
            .as_slice()
    );

    // Adversarial RFC 5869 boundary checks (exact max 255*32 accepted, max+1 rejected):
    let mut exact_max_256 = vec![0u8; HKDF_SHA256_MAX_OUTPUT_BYTES];
    assert!(hkdf_expand_sha256(&prk1, b"max", &mut exact_max_256));
    let mut over_max_256 = vec![0u8; HKDF_SHA256_MAX_OUTPUT_BYTES + 1];
    assert!(!hkdf_expand_sha256(&prk1, b"max", &mut over_max_256));
    assert!(over_max_256.iter().all(|&b| b == 0));

    // --- HMAC-SHA3-512 & HKDF-SHA3-512 boundary & adversarial checks ---
    let long_key_sha3 = [0xABu8; 73]; // > 72-byte SHA3-512 sponge rate
    let hashed_key_sha3 = sha3_512(&long_key_sha3);
    assert_eq!(
        hmac_sha3_512(&long_key_sha3, b"credits-xcr-32"),
        hmac_sha3_512(&hashed_key_sha3, b"credits-xcr-32")
    );
    let prk_sha3_empty = hkdf_extract_sha3_512(b"", b"ikm-sha3");
    let prk_sha3_zeros = hkdf_extract_sha3_512(&[0u8; 64], b"ikm-sha3");
    assert_eq!(prk_sha3_empty, prk_sha3_zeros);
    assert_eq!(
        hkdf_expand_sha3_512(&prk_sha3_empty, b"info", &mut []),
        Err(HdError::InvalidOutputLength)
    );
    let mut exact_max_sha3 = vec![0u8; HKDF_SHA3_512_MAX_OUTPUT_BYTES];
    assert!(hkdf_expand_sha3_512(&prk_sha3_empty, b"max", &mut exact_max_sha3).is_ok());
    let mut over_max_sha3 = vec![0u8; HKDF_SHA3_512_MAX_OUTPUT_BYTES + 1];
    assert_eq!(
        hkdf_expand_sha3_512(&prk_sha3_empty, b"max", &mut over_max_sha3),
        Err(HdError::InvalidOutputLength)
    );
}
