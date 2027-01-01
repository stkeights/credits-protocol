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

//! Checks `xcr-crypto`'s from-scratch SLH-DSA (FIPS 205) against the official NIST ACVP test
//! vectors (`tests/vectors/fips205/`, see its README for provenance), for both supported
//! SHAKE-128 parameter sets (`SLH-DSA-SHAKE-128s` and `SLH-DSA-SHAKE-128f`):
//! - `keyGen`: every case must produce the expected public and secret key from `(skSeed, skPrf,
//!   pkSeed)` via both `slh_keygen_internal` and `SlhDsaSecretKey::keygen_from_seed`.
//! - `sigGen`: every case must produce the expected signature byte for byte, deterministic and
//!   hedged, through the pure (context string) and internal interfaces. Each produced signature
//!   must also verify.
//! - `sigVer`: every case must accept or reject exactly as NIST expects (valid signatures,
//!   tampered `R`, `SIG_FORS`, `SIG_HT`, modified messages, and wrong-length signatures).
//!
//! Unsupported parameter sets (SHA2 and 192/256-bit variants) and HashSLH-DSA (`preHash`) groups
//! are skipped, counted, and reported — never silently ignored.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use xcr_crypto::slh_dsa::{
    slh_256s_keygen_internal, slh_256s_sign_internal, slh_256s_verify_internal,
    slh_keygen_internal, slh_sign_internal, slh_verify_internal,
};
use xcr_crypto::{
    SLH_DSA_256S_ACCOUNT_CONTEXT, SLH_DSA_SHAKE_128F, SLH_DSA_SHAKE_128S, SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256S_SIG_BYTES, SlhDsa256sPublicKey, SlhDsa256sSecretKey, SlhDsaError,
    SlhDsaParams, SlhDsaSecretKey, verify_slh_dsa, verify_slh_dsa_256s, verify_slh_dsa_any,
};

// ---------------------------------------------------------------------------------------------
// Minimal JSON reader (enough for ACVP files; the crate has no dependencies)
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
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
    fn bool(&self, key: &str) -> bool {
        match self.field(key) {
            Json::Bool(b) => *b,
            other => panic!("{key} is not a bool: {other:?}"),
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

fn load(name: &str) -> Json {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/fips205")
        .join(name);
    let text = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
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

fn params(name: &str) -> Option<SlhDsaParams> {
    match name {
        "SLH-DSA-SHAKE-128s" => Some(SLH_DSA_SHAKE_128S),
        "SLH-DSA-SHAKE-128f" => Some(SLH_DSA_SHAKE_128F),
        "SLH-DSA-SHAKE-256s" => Some(SLH_DSA_SHAKE_256S),
        "SLH-DSA-SHA2-128s" | "SLH-DSA-SHA2-128f" | "SLH-DSA-SHA2-192s" | "SLH-DSA-SHA2-192f"
        | "SLH-DSA-SHA2-256s" | "SLH-DSA-SHA2-256f" | "SLH-DSA-SHAKE-192s"
        | "SLH-DSA-SHAKE-192f" | "SLH-DSA-SHAKE-256f" => None,
        other => panic!("unknown parameter set {other}"),
    }
}

fn arr16(v: &[u8]) -> [u8; 16] {
    v.try_into().expect("16 bytes")
}

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().expect("32 bytes")
}

fn arr64(v: &[u8]) -> [u8; 64] {
    v.try_into().expect("64 bytes")
}

/// Which FIPS 205 interface a test group exercises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interface {
    /// Algorithms 22/24: pure-mode message + context string.
    Pure,
    /// Algorithms 19/20 on `M'`.
    Internal,
}

fn interface(group: &Json) -> Option<Interface> {
    let iface = group.str("signatureInterface");
    let pre = group.str("preHash");
    match (iface, pre) {
        ("external", "pure") => Some(Interface::Pure),
        ("internal", "none") => Some(Interface::Internal),
        ("external", "preHash") => None,
        other => panic!("unexpected test group shape {other:?}"),
    }
}

#[test]
fn slh_dsa_key_generation() {
    let doc = load("SLH-DSA-keyGen-FIPS205-internalProjection.json");
    assert_eq!(doc.str("algorithm"), "SLH-DSA");
    assert_eq!(doc.str("mode"), "keyGen");
    let (mut checked, mut skipped_params) = (0, 0);
    for group in doc.arr("testGroups") {
        let tests = group.arr("tests");
        let Some(p) = params(group.str("parameterSet")) else {
            skipped_params += tests.len();
            continue;
        };
        for case in tests {
            let tc = case.num("tcId");
            assert!(!case.bool("deferred"), "{} tcId={tc} deferred", p.name());
            let want_sk = case.hex("sk");
            let want_pk = case.hex("pk");

            if p == SLH_DSA_SHAKE_256S {
                let sk_seed = arr32(&case.hex("skSeed"));
                let sk_prf = arr32(&case.hex("skPrf"));
                let pk_seed = arr32(&case.hex("pkSeed"));
                let (sk, pk) = slh_256s_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
                assert_eq!(pk.as_slice(), want_pk, "{} tcId={tc} pk", p.name());
                assert_eq!(sk.as_slice(), want_sk, "{} tcId={tc} sk", p.name());

                let mut seed = [0u8; 96];
                seed[0..32].copy_from_slice(&sk_seed);
                seed[32..64].copy_from_slice(&sk_prf);
                seed[64..96].copy_from_slice(&pk_seed);
                let wrapped = SlhDsa256sSecretKey::keygen_from_seed(seed);
                assert_eq!(
                    wrapped.public_key().to_bytes().as_slice(),
                    want_pk,
                    "{} tcId={tc} keygen_from_seed pk",
                    p.name()
                );
                assert_eq!(
                    wrapped.to_bytes().as_slice(),
                    want_sk,
                    "{} tcId={tc} keygen_from_seed sk",
                    p.name()
                );
            } else {
                let sk_seed = arr16(&case.hex("skSeed"));
                let sk_prf = arr16(&case.hex("skPrf"));
                let pk_seed = arr16(&case.hex("pkSeed"));

                let (sk, pk) = slh_keygen_internal(p, &sk_seed, &sk_prf, &pk_seed);
                assert_eq!(pk.as_slice(), want_pk, "{} tcId={tc} pk", p.name());
                assert_eq!(sk.as_slice(), want_sk, "{} tcId={tc} sk", p.name());

                let mut seed = [0u8; 48];
                seed[0..16].copy_from_slice(&sk_seed);
                seed[16..32].copy_from_slice(&sk_prf);
                seed[32..48].copy_from_slice(&pk_seed);
                let wrapped = SlhDsaSecretKey::keygen_from_seed(p, seed);
                assert_eq!(
                    wrapped.public_key().to_bytes().as_slice(),
                    want_pk,
                    "{} tcId={tc} keygen_from_seed pk",
                    p.name()
                );
                assert_eq!(
                    wrapped.to_bytes().as_slice(),
                    want_sk,
                    "{} tcId={tc} keygen_from_seed sk",
                    p.name()
                );
            }

            checked += 1;
        }
    }
    assert_eq!(checked, 30);
    assert_eq!(skipped_params, 90);
    println!(
        "SLH-DSA keyGen vectors passed: {checked} (skipped {skipped_params} unsupported parameter-set cases)"
    );
}

#[test]
fn slh_dsa_signature_generation() {
    let doc = load("SLH-DSA-sigGen-FIPS205-internalProjection.json");
    assert_eq!(doc.str("algorithm"), "SLH-DSA");
    assert_eq!(doc.str("mode"), "sigGen");
    let (mut checked, mut skipped_params, mut skipped_prehash) = (0, 0, 0);
    for group in doc.arr("testGroups") {
        let tests = group.arr("tests");
        let Some(p) = params(group.str("parameterSet")) else {
            skipped_params += tests.len();
            continue;
        };
        let Some(iface) = interface(group) else {
            skipped_prehash += tests.len();
            continue;
        };
        let deterministic = group.bool("deterministic");
        for case in tests {
            let tc = case.num("tcId");
            assert!(!case.bool("deferred"), "{} tcId={tc} deferred", p.name());
            let addrnd = if deterministic {
                None
            } else {
                Some(arr16(&case.hex("additionalRandomness")))
            };
            let sk = arr64(&case.hex("sk"));
            let pk = arr32(&case.hex("pk"));
            let msg = case.hex("message");
            let want = case.hex("signature");
            let (got, verifies) = match iface {
                Interface::Pure => {
                    let ctx = case.hex("context");
                    let sig = SlhDsaSecretKey::from_bytes(p, sk)
                        .sign(&msg, &ctx, addrnd)
                        .unwrap();
                    let ok = verify_slh_dsa(p, &pk, &msg, &ctx, &sig);
                    (sig, ok)
                }
                Interface::Internal => {
                    let sig = slh_sign_internal(p, &msg, &sk, addrnd);
                    let ok = slh_verify_internal(p, &msg, &sig, &pk);
                    (sig, ok)
                }
            };
            assert_eq!(got, want, "{} {iface:?} tcId={tc} signature", p.name());
            assert!(verifies, "{} {iface:?} tcId={tc} own signature", p.name());
            checked += 1;
        }
    }
    assert_eq!(checked, 56);
    assert_eq!(skipped_params, 0);
    assert_eq!(skipped_prehash, 48);
    println!(
        "SLH-DSA sigGen vectors passed: {checked} (skipped {skipped_params} unsupported parameter-set cases, {skipped_prehash} HashSLH-DSA cases)"
    );
}

#[test]
fn slh_dsa_signature_verification() {
    let doc = load("SLH-DSA-sigVer-FIPS205-internalProjection.json");
    assert_eq!(doc.str("algorithm"), "SLH-DSA");
    assert_eq!(doc.str("mode"), "sigVer");
    let (mut checked, mut accepted, mut skipped_params, mut skipped_prehash) = (0, 0, 0, 0);
    for group in doc.arr("testGroups") {
        let tests = group.arr("tests");
        let Some(p) = params(group.str("parameterSet")) else {
            skipped_params += tests.len();
            continue;
        };
        let Some(iface) = interface(group) else {
            skipped_prehash += tests.len();
            continue;
        };
        for case in tests {
            let tc = case.num("tcId");
            assert!(!case.bool("deferred"), "{} tcId={tc} deferred", p.name());
            let pk = arr32(&case.hex("pk"));
            let msg = case.hex("message");
            let sig = case.hex("signature");
            let got = match iface {
                Interface::Pure => verify_slh_dsa(p, &pk, &msg, &case.hex("context"), &sig),
                Interface::Internal => slh_verify_internal(p, &msg, &sig, &pk),
            };
            let want = case.bool("testPassed");
            assert_eq!(
                got,
                want,
                "{} {iface:?} tcId={tc} ({})",
                p.name(),
                case.str("reason")
            );
            accepted += usize::from(want);
            checked += 1;
        }
    }
    assert_eq!(checked, 56);
    assert_eq!(accepted, 8);
    assert_eq!(skipped_params, 0);
    assert_eq!(skipped_prehash, 28);
    assert!(
        accepted > 0 && accepted < checked,
        "need both valid and invalid cases"
    );
    println!(
        "SLH-DSA sigVer vectors passed: {checked} ({accepted} valid, {} rejected; skipped {skipped_params} unsupported parameter-set cases, {skipped_prehash} HashSLH-DSA cases)",
        checked - accepted
    );
}

/// Comprehensive FIPS 205 `SLH-DSA-SHAKE-256s` (`n = 32`, NIST Category 5, `29,792`-byte
/// signature) Algorithm 19/20 (`internal`) and Algorithm 22/24 (`pure` with context) deterministic
/// KAT, hedged signing, and adversarial tamper/malformed-signature verification suite seeded
/// directly from the official NIST ACVP `SLH-DSA-SHAKE-256s` `keyGen` test vectors.
#[test]
fn slh_dsa_256s_siggen_sigver_deterministic_and_adversarial_vectors() {
    let doc = load("SLH-DSA-keyGen-FIPS205-internalProjection.json");
    let mut keys_256s: Vec<([u8; 128], [u8; 64])> = Vec::new();
    for group in doc.arr("testGroups") {
        if group.str("parameterSet") != "SLH-DSA-SHAKE-256s" {
            continue;
        }
        for case in group.arr("tests") {
            let sk: [u8; 128] = case.hex("sk").try_into().expect("128-byte 256s sk");
            let pk: [u8; 64] = case.hex("pk").try_into().expect("64-byte 256s pk");
            keys_256s.push((sk, pk));
        }
    }
    assert!(
        keys_256s.len() >= 2,
        "expected >= 2 official NIST ACVP SLH-DSA-SHAKE-256s keyGen cases"
    );

    let (sk0, pk0) = keys_256s[0];
    let (_sk1, pk1) = keys_256s[1];
    let wrapped_sk = SlhDsa256sSecretKey::from_bytes(sk0);
    let wrapped_pk = SlhDsa256sPublicKey::from_bytes(pk0);
    assert_eq!(wrapped_sk.public_key(), wrapped_pk);

    // 1. Algorithm 19/20 (Internal) deterministic & hedged round-trip + determinism pin:
    let msg = b"FIPS-205-SLH-DSA-SHAKE-256s-ACVP-KAT";
    let int_det_a = slh_256s_sign_internal(msg, &sk0, None);
    let int_det_b = slh_256s_sign_internal(msg, &sk0, None);
    assert_eq!(int_det_a.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
    assert_eq!(
        int_det_a, int_det_b,
        "Algorithm 19 deterministic signing must be bit-identical"
    );
    assert!(slh_256s_verify_internal(msg, &int_det_a, &pk0));
    // Internal signature MUST NOT verify under Pure interface (missing `0x00 || len(ctx) || ctx`).
    assert!(!verify_slh_dsa_256s(&pk0, msg, b"", &int_det_a));

    // Hedged internal signing produces a distinct valid signature:
    let opt_rand = [0xA5u8; 32];
    let int_hedged = slh_256s_sign_internal(msg, &sk0, Some(opt_rand));
    assert_eq!(int_hedged.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
    assert_ne!(int_hedged, int_det_a);
    assert!(slh_256s_verify_internal(msg, &int_hedged, &pk0));

    // 2. Algorithm 22/24 (Pure mode) across empty, account-context, and max 255-byte context:
    let max_ctx = [0x42u8; 255];
    type PureCase<'a> = (&'a [u8], &'a [u8], Option<[u8; 32]>);
    let pure_cases: &[PureCase<'_>] = &[
        (b"", b"", None),
        (msg, SLH_DSA_256S_ACCOUNT_CONTEXT, None),
        (msg, &max_ctx, Some([0x3Cu8; 32])),
    ];
    let mut pure_sig_main = Vec::new();
    for (idx, &(m, ctx, rand)) in pure_cases.iter().enumerate() {
        let sig = wrapped_sk
            .sign(m, ctx, rand)
            .expect("valid pure SLH-DSA-256s sign");
        assert_eq!(sig.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
        assert!(verify_slh_dsa_256s(&pk0, m, ctx, &sig));
        assert!(wrapped_pk.verify(m, ctx, &sig));
        assert!(verify_slh_dsa_any(SLH_DSA_SHAKE_256S, &pk0, m, ctx, &sig));
        // Pure signature MUST NOT verify under raw internal interface on `m` alone:
        assert!(!slh_256s_verify_internal(m, &sig, &pk0));
        // Wrong context and swapped ACVP public key MUST fail:
        assert!(!verify_slh_dsa_256s(&pk0, m, b"wrong-ctx", &sig));
        assert!(!verify_slh_dsa_256s(&pk1, m, ctx, &sig));
        if idx == 1 {
            pure_sig_main = sig;
        }
    }

    // Over-long context (256 bytes) rejected on both sign and verify:
    let too_long_ctx = [0x55u8; 256];
    assert_eq!(
        wrapped_sk.sign(msg, &too_long_ctx, None),
        Err(SlhDsaError::ContextTooLong)
    );
    assert!(!verify_slh_dsa_256s(
        &pk0,
        msg,
        &too_long_ctx,
        &pure_sig_main
    ));
    assert!(!verify_slh_dsa_any(
        SLH_DSA_SHAKE_256S,
        &pk0,
        msg,
        &too_long_ctx,
        &pure_sig_main
    ));

    // 3. Adversarial structural tamper matrix across R (0..32), SIG_FORS (32..10_592),
    //    and SIG_HT (10_592..29_792) + length/key mismatches:
    const FORS_START: usize = 32;
    const HT_START: usize = 32 + 22 * (1 + 14) * 32; // 10,592
    let tamper_offsets = [
        0usize,
        15,
        31,
        FORS_START,
        FORS_START + 512,
        HT_START - 1,
        HT_START,
        20_000,
        SLH_DSA_SHAKE_256S_SIG_BYTES - 1,
    ];
    for &off in &tamper_offsets {
        let mut bad = pure_sig_main.clone();
        bad[off] ^= 0x01;
        assert!(
            !verify_slh_dsa_256s(&pk0, msg, SLH_DSA_256S_ACCOUNT_CONTEXT, &bad),
            "tampered 256s signature at offset {off} must be rejected"
        );
    }
    // Truncated, extended, empty, wrong-message, and wrong-pk-length rejections:
    assert!(!verify_slh_dsa_256s(
        &pk0,
        msg,
        SLH_DSA_256S_ACCOUNT_CONTEXT,
        &pure_sig_main[..SLH_DSA_SHAKE_256S_SIG_BYTES - 1]
    ));
    let mut extended = pure_sig_main.clone();
    extended.push(0x00);
    assert!(!verify_slh_dsa_256s(
        &pk0,
        msg,
        SLH_DSA_256S_ACCOUNT_CONTEXT,
        &extended
    ));
    assert!(!verify_slh_dsa_256s(
        &pk0,
        msg,
        SLH_DSA_256S_ACCOUNT_CONTEXT,
        &[]
    ));
    assert!(!verify_slh_dsa_256s(
        &pk0,
        b"different-message",
        SLH_DSA_256S_ACCOUNT_CONTEXT,
        &pure_sig_main
    ));
    assert!(!verify_slh_dsa_any(
        SLH_DSA_SHAKE_256S,
        &pk0[..32],
        msg,
        SLH_DSA_256S_ACCOUNT_CONTEXT,
        &pure_sig_main
    ));
    // Passing SHAKE-256s to n=16 SlhDsaSecretKey::try_from_bytes fails closed without panicking:
    assert_eq!(
        SlhDsaSecretKey::try_from_bytes(SLH_DSA_SHAKE_256S, [0u8; 64]).err(),
        Some(SlhDsaError::InvalidParamSet)
    );
    let wrong_param_sk = SlhDsaSecretKey::from_bytes(SLH_DSA_SHAKE_256S, [0u8; 64]);
    assert_eq!(
        wrong_param_sk.sign(msg, b"", None),
        Err(SlhDsaError::InvalidParamSet)
    );
}
