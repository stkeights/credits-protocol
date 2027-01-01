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

//! Checks `xcr-crypto`'s from-scratch SHA-256 against the official NIST CAVP / SHAVS
//! byte-oriented FIPS 180-4 vectors (`tests/vectors/fips180/`, see its README):
//! ShortMsg, LongMsg, and the Monte Carlo test from the SHAVS validation document.
//!
//! Every ShortMsg / LongMsg vector is checked twice: once through the one-shot function, and
//! once through the streaming API with the input split at an uneven point. These tests do
//! **not** claim NIST CAVP certification.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use xcr_crypto::{Sha256, sha256};

fn read_vectors(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/fips180")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| panic!("bad hex: {s}")))
        .collect()
}

enum Line<'a> {
    Header(&'a str, &'a str),
    Field(&'a str, &'a str),
}

fn parse(text: &str) -> Vec<Line<'_>> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            let (k, v) = inner.split_once('=').unwrap_or((inner, ""));
            out.push(Line::Header(k.trim(), v.trim()));
        } else {
            let (k, v) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("unparseable line: {line}"));
            out.push(Line::Field(k.trim(), v.trim()));
        }
    }
    out
}

fn num(v: &str) -> usize {
    v.parse().unwrap_or_else(|_| panic!("bad number: {v}"))
}

fn expected_records(text: &str, key: &str) -> usize {
    text.lines()
        .filter(|l| l.trim_start().starts_with(&format!("{key} = ")))
        .count()
}

fn sha256_streaming(msg: &[u8], split: usize) -> [u8; 32] {
    let split = split.min(msg.len());
    let (a, b) = msg.split_at(split);
    let mut hasher = Sha256::new();
    hasher.update(a);
    hasher.update(b);
    hasher.finalize()
}

#[test]
fn sha256_short_and_long_messages() {
    let mut total = 0;
    for kind in ["ShortMsg", "LongMsg"] {
        let name = format!("SHA256{kind}.rsp");
        let text = read_vectors(&name);
        let (mut len, mut msg) = (None, None);
        let mut checked = 0;
        for line in parse(&text) {
            match line {
                Line::Header("L", v) => assert_eq!(num(v), 32, "{name}"),
                Line::Field("Len", v) => len = Some(num(v)),
                Line::Field("Msg", v) => msg = Some(hex(v)),
                Line::Field("MD", v) => {
                    let len_bits = len.take().expect("Len before MD");
                    assert_eq!(len_bits % 8, 0, "{name}: bit-oriented vector");
                    let full = msg.take().expect("Msg before MD");
                    let m = &full[..len_bits / 8];
                    let want = hex(v);
                    assert_eq!(
                        sha256(m).as_slice(),
                        want.as_slice(),
                        "{name} Len={len_bits}"
                    );
                    assert_eq!(
                        sha256_streaming(m, m.len() / 3).as_slice(),
                        want.as_slice(),
                        "{name} Len={len_bits} (streaming)"
                    );
                    checked += 1;
                }
                _ => {}
            }
        }
        assert_eq!(checked, expected_records(&text, "MD"), "{name}");
        assert!(checked > 0, "{name}: no vectors");
        total += checked;
    }
    assert_eq!(total, 65 + 64, "expected 65 ShortMsg + 64 LongMsg");
}

/// NIST SHAVS §6.4 Monte Carlo test for SHA-256:
/// `MD0 = MD1 = MD2 = Seed`; for `i = 3..1002`, `Mi = MD[i-3] ‖ MD[i-2] ‖ MD[i-1]`,
/// `MD[i] = SHA-256(Mi)`; checkpoint = `MD1002`, then repeat for 100 checkpoints.
#[test]
fn sha256_monte_carlo() {
    let name = "SHA256Monte.rsp";
    let text = read_vectors(name);
    let mut seed: Option<[u8; 32]> = None;
    let mut checked = 0;
    for line in parse(&text) {
        match line {
            Line::Header("L", v) => assert_eq!(num(v), 32, "{name}"),
            Line::Field("Seed", v) => {
                let bytes = hex(v);
                seed = Some(bytes.as_slice().try_into().expect("32-byte seed"));
            }
            Line::Field("COUNT", v) => assert_eq!(num(v), checked, "{name}"),
            Line::Field("MD", v) => {
                let mut md0 = seed.expect("Seed before MD");
                let mut md1 = md0;
                let mut md2 = md0;
                for _ in 3..1003 {
                    let mut mi = [0u8; 96];
                    mi[..32].copy_from_slice(&md0);
                    mi[32..64].copy_from_slice(&md1);
                    mi[64..].copy_from_slice(&md2);
                    let next = sha256(&mi);
                    md0 = md1;
                    md1 = md2;
                    md2 = next;
                }
                let want = hex(v);
                assert_eq!(md2.as_slice(), want.as_slice(), "{name} COUNT={checked}");
                seed = Some(md2);
                checked += 1;
            }
            _ => {}
        }
    }
    assert_eq!(checked, 100, "{name}");
}
