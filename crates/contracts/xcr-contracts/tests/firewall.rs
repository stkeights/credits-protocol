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

//! Keeps the contract rules sealed off from the operating system and nondeterminism.
//!
//! A rule that read a file, a socket, the clock, global mutable state, or the random generator
//! could give two honest nodes two different answers. This test reads every source file of all 14
//! workspace crates, fails if any crate names a forbidden API outside its tests and explicit
//! crate-relative allowlist, verifies zero third-party shipped dependencies across the entire
//! workspace, audits `build.rs` scripts, and checks exact allowed dependency graphs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Paths and tokens that reach outside the process, introduce mutable/global state, or make a
/// result depend on when or where it runs (`07 HIGH-06`).
const FORBIDDEN: &[&str] = &[
    "std::fs",
    "std::net",
    "std::process",
    "std::thread",
    "std::env",
    "std::io",
    "std::time",
    "std::path",
    "SystemTime",
    "Instant",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "ToSocketAddrs",
    "os_random",
    "xcr_csprng",
    "xcr_os_rng",
    "unsafe",
    "extern \"C\"",
    "extern \"system\"",
    "extern {",
    "HashMap",
    "HashSet",
    "RandomState",
    "f32",
    "f64",
    "OnceLock",
    "LazyLock",
    "lazy_static",
    "Mutex",
    "RwLock",
    "thread_local!",
    "Box::leak",
    "std::sync::atomic",
    "core::sync::atomic",
    "AtomicBool",
    "AtomicI8",
    "AtomicI16",
    "AtomicI32",
    "AtomicI64",
    "AtomicIsize",
    "AtomicPtr",
    "AtomicU8",
    "AtomicU16",
    "AtomicU32",
    "AtomicU64",
    "AtomicUsize",
    "env!",
    "option_env!",
    "include_bytes!",
];

/// Precise crate-relative allowlist for sealed crates where a single-init deterministic cache or
/// documented wallet-only helper is safe.
/// Each entry is `(crate_name, crate_relative_path, forbidden_token)`.
const SEALED_FILE_ALLOWLIST: &[(&str, &str, &str)] = &[
    // Deterministic generator table cache.
    ("xcr-bulletproofs", "src/bulletproof.rs", "OnceLock"),
    // Wallet-only convenience helper `encrypt_with_os_rng`; never called on-chain.
    ("xcr-bulletproofs", "src/iso20022_receipt.rs", "os_random"),
];

/// Precise crate-relative allowlist for unsealed rule dependencies (`xcr-stark`, `xcr-stark-circuits`).
const UNSEALED_FILE_ALLOWLIST: &[(&str, &str, &str)] = &[
    // Analytic soundness-bit reporting helpers (never used inside consensus verification).
    ("xcr-stark", "src/soundness.rs", "f64"),
    ("xcr-stark", "src/lib.rs", "f64"),
    // Deterministic empty-node Merkle hash cache.
    ("xcr-stark-circuits", "src/pool/note_tree.rs", "OnceLock"),
    // Ephemeral committee keygen convenience helper `RpoXmssKeypair::generate`; never called during verification.
    ("xcr-stark", "src/rpo_xmss.rs", "os_random"),
];

/// Explicit `#[cfg(any(test, feature = "release-suite"))]` probe & pinned-vector modules that are
/// NOT part of consensus execution (`07 HIGH-06`: only these explicitly listed paths may skip the
/// consensus firewall under `release-suite`, preventing arbitrary code from hiding behind that
/// feature flag).
const RELEASE_SUITE_PROBE_FILES: &[(&str, &str)] = &[
    ("xcr-csprng", "src/release_probe.rs"),
    ("xcr-primitives", "src/release_probe.rs"),
    ("xcr-codec", "src/release_probe.rs"),
    ("xcr-crypto", "src/release_probe.rs"),
    ("xcr-bulletproofs", "src/release_probe.rs"),
    ("xcr-stark", "src/release_probe.rs"),
    ("xcr-stark-circuits", "src/release_probe.rs"),
    ("xcr-contracts", "src/release_probe.rs"),
    ("xcr-ponc", "src/release_probe.rs"),
    ("xcr-consensus", "src/release_probe.rs"),
    ("xcr-state", "src/release_probe.rs"),
    ("xcr-state", "src/wal_vector_tests.rs"),
    ("xcr-wire-protocol", "src/release_probe.rs"),
    ("xcr-wire-protocol", "src/p2p/wire_tests.rs"),
    ("xcr-wire-protocol", "src/rpc/wire_tests.rs"),
    ("xcr-epoch-kernel", "src/release_probe.rs"),
    ("xcr-epoch-kernel", "src/seal_chain_tests.rs"),
    ("xcr-state-transition", "src/release_probe.rs"),
];

/// Plain values from `std::net` that a message may carry: an address is data, like a number.
/// Everything else under `std::net` opens a socket and stays forbidden.
const NET_VALUE_TYPES: &[&str] = &[
    "IpAddr",
    "Ipv4Addr",
    "Ipv6Addr",
    "SocketAddr",
    "SocketAddrV4",
    "SocketAddrV6",
];

/// Workspace crates a sealed crate may depend on (zero third-party dependencies).
const ALLOWED_DEPS: &[(&str, &[&str])] = &[
    ("xcr-codec", &[]),
    (
        "xcr-contracts",
        &["xcr-primitives", "xcr-crypto", "xcr-codec"],
    ),
    ("xcr-bulletproofs", &["xcr-primitives", "xcr-crypto"]),
    (
        "xcr-wire-protocol",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-codec",
            "xcr-contracts",
            "xcr-ponc",
            "xcr-consensus",
        ],
    ),
    (
        "xcr-epoch-kernel",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-ponc",
            "xcr-consensus",
            "xcr-state",
            "xcr-wire-protocol",
        ],
    ),
    (
        "xcr-state",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-codec",
            "xcr-contracts",
            "xcr-bulletproofs",
            // Not sealed (see `UNSEALED_RULE_DEPS`): light-client suite 0x04 verifies recursive STARKs.
            "xcr-stark",
        ],
    ),
    (
        "xcr-state-transition",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-contracts",
            "xcr-consensus",
            "xcr-wire-protocol",
            "xcr-state",
            // Not sealed (see `UNSEALED_RULE_DEPS`): the pool's STARK proofs are a consensus
            // rule; `xcr-stark-circuits` defines them and the `xcr-stark` engine verifies them.
            "xcr-stark",
            "xcr-stark-circuits",
        ],
    ),
];

/// Allowed workspace dependencies for non-sealed workspace crates (`07 HIGH-06`: ensures third-party
/// dependencies like `rand` or `chrono` cannot be smuggled into `xcr-primitives`, `xcr-crypto`,
/// `xcr-ponc`, `xcr-consensus`, `xcr-stark`, `xcr-stark-circuits`, or `xcr-csprng`).
const NON_SEALED_ALLOWED_DEPS: &[(&str, &[&str])] = &[
    ("xcr-csprng", &[]),
    ("xcr-primitives", &[]),
    ("xcr-crypto", &["xcr-csprng", "xcr-primitives", "xcr-codec"]),
    ("xcr-stark", &["xcr-primitives", "xcr-crypto"]),
    (
        "xcr-stark-circuits",
        &["xcr-primitives", "xcr-crypto", "xcr-stark"],
    ),
    (
        "xcr-ponc",
        &[
            "xcr-primitives",
            "xcr-crypto",
            "xcr-stark",
            "xcr-stark-circuits",
        ],
    ),
    (
        "xcr-consensus",
        &["xcr-primitives", "xcr-crypto", "xcr-ponc"],
    ),
];

/// Rules-layer crates a sealed crate may depend on although they are not sealed themselves,
/// each with every line outside its tests that names a forbidden API, and why that line gives
/// every node the same answer.
const UNSEALED_RULE_DEPS: &[(&str, &[(&str, &str)])] = &[
    (
        "xcr-stark",
        &[
            ("src/par.rs", "std::thread::available_parallelism()"),
            ("src/par.rs", "std::thread::scope(|s| {"),
            ("src/par.rs", "let found = std::thread::scope(|s| {"),
        ],
    ),
    (
        "xcr-stark-circuits",
        &[("src/pq_reserves.rs", "xcr_crypto::os_random_32(),")],
    ),
];

/// Non-sealed workspace crates and their crate-relative allowlist for forbidden tokens.
const OTHER_CRATE_ALLOWLIST: &[(&str, &str, &str)] = &[
    // `xcr-primitives` embeds build-time version metadata (`OUT_DIR`, `XCR_SEMVER_VERSION`,
    // `XCR_COMPUTED_GIT_SHA`, `XCR_FULL_VERSION`).
    ("xcr-primitives", "src/lib.rs", "env!"),
    // `xcr-csprng` is the sole crate allowed to call OS entropy FFI and volatile zeroize.
    ("xcr-csprng", "src/csprng.rs", "unsafe"),
    ("xcr-csprng", "src/csprng.rs", "extern \"C\""),
    ("xcr-csprng", "src/csprng.rs", "extern \"system\""),
    ("xcr-csprng", "src/csprng.rs", "OnceLock"),
    ("xcr-csprng", "src/csprng.rs", "std::fs"),
    ("xcr-csprng", "src/csprng.rs", "std::io"),
    ("xcr-csprng", "src/zeroize.rs", "unsafe"),
    ("xcr-csprng", "src/zeroize.rs", "core::sync::atomic"),
    // `xcr-crypto` wraps `xcr-csprng` for prover/wallet keygen & zeroize, precomputed curve
    // tables, lock-free verified SIMD backend registration, deterministic LRU verification cache,
    // and parallel stealth scanning (verification paths are strictly deterministic).
    ("xcr-crypto", "src/lib.rs", "os_random"),
    ("xcr-crypto", "src/backend.rs", "OnceLock"),
    ("xcr-crypto", "src/custody_codecs.rs", "os_random"),
    ("xcr-crypto", "src/os_random.rs", "os_random"),
    ("xcr-crypto", "src/os_random.rs", "xcr_csprng"),
    ("xcr-crypto", "src/edwards25519.rs", "OnceLock"),
    ("xcr-crypto", "src/hd_derivation.rs", "xcr_csprng"),
    ("xcr-crypto", "src/hybrid.rs", "os_random"),
    ("xcr-crypto", "src/hybrid_handshake.rs", "os_random"),
    ("xcr-crypto", "src/ml_kem.rs", "os_random"),
    ("xcr-crypto", "src/omr.rs", "os_random"),
    ("xcr-crypto", "src/prepared_cache.rs", "Mutex"),
    ("xcr-crypto", "src/signing_keys.rs", "os_random"),
    ("xcr-crypto", "src/slh_dsa.rs", "xcr_csprng"),
    ("xcr-crypto", "src/stealth.rs", "std::thread"),
    ("xcr-crypto", "src/stealth.rs", "os_random"),
    ("xcr-crypto", "src/stealth.rs", "xcr_csprng"),
    ("xcr-crypto", "src/zeroize.rs", "xcr_csprng"),
];

const OTHER_CRATES: &[&str] = &[
    "xcr-primitives",
    "xcr-csprng",
    "xcr-crypto",
    "xcr-ponc",
    "xcr-consensus",
];

fn workspace_crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("Cargo.toml").is_file() && dir.join("crates").is_dir())
        .expect("workspace root")
        .join("crates")
}

fn all_workspace_crate_names() -> Vec<String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(workspace_crates()).expect("read crates directory") {
        let path = entry.expect("directory entry").path();
        if !path.is_dir() {
            continue;
        }
        if path.join("Cargo.toml").is_file() {
            names.push(path.file_name().unwrap().to_string_lossy().into_owned());
            continue;
        }
        for inner in fs::read_dir(&path).expect("read group directory") {
            let inner = inner.expect("directory entry").path();
            if inner.join("Cargo.toml").is_file() {
                names.push(inner.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
    }
    names.sort();
    names
}

fn crate_dir(name: &str) -> PathBuf {
    let root = workspace_crates();
    for entry in fs::read_dir(&root).expect("read crates directory") {
        let path = entry.expect("directory entry").path();
        if !path.is_dir() {
            continue;
        }
        if path.file_name().and_then(|s| s.to_str()) == Some(name)
            && path.join("Cargo.toml").is_file()
        {
            return path;
        }
        let nested = path.join(name);
        if nested.join("Cargo.toml").is_file() {
            return nested;
        }
    }
    panic!("crate {name} is not in {}", root.display());
}

fn crate_rel_path(crate_root: &Path, file: &Path) -> String {
    file.strip_prefix(crate_root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The directory that holds the files of the modules `file` declares with `mod x;`.
fn module_dir(file: &Path) -> PathBuf {
    let parent = file.parent().expect("file has a directory");
    match file.file_stem().and_then(|s| s.to_str()) {
        Some("lib" | "main" | "mod") => parent.to_path_buf(),
        Some(stem) => parent.join(stem),
        None => parent.to_path_buf(),
    }
}

/// Files compiled strictly for `#[cfg(test)]` (`mod x;` preceded by `#[cfg(test)]`).
/// Non-test `feature = "release-suite"` files are NOT blindly skipped here; only the explicit
/// [`RELEASE_SUITE_PROBE_FILES`] list is exempt (`07 HIGH-06`).
fn test_only_files(files: &[PathBuf]) -> Vec<PathBuf> {
    let mut test_only = Vec::new();
    for file in files {
        let text = fs::read_to_string(file).expect("read source file");
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        for pair in lines.windows(2) {
            let Some(name) = pair[1]
                .strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(';'))
            else {
                continue;
            };
            if pair[0] == "#[cfg(test)]" {
                let dir = module_dir(file);
                test_only.push(dir.join(format!("{name}.rs")));
                test_only.push(dir.join(name));
            }
        }
    }
    test_only
}

fn is_release_suite_probe(crate_name: &str, rel_path: &str) -> bool {
    RELEASE_SUITE_PROBE_FILES
        .iter()
        .any(|&(c, p)| c == crate_name && p == rel_path)
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Lexes Rust source preserving line breaks (`\n`), stripping `//` line comments, nested `/* */`
/// block comments, normal/byte/raw string literal contents, and char literal contents — EXCEPT
/// keeping ABI strings immediately following `extern` (so `extern "C"` and `extern "system"`
/// remain detectable) (`07 HIGH-06`).
fn strip_comments_and_literals(text: &str) -> String {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    let preceded_by_extern = |buf: &str| -> bool {
        let trimmed = buf.trim_end();
        trimmed.ends_with("extern")
            && (trimmed.len() == 6 || !is_ident_char(trimmed.as_bytes()[trimmed.len() - 7]))
    };

    while i < len {
        // Line comment `//...`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < len && depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`.
        let raw_start = if bytes[i] == b'r' && (i == 0 || !is_ident_char(bytes[i - 1])) {
            Some(i + 1)
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && i + 1 < len
            && bytes[i + 1] == b'r'
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                j += 1;
                out.push_str("\"\"");
                while j < len {
                    if bytes[j] == b'\n' {
                        out.push('\n');
                        j += 1;
                    } else if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && j + 1 + matched < len
                            && bytes[j + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            j += 1 + hashes;
                            break;
                        }
                        j += 1;
                    } else {
                        j += 1;
                    }
                }
                i = j;
                continue;
            }
        }
        // Normal or byte/c string literal: `"..."`, `b"..."`, `c"..."`.
        let str_quote = if bytes[i] == b'"' {
            Some(i)
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && i + 1 < len
            && bytes[i + 1] == b'"'
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(qpos) = str_quote {
            let keep_abi = qpos == i && preceded_by_extern(&out);
            let mut j = qpos + 1;
            let content_start = j;
            while j < len {
                if bytes[j] == b'\\' && j + 1 < len {
                    if bytes[j + 1] == b'\n' {
                        out.push('\n');
                    }
                    j += 2;
                } else if bytes[j] == b'"' {
                    break;
                } else {
                    if !keep_abi && bytes[j] == b'\n' {
                        out.push('\n');
                    }
                    j += 1;
                }
            }
            if keep_abi {
                out.push('"');
                if let Ok(abi) = std::str::from_utf8(&bytes[content_start..j.min(len)]) {
                    out.push_str(abi);
                }
                out.push('"');
            } else {
                out.push_str("\"\"");
            }
            i = (j + 1).min(len);
            continue;
        }
        // Char literal `'x'`, `'\''`, `'\u{..}'`, `b'x'` — distinguish from lifetimes `'a` / `'static`.
        let char_quote = if bytes[i] == b'\'' {
            Some(i)
        } else if bytes[i] == b'b'
            && i + 1 < len
            && bytes[i + 1] == b'\''
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(qpos) = char_quote {
            if qpos + 2 < len && bytes[qpos + 1] == b'\\' {
                let mut j = qpos + 2;
                if j < len {
                    j += 1;
                }
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    out.push_str("' '");
                    i = j + 1;
                    continue;
                }
            } else if qpos + 1 < len
                && bytes[qpos + 1] != b'\''
                && bytes[qpos + 1] != b'\n'
                && let Some(ch) = text[qpos + 1..].chars().next()
            {
                let after = qpos + 1 + ch.len_utf8();
                if after < len && bytes[after] == b'\'' {
                    out.push_str("' '");
                    i = after + 1;
                    continue;
                }
            }
        }

        // Preserve original UTF-8 scalar.
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// One non-test line from a source file: `(1-based line number, original line, lexed code line)`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RuleLine<'a> {
    number: usize,
    raw: &'a str,
    code: String,
}

/// The lines of `text` outside items marked `#[cfg(test)]`, using string/comment-aware brace
/// counting so `"{"`, `'{'`, `r#"{"#`, or `// {` inside a `#[cfg(test)]` block never corrupts
/// brace depth or skips the rest of the file (`07 HIGH-06`).
fn rule_lines(text: &str) -> Vec<RuleLine<'_>> {
    let stripped = strip_comments_and_literals(text);
    let raw_lines: Vec<&str> = text.lines().collect();
    let code_lines: Vec<&str> = stripped.lines().collect();

    let mut kept = Vec::new();
    let mut skipping = false;
    let mut depth = 0i64;
    let mut opened = false;
    for (idx, raw) in raw_lines.iter().enumerate() {
        let code = code_lines.get(idx).copied().unwrap_or("");
        let code_trimmed = code.trim();
        if !skipping && code_trimmed == "#[cfg(test)]" {
            (skipping, depth, opened) = (true, 0, false);
            continue;
        }
        if skipping {
            if code_trimmed.is_empty() || code_trimmed.starts_with("#[") {
                continue;
            }
            depth += code.matches('{').count() as i64 - code.matches('}').count() as i64;
            opened |= code.contains('{');
            if (opened && depth <= 0) || (!opened && code_trimmed.ends_with(';')) {
                skipping = false;
            }
            continue;
        }
        kept.push(RuleLine {
            number: idx + 1,
            raw,
            code: code.to_owned(),
        });
    }
    kept
}

/// Matches `word` inside `code`, enforcing identifier boundaries for identifier/macro keywords so
/// substrings like `0x0f32`, `buf64`, `unsafe_code`, or `AtomicSwapOffer` do not false-positive
/// while `unsafe`, `f32`, `f64`, `env!`, `Mutex`, `AtomicU64`, etc. always match accurately.
fn code_contains_forbidden(code: &str, word: &str) -> bool {
    let needs_word_boundary = matches!(
        word,
        "f32"
            | "f64"
            | "unsafe"
            | "Mutex"
            | "RwLock"
            | "OnceLock"
            | "LazyLock"
            | "lazy_static"
            | "HashMap"
            | "HashSet"
            | "RandomState"
            | "SystemTime"
            | "Instant"
            | "TcpStream"
            | "TcpListener"
            | "UdpSocket"
            | "ToSocketAddrs"
            | "AtomicBool"
            | "AtomicI8"
            | "AtomicI16"
            | "AtomicI32"
            | "AtomicI64"
            | "AtomicIsize"
            | "AtomicPtr"
            | "AtomicU8"
            | "AtomicU16"
            | "AtomicU32"
            | "AtomicU64"
            | "AtomicUsize"
    ) || word.ends_with('!');

    if !needs_word_boundary {
        return code.contains(word);
    }
    let bytes = code.as_bytes();
    let wlen = word.len();
    let mut start = 0usize;
    while let Some(rel) = code[start..].find(word) {
        let idx = start + rel;
        let before_ok = idx == 0 || !is_ident_char(bytes[idx - 1]);
        let after = idx + wlen;
        let after_ok = word.ends_with('!') || after == bytes.len() || !is_ident_char(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = idx + wlen;
    }
    false
}

/// Whether every name `stmt` takes from `std::net` is a plain value type in [`NET_VALUE_TYPES`].
/// Rejects empty/unclosed brace lists (`use std::net::{` alone is NEVER vacuously true), wildcards
/// (`*`), bare `std::net`, and any non-value item such as `TcpListener` (`07 HIGH-06`).
fn names_only_net_values(stmt: &str) -> bool {
    let compact: String = stmt.chars().filter(|c| !c.is_whitespace()).collect();
    let total_net = compact.matches("std::net").count();
    let total_net_colons = compact.matches("std::net::").count();
    if total_net == 0 || total_net != total_net_colons {
        return false;
    }
    compact.split("std::net::").skip(1).all(|rest| {
        if let Some(after_open) = rest.strip_prefix('{') {
            let Some((inside, _)) = after_open.split_once('}') else {
                return false;
            };
            let mut count = 0usize;
            for item in inside.split(',').filter(|s| !s.is_empty()) {
                let ident = item.split("as").next().unwrap_or(item);
                if !NET_VALUE_TYPES.contains(&ident) {
                    return false;
                }
                count += 1;
            }
            count > 0
        } else {
            let name = rest
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            !name.is_empty() && NET_VALUE_TYPES.contains(&name)
        }
    })
}

/// Splits top-level comma-separated items inside a Rust `use` brace group `{ ... }`.
fn split_top_level_use_items(group: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in group.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let part = group[start..i].trim();
                if !part.is_empty() {
                    items.push(part);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = group[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

/// Detects grouped `std::{...}` imports (e.g., `use std::{fs, env, io, time, net::TcpListener};`)
/// that would otherwise bypass literal `"std::fs"` substring matching (`07 HIGH-06`).
fn grouped_std_forbidden_tokens(stmt: &str) -> Vec<&'static str> {
    let compact: String = stmt.chars().filter(|c| !c.is_whitespace()).collect();
    let mut hits = Vec::new();
    let mut search = compact.as_str();
    while let Some(pos) = search.find("std::{") {
        let after = &search[pos + "std::{".len()..];
        let mut depth = 1usize;
        let mut close_idx = None;
        for (i, ch) in after.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = close_idx else {
            hits.push("std::net");
            break;
        };
        let group = &after[..end];
        for item in split_top_level_use_items(group) {
            let root = item
                .split("::")
                .next()
                .unwrap_or("")
                .split("as")
                .next()
                .unwrap_or("");
            match root {
                "fs" => hits.push("std::fs"),
                "env" => hits.push("std::env"),
                "io" => hits.push("std::io"),
                "time" => hits.push("std::time"),
                "process" => hits.push("std::process"),
                "thread" => hits.push("std::thread"),
                "path" => hits.push("std::path"),
                "net" => {
                    let expanded = format!("std::{item}");
                    if !names_only_net_values(&expanded) {
                        hits.push("std::net");
                    }
                }
                _ => {}
            }
        }
        search = &after[end + 1..];
    }
    hits
}

/// Joins multi-line `use ...;` statements from `lines`, returning `(start_line_number, joined_stmt)`
/// plus a set of line numbers belonging to a multi-line `use` so `std::net` is evaluated on the
/// complete statement instead of an unclosed fragment (`07 HIGH-06`).
fn collect_use_statements(lines: &[RuleLine<'_>]) -> (Vec<(usize, String)>, BTreeSet<usize>) {
    let mut stmts = Vec::new();
    let mut multiline_use_lines = BTreeSet::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].code.trim();
        let is_use_start = trimmed.starts_with("use ")
            || trimmed.starts_with("pub use ")
            || trimmed.starts_with("pub(crate) use ")
            || trimmed.starts_with("pub(super) use ");
        if is_use_start {
            let start_num = lines[i].number;
            let mut joined = String::from(trimmed);
            let mut j = i;
            while !joined.contains(';') && j + 1 < lines.len() {
                j += 1;
                joined.push(' ');
                joined.push_str(lines[j].code.trim());
            }
            if j > i {
                for l in &lines[i..=j] {
                    multiline_use_lines.insert(l.number);
                }
            }
            stmts.push((start_num, joined));
            i = j + 1;
        } else {
            i += 1;
        }
    }
    (stmts, multiline_use_lines)
}

/// Scans one non-test source file (`text`) and yields `(line_number, raw_line, forbidden_token)`
/// violations (handling comments, strings, grouped `std::{...}`, and multi-line `use std::net::{...}`).
fn scan_source_violations(text: &str) -> Vec<(usize, String, &'static str)> {
    let kept = rule_lines(text);
    let (use_stmts, multiline_use_lines) = collect_use_statements(&kept);
    let mut violations = Vec::new();

    // 1. Check complete `use ...;` statements for grouped `std::{...}` and multi-line `std::net`.
    for (start_num, stmt) in &use_stmts {
        for tok in grouped_std_forbidden_tokens(stmt) {
            violations.push((*start_num, stmt.clone(), tok));
        }
        if multiline_use_lines.contains(start_num)
            && stmt.contains("std::net")
            && !names_only_net_values(stmt)
        {
            violations.push((*start_num, stmt.clone(), "std::net"));
        }
    }

    // 2. Check every non-test code line against all FORBIDDEN tokens.
    for line in &kept {
        if line.code.trim().is_empty() {
            continue;
        }
        for &word in FORBIDDEN {
            if !code_contains_forbidden(&line.code, word) {
                continue;
            }
            if word == "std::net"
                && (multiline_use_lines.contains(&line.number) || names_only_net_values(&line.code))
            {
                continue;
            }
            violations.push((line.number, line.raw.to_owned(), word));
        }
    }
    violations
}

/// Full TOML shipped dependency extractor covering `[dependencies]`, `[build-dependencies]`,
/// `[target.*.dependencies]`, `[target.*.build-dependencies]`, `[dependencies.<crate>]` subtables,
/// and renamed `package = "..."` dependencies (`07 HIGH-06`). Excludes dev-dependencies.
fn parse_shipped_deps(manifest: &str) -> Vec<String> {
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Section {
        Other,
        DirectTable,
        Subtable { default_pkg: String },
    }

    fn strip_toml_comment(line: &str) -> &str {
        let bytes = line.as_bytes();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        for (i, &b) in bytes.iter().enumerate() {
            if in_double {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_double = false;
                }
            } else if in_single {
                if b == b'\'' {
                    in_single = false;
                }
            } else {
                match b {
                    b'"' => in_double = true,
                    b'\'' => in_single = true,
                    b'#' => return &line[..i],
                    _ => {}
                }
            }
        }
        line
    }

    fn unquote(val: &str) -> Option<String> {
        let v = val.trim();
        if v.len() >= 2
            && ((v.starts_with('"') && v.ends_with('"'))
                || (v.starts_with('\'') && v.ends_with('\'')))
        {
            Some(v[1..v.len() - 1].to_owned())
        } else {
            None
        }
    }

    fn split_header_segments(header: &str) -> Vec<String> {
        let mut segs = Vec::new();
        let mut cur = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        for ch in header.chars() {
            if in_double {
                if escaped {
                    cur.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_double = false;
                } else {
                    cur.push(ch);
                }
            } else if in_single {
                if ch == '\'' {
                    in_single = false;
                } else {
                    cur.push(ch);
                }
            } else {
                match ch {
                    '"' => in_double = true,
                    '\'' => in_single = true,
                    '.' => {
                        segs.push(cur.trim().to_owned());
                        cur.clear();
                    }
                    _ => cur.push(ch),
                }
            }
        }
        segs.push(cur.trim().to_owned());
        segs
    }

    fn extract_inline_package(rhs: &str) -> Option<String> {
        let inner = rhs.trim().strip_prefix('{')?.strip_suffix('}')?;
        let mut start = 0usize;
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let bytes = inner.as_bytes();
        for i in 0..=bytes.len() {
            let at_end = i == bytes.len();
            let b = if at_end { b',' } else { bytes[i] };
            if !at_end {
                if in_double {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_double = false;
                    }
                    continue;
                } else if in_single {
                    if b == b'\'' {
                        in_single = false;
                    }
                    continue;
                } else if b == b'"' {
                    in_double = true;
                    continue;
                } else if b == b'\'' {
                    in_single = true;
                    continue;
                }
            }
            if b == b',' {
                let item = inner[start..i].trim();
                if let Some((k, v)) = item.split_once('=')
                    && k.trim() == "package"
                    && let Some(pkg) = unquote(v)
                {
                    return Some(pkg);
                }
                start = i + 1;
            }
        }
        None
    }

    let mut deps = Vec::new();
    let mut section = Section::Other;
    let mut pending_subtable: Option<(String, Option<String>)> = None;

    let flush = |pending: &mut Option<(String, Option<String>)>, out: &mut Vec<String>| {
        if let Some((default_pkg, override_pkg)) = pending.take() {
            let pkg = override_pkg.unwrap_or(default_pkg);
            if !out.contains(&pkg) {
                out.push(pkg);
            }
        }
    };

    for raw_line in manifest.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut pending_subtable, &mut deps);
            if line.starts_with("[[") {
                section = Section::Other;
                continue;
            }
            let segs = split_header_segments(&line[1..line.len() - 1]);
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            section = match refs.as_slice() {
                ["dependencies"]
                | ["build-dependencies"]
                | ["target", _, "dependencies"]
                | ["target", _, "build-dependencies"] => Section::DirectTable,
                ["dependencies", dep]
                | ["build-dependencies", dep]
                | ["target", _, "dependencies", dep]
                | ["target", _, "build-dependencies", dep]
                    if !dep.is_empty() =>
                {
                    Section::Subtable {
                        default_pkg: (*dep).to_owned(),
                    }
                }
                _ => Section::Other,
            };
            if let Section::Subtable { ref default_pkg } = section {
                pending_subtable = Some((default_pkg.clone(), None));
            }
            continue;
        }
        match &section {
            Section::Other => {}
            Section::DirectTable => {
                let Some((lhs, rhs)) = line.split_once('=') else {
                    continue;
                };
                let key_segs = split_header_segments(lhs.trim());
                if key_segs.len() == 2 && key_segs[1] == "package" {
                    if let Some(pkg) = unquote(rhs)
                        && !deps.contains(&pkg)
                    {
                        deps.push(pkg);
                    }
                    continue;
                }
                let dep_alias = key_segs.first().map(String::as_str).unwrap_or("");
                if dep_alias.is_empty() {
                    continue;
                }
                let pkg = extract_inline_package(rhs).unwrap_or_else(|| dep_alias.to_owned());
                if !deps.contains(&pkg) {
                    deps.push(pkg);
                }
            }
            Section::Subtable { .. } => {
                if let Some((lhs, rhs)) = line.split_once('=')
                    && lhs.trim() == "package"
                    && let Some(pkg) = unquote(rhs)
                    && let Some((_, override_pkg)) = pending_subtable.as_mut()
                {
                    *override_pkg = Some(pkg);
                }
            }
        }
    }
    flush(&mut pending_subtable, &mut deps);
    deps
}

#[test]
fn firewall_covers_every_workspace_crate_without_gaps_or_overlap() {
    let on_disk = all_workspace_crate_names();
    let mut covered = BTreeSet::new();
    for &(name, _) in ALLOWED_DEPS {
        assert!(
            covered.insert(name.to_owned()),
            "duplicate crate `{name}` in ALLOWED_DEPS"
        );
    }
    for &(name, _) in UNSEALED_RULE_DEPS {
        assert!(
            covered.insert(name.to_owned()),
            "duplicate crate `{name}` across ALLOWED_DEPS / UNSEALED_RULE_DEPS"
        );
    }
    for &name in OTHER_CRATES {
        assert!(
            covered.insert(name.to_owned()),
            "duplicate crate `{name}` across firewall partitions"
        );
    }
    let covered_vec: Vec<String> = covered.into_iter().collect();
    assert_eq!(
        on_disk, covered_vec,
        "ALLOWED_DEPS ∪ UNSEALED_RULE_DEPS ∪ OTHER_CRATES must equal all workspace crates"
    );

    // Every crate must also have an explicit allowed-deps entry.
    let mut dep_covered = BTreeSet::new();
    for &(name, _) in ALLOWED_DEPS {
        assert!(dep_covered.insert(name.to_owned()));
    }
    for &(name, _) in NON_SEALED_ALLOWED_DEPS {
        assert!(dep_covered.insert(name.to_owned()));
    }
    let dep_covered_vec: Vec<String> = dep_covered.into_iter().collect();
    assert_eq!(
        on_disk, dep_covered_vec,
        "ALLOWED_DEPS ∪ NON_SEALED_ALLOWED_DEPS must equal all workspace crates"
    );
}

#[test]
fn sealed_crates_name_no_operating_system_api() {
    let mut problems = Vec::new();
    let mut seen = Vec::new();
    for &(name, _) in ALLOWED_DEPS {
        let root = crate_dir(name);
        let mut files = Vec::new();
        rust_files(&root.join("src"), &mut files);
        assert!(!files.is_empty(), "{name} has no source files");
        let test_only = test_only_files(&files);
        for file in &files {
            let rel = crate_rel_path(&root, file);
            if test_only.iter().any(|t| file.starts_with(t)) || is_release_suite_probe(name, &rel) {
                continue;
            }
            let text = fs::read_to_string(file).expect("read source file");
            for (number, _raw, word) in scan_source_violations(&text) {
                if let Some(index) = SEALED_FILE_ALLOWLIST
                    .iter()
                    .position(|&(c, p, w)| c == name && p == rel && w == word)
                {
                    seen.push(index);
                } else {
                    problems.push(format!("{name}/{rel}:{number}: {word}"));
                }
            }
        }
    }
    for (index, entry) in SEALED_FILE_ALLOWLIST.iter().enumerate() {
        if !seen.contains(&index) {
            problems.push(format!("stale SEALED_FILE_ALLOWLIST entry: {entry:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "sealed crates reach outside:\n{}",
        problems.join("\n")
    );
}

#[test]
fn unsealed_rule_deps_reach_outside_only_where_listed() {
    let mut problems = Vec::new();
    let mut seen_unsealed_allowlist = Vec::new();
    for &(name, allowed) in UNSEALED_RULE_DEPS {
        assert!(
            ALLOWED_DEPS.iter().any(|(_, deps)| deps.contains(&name)),
            "{name} is listed as an unsealed rule dependency but no sealed crate uses it"
        );
        let root = crate_dir(name);
        let mut files = Vec::new();
        rust_files(&root.join("src"), &mut files);
        assert!(!files.is_empty(), "{name} has no source files");
        let test_only = test_only_files(&files);
        let mut seen = Vec::new();
        for file in &files {
            let rel = crate_rel_path(&root, file);
            if test_only.iter().any(|t| file.starts_with(t)) || is_release_suite_probe(name, &rel) {
                continue;
            }
            let text = fs::read_to_string(file).expect("read source file");
            for (number, raw, word) in scan_source_violations(&text) {
                if let Some(index) = UNSEALED_FILE_ALLOWLIST
                    .iter()
                    .position(|&(c, p, w)| c == name && p == rel && w == word)
                {
                    seen_unsealed_allowlist.push(index);
                    continue;
                }
                let listed = allowed
                    .iter()
                    .position(|&(p, l)| p == rel && l == raw.trim());
                if let Some(index) = listed {
                    seen.push(index);
                } else {
                    problems.push(format!("{name}/{rel}:{number}: {word}"));
                }
            }
        }
        for (index, entry) in allowed.iter().enumerate() {
            if !seen.contains(&index) {
                problems.push(format!("{name}: listed line no longer found: {entry:?}"));
            }
        }
    }
    for (index, entry) in UNSEALED_FILE_ALLOWLIST.iter().enumerate() {
        if !seen_unsealed_allowlist.contains(&index) {
            problems.push(format!("stale UNSEALED_FILE_ALLOWLIST entry: {entry:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "unsealed rule dependencies reach outside where not listed:\n{}",
        problems.join("\n")
    );
}

#[test]
fn all_workspace_crates_depend_only_on_allowed_pure_crates_with_zero_external_deps() {
    let mut problems = Vec::new();
    for &(name, allowed) in ALLOWED_DEPS.iter().chain(NON_SEALED_ALLOWED_DEPS.iter()) {
        let manifest =
            fs::read_to_string(crate_dir(name).join("Cargo.toml")).expect("read manifest");
        for dep in parse_shipped_deps(&manifest) {
            if !allowed.contains(&dep.as_str()) {
                problems.push(format!("{name} may not depend on `{dep}`"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "forbidden shipped dependencies detected:\n{}",
        problems.join("\n")
    );
}

#[test]
fn only_listed_crates_may_have_build_scripts_and_build_scripts_stay_clean() {
    let mut problems = Vec::new();
    for name in all_workspace_crate_names() {
        let build_rs = crate_dir(&name).join("build.rs");
        if !build_rs.is_file() {
            continue;
        }
        if name != "xcr-primitives" {
            problems.push(format!("unexpected build.rs in `{name}`"));
            continue;
        }
        let text = fs::read_to_string(&build_rs).expect("read build.rs");
        for (number, _raw, word) in scan_source_violations(&text) {
            // `xcr-primitives/build.rs` legitimately reads `BUILD_NUMBER`/`.git` via `std::fs`,
            // `std::env`, and `std::path`, but must never invoke processes, sockets, or unsafe!
            if matches!(word, "std::fs" | "std::env" | "std::path") {
                continue;
            }
            problems.push(format!("{name}/build.rs:{number}: {word}"));
        }
    }
    assert!(
        problems.is_empty(),
        "build script firewall failed:\n{}",
        problems.join("\n")
    );
}

#[test]
fn remaining_workspace_crates_respect_determinism_firewall() {
    let mut problems = Vec::new();
    let mut seen = Vec::new();
    for &name in OTHER_CRATES {
        let root = crate_dir(name);
        let mut files = Vec::new();
        rust_files(&root.join("src"), &mut files);
        let test_only = test_only_files(&files);
        for file in &files {
            let rel = crate_rel_path(&root, file);
            if test_only.iter().any(|t| file.starts_with(t)) || is_release_suite_probe(name, &rel) {
                continue;
            }
            let text = fs::read_to_string(file).expect("read source file");
            for (number, _raw, word) in scan_source_violations(&text) {
                if let Some(index) = OTHER_CRATE_ALLOWLIST
                    .iter()
                    .position(|&(c, p, w)| c == name && p == rel && w == word)
                {
                    seen.push(index);
                } else {
                    problems.push(format!("{name}/{rel}:{number}: {word}"));
                }
            }
        }
    }
    for (index, entry) in OTHER_CRATE_ALLOWLIST.iter().enumerate() {
        if !seen.contains(&index) {
            problems.push(format!("stale OTHER_CRATE_ALLOWLIST entry: {entry:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "remaining workspace crates have unlisted firewall tokens:\n{}",
        problems.join("\n")
    );
}

#[test]
fn the_net_value_exception_admits_addresses_only() {
    assert!(names_only_net_values("use std::net::SocketAddr;"));
    assert!(names_only_net_values(
        "use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};"
    ));
    assert!(!names_only_net_values(
        "use std::net::{SocketAddr, UdpSocket};"
    ));
    assert!(!names_only_net_values("use std::net::TcpListener;"));
    assert!(!names_only_net_values("use std::net;"));
    assert!(!names_only_net_values(
        "let s = std::net::UdpSocket::bind(a);"
    ));
    // 07 HIGH-06 regression: unclosed or empty brace list is NEVER vacuously true!
    assert!(!names_only_net_values("use std::net::{"));
    assert!(!names_only_net_values("use std::net::{};"));
    assert!(!names_only_net_values("use std::net::*;"));
}

#[test]
fn test_items_are_skipped_with_string_and_comment_aware_braces() {
    let text = "use a;\n\
                #[cfg(test)]\n\
                mod tests {\n\
                    const S: &str = \"{\";\n\
                    const C: char = '{';\n\
                    const R: &str = r#\"{{{\"#;\n\
                    // {\n\
                    /* {{ /* { */ */\n\
                    use std::fs;\n\
                }\n\
                pub use b;\n\
                #[cfg(test)]\n\
                mod kit;\n\
                use std::fs;\n";
    let kept: Vec<&str> = rule_lines(text).into_iter().map(|l| l.raw).collect();
    assert_eq!(kept, ["use a;", "pub use b;", "use std::fs;"]);
}

#[test]
fn firewall_catches_grouped_multiline_imports_new_tokens_and_toml_bypasses() {
    // 1. Grouped `use std::{...}` imports caught.
    let grouped = "use std::{fs, env, net::TcpListener};\n";
    let hits: Vec<&str> = scan_source_violations(grouped)
        .into_iter()
        .map(|(_, _, w)| w)
        .collect();
    assert!(hits.contains(&"std::fs"), "{hits:?}");
    assert!(hits.contains(&"std::env"), "{hits:?}");
    assert!(hits.contains(&"std::net"), "{hits:?}");
    assert!(hits.contains(&"TcpListener"), "{hits:?}");

    // 2. Multi-line `use std::net::{\n TcpListener,\n};` caught, while valid multi-line values pass.
    let bad_multiline_net = "use std::net::{\n    TcpListener,\n};\n";
    let bad_hits: Vec<&str> = scan_source_violations(bad_multiline_net)
        .into_iter()
        .map(|(_, _, w)| w)
        .collect();
    assert!(bad_hits.contains(&"std::net"), "{bad_hits:?}");
    assert!(bad_hits.contains(&"TcpListener"), "{bad_hits:?}");

    let good_multiline_net = "use std::net::{\n    IpAddr,\n    Ipv4Addr,\n};\n";
    assert!(
        scan_source_violations(good_multiline_net).is_empty(),
        "{:?}",
        scan_source_violations(good_multiline_net)
    );

    // 3. Multiline `unsafe\n{` and new forbidden concurrency/state/env tokens caught.
    let nasty = "\
        static X: LazyLock<u32> = LazyLock::new(|| 1);\n\
        static M: Mutex<u32> = Mutex::new(0);\n\
        static R: RwLock<u32> = RwLock::new(0);\n\
        thread_local! { static T: u32 = 0; }\n\
        fn f() { let _ = Box::leak(Box::new(1)); }\n\
        fn g() { let _ = env!(\"HOME\"); let _ = option_env!(\"X\"); }\n\
        fn h() { unsafe\n{\n}\n}\n\
        fn a() { let _ = AtomicU64::new(0); }\n";
    let nasty_hits: Vec<&str> = scan_source_violations(nasty)
        .into_iter()
        .map(|(_, _, w)| w)
        .collect();
    for tok in [
        "LazyLock",
        "Mutex",
        "RwLock",
        "thread_local!",
        "Box::leak",
        "env!",
        "option_env!",
        "unsafe",
        "AtomicU64",
    ] {
        assert!(
            nasty_hits.contains(&tok),
            "missed `{tok}` in {nasty_hits:?}"
        );
    }

    // 4. Legitimate identifiers like `AtomicSwapOffer` and `#![forbid(unsafe_code)]` do NOT false-positive.
    let clean = "#![forbid(unsafe_code)]\npub struct AtomicSwapOffer;\nconst X: u16 = 0x0f32;\n";
    assert!(
        scan_source_violations(clean).is_empty(),
        "{:?}",
        scan_source_violations(clean)
    );

    // 5. TOML dependency parser catches target, build, subtable, and renamed package smuggling.
    let toml = "\
        [dependencies]\n\
        alias = { package = \"rand\", version = \"0.8\" }\n\
        [dependencies.chrono]\n\
        version = \"0.4\"\n\
        [target.'cfg(unix)'.dependencies]\n\
        libc = \"0.2\"\n\
        [build-dependencies]\n\
        cc = \"1.0\"\n\
        [dev-dependencies]\n\
        ignored = \"1.0\"\n";
    let parsed = parse_shipped_deps(toml);
    assert_eq!(parsed, vec!["rand", "chrono", "libc", "cc"]);
}
