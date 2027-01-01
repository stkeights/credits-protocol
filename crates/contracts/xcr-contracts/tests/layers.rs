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

//! Keeps every crate in this repository on the rules layer.
//!
//! These are the rules every node must compute identically. A change here can split the network.
//! The node and the wallets stay in `xcr-core` and call these crates. They are not members here.
//! Every crate in this workspace must be listed; a new crate fails this test until it is.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum Layer {
    Sys = 0,
    Primitives = 1,
    Crypto = 2,
    Proofs = 3,
    Contracts = 4,
    Consensus = 5,
    Ledger = 6,
    Messages = 7,
    Transition = 8,
}

const LAYERS: &[(&str, Layer)] = &[
    ("xcr-csprng", Layer::Sys),
    ("xcr-primitives", Layer::Primitives),
    ("xcr-codec", Layer::Primitives),
    ("xcr-crypto", Layer::Crypto),
    ("xcr-bulletproofs", Layer::Proofs),
    ("xcr-stark", Layer::Proofs),
    ("xcr-stark-circuits", Layer::Proofs),
    ("xcr-contracts", Layer::Contracts),
    ("xcr-ponc", Layer::Consensus),
    ("xcr-consensus", Layer::Consensus),
    ("xcr-state", Layer::Ledger),
    ("xcr-wire-protocol", Layer::Messages),
    ("xcr-epoch-kernel", Layer::Transition),
    ("xcr-state-transition", Layer::Transition),
];

fn workspace_crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("Cargo.toml").is_file() && dir.join("crates").is_dir())
        .expect("workspace root")
        .join("crates")
}

fn package_names() -> Vec<String> {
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
    names
}

fn layer_of(name: &str) -> Option<Layer> {
    LAYERS.iter().find(|(n, _)| *n == name).map(|(_, l)| *l)
}

/// The workspace crates `name` is built with: its `[dependencies]` and `[build-dependencies]`.
/// What only its tests use (`[dev-dependencies]`) is not part of what it ships.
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

/// Extracts every shipped dependency package name from a `Cargo.toml` manifest, covering:
/// - `[dependencies]` and `[build-dependencies]`
/// - `[target.<cfg>.dependencies]` and `[target.<cfg>.build-dependencies]`
/// - subtables `[dependencies.<key>]`, `[build-dependencies.<key>]`,
///   `[target.<cfg>.dependencies.<key>]`, `[target.<cfg>.build-dependencies.<key>]`
/// - renamed dependencies via `alias = { package = "actual", ... }` or subtable `package = "actual"`.
///
/// `[dev-dependencies]` and `[target.<cfg>.dev-dependencies]` are excluded because they are
/// test-only and never shipped. Unlike naive prefix filters, returns ALL package names (including
/// third-party crates) so external dependency smuggling is always caught (`07 HIGH-06`).
fn parse_shipped_deps(manifest: &str) -> Vec<String> {
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Section {
        Other,
        /// Direct table: `[dependencies]`, `[build-dependencies]`, `[target.*.dependencies]`, etc.
        DirectTable,
        /// Subtable for one dependency: `[dependencies.<key>]`, `[target.*.dependencies.<key>]`, etc.
        Subtable {
            default_pkg: String,
            emitted: bool,
        },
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

    fn extract_inline_package(rhs: &str) -> Option<String> {
        let inner = rhs.trim().strip_prefix('{')?.strip_suffix('}')?;
        // Split inline table key/value pairs respecting quoted strings.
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

    /// Splits a TOML table header into dotted segments, keeping quoted segments intact.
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

    fn classify_header(header: &str) -> Section {
        let segs = split_header_segments(header);
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        match refs.as_slice() {
            ["dependencies"] | ["build-dependencies"] => Section::DirectTable,
            ["target", _, "dependencies"] | ["target", _, "build-dependencies"] => {
                Section::DirectTable
            }
            ["dependencies", dep] | ["build-dependencies", dep] if !dep.is_empty() => {
                Section::Subtable {
                    default_pkg: (*dep).to_owned(),
                    emitted: false,
                }
            }
            ["target", _, "dependencies", dep] | ["target", _, "build-dependencies", dep]
                if !dep.is_empty() =>
            {
                Section::Subtable {
                    default_pkg: (*dep).to_owned(),
                    emitted: false,
                }
            }
            _ => Section::Other,
        }
    }

    let mut deps = Vec::new();
    let mut section = Section::Other;
    let mut pending_subtable: Option<(String, Option<String>)> = None;

    let flush_subtable = |pending: &mut Option<(String, Option<String>)>, out: &mut Vec<String>| {
        if let Some((default_pkg, override_pkg)) = pending.take() {
            out.push(override_pkg.unwrap_or(default_pkg));
        }
    };

    for raw_line in manifest.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush_subtable(&mut pending_subtable, &mut deps);
            if line.starts_with("[[") {
                section = Section::Other;
                continue;
            }
            let header = &line[1..line.len() - 1];
            section = classify_header(header);
            if let Section::Subtable {
                ref default_pkg, ..
            } = section
            {
                pending_subtable = Some((default_pkg.clone(), None));
            }
            continue;
        }
        match &mut section {
            Section::Other => {}
            Section::DirectTable => {
                let Some((lhs, rhs)) = line.split_once('=') else {
                    continue;
                };
                let lhs = lhs.trim();
                let rhs = rhs.trim();
                let key_segs = split_header_segments(lhs);
                if key_segs.len() == 2 && key_segs[1] == "package" {
                    if let Some(pkg) = unquote(rhs) {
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
            Section::Subtable { emitted, .. } => {
                if let Some((lhs, rhs)) = line.split_once('=')
                    && lhs.trim() == "package"
                    && let Some(pkg) = unquote(rhs)
                    && let Some((_, override_pkg)) = pending_subtable.as_mut()
                {
                    *override_pkg = Some(pkg);
                    *emitted = true;
                }
            }
        }
    }
    flush_subtable(&mut pending_subtable, &mut deps);
    deps
}

fn shipped_deps(name: &str) -> Vec<String> {
    let manifest = fs::read_to_string(crate_dir(name).join("Cargo.toml")).expect("read manifest");
    parse_shipped_deps(&manifest)
}

#[test]
fn every_workspace_crate_has_a_layer() {
    let mut on_disk = package_names();
    on_disk.sort();
    let mut listed: Vec<String> = LAYERS.iter().map(|(n, _)| (*n).to_owned()).collect();
    listed.sort();
    assert_eq!(
        on_disk, listed,
        "give every crate a layer in LAYERS (and remove crates that no longer exist)"
    );
}

#[test]
fn no_crate_depends_on_a_layer_below_its_own() {
    let mut problems = Vec::new();
    for (name, layer) in LAYERS {
        for dep in shipped_deps(name) {
            let Some(dep_layer) = layer_of(&dep) else {
                problems.push(format!(
                    "{name} ({layer:?}) depends on unlisted or third-party crate `{dep}`"
                ));
                continue;
            };
            if dep == *name {
                problems.push(format!("{name} depends on itself"));
            } else if dep_layer > *layer {
                problems.push(format!(
                    "{name} ({layer:?}) may not depend on {dep} ({dep_layer:?})"
                ));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn shipped_dep_parser_catches_target_build_subtables_renames_and_external_crates() {
    let manifest = r#"
[package]
name = "demo"

[dependencies]
xcr-primitives = { path = "../xcr-primitives" }
sneaky = { package = "xcr-state", path = "../xcr-state" }
rand = "0.8" # external crate

[dependencies.sub_dep]
package = "xcr-wire-protocol"
path = "../xcr-wire-protocol"

[dependencies.direct_sub]
version = "1.0"

[build-dependencies]
cc = "1.0"

[target.'cfg(unix)'.dependencies]
libc = "0.2"

[target.'cfg(windows)'.build-dependencies.winapi]
version = "0.3"

[dev-dependencies]
ignored_dev = "1.0"

[target.'cfg(unix)'.dev-dependencies]
ignored_target_dev = "1.0"
"#;
    let deps = parse_shipped_deps(manifest);
    for expected in [
        "xcr-primitives",
        "xcr-state",
        "rand",
        "xcr-wire-protocol",
        "direct_sub",
        "cc",
        "libc",
        "winapi",
    ] {
        assert!(
            deps.iter().any(|d| d == expected),
            "expected `{expected}` in parsed deps: {deps:?}"
        );
    }
    assert!(!deps.iter().any(|d| d == "sneaky"));
    assert!(!deps.iter().any(|d| d == "sub_dep"));
    assert!(!deps.iter().any(|d| d == "ignored_dev"));
    assert!(!deps.iter().any(|d| d == "ignored_target_dev"));
}
