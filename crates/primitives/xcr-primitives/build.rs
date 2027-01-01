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

//! Compile-time artifact version resolver (`<major>.<minor>.<build>.<short_sha>`, e.g. `0.4.113.fe2b71f`).
//!
//! Reads the sequential `BUILD_NUMBER` from the workspace root and resolves the 7-character
//! lowercase Git commit SHA directly from `.git/` (or `XCR_GIT_SHA` / `GITHUB_SHA`), so every
//! compiled artifact (`xcr-desktop`, `xcr-headless-node`, `xcr-cli`, `xcr-gateway`) maps
//! deterministically to its exact source commit without external shell dependencies.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn is_valid_hex_prefix(s: &str, min_len: usize) -> bool {
    s.len() >= min_len && s.bytes().take(min_len).all(|b| b.is_ascii_hexdigit())
}

fn rerun_if_exists(path: &Path) {
    if path.exists() {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn resolve_git_dir(repo_root: &Path) -> Option<PathBuf> {
    let dot_git = repo_root.join(".git");
    rerun_if_exists(&dot_git);
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        if let Some(rest) = raw.trim().strip_prefix("gitdir:") {
            let p = PathBuf::from(rest.trim());
            return Some(if p.is_absolute() {
                p
            } else {
                repo_root.join(p)
            });
        }
    }
    None
}

fn resolve_git_common_dir(git_dir: &Path) -> PathBuf {
    let commondir_file = git_dir.join("commondir");
    rerun_if_exists(&commondir_file);
    if let Ok(raw) = fs::read_to_string(&commondir_file) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            return if p.is_absolute() { p } else { git_dir.join(p) };
        }
    }
    git_dir.to_path_buf()
}

fn resolve_short_git_sha(repo_root: &Path) -> String {
    println!("cargo:rerun-if-env-changed=XCR_GIT_SHA");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    for var in ["XCR_GIT_SHA", "GITHUB_SHA"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if is_valid_hex_prefix(trimmed, 7) {
                return trimmed[..7].to_ascii_lowercase();
            }
        }
    }

    if let Some(git_dir) = resolve_git_dir(repo_root) {
        let common_dir = resolve_git_common_dir(&git_dir);
        let head_path = git_dir.join("HEAD");
        rerun_if_exists(&head_path);

        let packed_path = common_dir.join("packed-refs");
        // Only watch paths that exist on disk; watching missing files forces Cargo to rerun
        // `build.rs` on every incremental build.
        rerun_if_exists(&packed_path);

        if let Ok(head_raw) = fs::read_to_string(&head_path) {
            let head = head_raw.trim();
            if let Some(ref_rel) = head.strip_prefix("ref:") {
                let ref_name = ref_rel.trim();
                for base in [&git_dir, &common_dir] {
                    let loose_ref_path = base.join(ref_name);
                    rerun_if_exists(&loose_ref_path);
                    if let Ok(sha_raw) = fs::read_to_string(&loose_ref_path) {
                        let sha = sha_raw.trim();
                        if is_valid_hex_prefix(sha, 7) {
                            return sha[..7].to_ascii_lowercase();
                        }
                    }
                }

                if let Ok(packed) = fs::read_to_string(&packed_path) {
                    for line in packed.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                            continue;
                        }
                        if let Some((sha, name)) = line.split_once(' ')
                            && name.trim() == ref_name
                            && is_valid_hex_prefix(sha, 7)
                        {
                            return sha[..7].to_ascii_lowercase();
                        }
                    }
                }
            } else if is_valid_hex_prefix(head, 7) {
                return head[..7].to_ascii_lowercase();
            }
        }
    }

    String::from("0000000")
}

/// Extracts `MAJOR.MINOR` from a semver string such as `"1.2"`, `"1.2.3"`, or `"1.2.3-rc.1"`.
fn extract_major_minor(raw: &str) -> Option<String> {
    let core = raw.trim().split(['+', '-']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.trim();
    let minor = parts.next()?.trim();
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(format!("{major}.{minor}"))
}

/// Minimal zero-dependency parser for `[workspace.package] version = "..."` or `[package] version = "..."`
/// inside a downstream repository's root `Cargo.toml`.
fn parse_cargo_toml_version(toml_text: &str) -> Option<String> {
    let mut current_section = "";
    let mut workspace_version: Option<String> = None;
    let mut package_version: Option<String> = None;

    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current_section = line[1..line.len() - 1].trim();
            continue;
        }
        if (current_section == "workspace.package" || current_section == "package")
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "version"
        {
            let val = val.trim();
            if val.len() >= 2
                && ((val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\'')))
            {
                let inner = &val[1..val.len() - 1];
                if let Some(mm) = extract_major_minor(inner) {
                    if current_section == "workspace.package" {
                        workspace_version = Some(mm);
                    } else if package_version.is_none() {
                        package_version = Some(mm);
                    }
                }
            }
        }
    }

    workspace_version.or(package_version)
}

fn resolve_series_semver(repo_root: &Path, has_core_root: bool) -> String {
    println!("cargo:rerun-if-env-changed=XCR_SEMVER_VERSION");
    let root_manifest = repo_root.join("Cargo.toml");
    rerun_if_exists(&root_manifest);

    // 1. Explicit environment override wins (lets downstream releases advance `MAJOR.MINOR`
    //    indefinitely after `xcr-protocol` is locked read-only).
    if let Ok(override_ver) = env::var("XCR_SEMVER_VERSION")
        && let Some(mm) = extract_major_minor(&override_ver)
    {
        return mm;
    }

    // 2. When built from a downstream workspace (`XCR_CORE_ROOT` set), read `[workspace.package]`
    //    or `[package]` version from `<repo_root>/Cargo.toml`.
    if has_core_root
        && let Ok(toml_text) = fs::read_to_string(&root_manifest)
        && let Some(mm) = parse_cargo_toml_version(&toml_text)
    {
        return mm;
    }

    // 3. Fallback to `xcr-primitives`'s own `CARGO_PKG_VERSION`.
    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| String::from("0.5.7"));
    extract_major_minor(&pkg_ver).unwrap_or_else(|| String::from("0.5"))
}

fn resolve_build_number(repo_root: &Path) -> u64 {
    println!("cargo:rerun-if-env-changed=XCR_BUILD_NUMBER");
    let build_file = repo_root.join("BUILD_NUMBER");
    rerun_if_exists(&build_file);

    if let Ok(override_val) = env::var("XCR_BUILD_NUMBER")
        && let Ok(n) = override_val.trim().parse::<u64>()
    {
        return n;
    }

    fs::read_to_string(&build_file)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(1)
}

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-env-changed=XCR_CORE_ROOT");
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").map_err(|e| format!("missing CARGO_MANIFEST_DIR: {e}"))?,
    );
    // A node built from xcr-core sets XCR_CORE_ROOT, so the semver and build number stay that
    // repository's even after xcr-protocol is frozen read-only. Built on its own, this crate uses
    // the repository it lives in.
    let (repo_root, has_core_root) = if let Ok(root) = env::var("XCR_CORE_ROOT") {
        (PathBuf::from(root), true)
    } else {
        let mut dir = manifest_dir.clone();
        loop {
            if dir.join(".git").exists() || dir.join("BUILD_NUMBER").is_file() {
                break;
            }
            if !dir.pop() {
                break;
            }
        }
        (dir, false)
    };

    let build_num = resolve_build_number(&repo_root);
    let short_sha = resolve_short_git_sha(&repo_root);
    let series_semver = resolve_series_semver(&repo_root, has_core_root);
    let full_version = format!("{series_semver}.{build_num}.{short_sha}");

    println!("cargo:rustc-env=XCR_SEMVER_VERSION={series_semver}");
    println!("cargo:rustc-env=XCR_COMPUTED_GIT_SHA={short_sha}");
    println!("cargo:rustc-env=XCR_FULL_VERSION={full_version}");

    let out_dir = PathBuf::from(env::var("OUT_DIR").map_err(|e| format!("missing OUT_DIR: {e}"))?);
    let generated = format!(
        "/// Monotonic sequential build counter embedded from workspace `BUILD_NUMBER`.\npub const BUILD_NUMBER: u64 = {build_num};\n"
    );
    fs::write(out_dir.join("version_meta.rs"), generated)
        .map_err(|e| format!("failed to write version_meta.rs: {e}"))?;
    Ok(())
}
