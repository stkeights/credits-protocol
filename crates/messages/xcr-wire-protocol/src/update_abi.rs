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

//! Pure, zero-I/O inter-binary CLI flag constants, stdout wire formatters/parsers, and
//! `AnnounceNodeRelease` `format=` routing for automated node self-update (`--self-check`,
//! `--constitution-report`, `--shadow-replay`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: These CLI flags, stdout line prefixes, checkpoint field names, and
//!   `format=` document tags are parsed live by older deployed binaries vetting newer staged
//!   releases; incompatible edits stall or abort fleet auto-upgrades.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::hex_decode_array;
use xcr_consensus::NetworkProfile;
use xcr_primitives::{Hash32, hex_encode};

pub use crate::release_wire::{
    NODE_RELEASE_MANIFEST_FORMAT, RELEASE_AUTHORITY_CHECKPOINT_FORMAT,
    RELEASE_POLICY_ROTATION_FORMAT, RELEASE_SIGNAL_FORMAT,
};

// ── --self-check CLI & Stdout ABI ───────────────────────────────────────────────────────────────

/// CLI flag invoked by a running node to preflight-test a staged binary before executable swap.
pub const SELF_CHECK_FLAG: &str = "--self-check";

/// Leading token on the stdout line emitted when `--self-check` succeeds.
pub const SELF_CHECK_OK_PREFIX: &str = "SELF_CHECK_OK ";

/// Formats the canonical `--self-check` success banner (`SELF_CHECK_OK <ver> <build>`).
#[must_use]
pub fn format_self_check_ok(version: &str, build_number: u64) -> String {
    format!("{SELF_CHECK_OK_PREFIX}{version} {build_number}")
}

/// Parses `(version, build_number)` from the stdout emitted by `<staged_bin> --self-check`.
#[must_use]
pub fn parse_self_check_ok(stdout: &str) -> Option<(String, u64)> {
    let line = stdout
        .lines()
        .find(|l| l.starts_with(SELF_CHECK_OK_PREFIX))?;
    let mut parts = line.split_whitespace();
    let tag = parts.next()?;
    if tag != "SELF_CHECK_OK" {
        return None;
    }
    let version = parts.next()?;
    if version.is_empty() {
        return None;
    }
    let build = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((version.to_owned(), build))
}

// ── --constitution-report CLI & Stdout ABI ──────────────────────────────────────────────────────

/// CLI flag invoked to ask a staged binary for its money-rule constitution report.
pub const CONSTITUTION_REPORT_FLAG: &str = "--constitution-report";

/// First line of every canonical `--constitution-report` stdout stream.
pub const CONSTITUTION_REPORT_MAGIC: &str = "XCR_MONEY_CONSTITUTION_V1";

/// Prefix of the challenge echo line inside a `--constitution-report` stream.
pub const CONSTITUTION_CHALLENGE_PREFIX: &str = "challenge ";

/// Sentinel line terminating a complete `--constitution-report` stdout stream.
pub const CONSTITUTION_REPORT_END: &str = "end";

/// Expected ledger pool-guard verdict line confirming 1-bit over-withdrawal is refused.
pub const CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT: &str = "guard pool creates_one_bit refused";

/// Expected ledger pool-guard verdict line confirming an in-bounds pool update is accepted.
pub const CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL: &str =
    "guard pool keeps_within_the_pool accepted";

/// Why a candidate binary's `--constitution-report` output failed protocol verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstitutionReportError {
    MissingMagic,
    MissingEnd,
    ChallengeMismatch,
    MissingPoolTurnstileGuards,
    MoneyRuleMismatch,
    FrozenMainnetRuleMutation,
}

impl fmt::Display for ConstitutionReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingMagic => "constitution report missing XCR_MONEY_CONSTITUTION_V1 header",
            Self::MissingEnd => "constitution report missing terminating 'end' line",
            Self::ChallengeMismatch => "constitution report challenge echo does not match",
            Self::MissingPoolTurnstileGuards => {
                "constitution report missing passing shielded-pool turnstile guard verdicts"
            }
            Self::MoneyRuleMismatch => {
                "constitution report disagreed with running node on a money rule or guard line"
            }
            Self::FrozenMainnetRuleMutation => {
                "frozen mainnet protocol: candidate release mutates or pauses Mainnet RuleSchedule"
            }
        })
    }
}

impl core::error::Error for ConstitutionReportError {}

/// Enforces the **Frozen Mainnet Protocol Invariant** (`H-01`, `H-07`, `H-08`, `H-13`, `C-02`)
/// on a candidate `--constitution-report`:
/// - On [`NetworkProfile::Mainnet`], `PauseModule` and `Fixed` activations are unconditionally
///   forbidden, and all existing Mainnet rule entries (`0..own_entries`) MUST match `own` verbatim.
/// - A candidate MAY append new `signalled` entries ONLY when each appended entry is a strict
///   monotonic **cryptographic-defense ratchet** over the previous entry: `version = prev + 1`,
///   at least one of `state_commitment_width` (`Bits256 -> Bits384 -> Bits512`),
///   `key_rotation.escape_signed_only` (`false -> true`), or `pq_pool_sunset_active`
///   (`false -> true`) ratcheting upward (never downward), and EVERY other field identical.
pub fn check_frozen_mainnet_constitution_report(
    own: &[String],
    theirs: &[String],
    network: NetworkProfile,
) -> Result<(), String> {
    if network != NetworkProfile::Mainnet {
        return Ok(());
    }
    let is_mainnet_rule =
        |l: &&String| l.starts_with("rules mainnet") || l.starts_with("rule mainnet ");
    let own_rules: Vec<&str> = own
        .iter()
        .filter(is_mainnet_rule)
        .map(String::as_str)
        .collect();
    let their_rules: Vec<&str> = theirs
        .iter()
        .filter(is_mainnet_rule)
        .map(String::as_str)
        .collect();
    if own_rules.is_empty() || their_rules.is_empty() {
        return Err(
            "frozen mainnet protocol: candidate release adds or mutates Mainnet RuleSchedule or pause entries"
                .to_owned(),
        );
    }
    if theirs.iter().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("rule mainnet ") && lower.contains("pause")
    }) {
        return Err(
            "frozen mainnet protocol: candidate release contains a Mainnet PauseModule entry"
                .to_owned(),
        );
    }
    if their_rules == own_rules {
        return Ok(());
    }
    // Parse structured `rules mainnet entries=<N>` + `rule mainnet <idx> <field>=<val>` maps to
    // allow ONLY monotonic cryptographic-defense ratchets while rejecting any other mutation.
    #[allow(clippy::type_complexity)]
    fn parse_entries<'a>(
        lines: &[&'a str],
    ) -> Option<(
        usize,
        alloc::collections::BTreeMap<usize, alloc::collections::BTreeMap<&'a str, &'a str>>,
    )> {
        let mut declared: Option<usize> = None;
        let mut by_idx: alloc::collections::BTreeMap<
            usize,
            alloc::collections::BTreeMap<&str, &str>,
        > = alloc::collections::BTreeMap::new();
        for &line in lines {
            if let Some(rest) = line.strip_prefix("rules mainnet entries=") {
                if declared.is_some() {
                    return None;
                }
                declared = rest.parse::<usize>().ok();
            } else {
                let rest = line.strip_prefix("rule mainnet ")?;
                let mut parts = rest.splitn(2, ' ');
                let idx = parts.next()?.parse::<usize>().ok()?;
                let kv = parts.next()?;
                let (k, v) = kv.split_once('=')?;
                if by_idx.entry(idx).or_default().insert(k, v).is_some() {
                    return None;
                }
            }
        }
        let n = declared?;
        if n == 0 || by_idx.len() != n {
            return None;
        }
        for i in 0..n {
            if !by_idx.contains_key(&i) {
                return None;
            }
        }
        Some((n, by_idx))
    }
    let Some((own_n, own_map)) = parse_entries(&own_rules) else {
        return Err(
            "frozen mainnet protocol: candidate release adds or mutates Mainnet RuleSchedule or pause entries"
                .to_owned(),
        );
    };
    let Some((their_n, their_map)) = parse_entries(&their_rules) else {
        return Err(
            "frozen mainnet protocol: candidate release adds or mutates Mainnet RuleSchedule or pause entries"
                .to_owned(),
        );
    };
    if their_n < own_n {
        return Err(
            "frozen mainnet protocol: candidate release drops Mainnet RuleSchedule entries"
                .to_owned(),
        );
    }
    // All existing entries `0..own_n` must match verbatim.
    for i in 0..own_n {
        if own_map.get(&i) != their_map.get(&i) {
            return Err(
                "frozen mainnet protocol: candidate release adds or mutates Mainnet RuleSchedule or pause entries"
                    .to_owned(),
            );
        }
    }
    let width_rank = |w: &str| -> Option<u8> {
        match w {
            "Bits256" => Some(0),
            "Bits384" => Some(1),
            "Bits512" => Some(2),
            _ => None,
        }
    };
    // Every appended entry `i >= own_n` must be a strict monotonic crypto-defense ratchet.
    for i in own_n..their_n {
        let Some(prev) = their_map.get(&(i - 1)) else {
            return Err("frozen mainnet protocol: missing prior Mainnet rule entry".to_owned());
        };
        let Some(next) = their_map.get(&i) else {
            return Err("frozen mainnet protocol: missing candidate Mainnet rule entry".to_owned());
        };
        if next.get("activation.kind").copied() != Some("signalled") {
            return Err(
                "frozen mainnet protocol: appended Mainnet rule must use Signalled activation"
                    .to_owned(),
            );
        }
        let prev_v: u32 = prev
            .get("version")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "frozen mainnet protocol: invalid version".to_owned())?;
        let next_v: u32 = next
            .get("version")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "frozen mainnet protocol: invalid version".to_owned())?;
        if next_v != prev_v.saturating_add(1) {
            return Err(
                "frozen mainnet protocol: crypto-defense ratchet must increment version by +1"
                    .to_owned(),
            );
        }
        let prev_w = prev
            .get("state_commitment_width")
            .copied()
            .and_then(width_rank);
        let next_w = next
            .get("state_commitment_width")
            .copied()
            .and_then(width_rank);
        let (Some(pw), Some(nw)) = (prev_w, next_w) else {
            return Err("frozen mainnet protocol: invalid state_commitment_width".to_owned());
        };
        let prev_esc = prev.get("key_rotation.escape_signed_only").copied();
        let next_esc = next.get("key_rotation.escape_signed_only").copied();
        let prev_sun = prev.get("pq_pool_sunset_active").copied();
        let next_sun = next.get("pq_pool_sunset_active").copied();
        let esc_ok = matches!(
            (prev_esc, next_esc),
            (Some("false"), Some("false" | "true")) | (Some("true"), Some("true"))
        );
        let sun_ok = matches!(
            (prev_sun, next_sun),
            (Some("false"), Some("false" | "true")) | (Some("true"), Some("true"))
        );
        if nw < pw || !esc_ok || !sun_ok {
            return Err(
                "frozen mainnet protocol: cryptographic-defense ratchet may only strengthen monotonically"
                    .to_owned(),
            );
        }
        let ratcheted = nw > pw || prev_esc != next_esc || prev_sun != next_sun;
        if !ratcheted {
            return Err(
                "frozen mainnet protocol: appended Mainnet rule has no cryptographic-defense ratchet"
                    .to_owned(),
            );
        }
        // Every non-activation, non-ratchet field in `prev` and `next` MUST match identically.
        let is_ratchet_or_act = |k: &str| {
            k.starts_with("activation.")
                || k == "version"
                || k == "state_commitment_width"
                || k == "key_rotation.escape_signed_only"
                || k == "pq_pool_sunset_active"
        };
        for (&k, &v) in prev {
            if !is_ratchet_or_act(k) && next.get(k).copied() != Some(v) {
                return Err(
                    "frozen mainnet protocol: candidate release mutates frozen Mainnet rule field"
                        .to_owned(),
                );
            }
        }
        for (&k, &v) in next {
            if !is_ratchet_or_act(k) && prev.get(k).copied() != Some(v) {
                return Err(
                    "frozen mainnet protocol: candidate release adds or mutates frozen Mainnet rule field"
                        .to_owned(),
                );
            }
        }
    }
    Ok(())
}

/// Validates a candidate binary's `--constitution-report` lines against `own` and `challenge` for
/// `network`: magic header, `end` sentinel, exact challenge echo, both shielded-pool turnstile
/// guard lines, verbatim agreement on all money/emission/fee/guard lines in `own`, and
/// [`check_frozen_mainnet_constitution_report`] on [`NetworkProfile::Mainnet`].
pub fn verify_constitution_report_evidence(
    own: &[String],
    theirs: &[String],
    challenge: &Hash32,
    network: NetworkProfile,
) -> Result<(), ConstitutionReportError> {
    if !has_constitution_report_end(own) || !has_constitution_report_end(theirs) {
        return Err(ConstitutionReportError::MissingEnd);
    }
    if own.first().map(String::as_str) != Some(CONSTITUTION_REPORT_MAGIC)
        || theirs.first().map(String::as_str) != Some(CONSTITUTION_REPORT_MAGIC)
    {
        return Err(ConstitutionReportError::MissingMagic);
    }
    let expected_challenge_line = format!(
        "{CONSTITUTION_CHALLENGE_PREFIX}{}",
        hex_encode(challenge.as_bytes())
    );
    if own.get(1).map(String::as_str) != Some(expected_challenge_line.as_str())
        || theirs.get(1).map(String::as_str) != Some(expected_challenge_line.as_str())
    {
        return Err(ConstitutionReportError::ChallengeMismatch);
    }
    let their_set: BTreeSet<&str> = theirs.iter().map(String::as_str).collect();
    if !their_set.contains(CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT)
        || !their_set.contains(CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL)
        || their_set.contains("guard pool creates_one_bit accepted")
        || their_set.contains("guard pool keeps_within_the_pool refused")
    {
        return Err(ConstitutionReportError::MissingPoolTurnstileGuards);
    }
    for line in own {
        let s = line.as_str();
        let is_money_invariant_line = s.starts_with("network_run ")
            || s.starts_with("emission ")
            || s.starts_with("issuance_cap ")
            || s.starts_with("feesplit ")
            || s.starts_with("guard ")
            || s.starts_with("supply_line ")
            || s.starts_with("fee_ems ");
        if is_money_invariant_line && !their_set.contains(s) {
            return Err(ConstitutionReportError::MoneyRuleMismatch);
        }
    }
    if check_frozen_mainnet_constitution_report(own, theirs, network).is_err() {
        return Err(ConstitutionReportError::FrozenMainnetRuleMutation);
    }
    Ok(())
}

/// Formats the two ledger pool-guard lines appended to the kernel constitution report.
#[must_use]
pub fn format_pool_guard_lines(
    creates_one_bit_refused: bool,
    keeps_within_pool_refused: bool,
) -> [String; 2] {
    let verdict = |refused: bool| if refused { "refused" } else { "accepted" };
    [
        format!(
            "guard pool creates_one_bit {}",
            verdict(creates_one_bit_refused)
        ),
        format!(
            "guard pool keeps_within_the_pool {}",
            verdict(keeps_within_pool_refused)
        ),
    ]
}

/// Returns `true` iff `lines` ends with the canonical [`CONSTITUTION_REPORT_END`] sentinel.
#[must_use]
pub fn has_constitution_report_end(lines: &[String]) -> bool {
    lines.last().map(String::as_str) == Some(CONSTITUTION_REPORT_END)
}

// ── --shadow-replay CLI & Stdout Checkpoint ABI ─────────────────────────────────────────────────

/// CLI flag launching a staged binary in read-only WAL shadow-replay mode.
pub const SHADOW_REPLAY_FLAG: &str = "--shadow-replay";
/// CLI flag naming the network profile during `--shadow-replay`.
pub const SHADOW_NETWORK_FLAG: &str = "--network";
/// CLI flag naming the first epoch to checkpoint during `--shadow-replay`.
pub const SHADOW_FROM_EPOCH_FLAG: &str = "--from-epoch";

/// Seals that must agree in a row for a staged release to pass shadow replay (one day).
pub const SHADOW_SEALS: u64 = 1_440;
/// Minimum seals a release with an imminent `required_by_epoch` must shadow.
pub const MIN_SHADOW_SEALS: u64 = 60;
/// Silence timeout in seconds (`10 minutes`) before a quiet shadow process is rejected.
pub const SHADOW_SILENCE_SECS: u64 = 600;

/// Leading token for a shadow replay checkpoint line.
pub const SHADOW_CHECKPOINT_PREFIX: &str = "SHADOW_CHECKPOINT";
/// Current schema version token of a shadow checkpoint line.
pub const SHADOW_CHECKPOINT_VERSION: &str = "v1";
/// Leading token for a shadow replay liveness heartbeat line.
pub const SHADOW_ALIVE_LINE: &str = "SHADOW_ALIVE";
/// Leading token emitted when the shadow detects a broken money rule in the WAL.
pub const SHADOW_MONEY_RULE_BROKEN_PREFIX: &str = "SHADOW_MONEY_RULE_BROKEN";
/// Leading token emitted when the shadow fails to read or replay the WAL.
pub const SHADOW_FAILED_PREFIX: &str = "SHADOW_FAILED";

/// Structured fields of a `SHADOW_CHECKPOINT v1 ...` stdout line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowCheckpointLine {
    pub epoch: u64,
    pub state_root: Hash32,
    pub circulating_bits: u128,
    pub burned_bits: u128,
    pub pool_bits: u128,
    pub pockets_bits: u128,
    pub stealth_bits: u128,
    pub archived_bits: u128,
}

/// Formats `cp` into the exact canonical `SHADOW_CHECKPOINT v1 ...` stdout line.
#[must_use]
pub fn format_shadow_checkpoint(cp: &ShadowCheckpointLine) -> String {
    format!(
        "{SHADOW_CHECKPOINT_PREFIX} {SHADOW_CHECKPOINT_VERSION} epoch={} root={} circulating={} burned={} pool={} pockets={} stealth={} archived={}",
        cp.epoch,
        cp.state_root.to_hex(),
        cp.circulating_bits,
        cp.burned_bits,
        cp.pool_bits,
        cp.pockets_bits,
        cp.stealth_bits,
        cp.archived_bits,
    )
}

/// Parses a `SHADOW_CHECKPOINT v1 ...` stdout line strictly, verifying all 8 fields in order.
#[must_use]
pub fn parse_shadow_checkpoint(line: &str) -> Option<ShadowCheckpointLine> {
    let mut parts = line.trim().split(' ');
    if parts.next()? != SHADOW_CHECKPOINT_PREFIX {
        return None;
    }
    if parts.next()? != SHADOW_CHECKPOINT_VERSION {
        return None;
    }
    let epoch = parts.next()?.strip_prefix("epoch=")?.parse::<u64>().ok()?;
    let root_hex = parts.next()?.strip_prefix("root=")?;
    let state_root = Hash32(hex_decode_array::<32>(root_hex)?);
    let circulating_bits = parts
        .next()?
        .strip_prefix("circulating=")?
        .parse::<u128>()
        .ok()?;
    let burned_bits = parts
        .next()?
        .strip_prefix("burned=")?
        .parse::<u128>()
        .ok()?;
    let pool_bits = parts.next()?.strip_prefix("pool=")?.parse::<u128>().ok()?;
    let pockets_bits = parts
        .next()?
        .strip_prefix("pockets=")?
        .parse::<u128>()
        .ok()?;
    let stealth_bits = parts
        .next()?
        .strip_prefix("stealth=")?
        .parse::<u128>()
        .ok()?;
    let archived_bits = parts
        .next()?
        .strip_prefix("archived=")?
        .parse::<u128>()
        .ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(ShadowCheckpointLine {
        epoch,
        state_root,
        circulating_bits,
        burned_bits,
        pool_bits,
        pockets_bits,
        stealth_bits,
        archived_bits,
    })
}

/// Formats a shadow replay heartbeat line (`SHADOW_ALIVE <next_seq>`).
#[must_use]
pub fn format_shadow_alive(next_seq: u64) -> String {
    format!("{SHADOW_ALIVE_LINE} {next_seq}")
}

/// Strictly parses a shadow replay heartbeat line (`SHADOW_ALIVE` or `SHADOW_ALIVE <u64>`),
/// rejecting trailing garbage or malformed sequence tokens.
#[must_use]
pub fn parse_shadow_alive(line: &str) -> Option<Option<u64>> {
    let mut parts = line.split_whitespace();
    if parts.next()? != SHADOW_ALIVE_LINE {
        return None;
    }
    match parts.next() {
        None => Some(None),
        Some(seq_str) => {
            if parts.next().is_some() {
                return None;
            }
            seq_str.parse::<u64>().ok().map(Some)
        }
    }
}

/// Computes how many agreeing seals a release must shadow: [`SHADOW_SEALS`], or half the epochs
/// remaining before `required_by_epoch` clamped to `[MIN_SHADOW_SEALS, SHADOW_SEALS]`.
#[must_use]
pub fn required_shadow_seals(required_by_epoch: Option<u64>, active_epoch: u64) -> u64 {
    match required_by_epoch {
        None => SHADOW_SEALS,
        Some(by) => (by.saturating_sub(active_epoch) / 2).clamp(MIN_SHADOW_SEALS, SHADOW_SEALS),
    }
}

// ── AnnounceNodeRelease `format=` Routing ───────────────────────────────────────────────────────

/// Discriminant for text documents carried inside `P2pMessage::AnnounceNodeRelease`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseDocumentKind {
    Manifest,
    Rotation,
    Signal,
    /// Seal-anchored [`crate::release_wire::ReleaseAuthorityCheckpoint`]
    /// (`XCR_RELEASE_AUTHORITY_CHECKPOINT_V1`, `S4-07`), enabling gossip past Rotation `#65`.
    AuthorityCheckpoint,
    Unknown,
}

/// Inspects the first non-empty, non-comment `format=` line of a release document.
#[must_use]
pub fn classify_release_document(text: &str) -> ReleaseDocumentKind {
    let format = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .and_then(|l| l.strip_prefix("format="))
        .map(str::trim);
    match format {
        Some(NODE_RELEASE_MANIFEST_FORMAT) => ReleaseDocumentKind::Manifest,
        Some(RELEASE_POLICY_ROTATION_FORMAT) => ReleaseDocumentKind::Rotation,
        Some(RELEASE_SIGNAL_FORMAT) => ReleaseDocumentKind::Signal,
        Some(RELEASE_AUTHORITY_CHECKPOINT_FORMAT) => ReleaseDocumentKind::AuthorityCheckpoint,
        _ => ReleaseDocumentKind::Unknown,
    }
}

/// Returns `true` for a replacement release policy (`XCR_RELEASE_POLICY_ROTATION_V1`), a miner
/// build signal (`XCR_RELEASE_SIGNAL_V1`), or a seal-anchored authority checkpoint
/// (`XCR_RELEASE_AUTHORITY_CHECKPOINT_V1`) — documents that travel without a binary.
#[must_use]
pub fn is_release_side_document(text: &str) -> bool {
    matches!(
        classify_release_document(text),
        ReleaseDocumentKind::Rotation
            | ReleaseDocumentKind::Signal
            | ReleaseDocumentKind::AuthorityCheckpoint
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_check_banner_roundtrip_and_rejection() {
        let line = format_self_check_ok("0.5.7.abc1234", 42);
        assert_eq!(line, "SELF_CHECK_OK 0.5.7.abc1234 42");
        assert_eq!(
            parse_self_check_ok(&format!("info line\n{line}\n")),
            Some(("0.5.7.abc1234".to_owned(), 42))
        );
        assert!(parse_self_check_ok("SELF_CHECK_OK 0.5.7").is_none());
        assert!(parse_self_check_ok("SELF_CHECK_OK 0.5.7 42 trailing").is_none());
        assert!(parse_self_check_ok("OTHER_OK 0.5.7 42").is_none());
        assert_eq!(parse_shadow_alive("SHADOW_ALIVE"), Some(None));
        assert_eq!(parse_shadow_alive("SHADOW_ALIVE 42"), Some(Some(42)));
        assert_eq!(parse_shadow_alive("SHADOW_ALIVE 42 extra"), None);
        assert_eq!(parse_shadow_alive("SHADOW_ALIVE_SPOOF"), None);
    }

    #[test]
    fn frozen_mainnet_constitution_report_checks_guards_challenge_and_rules() {
        let ch = Hash32([0x42; 32]);
        let ch_line = format!(
            "{CONSTITUTION_CHALLENGE_PREFIX}{}",
            hex_encode(ch.as_bytes())
        );
        let base = alloc::vec![
            CONSTITUTION_REPORT_MAGIC.to_owned(),
            ch_line,
            "emission 0 1000".to_owned(),
            "rules mainnet entries=1".to_owned(),
            "rule mainnet 0 version=1".to_owned(),
            CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT.to_owned(),
            CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL.to_owned(),
            CONSTITUTION_REPORT_END.to_owned(),
        ];
        assert_eq!(
            verify_constitution_report_evidence(&base, &base, &ch, NetworkProfile::Mainnet),
            Ok(())
        );
        // Wrong challenge rejected.
        assert_eq!(
            verify_constitution_report_evidence(
                &base,
                &base,
                &Hash32([0x99; 32]),
                NetworkProfile::Mainnet
            ),
            Err(ConstitutionReportError::ChallengeMismatch)
        );
        // Missing pool guard rejected.
        let no_guard: Vec<String> = base
            .iter()
            .filter(|l| l.as_str() != CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT)
            .cloned()
            .collect();
        assert_eq!(
            verify_constitution_report_evidence(&base, &no_guard, &ch, NetworkProfile::Mainnet),
            Err(ConstitutionReportError::MissingPoolTurnstileGuards)
        );
        // Mutated Mainnet rule rejected.
        let mut mutated = base.clone();
        mutated.insert(5, "rule mainnet 1 activation.kind=pause_module".to_owned());
        assert_eq!(
            verify_constitution_report_evidence(&base, &mutated, &ch, NetworkProfile::Mainnet),
            Err(ConstitutionReportError::FrozenMainnetRuleMutation)
        );
    }

    #[test]
    fn constitution_pool_guard_lines_match_frozen_abi() {
        let [a, b] = format_pool_guard_lines(true, false);
        assert_eq!(a, CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT);
        assert_eq!(b, CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL);
        assert!(has_constitution_report_end(&[
            a,
            b,
            CONSTITUTION_REPORT_END.to_owned()
        ]));
        assert!(!has_constitution_report_end(&[]));
    }

    #[test]
    fn shadow_checkpoint_roundtrip_and_seals_clamping() {
        let cp = ShadowCheckpointLine {
            epoch: 1_234,
            state_root: Hash32([0xab; 32]),
            circulating_bits: 100_000,
            burned_bits: 500,
            pool_bits: 25_000,
            pockets_bits: 60_000,
            stealth_bits: 10_000,
            archived_bits: 5_000,
        };
        let line = format_shadow_checkpoint(&cp);
        assert_eq!(parse_shadow_checkpoint(&line), Some(cp));
        assert!(parse_shadow_checkpoint(&format!("{line} extra=1")).is_none());
        assert!(parse_shadow_checkpoint("SHADOW_CHECKPOINT v2 epoch=1").is_none());
        assert_eq!(format_shadow_alive(99), "SHADOW_ALIVE 99");

        assert_eq!(required_shadow_seals(None, 5), SHADOW_SEALS);
        assert_eq!(required_shadow_seals(Some(1_000), 0), 500);
        assert_eq!(required_shadow_seals(Some(10), 0), MIN_SHADOW_SEALS);
        assert_eq!(required_shadow_seals(Some(1_000_000), 0), SHADOW_SEALS);
    }

    #[test]
    fn release_document_routing_tags() {
        assert_eq!(
            classify_release_document("# comment\nformat=XCR_NODE_RELEASE_V1\nversion=1"),
            ReleaseDocumentKind::Manifest
        );
        assert!(!is_release_side_document("format=XCR_NODE_RELEASE_V1\n"));
        assert_eq!(
            classify_release_document("format=XCR_RELEASE_POLICY_ROTATION_V1\n"),
            ReleaseDocumentKind::Rotation
        );
        assert!(is_release_side_document(
            "format=XCR_RELEASE_POLICY_ROTATION_V1\n"
        ));
        assert_eq!(
            classify_release_document("format=XCR_RELEASE_SIGNAL_V1\n"),
            ReleaseDocumentKind::Signal
        );
        assert!(is_release_side_document("format=XCR_RELEASE_SIGNAL_V1\n"));
        assert_eq!(
            classify_release_document("format=XCR_RELEASE_AUTHORITY_CHECKPOINT_V1\n"),
            ReleaseDocumentKind::AuthorityCheckpoint
        );
        assert!(is_release_side_document(
            "format=XCR_RELEASE_AUTHORITY_CHECKPOINT_V1\n"
        ));
        assert_eq!(
            classify_release_document("format=UNKNOWN\n"),
            ReleaseDocumentKind::Unknown
        );
    }
}
