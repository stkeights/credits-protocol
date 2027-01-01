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

//! **The money-rule report** a node compares before it installs a release
//! (`docs/UPGRADES.md` §12 item 1).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Appending new report lines is forward-compatible, whereas mutating or
//!   removing existing lines breaks automated self-update verification on running nodes.
//!
//! A release answers a random challenge with [`money_report`]: the emission it computes for
//! 4,096 epochs, how it splits fees drawn from the challenge, whether its money guard
//! ([`crate::money`]) refuses settlements built to break the money rules, and every entry of its
//! rule tables, field by field. The running node computes its own report for the same challenge
//! and compares ([`check_successor_report`]): the release must answer every line exactly as the
//! running node does, may only add rule entries after the existing ones, and may not schedule a
//! fixed-epoch entry sooner than a day after the node first saw it.
//!
//! The report is plain text, one fact per line, so a node can compare a release of any later
//! version: lines it does not know are ignored, lines it knows must be there and agree.
//!
//! **Security scope:** `constitution.rs` is a regression and accidental-fork-safety guard between
//! honest releases. It is **not** a substitute for threshold-signed, reproducible builds against a
//! malicious binary (a compromised binary could fabricate a compliant report while running
//! divergent rules).

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::{
    Activation, CancelWindowRules, HandleExpiryRules, KeyRotationRules, LegacyWindowRules,
    NetworkProfile, ProtocolRules, RuleEntry, RuleSchedule, StateHygieneRules,
};
use xcr_crypto::domain_hash;
use xcr_primitives::{
    Amount, EpochId, FEE_EMS_TIME_CONSTANT_EPOCHS, FeeSplit, Hash32, next_trailing_fee_ems_bits,
};

use crate::money::{
    HALVING_EPOCHS, IssuedBefore, check_restated_issuance, check_settlement_mint, epoch_emission,
    issuance_cap,
};

/// First line of every report.
pub const REPORT_MAGIC: &str = "XCR_MONEY_CONSTITUTION_V1";
/// Epochs whose emission a report states.
pub const EMISSION_PROBES: usize = 4_096;
/// Fee splits a report states for each split rule.
pub const FEE_PROBES: usize = 64;
/// The years of halving boundaries every report covers.
pub const EMISSION_YEARS: u64 = 1_000;
/// A fixed-epoch entry may activate no sooner than this many epochs after a node first sees the
/// release that adds it (one day).
pub const FIXED_ENTRY_NOTICE_EPOCHS: u64 = 1_440;
/// Minimum total notice window (`window_epochs + grace_epochs`, and activation lead over
/// `first_seen_epoch`) required on public networks for `"signalled"` rule upgrades (`CONS-14`).
pub const MIN_NOTICE_EPOCHS: u64 = FIXED_ENTRY_NOTICE_EPOCHS;

/// The networks every report covers, with the names its lines use.
pub const NETWORKS: [(NetworkProfile, &str); 3] = [
    (NetworkProfile::Mainnet, "mainnet"),
    (NetworkProfile::TestnetBeta, "testnet"),
    (NetworkProfile::LocalDevnet, "devnet"),
];

/// Probe balance (in bits) used by [`pool_turnstile_guard_refuses`] and
/// [`verify_pool_turnstile_guards`] to exercise the shielded-pool turnstile conservation check.
pub const POOL_TURNSTILE_PROBE_BALANCE_BITS: u128 = 1_000_000;

/// Probe transaction ID used by [`pool_turnstile_guard_refuses`].
pub const POOL_TURNSTILE_PROBE_TX_ID: Hash32 = Hash32([0x51; 32]);

/// Returns whether [`xcr_state::LedgerState::check_pq_pool_record`] refuses a shielded-pool
/// record that changes the pool balance by `pays_out` bits relative to
/// [`POOL_TURNSTILE_PROBE_BALANCE_BITS`] (`+1` creates 1 bit out of thin air and must be refused;
/// `-1` stays within the pool and must be accepted).
pub fn pool_turnstile_guard_refuses(pays_out: i128) -> bool {
    let mut state = xcr_state::LedgerState::new();
    state.pq_pool_balance = Amount::from_bits(POOL_TURNSTILE_PROBE_BALANCE_BITS);
    let record = xcr_state::WalRecord::UpsertPqPool {
        tx_id: POOL_TURNSTILE_PROBE_TX_ID,
        nullifiers: Vec::new(),
        notes: Vec::new(),
        roots: Vec::new(),
        frontier: Vec::new(),
        new_pool_balance: Amount::from_bits(
            POOL_TURNSTILE_PROBE_BALANCE_BITS.saturating_add_signed(pays_out),
        ),
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    state.check_pq_pool_record(&record).is_err()
}

/// Formats the canonical two shielded-pool turnstile guard lines appended to
/// `--constitution-report` (`xcr_wire_protocol::update_abi::format_pool_guard_lines`).
pub fn pool_turnstile_guard_lines() -> [String; 2] {
    xcr_wire_protocol::update_abi::format_pool_guard_lines(
        pool_turnstile_guard_refuses(1),
        pool_turnstile_guard_refuses(-1),
    )
}

/// Verifies the canonical shielded-pool turnstile guard vectors (`WalRecord::UpsertPqPool`
/// `pays_out = +1` refused, `pays_out = -1` accepted) and confirms the formatted constitution
/// lines match the frozen [`xcr_wire_protocol::update_abi`] constants.
pub fn verify_pool_turnstile_guards() -> Result<(), &'static str> {
    let creates_one_bit_refused = pool_turnstile_guard_refuses(1);
    if !creates_one_bit_refused {
        return Err("shielded-pool turnstile guard failed to refuse +1 bit creation");
    }
    let keeps_within_pool_refused = pool_turnstile_guard_refuses(-1);
    if keeps_within_pool_refused {
        return Err("shielded-pool turnstile guard wrongly refused -1 bit in-bounds update");
    }
    let [creates_line, keeps_line] = xcr_wire_protocol::update_abi::format_pool_guard_lines(
        creates_one_bit_refused,
        keeps_within_pool_refused,
    );
    if creates_line != xcr_wire_protocol::update_abi::CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT
        || keeps_line != xcr_wire_protocol::update_abi::CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL
    {
        return Err("shielded-pool turnstile guard lines drifted from frozen update ABI");
    }
    Ok(())
}

fn network_name(network: NetworkProfile) -> &'static str {
    NETWORKS
        .iter()
        .find(|(n, _)| *n == network)
        .map_or("unknown", |(_, name)| name)
}

/// The `i`-th 64-bit number drawn from `challenge` for `what`.
fn draw(challenge: &Hash32, what: &str, i: u64) -> u64 {
    let h = domain_hash(
        "XCR.UPGRADE.CONSTITUTION.DRAW.V1",
        &[challenge.as_bytes(), what.as_bytes(), &i.to_le_bytes()],
    );
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap_or([0; 8]))
}

/// The epochs whose emission a report states: epoch 0, both sides of every halving boundary
/// over [`EMISSION_YEARS`] years, the last epoch there is, and the rest drawn from `challenge`.
pub fn emission_probe_epochs(challenge: &Hash32) -> Vec<u64> {
    let mut epochs = BTreeSet::new();
    epochs.insert(0);
    epochs.insert(u64::MAX);
    for year in 1..=EMISSION_YEARS {
        epochs.insert(year * HALVING_EPOCHS - 1);
        epochs.insert(year * HALVING_EPOCHS);
    }
    let span = EMISSION_YEARS * HALVING_EPOCHS;
    let mut i = 0;
    while epochs.len() < EMISSION_PROBES {
        let r = draw(challenge, "emission", i);
        // Mostly within the thousand years, sometimes anywhere at all.
        epochs.insert(if i % 8 == 7 { r } else { r % span });
        i += 1;
    }
    epochs.into_iter().collect()
}

/// Every field of `rules`, as `name=value`. Destructured in full, so a field added to
/// [`ProtocolRules`] does not build until the report states it.
fn rules_fields(rules: &ProtocolRules) -> Vec<(&'static str, String)> {
    let ProtocolRules {
        version,
        min_base_fee_bits,
        max_committee_members,
        min_cpu_zero_bits,
        ponc_vm,
        hybrid_accounts_only,
        polls_enabled,
        max_offline_allowance_bits,
        cancel_window,
        reward_bound_shares,
        legacy_window,
        demo_fiat_mediator_enabled,
        recursive_zk_fold_enabled,
        dynamic_ponc_difficulty,
        max_zk_work_share_bps,
        handle_expiry,
        stateless_guardian_keys,
        heir_claim_window_epochs,
        pool_note_eras,
        shielded_pool_deposits,
        key_rotation,
        records_release_handover,
        seal_time_cap,
        fast_pool_spends,
        supply_line,
        elastic_fee_rooms,
        seal_lane_capacity,
        shielded_lane_capacity,
        fast_path_lane_capacity,
        cohort_committee_rotation,
        launch_equal_seat_epochs,
        state_hygiene,
        edge_relay_rewards,
        certified_bft_dag_ordering,
        records_work_rate,
        median_seal_clock,
        state_commitment_width,
        retired_era_nullifier_grace_epochs,
        pq_pool_sunset_active,
    } = rules;
    let StateHygieneRules {
        order_storage_bond_bits,
        token_issue_bond_bits,
        minimum_lp_liquidity,
        launch_handle_dutch_epochs,
        dust_handle_max_dormancy_epochs,
        account_archive_dormancy_epochs,
        early_cancel_retention_bps,
        empty_account_archival_epochs,
    } = state_hygiene;
    let CancelWindowRules {
        min_secs,
        max_secs,
        settle_grace_secs,
    } = cancel_window;
    let LegacyWindowRules {
        min_inactivity_epochs,
        max_inactivity_epochs,
        min_grace_epochs,
        max_grace_epochs,
    } = legacy_window;
    let HandleExpiryRules {
        dormancy_epochs,
        grace_epochs,
    } = handle_expiry;
    let KeyRotationRules {
        enabled,
        escape_signed_only,
        max_future_epochs,
        max_age_epochs,
    } = key_rotation;
    vec![
        ("version", version.to_string()),
        ("min_base_fee_bits", min_base_fee_bits.to_string()),
        // Freeze SHOULD: sticky instant/committee premium vs elastic room quiet floor of 1 bit.
        (
            "min_base_fee_bits_vs_room_1bit",
            "intentional_signalable_premium".to_owned(),
        ),
        ("room_quiet_floor_bits", "1".to_owned()),
        // Freeze SHOULD S-C7: secrets only from xcr-csprng; no weaker entropy fallback.
        ("os_rng_contract", xcr_crypto::OS_RNG_CONTRACT.to_owned()),
        ("max_committee_members", max_committee_members.to_string()),
        ("min_cpu_zero_bits", min_cpu_zero_bits.to_string()),
        ("ponc_vm", format!("{ponc_vm:?}")),
        ("hybrid_accounts_only", hybrid_accounts_only.to_string()),
        ("polls_enabled", polls_enabled.to_string()),
        (
            "max_offline_allowance_bits",
            max_offline_allowance_bits.to_string(),
        ),
        ("cancel_window.min_secs", min_secs.to_string()),
        ("cancel_window.max_secs", max_secs.to_string()),
        (
            "cancel_window.settle_grace_secs",
            settle_grace_secs.to_string(),
        ),
        ("reward_bound_shares", reward_bound_shares.to_string()),
        (
            "legacy_window.min_inactivity_epochs",
            min_inactivity_epochs.to_string(),
        ),
        (
            "legacy_window.max_inactivity_epochs",
            max_inactivity_epochs.to_string(),
        ),
        (
            "legacy_window.min_grace_epochs",
            min_grace_epochs.to_string(),
        ),
        (
            "legacy_window.max_grace_epochs",
            max_grace_epochs.to_string(),
        ),
        (
            "demo_fiat_mediator_enabled",
            demo_fiat_mediator_enabled.to_string(),
        ),
        (
            "recursive_zk_fold_enabled",
            recursive_zk_fold_enabled.to_string(),
        ),
        (
            "dynamic_ponc_difficulty",
            dynamic_ponc_difficulty.to_string(),
        ),
        ("max_zk_work_share_bps", max_zk_work_share_bps.to_string()),
        ("handle_expiry.dormancy_epochs", dormancy_epochs.to_string()),
        ("handle_expiry.grace_epochs", grace_epochs.to_string()),
        (
            "stateless_guardian_keys",
            stateless_guardian_keys.to_string(),
        ),
        (
            "heir_claim_window_epochs",
            heir_claim_window_epochs.to_string(),
        ),
        ("pool_note_eras", pool_note_eras.to_string()),
        ("shielded_pool_deposits", shielded_pool_deposits.to_string()),
        (
            "records_release_handover",
            records_release_handover.to_string(),
        ),
        ("seal_time_cap", seal_time_cap.to_string()),
        ("fast_pool_spends", fast_pool_spends.to_string()),
        ("supply_line", supply_line.to_string()),
        ("elastic_fee_rooms", elastic_fee_rooms.to_string()),
        ("seal_lane_capacity", seal_lane_capacity.to_string()),
        ("shielded_lane_capacity", shielded_lane_capacity.to_string()),
        (
            "fast_path_lane_capacity",
            fast_path_lane_capacity.to_string(),
        ),
        (
            "cohort_committee_rotation",
            cohort_committee_rotation.to_string(),
        ),
        (
            "launch_equal_seat_epochs",
            launch_equal_seat_epochs.to_string(),
        ),
        (
            "state_hygiene.order_storage_bond_bits",
            order_storage_bond_bits.to_string(),
        ),
        (
            "state_hygiene.token_issue_bond_bits",
            token_issue_bond_bits.to_string(),
        ),
        (
            "state_hygiene.minimum_lp_liquidity",
            minimum_lp_liquidity.to_string(),
        ),
        (
            "state_hygiene.launch_handle_dutch_epochs",
            launch_handle_dutch_epochs.to_string(),
        ),
        (
            "state_hygiene.dust_handle_max_dormancy_epochs",
            dust_handle_max_dormancy_epochs.to_string(),
        ),
        (
            "state_hygiene.pocket_archive_dormancy_epochs",
            account_archive_dormancy_epochs.to_string(),
        ),
        (
            "state_hygiene.early_cancel_retention_bps",
            early_cancel_retention_bps.to_string(),
        ),
        (
            "state_hygiene.empty_pocket_archival_epochs",
            empty_account_archival_epochs.to_string(),
        ),
        ("key_rotation.enabled", enabled.to_string()),
        (
            "key_rotation.escape_signed_only",
            escape_signed_only.to_string(),
        ),
        (
            "key_rotation.max_future_epochs",
            max_future_epochs.to_string(),
        ),
        ("key_rotation.max_age_epochs", max_age_epochs.to_string()),
        ("edge_relay_rewards", edge_relay_rewards.to_string()),
        (
            "certified_bft_dag_ordering",
            certified_bft_dag_ordering.to_string(),
        ),
        ("records_work_rate", records_work_rate.to_string()),
        ("median_seal_clock", median_seal_clock.to_string()),
        (
            "state_commitment_width",
            format!("{state_commitment_width:?}"),
        ),
        (
            "retired_era_nullifier_grace_epochs",
            retired_era_nullifier_grace_epochs.to_string(),
        ),
        ("pq_pool_sunset_active", pq_pool_sunset_active.to_string()),
    ]
}

fn activation_fields(activation: &Activation) -> Vec<(&'static str, String)> {
    match activation {
        Activation::Genesis => vec![("activation.kind", "genesis".to_owned())],
        Activation::Fixed { epoch, reason } => vec![
            ("activation.kind", "fixed".to_owned()),
            ("activation.epoch", epoch.0.to_string()),
            ("activation.reason", (*reason).to_owned()),
        ],
        Activation::PauseModule {
            epoch,
            module_id,
            reason,
        } => vec![
            ("activation.kind", "pause_module".to_owned()),
            ("activation.epoch", epoch.0.to_string()),
            ("activation.module_id", module_id.to_string()),
            ("activation.reason", (*reason).to_owned()),
        ],
        Activation::Signalled {
            bit,
            start_epoch,
            window_epochs,
            grace_epochs,
        } => vec![
            ("activation.kind", "signalled".to_owned()),
            ("activation.bit", bit.to_string()),
            ("activation.start_epoch", start_epoch.0.to_string()),
            ("activation.window_epochs", window_epochs.to_string()),
            ("activation.grace_epochs", grace_epochs.to_string()),
        ],
    }
}

/// Every entry of every network's rule table, one field per line:
/// `rule <network> <index> <field>=<value>`.
pub fn rule_table_lines() -> Vec<String> {
    let mut out = Vec::new();
    for (network, name) in NETWORKS {
        let schedule = RuleSchedule::for_network(network);
        out.push(format!("rules {name} entries={}", schedule.entries().len()));
        for (i, RuleEntry { activation, rules }) in schedule.entries().iter().enumerate() {
            for (field, value) in activation_fields(activation)
                .into_iter()
                .chain(rules_fields(rules))
            {
                out.push(format!("rule {name} {i} {field}={value}"));
            }
        }
    }
    out
}

fn split_line(kind: &str, input: &str, s: FeeSplit) -> String {
    format!(
        "feesplit {kind} {input} = {} {} {} {}",
        s.total.bits(),
        s.worker_reward.bits(),
        s.endurance_deposit.bits(),
        s.burned.bits()
    )
}

fn supply_line_split_line(input: &str, s: FeeSplit, relief: u128) -> String {
    format!(
        "feesplit with_supply_line {input} = {} {} {} {} relief={}",
        s.total.bits(),
        s.worker_reward.bits(),
        s.endurance_deposit.bits(),
        s.burned.bits(),
        relief
    )
}

/// The settlements the money guard must refuse, and one it must accept: `(case, refused)`.
fn guard_probes(challenge: &Hash32) -> Vec<(String, bool)> {
    let epoch = EpochId(1 + draw(challenge, "guard.epoch", 0) % (50 * HALVING_EPOCHS));
    let prev = EpochId(epoch.0 - 1);
    let emission = epoch_emission(epoch);
    let settled = IssuedBefore::settled(issuance_cap(prev), prev);
    let after = IssuedBefore::settled(issuance_cap(epoch), epoch);
    let over = IssuedBefore::settled(issuance_cap(prev) + 1, prev);
    let refused =
        |network, before, e, minted| check_settlement_mint(network, before, e, minted).is_err();
    let mut out = Vec::new();
    for (network, name) in NETWORKS {
        out.push((
            format!("{name} epoch={} exact_emission", epoch.0),
            refused(network, settled, epoch, emission),
        ));
        out.push((
            format!("{name} epoch={} emission_plus_one_bit", epoch.0),
            refused(
                network,
                settled,
                epoch,
                emission.saturating_add(Amount::from_bits(1)),
            ),
        ));
        out.push((
            format!("{name} epoch={} mints_twice", epoch.0),
            refused(network, after, epoch, emission),
        ));
        out.push((
            format!("{name} epoch={} mints_for_an_earlier_epoch", epoch.0),
            refused(network, after, prev, Amount::from_bits(1)),
        ));
        out.push((
            format!("{name} epoch={} one_bit_above_schedule", epoch.0),
            refused(network, over, epoch, emission),
        ));
    }
    out
}

/// The report a release gives for `challenge` (see the module docs). The node adds the lines of
/// the checks that live outside the rules it seals with (its ledger's pool check), then `end`.
pub fn money_report(challenge: &Hash32) -> Vec<String> {
    let mut out = vec![
        REPORT_MAGIC.to_owned(),
        format!("challenge {}", hex(challenge.as_bytes())),
    ];
    for (network, name) in NETWORKS {
        out.push(format!("network_run {name} {}", network.run()));
    }
    for epoch in emission_probe_epochs(challenge) {
        out.push(format!(
            "emission {epoch} {}",
            epoch_emission(EpochId(epoch)).bits()
        ));
    }
    for epoch in [
        0,
        HALVING_EPOCHS - 1,
        10 * HALVING_EPOCHS,
        EMISSION_YEARS * HALVING_EPOCHS,
    ] {
        out.push(format!(
            "issuance_cap {epoch} {}",
            issuance_cap(EpochId(epoch))
        ));
    }
    let draw_u128 = |what: &str, i: u64| -> u128 {
        (u128::from(draw(challenge, what, i.saturating_mul(2))) << 64)
            | u128::from(draw(challenge, what, i.saturating_mul(2).saturating_add(1)))
    };
    for i in 0..FEE_PROBES as u64 {
        let fee = Amount::from_bits(draw_u128("fee", i) >> (draw(challenge, "fee.shift", i) % 96));
        let circulating = Amount::from_bits(draw_u128("circ", i) >> 8);
        let floor = Amount::from_bits(draw_u128("floor", i) >> 8);
        out.push(split_line(
            "compute",
            &fee.bits().to_string(),
            FeeSplit::compute(fee),
        ));
        out.push(split_line(
            "settle_unburned",
            &fee.bits().to_string(),
            FeeSplit::settle_unburned(fee),
        ));
        out.push(split_line(
            "charged_for_seal",
            &fee.bits().to_string(),
            FeeSplit::charged_for_seal(fee),
        ));
        // Legacy floor path kept for pin coverage of dormant code; Mainnet/practice v2 are
        // supply-line-only (`legacy_supply_floor_bps = 0`).
        out.push(split_line(
            "with_supply_guard",
            &format!("{}:{}:{}", fee.bits(), circulating.bits(), floor.bits()),
            FeeSplit::compute_with_legacy_supply_floor(fee, circulating, floor),
        ));
        let emission = Amount::from_bits(draw_u128("line.emission", i) >> 48);
        let live = draw_u128("line.live", i);
        let line = draw_u128("line.ems", i);
        let archived = draw_u128("line.archived", i) >> 32;
        let (line_split, relief) =
            FeeSplit::compute_with_supply_line(fee, emission, live, line, archived);
        out.push(supply_line_split_line(
            &format!(
                "{}:{}:{}:{}:{}",
                fee.bits(),
                emission.bits(),
                live,
                line,
                archived
            ),
            line_split,
            relief,
        ));
    }
    // Pin A′ = A − ⌊A/Y⌋ + U across year-0→1→2 boundaries (freeze hardening I1).
    let y = FEE_EMS_TIME_CONSTANT_EPOCHS;
    let mut a_prime = 0u128;
    for (label, settled) in [
        ("year0_start", Amount::from_bits(0)),
        ("year0_u", Amount::from_bits(1_000_000)),
        ("year1_boundary", Amount::from_bits(5_000_000)),
        ("year2_boundary", Amount::from_bits(2_500_000)),
        ("drought_quiet", Amount::from_bits(1)),
    ] {
        a_prime = next_trailing_fee_ems_bits(a_prime, settled);
        out.push(format!(
            "trailing_fee_ems {label} Y={y} U={} A_prime={a_prime}",
            settled.bits()
        ));
    }
    // Multi-step walk spanning one full fee year then into year 2.
    let mut walk = 0u128;
    for step in 0..(y as u64 + 3) {
        walk = next_trailing_fee_ems_bits(walk, Amount::from_bits(100));
        if step == 0 || step + 1 == y as u64 || step == y as u64 || step == y as u64 + 2 {
            out.push(format!("trailing_fee_ems walk step={step} A_prime={walk}"));
        }
    }
    for (case, refused) in guard_probes(challenge) {
        out.push(format!(
            "guard settlement {case} {}",
            if refused { "refused" } else { "accepted" }
        ));
    }
    let restate_epoch = EpochId(1 + draw(challenge, "guard.restate", 0) % (50 * HALVING_EPOCHS));
    let restate_cap = Amount::from_bits(issuance_cap(restate_epoch));
    for (network, name) in NETWORKS {
        let ok_exact = check_restated_issuance(network, restate_epoch, restate_cap).is_err();
        let over_cap = check_restated_issuance(
            network,
            restate_epoch,
            restate_cap.saturating_add(Amount::from_bits(1)),
        )
        .is_err();
        out.push(format!(
            "guard restated {name} epoch={} exact_cap {}",
            restate_epoch.0,
            if ok_exact { "refused" } else { "accepted" }
        ));
        out.push(format!(
            "guard restated {name} epoch={} cap_plus_one_bit {}",
            restate_epoch.0,
            if over_cap { "refused" } else { "accepted" }
        ));
    }
    out.extend(rule_table_lines());
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Why a release's report was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConstitutionViolation {
    /// The report does not start with [`REPORT_MAGIC`] or answers another challenge.
    NotAnAnswer,
    /// A fact the running node states is missing from the release's report or differs there.
    Differs {
        expected: String,
        found: Option<String>,
    },
    /// A fee split pays out more or less than the fee.
    FeeNotConserved(String),
    /// A rule entry the release adds is not allowed (`reason`).
    BadNewEntry {
        network: String,
        index: usize,
        reason: &'static str,
    },
}

impl fmt::Display for ConstitutionViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnAnswer => f.write_str("the release did not answer the money-rule challenge"),
            Self::Differs { expected, found } => match found {
                Some(found) => write!(
                    f,
                    "the release states `{found}` where the money rules say `{expected}`"
                ),
                None => write!(f, "the release no longer states `{expected}`"),
            },
            Self::FeeNotConserved(line) => {
                write!(
                    f,
                    "the release splits a fee into more or less than the fee: `{line}`"
                )
            }
            Self::BadNewEntry {
                network,
                index,
                reason,
            } => write!(
                f,
                "rule entry {index} the release adds on {network}: {reason}"
            ),
        }
    }
}

impl core::error::Error for ConstitutionViolation {}

/// The key of a report line: everything that names the fact, without its value. Lines of one
/// key state one fact.
fn line_key(line: &str) -> String {
    if let Some(rest) = line.strip_prefix("rule ")
        && let Some((key, _)) = rest.split_once('=')
    {
        return format!("rule {key}");
    }
    if let Some((key, _)) = line.split_once(" = ") {
        return key.to_owned();
    }
    let mut words: Vec<&str> = line.split(' ').collect();
    if words.len() > 1 {
        words.pop();
    }
    words.join(" ")
}

/// Compares the report `theirs` a release gave with `own`, the running node's report for the same
/// challenge (see the module docs). `network` is the node's own network and `first_seen_epoch`
/// the epoch it first saw the release.
///
/// On the practice network a release of a later run starts a new chain, whose rule tables and
/// fee rules start again (`docs/UPGRADES.md` §7, *Restarting the practice network*): there only
/// the emission and the money guard are compared.
pub fn check_successor_report(
    own: &[String],
    theirs: &[String],
    network: NetworkProfile,
    first_seen_epoch: u64,
) -> Result<(), ConstitutionViolation> {
    if own.get(..2) != theirs.get(..2) {
        return Err(ConstitutionViolation::NotAnAnswer);
    }
    // `R-10`: Reject duplicate `line_key` facts in candidate reports instead of silently taking
    // last-wins via `BTreeMap::collect()`.
    let mut their_facts: BTreeMap<String, &String> = BTreeMap::new();
    for line in theirs {
        if their_facts.insert(line_key(line), line).is_some() {
            return Err(ConstitutionViolation::NotAnAnswer);
        }
    }
    let name = network_name(network);
    let run_key = format!("network_run {name}");
    let restarts = network == NetworkProfile::TestnetBeta
        && their_facts.get(&run_key).map(|l| l.as_str())
            != own
                .iter()
                .find(|l| line_key(l) == run_key)
                .map(String::as_str);
    let rule_prefix = format!("rule {name} ");
    let rules_key = format!("rules {name}");
    for line in own {
        let key = line_key(line);
        // Only skip `testnet` rule and run lines during a `TestnetBeta` restart; never skip
        // `mainnet` or `devnet` rule tables or global `feesplit` invariants.
        if restarts && (key.starts_with(&rule_prefix) || key == rules_key || key == run_key) {
            continue;
        }
        let found = their_facts.get(&key);
        if key.starts_with("rules ") {
            // A release may add entries after the existing ones, never remove one.
            let entries = |l: &str| -> Option<usize> {
                l.rsplit_once("entries=").and_then(|(_, n)| n.parse().ok())
            };
            if found.and_then(|f| entries(f)) >= entries(line) {
                continue;
            }
        }
        match found {
            Some(found) if *found == line => {}
            found => {
                return Err(ConstitutionViolation::Differs {
                    expected: line.clone(),
                    found: found.map(|f| (*f).clone()),
                });
            }
        }
    }
    for line in theirs.iter().filter(|l| l.starts_with("feesplit ")) {
        let Some((_, values)) = line.split_once(" = ") else {
            continue;
        };
        let v: Vec<u128> = values.split(' ').filter_map(|x| x.parse().ok()).collect();
        let sum = v
            .get(1)
            .and_then(|a| a.checked_add(*v.get(2)?))
            .and_then(|ab| ab.checked_add(*v.get(3)?));
        if v.len() != 4 || sum != Some(v[0]) {
            return Err(ConstitutionViolation::FeeNotConserved(line.clone()));
        }
    }
    if !restarts {
        check_new_entries(own, &their_facts, network, name, first_seen_epoch)?;
    }
    Ok(())
}

fn digest_width_rank(s: &str) -> Option<u8> {
    match s {
        "Bits256" => Some(1),
        "Bits384" => Some(2),
        "Bits512" => Some(3),
        _ => None,
    }
}

/// Parses `Debug`-formatted `PoncVmConfig { scratchpad_words: N, rounds: M }` strictly so a
/// successor release cannot weaken PoNC memory hardness or round count on Mainnet (`06 MEDIUM-03`).
fn parse_ponc_vm_config(s: &str) -> Option<(usize, u32)> {
    let inner = s.strip_prefix("PoncVmConfig { ")?.strip_suffix(" }")?;
    let (left, right) = inner.split_once(", ")?;
    let words_str = left.strip_prefix("scratchpad_words: ")?;
    let rounds_str = right.strip_prefix("rounds: ")?;
    let scratchpad_words = words_str.parse::<usize>().ok()?;
    let rounds = rounds_str.parse::<u32>().ok()?;
    Some((scratchpad_words, rounds))
}

/// Returns `(primary_enabled_field, extra_zeroed_fields)` for a [`xcr_consensus::PausableModule`]
/// so `PauseModule` entries can ONLY transition that single module from `true -> false` without
/// altering any other protocol rule field (`06 MEDIUM-03`).
fn pausable_module_fields(
    module: xcr_consensus::PausableModule,
) -> (&'static str, &'static [(&'static str, &'static str)]) {
    use xcr_consensus::PausableModule;
    match module {
        PausableModule::ShieldedPoolDeposits => ("shielded_pool_deposits", &[]),
        PausableModule::EdgeRelayRewards => ("edge_relay_rewards", &[]),
        PausableModule::RecursiveZkFold => ("recursive_zk_fold_enabled", &[]),
        PausableModule::FastPoolSpends => ("fast_pool_spends", &[]),
        PausableModule::KeyRotation => (
            "key_rotation.enabled",
            &[
                ("key_rotation.escape_signed_only", "false"),
                ("key_rotation.max_future_epochs", "0"),
                ("key_rotation.max_age_epochs", "0"),
            ],
        ),
    }
}

/// Validates every [`ProtocolRules`] field present on a newly appended Mainnet rule entry so no
/// successor release can silently weaken PoNC difficulty, committee BFT bounds, supply-line
/// accounting, PQ-hybrid accounts, or constitution invariants (nor omit a known rule field).
fn check_mainnet_entry_rules(
    name: &str,
    index: usize,
    is_pause_module: bool,
    value: &dyn Fn(usize, &str) -> Option<String>,
) -> Result<(), ConstitutionViolation> {
    let bad = |reason| ConstitutionViolation::BadNewEntry {
        network: name.to_owned(),
        index,
        reason,
    };
    let genesis_schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let genesis_rules = genesis_schedule.rules_at(EpochId(0));
    let expected_fields = rules_fields(genesis_rules);

    // Every field known to this release must be explicitly stated on the new entry.
    let mut vals: BTreeMap<&'static str, String> = BTreeMap::new();
    for (field, _) in &expected_fields {
        let Some(v) = value(index, field) else {
            return Err(bad(
                "a new mainnet entry omits a required protocol rule field",
            ));
        };
        vals.insert(*field, v);
    }

    let get = |k: &str| vals.get(k).map(String::as_str).unwrap_or("");
    let parse_u128 = |k: &str| get(k).parse::<u128>().ok();
    let parse_u64 = |k: &str| get(k).parse::<u64>().ok();
    let parse_u32 = |k: &str| get(k).parse::<u32>().ok();
    let parse_u16 = |k: &str| get(k).parse::<u16>().ok();
    let parse_usize = |k: &str| get(k).parse::<usize>().ok();
    let parse_bool = |k: &str| get(k).parse::<bool>().ok();

    let version = parse_u16("version").ok_or_else(|| bad("invalid version"))?;
    if index == 0 {
        if version != 1 {
            return Err(bad("genesis version must be 1"));
        }
    } else {
        let prev_v = value(index - 1, "version")
            .and_then(|v| v.parse::<u16>().ok())
            .ok_or_else(|| bad("previous rule entry missing valid version"))?;
        let Some(expected_v) = prev_v.checked_add(1) else {
            return Err(bad("rule version overflow"));
        };
        if version != expected_v {
            return Err(bad("version must increment monotonically by exactly 1"));
        }
    }

    let min_base_fee =
        parse_u128("min_base_fee_bits").ok_or_else(|| bad("invalid min_base_fee_bits"))?;
    if min_base_fee == 0 {
        return Err(bad("min_base_fee_bits must be >= 1"));
    }
    let max_comm =
        parse_usize("max_committee_members").ok_or_else(|| bad("invalid max_committee_members"))?;
    if !(4..=xcr_consensus::MAX_COMMITTEE_MEMBERS).contains(&max_comm) {
        return Err(bad(
            "max_committee_members must be in [4, MAX_COMMITTEE_MEMBERS]",
        ));
    }
    let min_cpu = parse_u32("min_cpu_zero_bits").ok_or_else(|| bad("invalid min_cpu_zero_bits"))?;
    if min_cpu < xcr_consensus::MAINNET_GENESIS_CPU_ZERO_BITS {
        return Err(bad("min_cpu_zero_bits lowered below mainnet genesis floor"));
    }
    let (vm_words, vm_rounds) = parse_ponc_vm_config(get("ponc_vm"))
        .ok_or_else(|| bad("ponc_vm is malformed or unparseable"))?;
    if vm_words < genesis_rules.ponc_vm.scratchpad_words || vm_rounds < genesis_rules.ponc_vm.rounds
    {
        return Err(bad(
            "ponc_vm weakened below mainnet constitutional minimums",
        ));
    }
    if get("os_rng_contract") != xcr_crypto::OS_RNG_CONTRACT {
        return Err(bad("os_rng_contract was altered"));
    }
    if get("room_quiet_floor_bits") != "1"
        || get("min_base_fee_bits_vs_room_1bit") != "intentional_signalable_premium"
    {
        return Err(bad("fee room floor contract was altered"));
    }

    // Core safety booleans that must never be weakened on Mainnet.
    if parse_bool("hybrid_accounts_only") != Some(true) {
        return Err(bad("hybrid_accounts_only cannot be disabled on mainnet"));
    }
    if parse_bool("supply_line") != Some(true) {
        return Err(bad("supply_line cannot be disabled on mainnet"));
    }
    if parse_bool("reward_bound_shares") != Some(true) {
        return Err(bad("reward_bound_shares cannot be disabled on mainnet"));
    }
    if parse_bool("demo_fiat_mediator_enabled") != Some(false) {
        return Err(bad(
            "demo_fiat_mediator_enabled cannot be enabled on mainnet",
        ));
    }
    if parse_bool("polls_enabled") != Some(false) {
        return Err(bad("polls_enabled cannot be enabled on mainnet"));
    }
    if parse_bool("dynamic_ponc_difficulty") != Some(true) {
        return Err(bad("dynamic_ponc_difficulty cannot be disabled on mainnet"));
    }
    if parse_bool("seal_time_cap") != Some(true) {
        return Err(bad("seal_time_cap cannot be disabled on mainnet"));
    }
    if parse_bool("records_release_handover") != Some(true) {
        return Err(bad(
            "records_release_handover cannot be disabled on mainnet",
        ));
    }
    if parse_bool("certified_bft_dag_ordering") != Some(true) {
        return Err(bad(
            "certified_bft_dag_ordering cannot be disabled on mainnet",
        ));
    }
    if parse_bool("median_seal_clock") != Some(true) {
        return Err(bad("median_seal_clock cannot be disabled on mainnet"));
    }
    if parse_bool("cohort_committee_rotation") != Some(true) {
        return Err(bad(
            "cohort_committee_rotation cannot be disabled on mainnet",
        ));
    }

    // Remaining boolean toggles must be valid booleans.
    for b in [
        "polls_enabled",
        "recursive_zk_fold_enabled",
        "stateless_guardian_keys",
        "pool_note_eras",
        "shielded_pool_deposits",
        "fast_pool_spends",
        "elastic_fee_rooms",
        "cohort_committee_rotation",
        "edge_relay_rewards",
        "records_work_rate",
        "key_rotation.enabled",
        "key_rotation.escape_signed_only",
        "pq_pool_sunset_active",
    ] {
        if parse_bool(b).is_none() {
            return Err(bad("invalid boolean protocol rule field"));
        }
    }

    let max_zk_bps =
        parse_u16("max_zk_work_share_bps").ok_or_else(|| bad("invalid max_zk_work_share_bps"))?;
    if max_zk_bps > xcr_consensus::MAINNET_MAX_ZK_WORK_SHARE_BPS {
        return Err(bad("max_zk_work_share_bps raised above 3000 bps cap"));
    }

    if parse_u128("max_offline_allowance_bits").is_none()
        || parse_u64("launch_equal_seat_epochs").is_none()
        || parse_u64("handle_expiry.dormancy_epochs").is_none()
        || parse_u64("handle_expiry.grace_epochs").is_none()
        || parse_u64("key_rotation.max_future_epochs").is_none()
        || parse_u64("key_rotation.max_age_epochs").is_none()
        || parse_u128("state_hygiene.order_storage_bond_bits").is_none()
        || parse_u128("state_hygiene.token_issue_bond_bits").is_none()
        || parse_u128("state_hygiene.minimum_lp_liquidity").is_none()
        || parse_u64("state_hygiene.launch_handle_dutch_epochs").is_none()
        || parse_u64("state_hygiene.dust_handle_max_dormancy_epochs").is_none()
        || parse_u64("state_hygiene.pocket_archive_dormancy_epochs").is_none()
        || parse_u64("state_hygiene.empty_pocket_archival_epochs").is_none()
    {
        return Err(bad("invalid numeric protocol rule field"));
    }
    let retention_bps = parse_u16("state_hygiene.early_cancel_retention_bps")
        .ok_or_else(|| bad("invalid early_cancel_retention_bps"))?;
    if retention_bps > 10_000 {
        return Err(bad("early_cancel_retention_bps exceeds 10000"));
    }
    if parse_u64("heir_claim_window_epochs").unwrap_or(0) == 0 {
        return Err(bad("heir_claim_window_epochs must be > 0"));
    }
    if parse_u64("retired_era_nullifier_grace_epochs").unwrap_or(0) == 0 {
        return Err(bad("retired_era_nullifier_grace_epochs must be >= 1"));
    }
    if parse_u32("seal_lane_capacity").unwrap_or(0) == 0
        || parse_u32("shielded_lane_capacity").unwrap_or(0) == 0
        || parse_u32("fast_path_lane_capacity").unwrap_or(0) == 0
    {
        return Err(bad("lane capacities must be > 0"));
    }
    let cw_min =
        parse_u64("cancel_window.min_secs").ok_or_else(|| bad("invalid cancel_window.min_secs"))?;
    let cw_max =
        parse_u64("cancel_window.max_secs").ok_or_else(|| bad("invalid cancel_window.max_secs"))?;
    if cw_min > cw_max || parse_u64("cancel_window.settle_grace_secs").is_none() {
        return Err(bad("invalid cancel_window bounds"));
    }
    let lw_min_inact = parse_u64("legacy_window.min_inactivity_epochs")
        .ok_or_else(|| bad("invalid legacy_window.min_inactivity_epochs"))?;
    let lw_max_inact = parse_u64("legacy_window.max_inactivity_epochs")
        .ok_or_else(|| bad("invalid legacy_window.max_inactivity_epochs"))?;
    let lw_min_grace = parse_u64("legacy_window.min_grace_epochs")
        .ok_or_else(|| bad("invalid legacy_window.min_grace_epochs"))?;
    let lw_max_grace = parse_u64("legacy_window.max_grace_epochs")
        .ok_or_else(|| bad("invalid legacy_window.max_grace_epochs"))?;
    if lw_min_inact > lw_max_inact || lw_min_grace > lw_max_grace {
        return Err(bad("invalid legacy_window bounds"));
    }

    let width_rank = digest_width_rank(get("state_commitment_width"))
        .ok_or_else(|| bad("invalid state_commitment_width"))?;
    if index > 0
        && let Some(prev_rank) =
            value(index - 1, "state_commitment_width").and_then(|s| digest_width_rank(&s))
        && width_rank < prev_rank
    {
        return Err(bad("state_commitment_width must not narrow on mainnet"));
    }

    // A `PauseModule` circuit breaker is strictly single-module pause-only (`06 MEDIUM-03`,
    // `A2-HIGH-05`): it must target a recognized `PausableModule`, transition that module's flag
    // strictly `true -> false`, and leave EVERY OTHER protocol rule field unchanged relative to
    // the latest unconditional baseline (`genesis`, `fixed`, or prior `pause_module`) before
    // `index` — NEVER relative to an intervening `signalled` entry that might fail or be pending.
    if is_pause_module && index > 0 {
        let base_idx = (0..index)
            .rev()
            .find(|&j| {
                matches!(
                    value(j, "activation.kind").as_deref(),
                    Some("genesis" | "fixed" | "pause_module")
                )
            })
            .unwrap_or(0);
        let module_id: u16 = value(index, "activation.module_id")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| bad("a pause_module entry without a valid module_id"))?;
        let pausable = xcr_consensus::PausableModule::from_module_id(module_id)
            .ok_or_else(|| bad("a pause_module entry names an unrecognized module_id"))?;
        let (primary_field, extra_zeroed) = pausable_module_fields(pausable);

        // Primary module flag MUST transition strictly `true -> false` (never re-enable or no-op).
        if value(base_idx, primary_field).as_deref() != Some("true")
            || get(primary_field) != "false"
        {
            return Err(bad(
                "a pause_module entry must strictly pause an enabled module (true -> false)",
            ));
        }
        for &(extra_field, expected_val) in extra_zeroed {
            if get(extra_field) != expected_val {
                return Err(bad(
                    "a pause_module entry did not zero its paused module sub-fields",
                ));
            }
        }
        // EVERY other field in `expected_fields` (except `version`) is unconditionally immutable!
        for (field, _) in &expected_fields {
            if *field == "version"
                || *field == primary_field
                || extra_zeroed.iter().any(|(ef, _)| ef == field)
            {
                continue;
            }
            if value(base_idx, field).as_deref() != Some(get(field)) {
                return Err(bad(
                    "a pause_module entry cannot alter any field outside its paused module",
                ));
            }
        }
    }

    Ok(())
}

/// Entries a release adds after the running node's on its own network: never genesis; on Mainnet
/// only `signalled` (with at least [`MIN_NOTICE_EPOCHS`] notice, `CONS-14`) or pre-sunset
/// non-core `pause_module` (never `fixed`); on non-Mainnet networks a `fixed` entry only from a
/// day after the node first saw the release. On Mainnet, every [`ProtocolRules`] field of each
/// appended entry is inspected against constitutional invariants.
fn check_new_entries(
    own: &[String],
    their_facts: &BTreeMap<String, &String>,
    network: NetworkProfile,
    name: &str,
    first_seen_epoch: u64,
) -> Result<(), ConstitutionViolation> {
    let count = |facts: &dyn Fn(&str) -> Option<String>| -> usize {
        facts(&format!("rules {name}"))
            .and_then(|l| l.rsplit_once("entries=").and_then(|(_, n)| n.parse().ok()))
            .unwrap_or(0)
    };
    let own_count = count(&|k| own.iter().find(|l| line_key(l) == k).cloned());
    let their_count = count(&|k| their_facts.get(k).map(|l| (*l).clone()));
    let value = |index: usize, field: &str| -> Option<String> {
        their_facts
            .get(&format!("rule {name} {index} {field}"))
            .and_then(|l| l.split_once('=').map(|(_, v)| v.to_owned()))
    };
    let mut last_pause_epoch: Option<u64> = None;
    for prev_index in 0..own_count {
        if value(prev_index, "activation.kind").as_deref() == Some("pause_module")
            && let Some(prev_ep) =
                value(prev_index, "activation.epoch").and_then(|v| v.parse::<u64>().ok())
        {
            last_pause_epoch = Some(last_pause_epoch.map_or(prev_ep, |p| p.max(prev_ep)));
        }
    }
    for index in own_count..their_count {
        let bad = |reason| ConstitutionViolation::BadNewEntry {
            network: name.to_owned(),
            index,
            reason,
        };
        let mut is_pause_module = false;
        match value(index, "activation.kind").as_deref() {
            Some("signalled") => {
                let bit_str = value(index, "activation.bit")
                    .ok_or_else(|| bad("a signalled entry without a signal bit"))?;
                let bit: u8 = bit_str
                    .parse()
                    .map_err(|_| bad("a signalled entry with an invalid signal bit"))?;
                if u32::from(bit) >= xcr_consensus::SIGNAL_VERSION_SHIFT {
                    return Err(bad("a signalled entry with signal bit >= 24"));
                }
                if network != NetworkProfile::LocalDevnet {
                    let start: u64 = value(index, "activation.start_epoch")
                        .and_then(|v| v.parse().ok())
                        .ok_or_else(|| bad("a signalled entry without a start_epoch"))?;
                    let window: u64 = value(index, "activation.window_epochs")
                        .and_then(|v| v.parse().ok())
                        .ok_or_else(|| bad("a signalled entry without window_epochs"))?;
                    let grace: u64 = value(index, "activation.grace_epochs")
                        .and_then(|v| v.parse().ok())
                        .ok_or_else(|| bad("a signalled entry without grace_epochs"))?;
                    if window == 0
                        || window.saturating_add(grace) < MIN_NOTICE_EPOCHS
                        || start.saturating_add(window).saturating_add(grace)
                            < first_seen_epoch.saturating_add(MIN_NOTICE_EPOCHS)
                    {
                        return Err(bad(
                            "a signalled entry on a public network with less than MIN_NOTICE_EPOCHS notice",
                        ));
                    }
                }
            }
            Some("fixed") => {
                if network == NetworkProfile::Mainnet {
                    return Err(bad(
                        "a fixed-epoch entry is forbidden on mainnet; use signalled or pause_module",
                    ));
                }
                let epoch: u64 = value(index, "activation.epoch")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| bad("a fixed entry without an epoch"))?;
                if epoch < first_seen_epoch.saturating_add(FIXED_ENTRY_NOTICE_EPOCHS) {
                    return Err(bad(
                        "a fixed entry activating less than a day after this node first saw the release",
                    ));
                }
            }
            Some("pause_module") => {
                is_pause_module = true;
                let epoch: u64 = value(index, "activation.epoch")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| bad("a pause_module entry without an epoch"))?;
                let module_id: u16 = value(index, "activation.module_id")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| bad("a pause_module entry without a module_id"))?;
                if value(index, "activation.reason").is_none_or(|r| r.is_empty()) {
                    return Err(bad("a pause_module entry without a reason"));
                }
                // `RA2-LOW-02`: Multiple `pause_module` entries MUST carry strictly increasing
                // activation epochs so schedules stay canonically ordered and replay-unambiguous.
                if let Some(prev_ep) = last_pause_epoch
                    && epoch <= prev_ep
                {
                    return Err(bad(
                        "a pause_module entry does not have a strictly increasing activation epoch",
                    ));
                }
                last_pause_epoch = Some(epoch);
                if network == NetworkProfile::Mainnet {
                    if epoch > xcr_consensus::BOOTSTRAP_SUNSET_EPOCHS {
                        return Err(bad(
                            "a pause_module entry activates past BOOTSTRAP_SUNSET_EPOCHS",
                        ));
                    }
                    if xcr_consensus::is_core_module(module_id) {
                        return Err(bad("a pause_module entry targets a core module"));
                    }
                }
            }
            Some("genesis") => return Err(bad("a second genesis entry")),
            _ => return Err(bad("an entry with no activation")),
        }
        if network == NetworkProfile::Mainnet {
            check_mainnet_entry_rules(name, index, is_pause_module, &value)?;
        }
    }
    Ok(())
}

/// The earliest epoch at which a rule entry that the release `theirs` adds after `own`'s entries
/// on `network` could activate: a fixed entry's epoch, or a signalled entry's start plus its
/// window and grace. `None` when it adds none.
pub fn first_new_rule_epoch(
    own: &[String],
    theirs: &[String],
    network: NetworkProfile,
) -> Option<u64> {
    let name = network_name(network);
    let facts: BTreeMap<String, &String> = theirs.iter().map(|l| (line_key(l), l)).collect();
    let entries = |l: Option<&String>| -> usize {
        l.and_then(|l| l.rsplit_once("entries=").and_then(|(_, n)| n.parse().ok()))
            .unwrap_or(0)
    };
    let key = format!("rules {name}");
    let own_count = entries(own.iter().find(|l| line_key(l) == key));
    let their_count = entries(facts.get(&key).copied());
    let value = |index: usize, field: &str| -> Option<u64> {
        facts
            .get(&format!("rule {name} {index} {field}"))
            .and_then(|l| l.split_once('=').and_then(|(_, v)| v.parse().ok()))
    };
    (own_count..their_count)
        .filter_map(|i| {
            value(i, "activation.epoch").or_else(|| {
                Some(
                    value(i, "activation.start_epoch")?
                        .saturating_add(value(i, "activation.window_epochs")?)
                        .saturating_add(value(i, "activation.grace_epochs")?),
                )
            })
        })
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(n: u8) -> Hash32 {
        Hash32([n; 32])
    }

    #[test]
    fn a_report_states_every_halving_and_its_own_challenge() {
        let r = money_report(&challenge(1));
        assert_eq!(r[0], REPORT_MAGIC);
        assert_eq!(
            r.iter().filter(|l| l.starts_with("emission ")).count(),
            EMISSION_PROBES
        );
        assert!(r.contains(&format!(
            "emission {} {}",
            HALVING_EPOCHS,
            epoch_emission(EpochId(HALVING_EPOCHS)).bits()
        )));
        // Other challenges draw other epochs.
        assert_ne!(
            emission_probe_epochs(&challenge(1)),
            emission_probe_epochs(&challenge(2))
        );
        // The money guard refuses every broken settlement and accepts the exact one.
        for l in r.iter().filter(|l| l.starts_with("guard settlement ")) {
            let mainnet_only = l.contains("one_bit_above_schedule") && !l.contains(" mainnet ");
            let should_accept = l.contains("exact_emission") || mainnet_only;
            assert_eq!(l.ends_with("accepted"), should_accept, "{l}");
        }
        // Every report of the same release agrees with itself.
        assert_eq!(
            check_successor_report(&r, &r, NetworkProfile::Mainnet, 0),
            Ok(())
        );
    }

    /// Proves CLAIM-UPG-01 and CLAIM-UPG-05.
    #[test]
    fn a_release_that_changes_the_money_rules_is_refused() {
        let own = money_report(&challenge(7));
        let refuse = |theirs: Vec<String>| {
            check_successor_report(&own, &theirs, NetworkProfile::Mainnet, 100).unwrap_err()
        };
        let edit =
            |pred: &dyn Fn(&String) -> bool, to: &dyn Fn(&String) -> String| -> Vec<String> {
                own.iter()
                    .map(|l| if pred(l) { to(l) } else { l.clone() })
                    .collect()
            };
        // More emission at one epoch.
        let first = own.iter().position(|l| l.starts_with("emission ")).unwrap();
        let mut more = own.clone();
        more[first] = format!("{}0", more[first]);
        assert!(matches!(
            refuse(more),
            ConstitutionViolation::Differs { .. }
        ));
        // A guard that no longer refuses a settlement minting one bit too much.
        let lax = edit(&|l| l.contains("emission_plus_one_bit"), &|l| {
            l.replace("refused", "accepted")
        });
        assert!(matches!(refuse(lax), ConstitutionViolation::Differs { .. }));
        // A guard that is gone altogether.
        let gone: Vec<String> = own
            .iter()
            .filter(|l| !l.starts_with("guard "))
            .cloned()
            .collect();
        assert!(matches!(
            refuse(gone),
            ConstitutionViolation::Differs { found: None, .. }
        ));
        // A fee split that keeps a bit for someone.
        let fee = edit(&|l| l.starts_with("feesplit compute "), &|l| {
            let (k, v) = l.split_once(" = ").unwrap();
            let mut n: Vec<u128> = v.split(' ').map(|x| x.parse().unwrap()).collect();
            n[1] += 1;
            format!("{k} = {} {} {} {}", n[0], n[1], n[2], n[3])
        });
        assert!(matches!(refuse(fee), ConstitutionViolation::Differs { .. }));
        // History rewritten: Mainnet's genesis min_base_fee_bits changed away from 10.
        let history = edit(
            &|l| l.starts_with("rule mainnet 0 min_base_fee_bits="),
            &|_| "rule mainnet 0 min_base_fee_bits=11".to_owned(),
        );
        assert!(matches!(
            refuse(history),
            ConstitutionViolation::Differs { .. }
        ));
        // Supply-line regression: supply_line must stay true at Mainnet genesis.
        let dual = edit(&|l| l.starts_with("rule mainnet 0 supply_line="), &|_| {
            "rule mainnet 0 supply_line=false".to_owned()
        });
        assert!(matches!(
            refuse(dual),
            ConstitutionViolation::Differs { .. }
        ));
        // An answer to another challenge.
        assert_eq!(
            refuse(money_report(&challenge(8))),
            ConstitutionViolation::NotAnAnswer
        );
        // Helper cloning entry 0's rule fields into a newly appended entry with overrides.
        let with_entry = |net: &str, overrides: &[(&str, &str)]| -> Vec<String> {
            let count_prefix = format!("rules {net} entries=");
            let mut new_idx = 0usize;
            let mut t: Vec<String> = own
                .iter()
                .map(|l| {
                    if let Some(rest) = l.strip_prefix(&count_prefix) {
                        new_idx = rest.parse().unwrap_or(0);
                        format!("{count_prefix}{}", new_idx + 1)
                    } else {
                        l.clone()
                    }
                })
                .collect();
            let base_prefix = format!("rule {net} 0 ");
            let override_keys: BTreeSet<&str> = overrides.iter().map(|(k, _)| *k).collect();
            for l in &own {
                if let Some(rest) = l.strip_prefix(&base_prefix)
                    && let Some((k, v)) = rest.split_once('=')
                    && !k.starts_with("activation.")
                    && !override_keys.contains(k)
                {
                    if k == "version" {
                        t.push(format!("rule {net} {new_idx} version={}", new_idx + 1));
                    } else {
                        t.push(format!("rule {net} {new_idx} {k}={v}"));
                    }
                }
            }
            for (k, v) in overrides {
                t.push(format!("rule {net} {new_idx} {k}={v}"));
            }
            t
        };
        // A fixed-epoch entry is forbidden on Mainnet regardless of notice, as is a second genesis.
        assert!(matches!(
            refuse(with_entry(
                "mainnet",
                &[
                    ("activation.kind", "fixed"),
                    (
                        "activation.epoch",
                        &(100 + FIXED_ENTRY_NOTICE_EPOCHS).to_string()
                    ),
                ],
            )),
            ConstitutionViolation::BadNewEntry { .. }
        ));
        assert!(matches!(
            refuse(with_entry("mainnet", &[("activation.kind", "genesis")])),
            ConstitutionViolation::BadNewEntry { .. }
        ));
        // On TestnetBeta, fixed entries are still permitted with >= FIXED_ENTRY_NOTICE_EPOCHS.
        let soon_tn = with_entry(
            "testnet",
            &[
                ("activation.kind", "fixed"),
                (
                    "activation.epoch",
                    &(100 + FIXED_ENTRY_NOTICE_EPOCHS - 1).to_string(),
                ),
            ],
        );
        assert!(matches!(
            check_successor_report(&own, &soon_tn, NetworkProfile::TestnetBeta, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));
        let noticed_tn = with_entry(
            "testnet",
            &[
                ("activation.kind", "fixed"),
                (
                    "activation.epoch",
                    &(100 + FIXED_ENTRY_NOTICE_EPOCHS).to_string(),
                ),
            ],
        );
        assert_eq!(
            check_successor_report(&own, &noticed_tn, NetworkProfile::TestnetBeta, 100),
            Ok(())
        );
        // PauseModule on Mainnet: valid pre-sunset pausable module (`17 = EdgeRelayRewards`,
        // strictly `true -> false`) is accepted; unrecognized module ID, core module, and
        // post-sunset epoch are rejected (`06 MEDIUM-03`).
        let pause_ok = with_entry(
            "mainnet",
            &[
                ("activation.kind", "pause_module"),
                ("activation.epoch", "500"),
                ("activation.module_id", "17"),
                ("activation.reason", "emergency pause"),
                ("edge_relay_rewards", "false"),
            ],
        );
        assert_eq!(
            check_successor_report(&own, &pause_ok, NetworkProfile::Mainnet, 100),
            Ok(())
        );
        assert_eq!(
            first_new_rule_epoch(&own, &pause_ok, NetworkProfile::Mainnet),
            Some(500)
        );
        assert!(matches!(
            refuse(with_entry(
                "mainnet",
                &[
                    ("activation.kind", "pause_module"),
                    ("activation.epoch", "500"),
                    ("activation.module_id", "32"),
                    ("activation.reason", "unrecognized module pause"),
                ],
            )),
            ConstitutionViolation::BadNewEntry { .. }
        ));
        assert!(matches!(
            refuse(with_entry(
                "mainnet",
                &[
                    ("activation.kind", "pause_module"),
                    ("activation.epoch", "500"),
                    ("activation.module_id", "1"),
                    ("activation.reason", "core pause"),
                ],
            )),
            ConstitutionViolation::BadNewEntry { .. }
        ));
        assert!(matches!(
            refuse(with_entry(
                "mainnet",
                &[
                    ("activation.kind", "pause_module"),
                    (
                        "activation.epoch",
                        &(xcr_consensus::BOOTSTRAP_SUNSET_EPOCHS + 1).to_string(),
                    ),
                    ("activation.module_id", "32"),
                    ("activation.reason", "late pause"),
                ],
            )),
            ConstitutionViolation::BadNewEntry { .. }
        ));
        // Whereas a release that adds a compliant signalled entry (or a new unknown fact) is fine.
        let mut fine = with_entry(
            "mainnet",
            &[
                ("activation.kind", "signalled"),
                ("activation.bit", "1"),
                ("activation.start_epoch", "100"),
                ("activation.window_epochs", &MIN_NOTICE_EPOCHS.to_string()),
                ("activation.grace_epochs", "0"),
            ],
        );
        fine.push("rule mainnet 0 a_new_field=false".to_owned());
        assert_eq!(
            check_successor_report(&own, &fine, NetworkProfile::Mainnet, 100),
            Ok(())
        );
        assert_eq!(
            first_new_rule_epoch(&own, &fine, NetworkProfile::Mainnet),
            Some(100 + MIN_NOTICE_EPOCHS)
        );
        assert_eq!(
            first_new_rule_epoch(&own, &own, NetworkProfile::Mainnet),
            None
        );
        // Weakening any constitutional field on a new Mainnet entry is rejected.
        for bad_override in [
            ("min_cpu_zero_bits", "12"),
            ("max_committee_members", "3"),
            ("max_zk_work_share_bps", "3001"),
            ("supply_line", "false"),
            ("hybrid_accounts_only", "false"),
            ("seal_time_cap", "false"),
            ("median_seal_clock", "false"),
            ("demo_fiat_mediator_enabled", "true"),
            ("retired_era_nullifier_grace_epochs", "0"),
            ("pq_pool_sunset_active", "not_a_bool"),
        ] {
            let weakened = with_entry(
                "mainnet",
                &[
                    ("activation.kind", "signalled"),
                    ("activation.bit", "1"),
                    ("activation.start_epoch", "100"),
                    ("activation.window_epochs", &MIN_NOTICE_EPOCHS.to_string()),
                    ("activation.grace_epochs", "0"),
                    bad_override,
                ],
            );
            assert!(
                matches!(refuse(weakened), ConstitutionViolation::BadNewEntry { .. }),
                "expected rejection for mainnet override {bad_override:?}"
            );
        }
        // Activating `pq_pool_sunset_active = true` via a compliant signalled entry with
        // valid `retired_era_nullifier_grace_epochs >= 1` is permitted on Mainnet.
        let sunset_ok = with_entry(
            "mainnet",
            &[
                ("activation.kind", "signalled"),
                ("activation.bit", "2"),
                ("activation.start_epoch", "100"),
                ("activation.window_epochs", &MIN_NOTICE_EPOCHS.to_string()),
                ("activation.grace_epochs", "0"),
                ("pq_pool_sunset_active", "true"),
                ("retired_era_nullifier_grace_epochs", "1000"),
            ],
        );
        assert_eq!(
            check_successor_report(&own, &sunset_ok, NetworkProfile::Mainnet, 100),
            Ok(())
        );
    }

    #[test]
    fn a_new_practice_network_run_keeps_only_emission_and_the_guard() {
        let own = money_report(&challenge(3));
        let theirs: Vec<String> = own
            .iter()
            .map(|l| {
                if l.starts_with("network_run testnet ") {
                    "network_run testnet 999".to_owned()
                } else if l.starts_with("rule testnet 0 min_base_fee_bits=") {
                    "rule testnet 0 min_base_fee_bits=1".to_owned()
                } else {
                    l.clone()
                }
            })
            .collect();
        assert_eq!(
            check_successor_report(&own, &theirs, NetworkProfile::TestnetBeta, 0),
            Ok(())
        );
        // Mainnet never restarts: the same change is refused there.
        assert!(check_successor_report(&own, &theirs, NetworkProfile::Mainnet, 0).is_err());
        // Even during a TestnetBeta restart, altering mainnet or devnet rule lines is refused!
        let mut tampered_mainnet = theirs.clone();
        for l in &mut tampered_mainnet {
            if l.starts_with("rule mainnet 0 supply_line=") {
                *l = "rule mainnet 0 supply_line=false".to_owned();
            }
        }
        assert!(
            check_successor_report(&own, &tampered_mainnet, NetworkProfile::TestnetBeta, 0)
                .is_err()
        );
        // And the emission still has to agree on a new run.
        let mut more = theirs.clone();
        let first = more
            .iter()
            .position(|l| l.starts_with("emission "))
            .unwrap();
        more[first] = format!("{}0", more[first]);
        assert!(check_successor_report(&own, &more, NetworkProfile::TestnetBeta, 0).is_err());
    }

    #[test]
    fn signalled_entries_on_public_networks_enforce_min_notice_and_restated_guard() {
        let own = money_report(&challenge(11));
        let add_signalled = |bit: u8, start: u64, window: u64, grace: u64| -> Vec<String> {
            let mut t: Vec<String> = own
                .iter()
                .map(|l| {
                    if l == "rules mainnet entries=1" {
                        "rules mainnet entries=2".to_owned()
                    } else {
                        l.clone()
                    }
                })
                .collect();
            for l in &own {
                if let Some(rest) = l.strip_prefix("rule mainnet 0 ")
                    && !rest.starts_with("activation.")
                {
                    if rest.starts_with("version=") {
                        t.push("rule mainnet 1 version=2".to_owned());
                    } else {
                        t.push(format!("rule mainnet 1 {rest}"));
                    }
                }
            }
            t.push("rule mainnet 1 activation.kind=signalled".to_owned());
            t.push(format!("rule mainnet 1 activation.bit={bit}"));
            t.push(format!("rule mainnet 1 activation.start_epoch={start}"));
            t.push(format!("rule mainnet 1 activation.window_epochs={window}"));
            t.push(format!("rule mainnet 1 activation.grace_epochs={grace}"));
            t
        };

        // Short notice (< MIN_NOTICE_EPOCHS) on Mainnet is rejected (`CONS-14`).
        let too_fast = add_signalled(0, 100, 500, MIN_NOTICE_EPOCHS - 501);
        assert!(matches!(
            check_successor_report(&own, &too_fast, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));

        // Reserved signal bit >= 24 is rejected.
        let bad_bit = add_signalled(24, 100, MIN_NOTICE_EPOCHS, MIN_NOTICE_EPOCHS);
        assert!(matches!(
            check_successor_report(&own, &bad_bit, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));

        // M-8: Missing `activation.bit` on a signalled entry is rejected, and overflowing
        // `feesplit` values return `FeeNotConserved` cleanly without panicking.
        let missing_bit: Vec<String> = add_signalled(2, 100, MIN_NOTICE_EPOCHS, MIN_NOTICE_EPOCHS)
            .into_iter()
            .filter(|l| !l.starts_with("rule mainnet 1 activation.bit="))
            .collect();
        assert!(matches!(
            check_successor_report(&own, &missing_bit, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));
        let mut overflow_fee = own.clone();
        overflow_fee.push(format!(
            "feesplit compute hostile = 1 {} {} 1",
            u128::MAX,
            u128::MAX
        ));
        assert!(matches!(
            check_successor_report(&own, &overflow_fee, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::FeeNotConserved(_))
        ));

        // Adequate notice (>= MIN_NOTICE_EPOCHS) and valid bit (< 24) is accepted.
        let compliant = add_signalled(2, 100, MIN_NOTICE_EPOCHS / 2, MIN_NOTICE_EPOCHS / 2);
        assert_eq!(
            check_successor_report(&own, &compliant, NetworkProfile::Mainnet, 100),
            Ok(())
        );

        // Tampering with any `guard restated` probe line is caught.
        let broken_restated: Vec<String> = own
            .iter()
            .map(|l| {
                if l.starts_with("guard restated mainnet ") && l.contains("cap_plus_one_bit") {
                    l.replace("refused", "accepted")
                } else {
                    l.clone()
                }
            })
            .collect();
        assert!(matches!(
            check_successor_report(&own, &broken_restated, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::Differs { .. })
        ));
    }

    #[test]
    fn pool_turnstile_guards_refuse_inflation_accept_in_bounds_and_match_abi() {
        assert!(pool_turnstile_guard_refuses(1));
        assert!(!pool_turnstile_guard_refuses(0));
        assert!(!pool_turnstile_guard_refuses(-1));
        assert_eq!(verify_pool_turnstile_guards(), Ok(()));
        let [creates_line, keeps_line] = pool_turnstile_guard_lines();
        assert_eq!(
            creates_line,
            xcr_wire_protocol::update_abi::CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT
        );
        assert_eq!(
            keeps_line,
            xcr_wire_protocol::update_abi::CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL
        );
    }

    #[test]
    fn medium03_constitution_pins_cohort_rotation_ponc_vm_and_strict_pause_module() {
        let own = money_report(&challenge(19));
        let build_entry =
            |overrides: &[(&str, &str)], is_pause: bool, module_id: u16| -> Vec<String> {
                let mut t: Vec<String> = own
                    .iter()
                    .map(|l| {
                        if l == "rules mainnet entries=1" {
                            "rules mainnet entries=2".to_owned()
                        } else {
                            l.clone()
                        }
                    })
                    .collect();
                for l in &own {
                    if let Some(rest) = l.strip_prefix("rule mainnet 0 ")
                        && !rest.starts_with("activation.")
                    {
                        let (field, val) = rest.split_once('=').unwrap();
                        let default_val = if field == "version" { "2" } else { val };
                        let next_val = overrides
                            .iter()
                            .find(|(k, _)| *k == field)
                            .map(|(_, v)| *v)
                            .unwrap_or(default_val);
                        t.push(format!("rule mainnet 1 {field}={next_val}"));
                    }
                }
                if is_pause {
                    t.push("rule mainnet 1 activation.kind=pause_module".to_owned());
                    t.push("rule mainnet 1 activation.epoch=100".to_owned());
                    t.push(format!("rule mainnet 1 activation.module_id={module_id}"));
                    t.push("rule mainnet 1 activation.reason=emergency".to_owned());
                } else {
                    t.push("rule mainnet 1 activation.kind=signalled".to_owned());
                    t.push("rule mainnet 1 activation.bit=1".to_owned());
                    t.push("rule mainnet 1 activation.start_epoch=100".to_owned());
                    t.push(format!(
                        "rule mainnet 1 activation.window_epochs={}",
                        MIN_NOTICE_EPOCHS / 2
                    ));
                    t.push(format!(
                        "rule mainnet 1 activation.grace_epochs={}",
                        MIN_NOTICE_EPOCHS / 2
                    ));
                }
                t
            };

        // 1. Disabling `cohort_committee_rotation` on Mainnet is REJECTED.
        let no_cohort = build_entry(&[("cohort_committee_rotation", "false")], false, 0);
        assert!(matches!(
            check_successor_report(&own, &no_cohort, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));

        // 2. Weakening `ponc_vm` below Mainnet constitutional minimums is REJECTED.
        let weak_vm = build_entry(
            &[(
                "ponc_vm",
                "PoncVmConfig { scratchpad_words: 16, rounds: 1 }",
            )],
            false,
            0,
        );
        assert!(matches!(
            check_successor_report(&own, &weak_vm, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));

        // 3. Valid `PauseModule` for `EdgeRelayRewards` (`17`, `true -> false` only) is ACCEPTED.
        let valid_pause = build_entry(&[("edge_relay_rewards", "false")], true, 17);
        assert_eq!(
            check_successor_report(&own, &valid_pause, NetworkProfile::Mainnet, 100),
            Ok(())
        );

        // 4. `PauseModule` smuggling a change to any unrelated field (e.g. `heir_claim_window_epochs`)
        //    is REJECTED.
        let smuggled_pause = build_entry(
            &[
                ("edge_relay_rewards", "false"),
                ("heir_claim_window_epochs", "1"),
            ],
            true,
            17,
        );
        assert!(matches!(
            check_successor_report(&own, &smuggled_pause, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));

        // 5. No-op `PauseModule` (leaving `edge_relay_rewards = true`) or unknown `module_id` (99)
        //    is REJECTED.
        let noop_pause = build_entry(&[], true, 17);
        assert!(matches!(
            check_successor_report(&own, &noop_pause, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));
        let unknown_mod = build_entry(&[("edge_relay_rewards", "false")], true, 99);
        assert!(matches!(
            check_successor_report(&own, &unknown_mod, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));
    }

    #[test]
    fn a2_high05_forbids_mainnet_polls_enforces_strict_version_step_and_pause_diff_base() {
        let own = money_report(&challenge(23));
        let append_entry = |report: &[String],
                            new_idx: usize,
                            overrides: &[(&str, &str)],
                            activation: &[(&str, &str)]|
         -> Vec<String> {
            let mut t: Vec<String> = report
                .iter()
                .map(|l| {
                    if l.starts_with("rules mainnet entries=") {
                        format!("rules mainnet entries={}", new_idx + 1)
                    } else {
                        l.clone()
                    }
                })
                .collect();
            let default_ver = (new_idx + 1).to_string();
            for l in &own {
                if let Some(rest) = l.strip_prefix("rule mainnet 0 ")
                    && !rest.starts_with("activation.")
                {
                    let (field, val) = rest.split_once('=').unwrap();
                    let next_val = overrides
                        .iter()
                        .find(|(k, _)| *k == field)
                        .map(|(_, v)| *v)
                        .unwrap_or(if field == "version" {
                            default_ver.as_str()
                        } else {
                            val
                        });
                    t.push(format!("rule mainnet {new_idx} {field}={next_val}"));
                }
            }
            for (k, v) in activation {
                t.push(format!("rule mainnet {new_idx} {k}={v}"));
            }
            t
        };

        let sig_act = [
            ("activation.kind", "signalled"),
            ("activation.bit", "1"),
            ("activation.start_epoch", "100"),
            ("activation.window_epochs", "720"),
            ("activation.grace_epochs", "720"),
        ];

        // 1. `polls_enabled = true` on Mainnet MUST be rejected!
        let polls_on = append_entry(&own, 1, &[("polls_enabled", "true")], &sig_act);
        assert!(matches!(
            check_successor_report(&own, &polls_on, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));

        // 2. Duplicate version (`version=1`) and skipped version (`version=3`) MUST be rejected!
        let dup_ver = append_entry(&own, 1, &[("version", "1")], &sig_act);
        assert!(matches!(
            check_successor_report(&own, &dup_ver, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));
        let skip_ver = append_entry(&own, 1, &[("version", "3")], &sig_act);
        assert!(matches!(
            check_successor_report(&own, &skip_ver, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));

        // 3. `PauseModule` appended AFTER a `Signalled` entry MUST diff against unconditional
        //    entry 0 (NOT against signalled entry 1!):
        let with_sig = append_entry(&own, 1, &[("min_base_fee_bits", "9999")], &sig_act);
        let pause_act = [
            ("activation.kind", "pause_module"),
            ("activation.epoch", "200"),
            ("activation.module_id", "17"),
            ("activation.reason", "emergency pause"),
        ];
        // Clean pause inheriting from unconditional entry 0 (`min_base_fee_bits=10`): ACCEPTED!
        let clean_pause_after_sig =
            append_entry(&with_sig, 2, &[("edge_relay_rewards", "false")], &pause_act);
        assert_eq!(
            check_successor_report(&own, &clean_pause_after_sig, NetworkProfile::Mainnet, 100),
            Ok(())
        );
        // Smuggled pause inheriting `min_base_fee_bits=9999` from signalled entry 1: REJECTED!
        let smuggled_pause_after_sig = append_entry(
            &with_sig,
            2,
            &[
                ("edge_relay_rewards", "false"),
                ("min_base_fee_bits", "9999"),
            ],
            &pause_act,
        );
        assert!(matches!(
            check_successor_report(
                &own,
                &smuggled_pause_after_sig,
                NetworkProfile::Mainnet,
                100
            ),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));

        // 4. `RA2-LOW-02`: Multiple `pause_module` entries MUST have strictly increasing epochs!
        let pause_same_epoch = [
            ("activation.kind", "pause_module"),
            ("activation.epoch", "200"),
            ("activation.module_id", "18"),
            ("activation.reason", "duplicate epoch pause"),
        ];
        let pause_earlier_epoch = [
            ("activation.kind", "pause_module"),
            ("activation.epoch", "199"),
            ("activation.module_id", "18"),
            ("activation.reason", "regressing epoch pause"),
        ];
        let pause_later_epoch = [
            ("activation.kind", "pause_module"),
            ("activation.epoch", "201"),
            ("activation.module_id", "18"),
            ("activation.reason", "ordered second pause"),
        ];
        let dup_pause = append_entry(
            &clean_pause_after_sig,
            3,
            &[
                ("edge_relay_rewards", "false"),
                ("recursive_zk_fold_enabled", "false"),
            ],
            &pause_same_epoch,
        );
        assert!(matches!(
            check_successor_report(&own, &dup_pause, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));
        let earlier_pause = append_entry(
            &clean_pause_after_sig,
            3,
            &[
                ("edge_relay_rewards", "false"),
                ("recursive_zk_fold_enabled", "false"),
            ],
            &pause_earlier_epoch,
        );
        assert!(matches!(
            check_successor_report(&own, &earlier_pause, NetworkProfile::Mainnet, 100),
            Err(ConstitutionViolation::BadNewEntry { .. })
        ));
        let ordered_pause = append_entry(
            &clean_pause_after_sig,
            3,
            &[
                ("edge_relay_rewards", "false"),
                ("recursive_zk_fold_enabled", "false"),
            ],
            &pause_later_epoch,
        );
        assert_eq!(
            check_successor_report(&own, &ordered_pause, NetworkProfile::Mainnet, 100),
            Ok(())
        );
    }
}
