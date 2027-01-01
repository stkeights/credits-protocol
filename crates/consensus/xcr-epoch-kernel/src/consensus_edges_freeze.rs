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

//! Consensus-edge freeze pins (freeze C7): quorum, seating, clock bounds, nullifier uniqueness,
//! and fee-seen identity. Node procedure may change only if these answers stay bit-identical for
//! the same facts.

use crate::seal::{
    SEAL_TIME_CAP_EPOCHS, SEAL_TIME_MAX_AHEAD_SECS, SEAL_TIME_MAX_BEHIND_SECS, seal_time_cap_secs,
    seal_time_floor_secs,
};
use alloc::vec;
use alloc::vec::Vec;
use xcr_consensus::MAX_COMMITTEE_MEMBERS;

/// Compact pin vector for release / freeze probes.
pub fn pin_vector() -> Vec<(&'static str, u64)> {
    vec![
        ("quorum_formula_num", 2),
        ("quorum_formula_den", 3),
        ("max_committee_members", MAX_COMMITTEE_MEMBERS as u64),
        ("seal_time_max_behind_secs", SEAL_TIME_MAX_BEHIND_SECS),
        ("seal_time_max_ahead_secs", SEAL_TIME_MAX_AHEAD_SECS),
        ("seal_time_cap_epochs", SEAL_TIME_CAP_EPOCHS),
        // Mainnet epoch length 60_000 ms → floor 1s, cap 180s.
        ("mainnet_seal_time_floor_secs", seal_time_floor_secs(60_000)),
        ("mainnet_seal_time_cap_secs", seal_time_cap_secs(60_000)),
    ]
}

/// Byzantine quorum for total weight `w`: `floor(2w/3) + 1` (u128 math, same as
/// [`xcr_consensus::QuorumCommittee::quorum_threshold`]).
pub const fn quorum_threshold(w: u64) -> u64 {
    let q = (w as u128 * 2) / 3 + 1;
    if q > u64::MAX as u128 {
        u64::MAX
    } else {
        q as u64
    }
}

/// Fee-seen identity: a seal may settle at most the fees the view has already seen
/// (`unsettled_fee_bits`). Claiming more must await; with ops present and fees seen, at least
/// one bit must settle (CONS-11).
pub fn fee_seen_required_floor(
    seen_fees: u128,
    ops_count: u32,
    matured_fee_floor_bits: u128,
) -> u128 {
    matured_fee_floor_bits
        .min(seen_fees)
        .max(u128::from(ops_count > 0 && seen_fees > 0))
}

pub fn fee_seen_exceeds(settled_bits: u128, seen_fees: u128) -> bool {
    settled_bits > seen_fees
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{HolderTally, NetworkProfile, QuorumCommittee, QuorumMember, RuleSchedule};
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::{EpochSettlement, reward_vesting_epoch};
    use xcr_primitives::{Amount, EpochId, Hash32};

    fn ed(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::Ed25519, [seed; 32])
    }

    #[test]
    fn consensus_edge_constants_are_pinned() {
        assert_eq!(
            pin_vector(),
            vec![
                ("quorum_formula_num", 2),
                ("quorum_formula_den", 3),
                ("max_committee_members", 64),
                ("seal_time_max_behind_secs", 30),
                ("seal_time_max_ahead_secs", 10),
                ("seal_time_cap_epochs", 3),
                ("mainnet_seal_time_floor_secs", 1),
                ("mainnet_seal_time_cap_secs", 180),
            ]
        );
    }

    #[test]
    fn quorum_threshold_pins_floor_two_thirds_plus_one() {
        assert_eq!(quorum_threshold(0), 1);
        assert_eq!(quorum_threshold(1), 1);
        assert_eq!(quorum_threshold(2), 2);
        assert_eq!(quorum_threshold(3), 3);
        assert_eq!(quorum_threshold(100), 67);
        assert_eq!(quorum_threshold(21), 15);
        assert_eq!(quorum_threshold(u64::MAX / 2), (u64::MAX / 2) * 2 / 3 + 1);

        let kps: Vec<_> = (0..3).map(ed).collect();
        let committee = QuorumCommittee::new(
            EpochId(1),
            kps.iter()
                .map(|k| QuorumMember {
                    address: k.address(),
                    public_key: k.public_key(),
                    weight: 100,
                    wan_rtt_ms: 1,
                })
                .collect(),
        );
        assert_eq!(committee.quorum_threshold(), quorum_threshold(300));
        assert_eq!(committee.quorum_threshold(), 201);
        // SR-20 removed: quorum threshold never drops below floor(2W/3)+1 after any silence.
        assert_eq!(committee.quorum_threshold_after_silence(0, 0), 201);
        assert_eq!(
            committee.quorum_threshold_after_silence(100_000, 1_000),
            201
        );
    }

    #[test]
    fn seating_from_ponc_weights_is_deterministic() {
        let seed = Hash32([0x5e; 32]);
        let weights = [1_000u64, 200, 200, 200, 200, 200];
        let kps: Vec<_> = (0..6).map(|i| ed(0x40 + i)).collect();
        let mut directory: Vec<_> = kps
            .iter()
            .map(|kp| (kp.address(), kp.public_key(), 10u16))
            .collect();
        directory.sort_by_key(|row| row.0);
        let payouts = kps
            .iter()
            .zip(weights)
            .map(|(kp, weight)| (kp.address(), Amount::from_bits(1), weight))
            .collect();
        let settlement = EpochSettlement {
            epoch: EpochId(7),
            vesting_epoch: reward_vesting_epoch(EpochId(7)),
            minted_emission: Amount::ZERO,
            worker_fee_pool: Amount::ZERO,
            endurance_drip: Amount::ZERO,
            endurance_deposited: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts,
        };
        let a = QuorumCommittee::elect_by_weighted_lottery_capped(
            EpochId(8),
            &settlement,
            &directory,
            &seed,
            4,
        );
        let b = QuorumCommittee::elect_by_weighted_lottery_capped(
            EpochId(8),
            &settlement,
            &directory,
            &seed,
            4,
        );
        assert_eq!(a.members(), b.members());
        assert_eq!(a.members().len(), 4);
        // Golden committee root pinned against silent election/weighting drift.
        let golden_root = crate::seal::committee_root(&a);
        assert_eq!(
            golden_root,
            Hash32([
                0xf6, 0xce, 0x07, 0xc2, 0xdc, 0x14, 0x11, 0x97, 0x49, 0x72, 0xac, 0x92, 0x1f, 0x81,
                0xff, 0xbe, 0x04, 0x9f, 0x52, 0xd8, 0x12, 0xaf, 0x81, 0x2a, 0xe7, 0x68, 0x40, 0x71,
                0x37, 0x93, 0x7c, 0xc4,
            ]),
        );
        // Same facts + different seed still a pure function (replayable).
        let other = Hash32([0xa5; 32]);
        assert_eq!(
            QuorumCommittee::elect_by_weighted_lottery_capped(
                EpochId(8),
                &settlement,
                &directory,
                &other,
                4,
            )
            .members(),
            QuorumCommittee::elect_by_weighted_lottery_capped(
                EpochId(8),
                &settlement,
                &directory,
                &other,
                4,
            )
            .members()
        );
    }

    #[test]
    fn clock_bounds_and_fee_seen_identity_are_pinned() {
        assert_eq!(seal_time_floor_secs(60_000), 1);
        assert_eq!(seal_time_cap_secs(60_000), 180);
        assert_eq!(seal_time_floor_secs(500), 0);
        assert_eq!(seal_time_cap_secs(500), 2);

        assert!(fee_seen_exceeds(1_001, 1_000));
        assert!(!fee_seen_exceeds(1_000, 1_000));
        assert_eq!(fee_seen_required_floor(1_000, 0, 0), 0);
        assert_eq!(fee_seen_required_floor(1_000, 1, 0), 1);
        assert_eq!(fee_seen_required_floor(1_000, 1, 500), 500);
        assert_eq!(fee_seen_required_floor(100, 1, 500), 100);
        assert_eq!(fee_seen_required_floor(0, 1, 500), 0);
    }

    #[test]
    fn nullifier_once_uniqueness_is_pinned() {
        // Real protocol-level nullifier deduplication & authoritative pool-value binding via
        // `HolderTally::count_with_snapshot` and `RuleSchedule::record_holder_signal`.
        let mut tally = HolderTally::default();
        let nf = [0x11; 32];
        let pool_value: u128 = 10_000_000_000_000;
        assert!(tally.count_with_snapshot(nf, 1_000, false, pool_value, pool_value));
        assert!(
            !tally.count_with_snapshot(nf, 1_000, false, pool_value, pool_value),
            "same nullifier must not count twice in HolderTally"
        );
        assert!(
            !tally.count_with_snapshot([0x22; 32], 1_000, false, pool_value - 1, pool_value),
            "mismatched pool snapshot value must be rejected"
        );

        let mut schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(0, EpochId(1), 10, 10, |_| {})
            .expect("signalled schedule");
        let v = schedule.entries().last().unwrap().rules.version;
        assert!(schedule.record_holder_signal(v, nf, 500, false, pool_value, pool_value));
        assert!(
            !schedule.record_holder_signal(v, nf, 500, false, pool_value, pool_value),
            "duplicate nullifier must be rejected by RuleSchedule::record_holder_signal"
        );
    }
}
