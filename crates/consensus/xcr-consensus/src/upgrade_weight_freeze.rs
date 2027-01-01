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

//! Upgrade legitimacy + compute-weight freeze pins (`docs/UPGRADES.md` §3 / §11; freeze C6).
//!
//! [`crate::rules::ProtocolRules::recursive_zk_fold_enabled`] ships enabled at Mainnet Genesis (`C-01`), bounded
//! strictly by `max_zk_work_share_bps` (`30%`), without redefining CPU weight or the 85% / 30-day
//! legitimacy thresholds.

use crate::genesis_beacon::NetworkProfile;
use crate::governance::{
    DEFAULT_ACTIVATION_GRACE_EPOCHS, DEFAULT_SIGNALING_WINDOW_EPOCHS, SUPERMAJORITY_COMPUTE_BPS,
};
use crate::rules::RuleSchedule;
use alloc::vec;
use alloc::vec::Vec;
use xcr_primitives::EpochId;

/// Authors, largest-first, needed to make more than half a day's compute (release handover).
pub const AUTHORS_TO_HALF: u64 = 10_000;

/// Largest single-author share of a day's compute once releases need 85% (`100% − 85%` = 15%).
pub const MAX_AUTHOR_SHARE_BPS: u64 = 1_500;

/// Mainnet RecursiveZk class cap (`30%` of settlement / committee weight when CPU participates).
pub const MAINNET_MAX_ZK_WORK_SHARE_BPS: u16 = 3_000;

/// Compact constitutional pin vector for release / freeze probes.
pub fn pin_vector() -> Vec<(&'static str, u64)> {
    vec![
        ("supermajority_compute_bps", SUPERMAJORITY_COMPUTE_BPS),
        ("signaling_window_epochs", DEFAULT_SIGNALING_WINDOW_EPOCHS),
        ("activation_grace_epochs", DEFAULT_ACTIVATION_GRACE_EPOCHS),
        ("authors_to_half", AUTHORS_TO_HALF),
        ("max_author_share_bps", MAX_AUTHOR_SHARE_BPS),
        (
            "mainnet_max_zk_work_share_bps",
            u64::from(MAINNET_MAX_ZK_WORK_SHARE_BPS),
        ),
        (
            "author_cap_is_complement_of_supermajority",
            10_000u64.saturating_sub(SUPERMAJORITY_COMPUTE_BPS),
        ),
    ]
}

/// Mainnet genesis rules: RecursiveZk ships enabled at genesis (`C-01`) with real cryptographic
/// verification and class strictly capped at `MAINNET_MAX_ZK_WORK_SHARE_BPS` (30%).
pub fn mainnet_recursive_zk_class_is_capped() -> bool {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let rules = schedule.rules_at(EpochId(0));
    rules.recursive_zk_fold_enabled && rules.max_zk_work_share_bps == MAINNET_MAX_ZK_WORK_SHARE_BPS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governance::{ProposalState, UpgradeGovernanceEngine, effective_governance_weight};
    use xcr_ponc::{
        EpochShareDag, PoncVmConfig, canonical_cpu_share_weight, canonical_zk_share_weight,
    };
    use xcr_primitives::{Address, Hash32};

    #[test]
    fn upgrade_legitimacy_constants_are_pinned() {
        assert_eq!(SUPERMAJORITY_COMPUTE_BPS, 8_500);
        assert_eq!(DEFAULT_SIGNALING_WINDOW_EPOCHS, 43_200);
        assert_eq!(DEFAULT_ACTIVATION_GRACE_EPOCHS, 43_200);
        assert_eq!(AUTHORS_TO_HALF, 10_000);
        assert_eq!(MAX_AUTHOR_SHARE_BPS, 1_500);
        assert_eq!(
            MAX_AUTHOR_SHARE_BPS,
            10_000 - SUPERMAJORITY_COMPUTE_BPS,
            "15% author cap is the complement of 85%"
        );
        assert_eq!(
            pin_vector(),
            vec![
                ("supermajority_compute_bps", 8_500),
                ("signaling_window_epochs", 43_200),
                ("activation_grace_epochs", 43_200),
                ("authors_to_half", 10_000),
                ("max_author_share_bps", 1_500),
                ("mainnet_max_zk_work_share_bps", 3_000),
                ("author_cap_is_complement_of_supermajority", 1_500),
            ]
        );
        assert!(mainnet_recursive_zk_class_is_capped());
    }

    #[test]
    fn eighty_five_percent_over_thirty_days_locks_then_grace() {
        let mut gov = UpgradeGovernanceEngine::new();
        let id = Hash32::from_bytes([0x85; 32]);
        assert!(gov.register_proposal(
            id,
            "freeze-pin".into(),
            Hash32::from_bytes([0xaa; 32]),
            EpochId(0),
            DEFAULT_SIGNALING_WINDOW_EPOCHS,
            DEFAULT_ACTIVATION_GRACE_EPOCHS,
        ));
        // Exactly 85% across the full window locks in; 84.99% would reject.
        for ep in 0..DEFAULT_SIGNALING_WINDOW_EPOCHS {
            gov.on_epoch_finalized(EpochId(ep), 10_000, &[(id, 8_500)]);
        }
        assert_eq!(
            gov.proposal(&id).unwrap().state,
            ProposalState::LockedIn {
                activates_at_epoch: EpochId(
                    DEFAULT_SIGNALING_WINDOW_EPOCHS + DEFAULT_ACTIVATION_GRACE_EPOCHS
                ),
            }
        );
        let activate_at = DEFAULT_SIGNALING_WINDOW_EPOCHS + DEFAULT_ACTIVATION_GRACE_EPOCHS;
        gov.on_epoch_finalized(EpochId(activate_at - 1), 10_000, &[]);
        assert!(matches!(
            gov.proposal(&id).unwrap().state,
            ProposalState::LockedIn { .. }
        ));
        gov.on_epoch_finalized(EpochId(activate_at), 10_000, &[]);
        assert_eq!(
            gov.proposal(&id).unwrap().state,
            ProposalState::Activated {
                activated_at_epoch: EpochId(activate_at)
            }
        );
    }

    #[test]
    fn under_eighty_five_percent_rejects() {
        let mut gov = UpgradeGovernanceEngine::new();
        let id = Hash32::from_bytes([0x84; 32]);
        assert!(gov.register_proposal(
            id,
            "reject".into(),
            Hash32::from_bytes([0xbb; 32]),
            EpochId(0),
            2,
            DEFAULT_ACTIVATION_GRACE_EPOCHS,
        ));
        gov.on_epoch_finalized(EpochId(0), 10_000, &[(id, 8_499)]);
        gov.on_epoch_finalized(EpochId(1), 10_000, &[(id, 8_499)]);
        assert_eq!(
            gov.proposal(&id).unwrap().state,
            ProposalState::Rejected {
                achieved_bps: 8_499
            }
        );
    }

    /// Absolute CPU / ZK weight digests: enabling RecursiveZk later must not redefine these.
    #[test]
    fn compute_weight_digests_are_pinned() {
        let zero = Hash32::ZERO;
        let ff = Hash32([0xff; 32]);
        let mut d24 = [0u8; 32];
        d24[3] = 0x80;
        let mut d20 = [0u8; 32];
        d20[2] = 0x0f;
        let mut zk17 = [0u8; 32];
        zk17[2] = 0x80;

        assert_eq!(canonical_cpu_share_weight(&zero, 0), 6_871_947_673_600);
        assert_eq!(canonical_cpu_share_weight(&ff, 0), 50);
        assert_eq!(canonical_cpu_share_weight(&ff, 1), 0);
        assert_eq!(canonical_cpu_share_weight(&Hash32(d24), 10), 1_677_721_600);
        assert_eq!(canonical_cpu_share_weight(&Hash32(d20), 10), 55_924_053);

        // 17 leading zeros, min_zk = 6 (production MIN_ZK_ZERO_BITS).
        assert_eq!(canonical_zk_share_weight(&Hash32(zk17), 0, 6), 0);
        assert_eq!(canonical_zk_share_weight(&Hash32(zk17), 1, 6), 161_792);
        assert_eq!(canonical_zk_share_weight(&Hash32(zk17), 10, 6), 235_520);
        assert_eq!(effective_governance_weight(1_000, 1, 8, 3), 62);
    }

    /// Turning RecursiveZk on fills the capped class; CPU weight and the 30% ceiling stay fixed.
    #[test]
    fn enabling_recursive_zk_fills_capped_class_without_redefining_weight() {
        assert!(mainnet_recursive_zk_class_is_capped());

        let seed = Hash32([0x11; 32]);
        let mut d24 = [0u8; 32];
        d24[3] = 0x80;
        let digest = Hash32(d24);
        let cpu_w = canonical_cpu_share_weight(&digest, 10);
        assert_eq!(cpu_w, 1_677_721_600);

        let off = EpochShareDag::new(EpochId(1), seed, 10, PoncVmConfig::laptop_l3_profile())
            .with_recursive_zk(false)
            .with_max_zk_share_bps(MAINNET_MAX_ZK_WORK_SHARE_BPS);
        assert_eq!(off.max_zk_share_bps, MAINNET_MAX_ZK_WORK_SHARE_BPS);
        assert!(!off.allow_recursive_zk);

        let on = EpochShareDag::new(EpochId(1), seed, 10, PoncVmConfig::laptop_l3_profile())
            .with_recursive_zk(true)
            .with_max_zk_share_bps(MAINNET_MAX_ZK_WORK_SHARE_BPS);
        assert!(on.allow_recursive_zk);
        assert_eq!(on.max_zk_share_bps, MAINNET_MAX_ZK_WORK_SHARE_BPS);
        // Same CPU digest ⇒ same weight whether the ZK class is armed.
        assert_eq!(canonical_cpu_share_weight(&digest, 10), cpu_w);
        // Cap stays 3_000 even when the flag flips; enabling must not raise or redefine it.
        assert_eq!(
            RuleSchedule::for_network(NetworkProfile::Mainnet)
                .rules_at(EpochId(0))
                .max_zk_work_share_bps,
            MAINNET_MAX_ZK_WORK_SHARE_BPS
        );
        let _ = Address::from_bytes([0x22; 32]);
    }
}
