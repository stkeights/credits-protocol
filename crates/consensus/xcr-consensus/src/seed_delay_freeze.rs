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

//! Seed-delay / VDF digest freeze when `supply_line` (SHOULD S-C6 / protocol S8).
//!
//! Mainnet (and other `supply_line` schedules) run [`DEFAULT_SEED_VDF_ITERATIONS`] sequential
//! steps before `next_epoch_seed`. LocalDevnet genesis leaves `supply_line = false` so the
//! undelayed path stays available for tests — both digests are pinned so delay cannot become
//! optional on a supply-line network without breaking pins.

use crate::genesis_beacon::NetworkProfile;
use crate::rules::RuleSchedule;
use crate::sequential_seed_delay::{
    DEFAULT_SEED_VDF_ITERATIONS, SEED_VDF_CHECKPOINT_STRIDE, prove_ungrindable_epoch_seed,
    verify_ungrindable_epoch_seed,
};
use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::domain_hash;
use xcr_primitives::{EpochId, Hash32};

/// Pre-delay domain (`prove_ungrindable_epoch_seed`).
pub const SEED_PRE_VDF_DOMAIN: &str = "XCR.SEED.PRE_VDF.V1";

/// Per-step domain.
pub const SEED_VDF_STEP_DOMAIN: &str = "XCR.SEED.VDF_STEP.V1";

pub const PIN_PREV: [u8; 32] = [0x44; 32];
pub const PIN_QC: [u8; 32] = [0x55; 32];
pub const PIN_SHARES: [u8; 32] = [0x66; 32];
pub const PIN_NEXT_EPOCH: EpochId = EpochId(2);

/// Golden pre-delay seed for the pin inputs.
pub const PIN_PRE_DELAY: [u8; 32] = [
    58, 246, 2, 215, 250, 34, 37, 218, 192, 204, 47, 44, 56, 19, 126, 0, 249, 93, 158, 24, 232,
    143, 200, 75, 6, 157, 192, 77, 140, 235, 182, 200,
];

/// Golden delayed output after [`DEFAULT_SEED_VDF_ITERATIONS`].
pub const PIN_DELAYED_OUTPUT: [u8; 32] = [
    171, 74, 67, 112, 122, 102, 158, 75, 220, 221, 69, 24, 171, 35, 94, 88, 183, 178, 213, 58, 157,
    13, 141, 147, 218, 37, 10, 173, 191, 31, 78, 111,
];

/// Compact numeric pins.
pub fn pin_vector() -> Vec<(&'static str, u64)> {
    vec![
        (
            "default_seed_vdf_iterations",
            u64::from(DEFAULT_SEED_VDF_ITERATIONS),
        ),
        (
            "seed_vdf_checkpoint_stride",
            u64::from(SEED_VDF_CHECKPOINT_STRIDE),
        ),
        ("pin_next_epoch", PIN_NEXT_EPOCH.0),
        (
            "mainnet_supply_line",
            u64::from(
                RuleSchedule::for_network(NetworkProfile::Mainnet)
                    .rules_at(EpochId(0))
                    .supply_line,
            ),
        ),
        (
            "local_devnet_supply_line",
            u64::from(
                RuleSchedule::for_network(NetworkProfile::LocalDevnet)
                    .rules_at(EpochId(0))
                    .supply_line,
            ),
        ),
    ]
}

/// Pre-delay + delayed output for the freeze inputs.
pub fn pin_digests() -> (Hash32, Hash32) {
    let prev = Hash32::from_bytes(PIN_PREV);
    let qc = Hash32::from_bytes(PIN_QC);
    let shares = Hash32::from_bytes(PIN_SHARES);
    let proof = prove_ungrindable_epoch_seed(
        &prev,
        PIN_NEXT_EPOCH,
        &qc,
        &shares,
        DEFAULT_SEED_VDF_ITERATIONS,
    );
    debug_assert!(verify_ungrindable_epoch_seed(&prev, &qc, &shares, &proof));
    (proof.pre_delay_seed, proof.output_seed)
}

/// Undelayed next-seed material: hash of the same public inputs without VDF steps
/// (LocalDevnet-style path contrast).
pub fn undelayed_contrast_digest() -> Hash32 {
    domain_hash(
        SEED_PRE_VDF_DOMAIN,
        &[
            &PIN_PREV,
            &PIN_NEXT_EPOCH.0.to_le_bytes(),
            &PIN_QC,
            &PIN_SHARES,
        ],
    )
}

/// Live digests match the frozen golden bytes.
pub fn seed_delay_digests_match_pins() -> bool {
    let (pre, delayed) = pin_digests();
    let undelayed = undelayed_contrast_digest();
    pre.as_bytes() == &PIN_PRE_DELAY
        && delayed.as_bytes() == &PIN_DELAYED_OUTPUT
        && undelayed.as_bytes() == &PIN_PRE_DELAY
        && delayed != pre
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{DOMAIN_INVENTORY_ACTIVE, RESERVED_SUCCESSORS};

    #[test]
    fn seed_delay_digests_and_supply_line_paths_are_pinned() {
        let (pre, delayed) = pin_digests();
        let undelayed = undelayed_contrast_digest();
        assert_eq!(pre, undelayed);
        assert_ne!(pre, delayed);
        assert_eq!(pre.as_bytes(), &PIN_PRE_DELAY);
        assert_eq!(delayed.as_bytes(), &PIN_DELAYED_OUTPUT);
        assert!(seed_delay_digests_match_pins());
        assert_eq!(
            pin_vector()
                .into_iter()
                .find(|(k, _)| *k == "default_seed_vdf_iterations")
                .map(|(_, v)| v),
            Some(4_096)
        );
        assert_eq!(
            pin_vector()
                .into_iter()
                .find(|(k, _)| *k == "mainnet_supply_line")
                .map(|(_, v)| v),
            Some(1)
        );
        assert_eq!(
            pin_vector()
                .into_iter()
                .find(|(k, _)| *k == "local_devnet_supply_line")
                .map(|(_, v)| v),
            Some(0)
        );
        assert!(DOMAIN_INVENTORY_ACTIVE.contains(&SEED_PRE_VDF_DOMAIN));
        assert!(DOMAIN_INVENTORY_ACTIVE.contains(&SEED_VDF_STEP_DOMAIN));
        let _ = RESERVED_SUCCESSORS;
    }
}
