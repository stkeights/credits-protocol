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

//! Closed-pool freeze pins: circuit IDs, note/era domains. Deposits may stay closed; opening
//! later is flag-only and must reuse these bytes.

use crate::association_set_air::CLEAN_NF_DOMAIN;
use crate::holder_signal::SIGNAL_NF_DOMAIN;
use crate::pool::{
    AK_DOMAIN, CM_DOMAIN, LK_DOMAIN, MAX_NOTE_ERA, NF_DOMAIN, NKC_DOMAIN, OWNER_DOMAIN, TREE_DEPTH,
    global_position, nullifier_domain,
};
use alloc::vec;
use alloc::vec::Vec;

/// Spend AIR identity (`SpendAir::id`).
pub const POOL_SPEND_AIR_ID: &str = "xcr-pool-spend-v1";
/// Legacy sweep AIR identity.
pub const POOL_LEGACY_SWEEP_AIR_ID: &str = "xcr-pool-legacy-sweep-v1";
/// Clean-origin (PoI) AIR identity.
pub const CLEAN_ORIGIN_AIR_ID: &str = "xcr-stark-clean-origin-v3";
/// Holder-signal AIR identity.
pub const HOLDER_SIGNAL_AIR_ID: &str = "xcr-stark-holder-signal-v1";
/// PQ solvency / reserves AIR identity.
pub const PQ_SOLVENCY_AIR_ID: &str = "XCR.STARK.PQ_SOLVENCY_RESERVES.V2";

/// Note-format and tx domain strings used when deposits open.
pub const NOTE_FORMAT_DOMAINS: &[&str] = &[
    "XCR.POOL.NOTE.R.V1",
    "XCR.POOL.NOTE.KEM.V1",
    "XCR.POOL.NOTE.ENC.V1",
    "XCR.POOL.NOTE.MAC.V1",
    "XCR.POOL.NOTE.VIEWTAG.V1",
    // Active V2 ephemeral X25519 cheap-KEX scan domain for `EncryptedNote::view_tag`.
    "XCR.POOL.NOTE.CHEAPKEX.V1",
    "XCR.POOL.TX.ID.V2",
    "XCR.POOL.TX.BINDING.V2",
    "XCR.POOL.NULLIFIER.KEY.V1",
];

/// Compact pin vector for release / freeze probes.
pub fn pin_vector() -> Vec<(&'static str, u64)> {
    vec![
        ("ak_domain", AK_DOMAIN),
        ("nkc_domain", NKC_DOMAIN),
        ("owner_domain", OWNER_DOMAIN),
        ("cm_domain", CM_DOMAIN),
        ("lk_domain", LK_DOMAIN),
        ("nf_domain", NF_DOMAIN),
        ("tree_depth", TREE_DEPTH as u64),
        ("max_note_era", MAX_NOTE_ERA as u64),
        ("clean_nf_domain", CLEAN_NF_DOMAIN),
        ("signal_nf_domain", SIGNAL_NF_DOMAIN),
        ("era0_pos0", global_position(0, 0)),
        ("era1_pos0", global_position(1, 0)),
        (
            "nf_domain_era0",
            #[allow(clippy::expect_used)]
            // INVARIANT: era 0 position 0 is a compile-time valid nullifier domain.
            nullifier_domain(0).expect("era0").value(),
        ),
        (
            "nf_domain_era1",
            #[allow(clippy::expect_used)]
            // INVARIANT: era 1 position 0 is a compile-time valid nullifier domain.
            nullifier_domain(global_position(1, 0))
                .expect("era1")
                .value(),
        ),
    ]
}
