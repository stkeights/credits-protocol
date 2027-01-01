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

//! The kernel builds each epoch's Share-DAG with the rules in force for that network, so a
//! safeguard in the rule table reaches every node's share admission and seal judging.

use xcr_consensus::{
    LAUNCH_EQUAL_SEAT_EPOCHS, MAINNET_GENESIS_CPU_ZERO_BITS, NetworkProfile, RuleSchedule,
};
use xcr_epoch_kernel::epoch::new_share_dag_with_history;
use xcr_ponc::DIFFICULTY_Q8_ONE_BIT;
use xcr_primitives::{EpochId, Hash32};

/// Proves CLAIM-SAFE-21: on Mainnet, proving work is capped at 30% of an epoch's settlement and
/// committee weight from the genesis epoch.
#[test]
fn mainnet_caps_proving_work_at_thirty_percent_from_genesis() {
    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    assert_eq!(mainnet.rules_at(EpochId(0)).max_zk_work_share_bps, 3_000);
    for epoch in [0, 1, 1_000_000] {
        let dag = new_share_dag_with_history(&mainnet, EpochId(epoch), Hash32::ZERO, &[]);
        assert_eq!(dag.max_zk_share_bps, 3_000, "epoch {epoch}");
    }
}

#[test]
fn mainnet_enforces_13_bit_cpu_floor_and_60_epoch_launch_equal_seats_from_genesis() {
    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let r0 = mainnet.rules_at(EpochId(0));
    assert_eq!(MAINNET_GENESIS_CPU_ZERO_BITS, 13);
    assert_eq!(LAUNCH_EQUAL_SEAT_EPOCHS, 60);
    assert_eq!(r0.min_cpu_zero_bits, 13);
    assert_eq!(r0.launch_equal_seat_epochs, 60);

    let dag = new_share_dag_with_history(&mainnet, EpochId(0), Hash32::ZERO, &[]);
    assert_eq!(dag.min_cpu_zero_bits, 13);
    assert_eq!(dag.min_difficulty_q8, 13 * DIFFICULTY_Q8_ONE_BIT);
}
