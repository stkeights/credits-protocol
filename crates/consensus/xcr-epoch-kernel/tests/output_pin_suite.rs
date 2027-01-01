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

//! Expanded freeze output-pin suite: money, seal, consent, forwarding, crypto domains/weight,
//! consensus edges. Catch-all coverage so silent drift of any frozen surface fails one place.

use xcr_consensus::{
    DEFAULT_ACTIVATION_GRACE_EPOCHS, DEFAULT_COMMITTEE_MEMBERS, DEFAULT_FAST_PATH_LANE_CAPACITY,
    DEFAULT_SEAL_LANE_CAPACITY, DEFAULT_SEED_VDF_ITERATIONS, DEFAULT_SHIELDED_LANE_CAPACITY,
    DEFAULT_SIGNALING_WINDOW_EPOCHS, HOLDER_REFUSAL_BPS, HOLDER_SNAPSHOT_EPOCHS,
    MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_GENESIS_UNIX, MAINNET_MAX_ZK_WORK_SHARE_BPS,
    MAX_COMMITTEE_MEMBERS, NetworkProfile, RuleSchedule, SUPERMAJORITY_COMPUTE_BPS,
    mainnet_recursive_zk_class_is_capped, seed_delay_digests_match_pins, upgrade_weight_pin_vector,
};
use xcr_crypto::{DOMAIN_INVENTORY_ACTIVE, HYBRID_SPEND_AUTH_POLICY, RESERVED_SUCCESSORS};
use xcr_epoch_kernel::consensus_edge_quorum_threshold;
use xcr_epoch_kernel::consensus_edges_pin_vector;
use xcr_epoch_kernel::money::epoch_emission;
use xcr_ponc::{
    EDGE_RELAY_ACTIVATED, FORWARDING_PAY_SIMS_GREEN, ForwardingPhi, PHI_HARD_CAP_BPS,
    TARGET_GENESIS_MS, ZK_FOLD_ROUNDS, canonical_cpu_share_weight, fold_digests_match_pins,
    forwarding_weight, pin_state, refuse_edge_relay,
};
use xcr_primitives::{
    Amount, BITS_PER_CREDIT, DigestWidth, EpochId, FeeSplit, Hash32, LaneFeeMarket, StateCommitment,
};

#[test]
fn freeze_output_pin_suite_covers_money_seal_consent_forwarding_crypto_weight_edges() {
    // --- Money ---
    let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let rules = main.rules_at(EpochId(0));
    assert!(rules.supply_line);
    assert!(rules.elastic_fee_rooms);
    assert_eq!(rules.seal_lane_capacity, 256);
    assert_eq!(rules.shielded_lane_capacity, 3_072);
    assert_eq!(rules.fast_path_lane_capacity, 8_672);
    assert_eq!(DEFAULT_SEAL_LANE_CAPACITY, 256);
    assert_eq!(DEFAULT_SHIELDED_LANE_CAPACITY, 3_072);
    assert_eq!(DEFAULT_FAST_PATH_LANE_CAPACITY, 8_672);
    assert_eq!(LaneFeeMarket::SEAL_LANE_CAPACITY, 256);
    assert_eq!(DEFAULT_COMMITTEE_MEMBERS, 21);
    assert_eq!(MAX_COMMITTEE_MEMBERS, 64);
    assert_eq!(rules.max_committee_members, 21);

    let dust = FeeSplit::compute(Amount::from_bits(1));
    assert_eq!(dust.worker_reward.bits(), 1);
    assert_eq!(dust.endurance_deposit.bits(), 0);
    assert_eq!(dust.burned.bits(), 0);
    assert_eq!(BITS_PER_CREDIT, 1_000_000_000_000);
    assert_eq!(epoch_emission(EpochId(0)).bits(), 100 * BITS_PER_CREDIT);
    assert_eq!(epoch_emission(EpochId(0)).bits(), 100_000_000_000_000);

    // --- Consent ---
    assert_eq!(HOLDER_REFUSAL_BPS, 1_000);
    assert_eq!(HOLDER_SNAPSHOT_EPOCHS, 43_200);

    // --- Forwarding ---
    const { assert!(FORWARDING_PAY_SIMS_GREEN) };
    const { assert!(EDGE_RELAY_ACTIVATED) };
    assert!(rules.edge_relay_rewards);
    assert_eq!(rules.state_commitment_width, DigestWidth::Bits256);
    assert!(rules.certified_bft_dag_ordering);
    assert!(rules.records_work_rate);
    assert!(rules.median_seal_clock);
    assert!(refuse_edge_relay().is_err());
    assert_eq!(PHI_HARD_CAP_BPS, 5_000);
    assert_eq!(forwarding_weight(10_000), 100);
    assert_eq!(
        pin_state(&ForwardingPhi::genesis()),
        (500, 100, 2_000, TARGET_GENESIS_MS)
    );

    // --- Crypto / weight ---
    assert_eq!(HYBRID_SPEND_AUTH_POLICY, "AND");
    assert!(mainnet_recursive_zk_class_is_capped());
    assert!(rules.recursive_zk_fold_enabled);
    assert_eq!(MAINNET_MAX_ZK_WORK_SHARE_BPS, 3_000);
    assert_eq!(rules.max_zk_work_share_bps, 3_000);
    assert_eq!(ZK_FOLD_ROUNDS, 8);
    assert!(fold_digests_match_pins());
    assert_eq!(DEFAULT_SEED_VDF_ITERATIONS, 4_096);
    assert!(seed_delay_digests_match_pins());
    assert!(rules.supply_line);
    assert!(
        !RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .rules_at(EpochId(0))
            .supply_line
    );
    assert_eq!(SUPERMAJORITY_COMPUTE_BPS, 8_500);
    assert_eq!(DEFAULT_SIGNALING_WINDOW_EPOCHS, 43_200);
    assert_eq!(DEFAULT_ACTIVATION_GRACE_EPOCHS, 43_200);
    assert_eq!(
        upgrade_weight_pin_vector()
            .into_iter()
            .find(|(k, _)| *k == "supermajority_compute_bps")
            .map(|(_, v)| v),
        Some(8_500)
    );
    assert_eq!(canonical_cpu_share_weight(&Hash32([0xff; 32]), 0), 50);
    assert_eq!(StateCommitment::TAG_V1_256, 1);
    assert_eq!(StateCommitment::TAG_V2_384, 2);
    assert_eq!(StateCommitment::TAG_V3_512, 3);
    assert!(!DOMAIN_INVENTORY_ACTIVE.is_empty());
    assert!(!RESERVED_SUCCESSORS.is_empty());

    // --- Consensus edges ---
    assert_eq!(consensus_edge_quorum_threshold(100), 67);
    assert_eq!(
        consensus_edges_pin_vector()
            .into_iter()
            .find(|(k, _)| *k == "seal_time_cap_epochs")
            .map(|(_, v)| v),
        Some(3)
    );

    // --- BTC genesis ---
    assert_eq!(MAINNET_GENESIS_UNIX, 1_798_761_600);
    if let Some(cp) = MAINNET_BTC_GENESIS_CHECKPOINT {
        assert!(cp.height > 0);
        assert_ne!(cp.header, [0u8; 80]);
    }
}
