// Frozen. A change here breaks the network.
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

//! **Application STARK circuits** built on [`xcr_stark`]:
//! - Shielded notes, viewing keys, multi-era note trees and transactions ([`pool`], [`pool_air`], [`pool_tx`]).
//! - Privacy Pool association-set Proofs of Innocence ([`association_set_air`], [`association_set_proof`]).
//! - Private unspent-note holder consent signals ([`holder_signal`]).
//! - Quantum-safe Merkle-sum Proof of Reserves ([`pq_reserves`]).

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod association_set_air;
pub mod association_set_proof;
pub mod closed_pool_freeze;
pub mod holder_signal;
pub mod pool;
pub mod pool_air;
pub mod pool_tx;
pub mod pq_reserves;
pub mod pq_reserves_freeze;
pub mod zk_fold_air;

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;
pub use pq_reserves_freeze::{
    PIN_LIABILITY_COMMITMENT, PQ_SOLVENCY_AIR_ID_NEXT, pin_liability_commitment,
    pin_vector as pq_reserves_pin_vector, pq_reserves_digests_match_pins,
};
#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

pub use association_set_air::{
    CleanOriginProof, CleanOriginStatement, CleanOriginWitness, compute_exclusion_nullifier,
    prove_clean_origin, prove_clean_origin_pq128, try_clean_leaf_in_era, verify_clean_origin,
    verify_clean_origin_pq128,
};
pub use association_set_proof::{
    CLEAN_SET_DELTA_MAGIC, CleanSetDelta, CleanSetDeltaError, EraPoolIndex, EraPoolLookup,
    INNOCENT_PAYMENT_MAGIC, InnocentPayment, MAX_CLEAN_SET_DELTA_BYTES,
    MAX_CLEAN_SET_DELTA_CARRIED, MAX_CLEAN_SET_DELTA_LEAVES, MAX_INNOCENT_PAYMENT_BYTES,
    prove_pool_innocence_pq128, verify_pool_innocence_pq128,
};
pub use holder_signal::{prove_holder_signal_pq128, verify_holder_signal_pq128};
pub use pool::{
    ASSET_CM_DOMAIN, ASSET_ID_DOMAIN, BACKUP_NOTE_ERA_DEPTH, BackupNoteTree384,
    COMPACT_NOTE_HEADER_BYTES, CompactNoteHeader, DEFAULT_ERA_COMPACTION_GRACE_EPOCHS,
    EMERGENCY_EXIT_BINDING_DOMAIN, EMERGENCY_EXIT_M31_AIR_ID, EmergencyExitM31Air,
    EmergencyExitOpening, EmergencyExitProof, EmergencyExitStatement, EmergencyExitWitness,
    EraCompactionPolicy, M31Digest, MAX_ASSET_MEMO_BYTES, RETIRED_ERA_ARCHIVE_DOMAIN,
    RETIRED_ERA_ARCHIVE_ROOT_BYTES, RPO_SUNSET_ASK_AUTH_AIR_ID, RetiredEraArchiveRoot,
    SunsetTrigger, TurnstileSunsetCondition, asset_digest, backup_empty_root,
    backup_note_commitment, backup_root_from_path_u64, compact_view_tag, create_note_v3_with_asset,
    create_note_with_asset, derive_emergency_m31_keys, derive_rpo_sunset_nk_m31,
    emergency_exit_binding, m31_exit_nullifier, m31_owner_commitment, note_commitment_with_asset,
    nullifier_global, prove_emergency_exit, prove_emergency_exit_with_params,
    prove_rpo_sunset_ask_auth, prove_rpo_sunset_ask_auth_default, split_global_position,
    verify_emergency_exit, verify_emergency_exit_with_params, verify_rpo_sunset_ask_auth,
};
pub use pool_air::{
    ERA_MIGRATION_REVIVAL_AIR_ID, ERA_MIGRATION_REVIVAL_BINDING_DOMAIN,
    ERA_MIGRATION_REVIVAL_STATEMENT_BYTES, EraMigrationAuth, EraMigrationLegacyRevivalWitness,
    EraMigrationRevivalAir, EraMigrationRevivalProof, EraMigrationRevivalStatement,
    EraMigrationRevivalWitness, GlobalSpendInput, MAX_REVIVAL_GAP_DEPTH, NullifierGapWitness,
    REVIVAL_GAP_LEAF_DOMAIN, REVIVAL_NF_DOMAIN, RetiredEraNullifierSet, compute_revival_nullifier,
    era_migration_revival_binding, prove_era_migration_revival,
    prove_era_migration_revival_legacy_sweep, prove_era_migration_revival_legacy_sweep_pq128,
    prove_era_migration_revival_legacy_sweep_with_suite, prove_era_migration_revival_pq128,
    prove_era_migration_revival_with_suite, prove_spend_global, prove_spend_pq128_global,
    revival_gap_leaf, revival_nullifier_key, spend_trace_global, verify_era_migration_revival,
    verify_era_migration_revival_legacy_sweep, verify_era_migration_revival_legacy_sweep_pq128,
    verify_era_migration_revival_pq128,
};
pub use pool_tx::{
    MAX_INPUTS, MAX_OUTPUTS, PoolTxEncodeError, build_pool_tx_global, build_pool_tx_pq128_asset,
    build_pool_tx_pq128_asset_in_era, build_pool_tx_pq128_global, try_encode_note, try_note_bytes,
};
pub use pq_reserves::{
    MAX_SOLVENCY_VALUE, PQ_CUSTOMER_SUM_SIBLING_V3_BYTES, PQ_RES_LEAF_DOMAIN_V3,
    PQ_RES_NODE_DOMAIN_V3, PQ_RES_SUM_DOMAIN_V3, PQ_SOLVENCY_DOMAIN_V3,
    PQ_SOLVENCY_STATEMENT_BYTES, PqCustomerReserveEntry, PqCustomerReserveEntryV3,
    PqCustomerSumSibling, PqCustomerSumSiblingV3, PqCustomerTree, PqCustomerTreeV3,
    PqSolvencyAirV3, PqSolvencyProof, PqSolvencyProofV3, PqSolvencyStatement,
    PqSolvencyStatementV3, build_pq_customer_tree, build_pq_customer_tree_v3,
    customer_leaf_commitment, customer_leaf_commitment_v3, merge_customer_nodes,
    merge_customer_nodes_v3, merge_customer_sum_nodes, merge_customer_sum_nodes_v3,
    prove_pq_solvency, prove_pq_solvency_pq128, prove_pq_solvency_with_os_rng, prove_solvency_v3,
    prove_solvency_v3_pq128, prove_solvency_v3_pq128_with_params, prove_solvency_v3_with_params,
    rpo_merge_sum, rpo_merge_sum_v3, solvency_liability_commitment,
    solvency_liability_commitment_v3, verify_customer_inclusion_v3, verify_pq_solvency,
    verify_pq_solvency_pq128, verify_solvency_v3, verify_solvency_v3_pq128,
    verify_solvency_v3_with_params,
};
pub use zk_fold_air::{
    DOMAIN_ZK_FOLD_CTX, DOMAIN_ZK_FOLD_HASH32, DOMAIN_ZK_FOLD_STATE_INIT,
    DOMAIN_ZK_FOLD_STATE_STEP, DOMAIN_ZK_FOLD_TX_INIT, DOMAIN_ZK_FOLD_TX_STEP,
    MAX_ZK_FOLD_STARK_PROOF_BYTES, MAX_ZK_FOLD_STARK_STEPS, ZERO_TX_RPO_DIGEST,
    ZK_FOLD_BATCH_AIR_ID, ZK_FOLD_BATCH_STATEMENT_BYTES, ZK_FOLD_WORKER_DOMAIN, ZkFoldBatchAir,
    ZkFoldBatchStatement, prove_zk_fold_batch_bound, prove_zk_fold_batch_for_worker,
    prove_zk_fold_batch_stark, rpo_digest_from_hash32, rpo_zk_fold_final_state,
    rpo_zk_tx_batch_root, verify_zk_fold_batch_bound, verify_zk_fold_batch_for_worker,
    verify_zk_fold_batch_stark,
};
