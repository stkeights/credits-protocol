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

//! The network operator (`xcr-epoch-kernel`): the rate regulator for the life of the network.
//!
//! From a seal it sets the next epoch's difficulty, judges that seal, and computes what it pays,
//! including the emission schedule, the halvings and the issuance cap. It checks a chain of seals
//! for a node catching up, and it checks that a new binary still follows the same money rules.
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10): every node must get the same
//! answer, or the committee cannot agree. A change to what it returns is a network upgrade. It is
//! sealed like `xcr-contracts`: it reads no file, socket, clock or random generator. The node
//! engine (`xcr-node`) passes in the clock and what the node has seen, and applies the answer.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bft_dag_order;
pub mod consensus_driver;
pub mod consensus_edges_freeze;
pub mod constitution;
pub mod epoch;
pub mod genesis_unlock;
pub mod light_client_verifier;
pub mod money;
pub mod node_consensus_rules;
pub mod relay_bundle;
pub mod seal;
pub mod seal_apply_order;
pub mod seal_apply_plan;
pub mod seal_chain;
pub mod seal_shares;
pub mod snapshot_commitment;
pub mod vote_safety;

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;
#[cfg(any(test, feature = "release-suite"))]
mod seal_chain_tests;

pub use bft_dag_order::{
    BFT_DAG_ORDER_DOMAIN, DagOrderRefCheck, MAX_DAG_ROUNDS_PER_EPOCH, MAX_DAG_WAVES_PER_EPOCH,
    check_seal_dag_order_ref, check_seal_dag_order_ref_with_voted_waves, compute_dag_order_ref,
    flatten_certified_ops, is_valid_dag_order_ref_bounds, judge_seal_dag_order_pure,
    verify_certified_op_order, verify_certified_wave,
};
pub use consensus_driver::{
    ConsensusLaneCounts, EpochSealCommitPlan, ProposedSealJudgeInput, ProtocolAuditReport,
    SealApplyOutput, SealApplyStepError, SealJudgeOutcome, VerifiedSealApplyInput,
    apply_verified_seal_step, apply_verified_seal_step_with_lanes, judge_proposed_seal_step,
    verify_protocol_constitution_and_pins,
};
pub use consensus_edges_freeze::{
    fee_seen_exceeds, fee_seen_required_floor, pin_vector as consensus_edges_pin_vector,
    quorum_threshold as consensus_edge_quorum_threshold,
};
pub use constitution::{
    POOL_TURNSTILE_PROBE_BALANCE_BITS, POOL_TURNSTILE_PROBE_TX_ID, pool_turnstile_guard_lines,
    pool_turnstile_guard_refuses, verify_pool_turnstile_guards,
};
pub use epoch::{
    MAX_DOWNWARD_EPOCH_STEP_Q8, MAX_UPWARD_EPOCH_STEP_Q8, derive_epoch_difficulty_bounded_q8,
    effective_prev_difficulty_q8, new_share_dag_with_bounded_history,
    prolonged_silence_elapsed_intervals,
};
pub use light_client_verifier::{
    LIGHT_GENESIS_SEAL_V1_DOMAIN, LIGHT_GENESIS_SEAL_V2_DOMAIN, LightClientError,
    LightClientVerifier, genesis_seal_v1, genesis_seal_v2,
};
pub use node_consensus_rules::{
    AuthorWorkRecord, COMMITTEE_HISTORY_EPOCHS, DagOrderVoteIngestOutcome, DagOrderVotePool,
    EDGE_RELAY_GOSSIP_QUOTA_BPS, KnownWorkTracker, MAX_DAG_ORDER_VOTE_BUCKETS_PER_WAVE,
    MAX_KNOWN_WORK_AUTHORS, MAX_VALIDATOR_BUNDLES_CACHE, assemble_batch_vote_certificate,
    author_passes_top_k_gossip_floor, committee_for_epoch, committee_for_epoch_iter,
    edge_relay_gossip_cap, edge_relay_passes_top_k_gossip_floor, genesis_seal_rank,
    genesis_seal_rank_from_meta, in_genesis_convergence_window, is_genesis_seal_turn,
    judge_genesis_seal_pure, judge_genesis_seal_pure_with_window, plan_vote_batches,
    select_next_dag_round_parents, sign_vote_batches_with, zk_share_tx_claim_plausible,
};
pub use relay_bundle::{
    MAX_LOCAL_RELAY_BUNDLE_RECEIPTS, MAX_LOCAL_RELAY_BUNDLE_WIRE_BYTES, RelayBundleVerifyError,
    SEAL_RELAY_BUNDLE_DOMAIN, SEAL_VOTE_RELAY_DOMAIN, build_relay_seal_context,
    build_relay_seal_context_with_packets, build_seal_relay_ref, collect_receipts_for_commitments,
    compute_seal_relay_bundle_digest, judge_seal_relay_commitments,
    judge_seal_relay_commitments_with_observed_latency, median_confirm_ms,
    min_distinct_relay_peers, relay_packet_digest, seal_vote_relay_digest,
    seal_vote_relay_digest_parts, select_publishable_bundle, verify_relay_receipt_bundle,
    verify_relay_receipt_bundle_with_keys,
};
#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;
pub use seal::{
    GENESIS_TURN_STAGGER_MAX_SLOTS, GENESIS_TURN_STAGGER_SECS, KNOWN_WORK_GRACE_MAX_SECS,
    MAX_BLACKOUT_RECOVERY_SKEW_SECS, SealHeaderContext, canonical_epoch_tx_batch_root,
    genesis_turn_delay_secs, judge_seal_with_ops_and_unsettled_fees, known_work_grace_ms,
    next_trailing_fee_ems_bits_no_stall, propose_seal_time_with_blackout_recovery,
    propose_seal_time_with_median_and_blackout_recovery, record_seal_signals,
    record_seal_signals_verified, seal_fee_floor_for_ops, seal_header_v2_with_relay_context,
    seal_outcome_with_relay_context_and_exclusions, try_seal_body_digest, try_seal_body_digest_v2,
    try_seal_body_digest_v3, try_seal_header_id, verify_seal_shares_with_eligible_relays,
    verify_seal_shares_with_zk_proofs, verify_seal_shares_with_zk_proofs_bound,
    verify_seal_shares_with_zk_proofs_bound_and_eligible_relays,
    verify_seal_shares_with_zk_proofs_pinned,
    verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays,
    verify_seal_shares_with_zk_verifier_and_eligible_relays,
};
pub use seal_apply_order::{
    DUE_CONTRACT_SWEEP_ORDER, DueContractSweepStep, POST_SEAL_HYGIENE_ORDER, PostSealHygieneStep,
    SEAL_APPLY_ORDER, SealApplyContext, SealApplyStep, run_due_contract_sweep_order,
    run_post_seal_hygiene_order, run_seal_apply_order,
};
pub use seal_apply_plan::{
    CLOSED_CONTRACT_PRUNE_GRACE_SECS, DAILY_ARCHIVAL_BATCH, DAILY_ARCHIVAL_BATCH_SIZE,
    DAILY_ARCHIVAL_INTERVAL, DAILY_ARCHIVAL_INTERVAL_EPOCHS, DailyArchivalPlan,
    POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH, POST_SEAL_LEGACY_COMPACTION_BATCH,
    PostSealLegacyHygieneSummary, SealApplyPlanError, advance_consensus_clock,
    apply_post_seal_legacy_and_escrow_hygiene, build_daily_archival_plan,
    build_epoch_archival_plan, build_seal_wal_records, build_seal_wal_records_with_lane_counts,
    holder_tally_record, install_persisted_holder_tally, install_persisted_signal_tally,
    issued_before_seal, next_lane_fee_market_for_seal, proven_miners_for_candidates,
    proven_miners_for_seal, reconstruct_consensus_clock, reserved_accounts_from_reserves,
    reward_upserts, seal_compute_by_author, settled_legacy_compaction_candidates,
    signal_tally_record, supply_before_seal, supply_before_seal_with_dust_dripped,
    try_advance_consensus_clock_strict,
};
pub use seal_chain::{
    EpochWorkWitness, GENESIS_CONVERGENCE_EPOCHS, MAX_RECURSIVE_CHECKPOINT_CUMULATIVE_WORK_U128,
    RECURSIVE_CHECKPOINT_PROOF_SUITE_ID, RecursiveCheckpointAnchor, VerifiedRecursiveCheckpoint,
    check_seal_chain_with_clock, check_seal_chain_with_genesis_unlock_time,
    check_seal_chain_with_witnesses_at, check_seal_link_after_prolonged_silence_with_context,
    check_seal_link_with_clock, check_seal_link_with_genesis_unlock_time,
    check_seal_link_with_witness_at, max_cumulative_physical_work_at_epoch_u128,
    max_epoch_physical_work_u128, rival_chain_beats_local_in_convergence,
    validate_genesis_open_window, validate_genesis_open_window_at, verify_committee_weight_cap,
};
pub use seal_shares::{
    MAX_ZK_SEAL_BYTES, MAX_ZK_SEAL_QUOTA_BPS, MAX_ZK_SEAL_SHARES, MIN_CPU_SEAL_RESERVE_BPS,
    MIN_RESERVED_CPU_SEAL_SHARES, select_seal_shares_with_verified_relays,
};
pub use snapshot_commitment::{
    MAX_SNAPSHOT_PAGE_PROOF_DEPTH, MAX_STATE_DIFF_PROOF_DEPTH, MultiWidthSnapshotDigest,
    SNAPSHOT_ITEMS_V1_DOMAIN, SNAPSHOT_ITEMS_V2_DOMAIN, SNAPSHOT_ROOT_V1_DOMAIN,
    SNAPSHOT_ROOT_V2_DOMAIN, SNAPSHOT_WITH_DIFF_V1_DOMAIN, STATE_DIFF_EMPTY_DOMAIN,
    STATE_DIFF_LEAF_DOMAIN, STATE_DIFF_NODE_DOMAIN, SnapshotDigest, SnapshotItemsDigest,
    SnapshotPageManifest, SnapshotPageProof, StateDiffInclusionProof, attested_snapshot_commitment,
    attested_snapshot_root, bundle_address, commitment_root_prefix, compute_snapshot_page_hash,
    compute_state_diff_root, digest_seal_snapshot, digest_seal_snapshot_for_width,
    digest_seal_snapshot_for_width_with_cold_accounts, digest_seal_snapshot_with_diff_root,
    digest_sync_items, item_link, link_item, prove_state_diff_inclusion, snapshot_contract_anchor,
    try_attested_snapshot_commitment, try_compute_snapshot_page_hash,
    try_digest_seal_snapshot_for_width_with_accounts, validate_synced_account_keys,
    validate_synced_accounts_with_records, verify_snapshot_page_proof, verify_state_diff_inclusion,
};
pub use vote_safety::{
    DagVoteRequest, DagVoteSafetyGuard, DurableVoteJournal, PersistedDagVertex, PersistedDagVote,
    PersistedSealProposal, PersistedSealVote, SealProposalRequest, SealVoteRequest,
    SealVoteSafetyGuard, VoteSafetyError,
};

const _: () = {
    assert!(
        seal_shares::EDGE_RELAY_SEAL_QUOTA_BPS + seal_shares::MIN_CPU_SEAL_RESERVE_BPS <= 10_000
    );
    assert!(seal_shares::MAX_ZK_SEAL_QUOTA_BPS + seal_shares::MIN_CPU_SEAL_RESERVE_BPS == 10_000);
    assert!(seal_shares::MAX_ZK_SEAL_SHARES < xcr_wire_protocol::p2p::MAX_EPOCH_SEAL_SHARES);
    assert!(
        seal_shares::MIN_RESERVED_CPU_SEAL_SHARES + seal_shares::MAX_ZK_SEAL_SHARES
            == xcr_wire_protocol::p2p::MAX_EPOCH_SEAL_SHARES
    );
    assert!(MAX_STATE_DIFF_PROOF_DEPTH == xcr_state::MAX_STATE_DIFF_PROOF_DEPTH);
};
