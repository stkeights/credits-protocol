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

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
//! Rolling Compute-Elected Quorum, **1-RTT Single-Owner Fast Path (~150–250 ms)**,
//! **3-Round Uncertified Pipelined BFT DAG (~450 ms)**, and the sealed **work-per-credit
//! rate** (`WorkPerCreditEma`).

extern crate alloc;

pub mod bft_median_clock;
pub mod btc_genesis;
pub mod compute_price;
pub mod epoch_state_machine;
pub mod fee_floor;
pub mod genesis_beacon;
pub mod governance;
pub mod holder_consent;
pub mod rules;
pub mod seal_bft;
pub mod seed_delay_freeze;
pub mod sequential_seed_delay;
pub mod sharding;
pub mod upgrade_weight_freeze;
pub mod vote_batch;
pub mod work_credit;

pub use vote_batch::{
    BatchVote, InclusionProof, MAX_VOTE_BATCH, MAX_VOTE_SIGNATURE_BYTES, QuorumCertificate,
    VerifiedVoteCache, VoteBatch, batch_vote_message,
};

pub use btc_genesis::{
    BITCOIN_HEADER_BYTES, BITCOIN_MAINNET_HEADER_RULES, BITCOIN_MAINNET_POW_LIMIT_BITS,
    BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS, BITCOIN_RETARGET_INTERVAL, BITCOIN_TARGET_TIMESPAN_SECS,
    BitcoinCheckpoint, BitcoinGenesisChainProof, BitcoinHeaderRules, BtcAnchorProof,
    BtcMerkleProof, GENESIS_CHECKPOINT_MIN_LEAD_SECS, GENESIS_CROSSING_CONFIRMATIONS,
    GenesisCrossing, MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_BTC_GENESIS_CROSSING,
    MAINNET_BTC_HEADER_MIN_ZERO_BITS, MAINNET_CHECKPOINT_MAX_LEAD_SECS,
    MAINNET_CHECKPOINT_MIN_LEAD_SECS, MAX_BTC_MERKLE_DEPTH, MAX_GENESIS_CHAIN_HEADERS,
    MIN_GENESIS_CHAIN_HEADERS, bitcoin_block_hash_from_hex, bitcoin_header_bits,
    bitcoin_header_time, bitcoin_next_work_required, bitcoin_sha256d, compact_from_bitcoin_target,
    expand_bitcoin_compact_target, min_genesis_seal_time_unix, verify_bitcoin_header_pow,
    verify_btc_merkle_inclusion, verify_btc_tx_inclusion, verify_mainnet_genesis_chain,
    verify_mainnet_genesis_chain_with_crossing,
};
#[cfg(any(test, feature = "release-suite"))]
pub use btc_genesis::{mine_bitcoin_header_for_test, mine_bitcoin_header_with_merkle_for_test};
pub use seal_bft::{
    HandoverCertificate, HandoverSignature, HandoverVote, MAX_PROPOSAL_ROUNDS_AHEAD,
    MAX_SEAL_SIGNATURE_BYTES, PolkaCertificate, SealAction, SealCertificate, SealEngine,
    SealEquivocation, SealPolkaVote, SealPrecommit, SealProposal, SealSafetyState, SealStep,
    SealTimeouts, SealVote, SealVoteKind, VOTE_TAG_V3, seal_handover_message,
    seal_proposal_message, seal_vote_message, seal_vote_signing_bytes,
};

pub use bft_median_clock::{
    ConsensusClock, MAX_CLOCK_STEP_PER_EPOCH_SECS, ValidatorTimeSample, weighted_median_unix,
};
pub use compute_price::hashes_per_credit;
pub use epoch_state_machine::EpochTransitionReport;
pub use fee_floor::{
    FEE_FLOOR_MIN_BITS, FeeVector4D, LOW_UTILISATION_PPT, MultidimensionalFeeMarket,
    TxResourceUsage, VerifyComputeClass, local_contention_multiplier, step_fee_floor,
};
pub use genesis_beacon::{
    GenesisStandbyStatus, MAINNET_GENESIS_CONVERGENCE_EPOCHS, MAINNET_GENESIS_ISO8601,
    MAINNET_GENESIS_UNIX, MAINNET_MIN_GENESIS_OPEN_SECS, NetworkProfile, PRACTICE_NETWORK_RUN,
    TESTNET_GENESIS_CONVERGENCE_EPOCHS, TESTNET_MIN_GENESIS_OPEN_SECS, VerifiableGenesisBeacon,
};
pub use governance::{
    DEFAULT_ACTIVATION_GRACE_EPOCHS, DEFAULT_SIGNALING_WINDOW_EPOCHS, DEFAULT_ZOMBIE_VERSION_LAG,
    FREE_TRANSFER_CAP_BPS_MAX, FREE_TRANSFER_CAP_BPS_MIN, ORACLE_DEVIATION_BPS_MAX,
    ORACLE_DEVIATION_BPS_MIN, ProposalState, RISK_STEWARD_COOLDOWN_EPOCHS,
    RISK_STEWARD_MAX_DELTA_BPS, STORAGE_DEPOSIT_PER_BYTE_MAX, STORAGE_DEPOSIT_PER_BYTE_MIN,
    SUPERMAJORITY_COMPUTE_BPS, TARGET_WEIGHT_PER_EPOCH_MAX, TARGET_WEIGHT_PER_EPOCH_MIN,
    TunableParams, UpgradeGovernanceEngine, UpgradeProposal, VDF_ITERATIONS_MAX,
    VDF_ITERATIONS_MIN, compute_bps_u128, effective_governance_weight,
};
pub use holder_consent::{
    AggregatedHolderTally, CensorshipEvidenceBundle, HOLDER_REFUSAL_BPS, HOLDER_SIGNAL_OP_DOMAIN,
    HOLDER_SNAPSHOT_EPOCHS, HolderChoiceWire, HolderTally, HolderTallyRow,
    MAX_HOLDER_SIGNAL_PROOF_BYTES, SealedHolderSignal, TRANSPARENT_HOLDER_SIGNAL_DOMAIN,
    TransparentHolderSignal, count_sealed_holder_signal, decode_holder_signal_op,
    encode_holder_signal_op, holder_signal_op_id, holder_snapshot_epoch, holders_refuse,
};
pub use rules::{
    Activation, BOOTSTRAP_SUNSET_EPOCHS, COMMITTEE_DECODE_BOUND, CancelWindowRules,
    DEFAULT_FAST_PATH_LANE_CAPACITY, DEFAULT_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS,
    DEFAULT_SEAL_LANE_CAPACITY, DEFAULT_SHIELDED_LANE_CAPACITY,
    DEVNET_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS, HEIR_CLAIM_WINDOW_EPOCHS, HandleExpiryRules,
    KeyRotationRules, LAUNCH_EQUAL_SEAT_EPOCHS, LegacyWindowRules, MAINNET_GENESIS_CPU_ZERO_BITS,
    MAX_BOOTSTRAP_SUNSET_EPOCHS, PRACTICE_RULES_V2_EPOCH, PausableModule, ProtocolRules, RuleEntry,
    RuleSchedule, SHIELDED_DEPOSITS_CLOSED, SIGNAL_VERSION_MAX, SIGNAL_VERSION_SHIFT,
    SignalTallyRow, SignalledDeploymentStatus, StateHygieneRules, decode_signal_version_relative,
    encode_signal_version_relative, is_core_module, signalled_protocol_version,
    signalled_protocol_version_at,
};
pub use seed_delay_freeze::{
    PIN_DELAYED_OUTPUT, PIN_PRE_DELAY, SEED_PRE_VDF_DOMAIN, SEED_VDF_STEP_DOMAIN,
    pin_vector as seed_delay_pin_vector, seed_delay_digests_match_pins, undelayed_contrast_digest,
};
pub use sequential_seed_delay::{
    DEFAULT_SEED_VDF_ITERATIONS, MAINNET_SEED_VDF_CHECKPOINTS, MAINNET_SEED_VDF_ITERATIONS,
    MAX_SEED_VDF_ITERATIONS, SEED_VDF_CHECKPOINT_STRIDE, VdfSeedProof, combine_vrf_reveals,
    committed_seed_after_delay, committed_seed_after_delay_for_network,
    committed_seed_after_mainnet_delay, prove_ungrindable_epoch_seed,
    seed_vdf_iterations_for_epoch, seed_vdf_iterations_for_network, verify_ungrindable_epoch_seed,
    verify_ungrindable_epoch_seed_exact,
};
pub use sharding::{
    AblaController, CrossShardReceipt, DEFAULT_SHARD_SPLIT_SUSTAINED_EPOCHS, DisputeFraudWitness,
    MAX_SHARD_COUNT, MIN_SAFE_VALIDATORS_PER_SHARD, SHARD_AUTO_MERGE_UTILIZATION_BPS,
    SHARD_AUTO_SPLIT_UTILIZATION_BPS, ScaledLaneCapacities, ShardBalanceVector, ShardConfig,
    ShardSettlementRoot, ShardSplitController, ShardedFastPathCluster, WaveExecutionSummary,
    assign_validators_to_shards, auto_merge_shard_count, auto_split_shard_count,
    auto_split_shard_count_with_min_validators, compute_shard_merkle_root, partition_safe,
    scaled_lane_capacities, scaled_lane_capacities_for_rules, utilization_below_merge_threshold,
    utilization_exceeds_split_threshold,
};
pub use upgrade_weight_freeze::{
    AUTHORS_TO_HALF, MAINNET_MAX_ZK_WORK_SHARE_BPS, MAX_AUTHOR_SHARE_BPS,
    mainnet_recursive_zk_class_is_capped, pin_vector as upgrade_weight_pin_vector,
};
pub use work_credit::{
    EquivocationPenalty, INACTIVITY_LEAK_START_EPOCHS, MAX_CORRELATION_JAIL_EPOCHS,
    MAX_WORK_PER_CREDIT_MICROS, MAX_WORK_PER_CREDIT_MICROS_U128, REPORTER_BOUNTY_BPS,
    WorkCreditRecord, WorkPerCreditEma, WorkPerCreditEma128, apply_inactivity_leak_weight,
    compute_correlation_jail_epochs,
};

use alloc::collections::{BTreeMap, BTreeSet};

use xcr_crypto::{
    HybridKeyBundle, Keypair, PublicKey, Signature, SignatureScheme, SpendSignatureError,
    chain_domain_hash, domain_hash, verify_account_spend,
};
use xcr_ponc::{EpochSettlement, EpochShareDag};
use xcr_primitives::{
    AccountError, AccountState, Address, Amount, ChainDomain, DynamicFeeController, EpochId,
    FeeSplit, Hash32, Transaction, TransactionKind,
};

mod bft_dag;
mod committee;
mod fast_path;
mod signing_digest;

pub use bft_dag::*;
pub use committee::*;
pub use fast_path::*;
pub use signing_digest::*;

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;
#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

#[cfg(test)]
mod robustness_tests;
#[cfg(test)]
mod tests;

const _: () = {
    assert!(MAINNET_GENESIS_UNIX == 1_798_761_600);
    assert!(core::mem::size_of::<FinalityTier>() == 1);
    assert!(core::mem::size_of::<NetworkProfile>() == 1);
    assert!(core::mem::size_of::<SealStep>() == 1);
    assert!(core::mem::size_of::<SealVoteKind>() == 1);
    assert!(MAX_SEAL_SIGNATURE_BYTES >= xcr_primitives::MAX_AGILE_SIG_BYTES);
    assert!(MAX_VOTE_SIGNATURE_BYTES >= xcr_primitives::MAX_AGILE_SIG_BYTES);
    assert!(DEFAULT_COMMITTEE_MEMBERS <= MAX_COMMITTEE_MEMBERS);
    assert!(MAX_COMMITTEE_MEMBERS <= COMMITTEE_DECODE_BOUND);
    assert!(SHARD_AUTO_MERGE_UTILIZATION_BPS < SHARD_AUTO_SPLIT_UTILIZATION_BPS);
    assert!(MAX_SHARD_COUNT == 65_536);
    assert!(BOOTSTRAP_SUNSET_EPOCHS <= MAX_BOOTSTRAP_SUNSET_EPOCHS);
};
