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

//! The Credits ledger state and the records that change it (`xcr-state`).
//!
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10). Every node holds a
//! [`LedgerState`] and changes it only by applying [`WalRecord`]s, so two nodes that apply the
//! same records hold the same state and compute the same state root. A change to what a record
//! means, how it is encoded, or what goes into the state root is a network upgrade. The bytes of
//! every record are pinned by `tests/vectors/wal_records.txt`, and the state leaves built from
//! them by `tests/vectors/wal_leaf_hashes.txt`.
//!
//! It holds no file: the log, replay and compaction are `xcr-storage`, whose `PersistentLedger`
//! dereferences to a [`LedgerState`].

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod account_spending;
pub mod archival;
pub mod cancellable_sends;
pub mod cosigner_cancel;
pub mod disk_formats;
pub mod family;
pub mod guardian;
pub mod handle_expiry;
pub mod inheritance;
pub mod key_records;
pub mod ledger_apply;
pub mod ledger_queries;
pub mod ledger_state;
pub mod light_client;
pub mod milestone_pledges;
pub mod offline_allowances;
pub mod pq_pool_check;
pub mod radix_merkle;
pub mod records;
pub mod recurring_mandates;
pub mod release_handover;
pub mod shared_set;
pub mod snapshot;
pub mod state_leaves;
pub mod state_root;
pub mod store;
pub mod trade_keys;
pub mod undo;
pub mod wal_engine;
mod wal_fields;
pub mod wal_header;
pub mod wal_record;
mod wal_structs;
mod wal_table;

/// Sample records of every kind, for tests here and in `xcr-storage` (feature `samples`).
#[cfg(any(test, feature = "samples"))]
pub mod wal_samples;

pub use account_spending::{DailyLimitExceeded, FreeTransferOffSealDay, SealClock};
pub use archival::{
    ArchiveInclusionProof, ArchiveMode, ArchiveRecord, ArchivedAccountLeaf, ArchivedAccountStub,
    ArchivedBatch, ArchivedBatchRoot, DAILY_ARCHIVAL_INTERVAL, DEFAULT_DORMANT_THRESHOLD_EPOCHS,
    DUST_ACCOUNT_ARCHIVAL_EPOCHS, DUST_ACCOUNT_THRESHOLD_BITS, DormantArchiveTree,
    EpochNullifierArchive, MAX_ARCHIVAL_REVIVAL_SIG_BYTES, MAX_ARCHIVE_BATCH,
    MAX_ARCHIVE_PROOF_DEPTH, MAX_DAILY_ARCHIVAL_SWEEP, MAX_EPOCH_ARCHIVAL_SWEEP,
    MAX_RECENT_FAST_TX_IDS, MIN_DAILY_ARCHIVAL_SWEEP, PROPORTIONAL_ARCHIVAL_SWEEP_BPS,
    RetiredEraRecord, RevivalError, RootOnlyArchivePlan, RootOnlyArchiveResult, TAG_ARCHIVE,
    archival_revival_signing_digest, proportional_archival_sweep_limit,
    verify_revival_authorization,
};
pub use cancellable_sends::{
    CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, CANCELLABLE_SETTLED, StoredCancellableSend,
};
pub use cosigner_cancel::StoredCopilot;
pub use disk_formats::{
    BRIDGE_NULLIFIER_STORE_MAGIC_V1, BRIDGE_NULLIFIER_STORE_MAGIC_V2, DISK_SNAPSHOT_MAGIC,
    EPOCH_STATE_MAGIC_V1, EPOCH_STATE_MAGIC_V2, KV_SST_V2_MAGIC, LAST_SEAL_SHARES_MAGIC_V2,
    LAST_SEAL_SHARES_MAGIC_V3, PAYMENT_GUARDS_MAGIC_V1, PAYMENT_GUARDS_MAGIC_V2,
    PROPOSED_SEAL_MAGIC, RECURSIVE_ANCHORS_MAGIC, SCRUB_MAGIC_V3, SEAL_CHAIN_ROOT_MAGIC_V2,
    SEAL_INDEX_MAGIC, SEAL_SNAPSHOT_MAGIC_V3, VALIDATOR_BUNDLES_MAGIC, WAL_PENDING_V2_MAGIC,
    encode_wal_parity_header_v3, encode_wal_parity_sidecar_v3,
};
pub use family::{MAX_SPENDS_KEPT_PER_KEY, StoredLimitedKeyLimits, StoredLimitedKeySpend};
pub use guardian::StoredGuardianKey;
pub use handle_expiry::MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH;
pub use inheritance::{
    CascadingEstateEscrow, DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS, POST_SEAL_ESTATE_ESCROW_PRUNE_BATCH,
    POST_SEAL_LEGACY_COMPACTION_BATCH, StoredLegacyState, TAG_UPSERT_ESTATE_ESCROW,
    TAG_UPSERT_LEGACY_STATE, estate_escrow_leaf_hash, finalized_legacy_id, legacy_leaf_hash,
};
pub use key_records::TAG_SET_KEY_RECORD;
pub use ledger_apply::MAX_FREE_TRANSFERS_PRUNE_PER_SEAL;
pub use ledger_apply::{
    CLEAN_LEAF_DOMAIN, HOLDER_SIGNAL_GAP_LEAF_DOMAIN, HOLDER_SIGNAL_GAP_SENTINEL_STEP,
    HOLDER_SIGNAL_GAP_TREE_DEPTH, MAX_HOT_POOL_NOTE_CIPHERTEXTS, MAX_PQ_POOL_ERA,
    MAX_RECENT_PQ_POOL_ROOTS, PQ_POOL_ERA_CAPACITY, PQ_POOL_FRONTIER_ENCODED_LEN,
    REVIVAL_GAP_LEAF_DOMAIN, REVIVAL_GAP_TREE_DEPTH, compute_clean_frontier_root,
    compute_holder_signal_unspent_gap_root, compute_retired_era_nullifier_gap_root,
    pq_pool_era_anchor_key, pq_pool_frontier_len, try_clean_leaf_in_era_bytes,
};
pub use ledger_state::{LedgerState, MAX_TRACKED_PROVEN_MINERS};
pub use light_client::*;
pub use milestone_pledges::{
    MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED, MILESTONE_VETOED,
    StoredMilestonePledge,
};
pub use offline_allowances::{
    HealedOfflineAllowance, MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS, MergedOfflineAllowances,
    OfflineAllowanceMergeReject, OfflineAllowancePartition, OfflineAllowanceSpend,
    StoredOfflineAllowance, StoredOfflineClaim, heal_allowance_replicas, merge_offline_allowances,
    merge_partitioned_allowances,
};
pub use radix_merkle::{
    Digest384, NamespacedMerkleTree, NmtNamespaceProof, NmtNode, RadixArenaOverflow,
    RadixInclusionProof, RadixInclusionProof384, RadixMerkleSet, RadixMerkleSet384,
    RadixNonMembershipProof, RadixProofStep, RadixProofStep384, StateProof, ZERO_DIGEST_384,
    smt_branch_hash, smt_leaf_hash, smt384_branch_hash, smt384_leaf_hash,
};
pub use records::*;
pub use recurring_mandates::{PendingMandatePull, StoredRecurringMandate};
pub use shared_set::SharedSet;
pub use snapshot::{
    CLOSED_CONTRACT_RETENTION_SECS, HTLC_PREIMAGE_GRACE_SECS, debited_accounts_of_record,
    debited_accounts_of_records,
};
pub use state_leaves::*;
pub use state_root::{
    MAX_STATE_DIFF_PROOF_DEPTH, StateTree384Error, compute_true_wide_state_commitment_384,
    verify_state_diff_inclusion,
};
pub use store::resolve_consensus_account_ref;
pub use trade_keys::StoredTradeKey;
pub use undo::{LedgerStage, LedgerUndoLog};
pub use wal_engine::{
    MAX_WAL_DAMAGE_SCAN_BYTES, WalByteSink, WalEngine, WalEngineError, WalFrameStreamVerifier,
    WalMidLogDamage, WalReplayError, WalReplayReport, WalSpendGuard, WalStreamError,
    WalStreamSummary, refuse_unknown_accounts_in,
};
pub use wal_record::*;

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;

#[cfg(test)]
mod pw4_hardening_tests;
#[cfg(test)]
pub(crate) mod torsion_vectors;
#[cfg(test)]
mod wal_table_tests;
#[cfg(any(test, feature = "release-suite"))]
mod wal_vector_tests;

#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

#[cfg(feature = "release-suite")]
pub use wal_vector_tests::check_release_suite;
