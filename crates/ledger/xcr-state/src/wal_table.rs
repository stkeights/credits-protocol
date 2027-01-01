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

//! Every write-ahead log record: its tag and the layout of its fields, one line each.
//!
//! This table is the format of the log on disk. Fields are listed in the order they are
//! stored; a record's payload is those fields and nothing else, and its tag is in its frame.
//! The layouts of stored objects are in `wal_structs` and in the feature modules.
//!
//! Tags are never reused and a record's line never changes: nodes hold logs written with it.
//! To add a record, add its variant to [`WalRecord`], a new tag, and one line here; extend
//! `is_known_wal_tag` to cover the tag and add a sample to `wal_samples`.

use alloc::vec::Vec;
use xcr_codec::payload_table;
use xcr_contracts::wire::{
    Addr, Amt, Bundle, Epoch, Flag01, Hash, List32, Opt, Pubkey, Raw, U8, U16, U32, U64, U128,
};

use crate::archival::wire::{ArchivePayload, InclusionProof, Leaf};
use crate::archival::{MAX_ARCHIVE_BATCH, TAG_ARCHIVE};
use crate::cancellable_sends::CancellableSend;
use crate::cosigner_cancel::{Copilot, TAG_UPSERT_COPILOT};
use crate::family::{
    KeyLimits, KeySpend, TAG_LIMITED_KEY_SPEND_NOTE, TAG_UPSERT_LIMITED_KEY_LIMITS,
};
use crate::guardian::{GuardianKey, TAG_UPSERT_GUARDIAN_KEY};
use crate::inheritance::{
    EstateEscrow, LegacyState, TAG_UPSERT_ESTATE_ESCROW, TAG_UPSERT_LEGACY_STATE,
};
use crate::key_records::{KeyRec, TAG_SET_KEY_RECORD};
use crate::milestone_pledges::{MilestonePledge, TAG_UPSERT_MILESTONE_PLEDGE};
use crate::offline_allowances::{Allowance, TAG_UPSERT_OFFLINE_ALLOWANCE};
use crate::recurring_mandates::RecurringMandate;
use crate::release_handover::{
    DAY_COMPUTE, Summary, TAG_RECORD_SEAL_COMPUTE, TAG_RESTORE_RELEASE_HANDOVER,
};
use crate::trade_keys::TradeKey;
use crate::wal_fields::{
    ACCOUNTS, ANY, ASSETS, Blob16, Counted16, Counted32, LP_SHARES, Many, Text8,
};
use crate::wal_record::*;
use crate::wal_structs::{
    Account, AgentQuotaPolicyCodec, ArchivedBatchRootCodec, BackupNoteFrontier384Codec, Deed,
    DepositFilter, DropEntry, Endorsement, ExtensionEntry, Handle, HeldPayment,
    HolderProposalSnapshotCodec, Htlc, LaneFeeMarketCodec, LiquidityPool, LiquidityPoolV2, ORDERS,
    PayChan, Pledge, Poll, PoolSunsetCodec, ScriptVault, Session, SwapOffer, Token, Vault,
};

payload_table! {
    WalRecord;
    TAG_UPSERT_ACCOUNT => UpsertAccount { address: Addr, public_key: Pubkey, state: Account },
    TAG_RECORD_FAST_FINALITY => RecordFastFinality {
        tx_id: Hash, sender: Addr, new_nonce: U64, new_balance: Amt, new_daily_spent: Amt,
        day_index: U64, recipient_stealth: Addr, stealth_amount: Amt, fee_worker: Amt,
        fee_burned: Amt, nullifier: Opt(Hash), epoch: Epoch,
    },
    TAG_OPEN_SEAL => OpenSeal { epoch: Epoch, time_unix: U64 },
    TAG_RECORD_SEAL_COMPUTE => RecordSealCompute {
        epoch: Epoch, settled_fees: Amt, authors: DAY_COMPUTE,
    },
    TAG_RESTORE_RELEASE_HANDOVER => RestoreReleaseHandover {
        summary: Summary, day_compute: DAY_COMPUTE,
    },
    TAG_SET_PQ_POOL_FAST_STATE => SetPqPoolFastState {
        anchors: Counted32(MAX_PQ_POOL_ANCHORS, Hash),
        frozen: Counted32(MAX_PQ_POOL_FROZEN_ROWS, (Hash, Epoch, Hash)),
    },
    TAG_SET_SIGNAL_TALLY => SetSignalTally {
        last_epoch: Opt(Epoch),
        rows: Counted32(MAX_SIGNAL_TALLY_ROWS, (U16, U128, U128, Opt(U64), Opt(U64))),
    },
    TAG_SET_HOLDER_TALLY => SetHolderTally {
        rows: Counted32(MAX_HOLDER_TALLY_ROWS, (U16, U128, U128, U128)),
        nullifiers: Counted32(MAX_HOLDER_TALLY_NULLIFIERS, (U16, Hash)),
    },
    TAG_SET_TRAILING_FEE_EMS => SetTrailingFeeEms {
        trailing_fee_ems_bits: U128,
        unreplenished_archived_bits: U128,
    },
    TAG_RECORD_EPOCH_SETTLEMENT => RecordEpochSettlement {
        epoch: Epoch, minted_emission: Amt, worker_fees: Amt, burned_fees: Amt,
        payouts: Counted32(ANY, (Addr, Amt)),
    },
    TAG_UPSERT_VAULT => UpsertVault {
        owner: Addr, timelock_ms: U64, balance: Amt, guardian_threshold: U8,
        pq_guardian_root: Hash,
    },
    TAG_CLAIM_STEALTH_UTXO => ClaimStealthUtxo {
        tx_id: Hash, one_time_address: Addr, claimant_account: Addr, new_account_balance: Amt,
        fee_burned: Amt, claim_nullifier: Hash,
    },
    TAG_UPSERT_HTLC => UpsertHtlc { htlc: Htlc, fee_burned: Amt, account_updates: ACCOUNTS },
    TAG_UPSERT_PAYCHAN => UpsertPayChan {
        channel: PayChan, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_SETTLE_CHECK => SettleCheck {
        check_id: Hash, fee_burned: Amt, account_updates: ACCOUNTS,
        auto_onboard_account: Opt((Addr, Pubkey, Account)),
    },
    TAG_UPSERT_SCRIPT_VAULT => UpsertScriptVault {
        vault: ScriptVault, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_SESSION_STATE => UpsertSessionState {
        tx_id: Hash, state: Session, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_TOKEN => UpsertToken {
        tx_id: Hash, asset: Opt(Token), balance_updates: ASSETS, fee_burned: Amt,
        account_updates: ACCOUNTS,
    },
    TAG_UPSERT_GROUP_PLEDGE => UpsertGroupPledge {
        tx_id: Hash, group_pledge: Pledge, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_ORDER_BOOK => UpsertOrderBook {
        tx_id: Hash, order_updates: ORDERS, asset_updates: ASSETS, fee_burned: Amt,
        account_updates: ACCOUNTS,
    },
    TAG_UPSERT_HANDLE => UpsertHandle {
        tx_id: Hash, handle: Handle, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_RELEASE_HANDLE => ReleaseHandle {
        tx_id: Hash, name: Text8(3..=24), fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_LANE_OR_BUNDLE => UpsertLaneOrBundle {
        tx_id: Hash, lane_update: Opt((Addr, U32, U64)), order_updates: ORDERS,
        asset_updates: ASSETS, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_DEED_OR_ENDORSEMENT => UpsertDeedOrEndorsement {
        tx_id: Hash, deed: Opt(Deed), endorsement: Opt(Endorsement), fee_burned: Amt,
        account_updates: ACCOUNTS,
    },
    TAG_UPSERT_GOV_OR_SHIELD => UpsertGovOrShield {
        tx_id: Hash, poll: Opt(Poll), delegate_update: Opt((Addr, Addr)),
        shield: Opt(DepositFilter), fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_LIQUIDITY_POOL => UpsertLiquidityPool {
        tx_id: Hash, pool: Opt(LiquidityPool), lp_updates: LP_SHARES, order_updates: ORDERS,
        asset_updates: ASSETS, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_PRICE_OR_FREE_TRANSFER => UpsertPriceOrFreeTransfer {
        tx_id: Hash, oracle_report: Opt((Text8(3..=20), Addr, U64, U64)),
        free_slot: Opt((Addr, U64, U8)), fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_HELD_FUNDS_OR_BURN => UpsertHeldFundsOrBurn {
        tx_id: Hash, held_payment: Opt(HeldPayment), drop_entry: Opt(DropEntry),
        auto_onboard_account: Opt((Addr, Pubkey, Account)), asset_supply_update: Opt((Hash, U64)),
        asset_updates: ASSETS, total_burned_delta: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_RESTRICTED_KEY => UpsertRestrictedKey {
        tx_id: Hash, proxy_bind: Opt((Addr, Pubkey, U8, Hash)), poll: Opt(Poll),
        order_updates: ORDERS, asset_updates: ASSETS, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_PUBLISH_KEY_BUNDLE => PublishKeyBundle { address: Addr, bundle: Bundle },
    TAG_UPSERT_PQ_POOL => UpsertPqPool {
        tx_id: Hash, nullifiers: Many(Hash), notes: Counted16(ANY, Blob16(MAX_PQ_NOTE_BYTES)),
        roots: Counted32(ANY, Hash), frontier: Blob16(ANY), new_pool_balance: Amt,
        fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_RECORD_SPENT_NULLIFIERS => RecordSpentNullifiers {
        nullifiers: Counted32(MAX_NULLIFIERS_PER_RECORD, Hash),
    },
    TAG_UPSERT_GUARDIAN_KEY => UpsertGuardianKey { tx_id: Hash, key: GuardianKey },
    TAG_UPSERT_LIMITED_KEY_LIMITS => UpsertLimitedKeyLimits { tx_id: Hash, limits: KeyLimits },
    TAG_LIMITED_KEY_SPEND_NOTE => LimitedKeySpendNote(note: KeySpend),
    TAG_UPSERT_OFFLINE_ALLOWANCE => UpsertOfflineAllowance {
        tx_id: Hash, allowance: Allowance, auto_onboard_account: Opt((Addr, Pubkey, Account)),
        fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_CANCELLABLE_SEND => UpsertCancellableSend {
        tx_id: Hash, send: CancellableSend, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_LEGACY_STATE => UpsertLegacyState { owner: Addr, state: LegacyState },
    TAG_UPSERT_ESTATE_ESCROW => UpsertEstateEscrow { owner: Addr, escrow: EstateEscrow },
    TAG_SET_KEY_RECORD => SetKeyRecord {
        tx_id: Opt(Hash), address: Addr, record: KeyRec, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_VAULT_STATE => UpsertVaultState {
        tx_id: Opt(Hash), owner: Addr, vault: Vault, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_KEEP_STEALTH_REMAINDER => KeepStealthRemainder { one_time_address: Addr, amount: Amt },
    TAG_UPSERT_TRADE_KEY => UpsertTradeKey {
        tx_id: Hash, key: TradeKey, order_updates: ORDERS, asset_updates: ASSETS,
        fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_ARCHIVE => Archive(record: ArchivePayload),
    TAG_UPSERT_COPILOT => UpsertCopilot {
        tx_id: Hash, copilot: Copilot, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_MILESTONE_PLEDGE => UpsertMilestonePledge {
        tx_id: Hash, pledge: MilestonePledge, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_UPSERT_RECURRING_MANDATE => UpsertRecurringMandate {
        tx_id: Hash, mandate: RecurringMandate, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_SET_WORK_RATE => SetWorkRate {
        work_per_credit_micros_ema: U128,
        last_verified_work: U128,
        last_distributed_bits: U128,
    },
    TAG_SET_FORWARDING_PHI => SetForwardingPhi {
        phi_bytes: Raw,
    },
    TAG_SNAPSHOT_PQ_POOL => SnapshotPqPool {
        nullifiers: Many(Hash), notes: Counted16(ANY, Blob16(MAX_PQ_NOTE_BYTES)),
        roots: Counted32(ANY, Hash), frontier: Blob16(ANY), pool_balance: Amt,
    },
    TAG_RECORD_PAYOUT_ROOT => RecordPayoutRoot {
        payouts_root: Hash, payout_count: U64, total_bits: U128, epoch: Epoch,
    },
    TAG_RECORD_ARCHIVED_BATCH_ROOT => RecordArchivedBatchRoot {
        batch: ArchivedBatchRootCodec,
    },
    TAG_RECORD_EXTENSION_ENTRY => RecordExtensionEntry {
        entry: ExtensionEntry,
    },
    TAG_RECORD_HOLDER_TALLY_ROOT => RecordHolderTallyRoot {
        root: Hash, row_count: U64, nullifier_count: U64, epoch: Epoch,
    },
    TAG_UPSERT_SWAP_OFFER => UpsertSwapOffer {
        offer: SwapOffer,
    },
    TAG_REMOVE_SWAP_OFFER => RemoveSwapOffer {
        offer_id: Hash,
    },
    TAG_SET_EXTENSION_LOCKED => SetExtensionLocked {
        extension_id: Hash, asset_id: Hash, amount: Amt,
    },
    TAG_SET_PQ_POOL_META => SetPqPoolMeta {
        total_notes: U64,
        active_era: U32,
        note_acc: Hash,
        backup_root_384: Raw,
        retired_era_note_roots: Counted16(MAX_PQ_POOL_META_ITEMS, (U32, Hash)),
        retired_era_nullifier_roots: Counted16(MAX_PQ_POOL_META_ITEMS, (U32, Hash)),
        revival_nullifiers: Counted16(MAX_PQ_POOL_META_ITEMS, Hash),
    },
    TAG_UPSERT_LIQUIDITY_POOL_V2 => UpsertLiquidityPoolV2 {
        tx_id: Hash, pool: Opt(LiquidityPoolV2), lp_updates: LP_SHARES, order_updates: ORDERS,
        asset_updates: ASSETS, fee_burned: Amt, account_updates: ACCOUNTS,
    },
    TAG_SET_STATE_BOND_LOCK => SetStateBondLock {
        object_id: Hash, locked_bond_bits: U128,
    },
    TAG_SET_COMPACTED_LEGACIES => SetCompactedLegacies {
        compacted_root: Hash, compacted_count: U64,
    },
    TAG_SET_EPOCH_DIFFICULTY => SetEpochDifficulty {
        difficulty_q8: U32,
    },
    TAG_SET_LANE_FEE_MARKET => SetLaneFeeMarket {
        market: LaneFeeMarketCodec,
    },
    TAG_RESTORE_FINALIZED_TX_ORDER => RestoreFinalizedTxOrder {
        entries: Counted32(MAX_FINALIZED_TX_ORDER_PER_RECORD, (Epoch, Hash)),
    },
    TAG_RECORD_PQ_POOL_ERA_NULLIFIERS => RecordPqPoolEraNullifiers {
        era: U32,
        keyed_nullifiers: Counted32(MAX_NULLIFIERS_PER_RECORD, Hash),
        raw_nullifiers: Counted32(MAX_NULLIFIERS_PER_RECORD, Hash),
    },
    TAG_SET_DUST_SWEPT_DRIPPED => SetDustSweptDripped {
        dust_swept_dripped_bits: U128,
    },
    TAG_SET_PQ_POOL_SUNSET => SetPqPoolSunset {
        sunset: PoolSunsetCodec,
    },
    TAG_SET_PQ_POOL_BACKUP_FRONTIER_384 => SetPqPoolBackupFrontier384 {
        frontier: BackupNoteFrontier384Codec,
    },
    TAG_SET_REVIVED_ACCOUNT_NONCES => SetRevivedAccountNonces {
        entries: Counted32(MAX_REVIVED_NONCES_PER_RECORD, (Addr, Epoch, U64)),
    },
    TAG_ARCHIVE_ROOT_ONLY => ArchiveRootOnly {
        archive_root: Hash,
        epoch: Epoch,
        min_resurrection_fee: Amt,
        evict_key_bundles: Flag01,
        addresses: List32(1..=MAX_ARCHIVE_BATCH, Addr),
    },
    TAG_REVIVE_ROOT_ONLY => ReviveRootOnly {
        archive_root: Hash,
        leaf: Leaf,
        proof: InclusionProof,
    },
    TAG_SET_STATE_BOND_LOCK_WITH_OWNER => SetStateBondLockWithOwner {
        object_id: Hash,
        owner: Addr,
        locked_bond_bits: U128,
    },
    TAG_UPSERT_AGENT_QUOTA_POLICY => UpsertAgentQuotaPolicy {
        tx_id: Opt(Hash),
        owner: Addr,
        policy: AgentQuotaPolicyCodec,
        fee_burned: Amt,
        account_updates: ACCOUNTS,
    },
    TAG_RECORD_AGENT_QUOTA_SPEND => RecordAgentQuotaSpend {
        tx_id: Opt(Hash),
        owner: Addr,
        agent: Addr,
        epoch: Epoch,
        epoch_spent_bits: U128,
        fee_burned: Amt,
        account_updates: ACCOUNTS,
    },
    TAG_SET_HOLDER_PROPOSAL_SNAPSHOT => SetHolderProposalSnapshot {
        version: U16,
        snapshot: HolderProposalSnapshotCodec,
    },
    TAG_SET_CROSS_SHARD_LOCKED => SetCrossShardLocked {
        source_shard: U32,
        dest_shard: U32,
        asset_id: Hash,
        locked_bits: U128,
    },
    TAG_RECORD_HOLDER_SIGNAL => RecordHolderSignal {
        version: U16,
        choice_yes: Flag01,
        weight_bits: U128,
        nullifier: Hash,
        snapshot_pool_bits: U128,
    },
    TAG_SET_PQ_POOL_LIVE_ROOT => SetPqPoolLiveRoot {
        root: Hash,
    },
    TAG_COMPACT_SETTLED_LEGACY => CompactSettledLegacy {
        owners: Counted32(MAX_COMPACT_LEGACY_BATCH, Addr),
        pruned_cascaded_escrows: Counted32(MAX_COMPACT_LEGACY_BATCH, Addr),
    },
    TAG_PRUNE_FREE_TRANSFERS_BEFORE_DAY => PruneFreeTransfersBeforeDay {
        min_keep_day: U64,
    },
    TAG_COMPACT_RETIRED_ERA => CompactRetiredEra {
        era: U32,
    },
    TAG_SET_PQ_POOL_CLEAN_FRONTIER => SetPqPoolCleanFrontier {
        frontier: Blob16(4096),
    },
    TAG_APPEND_PQ_POOL_FAST_FROZEN => AppendPqPoolFastFrozen {
        frozen: Counted32(MAX_PQ_POOL_FROZEN_ROWS, (Hash, Epoch, Hash)),
    },
}

impl WalRecord {
    /// Exact length of the record's payload.
    pub fn payload_size_hint(&self) -> usize {
        size_hint(self)
    }

    /// Appends the record's payload and returns its tag.
    pub fn encode_payload_into(&self, out: &mut Vec<u8>) -> u8 {
        encode_into(self, out)
    }

    /// Fallible, non-panicking payload encoder returning its tag or [`xcr_codec::wire::WireError`]
    /// while leaving `out` unchanged on error (`FB1-wal-store`).
    pub fn try_encode_payload_into(
        &self,
        out: &mut Vec<u8>,
    ) -> Result<u8, xcr_codec::wire::WireError> {
        try_encode_into(self, out)
    }

    /// Reads the payload of a record with tag `tag`; `None` unless it is exactly one valid
    /// record.
    pub fn decode(tag: u8, bytes: &[u8]) -> Option<Self> {
        decode(tag, bytes)
    }
}
