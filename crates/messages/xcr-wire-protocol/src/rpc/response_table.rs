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

//! Every node RPC response: its tag and the layout of its fields, one line each.
//!
//! This table is the wire format. Tags are never reused: 24 is retired
//! (`RETIRED_RESPONSE_TAGS`) and decodes as unknown. To add a response, add its variant to
//! [`NodeRpcResponse`] and one line here with a new tag.

use alloc::vec::Vec;
use core::borrow::Borrow;
use xcr_crypto::{MAX_STEALTH_OUT_CIPHERTEXT_BYTES, STEALTH_META_ADDRESS_BYTES};

use super::NodeRpcResponse;
use super::fields::{
    CompactStealthHeader, FinalizedLegacyList, OmrDigestBytes, PqPoolNotesList, RangeU16, RangeU32,
};
use super::offline_wire::{Allowance, MAX_OFFLINE_ALLOWANCE_QUERY};
use super::wire::{
    INSPECT_RESULT_MAX_PROOF_BYTES, MAX_CANCELLABLE_SENDS_REPLY, MAX_COMPACT_HEADERS_PER_REPLY,
    MAX_LIMITED_KEY_QUERY, MAX_LOCALITY_STATUS_MESSAGE_BYTES, MAX_MILESTONE_PLEDGE_LIST,
    MAX_OMR_DIGEST_CHUNKED_BYTES, MAX_OMR_DIGEST_CHUNKS, MAX_OMR_HINT_CHUNKS,
    MAX_POOL_WITNESS_DEPTH, MAX_POOL_WITNESS_POSITIONS, MAX_PQ_NOTE_WIRE_BYTES,
    MAX_PQ_NULLIFIER_QUERY, MAX_RECURSIVE_CHECKPOINT_BYTES, MAX_STATE_COMMITMENT_WIRE_BYTES,
    MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ, MAX_STEALTH_HEADERS_PER_PAGE, MAX_STEALTH_MEMO_V3_BYTES,
    MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, MAX_TRANSPORT_LOCATOR_RECORD_BYTES,
    MAX_TRANSPORT_LOCATORS_REPLY, OMR_WIRE_CHUNK_BYTES,
};
use xcr_codec::wire::WireError;
use xcr_codec::wire_table;
use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::restricted_keys::TradeKeyBand;
use xcr_contracts::wire::{
    Addr, AgileKem, Amt, Bytes, Bytes16, Epoch, Flag, Flag01, Hash, List8, List16, List32,
    NonEmptyBytes, Opt, Pubkey, Raw, Str, U8, U16, U32, U64, U128,
};

use crate::rpc_family::FamilyAccount;
use crate::rpc_guardian::GuardianKey;
use crate::rpc_inheritance::OwnerStatus;
use crate::rpc_key_rotation::KeyRec;
use crate::rpc_node_update::UpdateStatus;
use crate::rpc_vault::Vault;

const SWAP_OFFER_BYTES: usize = AtomicSwapOffer::MAX_RAW_LEN;

wire_table! {
    NodeRpcResponse, delegates(encode_response, decode_response, response_size_hint, try_encode: try_encode_response);
    1 => Status {
        epoch: Epoch, circulating_supply: Amt, total_burned: Amt, finalized_tx_count: U64,
        state_root: Hash, validator_address: Addr,
    },
    2 => AccountInfo { found: Flag, balance: Amt, nonce: U64, daily_limit: Amt },
    3 => FastPayReceipt {
        accepted: Flag, tx_id: Hash, finality_latency_ms: U16, fee_worker: Amt, fee_burned: Amt,
        new_state_root: Hash, message: Str(256),
    },
    4 => AckShutdown,
    5 => Error(message: Str(256)),
    6 => LightAccountProof {
        found: Flag, authenticated_root: Hash, balance: Amt, nonce: U64, daily_limit: Amt,
        daily_spent: Amt, current_day: U64, key_record_commitment: Hash, public_key: Pubkey,
        last_touched_epoch: Epoch, inclusion_proof_bytes: Bytes(65_535),
    },
    7 => GenesisUnlocked {
        unlocked: Flag, active_epoch: Epoch, epoch0_seed: Hash, message: Str(256),
    },
    8 => AckStealthAnnounce,
    9 => StealthOutputs { outputs: List32(0..=64, (Addr, Amt, Raw, U8, AgileKem)) },
    10 => StealthClaimReceipt {
        accepted: Flag, claimed_amount: Amt, fee_burned: Amt, new_account_balance: Amt,
        new_state_root: Hash, message: Str(256),
    },
    12 => StealthOutputsV2 { outputs: List32(0..=64, (Addr, Amt, Raw, U8, Bytes(MAX_STEALTH_MEMO_V3_BYTES), AgileKem)) },
    13 => InspectResult {
        kind: U8, target_hex: Str(160), address: Addr, balance: Amt, nonce: U64,
        daily_limit: Amt, daily_spent: Amt, current_day: U64, key_record_commitment: Hash,
        public_key: Pubkey, last_touched_epoch: Epoch, epoch: Epoch, authenticated_root: Hash,
        inclusion_proof_bytes: Bytes(INSPECT_RESULT_MAX_PROOF_BYTES),
    },
    14 => ContractReceipt {
        accepted: Flag, contract_id: Hash, amount: Amt, new_state_root: Hash, message: Str(256),
    },
    15 => HtlcList { escrows: List32(0..=64, (Hash, Addr, Addr, Amt, Hash, U64, U8, Opt(Raw))) },
    16 => PayChannelList {
        channels: List32(0..=64, (Hash, Addr, Pubkey, Addr, Amt, U64, Flag, Amt)),
    },
    17 => SwapOfferList { offers: List32(0..=64, Bytes(SWAP_OFFER_BYTES)) },
    18 => AssetPortfolio { assets: List32(0..=64, (Hash, Str(256), U64, U8, U64)) },
    19 => SupplyAndContractsSummary {
        accounts_total: Amt, stealth_utxos_total: Amt, locked_contracts_total: Amt,
        circulating_supply: Amt, total_burned: Amt, delta_conserved: Flag, open_script_vaults: U64,
        group_pledges: List32(0..=64, (Hash, Str(256), Amt, Amt, U64, U8)),
    },
    20 => OrderBookSnapshot { orders: List32(0..=64, (Hash, Addr, Hash, Flag, U64, U128, Amt)) },
    21 => HandleResolution {
        found: Flag, normalized_name: Str(256), owner: Addr,
        stealth_uri: Str(xcr_crypto::STEALTH_URI_MAX_LEN),
        owner_since_epoch: U64,
    },
    22 => LaneAndDeedSnapshot {
        next_lane_seq: U64,
        deeds: List32(0..=64, (Hash, Addr, Addr, Str(256), Str(256), Hash)),
        endorsements: List32(0..=64, (Hash, Addr, Addr, Str(256), Hash, U64, Flag)),
    },
    23 => PollSnapshot {
        total_delegates: U64,
        polls: List32(0..=64, (Hash, Str(256), Str(256), U64, U128, U128, U128, U64)),
    },
    25 => PoolsAndPricesSnapshot {
        pools: List32(0..=64, (Hash, Str(256), Amt, U64, U64)),
        feeds: List32(0..=64, (Str(256), U64, U32, U64)),
    },
    26 => StealthAddressPublished { id: Hash },
    27 => StealthAddressLookup { id: Hash, meta_bytes: Bytes(STEALTH_META_ADDRESS_BYTES) },
    28 => PqPoolNotes {
        total_notes: U64, start_index: U64, pool_balance: Amt, root: Raw,
        notes: PqPoolNotesList,
    },
    29 => PqNullifierStatus { spent: List8(0..=MAX_PQ_NULLIFIER_QUERY, Flag01) },
    140 => PoolSpendStatus {
        tx_id: Hash, state: U8, epoch: U64,
        notes: List16(0..=2, Bytes16(MAX_PQ_NOTE_WIRE_BYTES)),
    },
    40 => DepositFilterRecord {
        owner: Addr, active: Flag01, min_deposit: Amt, strict_allowlist_only: Flag01,
        allowlist: List8(0..=16, Addr),
    },
    61 => LimitedKeyStates { states: List8(0..=MAX_LIMITED_KEY_QUERY, (Hash, Amt, Flag01)) },
    90 => CancellableSends {
        now_unix: U64, settle_grace_secs: U64,
        sends: List8(0..=MAX_CANCELLABLE_SENDS_REPLY, (Hash, Addr, Addr, Amt, U64)),
    },
    11 | 100 => [NetworkTelemetry, Peers] via super::response_special,
    // Offline allowances (records in `offline_wire.rs`).
    80 => OfflineAllowanceStates { states: List8(0..=MAX_OFFLINE_ALLOWANCE_QUERY, Allowance) },
    // Guardian keys and Family Accounts (records in `rpc_guardian.rs` and `rpc_family.rs`).
    75 => GuardianKeyRecord(record: GuardianKey),
    76 => FamilyAccountRecord(record: FamilyAccount),
    // Retry cookies, pending contract operations, vaults and legacy splits (records in
    // `rpc_vault_and_legacy.rs`).
    105 => RetryWithCookie { cookie: Raw },
    106 => ContractPending { op_id: Hash, retry_after_ms: U32 },
    110 => VaultInfo(vault: Vault),
    111 => LegacyOwnerStatus(status: OwnerStatus),
    112 => FinalizedLegacyPage {
        total_finalized: U64, start_index: U64,
        entries: FinalizedLegacyList,
    },
    // Node releases and self-update (records in `rpc_node_update.rs`).
    113 => NodeUpdateStatus(status: UpdateStatus),
    121 => CopilotStatus {
        now_unix: U64, change_delay_secs: U64, in_force: Opt(Pubkey), current: Opt(Pubkey),
        pending: Opt((Opt(Pubkey), U64)),
    },
    123 => CheckStatus { check_id: Hash, status: U8 },
    125 => MilestonePledgeList {
        pledges: List32(0..=MAX_MILESTONE_PLEDGE_LIST, (Hash, Str(48), U8, U8)), truncated: Flag,
    },
    124 => RestrictedKeyInfo {
        found: Flag, role: U8, proxy_pubkey: Opt(Pubkey), bind_id: Hash,
        band_bytes: Bytes(TradeKeyBand::ENCODED_LEN), day: U64, units_today: U64,
        fee_bits_today: U128,
    },
    122 => MilestonePledgeStatus {
        found: Flag, title: Str(48), creator: Addr, beneficiary: Addr, goal_amount: Amt,
        deadline_unix: U64, status: U8, tranches: List8(0..=4, (U16, U64, Amt)),
        released_tranches: U8, total_pledged: Amt, released_amount: Amt, held_amount: Amt,
        backer_count: U16, veto_count: U16, veto_weight: Amt, veto_refund: Amt,
        backer_pledged: Amt, backer_vetoed: Flag, backer_refund: Amt, backer_owed: Amt,
    },
    126 => KeyRecordInfo { account: Addr, record: Opt(KeyRec) },
    141 => RecurringMandateList {
        now_unix: U64,
        mandates: List32(
            0..=64,
            (Hash, Addr, Addr, Amt, U64, U64, U64, Amt, Opt(U64), Opt((Hash, Amt, U64)), Flag),
        ),
    },
    142 => WorkCreditRate {
        epoch: Epoch, work_per_credit_micros_ema: U64, last_verified_work: U64,
        last_distributed_bits: U128,
    },
    143 => StateCommitmentInfo {
        epoch: Epoch, commitment_bytes: NonEmptyBytes(MAX_STATE_COMMITMENT_WIRE_BYTES),
    },
    144 => FeeMarketInfo {
        epoch: Epoch, elastic_active: Flag, fast_pay_min_fee_bits: U128,
        contract_min_fee_bits: U128, pool_min_fee_bits: U128,
    },
    145 => TransportLocators {
        records: List8(
            0..=MAX_TRANSPORT_LOCATORS_REPLY,
            NonEmptyBytes(MAX_TRANSPORT_LOCATOR_RECORD_BYTES),
        ),
    },
    146 => LocalityBridgeStatus {
        accepted: Flag, nullifier: Hash, pending_outbox: U64, delivered_count: U64,
        message: Str(MAX_LOCALITY_STATUS_MESSAGE_BYTES),
    },
    147 => StealthOutputsV3 {
        outputs: List32(
            0..=64,
            (Addr, Amt, Raw, U8, Bytes(MAX_STEALTH_MEMO_V3_BYTES), AgileKem, Raw, Bytes(MAX_STEALTH_OUT_CIPHERTEXT_BYTES)),
        ),
    },
    148 => PqPoolCompactHeaders {
        total_notes: U64,
        start_index: U64,
        headers: List16(0..=MAX_COMPACT_HEADERS_PER_REPLY, (U8, Raw, U16)),
    },
    149 => StealthOutputsSince {
        outputs: List16(
            0..=MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE,
            (
                Addr,
                Amt,
                Raw,
                U8,
                Bytes(MAX_STEALTH_MEMO_V3_BYTES),
                AgileKem,
                Raw,
                Bytes(MAX_STEALTH_OUT_CIPHERTEXT_BYTES),
            ),
        ),
        next_seq: U64,
        total_seq: U64,
        has_more: Flag,
    },
    // 1B-user / 1,000-year wallet, OMR, and recursive checkpoint responses
    // (`[S5-E2]`, `[S5-E3]`, `[S5-E4]`, `[S5-E6]`, `[E-07]`).
    150 => PoolWitnesses {
        era: U32,
        root: Raw,
        total_notes: U64,
        witnesses: List8(
            0..=MAX_POOL_WITNESS_POSITIONS,
            (U64, Hash, List8(0..=MAX_POOL_WITNESS_DEPTH, Hash)),
        ),
    },
    151 => StealthHeadersSince {
        headers: List16(0..=MAX_STEALTH_HEADERS_PER_PAGE, CompactStealthHeader),
        next_seq: U64,
        total_seq: U64,
        has_more: Flag,
    },
    152 => StealthAnnouncementsBySeq {
        records: List8(
            0..=MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ,
            (
                U64,
                (
                    Addr,
                    Amt,
                    Raw,
                    U8,
                    Bytes(MAX_STEALTH_MEMO_V3_BYTES),
                    AgileKem,
                    Raw,
                    Bytes(MAX_STEALTH_OUT_CIPHERTEXT_BYTES),
                ),
            ),
        ),
    },
    153 => FinalizedLegacyByOwner {
        owner: Addr,
        total_matching: U64,
        next_cursor: U64,
        has_more: Flag,
        entries: FinalizedLegacyList,
    },
    154 => OmrHintAck {
        accepted: Flag,
        hint_id: Hash,
        ready_at_epoch: U64,
        message: Str(256),
    },
    155 => OmrDigestResponse {
        found: Flag,
        hint_id: Hash,
        covered_from_epoch: U64,
        covered_to_epoch: U64,
        digest_bytes: OmrDigestBytes,
    } if omr_digest_rule(found, digest_bytes.is_empty()),
    156 => RecursiveCheckpoint {
        found: Flag,
        proof_suite_id: U8,
        from_epoch: U64,
        to_epoch: U64,
        state_root: Hash,
        committee_root: Hash,
        checkpoint_bytes: Bytes(MAX_RECURSIVE_CHECKPOINT_BYTES),
    },
    157 => HolderTally {
        found: Flag,
        proposal_id: Hash,
        version: U16,
        yes_weight: U128,
        no_weight: U128,
        pool_value_at_snapshot: U128,
        transparent_yes_weight: U128,
        transparent_no_weight: U128,
        snapshot_transparent_supply: Opt(U128),
        signal_count: U64,
        refuses: Flag,
    },
    158 => FeeMarket4DInfo {
        epoch: Epoch,
        compute_price_bits: U128,
        bandwidth_price_bits: U128,
        state_growth_price_bits: U128,
        verify_price_bits: U128,
        state_bond_per_byte_bits: U128,
        locked_bond_bits: U128,
    },
    159 => OmrHintChunkAck {
        hint_id: Hash,
        accepted: Flag,
        complete: Flag,
        received_chunks: RangeU16(0, MAX_OMR_HINT_CHUNKS),
        total_chunks: RangeU16(0, MAX_OMR_HINT_CHUNKS),
        message: Str(256),
    } if omr_hint_chunk_ack_rule(accepted, complete, received_chunks, total_chunks),
    160 => OmrDigestChunk {
        epoch: Epoch,
        hint_id: Hash,
        total_bytes: RangeU32(0, MAX_OMR_DIGEST_CHUNKED_BYTES as u32),
        chunk_index: RangeU16(0, MAX_OMR_DIGEST_CHUNKS - 1),
        total_chunks: RangeU16(0, MAX_OMR_DIGEST_CHUNKS),
        payload_bytes: RangeU32(0, xcr_crypto::omr::MAX_PAYLOAD_BYTES as u32),
        chunk_data: Bytes(OMR_WIRE_CHUNK_BYTES),
    } if omr_digest_chunk_rule(
        total_bytes,
        chunk_index,
        total_chunks,
        payload_bytes,
        chunk_data.is_empty(),
    ),
}

#[inline]
fn omr_digest_rule(found: impl Borrow<bool>, digest_is_empty: bool) -> bool {
    *found.borrow() == !digest_is_empty
}

#[inline]
fn omr_hint_chunk_ack_rule(
    accepted: impl Borrow<bool>,
    complete: impl Borrow<bool>,
    received_chunks: impl Borrow<u16>,
    total_chunks: impl Borrow<u16>,
) -> bool {
    let accepted = *accepted.borrow();
    let complete = *complete.borrow();
    let received_chunks = *received_chunks.borrow();
    let total_chunks = *total_chunks.borrow();
    received_chunks <= total_chunks
        && (!complete || (accepted && total_chunks > 0 && received_chunks == total_chunks))
}

#[inline]
fn omr_digest_chunk_rule(
    total_bytes: impl Borrow<u32>,
    chunk_index: impl Borrow<u16>,
    total_chunks: impl Borrow<u16>,
    payload_bytes: impl Borrow<u32>,
    chunk_is_empty: bool,
) -> bool {
    let total_bytes = *total_bytes.borrow();
    let chunk_index = *chunk_index.borrow();
    let total_chunks = *total_chunks.borrow();
    let payload_bytes = *payload_bytes.borrow();
    (total_chunks == 0
        && chunk_index == 0
        && total_bytes == 0
        && payload_bytes == 0
        && chunk_is_empty)
        || (total_chunks > 0 && chunk_index < total_chunks && total_bytes > 0 && !chunk_is_empty)
}

const SPECIAL_RESPONSE_TAGS: [u8; 2] = [11, 100];

const _: () = {
    let mut i = 0;
    while i < TAGS.len() {
        let tag = TAGS[i].0;
        let mut j = i + 1;
        while j < TAGS.len() {
            assert!(TAGS[j].0 != tag, "duplicate active NodeRpcResponse tag");
            j += 1;
        }
        let mut s = 0;
        while s < SPECIAL_RESPONSE_TAGS.len() {
            assert!(
                SPECIAL_RESPONSE_TAGS[s] != tag,
                "active table tag overlaps special NodeRpcResponse tag"
            );
            s += 1;
        }
        let mut r = 0;
        while r < super::RETIRED_RESPONSE_TAGS.len() {
            assert!(
                super::RETIRED_RESPONSE_TAGS[r] != tag,
                "active NodeRpcResponse tag overlaps RETIRED_RESPONSE_TAGS"
            );
            r += 1;
        }
        i += 1;
    }
    let mut s = 0;
    while s < SPECIAL_RESPONSE_TAGS.len() {
        let tag = SPECIAL_RESPONSE_TAGS[s];
        let mut r = 0;
        while r < super::RETIRED_RESPONSE_TAGS.len() {
            assert!(
                super::RETIRED_RESPONSE_TAGS[r] != tag,
                "special NodeRpcResponse tag overlaps RETIRED_RESPONSE_TAGS"
            );
            r += 1;
        }
        s += 1;
    }
};

impl NodeRpcResponse {
    /// Encoded length: exact for table messages, an estimate for the hand-written ones.
    pub fn encoded_size_hint(&self) -> usize {
        size_hint(self)
    }

    /// Fallible wire encoder appending to `out`, returning [`WireError`] instead of panicking
    /// when any field violates its wire bounds. Leaves `out` unchanged on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        match self {
            Self::OmrDigestResponse {
                found,
                digest_bytes,
                ..
            } if *found != !digest_bytes.is_empty() => {
                return Err(WireError::InvalidDiscriminant(u8::from(*found)));
            }
            Self::OmrHintChunkAck {
                accepted,
                complete,
                received_chunks,
                total_chunks,
                ..
            } if *received_chunks > *total_chunks
                || (*complete
                    && (!*accepted || *total_chunks == 0 || *received_chunks != *total_chunks)) =>
            {
                return Err(WireError::InvalidDiscriminant(159));
            }
            Self::OmrDigestChunk {
                total_bytes,
                chunk_index,
                total_chunks,
                payload_bytes,
                chunk_data,
                ..
            } if !((*total_chunks == 0
                && *chunk_index == 0
                && *total_bytes == 0
                && *payload_bytes == 0
                && chunk_data.is_empty())
                || (*total_chunks > 0
                    && *chunk_index < *total_chunks
                    && *total_bytes > 0
                    && !chunk_data.is_empty())) =>
            {
                return Err(WireError::InvalidDiscriminant(160));
            }
            _ => {}
        }
        try_encode_into(self, out)
    }

    /// Fallible wire encoder returning [`WireError`] instead of panicking when any field
    /// violates its wire bounds.
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        self.try_encode_into(&mut out)?;
        Ok(out)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        self.encode_into(&mut out);
        // Debug builds (and so every test run) check that anything the decoder accepts comes
        // back unchanged (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid
        // values, which tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "wire message encoder and decoder disagree");
        }
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        encode_into(self, out);
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        decode(bytes)
    }
}
