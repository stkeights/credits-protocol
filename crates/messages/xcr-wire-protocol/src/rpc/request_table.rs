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

//! Every node RPC request: its tag and the layout of its fields, one line each.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Mutating `NodeRpcRequest` tags and field wire layouts are consensus-critical
//!   (`consensus_dispatch.rs`, `contract_op_id`, and `weight_min_fee` via `encoded_size_hint()`).
//! - `[INTEROP-FROZEN]`: Read-only and local-admin tags (`Get*`, `InspectQuery`, `ShutdownDaemon`);
//!   safe to add new tags, never mutate or reuse existing ones.
//!
//! This table is the wire format. Tags are never reused: 50, 51, 52, 186, 188 and 189 are retired
//! (`RETIRED_REQUEST_TAGS`) and decode as unknown. To add a request, add its variant to
//! [`NodeRpcRequest`] and one line here with a new tag.

use alloc::vec::Vec;
use xcr_crypto::STEALTH_META_ADDRESS_BYTES;

use super::NodeRpcRequest;
use super::fields::{AtMost, BatchAuctionOrdersList, CookieInner, RangeU16, RangeU32};
use super::offline_wire::{MAX_OFFLINE_ALLOWANCE_QUERY, MAX_OFFLINE_PAYMENT_WIRE_BYTES};
use super::wire::{
    BATCH_AUCTION_ORDER_WIRE_BYTES, MAX_AGENT_QUOTA_POLICY_WIRE_BYTES,
    MAX_ARCHIVE_INCLUSION_PROOF_WIRE_BYTES, MAX_ARCHIVED_LEAF_WIRE_BYTES,
    MAX_ATOMIC_BUNDLE_WIRE_BYTES, MAX_BTC_SPV_RAW_TX_BYTES, MAX_BTC_SPV_WITNESS_WIRE_BYTES,
    MAX_CROSS_SHARD_PROOF_WIRE_BYTES, MAX_CROSS_SHARD_RECEIPT_WIRE_BYTES,
    MAX_DTN_OFFLINE_VOUCHER_WIRE_BYTES, MAX_EMERGENCY_EXIT_PROOF_BYTES,
    MAX_ERA_REVIVAL_PROOF_BYTES, MAX_EXECUTE_BUNDLE_OPS_BYTES,
    MAX_EXTENSION_BATCH_SUBMISSION_WIRE_BYTES, MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES,
    MAX_EXTENSION_REGISTRY_ENTRY_WIRE_BYTES, MAX_HOLDER_SIGNAL_WIRE_BYTES,
    MAX_LIMITED_KEY_GRANT_BYTES, MAX_LIMITED_KEY_QUERY, MAX_LOCALITY_TARGET_LOCATOR_BYTES,
    MAX_MULTISIG_ESCAPE_POLICY_WIRE_BYTES, MAX_MULTISIG_ESCAPE_SHARES_WIRE_BYTES,
    MAX_OMR_CLUE_KEY_BYTES, MAX_OMR_COMPRESSED_DK_BYTES, MAX_OMR_DIGEST_CHUNKS,
    MAX_OMR_HINT_CHUNKS, MAX_OMR_PARAMS_PROFILE, MAX_POOL_WITNESS_POSITIONS,
    MAX_PQ_NOTE_WIRE_BYTES, MAX_PQ_NULLIFIER_QUERY, MAX_PQ_POOL_TX_BYTES,
    MAX_SCRIPT_VAULT_WITNESS_BYTES, MAX_SPONSOR_VOUCHER_BYTES, MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ,
    MAX_STEALTH_CLAIM_V3_BYTES, MAX_STEALTH_MEMO_V3_BYTES, MAX_STEALTH_OUTPUT_V3_BYTES,
    OMR_WIRE_CHUNK_BYTES, RPC_REQUEST_TAG_EXTENDED, decode_extended_rpc_request_tag,
};
use xcr_codec::wire::WireError;
use xcr_codec::wire_table;
use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::cheques::DigitalCheque;
use xcr_contracts::key_rotation::MAX_MULTISIG_ESCAPE_POP_ENVELOPE_BYTES;
use xcr_contracts::metered_cheques::MeteredCheque;
use xcr_contracts::restricted_keys::TradeKeyBand;
use xcr_contracts::wire::{
    Addr, Amt, Bytes, Epoch, ExactBytes, Flag, Hash, Kem, List8, MultisigSig, NonEmptyBytes, Opt,
    Pubkey, Raw, Sig, Str, U8, U16, U32, U64, U128,
};

use crate::p2p::BtcHeaders;
use crate::rpc_family::LimitedKeyAdjust;
use crate::rpc_guardian::GuardianRegistration;
use crate::rpc_inheritance::{CancelClaim, Heartbeat, SetPolicy, StatusQuery};
use crate::rpc_key_rotation::{EscapeRegistration, EscapeReplacement, KeyRotation};
use crate::rpc_node_update::SeedChunk;
use crate::rpc_vault::{Deposit, EmergencyCancel, QueueWithdrawal};

/// The most bytes an encoded metered cheque takes.
const METERED_CHECK_BYTES: usize = MeteredCheque::MAX_RAW_LEN;
/// A plain cheque with the largest drawer signature there is. It was 300 bytes, which only a
/// cheque from a curve-only key fits: one from an ordinary (hybrid) account could not be sent.
const PLAIN_CHECK_BYTES: usize = DigitalCheque::MAX_RAW_LEN;
/// Largest signed P2P atomic swap offer, including a hybrid Schnorr + ML-DSA-65 signature.
const SWAP_OFFER_BYTES: usize = AtomicSwapOffer::MAX_RAW_LEN;
/// Bytes of an encoded trade-only key band.
const TRADE_KEY_BAND_BYTES: usize = TradeKeyBand::ENCODED_LEN;

wire_table! {
    NodeRpcRequest, delegates(encode_request, decode_request, request_size_hint, try_encode: try_encode_request);
    1 => GetStatus,
    2 => RegisterAccount {
        address: Addr, public_key: Pubkey, grant_from_miner: Amt, daily_limit: Amt,
        signature: Sig,
    },
    3 => GetAccount { address: Addr },
    5 => ShutdownDaemon,
    6 => GetLightAccountProof { address: Addr },
    8 => AnnounceStealthOutput {
        one_time_address: Addr, ephemeral_pub: Raw, view_tag: U8, kem_ciphertext: Kem,
    },
    9 => GetStealthOutputs,
    10 => ClaimStealthUtxo {
        one_time_address: Addr, claimant_account: Addr, claimant_pubkey: Pubkey, spend_pub: Raw,
        stealth_tweak: Raw, claim_signature: Sig,
    },
    11 => GetNetworkTelemetry,
    12 => AnnounceStealthOutputV2 {
        one_time_address: Addr, ephemeral_pub: Raw, view_tag: U8, encrypted_memo: Bytes(MAX_STEALTH_MEMO_V3_BYTES),
        kem_ciphertext: Kem,
    },
    13 => GetStealthOutputsV2,
    14 => InspectQuery { query: Str(160) },
    15 => LockHtlc {
        escrow_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, amount: Amt,
        fee: Amt, hashlock: Hash, expiry_unix: U64, salt: Raw, signature_bytes: Sig,
    },
    16 => ClaimHtlc { escrow_id: Hash, preimage: Raw },
    17 => RefundHtlc { escrow_id: Hash },
    18 => GetHtlcs,
    19 => OpenPayChannel {
        channel_id: Hash, payer: Addr, payer_pubkey: Pubkey, payee: Addr, deposit: Amt, fee: Amt,
        expiry_unix: U64, salt: Raw, signature_bytes: Sig,
    },
    20 => ClosePayChannel { channel_id: Hash, cumulative_amount: Amt, voucher_signature_bytes: Sig },
    21 => GetPayChannels,
    22 => CashOrCancelCheck {
        is_cancel: Flag, check_bytes: Bytes(PLAIN_CHECK_BYTES), check_id: Hash, actor_pubkey: Pubkey,
        actual_amount: Amt, actor_signature_bytes: Sig,
    },
    23 => PostSwapOffer { offer_bytes: NonEmptyBytes(SWAP_OFFER_BYTES) },
    24 => GetSwapOffers,
    25 => LockScriptVault {
        vault_id: Hash, depositor: Addr, depositor_pubkey: Pubkey, script_hash: Hash, amount: Amt,
        fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    26 => SpendScriptVault {
        vault_id: Hash, script_bytes: Bytes(1024), witness_bytes: Bytes(MAX_SCRIPT_VAULT_WITNESS_BYTES),
        payouts: List8(1..=16, (Addr, Amt)),
    },
    27 => ExecuteLimitedKey {
        is_revoke: Flag, grant_bytes: Bytes(MAX_LIMITED_KEY_GRANT_BYTES), session_id: Hash,
        spend_id: Hash, recipient: Addr, amount: Amt, fee: Amt, spend_salt: Raw,
        actor_pubkey: Pubkey, actor_signature_bytes: Sig, sponsor: Opt((Addr, Pubkey, Sig)),
    },
    28 => IssueToken {
        asset_id: Hash, issuer: Addr, issuer_pubkey: Pubkey, ticker: Str(12), total_supply: U64,
        decimals: U8, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    29 => SendToken {
        xfer_id: Hash, asset_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr,
        units: U64, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    30 => GetTokenBalances { owner: Opt(Addr) },
    31 => CreateGroupPledge {
        group_pledge_id: Hash, creator: Addr, creator_pubkey: Pubkey, beneficiary: Addr,
        title: Str(48), goal_amount: Amt, deadline_unix: U64, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    32 => JoinGroupPledge {
        pledge_id: Hash, group_pledge_id: Hash, backer: Addr, backer_pubkey: Pubkey, amount: Amt,
        fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    33 => FinalizeGroupPledge { group_pledge_id: Hash },
    34 => GetSupplyAndContractsSummary,
    35 => PlaceOrder {
        order_id: Hash, maker: Addr, maker_pubkey: Pubkey, asset_id: Hash, is_sell_asset: Flag,
        asset_units: U64, price_bits_per_unit: U128, immediate_or_cancel: Flag, fee: Amt, salt: Raw,
        signature_bytes: Sig,
    },
    36 => CancelOrder { order_id: Hash, maker: Addr, maker_pubkey: Pubkey, signature_bytes: Sig },
    37 => ConvertingPayment {
        tx_id: Hash, payer: Addr, payer_pubkey: Pubkey, recipient: Addr, in_asset_id: Hash,
        max_in_units: U64, out_asset_id: Opt(Hash), min_out_amount_or_units: U128, fee: Amt,
        salt: Raw, signature_bytes: Sig,
    },
    38 => TokenFeeTransfer {
        xfer_id: Hash, asset_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr,
        units: U64, fee_token_units: U64, salt: Raw, signature_bytes: Sig,
    },
    39 => GetOrderBook { asset_id: Opt(Hash) },
    40 => RegisterOrTransferHandle {
        is_transfer: Flag, tx_id: Hash, normalized_name: Str(24), actor: Addr, actor_pubkey: Pubkey,
        target_owner: Addr, stealth_uri: Str(xcr_crypto::STEALTH_URI_MAX_LEN), fee: Amt, salt: Raw,
        signature_bytes: Sig,
    },
    41 => ResolveHandle { name: Str(40) },
    42 => ParallelLanePay {
        tx_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, lane_id: U32,
        lane_seq: U64, amount: Amt, fee: Amt, signature_bytes: Sig,
    },
    43 => GetDeedsAndEndorsements { owner_or_subject: Opt(Addr), lane_id: U32 },
    44 => ExecuteBundle {
        batch_id: Hash, sender: Addr, sender_pubkey: Pubkey, ops_bytes: NonEmptyBytes(MAX_EXECUTE_BUNDLE_OPS_BYTES),
        max_xcr_debit: Amt, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    45 => IssueOrTransferDeed {
        is_transfer: Flag, tx_id: Hash, deed_id: Hash, actor: Addr, actor_pubkey: Pubkey,
        recipient: Addr, collection: Str(24), title: Str(48), content_hash: Hash, fee: Amt,
        salt: Raw, signature_bytes: Sig,
    },
    46 => IssueOrRevokeEndorsement {
        is_revoke: Flag, tx_id: Hash, endorsement_id: Hash, endorser: Addr, endorser_pubkey: Pubkey,
        subject: Addr, schema: Str(32), claim_commitment: Hash, expiry_unix: U64, fee: Amt,
        salt: Raw, signature_bytes: Sig,
    },
    47 => PollAction {
        kind: U8, tx_id: Hash, actor: Addr, actor_pubkey: Pubkey, target_id: Hash,
        title: Str(xcr_contracts::polls::MAX_POLL_TITLE_BYTES),
        param_key: Str(40), param_value: U64, deadline_unix: U64, choice: U8, salt: Raw, signature_bytes: Sig,
    },
    48 => SetDepositFilter {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, min_deposit: Amt,
        strict_allowlist_only: Flag, allowlist: List8(0..=16, Addr), salt: Raw, signature_bytes: Sig,
    },
    49 => GetPollSummary,
    53 => PoolLiquidity {
        is_remove: Flag, tx_id: Hash, provider: Addr, provider_pubkey: Pubkey, asset_id: Hash,
        xcr_amount: Amt, asset_units_or_lp_shares: U64, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    54 => BestPriceSwap {
        tx_id: Hash, trader: Addr, trader_pubkey: Pubkey, asset_id: Hash, is_buy_asset: Flag,
        amount_in_bits_or_units: U128, min_out_units_or_bits: U128, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    55 => GetPoolsAndPrices,
    56 => SubmitPriceReport {
        tx_id: Hash, reporter: Addr, reporter_pubkey: Pubkey, feed_id: Str(24), price_micros: U64,
        timestamp_unix: U64, signature_bytes: Sig,
    },
    57 => LocalCurrencyPayment {
        tx_id: Hash, payer: Addr, payer_pubkey: Pubkey, recipient: Addr, feed_id: Str(24),
        fiat_cents: U64, max_xcr_spend: Amt, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    58 => FreeDailyTransfer {
        tx_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, utc_day: U64,
        slot_index: U8, amount: Amt, signature_bytes: Sig,
    },
    59 => CreateHeldPayment {
        claim_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, amount: Amt,
        expiry_unix: U64, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    60 => ClaimOrReclaimHeldPayment {
        claim_id: Hash, actor: Addr, actor_pubkey: Pubkey, signature_bytes: Sig,
    },
    61 => CreateDrop {
        drop_id: Hash, creator: Addr, creator_pubkey: Pubkey, each_amount: Amt, max_claims: U16,
        claim_key_root: Hash, expiry_unix: U64, fee: Amt, signature_bytes: Sig,
    },
    62 => ClaimDrop {
        drop_id: Hash, claimant: Addr, claimant_pubkey: Pubkey, claimant_sig: Sig,
        claim_pubkey: Pubkey, claim_sig: Sig,
    },
    63 => BurnWithReceipt {
        burn_id: Hash, burner: Addr, burner_pubkey: Pubkey, asset_id: Opt(Hash),
        amount_bits_or_units: U128, memo: Str(64), fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    64 => BindOrUseRestrictedKey {
        is_execute: Flag, tx_id: Hash, owner: Addr, actor_pubkey: Pubkey, proxy_pubkey: Pubkey,
        role: U8, target_id: Hash, vote_choice_or_side: U8, units: U64, price_bits: U128, fee: Amt,
        salt: Raw, signature_bytes: Sig,
    },
    65 => PublishStealthAddress { meta_bytes: ExactBytes(STEALTH_META_ADDRESS_BYTES) },
    66 => LookupStealthAddress { id: Hash },
    67 => PqPoolTransact { tx_bytes: NonEmptyBytes(MAX_PQ_POOL_TX_BYTES) },
    68 => GetPqPoolNotes { start_index: U64 },
    69 => CheckPqNullifiers { nullifiers: List8(0..=MAX_PQ_NULLIFIER_QUERY, Raw) },
    70 => GetStealthOutputsAfter { after: Addr },
    71 => ReclaimDrop { drop_id: Hash, creator: Addr, creator_pubkey: Pubkey, signature_bytes: Sig },
    72 => ReclaimPayChannel { channel_id: Hash, signature_bytes: Sig },
    73 => GetCheckStatus { check_id: Hash },
    74 => GetRestrictedKey { owner: Addr, delegate: Addr },
    75 => ListMilestonePledges { address: Addr },
    90 => LookupDeedOrEndorsement { id: Hash },
    91 => GetDepositFilter { owner: Addr },
    92 => GetHtlcById { escrow_id: Hash },
    101 => GetLimitedKeyStates { session_ids: List8(0..=MAX_LIMITED_KEY_QUERY, Hash) },
    150 => CreateCancellableSend {
        send_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, amount: Amt,
        cancel_until_unix: U64, fee: Amt, salt: Raw, sig: Sig,
    },
    151 => CancelCancellableSend { send_id: Hash, sender: Addr, sender_pubkey: Pubkey, sig: Sig },
    152 => GetCancellableSends { address: Addr },
    153 => GetContractReceipt { op_id: Hash },
    170 => GetPeers { limit: U16 },
    194 => ParallelLanePayV2 {
        tx_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, lane_id: U32,
        lane_seq: U64, amount: Amt, fee: Amt, not_before_unix: U64, signature_bytes: Sig,
    },
    195 => LaneAdvance {
        tx_id: Hash, sender: Addr, sender_pubkey: Pubkey, lane_id: U32, new_seq: U64, fee: Amt,
        signature_bytes: Sig,
    },
    196 => BindTradeKey {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, proxy_pubkey: Pubkey,
        band_bytes: ExactBytes(TRADE_KEY_BAND_BYTES), fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    4 | 193 => [SubmitBulletproofFastPay, WithAdminToken] via super::request_special,
    // Offline allowances (records in `offline_wire.rs`).
    130 => OpenOfflineAllowance {
        allowance_id: Hash, owner: Addr, owner_pubkey: Pubkey, amount: Amt, pay_until_unix: U64,
        fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    131 => ClaimOfflinePayment {
        payment_bytes: Bytes(MAX_OFFLINE_PAYMENT_WIRE_BYTES), recipient_pubkey: Opt(Pubkey),
    },
    132 => CloseOfflineAllowance { allowance_id: Hash },
    133 => GetOfflineAllowances { allowance_ids: List8(0..=MAX_OFFLINE_ALLOWANCE_QUERY, Hash) },
    134 => ListOfflineAllowances { owner: Addr },
    // Guardian keys and Family Accounts (records in `rpc_guardian.rs` and `rpc_family.rs`).
    120 => RegisterGuardianKey(registration: GuardianRegistration),
    121 => GetGuardianKey { owner: Addr },
    122 => AdjustLimitedKey(adjust: LimitedKeyAdjust),
    123 => GetFamilyAccount { session_id: Hash },
    // Retry cookies, vaults, legacy splits and the genesis header proof (records in
    // `rpc_vault_and_legacy.rs`).
    175 => WithCookie { cookie: Raw, inner: CookieInner },
    180 => VaultDeposit(deposit: Deposit),
    181 => VaultQueueWithdrawal(withdrawal: QueueWithdrawal),
    182 => VaultEmergencyCancel(cancel: EmergencyCancel),
    183 => GetVaultState { owner: Addr },
    184 => SetLegacySplitPolicy(request: SetPolicy),
    185 => ProofOfLife(ping: Heartbeat),
    187 => CancelLegacyClaim(cancel: CancelClaim),
    190 => UnlockGenesisWithHeaders { headers: BtcHeaders },
    // Node releases and self-update (records in `rpc_node_update.rs`).
    191 => SeedNodeReleaseChunk(chunk: SeedChunk),
    192 => GetNodeUpdateStatus,
    201 => ClosePayChannelSubBit {
        channel_id: Hash, cumulative_pico_xcr_le: Raw, voucher_sig: Sig,
    },
    202 => RegisterCopilot {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, copilot: Opt(Pubkey),
        effective_from_unix: U64, fee: Amt, salt: Raw, sig: Sig,
    },
    203 => CopilotCancelSend { send_id: Hash, sender: Addr, copilot_pubkey: Pubkey, sig: Sig },
    204 => GetCopilot { owner: Addr },
    205 => CashOrCancelMeteredCheck {
        is_cancel: Flag, check_bytes: Bytes(METERED_CHECK_BYTES), check_id: Hash,
        actor_pubkey: Pubkey, actual_amount: Amt, reading_amount: Amt, reading_sig: Sig,
        actor_sig: Sig,
    },
    206 => CreateMilestonePledge {
        group_pledge_id: Hash, creator: Addr, creator_pubkey: Pubkey, beneficiary: Addr,
        title: Str(48), goal_amount: Amt, deadline_unix: U64, tranches: List8(2..=4, (U16, U64)),
        fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    207 => VetoGroupPledge {
        veto_id: Hash, group_pledge_id: Hash, backer: Addr, backer_pubkey: Pubkey,
        withdraw: Flag, fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    208 => GetMilestonePledge { group_pledge_id: Hash, backer: Opt(Addr) },
    // Legacy Split status (XCR-12): finalized plans for anyone, a living plan for its owner only.
    209 => GetFinalizedLegacies { start_index: U64 },
    210 => GetOwnLegacyStatus(query: StatusQuery),
    // Handle release (docs/LONG_TERM_SUSTAINABILITY.md #9).
    212 => ReleaseHandle {
        tx_id: Hash, normalized_name: Str(24), owner: Addr, owner_pubkey: Pubkey, fee: Amt,
        salt: Raw, signature_bytes: Sig,
    },
    // Key rotation (docs/KEY_ROTATION_PLAN.md): refused until a signalled upgrade.
    213 => RotateAccountKey(rotation: KeyRotation),
    214 => RegisterEscapeKey(registration: EscapeRegistration),
    215 => GetKeyRecord { account: Addr },
    216 => ReplaceEscapeKey(replacement: EscapeReplacement),
    // Private payments (`docs/CONSENSUS_PONC.md` §4.3.1): where a pool spend stands.
    230 => GetPoolSpendStatus { tx_id: Hash },
    // Bounded on-chain pull subscriptions (`IFR-18`).
    231 => CreateRecurringMandate {
        mandate_id: Hash, payer: Addr, payer_pubkey: Pubkey, payee: Addr,
        max_amount_per_period: Amt, period_secs: U64, expires_unix: U64, undo_window_secs: U64,
        fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    232 => PullRecurringMandate {
        pull_id: Hash, mandate_id: Hash, payee: Addr, payee_pubkey: Pubkey, amount: Amt, fee: Amt,
        salt: Raw, signature_bytes: Sig,
    },
    233 => UndoOrCancelRecurringMandate {
        tx_id: Hash, mandate_id: Hash, is_cancel: Flag, payer: Addr, payer_pubkey: Pubkey,
        fee: Amt, salt: Raw, signature_bytes: Sig,
    },
    234 => GetRecurringMandates { address: Addr },
    // Stage-1 safety & sovereignty queries/mutations (CLAIM-SAFE-05, -06, -07b, -14).
    235 => GetWorkCreditRate,
    236 => GetStateCommitment,
    237 => GetFeeMarket,
    238 => GetTransportLocators { node: Opt(Addr) },
    239 => SubmitLocalityBridgeCommit {
        source_zone_id: U32, target_zone_id: U32, source_epoch: Epoch,
        burned_on_source: Amt, claimable_on_target: Amt, stark_state_root: Hash,
        target_locator_bytes: NonEmptyBytes(MAX_LOCALITY_TARGET_LOCATOR_BYTES),
    },
    240 => GetLocalityBridgeStatus { nullifier: Hash },
    // Unlinkable V3 stealth output announcement and claim.
    241 => AnnounceStealthOutputV3 {
        output_bytes: NonEmptyBytes(MAX_STEALTH_OUTPUT_V3_BYTES),
        encrypted_memo: Bytes(MAX_STEALTH_MEMO_V3_BYTES),
    },
    242 => ClaimStealthUtxoV3 {
        one_time_address: Addr, claimant_account: Addr, claimant_pubkey: Pubkey,
        claim_bytes: NonEmptyBytes(MAX_STEALTH_CLAIM_V3_BYTES),
    },
    243 => GetStealthOutputsV3,
    244 => GetStealthOutputsV3After { after: Addr },
    // Compact 35-byte shielded scan headers for fast light-wallet synchronization.
    245 => GetPqPoolCompactHeaders {
        start_index: U64,
        shard_hint: Opt(U16),
        limit: U16,
    },
    // Chronological sequence-indexed stealth output pagination with optional view-tag filter.
    246 => GetStealthOutputsSince {
        from_seq: U64,
        view_tag_filter: Opt(U8),
        max_items: U16,
    },
    // 1B-user / 1,000-year wallet, OMR, recursive checkpoint, and post-SHA256 exit RPCs
    // (`[S5-E2]`, `[S5-E3]`, `[S5-E4]`, `[S5-E6]`, `[E-05]`, `[E-06]`, `[E-07]`).
    247 => GetPoolWitnesses {
        positions: List8(1..=MAX_POOL_WITNESS_POSITIONS, U64),
        era: Opt(U32),
    },
    248 => GetStealthHeadersSince {
        since_seq: U64,
        limit: U32,
        birthday_epoch: Opt(U64),
    },
    249 => GetStealthAnnouncementsBySeq {
        seqs: List8(1..=MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ, U64),
    },
    250 => GetFinalizedLegacyByOwner {
        owner: Addr,
        cursor: U64,
        limit: U32,
    },
    251 => SubmitOmrHint {
        hint_id: Hash,
        clue_key_bytes: NonEmptyBytes(MAX_OMR_CLUE_KEY_BYTES),
        from_epoch: U64,
        max_matches: U16,
        fee: Amt,
    },
    252 => FetchOmrDigest {
        hint_id: Hash,
        from_epoch: U64,
        to_epoch: U64,
    },
    253 => GetRecursiveCheckpoint {
        from_epoch: U64,
        to_epoch: Opt(U64),
    },
    254 => SubmitEraMigrationRevival {
        tx_id: Hash,
        source_era: U32,
        note_position: U64,
        nullifier: Hash,
        archive_root: Hash,
        revival_proof_bytes: NonEmptyBytes(MAX_ERA_REVIVAL_PROOF_BYTES),
        new_encrypted_note: NonEmptyBytes(MAX_PQ_NOTE_WIRE_BYTES),
        fee: Amt,
    },
    228 => SubmitEmergencyPoolExit {
        tx_id: Hash,
        proof_suite_id: U8,
        era: U32,
        note_position: U64,
        nullifier: Hash,
        recipient: Addr,
        amount: Amt,
        fee: Amt,
        exit_proof_bytes: NonEmptyBytes(MAX_EMERGENCY_EXIT_PROOF_BYTES),
    },
    217 => AcceptSwapOffer {
        offer_id: Hash,
        taker: Addr,
        taker_pubkey: Pubkey,
        fee: Amt,
        signature_bytes: Sig,
    },
    218 => CancelSwapOffer {
        offer_id: Hash,
        maker: Addr,
        maker_pubkey: Pubkey,
        fee: Amt,
        signature_bytes: Sig,
    },
    219 => SubmitHolderSignal {
        signal_bytes: NonEmptyBytes(MAX_HOLDER_SIGNAL_WIRE_BYTES),
    },
    220 => GetHolderTally {
        proposal_id: Hash,
    },
    // Stage-2 additive protocol RPCs (tags 102..=119).
    102 => SubmitConsensusTx {
        tx_bytes: NonEmptyBytes(crate::p2p::MAX_CONSENSUS_TX_BYTES),
    },
    103 => PoolLiquidityWithCurve {
        is_remove: Flag,
        tx_id: Hash,
        provider: Addr,
        provider_pubkey: Pubkey,
        asset_id: Hash,
        xcr_amount: Amt,
        asset_units_or_lp_shares: U128,
        curve_kind: U8,
        stableswap_amp: U64,
        fee: Amt,
        salt: Raw,
        signature_bytes: Sig,
    },
    104 => SwapStableSwap {
        tx_id: Hash,
        trader: Addr,
        trader_pubkey: Pubkey,
        pool_key: Hash,
        is_buy_asset: Flag,
        amount_in: U128,
        min_out: U128,
        fee: Amt,
        salt: Raw,
        signature_bytes: Sig,
    },
    105 => SubmitBatchAuctionCommit {
        commit_id: Hash,
        owner: Addr,
        owner_pubkey: Pubkey,
        asset_id: Hash,
        commit_wave: U64,
        ciphertext_hash: Hash,
        bond_fee: Amt,
        signature_bytes: Sig,
    },
    106 => RevealBatchAuctionOrder {
        commit_id: Hash,
        asset_id: Hash,
        auction_id: Hash,
        reveal_wave: U64,
        order_bytes: ExactBytes(BATCH_AUCTION_ORDER_WIRE_BYTES),
        salt: Raw,
    },
    107 => ClearBatchAuction {
        asset_id: Hash,
        auction_id: Hash,
        orders: BatchAuctionOrdersList,
    },
    108 => SubmitAtomicOpBundle {
        bundle_bytes: NonEmptyBytes(MAX_ATOMIC_BUNDLE_WIRE_BYTES),
        sender_pubkey: Pubkey,
        signature_bytes: Sig,
    },
    109 => UpsertAgentQuotaPolicy {
        tx_id: Hash,
        owner: Addr,
        owner_pubkey: Pubkey,
        policy_bytes: NonEmptyBytes(MAX_AGENT_QUOTA_POLICY_WIRE_BYTES),
        fee: Amt,
        signature_bytes: Sig,
    },
    110 => ExecuteAgentQuotaSpend {
        tx_id: Hash,
        owner: Addr,
        agent_pubkey: Pubkey,
        recipient: Addr,
        amount: Amt,
        fee: Amt,
        epoch: U64,
        salt: Raw,
        agent_signature_bytes: Sig,
    },
    111 => ClaimDtnOfflineVoucher {
        voucher_bytes: NonEmptyBytes(MAX_DTN_OFFLINE_VOUCHER_WIRE_BYTES),
        hop_count: U8,
    },
    112 => ClaimHtlcBtcSpv {
        escrow_id: Hash,
        preimage: Raw,
        witness_bytes: NonEmptyBytes(MAX_BTC_SPV_WITNESS_WIRE_BYTES),
        expected_prev_block_hash_le: Opt(Raw),
        raw_btc_tx: Bytes(MAX_BTC_SPV_RAW_TX_BYTES),
    },
    113 => RegisterMultisigEscapePolicy {
        account: Addr,
        presented_pubkey: Pubkey,
        policy_bytes: NonEmptyBytes(MAX_MULTISIG_ESCAPE_POLICY_WIRE_BYTES),
        fee: Amt,
        multisig_sig_bytes: NonEmptyBytes(MAX_MULTISIG_ESCAPE_POP_ENVELOPE_BYTES),
    },
    114 => RotateMultisigWithEscape {
        account: Addr,
        previous_pubkey: Pubkey,
        new_pubkey: Pubkey,
        generation: U32,
        effective_epoch: Epoch,
        policy_bytes: NonEmptyBytes(MAX_MULTISIG_ESCAPE_POLICY_WIRE_BYTES),
        escape_shares_bytes: NonEmptyBytes(MAX_MULTISIG_ESCAPE_SHARES_WIRE_BYTES),
        new_key_pop_sig: MultisigSig,
    },
    115 => ClaimCrossShardReceipt {
        dest_shard: U16,
        receipt_bytes: NonEmptyBytes(MAX_CROSS_SHARD_RECEIPT_WIRE_BYTES),
        proof_bytes: NonEmptyBytes(MAX_CROSS_SHARD_PROOF_WIRE_BYTES),
        expected_source_outbound_root: Hash,
    },
    116 => RegisterExtensionRollup {
        entry_bytes: NonEmptyBytes(MAX_EXTENSION_REGISTRY_ENTRY_WIRE_BYTES),
        owner_pubkey: Pubkey,
        fee: Amt,
        signature_bytes: Sig,
    },
    117 => SubmitExtensionBatchWithDa {
        submission_bytes: NonEmptyBytes(MAX_EXTENSION_BATCH_SUBMISSION_WIRE_BYTES),
        da_commitment_bytes: Bytes(64),
        matrix_k: Opt(U16),
        da_samples_bytes: Bytes(MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES),
    },
    118 => GetFeeMarket4D {
        account: Opt(Addr),
        object_id: Opt(Hash),
    },
    119 => ReviveArchivedAccount {
        tx_id: Hash,
        archive_root: Hash,
        leaf_bytes: NonEmptyBytes(MAX_ARCHIVED_LEAF_WIRE_BYTES),
        inclusion_proof_bytes: NonEmptyBytes(MAX_ARCHIVE_INCLUSION_PROOF_WIRE_BYTES),
        key_bundle_bytes: Bytes(xcr_crypto::HYBRID87_KEY_BUNDLE_BYTES),
        auth_signature_bytes: MultisigSig,
        fee: Amt,
    },
    221 => SponsoredRegisterAccount {
        address: Addr,
        public_key: Pubkey,
        grant_from_miner: Amt,
        daily_limit: Amt,
        signature: Sig,
        sponsor_voucher_bytes: NonEmptyBytes(MAX_SPONSOR_VOUCHER_BYTES),
    },
    222 => SponsoredRegisterOrTransferHandle {
        is_transfer: Flag,
        tx_id: Hash,
        normalized_name: Str(24),
        actor: Addr,
        actor_pubkey: Pubkey,
        target_owner: Addr,
        stealth_uri: Str(xcr_crypto::STEALTH_URI_MAX_LEN),
        fee: Amt,
        salt: Raw,
        signature_bytes: Sig,
        sponsor_voucher_bytes: NonEmptyBytes(MAX_SPONSOR_VOUCHER_BYTES),
    },
    223 => SubmitOmrHintChunk {
        hint_id: Hash,
        total_bytes: RangeU32(1, MAX_OMR_COMPRESSED_DK_BYTES as u32),
        chunk_index: RangeU16(0, MAX_OMR_HINT_CHUNKS - 1),
        total_chunks: RangeU16(1, MAX_OMR_HINT_CHUNKS),
        k_max: RangeU16(1, xcr_crypto::omr::MAX_K_MAX as u16),
        params_profile: AtMost(MAX_OMR_PARAMS_PROFILE),
        chunk_data: NonEmptyBytes(OMR_WIRE_CHUNK_BYTES),
    } if chunk_index < total_chunks,
    224 => FetchOmrDigestChunk {
        epoch: Epoch,
        hint_id: Hash,
        chunk_index: RangeU16(0, MAX_OMR_DIGEST_CHUNKS - 1),
    },
}

const SPECIAL_REQUEST_TAGS: [u8; 2] = [4, 193];

const _: () = {
    let mut i = 0;
    while i < TAGS.len() {
        let tag = TAGS[i].0;
        assert!(
            tag != RPC_REQUEST_TAG_EXTENDED,
            "RPC_REQUEST_TAG_EXTENDED (0xFF) is permanently reserved and cannot be assigned"
        );
        let mut j = i + 1;
        while j < TAGS.len() {
            assert!(TAGS[j].0 != tag, "duplicate active NodeRpcRequest tag");
            j += 1;
        }
        let mut s = 0;
        while s < SPECIAL_REQUEST_TAGS.len() {
            assert!(
                SPECIAL_REQUEST_TAGS[s] != tag,
                "active table tag overlaps special NodeRpcRequest tag"
            );
            s += 1;
        }
        let mut r = 0;
        while r < super::RETIRED_REQUEST_TAGS.len() {
            assert!(
                super::RETIRED_REQUEST_TAGS[r] != tag,
                "active NodeRpcRequest tag overlaps RETIRED_REQUEST_TAGS"
            );
            r += 1;
        }
        i += 1;
    }
    let mut s = 0;
    while s < SPECIAL_REQUEST_TAGS.len() {
        let tag = SPECIAL_REQUEST_TAGS[s];
        assert!(tag != RPC_REQUEST_TAG_EXTENDED);
        let mut r = 0;
        while r < super::RETIRED_REQUEST_TAGS.len() {
            assert!(
                super::RETIRED_REQUEST_TAGS[r] != tag,
                "special NodeRpcRequest tag overlaps RETIRED_REQUEST_TAGS"
            );
            r += 1;
        }
        s += 1;
    }
    let mut r = 0;
    while r < super::RETIRED_REQUEST_TAGS.len() {
        assert!(
            super::RETIRED_REQUEST_TAGS[r] != RPC_REQUEST_TAG_EXTENDED,
            "RETIRED_REQUEST_TAGS must not use RPC_REQUEST_TAG_EXTENDED (0xFF)"
        );
        r += 1;
    }
};

/// Dispatches a decoded `[0xFF][ext_tag: u16 LE][payload...]` extended RPC request.
///
/// No extended tags are assigned yet; all unknown extended tags cleanly return `None` without
/// attempting to parse `payload` under any 1-byte tag.
#[inline]
fn decode_extended_request(_ext_tag: u16, _payload: &[u8]) -> Option<NodeRpcRequest> {
    None
}

impl NodeRpcRequest {
    /// Encoded length: exact for table messages, an estimate for the hand-written ones.
    pub fn encoded_size_hint(&self) -> usize {
        size_hint(self)
    }

    /// Fallible wire encoder appending to `out`, returning [`WireError`] instead of panicking
    /// when any field violates its wire bounds. Leaves `out` unchanged on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if let Self::SubmitOmrHintChunk {
            chunk_index,
            total_chunks,
            ..
        } = self
            && *chunk_index >= *total_chunks
        {
            return Err(WireError::InvalidDiscriminant(223));
        }
        try_encode_into(self, out)
    }

    /// Fallible wire encoder returning [`WireError`] instead of panicking when any field
    /// violates its wire bounds.
    ///
    /// # Examples
    ///
    /// ```
    /// use xcr_wire_protocol::rpc::{NodeRpcRequest, RPC_REQUEST_TAG_EXTENDED};
    ///
    /// let wire = NodeRpcRequest::GetStatus.try_encode().unwrap();
    /// assert_eq!(wire, vec![1]);
    /// assert_eq!(NodeRpcRequest::decode(&wire), Some(NodeRpcRequest::GetStatus));
    /// assert_eq!(NodeRpcRequest::decode(&[RPC_REQUEST_TAG_EXTENDED, 0x01, 0x00]), None);
    /// ```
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
        if bytes.first().copied() == Some(RPC_REQUEST_TAG_EXTENDED) {
            let (ext_tag, payload) = decode_extended_rpc_request_tag(bytes)?;
            return decode_extended_request(ext_tag, payload);
        }
        decode(bytes)
    }
}
