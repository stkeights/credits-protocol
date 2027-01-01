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

//! Pure deterministic epoch-seal contract-operation ordering (`SR-05`, `SR-17`, `SR-18`) and
//! canonical [`SealReserves`] verification (`NODE-01`, `NODE-02`, `docs/CONSENSUS_PONC.md` §4.2).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Safety-lane priority, per-asset primary slot caps, epoch-seeded
//!   intra-pool DEX trade ordering (`XCR.DEX.EPOCH_ORDER.V1`), explicit spender extraction, and
//!   canonical `SealReserves` verification are consensus-critical; any unilateral edit forks
//!   Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Reverse;

use xcr_contracts::bundles::{AtomicOpBundle, MAX_ATOMIC_BUNDLE_OPS, OP_ATOMIC_BUNDLE};
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::{ConsensusTx, opcodes};
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_contracts::order_book::{
    decode_batch_auction_order_wire, decode_signed_batch_auction_order,
};
use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_stark_circuits::pool_tx::PoolTx;
use xcr_state::LedgerState;
use xcr_wire_protocol::p2p::{
    MAX_SEAL_OPS, MAX_SEAL_RESERVED_ACCOUNTS, MAX_SEAL_RESERVED_STEALTH, SealReserves,
};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::legacy_distribution::estates_due_at;

/// Reserved seal slots (`64` of `MAX_SEAL_OPS = 256`, 25% of seal capacity) for protective user
/// safety and pre-expiry settlement operations (`SR-05`).
pub const SAFETY_SEAL_SLOTS: usize = 64;

/// Maximum primary commercial seal slots (`32` of `MAX_SEAL_OPS = 256`) one asset market may claim
/// while unrelated commercial operations wait (`SR-17`); excess trades on that asset spill into
/// spare seal capacity once waiting unrelated markets are placed.
pub const MAX_SINGLE_POOL_SEAL_SLOTS: usize = 32;

const _: () = assert!(MAX_SEAL_OPS <= MAX_SEAL_RESERVED_ACCOUNTS + MAX_SEAL_RESERVED_STEALTH);
const _: () = assert!(SAFETY_SEAL_SLOTS <= MAX_SEAL_OPS);
const _: () = assert!(MAX_SINGLE_POOL_SEAL_SLOTS <= MAX_SEAL_OPS);

/// Domain-separation tag for epoch-seeded intra-pool DEX trade ordering (`SR-18`).
pub const DEX_EPOCH_ORDER_DOMAIN: &str = "XCR.DEX.EPOCH_ORDER.V1";

/// Computes the deterministic intra-pool DEX ordering digest for `op_id` under `epoch_seed`.
#[inline]
pub fn dex_epoch_order_key(epoch_seed: &Hash32, op_id: &Hash32) -> Hash32 {
    domain_hash(
        DEX_EPOCH_ORDER_DOMAIN,
        &[epoch_seed.as_bytes(), op_id.as_bytes()],
    )
}

/// Whether `req` is a protective user-safety or time-bounded settlement operation that receives
/// reserved priority seal slots and immunity from commercial surge pricing (`SR-05`).
pub fn is_safety_contract_op(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::VaultDeposit(_)
            | NodeRpcRequest::VaultEmergencyCancel(_)
            | NodeRpcRequest::CancelCancellableSend { .. }
            | NodeRpcRequest::CopilotCancelSend { .. }
            | NodeRpcRequest::ProofOfLife(_)
            | NodeRpcRequest::CancelLegacyClaim(_)
            | NodeRpcRequest::RotateAccountKey(_)
            | NodeRpcRequest::RegisterEscapeKey(_)
            | NodeRpcRequest::ReplaceEscapeKey(_)
            | NodeRpcRequest::RegisterMultisigEscapePolicy { .. }
            | NodeRpcRequest::RotateMultisigWithEscape { .. }
            | NodeRpcRequest::ClaimHtlcBtcSpv { .. }
            | NodeRpcRequest::CancelSwapOffer { .. }
            | NodeRpcRequest::SubmitHolderSignal { .. }
            | NodeRpcRequest::SubmitEraMigrationRevival { .. }
            | NodeRpcRequest::SubmitEmergencyPoolExit { .. }
            | NodeRpcRequest::VetoGroupPledge { .. }
            | NodeRpcRequest::CancelOrder { .. }
            | NodeRpcRequest::ReleaseHandle { .. }
            | NodeRpcRequest::ClaimHtlc { .. }
            | NodeRpcRequest::RefundHtlc { .. }
            | NodeRpcRequest::ClosePayChannel { .. }
            | NodeRpcRequest::ClosePayChannelSubBit { .. }
            | NodeRpcRequest::ReclaimPayChannel { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CloseOfflineAllowance { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
            | NodeRpcRequest::ExecuteLimitedKey {
                is_revoke: true,
                ..
            }
            | NodeRpcRequest::CashOrCancelCheck {
                is_cancel: true,
                ..
            }
            | NodeRpcRequest::CashOrCancelMeteredCheck {
                is_cancel: true,
                ..
            }
    )
}

/// Extracts the XCR fee (in bits) carried by a contract operation for fee-density sorting
/// (`SR-05`).
pub fn contract_op_fee_bits(req: &NodeRpcRequest) -> u128 {
    match req {
        NodeRpcRequest::LockHtlc { fee, .. }
        | NodeRpcRequest::OpenPayChannel { fee, .. }
        | NodeRpcRequest::LockScriptVault { fee, .. }
        | NodeRpcRequest::ExecuteLimitedKey { fee, .. }
        | NodeRpcRequest::IssueToken { fee, .. }
        | NodeRpcRequest::SendToken { fee, .. }
        | NodeRpcRequest::CreateGroupPledge { fee, .. }
        | NodeRpcRequest::JoinGroupPledge { fee, .. }
        | NodeRpcRequest::CreateMilestonePledge { fee, .. }
        | NodeRpcRequest::VetoGroupPledge { fee, .. }
        | NodeRpcRequest::PlaceOrder { fee, .. }
        | NodeRpcRequest::ConvertingPayment { fee, .. }
        | NodeRpcRequest::RegisterOrTransferHandle { fee, .. }
        | NodeRpcRequest::SponsoredRegisterOrTransferHandle { fee, .. }
        | NodeRpcRequest::ReleaseHandle { fee, .. }
        | NodeRpcRequest::ParallelLanePay { fee, .. }
        | NodeRpcRequest::ParallelLanePayV2 { fee, .. }
        | NodeRpcRequest::LaneAdvance { fee, .. }
        | NodeRpcRequest::ExecuteBundle { fee, .. }
        | NodeRpcRequest::IssueOrTransferDeed { fee, .. }
        | NodeRpcRequest::IssueOrRevokeEndorsement { fee, .. }
        | NodeRpcRequest::PoolLiquidity { fee, .. }
        | NodeRpcRequest::BestPriceSwap { fee, .. }
        | NodeRpcRequest::LocalCurrencyPayment { fee, .. }
        | NodeRpcRequest::CreateHeldPayment { fee, .. }
        | NodeRpcRequest::CreateDrop { fee, .. }
        | NodeRpcRequest::BurnWithReceipt { fee, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { fee, .. }
        | NodeRpcRequest::BindTradeKey { fee, .. }
        | NodeRpcRequest::OpenOfflineAllowance { fee, .. }
        | NodeRpcRequest::CreateCancellableSend { fee, .. }
        | NodeRpcRequest::RegisterCopilot { fee, .. }
        | NodeRpcRequest::CreateRecurringMandate { fee, .. }
        | NodeRpcRequest::PullRecurringMandate { fee, .. }
        | NodeRpcRequest::UndoOrCancelRecurringMandate { fee, .. } => fee.bits(),
        NodeRpcRequest::VaultDeposit(w) => w.fee.bits(),
        NodeRpcRequest::VaultQueueWithdrawal(w) => w.fee.bits(),
        NodeRpcRequest::SetLegacySplitPolicy(w) => w.fee.bits(),
        NodeRpcRequest::RegisterEscapeKey(w) => w.fee.bits(),
        NodeRpcRequest::ReplaceEscapeKey(w) => w.fee.bits(),
        NodeRpcRequest::AcceptSwapOffer { fee, .. }
        | NodeRpcRequest::CancelSwapOffer { fee, .. }
        | NodeRpcRequest::SubmitEraMigrationRevival { fee, .. }
        | NodeRpcRequest::SubmitEmergencyPoolExit { fee, .. }
        | NodeRpcRequest::PoolLiquidityWithCurve { fee, .. }
        | NodeRpcRequest::SwapStableSwap { fee, .. }
        | NodeRpcRequest::UpsertAgentQuotaPolicy { fee, .. }
        | NodeRpcRequest::ExecuteAgentQuotaSpend { fee, .. }
        | NodeRpcRequest::RegisterMultisigEscapePolicy { fee, .. }
        | NodeRpcRequest::RegisterExtensionRollup { fee, .. } => fee.bits(),
        // `HI-14`: `ReviveArchivedAccount` is a zero-fee archival revival; never let an uncharged
        // caller-supplied `fee` buy L1 priority preemption.
        NodeRpcRequest::ReviveArchivedAccount { .. } => 0,
        // `CR-02`: `SubmitBatchAuctionCommit::bond_fee` is predominantly a refundable state bond,
        // NOT a priority fee bid (explicit priority bidding goes through non-refundable
        // `ConsensusTx.builder_tip`).
        NodeRpcRequest::SubmitBatchAuctionCommit { .. } => 0,
        NodeRpcRequest::SubmitAtomicOpBundle { bundle_bytes, .. } => {
            AtomicOpBundle::decode(bundle_bytes).map_or(0, |b| b.max_fee_bits)
        }
        NodeRpcRequest::SubmitConsensusTx { tx_bytes } => {
            ConsensusTx::decode(tx_bytes).map_or(0, |tx| tx.fee_cap.bits())
        }
        NodeRpcRequest::SponsoredRegisterAccount {
            sponsor_voucher_bytes,
            ..
        } => xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire::decode(
            sponsor_voucher_bytes,
        )
        .map_or(MIN_BASE_FEE_BITS, |v| v.max_fee_bits.max(MIN_BASE_FEE_BITS)),
        NodeRpcRequest::PostSwapOffer { .. }
        | NodeRpcRequest::SubmitHolderSignal { .. }
        | NodeRpcRequest::PollAction { kind: 0, .. }
        | NodeRpcRequest::RegisterGuardianKey(_)
        | NodeRpcRequest::AdjustLimitedKey(_)
        | NodeRpcRequest::RotateAccountKey(_)
        | NodeRpcRequest::RotateMultisigWithEscape { .. } => MIN_BASE_FEE_BITS,
        _ => 0,
    }
}

/// Identifies the asset market targeted by `req` (if any) and whether `req` is an active
/// price-taking or order-matching trade (`SR-17`, `SR-18`).
pub fn market_asset_and_is_trade(req: &NodeRpcRequest) -> (Option<Hash32>, bool) {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            market_asset_and_is_trade(inner)
        }
        NodeRpcRequest::PoolLiquidity { asset_id, .. }
        | NodeRpcRequest::PoolLiquidityWithCurve { asset_id, .. } => (Some(*asset_id), false),
        NodeRpcRequest::BestPriceSwap { asset_id, .. }
        | NodeRpcRequest::PlaceOrder { asset_id, .. }
        | NodeRpcRequest::SubmitBatchAuctionCommit { asset_id, .. }
        | NodeRpcRequest::RevealBatchAuctionOrder { asset_id, .. }
        | NodeRpcRequest::ClearBatchAuction { asset_id, .. } => (Some(*asset_id), true),
        NodeRpcRequest::SwapStableSwap { pool_key, .. } => (Some(*pool_key), true),
        NodeRpcRequest::ConvertingPayment {
            in_asset_id,
            out_asset_id,
            ..
        } => (
            Some(
                out_asset_id
                    .filter(|a| *a != Hash32::ZERO)
                    .unwrap_or(*in_asset_id),
            ),
            true,
        ),
        _ => (None, false),
    }
}

/// Whether `req` is a contract request (either a mutating contract operation or a contract query).
pub fn is_contract_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::RegisterAccount { .. }
            | NodeRpcRequest::SponsoredRegisterAccount { .. }
            | NodeRpcRequest::ClaimStealthUtxo { .. }
            | NodeRpcRequest::ClaimStealthUtxoV3 { .. }
            | NodeRpcRequest::LockHtlc { .. }
            | NodeRpcRequest::ClaimHtlc { .. }
            | NodeRpcRequest::RefundHtlc { .. }
            | NodeRpcRequest::GetHtlcs
            | NodeRpcRequest::GetHtlcById { .. }
            | NodeRpcRequest::OpenPayChannel { .. }
            | NodeRpcRequest::ClosePayChannel { .. }
            | NodeRpcRequest::ClosePayChannelSubBit { .. }
            | NodeRpcRequest::ReclaimPayChannel { .. }
            | NodeRpcRequest::GetPayChannels
            | NodeRpcRequest::CashOrCancelCheck { .. }
            | NodeRpcRequest::CashOrCancelMeteredCheck { .. }
            | NodeRpcRequest::PostSwapOffer { .. }
            | NodeRpcRequest::AcceptSwapOffer { .. }
            | NodeRpcRequest::CancelSwapOffer { .. }
            | NodeRpcRequest::GetSwapOffers
            | NodeRpcRequest::SubmitHolderSignal { .. }
            | NodeRpcRequest::GetHolderTally { .. }
            | NodeRpcRequest::SubmitEraMigrationRevival { .. }
            | NodeRpcRequest::SubmitEmergencyPoolExit { .. }
            | NodeRpcRequest::LockScriptVault { .. }
            | NodeRpcRequest::SpendScriptVault { .. }
            | NodeRpcRequest::ExecuteLimitedKey { .. }
            | NodeRpcRequest::IssueToken { .. }
            | NodeRpcRequest::SendToken { .. }
            | NodeRpcRequest::GetTokenBalances { .. }
            | NodeRpcRequest::CreateGroupPledge { .. }
            | NodeRpcRequest::JoinGroupPledge { .. }
            | NodeRpcRequest::FinalizeGroupPledge { .. }
            | NodeRpcRequest::CreateMilestonePledge { .. }
            | NodeRpcRequest::VetoGroupPledge { .. }
            | NodeRpcRequest::GetMilestonePledge { .. }
            | NodeRpcRequest::ListMilestonePledges { .. }
            | NodeRpcRequest::GetCheckStatus { .. }
            | NodeRpcRequest::GetSupplyAndContractsSummary
            | NodeRpcRequest::PlaceOrder { .. }
            | NodeRpcRequest::CancelOrder { .. }
            | NodeRpcRequest::ConvertingPayment { .. }
            | NodeRpcRequest::TokenFeeTransfer { .. }
            | NodeRpcRequest::GetOrderBook { .. }
            | NodeRpcRequest::RegisterOrTransferHandle { .. }
            | NodeRpcRequest::SponsoredRegisterOrTransferHandle { .. }
            | NodeRpcRequest::ResolveHandle { .. }
            | NodeRpcRequest::ReleaseHandle { .. }
            | NodeRpcRequest::ParallelLanePay { .. }
            | NodeRpcRequest::ParallelLanePayV2 { .. }
            | NodeRpcRequest::LaneAdvance { .. }
            | NodeRpcRequest::GetDeedsAndEndorsements { .. }
            | NodeRpcRequest::LookupDeedOrEndorsement { .. }
            | NodeRpcRequest::GetDepositFilter { .. }
            | NodeRpcRequest::ExecuteBundle { .. }
            | NodeRpcRequest::IssueOrTransferDeed { .. }
            | NodeRpcRequest::IssueOrRevokeEndorsement { .. }
            | NodeRpcRequest::PollAction { .. }
            | NodeRpcRequest::SetDepositFilter { .. }
            | NodeRpcRequest::GetPollSummary
            | NodeRpcRequest::PqPoolTransact { .. }
            | NodeRpcRequest::GetPqPoolNotes { .. }
            | NodeRpcRequest::CheckPqNullifiers { .. }
            | NodeRpcRequest::PoolLiquidity { .. }
            | NodeRpcRequest::BestPriceSwap { .. }
            | NodeRpcRequest::GetPoolsAndPrices
            | NodeRpcRequest::SubmitPriceReport { .. }
            | NodeRpcRequest::LocalCurrencyPayment { .. }
            | NodeRpcRequest::FreeDailyTransfer { .. }
            | NodeRpcRequest::CreateHeldPayment { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CreateDrop { .. }
            | NodeRpcRequest::ClaimDrop { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::BurnWithReceipt { .. }
            | NodeRpcRequest::BindOrUseRestrictedKey { .. }
            | NodeRpcRequest::BindTradeKey { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
            | NodeRpcRequest::OpenOfflineAllowance { .. }
            | NodeRpcRequest::ClaimOfflinePayment { .. }
            | NodeRpcRequest::CloseOfflineAllowance { .. }
            | NodeRpcRequest::RegisterGuardianKey(_)
            | NodeRpcRequest::GetGuardianKey { .. }
            | NodeRpcRequest::AdjustLimitedKey(_)
            | NodeRpcRequest::GetFamilyAccount { .. }
            | NodeRpcRequest::CreateCancellableSend { .. }
            | NodeRpcRequest::CancelCancellableSend { .. }
            | NodeRpcRequest::RegisterCopilot { .. }
            | NodeRpcRequest::CopilotCancelSend { .. }
            | NodeRpcRequest::VaultDeposit(_)
            | NodeRpcRequest::VaultQueueWithdrawal(_)
            | NodeRpcRequest::VaultEmergencyCancel(_)
            | NodeRpcRequest::GetVaultState { .. }
            | NodeRpcRequest::SetLegacySplitPolicy(_)
            | NodeRpcRequest::ProofOfLife(_)
            | NodeRpcRequest::CancelLegacyClaim(_)
            | NodeRpcRequest::GetFinalizedLegacies { .. }
            | NodeRpcRequest::GetOwnLegacyStatus(_)
            | NodeRpcRequest::RotateAccountKey(_)
            | NodeRpcRequest::RegisterEscapeKey(_)
            | NodeRpcRequest::ReplaceEscapeKey(_)
            | NodeRpcRequest::GetKeyRecord { .. }
            | NodeRpcRequest::CreateRecurringMandate { .. }
            | NodeRpcRequest::PullRecurringMandate { .. }
            | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
            | NodeRpcRequest::GetRecurringMandates { .. }
            | NodeRpcRequest::SubmitConsensusTx { .. }
            | NodeRpcRequest::PoolLiquidityWithCurve { .. }
            | NodeRpcRequest::SwapStableSwap { .. }
            | NodeRpcRequest::SubmitBatchAuctionCommit { .. }
            | NodeRpcRequest::RevealBatchAuctionOrder { .. }
            | NodeRpcRequest::ClearBatchAuction { .. }
            | NodeRpcRequest::SubmitAtomicOpBundle { .. }
            | NodeRpcRequest::UpsertAgentQuotaPolicy { .. }
            | NodeRpcRequest::ExecuteAgentQuotaSpend { .. }
            | NodeRpcRequest::ClaimDtnOfflineVoucher { .. }
            | NodeRpcRequest::ClaimHtlcBtcSpv { .. }
            | NodeRpcRequest::RegisterMultisigEscapePolicy { .. }
            | NodeRpcRequest::RotateMultisigWithEscape { .. }
            | NodeRpcRequest::ClaimCrossShardReceipt { .. }
            | NodeRpcRequest::RegisterExtensionRollup { .. }
            | NodeRpcRequest::SubmitExtensionBatchWithDa { .. }
            | NodeRpcRequest::GetFeeMarket4D { .. }
            | NodeRpcRequest::ReviveArchivedAccount { .. }
    )
}

/// Whether `req` is a read-only contract query (including Stage-2 `GetFeeMarket4D`).
pub fn is_contract_query(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::GetHtlcs
            | NodeRpcRequest::GetHtlcById { .. }
            | NodeRpcRequest::GetPayChannels
            | NodeRpcRequest::GetSwapOffers
            | NodeRpcRequest::GetHolderTally { .. }
            | NodeRpcRequest::GetTokenBalances { .. }
            | NodeRpcRequest::GetSupplyAndContractsSummary
            | NodeRpcRequest::GetMilestonePledge { .. }
            | NodeRpcRequest::ListMilestonePledges { .. }
            | NodeRpcRequest::GetCheckStatus { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
            | NodeRpcRequest::GetOrderBook { .. }
            | NodeRpcRequest::ResolveHandle { .. }
            | NodeRpcRequest::GetDeedsAndEndorsements { .. }
            | NodeRpcRequest::LookupDeedOrEndorsement { .. }
            | NodeRpcRequest::GetDepositFilter { .. }
            | NodeRpcRequest::GetPollSummary
            | NodeRpcRequest::GetPqPoolNotes { .. }
            | NodeRpcRequest::CheckPqNullifiers { .. }
            | NodeRpcRequest::GetPoolsAndPrices
            | NodeRpcRequest::GetGuardianKey { .. }
            | NodeRpcRequest::GetFamilyAccount { .. }
            | NodeRpcRequest::GetKeyRecord { .. }
            | NodeRpcRequest::GetRecurringMandates { .. }
            | NodeRpcRequest::GetVaultState { .. }
            | NodeRpcRequest::GetFinalizedLegacies { .. }
            | NodeRpcRequest::GetOwnLegacyStatus(_)
            | NodeRpcRequest::GetFeeMarket4D { .. }
    )
}

/// Whether `req` is a mutating contract operation that only an epoch seal may run.
#[inline]
pub fn is_contract_operation(req: &NodeRpcRequest) -> bool {
    is_contract_request(req) && !is_contract_query(req)
}

/// Decodes `encoded` as a mutating contract operation, returning `None` for non-contract or
/// read-only requests.
#[inline]
pub fn decode_contract_op(encoded: &[u8]) -> Option<NodeRpcRequest> {
    NodeRpcRequest::decode(encoded).filter(is_contract_operation)
}

/// Deterministic ordering classification for a contract operation (`SR-05`, `SR-17`, `SR-18`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassifiedOp {
    pub is_safety: bool,
    pub fee_density_key: u64,
    pub market_asset: Option<Hash32>,
    pub is_market_trade: bool,
}

/// Computes the deterministic ordering classification for `req` of wire length `encoded_len`.
pub fn classify_contract_op(req: &NodeRpcRequest, encoded_len: usize) -> ClassifiedOp {
    let is_safety = is_safety_contract_op(req);
    let fee_bits = contract_op_fee_bits(req);
    let len = encoded_len.max(1) as u128;
    let fee_density_key = (fee_bits.saturating_mul(1_024) / len).min(u64::MAX as u128) as u64;
    let (market_asset, is_market_trade) = market_asset_and_is_trade(req);
    ClassifiedOp {
        is_safety,
        fee_density_key,
        market_asset,
        is_market_trade,
    }
}

/// Decodes and classifies an encoded wire contract operation (`ClassifiedOp::default()` if
/// `encoded` is not a mutating contract operation).
pub fn classify_encoded_contract_op(encoded: &[u8]) -> ClassifiedOp {
    decode_contract_op(encoded).map_or_else(ClassifiedOp::default, |req| {
        classify_contract_op(&req, encoded.len())
    })
}

/// Pure ordering metadata for one eligible contract operation waiting for an epoch seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EligibleOpMeta {
    pub id: Hash32,
    pub arrival: u64,
    pub is_safety: bool,
    pub fee_density_key: u64,
    pub market_asset: Option<Hash32>,
    pub is_market_trade: bool,
}

/// Orders eligible operations for a seal under `epoch_seed` (`SR-05`, `SR-17`, `SR-18`):
/// 1. Up to [`SAFETY_SEAL_SLOTS`] (`64`) protective safety operations first in `(arrival, id)` order.
/// 2. Remaining eligible operations (including safety overflow beyond `64`) sorted by
///    `(Reverse(fee_density_key), arrival, id)`.
/// 3. Per-pool primary share (`SR-17`): at most [`MAX_SINGLE_POOL_SEAL_SLOTS`] (`32`) operations
///    per `asset_id` enter `primary` ahead of other waiting operations; excess operations for
///    that `asset_id` enter `deferred` and spill over work-conservingly after `primary`.
/// 4. Epoch-seeded intra-pool trade order (`SR-18`): within the first `MAX_SEAL_OPS` (`256`)
///    slots after the safety prefix, when `*epoch_seed != Hash32::ZERO`, positions of
///    `is_market_trade` operations sharing an `asset_id` (`>= 2` trades) are ordered in-place
///    by `(domain_hash("XCR.DEX.EPOCH_ORDER.V1", &[epoch_seed, id]), id)` so fee bracketing
///    cannot dictate intra-pool execution order inside a seal.
pub fn eligible_in_order_for_epoch(ops: &[EligibleOpMeta], epoch_seed: &Hash32) -> Vec<Hash32> {
    let mut by_id: BTreeMap<Hash32, EligibleOpMeta> = BTreeMap::new();
    for &op in ops {
        by_id.entry(op.id).or_insert(op);
    }

    let mut safety: Vec<(u64, Hash32)> = by_id
        .iter()
        .filter(|(_, op)| op.is_safety)
        .map(|(id, op)| (op.arrival, *id))
        .collect();
    safety.sort_unstable();

    let mut rest: Vec<(Reverse<u64>, u64, Hash32)> = Vec::new();
    for (idx, (arrival, op_id)) in safety.iter().enumerate() {
        if idx >= SAFETY_SEAL_SLOTS
            && let Some(op) = by_id.get(op_id)
        {
            rest.push((Reverse(op.fee_density_key), *arrival, *op_id));
        }
    }
    for (id, op) in &by_id {
        if !op.is_safety {
            rest.push((Reverse(op.fee_density_key), op.arrival, *id));
        }
    }
    rest.sort_unstable();

    let mut per_asset_counts: BTreeMap<Hash32, usize> = BTreeMap::new();
    let mut primary: Vec<Hash32> = Vec::with_capacity(rest.len());
    let mut deferred: Vec<Hash32> = Vec::new();
    for (_, _, id) in rest {
        if let Some(asset_id) = by_id.get(&id).and_then(|op| op.market_asset) {
            let count = per_asset_counts.entry(asset_id).or_insert(0);
            if *count < MAX_SINGLE_POOL_SEAL_SLOTS {
                *count += 1;
                primary.push(id);
            } else {
                deferred.push(id);
            }
        } else {
            primary.push(id);
        }
    }

    let mut out: Vec<Hash32> = safety
        .into_iter()
        .take(SAFETY_SEAL_SLOTS)
        .map(|(_, id)| id)
        .collect();
    let safety_prefix_len = out.len();
    out.extend(primary);
    out.extend(deferred);

    if *epoch_seed != Hash32::ZERO && out.len() > safety_prefix_len {
        let commercial_end = out
            .len()
            .min(safety_prefix_len.saturating_add(MAX_SEAL_OPS));
        let mut trades_by_asset: BTreeMap<Hash32, Vec<(usize, Hash32)>> = BTreeMap::new();
        for (offset, &op_id) in out[safety_prefix_len..commercial_end].iter().enumerate() {
            if let Some(op) = by_id.get(&op_id)
                && op.is_market_trade
                && let Some(asset_id) = op.market_asset
            {
                trades_by_asset
                    .entry(asset_id)
                    .or_default()
                    .push((safety_prefix_len + offset, op_id));
            }
        }
        for entries in trades_by_asset.into_values() {
            if entries.len() < 2 {
                continue;
            }
            let positions: Vec<usize> = entries.iter().map(|&(pos, _)| pos).collect();
            let mut ids: Vec<Hash32> = entries.into_iter().map(|(_, id)| id).collect();
            ids.sort_by_key(|id| (dex_epoch_order_key(epoch_seed, id), *id));
            for (pos, id) in positions.into_iter().zip(ids) {
                out[pos] = id;
            }
        }
    }

    out
}

/// Maximum recursion depth when unwrapping nested envelopes (`WithCookie`, `WithAdminToken`,
/// `SubmitConsensusTx`, `SubmitAtomicOpBundle`) inside [`explicit_operation_spenders`].
const MAX_SPENDER_UNWRAP_DEPTH: u8 = 4;

/// Explicit Pocket actors whose spendable state or upfront XCR fee/budget is touched by `req`
/// even if a composite operation (`ExecuteBundle`, `BestPriceSwap`, `PoolLiquidity`,
/// `CancelOrder`, `SubmitConsensusTx`, or any Stage-2 mutating RPC) credits `>=` XCR back within
/// the same record (`NODE-01`, `S1-06`).
pub fn explicit_operation_spenders(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
) -> BTreeSet<Address> {
    let mut out = BTreeSet::new();
    explicit_operation_spenders_inner(chain, req, state, 0, &mut out);
    out
}

fn explicit_operation_spenders_inner(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    depth: u8,
    out: &mut BTreeSet<Address>,
) {
    if depth >= MAX_SPENDER_UNWRAP_DEPTH {
        return;
    }
    let mut mark = |addr: &Address| {
        if state.accounts.contains_key(addr) {
            out.insert(*addr);
        }
    };
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            explicit_operation_spenders_inner(chain, inner, state, depth + 1, out);
        }
        NodeRpcRequest::SubmitConsensusTx { tx_bytes } => {
            if let Some(tx) = ConsensusTx::decode(tx_bytes) {
                if let Some(voucher) = &tx.paymaster_voucher {
                    mark(&voucher.sponsor);
                    mark(&voucher.payer);
                }
                match tx.opcode {
                    OP_ATOMIC_BUNDLE => {
                        if let Some((bundle, _, _)) =
                            crate::bundles::decode_atomic_bundle_payload(&tx.payload)
                        {
                            mark(&bundle.sender);
                            for op in bundle.ops.iter().take(MAX_ATOMIC_BUNDLE_OPS) {
                                if let Some(inner) = NodeRpcRequest::decode(&op.payload) {
                                    explicit_operation_spenders_inner(
                                        chain,
                                        &inner,
                                        state,
                                        depth + 1,
                                        out,
                                    );
                                }
                            }
                        }
                    }
                    opcodes::OP_VERIFY_EXTENSION_BATCH => {
                        if let Some((sub, _)) =
                            crate::extension_rollup::decode_extension_batch_payload(&tx.payload)
                            && let Some(entry) = state.extensions.get(&sub.extension_id)
                        {
                            mark(&entry.owner);
                        }
                    }
                    _ => {
                        if let Some(inner) = NodeRpcRequest::decode(&tx.payload) {
                            explicit_operation_spenders_inner(chain, &inner, state, depth + 1, out);
                        }
                    }
                }
            }
        }
        NodeRpcRequest::LockHtlc { sender, .. }
        | NodeRpcRequest::SendToken { sender, .. }
        | NodeRpcRequest::TokenFeeTransfer { sender, .. }
        | NodeRpcRequest::ParallelLanePay { sender, .. }
        | NodeRpcRequest::ParallelLanePayV2 { sender, .. }
        | NodeRpcRequest::LaneAdvance { sender, .. }
        | NodeRpcRequest::ExecuteBundle { sender, .. }
        | NodeRpcRequest::FreeDailyTransfer { sender, .. }
        | NodeRpcRequest::CreateHeldPayment { sender, .. }
        | NodeRpcRequest::CreateCancellableSend { sender, .. } => mark(sender),
        NodeRpcRequest::OpenPayChannel { payer, .. }
        | NodeRpcRequest::ConvertingPayment { payer, .. }
        | NodeRpcRequest::LocalCurrencyPayment { payer, .. }
        | NodeRpcRequest::CreateRecurringMandate { payer, .. } => mark(payer),
        NodeRpcRequest::PullRecurringMandate {
            mandate_id, payee, ..
        } => {
            mark(payee);
            if let Some(m) = state.recurring_mandates.get(mandate_id) {
                mark(&m.payer);
            }
        }
        NodeRpcRequest::UndoOrCancelRecurringMandate {
            mandate_id, payer, ..
        } => {
            mark(payer);
            if let Some(m) = state.recurring_mandates.get(mandate_id) {
                mark(&m.payee);
            }
        }
        NodeRpcRequest::LockScriptVault { depositor, .. } => mark(depositor),
        NodeRpcRequest::ExecuteLimitedKey {
            grant_bytes,
            sponsor,
            ..
        } => {
            if let Some(grant) = xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                state,
                chain,
                grant_bytes,
            ) {
                mark(&grant.owner);
            }
            if let Some((sp_addr, _, _)) = sponsor {
                mark(sp_addr);
            }
        }
        NodeRpcRequest::IssueToken { issuer, .. } => mark(issuer),
        NodeRpcRequest::CreateGroupPledge { creator, .. }
        | NodeRpcRequest::CreateMilestonePledge { creator, .. }
        | NodeRpcRequest::CreateDrop { creator, .. } => mark(creator),
        NodeRpcRequest::JoinGroupPledge { backer, .. }
        | NodeRpcRequest::VetoGroupPledge { backer, .. } => mark(backer),
        NodeRpcRequest::PlaceOrder { maker, .. } | NodeRpcRequest::CancelOrder { maker, .. } => {
            mark(maker);
        }
        NodeRpcRequest::SponsoredRegisterAccount {
            sponsor_voucher_bytes,
            ..
        }
        | NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            sponsor_voucher_bytes,
            ..
        } => {
            if let Some(v) = xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire::decode(
                sponsor_voucher_bytes,
            ) {
                mark(&v.sponsor);
            }
        }
        NodeRpcRequest::RegisterOrTransferHandle { actor, .. }
        | NodeRpcRequest::IssueOrTransferDeed { actor, .. }
        | NodeRpcRequest::PollAction { actor, .. } => mark(actor),
        NodeRpcRequest::ReleaseHandle { owner, .. }
        | NodeRpcRequest::SetDepositFilter { owner, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { owner, .. }
        | NodeRpcRequest::BindTradeKey { owner, .. }
        | NodeRpcRequest::OpenOfflineAllowance { owner, .. }
        | NodeRpcRequest::RegisterCopilot { owner, .. }
        | NodeRpcRequest::SubmitBatchAuctionCommit { owner, .. }
        | NodeRpcRequest::UpsertAgentQuotaPolicy { owner, .. }
        | NodeRpcRequest::ExecuteAgentQuotaSpend { owner, .. } => mark(owner),
        NodeRpcRequest::IssueOrRevokeEndorsement { endorser, .. } => mark(endorser),
        NodeRpcRequest::PoolLiquidity { provider, .. }
        | NodeRpcRequest::PoolLiquidityWithCurve { provider, .. } => mark(provider),
        NodeRpcRequest::BestPriceSwap { trader, .. }
        | NodeRpcRequest::SwapStableSwap { trader, .. } => mark(trader),
        NodeRpcRequest::RevealBatchAuctionOrder {
            commit_id,
            order_bytes,
            ..
        } => {
            if let Some((bond_owner, _)) = state.locked_state_bond_with_owner(commit_id) {
                mark(&bond_owner);
            }
            if let Some(ord) = decode_batch_auction_order_wire(order_bytes) {
                mark(&ord.owner);
            }
        }
        NodeRpcRequest::ClearBatchAuction { orders, .. } => {
            for raw in orders {
                if let Some(signed) = decode_signed_batch_auction_order(raw) {
                    mark(&signed.order.owner);
                } else if let Some(ord) = decode_batch_auction_order_wire(raw) {
                    mark(&ord.owner);
                }
            }
        }
        NodeRpcRequest::SubmitAtomicOpBundle { bundle_bytes, .. } => {
            if let Ok(bundle) = AtomicOpBundle::decode(bundle_bytes) {
                mark(&bundle.sender);
                for op in bundle.ops.iter().take(MAX_ATOMIC_BUNDLE_OPS) {
                    if let Some(inner) = NodeRpcRequest::decode(&op.payload) {
                        explicit_operation_spenders_inner(chain, &inner, state, depth + 1, out);
                    }
                }
            }
        }
        NodeRpcRequest::ClaimDtnOfflineVoucher { voucher_bytes, .. } => {
            if let Some(v) = DtnOfflineVoucher::decode(voucher_bytes) {
                mark(&v.issuer);
            }
        }
        NodeRpcRequest::RegisterExtensionRollup { entry_bytes, .. } => {
            if let Some(entry) = ExtensionRegistryEntry::decode(entry_bytes) {
                mark(&entry.owner);
            }
        }
        NodeRpcRequest::SubmitExtensionBatchWithDa {
            submission_bytes, ..
        } => {
            if let Some((sub, _)) =
                crate::extension_rollup::decode_extension_batch_payload(submission_bytes)
                && let Some(entry) = state.extensions.get(&sub.extension_id)
            {
                mark(&entry.owner);
            }
        }
        NodeRpcRequest::PqPoolTransact { tx_bytes } => {
            if let Some(tx) = PoolTx::from_bytes(tx_bytes)
                && let Some(dep) = &tx.deposit
            {
                mark(&dep.from);
            }
        }
        NodeRpcRequest::SubmitEraMigrationRevival { .. }
        | NodeRpcRequest::SubmitEmergencyPoolExit { .. } => {}
        NodeRpcRequest::SubmitPriceReport { reporter, .. } => mark(reporter),
        NodeRpcRequest::BurnWithReceipt { burner, .. } => mark(burner),
        NodeRpcRequest::PostSwapOffer { offer_bytes } => {
            if let Some(offer) = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::from_bytes_in(
                state,
                chain,
                offer_bytes,
            ) {
                mark(&offer.maker_address);
            }
        }
        NodeRpcRequest::AcceptSwapOffer { taker, .. } => mark(taker),
        NodeRpcRequest::CancelSwapOffer { maker, .. } => mark(maker),
        NodeRpcRequest::VaultDeposit(w) => mark(&w.owner),
        NodeRpcRequest::VaultQueueWithdrawal(w) => mark(&w.owner),
        NodeRpcRequest::SetLegacySplitPolicy(w) => mark(&w.owner),
        NodeRpcRequest::RegisterEscapeKey(w) => mark(&w.account),
        NodeRpcRequest::ReplaceEscapeKey(w) => mark(&w.account),
        NodeRpcRequest::RotateAccountKey(w) => mark(&w.account),
        NodeRpcRequest::RegisterMultisigEscapePolicy { account, .. }
        | NodeRpcRequest::RotateMultisigWithEscape { account, .. } => mark(account),
        NodeRpcRequest::RegisterGuardianKey(w) => mark(&w.owner),
        NodeRpcRequest::AdjustLimitedKey(w) => {
            if let Some(grant) = xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                state,
                chain,
                &w.grant_bytes,
            ) {
                mark(&grant.owner);
            }
        }
        _ => {}
    }
}

/// Outcome of dry-running a candidate sealed operation to collect its debited Accounts (`NODE-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealOpSpenderCheck {
    /// The operation would mutate ledger state, debiting these Accounts.
    WouldRun(BTreeSet<Address>),
    /// The operation would answer without mutating ledger state.
    Answer,
    /// Dry-run encountered an unrecoverable error.
    Error,
}

/// Reserve-budget caps enforced uniformly during canonical seal op selection & BFT DAG
/// runnability filtering (`C-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealOpReserveCaps {
    pub max_ops: usize,
    pub max_reserved_accounts: usize,
    pub max_reserved_stealth: usize,
}

impl SealOpReserveCaps {
    /// Canonical wire limits enforced by `SealReserves::decode_from` and
    /// [`verify_canonical_seal_reserves_with_ctx`]: `256` ops, `192` reserved accounts, `64`
    /// reserved stealth UTXOs.
    pub const CANONICAL: Self = Self {
        max_ops: MAX_SEAL_OPS,
        max_reserved_accounts: MAX_SEAL_RESERVED_ACCOUNTS,
        max_reserved_stealth: MAX_SEAL_RESERVED_STEALTH,
    };

    /// Expanded budget permitting up to `MAX_SEAL_OPS` (`256`) distinct accounts and `MAX_SEAL_OPS`
    /// (`256`) distinct stealth outputs when callers track unbounded/expanded reserve capacity
    /// (`>= MAX_SEAL_OPS`).
    pub const FULL_SEAL: Self = Self {
        max_ops: MAX_SEAL_OPS,
        max_reserved_accounts: MAX_SEAL_OPS,
        max_reserved_stealth: MAX_SEAL_OPS,
    };
}

impl Default for SealOpReserveCaps {
    fn default() -> Self {
        Self::CANONICAL
    }
}

/// Canonical output of [`select_runnable_seal_ops_with_ctx`] /
/// [`filter_runnable_seal_ops_with_reserves`] (`C-05`), guaranteeing that seal proposal
/// construction (`choose_seal_ops_at`) and certified BFT DAG op runnability
/// (`runnable_certified_ops_for_seal`) select the exact same `(ops, reserves)` set without ever
/// admitting duplicate stealth claims or overflowing reserve budgets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectedSealOps {
    pub ops: Vec<Hash32>,
    pub account_nonce_pins: BTreeMap<Address, u64>,
    pub stealth: BTreeMap<Address, Amount>,
}

impl SelectedSealOps {
    /// Converts the selected operations' cumulative account and stealth reserves into a canonical
    /// [`SealReserves`], optionally pinning due estate owners at `active_epoch + 1` (up to
    /// `caps.max_reserved_accounts`) while omitting any account reported by `is_account_blocked`.
    pub fn into_seal_reserves(
        mut self,
        state: &LedgerState,
        active_epoch: EpochId,
        caps: SealOpReserveCaps,
        mut is_account_blocked: impl FnMut(&Address) -> bool,
    ) -> (Vec<Hash32>, SealReserves) {
        let next_epoch = EpochId(active_epoch.0.saturating_add(1));
        for owner in estates_due_at(state, next_epoch) {
            if self.account_nonce_pins.len() >= caps.max_reserved_accounts {
                break;
            }
            if self.account_nonce_pins.contains_key(&owner) || is_account_blocked(&owner) {
                continue;
            }
            if let Some(acct) = state.accounts.get(&owner) {
                self.account_nonce_pins.insert(owner, acct.state.nonce);
            }
        }
        let reserves = SealReserves {
            account_nonce_pins: self.account_nonce_pins.into_iter().collect(),
            stealth: self.stealth.into_iter().collect(),
            pool: None,
            relay: None,
            dag_batches: None,
        };
        (self.ops, reserves)
    }
}

/// Single canonical deterministic seal-op selection & certified-DAG runnability filter (`C-05`),
/// tracking cumulative `account_nonce_pins`, cumulative `stealth` claims (deduplicating duplicate
/// claims on the same `one_time_address`), `MAX_SEAL_OPS`, and live fast-pay blocks.
///
/// Both proposer op selection (`choose_seal_ops_at`) and BFT DAG runnability verification
/// (`runnable_certified_ops_for_seal`) MUST use this function with identical inputs so submitting
/// 2 claims for 1 stealth UTXO, 65 distinct stealth claims, or 193 distinct-account ops NEVER
/// splits proposal selection from verifier runnability.
#[allow(clippy::too_many_arguments)]
pub fn select_runnable_seal_ops_with_ctx<C>(
    ctx: &mut C,
    chain: &ChainDomain,
    candidates: &[Hash32],
    caps: SealOpReserveCaps,
    state_of: impl Fn(&C) -> &LedgerState,
    decode_op: impl Fn(&C, &Hash32) -> Option<(usize, NodeRpcRequest)>,
    mut check_op_spenders: impl FnMut(&mut C, &NodeRpcRequest, usize) -> SealOpSpenderCheck,
    mut is_account_blocked: impl FnMut(&C, &Address) -> bool,
    mut is_stealth_blocked: impl FnMut(&C, &Address) -> bool,
) -> SelectedSealOps {
    let mut selected = SelectedSealOps::default();
    let mut seen_ops: BTreeSet<Hash32> = BTreeSet::new();

    for &id in candidates {
        if selected.ops.len() >= caps.max_ops {
            break;
        }
        if !seen_ops.insert(id) {
            continue;
        }
        let Some((encoded_len, req)) = decode_op(ctx, &id) else {
            continue;
        };

        // Stealth claim uniqueness + live UTXO + cumulative stealth reserve cap check.
        let stealth_claim = match &req {
            NodeRpcRequest::ClaimStealthUtxo {
                one_time_address, ..
            }
            | NodeRpcRequest::ClaimStealthUtxoV3 {
                one_time_address, ..
            } => {
                let amt = state_of(ctx)
                    .stealth_utxos
                    .get(one_time_address)
                    .copied()
                    .unwrap_or(Amount::ZERO);
                if amt.is_zero()
                    || selected.stealth.contains_key(one_time_address)
                    || is_stealth_blocked(ctx, one_time_address)
                    || selected.stealth.len() >= caps.max_reserved_stealth
                {
                    continue;
                }
                Some((*one_time_address, amt))
            }
            _ => None,
        };

        let explicit = explicit_operation_spenders(chain, &req, state_of(ctx));
        let spenders = match check_op_spenders(ctx, &req, encoded_len) {
            SealOpSpenderCheck::WouldRun(s) => s,
            SealOpSpenderCheck::Answer | SealOpSpenderCheck::Error => continue,
        };

        let mut op_accounts = explicit;
        op_accounts.extend(spenders);

        let mut new_pins: Vec<(Address, u64)> = Vec::new();
        let mut accounts_ok = true;
        for addr in &op_accounts {
            if is_account_blocked(ctx, addr) {
                accounts_ok = false;
                break;
            }
            if selected.account_nonce_pins.contains_key(addr) {
                continue;
            }
            let Some(acct) = state_of(ctx).accounts.get(addr) else {
                accounts_ok = false;
                break;
            };
            new_pins.push((*addr, acct.state.nonce));
        }
        if !accounts_ok {
            continue;
        }
        if selected
            .account_nonce_pins
            .len()
            .saturating_add(new_pins.len())
            > caps.max_reserved_accounts
        {
            continue;
        }

        selected.ops.push(id);
        for (addr, nonce) in new_pins {
            selected.account_nonce_pins.insert(addr, nonce);
        }
        if let Some((addr, amt)) = stealth_claim {
            selected.stealth.insert(addr, amt);
        }
    }

    selected
}

/// Convenience wrapper around [`select_runnable_seal_ops_with_ctx`] using canonical wire caps
/// ([`SealOpReserveCaps::CANONICAL`]) over an immutable [`LedgerState`] reference (`C-05`).
#[allow(clippy::too_many_arguments)]
pub fn filter_runnable_seal_ops_with_reserves(
    chain: &ChainDomain,
    state: &LedgerState,
    candidates: &[Hash32],
    decode_op: impl Fn(&Hash32) -> Option<(usize, NodeRpcRequest)>,
    mut check_op_spenders: impl FnMut(&NodeRpcRequest, usize) -> SealOpSpenderCheck,
    mut is_account_blocked: impl FnMut(&Address) -> bool,
    mut is_stealth_blocked: impl FnMut(&Address) -> bool,
) -> SelectedSealOps {
    let mut state_ref = state;
    select_runnable_seal_ops_with_ctx(
        &mut state_ref,
        chain,
        candidates,
        SealOpReserveCaps::CANONICAL,
        |s| *s,
        |_, id| decode_op(id),
        |_, req, len| check_op_spenders(req, len),
        |_, addr| is_account_blocked(addr),
        |_, addr| is_stealth_blocked(addr),
    )
}

/// Test-only helper pairing [`select_runnable_seal_ops_with_ctx`] with
/// [`SelectedSealOps::into_seal_reserves`] under explicit `caps` (`S5`).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn select_runnable_seal_ops(
    chain: &ChainDomain,
    state: &LedgerState,
    active_epoch: EpochId,
    candidates: &[Hash32],
    caps: SealOpReserveCaps,
    decode_op: impl Fn(&Hash32) -> Option<(usize, NodeRpcRequest)>,
    mut check_op_spenders: impl FnMut(&NodeRpcRequest, usize) -> SealOpSpenderCheck,
    mut is_account_blocked: impl FnMut(&Address) -> bool,
    mut is_stealth_blocked: impl FnMut(&Address) -> bool,
) -> (Vec<Hash32>, SealReserves) {
    let mut state_ref = state;
    let selected = select_runnable_seal_ops_with_ctx(
        &mut state_ref,
        chain,
        candidates,
        caps,
        |s| *s,
        |_, id| decode_op(id),
        |_, req, len| check_op_spenders(req, len),
        |_, addr| is_account_blocked(addr),
        |_, addr| is_stealth_blocked(addr),
    );
    selected.into_seal_reserves(state, active_epoch, caps, is_account_blocked)
}

/// Verifies that a proposed seal's `reserves` contains **only** Accounts and stealth UTXOs
/// genuinely spent by `ops` (or due estates at `active_epoch + 1`) and omits **none** of the
/// required spenders of `ops` (`NODE-01`, `NODE-02`), threading a caller-owned mutable context `ctx`
/// so node callers whose dry-run temporarily borrows `&mut self` (e.g. `PersistentLedger` spend
/// guards) incur zero borrow conflicts or extra allocations.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_canonical_seal_reserves_with_ctx<C>(
    ctx: &mut C,
    chain: &ChainDomain,
    active_epoch: EpochId,
    ops: &[Hash32],
    reserves: &SealReserves,
    state_of: impl Fn(&C) -> &LedgerState,
    decode_op: impl Fn(&C, &Hash32) -> Option<(usize, NodeRpcRequest)>,
    mut check_op_spenders: impl FnMut(&mut C, &NodeRpcRequest, usize) -> SealOpSpenderCheck,
) -> bool {
    if ops.len() > MAX_SEAL_OPS
        || reserves.account_nonce_pins.len() > MAX_SEAL_RESERVED_ACCOUNTS
        || reserves.stealth.len() > MAX_SEAL_RESERVED_STEALTH
    {
        return false;
    }
    let mut pinned_accounts = BTreeMap::new();
    for &(addr, nonce) in &reserves.account_nonce_pins {
        if pinned_accounts.insert(addr, nonce).is_some() {
            return false;
        }
    }
    let mut pinned_stealth = BTreeMap::new();
    for &(addr, amt) in &reserves.stealth {
        if amt.is_zero() || pinned_stealth.insert(addr, amt).is_some() {
            return false;
        }
    }

    let mut required_accounts = BTreeSet::new();
    let mut allowed_accounts = BTreeSet::new();
    let mut required_stealth = BTreeMap::new();

    for id in ops {
        let Some((encoded_len, req)) = decode_op(ctx, id) else {
            return false;
        };
        let explicit = explicit_operation_spenders(chain, &req, state_of(ctx));
        allowed_accounts.extend(explicit.iter().copied());
        match check_op_spenders(ctx, &req, encoded_len) {
            SealOpSpenderCheck::WouldRun(spenders) => {
                allowed_accounts.extend(spenders.iter().copied());
                required_accounts.extend(spenders);
            }
            SealOpSpenderCheck::Answer => {
                required_accounts.extend(explicit);
            }
            SealOpSpenderCheck::Error => return false,
        }
        if let NodeRpcRequest::ClaimStealthUtxo {
            one_time_address, ..
        }
        | NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address, ..
        } = &req
        {
            let amt = state_of(ctx)
                .stealth_utxos
                .get(one_time_address)
                .copied()
                .unwrap_or(Amount::ZERO);
            if amt.is_zero() || required_stealth.insert(*one_time_address, amt).is_some() {
                return false;
            }
        }
    }

    let next_epoch = EpochId(active_epoch.0.saturating_add(1));
    for estate_owner in estates_due_at(state_of(ctx), next_epoch) {
        allowed_accounts.insert(estate_owner);
    }

    if !required_accounts
        .iter()
        .all(|req_acc| pinned_accounts.contains_key(req_acc))
    {
        return false;
    }
    if !pinned_accounts
        .keys()
        .all(|pinned_acc| allowed_accounts.contains(pinned_acc))
    {
        return false;
    }
    pinned_stealth == required_stealth
}

/// Verifies that a proposed seal's `reserves` contains **only** Accounts and stealth UTXOs
/// genuinely spent by `ops` (or due estates at `active_epoch + 1`) and omits **none** of the
/// required spenders of `ops` (`NODE-01`, `NODE-02`).
#[must_use]
pub fn verify_canonical_seal_reserves(
    chain: &ChainDomain,
    state: &LedgerState,
    active_epoch: EpochId,
    ops: &[Hash32],
    reserves: &SealReserves,
    decode_op: impl Fn(&Hash32) -> Option<(usize, NodeRpcRequest)>,
    mut check_op_spenders: impl FnMut(&NodeRpcRequest, usize) -> SealOpSpenderCheck,
) -> bool {
    let mut state_ref = state;
    verify_canonical_seal_reserves_with_ctx(
        &mut state_ref,
        chain,
        active_epoch,
        ops,
        reserves,
        |s| *s,
        |_, id| decode_op(id),
        |_, req, len| check_op_spenders(req, len),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use xcr_consensus::NetworkProfile;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::AccountState;
    use xcr_state::WalRecord;

    fn id(n: u8) -> Hash32 {
        Hash32([n; 32])
    }

    fn dummy_pk(byte: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::Ed25519,
            merkle_root: Hash32([byte; 32]),
        }
    }

    #[test]
    fn safety_lane_single_pool_cap_and_epoch_seed_dex_order_match_spec() {
        let target_asset = Hash32([0xCC; 32]);
        let pk = dummy_pk(0x31);

        let lp_id = id(0x41);
        let lp_req = NodeRpcRequest::PoolLiquidity {
            is_remove: false,
            tx_id: lp_id,
            provider: Address::from_bytes([0x31; 32]),
            provider_pubkey: pk,
            asset_id: target_asset,
            xcr_amount: Amount::from_bits(100_000),
            asset_units_or_lp_shares: 10_000,
            fee: Amount::from_bits(200_000),
            salt: [1; 16],
            signature_bytes: vec![0; 65],
        };
        let lp_cls = classify_contract_op(&lp_req, lp_req.encode().len());

        let t1_id = id(0x42);
        let t2_id = id(0x43);
        let t3_id = id(0x44);
        let mut ops = Vec::new();
        for (idx, (op_id, fee_bits)) in [(t1_id, 100_000u64), (t2_id, 1_000u64), (t3_id, 100u64)]
            .into_iter()
            .enumerate()
        {
            let trade = NodeRpcRequest::BestPriceSwap {
                tx_id: op_id,
                trader: Address::from_bytes([0x32; 32]),
                trader_pubkey: pk,
                asset_id: target_asset,
                is_buy_asset: true,
                amount_in_bits_or_units: 500,
                min_out_units_or_bits: 1,
                fee: Amount::from_bits(u128::from(fee_bits)),
                salt: [idx as u8; 16],
                signature_bytes: vec![0; 65],
            };
            let c = classify_contract_op(&trade, trade.encode().len());
            ops.push(EligibleOpMeta {
                id: op_id,
                arrival: idx as u64,
                is_safety: c.is_safety,
                fee_density_key: c.fee_density_key,
                market_asset: c.market_asset,
                is_market_trade: c.is_market_trade,
            });
        }
        ops.push(EligibleOpMeta {
            id: lp_id,
            arrival: 3,
            is_safety: lp_cls.is_safety,
            fee_density_key: lp_cls.fee_density_key,
            market_asset: lp_cls.market_asset,
            is_market_trade: lp_cls.is_market_trade,
        });
        let unrelated_id = id(0x45);
        let unrelated = NodeRpcRequest::BurnWithReceipt {
            burn_id: unrelated_id,
            burner: Address::from_bytes([0x33; 32]),
            burner_pubkey: pk,
            asset_id: None,
            amount_bits_or_units: 10,
            memo: String::new(),
            fee: Amount::from_bits(500),
            salt: [5; 16],
            signature_bytes: vec![0; 65],
        };
        let u_cls = classify_contract_op(&unrelated, unrelated.encode().len());
        ops.push(EligibleOpMeta {
            id: unrelated_id,
            arrival: 4,
            is_safety: u_cls.is_safety,
            fee_density_key: u_cls.fee_density_key,
            market_asset: u_cls.market_asset,
            is_market_trade: u_cls.is_market_trade,
        });

        // Zero seed preserves pure fee-density order.
        assert_eq!(
            eligible_in_order_for_epoch(&ops, &Hash32::ZERO),
            vec![lp_id, t1_id, t2_id, unrelated_id, t3_id]
        );

        // Non-zero seed permutes only same-asset trade slots in-place using XCR.DEX.EPOCH_ORDER.V1.
        let mut saw_perm = false;
        for seed_byte in 1..=64u8 {
            let seed = Hash32([seed_byte; 32]);
            let ordered = eligible_in_order_for_epoch(&ops, &seed);
            assert_eq!(ordered[0], lp_id);
            assert_eq!(ordered[3], unrelated_id);
            let mut expected = vec![t1_id, t2_id, t3_id];
            expected.sort_by_key(|tid| {
                (
                    domain_hash("XCR.DEX.EPOCH_ORDER.V1", &[seed.as_bytes(), tid.as_bytes()]),
                    *tid,
                )
            });
            assert_eq!(vec![ordered[1], ordered[2], ordered[4]], expected);
            if expected != vec![t1_id, t2_id, t3_id] {
                saw_perm = true;
            }
        }
        assert!(saw_perm);
    }

    #[test]
    fn verify_canonical_seal_reserves_enforces_exact_account_and_stealth_pins() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let mut state = LedgerState::new();
        let alice = Address::from_bytes([0x11; 32]);
        let stealth_addr = Address::from_bytes([0x22; 32]);
        let stealth_amt = Amount::from_credits(3).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: dummy_pk(0x11),
                state: AccountState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_credits(10).unwrap(),
                ),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: stealth_addr,
                amount: stealth_amt,
            },
            true,
        );

        let burn_id = id(0x10);
        let burn_req = NodeRpcRequest::BurnWithReceipt {
            burn_id,
            burner: alice,
            burner_pubkey: dummy_pk(0x11),
            asset_id: None,
            amount_bits_or_units: 100,
            memo: String::new(),
            fee: Amount::from_bits(100),
            salt: [0; 16],
            signature_bytes: vec![0; 65],
        };
        let claim_id = id(0x11);
        let claim_req = NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address: stealth_addr,
            claimant_account: alice,
            claimant_pubkey: dummy_pk(0x11),
            claim_bytes: vec![0; 32],
        };

        let ops_map = BTreeMap::from([(burn_id, (128, burn_req)), (claim_id, (128, claim_req))]);
        let ops = vec![burn_id, claim_id];

        let good_reserves = SealReserves {
            account_nonce_pins: vec![(alice, 0)],
            stealth: vec![(stealth_addr, stealth_amt)],
            pool: None,
            relay: None,
            dag_batches: None,
        };
        assert!(verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(5),
            &ops,
            &good_reserves,
            |op_id| ops_map.get(op_id).cloned(),
            |req, _| {
                if matches!(req, NodeRpcRequest::BurnWithReceipt { .. }) {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([alice]))
                } else {
                    SealOpSpenderCheck::WouldRun(BTreeSet::new())
                }
            },
        ));

        // Missing required account pin must fail.
        let missing_account = SealReserves {
            account_nonce_pins: Vec::new(),
            stealth: vec![(stealth_addr, stealth_amt)],
            ..SealReserves::default()
        };
        assert!(!verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(5),
            &ops,
            &missing_account,
            |op_id| ops_map.get(op_id).cloned(),
            |req, _| {
                if matches!(req, NodeRpcRequest::BurnWithReceipt { .. }) {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([alice]))
                } else {
                    SealOpSpenderCheck::WouldRun(BTreeSet::new())
                }
            },
        ));

        // Extra unauthorized account pin must fail.
        let extra_account = SealReserves {
            account_nonce_pins: vec![(alice, 0), (Address::from_bytes([0x99; 32]), 0)],
            stealth: vec![(stealth_addr, stealth_amt)],
            ..SealReserves::default()
        };
        assert!(!verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(5),
            &ops,
            &extra_account,
            |op_id| ops_map.get(op_id).cloned(),
            |req, _| {
                if matches!(req, NodeRpcRequest::BurnWithReceipt { .. }) {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([alice]))
                } else {
                    SealOpSpenderCheck::WouldRun(BTreeSet::new())
                }
            },
        ));

        // Verify mutable-context variant (`verify_canonical_seal_reserves_with_ctx`) allows
        // `&mut` dry-run state access without borrow conflicts and `classify_encoded_contract_op`
        // matches `classify_contract_op`.
        struct MockNode {
            ledger: LedgerState,
            ops_map: BTreeMap<Hash32, (usize, NodeRpcRequest)>,
            dry_runs: usize,
        }
        let encoded_burn = ops_map[&burn_id].1.encode();
        assert_eq!(
            classify_encoded_contract_op(&encoded_burn),
            classify_contract_op(&ops_map[&burn_id].1, encoded_burn.len())
        );
        assert_eq!(
            classify_encoded_contract_op(&NodeRpcRequest::GetHtlcs.encode()),
            ClassifiedOp::default()
        );
        let mut node = MockNode {
            ledger: state,
            ops_map,
            dry_runs: 0,
        };
        assert!(verify_canonical_seal_reserves_with_ctx(
            &mut node,
            &chain,
            EpochId(5),
            &ops,
            &good_reserves,
            |n| &n.ledger,
            |n, op_id| n.ops_map.get(op_id).cloned(),
            |n, req, _| {
                n.dry_runs += 1;
                if matches!(req, NodeRpcRequest::BurnWithReceipt { .. }) {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([alice]))
                } else {
                    SealOpSpenderCheck::WouldRun(BTreeSet::new())
                }
            },
        ));
        assert_eq!(node.dry_runs, 2);
    }

    #[test]
    fn c05_unified_seal_op_selector_handles_duplicate_stealth_65_stealth_and_193_accounts() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let mut state = LedgerState::new();
        let mut ops_map: BTreeMap<Hash32, (usize, NodeRpcRequest)> = BTreeMap::new();

        // 1. Two competing claims for the exact same stealth UTXO: ONLY the first is admitted,
        //    and the resulting `(ops, reserves)` ALWAYS passes `verify_canonical_seal_reserves`!
        let s_dup = Address::from_bytes([0xAA; 32]);
        let claimer = Address::from_bytes([0x01; 32]);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: claimer,
                public_key: dummy_pk(1),
                state: AccountState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_credits(10).unwrap(),
                ),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: s_dup,
                amount: Amount::from_credits(2).unwrap(),
            },
            true,
        );
        let dup_1 = Hash32([0xD1; 32]);
        let dup_2 = Hash32([0xD2; 32]);
        for (op_id, byte) in [(dup_1, 1u8), (dup_2, 2u8)] {
            ops_map.insert(
                op_id,
                (
                    128,
                    NodeRpcRequest::ClaimStealthUtxoV3 {
                        one_time_address: s_dup,
                        claimant_account: claimer,
                        claimant_pubkey: dummy_pk(byte),
                        claim_bytes: vec![byte; 32],
                    },
                ),
            );
        }
        let (sel_ops, sel_res) = select_runnable_seal_ops(
            &chain,
            &state,
            EpochId(1),
            &[dup_1, dup_2],
            SealOpReserveCaps::CANONICAL,
            |id| ops_map.get(id).cloned(),
            |_, _| SealOpSpenderCheck::WouldRun(BTreeSet::new()),
            |_| false,
            |_| false,
        );
        assert_eq!(sel_ops, vec![dup_1]);
        assert!(verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(1),
            &sel_ops,
            &sel_res,
            |id| ops_map.get(id).cloned(),
            |_, _| SealOpSpenderCheck::WouldRun(BTreeSet::new()),
        ));

        // 2. 65 distinct stealth claims: canonical cap admits exactly 64 (`MAX_SEAL_RESERVED_STEALTH`),
        //    never overflowing `SealReserves::decode_from` or deadlocking verifier!
        let mut stealth_candidates = Vec::new();
        for i in 0..65u8 {
            let mut sa = [0u8; 32];
            sa[0] = 0x50;
            sa[1] = i;
            let addr = Address::from_bytes(sa);
            state.apply_in_memory(
                WalRecord::KeepStealthRemainder {
                    one_time_address: addr,
                    amount: Amount::from_bits(1_000),
                },
                true,
            );
            let mut oid = [0u8; 32];
            oid[0] = 0x60;
            oid[1] = i;
            let op_id = Hash32(oid);
            ops_map.insert(
                op_id,
                (
                    128,
                    NodeRpcRequest::ClaimStealthUtxoV3 {
                        one_time_address: addr,
                        claimant_account: claimer,
                        claimant_pubkey: dummy_pk(1),
                        claim_bytes: vec![i; 32],
                    },
                ),
            );
            stealth_candidates.push(op_id);
        }
        let (s_ops, s_res) = select_runnable_seal_ops(
            &chain,
            &state,
            EpochId(1),
            &stealth_candidates,
            SealOpReserveCaps::CANONICAL,
            |id| ops_map.get(id).cloned(),
            |_, _| SealOpSpenderCheck::WouldRun(BTreeSet::new()),
            |_| false,
            |_| false,
        );
        assert_eq!(s_ops.len(), MAX_SEAL_RESERVED_STEALTH);
        assert_eq!(s_res.stealth.len(), MAX_SEAL_RESERVED_STEALTH);
        assert!(verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(1),
            &s_ops,
            &s_res,
            |id| ops_map.get(id).cloned(),
            |_, _| SealOpSpenderCheck::WouldRun(BTreeSet::new()),
        ));

        // 3. 193 distinct-account ops: canonical cap admits exactly 192 (`MAX_SEAL_RESERVED_ACCOUNTS`),
        //    while FULL_SEAL admits all 193 (`<= MAX_SEAL_OPS = 256`).
        let mut acct_candidates = Vec::new();
        for i in 0..193u16 {
            let mut a = [0u8; 32];
            a[0..2].copy_from_slice(&i.to_le_bytes());
            a[31] = 0x77;
            let addr = Address::from_bytes(a);
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: dummy_pk((i % 250 + 1) as u8),
                    state: AccountState::new(
                        Amount::from_credits(10).unwrap(),
                        Amount::from_credits(10).unwrap(),
                    ),
                },
                true,
            );
            let mut oid = [0u8; 32];
            oid[0..2].copy_from_slice(&i.to_le_bytes());
            oid[31] = 0x88;
            let op_id = Hash32(oid);
            ops_map.insert(
                op_id,
                (
                    128,
                    NodeRpcRequest::BurnWithReceipt {
                        burn_id: op_id,
                        burner: addr,
                        burner_pubkey: dummy_pk((i % 250 + 1) as u8),
                        asset_id: None,
                        amount_bits_or_units: 10,
                        memo: String::new(),
                        fee: Amount::from_bits(100),
                        salt: [0; 16],
                        signature_bytes: vec![0; 65],
                    },
                ),
            );
            acct_candidates.push(op_id);
        }
        let (a_ops, a_res) = select_runnable_seal_ops(
            &chain,
            &state,
            EpochId(1),
            &acct_candidates,
            SealOpReserveCaps::CANONICAL,
            |id| ops_map.get(id).cloned(),
            |req, _| {
                if let NodeRpcRequest::BurnWithReceipt { burner, .. } = req {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([*burner]))
                } else {
                    SealOpSpenderCheck::Answer
                }
            },
            |_| false,
            |_| false,
        );
        assert_eq!(a_ops.len(), MAX_SEAL_RESERVED_ACCOUNTS);
        assert_eq!(a_res.account_nonce_pins.len(), MAX_SEAL_RESERVED_ACCOUNTS);
        assert!(verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(1),
            &a_ops,
            &a_res,
            |id| ops_map.get(id).cloned(),
            |req, _| {
                if let NodeRpcRequest::BurnWithReceipt { burner, .. } = req {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([*burner]))
                } else {
                    SealOpSpenderCheck::Answer
                }
            },
        ));
        let (full_ops, _) = select_runnable_seal_ops(
            &chain,
            &state,
            EpochId(1),
            &acct_candidates,
            SealOpReserveCaps::FULL_SEAL,
            |id| ops_map.get(id).cloned(),
            |req, _| {
                if let NodeRpcRequest::BurnWithReceipt { burner, .. } = req {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([*burner]))
                } else {
                    SealOpSpenderCheck::Answer
                }
            },
            |_| false,
            |_| false,
        );
        assert_eq!(full_ops.len(), 193);
    }

    #[test]
    fn high06_and_c18_and_holder_consent_variants_are_wired_in_epoch_ordering() {
        use xcr_wire_protocol::rpc_key_rotation::EscapeKeyReplacementWire;

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let alice = Address::from_bytes([0x11; 32]);
        let mut state = LedgerState::new();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: dummy_pk(0x11),
                state: AccountState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_credits(10).unwrap(),
                ),
            },
            true,
        );

        let replace_esc = NodeRpcRequest::ReplaceEscapeKey(EscapeKeyReplacementWire {
            tx_id: id(0x21),
            account: alice,
            old_escape_root: id(0x22),
            new_escape_root: id(0x23),
            fee: Amount::from_bits(5_000),
            escape_sig_slot: 0,
            escape_sig: vec![0; 16_896],
        });
        assert!(is_contract_operation(&replace_esc));
        assert!(is_safety_contract_op(&replace_esc));
        assert_eq!(contract_op_fee_bits(&replace_esc), 5_000);
        assert!(explicit_operation_spenders(&chain, &replace_esc, &state).contains(&alice));

        let accept_swap = NodeRpcRequest::AcceptSwapOffer {
            offer_id: id(0x31),
            taker: alice,
            taker_pubkey: dummy_pk(0x11),
            fee: Amount::from_bits(2_000),
            signature_bytes: vec![0; 65],
        };
        assert!(is_contract_operation(&accept_swap));
        assert!(!is_safety_contract_op(&accept_swap));
        assert_eq!(contract_op_fee_bits(&accept_swap), 2_000);
        assert!(explicit_operation_spenders(&chain, &accept_swap, &state).contains(&alice));

        let cancel_swap = NodeRpcRequest::CancelSwapOffer {
            offer_id: id(0x31),
            maker: alice,
            maker_pubkey: dummy_pk(0x11),
            fee: Amount::from_bits(1_500),
            signature_bytes: vec![0; 65],
        };
        assert!(is_contract_operation(&cancel_swap));
        assert!(is_safety_contract_op(&cancel_swap));
        assert_eq!(contract_op_fee_bits(&cancel_swap), 1_500);
        assert!(explicit_operation_spenders(&chain, &cancel_swap, &state).contains(&alice));

        let holder_sig = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: vec![1, 2, 3],
        };
        assert!(is_contract_operation(&holder_sig));
        assert!(is_safety_contract_op(&holder_sig));
        assert_eq!(contract_op_fee_bits(&holder_sig), MIN_BASE_FEE_BITS);

        let holder_query = NodeRpcRequest::GetHolderTally {
            proposal_id: id(0x44),
        };
        assert!(is_contract_request(&holder_query));
        assert!(is_contract_query(&holder_query));
        assert!(!is_contract_operation(&holder_query));
    }

    #[test]
    fn s1_06_explicit_spenders_and_classifiers_cover_consensus_tx_bundles_and_all_stage2_rpcs() {
        use xcr_contracts::bundles::AtomicBundleOp;
        use xcr_contracts::consensus_tx::CONSENSUS_TX_VERSION_V1;
        use xcr_contracts::extension_rollup::{
            ExtensionBatchSubmission, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        };
        use xcr_contracts::fee_sponsorship::PaymasterVoucher;
        use xcr_contracts::order_book::{
            BatchAuctionOrder, SignedBatchAuctionOrder, encode_batch_auction_order_wire,
            encode_signed_batch_auction_order,
        };

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let alice = Address::from_bytes([0x11; 32]);
        let bob = Address::from_bytes([0x22; 32]);
        let sponsor = Address::from_bytes([0x33; 32]);
        let ext_owner = Address::from_bytes([0x44; 32]);
        let ext_id = Hash32([0xE1; 32]);
        let commit_id = Hash32([0xC1; 32]);

        let mut state = LedgerState::new();
        for (idx, addr) in [alice, bob, sponsor, ext_owner].into_iter().enumerate() {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: dummy_pk((idx + 1) as u8),
                    state: AccountState::new(
                        Amount::from_credits(100).unwrap(),
                        Amount::from_credits(100).unwrap(),
                    ),
                },
                true,
            );
        }
        state.apply_in_memory(
            WalRecord::RecordExtensionEntry {
                entry: ExtensionRegistryEntry::new(
                    ext_id,
                    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
                    Hash32([0x01; 32]),
                    ext_owner,
                    Amount::from_credits(10).unwrap(),
                ),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::SetStateBondLockWithOwner {
                object_id: commit_id,
                owner: bob,
                locked_bond_bits: 5_000,
            },
            true,
        );

        // 1. `GetFeeMarket4D` is a read-only contract query; all mutating Stage-2 RPCs are contract ops.
        let fm_query = NodeRpcRequest::GetFeeMarket4D {
            account: Some(alice),
            object_id: None,
        };
        assert!(is_contract_request(&fm_query));
        assert!(is_contract_query(&fm_query));
        assert!(!is_contract_operation(&fm_query));

        // 2. `SubmitConsensusTx` wrapping `OP_ATOMIC_BUNDLE` + `PaymasterVoucher` extracts
        //    sponsor, bundle.sender, AND inner operation spenders!
        let inner_burn = NodeRpcRequest::BurnWithReceipt {
            burn_id: id(0x91),
            burner: bob,
            burner_pubkey: dummy_pk(2),
            asset_id: None,
            amount_bits_or_units: 100,
            memo: String::new(),
            fee: Amount::from_bits(100),
            salt: [0; 16],
            signature_bytes: vec![0; 65],
        };
        let bundle = AtomicOpBundle {
            sender: alice,
            nonce: 1,
            expiry_epoch: 100,
            max_fee_bits: 10_000,
            ops: vec![AtomicBundleOp {
                opcode: 0x0001,
                payload: inner_burn.encode(),
            }],
        };
        let bundle_payload =
            crate::bundles::encode_atomic_bundle_payload(&bundle, &dummy_pk(1), &[0xAA; 65])
                .unwrap();
        let consensus_tx_bundle = ConsensusTx {
            version: CONSENSUS_TX_VERSION_V1,
            chain_id_hash: xcr_contracts::consensus_tx::consensus_chain_id_hash(&chain),
            shard_id: 0,
            opcode: OP_ATOMIC_BUNDLE,
            payload: bundle_payload,
            expiry_epoch: xcr_primitives::EpochId(100),
            fee_cap: Amount::from_bits(50_000),
            access_list: None,
            paymaster_voucher: Some(PaymasterVoucher {
                sponsor,
                payer: alice,
                nonce: 1,
                tx_id: id(0x92),
                token_id: Hash32::ZERO,
                max_token_fee: Amount::ZERO,
                max_xcr_fee: Amount::from_bits(50_000),
                expiry_epoch: xcr_primitives::EpochId(100),
                sponsor_sig: vec![0; 65],
            }),
            builder_tip: None,
            extensions: Vec::new(),
        };
        let submit_bundle_ctx = NodeRpcRequest::SubmitConsensusTx {
            tx_bytes: consensus_tx_bundle.encode().unwrap(),
        };
        assert!(is_contract_operation(&submit_bundle_ctx));
        let spenders = explicit_operation_spenders(&chain, &submit_bundle_ctx, &state);
        assert!(spenders.contains(&sponsor));
        assert!(spenders.contains(&alice));
        assert!(spenders.contains(&bob));

        // 3. `SubmitConsensusTx` wrapping `OP_VERIFY_EXTENSION_BATCH` extracts `entry.owner`!
        let ext_sub = ExtensionBatchSubmission {
            extension_id: ext_id,
            batch_nonce: 1,
            prev_state_root: Hash32([0x01; 32]),
            new_state_root: Hash32([0x02; 32]),
            withdrawals: Vec::new(),
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: vec![0xBB; 32],
        };
        let ext_payload =
            crate::extension_rollup::encode_extension_batch_payload(&ext_sub, None).unwrap();
        let consensus_tx_ext = ConsensusTx {
            version: CONSENSUS_TX_VERSION_V1,
            chain_id_hash: xcr_contracts::consensus_tx::consensus_chain_id_hash(&chain),
            shard_id: 0,
            opcode: opcodes::OP_VERIFY_EXTENSION_BATCH,
            payload: ext_payload.clone(),
            expiry_epoch: xcr_primitives::EpochId(100),
            fee_cap: Amount::from_bits(50_000),
            access_list: None,
            paymaster_voucher: None,
            builder_tip: None,
            extensions: Vec::new(),
        };
        let submit_ext_ctx = NodeRpcRequest::SubmitConsensusTx {
            tx_bytes: consensus_tx_ext.encode().unwrap(),
        };
        assert!(explicit_operation_spenders(&chain, &submit_ext_ctx, &state).contains(&ext_owner));

        // 4. Direct Stage-2 RPCs extract exact spenders and classify as contract operations.
        let batch_ord = BatchAuctionOrder {
            order_id: id(0xA1),
            owner: alice,
            is_bid: true,
            limit_price_bits: 100,
            units: 10,
            fee_bits: 1_000,
        };
        let signed_ord_bytes = encode_signed_batch_auction_order(&SignedBatchAuctionOrder {
            order: batch_ord,
            owner_pubkey: dummy_pk(1),
            signature_bytes: vec![0xCC; 65],
        })
        .unwrap();

        let stage2_cases: Vec<(NodeRpcRequest, Address)> = vec![
            (
                NodeRpcRequest::PoolLiquidityWithCurve {
                    is_remove: false,
                    tx_id: id(1),
                    provider: alice,
                    provider_pubkey: dummy_pk(1),
                    asset_id: id(2),
                    xcr_amount: Amount::from_bits(1_000),
                    asset_units_or_lp_shares: 1_000,
                    curve_kind: 1,
                    stableswap_amp: 100,
                    fee: Amount::from_bits(500),
                    salt: [0; 16],
                    signature_bytes: vec![0; 65],
                },
                alice,
            ),
            (
                NodeRpcRequest::SwapStableSwap {
                    tx_id: id(3),
                    trader: bob,
                    trader_pubkey: dummy_pk(2),
                    pool_key: id(2),
                    is_buy_asset: true,
                    amount_in: 500,
                    min_out: 1,
                    fee: Amount::from_bits(500),
                    salt: [0; 16],
                    signature_bytes: vec![0; 65],
                },
                bob,
            ),
            (
                NodeRpcRequest::SubmitBatchAuctionCommit {
                    commit_id,
                    owner: alice,
                    owner_pubkey: dummy_pk(1),
                    asset_id: id(2),
                    commit_wave: 1,
                    ciphertext_hash: id(4),
                    bond_fee: Amount::from_bits(5_000),
                    signature_bytes: vec![0; 65],
                },
                alice,
            ),
            (
                NodeRpcRequest::RevealBatchAuctionOrder {
                    commit_id,
                    asset_id: id(2),
                    auction_id: id(5),
                    reveal_wave: 2,
                    order_bytes: encode_batch_auction_order_wire(&batch_ord).to_vec(),
                    salt: [0; 32],
                },
                bob,
            ),
            (
                NodeRpcRequest::ClearBatchAuction {
                    asset_id: id(2),
                    auction_id: id(5),
                    orders: vec![signed_ord_bytes],
                },
                alice,
            ),
            (
                NodeRpcRequest::SubmitAtomicOpBundle {
                    bundle_bytes: bundle.encode().unwrap(),
                    sender_pubkey: dummy_pk(1),
                    signature_bytes: vec![0; 65],
                },
                bob,
            ),
            (
                NodeRpcRequest::UpsertAgentQuotaPolicy {
                    tx_id: id(6),
                    owner: alice,
                    owner_pubkey: dummy_pk(1),
                    policy_bytes: Vec::new(),
                    fee: Amount::from_bits(500),
                    signature_bytes: vec![0; 65],
                },
                alice,
            ),
            (
                NodeRpcRequest::ExecuteAgentQuotaSpend {
                    tx_id: id(7),
                    owner: bob,
                    agent_pubkey: dummy_pk(2),
                    recipient: alice,
                    amount: Amount::from_bits(100),
                    fee: Amount::from_bits(500),
                    epoch: 1,
                    salt: [0; 16],
                    agent_signature_bytes: vec![0; 65],
                },
                bob,
            ),
            (
                NodeRpcRequest::RegisterMultisigEscapePolicy {
                    account: alice,
                    presented_pubkey: dummy_pk(1),
                    policy_bytes: Vec::new(),
                    fee: Amount::from_bits(500),
                    multisig_sig_bytes: vec![0; 65],
                },
                alice,
            ),
            (
                NodeRpcRequest::RotateMultisigWithEscape {
                    account: bob,
                    previous_pubkey: dummy_pk(2),
                    new_pubkey: dummy_pk(1),
                    generation: 1,
                    effective_epoch: EpochId(1),
                    policy_bytes: Vec::new(),
                    escape_shares_bytes: Vec::new(),
                    new_key_pop_sig: vec![0; 65],
                },
                bob,
            ),
            (
                NodeRpcRequest::RegisterExtensionRollup {
                    entry_bytes: ExtensionRegistryEntry::new(
                        Hash32([0xE2; 32]),
                        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
                        Hash32([0x01; 32]),
                        ext_owner,
                        Amount::from_credits(5).unwrap(),
                    )
                    .encode(),
                    owner_pubkey: dummy_pk(4),
                    fee: Amount::from_bits(500),
                    signature_bytes: vec![0; 65],
                },
                ext_owner,
            ),
            (
                NodeRpcRequest::SubmitExtensionBatchWithDa {
                    submission_bytes: ext_payload,
                    da_commitment_bytes: Vec::new(),
                    matrix_k: None,
                    da_samples_bytes: Vec::new(),
                },
                ext_owner,
            ),
        ];

        for (req, expected_spender) in stage2_cases {
            assert!(is_contract_operation(&req), "must be contract op: {req:?}");
            assert!(
                explicit_operation_spenders(&chain, &req, &state).contains(&expected_spender),
                "missing expected spender {expected_spender:?} for {req:?}"
            );
        }
    }

    #[test]
    fn w1e_cr02_hi13_hi14_and_omr_chunk_ordering_invariants() {
        use xcr_wire_protocol::rpc_vault::VaultDepositWire;

        let chain = NetworkProfile::Mainnet.chain_domain();
        let schedule = xcr_consensus::RuleSchedule::for_network(NetworkProfile::Mainnet);
        let ctx = crate::Ctx::new(schedule.rules_at(EpochId(10)), 1_900_000_000);
        let state = LedgerState::new();
        let alice = Address::from_bytes([0x11; 32]);
        let pk = xcr_crypto::PublicKey {
            scheme: xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([0x22; 32]),
        };

        // 1. `CR-02`: A `SubmitBatchAuctionCommit` with `bond_fee = 100 XCR` MUST report 0
        //    priority fee in `contract_op_fee_bits` and MUST NOT outrank an honest L1 op paying
        //    0.001 XCR non-refundable fee!
        let attacker_commit = NodeRpcRequest::SubmitBatchAuctionCommit {
            commit_id: Hash32([0xA1; 32]),
            owner: alice,
            owner_pubkey: pk,
            asset_id: Hash32([0xA2; 32]),
            commit_wave: 10,
            ciphertext_hash: Hash32([0xA3; 32]),
            bond_fee: Amount::from_credits(100).unwrap(),
            signature_bytes: vec![0xAA; 256],
        };
        assert_eq!(contract_op_fee_bits(&attacker_commit), 0);
        let fm_fee = crate::fee_market::request_explicit_fee_bits(&attacker_commit, &ctx).unwrap();
        assert_eq!(
            fm_fee,
            crate::orders::batch_auction_commit_protocol_fee(256, &ctx).bits()
        );
        assert!(fm_fee < Amount::from_credits(1).unwrap().bits());

        let honest_op = NodeRpcRequest::PlaceOrder {
            order_id: Hash32([0xB1; 32]),
            maker: alice,
            maker_pubkey: pk,
            asset_id: Hash32([0xB2; 32]),
            is_sell_asset: true,
            asset_units: 10,
            price_bits_per_unit: 1_000,
            immediate_or_cancel: false,
            fee: Amount::from_bits(1_000_000_000), // 0.001 XCR non-refundable fee
            salt: [0xBB; 16],
            signature_bytes: vec![0xBB; 256],
        };
        let c_commit = classify_contract_op(&attacker_commit, attacker_commit.encoded_size_hint());
        let c_honest = classify_contract_op(&honest_op, honest_op.encoded_size_hint());
        assert_eq!(c_commit.fee_density_key, 0);
        assert!(c_honest.fee_density_key > 0);

        // 2. `HI-14`: `ReviveArchivedAccount` with `fee = u128::MAX` reports 0 priority fee and
        //    cannot preempt honest L1 ops!
        let attacker_revive = NodeRpcRequest::ReviveArchivedAccount {
            tx_id: Hash32([0xC1; 32]),
            archive_root: Hash32([0xC2; 32]),
            leaf_bytes: vec![0x01; 64],
            inclusion_proof_bytes: vec![0x02; 41],
            key_bundle_bytes: Vec::new(),
            auth_signature_bytes: vec![0x03; 65],
            fee: Amount::from_bits(u128::MAX),
        };
        assert_eq!(contract_op_fee_bits(&attacker_revive), 0);
        assert!(crate::fee_market::request_explicit_fee_bits(&attacker_revive, &ctx).is_none());
        let c_revive = classify_contract_op(&attacker_revive, attacker_revive.encoded_size_hint());
        assert_eq!(c_revive.fee_density_key, 0);

        let ordered = eligible_in_order_for_epoch(
            &[
                EligibleOpMeta {
                    id: Hash32([0x01; 32]),
                    arrival: 1,
                    is_safety: c_commit.is_safety,
                    fee_density_key: c_commit.fee_density_key,
                    market_asset: c_commit.market_asset,
                    is_market_trade: c_commit.is_market_trade,
                },
                EligibleOpMeta {
                    id: Hash32([0x02; 32]),
                    arrival: 2,
                    is_safety: c_revive.is_safety,
                    fee_density_key: c_revive.fee_density_key,
                    market_asset: c_revive.market_asset,
                    is_market_trade: c_revive.is_market_trade,
                },
                EligibleOpMeta {
                    id: Hash32([0x03; 32]),
                    arrival: 3,
                    is_safety: c_honest.is_safety,
                    fee_density_key: c_honest.fee_density_key,
                    market_asset: c_honest.market_asset,
                    is_market_trade: c_honest.is_market_trade,
                },
            ],
            &Hash32::ZERO,
        );
        assert_eq!(
            ordered[0],
            Hash32([0x03; 32]),
            "honest 0.001 XCR op must outrank 100-XCR refundable commit and u128::MAX revive"
        );

        // 3. `HI-13`: `VaultDeposit` MUST be classified as a safety-lane contract operation!
        let vault_dep = NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id: Hash32([0xD1; 32]),
            owner: alice,
            owner_pubkey: pk,
            amount: Amount::from_credits(10).unwrap(),
            timelock_ms: 86_400_000,
            fee: ctx.min_fee,
            salt: [0xDD; 16],
            sig: vec![0xDD; 65],
        });
        assert!(is_safety_contract_op(&vault_dep));

        // 4. W1D OMR chunk RPCs (`SubmitOmrHintChunk` tag 223, `FetchOmrDigestChunk` tag 224) are
        //    non-sealed local node RPCs (not contract operations or queries).
        let omr_submit = NodeRpcRequest::SubmitOmrHintChunk {
            hint_id: Hash32([0xE1; 32]),
            total_bytes: 1_024,
            chunk_index: 0,
            total_chunks: 1,
            k_max: 4,
            params_profile: 0,
            chunk_data: vec![0x42; 64],
        };
        let omr_fetch = NodeRpcRequest::FetchOmrDigestChunk {
            epoch: EpochId(10),
            hint_id: Hash32([0xE1; 32]),
            chunk_index: 0,
        };
        for req in [&omr_submit, &omr_fetch] {
            assert!(!is_contract_request(req));
            assert!(!is_contract_operation(req));
            assert!(!is_contract_query(req));
            assert!(!is_safety_contract_op(req));
            assert_eq!(contract_op_fee_bits(req), 0);
            assert!(explicit_operation_spenders(&chain, req, &state).is_empty());
            assert!(crate::execute(&chain, req, &state, &ctx).is_none());
        }
    }
}
