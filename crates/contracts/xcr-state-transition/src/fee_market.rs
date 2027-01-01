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

//! Multidimensional fee & exact owner-bound locked state-bond accounting (`[C-01]`, `A3-HIGH-07`).
//!
//! Wires [`MultidimensionalFeeMarket`] and [`TxResourceUsage::with_locked_bond_bits`] to
//! [`LedgerState::state_bond_locks`] + [`LedgerState::state_bond_lock_owners`]
//! (`WalRecord::SetStateBondLockWithOwner`) so:
//! 1. Deleting a state object refunds **strictly** the exact bits originally locked on creation
//!    (never the floating current `state_bond_bits_per_entry`), eliminating floating-bond minting.
//! 2. Refunds are strictly authorized to the recorded bond owner (killing third-party bond theft).
//! 3. Fee-bearing requests MUST pay `tx_fee >= quote.fee_bits`.
//! 4. Closing, filling, auto-settling, or pruning contracts returns locked bonds cleanly to their
//!    recorded `owner` (never trapping bonds permanently).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::{MultidimensionalFeeMarket, TxResourceUsage, VerifyComputeClass};
use xcr_crypto::chain_domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{
    ArchiveRecord, ArchivedAccountStub, CLOSED_CONTRACT_RETENTION_SECS, LedgerState, WalRecord,
};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{Ctx, Outcome, debit_balance_checked, execute, reject};

/// Deterministic quote combining multidimensional compute/bandwidth fee and exact locked
/// state-bond delta for one contract operation (`[C-01]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateBondQuote {
    /// Non-refundable wire + compute fee in bits.
    pub fee_bits: u128,
    /// Signed refundable state bond in bits (`> 0` locks on creation; `< 0` refunds strictly the
    /// exact originally locked bits recorded in `state.state_bond_locks`).
    pub bond_delta_bits: i128,
    /// State objects created by this request.
    pub created_objects: Vec<Hash32>,
    /// State objects deleted/closed by this request paired with their exact originally locked
    /// bond bits read from `state.locked_state_bond(&id)`.
    pub deleted_objects: Vec<(Hash32, u128)>,
}

/// Identifies the state objects created vs. deleted/closed by a [`NodeRpcRequest`].
pub fn classify_request_state_objects(req: &NodeRpcRequest) -> (Vec<Hash32>, Vec<Hash32>) {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            classify_request_state_objects(inner)
        }
        NodeRpcRequest::LockHtlc { escrow_id, .. } => (vec![*escrow_id], Vec::new()),
        NodeRpcRequest::ClaimHtlc { escrow_id, .. } | NodeRpcRequest::RefundHtlc { escrow_id } => {
            (Vec::new(), vec![*escrow_id])
        }
        NodeRpcRequest::LockScriptVault { vault_id, .. } => (vec![*vault_id], Vec::new()),
        NodeRpcRequest::SpendScriptVault { vault_id, .. } => (Vec::new(), vec![*vault_id]),
        NodeRpcRequest::CreateDrop { drop_id, .. } => (vec![*drop_id], Vec::new()),
        NodeRpcRequest::ReclaimDrop { drop_id, .. } => (Vec::new(), vec![*drop_id]),
        NodeRpcRequest::CreateHeldPayment { claim_id, .. } => (vec![*claim_id], Vec::new()),
        NodeRpcRequest::ClaimOrReclaimHeldPayment { claim_id, .. } => (Vec::new(), vec![*claim_id]),
        NodeRpcRequest::CreateCancellableSend { send_id, .. } => (vec![*send_id], Vec::new()),
        NodeRpcRequest::CancelCancellableSend { send_id, .. }
        | NodeRpcRequest::CopilotCancelSend { send_id, .. } => (Vec::new(), vec![*send_id]),
        NodeRpcRequest::OpenPayChannel { channel_id, .. } => (vec![*channel_id], Vec::new()),
        NodeRpcRequest::ClosePayChannel { channel_id, .. }
        | NodeRpcRequest::ClosePayChannelSubBit { channel_id, .. }
        | NodeRpcRequest::ReclaimPayChannel { channel_id, .. } => (Vec::new(), vec![*channel_id]),
        NodeRpcRequest::OpenOfflineAllowance { allowance_id, .. } => {
            (vec![*allowance_id], Vec::new())
        }
        NodeRpcRequest::CloseOfflineAllowance { allowance_id } => (Vec::new(), vec![*allowance_id]),
        NodeRpcRequest::CreateGroupPledge {
            group_pledge_id, ..
        }
        | NodeRpcRequest::CreateMilestonePledge {
            group_pledge_id, ..
        } => (vec![*group_pledge_id], Vec::new()),
        NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } => {
            (Vec::new(), vec![*group_pledge_id])
        }
        NodeRpcRequest::PlaceOrder {
            order_id,
            immediate_or_cancel: false,
            ..
        } => (vec![*order_id], Vec::new()),
        NodeRpcRequest::CancelOrder { order_id, .. } => (Vec::new(), vec![*order_id]),
        NodeRpcRequest::CreateRecurringMandate { mandate_id, .. } => {
            (vec![*mandate_id], Vec::new())
        }
        NodeRpcRequest::UndoOrCancelRecurringMandate {
            mandate_id,
            is_cancel: true,
            ..
        } => (Vec::new(), vec![*mandate_id]),
        NodeRpcRequest::IssueToken { asset_id, .. } => (vec![*asset_id], Vec::new()),
        _ => (Vec::new(), Vec::new()),
    }
}

/// Returns the creating account for a state-creating [`NodeRpcRequest`], used to bind
/// `state_bond_lock_owners` strictly to the creator (`A3-HIGH-07`).
fn request_creator_address(req: &NodeRpcRequest) -> Option<Address> {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            request_creator_address(inner)
        }
        NodeRpcRequest::LockHtlc { sender, .. }
        | NodeRpcRequest::CreateHeldPayment { sender, .. }
        | NodeRpcRequest::CreateCancellableSend { sender, .. } => Some(*sender),
        NodeRpcRequest::LockScriptVault { depositor, .. } => Some(*depositor),
        NodeRpcRequest::CreateDrop { creator, .. }
        | NodeRpcRequest::CreateGroupPledge { creator, .. }
        | NodeRpcRequest::CreateMilestonePledge { creator, .. } => Some(*creator),
        NodeRpcRequest::OpenPayChannel { payer, .. }
        | NodeRpcRequest::CreateRecurringMandate { payer, .. } => Some(*payer),
        NodeRpcRequest::OpenOfflineAllowance { owner, .. } => Some(*owner),
        NodeRpcRequest::PlaceOrder { maker, .. } => Some(*maker),
        NodeRpcRequest::IssueToken { issuer, .. } => Some(*issuer),
        _ => None,
    }
}

/// Unwraps any transport retry-cookie / admin-token wrappers around a [`NodeRpcRequest`].
#[inline]
fn unwrap_request(mut req: &NodeRpcRequest) -> &NodeRpcRequest {
    while let NodeRpcRequest::WithCookie { inner, .. }
    | NodeRpcRequest::WithAdminToken { inner, .. } = req
    {
        req = inner;
    }
    req
}

/// Extracts the explicit wire (or protocol-fixed) `fee` in bits from any fee-bearing
/// [`NodeRpcRequest`] so [`execute_with_fee_market`] enforces `tx_fee >= quote.fee_bits` BEFORE
/// running heavy STARK or signature verification (`A3-HIGH-07`, `RA3-MED-01`).
pub(crate) fn request_explicit_fee_bits(req: &NodeRpcRequest, ctx: &Ctx) -> Option<u128> {
    let inner = unwrap_request(req);
    match inner {
        NodeRpcRequest::LockHtlc { fee, .. }
        | NodeRpcRequest::LockScriptVault { fee, .. }
        | NodeRpcRequest::CreateDrop { fee, .. }
        | NodeRpcRequest::CreateHeldPayment { fee, .. }
        | NodeRpcRequest::CreateCancellableSend { fee, .. }
        | NodeRpcRequest::OpenPayChannel { fee, .. }
        | NodeRpcRequest::OpenOfflineAllowance { fee, .. }
        | NodeRpcRequest::CreateGroupPledge { fee, .. }
        | NodeRpcRequest::CreateMilestonePledge { fee, .. }
        | NodeRpcRequest::JoinGroupPledge { fee, .. }
        | NodeRpcRequest::PlaceOrder { fee, .. }
        | NodeRpcRequest::IssueToken { fee, .. }
        | NodeRpcRequest::SendToken { fee, .. }
        | NodeRpcRequest::ConvertingPayment { fee, .. }
        | NodeRpcRequest::ParallelLanePay { fee, .. }
        | NodeRpcRequest::ParallelLanePayV2 { fee, .. }
        | NodeRpcRequest::LaneAdvance { fee, .. }
        | NodeRpcRequest::ExecuteBundle { fee, .. }
        | NodeRpcRequest::RegisterOrTransferHandle { fee, .. }
        | NodeRpcRequest::SponsoredRegisterOrTransferHandle { fee, .. }
        | NodeRpcRequest::ReleaseHandle { fee, .. }
        | NodeRpcRequest::IssueOrTransferDeed { fee, .. }
        | NodeRpcRequest::IssueOrRevokeEndorsement { fee, .. }
        | NodeRpcRequest::CreateRecurringMandate { fee, .. }
        | NodeRpcRequest::PullRecurringMandate { fee, .. }
        | NodeRpcRequest::UndoOrCancelRecurringMandate { fee, .. }
        | NodeRpcRequest::RegisterCopilot { fee, .. }
        | NodeRpcRequest::BurnWithReceipt { fee, .. }
        | NodeRpcRequest::BestPriceSwap { fee, .. }
        | NodeRpcRequest::LocalCurrencyPayment { fee, .. }
        | NodeRpcRequest::PoolLiquidity { fee, .. }
        | NodeRpcRequest::PoolLiquidityWithCurve { fee, .. }
        | NodeRpcRequest::SwapStableSwap { fee, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { fee, .. }
        | NodeRpcRequest::BindTradeKey { fee, .. }
        | NodeRpcRequest::VetoGroupPledge { fee, .. }
        | NodeRpcRequest::AcceptSwapOffer { fee, .. }
        | NodeRpcRequest::CancelSwapOffer { fee, .. }
        | NodeRpcRequest::SubmitEmergencyPoolExit { fee, .. }
        | NodeRpcRequest::ExecuteLimitedKey { fee, .. }
        | NodeRpcRequest::SubmitOmrHint { fee, .. }
        | NodeRpcRequest::UpsertAgentQuotaPolicy { fee, .. }
        | NodeRpcRequest::ExecuteAgentQuotaSpend { fee, .. }
        | NodeRpcRequest::RegisterMultisigEscapePolicy { fee, .. }
        | NodeRpcRequest::RegisterExtensionRollup { fee, .. } => Some(fee.bits()),
        // `CR-02`: Return ONLY the non-refundable weight-scaled protocol fee (capped by `bond_fee`),
        // NEVER the arbitrary refundable state-bond portion of `bond_fee`.
        NodeRpcRequest::SubmitBatchAuctionCommit {
            bond_fee,
            signature_bytes,
            ..
        } => Some(
            crate::orders::batch_auction_commit_protocol_fee(signature_bytes.len(), ctx)
                .bits()
                .min(bond_fee.bits()),
        ),
        NodeRpcRequest::VaultDeposit(w) => Some(w.fee.bits()),
        NodeRpcRequest::VaultQueueWithdrawal(w) => Some(w.fee.bits()),
        NodeRpcRequest::SetLegacySplitPolicy(w) => Some(w.fee.bits()),
        NodeRpcRequest::RegisterEscapeKey(w) => Some(w.fee.bits()),
        NodeRpcRequest::ReplaceEscapeKey(w) => Some(w.fee.bits()),
        NodeRpcRequest::SubmitPriceReport { .. } => Some(
            crate::weight_min_fee(inner, ctx)
                .max(Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS))
                .bits(),
        ),
        NodeRpcRequest::PollAction { .. } => Some(ctx.min_fee.bits()),
        NodeRpcRequest::PqPoolTransact { tx_bytes } => {
            xcr_stark_circuits::pool_tx::PoolTx::from_bytes(tx_bytes).map(|tx| u128::from(tx.fee))
        }
        _ => None,
    }
}

/// Quotes the multidimensional compute/wire fee and exact locked state-bond delta for `req`
/// against `state` (`[C-01]`).
///
/// For state-deleting requests, reads the exact originally locked bits via
/// [`LedgerState::locked_state_bond`] and threads them through
/// [`TxResourceUsage::with_locked_bond_bits`] +
/// [`MultidimensionalFeeMarket::quote_fee_and_locked_bond`] so deletions can NEVER mint XCR by
/// refunding a higher current `state_bond_bits_per_entry`.
pub fn quote_request_with_fee_market(
    market: &MultidimensionalFeeMarket,
    state: &LedgerState,
    req: &NodeRpcRequest,
    verify_class: VerifyComputeClass,
    extra_cu: u64,
) -> StateBondQuote {
    let (created_objects, deleted_ids) = classify_request_state_objects(req);
    let mut deleted_objects = Vec::with_capacity(deleted_ids.len());
    let mut exact_locked_sum = 0u128;
    for id in deleted_ids {
        let locked = state.locked_state_bond(&id);
        exact_locked_sum = exact_locked_sum.saturating_add(locked);
        deleted_objects.push((id, locked));
    }
    let wire_bytes = req.encoded_size_hint() as u64;
    let created_count = i64::try_from(created_objects.len()).unwrap_or(i64::MAX);
    let deleted_count = i64::try_from(deleted_objects.len()).unwrap_or(i64::MAX);
    let net_state_delta = created_count.saturating_sub(deleted_count);
    let usage =
        TxResourceUsage::for_verify_class(wire_bytes, verify_class, extra_cu, net_state_delta)
            .with_locked_bond_bits(exact_locked_sum);
    let (fee_bits, bond_delta_bits) = market.quote_fee_and_locked_bond(usage, exact_locked_sum);
    StateBondQuote {
        fee_bits,
        bond_delta_bits,
        created_objects,
        deleted_objects,
    }
}

/// Deterministic `tx_id` for a state-bond lock/release balance adjustment record.
pub fn state_bond_adjustment_tx_id(
    chain: &ChainDomain,
    object_id: &Hash32,
    is_lock: bool,
) -> Hash32 {
    chain_domain_hash(
        "XCR.FEE_MARKET.STATE_BOND.V1",
        chain,
        &[object_id.as_bytes(), &[u8::from(is_lock)]],
    )
}

/// Executes `req` under `market`, enforcing `tx_fee >= quote.fee_bits`, atomically emitting
/// owner-bound [`WalRecord::SetStateBondLockWithOwner`] records on state creation, and releasing
/// strictly the exact originally locked bond to its recorded owner on state deletion
/// (`[C-01]`, `A3-HIGH-07`).
///
/// Rejects any third-party attempt to claim another account's locked state bond, and skips any
/// bond already released directly inside the inner handler's WAL records (preventing double
/// refunds).
#[allow(clippy::too_many_arguments)]
pub fn execute_with_fee_market(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    payer: &Address,
    market: &MultidimensionalFeeMarket,
    verify_class: VerifyComputeClass,
    extra_cu: u64,
    state: &LedgerState,
    ctx: &Ctx,
) -> Option<Outcome> {
    let quote = quote_request_with_fee_market(market, state, req, verify_class, extra_cu);
    let primary_id = quote
        .created_objects
        .first()
        .copied()
        .or_else(|| quote.deleted_objects.first().map(|(id, _)| *id))
        .unwrap_or(Hash32::ZERO);

    // `A3-HIGH-07` + `RA3-MED-01`: Enforce multidimensional fee market quote on fee-bearing
    // requests BEFORE executing heavy STARK/signature checks.
    if let Some(tx_fee_bits) = request_explicit_fee_bits(req, ctx)
        && tx_fee_bits < quote.fee_bits
    {
        return Some(reject(
            state,
            primary_id,
            "transaction fee below multidimensional fee market quote",
        ));
    }

    // `A3-HIGH-07` + `RA3-HIGH-05`: Enforce creator ownership on creation, and require every
    // locked state bond to have a recorded owner on deletion. Multi-party state-closing ops
    // (`ClaimHtlc`, `SpendScriptVault`, `CopilotCancelSend`, `ClaimOrReclaimHeldPayment`,
    // `ClosePayChannel`, `FinalizeGroupPledge`, etc.) may be submitted by a counterparty (`payer
    // != bond_owner`): security against bond theft is enforced strictly by refunding every
    // released bond EXCLUSIVELY to its recorded `bond_owner` (never `payer`).
    if quote.bond_delta_bits > 0
        && !quote.created_objects.is_empty()
        && let Some(creator) = request_creator_address(req)
        && *payer != creator
    {
        return Some(reject(
            state,
            quote.created_objects[0],
            "state bond payer must match creating account",
        ));
    }
    if quote.bond_delta_bits < 0 && !quote.deleted_objects.is_empty() {
        for &(obj_id, locked) in &quote.deleted_objects {
            if locked == 0 {
                continue;
            }
            if state.state_bond_lock_owner(&obj_id).is_none() {
                return Some(reject(
                    state,
                    obj_id,
                    "state bond lock has no recorded owner; refusing unowned release",
                ));
            }
        }
    }

    let mut outcome = execute(chain, req, state, ctx)?;
    let Outcome::Write(ref mut change) = outcome else {
        return Some(outcome);
    };

    // Enforce `paid_fee >= quote.fee_bits` for any fee-bearing execution (covers implicit-fee ops
    // such as `SpendScriptVault`).
    if !change.fees.is_empty() {
        let Some(paid_fee_bits) = change
            .fees
            .iter()
            .try_fold(0u128, |acc, f| acc.checked_add(f.total.bits()))
        else {
            return Some(reject(state, primary_id, "fee total overflow"));
        };
        if paid_fee_bits < quote.fee_bits {
            return Some(reject(
                state,
                primary_id,
                "paid fee below multidimensional fee market quote",
            ));
        }
    }

    // Collect post-execution account balances and any already-released bond IDs produced by the
    // inner handler without cloning state.
    let mut post_balances: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut post_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let mut already_released: Vec<Hash32> = Vec::new();
    for rec in &change.records {
        for &(addr, bal) in rec.account_updates() {
            post_balances.insert(addr, bal);
        }
        match rec {
            WalRecord::UpsertAccount {
                address, state: st, ..
            } => {
                post_balances.insert(*address, st.balance);
            }
            WalRecord::Archive(ArchiveRecord::Snapshot { stubs, .. }) => {
                for &(addr, stub) in stubs {
                    post_stubs.insert(addr, stub);
                }
            }
            WalRecord::SetStateBondLock {
                object_id,
                locked_bond_bits: 0,
            }
            | WalRecord::SetStateBondLockWithOwner {
                object_id,
                locked_bond_bits: 0,
                ..
            } => {
                already_released.push(*object_id);
            }
            WalRecord::PublishKeyBundle { .. }
            | WalRecord::RecordFastFinality { .. }
            | WalRecord::OpenSeal { .. }
            | WalRecord::RecordSealCompute { .. }
            | WalRecord::RestoreReleaseHandover { .. }
            | WalRecord::SetPqPoolFastState { .. }
            | WalRecord::SetSignalTally { .. }
            | WalRecord::SetHolderTally { .. }
            | WalRecord::SetTrailingFeeEms { .. }
            | WalRecord::RecordEpochSettlement { .. }
            | WalRecord::UpsertVault { .. }
            | WalRecord::ClaimStealthUtxo { .. }
            | WalRecord::KeepStealthRemainder { .. }
            | WalRecord::UpsertHtlc { .. }
            | WalRecord::UpsertPayChan { .. }
            | WalRecord::SettleCheck { .. }
            | WalRecord::UpsertScriptVault { .. }
            | WalRecord::UpsertSessionState { .. }
            | WalRecord::UpsertToken { .. }
            | WalRecord::UpsertGroupPledge { .. }
            | WalRecord::UpsertOrderBook { .. }
            | WalRecord::UpsertHandle { .. }
            | WalRecord::ReleaseHandle { .. }
            | WalRecord::UpsertLaneOrBundle { .. }
            | WalRecord::UpsertDeedOrEndorsement { .. }
            | WalRecord::UpsertGovOrShield { .. }
            | WalRecord::UpsertLiquidityPool { .. }
            | WalRecord::UpsertPriceOrFreeTransfer { .. }
            | WalRecord::UpsertHeldFundsOrBurn { .. }
            | WalRecord::UpsertRestrictedKey { .. }
            | WalRecord::UpsertTradeKey { .. }
            | WalRecord::UpsertPqPool { .. }
            | WalRecord::RecordSpentNullifiers { .. }
            | WalRecord::UpsertOfflineAllowance { .. }
            | WalRecord::UpsertGuardianKey { .. }
            | WalRecord::UpsertLimitedKeyLimits { .. }
            | WalRecord::LimitedKeySpendNote(_)
            | WalRecord::UpsertCancellableSend { .. }
            | WalRecord::UpsertCopilot { .. }
            | WalRecord::UpsertMilestonePledge { .. }
            | WalRecord::UpsertLegacyState { .. }
            | WalRecord::UpsertEstateEscrow { .. }
            | WalRecord::SetKeyRecord { .. }
            | WalRecord::UpsertVaultState { .. }
            | WalRecord::Archive(
                ArchiveRecord::Archive { .. }
                | ArchiveRecord::Revive { .. }
                | ArchiveRecord::StateSnapshot { .. },
            )
            | WalRecord::UpsertRecurringMandate { .. }
            | WalRecord::SetWorkRate { .. }
            | WalRecord::SetForwardingPhi { .. }
            | WalRecord::SnapshotPqPool { .. }
            | WalRecord::RecordPayoutRoot { .. }
            | WalRecord::RecordArchivedBatchRoot { .. }
            | WalRecord::RecordExtensionEntry { .. }
            | WalRecord::RecordHolderTallyRoot { .. }
            | WalRecord::UpsertSwapOffer { .. }
            | WalRecord::RemoveSwapOffer { .. }
            | WalRecord::SetExtensionLocked { .. }
            | WalRecord::SetPqPoolMeta { .. }
            | WalRecord::UpsertLiquidityPoolV2 { .. }
            | WalRecord::SetStateBondLock { .. }
            | WalRecord::SetCompactedLegacies { .. }
            | WalRecord::SetEpochDifficulty { .. }
            | WalRecord::SetLaneFeeMarket { .. }
            | WalRecord::RestoreFinalizedTxOrder { .. }
            | WalRecord::RecordPqPoolEraNullifiers { .. }
            | WalRecord::SetDustSweptDripped { .. }
            | WalRecord::SetPqPoolSunset { .. }
            | WalRecord::SetPqPoolBackupFrontier384 { .. }
            | WalRecord::SetRevivedAccountNonces { .. }
            | WalRecord::ArchiveRootOnly { .. }
            | WalRecord::ReviveRootOnly { .. }
            | WalRecord::SetStateBondLockWithOwner { .. }
            | WalRecord::UpsertAgentQuotaPolicy { .. }
            | WalRecord::RecordAgentQuotaSpend { .. }
            | WalRecord::SetHolderProposalSnapshot { .. }
            | WalRecord::SetCrossShardLocked { .. }
            | WalRecord::RecordHolderSignal { .. }
            | WalRecord::SetPqPoolLiveRoot { .. }
            | WalRecord::CompactSettledLegacy { .. }
            | WalRecord::PruneFreeTransfersBeforeDay { .. }
            | WalRecord::CompactRetiredEra { .. }
            | WalRecord::SetPqPoolCleanFrontier { .. }
            | WalRecord::AppendPqPoolFastFrozen { .. } => {}
        }
    }
    let post_payer_bal = post_balances
        .get(payer)
        .copied()
        .or_else(|| state.accounts.get(payer).map(|a| a.state.balance));

    // `RA3-HIGH-06`: For `PlaceOrder`, ONLY emit `SetStateBondLockWithOwner` when the inner
    // handler actually inserted an open (`!closed && remaining_units > 0`) `StoredOrder` with
    // `order_id` into `UpsertOrderBook::order_updates` (prevents permanently trapped state bonds
    // on immediately-filled crossing limit orders).
    let is_place_order = matches!(unwrap_request(req), NodeRpcRequest::PlaceOrder { .. });
    let effective_created_objects: Vec<Hash32> = if is_place_order {
        quote
            .created_objects
            .iter()
            .copied()
            .filter(|oid| {
                change.records.iter().any(|rec| {
                    matches!(
                        rec,
                        WalRecord::UpsertOrderBook { order_updates, .. }
                            if order_updates.iter().any(|o| {
                                o.order_id == *oid && !o.closed && o.remaining_units > 0
                            })
                    )
                })
            })
            .collect()
    } else {
        quote.created_objects.clone()
    };

    if quote.bond_delta_bits > 0 && !effective_created_objects.is_empty() {
        let total_lock = quote.bond_delta_bits as u128;
        let lock_amt = Amount::from_bits(total_lock);
        let Some(cur_bal) = post_payer_bal else {
            return Some(reject(
                state,
                effective_created_objects[0],
                "bond payer Pocket not found",
            ));
        };
        let Some(next_bal) = cur_bal.checked_sub(lock_amt) else {
            return Some(reject(
                state,
                effective_created_objects[0],
                "insufficient balance for state rent bond",
            ));
        };
        // Enforce payer daily_limit against net pre-exec debit.
        if let Some(pre_bal) = state.accounts.get(payer).map(|a| a.state.balance)
            && let Some(net_debit) = pre_bal.checked_sub(next_bal)
            && !net_debit.is_zero()
            && let Err(err) = debit_balance_checked(state, payer, net_debit)
        {
            return Some(reject(state, effective_created_objects[0], err));
        }
        let n = effective_created_objects.len() as u128;
        let per_obj = total_lock / n;
        let rem = total_lock % n;
        let adj_tx_id = state_bond_adjustment_tx_id(chain, &effective_created_objects[0], true);
        if state.spent_nullifiers.contains(&adj_tx_id) {
            return Some(reject(
                state,
                effective_created_objects[0],
                "state bond lock already recorded",
            ));
        }
        for (i, &obj_id) in effective_created_objects.iter().enumerate() {
            let obj_bond = per_obj.saturating_add(if i == 0 { rem } else { 0 });
            if obj_bond > 0 {
                change.records.push(WalRecord::SetStateBondLockWithOwner {
                    object_id: obj_id,
                    owner: *payer,
                    locked_bond_bits: obj_bond,
                });
            }
        }
        change.records.push(WalRecord::UpsertLaneOrBundle {
            tx_id: adj_tx_id,
            lane_update: None,
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: vec![(*payer, next_bal)],
            fee_burned: Amount::ZERO,
        });
    } else if quote.bond_delta_bits < 0 && !quote.deleted_objects.is_empty() {
        // `DA-P4-MED-01`: Only refund a state bond when the underlying object was actually closed:
        // partial `ClosePayChannel` (`close_channel == false`) and multi-batch
        // `FinalizeGroupPledge` (`status == 0`) leave the object live on-chain.
        let inner_req = unwrap_request(req);
        let mut exact_refund = 0u128;
        let mut released_entries: Vec<(Hash32, Address)> = Vec::new();
        for &(obj_id, locked) in &quote.deleted_objects {
            if locked == 0 || already_released.contains(&obj_id) {
                continue;
            }
            let actually_closed = match inner_req {
                NodeRpcRequest::ClosePayChannel { .. }
                | NodeRpcRequest::ClosePayChannelSubBit { .. } => {
                    change.records.iter().any(|rec| {
                        matches!(
                            rec,
                            WalRecord::UpsertPayChan { channel, .. }
                                if channel.channel_id == obj_id && channel.closed
                        )
                    })
                }
                NodeRpcRequest::FinalizeGroupPledge { .. } => change.records.iter().any(|rec| {
                    matches!(
                        rec,
                        WalRecord::UpsertGroupPledge { group_pledge, .. }
                            if group_pledge.group_pledge_id == obj_id && group_pledge.status != 0
                    )
                }),
                _ => true,
            };
            if !actually_closed {
                continue;
            }
            let Some(bond_owner) = state.state_bond_lock_owner(&obj_id) else {
                return Some(reject(
                    state,
                    obj_id,
                    "state bond lock has no recorded owner; refusing unowned release",
                ));
            };
            exact_refund = exact_refund.saturating_add(locked);
            released_entries.push((obj_id, bond_owner));
        }
        let capped_refund = exact_refund.min(quote.bond_delta_bits.unsigned_abs());
        if capped_refund > 0 && !released_entries.is_empty() {
            let first_id = released_entries[0].0;
            let adj_tx_id = state_bond_adjustment_tx_id(chain, &first_id, false);
            if state.spent_nullifiers.contains(&adj_tx_id) {
                return Some(reject(
                    state,
                    first_id,
                    "state bond release already recorded",
                ));
            }
            let mut touched_accounts: BTreeMap<Address, Amount> = BTreeMap::new();
            let mut touched_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
            let mut remaining = capped_refund;
            for &(obj_id, bond_owner) in &released_entries {
                let locked = state.locked_state_bond(&obj_id).min(remaining);
                remaining = remaining.saturating_sub(locked);
                if locked > 0 {
                    if let Err(err) = credit_account_or_archived(
                        state,
                        &mut post_balances,
                        &mut post_stubs,
                        &bond_owner,
                        Amount::from_bits(locked),
                    ) {
                        return Some(reject(state, obj_id, err));
                    }
                    if let Some(&b) = post_balances.get(&bond_owner) {
                        touched_accounts.insert(bond_owner, b);
                    }
                    if let Some(&s) = post_stubs.get(&bond_owner) {
                        touched_stubs.insert(bond_owner, s);
                    }
                }
                change.records.push(WalRecord::SetStateBondLockWithOwner {
                    object_id: obj_id,
                    owner: bond_owner,
                    locked_bond_bits: 0,
                });
            }
            change.records.push(WalRecord::UpsertLaneOrBundle {
                tx_id: adj_tx_id,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: touched_accounts.into_iter().collect(),
                fee_burned: Amount::ZERO,
            });
            change.records.extend(archive_stub_record(touched_stubs));
        }
    }

    Some(outcome)
}

/// Directly records an owner-bound state-bond lock in `state` via
/// [`LedgerState::lock_state_bond_with_owner_mem`] (`[C-01]`, `A3-HIGH-07`).
#[inline]
pub fn lock_state_bond_with_owner_direct(
    state: &mut LedgerState,
    object_id: Hash32,
    owner: Address,
    locked_bond_bits: u128,
    update_acc: bool,
) -> u128 {
    state.lock_state_bond_with_owner_mem(object_id, owner, locked_bond_bits, update_acc)
}

/// Directly records a state-bond lock in `state` via [`LedgerState::lock_state_bond_mem`] (`[C-01]`).
#[inline]
pub fn lock_state_bond_direct(
    state: &mut LedgerState,
    object_id: Hash32,
    locked_bond_bits: u128,
    update_acc: bool,
) -> u128 {
    state.lock_state_bond_mem(object_id, locked_bond_bits, update_acc)
}

/// Directly releases a state-bond lock in `state` via [`LedgerState::release_state_bond_mem`],
/// returning strictly the exact originally locked amount in bits (`[C-01]`).
#[inline]
pub fn release_state_bond_direct(
    state: &mut LedgerState,
    object_id: &Hash32,
    update_acc: bool,
) -> u128 {
    state.release_state_bond_mem(object_id, update_acc)
}

/// Refunds any owner-bound locked state bonds belonging to closed contracts that are eligible for
/// pruning at `(now_unix, htlc_preimage_grace_secs)`, then invokes
/// [`LedgerState::prune_closed_contracts`] so pruning NEVER traps state bonds permanently
/// (`A3-HIGH-07`).
///
/// Returns `(evicted_contract_entries, total_refunded_bond_bits)`.
pub fn prune_closed_contracts_with_bond_refunds(
    state: &mut LedgerState,
    now_unix: u64,
    htlc_preimage_grace_secs: u64,
) -> (usize, u128) {
    let mut prunable_ids: Vec<Hash32> = Vec::new();
    for (&id, h) in &state.htlcs {
        if h.status != 0 && now_unix >= h.expiry_unix.saturating_add(htlc_preimage_grace_secs) {
            prunable_ids.push(id);
        }
    }
    for (&id, ch) in &state.pay_channels {
        if ch.closed
            && now_unix
                >= ch
                    .expiry_unix
                    .saturating_add(CLOSED_CONTRACT_RETENTION_SECS)
        {
            prunable_ids.push(id);
        }
    }
    for (&id, sv) in &state.script_vaults {
        if sv.spent {
            prunable_ids.push(id);
        }
    }
    for (&id, gp) in &state.group_pledges {
        if gp.status != 0
            && now_unix
                >= gp
                    .deadline_unix
                    .saturating_add(CLOSED_CONTRACT_RETENTION_SECS)
        {
            prunable_ids.push(id);
        }
    }
    for (&id, mp) in &state.milestone_pledges {
        if mp.status != 0
            && now_unix
                >= mp
                    .deadline_unix
                    .saturating_add(CLOSED_CONTRACT_RETENTION_SECS)
        {
            prunable_ids.push(id);
        }
    }
    for (&id, ord) in &state.book_orders {
        if ord.closed || ord.remaining_units == 0 {
            prunable_ids.push(id);
        }
    }
    for (&id, d) in &state.drops {
        if d.remaining_claims == 0 {
            prunable_ids.push(id);
        }
    }
    for (&id, hp) in &state.held_payments {
        if hp.closed {
            prunable_ids.push(id);
        }
    }
    for (&id, cs) in &state.cancellable_sends {
        if cs.status != 0 {
            prunable_ids.push(id);
        }
    }
    for (&id, oa) in &state.offline_allowances {
        if oa.closed {
            prunable_ids.push(id);
        }
    }
    for (&id, rm) in &state.recurring_mandates {
        if rm.closed {
            prunable_ids.push(id);
        }
    }

    let mut total_refunded_bits = 0u128;
    for obj_id in prunable_ids {
        let Some((owner, bond_bits)) = state.locked_state_bond_with_owner(&obj_id) else {
            continue;
        };
        if bond_bits == 0 {
            continue;
        }
        let amt = Amount::from_bits(bond_bits);
        if let Some(existing) = state.accounts.get(&owner).cloned() {
            let Some(next_bal) = existing.state.balance.checked_add(amt) else {
                continue;
            };
            let mut next_state = existing.state;
            next_state.balance = next_bal;
            state.apply_in_memory(
                WalRecord::SetStateBondLockWithOwner {
                    object_id: obj_id,
                    owner,
                    locked_bond_bits: 0,
                },
                true,
            );
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: owner,
                    public_key: existing.public_key,
                    state: next_state,
                },
                true,
            );
            total_refunded_bits = total_refunded_bits.saturating_add(bond_bits);
        } else if let Some(mut stub) = state.archived_stubs.get(&owner).copied() {
            let Some(next_archived) = stub.archived_bits.checked_add(bond_bits) else {
                continue;
            };
            stub.archived_bits = next_archived;
            state.apply_in_memory(
                WalRecord::SetStateBondLockWithOwner {
                    object_id: obj_id,
                    owner,
                    locked_bond_bits: 0,
                },
                true,
            );
            state.apply_in_memory(
                WalRecord::Archive(ArchiveRecord::Snapshot {
                    roots: Vec::new(),
                    stubs: vec![(owner, stub)],
                }),
                true,
            );
            total_refunded_bits = total_refunded_bits.saturating_add(bond_bits);
        }
    }

    let evicted = state.prune_closed_contracts(now_unix, htlc_preimage_grace_secs);
    (evicted, total_refunded_bits)
}

#[cfg(test)]
mod ra3_fee_market_tests {
    use super::*;
    use alloc::string::ToString;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::htlc::sign_htlc_lock;
    use xcr_contracts::keys::account_keypair;
    use xcr_contracts::order_book::LimitOrder;
    use xcr_primitives::{AccountState, EpochId};
    use xcr_state::StoredToken;
    use xcr_wire_protocol::rpc::NodeRpcResponse;
    use xcr_wire_protocol::rpc_inheritance::LegacySetPolicyWire;
    use xcr_wire_protocol::rpc_key_rotation::{
        EscapeKeyRegistrationWire, EscapeKeyReplacementWire,
    };
    use xcr_wire_protocol::rpc_vault::{VaultDepositWire, VaultQueueWire};

    #[test]
    fn ra3_high05_high06_med01_multi_party_claim_crossing_order_no_trap_and_complete_fee_gate() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        let s_alice = [0xD1; 32];
        let s_bob = [0xD2; 32];
        let alice = account_keypair(&s_alice);
        let bob = account_keypair(&s_bob);

        let mut state = LedgerState::new();
        let bal = Amount::from_credits(100).unwrap();
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }
        let market = MultidimensionalFeeMarket {
            state_bond_bits_per_entry: 500_000,
            ..Default::default()
        };

        // 1. `RA3-HIGH-05`: Alice locks a bonded HTLC, then Bob (counterparty `payer != bond_owner`)
        //    claims it! Bob receives `htlc_amt` and Alice receives the exact 500_000 bond refund.
        let preimage = [0x6A; 32];
        let hashlock = Hash32(xcr_crypto::sha256(&preimage));
        let htlc_amt = Amount::from_credits(5).unwrap();
        let fee = Amount::from_credits(1).unwrap();
        let (sender, sender_pk, escrow_id, sig) = sign_htlc_lock(
            &chain,
            &s_alice,
            &bob.address(),
            htlc_amt,
            fee,
            &hashlock,
            ctx.now_unix + 3_600,
            [0x11; 16],
        );
        let lock_req = NodeRpcRequest::LockHtlc {
            escrow_id,
            sender,
            sender_pubkey: sender_pk,
            recipient: bob.address(),
            amount: htlc_amt,
            fee,
            hashlock,
            expiry_unix: ctx.now_unix + 3_600,
            salt: [0x11; 16],
            signature_bytes: sig,
        };
        let Outcome::Write(lock_ch) = execute_with_fee_market(
            &chain,
            &lock_req,
            &alice.address(),
            &market,
            VerifyComputeClass::HybridMlDsa65,
            0,
            &state,
            &ctx,
        )
        .unwrap() else {
            panic!("bonded LockHtlc must succeed");
        };
        for r in lock_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.locked_state_bond(&escrow_id), 500_000);
        assert_eq!(
            state.state_bond_lock_owner(&escrow_id),
            Some(alice.address())
        );

        let alice_after_lock = state.accounts[&alice.address()].state.balance;
        let bob_before_claim = state.accounts[&bob.address()].state.balance;
        let claim_req = NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        };
        let Outcome::Write(claim_ch) = execute_with_fee_market(
            &chain,
            &claim_req,
            &bob.address(),
            &market,
            VerifyComputeClass::HybridMlDsa65,
            0,
            &state,
            &ctx,
        )
        .unwrap() else {
            panic!("Bob must be allowed to ClaimHtlc on Alice's bonded HTLC");
        };
        for r in claim_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.locked_state_bond(&escrow_id), 0);
        assert_eq!(
            state.accounts[&bob.address()].state.balance,
            bob_before_claim.checked_add(htlc_amt).unwrap(),
            "Bob receives strictly htlc_amt, never Alice's state bond"
        );
        assert_eq!(
            state.accounts[&alice.address()].state.balance,
            alice_after_lock
                .checked_add(Amount::from_bits(500_000))
                .unwrap(),
            "Alice receives her exact 500_000 locked bond back"
        );

        // 2. `RA3-HIGH-06`: Immediately-filled crossing `PlaceOrder` (`immediate_or_cancel: false`)
        //    MUST NOT emit `SetStateBondLockWithOwner` or trap a state bond!
        let asset_id = Hash32([0x7E; 32]);
        state.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: Hash32([0x7F; 32]),
                asset: Some(StoredToken {
                    asset_id,
                    issuer: alice.address(),
                    ticker: "TST".to_string(),
                    total_supply: 100,
                    decimals: 0,
                }),
                balance_updates: vec![(alice.address(), asset_id, 50)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        // Alice places a resting ask for 10 units @ 5_000 bits -> locks a bond.
        let ask = LimitOrder::sign_new(
            &chain, &s_alice, asset_id, true, 10, 5_000, false, fee, [0x21; 16],
        )
        .unwrap();
        let ask_req = NodeRpcRequest::PlaceOrder {
            order_id: ask.order_id,
            maker: ask.maker,
            maker_pubkey: ask.maker_pubkey,
            asset_id,
            is_sell_asset: true,
            asset_units: 10,
            price_bits_per_unit: 5_000,
            immediate_or_cancel: false,
            fee,
            salt: [0x21; 16],
            signature_bytes: ask.signature_bytes,
        };
        let Outcome::Write(ask_ch) = execute_with_fee_market(
            &chain,
            &ask_req,
            &alice.address(),
            &market,
            VerifyComputeClass::HybridMlDsa65,
            0,
            &state,
            &ctx,
        )
        .unwrap() else {
            panic!("resting ask must succeed");
        };
        for r in ask_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.locked_state_bond(&ask.order_id), 500_000);

        // Bob places a crossing bid for 10 units @ 5_000 bits (`immediate_or_cancel: false`):
        // fills 100% immediately with ZERO resting order created -> MUST lock 0 bond!
        let bid = LimitOrder::sign_new(
            &chain, &s_bob, asset_id, false, 10, 5_000, false, fee, [0x22; 16],
        )
        .unwrap();
        let bid_req = NodeRpcRequest::PlaceOrder {
            order_id: bid.order_id,
            maker: bid.maker,
            maker_pubkey: bid.maker_pubkey,
            asset_id,
            is_sell_asset: false,
            asset_units: 10,
            price_bits_per_unit: 5_000,
            immediate_or_cancel: false,
            fee,
            salt: [0x22; 16],
            signature_bytes: bid.signature_bytes,
        };
        let bob_before_bid = state.accounts[&bob.address()].state.balance;
        let Outcome::Write(bid_ch) = execute_with_fee_market(
            &chain,
            &bid_req,
            &bob.address(),
            &market,
            VerifyComputeClass::HybridMlDsa65,
            0,
            &state,
            &ctx,
        )
        .unwrap() else {
            panic!("crossing bid must succeed");
        };
        assert!(
            !bid_ch.records.iter().any(|r| matches!(
                r,
                WalRecord::SetStateBondLockWithOwner {
                    object_id,
                    locked_bond_bits,
                    ..
                } if *object_id == bid.order_id && *locked_bond_bits > 0
            )),
            "immediately-filled crossing PlaceOrder must NOT emit a non-zero state bond lock"
        );
        for r in bid_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.locked_state_bond(&bid.order_id), 0);
        assert_eq!(
            state.accounts[&bob.address()].state.balance,
            bob_before_bid
                .checked_sub(fee)
                .unwrap()
                .checked_sub(Amount::from_bits(50_000))
                .unwrap(),
            "Bob must NOT have a trapped state bond debited on an immediately-filled order"
        );

        // 3. `RA3-MED-01`: Verify ALL newly covered fee-bearing ops extract explicit fee bits
        //    and fail `execute_with_fee_market` BEFORE heavy STARK/signature verification!
        let pk = alice.public_key();
        let addr = alice.address();
        let zero = Amount::ZERO;
        let covered_reqs: Vec<NodeRpcRequest> = vec![
            NodeRpcRequest::AcceptSwapOffer {
                offer_id: Hash32([1; 32]),
                taker: addr,
                taker_pubkey: pk,
                fee: zero,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::CancelSwapOffer {
                offer_id: Hash32([2; 32]),
                maker: addr,
                maker_pubkey: pk,
                fee: zero,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::SubmitPriceReport {
                tx_id: Hash32([3; 32]),
                reporter: addr,
                reporter_pubkey: pk,
                feed_id: "XCR-USD".to_string(),
                price_micros: 1_000_000,
                timestamp_unix: ctx.now_unix,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::PollAction {
                kind: 0,
                tx_id: Hash32([4; 32]),
                actor: addr,
                actor_pubkey: pk,
                target_id: Hash32::ZERO,
                title: "t".to_string(),
                param_key: "k".to_string(),
                param_value: 1,
                deadline_unix: ctx.now_unix + 600,
                choice: 0,
                salt: [0; 16],
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::SubmitEmergencyPoolExit {
                tx_id: Hash32([5; 32]),
                proof_suite_id: 0x03,
                era: 0,
                note_position: 0,
                nullifier: Hash32([6; 32]),
                recipient: addr,
                amount: Amount::from_bits(1_000),
                fee: zero,
                exit_proof_bytes: vec![0xAA; 64],
            },
            NodeRpcRequest::VaultDeposit(VaultDepositWire {
                tx_id: Hash32([7; 32]),
                owner: addr,
                owner_pubkey: pk,
                amount: Amount::from_bits(100),
                timelock_ms: 86_400_000,
                fee: zero,
                salt: [0; 16],
                sig: Vec::new(),
            }),
            NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
                tx_id: Hash32([8; 32]),
                owner: addr,
                owner_pubkey: pk,
                amount: Amount::from_bits(100),
                destination: addr,
                fee: zero,
                salt: [0; 16],
                sig: Vec::new(),
            }),
            NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
                tx_id: Hash32([9; 32]),
                owner: addr,
                owner_pubkey: pk,
                clear: true,
                policy: None,
                fee: zero,
                salt: [0; 16],
                sig: Vec::new(),
            }),
            NodeRpcRequest::RegisterEscapeKey(EscapeKeyRegistrationWire {
                tx_id: Hash32([10; 32]),
                account: addr,
                pubkey: pk,
                escape_root: Hash32([11; 32]),
                fee: zero,
                escape_signed_only: false,
                sig: Vec::new(),
            }),
            NodeRpcRequest::ReplaceEscapeKey(EscapeKeyReplacementWire {
                tx_id: Hash32([12; 32]),
                account: addr,
                old_escape_root: Hash32([11; 32]),
                new_escape_root: Hash32([13; 32]),
                fee: zero,
                escape_sig_slot: 0,
                escape_sig: Vec::new(),
            }),
            NodeRpcRequest::SponsoredRegisterOrTransferHandle {
                is_transfer: false,
                tx_id: Hash32([14; 32]),
                normalized_name: "alice".to_string(),
                actor: addr,
                actor_pubkey: pk,
                target_owner: addr,
                stealth_uri: alloc::string::String::new(),
                fee: zero,
                salt: [0; 16],
                signature_bytes: Vec::new(),
                sponsor_voucher_bytes: vec![0; 16],
            },
        ];
        // Spike compute price so even `SubmitPriceReport` / `PollAction` default fees are underpaid.
        let mut expensive_market = market;
        expensive_market.compute_unit_price_bits = 1_000_000;
        for req in &covered_reqs {
            assert!(
                request_explicit_fee_bits(req, &ctx).is_some(),
                "request_explicit_fee_bits must cover {req:?}"
            );
            let out = execute_with_fee_market(
                &chain,
                req,
                &addr,
                &expensive_market,
                VerifyComputeClass::HybridMlDsa65,
                0,
                &state,
                &ctx,
            )
            .expect("underpaid fee-bearing op must return rejection before inner dispatch");
            assert!(
                matches!(
                    out,
                    Outcome::Answer(NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        ref message,
                        ..
                    }) if message.contains("fee market quote")
                ),
                "underpaid op must be rejected by fee market quote before heavy work: {out:?}"
            );
        }
    }
}
