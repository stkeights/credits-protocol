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

//! Canonical [`ConsensusTx`] envelope validation and opcode dispatch.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: `NodeRpcRequest` payload decoding, `weight_min_fee()`, and
//!   `LedgerState::resolve_account_ref` resolution for `BuilderTip::recipient` (`[E-03]`:
//!   canonical 32-byte addresses only; `AccountRef::Index` retired in consensus) are
//!   consensus-critical; any unilateral edit forks mainnet.
//!
//! Enforces envelope version, `chain_id_hash`, `shard_id`, `expiry_epoch`, `fee_cap`, `E-01`
//! [`AccessList`] validation with the `15%` compute-fee discount, `G-02` [`BuilderTip`] resolution
//! and settlement (both sponsored and self-paid), and `F-03`
//! [`xcr_contracts::fee_sponsorship::PaymasterVoucher`] binding
//! (`tx_id`, `payer`, `fee + tip <= max_xcr_fee`) with zero-clone post-execution settlement.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::NetworkProfile;
use xcr_contracts::bundles::OP_ATOMIC_BUNDLE;
use xcr_contracts::consensus_tx::{
    AccessList, BuilderTip, CONSENSUS_TX_VERSION_V1, ConsensusTx, MAX_CONSENSUS_EXTENSIONS_BYTES,
    MAX_CONSENSUS_PAYLOAD_BYTES, consensus_chain_id_hash, opcodes,
};
use xcr_contracts::cross_shard::{
    CrossShardReceipt, CrossShardReceiptProof, verify_cross_shard_receipt_proof,
};
use xcr_contracts::fee_sponsorship::paymaster_voucher_digest;
use xcr_contracts::key_rotation::{MultisigEscapeShare, may_act};
use xcr_crypto::{
    ForsFewTimePublicKey, ForsFewTimeSignature, HybridKeyBundle, MAX_MULTISIG_MEMBERS, PublicKey,
    Signature, chain_domain_hash, domain_hash,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, ShardId};
use xcr_state::{
    ArchiveInclusionProof, ArchiveRecord, ArchivedAccountLeaf, ArchivedAccountStub, LedgerState,
    LedgerUndoLog, MAX_ARCHIVE_PROOF_DEPTH, WalRecord, verify_revival_authorization,
};
use xcr_wire_protocol::rpc::NodeRpcRequest;
use xcr_wire_protocol::shred::{Da2DCellSample, MAX_SHRED_PAYLOAD_BYTES};

/// Maximum number of 2D Cauchy RS DA samples accepted in a single RPC (`DA-C1-4`).
pub const MAX_DA_SAMPLES_PER_RPC: usize = 128;

/// Maximum Merkle proof depth for a 2D Cauchy RS DA sample (`DA-C1-4`).
pub const MAX_DA_SAMPLE_PROOF_DEPTH: usize = 16;

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, execute, reject,
    weight_min_fee_for_bytes,
};

/// Fixed wire byte overhead of [`execute_cross_shard_outbound_lock`] excluding `signature_bytes`
/// (`source_shard(2) + dest_shard(2) + sequence(8) + sender(32) + sender_pubkey(33) +
/// recipient(32) + asset_id(32) + amount(16) + fee(16) + sig_len(4) = 177`).
const CROSS_SHARD_OUTBOUND_LOCK_FIXED_WIRE_BYTES: usize = 177;

/// Compute-fee discount granted when a valid `E-01` `AccessList` is supplied (`15%` = `1_500` bps).
pub const ACCESS_LIST_DISCOUNT_BPS: u128 = 1_500;

/// Resolves a [`BuilderTip`]'s `AccountRef` recipient strictly via
/// [`LedgerState::resolve_account_ref`] (`[E-03]`: rejects retired `AccountRef::Index` refs in
/// consensus so genesis and snapshot-synced nodes can never diverge).
#[inline]
fn resolve_builder_tip_recipient(tip: &BuilderTip, state: &LedgerState) -> Option<Address> {
    state.resolve_account_ref(tip.recipient)
}

/// Canonical weight-scaled minimum fee for `req` given `base_min_fee_bits`, unwrapping any
/// `WithCookie` / `WithAdminToken` transport wrappers before measuring the payload size (`BI-H06`).
pub fn weight_scaled_fee(req: &NodeRpcRequest, base_min_fee_bits: u128) -> Amount {
    let mut inner = req;
    while let NodeRpcRequest::WithCookie { inner: next, .. }
    | NodeRpcRequest::WithAdminToken { inner: next, .. } = inner
    {
        inner = next;
    }
    let units = crate::operation_weight_units(inner, inner.encoded_size_hint());
    Amount::from_bits(base_min_fee_bits.saturating_mul(u128::from(units)))
}

/// Canonical minimum fee in bits for a multi-output fast/batch transfer (`BI-H06`), using exact
/// `div_ceil(2)` for additional outputs so wallets and validators never diverge.
#[inline]
pub const fn required_min_fee_bits(outputs: usize, base_min_fee_bits: u128) -> u128 {
    if outputs == 0 {
        base_min_fee_bits.saturating_mul(2)
    } else {
        let extra = outputs.saturating_sub(1) as u128;
        base_min_fee_bits.saturating_add(extra.saturating_mul(base_min_fee_bits.div_ceil(2)))
    }
}

/// Constructs a canonically sorted & deduplicated [`AccessList`] from read/write [`Address`] lists.
pub fn access_list_for_accounts(
    read_accounts: &[Address],
    write_accounts: &[Address],
) -> AccessList {
    let read_set: BTreeSet<Hash32> = read_accounts
        .iter()
        .map(|a| Hash32::from_bytes(*a.as_bytes()))
        .collect();
    let write_set: BTreeSet<Hash32> = write_accounts
        .iter()
        .map(|a| Hash32::from_bytes(*a.as_bytes()))
        .collect();
    AccessList {
        read_keys: read_set.into_iter().collect(),
        write_keys: write_set.into_iter().collect(),
    }
}

#[inline]
fn access_list_is_non_empty(al: &AccessList) -> bool {
    !al.read_keys.is_empty() || !al.write_keys.is_empty()
}

/// Computes the minimum required fee for `tx`, applying the `15%` `E-01` discount ONLY when a
/// non-empty [`AccessList`] is present (`08 HIGH-02`).
pub fn required_consensus_fee(tx: &ConsensusTx, base_fee: Amount) -> Amount {
    let weight_units = u128::from((tx.payload.len().max(1) as u64).div_ceil(512).max(1));
    let raw = base_fee.bits().saturating_mul(weight_units);
    if tx
        .access_list
        .as_ref()
        .is_some_and(access_list_is_non_empty)
    {
        let discount = raw.saturating_mul(ACCESS_LIST_DISCOUNT_BPS) / 10_000;
        Amount::from_bits(raw.saturating_sub(discount))
    } else {
        Amount::from_bits(raw)
    }
}

fn network_profile_for_chain(chain: &ChainDomain) -> NetworkProfile {
    if chain.chain_id == NetworkProfile::LocalDevnet.chain_id() {
        NetworkProfile::LocalDevnet
    } else if chain.chain_id == NetworkProfile::TestnetBeta.chain_id() {
        NetworkProfile::TestnetBeta
    } else {
        NetworkProfile::Mainnet
    }
}

/// Identifies the primary fee-paying account for an inner [`NodeRpcRequest`].
fn inner_request_payer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
) -> Option<Address> {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            inner_request_payer(chain, inner, state)
        }
        NodeRpcRequest::RegisterAccount { address, .. } => Some(*address),
        NodeRpcRequest::SponsoredRegisterAccount {
            sponsor_voucher_bytes,
            ..
        }
        | NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            sponsor_voucher_bytes,
            ..
        } => xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire::decode(
            sponsor_voucher_bytes,
        )
        .map(|v| v.sponsor),
        NodeRpcRequest::LockHtlc { sender, .. }
        | NodeRpcRequest::SendToken { sender, .. }
        | NodeRpcRequest::TokenFeeTransfer { sender, .. }
        | NodeRpcRequest::ParallelLanePay { sender, .. }
        | NodeRpcRequest::ParallelLanePayV2 { sender, .. }
        | NodeRpcRequest::LaneAdvance { sender, .. }
        | NodeRpcRequest::ExecuteBundle { sender, .. }
        | NodeRpcRequest::FreeDailyTransfer { sender, .. }
        | NodeRpcRequest::CreateHeldPayment { sender, .. }
        | NodeRpcRequest::CreateCancellableSend { sender, .. } => Some(*sender),
        NodeRpcRequest::CancelCancellableSend { send_id, .. } => {
            state.cancellable_sends.get(send_id).map(|s| s.sender)
        }
        NodeRpcRequest::CopilotCancelSend { send_id, .. } => {
            state.cancellable_sends.get(send_id).map(|s| s.sender)
        }
        NodeRpcRequest::OpenPayChannel { payer, .. }
        | NodeRpcRequest::ConvertingPayment { payer, .. }
        | NodeRpcRequest::LocalCurrencyPayment { payer, .. }
        | NodeRpcRequest::CreateRecurringMandate { payer, .. }
        | NodeRpcRequest::UndoOrCancelRecurringMandate { payer, .. } => Some(*payer),
        NodeRpcRequest::PullRecurringMandate { payee, .. } => Some(*payee),
        NodeRpcRequest::ClosePayChannel { channel_id, .. }
        | NodeRpcRequest::ClosePayChannelSubBit { channel_id, .. }
        | NodeRpcRequest::ReclaimPayChannel { channel_id, .. } => {
            state.pay_channels.get(channel_id).map(|c| c.payer)
        }
        NodeRpcRequest::CashOrCancelCheck { check_bytes, .. } => {
            xcr_contracts::cheques::DigitalCheque::from_bytes_in(state, chain, check_bytes)
                .map(|c| c.drawer)
        }
        NodeRpcRequest::CashOrCancelMeteredCheck { check_bytes, .. } => {
            xcr_contracts::metered_cheques::MeteredCheque::from_bytes_in(state, chain, check_bytes)
                .map(|c| c.drawer)
        }
        NodeRpcRequest::LockScriptVault { depositor, .. } => Some(*depositor),
        NodeRpcRequest::SpendScriptVault { vault_id, .. } => {
            state.script_vaults.get(vault_id).map(|v| v.depositor)
        }
        NodeRpcRequest::ExecuteLimitedKey {
            grant_bytes,
            sponsor,
            ..
        } => {
            if let Some((sp_addr, _, _)) = sponsor {
                Some(*sp_addr)
            } else {
                xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                    state,
                    chain,
                    grant_bytes,
                )
                .map(|g| g.owner)
            }
        }
        NodeRpcRequest::IssueToken { issuer, .. } => Some(*issuer),
        NodeRpcRequest::CreateGroupPledge { creator, .. }
        | NodeRpcRequest::CreateMilestonePledge { creator, .. }
        | NodeRpcRequest::CreateDrop { creator, .. }
        | NodeRpcRequest::ReclaimDrop { creator, .. } => Some(*creator),
        NodeRpcRequest::ClaimDrop { claimant, .. } => Some(*claimant),
        NodeRpcRequest::JoinGroupPledge { backer, .. }
        | NodeRpcRequest::VetoGroupPledge { backer, .. } => Some(*backer),
        NodeRpcRequest::PlaceOrder { maker, .. } | NodeRpcRequest::CancelOrder { maker, .. } => {
            Some(*maker)
        }
        NodeRpcRequest::RegisterOrTransferHandle { actor, .. }
        | NodeRpcRequest::IssueOrTransferDeed { actor, .. }
        | NodeRpcRequest::PollAction { actor, .. }
        | NodeRpcRequest::ClaimOrReclaimHeldPayment { actor, .. } => Some(*actor),
        NodeRpcRequest::ReleaseHandle { owner, .. }
        | NodeRpcRequest::SetDepositFilter { owner, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { owner, .. }
        | NodeRpcRequest::BindTradeKey { owner, .. }
        | NodeRpcRequest::OpenOfflineAllowance { owner, .. }
        | NodeRpcRequest::RegisterCopilot { owner, .. } => Some(*owner),
        NodeRpcRequest::CloseOfflineAllowance { allowance_id } => {
            state.offline_allowances.get(allowance_id).map(|a| a.owner)
        }
        NodeRpcRequest::ClaimOfflinePayment { payment_bytes, .. } => {
            xcr_contracts::offline_allowance::OfflinePayment::decode(payment_bytes)
                .map(|p| p.recipient)
        }
        NodeRpcRequest::IssueOrRevokeEndorsement { endorser, .. } => Some(*endorser),
        NodeRpcRequest::PoolLiquidity { provider, .. }
        | NodeRpcRequest::PoolLiquidityWithCurve { provider, .. } => Some(*provider),
        NodeRpcRequest::BestPriceSwap { trader, .. }
        | NodeRpcRequest::SwapStableSwap { trader, .. } => Some(*trader),
        NodeRpcRequest::SubmitBatchAuctionCommit { owner, .. }
        | NodeRpcRequest::UpsertAgentQuotaPolicy { owner, .. }
        | NodeRpcRequest::ExecuteAgentQuotaSpend { owner, .. } => Some(*owner),
        NodeRpcRequest::SubmitPriceReport { reporter, .. } => Some(*reporter),
        NodeRpcRequest::BurnWithReceipt { burner, .. } => Some(*burner),
        NodeRpcRequest::PostSwapOffer { offer_bytes } => {
            xcr_contracts::atomic_swap_offers::AtomicSwapOffer::from_bytes_in(
                state,
                chain,
                offer_bytes,
            )
            .map(|o| o.maker_address)
        }
        NodeRpcRequest::AcceptSwapOffer { taker, .. } => Some(*taker),
        NodeRpcRequest::CancelSwapOffer { maker, .. } => Some(*maker),
        NodeRpcRequest::VaultDeposit(w) => Some(w.owner),
        NodeRpcRequest::VaultQueueWithdrawal(w) => Some(w.owner),
        NodeRpcRequest::VaultEmergencyCancel(w) => Some(w.owner),
        NodeRpcRequest::SetLegacySplitPolicy(w) => Some(w.owner),
        NodeRpcRequest::ProofOfLife(w) => Some(w.owner),
        NodeRpcRequest::CancelLegacyClaim(w) => Some(w.owner),
        NodeRpcRequest::RotateAccountKey(w) => Some(w.account),
        NodeRpcRequest::RegisterEscapeKey(w) => Some(w.account),
        NodeRpcRequest::ReplaceEscapeKey(w) => Some(w.account),
        NodeRpcRequest::RegisterGuardianKey(w) => Some(w.owner),
        NodeRpcRequest::ClaimHtlc { escrow_id, .. } => {
            state.htlcs.get(escrow_id).map(|h| h.recipient)
        }
        NodeRpcRequest::RefundHtlc { escrow_id } => state.htlcs.get(escrow_id).map(|h| h.sender),
        _ => None,
    }
}

/// Resolves the canonical outer fee/auth payer for a [`ConsensusTx`] envelope against `state`,
/// using the exact same opcode decoding and `inner_request_payer` resolution as
/// [`execute_consensus_tx_on_shard`] (`HI-28`).
#[must_use]
pub fn consensus_tx_outer_payer(
    chain: &ChainDomain,
    tx: &ConsensusTx,
    state: &LedgerState,
) -> Option<Address> {
    match tx.opcode {
        opcodes::OP_VERIFY_EXTENSION_BATCH => {
            let (sub, _) = crate::extension_rollup::decode_extension_batch_payload(&tx.payload)?;
            state.extensions.get(&sub.extension_id).map(|e| e.owner)
        }
        OP_ATOMIC_BUNDLE => {
            let (bundle, _, _) = crate::bundles::decode_atomic_bundle_payload(&tx.payload)?;
            Some(bundle.sender)
        }
        opcode if is_contract_opcode(opcode) => {
            let req = NodeRpcRequest::decode(&tx.payload)?;
            if !opcode_matches_request(opcode, &req) {
                return None;
            }
            inner_request_payer(chain, &req, state)
        }
        _ => None,
    }
}

/// Collects post-execution live account balances, archived stubs, and token balances produced by
/// `records`, without cloning [`LedgerState`].
#[allow(clippy::type_complexity)]
fn collect_post_exec_state(
    records: &[WalRecord],
) -> (
    BTreeMap<Address, Amount>,
    BTreeMap<Address, ArchivedAccountStub>,
    BTreeMap<(Address, Hash32), u64>,
) {
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let mut assets: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
    for rec in records {
        for &(addr, bal) in rec.account_updates() {
            accounts.insert(addr, bal);
        }
        match rec {
            WalRecord::UpsertAccount {
                address, state: st, ..
            } => {
                accounts.insert(*address, st.balance);
            }
            WalRecord::SettleCheck {
                auto_onboard_account: Some((addr, _, st)),
                ..
            } => {
                accounts.insert(*addr, st.balance);
            }
            WalRecord::UpsertHeldFundsOrBurn {
                auto_onboard_account,
                asset_updates,
                ..
            } => {
                if let Some((addr, _, st)) = auto_onboard_account {
                    accounts.insert(*addr, st.balance);
                }
                for &(owner, asset_id, units) in asset_updates {
                    assets.insert((owner, asset_id), units);
                }
            }
            WalRecord::UpsertToken {
                balance_updates, ..
            } => {
                for &(owner, asset_id, units) in balance_updates {
                    assets.insert((owner, asset_id), units);
                }
            }
            WalRecord::UpsertOrderBook { asset_updates, .. }
            | WalRecord::UpsertLaneOrBundle { asset_updates, .. }
            | WalRecord::UpsertLiquidityPool { asset_updates, .. }
            | WalRecord::UpsertLiquidityPoolV2 { asset_updates, .. }
            | WalRecord::UpsertRestrictedKey { asset_updates, .. }
            | WalRecord::UpsertTradeKey { asset_updates, .. } => {
                for &(owner, asset_id, units) in asset_updates {
                    assets.insert((owner, asset_id), units);
                }
            }
            WalRecord::Archive(ArchiveRecord::Snapshot { stubs: snap, .. }) => {
                for &(addr, stub) in snap {
                    if stub.nonce_floor == 0 && stub.outstanding == 0 && stub.archived_bits == 0 {
                        stubs.remove(&addr);
                    } else {
                        stubs.insert(addr, stub);
                    }
                }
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
            | WalRecord::SettleCheck {
                auto_onboard_account: None,
                ..
            }
            | WalRecord::UpsertScriptVault { .. }
            | WalRecord::UpsertSessionState { .. }
            | WalRecord::UpsertGroupPledge { .. }
            | WalRecord::UpsertHandle { .. }
            | WalRecord::ReleaseHandle { .. }
            | WalRecord::UpsertDeedOrEndorsement { .. }
            | WalRecord::UpsertGovOrShield { .. }
            | WalRecord::UpsertPriceOrFreeTransfer { .. }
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
    (accounts, stubs, assets)
}

fn post_asset_balance(
    state: &LedgerState,
    post_assets: &BTreeMap<(Address, Hash32), u64>,
    owner: &Address,
    asset_id: &Hash32,
) -> u64 {
    post_assets
        .get(&(*owner, *asset_id))
        .copied()
        .or_else(|| state.asset_balances.get(&(*owner, *asset_id)).copied())
        .unwrap_or(0)
}

fn post_live_balance(
    state: &LedgerState,
    post_accounts: &BTreeMap<Address, Amount>,
    addr: &Address,
) -> Option<Amount> {
    post_accounts
        .get(addr)
        .copied()
        .or_else(|| state.accounts.get(addr).map(|a| a.state.balance))
}

fn credit_post_exec(
    state: &LedgerState,
    post_accounts: &mut BTreeMap<Address, Amount>,
    post_stubs: &mut BTreeMap<Address, ArchivedAccountStub>,
    touched_accounts: &mut BTreeMap<Address, Amount>,
    touched_stubs: &mut BTreeMap<Address, ArchivedAccountStub>,
    addr: &Address,
    amt: Amount,
) -> Result<(), &'static str> {
    if amt.is_zero() {
        return Ok(());
    }
    if let Some(cur) = post_live_balance(state, post_accounts, addr) {
        let next = cur.checked_add(amt).ok_or("XCR balance overflow")?;
        post_accounts.insert(*addr, next);
        touched_accounts.insert(*addr, next);
        return Ok(());
    }
    if let Some(mut stub) = post_stubs
        .get(addr)
        .copied()
        .or_else(|| state.archived_stubs.get(addr).copied())
    {
        stub.archived_bits = stub
            .archived_bits
            .checked_add(amt.bits())
            .ok_or("XCR balance overflow")?;
        post_stubs.insert(*addr, stub);
        touched_stubs.insert(*addr, stub);
        return Ok(());
    }
    Err("recipient Pocket not found")
}

fn debit_post_exec(
    state: &LedgerState,
    post_accounts: &mut BTreeMap<Address, Amount>,
    touched_accounts: &mut BTreeMap<Address, Amount>,
    addr: &Address,
    amt: Amount,
) -> Result<Amount, &'static str> {
    if amt.is_zero() {
        return post_live_balance(state, post_accounts, addr).ok_or("Pocket not found");
    }
    let cur = post_live_balance(state, post_accounts, addr).ok_or("Pocket not found")?;
    let next = cur.checked_sub(amt).ok_or("insufficient XCR balance")?;
    post_accounts.insert(*addr, next);
    touched_accounts.insert(*addr, next);
    Ok(next)
}

fn wal_record_account_updates_mut(rec: &mut WalRecord) -> Option<&mut Vec<(Address, Amount)>> {
    match rec {
        WalRecord::UpsertHtlc {
            account_updates, ..
        }
        | WalRecord::UpsertPayChan {
            account_updates, ..
        }
        | WalRecord::SettleCheck {
            account_updates, ..
        }
        | WalRecord::UpsertScriptVault {
            account_updates, ..
        }
        | WalRecord::UpsertSessionState {
            account_updates, ..
        }
        | WalRecord::UpsertToken {
            account_updates, ..
        }
        | WalRecord::UpsertGroupPledge {
            account_updates, ..
        }
        | WalRecord::UpsertOrderBook {
            account_updates, ..
        }
        | WalRecord::UpsertHandle {
            account_updates, ..
        }
        | WalRecord::ReleaseHandle {
            account_updates, ..
        }
        | WalRecord::UpsertLaneOrBundle {
            account_updates, ..
        }
        | WalRecord::UpsertDeedOrEndorsement {
            account_updates, ..
        }
        | WalRecord::UpsertGovOrShield {
            account_updates, ..
        }
        | WalRecord::UpsertLiquidityPool {
            account_updates, ..
        }
        | WalRecord::UpsertLiquidityPoolV2 {
            account_updates, ..
        }
        | WalRecord::UpsertPriceOrFreeTransfer {
            account_updates, ..
        }
        | WalRecord::UpsertHeldFundsOrBurn {
            account_updates, ..
        }
        | WalRecord::UpsertRestrictedKey {
            account_updates, ..
        }
        | WalRecord::UpsertTradeKey {
            account_updates, ..
        }
        | WalRecord::UpsertPqPool {
            account_updates, ..
        }
        | WalRecord::UpsertOfflineAllowance {
            account_updates, ..
        }
        | WalRecord::UpsertCancellableSend {
            account_updates, ..
        }
        | WalRecord::UpsertCopilot {
            account_updates, ..
        }
        | WalRecord::UpsertMilestonePledge {
            account_updates, ..
        }
        | WalRecord::UpsertRecurringMandate {
            account_updates, ..
        }
        | WalRecord::UpsertVaultState {
            account_updates, ..
        }
        | WalRecord::SetKeyRecord {
            account_updates, ..
        }
        | WalRecord::UpsertAgentQuotaPolicy {
            account_updates, ..
        }
        | WalRecord::RecordAgentQuotaSpend {
            account_updates, ..
        } => Some(account_updates),
        WalRecord::PublishKeyBundle { .. }
        | WalRecord::UpsertAccount { .. }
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
        | WalRecord::RecordSpentNullifiers { .. }
        | WalRecord::UpsertGuardianKey { .. }
        | WalRecord::UpsertLimitedKeyLimits { .. }
        | WalRecord::LimitedKeySpendNote(_)
        | WalRecord::UpsertLegacyState { .. }
        | WalRecord::UpsertEstateEscrow { .. }
        | WalRecord::Archive(_)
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
        | WalRecord::SetHolderProposalSnapshot { .. }
        | WalRecord::SetCrossShardLocked { .. }
        | WalRecord::RecordHolderSignal { .. }
        | WalRecord::SetPqPoolLiveRoot { .. }
        | WalRecord::CompactSettledLegacy { .. }
        | WalRecord::PruneFreeTransfersBeforeDay { .. }
        | WalRecord::CompactRetiredEra { .. }
        | WalRecord::SetPqPoolCleanFrontier { .. }
        | WalRecord::AppendPqPoolFastFrozen { .. } => None,
    }
}

/// Rewrites `account_updates` across inner WAL records so a paymaster `sponsor` genuinely pays
/// `actual_fee` in-place inside each inner WAL record without ever leaking `staged_advance` onto
/// `payer` or mutating a 0-XCR `payer`'s `daily_spent` during `WalEngine` replay (`P-C08`).
///
/// Returns `(remaining_fee_to_charge_sponsor, final_true_payer_bal)` on success.
fn rewrite_sponsored_inner_wal_records(
    records: &mut [WalRecord],
    state: &LedgerState,
    payer: Address,
    sponsor: Address,
    staged_advance: Amount,
    actual_fee: Amount,
) -> Result<(Amount, Option<Amount>), &'static str> {
    let Some(pre_sponsor_bal) = state.accounts.get(&sponsor).map(|a| a.state.balance) else {
        return Err("paymaster sponsor Pocket not found");
    };
    let pre_payer_bal = state.accounts.get(&payer).map(|a| a.state.balance);
    if payer == sponsor {
        return Ok((Amount::ZERO, pre_payer_bal));
    }
    let Some(true_pre_payer) = pre_payer_bal else {
        // Newly onboarded account (e.g. RegisterAccount): no staged advance, sponsor pays any fee.
        return Ok((actual_fee, None));
    };

    let mut cur_inner_payer = true_pre_payer.saturating_add(staged_advance);
    let mut cur_true_payer = true_pre_payer;
    let mut cur_inner_sponsor = pre_sponsor_bal;
    let mut cur_true_sponsor = pre_sponsor_bal;
    let mut fee_remaining_bits = actual_fee.bits();

    for rec in records.iter_mut() {
        if let WalRecord::UpsertAccount { address, .. } = rec
            && *address == payer
            && !staged_advance.is_zero()
        {
            return Err("unsupported UpsertAccount on staged paymaster payer");
        }
        let Some(updates) = wal_record_account_updates_mut(rec) else {
            continue;
        };

        // 1. Apply any inner balance delta to `sponsor` first (e.g. payer sent XCR to sponsor).
        let sponsor_idx = updates.iter().position(|(a, _)| *a == sponsor);
        if let Some(idx) = sponsor_idx {
            let inner_sp = updates[idx].1;
            if inner_sp >= cur_inner_sponsor {
                let delta = inner_sp
                    .checked_sub(cur_inner_sponsor)
                    .ok_or("paymaster sponsor delta underflow")?;
                cur_true_sponsor = cur_true_sponsor
                    .checked_add(delta)
                    .ok_or("paymaster sponsor balance overflow")?;
            } else {
                let delta = cur_inner_sponsor
                    .checked_sub(inner_sp)
                    .ok_or("paymaster sponsor delta underflow")?;
                cur_true_sponsor = cur_true_sponsor
                    .checked_sub(delta)
                    .ok_or("insufficient paymaster balance for fee and tip")?;
            }
            cur_inner_sponsor = inner_sp;
        }

        // 2. Inspect `payer`'s inner delta and shift up to `fee_remaining_bits` directly to `sponsor`.
        let mut shifted_here = 0u128;
        if let Some(p_idx) = updates.iter().position(|(a, _)| *a == payer) {
            let inner_next_payer = updates[p_idx].1;
            if inner_next_payer < cur_inner_payer {
                let inner_debit = cur_inner_payer
                    .bits()
                    .checked_sub(inner_next_payer.bits())
                    .ok_or("sponsored payer debit underflow")?;
                shifted_here = inner_debit.min(fee_remaining_bits);
                let principal_debit = inner_debit
                    .checked_sub(shifted_here)
                    .ok_or("sponsored payer principal underflow")?;
                let next_true_payer = cur_true_payer
                    .checked_sub(Amount::from_bits(principal_debit))
                    .ok_or("sponsored payer principal exceeds true XCR balance")?;
                cur_true_sponsor = cur_true_sponsor
                    .checked_sub(Amount::from_bits(shifted_here))
                    .ok_or("insufficient paymaster balance for fee and tip")?;
                fee_remaining_bits = fee_remaining_bits
                    .checked_sub(shifted_here)
                    .ok_or("paymaster remaining fee underflow")?;
                if next_true_payer == cur_true_payer {
                    // `payer`'s true balance did not change in this record (e.g. 0-XCR SendToken):
                    // drop `(payer, ..)` entirely so WAL replay never touches `payer.daily_spent`!
                    updates.remove(p_idx);
                } else {
                    updates[p_idx].1 = next_true_payer;
                    cur_true_payer = next_true_payer;
                }
            } else {
                let credit = inner_next_payer
                    .bits()
                    .checked_sub(cur_inner_payer.bits())
                    .ok_or("sponsored payer credit underflow")?;
                let next_true_payer = cur_true_payer
                    .checked_add(Amount::from_bits(credit))
                    .ok_or("payer balance overflow")?;
                updates[p_idx].1 = next_true_payer;
                cur_true_payer = next_true_payer;
            }
            cur_inner_payer = inner_next_payer;
        }

        // 3. Persist updated `sponsor` entry inside this same WAL record whenever shifted or synced.
        if shifted_here > 0 || (sponsor_idx.is_some() && cur_true_sponsor != cur_inner_sponsor) {
            if let Some(s_idx) = updates.iter().position(|(a, _)| *a == sponsor) {
                updates[s_idx].1 = cur_true_sponsor;
            } else {
                updates.push((sponsor, cur_true_sponsor));
            }
        }
    }

    // Verify `payer`'s own principal debit (if any) obeys `payer`'s true balance and daily_limit.
    if let Some(principal_debit) = true_pre_payer.checked_sub(cur_true_payer)
        && !principal_debit.is_zero()
    {
        debit_balance_checked(state, &payer, principal_debit)?;
    }

    Ok((Amount::from_bits(fee_remaining_bits), Some(cur_true_payer)))
}

/// Validates and dispatches a canonical [`ConsensusTx`] against `state` on default shard `0`.
///
/// Uses an `O(mutations)` [`LedgerUndoLog`] checkpoint for paymaster-sponsored staging (ZERO
/// full-state `state.clone()`) and unconditionally rolls back staging mutations before returning.
pub fn execute_consensus_tx(
    chain: &ChainDomain,
    tx: &ConsensusTx,
    state: &mut LedgerState,
    ctx: &Ctx,
) -> Outcome {
    execute_consensus_tx_on_shard(chain, 0, tx, state, ctx)
}

/// Validates and dispatches a canonical [`ConsensusTx`] against `state` for `expected_shard_id`.
///
/// Uses an `O(mutations)` [`LedgerUndoLog`] checkpoint for paymaster-sponsored staging (ZERO
/// full-state `state.clone()`) and unconditionally rolls back staging mutations before returning.
pub fn execute_consensus_tx_on_shard(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    tx: &ConsensusTx,
    state: &mut LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let tx_id = match tx.try_tx_id(chain) {
        Ok(id) => id,
        Err(_) => return reject(state, Hash32::ZERO, "non-canonical ConsensusTx envelope"),
    };
    if tx.version != CONSENSUS_TX_VERSION_V1 {
        return reject(state, tx_id, "unsupported ConsensusTx version");
    }
    if tx.shard_id != expected_shard_id {
        return reject(state, tx_id, "ConsensusTx shard_id mismatch");
    }
    if tx.chain_id_hash != consensus_chain_id_hash(chain) {
        return reject(state, tx_id, "ConsensusTx chain_id_hash mismatch");
    }
    if tx.payload.len() > MAX_CONSENSUS_PAYLOAD_BYTES {
        return reject(state, tx_id, "ConsensusTx payload exceeds maximum length");
    }
    if tx.extensions.len() > MAX_CONSENSUS_EXTENSIONS_BYTES {
        return reject(state, tx_id, "ConsensusTx extensions exceed maximum length");
    }
    if tx.outer_auth().is_err() {
        return reject(state, tx_id, "malformed ConsensusTx outer auth framing");
    }
    let settle_id = chain_domain_hash("XCR.CONSENSUS_TX.SETTLE.V1", chain, &[tx_id.as_bytes()]);
    if state.spent_nullifiers.contains(&settle_id) {
        return reject(state, tx_id, "ConsensusTx already settled");
    }
    let current_epoch = state.seal_clock().map_or(state.latest_epoch, |c| c.epoch);
    if tx.expiry_epoch.0 < current_epoch.0 {
        return reject(state, tx_id, "ConsensusTx expired");
    }
    if let Some(al) = &tx.access_list {
        if al.validate().is_err() {
            return reject(state, tx_id, "invalid ConsensusTx access list");
        }
        if !access_list_is_non_empty(al) {
            return reject(
                state,
                tx_id,
                "empty ConsensusTx access list is not permitted for fee discount",
            );
        }
    }

    let req_fee = required_consensus_fee(tx, ctx.min_fee);
    if tx.fee_cap < req_fee {
        return reject(state, tx_id, "ConsensusTx fee_cap below required minimum");
    }

    // Validate optional G-02 builder tip recipient.
    let tip_recipient = if let Some(tip) = &tx.builder_tip {
        let Some(addr) = resolve_builder_tip_recipient(tip, state) else {
            return reject(state, tx_id, "unresolvable builder tip recipient");
        };
        if !state.accounts.contains_key(&addr) && !state.archived_stubs.contains_key(&addr) {
            return reject(state, tx_id, "builder tip recipient Pocket not found");
        }
        Some((addr, tip.amount))
    } else {
        None
    };

    enum DecodedConsensusPayload {
        Rpc(NodeRpcRequest),
        AtomicBundle(
            xcr_contracts::bundles::AtomicOpBundle,
            xcr_crypto::PublicKey,
            Vec<u8>,
        ),
        ExtensionBatch(
            xcr_contracts::extension_rollup::ExtensionBatchSubmission,
            Option<xcr_contracts::extension_rollup::ExtensionDaCommitment>,
        ),
    }

    // Decode inner payload before voucher validation so `voucher.payer` is bound to `inner_payer`.
    let decoded_payload = match tx.opcode {
        opcodes::OP_VERIFY_EXTENSION_BATCH => {
            let Some((submission, da)) =
                crate::extension_rollup::decode_extension_batch_payload(&tx.payload)
            else {
                return reject(
                    state,
                    tx_id,
                    "invalid OP_VERIFY_EXTENSION_BATCH ConsensusTx payload",
                );
            };
            DecodedConsensusPayload::ExtensionBatch(submission, da)
        }
        OP_ATOMIC_BUNDLE => {
            let Some((bundle, pk, sig)) = crate::bundles::decode_atomic_bundle_payload(&tx.payload)
            else {
                return reject(state, tx_id, "invalid OP_ATOMIC_BUNDLE ConsensusTx payload");
            };
            DecodedConsensusPayload::AtomicBundle(bundle, pk, sig)
        }
        opcodes::OP_ORACLE_CURSE => {
            return reject(state, tx_id, "oracle curse opcode not enabled at genesis");
        }
        opcodes::OP_CENSORSHIP_VETO => {
            return reject(
                state,
                tx_id,
                "censorship veto opcode not enabled at genesis",
            );
        }
        opcode if is_contract_opcode(opcode) => {
            let Some(req) = NodeRpcRequest::decode(&tx.payload) else {
                return reject(state, tx_id, "invalid ConsensusTx RPC payload");
            };
            if !opcode_matches_request(opcode, &req) {
                return reject(state, tx_id, "ConsensusTx opcode does not match payload");
            }
            DecodedConsensusPayload::Rpc(req)
        }
        _ => return reject(state, tx_id, "unknown ConsensusTx opcode"),
    };

    let inner_payer = match &decoded_payload {
        DecodedConsensusPayload::Rpc(req) => inner_request_payer(chain, req, state),
        DecodedConsensusPayload::AtomicBundle(bundle, _, _) => Some(bundle.sender),
        DecodedConsensusPayload::ExtensionBatch(sub, _) => {
            state.extensions.get(&sub.extension_id).map(|e| e.owner)
        }
    };
    let tip_amt = tip_recipient.map_or(Amount::ZERO, |(_, amt)| amt);

    // `C-21`: Whenever ANY outer field (`builder_tip`, `access_list`, `paymaster_voucher`) is
    // present, mandatorily verify the payer's cryptographic outer signature committing to the full
    // envelope so relayers/sequencers can NEVER inject unauthorized `builder_tip`s!
    if tx.requires_outer_auth() {
        let Some(payer) = inner_payer else {
            return reject(
                state,
                tx_id,
                "ConsensusTx outer fields require an identified payer",
            );
        };
        if !tx.verify_outer_auth_in(state, chain, &payer) {
            return reject(
                state,
                tx_id,
                "missing or invalid ConsensusTx outer payer authorization",
            );
        }
    }

    // Validate optional F-03 paymaster voucher (including token reimbursement & 0-XCR onboarding).
    struct PaymasterInfo {
        sponsor: Address,
        payer: Address,
        token_id: Hash32,
        token_fee_units: u64,
        max_xcr_fee: Amount,
        reserve_amt: Amount,
        voucher_nullifier: Hash32,
    }
    let paymaster_info = if let Some(voucher) = &tx.paymaster_voucher {
        let voucher_target_tx_id = match tx.try_paymaster_tx_id(chain) {
            Ok(id) => id,
            Err(_) => return reject(state, tx_id, "non-canonical ConsensusTx envelope"),
        };
        if voucher.tx_id != voucher_target_tx_id {
            return reject(state, tx_id, "paymaster voucher tx_id mismatch");
        }
        if inner_payer != Some(voucher.payer) {
            return reject(state, tx_id, "paymaster voucher payer mismatch");
        }
        if voucher.expiry_epoch.0 < current_epoch.0 {
            return reject(state, tx_id, "paymaster voucher expired");
        }
        let Some(min_total_charge) = req_fee.checked_add(tip_amt) else {
            return reject(state, tx_id, "paymaster charge overflow");
        };
        if min_total_charge > voucher.max_xcr_fee {
            return reject(
                state,
                tx_id,
                "paymaster max_xcr_fee below required fee plus builder tip",
            );
        }
        let token_fee_units = if voucher.token_id != Hash32::ZERO {
            if !state.tokens.contains_key(&voucher.token_id) {
                return reject(state, tx_id, "paymaster reimbursement token not found");
            }
            let Ok(units) = u64::try_from(voucher.max_token_fee.bits()) else {
                return reject(state, tx_id, "paymaster token reimbursement exceeds u64");
            };
            if units == 0 {
                return reject(
                    state,
                    tx_id,
                    "paymaster token reimbursement requires non-zero max_token_fee",
                );
            }
            units
        } else {
            0
        };
        let voucher_nullifier = paymaster_voucher_digest(chain, voucher);
        if state.spent_nullifiers.contains(&voucher_nullifier) {
            return reject(state, tx_id, "paymaster voucher already spent");
        }
        let Some(sponsor_acct) = state.accounts.get(&voucher.sponsor) else {
            return reject(state, tx_id, "paymaster sponsor Pocket not found");
        };
        let active_sponsor_pk = state
            .key_records
            .get(&voucher.sponsor)
            .map_or(sponsor_acct.public_key, |r| r.active_pubkey);
        if !voucher.verify_signature_in(state, chain, &active_sponsor_pk) {
            return reject(state, tx_id, "invalid paymaster voucher signature");
        }
        let reserve_amt = Amount::from_bits(tx.fee_cap.bits().min(voucher.max_xcr_fee.bits()));
        if let Err(err) = debit_balance_checked(state, &voucher.sponsor, reserve_amt) {
            return reject(state, tx_id, err);
        }
        Some(PaymasterInfo {
            sponsor: voucher.sponsor,
            payer: voucher.payer,
            token_id: voucher.token_id,
            token_fee_units,
            max_xcr_fee: voucher.max_xcr_fee,
            reserve_amt,
            voucher_nullifier,
        })
    } else {
        None
    };

    let has_discount_access_list = tx
        .access_list
        .as_ref()
        .is_some_and(access_list_is_non_empty);
    let mut effective_ctx = Ctx {
        min_fee: if has_discount_access_list {
            let disc = ctx.min_fee.bits().saturating_mul(ACCESS_LIST_DISCOUNT_BPS) / 10_000;
            Amount::from_bits(ctx.min_fee.bits().saturating_sub(disc))
        } else {
            ctx.min_fee
        },
        ..*ctx
    };
    // `08 HIGH-02`: Enable 0-XCR Mainnet onboarding when a valid `PaymasterVoucher` pays the fee
    // on `RegisterAccount`.
    if paymaster_info.is_some()
        && matches!(
            &decoded_payload,
            DecodedConsensusPayload::Rpc(NodeRpcRequest::RegisterAccount { .. })
        )
    {
        effective_ctx.state_hygiene.empty_account_archival_epochs = 0;
    }

    // `P-C08`: Zero-clone staging via `LedgerUndoLog`! When a valid `PaymasterVoucher` sponsors
    // an existing account `payer` (`payer != sponsor`), temporarily raise `(balance, daily_limit)`
    // by `reserve_amt` in-place under an `O(1)` undo checkpoint so inner handlers succeed even for
    // a 0-XCR account with `daily_limit = 0`, then roll back `state` unconditionally right after
    // inner execution and rewrite inner WAL records so `sponsor` truly pays the fee in-place.
    let mut undo = LedgerUndoLog::begin(state);
    let staged_advance = if let Some(ref pm) = paymaster_info
        && pm.payer != pm.sponsor
        && !pm.reserve_amt.is_zero()
        && let Some(payer_acct) = state.accounts.get(&pm.payer)
    {
        let mut staged_acct = payer_acct.state.clone();
        staged_acct.balance = staged_acct.balance.saturating_add(pm.reserve_amt);
        staged_acct.daily_limit = staged_acct.daily_limit.saturating_add(pm.reserve_amt);
        undo.apply_in_memory(
            state,
            WalRecord::UpsertAccount {
                address: pm.payer,
                public_key: payer_acct.public_key,
                state: staged_acct,
            },
            false,
        );
        pm.reserve_amt
    } else {
        Amount::ZERO
    };

    let mut outcome = match &decoded_payload {
        DecodedConsensusPayload::Rpc(decoded_req) => match decoded_req {
            NodeRpcRequest::RegisterAccount { .. } => crate::account_ops::register(
                chain,
                decoded_req,
                state,
                &effective_ctx,
                network_profile_for_chain(chain),
            ),
            NodeRpcRequest::SponsoredRegisterAccount { .. } => {
                crate::account_ops::execute_sponsored_register_account(
                    chain,
                    decoded_req,
                    state,
                    &effective_ctx,
                    network_profile_for_chain(chain),
                )
            }
            _ => execute(chain, decoded_req, state, &effective_ctx)
                .or_else(|| {
                    crate::inheritance::execute_at_epoch(
                        chain,
                        decoded_req,
                        state,
                        &effective_ctx,
                        current_epoch,
                    )
                })
                .or_else(|| {
                    crate::key_rotation::execute_at_epoch(
                        chain,
                        decoded_req,
                        state,
                        &effective_ctx,
                        current_epoch,
                    )
                })
                .unwrap_or_else(|| reject(state, tx_id, "unhandled ConsensusTx payload")),
        },
        DecodedConsensusPayload::AtomicBundle(bundle, pk, sig) => {
            crate::bundles::execute_atomic_op_bundle(chain, bundle, pk, sig, state, &effective_ctx)
        }
        DecodedConsensusPayload::ExtensionBatch(submission, da_opt) => match da_opt {
            Some(da) if !da.is_empty() => reject(
                state,
                tx_id,
                "non-empty ExtensionDaCommitment requires 2D DA cell samples via submit_extension_batch_with_da",
            ),
            Some(empty_da) => crate::extension_rollup::submit_extension_batch_with_da(
                chain,
                submission,
                empty_da,
                None,
                &[],
                state,
                &effective_ctx,
            ),
            None => crate::extension_rollup::submit_extension_batch(
                chain,
                submission,
                state,
                &effective_ctx,
            ),
        },
    };
    // Unconditionally restore `state` to bit-exact pre-exec before any settlement or early return.
    undo.rollback(state);

    // Settle F-03 paymaster sponsorship (true in-place sponsor WAL rewrite + token reimbursement),
    // fee shortfall, G-02 builder tip, AccessList write-key coverage, and unconditional `settle_id`.
    if let Outcome::Write(ref mut change) = outcome {
        let Some(actual_fee_bits) = change
            .fees
            .iter()
            .try_fold(0u128, |acc, f| acc.checked_add(f.total.bits()))
        else {
            return reject(state, tx_id, "fee total overflow");
        };
        let actual_fee = Amount::from_bits(actual_fee_bits);
        let shortfall = req_fee.checked_sub(actual_fee).unwrap_or(Amount::ZERO);
        let total_fee = actual_fee.max(req_fee);
        if paymaster_info.is_none() && total_fee > tx.fee_cap {
            return reject(state, tx_id, "actual fee exceeds ConsensusTx fee_cap");
        }

        let mut remaining_sponsor_fee = Amount::ZERO;
        if let Some(ref pm) = paymaster_info {
            if total_fee > pm.reserve_amt {
                return reject(state, tx_id, "actual fee exceeds paymaster reservation");
            }
            let Some(total_charge) = total_fee.checked_add(tip_amt) else {
                return reject(state, tx_id, "paymaster charge overflow");
            };
            if total_charge > pm.max_xcr_fee {
                return reject(
                    state,
                    tx_id,
                    "actual fee plus builder tip exceeds paymaster max_xcr_fee",
                );
            }
            match rewrite_sponsored_inner_wal_records(
                &mut change.records,
                state,
                pm.payer,
                pm.sponsor,
                staged_advance,
                actual_fee,
            ) {
                Ok((rem, _)) => remaining_sponsor_fee = rem,
                Err(err) => return reject(state, tx_id, err),
            }
        }

        let (mut post_accounts, mut post_stubs, mut post_assets) =
            collect_post_exec_state(&change.records);
        let mut touched_accounts: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut touched_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
        let mut touched_assets: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
        let mut spent_voucher_nullifier = None;

        if let Some(pm) = paymaster_info {
            spent_voucher_nullifier = Some(pm.voucher_nullifier);

            // Settle optional token reimbursement (`payer -> sponsor`) into `state.asset_balances`
            // (`08 HIGH-02`).
            if pm.token_id != Hash32::ZERO && pm.token_fee_units > 0 {
                let cur_payer_tok =
                    post_asset_balance(state, &post_assets, &pm.payer, &pm.token_id);
                let Some(next_payer_tok) = cur_payer_tok.checked_sub(pm.token_fee_units) else {
                    return reject(
                        state,
                        tx_id,
                        "insufficient payer token balance for paymaster reimbursement",
                    );
                };
                post_assets.insert((pm.payer, pm.token_id), next_payer_tok);
                touched_assets.insert((pm.payer, pm.token_id), next_payer_tok);

                let cur_sponsor_tok =
                    post_asset_balance(state, &post_assets, &pm.sponsor, &pm.token_id);
                let Some(next_sponsor_tok) = cur_sponsor_tok.checked_add(pm.token_fee_units) else {
                    return reject(state, tx_id, "paymaster sponsor token balance overflow");
                };
                post_assets.insert((pm.sponsor, pm.token_id), next_sponsor_tok);
                touched_assets.insert((pm.sponsor, pm.token_id), next_sponsor_tok);
            }

            // `RA3-HIGH-04`: When a net-crediting inner op (e.g., `CancelSwapOffer`, crossing
            // `PlaceOrder`, `PoolLiquidity` remove) netted `remaining_sponsor_fee` out of an
            // existing `payer`'s balance credit during inner execution, atomically reimburse
            // `payer` by `+remaining_sponsor_fee` while debiting `sponsor` by
            // `-remaining_sponsor_fee` in the same settlement WAL record (zero double-debit, zero
            // vanished supply).
            if !remaining_sponsor_fee.is_zero()
                && pm.payer != pm.sponsor
                && state.accounts.contains_key(&pm.payer)
                && let Err(err) = credit_post_exec(
                    state,
                    &mut post_accounts,
                    &mut post_stubs,
                    &mut touched_accounts,
                    &mut touched_stubs,
                    &pm.payer,
                    remaining_sponsor_fee,
                )
            {
                return reject(state, tx_id, err);
            }

            // Debit `sponsor` for any remaining unshifted fee + shortfall + builder tip.
            let Some(extra_sponsor_charge) = remaining_sponsor_fee
                .checked_add(shortfall)
                .and_then(|v| v.checked_add(tip_amt))
            else {
                return reject(state, tx_id, "paymaster charge overflow");
            };
            let final_sponsor_bal = if !extra_sponsor_charge.is_zero() {
                match debit_post_exec(
                    state,
                    &mut post_accounts,
                    &mut touched_accounts,
                    &pm.sponsor,
                    extra_sponsor_charge,
                ) {
                    Ok(b) => b,
                    Err(_) => {
                        return reject(
                            state,
                            tx_id,
                            "insufficient paymaster balance for fee and tip",
                        );
                    }
                }
            } else {
                match post_live_balance(state, &post_accounts, &pm.sponsor) {
                    Some(b) => b,
                    None => return reject(state, tx_id, "paymaster sponsor Pocket not found"),
                }
            };
            // Enforce sponsor's daily_limit against its total net debit from pre-exec state.
            if let Some(pre_sponsor_bal) = state.accounts.get(&pm.sponsor).map(|a| a.state.balance)
                && let Some(net_debit) = pre_sponsor_bal.checked_sub(final_sponsor_bal)
                && !net_debit.is_zero()
                && let Err(err) = debit_balance_checked(state, &pm.sponsor, net_debit)
            {
                return reject(state, tx_id, err);
            }
            if let Some((tip_addr, tip_amt)) = tip_recipient
                && !tip_amt.is_zero()
                && let Err(err) = credit_post_exec(
                    state,
                    &mut post_accounts,
                    &mut post_stubs,
                    &mut touched_accounts,
                    &mut touched_stubs,
                    &tip_addr,
                    tip_amt,
                )
            {
                return reject(state, tx_id, err);
            }
        } else if !tip_amt.is_zero() || !shortfall.is_zero() {
            // Non-sponsored envelope: charge any builder tip and/or fee shortfall from `payer`.
            let Some(payer) = inner_payer else {
                return reject(
                    state,
                    tx_id,
                    "cannot charge builder tip or fee without an identified payer",
                );
            };
            let Some(extra_debit) = shortfall.checked_add(tip_amt) else {
                return reject(state, tx_id, "payer tip and fee overflow");
            };
            if total_fee > tx.fee_cap {
                return reject(state, tx_id, "actual fee exceeds ConsensusTx fee_cap");
            }
            if !extra_debit.is_zero() {
                let final_payer_bal = match debit_post_exec(
                    state,
                    &mut post_accounts,
                    &mut touched_accounts,
                    &payer,
                    extra_debit,
                ) {
                    Ok(b) => b,
                    Err(_) => {
                        return reject(
                            state,
                            tx_id,
                            "insufficient payer balance for builder tip and fee",
                        );
                    }
                };
                if let Some(pre_payer_bal) = state.accounts.get(&payer).map(|a| a.state.balance)
                    && let Some(net_debit) = pre_payer_bal.checked_sub(final_payer_bal)
                    && !net_debit.is_zero()
                    && let Err(err) = debit_balance_checked(state, &payer, net_debit)
                {
                    return reject(state, tx_id, err);
                }
            }
            if let Some((tip_addr, tip_amt)) = tip_recipient
                && !tip_amt.is_zero()
                && let Err(err) = credit_post_exec(
                    state,
                    &mut post_accounts,
                    &mut post_stubs,
                    &mut touched_accounts,
                    &mut touched_stubs,
                    &tip_addr,
                    tip_amt,
                )
            {
                return reject(state, tx_id, err);
            }
        }

        // `08 HIGH-02`: Enforce that every written account/asset owner is declared in
        // `access_list.write_keys` before granting the 15% access-list fee discount.
        if let Some(al) = &tx.access_list {
            let mut written_accounts: BTreeSet<Address> = BTreeSet::new();
            written_accounts.extend(post_accounts.keys().copied());
            written_accounts.extend(touched_accounts.keys().copied());
            written_accounts.extend(post_stubs.keys().copied());
            written_accounts.extend(touched_stubs.keys().copied());
            written_accounts.extend(post_assets.keys().map(|(owner, _)| *owner));
            written_accounts.extend(touched_assets.keys().map(|(owner, _)| *owner));
            for addr in written_accounts {
                let key = Hash32::from_bytes(*addr.as_bytes());
                if al.write_keys.binary_search(&key).is_err() {
                    return reject(
                        state,
                        tx_id,
                        "ConsensusTx modified an account not declared in access_list.write_keys",
                    );
                }
            }
        }

        let shortfall_split =
            (!shortfall.is_zero()).then(|| charge_split(ctx.legacy_supply_floor_bps, shortfall));
        if let Some(fs) = shortfall_split {
            change.fees.push(fs);
        }
        let settle_fee_burned = shortfall_split.map_or(Amount::ZERO, |fs| fs.burned);

        let asset_updates: Vec<(Address, Hash32, u64)> = touched_assets
            .into_iter()
            .map(|((o, a), u)| (o, a, u))
            .collect();
        if !touched_accounts.is_empty() || !asset_updates.is_empty() || !settle_fee_burned.is_zero()
        {
            change.records.push(WalRecord::UpsertLaneOrBundle {
                tx_id: settle_id,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates,
                account_updates: touched_accounts.into_iter().collect(),
                fee_burned: settle_fee_burned,
            });
        } else {
            // Unconditionally record `settle_id` on every accepted ConsensusTx write (`08 HIGH-02`).
            change.records.push(WalRecord::RecordSpentNullifiers {
                nullifiers: vec![settle_id],
            });
        }
        if let Some(archive_rec) = archive_stub_record(touched_stubs) {
            change.records.push(archive_rec);
        }
        if let Some(nullifier) = spent_voucher_nullifier {
            change.records.push(WalRecord::RecordSpentNullifiers {
                nullifiers: vec![nullifier],
            });
        }
    }

    outcome
}

/// Deterministic turnstile escrow identifier for cross-shard bridge locks between
/// `(source_shard, dest_shard)` inside `LedgerState::extension_locked` (`A3-HIGH-12`).
#[inline]
pub fn cross_shard_bridge_id(source_shard: ShardId, dest_shard: ShardId) -> Hash32 {
    domain_hash(
        "XCR.SHARD.TX_ROOT.V1",
        &[
            b"CROSS_SHARD_BRIDGE",
            &source_shard.to_le_bytes(),
            &dest_shard.to_le_bytes(),
        ],
    )
}

/// Canonical digest signed by `sender` when locking outbound cross-shard funds (`A3-HIGH-12`).
#[allow(clippy::too_many_arguments)]
pub fn cross_shard_outbound_lock_digest(
    chain: &ChainDomain,
    source_shard: ShardId,
    dest_shard: ShardId,
    sequence: u64,
    sender: &Address,
    recipient: &Address,
    asset_id: &Hash32,
    amount: Amount,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.SHARD.TX_ROOT.V1",
        chain,
        &[
            b"OUTBOUND_LOCK",
            &source_shard.to_le_bytes(),
            &dest_shard.to_le_bytes(),
            &sequence.to_le_bytes(),
            sender.as_bytes(),
            recipient.as_bytes(),
            asset_id.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Locks outbound XCR or token funds from `sender` into the dedicated `(source_shard ->
/// dest_shard, asset_id)` bridge turnstile (`LedgerState::cross_shard_locked`, `RA3-CRIT-05`),
/// completely isolated from extension-rollup `extension_locked` balances and enforcing strict
/// supply conservation before a matching [`CrossShardReceipt`] can be claimed (`A3-HIGH-12`).
#[allow(clippy::too_many_arguments)]
pub fn execute_cross_shard_outbound_lock(
    chain: &ChainDomain,
    source_shard: ShardId,
    dest_shard: ShardId,
    sequence: u64,
    sender: Address,
    sender_pubkey: &PublicKey,
    recipient: Address,
    asset_id: Hash32,
    amount: Amount,
    fee: Amount,
    signature_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let lock_id = cross_shard_outbound_lock_digest(
        chain,
        source_shard,
        dest_shard,
        sequence,
        &sender,
        &recipient,
        &asset_id,
        amount,
        fee,
    );
    if state.spent_nullifiers.contains(&lock_id) {
        return crate::already_done(
            state,
            lock_id,
            Amount::ZERO,
            "cross-shard outbound lock already recorded",
        );
    }
    if source_shard == dest_shard {
        return reject(
            state,
            lock_id,
            "cross-shard source_shard and dest_shard must differ",
        );
    }
    if amount.is_zero() {
        return reject(state, lock_id, "cross-shard lock amount must be > 0");
    }
    let required_fee = weight_min_fee_for_bytes(
        CROSS_SHARD_OUTBOUND_LOCK_FIXED_WIRE_BYTES.saturating_add(signature_bytes.len()),
        ctx,
    );
    if fee < required_fee {
        return reject(state, lock_id, "fee below weight-scaled minimum");
    }
    if !may_act(state, &sender, sender_pubkey)
        || Signature::from_bytes(signature_bytes)
            .is_none_or(|sig| !sender_pubkey.verify(lock_id.as_bytes(), &sig))
    {
        return reject(
            state,
            lock_id,
            "invalid cross-shard outbound lock signature",
        );
    }
    let src_u32 = u32::from(source_shard);
    let dst_u32 = u32::from(dest_shard);
    let cur_locked = Amount::from_bits(state.cross_shard_locked_bits(src_u32, dst_u32, &asset_id));
    let Some(next_locked) = cur_locked.checked_add(amount) else {
        return reject(state, lock_id, "cross-shard bridge locked balance overflow");
    };
    let mut accounts = Vec::new();
    let mut assets = Vec::new();
    if asset_id == Hash32::ZERO {
        let Some(total_debit) = amount.checked_add(fee) else {
            return reject(state, lock_id, "cross-shard lock debit overflow");
        };
        let new_bal = match debit_balance_checked(state, &sender, total_debit) {
            Ok(b) => b,
            Err(err) => return reject(state, lock_id, err),
        };
        accounts.push((sender, new_bal));
    } else {
        if !state.tokens.contains_key(&asset_id) {
            return reject(state, lock_id, "unknown token asset in cross-shard lock");
        }
        let Ok(units) = u64::try_from(amount.bits()) else {
            return reject(state, lock_id, "cross-shard token lock exceeds u64 units");
        };
        let cur_tok = state
            .asset_balances
            .get(&(sender, asset_id))
            .copied()
            .unwrap_or(0);
        let Some(next_tok) = cur_tok.checked_sub(units) else {
            return reject(state, lock_id, "insufficient token balance");
        };
        let new_bal = match debit_balance_checked(state, &sender, fee) {
            Ok(b) => b,
            Err(err) => return reject(state, lock_id, err),
        };
        accounts.push((sender, new_bal));
        assets.push((sender, asset_id, next_tok));
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![
            WalRecord::SetCrossShardLocked {
                source_shard: src_u32,
                dest_shard: dst_u32,
                asset_id,
                locked_bits: next_locked.bits(),
            },
            WalRecord::UpsertLaneOrBundle {
                tx_id: lock_id,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: assets,
                account_updates: accounts,
                fee_burned: fs.burned,
            },
        ],
        Some(fs),
        lock_id,
        amount,
        alloc::format!(
            "cross-shard outbound lock recorded for shard {} -> shard {} (seq {})",
            source_shard,
            dest_shard,
            sequence
        ),
    )
}

/// Verifies and settles an inbound [`CrossShardReceipt`] on `expected_dest_shard` against the
/// source shard's finalized outbound receipt Merkle root (`[E-07]`, `A3-HIGH-12`, `RA3-CRIT-05`).
///
/// Enforces:
/// 1. `receipt.dest_shard == expected_dest_shard` and `receipt.source_shard != receipt.dest_shard`.
/// 2. Non-zero `expected_source_outbound_root`, non-zero `receipt.sender`, and positive `amount`.
/// 3. Replay protection via [`CrossShardReceipt::receipt_nullifier`] in `state.spent_nullifiers`.
/// 4. Merkle inclusion proof via [`verify_cross_shard_receipt_proof`].
/// 5. **Isolated turnstile supply conservation (`A3-HIGH-12`, `RA3-CRIT-05`):** requires locked
///    bridge parity `state.cross_shard_locked_bits(source, dest, asset_id) >= receipt.amount` and
///    atomically decrements the dedicated locked balance via [`WalRecord::SetCrossShardLocked`]
///    so neither unbacked minting nor extension-rollup hijacking is possible.
pub fn execute_cross_shard_receipt_claim(
    expected_dest_shard: ShardId,
    receipt: &CrossShardReceipt,
    proof: &CrossShardReceiptProof,
    expected_source_outbound_root: &Hash32,
    state: &LedgerState,
) -> Outcome {
    let nullifier = receipt.receipt_nullifier();
    if state.spent_nullifiers.contains(&nullifier) {
        return crate::already_done(
            state,
            nullifier,
            Amount::ZERO,
            "cross-shard receipt already claimed",
        );
    }
    if *expected_source_outbound_root == Hash32::ZERO {
        return reject(
            state,
            nullifier,
            "cross-shard source outbound root must be non-zero",
        );
    }
    if receipt.sender == Address::ZERO {
        return reject(
            state,
            nullifier,
            "cross-shard receipt sender must be non-zero",
        );
    }
    if receipt.dest_shard != expected_dest_shard {
        return reject(
            state,
            nullifier,
            "cross-shard receipt dest_shard does not match this shard",
        );
    }
    if receipt.source_shard == receipt.dest_shard {
        return reject(
            state,
            nullifier,
            "cross-shard receipt source_shard and dest_shard must differ",
        );
    }
    if receipt.amount.is_zero() {
        return reject(state, nullifier, "cross-shard receipt amount must be > 0");
    }
    let src_u32 = u32::from(receipt.source_shard);
    let dst_u32 = u32::from(receipt.dest_shard);
    let locked =
        Amount::from_bits(state.cross_shard_locked_bits(src_u32, dst_u32, &receipt.asset_id));
    let Some(next_locked) = locked.checked_sub(receipt.amount) else {
        return reject(
            state,
            nullifier,
            "cross-shard receipt exceeds locked shard bridge turnstile balance",
        );
    };
    if !verify_cross_shard_receipt_proof(receipt, proof, expected_source_outbound_root) {
        return reject(
            state,
            nullifier,
            "invalid CrossShardReceipt Merkle inclusion proof",
        );
    }
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let mut asset_updates: Vec<(Address, Hash32, u64)> = Vec::new();
    if receipt.asset_id == Hash32::ZERO {
        if let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut stubs,
            &receipt.recipient,
            receipt.amount,
        ) {
            return reject(state, nullifier, err);
        }
    } else {
        if !state.tokens.contains_key(&receipt.asset_id) {
            return reject(
                state,
                nullifier,
                "unknown token asset in cross-shard receipt",
            );
        }
        if !state.accounts.contains_key(&receipt.recipient) {
            return reject(state, nullifier, "recipient Pocket not found");
        }
        let Ok(units) = u64::try_from(receipt.amount.bits()) else {
            return reject(
                state,
                nullifier,
                "cross-shard token receipt exceeds u64 units",
            );
        };
        let cur = state
            .asset_balances
            .get(&(receipt.recipient, receipt.asset_id))
            .copied()
            .unwrap_or(0);
        let Some(next) = cur.checked_add(units) else {
            return reject(state, nullifier, "recipient token balance overflow");
        };
        asset_updates.push((receipt.recipient, receipt.asset_id, next));
    }
    let mut records = vec![
        WalRecord::SetCrossShardLocked {
            source_shard: src_u32,
            dest_shard: dst_u32,
            asset_id: receipt.asset_id,
            locked_bits: next_locked.bits(),
        },
        WalRecord::UpsertLaneOrBundle {
            tx_id: nullifier,
            lane_update: None,
            order_updates: Vec::new(),
            asset_updates,
            account_updates: accounts.into_iter().collect(),
            fee_burned: Amount::ZERO,
        },
    ];
    records.extend(archive_stub_record(stubs));
    Change::receipt(
        records,
        None,
        nullifier,
        receipt.amount,
        alloc::format!(
            "cross-shard receipt settled from shard {} -> shard {} (seq {})",
            receipt.source_shard,
            receipt.dest_shard,
            receipt.sequence
        ),
    )
}

/// On-chain `RootOnly` cold-archive revival handler (`A3-HIGH-12`):
/// 1. Verifies the account owner's suite-agile revival authorization via
///    [`verify_revival_authorization`].
/// 2. Validates the `RootOnly` batch root, Merkle inclusion proof, epoch bounds, replay nullifier,
///    and optional [`HybridKeyBundle`] commitment via
///    [`LedgerState::revive_archived_account_root_only_records`].
/// 3. Emits atomic `[WalRecord::ReviveRootOnly, optional WalRecord::PublishKeyBundle]`.
pub fn execute_revive_root_only(
    chain: &ChainDomain,
    archive_root: Hash32,
    leaf: &ArchivedAccountLeaf,
    proof: &ArchiveInclusionProof,
    signature_bytes: &[u8],
    key_bundle: Option<HybridKeyBundle>,
    state: &LedgerState,
) -> Outcome {
    let nullifier = leaf.revival_nullifier(&archive_root);
    if state.spent_nullifiers.contains(&nullifier) {
        return crate::already_done(
            state,
            nullifier,
            Amount::ZERO,
            "archived account already revived",
        );
    }
    let active_pubkey = state
        .key_records
        .get(&leaf.address)
        .map_or(leaf.public_key, |r| r.active_pubkey);
    if verify_revival_authorization(chain, &archive_root, leaf, &active_pubkey, signature_bytes)
        .is_err()
    {
        return reject(state, nullifier, "invalid RootOnly revival authorization");
    }
    let records = match state.revive_archived_account_root_only_records(
        archive_root,
        leaf,
        proof,
        key_bundle,
    ) {
        Ok(recs) => recs,
        Err(err) => {
            return reject(
                state,
                nullifier,
                &alloc::format!("RootOnly archival revival rejected: {err:?}"),
            );
        }
    };
    Change::receipt(
        records,
        None,
        nullifier,
        leaf.balance,
        alloc::format!(
            "revived RootOnly archived account {} ({})",
            leaf.address.short_hex(),
            leaf.balance.format_symbolic()
        ),
    )
}

/// Encodes an [`ArchiveInclusionProof`] canonically for
/// [`NodeRpcRequest::ReviveArchivedAccount`] (`tag 119`):
/// `leaf_index (u64 LE) || depth (u8, <= MAX_ARCHIVE_PROOF_DEPTH) || depth * Hash32` (`DA-C1-4`).
#[must_use]
pub fn encode_archive_inclusion_proof(proof: &ArchiveInclusionProof) -> Option<Vec<u8>> {
    if proof.siblings.len() > MAX_ARCHIVE_PROOF_DEPTH {
        return None;
    }
    let depth = u8::try_from(proof.siblings.len()).ok()?;
    let mut out =
        Vec::with_capacity(9usize.saturating_add(proof.siblings.len().saturating_mul(32)));
    out.extend_from_slice(&proof.leaf_index.to_le_bytes());
    out.push(depth);
    for sib in &proof.siblings {
        out.extend_from_slice(sib.as_bytes());
    }
    Some(out)
}

/// Decodes a canonical `ArchiveInclusionProof` wire payload (`leaf_index: u64 LE || depth: u8 ||
/// depth * Hash32`, bounded by [`MAX_ARCHIVE_PROOF_DEPTH`]).
#[must_use]
pub fn decode_archive_inclusion_proof(bytes: &[u8]) -> Option<ArchiveInclusionProof> {
    if bytes.len() < 9 {
        return None;
    }
    let leaf_index = u64::from_le_bytes(bytes.get(0..8)?.try_into().ok()?);
    let depth = usize::from(*bytes.get(8)?);
    if depth > MAX_ARCHIVE_PROOF_DEPTH {
        return None;
    }
    let expected_len = 9usize.checked_add(depth.checked_mul(32)?)?;
    if bytes.len() != expected_len {
        return None;
    }
    let mut siblings = Vec::with_capacity(depth);
    let mut start = 9usize;
    for _ in 0..depth {
        let end = start.checked_add(32)?;
        let h: [u8; 32] = bytes.get(start..end)?.try_into().ok()?;
        siblings.push(Hash32::from_bytes(h));
        start = end;
    }
    Some(ArchiveInclusionProof {
        leaf_index,
        siblings,
    })
}

/// Encodes a non-empty slice of [`MultisigEscapeShare`]s canonically for
/// [`NodeRpcRequest::RotateMultisigWithEscape`] (`tag 114`, `DA-C1-4`).
#[must_use]
pub fn encode_multisig_escape_shares(shares: &[MultisigEscapeShare]) -> Option<Vec<u8>> {
    if shares.is_empty() || shares.len() > MAX_MULTISIG_MEMBERS {
        return None;
    }
    let count = u8::try_from(shares.len()).ok()?;
    let mut out = Vec::new();
    out.push(count);
    for share in shares {
        match share {
            MultisigEscapeShare::Fors {
                index,
                escape_pubkey,
                escape_sig,
            } => {
                let sig_bytes = escape_sig.to_bytes();
                let sig_len = u32::try_from(sig_bytes.len()).ok()?;
                out.push(1u8);
                out.push(*index);
                out.extend_from_slice(escape_pubkey.root.as_bytes());
                out.extend_from_slice(&sig_len.to_le_bytes());
                out.extend_from_slice(&sig_bytes);
            }
            MultisigEscapeShare::SlhDsa { index, signature } => {
                let sig_bytes = signature.to_bytes();
                let sig_len = u32::try_from(sig_bytes.len()).ok()?;
                out.push(2u8);
                out.push(*index);
                out.extend_from_slice(&sig_len.to_le_bytes());
                out.extend_from_slice(&sig_bytes);
            }
        }
    }
    Some(out)
}

/// Decodes a canonical [`MultisigEscapeShare`] list produced by [`encode_multisig_escape_shares`],
/// rejecting unknown tags, oversized lists, malformed signatures, and trailing bytes (`DA-C1-4`).
#[must_use]
pub fn decode_multisig_escape_shares(bytes: &[u8]) -> Option<Vec<MultisigEscapeShare>> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    let count = usize::from(*take(&mut pos, 1)?.first()?);
    if count == 0 || count > MAX_MULTISIG_MEMBERS {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = *take(&mut pos, 1)?.first()?;
        let index = *take(&mut pos, 1)?.first()?;
        match tag {
            1 => {
                let root = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
                let sig_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
                let sig_bytes = take(&mut pos, sig_len)?;
                let escape_sig = ForsFewTimeSignature::from_bytes(sig_bytes)?;
                out.push(MultisigEscapeShare::Fors {
                    index,
                    escape_pubkey: ForsFewTimePublicKey { root },
                    escape_sig,
                });
            }
            2 => {
                let sig_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
                let sig_bytes = take(&mut pos, sig_len)?;
                let signature = Signature::from_bytes(sig_bytes)?;
                out.push(MultisigEscapeShare::SlhDsa { index, signature });
            }
            _ => return None,
        }
    }
    (pos == bytes.len()).then_some(out)
}

/// Encodes a slice of 2D Cauchy RS [`Da2DCellSample`]s canonically for
/// [`NodeRpcRequest::SubmitExtensionBatchWithDa`] (`tag 117`, `DA-C1-4`).
#[must_use]
pub fn encode_da_2d_cell_samples(samples: &[Da2DCellSample]) -> Option<Vec<u8>> {
    if samples.len() > MAX_DA_SAMPLES_PER_RPC {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(samples.len() as u16).to_le_bytes());
    let push_proof = |proof: &[[u8; 32]], out: &mut Vec<u8>| -> Option<()> {
        if proof.len() > MAX_DA_SAMPLE_PROOF_DEPTH {
            return None;
        }
        out.push(proof.len() as u8);
        for node in proof {
            out.extend_from_slice(node);
        }
        Some(())
    };
    for s in samples {
        if s.cell.is_empty() || s.cell.len() > MAX_SHRED_PAYLOAD_BYTES {
            return None;
        }
        out.extend_from_slice(&s.row.to_le_bytes());
        out.extend_from_slice(&s.col.to_le_bytes());
        out.extend_from_slice(&(u32::try_from(s.cell.len()).ok()?).to_le_bytes());
        out.extend_from_slice(&s.cell);
        push_proof(&s.row_proof, &mut out)?;
        push_proof(&s.col_proof, &mut out)?;
        out.extend_from_slice(&s.row_root);
        out.extend_from_slice(&s.col_root);
        push_proof(&s.row_roots_proof, &mut out)?;
        push_proof(&s.col_roots_proof, &mut out)?;
    }
    Some(out)
}

/// Decodes a canonical [`Da2DCellSample`] list produced by [`encode_da_2d_cell_samples`],
/// enforcing per-sample bounds and rejecting trailing bytes (`DA-C1-4`).
#[must_use]
pub fn decode_da_2d_cell_samples(bytes: &[u8]) -> Option<Vec<Da2DCellSample>> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    let take_proof = |pos: &mut usize| -> Option<Vec<[u8; 32]>> {
        let depth = usize::from(*take(pos, 1)?.first()?);
        if depth > MAX_DA_SAMPLE_PROOF_DEPTH {
            return None;
        }
        let mut nodes = Vec::with_capacity(depth);
        for _ in 0..depth {
            let h: [u8; 32] = take(pos, 32)?.try_into().ok()?;
            nodes.push(h);
        }
        Some(nodes)
    };
    let count = usize::from(u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?));
    if count > MAX_DA_SAMPLES_PER_RPC {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let row = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?);
        let col = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?);
        let cell_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
        if cell_len == 0 || cell_len > MAX_SHRED_PAYLOAD_BYTES {
            return None;
        }
        let cell = take(&mut pos, cell_len)?.to_vec();
        let row_proof = take_proof(&mut pos)?;
        let col_proof = take_proof(&mut pos)?;
        let row_root: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
        let col_root: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
        let row_roots_proof = take_proof(&mut pos)?;
        let col_roots_proof = take_proof(&mut pos)?;
        out.push(Da2DCellSample {
            row,
            col,
            cell,
            row_proof,
            col_proof,
            row_root,
            col_root,
            row_roots_proof,
            col_roots_proof,
        });
    }
    (pos == bytes.len()).then_some(out)
}

/// Like [`execute_revive_root_only`], additionally enforcing `fee == Amount::ZERO` so revivers
/// cannot attach an uncharged non-zero `fee` (`HI-14`).
#[allow(clippy::too_many_arguments)]
pub fn execute_revive_root_only_with_fee(
    chain: &ChainDomain,
    archive_root: Hash32,
    leaf: &ArchivedAccountLeaf,
    proof: &ArchiveInclusionProof,
    signature_bytes: &[u8],
    key_bundle: Option<HybridKeyBundle>,
    fee: Amount,
    state: &LedgerState,
) -> Outcome {
    if !fee.is_zero() {
        return reject(
            state,
            leaf.revival_nullifier(&archive_root),
            "ReviveArchivedAccount requires fee == 0",
        );
    }
    execute_revive_root_only(
        chain,
        archive_root,
        leaf,
        proof,
        signature_bytes,
        key_bundle,
        state,
    )
}

/// Pure deterministic handler for [`NodeRpcRequest::ReviveArchivedAccount`] (`tag 119`, `HI-14`):
/// enforces `fee == Amount::ZERO` unconditionally before decoding and executing
/// [`execute_revive_root_only`].
pub fn execute_revive_archived_account_request(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
) -> Outcome {
    let NodeRpcRequest::ReviveArchivedAccount {
        tx_id,
        archive_root,
        leaf_bytes,
        inclusion_proof_bytes,
        key_bundle_bytes,
        auth_signature_bytes,
        fee,
    } = req
    else {
        return reject(state, Hash32::ZERO, "unexpected request variant");
    };
    if !fee.is_zero() {
        return reject(state, *tx_id, "ReviveArchivedAccount requires fee == 0");
    }
    let Some(leaf) = ArchivedAccountLeaf::from_bytes(leaf_bytes) else {
        return reject(state, *tx_id, "malformed ArchivedAccountLeaf payload");
    };
    let Some(proof) = decode_archive_inclusion_proof(inclusion_proof_bytes) else {
        return reject(state, *tx_id, "malformed ArchiveInclusionProof payload");
    };
    let key_bundle = if key_bundle_bytes.is_empty() {
        None
    } else {
        match HybridKeyBundle::from_bytes(key_bundle_bytes) {
            Some(kb) => Some(kb),
            None => {
                return reject(state, *tx_id, "malformed HybridKeyBundle payload");
            }
        }
    };
    let expected_nullifier = leaf.revival_nullifier(archive_root);
    if *tx_id != Hash32::ZERO && *tx_id != expected_nullifier {
        return reject(
            state,
            *tx_id,
            "ReviveArchivedAccount tx_id does not match leaf revival nullifier",
        );
    }
    execute_revive_root_only(
        chain,
        *archive_root,
        &leaf,
        &proof,
        auth_signature_bytes,
        key_bundle,
        state,
    )
}

pub(crate) const fn is_contract_opcode(opcode: u16) -> bool {
    opcode >= opcodes::OP_ACCOUNT_REGISTRATION && opcode <= opcodes::OP_VAULT
}

pub(crate) fn opcode_matches_request(opcode: u16, req: &NodeRpcRequest) -> bool {
    matches!(
        (opcode, req),
        (
            opcodes::OP_ACCOUNT_REGISTRATION,
            NodeRpcRequest::RegisterAccount { .. }
        ) | (
            opcodes::OP_AMM_POOLS,
            NodeRpcRequest::PoolLiquidity { .. } | NodeRpcRequest::PoolLiquidityWithCurve { .. }
        ) | (
            opcodes::OP_ATOMIC_SWAP_OFFERS,
            NodeRpcRequest::PostSwapOffer { .. }
                | NodeRpcRequest::AcceptSwapOffer { .. }
                | NodeRpcRequest::CancelSwapOffer { .. }
        ) | (opcodes::OP_BUNDLES, NodeRpcRequest::ExecuteBundle { .. })
            | (
                opcodes::OP_BURN_RECEIPTS,
                NodeRpcRequest::BurnWithReceipt { .. }
            )
            | (
                opcodes::OP_CANCELLABLE_SENDS,
                NodeRpcRequest::CreateCancellableSend { .. }
                    | NodeRpcRequest::CancelCancellableSend { .. }
            )
            | (
                opcodes::OP_CHEQUES,
                NodeRpcRequest::CashOrCancelCheck { .. }
            )
            | (
                opcodes::OP_COSIGNER_CANCEL,
                NodeRpcRequest::RegisterCopilot { .. } | NodeRpcRequest::CopilotCancelSend { .. }
            )
            | (
                opcodes::OP_CREDSCRIPT,
                NodeRpcRequest::LockScriptVault { .. } | NodeRpcRequest::SpendScriptVault { .. }
            )
            | (
                opcodes::OP_DEEDS,
                NodeRpcRequest::IssueOrTransferDeed { .. }
            )
            | (
                opcodes::OP_DEPOSIT_FILTER,
                NodeRpcRequest::SetDepositFilter { .. }
            )
            | (
                opcodes::OP_DROPS,
                NodeRpcRequest::CreateDrop { .. }
                    | NodeRpcRequest::ClaimDrop { .. }
                    | NodeRpcRequest::ReclaimDrop { .. }
            )
            | (
                opcodes::OP_ENDORSEMENTS,
                NodeRpcRequest::IssueOrRevokeEndorsement { .. }
            )
            | (
                opcodes::OP_FEE_SPONSORSHIP,
                NodeRpcRequest::ExecuteLimitedKey {
                    sponsor: Some(_),
                    ..
                }
            )
            | (
                opcodes::OP_FIAT_INDEXED_PAY,
                NodeRpcRequest::LocalCurrencyPayment { .. }
            )
            | (
                opcodes::OP_FREE_TRANSFERS,
                NodeRpcRequest::FreeDailyTransfer { .. }
            )
            | (
                opcodes::OP_GROUP_PLEDGES,
                NodeRpcRequest::CreateGroupPledge { .. }
                    | NodeRpcRequest::JoinGroupPledge { .. }
                    | NodeRpcRequest::FinalizeGroupPledge { .. }
            )
            | (
                opcodes::OP_GUARDIAN_KEYS,
                NodeRpcRequest::RegisterGuardianKey(_)
            )
            | (
                opcodes::OP_HANDLES,
                NodeRpcRequest::RegisterOrTransferHandle { .. }
                    | NodeRpcRequest::ReleaseHandle { .. }
            )
            | (
                opcodes::OP_HELD_PAYMENTS,
                NodeRpcRequest::CreateHeldPayment { .. }
                    | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            )
            | (
                opcodes::OP_HTLC,
                NodeRpcRequest::LockHtlc { .. }
                    | NodeRpcRequest::ClaimHtlc { .. }
                    | NodeRpcRequest::RefundHtlc { .. }
            )
            | (
                opcodes::OP_INHERITANCE,
                NodeRpcRequest::SetLegacySplitPolicy(_)
                    | NodeRpcRequest::ProofOfLife(_)
                    | NodeRpcRequest::CancelLegacyClaim(_)
            )
            | (
                opcodes::OP_KEY_ROTATION,
                NodeRpcRequest::RotateAccountKey(_)
                    | NodeRpcRequest::RegisterEscapeKey(_)
                    | NodeRpcRequest::ReplaceEscapeKey(_)
            )
            | (
                opcodes::OP_LANES,
                NodeRpcRequest::ParallelLanePay { .. }
                    | NodeRpcRequest::ParallelLanePayV2 { .. }
                    | NodeRpcRequest::LaneAdvance { .. }
            )
            | (
                opcodes::OP_METERED_CHEQUES,
                NodeRpcRequest::CashOrCancelMeteredCheck { .. }
            )
            | (
                opcodes::OP_MILESTONE_PLEDGES,
                NodeRpcRequest::CreateMilestonePledge { .. }
                    | NodeRpcRequest::VetoGroupPledge { .. }
            )
            | (
                opcodes::OP_OFFLINE_ALLOWANCE,
                NodeRpcRequest::OpenOfflineAllowance { .. }
                    | NodeRpcRequest::ClaimOfflinePayment { .. }
                    | NodeRpcRequest::CloseOfflineAllowance { .. }
            )
            | (
                opcodes::OP_ORACLE_FEEDS,
                NodeRpcRequest::SubmitPriceReport { .. }
            )
            | (
                opcodes::OP_ORDER_BOOK,
                NodeRpcRequest::PlaceOrder { .. } | NodeRpcRequest::CancelOrder { .. }
            )
            | (
                opcodes::OP_PAYCHAN,
                NodeRpcRequest::OpenPayChannel { .. }
                    | NodeRpcRequest::ClosePayChannel { .. }
                    | NodeRpcRequest::ClosePayChannelSubBit { .. }
                    | NodeRpcRequest::ReclaimPayChannel { .. }
            )
            | (
                opcodes::OP_POLLS,
                NodeRpcRequest::PollAction { .. } | NodeRpcRequest::SubmitHolderSignal { .. }
            )
            | (
                opcodes::OP_RECURRING_MANDATES,
                NodeRpcRequest::CreateRecurringMandate { .. }
                    | NodeRpcRequest::PullRecurringMandate { .. }
                    | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
            )
            | (
                opcodes::OP_RESTRICTED_KEYS,
                NodeRpcRequest::BindOrUseRestrictedKey { .. } | NodeRpcRequest::BindTradeKey { .. }
            )
            | (
                opcodes::OP_SESSION_KEYS,
                NodeRpcRequest::ExecuteLimitedKey { .. }
            )
            | (
                opcodes::OP_SMART_ORDER_ROUTER,
                NodeRpcRequest::BestPriceSwap { .. }
            )
            | (
                opcodes::OP_TOKEN_PAYMENTS,
                NodeRpcRequest::ConvertingPayment { .. } | NodeRpcRequest::TokenFeeTransfer { .. }
            )
            | (
                opcodes::OP_TOKENS,
                NodeRpcRequest::IssueToken { .. } | NodeRpcRequest::SendToken { .. }
            )
            | (
                opcodes::OP_VAULT,
                NodeRpcRequest::VaultDeposit(_)
                    | NodeRpcRequest::VaultQueueWithdrawal(_)
                    | NodeRpcRequest::VaultEmergencyCancel(_)
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::RuleSchedule;
    use xcr_contracts::account_registration::sign_account_registration;
    use xcr_contracts::fee_sponsorship::PaymasterVoucher;
    use xcr_contracts::keys::{account_keypair, sign_self_contained};
    use xcr_contracts::lanes::sign_parallel_lane_pay;
    use xcr_primitives::{AccountState, EpochId};
    use xcr_wire_protocol::rpc::NodeRpcResponse;

    fn mk_builder_tip(addr: Address, amount: Amount) -> BuilderTip {
        let mut raw = Vec::with_capacity(48);
        raw.push(0x01);
        raw.extend_from_slice(addr.as_bytes());
        // VarU128 LEB128 encoding for amount.bits()
        let mut v = amount.bits();
        loop {
            let mut byte = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            raw.push(byte);
            if v == 0 {
                break;
            }
        }
        let mut pos = 0;
        BuilderTip::decode_at(&raw, &mut pos).expect("valid BuilderTip")
    }

    fn setup_state(
        seeds: &[&[u8; 32]],
        credits: u128,
    ) -> (ChainDomain, Ctx, LedgerState, Vec<Address>) {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(credits).unwrap();
        state.circulating_supply = Amount::from_credits(credits * seeds.len() as u128).unwrap();
        let mut addrs = Vec::new();
        for seed in seeds {
            let kp = account_keypair(seed);
            let addr = kp.address();
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
            addrs.push(addr);
        }
        (chain, ctx, state, addrs)
    }

    fn lane_pay_req(
        chain: &ChainDomain,
        sender_seed: &[u8; 32],
        recipient: &Address,
        amount: Amount,
        fee: Amount,
        seq: u64,
    ) -> NodeRpcRequest {
        let (sender, sender_pubkey, tx_id, signature_bytes) =
            sign_parallel_lane_pay(chain, sender_seed, recipient, 1, seq, amount, fee)
                .expect("sign_parallel_lane_pay");
        NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient: *recipient,
            lane_id: 1,
            lane_seq: seq,
            amount,
            fee,
            signature_bytes,
        }
    }

    fn base_consensus_tx(
        chain: &ChainDomain,
        opcode: u16,
        req: &NodeRpcRequest,
        fee_cap: Amount,
    ) -> ConsensusTx {
        ConsensusTx {
            version: CONSENSUS_TX_VERSION_V1,
            opcode,
            shard_id: 0,
            chain_id_hash: consensus_chain_id_hash(chain),
            expiry_epoch: EpochId(100),
            fee_cap,
            payload: req.encode(),
            access_list: None,
            builder_tip: None,
            paymaster_voucher: None,
            extensions: Vec::new(),
        }
    }

    #[test]
    fn rejects_wrong_chain_id_hash_and_wrong_shard_id() {
        let s_alice = [0x11; 32];
        let s_bob = [0x22; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_bob], 100);
        let fee = crate::test_fee(&ctx);
        let req = lane_pay_req(
            &chain,
            &s_alice,
            &addrs[1],
            Amount::from_credits(1).unwrap(),
            fee,
            0,
        );
        let mut bad_chain = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        bad_chain.chain_id_hash = Hash32([0x99; 32]);
        assert!(matches!(
            execute_consensus_tx(&chain, &bad_chain, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        let mut bad_shard = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        bad_shard.shard_id = 7;
        assert!(matches!(
            execute_consensus_tx(&chain, &bad_shard, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
    }

    #[test]
    fn builder_tip_without_paymaster_debits_payer_and_credits_builder_conservatively() {
        let s_alice = [0x11; 32];
        let s_bob = [0x22; 32];
        let s_builder = [0x33; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_bob, &s_builder], 100);
        let (alice, bob, builder) = (addrs[0], addrs[1], addrs[2]);
        let pay_amt = Amount::from_credits(5).unwrap();
        let fee = crate::test_fee(&ctx);
        let tip = Amount::from_credits(2).unwrap();
        let req = lane_pay_req(&chain, &s_alice, &bob, pay_amt, fee, 0);
        let mut tx = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        tx.builder_tip = Some(mk_builder_tip(builder, tip));
        // `C-21`: Unauthorized relayer-injected builder_tip (without outer payer auth) MUST fail!
        assert!(matches!(
            execute_consensus_tx(&chain, &tx, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        // With payer's cryptographic outer signature committing to the envelope, it succeeds!
        let mut alice_kp = account_keypair(&s_alice);
        tx.sign_outer_auth(&chain, &mut alice_kp).unwrap();

        let initial_sum = state.accounts[&alice].state.balance.bits()
            + state.accounts[&bob].state.balance.bits()
            + state.accounts[&builder].state.balance.bits();

        let Outcome::Write(ch) = execute_consensus_tx(&chain, &tx, &mut state, &ctx) else {
            panic!("self-paid builder tip tx must succeed");
        };
        let unsettled: u128 = ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum();
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.accounts[&alice].state.balance,
            Amount::from_credits(100)
                .unwrap()
                .checked_sub(pay_amt)
                .unwrap()
                .checked_sub(fee)
                .unwrap()
                .checked_sub(tip)
                .unwrap()
        );
        assert_eq!(
            state.accounts[&bob].state.balance,
            Amount::from_credits(105).unwrap()
        );
        assert_eq!(
            state.accounts[&builder].state.balance,
            Amount::from_credits(102).unwrap()
        );
        let final_sum = state.accounts[&alice].state.balance.bits()
            + state.accounts[&bob].state.balance.bits()
            + state.accounts[&builder].state.balance.bits()
            + state.total_burned.bits()
            + unsettled;
        assert_eq!(final_sum, initial_sum, "exact XCR conservation");
    }

    #[test]
    fn paymaster_enforces_tx_id_payer_and_fee_plus_tip_cap_without_double_debit_or_clobber() {
        let s_alice = [0x11; 32];
        let s_sponsor = [0x22; 32];
        let s_builder = [0x33; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_sponsor, &s_builder], 100);
        let (alice, sponsor, builder) = (addrs[0], addrs[1], addrs[2]);
        let pay_amt = Amount::from_credits(5).unwrap();
        let fee = crate::test_fee(&ctx);
        let tip = Amount::from_credits(1).unwrap();
        // Alice pays `sponsor` directly AND `sponsor` sponsors the fee + tip (tests no clobber!).
        let req = lane_pay_req(&chain, &s_alice, &sponsor, pay_amt, fee, 0);
        let mut tx = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        tx.builder_tip = Some(mk_builder_tip(builder, tip));
        // `C-21`: Unauthorized relayer-injected builder_tip (without outer payer auth) MUST fail!
        assert!(matches!(
            execute_consensus_tx(&chain, &tx, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        // With payer's cryptographic outer signature committing to the envelope, it succeeds!
        let mut alice_kp = account_keypair(&s_alice);
        tx.sign_outer_auth(&chain, &mut alice_kp).unwrap();
        let target_id = tx.try_paymaster_tx_id(&chain).unwrap();

        let sign_voucher = |payer: Address, tx_id: Hash32, max_xcr_fee: Amount| {
            let mut sp_kp = account_keypair(&s_sponsor);
            let mut v = PaymasterVoucher {
                sponsor,
                payer,
                nonce: 1,
                tx_id,
                token_id: Hash32::ZERO,
                max_token_fee: Amount::ZERO,
                max_xcr_fee,
                expiry_epoch: EpochId(100),
                sponsor_sig: Vec::new(),
            };
            let d = paymaster_voucher_digest(&chain, &v);
            v.sponsor_sig = sign_self_contained(&mut sp_kp, d.as_bytes());
            v
        };

        // 1. Wrong voucher.tx_id rejected.
        let mut alice_kp = account_keypair(&s_alice);
        let mut bad_txid = tx.clone();
        bad_txid.paymaster_voucher = Some(sign_voucher(
            alice,
            Hash32([0x55; 32]),
            fee.checked_add(tip).unwrap(),
        ));
        bad_txid.sign_outer_auth(&chain, &mut alice_kp).unwrap();
        assert!(matches!(
            execute_consensus_tx(&chain, &bad_txid, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 2. Wrong voucher.payer rejected.
        let mut bad_payer = tx.clone();
        bad_payer.paymaster_voucher = Some(sign_voucher(
            builder,
            target_id,
            fee.checked_add(tip).unwrap(),
        ));
        bad_payer.sign_outer_auth(&chain, &mut alice_kp).unwrap();
        assert!(matches!(
            execute_consensus_tx(&chain, &bad_payer, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 3. fee + tip > voucher.max_xcr_fee rejected (prevents sponsor drain via builder_tip).
        let mut drain_tx = tx.clone();
        drain_tx.paymaster_voucher = Some(sign_voucher(alice, target_id, fee));
        drain_tx.sign_outer_auth(&chain, &mut alice_kp).unwrap();
        assert!(matches!(
            execute_consensus_tx(&chain, &drain_tx, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 4. Valid voucher + outer payer signature succeeds with zero double-debit, zero clobber
        //    of sponsor's +5 XCR receipt from Alice, and exact conservation.
        let max_fee = fee.checked_add(tip).unwrap();
        tx.paymaster_voucher = Some(sign_voucher(alice, target_id, max_fee));
        tx.sign_outer_auth(&chain, &mut alice_kp).unwrap();
        let initial_sum = state.accounts[&alice].state.balance.bits()
            + state.accounts[&sponsor].state.balance.bits()
            + state.accounts[&builder].state.balance.bits();

        let Outcome::Write(ch) = execute_consensus_tx(&chain, &tx, &mut state, &ctx) else {
            panic!("valid sponsored tx must succeed");
        };
        let unsettled: u128 = ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum();
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        // Alice paid ONLY the 5 XCR transfer (fee was reimbursed from sponsor!).
        assert_eq!(
            state.accounts[&alice].state.balance,
            Amount::from_credits(95).unwrap()
        );
        // Sponsor received +5 XCR from Alice and paid `fee + tip` (not clobbered!).
        assert_eq!(
            state.accounts[&sponsor].state.balance,
            Amount::from_credits(105)
                .unwrap()
                .checked_sub(fee)
                .unwrap()
                .checked_sub(tip)
                .unwrap()
        );
        // Builder received +1 XCR tip.
        assert_eq!(
            state.accounts[&builder].state.balance,
            Amount::from_credits(101).unwrap()
        );
        let final_sum = state.accounts[&alice].state.balance.bits()
            + state.accounts[&sponsor].state.balance.bits()
            + state.accounts[&builder].state.balance.bits()
            + state.total_burned.bits()
            + unsettled;
        assert_eq!(final_sum, initial_sum, "exact sponsored XCR conservation");
    }

    #[test]
    fn missing_five_opcodes_match_their_requests() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let kp = account_keypair(&[0x77; 32]);
        let limit = Amount::from_credits(10).unwrap();
        let (_, _, sig) = sign_account_registration(&chain, &[0x77; 32], limit, Amount::ZERO);
        let reg = NodeRpcRequest::RegisterAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            grant_from_miner: Amount::ZERO,
            daily_limit: limit,
            signature: sig,
        };
        assert!(opcode_matches_request(
            opcodes::OP_ACCOUNT_REGISTRATION,
            &reg
        ));
        assert!(!opcode_matches_request(opcodes::OP_LANES, &reg));
    }

    #[test]
    fn high02_and_c21_access_list_discount_token_paymaster_and_zero_xcr_onboarding() {
        use xcr_contracts::tokens::sign_token_send;
        use xcr_state::StoredToken;

        let s_alice = [0xA1; 32];
        let s_bob = [0xB2; 32];
        let s_sponsor = [0xC3; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_bob, &s_sponsor], 100);
        let (alice, bob, sponsor) = (addrs[0], addrs[1], addrs[2]);
        let mut alice_kp = account_keypair(&s_alice);
        let mut sponsor_kp = account_keypair(&s_sponsor);

        // 1. Empty AccessList MUST NOT grant 15% discount and MUST be rejected (`08 HIGH-02`).
        let fee = crate::test_fee(&ctx);
        let req = lane_pay_req(
            &chain,
            &s_alice,
            &bob,
            Amount::from_credits(1).unwrap(),
            fee,
            0,
        );
        let mut empty_al_tx = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        empty_al_tx.access_list = Some(AccessList {
            read_keys: Vec::new(),
            write_keys: Vec::new(),
        });
        assert_eq!(
            required_consensus_fee(&empty_al_tx, ctx.min_fee),
            required_consensus_fee(
                &base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee),
                ctx.min_fee
            )
        );
        empty_al_tx.sign_outer_auth(&chain, &mut alice_kp).unwrap();
        assert!(matches!(
            execute_consensus_tx(&chain, &empty_al_tx, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 2. Incomplete AccessList (omitting recipient `bob` from `write_keys`) MUST be rejected;
        //    complete AccessList declaring `[alice, bob]` succeeds with 15% discount!
        let mut partial_al_tx = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        partial_al_tx.access_list = Some(access_list_for_accounts(&[], &[alice]));
        partial_al_tx
            .sign_outer_auth(&chain, &mut alice_kp)
            .unwrap();
        assert!(matches!(
            execute_consensus_tx(&chain, &partial_al_tx, &mut state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        let mut complete_al_tx = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        complete_al_tx.access_list = Some(access_list_for_accounts(&[], &[alice, bob]));
        complete_al_tx
            .sign_outer_auth(&chain, &mut alice_kp)
            .unwrap();
        assert!(
            required_consensus_fee(&complete_al_tx, ctx.min_fee)
                < required_consensus_fee(
                    &base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee),
                    ctx.min_fee
                )
        );
        let Outcome::Write(ch_al) = execute_consensus_tx(&chain, &complete_al_tx, &mut state, &ctx)
        else {
            panic!("complete AccessList with valid outer auth must succeed");
        };
        for r in ch_al.records {
            state.apply_in_memory(r, true);
        }

        // 3. Zero-XCR account `zero_user` executes `SendToken` sponsored by `sponsor` and
        //    reimburses `sponsor` in token units (`08 HIGH-02`)!
        let s_zero = [0xD4; 32];
        let mut zero_kp = account_keypair(&s_zero);
        let zero_addr = zero_kp.address();
        let token_id = Hash32([0x77; 32]);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: zero_addr,
                public_key: zero_kp.public_key(),
                state: AccountState::new(Amount::ZERO, Amount::from_credits(10).unwrap()),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertToken {
                tx_id: Hash32([0x78; 32]),
                asset: Some(StoredToken {
                    asset_id: token_id,
                    issuer: sponsor,
                    ticker: alloc::string::String::from("USDX"),
                    total_supply: 1_000,
                    decimals: 2,
                }),
                balance_updates: vec![(zero_addr, token_id, 500), (sponsor, token_id, 500)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        let (snd, spk, stx_id, ssig) =
            sign_token_send(&chain, &s_zero, &token_id, &bob, 100, fee, [0x19; 16]);
        let send_tok_req = NodeRpcRequest::SendToken {
            xfer_id: stx_id,
            sender: snd,
            sender_pubkey: spk,
            recipient: bob,
            asset_id: token_id,
            units: 100,
            fee,
            salt: [0x19; 16],
            signature_bytes: ssig,
        };
        let mut tok_tx = base_consensus_tx(&chain, opcodes::OP_TOKENS, &send_tok_req, fee);
        let pm_target = tok_tx.try_paymaster_tx_id(&chain).unwrap();
        let mut voucher = PaymasterVoucher {
            sponsor,
            payer: zero_addr,
            nonce: 9,
            tx_id: pm_target,
            token_id,
            max_token_fee: Amount::from_bits(25),
            max_xcr_fee: fee,
            expiry_epoch: EpochId(100),
            sponsor_sig: Vec::new(),
        };
        let vd = paymaster_voucher_digest(&chain, &voucher);
        voucher.sponsor_sig = sign_self_contained(&mut sponsor_kp, vd.as_bytes());
        tok_tx.paymaster_voucher = Some(voucher);
        tok_tx.sign_outer_auth(&chain, &mut zero_kp).unwrap();

        let sponsor_xcr_before = state.accounts[&sponsor].state.balance;
        let Outcome::Write(ch_tok) = execute_consensus_tx(&chain, &tok_tx, &mut state, &ctx) else {
            panic!("0-XCR user token transfer with token-reimbursed PaymasterVoucher must succeed");
        };
        for r in ch_tok.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.accounts[&zero_addr].state.balance, Amount::ZERO);
        assert_eq!(
            state.accounts[&sponsor].state.balance,
            sponsor_xcr_before.checked_sub(fee).unwrap()
        );
        assert_eq!(state.asset_balances[&(zero_addr, token_id)], 375);
        assert_eq!(state.asset_balances[&(bob, token_id)], 100);
        assert_eq!(state.asset_balances[&(sponsor, token_id)], 525);

        // 4. BI-H06 canonical fee helpers match exact formulas and unwrap cookies.
        let wrapped = NodeRpcRequest::WithCookie {
            cookie: [0xAA; 8],
            inner: alloc::boxed::Box::new(send_tok_req.clone()),
        };
        assert_eq!(
            weight_scaled_fee(&wrapped, ctx.min_fee.bits()),
            weight_scaled_fee(&send_tok_req, ctx.min_fee.bits())
        );
        assert_eq!(required_min_fee_bits(0, 11), 22);
        assert_eq!(required_min_fee_bits(1, 11), 11);
        assert_eq!(required_min_fee_bits(3, 11), 11 + 2 * 6); // div_ceil(11, 2) == 6
    }

    #[test]
    fn p_c08_zero_xcr_strict_daily_limit_paymaster_wal_replay_and_step_conservation() {
        use xcr_contracts::tokens::sign_token_send;
        use xcr_state::StoredToken;

        let s_zero = [0xE1; 32];
        let s_bob = [0xE2; 32];
        let s_sponsor = [0xE3; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_bob, &s_sponsor], 100);
        let (bob, sponsor) = (addrs[0], addrs[1]);
        let mut zero_kp = account_keypair(&s_zero);
        let zero_addr = zero_kp.address();
        let mut sponsor_kp = account_keypair(&s_sponsor);
        let token_id = Hash32([0x88; 32]);

        // Strict 0-XCR user with `daily_limit == Amount::ZERO`!
        let init_records = vec![
            WalRecord::UpsertAccount {
                address: zero_addr,
                public_key: zero_kp.public_key(),
                state: AccountState::new(Amount::ZERO, Amount::ZERO),
            },
            WalRecord::UpsertToken {
                tx_id: Hash32([0x89; 32]),
                asset: Some(StoredToken {
                    asset_id: token_id,
                    issuer: sponsor,
                    ticker: alloc::string::String::from("ZERO"),
                    total_supply: 500,
                    decimals: 0,
                }),
                balance_updates: vec![(zero_addr, token_id, 500)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
        ];
        for r in &init_records {
            state.apply_in_memory(r.clone(), true);
        }

        // Build fresh clone of exact pre-state to verify full WAL replay from scratch.
        let mut replay_state = state.clone();
        let pre_root = state.compute_state_merkle_root();
        let pre_supply_bits = state.accounts_total_bits;

        let fee = crate::test_fee(&ctx);
        let (snd, spk, stx_id, ssig) =
            sign_token_send(&chain, &s_zero, &token_id, &bob, 120, fee, [0x2A; 16]);
        let send_tok_req = NodeRpcRequest::SendToken {
            xfer_id: stx_id,
            sender: snd,
            sender_pubkey: spk,
            recipient: bob,
            asset_id: token_id,
            units: 120,
            fee,
            salt: [0x2A; 16],
            signature_bytes: ssig,
        };
        let mut tok_tx = base_consensus_tx(&chain, opcodes::OP_TOKENS, &send_tok_req, fee);
        let pm_target = tok_tx.try_paymaster_tx_id(&chain).unwrap();
        let mut voucher = PaymasterVoucher {
            sponsor,
            payer: zero_addr,
            nonce: 42,
            tx_id: pm_target,
            token_id: Hash32::ZERO,
            max_token_fee: Amount::ZERO,
            max_xcr_fee: fee,
            expiry_epoch: EpochId(100),
            sponsor_sig: Vec::new(),
        };
        let vd = paymaster_voucher_digest(&chain, &voucher);
        voucher.sponsor_sig = sign_self_contained(&mut sponsor_kp, vd.as_bytes());
        tok_tx.paymaster_voucher = Some(voucher);
        tok_tx.sign_outer_auth(&chain, &mut zero_kp).unwrap();

        let Outcome::Write(ch) = execute_consensus_tx(&chain, &tok_tx, &mut state, &ctx) else {
            panic!("0-XCR user with strict daily_limit=0 sponsored SendToken must succeed");
        };
        // Zero-clone `LedgerUndoLog` rollback leaves `state` bit-identical before WAL apply!
        assert_eq!(state.compute_state_merkle_root(), pre_root);
        assert_eq!(state.accounts[&zero_addr].state.balance, Amount::ZERO);
        assert_eq!(state.accounts[&zero_addr].state.daily_limit, Amount::ZERO);

        // No emitted WAL record may transiently advance or touch `zero_addr`'s balance!
        for rec in &ch.records {
            assert!(
                !rec.account_updates().iter().any(|(a, _)| *a == zero_addr),
                "sponsored 0-XCR payer must not appear in inner WAL account_updates"
            );
        }

        let unsettled_bits: u128 = ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum();

        // Apply every WAL record step-by-step on BOTH `state` and `replay_state`, checking
        // strict supply conservation (zero transient inflation!) at EVERY single step.
        for rec in &ch.records {
            state.apply_in_memory(rec.clone(), true);
            replay_state.apply_in_memory(rec.clone(), true);
            assert!(
                state.accounts_total_bits + state.locked_contracts_total_bits <= pre_supply_bits,
                "transient supply inflation detected at WAL step"
            );
            assert_eq!(state.accounts[&zero_addr].state.balance, Amount::ZERO);
            assert_eq!(state.accounts[&zero_addr].state.daily_spent, Amount::ZERO);
        }

        assert_eq!(
            state.accounts_total_bits
                + state.locked_contracts_total_bits
                + state.total_burned.bits()
                + unsettled_bits,
            pre_supply_bits,
            "exact supply conservation after sponsored WAL replay"
        );
        assert_eq!(state.asset_balances[&(zero_addr, token_id)], 380);
        assert_eq!(state.asset_balances[&(bob, token_id)], 120);
        assert_eq!(
            state.compute_state_merkle_root(),
            replay_state.compute_state_merkle_root(),
            "replayed LedgerState must yield bit-identical state_merkle_root"
        );
    }

    #[test]
    fn a3_high_12_cross_shard_turnstile_blocks_unbacked_minting_and_revive_root_only_works() {
        use xcr_contracts::cross_shard::{
            build_cross_shard_receipt_proof, compute_outbound_receipts_root,
        };
        use xcr_state::archival_revival_signing_digest;

        let s_alice = [0x91; 32];
        let s_bob = [0x92; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_bob], 100);
        let (alice, bob) = (addrs[0], addrs[1]);
        let mut alice_kp = account_keypair(&s_alice);
        let initial_supply = state.accounts_total_bits;

        let amt = Amount::from_credits(5).unwrap();
        let receipt = CrossShardReceipt {
            source_shard: 0,
            dest_shard: 2,
            source_epoch: 10,
            sequence: 1,
            sender: alice,
            recipient: bob,
            asset_id: Hash32::ZERO,
            amount: amt,
            payload_hash: Hash32([0x44; 32]),
        };
        let root = compute_outbound_receipts_root(core::slice::from_ref(&receipt)).unwrap();
        let proof = build_cross_shard_receipt_proof(core::slice::from_ref(&receipt), 0).unwrap();

        // 1. Unbacked minting MUST be rejected before outbound lock parity exists!
        assert!(matches!(
            execute_cross_shard_receipt_claim(2, &receipt, &proof, &root, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 2. Lock outbound funds into shard (0 -> 2) bridge turnstile, then claim receipt!
        let fee = crate::test_fee(&ctx);
        let lock_digest = cross_shard_outbound_lock_digest(
            &chain,
            0,
            2,
            1,
            &alice,
            &bob,
            &Hash32::ZERO,
            amt,
            fee,
        );
        let lock_sig = sign_self_contained(&mut alice_kp, lock_digest.as_bytes());
        let Outcome::Write(lock_ch) = execute_cross_shard_outbound_lock(
            &chain,
            0,
            2,
            1,
            alice,
            &alice_kp.public_key(),
            bob,
            Hash32::ZERO,
            amt,
            fee,
            &lock_sig,
            &state,
            &ctx,
        ) else {
            panic!("cross-shard outbound lock must succeed");
        };
        let unsettled: u128 = lock_ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum();
        for r in lock_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.accounts_total_bits
                + state.locked_contracts_total_bits
                + state.total_burned.bits()
                + unsettled,
            initial_supply
        );

        let Outcome::Write(claim_ch) =
            execute_cross_shard_receipt_claim(2, &receipt, &proof, &root, &state)
        else {
            panic!("backed cross-shard receipt claim must succeed");
        };
        for r in claim_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.accounts[&bob].state.balance,
            Amount::from_credits(105).unwrap()
        );
        assert_eq!(state.locked_contracts_total_bits, 0);
        assert_eq!(
            state.accounts_total_bits
                + state.locked_contracts_total_bits
                + state.total_burned.bits()
                + unsettled,
            initial_supply
        );

        // 3. On-chain `ReviveRootOnly` handler verifies owner signature + Merkle inclusion + replay!
        let s_dormant = [0x93; 32];
        let mut dormant_kp = account_keypair(&s_dormant);
        let dormant = dormant_kp.address();
        let dormant_bal = Amount::from_credits(12).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: dormant,
                public_key: dormant_kp.public_key(),
                state: AccountState::new(dormant_bal, dormant_bal),
            },
            true,
        );
        let (batch_root, batch) = state
            .archive_accounts_root_only(&[dormant], EpochId(50), Amount::from_bits(1), false, true)
            .unwrap()
            .expect("RootOnly archival must produce batch");
        assert!(!state.accounts.contains_key(&dormant));
        let (leaf, inc_proof) = batch.tree.prove(&dormant).unwrap();

        // Wrong signature rejected!
        let bad_sig = sign_self_contained(&mut alice_kp, b"wrong");
        assert!(matches!(
            execute_revive_root_only(
                &chain,
                batch_root.root,
                &leaf,
                &inc_proof,
                &bad_sig,
                None,
                &state
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // Valid owner signature revives account atomically via `WalRecord::ReviveRootOnly`!
        let auth_digest = archival_revival_signing_digest(&chain, &batch_root.root, &leaf);
        let good_sig = sign_self_contained(&mut dormant_kp, auth_digest.as_bytes());
        let Outcome::Write(rev_ch) = execute_revive_root_only(
            &chain,
            batch_root.root,
            &leaf,
            &inc_proof,
            &good_sig,
            None,
            &state,
        ) else {
            panic!("valid RootOnly revival must write WalRecord::ReviveRootOnly");
        };
        for r in rev_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.accounts[&dormant].state.balance, dormant_bal);

        // Replay is refused as already done (no double-mint!).
        assert!(matches!(
            execute_revive_root_only(
                &chain,
                batch_root.root,
                &leaf,
                &inc_proof,
                &good_sig,
                None,
                &state
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("already revived")
        ));
    }

    #[test]
    fn ra3_crit05_extension_rollup_cannot_touch_or_drain_cross_shard_bridge_funds() {
        use crate::extension_rollup::{
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, encode_authenticated_extension_proof,
            prove_extension_stark_proof_384, register_extension, register_extension_digest,
            submit_extension_batch,
        };
        use xcr_contracts::extension_rollup::{
            ExtensionBatchSubmission, ExtensionRegistryEntry, extension_batch_digest,
        };

        let s_alice = [0xA1; 32];
        let s_attacker = [0xA2; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_attacker], 100);
        let (alice, attacker) = (addrs[0], addrs[1]);
        let mut alice_kp = account_keypair(&s_alice);
        let mut attacker_kp = account_keypair(&s_attacker);

        // 1. Alice locks 10 XCR in the (shard 0 -> shard 1) cross-shard bridge turnstile.
        let bridge_amt = Amount::from_credits(10).unwrap();
        let lock_fee = crate::test_fee(&ctx);
        let lock_dig = cross_shard_outbound_lock_digest(
            &chain,
            0,
            1,
            1,
            &alice,
            &alice,
            &Hash32::ZERO,
            bridge_amt,
            lock_fee,
        );
        let lock_sig = sign_self_contained(&mut alice_kp, lock_dig.as_bytes());
        let Outcome::Write(lock_ch) = execute_cross_shard_outbound_lock(
            &chain,
            0,
            1,
            1,
            alice,
            &alice_kp.public_key(),
            alice,
            Hash32::ZERO,
            bridge_amt,
            lock_fee,
            &lock_sig,
            &state,
            &ctx,
        ) else {
            panic!("cross-shard outbound lock must succeed");
        };
        for r in lock_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.cross_shard_locked_bits(0, 1, &Hash32::ZERO),
            bridge_amt.bits()
        );
        assert!(
            state.extension_locked.is_empty(),
            "cross-shard locks must be completely isolated from state.extension_locked"
        );

        // 2. Attacker registers an extension rollup using `extension_id = cross_shard_bridge_id(0, 1)`
        //    and attempts to withdraw even 1 bit of the bridge funds via a fully valid operator-signed
        //    + STARK-proved batch -> MUST BE REJECTED!
        let hijack_id = cross_shard_bridge_id(0, 1);
        let root0 = Hash32([0x11; 32]);
        let root1 = Hash32([0x22; 32]);
        let entry = ExtensionRegistryEntry::new(
            hijack_id,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            root0,
            attacker,
            Amount::from_credits(1).unwrap(),
        );
        let reg_fee = crate::test_fee(&ctx);
        let reg_dig = register_extension_digest(&chain, &entry, reg_fee);
        let reg_sig = sign_self_contained(&mut attacker_kp, reg_dig.as_bytes());
        let Outcome::Write(reg_ch) = register_extension(
            &chain,
            entry,
            &attacker_kp.public_key(),
            &reg_sig,
            reg_fee,
            &state,
            &ctx,
        ) else {
            panic!("registering isolated extension id succeeds with zero extension_locked");
        };
        for r in reg_ch.records {
            state.apply_in_memory(r, true);
        }

        let mut drain_sub = ExtensionBatchSubmission {
            extension_id: hijack_id,
            batch_nonce: 1,
            prev_state_root: root0,
            new_state_root: root1,
            withdrawals: vec![(attacker, Hash32::ZERO, Amount::from_bits(1))],
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: Vec::new(),
        };
        let bdig = extension_batch_digest(&chain, &drain_sub);
        let raw_stark =
            prove_extension_stark_proof_384(&hijack_id, &root0, &bdig, [0x44; 32]).unwrap();
        let op_sig = sign_self_contained(&mut attacker_kp, bdig.as_bytes());
        drain_sub.proof =
            encode_authenticated_extension_proof(&attacker_kp.public_key(), &op_sig, &raw_stark)
                .unwrap();

        assert!(
            matches!(
                submit_extension_batch(&chain, &drain_sub, &state, &ctx),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("turnstile")
            ),
            "extension rollup registered at cross_shard_bridge_id MUST NOT withdraw a single bit of cross-shard bridge funds"
        );
        assert_eq!(
            state.cross_shard_locked_bits(0, 1, &Hash32::ZERO),
            bridge_amt.bits()
        );
    }

    #[test]
    fn ra3_high04_sponsored_cancel_swap_offer_conserves_supply_without_double_debit() {
        use crate::atomic_swap_offers::swap_cancel_digest;
        use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;

        let s_alice = [0xB1; 32];
        let s_sponsor = [0xB2; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_sponsor], 100);
        let (alice, sponsor) = (addrs[0], addrs[1]);
        let mut alice_kp = account_keypair(&s_alice);
        let mut sponsor_kp = account_keypair(&s_sponsor);
        let initial_total = state.accounts_total_bits;
        state.circulating_supply = Amount::from_bits(initial_total);
        let mut unsettled_worker_fees_bits = 0u128;

        // 1. Alice posts an AtomicSwapOffer escrowing 5 XCR.
        let offer_amt = Amount::from_credits(5).unwrap();
        let offer = AtomicSwapOffer::sign_new(
            &chain,
            &s_alice,
            offer_amt,
            "BTC",
            "0.001",
            Hash32([0x5A; 32]),
            3_600,
            ctx.now_unix + 7_200,
        )
        .unwrap();
        let post_req = NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer.to_bytes(),
        };
        let Outcome::Write(post_ch) =
            crate::execute(&chain, &post_req, &state, &ctx).expect("PostSwapOffer handled")
        else {
            panic!("PostSwapOffer must succeed");
        };
        unsettled_worker_fees_bits += post_ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum::<u128>();
        for r in post_ch.records {
            state.apply_in_memory(r, true);
        }
        let alice_after_post = state.accounts[&alice].state.balance;
        let sponsor_before = state.accounts[&sponsor].state.balance;

        // Clone exact pre-cancel state to replay ALL emitted WAL records on a fresh LedgerState!
        let mut replay_state = state.clone();

        // 2. Alice submits `CancelSwapOffer` (net-crediting inner op: refunds 5 XCR - cancel_fee)
        //    wrapped in `ConsensusTx` and sponsored by `sponsor` via `PaymasterVoucher`!
        let cancel_fee = crate::test_fee(&ctx);
        let cancel_dig = swap_cancel_digest(&chain, &offer.offer_id, &alice, cancel_fee);
        let cancel_sig = sign_self_contained(&mut alice_kp, cancel_dig.as_bytes());
        let cancel_req = NodeRpcRequest::CancelSwapOffer {
            offer_id: offer.offer_id,
            maker: alice,
            maker_pubkey: alice_kp.public_key(),
            fee: cancel_fee,
            signature_bytes: cancel_sig,
        };
        let mut ctx_tx = base_consensus_tx(
            &chain,
            opcodes::OP_ATOMIC_SWAP_OFFERS,
            &cancel_req,
            cancel_fee,
        );
        let pm_target = ctx_tx.try_paymaster_tx_id(&chain).unwrap();
        let mut voucher = PaymasterVoucher {
            sponsor,
            payer: alice,
            nonce: 77,
            tx_id: pm_target,
            token_id: Hash32::ZERO,
            max_token_fee: Amount::ZERO,
            max_xcr_fee: cancel_fee,
            expiry_epoch: EpochId(100),
            sponsor_sig: Vec::new(),
        };
        let vd = paymaster_voucher_digest(&chain, &voucher);
        voucher.sponsor_sig = sign_self_contained(&mut sponsor_kp, vd.as_bytes());
        ctx_tx.paymaster_voucher = Some(voucher);
        ctx_tx.sign_outer_auth(&chain, &mut alice_kp).unwrap();

        let Outcome::Write(ch) = execute_consensus_tx(&chain, &ctx_tx, &mut state, &ctx) else {
            panic!("sponsored CancelSwapOffer must succeed");
        };
        let cancel_unsettled: u128 = ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum();
        unsettled_worker_fees_bits += cancel_unsettled;

        for (idx, rec) in ch.records.iter().enumerate() {
            state.apply_in_memory(rec.clone(), true);
            replay_state.apply_in_memory(rec.clone(), true);
            // Note: `CancelSwapOffer` emits `(UpsertLaneOrBundle [credit maker], RemoveSwapOffer [release lock])`;
            // once `RemoveSwapOffer` has run (and on every subsequent paymaster settlement record),
            // total supply MUST NEVER transiently inflate above `initial_total`.
            if idx >= 1 {
                assert!(
                    state.accounts_total_bits + state.locked_contracts_total_bits <= initial_total,
                    "transient supply inflation detected at WAL step {idx}"
                );
            }
        }

        // Exact balances: Alice receives 100% of 5 XCR escrow back (zero fee charged to Alice);
        // Sponsor pays `cancel_fee` exactly once; total supply conserved bit-for-bit!
        assert_eq!(
            state.accounts[&alice].state.balance,
            alice_after_post.checked_add(offer_amt).unwrap(),
            "Alice must receive 100% of cancelled swap offer escrow without paying fee"
        );
        assert_eq!(
            state.accounts[&sponsor].state.balance,
            sponsor_before.checked_sub(cancel_fee).unwrap(),
            "Sponsor must pay cancel_fee exactly once"
        );
        assert_eq!(state.locked_contracts_total_bits, 0);
        assert_eq!(
            state.accounts_total_bits
                + state.locked_contracts_total_bits
                + state.total_burned.bits()
                + unsettled_worker_fees_bits,
            initial_total,
            "exact supply conservation violated (zero vanished XCR bits)"
        );
        assert_eq!(
            state.compute_state_merkle_root(),
            replay_state.compute_state_merkle_root(),
            "fresh LedgerState WAL replay must yield identical state_merkle_root"
        );
    }

    #[test]
    fn w1e_hi10_cross_shard_outbound_lock_enforces_weight_scaled_fee_for_slh_dsa_256s() {
        use xcr_crypto::{Keypair, SignatureScheme, sign_agile_envelope};

        let s_bob = [0xD2; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_bob], 100);
        let bob = addrs[0];
        let mut slh_sender = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xD1; 32]);
        let sender = slh_sender.address();
        let rich = Amount::from_credits(100).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: sender,
                public_key: slh_sender.public_key(),
                state: AccountState::new(rich, rich),
            },
            true,
        );

        let lock_amt = Amount::from_credits(5).unwrap();
        let flat_fee = ctx.min_fee;
        let flat_dig = cross_shard_outbound_lock_digest(
            &chain,
            0,
            2,
            1,
            &sender,
            &bob,
            &Hash32::ZERO,
            lock_amt,
            flat_fee,
        );
        let flat_sig = sign_agile_envelope(&mut slh_sender, flat_dig.as_bytes()).unwrap();
        assert!(flat_sig.len() > 25_000);
        assert!(matches!(
            execute_cross_shard_outbound_lock(
                &chain,
                0,
                2,
                1,
                sender,
                &slh_sender.public_key(),
                bob,
                Hash32::ZERO,
                lock_amt,
                flat_fee,
                &flat_sig,
                &state,
                &ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("weight-scaled")
        ));

        let weight_units =
            (CROSS_SHARD_OUTBOUND_LOCK_FIXED_WIRE_BYTES + flat_sig.len()).div_ceil(512) as u128;
        let weighted_fee = Amount::from_bits(ctx.min_fee.bits().saturating_mul(weight_units));
        let ok_dig = cross_shard_outbound_lock_digest(
            &chain,
            0,
            2,
            2,
            &sender,
            &bob,
            &Hash32::ZERO,
            lock_amt,
            weighted_fee,
        );
        let ok_sig = sign_agile_envelope(&mut slh_sender, ok_dig.as_bytes()).unwrap();
        assert!(matches!(
            execute_cross_shard_outbound_lock(
                &chain,
                0,
                2,
                2,
                sender,
                &slh_sender.public_key(),
                bob,
                Hash32::ZERO,
                lock_amt,
                weighted_fee,
                &ok_sig,
                &state,
                &ctx,
            ),
            Outcome::Write(_)
        ));
    }

    #[test]
    fn w1e_hi14_revive_archived_account_rejects_nonzero_fee_and_succeeds_at_zero() {
        use xcr_state::archival_revival_signing_digest;

        let s_dormant = [0x94; 32];
        let (chain, ctx, mut state, _) = setup_state(&[&[0x95; 32]], 10);
        let mut dormant_kp = account_keypair(&s_dormant);
        let dormant = dormant_kp.address();
        let dormant_bal = Amount::from_credits(15).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: dormant,
                public_key: dormant_kp.public_key(),
                state: AccountState::new(dormant_bal, dormant_bal),
            },
            true,
        );
        let (batch_root, batch) = state
            .archive_accounts_root_only(&[dormant], EpochId(50), Amount::from_bits(1), false, true)
            .unwrap()
            .expect("RootOnly archival batch");
        let (leaf, inc_proof) = batch.tree.prove(&dormant).unwrap();
        let auth_digest = archival_revival_signing_digest(&chain, &batch_root.root, &leaf);
        let good_sig = sign_self_contained(&mut dormant_kp, auth_digest.as_bytes());
        let nullifier = leaf.revival_nullifier(&batch_root.root);

        let mut proof_bytes = Vec::with_capacity(9 + inc_proof.siblings.len() * 32);
        proof_bytes.extend_from_slice(&inc_proof.leaf_index.to_le_bytes());
        proof_bytes.push(inc_proof.siblings.len() as u8);
        for s in &inc_proof.siblings {
            proof_bytes.extend_from_slice(s.as_bytes());
        }
        assert_eq!(
            decode_archive_inclusion_proof(&proof_bytes),
            Some(inc_proof.clone())
        );

        // 1. Non-zero fee (including `u128::MAX` priority-preemption exploit!) MUST be rejected!
        for bad_fee in [Amount::from_bits(1), Amount::from_bits(u128::MAX)] {
            let bad_req = NodeRpcRequest::ReviveArchivedAccount {
                tx_id: nullifier,
                archive_root: batch_root.root,
                leaf_bytes: leaf.to_bytes().to_vec(),
                inclusion_proof_bytes: proof_bytes.clone(),
                key_bundle_bytes: Vec::new(),
                auth_signature_bytes: good_sig.clone(),
                fee: bad_fee,
            };
            assert!(matches!(
                execute_revive_archived_account_request(&chain, &bad_req, &state),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("fee == 0")
            ));
            assert!(matches!(
                crate::execute(&chain, &bad_req, &state, &ctx).unwrap(),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                })
            ));
            assert!(matches!(
                execute_revive_root_only_with_fee(
                    &chain,
                    batch_root.root,
                    &leaf,
                    &inc_proof,
                    &good_sig,
                    None,
                    bad_fee,
                    &state,
                ),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                })
            ));
        }

        // 2. Zero fee succeeds cleanly via `crate::execute` and `execute_revive_archived_account_request`!
        let good_req = NodeRpcRequest::ReviveArchivedAccount {
            tx_id: nullifier,
            archive_root: batch_root.root,
            leaf_bytes: leaf.to_bytes().to_vec(),
            inclusion_proof_bytes: proof_bytes,
            key_bundle_bytes: Vec::new(),
            auth_signature_bytes: good_sig,
            fee: Amount::ZERO,
        };
        let Outcome::Write(ch) = crate::execute(&chain, &good_req, &state, &ctx).unwrap() else {
            panic!("HI-14: ReviveArchivedAccount with fee == 0 must succeed");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.accounts[&dormant].state.balance, dormant_bal);
    }

    #[test]
    fn w1e_hi28_consensus_tx_outer_payer_matches_execution_across_all_three_classes() {
        use xcr_contracts::bundles::{AtomicBundleOp, AtomicOpBundle};
        use xcr_contracts::extension_rollup::{
            ExtensionBatchSubmission, ExtensionRegistryEntry, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        };
        use xcr_wire_protocol::rpc_key_rotation::KeyRotationWire;
        use xcr_wire_protocol::rpc_vault::VaultDepositWire;

        let s_alice = [0xE1; 32];
        let s_bob = [0xE2; 32];
        let s_ext_owner = [0xE3; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_bob, &s_ext_owner], 100);
        let (alice, bob, ext_owner) = (addrs[0], addrs[1], addrs[2]);
        let fee = crate::test_fee(&ctx);

        // Class 1: Multi-spender ops (`PullRecurringMandate`, `OP_ATOMIC_BUNDLE`,
        // `OP_VERIFY_EXTENSION_BATCH`) resolve strictly to their consensus outer payer!
        let pull_req = NodeRpcRequest::PullRecurringMandate {
            pull_id: Hash32([0x11; 32]),
            mandate_id: Hash32([0x12; 32]),
            payee: bob,
            payee_pubkey: account_keypair(&s_bob).public_key(),
            amount: Amount::from_credits(1).unwrap(),
            fee,
            salt: [0x13; 16],
            signature_bytes: vec![0xAA; 65],
        };
        let pull_tx = base_consensus_tx(&chain, opcodes::OP_RECURRING_MANDATES, &pull_req, fee);
        assert_eq!(
            consensus_tx_outer_payer(&chain, &pull_tx, &state),
            Some(bob)
        );

        let bundle = AtomicOpBundle {
            sender: alice,
            nonce: 1,
            expiry_epoch: 100,
            max_fee_bits: fee.bits(),
            ops: vec![AtomicBundleOp {
                opcode: opcodes::OP_LANES,
                payload: pull_req.encode(),
            }],
        };
        let bundle_tx = ConsensusTx {
            payload: crate::bundles::encode_atomic_bundle_payload(
                &bundle,
                &account_keypair(&s_alice).public_key(),
                &[0xBB; 65],
            )
            .unwrap(),
            ..base_consensus_tx(&chain, OP_ATOMIC_BUNDLE, &pull_req, fee)
        };
        assert_eq!(
            consensus_tx_outer_payer(&chain, &bundle_tx, &state),
            Some(alice)
        );

        let ext_id = Hash32([0xEE; 32]);
        state.apply_in_memory(
            WalRecord::RecordExtensionEntry {
                entry: ExtensionRegistryEntry::new(
                    ext_id,
                    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
                    Hash32([0x01; 32]),
                    ext_owner,
                    Amount::from_credits(5).unwrap(),
                ),
            },
            true,
        );
        let ext_sub = ExtensionBatchSubmission {
            extension_id: ext_id,
            batch_nonce: 1,
            prev_state_root: Hash32([0x01; 32]),
            new_state_root: Hash32([0x02; 32]),
            withdrawals: Vec::new(),
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: vec![0xCC; 32],
        };
        let ext_tx = ConsensusTx {
            payload: crate::extension_rollup::encode_extension_batch_payload(&ext_sub, None)
                .unwrap(),
            ..base_consensus_tx(&chain, opcodes::OP_VERIFY_EXTENSION_BATCH, &pull_req, fee)
        };
        assert_eq!(
            consensus_tx_outer_payer(&chain, &ext_tx, &state),
            Some(ext_owner)
        );

        // Class 2: Onboarding `RegisterAccount` (not yet present in `state.accounts`!).
        let s_newbie = [0xE4; 32];
        let newbie_kp = account_keypair(&s_newbie);
        let newbie = newbie_kp.address();
        assert!(!state.accounts.contains_key(&newbie));
        let limit = Amount::from_credits(10).unwrap();
        let (_, _, reg_sig) = sign_account_registration(&chain, &s_newbie, limit, Amount::ZERO);
        let reg_req = NodeRpcRequest::RegisterAccount {
            address: newbie,
            public_key: newbie_kp.public_key(),
            grant_from_miner: Amount::ZERO,
            daily_limit: limit,
            signature: reg_sig,
        };
        let reg_tx = base_consensus_tx(&chain, opcodes::OP_ACCOUNT_REGISTRATION, &reg_req, fee);
        assert_eq!(
            consensus_tx_outer_payer(&chain, &reg_tx, &state),
            Some(newbie)
        );

        // Class 3: `VaultDeposit` and `RotateAccountKey`.
        let vault_req = NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id: Hash32([0x31; 32]),
            owner: alice,
            owner_pubkey: account_keypair(&s_alice).public_key(),
            amount: Amount::from_credits(2).unwrap(),
            timelock_ms: 86_400_000,
            fee,
            salt: [0x32; 16],
            sig: vec![0x33; 65],
        });
        let vault_tx = base_consensus_tx(&chain, opcodes::OP_VAULT, &vault_req, fee);
        assert_eq!(
            consensus_tx_outer_payer(&chain, &vault_tx, &state),
            Some(alice)
        );

        let rot_req = NodeRpcRequest::RotateAccountKey(KeyRotationWire {
            account: bob,
            generation: 1,
            previous_pubkey: account_keypair(&s_bob).public_key(),
            new_pubkey: newbie_kp.public_key(),
            effective_epoch: EpochId(1),
            outgoing_sig: Some(vec![0x44; 65]),
            escape: None,
            new_key_pop_sig: vec![0x45; 65],
        });
        let rot_tx = base_consensus_tx(&chain, opcodes::OP_KEY_ROTATION, &rot_req, fee);
        assert_eq!(consensus_tx_outer_payer(&chain, &rot_tx, &state), Some(bob));

        // Mismatched opcode / payload fails closed (`None`).
        let mismatch_tx = base_consensus_tx(&chain, opcodes::OP_LANES, &vault_req, fee);
        assert_eq!(consensus_tx_outer_payer(&chain, &mismatch_tx, &state), None);
    }
}
