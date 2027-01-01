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

//! Parallel lane payments. Moving a lane forward is [`lane_advance`].

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use xcr_contracts::lanes::{
    MAX_LANE_ID, check_lane_pay_not_before, next_lane_seq, parallel_lane_pay_digest,
    parallel_lane_pay_v2_digest, verify_lane_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::StagedLedger;
use crate::{
    Change, Ctx, Outcome, already_done, charge_split, debit_balance_checked, reject,
    require_weight_fee,
};

/// The fields of a lane payment, whichever way it was signed.
struct LanePay<'a> {
    tx_id: &'a Hash32,
    sender: &'a Address,
    sender_pubkey: &'a xcr_crypto::PublicKey,
    recipient: &'a Address,
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    fee: Amount,
    /// The earliest seal time of a payment signed the second way; `None` for the first way.
    not_before_unix: Option<u64>,
    signature_bytes: &'a [u8],
}

/// `ParallelLanePay` and `ParallelLanePayV2`: a payment on one of the sender's numbered lanes,
/// in that lane's sequence. One `UpsertLaneOrBundle` record moves the XCR, stores the lane's
/// next number and pays the fee.
pub fn lane_pay(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let pay = match req {
        NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            signature_bytes,
        } => LanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id: *lane_id,
            lane_seq: *lane_seq,
            amount: *amount,
            fee: *fee,
            not_before_unix: None,
            signature_bytes,
        },
        NodeRpcRequest::ParallelLanePayV2 {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            not_before_unix,
            signature_bytes,
        } => LanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id: *lane_id,
            lane_seq: *lane_seq,
            amount: *amount,
            fee: *fee,
            not_before_unix: Some(*not_before_unix),
            signature_bytes,
        },
        _ => {
            return reject(
                state,
                xcr_primitives::Hash32::ZERO,
                "unexpected request variant",
            );
        }
    };
    settle_lane_pay(chain, req, &pay, state, ctx)
}

fn settle_lane_pay(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    pay: &LanePay<'_>,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let LanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
        not_before_unix,
        signature_bytes,
    } = *pay;
    let expected_seq = state
        .lane_nonces
        .get(&(*sender, lane_id))
        .copied()
        .unwrap_or(0);
    if lane_seq < expected_seq {
        return already_done(
            state,
            *tx_id,
            amount,
            "parallel lane payment already settled",
        );
    }
    if require_weight_fee(req, fee, ctx).is_err() {
        return reject(state, *tx_id, "fee below weight-scaled minimum");
    }
    // The two ways of signing have different domains, so a signature for one is never a
    // signature for the other.
    let expected_id = match not_before_unix {
        None => parallel_lane_pay_digest(chain, sender, recipient, lane_id, lane_seq, amount, fee),
        Some(not_before) => parallel_lane_pay_v2_digest(
            chain, sender, recipient, lane_id, lane_seq, amount, fee, not_before,
        ),
    };
    let signed_ok = lane_id != 0
        && lane_id <= MAX_LANE_ID
        && expected_id == *tx_id
        && !amount.is_zero()
        && fee >= ctx.min_fee
        && verify_lane_sig_in(state, sender_pubkey, sender, tx_id, signature_bytes);
    // A payment that is too early is told so, whatever the lane's number is now. Nothing is
    // written, so its id is not spent and the same payment can be sent again later. The time
    // is the seal's, never this node's clock.
    if signed_ok
        && let Some(not_before) = not_before_unix
        && let Err(e) = check_lane_pay_not_before(not_before, ctx.now_unix)
    {
        return reject(state, *tx_id, &e.to_string());
    }
    if !signed_ok || lane_seq != expected_seq {
        return reject(
            state,
            *tx_id,
            "invalid parallel 2D lane sequence or signature",
        );
    }
    let Some(next_seq) = next_lane_seq(expected_seq) else {
        return reject(
            state,
            *tx_id,
            "this payment lane has no sequence numbers left",
        );
    };
    if let Err(e) = state.check_deposit_filter_allowed(sender, recipient, amount) {
        return reject(state, *tx_id, e);
    }
    let Some(tot) = amount.checked_add(fee) else {
        return reject(state, *tx_id, "overflow");
    };
    if let Err(e) = debit_balance_checked(state, sender, tot) {
        return reject(state, *tx_id, e);
    }
    let mut stage = StagedLedger::new(state);
    if let Err(e) = stage.debit_xcr(sender, tot) {
        return reject(state, *tx_id, e);
    }
    if let Err(e) = stage.credit_xcr(recipient, amount) {
        return reject(state, *tx_id, e);
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let ((order_updates, asset_updates, account_updates), archive_rec) =
        stage.into_deltas_with_archive();
    // Monotonic 2D `(sender, lane_id)` sequence prevents replay; use a single fixed
    // domain-separated sentinel so `apply_upsert_lane_or_bundle` never grows `spent_nullifiers`
    // per lane payment and never collides with `Hash32::ZERO` or any real transaction digest.
    let mut records = vec![WalRecord::UpsertLaneOrBundle {
        tx_id: lane_no_nullifier_sentinel(),
        lane_update: Some((*sender, lane_id, next_seq)),
        order_updates,
        asset_updates,
        account_updates,
        fee_burned: fs.burned,
    }];
    records.extend(archive_rec);
    Change::receipt(
        records,
        Some(fs),
        *tx_id,
        amount,
        format!(
            "parallel ticket lane #{lane_id} (seq {lane_seq}) settled {}",
            amount.format_symbolic()
        ),
    )
}

/// Single fixed sentinel passed as `tx_id` on lane WAL records so
/// `LedgerState::apply_upsert_lane_or_bundle` keeps `spent_nullifiers` O(1) across all lane
/// transactions (replay is prevented by the monotonic 2D `(sender, lane_id)` sequence) without
/// polluting `Hash32::ZERO` or any real transaction digest.
pub(crate) fn lane_no_nullifier_sentinel() -> Hash32 {
    xcr_crypto::domain_hash("XCR.LANE.NO_NULLIFIER.V1", &[])
}

mod advance;
pub use advance::lane_advance;
