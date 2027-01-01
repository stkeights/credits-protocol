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
//! Moving a payment lane forward without paying anyone.

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use xcr_contracts::lanes::{check_lane_advance, lane_advance_digest, verify_lane_sig_in};
use xcr_primitives::{Amount, ChainDomain};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::StagedLedger;
use crate::{
    Change, Ctx, Outcome, already_done, charge_split, debit_balance_checked, reject,
    require_weight_fee,
};

/// `LaneAdvance`: the owner moves a lane forward without paying anyone, so every payment
/// already signed on the lane with a lower sequence number can never be made. One record lowers
/// the owner's Account by the fee, stores the lane's new number and spends the operation's id.
pub fn lane_advance(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::LaneAdvance {
        tx_id,
        sender,
        sender_pubkey,
        lane_id,
        new_seq,
        fee,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let current_seq = state
        .lane_nonces
        .get(&(*sender, *lane_id))
        .copied()
        .unwrap_or(0);
    if *new_seq <= current_seq && state.spent_nullifiers.contains(tx_id) {
        return already_done(
            state,
            *tx_id,
            Amount::ZERO,
            "this payment lane was already moved forward by this request",
        );
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *tx_id, "fee below weight-scaled minimum");
    }
    if lane_advance_digest(chain, sender, *lane_id, *new_seq, *fee) != *tx_id
        || !verify_lane_sig_in(state, sender_pubkey, sender, tx_id, signature_bytes)
    {
        return reject(state, *tx_id, "invalid lane advance signature");
    }
    if let Err(e) = check_lane_advance(*lane_id, current_seq, *new_seq) {
        return reject(state, *tx_id, &e.to_string());
    }
    if let Err(e) = debit_balance_checked(state, sender, *fee) {
        return reject(state, *tx_id, e);
    }
    let mut stage = StagedLedger::new(state);
    if let Err(e) = stage.debit_xcr(sender, *fee) {
        return reject(state, *tx_id, e);
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let ((order_updates, asset_updates, account_updates), archive_rec) =
        stage.into_deltas_with_archive();
    let mut records = vec![WalRecord::UpsertLaneOrBundle {
        tx_id: super::lane_no_nullifier_sentinel(),
        lane_update: Some((*sender, *lane_id, *new_seq)),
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
        Amount::ZERO,
        format!(
            "payment lane #{lane_id} moved forward from {current_seq} to {new_seq}: every \
             payment signed on it below {new_seq} is cancelled"
        ),
    )
}
