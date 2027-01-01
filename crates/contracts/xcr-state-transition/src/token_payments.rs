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

//! Payments that convert on the way through the order book, and token transfers that pay their
//! fee in the token.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use xcr_contracts::lanes::verify_lane_sig_in;
use xcr_contracts::token_payments::{converting_payment_digest, token_fee_transfer_digest};
use xcr_primitives::{Amount, ChainDomain};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::StagedLedger;
use crate::{
    Change, Ctx, Outcome, already_done, charge_split, debit_balance_checked, reject,
    require_weight_fee, weight_min_fee,
};

/// `ConvertingPayment`: sells the payer's token into the book's bids and delivers XCR, or buys
/// another token with the proceeds and delivers that. One `UpsertOrderBook` record.
pub fn converting_payment(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ConvertingPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out_amount_or_units,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.spent_nullifiers.contains(tx_id) {
        return already_done(
            state,
            *tx_id,
            Amount::ZERO,
            "bridged payment already settled",
        );
    }
    let expected = converting_payment_digest(
        chain,
        payer,
        recipient,
        in_asset_id,
        *max_in_units,
        out_asset_id.as_ref(),
        *min_out_amount_or_units,
        *fee,
        salt,
    );
    let recipient_ok = state.accounts.contains_key(recipient)
        || (out_asset_id.is_none() && state.is_archived(recipient));
    if expected != *tx_id
        || require_weight_fee(req, *fee, ctx).is_err()
        || !verify_lane_sig_in(state, payer_pubkey, payer, tx_id, signature_bytes)
        || !recipient_ok
    {
        return reject(state, *tx_id, "invalid bridged payment");
    }

    if let Err(e) = debit_balance_checked(state, payer, *fee) {
        return reject(state, *tx_id, e);
    }
    let mut stage = StagedLedger::new(state);
    if let Err(e) = stage.debit_xcr(payer, *fee) {
        return reject(state, *tx_id, e);
    }
    if let Err(e) = stage.debit_asset(payer, in_asset_id, *max_in_units) {
        return reject(state, *tx_id, e);
    }
    // Stop selling once `min_out_amount_or_units` is covered on direct token->XCR conversions so
    // an attacker cannot force a full-cap market dump of `max_in_units` at 1 bit.
    let target_xcr = if out_asset_id.is_none() {
        Some(*min_out_amount_or_units)
    } else {
        None
    };
    let (sold, bridge_xcr_bits) =
        match stage.sell_into_bids_up_to_xcr(in_asset_id, *max_in_units, 1, target_xcr) {
            Ok(v) => v,
            Err(e) => return reject(state, *tx_id, e),
        };
    if sold < *max_in_units
        && let Err(e) = stage.credit_asset(payer, in_asset_id, *max_in_units - sold)
    {
        return reject(state, *tx_id, e);
    }

    let settled_amt: Amount;
    let msg: String;
    if let Some(target_aid) = out_asset_id {
        let (bought, spent_bits) =
            match stage.buy_from_asks(target_aid, u64::MAX / 2, u128::MAX, bridge_xcr_bits) {
                Ok(v) => v,
                Err(e) => return reject(state, *tx_id, e),
            };
        if u128::from(bought) < *min_out_amount_or_units {
            return reject(
                state,
                *tx_id,
                "insufficient orderbook liquidity for bridged min_out units",
            );
        }
        if let Err(e) = stage.credit_asset(recipient, target_aid, bought) {
            return reject(state, *tx_id, e);
        }
        if let Err(e) = stage.credit_xcr(payer, Amount::from_bits(bridge_xcr_bits - spent_bits)) {
            return reject(state, *tx_id, e);
        }
        settled_amt = Amount::ZERO;
        msg = format!("converting payment settled ({sold} in -> XCR -> {bought} out)");
    } else {
        let min_out_bits = *min_out_amount_or_units;
        if bridge_xcr_bits < min_out_bits {
            return reject(
                state,
                *tx_id,
                "insufficient Bid liquidity for min XCR delivery",
            );
        }
        let deliver = Amount::from_bits(min_out_bits);
        if let Err(e) = state.check_deposit_filter_allowed(payer, recipient, deliver) {
            return reject(state, *tx_id, e);
        }
        if let Err(e) = stage.credit_xcr(recipient, deliver) {
            return reject(state, *tx_id, e);
        }
        if let Err(e) = stage.credit_xcr(payer, Amount::from_bits(bridge_xcr_bits - min_out_bits)) {
            return reject(state, *tx_id, e);
        }
        settled_amt = deliver;
        msg = format!(
            "auto-bridged token->XCR payment delivered {} to recipient",
            deliver.format_symbolic()
        );
    }

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let ((order_updates, asset_updates, account_updates), archive_rec) =
        stage.into_deltas_with_archive();
    let mut records = vec![WalRecord::UpsertOrderBook {
        tx_id: *tx_id,
        order_updates,
        asset_updates,
        account_updates,
        fee_burned: fs.burned,
    }];
    records.extend(archive_rec);
    Change::receipt(records, Some(fs), *tx_id, settled_amt, msg)
}

/// `TokenFeeTransfer`: sends token units and pays the network minimum fee by selling some of
/// the token into the book's bids; any surplus XCR from that sale goes back to the sender. One
/// `UpsertOrderBook` record, charging exactly the minimum fee.
pub fn token_fee_transfer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let min_fee = weight_min_fee(req, ctx);
    let NodeRpcRequest::TokenFeeTransfer {
        xfer_id,
        asset_id,
        sender,
        sender_pubkey,
        recipient,
        units,
        fee_token_units,
        salt,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.spent_nullifiers.contains(xfer_id) {
        return already_done(
            state,
            *xfer_id,
            Amount::ZERO,
            "fee-in-token transfer already settled",
        );
    }
    let expected = token_fee_transfer_digest(
        chain,
        asset_id,
        sender,
        recipient,
        *units,
        *fee_token_units,
        salt,
    );
    let Some(total_asset_debit) = units.checked_add(*fee_token_units) else {
        return reject(state, *xfer_id, "asset units overflow");
    };
    if expected != *xfer_id
        || !verify_lane_sig_in(state, sender_pubkey, sender, xfer_id, signature_bytes)
        || *units == 0
        || *fee_token_units == 0
        || !state.accounts.contains_key(sender)
        || !state.accounts.contains_key(recipient)
    {
        return reject(state, *xfer_id, "invalid fee-in-token transfer");
    }

    let mut stage = StagedLedger::new(state);
    if let Err(e) = stage.debit_asset(sender, asset_id, total_asset_debit) {
        return reject(state, *xfer_id, e);
    }
    // Stop selling once `min_fee` is covered so we never dump all `fee_token_units` at 1 bit.
    let (sold_fee_units, fee_xcr_bits) =
        match stage.sell_into_bids_up_to_xcr(asset_id, *fee_token_units, 1, Some(min_fee.bits())) {
            Ok(v) => v,
            Err(e) => return reject(state, *xfer_id, e),
        };
    if fee_xcr_bits < min_fee.bits() {
        return reject(
            state,
            *xfer_id,
            "token fee offered does not cover minimum fee at the order book's bids",
        );
    }
    if sold_fee_units < *fee_token_units
        && let Err(e) = stage.credit_asset(sender, asset_id, *fee_token_units - sold_fee_units)
    {
        return reject(state, *xfer_id, e);
    }
    if let Err(e) = stage.credit_asset(recipient, asset_id, *units) {
        return reject(state, *xfer_id, e);
    }
    let surplus_xcr = Amount::from_bits(fee_xcr_bits - min_fee.bits());
    if let Err(e) = stage.credit_xcr(sender, surplus_xcr) {
        return reject(state, *xfer_id, e);
    }

    let fs = charge_split(ctx.legacy_supply_floor_bps, min_fee);
    let ((order_updates, asset_updates, account_updates), archive_rec) =
        stage.into_deltas_with_archive();
    let mut records = vec![WalRecord::UpsertOrderBook {
        tx_id: *xfer_id,
        order_updates,
        asset_updates,
        account_updates,
        fee_burned: fs.burned,
    }];
    records.extend(archive_rec);
    Change::receipt(
        records,
        Some(fs),
        *xfer_id,
        surplus_xcr,
        format!(
            "token transfer settled ({units} sent; {sold_fee_units} units paid the 0.0005 XCR fee)"
        ),
    )
}
