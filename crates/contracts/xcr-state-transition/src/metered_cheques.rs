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

//! **Metered cheques** (`xcr_contracts::metered_cheques` has the rules).
//!
//! A metered cheque lets its payee take money from the drawer's Account once, before the
//! cheque expires, up to the latest running total the cheque's meter key signed and never
//! above the cheque's ceiling. [`NodeRpcRequest::CashOrCancelMeteredCheck`] cashes one (the
//! payee signs) or cancels one (the drawer signs).
//!
//! It is the plain cheque's operation (`crate::cheques`) with one more condition, and it keeps the plain cheque's
//! bookkeeping: the drawer pays the amount and the network's fee on top, a cancel costs the
//! drawer the network's minimum fee, and both are recorded with the same record (`WalRecord::SettleCheck`), which puts
//! the cheque's id among the spent ids so that it is cashed or cancelled once.
//!
//! The request is a contract operation: it runs at the time of the seal that lists it
//! (`docs/CONSENSUS_PONC.md` §4.2.1), and that time is the only clock used here.
//!
//! **Where it differs from the plain cheque's operation.**
//!
//! - *The payee must already have an Account.* A cash writes one record, which takes the money
//!   from the drawer and pays the payee. A payee with no Account is refused, as for a payment
//!   channel or a pledge, and no Account is opened on the side.
//! - *On a network whose accounts must be quantum-safe, so must the meter key be.* Otherwise
//!   the meter would be the one signature on the way to the money that a classical key could
//!   make.
//!
//! **What cannot be promised.** Nothing is locked for a cheque. If the drawer's Account
//! does not hold the amount and the fee when the cash runs, the cash is refused and the cheque
//! stays uncashed (it may be tried again before it expires). If the drawer cancelled first,
//! the cheque is dead.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::cheques::cheque_cancelled_marker;
use xcr_contracts::metered_cheques::{
    MeterReading, MeteredCash, MeteredCheque, check_metered_cancel_in, check_metered_cash_in,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{ArchivedAccountStub, LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, weight_min_fee};

/// `CashOrCancelMeteredCheck`: the payee cashes the cheque up to the meter's signed reading,
/// or the drawer cancels it.
pub fn cash_or_cancel(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let min_fee = weight_min_fee(req, ctx);
    let NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel,
        check_bytes,
        check_id,
        actor_pubkey,
        actual_amount,
        reading_amount,
        reading_sig,
        actor_sig,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let id = *check_id;
    if state.spent_nullifiers.contains(&id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: id,
            amount: Amount::ZERO,
            new_state_root: state.state_merkle_root(),
            message: "this metered cheque was already cashed or cancelled".to_owned(),
        });
    }
    // The bytes are only laid out here. The rule below checks the id and the drawer's
    // signature, for a cash and for a cancel alike.
    let Some(chk) = MeteredCheque::decode_unverified(check_bytes) else {
        return reject(state, id, "this is not a metered cheque");
    };
    if chk.check_id != id {
        return reject(state, id, "the request names another cheque's id");
    }

    if *is_cancel {
        if let Err(e) = check_metered_cancel_in(state, chain, &chk, actor_pubkey, actor_sig) {
            return reject(state, id, &e.to_string());
        }
        // A cancel writes state like any other operation, so the drawer pays the network's
        // minimum fee, taken by the one record it writes.
        let drawer_after = match debit_balance_checked(state, &chk.drawer, min_fee) {
            Ok(b) => b,
            Err(err) => return reject(state, id, err),
        };
        let split = charge_split(ctx.legacy_supply_floor_bps, min_fee);
        return Change::receipt(
            vec![
                WalRecord::SettleCheck {
                    check_id: id,
                    account_updates: vec![(chk.drawer, drawer_after)],
                    fee_burned: split.burned,
                    auto_onboard_account: None,
                },
                // The marker that tells a cancelled cheque from a cashed one on chain.
                WalRecord::RecordSpentNullifiers {
                    nullifiers: vec![cheque_cancelled_marker(&id)],
                },
            ],
            Some(split),
            id,
            Amount::ZERO,
            format!(
                "metered cheque cancelled for the fee of {}: it can no longer be cashed",
                min_fee.format_symbolic()
            ),
        );
    }

    if ctx.hybrid_accounts_only && !chk.meter_pubkey.scheme.is_quantum_safe_account() {
        return reject(
            state,
            id,
            "on this network a cheque's meter key must be a quantum-safe hybrid key",
        );
    }
    let reading = MeterReading {
        check_id: id,
        cumulative_amount: *reading_amount,
        meter_sig: reading_sig.clone(),
    };
    let amount = match check_metered_cash_in(
        state,
        chain,
        &MeteredCash {
            check: &chk,
            reading: &reading,
            amount: *actual_amount,
            payee_pubkey: actor_pubkey,
            payee_sig: actor_sig,
        },
        ctx.now_unix,
    ) {
        Ok(amount) => amount,
        Err(e) => return reject(state, id, &e.to_string()),
    };

    // The drawer pays the amount and the fee on top, as for a plain cheque.
    let Some(total_debit) = amount.checked_add(min_fee) else {
        return reject(state, id, "the amount is too large");
    };
    let mut updates = Vec::with_capacity(2);
    let mut extra_records = Vec::new();
    if chk.drawer == chk.payee {
        // A cheque to oneself moves nothing: only the fee is taken.
        let after_fee = match debit_balance_checked(state, &chk.drawer, min_fee) {
            Ok(b) => b,
            Err(err) => return reject(state, id, err),
        };
        updates.push((chk.drawer, after_fee));
    } else {
        if !state.accounts.contains_key(&chk.payee) && !state.is_archived(&chk.payee) {
            return reject(
                state,
                id,
                "the payee has no Pocket to be paid into (open one, then cash again)",
            );
        }
        if let Err(err) = state.check_deposit_filter_allowed(&chk.drawer, &chk.payee, amount) {
            return reject(state, id, err);
        }
        let drawer_after = match debit_balance_checked(state, &chk.drawer, total_debit) {
            Ok(b) => b,
            Err(err) => return reject(state, id, err),
        };
        let mut accs: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
        if let Err(err) =
            credit_account_or_archived(state, &mut accs, &mut stubs, &chk.payee, amount)
        {
            return reject(state, id, err);
        }
        // The drawer's debit comes first in the one record this cash writes.
        updates.push((chk.drawer, drawer_after));
        updates.extend(accs);
        extra_records.extend(archive_stub_record(stubs));
    }
    let split = charge_split(ctx.legacy_supply_floor_bps, min_fee);
    let mut records = vec![WalRecord::SettleCheck {
        check_id: id,
        account_updates: updates,
        fee_burned: split.burned,
        auto_onboard_account: None,
    }];
    records.extend(extra_records);
    Change::receipt(
        records,
        Some(split),
        id,
        amount,
        format!(
            "metered cheque cashed for {} (meter reading {}, ceiling {})",
            amount.format_symbolic(),
            reading_amount.format_symbolic(),
            chk.max_amount.format_symbolic()
        ),
    )
}
