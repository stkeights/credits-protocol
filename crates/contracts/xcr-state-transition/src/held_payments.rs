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

//! **Held payments**: money sent to someone who may not have an Account yet.
//!
//! [`NodeRpcRequest::CreateHeldPayment`] takes the amount and the fee from the sender and holds
//! the amount for the recipient until an expiry. [`NodeRpcRequest::ClaimOrReclaimHeldPayment`]
//! pays it to the recipient (opening their Account with the protocol's default daily limit if
//! need be), or, after the expiry, back to the sender. At each seal, [`refund_expired`] returns
//! every expired unclaimed payment to its sender.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::held_payments::{
    held_payment_claim_digest, held_payment_create_digest, verify_gift_or_burn_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{ArchivedAccountStub, LedgerState, StoredHeldPayment, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::{archive_stub_record, auto_onboard_account, credit_account_or_archived};
use crate::{
    Change, Ctx, MAX_SWEEP_ITEMS_PER_SEAL, Outcome, charge_split, check_expiry_bounds,
    debit_balance_checked, reject, require_weight_fee, unchanged,
};

/// The records that return every held payment that has expired unclaimed by `time_unix` to
/// its sender. `time_unix` is a seal's time, so every node refunds the same payments at the
/// same point in the order, after the operations the seal lists: a claim in the same seal
/// still wins.
///
/// The refund is recorded under the id the sender's own take-back would have had
/// ([`held_payment_claim_digest`] of the payment and its sender), so a take-back sent later is
/// answered as already done instead of paying twice. A payment whose sender has no Account to be
/// refunded into, or whose refund would overflow it, stays held. Payments that never expire
/// (`expiry_unix == u64::MAX`, an inheritance share waiting for its heir) are never due.
/// Refunds are in claim id order, and each reads the sender's balance as the refunds before it
/// left it.
pub fn refund_expired(chain: &ChainDomain, state: &LedgerState, time_unix: u64) -> Vec<WalRecord> {
    let mut records = Vec::new();
    let mut written: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let due = state
        .held_payments
        .values()
        .filter(|h| !h.closed && h.expiry_unix != u64::MAX && h.expiry_unix <= time_unix)
        .take(MAX_SWEEP_ITEMS_PER_SEAL);
    for held in due {
        let mut held = held.clone();
        let refund_id = held_payment_claim_digest(chain, &held.claim_id, &held.sender);
        if state.spent_nullifiers.contains(&refund_id) {
            continue;
        }
        let sender = held.sender;
        let prev_bal = written.get(&sender).copied();
        if credit_account_or_archived(state, &mut written, &mut stubs, &sender, held.amount)
            .is_err()
        {
            continue;
        }
        let account_updates = match written.get(&sender).copied() {
            Some(credited) if Some(credited) != prev_bal => vec![(sender, credited)],
            _ => Vec::new(),
        };
        held.closed = true;
        records.push(WalRecord::UpsertHeldFundsOrBurn {
            tx_id: refund_id,
            held_payment: Some(held),
            drop_entry: None,
            auto_onboard_account: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            account_updates,
            total_burned_delta: Amount::ZERO,
        });
    }
    records.extend(archive_stub_record(stubs));
    records
}

/// Runs a [`NodeRpcRequest::CreateHeldPayment`].
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
    let NodeRpcRequest::CreateHeldPayment {
        claim_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        expiry_unix,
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
    {
        if state.spent_nullifiers.contains(claim_id) {
            return unchanged(state, *claim_id, *amount, "held payment recorded");
        }
        let expected =
            held_payment_create_digest(chain, sender, recipient, *amount, *expiry_unix, *fee, salt);
        let _ = min_fee;
        if expected != *claim_id
            || amount.is_zero()
            || require_weight_fee(req, *fee, ctx).is_err()
            || !verify_gift_or_burn_sig_in(state, sender_pubkey, sender, claim_id, signature_bytes)
        {
            return reject(state, *claim_id, "invalid CreateHeldPayment signature");
        }
        if *expiry_unix == u64::MAX {
            return reject(state, *claim_id, "held payment expiry cannot be u64::MAX");
        }
        if let Err(err) = check_expiry_bounds(*expiry_unix, ctx.now_unix) {
            return reject(state, *claim_id, err);
        }
        let Some(tot) = amount.checked_add(*fee) else {
            return reject(state, *claim_id, "overflow");
        };
        let s_new = match debit_balance_checked(state, sender, tot) {
            Ok(b) => b,
            Err(err) => return reject(state, *claim_id, err),
        };
        let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
        records.push(WalRecord::UpsertHeldFundsOrBurn {
            tx_id: *claim_id,
            held_payment: Some(StoredHeldPayment {
                claim_id: *claim_id,
                sender: *sender,
                recipient: *recipient,
                amount: *amount,
                expiry_unix: *expiry_unix,
                closed: false,
            }),
            drop_entry: None,
            auto_onboard_account: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            account_updates: vec![(*sender, s_new)],
            total_burned_delta: fs.burned,
        });
        Change::receipt(
            records,
            Some(fs),
            *claim_id,
            *amount,
            format!(
                "locked {} HeldPayment for {} (unregistered onboarding ready)",
                amount.format_symbolic(),
                recipient.short_hex()
            ),
        )
    }
}

/// Runs a [`NodeRpcRequest::ClaimOrReclaimHeldPayment`] at the seal's time.
pub fn claim_or_reclaim(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let now_unix = ctx.now_unix;
    let NodeRpcRequest::ClaimOrReclaimHeldPayment {
        claim_id,
        actor,
        actor_pubkey,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    {
        let sweep_tx = held_payment_claim_digest(chain, claim_id, actor);
        if state.spent_nullifiers.contains(&sweep_tx) {
            return unchanged(state, sweep_tx, Amount::ZERO, "held payment claimed");
        }
        if ctx.hybrid_accounts_only && !actor_pubkey.scheme.is_quantum_safe_account() {
            return reject(
                state,
                sweep_tx,
                "hybrid post-quantum account key required on this network",
            );
        }
        if !verify_gift_or_burn_sig_in(state, actor_pubkey, actor, &sweep_tx, signature_bytes) {
            return reject(state, sweep_tx, "invalid sweep signature");
        }
        let Some(mut cl) = state.held_payments.get(claim_id).cloned() else {
            return reject(state, *claim_id, "HeldPayment not found");
        };
        if cl.closed {
            return reject(state, *claim_id, "HeldPayment already closed");
        }
        let amt = cl.amount;
        let mut extra_records = Vec::new();
        let (onboard, account_updates, label) = if *actor == cl.recipient {
            if let Some(sp) = state.accounts.get(actor) {
                let Some(nb) = sp.state.balance.checked_add(amt) else {
                    return reject(state, *claim_id, "overflow");
                };
                (None, vec![(*actor, nb)], "swept into existing Pocket")
            } else {
                let (mut st, clear_rec) = match auto_onboard_account(
                    state,
                    actor,
                    amt,
                    xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
                ) {
                    Ok(v) => v,
                    Err(err) => return reject(state, *claim_id, err),
                };
                st.current_day = now_unix / 86_400;
                extra_records.extend(clear_rec);
                (
                    Some((*actor, *actor_pubkey, st)),
                    Vec::new(),
                    "auto-created & funded brand-new Pocket in 1-RTT",
                )
            }
        } else if *actor == cl.sender && now_unix >= cl.expiry_unix {
            let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
            let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
            if let Err(err) =
                credit_account_or_archived(state, &mut accounts, &mut stubs, actor, amt)
            {
                return reject(state, *claim_id, err);
            }
            extra_records.extend(archive_stub_record(stubs));
            (
                None,
                accounts.into_iter().collect(),
                "expired unclaimed balance refunded to sender",
            )
        } else {
            return reject(
                state,
                *claim_id,
                "unauthorized sweep or expiry not yet reached",
            );
        };
        cl.closed = true;
        records.push(WalRecord::UpsertHeldFundsOrBurn {
            tx_id: sweep_tx,
            held_payment: Some(cl),
            drop_entry: None,
            auto_onboard_account: onboard,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            account_updates,
            total_burned_delta: Amount::ZERO,
        });
        records.extend(extra_records);
        Change::receipt(
            records,
            None,
            *claim_id,
            amt,
            format!("{} ({label})", amt.format_symbolic()),
        )
    }
}
