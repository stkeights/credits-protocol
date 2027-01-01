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

//! **Offline allowances** (`docs/OFFLINE.md`): money an account locks while online so that only
//! payments its owner signs offline can spend it.
//!
//! 1. **Open** (`OpenOfflineAllowance`, tag 130): the owner locks `amount` (at most the rule
//!    table's `max_offline_allowance_bits`) until `pay_until_unix`.
//! 2. **Claim** (`ClaimOfflinePayment`, tag 131): anyone hands in a payment the owner signed
//!    offline; it can only pay its recipient. A payment whose slice and counter overlap no other
//!    payment of the allowance is **paid at once**. One that overlaps another (the owner signed
//!    the same money twice) is **held**, the allowance is marked double-spent, and every later
//!    payment is held too.
//! 3. **Close** (`CloseOfflineAllowance`, tag 132): from an hour after the claim window ends,
//!    anyone may close it. Held payments are paid from what's left, in full if it covers them
//!    and otherwise in proportion to their amounts (the odd bits left over are burned); then
//!    whatever remains goes back to the owner.
//!
//! **Order.** Claims are contract operations, so every node runs them in the order the epoch's
//! seal lists them (`docs/CONSENSUS_PONC.md` §4.2.1). When the owner has signed conflicting
//! payments, the one listed first is paid and the other is held, on every node alike.
//!
//! These are the rules as pure functions over the ledger state: each returns the record it
//! writes, and the node writes it. The node runs open, claim and close through
//! [`crate::execute`], and answers `ListOfflineAllowances` and `GetOfflineAllowances` by
//! calling [`allowances_of`] and [`states`] directly. How two partitions' copies of an
//! allowance merge is a ledger rule and stays in `xcr-state` (`offline_allowances`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::amm_pools::mul_div_floor_u128;
use xcr_contracts::key_rotation::{KeyRecord, may_act};
use xcr_contracts::offline_allowance::{
    MAX_OFFLINE_PAY_WINDOW_SECS, OFFLINE_CLOSE_DELAY_SECS, OfflineAllowanceTerms, OfflinePayment,
    slices_conflict, verify_allowance_open_in,
};
use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::offline_allowances::{
    CLAIM_HELD, CLAIM_PAID, CLAIM_SETTLED_AT_CLOSE, MAX_STORED_OFFLINE_CLAIMS,
};
use xcr_state::{
    ArchivedAccountStub, LedgerState, StoredOfflineAllowance, StoredOfflineClaim, WalRecord,
};
use xcr_wire_protocol::rpc::{
    MAX_OFFLINE_ALLOWANCE_QUERY, NodeRpcRequest, NodeRpcResponse, OfflineAllowanceWire,
    OfflineClaimWire,
};

use crate::staged_ledger::{archive_stub_record, auto_onboard_account, credit_account_or_archived};
use crate::{
    Change, Ctx, MAX_READ_PAGE_ITEMS, Outcome, charge_split, debit_balance_checked, reject,
    require_weight_fee, unchanged,
};

/// Daily limit of an account the network opens for a recipient with none yet (as for held
/// payments).
const ONBOARD_DAILY_LIMIT_CREDITS: u128 = 25;

/// The id under which an allowance's close is recorded.
pub fn close_tx_id(allowance_id: &Hash32) -> Hash32 {
    domain_hash("XCR.OFFLINE.CLOSE.V1", &[allowance_id.as_bytes()])
}

/// Runs a `NodeRpcRequest::OpenOfflineAllowance`: the owner locks the amount and pays the fee.
pub fn open(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::OpenOfflineAllowance {
        allowance_id,
        owner,
        owner_pubkey,
        amount,
        pay_until_unix,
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
    if state.offline_allowances.contains_key(allowance_id)
        || state.spent_nullifiers.contains(allowance_id)
    {
        return unchanged(
            state,
            *allowance_id,
            *amount,
            "offline allowance already set aside",
        );
    }
    let cap = ctx.max_offline_allowance;
    if cap.is_zero() {
        return reject(
            state,
            *allowance_id,
            "offline allowances are not enabled on this network",
        );
    }
    let terms = OfflineAllowanceTerms {
        owner: *owner,
        owner_pubkey: *owner_pubkey,
        amount: *amount,
        pay_until_unix: *pay_until_unix,
        fee: *fee,
        salt: *salt,
    };
    if terms.id(chain) != *allowance_id
        || !verify_allowance_open_in(state, chain, &terms, signature_bytes)
    {
        return reject(state, *allowance_id, "invalid offline allowance signature");
    }
    if amount.is_zero() || *amount > cap {
        return reject(
            state,
            *allowance_id,
            &format!(
                "an offline allowance must be more than 0 and at most {}",
                cap.format_symbolic()
            ),
        );
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *allowance_id, "fee below weight-scaled minimum");
    }
    let now_unix = ctx.now_unix;
    let latest = now_unix.saturating_add(MAX_OFFLINE_PAY_WINDOW_SECS);
    if *pay_until_unix > latest || *pay_until_unix <= now_unix {
        return reject(
            state,
            *allowance_id,
            "an offline allowance must end in the future and within 30 days",
        );
    }
    let Some(total) = amount.checked_add(*fee) else {
        return reject(state, *allowance_id, "overflow");
    };
    let new_balance = match debit_balance_checked(state, owner, total) {
        Ok(b) => b,
        Err(err) => return reject(state, *allowance_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let allowance = StoredOfflineAllowance {
        allowance_id: *allowance_id,
        owner: *owner,
        owner_pubkey: *owner_pubkey,
        amount: *amount,
        pay_until_unix: *pay_until_unix,
        claims_until_unix: terms.claims_until_unix(),
        paid_out: Amount::ZERO,
        double_spent: false,
        closed: false,
        claims: Vec::new(),
    };
    Change::receipt(
        vec![WalRecord::UpsertOfflineAllowance {
            tx_id: *allowance_id,
            allowance,
            auto_onboard_account: None,
            account_updates: vec![(*owner, new_balance)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *allowance_id,
        *amount,
        format!(
            "set aside {} for offline payments",
            amount.format_symbolic()
        ),
    )
}

/// Runs a `NodeRpcRequest::ClaimOfflinePayment`: pays the recipient at once, or holds the
/// payment when the owner signed the same money twice. No fee.
pub fn claim(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::ClaimOfflinePayment {
        payment_bytes,
        recipient_pubkey,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(p) = OfflinePayment::decode(payment_bytes) else {
        return reject(state, Hash32::ZERO, "malformed offline payment");
    };
    let payment_id = p.payment_id(chain);
    let allowance_id = p.allowance_id(chain);
    let Some(mut a) = state.offline_allowances.get(&allowance_id).cloned() else {
        return reject(
            state,
            payment_id,
            "offline allowance not found: it was never set aside, or hasn't reached this node yet",
        );
    };
    if let Some(c) = a.claim(&payment_id) {
        let msg = claim_status_message(&a, c);
        return unchanged(state, payment_id, c.paid, &msg);
    }
    if a.closed {
        return reject(
            state,
            payment_id,
            "this offline allowance has already closed",
        );
    }
    // A payment is checked against the key stored on the allowance when it was opened, not the
    // account's key now: payments already handed over offline stay claimable after the owner
    // changes key (`docs/KEY_ROTATION_PLAN.md` §3); the allowance bounds the loss.
    let opened_with = KeyRecord {
        generation: 0,
        active_pubkey: a.owner_pubkey,
        escape_root: None,
        escape_signed_only: false,
    };
    if !p.verify_signature_in(&(a.owner, Some(opened_with)), chain)
        || p.terms.owner_pubkey != a.owner_pubkey
    {
        return reject(state, payment_id, "invalid offline payment signature");
    }
    if !p.is_within_allowance() {
        return reject(
            state,
            payment_id,
            "offline payment is outside its allowance",
        );
    }
    if ctx.now_unix > a.claims_until_unix {
        return reject(
            state,
            payment_id,
            "too late: this allowance's claim window has ended",
        );
    }
    if a.claims.len() >= MAX_STORED_OFFLINE_CLAIMS {
        return reject(
            state,
            payment_id,
            "this offline allowance has recorded all the payments it can",
        );
    }
    if let Err(e) = state.check_deposit_filter_allowed(&a.owner, &p.recipient, p.amount) {
        return reject(state, payment_id, e);
    }
    let conflict = a.double_spent
        || a.claims.iter().any(|c| {
            slices_conflict(
                (c.counter, c.slice_start, c.amount),
                (p.counter, p.slice_start, p.amount),
            )
        });
    if conflict && p.recipient == a.owner {
        return reject(
            state,
            payment_id,
            "self-claims are rejected once an offline allowance is double-spent",
        );
    }
    let paid_now = if conflict { Amount::ZERO } else { p.amount };

    // The recipient's account: credit it (live or archived), or open one for a new recipient only
    // when a non-zero payout covers the claim (stopping zero-balance Sybil auto-onboarding).
    let mut onboard = None;
    let mut account_updates = Vec::new();
    let mut extra_records = Vec::new();
    if let Some(sp) = state.accounts.get(&p.recipient) {
        if !paid_now.is_zero() {
            let Some(nb) = sp.state.balance.checked_add(paid_now) else {
                return reject(state, payment_id, "overflow");
            };
            account_updates.push((p.recipient, nb));
        }
    } else if state.is_archived(&p.recipient) {
        if !paid_now.is_zero() {
            let mut accs = BTreeMap::new();
            let mut stubs = BTreeMap::new();
            if let Err(err) =
                credit_account_or_archived(state, &mut accs, &mut stubs, &p.recipient, paid_now)
            {
                return reject(state, payment_id, err);
            }
            extra_records.extend(archive_stub_record(stubs));
        }
    } else {
        let remaining = a.amount.checked_sub(a.paid_out).unwrap_or(Amount::ZERO);
        let needed_for_held = ctx
            .min_fee
            .bits()
            .saturating_mul((a.claims.len() as u128).saturating_add(1));
        let can_onboard = if conflict {
            p.amount >= ctx.min_fee && remaining.bits() >= needed_for_held
        } else {
            paid_now >= ctx.min_fee
        };
        if !can_onboard {
            return reject(
                state,
                payment_id,
                "cannot auto-onboard a new Pocket from a zero or sub-fee offline claim",
            );
        }
        let Some(pk) = recipient_pubkey.filter(|pk| may_act(state, &p.recipient, pk)) else {
            return reject(
                state,
                payment_id,
                "the recipient has no account yet: hand it in from the recipient's wallet",
            );
        };
        if ctx.hybrid_accounts_only && !pk.scheme.is_quantum_safe_account() {
            return reject(
                state,
                payment_id,
                "accounts on this network must use quantum-safe keys",
            );
        }
        let daily = Amount::from_credits(ONBOARD_DAILY_LIMIT_CREDITS).unwrap_or(Amount::ZERO);
        let (mut st, clear_rec) = match auto_onboard_account(state, &p.recipient, paid_now, daily) {
            Ok(v) => v,
            Err(err) => return reject(state, payment_id, err),
        };
        st.current_day = ctx.now_unix / 86_400;
        extra_records.extend(clear_rec);
        onboard = Some((p.recipient, pk, st));
    }

    if conflict {
        a.double_spent = true;
    } else {
        let Some(next_paid_out) = a.paid_out.checked_add(paid_now) else {
            return reject(state, payment_id, "offline allowance paid_out overflow");
        };
        a.paid_out = next_paid_out;
    }
    a.insert_claim(StoredOfflineClaim {
        payment_id,
        recipient: p.recipient,
        counter: p.counter,
        slice_start: p.slice_start,
        amount: p.amount,
        status: if conflict { CLAIM_HELD } else { CLAIM_PAID },
        paid: paid_now,
    });
    let msg = match a.claim(&payment_id) {
        Some(c) => claim_status_message(&a, c),
        None => String::new(),
    };
    let mut records = vec![WalRecord::UpsertOfflineAllowance {
        tx_id: payment_id,
        allowance: a,
        auto_onboard_account: onboard,
        account_updates,
        fee_burned: Amount::ZERO,
    }];
    records.extend(extra_records);
    Change::receipt(records, None, payment_id, paid_now, msg)
}

fn claim_status_message(a: &StoredOfflineAllowance, c: &StoredOfflineClaim) -> String {
    match c.status {
        CLAIM_PAID => format!("offline payment of {} paid", c.paid.format_symbolic()),
        CLAIM_HELD => format!(
            "held: the payer signed conflicting offline payments, so this one is paid when the \
             allowance closes (after unix time {}), in full if what's left covers it",
            a.claims_until_unix
        ),
        _ => format!(
            "settled when the allowance closed: {} of {} paid",
            c.paid.format_symbolic(),
            c.amount.format_symbolic()
        ),
    }
}

/// Splits `remaining` between held payments: each in full if it covers them all, otherwise in
/// proportion to their amounts, rounded down. Returns each payment's share and the bits left
/// over by rounding (only when it doesn't cover them).
pub fn share_remaining(remaining: Amount, held: &[Amount]) -> (Vec<Amount>, Amount) {
    let total: u128 = held
        .iter()
        .map(|a| a.bits())
        .fold(0u128, u128::saturating_add);
    if total <= remaining.bits() {
        return (held.to_vec(), Amount::ZERO);
    }
    let r = remaining.bits();
    let shares: Vec<Amount> = held
        .iter()
        .map(|a| Amount::from_bits(mul_div_floor_u128(a.bits(), r, total).unwrap_or(0)))
        .collect();
    let given: u128 = shares
        .iter()
        .map(|a| a.bits())
        .fold(0u128, u128::saturating_add);
    (shares, Amount::from_bits(r.saturating_sub(given)))
}

/// Runs a `NodeRpcRequest::CloseOfflineAllowance`: pays the held payments from what is left,
/// then returns the rest to the owner.
pub fn close(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::CloseOfflineAllowance { allowance_id } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(mut a) = state.offline_allowances.get(allowance_id).cloned() else {
        return reject(state, *allowance_id, "offline allowance not found");
    };
    if a.closed {
        return unchanged(
            state,
            *allowance_id,
            Amount::ZERO,
            "offline allowance already closed",
        );
    }
    let closes_from = a.claims_until_unix.saturating_add(OFFLINE_CLOSE_DELAY_SECS);
    if ctx.now_unix < closes_from {
        return reject(
            state,
            *allowance_id,
            &format!("too early: this allowance can close from unix time {closes_from}"),
        );
    }
    let remaining = a.amount.checked_sub(a.paid_out).unwrap_or(Amount::ZERO);
    let held_idx: Vec<usize> = (0..a.claims.len())
        .filter(|&i| a.claims[i].status == CLAIM_HELD)
        .collect();
    let held_amounts: Vec<Amount> = held_idx.iter().map(|&i| a.claims[i].amount).collect();
    let (shares, dust) = share_remaining(remaining, &held_amounts);

    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut archived_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let burned = dust;
    let mut paid_to_held = Amount::ZERO;
    for (&i, share) in held_idx.iter().zip(&shares) {
        let c = &mut a.claims[i];
        c.status = CLAIM_SETTLED_AT_CLOSE;
        c.paid = *share;
        if !share.is_zero() {
            if let Err(err) = credit_account_or_archived(
                state,
                &mut accounts,
                &mut archived_stubs,
                &c.recipient,
                *share,
            ) {
                return reject(state, *allowance_id, err);
            }
            let Some(next_paid) = paid_to_held.checked_add(*share) else {
                return reject(state, *allowance_id, "overflow");
            };
            paid_to_held = next_paid;
        }
    }
    let given: u128 = shares
        .iter()
        .map(|a| a.bits())
        .fold(0u128, u128::saturating_add);
    let back_to_owner = remaining
        .bits()
        .saturating_sub(given.saturating_add(dust.bits()));
    if back_to_owner > 0
        && let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut archived_stubs,
            &a.owner,
            Amount::from_bits(back_to_owner),
        )
    {
        return reject(state, *allowance_id, err);
    }
    let account_updates: Vec<(Address, Amount)> = accounts.into_iter().collect();
    let Some(next_paid_out) = a.paid_out.checked_add(paid_to_held) else {
        return reject(state, *allowance_id, "overflow");
    };
    a.paid_out = next_paid_out;
    a.closed = true;
    let msg = format!(
        "offline allowance closed: {} paid to held payments, {} back to its owner",
        paid_to_held.format_symbolic(),
        Amount::from_bits(back_to_owner).format_symbolic()
    );
    let mut records = vec![WalRecord::UpsertOfflineAllowance {
        tx_id: close_tx_id(allowance_id),
        allowance: a,
        auto_onboard_account: None,
        account_updates,
        fee_burned: burned,
    }];
    records.extend(archive_stub_record(archived_stubs));
    Change::receipt(
        records,
        None,
        *allowance_id,
        Amount::from_bits(back_to_owner),
        msg,
    )
}

/// The allowances `owner` has: open ones first, then recently closed, each group with the
/// latest last day first, at most [`MAX_OFFLINE_ALLOWANCE_QUERY`] (for
/// `ListOfflineAllowances`).
pub fn allowances_of(state: &LedgerState, owner: &Address) -> Vec<Hash32> {
    let cap = MAX_OFFLINE_ALLOWANCE_QUERY.min(MAX_READ_PAGE_ITEMS);
    let mut top: Vec<&StoredOfflineAllowance> = Vec::with_capacity(cap);
    for a in state.offline_allowances.values() {
        if a.owner != *owner {
            continue;
        }
        let key = (
            a.closed,
            core::cmp::Reverse(a.pay_until_unix),
            a.allowance_id,
        );
        let pos = top
            .binary_search_by_key(&key, |x| {
                (
                    x.closed,
                    core::cmp::Reverse(x.pay_until_unix),
                    x.allowance_id,
                )
            })
            .unwrap_or_else(|i| i);
        if pos < cap {
            top.insert(pos, a);
            if top.len() > cap {
                top.pop();
            }
        }
    }
    top.into_iter().map(|a| a.allowance_id).collect()
}

/// Answers `GetOfflineAllowances`.
pub fn states(state: &LedgerState, ids: &[Hash32]) -> NodeRpcResponse {
    let states = ids
        .iter()
        .take(MAX_OFFLINE_ALLOWANCE_QUERY)
        .map(|id| match state.offline_allowances.get(id) {
            None => OfflineAllowanceWire::not_found(*id),
            Some(a) => OfflineAllowanceWire {
                allowance_id: *id,
                found: true,
                owner: a.owner,
                amount: a.amount,
                paid_out: a.paid_out,
                pay_until_unix: a.pay_until_unix,
                claims_until_unix: a.claims_until_unix,
                double_spent: a.double_spent,
                closed: a.closed,
                claims: a
                    .claims
                    .iter()
                    .map(|c| OfflineClaimWire {
                        payment_id: c.payment_id,
                        recipient: c.recipient,
                        counter: c.counter,
                        amount: c.amount,
                        status: c.status,
                        paid: c.paid,
                    })
                    .collect(),
            },
        })
        .collect();
    NodeRpcResponse::OfflineAllowanceStates { states }
}
