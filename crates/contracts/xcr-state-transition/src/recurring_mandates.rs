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

//! **Bounded on-chain pull subscriptions (`RecurringMandate`, `IFR-18`).**
//!
//! - [`create`]: locks `MANDATE_DEPOSIT_BOND_BITS` (`0.10 XCR`) from `payer` and records an open
//!   mandate authorizing `payee` to pull up to `max_amount_per_period` once per `period_secs`
//!   until `expires_unix`.
//! - [`pull`]: lets `payee` pull `0 < amount <= max_amount_per_period` for the current billing
//!   period (escrowed when `undo_window_secs > 0`, or credited immediately when `0`), and also
//!   releases any matured prior escrowed pull (including with `amount == 0`).
//! - [`undo_or_cancel`]: lets `payer` undo an escrowed pull inside `undo_window_secs` without
//!   allowing the same period to be re-pulled, or cancel the mandate outright (`is_cancel = true`)
//!   and reclaim `100%` of the `0.10 XCR` storage bond (even when `payer` has `0` liquid balance).
//! - [`list`]: lists mandates where `address` is `payer` or `payee`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::recurring_mandates::{
    MANDATE_DEPOSIT_BOND_BITS, MAX_MANDATE_PERIOD_SECS, MAX_MANDATE_UNDO_WINDOW_SECS,
    MIN_MANDATE_PERIOD_SECS, RecurringMandateTerms, create_mandate_digest, pull_mandate_digest,
    undo_or_cancel_mandate_digest, verify_mandate_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{LedgerState, PendingMandatePull, StoredRecurringMandate, WalRecord};
use xcr_wire_protocol::rpc::{
    MAX_RECURRING_MANDATES_REPLY, NodeRpcRequest, NodeRpcResponse, RecurringMandateWireRecord,
};

use crate::{
    Change, Ctx, MAX_READ_PAGE_ITEMS, Outcome, charge_split, check_expiry_bounds,
    debit_balance_checked, reject, require_weight_fee, unchanged,
};

/// Runs [`NodeRpcRequest::CreateRecurringMandate`].
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::CreateRecurringMandate {
        mandate_id,
        payer,
        payer_pubkey,
        payee,
        max_amount_per_period,
        period_secs,
        expires_unix,
        undo_window_secs,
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

    if state.spent_nullifiers.contains(mandate_id) {
        return unchanged(
            state,
            *mandate_id,
            *max_amount_per_period,
            "recurring mandate already recorded",
        );
    }
    if state.recurring_mandates.contains_key(mandate_id) {
        return reject(state, *mandate_id, "recurring mandate already exists");
    }

    let deposit_bond = Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS);
    let terms = RecurringMandateTerms {
        payer: *payer,
        payer_pubkey: *payer_pubkey,
        payee: *payee,
        max_amount_per_period: *max_amount_per_period,
        period_secs: *period_secs,
        expires_unix: *expires_unix,
        undo_window_secs: *undo_window_secs,
        deposit_bond,
        fee: *fee,
        salt: *salt,
    };
    let expected = create_mandate_digest(chain, &terms);
    if expected != *mandate_id
        || !verify_mandate_sig_in(state, payer_pubkey, payer, mandate_id, signature_bytes)
    {
        return reject(
            state,
            *mandate_id,
            "invalid CreateRecurringMandate signature",
        );
    }
    if max_amount_per_period.is_zero() {
        return reject(state, *mandate_id, "max_amount_per_period must be > 0");
    }
    if !(MIN_MANDATE_PERIOD_SECS..=MAX_MANDATE_PERIOD_SECS).contains(period_secs) {
        return reject(state, *mandate_id, "mandate period_secs out of bounds");
    }
    if let Err(err) = check_expiry_bounds(*expires_unix, ctx.now_unix) {
        return reject(state, *mandate_id, err);
    }
    if *undo_window_secs > MAX_MANDATE_UNDO_WINDOW_SECS {
        return reject(
            state,
            *mandate_id,
            "mandate undo_window_secs exceeds maximum (7 days)",
        );
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *mandate_id, "fee below weight-scaled minimum");
    }
    if payer == payee {
        return reject(state, *mandate_id, "mandate payer and payee must differ");
    }
    if !state.accounts.contains_key(payee) {
        return reject(state, *mandate_id, "payee Account not found");
    }
    let Some(total_debit) = deposit_bond.checked_add(*fee) else {
        return reject(state, *mandate_id, "amount overflow");
    };
    let new_payer_bal = match debit_balance_checked(state, payer, total_debit) {
        Ok(b) => b,
        Err(err) => return reject(state, *mandate_id, err),
    };

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let mandate = StoredRecurringMandate {
        mandate_id: *mandate_id,
        payer: *payer,
        payer_pubkey: *payer_pubkey,
        payee: *payee,
        max_amount_per_period: *max_amount_per_period,
        period_secs: *period_secs,
        created_unix: ctx.now_unix,
        expires_unix: *expires_unix,
        undo_window_secs: *undo_window_secs,
        deposit_bond,
        last_pulled_period: None,
        escrowed_pull: None,
        closed: false,
    };

    Change::receipt(
        vec![WalRecord::UpsertRecurringMandate {
            tx_id: *mandate_id,
            mandate,
            account_updates: vec![(*payer, new_payer_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *mandate_id,
        *max_amount_per_period,
        format!(
            "opened recurring mandate for {}: up to {} per {period_secs}s (bond {} locked)",
            payee.short_hex(),
            max_amount_per_period.format_symbolic(),
            deposit_bond.format_symbolic()
        ),
    )
}

/// Runs [`NodeRpcRequest::PullRecurringMandate`].
pub fn pull(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::PullRecurringMandate {
        pull_id,
        mandate_id,
        payee,
        payee_pubkey,
        amount,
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

    if state.spent_nullifiers.contains(pull_id) {
        return unchanged(
            state,
            *pull_id,
            *amount,
            "recurring mandate pull already recorded",
        );
    }
    let expected = pull_mandate_digest(chain, mandate_id, payee, *amount, *fee, salt);
    if expected != *pull_id
        || !verify_mandate_sig_in(state, payee_pubkey, payee, pull_id, signature_bytes)
    {
        return reject(state, *pull_id, "invalid PullRecurringMandate signature");
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *pull_id, "fee below weight-scaled minimum");
    }

    let Some(mut m) = state.recurring_mandates.get(mandate_id).cloned() else {
        return reject(state, *pull_id, "recurring mandate not found");
    };
    if m.closed {
        return reject(state, *pull_id, "recurring mandate is closed");
    }
    if m.payee != *payee {
        return reject(state, *pull_id, "only the mandate payee may pull");
    }
    let Some(payee_bal) = state.accounts.get(payee).map(|p| p.state.balance) else {
        return reject(state, *pull_id, "payee Account not found");
    };

    if amount.is_zero() {
        let Some(prev) = m.escrowed_pull.take() else {
            return reject(
                state,
                *pull_id,
                "pull amount must be > 0 when no escrowed pull is pending",
            );
        };
        if ctx.now_unix < prev.pulled_at_unix.saturating_add(m.undo_window_secs) {
            return reject(
                state,
                *pull_id,
                "escrowed pull undo window has not matured yet",
            );
        }
        if *fee > prev.amount
            && let Some(net_debit) = fee.checked_sub(prev.amount)
            && let Err(err) = debit_balance_checked(state, payee, net_debit)
        {
            return reject(state, *pull_id, err);
        }
        let Some(new_payee_bal) = payee_bal
            .checked_add(prev.amount)
            .and_then(|v| v.checked_sub(*fee))
        else {
            return reject(state, *pull_id, "insufficient payee balance for fee");
        };
        let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
        return Change::receipt(
            vec![WalRecord::UpsertRecurringMandate {
                tx_id: *pull_id,
                mandate: m,
                account_updates: vec![(*payee, new_payee_bal)],
                fee_burned: fs.burned,
            }],
            Some(fs),
            *pull_id,
            prev.amount,
            format!(
                "released matured recurring mandate pull {}",
                prev.amount.format_symbolic()
            ),
        );
    }

    if ctx.now_unix > m.expires_unix {
        return reject(state, *pull_id, "recurring mandate has expired");
    }
    if *amount > m.max_amount_per_period {
        return reject(state, *pull_id, "pull amount exceeds max_amount_per_period");
    }
    if m.period_secs == 0 || ctx.now_unix < m.created_unix {
        return reject(state, *pull_id, "recurring mandate period not yet active");
    }
    let period_idx = ctx.now_unix.saturating_sub(m.created_unix) / m.period_secs;
    if m.last_pulled_period.is_some_and(|last| period_idx <= last) {
        return reject(state, *pull_id, "current billing period already pulled");
    }
    if let Err(reason) = state.check_deposit_filter_allowed(&m.payer, &m.payee, *amount) {
        return reject(state, *pull_id, reason);
    }

    let mut released_prev = Amount::ZERO;
    if let Some(prev) = &m.escrowed_pull {
        if ctx.now_unix < prev.pulled_at_unix.saturating_add(m.undo_window_secs) {
            return reject(
                state,
                *pull_id,
                "previous escrowed pull undo window is still active",
            );
        }
        released_prev = prev.amount;
        m.escrowed_pull = None;
    }

    let new_payer_bal = match debit_balance_checked(state, &m.payer, *amount) {
        Ok(b) => b,
        Err(err) => return reject(state, *pull_id, err),
    };

    let immediate_credit = if m.undo_window_secs == 0 {
        let Some(tot) = released_prev.checked_add(*amount) else {
            return reject(state, *pull_id, "payee balance overflow");
        };
        tot
    } else {
        m.escrowed_pull = Some(PendingMandatePull {
            pull_id: *pull_id,
            period_index: period_idx,
            amount: *amount,
            pulled_at_unix: ctx.now_unix,
        });
        released_prev
    };
    if *fee > immediate_credit
        && let Some(net_debit) = fee.checked_sub(immediate_credit)
        && let Err(err) = debit_balance_checked(state, payee, net_debit)
    {
        return reject(state, *pull_id, err);
    }
    let Some(new_payee_bal) = payee_bal
        .checked_add(immediate_credit)
        .and_then(|v| v.checked_sub(*fee))
    else {
        return reject(state, *pull_id, "insufficient payee balance for fee");
    };

    let payer_addr = m.payer;
    let undo_secs = m.undo_window_secs;
    m.last_pulled_period = Some(period_idx);
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertRecurringMandate {
            tx_id: *pull_id,
            mandate: m,
            account_updates: vec![(payer_addr, new_payer_bal), (*payee, new_payee_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *pull_id,
        *amount,
        if undo_secs == 0 {
            format!(
                "pulled {} for period #{period_idx} (settled immediately)",
                amount.format_symbolic()
            )
        } else {
            format!(
                "pulled {} for period #{period_idx} (escrowed for {undo_secs}s undo window)",
                amount.format_symbolic()
            )
        },
    )
}

/// Runs [`NodeRpcRequest::UndoOrCancelRecurringMandate`].
pub fn undo_or_cancel(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::UndoOrCancelRecurringMandate {
        tx_id,
        mandate_id,
        is_cancel,
        payer,
        payer_pubkey,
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
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "recurring mandate update already recorded",
        );
    }
    let expected = undo_or_cancel_mandate_digest(chain, mandate_id, *is_cancel, payer, *fee, salt);
    if expected != *tx_id
        || !verify_mandate_sig_in(state, payer_pubkey, payer, tx_id, signature_bytes)
    {
        return reject(
            state,
            *tx_id,
            "invalid UndoOrCancelRecurringMandate signature",
        );
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *tx_id, "fee below weight-scaled minimum");
    }

    let Some(mut m) = state.recurring_mandates.get(mandate_id).cloned() else {
        return reject(state, *tx_id, "recurring mandate not found");
    };
    if m.closed {
        return reject(state, *tx_id, "recurring mandate already closed");
    }
    if m.payer != *payer {
        return reject(state, *tx_id, "only the mandate payer may undo or cancel");
    }
    let Some(payer_bal) = state.accounts.get(payer).map(|p| p.state.balance) else {
        return reject(state, *tx_id, "payer Account not found");
    };

    if !*is_cancel {
        let Some(pull) = m.escrowed_pull.take() else {
            return reject(state, *tx_id, "no escrowed pull to undo");
        };
        if ctx.now_unix >= pull.pulled_at_unix.saturating_add(m.undo_window_secs) {
            return reject(state, *tx_id, "undo window has expired");
        }
        if *fee > pull.amount
            && let Some(net_debit) = fee.checked_sub(pull.amount)
            && let Err(err) = debit_balance_checked(state, payer, net_debit)
        {
            return reject(state, *tx_id, err);
        }
        let Some(new_payer_bal) = payer_bal
            .checked_add(pull.amount)
            .and_then(|v| v.checked_sub(*fee))
        else {
            return reject(state, *tx_id, "insufficient payer balance for fee");
        };
        let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
        return Change::receipt(
            vec![WalRecord::UpsertRecurringMandate {
                tx_id: *tx_id,
                mandate: m,
                account_updates: vec![(*payer, new_payer_bal)],
                fee_burned: fs.burned,
            }],
            Some(fs),
            *tx_id,
            pull.amount,
            format!(
                "undid escrowed mandate pull {} for period #{}",
                pull.amount.format_symbolic(),
                pull.period_index
            ),
        );
    }

    m.closed = true;
    let mut payer_refund = m.deposit_bond;
    let mut payee_release = Amount::ZERO;
    if let Some(pull) = m.escrowed_pull.take() {
        if ctx.now_unix < pull.pulled_at_unix.saturating_add(m.undo_window_secs) {
            let Some(tot) = payer_refund.checked_add(pull.amount) else {
                return reject(state, *tx_id, "payer refund overflow");
            };
            payer_refund = tot;
        } else {
            payee_release = pull.amount;
        }
    }

    if *fee > payer_refund
        && let Some(net_debit) = fee.checked_sub(payer_refund)
        && let Err(err) = debit_balance_checked(state, payer, net_debit)
    {
        return reject(state, *tx_id, err);
    }
    let Some(new_payer_bal) = payer_bal
        .checked_add(payer_refund)
        .and_then(|v| v.checked_sub(*fee))
    else {
        return reject(state, *tx_id, "insufficient balance for cancel fee");
    };

    let mut p_map: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stub_map = BTreeMap::new();
    p_map.insert(*payer, new_payer_bal);
    if !payee_release.is_zero()
        && let Err(e) = crate::staged_ledger::credit_account_or_archived(
            state,
            &mut p_map,
            &mut stub_map,
            &m.payee,
            payee_release,
        )
    {
        return reject(state, *tx_id, e);
    }

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let mut records = vec![WalRecord::UpsertRecurringMandate {
        tx_id: *tx_id,
        mandate: m,
        account_updates: p_map.into_iter().collect(),
        fee_burned: fs.burned,
    }];
    records.extend(crate::staged_ledger::archive_stub_record(stub_map));

    Change::receipt(
        records,
        Some(fs),
        *tx_id,
        payer_refund,
        format!(
            "cancelled recurring mandate -> refunded {} to payer",
            payer_refund.format_symbolic()
        ),
    )
}

/// Answers [`NodeRpcRequest::GetRecurringMandates`].
pub fn list(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::GetRecurringMandates { address } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let cap = MAX_RECURRING_MANDATES_REPLY.min(MAX_READ_PAGE_ITEMS);
    let mut matched: Vec<&StoredRecurringMandate> = Vec::with_capacity(cap);
    for m in state.recurring_mandates.values() {
        if m.payer != *address && m.payee != *address {
            continue;
        }
        let key = (m.closed, m.mandate_id);
        let pos = matched
            .binary_search_by_key(&key, |x| (x.closed, x.mandate_id))
            .unwrap_or_else(|i| i);
        if pos < cap {
            matched.insert(pos, m);
            if matched.len() > cap {
                matched.pop();
            }
        }
    }
    let mandates: Vec<RecurringMandateWireRecord> = matched
        .into_iter()
        .map(|m| {
            (
                m.mandate_id,
                m.payer,
                m.payee,
                m.max_amount_per_period,
                m.period_secs,
                m.expires_unix,
                m.undo_window_secs,
                m.deposit_bond,
                m.last_pulled_period,
                m.escrowed_pull
                    .as_ref()
                    .map(|p| (p.pull_id, p.amount, p.pulled_at_unix)),
                m.closed,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::RecurringMandateList {
        now_unix: ctx.now_unix,
        mandates,
    })
}
