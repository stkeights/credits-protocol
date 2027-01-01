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

//! Signed digital checks: the payee cashes one for up to its maximum, or the drawer cancels
//! it. Either way its id is spent, so it can be used once.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::cheques::{
    DigitalCheque, DtnOfflineVoucher, check_cancel_digest, check_cash_digest,
    cheque_cancelled_marker,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::Signature;
use xcr_primitives::{Address, Amount, ChainDomain, DEFAULT_ACCOUNT_DAILY_LIMIT};
use xcr_state::{ArchivedAccountStub, LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::{archive_stub_record, auto_onboard_account, credit_account_or_archived};
use crate::{Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, weight_min_fee};

/// `CashOrCancelCheck`. A cancel takes the network's weight-scaled minimum fee from the drawer and
/// writes the spent check, then the marker that tells a cancelled check from a cashed one. A cash
/// takes the amount and the weight-scaled minimum fee from the drawer and pays the payee, opening
/// the payee's Account if need be, all in one record.
pub fn cash_or_cancel(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let min_fee = weight_min_fee(req, ctx);
    let NodeRpcRequest::CashOrCancelCheck {
        is_cancel,
        check_bytes,
        check_id,
        actor_pubkey,
        actual_amount,
        actor_signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.spent_nullifiers.contains(check_id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *check_id,
            amount: Amount::ZERO,
            new_state_root: state.state_merkle_root(),
            message: "digital check already cashed or cancelled".to_owned(),
        });
    }
    let Some(chk) = DigitalCheque::from_bytes_in(state, chain, check_bytes) else {
        return reject(
            state,
            *check_id,
            "invalid or tampered DigitalCheck signature",
        );
    };
    if chk.check_id != *check_id {
        return reject(state, *check_id, "check_id mismatch");
    }
    let Some(actor_sig) = Signature::from_bytes(actor_signature_bytes) else {
        return reject(state, *check_id, "malformed actor signature");
    };

    if *is_cancel {
        if !may_act(state, &chk.drawer, actor_pubkey)
            || !actor_pubkey.verify(check_cancel_digest(chain, check_id).as_bytes(), &actor_sig)
        {
            return reject(state, *check_id, "only check drawer can cancel check");
        }
        // A cancel writes state (the spent id) like any other operation, so it pays the
        // network's minimum fee, taken from the drawer by the one record it writes.
        let new_drawer_bal = match debit_balance_checked(state, &chk.drawer, min_fee) {
            Ok(b) => b,
            Err(err) => return reject(state, *check_id, err),
        };
        let fs = charge_split(ctx.legacy_supply_floor_bps, min_fee);
        return Change::receipt(
            vec![
                WalRecord::SettleCheck {
                    check_id: *check_id,
                    account_updates: vec![(chk.drawer, new_drawer_bal)],
                    fee_burned: fs.burned,
                    auto_onboard_account: None,
                },
                // The marker that tells a cancelled cheque from a cashed one on chain.
                WalRecord::RecordSpentNullifiers {
                    nullifiers: vec![cheque_cancelled_marker(check_id)],
                },
            ],
            Some(fs),
            *check_id,
            Amount::ZERO,
            format!(
                "digital check cancelled on-chain (fee {})",
                min_fee.format_symbolic()
            ),
        );
    }

    if ctx.now_unix > chk.expiry_unix {
        return reject(state, *check_id, "digital check has expired");
    }
    if actual_amount.is_zero()
        || *actual_amount > chk.max_amount
        || !may_act(state, &chk.payee, actor_pubkey)
        || !actor_pubkey.verify(
            check_cash_digest(chain, check_id, *actual_amount).as_bytes(),
            &actor_sig,
        )
    {
        return reject(
            state,
            *check_id,
            "invalid payee signature or actual_amount exceeds check max_amount",
        );
    }
    let Some(total_debit) = actual_amount.checked_add(min_fee) else {
        return reject(state, *check_id, "check amount overflow");
    };
    let payee_is_new = !state.accounts.contains_key(&chk.payee) && !state.is_archived(&chk.payee);
    if payee_is_new && ctx.hybrid_accounts_only && !actor_pubkey.scheme.is_quantum_safe_account() {
        return reject(
            state,
            *check_id,
            "mainnet accounts must use quantum-safe hybrid keys",
        );
    }
    let mut updates = Vec::new();
    let mut extra_records = Vec::new();
    let mut auto_onboard_account_opt = None;
    if chk.drawer == chk.payee {
        let net = match debit_balance_checked(state, &chk.drawer, min_fee) {
            Ok(b) => b,
            Err(err) => return reject(state, *check_id, err),
        };
        updates.push((chk.drawer, net));
    } else {
        if let Err(err) =
            state.check_deposit_filter_allowed(&chk.drawer, &chk.payee, *actual_amount)
        {
            return reject(state, *check_id, err);
        }
        let new_drawer_bal = match debit_balance_checked(state, &chk.drawer, total_debit) {
            Ok(b) => b,
            Err(err) => return reject(state, *check_id, err),
        };
        updates.push((chk.drawer, new_drawer_bal));
        if state.accounts.contains_key(&chk.payee) || state.is_archived(&chk.payee) {
            let mut accs: BTreeMap<Address, Amount> = BTreeMap::new();
            let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
            if let Err(err) =
                credit_account_or_archived(state, &mut accs, &mut stubs, &chk.payee, *actual_amount)
            {
                return reject(state, *check_id, err);
            }
            updates.extend(accs);
            extra_records.extend(archive_stub_record(stubs));
        } else {
            let (mut st, clear_rec) = match auto_onboard_account(
                state,
                &chk.payee,
                *actual_amount,
                DEFAULT_ACCOUNT_DAILY_LIMIT,
            ) {
                Ok(v) => v,
                Err(err) => return reject(state, *check_id, err),
            };
            st.current_day = ctx.now_unix / 86_400;
            extra_records.extend(clear_rec);
            auto_onboard_account_opt = Some((chk.payee, *actor_pubkey, st));
        }
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, min_fee);
    // One record: it takes the drawer's money (so it is the one a seal must have reserved
    // the drawer's Account for), pays the payee, and opens the payee's Account if need be.
    let mut records = vec![WalRecord::SettleCheck {
        check_id: *check_id,
        account_updates: updates,
        fee_burned: fs.burned,
        auto_onboard_account: auto_onboard_account_opt,
    }];
    records.extend(extra_records);
    Change::receipt(
        records,
        Some(fs),
        *check_id,
        *actual_amount,
        format!(
            "digital check cashed for {} (authorized max {})",
            actual_amount.format_symbolic(),
            chk.max_amount.format_symbolic()
        ),
    )
}

/// `GetCheckStatus`: whether a check is open, cashed or cancelled.
pub fn status(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetCheckStatus { check_id } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    Outcome::Answer(NodeRpcResponse::CheckStatus {
        check_id: *check_id,
        status: xcr_contracts::cheques::cheque_status(
            |id| state.spent_nullifiers.contains(id),
            check_id,
        ),
    })
}

/// Settles a signed [`DtnOfflineVoucher`] after offline store-and-forward relay (`[H-06]`, `[E-07]`):
/// - Verifies epoch validity, `hop_count <= max_hops`, chain-bound `voucher_id`, and suite-agile
///   PQ issuer signature (including `SLH-DSA-256s` `0x07`) via [`DtnOfflineVoucher::verify_at_in`].
/// - Rejects any replay whose [`DtnOfflineVoucher::replay_id`] is already in `spent_nullifiers`.
/// - Debits `voucher.issuer` (`amount + ctx.min_fee`), credits `voucher.recipient` (live or
///   archived stub), and records `voucher.replay_id()` in `spent_nullifiers` via
///   [`WalRecord::SettleCheck`].
pub fn execute_dtn_offline_voucher(
    chain: &ChainDomain,
    voucher: &DtnOfflineVoucher,
    current_epoch: u64,
    hop_count: u8,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let replay_id = voucher.replay_id();
    if state.spent_nullifiers.contains(&replay_id) {
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: replay_id,
            amount: Amount::ZERO,
            new_state_root: state.state_merkle_root(),
            message: "DTN offline voucher already settled".to_owned(),
        });
    }
    if !voucher.verify_at_in(state, chain, current_epoch, hop_count) {
        return reject(
            state,
            replay_id,
            "invalid, expired, hop-exceeded, or tampered DTN offline voucher",
        );
    }
    // `08 HIGH-09`: Weight-scale DTN offline voucher fee by encoded voucher + PQ signature length.
    let voucher_wire_len = DtnOfflineVoucher::BODY_LEN
        .saturating_add(4)
        .saturating_add(voucher.signature.len());
    let weight_units = (voucher_wire_len.max(1) as u64).div_ceil(512).max(1);
    let fee = Amount::from_bits(ctx.min_fee.bits().saturating_mul(u128::from(weight_units)));
    let mut updates = Vec::new();
    let mut extra_records = Vec::new();
    if voucher.issuer == voucher.recipient {
        let net = match debit_balance_checked(state, &voucher.issuer, fee) {
            Ok(b) => b,
            Err(err) => return reject(state, replay_id, err),
        };
        updates.push((voucher.issuer, net));
    } else {
        if let Err(err) =
            state.check_deposit_filter_allowed(&voucher.issuer, &voucher.recipient, voucher.amount)
        {
            return reject(state, replay_id, err);
        }
        let Some(total_debit) = voucher.amount.checked_add(fee) else {
            return reject(state, replay_id, "DTN voucher amount overflow");
        };
        let new_issuer_bal = match debit_balance_checked(state, &voucher.issuer, total_debit) {
            Ok(b) => b,
            Err(err) => return reject(state, replay_id, err),
        };
        updates.push((voucher.issuer, new_issuer_bal));
        let mut accs: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
        if let Err(err) = credit_account_or_archived(
            state,
            &mut accs,
            &mut stubs,
            &voucher.recipient,
            voucher.amount,
        ) {
            return reject(state, replay_id, err);
        }
        updates.extend(accs);
        extra_records.extend(archive_stub_record(stubs));
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = vec![WalRecord::SettleCheck {
        check_id: replay_id,
        account_updates: updates,
        fee_burned: fs.burned,
        auto_onboard_account: None,
    }];
    records.extend(extra_records);
    Change::receipt(
        records,
        Some(fs),
        replay_id,
        voucher.amount,
        format!(
            "DTN offline voucher settled {} (hops={hop_count}/{})",
            voucher.amount.format_symbolic(),
            voucher.max_hops
        ),
    )
}
