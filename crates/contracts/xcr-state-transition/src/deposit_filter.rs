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

//! The deposit filter an owner sets on incoming payments: set it, and read it.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use xcr_contracts::deposit_filter::{deposit_filter_digest, verify_shield_sig_in};
use xcr_primitives::{Amount, ChainDomain};
use xcr_state::{LedgerState, StoredDepositFilter, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, unchanged, weight_min_fee,
};

/// `SetDepositFilter`: the owner's minimum deposit and sender allowlist (at most 16). Charges
/// `ctx.min_fee` when changing the filter. One `UpsertGovOrShield` record.
pub fn set(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::SetDepositFilter {
        tx_id,
        owner,
        owner_pubkey,
        min_deposit,
        strict_allowlist_only,
        allowlist,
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
        return unchanged(state, *tx_id, *min_deposit, "deposit filter already set");
    }
    let expected = deposit_filter_digest(
        chain,
        owner,
        *min_deposit,
        *strict_allowlist_only,
        allowlist,
        salt,
    );
    if expected != *tx_id
        || allowlist.len() > 16
        || !state.accounts.contains_key(owner)
        || !state.wallet_holds_xcr(owner)
        || !verify_shield_sig_in(state, owner_pubkey, owner, tx_id, signature_bytes)
    {
        return reject(
            state,
            *tx_id,
            "invalid deposit filter signature or unfunded owner",
        );
    }
    let is_noop = match state.deposit_filters.get(owner) {
        Some(existing) => {
            existing.min_deposit == *min_deposit
                && existing.strict_allowlist_only == *strict_allowlist_only
                && existing.allowlist == *allowlist
        }
        None => min_deposit.is_zero() && !*strict_allowlist_only && allowlist.is_empty(),
    };
    if is_noop {
        return unchanged(state, *tx_id, *min_deposit, "deposit filter unchanged");
    }
    let fee = weight_min_fee(req, ctx);
    let new_owner_bal = match debit_balance_checked(state, owner, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *tx_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![WalRecord::UpsertGovOrShield {
            tx_id: *tx_id,
            poll: None,
            delegate_update: None,
            shield: Some(StoredDepositFilter {
                owner: *owner,
                min_deposit: *min_deposit,
                strict_allowlist_only: *strict_allowlist_only,
                allowlist: allowlist.clone(),
            }),
            account_updates: vec![(*owner, new_owner_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        *min_deposit,
        format!(
            "deposit filter set (minimum {}, {} approved senders)",
            min_deposit.format_symbolic(),
            allowlist.len()
        ),
    )
}

/// `GetDepositFilter`: an account's deposit filter. A filter set to "no minimum, no allowlist"
/// is reported as inactive, since it refuses nothing: that is how a filter is cleared.
pub fn get(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetDepositFilter { owner } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    Outcome::Answer(match state.deposit_filters.get(owner) {
        Some(f) => NodeRpcResponse::DepositFilterRecord {
            owner: *owner,
            active: !f.min_deposit.is_zero() || f.strict_allowlist_only,
            min_deposit: f.min_deposit,
            strict_allowlist_only: f.strict_allowlist_only,
            allowlist: f.allowlist.clone(),
        },
        None => NodeRpcResponse::DepositFilterRecord {
            owner: *owner,
            active: false,
            min_deposit: Amount::ZERO,
            strict_allowlist_only: false,
            allowlist: Vec::new(),
        },
    })
}
