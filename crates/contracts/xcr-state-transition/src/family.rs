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

//! Family Accounts: a limited key's cap and end date, and the record of what it spent
//! (RPC tags 122-123).

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use xcr_contracts::session_keys::{
    LimitedKeyGrant, limited_key_adjust_digest, verify_limited_key_adjust_sig_in,
};
use xcr_primitives::{Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredLimitedKeyLimits, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_family::{
    FamilyAccountWire, LimitedKeyAdjustWire, MAX_FAMILY_ACCOUNT_SPENDS,
};

use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, unchanged, weight_min_fee,
};

/// Furthest ahead a limited key's end date may be moved: a year (like a new limited key).
pub const MAX_LIMITED_KEY_LIFETIME_SECS: u64 = 366 * 86_400;

/// A limited-key change and the Family Account record.
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    match req {
        NodeRpcRequest::AdjustLimitedKey(a) => adjust_limited_key(chain, req, a, state, ctx),
        NodeRpcRequest::GetFamilyAccount { session_id } => {
            Outcome::Answer(family_account_record(state, session_id))
        }
        _ => reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        ),
    }
}

fn adjust_limited_key(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    a: &LimitedKeyAdjustWire,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if state.spent_nullifiers.contains(&a.tx_id) {
        return unchanged(
            state,
            a.tx_id,
            Amount::ZERO,
            "limited key change already applied",
        );
    }
    let Some(grant) = LimitedKeyGrant::from_bytes_in(state, chain, &a.grant_bytes) else {
        return reject(state, a.tx_id, "invalid limited key grant");
    };
    let expected = limited_key_adjust_digest(
        chain,
        &grant.session_id,
        a.version,
        a.max_spend,
        a.expiry_unix,
    );
    if expected != a.tx_id
        || !verify_limited_key_adjust_sig_in(state, &grant, &a.owner_pubkey, &a.tx_id, &a.sig)
    {
        return reject(state, a.tx_id, "only the limited key's owner can change it");
    }
    if !state.wallet_holds_xcr(&grant.owner) {
        return reject(
            state,
            a.tx_id,
            "owner wallet must hold XCR to adjust a limited key",
        );
    }
    if a.max_spend.is_zero() {
        return reject(
            state,
            a.tx_id,
            "the cap must be more than zero (revoke the key to end it)",
        );
    }
    if state
        .session_states
        .get(&grant.session_id)
        .is_some_and(|s| s.revoked)
    {
        return reject(state, a.tx_id, "limited key was revoked");
    }
    let current = state
        .limited_key_limits
        .get(&grant.session_id)
        .map_or(0, |l| l.version);
    if a.version <= current {
        return reject(
            state,
            a.tx_id,
            &format!("an older change (newest is version {current})"),
        );
    }
    if a.expiry_unix > ctx.now_unix.saturating_add(MAX_LIMITED_KEY_LIFETIME_SECS) {
        return reject(state, a.tx_id, "end date more than a year away");
    }
    if (a.max_spend, a.expiry_unix) == crate::session_keys::effective_limits(state, &grant) {
        return reject(state, a.tx_id, "limited key already has those limits");
    }
    let fee = weight_min_fee(req, ctx);
    let new_owner_bal = match debit_balance_checked(state, &grant.owner, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, a.tx_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let fee_tx = xcr_crypto::domain_hash("XCR.FAMILY.ADJUST_FEE.V1", &[a.tx_id.as_bytes()]);
    Change::receipt(
        vec![
            WalRecord::UpsertLimitedKeyLimits {
                tx_id: a.tx_id,
                limits: StoredLimitedKeyLimits {
                    session_id: grant.session_id,
                    max_spend: a.max_spend,
                    expiry_unix: a.expiry_unix,
                    version: a.version,
                },
            },
            WalRecord::UpsertLaneOrBundle {
                tx_id: fee_tx,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(grant.owner, new_owner_bal)],
                fee_burned: fs.burned,
            },
        ],
        Some(fs),
        a.tx_id,
        Amount::ZERO,
        format!(
            "limited key cap now {} until {} (unix)",
            a.max_spend.format_symbolic(),
            a.expiry_unix
        ),
    )
}

/// Answers `GetFamilyAccount`.
pub fn family_account_record(state: &LedgerState, session_id: &Hash32) -> NodeRpcResponse {
    let (spent, revoked) = state
        .session_states
        .get(session_id)
        .map_or((Amount::ZERO, false), |s| (s.cumulative_spent, s.revoked));
    let limits = state
        .limited_key_limits
        .get(session_id)
        .map(|l| (l.max_spend, l.expiry_unix, l.version));
    let recent = state
        .limited_key_recent_spends(session_id)
        .map(|notes| {
            notes
                .iter()
                .take(MAX_FAMILY_ACCOUNT_SPENDS)
                .map(|n| (n.spend_id, n.recipient, n.amount, n.fee, n.unix))
                .collect()
        })
        .unwrap_or_default();
    NodeRpcResponse::FamilyAccountRecord(FamilyAccountWire {
        session_id: *session_id,
        spent,
        revoked,
        limits,
        recent,
    })
}
