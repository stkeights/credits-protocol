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

//! Endorsements: issue one and revoke it.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use xcr_contracts::endorsements::{
    MAX_ENDORSEMENT_SCHEMA_BYTES, endorsement_issue_digest, endorsement_revoke_digest,
    verify_endorsement_sig_in,
};
use xcr_primitives::{Amount, ChainDomain};
use xcr_state::{LedgerState, StoredEndorsement, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{
    Change, Ctx, Outcome, charge_split, check_expiry_bounds, debit_balance_checked, reject,
    require_weight_fee, unchanged,
};

/// `IssueOrRevokeEndorsement`: issues an endorsement of a subject for a fee, or lets its
/// endorser revoke it (free). One `UpsertDeedOrEndorsement` record.
pub fn issue_or_revoke_endorsement(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::IssueOrRevokeEndorsement {
        is_revoke,
        tx_id,
        endorsement_id,
        endorser,
        endorser_pubkey,
        subject,
        schema,
        claim_commitment,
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
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *endorsement_id,
            Amount::ZERO,
            "endorsement op already finalized",
        );
    }
    if *is_revoke {
        let Some(mut cur_att) = state.endorsements.get(endorsement_id).cloned() else {
            return reject(state, *endorsement_id, "endorsement not found");
        };
        if cur_att.revoked {
            return unchanged(
                state,
                *endorsement_id,
                Amount::ZERO,
                "endorsement already revoked",
            );
        }
        let expected = endorsement_revoke_digest(chain, endorser, endorsement_id);
        if cur_att.endorser != *endorser
            || expected != *tx_id
            || !verify_endorsement_sig_in(state, endorser_pubkey, endorser, tx_id, signature_bytes)
        {
            return reject(state, *endorsement_id, "invalid endorsement revoke sig");
        }
        cur_att.revoked = true;
        return Change::receipt(
            vec![WalRecord::UpsertDeedOrEndorsement {
                tx_id: *tx_id,
                deed: None,
                endorsement: Some(cur_att),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            }],
            None,
            *endorsement_id,
            Amount::ZERO,
            "zero-PII endorsement revoked in 1-RTT",
        );
    }

    let expected = endorsement_issue_digest(
        chain,
        endorser,
        subject,
        schema,
        claim_commitment,
        *expiry_unix,
        *fee,
        salt,
    );
    if state.endorsements.contains_key(endorsement_id)
        || expected != *endorsement_id
        || *tx_id != *endorsement_id
        || schema.is_empty()
        || schema.len() > MAX_ENDORSEMENT_SCHEMA_BYTES
        || require_weight_fee(req, *fee, ctx).is_err()
        || !verify_endorsement_sig_in(
            state,
            endorser_pubkey,
            endorser,
            endorsement_id,
            signature_bytes,
        )
    {
        return reject(state, *endorsement_id, "invalid endorsement issue");
    }
    if *expiry_unix != 0
        && let Err(err) = check_expiry_bounds(*expiry_unix, ctx.now_unix)
    {
        return reject(state, *endorsement_id, err);
    }
    let new_bal = match debit_balance_checked(state, endorser, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *endorsement_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertDeedOrEndorsement {
            tx_id: *tx_id,
            deed: None,
            endorsement: Some(StoredEndorsement {
                endorsement_id: *endorsement_id,
                endorser: *endorser,
                subject: *subject,
                schema: schema.clone(),
                claim_commitment: *claim_commitment,
                expiry_unix: *expiry_unix,
                revoked: false,
            }),
            account_updates: vec![(*endorser, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *endorsement_id,
        Amount::ZERO,
        format!("issued endorsement `{schema}` for {}", subject.short_hex()),
    )
}
