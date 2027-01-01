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

//! Deeds: list them, look one up, and issue or transfer one.

use alloc::format;
use alloc::vec;
use xcr_contracts::deeds::{
    MAX_DEED_COLLECTION_BYTES, MAX_DEED_TITLE_BYTES, deed_issue_digest, deed_transfer_digest,
    verify_deed_sig_in,
};
use xcr_primitives::{Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredDeed, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{
    Change, Ctx, MAX_READ_PAGE_ITEMS, Outcome, charge_split, debit_balance_checked, reject,
    require_weight_fee, unchanged,
};

/// `GetDeedsAndEndorsements`: up to 32 deeds owned by, and 32 endorsements of or by, an
/// address (or anyone's), with the address's next sequence number on `lane_id`.
pub fn list(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetDeedsAndEndorsements {
        owner_or_subject,
        lane_id,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let next_lane_seq = owner_or_subject
        .and_then(|o| state.lane_nonces.get(&(o, *lane_id)).copied())
        .unwrap_or(0);
    let page_cap = 32usize.min(MAX_READ_PAGE_ITEMS);
    let deeds = state
        .deeds
        .values()
        .filter(|a| owner_or_subject.is_none_or(|o| a.owner == o))
        .take(page_cap)
        .map(|a| {
            (
                a.deed_id,
                a.issuer,
                a.owner,
                a.collection.clone(),
                a.title.clone(),
                a.content_hash,
            )
        })
        .collect();
    let endorsements = state
        .endorsements
        .values()
        .filter(|att| owner_or_subject.is_none_or(|s| att.subject == s || att.endorser == s))
        .take(page_cap)
        .map(|att| {
            (
                att.endorsement_id,
                att.endorser,
                att.subject,
                att.schema.clone(),
                att.claim_commitment,
                att.expiry_unix,
                att.revoked,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::LaneAndDeedSnapshot {
        next_lane_seq,
        deeds,
        endorsements,
    })
}

/// `LookupDeedOrEndorsement`: one deed or endorsement by id, for checking a deed someone offers
/// you or an endorsement someone shows you.
pub fn lookup(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::LookupDeedOrEndorsement { id } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    Outcome::Answer(lookup_deed_or_endorsement(state, id))
}

fn lookup_deed_or_endorsement(state: &LedgerState, id: &Hash32) -> NodeRpcResponse {
    let deeds = state
        .deeds
        .get(id)
        .map(|a| {
            (
                a.deed_id,
                a.issuer,
                a.owner,
                a.collection.clone(),
                a.title.clone(),
                a.content_hash,
            )
        })
        .into_iter()
        .collect();
    let endorsements = state
        .endorsements
        .get(id)
        .map(|att| {
            (
                att.endorsement_id,
                att.endorser,
                att.subject,
                att.schema.clone(),
                att.claim_commitment,
                att.expiry_unix,
                att.revoked,
            )
        })
        .into_iter()
        .collect();
    NodeRpcResponse::LaneAndDeedSnapshot {
        next_lane_seq: 0,
        deeds,
        endorsements,
    }
}

/// `IssueOrTransferDeed`: mints a 1-of-1 deed to a recipient, or moves the actor's deed to one.
/// One `UpsertDeedOrEndorsement` record.
pub fn issue_or_transfer_deed(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::IssueOrTransferDeed {
        is_transfer,
        tx_id,
        deed_id,
        actor,
        actor_pubkey,
        recipient,
        collection,
        title,
        content_hash,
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
        return unchanged(state, *deed_id, Amount::ZERO, "deed op already finalized");
    }
    if require_weight_fee(req, *fee, ctx).is_err() || !state.accounts.contains_key(recipient) {
        return reject(state, *tx_id, "invalid fee or recipient");
    }
    let new_bal = match debit_balance_checked(state, actor, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *tx_id, err),
    };

    let stored_art = if !*is_transfer {
        if state.deeds.contains_key(deed_id) {
            return reject(state, *deed_id, "deed already minted");
        }
        let expected = deed_issue_digest(
            chain,
            actor,
            recipient,
            collection,
            title,
            content_hash,
            *fee,
            salt,
        );
        if expected != *deed_id
            || *tx_id != *deed_id
            || collection.is_empty()
            || collection.len() > MAX_DEED_COLLECTION_BYTES
            || title.is_empty()
            || title.len() > MAX_DEED_TITLE_BYTES
            || !verify_deed_sig_in(state, actor_pubkey, actor, deed_id, signature_bytes)
        {
            return reject(state, *deed_id, "invalid deed mint");
        }
        StoredDeed {
            deed_id: *deed_id,
            issuer: *actor,
            owner: *recipient,
            collection: collection.clone(),
            title: title.clone(),
            content_hash: *content_hash,
        }
    } else {
        let Some(mut cur_art) = state.deeds.get(deed_id).cloned() else {
            return reject(state, *deed_id, "deed not found");
        };
        let expected = deed_transfer_digest(chain, deed_id, actor, recipient, *fee, salt);
        if cur_art.owner != *actor
            || expected != *tx_id
            || !verify_deed_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
        {
            return reject(state, *tx_id, "invalid deed transfer");
        }
        cur_art.owner = *recipient;
        cur_art
    };

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let message = format!(
        "1-of-1 bearer deed `{}` owned by {}",
        stored_art.title,
        recipient.short_hex()
    );
    Change::receipt(
        vec![WalRecord::UpsertDeedOrEndorsement {
            tx_id: *tx_id,
            deed: Some(stored_art),
            endorsement: None,
            account_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *deed_id,
        Amount::ZERO,
        message,
    )
}
