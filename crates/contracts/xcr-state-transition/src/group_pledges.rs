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

//! Group pledges: create one for a beneficiary with a goal and a deadline, join it, and
//! finalize it (paid to the beneficiary once the goal is met, or refunded to every backer once
//! the deadline has passed without it).

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::group_pledges::{
    group_pledge_create_digest, group_pledge_deadline_ok, group_pledge_join_digest,
    group_pledge_total,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::Signature;
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{LedgerState, StoredGroupPledge, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{
    Change, Ctx, MAX_SWEEP_ITEMS_PER_SEAL, Outcome, charge_split, debit_balance_checked, reject,
    require_weight_fee, unchanged,
};

/// `CreateGroupPledge`: records a new pledge; the creator pays the fee.
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::CreateGroupPledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary,
        title,
        goal_amount,
        deadline_unix,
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
    if state.group_pledges.contains_key(group_pledge_id) {
        return unchanged(
            state,
            *group_pledge_id,
            *goal_amount,
            "group pledge already created",
        );
    }
    // A finished pledge is cleared away in time; its id stays recorded so the signed
    // request that created it cannot create it again.
    if state.spent_nullifiers.contains(group_pledge_id) {
        return reject(
            state,
            *group_pledge_id,
            "this group pledge was created before and has since finished",
        );
    }
    let expected = group_pledge_create_digest(
        chain,
        creator,
        beneficiary,
        title,
        *goal_amount,
        *deadline_unix,
        *fee,
        salt,
    );
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| creator_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, creator, creator_pubkey)
        || expected != *group_pledge_id
        || !sig_ok
        || goal_amount.is_zero()
        || title.is_empty()
        || title.len() > 48
        || !state.accounts.contains_key(beneficiary)
    {
        return reject(
            state,
            *group_pledge_id,
            "invalid group pledge signature or beneficiary",
        );
    }
    if !group_pledge_deadline_ok(ctx.now_unix, *deadline_unix) {
        return reject(
            state,
            *group_pledge_id,
            "a group pledge's deadline must be in the future and at most a year away",
        );
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *group_pledge_id, "fee below weight-scaled minimum");
    }
    let new_c_bal = match debit_balance_checked(state, creator, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *group_pledge_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertGroupPledge {
            tx_id: *group_pledge_id,
            group_pledge: StoredGroupPledge {
                group_pledge_id: *group_pledge_id,
                creator: *creator,
                beneficiary: *beneficiary,
                title: title.clone(),
                goal_amount: *goal_amount,
                deadline_unix: *deadline_unix,
                status: 0,
                pledges: Vec::new(),
            },
            account_updates: vec![(*creator, new_c_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *group_pledge_id,
        *goal_amount,
        format!(
            "created group pledge `{title}` (goal {})",
            goal_amount.format_symbolic()
        ),
    )
}

/// `JoinGroupPledge` (of a plain group pledge): adds the backer's amount to an open pledge
/// before its deadline; the backer pays amount and fee.
pub fn join(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::JoinGroupPledge {
        pledge_id,
        group_pledge_id,
        backer,
        backer_pubkey,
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
    if state.spent_nullifiers.contains(pledge_id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *pledge_id,
            amount: *amount,
            new_state_root: state.state_merkle_root(),
            message: "pledge already recorded".to_owned(),
        });
    }
    let Some(camp) = state.group_pledges.get(group_pledge_id) else {
        return reject(state, *group_pledge_id, "group pledge not found");
    };
    // From the deadline on the total is final. A pledge that missed its goal can only be
    // refunded; a late backer must not be able to push it over the goal so that the
    // beneficiary is paid money whose backers were promised it back.
    if ctx.now_unix >= camp.deadline_unix {
        return reject(
            state,
            *pledge_id,
            "this pledge's deadline has passed, so it takes no more backers",
        );
    }
    let expected = group_pledge_join_digest(chain, group_pledge_id, backer, *amount, *fee, salt);
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
    let already_backed = camp.pledges.iter().any(|(b, _)| b == backer);
    if camp.status != 0
        || !may_act(state, backer, backer_pubkey)
        || expected != *pledge_id
        || amount.is_zero()
        || require_weight_fee(req, *fee, ctx).is_err()
        || (!already_backed && camp.pledges.len() >= 500)
        || !sig_ok
    {
        return reject(state, *pledge_id, "invalid contribution to a group pledge");
    }
    let Some(tot) = amount.checked_add(*fee) else {
        return reject(state, *pledge_id, "overflow");
    };
    let new_b_bal = match debit_balance_checked(state, backer, tot) {
        Ok(b) => b,
        Err(err) => return reject(state, *pledge_id, err),
    };
    let mut camp = camp.clone();
    // Deduplicate/merge duplicate backer entries to stop 500x 1-bit cap-filling griefing.
    if let Some(slot) = camp.pledges.iter_mut().find(|(b, _)| b == backer) {
        let Some(merged) = slot.1.checked_add(*amount) else {
            return reject(state, *pledge_id, "backer pledge total overflow");
        };
        slot.1 = merged;
    } else {
        camp.pledges.push((*backer, *amount));
    }
    let Some(total_now) = group_pledge_total(&camp.pledges) else {
        return reject(state, *pledge_id, "the pledged total would overflow");
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let message = format!(
        "pledged {} -> `{}` ({} / {})",
        amount.format_symbolic(),
        camp.title,
        total_now.format_symbolic(),
        camp.goal_amount.format_symbolic()
    );
    Change::receipt(
        vec![WalRecord::UpsertGroupPledge {
            tx_id: *pledge_id,
            group_pledge: camp,
            account_updates: vec![(*backer, new_b_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *group_pledge_id,
        total_now,
        message,
    )
}

/// `FinalizeGroupPledge` (of a plain group pledge): pays everything pledged to the
/// beneficiary once the goal is met, or, once the deadline has passed without it, refunds
/// every backer in full.
pub fn finalize(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(camp) = state.group_pledges.get(group_pledge_id) else {
        return reject(state, *group_pledge_id, "group pledge not found");
    };
    if camp.status != 0 {
        return unchanged(
            state,
            *group_pledge_id,
            Amount::ZERO,
            "group pledge already finalized",
        );
    }
    let Some(total_pledged) = group_pledge_total(&camp.pledges) else {
        return reject(state, *group_pledge_id, "the pledged total overflows");
    };
    let fin_tx = xcr_crypto::domain_hash(
        "XCR.GROUP_PLEDGE.FINALIZE.V1",
        &[group_pledge_id.as_bytes()],
    );
    if total_pledged >= camp.goal_amount {
        let beneficiary = camp.beneficiary;
        let fee = ctx.min_fee.min(total_pledged);
        let payout = total_pledged.checked_sub(fee).unwrap_or(Amount::ZERO);
        let mut p_map: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut stub_map = BTreeMap::new();
        if crate::staged_ledger::credit_account_or_archived(
            state,
            &mut p_map,
            &mut stub_map,
            &beneficiary,
            payout,
        )
        .is_err()
        {
            return reject(
                state,
                *group_pledge_id,
                "the beneficiary has no Pocket to be paid into",
            );
        }
        let fs = (!fee.is_zero()).then(|| charge_split(ctx.legacy_supply_floor_bps, fee));
        let mut camp = camp.clone();
        camp.status = 1;
        let message = format!(
            "group pledge `{}` FUNDED! Released {} to beneficiary",
            camp.title,
            payout.format_symbolic()
        );
        let mut records = vec![WalRecord::UpsertGroupPledge {
            tx_id: fin_tx,
            group_pledge: camp,
            account_updates: p_map.into_iter().collect(),
            fee_burned: fs.map_or(Amount::ZERO, |s| s.burned),
        }];
        records.extend(crate::staged_ledger::archive_stub_record(stub_map));
        Change::receipt(records, fs, *group_pledge_id, payout, message)
    } else if ctx.now_unix >= camp.deadline_unix {
        let mut camp = camp.clone();
        let batch_len = camp.pledges.len().min(MAX_SWEEP_ITEMS_PER_SEAL);
        let batch: Vec<(Address, Amount)> = camp.pledges.drain(..batch_len).collect();
        let mut refund_map: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut stub_map = BTreeMap::new();
        let mut refunded_total = Amount::ZERO;
        for (backer, amt) in &batch {
            if crate::staged_ledger::credit_account_or_archived(
                state,
                &mut refund_map,
                &mut stub_map,
                backer,
                *amt,
            )
            .is_err()
            {
                return reject(
                    state,
                    *group_pledge_id,
                    "a backer has no Pocket to be refunded into",
                );
            }
            let Some(next) = refunded_total.checked_add(*amt) else {
                return reject(state, *group_pledge_id, "refund total overflow");
            };
            refunded_total = next;
        }
        let updates: Vec<_> = refund_map.into_iter().collect();
        let done = camp.pledges.is_empty();
        if done {
            camp.status = 2;
        }
        let batch_tx = if done {
            fin_tx
        } else {
            xcr_crypto::domain_hash(
                "XCR.GROUP_PLEDGE.FINALIZE_BATCH.V1",
                &[
                    group_pledge_id.as_bytes(),
                    &(camp.pledges.len() as u64).to_le_bytes(),
                ],
            )
        };
        let message = format!(
            "group pledge `{}` missed goal — refunded {} ({} batch; {} remaining)",
            camp.title,
            refunded_total.format_symbolic(),
            batch_len,
            camp.pledges.len()
        );
        let mut records = vec![WalRecord::UpsertGroupPledge {
            tx_id: batch_tx,
            group_pledge: camp,
            account_updates: updates,
            fee_burned: Amount::ZERO,
        }];
        records.extend(crate::staged_ledger::archive_stub_record(stub_map));
        Change::receipt(records, None, *group_pledge_id, refunded_total, message)
    } else {
        reject(
            state,
            *group_pledge_id,
            "goal not yet met and deadline has not expired",
        )
    }
}
