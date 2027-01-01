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

//! Milestone pledges: a group pledge released in tranches, with a backer veto
//! (`xcr_contracts::milestone_pledges`).
//!
//! Three operations change a milestone pledge, each one WAL record that lowers at most the
//! one Account that pays for it:
//!
//! 1. **Create** (`CreateMilestonePledge`): the creator signs the terms and
//!    the tranche schedule. Free, like a plain pledge.
//! 2. **Join** (`JoinGroupPledge`, the plain pledge's request): a backer
//!    pays in before the deadline. The join that brings the total to the goal marks the
//!    pledge funded, and it takes no more.
//! 3. **Veto** (`VetoGroupPledge`): a backer of a funded pledge casts a
//!    veto or withdraws theirs, for the minimum fee. When the backers who vetoed have pledged
//!    strictly more than half of the pot, the pledge ends as vetoed and the unreleased part
//!    is split among all backers pro rata. The record only decides the refunds; it pays
//!    nobody.
//!
//! Money leaves a milestone pledge in one place only, [`settle`], which
//! every node runs at each seal after the seal's operations, at the seal's time. It credits
//! and never debits: tranches that have fallen due go to the beneficiary, refunds that are
//! owed go to the backers, and a pledge that reached its deadline below its goal is refunded.
//! A credit whose Account does not exist (it may have been archived) is not made: the money
//! stays held by the pledge and is tried again at every later seal.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::group_pledges::group_pledge_join_digest;
use xcr_contracts::key_rotation::may_act;
use xcr_contracts::milestone_pledges::{
    Tranche, add_pledge, milestone_pledge_create_digest, pledged_by, pro_rata_refund,
    tranche_amounts, tranches_due, validate_deadline, validate_schedule, veto_action_digest,
    veto_passes, vetoed_weight,
};
use xcr_crypto::Signature;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{
    ArchivedAccountStub, LedgerState, MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN,
    MILESTONE_REFUNDED, MILESTONE_VETOED, StoredMilestonePledge, WalRecord,
};
use xcr_wire_protocol::rpc::{MAX_MILESTONE_PLEDGE_LIST, NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, MAX_READ_PAGE_ITEMS, MAX_SWEEP_ITEMS_PER_SEAL, Outcome, charge_split,
    debit_balance_checked, reject, require_weight_fee, unchanged,
};

/// A receipt that is not accepted and not prefixed "rejected:" (a repeated request).
fn refused(state: &LedgerState, id: Hash32, amount: Amount, message: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: message.to_owned(),
    })
}

/// `CreateMilestonePledge`: records the pledge and its tranche schedule; the creator pays the
/// fee.
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::CreateMilestonePledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary,
        title,
        goal_amount,
        deadline_unix,
        tranches,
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
    let id = *group_pledge_id;
    if state.milestone_pledges.contains_key(&id) {
        return unchanged(state, id, *goal_amount, "milestone pledge already created");
    }
    // A finished pledge is cleared away in time; its id stays recorded so the signed request
    // that created it cannot create it again.
    if state.spent_nullifiers.contains(&id) {
        return reject(
            state,
            id,
            "this milestone pledge was created before and has since finished",
        );
    }
    let schedule: Vec<Tranche> = tranches
        .iter()
        .map(|&(share_bps, unlock_unix)| Tranche {
            share_bps,
            unlock_unix,
        })
        .collect();
    let expected = milestone_pledge_create_digest(
        chain,
        creator,
        beneficiary,
        title,
        *goal_amount,
        *deadline_unix,
        &schedule,
        *fee,
        salt,
    );
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| creator_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, creator, creator_pubkey)
        || expected != id
        || !sig_ok
        || goal_amount.is_zero()
        || title.is_empty()
        || title.len() > 48
        || !state.accounts.contains_key(beneficiary)
    {
        return reject(
            state,
            id,
            "invalid milestone pledge signature or beneficiary",
        );
    }
    if let Err(e) = validate_schedule(&schedule, *deadline_unix) {
        return reject(state, id, &e.to_string());
    }
    if let Err(e) = validate_deadline(*deadline_unix, ctx.now_unix) {
        return reject(state, id, &e.to_string());
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, id, "fee below weight-scaled minimum");
    }
    let new_balance = match debit_balance_checked(state, creator, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, id, err),
    };
    let split = charge_split(ctx.legacy_supply_floor_bps, *fee);
    // This one record takes the fee from the creator and stores the pledge.
    Change::receipt(
        vec![WalRecord::UpsertMilestonePledge {
            tx_id: id,
            pledge: StoredMilestonePledge {
                group_pledge_id: id,
                creator: *creator,
                beneficiary: *beneficiary,
                title: title.clone(),
                goal_amount: *goal_amount,
                deadline_unix: *deadline_unix,
                status: MILESTONE_OPEN,
                tranches: schedule,
                released_tranches: 0,
                pledges: Vec::new(),
                vetoes: Vec::new(),
                owed: Vec::new(),
                closed_unix: 0,
            },
            account_updates: vec![(*creator, new_balance)],
            fee_burned: split.burned,
        }],
        Some(split),
        id,
        *goal_amount,
        format!(
            "created milestone pledge `{title}` (goal {}, {} tranches)",
            goal_amount.format_symbolic(),
            tranches.len()
        ),
    )
}

/// A `JoinGroupPledge` whose pledge is a milestone pledge.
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
        return refused(state, *pledge_id, *amount, "pledge already recorded");
    }
    let Some(pledge) = state.milestone_pledges.get(group_pledge_id) else {
        return reject(state, *group_pledge_id, "group pledge not found");
    };
    let expected = group_pledge_join_digest(chain, group_pledge_id, backer, *amount, *fee, salt);
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, backer, backer_pubkey)
        || expected != *pledge_id
        || amount.is_zero()
        || require_weight_fee(req, *fee, ctx).is_err()
        || !sig_ok
    {
        return reject(state, *pledge_id, "invalid contribution to a group pledge");
    }
    if pledge.status != MILESTONE_OPEN {
        return reject(
            state,
            *pledge_id,
            "this pledge is no longer taking contributions",
        );
    }
    if ctx.now_unix >= pledge.deadline_unix {
        return reject(state, *pledge_id, "the pledge's deadline has passed");
    }
    let Some(total_cost) = amount.checked_add(*fee) else {
        return reject(state, *pledge_id, "overflow");
    };
    let new_balance = match debit_balance_checked(state, backer, total_cost) {
        Ok(b) => b,
        Err(err) => return reject(state, *pledge_id, err),
    };
    let mut pledge = pledge.clone();
    if let Err(e) = add_pledge(&mut pledge.pledges, *backer, *amount) {
        return reject(state, *pledge_id, &e.to_string());
    }
    let total_now = pledge.total_pledged();
    // The join that reaches the goal funds the pledge. From here on the pot is fixed: no more
    // joins, and the tranches are worked out on exactly this total.
    let funded = total_now >= pledge.goal_amount;
    if funded {
        pledge.status = MILESTONE_FUNDED;
    }
    let message = format!(
        "pledged {} -> `{}` ({} / {}){}",
        amount.format_symbolic(),
        pledge.title,
        total_now.format_symbolic(),
        pledge.goal_amount.format_symbolic(),
        if funded {
            ": funded, the first tranche is released at this seal"
        } else {
            ""
        }
    );
    let split = charge_split(ctx.legacy_supply_floor_bps, *fee);
    // This one record takes the pledge and the fee from the backer and stores the pledge.
    Change::receipt(
        vec![WalRecord::UpsertMilestonePledge {
            tx_id: *pledge_id,
            pledge,
            account_updates: vec![(*backer, new_balance)],
            fee_burned: split.burned,
        }],
        Some(split),
        *group_pledge_id,
        total_now,
        message,
    )
}

/// A `FinalizeGroupPledge` whose pledge is a milestone pledge: refused, because a milestone
/// pledge settles by itself at each seal ([`settle`]).
pub fn finalize(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    reject(
        state,
        *group_pledge_id,
        "a milestone pledge settles by itself at each seal",
    )
}

/// `VetoGroupPledge`: a backer of a funded milestone pledge casts or withdraws a veto, for the
/// minimum fee. A veto that passes decides the refunds, which [`settle`] pays.
pub fn veto(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::VetoGroupPledge {
        veto_id,
        group_pledge_id,
        backer,
        backer_pubkey,
        withdraw,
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
    let id = *veto_id;
    // Each signed veto or withdrawal counts once, also after the pledge has been cleared away.
    if state.spent_nullifiers.contains(&id) {
        return refused(state, id, Amount::ZERO, "veto already recorded");
    }
    let Some(pledge) = state.milestone_pledges.get(group_pledge_id) else {
        let reason = if state.group_pledges.contains_key(group_pledge_id) {
            "a plain group pledge has no veto"
        } else {
            "milestone pledge not found"
        };
        return reject(state, id, reason);
    };
    let expected = veto_action_digest(chain, group_pledge_id, backer, *withdraw, *fee, salt);
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, backer, backer_pubkey) || expected != id || !sig_ok {
        return reject(state, id, "invalid veto signature");
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, id, "fee below weight-scaled minimum");
    }
    match pledge.status {
        MILESTONE_FUNDED => {
            // `08 HIGH-08`: Require at least 1 sealed epoch after funding (first tranche settled,
            // giving backers irreversible skin in the game) before a veto can be cast so a
            // colluding proposer cannot flash-join and veto a pledge in a single seal at zero risk.
            if pledge.released_tranches == 0 {
                return reject(
                    state,
                    id,
                    "a newly funded milestone pledge cannot be vetoed until its first tranche settles",
                );
            }
        }
        MILESTONE_OPEN => {
            return reject(state, id, "the pledge is not funded yet: nothing to veto");
        }
        _ => {
            return reject(
                state,
                id,
                "the pledge has ended: there is nothing left to veto",
            );
        }
    }
    if pledged_by(&pledge.pledges, backer).is_none() {
        return reject(state, id, "only a backer of this pledge may veto it");
    }
    let mut pledge = pledge.clone();
    let standing = pledge
        .vetoes
        .binary_search_by(|v| v.as_bytes().cmp(backer.as_bytes()));
    match (standing, *withdraw) {
        (Ok(_), false) => {
            return reject(state, id, "you have already vetoed this pledge");
        }
        (Err(_), true) => {
            return reject(state, id, "you have no veto to withdraw");
        }
        (Ok(at), true) => {
            pledge.vetoes.remove(at);
        }
        (Err(at), false) => pledge.vetoes.insert(at, *backer),
    }
    let new_balance = match debit_balance_checked(state, backer, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, id, err),
    };
    let pot = pledge.total_pledged();
    let weight = vetoed_weight(&pledge.pledges, &pledge.vetoes);
    let unreleased = Amount::from_bits(pot.bits() - pledge.released_amount().bits());
    let passes = veto_passes(weight, pot.bits());
    let message = if passes {
        // Every tranche not yet released is cancelled, one that was due and waiting for the
        // beneficiary's Account included. The refunds are decided here and paid by the
        // settlement that follows this seal's operations.
        let refunds = match pro_rata_refund(unreleased, &pledge.pledges) {
            Ok(refunds) => refunds,
            Err(e) => return reject(state, id, &e.to_string()),
        };
        pledge.status = MILESTONE_VETOED;
        pledge.owed = refunds.into_iter().filter(|(_, a)| !a.is_zero()).collect();
        pledge.closed_unix = ctx.now_unix;
        format!(
            "veto passed: `{}` is stopped and {} goes back to its backers",
            pledge.title,
            unreleased.format_symbolic()
        )
    } else if *withdraw {
        format!("veto withdrawn from `{}`", pledge.title)
    } else {
        format!(
            "veto recorded on `{}`: {} of {} pledged has vetoed; more than half stops it",
            pledge.title,
            Amount::from_bits(weight).format_symbolic(),
            pot.format_symbolic()
        )
    };
    let split = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let refunded = if passes { unreleased } else { Amount::ZERO };
    // This one record takes the fee from the backer and stores the veto. It credits nobody.
    Change::receipt(
        vec![WalRecord::UpsertMilestonePledge {
            tx_id: id,
            pledge,
            account_updates: vec![(*backer, new_balance)],
            fee_burned: split.burned,
        }],
        Some(split),
        *group_pledge_id,
        refunded,
        message,
    )
}

/// `GetMilestonePledge`: a pledge's terms and state, and `backer`'s part in it.
pub fn status(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetMilestonePledge {
        group_pledge_id,
        backer,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    Outcome::Answer(milestone_pledge_status(
        state,
        group_pledge_id,
        backer.as_ref(),
    ))
}

fn milestone_pledge_status(
    state: &LedgerState,
    group_pledge_id: &Hash32,
    backer: Option<&Address>,
) -> NodeRpcResponse {
    let Some(p) = state.milestone_pledges.get(group_pledge_id) else {
        return NodeRpcResponse::MilestonePledgeStatus {
            found: false,
            title: String::new(),
            creator: Address::from_bytes([0; 32]),
            beneficiary: Address::from_bytes([0; 32]),
            goal_amount: Amount::ZERO,
            deadline_unix: 0,
            status: 0,
            tranches: Vec::new(),
            released_tranches: 0,
            total_pledged: Amount::ZERO,
            released_amount: Amount::ZERO,
            held_amount: Amount::ZERO,
            backer_count: 0,
            veto_count: 0,
            veto_weight: Amount::ZERO,
            veto_refund: Amount::ZERO,
            backer_pledged: Amount::ZERO,
            backer_vetoed: false,
            backer_refund: Amount::ZERO,
            backer_owed: Amount::ZERO,
        };
    };
    let pot = p.total_pledged();
    let released = p.released_amount();
    let amounts = tranche_amounts(pot, &p.tranches);
    let veto_refund = if p.status == MILESTONE_FUNDED {
        Amount::from_bits(pot.bits().saturating_sub(released.bits()))
    } else {
        Amount::ZERO
    };
    let backer_refund = backer
        .filter(|_| p.status == MILESTONE_FUNDED)
        .and_then(|b| {
            pro_rata_refund(veto_refund, &p.pledges)
                .ok()?
                .into_iter()
                .find(|(a, _)| a == b)
        })
        .map_or(Amount::ZERO, |(_, a)| a);
    NodeRpcResponse::MilestonePledgeStatus {
        found: true,
        title: p.title.clone(),
        creator: p.creator,
        beneficiary: p.beneficiary,
        goal_amount: p.goal_amount,
        deadline_unix: p.deadline_unix,
        status: p.status,
        tranches: p
            .tranches
            .iter()
            .zip(amounts)
            .map(|(t, amount)| (t.share_bps, t.unlock_unix, amount))
            .collect(),
        released_tranches: p.released_tranches,
        total_pledged: pot,
        released_amount: released,
        held_amount: Amount::from_bits(p.held_bits()),
        backer_count: p.pledges.len() as u16,
        veto_count: p.vetoes.len() as u16,
        veto_weight: Amount::from_bits(vetoed_weight(&p.pledges, &p.vetoes)),
        veto_refund,
        backer_pledged: backer
            .and_then(|b| pledged_by(&p.pledges, b))
            .unwrap_or(Amount::ZERO),
        backer_vetoed: backer.is_some_and(|b| p.vetoes.contains(b)),
        backer_refund,
        backer_owed: backer
            .and_then(|b| p.owed.iter().find(|(a, _)| a == b))
            .map_or(Amount::ZERO, |(_, a)| *a),
    }
}

/// `ListMilestonePledges`: every milestone pledge that `address` created, receives or backs,
/// open and funded ones first, at most [`MAX_MILESTONE_PLEDGE_LIST`].
pub fn list(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::ListMilestonePledges { address } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let cap = MAX_MILESTONE_PLEDGE_LIST.min(MAX_READ_PAGE_ITEMS);
    let mut found: Vec<(Hash32, String, u8, u8)> = Vec::with_capacity(cap);
    let mut truncated = false;
    for p in state.milestone_pledges.values() {
        let relation = u8::from(p.creator == *address)
            | (u8::from(p.beneficiary == *address) << 1)
            | (u8::from(p.pledges.iter().any(|(b, _)| b == address)) << 2);
        if relation == 0 {
            continue;
        }
        let item = (p.group_pledge_id, p.title.clone(), p.status, relation);
        let key = (
            !matches!(item.2, MILESTONE_OPEN | MILESTONE_FUNDED),
            item.2,
            item.0,
        );
        let pos = found
            .binary_search_by_key(&key, |x| {
                (!matches!(x.2, MILESTONE_OPEN | MILESTONE_FUNDED), x.2, x.0)
            })
            .unwrap_or_else(|i| i);
        if pos < cap {
            found.insert(pos, item);
            if found.len() > cap {
                found.pop();
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Outcome::Answer(NodeRpcResponse::MilestonePledgeList {
        pledges: found,
        truncated,
    })
}

/// What every milestone pledge pays out at a seal at `time_unix`: the records to write, in
/// order, one for each pledge that changed. `time_unix` is the seal's time, and the node runs
/// this after the operations the seal lists, so every node pays the same things at the same
/// point in the order.
///
/// - An open pledge whose deadline has come is refunded: each backer is owed their pledge.
/// - A funded pledge's due tranches go to the beneficiary: the first at once, each later one
///   from its unlock time. After the last, the pledge is completed.
/// - Refunds owed after a missed goal or a veto go to their backers.
///
/// Everything here is a credit. A credit to an address that has no Account, or that would
/// overflow one, is not made: the tranche stays unreleased, or the refund stays owed, the
/// money stays held by the pledge, and the next seal tries again. One backer without an Account
/// therefore never holds up the others. Settlement records are written under the pledge's own
/// id, which is already spent, so they add no nullifier.
///
/// Each pledge's credits are worked out on the balances as the records before it leave them
/// (an Account paid by two pledges at one seal is credited twice), exactly as if each record
/// were written before the next pledge is looked at.
pub fn settle(state: &LedgerState, time_unix: u64) -> Vec<WalRecord> {
    let mut written: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let mut records = Vec::new();
    let mut processed = 0usize;
    let scan_cap = MAX_SWEEP_ITEMS_PER_SEAL.saturating_mul(4);
    let due_ids = state.milestone_pledges_due_capped(time_unix, scan_cap);
    for id in due_ids {
        if processed >= MAX_SWEEP_ITEMS_PER_SEAL {
            break;
        }
        let Some(base_pledge) = state.milestone_pledges.get(&id).filter(|p| p.is_live()) else {
            continue;
        };
        let mut pledge = base_pledge.clone();
        let mut credits: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut dirty = false;
        if pledge.status == MILESTONE_OPEN && time_unix >= pledge.deadline_unix {
            pledge.status = MILESTONE_REFUNDED;
            pledge.owed = pledge.pledges.clone();
            dirty = true;
        }
        match pledge.status {
            MILESTONE_FUNDED => {
                let released = usize::from(pledge.released_tranches);
                let due = tranches_due(&pledge.tranches, time_unix);
                if due > released {
                    let pay: u128 = tranche_amounts(pledge.total_pledged(), &pledge.tranches)
                        [released..due]
                        .iter()
                        .map(|a| a.bits())
                        .sum();
                    let prev = written.get(&pledge.beneficiary).copied();
                    if credit_account_or_archived(
                        state,
                        &mut written,
                        &mut stubs,
                        &pledge.beneficiary,
                        Amount::from_bits(pay),
                    )
                    .is_ok()
                    {
                        if let Some(new_balance) = written.get(&pledge.beneficiary).copied()
                            && Some(new_balance) != prev
                        {
                            credits.insert(pledge.beneficiary, new_balance);
                        }
                        pledge.released_tranches = due as u8;
                        if due == pledge.tranches.len() {
                            pledge.status = MILESTONE_COMPLETED;
                        }
                        dirty = true;
                    }
                }
            }
            MILESTONE_REFUNDED | MILESTONE_VETOED => {
                let mut still_owed = Vec::new();
                for (backer, amount) in core::mem::take(&mut pledge.owed) {
                    if processed >= MAX_SWEEP_ITEMS_PER_SEAL {
                        still_owed.push((backer, amount));
                        continue;
                    }
                    let prev = written.get(&backer).copied();
                    if credit_account_or_archived(state, &mut written, &mut stubs, &backer, amount)
                        .is_ok()
                    {
                        if let Some(new_balance) = written.get(&backer).copied()
                            && Some(new_balance) != prev
                        {
                            credits.insert(backer, new_balance);
                        }
                        dirty = true;
                        processed += 1;
                    } else {
                        still_owed.push((backer, amount));
                    }
                }
                pledge.owed = still_owed;
            }
            _ => {}
        }
        if !dirty {
            continue;
        }
        let mut bond_release: Option<WalRecord> = None;
        if !pledge.is_live() {
            pledge.closed_unix = time_unix;
            // `DA-P4-HIGH-02`: Refund any locked state-rent bond when the milestone pledge closes.
            if let Some((bond_owner, bond_bits)) = state.locked_state_bond_with_owner(&id) {
                let prev = written.get(&bond_owner).copied();
                if credit_account_or_archived(
                    state,
                    &mut written,
                    &mut stubs,
                    &bond_owner,
                    Amount::from_bits(bond_bits),
                )
                .is_ok()
                {
                    if let Some(new_balance) = written.get(&bond_owner).copied()
                        && Some(new_balance) != prev
                    {
                        credits.insert(bond_owner, new_balance);
                    }
                    bond_release = Some(WalRecord::SetStateBondLockWithOwner {
                        object_id: id,
                        owner: bond_owner,
                        locked_bond_bits: 0,
                    });
                }
            }
        }
        records.push(WalRecord::UpsertMilestonePledge {
            tx_id: id,
            pledge,
            account_updates: credits.into_iter().collect(),
            fee_burned: Amount::ZERO,
        });
        if let Some(rel) = bond_release {
            records.push(rel);
        }
        processed += 1;
    }
    records.extend(archive_stub_record(stubs));
    records
}
