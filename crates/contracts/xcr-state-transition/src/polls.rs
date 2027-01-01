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

//! Advisory polls (practice network only): open a poll, delegate voting weight, vote, and the
//! summary query.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::polls::{
    MAX_POLL_TITLE_BYTES, check_poll_parameter, poll_create_digest, poll_delegate_digest,
    poll_vote_digest, verify_gov_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{LedgerState, MAX_POLL_VOTERS, StoredPoll, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{
    Change, Ctx, MAX_READ_PAGE_ITEMS, Outcome, charge_split, check_expiry_bounds,
    debit_balance_checked, reject, unchanged,
};

/// Why a network without polls (mainnet) refuses polls, votes and vote
/// delegation. See `docs/UPGRADES.md`.
pub const POLLS_NOT_ON_THIS_NETWORK: &str = "polls are not part of this network: rule changes go through compute-signalled upgrades (docs/UPGRADES.md)";

/// `PollAction`: opens a poll for the minimum fee (`kind` 0), delegates the actor's voting
/// weight (1) or records the actor's vote (2). One `UpsertGovOrShield` record. Refused where
/// [`Ctx::polls_enabled`] is off.
pub fn action(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::PollAction {
        kind,
        tx_id,
        actor,
        actor_pubkey,
        target_id,
        title,
        param_key,
        param_value,
        deadline_unix,
        choice,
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
    if !ctx.polls_enabled {
        return reject(state, *tx_id, POLLS_NOT_ON_THIS_NETWORK);
    }
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(state, *tx_id, Amount::ZERO, "poll action already recorded");
    }
    if !state.accounts.contains_key(actor) {
        return reject(state, *tx_id, "actor Pocket not found");
    }
    match *kind {
        0 => {
            if let Err(unconst) = check_poll_parameter(param_key, *param_value) {
                return reject(state, *tx_id, unconst);
            }
            let expected = poll_create_digest(
                chain,
                actor,
                title,
                param_key,
                *param_value,
                *deadline_unix,
                salt,
            );
            if expected != *tx_id
                || title.is_empty()
                || title.len() > MAX_POLL_TITLE_BYTES
                || !verify_gov_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
            {
                return reject(state, *tx_id, "invalid poll signature or title length");
            }
            if let Err(err) = check_expiry_bounds(*deadline_unix, ctx.now_unix) {
                return reject(state, *tx_id, err);
            }
            let new_bal = match debit_balance_checked(state, actor, ctx.min_fee) {
                Ok(b) => b,
                Err(err) => return reject(state, *tx_id, err),
            };
            let fs = charge_split(ctx.legacy_supply_floor_bps, ctx.min_fee);
            Change::receipt(
                vec![WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: Some(StoredPoll {
                        poll_id: *tx_id,
                        proposer: *actor,
                        title: title.clone(),
                        param_key: param_key.clone(),
                        param_value: *param_value,
                        deadline_unix: *deadline_unix,
                        votes: Vec::new(),
                    }),
                    delegate_update: None,
                    shield: None,
                    account_updates: vec![(*actor, new_bal)],
                    fee_burned: fs.burned,
                }],
                Some(fs),
                *tx_id,
                Amount::ZERO,
                format!("constitutional poll `{title}` ({param_key}={param_value}) opened"),
            )
        }
        1 => {
            if !state.wallet_holds_xcr(actor) {
                return reject(
                    state,
                    *tx_id,
                    "delegating voting weight requires a funded wallet",
                );
            }
            let delegate = Address::from_bytes(target_id.0);
            let expected = poll_delegate_digest(chain, actor, &delegate, salt);
            if expected != *tx_id
                || !verify_gov_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
            {
                return reject(state, *tx_id, "invalid delegate sig");
            }
            let new_bal = match debit_balance_checked(state, actor, ctx.min_fee) {
                Ok(b) => b,
                Err(err) => return reject(state, *tx_id, err),
            };
            let fs = charge_split(ctx.legacy_supply_floor_bps, ctx.min_fee);
            Change::receipt(
                vec![WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: None,
                    delegate_update: Some((*actor, delegate)),
                    shield: None,
                    account_updates: vec![(*actor, new_bal)],
                    fee_burned: fs.burned,
                }],
                Some(fs),
                *tx_id,
                new_bal,
                format!(
                    "liquid delegate voting power delegated to {} (0 XCR locked)",
                    delegate.short_hex()
                ),
            )
        }
        2 => {
            let Some(mut prop) = state.polls.get(target_id).cloned() else {
                return reject(state, *target_id, "poll not found");
            };
            let expected = poll_vote_digest(chain, target_id, actor, *choice);
            if *choice > 2
                || expected != *tx_id
                || !verify_gov_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
            {
                return reject(state, *tx_id, "invalid poll vote signature");
            }
            // A poll closes at its deadline: votes after it are not counted.
            if ctx.now_unix >= prop.deadline_unix {
                return reject(state, *tx_id, "this poll has closed");
            }
            if !state.wallet_holds_xcr(actor) {
                return reject(state, *tx_id, "voting in a poll requires a funded wallet");
            }
            if let Some(slot) = prop.votes.iter_mut().find(|(v, _)| v == actor) {
                slot.1 = *choice;
            } else {
                if prop.votes.len() >= MAX_POLL_VOTERS {
                    return reject(
                        state,
                        *tx_id,
                        "this poll has reached the maximum voter limit",
                    );
                }
                prop.votes.push((*actor, *choice));
            }
            let label = match *choice {
                1 => "YES",
                0 => "NO",
                _ => "ABSTAIN",
            };
            let new_bal = match debit_balance_checked(state, actor, ctx.min_fee) {
                Ok(b) => b,
                Err(err) => return reject(state, *tx_id, err),
            };
            let fs = charge_split(ctx.legacy_supply_floor_bps, ctx.min_fee);
            Change::receipt(
                vec![WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: Some(prop),
                    delegate_update: None,
                    shield: None,
                    account_updates: vec![(*actor, new_bal)],
                    fee_burned: fs.burned,
                }],
                Some(fs),
                *target_id,
                new_bal,
                format!("recorded `{label}` vote on poll"),
            )
        }
        _ => reject(state, *tx_id, "unknown poll action"),
    }
}

/// `GetPollSummary`: the 16 newest polls with their weighted tallies, and how many distinct
/// delegates hold delegated weight. A direct vote overrides its voter's delegate's vote.
///
/// The tallies are sums, so they do not depend on the order voters are visited in; ordered
/// maps keep this crate free of a randomly seeded hasher.
pub fn summary(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::GetPollSummary = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if !ctx.polls_enabled {
        return Outcome::Answer(NodeRpcResponse::PollSnapshot {
            polls: Vec::new(),
            total_delegates: 0,
        });
    }
    let mut distinct_delegates = BTreeSet::new();
    let mut delegate_weight_sum: BTreeMap<Address, u128> = BTreeMap::new();
    for (&delegator, &delegate) in state.poll_delegations.iter().take(MAX_READ_PAGE_ITEMS * 16) {
        distinct_delegates.insert(delegate);
        if let Some(sp) = state.accounts.get(&delegator) {
            let entry = delegate_weight_sum.entry(delegate).or_insert(0);
            *entry = entry.saturating_add(sp.state.balance.bits());
        }
    }
    let choice_bucket = |ch: u8| -> usize {
        match ch {
            0 => 0,
            1 => 1,
            _ => 2,
        }
    };
    let polls = state
        .polls
        .values()
        .rev()
        .take(16)
        .map(|p| {
            let direct_map: BTreeMap<Address, u8> = p.votes.iter().copied().collect();
            let mut tallies = [0u128; 3];
            for (&voter, &ch) in &direct_map {
                let own_w = state
                    .accounts
                    .get(&voter)
                    .map_or(0u128, |sp| sp.state.balance.bits());
                let del_w = delegate_weight_sum.get(&voter).copied().unwrap_or(0);
                let bucket = choice_bucket(ch);
                tallies[bucket] = tallies[bucket].saturating_add(own_w).saturating_add(del_w);
            }
            // Direct vote overrides delegate vote (also handles self-delegation `delegate == voter`):
            for &voter in direct_map.keys() {
                if let Some(&delegate) = state.poll_delegations.get(&voter)
                    && let Some(&delegate_ch) = direct_map.get(&delegate)
                    && let Some(sp) = state.accounts.get(&voter)
                {
                    let bucket = choice_bucket(delegate_ch);
                    tallies[bucket] = tallies[bucket].saturating_sub(sp.state.balance.bits());
                }
            }
            let no_bits = tallies[0];
            let yes_bits = tallies[1];
            let abs_bits = tallies[2];
            (
                p.poll_id,
                p.title.clone(),
                p.param_key.clone(),
                p.param_value,
                yes_bits,
                no_bits,
                abs_bits,
                p.deadline_unix,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::PollSnapshot {
        polls,
        total_delegates: distinct_delegates.len() as u64,
    })
}
