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

//! Native bearer tokens: issue a fixed supply, send units, and list balances.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use xcr_contracts::key_rotation::may_act;
use xcr_contracts::tokens::{TokenIssue, token_send_digest};
use xcr_crypto::Signature;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredToken, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{
    Change, Ctx, MAX_READ_PAGE_ITEMS, Outcome, charge_split, debit_balance_checked, reject,
    unchanged, weight_min_fee,
};

/// Maximum tokens returned in one `AssetPortfolio` response (`SR-11`).
pub const MAX_TOKEN_PORTFOLIO_PAGE: usize = MAX_READ_PAGE_ITEMS;

/// `IssueToken`: mints a fixed supply of a new token to its issuer, who pays the fee.
pub fn issue(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::IssueToken {
        asset_id,
        issuer,
        issuer_pubkey,
        ticker,
        total_supply,
        decimals,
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
    if state.tokens.contains_key(asset_id) {
        return unchanged(state, *asset_id, Amount::ZERO, "token already issued");
    }
    let mint = TokenIssue {
        asset_id: *asset_id,
        issuer: *issuer,
        issuer_pubkey: *issuer_pubkey,
        ticker: ticker.clone(),
        total_supply: u128::from(*total_supply),
        decimals: *decimals,
        fee: *fee,
        salt: *salt,
        signature_bytes: signature_bytes.clone(),
    };
    let required_fee =
        weight_min_fee(req, ctx).max(Amount::from_bits(ctx.state_hygiene.token_issue_bond_bits));
    if *fee < required_fee || !mint.verify_in(state, chain) {
        return reject(state, *asset_id, "invalid TokenIssue signature or params");
    }
    let new_iss_bal = match debit_balance_checked(state, issuer, *fee) {
        Ok(b) => b,
        Err(e) => return reject(state, *asset_id, e),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertToken {
            tx_id: *asset_id,
            asset: Some(StoredToken {
                asset_id: *asset_id,
                issuer: *issuer,
                ticker: ticker.clone(),
                total_supply: *total_supply,
                decimals: *decimals,
            }),
            balance_updates: vec![(*issuer, *asset_id, *total_supply)],
            account_updates: vec![(*issuer, new_iss_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *asset_id,
        Amount::ZERO,
        format!("minted fixed-supply native bearer asset `{ticker}` (supply={total_supply})"),
    )
}

/// `SendToken`: moves token units from the sender to a registered recipient; the sender pays
/// the fee in XCR.
pub fn send(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::SendToken {
        xfer_id,
        asset_id,
        sender,
        sender_pubkey,
        recipient,
        units,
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
    if state.spent_nullifiers.contains(xfer_id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *xfer_id,
            amount: Amount::ZERO,
            new_state_root: state.state_merkle_root(),
            message: "asset transfer already finalized".to_owned(),
        });
    }
    let expected = token_send_digest(
        chain,
        asset_id,
        sender,
        recipient,
        u128::from(*units),
        *fee,
        salt,
    );
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| sender_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, sender, sender_pubkey)
        || expected != *xfer_id
        || *units == 0
        || *fee < weight_min_fee(req, ctx)
        || !sig_ok
        || !state.tokens.contains_key(asset_id)
        || (!state.accounts.contains_key(recipient) && !state.is_archived(recipient))
    {
        return reject(state, *xfer_id, "invalid token transfer");
    }
    let cur_units = state
        .asset_balances
        .get(&(*sender, *asset_id))
        .copied()
        .unwrap_or(0);
    if cur_units < *units {
        return reject(state, *xfer_id, "insufficient token units");
    }
    let new_snd_bal = match debit_balance_checked(state, sender, *fee) {
        Ok(b) => b,
        Err(e) => return reject(state, *xfer_id, e),
    };
    let bal_updates = if sender == recipient {
        vec![(*sender, *asset_id, cur_units)]
    } else {
        let rcv_units = state
            .asset_balances
            .get(&(*recipient, *asset_id))
            .copied()
            .unwrap_or(0);
        let Some(next_rcv_units) = rcv_units.checked_add(*units) else {
            return reject(state, *xfer_id, "recipient token balance overflow");
        };
        vec![
            (*sender, *asset_id, cur_units - *units),
            (*recipient, *asset_id, next_rcv_units),
        ]
    };
    let ticker = &state.tokens[asset_id].ticker;
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertToken {
            tx_id: *xfer_id,
            asset: None,
            balance_updates: bal_updates,
            account_updates: vec![(*sender, new_snd_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *xfer_id,
        Amount::ZERO,
        format!("transferred {units} `{ticker}` bearer units"),
    )
}

/// Cursor-paginated token portfolio helper (`SR-11`): when `owner` is `Some(o)` and `start_after`
/// is `None`, tokens in which `o` holds a positive balance come first so an owner's holdings are
/// never hidden behind earlier token IDs on chain.
pub fn balances_page(
    state: &LedgerState,
    owner: Option<Address>,
    start_after: Option<Hash32>,
    limit: usize,
) -> Vec<xcr_wire_protocol::rpc::AssetWireRecord> {
    let cap = limit.clamp(1, MAX_TOKEN_PORTFOLIO_PAGE);
    if let (Some(o), None) = (owner, start_after) {
        let mut out = Vec::with_capacity(cap.min(state.tokens.len()));
        let mut seen = alloc::collections::BTreeSet::new();
        for (&(addr, aid), &bal) in state.asset_balances.range((o, Hash32::ZERO)..) {
            if addr != o || out.len() >= cap {
                break;
            }
            if bal == 0 {
                continue;
            }
            if let Some(a) = state.tokens.get(&aid) {
                seen.insert(aid);
                out.push((
                    a.asset_id,
                    a.ticker.clone(),
                    a.total_supply,
                    a.decimals,
                    bal,
                ));
            }
        }
        if out.len() < cap {
            for a in state.tokens.values() {
                if out.len() >= cap {
                    break;
                }
                if seen.contains(&a.asset_id) {
                    continue;
                }
                out.push((a.asset_id, a.ticker.clone(), a.total_supply, a.decimals, 0));
            }
        }
        return out;
    }

    let iter: Box<dyn Iterator<Item = &StoredToken>> = match start_after {
        Some(cursor) => Box::new(
            state
                .tokens
                .range((
                    core::ops::Bound::Excluded(cursor),
                    core::ops::Bound::Unbounded,
                ))
                .map(|(_, t)| t),
        ),
        None => Box::new(state.tokens.values()),
    };
    iter.take(cap)
        .map(|a| {
            let bal = match owner {
                Some(o) => state
                    .asset_balances
                    .get(&(o, a.asset_id))
                    .copied()
                    .unwrap_or(0),
                None => a.total_supply,
            };
            (
                a.asset_id,
                a.ticker.clone(),
                a.total_supply,
                a.decimals,
                bal,
            )
        })
        .collect()
}

/// `GetTokenBalances`: up to [`MAX_TOKEN_PORTFOLIO_PAGE`] tokens, prioritizing `owner`'s held
/// assets first when `owner` is specified (`SR-11`).
pub fn balances(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetTokenBalances { owner } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let assets = balances_page(state, *owner, None, MAX_TOKEN_PORTFOLIO_PAGE);
    Outcome::Answer(NodeRpcResponse::AssetPortfolio { assets })
}

#[cfg(test)]
mod state_15_tests {
    use super::*;
    use xcr_crypto::{PublicKey, SignatureScheme};

    #[test]
    fn non_holder_token_balance_returns_zero_instead_of_total_supply_state_15() {
        let mut state = LedgerState::new();
        let issuer = Address::from_bytes([0x11; 32]);
        let stranger = Address::from_bytes([0x22; 32]);
        let asset_id = Hash32([0xAA; 32]);
        state.tokens.insert(
            asset_id,
            StoredToken {
                asset_id,
                issuer,
                ticker: "TST".to_owned(),
                total_supply: 1_000_000,
                decimals: 6,
            },
        );
        state.asset_balances.insert((issuer, asset_id), 1_000_000);
        let _ = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::ZERO,
        };

        // Specific non-holder owner gets 0, NOT total_supply:
        let page = balances_page(&state, Some(stranger), None, 10);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].4, 0);
        let paged = balances_page(&state, Some(stranger), Some(Hash32::ZERO), 10);
        assert_eq!(paged.len(), 1);
        assert_eq!(paged[0].4, 0);

        // Global directory query (`owner: None`) still reports `total_supply`:
        let all = balances_page(&state, None, None, 10);
        assert_eq!(all[0].4, 1_000_000);
    }
}
