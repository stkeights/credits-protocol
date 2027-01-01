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

//! **Drops** (`xcrdrop1_`): a sum split into equal claims for whoever holds a claim key.
//!
//! [`NodeRpcRequest::CreateDrop`] takes every claim's amount and the fee from the creator.
//! [`NodeRpcRequest::ClaimDrop`] pays one claim to an Account (opening it with the protocol's
//! default daily limit if need be), once per Account, before the expiry.
//! [`NodeRpcRequest::ReclaimDrop`] gives the creator what is left after the expiry.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::drops::{drop_create_digest, drop_reclaim_digest, verify_drop_claim_in};
use xcr_contracts::held_payments::verify_gift_or_burn_sig_in;
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::domain_hash;
use xcr_primitives::{AccountState, Address, Amount, ChainDomain, Hash32};
use xcr_state::{ArchivedAccountStub, LedgerState, StoredDrop, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::{archive_stub_record, auto_onboard_account, credit_account_or_archived};
use crate::{
    Change, Ctx, Outcome, charge_split, check_expiry_bounds, debit_balance_checked, reject,
    require_weight_fee, unchanged,
};

/// Runs a [`NodeRpcRequest::CreateDrop`] at the seal's time.
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
    let NodeRpcRequest::CreateDrop {
        drop_id,
        creator,
        creator_pubkey,
        each_amount,
        max_claims,
        claim_key_root,
        expiry_unix,
        fee,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    {
        if state.spent_nullifiers.contains(drop_id) {
            return unchanged(state, *drop_id, *each_amount, "drop recorded");
        }
        let expected = drop_create_digest(
            chain,
            creator,
            *each_amount,
            *max_claims,
            claim_key_root,
            *expiry_unix,
            *fee,
        );
        if expected != *drop_id
            || each_amount.is_zero()
            || *each_amount < min_fee
            || !(1..=100).contains(max_claims)
            || require_weight_fee(req, *fee, ctx).is_err()
            || !verify_gift_or_burn_sig_in(state, creator_pubkey, creator, drop_id, signature_bytes)
        {
            return reject(state, *drop_id, "invalid CreateDrop");
        }
        if let Err(err) = check_expiry_bounds(*expiry_unix, ctx.now_unix) {
            return reject(state, *drop_id, err);
        }
        let Some(total_pool_bits) = each_amount.bits().checked_mul(u128::from(*max_claims)) else {
            return reject(state, *drop_id, "drop amount overflow");
        };
        let pool_amt = Amount::from_bits(total_pool_bits);
        let Some(tot) = pool_amt.checked_add(*fee) else {
            return reject(state, *drop_id, "overflow");
        };
        let c_new = match debit_balance_checked(state, creator, tot) {
            Ok(b) => b,
            Err(err) => return reject(state, *drop_id, err),
        };
        let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
        records.push(WalRecord::UpsertHeldFundsOrBurn {
            tx_id: *drop_id,
            held_payment: None,
            drop_entry: Some(StoredDrop {
                drop_id: *drop_id,
                creator: *creator,
                each_amount: *each_amount,
                remaining_claims: *max_claims,
                claim_key_root: *claim_key_root,
                expiry_unix: *expiry_unix,
                claimants: Vec::new(),
            }),
            auto_onboard_account: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            account_updates: vec![(*creator, c_new)],
            total_burned_delta: fs.burned,
        });
        Change::receipt(
            records,
            Some(fs),
            *drop_id,
            pool_amt,
            format!(
                "funded drop ({max_claims} claims x {} = {})",
                each_amount.format_symbolic(),
                pool_amt.format_symbolic()
            ),
        )
    }
}

/// Runs a [`NodeRpcRequest::ClaimDrop`] at the seal's time.
pub fn claim(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let now_unix = ctx.now_unix;
    let NodeRpcRequest::ClaimDrop {
        drop_id,
        claimant,
        claimant_pubkey,
        claimant_sig,
        claim_pubkey,
        claim_sig,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let claim_tx = drop_claim_tx_id(drop_id, claimant);
    if state.spent_nullifiers.contains(&claim_tx) {
        return unchanged(state, claim_tx, Amount::ZERO, "drop claimed");
    }
    if ctx.hybrid_accounts_only && !claimant_pubkey.scheme.is_quantum_safe_account() {
        return reject(
            state,
            claim_tx,
            "hybrid post-quantum account key required on this network",
        );
    }
    if !may_act(state, claimant, claimant_pubkey) {
        return reject(state, claim_tx, "claimant pubkey mismatch");
    }
    let Some(mut rp) = state.drops.get(drop_id).cloned() else {
        return reject(state, *drop_id, "drop not found or empty");
    };
    if rp.remaining_claims == 0 {
        return reject(state, *drop_id, "drop fully claimed");
    }
    if now_unix >= rp.expiry_unix {
        return reject(state, *drop_id, "drop expired");
    }
    if !verify_drop_claim_in(
        state,
        chain,
        &rp.claim_key_root,
        drop_id,
        claimant,
        claimant_pubkey,
        claimant_sig,
        claim_pubkey,
        claim_sig,
    ) {
        return reject(state, *drop_id, "invalid drop claim signature");
    }
    if rp.claimants.contains(claimant) {
        return reject(state, *drop_id, "Pocket already claimed this drop");
    }
    let each = rp.each_amount;
    rp.remaining_claims -= 1;
    rp.claimants.push(*claimant);
    let rem = rp.remaining_claims;
    let mut extra_records = Vec::new();
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let (mut onboard, msg) = if state.accounts.contains_key(claimant) {
        if let Err(err) =
            credit_account_or_archived(state, &mut accounts, &mut stubs, claimant, each)
        {
            return reject(state, *drop_id, err);
        }
        (
            None,
            format!(
                "claimed {} from drop ({rem} claims remaining)",
                each.format_symbolic()
            ),
        )
    } else if state.is_archived(claimant) {
        if let Err(err) =
            credit_account_or_archived(state, &mut accounts, &mut stubs, claimant, each)
        {
            return reject(state, *drop_id, err);
        }
        (
            None,
            format!(
                "claimed {} from drop into archived stub ({rem} claims remaining)",
                each.format_symbolic()
            ),
        )
    } else {
        let (mut st, clear_rec) = match auto_onboard_account(
            state,
            claimant,
            each,
            xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
        ) {
            Ok(v) => v,
            Err(err) => return reject(state, *drop_id, err),
        };
        st.current_day = ctx.now_unix / 86_400;
        extra_records.extend(clear_rec);
        (
            Some((*claimant, *claimant_pubkey, st)),
            format!(
                "auto-onboarded Pocket & claimed {} ({rem} claims remaining)",
                each.format_symbolic()
            ),
        )
    };
    // `DA-P4-HIGH-02`: Refund any locked state-rent bond when the final claim closes the drop.
    if rem == 0
        && let Some((bond_owner, bond_bits)) = state.locked_state_bond_with_owner(drop_id)
    {
        if let Some((addr, _, ref mut st)) = onboard
            && addr == bond_owner
        {
            let Some(next_bal) = st.balance.checked_add(Amount::from_bits(bond_bits)) else {
                return reject(state, *drop_id, "overflow on state bond refund");
            };
            st.balance = next_bal;
        } else if let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut stubs,
            &bond_owner,
            Amount::from_bits(bond_bits),
        ) {
            return reject(state, *drop_id, err);
        }
        extra_records.push(WalRecord::SetStateBondLockWithOwner {
            object_id: *drop_id,
            owner: bond_owner,
            locked_bond_bits: 0,
        });
    }
    extra_records.extend(archive_stub_record(stubs));
    write_drop_record(
        claim_tx,
        rp,
        onboard,
        accounts.into_iter().collect(),
        extra_records,
        each,
        msg,
    )
}

/// Runs a [`NodeRpcRequest::ReclaimDrop`] at the seal's time.
pub fn reclaim(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let now_unix = ctx.now_unix;
    let NodeRpcRequest::ReclaimDrop {
        drop_id,
        creator,
        creator_pubkey,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let reclaim_tx = drop_reclaim_tx_id(drop_id, creator);
    if state.spent_nullifiers.contains(&reclaim_tx) {
        return unchanged(state, reclaim_tx, Amount::ZERO, "drop reclaimed");
    }
    let Some(mut rp) = state.drops.get(drop_id).cloned() else {
        return reject(state, *drop_id, "drop not found or empty");
    };
    if *creator != rp.creator
        || !verify_gift_or_burn_sig_in(
            state,
            creator_pubkey,
            creator,
            &drop_reclaim_digest(chain, drop_id, creator),
            signature_bytes,
        )
    {
        return reject(state, *drop_id, "only the drop's creator can reclaim it");
    }
    if now_unix < rp.expiry_unix {
        return reject(state, *drop_id, "drop has not expired yet");
    }
    if rp.remaining_claims == 0 {
        return reject(state, *drop_id, "drop fully claimed");
    }
    let Some(refund_bits) = rp
        .each_amount
        .bits()
        .checked_mul(u128::from(rp.remaining_claims))
    else {
        return reject(state, *drop_id, "overflow");
    };
    let refund = Amount::from_bits(refund_bits);
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if let Err(err) = credit_account_or_archived(state, &mut accounts, &mut stubs, creator, refund)
    {
        return reject(state, *drop_id, err);
    }
    let extra_records: Vec<WalRecord> = archive_stub_record(stubs).into_iter().collect();
    rp.remaining_claims = 0;
    let msg = format!(
        "reclaimed {} left in expired drop",
        refund.format_symbolic()
    );
    write_drop_record(
        reclaim_tx,
        rp,
        None,
        accounts.into_iter().collect(),
        extra_records,
        refund,
        msg,
    )
}

/// Id recorded for one Account's claim of a drop, so a retried request is answered as already done.
fn drop_claim_tx_id(drop_id: &Hash32, actor: &Address) -> Hash32 {
    domain_hash(
        "XCR.DROP.CLAIM_TX.V1",
        &[drop_id.as_bytes(), actor.as_bytes()],
    )
}

/// Id recorded for the creator's reclaim of an expired drop, domain-separated from
/// [`drop_claim_tx_id`] so a creator who self-claimed one share can still reclaim the remainder.
fn drop_reclaim_tx_id(drop_id: &Hash32, creator: &Address) -> Hash32 {
    domain_hash(
        "XCR.DROP.RECLAIM_TX.V1",
        &[drop_id.as_bytes(), creator.as_bytes()],
    )
}

fn write_drop_record(
    tx_id: Hash32,
    rp: StoredDrop,
    onboard: Option<(Address, xcr_crypto::PublicKey, AccountState)>,
    account_updates: Vec<(Address, Amount)>,
    extra_records: Vec<WalRecord>,
    payout: Amount,
    msg: String,
) -> Outcome {
    let drop_id = rp.drop_id;
    let mut records = Vec::with_capacity(1 + extra_records.len());
    records.push(WalRecord::UpsertHeldFundsOrBurn {
        tx_id,
        held_payment: None,
        drop_entry: Some(rp),
        auto_onboard_account: onboard,
        asset_supply_update: None,
        asset_updates: Vec::new(),
        account_updates,
        total_burned_delta: Amount::ZERO,
    });
    records.extend(extra_records);
    Change::receipt(records, None, drop_id, payout, msg)
}
