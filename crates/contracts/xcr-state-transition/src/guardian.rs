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

//! Guardian key registrations (RPC tags 120-121).
//!
//! `RegisterGuardianKey`: an account registers a fresh vault guardian key, signed by its
//! hybrid account key. The first key is in force at once; a replacement waits
//! [`GUARDIAN_ROTATION_DELAY_SECS`] (`xcr_sdk::guardian_keys`).
//! `GetGuardianKey` reads the key that is stored.

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
#[cfg(doc)]
use xcr_contracts::guardian_keys::GUARDIAN_ROTATION_DELAY_SECS;
use xcr_contracts::guardian_keys::{
    GuardianRecord, guardian_register_digest, verify_guardian_registration_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredGuardianKey, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_guardian::{GuardianKeyWire, GuardianRegistrationWire};

use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, unchanged, weight_min_fee,
};

/// Deterministic spent-nullifier marker recording that `root` has already been registered as a
/// guardian key for `owner`, blocking `A -> B -> C -> A` rotation reuse across `> 2` generations
/// (`08 MED-05`).
pub fn guardian_used_root_nullifier(owner: &Address, root: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash(
        "XCR.GUARDIAN.REG_FEE.V1",
        &[b"used_root", owner.as_bytes(), root.as_bytes()],
    )
}

/// The guardian registration and the read of the stored key.
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    match req {
        NodeRpcRequest::RegisterGuardianKey(r) => register_guardian_key(chain, req, r, state, ctx),
        NodeRpcRequest::GetGuardianKey { owner } => {
            Outcome::Answer(guardian_key_record(state, owner))
        }
        _ => reject(state, Hash32::ZERO, "unexpected request variant"),
    }
}

/// The guardian record a stored guardian key stands for.
pub const fn to_record(k: &StoredGuardianKey) -> GuardianRecord {
    GuardianRecord {
        generation: k.generation,
        root: k.root,
        active_from_unix: k.active_from_unix,
        previous_root: k.previous_root,
    }
}

/// Answers `GetGuardianKey`.
pub fn guardian_key_record(state: &LedgerState, owner: &Address) -> NodeRpcResponse {
    let wire = match state.guardian_key(owner) {
        Some(k) => GuardianKeyWire {
            owner: *owner,
            registered: true,
            generation: k.generation,
            root: k.root,
            active_from_unix: k.active_from_unix,
            previous_root: k.previous_root,
        },
        None => GuardianKeyWire {
            owner: *owner,
            ..GuardianKeyWire::default()
        },
    };
    NodeRpcResponse::GuardianKeyRecord(wire)
}

fn register_guardian_key(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    r: &GuardianRegistrationWire,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if state.spent_nullifiers.contains(&r.tx_id) {
        return unchanged(
            state,
            r.tx_id,
            Amount::ZERO,
            "guardian key already registered",
        );
    }
    let expected = guardian_register_digest(
        chain,
        &r.owner,
        r.generation,
        &r.new_root,
        r.active_from_unix,
    );
    // Only the account's own hybrid key may register: never a guardian key, so a stolen
    // guardian key can't replace the guardian.
    if expected != r.tx_id
        || !verify_guardian_registration_sig_in(state, &r.owner, &r.owner_pubkey, &r.tx_id, &r.sig)
    {
        return reject(
            state,
            r.tx_id,
            "guardian key registration must be signed by the account key",
        );
    }
    if !state.accounts.contains_key(&r.owner) || !state.wallet_holds_xcr(&r.owner) {
        return reject(state, r.tx_id, "funded account not found");
    }
    let prev = state.guardian_key(&r.owner).map(to_record);
    if let Err(e) =
        GuardianRecord::check_start_time(prev.as_ref(), r.active_from_unix, ctx.now_unix)
    {
        return reject(state, r.tx_id, &e.to_string());
    }
    // `08 MED-05`: Reject reusing ANY previously registered guardian root for this owner
    // (blocking `A -> B -> C -> A` rotation reuse across `> 2` generations).
    let used_marker = guardian_used_root_nullifier(&r.owner, &r.new_root);
    let history: Vec<Hash32> = if state.spent_nullifiers.contains(&used_marker) {
        vec![r.new_root]
    } else {
        Vec::new()
    };
    let next = match GuardianRecord::after_registration_with_history(
        prev.as_ref(),
        &history,
        r.generation,
        r.new_root,
        r.active_from_unix,
    ) {
        Ok(n) => n,
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    };
    let msg = if prev.is_none() {
        format!("guardian key {} registered and in force", next.generation)
    } else {
        format!(
            "guardian key {} registered; it takes over at {} (unix)",
            next.generation, next.active_from_unix
        )
    };
    let fee = weight_min_fee(req, ctx);
    let new_owner_bal = match debit_balance_checked(state, &r.owner, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, r.tx_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let fee_tx = xcr_crypto::domain_hash("XCR.GUARDIAN.REG_FEE.V1", &[r.tx_id.as_bytes()]);
    Change::receipt(
        vec![
            WalRecord::UpsertGuardianKey {
                tx_id: r.tx_id,
                key: StoredGuardianKey {
                    owner: r.owner,
                    generation: next.generation,
                    root: next.root,
                    active_from_unix: next.active_from_unix,
                    previous_root: next.previous_root,
                },
            },
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![used_marker],
            },
            WalRecord::UpsertLaneOrBundle {
                tx_id: fee_tx,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(r.owner, new_owner_bal)],
                fee_burned: fs.burned,
            },
        ],
        Some(fs),
        r.tx_id,
        Amount::ZERO,
        msg,
    )
}
