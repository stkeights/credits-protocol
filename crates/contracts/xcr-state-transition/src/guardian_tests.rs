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

//! The guardian and Family Account operations as pure functions, judged at the seal's time
//! they are given: a guardian key registration and a limited key change each write one record
//! and charge no fee.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::guardian_keys::{GUARDIAN_ROTATION_DELAY_SECS, sign_guardian_registration};
use xcr_contracts::keys::account_keypair;
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_guardian::GuardianRegistrationWire;

use crate::{Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const OWNER: [u8; 32] = [1; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_owner() -> LedgerState {
    let mut state = LedgerState::new();
    let kp = account_keypair(&OWNER);
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(xcr(50), xcr(50)),
        },
        true,
    );
    state
}

fn ctx(now_unix: u64) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
}

fn registration(chain: &ChainDomain, generation: u32, root: Hash32, start: u64) -> NodeRpcRequest {
    let r = sign_guardian_registration(chain, &OWNER, generation, root, start);
    NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id: r.tx_id,
        owner: r.owner,
        owner_pubkey: r.owner_pubkey,
        generation: r.generation,
        new_root: r.new_root,
        active_from_unix: r.active_from_unix,
        sig: r.sig,
    })
}

fn receipt(outcome: Option<Outcome>) -> (bool, String) {
    match outcome {
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        })) => (accepted, message),
        other => panic!("{other:?}"),
    }
}

/// The first guardian key is in force at once; a replacement must start a day after the
/// seal's time, and then writes one record with no fee.
#[test]
fn a_replacement_guardian_key_waits_a_day_from_the_seal() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(NOW);
    let mut state = with_owner();
    let first = registration(&chain, 1, Hash32::from_bytes([7; 32]), NOW);
    let Some(Outcome::Write(change)) = crate::execute(&chain, &first, &state, &ctx) else {
        panic!("the first key registers");
    };
    assert_eq!(
        change.fees,
        vec![crate::charge_split(0, crate::weight_min_fee(&first, &ctx))]
    );
    assert!(matches!(
        change.records.first(),
        Some(WalRecord::UpsertGuardianKey { .. })
    ));
    for record in change.records {
        state.apply_in_memory(record, true);
    }
    // Repeated: accepted, and nothing written.
    assert_eq!(
        receipt(crate::execute(&chain, &first, &state, &ctx)),
        (true, "guardian key already registered".to_owned())
    );
    let early = registration(&chain, 2, Hash32::from_bytes([8; 32]), NOW);
    assert!(!receipt(crate::execute(&chain, &early, &state, &ctx)).0);
    let later = registration(
        &chain,
        2,
        Hash32::from_bytes([8; 32]),
        NOW + GUARDIAN_ROTATION_DELAY_SECS,
    );
    assert!(matches!(
        crate::execute(&chain, &later, &state, &ctx),
        Some(Outcome::Write(_))
    ));
}

#[test]
fn med05_blocks_guardian_rotation_reuse_a_to_b_to_c_to_a() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let mut state = with_owner();
    let root_a = Hash32::from_bytes([0xA1; 32]);
    let root_b = Hash32::from_bytes([0xB2; 32]);
    let root_c = Hash32::from_bytes([0xC3; 32]);

    // Gen 1: A at NOW
    let r1 = registration(&chain, 1, root_a, NOW);
    let Some(Outcome::Write(c1)) = crate::execute(&chain, &r1, &state, &ctx(NOW)) else {
        panic!("gen 1 (A) must succeed");
    };
    for rec in c1.records {
        state.apply_in_memory(rec, true);
    }

    // Gen 2: B at NOW + 1*delay
    let t2 = NOW + GUARDIAN_ROTATION_DELAY_SECS;
    let r2 = registration(&chain, 2, root_b, t2);
    let Some(Outcome::Write(c2)) = crate::execute(&chain, &r2, &state, &ctx(NOW)) else {
        panic!("gen 2 (B) must succeed");
    };
    for rec in c2.records {
        state.apply_in_memory(rec, true);
    }

    // Gen 3: C at t2 + delay (now = t2)
    let t3 = t2 + GUARDIAN_ROTATION_DELAY_SECS;
    let r3 = registration(&chain, 3, root_c, t3);
    let Some(Outcome::Write(c3)) = crate::execute(&chain, &r3, &state, &ctx(t2)) else {
        panic!("gen 3 (C) must succeed");
    };
    for rec in c3.records {
        state.apply_in_memory(rec, true);
    }

    // Gen 4: Attempt to reuse root A (A -> B -> C -> A) MUST be rejected (`08 MED-05`)!
    let t4 = t3 + GUARDIAN_ROTATION_DELAY_SECS;
    let r4_reuse_a = registration(&chain, 4, root_a, t4);
    let (accepted, msg) = receipt(crate::execute(&chain, &r4_reuse_a, &state, &ctx(t3)));
    assert!(!accepted, "reusing retired guardian root A must be blocked");
    assert!(
        msg.contains("registered for this account before"),
        "expected KeyAlreadyUsed message, got: {msg}"
    );
}
