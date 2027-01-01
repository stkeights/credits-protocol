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

//! The held payment operations as pure functions: a recipient with no Account gets one opened
//! by the claim, and the seal's refunds of two expired payments from one sender credit it
//! both amounts.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::held_payments::{sign_held_payment_claim, sign_held_payment_create};
use xcr_contracts::keys::account_keypair;
use xcr_primitives::{
    AccountState, Amount, ChainDomain, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId, Hash32,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::held_payments::refund_expired;
use crate::{Ctx, Outcome};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const CAROL: [u8; 32] = [0xC4; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_accounts(seeds: &[[u8; 32]], balance: Amount) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = account_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(balance, balance),
            },
            true,
        );
    }
    state
}

fn ctx(legacy_supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn run(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Outcome {
    let outcome = crate::execute(chain, req, state, ctx).expect("an operation");
    if let Outcome::Write(change) = &outcome {
        for record in change.records.clone() {
            state.apply_in_memory(record, true);
        }
    }
    outcome
}

fn accepted(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Write(_) => true,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => *accepted,
        Outcome::Answer(_) => false,
    }
}

fn hold(
    chain: &ChainDomain,
    ctx: &Ctx,
    amount: Amount,
    expiry_unix: u64,
    salt: u8,
) -> (Hash32, NodeRpcRequest) {
    let recipient = account_keypair(&CAROL).address();
    let (sender, sender_pubkey, claim_id, signature_bytes) = sign_held_payment_create(
        chain,
        &ALICE,
        &recipient,
        amount,
        expiry_unix,
        crate::test_fee(ctx),
        [salt; 16],
    )
    .unwrap();
    (
        claim_id,
        NodeRpcRequest::CreateHeldPayment {
            claim_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            expiry_unix,
            fee: crate::test_fee(ctx),
            salt: [salt; 16],
            signature_bytes,
        },
    )
}

#[test]
fn a_claim_opens_the_recipients_account_with_the_default_limit() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut state = with_accounts(&[ALICE], xcr(10));
    let (claim_id, create) = hold(&chain, &ctx, xcr(2), NOW + 60, 1);
    assert!(accepted(&run(&chain, &create, &mut state, &ctx)));
    let (actor, actor_pubkey, _, signature_bytes) =
        sign_held_payment_claim(&chain, &CAROL, &claim_id);
    let claim = NodeRpcRequest::ClaimOrReclaimHeldPayment {
        claim_id,
        actor,
        actor_pubkey,
        signature_bytes,
    };
    let Outcome::Write(change) = run(&chain, &claim, &mut state, &ctx) else {
        panic!("the recipient's claim writes");
    };
    assert!(change.fees.is_empty());
    let mut expected_state = AccountState::new(xcr(2), DEFAULT_ACCOUNT_DAILY_LIMIT);
    expected_state.current_day = NOW / 86_400;
    assert_eq!(state.accounts[&actor].state, expected_state);
    // Again: already claimed, nothing written.
    assert!(matches!(
        run(&chain, &claim, &mut state, &ctx),
        Outcome::Answer(_)
    ));
}

#[test]
fn the_seals_refunds_credit_one_sender_every_expired_amount() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut state = with_accounts(&[ALICE], xcr(10));
    for (amount, salt) in [(xcr(2), 1), (xcr(3), 2)] {
        let (_, create) = hold(&chain, &ctx, amount, NOW + 60, salt);
        assert!(accepted(&run(&chain, &create, &mut state, &ctx)));
    }
    let alice = account_keypair(&ALICE).address();
    let after_holds = state.accounts[&alice].state.balance;
    assert!(refund_expired(&chain, &state, NOW + 59).is_empty());
    let records = refund_expired(&chain, &state, NOW + 60);
    assert_eq!(records.len(), 2);
    for record in records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(
        state.accounts[&alice].state.balance,
        after_holds.checked_add(xcr(5)).unwrap()
    );
    assert!(state.held_payments.values().all(|h| h.closed));
    assert!(refund_expired(&chain, &state, NOW + 61).is_empty());
}
