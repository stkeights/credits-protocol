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

//! The free daily transfer as a pure function: slots are taken in order once each, and a
//! transfer that would leave the sender below the balance it must keep is refused.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::free_transfers::sign_free_transfer;
use xcr_contracts::keys::account_keypair;
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];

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

fn transfer(chain: &ChainDomain, slot_index: u8, amount: Amount) -> NodeRpcRequest {
    let recipient = account_keypair(&BOB).address();
    let day = NOW / 86_400;
    let (sender, sender_pubkey, tx_id, signature_bytes) =
        sign_free_transfer(chain, &ALICE, &recipient, day, slot_index, amount).unwrap();
    NodeRpcRequest::FreeDailyTransfer {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        utc_day: day,
        slot_index,
        amount,
        signature_bytes,
    }
}

#[test]
fn free_transfers_take_their_slots_in_order_and_keep_the_minimum_balance() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut state = with_accounts(&[ALICE, BOB], xcr(3));
    let first = transfer(&chain, 0, xcr(1));
    let Outcome::Write(change) = run(&chain, &first, &mut state, &ctx) else {
        panic!("the first slot is free");
    };
    assert!(change.fees.is_empty());
    let alice = account_keypair(&ALICE).address();
    assert_eq!(state.accounts[&alice].state.balance, xcr(2));

    // The same transfer again is already settled; a slot out of order is refused.
    assert!(matches!(
        run(&chain, &first, &mut state, &ctx),
        Outcome::Answer(_)
    ));
    assert!(!accepted(&run(
        &chain,
        &transfer(&chain, 2, xcr(1)),
        &mut state,
        &ctx
    )));
    // Slot 1 for 1.5 XCR would leave 0.5 XCR, below the 1 XCR an Account keeps.
    let too_much = Amount::from_bits(xcr(3).bits() / 2);
    assert!(!accepted(&run(
        &chain,
        &transfer(&chain, 1, too_much),
        &mut state,
        &ctx
    )));
    assert!(accepted(&run(
        &chain,
        &transfer(&chain, 1, xcr(1)),
        &mut state,
        &ctx
    )));
    assert_eq!(state.accounts[&alice].state.balance, xcr(1));
}

#[test]
fn free_transfers_require_exact_utc_day_when_not_in_seal() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut state = with_accounts(&[ALICE, BOB], xcr(3));
    let recipient = account_keypair(&BOB).address();
    let cur_day = NOW / 86_400;
    for bad_day in [cur_day - 1, cur_day + 1] {
        let (sender, sender_pubkey, tx_id, signature_bytes) =
            sign_free_transfer(&chain, &ALICE, &recipient, bad_day, 0, xcr(1)).unwrap();
        let req = NodeRpcRequest::FreeDailyTransfer {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            utc_day: bad_day,
            slot_index: 0,
            amount: xcr(1),
            signature_bytes,
        };
        assert!(!accepted(&run(&chain, &req, &mut state, &ctx)));
    }
}
