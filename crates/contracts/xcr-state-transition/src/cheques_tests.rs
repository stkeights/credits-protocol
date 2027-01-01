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

//! The check operations as pure functions: a cash pays a payee with no Account by opening one,
//! and a cancel writes the spent check and then its cancelled marker; both split the minimum
//! fee by the supply rule.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::cheques::{
    DigitalCheque, cheque_cancelled_marker, sign_check_cancel, sign_check_cash,
};
use xcr_contracts::keys::account_keypair;
use xcr_primitives::{AccountState, Amount, EpochId};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const DRAWER: [u8; 32] = [1; 32];
const PAYEE: [u8; 32] = [2; 32];

fn with_drawer() -> LedgerState {
    let mut state = LedgerState::new();
    let kp = account_keypair(&DRAWER);
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(50).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        },
        true,
    );
    state
}

fn ctx(legacy_supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn check() -> DigitalCheque {
    DigitalCheque::issue(
        &NetworkProfile::LocalDevnet.chain_domain(),
        &DRAWER,
        account_keypair(&PAYEE).address(),
        Amount::from_credits(10).unwrap(),
        NOW + 3_600,
        [3; 16],
    )
    .unwrap()
}

/// Cashing for a payee with no Account writes one record that takes amount and fee from the
/// drawer and opens the payee's Account holding the amount.
#[test]
fn a_cash_opens_the_payees_account_and_splits_the_fee() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let state = with_drawer();
    let chk = check();
    let amount = Amount::from_credits(4).unwrap();
    let (payee_pk, sig) = sign_check_cash(&chain, &PAYEE, &chk, amount).unwrap();
    let req = NodeRpcRequest::CashOrCancelCheck {
        is_cancel: false,
        check_bytes: chk.to_bytes(),
        check_id: chk.check_id,
        actor_pubkey: payee_pk,
        actual_amount: amount,
        actor_signature_bytes: sig,
    };
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let expected_fee = crate::weight_min_fee(&req, &ctx);
        assert!(
            expected_fee > ctx.min_fee,
            "hybrid-signed cheque must charge weight-scaled fee above flat min_fee"
        );
        let Some(Outcome::Write(change)) = crate::execute(&chain, &req, &state, &ctx) else {
            panic!("a valid cash writes");
        };
        let split = crate::charge_split(floor, expected_fee);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::SettleCheck {
                account_updates,
                fee_burned,
                auto_onboard_account: Some((payee, _, opened)),
                ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one check record that opens the payee's Pocket");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(*payee, account_keypair(&PAYEE).address());
        assert_eq!(opened.balance, amount);
        assert_eq!(
            account_updates,
            &vec![(
                account_keypair(&DRAWER).address(),
                Amount::from_credits(46)
                    .unwrap()
                    .checked_sub(expected_fee)
                    .unwrap()
            )]
        );
    }
}

/// A cancel writes the spent check, then its cancelled marker.
#[test]
fn a_cancel_writes_the_check_then_its_marker() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let state = with_drawer();
    let chk = check();
    let (_, drawer_pk, sig) = sign_check_cancel(&chain, &DRAWER, &chk.check_id);
    let req = NodeRpcRequest::CashOrCancelCheck {
        is_cancel: true,
        check_bytes: chk.to_bytes(),
        check_id: chk.check_id,
        actor_pubkey: drawer_pk,
        actual_amount: Amount::ZERO,
        actor_signature_bytes: sig,
    };
    let ctx = ctx(5_000);
    let Some(Outcome::Write(change)) = crate::execute(&chain, &req, &state, &ctx) else {
        panic!("a valid cancel writes");
    };
    let expected_fee = crate::weight_min_fee(&req, &ctx);
    assert_eq!(change.fees, vec![crate::charge_split(5_000, expected_fee)]);
    let [
        WalRecord::SettleCheck { check_id, .. },
        WalRecord::RecordSpentNullifiers { nullifiers },
    ] = change.records.as_slice()
    else {
        panic!("the check, then its marker");
    };
    assert_eq!(*check_id, chk.check_id);
    assert_eq!(nullifiers, &vec![cheque_cancelled_marker(&chk.check_id)]);
}
