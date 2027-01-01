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

//! Deeds and endorsements as pure functions: one record each, the fee split under each supply
//! rule, and a free revoke that a repeat leaves unchanged.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::deeds::sign_deed_issue;
use xcr_contracts::keys::account_keypair;
use xcr_primitives::{AccountState, Amount, EpochId, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_800_000_000;

fn ctx(legacy_supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn with_accounts(seeds: &[[u8; 32]]) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = account_keypair(seed);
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
    }
    state
}

fn write(outcome: Option<Outcome>) -> Change {
    match outcome {
        Some(Outcome::Write(change)) => change,
        other => panic!("expected a write, got {other:?}"),
    }
}

/// Minting a deed writes one record that debits the actor's fee, split by the supply rule.
#[test]
fn deed_mint_writes_one_record_and_splits_its_fee() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let recipient = account_keypair(&[2; 32]).address();
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let state = with_accounts(&[[1; 32], [2; 32]]);
        let content_hash = Hash32::from_bytes([7; 32]);
        let (actor, actor_pubkey, deed_id, signature_bytes) = sign_deed_issue(
            &chain,
            &[1; 32],
            &recipient,
            "art",
            "first",
            content_hash,
            crate::test_fee(&ctx),
            [1; 16],
        )
        .unwrap();
        let req = NodeRpcRequest::IssueOrTransferDeed {
            is_transfer: false,
            tx_id: deed_id,
            deed_id,
            actor,
            actor_pubkey,
            recipient,
            collection: "art".to_owned(),
            title: "first".to_owned(),
            content_hash,
            fee: crate::test_fee(&ctx),
            salt: [1; 16],
            signature_bytes,
        };
        let change = write(crate::execute(&chain, &req, &state, &ctx));
        let split = crate::charge_split(floor, crate::test_fee(&ctx));
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertDeedOrEndorsement {
                deed: Some(deed),
                account_updates,
                fee_burned,
                ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one deed record");
        };
        assert_eq!(deed.owner, recipient);
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(
            account_updates[0],
            (
                actor,
                Amount::from_credits(50)
                    .unwrap()
                    .checked_sub(crate::test_fee(&ctx))
                    .unwrap()
            )
        );
    }
}
