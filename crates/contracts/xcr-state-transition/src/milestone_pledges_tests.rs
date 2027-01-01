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

//! Milestone pledge settlement as a pure function: two pledges that pay one Account at the same
//! seal credit it twice, each record building on the one before, and a pledge whose
//! beneficiary has no Account waits.

use xcr_contracts::keys::account_keypair;
use xcr_contracts::milestone_pledges::Tranche;
use xcr_primitives::{AccountState, Address, Amount, Hash32};
use xcr_state::{
    LedgerState, MILESTONE_COMPLETED, MILESTONE_FUNDED, StoredMilestonePledge, WalRecord,
};

const NOW: u64 = 1_800_000_000;

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn funded(id: u8, beneficiary: Address, backer: Address, pot: Amount) -> WalRecord {
    WalRecord::UpsertMilestonePledge {
        tx_id: Hash32::from_bytes([id; 32]),
        pledge: StoredMilestonePledge {
            group_pledge_id: Hash32::from_bytes([id; 32]),
            creator: beneficiary,
            beneficiary,
            title: format!("P{id}"),
            goal_amount: pot,
            deadline_unix: NOW + 3_600,
            status: MILESTONE_FUNDED,
            tranches: vec![Tranche {
                share_bps: 10_000,
                unlock_unix: 0,
            }],
            released_tranches: 0,
            pledges: vec![(backer, pot)],
            vetoes: Vec::new(),
            owed: Vec::new(),
            closed_unix: 0,
        },
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    }
}

fn state_with(accounts: &[Address], pledges: Vec<WalRecord>) -> LedgerState {
    let mut state = LedgerState::new();
    for (i, addr) in accounts.iter().enumerate() {
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: *addr,
                public_key: account_keypair(&[i as u8 + 1; 32]).public_key(),
                state: AccountState::new(xcr(50), xcr(50)),
            },
            true,
        );
    }
    for record in pledges {
        state.apply_in_memory(record, true);
    }
    state
}

/// Two funded pledges with one beneficiary: the second record's credit includes the first's.
#[test]
fn two_pledges_paying_one_account_credit_it_twice() {
    let ben = account_keypair(&[1; 32]).address();
    let backer = account_keypair(&[2; 32]).address();
    let mut state = state_with(
        &[ben, backer],
        vec![
            funded(7, ben, backer, xcr(3)),
            funded(8, ben, backer, xcr(4)),
        ],
    );
    let records = crate::milestone_pledges::settle(&state, NOW);
    let credits: Vec<_> = records
        .iter()
        .map(|r| match r {
            WalRecord::UpsertMilestonePledge {
                pledge,
                account_updates,
                ..
            } => {
                assert_eq!(pledge.status, MILESTONE_COMPLETED);
                assert_eq!(pledge.closed_unix, NOW);
                account_updates.clone()
            }
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(credits, vec![vec![(ben, xcr(53))], vec![(ben, xcr(57))]]);
    for record in records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(state.accounts[&ben].state.balance, xcr(57));
    // Nothing is left to pay.
    assert!(crate::milestone_pledges::settle(&state, NOW + 1).is_empty());
}

/// A beneficiary with no Account is not paid; the pledge writes nothing and waits.
#[test]
fn a_beneficiary_without_an_account_waits() {
    let ben = account_keypair(&[1; 32]).address();
    let backer = account_keypair(&[2; 32]).address();
    let state = state_with(&[backer], vec![funded(7, ben, backer, xcr(3))]);
    assert!(crate::milestone_pledges::settle(&state, NOW).is_empty());
}

#[test]
fn high08_blocks_same_seal_flash_join_and_veto_until_first_tranche_settles() {
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::group_pledges::sign_group_pledge_join;
    use xcr_contracts::milestone_pledges::{
        UNLOCKS_WHEN_FUNDED, sign_group_pledge_veto, sign_milestone_pledge_create,
    };
    use xcr_primitives::EpochId;
    use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let ctx = crate::Ctx::new(schedule.rules_at(EpochId(1)), NOW);
    let fee = crate::test_fee(&ctx);

    let creator_seed = [0x11; 32];
    let backer_seed = [0x22; 32];
    let ben = account_keypair(&creator_seed).address();
    let backer = account_keypair(&backer_seed).address();
    let mut state = state_with(&[ben, backer], Vec::new());

    let deadline = NOW + 86_400;
    let tranches = vec![
        Tranche {
            share_bps: 3_000,
            unlock_unix: UNLOCKS_WHEN_FUNDED,
        },
        Tranche {
            share_bps: 7_000,
            unlock_unix: deadline + 86_400,
        },
    ];
    let (creator, creator_pubkey, group_pledge_id, create_sig) = sign_milestone_pledge_create(
        &chain,
        &creator_seed,
        &ben,
        "bridge",
        xcr(10),
        deadline,
        &tranches,
        fee,
        [1; 16],
    )
    .unwrap();
    let create_req = NodeRpcRequest::CreateMilestonePledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary: ben,
        title: "bridge".into(),
        goal_amount: xcr(10),
        deadline_unix: deadline,
        tranches: tranches
            .iter()
            .map(|t| (t.share_bps, t.unlock_unix))
            .collect(),
        fee,
        salt: [1; 16],
        signature_bytes: create_sig,
    };
    let crate::Outcome::Write(c_create) =
        crate::milestone_pledges::create(&chain, &create_req, &state, &ctx)
    else {
        panic!("create must succeed");
    };
    for rec in c_create.records {
        state.apply_in_memory(rec, true);
    }

    // Backer funds the pledge in Seal E (status becomes MILESTONE_FUNDED, released_tranches == 0).
    let (j_backer, j_pk, pledge_id, join_sig) = sign_group_pledge_join(
        &chain,
        &backer_seed,
        &group_pledge_id,
        xcr(10),
        fee,
        [2; 16],
    );
    let join_req = NodeRpcRequest::JoinGroupPledge {
        pledge_id,
        group_pledge_id,
        backer: j_backer,
        backer_pubkey: j_pk,
        amount: xcr(10),
        fee,
        salt: [2; 16],
        signature_bytes: join_sig,
    };
    let crate::Outcome::Write(c_join) =
        crate::milestone_pledges::join(&chain, &join_req, &state, &ctx)
    else {
        panic!("join must fund pledge");
    };
    for rec in c_join.records {
        state.apply_in_memory(rec, true);
    }
    assert_eq!(
        state.milestone_pledges[&group_pledge_id].released_tranches,
        0
    );

    // Same-seal flash-veto before `settle()` releases Tranche 1 MUST be rejected (`08 HIGH-08`)!
    let (v_backer, v_pk, veto_id, veto_sig) =
        sign_group_pledge_veto(&chain, &backer_seed, &group_pledge_id, false, fee, [3; 16]);
    let veto_req = NodeRpcRequest::VetoGroupPledge {
        veto_id,
        group_pledge_id,
        backer: v_backer,
        backer_pubkey: v_pk,
        withdraw: false,
        fee,
        salt: [3; 16],
        signature_bytes: veto_sig,
    };
    assert!(matches!(
        crate::milestone_pledges::veto(&chain, &veto_req, &state, &ctx),
        crate::Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }) if message.contains("first tranche settles")
    ));

    // End of Seal E: `settle()` releases Tranche 1 (30% = 3 XCR) to beneficiary!
    let settled = crate::milestone_pledges::settle(&state, NOW);
    assert_eq!(settled.len(), 1);
    for rec in settled {
        state.apply_in_memory(rec, true);
    }
    assert_eq!(
        state.milestone_pledges[&group_pledge_id].released_tranches,
        1
    );

    // In Seal E+1 (after >= 1 sealed epoch and Tranche 1 paid), legitimate veto succeeds and
    // refunds only the remaining 70% (7 XCR) — never a zero-cost flash veto!
    let crate::Outcome::Write(c_veto) =
        crate::milestone_pledges::veto(&chain, &veto_req, &state, &ctx)
    else {
        panic!("post-settlement veto must succeed");
    };
    for rec in c_veto.records {
        state.apply_in_memory(rec, true);
    }
    assert_eq!(
        state.milestone_pledges[&group_pledge_id].owed,
        vec![(backer, xcr(7))]
    );
}
