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

//! The cancellable send operations as pure functions: a create splits its fee by the supply
//! rule, a co-pilot's cancel writes the cancelled send and then the id the co-pilot signed,
//! and two sends to one recipient that fall due at one seal credit it both amounts.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::cancellable_sends::sign_cancellable_send;
use xcr_contracts::cosigner_cancel::{CopilotChange, sign_copilot_cancel, sign_copilot_register};
use xcr_contracts::keys::account_keypair;
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{CANCELLABLE_CANCELLED, CANCELLABLE_SETTLED, LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const CAROL: [u8; 32] = [0xC4; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_accounts() -> LedgerState {
    let mut state = LedgerState::new();
    for seed in [ALICE, BOB, CAROL] {
        let kp = account_keypair(&seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(xcr(50), xcr(50)),
            },
            true,
        );
    }
    state
}

fn ctx(legacy_supply_floor_bps: u16, now_unix: u64) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
    }
}

fn write(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Change {
    let Some(Outcome::Write(change)) = crate::execute(chain, req, state, ctx) else {
        panic!("a valid request writes");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn send(
    chain: &ChainDomain,
    amount: Amount,
    fee: Amount,
    window: u64,
    salt: u8,
) -> (Hash32, NodeRpcRequest) {
    let s = sign_cancellable_send(
        chain,
        &ALICE,
        &account_keypair(&BOB).address(),
        amount,
        NOW + window,
        fee,
        [salt; 16],
    )
    .unwrap();
    (
        s.send_id,
        NodeRpcRequest::CreateCancellableSend {
            send_id: s.send_id,
            sender: s.sender,
            sender_pubkey: s.sender_pubkey,
            recipient: s.recipient,
            amount: s.amount,
            cancel_until_unix: s.cancel_until_unix,
            fee: s.fee,
            salt: s.salt,
            sig: s.sig,
        },
    )
}

/// A create writes one record whose fee splits by the supply rule; Carol, Alice's co-pilot at
/// that seal, then cancels it: the send ends cancelled with the amount back with Alice, and the
/// id Carol signed is spent by a second record.
#[test]
fn a_copilot_cancel_refunds_the_sender_and_spends_its_id() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let alice = account_keypair(&ALICE).address();
    for floor in [0, 5_000] {
        let ctx = ctx(floor, NOW);
        let fee = crate::test_fee(&ctx);
        let mut state = with_accounts();
        let reg = sign_copilot_register(
            &chain,
            &ALICE,
            CopilotChange::Set(account_keypair(&CAROL).public_key()),
            0,
            fee,
            [1; 16],
        )
        .unwrap();
        let reg = NodeRpcRequest::RegisterCopilot {
            tx_id: reg.tx_id,
            owner: reg.owner,
            owner_pubkey: reg.owner_pubkey,
            copilot: reg.change.target(),
            effective_from_unix: reg.effective_from_unix,
            fee: reg.fee,
            salt: reg.salt,
            sig: reg.sig,
        };
        write(&chain, &reg, &mut state, &ctx);
        let window = ctx.cancel_window.min_secs;
        let (id, create) = send(&chain, xcr(5), fee, window, 2);
        let change = write(&chain, &create, &mut state, &ctx);
        let split = crate::charge_split(floor, fee);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertCancellableSend {
                send, fee_burned, ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one send record");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(
            send.copilot_at_creation,
            Some(account_keypair(&CAROL).public_key())
        );
        let before = state.accounts[&alice].state.balance;

        let (copilot_pubkey, signed_id, sig) = sign_copilot_cancel(&chain, &CAROL, &id, &alice);
        let cancel = NodeRpcRequest::CopilotCancelSend {
            send_id: id,
            sender: alice,
            copilot_pubkey,
            sig,
        };
        let change = write(&chain, &cancel, &mut state, &ctx);
        assert!(change.fees.is_empty());
        let [
            WalRecord::UpsertCancellableSend {
                send,
                account_updates,
                ..
            },
            WalRecord::RecordSpentNullifiers { nullifiers },
        ] = change.records.as_slice()
        else {
            panic!("the cancelled send, then the co-pilot's id");
        };
        assert_eq!(send.status, CANCELLABLE_CANCELLED);
        assert_eq!(
            account_updates,
            &vec![(alice, before.checked_add(xcr(5)).unwrap())]
        );
        assert_eq!(nullifiers, &vec![signed_id]);
    }
}

/// Two sends to Bob that fall due at one seal: the second record's credit includes the first.
#[test]
fn two_sends_due_at_one_seal_credit_the_recipient_twice() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let bob = account_keypair(&BOB).address();
    let ctx = ctx(0, NOW);
    let mut state = with_accounts();
    let window = ctx.cancel_window.min_secs;
    for (amount, salt) in [(xcr(3), 1), (xcr(4), 2)] {
        write(
            &chain,
            &send(&chain, amount, crate::test_fee(&ctx), window, salt).1,
            &mut state,
            &ctx,
        );
    }
    let due = NOW + window + ctx.cancel_window.settle_grace_secs;
    let records =
        crate::cancellable_sends::settle_due(&state, ctx.cancel_window.settle_grace_secs, due);
    let credits: Vec<_> = records
        .iter()
        .map(|r| match r {
            WalRecord::UpsertCancellableSend {
                send,
                account_updates,
                ..
            } => {
                assert_eq!(send.status, CANCELLABLE_SETTLED);
                account_updates[0]
            }
            other => panic!("{other:?}"),
        })
        .collect();
    // The sends settle in id order; whichever comes first, the second builds on it.
    let totals: Vec<_> = credits.iter().map(|(_, b)| *b).collect();
    assert_eq!(totals.len(), 2);
    assert!(totals[0] == xcr(53) || totals[0] == xcr(54));
    assert_eq!(totals[1], xcr(57));
    assert!(credits.iter().all(|(a, _)| *a == bob));
    for record in records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(state.accounts[&bob].state.balance, xcr(57));
    assert!(
        crate::cancellable_sends::settle_due(&state, ctx.cancel_window.settle_grace_secs, due)
            .is_empty()
    );
}

#[test]
fn a3_high_07_settle_due_refunds_owner_state_bond_to_sender_conservatively() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let alice = account_keypair(&ALICE).address();
    let bob = account_keypair(&BOB).address();
    let ctx = ctx(0, NOW);
    let mut state = with_accounts();
    let window = ctx.cancel_window.min_secs;
    let (send_id, req) = send(&chain, xcr(3), crate::test_fee(&ctx), window, 77);
    write(&chain, &req, &mut state, &ctx);

    let bond_bits = 1_500_000u128;
    let alice_before_bond = state.accounts[&alice].state.balance;
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: alice,
            public_key: account_keypair(&ALICE).public_key(),
            state: AccountState::new(
                alice_before_bond
                    .checked_sub(Amount::from_bits(bond_bits))
                    .unwrap(),
                xcr(100),
            ),
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: send_id,
            owner: alice,
            locked_bond_bits: bond_bits,
        },
        true,
    );
    // Note: `locked_contracts_total_bits` already tracks `state_bonds_total_bits` (`set_state_bond_lock_mem`).
    let supply_before = state.accounts_total_bits + state.locked_contracts_total_bits;

    let due = NOW + window + ctx.cancel_window.settle_grace_secs;
    let records =
        crate::cancellable_sends::settle_due(&state, ctx.cancel_window.settle_grace_secs, due);
    for rec in records {
        state.apply_in_memory(rec, true);
    }
    assert_eq!(state.accounts[&bob].state.balance, xcr(53));
    assert_eq!(state.accounts[&alice].state.balance, alice_before_bond);
    assert_eq!(state.locked_state_bond(&send_id), 0);
    assert_eq!(state.state_bonds_total_bits, 0);
    assert_eq!(state.state_bond_lock_owner(&send_id), None);
    assert_eq!(
        state.accounts_total_bits + state.locked_contracts_total_bits,
        supply_before,
        "exact supply conservation on auto-settlement bond refund"
    );
}
