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

//! Unit tests for `IFR-18` bounded on-chain pull subscriptions (`RecurringMandate`).

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::account_keypair;
use xcr_contracts::recurring_mandates::{
    MANDATE_DEPOSIT_BOND_BITS, sign_create_mandate, sign_pull_mandate, sign_undo_or_cancel_mandate,
};
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, charge_split, operation_weight_units};

const START_UNIX: u64 = 1_900_000_000;
const PAYER_SEED: [u8; 32] = [0x61; 32];
const PAYEE_SEED: [u8; 32] = [0x62; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn ctx_at(now_unix: u64, legacy_supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
    }
}

fn setup_ledger(payer_bal: Amount, payee_bal: Amount) -> LedgerState {
    let mut state = LedgerState::new();
    let total = payer_bal.checked_add(payee_bal).unwrap();
    state.circulating_supply = total;
    for (seed, bal) in [(PAYER_SEED, payer_bal), (PAYEE_SEED, payee_bal)] {
        let kp = account_keypair(&seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(bal, xcr(1_000)),
            },
            true,
        );
    }
    state
}

fn apply_and_verify_conservation(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &mut LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let outcome = crate::execute(chain, req, state, ctx).expect("handled mandate request");
    if let Outcome::Write(change) = &outcome {
        let expected_fee: u128 = change
            .fees
            .iter()
            .map(|fs| fs.burned.bits() + fs.unburned().bits())
            .sum();
        let before_accounted = state.total_live_accounted_bits();
        for rec in &change.records {
            // WAL roundtrip check on every emitted record.
            let raw = rec.to_tagged_bytes();
            let decoded = WalRecord::from_tagged_bytes(&raw).expect("valid WAL record");
            assert_eq!(&decoded, rec);
            state.apply_in_memory(decoded, true);
        }
        let after_accounted = state.total_live_accounted_bits();
        assert_eq!(before_accounted - after_accounted, expected_fee);

        // Full tree recomputation must match incremental state root and locked totals.
        let inc_root = state.state_merkle_root();
        let inc_locked = state.locked_contracts_total_bits;
        let mut rebuilt = state.clone();
        rebuilt.recompute_state_tree();
        assert_eq!(rebuilt.state_merkle_root(), inc_root);
        assert_eq!(rebuilt.locked_contracts_total_bits, inc_locked);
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

#[test]
fn recurring_mandate_full_lifecycle_pull_duplicate_reject_undo_settle_and_zero_balance_cancel() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let c0 = ctx_at(START_UNIX, 0);
    let fee = crate::test_fee(&c0);
    let bond = Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS);
    let period_secs = 30 * 86_400;
    let undo_secs = 86_400; // 24h undo window
    let cap = xcr(10);

    let payer_addr = account_keypair(&PAYER_SEED).address();
    let payee_addr = account_keypair(&PAYEE_SEED).address();
    let mut state = setup_ledger(xcr(25), xcr(1));

    // 1. Create mandate with 10 XCR/30d cap and 24h undo window.
    let (terms, mandate_id, create_sig) = sign_create_mandate(
        &chain,
        &PAYER_SEED,
        &payee_addr,
        cap,
        period_secs,
        START_UNIX + 365 * 86_400,
        undo_secs,
        fee,
        [1; 16],
    )
    .unwrap();
    let create_req = NodeRpcRequest::CreateRecurringMandate {
        mandate_id,
        payer: terms.payer,
        payer_pubkey: terms.payer_pubkey,
        payee: terms.payee,
        max_amount_per_period: terms.max_amount_per_period,
        period_secs: terms.period_secs,
        expires_unix: terms.expires_unix,
        undo_window_secs: terms.undo_window_secs,
        fee: terms.fee,
        salt: terms.salt,
        signature_bytes: create_sig,
    };
    assert!(accepted(&apply_and_verify_conservation(
        &chain,
        &create_req,
        &mut state,
        &c0
    )));
    assert_eq!(state.locked_contracts_total_bits, bond.bits());
    assert!(state.recurring_mandates[&mandate_id].leaf_hash().is_some());

    // 2. Pull period 0 (10 XCR): held in escrow for 24h.
    let (_, payee_pk, pull0_id, pull0_sig) =
        sign_pull_mandate(&chain, &PAYEE_SEED, &mandate_id, cap, fee, [2; 16]);
    let pull0_req = NodeRpcRequest::PullRecurringMandate {
        pull_id: pull0_id,
        mandate_id,
        payee: payee_addr,
        payee_pubkey: payee_pk,
        amount: cap,
        fee,
        salt: [2; 16],
        signature_bytes: pull0_sig,
    };
    assert!(accepted(&apply_and_verify_conservation(
        &chain, &pull0_req, &mut state, &c0
    )));
    assert_eq!(state.locked_contracts_total_bits, bond.bits() + cap.bits());

    // 3. Reject duplicate same-period pull (even for 1 bit).
    let (_, _, dup_id, dup_sig) = sign_pull_mandate(
        &chain,
        &PAYEE_SEED,
        &mandate_id,
        Amount::from_bits(1),
        fee,
        [3; 16],
    );
    let dup_req = NodeRpcRequest::PullRecurringMandate {
        pull_id: dup_id,
        mandate_id,
        payee: payee_addr,
        payee_pubkey: payee_pk,
        amount: Amount::from_bits(1),
        fee,
        salt: [3; 16],
        signature_bytes: dup_sig,
    };
    assert!(!accepted(&apply_and_verify_conservation(
        &chain, &dup_req, &mut state, &c0
    )));

    // 4. Undo within 24h window (`t = START_UNIX + 3600`): refunds 10 XCR - fee to payer, and
    // blocks payee from re-pulling period 0!
    let c_1h = ctx_at(START_UNIX + 3_600, 0);
    let (_, payer_pk, undo_id, undo_sig) =
        sign_undo_or_cancel_mandate(&chain, &PAYER_SEED, &mandate_id, false, fee, [4; 16]);
    let undo_req = NodeRpcRequest::UndoOrCancelRecurringMandate {
        tx_id: undo_id,
        mandate_id,
        is_cancel: false,
        payer: payer_addr,
        payer_pubkey: payer_pk,
        fee,
        salt: [4; 16],
        signature_bytes: undo_sig,
    };
    assert!(
        operation_weight_units(&undo_req, 5_500) > 1,
        "non-cancel undo keeps standard byte weight"
    );
    assert!(accepted(&apply_and_verify_conservation(
        &chain, &undo_req, &mut state, &c_1h
    )));
    assert_eq!(state.locked_contracts_total_bits, bond.bits());
    assert!(
        state.recurring_mandates[&mandate_id]
            .escrowed_pull
            .is_none()
    );

    // Payee still cannot re-pull period 0 after payer undid it.
    let (_, _, repull_id, repull_sig) =
        sign_pull_mandate(&chain, &PAYEE_SEED, &mandate_id, cap, fee, [5; 16]);
    let repull_req = NodeRpcRequest::PullRecurringMandate {
        pull_id: repull_id,
        mandate_id,
        payee: payee_addr,
        payee_pubkey: payee_pk,
        amount: cap,
        fee,
        salt: [5; 16],
        signature_bytes: repull_sig,
    };
    assert!(!accepted(&apply_and_verify_conservation(
        &chain,
        &repull_req,
        &mut state,
        &c_1h
    )));

    // 5. Advance to period 1 (`START_UNIX + period_secs`), pull 10 XCR, then settle matured escrow
    // after 24h via `amount == Amount::ZERO`.
    let c_p1 = ctx_at(START_UNIX + period_secs, 0);
    let (_, _, pull1_id, pull1_sig) =
        sign_pull_mandate(&chain, &PAYEE_SEED, &mandate_id, cap, fee, [6; 16]);
    let pull1_req = NodeRpcRequest::PullRecurringMandate {
        pull_id: pull1_id,
        mandate_id,
        payee: payee_addr,
        payee_pubkey: payee_pk,
        amount: cap,
        fee,
        salt: [6; 16],
        signature_bytes: pull1_sig,
    };
    assert!(accepted(&apply_and_verify_conservation(
        &chain, &pull1_req, &mut state, &c_p1
    )));

    // Undo after 24h maturation is rejected.
    let c_p1_matured = ctx_at(START_UNIX + period_secs + undo_secs, 0);
    let (_, _, late_undo_id, late_undo_sig) =
        sign_undo_or_cancel_mandate(&chain, &PAYER_SEED, &mandate_id, false, fee, [7; 16]);
    let late_undo_req = NodeRpcRequest::UndoOrCancelRecurringMandate {
        tx_id: late_undo_id,
        mandate_id,
        is_cancel: false,
        payer: payer_addr,
        payer_pubkey: payer_pk,
        fee,
        salt: [7; 16],
        signature_bytes: late_undo_sig,
    };
    assert!(!accepted(&apply_and_verify_conservation(
        &chain,
        &late_undo_req,
        &mut state,
        &c_p1_matured
    )));

    // Settle matured escrow (`amount == Amount::ZERO`) credits 10 XCR - fee to payee!
    let payee_before_settle = state.accounts[&payee_addr].state.balance;
    let (_, _, settle_id, settle_sig) =
        sign_pull_mandate(&chain, &PAYEE_SEED, &mandate_id, Amount::ZERO, fee, [8; 16]);
    let settle_req = NodeRpcRequest::PullRecurringMandate {
        pull_id: settle_id,
        mandate_id,
        payee: payee_addr,
        payee_pubkey: payee_pk,
        amount: Amount::ZERO,
        fee,
        salt: [8; 16],
        signature_bytes: settle_sig,
    };
    assert!(accepted(&apply_and_verify_conservation(
        &chain,
        &settle_req,
        &mut state,
        &c_p1_matured
    )));
    assert_eq!(
        state.accounts[&payee_addr].state.balance,
        payee_before_settle
            .checked_add(cap)
            .unwrap()
            .checked_sub(fee)
            .unwrap()
    );

    // Query `GetRecurringMandates` for both payer and payee.
    let list_out = crate::execute(
        &chain,
        &NodeRpcRequest::GetRecurringMandates {
            address: payer_addr,
        },
        &state,
        &c_p1_matured,
    )
    .unwrap();
    let Outcome::Answer(NodeRpcResponse::RecurringMandateList { mandates, .. }) = list_out else {
        panic!("expected RecurringMandateList");
    };
    assert_eq!(mandates.len(), 1);
    assert_eq!(mandates[0].0, mandate_id);
    assert_eq!(mandates[0].8, Some(1));
    assert!(!mandates[0].10);

    // 6. Drain payer's liquid balance to ZERO, then cancel mandate: succeeds in 1-RTT using the
    // refunded 0.10 XCR bond and weighs 1 state-freeing unit!
    let remaining_payer = state.accounts[&payer_addr].state.balance;
    state.apply_in_memory(
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::ZERO,
            worker_fees: Amount::ZERO,
            burned_fees: remaining_payer,
            payouts: Vec::new(),
        },
        true,
    );
    let mut drained_pstate = state.accounts[&payer_addr].state.clone();
    drained_pstate.balance = Amount::ZERO;
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: payer_addr,
            public_key: payer_pk,
            state: drained_pstate,
        },
        true,
    );
    assert_eq!(state.accounts[&payer_addr].state.balance, Amount::ZERO);

    let (_, _, cancel_id, cancel_sig) =
        sign_undo_or_cancel_mandate(&chain, &PAYER_SEED, &mandate_id, true, fee, [9; 16]);
    let cancel_req = NodeRpcRequest::UndoOrCancelRecurringMandate {
        tx_id: cancel_id,
        mandate_id,
        is_cancel: true,
        payer: payer_addr,
        payer_pubkey: payer_pk,
        fee,
        salt: [9; 16],
        signature_bytes: cancel_sig,
    };
    assert_eq!(operation_weight_units(&cancel_req, 5_600), 1);
    let fs = charge_split(c_p1_matured.legacy_supply_floor_bps, fee);
    let Outcome::Write(cancel_change) =
        apply_and_verify_conservation(&chain, &cancel_req, &mut state, &c_p1_matured)
    else {
        panic!("zero-balance payer must be able to cancel using refunded bond");
    };
    assert_eq!(cancel_change.fees, vec![fs]);
    assert_eq!(
        state.accounts[&payer_addr].state.balance,
        bond.checked_sub(fee).unwrap()
    );
    assert_eq!(state.locked_contracts_total_bits, 0);
    assert!(state.recurring_mandates[&mandate_id].closed);
    assert!(state.recurring_mandates[&mandate_id].leaf_hash().is_none());
}

#[test]
fn zero_undo_window_mandate_lets_zero_balance_payee_pull_immediately() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let c0 = ctx_at(START_UNIX, 5_000);
    let fee = crate::test_fee(&c0);
    let payee_addr = account_keypair(&PAYEE_SEED).address();
    let mut state = setup_ledger(xcr(10), Amount::ZERO);

    let (terms, mandate_id, create_sig) = sign_create_mandate(
        &chain,
        &PAYER_SEED,
        &payee_addr,
        xcr(5),
        86_400,
        START_UNIX + 30 * 86_400,
        0,
        fee,
        [11; 16],
    )
    .unwrap();
    let create_req = NodeRpcRequest::CreateRecurringMandate {
        mandate_id,
        payer: terms.payer,
        payer_pubkey: terms.payer_pubkey,
        payee: terms.payee,
        max_amount_per_period: terms.max_amount_per_period,
        period_secs: terms.period_secs,
        expires_unix: terms.expires_unix,
        undo_window_secs: 0,
        fee,
        salt: terms.salt,
        signature_bytes: create_sig,
    };
    assert!(accepted(&apply_and_verify_conservation(
        &chain,
        &create_req,
        &mut state,
        &c0
    )));

    let (_, payee_pk, pull_id, pull_sig) =
        sign_pull_mandate(&chain, &PAYEE_SEED, &mandate_id, xcr(5), fee, [12; 16]);
    let pull_req = NodeRpcRequest::PullRecurringMandate {
        pull_id,
        mandate_id,
        payee: payee_addr,
        payee_pubkey: payee_pk,
        amount: xcr(5),
        fee,
        salt: [12; 16],
        signature_bytes: pull_sig,
    };
    assert!(accepted(&apply_and_verify_conservation(
        &chain, &pull_req, &mut state, &c0
    )));
    assert_eq!(
        state.accounts[&payee_addr].state.balance,
        xcr(5).checked_sub(fee).unwrap()
    );
}

#[test]
fn w1e_md09_recurring_mandates_enforce_daily_limit_on_net_fee_debits() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let c0 = ctx_at(START_UNIX, 0);
    let fee = crate::test_fee(&c0);
    let tiny_limit = Amount::from_bits(fee.bits() / 2);
    let period_secs = 30 * 86_400;
    let undo_secs = 86_400;

    let payer_kp = account_keypair(&PAYER_SEED);
    let payee_kp = account_keypair(&PAYEE_SEED);
    let payer_addr = payer_kp.address();
    let payee_addr = payee_kp.address();

    let mut state = LedgerState::new();
    let bal = xcr(50);
    state.circulating_supply = bal.checked_add(bal).unwrap();
    // Payer starts with generous daily_limit to create mandate, payee has `tiny_limit < fee`.
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: payer_addr,
            public_key: payer_kp.public_key(),
            state: AccountState::new(bal, xcr(100)),
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: payee_addr,
            public_key: payee_kp.public_key(),
            state: AccountState::new(bal, tiny_limit),
        },
        true,
    );

    let (terms, mandate_id, create_sig) = sign_create_mandate(
        &chain,
        &PAYER_SEED,
        &payee_addr,
        xcr(10),
        period_secs,
        START_UNIX + 365 * 86_400,
        undo_secs,
        fee,
        [0x51; 16],
    )
    .unwrap();
    let create_req = NodeRpcRequest::CreateRecurringMandate {
        mandate_id,
        payer: terms.payer,
        payer_pubkey: terms.payer_pubkey,
        payee: terms.payee,
        max_amount_per_period: terms.max_amount_per_period,
        period_secs: terms.period_secs,
        expires_unix: terms.expires_unix,
        undo_window_secs: terms.undo_window_secs,
        fee: terms.fee,
        salt: terms.salt,
        signature_bytes: create_sig,
    };
    assert!(accepted(&apply_and_verify_conservation(
        &chain,
        &create_req,
        &mut state,
        &c0
    )));

    // 1. `pull` with `undo_window_secs > 0`: `immediate_credit == 0`, so net fee debit is `fee > tiny_limit` -> REJECTED!
    let tiny_pull = Amount::from_bits(1);
    let (_, payee_pk, pull_id, pull_sig) =
        sign_pull_mandate(&chain, &PAYEE_SEED, &mandate_id, tiny_pull, fee, [0x52; 16]);
    let pull_req = NodeRpcRequest::PullRecurringMandate {
        pull_id,
        mandate_id,
        payee: payee_addr,
        payee_pubkey: payee_pk,
        amount: tiny_pull,
        fee,
        salt: [0x52; 16],
        signature_bytes: pull_sig,
    };
    assert!(matches!(
        crate::execute(&chain, &pull_req, &state, &c0).unwrap(),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ref message,
            ..
        }) if message.contains("daily limit")
    ));

    // Raise payee daily_limit temporarily so the 1-bit escrowed pull succeeds.
    state
        .accounts
        .get_mut(&payee_addr)
        .unwrap()
        .state
        .daily_limit = xcr(10);
    state.recompute_state_tree();
    assert!(accepted(&apply_and_verify_conservation(
        &chain, &pull_req, &mut state, &c0
    )));

    // 2. `pull` with `amount == 0` releasing matured 1-bit `prev`: `fee - 1 > tiny_limit` -> REJECTED!
    state
        .accounts
        .get_mut(&payee_addr)
        .unwrap()
        .state
        .daily_limit = tiny_limit;
    let c_matured = ctx_at(START_UNIX + undo_secs, 0);
    let (_, _, rel_id, rel_sig) = sign_pull_mandate(
        &chain,
        &PAYEE_SEED,
        &mandate_id,
        Amount::ZERO,
        fee,
        [0x53; 16],
    );
    let rel_req = NodeRpcRequest::PullRecurringMandate {
        pull_id: rel_id,
        mandate_id,
        payee: payee_addr,
        payee_pubkey: payee_pk,
        amount: Amount::ZERO,
        fee,
        salt: [0x53; 16],
        signature_bytes: rel_sig,
    };
    assert!(matches!(
        crate::execute(&chain, &rel_req, &state, &c_matured).unwrap(),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ref message,
            ..
        }) if message.contains("daily limit")
    ));

    // 3. `undo_or_cancel` (`is_cancel = false`) undoing 1-bit pull: `fee - 1 > payer.daily_limit` -> REJECTED!
    state
        .accounts
        .get_mut(&payer_addr)
        .unwrap()
        .state
        .daily_limit = tiny_limit;
    let c_in_undo = ctx_at(START_UNIX + 60, 0);
    let (_, payer_pk, undo_id, undo_sig) =
        sign_undo_or_cancel_mandate(&chain, &PAYER_SEED, &mandate_id, false, fee, [0x54; 16]);
    let undo_req = NodeRpcRequest::UndoOrCancelRecurringMandate {
        tx_id: undo_id,
        mandate_id,
        is_cancel: false,
        payer: payer_addr,
        payer_pubkey: payer_pk,
        fee,
        salt: [0x54; 16],
        signature_bytes: undo_sig,
    };
    assert!(matches!(
        crate::execute(&chain, &undo_req, &state, &c_in_undo).unwrap(),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ref message,
            ..
        }) if message.contains("daily limit")
    ));

    // 4. `undo_or_cancel` (`is_cancel = true`) where `cancel_fee > payer_refund` (bond) and
    //    `cancel_fee - payer_refund > payer.daily_limit` -> REJECTED!
    let huge_cancel_fee = Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS + fee.bits());
    let (_, _, cancel_id, cancel_sig) = sign_undo_or_cancel_mandate(
        &chain,
        &PAYER_SEED,
        &mandate_id,
        true,
        huge_cancel_fee,
        [0x55; 16],
    );
    let cancel_req = NodeRpcRequest::UndoOrCancelRecurringMandate {
        tx_id: cancel_id,
        mandate_id,
        is_cancel: true,
        payer: payer_addr,
        payer_pubkey: payer_pk,
        fee: huge_cancel_fee,
        salt: [0x55; 16],
        signature_bytes: cancel_sig,
    };
    assert!(matches!(
        crate::execute(&chain, &cancel_req, &state, &c_matured).unwrap(),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ref message,
            ..
        }) if message.contains("daily limit")
    ));
}
