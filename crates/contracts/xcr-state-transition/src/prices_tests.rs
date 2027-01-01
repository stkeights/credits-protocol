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

//! The price operations as pure functions: a reporter's new report replaces its last in the
//! reference price the receipt quotes, and a local-currency payment pays the recipient the
//! coins the amount is worth at that price.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::fiat_indexed_pay::sign_local_currency_payment;
use xcr_contracts::keys::account_keypair;
use xcr_contracts::oracle_feeds::sign_price_report;
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, Reply, charge_split};

const NOW: u64 = 1_900_000_000;
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const FEED: &str = "USD";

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
        min_oracle_quorum: 1,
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

fn report(chain: &ChainDomain, seed: &[u8; 32], price_micros: u64, at: u64) -> NodeRpcRequest {
    let (reporter, reporter_pubkey, tx_id, signature_bytes) =
        sign_price_report(chain, seed, FEED, price_micros, at).unwrap();
    NodeRpcRequest::SubmitPriceReport {
        tx_id,
        reporter,
        reporter_pubkey,
        feed_id: FEED.to_owned(),
        price_micros,
        timestamp_unix: at,
        signature_bytes,
    }
}

#[allow(irrefutable_let_patterns)]
fn message(outcome: Outcome) -> String {
    let Outcome::Write(change) = outcome else {
        panic!("a report writes: {outcome:?}");
    };
    let Reply::Receipt { message, .. } = change.reply else {
        panic!("an accepted receipt");
    };
    message
}

#[test]
fn a_new_report_replaces_the_reporters_last_and_a_payment_uses_the_median() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let mut state = with_accounts(&[ALICE, BOB], xcr(200));
    let first = report(&chain, &ALICE, 1_800_000, NOW);
    assert!(message(run(&chain, &first, &mut state, &ctx)).contains("1.800000 (1 reporters)"));
    // Within a minute of the last report: refused.
    let soon = report(&chain, &ALICE, 2_000_000, NOW + 59);
    assert!(!accepted(&run(&chain, &soon, &mut state, &ctx)));
    // With < 3 active reporters, the circuit breaker does NOT lock the feed (`C-20`);
    // Alice can update cleanly after the 60s rate limit.
    let later = report(&chain, &ALICE, 2_000_000, NOW + 60);
    assert!(message(run(&chain, &later, &mut state, &ctx)).contains("2.000000 (1 reporters)"));

    // 8.00 at 2.000000 a coin is 4 XCR.
    let recipient = account_keypair(&BOB).address();
    let fee = crate::test_fee(&ctx);
    let (payer, payer_pubkey, tx_id, signature_bytes) =
        sign_local_currency_payment(&chain, &ALICE, &recipient, FEED, 800, xcr(5), fee, [9; 16])
            .unwrap();
    let pay = NodeRpcRequest::LocalCurrencyPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient,
        feed_id: FEED.to_owned(),
        fiat_cents: 800,
        max_xcr_spend: xcr(5),
        fee,
        salt: [9; 16],
        signature_bytes,
    };
    let Outcome::Write(change) = run(&chain, &pay, &mut state, &ctx) else {
        panic!("the payment writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    assert_eq!(state.accounts[&recipient].state.balance, xcr(204));
    let report_fee_1 = crate::weight_min_fee(&first, &ctx)
        .max(Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS));
    let report_fee_2 = crate::weight_min_fee(&later, &ctx)
        .max(Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS));
    let total_fees = report_fee_1
        .checked_add(report_fee_2)
        .unwrap()
        .checked_add(fee)
        .unwrap();
    assert_eq!(
        state.accounts[&payer].state.balance,
        xcr(196).checked_sub(total_fees).unwrap()
    );

    // Default quorum (7) rejects a feed with only 1 reporter.
    let strict_ctx = Ctx {
        min_oracle_quorum: xcr_contracts::oracle_feeds::MIN_ORACLE_QUORUM,
        ..ctx
    };
    let (sp, spk, stx, ssig) =
        sign_local_currency_payment(&chain, &ALICE, &recipient, FEED, 800, xcr(5), fee, [10; 16])
            .unwrap();
    let strict_pay = NodeRpcRequest::LocalCurrencyPayment {
        tx_id: stx,
        payer: sp,
        payer_pubkey: spk,
        recipient,
        feed_id: FEED.to_owned(),
        fiat_cents: 800,
        max_xcr_spend: xcr(5),
        fee,
        salt: [10; 16],
        signature_bytes: ssig,
    };
    assert!(!accepted(&run(
        &chain,
        &strict_pay,
        &mut state,
        &strict_ctx
    )));

    // STATE-08: u64::MAX / far-future squatting (> now_unix + 300) is rejected.
    let future_squat = report(&chain, &ALICE, 2_000_000, NOW + 301);
    assert!(!accepted(&run(&chain, &future_squat, &mut state, &ctx)));
    let max_squat = report(&chain, &ALICE, 2_000_000, u64::MAX);
    assert!(!accepted(&run(&chain, &max_squat, &mut state, &ctx)));

    let Some(Outcome::Answer(NodeRpcResponse::PoolsAndPricesSnapshot { feeds, .. })) =
        crate::execute(&chain, &NodeRpcRequest::GetPoolsAndPrices, &state, &ctx)
    else {
        panic!("a snapshot");
    };
    assert_eq!(feeds, vec![(FEED.to_owned(), 2_000_000, 1, NOW + 60)]);
}

#[test]
fn oracle_filters_stale_and_underfunded_reporters_enforces_past_skew_and_evicts_at_caps_h4() {
    use xcr_state::ledger_apply::{
        MAX_ACTIVE_PRICE_FEEDS, MAX_ORACLE_AGE_SECS, MAX_REPORTERS_PER_FEED,
    };

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let base_ctx = ctx(0);
    let mut state = with_accounts(&[ALICE, BOB], xcr(200));
    let alice_addr = account_keypair(&ALICE).address();

    // Past skew (> 300s before now_unix) is rejected.
    let too_old = report(&chain, &ALICE, 2_000_000, NOW - 301);
    assert!(!accepted(&run(&chain, &too_old, &mut state, &base_ctx)));

    // Alice and Bob report fresh prices (within 15% circuit breaker).
    assert!(accepted(&run(
        &chain,
        &report(&chain, &ALICE, 2_200_000, NOW),
        &mut state,
        &base_ctx
    )));
    assert!(accepted(&run(
        &chain,
        &report(&chain, &BOB, 2_000_000, NOW),
        &mut state,
        &base_ctx
    )));

    // Drain Alice below 100 XCR bond: Alice's report must no longer influence the median!
    state.accounts.get_mut(&alice_addr).unwrap().state.balance = xcr(50);
    let Some(Outcome::Answer(NodeRpcResponse::PoolsAndPricesSnapshot { feeds, .. })) =
        crate::execute(
            &chain,
            &NodeRpcRequest::GetPoolsAndPrices,
            &state,
            &base_ctx,
        )
    else {
        panic!("expected snapshot");
    };
    assert_eq!(feeds, vec![(FEED.to_owned(), 2_000_000, 1, NOW)]);

    // Advance clock > 24h: Bob's report is now stale, so LocalCurrencyPayment rejects.
    let stale_ctx = Ctx {
        now_unix: NOW + MAX_ORACLE_AGE_SECS + 1,
        ..base_ctx
    };
    let recipient = account_keypair(&BOB).address();
    let (payer, payer_pubkey, tx_id, signature_bytes) = sign_local_currency_payment(
        &chain,
        &BOB,
        &recipient,
        FEED,
        200,
        xcr(5),
        stale_ctx.min_fee,
        [1; 16],
    )
    .unwrap();
    let pay = NodeRpcRequest::LocalCurrencyPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient,
        feed_id: FEED.to_owned(),
        fiat_cents: 200,
        max_xcr_spend: xcr(5),
        fee: stale_ctx.min_fee,
        salt: [1; 16],
        signature_bytes,
    };
    assert!(!accepted(&run(&chain, &pay, &mut state, &stale_ctx)));

    // Fill FEED to MAX_REPORTERS_PER_FEED (256) with stale/underfunded reporters; a fresh
    // funded reporter (CAROL) can still report by evicting one stale/underfunded slot!
    let carol_seed = [0xC3; 32];
    let carol_kp = account_keypair(&carol_seed);
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: carol_kp.address(),
            public_key: carol_kp.public_key(),
            state: AccountState::new(xcr(200), xcr(200)),
        },
        true,
    );
    for idx in 0..MAX_REPORTERS_PER_FEED {
        let mut fake = [0u8; 32];
        fake[..2].copy_from_slice(&(idx as u16).to_le_bytes());
        let addr = xcr_primitives::Address::from_bytes(fake);
        state
            .price_feeds
            .entry(FEED.to_owned())
            .or_default()
            .insert(addr, (9_999_999, NOW));
    }
    state.recompute_state_tree();
    let fresh_ts = NOW + MAX_ORACLE_AGE_SECS + 10;
    let fresh_ctx = Ctx {
        now_unix: fresh_ts,
        ..base_ctx
    };
    let carol_report = report(&chain, &carol_seed, 3_000_000, fresh_ts);
    assert!(accepted(&run(
        &chain,
        &carol_report,
        &mut state,
        &fresh_ctx
    )));
    assert!(state.price_feeds[FEED].contains_key(&carol_kp.address()));

    // Verify incremental state_tree matches full recomputation after reporter eviction!
    let root_after_rep_evict = state.state_merkle_root();
    let mut recomputed = state.clone();
    recomputed.recompute_state_tree();
    assert_eq!(recomputed.state_merkle_root(), root_after_rep_evict);

    // Fill active feeds to MAX_ACTIVE_PRICE_FEEDS (64) with stale feeds; a fresh feed evicts one!
    for idx in 0..MAX_ACTIVE_PRICE_FEEDS {
        let fid = format!("F{idx:03}");
        if state.price_feeds.len() >= MAX_ACTIVE_PRICE_FEEDS {
            break;
        }
        state.price_feeds.entry(fid).or_default().insert(
            xcr_primitives::Address::from_bytes([idx as u8; 32]),
            (1_000_000, NOW),
        );
    }
    assert_eq!(state.price_feeds.len(), MAX_ACTIVE_PRICE_FEEDS);
    state.recompute_state_tree();
    let (rep, rpk, rtx, rsig) =
        sign_price_report(&chain, &carol_seed, "EUR", 2_500_000, fresh_ts).unwrap();
    let eur_req = NodeRpcRequest::SubmitPriceReport {
        tx_id: rtx,
        reporter: rep,
        reporter_pubkey: rpk,
        feed_id: "EUR".to_owned(),
        price_micros: 2_500_000,
        timestamp_unix: fresh_ts,
        signature_bytes: rsig,
    };
    assert!(accepted(&run(&chain, &eur_req, &mut state, &fresh_ctx)));
    assert!(state.price_feeds.contains_key("EUR"));
    assert_eq!(state.price_feeds.len(), MAX_ACTIVE_PRICE_FEEDS);

    // Verify incremental state_tree matches full recomputation after feed eviction!
    let root_after_feed_evict = state.state_merkle_root();
    let mut recomputed2 = state.clone();
    recomputed2.recompute_state_tree();
    assert_eq!(recomputed2.state_merkle_root(), root_after_feed_evict);
}

#[test]
fn c20_single_price_1_cannot_brick_feed_get_pools_respects_now_and_v3_deadline_enforced() {
    use xcr_contracts::fiat_indexed_pay::sign_local_currency_payment_v2;
    use xcr_state::ledger_apply::MAX_ORACLE_AGE_SECS;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let base_ctx = ctx(0);
    let carol = [0xC3; 32];
    let dave = [0xD4; 32];
    let mut state = with_accounts(&[ALICE, BOB, carol, dave], xcr(200));

    // 1. Single 100-XCR attacker submits `price_micros = 1` first on a brand-new feed.
    //    Because active reporters < 3, honest reporters MUST NOT be bricked!
    assert!(accepted(&run(
        &chain,
        &report(&chain, &ALICE, 1, NOW),
        &mut state,
        &base_ctx
    )));
    assert!(accepted(&run(
        &chain,
        &report(&chain, &BOB, 2_000_000, NOW),
        &mut state,
        &base_ctx
    )));
    assert!(accepted(&run(
        &chain,
        &report(&chain, &carol, 2_000_000, NOW),
        &mut state,
        &base_ctx
    )));
    // Now >= 3 active reporters exist (median = 2_000_000): a >15% spike IS rejected by circuit breaker!
    assert!(!accepted(&run(
        &chain,
        &report(&chain, &dave, 4_000_000, NOW),
        &mut state,
        &base_ctx
    )));
    // While a legitimate report within 15% succeeds!
    assert!(accepted(&run(
        &chain,
        &report(&chain, &dave, 2_100_000, NOW),
        &mut state,
        &base_ctx
    )));

    // 2. GetPoolsAndPrices filters expired reports against `ctx.now_unix` (`C-20`).
    let stale_ctx = Ctx {
        now_unix: NOW + MAX_ORACLE_AGE_SECS + 1,
        ..base_ctx
    };
    let Some(Outcome::Answer(NodeRpcResponse::PoolsAndPricesSnapshot { feeds, .. })) =
        crate::execute(
            &chain,
            &NodeRpcRequest::GetPoolsAndPrices,
            &state,
            &stale_ctx,
        )
    else {
        panic!("expected snapshot");
    };
    assert!(
        feeds.is_empty(),
        "stale oracle reports older than MAX_ORACLE_AGE_SECS must not appear in GetPoolsAndPrices"
    );

    // 3. LocalCurrencyPayment V3 deadline enforcement (`validate_deadline(ctx.now_unix)`).
    let recipient = account_keypair(&BOB).address();
    let fee = crate::test_fee(&base_ctx);
    let valid_deadline = NOW + 600;
    let salt_ok =
        crate::prices::encode_local_currency_salt_with_deadline(valid_deadline, [0x42; 8]);
    let v3_ok = sign_local_currency_payment_v2(
        &chain,
        &ALICE,
        &recipient,
        FEED,
        400,
        xcr(5),
        fee,
        valid_deadline,
        salt_ok,
    )
    .unwrap();
    // Expired V3 payment rejected via both direct API and wire RPC:
    let after_deadline = Ctx {
        now_unix: valid_deadline + 1,
        ..base_ctx
    };
    assert!(!accepted(&crate::prices::local_currency_payment_v3(
        &chain,
        &v3_ok,
        &state,
        &after_deadline
    )));
    let wire_v3 = NodeRpcRequest::LocalCurrencyPayment {
        tx_id: v3_ok.tx_id,
        payer: v3_ok.payer,
        payer_pubkey: v3_ok.payer_pubkey,
        recipient: v3_ok.recipient,
        feed_id: v3_ok.feed_id.clone(),
        fiat_cents: v3_ok.fiat_cents,
        max_xcr_spend: v3_ok.max_xcr_spend,
        fee: v3_ok.max_fee,
        salt: v3_ok.salt,
        signature_bytes: v3_ok.signature_bytes.clone(),
    };
    assert!(!accepted(&run(
        &chain,
        &wire_v3,
        &mut state,
        &after_deadline
    )));
    // Valid V3 payment before deadline succeeds on wire RPC (and on Mainnet!):
    let mainnet_ctx = Ctx {
        hybrid_accounts_only: true,
        min_oracle_quorum: 3,
        ..base_ctx
    };
    assert!(accepted(&run(&chain, &wire_v3, &mut state, &mainnet_ctx)));

    // Legacy deadline-less V2 payment is rejected on Mainnet (`hybrid_accounts_only = true`):
    let (p2, pk2, tx2, sig2) = sign_local_currency_payment(
        &chain,
        &ALICE,
        &recipient,
        FEED,
        400,
        xcr(5),
        fee,
        [0x55; 16],
    )
    .unwrap();
    let legacy_wire = NodeRpcRequest::LocalCurrencyPayment {
        tx_id: tx2,
        payer: p2,
        payer_pubkey: pk2,
        recipient,
        feed_id: FEED.to_owned(),
        fiat_cents: 400,
        max_xcr_spend: xcr(5),
        fee,
        salt: [0x55; 16],
        signature_bytes: sig2,
    };
    assert!(!accepted(&run(
        &chain,
        &legacy_wire,
        &mut state,
        &mainnet_ctx
    )));
}
