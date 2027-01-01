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

//! The best-price swap as a pure function: with no resting orders, a buy and a sell go to the
//! pool at its `x * y = k` price, and a minimum above what either offers is refused.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::amm_pools::{pool_swap_out, sign_pool_liquidity};
use xcr_contracts::keys::account_keypair;
use xcr_contracts::smart_order_router::sign_best_price_swap;
use xcr_contracts::tokens::TokenIssue;
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, charge_split};

const NOW: u64 = 1_900_000_000;
const ISSUER: [u8; 32] = [0x01; 32];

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

/// A token of `ISSUER`'s with a pool of 4 XCR and 400 units.
fn pooled(chain: &ChainDomain, ctx: &Ctx) -> (LedgerState, Hash32) {
    let mut state = with_accounts(&[ISSUER], xcr(10));
    let fee = crate::test_fee(ctx);
    let m = TokenIssue::sign_new(chain, &ISSUER, "TOK", 1_000, 0, fee, [3; 16]).unwrap();
    let issue = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply as u64,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        signature_bytes: m.signature_bytes,
    };
    assert!(accepted(&run(chain, &issue, &mut state, ctx)));
    let (provider, provider_pubkey, tx_id, signature_bytes) = sign_pool_liquidity(
        chain,
        &ISSUER,
        false,
        &m.asset_id,
        xcr(4),
        400,
        fee,
        [4; 16],
    )
    .unwrap();
    let add = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: m.asset_id,
        xcr_amount: xcr(4),
        asset_units_or_lp_shares: 400,
        fee,
        salt: [4; 16],
        signature_bytes,
    };
    assert!(accepted(&run(chain, &add, &mut state, ctx)));
    (state, m.asset_id)
}

fn swap(
    chain: &ChainDomain,
    asset_id: &Hash32,
    buy: bool,
    amount_in: u128,
    min_out: u128,
    fee: Amount,
    salt: u8,
) -> NodeRpcRequest {
    let (trader, trader_pubkey, tx_id, signature_bytes) = sign_best_price_swap(
        chain, &ISSUER, asset_id, buy, amount_in, min_out, fee, [salt; 16],
    )
    .unwrap();
    NodeRpcRequest::BestPriceSwap {
        tx_id,
        trader,
        trader_pubkey,
        asset_id: *asset_id,
        is_buy_asset: buy,
        amount_in_bits_or_units: amount_in,
        min_out_units_or_bits: min_out,
        fee,
        salt: [salt; 16],
        signature_bytes,
    }
}

#[test]
fn with_no_orders_a_swap_goes_to_the_pool_at_its_price() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let fee = crate::test_fee(&ctx);
    let (mut state, asset_id) = pooled(&chain, &ctx);
    let trader = account_keypair(&ISSUER).address();
    let dx = xcr(1).bits();
    let out = pool_swap_out(xcr(4).bits(), 400, dx).unwrap();

    assert!(!accepted(&run(
        &chain,
        &swap(&chain, &asset_id, true, dx, out + 1, fee, 1),
        &mut state,
        &ctx
    )));
    let units_before = state.asset_balances[&(trader, asset_id)];
    let Outcome::Write(change) = run(
        &chain,
        &swap(&chain, &asset_id, true, dx, out, fee, 2),
        &mut state,
        &ctx,
    ) else {
        panic!("a buy at the pool's price writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    assert_eq!(
        state.asset_balances[&(trader, asset_id)],
        units_before + u64::try_from(out).unwrap()
    );
    assert_eq!(state.liquidity_pools[&asset_id].reserve_xcr, xcr(5));

    let pool = state.liquidity_pools[&asset_id].clone();
    let back = pool_swap_out(pool.reserve_asset, pool.reserve_xcr.bits(), out).unwrap();
    let coins_before = state.accounts[&trader].state.balance;
    assert!(accepted(&run(
        &chain,
        &swap(&chain, &asset_id, false, out, back, fee, 3),
        &mut state,
        &ctx
    )));
    assert_eq!(
        state.accounts[&trader].state.balance,
        coins_before
            .checked_add(Amount::from_bits(back))
            .unwrap()
            .checked_sub(fee)
            .unwrap()
    );
}

#[test]
fn best_price_swap_splits_across_5_30_100_bps_tiers_and_conserves_supply_per_wal_record() {
    use xcr_contracts::amm_pools::{pool_key_for_tier, pool_swap_out_with_fee_bps};

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = crate::test_fee(&ctx);
    let mut state = with_accounts(&[ISSUER], xcr(500));
    state.circulating_supply = xcr(500);

    let m = TokenIssue::sign_new(&chain, &ISSUER, "TIER", 1_000_000, 0, fee, [9; 16]).unwrap();
    let issue = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply as u64,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        signature_bytes: m.signature_bytes,
    };
    assert!(accepted(&run(&chain, &issue, &mut state, &ctx)));
    let trader = account_keypair(&ISSUER).address();

    // Seed three tier pools (5, 30, 100 bps) with 20 XCR : 20,000 units each.
    for (idx, tier_bps) in [(1u8, 5u16), (2u8, 30u16), (3u8, 100u16)] {
        let key = pool_key_for_tier(&m.asset_id, tier_bps).unwrap();
        let salt = [30 + idx; 16];
        let (provider, provider_pubkey, tx_id, signature_bytes) =
            sign_pool_liquidity(&chain, &ISSUER, false, &key, xcr(20), 20_000, fee, salt).unwrap();
        let add = NodeRpcRequest::PoolLiquidity {
            is_remove: false,
            tx_id,
            provider,
            provider_pubkey,
            asset_id: key,
            xcr_amount: xcr(20),
            asset_units_or_lp_shares: 20_000,
            fee,
            salt,
            signature_bytes,
        };
        assert!(accepted(&run(&chain, &add, &mut state, &ctx)));
    }

    // Buy with 15 XCR: splitting across all 3 tier pools strictly outperforms any single tier pool!
    let dx_buy = xcr(15).bits();
    let single_best_buy = [5u16, 30, 100]
        .into_iter()
        .filter_map(|bps| pool_swap_out_with_fee_bps(xcr(20).bits(), 20_000, dx_buy, bps))
        .max()
        .unwrap();

    let buy_req = swap(
        &chain,
        &m.asset_id,
        true,
        dx_buy,
        single_best_buy + 1,
        fee,
        77,
    );
    let outcome = crate::execute(&chain, &buy_req, &state, &ctx).unwrap();
    let Outcome::Write(change) = outcome else {
        panic!("multi-tier split buy should outperform every single tier pool");
    };
    assert!(
        change.records.len() >= 2,
        "expected multi-leg split records"
    );
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);

    // Verify supply conservation after EVERY individual WAL record!
    let units_before = state.asset_balances[&(trader, m.asset_id)];
    for (leg_idx, rec) in change.records.iter().cloned().enumerate() {
        let accounted_before = state.total_live_accounted_bits();
        let supply_before = state.circulating_supply.bits();
        state.apply_in_memory(rec, true);
        let accounted_after = state.total_live_accounted_bits();
        let supply_after = state.circulating_supply.bits();
        if leg_idx == 0 {
            assert_eq!(accounted_before - accounted_after, fee.bits());
            assert_eq!(supply_before - supply_after, fs.burned.bits());
        } else {
            assert_eq!(accounted_after, accounted_before);
            assert_eq!(supply_after, supply_before);
        }
    }
    let bought_units = u128::from(state.asset_balances[&(trader, m.asset_id)] - units_before);
    assert!(bought_units > single_best_buy);

    // Verify full tree recomputation matches incremental state root.
    let inc_root = state.state_merkle_root();
    let mut recomputed = state.clone();
    recomputed.recompute_state_tree();
    assert_eq!(recomputed.state_merkle_root(), inc_root);

    // Sell 15,000 units back across the tier pools and check per-record supply conservation too.
    let single_best_sell = [5u16, 30, 100]
        .into_iter()
        .filter_map(|bps| {
            let p = &state.liquidity_pools[&pool_key_for_tier(&m.asset_id, bps).unwrap()];
            pool_swap_out_with_fee_bps(p.reserve_asset, p.reserve_xcr.bits(), 15_000, bps)
        })
        .max()
        .unwrap();
    let sell_req = swap(
        &chain,
        &m.asset_id,
        false,
        15_000,
        single_best_sell + 1,
        fee,
        78,
    );
    let Outcome::Write(sell_change) = crate::execute(&chain, &sell_req, &state, &ctx).unwrap()
    else {
        panic!("multi-tier split sell should outperform every single tier pool");
    };
    assert!(sell_change.records.len() >= 2);
    for (leg_idx, rec) in sell_change.records.iter().cloned().enumerate() {
        let accounted_before = state.total_live_accounted_bits();
        state.apply_in_memory(rec, true);
        let accounted_after = state.total_live_accounted_bits();
        if leg_idx == 0 {
            assert_eq!(accounted_before - accounted_after, fee.bits());
        } else {
            assert_eq!(accounted_after, accounted_before);
        }
    }
}

#[test]
fn router_prefers_cheaper_orderbook_on_unit_tie_and_prechecks_daily_limit_for_multi_leg() {
    use xcr_contracts::amm_pools::pool_key_for_tier;
    use xcr_state::StoredOrder;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = crate::test_fee(&ctx);
    let (mut state, asset_id) = pooled(&chain, &ctx);
    let trader = account_keypair(&ISSUER).address();

    // For dx = 1 XCR into 4 XCR : 400 pool, pool offers `amm_out` units for the full 1 XCR.
    let dx = xcr(1).bits();
    let amm_out = pool_swap_out(xcr(4).bits(), 400, dx).unwrap();
    assert!(amm_out > 0);
    // Resting ask sells the exact same `amm_out` units for half the XCR!
    let ask_price = (dx / 2) / amm_out;
    assert!(ask_price > 0 && ask_price * amm_out < dx);
    let ask_id = Hash32::from_bytes([0xEE; 32]);
    state.book_orders.insert(
        ask_id,
        StoredOrder {
            order_id: ask_id,
            seq_priority: 1,
            maker: trader,
            asset_id,
            is_sell_asset: true,
            remaining_units: u64::try_from(amm_out).unwrap(),
            price_bits_per_unit: ask_price,
            escrowed_xcr: Amount::ZERO,
            closed: false,
        },
    );
    state.recompute_state_tree();

    let bal_before = state.accounts[&trader].state.balance;
    let req = swap(&chain, &asset_id, true, dx, amm_out, fee, 88);
    let Outcome::Write(change) = run(&chain, &req, &mut state, &ctx) else {
        panic!("expected swap via cheaper orderbook");
    };
    let crate::Reply::Receipt { message, .. } = change.reply else {
        panic!("expected receipt");
    };
    assert!(
        message.contains("via order book"),
        "expected order book on equal units with lower spend, got: {message}"
    );
    // Maker == trader so only the fee was burned; crucially the order closed and the pool was untouched!
    assert!(!state.book_orders.contains_key(&ask_id));
    assert_eq!(state.liquidity_pools[&asset_id].reserve_xcr, xcr(4));
    assert_eq!(
        state.accounts[&trader].state.balance,
        bal_before.checked_sub(fee).unwrap()
    );

    // Pre-check daily_limit before emitting multi-leg AMM split records:
    // Seed a 5bps + 30bps pool so a 15 XCR buy wants 2 legs, then cap trader's daily_limit to 5 XCR.
    let mut state2 = with_accounts(&[ISSUER], xcr(200));
    let m = TokenIssue::sign_new(&chain, &ISSUER, "CAP", 1_000_000, 0, fee, [42; 16]).unwrap();
    assert!(accepted(&run(
        &chain,
        &NodeRpcRequest::IssueToken {
            asset_id: m.asset_id,
            issuer: m.issuer,
            issuer_pubkey: m.issuer_pubkey,
            ticker: m.ticker,
            total_supply: m.total_supply as u64,
            decimals: m.decimals,
            fee: m.fee,
            salt: m.salt,
            signature_bytes: m.signature_bytes,
        },
        &mut state2,
        &ctx
    )));
    for (idx, bps) in [(1u8, 5u16), (2u8, 30u16)] {
        let key = pool_key_for_tier(&m.asset_id, bps).unwrap();
        let (provider, provider_pubkey, tx_id, signature_bytes) = sign_pool_liquidity(
            &chain,
            &ISSUER,
            false,
            &key,
            xcr(20),
            20_000,
            fee,
            [50 + idx; 16],
        )
        .unwrap();
        assert!(accepted(&run(
            &chain,
            &NodeRpcRequest::PoolLiquidity {
                is_remove: false,
                tx_id,
                provider,
                provider_pubkey,
                asset_id: key,
                xcr_amount: xcr(20),
                asset_units_or_lp_shares: 20_000,
                fee,
                salt: [50 + idx; 16],
                signature_bytes,
            },
            &mut state2,
            &ctx
        )));
    }
    state2.accounts.get_mut(&trader).unwrap().state.daily_limit = xcr(5);
    let blocked = swap(&chain, &m.asset_id, true, xcr(15).bits(), 1, fee, 89);
    let outcome = crate::execute(&chain, &blocked, &state2, &ctx).unwrap();
    assert!(
        !accepted(&outcome),
        "multi-leg buy exceeding daily_limit must be rejected upfront without emitting partial legs"
    );
}
