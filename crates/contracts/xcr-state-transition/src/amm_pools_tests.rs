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

//! The liquidity pool operation as a pure function: a first deposit mints the geometric mean
//! of what it adds in LP shares, burning every share takes the reserves back out, and each
//! side pays the network's fee split by the supply rule.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::amm_pools::{isqrt_u128, sign_pool_liquidity};
use xcr_contracts::keys::account_keypair;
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

fn liquidity(
    chain: &ChainDomain,
    is_remove: bool,
    asset_id: &Hash32,
    xcr_amount: Amount,
    units_or_shares: u64,
    fee: Amount,
) -> NodeRpcRequest {
    let salt = [u8::from(is_remove); 16];
    let (provider, provider_pubkey, tx_id, signature_bytes) = sign_pool_liquidity(
        chain,
        &ISSUER,
        is_remove,
        asset_id,
        xcr_amount,
        units_or_shares,
        fee,
        salt,
    )
    .unwrap();
    NodeRpcRequest::PoolLiquidity {
        is_remove,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: *asset_id,
        xcr_amount,
        asset_units_or_lp_shares: units_or_shares,
        fee,
        salt,
        signature_bytes,
    }
}

#[test]
fn a_pool_mints_the_geometric_mean_and_gives_the_reserves_back() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let fee = crate::test_fee(&ctx);
    let mut state = with_accounts(&[ISSUER], xcr(10));
    let m = TokenIssue::sign_new(&chain, &ISSUER, "TOK", 1_000, 0, fee, [3; 16]).unwrap();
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
    let provider = account_keypair(&ISSUER).address();
    let before = state.accounts[&provider].state.balance;

    let add = liquidity(&chain, false, &m.asset_id, xcr(2), 400, fee);
    let Outcome::Write(change) = run(&chain, &add, &mut state, &ctx) else {
        panic!("a deposit writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    let gross = isqrt_u128(xcr(2).bits() * 400);
    let minted = gross - crate::amm_pools::MINIMUM_LIQUIDITY;
    assert_eq!(
        state.amm_lp_shares[&(provider, m.asset_id)],
        u128::from(minted)
    );
    assert_eq!(state.asset_balances[&(provider, m.asset_id)], 600);

    let out_units = ((400u128 * u128::from(minted)) / u128::from(gross)) as u64;
    let out_xcr_bits = (xcr(2).bits() * u128::from(minted)) / u128::from(gross);
    let locked_xcr = Amount::from_bits(xcr(2).bits() - out_xcr_bits);
    let remove = liquidity(&chain, true, &m.asset_id, Amount::ZERO, minted, fee);
    assert!(accepted(&run(&chain, &remove, &mut state, &ctx)));
    assert_eq!(
        state.asset_balances[&(provider, m.asset_id)],
        600 + out_units
    );
    let two_fees = fee.checked_add(fee).unwrap();
    assert_eq!(
        state.accounts[&provider].state.balance,
        before
            .checked_sub(two_fees)
            .unwrap()
            .checked_sub(locked_xcr)
            .unwrap()
    );
}

#[test]
fn amm_locks_minimum_liquidity_debits_proportionally_and_rejects_dust_drain_state_06() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = crate::test_fee(&ctx);
    let mut state = with_accounts(&[ISSUER], xcr(100));
    let m = TokenIssue::sign_new(&chain, &ISSUER, "AMM", 1_000_000, 0, fee, [4; 16]).unwrap();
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
    let provider = account_keypair(&ISSUER).address();

    // 1. Initial deposit too small to cover MINIMUM_LIQUIDITY (1,000) is rejected.
    let tiny = liquidity(&chain, false, &m.asset_id, Amount::from_bits(10), 10, fee);
    assert!(!accepted(&run(&chain, &tiny, &mut state, &ctx)));

    // 2. Valid initial deposit locks 1,000 dead shares at zero address.
    let init = liquidity(&chain, false, &m.asset_id, xcr(10), 10_000, fee);
    assert!(accepted(&run(&chain, &init, &mut state, &ctx)));
    let zero_addr = xcr_primitives::Address::from_bytes([0u8; 32]);
    assert_eq!(state.amm_lp_shares[&(zero_addr, m.asset_id)], 1_000);

    // 3. Subsequent lopsided deposit (offering 50 XCR for 1,000 units when ratio is 10 XCR : 10,000)
    // debits ONLY proportional XCR (~1 XCR), NOT the excess 49 XCR!
    let bal_before_second = state.accounts[&provider].state.balance;
    let salt = [7u8; 16];
    let (_, provider_pubkey, tx_id, signature_bytes) = sign_pool_liquidity(
        &chain,
        &ISSUER,
        false,
        &m.asset_id,
        xcr(50),
        1_000,
        fee,
        salt,
    )
    .unwrap();
    let second = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: m.asset_id,
        xcr_amount: xcr(50),
        asset_units_or_lp_shares: 1_000,
        fee,
        salt,
        signature_bytes,
    };
    assert!(accepted(&run(&chain, &second, &mut state, &ctx)));
    let bal_after_second = state.accounts[&provider].state.balance;
    let spent = bal_before_second.checked_sub(bal_after_second).unwrap();
    // Should spend 1 XCR + fee, nowhere near 50 XCR!
    assert!(
        spent
            <= xcr(1)
                .checked_add(fee)
                .unwrap()
                .checked_add(Amount::from_bits(10))
                .unwrap()
    );

    // 4. Dust withdrawal burning 1 LP share (yielding 0 token units) is rejected.
    let dust_withdraw = liquidity(&chain, true, &m.asset_id, Amount::ZERO, 1, fee);
    assert!(!accepted(&run(&chain, &dust_withdraw, &mut state, &ctx)));
}

#[test]
fn canonical_5_30_100_bps_tier_pools_debit_base_asset_and_report_tickers() {
    use xcr_contracts::amm_pools::pool_key_for_tier;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = crate::test_fee(&ctx);
    let mut state = with_accounts(&[ISSUER], xcr(100));
    let m = TokenIssue::sign_new(&chain, &ISSUER, "USDX", 100_000, 0, fee, [8; 16]).unwrap();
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
    let provider = account_keypair(&ISSUER).address();

    let k5 = pool_key_for_tier(&m.asset_id, 5).unwrap();
    let k30 = pool_key_for_tier(&m.asset_id, 30).unwrap();
    let k100 = pool_key_for_tier(&m.asset_id, 100).unwrap();

    // Deposit into 5 bps, 30 bps, and 100 bps pools of the same base token.
    for (idx, key) in [(1u8, k5), (2u8, k30), (3u8, k100)] {
        let salt = [idx + 20; 16];
        let (_, provider_pubkey, tx_id, signature_bytes) =
            sign_pool_liquidity(&chain, &ISSUER, false, &key, xcr(10), 10_000, fee, salt).unwrap();
        let req = NodeRpcRequest::PoolLiquidity {
            is_remove: false,
            tx_id,
            provider,
            provider_pubkey,
            asset_id: key,
            xcr_amount: xcr(10),
            asset_units_or_lp_shares: 10_000,
            fee,
            salt,
            signature_bytes,
        };
        assert!(accepted(&run(&chain, &req, &mut state, &ctx)));
    }

    // All three pools debited the base token units (100,000 - 30,000 = 70,000).
    assert_eq!(state.asset_balances[&(provider, m.asset_id)], 70_000);
    assert!(state.liquidity_pools.contains_key(&k5));
    assert!(state.liquidity_pools.contains_key(&k30));
    assert!(state.liquidity_pools.contains_key(&k100));

    // Snapshot formats 5 and 100 bps tiers as `USDX@5bps` and `USDX@100bps`, while 30 bps stays `USDX`.
    let snap = crate::execute(&chain, &NodeRpcRequest::GetPoolsAndPrices, &state, &ctx).unwrap();
    let Outcome::Answer(NodeRpcResponse::PoolsAndPricesSnapshot { pools, .. }) = snap else {
        panic!("expected snapshot");
    };
    let mut labels: Vec<String> = pools.into_iter().map(|(_, t, ..)| t).collect();
    labels.sort();
    assert_eq!(labels, vec!["USDX", "USDX@100bps", "USDX@5bps"]);

    // Withdraw from the 5 bps tier pool and confirm base token units come back.
    let lp5 = u64::try_from(state.amm_lp_shares[&(provider, k5)]).unwrap();
    let (_, provider_pubkey, tx_id, signature_bytes) =
        sign_pool_liquidity(&chain, &ISSUER, true, &k5, Amount::ZERO, lp5, fee, [55; 16]).unwrap();
    let withdraw5 = NodeRpcRequest::PoolLiquidity {
        is_remove: true,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: k5,
        xcr_amount: Amount::ZERO,
        asset_units_or_lp_shares: lp5,
        fee,
        salt: [55; 16],
        signature_bytes,
    };
    assert!(accepted(&run(&chain, &withdraw5, &mut state, &ctx)));
    assert!(state.asset_balances[&(provider, m.asset_id)] > 79_000);
}

#[test]
fn s2_5_1_year_1000_deep_liquidity_pool_mints_u128_lp_shares_without_overflow_or_truncation() {
    use xcr_contracts::amm_pools::U256;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = crate::test_fee(&ctx);

    // Year-1000 deep reserves: 100,000,000 XCR (10^20 bits) + 4,000,000,000,000,000,000 token units!
    // Product = 4 * 10^38 > u128::MAX (~3.4 * 10^38), and sqrt(product) = 2 * 10^19 > u64::MAX (~1.84 * 10^19)!
    let deep_xcr = Amount::from_credits(100_000_000).unwrap();
    let deep_units: u64 = 4_000_000_000_000_000_000;
    let total_supply: u64 = 10_000_000_000_000_000_000;

    let mut state = with_accounts(&[ISSUER], Amount::from_credits(300_000_000).unwrap());
    let m = TokenIssue::sign_new(
        &chain,
        &ISSUER,
        "DEEP",
        u128::from(total_supply),
        8,
        fee,
        [90; 16],
    )
    .unwrap();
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
    let provider = account_keypair(&ISSUER).address();

    // 1. Initial deposit MUST NOT overflow `u128` product and MUST mint exact `u128` LP > u64::MAX!
    let init = liquidity(&chain, false, &m.asset_id, deep_xcr, deep_units, fee);
    assert!(accepted(&run(&chain, &init, &mut state, &ctx)));

    let expected_gross = U256::mul_u128(deep_xcr.bits(), u128::from(deep_units)).isqrt_u128();
    assert_eq!(expected_gross, 20_000_000_000_000_000_000u128);
    assert!(expected_gross > u128::from(u64::MAX));
    let expected_minted = expected_gross - u128::from(crate::amm_pools::MINIMUM_LIQUIDITY);
    assert_eq!(
        state.liquidity_pools[&m.asset_id].total_lp_shares,
        expected_gross
    );
    assert_eq!(
        state.liquidity_pools[&m.asset_id].reserve_asset,
        u128::from(deep_units)
    );
    assert_eq!(
        state.liquidity_pools[&m.asset_id].effective_base_asset_id(),
        m.asset_id
    );
    assert_eq!(
        state.amm_lp_shares[&(provider, m.asset_id)],
        expected_minted
    );

    // 2. Subsequent proportional deposit of ANOTHER 100M XCR + 4e18 units MUST NOT silently
    //    truncate `minted > u64::MAX` to 0!
    let salt2 = [91u8; 16];
    let (_, pk2, tx2, sig2) = sign_pool_liquidity(
        &chain,
        &ISSUER,
        false,
        &m.asset_id,
        deep_xcr,
        deep_units,
        fee,
        salt2,
    )
    .unwrap();
    let second = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id: tx2,
        provider,
        provider_pubkey: pk2,
        asset_id: m.asset_id,
        xcr_amount: deep_xcr,
        asset_units_or_lp_shares: deep_units,
        fee,
        salt: salt2,
        signature_bytes: sig2,
    };
    assert!(accepted(&run(&chain, &second, &mut state, &ctx)));
    assert_eq!(
        state.liquidity_pools[&m.asset_id].total_lp_shares,
        expected_gross * 2
    );
    assert_eq!(
        state.amm_lp_shares[&(provider, m.asset_id)],
        expected_minted + expected_gross
    );

    // 3. Partial withdrawal burning u64 LP shares returns exact proportional XCR and tokens.
    let burn_lp = 1_000_000_000_000_000_000u64;
    let salt3 = [92u8; 16];
    let (_, pk3, tx3, sig3) = sign_pool_liquidity(
        &chain,
        &ISSUER,
        true,
        &m.asset_id,
        Amount::ZERO,
        burn_lp,
        fee,
        salt3,
    )
    .unwrap();
    let withdraw = NodeRpcRequest::PoolLiquidity {
        is_remove: true,
        tx_id: tx3,
        provider,
        provider_pubkey: pk3,
        asset_id: m.asset_id,
        xcr_amount: Amount::ZERO,
        asset_units_or_lp_shares: burn_lp,
        fee,
        salt: salt3,
        signature_bytes: sig3,
    };
    assert!(accepted(&run(&chain, &withdraw, &mut state, &ctx)));
    assert_eq!(
        state.liquidity_pools[&m.asset_id].total_lp_shares,
        expected_gross * 2 - u128::from(burn_lp)
    );
}

#[test]
fn w1e_hi08_pool_liquidity_with_curve_burns_over_u64_max_lp_shares() {
    use xcr_contracts::amm_pools::PoolCurve;
    use xcr_contracts::keys::sign_self_contained;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = crate::test_fee(&ctx);
    let mut provider_kp = account_keypair(&ISSUER);
    let provider = provider_kp.address();

    for (case_idx, (curve_kind, amp)) in [(0u8, 0u64), (1u8, 100u64)].iter().enumerate() {
        // 500,000,000 XCR = 5e20 bits + 1e18 token units -> gross LP = isqrt(5e38) ~= 2.236e19 > u64::MAX!
        let deep_xcr = Amount::from_credits(500_000_000).unwrap();
        let deep_units: u64 = 1_000_000_000_000_000_000;
        let rich = Amount::from_credits(1_000_000_000).unwrap();
        let mut state = with_accounts(&[ISSUER], rich);

        let m = TokenIssue::sign_new(
            &chain,
            &ISSUER,
            "DEEP",
            u128::from(deep_units) * 2,
            6,
            fee,
            [0x40 + case_idx as u8; 16],
        )
        .unwrap();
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

        // 1. Deposit deep liquidity via `PoolLiquidityWithCurve`.
        let salt_add = [0x50 + case_idx as u8; 16];
        let tx_add = xcr_contracts::amm_pools::pool_liquidity_with_curve_digest_u128(
            &chain,
            false,
            &provider,
            &m.asset_id,
            deep_xcr,
            u128::from(deep_units),
            *curve_kind,
            *amp,
            fee,
            &salt_add,
        );
        let add_req = NodeRpcRequest::PoolLiquidityWithCurve {
            is_remove: false,
            tx_id: tx_add,
            provider,
            provider_pubkey: provider_kp.public_key(),
            asset_id: m.asset_id,
            xcr_amount: deep_xcr,
            asset_units_or_lp_shares: u128::from(deep_units),
            curve_kind: *curve_kind,
            stableswap_amp: *amp,
            fee,
            salt: salt_add,
            signature_bytes: sign_self_contained(&mut provider_kp, tx_add.as_bytes()),
        };
        assert!(accepted(&run(&chain, &add_req, &mut state, &ctx)));

        let minted_lp = state.amm_lp_shares[&(provider, m.asset_id)];
        assert!(
            minted_lp > u128::from(u64::MAX),
            "HI-08 precondition: minted LP shares ({minted_lp}) must exceed u64::MAX"
        );
        let expected_curve = if *curve_kind == 1 {
            PoolCurve::StableSwap { amp: *amp }
        } else {
            PoolCurve::ConstantProduct
        };
        assert_eq!(state.liquidity_pools[&m.asset_id].curve, expected_curve);

        // 2. Atomically burn ALL `minted_lp > u64::MAX` LP shares in a single `PoolLiquidityWithCurve`!
        let tokens_before = state.asset_balances[&(provider, m.asset_id)];
        let salt_rem = [0x60 + case_idx as u8; 16];
        let tx_rem = xcr_contracts::amm_pools::pool_liquidity_with_curve_digest_u128(
            &chain,
            true,
            &provider,
            &m.asset_id,
            Amount::ZERO,
            minted_lp,
            *curve_kind,
            *amp,
            fee,
            &salt_rem,
        );
        let rem_req = NodeRpcRequest::PoolLiquidityWithCurve {
            is_remove: true,
            tx_id: tx_rem,
            provider,
            provider_pubkey: provider_kp.public_key(),
            asset_id: m.asset_id,
            xcr_amount: Amount::ZERO,
            asset_units_or_lp_shares: minted_lp,
            curve_kind: *curve_kind,
            stableswap_amp: *amp,
            fee,
            salt: salt_rem,
            signature_bytes: sign_self_contained(&mut provider_kp, tx_rem.as_bytes()),
        };
        let out_rem = run(&chain, &rem_req, &mut state, &ctx);
        assert!(
            accepted(&out_rem),
            "HI-08: burning > u64::MAX LP shares via PoolLiquidityWithCurve must succeed: {out_rem:?}"
        );
        assert_eq!(
            state
                .amm_lp_shares
                .get(&(provider, m.asset_id))
                .copied()
                .unwrap_or(0),
            0
        );
        assert!(
            state.asset_balances[&(provider, m.asset_id)] > tokens_before,
            "HI-08: atomic full u128 LP burn must yield positive token units"
        );
        assert_eq!(
            state.liquidity_pools[&m.asset_id].total_lp_shares,
            u128::from(crate::amm_pools::MINIMUM_LIQUIDITY)
        );
    }
}

#[test]
fn w1e_hi10_swap_stableswap_enforces_weight_scaled_fee_for_slh_dsa_256s() {
    use xcr_contracts::amm_pools::PoolCurve;
    use xcr_contracts::keys::sign_self_contained;
    use xcr_crypto::{Keypair, SignatureScheme, sign_agile_envelope};

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut issuer_kp = account_keypair(&ISSUER);
    let mut slh_trader = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x79; 32]);
    let trader_addr = slh_trader.address();
    let rich = Amount::from_credits(10_000).unwrap();
    let mut state = with_accounts(&[ISSUER], rich);
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: trader_addr,
            public_key: slh_trader.public_key(),
            state: AccountState::new(rich, rich),
        },
        true,
    );

    let init_fee = crate::test_fee(&ctx);
    let m = TokenIssue::sign_new(
        &chain,
        &ISSUER,
        "STBL",
        10_000_000_000,
        6,
        init_fee,
        [0x7A; 16],
    )
    .unwrap();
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

    // Seed StableSwap pool.
    let salt_add = [0x7B; 16];
    let add_tx = xcr_contracts::amm_pools::pool_liquidity_with_curve_digest_u128(
        &chain,
        false,
        &issuer_kp.address(),
        &m.asset_id,
        xcr(100),
        100_000_000,
        1,
        100,
        init_fee,
        &salt_add,
    );
    let add_req = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: add_tx,
        provider: issuer_kp.address(),
        provider_pubkey: issuer_kp.public_key(),
        asset_id: m.asset_id,
        xcr_amount: xcr(100),
        asset_units_or_lp_shares: 100_000_000,
        curve_kind: 1,
        stableswap_amp: 100,
        fee: init_fee,
        salt: salt_add,
        signature_bytes: sign_self_contained(&mut issuer_kp, add_tx.as_bytes()),
    };
    let out_add = crate::amm_pools::pool_liquidity_with_curve(
        &chain,
        &add_req,
        PoolCurve::StableSwap { amp: 100 },
        &state,
        &ctx,
    );
    let Outcome::Write(ch_add) = out_add else {
        panic!("StableSwap pool seed must succeed");
    };
    for r in ch_add.records {
        state.apply_in_memory(r, true);
    }

    // 1. SLH-DSA-256s (~30 KB) paying flat `ctx.min_fee` MUST be rejected!
    let swap_in = xcr(1).bits();
    let flat_fee = ctx.min_fee;
    let flat_salt = [0x7C; 16];
    let flat_tx = crate::amm_pools::stableswap_swap_digest(
        &chain,
        &trader_addr,
        &m.asset_id,
        true,
        swap_in,
        1,
        flat_fee,
        &flat_salt,
    );
    let flat_sig = sign_agile_envelope(&mut slh_trader, flat_tx.as_bytes()).unwrap();
    assert!(flat_sig.len() > 25_000, "SLH-DSA-256s sig is ~30 KB");
    assert!(matches!(
        crate::amm_pools::swap_stableswap(
            &chain,
            flat_tx,
            &trader_addr,
            &slh_trader.public_key(),
            &m.asset_id,
            true,
            swap_in,
            1,
            flat_fee,
            &flat_salt,
            &flat_sig,
            &state,
            &ctx,
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // 2. Paying weight-scaled fee succeeds!
    let weight_units = (199usize + flat_sig.len()).div_ceil(512) as u128;
    let weighted_fee = Amount::from_bits(ctx.min_fee.bits().saturating_mul(weight_units));
    let ok_salt = [0x7D; 16];
    let ok_tx = crate::amm_pools::stableswap_swap_digest(
        &chain,
        &trader_addr,
        &m.asset_id,
        true,
        swap_in,
        1,
        weighted_fee,
        &ok_salt,
    );
    let ok_sig = sign_agile_envelope(&mut slh_trader, ok_tx.as_bytes()).unwrap();
    assert!(matches!(
        crate::amm_pools::swap_stableswap(
            &chain,
            ok_tx,
            &trader_addr,
            &slh_trader.public_key(),
            &m.asset_id,
            true,
            swap_in,
            1,
            weighted_fee,
            &ok_salt,
            &ok_sig,
            &state,
            &ctx,
        ),
        Outcome::Write(_)
    ));
}

#[test]
fn ra2_crit04_pool_liquidity_with_curve_blocks_tag41_replay_and_curve_tampering() {
    use xcr_contracts::amm_pools::{
        PoolCurve, pool_liquidity_digest, pool_liquidity_with_curve_digest_u128,
    };
    use xcr_contracts::consensus_tx::{
        CONSENSUS_TX_VERSION_V1, ConsensusTx, consensus_chain_id_hash, opcodes,
    };
    use xcr_contracts::keys::sign_self_contained;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = crate::test_fee(&ctx);
    let mut provider_kp = account_keypair(&ISSUER);
    let provider = provider_kp.address();
    let mut state = with_accounts(&[ISSUER], xcr(500));

    let m = TokenIssue::sign_new(&chain, &ISSUER, "CRV", 100_000_000, 6, fee, [0x91; 16]).unwrap();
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

    let dep_xcr = Amount::from_bits(10_000_000);
    let dep_units: u64 = 10_000_000;
    let assert_sig_rejected = |out: Outcome, label: &str| {
        assert!(
            matches!(
                out,
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("invalid pool liquidity signature")
            ),
            "{label}: expected signature/digest rejection, got {out:?}"
        );
    };

    // (a) A valid tag-41 `PoolLiquidity` signature CANNOT replay as tag-103 `PoolLiquidityWithCurve`
    //     (neither with original tag-41 `tx_id` nor with a recomputed tag-103 `tx_id`, nor through
    //     `execute_consensus_tx` `OP_AMM_POOLS`)!
    let salt_41 = [0x92; 16];
    let (_, pk_41, tx_41, sig_41) = sign_pool_liquidity(
        &chain,
        &ISSUER,
        false,
        &m.asset_id,
        dep_xcr,
        dep_units,
        fee,
        salt_41,
    )
    .unwrap();
    assert_eq!(
        tx_41,
        pool_liquidity_digest(
            &chain,
            false,
            &provider,
            &m.asset_id,
            dep_xcr,
            dep_units,
            fee,
            &salt_41
        )
    );

    for (curve_kind, amp) in [(0u8, 0u64), (1u8, 100u64)] {
        // Attempt 1: keep original tag-41 `tx_id`.
        let replay_same_id = NodeRpcRequest::PoolLiquidityWithCurve {
            is_remove: false,
            tx_id: tx_41,
            provider,
            provider_pubkey: pk_41,
            asset_id: m.asset_id,
            xcr_amount: dep_xcr,
            asset_units_or_lp_shares: u128::from(dep_units),
            curve_kind,
            stableswap_amp: amp,
            fee,
            salt: salt_41,
            signature_bytes: sig_41.clone(),
        };
        assert_sig_rejected(
            run(&chain, &replay_same_id, &mut state, &ctx),
            "tag-41 signature replayed as tag-103 (same tx_id)",
        );

        // Attempt 2: swap `tx_id` to tag-103 curve digest while reusing tag-41 signature.
        let curve_tx_id = pool_liquidity_with_curve_digest_u128(
            &chain,
            false,
            &provider,
            &m.asset_id,
            dep_xcr,
            u128::from(dep_units),
            curve_kind,
            amp,
            fee,
            &salt_41,
        );
        let replay_swapped_id = NodeRpcRequest::PoolLiquidityWithCurve {
            is_remove: false,
            tx_id: curve_tx_id,
            provider,
            provider_pubkey: pk_41,
            asset_id: m.asset_id,
            xcr_amount: dep_xcr,
            asset_units_or_lp_shares: u128::from(dep_units),
            curve_kind,
            stableswap_amp: amp,
            fee,
            salt: salt_41,
            signature_bytes: sig_41.clone(),
        };
        assert_sig_rejected(
            run(&chain, &replay_swapped_id, &mut state, &ctx),
            "tag-41 signature replayed as tag-103 (swapped tx_id)",
        );

        // Attempt 3: replay through `ConsensusTx` (`OP_AMM_POOLS`) also fails closed.
        let c_tx = ConsensusTx {
            version: CONSENSUS_TX_VERSION_V1,
            chain_id_hash: consensus_chain_id_hash(&chain),
            shard_id: 0,
            opcode: opcodes::OP_AMM_POOLS,
            payload: replay_swapped_id.encode(),
            fee_cap: fee,
            expiry_epoch: EpochId(100),
            access_list: None,
            builder_tip: None,
            paymaster_voucher: None,
            extensions: Vec::new(),
        };
        assert_sig_rejected(
            crate::consensus_dispatch::execute_consensus_tx(&chain, &c_tx, &mut state, &ctx),
            "tag-41 replay via ConsensusTx OP_AMM_POOLS",
        );
    }

    // (b) Flipping `curve_kind` (`0 -> 1`) or `stableswap_amp` (`100 -> 200`) on a genuinely
    //     signed tag-103 `PoolLiquidityWithCurve` MUST fail signature verification!
    let salt_cp = [0x93; 16];
    let tx_cp = pool_liquidity_with_curve_digest_u128(
        &chain,
        false,
        &provider,
        &m.asset_id,
        dep_xcr,
        u128::from(dep_units),
        0,
        0,
        fee,
        &salt_cp,
    );
    let sig_cp = sign_self_contained(&mut provider_kp, tx_cp.as_bytes());

    // Flip `curve_kind: 0 -> 1` (with `amp = 100`), both keeping `tx_cp` and recomputing `tx_id`.
    let flipped_kind_same_id = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: tx_cp,
        provider,
        provider_pubkey: provider_kp.public_key(),
        asset_id: m.asset_id,
        xcr_amount: dep_xcr,
        asset_units_or_lp_shares: u128::from(dep_units),
        curve_kind: 1,
        stableswap_amp: 100,
        fee,
        salt: salt_cp,
        signature_bytes: sig_cp.clone(),
    };
    assert_sig_rejected(
        run(&chain, &flipped_kind_same_id, &mut state, &ctx),
        "flipped curve_kind 0->1 (same tx_id)",
    );
    let flipped_kind_new_id = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: pool_liquidity_with_curve_digest_u128(
            &chain,
            false,
            &provider,
            &m.asset_id,
            dep_xcr,
            u128::from(dep_units),
            1,
            100,
            fee,
            &salt_cp,
        ),
        provider,
        provider_pubkey: provider_kp.public_key(),
        asset_id: m.asset_id,
        xcr_amount: dep_xcr,
        asset_units_or_lp_shares: u128::from(dep_units),
        curve_kind: 1,
        stableswap_amp: 100,
        fee,
        salt: salt_cp,
        signature_bytes: sig_cp,
    };
    assert_sig_rejected(
        run(&chain, &flipped_kind_new_id, &mut state, &ctx),
        "flipped curve_kind 0->1 (recomputed tx_id)",
    );

    // Sign a StableSwap (`curve_kind = 1, stableswap_amp = 100`) deposit and flip `stableswap_amp`
    // to `200` -> MUST fail!
    let salt_ss = [0x94; 16];
    let tx_ss = pool_liquidity_with_curve_digest_u128(
        &chain,
        false,
        &provider,
        &m.asset_id,
        dep_xcr,
        u128::from(dep_units),
        1,
        100,
        fee,
        &salt_ss,
    );
    let sig_ss = sign_self_contained(&mut provider_kp, tx_ss.as_bytes());
    let flipped_amp_same_id = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: tx_ss,
        provider,
        provider_pubkey: provider_kp.public_key(),
        asset_id: m.asset_id,
        xcr_amount: dep_xcr,
        asset_units_or_lp_shares: u128::from(dep_units),
        curve_kind: 1,
        stableswap_amp: 200,
        fee,
        salt: salt_ss,
        signature_bytes: sig_ss.clone(),
    };
    assert_sig_rejected(
        run(&chain, &flipped_amp_same_id, &mut state, &ctx),
        "flipped stableswap_amp 100->200 (same tx_id)",
    );
    let flipped_amp_new_id = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: pool_liquidity_with_curve_digest_u128(
            &chain,
            false,
            &provider,
            &m.asset_id,
            dep_xcr,
            u128::from(dep_units),
            1,
            200,
            fee,
            &salt_ss,
        ),
        provider,
        provider_pubkey: provider_kp.public_key(),
        asset_id: m.asset_id,
        xcr_amount: dep_xcr,
        asset_units_or_lp_shares: u128::from(dep_units),
        curve_kind: 1,
        stableswap_amp: 200,
        fee,
        salt: salt_ss,
        signature_bytes: sig_ss.clone(),
    };
    assert_sig_rejected(
        run(&chain, &flipped_amp_new_id, &mut state, &ctx),
        "flipped stableswap_amp 100->200 (recomputed tx_id)",
    );

    // Untampered StableSwap (`curve_kind = 1, stableswap_amp = 100`) succeeds cleanly!
    let valid_ss = NodeRpcRequest::PoolLiquidityWithCurve {
        is_remove: false,
        tx_id: tx_ss,
        provider,
        provider_pubkey: provider_kp.public_key(),
        asset_id: m.asset_id,
        xcr_amount: dep_xcr,
        asset_units_or_lp_shares: u128::from(dep_units),
        curve_kind: 1,
        stableswap_amp: 100,
        fee,
        salt: salt_ss,
        signature_bytes: sig_ss,
    };
    let out_valid = run(&chain, &valid_ss, &mut state, &ctx);
    assert!(
        accepted(&out_valid),
        "untampered StableSwap PoolLiquidityWithCurve must succeed: {out_valid:?}"
    );
    assert_eq!(
        state.liquidity_pools[&m.asset_id].curve,
        PoolCurve::StableSwap { amp: 100 }
    );
}
