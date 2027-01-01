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

//! **Best-price swaps**: [`NodeRpcRequest::BestPriceSwap`] buys token units with coins, or sells
//! them for coins, through whichever of the token's liquidity pool and the order book's resting
//! orders gives more, and only if that is at least the trader's minimum. An order book fill
//! pays each maker in the same record.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::amm_pools::{
    CANONICAL_POOL_FEE_TIERS_BPS, POOL_FEE_TIER_STANDARD_BPS, PoolCurve, U256, pool_key_for_tier,
    stableswap_invariant_d, verify_pool_sig_in,
};
use xcr_contracts::smart_order_router::best_price_swap_digest;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredLiquidityPool, StoredOrder, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::checked_quote_bits_u128;
use crate::{
    Change, Ctx, MAX_ORDER_FILLS_PER_TX, Outcome, charge_split, reject, require_weight_fee,
    unchanged,
};

#[derive(Clone, Debug)]
struct PoolSplitLeg {
    fee_bps: u16,
    dx: u128,
    dy: u128,
    updated_pool: StoredLiquidityPool,
}

#[inline]
fn wide_ge(a: U256, b: U256) -> bool {
    a >= b
}

fn split_leg_tx_id(tx_id: &Hash32, leg_index: usize) -> Hash32 {
    xcr_crypto::domain_hash(
        "XCR.POOL.SPLIT_LEG.V1",
        &[tx_id.as_bytes(), &[leg_index as u8]],
    )
}

fn eval_pool_leg(
    pool: &StoredLiquidityPool,
    fee_bps: u16,
    is_buy_asset: bool,
    dx: u128,
) -> Option<(u128, StoredLiquidityPool)> {
    if dx == 0 || !pool.curve.is_valid() {
        return None;
    }
    let invariant_ok = |new_rxcr: Amount, new_rast: u128| -> bool {
        match pool.curve {
            PoolCurve::ConstantProduct => {
                let k_before = U256::mul_u128(pool.reserve_xcr.bits(), pool.reserve_asset);
                let k_after = U256::mul_u128(new_rxcr.bits(), new_rast);
                wide_ge(k_after, k_before)
            }
            PoolCurve::StableSwap { amp } => {
                let Some(d_before) =
                    stableswap_invariant_d(pool.reserve_xcr.bits(), pool.reserve_asset, amp)
                else {
                    return false;
                };
                let Some(d_after) = stableswap_invariant_d(new_rxcr.bits(), new_rast, amp) else {
                    return false;
                };
                d_after >= d_before
            }
        }
    };
    if is_buy_asset {
        let dy = pool
            .curve
            .swap_out(pool.reserve_xcr.bits(), pool.reserve_asset, dx, fee_bps)?;
        let dy_u64 = u64::try_from(dy).ok()?;
        let reserve_xcr = pool.reserve_xcr.checked_add(Amount::from_bits(dx))?;
        let reserve_asset = pool.reserve_asset.checked_sub(u128::from(dy_u64))?;
        if dy == 0 || reserve_asset == 0 || !invariant_ok(reserve_xcr, reserve_asset) {
            return None;
        }
        Some((
            dy,
            StoredLiquidityPool {
                asset_id: pool.asset_id,
                base_asset_id: pool.base_asset_id,
                fee_bps: pool.fee_bps,
                reserve_xcr,
                reserve_asset,
                total_lp_shares: pool.total_lp_shares,
                curve: pool.curve,
            },
        ))
    } else {
        let dx_u64 = u64::try_from(dx).ok()?;
        let dy = pool
            .curve
            .swap_out(pool.reserve_asset, pool.reserve_xcr.bits(), dx, fee_bps)?;
        let reserve_asset = pool.reserve_asset.checked_add(u128::from(dx_u64))?;
        let reserve_xcr = pool.reserve_xcr.checked_sub(Amount::from_bits(dy))?;
        if dy == 0 || reserve_xcr.is_zero() || !invariant_ok(reserve_xcr, reserve_asset) {
            return None;
        }
        Some((
            dy,
            StoredLiquidityPool {
                asset_id: pool.asset_id,
                base_asset_id: pool.base_asset_id,
                fee_bps: pool.fee_bps,
                reserve_xcr,
                reserve_asset,
                total_lp_shares: pool.total_lp_shares,
                curve: pool.curve,
            },
        ))
    }
}

fn consider_split(
    active: &[(u16, StoredLiquidityPool)],
    is_buy_asset: bool,
    dx_total: u128,
    alloc: &[u128; 3],
    best: &mut (u128, [u128; 3], Vec<PoolSplitLeg>),
) {
    let n = active.len();
    let mut sum_dx = 0u128;
    for &x in &alloc[..n] {
        let Some(next_sum) = sum_dx.checked_add(x) else {
            return;
        };
        sum_dx = next_sum;
    }
    if sum_dx != dx_total {
        return;
    }
    let mut dy_total = 0u128;
    let mut legs = Vec::with_capacity(n);
    for idx in 0..n {
        let dx = alloc[idx];
        if dx == 0 {
            continue;
        }
        let Some((dy, updated_pool)) =
            eval_pool_leg(&active[idx].1, active[idx].0, is_buy_asset, dx)
        else {
            return;
        };
        let Some(next_dy) = dy_total.checked_add(dy) else {
            return;
        };
        dy_total = next_dy;
        legs.push(PoolSplitLeg {
            fee_bps: active[idx].0,
            dx,
            dy,
            updated_pool,
        });
    }
    if dy_total == 0 || legs.is_empty() {
        return;
    }
    let strictly_better = dy_total > best.0
        || (dy_total == best.0 && !best.2.is_empty() && legs.len() < best.2.len());
    if strictly_better {
        *best = (dy_total, *alloc, legs);
    }
}

/// Deterministically finds the optimal single-tier or multi-tier split across active canonical
/// fee-tier pools (`5 / 30 / 100 bps`) of `asset_id` for total input `dx_total`.
fn quote_multi_tier_pools(
    state: &LedgerState,
    asset_id: &Hash32,
    is_buy_asset: bool,
    dx_total: u128,
) -> (u128, Vec<PoolSplitLeg>) {
    if dx_total == 0 {
        return (0, Vec::new());
    }
    let mut active: Vec<(u16, StoredLiquidityPool)> = Vec::with_capacity(3);
    for fee_bps in CANONICAL_POOL_FEE_TIERS_BPS {
        if let Some(pool_key) = pool_key_for_tier(asset_id, fee_bps)
            && let Some(pool) = state.liquidity_pools.get(&pool_key)
            && !pool.reserve_xcr.is_zero()
            && pool.reserve_asset > 0
        {
            active.push((fee_bps, pool.clone()));
        }
    }
    if active.is_empty() {
        return (0, Vec::new());
    }

    let n = active.len();
    let mut best: (u128, [u128; 3], Vec<PoolSplitLeg>) = (0, [0; 3], Vec::new());

    // 1. Evaluate all single-tier 100% allocations first.
    for idx in 0..n {
        let mut alloc = [0u128; 3];
        alloc[idx] = dx_total;
        consider_split(&active, is_buy_asset, dx_total, &alloc, &mut best);
    }

    if n >= 2 && dx_total >= 2 {
        // 2. Deterministic 1/16th grid splits across all active tier pools.
        for w0 in 0..=16u128 {
            for w1 in 0..=(16 - w0) {
                let w2 = if n == 3 { 16 - w0 - w1 } else { 0 };
                if n == 2 && w0 + w1 != 16 {
                    continue;
                }
                let weights = [w0, w1, w2];
                let mut alloc = [0u128; 3];
                let mut assigned = 0u128;
                let mut max_w_idx = 0usize;
                for idx in 0..n {
                    if weights[idx] > weights[max_w_idx] {
                        max_w_idx = idx;
                    }
                    let share =
                        xcr_contracts::amm_pools::mul_div_floor_u128(dx_total, weights[idx], 16)
                            .unwrap_or(0);
                    alloc[idx] = share;
                    assigned = assigned.saturating_add(share);
                }
                alloc[max_w_idx] =
                    alloc[max_w_idx].saturating_add(dx_total.saturating_sub(assigned));
                consider_split(&active, is_buy_asset, dx_total, &alloc, &mut best);
            }
        }

        // 3. Greedy 1%-chunk marginal allocation across active tier pools.
        let chunks = 100u128.min(dx_total);
        let base_chunk = dx_total / chunks;
        let rem_chunk = dx_total % chunks;
        let mut greedy = [0u128; 3];
        let mut cur_out = [0u128; 3];
        for step in 0..chunks {
            let delta = base_chunk + if step == 0 { rem_chunk } else { 0 };
            let mut best_pool: Option<(usize, u128, u128)> = None;
            for idx in 0..n {
                let cand_dx = greedy[idx].saturating_add(delta);
                let cand_dy = eval_pool_leg(&active[idx].1, active[idx].0, is_buy_asset, cand_dx)
                    .map_or(0, |(dy, _)| dy);
                if cand_dy > cur_out[idx] {
                    let gain = cand_dy - cur_out[idx];
                    if best_pool.is_none_or(|(_, best_gain, _)| gain > best_gain) {
                        best_pool = Some((idx, gain, cand_dy));
                    }
                }
            }
            if let Some((idx, _, new_dy)) = best_pool {
                greedy[idx] = greedy[idx].saturating_add(delta);
                cur_out[idx] = new_dy;
            } else {
                let fallback = (0..n).max_by_key(|&idx| greedy[idx]).unwrap_or(0);
                greedy[fallback] = greedy[fallback].saturating_add(delta);
                cur_out[fallback] = eval_pool_leg(
                    &active[fallback].1,
                    active[fallback].0,
                    is_buy_asset,
                    greedy[fallback],
                )
                .map_or(0, |(dy, _)| dy);
            }
        }
        consider_split(&active, is_buy_asset, dx_total, &greedy, &mut best);

        // 4. Deterministic coordinate refinement around the best allocation.
        if best.0 > 0 {
            for &step_size in &[dx_total / 64, dx_total / 256, 1] {
                if step_size == 0 {
                    continue;
                }
                for _ in 0..16 {
                    let prev_best_dy = best.0;
                    let base = best.1;
                    for from in 0..n {
                        if base[from] < step_size {
                            continue;
                        }
                        for to in 0..n {
                            if from == to {
                                continue;
                            }
                            let mut cand = base;
                            let Some(dec) = cand[from].checked_sub(step_size) else {
                                continue;
                            };
                            let Some(inc) = cand[to].checked_add(step_size) else {
                                continue;
                            };
                            cand[from] = dec;
                            cand[to] = inc;
                            consider_split(&active, is_buy_asset, dx_total, &cand, &mut best);
                        }
                    }
                    if best.0 == prev_best_dy {
                        break;
                    }
                }
            }
        }
    }

    (best.0, best.2)
}

fn format_pool_route_label(legs: &[PoolSplitLeg]) -> String {
    if let [only] = legs {
        if only.fee_bps == POOL_FEE_TIER_STANDARD_BPS {
            "pool".to_owned()
        } else {
            format!("pool ({}bps tier)", only.fee_bps)
        }
    } else {
        let tiers: Vec<String> = legs.iter().map(|l| format!("{}bps", l.fee_bps)).collect();
        format!("multi-tier pools ({})", tiers.join("+"))
    }
}

/// Runs a [`NodeRpcRequest::BestPriceSwap`].
pub fn swap(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let NodeRpcRequest::BestPriceSwap {
        tx_id,
        trader,
        trader_pubkey,
        asset_id,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        return reject(state, Hash32::ZERO, "unexpected request variant");
    };
    {
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(state, *tx_id, Amount::ZERO, "best-price swap recorded");
        }
        let expected = best_price_swap_digest(
            chain,
            trader,
            asset_id,
            *is_buy_asset,
            *amount_in_bits_or_units,
            *min_out_units_or_bits,
            *fee,
            salt,
        );
        let Some(token_info) = state.tokens.get(asset_id) else {
            return reject(state, *tx_id, "invalid BestPriceSwap signature");
        };
        if expected != *tx_id
            || require_weight_fee(req, *fee, ctx).is_err()
            || *amount_in_bits_or_units == 0
            || !verify_pool_sig_in(state, trader_pubkey, trader, tx_id, signature_bytes)
        {
            return reject(state, *tx_id, "invalid BestPriceSwap signature");
        }
        let ticker = token_info.ticker.clone();
        let Some(trader_xcr) = state.accounts.get(trader).map(|p| p.state.balance) else {
            return reject(state, *tx_id, "trader Pocket not found");
        };
        let trader_units = state
            .asset_balances
            .get(&(*trader, *asset_id))
            .copied()
            .unwrap_or(0);

        let min_out = *min_out_units_or_bits;
        if *is_buy_asset {
            let dx_bits = *amount_in_bits_or_units;
            let Some(tot_xcr_needed) = Amount::from_bits(dx_bits).checked_add(*fee) else {
                return reject(state, *tx_id, "XCR input + fee overflow");
            };
            if trader_xcr < tot_xcr_needed {
                return reject(state, *tx_id, "insufficient trader XCR");
            }

            // 1) Quote & split across all active canonical tier liquidity pools (`5 / 30 / 100 bps`):
            let (amm_out, amm_legs) = quote_multi_tier_pools(state, asset_id, true, dx_bits);

            // 2) Quote Limit Orderbook (`Ask`s sorted lowest price first, capped at MAX_ORDER_FILLS_PER_TX):
            let (ob_units, ob_spent_bits, ob_orders, ob_maker_credits) =
                quote_orderbook_buy(state, asset_id, dx_bits);

            let ob_units_u128 = u128::from(ob_units);
            let prefer_amm = amm_out > ob_units_u128
                || (amm_out == ob_units_u128 && (ob_units == 0 || dx_bits <= ob_spent_bits));
            if prefer_amm && amm_out > 0 && amm_out >= min_out && !amm_legs.is_empty() {
                if let Err(err) = state.contract_debit_preview(trader, tot_xcr_needed) {
                    return reject(state, *tx_id, &err.to_string());
                }
                for leg_idx in 1..amm_legs.len() {
                    if state
                        .spent_nullifiers
                        .contains(&split_leg_tx_id(tx_id, leg_idx))
                    {
                        return reject(state, *tx_id, "split swap leg already recorded");
                    }
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                let mut running_xcr = trader_xcr;
                let mut running_units = trader_units;
                for (leg_idx, leg) in amm_legs.iter().enumerate() {
                    let rec_tx_id = if leg_idx == 0 {
                        *tx_id
                    } else {
                        split_leg_tx_id(tx_id, leg_idx)
                    };
                    let leg_debit = if leg_idx == 0 {
                        Amount::from_bits(leg.dx).checked_add(*fee)
                    } else {
                        Some(Amount::from_bits(leg.dx))
                    };
                    let Some(next_xcr) = leg_debit.and_then(|d| running_xcr.checked_sub(d)) else {
                        return reject(state, *tx_id, "insufficient XCR");
                    };
                    running_xcr = next_xcr;
                    let Ok(dy_u64) = u64::try_from(leg.dy) else {
                        return reject(state, *tx_id, "token output overflow");
                    };
                    let Some(next_units) = running_units.checked_add(dy_u64) else {
                        return reject(state, *tx_id, "trader token balance overflow");
                    };
                    running_units = next_units;
                    let fee_burned = if leg_idx == 0 {
                        fs.burned
                    } else {
                        Amount::ZERO
                    };
                    if leg.updated_pool.curve != PoolCurve::ConstantProduct {
                        records.push(WalRecord::UpsertLiquidityPoolV2 {
                            tx_id: rec_tx_id,
                            pool: Some(leg.updated_pool.clone()),
                            lp_updates: Vec::new(),
                            order_updates: Vec::new(),
                            asset_updates: vec![(*trader, *asset_id, running_units)],
                            account_updates: vec![(*trader, running_xcr)],
                            fee_burned,
                        });
                    } else {
                        records.push(WalRecord::UpsertLiquidityPool {
                            tx_id: rec_tx_id,
                            pool: Some(leg.updated_pool.clone()),
                            lp_updates: Vec::new(),
                            order_updates: Vec::new(),
                            asset_updates: vec![(*trader, *asset_id, running_units)],
                            account_updates: vec![(*trader, running_xcr)],
                            fee_burned,
                        });
                    }
                }
                let route_label = format_pool_route_label(&amm_legs);
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(dx_bits),
                    format!(
                        "best-price swap via {route_label}: {} -> {amm_out} `{ticker}` (order book offered {ob_units})",
                        Amount::from_bits(dx_bits).format_symbolic()
                    ),
                )
            } else if ob_units > 0 && ob_units_u128 >= min_out {
                let mut p_map: BTreeMap<Address, Amount> = BTreeMap::new();
                let mut stub_map = BTreeMap::new();
                let Some(ob_total_debit) = Amount::from_bits(ob_spent_bits).checked_add(*fee)
                else {
                    return reject(state, *tx_id, "XCR debit overflow");
                };
                if let Err(err) = state.contract_debit_preview(trader, ob_total_debit) {
                    return reject(state, *tx_id, &err.to_string());
                }
                let Some(trader_after) = trader_xcr.checked_sub(ob_total_debit) else {
                    return reject(state, *tx_id, "insufficient XCR");
                };
                let Some(next_trader_units) = trader_units.checked_add(ob_units) else {
                    return reject(state, *tx_id, "trader token balance overflow");
                };
                p_map.insert(*trader, trader_after);
                for (maker, credit_bits) in ob_maker_credits {
                    if let Err(e) = crate::staged_ledger::credit_account_or_archived(
                        state,
                        &mut p_map,
                        &mut stub_map,
                        &maker,
                        Amount::from_bits(credit_bits),
                    ) {
                        return reject(state, *tx_id, e);
                    }
                }
                // `DA-P4-HIGH-02`: Release and refund any locked state bond on every resting
                // order closed by this orderbook swap fill.
                let mut bond_releases: Vec<WalRecord> = Vec::new();
                for ord in &ob_orders {
                    if ord.closed
                        && let Some((bond_owner, bond_bits)) =
                            state.locked_state_bond_with_owner(&ord.order_id)
                    {
                        if let Err(e) = crate::staged_ledger::credit_account_or_archived(
                            state,
                            &mut p_map,
                            &mut stub_map,
                            &bond_owner,
                            Amount::from_bits(bond_bits),
                        ) {
                            return reject(state, *tx_id, e);
                        }
                        bond_releases.push(WalRecord::SetStateBondLockWithOwner {
                            object_id: ord.order_id,
                            owner: bond_owner,
                            locked_bond_bits: 0,
                        });
                    }
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                records.push(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: None,
                    lp_updates: Vec::new(),
                    order_updates: ob_orders,
                    asset_updates: vec![(*trader, *asset_id, next_trader_units)],
                    account_updates: p_map.into_iter().collect(),
                    fee_burned: fs.burned,
                });
                records.extend(bond_releases);
                records.extend(crate::staged_ledger::archive_stub_record(stub_map));
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(ob_spent_bits),
                    format!(
                        "best-price swap via order book: {} -> {ob_units} `{ticker}` (pool offered {amm_out})",
                        Amount::from_bits(ob_spent_bits).format_symbolic()
                    ),
                )
            } else {
                reject(
                    state,
                    *tx_id,
                    "best-price swap: output below min_out on both the pool and the order book",
                )
            }
        } else {
            let Ok(dx_units) = u64::try_from(*amount_in_bits_or_units) else {
                return reject(state, *tx_id, "asset sell units exceed u64");
            };
            if trader_units < dx_units || trader_xcr < *fee {
                return reject(state, *tx_id, "insufficient asset units or XCR fee");
            }
            let (amm_out_bits, amm_legs) =
                quote_multi_tier_pools(state, asset_id, false, u128::from(dx_units));
            let (ob_sold, ob_out_bits, ob_orders, ob_maker_assets, ob_maker_refunds) =
                quote_orderbook_sell(state, asset_id, dx_units);
            let ob_effective = if ob_sold == dx_units { ob_out_bits } else { 0 };

            if amm_out_bits >= ob_effective
                && amm_out_bits > 0
                && amm_out_bits >= min_out
                && let Some(first_leg) = amm_legs.first()
            {
                if let Some(leg0_net_debit) = fee
                    .checked_sub(Amount::from_bits(first_leg.dy))
                    .filter(|d| !d.is_zero())
                    && let Err(err) = state.contract_debit_preview(trader, leg0_net_debit)
                {
                    return reject(state, *tx_id, &err.to_string());
                }
                for leg_idx in 1..amm_legs.len() {
                    if state
                        .spent_nullifiers
                        .contains(&split_leg_tx_id(tx_id, leg_idx))
                    {
                        return reject(state, *tx_id, "split swap leg already recorded");
                    }
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                let mut running_xcr = trader_xcr;
                let mut running_units = trader_units;
                for (leg_idx, leg) in amm_legs.iter().enumerate() {
                    let rec_tx_id = if leg_idx == 0 {
                        *tx_id
                    } else {
                        split_leg_tx_id(tx_id, leg_idx)
                    };
                    let next_xcr = if leg_idx == 0 {
                        running_xcr
                            .checked_sub(*fee)
                            .and_then(|v| v.checked_add(Amount::from_bits(leg.dy)))
                    } else {
                        running_xcr.checked_add(Amount::from_bits(leg.dy))
                    };
                    let Some(next_xcr) = next_xcr else {
                        return reject(state, *tx_id, "XCR overflow");
                    };
                    running_xcr = next_xcr;
                    let Ok(dx_u64) = u64::try_from(leg.dx) else {
                        return reject(state, *tx_id, "token leg overflow");
                    };
                    let Some(next_units) = running_units.checked_sub(dx_u64) else {
                        return reject(state, *tx_id, "insufficient asset units");
                    };
                    running_units = next_units;
                    let fee_burned = if leg_idx == 0 {
                        fs.burned
                    } else {
                        Amount::ZERO
                    };
                    if leg.updated_pool.curve != PoolCurve::ConstantProduct {
                        records.push(WalRecord::UpsertLiquidityPoolV2 {
                            tx_id: rec_tx_id,
                            pool: Some(leg.updated_pool.clone()),
                            lp_updates: Vec::new(),
                            order_updates: Vec::new(),
                            asset_updates: vec![(*trader, *asset_id, running_units)],
                            account_updates: vec![(*trader, running_xcr)],
                            fee_burned,
                        });
                    } else {
                        records.push(WalRecord::UpsertLiquidityPool {
                            tx_id: rec_tx_id,
                            pool: Some(leg.updated_pool.clone()),
                            lp_updates: Vec::new(),
                            order_updates: Vec::new(),
                            asset_updates: vec![(*trader, *asset_id, running_units)],
                            account_updates: vec![(*trader, running_xcr)],
                            fee_burned,
                        });
                    }
                }
                let route_label = format_pool_route_label(&amm_legs);
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(amm_out_bits),
                    format!(
                        "best-price swap via {route_label}: sold {dx_units} `{ticker}` -> {}",
                        Amount::from_bits(amm_out_bits).format_symbolic()
                    ),
                )
            } else if ob_effective > 0 && ob_effective >= min_out {
                if let Some(net_debit) = fee
                    .checked_sub(Amount::from_bits(ob_effective))
                    .filter(|d| !d.is_zero())
                    && let Err(err) = state.contract_debit_preview(trader, net_debit)
                {
                    return reject(state, *tx_id, &err.to_string());
                }
                let mut a_map: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
                let Some(rem_units) = trader_units.checked_sub(dx_units) else {
                    return reject(state, *tx_id, "insufficient asset units");
                };
                a_map.insert((*trader, *asset_id), rem_units);
                for (maker, gain_u) in ob_maker_assets {
                    let base = a_map
                        .get(&(maker, *asset_id))
                        .copied()
                        .or_else(|| state.asset_balances.get(&(maker, *asset_id)).copied())
                        .unwrap_or(0);
                    let Some(next_u) = base.checked_add(gain_u) else {
                        return reject(state, *tx_id, "maker token balance overflow");
                    };
                    a_map.insert((maker, *asset_id), next_u);
                }
                let Some(new_xcr) = trader_xcr
                    .checked_add(Amount::from_bits(ob_effective))
                    .and_then(|v| v.checked_sub(*fee))
                else {
                    return reject(state, *tx_id, "insufficient XCR for fee");
                };
                let mut p_map: BTreeMap<Address, Amount> = BTreeMap::new();
                let mut stub_map = BTreeMap::new();
                p_map.insert(*trader, new_xcr);
                for (maker, refund_bits) in ob_maker_refunds {
                    if refund_bits == 0 {
                        continue;
                    }
                    if let Err(e) = crate::staged_ledger::credit_account_or_archived(
                        state,
                        &mut p_map,
                        &mut stub_map,
                        &maker,
                        Amount::from_bits(refund_bits),
                    ) {
                        return reject(state, *tx_id, e);
                    }
                }
                // `DA-P4-HIGH-02`: Release and refund any locked state bond on every resting
                // bid order closed by this orderbook swap fill.
                let mut bond_releases: Vec<WalRecord> = Vec::new();
                for ord in &ob_orders {
                    if ord.closed
                        && let Some((bond_owner, bond_bits)) =
                            state.locked_state_bond_with_owner(&ord.order_id)
                    {
                        if let Err(e) = crate::staged_ledger::credit_account_or_archived(
                            state,
                            &mut p_map,
                            &mut stub_map,
                            &bond_owner,
                            Amount::from_bits(bond_bits),
                        ) {
                            return reject(state, *tx_id, e);
                        }
                        bond_releases.push(WalRecord::SetStateBondLockWithOwner {
                            object_id: ord.order_id,
                            owner: bond_owner,
                            locked_bond_bits: 0,
                        });
                    }
                }
                let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
                records.push(WalRecord::UpsertLiquidityPool {
                    tx_id: *tx_id,
                    pool: None,
                    lp_updates: Vec::new(),
                    order_updates: ob_orders,
                    asset_updates: a_map.into_iter().map(|((o, a), u)| (o, a, u)).collect(),
                    account_updates: p_map.into_iter().collect(),
                    fee_burned: fs.burned,
                });
                records.extend(bond_releases);
                records.extend(crate::staged_ledger::archive_stub_record(stub_map));
                Change::receipt(
                    records,
                    Some(fs),
                    *tx_id,
                    Amount::from_bits(ob_effective),
                    format!(
                        "best-price swap via order book: sold {dx_units} `{ticker}` -> {}",
                        Amount::from_bits(ob_effective).format_symbolic()
                    ),
                )
            } else {
                reject(state, *tx_id, "best-price swap: sell output below min_out")
            }
        }
    }
}

/// What resting asks sell for a budget: units bought, coins spent, the asks as the fill
/// leaves them, and each maker's credit in bits.
type OrderbookBuyQuote = (u64, u128, Vec<StoredOrder>, Vec<(Address, u128)>);
/// What resting bids pay for units: units sold, coins paid, the bids as the fill leaves them,
/// each maker's units, and any storage-bond XCR refunded on closed bids.
type OrderbookSellQuote = (
    u64,
    u128,
    Vec<StoredOrder>,
    Vec<(Address, u64)>,
    Vec<(Address, u128)>,
);

fn quote_orderbook_buy(
    state: &LedgerState,
    asset_id: &Hash32,
    mut rem_budget_bits: u128,
) -> OrderbookBuyQuote {
    // `DA-P4-HIGH-05`: Use `O(log N + MAX_ORDER_FILLS_PER_TX)` price-time index instead of
    // scanning and sorting all resting orders on every swap.
    let best_asks: Vec<&StoredOrder> =
        if !state.open_order_index.is_empty() || state.book_orders.is_empty() {
            state.best_open_asks(asset_id, MAX_ORDER_FILLS_PER_TX)
        } else {
            let mut fallback: Vec<&StoredOrder> = state
                .book_orders
                .values()
                .filter(|o| {
                    !o.closed && o.is_sell_asset && o.asset_id == *asset_id && o.remaining_units > 0
                })
                .collect();
            fallback.sort_unstable_by(|a, b| {
                a.price_bits_per_unit
                    .cmp(&b.price_bits_per_unit)
                    .then_with(|| a.seq_priority.cmp(&b.seq_priority))
                    .then_with(|| a.order_id.cmp(&b.order_id))
            });
            fallback.truncate(MAX_ORDER_FILLS_PER_TX);
            fallback
        };
    let mut bought = 0u64;
    let mut spent = 0u128;
    let mut touched = Vec::new();
    let mut maker_credits = Vec::new();
    for base_ask in best_asks {
        let price = base_ask.price_bits_per_unit;
        if price == 0 {
            continue;
        }
        let affordable = u64::try_from(rem_budget_bits / price).unwrap_or(u64::MAX);
        if affordable == 0 {
            break;
        }
        let fill = base_ask.remaining_units.min(affordable);
        let Some(cost) = checked_quote_bits_u128(fill, price) else {
            break;
        };
        let Some(next_bought) = bought.checked_add(fill) else {
            break;
        };
        let mut ask = base_ask.clone();
        ask.remaining_units -= fill;
        let mut credit_bits = cost;
        if ask.remaining_units == 0 {
            let Some(total_credit) = credit_bits.checked_add(ask.escrowed_xcr.bits()) else {
                break;
            };
            ask.closed = true;
            credit_bits = total_credit;
            ask.escrowed_xcr = Amount::ZERO;
        }
        maker_credits.push((ask.maker, credit_bits));
        touched.push(ask);
        bought = next_bought;
        spent += cost;
        rem_budget_bits -= cost;
    }
    (bought, spent, touched, maker_credits)
}

fn quote_orderbook_sell(
    state: &LedgerState,
    asset_id: &Hash32,
    mut rem_units: u64,
) -> OrderbookSellQuote {
    // `DA-P4-HIGH-05`: Use `O(log N + MAX_ORDER_FILLS_PER_TX)` price-time index instead of
    // scanning and sorting all resting orders on every swap.
    let best_bids: Vec<&StoredOrder> = if !state.open_order_index.is_empty()
        || state.book_orders.is_empty()
    {
        state.best_open_bids(asset_id, MAX_ORDER_FILLS_PER_TX)
    } else {
        let mut fallback: Vec<&StoredOrder> = state
            .book_orders
            .values()
            .filter(|o| {
                !o.closed && !o.is_sell_asset && o.asset_id == *asset_id && o.remaining_units > 0
            })
            .collect();
        fallback.sort_unstable_by(|a, b| {
            b.price_bits_per_unit
                .cmp(&a.price_bits_per_unit)
                .then_with(|| a.seq_priority.cmp(&b.seq_priority))
                .then_with(|| a.order_id.cmp(&b.order_id))
        });
        fallback.truncate(MAX_ORDER_FILLS_PER_TX);
        fallback
    };
    let mut sold = 0u64;
    let mut out_bits = 0u128;
    let mut touched = Vec::new();
    let mut maker_assets = Vec::new();
    let mut maker_refunds = Vec::new();
    for base_bid in best_bids {
        if rem_units == 0 {
            break;
        }
        let price = base_bid.price_bits_per_unit;
        let fill = rem_units.min(base_bid.remaining_units);
        let Some(proceeds) = checked_quote_bits_u128(fill, price) else {
            break;
        };
        let Some(next_out_bits) = out_bits.checked_add(proceeds) else {
            break;
        };
        let Some(new_esc) = base_bid
            .escrowed_xcr
            .checked_sub(Amount::from_bits(proceeds))
        else {
            break;
        };
        let mut bid = base_bid.clone();
        bid.remaining_units -= fill;
        bid.escrowed_xcr = new_esc;
        if bid.remaining_units == 0 {
            bid.closed = true;
            if !bid.escrowed_xcr.is_zero() {
                maker_refunds.push((bid.maker, bid.escrowed_xcr.bits()));
                bid.escrowed_xcr = Amount::ZERO;
            }
        }
        maker_assets.push((bid.maker, fill));
        touched.push(bid);
        rem_units -= fill;
        sold += fill;
        out_bits = next_out_bits;
    }
    (sold, out_bits, touched, maker_assets, maker_refunds)
}

#[cfg(test)]
mod c19_wide_math_tests {
    use super::*;

    #[test]
    fn wide_ge_and_deep_pool_eval_handle_products_crossing_two_to_128() {
        // Construct deep reserves whose `reserve_xcr * reserve_asset` crosses 2^128
        // (`hi` increments while `lo` wraps below `k_before.lo`).
        let k_before = U256::from_hi_lo(1, u128::MAX - 5);
        let k_after = U256::from_hi_lo(2, 10);
        assert!(wide_ge(k_after, k_before));
        assert!(!wide_ge(k_before, k_after));

        let rxcr_bits = (1u128 << 80) + 123_456_789;
        let rast_units = (1u128 << 52) + 987_654; // product ~ 2^132 > 2^128
        let pool = StoredLiquidityPool::constant_product(
            Hash32([0x44; 32]),
            Amount::from_bits(rxcr_bits),
            rast_units,
            1_000_000,
        );
        let dx = 1u128 << 70;
        let (dy, updated) = eval_pool_leg(&pool, POOL_FEE_TIER_STANDARD_BPS, true, dx)
            .expect("valid deep constant-product swap must pass U256 invariant check");
        assert!(dy > 0);
        let prod_before = U256::mul_u128(pool.reserve_xcr.bits(), pool.reserve_asset);
        let prod_after = U256::mul_u128(updated.reserve_xcr.bits(), updated.reserve_asset);
        assert!(prod_before.hi > 0, "test must exercise > 2^128 product");
        assert!(prod_after >= prod_before);
    }
}
