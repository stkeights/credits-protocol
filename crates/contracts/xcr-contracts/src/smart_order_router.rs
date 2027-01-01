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

//! Hybrid AMM + CLOB smart order routing (`BestPriceQuote`, `quote_best_price_swap`,
//! `quote_best_price_swap_tiers`, `best_price_swap_digest`).

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use crate::amm_pools::{
    CANONICAL_POOL_FEE_TIERS_BPS, POOL_FEE_TIER_STANDARD_BPS, U256, mul_div_floor_u128,
    pool_swap_out_with_fee_bps_u128,
};

#[allow(clippy::too_many_arguments)]
pub fn best_price_swap_digest(
    chain: &ChainDomain,
    trader: &Address,
    asset_id: &Hash32,
    is_buy_asset: bool,
    amount_in_bits_or_units: u128,
    min_out_units_or_bits: u128,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POOL.BEST_PRICE_SWAP.V2",
        chain,
        &[
            trader.as_bytes(),
            asset_id.as_bytes(),
            &[is_buy_asset as u8],
            &amount_in_bits_or_units.to_le_bytes(),
            &min_out_units_or_bits.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// V3 smart-order-router swap digest binding `deadline_unix`.
#[allow(clippy::too_many_arguments)]
pub fn best_price_swap_digest_v2(
    chain: &ChainDomain,
    trader: &Address,
    asset_id: &Hash32,
    is_buy_asset: bool,
    amount_in_bits_or_units: u128,
    min_out_units_or_bits: u128,
    deadline_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POOL.BEST_PRICE_SWAP.V3",
        chain,
        &[
            trader.as_bytes(),
            asset_id.as_bytes(),
            &[is_buy_asset as u8],
            &amount_in_bits_or_units.to_le_bytes(),
            &min_out_units_or_bits.to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_best_price_swap(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: &Hash32,
    is_buy_asset: bool,
    amount_in_bits_or_units: u128,
    min_out_units_or_bits: u128,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if amount_in_bits_or_units == 0 {
        return Err("swap input must be > 0");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let trader = kp.address();
    let tx_id = best_price_swap_digest(
        chain,
        &trader,
        asset_id,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        fee,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((trader, kp.public_key(), tx_id, signature_bytes))
}

/// Single resting price level on the limit order book, used to quote best-price routing against
/// the AMM liquidity pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BookLevel {
    pub price_bits_per_unit: u128,
    pub remaining_units: u64,
    /// XCR the maker escrowed (bids only; asks may pass `u128::MAX`).
    pub escrowed_xcr_bits: u128,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapVenue {
    LiquidityPool = 0,
    LimitOrderbook = 1,
    NoLiquidity = 2,
}

const _: () = assert!(core::mem::size_of::<SwapVenue>() == 1);

/// What a best-price swap would return, as quoted before signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BestPriceQuote {
    pub amm_out: u128,
    pub orderbook_out: u128,
    pub best_out: u128,
    pub min_out_after_slippage: u128,
    pub venue: SwapVenue,
    pub price_impact_bps: u64,
}

/// One live canonical fee tier, in `CANONICAL_POOL_FEE_TIERS_BPS` order with empty tiers removed.
struct ActiveTier {
    fee_bps: u16,
    reserve_in: u128,
    reserve_out: u128,
}

fn active_tiers(tiers: [Option<(u128, u128)>; 3], buy_asset: bool) -> Vec<ActiveTier> {
    let mut active = Vec::with_capacity(3);
    for (slot, fee_bps) in CANONICAL_POOL_FEE_TIERS_BPS.into_iter().enumerate() {
        let Some((reserve_xcr, reserve_asset)) = tiers[slot] else {
            continue;
        };
        if reserve_xcr == 0 || reserve_asset == 0 {
            continue;
        }
        let (reserve_in, reserve_out) = if buy_asset {
            (reserve_xcr, reserve_asset)
        } else {
            (reserve_asset, reserve_xcr)
        };
        active.push(ActiveTier {
            fee_bps,
            reserve_in,
            reserve_out,
        });
    }
    active
}

/// Constant-product output for `dx` into `tier`. `None` when the pool cannot take the input
/// or would be asked to pay its whole output reserve. The product of reserves does not fall.
fn leg_out(tier: &ActiveTier, dx: u128) -> Option<u128> {
    if dx == 0 {
        return None;
    }
    let new_in = tier.reserve_in.checked_add(dx)?;
    let dy = pool_swap_out_with_fee_bps_u128(tier.reserve_in, tier.reserve_out, dx, tier.fee_bps)?;
    let new_out = tier.reserve_out.checked_sub(dy)?;
    if new_out == 0 {
        return None;
    }
    let k_before = U256::mul_u128(tier.reserve_in, tier.reserve_out);
    let k_after = U256::mul_u128(new_in, new_out);
    (k_after >= k_before).then_some(dy)
}

fn consider_split(
    active: &[ActiveTier],
    dx_total: u128,
    alloc: &[u128; 3],
    best: &mut (u128, [u128; 3]),
) {
    let n = active.len();
    let mut sum_dx = 0u128;
    for dx in &alloc[..n] {
        let Some(next) = sum_dx.checked_add(*dx) else {
            return;
        };
        sum_dx = next;
    }
    if sum_dx != dx_total {
        return;
    }
    let mut dy_total = 0u128;
    let mut legs = 0usize;
    for (idx, tier) in active.iter().enumerate() {
        let dx = alloc[idx];
        if dx == 0 {
            continue;
        }
        let Some(dy) = leg_out(tier, dx) else {
            return;
        };
        let Some(next) = dy_total.checked_add(dy) else {
            return;
        };
        dy_total = next;
        legs += 1;
    }
    if dy_total == 0 || legs == 0 {
        return;
    }
    let prev_legs = best.1[..n].iter().filter(|dx| **dx > 0).count();
    let better = dy_total > best.0 || (dy_total == best.0 && best.0 > 0 && legs < prev_legs);
    if better {
        *best = (dy_total, *alloc);
    }
}

/// Split `dx_total` across `active` the same way the on-chain router does: every single tier,
/// a 1/16 weight grid, a 1% greedy pass, then a short coordinate refinement. The returned
/// output is the sum of per-pool quotes, so it never asks a pool for more than it can pay.
fn quote_tier_split(active: &[ActiveTier], dx_total: u128) -> (u128, [u128; 3]) {
    if dx_total == 0 || active.is_empty() {
        return (0, [0; 3]);
    }
    let n = active.len();
    let mut best: (u128, [u128; 3]) = (0, [0; 3]);

    for idx in 0..n {
        let mut alloc = [0u128; 3];
        alloc[idx] = dx_total;
        consider_split(active, dx_total, &alloc, &mut best);
    }

    if n >= 2 && dx_total >= 2 {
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
                    let share = mul_div_floor_u128(dx_total, weights[idx], 16).unwrap_or(0);
                    alloc[idx] = share;
                    assigned += share;
                }
                alloc[max_w_idx] += dx_total - assigned;
                consider_split(active, dx_total, &alloc, &mut best);
            }
        }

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
                let cand_dy = leg_out(&active[idx], cand_dx).unwrap_or(0);
                if cand_dy > cur_out[idx] {
                    let gain = cand_dy - cur_out[idx];
                    if best_pool.is_none_or(|(_, best_gain, _)| gain > best_gain) {
                        best_pool = Some((idx, gain, cand_dy));
                    }
                }
            }
            if let Some((idx, _, new_dy)) = best_pool {
                greedy[idx] += delta;
                cur_out[idx] = new_dy;
            } else {
                let fallback = (0..n).max_by_key(|&idx| greedy[idx]).unwrap_or(0);
                greedy[fallback] += delta;
                cur_out[fallback] = leg_out(&active[fallback], greedy[fallback]).unwrap_or(0);
            }
        }
        consider_split(active, dx_total, &greedy, &mut best);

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
                            cand[from] -= step_size;
                            cand[to] += step_size;
                            consider_split(active, dx_total, &cand, &mut best);
                        }
                    }
                    if best.0 == prev_best_dy {
                        break;
                    }
                }
            }
        }
    }

    (best.0, best.1)
}

fn input_reserve_impact(amount_in: u128, active: &[ActiveTier], alloc: &[u128; 3]) -> u64 {
    let mut used = 0u128;
    for (idx, tier) in active.iter().enumerate() {
        if alloc[idx] > 0 {
            used = used.saturating_add(tier.reserve_in);
        }
    }
    if used == 0 {
        return 0;
    }
    let denom = used.saturating_add(amount_in);
    mul_div_floor_u128(amount_in, 10_000, denom)
        .unwrap_or(10_000)
        .min(10_000) as u64
}

fn quote_book_buy(amount_in: u128, asks: impl IntoIterator<Item = BookLevel>) -> u128 {
    let mut left = amount_in;
    let mut units = 0u128;
    for ask in asks {
        if ask.price_bits_per_unit == 0 || left < ask.price_bits_per_unit {
            break;
        }
        let take = (left / ask.price_bits_per_unit).min(u128::from(ask.remaining_units));
        if take == 0 {
            break;
        }
        units = units.saturating_add(take);
        left = left.saturating_sub(take.saturating_mul(ask.price_bits_per_unit));
    }
    units
}

fn quote_book_sell(amount_in: u128, bids: impl IntoIterator<Item = BookLevel>) -> u128 {
    let mut left = amount_in;
    let mut bits = 0u128;
    for bid in bids {
        if left == 0 {
            break;
        }
        let take = left.min(u128::from(bid.remaining_units));
        let Some(payout) = take.checked_mul(bid.price_bits_per_unit) else {
            continue;
        };
        if payout > bid.escrowed_xcr_bits {
            continue;
        }
        bits = bits.saturating_add(payout);
        left -= take;
    }
    if left == 0 { bits } else { 0 }
}

fn assemble_quote(
    amm_out: u128,
    orderbook_out: u128,
    pool_impact_bps: u64,
    slippage_bps: u64,
) -> BestPriceQuote {
    let (best_out, venue) = if amm_out >= orderbook_out && amm_out > 0 {
        (amm_out, SwapVenue::LiquidityPool)
    } else if orderbook_out > 0 {
        (orderbook_out, SwapVenue::LimitOrderbook)
    } else {
        (0, SwapVenue::NoLiquidity)
    };
    let slip = slippage_bps.min(5_000);
    let min_out = mul_div_floor_u128(best_out, u128::from(10_000 - slip), 10_000).unwrap_or(0);
    BestPriceQuote {
        amm_out,
        orderbook_out,
        best_out,
        min_out_after_slippage: min_out.max(u128::from(best_out > 0)),
        venue,
        price_impact_bps: if venue == SwapVenue::LiquidityPool {
            pool_impact_bps
        } else {
            0
        },
    }
}

/// Quotes the standard `30 bps` (`0.30%`) pool and the limit order book, and picks whichever
/// pays more.
///
/// `pool` is `(reserve_xcr_bits, reserve_asset_units)` and is always priced at `30 bps`.
/// Callers that still have only that pool keep this signature. When the `5 bps` or `100 bps`
/// tiers also hold reserves, [`quote_best_price_swap_tiers`] splits the input across the
/// active tiers the way the on-chain router does, then compares that split with the book.
///
/// - `asks` must be cheapest first, `bids` highest first.
/// - `amount_in` is XCR bits when buying the asset, whole asset units when selling it; the
///   outputs are in the other unit.
/// - The book only fills a sell when the whole amount fits, as the contract does.
pub fn quote_best_price_swap(
    pool: Option<(u128, u128)>,
    asks: impl IntoIterator<Item = BookLevel>,
    bids: impl IntoIterator<Item = BookLevel>,
    buy_asset: bool,
    amount_in: u128,
    slippage_bps: u64,
) -> BestPriceQuote {
    let mut tiers = [None; 3];
    for (slot, fee_bps) in CANONICAL_POOL_FEE_TIERS_BPS.into_iter().enumerate() {
        if fee_bps == POOL_FEE_TIER_STANDARD_BPS {
            tiers[slot] = pool;
        }
    }
    quote_best_price_swap_tiers(tiers, asks, bids, buy_asset, amount_in, slippage_bps)
}

/// Quotes a split across the canonical `5 / 30 / 100 bps` pools and the limit order book,
/// and picks whichever pays more.
///
/// `tiers` is `[5 bps, 30 bps, 100 bps]`, the same order as
/// [`crate::amm_pools::CANONICAL_POOL_FEE_TIERS_BPS`]. Each entry is
/// `(reserve_xcr_bits, reserve_asset_units)`. `None` or a zero reserve skips that tier.
/// One active `30 bps` pool matches [`quote_best_price_swap`].
///
/// The split is the on-chain search (single tiers, a 1/16 grid, a greedy pass, then a short
/// refinement). Every leg is a constant-product quote that leaves the output reserve above
/// zero, so the total never asks a pool for more than it can pay. Book rules match
/// [`quote_best_price_swap`].
pub fn quote_best_price_swap_tiers(
    tiers: [Option<(u128, u128)>; 3],
    asks: impl IntoIterator<Item = BookLevel>,
    bids: impl IntoIterator<Item = BookLevel>,
    buy_asset: bool,
    amount_in: u128,
    slippage_bps: u64,
) -> BestPriceQuote {
    if amount_in == 0 {
        return BestPriceQuote {
            amm_out: 0,
            orderbook_out: 0,
            best_out: 0,
            min_out_after_slippage: 0,
            venue: SwapVenue::NoLiquidity,
            price_impact_bps: 0,
        };
    }
    let active = active_tiers(tiers, buy_asset);
    let (amm_out, alloc) = quote_tier_split(&active, amount_in);
    let impact = input_reserve_impact(amount_in, &active, &alloc);
    let orderbook_out = if buy_asset {
        quote_book_buy(amount_in, asks)
    } else {
        quote_book_sell(amount_in, bids)
    };
    assemble_quote(amm_out, orderbook_out, impact, slippage_bps)
}

/// Reference price in bits per asset unit: the book's mid when both sides exist, otherwise
/// the pool ratio, otherwise whichever side of the book exists.
pub fn reference_mid_price(
    best_ask: Option<u128>,
    best_bid: Option<u128>,
    pool: Option<(u128, u128)>,
) -> Option<u128> {
    match (best_ask, best_bid) {
        (Some(a), Some(b)) => Some((a / 2) + (b / 2) + ((a % 2 + b % 2) / 2)),
        _ => pool
            .filter(|(x, a)| *x > 0 && *a > 0)
            .map(|(x, a)| (x / a).max(1))
            .or(best_ask)
            .or(best_bid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amm_pools::{pool_matching_units, pool_swap_out, pool_swap_out_with_fee_bps};

    fn ask(units: u64, price: u128) -> BookLevel {
        BookLevel {
            price_bits_per_unit: price,
            remaining_units: units,
            escrowed_xcr_bits: u128::MAX,
        }
    }

    fn bid(units: u64, price: u128) -> BookLevel {
        BookLevel {
            price_bits_per_unit: price,
            remaining_units: units,
            escrowed_xcr_bits: u128::from(units) * price,
        }
    }

    #[test]
    fn smart_quote_picks_the_venue_that_pays_more() {
        // Deep pool beats a thin book.
        let q = quote_best_price_swap(
            Some((10_000_000, 1_000)),
            [ask(1, 10_000)],
            [],
            true,
            1_000_000,
            100,
        );
        assert_eq!(q.venue, SwapVenue::LiquidityPool);
        assert!(q.best_out > 1 && q.min_out_after_slippage < q.best_out);
        assert!(q.price_impact_bps > 0);

        // No pool: the book is the only venue and carries no price impact.
        let q = quote_best_price_swap(None, [ask(10, 1_000)], [], true, 5_000, 0);
        assert_eq!(
            (q.venue, q.best_out, q.price_impact_bps),
            (SwapVenue::LimitOrderbook, 5, 0)
        );
    }

    #[test]
    fn smart_quote_only_fills_a_sell_from_the_book_when_it_all_fits() {
        assert_eq!(
            quote_best_price_swap(None, [], [bid(3, 1_000)], false, 5, 0).venue,
            SwapVenue::NoLiquidity
        );
        assert_eq!(
            quote_best_price_swap(None, [], [bid(3, 1_000)], false, 3, 0).best_out,
            3_000
        );
    }

    #[test]
    fn smart_quote_of_nothing_is_no_liquidity() {
        let q = quote_best_price_swap(Some((1_000, 1_000)), [], [], true, 0, 50);
        assert_eq!(
            (q.venue, q.best_out, q.min_out_after_slippage),
            (SwapVenue::NoLiquidity, 0, 0)
        );
    }

    #[test]
    fn mid_price_prefers_the_book_then_the_pool() {
        assert_eq!(
            reference_mid_price(Some(200), Some(150), Some((1, 1))),
            Some(175)
        );
        assert_eq!(
            reference_mid_price(Some(200), None, Some((10_000_000, 1_000))),
            Some(10_000)
        );
        assert_eq!(reference_mid_price(Some(200), None, None), Some(200));
        assert_eq!(reference_mid_price(None, None, Some((0, 5))), None);
        assert_eq!(
            pool_matching_units((10_000_000, 1_000), 5_000_000),
            Some(500)
        );
        assert_eq!(pool_matching_units((0, 1_000), 5), None);
    }

    fn assert_split_is_payable(
        tiers: [Option<(u128, u128)>; 3],
        buy_asset: bool,
        amount_in: u128,
    ) -> (BestPriceQuote, u128, usize) {
        let q = quote_best_price_swap_tiers(tiers, [], [], buy_asset, amount_in, 0);
        let active = active_tiers(tiers, buy_asset);
        let best_single = active
            .iter()
            .filter_map(|tier| {
                pool_swap_out_with_fee_bps(
                    tier.reserve_in,
                    tier.reserve_out,
                    amount_in,
                    tier.fee_bps,
                )
            })
            .max()
            .unwrap();
        assert!(q.amm_out >= best_single);
        let (split_out, alloc) = quote_tier_split(&active, amount_in);
        assert_eq!(split_out, q.amm_out);
        let mut paid = 0u128;
        let mut spent = 0u128;
        let mut legs = 0usize;
        for (idx, tier) in active.iter().enumerate() {
            let dx = alloc[idx];
            spent = spent.checked_add(dx).unwrap();
            if dx == 0 {
                continue;
            }
            let dy =
                pool_swap_out_with_fee_bps(tier.reserve_in, tier.reserve_out, dx, tier.fee_bps)
                    .unwrap();
            assert!(dy > 0 && dy < tier.reserve_out);
            assert!(tier.reserve_in.checked_add(dx).is_some());
            paid = paid.checked_add(dy).unwrap();
            legs += 1;
        }
        assert_eq!(spent, amount_in);
        assert_eq!(paid, q.amm_out);
        let cap: u128 = active.iter().map(|tier| tier.reserve_out - 1).sum();
        assert!(q.amm_out <= cap);
        assert_eq!((q.venue, q.best_out), (SwapVenue::LiquidityPool, q.amm_out));
        assert!(q.price_impact_bps > 0);
        (q, best_single, legs)
    }

    #[test]
    fn quote_best_price_tiers_split_pays_at_least_the_best_tier_and_conserves() {
        // Same shape as the on-chain 5/30/100 split: 20 XCR : 20,000 units in each tier.
        const X: u128 = 20_000_000;
        const Y: u128 = 20_000;
        let tiers = [Some((X, Y)), Some((X, Y)), Some((X, Y))];

        let (buy, best_buy, buy_legs) = assert_split_is_payable(tiers, true, 15_000_000);
        assert!(buy.amm_out > best_buy);
        assert!(buy_legs >= 2);

        let (sell, best_sell, sell_legs) = assert_split_is_payable(tiers, false, 15_000);
        assert!(sell.amm_out > best_sell);
        assert!(sell_legs >= 2);

        // A deep book still beats the split. The AMM figure stays the payable split.
        let book =
            quote_best_price_swap_tiers(tiers, [ask(15_000_000, 1)], [], true, 15_000_000, 0);
        assert_eq!(book.amm_out, buy.amm_out);
        assert!(book.orderbook_out > book.amm_out);
        assert_eq!(
            (book.venue, book.best_out, book.price_impact_bps),
            (SwapVenue::LimitOrderbook, book.orderbook_out, 0)
        );
    }

    #[test]
    fn quote_best_price_tiers_only_standard_pool_matches_single_quote() {
        let pool = (10_000_000u128, 1_000u128);
        let single = quote_best_price_swap(Some(pool), [ask(1, 10_000)], [], true, 1_000_000, 100);
        let tiers = quote_best_price_swap_tiers(
            [None, Some(pool), Some((0, 50))],
            [ask(1, 10_000)],
            [],
            true,
            1_000_000,
            100,
        );
        assert_eq!(tiers, single);
        assert_eq!(
            single.amm_out,
            pool_swap_out(pool.0, pool.1, 1_000_000).unwrap()
        );
        assert_eq!(single.venue, SwapVenue::LiquidityPool);

        let sell = quote_best_price_swap(Some(pool), [], [bid(3, 1_000)], false, 3, 0);
        let sell_tiers =
            quote_best_price_swap_tiers([None, Some(pool), None], [], [bid(3, 1_000)], false, 3, 0);
        assert_eq!(sell_tiers, sell);

        let zero = quote_best_price_swap(Some(pool), [], [], true, 0, 50);
        let zero_tiers = quote_best_price_swap_tiers([None, Some(pool), None], [], [], true, 0, 50);
        assert_eq!(zero, zero_tiers);
        assert_eq!(zero.venue, SwapVenue::NoLiquidity);

        let book = quote_best_price_swap(None, [ask(10, 1_000)], [], true, 5_000, 0);
        let book_tiers =
            quote_best_price_swap_tiers([None, None, None], [ask(10, 1_000)], [], true, 5_000, 0);
        assert_eq!(book, book_tiers);
        assert_eq!(book.venue, SwapVenue::LimitOrderbook);
    }
}
