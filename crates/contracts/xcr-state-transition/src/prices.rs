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

//! **Reference prices** and **local-currency payments**.
//!
//! A funded Account reports a price for a feed ([`NodeRpcRequest::SubmitPriceReport`]), at most
//! once a minute; the feed's reference price is the trimmed median of its reporters' latest
//! reports. [`NodeRpcRequest::LocalCurrencyPayment`] pays an amount in a local currency at that
//! reference price, up to the payer's limit. [`NodeRpcRequest::GetPoolsAndPrices`] lists the
//! liquidity pools and the feeds' reference prices.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::amm_pools::resolve_base_asset_and_tier;
use xcr_contracts::fiat_indexed_pay::{LocalCurrencyPayment, local_currency_pay_digest};
use xcr_contracts::oracle_feeds::{
    MAX_ORACLE_DEVIATION_BPS, ORACLE_REPORTER_BOND_BITS, compute_trimmed_median_micros,
    fiat_cents_to_xcr, is_valid_feed_id, oracle_report_passes_circuit_breaker, price_report_digest,
    verify_price_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::ledger_apply::{
    MAX_ACTIVE_PRICE_FEEDS, MAX_ORACLE_AGE_SECS, MAX_REPORTERS_PER_FEED,
};
use xcr_state::{ArchivedAccountStub, LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, MAX_READ_PAGE_ITEMS, Outcome, charge_split, debit_balance_checked, reject,
    require_weight_fee, unchanged, weight_min_fee,
};

/// Encodes a canonical 16-byte `LocalCurrencyPayment` wire salt embedding `deadline_unix` in the
/// first 8 little-endian bytes (`C-20`).
#[inline]
pub fn encode_local_currency_salt_with_deadline(deadline_unix: u64, nonce: [u8; 8]) -> [u8; 16] {
    let mut salt = [0u8; 16];
    salt[..8].copy_from_slice(&deadline_unix.to_le_bytes());
    salt[8..].copy_from_slice(&nonce);
    salt
}

/// Answers a [`NodeRpcRequest::GetPoolsAndPrices`]: up to 24 pools with liquidity and up to
/// 24 feeds with their reference price, filtering stale reports against the latest seal clock
/// (if known). Prefer [`pools_and_prices_at`] when an explicit `ctx.now_unix` is available.
pub fn pools_and_prices(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    pools_and_prices_at(req, state, 0)
}

/// Answers a [`NodeRpcRequest::GetPoolsAndPrices`] filtering expired oracle reports against
/// `now_unix` (`C-20`).
pub fn pools_and_prices_at(req: &NodeRpcRequest, state: &LedgerState, now_unix: u64) -> Outcome {
    let NodeRpcRequest::GetPoolsAndPrices = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    {
        let pools = state
            .liquidity_pools
            .values()
            .filter(|p| p.total_lp_shares > 0)
            .take(24)
            .map(|p| {
                let base_id = p.effective_base_asset_id();
                let ticker = if let Some(tok) = state.tokens.get(&base_id) {
                    if p.fee_bps == xcr_contracts::amm_pools::POOL_FEE_TIER_STANDARD_BPS {
                        tok.ticker.clone()
                    } else {
                        format!("{}@{}bps", tok.ticker, p.fee_bps)
                    }
                } else if let Some((base_id, tier_bps)) = resolve_base_asset_and_tier(
                    &p.asset_id,
                    state.tokens.keys().take(MAX_READ_PAGE_ITEMS),
                ) {
                    format!("{}@{}bps", state.tokens[&base_id].ticker, tier_bps)
                } else {
                    "ASSET".to_owned()
                };
                (
                    p.asset_id,
                    ticker,
                    p.reserve_xcr,
                    u64::try_from(p.reserve_asset).unwrap_or(u64::MAX),
                    u64::try_from(p.total_lp_shares).unwrap_or(u64::MAX),
                )
            })
            .collect();
        let feeds = state
            .price_feeds
            .iter()
            .filter_map(|(fid, reps)| {
                let funded_max_ts =
                    reps.iter()
                        .filter(|&(rep, &(_, ts))| {
                            state.accounts.get(rep).is_some_and(|a| {
                                a.state.balance.bits() >= ORACLE_REPORTER_BOND_BITS
                            }) && state.is_oracle_reporter_active(rep, ts, now_unix)
                        })
                        .map(|(_, &(_, ts))| ts)
                        .max()?;
                let ref_ts = if now_unix > 0 {
                    now_unix
                } else {
                    funded_max_ts
                };
                let active_prices: Vec<u64> =
                    reps.iter()
                        .filter(|&(rep, &(_, ts))| {
                            state.accounts.get(rep).is_some_and(|a| {
                                a.state.balance.bits() >= ORACLE_REPORTER_BOND_BITS
                            }) && state.is_oracle_reporter_active(rep, ts, ref_ts)
                        })
                        .map(|(_, &(p, _))| p)
                        .collect();
                let med = compute_trimmed_median_micros(&active_prices)?;
                Some((fid.clone(), med, active_prices.len() as u32, funded_max_ts))
            })
            .take(24)
            .collect();
        Outcome::Answer(NodeRpcResponse::PoolsAndPricesSnapshot { pools, feeds })
    }
}

/// Maximum future clock skew (`5 minutes` = `300s`) accepted on a price report (`STATE-08`).
pub const MAX_PRICE_REPORT_FUTURE_SKEW_SECS: u64 = 300;
/// Maximum past clock skew (`5 minutes` = `300s`) accepted on a price report (`H-4`).
pub const MAX_PRICE_REPORT_PAST_SKEW_SECS: u64 = 300;

/// Runs a [`NodeRpcRequest::SubmitPriceReport`].
pub fn submit_report(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let NodeRpcRequest::SubmitPriceReport {
        tx_id,
        reporter,
        reporter_pubkey,
        feed_id,
        price_micros,
        timestamp_unix,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    {
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(state, *tx_id, Amount::ZERO, "price report recorded");
        }
        let expected =
            price_report_digest(chain, reporter, feed_id, *price_micros, *timestamp_unix);
        if !is_valid_feed_id(feed_id)
            || *price_micros == 0
            || expected != *tx_id
            || !verify_price_sig_in(state, reporter_pubkey, reporter, tx_id, signature_bytes)
        {
            return reject(state, *tx_id, "invalid price report signature");
        }
        if ctx.now_unix == 0 {
            return reject(
                state,
                *tx_id,
                "seal timestamp must be non-zero for oracle reports",
            );
        }
        if *timestamp_unix
            > ctx
                .now_unix
                .saturating_add(MAX_PRICE_REPORT_FUTURE_SKEW_SECS)
        {
            return reject(
                state,
                *tx_id,
                "price report timestamp exceeds maximum future skew (300s)",
            );
        }
        if *timestamp_unix < ctx.now_unix.saturating_sub(MAX_PRICE_REPORT_PAST_SKEW_SECS) {
            return reject(
                state,
                *tx_id,
                "price report timestamp exceeds maximum past skew (300s)",
            );
        }
        let Some(rep_account) = state.accounts.get(reporter) else {
            return reject(
                state,
                *tx_id,
                "a price reporter's Pocket must hold >= 100 XCR bond",
            );
        };
        let rep_bal = rep_account.state.balance;
        if rep_bal.bits() < ORACLE_REPORTER_BOND_BITS {
            return reject(
                state,
                *tx_id,
                "a price reporter's Pocket must hold >= 100 XCR bond",
            );
        }
        let fee =
            weight_min_fee(req, ctx).max(Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS));
        let new_rep_bal = match debit_balance_checked(state, reporter, fee) {
            Ok(b) => b,
            Err(err) => return reject(state, *tx_id, err),
        };
        if new_rep_bal.bits() < ORACLE_REPORTER_BOND_BITS {
            return reject(
                state,
                *tx_id,
                "a price reporter's Pocket must keep >= 100 XCR bond after the report fee",
            );
        }
        // Always use `ctx.now_unix` (never reporter's `timestamp_unix`) for eviction checks.
        if !state.price_feeds.contains_key(feed_id)
            && state.price_feeds.len() >= MAX_ACTIVE_PRICE_FEEDS
            && state.evictable_oracle_feed(ctx.now_unix).is_none()
        {
            return reject(state, *tx_id, "maximum active price feeds reached");
        }
        if state
            .price_feeds
            .get(feed_id)
            .is_some_and(|m| !m.contains_key(reporter) && m.len() >= MAX_REPORTERS_PER_FEED)
            && state
                .evictable_oracle_reporter(feed_id, ctx.now_unix)
                .is_none()
        {
            return reject(state, *tx_id, "maximum reporters for feed reached");
        }
        if let Some(prev_ts) = state
            .price_feeds
            .get(feed_id)
            .and_then(|m| m.get(reporter))
            .map(|&(_, ts)| ts)
            && *timestamp_unix < prev_ts.saturating_add(60)
        {
            return reject(
                state,
                *tx_id,
                "stale or rate-limited price report (min 60s between updates)",
            );
        }
        // Enforce 15% deviation circuit breaker ONLY once >= 3 active bonded reporters have
        // established a quorum median (`C-20`), preventing a single `price_micros = 1` report
        // from permanently bricking the feed.
        if let Some(existing_reps) = state.price_feeds.get(feed_id) {
            let prev_prices: Vec<u64> = existing_reps
                .iter()
                .filter(|&(rep, &(_, ts))| {
                    state
                        .accounts
                        .get(rep)
                        .is_some_and(|a| a.state.balance.bits() >= ORACLE_REPORTER_BOND_BITS)
                        && ctx.now_unix.saturating_sub(ts) <= MAX_ORACLE_AGE_SECS
                })
                .map(|(_, &(p, _))| p)
                .collect();
            if !oracle_report_passes_circuit_breaker(
                &prev_prices,
                *price_micros,
                MAX_ORACLE_DEVIATION_BPS,
            ) {
                return reject(
                    state,
                    *tx_id,
                    "price report exceeds maximum 15% deviation circuit breaker",
                );
            }
        }
        let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
        records.push(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: Some((feed_id.clone(), *reporter, *price_micros, *timestamp_unix)),
            free_slot: None,
            account_updates: vec![(*reporter, new_rep_bal)],
            fee_burned: fs.burned,
        });
        // The feed as the record leaves it: this reporter's latest report replaces its last
        // (and evicts one stale/underfunded reporter when at the per-feed cap).
        let mut reports = state.price_feeds.get(feed_id).cloned().unwrap_or_default();
        if !reports.contains_key(reporter)
            && reports.len() >= MAX_REPORTERS_PER_FEED
            && let Some(victim) = state.evictable_oracle_reporter(feed_id, ctx.now_unix)
        {
            reports.remove(&victim);
        }
        reports.insert(*reporter, (*price_micros, *timestamp_unix));
        let ref_ts = ctx.now_unix;
        let prices: Vec<u64> = reports
            .iter()
            .filter(|&(rep, &(_, ts))| {
                let funded = if rep == reporter {
                    new_rep_bal.bits() >= ORACLE_REPORTER_BOND_BITS
                } else {
                    state
                        .accounts
                        .get(rep)
                        .is_some_and(|a| a.state.balance.bits() >= ORACLE_REPORTER_BOND_BITS)
                };
                funded && ref_ts.saturating_sub(ts) <= MAX_ORACLE_AGE_SECS
            })
            .map(|(_, &(p, _))| p)
            .collect();
        let med = compute_trimmed_median_micros(&prices).unwrap_or(*price_micros);
        Change::receipt(
            records,
            Some(fs),
            *tx_id,
            Amount::ZERO,
            format!(
                "price `{feed_id}` updated -> trimmed median = {}.{:06} ({} reporters)",
                med / 1_000_000,
                med % 1_000_000,
                prices.len()
            ),
        )
    }
}

/// Runs a deadline-bound V3 [`LocalCurrencyPayment`] at the feed's reference price (`C-20`),
/// mandatorily enforcing [`LocalCurrencyPayment::validate_deadline`] against `ctx.now_unix`.
pub fn local_currency_payment_v3(
    chain: &ChainDomain,
    payment: &LocalCurrencyPayment,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let tx_id = payment.tx_id;
    if state.spent_nullifiers.contains(&tx_id) {
        return unchanged(state, tx_id, payment.max_xcr_spend, "fiat payment settled");
    }
    if ctx.now_unix == 0 {
        return reject(state, tx_id, "seal timestamp must be non-zero");
    }
    if let Err(err) = payment.validate_deadline(ctx.now_unix) {
        return reject(state, tx_id, err);
    }
    if let Err(err) = payment.verify_in(state, chain, ctx.now_unix) {
        return reject(state, tx_id, err);
    }
    let req = NodeRpcRequest::LocalCurrencyPayment {
        tx_id: payment.tx_id,
        payer: payment.payer,
        payer_pubkey: payment.payer_pubkey,
        recipient: payment.recipient,
        feed_id: payment.feed_id.clone(),
        fiat_cents: payment.fiat_cents,
        max_xcr_spend: payment.max_xcr_spend,
        fee: payment.max_fee,
        salt: payment.salt,
        signature_bytes: payment.signature_bytes.clone(),
    };
    if require_weight_fee(&req, payment.max_fee, ctx).is_err() {
        return reject(state, tx_id, "invalid LocalCurrencyPayment fee");
    }
    settle_local_currency_payment(
        tx_id,
        &payment.payer,
        &payment.recipient,
        &payment.feed_id,
        payment.fiat_cents,
        payment.max_xcr_spend,
        payment.max_fee,
        state,
        ctx,
    )
}

/// Runs a [`NodeRpcRequest::LocalCurrencyPayment`] at the feed's reference price (`C-20`).
///
/// Accepts V3 deadline-bound payments (`XCR.PRICE.LOCAL_CURRENCY_PAY.V3`, embedding
/// `deadline_unix` in `salt[..8]`) and enforces [`LocalCurrencyPayment::validate_deadline`]
/// against `ctx.now_unix`. On Mainnet (`ctx.hybrid_accounts_only`), legacy deadline-less V2
/// payments are refused.
pub fn local_currency_payment(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::LocalCurrencyPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient,
        feed_id,
        fiat_cents,
        max_xcr_spend,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(state, *tx_id, *max_xcr_spend, "fiat payment settled");
    }
    if ctx.now_unix == 0 {
        return reject(state, *tx_id, "seal timestamp must be non-zero");
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *tx_id, "invalid LocalCurrencyPayment signature");
    }
    let mut deadline_bytes = [0u8; 8];
    deadline_bytes.copy_from_slice(&salt[..8]);
    let candidate_v3 = LocalCurrencyPayment {
        tx_id: *tx_id,
        payer: *payer,
        payer_pubkey: *payer_pubkey,
        recipient: *recipient,
        feed_id: feed_id.clone(),
        fiat_cents: *fiat_cents,
        max_xcr_spend: *max_xcr_spend,
        max_fee: *fee,
        deadline_unix: u64::from_le_bytes(deadline_bytes),
        salt: *salt,
        signature_bytes: signature_bytes.clone(),
    };
    if candidate_v3.expected_digest(chain) == *tx_id {
        if let Err(err) = candidate_v3.validate_deadline(ctx.now_unix) {
            return reject(state, *tx_id, err);
        }
        if let Err(err) = candidate_v3.verify_in(state, chain, ctx.now_unix) {
            return reject(state, *tx_id, err);
        }
    } else {
        if ctx.hybrid_accounts_only {
            return reject(
                state,
                *tx_id,
                "LocalCurrencyPayment requires V3 deadline_unix on this network",
            );
        }
        let expected_v2 = local_currency_pay_digest(
            chain,
            payer,
            recipient,
            feed_id,
            *fiat_cents,
            *max_xcr_spend,
            *fee,
            salt,
        );
        if expected_v2 != *tx_id
            || !verify_price_sig_in(state, payer_pubkey, payer, tx_id, signature_bytes)
        {
            return reject(state, *tx_id, "invalid LocalCurrencyPayment signature");
        }
    }
    settle_local_currency_payment(
        *tx_id,
        payer,
        recipient,
        feed_id,
        *fiat_cents,
        *max_xcr_spend,
        *fee,
        state,
        ctx,
    )
}

#[allow(clippy::too_many_arguments)]
fn settle_local_currency_payment(
    tx_id: Hash32,
    payer: &Address,
    recipient: &Address,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    fee: Amount,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    {
        let Some(reps) = state.price_feeds.get(feed_id) else {
            return reject(state, tx_id, "price feed not found");
        };
        let ref_ts = ctx.now_unix;
        let prices: Vec<u64> = reps
            .iter()
            .filter(|&(rep, &(_, ts))| {
                state
                    .accounts
                    .get(rep)
                    .is_some_and(|a| a.state.balance.bits() >= ORACLE_REPORTER_BOND_BITS)
                    && ref_ts.saturating_sub(ts) <= MAX_ORACLE_AGE_SECS
            })
            .map(|(_, &(p, _))| p)
            .collect();
        if prices.len() < ctx.min_oracle_quorum {
            return reject(state, tx_id, "insufficient oracle reporter quorum");
        }
        let Some(med_micros) = compute_trimmed_median_micros(&prices) else {
            return reject(state, tx_id, "no current price reports");
        };
        let Some(xcr_due) = fiat_cents_to_xcr(fiat_cents, med_micros) else {
            return reject(state, tx_id, "fiat-to-XCR conversion failed");
        };
        if xcr_due > max_xcr_spend {
            return reject(
                state,
                tx_id,
                "XCR at the reference price exceeds max_xcr_spend",
            );
        }
        if let Err(reason) = state.check_deposit_filter_allowed(payer, recipient, xcr_due) {
            return reject(state, tx_id, reason);
        }
        let net_payer_debit = if payer == recipient {
            fee
        } else {
            let Some(tot) = xcr_due.checked_add(fee) else {
                return reject(state, tx_id, "overflow");
            };
            tot
        };
        let p_new = match debit_balance_checked(state, payer, net_payer_debit) {
            Ok(b) => b,
            Err(err) => return reject(state, tx_id, err),
        };
        let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut archived_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
        accounts.insert(*payer, p_new);
        if payer != recipient
            && let Err(err) = credit_account_or_archived(
                state,
                &mut accounts,
                &mut archived_stubs,
                recipient,
                xcr_due,
            )
        {
            return reject(state, tx_id, err);
        }
        let account_updates: Vec<(Address, Amount)> = accounts.into_iter().collect();
        let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
        records.push(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id,
            oracle_report: None,
            free_slot: None,
            account_updates,
            fee_burned: fs.burned,
        });
        records.extend(archive_stub_record(archived_stubs));
        Change::receipt(
            records,
            Some(fs),
            tx_id,
            xcr_due,
            format!(
                "settled {}.{:02} via `{feed_id}` ({}.{:06}) -> {}",
                fiat_cents / 100,
                fiat_cents % 100,
                med_micros / 1_000_000,
                med_micros % 1_000_000,
                xcr_due.format_symbolic()
            ),
        )
    }
}
