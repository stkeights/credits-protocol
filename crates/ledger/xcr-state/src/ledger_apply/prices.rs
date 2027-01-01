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

//! The oracle-report update of UpsertPriceOrFreeTransfer.

use alloc::collections::BTreeMap;
use alloc::string::String;

use xcr_contracts::free_transfers::FREE_TRANSFER_MIN_BALANCE_BITS;
use xcr_primitives::Address;

use crate::ledger_state::LedgerState;
use crate::state_leaves::price_feed_leaf_hash;

/// Minimum live Account balance (`1 XCR`) a price-feed reporter must continue holding
/// for its report to count in the trimmed median or hold a reporter slot.
pub const ORACLE_MIN_REPORTER_BALANCE_BITS: u128 = FREE_TRANSFER_MIN_BALANCE_BITS;
/// Maximum age (`24 hours`) before a price-feed report is considered stale.
pub const MAX_ORACLE_AGE_SECS: u64 = 86_400;
/// Maximum distinct active price feeds tracked on-chain before stale feeds may be evicted.
pub const MAX_ACTIVE_PRICE_FEEDS: usize = 64;
/// Maximum reporters tracked per price feed before stale/underfunded reporters may be evicted.
pub const MAX_REPORTERS_PER_FEED: usize = 256;

impl LedgerState {
    /// Returns `true` when `reporter` currently holds at least [`ORACLE_MIN_REPORTER_BALANCE_BITS`]
    /// and (when `reference_ts > 0`) `report_ts` is within [`MAX_ORACLE_AGE_SECS`] of `reference_ts`.
    pub fn is_oracle_reporter_active(
        &self,
        reporter: &Address,
        report_ts: u64,
        reference_ts: u64,
    ) -> bool {
        let funded = self
            .accounts
            .get(reporter)
            .is_some_and(|a| a.state.balance.bits() >= ORACLE_MIN_REPORTER_BALANCE_BITS);
        let fresh =
            reference_ts == 0 || reference_ts.saturating_sub(report_ts) <= MAX_ORACLE_AGE_SECS;
        funded && fresh
    }

    /// Deterministically selects one stale or underfunded reporter in `feed_id` eligible for
    /// eviction at `reference_ts` (oldest timestamp first, then smallest address).
    pub fn evictable_oracle_reporter(&self, feed_id: &str, reference_ts: u64) -> Option<Address> {
        let reps = self.price_feeds.get(feed_id)?;
        reps.iter()
            .filter(|&(rep, &(_, ts))| !self.is_oracle_reporter_active(rep, ts, reference_ts))
            .min_by_key(|&(rep, &(_, ts))| (ts, *rep))
            .map(|(&rep, _)| rep)
    }

    /// Deterministically selects one stale/unfunded feed eligible for eviction at `reference_ts`
    /// (every reporter on the feed is stale or underfunded; oldest latest timestamp first, then
    /// lexicographically smallest feed id).
    pub fn evictable_oracle_feed(&self, reference_ts: u64) -> Option<String> {
        self.price_feeds
            .iter()
            .filter(|(_, reps)| {
                reps.iter()
                    .all(|(rep, &(_, ts))| !self.is_oracle_reporter_active(rep, ts, reference_ts))
            })
            .min_by(|(fid_a, reps_a), (fid_b, reps_b)| {
                let max_a = reps_a.values().map(|&(_, ts)| ts).max().unwrap_or(0);
                let max_b = reps_b.values().map(|&(_, ts)| ts).max().unwrap_or(0);
                max_a.cmp(&max_b).then_with(|| fid_a.cmp(fid_b))
            })
            .map(|(fid, _)| fid.clone())
    }

    pub(super) fn apply_oracle_report(
        &mut self,
        oracle_report: Option<(String, Address, u64, u64)>,
        update_acc: bool,
    ) {
        if let Some((feed, rep, price, ts)) = oracle_report {
            if !self.price_feeds.contains_key(&feed)
                && self.price_feeds.len() >= MAX_ACTIVE_PRICE_FEEDS
            {
                let Some(stale_feed) = self.evictable_oracle_feed(ts) else {
                    return; // Hard cap: all feeds are active/fresh.
                };
                if let Some(evicted_reps) = self.price_feeds.remove(&stale_feed)
                    && update_acc
                {
                    for (r, (old_p, old_ts)) in evicted_reps {
                        self.state_tree.remove(&price_feed_leaf_hash(
                            &stale_feed,
                            &r,
                            old_p,
                            old_ts,
                        ));
                    }
                }
            }
            if let Some(reps) = self.price_feeds.get(&feed)
                && !reps.contains_key(&rep)
                && reps.len() >= MAX_REPORTERS_PER_FEED
            {
                let Some(victim) = self.evictable_oracle_reporter(&feed, ts) else {
                    return; // Hard cap: all reporters on this feed are active/fresh.
                };
                if let Some(reps_mut) = self.price_feeds.get_mut(&feed)
                    && let Some((old_p, old_ts)) = reps_mut.remove(&victim)
                    && update_acc
                {
                    self.state_tree
                        .remove(&price_feed_leaf_hash(&feed, &victim, old_p, old_ts));
                }
            }
            let new_h = update_acc.then(|| price_feed_leaf_hash(&feed, &rep, price, ts));
            let old_entry = if let Some(reps) = self.price_feeds.get_mut(&feed) {
                reps.insert(rep, (price, ts))
            } else {
                let mut reps = BTreeMap::new();
                reps.insert(rep, (price, ts));
                self.price_feeds.insert(feed.clone(), reps);
                None
            };
            if update_acc {
                let old_h = old_entry
                    .map(|(old_p, old_ts)| price_feed_leaf_hash(&feed, &rep, old_p, old_ts));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }
}
