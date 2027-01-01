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

//! The free-slot update of UpsertPriceOrFreeTransfer.

use xcr_primitives::Address;

use crate::ledger_state::LedgerState;
use crate::state_leaves::free_transfer_slot_leaf_hash;

/// Maximum number of expired free-transfer counters evicted per seal in
/// [`LedgerState::apply_prune_free_transfers_before_day`] (`DA-P4-HIGH-05`), guaranteeing bounded
/// per-seal work even after millions of prior-day free transfers.
pub const MAX_FREE_TRANSFERS_PRUNE_PER_SEAL: usize = 16_384;

impl LedgerState {
    pub(super) fn apply_free_slot(
        &mut self,
        free_slot: Option<(Address, u64, u8)>,
        update_acc: bool,
    ) {
        if let Some((snd, day, used)) = free_slot {
            let old_used = self.free_transfers_used_today.insert((snd, day), used);
            self.adjust_free_transfer_index((snd, day), old_used.is_some(), true);
            if update_acc && old_used != Some(used) {
                let old_h = old_used
                    .filter(|&u| u > 0)
                    .map(|u| free_transfer_slot_leaf_hash(&snd, day, u));
                let new_h = (used > 0).then(|| free_transfer_slot_leaf_hash(&snd, day, used));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }

    /// Applies [`crate::WalRecord::PruneFreeTransfersBeforeDay`], deterministically removing up to
    /// [`MAX_FREE_TRANSFERS_PRUNE_PER_SEAL`] oldest entries in `free_transfers_used_today` with
    /// `day < min_keep_day` and removing their `free_transfer_slot_leaf_hash` from `state_tree`
    /// when `update_acc` is true (`EX-05`, `DA-P4-HIGH-05`).
    #[must_use]
    pub fn apply_prune_free_transfers_before_day(
        &mut self,
        min_keep_day: u64,
        update_acc: bool,
    ) -> usize {
        let stale =
            self.free_transfers_before_day_capped(min_keep_day, MAX_FREE_TRANSFERS_PRUNE_PER_SEAL);
        if stale.is_empty() {
            return 0;
        }
        let in_sync = self.free_transfers_by_day_in_sync();
        for ((snd, day), used) in &stale {
            let removed = self.free_transfers_used_today.remove(&(*snd, *day));
            if in_sync {
                self.adjust_free_transfer_index((*snd, *day), removed.is_some(), false);
            }
            if update_acc && *used > 0 {
                let old_h = free_transfer_slot_leaf_hash(snd, *day, *used);
                self.state_tree.replace(Some(&old_h), None);
            }
        }
        if !in_sync {
            self.rebuild_free_transfers_by_day_index();
        }
        stale.len()
    }

    /// Prunes free-transfer counters strictly older than `min_day - 1`, keeping `state_tree`
    /// synchronized (`STATE-01`) and preserving the `±1` day safety margin.
    pub fn prune_free_transfers_before_day(&mut self, min_day: u64) -> usize {
        self.apply_prune_free_transfers_before_day(min_day.saturating_sub(1), true)
    }
}
