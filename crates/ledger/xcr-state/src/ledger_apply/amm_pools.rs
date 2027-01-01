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

//! UpsertLiquidityPool.

use alloc::vec::Vec;
use xcr_primitives::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::{StoredLiquidityPool, StoredOrder};
use crate::state_leaves::{amm_lp_leaf_hash, amm_pool_leaf_hash};

impl LedgerState {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_upsert_liquidity_pool(
        &mut self,
        tx_id: Hash32,
        pool: Option<StoredLiquidityPool>,
        lp_updates: Vec<(Address, Hash32, u128)>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        if let Some(p) = pool {
            let new_active =
                p.total_lp_shares > 0 || !p.reserve_xcr.is_zero() || p.reserve_asset > 0;
            let new_locked = p.reserve_xcr.bits();
            let new_h = (update_acc && new_active).then(|| amm_pool_leaf_hash(&p));
            let old = self.liquidity_pools.insert(p.asset_id, p);
            let old_locked = old.as_ref().map_or(0, |o| o.reserve_xcr.bits());
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(old_locked)
                .saturating_add(new_locked);
            if update_acc {
                let old_h = old
                    .as_ref()
                    .filter(|o| {
                        o.total_lp_shares > 0 || !o.reserve_xcr.is_zero() || o.reserve_asset > 0
                    })
                    .map(amm_pool_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        for (owner, aid, new_shares) in lp_updates {
            let new_entry = (new_shares > 0).then_some(new_shares);
            let old_s = if new_shares == 0 {
                self.amm_lp_shares.remove(&(owner, aid))
            } else {
                self.amm_lp_shares.insert((owner, aid), new_shares)
            };
            self.adjust_amm_lp_protection(owner, old_s, new_entry);
            if update_acc {
                let old_h = old_s
                    .filter(|&s| s > 0)
                    .map(|s| amm_lp_leaf_hash(&owner, &aid, s));
                let new_h = (new_shares > 0).then(|| amm_lp_leaf_hash(&owner, &aid, new_shares));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.record_finalized_tx_mem(tx_id, update_acc);
    }
}
