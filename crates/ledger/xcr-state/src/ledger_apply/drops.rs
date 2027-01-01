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

//! The drop update of UpsertHeldFundsOrBurn.

use crate::ledger_state::LedgerState;
use crate::records::StoredDrop;
use crate::state_leaves::drop_leaf_hash;

impl LedgerState {
    pub(super) fn apply_drop(&mut self, drop_entry: Option<StoredDrop>, update_acc: bool) {
        if let Some(rp) = drop_entry {
            let did = rp.drop_id;
            let new_locked = if rp.remaining_claims > 0 {
                rp.each_amount
                    .bits()
                    .saturating_mul(rp.remaining_claims as u128)
            } else {
                0
            };
            let new_active = rp.remaining_claims > 0;
            let new_h = (update_acc && new_active).then(|| drop_leaf_hash(&rp));
            // Exhausted drops (`remaining_claims == 0`) do not enter `state_tree`; prune from hot RAM.
            let old = if !new_active {
                self.drops.remove(&did)
            } else {
                self.drops.insert(did, rp)
            };
            let new_stored = new_active.then(|| self.drops.get(&did).cloned()).flatten();
            self.adjust_drop_protection(old.as_ref(), new_stored.as_ref());
            let old_locked = old
                .as_ref()
                .filter(|o| o.remaining_claims > 0)
                .map_or(0, |o| {
                    o.each_amount
                        .bits()
                        .saturating_mul(o.remaining_claims as u128)
                });
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(old_locked)
                .saturating_add(new_locked);
            if update_acc {
                let old_h = old
                    .as_ref()
                    .filter(|o| o.remaining_claims > 0)
                    .map(drop_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }
}
