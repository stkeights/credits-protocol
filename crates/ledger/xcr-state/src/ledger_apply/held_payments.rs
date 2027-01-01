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

//! The held-payment update of UpsertHeldFundsOrBurn.

use crate::ledger_state::LedgerState;
use crate::records::StoredHeldPayment;
use crate::state_leaves::held_payment_leaf_hash;

impl LedgerState {
    pub(super) fn apply_held_payment(
        &mut self,
        held_payment: Option<StoredHeldPayment>,
        update_acc: bool,
    ) {
        if let Some(cl) = held_payment {
            let cid = cl.claim_id;
            let new_locked = if !cl.closed { cl.amount.bits() } else { 0 };
            let new_open = !cl.closed;
            let new_h = (update_acc && new_open).then(|| held_payment_leaf_hash(&cl));
            // Closed held payments do not enter `state_tree`; prune them from hot RAM.
            let old = if cl.closed {
                self.held_payments.remove(&cid)
            } else {
                self.held_payments.insert(cid, cl)
            };
            let new_stored = new_open
                .then(|| self.held_payments.get(&cid).cloned())
                .flatten();
            self.adjust_held_payment_protection(old.as_ref(), new_stored.as_ref());
            let old_locked = old
                .as_ref()
                .filter(|o| !o.closed)
                .map_or(0, |o| o.amount.bits());
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(old_locked)
                .saturating_add(new_locked);
            if update_acc {
                let old_h = old
                    .as_ref()
                    .filter(|o| !o.closed)
                    .map(held_payment_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }
}
