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

//! UpsertPayChan.

use alloc::vec::Vec;
use xcr_primitives::{Address, Amount};

use crate::ledger_state::LedgerState;
use crate::records::StoredPayChannel;
use crate::state_leaves::paychan_leaf_hash;

impl LedgerState {
    pub(super) fn apply_upsert_pay_chan(
        &mut self,
        channel: StoredPayChannel,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) -> bool {
        let cid = channel.channel_id;
        if let Some(old) = self.pay_channels.get(&cid) {
            if old.closed {
                return false;
            }
        } else if self.spent_nullifiers.contains(&cid) {
            return false;
        }
        let closing = channel.closed;
        let new_locked = if !closing { channel.deposit.bits() } else { 0 };
        let new_h = (update_acc && !closing).then(|| paychan_leaf_hash(&channel));
        // Closed channels are omitted from `state_tree` and replay-guarded by `cid` in
        // `spent_nullifiers`, so prune them from hot RAM on close.
        let old = if closing {
            self.pay_channels.remove(&cid)
        } else {
            self.pay_channels.insert(cid, channel)
        };
        let new_stored = (!closing)
            .then(|| self.pay_channels.get(&cid).cloned())
            .flatten();
        self.adjust_pay_channel_indices(old.as_ref(), new_stored.as_ref());
        let old_locked = old
            .as_ref()
            .filter(|o| !o.closed)
            .map_or(0, |o| o.deposit.bits());
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_locked)
            .saturating_add(new_locked);
        if update_acc {
            let old_h = old.as_ref().filter(|o| !o.closed).map(paychan_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        if closing {
            self.insert_nullifier_mem(cid, update_acc);
        }
        self.record_finalized_tx_mem(cid, update_acc);
        true
    }
}
