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

//! UpsertHandle and ReleaseHandle.

use alloc::string::String;
use alloc::vec::Vec;
use xcr_primitives::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredOnchainHandle;
use crate::state_leaves::handle_leaf_hash;

impl LedgerState {
    pub(super) fn apply_upsert_handle(
        &mut self,
        tx_id: Hash32,
        handle: StoredOnchainHandle,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        let new_h = update_acc.then(|| handle_leaf_hash(&handle));
        let name_key = handle.name.clone();
        let old = self.handles.insert(name_key.clone(), handle);
        let new_ref = self.handles.get(&name_key).cloned();
        self.adjust_handle_indices(old.as_ref(), new_ref.as_ref());
        if update_acc {
            let old_h = old.as_ref().map(handle_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.record_finalized_tx_mem(tx_id, update_acc);
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(super) fn apply_release_handle(
        &mut self,
        tx_id: Hash32,
        name: String,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        if let Some(old) = self.handles.remove(&name) {
            self.adjust_handle_indices(Some(&old), None);
            if update_acc {
                self.state_tree.replace(Some(&handle_leaf_hash(&old)), None);
            }
        }
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.record_finalized_tx_mem(tx_id, update_acc);
    }
}
