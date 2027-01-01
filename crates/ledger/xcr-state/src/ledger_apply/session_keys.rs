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

//! UpsertSessionState, UpsertLimitedKeyLimits, and LimitedKeySpendNote.

use alloc::vec::Vec;
use xcr_primitives::{Address, Amount, Hash32};

use crate::ledger_state::LedgerState;
use crate::records::StoredSessionState;
use crate::state_leaves::session_state_leaf_hash;
use crate::wal_record::WalRecord;

impl LedgerState {
    pub(super) fn apply_upsert_session_state(
        &mut self,
        tx_id: Hash32,
        state: StoredSessionState,
        account_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        // NOTE: Revoked `StoredSessionState` entries MUST stay in `self.session_states`:
        // `state_root.rs` commits every session state (including `revoked == true`), and removing
        // a revoked session would cause a missing lookup to default back to `revoked: false`.
        let new_h = update_acc.then(|| session_state_leaf_hash(&state));
        let old = self.session_states.insert(state.session_id, state);
        if update_acc {
            let old_h = old.as_ref().map(session_state_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.apply_account_and_burn_updates(account_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.record_finalized_tx_mem(tx_id, update_acc);
    }

    pub(super) fn apply_limited_key_records(&mut self, rec: WalRecord, update_acc: bool) {
        self.apply_family(rec, update_acc);
    }
}
