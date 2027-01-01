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

//! **Free daily transfers**: [`NodeRpcRequest::FreeDailyTransfer`] moves coins between
//! Accounts with no fee, up to [`FREE_TRANSFERS_PER_DAY`] a day for each sender, taken in slot
//! order, and never below the balance an Account must keep. The day it was signed for must be
//! within one day of the seal's.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec::Vec;

use xcr_contracts::free_transfers::{
    FREE_TRANSFER_MIN_BALANCE_BITS, FREE_TRANSFERS_PER_DAY, free_transfer_digest,
    verify_free_transfer_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{ArchivedAccountStub, LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{Change, Ctx, Outcome, debit_balance_checked, reject, unchanged};

/// Runs a [`NodeRpcRequest::FreeDailyTransfer`] at the seal's time.
pub fn transfer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let now_unix = ctx.now_unix;
    let NodeRpcRequest::FreeDailyTransfer {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        utc_day,
        slot_index,
        amount,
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
            return unchanged(state, *tx_id, *amount, "free transfer settled");
        }
        if sender == recipient {
            return reject(state, *tx_id, "free daily self-transfers are forbidden");
        }
        let expected =
            free_transfer_digest(chain, sender, recipient, *utc_day, *slot_index, *amount);
        if expected != *tx_id
            || *slot_index >= FREE_TRANSFERS_PER_DAY
            || amount.is_zero()
            || !verify_free_transfer_sig_in(state, sender_pubkey, sender, tx_id, signature_bytes)
        {
            return reject(state, *tx_id, "invalid FreeDailyTransfer signature");
        }
        let cur_day = now_unix / 86_400;
        if *utc_day != cur_day {
            return reject(state, *tx_id, "utc_day outside active window");
        }
        let used = state
            .free_transfers_used_today
            .get(&(*sender, *utc_day))
            .copied()
            .unwrap_or(0);
        if *slot_index != used || used >= FREE_TRANSFERS_PER_DAY {
            return reject(
                state,
                *tx_id,
                "all 3 free transfers used today; pay the normal fee",
            );
        }
        if let Err(reason) = state.check_deposit_filter_allowed(sender, recipient, *amount) {
            return reject(state, *tx_id, reason);
        }
        let s_new = match debit_balance_checked(state, sender, *amount) {
            Ok(b) => b,
            Err(err) => return reject(state, *tx_id, err),
        };
        // The minimum is what the Account keeps, not what it had: an Account cannot spend its way
        // below it with fee-free transfers (1 XCR = 10^12 bits).
        if s_new.bits() < FREE_TRANSFER_MIN_BALANCE_BITS {
            return reject(
                state,
                *tx_id,
                "a free transfer must leave at least 1 XCR in the Pocket; \
                 pay the normal fee to send more",
            );
        }
        let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut archived_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
        accounts.insert(*sender, s_new);
        if let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut archived_stubs,
            recipient,
            *amount,
        ) {
            return reject(state, *tx_id, err);
        }
        let account_updates: Vec<(Address, Amount)> = accounts.into_iter().collect();
        records.push(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: None,
            free_slot: Some((*sender, *utc_day, used + 1)),
            account_updates,
            fee_burned: Amount::ZERO,
        });
        records.extend(archive_stub_record(archived_stubs));
        Change::receipt(
            records,
            None,
            *tx_id,
            *amount,
            format!(
                "settled {} with ∀ 0.000000 XCR fee (free transfer {}/{FREE_TRANSFERS_PER_DAY})",
                amount.format_symbolic(),
                used + 1
            ),
        )
    }
}
