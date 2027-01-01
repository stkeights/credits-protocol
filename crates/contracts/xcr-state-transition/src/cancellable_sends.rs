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

//! **Cancellable sends** (`xcr_sdk::cancellable_sends` has the wallet side).
//!
//! A sender may put a cancel window on a payment:
//!
//! 1. **Create** ([`create`]): checks the sender's signature over the send id, that the
//!    deadline is inside the network's limits ([`xcr_consensus::CancelWindowRules`]) at the
//!    seal's time, and that the recipient has an Account; then takes the amount and the ordinary
//!    fee from the sender. The money is now held by the ledger: no longer the sender's, not yet
//!    the recipient's.
//! 2. **Cancel** only before the deadline, and only with the sender's own signature
//!    ([`cancel`]) or that of the co-pilot the sender had when the send was made
//!    (`crate::cosigner_cancel::cancel`). Either way the sender gets the amount back, and nobody
//!    else gets anything.
//! 3. **Settle** once the deadline and the grace after it have passed ([`settle_due`]); the
//!    recipient gets the amount and it is final. This is not a transaction and nobody signs
//!    it: every node does it when it applies the first seal dated at or after that moment.
//!
//! **Why cancel and settle can never both happen.** A send's record ends exactly once: the
//! first ending recorded wins, and a record that is no longer pending never changes again. A
//! cancel is a contract operation, so it runs at the time of the seal that lists it, and a
//! settlement happens at a seal's time too (`docs/CONSENSUS_PONC.md` §4.2.1). Every node sees
//! the same seals, so every node ends each send the same way; no node's own clock is involved.
//! A cancel must reach a seal dated before the deadline, so a sender who waits until the last
//! minute of the window may be too late.
//!
//! **Nobody but the sender and their co-pilot can cancel**, and a cancel only ever returns the
//! money to the sender. When a send is created the co-pilot the sender had registered at that
//! seal's time is stored on it (`copilot_at_creation`, none for most senders); that key and
//! the sender's own are the only two that can cancel it, whatever is registered later.
//! Nobody can hold, freeze or redirect a send: there is no other key, role or vote that
//! touches it. After the window it is final.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::ProtocolRules;
use xcr_contracts::cancellable_sends::{
    cancellable_send_cancel_id, cancellable_send_id, cancellable_send_settle_id,
};
use xcr_contracts::cosigner_cancel::effective_copilot;
use xcr_contracts::held_payments::verify_gift_or_burn_sig_in;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{
    ArchivedAccountStub, CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, CANCELLABLE_SETTLED,
    LedgerState, StoredCancellableSend, WalRecord,
};
use xcr_wire_protocol::rpc::{MAX_CANCELLABLE_SENDS_REPLY, NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, MAX_SWEEP_ITEMS_PER_SEAL, Outcome, charge_split, debit_balance_checked, reject,
    require_weight_fee, unchanged,
};

/// `CreateCancellableSend`: takes the amount and the fee from the sender and holds the amount
/// until the send is cancelled or settles.
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::CreateCancellableSend {
        send_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        cancel_until_unix,
        fee,
        salt,
        sig,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let now_unix = ctx.now_unix;
    let id = *send_id;
    if state.spent_nullifiers.contains(&id) {
        return unchanged(state, id, *amount, "cancellable send already recorded");
    }
    let expected = cancellable_send_id(
        chain,
        sender,
        recipient,
        *amount,
        *cancel_until_unix,
        *fee,
        salt,
    );
    if expected != id || !verify_gift_or_burn_sig_in(state, sender_pubkey, sender, &id, sig) {
        return reject(state, id, "invalid cancellable send signature");
    }
    if amount.is_zero() {
        return reject(state, id, "a cancellable send must move more than 0 XCR");
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, id, "fee below weight-scaled minimum");
    }
    if sender == recipient {
        return reject(state, id, "sender and recipient are the same");
    }
    // The deadline is checked against the seal's time, allowing the grace for clock
    // differences.
    let w = ctx.cancel_window;
    if w.settle_grace_secs >= w.min_secs {
        return reject(state, id, "invalid cancel window rules");
    }
    let Some(max_with_grace) = w.max_secs.checked_add(w.settle_grace_secs) else {
        return reject(state, id, "cancel window overflow");
    };
    if *cancel_until_unix > now_unix.saturating_add(max_with_grace) {
        return reject(state, id, "cancel window longer than this network allows");
    }
    if cancel_until_unix.saturating_add(w.settle_grace_secs) < now_unix.saturating_add(w.min_secs) {
        return reject(state, id, "cancel window shorter than this network allows");
    }
    if !state.accounts.contains_key(recipient) && !state.is_archived(recipient) {
        return reject(
            state,
            id,
            "the recipient has no Pocket yet (send a held payment instead)",
        );
    }
    if let Err(e) = state.check_deposit_filter_allowed(sender, recipient, *amount) {
        return reject(state, id, e);
    }
    let Some(total) = amount.checked_add(*fee) else {
        return reject(state, id, "amount overflow");
    };
    let new_balance = match debit_balance_checked(state, sender, total) {
        Ok(b) => b,
        Err(err) => return reject(state, id, err),
    };

    // The co-pilot the sender has at this seal's time is fixed on the send: a co-pilot
    // registered later has no say over it, and removing this one later does not take its say
    // away.
    let copilot_at_creation = effective_copilot(state.copilot_record(sender).as_ref(), now_unix);

    let split = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertCancellableSend {
            tx_id: id,
            send: StoredCancellableSend {
                send_id: id,
                sender: *sender,
                recipient: *recipient,
                amount: *amount,
                cancel_until_unix: *cancel_until_unix,
                status: CANCELLABLE_PENDING,
                copilot_at_creation,
            },
            account_updates: vec![(*sender, new_balance)],
            fee_burned: split.burned,
        }],
        Some(split),
        id,
        *amount,
        format!(
            "sent {} to {}: you can cancel for {} s; after that it settles and is final",
            amount.format_symbolic(),
            recipient.short_hex(),
            cancel_until_unix.saturating_sub(now_unix)
        ),
    )
}

/// `CancelCancellableSend`: the sender ends a pending send before its deadline and gets the
/// amount back.
pub fn cancel(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::CancelCancellableSend {
        send_id,
        sender,
        sender_pubkey,
        sig,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let cancel_id = cancellable_send_cancel_id(chain, send_id, sender);
    if state.spent_nullifiers.contains(&cancel_id) {
        return unchanged(state, *send_id, Amount::ZERO, "already cancelled");
    }
    if !verify_gift_or_burn_sig_in(state, sender_pubkey, sender, &cancel_id, sig) {
        return reject(state, *send_id, "invalid cancel signature");
    }
    let Some(send) = state.cancellable_sends.get(send_id) else {
        return reject(state, *send_id, "no such cancellable send");
    };
    if send.sender != *sender {
        return reject(state, *send_id, "only the sender can cancel a payment");
    }
    match send.status {
        CANCELLABLE_SETTLED => {
            return reject(state, *send_id, "already settled: the payment is final");
        }
        CANCELLABLE_CANCELLED => return reject(state, *send_id, "already cancelled"),
        _ => {}
    }
    if ctx.now_unix >= send.cancel_until_unix {
        return reject(
            state,
            *send_id,
            "the cancel window has ended: the payment is final",
        );
    }
    refund_to_sender(
        chain,
        state,
        send,
        None,
        format!(
            "cancelled: {} is back in your Pocket",
            send.amount.format_symbolic()
        ),
    )
}

/// Ends a pending send as cancelled and pays its amount back to its sender. Every cancel goes
/// through here, the sender's own and their co-pilot's, so there is one place that decides
/// where a cancelled send's money goes: the Account of `send.sender`, read from the ledger's own
/// record, and nowhere else. A cancel takes no fee.
///
/// The cancel is recorded under the send's cancel id (`cancellable_send_cancel_id`), whoever
/// cancelled: that id on the ledger means "this send ended cancelled", and it is what a wallet
/// looks for to learn how a send ended. `also_spent` is a second id to mark as used with it:
/// the id a co-pilot signed.
///
/// The caller has checked who is cancelling, that the send is still pending and that the
/// window is open.
pub(crate) fn refund_to_sender(
    chain: &ChainDomain,
    state: &LedgerState,
    send: &StoredCancellableSend,
    also_spent: Option<Hash32>,
    message: String,
) -> Outcome {
    let send_id = send.send_id;
    let sender = send.sender;
    let amount = send.amount;
    let cancel_id = cancellable_send_cancel_id(chain, &send_id, &sender);
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if let Err(err) = credit_account_or_archived(state, &mut accounts, &mut stubs, &sender, amount)
    {
        return reject(state, send_id, err);
    }
    let mut bond_release = None;
    if let Some((bond_owner, bond_bits)) = state.locked_state_bond_with_owner(&send_id) {
        if let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut stubs,
            &bond_owner,
            Amount::from_bits(bond_bits),
        ) {
            return reject(state, send_id, err);
        }
        bond_release = Some(WalRecord::SetStateBondLockWithOwner {
            object_id: send_id,
            owner: bond_owner,
            locked_bond_bits: 0,
        });
    }
    let mut records = vec![WalRecord::UpsertCancellableSend {
        tx_id: cancel_id,
        send: StoredCancellableSend {
            status: CANCELLABLE_CANCELLED,
            ..send.clone()
        },
        account_updates: accounts.into_iter().collect(),
        fee_burned: Amount::ZERO,
    }];
    if let Some(rel) = bond_release {
        records.push(rel);
    }
    if let Some(id) = also_spent {
        records.push(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![id],
        });
    }
    records.extend(archive_stub_record(stubs));
    Change::receipt(records, None, send_id, amount, message)
}

/// The records that settle every pending send whose deadline and grace have passed at
/// `now_unix` (a seal's time): the recipient gets the amount and it is final. A send whose
/// recipient has no Account (archived since) waits, still pending, until it has one; it can no
/// longer be cancelled either way.
///
/// Each settlement is worked out on the balances the records before it leave, so a recipient
/// of two sends due at one seal is credited both, exactly as if each record were written before
/// the next send is looked at.
pub fn settle_due(state: &LedgerState, settle_grace_secs: u64, now_unix: u64) -> Vec<WalRecord> {
    let mut written: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let mut records = Vec::new();
    for send_id in state
        .cancellable_sends_due(now_unix, settle_grace_secs)
        .into_iter()
        .take(MAX_SWEEP_ITEMS_PER_SEAL)
    {
        let Some(send) = state.cancellable_sends.get(&send_id) else {
            continue;
        };
        let recipient = send.recipient;
        let prev_recip_bal = written.get(&recipient).copied();
        if credit_account_or_archived(state, &mut written, &mut stubs, &recipient, send.amount)
            .is_err()
        {
            continue;
        }
        let mut account_updates = Vec::new();
        let mut bond_release = None;
        if let Some((bond_owner, bond_bits)) = state.locked_state_bond_with_owner(&send_id) {
            let prev_owner_bal = written.get(&bond_owner).copied();
            if credit_account_or_archived(
                state,
                &mut written,
                &mut stubs,
                &bond_owner,
                Amount::from_bits(bond_bits),
            )
            .is_ok()
            {
                bond_release = Some(WalRecord::SetStateBondLockWithOwner {
                    object_id: send_id,
                    owner: bond_owner,
                    locked_bond_bits: 0,
                });
                if bond_owner != recipient
                    && let Some(credited) = written.get(&bond_owner).copied()
                    && Some(credited) != prev_owner_bal
                {
                    account_updates.push((bond_owner, credited));
                }
            }
        }
        if let Some(credited) = written.get(&recipient).copied()
            && Some(credited) != prev_recip_bal
        {
            account_updates.push((recipient, credited));
        }
        records.push(WalRecord::UpsertCancellableSend {
            tx_id: cancellable_send_settle_id(&send_id),
            send: StoredCancellableSend {
                status: CANCELLABLE_SETTLED,
                ..send.clone()
            },
            account_updates,
            fee_burned: Amount::ZERO,
        });
        if let Some(rel) = bond_release {
            records.push(rel);
        }
    }
    records.extend(archive_stub_record(stubs));
    records
}

/// The reply to `GetCancellableSends`: pending sends from or to `address`, with `now_unix` (the
/// asking node's clock: this is a read, not an operation).
pub fn cancellable_sends_reply(
    state: &LedgerState,
    address: &Address,
    rules: &ProtocolRules,
    now_unix: u64,
) -> NodeRpcResponse {
    let sends = state
        .pending_cancellable_sends_for(address)
        .into_iter()
        .take(MAX_CANCELLABLE_SENDS_REPLY)
        .map(|s| {
            (
                s.send_id,
                s.sender,
                s.recipient,
                s.amount,
                s.cancel_until_unix,
            )
        })
        .collect();
    NodeRpcResponse::CancellableSends {
        now_unix,
        settle_grace_secs: rules.cancel_window.settle_grace_secs,
        sends,
    }
}
