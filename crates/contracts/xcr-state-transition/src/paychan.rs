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

//! Payment channels: open, close with the payer's latest voucher (whole-bit or sub-bit), and
//! reclaim by the payer after the grace period.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::ToString;
use alloc::vec;

use xcr_contracts::key_rotation::may_act;
use xcr_contracts::paychan::{
    ChannelCloseError, ChannelCloseProof, PayChanVoucher, SubBitPayChanVoucher,
    is_valid_eltoo_replacement, paychan_open_signing_digest, paychan_reclaim_opens_at,
    verify_paychan_reclaim,
};
use xcr_crypto::{PublicKey, Signature};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{ArchivedAccountStub, LedgerState, StoredPayChannel, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, Outcome, charge_split, check_expiry_bounds, debit_balance_checked, opened_marker,
    reject, require_weight_fee, unchanged,
};

/// Returns whether an eltoo monotonic channel state replacement (`old_seq -> new_seq`) is valid
/// (`E-05`).
#[inline]
#[must_use]
pub const fn validate_eltoo_replacement(old_seq: u64, new_seq: u64) -> bool {
    is_valid_eltoo_replacement(old_seq, new_seq)
}

/// `OpenPayChannel`: locks the deposit from the payer's Account in a channel to a registered
/// payee, then records that the channel was opened.
pub fn open(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::OpenPayChannel {
        channel_id,
        payer,
        payer_pubkey,
        payee,
        deposit,
        fee,
        expiry_unix,
        salt,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.pay_channels.contains_key(channel_id) {
        return unchanged(state, *channel_id, *deposit, "PayChan already open");
    }
    if state.spent_nullifiers.contains(&opened_marker(channel_id)) {
        return reject(
            state,
            *channel_id,
            "this channel was opened before and has since closed",
        );
    }
    let expected_id =
        paychan_open_signing_digest(chain, payer, payee, *deposit, *fee, *expiry_unix, salt);
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| payer_pubkey.verify(expected_id.as_bytes(), &s));
    if !may_act(state, payer, payer_pubkey)
        || expected_id != *channel_id
        || deposit.is_zero()
        || require_weight_fee(req, *fee, ctx).is_err()
        || !sig_ok
    {
        return reject(
            state,
            *channel_id,
            "invalid PayChan open signature or params",
        );
    }
    if let Err(err) = check_expiry_bounds(*expiry_unix, ctx.now_unix) {
        return reject(state, *channel_id, err);
    }
    if !state.accounts.contains_key(payee) {
        return reject(state, *channel_id, "payee Pocket must be registered first");
    }
    let Some(total_debit) = deposit.checked_add(*fee) else {
        return reject(state, *channel_id, "PayChan deposit overflow");
    };
    let new_payer_bal = match debit_balance_checked(state, payer, total_debit) {
        Ok(b) => b,
        Err(err) => return reject(state, *channel_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let channel = StoredPayChannel {
        channel_id: *channel_id,
        payer: *payer,
        payer_pubkey: *payer_pubkey,
        payee: *payee,
        deposit: *deposit,
        expiry_unix: *expiry_unix,
        closed: false,
        settled_amount: Amount::ZERO,
    };
    Change::receipt(
        vec![
            WalRecord::UpsertPayChan {
                channel,
                account_updates: vec![(*payer, new_payer_bal)],
                fee_burned: fs.burned,
            },
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![opened_marker(channel_id)],
            },
        ],
        Some(fs),
        *channel_id,
        *deposit,
        "streaming PayChan opened on-chain",
    )
}

/// Resolves the payer's currently active authorized key for `ch` (`MD-18`): prefers the rotated
/// key in `state.key_records`, then `state.accounts`, falling back to `ch.payer_pubkey` only when
/// unrotated/archived.
#[inline]
fn active_payer_pubkey(state: &LedgerState, ch: &StoredPayChannel) -> PublicKey {
    state
        .key_records
        .get(&ch.payer)
        .map(|r| r.active_pubkey)
        .or_else(|| state.accounts.get(&ch.payer).map(|a| a.public_key))
        .unwrap_or(ch.payer_pubkey)
}

/// Verifies a payer close voucher against either:
/// 1. the payer's currently active rotated key `active_payer_pubkey(state, ch)` (when authorized
///    via `may_act`, allowing post-rotation `SLH-DSA-256s` vouchers on an already-open channel,
///    `MD-18`), OR
/// 2. `ch.payer_pubkey` (the key that opened and funded the channel, preserving honest payee
///    settlement rights for earned pre-rotation vouchers so a dishonest payer cannot front-run
///    `ClosePayChannel` with `RotateAccountKey` to steal escrowed funds, `RA2-HIGH-01`).
fn verify_voucher_for_close(
    chain: &ChainDomain,
    state: &LedgerState,
    ch: &StoredPayChannel,
    proof: &ChannelCloseProof,
) -> Result<Amount, ChannelCloseError> {
    let active_payer_pk = active_payer_pubkey(state, ch);
    let active_authorized = may_act(state, &ch.payer, &active_payer_pk);
    let active_err = if active_authorized {
        match proof.settle_amount_bits(
            chain,
            &ch.channel_id,
            &active_payer_pk,
            ch.deposit,
            ch.settled_amount,
        ) {
            Ok(bits) => return Ok(bits),
            Err(ChannelCloseError::BadSignature) => ChannelCloseError::BadSignature,
            Err(other) => return Err(other),
        }
    } else {
        ChannelCloseError::BadSignature
    };
    if !active_authorized || ch.payer_pubkey != active_payer_pk {
        return proof.settle_amount_bits(
            chain,
            &ch.channel_id,
            &ch.payer_pubkey,
            ch.deposit,
            ch.settled_amount,
        );
    }
    Err(active_err)
}

/// `ClosePayChannel`: pays the channel out to the payer's whole-bit voucher.
pub fn close(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::ClosePayChannel {
        channel_id,
        cumulative_amount,
        voucher_signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(ch) = state.pay_channels.get(channel_id) else {
        return reject(state, *channel_id, "PayChan not found");
    };
    if ch.closed {
        return unchanged(
            state,
            *channel_id,
            ch.settled_amount,
            "PayChan already closed",
        );
    }
    let proof = ChannelCloseProof::WholeBit(PayChanVoucher {
        channel_id: *channel_id,
        cumulative_amount: *cumulative_amount,
        signature_bytes: voucher_signature_bytes.clone(),
    });
    let target_settled = match verify_voucher_for_close(chain, state, ch, &proof) {
        Ok(bits) => bits,
        Err(e) => return reject(state, *channel_id, &e.to_string()),
    };
    settle_channel(state, ch, target_settled, false, *cumulative_amount, ctx)
}

/// `ReclaimPayChannel`: the payer takes back what a channel still holds, only with the
/// payer's signature, and only once the grace period after expiry has passed, so until then
/// the payee's voucher close always wins. The payee keeps everything already settled.
pub fn reclaim(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ReclaimPayChannel {
        channel_id,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(ch) = state.pay_channels.get(channel_id) else {
        return reject(state, *channel_id, "PayChan not found");
    };
    if ch.closed {
        return unchanged(
            state,
            *channel_id,
            ch.settled_amount,
            "PayChan already closed",
        );
    }
    // Verify reclaim against the payer's currently active key (not stale `ch.payer_pubkey`) so a
    // key rotation never locks out a payer from reclaiming their channel.
    let active_payer_pk = active_payer_pubkey(state, ch);
    if !may_act(state, &ch.payer, &active_payer_pk)
        || !verify_paychan_reclaim(chain, channel_id, &active_payer_pk, signature_bytes)
    {
        return reject(state, *channel_id, "only the payer can reclaim a PayChan");
    }
    if ctx.now_unix < paychan_reclaim_opens_at(ch.expiry_unix) {
        return reject(
            state,
            *channel_id,
            "the payee may still close this PayChan: reclaim opens after the grace period",
        );
    }
    settle_channel(state, ch, ch.settled_amount, true, Amount::ZERO, ctx)
}

/// `ClosePayChannelSubBit`: closes a channel with the payer's latest sub-bit voucher.
///
/// The pure rule decides what the voucher is worth
/// ([`ChannelCloseProof::settle_amount_bits`]): the signed pico-XCR total rounded down to whole
/// bits, and never more than the channel ever held. The fraction of a bit stays with the payer.
/// From there the close is the whole-bit close: the same payout, the same refund and the same
/// record (`settle_channel`).
pub fn close_sub_bit(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ClosePayChannelSubBit {
        channel_id,
        cumulative_pico_xcr_le,
        voucher_sig,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(ch) = state.pay_channels.get(channel_id) else {
        return reject(state, *channel_id, "PayChan not found");
    };
    if ch.closed {
        return unchanged(
            state,
            *channel_id,
            ch.settled_amount,
            "PayChan already closed",
        );
    }
    let proof = ChannelCloseProof::SubBit(SubBitPayChanVoucher {
        channel_id: *channel_id,
        cumulative_pico_xcr: u128::from_le_bytes(*cumulative_pico_xcr_le),
        signature: voucher_sig.clone(),
    });
    let target_settled = match verify_voucher_for_close(chain, state, ch, &proof) {
        Ok(bits) => bits,
        Err(e) => return reject(state, *channel_id, &e.to_string()),
    };
    settle_channel(state, ch, target_settled, false, target_settled, ctx)
}

/// Pays a channel out up to `target_settled`, the new total the payee has been paid over the
/// channel's life, and records it. The caller has checked the voucher: `target_settled` is at
/// least what the channel has paid already and at most everything it ever held.
///
/// The payee gets the difference. A voucher close never forces closure or refunds remaining
/// escrow merely because `expiry_unix` passed (protecting the 3-day grace window); the channel
/// closes only on an explicit post-grace [`reclaim`] (`is_reclaim == true`), when the escrow is
/// exhausted (`remaining_escrow.is_zero()`), or when `payer == payee`. `reported` is the amount
/// the receipt names.
fn settle_channel(
    state: &LedgerState,
    ch: &StoredPayChannel,
    target_settled: Amount,
    is_reclaim: bool,
    reported: Amount,
    ctx: &Ctx,
) -> Outcome {
    let channel_id = ch.channel_id;
    let payee_delta = target_settled
        .checked_sub(ch.settled_amount)
        .unwrap_or(Amount::ZERO);
    let remaining_escrow = ch.deposit.checked_sub(payee_delta).unwrap_or(Amount::ZERO);
    let finalize_close = is_reclaim || remaining_escrow.is_zero() || ch.payer == ch.payee;
    // Prevent zero-fee 1-bit partial-close DoS: non-final partial claims must move at least
    // `ctx.min_fee`, deducted from the settled delta.
    let fee = if !finalize_close {
        if payee_delta < ctx.min_fee {
            return reject(
                state,
                channel_id,
                "partial PayChan close delta must be at least min_fee",
            );
        }
        ctx.min_fee
    } else {
        Amount::ZERO
    };
    let payee_credit = payee_delta.checked_sub(fee).unwrap_or(Amount::ZERO);
    let refund = if finalize_close {
        remaining_escrow
    } else {
        Amount::ZERO
    };
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut archived_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if ch.payer == ch.payee {
        if finalize_close
            && let Err(err) = credit_account_or_archived(
                state,
                &mut accounts,
                &mut archived_stubs,
                &ch.payer,
                ch.deposit,
            )
        {
            return reject(state, channel_id, err);
        }
    } else {
        if !payee_credit.is_zero()
            && let Err(err) = credit_account_or_archived(
                state,
                &mut accounts,
                &mut archived_stubs,
                &ch.payee,
                payee_credit,
            )
        {
            return reject(state, channel_id, err);
        }
        if !refund.is_zero()
            && let Err(err) = credit_account_or_archived(
                state,
                &mut accounts,
                &mut archived_stubs,
                &ch.payer,
                refund,
            )
        {
            return reject(state, channel_id, err);
        }
    }
    let fs = (!fee.is_zero()).then(|| charge_split(ctx.legacy_supply_floor_bps, fee));
    let fee_burned = fs.map_or(Amount::ZERO, |s| s.burned);
    let mut updated_ch = ch.clone();
    updated_ch.settled_amount = target_settled;
    updated_ch.closed = finalize_close;
    updated_ch.deposit = if finalize_close {
        Amount::ZERO
    } else {
        remaining_escrow
    };
    let mut records = vec![WalRecord::UpsertPayChan {
        channel: updated_ch,
        account_updates: accounts.into_iter().collect(),
        fee_burned,
    }];
    records.extend(archive_stub_record(archived_stubs));
    Change::receipt(
        records,
        fs,
        channel_id,
        reported,
        format!(
            "PayChan settled (paid {}, auto-refunded {})",
            reported.format_symbolic(),
            refund.format_symbolic()
        ),
    )
}

/// `GetPayChannels`: the 32 newest channels by id.
pub fn list(state: &LedgerState) -> Outcome {
    let channels = state
        .pay_channels
        .values()
        .rev()
        .take(32)
        .map(|c| {
            (
                c.channel_id,
                c.payer,
                c.payer_pubkey,
                c.payee,
                c.deposit,
                c.expiry_unix,
                c.closed,
                c.settled_amount,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::PayChannelList { channels })
}
