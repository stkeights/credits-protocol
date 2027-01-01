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

//! P2P cross-chain atomic swap offer handlers (`PostSwapOffer`, `GetSwapOffers`) and in-memory
//! offer-board helpers (create / accept / cancel).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::NetworkProfile;
use xcr_contracts::atomic_swap_offers::{
    AtomicSwapOffer, EVM_SWAPS_CLOSED_ON_MAINNET, swap_offer_open_on_mainnet,
};
use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{ArchivedAccountStub, LedgerState, MAX_SWAP_OFFERS, StoredHtlc, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::htlc::htlc_opened_marker;
use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, MAX_CONTRACT_EXPIRY_SECS, MAX_SWEEP_ITEMS_PER_SEAL, Outcome, already_done,
    charge_split, check_expiry_bounds, debit_balance_checked, reject, require_weight_fee,
    weight_min_fee,
};

/// Maximum number of swap offers returned in one [`NodeRpcResponse::SwapOfferList`] (matches wire
/// table `List32(0..=64, ...)`).
pub const MAX_SWAP_OFFERS_PER_RESPONSE: usize = 64;

/// Maximum number of active swap offers tracked in a node's bounded offer board.
pub const MAX_ACTIVE_SWAP_OFFERS: usize = 1_024;

/// Canonical HTLC `escrow_id` created when `taker` accepts swap offer `offer_id`.
pub fn swap_htlc_escrow_id(chain: &ChainDomain, offer_id: &Hash32, taker: &Address) -> Hash32 {
    chain_domain_hash(
        "XCR.SWAP.ACCEPT_HTLC.V1",
        chain,
        &[offer_id.as_bytes(), taker.as_bytes()],
    )
}

/// Validates `PostSwapOffer`, enforces expiry bounds, mainnet counter-asset policy, maker daily
/// limit, weight-scaled fee, and escrows `offer.xcr_amount` upfront so offers cannot spam
/// `MAX_SWAP_OFFERS` for free.
pub fn post(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::PostSwapOffer { offer_bytes } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if offer_bytes.len() > AtomicSwapOffer::MAX_RAW_LEN {
        return reject(
            state,
            Hash32::ZERO,
            "swap offer exceeds maximum byte length",
        );
    }
    let Some(offer) = AtomicSwapOffer::from_bytes_in(state, chain, offer_bytes) else {
        return reject(
            state,
            Hash32::ZERO,
            "invalid swap offer encoding or signature",
        );
    };
    let min_fee = weight_min_fee(req, ctx);
    validate_and_charge_create(chain, &offer, min_fee, state, ctx)
}

/// Validates, charges, and escrows creation of a signed [`AtomicSwapOffer`], optionally inserting
/// it into `board` when accepted.
pub fn create(
    chain: &ChainDomain,
    offer: &AtomicSwapOffer,
    fee: Amount,
    board: &mut BTreeMap<Hash32, AtomicSwapOffer>,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if board.len() >= MAX_ACTIVE_SWAP_OFFERS {
        return reject(state, offer.offer_id, "swap offer board is full");
    }
    if board.contains_key(&offer.offer_id) {
        return already_done(
            state,
            offer.offer_id,
            offer.xcr_amount,
            "swap offer already exists",
        );
    }
    if fee < ctx.min_fee {
        return reject(state, offer.offer_id, "fee below minimum");
    }
    if !offer.verify_in(state, chain) {
        return reject(state, offer.offer_id, "invalid swap offer signature");
    }
    let out = validate_and_charge_create(chain, offer, fee, state, ctx);
    if matches!(out, Outcome::Write(_)) {
        board.insert(offer.offer_id, offer.clone());
    }
    out
}

fn validate_and_charge_create(
    chain: &ChainDomain,
    offer: &AtomicSwapOffer,
    fee: Amount,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if state.spent_nullifiers.contains(&offer.offer_id)
        || state.swap_offers.contains_key(&offer.offer_id)
    {
        return already_done(
            state,
            offer.offer_id,
            offer.xcr_amount,
            "swap offer already posted or settled",
        );
    }
    if state.swap_offers.len() >= MAX_SWAP_OFFERS {
        return reject(state, offer.offer_id, "swap offer book is full");
    }
    if offer.hashlock == Hash32::ZERO {
        return reject(
            state,
            offer.offer_id,
            "swap offer hashlock must be non-zero",
        );
    }
    if *chain == NetworkProfile::Mainnet.chain_domain()
        && !swap_offer_open_on_mainnet(&offer.counter_asset)
    {
        return reject(state, offer.offer_id, EVM_SWAPS_CLOSED_ON_MAINNET);
    }
    if let Err(err) = check_expiry_bounds(offer.expiry_unix, ctx.now_unix) {
        return reject(state, offer.offer_id, err);
    }
    if offer.timelock_secs == 0 || offer.timelock_secs > MAX_CONTRACT_EXPIRY_SECS {
        return reject(state, offer.offer_id, "invalid swap offer timelock");
    }
    // Escrow the maker's `xcr_amount` + `fee` upfront on post/create so one account cannot fill
    // `MAX_SWAP_OFFERS` without locking funds.
    let Some(total_debit) = offer.xcr_amount.checked_add(fee) else {
        return reject(state, offer.offer_id, "XCR amount overflow");
    };
    let new_maker_bal = match debit_balance_checked(state, &offer.maker_address, total_debit) {
        Ok(b) => b,
        Err(err) => return reject(state, offer.offer_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![
            WalRecord::UpsertLaneOrBundle {
                tx_id: offer.offer_id,
                lane_update: None,
                order_updates: alloc::vec::Vec::new(),
                asset_updates: alloc::vec::Vec::new(),
                account_updates: vec![(offer.maker_address, new_maker_bal)],
                fee_burned: fs.burned,
            },
            WalRecord::UpsertSwapOffer {
                offer: offer.clone(),
            },
        ],
        Some(fs),
        offer.offer_id,
        offer.xcr_amount,
        format!(
            "swap offer posted and escrowed for {}",
            offer.xcr_amount.format_symbolic()
        ),
    )
}

/// Canonical digest signed by a counterparty to accept an [`AtomicSwapOffer`].
pub fn swap_accept_digest(
    chain: &ChainDomain,
    offer_id: &Hash32,
    taker: &Address,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.SWAP.ACCEPT.V1",
        chain,
        &[
            offer_id.as_bytes(),
            taker.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Canonical digest signed by the maker to cancel an [`AtomicSwapOffer`].
pub fn swap_cancel_digest(
    chain: &ChainDomain,
    offer_id: &Hash32,
    maker: &Address,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.SWAP.CANCEL.V1",
        chain,
        &[
            offer_id.as_bytes(),
            maker.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Executes [`NodeRpcRequest::AcceptSwapOffer`] directly against canonical on-chain
/// `state.swap_offers`, enforcing `require_weight_fee` (`C-18`).
pub fn accept_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::AcceptSwapOffer {
        offer_id,
        taker,
        taker_pubkey,
        fee,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *offer_id, "fee below weight-scaled minimum");
    }
    let mut empty_board = BTreeMap::new();
    accept(
        chain,
        offer_id,
        taker,
        taker_pubkey,
        *fee,
        signature_bytes,
        &mut empty_board,
        state,
        ctx,
    )
}

/// Executes [`NodeRpcRequest::CancelSwapOffer`] directly against canonical on-chain
/// `state.swap_offers`, enforcing `require_weight_fee` (`C-18`).
pub fn cancel_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::CancelSwapOffer {
        offer_id,
        maker,
        maker_pubkey,
        fee,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *offer_id, "fee below weight-scaled minimum");
    }
    let mut empty_board = BTreeMap::new();
    cancel(
        chain,
        offer_id,
        maker,
        maker_pubkey,
        *fee,
        signature_bytes,
        &mut empty_board,
        state,
        ctx,
    )
}

/// Domain-separated settlement `tx_id` for expired swap-offer escrow refunds so it never collides
/// with `offer.offer_id` (already recorded in `spent_nullifiers` when the offer was posted,
/// `A3-LOW-02`).
#[inline]
pub fn swap_offer_expired_sweep_tx_id(offer_id: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash(
        "XCR.STATE_LEAF.SWAP_OFFER.V1",
        &[b"EXPIRED_SWEEP_REFUND", offer_id.as_bytes()],
    )
}

/// Deterministic per-seal expiry-refund sweep for [`LedgerState::swap_offers`] (`C-18`,
/// `A3-LOW-02`): refunds up to [`MAX_SWEEP_ITEMS_PER_SEAL`] expired escrowed offers
/// (`offer.expiry_unix <= now_unix`) back to their makers (live or archived) using a
/// domain-separated refund `tx_id` ([`swap_offer_expired_sweep_tx_id`]) and removes the expired
/// offer rows so funds are never silently dropped or permanently locked.
pub fn sweep_expired_swap_offers(state: &LedgerState, now_unix: u64) -> Vec<WalRecord> {
    let mut written: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let mut records = Vec::new();
    let mut processed = 0usize;

    for offer in state.swap_offers.values() {
        if processed >= MAX_SWEEP_ITEMS_PER_SEAL {
            break;
        }
        if offer.expiry_unix > now_unix {
            continue;
        }
        let sweep_tx_id = swap_offer_expired_sweep_tx_id(&offer.offer_id);
        if state.spent_nullifiers.contains(&sweep_tx_id) {
            records.push(WalRecord::RemoveSwapOffer {
                offer_id: offer.offer_id,
            });
            processed += 1;
            continue;
        }
        let prev = written.get(&offer.maker_address).copied();
        if credit_account_or_archived(
            state,
            &mut written,
            &mut stubs,
            &offer.maker_address,
            offer.xcr_amount,
        )
        .is_err()
        {
            continue;
        }
        let mut account_updates = Vec::new();
        if let Some(new_bal) = written.get(&offer.maker_address).copied()
            && Some(new_bal) != prev
        {
            account_updates.push((offer.maker_address, new_bal));
        }
        if !account_updates.is_empty() {
            records.push(WalRecord::UpsertLaneOrBundle {
                tx_id: sweep_tx_id,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates,
                fee_burned: Amount::ZERO,
            });
        }
        records.push(WalRecord::RemoveSwapOffer {
            offer_id: offer.offer_id,
        });
        processed += 1;
    }

    records.extend(archive_stub_record(stubs));
    records
}

/// Accepts an active swap offer by charging the taker's `fee` and transitioning the maker's
/// escrowed `offer.xcr_amount` into an on-chain [`StoredHtlc`] bound to `offer.hashlock` and
/// `offer.timelock_secs`.
///
/// The taker MUST subsequently reveal the preimage matching `offer.hashlock` via `ClaimHtlc` to
/// receive the funds; if the counterparty swap does not complete before expiry, the maker reclaims
/// 100% via `RefundHtlc`.
#[allow(clippy::too_many_arguments)]
pub fn accept(
    chain: &ChainDomain,
    offer_id: &Hash32,
    taker: &Address,
    taker_pubkey: &PublicKey,
    fee: Amount,
    signature_bytes: &[u8],
    board: &mut BTreeMap<Hash32, AtomicSwapOffer>,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if fee < ctx.min_fee {
        return reject(state, *offer_id, "fee below minimum");
    }
    let Some(offer) = state
        .swap_offers
        .get(offer_id)
        .or_else(|| board.get(offer_id))
        .cloned()
    else {
        return reject(state, *offer_id, "swap offer not found");
    };
    if offer.hashlock == Hash32::ZERO {
        return reject(state, *offer_id, "swap offer hashlock must be non-zero");
    }
    if ctx.now_unix >= offer.expiry_unix {
        return reject(state, *offer_id, "swap offer expired");
    }
    let accept_id = swap_accept_digest(chain, offer_id, taker, fee);
    if state.spent_nullifiers.contains(&accept_id) {
        return already_done(
            state,
            *offer_id,
            offer.xcr_amount,
            "swap offer already accepted",
        );
    }
    if !xcr_contracts::key_rotation::may_act(state, taker, taker_pubkey)
        || Signature::from_bytes(signature_bytes)
            .is_none_or(|sig| !taker_pubkey.verify(accept_id.as_bytes(), &sig))
    {
        return reject(state, *offer_id, "invalid taker signature");
    }
    if *taker == offer.maker_address {
        return reject(state, *offer_id, "cannot accept own swap offer");
    }
    if let Err(err) =
        state.check_deposit_filter_allowed(&offer.maker_address, taker, offer.xcr_amount)
    {
        return reject(state, *offer_id, err);
    }
    let Some(htlc_expiry) = ctx.now_unix.checked_add(offer.timelock_secs) else {
        return reject(state, *offer_id, "HTLC expiry overflow");
    };
    if let Err(err) = check_expiry_bounds(htlc_expiry, ctx.now_unix) {
        return reject(state, *offer_id, err);
    }
    let escrow_id = swap_htlc_escrow_id(chain, offer_id, taker);
    if state.htlcs.contains_key(&escrow_id)
        || state
            .spent_nullifiers
            .contains(&htlc_opened_marker(escrow_id.as_bytes()))
    {
        return reject(state, *offer_id, "swap HTLC escrow already exists");
    }
    let taker_after_fee = match debit_balance_checked(state, taker, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *offer_id, err),
    };
    board.remove(offer_id);
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let htlc = StoredHtlc {
        escrow_id,
        sender: offer.maker_address,
        recipient: *taker,
        amount: offer.xcr_amount,
        hashlock: offer.hashlock,
        expiry_unix: htlc_expiry,
        status: 0,
        revealed_preimage: None,
    };
    let records = vec![
        WalRecord::UpsertHtlc {
            htlc,
            account_updates: vec![(*taker, taker_after_fee)],
            fee_burned: fs.burned,
        },
        WalRecord::RemoveSwapOffer {
            offer_id: *offer_id,
        },
        WalRecord::RecordSpentNullifiers {
            nullifiers: vec![accept_id],
        },
    ];
    Change::receipt(
        records,
        Some(fs),
        *offer_id,
        offer.xcr_amount,
        "swap offer accepted and locked into hash-time-locked escrow",
    )
}

/// Cancels an active swap offer, refunding the maker's escrowed `xcr_amount` minus `fee` with a
/// `spent_nullifiers` replay guard.
#[allow(clippy::too_many_arguments)]
pub fn cancel(
    chain: &ChainDomain,
    offer_id: &Hash32,
    maker: &Address,
    maker_pubkey: &PublicKey,
    fee: Amount,
    signature_bytes: &[u8],
    board: &mut BTreeMap<Hash32, AtomicSwapOffer>,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if fee < ctx.min_fee {
        return reject(state, *offer_id, "fee below minimum");
    }
    let cancel_id = swap_cancel_digest(chain, offer_id, maker, fee);
    if state.spent_nullifiers.contains(&cancel_id) {
        return reject(state, *offer_id, "swap offer already cancelled");
    }
    let Some(offer) = state
        .swap_offers
        .get(offer_id)
        .or_else(|| board.get(offer_id))
        .cloned()
    else {
        return reject(state, *offer_id, "swap offer not found");
    };
    if offer.maker_address != *maker {
        return reject(state, *offer_id, "only the maker may cancel a swap offer");
    }
    if !xcr_contracts::key_rotation::may_act(state, maker, maker_pubkey)
        || Signature::from_bytes(signature_bytes)
            .is_none_or(|sig| !maker_pubkey.verify(cancel_id.as_bytes(), &sig))
    {
        return reject(state, *offer_id, "invalid maker cancel signature");
    }
    let Some(cur_maker_bal) = state.accounts.get(maker).map(|a| a.state.balance) else {
        return reject(state, *offer_id, "Pocket not found");
    };
    if fee > offer.xcr_amount
        && let Some(net_debit) = fee.checked_sub(offer.xcr_amount)
        && let Err(err) = debit_balance_checked(state, maker, net_debit)
    {
        return reject(state, *offer_id, err);
    }
    let Some(after_refund) = cur_maker_bal.checked_add(offer.xcr_amount) else {
        return reject(state, *offer_id, "XCR balance overflow");
    };
    let Some(new_maker_bal) = after_refund.checked_sub(fee) else {
        return reject(state, *offer_id, "insufficient balance");
    };
    board.remove(offer_id);
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![
            WalRecord::UpsertLaneOrBundle {
                tx_id: cancel_id,
                lane_update: None,
                order_updates: alloc::vec::Vec::new(),
                asset_updates: alloc::vec::Vec::new(),
                account_updates: vec![(*maker, new_maker_bal)],
                fee_burned: fs.burned,
            },
            WalRecord::RemoveSwapOffer {
                offer_id: *offer_id,
            },
        ],
        Some(fs),
        *offer_id,
        offer.xcr_amount,
        "swap offer cancelled and escrowed XCR refunded",
    )
}

/// `GetSwapOffers`: returns up to [`MAX_SWAP_OFFERS_PER_RESPONSE`] unexpired active offers
/// persisted in `LedgerState::swap_offers` at `now_unix` (in canonical `offer_id` order).
pub fn list_at(state: &LedgerState, now_unix: u64) -> Outcome {
    let offers = state
        .swap_offers
        .values()
        .filter(|o| o.expiry_unix > now_unix)
        .take(MAX_SWAP_OFFERS_PER_RESPONSE)
        .map(AtomicSwapOffer::to_bytes)
        .collect();
    Outcome::Answer(NodeRpcResponse::SwapOfferList { offers })
}

/// `GetSwapOffers`: returns up to [`MAX_SWAP_OFFERS_PER_RESPONSE`] unexpired active offers
/// persisted in `LedgerState::swap_offers` using `state.seal_clock()` (if present).
pub fn list(state: &LedgerState) -> Outcome {
    let now_unix = state
        .seal_clock()
        .map_or(0, |c| c.day.saturating_mul(86_400));
    list_at(state, now_unix)
}

/// Returns up to [`MAX_SWAP_OFFERS_PER_RESPONSE`] unexpired offers from `board`.
pub fn list_board(board: &BTreeMap<Hash32, AtomicSwapOffer>, now_unix: u64) -> NodeRpcResponse {
    let offers = board
        .values()
        .filter(|o| o.expiry_unix > now_unix)
        .take(MAX_SWAP_OFFERS_PER_RESPONSE)
        .map(AtomicSwapOffer::to_bytes)
        .collect();
    NodeRpcResponse::SwapOfferList { offers }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use xcr_consensus::RuleSchedule;
    use xcr_contracts::htlc::generate_htlc_secret;
    use xcr_contracts::keys::{account_keypair, sign_self_contained};
    use xcr_primitives::{AccountState, EpochId};

    fn test_chain() -> ChainDomain {
        NetworkProfile::TestnetBeta.chain_domain()
    }

    fn test_ctx(now_unix: u64) -> Ctx {
        let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
    }

    fn fund_account(
        state: &mut LedgerState,
        seed: &[u8; 32],
        credits: u128,
    ) -> (Address, PublicKey) {
        let kp = account_keypair(seed);
        let addr = kp.address();
        let pk = kp.public_key();
        let mut acct = AccountState::new(
            Amount::from_credits(credits).unwrap(),
            Amount::from_credits(1_000).unwrap(),
        );
        acct.current_day = 1_900_000_000 / 86_400;
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: pk,
                state: acct,
            },
            true,
        );
        (addr, pk)
    }

    fn apply_write(outcome: Outcome, state: &mut LedgerState) -> Vec<WalRecord> {
        let Outcome::Write(change) = outcome else {
            panic!("expected Outcome::Write, got {outcome:?}");
        };
        for rec in &change.records {
            let wire = rec.to_tagged_bytes();
            let decoded = WalRecord::from_tagged_bytes(&wire).expect("WAL round-trip");
            assert_eq!(&decoded, rec);
            state.apply_in_memory(decoded, true);
        }
        change.records
    }

    #[test]
    fn swap_offers_wal_persistence_round_trip_accept_htlc_cancel_and_state_root() {
        let chain = test_chain();
        let now = 1_900_000_000;
        let ctx = test_ctx(now);
        let alice_seed = [0x11; 32];
        let bob_seed = [0x22; 32];
        let mut state = LedgerState::new();
        let (alice, alice_pk) = fund_account(&mut state, &alice_seed, 100);
        let (bob, bob_pk) = fund_account(&mut state, &bob_seed, 50);

        let root_initial = state.state_merkle_root();

        // 1. Post offer 1 (10 XCR): escrows maker's 10 XCR + fee upfront!
        let (preimage1, hashlock1) = generate_htlc_secret(&[0x31; 32]);
        let offer1 = AtomicSwapOffer::sign_new(
            &chain,
            &alice_seed,
            Amount::from_credits(10).unwrap(),
            "BTC",
            "0.01",
            hashlock1,
            3_600,
            now + 7_200,
        )
        .unwrap();
        let post_req = NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer1.to_bytes(),
        };
        let post_fee = weight_min_fee(&post_req, &ctx);
        let recs = apply_write(post(&chain, &post_req, &state, &ctx), &mut state);
        assert!(
            recs.iter()
                .any(|r| matches!(r, WalRecord::UpsertSwapOffer { .. }))
        );
        assert_eq!(
            state.accounts[&alice].state.balance,
            Amount::from_credits(90)
                .unwrap()
                .checked_sub(post_fee)
                .unwrap(),
            "maker xcr_amount must be escrowed on post"
        );

        let root_after_post1 = state.state_merkle_root();
        assert_ne!(root_after_post1, root_initial);
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), root_after_post1);

        // List reads from LedgerState::swap_offers and filters expired offers.
        let Outcome::Answer(NodeRpcResponse::SwapOfferList { offers }) = list_at(&state, now)
        else {
            panic!("expected SwapOfferList");
        };
        assert_eq!(offers, vec![offer1.to_bytes()]);
        let Outcome::Answer(NodeRpcResponse::SwapOfferList { offers: expired }) =
            list_at(&state, now + 7_200)
        else {
            panic!("expected SwapOfferList");
        };
        assert!(expired.is_empty(), "expired offers must be filtered");

        // 2. Accept offer 1: MUST lock into an HTLC bound to hashlock1 instead of paying Bob directly!
        let mut board = BTreeMap::new();
        let accept_digest = swap_accept_digest(&chain, &offer1.offer_id, &bob, ctx.min_fee);
        let mut bob_kp = account_keypair(&bob_seed);
        let accept_sig = sign_self_contained(&mut bob_kp, accept_digest.as_bytes());
        let accept_recs = apply_write(
            accept(
                &chain,
                &offer1.offer_id,
                &bob,
                &bob_pk,
                ctx.min_fee,
                &accept_sig,
                &mut board,
                &state,
                &ctx,
            ),
            &mut state,
        );
        assert!(accept_recs.iter().any(|r| matches!(
            r,
            WalRecord::RemoveSwapOffer { offer_id } if *offer_id == offer1.offer_id
        )));
        assert!(state.swap_offers.is_empty());
        // Bob did NOT unilaterally steal Alice's 10 XCR — funds are locked in HTLC!
        assert_eq!(
            state.accounts[&bob].state.balance,
            Amount::from_credits(50)
                .unwrap()
                .checked_sub(ctx.min_fee)
                .unwrap()
        );
        let escrow_id = swap_htlc_escrow_id(&chain, &offer1.offer_id, &bob);
        let htlc = &state.htlcs[&escrow_id];
        assert_eq!(htlc.sender, alice);
        assert_eq!(htlc.recipient, bob);
        assert_eq!(htlc.amount, Amount::from_credits(10).unwrap());
        assert_eq!(htlc.hashlock, hashlock1);
        assert_eq!(htlc.status, 0);

        // Bob can claim ONLY by revealing preimage1 via ClaimHtlc!
        let claim_req = NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage: preimage1,
        };
        apply_write(crate::htlc::claim(&claim_req, &state, &ctx), &mut state);
        assert_eq!(
            state.accounts[&bob].state.balance,
            Amount::from_credits(60)
                .unwrap()
                .checked_sub(ctx.min_fee)
                .unwrap()
        );

        // 3. Post offer 2, then cancel: refunds escrowed 5 XCR minus fee and guards against replay!
        let alice_before_offer2 = state.accounts[&alice].state.balance;
        let (_, hashlock2) = generate_htlc_secret(&[0x32; 32]);
        let offer2 = AtomicSwapOffer::sign_new(
            &chain,
            &alice_seed,
            Amount::from_credits(5).unwrap(),
            "LTC",
            "1.5",
            hashlock2,
            3_600,
            now + 7_200,
        )
        .unwrap();
        let post_req2 = NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer2.to_bytes(),
        };
        let post2_fee = weight_min_fee(&post_req2, &ctx);
        apply_write(post(&chain, &post_req2, &state, &ctx), &mut state);
        assert_eq!(state.swap_offers.len(), 1);

        let cancel_digest = swap_cancel_digest(&chain, &offer2.offer_id, &alice, ctx.min_fee);
        let mut alice_kp = account_keypair(&alice_seed);
        let cancel_sig = sign_self_contained(&mut alice_kp, cancel_digest.as_bytes());
        let cancel_recs = apply_write(
            cancel(
                &chain,
                &offer2.offer_id,
                &alice,
                &alice_pk,
                ctx.min_fee,
                &cancel_sig,
                &mut board,
                &state,
                &ctx,
            ),
            &mut state,
        );
        assert!(cancel_recs.iter().any(|r| matches!(
            r,
            WalRecord::RemoveSwapOffer { offer_id } if *offer_id == offer2.offer_id
        )));
        assert!(state.swap_offers.is_empty());
        assert_eq!(
            state.accounts[&alice].state.balance,
            alice_before_offer2
                .checked_sub(post2_fee)
                .unwrap()
                .checked_sub(ctx.min_fee)
                .unwrap(),
            "cancel must refund escrowed 5 XCR minus fee"
        );
        // Replay of cancel MUST be rejected by spent_nullifiers guard even if re-inserted on board!
        board.insert(offer2.offer_id, offer2.clone());
        let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) = cancel(
            &chain,
            &offer2.offer_id,
            &alice,
            &alice_pk,
            ctx.min_fee,
            &cancel_sig,
            &mut board,
            &state,
            &ctx,
        ) else {
            panic!("replayed cancel must be refused");
        };
        assert!(!accepted);
    }

    #[test]
    fn swap_offers_list_caps_at_64_and_round_trips_wire() {
        let mut state = LedgerState::new();
        let alice = account_keypair(&[0x44; 32]);
        for i in 0..80u8 {
            let mut id = [0u8; 32];
            id[0] = i;
            let offer = AtomicSwapOffer {
                offer_id: Hash32::from_bytes(id),
                maker_address: alice.address(),
                maker_pubkey: alice.public_key(),
                xcr_amount: Amount::from_credits(1).unwrap(),
                counter_asset: "BTC".to_owned(),
                counter_amount: "0.001".to_owned(),
                hashlock: Hash32::from_bytes([i.max(1); 32]),
                timelock_secs: 3_600,
                expiry_unix: 2_000_000_000,
                signature_bytes: vec![0xAB; 65],
            };
            assert!(state.apply_upsert_swap_offer_mem(offer, true));
        }
        assert_eq!(state.swap_offers.len(), 80);
        let Outcome::Answer(resp) = list_at(&state, 1_900_000_000) else {
            panic!("expected SwapOfferList");
        };
        let NodeRpcResponse::SwapOfferList { ref offers } = resp else {
            panic!("expected SwapOfferList");
        };
        assert_eq!(offers.len(), MAX_SWAP_OFFERS_PER_RESPONSE);
        assert_eq!(offers.len(), 64);
        assert_eq!(NodeRpcResponse::decode(&resp.encode()), Some(resp));
    }

    #[test]
    fn c18_rpc_accept_cancel_and_expiry_refund_sweep_work_end_to_end() {
        let chain = test_chain();
        let now = 1_900_000_000;
        let ctx = test_ctx(now);
        let alice_seed = [0x61; 32];
        let bob_seed = [0x62; 32];
        let mut state = LedgerState::new();
        let (alice, alice_pk) = fund_account(&mut state, &alice_seed, 100);
        let (bob, bob_pk) = fund_account(&mut state, &bob_seed, 50);

        // Post 3 offers: #1 accepted via AcceptSwapOffer RPC, #2 cancelled via CancelSwapOffer RPC,
        // #3 left to expire and auto-refunded by sweep_expired_swap_offers!
        let make_offer = |seed_byte: u8, credits: u128, expiry: u64| {
            let (_, hl) = generate_htlc_secret(&[seed_byte; 32]);
            AtomicSwapOffer::sign_new(
                &chain,
                &alice_seed,
                Amount::from_credits(credits).unwrap(),
                "BTC",
                "0.01",
                hl,
                3_600,
                expiry,
            )
            .unwrap()
        };
        let offer1 = make_offer(0x71, 10, now + 7_200);
        let offer2 = make_offer(0x72, 5, now + 7_200);
        let offer3 = make_offer(0x73, 7, now + 1_800);
        for o in [&offer1, &offer2, &offer3] {
            let req = NodeRpcRequest::PostSwapOffer {
                offer_bytes: o.to_bytes(),
            };
            apply_write(post(&chain, &req, &state, &ctx), &mut state);
        }
        assert_eq!(state.swap_offers.len(), 3);

        // 1. Accept offer1 via NodeRpcRequest::AcceptSwapOffer (enforces weight fee).
        let mut bob_kp = account_keypair(&bob_seed);
        let probe_accept = NodeRpcRequest::AcceptSwapOffer {
            offer_id: offer1.offer_id,
            taker: bob,
            taker_pubkey: bob_pk,
            fee: ctx.min_fee,
            signature_bytes: vec![0u8; 5_359],
        };
        let accept_fee = weight_min_fee(&probe_accept, &ctx);
        let accept_sig = sign_self_contained(
            &mut bob_kp,
            swap_accept_digest(&chain, &offer1.offer_id, &bob, accept_fee).as_bytes(),
        );
        // Under-priced 1x fee must be rejected by accept_rpc when weight fee > min_fee:
        if accept_fee > ctx.min_fee {
            let cheap_sig = sign_self_contained(
                &mut bob_kp,
                swap_accept_digest(&chain, &offer1.offer_id, &bob, ctx.min_fee).as_bytes(),
            );
            let cheap_req = NodeRpcRequest::AcceptSwapOffer {
                offer_id: offer1.offer_id,
                taker: bob,
                taker_pubkey: bob_pk,
                fee: ctx.min_fee,
                signature_bytes: cheap_sig,
            };
            assert!(matches!(
                accept_rpc(&chain, &cheap_req, &state, &ctx),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                })
            ));
        }
        let accept_req = NodeRpcRequest::AcceptSwapOffer {
            offer_id: offer1.offer_id,
            taker: bob,
            taker_pubkey: bob_pk,
            fee: accept_fee,
            signature_bytes: accept_sig,
        };
        apply_write(accept_rpc(&chain, &accept_req, &state, &ctx), &mut state);
        assert!(!state.swap_offers.contains_key(&offer1.offer_id));
        assert!(
            state
                .htlcs
                .contains_key(&swap_htlc_escrow_id(&chain, &offer1.offer_id, &bob))
        );

        // 2. Cancel offer2 via NodeRpcRequest::CancelSwapOffer.
        let mut alice_kp = account_keypair(&alice_seed);
        let probe_cancel = NodeRpcRequest::CancelSwapOffer {
            offer_id: offer2.offer_id,
            maker: alice,
            maker_pubkey: alice_pk,
            fee: ctx.min_fee,
            signature_bytes: vec![0u8; 5_359],
        };
        let cancel_fee = weight_min_fee(&probe_cancel, &ctx);
        let cancel_sig = sign_self_contained(
            &mut alice_kp,
            swap_cancel_digest(&chain, &offer2.offer_id, &alice, cancel_fee).as_bytes(),
        );
        let cancel_req = NodeRpcRequest::CancelSwapOffer {
            offer_id: offer2.offer_id,
            maker: alice,
            maker_pubkey: alice_pk,
            fee: cancel_fee,
            signature_bytes: cancel_sig,
        };
        apply_write(cancel_rpc(&chain, &cancel_req, &state, &ctx), &mut state);
        assert!(!state.swap_offers.contains_key(&offer2.offer_id));

        // 3. Before offer3 expiry, sweep does nothing; at/after expiry, sweep refunds 7 XCR!
        assert!(sweep_expired_swap_offers(&state, now + 1_799).is_empty());
        let alice_before_sweep = state.accounts[&alice].state.balance;
        let sweep_recs = sweep_expired_swap_offers(&state, now + 1_800);
        assert!(!sweep_recs.is_empty());
        // `A3-LOW-02`: Refund record MUST use domain-separated `swap_offer_expired_sweep_tx_id`,
        // NEVER colliding with `offer3.offer_id` (already in `state.spent_nullifiers` from posting!).
        let expected_sweep_id = swap_offer_expired_sweep_tx_id(&offer3.offer_id);
        assert_ne!(expected_sweep_id, offer3.offer_id);
        assert!(state.spent_nullifiers.contains(&offer3.offer_id));
        assert!(sweep_recs.iter().any(|r| matches!(
            r,
            WalRecord::UpsertLaneOrBundle { tx_id, .. } if *tx_id == expected_sweep_id
        )));
        for rec in sweep_recs {
            state.apply_in_memory(rec, true);
        }
        assert!(state.swap_offers.is_empty());
        assert!(state.spent_nullifiers.contains(&expected_sweep_id));
        assert_eq!(
            state.accounts[&alice].state.balance,
            alice_before_sweep
                .checked_add(Amount::from_credits(7).unwrap())
                .unwrap()
        );
        // Second sweep is a no-op.
        assert!(sweep_expired_swap_offers(&state, now + 1_801).is_empty());
    }
}
