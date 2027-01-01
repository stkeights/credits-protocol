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

//! Hash time-locked contracts: lock, claim with the preimage, refund after expiry.

use alloc::collections::BTreeMap;
use alloc::vec;

use xcr_contracts::htlc::{
    BTC_FORBIDDEN_AMBIGUOUS_TX_BYTES, BTC_MIN_TX_BYTES, BtcSpvClaimWitness,
    expand_btc_compact_target, htlc_lock_signing_digest, verify_htlc_preimage,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::Signature;
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{ArchivedAccountStub, LedgerState, StoredHtlc, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

pub use xcr_state::htlc_opened_marker;

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, Outcome, charge_split, check_expiry_bounds, debit_balance_checked, reject,
    require_weight_fee, unchanged,
};

/// Minimum non-mainnet PoW leading-zero-bit floor enforced by [`claim_with_btc_spv_rules`] so
/// trivial zero-work Bitcoin headers can never satisfy an HTLC claim (`A3-HIGH-12`).
pub const BTC_SPV_MIN_POW_ZERO_BITS: u32 = 8;

/// Minimum Mainnet PoW leading-zero-bit floor enforced by [`claim_with_btc_spv_mainnet`]
/// (`A3-HIGH-12`).
pub const BTC_SPV_MAINNET_MIN_POW_ZERO_BITS: u32 = 68;

/// Minimum Mainnet confirmation depth enforced by [`claim_with_btc_spv_mainnet`] (`A3-HIGH-12`).
pub const BTC_SPV_MAINNET_MIN_CONFIRMATIONS: usize = 6;

/// Derives the tightest 256-bit big-endian Bitcoin PoW target ceiling having at least
/// `min_pow_zero_bits` leading zero bits (`A3-HIGH-12`).
fn btc_target_ceiling_for_zero_bits(min_pow_zero_bits: u32) -> [u8; 32] {
    let mut ceiling = [0xFFu8; 32];
    let full_bytes = (min_pow_zero_bits / 8).min(32) as usize;
    for b in ceiling.iter_mut().take(full_bytes) {
        *b = 0;
    }
    let rem_bits = min_pow_zero_bits % 8;
    if full_bytes < 32 && rem_bits > 0 {
        ceiling[full_bytes] = 0xFFu8 >> rem_bits;
    }
    ceiling
}

/// Checks that every header in `witness.header_chain` encodes a canonical `nBits` difficulty
/// target strictly at or below `max_target_be` (`A3-HIGH-12`).
fn btc_headers_meet_target_ceiling(witness: &BtcSpvClaimWitness, max_target_be: &[u8; 32]) -> bool {
    if witness.header_chain.is_empty() {
        return false;
    }
    for hdr in &witness.header_chain {
        let nbits = u32::from_le_bytes([hdr[72], hdr[73], hdr[74], hdr[75]]);
        let Some(target_be) = expand_btc_compact_target(nbits) else {
            return false;
        };
        if target_be > *max_target_be {
            return false;
        }
    }
    true
}

/// `LockHtlc`: locks `amount` from the sender's Account until the preimage of `hashlock` is
/// revealed or `expiry_unix` passes.
pub fn lock(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        fee,
        hashlock,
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
    if state.htlcs.contains_key(escrow_id) {
        return unchanged(
            state,
            *escrow_id,
            *amount,
            "HTLC already locked (idempotent)",
        );
    }
    let marker = htlc_opened_marker(escrow_id.as_bytes());
    if state.spent_nullifiers.contains(&marker) {
        return reject(
            state,
            *escrow_id,
            "HTLC escrow_id was already opened and closed",
        );
    }
    let expected_id = htlc_lock_signing_digest(
        chain,
        sender,
        recipient,
        *amount,
        *fee,
        hashlock,
        *expiry_unix,
        salt,
    );
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| sender_pubkey.verify(expected_id.as_bytes(), &s));
    if !may_act(state, sender, sender_pubkey) || expected_id != *escrow_id || !sig_ok {
        return reject(state, *escrow_id, "invalid HTLC lock signature or digest");
    }
    if amount.is_zero() || require_weight_fee(req, *fee, ctx).is_err() {
        return reject(
            state,
            *escrow_id,
            "invalid HTLC amount or fee below weight-scaled minimum",
        );
    }
    if let Err(err) = check_expiry_bounds(*expiry_unix, ctx.now_unix) {
        return reject(state, *escrow_id, err);
    }
    if !state.accounts.contains_key(recipient) && !state.is_archived(recipient) {
        return reject(
            state,
            *escrow_id,
            "recipient Pocket must be registered first",
        );
    }
    let Some(total_debit) = amount.checked_add(*fee) else {
        return reject(state, *escrow_id, "HTLC amount overflow");
    };
    let new_sender_bal = match debit_balance_checked(state, sender, total_debit) {
        Ok(b) => b,
        Err(err) => return reject(state, *escrow_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let htlc = StoredHtlc {
        escrow_id: *escrow_id,
        sender: *sender,
        recipient: *recipient,
        amount: *amount,
        hashlock: *hashlock,
        expiry_unix: *expiry_unix,
        status: 0,
        revealed_preimage: None,
    };
    Change::receipt(
        vec![WalRecord::UpsertHtlc {
            htlc,
            account_updates: vec![(*sender, new_sender_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *escrow_id,
        *amount,
        "HTLC conditional escrow locked on-chain",
    )
}

/// `ClaimHtlc`: pays an open HTLC to its recipient against the preimage, before expiry.
pub fn claim(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(existing) = state.htlcs.get(escrow_id) else {
        return reject(state, *escrow_id, "HTLC escrow_id not found");
    };
    if existing.status == 1 {
        return unchanged(state, *escrow_id, existing.amount, "HTLC already claimed");
    }
    if ctx.now_unix >= existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "HTLC timelock has expired; only refund is allowed",
        );
    }
    if existing.status != 0 || !verify_htlc_preimage(preimage, &existing.hashlock) {
        return reject(
            state,
            *escrow_id,
            "HTLC not open or SHA-256 preimage mismatch",
        );
    }
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if let Err(err) = credit_account_or_archived(
        state,
        &mut accounts,
        &mut stubs,
        &existing.recipient,
        existing.amount,
    ) {
        return reject(state, *escrow_id, err);
    }
    let mut bond_release = None;
    if let Some((bond_owner, bond_bits)) = state.locked_state_bond_with_owner(escrow_id) {
        if let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut stubs,
            &bond_owner,
            Amount::from_bits(bond_bits),
        ) {
            return reject(state, *escrow_id, err);
        }
        bond_release = Some(WalRecord::SetStateBondLockWithOwner {
            object_id: *escrow_id,
            owner: bond_owner,
            locked_bond_bits: 0,
        });
    }
    let mut updated = existing.clone();
    updated.status = 1;
    updated.revealed_preimage = Some(*preimage);
    let mut records = vec![WalRecord::UpsertHtlc {
        htlc: updated,
        account_updates: accounts.into_iter().collect(),
        fee_burned: Amount::ZERO,
    }];
    if let Some(rel) = bond_release {
        records.push(rel);
    }
    records.extend(archive_stub_record(stubs));
    Change::receipt(
        records,
        None,
        *escrow_id,
        existing.amount,
        "HTLC claimed via SHA-256 preimage (atomic swap preimage revealed)",
    )
}

/// Claims an open HTLC using both its SHA-256 `preimage` AND a trustless Bitcoin Mainnet SPV
/// header-chain proof ([`BtcSpvClaimWitness::verify_mainnet`]) enforcing a pinned non-zero
/// checkpoint anchor, `>= 6` confirmations, real PoW (`>= 68` leading zero bits), `nBits`
/// difficulty target ceiling, unbroken confirmation headers, Year-2106-safe `u64` block
/// timestamp `<= existing.expiry_unix`, and optional 64-byte raw-tx Merkle ambiguity rejection
/// (`[H-05]`, `A3-HIGH-12`).
#[allow(clippy::too_many_arguments)]
pub fn claim_with_btc_spv_mainnet(
    escrow_id: &xcr_primitives::Hash32,
    preimage: &[u8; 32],
    witness: &BtcSpvClaimWitness,
    expected_prev_block_hash_le: Option<&[u8; 32]>,
    raw_btc_tx: Option<&[u8]>,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let Some(existing) = state.htlcs.get(escrow_id) else {
        return reject(state, *escrow_id, "HTLC escrow_id not found");
    };
    if existing.status == 1 {
        return unchanged(state, *escrow_id, existing.amount, "HTLC already claimed");
    }
    if ctx.now_unix >= existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "HTLC timelock has expired; only refund is allowed",
        );
    }
    if existing.status != 0 || !verify_htlc_preimage(preimage, &existing.hashlock) {
        return reject(
            state,
            *escrow_id,
            "HTLC not open or SHA-256 preimage mismatch",
        );
    }
    let Some(anchor) = expected_prev_block_hash_le else {
        return reject(
            state,
            *escrow_id,
            "Bitcoin Mainnet SPV claim requires a pinned checkpoint anchor",
        );
    };
    if *anchor == [0u8; 32] {
        return reject(
            state,
            *escrow_id,
            "Bitcoin Mainnet SPV checkpoint anchor must be non-zero",
        );
    }
    if usize::from(witness.expected_min_confirmations) < BTC_SPV_MAINNET_MIN_CONFIRMATIONS
        || witness.header_chain.len() < BTC_SPV_MAINNET_MIN_CONFIRMATIONS
    {
        return reject(
            state,
            *escrow_id,
            "Bitcoin Mainnet SPV claim requires at least 6 confirmations",
        );
    }
    let mainnet_ceiling = btc_target_ceiling_for_zero_bits(BTC_SPV_MAINNET_MIN_POW_ZERO_BITS);
    if !btc_headers_meet_target_ceiling(witness, &mainnet_ceiling) {
        return reject(
            state,
            *escrow_id,
            "Bitcoin Mainnet SPV header nBits exceeds difficulty target ceiling",
        );
    }
    if let Some(raw_tx) = raw_btc_tx {
        if raw_tx.len() < BTC_MIN_TX_BYTES || raw_tx.len() == BTC_FORBIDDEN_AMBIGUOUS_TX_BYTES {
            return reject(state, *escrow_id, "invalid or ambiguous 64-byte raw BTC tx");
        }
        let txid = xcr_crypto::sha256(&xcr_crypto::sha256(raw_tx));
        if txid != witness.expected_btc_txid_le {
            return reject(
                state,
                *escrow_id,
                "raw BTC txid mismatch against SPV witness",
            );
        }
    }
    let verified = match witness.verify_mainnet(Some(anchor), ctx.now_unix) {
        Ok(v) => v,
        Err(_) => {
            return reject(
                state,
                *escrow_id,
                "Bitcoin Mainnet SPV PoW header-chain or Merkle inclusion verification failed",
            );
        }
    };
    if verified.tx_block_time_unix > existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "Bitcoin SPV inclusion block timestamp exceeds HTLC expiry",
        );
    }
    settle_verified_htlc_claim(escrow_id, existing, preimage, state)
}

/// Claims an open HTLC using explicit Bitcoin SPV PoW rules via
/// [`BtcSpvClaimWitness::verify_before_expiry`] (and optional [`BtcSpvClaimWitness::verify_with_raw_tx`]
/// 64-byte ambiguity guard), enforcing a pinned non-zero checkpoint anchor, minimum work floor
/// (`>= 8` zero bits), derived `nBits` target difficulty ceiling, and Year-2106-safe `u64`
/// timestamps (`[H-05]`, `A3-HIGH-12`).
#[allow(clippy::too_many_arguments)]
pub fn claim_with_btc_spv_rules(
    escrow_id: &xcr_primitives::Hash32,
    preimage: &[u8; 32],
    witness: &BtcSpvClaimWitness,
    min_pow_zero_bits: u32,
    max_target_be: Option<&[u8; 32]>,
    expected_prev_block_hash_le: Option<&[u8; 32]>,
    raw_btc_tx: Option<&[u8]>,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let Some(existing) = state.htlcs.get(escrow_id) else {
        return reject(state, *escrow_id, "HTLC escrow_id not found");
    };
    if existing.status == 1 {
        return unchanged(state, *escrow_id, existing.amount, "HTLC already claimed");
    }
    if ctx.now_unix >= existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "HTLC timelock has expired; only refund is allowed",
        );
    }
    if existing.status != 0 || !verify_htlc_preimage(preimage, &existing.hashlock) {
        return reject(
            state,
            *escrow_id,
            "HTLC not open or SHA-256 preimage mismatch",
        );
    }
    let Some(anchor) = expected_prev_block_hash_le else {
        return reject(
            state,
            *escrow_id,
            "Bitcoin SPV claim requires a pinned checkpoint anchor",
        );
    };
    if *anchor == [0u8; 32] {
        return reject(
            state,
            *escrow_id,
            "Bitcoin SPV checkpoint anchor must be non-zero",
        );
    }
    if min_pow_zero_bits < BTC_SPV_MIN_POW_ZERO_BITS {
        return reject(
            state,
            *escrow_id,
            "Bitcoin SPV min_pow_zero_bits below minimum work floor",
        );
    }
    if witness.expected_min_confirmations == 0
        || witness.header_chain.len() < usize::from(witness.expected_min_confirmations)
    {
        return reject(
            state,
            *escrow_id,
            "Bitcoin SPV claim requires at least 1 confirmation",
        );
    }
    let derived_ceiling = btc_target_ceiling_for_zero_bits(min_pow_zero_bits);
    let effective_max_target = match max_target_be {
        Some(t) if *t < derived_ceiling => *t,
        _ => derived_ceiling,
    };
    if !btc_headers_meet_target_ceiling(witness, &effective_max_target) {
        return reject(
            state,
            *escrow_id,
            "Bitcoin SPV header nBits exceeds difficulty target ceiling",
        );
    }
    if let Some(raw_tx) = raw_btc_tx
        && witness
            .verify_with_raw_tx(
                raw_tx,
                min_pow_zero_bits,
                Some(&effective_max_target),
                Some(anchor),
                ctx.now_unix,
            )
            .is_err()
    {
        return reject(
            state,
            *escrow_id,
            "Bitcoin SPV raw-tx or PoW verification failed",
        );
    }
    if witness
        .verify_before_expiry(
            min_pow_zero_bits,
            Some(&effective_max_target),
            Some(anchor),
            ctx.now_unix,
            existing.expiry_unix,
        )
        .is_err()
    {
        return reject(
            state,
            *escrow_id,
            "Bitcoin SPV PoW header-chain verification failed or block exceeded HTLC expiry",
        );
    }
    settle_verified_htlc_claim(escrow_id, existing, preimage, state)
}

fn settle_verified_htlc_claim(
    escrow_id: &xcr_primitives::Hash32,
    existing: &StoredHtlc,
    preimage: &[u8; 32],
    state: &LedgerState,
) -> Outcome {
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if let Err(err) = credit_account_or_archived(
        state,
        &mut accounts,
        &mut stubs,
        &existing.recipient,
        existing.amount,
    ) {
        return reject(state, *escrow_id, err);
    }
    let mut bond_release = None;
    if let Some((bond_owner, bond_bits)) = state.locked_state_bond_with_owner(escrow_id) {
        if let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut stubs,
            &bond_owner,
            Amount::from_bits(bond_bits),
        ) {
            return reject(state, *escrow_id, err);
        }
        bond_release = Some(WalRecord::SetStateBondLockWithOwner {
            object_id: *escrow_id,
            owner: bond_owner,
            locked_bond_bits: 0,
        });
    }
    let mut updated = existing.clone();
    updated.status = 1;
    updated.revealed_preimage = Some(*preimage);
    let mut records = vec![WalRecord::UpsertHtlc {
        htlc: updated,
        account_updates: accounts.into_iter().collect(),
        fee_burned: Amount::ZERO,
    }];
    if let Some(rel) = bond_release {
        records.push(rel);
    }
    records.extend(archive_stub_record(stubs));
    Change::receipt(
        records,
        None,
        *escrow_id,
        existing.amount,
        "HTLC claimed via verified Bitcoin SPV PoW header chain + SHA-256 preimage",
    )
}

/// `RefundHtlc`: returns an open HTLC to its sender once it has expired.
pub fn refund(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::RefundHtlc { escrow_id } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(existing) = state.htlcs.get(escrow_id) else {
        return reject(state, *escrow_id, "HTLC escrow_id not found");
    };
    if existing.status == 2 {
        return unchanged(state, *escrow_id, existing.amount, "HTLC already refunded");
    }
    if existing.status != 0 || ctx.now_unix < existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "HTLC not open or timelock has not expired yet",
        );
    }
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if let Err(err) = credit_account_or_archived(
        state,
        &mut accounts,
        &mut stubs,
        &existing.sender,
        existing.amount,
    ) {
        return reject(state, *escrow_id, err);
    }
    let mut bond_release = None;
    if let Some((bond_owner, bond_bits)) = state.locked_state_bond_with_owner(escrow_id) {
        if let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut stubs,
            &bond_owner,
            Amount::from_bits(bond_bits),
        ) {
            return reject(state, *escrow_id, err);
        }
        bond_release = Some(WalRecord::SetStateBondLockWithOwner {
            object_id: *escrow_id,
            owner: bond_owner,
            locked_bond_bits: 0,
        });
    }
    let mut updated = existing.clone();
    updated.status = 2;
    let mut records = vec![WalRecord::UpsertHtlc {
        htlc: updated,
        account_updates: accounts.into_iter().collect(),
        fee_burned: Amount::ZERO,
    }];
    if let Some(rel) = bond_release {
        records.push(rel);
    }
    records.extend(archive_stub_record(stubs));
    Change::receipt(
        records,
        None,
        *escrow_id,
        existing.amount,
        "expired HTLC refunded 100% to sender Pocket",
    )
}

/// `GetHtlcs` (the 32 newest by id) and `GetHtlcById`.
pub fn list(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let row = |h: &StoredHtlc| {
        (
            h.escrow_id,
            h.sender,
            h.recipient,
            h.amount,
            h.hashlock,
            h.expiry_unix,
            h.status,
            h.revealed_preimage,
        )
    };
    let escrows = match req {
        NodeRpcRequest::GetHtlcById { escrow_id } => {
            state.htlcs.get(escrow_id).map(row).into_iter().collect()
        }
        _ => state.htlcs.values().rev().take(32).map(row).collect(),
    };
    Outcome::Answer(NodeRpcResponse::HtlcList { escrows })
}

#[cfg(test)]
mod state_02_tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::htlc::sign_htlc_lock;
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};

    #[test]
    fn closed_and_pruned_htlc_cannot_be_replayed_state_02() {
        let chain = NetworkProfile::TestnetBeta.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let rules = schedule.rules_at(EpochId(0));
        let ctx = Ctx::new(rules, 1_900_000_000);
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let mut state = LedgerState::new();
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_credits(100).unwrap(),
                        Amount::from_credits(100).unwrap(),
                    ),
                },
                true,
            );
        }

        let preimage = [0x55; 32];
        let hashlock = Hash32(xcr_crypto::sha256(&preimage));
        let amount = Amount::from_credits(10).unwrap();
        let fee = crate::test_fee(&ctx);
        let expiry = ctx.now_unix + 600;
        let salt = [0x99; 16];
        let (sender, sender_pubkey, escrow_id, signature_bytes) = sign_htlc_lock(
            &chain,
            &[0x11; 32],
            &bob.address(),
            amount,
            fee,
            &hashlock,
            expiry,
            salt,
        );
        let lock_req = NodeRpcRequest::LockHtlc {
            escrow_id,
            sender,
            sender_pubkey,
            recipient: bob.address(),
            amount,
            fee,
            hashlock,
            expiry_unix: expiry,
            salt,
            signature_bytes,
        };

        let Outcome::Write(c1) = lock(&chain, &lock_req, &state, &ctx) else {
            panic!("initial HTLC lock must succeed");
        };
        for rec in c1.records {
            state.apply_in_memory(rec, true);
        }
        assert!(
            state
                .spent_nullifiers
                .contains(&htlc_opened_marker(escrow_id.as_bytes()))
        );

        // Claim the HTLC and simulate checkpoint pruning of closed HTLC entries.
        let claim_req = NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        };
        let Outcome::Write(c2) = claim(&claim_req, &state, &ctx) else {
            panic!("HTLC claim must succeed");
        };
        for rec in c2.records {
            state.apply_in_memory(rec, true);
        }
        state.htlcs.retain(|_, h| h.status == 0);
        assert!(!state.htlcs.contains_key(&escrow_id));

        // Replaying the original LockHtlc after pruning MUST be rejected!
        match lock(&chain, &lock_req, &state, &ctx) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                assert!(
                    !accepted,
                    "replayed LockHtlc after close+prune must be rejected"
                );
            }
            other => panic!("expected rejected ContractReceipt, got {other:?}"),
        }
    }

    struct OpenHtlc {
        state: LedgerState,
        ctx: Ctx,
        escrow_id: Hash32,
        preimage: [u8; 32],
        sender: Address,
        recipient: Address,
    }

    fn pocket(state: &mut LedgerState, seed: &[u8; 32], balance: Amount) -> Address {
        let kp = account_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(balance, Amount::from_bits(u128::MAX)),
            },
            true,
        );
        kp.address()
    }

    fn balance(state: &LedgerState, addr: &Address) -> Amount {
        state.accounts.get(addr).expect("pocket").state.balance
    }

    /// An open escrow of `amount` between two funded pockets. The sender can cover amount and fee.
    fn open_htlc(recipient_balance: Amount, amount: Amount) -> OpenHtlc {
        let chain = NetworkProfile::TestnetBeta.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        let fee = crate::test_fee(&ctx);
        let sender_balance = amount
            .checked_add(fee)
            .unwrap()
            .checked_add(Amount::from_bits(50))
            .unwrap();
        let mut state = LedgerState::new();
        let sender = pocket(&mut state, &[0x11; 32], sender_balance);
        let recipient = pocket(&mut state, &[0x22; 32], recipient_balance);
        let preimage = [0x55; 32];
        let hashlock = Hash32(xcr_crypto::sha256(&preimage));
        let expiry = ctx.now_unix + 600;
        let salt = [0x99; 16];
        let (sender_addr, sender_pubkey, escrow_id, signature_bytes) = sign_htlc_lock(
            &chain,
            &[0x11; 32],
            &recipient,
            amount,
            fee,
            &hashlock,
            expiry,
            salt,
        );
        assert_eq!(sender_addr, sender);
        let lock_req = NodeRpcRequest::LockHtlc {
            escrow_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            fee,
            hashlock,
            expiry_unix: expiry,
            salt,
            signature_bytes,
        };
        let Outcome::Write(locked) = lock(&chain, &lock_req, &state, &ctx) else {
            panic!("HTLC lock must succeed");
        };
        for rec in locked.records {
            state.apply_in_memory(rec, true);
        }
        OpenHtlc {
            state,
            ctx,
            escrow_id,
            preimage,
            sender,
            recipient,
        }
    }

    fn rejected_message(outcome: Outcome) -> String {
        match outcome {
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            }) => message,
            other => panic!("expected a rejected receipt, got {other:?}"),
        }
    }

    #[test]
    fn claim_rejects_a_recipient_credit_that_would_overflow() {
        let amount = Amount::from_bits(100);
        let recipient_balance = Amount::from_bits(u128::MAX - 99);
        let open = open_htlc(recipient_balance, amount);
        assert!(recipient_balance.checked_add(amount).is_none());
        let req = NodeRpcRequest::ClaimHtlc {
            escrow_id: open.escrow_id,
            preimage: open.preimage,
        };
        assert_eq!(
            rejected_message(claim(&req, &open.state, &open.ctx)),
            "rejected: XCR balance overflow"
        );
        assert_eq!(balance(&open.state, &open.recipient), recipient_balance);
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 0);
        assert_eq!(open.state.locked_contracts_total_bits, amount.bits());
    }

    #[test]
    fn claim_pays_when_the_recipient_credit_fits_exactly() {
        let amount = Amount::from_bits(100);
        let recipient_balance = Amount::from_bits(u128::MAX - amount.bits());
        let open = open_htlc(recipient_balance, amount);
        let req = NodeRpcRequest::ClaimHtlc {
            escrow_id: open.escrow_id,
            preimage: open.preimage,
        };
        let Outcome::Write(change) = claim(&req, &open.state, &open.ctx) else {
            panic!("a credit that lands on the maximum must be accepted");
        };
        let Some(WalRecord::UpsertHtlc {
            htlc,
            account_updates,
            ..
        }) = change.records.first()
        else {
            panic!("expected UpsertHtlc record");
        };
        assert_eq!(
            account_updates,
            &vec![(open.recipient, Amount::from_bits(u128::MAX))]
        );
        assert_eq!(htlc.status, 1);
    }

    #[test]
    fn refund_rejects_a_sender_credit_that_would_overflow() {
        let amount = Amount::from_bits(100);
        let mut open = open_htlc(Amount::from_bits(1_000), amount);
        let topped = Amount::from_bits(u128::MAX - amount.bits() + 1);
        pocket(&mut open.state, &[0x11; 32], topped);
        let mut later = open.ctx;
        later.now_unix += 601;
        let req = NodeRpcRequest::RefundHtlc {
            escrow_id: open.escrow_id,
        };
        assert_eq!(
            rejected_message(refund(&req, &open.state, &later)),
            "rejected: XCR balance overflow"
        );
        assert_eq!(balance(&open.state, &open.sender), topped);
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 0);
        assert_eq!(open.state.locked_contracts_total_bits, amount.bits());
    }

    #[test]
    fn a_later_htlc_settlement_does_not_pay_again() {
        let amount = Amount::from_credits(10).unwrap();
        let mut open = open_htlc(Amount::from_credits(100).unwrap(), amount);
        let claim_req = NodeRpcRequest::ClaimHtlc {
            escrow_id: open.escrow_id,
            preimage: open.preimage,
        };
        let refund_req = NodeRpcRequest::RefundHtlc {
            escrow_id: open.escrow_id,
        };
        let mut later = open.ctx;
        later.now_unix += 601;
        let Outcome::Write(claim_change) = claim(&claim_req, &open.state, &open.ctx) else {
            panic!("claim of an open escrow must write");
        };
        let Outcome::Write(refund_change) = refund(&refund_req, &open.state, &later) else {
            panic!("refund of an open escrow must write");
        };
        let sender_locked = balance(&open.state, &open.sender);
        let recipient_before = balance(&open.state, &open.recipient);

        for rec in claim_change.records {
            open.state.apply_in_memory(rec, true);
        }
        for rec in refund_change.records {
            open.state.apply_in_memory(rec, true);
        }
        assert_eq!(
            balance(&open.state, &open.sender),
            sender_locked,
            "a refund record must not pay an escrow that was already claimed"
        );
        assert_eq!(
            balance(&open.state, &open.recipient),
            recipient_before.checked_add(amount).unwrap()
        );
        assert!(!open.state.htlcs.contains_key(&open.escrow_id));

        let mut open = open_htlc(Amount::from_credits(100).unwrap(), amount);
        let claim_req = NodeRpcRequest::ClaimHtlc {
            escrow_id: open.escrow_id,
            preimage: open.preimage,
        };
        let refund_req = NodeRpcRequest::RefundHtlc {
            escrow_id: open.escrow_id,
        };
        let mut later = open.ctx;
        later.now_unix += 601;
        let Outcome::Write(claim_change) = claim(&claim_req, &open.state, &open.ctx) else {
            panic!("claim of an open escrow must write");
        };
        let Outcome::Write(refund_change) = refund(&refund_req, &open.state, &later) else {
            panic!("refund of an open escrow must write");
        };
        let sender_locked = balance(&open.state, &open.sender);
        let recipient_before = balance(&open.state, &open.recipient);
        for rec in refund_change.records {
            open.state.apply_in_memory(rec, true);
        }
        for rec in claim_change.records {
            open.state.apply_in_memory(rec, true);
        }
        assert_eq!(
            balance(&open.state, &open.sender),
            sender_locked.checked_add(amount).unwrap()
        );
        assert_eq!(
            balance(&open.state, &open.recipient),
            recipient_before,
            "a claim record must not pay an escrow that was already refunded"
        );
        assert!(!open.state.htlcs.contains_key(&open.escrow_id));
    }

    #[test]
    fn a_truncated_htlc_credit_is_refused_and_not_burned() {
        let amount = Amount::from_bits(100);
        let recipient_balance = Amount::from_bits(u128::MAX - 50);
        let mut open = open_htlc(recipient_balance, amount);
        assert_eq!(
            recipient_balance.saturating_add(amount),
            Amount::from_bits(u128::MAX)
        );
        let mut htlc = open.state.htlcs[&open.escrow_id].clone();
        htlc.status = 1;
        htlc.revealed_preimage = Some(open.preimage);
        let burned = open.state.total_burned;
        let locked_bits = open.state.locked_contracts_total_bits;
        open.state.apply_in_memory(
            WalRecord::UpsertHtlc {
                htlc,
                account_updates: vec![(open.recipient, Amount::from_bits(u128::MAX))],
                fee_burned: Amount::from_bits(7),
            },
            true,
        );
        assert_eq!(balance(&open.state, &open.recipient), recipient_balance);
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 0);
        assert_eq!(open.state.total_burned, burned);
        assert_eq!(open.state.locked_contracts_total_bits, locked_bits);
    }

    #[test]
    fn a3_high_12_btc_spv_rejects_unanchored_zero_checkpoint_and_trivial_pow_headers() {
        let open = open_htlc(
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(1).unwrap(),
        );
        let witness = BtcSpvClaimWitness {
            expected_btc_txid_le: [0x11; 32],
            expected_min_confirmations: 1,
            tx_index: 0,
            merkle_branch: alloc::vec::Vec::new(),
            header_chain: vec![[0u8; 80]], // trivial nBits = 0 & zero work
        };
        let anchor = [0xAA; 32];

        // 1. Missing checkpoint anchor (`None`) rejected!
        assert!(matches!(
            claim_with_btc_spv_rules(
                &open.escrow_id,
                &open.preimage,
                &witness,
                8,
                None,
                None,
                None,
                &open.state,
                &open.ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        // 2. All-zero checkpoint anchor rejected!
        assert!(matches!(
            claim_with_btc_spv_rules(
                &open.escrow_id,
                &open.preimage,
                &witness,
                8,
                None,
                Some(&[0u8; 32]),
                None,
                &open.state,
                &open.ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        // 3. Trivial `min_pow_zero_bits < 8` rejected!
        assert!(matches!(
            claim_with_btc_spv_rules(
                &open.escrow_id,
                &open.preimage,
                &witness,
                0,
                None,
                Some(&anchor),
                None,
                &open.state,
                &open.ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        // 4. Mainnet rejects < 6 confirmations and missing/zero checkpoint anchor!
        assert!(matches!(
            claim_with_btc_spv_mainnet(
                &open.escrow_id,
                &open.preimage,
                &witness,
                Some(&anchor),
                None,
                &open.state,
                &open.ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
    }

    #[test]
    fn ra3_crit06_bonded_htlc_refund_and_claim_pass_wal_apply_and_conserve_supply() {
        let amount = Amount::from_credits(10).unwrap();
        let bond_bits = 750_000u128;
        let bond = Amount::from_bits(bond_bits);

        let attach_bond = |open: &mut OpenHtlc, bond_owner: Address| -> u128 {
            // Ensure `bond_owner` has enough balance to fund the 750_000-bit state bond
            // (`open_htlc` seeds `sender` with only `amount + fee + 50` bits).
            let existing = open.state.accounts[&bond_owner].clone();
            let mut topped_state = existing.state;
            topped_state.balance = topped_state.balance.checked_add(bond).unwrap();
            open.state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: bond_owner,
                    public_key: existing.public_key,
                    state: topped_state,
                },
                true,
            );
            let cur = balance(&open.state, &bond_owner);
            let after_bond = cur.checked_sub(bond).expect("owner covers bond");
            open.state.apply_in_memory(
                WalRecord::SetStateBondLockWithOwner {
                    object_id: open.escrow_id,
                    owner: bond_owner,
                    locked_bond_bits: bond_bits,
                },
                true,
            );
            open.state.apply_in_memory(
                WalRecord::UpsertLaneOrBundle {
                    tx_id: Hash32([0xBD; 32]),
                    lane_update: None,
                    order_updates: alloc::vec::Vec::new(),
                    asset_updates: alloc::vec::Vec::new(),
                    account_updates: vec![(bond_owner, after_bond)],
                    fee_burned: Amount::ZERO,
                },
                true,
            );
            open.state.accounts_total_bits + open.state.locked_contracts_total_bits
        };

        // Case 1: Bonded `RefundHtlc` (`bond_owner == sender == payee`) passes `apply_upsert_htlc`
        // on a fresh replayed `LedgerState`, refunds `amount + bond` to sender, and conserves supply.
        {
            let mut open = open_htlc(Amount::from_credits(20).unwrap(), amount);
            let sender = open.sender;
            let total_before = attach_bond(&mut open, sender);
            let sender_before = balance(&open.state, &open.sender);
            let mut expired_ctx = open.ctx;
            expired_ctx.now_unix = open.state.htlcs[&open.escrow_id].expiry_unix;

            let mut replay = open.state.clone();
            let Outcome::Write(ch) = refund(
                &NodeRpcRequest::RefundHtlc {
                    escrow_id: open.escrow_id,
                },
                &open.state,
                &expired_ctx,
            ) else {
                panic!("bonded RefundHtlc must succeed");
            };
            for rec in ch.records {
                replay.apply_in_memory(rec, true);
            }
            assert!(
                !replay.htlcs.contains_key(&open.escrow_id),
                "apply_upsert_htlc must accept bonded refund (status=2) and close HTLC"
            );
            assert_eq!(replay.locked_state_bond(&open.escrow_id), 0);
            assert_eq!(replay.state_bond_lock_owner(&open.escrow_id), None);
            assert_eq!(replay.locked_contracts_total_bits, 0);
            assert_eq!(
                balance(&replay, &open.sender),
                sender_before
                    .checked_add(amount)
                    .unwrap()
                    .checked_add(bond)
                    .unwrap()
            );
            assert_eq!(
                replay.accounts_total_bits + replay.locked_contracts_total_bits,
                total_before,
                "bonded RefundHtlc must conserve total XCR supply bit-for-bit"
            );
        }

        // Case 2: Bonded `ClaimHtlc` (`bond_owner == sender != recipient`) passes `apply_upsert_htlc`,
        // credits `amount` to recipient and `bond` strictly to `bond_owner` (sender).
        {
            let mut open = open_htlc(Amount::from_credits(20).unwrap(), amount);
            let sender = open.sender;
            let total_before = attach_bond(&mut open, sender);
            let sender_before = balance(&open.state, &open.sender);
            let recipient_before = balance(&open.state, &open.recipient);

            let mut replay = open.state.clone();
            let Outcome::Write(ch) = claim(
                &NodeRpcRequest::ClaimHtlc {
                    escrow_id: open.escrow_id,
                    preimage: open.preimage,
                },
                &open.state,
                &open.ctx,
            ) else {
                panic!("bonded ClaimHtlc (bond_owner == sender) must succeed");
            };
            for rec in ch.records {
                replay.apply_in_memory(rec, true);
            }
            assert!(!replay.htlcs.contains_key(&open.escrow_id));
            assert_eq!(replay.locked_state_bond(&open.escrow_id), 0);
            assert_eq!(replay.locked_contracts_total_bits, 0);
            assert_eq!(
                balance(&replay, &open.recipient),
                recipient_before.checked_add(amount).unwrap()
            );
            assert_eq!(
                balance(&replay, &open.sender),
                sender_before.checked_add(bond).unwrap()
            );
            assert_eq!(
                replay.accounts_total_bits + replay.locked_contracts_total_bits,
                total_before
            );
        }

        // Case 3: Bonded `ClaimHtlc` (`bond_owner == recipient == payee`) passes `apply_upsert_htlc`
        // via `htlc_settlement_effect` (`current + stored.amount + locked_bond_for_payee`).
        {
            let mut open = open_htlc(Amount::from_credits(20).unwrap(), amount);
            let recipient = open.recipient;
            let total_before = attach_bond(&mut open, recipient);
            let recipient_before = balance(&open.state, &open.recipient);

            let mut replay = open.state.clone();
            let Outcome::Write(ch) = claim(
                &NodeRpcRequest::ClaimHtlc {
                    escrow_id: open.escrow_id,
                    preimage: open.preimage,
                },
                &open.state,
                &open.ctx,
            ) else {
                panic!("bonded ClaimHtlc (bond_owner == recipient) must succeed");
            };
            for rec in ch.records {
                replay.apply_in_memory(rec, true);
            }
            assert!(!replay.htlcs.contains_key(&open.escrow_id));
            assert_eq!(replay.locked_state_bond(&open.escrow_id), 0);
            assert_eq!(replay.locked_contracts_total_bits, 0);
            assert_eq!(
                balance(&replay, &open.recipient),
                recipient_before
                    .checked_add(amount)
                    .unwrap()
                    .checked_add(bond)
                    .unwrap()
            );
            assert_eq!(
                replay.accounts_total_bits + replay.locked_contracts_total_bits,
                total_before
            );
        }
    }
}
