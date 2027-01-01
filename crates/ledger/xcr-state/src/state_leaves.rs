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

//! Canonical leaf hashes of the state tree. Every node must compute these identically.

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, domain_hash, domain_hash_shake256_384};
use xcr_primitives::{Address, Amount, EpochId, Hash32, VaultState};

/// Canonical state-tree leaf committing one `(epoch, tx_id)` entry in
/// [`crate::LedgerState::finalized_tx_order`] (`S-01`).
#[inline]
pub fn finalized_tx_order_leaf_hash(epoch: EpochId, tx_id: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.STATE.FINALIZED_TX_ORDER.V1",
        &[&epoch.0.to_le_bytes(), tx_id.as_bytes()],
    )
}

use crate::records::{
    BackupNoteFrontier384, HolderProposalSnapshot, PoolSunsetState, StoredDeed,
    StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge, StoredHeldPayment,
    StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder, StoredPayChannel,
    StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};

#[inline]
pub fn script_vault_leaf_hash(sv: &StoredScriptVault) -> Hash32 {
    domain_hash(
        "XCR.STATE.SCRIPT_VAULT.V1",
        &[
            sv.vault_id.as_bytes(),
            sv.depositor.as_bytes(),
            &sv.amount.bits().to_le_bytes(),
            sv.script_hash.as_bytes(),
        ],
    )
}

#[inline]
pub fn session_state_leaf_hash(s: &StoredSessionState) -> Hash32 {
    domain_hash(
        "XCR.STATE.SESSION_STATE.V1",
        &[
            s.session_id.as_bytes(),
            &s.cumulative_spent.bits().to_le_bytes(),
            &[u8::from(s.revoked)],
        ],
    )
}

#[inline]
pub fn token_leaf_hash(t: &StoredToken) -> Hash32 {
    let ticker_len = u32::try_from(t.ticker.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.TOKEN_DEF.V1",
        &[
            t.asset_id.as_bytes(),
            t.issuer.as_bytes(),
            &ticker_len.to_le_bytes(),
            t.ticker.as_bytes(),
            &t.total_supply.to_le_bytes(),
            &[t.decimals],
        ],
    )
}

#[inline]
pub fn asset_bal_leaf_hash(owner: &Address, asset_id: &Hash32, units: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.TOKEN_BAL.V1",
        &[owner.as_bytes(), asset_id.as_bytes(), &units.to_le_bytes()],
    )
}

pub fn group_pledge_leaf_hash(c: &StoredGroupPledge) -> Hash32 {
    let title_len = u32::try_from(c.title.len()).unwrap_or(u32::MAX);
    let pledge_count = u32::try_from(c.pledges.len()).unwrap_or(u32::MAX);
    let mut pledges_buf = Vec::with_capacity(4 + c.pledges.len() * 40);
    pledges_buf.extend_from_slice(&pledge_count.to_le_bytes());
    for (addr, amt) in &c.pledges {
        pledges_buf.extend_from_slice(addr.as_bytes());
        pledges_buf.extend_from_slice(&amt.bits().to_le_bytes());
    }
    domain_hash(
        "XCR.STATE.GROUP_PLEDGE.V1",
        &[
            c.group_pledge_id.as_bytes(),
            c.creator.as_bytes(),
            c.beneficiary.as_bytes(),
            &title_len.to_le_bytes(),
            c.title.as_bytes(),
            &c.goal_amount.bits().to_le_bytes(),
            &c.deadline_unix.to_le_bytes(),
            &pledges_buf,
        ],
    )
}

#[inline]
pub fn order_leaf_hash(o: &StoredOrder) -> Hash32 {
    domain_hash(
        "XCR.STATE.ORDER.V1",
        &[
            o.order_id.as_bytes(),
            &o.seq_priority.to_le_bytes(),
            o.maker.as_bytes(),
            o.asset_id.as_bytes(),
            &[u8::from(o.is_sell_asset)],
            &o.remaining_units.to_le_bytes(),
            &o.price_bits_per_unit.to_le_bytes(),
            &o.escrowed_xcr.bits().to_le_bytes(),
        ],
    )
}

#[inline]
pub fn handle_leaf_hash(h: &StoredOnchainHandle) -> Hash32 {
    let name_len = u32::try_from(h.name.len()).unwrap_or(u32::MAX);
    let uri_len = u32::try_from(h.stealth_uri.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.HANDLE.V1",
        &[
            &name_len.to_le_bytes(),
            h.name.as_bytes(),
            h.owner.as_bytes(),
            &[h.owner_pubkey.scheme as u8],
            h.owner_pubkey.merkle_root.as_bytes(),
            &uri_len.to_le_bytes(),
            h.stealth_uri.as_bytes(),
            &h.owner_since_epoch.to_le_bytes(),
        ],
    )
}

#[inline]
pub fn lane_leaf_hash(owner: &Address, lane_id: u32, seq: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.LANE.V1",
        &[owner.as_bytes(), &lane_id.to_le_bytes(), &seq.to_le_bytes()],
    )
}

#[inline]
pub fn deed_leaf_hash(d: &StoredDeed) -> Hash32 {
    let col_len = u32::try_from(d.collection.len()).unwrap_or(u32::MAX);
    let title_len = u32::try_from(d.title.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.DEED.V1",
        &[
            d.deed_id.as_bytes(),
            d.issuer.as_bytes(),
            d.owner.as_bytes(),
            &col_len.to_le_bytes(),
            d.collection.as_bytes(),
            &title_len.to_le_bytes(),
            d.title.as_bytes(),
            d.content_hash.as_bytes(),
        ],
    )
}

#[inline]
pub fn endorsement_leaf_hash(e: &StoredEndorsement) -> Hash32 {
    let schema_len = u32::try_from(e.schema.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.ENDORSEMENT.V1",
        &[
            e.endorsement_id.as_bytes(),
            e.endorser.as_bytes(),
            e.subject.as_bytes(),
            &schema_len.to_le_bytes(),
            e.schema.as_bytes(),
            e.claim_commitment.as_bytes(),
            &e.expiry_unix.to_le_bytes(),
            &[u8::from(e.revoked)],
        ],
    )
}

pub fn poll_leaf_hash(p: &StoredPoll) -> Hash32 {
    let title_len = u32::try_from(p.title.len()).unwrap_or(u32::MAX);
    let key_len = u32::try_from(p.param_key.len()).unwrap_or(u32::MAX);
    let vote_count = u32::try_from(p.votes.len()).unwrap_or(u32::MAX);
    let mut votes_buf = Vec::with_capacity(4 + p.votes.len() * 33);
    votes_buf.extend_from_slice(&vote_count.to_le_bytes());
    for (voter, choice) in &p.votes {
        votes_buf.extend_from_slice(voter.as_bytes());
        votes_buf.push(*choice);
    }
    domain_hash(
        "XCR.STATE.POLL.V1",
        &[
            p.poll_id.as_bytes(),
            p.proposer.as_bytes(),
            &title_len.to_le_bytes(),
            p.title.as_bytes(),
            &key_len.to_le_bytes(),
            p.param_key.as_bytes(),
            &p.param_value.to_le_bytes(),
            &p.deadline_unix.to_le_bytes(),
            &votes_buf,
        ],
    )
}

#[inline]
pub fn delegate_leaf_hash(delegator: &Address, delegate: &Address) -> Hash32 {
    domain_hash(
        "XCR.STATE.POLL_DELEGATE.V1",
        &[delegator.as_bytes(), delegate.as_bytes()],
    )
}

pub fn shield_leaf_hash(sh: &StoredDepositFilter) -> Hash32 {
    let count = u32::try_from(sh.allowlist.len()).unwrap_or(u32::MAX);
    let mut allow_buf = Vec::with_capacity(4 + sh.allowlist.len() * 32);
    allow_buf.extend_from_slice(&count.to_le_bytes());
    for addr in &sh.allowlist {
        allow_buf.extend_from_slice(addr.as_bytes());
    }
    domain_hash(
        "XCR.STATE.SHIELD.V1",
        &[
            sh.owner.as_bytes(),
            &sh.min_deposit.bits().to_le_bytes(),
            &[u8::from(sh.strict_allowlist_only)],
            &allow_buf,
        ],
    )
}

/// The key a quantum-safe pool nullifier is stored under in `spent_nullifiers` (its own
/// domain, so it can never collide with a transaction id).
pub fn pq_nullifier_key(nf: &[u8; 32]) -> Hash32 {
    domain_hash("XCR.POOL.NULLIFIER.KEY.V1", &[nf])
}

/// Domain-separated `spent_nullifiers` key for a fast-path payment's `innocence_nullifier`
/// (`08 CRIT-02`), guaranteeing fast-path nullifiers can never collide with vault, WOTS+, FORS,
/// stealth, shielded-pool, or contract nullifiers in shared [`crate::LedgerState::spent_nullifiers`].
#[inline]
pub fn fast_nullifier_key(nf: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.FAST_NULLIFIER.V1", &[nf.as_bytes()])
}

pub fn pq_note_leaf_hash(idx: u64, note: &[u8]) -> Hash32 {
    domain_hash("XCR.STATE.PQ_NOTE.V2", &[&idx.to_le_bytes(), note])
}

#[inline]
pub fn pq_root_leaf_hash(root: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.PQ_ROOT.V1", &[root.as_bytes()])
}

/// State-root leaf committing the active intra-epoch shielded-pool live root (`CR-06`).
#[inline]
pub fn pq_pool_live_root_leaf_hash(root: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.PQ_POOL_LIVE_ROOT.V1", &[root.as_bytes()])
}

/// State-root leaf committing a permanent frozen shielded-pool era anchor root (`CR-06`).
#[inline]
pub fn pq_pool_frozen_era_root_leaf_hash(root: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.PQ_POOL_FROZEN_ERA_ROOT.V1", &[root.as_bytes()])
}

#[inline]
pub fn pq_frontier_leaf_hash(frontier: &[u8]) -> Hash32 {
    domain_hash("XCR.STATE.PQ_FRONTIER.V1", &[frontier])
}

/// State-root leaf committing the active-era incremental `O(32)` clean-origin shielded-pool
/// `NoteFrontier` (`CR-05`).
#[inline]
pub fn pq_pool_clean_frontier_leaf_hash(frontier: &[u8]) -> Hash32 {
    domain_hash("XCR.STATE.PQ_POOL_CLEAN_FRONTIER.V1", &[frontier])
}

pub fn pq_bal_leaf_hash(bal: Amount) -> Hash32 {
    domain_hash("XCR.STATE.PQ_BAL.V1", &[&bal.bits().to_le_bytes()])
}

/// Single `O(1)` consensus state-tree leaf committing shielded-pool note count, active era,
/// rolling note-ciphertext digest accumulator, and parallel Year-200 `SHAKE256-384` backup note
/// tree root (`[E-05]`). Replaces per-note `1.75 KB` ciphertext leaves in `state_tree`.
#[inline]
pub fn pq_pool_meta_leaf_hash(
    total_notes: u64,
    active_era: u32,
    note_acc: &Hash32,
    backup_root_384: &[u8; 48],
) -> Hash32 {
    domain_hash(
        "XCR.STATE.PQ_POOL_META.V1",
        &[
            &total_notes.to_le_bytes(),
            &active_era.to_le_bytes(),
            note_acc.as_bytes(),
            backup_root_384,
        ],
    )
}

/// Rolling accumulator step folding one appended encrypted pool note into `pq_pool_note_acc`.
#[inline]
pub fn pq_pool_note_acc_step(prev_acc: &Hash32, global_note_idx: u64, note: &[u8]) -> Hash32 {
    let item_digest = domain_hash("XCR.STATE.PQ_NOTE_ITEM.V1", &[note]);
    domain_hash(
        "XCR.STATE.PQ_NOTE_ACC.V1",
        &[
            prev_acc.as_bytes(),
            &global_note_idx.to_le_bytes(),
            item_digest.as_bytes(),
        ],
    )
}

/// State-root leaf committing a retired shielded-pool era's frozen note-tree root (`[E-05]`).
#[inline]
pub fn retired_era_note_root_leaf_hash(era: u32, note_root: &[u8; 32]) -> Hash32 {
    domain_hash(
        "XCR.STATE.RETIRED_ERA_NOTE_ROOT.V1",
        &[&era.to_le_bytes(), note_root],
    )
}

/// State-root leaf committing a retired shielded-pool era's compacted sorted nullifier gap root
/// (`[E-05]`).
#[inline]
pub fn retired_era_nullifier_root_leaf_hash(era: u32, nullifier_root: &[u8; 32]) -> Hash32 {
    domain_hash(
        "XCR.STATE.RETIRED_ERA_NF_ROOT.V1",
        &[&era.to_le_bytes(), nullifier_root],
    )
}

/// State-root leaf committing a one-time era-migration revival or emergency-exit nullifier
/// (`[E-05]`).
#[inline]
pub fn revival_nullifier_leaf_hash(revival_nf: &[u8; 32]) -> Hash32 {
    domain_hash("XCR.STATE.REVIVAL_NF.V1", &[revival_nf])
}

/// State-root leaf committing the compact rolling digest & count of settled finalized legacies
/// evicted from hot RAM (`[C-06]`).
#[inline]
pub fn compacted_legacy_leaf_hash(root: &Hash32, count: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.COMPACTED_LEGACY.V1",
        &[root.as_bytes(), &count.to_le_bytes()],
    )
}

/// Native 384-bit (`SHAKE256-384`) Account leaf hash directly from raw account fields, with zero
/// 256-bit SHA-256 intermediate bottleneck (`[E-06]`).
#[inline]
pub fn account_leaf_hash_384(
    addr: &Address,
    public_key: &PublicKey,
    state: &xcr_primitives::AccountState,
) -> [u8; 48] {
    domain_hash_shake256_384(
        "XCR.STATE384.ACCOUNT_LEAF.V1",
        &[
            addr.as_bytes(),
            &[public_key.scheme as u8],
            public_key.merkle_root.as_bytes(),
            &state.balance.bits().to_le_bytes(),
            &state.nonce.to_le_bytes(),
            &state.daily_limit.bits().to_le_bytes(),
            &state.daily_spent.bits().to_le_bytes(),
            &state.current_day.to_le_bytes(),
            &state.last_touched_epoch.0.to_le_bytes(),
            state.aux_commitment.as_bytes(),
        ],
    )
}

/// Domain-separated `spent_nullifiers` key for an `O(1)` holder-consent upgrade vote
/// (`S2-4.2`), guaranteeing zero collision with transaction IDs, fast-path nullifiers, or
/// shielded-pool spend nullifiers and allowing unlimited holder participation per proposal.
#[inline]
pub fn holder_signal_nullifier_key(version: u16, nullifier: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.HOLDER.SIGNAL.OP.V1",
        &[
            b"HOLDER_SIGNAL_NF",
            &version.to_le_bytes(),
            nullifier.as_bytes(),
        ],
    )
}

/// State-root leaf committing a retired shielded-pool era's frozen 48-byte `SHAKE256-384`
/// backup note tree root (`S3-04`).
#[inline]
pub fn retired_era_backup_root_384_leaf_hash(era: u32, backup_root_384: &[u8; 48]) -> Hash32 {
    domain_hash(
        "XCR.STATE.PQ_BACKUP_FRONTIER_384.V1",
        &[b"RETIRED_ERA", &era.to_le_bytes(), backup_root_384],
    )
}

#[inline]
pub fn amm_pool_leaf_hash(p: &StoredLiquidityPool) -> Hash32 {
    match p.curve {
        xcr_contracts::amm_pools::PoolCurve::ConstantProduct => domain_hash(
            "XCR.STATE.LIQUIDITY_POOL.V1",
            &[
                p.asset_id.as_bytes(),
                p.base_asset_id.as_bytes(),
                &p.fee_bps.to_le_bytes(),
                &p.reserve_xcr.bits().to_le_bytes(),
                &p.reserve_asset.to_le_bytes(),
                &p.total_lp_shares.to_le_bytes(),
            ],
        ),
        xcr_contracts::amm_pools::PoolCurve::StableSwap { amp } => domain_hash(
            "XCR.STATE.LIQUIDITY_POOL.V2",
            &[
                p.asset_id.as_bytes(),
                p.base_asset_id.as_bytes(),
                &p.fee_bps.to_le_bytes(),
                &p.reserve_xcr.bits().to_le_bytes(),
                &p.reserve_asset.to_le_bytes(),
                &p.total_lp_shares.to_le_bytes(),
                &[1u8],
                &amp.to_le_bytes(),
            ],
        ),
    }
}

#[inline]
pub fn amm_lp_leaf_hash(owner: &Address, asset_id: &Hash32, shares: u128) -> Hash32 {
    domain_hash(
        "XCR.STATE.POOL_LP.V1",
        &[owner.as_bytes(), asset_id.as_bytes(), &shares.to_le_bytes()],
    )
}

#[inline]
pub fn price_feed_leaf_hash(feed: &str, reporter: &Address, price: u64, ts: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.PRICE_FEED.V1",
        &[
            feed.as_bytes(),
            reporter.as_bytes(),
            &price.to_le_bytes(),
            &ts.to_le_bytes(),
        ],
    )
}

#[inline]
pub fn held_payment_leaf_hash(cl: &StoredHeldPayment) -> Hash32 {
    domain_hash(
        "XCR.STATE.HELD_PAYMENT.V1",
        &[
            cl.claim_id.as_bytes(),
            cl.sender.as_bytes(),
            cl.recipient.as_bytes(),
            &cl.amount.bits().to_le_bytes(),
            &cl.expiry_unix.to_le_bytes(),
        ],
    )
}

pub fn drop_leaf_hash(rp: &StoredDrop) -> Hash32 {
    let count = u32::try_from(rp.claimants.len()).unwrap_or(u32::MAX);
    let mut claimants_buf = Vec::with_capacity(4 + rp.claimants.len() * 32);
    claimants_buf.extend_from_slice(&count.to_le_bytes());
    for addr in &rp.claimants {
        claimants_buf.extend_from_slice(addr.as_bytes());
    }
    domain_hash(
        "XCR.STATE.DROP.V1",
        &[
            rp.drop_id.as_bytes(),
            rp.creator.as_bytes(),
            &rp.each_amount.bits().to_le_bytes(),
            &rp.remaining_claims.to_le_bytes(),
            rp.claim_key_root.as_bytes(),
            &rp.expiry_unix.to_le_bytes(),
            &claimants_buf,
        ],
    )
}

#[inline]
pub fn restricted_key_leaf_hash(
    owner: &Address,
    delegate: &Address,
    pk: &PublicKey,
    role: u8,
    bind_id: &Hash32,
) -> Hash32 {
    domain_hash(
        "XCR.STATE.RESTRICTED_KEY.V2",
        &[
            owner.as_bytes(),
            delegate.as_bytes(),
            &[pk.scheme as u8],
            pk.merkle_root.as_bytes(),
            &[role],
            bind_id.as_bytes(),
        ],
    )
}

#[inline]
pub fn htlc_leaf_hash(h: &StoredHtlc) -> Hash32 {
    domain_hash(
        "XCR.STATE.HTLC_LEAF.V1",
        &[
            h.escrow_id.as_bytes(),
            h.sender.as_bytes(),
            h.recipient.as_bytes(),
            &h.amount.bits().to_le_bytes(),
            h.hashlock.as_bytes(),
            &h.expiry_unix.to_le_bytes(),
        ],
    )
}

#[inline]
pub fn paychan_leaf_hash(ch: &StoredPayChannel) -> Hash32 {
    domain_hash(
        "XCR.STATE.PAYCHAN_LEAF.V1",
        &[
            ch.channel_id.as_bytes(),
            ch.payer.as_bytes(),
            &[ch.payer_pubkey.scheme as u8],
            ch.payer_pubkey.merkle_root.as_bytes(),
            ch.payee.as_bytes(),
            &ch.deposit.bits().to_le_bytes(),
            &ch.expiry_unix.to_le_bytes(),
            &ch.settled_amount.bits().to_le_bytes(),
        ],
    )
}

/// An Account's leaf: everything the ledger rules read from an Account, including its active
/// public-key commitment (`scheme` + `merkle_root`), balance, nonce, daily limit and spend,
/// `current_day`, `last_touched_epoch`, and `aux_commitment`.
pub fn account_leaf_hash(
    addr: &Address,
    public_key: &PublicKey,
    state: &xcr_primitives::AccountState,
) -> Hash32 {
    domain_hash(
        "XCR.STATE.POCKET_LEAF.V5",
        &[
            addr.as_bytes(),
            &[public_key.scheme as u8],
            public_key.merkle_root.as_bytes(),
            &state.balance.bits().to_le_bytes(),
            &state.nonce.to_le_bytes(),
            &state.daily_limit.bits().to_le_bytes(),
            &state.daily_spent.bits().to_le_bytes(),
            &state.current_day.to_le_bytes(),
            &state.last_touched_epoch.0.to_le_bytes(),
            state.aux_commitment.as_bytes(),
        ],
    )
}

#[inline]
pub fn utxo_leaf_hash(addr: &Address, amount: Amount) -> Hash32 {
    domain_hash(
        "XCR.STATE.UTXO_LEAF.V2",
        &[addr.as_bytes(), &amount.bits().to_le_bytes()],
    )
}

#[inline]
pub fn null_leaf_hash(n: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.NULL_LEAF.V2", &[n.as_bytes()])
}

#[inline]
pub fn vault_locked_bits(v: &VaultState) -> u128 {
    let pending_bits: u128 = v
        .pending
        .iter()
        .fold(0u128, |acc, w| acc.saturating_add(w.amount.bits()));
    v.balance.bits().saturating_add(pending_bits)
}

pub fn vault_leaf_hash(owner: &Address, v: &VaultState) -> Hash32 {
    let mut pending_buf = Vec::with_capacity(v.pending.len() * 56);
    for w in &v.pending {
        pending_buf.extend_from_slice(&w.id.to_le_bytes());
        pending_buf.extend_from_slice(w.destination.as_bytes());
        pending_buf.extend_from_slice(&w.amount.bits().to_le_bytes());
        pending_buf.extend_from_slice(&w.unlock_at_ms.to_le_bytes());
    }
    domain_hash(
        "XCR.STATE.VAULT_LEAF.V2",
        &[
            &[v.version],
            owner.as_bytes(),
            &v.balance.bits().to_le_bytes(),
            &v.timelock_ms.to_le_bytes(),
            &[v.guardian_threshold],
            v.pq_guardian_root.as_bytes(),
            &v.next_withdrawal_id.to_le_bytes(),
            &pending_buf,
        ],
    )
}

#[inline]
pub fn key_record_leaf_hash(
    address: &Address,
    record: &xcr_contracts::key_rotation::KeyRecord,
) -> Hash32 {
    let (has_escape, escape) = match record.escape_root {
        Some(root) => (1u8, root),
        None => (0u8, Hash32::ZERO),
    };
    domain_hash(
        "XCR.STATE_LEAF.KEY_RECORD.V1",
        &[
            address.as_bytes(),
            &record.generation.to_le_bytes(),
            &[record.active_pubkey.scheme as u8],
            record.active_pubkey.merkle_root.as_bytes(),
            &[has_escape],
            escape.as_bytes(),
            &[u8::from(record.escape_signed_only)],
        ],
    )
}

#[inline]
pub fn miner_balance_leaf_hash(address: &Address, amount: Amount) -> Hash32 {
    domain_hash(
        "XCR.STATE_LEAF.MINER_BAL.V1",
        &[address.as_bytes(), &amount.bits().to_le_bytes()],
    )
}

#[inline]
pub fn free_transfer_slot_leaf_hash(sender: &Address, day: u64, used: u8) -> Hash32 {
    domain_hash(
        "XCR.STATE_LEAF.FREE_SLOT.V1",
        &[sender.as_bytes(), &day.to_le_bytes(), &[used]],
    )
}

#[inline]
pub fn max_order_seq_leaf_hash(max_order_seq: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE_LEAF.MAX_ORDER_SEQ.V1",
        &[&max_order_seq.to_le_bytes()],
    )
}

/// State-root leaf for a registered extension rollup (`S-05`).
#[inline]
pub fn extension_leaf_hash(
    entry: &xcr_contracts::extension_rollup::ExtensionRegistryEntry,
) -> Hash32 {
    domain_hash(
        "XCR.STATE_LEAF.EXTENSION.V1",
        &[
            entry.extension_id.as_bytes(),
            &[entry.verifier_suite_id],
            entry.state_root.as_bytes(),
            &entry.batch_nonce.to_le_bytes(),
            entry.owner.as_bytes(),
            &entry.bond.bits().to_le_bytes(),
            &[u8::from(entry.paused)],
        ],
    )
}

/// State-root leaf for an extension rollup's locked turnstile asset balance (`S-05`).
#[inline]
pub fn extension_locked_leaf_hash(
    extension_id: &Hash32,
    asset_id: &Hash32,
    amount: Amount,
) -> Hash32 {
    domain_hash(
        "XCR.STATE_LEAF.EXTENSION_LOCKED.V1",
        &[
            extension_id.as_bytes(),
            asset_id.as_bytes(),
            &amount.bits().to_le_bytes(),
        ],
    )
}

/// State-root leaf for an active cross-chain atomic swap offer.
#[inline]
pub fn swap_offer_leaf_hash(offer: &xcr_contracts::atomic_swap_offers::AtomicSwapOffer) -> Hash32 {
    domain_hash(
        "XCR.STATE_LEAF.SWAP_OFFER.V1",
        &[
            offer.offer_id.as_bytes(),
            offer.maker_address.as_bytes(),
            &[offer.maker_pubkey.scheme as u8],
            offer.maker_pubkey.merkle_root.as_bytes(),
            &offer.xcr_amount.bits().to_le_bytes(),
            &(offer.counter_asset.len() as u8).to_le_bytes(),
            offer.counter_asset.as_bytes(),
            &(offer.counter_amount.len() as u8).to_le_bytes(),
            offer.counter_amount.as_bytes(),
            offer.hashlock.as_bytes(),
            &offer.timelock_secs.to_le_bytes(),
            &offer.expiry_unix.to_le_bytes(),
            &(offer.signature_bytes.len() as u16).to_le_bytes(),
            &offer.signature_bytes,
        ],
    )
}

/// Canonical object identifier for a state-rent bond lock (`[C-01]`).
#[inline]
pub fn state_bond_object_key(kind_tag: &str, object_bytes: &[u8]) -> Hash32 {
    domain_hash(
        "XCR.STATE.BOND_KEY.V1",
        &[kind_tag.as_bytes(), object_bytes],
    )
}

/// State-root leaf committing the exact originally locked state-rent bond for `object_id` (`[C-01]`).
#[inline]
pub fn state_bond_lock_leaf_hash(object_id: &Hash32, locked_bond_bits: u128) -> Hash32 {
    domain_hash(
        "XCR.STATE.BOND_LOCK.V1",
        &[object_id.as_bytes(), &locked_bond_bits.to_le_bytes()],
    )
}

/// Persistent one-time marker preventing replay of a closed and pruned HTLC (`STATE-02`).
#[inline]
pub fn htlc_opened_marker(escrow_id: &[u8; 32]) -> Hash32 {
    domain_hash("XCR.NULLIFIER.HTLC_OPEN.V1", &[escrow_id])
}

/// State-root leaf committing the persisted bounded PoNC admission difficulty (`q8`, `[C-02]`).
#[inline]
pub fn epoch_difficulty_leaf_hash(difficulty_q8: u32) -> Hash32 {
    domain_hash(
        "XCR.STATE.EPOCH_DIFFICULTY.V1",
        &[&difficulty_q8.to_le_bytes()],
    )
}

/// State-root leaf committing [`crate::LedgerState::next_archive_seq`] (`06 MED-05`).
#[inline]
pub fn archive_seq_leaf_hash(next_archive_seq: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.ARCHIVE_SEQ.V1",
        &[&next_archive_seq.to_le_bytes()],
    )
}

/// State-root leaf committing a hot shielded-pool era nullifier entry (`06 MED-05`).
#[inline]
pub fn pq_pool_era_nullifier_leaf_hash(era: u32, nf: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.STATE.PQ_ERA_NF.V1",
        &[&era.to_le_bytes(), nf.as_bytes()],
    )
}

/// State-root leaf committing a retired shielded-pool era's retirement epoch (`06 MED-05`).
#[inline]
pub fn pq_pool_era_retired_at_leaf_hash(era: u32, retired_at_epoch: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.PQ_ERA_RETIRED_AT.V1",
        &[&era.to_le_bytes(), &retired_at_epoch.to_le_bytes()],
    )
}

/// State-root leaf committing a canonical raw 32-byte RPO shielded-pool spend nullifier (`[C-15]`).
#[inline]
pub fn pq_pool_raw_nullifier_leaf_hash(raw_nf: &[u8; 32]) -> Hash32 {
    domain_hash("XCR.STATE.PQ_RAW_NF.V1", &[raw_nf])
}

/// State-root leaf committing the oldest element (head) of the FIFO rolling
/// [`crate::LedgerState::pq_pool_recent_roots`] queue (`[C-08]`).
#[inline]
pub fn pq_recent_root_head_leaf_hash(first: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.PQ_RECENT_HEAD.V1", &[first.as_bytes()])
}

/// State-root leaf committing an adjacent `(prev -> next)` FIFO ordering edge in
/// [`crate::LedgerState::pq_pool_recent_roots`] (`[C-08]`).
#[inline]
pub fn pq_recent_root_edge_leaf_hash(prev: &Hash32, next: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.STATE.PQ_RECENT_EDGE.V1",
        &[prev.as_bytes(), next.as_bytes()],
    )
}

/// State-root leaf committing the newest element (tail) of the FIFO rolling
/// [`crate::LedgerState::pq_pool_recent_roots`] queue (`[C-08]`).
#[inline]
pub fn pq_recent_root_tail_leaf_hash(last: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.PQ_RECENT_TAIL.V1", &[last.as_bytes()])
}

/// State-root leaf committing cumulative swept dust bits already dripped into the Security
/// Endurance Pool (`P-C10`).
#[inline]
pub fn dust_swept_dripped_leaf_hash(dripped_bits: u128) -> Hash32 {
    domain_hash(
        "XCR.STATE.DUST_SWEPT_DRIPPED.V1",
        &[&dripped_bits.to_le_bytes()],
    )
}

/// State-root leaf committing consensus-gated shielded-pool sunset state (`P-C03`).
#[inline]
pub fn pq_pool_sunset_leaf_hash(sunset: &PoolSunsetState) -> Hash32 {
    domain_hash(
        "XCR.STATE.POOL_SUNSET.V1",
        &[
            &sunset.frozen_rpo_era.to_le_bytes(),
            &sunset.activated_epoch.0.to_le_bytes(),
            &sunset.frozen_pool_balance_bits.to_le_bytes(),
            &[sunset.reason_code],
        ],
    )
}

/// State-root leaf committing the incremental `SHAKE256-384` emergency backup note tree frontier
/// (`P-C03`).
pub fn pq_pool_backup_frontier_384_leaf_hash(frontier: &BackupNoteFrontier384) -> Hash32 {
    let mut subtrees = Vec::with_capacity(frontier.filled_subtrees.len() * 49);
    for (level, hash) in &frontier.filled_subtrees {
        subtrees.push(*level);
        subtrees.extend_from_slice(hash);
    }
    domain_hash(
        "XCR.STATE.PQ_BACKUP_FRONTIER_384.V1",
        &[
            &frontier.leaves_count.to_le_bytes(),
            &(frontier.filled_subtrees.len() as u32).to_le_bytes(),
            &subtrees,
        ],
    )
}

/// State-root leaf committing a per-account `(revival_epoch, nonce_floor)` entry from `RootOnly`
/// cold-archive revival.
#[inline]
pub fn revived_account_nonce_leaf_hash(
    address: &Address,
    revival_epoch: xcr_primitives::EpochId,
    nonce_floor: u64,
) -> Hash32 {
    domain_hash(
        "XCR.STATE.REVIVED_ACCOUNT_NONCE.V1",
        &[
            address.as_bytes(),
            &revival_epoch.0.to_le_bytes(),
            &nonce_floor.to_le_bytes(),
        ],
    )
}

/// State-root leaf binding a locked state-rent bond `object_id` to its refund owner address.
#[inline]
pub fn state_bond_lock_owner_leaf_hash(object_id: &Hash32, owner: &Address) -> Hash32 {
    domain_hash(
        "XCR.STATE.BOND_LOCK_OWNER.V1",
        &[object_id.as_bytes(), owner.as_bytes()],
    )
}

/// State-root leaf committing an autonomous [`xcr_contracts::restricted_keys::AgentQuotaPolicy`]
/// bound to `owner` (including optional `expiry_epoch`, `RA3-CRIT-07`).
pub fn agent_quota_policy_leaf_hash(
    owner: &Address,
    policy: &xcr_contracts::restricted_keys::AgentQuotaPolicy,
) -> Hash32 {
    let mut allow_buf = Vec::with_capacity(policy.allowed_recipients.len() * 32);
    for addr in &policy.allowed_recipients {
        allow_buf.extend_from_slice(addr.as_bytes());
    }
    let (has_expiry, expiry_val) = match policy.expiry_epoch {
        Some(ep) => (1u8, ep),
        None => (0u8, 0u64),
    };
    domain_hash(
        "XCR.STATE.AGENT_QUOTA_POLICY.V1",
        &[
            owner.as_bytes(),
            &[policy.agent_key.scheme as u8],
            policy.agent_key.merkle_root.as_bytes(),
            &policy.max_bits_per_epoch.to_le_bytes(),
            &policy.max_bits_per_tx.to_le_bytes(),
            &[u8::from(policy.revoked_by_owner)],
            &(policy.allowed_recipients.len() as u32).to_le_bytes(),
            &allow_buf,
            &[has_expiry],
            &expiry_val.to_le_bytes(),
        ],
    )
}

/// State-root leaf committing a frozen [`HolderProposalSnapshot`] bound to upgrade proposal
/// `version` (`RA3-CRIT-03`), domain-separated under `"XCR.STATE.HOLDER_TALLY.V1"` with an
/// explicit `b"HOLDER_SNAPSHOT"` subtag.
#[inline]
pub fn holder_proposal_snapshot_leaf_hash(
    version: u16,
    snapshot: &HolderProposalSnapshot,
) -> Hash32 {
    domain_hash(
        "XCR.STATE.HOLDER_TALLY.V1",
        &[
            b"HOLDER_SNAPSHOT",
            &version.to_le_bytes(),
            &snapshot.snapshot_root,
            &snapshot.unspent_root,
            &snapshot.pool_value_at_snapshot.to_le_bytes(),
            &snapshot.snapshot_epoch.0.to_le_bytes(),
        ],
    )
}

/// State-root leaf committing a dedicated cross-shard locked turnstile balance
/// `(source_shard, dest_shard, asset_id) -> locked_bits` (`RA3-CRIT-05`), domain-separated under
/// `"XCR.STATE_LEAF.EXTENSION_LOCKED.V1"` with an explicit `b"CROSS_SHARD_LOCKED"` subtag.
#[inline]
pub fn cross_shard_locked_leaf_hash(
    source_shard: u32,
    dest_shard: u32,
    asset_id: &Hash32,
    locked_bits: u128,
) -> Hash32 {
    domain_hash(
        "XCR.STATE_LEAF.EXTENSION_LOCKED.V1",
        &[
            b"CROSS_SHARD_LOCKED",
            &source_shard.to_le_bytes(),
            &dest_shard.to_le_bytes(),
            asset_id.as_bytes(),
            &locked_bits.to_le_bytes(),
        ],
    )
}

/// State-root leaf committing the cumulative per-epoch spend consumed by an AI agent under
/// [`xcr_contracts::restricted_keys::AgentQuotaPolicy`].
#[inline]
pub fn agent_quota_spend_leaf_hash(
    owner: &Address,
    agent: &Address,
    epoch: xcr_primitives::EpochId,
    epoch_spent_bits: u128,
) -> Hash32 {
    domain_hash(
        "XCR.STATE.AGENT_QUOTA_SPEND.V1",
        &[
            owner.as_bytes(),
            agent.as_bytes(),
            &epoch.0.to_le_bytes(),
            &epoch_spent_bits.to_le_bytes(),
        ],
    )
}
