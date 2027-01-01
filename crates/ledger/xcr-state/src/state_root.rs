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

//! The state commitment: when it is recomputed and how the tree is rebuilt.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::wire::WireError;
use xcr_crypto::{domain_hash, domain_hash_384, domain_hash_512, domain_hash_shake256_384};
use xcr_primitives::{DigestWidth, Hash32, StateCommitment};

use crate::cancellable_sends;
use crate::ledger_state::LedgerState;
use crate::radix_merkle::{RadixArenaOverflow, RadixMerkleSet, RadixMerkleSet384};
use crate::state_leaves::{
    account_leaf_hash, account_leaf_hash_384, agent_quota_policy_leaf_hash,
    agent_quota_spend_leaf_hash, amm_lp_leaf_hash, amm_pool_leaf_hash, asset_bal_leaf_hash,
    compacted_legacy_leaf_hash, cross_shard_locked_leaf_hash, deed_leaf_hash, delegate_leaf_hash,
    drop_leaf_hash, endorsement_leaf_hash, extension_leaf_hash, extension_locked_leaf_hash,
    free_transfer_slot_leaf_hash, group_pledge_leaf_hash, handle_leaf_hash, held_payment_leaf_hash,
    holder_proposal_snapshot_leaf_hash, htlc_leaf_hash, key_record_leaf_hash, lane_leaf_hash,
    max_order_seq_leaf_hash, miner_balance_leaf_hash, null_leaf_hash, order_leaf_hash,
    paychan_leaf_hash, poll_leaf_hash, pq_bal_leaf_hash, pq_frontier_leaf_hash,
    pq_pool_clean_frontier_leaf_hash, pq_pool_era_nullifier_leaf_hash,
    pq_pool_frozen_era_root_leaf_hash, pq_pool_live_root_leaf_hash, pq_pool_meta_leaf_hash,
    pq_pool_raw_nullifier_leaf_hash, pq_recent_root_edge_leaf_hash, pq_recent_root_head_leaf_hash,
    pq_recent_root_tail_leaf_hash, pq_root_leaf_hash, price_feed_leaf_hash,
    restricted_key_leaf_hash, retired_era_note_root_leaf_hash,
    retired_era_nullifier_root_leaf_hash, revival_nullifier_leaf_hash, script_vault_leaf_hash,
    session_state_leaf_hash, shield_leaf_hash, state_bond_lock_leaf_hash,
    state_bond_lock_owner_leaf_hash, swap_offer_leaf_hash, token_leaf_hash, utxo_leaf_hash,
    vault_leaf_hash, vault_locked_bits,
};

/// Error returned when materializing a native 384-bit [`RadixMerkleSet384`] state tree fails
/// closed due to canonical WAL record encoding failure or arena overflow (`AUD-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateTree384Error {
    RecordEncode(WireError),
    ArenaOverflow(RadixArenaOverflow),
}

impl fmt::Display for StateTree384Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecordEncode(err) => write!(f, "384-bit state leaf record encode failed: {err}"),
            Self::ArenaOverflow(err) => write!(f, "384-bit state tree arena overflow: {err}"),
        }
    }
}

impl core::error::Error for StateTree384Error {}

impl From<WireError> for StateTree384Error {
    #[inline]
    fn from(err: WireError) -> Self {
        Self::RecordEncode(err)
    }
}

impl From<RadixArenaOverflow> for StateTree384Error {
    #[inline]
    fn from(err: RadixArenaOverflow) -> Self {
        Self::ArenaOverflow(err)
    }
}

/// Inputs that uniquely determine the `O(1)` incremental state root and wide commitments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateRootCacheKey {
    pub latest_epoch: u64,
    pub circulating_supply_bits: u128,
    pub total_burned_bits: u128,
    pub tree_root: Hash32,
}

/// Domain string for `O(1)` incremental wide (384-bit / 512-bit) state commitments.
///
/// **Security note:** `V5` hashes the 256-bit `RadixMerkleSet` root under SHA3-384/SHA3-512, so it
/// is a *domain-extended 256-bit* commitment (inner collision resistance remains bounded by the
/// 256-bit `state_tree`) until a native 384-bit [`RadixMerkleSet384`] is maintained. Callers that
/// require a genuine 384-bit inner tree root with zero 256-bit bottleneck should maintain a
/// [`RadixMerkleSet384`] and call [`compute_true_wide_state_commitment_384`].
const WIDE_STATE_ROOT_DOMAIN: &str = "XCR.STORAGE.STATE_ROOT.V5";

/// Domain string for genuine 384-bit state commitments backed by a native 48-byte-keyed
/// [`RadixMerkleSet384`] (`[E-06]`, zero 256-bit SHA-256 bottleneck).
const TRUE_WIDE_STATE_ROOT_384_DOMAIN: &str = "XCR.STORAGE.STATE_ROOT_384.V2";

/// Maximum Merkle proof depth accepted by [`verify_state_diff_inclusion`].
pub const MAX_STATE_DIFF_PROOF_DEPTH: usize = 60;

const STATE_DIFF_LEAF_DOMAIN: &str = "XCR.STATE.DIFF_LEAF.V1";
const STATE_DIFF_NODE_DOMAIN: &str = "XCR.STATE.DIFF_NODE.V1";
const STATE_DIFF_EMPTY_DOMAIN: &str = "XCR.STATE.DIFF_EMPTY.V1";

#[inline]
fn state_diff_leaf_hash(key: &Hash32) -> Hash32 {
    domain_hash(STATE_DIFF_LEAF_DOMAIN, &[key.as_bytes()])
}

#[inline]
fn state_diff_node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(STATE_DIFF_NODE_DOMAIN, &[left.as_bytes(), right.as_bytes()])
}

#[inline]
fn state_diff_empty_hash() -> Hash32 {
    domain_hash(STATE_DIFF_EMPTY_DOMAIN, &[])
}

fn build_state_diff_levels(sorted_keys: &[Hash32]) -> Vec<Vec<Hash32>> {
    debug_assert!(!sorted_keys.is_empty());
    let padded = sorted_keys.len().next_power_of_two();
    let mut lvl0 = Vec::with_capacity(padded);
    for key in sorted_keys {
        lvl0.push(state_diff_leaf_hash(key));
    }
    if lvl0.len() < padded {
        lvl0.resize(padded, state_diff_empty_hash());
    }
    let mut levels = vec![lvl0];
    while let Some(prev) = levels.last()
        && prev.len() > 1
    {
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.as_chunks::<2>().0 {
            next.push(state_diff_node_hash(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    levels
}

/// Verifies an `O(log K)` inclusion proof produced by [`LedgerState::prove_state_diff_key`]
/// against an epoch state-diff Merkle root (`Upgrade #13b`).
///
/// Each proof step is `(sibling_hash, sibling_is_left)`.
#[must_use]
pub fn verify_state_diff_inclusion(root: &Hash32, key: &Hash32, proof: &[(Hash32, bool)]) -> bool {
    if *root == Hash32::ZERO || proof.len() > MAX_STATE_DIFF_PROOF_DEPTH {
        return false;
    }
    let mut cur = state_diff_leaf_hash(key);
    for &(sibling, sibling_is_left) in proof {
        cur = if sibling_is_left {
            state_diff_node_hash(&sibling, &cur)
        } else {
            state_diff_node_hash(&cur, &sibling)
        };
    }
    &cur == root
}

/// Computes a genuine 384-bit (`SHAKE256-384`) state commitment over a native 48-byte-keyed
/// [`RadixMerkleSet384`] root, eliminating the 256-bit SHA-256 inner-tree bottleneck (`[E-06]`).
#[inline]
pub fn compute_true_wide_state_commitment_384(
    state_tree_384: &RadixMerkleSet384,
    latest_epoch: u64,
    circulating_supply_bits: u128,
    total_burned_bits: u128,
) -> [u8; 48] {
    let root_384 = state_tree_384.root();
    domain_hash_shake256_384(
        TRUE_WIDE_STATE_ROOT_384_DOMAIN,
        &[
            &latest_epoch.to_le_bytes(),
            &circulating_supply_bits.to_le_bytes(),
            &total_burned_bits.to_le_bytes(),
            &root_384,
        ],
    )
}

impl LedgerState {
    /// Computes a deterministic `O(1)` 256-bit state commitment across all materialized accounts,
    /// vaults, stealth UTXOs, spent nullifiers, contracts, legacy policies, extensions, and supply
    /// counters backed by a canonical 256-bit [`RadixMerkleSet`].
    #[inline]
    pub fn state_merkle_root(&self) -> Hash32 {
        self.compute_state_merkle_root()
    }

    /// Fallible deterministic state commitment at the requested [`DigestWidth`], failing closed
    /// on any 384-bit leaf encoding or arena overflow error (`AUD-05`).
    #[inline]
    pub fn try_state_commitment(
        &self,
        width: DigestWidth,
    ) -> Result<StateCommitment, StateTree384Error> {
        match width {
            DigestWidth::Bits256 => Ok(StateCommitment::V1_256(self.compute_state_merkle_root())),
            DigestWidth::Bits384 => Ok(StateCommitment::V2_384(
                self.try_state_commitment_true_384()?,
            )),
            DigestWidth::Bits512 => Ok(StateCommitment::V3_512(
                self.try_compute_true_wide_state_commitment_512()?,
            )),
        }
    }

    /// Computes a deterministic state commitment at the requested [`DigestWidth`].
    ///
    /// - `Bits256`: canonical `O(1)` 256-bit [`Self::state_merkle_root`].
    /// - `Bits384` (`H-02`/`H-03`): genuine native 384-bit (`SHA3-384` / `SHAKE256-384`)
    ///   [`RadixMerkleSet384`] commitment via [`Self::state_commitment_true_384`] with zero
    ///   256-bit inner-tree bottleneck.
    /// - `Bits512` (`H-02`/`H-03`): genuine wide `SHA3-512` commitment derived directly from the
    ///   native 384-bit [`RadixMerkleSet384`] root via
    ///   [`Self::compute_true_wide_state_commitment_512`].
    #[inline]
    pub fn state_commitment(&self, width: DigestWidth) -> StateCommitment {
        match width {
            DigestWidth::Bits256 => StateCommitment::V1_256(self.compute_state_merkle_root()),
            DigestWidth::Bits384 => StateCommitment::V2_384(self.state_commitment_true_384()),
            DigestWidth::Bits512 => {
                StateCommitment::V3_512(self.compute_true_wide_state_commitment_512())
            }
        }
    }

    /// Computes a genuine 512-bit (`SHA3-512`) state commitment using an externally maintained
    /// native [`RadixMerkleSet384`] alongside this ledger's epoch and supply counters.
    #[inline]
    pub fn compute_true_wide_state_commitment_512_from_tree(
        &self,
        state_tree_384: &RadixMerkleSet384,
    ) -> [u8; 64] {
        let root_384 = state_tree_384.root();
        domain_hash_512(
            WIDE_STATE_ROOT_DOMAIN,
            &[
                &self.latest_epoch.0.to_le_bytes(),
                &self.circulating_supply.bits().to_le_bytes(),
                &self.total_burned.bits().to_le_bytes(),
                &root_384[..],
            ],
        )
    }

    /// Fallibly computes a genuine 512-bit (`SHA3-512`) state commitment derived from this
    /// ledger's native 384-bit [`RadixMerkleSet384`] root (`H-02`/`H-03`, `AUD-05`).
    pub fn try_compute_true_wide_state_commitment_512(
        &self,
    ) -> Result<[u8; 64], StateTree384Error> {
        let tree_384 = self.try_build_state_tree_384()?;
        Ok(self.compute_true_wide_state_commitment_512_from_tree(&tree_384))
    }

    /// Computes a genuine 512-bit (`SHA3-512`) state commitment derived from this ledger's native
    /// 384-bit [`RadixMerkleSet384`] root (zero 256-bit inner-tree bottleneck, `H-02`/`H-03`).
    pub fn compute_true_wide_state_commitment_512(&self) -> [u8; 64] {
        self.try_compute_true_wide_state_commitment_512()
            .unwrap_or_else(|_| {
                domain_hash_512(
                    WIDE_STATE_ROOT_DOMAIN,
                    &[
                        b"state384-build-err",
                        &self.latest_epoch.0.to_le_bytes(),
                        &self.circulating_supply.bits().to_le_bytes(),
                        &self.total_burned.bits().to_le_bytes(),
                    ],
                )
            })
    }

    /// Computes a genuine 384-bit (`SHA3-384`) state commitment using an externally maintained
    /// native [`RadixMerkleSet384`] alongside this ledger's epoch and supply counters (zero
    /// 256-bit inner-tree bottleneck).
    #[inline]
    pub fn compute_true_wide_state_commitment_384(
        &self,
        state_tree_384: &RadixMerkleSet384,
    ) -> [u8; 48] {
        compute_true_wide_state_commitment_384(
            state_tree_384,
            self.latest_epoch.0,
            self.circulating_supply.bits(),
            self.total_burned.bits(),
        )
    }

    /// Materializes a native 384-bit (`SHAKE256-384`) [`RadixMerkleSet384`] directly from raw
    /// ledger records (`[E-06]`, `AUD-05`): fails closed on any canonical record encode or arena
    /// overflow error instead of silently dropping leaves.
    pub fn build_state_tree_384(&self) -> Result<RadixMerkleSet384, StateTree384Error> {
        self.try_build_state_tree_384()
    }

    /// Materializes a native 384-bit (`SHAKE256-384`) [`RadixMerkleSet384`] directly from raw
    /// ledger records (`[E-06]`, `AUD-05`): every 48-byte leaf key is derived via
    /// `domain_hash_shake256_384` directly over canonical raw record fields with ZERO 256-bit
    /// SHA-256 leaf hashing, failing closed on any `try_encode_payload_into` or
    /// `RadixMerkleSet384::try_insert` failure.
    pub fn try_build_state_tree_384(&self) -> Result<RadixMerkleSet384, StateTree384Error> {
        let mut tree = RadixMerkleSet384::with_capacity(self.state_tree.len().max(16));
        let mut wal_buf = Vec::new();
        let mut insert_record_384 = |tree: &mut RadixMerkleSet384,
                                     domain: &str,
                                     rec: crate::WalRecord|
         -> Result<(), StateTree384Error> {
            wal_buf.clear();
            let tag = rec.try_encode_payload_into(&mut wal_buf)?;
            tree.try_insert(domain_hash_shake256_384(domain, &[&[tag], &wal_buf]))?;
            Ok(())
        };

        for (addr, sp) in &self.accounts {
            tree.try_insert(account_leaf_hash_384(addr, &sp.public_key, &sp.state))?;
        }
        for (addr, rec) in &self.key_records {
            let (has_escape, escape) = match rec.escape_root {
                Some(r) => (1u8, r),
                None => (0u8, Hash32::ZERO),
            };
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.KEY_RECORD.V1",
                &[
                    addr.as_bytes(),
                    &rec.generation.to_le_bytes(),
                    &[rec.active_pubkey.scheme as u8],
                    rec.active_pubkey.merkle_root.as_bytes(),
                    &[has_escape],
                    escape.as_bytes(),
                    &[u8::from(rec.escape_signed_only)],
                ],
            ))?;
        }
        for (addr, &amt) in &self.miner_balances {
            if !amt.is_zero() {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.MINER_BAL.V1",
                    &[addr.as_bytes(), &amt.bits().to_le_bytes()],
                ))?;
            }
        }
        for (&(snd, day), &used) in &self.free_transfers_used_today {
            if used > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.FREE_SLOT.V1",
                    &[snd.as_bytes(), &day.to_le_bytes(), &[used]],
                ))?;
            }
        }
        for (addr, &amt) in &self.stealth_utxos {
            if !amt.is_zero() {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.UTXO.V1",
                    &[addr.as_bytes(), &amt.bits().to_le_bytes()],
                ))?;
            }
        }
        for nf in &self.spent_nullifiers {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.NULLIFIER.V1",
                &[nf.as_bytes()],
            ))?;
        }
        for (&owner, vault) in &self.vaults {
            insert_record_384(
                &mut tree,
                "XCR.STATE384.VAULT.V1",
                crate::WalRecord::UpsertVaultState {
                    tx_id: None,
                    owner,
                    vault: vault.clone(),
                    account_updates: Vec::new(),
                    fee_burned: xcr_primitives::Amount::ZERO,
                },
            )?;
        }
        for htlc in self.htlcs.values() {
            if htlc.status == 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.HTLC.V1",
                    &[
                        htlc.escrow_id.as_bytes(),
                        htlc.sender.as_bytes(),
                        htlc.recipient.as_bytes(),
                        &htlc.amount.bits().to_le_bytes(),
                        htlc.hashlock.as_bytes(),
                        &htlc.expiry_unix.to_le_bytes(),
                    ],
                ))?;
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.PAYCHAN.V1",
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
                ))?;
            }
        }
        for sv in self.script_vaults.values() {
            if !sv.spent {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.SCRIPT_VAULT.V1",
                    &[
                        sv.vault_id.as_bytes(),
                        sv.depositor.as_bytes(),
                        &sv.amount.bits().to_le_bytes(),
                        sv.script_hash.as_bytes(),
                    ],
                ))?;
            }
        }
        for st in self.session_states.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.SESSION.V1",
                &[
                    st.session_id.as_bytes(),
                    &st.cumulative_spent.bits().to_le_bytes(),
                    &[u8::from(st.revoked)],
                ],
            ))?;
        }
        for tok in self.tokens.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.TOKEN_DEF.V1",
                &[
                    tok.asset_id.as_bytes(),
                    tok.issuer.as_bytes(),
                    tok.ticker.as_bytes(),
                    &tok.total_supply.to_le_bytes(),
                    &[tok.decimals],
                ],
            ))?;
        }
        for (&(owner, aid), &units) in &self.asset_balances {
            if units > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.TOKEN_BAL.V1",
                    &[owner.as_bytes(), aid.as_bytes(), &units.to_le_bytes()],
                ))?;
            }
        }
        for gp in self.group_pledges.values() {
            if gp.status == 0 {
                insert_record_384(
                    &mut tree,
                    "XCR.STATE384.GROUP_PLEDGE.V1",
                    crate::WalRecord::UpsertGroupPledge {
                        tx_id: gp.group_pledge_id,
                        group_pledge: gp.clone(),
                        account_updates: Vec::new(),
                        fee_burned: xcr_primitives::Amount::ZERO,
                    },
                )?;
            }
        }
        for o in self.book_orders.values() {
            if !o.closed && o.remaining_units > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.ORDER.V1",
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
                ))?;
            }
        }
        if self.max_order_seq > 0 {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.MAX_ORDER_SEQ.V1",
                &[&self.max_order_seq.to_le_bytes()],
            ))?;
        }
        for h in self.handles.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.HANDLE.V1",
                &[
                    h.name.as_bytes(),
                    h.owner.as_bytes(),
                    &[h.owner_pubkey.scheme as u8],
                    h.owner_pubkey.merkle_root.as_bytes(),
                    h.stealth_uri.as_bytes(),
                    &h.owner_since_epoch.to_le_bytes(),
                ],
            ))?;
        }
        for (&(owner, lane), &seq) in &self.lane_nonces {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.LANE.V1",
                &[owner.as_bytes(), &lane.to_le_bytes(), &seq.to_le_bytes()],
            ))?;
        }
        for d in self.deeds.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.DEED.V1",
                &[
                    d.deed_id.as_bytes(),
                    d.issuer.as_bytes(),
                    d.owner.as_bytes(),
                    d.collection.as_bytes(),
                    d.title.as_bytes(),
                    d.content_hash.as_bytes(),
                ],
            ))?;
        }
        for e in self.endorsements.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.ENDORSEMENT.V1",
                &[
                    e.endorsement_id.as_bytes(),
                    e.endorser.as_bytes(),
                    e.subject.as_bytes(),
                    e.schema.as_bytes(),
                    e.claim_commitment.as_bytes(),
                    &e.expiry_unix.to_le_bytes(),
                    &[u8::from(e.revoked)],
                ],
            ))?;
        }
        for p in self.polls.values() {
            let mut votes_buf = Vec::with_capacity(p.votes.len() * 33);
            for (v, c) in &p.votes {
                votes_buf.extend_from_slice(v.as_bytes());
                votes_buf.push(*c);
            }
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.POLL.V1",
                &[
                    p.poll_id.as_bytes(),
                    p.proposer.as_bytes(),
                    p.title.as_bytes(),
                    p.param_key.as_bytes(),
                    &p.param_value.to_le_bytes(),
                    &p.deadline_unix.to_le_bytes(),
                    &votes_buf,
                ],
            ))?;
        }
        for (del, delegate) in &self.poll_delegations {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.POLL_DELEGATE.V1",
                &[del.as_bytes(), delegate.as_bytes()],
            ))?;
        }
        for sh in self.deposit_filters.values() {
            let mut allow_buf = Vec::with_capacity(sh.allowlist.len() * 32);
            for a in &sh.allowlist {
                allow_buf.extend_from_slice(a.as_bytes());
            }
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.SHIELD.V1",
                &[
                    sh.owner.as_bytes(),
                    &sh.min_deposit.bits().to_le_bytes(),
                    &[u8::from(sh.strict_allowlist_only)],
                    &allow_buf,
                ],
            ))?;
        }
        if self.has_pq_pool_meta() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_POOL_META.V1",
                &[
                    &self.pq_pool_total_notes.to_le_bytes(),
                    &self.pq_pool_active_era.to_le_bytes(),
                    self.pq_pool_note_acc.as_bytes(),
                    &self.pq_pool_backup_root_384,
                ],
            ))?;
        }
        if !self.pq_pool_backup_frontier_384.is_empty() {
            let mut subtrees =
                Vec::with_capacity(self.pq_pool_backup_frontier_384.filled_subtrees.len() * 49);
            for (level, hash) in &self.pq_pool_backup_frontier_384.filled_subtrees {
                subtrees.push(*level);
                subtrees.extend_from_slice(hash);
            }
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_BACKUP_FRONTIER_384.V1",
                &[
                    &self.pq_pool_backup_frontier_384.leaves_count.to_le_bytes(),
                    &(self.pq_pool_backup_frontier_384.filled_subtrees.len() as u32).to_le_bytes(),
                    &subtrees,
                ],
            ))?;
        }
        for (&era, backup_root_384) in &self.retired_era_backup_roots_384 {
            if *backup_root_384 != [0u8; 48] {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.PQ_BACKUP_FRONTIER_384.V1",
                    &[b"RETIRED_ERA", &era.to_le_bytes(), backup_root_384],
                ))?;
            }
        }
        if let Some(sunset) = &self.pq_pool_sunset {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.POOL_SUNSET.V1",
                &[
                    &sunset.frozen_rpo_era.to_le_bytes(),
                    &sunset.activated_epoch.0.to_le_bytes(),
                    &sunset.frozen_pool_balance_bits.to_le_bytes(),
                    &[sunset.reason_code],
                ],
            ))?;
        }
        for root in &self.pq_pool_roots {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_ROOT.V1",
                &[root.as_bytes()],
            ))?;
        }
        if let Some(live) = &self.pq_pool_live_root {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE.PQ_POOL_LIVE_ROOT.V1",
                &[live.as_bytes()],
            ))?;
        }
        for frozen in &self.pq_pool_frozen_era_roots {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE.PQ_POOL_FROZEN_ERA_ROOT.V1",
                &[frozen.as_bytes()],
            ))?;
        }
        if let Some(first) = self.pq_pool_recent_roots.front() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_RECENT_HEAD.V1",
                &[first.as_bytes()],
            ))?;
        }
        for i in 0..self.pq_pool_recent_roots.len().saturating_sub(1) {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_RECENT_EDGE.V1",
                &[
                    self.pq_pool_recent_roots[i].as_bytes(),
                    self.pq_pool_recent_roots[i + 1].as_bytes(),
                ],
            ))?;
        }
        if let Some(last) = self.pq_pool_recent_roots.back() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_RECENT_TAIL.V1",
                &[last.as_bytes()],
            ))?;
        }
        if !self.pq_pool_frontier.is_empty() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_FRONTIER.V1",
                &[&self.pq_pool_frontier],
            ))?;
        }
        if !self.pq_pool_clean_frontier.is_empty() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE.PQ_POOL_CLEAN_FRONTIER.V1",
                &[&self.pq_pool_clean_frontier],
            ))?;
        }
        if !self.pq_pool_fast.is_empty() {
            insert_record_384(
                &mut tree,
                "XCR.STATE384.PQ_FAST.V1",
                self.pq_pool_fast.to_record(),
            )?;
        }
        if !self.pq_pool_balance.is_zero() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_BAL.V1",
                &[&self.pq_pool_balance.bits().to_le_bytes()],
            ))?;
        }
        for (&era, note_root) in &self.retired_era_note_roots {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.RETIRED_ERA_NOTE_ROOT.V1",
                &[&era.to_le_bytes(), note_root],
            ))?;
        }
        for (&era, nf_root) in &self.retired_era_nullifier_roots {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.RETIRED_ERA_NF_ROOT.V1",
                &[&era.to_le_bytes(), nf_root],
            ))?;
        }
        for nf in &self.revival_nullifiers {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.REVIVAL_NF.V1",
                &[nf],
            ))?;
        }
        for (&era, nfs) in &self.pq_pool_era_nullifiers {
            for nf in nfs {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.PQ_ERA_NF.V1",
                    &[&era.to_le_bytes(), nf.as_bytes()],
                ))?;
            }
        }
        for raw_nf in &self.pq_pool_raw_nullifiers {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_RAW_NF.V1",
                &[raw_nf],
            ))?;
        }
        for (&era, &retired_at) in &self.pq_pool_era_retired_at {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.PQ_ERA_RETIRED_AT.V1",
                &[&era.to_le_bytes(), &retired_at.to_le_bytes()],
            ))?;
        }
        if !self.signal_tally.is_empty() {
            let mut rows = self.signal_tally.rows.clone();
            rows.sort_unstable();
            let mut body = Vec::with_capacity(rows.len() * 52);
            for (version, yes, total, locked, failed) in &rows {
                body.extend_from_slice(&version.to_le_bytes());
                body.extend_from_slice(&yes.to_le_bytes());
                body.extend_from_slice(&total.to_le_bytes());
                body.extend_from_slice(&locked.unwrap_or(0).to_le_bytes());
                body.push(u8::from(locked.is_some()));
                body.extend_from_slice(&failed.unwrap_or(0).to_le_bytes());
                body.push(u8::from(failed.is_some()));
            }
            let last = self.signal_tally.last_epoch.map_or(0, |epoch| epoch.0);
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.SIGNAL_TALLY.V1",
                &[
                    &last.to_le_bytes(),
                    &[u8::from(self.signal_tally.last_epoch.is_some())],
                    &(rows.len() as u64).to_le_bytes(),
                    &body,
                ],
            ))?;
        }
        if !self.holder_tally.is_empty() {
            let mut rows = self.holder_tally.rows.clone();
            rows.sort_unstable();
            let mut nullifiers = self.holder_tally.nullifiers.clone();
            nullifiers.sort_unstable();
            let mut body = Vec::with_capacity(rows.len() * 50 + nullifiers.len() * 34);
            for (version, yes, no, pool) in &rows {
                body.extend_from_slice(&version.to_le_bytes());
                body.extend_from_slice(&yes.to_le_bytes());
                body.extend_from_slice(&no.to_le_bytes());
                body.extend_from_slice(&pool.to_le_bytes());
            }
            for (version, nf) in &nullifiers {
                body.extend_from_slice(&version.to_le_bytes());
                body.extend_from_slice(nf.as_bytes());
            }
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.HOLDER_TALLY.V1",
                &[
                    &(rows.len() as u64).to_le_bytes(),
                    &(nullifiers.len() as u64).to_le_bytes(),
                    &body,
                ],
            ))?;
        }
        for (&version, snap) in &self.holder_proposal_snapshots {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.HOLDER_TALLY.V1",
                &[
                    b"HOLDER_SNAPSHOT",
                    &version.to_le_bytes(),
                    &snap.snapshot_root,
                    &snap.unspent_root,
                    &snap.pool_value_at_snapshot.to_le_bytes(),
                    &snap.snapshot_epoch.0.to_le_bytes(),
                ],
            ))?;
        }
        if self.trailing_fee_ems_bits != 0 || self.unreplenished_archived_bits != 0 {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.FEE_YEAR.V1",
                &[
                    &self.trailing_fee_ems_bits.to_le_bytes(),
                    &self.unreplenished_archived_bits.to_le_bytes(),
                ],
            ))?;
        }
        if self.work_per_credit_micros_ema != 0
            || self.last_epoch_verified_work != 0
            || self.last_epoch_distributed_bits != 0
        {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.WORK_RATE.V1",
                &[
                    &self.work_per_credit_micros_ema.to_le_bytes(),
                    &self.last_epoch_verified_work.to_le_bytes(),
                    &self.last_epoch_distributed_bits.to_le_bytes(),
                ],
            ))?;
        }
        if let Some(phi) = &self.forwarding_phi_bytes {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.FORWARDING_PHI.V1",
                &[phi],
            ))?;
        }
        if self.last_epoch_difficulty_q8 > 0 {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.EPOCH_DIFFICULTY.V1",
                &[&self.last_epoch_difficulty_q8.to_le_bytes()],
            ))?;
        }
        if let Some(m) = &self.lane_fee_market {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.LANE_FEE_MARKET.V1",
                &[
                    &m.fast_pay_base_fee_bits.to_le_bytes(),
                    &m.fast_pay_min_fee_bits.to_le_bytes(),
                    &m.contract_seal_base_fee_bits.to_le_bytes(),
                    &m.contract_seal_min_fee_bits.to_le_bytes(),
                    &m.shielded_pool_base_fee_bits.to_le_bytes(),
                    &m.shielded_pool_min_fee_bits.to_le_bytes(),
                    &m.fast_path_lane_capacity.to_le_bytes(),
                    &m.seal_lane_capacity.to_le_bytes(),
                    &m.shielded_lane_capacity.to_le_bytes(),
                ],
            ))?;
        }
        for pool in self.liquidity_pools.values() {
            if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0 {
                let (ctag, camp) = match pool.curve {
                    xcr_contracts::amm_pools::PoolCurve::ConstantProduct => (0u8, 0u64),
                    xcr_contracts::amm_pools::PoolCurve::StableSwap { amp } => (1u8, amp),
                };
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.LIQUIDITY_POOL.V1",
                    &[
                        pool.asset_id.as_bytes(),
                        pool.base_asset_id.as_bytes(),
                        &pool.fee_bps.to_le_bytes(),
                        &pool.reserve_xcr.bits().to_le_bytes(),
                        &pool.reserve_asset.to_le_bytes(),
                        &pool.total_lp_shares.to_le_bytes(),
                        &[ctag],
                        &camp.to_le_bytes(),
                    ],
                ))?;
            }
        }
        for (&(owner, aid), &shares) in &self.amm_lp_shares {
            if shares > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.POOL_LP.V1",
                    &[owner.as_bytes(), aid.as_bytes(), &shares.to_le_bytes()],
                ))?;
            }
        }
        for (feed, reps) in &self.price_feeds {
            for (&rep, &(price, ts)) in reps {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.PRICE_FEED.V1",
                    &[
                        feed.as_bytes(),
                        rep.as_bytes(),
                        &price.to_le_bytes(),
                        &ts.to_le_bytes(),
                    ],
                ))?;
            }
        }
        for cl in self.held_payments.values() {
            if !cl.closed {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.HELD_PAYMENT.V1",
                    &[
                        cl.claim_id.as_bytes(),
                        cl.sender.as_bytes(),
                        cl.recipient.as_bytes(),
                        &cl.amount.bits().to_le_bytes(),
                        &cl.expiry_unix.to_le_bytes(),
                    ],
                ))?;
            }
        }
        for rp in self.drops.values() {
            if rp.remaining_claims > 0 {
                let mut claimants = Vec::with_capacity(rp.claimants.len() * 32);
                for a in &rp.claimants {
                    claimants.extend_from_slice(a.as_bytes());
                }
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.DROP.V1",
                    &[
                        rp.drop_id.as_bytes(),
                        rp.creator.as_bytes(),
                        &rp.each_amount.bits().to_le_bytes(),
                        &rp.remaining_claims.to_le_bytes(),
                        rp.claim_key_root.as_bytes(),
                        &rp.expiry_unix.to_le_bytes(),
                        &claimants,
                    ],
                ))?;
            }
        }
        for (&(owner, del), &(pk, role, bind_id)) in &self.role_proxies {
            if role > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.RESTRICTED_KEY.V1",
                    &[
                        owner.as_bytes(),
                        del.as_bytes(),
                        &[pk.scheme as u8],
                        pk.merkle_root.as_bytes(),
                        &[role],
                        bind_id.as_bytes(),
                    ],
                ))?;
            }
        }
        for tk in self.trade_keys.values() {
            insert_record_384(
                &mut tree,
                "XCR.STATE384.TRADE_KEY.V1",
                crate::WalRecord::UpsertTradeKey {
                    tx_id: Hash32::ZERO,
                    key: tk.clone(),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: xcr_primitives::Amount::ZERO,
                },
            )?;
        }
        for oa in self.offline_allowances.values() {
            if !oa.closed {
                insert_record_384(
                    &mut tree,
                    "XCR.STATE384.OFFLINE_ALLOWANCE.V1",
                    crate::WalRecord::UpsertOfflineAllowance {
                        tx_id: Hash32::ZERO,
                        allowance: oa.clone(),
                        auto_onboard_account: None,
                        account_updates: Vec::new(),
                        fee_burned: xcr_primitives::Amount::ZERO,
                    },
                )?;
            }
        }
        for gk in self.guardian_keys.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.GUARDIAN.V1",
                &[
                    gk.owner.as_bytes(),
                    &gk.generation.to_le_bytes(),
                    gk.root.as_bytes(),
                    &gk.active_from_unix.to_le_bytes(),
                    gk.previous_root.as_bytes(),
                ],
            ))?;
        }
        for lim in self.limited_key_limits.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.LIMITED_KEY.V1",
                &[
                    lim.session_id.as_bytes(),
                    &lim.max_spend.bits().to_le_bytes(),
                    &lim.expiry_unix.to_le_bytes(),
                    &lim.version.to_le_bytes(),
                ],
            ))?;
        }
        for (&owner, state) in &self.legacy_states {
            insert_record_384(
                &mut tree,
                "XCR.STATE384.LEGACY.V1",
                crate::WalRecord::UpsertLegacyState {
                    owner,
                    state: state.clone(),
                },
            )?;
        }
        if self.compacted_legacy_count > 0 {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.COMPACTED_LEGACY.V1",
                &[
                    self.compacted_legacy_root.as_bytes(),
                    &self.compacted_legacy_count.to_le_bytes(),
                ],
            ))?;
        }
        for (&owner, escrow) in &self.estate_escrows {
            insert_record_384(
                &mut tree,
                "XCR.STATE384.ESTATE_ESCROW.V1",
                crate::WalRecord::UpsertEstateEscrow {
                    owner,
                    escrow: escrow.clone(),
                },
            )?;
        }
        for cs in self.cancellable_sends.values() {
            if cs.is_pending() {
                insert_record_384(
                    &mut tree,
                    "XCR.STATE384.CANCELLABLE_SEND.V1",
                    crate::WalRecord::UpsertCancellableSend {
                        tx_id: cs.send_id,
                        send: cs.clone(),
                        account_updates: Vec::new(),
                        fee_burned: xcr_primitives::Amount::ZERO,
                    },
                )?;
            }
        }
        for cop in self.cancel_copilots.values() {
            if !cop.is_empty() {
                insert_record_384(
                    &mut tree,
                    "XCR.STATE384.COPILOT.V1",
                    crate::WalRecord::UpsertCopilot {
                        tx_id: Hash32::ZERO,
                        copilot: *cop,
                        account_updates: Vec::new(),
                        fee_burned: xcr_primitives::Amount::ZERO,
                    },
                )?;
            }
        }
        for mp in self.milestone_pledges.values() {
            if mp.held_bits() > 0 || mp.status == 0 {
                insert_record_384(
                    &mut tree,
                    "XCR.STATE384.MILESTONE_PLEDGE.V1",
                    crate::WalRecord::UpsertMilestonePledge {
                        tx_id: mp.group_pledge_id,
                        pledge: mp.clone(),
                        account_updates: Vec::new(),
                        fee_burned: xcr_primitives::Amount::ZERO,
                    },
                )?;
            }
        }
        for rm in self.recurring_mandates.values() {
            if !rm.closed {
                insert_record_384(
                    &mut tree,
                    "XCR.STATE384.RECURRING_MANDATE.V1",
                    crate::WalRecord::UpsertRecurringMandate {
                        tx_id: rm.mandate_id,
                        mandate: rm.clone(),
                        account_updates: Vec::new(),
                        fee_burned: xcr_primitives::Amount::ZERO,
                    },
                )?;
            }
        }
        for entry in self.extensions.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.EXTENSION.V1",
                &[
                    entry.extension_id.as_bytes(),
                    &[entry.verifier_suite_id],
                    entry.state_root.as_bytes(),
                    &entry.batch_nonce.to_le_bytes(),
                    entry.owner.as_bytes(),
                    &entry.bond.bits().to_le_bytes(),
                    &[u8::from(entry.paused)],
                ],
            ))?;
        }
        for offer in self.swap_offers.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.SWAP_OFFER.V1",
                &[
                    offer.offer_id.as_bytes(),
                    offer.maker_address.as_bytes(),
                    &[offer.maker_pubkey.scheme as u8],
                    offer.maker_pubkey.merkle_root.as_bytes(),
                    &offer.xcr_amount.bits().to_le_bytes(),
                    offer.counter_asset.as_bytes(),
                    offer.counter_amount.as_bytes(),
                    offer.hashlock.as_bytes(),
                    &offer.timelock_secs.to_le_bytes(),
                    &offer.expiry_unix.to_le_bytes(),
                    &offer.signature_bytes,
                ],
            ))?;
        }
        for (&(ext_id, asset_id), &amt) in &self.extension_locked {
            if !amt.is_zero() {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.EXTENSION_LOCKED.V1",
                    &[
                        ext_id.as_bytes(),
                        asset_id.as_bytes(),
                        &amt.bits().to_le_bytes(),
                    ],
                ))?;
            }
        }
        for (&(src_shard, dst_shard, asset_id), &locked_bits) in &self.cross_shard_locked {
            if locked_bits > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.EXTENSION_LOCKED.V1",
                    &[
                        b"CROSS_SHARD_LOCKED",
                        &src_shard.to_le_bytes(),
                        &dst_shard.to_le_bytes(),
                        asset_id.as_bytes(),
                        &locked_bits.to_le_bytes(),
                    ],
                ))?;
            }
        }
        for (&obj_id, &locked_bits) in &self.state_bond_locks {
            if locked_bits > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.BOND_LOCK.V1",
                    &[obj_id.as_bytes(), &locked_bits.to_le_bytes()],
                ))?;
            }
        }
        for (&obj_id, &owner) in &self.state_bond_lock_owners {
            if self.state_bond_locks.get(&obj_id).copied().unwrap_or(0) > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.BOND_LOCK_OWNER.V1",
                    &[obj_id.as_bytes(), owner.as_bytes()],
                ))?;
            }
        }
        for (&(owner, _), policy) in &self.agent_quota_policies {
            let mut allow_buf = Vec::with_capacity(policy.allowed_recipients.len() * 32);
            for addr in &policy.allowed_recipients {
                allow_buf.extend_from_slice(addr.as_bytes());
            }
            let (has_expiry, expiry_val) = match policy.expiry_epoch {
                Some(ep) => (1u8, ep),
                None => (0u8, 0u64),
            };
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.AGENT_QUOTA_POLICY.V1",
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
            ))?;
        }
        for (&(owner, agent), &(epoch, spent_bits)) in &self.agent_quota_epoch_spends {
            if spent_bits > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.AGENT_QUOTA_SPEND.V1",
                    &[
                        owner.as_bytes(),
                        agent.as_bytes(),
                        &epoch.0.to_le_bytes(),
                        &spent_bits.to_le_bytes(),
                    ],
                ))?;
            }
        }
        for (root, &outstanding) in &self.archive_roots {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.ARCHIVE_ROOT.V1",
                &[root.as_bytes(), &outstanding.to_le_bytes()],
            ))?;
        }
        for (addr, stub) in &self.archived_stubs {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.ARCHIVE_STUB.V1",
                &[
                    addr.as_bytes(),
                    &stub.nonce_floor.to_le_bytes(),
                    &stub.outstanding.to_le_bytes(),
                    &stub.archived_bits.to_le_bytes(),
                ],
            ))?;
        }
        for batch in self.archived_batch_roots.values() {
            if batch.leaf_count > 0 {
                tree.try_insert(domain_hash_shake256_384(
                    "XCR.STATE384.ARCHIVE_BATCH.V1",
                    &[
                        &batch.epoch.0.to_le_bytes(),
                        batch.root.as_bytes(),
                        &batch.leaf_count.to_le_bytes(),
                        &batch.total_archived_bits.to_le_bytes(),
                    ],
                ))?;
            }
        }
        for (addr, &(revival_epoch, nonce_floor)) in &self.revived_account_nonces {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.REVIVED_ACCOUNT_NONCE.V1",
                &[
                    addr.as_bytes(),
                    &revival_epoch.0.to_le_bytes(),
                    &nonce_floor.to_le_bytes(),
                ],
            ))?;
        }
        if self.root_only_min_post_archive_nonce > 0 || self.root_only_archive_epoch_waterline.0 > 0
        {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.ARCHIVE_ROOT_ONLY_WATERLINE.V1",
                &[
                    &self.root_only_min_post_archive_nonce.to_le_bytes(),
                    &self.root_only_archive_epoch_waterline.0.to_le_bytes(),
                ],
            ))?;
        }
        if self.dust_swept_bits > 0 {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.DUST_SWEPT.V1",
                &[&self.dust_swept_bits.to_le_bytes()],
            ))?;
        }
        if self.dust_swept_dripped_bits > 0 {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.DUST_SWEPT_DRIPPED.V1",
                &[&self.dust_swept_dripped_bits.to_le_bytes()],
            ))?;
        }
        if self.next_archive_seq > 0 {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.ARCHIVE_SEQ.V1",
                &[&self.next_archive_seq.to_le_bytes()],
            ))?;
        }
        for rec in self.retired_era_archives.values() {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.RETIRED_ERA.V1",
                &[
                    &rec.era.to_le_bytes(),
                    rec.frozen_note_root.as_bytes(),
                    &rec.retired_at_epoch.to_le_bytes(),
                    rec.unspent_archive_root.as_bytes(),
                    &rec.evicted_nullifier_count.to_le_bytes(),
                    &rec.retired_backup_root_384,
                ],
            ))?;
        }
        if self.release_handover.summary != crate::release_handover::HandoverSummary::default()
            || !self.release_handover.day_compute.is_empty()
        {
            let day_compute: Vec<(xcr_primitives::Address, u64)> = self
                .release_handover
                .day_compute
                .iter()
                .map(|(&a, &c)| (a, c))
                .collect();
            insert_record_384(
                &mut tree,
                "XCR.STATE384.RELEASE_HANDOVER.V1",
                crate::WalRecord::RestoreReleaseHandover {
                    summary: self.release_handover.summary.clone(),
                    day_compute,
                },
            )?;
        }
        for &(epoch, tx_id) in &self.finalized_tx_order {
            tree.try_insert(domain_hash_shake256_384(
                "XCR.STATE384.FINALIZED_TX_ORDER.V1",
                &[&epoch.0.to_le_bytes(), tx_id.as_bytes()],
            ))?;
        }
        Ok(tree)
    }

    /// Fallibly computes the genuine 384-bit (`SHA3-384`) Merkle state commitment over all live
    /// state leaves via [`RadixMerkleSet384`] (`Upgrade #14b`, `AUD-05`).
    pub fn try_state_commitment_true_384(&self) -> Result<[u8; 48], StateTree384Error> {
        let tree_384 = self.try_build_state_tree_384()?;
        Ok(self.compute_true_wide_state_commitment_384(&tree_384))
    }

    /// Computes the genuine 384-bit (`SHA3-384`) Merkle state commitment over all live state
    /// leaves via [`RadixMerkleSet384`] (`Upgrade #14b`, distinct from the domain-extended
    /// 256-bit commitment returned by [`Self::compute_wide_state_commitment_384`]).
    pub fn state_commitment_true_384(&self) -> [u8; 48] {
        self.try_state_commitment_true_384().unwrap_or_else(|_| {
            domain_hash_384(
                WIDE_STATE_ROOT_DOMAIN,
                &[
                    b"state384-build-err",
                    &self.latest_epoch.0.to_le_bytes(),
                    &self.circulating_supply.bits().to_le_bytes(),
                    &self.total_burned.bits().to_le_bytes(),
                ],
            )
        })
    }

    /// Constant-time check that [`Self::try_state_commitment_true_384`] matches `expected`
    /// (`Upgrade #14b`, fails closed on any tree construction error).
    #[must_use]
    pub fn verify_true_384_commitment(&self, expected: &[u8; 48]) -> bool {
        let Ok(actual) = self.try_state_commitment_true_384() else {
            return false;
        };
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Computes the deterministic sorted Merkle root over [`Self::epoch_mutated_keys`] without
    /// clearing the set (`Upgrade #13b`). Returns [`Hash32::ZERO`] when no keys were mutated.
    pub fn compute_epoch_state_diff_root(&self) -> Hash32 {
        if self.epoch_mutated_keys.is_empty() {
            return Hash32::ZERO;
        }
        let keys: Vec<Hash32> = self.epoch_mutated_keys.iter().copied().collect();
        let levels = build_state_diff_levels(&keys);
        levels
            .last()
            .and_then(|top| top.first().copied())
            .unwrap_or(Hash32::ZERO)
    }

    /// Computes the deterministic sorted Merkle root over [`Self::epoch_mutated_keys`], stores it
    /// in [`Self::last_epoch_state_diff_root`], and clears the set for the next epoch
    /// (`Upgrade #13b`, `[C-06]`).
    pub fn take_epoch_state_diff_root(&mut self) -> Hash32 {
        let root = self.compute_epoch_state_diff_root();
        self.last_epoch_state_diff_root = root;
        self.epoch_mutated_keys.clear();
        root
    }

    /// Generates an `O(log K)` inclusion proof (`Vec<(sibling_hash, sibling_is_left)>`) proving
    /// `key` is in [`Self::epoch_mutated_keys`] under [`Self::compute_epoch_state_diff_root`]
    /// (`Upgrade #13b`), or `None` if `key` was not mutated in the current epoch.
    pub fn prove_state_diff_key(&self, key: &Hash32) -> Option<Vec<(Hash32, bool)>> {
        if self.epoch_mutated_keys.is_empty() {
            return None;
        }
        let keys: Vec<Hash32> = self.epoch_mutated_keys.iter().copied().collect();
        let pos = keys.binary_search(key).ok()?;
        let levels = build_state_diff_levels(&keys);
        let depth = levels.len() - 1;
        let mut proof = Vec::with_capacity(depth);
        let mut idx = pos;
        for lvl in levels.iter().take(depth) {
            proof.push((lvl[idx ^ 1], (idx & 1) == 1));
            idx >>= 1;
        }
        Some(proof)
    }

    /// Computes the `O(1)` 384-bit (`SHA3-384`) state commitment derived from the 256-bit
    /// `state_tree.root()` under `"XCR.STORAGE.STATE_ROOT.V5"` (domain-extended 256-bit until a
    /// native [`RadixMerkleSet384`] is enabled).
    #[inline]
    pub fn compute_wide_state_commitment_384(&self) -> [u8; 48] {
        domain_hash_384(
            WIDE_STATE_ROOT_DOMAIN,
            &[
                &self.latest_epoch.0.to_le_bytes(),
                &self.circulating_supply.bits().to_le_bytes(),
                &self.total_burned.bits().to_le_bytes(),
                self.state_tree.root().as_bytes(),
            ],
        )
    }

    /// Computes the `O(1)` 512-bit (`SHA3-512`) state commitment derived from `state_tree.root()`
    /// under `"XCR.STORAGE.STATE_ROOT.V5"`.
    #[inline]
    pub fn compute_wide_state_commitment_512(&self) -> [u8; 64] {
        domain_hash_512(
            WIDE_STATE_ROOT_DOMAIN,
            &[
                &self.latest_epoch.0.to_le_bytes(),
                &self.circulating_supply.bits().to_le_bytes(),
                &self.total_burned.bits().to_le_bytes(),
                self.state_tree.root().as_bytes(),
            ],
        )
    }

    #[inline]
    pub fn compute_state_merkle_root(&self) -> Hash32 {
        domain_hash(
            "XCR.STORAGE.STATE_ROOT.V3",
            &[
                &self.latest_epoch.0.to_le_bytes(),
                &self.circulating_supply.bits().to_le_bytes(),
                &self.total_burned.bits().to_le_bytes(),
                self.state_tree.root().as_bytes(),
            ],
        )
    }

    /// Generates an `O(log N)` [`crate::RadixAccountProof`] binding `address`'s account state
    /// directly to [`Self::state_merkle_root`] (`XCR.STORAGE.STATE_ROOT.V3`).
    pub fn prove_account(
        &self,
        address: &xcr_primitives::Address,
    ) -> Option<(crate::StateLeaf, crate::RadixAccountProof)> {
        let sp = self.accounts.get(address)?;
        let leaf = crate::StateLeaf::of_account(*address, sp.public_key, &sp.state);
        let key = account_leaf_hash(address, &sp.public_key, &sp.state);
        let radix_proof = self.state_tree.prove(&key)?;
        let steps = radix_proof
            .steps
            .into_iter()
            .map(|s| (s.bit_idx, s.sibling_hash))
            .collect();
        Some((
            leaf,
            crate::RadixAccountProof {
                latest_epoch: self.latest_epoch.0,
                circulating_supply_bits: self.circulating_supply.bits(),
                total_burned_bits: self.total_burned.bits(),
                steps,
            },
        ))
    }

    pub fn recompute_state_tree(&mut self) {
        // Release the previous arena before allocating the replacement to avoid 2x peak RAM.
        self.state_tree.clear();
        let price_report_count: usize = self.price_feeds.values().map(|m| m.len()).sum();
        let approx_leaves = self.accounts.len()
            + self.key_records.len()
            + self.miner_balances.len()
            + self.free_transfers_used_today.len()
            + self.stealth_utxos.len()
            + self.spent_nullifiers.len()
            + self.vaults.len()
            + self.htlcs.len()
            + self.pay_channels.len()
            + self.script_vaults.len()
            + self.session_states.len()
            + self.tokens.len()
            + self.asset_balances.len()
            + self.group_pledges.len()
            + self.book_orders.len()
            + self.handles.len()
            + self.lane_nonces.len()
            + self.deeds.len()
            + self.endorsements.len()
            + self.polls.len()
            + self.poll_delegations.len()
            + self.deposit_filters.len()
            + self.pq_pool_roots.len()
            + self.pq_pool_recent_roots.len()
            + self.pq_pool_frozen_era_roots.len()
            + 4
            + self.retired_era_note_roots.len()
            + self.retired_era_nullifier_roots.len()
            + self.revival_nullifiers.len()
            + self.state_bond_locks.len()
            + self.state_bond_lock_owners.len()
            + self.agent_quota_policies.len()
            + self.agent_quota_epoch_spends.len()
            + self.revived_account_nonces.len()
            + self.liquidity_pools.len()
            + self.amm_lp_shares.len()
            + price_report_count
            + self.held_payments.len()
            + self.drops.len()
            + self.role_proxies.len()
            + self.trade_keys.len()
            + self.offline_allowances.len()
            + self.guardian_keys.len()
            + self.limited_key_limits.len()
            + self.legacy_states.len()
            + self.estate_escrows.len()
            + self.cancellable_sends.len()
            + self.cancel_copilots.len()
            + self.milestone_pledges.len()
            + self.recurring_mandates.len()
            + self.archive_roots.len()
            + self.archived_stubs.len()
            + self.archived_batch_roots.len()
            + self.retired_era_archives.len()
            + self.extensions.len()
            + self.swap_offers.len()
            + self.extension_locked.len()
            + self.cross_shard_locked.len()
            + self.holder_proposal_snapshots.len()
            + self.release_handover.day_compute.len()
            + 16;
        let mut tree = RadixMerkleSet::with_capacity(approx_leaves);
        let mut accounts_bits = 0u128;
        let mut stealth_bits = 0u128;
        let mut miner_bits = 0u128;
        let mut locked_bits = self.pq_pool_balance.bits();
        let mut state_bonds_bits = 0u128;
        let mut open_sv_count = 0u64;
        let mut max_order_seq = self.max_order_seq;

        for (addr, sp) in &self.accounts {
            accounts_bits = accounts_bits.saturating_add(sp.state.balance.bits());
            let _ = tree.try_insert(account_leaf_hash(addr, &sp.public_key, &sp.state));
        }
        for (addr, rec) in &self.key_records {
            let _ = tree.try_insert(key_record_leaf_hash(addr, rec));
        }
        for (addr, &amt) in &self.miner_balances {
            if !amt.is_zero() {
                miner_bits = miner_bits.saturating_add(amt.bits());
                let _ = tree.try_insert(miner_balance_leaf_hash(addr, amt));
            }
        }
        for (&(snd, day), &used) in &self.free_transfers_used_today {
            if used > 0 {
                let _ = tree.try_insert(free_transfer_slot_leaf_hash(&snd, day, used));
            }
        }
        for (addr, &amt) in &self.stealth_utxos {
            stealth_bits = stealth_bits.saturating_add(amt.bits());
            if !amt.is_zero() {
                let _ = tree.try_insert(utxo_leaf_hash(addr, amt));
            }
        }
        for nullifier in &self.spent_nullifiers {
            let _ = tree.try_insert(null_leaf_hash(nullifier));
        }
        for (owner, vault) in &self.vaults {
            locked_bits = locked_bits.saturating_add(vault_locked_bits(vault));
            let _ = tree.try_insert(vault_leaf_hash(owner, vault));
        }
        for htlc in self.htlcs.values() {
            if htlc.status == 0 {
                locked_bits = locked_bits.saturating_add(htlc.amount.bits());
                let _ = tree.try_insert(htlc_leaf_hash(htlc));
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                locked_bits = locked_bits.saturating_add(ch.deposit.bits());
                let _ = tree.try_insert(paychan_leaf_hash(ch));
            }
        }
        for sv in self.script_vaults.values() {
            if !sv.spent {
                open_sv_count = open_sv_count.saturating_add(1);
                locked_bits = locked_bits.saturating_add(sv.amount.bits());
                let _ = tree.try_insert(script_vault_leaf_hash(sv));
            }
        }
        for st in self.session_states.values() {
            let _ = tree.try_insert(session_state_leaf_hash(st));
        }
        for tok in self.tokens.values() {
            let _ = tree.try_insert(token_leaf_hash(tok));
        }
        for (&(owner, aid), &units) in &self.asset_balances {
            if units > 0 {
                let _ = tree.try_insert(asset_bal_leaf_hash(&owner, &aid, units));
            }
        }
        for c in self.group_pledges.values() {
            if c.status == 0 {
                let pledged_u128: u128 = c
                    .pledges
                    .iter()
                    .fold(0u128, |acc, (_, a)| acc.saturating_add(a.bits()));
                locked_bits = locked_bits.saturating_add(pledged_u128);
                let _ = tree.try_insert(group_pledge_leaf_hash(c));
            }
        }
        for o in self.book_orders.values() {
            if o.seq_priority > max_order_seq {
                max_order_seq = o.seq_priority;
            }
            if !o.closed && o.remaining_units > 0 {
                locked_bits = locked_bits.saturating_add(o.escrowed_xcr.bits());
                let _ = tree.try_insert(order_leaf_hash(o));
            } else if !o.closed {
                debug_assert!(
                    o.escrowed_xcr.is_zero(),
                    "open order with remaining_units == 0 must have escrowed_xcr == 0"
                );
            }
        }
        if max_order_seq > 0 {
            let _ = tree.try_insert(max_order_seq_leaf_hash(max_order_seq));
        }
        for h in self.handles.values() {
            let _ = tree.try_insert(handle_leaf_hash(h));
        }
        for (&(owner, lane), &seq) in &self.lane_nonces {
            let _ = tree.try_insert(lane_leaf_hash(&owner, lane, seq));
        }
        for art in self.deeds.values() {
            let _ = tree.try_insert(deed_leaf_hash(art));
        }
        for att in self.endorsements.values() {
            let _ = tree.try_insert(endorsement_leaf_hash(att));
        }
        for prop in self.polls.values() {
            let _ = tree.try_insert(poll_leaf_hash(prop));
        }
        for (del, delegate) in &self.poll_delegations {
            let _ = tree.try_insert(delegate_leaf_hash(del, delegate));
        }
        for sh in self.deposit_filters.values() {
            let _ = tree.try_insert(shield_leaf_hash(sh));
        }
        if self.has_pq_pool_meta() {
            let _ = tree.try_insert(pq_pool_meta_leaf_hash(
                self.pq_pool_total_notes,
                self.pq_pool_active_era,
                &self.pq_pool_note_acc,
                &self.pq_pool_backup_root_384,
            ));
        }
        if !self.pq_pool_backup_frontier_384.is_empty() {
            let _ = tree.try_insert(self.pq_pool_backup_frontier_384.leaf_hash());
        }
        if let Some(h) = self.pq_pool_sunset_leaf() {
            let _ = tree.try_insert(h);
        }
        for (&era, note_root) in &self.retired_era_note_roots {
            let _ = tree.try_insert(retired_era_note_root_leaf_hash(era, note_root));
        }
        for (&era, nf_root) in &self.retired_era_nullifier_roots {
            let _ = tree.try_insert(retired_era_nullifier_root_leaf_hash(era, nf_root));
        }
        for nf in &self.revival_nullifiers {
            let _ = tree.try_insert(revival_nullifier_leaf_hash(nf));
        }
        for (&era, nfs) in &self.pq_pool_era_nullifiers {
            for nf in nfs {
                let _ = tree.try_insert(pq_pool_era_nullifier_leaf_hash(era, nf));
            }
        }
        for raw_nf in &self.pq_pool_raw_nullifiers {
            let _ = tree.try_insert(pq_pool_raw_nullifier_leaf_hash(raw_nf));
        }
        for root in &self.pq_pool_roots {
            let _ = tree.try_insert(pq_root_leaf_hash(root));
        }
        if let Some(live) = &self.pq_pool_live_root {
            let _ = tree.try_insert(pq_pool_live_root_leaf_hash(live));
        }
        for frozen in &self.pq_pool_frozen_era_roots {
            let _ = tree.try_insert(pq_pool_frozen_era_root_leaf_hash(frozen));
        }
        if let Some(first) = self.pq_pool_recent_roots.front() {
            let _ = tree.try_insert(pq_recent_root_head_leaf_hash(first));
        }
        for i in 0..self.pq_pool_recent_roots.len().saturating_sub(1) {
            let _ = tree.try_insert(pq_recent_root_edge_leaf_hash(
                &self.pq_pool_recent_roots[i],
                &self.pq_pool_recent_roots[i + 1],
            ));
        }
        if let Some(last) = self.pq_pool_recent_roots.back() {
            let _ = tree.try_insert(pq_recent_root_tail_leaf_hash(last));
        }
        if !self.pq_pool_frontier.is_empty() {
            let _ = tree.try_insert(pq_frontier_leaf_hash(&self.pq_pool_frontier));
        }
        if !self.pq_pool_clean_frontier.is_empty() {
            let _ = tree.try_insert(pq_pool_clean_frontier_leaf_hash(
                &self.pq_pool_clean_frontier,
            ));
        }
        if !self.pq_pool_fast.is_empty() {
            let _ = tree.try_insert(self.pq_pool_fast.leaf_hash());
        }
        if !self.signal_tally.is_empty() {
            let _ = tree.try_insert(self.signal_tally.leaf_hash());
        }
        if !self.holder_tally.is_empty() {
            let _ = tree.try_insert(self.holder_tally.leaf_hash());
        }
        for (&version, snap) in &self.holder_proposal_snapshots {
            let _ = tree.try_insert(holder_proposal_snapshot_leaf_hash(version, snap));
        }
        if let Some(h) = self.fee_year_leaf() {
            let _ = tree.try_insert(h);
        }
        if let Some(h) = self.work_rate_leaf() {
            let _ = tree.try_insert(h);
        }
        if let Some(h) = self.forwarding_phi_leaf() {
            let _ = tree.try_insert(h);
        }
        if let Some(h) = self.epoch_difficulty_leaf() {
            let _ = tree.try_insert(h);
        }
        if let Some(h) = self.lane_fee_market_leaf() {
            let _ = tree.try_insert(h);
        }
        if !self.pq_pool_balance.is_zero() {
            let _ = tree.try_insert(pq_bal_leaf_hash(self.pq_pool_balance));
        }
        for pool in self.liquidity_pools.values() {
            locked_bits = locked_bits.saturating_add(pool.reserve_xcr.bits());
            if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0 {
                let _ = tree.try_insert(amm_pool_leaf_hash(pool));
            }
        }
        for (&(owner, aid), &shares) in &self.amm_lp_shares {
            if shares > 0 {
                let _ = tree.try_insert(amm_lp_leaf_hash(&owner, &aid, shares));
            }
        }
        for (feed, reps) in &self.price_feeds {
            for (&rep, &(price, ts)) in reps {
                let _ = tree.try_insert(price_feed_leaf_hash(feed, &rep, price, ts));
            }
        }
        for cl in self.held_payments.values() {
            if !cl.closed {
                locked_bits = locked_bits.saturating_add(cl.amount.bits());
                let _ = tree.try_insert(held_payment_leaf_hash(cl));
            }
        }
        for rp in self.drops.values() {
            if rp.remaining_claims > 0 {
                locked_bits = locked_bits.saturating_add(
                    rp.each_amount
                        .bits()
                        .saturating_mul(u128::from(rp.remaining_claims)),
                );
                let _ = tree.try_insert(drop_leaf_hash(rp));
            }
        }
        for (&(owner, del), &(pk, role, bind_id)) in &self.role_proxies {
            if role > 0 {
                let _ =
                    tree.try_insert(restricted_key_leaf_hash(&owner, &del, &pk, role, &bind_id));
            }
        }
        self.add_trade_key_leaves(&mut tree);
        locked_bits = locked_bits.saturating_add(self.offline_allowances_into_tree(&mut tree));
        self.add_guardian_leaves(&mut tree);
        self.add_family_leaves(&mut tree);
        self.add_legacy_leaves(&mut tree);
        if self.compacted_legacy_count > 0 {
            let _ = tree.try_insert(compacted_legacy_leaf_hash(
                &self.compacted_legacy_root,
                self.compacted_legacy_count,
            ));
        }
        self.add_estate_escrow_leaves(&mut tree);
        locked_bits = locked_bits.saturating_add(cancellable_sends::accumulate(
            &self.cancellable_sends,
            &mut tree,
        ));
        self.add_copilot_leaves(&mut tree);
        locked_bits = locked_bits.saturating_add(self.milestone_pledges_into_tree(&mut tree));
        locked_bits = locked_bits.saturating_add(self.recurring_mandates_into_tree(&mut tree));
        for entry in self.extensions.values() {
            locked_bits = locked_bits.saturating_add(entry.bond.bits());
            let _ = tree.try_insert(extension_leaf_hash(entry));
        }
        for offer in self.swap_offers.values() {
            locked_bits = locked_bits.saturating_add(offer.xcr_amount.bits());
            let _ = tree.try_insert(swap_offer_leaf_hash(offer));
        }
        for (&(ext_id, asset_id), &amt) in &self.extension_locked {
            if !amt.is_zero() {
                if asset_id == Hash32::ZERO {
                    locked_bits = locked_bits.saturating_add(amt.bits());
                }
                let _ = tree.try_insert(extension_locked_leaf_hash(&ext_id, &asset_id, amt));
            }
        }
        for (&(src_shard, dst_shard, asset_id), &bits) in &self.cross_shard_locked {
            if bits > 0 {
                if asset_id == Hash32::ZERO {
                    locked_bits = locked_bits.saturating_add(bits);
                }
                let _ = tree.try_insert(cross_shard_locked_leaf_hash(
                    src_shard, dst_shard, &asset_id, bits,
                ));
            }
        }
        for (&obj_id, &bond_bits) in &self.state_bond_locks {
            if bond_bits > 0 {
                state_bonds_bits = state_bonds_bits.saturating_add(bond_bits);
                locked_bits = locked_bits.saturating_add(bond_bits);
                let _ = tree.try_insert(state_bond_lock_leaf_hash(&obj_id, bond_bits));
            }
        }
        for (&obj_id, &owner) in &self.state_bond_lock_owners {
            if self.state_bond_locks.get(&obj_id).copied().unwrap_or(0) > 0 {
                let _ = tree.try_insert(state_bond_lock_owner_leaf_hash(&obj_id, &owner));
            }
        }
        for (&(owner, _), policy) in &self.agent_quota_policies {
            let _ = tree.try_insert(agent_quota_policy_leaf_hash(&owner, policy));
        }
        for (&(owner, agent), &(epoch, spent_bits)) in &self.agent_quota_epoch_spends {
            if spent_bits > 0 {
                let _ = tree.try_insert(agent_quota_spend_leaf_hash(
                    &owner, &agent, epoch, spent_bits,
                ));
            }
        }
        for &(epoch, tx_id) in &self.finalized_tx_order {
            let _ = tree.try_insert(crate::state_leaves::finalized_tx_order_leaf_hash(
                epoch, &tx_id,
            ));
        }
        self.archived_total_bits = self.add_archive_leaves(&mut tree);
        self.release_handover.add_leaves(&mut tree);
        self.state_tree = tree;
        self.accounts_total_bits = accounts_bits;
        self.stealth_utxos_total_bits = stealth_bits;
        self.miner_balances_total_bits = miner_bits;
        self.state_bonds_total_bits = state_bonds_bits;
        self.locked_contracts_total_bits = locked_bits;
        self.open_script_vaults_count = open_sv_count;
        self.max_order_seq = max_order_seq;
        self.rebuild_open_order_index();
        self.rebuild_dormancy_index();
        self.rebuild_vaults_pending_index();
        self.rebuild_finalized_legacies_index();
        self.rebuild_handles_by_owner_index();
        self.rebuild_active_pubkey_index();
        self.rebuild_contract_secondary_indices();
        self.rebuild_inheritance_due_indices();
        self.rebuild_free_transfers_by_day_index();
        self.rebuild_deeds_by_owner_index();
        self.rebuild_cancellable_sends_index();
        self.rebuild_milestone_pledges_due_index();
    }
}

#[cfg(test)]
mod state_completeness_tests {
    use super::*;
    use crate::records::StoredOrder;
    use crate::wal_record::WalRecord;
    use xcr_contracts::key_rotation::KeyRecord;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{Address, Amount, EpochId};

    #[test]
    fn state_merkle_root_commits_key_records_miner_balances_free_slots_and_order_seq() {
        let mut st = LedgerState::new();
        let root0 = st.state_merkle_root();

        // STATE-03: standalone key_records leaf commits even without a live Account (e.g. archived account).
        let addr = Address::from_bytes([0x41; 32]);
        let kr = KeyRecord {
            generation: 1,
            active_pubkey: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0x42; 32]),
            },
            escape_root: None,
            escape_signed_only: false,
        };
        st.apply_in_memory(
            WalRecord::SetKeyRecord {
                tx_id: None,
                address: addr,
                record: kr,
                fee_burned: Amount::ZERO,
                account_updates: Vec::new(),
            },
            true,
        );
        let root_kr = st.state_merkle_root();
        assert_ne!(root_kr, root0);

        // STATE-01: miner_balances payout distribution changes state_merkle_root.
        let miner_a = Address::from_bytes([0x51; 32]);
        let miner_b = Address::from_bytes([0x52; 32]);
        let mut st_alt = st.clone();
        st.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(100),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![
                    (miner_a, Amount::from_bits(70)),
                    (miner_b, Amount::from_bits(30)),
                ],
            },
            true,
        );
        st_alt.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(100),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![
                    (miner_a, Amount::from_bits(30)),
                    (miner_b, Amount::from_bits(70)),
                ],
            },
            true,
        );
        assert_ne!(st.state_merkle_root(), st_alt.state_merkle_root());

        // STATE-01: free_transfers_used_today commits to state_merkle_root.
        let before_free = st.state_merkle_root();
        st.apply_in_memory(
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: Hash32([0x61; 32]),
                oracle_report: None,
                free_slot: Some((addr, 10, 1)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        let after_free_1 = st.state_merkle_root();
        assert_ne!(after_free_1, before_free);
        st.apply_in_memory(
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: Hash32([0x62; 32]),
                oracle_report: None,
                free_slot: Some((addr, 10, 2)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_ne!(st.state_merkle_root(), after_free_1);

        // STATE-04: max_order_seq commits even when all orders are closed, and survives recompute + snapshot sentinel.
        let before_ord = st.state_merkle_root();
        st.apply_in_memory(
            WalRecord::UpsertOrderBook {
                tx_id: Hash32([0x71; 32]),
                order_updates: vec![StoredOrder {
                    order_id: Hash32([0x72; 32]),
                    seq_priority: 42,
                    maker: addr,
                    asset_id: Hash32([0x73; 32]),
                    is_sell_asset: true,
                    remaining_units: 0,
                    price_bits_per_unit: 100,
                    escrowed_xcr: Amount::ZERO,
                    closed: true,
                }],
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        assert_eq!(st.max_order_seq, 42);
        let incremental_root = st.state_merkle_root();
        assert_ne!(incremental_root, before_ord);
        st.book_orders.clear();
        st.recompute_state_tree();
        assert_eq!(st.max_order_seq, 42);
        assert_eq!(st.state_merkle_root(), incremental_root);

        let snap = st.order_seq_snapshot_record(Hash32([0x74; 32])).unwrap();
        let bytes = snap.to_tagged_bytes();
        let decoded = WalRecord::from_tagged_bytes(&bytes).unwrap();
        let mut fresh = LedgerState::new();
        fresh.apply_in_memory(decoded, true);
        assert_eq!(fresh.max_order_seq, 42);
        assert!(fresh.book_orders.is_empty());
    }
}

#[cfg(test)]
mod wide_commitment_and_wal_tests {
    use super::*;
    use crate::records::{StoredHtlc, StoredToken};
    use crate::wal_header::is_known_wal_tag;
    use crate::wal_record::{TAG_SET_FORWARDING_PHI, TAG_SET_WORK_RATE, WalRecord};
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{AccountState, Address, Amount, DigestWidth, EpochId, StateCommitment};

    fn test_pubkey(seed: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([seed; 32]),
        }
    }

    #[test]
    fn work_rate_and_forwarding_phi_wal_round_trip_snapshots_and_empty_defaults() {
        assert_eq!(TAG_SET_WORK_RATE, 65);
        assert_eq!(TAG_SET_FORWARDING_PHI, 66);
        assert!(is_known_wal_tag(TAG_SET_WORK_RATE));
        assert!(is_known_wal_tag(TAG_SET_FORWARDING_PHI));

        // Fresh empty ledger keeps genesis root untouched and pushes no snapshot records.
        let mut st = LedgerState::new();
        let genesis_v1 = st.state_merkle_root();
        let genesis_v2 = st.state_commitment(DigestWidth::Bits384);
        let genesis_v3 = st.state_commitment(DigestWidth::Bits512);
        assert!(st.work_rate_leaf().is_none());
        assert!(st.forwarding_phi_leaf().is_none());
        let mut snap = Vec::new();
        st.push_work_rate_snapshot(&mut snap);
        st.push_forwarding_phi_snapshot(&mut snap);
        assert!(snap.is_empty());

        // Zero SetWorkRate does not perturb genesis roots or snapshots.
        let zero_wr = WalRecord::SetWorkRate {
            work_per_credit_micros_ema: 0,
            last_verified_work: 0,
            last_distributed_bits: 0,
        };
        let zero_wr_bytes = zero_wr.to_tagged_bytes();
        assert_eq!(zero_wr_bytes[0], TAG_SET_WORK_RATE);
        assert_eq!(zero_wr_bytes.len(), 1 + 16 + 16 + 16);
        assert_eq!(
            WalRecord::from_tagged_bytes(&zero_wr_bytes),
            Some(zero_wr.clone())
        );
        st.apply_in_memory(zero_wr, true);
        assert_eq!(st.state_merkle_root(), genesis_v1);
        assert_eq!(st.state_commitment(DigestWidth::Bits384), genesis_v2);
        assert_eq!(st.state_commitment(DigestWidth::Bits512), genesis_v3);
        st.push_work_rate_snapshot(&mut snap);
        assert!(snap.is_empty());

        // Non-zero SetWorkRate round-trips, updates incremental state_tree, and matches recompute.
        let wr = WalRecord::SetWorkRate {
            work_per_credit_micros_ema: 1_234_567,
            last_verified_work: 99_000,
            last_distributed_bits: 50_000_000,
        };
        let wr_bytes = wr.to_tagged_bytes();
        assert_eq!(wr_bytes[0], TAG_SET_WORK_RATE);
        assert_eq!(WalRecord::from_tagged_bytes(&wr_bytes), Some(wr.clone()));
        st.apply_in_memory(wr.clone(), true);
        let after_wr_v1 = st.state_merkle_root();
        let after_wr_v2 = st.state_commitment(DigestWidth::Bits384);
        let after_wr_v3 = st.state_commitment(DigestWidth::Bits512);
        assert_ne!(after_wr_v1, genesis_v1);
        assert_ne!(after_wr_v2, genesis_v2);
        assert_ne!(after_wr_v3, genesis_v3);
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), after_wr_v1);
        assert_eq!(st.state_commitment(DigestWidth::Bits384), after_wr_v2);
        assert_eq!(st.state_commitment(DigestWidth::Bits512), after_wr_v3);

        // SetForwardingPhi round-trips (exact 44-byte payload), rejects wrong lengths, and updates roots.
        let mut phi_bytes = [0u8; 44];
        for (i, b) in phi_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let phi_rec = WalRecord::SetForwardingPhi { phi_bytes };
        let phi_tagged = phi_rec.to_tagged_bytes();
        assert_eq!(phi_tagged[0], TAG_SET_FORWARDING_PHI);
        assert_eq!(phi_tagged.len(), 1 + 44);
        assert_eq!(
            WalRecord::from_tagged_bytes(&phi_tagged),
            Some(phi_rec.clone())
        );
        assert!(WalRecord::decode(TAG_SET_FORWARDING_PHI, &[0u8; 36]).is_none());
        assert!(WalRecord::decode(TAG_SET_FORWARDING_PHI, &[0u8; 43]).is_none());
        assert!(WalRecord::decode(TAG_SET_FORWARDING_PHI, &[0u8; 45]).is_none());

        st.apply_in_memory(phi_rec.clone(), true);
        let after_phi_v1 = st.state_merkle_root();
        let after_phi_v2 = st.state_commitment(DigestWidth::Bits384);
        let after_phi_v3 = st.state_commitment(DigestWidth::Bits512);
        assert_ne!(after_phi_v1, after_wr_v1);
        assert_ne!(after_phi_v2, after_wr_v2);
        assert_ne!(after_phi_v3, after_wr_v3);
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), after_phi_v1);
        assert_eq!(st.state_commitment(DigestWidth::Bits384), after_phi_v2);
        assert_eq!(st.state_commitment(DigestWidth::Bits512), after_phi_v3);

        // Snapshot records replay identically into a fresh LedgerState.
        st.push_work_rate_snapshot(&mut snap);
        st.push_forwarding_phi_snapshot(&mut snap);
        assert_eq!(snap, vec![wr, phi_rec]);

        let mut replayed = LedgerState::new();
        for rec in snap {
            replayed.apply_in_memory(rec, true);
        }
        assert_eq!(replayed.state_merkle_root(), after_phi_v1);
        assert_eq!(
            replayed.state_commitment(DigestWidth::Bits384),
            after_phi_v2
        );
        assert_eq!(
            replayed.state_commitment(DigestWidth::Bits512),
            after_phi_v3
        );

        // Resetting work rate back to all zeros removes its leaf cleanly.
        st.apply_in_memory(
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 0,
                last_verified_work: 0,
                last_distributed_bits: 0,
            },
            true,
        );
        assert!(st.work_rate_leaf().is_none());
        let reset_v1 = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), reset_v1);
    }

    #[test]
    fn wide_state_commitments_cover_mutations_invalidate_cache_and_match_on_replay() {
        let mut st = LedgerState::new();
        let mut log: Vec<WalRecord> = Vec::new();

        // Check widths and V1 equivalence on empty state.
        let c256_0 = st.state_commitment(DigestWidth::Bits256);
        let c384_0 = st.state_commitment(DigestWidth::Bits384);
        let c512_0 = st.state_commitment(DigestWidth::Bits512);
        assert_eq!(c256_0, StateCommitment::V1_256(st.state_merkle_root()));
        assert!(matches!(c384_0, StateCommitment::V2_384(_)));
        assert!(matches!(c512_0, StateCommitment::V3_512(_)));
        assert_eq!(c384_0.payload_bytes().len(), 48);
        assert_eq!(c512_0.payload_bytes().len(), 64);
        assert_eq!(
            StateCommitment::from_bytes(&c384_0.to_bytes()),
            Some(c384_0)
        );
        assert_eq!(
            StateCommitment::from_bytes(&c512_0.to_bytes()),
            Some(c512_0)
        );
        assert_ne!(&c384_0.payload_bytes()[..32], c256_0.payload_bytes());
        assert_ne!(&c512_0.payload_bytes()[..48], c384_0.payload_bytes());

        // Helper that asserts every applied record invalidates and changes V2_384 & V3_512.
        let apply_and_check = |st: &mut LedgerState, log: &mut Vec<WalRecord>, rec: WalRecord| {
            let prev_384 = st.state_commitment(DigestWidth::Bits384);
            let prev_512 = st.state_commitment(DigestWidth::Bits512);
            log.push(rec.clone());
            st.apply_in_memory(rec, true);
            let next_256 = st.state_commitment(DigestWidth::Bits256);
            let next_384 = st.state_commitment(DigestWidth::Bits384);
            let next_512 = st.state_commitment(DigestWidth::Bits512);
            assert_eq!(next_256, StateCommitment::V1_256(st.state_merkle_root()));
            assert_ne!(next_384, prev_384, "V2_384 did not change after mutation");
            assert_ne!(next_512, prev_512, "V3_512 did not change after mutation");
            // Native 384-bit and 512-bit commitments must match direct native tree computation.
            assert_eq!(
                next_384,
                StateCommitment::V2_384(st.state_commitment_true_384())
            );
            assert_eq!(
                next_512,
                StateCommitment::V3_512(st.compute_true_wide_state_commitment_512())
            );
        };

        let alice = Address::from_bytes([0x11; 32]);
        let bob = Address::from_bytes([0x22; 32]);

        // 1. Account creation
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::UpsertAccount {
                address: alice,
                public_key: test_pubkey(0x11),
                state: AccountState::new(
                    Amount::from_bits(5_000_000),
                    Amount::from_bits(1_000_000),
                ),
            },
        );

        // 2. Balance mutation on existing account
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::UpsertAccount {
                address: alice,
                public_key: test_pubkey(0x11),
                state: AccountState {
                    balance: Amount::from_bits(4_500_000),
                    nonce: 1,
                    daily_limit: Amount::from_bits(1_000_000),
                    daily_spent: Amount::from_bits(500_000),
                    current_day: 7,
                    last_touched_epoch: EpochId(0),
                    aux_commitment: Hash32::ZERO,
                },
            },
        );

        // 3. Contract (HTLC) creation
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::UpsertHtlc {
                htlc: StoredHtlc {
                    escrow_id: Hash32([0x33; 32]),
                    sender: alice,
                    recipient: bob,
                    amount: Amount::from_bits(250_000),
                    hashlock: Hash32([0x44; 32]),
                    expiry_unix: 1_900_000_000,
                    status: 0,
                    revealed_preimage: None,
                },
                account_updates: vec![(alice, Amount::from_bits(4_250_000))],
                fee_burned: Amount::from_bits(10),
            },
        );

        // 4. Token definition & asset balance
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::UpsertToken {
                tx_id: Hash32([0x55; 32]),
                asset: Some(StoredToken {
                    asset_id: Hash32([0x56; 32]),
                    issuer: alice,
                    ticker: "GOLD".to_owned(),
                    total_supply: 1_000_000,
                    decimals: 6,
                }),
                balance_updates: vec![(alice, Hash32([0x56; 32]), 1_000_000)],
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
        );

        // 5. Work-rate update
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::SetWorkRate {
                work_per_credit_micros_ema: 42_000,
                last_verified_work: 88_000,
                last_distributed_bits: 12_000_000,
            },
        );

        // 6. Forwarding-phi update
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::SetForwardingPhi {
                phi_bytes: [0xAB; 44],
            },
        );

        // 7. Epoch settlement (epoch, supply, burn, miner payout)
        apply_and_check(
            &mut st,
            &mut log,
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(9),
                minted_emission: Amount::from_bits(1_000_000),
                worker_fees: Amount::from_bits(700),
                burned_fees: Amount::from_bits(150),
                payouts: vec![(bob, Amount::from_bits(1_000_700))],
            },
        );

        let final_256 = st.state_commitment(DigestWidth::Bits256);
        let final_384 = st.state_commitment(DigestWidth::Bits384);
        let final_512 = st.state_commitment(DigestWidth::Bits512);

        // Full replay into a fresh LedgerState produces bit-identical V1_256, V2_384, and V3_512.
        let mut fresh = LedgerState::new();
        for rec in log {
            fresh.apply_in_memory(rec, true);
        }
        assert_eq!(fresh.state_commitment(DigestWidth::Bits256), final_256);
        assert_eq!(fresh.state_commitment(DigestWidth::Bits384), final_384);
        assert_eq!(fresh.state_commitment(DigestWidth::Bits512), final_512);

        // Recomputing the state tree preserves all three commitments.
        fresh.recompute_state_tree();
        assert_eq!(fresh.state_commitment(DigestWidth::Bits256), final_256);
        assert_eq!(fresh.state_commitment(DigestWidth::Bits384), final_384);
        assert_eq!(fresh.state_commitment(DigestWidth::Bits512), final_512);

        // Deferred rebuild (`update_acc = false`) updates all wide commitments once `recompute_state_tree` runs.
        let before_no_acc_384 = fresh.state_commitment(DigestWidth::Bits384);
        let before_no_acc_512 = fresh.state_commitment(DigestWidth::Bits512);
        fresh.apply_in_memory(
            WalRecord::SetForwardingPhi {
                phi_bytes: [0xCD; 44],
            },
            false,
        );
        fresh.recompute_state_tree();
        assert_ne!(
            fresh.state_commitment(DigestWidth::Bits384),
            before_no_acc_384
        );
        assert_ne!(
            fresh.state_commitment(DigestWidth::Bits512),
            before_no_acc_512
        );
    }

    #[test]
    fn epoch_state_diff_root_tracks_incremental_mutations_and_verifies_log_k_proofs() {
        let mut st = LedgerState::new();
        assert!(st.epoch_mutated_keys.is_empty());
        assert_eq!(st.compute_epoch_state_diff_root(), Hash32::ZERO);
        assert!(st.prove_state_diff_key(&Hash32([0xAA; 32])).is_none());
        assert!(!verify_state_diff_inclusion(
            &Hash32::ZERO,
            &Hash32([0xAA; 32]),
            &[]
        ));

        // 1. Single mutation -> depth-0 proof (log2(1) == 0).
        let alice = Address::from_bytes([0x11; 32]);
        let alice_pk = test_pubkey(0x11);
        let alice_state = AccountState::new(Amount::from_bits(1_000), Amount::from_bits(500));
        let alice_leaf_1 = account_leaf_hash(&alice, &alice_pk, &alice_state);
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: alice_pk,
                state: alice_state.clone(),
            },
            true,
        );
        assert_eq!(st.epoch_mutated_keys.len(), 1);
        assert!(st.epoch_mutated_keys.contains(&alice_leaf_1));
        let root_1 = st.compute_epoch_state_diff_root();
        assert_ne!(root_1, Hash32::ZERO);
        let proof_1 = st.prove_state_diff_key(&alice_leaf_1).expect("proof");
        assert_eq!(proof_1.len(), 0);
        assert!(verify_state_diff_inclusion(
            &root_1,
            &alice_leaf_1,
            &proof_1
        ));
        assert!(!verify_state_diff_inclusion(
            &root_1,
            &Hash32([0xFF; 32]),
            &proof_1
        ));

        // 2. Apply multiple distinct mutations (accounts + nullifiers + work rate) -> O(log K) proofs.
        for i in 2u8..=10u8 {
            let addr = Address::from_bytes([i; 32]);
            st.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: test_pubkey(i),
                    state: AccountState::new(Amount::from_bits(u128::from(i) * 100), Amount::ZERO),
                },
                true,
            );
        }
        // Mutating alice updates her leaf (records both removed old leaf and inserted new leaf).
        let mut alice_state_2 = alice_state;
        alice_state_2.balance = Amount::from_bits(999);
        let alice_leaf_2 = account_leaf_hash(&alice, &alice_pk, &alice_state_2);
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: alice_pk,
                state: alice_state_2,
            },
            true,
        );
        let k = st.epoch_mutated_keys.len();
        assert_eq!(k, 11); // 10 initial accounts + alice's updated leaf
        let expected_depth = k.next_power_of_two().trailing_zeros() as usize; // ceil(log2(11)) == 4
        assert_eq!(expected_depth, 4);

        let diff_root = st.compute_epoch_state_diff_root();
        assert_ne!(diff_root, root_1);
        assert!(st.epoch_mutated_keys.contains(&alice_leaf_1));
        assert!(st.epoch_mutated_keys.contains(&alice_leaf_2));

        // Every mutated key must have a valid O(log K) inclusion proof; forged keys/proofs fail.
        for key in st.epoch_mutated_keys.iter().copied().collect::<Vec<_>>() {
            let proof = st.prove_state_diff_key(&key).expect("key proof");
            assert_eq!(proof.len(), expected_depth);
            assert!(verify_state_diff_inclusion(&diff_root, &key, &proof));
            let mut flipped = proof.clone();
            flipped[0].1 = !flipped[0].1;
            assert!(!verify_state_diff_inclusion(&diff_root, &key, &flipped));
            assert!(!verify_state_diff_inclusion(
                &diff_root,
                &Hash32([0xEE; 32]),
                &proof
            ));
        }
        assert!(st.prove_state_diff_key(&Hash32([0xEE; 32])).is_none());

        // 3. `take_epoch_state_diff_root` returns the exact root and resets tracking for next epoch.
        let root_before_take = st.state_merkle_root();
        let taken = st.take_epoch_state_diff_root();
        assert_eq!(taken, diff_root);
        assert!(st.epoch_mutated_keys.is_empty());
        assert_eq!(st.compute_epoch_state_diff_root(), Hash32::ZERO);
        // Clearing epoch_mutated_keys must NEVER alter consensus `state_merkle_root()`.
        assert_eq!(st.state_merkle_root(), root_before_take);
    }

    #[test]
    fn true_native_384_commitment_detects_single_bit_mutation_and_differs_from_domain_extended() {
        let mut st = LedgerState::new();
        let empty_true_384 = st.state_commitment_true_384();
        let empty_ext_384 = st.compute_wide_state_commitment_384();
        assert_ne!(empty_true_384, empty_ext_384);
        assert!(st.verify_true_384_commitment(&empty_true_384));
        assert!(!st.verify_true_384_commitment(&empty_ext_384));

        // Insert accounts and verify true 384-bit commitment matches an externally maintained tree.
        let alice = Address::from_bytes([0x31; 32]);
        let bob = Address::from_bytes([0x32; 32]);
        let alice_pk = test_pubkey(0x31);
        let bob_pk = test_pubkey(0x32);
        let alice_s1 = AccountState::new(Amount::from_bits(1_000_000), Amount::from_bits(100_000));
        let bob_s1 = AccountState::new(Amount::from_bits(2_000_000), Amount::from_bits(200_000));
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: alice_pk,
                state: alice_s1.clone(),
            },
            true,
        );
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: bob,
                public_key: bob_pk,
                state: bob_s1,
            },
            true,
        );

        let true_384_a = st.state_commitment_true_384();
        let ext_384_a = st.compute_wide_state_commitment_384();
        assert_ne!(true_384_a, empty_true_384);
        assert_ne!(true_384_a, ext_384_a);
        assert!(st.verify_true_384_commitment(&true_384_a));

        // Flip a single bit in Alice's balance (`1_000_000` -> `1_000_001`):
        let mut alice_s2 = alice_s1;
        alice_s2.balance = Amount::from_bits(1_000_001);
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: alice_pk,
                state: alice_s2,
            },
            true,
        );
        let true_384_b = st.state_commitment_true_384();
        let ext_384_b = st.compute_wide_state_commitment_384();
        assert_ne!(true_384_b, true_384_a);
        assert_ne!(true_384_b, ext_384_b);
        assert!(st.verify_true_384_commitment(&true_384_b));
        assert!(!st.verify_true_384_commitment(&true_384_a));

        // Flipping a single bit in the expected 48-byte commitment MUST fail verification.
        let mut tampered = true_384_b;
        tampered[47] ^= 0x01;
        assert!(!st.verify_true_384_commitment(&tampered));

        // Recomputing `state_tree` preserves the exact 48-byte true 384-bit commitment.
        st.recompute_state_tree();
        assert_eq!(st.state_commitment_true_384(), true_384_b);
    }
}
