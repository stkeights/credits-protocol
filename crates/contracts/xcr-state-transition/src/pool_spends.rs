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

//! Pure deterministic shielded-pool fast-spend rules: vote digests, anchor-window checks,
//! seal pool-spend list validation, seal-ordered settlement, and anchor window maintenance
//! (`docs/CONSENSUS_PONC.md` §4.3.1).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Shielded-pool nullifier locking, vote-digest derivation, anchor-window
//!   checks, seal-list verdicts, and seal-ordered settlement govern private-spend validity; any
//!   unilateral edit forks Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_consensus::{ProtocolRules, QuorumCertificate};
use xcr_crypto::chain_domain_hash;
use xcr_primitives::{ChainDomain, EpochId, FeeSplit, Hash32, ShardId};
use xcr_stark_circuits::pool::{NoteFrontier, anchor_key, digest_bytes};
use xcr_stark_circuits::pool_tx::PoolTx;
use xcr_state::{
    LedgerState, MAX_PQ_POOL_FROZEN_ROWS, PqPoolFastState, WalRecord, pq_nullifier_key,
};
use xcr_wire_protocol::p2p::{
    MAX_SEAL_POOL_RELEASES, MAX_SEAL_POOL_SPENDS, SealPoolSpendList, SealReserves,
};
use xcr_wire_protocol::rpc::{POOL_SPEND_FROZEN, POOL_SPEND_REFUSED, POOL_SPEND_SETTLED};

use crate::pq_pool::{
    CorruptFrontier, PqPoolOverlay, RootCheck, pq_pool_weight_min_fee_bits, transact_decoded_in,
};
use crate::{Ctx, Outcome};

/// Number of recent seal note-tree roots a fast pool spend may prove against.
pub const POOL_ANCHOR_WINDOW: usize = 32;

/// Domain-separation tag for committee votes certifying a fast shielded-pool spend.
pub const POOL_SPEND_VOTE_DOMAIN: &str = "XCR.POOL.SPEND_VOTE.V1";

/// What a pool-spend vote signs: the spend's transaction id, bound to the network and its
/// genesis under [`POOL_SPEND_VOTE_DOMAIN`], so a pool-spend vote never counts as a payment vote.
#[inline]
pub fn pool_spend_vote_digest(chain: &ChainDomain, tx_id: &Hash32) -> Hash32 {
    chain_domain_hash(POOL_SPEND_VOTE_DOMAIN, chain, &[tx_id.as_bytes()])
}

/// Maximum number of pool spends one committee member may vote for in an epoch so the union of
/// every member's votes always fits one seal's list.
#[inline]
pub const fn member_vote_cap(max_committee_members: usize) -> usize {
    let denom = if max_committee_members == 0 {
        1
    } else {
        max_committee_members
    };
    MAX_SEAL_POOL_SPENDS / denom
}

/// Whether `tx` goes through the fast shielded-pool spend path: it spends notes, takes nothing
/// from an Account (deposits remain contract operations), and is not an estate sweep.
#[inline]
pub fn is_fast_spend(tx: &PoolTx) -> bool {
    !tx.nullifiers.is_empty() && tx.deposit.is_none() && tx.legacy_sweep.is_none()
}

/// A shielded-pool transaction eligible for the fast path, paired with its canonical bytes,
/// chain-bound transaction id, and ledger nullifier keys.
#[derive(Clone, Debug)]
pub struct PoolSpend {
    pub tx: PoolTx,
    /// The transaction's canonical encoded bytes.
    pub bytes: Vec<u8>,
    pub id: Hash32,
    pub nullifiers: Vec<Hash32>,
}

impl PoolSpend {
    /// Decodes a fast pool spend, refusing any transaction that does not qualify for
    /// [`is_fast_spend`] or that lists duplicate nullifiers.
    pub fn decode(chain: &ChainDomain, bytes: &[u8]) -> Option<Self> {
        let tx = PoolTx::from_bytes(bytes)?;
        if !is_fast_spend(&tx) {
            return None;
        }
        let nullifiers: Vec<Hash32> = tx
            .nullifiers
            .iter()
            .map(|nf| pq_nullifier_key(&digest_bytes(nf)))
            .collect();
        if nullifiers.len() == 2 && nullifiers[0] == nullifiers[1] {
            return None;
        }
        Some(Self {
            id: tx.tx_id(chain),
            bytes: tx.to_bytes(),
            tx,
            nullifiers,
        })
    }
}

/// The current era-scoped note-tree anchor key as `state` holds it now (`[E-05]`: uses
/// authoritative `state.pq_pool_active_era`, never `pq_pool_notes.len()`).
pub fn current_note_root(state: &LedgerState) -> Option<Hash32> {
    let frontier = if state.pq_pool_frontier.is_empty() {
        NoteFrontier::default()
    } else {
        NoteFrontier::from_bytes(&state.pq_pool_frontier)?
    };
    Some(anchor_key(state.pq_pool_active_era, &frontier.root()))
}

/// Zero-clone internal core of [`check_spend`] reading through `view`.
fn check_spend_in(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    spend: &PoolSpend,
    view: &PqPoolOverlay<'_>,
    min_fee_bits: u128,
    anchors: &[Hash32],
    verify_proof: bool,
) -> Result<(), &'static str> {
    if view.base.is_pq_pool_sunset() {
        return Err("shielded pool is sunset; fast RPO spends are frozen");
    }
    if view.has_nullifier(&spend.id) {
        return Err("pool spend already recorded");
    }
    if spend.tx.asset_id != Hash32::ZERO {
        return Err("non-native shielded asset_id is rejected by the native XCR turnstile");
    }
    if spend.tx.pool_shard_id != expected_shard_id {
        return Err("pool_shard_id mismatch for this shard");
    }
    if view.base.is_era_compacted(spend.tx.era) {
        return Err("cannot spend directly from a compacted era; use SubmitEraMigrationRevival");
    }
    if !is_fast_spend(&spend.tx) {
        return Err("not a pool spend: deposits and legacy sweeps are contract operations");
    }
    let required_fee_bits = pq_pool_weight_min_fee_bits(spend.bytes.len(), min_fee_bits);
    if u128::from(spend.tx.fee) < required_fee_bits {
        return Err("fee below the weight-scaled minimum");
    }
    let value_balance = spend.tx.value_balance().ok_or("amounts out of range")?;
    if value_balance > 0 && view.pq_pool_balance().bits() < (value_balance as u128) {
        return Err("turnstile: the pool doesn't hold that much");
    }
    let key = anchor_key(spend.tx.era, &spend.tx.root);
    let anchor_ok = anchors.contains(&key)
        || (view.is_frozen_root(&key) && !view.base.is_era_compacted(spend.tx.era));
    if !anchor_ok {
        return Err("the root it proves against is not a recent seal's (stale or unknown anchor)");
    }
    for nf in &spend.nullifiers {
        if view.has_nullifier(nf) {
            return Err("double spend: nullifier already used");
        }
        if view.pq_pool_fast().is_frozen(nf) {
            return Err("nullifier frozen: its owner signed two competing spends");
        }
    }
    if let Some(w) = &spend.tx.withdrawal
        && !view.account_exists(&w.to)
        && view.archived_stub(&w.to).is_none()
    {
        return Err("withdrawal recipient Pocket not found");
    }
    if verify_proof
        && spend
            .tx
            .verify_proof_for_suite_policy(chain, allow_legacy_pool_suite(chain))
            .is_err()
    {
        return Err("invalid spend proof");
    }
    Ok(())
}

/// Returns `true` iff legacy SHA-256 pool proof suite `0x01` is acceptable on `chain`: never on
/// Mainnet, which requires PQ-128 suite `0x02` for every shielded-pool proof (`B-01`).
#[inline]
#[must_use]
pub fn allow_legacy_pool_suite(chain: &ChainDomain) -> bool {
    *chain != xcr_consensus::NetworkProfile::Mainnet.chain_domain()
}

/// Effective live minimum fee (in bits, per weight unit) for shielded-pool spends (`B-07`): the
/// stepped `shielded_pool` lane base fee floored at
/// [`xcr_primitives::ELASTIC_FEE_FLOOR_BITS`] whenever `elastic_fee_rooms` is active, otherwise
/// `rules.min_base_fee_bits`. Validators MUST vote and seals MUST apply against this same floor.
#[must_use]
pub fn effective_shielded_pool_min_fee_bits(state: &LedgerState, rules: &ProtocolRules) -> u128 {
    if rules.elastic_fee_rooms {
        state
            .lane_fee_market
            .map_or(xcr_primitives::ELASTIC_FEE_FLOOR_BITS, |m| {
                m.shielded_pool_base_fee_bits
            })
            .max(xcr_primitives::ELASTIC_FEE_FLOOR_BITS)
    } else {
        rules.min_base_fee_bits
    }
}

/// Pure deterministic checks on a fast pool spend against `state` and recent seal `anchors`:
/// not already recorded, fast-spend shape, minimum fee, turnstile solvency, anchor membership,
/// unspent and non-frozen nullifiers, withdrawal Account existence, and (when `verify_proof` is
/// set) STARK proof verification.
pub fn check_spend(
    chain: &ChainDomain,
    spend: &PoolSpend,
    state: &LedgerState,
    min_fee_bits: u128,
    anchors: &[Hash32],
    verify_proof: bool,
) -> Result<(), &'static str> {
    check_spend_on_shard(chain, 0, spend, state, min_fee_bits, anchors, verify_proof)
}

/// Like [`check_spend`], validating `spend.tx.pool_shard_id == expected_shard_id`.
#[allow(clippy::too_many_arguments)]
pub fn check_spend_on_shard(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    spend: &PoolSpend,
    state: &LedgerState,
    min_fee_bits: u128,
    anchors: &[Hash32],
    verify_proof: bool,
) -> Result<(), &'static str> {
    let view = PqPoolOverlay::new(state);
    check_spend_in(
        chain,
        expected_shard_id,
        spend,
        &view,
        min_fee_bits,
        anchors,
        verify_proof,
    )
}

/// Whether `cert` releases the frozen `spend`: every one of its nullifiers is frozen with
/// `spend.id` among the competitors, in the exact epoch `cert` was signed for.
pub fn is_releasable(spend: &PoolSpend, cert: &QuorumCertificate, fast: &PqPoolFastState) -> bool {
    spend.nullifiers.iter().all(|nf| {
        fast.frozen_candidates(nf)
            .is_some_and(|(epoch, candidates)| {
                epoch == cert.epoch && candidates.contains(&spend.id)
            })
    })
}

/// Pure rule deciding whether a committee member may vote for `spend` in `epoch`, given its
/// recorded votes `(votes_epoch, my_votes, seal_began)` and per-epoch vote `cap`.
pub fn may_vote_pool_spend(
    votes_epoch: EpochId,
    my_votes: &BTreeMap<Hash32, Vec<Hash32>>,
    seal_began: bool,
    epoch: EpochId,
    spend: &PoolSpend,
    cap: usize,
) -> Result<(), &'static str> {
    let empty = BTreeMap::new();
    let (votes, began) = if votes_epoch == epoch {
        (my_votes, seal_began)
    } else {
        (&empty, false)
    };
    if votes.contains_key(&spend.id) {
        return if began {
            Err("this epoch's seal vote has begun; send again in the next epoch")
        } else {
            Ok(())
        };
    }
    if began {
        return Err("this epoch's seal vote has begun; send again in the next epoch");
    }
    if votes.len() >= cap {
        return Err("this member has voted for as many pool spends as an epoch allows");
    }
    for nullifiers in votes.values() {
        if nullifiers.iter().any(|nf| spend.nullifiers.contains(nf)) {
            return Err("a nullifier is locked to another spend");
        }
    }
    Ok(())
}

/// A committee member's verdict on a seal's [`SealPoolSpendList`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListVerdict {
    /// The member may vote for the seal.
    Fine,
    /// The member lacks these transactions or certificates and must fetch them before voting.
    Missing(Vec<Hash32>),
    /// The member must refuse the seal.
    Refused(&'static str),
}

/// A committee member's full verdict on a proposed seal's pool-spend commitment
/// (`SealReserves::pool` + optional [`SealPoolSpendList`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealPoolSpendVerdict {
    /// The seal's pool-spend commitment is valid and complete; the member may vote for it.
    Fine,
    /// The seal commits to a pool-spend list digest that this node has not yet received.
    MissingList(Hash32),
    /// This node holds the list, but lacks these spend transactions or release certificates.
    MissingSpends(Vec<Hash32>),
    /// The seal's pool-spend list violates consensus rules and must be refused.
    Refused(&'static str),
}

/// Builds the canonical [`SealPoolSpendList`] a proposer includes in a seal for `epoch`:
/// eligible held spends ranked by `(own votes, certified, other)` up to [`MAX_SEAL_POOL_SPENDS`],
/// plus releasable frozen spends up to [`MAX_SEAL_POOL_RELEASES`], both sorted by `Hash32`.
#[allow(clippy::too_many_arguments)]
pub fn build_seal_pool_spend_list<'a>(
    chain: &ChainDomain,
    epoch: EpochId,
    state: &LedgerState,
    min_fee_bits: u128,
    votes_epoch: EpochId,
    my_votes: &BTreeMap<Hash32, Vec<Hash32>>,
    held: impl IntoIterator<Item = &'a PoolSpend>,
    certs: &BTreeMap<Hash32, QuorumCertificate>,
    lookup_held: impl Fn(&Hash32) -> Option<&'a PoolSpend>,
) -> SealPoolSpendList {
    let anchors = &state.pq_pool_fast.anchors;
    let mine = |id: &Hash32| votes_epoch == epoch && my_votes.contains_key(id);
    let mut ranked: Vec<(u8, Hash32)> = held
        .into_iter()
        .filter(|spend| check_spend(chain, spend, state, min_fee_bits, anchors, false).is_ok())
        .map(|spend| {
            let rank = if mine(&spend.id) {
                0
            } else if certs.contains_key(&spend.id) {
                1
            } else {
                2
            };
            (rank, spend.id)
        })
        .collect();
    ranked.sort();
    let mut spends: Vec<Hash32> = ranked
        .into_iter()
        .take(MAX_SEAL_POOL_SPENDS)
        .map(|(_, id)| id)
        .collect();
    spends.sort();
    let mut releases: Vec<Hash32> = certs
        .iter()
        .filter(|(id, cert)| {
            lookup_held(id).is_some_and(|spend| is_releasable(spend, cert, &state.pq_pool_fast))
        })
        .map(|(id, _)| *id)
        .take(MAX_SEAL_POOL_RELEASES)
        .collect();
    releases.sort();
    SealPoolSpendList { spends, releases }
}

/// Pure member verdict on `list` for `seal_epoch`: it must be well-formed, name every spend the
/// member voted for in `seal_epoch`, and every listed spend / release certificate must be held
/// and valid against `frozen`.
#[allow(clippy::too_many_arguments)]
pub fn judge_pool_spend_list<'a>(
    votes_epoch: EpochId,
    my_votes: &BTreeMap<Hash32, Vec<Hash32>>,
    seal_epoch: EpochId,
    list: &SealPoolSpendList,
    frozen: &PqPoolFastState,
    lookup_held: impl Fn(&Hash32) -> Option<&'a PoolSpend>,
    lookup_cert: impl Fn(&Hash32) -> Option<&'a QuorumCertificate>,
) -> ListVerdict {
    if !list.is_well_formed() {
        return ListVerdict::Refused("malformed pool-spend list");
    }
    if votes_epoch == seal_epoch {
        for id in my_votes.keys() {
            if list.spends.binary_search(id).is_err() && list.releases.binary_search(id).is_err() {
                return ListVerdict::Refused(
                    "the seal leaves out a pool spend this member voted for",
                );
            }
        }
    }
    let mut missing: Vec<Hash32> = list
        .spends
        .iter()
        .chain(&list.releases)
        .filter(|id| lookup_held(id).is_none())
        .copied()
        .collect();
    for id in &list.releases {
        match (lookup_held(id), lookup_cert(id)) {
            (Some(spend), Some(cert)) => {
                if !is_releasable(spend, cert, frozen) {
                    return ListVerdict::Refused("a release has no certificate from its epoch");
                }
            }
            (Some(_), None) => missing.push(*id),
            (None, _) => {}
        }
    }
    if missing.is_empty() {
        ListVerdict::Fine
    } else {
        missing.sort();
        missing.dedup();
        ListVerdict::Missing(missing)
    }
}

/// Pure verdict on a proposed seal's `reserves.pool` commitment (`docs/CONSENSUS_PONC.md` §4.3.1).
///
/// When `reserves.pool` is `Some(named)`, `list` must be the [`SealPoolSpendList`] matching
/// `named.digest` (if held); when `reserves.pool` is `None`, an empty list is judged against
/// `my_votes`.
#[allow(clippy::too_many_arguments)]
pub fn judge_seal_pool_spends<'a>(
    fast_pool_spends_enabled: bool,
    reserves: &SealReserves,
    list: Option<&SealPoolSpendList>,
    votes_epoch: EpochId,
    my_votes: &BTreeMap<Hash32, Vec<Hash32>>,
    seal_epoch: EpochId,
    frozen: &PqPoolFastState,
    lookup_held: impl Fn(&Hash32) -> Option<&'a PoolSpend>,
    lookup_cert: impl Fn(&Hash32) -> Option<&'a QuorumCertificate>,
) -> SealPoolSpendVerdict {
    if !fast_pool_spends_enabled {
        return if reserves.pool.is_some() {
            SealPoolSpendVerdict::Refused("fast pool spends are not enabled in this epoch")
        } else {
            SealPoolSpendVerdict::Fine
        };
    }
    let empty_list = SealPoolSpendList::default();
    let effective_list = match reserves.pool {
        None => &empty_list,
        Some(named) => match list {
            Some(l) if l.digest() == named.digest => l,
            _ => return SealPoolSpendVerdict::MissingList(named.digest),
        },
    };
    match judge_pool_spend_list(
        votes_epoch,
        my_votes,
        seal_epoch,
        effective_list,
        frozen,
        lookup_held,
        lookup_cert,
    ) {
        ListVerdict::Fine => SealPoolSpendVerdict::Fine,
        ListVerdict::Missing(ids) => SealPoolSpendVerdict::MissingSpends(ids),
        ListVerdict::Refused(why) => SealPoolSpendVerdict::Refused(why),
    }
}

/// Per-spend settlement outcomes `(tx_id, POOL_SPEND_*)` produced when applying a seal's pool
/// spends.
pub type PoolSpendOutcomes = Vec<(Hash32, u8)>;

/// Pure deterministic result of applying a decided seal's [`SealPoolSpendList`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedSealPoolSpends {
    /// Ordered WAL records to append to the ledger.
    pub records: Vec<WalRecord>,
    /// Fee splits collected across settled pool spends.
    pub fees: Vec<FeeSplit>,
    /// Status outcome `(tx_id, POOL_SPEND_SETTLED | POOL_SPEND_FROZEN | POOL_SPEND_REFUSED)` for
    /// each listed release and spend.
    pub outcomes: PoolSpendOutcomes,
}

/// Returns the effective [`ProtocolRules`] for applying sealed pool spends at an epoch
/// (`elastic_fee_rooms` lowers `min_base_fee_bits` to `1` for already-sealed spends).
#[inline]
pub const fn effective_sealed_pool_rules(rules: &ProtocolRules) -> ProtocolRules {
    crate::sealed_execution_rules(rules)
}

/// Applies the pool spends a decided seal for `epoch` lists using a zero-clone `PqPoolOverlay`
/// over `state`: releases first, then each listed spend in order checked against the pre-seal
/// `anchors`. Competing valid spends that share any nullifier are not applied; instead their
/// nullifiers are frozen in [`PqPoolFastState`].
pub fn apply_sealed_pool_spends(
    chain: &ChainDomain,
    epoch: EpochId,
    list: &SealPoolSpendList,
    lookup: &dyn Fn(&Hash32) -> Option<PoolSpend>,
    state: &LedgerState,
    rules: &ProtocolRules,
) -> Result<AppliedSealPoolSpends, CorruptFrontier> {
    apply_sealed_pool_spends_on_shard(chain, 0, epoch, list, lookup, state, rules)
}

/// Like [`apply_sealed_pool_spends`], enforcing explicit shard routing (`expected_shard_id`).
pub fn apply_sealed_pool_spends_on_shard(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    epoch: EpochId,
    list: &SealPoolSpendList,
    lookup: &dyn Fn(&Hash32) -> Option<PoolSpend>,
    state: &LedgerState,
    rules: &ProtocolRules,
) -> Result<AppliedSealPoolSpends, CorruptFrontier> {
    let ctx = Ctx::for_sealed_execution(rules, 0);
    let min_fee_bits = effective_shielded_pool_min_fee_bits(state, rules);
    let mut overlay = PqPoolOverlay::new(state);
    let mut records = Vec::new();
    let mut fees = Vec::new();
    let mut outcomes = Vec::new();
    let anchors = state.pq_pool_fast.anchors.clone();
    let mut fast = state.pq_pool_fast.clone();

    // 1. Releases: evaluate `transact_decoded_in` against a candidate thawed overlay FIRST, and
    //    commit the thaw `WalRecord` ONLY after `transact_decoded_in` returns `Outcome::Write`
    //    (`08 HIGH-01`), so a failing release NEVER prematurely unfreezes frozen nullifiers.
    for id in &list.releases {
        let Some(spend) = lookup(id) else {
            outcomes.push((*id, POOL_SPEND_REFUSED));
            continue;
        };
        let candidate = spend.nullifiers.iter().all(|nf| {
            fast.frozen_candidates(nf)
                .is_some_and(|(_, candidates)| candidates.contains(id))
        });
        if !candidate
            || spend
                .tx
                .verify_proof_for_suite_policy(chain, allow_legacy_pool_suite(chain))
                .is_err()
        {
            outcomes.push((*id, POOL_SPEND_REFUSED));
            continue;
        }
        let mut candidate_fast = fast.clone();
        // `DA-P4-LOW-01`: Purge both rows matching `spend.nullifiers` AND every other frozen row
        // belonging to conflicting `dead_spend_ids` (which can never execute once their shared
        // nullifier is spent).
        let dead_spend_ids: BTreeSet<Hash32> = candidate_fast
            .frozen
            .iter()
            .filter(|(nf, _, _)| spend.nullifiers.contains(nf))
            .map(|(_, _, sid)| *sid)
            .collect();
        candidate_fast
            .frozen
            .retain(|(nf, _, sid)| !spend.nullifiers.contains(nf) && !dead_spend_ids.contains(sid));
        let thaw_rec = candidate_fast.to_record();
        let mut candidate_overlay = overlay.clone();
        candidate_overlay.apply_record(&thaw_rec);

        let transacted = transact_decoded_in(
            chain,
            expected_shard_id,
            &spend.tx,
            spend.bytes.len(),
            &candidate_overlay,
            &ctx,
            RootCheck::AnyKnown,
            true,
        )?;
        match transacted.outcome {
            Outcome::Write(change) => {
                fast = candidate_fast;
                overlay.apply_record(&thaw_rec);
                records.push(thaw_rec);
                fees.extend(change.fees);
                for rec in change.records {
                    overlay.apply_record(&rec);
                    records.push(rec);
                }
                outcomes.push((*id, POOL_SPEND_SETTLED));
            }
            Outcome::Answer(_) => {
                outcomes.push((*id, POOL_SPEND_REFUSED));
            }
        }
    }

    // 2. Collect listed spends that pass every check against the overlay pre-seal ledger.
    let mut valid: Vec<PoolSpend> = Vec::with_capacity(list.spends.len());
    for id in &list.spends {
        match lookup(id) {
            Some(spend)
                if check_spend_in(
                    chain,
                    expected_shard_id,
                    &spend,
                    &overlay,
                    min_fee_bits,
                    &anchors,
                    true,
                )
                .is_ok() =>
            {
                valid.push(spend);
            }
            _ => outcomes.push((*id, POOL_SPEND_REFUSED)),
        }
    }

    let mut uses: BTreeMap<Hash32, usize> = BTreeMap::new();
    for spend in &valid {
        for nf in &spend.nullifiers {
            *uses.entry(*nf).or_default() += 1;
        }
    }

    // `08 HIGH-01`: NEVER evict existing frozen double-spend nullifiers via ascending sort +
    // `truncate(MAX_PQ_POOL_FROZEN_ROWS)`. Track existing rows and admit new freeze rows ONLY
    // while total capacity fits within `MAX_PQ_POOL_FROZEN_ROWS`; reject additional freeze
    // insertions once full so certified fast-finality freezes can never be silently unfrozen.
    let mut existing_frozen: BTreeSet<(Hash32, EpochId, Hash32)> =
        fast.frozen.iter().copied().collect();
    let mut frozen_dirty = false;
    for spend in &valid {
        if spend
            .nullifiers
            .iter()
            .any(|nf| uses.get(nf).copied().unwrap_or(0) > 1)
        {
            let pending_rows: Vec<(Hash32, EpochId, Hash32)> = spend
                .nullifiers
                .iter()
                .map(|nf| (*nf, epoch, spend.id))
                .filter(|row| !existing_frozen.contains(row))
                .collect();
            if fast.frozen.len().saturating_add(pending_rows.len()) > MAX_PQ_POOL_FROZEN_ROWS {
                outcomes.push((spend.id, POOL_SPEND_REFUSED));
                continue;
            }
            for row in pending_rows {
                if existing_frozen.insert(row) {
                    fast.frozen.push(row);
                    frozen_dirty = true;
                }
            }
            outcomes.push((spend.id, POOL_SPEND_FROZEN));
            continue;
        }
        let transacted = transact_decoded_in(
            chain,
            expected_shard_id,
            &spend.tx,
            spend.bytes.len(),
            &overlay,
            &ctx,
            RootCheck::Anchors(&anchors),
            true,
        )?;
        match transacted.outcome {
            Outcome::Write(change) => {
                // `DA-P4-LOW-01`: If any previously frozen row references a nullifier spent by
                // this executing spend, purge both that nullifier and every other frozen row
                // belonging to the now-dead conflicting spend IDs.
                if fast
                    .frozen
                    .iter()
                    .any(|(nf, _, _)| spend.nullifiers.contains(nf))
                {
                    let dead_spend_ids: BTreeSet<Hash32> = fast
                        .frozen
                        .iter()
                        .filter(|(nf, _, _)| spend.nullifiers.contains(nf))
                        .map(|(_, _, sid)| *sid)
                        .collect();
                    fast.frozen.retain(|(nf, _, sid)| {
                        !spend.nullifiers.contains(nf) && !dead_spend_ids.contains(sid)
                    });
                    existing_frozen.retain(|(nf, _, sid)| {
                        !spend.nullifiers.contains(nf) && !dead_spend_ids.contains(sid)
                    });
                    frozen_dirty = true;
                }
                fees.extend(change.fees);
                for rec in change.records {
                    overlay.apply_record(&rec);
                    records.push(rec);
                }
                outcomes.push((spend.id, POOL_SPEND_SETTLED));
            }
            Outcome::Answer(_) => {
                outcomes.push((spend.id, POOL_SPEND_REFUSED));
            }
        }
    }

    if frozen_dirty {
        fast.frozen.sort();
        fast.frozen.dedup();
    }
    if fast != *overlay.pq_pool_fast() {
        records.push(fast.to_record());
    }

    Ok(AppliedSealPoolSpends {
        records,
        fees,
        outcomes,
    })
}

/// Builds the [`WalRecord`] recording the current note-tree root as the newest seal anchor and
/// trimming the anchor list to [`POOL_ANCHOR_WINDOW`].
pub fn record_seal_anchor(state: &LedgerState) -> Result<WalRecord, CorruptFrontier> {
    let root = current_note_root(state).ok_or(CorruptFrontier)?;
    let mut fast = state.pq_pool_fast.clone();
    fast.anchors.push(root);
    let excess = fast.anchors.len().saturating_sub(POOL_ANCHOR_WINDOW);
    fast.anchors.drain(..excess);
    Ok(fast.to_record())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_primitives::Amount;
    use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note};
    use xcr_stark_circuits::pool_air::SpendInput;
    use xcr_stark_circuits::pool_tx::{build_pool_tx, note_bytes};

    fn test_chain() -> ChainDomain {
        NetworkProfile::LocalDevnet.chain_domain()
    }

    fn seed_note_in_state(
        state: &mut LedgerState,
        owner: &SpendingKey,
        value: u64,
        seed: [u8; 32],
    ) -> (NoteTree, xcr_stark_circuits::pool::Note, u32) {
        let (note, enc) = create_note(&owner.address(), value, b"", &seed).unwrap();
        let mut tree = NoteTree::new();
        let pos = tree.append(enc.cm).unwrap() as u32;
        let mut frontier = NoteFrontier::default();
        frontier.append(enc.cm).unwrap();
        let root_key = anchor_key(0, &frontier.root());
        state.apply_snapshot_record(
            WalRecord::SnapshotPqPool {
                nullifiers: Vec::new(),
                notes: vec![note_bytes(&enc)],
                roots: vec![root_key],
                frontier: frontier.to_bytes(),
                pool_balance: Amount::from_bits(u128::from(value)),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(u128::from(value)),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            true,
        );
        let anchor_rec = record_seal_anchor(state).unwrap();
        state.apply_in_memory(anchor_rec, true);
        (tree, note, pos)
    }

    #[test]
    fn vote_digest_anchor_window_and_vote_cap_match_spec() {
        let chain = test_chain();
        let id = Hash32([0xab; 32]);
        assert_eq!(
            pool_spend_vote_digest(&chain, &id),
            chain_domain_hash("XCR.POOL.SPEND_VOTE.V1", &chain, &[id.as_bytes()])
        );
        assert_eq!(POOL_ANCHOR_WINDOW, 32);
        assert_eq!(member_vote_cap(0), MAX_SEAL_POOL_SPENDS);
        assert_eq!(member_vote_cap(32), MAX_SEAL_POOL_SPENDS / 32);

        let mut state = LedgerState::new();
        for _ in 0..(POOL_ANCHOR_WINDOW + 5) {
            let rec = record_seal_anchor(&state).unwrap();
            state.apply_in_memory(rec, false);
        }
        assert_eq!(state.pq_pool_fast.anchors.len(), POOL_ANCHOR_WINDOW);
    }

    #[test]
    fn competing_sealed_spends_freeze_nullifier_and_single_spend_settles() {
        let chain = test_chain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(1));
        // Weight-scaled fee for a ~100 KB STARK shielded spend (`08 HIGH-01` / `08 HIGH-09`).
        let fee = pq_pool_weight_min_fee_bits(160 * 1024, rules.min_base_fee_bits) as u64;
        let value = fee.saturating_mul(10);
        let alice = SpendingKey::from_seed(&[0x31; 32]);
        let mut state = LedgerState::new();
        let (tree, note, pos) = seed_note_in_state(&mut state, &alice, value, [0x32; 32]);

        let make_spend = |seed: u8| {
            let input = SpendInput {
                note: note.clone(),
                position: pos,
                path: tree.path(u64::from(pos)).unwrap(),
                ask: alice.ask,
                nk: alice.nk,
            };
            let out = create_note(&alice.address(), value - fee, b"", &[seed; 32]).unwrap();
            let tx = build_pool_tx(
                &chain,
                tree.root(),
                &[input],
                &[out],
                fee,
                None,
                None,
                [seed; 32],
            )
            .unwrap();
            PoolSpend::decode(&chain, &tx.to_bytes()).unwrap()
        };

        let s1 = make_spend(0x41);
        let s2 = make_spend(0x42);
        assert!(is_fast_spend(&s1.tx));
        assert_eq!(
            check_spend(
                &chain,
                &s1,
                &state,
                rules.min_base_fee_bits,
                &state.pq_pool_fast.anchors,
                true
            ),
            Ok(())
        );

        // Judge seal pool spends with missing spend & missing list checks.
        let mut list = SealPoolSpendList {
            spends: vec![s1.id, s2.id],
            releases: Vec::new(),
        };
        list.spends.sort();
        let reserves = SealReserves {
            pool: list.reference(),
            ..SealReserves::default()
        };
        assert_eq!(
            judge_seal_pool_spends(
                true,
                &reserves,
                None,
                EpochId(1),
                &BTreeMap::new(),
                EpochId(1),
                &state.pq_pool_fast,
                |_| None,
                |_| None,
            ),
            SealPoolSpendVerdict::MissingList(list.digest())
        );

        let held = BTreeMap::from([(s1.id, s1.clone()), (s2.id, s2.clone())]);
        assert_eq!(
            judge_seal_pool_spends(
                true,
                &reserves,
                Some(&list),
                EpochId(1),
                &BTreeMap::new(),
                EpochId(1),
                &state.pq_pool_fast,
                |id| held.get(id),
                |_| None,
            ),
            SealPoolSpendVerdict::Fine
        );

        // Applying both competing spends freezes the shared nullifier.
        let competing = apply_sealed_pool_spends(
            &chain,
            EpochId(1),
            &list,
            &|id| held.get(id).cloned(),
            &state,
            rules,
        )
        .unwrap();
        assert_eq!(
            competing.outcomes,
            vec![
                (list.spends[0], POOL_SPEND_FROZEN),
                (list.spends[1], POOL_SPEND_FROZEN),
            ]
        );
        assert_eq!(competing.records.len(), 1);

        // Thawing and settling a frozen spend via `list.releases` using the zero-clone overlay
        // matches full-clone settlement bit-for-bit.
        let mut frozen_state = state.clone();
        for rec in &competing.records {
            frozen_state.apply_in_memory(rec.clone(), true);
        }
        assert!(!frozen_state.pq_pool_fast.frozen.is_empty());
        let release_list = SealPoolSpendList {
            spends: Vec::new(),
            releases: vec![s1.id],
        };
        let released = apply_sealed_pool_spends(
            &chain,
            EpochId(2),
            &release_list,
            &|id| held.get(id).cloned(),
            &frozen_state,
            rules,
        )
        .unwrap();
        assert_eq!(released.outcomes, vec![(s1.id, POOL_SPEND_SETTLED)]);
        assert_eq!(released.fees.len(), 1);
        for rec in released.records {
            frozen_state.apply_in_memory(rec, true);
        }
        assert!(frozen_state.pq_pool_fast.frozen.is_empty());
        assert!(frozen_state.spent_nullifiers.contains(&s1.id));

        // Applying only s1 settles it cleanly.
        let single_list = SealPoolSpendList {
            spends: vec![s1.id],
            releases: Vec::new(),
        };
        let settled = apply_sealed_pool_spends(
            &chain,
            EpochId(1),
            &single_list,
            &|id| held.get(id).cloned(),
            &state,
            rules,
        )
        .unwrap();
        assert_eq!(settled.outcomes, vec![(s1.id, POOL_SPEND_SETTLED)]);
        assert_eq!(settled.fees.len(), 1);
        for rec in settled.records {
            state.apply_in_memory(rec, true);
        }
        assert!(state.spent_nullifiers.contains(&s1.id));
    }

    #[test]
    fn zero_clone_apply_sealed_pool_spends_accumulates_same_recipient_withdrawals_and_respects_elastic_floor()
     {
        use crate::pq_pool::transact_decoded;
        use xcr_crypto::{Keypair, SignatureScheme};
        use xcr_primitives::AccountState;
        use xcr_stark_circuits::pool_tx::Withdrawal;

        let chain = test_chain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut rules = *schedule.rules_at(EpochId(1));
        rules.min_base_fee_bits = xcr_primitives::ELASTIC_FEE_FLOOR_BITS * 10;
        rules.elastic_fee_rooms = true;

        let alice = SpendingKey::from_seed(&[0x51; 32]);
        let recipient_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let recipient = recipient_kp.address();

        // Seed two independent notes in the pool so two spends in one seal both withdraw to
        // `recipient` (verifying overlay accumulates balances rather than overwriting!).
        // Under elastic_fee_rooms = true, base_min_fee = ELASTIC_FEE_FLOOR_BITS; refused when
        // elastic_fee_rooms = false (base_min_fee = 10x ELASTIC_FEE_FLOOR_BITS).
        let fee =
            pq_pool_weight_min_fee_bits(160 * 1024, xcr_primitives::ELASTIC_FEE_FLOOR_BITS) as u64;
        let withdraw_amt = 200u64;
        let note_val = withdraw_amt + fee + 500;
        let (n1, e1) = create_note(&alice.address(), note_val, b"", &[0x11; 32]).unwrap();
        let (n2, e2) = create_note(&alice.address(), note_val, b"", &[0x12; 32]).unwrap();
        let mut tree = NoteTree::new();
        let p1 = tree.append(e1.cm).unwrap() as u32;
        let p2 = tree.append(e2.cm).unwrap() as u32;
        let mut frontier = NoteFrontier::default();
        frontier.append(e1.cm).unwrap();
        frontier.append(e2.cm).unwrap();
        let root_key = anchor_key(0, &frontier.root());

        let mut state = LedgerState::new();
        state.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(u128::from(note_val * 2) + 1_000),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: recipient,
                public_key: recipient_kp.public_key(),
                state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(100_000)),
            },
            true,
        );
        state.apply_snapshot_record(
            WalRecord::SnapshotPqPool {
                nullifiers: Vec::new(),
                notes: vec![note_bytes(&e1), note_bytes(&e2)],
                roots: vec![root_key],
                frontier: frontier.to_bytes(),
                pool_balance: Amount::from_bits(u128::from(note_val * 2)),
            },
            true,
        );
        let anchor_rec = record_seal_anchor(&state).unwrap();
        state.apply_in_memory(anchor_rec, true);

        let make_withdraw = |note: &xcr_stark_circuits::pool::Note, pos: u32, seed: u8| {
            let input = SpendInput {
                note: note.clone(),
                position: pos,
                path: tree.path(u64::from(pos)).unwrap(),
                ask: alice.ask,
                nk: alice.nk,
            };
            let change = create_note(
                &alice.address(),
                note_val - withdraw_amt - fee,
                b"",
                &[seed; 32],
            )
            .unwrap();
            let tx = build_pool_tx(
                &chain,
                tree.root(),
                &[input],
                &[change],
                fee,
                None,
                Some(Withdrawal {
                    to: recipient,
                    amount: withdraw_amt,
                }),
                [seed; 32],
            )
            .unwrap();
            PoolSpend::decode(&chain, &tx.to_bytes()).unwrap()
        };
        let s1 = make_withdraw(&n1, p1, 0x71);
        let s2 = make_withdraw(&n2, p2, 0x72);
        let held = BTreeMap::from([(s1.id, s1.clone()), (s2.id, s2.clone())]);
        let mut list = SealPoolSpendList {
            spends: vec![s1.id, s2.id],
            releases: Vec::new(),
        };
        list.spends.sort();

        // When elastic_fee_rooms = false and min_base_fee_bits = 10, 1-bit spends are refused.
        let mut non_elastic = rules;
        non_elastic.elastic_fee_rooms = false;
        let refused = apply_sealed_pool_spends(
            &chain,
            EpochId(2),
            &list,
            &|id| held.get(id).cloned(),
            &state,
            &non_elastic,
        )
        .unwrap();
        assert_eq!(
            refused.outcomes,
            vec![
                (list.spends[0], POOL_SPEND_REFUSED),
                (list.spends[1], POOL_SPEND_REFUSED),
            ]
        );
        assert!(refused.records.is_empty());

        // When elastic_fee_rooms = true, raw `rules` (min_base_fee_bits = 10) settles both spends
        // cleanly via Ctx::for_sealed_execution, accumulating recipient's balance 1000 -> 1200 -> 1400!
        let zero_clone = apply_sealed_pool_spends(
            &chain,
            EpochId(2),
            &list,
            &|id| held.get(id).cloned(),
            &state,
            &rules,
        )
        .unwrap();
        assert_eq!(
            zero_clone.outcomes,
            vec![
                (list.spends[0], POOL_SPEND_SETTLED),
                (list.spends[1], POOL_SPEND_SETTLED),
            ]
        );

        // Full-clone reference applying each spend in order via `transact_decoded`.
        let mut ref_staged = state.clone();
        let ref_ctx = Ctx::for_sealed_execution(&rules, 0);
        let anchors = state.pq_pool_fast.anchors.clone();
        let mut ref_records = Vec::new();
        let mut ref_fees = Vec::new();
        for id in &list.spends {
            let sp = &held[id];
            let tr = transact_decoded(
                &chain,
                &sp.tx,
                &ref_staged,
                &ref_ctx,
                RootCheck::Anchors(&anchors),
                true,
            )
            .unwrap();
            let Outcome::Write(ch) = tr.outcome else {
                panic!("reference spend should settle");
            };
            ref_fees.extend(ch.fees);
            for r in ch.records {
                ref_staged.apply_in_memory(r.clone(), false);
                ref_records.push(r);
            }
        }
        assert_eq!(zero_clone.records, ref_records);
        assert_eq!(zero_clone.fees, ref_fees);

        let mut apply_zero = state.clone();
        for rec in zero_clone.records {
            apply_zero.apply_in_memory(rec, true);
        }
        let mut apply_ref = state;
        for rec in ref_records {
            apply_ref.apply_in_memory(rec, true);
        }
        assert_eq!(
            apply_zero.state_merkle_root(),
            apply_ref.state_merkle_root()
        );
        assert_eq!(
            apply_zero.accounts[&recipient].state.balance,
            Amount::from_bits(1_400)
        );
        assert_eq!(
            apply_zero.pq_pool_balance,
            Amount::from_bits(u128::from(note_val * 2 - withdraw_amt * 2 - fee * 2))
        );
    }

    #[test]
    fn high01_never_evicts_frozen_nullifiers_does_not_prematurely_thaw_and_enforces_weight_fee() {
        let chain = test_chain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(1));
        let weight_fee = pq_pool_weight_min_fee_bits(160 * 1024, rules.min_base_fee_bits) as u64;
        let value = weight_fee.saturating_mul(10);
        let alice = SpendingKey::from_seed(&[0x91; 32]);
        let mut state = LedgerState::new();
        let (tree, note, pos) = seed_note_in_state(&mut state, &alice, value, [0x92; 32]);

        let build_spend = |fee: u64, seed: u8| {
            let input = SpendInput {
                note: note.clone(),
                position: pos,
                path: tree.path(u64::from(pos)).unwrap(),
                ask: alice.ask,
                nk: alice.nk,
            };
            let out = create_note(&alice.address(), value - fee, b"", &[seed; 32]).unwrap();
            let tx = build_pool_tx(
                &chain,
                tree.root(),
                &[input],
                &[out],
                fee,
                None,
                None,
                [seed; 32],
            )
            .unwrap();
            PoolSpend::decode(&chain, &tx.to_bytes()).unwrap()
        };

        // 1. Flat 1x min_base_fee_bits is REJECTED by weight-scaled fee check (`08 HIGH-01`/`09`).
        let underpriced = build_spend(rules.min_base_fee_bits as u64, 0xA1);
        assert!(
            check_spend(
                &chain,
                &underpriced,
                &state,
                rules.min_base_fee_bits,
                &state.pq_pool_fast.anchors,
                false,
            )
            .is_err()
        );

        // 2. Premature thaw check: freeze `underpriced`'s nullifier as a candidate, then submit
        //    `underpriced` in `list.releases`. Because `transact_decoded_in` fails on weight fee,
        //    the nullifier MUST REMAIN FROZEN (zero thaw record emitted)!
        let high_nf = Hash32([0xFF; 32]);
        let mut frozen_state = state.clone();
        frozen_state.pq_pool_fast.frozen.push((
            underpriced.nullifiers[0],
            EpochId(1),
            underpriced.id,
        ));
        frozen_state
            .pq_pool_fast
            .frozen
            .push((high_nf, EpochId(1), Hash32([0xEE; 32])));
        let held_under = BTreeMap::from([(underpriced.id, underpriced.clone())]);
        let rel = apply_sealed_pool_spends(
            &chain,
            EpochId(2),
            &SealPoolSpendList {
                spends: Vec::new(),
                releases: vec![underpriced.id],
            },
            &|id| held_under.get(id).cloned(),
            &frozen_state,
            rules,
        )
        .unwrap();
        assert_eq!(rel.outcomes, vec![(underpriced.id, POOL_SPEND_REFUSED)]);
        assert!(
            rel.records.is_empty(),
            "failed release must NOT emit a thaw record"
        );

        // 3. Capacity overflow check: fill `fast.frozen` to `MAX_PQ_POOL_FROZEN_ROWS` including
        //    `high_nf = [0xFF; 32]`; submitting competing spends whose nullifier sorts BELOW
        //    `0xFF` MUST NOT evict `high_nf`!
        let mut full_state = state;
        full_state.pq_pool_fast.frozen.clear();
        full_state
            .pq_pool_fast
            .frozen
            .push((high_nf, EpochId(1), Hash32([0xEE; 32])));
        for i in 1..MAX_PQ_POOL_FROZEN_ROWS {
            let mut b = [0x80u8; 32];
            b[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            full_state
                .pq_pool_fast
                .frozen
                .push((Hash32(b), EpochId(1), Hash32([0xCC; 32])));
        }
        assert_eq!(
            full_state.pq_pool_fast.frozen.len(),
            MAX_PQ_POOL_FROZEN_ROWS
        );
        let s1 = build_spend(weight_fee, 0xB1);
        let s2 = build_spend(weight_fee, 0xB2);
        let held = BTreeMap::from([(s1.id, s1.clone()), (s2.id, s2.clone())]);
        let mut sp_list = vec![s1.id, s2.id];
        sp_list.sort();
        let res = apply_sealed_pool_spends(
            &chain,
            EpochId(2),
            &SealPoolSpendList {
                spends: sp_list,
                releases: Vec::new(),
            },
            &|id| held.get(id).cloned(),
            &full_state,
            rules,
        )
        .unwrap();
        assert!(res.outcomes.iter().all(|&(_, st)| st == POOL_SPEND_REFUSED));
        for rec in res.records {
            full_state.apply_in_memory(rec, true);
        }
        assert!(
            full_state.pq_pool_fast.is_frozen(&high_nf),
            "existing frozen nullifier [0xFF; 32] must NEVER be evicted when freeze table is full"
        );
    }

    #[test]
    fn w1e_cr08_fast_path_spends_frozen_era0_note_past_32_epochs_and_rejects_after_compaction() {
        use xcr_stark_circuits::pool::nullifier;

        let chain = test_chain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(1));
        let fee = pq_pool_weight_min_fee_bits(160 * 1024, rules.min_base_fee_bits) as u64;
        let value = fee.saturating_mul(10);
        let alice = SpendingKey::from_seed(&[0x51; 32]);
        let mut state = LedgerState::new();
        let (tree, note, pos) = seed_note_in_state(&mut state, &alice, value, [0x52; 32]);

        // Freeze Era 0 root permanently and advance pool to Era 1.
        let era0_root = tree.root();
        let era0_raw_bytes = digest_bytes(&era0_root);
        let era0_anchor = anchor_key(0, &era0_root);
        state.record_pq_pool_frozen_era_root(era0_anchor, true);
        state.record_retired_era_note_root_mem(0, era0_raw_bytes, true);
        state.mark_era_retired(0, 1);
        state.pq_pool_active_era = 1;
        state.pq_pool_total_notes = xcr_state::PQ_POOL_ERA_CAPACITY;
        state.pq_pool_frontier.clear();
        state.recompute_state_tree();

        // Record 50 Era 1 seal anchors (> POOL_ANCHOR_WINDOW = 32), evicting `era0_anchor`!
        let mut fast = state.pq_pool_fast.clone();
        for i in 1..=50u64 {
            let mut h = [0u8; 32];
            h[0..8].copy_from_slice(&i.to_le_bytes());
            h[31] = 0xE1;
            fast.anchors.push(Hash32(h));
        }
        let excess = fast.anchors.len().saturating_sub(POOL_ANCHOR_WINDOW);
        fast.anchors.drain(..excess);
        state.apply_in_memory(fast.to_record(), true);
        assert_eq!(state.pq_pool_fast.anchors.len(), POOL_ANCHOR_WINDOW);
        assert!(
            !state.pq_pool_fast.anchors.contains(&era0_anchor),
            "sanity: Era 0 anchor must be evicted from 32-epoch fast anchor ring"
        );

        let input = SpendInput {
            note: note.clone(),
            position: pos,
            path: tree.path(u64::from(pos)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
        };
        let out = create_note(&alice.address(), value - fee, b"", &[0x53; 32]).unwrap();
        let tx = build_pool_tx(
            &chain,
            era0_root,
            &[input],
            &[out],
            fee,
            None,
            None,
            [0x54; 32],
        )
        .unwrap();
        let spend = PoolSpend::decode(&chain, &tx.to_bytes()).unwrap();
        assert_eq!(spend.tx.era, 0);

        // 1. Pre-compaction: fast-path check_spend + apply_sealed_pool_spends MUST succeed!
        assert_eq!(
            check_spend(
                &chain,
                &spend,
                &state,
                rules.min_base_fee_bits,
                &state.pq_pool_fast.anchors,
                true,
            ),
            Ok(())
        );
        let list = SealPoolSpendList {
            spends: vec![spend.id],
            releases: Vec::new(),
        };
        let applied = apply_sealed_pool_spends(
            &chain,
            EpochId(51),
            &list,
            &|id| (*id == spend.id).then(|| spend.clone()),
            &state,
            rules,
        )
        .unwrap();
        assert_eq!(applied.outcomes, vec![(spend.id, POOL_SPEND_SETTLED)]);

        // 2. Post-compaction (`WalRecord::CompactRetiredEra { era: 0 }`): fast-path MUST reject!
        let mut compacted_state = state.clone();
        let dummy_nf = digest_bytes(&nullifier(&note.commitment(), &alice.nk, 999));
        compacted_state.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: vec![pq_nullifier_key(&dummy_nf)],
                raw_nullifiers: vec![Hash32(dummy_nf)],
            },
            true,
        );
        compacted_state.apply_in_memory(WalRecord::CompactRetiredEra { era: 0 }, true);
        assert!(compacted_state.is_era_compacted(0));
        assert!(
            check_spend(
                &chain,
                &spend,
                &compacted_state,
                rules.min_base_fee_bits,
                &compacted_state.pq_pool_fast.anchors,
                true,
            )
            .is_err(),
            "CR-08: compacted era 0 note must be rejected by fast-path check_spend"
        );
        let post_compact = apply_sealed_pool_spends(
            &chain,
            EpochId(52),
            &list,
            &|id| (*id == spend.id).then(|| spend.clone()),
            &compacted_state,
            rules,
        )
        .unwrap();
        assert_eq!(post_compact.outcomes, vec![(spend.id, POOL_SPEND_REFUSED)]);
    }

    #[test]
    fn w1e_hi15_fast_path_pool_withdrawal_credits_archived_account_stub() {
        use xcr_primitives::Address;
        use xcr_stark_circuits::pool_tx::Withdrawal;
        use xcr_state::{ArchiveRecord, ArchivedAccountStub};

        let chain = test_chain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(1));
        let fee = pq_pool_weight_min_fee_bits(160 * 1024, rules.min_base_fee_bits) as u64;
        let w1_amt = fee.saturating_mul(4);
        let w2_amt = fee.saturating_mul(5);
        let change_val = fee;
        let n1_val = w1_amt + fee + change_val;
        let n2_val = w2_amt + fee + change_val;

        let alice = SpendingKey::from_seed(&[0x61; 32]);
        let (note1, enc1) = create_note(&alice.address(), n1_val, b"n1", &[0x62; 32]).unwrap();
        let (note2, enc2) = create_note(&alice.address(), n2_val, b"n2", &[0x63; 32]).unwrap();
        let mut tree = NoteTree::new();
        let pos1 = tree.append(enc1.cm).unwrap() as u32;
        let pos2 = tree.append(enc2.cm).unwrap() as u32;
        let mut frontier = NoteFrontier::default();
        frontier.append(enc1.cm).unwrap();
        frontier.append(enc2.cm).unwrap();
        let root_key = anchor_key(0, &frontier.root());

        let archived_addr = Address::from_bytes([0xAD; 32]);
        let unknown_addr = Address::from_bytes([0xEE; 32]);
        let mut state = LedgerState::new();
        state.apply_snapshot_record(
            WalRecord::SnapshotPqPool {
                nullifiers: Vec::new(),
                notes: vec![note_bytes(&enc1), note_bytes(&enc2)],
                roots: vec![root_key],
                frontier: frontier.to_bytes(),
                pool_balance: Amount::from_bits(u128::from(n1_val + n2_val)),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::Archive(ArchiveRecord::Snapshot {
                roots: Vec::new(),
                stubs: vec![(
                    archived_addr,
                    ArchivedAccountStub {
                        nonce_floor: 3,
                        outstanding: 1,
                        archived_bits: 1_000,
                    },
                )],
            }),
            true,
        );
        let anchor_rec = record_seal_anchor(&state).unwrap();
        state.apply_in_memory(anchor_rec, true);
        assert!(!state.accounts.contains_key(&archived_addr));
        assert!(state.archived_stubs.contains_key(&archived_addr));

        let build_withdrawal_spend =
            |note: &xcr_stark_circuits::pool::Note, pos: u32, to: Address, amt: u64, seed: u8| {
                let input = SpendInput {
                    note: note.clone(),
                    position: pos,
                    path: tree.path(u64::from(pos)).unwrap(),
                    ask: alice.ask,
                    nk: alice.nk,
                };
                let change_out =
                    create_note(&alice.address(), change_val, b"chg", &[seed ^ 0x11; 32]).unwrap();
                let tx = build_pool_tx(
                    &chain,
                    tree.root(),
                    &[input],
                    &[change_out],
                    fee,
                    None,
                    Some(Withdrawal { to, amount: amt }),
                    [seed; 32],
                )
                .unwrap();
                PoolSpend::decode(&chain, &tx.to_bytes()).unwrap()
            };

        let spend_unknown = build_withdrawal_spend(&note1, pos1, unknown_addr, w1_amt, 0x70);
        assert!(
            check_spend(
                &chain,
                &spend_unknown,
                &state,
                rules.min_base_fee_bits,
                &state.pq_pool_fast.anchors,
                true,
            )
            .is_err(),
            "unknown non-archived recipient must still be rejected"
        );

        let s1 = build_withdrawal_spend(&note1, pos1, archived_addr, w1_amt, 0x71);
        let s2 = build_withdrawal_spend(&note2, pos2, archived_addr, w2_amt, 0x72);
        for s in [&s1, &s2] {
            assert_eq!(
                check_spend(
                    &chain,
                    s,
                    &state,
                    rules.min_base_fee_bits,
                    &state.pq_pool_fast.anchors,
                    true,
                ),
                Ok(())
            );
        }

        let mut list = SealPoolSpendList {
            spends: vec![s1.id, s2.id],
            releases: Vec::new(),
        };
        list.spends.sort();
        let held = BTreeMap::from([(s1.id, s1.clone()), (s2.id, s2.clone())]);
        let applied = apply_sealed_pool_spends(
            &chain,
            EpochId(2),
            &list,
            &|id| held.get(id).cloned(),
            &state,
            rules,
        )
        .unwrap();
        assert_eq!(
            applied.outcomes,
            vec![
                (list.spends[0], POOL_SPEND_SETTLED),
                (list.spends[1], POOL_SPEND_SETTLED),
            ]
        );
        for rec in applied.records {
            state.apply_in_memory(rec, true);
        }
        assert_eq!(
            state.pq_pool_balance,
            Amount::from_bits(u128::from(change_val * 2))
        );
        assert_eq!(
            state.archived_stubs[&archived_addr].archived_bits,
            1_000 + u128::from(w1_amt) + u128::from(w2_amt),
            "HI-15: both fast-path withdrawals must credit ArchivedAccountStub without clobbering"
        );
    }
}
