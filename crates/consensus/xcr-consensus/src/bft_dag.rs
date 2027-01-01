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

//! The three-round BFT DAG: its vertices and the engine that commits them.

use super::*;
use crate::seal_bft::{verify_member_signature, verify_member_signature_cached};
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

/// Domain tag for deterministic BFT DAG wave leader selection and linearized wave batch digests
/// (`CLAIM-CONS-01`).
pub const DAG_BATCH_DOMAIN: &str = "XCR.BFTDAG.BATCH.V1";

/// Chain-bound signing domain for quorum certificates over linearized BFT DAG waves
/// (`CLAIM-CONS-01`).
pub const DAG_CERT_DOMAIN: &str = "XCR.BFTDAG.CERT.V1";

/// Maximum entries persisted per map in [`DagSafetyState`].
pub const MAX_DAG_SAFETY_ENTRIES: usize = 8_192;

/// Maximum number of parent vertex hashes permitted in a single [`DagVertex`] (`CONS-04`).
pub const MAX_DAG_VERTEX_PARENTS: usize = 256;

/// Maximum number of shared transaction hashes permitted in a single [`DagVertex`].
pub const MAX_DAG_VERTEX_SHARED_TXS: usize = 4_096;

/// Maximum distinct equivocating vertices retained per `(round, author)` slot when unreferenced.
/// Peer-referenced parent vertices may evict an unreferenced equivocation or expand up to the
/// committee size so a single Byzantine equivocator can never stall honest descendants (`C-04`).
pub const MAX_EQUIVOCATION_VERTICES_PER_SLOT: usize = 4;

/// Maximum distinct missing parent IDs tracked for peer-referenced parent admission (`C-04`).
const MAX_REQUESTED_PARENTS: usize = 4_096;

/// Maximum number of pending encrypted commits permitted per shard in [`CommitRevealOrderPool`]
/// (`#10a`).
pub const MAX_PENDING_COMMITS_PER_SHARD: usize = 2_048;

/// Number of waves after `commit_wave` during which a committed order may be revealed (`#10a`).
pub const COMMIT_REVEAL_EXPIRY_WAVES: u64 = 2;

/// Minimum refundable reveal bond (`0.01 XCR` = `10_000_000_000` bits) required per encrypted
/// order commit to deter non-reveal griefing (`#10a`).
pub const MIN_COMMIT_REVEAL_BOND_BITS: u128 = 10_000_000_000;

/// Domain tag for SHA3-256 commit-reveal ciphertext commitments (`#10a`).
pub const COMMIT_REVEAL_DOMAIN: &str = "XCR.BFTDAG.COMMIT_REVEAL.V1";

/// Two-tier BFT DAG finality classification (`C-01`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalityTier {
    /// 1-RTT optimistic finality: `>= floor(5W/6) + 1` weighted distinct round `r+1` implicit votes.
    OptimisticFinal = 0,
    /// 3-round hard BFT finality: `>= floor(2W/3) + 1` weighted distinct round `r+2` certificates.
    HardFinal = 1,
}

/// Authenticated BFT DAG vertex for multi-party `Vault` & Phase-2 Reserve state (~450 ms, 3 rounds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagVertex {
    pub id: Hash32,
    pub chain: ChainDomain,
    pub epoch: EpochId,
    pub round: u64,
    pub author: Address,
    pub public_key: PublicKey,
    pub parents: Vec<Hash32>,
    pub shared_tx_ids: Vec<Hash32>,
    /// Author-reported millisecond timestamp committed into `id` (V4 when non-zero; `0` preserves
    /// the legacy V3 vertex digest) for `F-02` work-weighted median fair ordering.
    pub timestamp_ms: u64,
    pub signature: Signature,
}

impl DagVertex {
    /// Computes the domain-separated, chain- and epoch-bound `Hash32` vertex ID with checked
    /// `u32` byte-length framing separating `parents` and `shared_tx_ids` (`CONS-04`).
    pub fn compute_id(
        chain: &ChainDomain,
        epoch: EpochId,
        round: u64,
        author: &Address,
        parents: &[Hash32],
        shared_tx_ids: &[Hash32],
    ) -> Option<Hash32> {
        if parents.len() > MAX_DAG_VERTEX_PARENTS || shared_tx_ids.len() > MAX_DAG_VERTEX_SHARED_TXS
        {
            return None;
        }
        let parents_bytes = parents.len().checked_mul(32)?;
        let txs_bytes = shared_tx_ids.len().checked_mul(32)?;
        let parents_bytes_len = u32::try_from(parents_bytes).ok()?;
        let txs_bytes_len = u32::try_from(txs_bytes).ok()?;
        let total_framed = parents_bytes.checked_add(txs_bytes)?.checked_add(8)?;
        let epoch_le = epoch.0.to_le_bytes();
        let round_le = round.to_le_bytes();
        if total_framed <= 520 {
            let mut stack_buf = [0u8; 520];
            stack_buf[..4].copy_from_slice(&parents_bytes_len.to_le_bytes());
            let mut off = 4usize;
            for p in parents {
                stack_buf[off..off + 32].copy_from_slice(p.as_bytes());
                off += 32;
            }
            stack_buf[off..off + 4].copy_from_slice(&txs_bytes_len.to_le_bytes());
            off += 4;
            for t in shared_tx_ids {
                stack_buf[off..off + 32].copy_from_slice(t.as_bytes());
                off += 32;
            }
            Some(chain_domain_hash(
                "XCR.BFTDAG.VERTEX.V3",
                chain,
                &[&epoch_le, &round_le, author.as_bytes(), &stack_buf[..off]],
            ))
        } else {
            let mut buf = Vec::with_capacity(total_framed);
            buf.extend_from_slice(&parents_bytes_len.to_le_bytes());
            for p in parents {
                buf.extend_from_slice(p.as_bytes());
            }
            buf.extend_from_slice(&txs_bytes_len.to_le_bytes());
            for t in shared_tx_ids {
                buf.extend_from_slice(t.as_bytes());
            }
            Some(chain_domain_hash(
                "XCR.BFTDAG.VERTEX.V3",
                chain,
                &[&epoch_le, &round_le, author.as_bytes(), &buf],
            ))
        }
    }

    /// Computes the canonical `Hash32` vertex ID with an optional `timestamp_ms` (`F-02`).
    /// When `timestamp_ms == 0`, returns the exact legacy `XCR.BFTDAG.VERTEX.V3` digest; otherwise
    /// commits to `timestamp_ms` under `XCR.BFTDAG.VERTEX.V4`.
    pub fn compute_id_with_timestamp(
        chain: &ChainDomain,
        epoch: EpochId,
        round: u64,
        author: &Address,
        parents: &[Hash32],
        shared_tx_ids: &[Hash32],
        timestamp_ms: u64,
    ) -> Option<Hash32> {
        let base = Self::compute_id(chain, epoch, round, author, parents, shared_tx_ids)?;
        if timestamp_ms == 0 {
            Some(base)
        } else {
            Some(chain_domain_hash(
                "XCR.BFTDAG.VERTEX.V4",
                chain,
                &[base.as_bytes(), &timestamp_ms.to_le_bytes()],
            ))
        }
    }

    /// Constructs and cryptographically signs a [`DagVertex`] bound to `(chain, epoch, round)`
    /// with `timestamp_ms = 0`.
    pub fn sign(
        chain: ChainDomain,
        epoch: EpochId,
        round: u64,
        keypair: &mut Keypair,
        parents: Vec<Hash32>,
        shared_tx_ids: Vec<Hash32>,
    ) -> Option<Self> {
        Self::sign_with_timestamp(chain, epoch, round, keypair, parents, shared_tx_ids, 0)
    }

    /// Constructs and cryptographically signs a [`DagVertex`] with an explicit `timestamp_ms`
    /// (`F-02` fair ordering).
    pub fn sign_with_timestamp(
        chain: ChainDomain,
        epoch: EpochId,
        round: u64,
        keypair: &mut Keypair,
        parents: Vec<Hash32>,
        shared_tx_ids: Vec<Hash32>,
        timestamp_ms: u64,
    ) -> Option<Self> {
        let public_key = keypair.public_key();
        let author = public_key.to_address();
        let id = Self::compute_id_with_timestamp(
            &chain,
            epoch,
            round,
            &author,
            &parents,
            &shared_tx_ids,
            timestamp_ms,
        )?;
        let signature = keypair.sign(id.as_bytes());
        Some(Self {
            id,
            chain,
            epoch,
            round,
            author,
            public_key,
            parents,
            shared_tx_ids,
            timestamp_ms,
            signature,
        })
    }

    /// Verifies structural bounds, canonical `id`, committee membership, and cryptographic
    /// signature authenticity against `(expected_chain, committee)`.
    #[must_use]
    pub fn verify(&self, expected_chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        self.verify_cached(expected_chain, committee, None)
    }

    /// [`Self::verify`] with an optional [`xcr_crypto::PreparedKeyCache`].
    #[must_use]
    pub fn verify_cached(
        &self,
        expected_chain: &ChainDomain,
        committee: &QuorumCommittee,
        cache: Option<&xcr_crypto::PreparedKeyCache>,
    ) -> bool {
        if &self.chain != expected_chain || self.epoch != committee.epoch {
            return false;
        }
        if self.parents.len() > MAX_DAG_VERTEX_PARENTS
            || self.shared_tx_ids.len() > MAX_DAG_VERTEX_SHARED_TXS
        {
            return false;
        }
        if self.round == 0 && !self.parents.is_empty() {
            return false;
        }
        let mut unique_parents = BTreeSet::new();
        for p in &self.parents {
            if !unique_parents.insert(*p) {
                return false;
            }
        }
        let Some(expected_id) = Self::compute_id_with_timestamp(
            &self.chain,
            self.epoch,
            self.round,
            &self.author,
            &self.parents,
            &self.shared_tx_ids,
            self.timestamp_ms,
        ) else {
            return false;
        };
        if self.id != expected_id || self.public_key.to_address() != self.author {
            return false;
        }
        let Some(member) = committee.get_member(&self.author) else {
            return false;
        };
        if member.public_key != self.public_key {
            return false;
        }
        verify_member_signature_cached(
            committee,
            &self.author,
            &self.id,
            &self.signature.to_bytes(),
            cache,
        )
        .is_some()
    }
}

/// Three-round pipelined BFT DAG ordering shared Vault and contract transactions (Mysticeti-C).
pub struct BftDagEngine {
    chain: ChainDomain,
    committee: QuorumCommittee,
    vertices: BTreeMap<Hash32, DagVertex>,
    by_round: BTreeMap<u64, Vec<Hash32>>,
    /// All known distinct vertex IDs authored by `author` in `round` (may contain `> 1` entry
    /// on equivocation so honest causal cones referencing a conflicting vertex never stall).
    author_round_vertices: BTreeMap<(u64, Address), Vec<Hash32>>,
    /// Number of currently stored child vertices referencing each `vertex_id` as a parent (`C-04`).
    vertex_child_refcounts: BTreeMap<Hash32, usize>,
    /// Verified committee authors that have submitted a vertex referencing a not-yet-present
    /// parent `vertex_id`, allowing referenced equivocations to evict unreferenced spam (`C-04`).
    requested_parent_requesters: BTreeMap<Hash32, BTreeSet<Address>>,
    requested_parent_order: VecDeque<Hash32>,
    equivocators: BTreeSet<(u64, Address)>,
    committed_vertices: BTreeSet<Hash32>,
    committed_waves: BTreeSet<u64>,
    /// Decided wave outcomes (`Some(anchor_id)` = committed, `None` = skipped).
    decided_waves: BTreeMap<u64, Option<Hash32>>,
    ordered_ops: BTreeSet<Hash32>,
    pruned_before_round: u64,
    first_undecided_wave: u64,
    last_pruned_wave: u64,
}

impl BftDagEngine {
    pub fn new(committee: QuorumCommittee, chain: ChainDomain) -> Self {
        Self {
            chain,
            committee,
            vertices: BTreeMap::new(),
            by_round: BTreeMap::new(),
            author_round_vertices: BTreeMap::new(),
            vertex_child_refcounts: BTreeMap::new(),
            requested_parent_requesters: BTreeMap::new(),
            requested_parent_order: VecDeque::new(),
            equivocators: BTreeSet::new(),
            committed_vertices: BTreeSet::new(),
            committed_waves: BTreeSet::new(),
            decided_waves: BTreeMap::new(),
            ordered_ops: BTreeSet::new(),
            pruned_before_round: 0,
            first_undecided_wave: 0,
            last_pruned_wave: 0,
        }
    }

    #[inline]
    pub const fn committee(&self) -> &QuorumCommittee {
        &self.committee
    }

    #[inline]
    pub const fn chain(&self) -> &ChainDomain {
        &self.chain
    }

    pub fn vertex(&self, id: &Hash32) -> Option<&DagVertex> {
        self.vertices.get(id)
    }

    pub fn round_vertices(&self, round: u64) -> &[Hash32] {
        self.by_round.get(&round).map_or(&[], Vec::as_slice)
    }

    pub fn is_wave_committed(&self, wave: u64) -> bool {
        self.committed_waves.contains(&wave)
    }

    /// Returns `Some(Some(anchor_id))` if `wave` was committed, `Some(None)` if skipped, or `None`
    /// if undecided.
    pub fn decided_wave(&self, wave: u64) -> Option<Option<Hash32>> {
        self.decided_waves.get(&wave).copied()
    }

    pub fn attach_key_bundle(&mut self, bundle: &HybridKeyBundle) -> bool {
        self.committee.attach_key_bundle(bundle)
    }

    pub fn equivocators(&self) -> &BTreeSet<(u64, Address)> {
        &self.equivocators
    }

    #[inline]
    fn is_parent_referenced_by_peer(&self, id: &Hash32, author: &Address) -> bool {
        self.requested_parent_requesters
            .get(id)
            .is_some_and(|reqs| reqs.iter().any(|req| req != author))
    }

    fn record_missing_parent_request(&mut self, parent_id: Hash32, requester: Address) {
        if !self.requested_parent_requesters.contains_key(&parent_id) {
            self.requested_parent_order.push_back(parent_id);
            while self.requested_parent_order.len() > MAX_REQUESTED_PARENTS {
                if let Some(oldest) = self.requested_parent_order.pop_front() {
                    self.requested_parent_requesters.remove(&oldest);
                }
            }
        }
        self.requested_parent_requesters
            .entry(parent_id)
            .or_default()
            .insert(requester);
    }

    fn evict_unreferenced_slot_vertex(&mut self, slot: (u64, Address), author: &Address) -> bool {
        let Some(existing) = self.author_round_vertices.get(&slot) else {
            return false;
        };
        let victim_id = existing.iter().copied().find(|vid| {
            !self.committed_vertices.contains(vid)
                && self.vertex_child_refcounts.get(vid).copied().unwrap_or(0) == 0
                && !self.is_parent_referenced_by_peer(vid, author)
        });
        let Some(victim_id) = victim_id else {
            return false;
        };
        if let Some(list) = self.author_round_vertices.get_mut(&slot) {
            list.retain(|&id| id != victim_id);
        }
        if let Some(round_list) = self.by_round.get_mut(&slot.0) {
            round_list.retain(|&id| id != victim_id);
        }
        self.vertex_child_refcounts.remove(&victim_id);
        if let Some(removed) = self.vertices.remove(&victim_id) {
            for p in &removed.parents {
                if let Some(rc) = self.vertex_child_refcounts.get_mut(p) {
                    *rc = rc.saturating_sub(1);
                    if *rc == 0 {
                        self.vertex_child_refcounts.remove(p);
                    }
                }
            }
        }
        true
    }

    /// Inserts a missing parent `vertex` fetched on behalf of a verified committee peer
    /// `requester != vertex.author` (`C-04`), ensuring equivocation slot caps never stall honest
    /// descendants.
    pub fn insert_referenced_parent_vertex(
        &mut self,
        vertex: DagVertex,
        requester: Address,
    ) -> bool {
        if requester != vertex.author && self.committee.get_member(&requester).is_some() {
            self.record_missing_parent_request(vertex.id, requester);
        }
        self.insert_vertex(vertex)
    }

    /// Inserts a verified DAG vertex.
    ///
    /// Conflicting equivocating vertices for the same `(round, author)` are recorded in
    /// `equivocators` **and stored keyed by `id`** so honest vertices referencing an alternate
    /// equivocating vertex never stall (Mysticeti-C liveness). Unreferenced equivocations are
    /// capped at [`MAX_EQUIVOCATION_VERTICES_PER_SLOT`]; when a verified peer vertex references
    /// an equivocating parent past that cap, an unreferenced equivocation in the same slot is
    /// evicted (or the slot expands up to `committee.members().len()` if all entries are
    /// peer-referenced) so 1 Byzantine validator can NEVER stall honest descendants (`C-04`).
    pub fn insert_vertex(&mut self, vertex: DagVertex) -> bool {
        if vertex.round < self.pruned_before_round || !vertex.verify(&self.chain, &self.committee) {
            return false;
        }
        if self.vertices.contains_key(&vertex.id) {
            return true;
        }
        if vertex.round > 0 {
            let prev_round = vertex.round - 1;
            let mut prev_authors = BTreeSet::new();
            let mut prev_weight: u128 = 0;
            let mut missing_parents = Vec::new();
            for &p in &vertex.parents {
                let Some(pv) = self.vertices.get(&p) else {
                    missing_parents.push(p);
                    continue;
                };
                if pv.round >= vertex.round {
                    return false;
                }
                if pv.round == prev_round
                    && prev_authors.insert(pv.author)
                    && let Some(w) = self.member_weight(&pv.author)
                {
                    prev_weight += u128::from(w);
                }
            }
            if !missing_parents.is_empty() {
                // Record verified committee peer parent references BEFORE rejecting so fetching
                // a peer-referenced equivocating parent can bypass/evict unreferenced spam (`C-04`).
                for p in missing_parents {
                    self.record_missing_parent_request(p, vertex.author);
                }
                return false;
            }
            // H-1: Every `round > 0` vertex must reference a `>= 2f + 1` quorum of distinct
            // authors from round `r - 1`.
            if prev_weight < u128::from(self.committee.quorum_threshold()) {
                return false;
            }
        }
        let slot = (vertex.round, vertex.author);
        let id = vertex.id;
        let round = vertex.round;
        let author = vertex.author;
        if let Some(existing) = self.author_round_vertices.get(&slot)
            && !existing.contains(&id)
            && existing.len() >= MAX_EQUIVOCATION_VERTICES_PER_SLOT
        {
            self.equivocators.insert(slot);
            if !self.is_parent_referenced_by_peer(&id, &author) {
                return false;
            }
            let hard_cap = self
                .committee
                .members()
                .len()
                .max(MAX_EQUIVOCATION_VERTICES_PER_SLOT);
            if !self.evict_unreferenced_slot_vertex(slot, &author)
                && self
                    .author_round_vertices
                    .get(&slot)
                    .is_some_and(|list| list.len() >= hard_cap)
            {
                return false;
            }
        }
        let entry = self.author_round_vertices.entry(slot).or_default();
        if !entry.is_empty() && !entry.contains(&id) {
            self.equivocators.insert(slot);
        }
        if !entry.contains(&id) {
            entry.push(id);
        }
        let parents = vertex.parents.clone();
        if self.vertices.insert(id, vertex).is_none() {
            self.by_round.entry(round).or_default().push(id);
            for p in parents {
                if self.vertices.contains_key(&p) {
                    *self.vertex_child_refcounts.entry(p).or_insert(0) += 1;
                }
            }
        }
        true
    }

    /// Prunes vertices, round indices, committed markers, equivocation markers, and ordered op IDs
    /// strictly below `min_round` (clamped to `<= 3 * first_undecided_wave` and to
    /// `<= earliest_uncommitted_round` so undecided waves and uncommitted causal cones are never
    /// dropped) to bound memory usage.
    ///
    /// An `ordered_ops` entry is evicted only when no remaining vertex with
    /// `round >= clamped_min_round` still references it. Also prunes `decided_waves` and
    /// `committed_waves` entries strictly below `last_pruned_wave`.
    pub fn prune_before_round(&mut self, min_round: u64) {
        let mut clamped = min_round.min(self.first_undecided_wave.saturating_mul(3));
        if let Some(earliest_uncommitted) = self.by_round.iter().find_map(|(&r, ids)| {
            ids.iter()
                .any(|id| !self.committed_vertices.contains(id))
                .then_some(r)
        }) {
            clamped = clamped.min(earliest_uncommitted);
        }
        if clamped <= self.pruned_before_round {
            return;
        }
        self.pruned_before_round = clamped;
        let old_rounds: Vec<u64> = self.by_round.range(..clamped).map(|(&r, _)| r).collect();
        let mut removed_txs: BTreeSet<Hash32> = BTreeSet::new();
        for r in old_rounds {
            if let Some(ids) = self.by_round.remove(&r) {
                for id in ids {
                    self.committed_vertices.remove(&id);
                    self.vertex_child_refcounts.remove(&id);
                    self.requested_parent_requesters.remove(&id);
                    if let Some(v) = self.vertices.remove(&id) {
                        for tx_id in v.shared_tx_ids {
                            removed_txs.insert(tx_id);
                        }
                    }
                }
            }
        }
        if !removed_txs.is_empty() {
            for v in self.vertices.values() {
                for tx_id in &v.shared_tx_ids {
                    removed_txs.remove(tx_id);
                }
            }
            for tx_id in removed_txs {
                self.ordered_ops.remove(&tx_id);
            }
        }
        self.author_round_vertices.retain(|&(r, _), _| r >= clamped);
        self.equivocators.retain(|&(r, _)| r >= clamped);
        let new_pruned_wave = clamped / 3;
        if new_pruned_wave > self.last_pruned_wave {
            self.last_pruned_wave = new_pruned_wave;
            self.decided_waves
                .retain(|&w, _| w >= self.last_pruned_wave);
            self.committed_waves.retain(|&w| w >= self.last_pruned_wave);
        }
    }

    /// Returns `true` iff `r1_vertex` (at round `anchor.round + 1`) casts a valid Mysticeti-C
    /// implicit vote for `anchor_id`: `anchor_id` is its **first** referenced vertex from
    /// `(anchor.round, anchor.author)` and **no** conflicting `A' != anchor_id` from that same
    /// `(round, author)` is referenced anywhere in `r1_vertex.parents`.
    pub fn is_round1_implicit_vote(&self, r1_vertex: &DagVertex, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let Some(expected_r1) = anchor.round.checked_add(1) else {
            return false;
        };
        if r1_vertex.round != expected_r1 {
            return false;
        }
        let mut saw_anchor = false;
        for p in &r1_vertex.parents {
            let Some(pv) = self.vertices.get(p) else {
                continue;
            };
            if pv.round == anchor.round && pv.author == anchor.author {
                if *p == *anchor_id {
                    saw_anchor = true;
                } else {
                    // Conflicting vertex from the same `(round, author)` referenced -> no vote.
                    return false;
                }
            }
        }
        saw_anchor
    }

    /// Returns `true` iff `r2_vertex` (at round `anchor.round + 2`) certifies `anchor_id` by
    /// referencing `>= floor(2W/3) + 1` weighted distinct round `r+1` implicit supporters of
    /// `anchor_id`.
    pub fn is_round2_certificate(&self, r2_vertex: &DagVertex, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let Some(expected_r2) = anchor.round.checked_add(2) else {
            return false;
        };
        if r2_vertex.round != expected_r2 {
            return false;
        }
        let threshold = u128::from(self.committee.quorum_threshold());
        let mut seen_authors = BTreeSet::new();
        let mut support_weight: u128 = 0;
        for p in &r2_vertex.parents {
            if let Some(pv) = self.vertices.get(p)
                && self.is_round1_implicit_vote(pv, anchor_id)
                && seen_authors.insert(pv.author)
                && let Some(w) = self.member_weight(&pv.author)
            {
                support_weight += u128::from(w);
            }
        }
        support_weight >= threshold
    }

    /// Returns `true` iff `anchor_id` has achieved 1-RTT **optimistic finality** (`C-01`):
    /// `>= floor(5W/6) + 1` weighted distinct round `r+1` implicit votes.
    pub fn is_optimistically_final(&self, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let Some(r1_round) = anchor.round.checked_add(1) else {
            return false;
        };
        let Some(r1_ids) = self.by_round.get(&r1_round) else {
            return false;
        };
        let opt_threshold = u128::from(self.committee.optimistic_quorum_threshold());
        let mut r1_authors = BTreeSet::new();
        let mut r1_weight: u128 = 0;
        for id in r1_ids {
            if let Some(v) = self.vertices.get(id)
                && self.is_round1_implicit_vote(v, anchor_id)
                && r1_authors.insert(v.author)
                && let Some(w) = self.member_weight(&v.author)
            {
                r1_weight += u128::from(w);
            }
        }
        r1_weight >= opt_threshold
    }

    /// Returns the highest [`FinalityTier`] achieved by `anchor_id`, if any.
    pub fn finality_tier(&self, anchor_id: &Hash32) -> Option<FinalityTier> {
        if self.is_committed_3round(anchor_id) {
            Some(FinalityTier::HardFinal)
        } else if self.is_optimistically_final(anchor_id) {
            Some(FinalityTier::OptimisticFinal)
        } else {
            None
        }
    }

    /// Returns `true` iff `>= floor(2W/3) + 1` weighted distinct round `r+1` authors blame
    /// `anchor_id` (authored a round `r+1` vertex NOT casting an implicit vote for `anchor_id`).
    pub fn is_anchor_blamed(&self, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let Some(r1_round) = anchor.round.checked_add(1) else {
            return false;
        };
        let Some(r1_ids) = self.by_round.get(&r1_round) else {
            return false;
        };
        let threshold = u128::from(self.committee.quorum_threshold());
        let mut blame_authors = BTreeSet::new();
        let mut blame_weight: u128 = 0;
        for id in r1_ids {
            if let Some(v) = self.vertices.get(id)
                && !self.is_round1_implicit_vote(v, anchor_id)
                && blame_authors.insert(v.author)
                && let Some(w) = self.member_weight(&v.author)
            {
                blame_weight += u128::from(w);
            }
        }
        blame_weight >= threshold
    }

    /// Returns `true` iff `wave` can be **directly skipped** because `>= floor(2W/3) + 1` weighted
    /// distinct round `3*wave + 1` authors blame the wave leader (either no leader vertex exists
    /// and `>= 2f+1` round `r+1` authors emitted vertices without referencing it, or every known
    /// leader vertex in `(3*wave, leader)` is blamed by `>= 2f+1`).
    pub fn is_wave_skipped_direct(&self, epoch_seed: Hash32, wave: u64) -> bool {
        let Some(anchor_round) = wave.checked_mul(3) else {
            return false;
        };
        let Some(r1_round) = anchor_round.checked_add(1) else {
            return false;
        };
        let Some(leader) = wave_leader(&self.committee, epoch_seed, wave) else {
            return false;
        };
        let Some(r1_ids) = self.by_round.get(&r1_round) else {
            return false;
        };
        match self.author_round_vertices.get(&(anchor_round, leader)) {
            None => {
                let threshold = u128::from(self.committee.quorum_threshold());
                let mut authors = BTreeSet::new();
                let mut weight: u128 = 0;
                for id in r1_ids {
                    if let Some(v) = self.vertices.get(id)
                        && authors.insert(v.author)
                        && let Some(w) = self.member_weight(&v.author)
                    {
                        weight += u128::from(w);
                    }
                }
                weight >= threshold
            }
            Some(ids) => ids.iter().all(|aid| self.is_anchor_blamed(aid)),
        }
    }

    /// Checks whether `anchor_id` at round `r` is directly committed (`HardFinal`) under
    /// Mysticeti-C: `>= floor(2W/3) + 1` weighted distinct round `r+2` **certificates** exist for
    /// `anchor_id`, where each certificate itself references `>= floor(2W/3) + 1` weighted
    /// distinct round `r+1` implicit supporters of `anchor_id`.
    pub fn has_2f_plus_1_round2_support(&self, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let Some(r2_round) = anchor.round.checked_add(2) else {
            return false;
        };
        let Some(r2_ids) = self.by_round.get(&r2_round) else {
            return false;
        };
        let threshold = u128::from(self.committee.quorum_threshold());
        let mut r2_authors = BTreeSet::new();
        let mut r2_weight: u128 = 0;
        for id in r2_ids {
            if let Some(v) = self.vertices.get(id)
                && self.is_round2_certificate(v, anchor_id)
                && r2_authors.insert(v.author)
                && let Some(w) = self.member_weight(&v.author)
            {
                r2_weight += u128::from(w);
            }
        }
        r2_weight >= threshold
    }

    /// Checks whether `anchor_id` at round `r` has achieved 3-round BFT commit finality
    /// (`round r` proposal -> `round r+1` quorum implicit votes -> `round r+2` quorum certificates).
    #[inline]
    pub fn is_committed_3round(&self, anchor_id: &Hash32) -> bool {
        self.has_2f_plus_1_round2_support(anchor_id)
    }

    /// Collects all vertex IDs causally reachable from `root_id` (inclusive) in `self.vertices`.
    fn causal_history(&self, root_id: Hash32) -> BTreeSet<Hash32> {
        let mut visited = BTreeSet::new();
        let mut stack = vec![root_id];
        while let Some(vid) = stack.pop() {
            if !visited.insert(vid) {
                continue;
            }
            if let Some(v) = self.vertices.get(&vid) {
                for &parent in &v.parents {
                    if !visited.contains(&parent) {
                        stack.push(parent);
                    }
                }
            }
        }
        visited
    }

    /// Deterministically linearizes all newly decided waves up through `wave` (`anchor_round = 3 * wave`)
    /// once the wave leader's anchor vertex achieves 3-round BFT commit finality (`HardFinal`).
    ///
    /// Implements Mysticeti-C's deterministic **indirect-decision rule**: walks backward across
    /// undecided earlier waves `w' < wave`, committing `w'` iff at least one `r+2` certificate for
    /// `w'` is causally reachable from the latest decided anchor (else skipping `w'`).
    ///
    /// Each decided anchor receives its own fresh `ordered_ops` `Vec` and its own `max_ops` budget,
    /// returning one [`CommittedDagWave`] per decided anchor so `batch_digest` and
    /// `committed_vertices` are identical regardless of whether an earlier wave was decided
    /// directly or indirectly.
    pub fn linearize_committed_waves(
        &mut self,
        epoch_seed: Hash32,
        wave: u64,
        max_ops: usize,
    ) -> Vec<CommittedDagWave> {
        if wave < self.first_undecided_wave {
            return Vec::new();
        }
        let Some(anchor_round) = wave.checked_mul(3) else {
            return Vec::new();
        };
        let Some(leader) = wave_leader(&self.committee, epoch_seed, wave) else {
            return Vec::new();
        };
        let Some(anchor_id) = self
            .author_round_vertices
            .get(&(anchor_round, leader))
            .and_then(|ids| {
                ids.iter().copied().find(|aid| {
                    !self.committed_vertices.contains(aid) && self.is_committed_3round(aid)
                })
            })
        else {
            return Vec::new();
        };

        // Indirect-decision backward walk across undecided earlier waves `w' < wave`.
        let first_undecided = self.first_undecided_wave;
        let mut decisions: Vec<(u64, Option<Hash32>)> = Vec::new();
        decisions.push((wave, Some(anchor_id)));
        let mut current_anchor = anchor_id;
        for w_prev in (first_undecided..wave).rev() {
            if let Some(prev_round) = w_prev.checked_mul(3)
                && let Some(prev_leader) = wave_leader(&self.committee, epoch_seed, w_prev)
                && let Some(candidates) = self.author_round_vertices.get(&(prev_round, prev_leader))
            {
                let history = self.causal_history(current_anchor);
                let found = candidates.iter().copied().find(|&cand_id| {
                    history.iter().any(|hid| {
                        self.vertices
                            .get(hid)
                            .is_some_and(|hv| self.is_round2_certificate(hv, &cand_id))
                    })
                });
                if let Some(prev_anchor) = found {
                    decisions.push((w_prev, Some(prev_anchor)));
                    current_anchor = prev_anchor;
                } else {
                    decisions.push((w_prev, None));
                }
            } else {
                decisions.push((w_prev, None));
            }
        }
        decisions.reverse();

        let mut committed = Vec::new();
        for (dec_wave, maybe_anchor) in decisions {
            self.decided_waves.insert(dec_wave, maybe_anchor);
            let Some(dec_anchor) = maybe_anchor else {
                continue;
            };
            self.committed_waves.insert(dec_wave);
            let mut wave_ops = Vec::new();
            self.collect_anchor_cone(dec_anchor, max_ops, &mut wave_ops);
            let batch_digest =
                compute_batch_digest(self.committee.epoch, dec_wave, dec_anchor, &wave_ops);
            committed.push(CommittedDagWave {
                epoch: self.committee.epoch,
                wave: dec_wave,
                anchor_id: dec_anchor,
                ordered_ops: wave_ops,
                batch_digest,
            });
        }
        self.first_undecided_wave = wave.saturating_add(1);
        committed
    }

    /// Deterministically linearizes wave `wave` (`anchor_round = 3 * wave`) once the wave leader's
    /// anchor vertex achieves 3-round BFT commit finality (`HardFinal`).
    ///
    /// Delegates to [`Self::linearize_committed_waves`] and returns the entry for `wave`.
    pub fn linearize_committed_wave(
        &mut self,
        epoch_seed: Hash32,
        wave: u64,
        max_ops: usize,
    ) -> Option<CommittedDagWave> {
        let waves = self.linearize_committed_waves(epoch_seed, wave, max_ops);
        waves.into_iter().find(|w| w.wave == wave)
    }

    fn collect_anchor_cone(
        &mut self,
        anchor_id: Hash32,
        max_ops: usize,
        ordered_ops: &mut Vec<Hash32>,
    ) {
        let full_history = self.causal_history(anchor_id);
        // Group round `r+1` vertices inside `full_history` for deterministic `F-02` median timestamps.
        let mut history_by_round: BTreeMap<u64, Vec<Hash32>> = BTreeMap::new();
        for &hid in &full_history {
            if let Some(v) = self.vertices.get(&hid) {
                history_by_round.entry(v.round).or_default().push(hid);
            }
        }

        let mut uncommitted: Vec<(u64, Address, Hash32)> = full_history
            .iter()
            .copied()
            .filter(|vid| !self.committed_vertices.contains(vid))
            .filter_map(|vid| {
                let v = self.vertices.get(&vid)?;
                Some((v.round, v.author, v.id))
            })
            .collect();
        // Process parents before children when computing monotone fair timestamps.
        uncommitted.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

        // HIGH-02: Both `anchor_median` and `raw_median` MUST require a `>= 2f + 1` quorum weight
        // threshold (`quorum_threshold`), never `f + 1`, so `f` Byzantine validators cannot bias
        // fair ordering timestamps outside the honest `[min_honest, max_honest]` envelope.
        let quorum_threshold = u128::from(self.committee.quorum_threshold());
        let anchor_ts = self.vertices.get(&anchor_id).map_or(0, |v| v.timestamp_ms);
        let anchor_median = self
            .vertices
            .get(&anchor_id)
            .and_then(|av| {
                let prev_round = av.round.checked_sub(1)?;
                let mut samples = Vec::new();
                for p in &av.parents {
                    if let Some(pv) = self.vertices.get(p)
                        && pv.round == prev_round
                        && let Some(w) = self.member_weight(&pv.author)
                    {
                        samples.push(crate::ValidatorTimeSample {
                            validator: pv.author,
                            weight: w,
                            reported_unix: pv.timestamp_ms,
                        });
                    }
                }
                crate::bft_median_clock::weighted_median_unix(&samples, quorum_threshold)
            })
            .unwrap_or(anchor_ts);

        let mut fair_ts_map: BTreeMap<Hash32, u64> = BTreeMap::new();
        for &(round, _, vid) in &uncommitted {
            let mut max_parent_ts = 0u64;
            if let Some(v) = self.vertices.get(&vid) {
                for p in &v.parents {
                    if let Some(&pts) = fair_ts_map.get(p) {
                        max_parent_ts = max_parent_ts.max(pts);
                    }
                }
            }
            let raw_median = round
                .checked_add(1)
                .and_then(|r1| history_by_round.get(&r1))
                .and_then(|r1_ids| {
                    let mut samples = Vec::new();
                    for sid in r1_ids {
                        if let Some(sv) = self.vertices.get(sid)
                            && self.is_round1_implicit_vote(sv, &vid)
                            && let Some(w) = self.member_weight(&sv.author)
                        {
                            samples.push(crate::ValidatorTimeSample {
                                validator: sv.author,
                                weight: w,
                                reported_unix: sv.timestamp_ms,
                            });
                        }
                    }
                    crate::bft_median_clock::weighted_median_unix(&samples, quorum_threshold)
                })
                .map_or(anchor_median, |m| m.min(anchor_median));
            fair_ts_map.insert(vid, raw_median.max(max_parent_ts));
        }

        uncommitted.sort_unstable_by(|a, b| {
            let ta = fair_ts_map.get(&a.2).copied().unwrap_or(0);
            let tb = fair_ts_map.get(&b.2).copied().unwrap_or(0);
            ta.cmp(&tb)
                .then(a.0.cmp(&b.0))
                .then(a.1.cmp(&b.1))
                .then(a.2.cmp(&b.2))
        });

        for (_, _, vid) in uncommitted {
            let Some(tx_ids) = self.vertices.get(&vid).map(|v| v.shared_tx_ids.clone()) else {
                continue;
            };
            let mut unique_new = BTreeSet::new();
            for &tx_id in &tx_ids {
                if !self.ordered_ops.contains(&tx_id) {
                    unique_new.insert(tx_id);
                }
            }
            // Stop BEFORE marking `vid` committed if adding it would exceed `max_ops` — unless
            // `ordered_ops` is still empty, in which case commit this single vertex to prevent
            // permanent head-of-line deadlock when one vertex exceeds the caller's `max_ops`.
            if !ordered_ops.is_empty()
                && ordered_ops.len().saturating_add(unique_new.len()) > max_ops
            {
                break;
            }
            self.committed_vertices.insert(vid);
            for tx_id in tx_ids {
                if self.ordered_ops.insert(tx_id) {
                    ordered_ops.push(tx_id);
                }
            }
        }
    }

    #[inline]
    fn member_weight(&self, author: &Address) -> Option<u64> {
        self.committee.get_member(author).map(|m| m.weight)
    }
}

/// Deterministic compute-weighted wave leader selection for anchor round `3 * wave`, seeded by
/// `domain_hash(DAG_BATCH_DOMAIN, &[b"leader", &epoch_seed.0, &wave.to_le_bytes()])`.
pub fn wave_leader(committee: &QuorumCommittee, epoch_seed: Hash32, wave: u64) -> Option<Address> {
    let members = committee.members();
    if members.is_empty() {
        return None;
    }
    let total: u128 = members.iter().map(|m| u128::from(m.weight)).sum();
    if total == 0 {
        return None;
    }
    let h = domain_hash(
        DAG_BATCH_DOMAIN,
        &[b"leader", &epoch_seed.0, &wave.to_le_bytes()],
    );
    let mut draw_bytes = [0u8; 16];
    draw_bytes.copy_from_slice(&h.as_bytes()[..16]);
    let draw = u128::from_le_bytes(draw_bytes);
    let mut target = draw % total;
    for m in members {
        let w = u128::from(m.weight);
        if target < w {
            return Some(m.address);
        }
        target -= w;
    }
    members.last().map(|m| m.address)
}

/// Computes the canonical batch digest over a linearized BFT DAG wave under [`DAG_BATCH_DOMAIN`].
pub fn compute_batch_digest(
    epoch: EpochId,
    wave: u64,
    anchor_id: Hash32,
    ordered_ops: &[Hash32],
) -> Hash32 {
    let mut ops_bytes = Vec::with_capacity(ordered_ops.len().saturating_mul(32));
    for op in ordered_ops {
        ops_bytes.extend_from_slice(op.as_bytes());
    }
    let op_count = u32::try_from(ordered_ops.len()).unwrap_or(u32::MAX);
    domain_hash(
        DAG_BATCH_DOMAIN,
        &[
            &epoch.0.to_le_bytes(),
            &wave.to_le_bytes(),
            anchor_id.as_bytes(),
            &op_count.to_le_bytes(),
            &ops_bytes,
        ],
    )
}

/// A committed, deterministically linearized BFT DAG wave (`CLAIM-CONS-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedDagWave {
    pub epoch: EpochId,
    pub wave: u64,
    pub anchor_id: Hash32,
    pub ordered_ops: Vec<Hash32>,
    pub batch_digest: Hash32,
}

impl CommittedDagWave {
    /// Computes the canonical batch digest for `(epoch, wave, anchor_id, ordered_ops)`.
    #[inline]
    pub fn compute_batch_digest(
        epoch: EpochId,
        wave: u64,
        anchor_id: Hash32,
        ordered_ops: &[Hash32],
    ) -> Hash32 {
        compute_batch_digest(epoch, wave, anchor_id, ordered_ops)
    }
}

/// Chain-bound signing digest for a [`DagOrderVote`] / [`DagOrderCertificate`] under
/// [`DAG_CERT_DOMAIN`].
pub fn dag_order_vote_message(
    chain: &ChainDomain,
    epoch: EpochId,
    wave: u64,
    anchor_id: Hash32,
    batch_digest: Hash32,
) -> Hash32 {
    chain_domain_hash(
        DAG_CERT_DOMAIN,
        chain,
        &[
            &epoch.0.to_le_bytes(),
            &wave.to_le_bytes(),
            anchor_id.as_bytes(),
            batch_digest.as_bytes(),
        ],
    )
}

/// One committee member's signed vote attesting the linearized batch of a committed BFT DAG wave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagOrderVote {
    pub epoch: EpochId,
    pub wave: u64,
    pub anchor_id: Hash32,
    pub batch_digest: Hash32,
    pub validator: Address,
    pub signature: Vec<u8>,
}

impl DagOrderVote {
    /// Chain- and epoch-bound signing message covered by `self.signature`.
    pub fn signing_message(&self, chain: &ChainDomain) -> Hash32 {
        dag_order_vote_message(
            chain,
            self.epoch,
            self.wave,
            self.anchor_id,
            self.batch_digest,
        )
    }

    /// Returns the validator's voting weight if it is a member of `committee` and signed this vote.
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> Option<u64> {
        if committee.epoch != self.epoch {
            return None;
        }
        verify_member_signature(
            committee,
            &self.validator,
            &self.signing_message(chain),
            &self.signature,
        )
    }

    /// Checked deterministic wire encoder returning `Err` if `signature` is empty, exceeds
    /// [`crate::MAX_SEAL_SIGNATURE_BYTES`], or overflows `u16`.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.signature.is_empty() || self.signature.len() > crate::MAX_SEAL_SIGNATURE_BYTES {
            return Err("DagOrderVote signature length out of bounds");
        }
        let sig_len =
            u16::try_from(self.signature.len()).map_err(|_| "DagOrderVote signature > u16::MAX")?;
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.wave.to_le_bytes());
        out.extend_from_slice(self.anchor_id.as_bytes());
        out.extend_from_slice(self.batch_digest.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature);
        Ok(())
    }

    /// Deterministic wire layout: `epoch (8) ‖ wave (8) ‖ anchor_id (32) ‖ batch_digest (32) ‖
    /// validator (32) ‖ sig_len (2) ‖ signature`. Prefer [`Self::try_encode_into`] for untrusted
    /// inputs.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let sig_len = u16::try_from(self.signature.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.wave.to_le_bytes());
        out.extend_from_slice(self.anchor_id.as_bytes());
        out.extend_from_slice(self.batch_digest.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature[..usize::from(sig_len)]);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 8 + 32 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(dag_take_u64(bytes, pos)?);
        let wave = dag_take_u64(bytes, pos)?;
        let anchor_id = Hash32::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let batch_digest = Hash32::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let validator = Address::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let signature = dag_take_signature(bytes, pos)?;
        Some(Self {
            epoch,
            wave,
            anchor_id,
            batch_digest,
            validator,
            signature,
        })
    }

    pub fn try_to_bytes(&self) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.try_encode_into(&mut out)?;
        Ok(out)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let vote = Self::decode_from(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(vote)
    }
}

/// Quorum certificate (`>= 2f + 1` distinct committee weight) over a linearized BFT DAG wave
/// (`CLAIM-CONS-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagOrderCertificate {
    pub epoch: EpochId,
    pub wave: u64,
    pub anchor_id: Hash32,
    pub batch_digest: Hash32,
    pub votes: Vec<(Address, Vec<u8>)>,
}

impl DagOrderCertificate {
    /// Assembles a verified [`DagOrderCertificate`] by grouping verified [`DagOrderVote`]s by
    /// `(epoch, wave, anchor_id, batch_digest)` in deterministic `BTreeMap` order and returning the
    /// first group whose deduplicated committee weight reaches `quorum_threshold`.
    pub fn from_votes(
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        votes: &[DagOrderVote],
    ) -> Option<Self> {
        type VoteKey = (EpochId, u64, Hash32, Hash32);
        let threshold = committee.quorum_threshold_u128();
        let mut groups: BTreeMap<VoteKey, (u128, BTreeMap<Address, Vec<u8>>)> = BTreeMap::new();
        for vote in votes {
            let Some(weight) = vote.verify(chain, committee) else {
                continue;
            };
            let key = (vote.epoch, vote.wave, vote.anchor_id, vote.batch_digest);
            let (acc_weight, collected) = groups.entry(key).or_insert_with(|| (0, BTreeMap::new()));
            collected.entry(vote.validator).or_insert_with(|| {
                *acc_weight = acc_weight.saturating_add(u128::from(weight));
                vote.signature.clone()
            });
        }
        for ((epoch, wave, anchor_id, batch_digest), (acc_weight, collected)) in groups {
            if acc_weight >= threshold && !collected.is_empty() {
                let cert = Self {
                    epoch,
                    wave,
                    anchor_id,
                    batch_digest,
                    votes: collected.into_iter().collect(),
                };
                if cert.verify(chain, committee) {
                    return Some(cert);
                }
            }
        }
        None
    }

    /// `true` iff every signature comes from a distinct member of `committee` (matching
    /// `self.epoch`), verifies cryptographically (including hybrid key bundles), and the total
    /// verified weight reaches [`QuorumCommittee::quorum_threshold`].
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        if committee.epoch != self.epoch
            || self.votes.is_empty()
            || self.votes.len() > committee.members().len()
        {
            return false;
        }
        let message = dag_order_vote_message(
            chain,
            self.epoch,
            self.wave,
            self.anchor_id,
            self.batch_digest,
        );
        let mut seen = BTreeSet::new();
        let mut weight: u128 = 0;
        for (validator, signature) in &self.votes {
            if !seen.insert(*validator) {
                return false;
            }
            match verify_member_signature(committee, validator, &message, signature) {
                Some(w) => weight += u128::from(w),
                None => return false,
            }
        }
        weight >= u128::from(committee.quorum_threshold())
    }

    /// Checked deterministic wire encoder returning `Err` if vote count or any signature violates
    /// protocol bounds. Rolls back `out` on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.votes.is_empty() || self.votes.len() > crate::COMMITTEE_DECODE_BOUND {
            return Err("DagOrderCertificate vote count out of bounds");
        }
        let vote_count =
            u16::try_from(self.votes.len()).map_err(|_| "DagOrderCertificate votes > u16::MAX")?;
        for (_, sig) in &self.votes {
            if sig.is_empty() || sig.len() > crate::MAX_SEAL_SIGNATURE_BYTES {
                return Err("DagOrderCertificate signature length out of bounds");
            }
            if u16::try_from(sig.len()).is_err() {
                return Err("DagOrderCertificate signature > u16::MAX");
            }
        }
        let start = out.len();
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.wave.to_le_bytes());
        out.extend_from_slice(self.anchor_id.as_bytes());
        out.extend_from_slice(self.batch_digest.as_bytes());
        out.extend_from_slice(&vote_count.to_le_bytes());
        for (validator, sig) in &self.votes {
            let Ok(sig_len) = u16::try_from(sig.len()) else {
                out.truncate(start);
                return Err("DagOrderCertificate signature > u16::MAX");
            };
            out.extend_from_slice(validator.as_bytes());
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(sig);
        }
        Ok(())
    }

    /// Deterministic wire layout: `epoch (8) ‖ wave (8) ‖ anchor_id (32) ‖ batch_digest (32) ‖
    /// vote_count (2) ‖ votes`, each `validator (32) ‖ sig_len (2) ‖ signature`. Prefer
    /// [`Self::try_encode_into`] for untrusted inputs.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let vote_count = u16::try_from(self.votes.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.wave.to_le_bytes());
        out.extend_from_slice(self.anchor_id.as_bytes());
        out.extend_from_slice(self.batch_digest.as_bytes());
        out.extend_from_slice(&vote_count.to_le_bytes());
        for (validator, sig) in self.votes.iter().take(usize::from(vote_count)) {
            let sig_len = u16::try_from(sig.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(validator.as_bytes());
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&sig[..usize::from(sig_len)]);
        }
    }

    pub fn encoded_len(&self) -> usize {
        8 + 8
            + 32
            + 32
            + 2
            + self
                .votes
                .iter()
                .map(|(_, sig)| 32 + 2 + sig.len())
                .sum::<usize>()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(dag_take_u64(bytes, pos)?);
        let wave = dag_take_u64(bytes, pos)?;
        let anchor_id = Hash32::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let batch_digest = Hash32::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let count = dag_take_u16(bytes, pos)? as usize;
        if count == 0 || count > crate::COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut votes = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(dag_take_array::<32>(bytes, pos)?);
            let signature = dag_take_signature(bytes, pos)?;
            votes.push((validator, signature));
        }
        Some(Self {
            epoch,
            wave,
            anchor_id,
            batch_digest,
            votes,
        })
    }

    pub fn try_to_bytes(&self) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.try_encode_into(&mut out)?;
        Ok(out)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let cert = Self::decode_from(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(cert)
    }
}

/// Durable anti-equivocation safety state persisted to `dag_votes.bin` so a restarted validator
/// never authors two conflicting DAG vertices for one round or signs two conflicting order votes
/// for one wave (`CLAIM-CONS-01`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DagSafetyState {
    pub epoch: EpochId,
    pub authored_rounds: BTreeMap<u64, Hash32>,
    pub order_votes: BTreeMap<u64, (Hash32, Hash32)>,
}

const DAG_SAFETY_VERSION_V1: u8 = 1;
const DAG_SAFETY_VERSION_V2: u8 = 2;

impl DagSafetyState {
    pub const fn new(epoch: EpochId) -> Self {
        Self {
            epoch,
            authored_rounds: BTreeMap::new(),
            order_votes: BTreeMap::new(),
        }
    }

    /// Records `vertex_id` for `round`. Returns `false` if a different vertex was already authored
    /// for `round` (blocking equivocation).
    pub fn record_authored_round(&mut self, round: u64, vertex_id: Hash32) -> bool {
        match self.authored_rounds.get(&round) {
            Some(&existing) => existing == vertex_id,
            None => {
                self.authored_rounds.insert(round, vertex_id);
                true
            }
        }
    }

    /// Records `(anchor_id, batch_digest)` for `wave`. Returns `false` if a different pair was
    /// already signed for `wave` (blocking equivocation).
    pub fn record_order_vote(
        &mut self,
        wave: u64,
        anchor_id: Hash32,
        batch_digest: Hash32,
    ) -> bool {
        match self.order_votes.get(&wave) {
            Some(&existing) => existing == (anchor_id, batch_digest),
            None => {
                self.order_votes.insert(wave, (anchor_id, batch_digest));
                true
            }
        }
    }

    /// Deterministic fallible V2 wire encoder failing closed if either map exceeds
    /// [`MAX_DAG_SAFETY_ENTRIES`] instead of silently dropping historical anti-equivocation
    /// records (`C-09`).
    pub fn try_encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.authored_rounds.len() > MAX_DAG_SAFETY_ENTRIES
            || self.order_votes.len() > MAX_DAG_SAFETY_ENTRIES
        {
            return Err("DAG safety state exceeds MAX_DAG_SAFETY_ENTRIES");
        }
        let authored_len =
            u32::try_from(self.authored_rounds.len()).map_err(|_| "authored_rounds exceeds u32")?;
        let votes_len =
            u32::try_from(self.order_votes.len()).map_err(|_| "order_votes exceeds u32")?;
        let mut out = Vec::with_capacity(
            1 + 8
                + 4
                + self.authored_rounds.len().saturating_mul(40)
                + 4
                + self.order_votes.len().saturating_mul(72),
        );
        out.push(DAG_SAFETY_VERSION_V2);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&authored_len.to_le_bytes());
        for (&round, vertex_id) in &self.authored_rounds {
            out.extend_from_slice(&round.to_le_bytes());
            out.extend_from_slice(vertex_id.as_bytes());
        }
        out.extend_from_slice(&votes_len.to_le_bytes());
        for (&wave, (anchor_id, batch_digest)) in &self.order_votes {
            out.extend_from_slice(&wave.to_le_bytes());
            out.extend_from_slice(anchor_id.as_bytes());
            out.extend_from_slice(batch_digest.as_bytes());
        }
        Ok(out)
    }

    /// Deterministic V2 wire layout: `version (1) ‖ epoch (8) ‖ authored_count (4) ‖
    /// [round (8) ‖ vertex_id (32)]* ‖ vote_count (4) ‖ [wave (8) ‖ anchor_id (32) ‖ batch_digest (32)]*`.
    /// [`Self::decode`] also accepts legacy V1 records (4-byte `round`).
    ///
    /// Prefer [`Self::try_encode`] so callers explicitly fail closed if `MAX_DAG_SAFETY_ENTRIES`
    /// is exceeded (`C-09`).
    pub fn encode(&self) -> Vec<u8> {
        self.try_encode().unwrap_or_default()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let version = dag_take_array::<1>(bytes, &mut pos)?[0];
        if version != DAG_SAFETY_VERSION_V1 && version != DAG_SAFETY_VERSION_V2 {
            return None;
        }
        let epoch = EpochId(dag_take_u64(bytes, &mut pos)?);
        let authored_count = dag_take_u32(bytes, &mut pos)? as usize;
        if authored_count > MAX_DAG_SAFETY_ENTRIES {
            return None;
        }
        let mut authored_rounds = BTreeMap::new();
        for _ in 0..authored_count {
            let round = if version == DAG_SAFETY_VERSION_V1 {
                u64::from(dag_take_u32(bytes, &mut pos)?)
            } else {
                dag_take_u64(bytes, &mut pos)?
            };
            let vertex_id = Hash32::from_bytes(dag_take_array::<32>(bytes, &mut pos)?);
            if authored_rounds.insert(round, vertex_id).is_some() {
                return None;
            }
        }
        let vote_count = dag_take_u32(bytes, &mut pos)? as usize;
        if vote_count > MAX_DAG_SAFETY_ENTRIES {
            return None;
        }
        let mut order_votes = BTreeMap::new();
        for _ in 0..vote_count {
            let wave = dag_take_u64(bytes, &mut pos)?;
            let anchor_id = Hash32::from_bytes(dag_take_array::<32>(bytes, &mut pos)?);
            let batch_digest = Hash32::from_bytes(dag_take_array::<32>(bytes, &mut pos)?);
            if order_votes
                .insert(wave, (anchor_id, batch_digest))
                .is_some()
            {
                return None;
            }
        }
        if pos != bytes.len() {
            return None;
        }
        Some(Self {
            epoch,
            authored_rounds,
            order_votes,
        })
    }
}

fn dag_take_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let arr = bytes.get(*pos..pos.checked_add(N)?)?.try_into().ok()?;
    *pos += N;
    Some(arr)
}

fn dag_take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    dag_take_array::<2>(bytes, pos).map(u16::from_le_bytes)
}

fn dag_take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    dag_take_array::<4>(bytes, pos).map(u32::from_le_bytes)
}

fn dag_take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    dag_take_array::<8>(bytes, pos).map(u64::from_le_bytes)
}

fn dag_take_signature(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = dag_take_u16(bytes, pos)? as usize;
    if len == 0 || len > crate::MAX_SEAL_SIGNATURE_BYTES {
        return None;
    }
    let sig = bytes.get(*pos..pos.checked_add(len)?)?.to_vec();
    *pos += len;
    Some(sig)
}

/// Computes `SHA3-256(COMMIT_REVEAL_DOMAIN || salt || plaintext_bytes)` for two-phase
/// commit-reveal encrypted ordering (`#10a`).
///
/// Both `COMMIT_REVEAL_DOMAIN` and the 32-byte `salt` have fixed lengths, so concatenation is
/// injective with respect to `(salt, plaintext_bytes)`.
pub fn compute_commit_ciphertext_hash(salt: &[u8; 32], plaintext_bytes: &[u8]) -> Hash32 {
    let mut hasher = xcr_crypto::Sha3_256::new();
    hasher.update(COMMIT_REVEAL_DOMAIN.as_bytes());
    hasher.update(salt);
    hasher.update(plaintext_bytes);
    Hash32::from_bytes(hasher.finalize())
}

/// Phase-1 encrypted transaction commitment awaiting reveal in a subsequent DAG wave (`#10a`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedOrderCommit {
    pub commit_id: Hash32,
    pub sender: Address,
    pub ciphertext_hash: Hash32,
    pub commit_wave: u64,
    pub bond_bits: u128,
}

/// Errors returned by [`CommitRevealOrderPool`] (`#10a`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitRevealError {
    /// Shard commit pool already holds [`MAX_PENDING_COMMITS_PER_SHARD`] pending entries.
    PoolFull,
    /// Posted `bond_bits` is strictly below [`MIN_COMMIT_REVEAL_BOND_BITS`].
    BondBelowMinimum { provided: u128, minimum: u128 },
    /// A pending commit with the same `commit_id` already exists in the pool.
    DuplicateCommit,
    /// No pending commit with the given `commit_id` exists.
    UnknownCommit,
    /// Reveal arrived before `commit_wave + 1`.
    RevealTooEarly,
    /// Reveal arrived strictly after `commit_wave + COMMIT_REVEAL_EXPIRY_WAVES`.
    RevealExpired,
    /// Revealed `SHA3-256(COMMIT_REVEAL_DOMAIN || salt || plaintext_bytes)` did not match
    /// `ciphertext_hash`.
    CiphertextHashMismatch,
}

/// Two-phase commit-reveal encrypted ordering pool with refundable reveal bonds (`#10a`).
///
/// Phase 1 (`submit_commit`) locks a refundable reveal bond (`>= MIN_COMMIT_REVEAL_BOND_BITS`)
/// alongside the blinded `ciphertext_hash` and `commit_wave`. Phase 2 (`reveal_and_verify`)
/// verifies the plaintext and 32-byte salt within `commit_wave + 1 ..= commit_wave + 2` and
/// refunds `bond_bits`. Unrevealed commits older than `COMMIT_REVEAL_EXPIRY_WAVES` are pruned by
/// `expire_and_slash`, routing their slashed bonds to the Security Endurance Pool.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommitRevealOrderPool {
    pending: BTreeMap<Hash32, EncryptedOrderCommit>,
}

impl CommitRevealOrderPool {
    pub const fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    #[inline]
    pub fn get(&self, commit_id: &Hash32) -> Option<&EncryptedOrderCommit> {
        self.pending.get(commit_id)
    }

    /// Registers a Phase-1 encrypted commit, enforcing `bond_bits >= MIN_COMMIT_REVEAL_BOND_BITS`,
    /// `commit_id` uniqueness, and [`MAX_PENDING_COMMITS_PER_SHARD`].
    pub fn submit_commit(&mut self, commit: EncryptedOrderCommit) -> Result<(), CommitRevealError> {
        if commit.bond_bits < MIN_COMMIT_REVEAL_BOND_BITS {
            return Err(CommitRevealError::BondBelowMinimum {
                provided: commit.bond_bits,
                minimum: MIN_COMMIT_REVEAL_BOND_BITS,
            });
        }
        if self.pending.contains_key(&commit.commit_id) {
            return Err(CommitRevealError::DuplicateCommit);
        }
        if self.pending.len() >= MAX_PENDING_COMMITS_PER_SHARD {
            return Err(CommitRevealError::PoolFull);
        }
        self.pending.insert(commit.commit_id, commit);
        Ok(())
    }

    /// Verifies a Phase-2 reveal against `commit_id` within
    /// `commit_wave + 1 ..= commit_wave + COMMIT_REVEAL_EXPIRY_WAVES`, removing the pending
    /// commit and returning the refunded `bond_bits` on success.
    ///
    /// Rejected reveals leave the pending commit intact so a malicious third party cannot grief
    /// an honest sender by submitting a malformed reveal before the honest reveal arrives.
    pub fn reveal_and_verify(
        &mut self,
        commit_id: &Hash32,
        plaintext_bytes: &[u8],
        salt: &[u8; 32],
        reveal_wave: u64,
    ) -> Result<u128, CommitRevealError> {
        let Some(&commit) = self.pending.get(commit_id) else {
            return Err(CommitRevealError::UnknownCommit);
        };
        let Some(earliest_wave) = commit.commit_wave.checked_add(1) else {
            return Err(CommitRevealError::RevealExpired);
        };
        if reveal_wave < earliest_wave {
            return Err(CommitRevealError::RevealTooEarly);
        }
        let latest_wave = commit
            .commit_wave
            .saturating_add(COMMIT_REVEAL_EXPIRY_WAVES);
        if reveal_wave > latest_wave {
            return Err(CommitRevealError::RevealExpired);
        }
        let computed = compute_commit_ciphertext_hash(salt, plaintext_bytes);
        if !xcr_crypto::ct_eq_slice(computed.as_bytes(), commit.ciphertext_hash.as_bytes()) {
            return Err(CommitRevealError::CiphertextHashMismatch);
        }
        self.pending.remove(commit_id);
        Ok(commit.bond_bits)
    }

    /// Prunes all unrevealed commits strictly older than [`COMMIT_REVEAL_EXPIRY_WAVES`] relative
    /// to `current_wave` (`current_wave > commit_wave + COMMIT_REVEAL_EXPIRY_WAVES`) and returns
    /// the total slashed bond bits to be routed to the Security Endurance Pool.
    pub fn expire_and_slash(&mut self, current_wave: u64) -> u128 {
        let mut slashed: u128 = 0;
        self.pending.retain(|_, commit| {
            let expired =
                current_wave.saturating_sub(commit.commit_wave) > COMMIT_REVEAL_EXPIRY_WAVES;
            if expired {
                slashed = slashed.saturating_add(commit.bond_bits);
            }
            !expired
        });
        slashed
    }
}

#[cfg(test)]
mod mysticeti_tests {
    use super::*;

    const CHAIN: ChainDomain = ChainDomain::new("xcr-mysticeti-test", Hash32([0x5a; 32]));

    fn setup(n: u8) -> (QuorumCommittee, Vec<Keypair>, BftDagEngine) {
        let kps: Vec<Keypair> = (1..=n)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
            .collect();
        let members = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 50,
            })
            .collect();
        let comm = QuorumCommittee::new(EpochId(1), members);
        let dag = BftDagEngine::new(comm.clone(), CHAIN);
        (comm, kps, dag)
    }

    /// Proves Mysticeti-C safety under leader equivocation: with `n = 4` (`f = 1`, quorum = 3),
    /// an equivocating leader sending `A` to `f+1` and `A'` to `f+1` (even when `f` Byzantine
    /// validators equivocate in rounds `r+1` and `r+2` to support both!) CANNOT commit both `A`
    /// and `A'`. Also checks that a round `r+1` vertex referencing both `A` and `A'` casts no
    /// implicit vote for either.
    #[test]
    fn equivocating_leader_cannot_commit_both_anchors() {
        let (_, mut kps, mut dag) = setup(7); // n=7, f=2, W=700, Q=467 (5 validators)
        let epoch = EpochId(1);
        // Byzantine validators: 0 (equivocating leader) and 1. Honest: 2, 3, 4, 5, 6.
        let a =
            DagVertex::sign(CHAIN, epoch, 0, &mut kps[0], vec![], vec![Hash32([1; 32])]).unwrap();
        let a_prime =
            DagVertex::sign(CHAIN, epoch, 0, &mut kps[0], vec![], vec![Hash32([2; 32])]).unwrap();
        let mut r0_others = Vec::new();
        for kp in &mut kps[1..] {
            r0_others.push(DagVertex::sign(CHAIN, epoch, 0, kp, vec![], vec![]).unwrap());
        }
        assert!(dag.insert_vertex(a.clone()));
        // Conflicting vertex is stored (liveness) and flagged as equivocation.
        assert!(dag.insert_vertex(a_prime.clone()));
        assert!(dag.equivocators().contains(&(0, kps[0].address())));
        for v in &r0_others {
            assert!(dag.insert_vertex(v.clone()));
        }

        let base_others: Vec<Hash32> = r0_others.iter().map(|v| v.id).collect();
        let mut parents_a = vec![a.id];
        parents_a.extend_from_slice(&base_others[..4]);
        let mut parents_ap = vec![a_prime.id];
        parents_ap.extend_from_slice(&base_others[..4]);

        // Byzantine 0 & 1 equivocate in round 1, voting for BOTH A and A'.
        let mut r1_for_a = Vec::new();
        let mut r1_for_ap = Vec::new();
        for kp in kps.iter_mut().take(2) {
            let va = DagVertex::sign(CHAIN, epoch, 1, kp, parents_a.clone(), vec![]).unwrap();
            let vap = DagVertex::sign(CHAIN, epoch, 1, kp, parents_ap.clone(), vec![]).unwrap();
            assert!(dag.insert_vertex(va.clone()));
            assert!(dag.insert_vertex(vap.clone()));
            r1_for_a.push(va.id);
            r1_for_ap.push(vap.id);
        }
        // Honest 2, 3, 4 (f+1 = 3) see and implicitly vote for A -> total 5/7 for A!
        for kp in kps.iter_mut().take(5).skip(2) {
            let va = DagVertex::sign(CHAIN, epoch, 1, kp, parents_a.clone(), vec![]).unwrap();
            assert!(dag.insert_vertex(va.clone()));
            r1_for_a.push(va.id);
        }
        // Honest 5 sees A', honest 6 sees both A and A' (must cast NO implicit vote for either!).
        let v5 = DagVertex::sign(CHAIN, epoch, 1, &mut kps[5], parents_ap.clone(), vec![]).unwrap();
        assert!(dag.is_round1_implicit_vote(&v5, &a_prime.id));
        assert!(dag.insert_vertex(v5.clone()));
        r1_for_ap.push(v5.id);

        let mut parents_both = vec![a.id, a_prime.id];
        parents_both.extend_from_slice(&base_others[..4]);
        let v6 = DagVertex::sign(CHAIN, epoch, 1, &mut kps[6], parents_both, vec![]).unwrap();
        assert!(!dag.is_round1_implicit_vote(&v6, &a.id));
        assert!(!dag.is_round1_implicit_vote(&v6, &a_prime.id));
        assert!(dag.insert_vertex(v6.clone()));
        r1_for_ap.push(v6.id);

        // Round 2: 5 validators build certificates referencing all 5 supporters of A -> A commits!
        for kp in kps.iter_mut().take(5) {
            let c_a = DagVertex::sign(CHAIN, epoch, 2, kp, r1_for_a.clone(), vec![]).unwrap();
            assert!(dag.insert_vertex(c_a));
        }
        // Even if ALL 7 validators reference A's 3 real supporters + 2 non-supporters in round 2,
        // none of those round-2 vertices certifies A' (only 300 < 467 weight)!
        let mut mixed_ap = r1_for_ap.clone(); // 3 supporters (0,1,5) + 1 abstainer (6)
        mixed_ap.push(r1_for_a[2]); // honest 2 voted for A, NOT A'
        for kp in kps.iter_mut().take(7) {
            let c_ap = DagVertex::sign(CHAIN, epoch, 2, kp, mixed_ap.clone(), vec![]).unwrap();
            assert!(!dag.is_round2_certificate(&c_ap, &a_prime.id));
            assert!(dag.insert_vertex(c_ap));
        }

        assert!(dag.is_committed_3round(&a.id));
        assert!(!dag.is_committed_3round(&a_prime.id));
        assert_eq!(dag.finality_tier(&a.id), Some(FinalityTier::HardFinal));
        assert_eq!(dag.finality_tier(&a_prime.id), None);
    }

    #[test]
    fn optimistic_finality_direct_skip_prune_and_u64_safety_state() {
        let (_, mut kps, mut dag) = setup(6); // W=600, Q=401 (5), OptQ=floor(3000/6)+1=501 (6)
        let epoch = EpochId(1);
        let r0: Vec<DagVertex> = kps
            .iter_mut()
            .map(|kp| DagVertex::sign(CHAIN, epoch, 0, kp, vec![], vec![]).unwrap())
            .collect();
        for v in &r0 {
            assert!(dag.insert_vertex(v.clone()));
        }
        let r0_ids: Vec<Hash32> = r0.iter().map(|v| v.id).collect();
        let anchor = r0[0].id;
        // 5 of 6 round-1 votes = 500 < 501 -> NOT optimistically final yet.
        for kp in kps.iter_mut().take(5) {
            let v1 = DagVertex::sign(CHAIN, epoch, 1, kp, r0_ids.clone(), vec![]).unwrap();
            assert!(dag.insert_vertex(v1));
        }
        assert!(!dag.is_optimistically_final(&anchor));
        // 6th vote -> 600 >= 501 -> OptimisticFinal!
        let v1_last = DagVertex::sign(CHAIN, epoch, 1, &mut kps[5], r0_ids, vec![]).unwrap();
        assert!(dag.insert_vertex(v1_last));
        assert!(dag.is_optimistically_final(&anchor));
        assert_eq!(
            dag.finality_tier(&anchor),
            Some(FinalityTier::OptimisticFinal)
        );

        // Direct skip when leader is missing:
        let seed = Hash32([0x99; 32]);
        let (_, mut kps2, mut dag2) = setup(4); // W=400, Q=267 (3)
        let leader = wave_leader(dag2.committee(), seed, 0).unwrap();
        let mut present = Vec::new();
        for kp in &mut kps2 {
            if kp.address() != leader {
                let v = DagVertex::sign(CHAIN, epoch, 0, kp, vec![], vec![]).unwrap();
                present.push(v.id);
                assert!(dag2.insert_vertex(v));
            }
        }
        assert!(!dag2.is_wave_skipped_direct(seed, 0));
        for kp in &mut kps2 {
            if kp.address() != leader {
                let v1 = DagVertex::sign(CHAIN, epoch, 1, kp, present.clone(), vec![]).unwrap();
                assert!(dag2.insert_vertex(v1));
            }
        }
        assert!(dag2.is_wave_skipped_direct(seed, 0));

        // Prune before round 1 is clamped to 0 while wave 0 is undecided / uncommitted.
        dag2.prune_before_round(1);
        assert_eq!(dag2.round_vertices(0).len(), 3);
        assert_eq!(dag2.round_vertices(1).len(), 3);

        // DagSafetyState persists u64 rounds > u32::MAX.
        let mut safety = DagSafetyState::new(epoch);
        let big_round = u64::from(u32::MAX) + 42;
        assert!(safety.record_authored_round(big_round, anchor));
        assert!(!safety.record_authored_round(big_round, Hash32([0xee; 32])));
        let decoded = DagSafetyState::decode(&safety.encode()).unwrap();
        assert_eq!(decoded, safety);
    }

    #[test]
    fn direct_vs_indirect_linearization_matches_batch_digest_and_resists_hol_deadlock() {
        let (comm, mut kps, mut node_a) = setup(4); // W=400, Q=267 (3)
        let mut node_b = BftDagEngine::new(comm.clone(), CHAIN);
        let mut node_hol = BftDagEngine::new(comm.clone(), CHAIN);
        let epoch = EpochId(1);
        let seed = Hash32([0x77; 32]);

        let mut prev_ids: Vec<Hash32> = Vec::new();
        let mut all_verts = Vec::new();
        let shared_tx = Hash32([0xdd; 32]);
        for r in 0..=5u64 {
            let mut round_ids = Vec::new();
            for (i, kp) in kps.iter_mut().enumerate() {
                let mut txs = vec![
                    Hash32([((r as u8) << 4) | (i as u8); 32]),
                    Hash32([0x80 | ((r as u8) << 4) | (i as u8); 32]),
                    Hash32([0xc0 | ((r as u8) << 4) | (i as u8); 32]),
                ];
                if r == 0 || r == 4 {
                    txs.push(shared_tx);
                }
                let v = DagVertex::sign_with_timestamp(
                    CHAIN,
                    epoch,
                    r,
                    kp,
                    prev_ids.clone(),
                    txs,
                    1_000 + r * 100,
                )
                .unwrap();
                round_ids.push(v.id);
                all_verts.push(v);
            }
            prev_ids = round_ids;
        }
        for v in &all_verts {
            assert!(node_a.insert_vertex(v.clone()));
            assert!(node_b.insert_vertex(v.clone()));
            assert!(node_hol.insert_vertex(v.clone()));
        }

        // Node A linearizes wave 0 directly, then wave 1 directly.
        let a_w0 = node_a.linearize_committed_wave(seed, 0, 100).unwrap();
        let a_w1 = node_a.linearize_committed_wave(seed, 1, 100).unwrap();

        // Node B skips wave 0 and indirectly decides wave 0 while linearizing wave 1.
        let b_waves = node_b.linearize_committed_waves(seed, 1, 100);
        assert_eq!(b_waves.len(), 2);
        assert_eq!(b_waves[0], a_w0);
        assert_eq!(b_waves[1], a_w1);
        assert_eq!(b_waves[1].batch_digest, a_w1.batch_digest);

        // Safe prune: after wave 0 and wave 1 are decided (all r0..=r2 vertices committed in wave 1's
        // cone), pruning before round 3 removes r0..=r2 and wave 0 metadata while preserving `shared_tx`
        // (still referenced in round 4) in `ordered_ops`.
        node_a.prune_before_round(100);
        assert!(node_a.round_vertices(0).is_empty());
        assert!(node_a.round_vertices(2).is_empty());
        assert!(!node_a.round_vertices(3).is_empty());
        assert_eq!(node_a.decided_wave(0), None);
        assert!(!node_a.is_wave_committed(0));
        assert!(node_a.is_wave_committed(1));
        assert!(node_a.ordered_ops.contains(&shared_tx));

        // HoL deadlock prevention: `max_ops = 1` is smaller than the 4 ops in the round-0 anchor,
        // yet `collect_anchor_cone` still commits that single vertex rather than returning empty.
        let hol_w0 = node_hol.linearize_committed_wave(seed, 0, 1).unwrap();
        assert_eq!(hol_w0.ordered_ops.len(), 4);

        // Equivocation slot cap: at most `MAX_EQUIVOCATION_VERTICES_PER_SLOT` (4) distinct vertices
        // per `(round, author)`.
        let mut cap_dag = BftDagEngine::new(comm.clone(), CHAIN);
        for k in 0..=MAX_EQUIVOCATION_VERTICES_PER_SLOT {
            let v = DagVertex::sign(
                CHAIN,
                epoch,
                0,
                &mut kps[0],
                vec![],
                vec![Hash32([k as u8; 32])],
            )
            .unwrap();
            let accepted = cap_dag.insert_vertex(v);
            assert_eq!(accepted, k < MAX_EQUIVOCATION_VERTICES_PER_SLOT);
        }

        // `DagOrderCertificate::from_votes` ignores a poisoned minority/forged `votes[0]`.
        let fake_vote = DagOrderVote {
            epoch,
            wave: 99,
            anchor_id: Hash32([0xee; 32]),
            batch_digest: Hash32([0xff; 32]),
            validator: kps[0].address(),
            signature: vec![0u8; 64],
        };
        let msg = dag_order_vote_message(&CHAIN, epoch, 1, a_w1.anchor_id, a_w1.batch_digest);
        let mut votes = vec![fake_vote];
        for kp in &mut kps[1..4] {
            votes.push(DagOrderVote {
                epoch,
                wave: 1,
                anchor_id: a_w1.anchor_id,
                batch_digest: a_w1.batch_digest,
                validator: kp.address(),
                signature: kp.sign(msg.as_bytes()).to_bytes(),
            });
        }
        let cert = DagOrderCertificate::from_votes(&CHAIN, &comm, &votes).unwrap();
        assert_eq!(cert.wave, 1);
        assert_eq!(cert.batch_digest, a_w1.batch_digest);
        assert!(cert.verify(&CHAIN, &comm));
    }

    #[test]
    fn commit_reveal_pool_enforces_refund_wrong_plaintext_expiry_slash_and_shard_cap() {
        let mut pool = CommitRevealOrderPool::new();
        let sender = Address::from_bytes([0x11; 32]);
        let salt = [0x42u8; 32];
        let plaintext = b"swap 100 XCR -> USDC min_out=95";
        let ciphertext_hash = compute_commit_ciphertext_hash(&salt, plaintext);
        let commit_id = Hash32([0x01; 32]);

        // Below-minimum bond is rejected.
        let low_bond = EncryptedOrderCommit {
            commit_id,
            sender,
            ciphertext_hash,
            commit_wave: 10,
            bond_bits: MIN_COMMIT_REVEAL_BOND_BITS - 1,
        };
        assert_eq!(
            pool.submit_commit(low_bond),
            Err(CommitRevealError::BondBelowMinimum {
                provided: MIN_COMMIT_REVEAL_BOND_BITS - 1,
                minimum: MIN_COMMIT_REVEAL_BOND_BITS,
            })
        );
        assert!(pool.is_empty());

        // Valid commit accepted; duplicate commit_id rejected.
        let commit = EncryptedOrderCommit {
            commit_id,
            sender,
            ciphertext_hash,
            commit_wave: 10,
            bond_bits: MIN_COMMIT_REVEAL_BOND_BITS + 5_000,
        };
        assert_eq!(pool.submit_commit(commit), Ok(()));
        assert_eq!(
            pool.submit_commit(commit),
            Err(CommitRevealError::DuplicateCommit)
        );
        assert_eq!(pool.pending_count(), 1);

        // Same-wave reveal is too early; wrong plaintext or wrong salt is rejected without
        // evicting the commit.
        assert_eq!(
            pool.reveal_and_verify(&commit_id, plaintext, &salt, 10),
            Err(CommitRevealError::RevealTooEarly)
        );
        assert_eq!(
            pool.reveal_and_verify(&commit_id, b"forged order", &salt, 11),
            Err(CommitRevealError::CiphertextHashMismatch)
        );
        let mut wrong_salt = salt;
        wrong_salt[0] ^= 0x01;
        assert_eq!(
            pool.reveal_and_verify(&commit_id, plaintext, &wrong_salt, 11),
            Err(CommitRevealError::CiphertextHashMismatch)
        );
        assert_eq!(pool.pending_count(), 1);

        // Reveal past commit_wave + 2 is expired.
        assert_eq!(
            pool.reveal_and_verify(&commit_id, plaintext, &salt, 13),
            Err(CommitRevealError::RevealExpired)
        );

        // Valid reveal in commit_wave + 2 succeeds and refunds full bond_bits.
        let refunded = pool
            .reveal_and_verify(&commit_id, plaintext, &salt, 12)
            .unwrap();
        assert_eq!(refunded, MIN_COMMIT_REVEAL_BOND_BITS + 5_000);
        assert!(pool.is_empty());
        assert_eq!(
            pool.reveal_and_verify(&commit_id, plaintext, &salt, 12),
            Err(CommitRevealError::UnknownCommit)
        );

        // 2-wave expiry slashing: commits at waves 20 and 21 survive at wave 22; at wave 23
        // only wave-20 expires and is slashed, and at wave 24 wave-21 expires and is slashed.
        let c20 = EncryptedOrderCommit {
            commit_id: Hash32([0x20; 32]),
            sender,
            ciphertext_hash,
            commit_wave: 20,
            bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
        };
        let c21 = EncryptedOrderCommit {
            commit_id: Hash32([0x21; 32]),
            sender,
            ciphertext_hash,
            commit_wave: 21,
            bond_bits: MIN_COMMIT_REVEAL_BOND_BITS * 2,
        };
        pool.submit_commit(c20).unwrap();
        pool.submit_commit(c21).unwrap();
        assert_eq!(pool.expire_and_slash(22), 0);
        assert_eq!(pool.pending_count(), 2);
        assert_eq!(pool.expire_and_slash(23), MIN_COMMIT_REVEAL_BOND_BITS);
        assert_eq!(pool.pending_count(), 1);
        assert_eq!(pool.expire_and_slash(24), MIN_COMMIT_REVEAL_BOND_BITS * 2);
        assert!(pool.is_empty());

        // 2,048 per-shard cap enforcement.
        for i in 0..MAX_PENDING_COMMITS_PER_SHARD {
            let mut id_bytes = [0u8; 32];
            id_bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            pool.submit_commit(EncryptedOrderCommit {
                commit_id: Hash32(id_bytes),
                sender,
                ciphertext_hash,
                commit_wave: 100,
                bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
            })
            .unwrap();
        }
        assert_eq!(pool.pending_count(), MAX_PENDING_COMMITS_PER_SHARD);
        let overflow = EncryptedOrderCommit {
            commit_id: Hash32([0xff; 32]),
            sender,
            ciphertext_hash,
            commit_wave: 100,
            bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
        };
        assert_eq!(
            pool.submit_commit(overflow),
            Err(CommitRevealError::PoolFull)
        );

        // Expiring all 2,048 commits slashes their full combined bond and frees capacity.
        let total_slashed = pool.expire_and_slash(100 + COMMIT_REVEAL_EXPIRY_WAVES + 1);
        assert_eq!(
            total_slashed,
            (MAX_PENDING_COMMITS_PER_SHARD as u128) * MIN_COMMIT_REVEAL_BOND_BITS
        );
        assert!(pool.is_empty());
        assert_eq!(pool.submit_commit(overflow), Ok(()));
    }

    /// Regression test for `C-04`: 1 Byzantine validator flooding 4 unreferenced equivocations
    /// into `(round 0, byz)` MUST NOT stall honest round-1 vertices referencing a 5th valid
    /// equivocating vertex `b4` from `(round 0, byz)`.
    #[test]
    fn c04_single_byzantine_equivocation_flood_cannot_stall_honest_descendants() {
        let (_, mut kps, mut dag) = setup(4);
        let epoch = EpochId(1);

        // Honest validators 1, 2, 3 publish round-0 vertices.
        let mut honest_r0 = Vec::new();
        for (i, kp) in kps.iter_mut().enumerate().skip(1) {
            let v = DagVertex::sign(
                CHAIN,
                epoch,
                0,
                kp,
                vec![],
                vec![Hash32([0x10 + i as u8; 32])],
            )
            .unwrap();
            honest_r0.push(v.id);
            assert!(dag.insert_vertex(v));
        }

        // Byzantine validator 0 floods 4 unreferenced equivocating vertices (`b0..b3`) filling the slot cap.
        for k in 0..MAX_EQUIVOCATION_VERTICES_PER_SLOT {
            let spam = DagVertex::sign(
                CHAIN,
                epoch,
                0,
                &mut kps[0],
                vec![],
                vec![Hash32([0xa0 + k as u8; 32])],
            )
            .unwrap();
            assert!(dag.insert_vertex(spam));
        }

        // Byzantine validator 0 also privately sent a 5th vertex `b4` to honest validator 1.
        let b4 = DagVertex::sign(
            CHAIN,
            epoch,
            0,
            &mut kps[0],
            vec![],
            vec![Hash32([0xf4; 32])],
        )
        .unwrap();
        // Before any honest peer references `b4`, it is rejected as unreferenced spam past the cap.
        assert!(!dag.insert_vertex(b4.clone()));

        // Honest validator 1 creates a round-1 vertex referencing `b4` + honest round-0 quorum.
        let mut r1_parents = honest_r0.clone();
        r1_parents.push(b4.id);
        let honest_r1 = DagVertex::sign(
            CHAIN,
            epoch,
            1,
            &mut kps[1],
            r1_parents,
            vec![Hash32([0x55; 32])],
        )
        .unwrap();
        // First arrival of `honest_r1` records `b4` as peer-requested by `kps[1]`.
        assert!(!dag.insert_vertex(honest_r1.clone()));
        // Now fetching `b4` evicts an unreferenced equivocation and admits `b4`, unblocking `honest_r1`!
        assert!(dag.insert_vertex(b4.clone()));
        assert!(dag.vertex(&b4.id).is_some());
        assert!(dag.insert_vertex(honest_r1.clone()));
        assert!(dag.vertex(&honest_r1.id).is_some());
    }

    /// Regression test for `05 HIGH-02`: `collect_anchor_cone` `raw_median` MUST require `2f + 1`
    /// weight (not `f + 1`) so `f` Byzantine validators + 1 early supporter cannot forge a low
    /// fair-ordering timestamp ahead of honestly-ordered transactions.
    #[test]
    fn high02_collect_anchor_cone_requires_2f_plus_1_for_fair_ordering_median() {
        let seed = Hash32([0x91; 32]);
        let (committee, mut kps, mut dag) = setup(4);
        let epoch = EpochId(1);
        // Total weight = 400 (each member = 100); f+1 = 134 (2 nodes), 2f+1 = 267 (3 nodes).

        let tx_early = Hash32([0xaa; 32]);
        let tx_late_spoofed = Hash32([0xbb; 32]);
        let leader = wave_leader(&committee, seed, 1).unwrap();
        let leader_idx = kps
            .iter()
            .position(|k| k.address() == leader)
            .expect("leader in committee");

        // Round 0: all 4 validators publish at t = 1_000.
        let mut r0_ids = Vec::new();
        for (i, kp) in kps.iter_mut().enumerate() {
            let v = DagVertex::sign_with_timestamp(
                CHAIN,
                epoch,
                0,
                kp,
                vec![],
                vec![Hash32([0x01 + i as u8; 32])],
                1_000,
            )
            .unwrap();
            r0_ids.push(v.id);
            assert!(dag.insert_vertex(v));
        }

        // Round 1:
        // - v1_a (author 0) carries `tx_early` and will be referenced by ALL 4 round-2 vertices at t=2_000.
        // - v1_b (author 1) carries `tx_late_spoofed` and is referenced by ONLY 2 round-2 vertices
        //   (weight 200: >= f+1 = 134, but < 2f+1 = 267!) with backdated timestamp t=1_001!
        let v1_a = DagVertex::sign_with_timestamp(
            CHAIN,
            epoch,
            1,
            &mut kps[0],
            r0_ids.clone(),
            vec![tx_early],
            1_500,
        )
        .unwrap();
        let v1_b = DagVertex::sign_with_timestamp(
            CHAIN,
            epoch,
            1,
            &mut kps[1],
            r0_ids.clone(),
            vec![tx_late_spoofed],
            1_500,
        )
        .unwrap();
        let v1_c = DagVertex::sign_with_timestamp(
            CHAIN,
            epoch,
            1,
            &mut kps[2],
            r0_ids.clone(),
            vec![],
            1_500,
        )
        .unwrap();
        let v1_d = DagVertex::sign_with_timestamp(
            CHAIN,
            epoch,
            1,
            &mut kps[3],
            r0_ids.clone(),
            vec![],
            1_500,
        )
        .unwrap();
        for v in [&v1_a, &v1_b, &v1_c, &v1_d] {
            assert!(dag.insert_vertex(v.clone()));
        }

        // Round 2:
        // - Members 0, 1 backdate `t = 1_001` and reference `[v1_a, v1_b, v1_c]`.
        // - Members 2, 3 report honest `t = 2_000` and reference `[v1_a, v1_c, v1_d]` (NOT `v1_b`).
        // With `f+1`, `v1_b` got `raw_median = 1_001 < v1_a's 2_000`, jumping ahead of `tx_early`!
        // With `2f+1`, `v1_b` only has 200 < 267 r2 votes so it falls back to `anchor_median = 2_000`,
        // while `v1_a` gets `2_000` (and has smaller author address order, or equal round/ts tie-break).
        let mut r2_ids = Vec::new();
        for (i, kp) in kps.iter_mut().enumerate() {
            let (parents, ts) = if i < 2 {
                (vec![v1_a.id, v1_b.id, v1_c.id], 1_001)
            } else {
                (vec![v1_a.id, v1_c.id, v1_d.id], 2_000)
            };
            let v =
                DagVertex::sign_with_timestamp(CHAIN, epoch, 2, kp, parents, vec![], ts).unwrap();
            r2_ids.push(v.id);
            assert!(dag.insert_vertex(v));
        }

        // Round 3 (wave 1 anchor round = 3), Round 4, Round 5 to commit wave 1 anchor directly.
        let mut r3_ids = Vec::new();
        for (i, kp) in kps.iter_mut().enumerate() {
            let v =
                DagVertex::sign_with_timestamp(CHAIN, epoch, 3, kp, r2_ids.clone(), vec![], 3_000)
                    .unwrap();
            if i == leader_idx {
                r3_ids.insert(0, v.id);
            } else {
                r3_ids.push(v.id);
            }
            assert!(dag.insert_vertex(v));
        }
        let mut r4_ids = Vec::new();
        for kp in kps.iter_mut() {
            let v =
                DagVertex::sign_with_timestamp(CHAIN, epoch, 4, kp, r3_ids.clone(), vec![], 4_000)
                    .unwrap();
            r4_ids.push(v.id);
            assert!(dag.insert_vertex(v));
        }
        for kp in kps.iter_mut() {
            let v =
                DagVertex::sign_with_timestamp(CHAIN, epoch, 5, kp, r4_ids.clone(), vec![], 5_000)
                    .unwrap();
            assert!(dag.insert_vertex(v));
        }

        let committed = dag
            .linearize_committed_wave(seed, 1, 100)
            .expect("wave 1 commits");
        let pos_early = committed
            .ordered_ops
            .iter()
            .position(|x| *x == tx_early)
            .expect("tx_early present");
        let pos_spoofed = committed
            .ordered_ops
            .iter()
            .position(|x| *x == tx_late_spoofed)
            .expect("tx_late_spoofed present");
        // Verify deterministic ordering: `v1_a` (4/4 honest quorum at t=2_000, with 2/4 at 1_001
        // => weighted median = 2_000) vs `v1_b` (only 2/4 < 2f+1 => falls back to `anchor_median`
        // = 2_000; tie-broken strictly by `(round, author)` rather than spoofed `1_001`!).
        let expected_early_first = v1_a.author < v1_b.author;
        assert_eq!(
            pos_early < pos_spoofed,
            expected_early_first,
            "2f+1 fair-ordering threshold must prevent minority backdating (1_001) from overriding tie-break"
        );
    }
}
