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

//! **Adaptive batched validator votes and quorum certificates** (`docs/QUANTUM_READINESS.md` D6,
//! §6.3, §3.3).
//!
//! - A validator signs one **batch root**: the Merkle root over the ids of every transaction it
//!   is voting for at that moment. When it's idle that batch holds one transaction, so latency is
//!   exactly that of signing a single vote; under load one signature covers many transactions.
//!   This is what makes larger (quantum-safe) validator signatures affordable later.
//! - Each transaction still gets its own [`BatchVote`]: the signature plus an [`InclusionProof`]
//!   showing the transaction is in the signed batch, so settlement stays one round trip.
//! - A [`QuorumCertificate`] is a set of such votes from distinct committee members whose weight
//!   reaches the quorum threshold. Peers verify it before treating a transaction as final.
//!
//! The Merkle tree is domain separated (leaf, node and root tags), promotes an unpaired node
//! instead of duplicating it, and commits to the leaf count in the root, so a proof can't be
//! replayed for a different tree shape (the CVE-2012-2459 class of bug).

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use xcr_crypto::{Keypair, Signature, SignatureScheme, chain_domain_hash, domain_hash};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

use crate::QuorumCommittee;

const LEAF_TAG: &str = "XCR.CONSENSUS.VOTE_LEAF.V1";
const NODE_TAG: &str = "XCR.CONSENSUS.VOTE_NODE.V1";
const ROOT_TAG: &str = "XCR.CONSENSUS.VOTE_ROOT.V1";
const VOTE_TAG: &str = "XCR.CONSENSUS.BATCH_VOTE.V2";

/// Most transactions one batch signature may cover.
pub const MAX_VOTE_BATCH: usize = 1_024;
/// Proof depth for [`MAX_VOTE_BATCH`] leaves (`ceil(log2(1024))`).
pub const MAX_PROOF_DEPTH: usize = 10;
/// Longest accepted batch vote signature (`36,864 B` = `36 KiB`) (`[E-04]`), accommodating
/// post-lattice `SLH-DSA-256s` (`0x07`, `29,857 B`) alongside `HybridSchnorr25519MlDsa65`,
/// `HybridMlDsa87`, and `SLH-DSA-128s`.
pub const MAX_VOTE_SIGNATURE_BYTES: usize = 36_864;

fn leaf(tx_id: &Hash32) -> Hash32 {
    domain_hash(LEAF_TAG, &[tx_id.as_bytes()])
}

fn node(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(NODE_TAG, &[left.as_bytes(), right.as_bytes()])
}

fn seal_root(leaf_count: u32, top: &Hash32) -> Hash32 {
    domain_hash(ROOT_TAG, &[&leaf_count.to_le_bytes(), top.as_bytes()])
}

/// The message a validator signs for a batch: bound to the network and its genesis, the epoch
/// and the root.
pub fn batch_vote_message(chain: &ChainDomain, epoch: EpochId, root: &Hash32) -> Hash32 {
    chain_domain_hash(VOTE_TAG, chain, &[&epoch.0.to_le_bytes(), root.as_bytes()])
}

/// Shows that one transaction id is a leaf of a batch with `leaf_count` leaves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof {
    pub leaf_count: u32,
    pub index: u32,
    pub siblings: Vec<Hash32>,
}

impl InclusionProof {
    /// Checked encoder returning `Err` if `siblings.len() > MAX_PROOF_DEPTH`.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.siblings.len() > MAX_PROOF_DEPTH {
            return Err("InclusionProof siblings exceed MAX_PROOF_DEPTH");
        }
        let sib_count =
            u8::try_from(self.siblings.len()).map_err(|_| "InclusionProof siblings > u8::MAX")?;
        out.extend_from_slice(&self.leaf_count.to_le_bytes());
        out.extend_from_slice(&self.index.to_le_bytes());
        out.push(sib_count);
        for s in &self.siblings {
            out.extend_from_slice(s.as_bytes());
        }
        Ok(())
    }

    /// `leaf_count (4) ‖ index (4) ‖ sibling count (1) ‖ siblings`. Prefer
    /// [`Self::try_encode_into`] for untrusted inputs.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let sib_count = u8::try_from(self.siblings.len()).unwrap_or(u8::MAX);
        out.extend_from_slice(&self.leaf_count.to_le_bytes());
        out.extend_from_slice(&self.index.to_le_bytes());
        out.push(sib_count);
        for s in self.siblings.iter().take(usize::from(sib_count)) {
            out.extend_from_slice(s.as_bytes());
        }
    }

    pub fn encoded_len(&self) -> usize {
        4 + 4 + 1 + 32 * self.siblings.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let leaf_count = take_u32(bytes, pos)?;
        let index = take_u32(bytes, pos)?;
        let sib_count = *bytes.get(*pos)? as usize;
        *pos += 1;
        if sib_count > MAX_PROOF_DEPTH {
            return None;
        }
        let mut siblings = Vec::with_capacity(sib_count);
        for _ in 0..sib_count {
            siblings.push(Hash32::from_bytes(take_array::<32>(bytes, pos)?));
        }
        Some(Self {
            leaf_count,
            index,
            siblings,
        })
    }

    /// Recomputes the batch root for `tx_id`, or `None` if the proof is malformed.
    pub fn root_for(&self, tx_id: &Hash32) -> Option<Hash32> {
        let leaf_count = self.leaf_count as usize;
        if leaf_count == 0
            || leaf_count > MAX_VOTE_BATCH
            || self.index as usize >= leaf_count
            || self.siblings.len() > MAX_PROOF_DEPTH
        {
            return None;
        }
        let mut current = leaf(tx_id);
        let mut idx = self.index as usize;
        let mut level_len = leaf_count;
        let mut siblings = self.siblings.iter();
        while level_len > 1 {
            let promoted = idx == level_len - 1 && !level_len.is_multiple_of(2);
            if !promoted {
                let sibling = siblings.next()?;
                current = if idx.is_multiple_of(2) {
                    node(&current, sibling)
                } else {
                    node(sibling, &current)
                };
            }
            idx /= 2;
            level_len = level_len.div_ceil(2);
        }
        if siblings.next().is_some() {
            return None;
        }
        Some(seal_root(self.leaf_count, &current))
    }
}

/// A Merkle tree over the transaction ids one validator votes for in a single signature.
#[derive(Clone, Debug)]
pub struct VoteBatch {
    tx_ids: Vec<Hash32>,
    levels: Vec<Vec<Hash32>>,
    root: Hash32,
}

impl VoteBatch {
    /// Builds a batch over `tx_ids` (1 to [`MAX_VOTE_BATCH`] ids, duplicates removed by caller).
    ///
    /// ```
    /// use xcr_consensus::VoteBatch;
    /// use xcr_primitives::Hash32;
    ///
    /// let tx0 = Hash32::from_bytes([0x01; 32]);
    /// let tx1 = Hash32::from_bytes([0x02; 32]);
    /// let batch = VoteBatch::new(vec![tx0, tx1]).expect("valid batch");
    /// let proof = batch.proof(1).expect("proof for index 1");
    /// assert_eq!(proof.root_for(&tx1), Some(batch.root()));
    /// ```
    pub fn new(tx_ids: Vec<Hash32>) -> Option<Self> {
        if tx_ids.is_empty() || tx_ids.len() > MAX_VOTE_BATCH {
            return None;
        }
        let leaf_count = u32::try_from(tx_ids.len()).ok()?;
        let mut levels = vec![tx_ids.iter().map(leaf).collect::<Vec<_>>()];
        while levels.last()?.len() > 1 {
            let prev = levels.last()?;
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            let mut idx = 0usize;
            while idx < prev.len() {
                if idx + 1 < prev.len() {
                    next.push(node(&prev[idx], &prev[idx + 1]));
                } else {
                    next.push(prev[idx]);
                }
                idx += 2;
            }
            levels.push(next);
        }
        let root = seal_root(leaf_count, levels.last()?.first()?);
        Some(Self {
            tx_ids,
            levels,
            root,
        })
    }

    #[inline]
    pub const fn root(&self) -> Hash32 {
        self.root
    }

    #[inline]
    pub fn tx_ids(&self) -> &[Hash32] {
        &self.tx_ids
    }

    /// Inclusion proof for the leaf at `index`.
    pub fn proof(&self, index: usize) -> Option<InclusionProof> {
        if index >= self.tx_ids.len() {
            return None;
        }
        let mut siblings = Vec::new();
        let mut idx = index;
        for level in &self.levels[..self.levels.len() - 1] {
            let promoted = idx == level.len() - 1 && !level.len().is_multiple_of(2);
            if !promoted {
                siblings.push(level[idx ^ 1]);
            }
            idx /= 2;
        }
        Some(InclusionProof {
            leaf_count: u32::try_from(self.tx_ids.len()).ok()?,
            index: u32::try_from(index).ok()?,
            siblings,
        })
    }

    /// Signs this batch's root once with `validator_kp` and returns the signature bytes.
    pub fn sign(&self, validator_kp: &mut Keypair, chain: &ChainDomain, epoch: EpochId) -> Vec<u8> {
        let msg = batch_vote_message(chain, epoch, &self.root);
        validator_kp.sign(msg.as_bytes()).to_bytes()
    }

    /// The per-transaction vote for the leaf at `index`, carrying the batch signature.
    pub fn vote(&self, index: usize, validator: Address, signature: &[u8]) -> Option<BatchVote> {
        Some(BatchVote {
            validator,
            proof: self.proof(index)?,
            signature: signature.to_vec(),
        })
    }
}

type VoteCacheKey = (Hash32, Address, EpochId, Hash32, Hash32);

/// Remembers batch signatures already verified, so one batch costs one signature check no
/// matter how many of its transactions arrive. Bounded; oldest entries are forgotten first.
#[derive(Debug, Default)]
pub struct VerifiedVoteCache {
    seen: BTreeSet<VoteCacheKey>,
    order: VecDeque<VoteCacheKey>,
}

impl VerifiedVoteCache {
    pub const CAPACITY: usize = 8_192;

    fn contains(&self, key: &VoteCacheKey) -> bool {
        self.seen.contains(key)
    }

    fn insert(&mut self, key: VoteCacheKey) {
        if self.seen.insert(key) {
            self.order.push_back(key);
            while self.order.len() > Self::CAPACITY {
                if let Some(old) = self.order.pop_front() {
                    self.seen.remove(&old);
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// One validator's vote for one transaction: the batch signature and the transaction's proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchVote {
    pub validator: Address,
    pub proof: InclusionProof,
    pub signature: Vec<u8>,
}

impl BatchVote {
    /// Verifies this vote for `tx_id` against `committee` and returns the validator's weight.
    /// Signatures already in `cache` are not checked again.
    #[must_use]
    pub fn verify(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        tx_id: &Hash32,
        cache: Option<&mut VerifiedVoteCache>,
    ) -> Option<u64> {
        // H-2: Bound signature size BEFORE hashing or consulting the verified cache, and bind the
        // cache key to `(chain_domain, validator, epoch, root, sha256(&self.signature))` so a
        // forged, empty, or cross-chain signature can never hit a warmed cache entry.
        if self.signature.is_empty() || self.signature.len() > MAX_VOTE_SIGNATURE_BYTES {
            return None;
        }
        let member = committee.get_member(&self.validator)?;
        let root = self.proof.root_for(tx_id)?;
        let chain_key = chain_domain_hash("XCR.CONSENSUS.VOTE_CACHE.CHAIN.V1", chain, &[]);
        let sig_hash = Hash32::from_bytes(xcr_crypto::sha256::sha256(&self.signature));
        let key: VoteCacheKey = (chain_key, self.validator, committee.epoch, root, sig_hash);
        if cache.as_ref().is_some_and(|c| c.contains(&key)) {
            return Some(member.weight);
        }
        let sig = Signature::from_bytes(&self.signature)?;
        let msg = batch_vote_message(chain, committee.epoch, &root);
        // Hybrid ML-DSA-65 validators' votes carry no key bundle: it comes from the committee's
        // registry. Hybrid ML-DSA-87 uses `key_bundle87` if attached or embedded key bytes;
        // post-lattice SLH-DSA-128s/f and SLH-DSA-256s (`0x07`, 29,857 B) verify directly (`[E-04]`).
        let valid = match member.public_key.scheme {
            SignatureScheme::HybridSchnorr25519MlDsa65 => {
                committee.key_bundle(&self.validator).is_some_and(|bundle| {
                    member
                        .public_key
                        .verify_with_key_bundle(msg.as_bytes(), &sig, bundle)
                })
            }
            SignatureScheme::HybridMlDsa87 => {
                if let Some(bundle87) = committee.key_bundle87(&self.validator) {
                    member
                        .public_key
                        .verify_with_key_bundle87(msg.as_bytes(), &sig, bundle87, None)
                } else {
                    member.public_key.verify(msg.as_bytes(), &sig)
                }
            }
            SignatureScheme::SlhDsa | SignatureScheme::SlhDsa256s => {
                member.public_key.verify(msg.as_bytes(), &sig)
            }
            SignatureScheme::AccountSchnorr25519
            | SignatureScheme::Ed25519
            | SignatureScheme::WotsPlusMerkle
            | SignatureScheme::HybridMultisig => member.public_key.verify(msg.as_bytes(), &sig),
        };
        if !valid {
            return None;
        }
        if let Some(c) = cache {
            c.insert(key);
        }
        Some(member.weight)
    }
}

/// Proof that a quorum of the `epoch` committee voted for one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub epoch: EpochId,
    pub votes: Vec<BatchVote>,
}

impl QuorumCertificate {
    /// Builds the smallest certificate from verified `(vote, weight)` pairs: deduplicates by
    /// validator and picks the heaviest votes until `threshold` is reached. Fewer signatures keep
    /// hybrid certificates small.
    pub fn minimal(epoch: EpochId, mut weighted: Vec<(BatchVote, u64)>, threshold: u64) -> Self {
        weighted.sort_by(|(a, wa), (b, wb)| wb.cmp(wa).then(a.validator.cmp(&b.validator)));
        let mut seen = BTreeSet::new();
        let mut votes = Vec::new();
        let mut weight: u128 = 0;
        let threshold_u128 = u128::from(threshold);
        for (vote, w) in weighted {
            if weight >= threshold_u128 {
                break;
            }
            if !seen.insert(vote.validator) {
                continue;
            }
            weight += u128::from(w);
            votes.push(vote);
        }
        Self { epoch, votes }
    }

    /// `true` if the votes come from distinct members of `committee` (which must be the
    /// certificate's epoch), all verify for `tx_id`, and their weight reaches the quorum
    /// threshold.
    #[must_use]
    pub fn verify(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        tx_id: &Hash32,
        mut cache: Option<&mut VerifiedVoteCache>,
    ) -> bool {
        if committee.epoch != self.epoch || self.votes.len() > committee.members().len() {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut weight: u128 = 0;
        for vote in &self.votes {
            if !seen.insert(vote.validator) {
                return false;
            }
            match vote.verify(chain, committee, tx_id, cache.as_deref_mut()) {
                Some(w) => weight += u128::from(w),
                None => return false,
            }
        }
        weight >= u128::from(committee.quorum_threshold())
    }

    /// Checked encoder returning `Err` if vote count, sibling count, or signature length violates
    /// protocol bounds. Rolls back `out` on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.votes.len() > MAX_CERTIFICATE_VOTES {
            return Err("QuorumCertificate vote count exceeds MAX_CERTIFICATE_VOTES");
        }
        let vote_count =
            u16::try_from(self.votes.len()).map_err(|_| "QuorumCertificate votes > u16::MAX")?;
        let start = out.len();
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&vote_count.to_le_bytes());
        for v in &self.votes {
            if v.signature.len() > MAX_VOTE_SIGNATURE_BYTES {
                out.truncate(start);
                return Err("BatchVote signature exceeds MAX_VOTE_SIGNATURE_BYTES");
            }
            let Ok(sig_len) = u16::try_from(v.signature.len()) else {
                out.truncate(start);
                return Err("BatchVote signature > u16::MAX");
            };
            out.extend_from_slice(v.validator.as_bytes());
            if let Err(err) = v.proof.try_encode_into(out) {
                out.truncate(start);
                return Err(err);
            }
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&v.signature);
        }
        Ok(())
    }

    /// `epoch (8) ‖ count (2) ‖ votes`, each `validator (32) ‖ leaf_count (4) ‖ index (4) ‖
    /// sibling count (1) ‖ siblings ‖ signature length (2) ‖ signature`. Prefer
    /// [`Self::try_encode_into`] for untrusted inputs.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let vote_count = u16::try_from(self.votes.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&vote_count.to_le_bytes());
        for v in self.votes.iter().take(usize::from(vote_count)) {
            let sig_len = u16::try_from(v.signature.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(v.validator.as_bytes());
            v.proof.encode_into(out);
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&v.signature[..usize::from(sig_len)]);
        }
    }

    pub fn encoded_len(&self) -> usize {
        10 + self
            .votes
            .iter()
            .map(|v| 32 + v.proof.encoded_len() + 2 + v.signature.len())
            .sum::<usize>()
    }

    /// Decodes a certificate written by [`QuorumCertificate::encode_into`], advancing `pos`.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let count = take_u16(bytes, pos)? as usize;
        if count > MAX_CERTIFICATE_VOTES {
            return None;
        }
        let mut votes = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
            let proof = InclusionProof::decode_from(bytes, pos)?;
            let sig_len = take_u16(bytes, pos)? as usize;
            if sig_len > MAX_VOTE_SIGNATURE_BYTES {
                return None;
            }
            let end = pos.checked_add(sig_len)?;
            let signature = bytes.get(*pos..end)?.to_vec();
            *pos = end;
            votes.push(BatchVote {
                validator,
                proof,
                signature,
            });
        }
        Some(Self { epoch, votes })
    }
}

/// Most votes a certificate may carry on the wire (aligned with [`crate::COMMITTEE_DECODE_BOUND`]).
pub const MAX_CERTIFICATE_VOTES: usize = crate::COMMITTEE_DECODE_BOUND;

fn take_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let end = pos.checked_add(N)?;
    let arr = bytes.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(arr)
}

fn take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    take_array::<2>(bytes, pos).map(u16::from_le_bytes)
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    take_array::<4>(bytes, pos).map(u32::from_le_bytes)
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    take_array::<8>(bytes, pos).map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QuorumMember;
    use xcr_crypto::SignatureScheme;

    const CHAIN: &ChainDomain = &ChainDomain::new("xcr-test-chain", Hash32([0x7e; 32]));

    fn ids(n: usize) -> Vec<Hash32> {
        (0..n)
            .map(|i| domain_hash("TEST.TX", &[&(i as u64).to_le_bytes()]))
            .collect()
    }

    fn committee(n: u8, epoch: u64) -> (QuorumCommittee, Vec<Keypair>) {
        let kps: Vec<Keypair> = (1..=n)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
            .collect();
        let members = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 150,
            })
            .collect();
        (QuorumCommittee::new(EpochId(epoch), members), kps)
    }

    #[test]
    fn every_leaf_of_every_batch_size_proves_into_its_root() {
        for n in 1..=70 {
            let all = ids(n);
            let batch = VoteBatch::new(all.clone()).unwrap();
            for (i, id) in all.iter().enumerate() {
                let proof = batch.proof(i).unwrap();
                assert!(proof.siblings.len() <= MAX_PROOF_DEPTH);
                assert_eq!(proof.root_for(id), Some(batch.root()), "n={n} i={i}");
            }
        }
        let max = VoteBatch::new(ids(MAX_VOTE_BATCH)).unwrap();
        assert_eq!(max.proof(MAX_VOTE_BATCH - 1).unwrap().siblings.len(), 10);
        assert!(VoteBatch::new(Vec::new()).is_none());
        assert!(VoteBatch::new(ids(MAX_VOTE_BATCH + 1)).is_none());
    }

    #[test]
    fn proofs_do_not_transfer_to_other_leaves_shapes_or_roots() {
        let all = ids(7);
        let batch = VoteBatch::new(all.clone()).unwrap();
        let proof = batch.proof(3).unwrap();
        // Wrong transaction.
        assert_ne!(proof.root_for(&all[4]), Some(batch.root()));
        // Same leaves claimed as a different tree size or position.
        let mut resized = proof.clone();
        resized.leaf_count = 8;
        assert_ne!(resized.root_for(&all[3]), Some(batch.root()));
        let mut moved = proof.clone();
        moved.index = 2;
        assert_ne!(moved.root_for(&all[3]), Some(batch.root()));
        // Extra or missing siblings are malformed.
        let mut extra = proof.clone();
        extra.siblings.push(Hash32::from_bytes([0; 32]));
        assert_eq!(extra.root_for(&all[3]), None);
        let mut short = proof;
        short.siblings.pop();
        assert_eq!(short.root_for(&all[3]), None);
        // A batch of 6 is not the batch of 7 with its last leaf dropped.
        let six = VoteBatch::new(all[..6].to_vec()).unwrap();
        assert_ne!(six.root(), batch.root());
    }

    #[test]
    fn a_quorum_certificate_needs_distinct_valid_members_and_threshold_weight() {
        let (comm, mut kps) = committee(4, 9);
        let txs = ids(5);
        let target = txs[2];
        // Each validator votes on its own batch containing the target.
        let mut votes = Vec::new();
        for (v, kp) in kps.iter_mut().enumerate() {
            let mine: Vec<Hash32> = txs.iter().copied().skip(v % 2).collect();
            let batch = VoteBatch::new(mine.clone()).unwrap();
            let sig = batch.sign(kp, CHAIN, EpochId(9));
            let idx = mine.iter().position(|t| *t == target).unwrap();
            votes.push(batch.vote(idx, kp.address(), &sig).unwrap());
        }

        let threshold_votes = votes[..3].to_vec(); // 300 of 400 >= 267
        let cert = QuorumCertificate {
            epoch: EpochId(9),
            votes: threshold_votes.clone(),
        };
        assert!(cert.verify(CHAIN, &comm, &target, None));
        // Not for another transaction, chain or epoch.
        assert!(!cert.verify(CHAIN, &comm, &txs[0], None));
        assert!(!cert.verify(
            &ChainDomain::new("other-chain", Hash32([0x7e; 32])),
            &comm,
            &target,
            None
        ));
        assert!(!cert.verify(
            &ChainDomain::new("xcr-test-chain", Hash32([0x7f; 32])),
            &comm,
            &target,
            None
        ));
        let (later, _) = committee(4, 10);
        assert!(!cert.verify(CHAIN, &later, &target, None));

        // Too little weight.
        let two = QuorumCertificate {
            epoch: EpochId(9),
            votes: votes[..2].to_vec(),
        };
        assert!(!two.verify(CHAIN, &comm, &target, None));
        // The same validator twice doesn't count twice.
        let dup = QuorumCertificate {
            epoch: EpochId(9),
            votes: vec![votes[0].clone(), votes[0].clone(), votes[1].clone()],
        };
        assert!(!dup.verify(CHAIN, &comm, &target, None));
        // A non-member, or a corrupted signature, invalidates the certificate.
        let outsider = Keypair::from_seed(SignatureScheme::Ed25519, [0xee; 32]);
        let mut forged = threshold_votes.clone();
        forged[0].validator = outsider.address();
        assert!(
            !QuorumCertificate {
                epoch: EpochId(9),
                votes: forged
            }
            .verify(CHAIN, &comm, &target, None)
        );
        let mut corrupt = threshold_votes;
        corrupt[1].signature[10] ^= 1;
        assert!(
            !QuorumCertificate {
                epoch: EpochId(9),
                votes: corrupt
            }
            .verify(CHAIN, &comm, &target, None)
        );

        // Encoding round-trips.
        let mut buf = Vec::new();
        cert.encode_into(&mut buf);
        assert_eq!(buf.len(), cert.encoded_len());
        let mut pos = 0;
        assert_eq!(QuorumCertificate::decode_from(&buf, &mut pos), Some(cert));
        assert_eq!(pos, buf.len());
        assert!(QuorumCertificate::decode_from(&buf[..buf.len() - 1], &mut 0).is_none());
    }

    fn hybrid_committee(n: u8, epoch: u64) -> (QuorumCommittee, Vec<Keypair>) {
        let kps: Vec<Keypair> = (1..=n)
            .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [i; 32]))
            .collect();
        let members = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 150,
            })
            .collect();
        let mut comm = QuorumCommittee::new(EpochId(epoch), members);
        for kp in &kps {
            assert!(comm.attach_key_bundle(kp.hybrid_key_bundle().unwrap()));
        }
        (comm, kps)
    }

    #[test]
    fn hybrid_votes_need_the_members_key_bundle() {
        let (mut comm, mut kps) = hybrid_committee(4, 1);
        assert!(comm.members_missing_key_bundles().is_empty());
        // Re-attaching, or attaching a non-member's bundle, records nothing.
        assert!(!comm.attach_key_bundle(kps[0].hybrid_key_bundle().unwrap()));
        let outsider = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x77; 32]);
        assert!(!comm.attach_key_bundle(outsider.hybrid_key_bundle().unwrap()));

        let tx = ids(1)[0];
        let batch = VoteBatch::new(vec![tx]).unwrap();
        let sig = batch.sign(&mut kps[0], CHAIN, comm.epoch);
        assert!(sig.len() < 3_400, "votes carry no key bundle");
        let vote = batch.vote(0, kps[0].address(), &sig).unwrap();
        assert_eq!(vote.verify(CHAIN, &comm, &tx, None), Some(100));

        // Without the bundle on record the vote can't be checked, so it doesn't count.
        let bare = QuorumCommittee::new(EpochId(1), comm.members().to_vec());
        assert_eq!(bare.members_missing_key_bundles().len(), 4);
        assert_eq!(vote.verify(CHAIN, &bare, &tx, None), None);
    }

    #[test]
    fn minimal_certificate_keeps_the_heaviest_votes_and_still_verifies() {
        let (comm, mut kps) = committee(4, 2);
        let tx = ids(1)[0];
        let batch = VoteBatch::new(vec![tx]).unwrap();
        let weighted: Vec<(BatchVote, u64)> = kps
            .iter_mut()
            .map(|kp| {
                let sig = batch.sign(kp, CHAIN, comm.epoch);
                (batch.vote(0, kp.address(), &sig).unwrap(), 100)
            })
            .collect();
        // Duplicate entries for the same validator are deduplicated before assembling.
        let dup_weighted: Vec<(BatchVote, u64)> = weighted
            .iter()
            .cloned()
            .chain(std::iter::once(weighted[0].clone()))
            .collect();
        let cert = QuorumCertificate::minimal(comm.epoch, dup_weighted, comm.quorum_threshold());
        assert_eq!(cert.votes.len(), 3); // 300 of 400 >= 267; the 4th vote and duplicate are dropped
        assert!(cert.verify(CHAIN, &comm, &tx, None));
    }

    #[test]
    fn worst_case_hybrid_commit_fits_one_transport_packet() {
        // 21 equal-weight hybrid validators (the default cap), deepest possible proofs.
        let (comm, mut kps) = hybrid_committee(crate::DEFAULT_COMMITTEE_MEMBERS as u8, 3);
        let txs = ids(MAX_VOTE_BATCH);
        let target = txs[MAX_VOTE_BATCH - 1];
        let batch = VoteBatch::new(txs).unwrap();
        let weighted: Vec<(BatchVote, u64)> = kps
            .iter_mut()
            .map(|kp| {
                let sig = batch.sign(kp, CHAIN, comm.epoch);
                (
                    batch.vote(MAX_VOTE_BATCH - 1, kp.address(), &sig).unwrap(),
                    100,
                )
            })
            .collect();
        let cert = QuorumCertificate::minimal(comm.epoch, weighted, comm.quorum_threshold());
        assert!(cert.verify(CHAIN, &comm, &target, None));
        // Plus a first-spend hybrid transaction (~5.6 KB) and framing: under 64 KiB.
        let commit_bytes = cert.encoded_len() + 5_700 + 128;
        assert!(
            commit_bytes < 64 * 1024,
            "{} votes, {commit_bytes} bytes",
            cert.votes.len()
        );
    }

    #[test]
    fn one_batch_signature_is_checked_once_for_all_its_transactions() {
        let (comm, mut kps) = committee(1, 3);
        let txs = ids(50);
        let batch = VoteBatch::new(txs.clone()).unwrap();
        let sig = batch.sign(&mut kps[0], CHAIN, EpochId(3));
        let mut cache = VerifiedVoteCache::default();
        for (i, tx) in txs.iter().enumerate() {
            let vote = batch.vote(i, kps[0].address(), &sig).unwrap();
            assert_eq!(vote.verify(CHAIN, &comm, tx, Some(&mut cache)), Some(100));
        }
        assert_eq!(cache.len(), 1);
        // A cached root still requires a valid proof for the transaction in question.
        let vote = batch.vote(0, kps[0].address(), &sig).unwrap();
        assert_eq!(vote.verify(CHAIN, &comm, &txs[1], Some(&mut cache)), None);
    }

    #[test]
    fn h2_verified_vote_cache_rejects_forged_empty_oversized_and_cross_chain_signatures() {
        let (comm, mut kps) = committee(1, 3);
        let txs = ids(4);
        let batch = VoteBatch::new(txs.clone()).unwrap();
        let sig = batch.sign(&mut kps[0], CHAIN, EpochId(3));
        let mut cache = VerifiedVoteCache::default();

        // Warm up the cache with a genuine vote.
        let genuine = batch.vote(0, kps[0].address(), &sig).unwrap();
        assert_eq!(
            genuine.verify(CHAIN, &comm, &txs[0], Some(&mut cache)),
            Some(100)
        );
        assert_eq!(cache.len(), 1);

        // Forged (1-bit flipped) signature MUST fail even after cache warm-up!
        let mut forged = genuine.clone();
        forged.signature[0] ^= 0x01;
        assert_eq!(forged.verify(CHAIN, &comm, &txs[0], Some(&mut cache)), None);

        // Empty signature MUST fail even after cache warm-up!
        let mut empty = genuine.clone();
        empty.signature.clear();
        assert_eq!(empty.verify(CHAIN, &comm, &txs[0], Some(&mut cache)), None);

        // Oversized signature MUST fail before cache lookup!
        let mut oversized = genuine.clone();
        oversized.signature = vec![0xaa; MAX_VOTE_SIGNATURE_BYTES + 1];
        assert_eq!(
            oversized.verify(CHAIN, &comm, &txs[0], Some(&mut cache)),
            None
        );

        // Different genesis hash or chain id MUST fail even with the exact same signature bytes!
        let other_genesis = ChainDomain::new(CHAIN.chain_id, Hash32([0x99; 32]));
        assert_eq!(
            genuine.verify(&other_genesis, &comm, &txs[0], Some(&mut cache)),
            None
        );
        let other_id = ChainDomain::new("other-chain", CHAIN.genesis_hash);
        assert_eq!(
            genuine.verify(&other_id, &comm, &txs[0], Some(&mut cache)),
            None
        );
    }

    #[test]
    fn e04_slh_dsa_256s_batch_vote_and_quorum_certificate_verify_and_roundtrip() {
        const { assert!(MAX_VOTE_SIGNATURE_BYTES >= 36_864) };
        let mut kps: Vec<Keypair> = (0..3u8)
            .map(|i| Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x50 + i; 32]))
            .collect();
        let members: Vec<crate::QuorumMember> = kps
            .iter()
            .map(|kp| crate::QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 50,
            })
            .collect();
        let comm = QuorumCommittee::new(EpochId(3), members);
        assert!(QuorumCommittee::is_post_quantum_validator_scheme(
            SignatureScheme::SlhDsa256s
        ));

        let txs = ids(4);
        let batch = VoteBatch::new(txs.clone()).unwrap();
        let mut votes = Vec::new();
        for kp in &mut kps {
            let sig = batch.sign(kp, CHAIN, EpochId(3));
            assert_eq!(sig.len(), 29_857);
            assert!(sig.len() <= MAX_VOTE_SIGNATURE_BYTES);
            let v = batch.vote(1, kp.address(), &sig).unwrap();
            assert_eq!(v.verify(CHAIN, &comm, &txs[1], None), Some(100));
            votes.push((v, 100));
        }

        let qc = QuorumCertificate::minimal(EpochId(3), votes, comm.quorum_threshold());
        assert!(qc.verify(CHAIN, &comm, &txs[1], None));

        let mut wire = Vec::new();
        qc.encode_into(&mut wire);
        let mut pos = 0;
        let decoded =
            QuorumCertificate::decode_from(&wire, &mut pos).expect("SLH-DSA-256s QC decodes");
        assert_eq!(pos, wire.len());
        assert_eq!(decoded, qc);
        assert!(decoded.verify(CHAIN, &comm, &txs[1], None));
    }
}
