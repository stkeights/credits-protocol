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

//! Canonical 256-Bit **Compressed Binary Radix Merkle Tree** (`RadixMerkleSet`).
//!
//! Replaces component-wise `u64::wrapping_add` multiset hashing (`AdHash`, which is vulnerable to
//! Wagner's generalized birthday / $k$-tree collision attack) with a collision-resistant,
//! order-independent, arena-allocated binary Patricia / Crit-Bit Merkle trie keyed by `Hash32`
//! leaf digests:
//! - Empty set: [`Hash32::ZERO`].
//! - Single leaf `h`: `domain_hash("XCR.SMT.LEAF.V1", &[h.as_bytes()])`.
//! - Compressed branch splitting at MSB-first `bit_idx` (`0..=255`):
//!   `domain_hash("XCR.SMT.BRANCH.V1", &[&[bit_idx], left_hash.as_bytes(), right_hash.as_bytes()])`.
//!
//! For any finite set $S \subset \{0,1\}^{256}$, the compressed binary radix tree $T(S)$ is
//! uniquely determined by $S$ alone: inserting or removing leaves runs in `O(log N)` (~10–20
//! SHA-256 hashes for uniform digests), `root()` is `O(1)`, and the root is 100% invariant under
//! arbitrary insertion/removal permutations.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU64;

use xcr_crypto::{domain_hash, domain_hash_shake256_384};
use xcr_primitives::Hash32;

/// Native 384-bit (`48`-byte) Keccak/SHAKE256 digest used as keys and node hashes in
/// [`RadixMerkleSet384`] (`[E-06]`).
pub type Digest384 = [u8; 48];

/// Canonical zero 384-bit digest representing an empty [`RadixMerkleSet384`].
pub const ZERO_DIGEST_384: Digest384 = [0u8; 48];

/// 1-based slab arena node handle (`slot + 1`). Wrapping in [`Option`] eliminates any sentinel
/// collision with valid indices while supporting up to `u64::MAX - 1` (`~1.84 * 10^19`) nodes.
type NodeIdx = NonZeroU64;

#[inline]
const fn to_slot(idx: NodeIdx) -> usize {
    (idx.get() - 1) as usize
}

#[inline]
fn to_node_idx(slot: usize) -> Option<NodeIdx> {
    let raw = u64::try_from(slot).ok()?.checked_add(1)?;
    NonZeroU64::new(raw)
}

/// Error returned when a [`RadixMerkleSet`] or [`RadixMerkleSet384`] node arena reaches its
/// `u64::MAX - 1` slot capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadixArenaOverflow;

impl fmt::Display for RadixArenaOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RadixMerkleSet node arena capacity exceeded")
    }
}

impl core::error::Error for RadixArenaOverflow {}

#[derive(Clone, Copy, Debug)]
enum NodeKind {
    Leaf {
        key: Hash32,
    },
    Branch {
        bit_idx: u8,
        left: NodeIdx,
        right: NodeIdx,
    },
}

#[derive(Clone, Copy, Debug)]
struct Node {
    hash: Hash32,
    kind: NodeKind,
}

/// Computes the domain-separated Merkle hash of a single leaf digest `h`.
#[inline]
pub fn smt_leaf_hash(h: &Hash32) -> Hash32 {
    domain_hash("XCR.SMT.LEAF.V1", &[h.as_bytes()])
}

/// Computes the domain-separated Merkle hash of a compressed branch splitting at `bit_idx`.
#[inline]
pub fn smt_branch_hash(bit_idx: u8, left_hash: &Hash32, right_hash: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.SMT.BRANCH.V1",
        &[&[bit_idx], left_hash.as_bytes(), right_hash.as_bytes()],
    )
}

/// Extracts MSB-first bit `bit_idx` (`0..=255`, where `0` is byte 0 bit 7 and `255` is byte 31 bit 0).
#[inline]
pub(crate) fn bit_at(key: &Hash32, bit_idx: u8) -> bool {
    let byte = key.0[(bit_idx >> 3) as usize];
    let shift = 7 - (bit_idx & 7);
    ((byte >> shift) & 1) != 0
}

/// Returns the smallest MSB-first bit index (`0..=255`) at which `a` and `b` differ, or `None` if `a == b`.
#[inline]
fn first_diff_bit(a: &Hash32, b: &Hash32) -> Option<u8> {
    let (a_chunks, _) = a.0.as_chunks::<8>();
    let (b_chunks, _) = b.0.as_chunks::<8>();
    for (word_idx, (ac, bc)) in a_chunks.iter().zip(b_chunks.iter()).enumerate() {
        let wa = u64::from_be_bytes(*ac);
        let wb = u64::from_be_bytes(*bc);
        let xor = wa ^ wb;
        if xor != 0 {
            return Some((word_idx as u8) * 64 + (xor.leading_zeros() as u8));
        }
    }
    None
}

/// One step in a bottom-up [`RadixInclusionProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadixProofStep {
    pub bit_idx: u8,
    pub sibling_is_left: bool,
    pub sibling_hash: Hash32,
}

/// Compact `O(log N)` Merkle inclusion proof for a leaf inside a [`RadixMerkleSet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadixInclusionProof {
    /// Bottom-up branch steps from the leaf's parent up to the root.
    pub steps: Vec<RadixProofStep>,
}

impl RadixInclusionProof {
    /// Verifies that `key` is a member of the [`RadixMerkleSet`] with root `expected_root`
    /// and that all branch split bits are strictly increasing along the root-to-leaf path.
    #[must_use]
    pub fn verify(&self, key: &Hash32, expected_root: &Hash32) -> bool {
        if *expected_root == Hash32::ZERO {
            return false;
        }
        let mut cur = smt_leaf_hash(key);
        let mut prev_bit: Option<u8> = None;
        for step in &self.steps {
            if let Some(child_bit) = prev_bit
                && step.bit_idx >= child_bit
            {
                return false;
            }
            let key_goes_right = bit_at(key, step.bit_idx);
            if key_goes_right != step.sibling_is_left {
                return false;
            }
            cur = if key_goes_right {
                smt_branch_hash(step.bit_idx, &step.sibling_hash, &cur)
            } else {
                smt_branch_hash(step.bit_idx, &cur, &step.sibling_hash)
            };
            prev_bit = Some(step.bit_idx);
        }
        &cur == expected_root
    }
}

/// Compact `O(log N)` Merkle non-membership proof for an absent leaf inside a [`RadixMerkleSet`]
/// (`G-03`, ICS-23-compatible self-describing proof).
///
/// Exploits the crit-bit divergence property of a compressed binary radix trie: walking from the
/// root along `key`'s directional bits reaches either an empty tree (`witness_key: None`) or a
/// unique leaf `witness_key != key` that shares every branch split bit along the path with `key`.
/// Because `witness_key` is a leaf with no further branching below it, `key` cannot exist anywhere
/// in the trie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadixNonMembershipProof {
    /// Representative leaf reached along `key`'s search path, or `None` when the tree is empty.
    pub witness_key: Option<Hash32>,
    /// Bottom-up branch steps from `witness_key`'s parent up to the root.
    pub steps: Vec<RadixProofStep>,
}

impl RadixNonMembershipProof {
    /// Verifies that `key` is **absent** from the [`RadixMerkleSet`] with root `expected_root`.
    #[must_use]
    pub fn verify(&self, key: &Hash32, expected_root: &Hash32) -> bool {
        let Some(witness) = &self.witness_key else {
            return *expected_root == Hash32::ZERO && self.steps.is_empty();
        };
        if *expected_root == Hash32::ZERO || witness == key {
            return false;
        }
        let mut cur = smt_leaf_hash(witness);
        let mut prev_bit: Option<u8> = None;
        for step in &self.steps {
            if let Some(child_bit) = prev_bit
                && step.bit_idx >= child_bit
            {
                return false;
            }
            let witness_goes_right = bit_at(witness, step.bit_idx);
            let key_goes_right = bit_at(key, step.bit_idx);
            if witness_goes_right != step.sibling_is_left || key_goes_right != step.sibling_is_left
            {
                return false;
            }
            cur = if witness_goes_right {
                smt_branch_hash(step.bit_idx, &step.sibling_hash, &cur)
            } else {
                smt_branch_hash(step.bit_idx, &cur, &step.sibling_hash)
            };
            prev_bit = Some(step.bit_idx);
        }
        &cur == expected_root
    }
}

/// Self-describing membership or non-membership proof against a [`RadixMerkleSet`] root (`G-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateProof {
    Membership(RadixInclusionProof),
    NonMembership(RadixNonMembershipProof),
}

impl StateProof {
    /// Verifies this proof for `key` against `expected_root`.
    #[must_use]
    pub fn verify(&self, key: &Hash32, expected_root: &Hash32) -> bool {
        match self {
            Self::Membership(p) => p.verify(key, expected_root),
            Self::NonMembership(p) => p.verify(key, expected_root),
        }
    }
}

/// Recorded leaf mutation in a [`RadixMerkleSet`] for `O(k log N)` undo rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RadixUndoOp {
    Inserted(Hash32),
    Removed(Hash32),
}

/// Order-independent 256-bit Compressed Binary Radix Merkle Set backed by a contiguous slab arena.
///
/// Both `nodes` and `free_list` are held behind an [`Arc`] so [`Clone`] and [`Self::clear`] are
/// strictly `O(1)` without triggering a deep copy of a shared arena.
///
/// # Examples
/// ```
/// use xcr_primitives::Hash32;
/// use xcr_state::RadixMerkleSet;
///
/// let mut set = RadixMerkleSet::new();
/// let k1 = Hash32([0x11; 32]);
/// let k2 = Hash32([0x22; 32]);
/// assert!(set.try_insert(k1).expect("insert k1"));
/// assert!(set.try_insert(k2).expect("insert k2"));
/// let proof = set.prove(&k1).expect("proof for k1");
/// assert!(proof.verify(&k1, &set.root()));
/// ```
#[derive(Clone, Debug)]
pub struct RadixMerkleSet {
    nodes: Arc<Vec<Node>>,
    free_list: Arc<Vec<NodeIdx>>,
    root_idx: Option<NodeIdx>,
    len: usize,
    recording: bool,
    mutation_log: Vec<Hash32>,
    undo_recording: bool,
    undo_log: Vec<RadixUndoOp>,
}

impl Default for RadixMerkleSet {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for RadixMerkleSet {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.root() == other.root()
    }
}

impl Eq for RadixMerkleSet {}

impl RadixMerkleSet {
    /// Creates an empty [`RadixMerkleSet`] with root [`Hash32::ZERO`].
    #[inline]
    pub fn new() -> Self {
        Self {
            nodes: Arc::new(Vec::new()),
            free_list: Arc::new(Vec::new()),
            root_idx: None,
            len: 0,
            recording: false,
            mutation_log: Vec::new(),
            undo_recording: false,
            undo_log: Vec::new(),
        }
    }

    /// Creates an empty [`RadixMerkleSet`] pre-sized for `leaf_capacity` leaves (`2 * N - 1` nodes).
    pub fn with_capacity(leaf_capacity: usize) -> Self {
        let node_cap = leaf_capacity.saturating_mul(2);
        Self {
            nodes: Arc::new(Vec::with_capacity(node_cap)),
            free_list: Arc::new(Vec::new()),
            root_idx: None,
            len: 0,
            recording: false,
            mutation_log: Vec::new(),
            undo_recording: false,
            undo_log: Vec::new(),
        }
    }

    /// Enables or disables recording of mutated leaf keys into the internal log, returning the
    /// previous setting.
    #[inline]
    pub(crate) fn set_mutation_recording(&mut self, enabled: bool) -> bool {
        let prev = self.recording;
        self.recording = enabled;
        prev
    }

    /// Drains all leaf keys recorded since the last drain.
    #[inline]
    pub(crate) fn drain_recorded_mutations(&mut self) -> alloc::vec::Drain<'_, Hash32> {
        self.mutation_log.drain(..)
    }

    /// Enables or disables recording of invertible leaf operations (`Inserted`/`Removed`) for
    /// `O(k log N)` undo rollback, returning the previous setting.
    #[inline]
    pub(crate) fn set_undo_recording(&mut self, enabled: bool) -> bool {
        let prev = self.undo_recording;
        self.undo_recording = enabled;
        prev
    }

    /// Drains all recorded undo operations since the last drain.
    #[inline]
    pub(crate) fn drain_undo_ops(&mut self) -> alloc::vec::Drain<'_, RadixUndoOp> {
        self.undo_log.drain(..)
    }

    /// Visits every live leaf key in this set in deterministic ascending key order.
    pub fn for_each_leaf(&self, mut f: impl FnMut(Hash32)) {
        let Some(root) = self.root_idx else {
            return;
        };
        let mut stack = Vec::with_capacity(64);
        stack.push(root);
        while let Some(idx) = stack.pop() {
            match self.nodes[to_slot(idx)].kind {
                NodeKind::Leaf { key } => f(key),
                NodeKind::Branch { left, right, .. } => {
                    stack.push(right);
                    stack.push(left);
                }
            }
        }
    }

    /// True when this handle uniquely owns the arena (the next mutation will not copy nodes).
    #[inline]
    pub fn arena_is_unique(&self) -> bool {
        Arc::strong_count(&self.nodes) == 1
    }

    #[inline]
    fn nodes_mut(&mut self) -> &mut Vec<Node> {
        Arc::make_mut(&mut self.nodes)
    }

    /// Returns the canonical 256-bit Merkle root in `O(1)`.
    #[inline]
    pub fn root(&self) -> Hash32 {
        match self.root_idx {
            None => Hash32::ZERO,
            Some(idx) => self.nodes[to_slot(idx)].hash,
        }
    }

    /// Returns the number of distinct leaf digests currently stored in the set.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the set contains no leaves.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Removes all leaves from the set in `O(1)`, resetting `root()` to [`Hash32::ZERO`].
    ///
    /// Replaces the backing `Arc` allocations instead of calling `Arc::make_mut`, so clearing a
    /// cloned handle never deep-copies the shared arena.
    pub fn clear(&mut self) {
        self.nodes = Arc::new(Vec::new());
        self.free_list = Arc::new(Vec::new());
        self.root_idx = None;
        self.len = 0;
        self.mutation_log.clear();
        self.undo_log.clear();
    }

    /// Checks whether `key` is present in `O(log N)` bit tests (zero hashes computed).
    pub fn contains(&self, key: &Hash32) -> bool {
        let Some(mut cur) = self.root_idx else {
            return false;
        };
        loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind::Leaf { key: ref k } => return k == key,
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    cur = if bit_at(key, bit_idx) { right } else { left };
                }
            }
        }
    }

    /// Fallible variant of [`Self::insert`] returning [`RadixArenaOverflow`] if the `u64` node
    /// arena cannot allocate another node.
    pub fn try_insert(&mut self, key: Hash32) -> Result<bool, RadixArenaOverflow> {
        let Some(root_idx) = self.root_idx else {
            let leaf_id = self.alloc_node(Node {
                hash: smt_leaf_hash(&key),
                kind: NodeKind::Leaf { key },
            })?;
            self.root_idx = Some(leaf_id);
            self.len = 1;
            if self.recording {
                self.mutation_log.push(key);
            }
            if self.undo_recording {
                self.undo_log.push(RadixUndoOp::Inserted(key));
            }
            return Ok(true);
        };

        // Pass 1: Walk down to the representative leaf along `key`'s directional bits.
        let mut cur = root_idx;
        let rep_key = loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind::Leaf { key: k } => break k,
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    cur = if bit_at(&key, bit_idx) { right } else { left };
                }
            }
        };

        let Some(crit_bit) = first_diff_bit(&key, &rep_key) else {
            return Ok(false); // Already present
        };

        // Ensure both the new leaf and new branch fit before mutating the arena.
        let free_avail = self.free_list.len() as u64;
        if free_avail < 2 {
            let needed_new = 2 - free_avail;
            let current = u64::try_from(self.nodes.len()).map_err(|_| RadixArenaOverflow)?;
            if current
                .checked_add(needed_new)
                .is_none_or(|total| total == u64::MAX)
            {
                return Err(RadixArenaOverflow);
            }
        }

        // Pass 2: Walk down while branch `bit_idx < crit_bit` to locate the unique insertion point.
        let mut ancestors: Vec<(NodeIdx, bool)> = Vec::with_capacity(32);
        let mut target = root_idx;
        while let NodeKind::Branch {
            bit_idx,
            left,
            right,
        } = self.nodes[to_slot(target)].kind
        {
            if bit_idx > crit_bit {
                break;
            }
            debug_assert_ne!(bit_idx, crit_bit);
            let go_right = bit_at(&key, bit_idx);
            ancestors.push((target, go_right));
            target = if go_right { right } else { left };
        }

        let new_leaf_hash = smt_leaf_hash(&key);
        let new_leaf_id = self.alloc_node(Node {
            hash: new_leaf_hash,
            kind: NodeKind::Leaf { key },
        })?;
        let target_hash = self.nodes[to_slot(target)].hash;

        let (left_id, right_id, b_hash) = if bit_at(&key, crit_bit) {
            (
                target,
                new_leaf_id,
                smt_branch_hash(crit_bit, &target_hash, &new_leaf_hash),
            )
        } else {
            (
                new_leaf_id,
                target,
                smt_branch_hash(crit_bit, &new_leaf_hash, &target_hash),
            )
        };

        let new_branch_id = self.alloc_node(Node {
            hash: b_hash,
            kind: NodeKind::Branch {
                bit_idx: crit_bit,
                left: left_id,
                right: right_id,
            },
        })?;

        if let Some(&(parent_id, went_right)) = ancestors.last() {
            self.set_branch_child(parent_id, went_right, new_branch_id);
            self.rehash_ancestors(&ancestors);
        } else {
            self.root_idx = Some(new_branch_id);
        }

        self.len += 1;
        if self.recording {
            self.mutation_log.push(key);
        }
        if self.undo_recording {
            self.undo_log.push(RadixUndoOp::Inserted(key));
        }
        Ok(true)
    }

    /// Inserts `key` into the set in `O(log N)`, updating internal branch hashes along the path.
    /// Returns `true` if `key` was newly inserted, or `false` if it was already present or the
    /// `u64` node arena reached capacity (prefer [`Self::try_insert`] to distinguish overflow).
    #[cfg(test)]
    pub fn insert(&mut self, key: Hash32) -> bool {
        self.try_insert(key).unwrap_or(false)
    }

    /// Removes `key` from the set in `O(log N)`, collapsing its parent branch and updating hashes.
    /// Returns `true` if `key` was present and removed, or `false` if absent.
    pub fn remove(&mut self, key: &Hash32) -> bool {
        let Some(mut cur) = self.root_idx else {
            return false;
        };

        let mut ancestors: Vec<(NodeIdx, bool)> = Vec::with_capacity(32);
        loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind::Leaf { key: ref k } => {
                    if k != key {
                        return false;
                    }
                    break;
                }
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    let go_right = bit_at(key, bit_idx);
                    ancestors.push((cur, go_right));
                    cur = if go_right { right } else { left };
                }
            }
        }

        self.free_node(cur);
        self.len -= 1;

        let Some((parent_id, went_right)) = ancestors.pop() else {
            self.root_idx = None;
            if self.recording {
                self.mutation_log.push(*key);
            }
            if self.undo_recording {
                self.undo_log.push(RadixUndoOp::Removed(*key));
            }
            return true;
        };

        let sibling_id = match self.nodes[to_slot(parent_id)].kind {
            NodeKind::Branch { left, right, .. } => {
                if went_right {
                    left
                } else {
                    right
                }
            }
            NodeKind::Leaf { .. } => return false,
        };
        self.free_node(parent_id);

        if let Some(&(grand_id, grand_went_right)) = ancestors.last() {
            self.set_branch_child(grand_id, grand_went_right, sibling_id);
            self.rehash_ancestors(&ancestors);
        } else {
            self.root_idx = Some(sibling_id);
        }

        if self.recording {
            self.mutation_log.push(*key);
        }
        if self.undo_recording {
            self.undo_log.push(RadixUndoOp::Removed(*key));
        }
        true
    }

    /// Fallible variant of [`Self::replace`] returning [`RadixArenaOverflow`] if insertion
    /// exceeds the node arena capacity.
    #[inline]
    pub fn try_replace(
        &mut self,
        old_key: Option<&Hash32>,
        new_key: Option<Hash32>,
    ) -> Result<(), RadixArenaOverflow> {
        match (old_key, new_key) {
            (Some(old), Some(new)) if *old == new => Ok(()),
            (old, new) => {
                if let Some(o) = old {
                    self.remove(o);
                }
                if let Some(n) = new {
                    self.try_insert(n)?;
                }
                Ok(())
            }
        }
    }

    /// Atomically replaces an optional old leaf digest with an optional new leaf digest,
    /// short-circuiting in `O(1)` (zero hashes) when `old_key == new_key`.
    #[inline]
    pub fn replace(&mut self, old_key: Option<&Hash32>, new_key: Option<Hash32>) {
        let _ = self.try_replace(old_key, new_key);
    }

    /// Generates a compact `O(log N)` [`RadixInclusionProof`] for `key`, if present.
    pub fn prove(&self, key: &Hash32) -> Option<RadixInclusionProof> {
        let mut cur = self.root_idx?;
        let mut steps = Vec::with_capacity(32);
        loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind::Leaf { key: ref k } => {
                    if k != key {
                        return None;
                    }
                    steps.reverse();
                    return Some(RadixInclusionProof { steps });
                }
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    let go_right = bit_at(key, bit_idx);
                    let sibling_id = if go_right { left } else { right };
                    steps.push(RadixProofStep {
                        bit_idx,
                        sibling_is_left: go_right,
                        sibling_hash: self.nodes[to_slot(sibling_id)].hash,
                    });
                    cur = if go_right { right } else { left };
                }
            }
        }
    }

    /// Generates a compact `O(log N)` [`RadixNonMembershipProof`] proving `key` is absent, or
    /// `None` if `key` is present (`G-03`).
    pub fn prove_non_membership(&self, key: &Hash32) -> Option<RadixNonMembershipProof> {
        let Some(mut cur) = self.root_idx else {
            return Some(RadixNonMembershipProof {
                witness_key: None,
                steps: Vec::new(),
            });
        };
        let mut steps = Vec::with_capacity(32);
        loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind::Leaf { key: k } => {
                    if &k == key {
                        return None;
                    }
                    steps.reverse();
                    return Some(RadixNonMembershipProof {
                        witness_key: Some(k),
                        steps,
                    });
                }
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    let go_right = bit_at(key, bit_idx);
                    let sibling_id = if go_right { left } else { right };
                    steps.push(RadixProofStep {
                        bit_idx,
                        sibling_is_left: go_right,
                        sibling_hash: self.nodes[to_slot(sibling_id)].hash,
                    });
                    cur = if go_right { right } else { left };
                }
            }
        }
    }

    /// Generates a self-describing [`StateProof`] (membership if present, non-membership if
    /// absent) in a single `O(log N)` traversal (`G-03`).
    pub fn prove_state(&self, key: &Hash32) -> StateProof {
        let Some(mut cur) = self.root_idx else {
            return StateProof::NonMembership(RadixNonMembershipProof {
                witness_key: None,
                steps: Vec::new(),
            });
        };
        let mut steps = Vec::with_capacity(32);
        loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind::Leaf { key: k } => {
                    steps.reverse();
                    return if &k == key {
                        StateProof::Membership(RadixInclusionProof { steps })
                    } else {
                        StateProof::NonMembership(RadixNonMembershipProof {
                            witness_key: Some(k),
                            steps,
                        })
                    };
                }
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    let go_right = bit_at(key, bit_idx);
                    let sibling_id = if go_right { left } else { right };
                    steps.push(RadixProofStep {
                        bit_idx,
                        sibling_is_left: go_right,
                        sibling_hash: self.nodes[to_slot(sibling_id)].hash,
                    });
                    cur = if go_right { right } else { left };
                }
            }
        }
    }

    #[inline]
    fn alloc_node(&mut self, node: Node) -> Result<NodeIdx, RadixArenaOverflow> {
        if !self.free_list.is_empty()
            && let Some(idx) = Arc::make_mut(&mut self.free_list).pop()
        {
            self.nodes_mut()[to_slot(idx)] = node;
            return Ok(idx);
        }
        let nodes = self.nodes_mut();
        let idx = to_node_idx(nodes.len()).ok_or(RadixArenaOverflow)?;
        nodes.push(node);
        Ok(idx)
    }

    #[inline]
    fn free_node(&mut self, idx: NodeIdx) {
        Arc::make_mut(&mut self.free_list).push(idx);
    }

    #[inline]
    fn set_branch_child(&mut self, branch_id: NodeIdx, right_side: bool, child_id: NodeIdx) {
        if let NodeKind::Branch { left, right, .. } = &mut self.nodes_mut()[to_slot(branch_id)].kind
        {
            if right_side {
                *right = child_id;
            } else {
                *left = child_id;
            }
        }
    }

    fn rehash_ancestors(&mut self, ancestors: &[(NodeIdx, bool)]) {
        for &(branch_id, _) in ancestors.iter().rev() {
            let (bit_idx, left, right) = match self.nodes[to_slot(branch_id)].kind {
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => (bit_idx, left, right),
                NodeKind::Leaf { .. } => continue,
            };
            let lh = self.nodes[to_slot(left)].hash;
            let rh = self.nodes[to_slot(right)].hash;
            self.nodes_mut()[to_slot(branch_id)].hash = smt_branch_hash(bit_idx, &lh, &rh);
        }
    }
}

/// Native 384-bit (`SHAKE256-384`) incremental compressed binary radix Merkle set (`[E-06]`).
///
/// Keyed directly on native 48-byte [`Digest384`] leaf keys (`0..=383` MSB-first crit-bits) and
/// hashed with `domain_hash_shake256_384`, eliminating every 256-bit SHA-256 collision bottleneck
/// from 384-bit state commitments while maintaining `u64` 1-based arena handles (`NonZeroU64`).
#[derive(Clone, Debug)]
pub struct RadixMerkleSet384 {
    nodes: Arc<Vec<Node384>>,
    free_list: Arc<Vec<NodeIdx>>,
    root_idx: Option<NodeIdx>,
    len: usize,
}

#[derive(Clone, Copy, Debug)]
enum NodeKind384 {
    Leaf {
        key: Digest384,
    },
    Branch {
        bit_idx: u16,
        left: NodeIdx,
        right: NodeIdx,
    },
}

#[derive(Clone, Copy, Debug)]
struct Node384 {
    hash: Digest384,
    kind: NodeKind384,
}

/// Computes the native 384-bit domain-separated leaf hash for a 48-byte key (`[E-06]`).
#[inline]
pub fn smt384_leaf_hash(key: &Digest384) -> Digest384 {
    domain_hash_shake256_384("XCR.SMT384.LEAF.V2", &[key])
}

/// Computes the native 384-bit domain-separated branch hash splitting at `bit_idx` (`0..=383`).
#[inline]
pub fn smt384_branch_hash(
    bit_idx: u16,
    left_hash: &Digest384,
    right_hash: &Digest384,
) -> Digest384 {
    domain_hash_shake256_384(
        "XCR.SMT384.BRANCH.V2",
        &[&bit_idx.to_le_bytes(), left_hash, right_hash],
    )
}

/// Extracts MSB-first bit `bit_idx` (`0..=383`) from a 48-byte [`Digest384`].
#[inline]
pub(crate) fn bit_at_384(key: &Digest384, bit_idx: u16) -> bool {
    let byte = key[(bit_idx >> 3) as usize];
    let shift = 7 - (bit_idx & 7);
    ((byte >> shift) & 1) != 0
}

/// Returns the smallest MSB-first bit index (`0..=383`) where `a` and `b` differ, or `None` if equal.
#[inline]
fn first_diff_bit_384(a: &Digest384, b: &Digest384) -> Option<u16> {
    let (a_chunks, _) = a.as_chunks::<8>();
    let (b_chunks, _) = b.as_chunks::<8>();
    for (word_idx, (ac, bc)) in a_chunks.iter().zip(b_chunks.iter()).enumerate() {
        let wa = u64::from_be_bytes(*ac);
        let wb = u64::from_be_bytes(*bc);
        let xor = wa ^ wb;
        if xor != 0 {
            return Some((word_idx as u16) * 64 + (xor.leading_zeros() as u16));
        }
    }
    None
}

/// One bottom-up branch step in a native 384-bit [`RadixInclusionProof384`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadixProofStep384 {
    pub bit_idx: u16,
    pub sibling_is_left: bool,
    pub sibling_hash: Digest384,
}

/// Compact `O(log N)` native 384-bit inclusion proof for a [`Digest384`] inside [`RadixMerkleSet384`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadixInclusionProof384 {
    pub steps: Vec<RadixProofStep384>,
}

impl RadixInclusionProof384 {
    /// Verifies that 48-byte `key` is a member of the [`RadixMerkleSet384`] with `expected_root`
    /// and that split bit indices (`0..=383`) are strictly increasing along root-to-leaf paths.
    #[must_use]
    pub fn verify(&self, key: &Digest384, expected_root: &Digest384) -> bool {
        if *expected_root == ZERO_DIGEST_384 {
            return false;
        }
        let mut cur = smt384_leaf_hash(key);
        let mut prev_bit: Option<u16> = None;
        for step in &self.steps {
            if step.bit_idx >= 384 {
                return false;
            }
            if let Some(child_bit) = prev_bit
                && step.bit_idx >= child_bit
            {
                return false;
            }
            let key_goes_right = bit_at_384(key, step.bit_idx);
            if key_goes_right != step.sibling_is_left {
                return false;
            }
            cur = if key_goes_right {
                smt384_branch_hash(step.bit_idx, &step.sibling_hash, &cur)
            } else {
                smt384_branch_hash(step.bit_idx, &cur, &step.sibling_hash)
            };
            prev_bit = Some(step.bit_idx);
        }
        &cur == expected_root
    }
}

impl Default for RadixMerkleSet384 {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for RadixMerkleSet384 {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.root() == other.root()
    }
}

impl Eq for RadixMerkleSet384 {}

impl RadixMerkleSet384 {
    /// Creates an empty [`RadixMerkleSet384`] with root `[0u8; 48]`.
    pub fn new() -> Self {
        Self {
            nodes: Arc::new(Vec::new()),
            free_list: Arc::new(Vec::new()),
            root_idx: None,
            len: 0,
        }
    }

    /// Creates an empty [`RadixMerkleSet384`] pre-sized for `leaf_capacity` leaves (`2 * N - 1` nodes).
    pub fn with_capacity(leaf_capacity: usize) -> Self {
        let node_cap = leaf_capacity.saturating_mul(2);
        Self {
            nodes: Arc::new(Vec::with_capacity(node_cap)),
            free_list: Arc::new(Vec::new()),
            root_idx: None,
            len: 0,
        }
    }

    /// Returns the canonical 384-bit Merkle root in `O(1)`.
    #[inline]
    pub fn root(&self) -> Digest384 {
        match self.root_idx {
            None => ZERO_DIGEST_384,
            Some(idx) => self.nodes[to_slot(idx)].hash,
        }
    }

    /// Number of stored leaves.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clears the set in `O(1)` without cloning a shared arena.
    pub fn clear(&mut self) {
        self.nodes = Arc::new(Vec::new());
        self.free_list = Arc::new(Vec::new());
        self.root_idx = None;
        self.len = 0;
    }

    /// Checks whether 48-byte `key` is present in `O(log N)` bit tests (zero hashes computed).
    pub fn contains(&self, key: &Digest384) -> bool {
        let Some(mut cur) = self.root_idx else {
            return false;
        };
        loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind384::Leaf { key: ref k } => return k == key,
                NodeKind384::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    cur = if bit_at_384(key, bit_idx) {
                        right
                    } else {
                        left
                    };
                }
            }
        }
    }

    /// Visits every live 48-byte leaf key in deterministic ascending key order.
    pub fn for_each_leaf(&self, mut f: impl FnMut(Digest384)) {
        let Some(root) = self.root_idx else {
            return;
        };
        let mut stack = Vec::with_capacity(64);
        stack.push(root);
        while let Some(idx) = stack.pop() {
            match self.nodes[to_slot(idx)].kind {
                NodeKind384::Leaf { key } => f(key),
                NodeKind384::Branch { left, right, .. } => {
                    stack.push(right);
                    stack.push(left);
                }
            }
        }
    }

    /// Generates an `O(log N)` native 384-bit inclusion proof for `key`, if present.
    pub fn prove(&self, key: &Digest384) -> Option<RadixInclusionProof384> {
        let mut cur = self.root_idx?;
        let mut steps = Vec::with_capacity(48);
        loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind384::Leaf { key: ref k } => {
                    if k != key {
                        return None;
                    }
                    steps.reverse();
                    return Some(RadixInclusionProof384 { steps });
                }
                NodeKind384::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    let go_right = bit_at_384(key, bit_idx);
                    let sibling_id = if go_right { left } else { right };
                    steps.push(RadixProofStep384 {
                        bit_idx,
                        sibling_is_left: go_right,
                        sibling_hash: self.nodes[to_slot(sibling_id)].hash,
                    });
                    cur = if go_right { right } else { left };
                }
            }
        }
    }

    /// Inserts native 48-byte `key` in `O(log N)`. Returns `true` if newly inserted.
    pub fn try_insert(&mut self, key: Digest384) -> Result<bool, RadixArenaOverflow> {
        let Some(root_idx) = self.root_idx else {
            let id = self.alloc(Node384 {
                hash: smt384_leaf_hash(&key),
                kind: NodeKind384::Leaf { key },
            })?;
            self.root_idx = Some(id);
            self.len = 1;
            return Ok(true);
        };
        let mut cur = root_idx;
        let rep = loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind384::Leaf { key: k } => break k,
                NodeKind384::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    cur = if bit_at_384(&key, bit_idx) {
                        right
                    } else {
                        left
                    }
                }
            }
        };
        let Some(crit) = first_diff_bit_384(&key, &rep) else {
            return Ok(false);
        };
        // Ensure both the new leaf and new branch fit before mutating the arena.
        let free_avail = u64::try_from(self.free_list.len()).unwrap_or(u64::MAX);
        if free_avail < 2 {
            let needed_new = 2 - free_avail;
            let current = u64::try_from(self.nodes.len()).map_err(|_| RadixArenaOverflow)?;
            if current
                .checked_add(needed_new)
                .is_none_or(|total| total == u64::MAX)
            {
                return Err(RadixArenaOverflow);
            }
        }
        let mut ancestors = Vec::with_capacity(48);
        let mut target = root_idx;
        while let NodeKind384::Branch {
            bit_idx,
            left,
            right,
        } = self.nodes[to_slot(target)].kind
        {
            if bit_idx > crit {
                break;
            }
            debug_assert_ne!(bit_idx, crit);
            let right_dir = bit_at_384(&key, bit_idx);
            ancestors.push((target, right_dir));
            target = if right_dir { right } else { left };
        }
        let lh_new = smt384_leaf_hash(&key);
        let leaf_id = self.alloc(Node384 {
            hash: lh_new,
            kind: NodeKind384::Leaf { key },
        })?;
        let th = self.nodes[to_slot(target)].hash;
        let (l, r, bh) = if bit_at_384(&key, crit) {
            (target, leaf_id, smt384_branch_hash(crit, &th, &lh_new))
        } else {
            (leaf_id, target, smt384_branch_hash(crit, &lh_new, &th))
        };
        let branch_id = self.alloc(Node384 {
            hash: bh,
            kind: NodeKind384::Branch {
                bit_idx: crit,
                left: l,
                right: r,
            },
        })?;
        if let Some(&(p, go_r)) = ancestors.last() {
            self.set_branch_child(p, go_r, branch_id);
            self.rehash_ancestors(&ancestors);
        } else {
            self.root_idx = Some(branch_id);
        }
        self.len += 1;
        Ok(true)
    }

    /// Inserts native 48-byte `key` in `O(log N)`, returning `true` if newly inserted (or `false`
    /// if already present or the `u64` node arena reached capacity).
    #[cfg(test)]
    pub fn insert(&mut self, key: Digest384) -> bool {
        self.try_insert(key).unwrap_or(false)
    }

    /// Removes 48-byte `key` from the set in `O(log N)`, collapsing its parent branch and updating
    /// hashes. Returns `true` if `key` was present and removed, or `false` if absent.
    pub fn remove(&mut self, key: &Digest384) -> bool {
        let Some(mut cur) = self.root_idx else {
            return false;
        };
        let mut ancestors: Vec<(NodeIdx, bool)> = Vec::with_capacity(48);
        loop {
            match self.nodes[to_slot(cur)].kind {
                NodeKind384::Leaf { key: ref k } => {
                    if k != key {
                        return false;
                    }
                    break;
                }
                NodeKind384::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    let go_right = bit_at_384(key, bit_idx);
                    ancestors.push((cur, go_right));
                    cur = if go_right { right } else { left };
                }
            }
        }
        self.free_node(cur);
        self.len -= 1;

        let Some((parent_id, went_right)) = ancestors.pop() else {
            self.root_idx = None;
            return true;
        };
        let sibling_id = match self.nodes[to_slot(parent_id)].kind {
            NodeKind384::Branch { left, right, .. } => {
                if went_right {
                    left
                } else {
                    right
                }
            }
            NodeKind384::Leaf { .. } => return false,
        };
        self.free_node(parent_id);

        if let Some(&(grand_id, grand_went_right)) = ancestors.last() {
            self.set_branch_child(grand_id, grand_went_right, sibling_id);
            self.rehash_ancestors(&ancestors);
        } else {
            self.root_idx = Some(sibling_id);
        }
        true
    }

    /// Fallible variant of [`Self::replace`] returning [`RadixArenaOverflow`] if insertion
    /// exceeds the node arena capacity.
    #[inline]
    pub fn try_replace(
        &mut self,
        old_key: Option<&Digest384>,
        new_key: Option<Digest384>,
    ) -> Result<(), RadixArenaOverflow> {
        match (old_key, new_key) {
            (Some(old), Some(new)) if *old == new => Ok(()),
            (old, new) => {
                if let Some(o) = old {
                    self.remove(o);
                }
                if let Some(n) = new {
                    self.try_insert(n)?;
                }
                Ok(())
            }
        }
    }

    /// Replaces an optional old 48-byte leaf key with an optional new 48-byte leaf key,
    /// short-circuiting in `O(1)` (zero hashes) when `old_key == new_key`.
    #[inline]
    pub fn replace(&mut self, old_key: Option<&Digest384>, new_key: Option<Digest384>) {
        let _ = self.try_replace(old_key, new_key);
    }

    fn alloc(&mut self, node: Node384) -> Result<NodeIdx, RadixArenaOverflow> {
        if !self.free_list.is_empty()
            && let Some(idx) = Arc::make_mut(&mut self.free_list).pop()
        {
            Arc::make_mut(&mut self.nodes)[to_slot(idx)] = node;
            return Ok(idx);
        }
        let nodes = Arc::make_mut(&mut self.nodes);
        let idx = to_node_idx(nodes.len()).ok_or(RadixArenaOverflow)?;
        nodes.push(node);
        Ok(idx)
    }

    #[inline]
    fn free_node(&mut self, idx: NodeIdx) {
        Arc::make_mut(&mut self.free_list).push(idx);
    }

    #[inline]
    fn set_branch_child(&mut self, branch_id: NodeIdx, right_side: bool, child_id: NodeIdx) {
        if let NodeKind384::Branch { left, right, .. } =
            &mut Arc::make_mut(&mut self.nodes)[to_slot(branch_id)].kind
        {
            if right_side {
                *right = child_id;
            } else {
                *left = child_id;
            }
        }
    }

    fn rehash_ancestors(&mut self, ancestors: &[(NodeIdx, bool)]) {
        for &(branch_id, _) in ancestors.iter().rev() {
            let (bit_idx, left, right) = match self.nodes[to_slot(branch_id)].kind {
                NodeKind384::Branch {
                    bit_idx,
                    left,
                    right,
                } => (bit_idx, left, right),
                NodeKind384::Leaf { .. } => continue,
            };
            let lh = self.nodes[to_slot(left)].hash;
            let rh = self.nodes[to_slot(right)].hash;
            Arc::make_mut(&mut self.nodes)[to_slot(branch_id)].hash =
                smt384_branch_hash(bit_idx, &lh, &rh);
        }
    }
}

/// Internal or root node of a [`NamespacedMerkleTree`] (`S-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NmtNode {
    pub min_ns: u32,
    pub max_ns: u32,
    pub hash: Hash32,
}

impl NmtNode {
    /// Canonical empty-tree root.
    pub const EMPTY: Self = Self {
        min_ns: 0,
        max_ns: 0,
        hash: Hash32::ZERO,
    };

    #[inline]
    fn leaf(namespace_id: u32, digest: &Hash32) -> Self {
        Self {
            min_ns: namespace_id,
            max_ns: namespace_id,
            hash: domain_hash(
                "XCR.NMT.LEAF.V1",
                &[&namespace_id.to_be_bytes(), digest.as_bytes()],
            ),
        }
    }

    #[inline]
    fn combine(left: Self, right: Self) -> Self {
        Self {
            min_ns: left.min_ns.min(right.min_ns),
            max_ns: left.max_ns.max(right.max_ns),
            hash: domain_hash(
                "XCR.NMT.NODE.V1",
                &[
                    &left.min_ns.to_be_bytes(),
                    &left.max_ns.to_be_bytes(),
                    left.hash.as_bytes(),
                    &right.min_ns.to_be_bytes(),
                    &right.max_ns.to_be_bytes(),
                    right.hash.as_bytes(),
                ],
            ),
        }
    }
}

#[inline]
fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Inclusion and completeness proof for all leaves of a single namespace inside a
/// [`NamespacedMerkleTree`] (`S-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NmtNamespaceProof {
    /// Inclusive start index of the namespace's contiguous leaf range.
    pub start: usize,
    /// Exclusive end index of the namespace's contiguous leaf range.
    pub end: usize,
    /// Total number of leaves in the committed tree.
    pub total_leaves: usize,
    /// All leaves belonging to the requested namespace in canonical order.
    pub leaves: Vec<(u32, Hash32)>,
    /// Pre-order sibling subtree roots covering `[0..start)` and `[end..total_leaves)`.
    pub siblings: Vec<NmtNode>,
}

impl NmtNamespaceProof {
    /// Verifies both **inclusion** (every leaf in `self.leaves` is committed at `[start..end)`
    /// under `expected_root`) and **completeness** (no other leaf in the tree has `namespace_id`).
    #[must_use]
    pub fn verify(&self, namespace_id: u32, expected_root: &NmtNode) -> bool {
        if self.total_leaves == 0 {
            return self.start == 0
                && self.end == 0
                && self.leaves.is_empty()
                && self.siblings.is_empty()
                && *expected_root == NmtNode::EMPTY;
        }
        if self.start > self.end || self.end > self.total_leaves {
            return false;
        }
        if self.leaves.len() != self.end - self.start {
            return false;
        }
        if self.leaves.iter().any(|(ns, _)| *ns != namespace_id) {
            return false;
        }
        let mut sib_idx = 0usize;
        let Some(computed) = self.verify_range(0, self.total_leaves, namespace_id, &mut sib_idx)
        else {
            return false;
        };
        sib_idx == self.siblings.len() && &computed == expected_root
    }

    fn verify_range(
        &self,
        lo: usize,
        hi: usize,
        namespace_id: u32,
        sib_idx: &mut usize,
    ) -> Option<NmtNode> {
        let len = hi - lo;
        if len == 0 {
            return None;
        }
        // Entire subtree is strictly to the left of the namespace range: max_ns < namespace_id.
        if hi <= self.start {
            let sib = *self.siblings.get(*sib_idx)?;
            *sib_idx += 1;
            if sib.min_ns > sib.max_ns || sib.max_ns >= namespace_id {
                return None;
            }
            return Some(sib);
        }
        // Entire subtree is strictly to the right of the namespace range: min_ns > namespace_id.
        if lo >= self.end {
            let sib = *self.siblings.get(*sib_idx)?;
            *sib_idx += 1;
            if sib.min_ns > sib.max_ns || sib.min_ns <= namespace_id {
                return None;
            }
            return Some(sib);
        }
        if len == 1 {
            let (ns, digest) = self.leaves.get(lo - self.start)?;
            return Some(NmtNode::leaf(*ns, digest));
        }
        let split = lo + largest_power_of_two_less_than(len);
        let left = self.verify_range(lo, split, namespace_id, sib_idx)?;
        let right = self.verify_range(split, hi, namespace_id, sib_idx)?;
        if left.max_ns > right.min_ns {
            return None;
        }
        Some(NmtNode::combine(left, right))
    }
}

/// Namespace-ordered Merkle tree (`S-03`) enabling data-availability light clients to verify both
/// inclusion and completeness of all leaves for a given `namespace_id: u32`.
///
/// Uses standard RFC-6962 / Celestia left-heavy splitting (`k = largest power of 2 < n`) so no
/// sentinel padding namespaces are required.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespacedMerkleTree {
    leaves: Vec<(u32, Hash32)>,
}

impl NamespacedMerkleTree {
    /// Builds a [`NamespacedMerkleTree`], stably sorting leaves by `namespace_id`.
    pub fn build(mut leaves: Vec<(u32, Hash32)>) -> Self {
        leaves.sort_by_key(|(ns, _)| *ns);
        Self { leaves }
    }

    /// Number of leaves in the tree.
    #[inline]
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Returns `true` when the tree has no leaves.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Returns the namespace-sorted leaves.
    #[inline]
    pub fn leaves(&self) -> &[(u32, Hash32)] {
        &self.leaves
    }

    /// Computes the committed [`NmtNode`] root.
    pub fn root(&self) -> NmtNode {
        if self.leaves.is_empty() {
            return NmtNode::EMPTY;
        }
        self.subtree_root(0, self.leaves.len())
    }

    fn subtree_root(&self, lo: usize, hi: usize) -> NmtNode {
        let len = hi - lo;
        debug_assert!(len > 0);
        if len == 1 {
            let (ns, digest) = &self.leaves[lo];
            return NmtNode::leaf(*ns, digest);
        }
        let split = lo + largest_power_of_two_less_than(len);
        NmtNode::combine(self.subtree_root(lo, split), self.subtree_root(split, hi))
    }

    /// Produces an [`NmtNamespaceProof`] proving inclusion and completeness of `namespace_id`
    /// (including absence proofs when `namespace_id` has zero leaves).
    pub fn prove_namespace_range(&self, namespace_id: u32) -> NmtNamespaceProof {
        let total = self.leaves.len();
        let start = self.leaves.partition_point(|(ns, _)| *ns < namespace_id);
        let end = self.leaves.partition_point(|(ns, _)| *ns <= namespace_id);
        let leaves = self.leaves[start..end].to_vec();
        let mut siblings = Vec::new();
        if total > 0 {
            self.collect_siblings(0, total, start, end, &mut siblings);
        }
        NmtNamespaceProof {
            start,
            end,
            total_leaves: total,
            leaves,
            siblings,
        }
    }

    fn collect_siblings(
        &self,
        lo: usize,
        hi: usize,
        start: usize,
        end: usize,
        out: &mut Vec<NmtNode>,
    ) {
        let len = hi - lo;
        if len == 0 {
            return;
        }
        if hi <= start || lo >= end {
            out.push(self.subtree_root(lo, hi));
            return;
        }
        if len == 1 {
            return;
        }
        let split = lo + largest_power_of_two_less_than(len);
        self.collect_siblings(lo, split, start, end, out);
        self.collect_siblings(split, hi, start, end, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hash(tag: &str, idx: u64) -> Hash32 {
        domain_hash(tag, &[&idx.to_le_bytes()])
    }

    #[test]
    fn empty_single_leaf_and_two_leaf_domain_formulas_match_spec() {
        let mut tree = RadixMerkleSet::new();
        assert!(tree.is_empty());
        assert_eq!(tree.len(), 0);
        assert_eq!(tree.root(), Hash32::ZERO);

        let a = Hash32::from_bytes([0x10; 32]);
        assert!(tree.insert(a));
        assert!(!tree.insert(a)); // idempotent
        assert_eq!(tree.len(), 1);
        assert_eq!(tree.root(), domain_hash("XCR.SMT.LEAF.V1", &[a.as_bytes()]));

        // `a = 0x10..` (0001_0000) vs `b = 0x30..` (0011_0000) differ at MSB bit index 2:
        let b = Hash32::from_bytes([0x30; 32]);
        assert!(tree.insert(b));
        assert_eq!(tree.len(), 2);
        let expected_two = domain_hash(
            "XCR.SMT.BRANCH.V1",
            &[
                &[2u8],
                domain_hash("XCR.SMT.LEAF.V1", &[a.as_bytes()]).as_bytes(),
                domain_hash("XCR.SMT.LEAF.V1", &[b.as_bytes()]).as_bytes(),
            ],
        );
        assert_eq!(tree.root(), expected_two);
    }

    #[test]
    fn root_is_strictly_independent_of_insertion_and_removal_permutations() {
        let keys: Vec<Hash32> = (0..64u64).map(|i| sample_hash("XCR.SMT.PERM", i)).collect();

        // Forward order
        let mut forward = RadixMerkleSet::new();
        for &k in &keys {
            assert!(forward.insert(k));
        }
        let canonical_root = forward.root();
        assert_ne!(canonical_root, Hash32::ZERO);

        // Reverse order
        let mut reverse = RadixMerkleSet::new();
        for &k in keys.iter().rev() {
            assert!(reverse.insert(k));
        }
        assert_eq!(reverse.root(), canonical_root);

        // Multiple deterministic pseudo-random permutations + interleaved extra decoy inserts/removes:
        let decoys: Vec<Hash32> = (0..40u64)
            .map(|i| sample_hash("XCR.SMT.DECOY", i))
            .collect();
        for stride in [3usize, 5, 7, 11, 13, 19, 29, 37] {
            let mut perm_tree = RadixMerkleSet::new();
            for (step, idx) in (0..keys.len())
                .map(|j| (j * stride) % keys.len())
                .enumerate()
            {
                if step < decoys.len() {
                    assert!(perm_tree.insert(decoys[step]));
                }
                assert!(perm_tree.insert(keys[idx]));
                if step >= 5 && step - 5 < decoys.len() {
                    assert!(perm_tree.remove(&decoys[step - 5]));
                }
            }
            for d in &decoys {
                perm_tree.remove(d);
            }
            assert_eq!(perm_tree.len(), keys.len());
            assert_eq!(perm_tree.root(), canonical_root);
        }
    }

    #[test]
    fn insert_and_remove_restore_exact_intermediate_roots_down_to_empty() {
        let mut tree = RadixMerkleSet::new();
        let mut history = Vec::new();
        let keys: Vec<Hash32> = (0..128u64)
            .map(|i| sample_hash("XCR.SMT.HIST", i))
            .collect();

        for &k in &keys {
            history.push(tree.root());
            assert!(tree.insert(k));
            assert!(tree.contains(&k));
            let proof = tree.prove(&k).expect("inserted key must have proof");
            assert!(proof.verify(&k, &tree.root()));
        }

        // Removing non-existent key does nothing
        assert!(!tree.remove(&sample_hash("XCR.SMT.ABSENT", 999)));

        // Remove in reverse and verify every historical root matches bit-for-bit:
        for (i, &k) in keys.iter().enumerate().rev() {
            assert!(tree.remove(&k));
            assert!(!tree.contains(&k));
            assert!(!tree.remove(&k));
            assert_eq!(tree.root(), history[i]);
        }
        assert!(tree.is_empty());
        assert_eq!(tree.root(), Hash32::ZERO);
    }

    #[test]
    fn boundary_bits_and_additive_sum_collision_pairs_produce_distinct_roots() {
        // Construct two pairs `{k1, k2}` and `{k3, k4}` whose component-wise u64 wrapping sums
        // (`AdHash`) are 100% IDENTICAL, proving `RadixMerkleSet` separates them cleanly!
        let mut b1 = [0u8; 32];
        let mut b2 = [0u8; 32];
        let mut b3 = [0u8; 32];
        let mut b4 = [0u8; 32];
        b1[0] = 1;
        b2[0] = 4;
        b3[0] = 2;
        b4[0] = 3;
        // Also test bit 255 (very last LSB of byte 31):
        b3[31] = 0;
        b4[31] = 1;
        b1[31] = 1;
        b2[31] = 0;

        let (k1, k2, k3, k4) = (Hash32(b1), Hash32(b2), Hash32(b3), Hash32(b4));

        // Verify old AdHash wrapping sum collided on `{k1, k2}` vs `{k3, k4}`:
        let adhash = |xs: &[Hash32]| -> [u64; 4] {
            let mut acc = [0u64; 4];
            for h in xs {
                for (i, slot) in acc.iter_mut().enumerate() {
                    let w = u64::from_le_bytes(h.0[i * 8..(i + 1) * 8].try_into().unwrap());
                    *slot = slot.wrapping_add(w);
                }
            }
            acc
        };
        assert_eq!(adhash(&[k1, k2]), adhash(&[k3, k4]));

        let mut t_ab = RadixMerkleSet::new();
        t_ab.insert(k1);
        t_ab.insert(k2);

        let mut t_cd = RadixMerkleSet::new();
        t_cd.insert(k3);
        t_cd.insert(k4);

        assert_ne!(t_ab.root(), t_cd.root());

        // Also test keys differing only at bit 0 (MSB) and bit 255 (LSB):
        let mut lsb_a = [0xaa; 32];
        let mut lsb_b = [0xaa; 32];
        lsb_a[31] &= !1;
        lsb_b[31] |= 1;
        let mut lsb_tree = RadixMerkleSet::new();
        assert!(lsb_tree.insert(Hash32(lsb_a)));
        assert!(lsb_tree.insert(Hash32(lsb_b)));
        assert_eq!(lsb_tree.len(), 2);
        let p = lsb_tree.prove(&Hash32(lsb_b)).unwrap();
        assert_eq!(p.steps.len(), 1);
        assert_eq!(p.steps[0].bit_idx, 255);
        assert!(p.verify(&Hash32(lsb_b), &lsb_tree.root()));
    }

    #[test]
    fn clone_shares_arena_until_mutation() {
        let mut tree = RadixMerkleSet::new();
        for i in 0..128u64 {
            assert!(tree.insert(sample_hash("XCR.SMT.COW", i)));
        }
        let shared = tree.clone();
        assert!(!tree.arena_is_unique());
        assert_eq!(tree.root(), shared.root());
        assert_eq!(tree.len(), shared.len());
        assert!(tree.insert(sample_hash("XCR.SMT.COW", 999)));
        assert!(tree.arena_is_unique());
        assert_ne!(tree.root(), shared.root());
        assert_eq!(shared.len(), 128);
        assert!(!shared.contains(&sample_hash("XCR.SMT.COW", 999)));

        // `clear()` drops the Arc handle without deep-copying into a shared arena.
        let mut shared2 = shared.clone();
        assert!(!shared2.arena_is_unique());
        shared2.clear();
        assert!(shared2.is_empty());
        assert!(shared2.arena_is_unique());
        assert!(shared.arena_is_unique());
        assert_eq!(shared.len(), 128);
    }

    #[test]
    fn non_membership_and_state_proofs_are_sound() {
        let mut tree = RadixMerkleSet::new();
        let k0 = sample_hash("XCR.SMT.NM", 0);
        let empty_nm = tree.prove_non_membership(&k0).unwrap();
        assert!(empty_nm.verify(&k0, &Hash32::ZERO));
        assert!(!empty_nm.verify(&k0, &sample_hash("XCR.SMT.NM", 99)));

        let present: Vec<Hash32> = (0..64u64).map(|i| sample_hash("XCR.SMT.NM", i)).collect();
        for &k in &present {
            assert!(tree.insert(k));
        }
        let root = tree.root();
        for &k in &present {
            assert!(tree.prove_non_membership(&k).is_none());
            assert!(
                matches!(tree.prove_state(&k), StateProof::Membership(ref p) if p.verify(&k, &root))
            );
        }
        for i in 64..128u64 {
            let absent = sample_hash("XCR.SMT.NM", i);
            let nm = tree.prove_non_membership(&absent).expect("absent key");
            assert!(nm.verify(&absent, &root));
            assert!(!nm.verify(&present[0], &root));
            assert!(!nm.verify(&absent, &Hash32::ZERO));
            assert!(
                matches!(tree.prove_state(&absent), StateProof::NonMembership(ref p) if p.verify(&absent, &root))
            );
        }
    }

    #[test]
    fn namespaced_merkle_tree_proves_inclusion_completeness_and_absence() {
        let empty = NamespacedMerkleTree::build(vec![]);
        assert_eq!(empty.root(), NmtNode::EMPTY);
        assert!(empty.prove_namespace_range(5).verify(5, &NmtNode::EMPTY));

        let leaves = vec![
            (30, sample_hash("NMT", 1)),
            (10, sample_hash("NMT", 2)),
            (20, sample_hash("NMT", 3)),
            (10, sample_hash("NMT", 4)),
            (50, sample_hash("NMT", 5)),
            (20, sample_hash("NMT", 6)),
            (20, sample_hash("NMT", 7)),
        ];
        let tree = NamespacedMerkleTree::build(leaves);
        let root = tree.root();
        assert_eq!((root.min_ns, root.max_ns), (10, 50));

        for (ns, expected_count) in [
            (5, 0),
            (10, 2),
            (15, 0),
            (20, 3),
            (30, 1),
            (40, 0),
            (50, 1),
            (60, 0),
        ] {
            let proof = tree.prove_namespace_range(ns);
            assert_eq!(proof.leaves.len(), expected_count);
            assert!(proof.verify(ns, &root), "ns {ns} failed");
        }

        // Omitting one leaf of ns=20 violates completeness:
        let full = tree.prove_namespace_range(20);
        let mut incomplete = full.clone();
        incomplete.end -= 1;
        incomplete.leaves.pop();
        assert!(!incomplete.verify(20, &root));
    }

    #[test]
    fn radix_merkle_set_384_is_native_48_byte_order_independent_and_splits_past_bit_255() {
        let keys: Vec<Digest384> = (0..16u64)
            .map(|i| domain_hash_shake256_384("SMT384.KEY", &[&i.to_le_bytes()]))
            .collect();
        let mut a = RadixMerkleSet384::new();
        let mut b = RadixMerkleSet384::new();
        for &k in &keys {
            assert!(a.try_insert(k).unwrap());
            assert!(a.contains(&k));
        }
        for &k in keys.iter().rev() {
            assert!(b.try_insert(k).unwrap());
        }
        assert_eq!(a, b);
        assert_eq!(a.root(), b.root());
        assert_ne!(a.root(), ZERO_DIGEST_384);
        for &k in &keys {
            let proof = a.prove(&k).expect("384-bit inclusion proof");
            assert!(proof.verify(&k, &a.root()));
        }

        // `[E-06]`: Two 48-byte keys sharing identical first 32 bytes (bits 0..255) and differing
        // ONLY at bit 383 (byte 47 LSB) MUST remain distinct and produce a valid proof splitting
        // at `bit_idx == 383` (proving zero 256-bit truncation!).
        let mut k_lo = [0xA5u8; 48];
        let mut k_hi = [0xA5u8; 48];
        k_lo[47] &= !1;
        k_hi[47] |= 1;
        let mut tail_tree = RadixMerkleSet384::new();
        assert!(tail_tree.insert(k_lo));
        assert!(tail_tree.insert(k_hi));
        assert_eq!(tail_tree.len(), 2);
        let proof_hi = tail_tree.prove(&k_hi).expect("bit-383 proof");
        assert_eq!(proof_hi.steps.len(), 1);
        assert_eq!(proof_hi.steps[0].bit_idx, 383);
        assert!(proof_hi.verify(&k_hi, &tail_tree.root()));
        assert!(!proof_hi.verify(&k_lo, &tail_tree.root()));
        assert!(tail_tree.remove(&k_hi));
        assert_eq!(tail_tree.len(), 1);
        assert_eq!(tail_tree.root(), smt384_leaf_hash(&k_lo));
    }
}
