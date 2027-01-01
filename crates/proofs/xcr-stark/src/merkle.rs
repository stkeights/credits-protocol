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

//! SHA-256 Merkle commitments to rows of evaluations.
//!
//! Hash-based, so a quantum computer only gains Grover/BHT speedups: about 128-bit preimage and
//! 85-bit collision resistance against a quantum attacker.

use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::{domain_hash, domain_hash_384};
use xcr_primitives::Hash32;

use crate::transcript::FiatShamirTranscript;

const LEAF_TAG: &str = "XCR.STARK.MERKLE.LEAF.V1";
const NODE_TAG: &str = "XCR.STARK.MERKLE.NODE.V1";
const LEAF_TAG_384: &str = "XCR.STARK.MERKLE.LEAF.SHA3_384.V1";
const NODE_TAG_384: &str = "XCR.STARK.MERKLE.NODE.SHA3_384.V1";

/// 384-bit SHA3-384 Merkle digest (128-bit post-quantum BHT collision resistance).
pub type Digest384 = [u8; 48];

/// Crate-internal abstraction over [`MerkleTree`] (SHA-256, suite `0x01`) and
/// [`MerkleTree384`] (SHA3-384, suite `0x02`) so prover and verifier share one implementation.
pub(crate) trait DigestTree {
    type Digest: Copy + Send + Sync;

    fn hash_leaf(bytes: &[u8]) -> Self::Digest;
    fn new(leaves: Vec<Self::Digest>) -> Self;
    fn root(&self) -> Self::Digest;
    fn root_bytes(digest: &Self::Digest) -> &[u8];
    fn absorb_digest<T: FiatShamirTranscript>(
        digest: &Self::Digest,
        transcript: &mut T,
    ) -> Result<(), crate::VerifyError> {
        transcript.absorb(Self::root_bytes(digest));
        Ok(())
    }
    fn prove_batch(&self, indices: &[usize]) -> Vec<Self::Digest>;
    fn verify_batch(
        root: &Self::Digest,
        depth: usize,
        leaves: &[(usize, &[u8])],
        proof: &[Self::Digest],
    ) -> bool;
}

impl DigestTree for MerkleTree {
    type Digest = Hash32;

    #[inline]
    fn hash_leaf(bytes: &[u8]) -> Self::Digest {
        hash_leaf(bytes)
    }

    #[inline]
    fn new(leaves: Vec<Self::Digest>) -> Self {
        Self::new(leaves)
    }

    #[inline]
    fn root(&self) -> Self::Digest {
        self.root()
    }

    #[inline]
    fn root_bytes(digest: &Self::Digest) -> &[u8] {
        digest.as_bytes()
    }

    #[inline]
    fn prove_batch(&self, indices: &[usize]) -> Vec<Self::Digest> {
        self.prove_batch(indices)
    }

    #[inline]
    fn verify_batch(
        root: &Self::Digest,
        depth: usize,
        leaves: &[(usize, &[u8])],
        proof: &[Self::Digest],
    ) -> bool {
        verify_batch(root, depth, leaves, proof)
    }
}

impl DigestTree for MerkleTree384 {
    type Digest = Digest384;

    #[inline]
    fn hash_leaf(bytes: &[u8]) -> Self::Digest {
        hash_leaf_384(bytes)
    }

    #[inline]
    fn new(leaves: Vec<Self::Digest>) -> Self {
        Self::new(leaves)
    }

    #[inline]
    fn root(&self) -> Self::Digest {
        self.root()
    }

    #[inline]
    fn root_bytes(digest: &Self::Digest) -> &[u8] {
        digest.as_slice()
    }

    #[inline]
    fn prove_batch(&self, indices: &[usize]) -> Vec<Self::Digest> {
        self.prove_batch(indices)
    }

    #[inline]
    fn verify_batch(
        root: &Self::Digest,
        depth: usize,
        leaves: &[(usize, &[u8])],
        proof: &[Self::Digest],
    ) -> bool {
        verify_batch_384(root, depth, leaves, proof)
    }
}

pub fn hash_leaf(bytes: &[u8]) -> Hash32 {
    domain_hash(LEAF_TAG, &[bytes])
}

fn hash_node(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(NODE_TAG, &[left.as_bytes(), right.as_bytes()])
}

/// A complete binary tree over a power-of-two number of leaves.
///
/// # Examples
///
/// ```
/// use xcr_stark::merkle::{MerkleTree, hash_leaf, verify_path};
///
/// let leaves: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d"];
/// let tree = MerkleTree::new(leaves.iter().map(|l| hash_leaf(l)).collect());
/// let path = tree.prove(2);
/// assert!(verify_path(&tree.root(), 2, b"c", &path));
/// assert!(!verify_path(&tree.root(), 1, b"c", &path));
/// ```
pub struct MerkleTree {
    /// `layers[0]` holds the leaf hashes, the last layer the root.
    layers: Vec<Vec<Hash32>>,
}

impl MerkleTree {
    /// Fallibly builds a complete binary tree, returning `None` if `leaves.len()` is not a power of two.
    pub fn try_new(leaves: Vec<Hash32>) -> Option<Self> {
        if !leaves.len().is_power_of_two() {
            return None;
        }
        let mut layers = vec![leaves];
        while let Some(prev) = layers.last() {
            if prev.len() <= 1 {
                break;
            }
            let next = prev
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| hash_node(&p[0], &p[1]))
                .collect();
            layers.push(next);
        }
        Some(Self { layers })
    }

    pub fn new(leaves: Vec<Hash32>) -> Self {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_new.
        Self::try_new(leaves).expect("leaf count must be a power of two")
    }

    pub fn root(&self) -> Hash32 {
        self.layers
            .last()
            .and_then(|l| l.first().copied())
            .unwrap_or(Hash32::ZERO)
    }

    /// The sibling hashes from leaf `index` up to (not including) the root.
    pub fn prove(&self, mut index: usize) -> Vec<Hash32> {
        let mut path = Vec::with_capacity(self.layers.len() - 1);
        for layer in &self.layers[..self.layers.len() - 1] {
            path.push(layer[index ^ 1]);
            index >>= 1;
        }
        path
    }

    /// One proof for several leaves (`indices` sorted and distinct): the sibling hashes not
    /// computable from the opened leaves themselves, level by level, left to right.
    pub fn prove_batch(&self, indices: &[usize]) -> Vec<Hash32> {
        let mut proof = Vec::new();
        let mut level: Vec<usize> = indices.to_vec();
        for layer in &self.layers[..self.layers.len() - 1] {
            let mut next = Vec::with_capacity(level.len());
            let mut i = 0;
            while i < level.len() {
                let idx = level[i];
                if idx & 1 == 0 && level.get(i + 1) == Some(&(idx + 1)) {
                    i += 2;
                } else {
                    proof.push(layer[idx ^ 1]);
                    i += 1;
                }
                next.push(idx >> 1);
            }
            level = next;
        }
        proof
    }
}

/// Checks a [`MerkleTree::prove_batch`] proof: `leaves` are `(index, leaf bytes)` sorted by
/// distinct index, in a tree of the given depth.
#[must_use]
pub fn verify_batch(
    root: &Hash32,
    depth: usize,
    leaves: &[(usize, &[u8])],
    proof: &[Hash32],
) -> bool {
    let Some(&(last_idx, _)) = leaves.last() else {
        return false;
    };
    if depth >= usize::BITS as usize
        || !leaves.windows(2).all(|w| w[0].0 < w[1].0)
        || last_idx >> depth != 0
    {
        return false;
    }
    let mut level: Vec<(usize, Hash32)> = leaves.iter().map(|(i, b)| (*i, hash_leaf(b))).collect();
    let mut siblings = proof.iter();
    for _ in 0..depth {
        let mut next = Vec::with_capacity(level.len());
        let mut i = 0;
        while i < level.len() {
            let (idx, h) = level[i];
            let parent = if idx & 1 == 0 {
                match level.get(i + 1) {
                    Some(&(j, right)) if j == idx + 1 => {
                        i += 1;
                        hash_node(&h, &right)
                    }
                    _ => match siblings.next() {
                        Some(s) => hash_node(&h, s),
                        None => return false,
                    },
                }
            } else {
                match siblings.next() {
                    Some(s) => hash_node(s, &h),
                    None => return false,
                }
            };
            i += 1;
            next.push((idx >> 1, parent));
        }
        level = next;
    }
    siblings.next().is_none() && level.len() == 1 && level[0].1 == *root
}

/// Checks that `leaf_bytes` is leaf `index` of a tree of depth `path.len()` with this root.
#[must_use]
pub fn verify_path(root: &Hash32, mut index: usize, leaf_bytes: &[u8], path: &[Hash32]) -> bool {
    if path.len() >= usize::BITS as usize || index >> path.len() != 0 {
        return false;
    }
    let mut acc = hash_leaf(leaf_bytes);
    for sibling in path {
        acc = if index & 1 == 0 {
            hash_node(&acc, sibling)
        } else {
            hash_node(sibling, &acc)
        };
        index >>= 1;
    }
    acc == *root
}

/// SHA3-384 leaf digest for 128-bit quantum BHT collision-resistant Merkle commitments.
pub fn hash_leaf_384(bytes: &[u8]) -> Digest384 {
    domain_hash_384(LEAF_TAG_384, &[bytes])
}

fn hash_node_384(left: &Digest384, right: &Digest384) -> Digest384 {
    domain_hash_384(NODE_TAG_384, &[left, right])
}

/// Complete binary Merkle tree over SHA3-384 (`48 B` digests; 128-bit quantum BHT collision
/// resistance).
pub struct MerkleTree384 {
    layers: Vec<Vec<Digest384>>,
}

impl MerkleTree384 {
    /// Fallibly builds a complete SHA3-384 Merkle tree, returning `None` if `leaves.len()` is
    /// not a power of two.
    pub fn try_new(leaves: Vec<Digest384>) -> Option<Self> {
        if !leaves.len().is_power_of_two() {
            return None;
        }
        let mut layers = vec![leaves];
        while let Some(prev) = layers.last() {
            if prev.len() <= 1 {
                break;
            }
            let next = prev
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| hash_node_384(&p[0], &p[1]))
                .collect();
            layers.push(next);
        }
        Some(Self { layers })
    }

    pub fn new(leaves: Vec<Digest384>) -> Self {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_new.
        Self::try_new(leaves).expect("leaf count must be a power of two")
    }

    pub fn root(&self) -> Digest384 {
        self.layers
            .last()
            .and_then(|l| l.first().copied())
            .unwrap_or([0u8; 48])
    }

    pub fn prove(&self, mut index: usize) -> Vec<Digest384> {
        let mut path = Vec::with_capacity(self.layers.len() - 1);
        for layer in &self.layers[..self.layers.len() - 1] {
            path.push(layer[index ^ 1]);
            index >>= 1;
        }
        path
    }

    pub fn prove_batch(&self, indices: &[usize]) -> Vec<Digest384> {
        let mut proof = Vec::new();
        let mut level: Vec<usize> = indices.to_vec();
        for layer in &self.layers[..self.layers.len() - 1] {
            let mut next = Vec::with_capacity(level.len());
            let mut i = 0;
            while i < level.len() {
                let idx = level[i];
                if idx & 1 == 0 && level.get(i + 1) == Some(&(idx + 1)) {
                    i += 2;
                } else {
                    proof.push(layer[idx ^ 1]);
                    i += 1;
                }
                next.push(idx >> 1);
            }
            level = next;
        }
        proof
    }
}

/// Checks a [`MerkleTree384::prove_batch`] proof.
#[must_use]
pub fn verify_batch_384(
    root: &Digest384,
    depth: usize,
    leaves: &[(usize, &[u8])],
    proof: &[Digest384],
) -> bool {
    let Some(&(last_idx, _)) = leaves.last() else {
        return false;
    };
    if depth >= usize::BITS as usize
        || !leaves.windows(2).all(|w| w[0].0 < w[1].0)
        || last_idx >> depth != 0
    {
        return false;
    }
    let mut level: Vec<(usize, Digest384)> =
        leaves.iter().map(|(i, b)| (*i, hash_leaf_384(b))).collect();
    let mut siblings = proof.iter();
    for _ in 0..depth {
        let mut next = Vec::with_capacity(level.len());
        let mut i = 0;
        while i < level.len() {
            let (idx, h) = level[i];
            let parent = if idx & 1 == 0 {
                match level.get(i + 1) {
                    Some(&(j, right)) if j == idx + 1 => {
                        i += 1;
                        hash_node_384(&h, &right)
                    }
                    _ => match siblings.next() {
                        Some(s) => hash_node_384(&h, s),
                        None => return false,
                    },
                }
            } else {
                match siblings.next() {
                    Some(s) => hash_node_384(s, &h),
                    None => return false,
                }
            };
            i += 1;
            next.push((idx >> 1, parent));
        }
        level = next;
    }
    siblings.next().is_none() && level.len() == 1 && level[0].1 == *root
}

/// Checks that `leaf_bytes` is leaf `index` of a SHA3-384 Merkle tree of depth `path.len()`.
#[must_use]
pub fn verify_path_384(
    root: &Digest384,
    mut index: usize,
    leaf_bytes: &[u8],
    path: &[Digest384],
) -> bool {
    if path.len() >= usize::BITS as usize || index >> path.len() != 0 {
        return false;
    }
    let mut acc = hash_leaf_384(leaf_bytes);
    for sibling in path {
        acc = if index & 1 == 0 {
            hash_node_384(&acc, sibling)
        } else {
            hash_node_384(sibling, &acc)
        };
        index >>= 1;
    }
    acc == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_verify_only_for_their_leaf() {
        let leaves: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 5]).collect();
        let tree = MerkleTree::new(leaves.iter().map(|l| hash_leaf(l)).collect());
        for (i, leaf) in leaves.iter().enumerate() {
            let path = tree.prove(i);
            assert_eq!(path.len(), 3);
            assert!(verify_path(&tree.root(), i, leaf, &path));
            assert!(!verify_path(&tree.root(), i ^ 1, leaf, &path));
            assert!(!verify_path(&tree.root(), i, &[9; 5], &path));
            assert!(!verify_path(&tree.root(), i + 8, leaf, &path));
        }
        for set in [
            vec![0usize],
            vec![1, 2],
            vec![0, 1, 6, 7],
            vec![3, 4, 5],
            (0..8).collect(),
        ] {
            let proof = tree.prove_batch(&set);
            let opened: Vec<(usize, &[u8])> = set.iter().map(|&i| (i, &leaves[i][..])).collect();
            assert!(verify_batch(&tree.root(), 3, &opened, &proof));
            // Shared siblings are sent once: 8 leaves need no siblings at all.
            if set.len() == 8 {
                assert!(proof.is_empty());
            }
            let mut wrong = opened.clone();
            wrong[0].1 = &[9; 5];
            assert!(!verify_batch(&tree.root(), 3, &wrong, &proof));
            if !proof.is_empty() {
                assert!(!verify_batch(&tree.root(), 3, &opened, &proof[1..]));
            }
            let mut longer = proof.clone();
            longer.push(tree.root());
            assert!(!verify_batch(&tree.root(), 3, &opened, &longer));
        }
    }

    #[test]
    fn sha3_384_paths_and_batches_verify() {
        let leaves: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 7]).collect();
        let tree = MerkleTree384::new(leaves.iter().map(|l| hash_leaf_384(l)).collect());
        for (i, leaf) in leaves.iter().enumerate() {
            let path = tree.prove(i);
            assert!(verify_path_384(&tree.root(), i, leaf, &path));
            assert!(!verify_path_384(&tree.root(), i ^ 1, leaf, &path));
        }
        let set = [1usize, 4, 5];
        let proof = tree.prove_batch(&set);
        let opened: Vec<(usize, &[u8])> = set.iter().map(|&i| (i, &leaves[i][..])).collect();
        assert!(verify_batch_384(&tree.root(), 3, &opened, &proof));
        let mut bad = opened;
        bad[0].1 = &[0xff; 7];
        assert!(!verify_batch_384(&tree.root(), 3, &bad, &proof));
    }
}
