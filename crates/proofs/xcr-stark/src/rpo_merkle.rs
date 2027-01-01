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

//! RPO-256 Merkle commitments for proof suite `0x05` ([`crate::PROOF_SUITE_GOLDILOCKS_RPO256_V1`]).
//!
//! Leaves are rows of Goldilocks field elements (`Fp`, encoded as 8-byte little-endian canonical
//! limbs; `Fp3` rows are 3 consecutive `Fp` limbs = 24 bytes LE), hashed natively with
//! [`rpo::hash_elements_in_domain`]. Internal nodes are merged with [`rpo::merge_in_domain`].
//!
//! All domain tags lie in `0x5910_0000..=0x5950_0000`, strictly disjoint from `rpo_xmss`
//! (`0x5810_0000..=0x5850_0000`) and all strictly below `2^32`.

use crate::field::Fp;
use crate::merkle::DigestTree;
use crate::rpo::{self, Digest};
use crate::transcript::FiatShamirTranscript;
use alloc::vec;
use alloc::vec::Vec;

/// RPO domain separator for STARK Merkle leaf hashing (suite `0x05`).
pub const DOMAIN_RPO_STARK_LEAF: u64 = 0x5910_0000;

/// RPO domain separator for STARK Merkle internal node compression (suite `0x05`).
pub const DOMAIN_RPO_STARK_NODE: u64 = 0x5920_0000;

/// Canonical 32-byte little-endian encoding of an [`rpo::Digest`] (4 Goldilocks `Fp` limbs).
pub type DigestRpo = [u8; 32];

/// Encodes an [`rpo::Digest`] as 4 canonical little-endian 64-bit limbs.
#[inline]
pub fn digest_to_bytes(d: &Digest) -> DigestRpo {
    let mut out = [0u8; 32];
    for (i, limb) in d.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.value().to_le_bytes());
    }
    out
}

/// Decodes 32 little-endian bytes into an [`rpo::Digest`], rejecting non-canonical limbs (`>= P`).
#[inline]
pub fn digest_from_bytes(bytes: &DigestRpo) -> Option<Digest> {
    Some([
        Fp::from_canonical(u64::from_le_bytes(bytes[0..8].try_into().ok()?))?,
        Fp::from_canonical(u64::from_le_bytes(bytes[8..16].try_into().ok()?))?,
        Fp::from_canonical(u64::from_le_bytes(bytes[16..24].try_into().ok()?))?,
        Fp::from_canonical(u64::from_le_bytes(bytes[24..32].try_into().ok()?))?,
    ])
}

/// Decodes a byte slice of concatenated 8-byte little-endian canonical `Fp` limbs.
pub fn bytes_to_elements(bytes: &[u8]) -> Option<Vec<Fp>> {
    if !bytes.len().is_multiple_of(8) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 8);
    for chunk in bytes.as_chunks::<8>().0 {
        let v = u64::from_le_bytes(*chunk);
        out.push(Fp::from_canonical(v)?);
    }
    Some(out)
}

/// Hashes a row of Goldilocks field elements into a domain-separated RPO-256 leaf digest.
#[inline]
pub fn hash_leaf_elements(elements: &[Fp]) -> Digest {
    rpo::hash_elements_in_domain(elements, Fp::new(DOMAIN_RPO_STARK_LEAF))
}

/// Hashes serialized canonical `Fp` row bytes (8 bytes LE per element) into a leaf digest.
/// Returns `None` if `bytes.len()` is not a multiple of 8 or any limb is non-canonical.
pub fn hash_leaf_bytes(bytes: &[u8]) -> Option<Digest> {
    let elems = bytes_to_elements(bytes)?;
    Some(hash_leaf_elements(&elems))
}

/// Compresses two child RPO-256 digests into a domain-separated internal node digest.
#[inline]
pub fn hash_node(left: &Digest, right: &Digest) -> Digest {
    rpo::merge_in_domain(left, right, Fp::new(DOMAIN_RPO_STARK_NODE))
}

/// Complete binary Merkle tree over RPO-256 digests (`[Fp; 4]`).
pub struct RpoMerkleTree {
    /// `layers[0]` holds leaf digests; `layers[depth]` holds the single root digest.
    layers: Vec<Vec<Digest>>,
}

impl RpoMerkleTree {
    /// Fallibly builds a tree from a power-of-two number of leaf digests.
    pub fn try_new(leaves: Vec<Digest>) -> Option<Self> {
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

    /// Builds a tree from a power-of-two number of leaf digests.
    pub fn new(leaves: Vec<Digest>) -> Self {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_new.
        Self::try_new(leaves).expect("leaf count must be a power of two")
    }

    /// Returns the tree depth (`log2(num_leaves)`).
    #[inline]
    pub fn depth(&self) -> usize {
        self.layers.len().saturating_sub(1)
    }

    /// Returns the root digest.
    #[inline]
    pub fn root(&self) -> Digest {
        self.layers
            .last()
            .and_then(|l| l.first().copied())
            .unwrap_or([Fp::ZERO; 4])
    }

    /// Returns the unbatched authentication path of fixed length `depth` for `index`.
    pub fn open_path(&self, mut index: usize) -> Vec<Digest> {
        let mut path = Vec::with_capacity(self.depth());
        for layer in &self.layers[..self.depth()] {
            path.push(layer[index ^ 1]);
            index >>= 1;
        }
        path
    }

    /// Produces a compact batched Merkle proof for sorted, distinct `indices`.
    pub fn prove_batch(&self, indices: &[usize]) -> Vec<Digest> {
        let mut proof = Vec::new();
        let mut level: Vec<usize> = indices.to_vec();
        for layer in &self.layers[..self.depth()] {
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

/// Verifies an unbatched RPO-256 Merkle authentication path of fixed length `path.len()`.
#[must_use]
pub fn verify_path(root: &Digest, mut index: usize, leaf: &[Fp], path: &[Digest]) -> bool {
    if path.len() >= usize::BITS as usize || index >> path.len() != 0 {
        return false;
    }
    let mut acc = hash_leaf_elements(leaf);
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

/// Verifies a batched RPO-256 Merkle proof where `leaves` are `(index, canonical Fp bytes)`
/// sorted by strictly increasing index.
#[must_use]
pub fn verify_batch(
    root: &DigestRpo,
    depth: usize,
    leaves: &[(usize, &[u8])],
    proof: &[DigestRpo],
) -> bool {
    let Some(root_d) = digest_from_bytes(root) else {
        return false;
    };
    let Some(&(last_idx, _)) = leaves.last() else {
        return false;
    };
    if depth >= usize::BITS as usize
        || !leaves.windows(2).all(|w| w[0].0 < w[1].0)
        || last_idx >> depth != 0
    {
        return false;
    }
    let mut level: Vec<(usize, Digest)> = Vec::with_capacity(leaves.len());
    for &(idx, bytes) in leaves {
        let Some(h) = hash_leaf_bytes(bytes) else {
            return false;
        };
        level.push((idx, h));
    }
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
                    _ => match siblings.next().and_then(digest_from_bytes) {
                        Some(s) => hash_node(&h, &s),
                        None => return false,
                    },
                }
            } else {
                match siblings.next().and_then(digest_from_bytes) {
                    Some(s) => hash_node(&s, &h),
                    None => return false,
                }
            };
            i += 1;
            next.push((idx >> 1, parent));
        }
        level = next;
    }
    siblings.next().is_none() && level.len() == 1 && level[0].1 == root_d
}

/// Verifies a batched RPO-256 Merkle proof and expands it into one fixed-length `depth`
/// unbatched authentication path per entry in `leaves` (used when building recursive traces).
pub fn expand_batch_paths(
    root: &Digest,
    depth: usize,
    leaves: &[(usize, Vec<Fp>)],
    proof: &[Digest],
) -> Option<Vec<Vec<Digest>>> {
    let (last_idx, _) = leaves.last()?;
    if depth >= usize::BITS as usize
        || !leaves.windows(2).all(|w| w[0].0 < w[1].0)
        || last_idx >> depth != 0
    {
        return None;
    }
    let mut level: Vec<(usize, Digest)> = leaves
        .iter()
        .map(|(idx, elems)| (*idx, hash_leaf_elements(elems)))
        .collect();
    let mut siblings = proof.iter().copied();
    let mut level_nodes: Vec<Vec<(usize, Digest)>> = Vec::with_capacity(depth);
    for _ in 0..depth {
        let mut known = level.clone();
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
                    _ => {
                        let s = siblings.next()?;
                        known.push((idx ^ 1, s));
                        hash_node(&h, &s)
                    }
                }
            } else {
                let s = siblings.next()?;
                known.push((idx ^ 1, s));
                hash_node(&s, &h)
            };
            i += 1;
            next.push((idx >> 1, parent));
        }
        known.sort_unstable_by_key(|&(idx, _)| idx);
        level_nodes.push(known);
        level = next;
    }
    if siblings.next().is_some() || level.len() != 1 || level[0].1 != *root {
        return None;
    }
    let mut paths = Vec::with_capacity(leaves.len());
    for &(start_idx, _) in leaves {
        let mut path = Vec::with_capacity(depth);
        let mut idx = start_idx;
        for known in &level_nodes {
            let sib_idx = idx ^ 1;
            let pos = known.binary_search_by_key(&sib_idx, |&(k, _)| k).ok()?;
            path.push(known[pos].1);
            idx >>= 1;
        }
        paths.push(path);
    }
    Some(paths)
}

impl DigestTree for RpoMerkleTree {
    type Digest = DigestRpo;

    #[inline]
    fn hash_leaf(bytes: &[u8]) -> Self::Digest {
        #[allow(clippy::expect_used)]
        // INVARIANT: DigestTree::hash_leaf requires canonical Fp limbs; untrusted callers use hash_leaf_bytes.
        let d = hash_leaf_bytes(bytes).expect("RPO Merkle leaf bytes must be canonical Fp limbs");
        digest_to_bytes(&d)
    }

    fn new(leaves: Vec<Self::Digest>) -> Self {
        let decoded: Vec<Digest> = leaves
            .iter()
            .map(|b| {
                #[allow(clippy::expect_used)]
                // INVARIANT: DigestTree::new requires canonical RPO leaf digests.
                digest_from_bytes(b).expect("RPO Merkle leaf digest must be canonical")
            })
            .collect();
        Self::new(decoded)
    }

    #[inline]
    fn root(&self) -> Self::Digest {
        digest_to_bytes(&self.root())
    }

    #[inline]
    fn root_bytes(digest: &Self::Digest) -> &[u8] {
        digest.as_slice()
    }

    fn absorb_digest<T: FiatShamirTranscript>(
        digest: &Self::Digest,
        transcript: &mut T,
    ) -> Result<(), crate::VerifyError> {
        let d = digest_from_bytes(digest).ok_or(crate::VerifyError::Malformed)?;
        transcript.absorb_elements(&d);
        Ok(())
    }

    fn prove_batch(&self, indices: &[usize]) -> Vec<Self::Digest> {
        self.prove_batch(indices)
            .iter()
            .map(digest_to_bytes)
            .collect()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::P;

    #[test]
    fn paths_batches_and_expansion_match() {
        let leaves: Vec<Vec<Fp>> = (0..16u64)
            .map(|i| vec![Fp::new(i), Fp::new(i * 3 + 1), Fp::new(i * 7 + 5)])
            .collect();
        let leaf_digests: Vec<Digest> = leaves.iter().map(|l| hash_leaf_elements(l)).collect();
        let tree = RpoMerkleTree::new(leaf_digests);
        let root = tree.root();
        let root_b = digest_to_bytes(&root);
        assert_eq!(tree.depth(), 4);

        for (i, leaf) in leaves.iter().enumerate() {
            let path = tree.open_path(i);
            assert_eq!(path.len(), 4);
            assert!(verify_path(&root, i, leaf, &path));
            assert!(!verify_path(&root, i ^ 1, leaf, &path));
            let mut bad = leaf.clone();
            bad[0] += Fp::ONE;
            assert!(!verify_path(&root, i, &bad, &path));
            assert!(!verify_path(&root, i + 16, leaf, &path));
        }

        let set = [0usize, 1, 5, 12, 15];
        let batch = tree.prove_batch(&set);
        let batch_b: Vec<DigestRpo> = batch.iter().map(digest_to_bytes).collect();
        let encoded_leaves: Vec<Vec<u8>> = leaves
            .iter()
            .map(|l| l.iter().flat_map(|e| e.value().to_le_bytes()).collect())
            .collect();
        let opened: Vec<(usize, &[u8])> = set
            .iter()
            .map(|&i| (i, encoded_leaves[i].as_slice()))
            .collect();
        assert!(verify_batch(&root_b, 4, &opened, &batch_b));

        // Expand batched proof and compare against unbatched `open_path`.
        let opened_fps: Vec<(usize, Vec<Fp>)> =
            set.iter().map(|&i| (i, leaves[i].clone())).collect();
        let expanded = expand_batch_paths(&root, 4, &opened_fps, &batch).unwrap();
        for (&idx, path) in set.iter().zip(&expanded) {
            assert_eq!(path, &tree.open_path(idx));
        }

        // Reject non-canonical limb and bad leaf length.
        let mut bad_root = root_b;
        bad_root[0..8].copy_from_slice(&P.to_le_bytes());
        assert!(!verify_batch(&bad_root, 4, &opened, &batch_b));
        assert!(bytes_to_elements(&[0u8; 7]).is_none());
    }
}
