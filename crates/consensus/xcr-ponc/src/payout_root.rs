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

//! Pull-based canonical Merkle tree commitment over epoch reward payouts, with delayed vesting
//! (`C-03`).
//!
//! Seals and WALs commit a single 32-byte root instead of embedding every `(Address, Amount)`
//! payout tuple inline. Leaves are canonically sorted by `Address` (aggregating duplicate entries)
//! and odd trailing nodes are **promoted** rather than duplicated (eliminating CVE-2012-2459
//! trailing-leaf duplication malleability).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Amount, EpochId, Hash32};

/// Domain tag for canonical payout Merkle leaves (`address || amount_bits_le`).
pub const PAYOUT_LEAF_DOMAIN: &str = "XCR.PONC.PAYOUT_LEAF.V1";

/// Domain tag for canonical payout Merkle internal nodes (`left || right`).
pub const PAYOUT_NODE_DOMAIN: &str = "XCR.PONC.PAYOUT_NODE.V1";

/// Domain tag wrapping the canonical payout Merkle root with `leaf_count_le || raw_root` so bare
/// [`verify_payout`] calls cannot accept a forged promoted trailing leaf.
pub const PAYOUT_ROOT_DOMAIN: &str = "XCR.PONC.PAYOUT_ROOT.V1";

/// Default delayed reward vesting horizon in epochs (`C-03`: 60 epochs ≈ 1 hour at 60 s/epoch).
pub const DEFAULT_REWARD_VESTING_EPOCHS: u64 = 60;

/// Returns the default vesting epoch (`epoch + DEFAULT_REWARD_VESTING_EPOCHS`) for rewards earned
/// in `epoch` (`C-03`).
#[inline]
pub const fn reward_vesting_epoch(epoch: EpochId) -> EpochId {
    EpochId(epoch.0.saturating_add(DEFAULT_REWARD_VESTING_EPOCHS))
}

/// Canonical domain-separated Merkle leaf hash for a single `(address, amount)` payout.
#[inline]
pub fn payout_leaf_hash(address: &Address, amount: Amount) -> Hash32 {
    domain_hash(
        PAYOUT_LEAF_DOMAIN,
        &[address.as_bytes(), &amount.bits().to_le_bytes()],
    )
}

/// Canonical domain-separated Merkle internal node hash over `(left, right)`.
#[inline]
pub fn payout_node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(PAYOUT_NODE_DOMAIN, &[left.as_bytes(), right.as_bytes()])
}

/// Wraps `raw_root` with `leaf_count` under [`PAYOUT_ROOT_DOMAIN`]. Returns [`Hash32::ZERO`] when
/// `leaf_count == 0`.
#[inline]
fn wrap_payout_root(leaf_count: u64, raw_root: &Hash32) -> Hash32 {
    if leaf_count == 0 {
        return Hash32::ZERO;
    }
    domain_hash(
        PAYOUT_ROOT_DOMAIN,
        &[&leaf_count.to_le_bytes(), raw_root.as_bytes()],
    )
}

/// Single-root commitment to an epoch's pull-claimable payout table together with its vesting
/// unlock epoch (`C-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayoutMerkleRoot {
    pub root: Hash32,
    pub leaf_count: u64,
    pub total_bits: u128,
    pub vesting_epoch: EpochId,
}

impl PayoutMerkleRoot {
    /// Builds a canonical `PayoutMerkleRoot` for rewards earned in `epoch`, setting
    /// `vesting_epoch = epoch + DEFAULT_REWARD_VESTING_EPOCHS`.
    pub fn from_payouts(epoch: EpochId, payouts: &[(Address, Amount)]) -> Self {
        Self::from_payouts_with_vesting(reward_vesting_epoch(epoch), payouts)
    }

    /// Builds a canonical `PayoutMerkleRoot` with an explicit `vesting_epoch`.
    pub fn from_payouts_with_vesting(
        vesting_epoch: EpochId,
        payouts: &[(Address, Amount)],
    ) -> Self {
        let canonical = canonical_payouts(payouts);
        let leaf_count = canonical.len() as u64;
        let total_bits = canonical
            .iter()
            .fold(0u128, |acc, (_, amt)| acc.saturating_add(amt.bits()));
        let leaves: Vec<Hash32> = canonical
            .iter()
            .map(|(addr, amt)| payout_leaf_hash(addr, *amt))
            .collect();
        let raw_root = merkle_root_promote(&leaves, payout_node_hash);
        let root = wrap_payout_root(leaf_count, &raw_root);
        Self {
            root,
            leaf_count,
            total_bits,
            vesting_epoch,
        }
    }

    /// Returns `true` iff payouts under this root have vested at `current_epoch`.
    #[inline]
    pub const fn is_vested_at(&self, current_epoch: EpochId) -> bool {
        current_epoch.0 >= self.vesting_epoch.0
    }

    /// Verifies that `(address, amount)` is included in this payout root.
    #[inline]
    #[must_use]
    pub fn verify(&self, address: &Address, amount: Amount, proof: &PayoutInclusionProof) -> bool {
        proof.leaf_count == self.leaf_count && verify_payout(&self.root, address, amount, proof)
    }

    /// Verifies inclusion AND that the payout has vested at `current_epoch`.
    #[inline]
    #[must_use]
    pub fn verify_at(
        &self,
        current_epoch: EpochId,
        address: &Address,
        amount: Amount,
        proof: &PayoutInclusionProof,
    ) -> bool {
        self.is_vested_at(current_epoch) && self.verify(address, amount, proof)
    }
}

/// Merkle inclusion proof for one canonical `(Address, Amount)` entry.
///
/// Odd trailing nodes are promoted rather than duplicated, so a proof step is emitted only when
/// the current node has a sibling at that level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutInclusionProof {
    pub leaf_index: u64,
    pub leaf_count: u64,
    /// Bottom-to-top sibling hashes as `(sibling_hash, sibling_is_right)`.
    pub siblings: Vec<(Hash32, bool)>,
}

fn canonical_payouts(payouts: &[(Address, Amount)]) -> Vec<(Address, Amount)> {
    let mut map: BTreeMap<Address, u128> = BTreeMap::new();
    for &(addr, amt) in payouts {
        let entry = map.entry(addr).or_insert(0);
        *entry = entry.saturating_add(amt.bits());
    }
    map.into_iter()
        .map(|(addr, bits)| (addr, Amount::from_bits(bits)))
        .collect()
}

pub(crate) fn merkle_root_promote<F>(leaves: &[Hash32], node_hash: F) -> Hash32
where
    F: Fn(&Hash32, &Hash32) -> Hash32,
{
    if leaves.is_empty() {
        return Hash32::ZERO;
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(node_hash(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

pub(crate) fn merkle_prove_promote<F>(
    leaves: &[Hash32],
    target_index: usize,
    node_hash: F,
) -> Option<Vec<(Hash32, bool)>>
where
    F: Fn(&Hash32, &Hash32) -> Hash32,
{
    if target_index >= leaves.len() {
        return None;
    }
    let mut siblings = Vec::new();
    let mut level = leaves.to_vec();
    let mut idx = target_index;
    while level.len() > 1 {
        if idx.is_multiple_of(2) {
            if idx + 1 < level.len() {
                siblings.push((level[idx + 1], true));
            }
        } else {
            siblings.push((level[idx - 1], false));
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(node_hash(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
        idx /= 2;
    }
    Some(siblings)
}

pub(crate) fn merkle_verify_promote<F>(
    leaf: Hash32,
    leaf_index: u64,
    leaf_count: u64,
    siblings: &[(Hash32, bool)],
    node_hash: F,
) -> Option<Hash32>
where
    F: Fn(&Hash32, &Hash32) -> Hash32,
{
    if leaf_count == 0 || leaf_index >= leaf_count {
        return None;
    }
    let mut cur = leaf;
    let mut idx = leaf_index;
    let mut len = leaf_count;
    let mut cursor = 0usize;
    while len > 1 {
        if idx.is_multiple_of(2) && idx + 1 == len {
            // Odd trailing node promoted without a sibling.
        } else {
            let &(sib, is_right) = siblings.get(cursor)?;
            cursor += 1;
            let expected_right = idx.is_multiple_of(2);
            if is_right != expected_right {
                return None;
            }
            cur = if is_right {
                node_hash(&cur, &sib)
            } else {
                node_hash(&sib, &cur)
            };
        }
        idx /= 2;
        len = len.div_ceil(2);
    }
    (cursor == siblings.len()).then_some(cur)
}

/// Computes the canonical, order-independent 32-byte Merkle root over `payouts` sorted by
/// `Address` (promoting odd trailing nodes with no duplication).
///
/// Returns [`Hash32::ZERO`] when `payouts` is empty.
pub fn compute_payout_merkle_root(payouts: &[(Address, Amount)]) -> Hash32 {
    let canonical = canonical_payouts(payouts);
    let leaves: Vec<Hash32> = canonical
        .iter()
        .map(|(addr, amt)| payout_leaf_hash(addr, *amt))
        .collect();
    let raw_root = merkle_root_promote(&leaves, payout_node_hash);
    wrap_payout_root(canonical.len() as u64, &raw_root)
}

/// Generates a Merkle inclusion proof for `target` in `payouts`, returning `None` if `target` is
/// absent.
pub fn prove_payout(
    payouts: &[(Address, Amount)],
    target: &Address,
) -> Option<PayoutInclusionProof> {
    let canonical = canonical_payouts(payouts);
    let target_index = canonical
        .binary_search_by_key(target, |&(addr, _)| addr)
        .ok()?;
    let leaves: Vec<Hash32> = canonical
        .iter()
        .map(|(addr, amt)| payout_leaf_hash(addr, *amt))
        .collect();
    let siblings = merkle_prove_promote(&leaves, target_index, payout_node_hash)?;
    Some(PayoutInclusionProof {
        leaf_index: target_index as u64,
        leaf_count: canonical.len() as u64,
        siblings,
    })
}

/// Verifies a [`PayoutInclusionProof`] proving `(address, amount)` belongs to `root`.
///
/// ```
/// use xcr_ponc::{compute_payout_merkle_root, prove_payout, verify_payout};
/// use xcr_primitives::{Address, Amount};
///
/// let alice = Address::from_bytes([0x11; 32]);
/// let bob = Address::from_bytes([0x22; 32]);
/// let payouts = [(alice, Amount::from_bits(700)), (bob, Amount::from_bits(300))];
/// let root = compute_payout_merkle_root(&payouts);
/// let proof = prove_payout(&payouts, &alice).expect("alice included");
/// assert!(verify_payout(&root, &alice, Amount::from_bits(700), &proof));
/// assert!(!verify_payout(&root, &alice, Amount::from_bits(701), &proof));
/// ```
#[must_use]
pub fn verify_payout(
    root: &Hash32,
    address: &Address,
    amount: Amount,
    proof: &PayoutInclusionProof,
) -> bool {
    if *root == Hash32::ZERO {
        return false;
    }
    let leaf = payout_leaf_hash(address, amount);
    merkle_verify_promote(
        leaf,
        proof.leaf_index,
        proof.leaf_count,
        &proof.siblings,
        payout_node_hash,
    )
    .is_some_and(|raw_root| &wrap_payout_root(proof.leaf_count, &raw_root) == root)
}
