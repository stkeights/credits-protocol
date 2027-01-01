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

//! Stateful height-10 Merkle tree of WOTS+ (`w = 16`) one-time keys and durable leaf-reservation
//! store (`OneTimeLeafStore`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use xcr_primitives::Hash32;

use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::wots::{
    WOTS_LEAF_TAG, WOTS_NODE_TAG, WOTS_ROOT_TAG, wots_chain_advance, wots_message_digits,
    wots_pub_seed, wots_secret_seed,
};

pub(crate) const WOTS_CHAINS: usize = 67; // 64 message nibbles + 3 checksum nibbles (base-16)
/// Merkle tree height of a [`crate::SignatureScheme::WotsPlusMerkle`] key.
pub const WOTS_MERKLE_HEIGHT: usize = 10;
/// One-time signatures available per [`crate::SignatureScheme::WotsPlusMerkle`] key (`2^10 = 1,024`).
pub const WOTS_MAX_SIGNATURES: u32 = 1 << WOTS_MERKLE_HEIGHT;
/// Encoded size of a WOTS+/Merkle signature: scheme (1) + leaf index (4) + per-key `pub_seed` (32)
/// + 67 chain values + Merkle authentication path (`2,501` bytes).
pub const WOTS_SIGNATURE_BYTES: usize = 1 + 4 + 32 + WOTS_CHAINS * 32 + WOTS_MERKLE_HEIGHT * 32;
pub(crate) const MERKLE_HEIGHT: usize = WOTS_MERKLE_HEIGHT;
pub(crate) const MERKLE_LEAVES: usize = WOTS_MAX_SIGNATURES as usize;

/// Durable, monotonic record of which one-time keys a [`crate::SignatureScheme::WotsPlusMerkle`]
/// key has used.
///
/// Signing two different messages with the same WOTS+ one-time key lets anyone forge new
/// signatures with an ordinary computer. Implementations **must**:
/// - never return the same leaf twice for the same `key_root`, across restarts, crashes,
///   and multiple clones of the same [`crate::Keypair`];
/// - make the reservation durable (e.g. `fsync`) **before** returning it;
/// - fail rather than guess when their record is missing or unreadable.
pub trait OneTimeLeafStore {
    /// Durably reserves and returns the next unused leaf index for the key whose Merkle root is
    /// `key_root`. A returned value `>= WOTS_MAX_SIGNATURES` means the key is used up.
    fn reserve_next_leaf(&mut self, key_root: &Hash32) -> Result<u32, String>;
}

/// Why [`crate::Keypair::sign_one_time`] refused to sign. No signature is ever produced on error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OneTimeSignError {
    /// The keypair uses a stateless scheme; call [`crate::Keypair::sign`] instead.
    NotStateful,
    /// All [`WOTS_MAX_SIGNATURES`] one-time keys have been used. Register a new key.
    Exhausted,
    /// The durable store could not record the reservation.
    StoreFailed(String),
    /// The store handed out a leaf this keypair already used, meaning the store was reset,
    /// rolled back, or swapped. Signing would reuse a one-time key.
    StaleStore {
        reserved: u32,
        already_used_below: u32,
    },
}

impl core::fmt::Display for OneTimeSignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotStateful => f.write_str("key is not a stateful one-time signature key"),
            Self::Exhausted => write!(
                f,
                "all {WOTS_MAX_SIGNATURES} one-time signatures for this key are used; register a new key"
            ),
            Self::StoreFailed(e) => write!(f, "could not durably reserve a one-time key: {e}"),
            Self::StaleStore {
                reserved,
                already_used_below,
            } => write!(
                f,
                "one-time key store returned leaf {reserved}, but leaves below {already_used_below} \
                 were already used by this key; refusing to reuse a one-time key"
            ),
        }
    }
}

impl core::error::Error for OneTimeSignError {}

/// In-memory only — NEVER use in production.
///
/// Ephemeral [`OneTimeLeafStore`] for tests and throwaway keys.
/// **Not durable.** Never use it for keys that protect funds: the record is lost on restart,
/// which would cause catastrophic WOTS+ one-time key reuse.
#[derive(Clone, Debug, Default)]
pub struct EphemeralLeafStore {
    pub(crate) next: Vec<(Hash32, u32)>,
}

impl OneTimeLeafStore for EphemeralLeafStore {
    fn reserve_next_leaf(&mut self, key_root: &Hash32) -> Result<u32, String> {
        let slot = match self.next.iter().position(|(root, _)| root == key_root) {
            Some(i) => i,
            None => {
                self.next.push((*key_root, 0));
                self.next.len() - 1
            }
        };
        let leaf = self.next[slot].1;
        if leaf < WOTS_MAX_SIGNATURES {
            self.next[slot].1 = leaf + 1;
        }
        Ok(leaf)
    }
}

pub(crate) fn build_wots_merkle_tree(
    master_seed: &[u8; 32],
) -> ([u8; 32], Vec<Vec<Hash32>>, Hash32) {
    let pub_seed = wots_pub_seed(master_seed);
    let mut leaves = Vec::with_capacity(MERKLE_LEAVES);
    for leaf_idx in 0..(MERKLE_LEAVES as u32) {
        let mut pk_parts = [0u8; WOTS_CHAINS * 32];
        for chain_idx in 0..(WOTS_CHAINS as u8) {
            let mut sk = wots_secret_seed(master_seed, leaf_idx, chain_idx);
            let pk = wots_chain_advance(&pub_seed, &sk, 0, 15, leaf_idx, chain_idx);
            crate::zeroize_bytes(&mut sk);
            let i = chain_idx as usize;
            pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&pk);
        }
        leaves.push(domain_hash(
            WOTS_LEAF_TAG,
            &[&pub_seed, &leaf_idx.to_le_bytes(), &pk_parts],
        ));
    }
    let mut tree_nodes = vec![leaves];
    for level in 0..MERKLE_HEIGHT {
        let prev = &tree_nodes[level];
        let mut next = Vec::with_capacity(prev.len() / 2);
        let layer_bytes = (level as u32).to_le_bytes();
        for (tree_index, pair) in prev.as_chunks::<2>().0.iter().enumerate() {
            next.push(domain_hash(
                WOTS_NODE_TAG,
                &[
                    &pub_seed,
                    &layer_bytes,
                    &(tree_index as u32).to_le_bytes(),
                    pair[0].as_bytes(),
                    pair[1].as_bytes(),
                ],
            ));
        }
        tree_nodes.push(next);
    }
    let top = tree_nodes[MERKLE_HEIGHT][0];
    let merkle_root = domain_hash(WOTS_ROOT_TAG, &[&pub_seed, top.as_bytes()]);
    (pub_seed, tree_nodes, merkle_root)
}

pub(crate) fn verify_wots_merkle(
    merkle_root: &Hash32,
    leaf_index: u32,
    pub_seed: &[u8; 32],
    chains: &[[u8; 32]],
    auth_path: &[Hash32],
    message: &[u8],
) -> bool {
    if (leaf_index as usize) >= MERKLE_LEAVES
        || chains.len() != WOTS_CHAINS
        || auth_path.len() != MERKLE_HEIGHT
    {
        return false;
    }
    let digits = wots_message_digits(merkle_root, leaf_index, message);
    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
    for i in 0..WOTS_CHAINS {
        let remaining = 15u8.saturating_sub(digits[i]);
        let end_node = wots_chain_advance(
            pub_seed, &chains[i], digits[i], remaining, leaf_index, i as u8,
        );
        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&end_node);
    }
    let mut current = domain_hash(
        WOTS_LEAF_TAG,
        &[pub_seed, &leaf_index.to_le_bytes(), &pk_parts],
    );
    let mut idx = leaf_index as usize;
    for (level, sibling) in auth_path.iter().enumerate() {
        let layer_bytes = (level as u32).to_le_bytes();
        let parent_index_bytes = ((idx >> 1) as u32).to_le_bytes();
        current = if idx & 1 == 0 {
            domain_hash(
                WOTS_NODE_TAG,
                &[
                    pub_seed,
                    &layer_bytes,
                    &parent_index_bytes,
                    current.as_bytes(),
                    sibling.as_bytes(),
                ],
            )
        } else {
            domain_hash(
                WOTS_NODE_TAG,
                &[
                    pub_seed,
                    &layer_bytes,
                    &parent_index_bytes,
                    sibling.as_bytes(),
                    current.as_bytes(),
                ],
            )
        };
        idx >>= 1;
    }
    let computed_root = domain_hash(WOTS_ROOT_TAG, &[pub_seed, current.as_bytes()]);
    ct_eq_slice(computed_root.as_bytes(), merkle_root.as_bytes())
}

pub(crate) fn sign_wots_merkle(
    root: &Hash32,
    pub_seed: &[u8; 32],
    master_seed: &[u8; 32],
    tree_nodes: &[Vec<Hash32>],
    leaf_index: u32,
    message: &[u8],
) -> (Vec<[u8; 32]>, Vec<Hash32>) {
    let digits = wots_message_digits(root, leaf_index, message);
    let mut chains = Vec::with_capacity(WOTS_CHAINS);
    for chain_idx in 0..(WOTS_CHAINS as u8) {
        let mut sk = wots_secret_seed(master_seed, leaf_index, chain_idx);
        let steps = digits[chain_idx as usize];
        chains.push(wots_chain_advance(
            pub_seed, &sk, 0, steps, leaf_index, chain_idx,
        ));
        crate::zeroize_bytes(&mut sk);
    }
    let mut auth_path = Vec::with_capacity(MERKLE_HEIGHT);
    let mut idx = leaf_index as usize;
    for level_nodes in tree_nodes.iter().take(MERKLE_HEIGHT) {
        auth_path.push(level_nodes[idx ^ 1]);
        idx >>= 1;
    }
    (chains, auth_path)
}
