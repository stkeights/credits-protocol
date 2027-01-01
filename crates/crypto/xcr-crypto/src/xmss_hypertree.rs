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

//! **1,000-Year Multi-Tree SHAKE256 XMSS Hypertree** (`[M-05]`, `[E-06]`).
//!
//! Replaces the single-tree `1,024`-leaf (`256`-round) SHA-256 cap with a configurable multi-layer
//! **XMSS-MT hypertree** built exclusively on **SHAKE256** (`WOTS+ w = 16`):
//! - Default `H20_D2` (`2` layers × height `10`): **`1,048,576` one-time signatures** (`262,144`
//!   4-step BFT rounds per key) with `O(2^10)` keygen and lazy per-subtree caching.
//! - High-capacity `H24_D3` (`3` layers × height `8`): **`16,777,216` one-time signatures**
//!   (`4,194,304` 4-step BFT rounds) with `O(2^8)` (`256`-leaf) subtrees.
//! - Chained root rollover certificates ([`XmssRootRolloverCert`]) extend continuity indefinitely
//!   across 1,000 years (`525,600,000` epochs).
//! - Exposes [`xmss_shake256_message_digest`] so `RpoXmss` / committee verifiers can eliminate
//!   SHA-256 message digesting cleanly.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use xcr_primitives::{ChainDomain, Hash32};

use crate::constant_time::ct_eq_slice;
use crate::domain_hash::{chain_domain_hash_shake256_256, domain_hash_shake256_256};
use crate::wots::{
    WOTS_SHAKE256_LEAF_TAG, WOTS_SHAKE256_NODE_TAG, WOTS_SHAKE256_ROOT_TAG,
    wots_shake256_chain_advance, wots_shake256_message_digits, wots_shake256_pub_seed,
    wots_shake256_secret_seed,
};
use crate::wots_merkle::{OneTimeLeafStore, OneTimeSignError, WOTS_CHAINS};
use crate::zeroize::zeroize_bytes;

/// Wire tag byte identifying an [`XmssHypertreeSignature`].
pub const XMSS_HYPERTREE_SIG_VERSION: u8 = 1;

/// Number of consensus BFT step slots per round (`0..4`).
pub const XMSS_BFT_STEPS_PER_ROUND: u8 = 4;

/// Default total hypertree height (`20` = `1,048,576` leaves across 2 layers of height 10).
pub const XMSS_HYPERTREE_DEFAULT_HEIGHT: u8 = 20;

/// Maximum leaves in the default `H = 20` hypertree (`1,048,576`).
pub const XMSS_HYPERTREE_DEFAULT_MAX_LEAVES: u32 = 1 << XMSS_HYPERTREE_DEFAULT_HEIGHT;

const XMSS_SHAKE256_MSG_DOMAIN: &str = "XCR.XMSS.SHAKE256.MSG.V2";
const XMSS_SHAKE256_CHAIN_MSG_DOMAIN: &str = "XCR.XMSS.SHAKE256.MSG.CHAIN.V1";
#[cfg(test)]
const XMSS_ROLLOVER_DOMAIN: &str = "XCR.XMSS.SHAKE256.ROLLOVER.V1";
const XMSS_ROLLOVER_CHAIN_DOMAIN: &str = "XCR.XMSS.SHAKE256.ROLLOVER.CHAIN.V1";

/// Computes a SHAKE256 message digest bound to `(pub_seed, root, leaf_index, message)` for
/// XMSS / `RpoXmss` signatures (`[M-05]`, `[E-06]`), replacing SHA-256 message hashing.
#[inline]
#[must_use]
pub fn xmss_shake256_message_digest(
    pub_seed: &[u8; 32],
    root: &[u8; 32],
    leaf_index: u32,
    message: &[u8],
) -> [u8; 32] {
    domain_hash_shake256_256(
        XMSS_SHAKE256_MSG_DOMAIN,
        &[pub_seed, root, &leaf_index.to_le_bytes(), message],
    )
    .0
}

/// Validated multi-tree XMSS hypertree parameters (`layers × subtree_height`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct XmssHypertreeParams {
    layers: u8,
    subtree_height: u8,
}

impl XmssHypertreeParams {
    /// 2-level hypertree (`H = 20`, `2 × 10`): `1,048,576` leaves (`262,144` 4-step BFT rounds).
    pub const H20_D2: Self = Self {
        layers: 2,
        subtree_height: 10,
    };

    /// 3-level hypertree (`H = 24`, `3 × 8`): `16,777,216` leaves (`4,194,304` 4-step BFT rounds)
    /// with fast `256`-leaf subtrees.
    pub const H24_D3: Self = Self {
        layers: 3,
        subtree_height: 8,
    };

    /// 2-level hypertree (`H = 16`, `2 × 8`): `65,536` leaves (`16,384` 4-step BFT rounds).
    pub const H16_D2: Self = Self {
        layers: 2,
        subtree_height: 8,
    };

    /// Compact 2-level hypertree (`H = 12`, `2 × 6`): `4,096` leaves (`1,024` 4-step BFT rounds).
    pub const H12_D2: Self = Self {
        layers: 2,
        subtree_height: 6,
    };

    /// Constructs custom parameters (`1 <= layers <= 4`, `2 <= subtree_height <= 10`,
    /// `layers * subtree_height <= 30`).
    #[inline]
    pub const fn custom(layers: u8, subtree_height: u8) -> Option<Self> {
        if layers < 1 || layers > 4 || subtree_height < 2 || subtree_height > 10 {
            return None;
        }
        let total = layers as u16 * subtree_height as u16;
        if total > 30 {
            return None;
        }
        Some(Self {
            layers,
            subtree_height,
        })
    }

    #[inline]
    pub const fn layers(self) -> u8 {
        self.layers
    }

    #[inline]
    pub const fn subtree_height(self) -> u8 {
        self.subtree_height
    }

    #[inline]
    pub const fn total_height(self) -> u8 {
        self.layers * self.subtree_height
    }

    #[inline]
    pub const fn subtree_leaves(self) -> usize {
        1usize << self.subtree_height
    }

    #[inline]
    pub const fn max_leaves(self) -> u32 {
        1u32 << self.total_height()
    }

    #[inline]
    pub const fn max_bft_rounds(self) -> u32 {
        self.max_leaves() / (XMSS_BFT_STEPS_PER_ROUND as u32)
    }

    /// Exact wire length in bytes of an [`XmssHypertreeSignature`] for these parameters.
    #[inline]
    pub const fn signature_bytes(self) -> usize {
        let per_layer = WOTS_CHAINS * 32 + (self.subtree_height as usize) * 32;
        1 + 1 + 1 + 4 + 32 + (self.layers as usize) * per_layer
    }
}

/// Maps a consensus `(round, step)` pair to a unique hypertree leaf index in
/// `0..params.max_leaves()`.
#[inline]
#[must_use]
pub const fn hypertree_leaf_index(
    params: XmssHypertreeParams,
    round: u64,
    step: u8,
) -> Option<u32> {
    if step >= XMSS_BFT_STEPS_PER_ROUND {
        return None;
    }
    let Some(base) = round.checked_mul(XMSS_BFT_STEPS_PER_ROUND as u64) else {
        return None;
    };
    let Some(idx) = base.checked_add(step as u64) else {
        return None;
    };
    if idx >= params.max_leaves() as u64 {
        return None;
    }
    Some(idx as u32)
}

/// Public key of a SHAKE256 XMSS hypertree (`34` bytes wire: `layers || subtree_height || root32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct XmssHypertreePublicKey {
    pub params: XmssHypertreeParams,
    pub root: Hash32,
}

impl XmssHypertreePublicKey {
    pub const WIRE_BYTES: usize = 34;

    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0] = self.params.layers;
        out[1] = self.params.subtree_height;
        out[2..].copy_from_slice(self.root.as_bytes());
        out
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        let params = XmssHypertreeParams::custom(bytes[0], bytes[1])?;
        let root = Hash32(bytes[2..34].try_into().ok()?);
        Some(Self { params, root })
    }

    /// Verifies `sig` over `message` against this hypertree's top Merkle root.
    #[must_use]
    pub fn verify(&self, message: &[u8], sig: &XmssHypertreeSignature) -> bool {
        if sig.params != self.params
            || sig.leaf_index >= self.params.max_leaves()
            || sig.layers.len() != usize::from(self.params.layers)
        {
            return false;
        }
        let h = usize::from(self.params.subtree_height);
        let mask = (1u32 << self.params.subtree_height) - 1;
        let msg_digest = xmss_shake256_message_digest(
            &sig.pub_seed,
            self.root.as_bytes(),
            sig.leaf_index,
            message,
        );
        let mut current_signed: [u8; 32] = msg_digest;
        let mut remaining_index = sig.leaf_index;

        for (layer_idx, layer_sig) in sig.layers.iter().enumerate() {
            if layer_sig.auth_path.len() != h {
                return false;
            }
            let local_leaf = remaining_index & mask;
            let tree_id = remaining_index >> self.params.subtree_height;
            let layer_u8 = layer_idx as u8;

            // Each layer's WOTS+ signature commits to `current_signed` (layer 0 = message digest;
            // layer `l > 0` = root of child subtree at layer `l - 1`), bound to `(layer, tree_id,
            // local_leaf)` and `self.root` so signatures cannot transplant across subtrees or keys.
            let digits = wots_shake256_message_digits(
                &self.root,
                layer_u8,
                tree_id,
                local_leaf,
                &current_signed,
            );
            let mut pk_parts = [0u8; WOTS_CHAINS * 32];
            for i in 0..WOTS_CHAINS {
                let rem = 15u8.saturating_sub(digits[i]);
                let end_node = wots_shake256_chain_advance(
                    &sig.pub_seed,
                    &layer_sig.wots_chains[i],
                    digits[i],
                    rem,
                    layer_u8,
                    tree_id,
                    local_leaf,
                    i as u8,
                );
                pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&end_node);
            }
            let mut cur =
                subtree_leaf_hash(&sig.pub_seed, layer_u8, tree_id, local_leaf, &pk_parts);
            let mut idx = local_leaf as usize;
            for (level, sibling) in layer_sig.auth_path.iter().enumerate() {
                cur = if (idx & 1) == 0 {
                    subtree_node_hash(
                        &sig.pub_seed,
                        layer_u8,
                        tree_id,
                        level as u32,
                        (idx >> 1) as u32,
                        &cur,
                        sibling,
                    )
                } else {
                    subtree_node_hash(
                        &sig.pub_seed,
                        layer_u8,
                        tree_id,
                        level as u32,
                        (idx >> 1) as u32,
                        sibling,
                        &cur,
                    )
                };
                idx >>= 1;
            }
            let subtree_root = subtree_root_hash(&sig.pub_seed, layer_u8, tree_id, &cur);
            current_signed = subtree_root.0;
            remaining_index = tree_id;
        }
        ct_eq_slice(&current_signed, self.root.as_bytes())
    }

    /// Verifies that `sig` was produced specifically for consensus slot `(round, step)`.
    #[must_use]
    pub fn verify_for_slot(
        &self,
        round: u64,
        step: u8,
        message: &[u8],
        sig: &XmssHypertreeSignature,
    ) -> bool {
        let Some(expected_leaf) = hypertree_leaf_index(self.params, round, step) else {
            return false;
        };
        sig.leaf_index == expected_leaf && self.verify(message, sig)
    }

    /// Computes a `ChainDomain`-bound SHAKE256 signing digest binding `message` to this public key
    /// and `chain` (preventing cross-network replay across mainnet/testnet/devnet).
    #[must_use]
    pub fn signing_digest_for_chain(&self, chain: &ChainDomain, message: &[u8]) -> Hash32 {
        chain_domain_hash_shake256_256(
            XMSS_SHAKE256_CHAIN_MSG_DOMAIN,
            chain,
            &[&self.to_bytes(), message],
        )
    }

    /// Verifies a `ChainDomain`-bound signature produced by
    /// [`XmssHypertreeKeypair::sign_one_time_for_chain`].
    #[must_use]
    pub fn verify_for_chain(
        &self,
        chain: &ChainDomain,
        message: &[u8],
        sig: &XmssHypertreeSignature,
    ) -> bool {
        let digest = self.signing_digest_for_chain(chain, message);
        self.verify(digest.as_bytes(), sig)
    }

    /// Verifies a `ChainDomain`-bound signature for a specific consensus `(round, step)` slot.
    #[must_use]
    pub fn verify_for_slot_and_chain(
        &self,
        chain: &ChainDomain,
        round: u64,
        step: u8,
        message: &[u8],
        sig: &XmssHypertreeSignature,
    ) -> bool {
        let Some(expected_leaf) = hypertree_leaf_index(self.params, round, step) else {
            return false;
        };
        sig.leaf_index == expected_leaf && self.verify_for_chain(chain, message, sig)
    }
}

/// One layer (WOTS+ signature + subtree Merkle authentication path) of an [`XmssHypertreeSignature`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssSubtreeLayerSig {
    pub wots_chains: Box<[[u8; 32]; WOTS_CHAINS]>,
    pub auth_path: Vec<Hash32>,
}

/// Multi-layer SHAKE256 XMSS hypertree signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssHypertreeSignature {
    pub params: XmssHypertreeParams,
    pub leaf_index: u32,
    pub pub_seed: [u8; 32],
    pub layers: Vec<XmssSubtreeLayerSig>,
}

impl XmssHypertreeSignature {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.params.signature_bytes());
        out.push(XMSS_HYPERTREE_SIG_VERSION);
        out.push(self.params.layers);
        out.push(self.params.subtree_height);
        out.extend_from_slice(&self.leaf_index.to_le_bytes());
        out.extend_from_slice(&self.pub_seed);
        for layer in &self.layers {
            for chain in layer.wots_chains.iter() {
                out.extend_from_slice(chain);
            }
            for node in &layer.auth_path {
                out.extend_from_slice(node.as_bytes());
            }
        }
        out
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 39 || bytes[0] != XMSS_HYPERTREE_SIG_VERSION {
            return None;
        }
        let params = XmssHypertreeParams::custom(bytes[1], bytes[2])?;
        if bytes.len() != params.signature_bytes() {
            return None;
        }
        let leaf_index = u32::from_le_bytes(bytes[3..7].try_into().ok()?);
        if leaf_index >= params.max_leaves() {
            return None;
        }
        let pub_seed: [u8; 32] = bytes[7..39].try_into().ok()?;
        let h = usize::from(params.subtree_height);
        let mut pos = 39usize;
        let mut layers = Vec::with_capacity(usize::from(params.layers));
        for _ in 0..params.layers {
            let mut wots_chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
            for slot in wots_chains.iter_mut() {
                slot.copy_from_slice(&bytes[pos..pos + 32]);
                pos += 32;
            }
            let mut auth_path = Vec::with_capacity(h);
            for _ in 0..h {
                auth_path.push(Hash32(bytes[pos..pos + 32].try_into().ok()?));
                pos += 32;
            }
            layers.push(XmssSubtreeLayerSig {
                wots_chains,
                auth_path,
            });
        }
        Some(Self {
            params,
            leaf_index,
            pub_seed,
            layers,
        })
    }
}

/// Chained epoch root-rollover certificate binding `previous_pk` to `next_pk` at `next_epoch`,
/// signed by an unused one-time leaf of `previous_pk` (extending XMSS capacity indefinitely across
/// 1,000 years).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssRootRolloverCert {
    pub previous_pk: XmssHypertreePublicKey,
    pub next_epoch: u64,
    pub next_pk: XmssHypertreePublicKey,
    pub rollover_sig: XmssHypertreeSignature,
}

impl XmssRootRolloverCert {
    /// Deterministic SHAKE256 digest signed by `previous_pk` to certify `next_pk` (test-only
    /// non-chain-bound legacy variant; production callers MUST use [`Self::signing_digest_for_chain`]).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn signing_digest(
        previous_pk: &XmssHypertreePublicKey,
        next_epoch: u64,
        next_pk: &XmssHypertreePublicKey,
    ) -> Hash32 {
        domain_hash_shake256_256(
            XMSS_ROLLOVER_DOMAIN,
            &[
                &previous_pk.to_bytes(),
                &next_epoch.to_le_bytes(),
                &next_pk.to_bytes(),
            ],
        )
    }

    /// Test-only non-chain-bound verification helper; production callers MUST use
    /// [`Self::verify_for_chain`] so rollover certificates cannot replay across networks.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn verify(&self) -> bool {
        if self.previous_pk == self.next_pk {
            return false;
        }
        let digest = Self::signing_digest(&self.previous_pk, self.next_epoch, &self.next_pk);
        self.previous_pk
            .verify(digest.as_bytes(), &self.rollover_sig)
    }

    /// Deterministic `ChainDomain`-bound SHAKE256 digest signed by `previous_pk` to certify
    /// `next_pk` on `chain` (prevents cross-network replay of root rollover certificates).
    #[must_use]
    pub fn signing_digest_for_chain(
        chain: &ChainDomain,
        previous_pk: &XmssHypertreePublicKey,
        next_epoch: u64,
        next_pk: &XmssHypertreePublicKey,
    ) -> Hash32 {
        chain_domain_hash_shake256_256(
            XMSS_ROLLOVER_CHAIN_DOMAIN,
            chain,
            &[
                &previous_pk.to_bytes(),
                &next_epoch.to_le_bytes(),
                &next_pk.to_bytes(),
            ],
        )
    }

    /// Verifies a `ChainDomain`-bound root rollover certificate produced by
    /// [`XmssHypertreeKeypair::sign_root_rollover_for_chain`].
    #[must_use]
    pub fn verify_for_chain(&self, chain: &ChainDomain) -> bool {
        if self.previous_pk == self.next_pk {
            return false;
        }
        let digest = Self::signing_digest_for_chain(
            chain,
            &self.previous_pk,
            self.next_epoch,
            &self.next_pk,
        );
        self.previous_pk
            .verify(digest.as_bytes(), &self.rollover_sig)
    }
}

/// In-memory test/ephemeral [`OneTimeLeafStore`] supporting full 32-bit hypertree leaf indices
/// (NEVER use in production; production validators must persist leaf reservations durably).
#[derive(Clone, Debug, Default)]
pub struct EphemeralHypertreeLeafStore {
    next: Vec<(Hash32, u32)>,
}

impl EphemeralHypertreeLeafStore {
    /// Creates an ephemeral store pre-positioned at `start_leaf` for `key_root` (for boundary
    /// rollover tests).
    #[must_use]
    pub fn starting_at(key_root: Hash32, start_leaf: u32) -> Self {
        Self {
            next: vec![(key_root, start_leaf)],
        }
    }
}

impl OneTimeLeafStore for EphemeralHypertreeLeafStore {
    fn reserve_next_leaf(&mut self, key_root: &Hash32) -> Result<u32, String> {
        let slot = match self.next.iter().position(|(root, _)| root == key_root) {
            Some(i) => i,
            None => {
                self.next.push((*key_root, 0));
                self.next.len() - 1
            }
        };
        let leaf = self.next[slot].1;
        self.next[slot].1 = leaf.saturating_add(1);
        Ok(leaf)
    }
}

/// Stateful multi-layer SHAKE256 XMSS hypertree keypair (`no Clone`, zeroizes `master_seed` on
/// drop).
///
/// Builds only the top subtree at construction and lazily builds/caches one active subtree per
/// lower layer so signing across `1,048,576+` leaves uses `O(layers * 2^subtree_height)` RAM.
type CachedSubtree = (u32, Vec<Vec<Hash32>>, Hash32);

pub struct XmssHypertreeKeypair {
    master_seed: [u8; 32],
    pub_seed: [u8; 32],
    params: XmssHypertreeParams,
    /// Cached subtree `(tree_id, tree_nodes, root)` for each layer `0..layers`.
    /// The top layer (`layers - 1`) is populated at construction (`tree_id = 0`).
    cached_subtrees: Vec<Option<CachedSubtree>>,
    public: XmssHypertreePublicKey,
    next_leaf: u32,
}

impl Drop for XmssHypertreeKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.master_seed);
        self.next_leaf = 0;
    }
}

impl XmssHypertreeKeypair {
    /// Builds a hypertree keypair for `params` (computing only the top subtree at construction).
    #[must_use]
    pub fn from_seed(master_seed: [u8; 32], params: XmssHypertreeParams) -> Self {
        let pub_seed = wots_shake256_pub_seed(&master_seed);
        let top_layer = params.layers - 1;
        let (top_nodes, top_root) = build_subtree(&master_seed, &pub_seed, params, top_layer, 0);
        let mut cached_subtrees: Vec<Option<CachedSubtree>> =
            vec![None; usize::from(params.layers)];
        cached_subtrees[usize::from(top_layer)] = Some((0, top_nodes, top_root));
        let public = XmssHypertreePublicKey {
            params,
            root: top_root,
        };
        Self {
            master_seed,
            pub_seed,
            params,
            cached_subtrees,
            public,
            next_leaf: 0,
        }
    }

    /// Default 2-level `H = 20` hypertree (`1,048,576` leaves = `262,144` 4-step BFT rounds).
    #[must_use]
    pub fn from_seed_h20(master_seed: [u8; 32]) -> Self {
        Self::from_seed(master_seed, XmssHypertreeParams::H20_D2)
    }

    /// High-capacity 3-level `H = 24` hypertree (`16,777,216` leaves, fast `256`-leaf subtrees).
    #[must_use]
    pub fn from_seed_h24(master_seed: [u8; 32]) -> Self {
        Self::from_seed(master_seed, XmssHypertreeParams::H24_D3)
    }

    #[inline]
    pub const fn public_key(&self) -> XmssHypertreePublicKey {
        self.public
    }

    #[inline]
    pub const fn params(&self) -> XmssHypertreeParams {
        self.params
    }

    #[inline]
    pub const fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    #[inline]
    pub const fn remaining_leaves(&self) -> u32 {
        self.params.max_leaves().saturating_sub(self.next_leaf)
    }

    /// Signs `message` with the next unused one-time leaf reserved via `store`.
    pub fn sign_one_time<S: OneTimeLeafStore + ?Sized>(
        &mut self,
        message: &[u8],
        store: &mut S,
    ) -> Result<XmssHypertreeSignature, OneTimeSignError> {
        let leaf_index = store
            .reserve_next_leaf(&self.public.root)
            .map_err(OneTimeSignError::StoreFailed)?;
        self.sign_at_reserved_leaf(leaf_index, message)
    }

    /// Signs `message` bound to `chain` with the next unused one-time leaf reserved via `store`.
    pub fn sign_one_time_for_chain<S: OneTimeLeafStore + ?Sized>(
        &mut self,
        chain: &ChainDomain,
        message: &[u8],
        store: &mut S,
    ) -> Result<XmssHypertreeSignature, OneTimeSignError> {
        let digest = self.public.signing_digest_for_chain(chain, message);
        self.sign_one_time(digest.as_bytes(), store)
    }

    /// Signs a non-chain-bound root-rollover certificate (test-only; production callers MUST use
    /// [`Self::sign_root_rollover_for_chain`]).
    #[cfg(test)]
    pub(crate) fn sign_root_rollover<S: OneTimeLeafStore + ?Sized>(
        &mut self,
        next_epoch: u64,
        next_pk: &XmssHypertreePublicKey,
        store: &mut S,
    ) -> Result<XmssRootRolloverCert, OneTimeSignError> {
        let digest = XmssRootRolloverCert::signing_digest(&self.public, next_epoch, next_pk);
        let rollover_sig = self.sign_one_time(digest.as_bytes(), store)?;
        Ok(XmssRootRolloverCert {
            previous_pk: self.public,
            next_epoch,
            next_pk: *next_pk,
            rollover_sig,
        })
    }

    /// Signs a `ChainDomain`-bound root-rollover certificate authorizing `next_pk` starting at
    /// `next_epoch` on `chain` (preventing cross-network replay).
    pub fn sign_root_rollover_for_chain<S: OneTimeLeafStore + ?Sized>(
        &mut self,
        chain: &ChainDomain,
        next_epoch: u64,
        next_pk: &XmssHypertreePublicKey,
        store: &mut S,
    ) -> Result<XmssRootRolloverCert, OneTimeSignError> {
        let digest = XmssRootRolloverCert::signing_digest_for_chain(
            chain,
            &self.public,
            next_epoch,
            next_pk,
        );
        let rollover_sig = self.sign_one_time(digest.as_bytes(), store)?;
        Ok(XmssRootRolloverCert {
            previous_pk: self.public,
            next_epoch,
            next_pk: *next_pk,
            rollover_sig,
        })
    }

    fn sign_at_reserved_leaf(
        &mut self,
        leaf_index: u32,
        message: &[u8],
    ) -> Result<XmssHypertreeSignature, OneTimeSignError> {
        if leaf_index < self.next_leaf {
            return Err(OneTimeSignError::StaleStore {
                reserved: leaf_index,
                already_used_below: self.next_leaf,
            });
        }
        if leaf_index >= self.params.max_leaves() {
            self.next_leaf = self.params.max_leaves();
            return Err(OneTimeSignError::Exhausted);
        }
        self.next_leaf = leaf_index + 1;

        let h = usize::from(self.params.subtree_height);
        let mask = (1u32 << self.params.subtree_height) - 1;
        let mut current_signed = xmss_shake256_message_digest(
            &self.pub_seed,
            self.public.root.as_bytes(),
            leaf_index,
            message,
        );
        let mut remaining_index = leaf_index;
        let mut layer_sigs = Vec::with_capacity(usize::from(self.params.layers));

        for layer_idx in 0..usize::from(self.params.layers) {
            let local_leaf = remaining_index & mask;
            let tree_id = remaining_index >> self.params.subtree_height;
            let layer_u8 = layer_idx as u8;

            let slot = &mut self.cached_subtrees[layer_idx];
            if !matches!(slot, Some((cached_id, _, _)) if *cached_id == tree_id) {
                *slot = None;
            }
            let (_, tree_nodes, sub_root) = slot.get_or_insert_with(|| {
                let (nodes, sub_root) = build_subtree(
                    &self.master_seed,
                    &self.pub_seed,
                    self.params,
                    layer_u8,
                    tree_id,
                );
                (tree_id, nodes, sub_root)
            });

            let digits = wots_shake256_message_digits(
                &self.public.root,
                layer_u8,
                tree_id,
                local_leaf,
                &current_signed,
            );
            let mut wots_chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
            for chain_idx in 0..(WOTS_CHAINS as u8) {
                let mut sk = wots_shake256_secret_seed(
                    &self.master_seed,
                    layer_u8,
                    tree_id,
                    local_leaf,
                    chain_idx,
                );
                wots_chains[chain_idx as usize] = wots_shake256_chain_advance(
                    &self.pub_seed,
                    &sk,
                    0,
                    digits[chain_idx as usize],
                    layer_u8,
                    tree_id,
                    local_leaf,
                    chain_idx,
                );
                zeroize_bytes(&mut sk);
            }

            let mut auth_path = Vec::with_capacity(h);
            let mut idx = local_leaf as usize;
            for level_nodes in tree_nodes.iter().take(h) {
                auth_path.push(level_nodes[idx ^ 1]);
                idx >>= 1;
            }
            layer_sigs.push(XmssSubtreeLayerSig {
                wots_chains,
                auth_path,
            });
            current_signed = sub_root.0;
            remaining_index = tree_id;
        }

        Ok(XmssHypertreeSignature {
            params: self.params,
            leaf_index,
            pub_seed: self.pub_seed,
            layers: layer_sigs,
        })
    }
}

#[inline]
fn subtree_leaf_hash(
    pub_seed: &[u8; 32],
    layer: u8,
    tree_id: u32,
    leaf_idx: u32,
    pk_parts: &[u8],
) -> Hash32 {
    domain_hash_shake256_256(
        WOTS_SHAKE256_LEAF_TAG,
        &[
            pub_seed,
            &[layer],
            &tree_id.to_le_bytes(),
            &leaf_idx.to_le_bytes(),
            pk_parts,
        ],
    )
}

#[inline]
fn subtree_node_hash(
    pub_seed: &[u8; 32],
    layer: u8,
    tree_id: u32,
    level: u32,
    parent_index: u32,
    left: &Hash32,
    right: &Hash32,
) -> Hash32 {
    domain_hash_shake256_256(
        WOTS_SHAKE256_NODE_TAG,
        &[
            pub_seed,
            &[layer],
            &tree_id.to_le_bytes(),
            &level.to_le_bytes(),
            &parent_index.to_le_bytes(),
            left.as_bytes(),
            right.as_bytes(),
        ],
    )
}

#[inline]
fn subtree_root_hash(pub_seed: &[u8; 32], layer: u8, tree_id: u32, top: &Hash32) -> Hash32 {
    domain_hash_shake256_256(
        WOTS_SHAKE256_ROOT_TAG,
        &[pub_seed, &[layer], &tree_id.to_le_bytes(), top.as_bytes()],
    )
}

fn build_subtree(
    master_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    params: XmssHypertreeParams,
    layer: u8,
    tree_id: u32,
) -> (Vec<Vec<Hash32>>, Hash32) {
    let n_leaves = params.subtree_leaves();
    let h = usize::from(params.subtree_height);
    let mut leaves = Vec::with_capacity(n_leaves);
    for leaf_idx in 0..(n_leaves as u32) {
        let mut pk_parts = [0u8; WOTS_CHAINS * 32];
        for chain_idx in 0..(WOTS_CHAINS as u8) {
            let mut sk =
                wots_shake256_secret_seed(master_seed, layer, tree_id, leaf_idx, chain_idx);
            let pk = wots_shake256_chain_advance(
                pub_seed, &sk, 0, 15, layer, tree_id, leaf_idx, chain_idx,
            );
            zeroize_bytes(&mut sk);
            let i = chain_idx as usize;
            pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&pk);
        }
        leaves.push(subtree_leaf_hash(
            pub_seed, layer, tree_id, leaf_idx, &pk_parts,
        ));
    }

    let mut tree_nodes = vec![leaves];
    for level in 0..h {
        let prev = &tree_nodes[level];
        let mut next = Vec::with_capacity(prev.len() / 2);
        for (parent_index, pair) in prev.as_chunks::<2>().0.iter().enumerate() {
            next.push(subtree_node_hash(
                pub_seed,
                layer,
                tree_id,
                level as u32,
                parent_index as u32,
                &pair[0],
                &pair[1],
            ));
        }
        tree_nodes.push(next);
    }
    let root = subtree_root_hash(pub_seed, layer, tree_id, &tree_nodes[h][0]);
    (tree_nodes, root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xmss_hypertree_signs_more_than_1024_signatures_across_subtrees_and_rollover() {
        // 2-level H=12 (4,096 leaves, 64 leaves/subtree): sign 1,030 consecutive messages (> 1,024!)
        // crossing 17 subtree boundaries cleanly, proving capacity well past the old 1,024 cliff.
        let mut kp = XmssHypertreeKeypair::from_seed([0x71; 32], XmssHypertreeParams::H12_D2);
        let pk = kp.public_key();
        assert_eq!(XmssHypertreePublicKey::from_bytes(&pk.to_bytes()), Some(pk));
        let mut store = EphemeralHypertreeLeafStore::default();

        for i in 0u32..1_030 {
            let msg = i.to_le_bytes();
            let sig = kp.sign_one_time(&msg, &mut store).unwrap();
            assert_eq!(sig.leaf_index, i);
            // Spot-check verification across every subtree boundary and past leaf 1,024.
            if i < 4 || (i % 64) == 63 || (i % 64) == 0 || i >= 1_024 {
                assert!(pk.verify(&msg, &sig), "failed at leaf {i}");
                assert!(!pk.verify(b"tampered", &sig));
            }
            if i == 1_025 {
                let encoded = sig.to_bytes();
                assert_eq!(encoded.len(), XmssHypertreeParams::H12_D2.signature_bytes());
                let decoded = XmssHypertreeSignature::from_bytes(&encoded).unwrap();
                assert_eq!(decoded, sig);
                assert!(pk.verify(&msg, &decoded));
            }
        }
        assert_eq!(kp.next_leaf(), 1_030);
        assert_eq!(kp.remaining_leaves(), 4_096 - 1_030);

        // Chained root rollover from epoch 1 hypertree to epoch 2 hypertree.
        let next_kp = XmssHypertreeKeypair::from_seed([0x72; 32], XmssHypertreeParams::H12_D2);
        let rollover = kp
            .sign_root_rollover(10_000, &next_kp.public_key(), &mut store)
            .unwrap();
        assert!(rollover.verify());
        let mut tampered_rollover = rollover.clone();
        tampered_rollover.next_epoch += 1;
        assert!(!tampered_rollover.verify());
    }

    #[test]
    fn xmss_hypertree_h24_supports_16m_leaves_beyond_1024_and_bft_slot_binding() {
        let params = XmssHypertreeParams::H24_D3;
        assert_eq!(params.total_height(), 24);
        assert_eq!(params.max_leaves(), 16_777_216);
        assert_eq!(params.max_bft_rounds(), 4_194_304);
        assert_eq!(XmssHypertreeParams::H20_D2.max_leaves(), 1_048_576);
        assert_eq!(XmssHypertreeParams::H16_D2.max_leaves(), 65_536);

        let mut kp = XmssHypertreeKeypair::from_seed_h24([0x83; 32]);
        let pk = kp.public_key();

        // Jump straight to BFT round 1,000, step 2 -> leaf 4,002 (far past legacy 1,024 cap!).
        let leaf = hypertree_leaf_index(params, 1_000, 2).unwrap();
        assert_eq!(leaf, 4_002);
        let mut store = EphemeralHypertreeLeafStore::starting_at(pk.root, leaf);
        let sig = kp
            .sign_one_time(b"epoch=500000|round=1000|step=2", &mut store)
            .unwrap();
        assert!(pk.verify_for_slot(1_000, 2, b"epoch=500000|round=1000|step=2", &sig));
        assert!(!pk.verify_for_slot(1_000, 3, b"epoch=500000|round=1000|step=2", &sig));
        assert!(!pk.verify_for_slot(1_001, 2, b"epoch=500000|round=1000|step=2", &sig));

        // Exhaustion boundary check at max_leaves - 1 and max_leaves:
        let mut end_store =
            EphemeralHypertreeLeafStore::starting_at(pk.root, params.max_leaves() - 1);
        let last_sig = kp.sign_one_time(b"final-leaf", &mut end_store).unwrap();
        assert_eq!(last_sig.leaf_index, params.max_leaves() - 1);
        assert!(pk.verify(b"final-leaf", &last_sig));
        assert_eq!(
            kp.sign_one_time(b"overflow", &mut end_store),
            Err(OneTimeSignError::Exhausted)
        );
    }

    #[test]
    fn xmss_hypertree_chain_domain_binding_blocks_cross_network_replay() {
        let mainnet = ChainDomain::new("xcr-mainnet-2027", Hash32([0x11; 32]));
        let testnet = ChainDomain::new("xcr-testnet-beta-2027", Hash32([0x22; 32]));
        let mut kp = XmssHypertreeKeypair::from_seed([0x91; 32], XmssHypertreeParams::H12_D2);
        let next_kp = XmssHypertreeKeypair::from_seed([0x92; 32], XmssHypertreeParams::H12_D2);
        let pk = kp.public_key();
        let mut store = EphemeralHypertreeLeafStore::default();

        // 1. General message signature bound to ChainDomain.
        let sig = kp
            .sign_one_time_for_chain(&mainnet, b"seal-vote-round-0", &mut store)
            .unwrap();
        assert!(pk.verify_for_chain(&mainnet, b"seal-vote-round-0", &sig));
        assert!(pk.verify_for_slot_and_chain(&mainnet, 0, 0, b"seal-vote-round-0", &sig));
        assert!(!pk.verify_for_chain(&testnet, b"seal-vote-round-0", &sig));
        assert!(!pk.verify_for_slot_and_chain(&testnet, 0, 0, b"seal-vote-round-0", &sig));
        assert!(!pk.verify(b"seal-vote-round-0", &sig));

        // 2. Root rollover certificate bound to ChainDomain.
        let cert = kp
            .sign_root_rollover_for_chain(&mainnet, 50_000, &next_kp.public_key(), &mut store)
            .unwrap();
        assert!(cert.verify_for_chain(&mainnet));
        assert!(!cert.verify_for_chain(&testnet));
        assert!(!cert.verify());
    }
}
