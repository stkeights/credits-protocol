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

//! WOTS+ one-time signature chains (w = 16) used under the account Merkle tree.

use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash_shake256_256;
use crate::sha256::domain_hash;
use crate::wots_merkle::WOTS_CHAINS;
use alloc::boxed::Box;
use xcr_primitives::Hash32;

// `V2`/`V3` tags: per-key `pub_seed` and Merkle `(layer, tree_index)` eliminate multi-target
// preimage weaknesses across all WOTS+ chains, leaves, and internal nodes.
pub(crate) const WOTS_PUB_SEED_TAG: &str = "XCR.WOTS.PUB_SEED.V1";
pub(crate) const WOTS_SK_TAG: &str = "XCR.WOTS.SK.V2";
pub(crate) const WOTS_STEP_TAG: &str = "XCR.WOTS.STEP.V2";
pub(crate) const WOTS_LEAF_TAG: &str = "XCR.WOTS.LEAF.V3";
pub(crate) const WOTS_NODE_TAG: &str = "XCR.WOTS.NODE.V3";
pub(crate) const WOTS_ROOT_TAG: &str = "XCR.WOTS.ROOT.V3";

// Century-hardened SHAKE256 WOTS+ tags (`[E-06]`, `[M-05]`): zero SHA-256 dependency.
pub(crate) const WOTS_SHAKE256_PUB_SEED_TAG: &str = "XCR.WOTS.SHAKE256.PUB_SEED.V1";
pub(crate) const WOTS_SHAKE256_SK_TAG: &str = "XCR.WOTS.SHAKE256.SK.V1";
pub(crate) const WOTS_SHAKE256_STEP_TAG: &str = "XCR.WOTS.SHAKE256.STEP.V1";
pub(crate) const WOTS_SHAKE256_LEAF_TAG: &str = "XCR.WOTS.SHAKE256.LEAF.V1";
pub(crate) const WOTS_SHAKE256_NODE_TAG: &str = "XCR.WOTS.SHAKE256.NODE.V1";
pub(crate) const WOTS_SHAKE256_ROOT_TAG: &str = "XCR.WOTS.SHAKE256.ROOT.V1";
pub(crate) const WOTS_SHAKE256_MSG_TAG: &str = "XCR.WOTS.SHAKE256.MSG.V1";

pub(crate) fn wots_pub_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(WOTS_PUB_SEED_TAG, &[master_seed]).0
}

pub(crate) fn wots_secret_seed(master_seed: &[u8; 32], leaf_idx: u32, chain_idx: u8) -> [u8; 32] {
    domain_hash(
        WOTS_SK_TAG,
        &[master_seed, &leaf_idx.to_le_bytes(), &[chain_idx]],
    )
    .0
}

pub(crate) fn wots_chain_advance(
    pub_seed: &[u8; 32],
    start: &[u8; 32],
    start_step: u8,
    steps: u8,
    leaf_idx: u32,
    chain_idx: u8,
) -> [u8; 32] {
    if steps == 0 {
        return *start;
    }
    let leaf_bytes = leaf_idx.to_le_bytes();
    let mut cur = *start;
    for step in start_step..(start_step + steps) {
        let next = domain_hash(
            WOTS_STEP_TAG,
            &[pub_seed, &cur, &leaf_bytes, &[chain_idx, step]],
        )
        .0;
        crate::zeroize_bytes(&mut cur);
        cur = next;
    }
    cur
}

pub(crate) fn wots_message_digits(
    root: &Hash32,
    leaf_idx: u32,
    message: &[u8],
) -> [u8; WOTS_CHAINS] {
    let digest = domain_hash(
        "XCR.WOTS.MSG.V1",
        &[root.as_bytes(), &leaf_idx.to_le_bytes(), message],
    )
    .0;
    let mut digits = [0u8; WOTS_CHAINS];
    let mut checksum: u16 = 0;
    for (i, &byte) in digest.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        checksum += (15 - hi as u16) + (15 - lo as u16);
    }
    digits[64] = ((checksum >> 8) & 0x0f) as u8;
    digits[65] = ((checksum >> 4) & 0x0f) as u8;
    digits[66] = (checksum & 0x0f) as u8;
    digits
}

/// Derives a single-use WOTS+ (`w = 16`, 67 chains) public root for stealth V3 PQ claim binding.
pub(crate) fn wots_one_time_keygen(seed: &[u8; 32], pub_seed: &[u8; 32]) -> [u8; 32] {
    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
    for chain_idx in 0..(WOTS_CHAINS as u8) {
        let mut sk = wots_secret_seed(seed, 0, chain_idx);
        let pk = wots_chain_advance(pub_seed, &sk, 0, 15, 0, chain_idx);
        crate::zeroize_bytes(&mut sk);
        let i = chain_idx as usize;
        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&pk);
    }
    domain_hash(WOTS_LEAF_TAG, &[pub_seed, &0u32.to_le_bytes(), &pk_parts]).0
}

/// Produces a single-use WOTS+ signature (67 × 32 B) over `message` under `(seed, pub_seed, root)`.
pub(crate) fn wots_one_time_sign(
    seed: &[u8; 32],
    pub_seed: &[u8; 32],
    root: &[u8; 32],
    message: &[u8],
) -> Box<[[u8; 32]; WOTS_CHAINS]> {
    let digits = wots_message_digits(&Hash32(*root), 0, message);
    let mut chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
    for chain_idx in 0..(WOTS_CHAINS as u8) {
        let mut sk = wots_secret_seed(seed, 0, chain_idx);
        chains[chain_idx as usize] =
            wots_chain_advance(pub_seed, &sk, 0, digits[chain_idx as usize], 0, chain_idx);
        crate::zeroize_bytes(&mut sk);
    }
    chains
}

/// Verifies a single-use WOTS+ signature against `root` and `pub_seed`.
pub(crate) fn wots_one_time_verify(
    root: &[u8; 32],
    pub_seed: &[u8; 32],
    message: &[u8],
    chains: &[[u8; 32]; WOTS_CHAINS],
) -> bool {
    let digits = wots_message_digits(&Hash32(*root), 0, message);
    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
    for i in 0..WOTS_CHAINS {
        let remaining = 15u8.saturating_sub(digits[i]);
        let end_node = wots_chain_advance(pub_seed, &chains[i], digits[i], remaining, 0, i as u8);
        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&end_node);
    }
    let computed = domain_hash(WOTS_LEAF_TAG, &[pub_seed, &0u32.to_le_bytes(), &pk_parts]).0;
    ct_eq_slice(&computed, root)
}

/// Derives the per-key 32-byte `pub_seed` for SHAKE256 WOTS+ (`[E-06]`).
#[inline]
#[must_use]
pub fn wots_shake256_pub_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256(WOTS_SHAKE256_PUB_SEED_TAG, &[master_seed]).0
}

/// Derives a SHAKE256 WOTS+ chain secret bound to `(tree_layer, tree_id, leaf_idx, chain_idx)`.
#[inline]
#[must_use]
pub fn wots_shake256_secret_seed(
    master_seed: &[u8; 32],
    tree_layer: u8,
    tree_id: u32,
    leaf_idx: u32,
    chain_idx: u8,
) -> [u8; 32] {
    domain_hash_shake256_256(
        WOTS_SHAKE256_SK_TAG,
        &[
            master_seed,
            &[tree_layer],
            &tree_id.to_le_bytes(),
            &leaf_idx.to_le_bytes(),
            &[chain_idx],
        ],
    )
    .0
}

/// Advances a SHAKE256 WOTS+ (`w = 16`) chain from `start_step` by `steps` iterations.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn wots_shake256_chain_advance(
    pub_seed: &[u8; 32],
    start: &[u8; 32],
    start_step: u8,
    steps: u8,
    tree_layer: u8,
    tree_id: u32,
    leaf_idx: u32,
    chain_idx: u8,
) -> [u8; 32] {
    if steps == 0 {
        return *start;
    }
    let tree_bytes = tree_id.to_le_bytes();
    let leaf_bytes = leaf_idx.to_le_bytes();
    let mut cur = *start;
    for step in start_step..(start_step + steps) {
        let next = domain_hash_shake256_256(
            WOTS_SHAKE256_STEP_TAG,
            &[
                pub_seed,
                &cur,
                &[tree_layer],
                &tree_bytes,
                &leaf_bytes,
                &[chain_idx, step],
            ],
        )
        .0;
        crate::zeroize_bytes(&mut cur);
        cur = next;
    }
    cur
}

/// Encodes a 256-bit SHAKE256 message digest + Winternitz checksum into `67` base-16 digits.
#[must_use]
pub fn wots_shake256_message_digits(
    root: &Hash32,
    tree_layer: u8,
    tree_id: u32,
    leaf_idx: u32,
    message: &[u8],
) -> [u8; WOTS_CHAINS] {
    let digest = domain_hash_shake256_256(
        WOTS_SHAKE256_MSG_TAG,
        &[
            root.as_bytes(),
            &[tree_layer],
            &tree_id.to_le_bytes(),
            &leaf_idx.to_le_bytes(),
            message,
        ],
    )
    .0;
    let mut digits = [0u8; WOTS_CHAINS];
    let mut checksum: u16 = 0;
    for (i, &byte) in digest.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        checksum += (15 - hi as u16) + (15 - lo as u16);
    }
    digits[64] = ((checksum >> 8) & 0x0f) as u8;
    digits[65] = ((checksum >> 4) & 0x0f) as u8;
    digits[66] = (checksum & 0x0f) as u8;
    digits
}

/// Derives a single-use SHAKE256 WOTS+ (`w = 16`, 67 chains) public root (zero SHA-256).
#[must_use]
pub fn wots_shake256_one_time_keygen(seed: &[u8; 32], pub_seed: &[u8; 32]) -> [u8; 32] {
    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
    for chain_idx in 0..(WOTS_CHAINS as u8) {
        let mut sk = wots_shake256_secret_seed(seed, 0, 0, 0, chain_idx);
        let pk = wots_shake256_chain_advance(pub_seed, &sk, 0, 15, 0, 0, 0, chain_idx);
        crate::zeroize_bytes(&mut sk);
        let i = chain_idx as usize;
        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&pk);
    }
    domain_hash_shake256_256(
        WOTS_SHAKE256_LEAF_TAG,
        &[
            pub_seed,
            &[0u8],
            &0u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &pk_parts,
        ],
    )
    .0
}

/// Produces a single-use SHAKE256 WOTS+ signature (67 × 32 B) over `message`.
#[must_use]
pub fn wots_shake256_one_time_sign(
    seed: &[u8; 32],
    pub_seed: &[u8; 32],
    root: &[u8; 32],
    message: &[u8],
) -> Box<[[u8; 32]; WOTS_CHAINS]> {
    let digits = wots_shake256_message_digits(&Hash32(*root), 0, 0, 0, message);
    let mut chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
    for chain_idx in 0..(WOTS_CHAINS as u8) {
        let mut sk = wots_shake256_secret_seed(seed, 0, 0, 0, chain_idx);
        chains[chain_idx as usize] = wots_shake256_chain_advance(
            pub_seed,
            &sk,
            0,
            digits[chain_idx as usize],
            0,
            0,
            0,
            chain_idx,
        );
        crate::zeroize_bytes(&mut sk);
    }
    chains
}

/// Verifies a single-use SHAKE256 WOTS+ signature against `root` and `pub_seed`.
#[must_use]
pub fn wots_shake256_one_time_verify(
    root: &[u8; 32],
    pub_seed: &[u8; 32],
    message: &[u8],
    chains: &[[u8; 32]; WOTS_CHAINS],
) -> bool {
    let digits = wots_shake256_message_digits(&Hash32(*root), 0, 0, 0, message);
    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
    for i in 0..WOTS_CHAINS {
        let remaining = 15u8.saturating_sub(digits[i]);
        let end_node = wots_shake256_chain_advance(
            pub_seed, &chains[i], digits[i], remaining, 0, 0, 0, i as u8,
        );
        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&end_node);
    }
    let computed = domain_hash_shake256_256(
        WOTS_SHAKE256_LEAF_TAG,
        &[
            pub_seed,
            &[0u8],
            &0u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &pk_parts,
        ],
    )
    .0;
    ct_eq_slice(&computed, root)
}

#[cfg(test)]
mod shake256_tests {
    use super::*;

    #[test]
    fn wots_shake256_one_time_round_trips_and_rejects_tamper() {
        let seed = [0x61; 32];
        let pub_seed = wots_shake256_pub_seed(&seed);
        let root = wots_shake256_one_time_keygen(&seed, &pub_seed);
        let sig = wots_shake256_one_time_sign(&seed, &pub_seed, &root, b"year-150-wots");
        assert!(wots_shake256_one_time_verify(
            &root,
            &pub_seed,
            b"year-150-wots",
            &sig
        ));
        assert!(!wots_shake256_one_time_verify(
            &root,
            &pub_seed,
            b"tampered",
            &sig
        ));
        let mut flipped = sig.clone();
        flipped[17][3] ^= 1;
        assert!(!wots_shake256_one_time_verify(
            &root,
            &pub_seed,
            b"year-150-wots",
            &flipped
        ));
        // Distinct from SHA-256 V1 root:
        assert_ne!(root, wots_one_time_keygen(&seed, &pub_seed));
    }
}
