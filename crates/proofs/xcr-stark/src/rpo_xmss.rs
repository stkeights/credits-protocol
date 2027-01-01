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

//! **Ephemeral RPO-XMSS Committee Signing Key** (`Q-02` Tier-A).
//!
//! Height-10 Merkle tree (`1,024` one-time leaves) of STARK-friendly **RPO-256** WOTS+ (`w = 16`)
//! keys over the Goldilocks field (`p = 2^64 - 2^32 + 1`). Designed for ephemeral per-epoch
//! committee/consensus voting where signatures can later be recursively aggregated inside a
//! Goldilocks STARK without SHA-256 bit-decomposition overhead.
//!
//! **Forward-secure spent-leaf zeroization:** [`RpoXmssKeypair`] expands all per-leaf seeds at
//! construction, immediately wipes the master seed, never implements `Clone`, tracks each leaf's
//! spent flag, and immediately overwrites `leaf_secrets[idx]` via `xcr_crypto::zeroize_bytes`
//! (re-exported from `xcr_csprng::zeroize_bytes`) the moment a leaf is used to sign.

#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use xcr_crypto::{Shake256, zeroize_bytes, zeroize_slice};

use crate::field::{Fp, P};
use crate::par;
use crate::rpo::{self, Digest};

/// Height of the ephemeral RPO-XMSS Merkle tree (`2^10 = 1,024` leaves).
pub const RPO_XMSS_HEIGHT: usize = 10;

/// Maximum number of one-time signatures per [`RpoXmssKeypair`] (`1,024`).
pub const RPO_XMSS_MAX_LEAVES: usize = 1 << RPO_XMSS_HEIGHT;

/// Number of consensus step slots reserved per round in [`leaf_index`] (`0..4`).
pub const RPO_XMSS_STEPS_PER_ROUND: u8 = 4;

/// Winternitz parameter `w = 16` (`4` bits per chain step, `15` steps max).
pub const RPO_WOTS_W: u32 = 16;

/// Number of message nibble chains covering a 4×64-bit Goldilocks RPO-256 digest (`256 / 4 = 64`).
pub const RPO_WOTS_LEN1: usize = 64;

/// Number of checksum nibble chains (`64 * 15 = 960 < 16^3 = 4,096`).
pub const RPO_WOTS_LEN2: usize = 3;

/// Total WOTS+ chains per RPO-XMSS leaf (`64 + 3 = 67`).
pub const RPO_WOTS_CHAINS: usize = RPO_WOTS_LEN1 + RPO_WOTS_LEN2;

/// Canonical wire length in bytes of an [`RpoXmssPublicKey`] (`4 * 8 = 32` bytes).
pub const RPO_XMSS_PUBLIC_KEY_BYTES: usize = 32;

/// Canonical wire length in bytes of an [`RpoXmssSignature`]:
/// `2 (leaf_index) + 32 (pub_seed) + 67 * 32 (wots) + 10 * 32 (auth_path) = 2,498` bytes.
pub const RPO_XMSS_SIGNATURE_BYTES: usize = 2 + 32 + RPO_WOTS_CHAINS * 32 + RPO_XMSS_HEIGHT * 32;

/// Height of the 2-layer [`RpoXmssHypertreeKeypair`] (`2^20 = 1,048,576` one-time leaves =
/// `262,144` 4-step BFT rounds, solving `[M-05]` 1,024-leaf exhaustion while keeping lazy
/// O(1,024) keygen cost).
pub const RPO_XMSS_HYPERTREE_HEIGHT: usize = 2 * RPO_XMSS_HEIGHT;

/// Maximum one-time signatures per [`RpoXmssHypertreeKeypair`] (`1,048,576`).
pub const RPO_XMSS_HYPERTREE_MAX_LEAVES: u32 = 1 << RPO_XMSS_HYPERTREE_HEIGHT;

/// Canonical wire length of an [`RpoXmssHypertreeSignature`]:
/// `4 (global_leaf_index) + 32 (subtree_root) + 2,498 (bottom_sig) + 2,498 (top_sig) = 5,032` bytes.
pub const RPO_XMSS_HYPERTREE_SIGNATURE_BYTES: usize =
    4 + RPO_XMSS_PUBLIC_KEY_BYTES + 2 * RPO_XMSS_SIGNATURE_BYTES;

/// Maps `(round, step)` to a unique 20-bit leaf index in `0..RPO_XMSS_HYPERTREE_MAX_LEAVES`
/// (supports up to `262,144` 4-step BFT rounds per hypertree keypair).
#[inline]
#[must_use]
pub const fn hypertree_leaf_index(round: u64, step: u8) -> Option<u32> {
    if step >= RPO_XMSS_STEPS_PER_ROUND {
        return None;
    }
    let Some(base) = round.checked_mul(RPO_XMSS_STEPS_PER_ROUND as u64) else {
        return None;
    };
    let Some(idx) = base.checked_add(step as u64) else {
        return None;
    };
    if idx >= RPO_XMSS_HYPERTREE_MAX_LEAVES as u64 {
        return None;
    }
    Some(idx as u32)
}

/// RPO domain tags (spaced by `0x0010_0000`, all strictly below `2^32` and disjoint from pool/AIR tags).
pub(crate) const DOMAIN_CHAIN: u64 = 0x5810_0000;
pub(crate) const DOMAIN_LEAF: u64 = 0x5820_0000;
pub(crate) const DOMAIN_NODE: u64 = 0x5830_0000;
pub(crate) const DOMAIN_MSG: u64 = 0x5840_0000;
const DOMAIN_CHAIN_SK: u64 = 0x5850_0000;

/// Deterministic mapping from consensus `(round, step)` to a unique leaf index in
/// `0..RPO_XMSS_MAX_LEAVES`, returning `None` if `step >= RPO_XMSS_STEPS_PER_ROUND` or the slot
/// overflows `RPO_XMSS_MAX_LEAVES`.
#[inline]
#[must_use]
pub const fn leaf_index(round: u64, step: u8) -> Option<usize> {
    if step >= RPO_XMSS_STEPS_PER_ROUND {
        return None;
    }
    let Some(base) = round.checked_mul(RPO_XMSS_STEPS_PER_ROUND as u64) else {
        return None;
    };
    let Some(idx) = base.checked_add(step as u64) else {
        return None;
    };
    if idx >= RPO_XMSS_MAX_LEAVES as u64 {
        return None;
    }
    Some(idx as usize)
}

/// Errors returned when signing with an [`RpoXmssKeypair`] or [`RpoXmssHypertreeKeypair`] via a
/// write-before-sign persistence callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpoXmssPersistError<E> {
    /// Underlying RPO-XMSS index or spent-leaf error (checked before persisting).
    Xmss(RpoXmssError),
    /// The caller's durable persistence callback failed; no signature was emitted and the leaf
    /// secret was not exposed.
    PersistFailed(E),
}

impl<E: fmt::Display> fmt::Display for RpoXmssPersistError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xmss(err) => fmt::Display::fmt(err, f),
            Self::PersistFailed(err) => {
                write!(f, "failed to durably persist RPO-XMSS leaf state: {err}")
            }
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for RpoXmssPersistError<E> {}

impl<E> From<RpoXmssError> for RpoXmssPersistError<E> {
    #[inline]
    fn from(err: RpoXmssError) -> Self {
        Self::Xmss(err)
    }
}

/// Errors returned when signing with an [`RpoXmssKeypair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpoXmssError {
    /// Requested leaf index is outside `0..RPO_XMSS_MAX_LEAVES` (or `(round, step)` out of range).
    IndexOutOfRange,
    /// Requested leaf was already spent and its secret has been zeroized.
    LeafAlreadySpent(usize),
}

impl fmt::Display for RpoXmssError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfRange => write!(
                f,
                "RPO-XMSS leaf index exceeds capacity ({RPO_XMSS_MAX_LEAVES})"
            ),
            Self::LeafAlreadySpent(idx) => {
                write!(f, "RPO-XMSS leaf {idx} was already spent (reuse forbidden)")
            }
        }
    }
}

impl core::error::Error for RpoXmssError {}

/// RPO-XMSS public key: the 4-element Goldilocks Merkle root stored as canonical `u64` limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RpoXmssPublicKey(pub [u64; 4]);

impl RpoXmssPublicKey {
    /// Encodes the 4 canonical Goldilocks limbs as 32 little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; RPO_XMSS_PUBLIC_KEY_BYTES] {
        let mut out = [0u8; RPO_XMSS_PUBLIC_KEY_BYTES];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    /// Parses canonical 32-byte little-endian encoding, rejecting wrong lengths and any limb
    /// `>= P` (Goldilocks modulus).
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RPO_XMSS_PUBLIC_KEY_BYTES {
            return None;
        }
        Some(Self(read_canonical_limbs(bytes)?))
    }

    /// Verifies `sig` over `message` against this Merkle root.
    #[must_use]
    pub fn verify(&self, message: &[u8], sig: &RpoXmssSignature) -> bool {
        self.verify_and_leaf_hash(message, sig).is_some()
    }

    /// Verifies `sig` over `message` against this Merkle root, returning the authenticated WOTS+
    /// leaf digest on success.
    #[must_use]
    pub(crate) fn verify_and_leaf_hash(
        &self,
        message: &[u8],
        sig: &RpoXmssSignature,
    ) -> Option<Digest> {
        let expected_root = limbs_to_digest(&self.0)?;
        let leaf_idx = sig.leaf_index as usize;
        if leaf_idx >= RPO_XMSS_MAX_LEAVES {
            return None;
        }
        let pub_seed = limbs_to_digest(&sig.pub_seed)?;
        let msg_digest = hash_message(&pub_seed, &expected_root, leaf_idx as u32, message);
        let digits = message_digits(&msg_digest);

        let mut endpoints = [Fp::ZERO; 4 + RPO_WOTS_CHAINS * 4];
        endpoints[..4].copy_from_slice(&pub_seed);
        for (c, &d) in digits.iter().enumerate() {
            let cur = limbs_to_digest(&sig.wots[c])?;
            let end = wots_chain(
                cur,
                &pub_seed,
                leaf_idx as u32,
                c as u32,
                d,
                (RPO_WOTS_W - 1) - d,
            );
            let off = 4 + c * 4;
            endpoints[off..off + 4].copy_from_slice(&end);
        }
        let leaf_hash =
            rpo::hash_elements_in_domain(&endpoints, Fp::new(DOMAIN_LEAF + leaf_idx as u64));
        let mut node = leaf_hash;

        let mut idx = leaf_idx;
        for (lvl, sib_limbs) in sig.auth_path.iter().enumerate() {
            let sib = limbs_to_digest(sib_limbs)?;
            let parent_idx = idx >> 1;
            let domain = node_domain(lvl + 1, parent_idx);
            node = if (idx & 1) == 0 {
                rpo::merge_in_domain(&node, &sib, domain)
            } else {
                rpo::merge_in_domain(&sib, &node, domain)
            };
            idx = parent_idx;
        }
        if idx != 0 || digest_to_limbs(&node) != self.0 {
            return None;
        }
        Some(leaf_hash)
    }
}

/// One-time RPO-XMSS signature (leaf index, public seed, 67 WOTS+ chain values, height-10 path).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpoXmssSignature {
    pub leaf_index: u16,
    pub pub_seed: [u64; 4],
    pub wots: Box<[[u64; 4]; RPO_WOTS_CHAINS]>,
    pub auth_path: [[u64; 4]; RPO_XMSS_HEIGHT],
}

impl RpoXmssSignature {
    /// Encodes the signature canonically in little-endian wire order
    /// (`leaf_index: u16 || pub_seed || wots[0..67] || auth_path[0..10]`,
    /// [`RPO_XMSS_SIGNATURE_BYTES`] = 2,498 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RPO_XMSS_SIGNATURE_BYTES);
        out.extend_from_slice(&self.leaf_index.to_le_bytes());
        write_limbs(&self.pub_seed, &mut out);
        for chain in self.wots.iter() {
            write_limbs(chain, &mut out);
        }
        for node in &self.auth_path {
            write_limbs(node, &mut out);
        }
        debug_assert_eq!(out.len(), RPO_XMSS_SIGNATURE_BYTES);
        out
    }

    /// Decodes a canonical [`RPO_XMSS_SIGNATURE_BYTES`]-byte signature, rejecting any wrong
    /// length, out-of-range `leaf_index >= RPO_XMSS_MAX_LEAVES`, or non-canonical Goldilocks limb
    /// `>= P`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RPO_XMSS_SIGNATURE_BYTES {
            return None;
        }
        let leaf_index = u16::from_le_bytes([bytes[0], bytes[1]]);
        if usize::from(leaf_index) >= RPO_XMSS_MAX_LEAVES {
            return None;
        }
        let mut pos = 2usize;
        let pub_seed = read_canonical_limbs(&bytes[pos..pos + 32])?;
        pos += 32;

        let mut wots = Box::new([[0u64; 4]; RPO_WOTS_CHAINS]);
        for chain in wots.iter_mut() {
            *chain = read_canonical_limbs(&bytes[pos..pos + 32])?;
            pos += 32;
        }

        let mut auth_path = [[0u64; 4]; RPO_XMSS_HEIGHT];
        for node in &mut auth_path {
            *node = read_canonical_limbs(&bytes[pos..pos + 32])?;
            pos += 32;
        }
        debug_assert_eq!(pos, RPO_XMSS_SIGNATURE_BYTES);

        Some(Self {
            leaf_index,
            pub_seed,
            wots,
            auth_path,
        })
    }
}

/// Ephemeral, stateful height-10 RPO-XMSS committee keypair.
///
/// Intentionally does **not** implement `Clone`, redacts secrets in [`fmt::Debug`], zeroizes each
/// leaf's secret immediately upon signing, and zeroizes all remaining secrets on [`Drop`].
pub struct RpoXmssKeypair {
    public_key: RpoXmssPublicKey,
    pub_seed: [u64; 4],
    leaf_secrets: Vec<[u8; 32]>,
    spent: [bool; RPO_XMSS_MAX_LEAVES],
    levels: Vec<Vec<Digest>>,
}

impl fmt::Debug for RpoXmssKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpoXmssKeypair")
            .field("public_key", &self.public_key)
            .field("spent_count", &self.spent_count())
            .field("leaf_secrets", &"[REDACTED]")
            .finish()
    }
}

impl Drop for RpoXmssKeypair {
    fn drop(&mut self) {
        for s in &mut self.leaf_secrets {
            zeroize_bytes(s);
        }
    }
}

impl RpoXmssKeypair {
    /// Generates a fresh ephemeral RPO-XMSS keypair using the operating-system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_seed(xcr_crypto::os_random_32())
    }

    /// Deterministically expands a height-10 RPO-XMSS keypair from `master_seed` using
    /// `SHAKE256` (zero SHA-256 dependency `[M-05]`), immediately zeroizing `master_seed` once
    /// the per-leaf secrets are derived.
    #[must_use]
    pub fn from_seed(mut master_seed: [u8; 32]) -> Self {
        let pub_seed_digest = derive_pub_seed(&master_seed);
        let pub_seed = digest_to_limbs(&pub_seed_digest);
        let leaf_secrets: Vec<[u8; 32]> = (0..RPO_XMSS_MAX_LEAVES)
            .map(|i| {
                shake256_32(
                    "XCR.RPO_XMSS.LEAF_SEED.SHAKE256.V2",
                    &[&master_seed, &(i as u32).to_le_bytes()],
                )
            })
            .collect();
        zeroize_bytes(&mut master_seed);

        let leaves = par::par_ranges(RPO_XMSS_MAX_LEAVES, 8, |range| {
            range
                .map(|i| wots_leaf_pk(&leaf_secrets[i], &pub_seed_digest, i as u32))
                .collect()
        });

        let mut levels = Vec::with_capacity(RPO_XMSS_HEIGHT + 1);
        levels.push(leaves);
        for lvl in 1..=RPO_XMSS_HEIGHT {
            let prev = &levels[lvl - 1];
            let mut next = Vec::with_capacity(prev.len() / 2);
            for (j, pair) in prev.as_chunks::<2>().0.iter().enumerate() {
                next.push(rpo::merge_in_domain(
                    &pair[0],
                    &pair[1],
                    node_domain(lvl, j),
                ));
            }
            levels.push(next);
        }

        let root = levels[RPO_XMSS_HEIGHT][0];
        Self {
            public_key: RpoXmssPublicKey(digest_to_limbs(&root)),
            pub_seed,
            leaf_secrets,
            spent: [false; RPO_XMSS_MAX_LEAVES],
            levels,
        }
    }

    /// Returns the public Merkle root.
    #[inline]
    #[must_use]
    pub const fn public_key(&self) -> RpoXmssPublicKey {
        self.public_key
    }

    /// Returns `true` if leaf `index` has already been spent.
    #[inline]
    #[must_use]
    pub fn is_spent(&self, index: usize) -> bool {
        self.spent.get(index).copied().unwrap_or(false)
    }

    /// Returns the number of spent leaves.
    #[must_use]
    pub fn spent_count(&self) -> usize {
        self.spent.iter().filter(|&&s| s).count()
    }

    /// Signs `message` using the deterministic slot `(round, step)` mapped by [`leaf_index`].
    pub fn sign_for_slot(
        &mut self,
        round: u64,
        step: u8,
        message: &[u8],
    ) -> Result<RpoXmssSignature, RpoXmssError> {
        let idx = leaf_index(round, step).ok_or(RpoXmssError::IndexOutOfRange)?;
        self.sign_leaf(idx, message)
    }

    /// Write-before-sign leaf guard: verifies `index` is valid and unspent, invokes
    /// `persist_before_sign(&public_key, index)` **before** consuming the one-time leaf or
    /// emitting a signature, and aborts without exposing any WOTS+ material if persistence fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use xcr_stark::{RpoXmssKeypair, RpoXmssPersistError};
    ///
    /// let mut kp = RpoXmssKeypair::from_seed([0x42; 32]);
    /// let mut persisted = Vec::new();
    /// let sig = kp
    ///     .sign_leaf_with_guard(0, b"epoch-vote", |_pk, leaf| -> Result<(), &'static str> {
    ///         persisted.push(leaf);
    ///         Ok(())
    ///     })
    ///     .unwrap();
    /// assert_eq!(persisted, vec![0]);
    /// assert!(kp.public_key().verify(b"epoch-vote", &sig));
    /// assert_eq!(
    ///     kp.sign_leaf_with_guard(1, b"blocked", |_pk, _| Err("disk full")),
    ///     Err(RpoXmssPersistError::PersistFailed("disk full")),
    /// );
    /// assert!(!kp.is_spent(1));
    /// ```
    pub fn sign_leaf_with_guard<E, F>(
        &mut self,
        index: usize,
        message: &[u8],
        persist_before_sign: F,
    ) -> Result<RpoXmssSignature, RpoXmssPersistError<E>>
    where
        F: FnOnce(&RpoXmssPublicKey, usize) -> Result<(), E>,
    {
        if index >= RPO_XMSS_MAX_LEAVES {
            return Err(RpoXmssPersistError::Xmss(RpoXmssError::IndexOutOfRange));
        }
        if self.spent[index] {
            return Err(RpoXmssPersistError::Xmss(RpoXmssError::LeafAlreadySpent(
                index,
            )));
        }
        persist_before_sign(&self.public_key, index).map_err(RpoXmssPersistError::PersistFailed)?;
        self.sign_leaf(index, message)
            .map_err(RpoXmssPersistError::Xmss)
    }

    /// Write-before-sign variant of [`Self::sign_for_slot`] that persists the resolved leaf index
    /// via `persist_before_sign` before computing or emitting any WOTS+ signature.
    pub fn sign_for_slot_with_guard<E, F>(
        &mut self,
        round: u64,
        step: u8,
        message: &[u8],
        persist_before_sign: F,
    ) -> Result<RpoXmssSignature, RpoXmssPersistError<E>>
    where
        F: FnOnce(&RpoXmssPublicKey, usize) -> Result<(), E>,
    {
        let idx = leaf_index(round, step)
            .ok_or(RpoXmssPersistError::Xmss(RpoXmssError::IndexOutOfRange))?;
        self.sign_leaf_with_guard(idx, message, persist_before_sign)
    }

    /// Marks every leaf strictly below `next_unused_leaf` as spent and immediately zeroizes their
    /// secrets (for crash-recovery restoration from a durable leaf watermark).
    pub fn burn_leaves_below(&mut self, next_unused_leaf: usize) {
        let cap = next_unused_leaf.min(RPO_XMSS_MAX_LEAVES);
        for idx in 0..cap {
            self.burn_leaf(idx);
        }
    }

    /// Signs `message` using one-time leaf `index`, immediately marking it spent and zeroizing its
    /// secret seed before returning.
    pub fn sign_leaf(
        &mut self,
        index: usize,
        message: &[u8],
    ) -> Result<RpoXmssSignature, RpoXmssError> {
        if index >= RPO_XMSS_MAX_LEAVES {
            return Err(RpoXmssError::IndexOutOfRange);
        }
        if self.spent[index] {
            return Err(RpoXmssError::LeafAlreadySpent(index));
        }
        self.spent[index] = true;
        let mut leaf_secret = self.leaf_secrets[index];
        zeroize_bytes(&mut self.leaf_secrets[index]);

        let pub_seed_digest = self.pub_seed.map(Fp::new);
        let root_digest = self.public_key.0.map(Fp::new);
        let msg_digest = hash_message(&pub_seed_digest, &root_digest, index as u32, message);
        let digits = message_digits(&msg_digest);

        let mut wots = Box::new([[0u64; 4]; RPO_WOTS_CHAINS]);
        for (c, &d) in digits.iter().enumerate() {
            let mut sk = wots_chain_secret(&leaf_secret, &pub_seed_digest, index as u32, c as u32);
            let sig_node = wots_chain(sk, &pub_seed_digest, index as u32, c as u32, 0, d);
            zeroize_slice(&mut sk);
            wots[c] = digest_to_limbs(&sig_node);
        }
        zeroize_bytes(&mut leaf_secret);

        let mut auth_path = [[0u64; 4]; RPO_XMSS_HEIGHT];
        let mut idx = index;
        for (lvl, slot) in auth_path.iter_mut().enumerate() {
            *slot = digest_to_limbs(&self.levels[lvl][idx ^ 1]);
            idx >>= 1;
        }

        Ok(RpoXmssSignature {
            leaf_index: index as u16,
            pub_seed: self.pub_seed,
            wots,
            auth_path,
        })
    }

    /// Marks `index` as spent and immediately zeroizes its secret seed without producing a
    /// signature (used to preserve forward secrecy when advancing past skipped leaves).
    fn burn_leaf(&mut self, index: usize) {
        if index < RPO_XMSS_MAX_LEAVES {
            self.spent[index] = true;
            zeroize_bytes(&mut self.leaf_secrets[index]);
        }
    }

    /// Deterministically derives an epoch-scoped ephemeral [`RpoXmssKeypair`] for validator
    /// epoch rollover (`[M-05]`), using `SHAKE256`.
    #[must_use]
    pub fn for_epoch(validator_master_seed: &[u8; 32], epoch: u64) -> Self {
        let mut seed = shake256_32(
            "XCR.RPO_XMSS.EPOCH_KEY.SHAKE256.V2",
            &[validator_master_seed, &epoch.to_le_bytes()],
        );
        let kp = Self::from_seed(seed);
        zeroize_bytes(&mut seed);
        kp
    }
}

// ============================================================================================== //
// 2-Layer Lazy RPO-XMSS Hypertree (`2^20 = 1,048,576` leaves, `[M-05]`)                          //
// ============================================================================================== //

/// Public key of a 2-layer [`RpoXmssHypertreeKeypair`] (identical 32-byte RPO Merkle root).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RpoXmssHypertreePublicKey(pub RpoXmssPublicKey);

impl RpoXmssHypertreePublicKey {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; RPO_XMSS_PUBLIC_KEY_BYTES] {
        self.0.to_bytes()
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        RpoXmssPublicKey::from_bytes(bytes).map(Self)
    }

    /// Verifies a 2-layer [`RpoXmssHypertreeSignature`] over `message`:
    /// 1. Bottom subtree signature verifies `message` under `sig.subtree_root` at
    ///    `leaf_index == global_leaf_index & 0x3ff`.
    /// 2. Top tree signature certifies `(subtree_index, subtree_root)` under `self.0` at
    ///    `leaf_index == global_leaf_index >> 10`.
    #[must_use]
    pub fn verify(&self, message: &[u8], sig: &RpoXmssHypertreeSignature) -> bool {
        if sig.global_leaf_index >= RPO_XMSS_HYPERTREE_MAX_LEAVES {
            return false;
        }
        let sub_idx = (sig.global_leaf_index >> RPO_XMSS_HEIGHT) as u16;
        let bot_idx = (sig.global_leaf_index & ((RPO_XMSS_MAX_LEAVES as u32) - 1)) as u16;
        if sig.top_sig.leaf_index != sub_idx || sig.bottom_sig.leaf_index != bot_idx {
            return false;
        }
        let cert_msg = hypertree_subtree_cert_msg(sub_idx, &sig.subtree_root);
        sig.subtree_root.verify(message, &sig.bottom_sig) && self.0.verify(&cert_msg, &sig.top_sig)
    }
}

/// 2-layer RPO-XMSS hypertree signature (`5,032` bytes canonical).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpoXmssHypertreeSignature {
    pub global_leaf_index: u32,
    pub subtree_root: RpoXmssPublicKey,
    pub bottom_sig: RpoXmssSignature,
    pub top_sig: RpoXmssSignature,
}

impl RpoXmssHypertreeSignature {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RPO_XMSS_HYPERTREE_SIGNATURE_BYTES);
        out.extend_from_slice(&self.global_leaf_index.to_le_bytes());
        out.extend_from_slice(&self.subtree_root.to_bytes());
        out.extend_from_slice(&self.bottom_sig.to_bytes());
        out.extend_from_slice(&self.top_sig.to_bytes());
        debug_assert_eq!(out.len(), RPO_XMSS_HYPERTREE_SIGNATURE_BYTES);
        out
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RPO_XMSS_HYPERTREE_SIGNATURE_BYTES {
            return None;
        }
        let global_leaf_index = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        if global_leaf_index >= RPO_XMSS_HYPERTREE_MAX_LEAVES {
            return None;
        }
        let subtree_root = RpoXmssPublicKey::from_bytes(&bytes[4..36])?;
        let bot_end = 36 + RPO_XMSS_SIGNATURE_BYTES;
        let bottom_sig = RpoXmssSignature::from_bytes(&bytes[36..bot_end])?;
        let top_sig = RpoXmssSignature::from_bytes(&bytes[bot_end..])?;
        Some(Self {
            global_leaf_index,
            subtree_root,
            bottom_sig,
            top_sig,
        })
    }
}

/// 2-layer lazy stateful RPO-XMSS hypertree keypair (`1,048,576` one-time leaves = `262,144`
/// 4-step BFT rounds).
///
/// Expands ONLY the top height-10 tree, the `1,024` per-subtree seeds (`32 KiB`), and the
/// currently active bottom height-10 subtree in RAM, immediately zeroizing the master seed and
/// each consumed or skipped subtree seed on rollover so compromise of current keypair state never
/// exposes any past subtree or spent leaf (true forward secrecy).
pub struct RpoXmssHypertreeKeypair {
    top: RpoXmssKeypair,
    subtree_seeds: Vec<[u8; 32]>,
    active_subtree_idx: u16,
    active_subtree: RpoXmssKeypair,
    active_top_sig: RpoXmssSignature,
    next_leaf: u32,
}

impl fmt::Debug for RpoXmssHypertreeKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpoXmssHypertreeKeypair")
            .field("public_key", &self.public_key())
            .field("active_subtree_idx", &self.active_subtree_idx)
            .field("next_leaf", &self.next_leaf)
            .field("subtree_seeds", &"[REDACTED]")
            .finish()
    }
}

impl Drop for RpoXmssHypertreeKeypair {
    fn drop(&mut self) {
        for seed in &mut self.subtree_seeds {
            zeroize_bytes(seed);
        }
    }
}

impl RpoXmssHypertreeKeypair {
    /// Generates a fresh 1,048,576-leaf RPO-XMSS hypertree keypair using OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_seed(xcr_crypto::os_random_32())
    }

    /// Deterministically initializes a 2-layer RPO-XMSS hypertree keypair from `master_seed`,
    /// pre-expanding all `1,024` per-subtree seeds and immediately zeroizing both `master_seed`
    /// and the intermediate `subtree_master_seed` for forward secrecy.
    #[must_use]
    pub fn from_seed(mut master_seed: [u8; 32]) -> Self {
        let mut top_seed = shake256_32("XCR.RPO_XMSS.HT_TOP.SHAKE256.V2", &[&master_seed]);
        let mut subtree_master_seed =
            shake256_32("XCR.RPO_XMSS.HT_SUB_MASTER.SHAKE256.V2", &[&master_seed]);
        zeroize_bytes(&mut master_seed);

        let mut subtree_seeds: Vec<[u8; 32]> = (0..RPO_XMSS_MAX_LEAVES)
            .map(|i| {
                shake256_32(
                    "XCR.RPO_XMSS.HT_SUBTREE.SHAKE256.V2",
                    &[&subtree_master_seed, &(i as u16).to_le_bytes()],
                )
            })
            .collect();
        zeroize_bytes(&mut subtree_master_seed);

        let mut top = RpoXmssKeypair::from_seed(top_seed);
        zeroize_bytes(&mut top_seed);
        let mut sub0_seed = subtree_seeds[0];
        zeroize_bytes(&mut subtree_seeds[0]);
        let active_subtree = RpoXmssKeypair::from_seed(sub0_seed);
        zeroize_bytes(&mut sub0_seed);
        let cert0 = hypertree_subtree_cert_msg(0, &active_subtree.public_key());
        #[allow(clippy::expect_used)]
        // INVARIANT: freshly constructed top tree always has unused leaf 0.
        let active_top_sig = top
            .sign_leaf(0, &cert0)
            .expect("top leaf 0 is fresh on keygen");
        Self {
            top,
            subtree_seeds,
            active_subtree_idx: 0,
            active_subtree,
            active_top_sig,
            next_leaf: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn public_key(&self) -> RpoXmssHypertreePublicKey {
        RpoXmssHypertreePublicKey(self.top.public_key())
    }

    #[inline]
    #[must_use]
    pub const fn remaining_leaves(&self) -> u32 {
        RPO_XMSS_HYPERTREE_MAX_LEAVES.saturating_sub(self.next_leaf)
    }

    /// Signs `message` at deterministic `(round, step)` mapped across `1,048,576` leaves.
    pub fn sign_for_slot(
        &mut self,
        round: u64,
        step: u8,
        message: &[u8],
    ) -> Result<RpoXmssHypertreeSignature, RpoXmssError> {
        let idx = hypertree_leaf_index(round, step).ok_or(RpoXmssError::IndexOutOfRange)?;
        self.sign_leaf(idx, message)
    }

    /// Write-before-sign leaf guard for the 2-layer hypertree: validates `index` is within
    /// `self.next_leaf..RPO_XMSS_HYPERTREE_MAX_LEAVES` and invokes
    /// `persist_before_sign(&public_key, index)` **before** rolling subtrees, zeroizing secrets,
    /// or emitting any WOTS+ signature.
    pub fn sign_leaf_with_guard<E, F>(
        &mut self,
        index: u32,
        message: &[u8],
        persist_before_sign: F,
    ) -> Result<RpoXmssHypertreeSignature, RpoXmssPersistError<E>>
    where
        F: FnOnce(&RpoXmssHypertreePublicKey, u32) -> Result<(), E>,
    {
        if index >= RPO_XMSS_HYPERTREE_MAX_LEAVES {
            return Err(RpoXmssPersistError::Xmss(RpoXmssError::IndexOutOfRange));
        }
        if index < self.next_leaf {
            return Err(RpoXmssPersistError::Xmss(RpoXmssError::LeafAlreadySpent(
                index as usize,
            )));
        }
        let pk = self.public_key();
        persist_before_sign(&pk, index).map_err(RpoXmssPersistError::PersistFailed)?;
        self.sign_leaf(index, message)
            .map_err(RpoXmssPersistError::Xmss)
    }

    /// Write-before-sign variant of [`Self::sign_for_slot`] for the 2-layer hypertree.
    pub fn sign_for_slot_with_guard<E, F>(
        &mut self,
        round: u64,
        step: u8,
        message: &[u8],
        persist_before_sign: F,
    ) -> Result<RpoXmssHypertreeSignature, RpoXmssPersistError<E>>
    where
        F: FnOnce(&RpoXmssHypertreePublicKey, u32) -> Result<(), E>,
    {
        let idx = hypertree_leaf_index(round, step)
            .ok_or(RpoXmssPersistError::Xmss(RpoXmssError::IndexOutOfRange))?;
        self.sign_leaf_with_guard(idx, message, persist_before_sign)
    }

    /// Advances the hypertree watermark to `next_unused_leaf` (`<= RPO_XMSS_HYPERTREE_MAX_LEAVES`),
    /// burning and zeroizing every skipped subtree seed and leaf secret below `next_unused_leaf`
    /// so crash recovery can restore a persisted durable watermark without reusing any leaf.
    pub fn advance_to_persisted_leaf(&mut self, next_unused_leaf: u32) -> Result<(), RpoXmssError> {
        if next_unused_leaf > RPO_XMSS_HYPERTREE_MAX_LEAVES {
            return Err(RpoXmssError::IndexOutOfRange);
        }
        if next_unused_leaf <= self.next_leaf {
            return Ok(());
        }
        if next_unused_leaf == RPO_XMSS_HYPERTREE_MAX_LEAVES {
            for sub in (usize::from(self.active_subtree_idx) + 1)..RPO_XMSS_MAX_LEAVES {
                zeroize_bytes(&mut self.subtree_seeds[sub]);
                self.top.burn_leaf(sub);
            }
            self.active_subtree.burn_leaves_below(RPO_XMSS_MAX_LEAVES);
            self.next_leaf = RPO_XMSS_HYPERTREE_MAX_LEAVES;
            return Ok(());
        }
        let target_sub = (next_unused_leaf >> RPO_XMSS_HEIGHT) as u16;
        let bot_idx = (next_unused_leaf & ((RPO_XMSS_MAX_LEAVES as u32) - 1)) as usize;
        if target_sub != self.active_subtree_idx {
            for skipped in (usize::from(self.active_subtree_idx) + 1)..usize::from(target_sub) {
                zeroize_bytes(&mut self.subtree_seeds[skipped]);
                self.top.burn_leaf(skipped);
            }
            self.active_subtree.burn_leaves_below(RPO_XMSS_MAX_LEAVES);
            let mut sub_seed = self.subtree_seeds[usize::from(target_sub)];
            zeroize_bytes(&mut self.subtree_seeds[usize::from(target_sub)]);
            let next_sub = RpoXmssKeypair::from_seed(sub_seed);
            zeroize_bytes(&mut sub_seed);
            let cert = hypertree_subtree_cert_msg(target_sub, &next_sub.public_key());
            let top_sig = self.top.sign_leaf(usize::from(target_sub), &cert)?;
            self.active_subtree_idx = target_sub;
            self.active_subtree = next_sub;
            self.active_top_sig = top_sig;
            self.active_subtree.burn_leaves_below(bot_idx);
        } else {
            self.active_subtree.burn_leaves_below(bot_idx);
        }
        self.next_leaf = next_unused_leaf;
        Ok(())
    }

    /// Signs `message` at strictly non-decreasing global leaf `index` in `0..1_048_576`, lazily
    /// rolling over to a fresh bottom height-10 subtree whenever crossing a 1,024-leaf boundary
    /// and zeroizing every consumed or skipped subtree seed and leaf secret.
    pub fn sign_leaf(
        &mut self,
        index: u32,
        message: &[u8],
    ) -> Result<RpoXmssHypertreeSignature, RpoXmssError> {
        if index >= RPO_XMSS_HYPERTREE_MAX_LEAVES {
            return Err(RpoXmssError::IndexOutOfRange);
        }
        if index < self.next_leaf {
            return Err(RpoXmssError::LeafAlreadySpent(index as usize));
        }
        let target_sub = (index >> RPO_XMSS_HEIGHT) as u16;
        let bot_idx = (index & ((RPO_XMSS_MAX_LEAVES as u32) - 1)) as usize;
        if target_sub != self.active_subtree_idx {
            // Burn every skipped intermediate subtree seed and its corresponding top-tree leaf.
            for skipped in (usize::from(self.active_subtree_idx) + 1)..usize::from(target_sub) {
                zeroize_bytes(&mut self.subtree_seeds[skipped]);
                self.top.burn_leaf(skipped);
            }
            let mut sub_seed = self.subtree_seeds[usize::from(target_sub)];
            zeroize_bytes(&mut self.subtree_seeds[usize::from(target_sub)]);
            let next_sub = RpoXmssKeypair::from_seed(sub_seed);
            zeroize_bytes(&mut sub_seed);
            let cert = hypertree_subtree_cert_msg(target_sub, &next_sub.public_key());
            let top_sig = self.top.sign_leaf(usize::from(target_sub), &cert)?;
            self.active_subtree_idx = target_sub;
            self.active_subtree = next_sub;
            self.active_top_sig = top_sig;
            for skipped_bot in 0..bot_idx {
                self.active_subtree.burn_leaf(skipped_bot);
            }
        } else {
            let prev_bot = (self.next_leaf & ((RPO_XMSS_MAX_LEAVES as u32) - 1)) as usize;
            for skipped_bot in prev_bot..bot_idx {
                self.active_subtree.burn_leaf(skipped_bot);
            }
        }
        let bottom_sig = self.active_subtree.sign_leaf(bot_idx, message)?;
        self.next_leaf = index + 1;
        Ok(RpoXmssHypertreeSignature {
            global_leaf_index: index,
            subtree_root: self.active_subtree.public_key(),
            bottom_sig,
            top_sig: self.active_top_sig.clone(),
        })
    }
}

fn hypertree_subtree_cert_msg(subtree_idx: u16, subtree_root: &RpoXmssPublicKey) -> [u8; 34] {
    let mut out = [0u8; 34];
    out[0..2].copy_from_slice(&subtree_idx.to_le_bytes());
    out[2..34].copy_from_slice(&subtree_root.to_bytes());
    out
}

fn shake256_32(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Shake256::new();
    let tag_len = u32::try_from(tag.len()).unwrap_or(u32::MAX);
    let parts_len = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    s.update(&tag_len.to_le_bytes());
    s.update(tag.as_bytes());
    s.update(&parts_len.to_le_bytes());
    for part in parts {
        s.update(&(part.len() as u64).to_le_bytes());
        s.update(part);
    }
    let mut out = [0u8; 32];
    s.finalize_xof().squeeze(&mut out);
    out
}

#[inline]
fn write_limbs(limbs: &[u64; 4], out: &mut Vec<u8>) {
    for limb in limbs {
        out.extend_from_slice(&limb.to_le_bytes());
    }
}

#[inline]
fn read_canonical_limbs(bytes: &[u8]) -> Option<[u64; 4]> {
    if bytes.len() != 32 {
        return None;
    }
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let v = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().ok()?);
        if v >= P {
            return None;
        }
        *limb = v;
    }
    Some(limbs)
}

#[inline]
fn digest_to_limbs(d: &Digest) -> [u64; 4] {
    [d[0].value(), d[1].value(), d[2].value(), d[3].value()]
}

#[inline]
pub(crate) fn limbs_to_digest(limbs: &[u64; 4]) -> Option<Digest> {
    if limbs.iter().any(|&v| v >= P) {
        return None;
    }
    Some([
        Fp::new(limbs[0]),
        Fp::new(limbs[1]),
        Fp::new(limbs[2]),
        Fp::new(limbs[3]),
    ])
}

#[inline]
pub(crate) fn node_domain(height: usize, node_index: usize) -> Fp {
    Fp::new(DOMAIN_NODE + ((height as u64) << 12) + (node_index as u64))
}

fn derive_pub_seed(master_seed: &[u8; 32]) -> Digest {
    let mut out = [Fp::ZERO; 4];
    let mut counter = 0u64;
    let mut idx = 0usize;
    while idx < 4 {
        let h = shake256_32(
            "XCR.RPO_XMSS.PUB_SEED.SHAKE256.V2",
            &[master_seed, &counter.to_le_bytes()],
        );
        counter += 1;
        for chunk in h.as_chunks::<8>().0 {
            let v = u64::from_le_bytes(*chunk);
            if v < P && idx < 4 {
                out[idx] = Fp::new(v);
                idx += 1;
            }
        }
    }
    out
}

fn bytes32_to_fp8(bytes: &[u8; 32]) -> [Fp; 8] {
    let mut out = [Fp::ZERO; 8];
    for (slot, chunk) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *slot = Fp::new(u64::from(u32::from_le_bytes(*chunk)));
    }
    out
}

#[inline]
fn wots_chain_secret(
    leaf_secret: &[u8; 32],
    pub_seed: &Digest,
    leaf_idx: u32,
    chain_idx: u32,
) -> Digest {
    let mut state = [Fp::ZERO; rpo::STATE_WIDTH];
    let mut ls = bytes32_to_fp8(leaf_secret);
    state[..8].copy_from_slice(&ls);
    zeroize_slice(&mut ls);
    state[rpo::CAPACITY_START] = pub_seed[0];
    state[rpo::CAPACITY_START + 1] =
        Fp::new(DOMAIN_CHAIN_SK + ((leaf_idx as u64) << 8) + chain_idx as u64);
    state[rpo::CAPACITY_START + 2] = pub_seed[1];
    state[rpo::CAPACITY_START + 3] = pub_seed[2];
    rpo::permute(&mut state);
    let out = rpo::digest_of(&state);
    zeroize_slice(&mut state);
    out
}

#[inline]
fn wots_chain(
    mut cur: Digest,
    pub_seed: &Digest,
    leaf_idx: u32,
    chain_idx: u32,
    start: u32,
    steps: u32,
) -> Digest {
    let packed_idx = Fp::new(((leaf_idx as u64) << 16) | (chain_idx as u64));
    let domain = Fp::new(DOMAIN_CHAIN);
    for s in start..(start + steps) {
        let tweak = [pub_seed[0], pub_seed[1], packed_idx, Fp::new(u64::from(s))];
        cur = rpo::merge_in_domain(&cur, &tweak, domain);
    }
    cur
}

fn wots_leaf_pk(leaf_secret: &[u8; 32], pub_seed: &Digest, leaf_idx: u32) -> Digest {
    let mut endpoints = [Fp::ZERO; 4 + RPO_WOTS_CHAINS * 4];
    endpoints[..4].copy_from_slice(pub_seed);
    for c in 0..RPO_WOTS_CHAINS {
        let mut sk = wots_chain_secret(leaf_secret, pub_seed, leaf_idx, c as u32);
        let end = wots_chain(sk, pub_seed, leaf_idx, c as u32, 0, RPO_WOTS_W - 1);
        zeroize_slice(&mut sk);
        let off = 4 + c * 4;
        endpoints[off..off + 4].copy_from_slice(&end);
    }
    rpo::hash_elements_in_domain(&endpoints, Fp::new(DOMAIN_LEAF + leaf_idx as u64))
}

pub(crate) fn hash_message(
    pub_seed: &Digest,
    root: &Digest,
    leaf_idx: u32,
    message: &[u8],
) -> Digest {
    // Pure RPO-256 message digest (removes SHA-256 dependency `[M-05]` and enables direct
    // 3-permutation in-circuit verification inside `CommitteeQuorumLayer0Air`).
    let mut elems = Vec::with_capacity(10 + message.len().div_ceil(4));
    elems.extend_from_slice(pub_seed);
    elems.extend_from_slice(root);
    elems.push(Fp::new(u64::from(leaf_idx)));
    elems.push(Fp::new(message.len() as u64));
    let (chunks, rem) = message.as_chunks::<4>();
    for chunk in chunks {
        elems.push(Fp::new(u64::from(u32::from_le_bytes(*chunk))));
    }
    if !rem.is_empty() {
        let mut last = [0u8; 4];
        last[..rem.len()].copy_from_slice(rem);
        elems.push(Fp::new(u64::from(u32::from_le_bytes(last))));
    }
    rpo::hash_elements_in_domain(&elems, Fp::new(DOMAIN_MSG))
}

pub(crate) fn message_digits(digest: &Digest) -> [u32; RPO_WOTS_CHAINS] {
    let mut digits = [0u32; RPO_WOTS_CHAINS];
    let mut csum = 0u32;
    let mut pos = 0usize;
    for felt in digest {
        let v = felt.value();
        for nib in (0..16).rev() {
            let d = ((v >> (nib * 4)) & 0x0f) as u32;
            digits[pos] = d;
            csum += (RPO_WOTS_W - 1) - d;
            pos += 1;
        }
    }
    digits[RPO_WOTS_LEN1] = (csum >> 8) & 0x0f;
    digits[RPO_WOTS_LEN1 + 1] = (csum >> 4) & 0x0f;
    digits[RPO_WOTS_LEN1 + 2] = csum & 0x0f;
    digits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_index_maps_round_and_step_deterministically() {
        assert_eq!(RPO_XMSS_HEIGHT, 10);
        assert_eq!(RPO_XMSS_MAX_LEAVES, 1_024);
        assert_eq!(leaf_index(0, 0), Some(0));
        assert_eq!(leaf_index(0, 3), Some(3));
        assert_eq!(leaf_index(1, 0), Some(4));
        assert_eq!(leaf_index(255, 3), Some(1_023));
        assert_eq!(leaf_index(256, 0), None);
        assert_eq!(leaf_index(0, RPO_XMSS_STEPS_PER_ROUND), None);
        assert_eq!(leaf_index(u64::MAX, 0), None);
    }

    #[test]
    fn rpo_xmss_round_trip_and_reuse_rejection() {
        let mut kp = RpoXmssKeypair::from_seed([0x5a; 32]);
        let pk = kp.public_key();
        assert_eq!(RpoXmssPublicKey::from_bytes(&pk.to_bytes()), Some(pk));
        assert!(format!("{kp:?}").contains("[REDACTED]"));
        assert_eq!(kp.spent_count(), 0);

        let msg = b"epoch=7|round=12|step=1|block=0xdeadbeef";
        let sig = kp.sign_for_slot(12, 1, msg).unwrap();
        let idx = leaf_index(12, 1).unwrap();
        assert_eq!(sig.leaf_index as usize, idx);
        assert!(kp.is_spent(idx));
        assert_eq!(kp.spent_count(), 1);
        assert_eq!(
            kp.leaf_secrets[idx], [0u8; 32],
            "spent leaf secret must be zeroized"
        );
        assert!(pk.verify(msg, &sig));

        // Reusing the same leaf (directly or via slot) is rejected:
        assert_eq!(
            kp.sign_for_slot(12, 1, b"equivocation"),
            Err(RpoXmssError::LeafAlreadySpent(idx))
        );
        assert_eq!(
            kp.sign_leaf(idx, msg),
            Err(RpoXmssError::LeafAlreadySpent(idx))
        );
        assert_eq!(
            kp.sign_leaf(RPO_XMSS_MAX_LEAVES, msg),
            Err(RpoXmssError::IndexOutOfRange)
        );

        // Tampered message, WOTS value, auth path, leaf index, or non-canonical limb rejected:
        assert!(!pk.verify(b"other-message", &sig));
        let mut bad_wots = sig.clone();
        bad_wots.wots[0][0] ^= 1;
        assert!(!pk.verify(msg, &bad_wots));
        let mut bad_path = sig.clone();
        bad_path.auth_path[0][0] ^= 1;
        assert!(!pk.verify(msg, &bad_path));
        let mut bad_idx = sig.clone();
        bad_idx.leaf_index ^= 1;
        assert!(!pk.verify(msg, &bad_idx));
        let mut non_canon = sig;
        non_canon.wots[0][0] = P;
        assert!(!pk.verify(msg, &non_canon));

        // Another slot still signs and verifies cleanly:
        let sig2 = kp.sign_for_slot(255, 3, b"last-slot").unwrap();
        assert!(pk.verify(b"last-slot", &sig2));
        assert_eq!(kp.spent_count(), 2);
    }

    #[test]
    fn rpo_xmss_wire_serialization_round_trip_and_hostile_rejection() {
        assert_eq!(RPO_XMSS_PUBLIC_KEY_BYTES, 32);
        assert_eq!(RPO_XMSS_SIGNATURE_BYTES, 2_498);

        let mut kp = RpoXmssKeypair::from_seed([0x8b; 32]);
        let pk = kp.public_key();
        let pk_bytes = pk.to_bytes();
        assert_eq!(RpoXmssPublicKey::from_bytes(&pk_bytes), Some(pk));

        // Public key hostile length / Goldilocks overflow rejection:
        assert_eq!(RpoXmssPublicKey::from_bytes(&[]), None);
        assert_eq!(RpoXmssPublicKey::from_bytes(&pk_bytes[..31]), None);
        let mut pk_extra = pk_bytes.to_vec();
        pk_extra.push(0);
        assert_eq!(RpoXmssPublicKey::from_bytes(&pk_extra), None);
        for limb_idx in 0..4 {
            for bad_val in [P, P + 1, u64::MAX] {
                let mut bad = pk_bytes;
                bad[limb_idx * 8..(limb_idx + 1) * 8].copy_from_slice(&bad_val.to_le_bytes());
                assert_eq!(RpoXmssPublicKey::from_bytes(&bad), None);
            }
        }

        // Signature canonical round-trip:
        let msg = b"epoch-committee-transition-vote";
        let sig = kp.sign_for_slot(7, 2, msg).unwrap();
        let sig_bytes = sig.to_bytes();
        assert_eq!(sig_bytes.len(), RPO_XMSS_SIGNATURE_BYTES);
        let decoded = RpoXmssSignature::from_bytes(&sig_bytes).unwrap();
        assert_eq!(decoded, sig);
        assert!(pk.verify(msg, &decoded));

        // Hostile truncation and trailing bytes rejected:
        assert_eq!(RpoXmssSignature::from_bytes(&[]), None);
        assert_eq!(RpoXmssSignature::from_bytes(&sig_bytes[..1]), None);
        assert_eq!(RpoXmssSignature::from_bytes(&sig_bytes[..34]), None);
        assert_eq!(
            RpoXmssSignature::from_bytes(&sig_bytes[..RPO_XMSS_SIGNATURE_BYTES - 1]),
            None
        );
        let mut sig_extra = sig_bytes.clone();
        sig_extra.push(0);
        assert_eq!(RpoXmssSignature::from_bytes(&sig_extra), None);

        // Out-of-range leaf_index rejected:
        for bad_leaf in [RPO_XMSS_MAX_LEAVES as u16, u16::MAX] {
            let mut bad = sig_bytes.clone();
            bad[0..2].copy_from_slice(&bad_leaf.to_le_bytes());
            assert_eq!(RpoXmssSignature::from_bytes(&bad), None);
        }

        // Goldilocks limb overflow (`>= P`) rejected across pub_seed, wots, and auth_path:
        let overflow_offsets = [
            2usize,                                   // pub_seed limb 0
            2 + 32,                                   // wots[0] limb 0
            2 + 32 + (RPO_WOTS_CHAINS - 1) * 32 + 24, // wots[last] limb 3
            2 + 32 + RPO_WOTS_CHAINS * 32,            // auth_path[0] limb 0
            RPO_XMSS_SIGNATURE_BYTES - 8,             // auth_path[last] limb 3
        ];
        for off in overflow_offsets {
            for bad_val in [P, P + 7, u64::MAX] {
                let mut bad = sig_bytes.clone();
                bad[off..off + 8].copy_from_slice(&bad_val.to_le_bytes());
                assert_eq!(
                    RpoXmssSignature::from_bytes(&bad),
                    None,
                    "overflow at byte offset {off} val {bad_val} must be rejected"
                );
            }
        }
    }

    #[test]
    fn rpo_xmss_hypertree_crosses_1024_leaf_boundary_and_rejects_replay_or_tamper() {
        assert_eq!(RPO_XMSS_HYPERTREE_HEIGHT, 20);
        assert_eq!(RPO_XMSS_HYPERTREE_MAX_LEAVES, 1_048_576);
        assert_eq!(hypertree_leaf_index(256, 0), Some(1_024));
        assert_eq!(hypertree_leaf_index(262_143, 3), Some(1_048_575));
        assert_eq!(hypertree_leaf_index(262_144, 0), None);

        let mut ht = RpoXmssHypertreeKeypair::from_seed([0x77; 32]);
        let pk = ht.public_key();
        assert_eq!(
            RpoXmssHypertreePublicKey::from_bytes(&pk.to_bytes()),
            Some(pk)
        );
        assert!(format!("{ht:?}").contains("[REDACTED]"));

        // Sign in subtree 0 (round 0, step 0 -> leaf 0):
        let sig0 = ht.sign_for_slot(0, 0, b"round-0-vote").unwrap();
        assert_eq!(sig0.global_leaf_index, 0);
        assert!(pk.verify(b"round-0-vote", &sig0));
        assert!(!pk.verify(b"wrong-vote", &sig0));

        // Cross the 1,024-leaf boundary cleanly into subtree 1 (round 256 -> leaf 1,024)
        // AND into subtree 500 (round 128,000 -> leaf 512,000)!
        let sig_sub1 = ht.sign_for_slot(256, 0, b"round-256-vote").unwrap();
        assert_eq!(sig_sub1.global_leaf_index, 1_024);
        assert!(pk.verify(b"round-256-vote", &sig_sub1));
        assert_eq!(
            RpoXmssHypertreeSignature::from_bytes(&sig_sub1.to_bytes()),
            Some(sig_sub1.clone())
        );

        let sig_sub500 = ht.sign_for_slot(128_000, 2, b"round-128000-vote").unwrap();
        assert_eq!(sig_sub500.global_leaf_index, 512_002);
        assert!(pk.verify(b"round-128000-vote", &sig_sub500));

        // Reusing or going backwards is strictly rejected:
        assert!(ht.sign_for_slot(256, 0, b"replay").is_err());
        assert!(ht.sign_for_slot(128_000, 2, b"replay").is_err());

        // Tampering global_leaf_index or top/bottom sig fails verification:
        let mut bad_idx = sig_sub1.clone();
        bad_idx.global_leaf_index += 1;
        assert!(!pk.verify(b"round-256-vote", &bad_idx));

        let mut bad_top = sig_sub1;
        bad_top.top_sig.wots[0][0] ^= 1;
        assert!(!pk.verify(b"round-256-vote", &bad_top));

        // Deterministic epoch rollover produces distinct keys per epoch:
        let ep1 = RpoXmssKeypair::for_epoch(&[0xab; 32], 1);
        let ep2 = RpoXmssKeypair::for_epoch(&[0xab; 32], 2);
        assert_ne!(ep1.public_key(), ep2.public_key());
    }

    #[test]
    fn rpo_xmss_hypertree_forward_secrecy_zeroizes_consumed_and_skipped_subtrees_and_leaves() {
        let mut ht = RpoXmssHypertreeKeypair::from_seed([0x9c; 32]);
        // Subtree 0 seed is already consumed & zeroized at construction; future subtrees remain live:
        assert_eq!(ht.subtree_seeds[0], [0u8; 32]);
        assert_ne!(ht.subtree_seeds[1], [0u8; 32]);
        assert_ne!(ht.subtree_seeds[500], [0u8; 32]);

        // Skip leaves 0..5 inside subtree 0 and sign leaf 5:
        let sig5 = ht.sign_leaf(5, b"leaf-5").unwrap();
        assert!(ht.public_key().verify(b"leaf-5", &sig5));
        for skipped in 0..=5 {
            assert!(ht.active_subtree.is_spent(skipped));
            assert_eq!(ht.active_subtree.leaf_secrets[skipped], [0u8; 32]);
        }
        assert!(!ht.active_subtree.is_spent(6));
        assert_ne!(ht.active_subtree.leaf_secrets[6], [0u8; 32]);

        // Jump straight to subtree 500, bottom leaf 3 (global leaf 512_003):
        let sig_jump = ht.sign_leaf(500 * 1024 + 3, b"sub500-leaf3").unwrap();
        assert!(ht.public_key().verify(b"sub500-leaf3", &sig_jump));

        // ALL subtree seeds 0..=500 AND top-tree leaves 0..=500 MUST be spent & zeroized!
        for sub in 0..=500 {
            assert_eq!(
                ht.subtree_seeds[sub], [0u8; 32],
                "subtree {sub} seed must be zeroized for forward secrecy"
            );
            assert!(ht.top.is_spent(sub));
            assert_eq!(ht.top.leaf_secrets[sub], [0u8; 32]);
        }
        // Bottom leaves 0..=3 inside active subtree 500 MUST also be spent & zeroized:
        for bot in 0..=3 {
            assert!(ht.active_subtree.is_spent(bot));
            assert_eq!(ht.active_subtree.leaf_secrets[bot], [0u8; 32]);
        }
        // Future subtree 501 remains intact and usable:
        assert_ne!(ht.subtree_seeds[501], [0u8; 32]);
        assert!(!ht.top.is_spent(501));
    }

    #[test]
    fn write_before_sign_guard_and_recovery_watermark_prevent_leaf_reuse() {
        let mut kp = RpoXmssKeypair::from_seed([0x61; 32]);
        let mut journal: Vec<(RpoXmssPublicKey, usize)> = Vec::new();
        assert_eq!(
            kp.sign_leaf_with_guard(0, b"fail-first", |_, _| Err("io-error")),
            Err(RpoXmssPersistError::PersistFailed("io-error"))
        );
        assert!(!kp.is_spent(0));
        let sig0 = kp
            .sign_leaf_with_guard(0, b"persisted", |pk, idx| -> Result<(), &'static str> {
                journal.push((*pk, idx));
                Ok(())
            })
            .unwrap();
        assert_eq!(journal, vec![(kp.public_key(), 0)]);
        assert!(kp.public_key().verify(b"persisted", &sig0));
        assert_eq!(
            kp.sign_leaf_with_guard(0, b"reuse", |_, _| Ok::<(), &'static str>(())),
            Err(RpoXmssPersistError::Xmss(RpoXmssError::LeafAlreadySpent(0)))
        );

        let mut recovered = RpoXmssKeypair::from_seed([0x61; 32]);
        recovered.burn_leaves_below(3);
        assert!(recovered.is_spent(0) && recovered.is_spent(1) && recovered.is_spent(2));
        assert!(!recovered.is_spent(3));

        let mut ht = RpoXmssHypertreeKeypair::from_seed([0x72; 32]);
        assert_eq!(
            ht.sign_for_slot_with_guard(0, 0, b"fail-ht", |_, _| Err("fsync-failed")),
            Err(RpoXmssPersistError::PersistFailed("fsync-failed"))
        );
        assert_eq!(ht.remaining_leaves(), RPO_XMSS_HYPERTREE_MAX_LEAVES);

        let ht_sig = ht
            .sign_for_slot_with_guard(0, 0, b"ok-ht", |_, _| Ok::<(), &'static str>(()))
            .unwrap();
        assert!(ht.public_key().verify(b"ok-ht", &ht_sig));

        let mut ht_rec = RpoXmssHypertreeKeypair::from_seed([0x72; 32]);
        ht_rec.advance_to_persisted_leaf(1027).unwrap();
        assert_eq!(
            ht_rec.sign_leaf(1026, b"old"),
            Err(RpoXmssError::LeafAlreadySpent(1026))
        );
        let sig_next = ht_rec.sign_leaf(1027, b"next").unwrap();
        assert!(ht_rec.public_key().verify(b"next", &sig_next));
    }
}
