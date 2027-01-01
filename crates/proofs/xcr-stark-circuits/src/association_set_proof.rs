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

//! **Zero-knowledge Proof of Innocence for pool payments** (`docs/ZK_COMPLIANCE.md` §4).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain compliance circuit and proof format (no L1 consensus fork), but
//!   changing constraints or serialization breaks interop across wallets, recipients, and publishers.
//!
//! A [`PoolInnocence`] travels with a shielded-pool payment from the payer's wallet to the
//! recipient. It holds one [`CleanOriginProof`] per note the transaction spends. Each proof shows,
//! in zero knowledge, that the note is a leaf of a published clean-deposit set (the
//! `association_root`) and that its pool spend nullifier is the transaction's nullifier, and it
//! is bound to the transaction by `tx_binding = PoolTx::tx_id`.
//!
//! What the recipient checks ([`verify_pool_innocence`]):
//! - the transaction spends at least one note, and there is exactly one proof per nullifier, in
//!   order, each naming that nullifier: a proof about another note vouches for nothing here;
//! - every proof's `tx_binding` is this transaction's id: a proof made for another transaction
//!   is refused;
//! - every proof's root is one the recipient accepts;
//! - the transaction's own spend proof verifies (so its nullifiers really open notes in the
//!   pool), and every clean-origin proof verifies.
//!
//! A note's nullifier can be spent once, so one clean note vouches for one payment. The
//! recipient also needs the network to accept this very transaction (see the wallet's
//! `accept_pool_payment`), or a payer could show this transaction and settle another one.
//!
//! A set publisher carries proofs forward ([`CleanSet::carry_forward`]): with the same checks
//! against its own published roots, it adds a proven payment's outputs to its set, so received
//! money and change can prove clean again.
//!
//! The recipient learns the clean-set root, the nullifiers (already public in the transaction),
//! an exclusion nullifier per input and the STARK proofs. It learns no Merkle path, leaf, leaf
//! position, note commitment, value or owner.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use xcr_crypto::domain_hash;
use xcr_primitives::{ChainDomain, Hash32};

use crate::association_set_air::{
    CleanOriginProof, CleanOriginStatement, CleanOriginWitness, MAX_CLEAN_ASSOC_DEPTH,
    prove_clean_origin, prove_clean_origin_pq128, try_clean_leaf_in_era, verify_clean_origin,
    verify_clean_origin_pq128,
};
use crate::pool::{
    CLEAN_SET_DEPTH, MAX_NOTE_ERA, NoteTree, TREE_DEPTH, digest_bytes, digest_from_bytes,
    nullifier_in_era,
};
use crate::pool_air::SpendInput;
use crate::pool_tx::{MAX_POOL_TX_BYTES_PQ128, PoolTx};
use xcr_stark::proof::MAX_PROOF_BYTES;
use xcr_stark::rpo::Digest;
use xcr_stark::{PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, StarkError, VerifyError};

/// Wire tag and version of an encoded [`PoolInnocence`].
const MAGIC: [u8; 4] = *b"XPI2";
/// Canonical wire magic for a self-contained [`InnocentPayment`] (`XPP1`).
pub const INNOCENT_PAYMENT_MAGIC: [u8; 4] = *b"XPP1";
/// A pool transaction spends at most two notes.
pub const MAX_POI_INPUTS: usize = 2;
/// Largest encoded [`PoolInnocence`] (accommodating both suite `0x01` and suite `0x02` headers).
pub const MAX_POI_BYTES: usize =
    MAGIC.len() + 1 + MAX_POI_INPUTS * (CleanOriginStatement::WIRE_BYTES + 4 + 2 + MAX_PROOF_BYTES);
/// Largest encoded [`InnocentPayment`] (`XPP1 || tx_len(4) || PoolTx || PoolInnocence`).
pub const MAX_INNOCENT_PAYMENT_BYTES: usize =
    INNOCENT_PAYMENT_MAGIC.len() + 4 + MAX_POOL_TX_BYTES_PQ128 + MAX_POI_BYTES;

/// Maximum encoded byte length accepted by [`CleanSet::from_bytes`] (`16 MiB`) to prevent
/// unbounded OOM allocation DoS on untrusted snapshots. For large sets past this monolithic
/// snapshot ceiling, stream compact [`CleanSetDelta`] (`XCSD1`) frames instead.
pub const MAX_CLEAN_SET_BYTES: usize = 16 * 1024 * 1024;

/// Wire magic for compact incremental [`CleanSetDelta`] frames (`XCSD1`).
pub const CLEAN_SET_DELTA_MAGIC: [u8; 5] = *b"XCSD1";

/// Maximum encoded byte length accepted by [`CleanSetDelta::from_bytes`] (`1 MiB`).
pub const MAX_CLEAN_SET_DELTA_BYTES: usize = 1024 * 1024;

/// Maximum newly added clean-set leaves permitted in one [`CleanSetDelta`].
pub const MAX_CLEAN_SET_DELTA_LEAVES: usize = 16_384;

/// Maximum carried nullifiers or tx ids permitted in one [`CleanSetDelta`].
pub const MAX_CLEAN_SET_DELTA_CARRIED: usize = 16_384;

/// Errors returned by [`CleanSetDelta`] wire codecs, [`CleanSet::apply_delta`],
/// [`CleanSet::delta_since`], and [`CleanSet::try_to_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanSetDeltaError {
    /// Encoded frame or monolithic snapshot exceeds its wire cap.
    TooLarge,
    /// Wire bytes are truncated, malformed, carry a wrong magic header, or have trailing bytes.
    InvalidFormat,
    /// Tree depth is outside `1..=CLEAN_SET_DEPTH`.
    InvalidDepth,
    /// Delta `clean_era` does not match the target `CleanSet::clean_era()`.
    EraMismatch,
    /// Requested catch-up base spans an era rotation boundary; follower must resync from snapshot.
    EraRotated,
    /// Delta `tree_depth` does not match the target `CleanSet::depth()`.
    DepthMismatch,
    /// Delta `base_leaf_count` does not match the target `CleanSet`'s current leaf count.
    BaseCountMismatch,
    /// Delta `base_root` does not match the target `CleanSet`'s current (or historical) root.
    BaseRootMismatch,
    /// Computed post-append Merkle root does not match `delta.new_root`.
    NewRootMismatch,
    /// Applying the delta would exceed the active clean-set tree's `2^depth` capacity.
    TreeFull,
    /// Delta contains a leaf already present in the target set or duplicated within the delta.
    DuplicateLeaf,
    /// Delta contains a carried nullifier already present or duplicated within the delta.
    NullifierAlreadyCarried,
    /// Delta contains an all-zero `carried_tx_id`.
    ZeroTxId,
    /// `CleanSet::try_to_bytes` requires an unrotated depth-48 set (`XCS4`); use [`CleanSetDelta`].
    NonMonolithicSnapshot,
}

impl fmt::Display for CleanSetDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("clean-set wire payload exceeds maximum byte limit"),
            Self::InvalidFormat => f.write_str("malformed XCSD1 clean-set delta encoding"),
            Self::InvalidDepth => f.write_str("clean-set tree depth out of range"),
            Self::EraMismatch => f.write_str("clean-set delta era does not match active clean era"),
            Self::EraRotated => f.write_str(
                "clean-set rotated across an era boundary since base snapshot; full era resync required",
            ),
            Self::DepthMismatch => f.write_str("clean-set delta tree depth does not match"),
            Self::BaseCountMismatch => {
                f.write_str("clean-set delta base leaf count does not match current set")
            }
            Self::BaseRootMismatch => {
                f.write_str("clean-set delta base root does not match current set root")
            }
            Self::NewRootMismatch => {
                f.write_str("clean-set delta computed root does not match committed new_root")
            }
            Self::TreeFull => f.write_str("clean-set tree capacity reached; rotate clean era"),
            Self::DuplicateLeaf => f.write_str("clean-set delta contains a duplicate leaf"),
            Self::NullifierAlreadyCarried => {
                f.write_str("clean-set delta contains an already-carried or duplicate nullifier")
            }
            Self::ZeroTxId => f.write_str("clean-set delta contains an all-zero transaction id"),
            Self::NonMonolithicSnapshot => f.write_str(
                "monolithic XCS4 snapshot is only valid for unrotated depth-48 clean sets; stream XCSD1 deltas instead",
            ),
        }
    }
}

impl core::error::Error for CleanSetDeltaError {}

/// Compact incremental update frame (`XCSD1`) allowing publishers and followers to synchronize
/// arbitrarily large clean sets without hitting [`MAX_CLEAN_SET_BYTES`] (`16 MiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanSetDelta {
    /// Clean-set era this delta applies to (must match [`CleanSet::clean_era`]).
    pub clean_era: u32,
    /// Merkle tree depth of this clean-set era (`1..=CLEAN_SET_DEPTH`).
    pub tree_depth: u8,
    /// Exact leaf count before applying `added_leaves`.
    pub base_leaf_count: u64,
    /// Exact Merkle root before applying `added_leaves`.
    pub base_root: Digest,
    /// New clean-set leaves appended in sequential order.
    pub added_leaves: Vec<Digest>,
    /// Committed Merkle root immediately after appending `added_leaves`.
    pub new_root: Digest,
    /// Newly carried-forward pool spend nullifiers associated with this delta.
    pub carried_nullifiers: Vec<Digest>,
    /// Newly carried-forward settled transaction ids associated with this delta.
    pub carried_tx_ids: Vec<Hash32>,
}

impl CleanSetDelta {
    /// Fixed header overhead in `XCSD1` wire bytes:
    /// `magic(5) + era(4) + depth(1) + base_count(8) + base_root(32) + new_root(32) + 3 * len(4)`.
    pub const FIXED_WIRE_OVERHEAD: usize = 5 + 4 + 1 + 8 + 32 + 32 + 4 + 4 + 4;

    /// Serializes this delta into compact `XCSD1` wire framing, failing closed on oversized counts
    /// or invalid depths without panicking.
    pub fn try_to_bytes(&self) -> Result<Vec<u8>, CleanSetDeltaError> {
        let depth = usize::from(self.tree_depth);
        if !(1..=CLEAN_SET_DEPTH).contains(&depth) {
            return Err(CleanSetDeltaError::InvalidDepth);
        }
        if self.added_leaves.len() > MAX_CLEAN_SET_DELTA_LEAVES
            || self.carried_nullifiers.len() > MAX_CLEAN_SET_DELTA_CARRIED
            || self.carried_tx_ids.len() > MAX_CLEAN_SET_DELTA_CARRIED
        {
            return Err(CleanSetDeltaError::TooLarge);
        }
        if self.carried_tx_ids.contains(&Hash32::ZERO) {
            return Err(CleanSetDeltaError::ZeroTxId);
        }
        let body_items = self
            .added_leaves
            .len()
            .checked_add(self.carried_nullifiers.len())
            .and_then(|n| n.checked_add(self.carried_tx_ids.len()))
            .ok_or(CleanSetDeltaError::TooLarge)?;
        let total_bytes = Self::FIXED_WIRE_OVERHEAD
            .checked_add(
                body_items
                    .checked_mul(32)
                    .ok_or(CleanSetDeltaError::TooLarge)?,
            )
            .ok_or(CleanSetDeltaError::TooLarge)?;
        if total_bytes > MAX_CLEAN_SET_DELTA_BYTES {
            return Err(CleanSetDeltaError::TooLarge);
        }
        let n_leaves =
            u32::try_from(self.added_leaves.len()).map_err(|_| CleanSetDeltaError::TooLarge)?;
        let n_nfs = u32::try_from(self.carried_nullifiers.len())
            .map_err(|_| CleanSetDeltaError::TooLarge)?;
        let n_txs =
            u32::try_from(self.carried_tx_ids.len()).map_err(|_| CleanSetDeltaError::TooLarge)?;

        let mut out = Vec::with_capacity(total_bytes);
        out.extend_from_slice(&CLEAN_SET_DELTA_MAGIC);
        out.extend_from_slice(&self.clean_era.to_le_bytes());
        out.push(self.tree_depth);
        out.extend_from_slice(&self.base_leaf_count.to_le_bytes());
        out.extend_from_slice(&digest_bytes(&self.base_root));
        out.extend_from_slice(&digest_bytes(&self.new_root));
        out.extend_from_slice(&n_leaves.to_le_bytes());
        for leaf in &self.added_leaves {
            out.extend_from_slice(&digest_bytes(leaf));
        }
        out.extend_from_slice(&n_nfs.to_le_bytes());
        for nf in &self.carried_nullifiers {
            out.extend_from_slice(&digest_bytes(nf));
        }
        out.extend_from_slice(&n_txs.to_le_bytes());
        for tx_id in &self.carried_tx_ids {
            out.extend_from_slice(tx_id.as_bytes());
        }
        Ok(out)
    }

    /// Parses and validates canonical `XCSD1` wire bytes, rejecting oversized frames, non-canonical
    /// Goldilocks limbs, out-of-range depths, zero tx ids, and trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CleanSetDeltaError> {
        if bytes.len() > MAX_CLEAN_SET_DELTA_BYTES {
            return Err(CleanSetDeltaError::TooLarge);
        }
        let mut rest = bytes
            .strip_prefix(&CLEAN_SET_DELTA_MAGIC)
            .ok_or(CleanSetDeltaError::InvalidFormat)?;
        fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], CleanSetDeltaError> {
            if buf.len() < n {
                return Err(CleanSetDeltaError::InvalidFormat);
            }
            let (head, tail) = buf.split_at(n);
            *buf = tail;
            Ok(head)
        }
        fn take_u32(buf: &mut &[u8]) -> Result<u32, CleanSetDeltaError> {
            let b: [u8; 4] = take(buf, 4)?
                .try_into()
                .map_err(|_| CleanSetDeltaError::InvalidFormat)?;
            Ok(u32::from_le_bytes(b))
        }
        fn take_u64(buf: &mut &[u8]) -> Result<u64, CleanSetDeltaError> {
            let b: [u8; 8] = take(buf, 8)?
                .try_into()
                .map_err(|_| CleanSetDeltaError::InvalidFormat)?;
            Ok(u64::from_le_bytes(b))
        }
        fn take_digest(buf: &mut &[u8]) -> Result<Digest, CleanSetDeltaError> {
            digest_from_bytes(take(buf, 32)?).ok_or(CleanSetDeltaError::InvalidFormat)
        }

        let clean_era = take_u32(&mut rest)?;
        if clean_era > MAX_NOTE_ERA {
            return Err(CleanSetDeltaError::InvalidFormat);
        }
        let tree_depth = take(&mut rest, 1)?[0];
        if !(1..=CLEAN_SET_DEPTH).contains(&usize::from(tree_depth)) {
            return Err(CleanSetDeltaError::InvalidDepth);
        }
        let base_leaf_count = take_u64(&mut rest)?;
        let base_root = take_digest(&mut rest)?;
        let new_root = take_digest(&mut rest)?;

        let n_leaves = take_u32(&mut rest)? as usize;
        if n_leaves > MAX_CLEAN_SET_DELTA_LEAVES {
            return Err(CleanSetDeltaError::TooLarge);
        }
        let leaves_raw = take(
            &mut rest,
            n_leaves
                .checked_mul(32)
                .ok_or(CleanSetDeltaError::TooLarge)?,
        )?;
        let mut added_leaves = Vec::with_capacity(n_leaves);
        for chunk in leaves_raw.as_chunks::<32>().0 {
            added_leaves.push(digest_from_bytes(chunk).ok_or(CleanSetDeltaError::InvalidFormat)?);
        }

        let n_nfs = take_u32(&mut rest)? as usize;
        if n_nfs > MAX_CLEAN_SET_DELTA_CARRIED {
            return Err(CleanSetDeltaError::TooLarge);
        }
        let nfs_raw = take(
            &mut rest,
            n_nfs.checked_mul(32).ok_or(CleanSetDeltaError::TooLarge)?,
        )?;
        let mut carried_nullifiers = Vec::with_capacity(n_nfs);
        for chunk in nfs_raw.as_chunks::<32>().0 {
            carried_nullifiers
                .push(digest_from_bytes(chunk).ok_or(CleanSetDeltaError::InvalidFormat)?);
        }

        let n_txs = take_u32(&mut rest)? as usize;
        if n_txs > MAX_CLEAN_SET_DELTA_CARRIED {
            return Err(CleanSetDeltaError::TooLarge);
        }
        let txs_raw = take(
            &mut rest,
            n_txs.checked_mul(32).ok_or(CleanSetDeltaError::TooLarge)?,
        )?;
        let mut carried_tx_ids = Vec::with_capacity(n_txs);
        for chunk in txs_raw.as_chunks::<32>().0 {
            let tx_id = Hash32(*chunk);
            if tx_id == Hash32::ZERO {
                return Err(CleanSetDeltaError::ZeroTxId);
            }
            carried_tx_ids.push(tx_id);
        }

        if !rest.is_empty() {
            return Err(CleanSetDeltaError::InvalidFormat);
        }
        Ok(Self {
            clean_era,
            tree_depth,
            base_leaf_count,
            base_root,
            added_leaves,
            new_root,
            carried_nullifiers,
            carried_tx_ids,
        })
    }
}

/// Resolution status of a shielded-pool note commitment inside one era ([`EraPoolIndex`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EraPoolLookup {
    /// Commitment appears at exactly one unique in-era index (`0..2^32`).
    Unique(u32),
    /// Commitment appears more than once in this era and cannot be unambiguously carried forward.
    Ambiguous,
}

/// Deterministic indexed lookup map from canonical 32-byte pool note commitments (`cm`) to their
/// unique in-era position, replacing the `O(2^32)` linear slice scan in
/// [`CleanSet::carry_forward_in_era`] with bounded `BTreeMap` lookup ([`CleanSet::carry_forward_indexed`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EraPoolIndex {
    era: u32,
    next_position: u64,
    by_cm: BTreeMap<[u8; 32], EraPoolLookup>,
}

impl EraPoolIndex {
    /// Creates an empty index for note-tree era `era`, returning `None` if `era > MAX_NOTE_ERA`.
    #[must_use]
    pub fn new(era: u32) -> Option<Self> {
        if era > MAX_NOTE_ERA {
            return None;
        }
        Some(Self {
            era,
            next_position: 0,
            by_cm: BTreeMap::new(),
        })
    }

    /// Builds an [`EraPoolIndex`] from an era's commitment slice.
    pub fn from_era_slice(era: u32, era_pool: &[Digest]) -> Result<Self, CarryError> {
        let mut idx = Self::new(era).ok_or(CarryError::PositionOutOfRange)?;
        for cm in era_pool {
            idx.append(cm)?;
        }
        Ok(idx)
    }

    /// Appends the next sequential note commitment in this era, returning its `u32` position or
    /// `Err(CarryError::PositionOutOfRange)` once the `2^32`-note era fills.
    pub fn append(&mut self, cm: &Digest) -> Result<u32, CarryError> {
        let pos = u32::try_from(self.next_position).map_err(|_| CarryError::PositionOutOfRange)?;
        let key = digest_bytes(cm);
        self.by_cm
            .entry(key)
            .and_modify(|entry| *entry = EraPoolLookup::Ambiguous)
            .or_insert(EraPoolLookup::Unique(pos));
        self.next_position += 1;
        Ok(pos)
    }

    /// Looks up `cm` in this era without scanning the pool slice.
    #[inline]
    #[must_use]
    pub fn lookup(&self, cm: &Digest) -> Option<EraPoolLookup> {
        self.by_cm.get(&digest_bytes(cm)).copied()
    }

    #[inline]
    #[must_use]
    pub fn era(&self) -> u32 {
        self.era
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> u64 {
        self.next_position
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.next_position == 0
    }
}

/// A published clean set (`docs/ZK_COMPLIANCE.md` §4): pool notes named at their positions
/// (`clean_leaf(cm, position)`), as a depth-48 (or era-scoped depth-32) RPO Merkle tree
/// ([`CLEAN_SET_DEPTH`] / [`TREE_DEPTH`]), with every root the publisher has published across
/// active and rotated clean-set eras. A proof against any of those roots counts.
///
/// # Examples
///
/// ```
/// use xcr_stark::field::Fp;
/// use xcr_stark_circuits::association_set_proof::CleanSet;
///
/// let cm = [Fp::new(10), Fp::new(20), Fp::new(30), Fp::new(40)];
/// let set = CleanSet::from_notes(&[(cm, 0)]);
/// assert!(set.contains(&cm, 0));
/// assert!(!set.contains(&cm, 1));
/// ```
#[derive(Clone)]
pub struct CleanSet {
    /// Current clean-set rotation era (`0..=MAX_NOTE_ERA`).
    clean_era: u32,
    /// Frozen final roots of previously rotated clean-set eras (kept accepted for Proofs of
    /// Innocence generated before rotation).
    frozen_era_roots: Vec<Digest>,
    tree: NoteTree,
    leaves: BTreeMap<[u8; 32], u64>,
    roots: Vec<Digest>,
    /// Exact leaf count at which each published root in `roots` was snapshot, enabling full
    /// cryptographic verification of every historical root in [`CleanSet::from_bytes`].
    root_leaf_counts: Vec<u64>,
    /// Exact `(carried_nullifiers_log.len(), carried_tx_ids_log.len())` watermark at each
    /// published snapshot in `roots`, enabling exact anti-replay deltas in [`CleanSet::delta_since`].
    root_carried_counts: Vec<(usize, usize)>,
    /// `(carried_nullifiers_log.len(), carried_tx_ids_log.len())` at leaf count `0` of the
    /// active `clean_era`.
    era_base_carried_counts: (usize, usize),
    /// Pool spend nullifiers already carried forward into this set, blocking double-carry
    /// equivocation across distinct transactions (preserved across clean-era rotations).
    carried_nullifiers: BTreeSet<[u8; 32]>,
    /// Append-ordered log of carried pool spend nullifiers matching `carried_nullifiers`.
    carried_nullifiers_log: Vec<Digest>,
    /// Settled transaction ids already carried forward into this set (making exact re-delivery
    /// of the same settled transaction idempotent; preserved across clean-era rotations).
    carried_tx_ids: BTreeSet<Hash32>,
    /// Append-ordered log of carried settled transaction ids matching `carried_tx_ids`.
    carried_tx_ids_log: Vec<Hash32>,
}

/// Wire tag and version of an encoded [`CleanSet`] (`XCS4`: verifies every historical root prefix,
/// preserves exact append-ordered carried-forward nullifier/tx-id logs, and persists per-snapshot
/// `root_carried_counts` plus `era_base_carried_counts` so post-restart [`CleanSet::delta_since`]
/// emits exact anti-replay deltas).
const CLEAN_SET_MAGIC: [u8; 4] = *b"XCS4";

impl Default for CleanSet {
    fn default() -> Self {
        Self::new()
    }
}

impl CleanSet {
    /// An empty depth-48 set (`CLEAN_SET_DEPTH`), with nothing published yet.
    pub fn new() -> Self {
        Self {
            clean_era: 0,
            frozen_era_roots: Vec::new(),
            tree: NoteTree::with_depth(CLEAN_SET_DEPTH),
            leaves: BTreeMap::new(),
            roots: Vec::new(),
            root_leaf_counts: Vec::new(),
            root_carried_counts: Vec::new(),
            era_base_carried_counts: (0, 0),
            carried_nullifiers: BTreeSet::new(),
            carried_nullifiers_log: Vec::new(),
            carried_tx_ids: BTreeSet::new(),
            carried_tx_ids_log: Vec::new(),
        }
    }

    /// Creates an empty era-scoped depth-32 clean set ([`TREE_DEPTH`] = 32, `2^32` leaves per
    /// clean era with lossless rotation via [`CleanSet::rotate_era`]).
    #[must_use]
    pub fn for_era_depth_32() -> Self {
        Self {
            clean_era: 0,
            frozen_era_roots: Vec::new(),
            tree: NoteTree::with_depth(TREE_DEPTH),
            leaves: BTreeMap::new(),
            roots: Vec::new(),
            root_leaf_counts: Vec::new(),
            root_carried_counts: Vec::new(),
            era_base_carried_counts: (0, 0),
            carried_nullifiers: BTreeSet::new(),
            carried_nullifiers_log: Vec::new(),
            carried_tx_ids: BTreeSet::new(),
            carried_tx_ids_log: Vec::new(),
        }
    }

    /// Fallible constructor creating an empty clean set with explicit Merkle `depth` in
    /// `1..=CLEAN_SET_DEPTH` (supporting both depth-32 and depth-48 rollover without panicking).
    #[must_use]
    pub fn with_depth(depth: usize) -> Option<Self> {
        if !(1..=CLEAN_SET_DEPTH).contains(&depth) {
            return None;
        }
        let tree = NoteTree::try_with_depth(depth)?;
        Some(Self {
            clean_era: 0,
            frozen_era_roots: Vec::new(),
            tree,
            leaves: BTreeMap::new(),
            roots: Vec::new(),
            root_leaf_counts: Vec::new(),
            root_carried_counts: Vec::new(),
            era_base_carried_counts: (0, 0),
            carried_nullifiers: BTreeSet::new(),
            carried_nullifiers_log: Vec::new(),
            carried_tx_ids: BTreeSet::new(),
            carried_tx_ids_log: Vec::new(),
        })
    }

    /// A set of the pool notes `(cm, position)` (checked deposits, say), published at once.
    pub fn from_notes(notes: &[(Digest, u32)]) -> Self {
        let mut set = Self::new();
        set.add_notes(notes);
        set
    }

    /// Merkle tree depth of the active clean-set era.
    #[inline]
    #[must_use]
    pub fn depth(&self) -> usize {
        self.tree.depth()
    }

    /// Maximum leaf capacity (`2^depth`) of the active clean-set era before rotation is required.
    #[inline]
    #[must_use]
    pub fn capacity(&self) -> u64 {
        self.tree.capacity()
    }

    /// Returns `true` when the active clean-set era tree has reached its `2^depth` leaf capacity.
    #[inline]
    #[must_use]
    pub fn is_full(&self) -> bool {
        (self.tree.len() as u64) >= self.tree.capacity()
    }

    /// Current clean-set rotation era (`0` before any [`CleanSet::rotate_era`]).
    #[inline]
    #[must_use]
    pub fn clean_era(&self) -> u32 {
        self.clean_era
    }

    /// Final frozen roots of previously rotated clean-set eras, oldest first.
    #[inline]
    #[must_use]
    pub fn frozen_era_roots(&self) -> &[Digest] {
        &self.frozen_era_roots
    }

    /// Every accepted association root across both previously rotated clean-set eras and all
    /// published snapshots of the active era.
    #[must_use]
    pub fn accepted_roots(&self) -> Vec<Digest> {
        let mut out = Vec::with_capacity(self.frozen_era_roots.len() + self.roots.len());
        out.extend_from_slice(&self.frozen_era_roots);
        out.extend_from_slice(&self.roots);
        out
    }

    /// Looks up the active-era leaf position for a precomputed clean-set leaf digest.
    #[inline]
    #[must_use]
    pub fn leaf_index(&self, leaf: &Digest) -> Option<u64> {
        self.leaves.get(&digest_bytes(leaf)).copied()
    }

    /// Rotates into `clean_era + 1`: preserves every published snapshot root of the closing era
    /// (plus its final root if non-empty) inside [`Self::frozen_era_roots`], resets the active
    /// Merkle tree to an empty tree of the same depth, and preserves anti-replay
    /// `carried_nullifiers` / `carried_tx_ids` across the rotation boundary.
    pub fn rotate_era(&mut self) -> Result<(u32, Digest), CarryError> {
        let next_era = self
            .clean_era
            .checked_add(1)
            .filter(|&e| e <= MAX_NOTE_ERA)
            .ok_or(CarryError::PositionOutOfRange)?;
        let frozen_root = self.tree.root();
        let depth = self.tree.depth();
        let fresh_tree = NoteTree::try_with_depth(depth).ok_or(CarryError::PositionOutOfRange)?;
        if !self.roots.is_empty() {
            self.frozen_era_roots.extend(self.roots.iter().copied());
        }
        if !self.tree.is_empty() && self.frozen_era_roots.last().copied() != Some(frozen_root) {
            self.frozen_era_roots.push(frozen_root);
        }
        self.clean_era = next_era;
        self.tree = fresh_tree;
        self.leaves.clear();
        self.roots.clear();
        self.root_leaf_counts.clear();
        self.root_carried_counts.clear();
        self.era_base_carried_counts = (
            self.carried_nullifiers_log.len(),
            self.carried_tx_ids_log.len(),
        );
        Ok((next_era, frozen_root))
    }

    /// Adds the notes not already in the set and, if any were new, publishes the new root.
    /// Returns how many were added. Positions are in note-tree era 0; see
    /// [`CleanSet::add_notes_in_era`].
    pub fn add_notes(&mut self, notes: &[(Digest, u32)]) -> usize {
        self.add_notes_in_era(0, notes)
    }

    /// Checked [`CleanSet::add_notes`] for notes at `(cm, index)` in note-tree era `era`,
    /// rejecting `era > MAX_NOTE_ERA` or active-era capacity overflow (`CarryError::CleanSetFull`)
    /// atomically without panicking or partially mutating the set.
    pub fn try_add_notes_in_era(
        &mut self,
        era: u32,
        notes: &[(Digest, u32)],
    ) -> Result<usize, CarryError> {
        if era > MAX_NOTE_ERA {
            return Err(CarryError::PositionOutOfRange);
        }
        let resolved: Vec<(u32, Digest, u32)> = notes
            .iter()
            .map(|&(cm, position)| (era, cm, position))
            .collect();
        self.try_add_notes_resolved(&resolved)
    }

    /// Adds notes in `era`, automatically calling [`CleanSet::rotate_era`] whenever the active
    /// clean-set tree fills so depth-32/48 rollover never panics or halts.
    ///
    /// Pre-validates all note eras, capacity, and rotation bounds atomically BEFORE mutating
    /// `self.tree`, `self.leaves`, `self.clean_era`, or `self.roots`, guaranteeing `CleanSet`
    /// invariants (`root_leaf_counts.last() == Some(len)`) can never be corrupted on error.
    pub fn try_add_notes_in_era_or_rotate(
        &mut self,
        era: u32,
        notes: &[(Digest, u32)],
    ) -> Result<usize, CarryError> {
        if era > MAX_NOTE_ERA {
            return Err(CarryError::PositionOutOfRange);
        }
        let cap = self.tree.capacity();
        let mut sim_era = self.clean_era;
        let mut sim_len = self.tree.len() as u64;
        let mut sim_rotated = false;
        let mut sim_era_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut resolved: Vec<([u8; 32], Digest)> = Vec::with_capacity(notes.len());
        for &(cm, position) in notes {
            let leaf =
                try_clean_leaf_in_era(&cm, era, position).ok_or(CarryError::PositionOutOfRange)?;
            let key = digest_bytes(&leaf);
            let already_in_cur_era = if sim_rotated {
                sim_era_keys.contains(&key)
            } else {
                self.leaves.contains_key(&key) || sim_era_keys.contains(&key)
            };
            if already_in_cur_era {
                continue;
            }
            if sim_len >= cap {
                sim_era = sim_era
                    .checked_add(1)
                    .filter(|&e| e <= MAX_NOTE_ERA)
                    .ok_or(CarryError::PositionOutOfRange)?;
                sim_len = 0;
                sim_rotated = true;
                sim_era_keys.clear();
            }
            sim_len = sim_len
                .checked_add(1)
                .filter(|&l| l <= cap)
                .ok_or(CarryError::CleanSetFull)?;
            sim_era_keys.insert(key);
            resolved.push((key, leaf));
        }
        if resolved.is_empty() {
            return Ok(0);
        }

        let mut total_added = 0usize;
        for (key, leaf) in resolved {
            if self.leaves.contains_key(&key) {
                continue;
            }
            if self.is_full() {
                self.rotate_era()?;
            }
            let pos = self
                .tree
                .append(leaf)
                .map_err(|_| CarryError::CleanSetFull)?;
            self.leaves.insert(key, pos);
            total_added += 1;
        }
        if total_added > 0 && !self.tree.is_empty() {
            let cur_len = self.tree.len() as u64;
            if self.root_leaf_counts.last().copied() != Some(cur_len) {
                self.roots.push(self.tree.root());
                self.root_leaf_counts.push(cur_len);
                self.root_carried_counts.push((
                    self.carried_nullifiers_log.len(),
                    self.carried_tx_ids_log.len(),
                ));
            }
        }
        Ok(total_added)
    }

    /// Checked [`CleanSet::try_add_notes_in_era`] that also emits a compact `XCSD1`
    /// [`CleanSetDelta`] for any newly added leaves (`Ok(None)` if every note was already present).
    pub fn try_add_notes_in_era_delta(
        &mut self,
        era: u32,
        notes: &[(Digest, u32)],
    ) -> Result<Option<CleanSetDelta>, CarryError> {
        if era > MAX_NOTE_ERA {
            return Err(CarryError::PositionOutOfRange);
        }
        let resolved: Vec<(u32, Digest, u32)> = notes
            .iter()
            .map(|&(cm, position)| (era, cm, position))
            .collect();
        let base_leaf_count = self.tree.len() as u64;
        let base_root = self.tree.root();
        let added_leaves = self.try_add_notes_resolved_collecting(&resolved)?;
        if added_leaves.is_empty() {
            return Ok(None);
        }
        Ok(Some(CleanSetDelta {
            clean_era: self.clean_era,
            tree_depth: self.tree.depth() as u8,
            base_leaf_count,
            base_root,
            added_leaves,
            new_root: self.tree.root(),
            carried_nullifiers: Vec::new(),
            carried_tx_ids: Vec::new(),
        }))
    }

    /// [`CleanSet::add_notes`] for notes at `(cm, index)` in note-tree era `era`.
    /// Returns `0` without mutating the set if `era > MAX_NOTE_ERA` or the tree is full; use
    /// [`CleanSet::try_add_notes_in_era`] to distinguish errors explicitly.
    pub fn add_notes_in_era(&mut self, era: u32, notes: &[(Digest, u32)]) -> usize {
        self.try_add_notes_in_era(era, notes).unwrap_or(0)
    }

    /// Adds notes specified by their full 64-bit [`crate::pool::global_position`]
    /// (`(era << 32) | index`) without truncating high era bits, rejecting positions past
    /// [`MAX_NOTE_ERA`] or active-era capacity overflow without panicking.
    pub fn add_notes_global(&mut self, notes: &[(Digest, u64)]) -> Result<usize, CarryError> {
        let mut resolved = Vec::with_capacity(notes.len());
        for &(cm, global_pos) in notes {
            let era = u32::try_from(global_pos >> 32)
                .ok()
                .filter(|&e| e <= MAX_NOTE_ERA)
                .ok_or(CarryError::PositionOutOfRange)?;
            let index = global_pos as u32;
            resolved.push((era, cm, index));
        }
        self.try_add_notes_resolved(&resolved)
    }

    fn try_add_notes_resolved(
        &mut self,
        notes: &[(u32, Digest, u32)],
    ) -> Result<usize, CarryError> {
        self.try_add_notes_resolved_collecting(notes)
            .map(|v| v.len())
    }

    fn try_add_notes_resolved_collecting(
        &mut self,
        notes: &[(u32, Digest, u32)],
    ) -> Result<Vec<Digest>, CarryError> {
        let mut pending: Vec<([u8; 32], Digest)> = Vec::new();
        let mut batch_seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        for &(era, cm, index) in notes {
            let leaf =
                try_clean_leaf_in_era(&cm, era, index).ok_or(CarryError::PositionOutOfRange)?;
            let key = digest_bytes(&leaf);
            if !self.leaves.contains_key(&key) && batch_seen.insert(key) {
                pending.push((key, leaf));
            }
        }
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        let next_len = (self.tree.len() as u64)
            .checked_add(pending.len() as u64)
            .ok_or(CarryError::CleanSetFull)?;
        if next_len > self.tree.capacity() {
            return Err(CarryError::CleanSetFull);
        }
        let mut added = Vec::with_capacity(pending.len());
        for (key, leaf) in pending {
            let pos = self
                .tree
                .append(leaf)
                .map_err(|_| CarryError::CleanSetFull)?;
            self.leaves.insert(key, pos);
            added.push(leaf);
        }
        self.roots.push(self.tree.root());
        self.root_leaf_counts.push(self.tree.len() as u64);
        self.root_carried_counts.push((
            self.carried_nullifiers_log.len(),
            self.carried_tx_ids_log.len(),
        ));
        Ok(added)
    }

    /// Atomically verifies and applies a compact `XCSD1` [`CleanSetDelta`] onto this clean set.
    ///
    /// Checks era, depth, sequential `base_leaf_count`, `base_root`, leaf uniqueness,
    /// carried-nullifier anti-replay, non-zero tx ids, tree capacity, and cryptographic root
    /// transition (`delta.new_root`) BEFORE mutating any state.
    pub fn apply_delta(&mut self, delta: &CleanSetDelta) -> Result<usize, CleanSetDeltaError> {
        if delta.clean_era != self.clean_era {
            return Err(CleanSetDeltaError::EraMismatch);
        }
        if usize::from(delta.tree_depth) != self.tree.depth() {
            return Err(CleanSetDeltaError::DepthMismatch);
        }
        if delta.base_leaf_count != self.tree.len() as u64 {
            return Err(CleanSetDeltaError::BaseCountMismatch);
        }
        if delta.base_root != self.tree.root() {
            return Err(CleanSetDeltaError::BaseRootMismatch);
        }
        if delta.added_leaves.len() > MAX_CLEAN_SET_DELTA_LEAVES
            || delta.carried_nullifiers.len() > MAX_CLEAN_SET_DELTA_CARRIED
            || delta.carried_tx_ids.len() > MAX_CLEAN_SET_DELTA_CARRIED
        {
            return Err(CleanSetDeltaError::TooLarge);
        }
        let next_len = (self.tree.len() as u64)
            .checked_add(delta.added_leaves.len() as u64)
            .ok_or(CleanSetDeltaError::TreeFull)?;
        if next_len > self.tree.capacity() {
            return Err(CleanSetDeltaError::TreeFull);
        }
        let mut batch_leaves: BTreeSet<[u8; 32]> = BTreeSet::new();
        for leaf in &delta.added_leaves {
            let key = digest_bytes(leaf);
            if self.leaves.contains_key(&key) || !batch_leaves.insert(key) {
                return Err(CleanSetDeltaError::DuplicateLeaf);
            }
        }
        let mut batch_nfs: BTreeSet<[u8; 32]> = BTreeSet::new();
        for nf in &delta.carried_nullifiers {
            let nf_bytes = digest_bytes(nf);
            if self.carried_nullifiers.contains(&nf_bytes) || !batch_nfs.insert(nf_bytes) {
                return Err(CleanSetDeltaError::NullifierAlreadyCarried);
            }
        }
        for tx_id in &delta.carried_tx_ids {
            if *tx_id == Hash32::ZERO {
                return Err(CleanSetDeltaError::ZeroTxId);
            }
        }

        // Cryptographically verify `delta.new_root` in `O(added * depth)` BEFORE mutating `self`.
        let preview_root = self
            .tree
            .preview_root_after(&delta.added_leaves)
            .map_err(|_| CleanSetDeltaError::TreeFull)?;
        if preview_root != delta.new_root {
            return Err(CleanSetDeltaError::NewRootMismatch);
        }

        for &leaf in &delta.added_leaves {
            let pos = self
                .tree
                .append(leaf)
                .map_err(|_| CleanSetDeltaError::TreeFull)?;
            self.leaves.insert(digest_bytes(&leaf), pos);
        }
        for &nf in &delta.carried_nullifiers {
            let nf_bytes = digest_bytes(&nf);
            if self.carried_nullifiers.insert(nf_bytes) {
                self.carried_nullifiers_log.push(nf);
            }
        }
        for &tx_id in &delta.carried_tx_ids {
            if self.carried_tx_ids.insert(tx_id) {
                self.carried_tx_ids_log.push(tx_id);
            }
        }
        if !delta.added_leaves.is_empty() {
            self.roots.push(delta.new_root);
            self.root_leaf_counts.push(self.tree.len() as u64);
            self.root_carried_counts.push((
                self.carried_nullifiers_log.len(),
                self.carried_tx_ids_log.len(),
            ));
        }
        Ok(delta.added_leaves.len())
    }

    /// Constructs a catch-up [`CleanSetDelta`] from a previously published snapshot
    /// `(base_leaf_count, base_root)` up to this set's current tip in the active clean era,
    /// including the exact delta of carried-forward anti-replay nullifiers and transaction ids.
    ///
    /// Returns [`CleanSetDeltaError::EraRotated`] if `base_root` belongs to a rotated prior clean
    /// era (requiring full era resync).
    pub fn delta_since(
        &self,
        base_leaf_count: u64,
        base_root: Digest,
    ) -> Result<CleanSetDelta, CleanSetDeltaError> {
        self.delta_since_inner(None, base_leaf_count, base_root)
    }

    /// Era-explicit companion to [`Self::delta_since`]: immediately returns
    /// [`CleanSetDeltaError::EraRotated`] whenever `base_clean_era != self.clean_era()`.
    pub fn delta_since_in_era(
        &self,
        base_clean_era: u32,
        base_leaf_count: u64,
        base_root: Digest,
    ) -> Result<CleanSetDelta, CleanSetDeltaError> {
        self.delta_since_inner(Some(base_clean_era), base_leaf_count, base_root)
    }

    fn delta_since_inner(
        &self,
        base_clean_era: Option<u32>,
        base_leaf_count: u64,
        base_root: Digest,
    ) -> Result<CleanSetDelta, CleanSetDeltaError> {
        if let Some(era) = base_clean_era
            && era != self.clean_era
        {
            return Err(CleanSetDeltaError::EraRotated);
        }
        if self.clean_era > 0 && self.frozen_era_roots.contains(&base_root) {
            return Err(CleanSetDeltaError::EraRotated);
        }
        let cur_len = self.tree.len() as u64;
        if base_leaf_count > cur_len {
            return Err(CleanSetDeltaError::BaseCountMismatch);
        }
        let (expected_base_root, (base_nf_idx, base_tx_idx)) = if base_leaf_count == 0 {
            let empty_root = NoteTree::try_with_depth(self.tree.depth())
                .ok_or(CleanSetDeltaError::InvalidDepth)?
                .root();
            (empty_root, self.era_base_carried_counts)
        } else {
            let idx = self
                .root_leaf_counts
                .binary_search(&base_leaf_count)
                .map_err(|_| CleanSetDeltaError::BaseCountMismatch)?;
            (self.roots[idx], self.root_carried_counts[idx])
        };
        if base_root != expected_base_root {
            return Err(CleanSetDeltaError::BaseRootMismatch);
        }
        let delta_len =
            usize::try_from(cur_len - base_leaf_count).map_err(|_| CleanSetDeltaError::TooLarge)?;
        let carried_nullifiers = self.carried_nullifiers_log[base_nf_idx..].to_vec();
        let carried_tx_ids = self.carried_tx_ids_log[base_tx_idx..].to_vec();
        if delta_len > MAX_CLEAN_SET_DELTA_LEAVES
            || carried_nullifiers.len() > MAX_CLEAN_SET_DELTA_CARRIED
            || carried_tx_ids.len() > MAX_CLEAN_SET_DELTA_CARRIED
        {
            return Err(CleanSetDeltaError::TooLarge);
        }
        let mut added_leaves = Vec::with_capacity(delta_len);
        for pos in base_leaf_count..cur_len {
            let leaf = self
                .tree
                .leaf(pos)
                .ok_or(CleanSetDeltaError::InvalidFormat)?;
            added_leaves.push(leaf);
        }
        Ok(CleanSetDelta {
            clean_era: self.clean_era,
            tree_depth: self.tree.depth() as u8,
            base_leaf_count,
            base_root,
            added_leaves,
            new_root: self.tree.root(),
            carried_nullifiers,
            carried_tx_ids,
        })
    }

    /// The current root.
    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// Every root published so far, oldest first.
    pub fn roots(&self) -> &[Digest] {
        &self.roots
    }

    pub fn len(&self) -> usize {
        self.tree.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Whether the pool note `cm` at `position` (in era 0) is clean.
    pub fn contains(&self, cm: &Digest, position: u32) -> bool {
        self.contains_in_era(cm, 0, position)
    }

    /// Whether the pool note `cm` at `index` of note-tree era `era` is clean.
    pub fn contains_in_era(&self, cm: &Digest, era: u32, index: u32) -> bool {
        let Some(leaf) = try_clean_leaf_in_era(cm, era, index) else {
            return false;
        };
        self.leaves.contains_key(&digest_bytes(&leaf))
    }

    /// Where the pool note `cm` at `position` (in era 0) sits in the set, if it is clean.
    pub fn leaf(&self, cm: &Digest, position: u32) -> Option<CleanLeaf> {
        self.leaf_in_era(cm, 0, position)
    }

    /// Where the pool note `cm` at `index` of note-tree era `era` sits in the set, if clean.
    pub fn leaf_in_era(&self, cm: &Digest, era: u32, index: u32) -> Option<CleanLeaf> {
        let leaf = try_clean_leaf_in_era(cm, era, index)?;
        let at = *self.leaves.get(&digest_bytes(&leaf))?;
        Some(CleanLeaf {
            position: at,
            siblings: self.tree.path(at)?,
        })
    }

    /// Fallible `XCS4` monolithic snapshot encoder that enforces [`MAX_CLEAN_SET_BYTES`] and
    /// unrotated depth-48 compatibility without panicking. For larger or rotated sets, stream
    /// [`CleanSetDelta`] (`XCSD1`) frames instead.
    pub fn try_to_bytes(&self) -> Result<Vec<u8>, CleanSetDeltaError> {
        if self.clean_era != 0
            || !self.frozen_era_roots.is_empty()
            || self.tree.depth() != CLEAN_SET_DEPTH
        {
            return Err(CleanSetDeltaError::NonMonolithicSnapshot);
        }
        let est = 4usize
            .saturating_add(8)
            .saturating_add(self.roots.len().saturating_mul(40))
            .saturating_add(8)
            .saturating_add(self.tree.len().saturating_mul(32))
            .saturating_add(8)
            .saturating_add(self.carried_nullifiers_log.len().saturating_mul(32))
            .saturating_add(8)
            .saturating_add(self.carried_tx_ids_log.len().saturating_mul(32))
            .saturating_add(16)
            .saturating_add(self.root_carried_counts.len().saturating_mul(16));
        if est > MAX_CLEAN_SET_BYTES {
            return Err(CleanSetDeltaError::TooLarge);
        }
        let out = self.to_bytes();
        debug_assert_eq!(out.len(), est);
        Ok(out)
    }

    /// Wire form (`XCS4`): tag (`XCS4`), `u64` root count, `(prefix_leaf_count: u64 LE, root: 32 B)`
    /// for every published root, `u64` leaf count, leaves (`32 B` each), `u64` carried-nullifier
    /// count, append-ordered carried nullifiers (`32 B` each), `u64` carried-tx-id count,
    /// append-ordered carried tx ids (`32 B` each), `era_base_carried_counts` (`2 * u64 LE`), and
    /// per-snapshot `root_carried_counts` (`n_roots * 2 * u64 LE`).
    pub fn to_bytes(&self) -> Vec<u8> {
        debug_assert_eq!(self.roots.len(), self.root_leaf_counts.len());
        debug_assert_eq!(self.roots.len(), self.root_carried_counts.len());
        debug_assert_eq!(
            self.carried_nullifiers.len(),
            self.carried_nullifiers_log.len()
        );
        debug_assert_eq!(self.carried_tx_ids.len(), self.carried_tx_ids_log.len());
        let mut out = CLEAN_SET_MAGIC.to_vec();
        let n_roots = self.roots.len() as u64;
        out.extend_from_slice(&n_roots.to_le_bytes());
        for (&count, r) in self.root_leaf_counts.iter().zip(&self.roots) {
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&digest_bytes(r));
        }
        let n_leaves = self.tree.len() as u64;
        out.extend_from_slice(&n_leaves.to_le_bytes());
        for pos in 0..n_leaves {
            if let Some(leaf) = self.tree.leaf(pos) {
                out.extend_from_slice(&digest_bytes(&leaf));
            }
        }
        let n_nfs = self.carried_nullifiers_log.len() as u64;
        out.extend_from_slice(&n_nfs.to_le_bytes());
        for nf in &self.carried_nullifiers_log {
            out.extend_from_slice(&digest_bytes(nf));
        }
        let n_txs = self.carried_tx_ids_log.len() as u64;
        out.extend_from_slice(&n_txs.to_le_bytes());
        for tx_id in &self.carried_tx_ids_log {
            out.extend_from_slice(&tx_id.0);
        }
        out.extend_from_slice(&(self.era_base_carried_counts.0 as u64).to_le_bytes());
        out.extend_from_slice(&(self.era_base_carried_counts.1 as u64).to_le_bytes());
        for &(nf_count, tx_count) in &self.root_carried_counts {
            out.extend_from_slice(&(nf_count as u64).to_le_bytes());
            out.extend_from_slice(&(tx_count as u64).to_le_bytes());
        }
        out
    }

    /// Parses [`CleanSet::to_bytes`] (`XCS4`). Refused if larger than [`MAX_CLEAN_SET_BYTES`], if
    /// any leaf/nullifier/tx-id is duplicated, if carried watermarks are non-monotonic or out of
    /// bounds, or if **any** historical published root (`roots[0..n_roots]`) fails to match the
    /// Merkle root of the corresponding leaf prefix.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_CLEAN_SET_BYTES {
            return None;
        }
        let mut rest = bytes.strip_prefix(&CLEAN_SET_MAGIC)?;
        fn take<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            if buf.len() < n {
                return None;
            }
            let (head, tail) = buf.split_at(n);
            *buf = tail;
            Some(head)
        }
        fn take_u64(buf: &mut &[u8]) -> Option<u64> {
            Some(u64::from_le_bytes(take(buf, 8)?.try_into().ok()?))
        }

        let n_roots = usize::try_from(take_u64(&mut rest)?).ok()?;
        let roots_bytes = take(&mut rest, n_roots.checked_mul(40)?)?;
        let mut roots = Vec::with_capacity(n_roots);
        let mut root_leaf_counts = Vec::with_capacity(n_roots);
        let mut prev_count = 0u64;
        for chunk in roots_bytes.as_chunks::<40>().0 {
            let count = u64::from_le_bytes(chunk[..8].try_into().ok()?);
            if count <= prev_count {
                return None;
            }
            prev_count = count;
            let root = digest_from_bytes(&chunk[8..40])?;
            root_leaf_counts.push(count);
            roots.push(root);
        }

        let n_leaves = usize::try_from(take_u64(&mut rest)?).ok()?;
        let n_leaves_u64 = u64::try_from(n_leaves).ok()?;
        if (n_leaves > 0) == roots.is_empty() {
            return None;
        }
        if let Some(&last_count) = root_leaf_counts.last()
            && last_count != n_leaves_u64
        {
            return None;
        }
        let leaves_bytes = take(&mut rest, n_leaves.checked_mul(32)?)?;
        let mut tree = NoteTree::with_depth(CLEAN_SET_DEPTH);
        let mut leaves = BTreeMap::new();
        let mut next_root_idx = 0usize;
        for (idx, chunk) in leaves_bytes.as_chunks::<32>().0.iter().enumerate() {
            let leaf = digest_from_bytes(chunk)?;
            let pos = tree.append(leaf).ok()?;
            if leaves.insert(digest_bytes(&leaf), pos).is_some() {
                return None;
            }
            let count = (idx as u64) + 1;
            if next_root_idx < n_roots && root_leaf_counts[next_root_idx] == count {
                if tree.root() != roots[next_root_idx] {
                    return None;
                }
                next_root_idx += 1;
            }
        }
        if next_root_idx != n_roots || roots.last().copied().unwrap_or(tree.root()) != tree.root() {
            return None;
        }

        let n_nfs = usize::try_from(take_u64(&mut rest)?).ok()?;
        let nfs_bytes = take(&mut rest, n_nfs.checked_mul(32)?)?;
        let mut carried_nullifiers = BTreeSet::new();
        let mut carried_nullifiers_log = Vec::with_capacity(n_nfs);
        for chunk in nfs_bytes.as_chunks::<32>().0 {
            let nf_dig = digest_from_bytes(chunk)?;
            let nf = *chunk;
            if !carried_nullifiers.insert(nf) {
                return None;
            }
            carried_nullifiers_log.push(nf_dig);
        }

        let n_txs = usize::try_from(take_u64(&mut rest)?).ok()?;
        let txs_bytes = take(&mut rest, n_txs.checked_mul(32)?)?;
        let mut carried_tx_ids = BTreeSet::new();
        let mut carried_tx_ids_log = Vec::with_capacity(n_txs);
        for chunk in txs_bytes.as_chunks::<32>().0 {
            let tx_id = Hash32(*chunk);
            if tx_id == Hash32::ZERO {
                return None;
            }
            if !carried_tx_ids.insert(tx_id) {
                return None;
            }
            carried_tx_ids_log.push(tx_id);
        }

        let era_base_nf = usize::try_from(take_u64(&mut rest)?).ok()?;
        let era_base_tx = usize::try_from(take_u64(&mut rest)?).ok()?;
        if era_base_nf > n_nfs || era_base_tx > n_txs {
            return None;
        }
        let watermarks_bytes = take(&mut rest, n_roots.checked_mul(16)?)?;
        let mut root_carried_counts = Vec::with_capacity(n_roots);
        let mut prev_nf_count = era_base_nf;
        let mut prev_tx_count = era_base_tx;
        for chunk in watermarks_bytes.as_chunks::<16>().0 {
            let nf_count = usize::try_from(u64::from_le_bytes(chunk[..8].try_into().ok()?)).ok()?;
            let tx_count =
                usize::try_from(u64::from_le_bytes(chunk[8..16].try_into().ok()?)).ok()?;
            if nf_count < prev_nf_count
                || nf_count > n_nfs
                || tx_count < prev_tx_count
                || tx_count > n_txs
            {
                return None;
            }
            prev_nf_count = nf_count;
            prev_tx_count = tx_count;
            root_carried_counts.push((nf_count, tx_count));
        }

        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            clean_era: 0,
            frozen_era_roots: Vec::new(),
            tree,
            leaves,
            roots,
            root_leaf_counts,
            root_carried_counts,
            era_base_carried_counts: (era_base_nf, era_base_tx),
            carried_nullifiers,
            carried_nullifiers_log,
            carried_tx_ids,
            carried_tx_ids_log,
        })
    }

    /// **Carry-forward** (`docs/ZK_COMPLIANCE.md` §4 item 6): adds the outputs of a **finalized
    /// on-chain** `tx` to the set in the explicit `output_era` (matching
    /// [`CleanSet::carry_forward_in_era`]).
    ///
    /// Callers MUST supply `expected_anchor` (a finalized historical note-tree root verified by
    /// the node for `tx.era`) and `settled_tx_id` (the finalized transaction id observed in
    /// settled chain state) so an attacker cannot launder tainted pool outputs using an off-chain,
    /// never-settled `PoolTx` that mimics a dirty transaction's output commitment.
    #[allow(clippy::too_many_arguments)]
    pub fn carry_forward(
        &mut self,
        chain: &ChainDomain,
        tx: &PoolTx,
        poi: &PoolInnocence,
        expected_anchor: &Digest,
        settled_tx_id: &Hash32,
        output_era: u32,
        pool: &[Digest],
    ) -> Result<usize, CarryError> {
        self.carry_forward_in_era(
            chain,
            tx,
            poi,
            expected_anchor,
            settled_tx_id,
            output_era,
            pool,
        )
    }

    /// Explicit-era [`CleanSet::carry_forward`]: records the outputs of a verified, settled `tx`
    /// in `output_era` at their unique index inside `era_pool` (the commitment slice for
    /// `output_era`). Prefer [`CleanSet::carry_forward_indexed`] for large eras to avoid a linear
    /// scan across `era_pool`.
    ///
    /// Enforces:
    /// - `settled_tx_id != Hash32::ZERO && *settled_tx_id == tx.tx_id(chain)` (prevents
    ///   laundering via off-chain never-settled transactions);
    /// - `tx.root == *expected_anchor` (binds the transaction's spend anchor to a finalized pool
    ///   note-tree root);
    /// - single-use nullifier tracking across distinct transactions (prevents double-carry
    ///   equivocation while remaining idempotent on exact re-delivery of the same `settled_tx_id`);
    /// - `tx.era <= output_era <= MAX_NOTE_ERA` and unique output resolution inside `era_pool`.
    #[allow(clippy::too_many_arguments)]
    pub fn carry_forward_in_era(
        &mut self,
        chain: &ChainDomain,
        tx: &PoolTx,
        poi: &PoolInnocence,
        expected_anchor: &Digest,
        settled_tx_id: &Hash32,
        output_era: u32,
        era_pool: &[Digest],
    ) -> Result<usize, CarryError> {
        self.carry_forward_with_resolver(
            chain,
            tx,
            poi,
            expected_anchor,
            settled_tx_id,
            output_era,
            |cm| {
                let mut at = era_pool
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| *entry == cm);
                match (at.next(), at.next()) {
                    (Some((pos, _)), None) => {
                        u32::try_from(pos).map_err(|_| CarryError::PositionOutOfRange)
                    }
                    (None, _) => Err(CarryError::OutputNotInPool),
                    (Some(_), Some(_)) => Err(CarryError::AmbiguousOutput),
                }
            },
        )
        .map(|opt| opt.map_or(0, |d| d.added_leaves.len()))
    }

    /// Indexed carry-forward using [`EraPoolIndex`], eliminating the `O(2^32)` linear slice scan
    /// over `era_pool` while enforcing every security invariant of [`CleanSet::carry_forward_in_era`].
    #[allow(clippy::too_many_arguments)]
    pub fn carry_forward_indexed(
        &mut self,
        chain: &ChainDomain,
        tx: &PoolTx,
        poi: &PoolInnocence,
        expected_anchor: &Digest,
        settled_tx_id: &Hash32,
        era_index: &EraPoolIndex,
    ) -> Result<usize, CarryError> {
        self.carry_forward_indexed_delta(chain, tx, poi, expected_anchor, settled_tx_id, era_index)
            .map(|opt| opt.map_or(0, |d| d.added_leaves.len()))
    }

    /// Indexed carry-forward using [`EraPoolIndex`] that also returns a compact `XCSD1`
    /// [`CleanSetDelta`] covering both the newly added clean-set leaves and the transaction's
    /// newly carried nullifiers & settled tx id (`Ok(None)` on idempotent re-delivery).
    #[allow(clippy::too_many_arguments)]
    pub fn carry_forward_indexed_delta(
        &mut self,
        chain: &ChainDomain,
        tx: &PoolTx,
        poi: &PoolInnocence,
        expected_anchor: &Digest,
        settled_tx_id: &Hash32,
        era_index: &EraPoolIndex,
    ) -> Result<Option<CleanSetDelta>, CarryError> {
        self.carry_forward_with_resolver(
            chain,
            tx,
            poi,
            expected_anchor,
            settled_tx_id,
            era_index.era(),
            |cm| match era_index.lookup(cm) {
                Some(EraPoolLookup::Unique(pos)) => Ok(pos),
                Some(EraPoolLookup::Ambiguous) => Err(CarryError::AmbiguousOutput),
                None => Err(CarryError::OutputNotInPool),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn carry_forward_with_resolver<F>(
        &mut self,
        chain: &ChainDomain,
        tx: &PoolTx,
        poi: &PoolInnocence,
        expected_anchor: &Digest,
        settled_tx_id: &Hash32,
        output_era: u32,
        mut resolve_pos: F,
    ) -> Result<Option<CleanSetDelta>, CarryError>
    where
        F: FnMut(&Digest) -> Result<u32, CarryError>,
    {
        if tx.deposit.is_some() {
            return Err(CarryError::Innocence(
                InnocenceError::UnscreenedPublicDeposit,
            ));
        }
        if tx.nullifiers.is_empty() || tx.legacy_sweep.is_some() {
            return Err(CarryError::Innocence(InnocenceError::NoShieldedInputs));
        }
        let tx_id = tx.tx_id(chain);
        if *settled_tx_id == Hash32::ZERO || *settled_tx_id != tx_id {
            return Err(CarryError::UnsettledTransaction);
        }
        if tx.root != *expected_anchor {
            return Err(CarryError::UnknownAnchor);
        }
        if tx.era > MAX_NOTE_ERA || output_era > MAX_NOTE_ERA || output_era < tx.era {
            return Err(CarryError::PositionOutOfRange);
        }
        let already_carried_tx = self.carried_tx_ids.contains(&tx_id);
        if !already_carried_tx
            && tx
                .nullifiers
                .iter()
                .any(|nf| self.carried_nullifiers.contains(&digest_bytes(nf)))
        {
            return Err(CarryError::NullifierAlreadyCarried);
        }
        let accepted = self.accepted_roots();
        verify_pool_innocence(chain, tx, poi, &accepted).map_err(CarryError::Innocence)?;
        let mut outputs = Vec::with_capacity(tx.outputs.len());
        for out in &tx.outputs {
            let note_idx = resolve_pos(&out.cm)?;
            outputs.push((output_era, out.cm, note_idx));
        }
        if already_carried_tx {
            return Ok(None);
        }
        let base_leaf_count = self.tree.len() as u64;
        let base_root = self.tree.root();
        // Append outputs FIRST so `Err(CarryError::CleanSetFull)` leaves anti-replay sets
        // completely untouched and safe to retry after `rotate_era()`.
        let added_leaves = self.try_add_notes_resolved_collecting(&outputs)?;
        if self.carried_tx_ids.insert(tx_id) {
            self.carried_tx_ids_log.push(tx_id);
        }
        for nf in &tx.nullifiers {
            if self.carried_nullifiers.insert(digest_bytes(nf)) {
                self.carried_nullifiers_log.push(*nf);
            }
        }
        if !added_leaves.is_empty()
            && let Some(last) = self.root_carried_counts.last_mut()
        {
            *last = (
                self.carried_nullifiers_log.len(),
                self.carried_tx_ids_log.len(),
            );
        }
        Ok(Some(CleanSetDelta {
            clean_era: self.clean_era,
            tree_depth: self.tree.depth() as u8,
            base_leaf_count,
            base_root,
            added_leaves,
            new_root: self.tree.root(),
            carried_nullifiers: tx.nullifiers.clone(),
            carried_tx_ids: alloc::vec![tx_id],
        }))
    }
}

/// Why a publisher does not carry a payment's proofs forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarryError {
    /// The proofs don't hold against this set for this payment.
    Innocence(InnocenceError),
    /// The transaction id does not match a finalized on-chain settled transaction.
    UnsettledTransaction,
    /// The transaction's note-tree anchor does not match the verified pool anchor.
    UnknownAnchor,
    /// A spent input nullifier was already carried forward by a different transaction.
    NullifierAlreadyCarried,
    /// An output is not in the pool: the network has not settled this payment.
    OutputNotInPool,
    /// An output commitment appears more than once in the pool, so its position is ambiguous.
    AmbiguousOutput,
    /// Note position or era exceeds the field-safe multi-era pool capacity.
    PositionOutOfRange,
    /// The active clean-set tree has reached its `2^depth` capacity; rotate via
    /// [`CleanSet::rotate_era`] before inserting more leaves.
    CleanSetFull,
}

impl fmt::Display for CarryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Innocence(e) => e.fmt(f),
            Self::UnsettledTransaction => {
                f.write_str("the payment does not match a finalized on-chain settled transaction")
            }
            Self::UnknownAnchor => {
                f.write_str("the payment's anchor does not match the verified pool note-tree root")
            }
            Self::NullifierAlreadyCarried => f.write_str(
                "a spent input nullifier was already carried forward by another payment",
            ),
            Self::OutputNotInPool => f.write_str("the payment's outputs are not in the pool"),
            Self::AmbiguousOutput => {
                f.write_str("an output commitment appears more than once in the pool")
            }
            Self::PositionOutOfRange => {
                f.write_str("output note position or era exceeds pool capacity")
            }
            Self::CleanSetFull => {
                f.write_str("the active clean-set era tree is full; rotate to the next clean era")
            }
        }
    }
}

/// Where one spent note sits in the clean-deposit set: its 64-bit leaf position and Merkle
/// siblings. The wallet keeps these; they never leave it.
#[derive(Clone, Debug)]
pub struct CleanLeaf {
    pub position: u64,
    pub siblings: Vec<Digest>,
}

/// The Proof of Innocence for one pool transaction: one clean-origin proof per spent note, in
/// the order of the transaction's nullifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolInnocence {
    pub proofs: Vec<(CleanOriginStatement, CleanOriginProof)>,
}

impl PoolInnocence {
    /// Fallible canonical `XPI2` encoder mirroring [`PoolInnocence::from_bytes`] structural guards
    /// (`1..=MAX_POI_INPUTS`, `1..=MAX_CLEAN_ASSOC_DEPTH` per proof, per-proof `MAX_PROOF_BYTES`,
    /// and [`MAX_POI_BYTES`]) without panicking.
    pub fn try_to_bytes(&self) -> Option<Vec<u8>> {
        if !(1..=MAX_POI_INPUTS).contains(&self.proofs.len()) {
            return None;
        }
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.push(u8::try_from(self.proofs.len()).ok()?);
        for (st, pf) in &self.proofs {
            if !(1..=MAX_CLEAN_ASSOC_DEPTH as u8).contains(&pf.tree_depth) {
                return None;
            }
            let pf_bytes = pf.to_bytes();
            let pf_cap = if pf.stark_proof_384.is_some() {
                2 + MAX_PROOF_BYTES
            } else {
                1 + MAX_PROOF_BYTES
            };
            if pf_bytes.len() > pf_cap {
                return None;
            }
            let pf_len = u32::try_from(pf_bytes.len()).ok()?;
            out.extend_from_slice(&st.to_bytes());
            out.extend_from_slice(&pf_len.to_le_bytes());
            out.extend_from_slice(&pf_bytes);
            if out.len() > MAX_POI_BYTES {
                return None;
            }
        }
        Some(out)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.push(u8::try_from(self.proofs.len()).unwrap_or(u8::MAX));
        for (st, pf) in &self.proofs {
            let pf = pf.to_bytes();
            let pf_len = u32::try_from(pf.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&st.to_bytes());
            out.extend_from_slice(&pf_len.to_le_bytes());
            out.extend_from_slice(&pf);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_POI_BYTES || bytes.get(..MAGIC.len())? != MAGIC {
            return None;
        }
        let n = *bytes.get(MAGIC.len())? as usize;
        if !(1..=MAX_POI_INPUTS).contains(&n) {
            return None;
        }
        let mut pos = MAGIC.len() + 1;
        let mut take = |len: usize| -> Option<&[u8]> {
            let s = bytes.get(pos..pos.checked_add(len)?)?;
            pos += len;
            Some(s)
        };
        let mut proofs = Vec::with_capacity(n);
        for _ in 0..n {
            let st = CleanOriginStatement::from_bytes(take(CleanOriginStatement::WIRE_BYTES)?)?;
            let len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
            let pf = CleanOriginProof::from_bytes(take(len)?)?;
            proofs.push((st, pf));
        }
        (pos == bytes.len()).then_some(Self { proofs })
    }

    /// The clean-deposit set the proofs are against, if they all name the same one.
    pub fn association_root(&self) -> Option<Digest> {
        let first = self.proofs.first()?.0.association_root;
        self.proofs
            .iter()
            .all(|(st, _)| st.association_root == first)
            .then_some(first)
    }
}

/// A shielded-pool payment bundled with its zero-knowledge Proof of Innocence (`XPP1`), as
/// handed off-chain from payer to recipient before network submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnocentPayment {
    pub tx: PoolTx,
    pub poi: PoolInnocence,
}

impl InnocentPayment {
    /// Fallible canonical `XPP1` encoder (`"XPP1" || tx_len (u32 LE) || tx_bytes || poi_bytes`)
    /// enforcing [`MAX_POOL_TX_BYTES_PQ128`], `1..=MAX_POI_INPUTS`, `1..=MAX_CLEAN_ASSOC_DEPTH`,
    /// [`MAX_POI_BYTES`], and [`MAX_INNOCENT_PAYMENT_BYTES`] without panicking.
    pub fn try_to_bytes(&self) -> Option<Vec<u8>> {
        let tx = self.tx.try_to_bytes()?;
        if tx.len() > MAX_POOL_TX_BYTES_PQ128 {
            return None;
        }
        let tx_len = u32::try_from(tx.len()).ok()?;
        let poi = self.poi.try_to_bytes()?;
        if poi.len() > MAX_POI_BYTES {
            return None;
        }
        let total = INNOCENT_PAYMENT_MAGIC
            .len()
            .checked_add(4)?
            .checked_add(tx.len())?
            .checked_add(poi.len())?;
        if total > MAX_INNOCENT_PAYMENT_BYTES {
            return None;
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&INNOCENT_PAYMENT_MAGIC);
        out.extend_from_slice(&tx_len.to_le_bytes());
        out.extend_from_slice(&tx);
        out.extend_from_slice(&poi);
        Some(out)
    }

    /// Canonical `XPP1` binary encoding matching `xcr-wallet` bit-for-bit.
    pub fn to_bytes(&self) -> Vec<u8> {
        let tx = self.tx.to_bytes();
        let tx_len = u32::try_from(tx.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(INNOCENT_PAYMENT_MAGIC.len() + 4 + tx.len() + 256);
        out.extend_from_slice(&INNOCENT_PAYMENT_MAGIC);
        out.extend_from_slice(&tx_len.to_le_bytes());
        out.extend_from_slice(&tx);
        out.extend_from_slice(&self.poi.to_bytes());
        out
    }

    /// Strict canonical `XPP1` decoder enforcing [`MAX_INNOCENT_PAYMENT_BYTES`],
    /// [`MAX_POOL_TX_BYTES_PQ128`], and [`MAX_POI_BYTES`] with zero panics.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_INNOCENT_PAYMENT_BYTES {
            return None;
        }
        let rest = bytes.strip_prefix(&INNOCENT_PAYMENT_MAGIC)?;
        let len = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        if len > MAX_POOL_TX_BYTES_PQ128 {
            return None;
        }
        let end = 4usize.checked_add(len)?;
        let tx_slice = rest.get(4..end)?;
        let poi_slice = rest.get(end..)?;
        if poi_slice.len() > MAX_POI_BYTES {
            return None;
        }
        let tx = PoolTx::from_bytes(tx_slice)?;
        let poi = PoolInnocence::from_bytes(poi_slice)?;
        Some(Self { tx, poi })
    }
}

/// Why a recipient refuses a Proof of Innocence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InnocenceError {
    /// The transaction spends no pool note (a deposit's source is a public Account).
    NoShieldedInputs,
    /// The transaction mixes an unscreened public deposit alongside shielded inputs.
    UnscreenedPublicDeposit,
    /// There is not exactly one proof per spent note.
    WrongProofCount,
    /// A proof is about a note this transaction does not spend.
    NullifierNotCovered,
    /// A proof was made for another transaction.
    NotThisTransaction,
    /// A proof is against a clean-deposit set the recipient does not accept.
    RootNotAccepted,
    /// Multiple inputs proved against different `association_root`s while `require_shared_root`
    /// was enforced.
    MismatchedAssociationRoots,
    /// The transaction's own spend proof does not verify.
    SpendProof(VerifyError),
    /// A clean-origin proof does not verify.
    CleanOrigin(VerifyError),
}

impl fmt::Display for InnocenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoShieldedInputs => f.write_str("the payment spends no shielded note"),
            Self::UnscreenedPublicDeposit => {
                f.write_str("the payment mixes in an unscreened public deposit")
            }
            Self::WrongProofCount => f.write_str("the proof does not cover every spent note"),
            Self::NullifierNotCovered => {
                f.write_str("the proof is about a note this payment does not spend")
            }
            Self::NotThisTransaction => f.write_str("the proof was made for another payment"),
            Self::RootNotAccepted => f.write_str("the clean-deposit set is not one you accept"),
            Self::MismatchedAssociationRoots => {
                f.write_str("inputs did not share a single clean-deposit association root")
            }
            Self::SpendProof(e) => write!(f, "the payment's spend proof is invalid: {e}"),
            Self::CleanOrigin(e) => write!(f, "the clean-origin proof is invalid: {e}"),
        }
    }
}

fn prove_pool_innocence_inner(
    chain: &ChainDomain,
    tx: &PoolTx,
    inputs: &[SpendInput],
    leaves: &[CleanLeaf],
    association_root: Digest,
    seed: [u8; 32],
    pq128: bool,
) -> Result<PoolInnocence, StarkError> {
    if tx.deposit.is_some() || tx.legacy_sweep.is_some() || tx.era > MAX_NOTE_ERA {
        return Err(StarkError::InvalidTrace(
            "mixed public deposits, legacy sweeps, or out-of-range eras cannot prove pool innocence",
        ));
    }
    if inputs.is_empty()
        || inputs.len() > MAX_POI_INPUTS
        || inputs.len() != tx.nullifiers.len()
        || leaves.len() != inputs.len()
    {
        return Err(StarkError::InvalidTrace(
            "one clean leaf per input, and the inputs must be the transaction's",
        ));
    }
    let tx_binding = tx.tx_id(chain).0;
    let mut proofs = Vec::with_capacity(inputs.len());
    for (i, ((input, leaf), nf)) in inputs.iter().zip(leaves).zip(&tx.nullifiers).enumerate() {
        if nullifier_in_era(&input.note.commitment(), &input.nk, tx.era, input.position) != *nf {
            return Err(StarkError::InvalidTrace(
                "input does not match the transaction's nullifier",
            ));
        }
        let witness = CleanOriginWitness::from_note(
            &input.note,
            input.ask,
            input.nk,
            input.position,
            leaf.position,
            leaf.siblings.clone(),
        )
        .in_pool_era(tx.era);
        let input_seed = domain_hash("XCR.POOL.POI.SEED.V1", &[&seed, &[i as u8]]).0;
        let pair = if pq128 {
            prove_clean_origin_pq128(association_root, &witness, tx_binding, input_seed)?
        } else {
            prove_clean_origin(association_root, &witness, tx_binding, input_seed)?
        };
        proofs.push(pair);
    }
    Ok(PoolInnocence { proofs })
}

/// Proves that every note `tx` spends is in the clean-deposit set `association_root`, bound to
/// `tx` on the network `chain` (suite `0x01`, `StarkParams::DEFAULT`). `inputs` are the
/// transaction's inputs in order and `leaves` where each sits in the clean set.
pub fn prove_pool_innocence(
    chain: &ChainDomain,
    tx: &PoolTx,
    inputs: &[SpendInput],
    leaves: &[CleanLeaf],
    association_root: Digest,
    seed: [u8; 32],
) -> Result<PoolInnocence, StarkError> {
    prove_pool_innocence_inner(chain, tx, inputs, leaves, association_root, seed, false)
}

/// PQ-128 (suite `0x02`, SHA3-384, `StarkParams::PQ_128`) variant of [`prove_pool_innocence`].
pub fn prove_pool_innocence_pq128(
    chain: &ChainDomain,
    tx: &PoolTx,
    inputs: &[SpendInput],
    leaves: &[CleanLeaf],
    association_root: Digest,
    seed: [u8; 32],
) -> Result<PoolInnocence, StarkError> {
    prove_pool_innocence_inner(chain, tx, inputs, leaves, association_root, seed, true)
}

/// The recipient's check of a Proof of Innocence for `tx` on the network `chain`, against the
/// clean-deposit sets it accepts. Enforces `require_shared_root = true` AND PQ-128 suite `0x02`
/// (`Z-02`); use [`verify_pool_innocence_with_policy`] to override `require_shared_root` on
/// non-Mainnet test fixtures.
pub fn verify_pool_innocence(
    chain: &ChainDomain,
    tx: &PoolTx,
    poi: &PoolInnocence,
    accepted_roots: &[Digest],
) -> Result<(), InnocenceError> {
    verify_pool_innocence_pq128(chain, tx, poi, accepted_roots)
}

/// Suite-pinned PQ-128 (`0x02`, SHA3-384) Proof of Innocence verifier: requires every
/// `CleanOriginProof` in `poi` AND `tx`'s own spend proof to use suite `0x02`, rejecting
/// suite `0x01` downgrades.
pub fn verify_pool_innocence_pq128(
    chain: &ChainDomain,
    tx: &PoolTx,
    poi: &PoolInnocence,
    accepted_roots: &[Digest],
) -> Result<(), InnocenceError> {
    if tx.proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 {
        return Err(InnocenceError::SpendProof(VerifyError::BadStatement));
    }
    verify_pool_innocence_inner(chain, tx, poi, accepted_roots, true, true)
}

/// Same as [`verify_pool_innocence`], with explicit `require_shared_root` control (still
/// enforcing PQ-128 suite `0x02` by default, `Z-02`).
pub fn verify_pool_innocence_with_policy(
    chain: &ChainDomain,
    tx: &PoolTx,
    poi: &PoolInnocence,
    accepted_roots: &[Digest],
    require_shared_root: bool,
) -> Result<(), InnocenceError> {
    if tx.proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 {
        return Err(InnocenceError::SpendProof(VerifyError::BadStatement));
    }
    verify_pool_innocence_inner(chain, tx, poi, accepted_roots, require_shared_root, true)
}

fn verify_pool_innocence_inner(
    chain: &ChainDomain,
    tx: &PoolTx,
    poi: &PoolInnocence,
    accepted_roots: &[Digest],
    require_shared_root: bool,
    require_pq128: bool,
) -> Result<(), InnocenceError> {
    if tx.nullifiers.is_empty() || tx.legacy_sweep.is_some() {
        return Err(InnocenceError::NoShieldedInputs);
    }
    if tx.deposit.is_some() {
        return Err(InnocenceError::UnscreenedPublicDeposit);
    }
    if tx.era > MAX_NOTE_ERA {
        return Err(InnocenceError::SpendProof(VerifyError::BadStatement));
    }
    if poi.proofs.len() != tx.nullifiers.len() {
        return Err(InnocenceError::WrongProofCount);
    }
    let tx_binding = tx.tx_id(chain).0;
    let first_root = poi.proofs[0].0.association_root;
    for ((st, _), nf) in poi.proofs.iter().zip(&tx.nullifiers) {
        if st.spend_nullifier != *nf {
            return Err(InnocenceError::NullifierNotCovered);
        }
        if st.tx_binding != tx_binding {
            return Err(InnocenceError::NotThisTransaction);
        }
        if !accepted_roots.contains(&st.association_root) {
            return Err(InnocenceError::RootNotAccepted);
        }
        if require_shared_root && st.association_root != first_root {
            return Err(InnocenceError::MismatchedAssociationRoots);
        }
    }
    tx.verify_proof(chain).map_err(InnocenceError::SpendProof)?;
    for (st, pf) in &poi.proofs {
        if require_pq128 {
            verify_clean_origin_pq128(st, pf).map_err(InnocenceError::CleanOrigin)?;
        } else {
            verify_clean_origin(st, pf).map_err(InnocenceError::CleanOrigin)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod s3_05_tests {
    use super::*;
    use xcr_stark::field::Fp;

    fn sample_cm(seed: u64) -> Digest {
        [
            Fp::new(seed * 17 + 3),
            Fp::new(seed * 31 + 5),
            Fp::new(seed * 43 + 7),
            Fp::new(seed * 59 + 11),
        ]
    }

    #[test]
    fn clean_set_capacity_returns_error_without_panicking_and_rotates_cleanly() {
        assert!(CleanSet::with_depth(0).is_none());
        assert!(CleanSet::with_depth(CLEAN_SET_DEPTH + 1).is_none());

        // Depth-2 clean set holds exactly 4 leaves; adding a 5th returns Err(CleanSetFull) atomically!
        let mut set = CleanSet::with_depth(2).unwrap();
        assert_eq!(set.depth(), 2);
        assert_eq!(set.capacity(), 4);
        assert_eq!(set.clean_era(), 0);

        let batch: Vec<(Digest, u32)> = (0..4u32).map(|i| (sample_cm(u64::from(i)), i)).collect();
        assert_eq!(set.try_add_notes_in_era(0, &batch), Ok(4));
        assert!(set.is_full());
        let root_era0 = set.root();

        // Attempting to add 5th note fails closed without panic or mutation.
        assert_eq!(
            set.try_add_notes_in_era(0, &[(sample_cm(99), 99)]),
            Err(CarryError::CleanSetFull)
        );
        assert_eq!(set.len(), 4);
        assert_eq!(set.root(), root_era0);

        // Rotate clean era: era 0 root is preserved in accepted_roots(), active era resets to 1.
        let (next_era, frozen) = set.rotate_era().unwrap();
        assert_eq!(next_era, 1);
        assert_eq!(frozen, root_era0);
        assert_eq!(set.clean_era(), 1);
        assert_eq!(set.len(), 0);
        assert_eq!(set.frozen_era_roots(), &[root_era0]);
        assert_eq!(set.accepted_roots(), alloc::vec![root_era0]);

        // Adding 6 more notes with `try_add_notes_in_era_or_rotate` rolls seamlessly through era 1 -> era 2!
        let more: Vec<(Digest, u32)> = (10..16u32).map(|i| (sample_cm(u64::from(i)), i)).collect();
        assert_eq!(set.try_add_notes_in_era_or_rotate(0, &more), Ok(6));
        assert_eq!(set.clean_era(), 2);
        assert_eq!(set.len(), 2);
        assert_eq!(set.frozen_era_roots().len(), 2);
        assert!(set.accepted_roots().contains(&root_era0));
        assert!(set.accepted_roots().contains(&set.root()));
    }

    #[test]
    fn clean_set_delta_xcsd1_streams_and_rejects_tampering_atomically() {
        let mut publisher = CleanSet::for_era_depth_32();
        let mut follower = CleanSet::for_era_depth_32();
        assert_eq!(publisher.depth(), TREE_DEPTH);

        // Monolithic XCS3 snapshot rejects non-depth-48 set cleanly (guiding to XCSD1 deltas).
        assert_eq!(
            publisher.try_to_bytes(),
            Err(CleanSetDeltaError::NonMonolithicSnapshot)
        );

        let b1: Vec<(Digest, u32)> = (0..5u32).map(|i| (sample_cm(u64::from(i)), i)).collect();
        let d1 = publisher
            .try_add_notes_in_era_delta(0, &b1)
            .unwrap()
            .expect("batch 1 produces delta");
        let wire1 = d1.try_to_bytes().unwrap();
        assert_eq!(&wire1[..5], &CLEAN_SET_DELTA_MAGIC);
        let dec1 = CleanSetDelta::from_bytes(&wire1).unwrap();
        assert_eq!(dec1, d1);

        // Tampered new_root, base_root, base_leaf_count, era, depth, or trailing bytes fail closed
        // without mutating `follower`.
        let mut bad_new_root = dec1.clone();
        bad_new_root.new_root[0] += Fp::ONE;
        assert_eq!(
            follower.apply_delta(&bad_new_root),
            Err(CleanSetDeltaError::NewRootMismatch)
        );
        assert!(follower.is_empty());

        let mut bad_base_root = dec1.clone();
        bad_base_root.base_root[0] += Fp::ONE;
        assert_eq!(
            follower.apply_delta(&bad_base_root),
            Err(CleanSetDeltaError::BaseRootMismatch)
        );

        let mut bad_count = dec1.clone();
        bad_count.base_leaf_count = 1;
        assert_eq!(
            follower.apply_delta(&bad_count),
            Err(CleanSetDeltaError::BaseCountMismatch)
        );

        let mut bad_era = dec1.clone();
        bad_era.clean_era = 1;
        assert_eq!(
            follower.apply_delta(&bad_era),
            Err(CleanSetDeltaError::EraMismatch)
        );

        let mut bad_depth = dec1.clone();
        bad_depth.tree_depth = 16;
        assert_eq!(
            follower.apply_delta(&bad_depth),
            Err(CleanSetDeltaError::DepthMismatch)
        );

        let mut trailing = wire1.clone();
        trailing.push(0);
        assert_eq!(
            CleanSetDelta::from_bytes(&trailing),
            Err(CleanSetDeltaError::InvalidFormat)
        );

        // Honest application syncs follower bit-identically with publisher.
        assert_eq!(follower.apply_delta(&dec1), Ok(5));
        assert_eq!(follower.root(), publisher.root());
        assert_eq!(follower.len(), publisher.len());

        // Replaying the same delta is rejected cleanly via BaseCountMismatch.
        assert_eq!(
            follower.apply_delta(&dec1),
            Err(CleanSetDeltaError::BaseCountMismatch)
        );

        // Batch 2 streamed incrementally + catch-up `delta_since` from empty.
        let b2: Vec<(Digest, u32)> = (5..9u32).map(|i| (sample_cm(u64::from(i)), i)).collect();
        let d2 = publisher
            .try_add_notes_in_era_delta(0, &b2)
            .unwrap()
            .expect("batch 2 produces delta");
        let dec2 = CleanSetDelta::from_bytes(&d2.try_to_bytes().unwrap()).unwrap();
        assert_eq!(follower.apply_delta(&dec2), Ok(4));
        assert_eq!(follower.root(), publisher.root());
        assert_eq!(follower.roots(), publisher.roots());

        let mut late_joiner = CleanSet::for_era_depth_32();
        let catchup = publisher
            .delta_since(0, late_joiner.root())
            .expect("delta_since from empty");
        assert_eq!(late_joiner.apply_delta(&catchup), Ok(9));
        assert_eq!(late_joiner.root(), publisher.root());
        for &(cm, pos) in b1.iter().chain(&b2) {
            let expected_leaf = try_clean_leaf_in_era(&cm, 0, pos).unwrap();
            assert_eq!(
                late_joiner.leaf_index(&expected_leaf),
                publisher.leaf_index(&expected_leaf)
            );
        }
    }

    #[test]
    fn era_pool_index_resolves_unique_missing_and_ambiguous_commitments() {
        assert!(EraPoolIndex::new(MAX_NOTE_ERA + 1).is_none());
        let cm_a = sample_cm(1);
        let cm_b = sample_cm(2);
        let cm_missing = sample_cm(3);

        let mut idx = EraPoolIndex::new(0).unwrap();
        assert_eq!(idx.append(&cm_a), Ok(0));
        assert_eq!(idx.append(&cm_b), Ok(1));
        assert_eq!(idx.lookup(&cm_a), Some(EraPoolLookup::Unique(0)));
        assert_eq!(idx.lookup(&cm_b), Some(EraPoolLookup::Unique(1)));
        assert_eq!(idx.lookup(&cm_missing), None);

        // Appending duplicate commitment transitions lookup to Ambiguous.
        assert_eq!(idx.append(&cm_a), Ok(2));
        assert_eq!(idx.lookup(&cm_a), Some(EraPoolLookup::Ambiguous));
        assert_eq!(idx.lookup(&cm_b), Some(EraPoolLookup::Unique(1)));
        assert_eq!(idx.len(), 3);
    }

    #[test]
    fn md01_delta_since_emits_exact_anti_replay_deltas_and_detects_era_rotation() {
        let mut publisher = CleanSet::with_depth(3).unwrap(); // capacity = 8
        let mut follower = CleanSet::with_depth(3).unwrap();

        // Snapshot 0: 2 regular deposits (no carried nullifiers/tx_ids yet).
        let base_notes = [(sample_cm(1), 0u32), (sample_cm(2), 1u32)];
        let d0 = publisher
            .try_add_notes_in_era_delta(0, &base_notes)
            .unwrap()
            .unwrap();
        assert_eq!(follower.apply_delta(&d0), Ok(2));
        let snap0_len = follower.len() as u64;
        let snap0_root = follower.root();

        // Snapshot 1: carry-forward delta introducing nf1 & tx1 + 2 leaves.
        let leaf3 = try_clean_leaf_in_era(&sample_cm(3), 0, 2).unwrap();
        let leaf4 = try_clean_leaf_in_era(&sample_cm(4), 0, 3).unwrap();
        let nf1 = sample_cm(101);
        let tx1 = Hash32([0x11; 32]);
        let preview1 = publisher.tree.preview_root_after(&[leaf3, leaf4]).unwrap();
        let carry_d1 = CleanSetDelta {
            clean_era: 0,
            tree_depth: 3,
            base_leaf_count: snap0_len,
            base_root: snap0_root,
            added_leaves: alloc::vec![leaf3, leaf4],
            new_root: preview1,
            carried_nullifiers: alloc::vec![nf1],
            carried_tx_ids: alloc::vec![tx1],
        };
        assert_eq!(publisher.apply_delta(&carry_d1), Ok(2));
        let snap1_len = publisher.len() as u64;
        let snap1_root = publisher.root();

        // Snapshot 2: second carry-forward delta introducing nf2 & tx2 + 1 leaf.
        let leaf5 = try_clean_leaf_in_era(&sample_cm(5), 0, 4).unwrap();
        let nf2 = sample_cm(102);
        let tx2 = Hash32([0x22; 32]);
        let preview2 = publisher.tree.preview_root_after(&[leaf5]).unwrap();
        let carry_d2 = CleanSetDelta {
            clean_era: 0,
            tree_depth: 3,
            base_leaf_count: snap1_len,
            base_root: snap1_root,
            added_leaves: alloc::vec![leaf5],
            new_root: preview2,
            carried_nullifiers: alloc::vec![nf2],
            carried_tx_ids: alloc::vec![tx2],
        };
        assert_eq!(publisher.apply_delta(&carry_d2), Ok(1));

        // 1. `delta_since(snap0)` MUST emit BOTH `[nf1, nf2]` and `[tx1, tx2]`, NOT empty Vecs!
        let catchup_0_to_2 = publisher.delta_since(snap0_len, snap0_root).unwrap();
        assert_eq!(
            catchup_0_to_2.added_leaves,
            alloc::vec![leaf3, leaf4, leaf5]
        );
        assert_eq!(catchup_0_to_2.carried_nullifiers, alloc::vec![nf1, nf2]);
        assert_eq!(catchup_0_to_2.carried_tx_ids, alloc::vec![tx1, tx2]);

        // 2. `delta_since(snap1)` MUST emit ONLY `[nf2]` and `[tx2]` (exact per-snapshot delta!).
        let catchup_1_to_2 = publisher.delta_since(snap1_len, snap1_root).unwrap();
        assert_eq!(catchup_1_to_2.added_leaves, alloc::vec![leaf5]);
        assert_eq!(catchup_1_to_2.carried_nullifiers, alloc::vec![nf2]);
        assert_eq!(catchup_1_to_2.carried_tx_ids, alloc::vec![tx2]);

        // 3. Follower syncing via `delta_since(snap0)` enforces anti-replay on `nf1`!
        assert_eq!(follower.apply_delta(&catchup_0_to_2), Ok(3));
        assert_eq!(follower.root(), publisher.root());
        let replay_leaf = try_clean_leaf_in_era(&sample_cm(6), 0, 5).unwrap();
        let replay_root = follower.tree.preview_root_after(&[replay_leaf]).unwrap();
        let replay_delta = CleanSetDelta {
            clean_era: 0,
            tree_depth: 3,
            base_leaf_count: follower.len() as u64,
            base_root: follower.root(),
            added_leaves: alloc::vec![replay_leaf],
            new_root: replay_root,
            carried_nullifiers: alloc::vec![nf1], // already carried via catchup!
            carried_tx_ids: alloc::vec![Hash32([0x33; 32])],
        };
        assert_eq!(
            follower.apply_delta(&replay_delta),
            Err(CleanSetDeltaError::NullifierAlreadyCarried)
        );

        // 4. After era rotation, `delta_since` against a rotated era-0 root AND
        //    `delta_since_in_era(0, ...)` MUST return `Err(CleanSetDeltaError::EraRotated)`!
        let _ = publisher.rotate_era().unwrap();
        assert_eq!(
            publisher.delta_since(snap0_len, snap0_root),
            Err(CleanSetDeltaError::EraRotated)
        );
        assert_eq!(
            publisher.delta_since(snap1_len, snap1_root),
            Err(CleanSetDeltaError::EraRotated)
        );
        assert_eq!(
            publisher.delta_since_in_era(0, 0, NoteTree::with_depth(3).root()),
            Err(CleanSetDeltaError::EraRotated)
        );
    }

    #[test]
    fn md01_try_add_notes_in_era_or_rotate_is_atomic_on_max_era_overflow() {
        // Depth-2 clean set (capacity 4) positioned at `clean_era == MAX_NOTE_ERA` with 3 leaves
        // already present (1 free slot left). Attempting to add 2 notes triggers rotation past
        // `MAX_NOTE_ERA` and MUST fail atomically without mutating tree/leaves/roots!
        let mut set = CleanSet::with_depth(2).unwrap();
        set.clean_era = MAX_NOTE_ERA;
        let initial = [
            (sample_cm(1), 0u32),
            (sample_cm(2), 1u32),
            (sample_cm(3), 2u32),
        ];
        assert_eq!(set.try_add_notes_in_era(0, &initial), Ok(3));
        let root_before = set.root();
        let roots_before = set.roots.clone();
        let counts_before = set.root_leaf_counts.clone();
        assert_eq!(set.root_leaf_counts.last().copied(), Some(3));

        let overflow_batch = [(sample_cm(4), 3u32), (sample_cm(5), 4u32)];
        assert_eq!(
            set.try_add_notes_in_era_or_rotate(0, &overflow_batch),
            Err(CarryError::PositionOutOfRange)
        );
        // Zero partial mutation: length, root, leaves, and `last_root_count == n_leaves` intact!
        assert_eq!(set.len(), 3);
        assert_eq!(set.root(), root_before);
        assert_eq!(set.roots, roots_before);
        assert_eq!(set.root_leaf_counts, counts_before);
        assert_eq!(set.root_leaf_counts.last().copied(), Some(set.len() as u64));
        assert!(!set.contains(&sample_cm(4), 3));
    }

    #[test]
    fn cr19_innocent_payment_xpp1_roundtrip_and_strict_bounds() {
        use crate::association_set_air::CleanOriginProof;
        use crate::pool::{SpendingKey, create_note};
        use crate::pool_tx::PoolTx;
        use xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA256_V1;
        use xcr_stark::proof::{Opening, StarkProof};

        let bob = SpendingKey::from_seed(&[0x61; 32]);
        let (_, enc) = create_note(&bob.address(), 100, b"pay", &[0x62; 32]).unwrap();
        let empty_proof = StarkProof {
            trace_root: Hash32::ZERO,
            composition_root: Hash32::ZERO,
            ood_trace: Vec::new(),
            ood_trace_next: Vec::new(),
            ood_composition: Vec::new(),
            fri_roots: Vec::new(),
            fri_remainder: Vec::new(),
            pow_nonce: 0,
            trace: Opening::default(),
            composition: Opening::default(),
            fri: Vec::new(),
        };
        let tx = PoolTx {
            root: [Fp::ONE; 4],
            era: 0,
            pool_shard_id: 0,
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            asset_id: Hash32::ZERO,
            nullifiers: alloc::vec![sample_cm(77)],
            outputs: alloc::vec![enc],
            fee: 1,
            deposit: None,
            withdrawal: None,
            legacy_sweep: None,
            proof: empty_proof.clone(),
            proof_384: None,
        };
        let poi = PoolInnocence {
            proofs: alloc::vec![(
                CleanOriginStatement {
                    association_root: sample_cm(1),
                    spend_nullifier: sample_cm(77),
                    exclusion_nullifier: sample_cm(88),
                    tx_binding: [0xab; 32],
                },
                CleanOriginProof::new_sha256(32, empty_proof),
            )],
        };
        let payment = InnocentPayment { tx, poi };
        let wire = payment.try_to_bytes().expect("valid XPP1 encodes");
        assert_eq!(wire, payment.to_bytes());
        assert_eq!(&wire[..4], &INNOCENT_PAYMENT_MAGIC);
        assert_eq!(InnocentPayment::from_bytes(&wire), Some(payment));

        // Reject wrong magic, truncation, trailing bytes, oversized length, and oversized tx_len.
        let mut bad_magic = wire.clone();
        bad_magic[3] = b'2';
        assert!(InnocentPayment::from_bytes(&bad_magic).is_none());
        assert!(InnocentPayment::from_bytes(&wire[..wire.len() - 1]).is_none());
        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(InnocentPayment::from_bytes(&trailing).is_none());
        let mut bogus_len = wire;
        bogus_len[4..8].copy_from_slice(&(u32::MAX).to_le_bytes());
        assert!(InnocentPayment::from_bytes(&bogus_len).is_none());
    }

    #[test]
    fn ra1_m1_clean_set_xcs4_preserves_watermarks_and_append_order_for_delta_since() {
        let mut publisher = CleanSet::new(); // depth-48 monolithic snapshot
        let mut follower = CleanSet::new();

        // Snapshot 0: 2 regular deposits (leaves 0..2, no carried nullifiers/tx_ids yet).
        let base_notes = [(sample_cm(1), 0u32), (sample_cm(2), 1u32)];
        let d0 = publisher
            .try_add_notes_in_era_delta(0, &base_notes)
            .unwrap()
            .unwrap();
        assert_eq!(follower.apply_delta(&d0), Ok(2));
        let snap0_len = follower.len() as u64;
        let snap0_root = follower.root();

        // Snapshot 1: carry-forward delta (leaves 2..4) with `nf1 > nf2` and `tx1 > tx2`
        // lexicographically so sorting would corrupt append order!
        let leaf3 = try_clean_leaf_in_era(&sample_cm(3), 0, 2).unwrap();
        let leaf4 = try_clean_leaf_in_era(&sample_cm(4), 0, 3).unwrap();
        let nf1 = [
            Fp::new(0xFF),
            Fp::new(0x9999),
            Fp::new(0x8888),
            Fp::new(0x7777),
        ];
        let tx1 = Hash32([0xBB; 32]);
        let preview1 = publisher.tree.preview_root_after(&[leaf3, leaf4]).unwrap();
        let carry_d1 = CleanSetDelta {
            clean_era: 0,
            tree_depth: CLEAN_SET_DEPTH as u8,
            base_leaf_count: snap0_len,
            base_root: snap0_root,
            added_leaves: alloc::vec![leaf3, leaf4],
            new_root: preview1,
            carried_nullifiers: alloc::vec![nf1],
            carried_tx_ids: alloc::vec![tx1],
        };
        assert_eq!(publisher.apply_delta(&carry_d1), Ok(2));
        assert_eq!(follower.apply_delta(&carry_d1), Ok(2));
        assert_eq!(follower.len(), 4);

        // Snapshot 2: second carry-forward delta (leaf 4) with `nf2 < nf1` and `tx2 < tx1`.
        let leaf5 = try_clean_leaf_in_era(&sample_cm(5), 0, 4).unwrap();
        let nf2 = [
            Fp::new(0x01),
            Fp::new(0x0001),
            Fp::new(0x0002),
            Fp::new(0x0003),
        ];
        let tx2 = Hash32([0x11; 32]);
        assert!(digest_bytes(&nf2) < digest_bytes(&nf1));
        assert!(tx2 < tx1);
        let preview2 = publisher.tree.preview_root_after(&[leaf5]).unwrap();
        let carry_d2 = CleanSetDelta {
            clean_era: 0,
            tree_depth: CLEAN_SET_DEPTH as u8,
            base_leaf_count: 4,
            base_root: preview1,
            added_leaves: alloc::vec![leaf5],
            new_root: preview2,
            carried_nullifiers: alloc::vec![nf2],
            carried_tx_ids: alloc::vec![tx2],
        };
        assert_eq!(publisher.apply_delta(&carry_d2), Ok(1));

        // Persist & reload publisher via XCS4 (`to_bytes` / `from_bytes`).
        let wire = publisher.try_to_bytes().expect("valid XCS4 encodes");
        assert_eq!(&wire[..4], b"XCS4");
        let restored = CleanSet::from_bytes(&wire).expect("valid XCS4 decodes");
        assert_eq!(restored.roots(), publisher.roots());
        assert_eq!(restored.roots().len(), 3);

        // `delta_since(4, roots[1])` after restart MUST emit ONLY `[nf2]` and `[tx2]`, and
        // follower already holding `nf1`/`tx1` at snapshot 1 MUST apply it cleanly!
        let delta_1_to_2 = restored.delta_since(4, restored.roots()[1]).unwrap();
        assert_eq!(delta_1_to_2.added_leaves, alloc::vec![leaf5]);
        assert_eq!(delta_1_to_2.carried_nullifiers, alloc::vec![nf2]);
        assert_eq!(delta_1_to_2.carried_tx_ids, alloc::vec![tx2]);
        assert_eq!(follower.apply_delta(&delta_1_to_2), Ok(1));
        assert_eq!(follower.root(), restored.root());

        // `delta_since(2, roots[0])` after restart MUST preserve exact append order `[nf1, nf2]`!
        let delta_0_to_2 = restored.delta_since(2, restored.roots()[0]).unwrap();
        assert_eq!(delta_0_to_2.carried_nullifiers, alloc::vec![nf1, nf2]);
        assert_eq!(delta_0_to_2.carried_tx_ids, alloc::vec![tx1, tx2]);

        // Legacy XCS3 magic and corrupted/non-monotonic watermarks MUST be rejected.
        let mut bad_magic = wire.clone();
        bad_magic[3] = b'3';
        assert!(CleanSet::from_bytes(&bad_magic).is_none());

        // Tamper watermark of roots[1] nf_count to 2 while roots[2] nf_count is 2, then tamper
        // roots[2] nf_count down to 0 (non-monotonic!).
        let mut non_mono = wire.clone();
        let last_nf_offset = non_mono.len() - 16;
        non_mono[last_nf_offset..last_nf_offset + 8].copy_from_slice(&0u64.to_le_bytes());
        assert!(CleanSet::from_bytes(&non_mono).is_none());

        // Out-of-bounds era_base_nf (> n_nfs) rejected.
        let mut bad_base = wire;
        let base_offset = bad_base.len() - (16 + 3 * 16);
        bad_base[base_offset..base_offset + 8].copy_from_slice(&99u64.to_le_bytes());
        assert!(CleanSet::from_bytes(&bad_base).is_none());
    }

    #[test]
    fn ra1_l2_innocent_payment_try_to_bytes_mirrors_from_bytes_guards() {
        use crate::association_set_air::CleanOriginProof;
        use crate::pool::{SpendingKey, create_note};
        use crate::pool_tx::PoolTx;
        use xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA256_V1;
        use xcr_stark::proof::{Opening, StarkProof};

        let bob = SpendingKey::from_seed(&[0x71; 32]);
        let (_, enc) = create_note(&bob.address(), 100, b"pay", &[0x72; 32]).unwrap();
        let empty_proof = StarkProof {
            trace_root: Hash32::ZERO,
            composition_root: Hash32::ZERO,
            ood_trace: Vec::new(),
            ood_trace_next: Vec::new(),
            ood_composition: Vec::new(),
            fri_roots: Vec::new(),
            fri_remainder: Vec::new(),
            pow_nonce: 0,
            trace: Opening::default(),
            composition: Opening::default(),
            fri: Vec::new(),
        };
        let tx = PoolTx {
            root: [Fp::ONE; 4],
            era: 0,
            pool_shard_id: 0,
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            asset_id: Hash32::ZERO,
            nullifiers: alloc::vec![sample_cm(77)],
            outputs: alloc::vec![enc],
            fee: 1,
            deposit: None,
            withdrawal: None,
            legacy_sweep: None,
            proof: empty_proof.clone(),
            proof_384: None,
        };
        let valid_entry = (
            CleanOriginStatement {
                association_root: sample_cm(1),
                spend_nullifier: sample_cm(77),
                exclusion_nullifier: sample_cm(88),
                tx_binding: [0xab; 32],
            },
            CleanOriginProof::new_sha256(32, empty_proof),
        );
        let base = InnocentPayment {
            tx,
            poi: PoolInnocence {
                proofs: alloc::vec![valid_entry.clone()],
            },
        };
        assert!(base.try_to_bytes().is_some());

        // 0 proofs rejected (matches `PoolInnocence::from_bytes`).
        let mut empty_poi = base.clone();
        empty_poi.poi.proofs.clear();
        assert!(empty_poi.poi.try_to_bytes().is_none());
        assert!(empty_poi.try_to_bytes().is_none());

        // > MAX_POI_INPUTS (3 proofs) rejected.
        let mut too_many = base.clone();
        too_many.poi.proofs = alloc::vec![valid_entry.clone(), valid_entry.clone(), valid_entry];
        assert!(too_many.poi.try_to_bytes().is_none());
        assert!(too_many.try_to_bytes().is_none());

        // Invalid tree_depth (0, MAX_CLEAN_ASSOC_DEPTH + 1, and high-bit 0x80) rejected.
        for bad_depth in [0u8, (MAX_CLEAN_ASSOC_DEPTH as u8) + 1, 0x80] {
            let mut bad = base.clone();
            bad.poi.proofs[0].1.tree_depth = bad_depth;
            assert!(
                bad.poi.try_to_bytes().is_none(),
                "tree_depth={bad_depth} must be rejected by PoolInnocence::try_to_bytes"
            );
            assert!(
                bad.try_to_bytes().is_none(),
                "tree_depth={bad_depth} must be rejected by InnocentPayment::try_to_bytes"
            );
        }
    }
}
