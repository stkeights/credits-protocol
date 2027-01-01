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

//! Append-only note tree, frontier, and multi-era forest.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
#[cfg(feature = "std")]
use std::sync::OnceLock;

use xcr_crypto::domain_hash;
use xcr_primitives::Hash32;

use xcr_stark::field::Fp;
use xcr_stark::rpo::{self, Digest};

use super::notes::{digest_bytes, digest_from_bytes};

/// Default nullifier compaction grace window: 25 years at 1-minute epochs (`25 * 365 * 24 * 60`).
pub const DEFAULT_ERA_COMPACTION_GRACE_EPOCHS: u64 = 13_140_000;

/// Domain tag committing a [`RetiredEraArchiveRoot`] over all four fields (`#15a`).
pub const RETIRED_ERA_ARCHIVE_DOMAIN: &str = "XCR.POOL.RETIRED_ERA_ARCHIVE.V1";

/// Encoded byte length of a [`RetiredEraArchiveRoot`] (`4 + 32 + 8 + 32 = 76`).
pub const RETIRED_ERA_ARCHIVE_ROOT_BYTES: usize = 76;

/// The last note-tree era ([`MultiEraNoteForest`]). `NF_DOMAIN + global_position` must stay below
/// the field modulus `p = 2^64 - 2^32 + 1` so that no two positions share a nullifier domain:
/// `(era + 1) * 2^32 + (2^32 - 1) < p` holds exactly while `era <= 2^32 - 3`.
pub const MAX_NOTE_ERA: u32 = u32::MAX - 2;

/// Depth of the shielded-pool note tree per era: room for `2^32` notes.
pub const TREE_DEPTH: usize = 32;

/// Depth of the wide clean-origin association set tree (`2^48 ≈ 2.81 × 10^14` leaves — 385+ years
/// at 1B users × 2 notes/day without rollover).
pub const CLEAN_SET_DEPTH: usize = 48;

/// Maximum depth supported by [`NoteTree::with_depth`] (fits cleanly inside Goldilocks `p`).
pub const MAX_NOTE_TREE_DEPTH: usize = 60;

/// Error returned when inserting into a [`NoteTree`] that has reached its `2^depth` capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteTreeError {
    TreeFull { depth: usize, capacity: u64 },
}

impl core::fmt::Display for NoteTreeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TreeFull { depth, capacity } => {
                write!(
                    f,
                    "note tree of depth {depth} is full (capacity {capacity})"
                )
            }
        }
    }
}

/// How a node keys a valid anchor (a note-tree root) of era `era`: the root's bytes in era 0, as
/// before eras existed, and the root tagged with its era in any later era. A transaction states
/// its anchor's era, and the anchor is found only under that era's key, so a transaction can't
/// spend against a root while claiming another era's nullifier domains.
pub fn anchor_key(era: u32, root: &Digest) -> xcr_primitives::Hash32 {
    if era == 0 {
        xcr_primitives::Hash32::from_bytes(digest_bytes(root))
    } else {
        domain_hash(
            "XCR.POOL.ERA_ANCHOR.V1",
            &[&era.to_le_bytes(), &digest_bytes(root)],
        )
    }
}

/// The pool's append-only note tree (RPO, depth [`TREE_DEPTH`]); empty leaves are zero.
///
/// The interior nodes are cached, and only the part above newly appended leaves is
/// recomputed: building the tree for `n` notes costs about `n` hashes once, an append costs
/// `TREE_DEPTH`, and roots and paths are free. It used to rebuild every level for each root or
/// path, 246 ms at 10,000 notes, several times per spend
/// (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.3).
///
/// # Examples
///
/// ```
/// use xcr_stark::field::Fp;
/// use xcr_stark_circuits::pool::{NoteTree, root_from_path};
///
/// let mut tree = NoteTree::try_with_depth(4).unwrap();
/// let cm = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
/// let pos = tree.append(cm).unwrap();
/// let path = tree.path(pos).unwrap();
/// assert_eq!(root_from_path(&cm, pos as u32, &path), tree.root());
/// ```
#[derive(Clone)]
pub struct NoteTree {
    depth: usize,
    leaves: Vec<Digest>,
    /// Levels 1..=`depth` (index 0 holds level 1), valid for the first `.1` leaves.
    cache: RefCell<(Vec<Vec<Digest>>, usize)>,
}

impl Default for NoteTree {
    fn default() -> Self {
        Self::new()
    }
}

impl NoteTree {
    /// Creates an empty note tree of the default pool-era depth ([`TREE_DEPTH`] = 32).
    pub fn new() -> Self {
        Self::with_depth(TREE_DEPTH)
    }

    /// Fallible constructor returning `None` if `depth == 0` or `depth > MAX_NOTE_TREE_DEPTH`.
    pub fn try_with_depth(depth: usize) -> Option<Self> {
        if !(1..=MAX_NOTE_TREE_DEPTH).contains(&depth) {
            return None;
        }
        Some(Self {
            depth,
            leaves: Vec::new(),
            cache: RefCell::new((Vec::new(), 0)),
        })
    }

    /// Creates an empty note tree with explicit `depth` in `1..=MAX_NOTE_TREE_DEPTH`.
    ///
    /// # Panics
    /// Panics if `depth == 0` or `depth > MAX_NOTE_TREE_DEPTH`.
    pub fn with_depth(depth: usize) -> Self {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_with_depth.
        Self::try_with_depth(depth).expect("note tree depth must be in 1..=MAX_NOTE_TREE_DEPTH")
    }

    #[inline]
    pub fn depth(&self) -> usize {
        self.depth
    }

    #[inline]
    pub fn capacity(&self) -> u64 {
        1u64 << self.depth
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// The leaf at `position`, if there is one.
    pub fn leaf(&self, position: u64) -> Option<Digest> {
        let idx = usize::try_from(position).ok()?;
        self.leaves.get(idx).copied()
    }

    /// Appends a commitment and returns its checked 64-bit position, or
    /// [`NoteTreeError::TreeFull`] if the tree has reached `2^depth` leaves (never silently
    /// truncating or wrapping at `2^32`).
    pub fn append(&mut self, cm: Digest) -> Result<u64, NoteTreeError> {
        let cap = self.capacity();
        let len = self.leaves.len() as u64;
        if len >= cap {
            return Err(NoteTreeError::TreeFull {
                depth: self.depth,
                capacity: cap,
            });
        }
        self.leaves.push(cm);
        Ok(len)
    }

    fn compute_empty_roots() -> Vec<Digest> {
        let mut e = vec![[Fp::ZERO; 4]];
        for i in 0..MAX_NOTE_TREE_DEPTH {
            e.push(rpo::merge(&e[i], &e[i]));
        }
        e
    }

    #[cfg(feature = "std")]
    pub(crate) fn empty_roots() -> &'static [Digest] {
        static EMPTY: OnceLock<Vec<Digest>> = OnceLock::new();
        EMPTY.get_or_init(Self::compute_empty_roots)
    }

    #[cfg(not(feature = "std"))]
    pub(crate) fn empty_roots() -> Vec<Digest> {
        Self::compute_empty_roots()
    }

    /// Brings the cached levels up to date with the leaves, recomputing only the nodes above
    /// leaves appended since the last refresh.
    fn refresh(&self) {
        let mut cache = self.cache.borrow_mut();
        let (levels, upto) = &mut *cache;
        if *upto == self.leaves.len() && levels.len() == self.depth {
            return;
        }
        levels.resize(self.depth, Vec::new());
        let empty = Self::empty_roots();
        let mut first_changed = *upto;
        for d in 0..self.depth {
            let (below, here) = levels.split_at_mut(d);
            let child: &[Digest] = if d == 0 { &self.leaves } else { &below[d - 1] };
            let parent = &mut here[0];
            let start = first_changed / 2;
            parent.truncate(start);
            for j in start..child.len().div_ceil(2) {
                parent.push(rpo::merge(
                    &child[2 * j],
                    child.get(2 * j + 1).unwrap_or(&empty[d]),
                ));
            }
            first_changed = start;
        }
        *upto = self.leaves.len();
    }

    pub fn root(&self) -> Digest {
        self.refresh();
        self.cache.borrow().0[self.depth - 1]
            .first()
            .copied()
            .unwrap_or(Self::empty_roots()[self.depth])
    }

    /// Computes the exact Merkle root that would result from appending `extra_leaves` to this
    /// tree without mutating `self` or cloning the leaf vector (`O(extra_leaves.len() * depth)`).
    pub fn preview_root_after(&self, extra_leaves: &[Digest]) -> Result<Digest, NoteTreeError> {
        let base_len = self.leaves.len() as u64;
        let extra_len = extra_leaves.len() as u64;
        let cap = self.capacity();
        let total_len = base_len
            .checked_add(extra_len)
            .ok_or(NoteTreeError::TreeFull {
                depth: self.depth,
                capacity: cap,
            })?;
        if total_len > cap {
            return Err(NoteTreeError::TreeFull {
                depth: self.depth,
                capacity: cap,
            });
        }
        if extra_leaves.is_empty() {
            return Ok(self.root());
        }
        self.refresh();
        let cache = self.cache.borrow();
        let mut filled = vec![[Fp::ZERO; 4]; self.depth];
        for (d, slot) in filled.iter_mut().enumerate() {
            if (base_len >> d) & 1 == 1 {
                let idx = ((base_len >> d) - 1) as usize;
                let level: &[Digest] = if d == 0 {
                    &self.leaves
                } else {
                    &cache.0[d - 1]
                };
                *slot = level[idx];
            }
        }
        drop(cache);

        let mut len = base_len;
        let mut full_root: Option<Digest> = None;
        for &leaf in extra_leaves {
            let mut node = leaf;
            let mut idx = len;
            let mut placed = false;
            for slot in filled.iter_mut() {
                if idx & 1 == 0 {
                    *slot = node;
                    placed = true;
                    break;
                }
                node = rpo::merge(slot, &node);
                idx >>= 1;
            }
            len += 1;
            if !placed {
                full_root = Some(node);
            }
        }
        if let Some(root) = full_root {
            return Ok(root);
        }
        let empty = Self::empty_roots();
        let mut node = empty[0];
        for (d, e) in empty.iter().enumerate().take(self.depth) {
            node = if (len >> d) & 1 == 1 {
                rpo::merge(&filled[d], &node)
            } else {
                rpo::merge(&node, e)
            };
        }
        Ok(node)
    }

    /// The sibling at every level for the leaf at `position`.
    pub fn path(&self, position: u64) -> Option<Vec<Digest>> {
        let p = usize::try_from(position).ok()?;
        if p >= self.leaves.len() {
            return None;
        }
        self.refresh();
        let cache = self.cache.borrow();
        let empty = Self::empty_roots();
        Some(
            (0..self.depth)
                .map(|d| {
                    let level: &[Digest] = if d == 0 {
                        &self.leaves
                    } else {
                        &cache.0[d - 1]
                    };
                    *level.get((p >> d) ^ 1).unwrap_or(&empty[d])
                })
                .collect(),
        )
    }
}

/// Recomputes the root from a leaf, its 32-bit position and its path.
pub fn root_from_path(leaf: &Digest, position: u32, path: &[Digest]) -> Digest {
    root_from_path_u64(leaf, u64::from(position), path)
}

/// Recomputes the root from a leaf, its 64-bit position and its path (supports depths up to 64).
pub fn root_from_path_u64(leaf: &Digest, position: u64, path: &[Digest]) -> Digest {
    path.iter().enumerate().fold(*leaf, |node, (d, sib)| {
        if d < 64 && (position >> d) & 1 == 1 {
            rpo::merge(sib, &node)
        } else {
            rpo::merge(&node, sib)
        }
    })
}

/// The note tree as a node keeps it: the leaf count and the last complete left node at each
/// level, so appending and computing the root are `O(depth)` however many notes exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteFrontier {
    len: u64,
    filled: [Digest; TREE_DEPTH],
}

impl Default for NoteFrontier {
    fn default() -> Self {
        Self {
            len: 0,
            filled: [[Fp::ZERO; 4]; TREE_DEPTH],
        }
    }
}

impl NoteFrontier {
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends a leaf and returns its position, or `None` when the tree is full.
    pub fn append(&mut self, leaf: Digest) -> Option<u32> {
        let pos = u32::try_from(self.len).ok()?;
        let mut node = leaf;
        let mut idx = self.len;
        for filled in self.filled.iter_mut() {
            if idx & 1 == 0 {
                *filled = node;
                self.len += 1;
                return Some(pos);
            }
            node = rpo::merge(filled, &node);
            idx >>= 1;
        }
        // All `TREE_DEPTH` bits of `pos` were 1 (`pos == u32::MAX`), so `node` is the full-tree
        // root of all `2^TREE_DEPTH` leaves. Persist it in `filled[0]` and zero `filled[1..]`
        // so `root()`, `to_bytes()`, and `from_bytes()` preserve it across era rollover.
        self.filled = [[Fp::ZERO; 4]; TREE_DEPTH];
        self.filled[0] = node;
        self.len += 1;
        Some(pos)
    }

    /// Appends a leaf and returns its in-era position as `u64`, or `None` when the era tree is full.
    #[inline]
    pub fn append_u64(&mut self, leaf: Digest) -> Option<u64> {
        self.append(leaf).map(u64::from)
    }

    /// `len (8) ‖ 32 x 32-byte filled nodes` (when `len == 1 << TREE_DEPTH`, `filled[0]` holds
    /// the full-tree root and `filled[1..]` are zero).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.len.to_le_bytes().to_vec();
        self.filled
            .iter()
            .for_each(|d| out.extend_from_slice(&digest_bytes(d)));
        out
    }

    /// Parses a frontier; empty input is the empty tree.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::default());
        }
        if bytes.len() != 8 + 32 * TREE_DEPTH {
            return None;
        }
        let len = u64::from_le_bytes(bytes[..8].try_into().ok()?);
        if len > (1u64 << TREE_DEPTH) {
            return None;
        }
        let mut filled = [[Fp::ZERO; 4]; TREE_DEPTH];
        for (f, c) in filled.iter_mut().zip(bytes[8..].as_chunks::<32>().0) {
            *f = digest_from_bytes(c)?;
        }
        if len == (1u64 << TREE_DEPTH) && filled[1..].iter().any(|d| *d != [Fp::ZERO; 4]) {
            return None;
        }
        Some(Self { len, filled })
    }

    pub fn root(&self) -> Digest {
        if self.len == (1u64 << TREE_DEPTH) {
            return self.filled[0];
        }
        let empty = NoteTree::empty_roots();
        let mut node = empty[0];
        for (d, e) in empty.iter().enumerate().take(TREE_DEPTH) {
            node = if (self.len >> d) & 1 == 1 {
                rpo::merge(&self.filled[d], &node)
            } else {
                rpo::merge(&node, e)
            };
        }
        node
    }
}

/// Policy governing when a closed historical note-tree era's nullifier set may be compacted into a
/// [`RetiredEraArchiveRoot`] (`#15a`).
///
/// The default grace period is 25 years (`13_140_000` one-minute epochs); callers and tests may
/// configure shorter windows explicitly via [`EraCompactionPolicy::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EraCompactionPolicy {
    pub grace_epochs: u64,
}

impl Default for EraCompactionPolicy {
    fn default() -> Self {
        Self {
            grace_epochs: DEFAULT_ERA_COMPACTION_GRACE_EPOCHS,
        }
    }
}

impl EraCompactionPolicy {
    #[inline]
    pub const fn new(grace_epochs: u64) -> Self {
        Self { grace_epochs }
    }
}

/// Canonical archive commitment for a retired note-tree era whose active nullifier set has been
/// compacted after [`EraCompactionPolicy::grace_epochs`] (`#15a`).
///
/// Unspent notes from the retired era remain spendable via inclusion proofs against
/// `unspent_archive_root`, while full nodes can prune the retired era's spent nullifier table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredEraArchiveRoot {
    pub era: u32,
    pub frozen_note_root: Hash32,
    pub retired_at_epoch: u64,
    pub unspent_archive_root: Hash32,
}

impl RetiredEraArchiveRoot {
    /// Canonical 32-byte digest committing to all four fields (`era`, `frozen_note_root`,
    /// `retired_at_epoch`, `unspent_archive_root`) under [`RETIRED_ERA_ARCHIVE_DOMAIN`].
    pub fn commitment(&self) -> Hash32 {
        domain_hash(
            RETIRED_ERA_ARCHIVE_DOMAIN,
            &[
                &self.era.to_le_bytes(),
                self.frozen_note_root.as_bytes(),
                &self.retired_at_epoch.to_le_bytes(),
                self.unspent_archive_root.as_bytes(),
            ],
        )
    }

    /// Canonical 76-byte encoding:
    /// `era (4 LE) || frozen_note_root (32) || retired_at_epoch (8 LE) || unspent_archive_root (32)`.
    pub fn to_bytes(&self) -> [u8; RETIRED_ERA_ARCHIVE_ROOT_BYTES] {
        let mut out = [0u8; RETIRED_ERA_ARCHIVE_ROOT_BYTES];
        out[0..4].copy_from_slice(&self.era.to_le_bytes());
        out[4..36].copy_from_slice(self.frozen_note_root.as_bytes());
        out[36..44].copy_from_slice(&self.retired_at_epoch.to_le_bytes());
        out[44..76].copy_from_slice(self.unspent_archive_root.as_bytes());
        out
    }

    /// Decodes a canonical 76-byte [`RetiredEraArchiveRoot`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RETIRED_ERA_ARCHIVE_ROOT_BYTES {
            return None;
        }
        let era = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        if era > MAX_NOTE_ERA {
            return None;
        }
        let frozen_note_root = Hash32::from_bytes(bytes[4..36].try_into().ok()?);
        let retired_at_epoch = u64::from_le_bytes(bytes[36..44].try_into().ok()?);
        let unspent_archive_root = Hash32::from_bytes(bytes[44..76].try_into().ok()?);
        Some(Self {
            era,
            frozen_note_root,
            retired_at_epoch,
            unspent_archive_root,
        })
    }
}

/// Multi-era shielded note forest (`docs/LONG_TERM_SUSTAINABILITY.md` #17): automatically freezes
/// full `2^32`-note `NoteFrontier` eras into `frozen_era_roots` and rolls seamlessly into
/// `active_era + 1`, expanding lifetime shielded capacity from `4.29B` notes to about
/// `1.84 x 10^19` notes (eras `0..=MAX_NOTE_ERA`). A note's nullifier and clean-set leaf are
/// scoped by its [`super::notes::global_position`], so the same commitment at the same index in two eras is two
/// different notes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiEraNoteForest {
    pub active_era: u32,
    pub frozen_era_roots: Vec<Digest>,
    pub active_frontier: NoteFrontier,
    /// Closing epoch recorded for each frozen historical era (`era < active_era`), used to enforce
    /// [`EraCompactionPolicy::grace_epochs`] before nullifier compaction (`#15a`).
    pub frozen_era_closed_epochs: BTreeMap<u32, u64>,
}

impl MultiEraNoteForest {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `leaf` into the active `NoteFrontier`, rolling into `active_era + 1` if full.
    /// Returns `(era_id, position_in_era)`.
    pub fn append(&mut self, leaf: Digest) -> Option<(u32, u32)> {
        if let Some(pos) = self.active_frontier.append(leaf) {
            return Some((self.active_era, pos));
        }
        let next_era = self
            .active_era
            .checked_add(1)
            .filter(|e| *e <= MAX_NOTE_ERA)?;
        self.frozen_era_roots.push(self.active_frontier.root());
        self.active_era = next_era;
        self.active_frontier = NoteFrontier::default();
        let pos = self.active_frontier.append(leaf)?;
        Some((self.active_era, pos))
    }

    /// Appends `leaf` into the active `NoteFrontier`, recording `epoch` in
    /// [`Self::frozen_era_closed_epochs`] if the append triggers an era rollover.
    pub fn append_at_epoch(&mut self, leaf: Digest, epoch: u64) -> Option<(u32, u32)> {
        if let Some(pos) = self.active_frontier.append(leaf) {
            return Some((self.active_era, pos));
        }
        let closing_era = self.active_era;
        let next_era = closing_era.checked_add(1).filter(|e| *e <= MAX_NOTE_ERA)?;
        self.frozen_era_roots.push(self.active_frontier.root());
        self.frozen_era_closed_epochs.insert(closing_era, epoch);
        self.active_era = next_era;
        self.active_frontier = NoteFrontier::default();
        let pos = self.active_frontier.append(leaf)?;
        Some((self.active_era, pos))
    }

    /// Appends `leaf` and returns its 64-bit [`super::notes::global_position`], rolling into
    /// `active_era + 1` transparently once an era fills (`> u32::MAX` notes supported natively).
    pub fn append_global(&mut self, leaf: Digest) -> Option<u64> {
        let (era, local_pos) = self.append(leaf)?;
        Some(super::notes::global_position(era, local_pos))
    }

    /// Appends `leaf` at `epoch` and returns its 64-bit global position, recording the closing
    /// epoch in [`Self::frozen_era_closed_epochs`] if an era rollover occurs.
    pub fn append_global_at_epoch(&mut self, leaf: Digest, epoch: u64) -> Option<u64> {
        let (era, local_pos) = self.append_at_epoch(leaf, epoch)?;
        Some(super::notes::global_position(era, local_pos))
    }

    /// Total note count across all full historical eras and the active era (`u64`, no `u32` cap).
    #[inline]
    pub fn total_notes(&self) -> u64 {
        (u64::from(self.active_era) << TREE_DEPTH).saturating_add(self.active_frontier.len())
    }

    /// Force-rolls the current era into `frozen_era_roots` (for epoch-scheduled era transitions).
    /// The node never does this: it rolls only when an era is full, which keeps a note's
    /// [`super::notes::global_position`] equal to its index in the pool's note list.
    pub fn rollover_era(&mut self) -> Option<(u32, Digest)> {
        let next_era = self
            .active_era
            .checked_add(1)
            .filter(|e| *e <= MAX_NOTE_ERA)?;
        let frozen_root = self.active_frontier.root();
        self.frozen_era_roots.push(frozen_root);
        self.active_era = next_era;
        self.active_frontier = NoteFrontier::default();
        Some((next_era, frozen_root))
    }

    /// Force-rolls the current era into `frozen_era_roots` and records `epoch` as the closed
    /// era's closing epoch for [`Self::can_compact_era_nullifiers`].
    pub fn rollover_era_at_epoch(&mut self, epoch: u64) -> Option<(u32, Digest)> {
        let closing_era = self.active_era;
        let (next_era, frozen_root) = self.rollover_era()?;
        self.frozen_era_closed_epochs.insert(closing_era, epoch);
        Some((next_era, frozen_root))
    }

    /// Records `closed_at_epoch` for an already-closed historical era (`era < active_era`).
    /// Returns `false` if `era >= active_era`.
    pub fn record_era_closed_epoch(&mut self, era: u32, closed_at_epoch: u64) -> bool {
        if era >= self.active_era {
            return false;
        }
        self.frozen_era_closed_epochs.insert(era, closed_at_epoch);
        true
    }

    /// Returns `true` iff `era` is a **closed** historical era (`era < self.active_era`) whose
    /// closing epoch is recorded and at least `policy.grace_epochs` have elapsed by `current_epoch`.
    ///
    /// Active eras (`era == active_era`), future eras (`era > active_era`), eras without a known
    /// closing epoch, and overflowing grace windows always return `false` (fail-closed).
    pub fn can_compact_era_nullifiers(
        &self,
        era: u32,
        current_epoch: u64,
        policy: EraCompactionPolicy,
    ) -> bool {
        if era >= self.active_era {
            return false;
        }
        let Some(&closed_at_epoch) = self.frozen_era_closed_epochs.get(&era) else {
            return false;
        };
        let Some(eligible_epoch) = closed_at_epoch.checked_add(policy.grace_epochs) else {
            return false;
        };
        current_epoch >= eligible_epoch
    }

    /// Constructs a [`RetiredEraArchiveRoot`] for `era` at `current_epoch` iff
    /// [`Self::can_compact_era_nullifiers`] permits compaction and `era`'s frozen root is stored.
    pub fn retire_era_archive_root(
        &self,
        era: u32,
        current_epoch: u64,
        policy: EraCompactionPolicy,
        unspent_archive_root: Hash32,
    ) -> Option<RetiredEraArchiveRoot> {
        if !self.can_compact_era_nullifiers(era, current_epoch, policy) {
            return None;
        }
        let frozen_digest = self.frozen_era_roots.get(era as usize)?;
        Some(RetiredEraArchiveRoot {
            era,
            frozen_note_root: Hash32::from_bytes(digest_bytes(frozen_digest)),
            retired_at_epoch: current_epoch,
            unspent_archive_root,
        })
    }

    /// Returns `true` if `candidate_root` matches either the active era root or any frozen historical era root.
    pub fn accepts_root(&self, candidate_root: &Digest) -> bool {
        &self.active_frontier.root() == candidate_root
            || self.frozen_era_roots.iter().any(|r| r == candidate_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_tree_matches_a_fresh_build_after_every_append() {
        let mut grown = NoteTree::new();
        for i in 0..70u64 {
            grown
                .append([Fp::new(i * 7 + 1), Fp::new(i), Fp::ONE, Fp::ZERO])
                .unwrap();
            if i % 3 == 0 || i == 69 {
                let mut fresh = NoteTree::new();
                for leaf in &grown.leaves {
                    fresh.append(*leaf).unwrap();
                }
                assert_eq!(grown.root(), fresh.root(), "after {} leaves", i + 1);
                for p in [0, i as u32 / 2, i as u32] {
                    assert_eq!(grown.path(u64::from(p)), fresh.path(u64::from(p)));
                    let path = grown.path(u64::from(p)).unwrap();
                    assert_eq!(
                        root_from_path(&grown.leaves[p as usize], p, &path),
                        grown.root()
                    );
                }
            }
        }
        // A clone keeps its own cache.
        let copy = grown.clone();
        grown.append([Fp::new(999); 4]).unwrap();
        assert_ne!(copy.root(), grown.root());
    }

    #[test]
    fn full_tree_era_rollover_preserves_real_root_in_frozen_era_roots() {
        // Construct a depth-32 frontier holding 2^32 - 1 identical leaves `L`:
        // every level `d` has complete left subtree digest `uniform[d]` of `2^d` copies of `L`.
        let leaf = [Fp::new(7), Fp::new(11), Fp::new(13), Fp::new(17)];
        let mut uniform = [[Fp::ZERO; 4]; TREE_DEPTH];
        uniform[0] = leaf;
        for d in 1..TREE_DEPTH {
            uniform[d] = rpo::merge(&uniform[d - 1], &uniform[d - 1]);
        }

        let frontier = NoteFrontier {
            len: (1u64 << TREE_DEPTH) - 1,
            filled: uniform,
        };
        let empty_tree_root = NoteTree::new().root();
        // Before the 2^32-th leaf, position `u32::MAX` is still empty (`[0; 4]`).
        assert_eq!(
            frontier.root(),
            root_from_path(&[Fp::ZERO; 4], u32::MAX, &uniform)
        );

        let mut forest = MultiEraNoteForest {
            active_era: 0,
            frozen_era_roots: Vec::new(),
            active_frontier: frontier,
            frozen_era_closed_epochs: BTreeMap::new(),
        };

        // Append the 2^32-th leaf (index `u32::MAX`) to fill era 0 completely.
        let last_leaf = [Fp::new(99), Fp::new(100), Fp::new(101), Fp::new(102)];
        let expected_full_root = root_from_path(&last_leaf, u32::MAX, &uniform);
        assert_ne!(expected_full_root, empty_tree_root);

        assert_eq!(forest.append(last_leaf), Some((0, u32::MAX)));
        assert_eq!(forest.active_era, 0);
        assert_eq!(forest.active_frontier.len(), 1u64 << TREE_DEPTH);
        assert_eq!(forest.active_frontier.root(), expected_full_root);
        assert_ne!(forest.active_frontier.root(), empty_tree_root);

        // Full frontier must round-trip through `to_bytes` / `from_bytes` preserving `full_root`.
        let encoded = forest.active_frontier.to_bytes();
        let decoded = NoteFrontier::from_bytes(&encoded).expect("full frontier decodes");
        assert_eq!(decoded, forest.active_frontier);
        assert_eq!(decoded.root(), expected_full_root);

        // Next append rolls over to era 1 and freezes the real era-0 full-tree root.
        let era1_leaf = [Fp::new(201), Fp::new(202), Fp::new(203), Fp::new(204)];
        assert_eq!(forest.append(era1_leaf), Some((1, 0)));
        assert_eq!(forest.active_era, 1);
        assert_eq!(forest.frozen_era_roots, vec![expected_full_root]);
        assert!(forest.accepts_root(&expected_full_root));
        assert!(!forest.accepts_root(&empty_tree_root));
        assert!(forest.accepts_root(&forest.active_frontier.root()));
    }

    #[test]
    fn rolling_era_nullifier_compaction_enforces_active_era_and_grace_window_and_binds_all_fields()
    {
        let default_policy = EraCompactionPolicy::default();
        assert_eq!(default_policy.grace_epochs, 13_140_000);
        assert_eq!(
            default_policy.grace_epochs,
            DEFAULT_ERA_COMPACTION_GRACE_EPOCHS
        );

        let mut forest = MultiEraNoteForest::new();
        forest.append([Fp::new(10); 4]).unwrap();

        // Active era (era 0) can NEVER be compacted, even with grace_epochs == 0 at u64::MAX.
        assert!(!forest.can_compact_era_nullifiers(0, u64::MAX, EraCompactionPolicy::new(0)));
        assert!(!forest.can_compact_era_nullifiers(0, u64::MAX, default_policy));
        // Future eras (> active_era) can never be compacted either.
        assert!(!forest.can_compact_era_nullifiers(1, u64::MAX, EraCompactionPolicy::new(0)));
        // Recording a closing epoch for the active era is rejected.
        assert!(!forest.record_era_closed_epoch(0, 100));

        // Roll over era 0 at epoch 1_000 -> era 1 becomes active.
        let (next_era, frozen_era0) = forest.rollover_era_at_epoch(1_000).unwrap();
        assert_eq!(next_era, 1);
        assert!(!forest.can_compact_era_nullifiers(1, u64::MAX, EraCompactionPolicy::new(0)));

        // Era 0 must wait strictly through `grace_epochs` before compaction is allowed.
        let test_policy = EraCompactionPolicy::new(500);
        assert!(!forest.can_compact_era_nullifiers(0, 999, test_policy));
        assert!(!forest.can_compact_era_nullifiers(0, 1_000, test_policy));
        assert!(!forest.can_compact_era_nullifiers(0, 1_499, test_policy));
        assert!(forest.can_compact_era_nullifiers(0, 1_500, test_policy));
        assert!(forest.can_compact_era_nullifiers(0, 5_000, test_policy));

        // Default 25-year grace period enforces 13_140_000 epochs cleanly.
        assert!(!forest.can_compact_era_nullifiers(0, 1_000 + 13_139_999, default_policy));
        assert!(forest.can_compact_era_nullifiers(0, 1_000 + 13_140_000, default_policy));

        // Overflowing grace window fails closed instead of saturating to true.
        assert!(!forest.can_compact_era_nullifiers(
            0,
            u64::MAX,
            EraCompactionPolicy::new(u64::MAX)
        ));

        // Era 1 rolled over without recording a closing epoch fails closed until recorded.
        forest.rollover_era().unwrap();
        assert_eq!(forest.active_era, 2);
        assert!(!forest.can_compact_era_nullifiers(1, u64::MAX, EraCompactionPolicy::new(0)));
        assert!(forest.record_era_closed_epoch(1, 2_000));
        assert!(!forest.can_compact_era_nullifiers(1, 2_499, test_policy));
        assert!(forest.can_compact_era_nullifiers(1, 2_500, test_policy));

        // RetiredEraArchiveRoot construction requires eligibility and binds all 4 fields.
        let unspent_root = Hash32([0x55; 32]);
        assert!(
            forest
                .retire_era_archive_root(0, 1_499, test_policy, unspent_root)
                .is_none()
        );
        let archive = forest
            .retire_era_archive_root(0, 1_500, test_policy, unspent_root)
            .expect("eligible closed era retires");
        assert_eq!(archive.era, 0);
        assert_eq!(
            archive.frozen_note_root,
            Hash32::from_bytes(digest_bytes(&frozen_era0))
        );
        assert_eq!(archive.retired_at_epoch, 1_500);
        assert_eq!(archive.unspent_archive_root, unspent_root);

        // Exact 76-byte wire roundtrip.
        let encoded = archive.to_bytes();
        assert_eq!(encoded.len(), RETIRED_ERA_ARCHIVE_ROOT_BYTES);
        assert_eq!(RetiredEraArchiveRoot::from_bytes(&encoded), Some(archive));
        assert!(RetiredEraArchiveRoot::from_bytes(&encoded[..75]).is_none());

        // Canonical digest commitment deterministically binds every single one of the 4 fields.
        let base_cm = archive.commitment();
        assert_eq!(base_cm, archive.commitment());

        let mut diff_era = archive;
        diff_era.era = 1;
        assert_ne!(diff_era.commitment(), base_cm);

        let mut diff_frozen = archive;
        diff_frozen.frozen_note_root.0[0] ^= 1;
        assert_ne!(diff_frozen.commitment(), base_cm);

        let mut diff_epoch = archive;
        diff_epoch.retired_at_epoch += 1;
        assert_ne!(diff_epoch.commitment(), base_cm);

        let mut diff_unspent = archive;
        diff_unspent.unspent_archive_root.0[31] ^= 1;
        assert_ne!(diff_unspent.commitment(), base_cm);
    }

    #[test]
    fn preview_root_after_matches_actual_append_across_full_and_partial_depths() {
        assert!(NoteTree::try_with_depth(0).is_none());
        assert!(NoteTree::try_with_depth(MAX_NOTE_TREE_DEPTH + 1).is_none());

        // Depth 3 (capacity 8): test every (base_len, extra_len) pair up to exact fill + overflow.
        let leaves: Vec<Digest> = (0..10u64)
            .map(|i| [Fp::new(i * 13 + 1), Fp::new(i + 7), Fp::ONE, Fp::ZERO])
            .collect();
        for base_len in 0..=8usize {
            let mut tree = NoteTree::try_with_depth(3).unwrap();
            for &l in &leaves[..base_len] {
                tree.append(l).unwrap();
            }
            for extra_len in 0..=(8 - base_len) {
                let extra = &leaves[base_len..base_len + extra_len];
                let preview = tree.preview_root_after(extra).unwrap();
                let mut cloned = tree.clone();
                for &l in extra {
                    cloned.append(l).unwrap();
                }
                assert_eq!(preview, cloned.root(), "base={base_len} extra={extra_len}");
            }
            // Exceeding capacity fails closed without mutating `tree`.
            let overflow_len = 8 - base_len + 1;
            let err = tree.preview_root_after(&leaves[..overflow_len]);
            assert_eq!(
                err,
                Err(NoteTreeError::TreeFull {
                    depth: 3,
                    capacity: 8,
                })
            );
            assert_eq!(tree.len(), base_len);
        }
    }
}
