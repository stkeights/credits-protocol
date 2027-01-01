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

//! Release handover compute windows, reproducible-build signals (`XCR_RELEASE_SIGNAL_V1`),
//! Space-Saving per-author decentralization tracking, and `XCRSIG01` signal-store codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Compute-supermajority tally rules, compact compute window wire
//!   codecs, and `XCRSIG01` signal-log records are verified by deployed binaries.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use xcr_codec::hex::hex_encode;
use xcr_crypto::{
    Keypair, PublicKey, SignatureScheme, domain_hash, domain_hash_shake256_256, is_agile_pq_scheme,
    sign_agile_envelope, verify_agile_signature_bytes,
};
use xcr_primitives::{Address, Hash32};

use super::authority::{
    MAX_RELEASE_SINGLE_SIG_BYTES, decode_hex_32, decode_hex_bounded,
    is_valid_self_contained_agile_sig_bytes,
};
use super::node_manifest::REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS;
// ── Release Handover & Compute Signals (XCR_RELEASE_SIGNAL_V1) ──────────────────────────────────

pub const RELEASE_SIGNAL_FORMAT: &str = "XCR_RELEASE_SIGNAL_V1";
/// Hard byte cap on a parsed [`ReleaseBuildSignal`] text document (`80 KiB`, sized for
/// hex-encoded `SLH-DSA-SHAKE-256s` (`0x07`) signatures `29,857 B * 2 = 59,714 B`, `[E-04]`).
pub const MAX_RELEASE_SIGNAL_BYTES: usize = 80 * 1024;
const _: () = assert!(2 * MAX_RELEASE_SINGLE_SIG_BYTES + 2 * 1024 <= MAX_RELEASE_SIGNAL_BYTES);
/// Maximum non-empty lines accepted in a [`ReleaseBuildSignal`] text document.
pub const MAX_RELEASE_SIGNAL_LINES: usize = 16;
pub const MAX_TRACKED_RELEASE_BUILDS: usize = 16;
/// Maximum release build digests tracked per epoch/bucket in [`EpochReleaseWorkTally`] and
/// [`CompactSealedComputeWindow`] using top-K work-weighted eviction (`[S3-04]`).
pub const MAX_TRACKED_RELEASE_DIGESTS: usize = MAX_TRACKED_RELEASE_BUILDS;
/// Maximum distinct compute signers tracked per build digest in legacy [`ReleaseSignalTally`] and
/// [`super::node_manifest::ComputeAttestedRelease`]. Production Phase-2 supermajority tracking uses
/// [`CompactSealedComputeWindow`], which has zero per-miner signer cap (`[S3-04]`).
pub const MAX_SIGNERS_PER_RELEASE_DIGEST: usize = 16_384;
/// Maximum time buckets retained in a [`CompactSealedComputeWindow`] (`720` = 1-hour resolution
/// across a 30-day `43,200`-epoch window, or exact 1-epoch resolution for windows `<= 720`).
pub const MAX_COMPACT_COMPUTE_WINDOW_BUCKETS: usize = 720;
/// Maximum day-level per-author Space-Saving sketch buckets retained in a
/// [`CompactSealedComputeWindow`] (`30` = 1-day resolution across a 30-day window).
pub const MAX_COMPACT_AUTHOR_BUCKETS: usize = 30;
/// Maximum distinct author counters retained per day-level Space-Saving bucket (`128`, bounding
/// untracked-author overestimation error to `<= 1/128 = 0.78%` of work).
pub const MAX_AUTHOR_BUCKET_ENTRIES: usize = 128;
/// Maximum distinct merged authors returned/evaluated across the full rolling compute window.
pub const MAX_WINDOW_AUTHORS: usize = 256;
/// Hard serialized byte ceiling for [`CompactSealedComputeWindow`] (`2 MiB`), guaranteeing
/// restart-safe persistence even at `1,000,000,000` miners (`[S3-04]`).
pub const MAX_COMPACT_COMPUTE_WINDOW_BYTES: usize = 2 * 1024 * 1024;
/// Binary magic prefix for [`CompactSealedComputeWindow::to_bytes`].
pub const COMPACT_COMPUTE_WINDOW_MAGIC: [u8; 7] = *b"XCRCW02";
/// Optional trailing section magic inside [`CompactSealedComputeWindow::to_bytes`] encoding the
/// day-level Space-Saving per-author work sketch buckets.
pub const COMPACT_COMPUTE_WINDOW_AUTHOR_MAGIC: [u8; 4] = *b"AW01";
/// Text format identifier for [`CompactSealedComputeWindow::to_text`].
pub const COMPACT_COMPUTE_WINDOW_TEXT_FORMAT: &str = "XCR_COMPACT_COMPUTE_WINDOW_V2";
const WINDOW_BUCKETS: u64 = 30;
/// Hard byte cap on serialized legacy [`SealedComputeWindow`] state parsed from disk.
pub const MAX_COMPUTE_WINDOW_TEXT_BYTES: usize = 16 * 1024 * 1024;
/// Hard non-empty line cap when parsing serialized legacy [`SealedComputeWindow`] text.
pub const MAX_COMPUTE_WINDOW_LINES: usize = 262_144;
/// Maximum distinct time buckets accepted while parsing legacy [`SealedComputeWindow`] text.
pub const MAX_COMPUTE_WINDOW_BUCKETS: usize = (WINDOW_BUCKETS as usize) * 2;
/// Maximum distinct compute authors accepted in a single legacy [`SealedComputeWindow`] bucket.
pub const MAX_COMPUTE_WINDOW_SIGNERS_PER_BUCKET: usize = 65_536;
pub const REPRO_BUILD_ATTEST_DOMAIN: &str = "XCR.NODE_RELEASE.REPRO_BUILD_ATTEST.V1";

/// One author above this share of the window (`15% = 1,500 bps`) can block an 85% vote.
pub const COMPUTE_VOTE_MAX_AUTHOR_BPS: u64 = 1_500;
/// Minimum distinct authors needed to reach half the window's compute (`7`).
pub const COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF: u64 = 7;

/// Overflow-safe ratio `floor(min(numerator, denominator) * 10_000 / denominator)` in basis points.
#[inline]
fn work_ratio_bps(numerator: u128, denominator: u128) -> u64 {
    if denominator == 0 {
        return 0;
    }
    let num = numerator.min(denominator);
    let bps = if let Some(scaled) = num.checked_mul(10_000) {
        scaled / denominator
    } else {
        let n_hi = num >> 14;
        let d_hi = (denominator >> 14).max(1);
        (n_hi * 10_000) / d_hi
    };
    u64::try_from(bps).unwrap_or(10_000).min(10_000)
}

/// Normalizes and merges `(digest, work)` pairs using top-K work-weighted eviction
/// (`MAX_TRACKED_RELEASE_DIGESTS = 16`), clamping each digest's work to `max_work` and dropping
/// zero digests or zero weights.
fn merge_top_release_digests(
    existing: &[(Hash32, u128)],
    incoming: &[(Hash32, u128)],
    max_work: u128,
) -> Vec<(Hash32, u128)> {
    let mut totals: BTreeMap<Hash32, u128> = BTreeMap::new();
    for &(digest, work) in existing.iter().chain(incoming.iter()) {
        if digest == Hash32::ZERO || work == 0 {
            continue;
        }
        let entry = totals.entry(digest).or_default();
        *entry = entry.saturating_add(work).min(max_work);
    }
    let mut ranked: Vec<(Hash32, u128)> = totals.into_iter().filter(|(_, w)| *w > 0).collect();
    ranked.sort_unstable_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
    });
    ranked.truncate(MAX_TRACKED_RELEASE_DIGESTS);
    ranked
}

/// Compact per-epoch (or merged time-bucket) aggregated PoNC-work release-signal tally (`[S3-04]`).
///
/// Aggregates physical PoNC work across **all** shares in a sealed epoch with **zero per-miner
/// signer cap** (works identically at 10 miners or `1,000,000,000` miners), retains the top
/// [`MAX_TRACKED_RELEASE_DIGESTS`] (`16`) candidates by cumulative PoNC work, and captures a
/// bounded Space-Saving author summary (`<= MAX_AUTHOR_BUCKET_ENTRIES = 128` entries + exact
/// tail overflow bound) so multi-epoch aggregation in [`CompactSealedComputeWindow`] merges
/// steady miners by address instead of suffering subadditive per-epoch top-6 inflation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochReleaseWorkTally {
    /// Sealed epoch number (or earliest epoch merged into this time bucket).
    pub epoch: u64,
    /// Total physical PoNC work sealed across all shares in this epoch/bucket.
    pub total_epoch_physical_ponc_work: u128,
    /// Top-K release build digests sorted descending by aggregated PoNC work (`<= 16` entries).
    pub top_release_digests: Vec<(Hash32, u128)>,
    /// Largest single-author PoNC work observed in this epoch/bucket (fallback upper bound when
    /// no per-author address sketch is present).
    pub largest_author_work: u128,
    /// Sum of the top `COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1` (`6`) authors' PoNC work in this
    /// epoch/bucket (fallback upper bound when no per-author address sketch is present).
    pub top_six_authors_work: u128,
    /// Top per-author PoNC work pairs observed in this epoch (`<= MAX_AUTHOR_BUCKET_ENTRIES`),
    /// populated by [`Self::from_epoch_shares`] and [`Self::with_author_works`]. Empty for
    /// synthetic addressless tallies constructed via [`Self::new`] or [`Self::with_concentration`].
    pub author_works: Vec<(Address, u128)>,
    /// Exact upper bound on any single omitted author's PoNC work in this epoch when more than
    /// [`MAX_AUTHOR_BUCKET_ENTRIES`] distinct authors won shares in the same epoch (`0` whenever
    /// all epoch authors fit inside `author_works`).
    pub author_overflow_error: u128,
}

fn normalize_epoch_author_works(
    raw: &[(Address, u128)],
    max_work: u128,
    extra_overflow: u128,
) -> (Vec<(Address, u128)>, u128) {
    if raw.is_empty() {
        return (Vec::new(), extra_overflow.min(max_work));
    }
    let mut totals: BTreeMap<Address, u128> = BTreeMap::new();
    for &(addr, w) in raw {
        if w == 0 {
            continue;
        }
        let e = totals.entry(addr).or_default();
        *e = e.saturating_add(w).min(max_work);
    }
    let mut ranked: Vec<(Address, u128)> = totals.into_iter().filter(|(_, w)| *w > 0).collect();
    ranked.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.0.cmp(&b.0.0)));
    let overflow = if ranked.len() > MAX_AUTHOR_BUCKET_ENTRIES {
        let evicted_max = ranked[MAX_AUTHOR_BUCKET_ENTRIES].1;
        ranked.truncate(MAX_AUTHOR_BUCKET_ENTRIES);
        extra_overflow.max(evicted_max).min(max_work)
    } else {
        extra_overflow.min(max_work)
    };
    (ranked, overflow)
}

impl EpochReleaseWorkTally {
    /// Builds a normalized [`EpochReleaseWorkTally`] from pre-aggregated epoch totals and
    /// release-digest work sums, assuming dispersed equal-unit miners for concentration bounds.
    pub fn new(
        epoch: u64,
        total_epoch_physical_ponc_work: u128,
        top_release_digests: Vec<(Hash32, u128)>,
    ) -> Self {
        let largest_author_work = total_epoch_physical_ponc_work.min(1);
        let top_six_authors_work =
            total_epoch_physical_ponc_work.min(u128::from(COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1));
        Self::with_concentration(
            epoch,
            total_epoch_physical_ponc_work,
            largest_author_work,
            top_six_authors_work,
            top_release_digests,
        )
    }

    /// Builds a normalized [`EpochReleaseWorkTally`] with explicit author concentration bounds.
    pub fn with_concentration(
        epoch: u64,
        total_epoch_physical_ponc_work: u128,
        largest_author_work: u128,
        top_six_authors_work: u128,
        top_release_digests: Vec<(Hash32, u128)>,
    ) -> Self {
        let clamped_largest = largest_author_work.min(total_epoch_physical_ponc_work);
        let clamped_top_six = top_six_authors_work
            .max(clamped_largest)
            .min(total_epoch_physical_ponc_work);
        Self {
            epoch,
            total_epoch_physical_ponc_work,
            top_release_digests: merge_top_release_digests(
                &[],
                &top_release_digests,
                total_epoch_physical_ponc_work,
            ),
            largest_author_work: clamped_largest,
            top_six_authors_work: clamped_top_six,
            author_works: Vec::new(),
            author_overflow_error: 0,
        }
    }

    /// Builds a normalized [`EpochReleaseWorkTally`] with explicit per-author PoNC work tallies
    /// (sorted and capped to [`MAX_AUTHOR_BUCKET_ENTRIES`] with exact tail overflow bound).
    pub fn with_author_works(
        epoch: u64,
        total_epoch_physical_ponc_work: u128,
        author_works: Vec<(Address, u128)>,
        author_overflow_error: u128,
        top_release_digests: Vec<(Hash32, u128)>,
    ) -> Self {
        let (ranked, overflow) = normalize_epoch_author_works(
            &author_works,
            total_epoch_physical_ponc_work,
            author_overflow_error,
        );
        let largest_author_work = ranked
            .first()
            .map_or(0, |(_, w)| *w)
            .max(overflow)
            .min(total_epoch_physical_ponc_work);
        let top_six_authors_work = ranked
            .iter()
            .take((COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1) as usize)
            .map(|(_, w)| *w)
            .fold(0u128, u128::saturating_add)
            .max(largest_author_work)
            .min(total_epoch_physical_ponc_work);
        Self {
            epoch,
            total_epoch_physical_ponc_work,
            top_release_digests: merge_top_release_digests(
                &[],
                &top_release_digests,
                total_epoch_physical_ponc_work,
            ),
            largest_author_work,
            top_six_authors_work,
            author_works: ranked,
            author_overflow_error: overflow,
        }
    }

    /// Aggregates all sealed shares `(author, ponc_work, optional_release_digest)` from a single
    /// epoch directly into a fixed-size [`EpochReleaseWorkTally`] with zero signer cap (`[S3-04]`).
    pub fn from_epoch_shares(
        epoch: u64,
        shares: impl IntoIterator<Item = (Address, u64, Option<Hash32>)>,
    ) -> Self {
        let mut total_work = 0u128;
        let mut by_author: BTreeMap<Address, u128> = BTreeMap::new();
        let mut by_digest: BTreeMap<Hash32, u128> = BTreeMap::new();
        for (author, weight, signalled_digest) in shares {
            if weight == 0 {
                continue;
            }
            let w = u128::from(weight);
            total_work = total_work.saturating_add(w);
            let aw = by_author.entry(author).or_default();
            *aw = aw.saturating_add(w);
            if let Some(digest) = signalled_digest
                && digest != Hash32::ZERO
            {
                let dw = by_digest.entry(digest).or_default();
                *dw = dw.saturating_add(w);
            }
        }
        let author_pairs: Vec<(Address, u128)> = by_author.into_iter().collect();
        let digests: Vec<(Hash32, u128)> = by_digest.into_iter().collect();
        Self::with_author_works(epoch, total_work, author_pairs, 0, digests)
    }

    fn merge_into(&mut self, incoming: &Self) {
        self.epoch = self.epoch.min(incoming.epoch);
        self.total_epoch_physical_ponc_work = self
            .total_epoch_physical_ponc_work
            .saturating_add(incoming.total_epoch_physical_ponc_work);
        self.largest_author_work = self
            .largest_author_work
            .saturating_add(incoming.largest_author_work)
            .min(self.total_epoch_physical_ponc_work);
        self.top_six_authors_work = self
            .top_six_authors_work
            .saturating_add(incoming.top_six_authors_work)
            .max(self.largest_author_work)
            .min(self.total_epoch_physical_ponc_work);
        self.top_release_digests = merge_top_release_digests(
            &self.top_release_digests,
            &incoming.top_release_digests,
            self.total_epoch_physical_ponc_work,
        );
    }
}

/// Day-level Space-Saving heavy-hitter sketch tracking per-author PoNC work inside a rolling
/// [`CompactSealedComputeWindow`].
///
/// Guarantees a strict fail-closed upper-bound invariant across arbitrarily many miners:
/// - While `authors.len() < MAX_AUTHOR_BUCKET_ENTRIES` (`128`) and `epoch_overflow_sum == 0`,
///   every author's tracked work is **100% exact**.
/// - Once saturated (`authors.len() == 128`), Metwally-Agrawal-El Abbadi Space-Saving preserves
///   `sum(authors.values()) == streamed_work <= total_work`, so the minimum counter satisfies
///   `min_counter <= total_work / 128` (`<= 0.78125%`), and every untracked author's true work is
///   strictly bounded by `min_counter + epoch_overflow_sum`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AuthorSketchBucket {
    total_work: u128,
    epoch_overflow_sum: u128,
    fallback_total_work: u128,
    fallback_largest_work: u128,
    fallback_top_six_work: u128,
    authors: BTreeMap<Address, u128>,
}

impl AuthorSketchBucket {
    fn observe_tracked(&mut self, total: u128, author_works: &[(Address, u128)], overflow: u128) {
        self.total_work = self.total_work.saturating_add(total);
        self.epoch_overflow_sum = self
            .epoch_overflow_sum
            .saturating_add(overflow)
            .min(self.total_work);
        for &(addr, w) in author_works {
            if w == 0 {
                continue;
            }
            if let Some(existing) = self.authors.get_mut(&addr) {
                *existing = existing.saturating_add(w);
            } else if self.authors.len() < MAX_AUTHOR_BUCKET_ENTRIES {
                self.authors.insert(addr, w);
            } else if let Some((&min_addr, &min_val)) = self
                .authors
                .iter()
                .min_by(|(a1, v1), (a2, v2)| v1.cmp(v2).then_with(|| a1.0.cmp(&a2.0)))
            {
                self.authors.remove(&min_addr);
                self.authors.insert(addr, min_val.saturating_add(w));
            }
        }
    }

    fn observe_fallback(&mut self, total: u128, largest: u128, top_six: u128) {
        self.total_work = self.total_work.saturating_add(total);
        self.fallback_total_work = self.fallback_total_work.saturating_add(total);
        self.fallback_largest_work = self
            .fallback_largest_work
            .saturating_add(largest)
            .min(self.fallback_total_work);
        self.fallback_top_six_work = self
            .fallback_top_six_work
            .saturating_add(top_six)
            .max(self.fallback_largest_work)
            .min(self.fallback_total_work);
    }

    fn untracked_base(&self) -> u128 {
        if self.authors.len() >= MAX_AUTHOR_BUCKET_ENTRIES {
            self.authors.values().copied().min().unwrap_or(0)
        } else {
            0
        }
    }

    fn untracked_upper_bound(&self) -> u128 {
        self.untracked_base()
            .saturating_add(self.epoch_overflow_sum)
            .min(self.total_work)
    }

    fn upper_bound_for(&self, addr: &Address) -> u128 {
        let base = self
            .authors
            .get(addr)
            .copied()
            .unwrap_or_else(|| self.untracked_base());
        base.saturating_add(self.epoch_overflow_sum)
            .min(self.total_work)
    }
}

/// Scalable, restart-safe, censorship-resistant rolling compute window for Phase-2 `85%`
/// reproducible-build consensus (`[S3-04]`).
///
/// Combines fixed-size per-hour release-digest buckets (`<= 720` buckets, top-16 work-weighted
/// eviction) with day-level Space-Saving per-author work sketches (`<= 30` day buckets × `<= 128`
/// tracked authors, merged up to [`MAX_WINDOW_AUTHORS`] = `256`) so steady miners outside any
/// single epoch's top 6 retain their true cumulative work share across the 30-day window while
/// worst-case persistence remains strictly `< 2 MiB` in both binary and text formats even at
/// `1,000,000,000` miners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactSealedComputeWindow {
    window_epochs: u64,
    first_epoch: Option<u64>,
    last_epoch: Option<u64>,
    buckets: BTreeMap<u64, EpochReleaseWorkTally>,
    author_buckets: BTreeMap<u64, AuthorSketchBucket>,
}

impl CompactSealedComputeWindow {
    pub fn new(window_epochs: u64) -> Self {
        Self {
            window_epochs: window_epochs.max(1),
            first_epoch: None,
            last_epoch: None,
            buckets: BTreeMap::new(),
            author_buckets: BTreeMap::new(),
        }
    }

    #[inline]
    pub const fn window_epochs(&self) -> u64 {
        self.window_epochs
    }

    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    #[inline]
    pub const fn first_epoch(&self) -> Option<u64> {
        self.first_epoch
    }

    #[inline]
    pub const fn last_epoch(&self) -> Option<u64> {
        self.last_epoch
    }

    #[inline]
    fn bucket_epochs(&self) -> u64 {
        self.window_epochs
            .div_ceil(MAX_COMPACT_COMPUTE_WINDOW_BUCKETS as u64)
            .max(1)
    }

    #[inline]
    fn author_bucket_epochs(&self) -> u64 {
        self.window_epochs
            .div_ceil(MAX_COMPACT_AUTHOR_BUCKETS as u64)
            .max(1)
    }

    /// Records one sealed epoch's aggregated PoNC-work release tally (`epoch` must be strictly
    /// increasing). Older digest and author buckets outside `window_epochs` are pruned
    /// automatically.
    pub fn observe_epoch(&mut self, tally: EpochReleaseWorkTally) -> bool {
        if let Some(last) = self.last_epoch
            && tally.epoch <= last
        {
            return false;
        }
        let epoch = tally.epoch;
        let has_author_data = !tally.author_works.is_empty() || tally.author_overflow_error > 0;
        let (norm_authors, norm_overflow) = normalize_epoch_author_works(
            &tally.author_works,
            tally.total_epoch_physical_ponc_work,
            tally.author_overflow_error,
        );
        let digest_tally = EpochReleaseWorkTally::with_concentration(
            tally.epoch,
            tally.total_epoch_physical_ponc_work,
            tally.largest_author_work,
            tally.top_six_authors_work,
            tally.top_release_digests,
        );
        let author_width = self.author_bucket_epochs();
        if has_author_data && self.author_buckets.is_empty() && !self.buckets.is_empty() {
            // Backfill any earlier addressless synthetic buckets as conservative fallback so
            // mixed synthetic + real-share windows preserve exact fail-closed accounting.
            for existing in self.buckets.values() {
                let ab_idx = existing.epoch / author_width;
                self.author_buckets
                    .entry(ab_idx)
                    .or_default()
                    .observe_fallback(
                        existing.total_epoch_physical_ponc_work,
                        existing.largest_author_work,
                        existing.top_six_authors_work,
                    );
            }
        }
        if has_author_data || !self.author_buckets.is_empty() {
            let ab_idx = epoch / author_width;
            let ab = self.author_buckets.entry(ab_idx).or_default();
            if has_author_data {
                ab.observe_tracked(
                    digest_tally.total_epoch_physical_ponc_work,
                    &norm_authors,
                    norm_overflow,
                );
            } else {
                ab.observe_fallback(
                    digest_tally.total_epoch_physical_ponc_work,
                    digest_tally.largest_author_work,
                    digest_tally.top_six_authors_work,
                );
            }
        }

        self.last_epoch = Some(epoch);
        let width = self.bucket_epochs();
        let bucket_idx = epoch / width;
        match self.buckets.get_mut(&bucket_idx) {
            Some(existing) => existing.merge_into(&digest_tally),
            None => {
                self.buckets.insert(bucket_idx, digest_tally);
            }
        }
        let window_start = epoch.saturating_sub(self.window_epochs - 1);
        self.buckets
            .retain(|idx, _| (u128::from(*idx) + 1) * u128::from(width) > u128::from(window_start));
        self.author_buckets.retain(|idx, _| {
            (u128::from(*idx) + 1) * u128::from(author_width) > u128::from(window_start)
        });
        self.first_epoch = self.buckets.values().next().map(|b| b.epoch);
        true
    }

    /// Convenience helper aggregating raw sealed shares `(author, ponc_work, release_digest)` for
    /// `epoch` directly into this window.
    pub fn observe_seal_shares(
        &mut self,
        epoch: u64,
        shares: impl IntoIterator<Item = (Address, u64, Option<Hash32>)>,
    ) -> bool {
        if let Some(last) = self.last_epoch
            && epoch <= last
        {
            return false;
        }
        self.observe_epoch(EpochReleaseWorkTally::from_epoch_shares(epoch, shares))
    }

    /// Migrates a legacy [`SealedComputeWindow`] + [`ReleaseSignalTally`] snapshot into a
    /// [`CompactSealedComputeWindow`], preserving per-author work tallies for accurate window-wide
    /// decentralization checks.
    pub fn from_legacy_window(legacy: &SealedComputeWindow, signals: &ReleaseSignalTally) -> Self {
        let mut out = Self::new(legacy.window_epochs);
        let width = legacy.bucket_epochs();
        let Some(last) = legacy.last_epoch else {
            return out;
        };
        let mut bucket_keys: Vec<u64> = legacy.buckets.keys().copied().collect();
        bucket_keys.sort_unstable();
        for (pos, idx) in bucket_keys.iter().copied().enumerate() {
            let Some(bucket) = legacy.buckets.get(&idx) else {
                continue;
            };
            let ep = if pos + 1 == bucket_keys.len() {
                last
            } else {
                idx.saturating_mul(width)
                    .max(legacy.first_epoch.unwrap_or(0))
            };
            let total: u128 = bucket.values().map(|w| u128::from(*w)).sum();
            let author_pairs: Vec<(Address, u128)> =
                bucket.iter().map(|(&a, &w)| (a, u128::from(w))).collect();
            let mut digests = Vec::new();
            for build_hash in signals.build_hashes() {
                let backed = signals.signed_weight_for_build(&build_hash, bucket);
                if backed > 0 {
                    digests.push((build_hash, backed));
                }
            }
            let _ = out.observe_epoch(EpochReleaseWorkTally::with_author_works(
                ep,
                total,
                author_pairs,
                0,
                digests,
            ));
        }
        out.first_epoch = legacy.first_epoch;
        out.last_epoch = legacy.last_epoch;
        out
    }

    pub fn covers_full_window(&self) -> bool {
        match (self.first_epoch, self.last_epoch) {
            (Some(first), Some(last)) => {
                last >= first && u128::from(last - first) + 1 >= u128::from(self.window_epochs)
            }
            _ => false,
        }
    }

    /// Total physical PoNC work sealed across all buckets currently inside the window.
    pub fn total_physical_ponc_work(&self) -> u128 {
        self.buckets.values().fold(0u128, |acc, b| {
            acc.saturating_add(b.total_epoch_physical_ponc_work)
        })
    }

    /// Cumulative PoNC work supporting `build_hash` across all buckets in the window.
    pub fn digest_work(&self, build_hash: &Hash32) -> u128 {
        if *build_hash == Hash32::ZERO {
            return 0;
        }
        self.buckets.values().fold(0u128, |acc, bucket| {
            let w = bucket
                .top_release_digests
                .iter()
                .find(|(d, _)| d == build_hash)
                .map_or(0, |(_, w)| *w);
            acc.saturating_add(w)
        })
    }

    /// Basis points (`0..=10_000`) of total window PoNC work supporting `build_hash`.
    pub fn backing_bps(&self, build_hash: &Hash32) -> u64 {
        work_ratio_bps(
            self.digest_work(build_hash),
            self.total_physical_ponc_work(),
        )
    }

    /// Returns `true` iff `build_hash` has `>= 85.00%` (`REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS`)
    /// of total window PoNC work.
    pub fn is_backed(&self, build_hash: &Hash32) -> bool {
        self.backing_bps(build_hash) >= REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS
    }

    /// Returns all currently tracked candidate release digests across the window sorted descending
    /// by cumulative PoNC work.
    pub fn tracked_digests(&self) -> Vec<(Hash32, u128)> {
        let mut totals: BTreeMap<Hash32, u128> = BTreeMap::new();
        for bucket in self.buckets.values() {
            for &(digest, work) in &bucket.top_release_digests {
                let entry = totals.entry(digest).or_default();
                *entry = entry.saturating_add(work);
            }
        }
        let mut ranked: Vec<(Hash32, u128)> = totals.into_iter().collect();
        ranked.sort_unstable_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
        });
        ranked
    }

    fn merged_window_authors(&self) -> (Vec<(Address, u128)>, u128, u128, u128) {
        let mut all_addrs: BTreeSet<Address> = BTreeSet::new();
        let mut untracked_upper = 0u128;
        let mut fallback_largest = 0u128;
        let mut fallback_top_six = 0u128;
        for bucket in self.author_buckets.values() {
            for &addr in bucket.authors.keys() {
                all_addrs.insert(addr);
            }
            untracked_upper = untracked_upper.saturating_add(bucket.untracked_upper_bound());
            fallback_largest = fallback_largest.saturating_add(bucket.fallback_largest_work);
            fallback_top_six = fallback_top_six.saturating_add(bucket.fallback_top_six_work);
        }
        let mut ranked: Vec<(Address, u128)> = Vec::with_capacity(all_addrs.len());
        for addr in all_addrs {
            let upper = self.author_buckets.values().fold(0u128, |acc, bucket| {
                acc.saturating_add(bucket.upper_bound_for(&addr))
            });
            if upper > 0 {
                ranked.push((addr, upper));
            }
        }
        ranked.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.0.cmp(&b.0.0)));
        if ranked.len() > MAX_WINDOW_AUTHORS {
            untracked_upper = untracked_upper.max(ranked[MAX_WINDOW_AUTHORS].1);
            ranked.truncate(MAX_WINDOW_AUTHORS);
        }
        (ranked, untracked_upper, fallback_largest, fallback_top_six)
    }

    /// Returns up to [`MAX_WINDOW_AUTHORS`] (`256`) tracked authors merged across all active day
    /// buckets in the window, sorted descending by fail-closed upper-bound cumulative PoNC work.
    pub fn tracked_window_authors(&self) -> Vec<(Address, u128)> {
        if self.author_buckets.is_empty() {
            return Vec::new();
        }
        self.merged_window_authors().0
    }

    /// Conservative (fail-closed) decentralization check over the compact window.
    ///
    /// When per-author share observations are present, merges author work across all active
    /// day-level Space-Saving buckets by [`Address`] so steady honest miners outside any single
    /// epoch's top 6 retain their true cumulative work share while still strictly upper-bounding
    /// any whale or 6-miner cartel. Falls back to subadditive scalar bounds only for synthetic
    /// addressless tallies constructed via [`EpochReleaseWorkTally::new`].
    pub fn compute_vote(&self) -> ComputeVote {
        let total = self.total_physical_ponc_work();
        if total == 0 {
            return ComputeVote {
                largest_share_bps: 10_000,
                authors_for_half: 0,
            };
        }
        if !self.author_buckets.is_empty() {
            // `RA2-MED-02`: Use `author_total` summed over the active day-level `author_buckets`
            // (matching the numerator's exact bucket span) rather than the hourly `buckets` total,
            // eliminating the `+3.3%` 31-day vs 30-day pruning numerator inflation.
            let author_total = self
                .author_buckets
                .values()
                .fold(0u128, |acc, b| acc.saturating_add(b.total_work));
            if author_total == 0 {
                return ComputeVote {
                    largest_share_bps: 10_000,
                    authors_for_half: 0,
                };
            }
            let (ranked, tail_untracked_upper, fallback_largest, fallback_top_six) =
                self.merged_window_authors();
            let largest_tracked = ranked
                .first()
                .map_or(0, |(_, w)| *w)
                .max(tail_untracked_upper);
            let largest_upper = largest_tracked
                .saturating_add(fallback_largest)
                .min(author_total);
            let largest_share_bps = work_ratio_bps(largest_upper, author_total);
            let half = author_total.div_ceil(2);
            let mut acc = 0u128;
            let mut fb_used = 0u128;
            let mut authors_for_half = 0u64;
            for (idx, &(_, author_upper)) in ranked.iter().enumerate() {
                let fb_slot = if idx < (COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1) as usize {
                    let rem = fallback_top_six.saturating_sub(fb_used);
                    let take = fallback_largest.min(rem);
                    fb_used = fb_used.saturating_add(take);
                    take
                } else {
                    fallback_largest
                };
                acc = acc.saturating_add(author_upper).saturating_add(fb_slot);
                authors_for_half = authors_for_half.saturating_add(1);
                if acc >= half {
                    return ComputeVote {
                        largest_share_bps,
                        authors_for_half,
                    };
                }
            }
            let per_remaining = tail_untracked_upper.saturating_add(fallback_largest);
            if per_remaining > 0 {
                let extra = (half - acc).div_ceil(per_remaining);
                authors_for_half =
                    authors_for_half.saturating_add(u64::try_from(extra).unwrap_or(u64::MAX));
            }
            return ComputeVote {
                largest_share_bps,
                authors_for_half,
            };
        }
        let largest_upper = self
            .buckets
            .values()
            .fold(0u128, |acc, b| acc.saturating_add(b.largest_author_work))
            .min(total);
        let top_six_upper = self
            .buckets
            .values()
            .fold(0u128, |acc, b| acc.saturating_add(b.top_six_authors_work))
            .max(largest_upper)
            .min(total);
        let largest_share_bps = work_ratio_bps(largest_upper, total);
        let half = total.div_ceil(2);
        let authors_for_half = if largest_upper == 0 {
            0
        } else if largest_upper >= half {
            1
        } else if top_six_upper < half {
            let lower_bound = half.div_ceil(largest_upper);
            u64::try_from(lower_bound)
                .unwrap_or(u64::MAX)
                .max(COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF)
        } else {
            let lower_bound = half.div_ceil(largest_upper);
            u64::try_from(lower_bound)
                .unwrap_or(COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1)
                .clamp(2, COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF - 1)
        };
        ComputeVote {
            largest_share_bps,
            authors_for_half,
        }
    }

    /// Enforces exact consistency between `buckets` work totals and `author_buckets` work totals
    /// so tampered or forged windows with mismatched hourly/daily work cannot deserialize
    /// (`RA2-MED-02`).
    fn is_bucket_author_totals_consistent(&self) -> bool {
        if self.author_buckets.is_empty() {
            return true;
        }
        let Some(last) = self.last_epoch else {
            return false;
        };
        if self.buckets.is_empty() {
            return false;
        }
        let window_start = last.saturating_sub(self.window_epochs - 1);
        let width = self.bucket_epochs();
        let author_width = self.author_bucket_epochs();

        if self
            .buckets
            .keys()
            .any(|&idx| (u128::from(idx) + 1) * u128::from(width) <= u128::from(window_start))
        {
            return false;
        }
        if self.author_buckets.keys().any(|&idx| {
            (u128::from(idx) + 1) * u128::from(author_width) <= u128::from(window_start)
        }) {
            return false;
        }

        for ab in self.author_buckets.values() {
            if ab.epoch_overflow_sum > ab.total_work
                || ab.fallback_total_work > ab.total_work
                || ab.fallback_largest_work > ab.fallback_top_six_work
                || ab.fallback_top_six_work > ab.fallback_total_work
            {
                return false;
            }
            let authors_sum = ab
                .authors
                .values()
                .copied()
                .fold(0u128, u128::saturating_add);
            let accounted = authors_sum.saturating_add(ab.fallback_total_work);
            if accounted > ab.total_work {
                return false;
            }
            // By Space-Saving's exact mass-conservation invariant, when no epoch in this bucket
            // overflowed `MAX_AUTHOR_BUCKET_ENTRIES` (`epoch_overflow_sum == 0`), `authors_sum +
            // fallback_total_work` equals `total_work` (preventing forged `total_work` inflation
            // even on the partially-pruned leading author bucket).
            if ab.epoch_overflow_sum == 0 && ab.total_work < u128::MAX && accounted != ab.total_work
            {
                return false;
            }
        }

        let buckets_total = self.total_physical_ponc_work();
        let author_total = self
            .author_buckets
            .values()
            .fold(0u128, |acc, b| acc.saturating_add(b.total_work));
        if (buckets_total == 0) != (author_total == 0) {
            return false;
        }
        let oldest_ab_work = self
            .author_buckets
            .values()
            .next()
            .map_or(0, |b| b.total_work);
        let oldest_b_work = self
            .buckets
            .values()
            .next()
            .map_or(0, |b| b.total_epoch_physical_ponc_work);
        if author_total > buckets_total.saturating_add(oldest_ab_work)
            || buckets_total > author_total.saturating_add(oldest_b_work)
        {
            return false;
        }

        if author_width.is_multiple_of(width) {
            let ratio = author_width / width;
            for (&b_idx, b) in &self.buckets {
                if b.total_epoch_physical_ponc_work > 0
                    && !self.author_buckets.contains_key(&(b_idx / ratio))
                {
                    return false;
                }
            }
            for (&ab_idx, ab) in &self.author_buckets {
                let lo = ab_idx.saturating_mul(ratio);
                let hi = ab_idx.saturating_add(1).saturating_mul(ratio);
                let covered_b_sum = self.buckets.range(lo..hi).fold(0u128, |acc, (_, b)| {
                    acc.saturating_add(b.total_epoch_physical_ponc_work)
                });
                if u128::from(ab_idx) * u128::from(author_width) >= u128::from(window_start) {
                    if ab.total_work != covered_b_sum {
                        return false;
                    }
                } else if ab.total_work < covered_b_sum {
                    return false;
                }
            }
        } else {
            for (&ab_idx, ab) in &self.author_buckets {
                let ab_start = u128::from(ab_idx) * u128::from(author_width);
                let ab_end = (u128::from(ab_idx) + 1) * u128::from(author_width);
                let mut inner_sum = 0u128;
                let mut overlap_sum = 0u128;
                for (&b_idx, b) in &self.buckets {
                    let b_start = u128::from(b_idx) * u128::from(width);
                    let b_end = (u128::from(b_idx) + 1) * u128::from(width);
                    if b_start >= ab_start && b_end <= ab_end {
                        inner_sum = inner_sum.saturating_add(b.total_epoch_physical_ponc_work);
                    }
                    if b_start < ab_end && b_end > ab_start {
                        overlap_sum = overlap_sum.saturating_add(b.total_epoch_physical_ponc_work);
                    }
                }
                if ab.total_work < inner_sum {
                    return false;
                }
                if ab_start >= u128::from(window_start) && ab.total_work > overlap_sum {
                    return false;
                }
            }
        }
        true
    }

    pub fn requires_supermajority(&self) -> bool {
        self.covers_full_window() && self.compute_vote().is_meaningful()
    }

    /// Encodes this window into canonical compact binary bytes (`<= 800 KiB` even with 720
    /// saturated digest buckets AND 30 saturated 128-author Space-Saving buckets, guaranteed
    /// `< 2 MiB` even at 1B miners).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(64 + self.buckets.len() * 128 + self.author_buckets.len() * 256);
        out.extend_from_slice(&COMPACT_COMPUTE_WINDOW_MAGIC);
        out.push(if self.first_epoch.is_some() { 1 } else { 0 });
        out.extend_from_slice(&self.window_epochs.to_le_bytes());
        out.extend_from_slice(&self.first_epoch.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&self.last_epoch.unwrap_or(0).to_le_bytes());
        let bucket_count = u16::try_from(self.buckets.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&bucket_count.to_le_bytes());
        for (&idx, bucket) in &self.buckets {
            out.extend_from_slice(&idx.to_le_bytes());
            out.extend_from_slice(&bucket.epoch.to_le_bytes());
            out.extend_from_slice(&bucket.total_epoch_physical_ponc_work.to_le_bytes());
            out.extend_from_slice(&bucket.largest_author_work.to_le_bytes());
            out.extend_from_slice(&bucket.top_six_authors_work.to_le_bytes());
            let count = bucket
                .top_release_digests
                .len()
                .min(MAX_TRACKED_RELEASE_DIGESTS);
            out.push(count as u8);
            for &(digest, work) in bucket.top_release_digests.iter().take(count) {
                out.extend_from_slice(digest.as_bytes());
                out.extend_from_slice(&work.to_le_bytes());
            }
        }
        if !self.author_buckets.is_empty() {
            out.extend_from_slice(&COMPACT_COMPUTE_WINDOW_AUTHOR_MAGIC);
            let ab_count = u16::try_from(self.author_buckets.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&ab_count.to_le_bytes());
            for (&idx, ab) in &self.author_buckets {
                out.extend_from_slice(&idx.to_le_bytes());
                out.extend_from_slice(&ab.total_work.to_le_bytes());
                out.extend_from_slice(&ab.epoch_overflow_sum.to_le_bytes());
                out.extend_from_slice(&ab.fallback_total_work.to_le_bytes());
                out.extend_from_slice(&ab.fallback_largest_work.to_le_bytes());
                out.extend_from_slice(&ab.fallback_top_six_work.to_le_bytes());
                let count = ab.authors.len().min(MAX_AUTHOR_BUCKET_ENTRIES);
                out.extend_from_slice(&(count as u16).to_le_bytes());
                for (&addr, &work) in ab.authors.iter().take(count) {
                    out.extend_from_slice(&addr.0);
                    out.extend_from_slice(&work.to_le_bytes());
                }
            }
        }
        out
    }

    /// Decodes a canonical binary [`CompactSealedComputeWindow`], rejecting oversized, truncated,
    /// out-of-order, or malformed encodings cleanly.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_COMPACT_COMPUTE_WINDOW_BYTES || bytes.len() < 34 {
            return None;
        }
        if bytes[..7] != COMPACT_COMPUTE_WINDOW_MAGIC {
            return None;
        }
        let has_bounds = match bytes[7] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let mut pos = 8usize;
        let read_u16 = |pos: &mut usize| -> Option<u16> {
            let end = pos.checked_add(2)?;
            let val = u16::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?);
            *pos = end;
            Some(val)
        };
        let read_u64 = |pos: &mut usize| -> Option<u64> {
            let end = pos.checked_add(8)?;
            let val = u64::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?);
            *pos = end;
            Some(val)
        };
        let read_u128 = |pos: &mut usize| -> Option<u128> {
            let end = pos.checked_add(16)?;
            let val = u128::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?);
            *pos = end;
            Some(val)
        };
        let window_epochs = read_u64(&mut pos)?;
        if window_epochs == 0 {
            return None;
        }
        let first_raw = read_u64(&mut pos)?;
        let last_raw = read_u64(&mut pos)?;
        let bucket_count = usize::from(read_u16(&mut pos)?);
        if bucket_count > MAX_COMPACT_COMPUTE_WINDOW_BUCKETS + 1 {
            return None;
        }
        if !has_bounds && (first_raw != 0 || last_raw != 0 || bucket_count != 0) {
            return None;
        }
        if has_bounds && first_raw > last_raw {
            return None;
        }
        let mut buckets = BTreeMap::new();
        let mut prev_idx: Option<u64> = None;
        for _ in 0..bucket_count {
            let idx = read_u64(&mut pos)?;
            if prev_idx.is_some_and(|p| idx <= p) {
                return None;
            }
            prev_idx = Some(idx);
            let epoch = read_u64(&mut pos)?;
            let total = read_u128(&mut pos)?;
            let largest = read_u128(&mut pos)?;
            let top_six = read_u128(&mut pos)?;
            let digest_count = usize::from(*bytes.get(pos)?);
            pos = pos.checked_add(1)?;
            if digest_count > MAX_TRACKED_RELEASE_DIGESTS {
                return None;
            }
            let mut digests = Vec::with_capacity(digest_count);
            for _ in 0..digest_count {
                let d_end = pos.checked_add(32)?;
                let digest = Hash32(bytes.get(pos..d_end)?.try_into().ok()?);
                pos = d_end;
                let work = read_u128(&mut pos)?;
                if digest == Hash32::ZERO || work == 0 || work > total {
                    return None;
                }
                digests.push((digest, work));
            }
            buckets.insert(
                idx,
                EpochReleaseWorkTally::with_concentration(epoch, total, largest, top_six, digests),
            );
        }
        let mut author_buckets = BTreeMap::new();
        if pos < bytes.len() {
            let magic_end = pos.checked_add(4)?;
            if bytes.get(pos..magic_end)? != COMPACT_COMPUTE_WINDOW_AUTHOR_MAGIC {
                return None;
            }
            pos = magic_end;
            let ab_count = usize::from(read_u16(&mut pos)?);
            if ab_count == 0 || ab_count > MAX_COMPACT_AUTHOR_BUCKETS + 1 {
                return None;
            }
            if !has_bounds {
                return None;
            }
            let mut prev_ab_idx: Option<u64> = None;
            for _ in 0..ab_count {
                let idx = read_u64(&mut pos)?;
                if prev_ab_idx.is_some_and(|p| idx <= p) {
                    return None;
                }
                prev_ab_idx = Some(idx);
                let total_work = read_u128(&mut pos)?;
                let epoch_overflow_sum = read_u128(&mut pos)?;
                let fallback_total_work = read_u128(&mut pos)?;
                let fallback_largest_work = read_u128(&mut pos)?;
                let fallback_top_six_work = read_u128(&mut pos)?;
                if epoch_overflow_sum > total_work
                    || fallback_total_work > total_work
                    || fallback_largest_work > fallback_total_work
                    || fallback_top_six_work > fallback_total_work
                {
                    return None;
                }
                let author_count = usize::from(read_u16(&mut pos)?);
                if author_count > MAX_AUTHOR_BUCKET_ENTRIES {
                    return None;
                }
                let mut authors = BTreeMap::new();
                let mut prev_addr: Option<Address> = None;
                for _ in 0..author_count {
                    let a_end = pos.checked_add(32)?;
                    let addr = Address(bytes.get(pos..a_end)?.try_into().ok()?);
                    pos = a_end;
                    if prev_addr.is_some_and(|p| addr.0 <= p.0) {
                        return None;
                    }
                    prev_addr = Some(addr);
                    let work = read_u128(&mut pos)?;
                    if work == 0 || work > total_work {
                        return None;
                    }
                    authors.insert(addr, work);
                }
                author_buckets.insert(
                    idx,
                    AuthorSketchBucket {
                        total_work,
                        epoch_overflow_sum,
                        fallback_total_work,
                        fallback_largest_work,
                        fallback_top_six_work,
                        authors,
                    },
                );
            }
        }
        if pos != bytes.len() {
            return None;
        }
        let out = Self {
            window_epochs,
            first_epoch: has_bounds.then_some(first_raw),
            last_epoch: has_bounds.then_some(last_raw),
            buckets,
            author_buckets,
        };
        if let Some(last) = out.last_epoch {
            if out.buckets.keys().next_back().copied() > Some(last / out.bucket_epochs()) {
                return None;
            }
            if out.author_buckets.keys().next_back().copied()
                > Some(last / out.author_bucket_epochs())
            {
                return None;
            }
        }
        if !out.is_bucket_author_totals_consistent() {
            return None;
        }
        Some(out)
    }

    /// Encodes this window as deterministic human-readable text (`< 1.4 MiB` even for 720 fully
    /// saturated digest buckets + 30 saturated 128-author Space-Saving buckets, guaranteed
    /// `< 2 MiB`).
    pub fn to_text(&self) -> String {
        let mut out =
            String::with_capacity(128 + self.buckets.len() * 256 + self.author_buckets.len() * 512);
        out.push_str(&format!("format={COMPACT_COMPUTE_WINDOW_TEXT_FORMAT}\n"));
        out.push_str(&format!("window={}\n", self.window_epochs));
        if let (Some(first), Some(last)) = (self.first_epoch, self.last_epoch) {
            out.push_str(&format!("first={first}\nlast={last}\n"));
        }
        for (&idx, b) in &self.buckets {
            out.push_str(&format!(
                "e={idx} {} {} {} {}\n",
                b.epoch,
                b.total_epoch_physical_ponc_work,
                b.largest_author_work,
                b.top_six_authors_work
            ));
            for &(digest, work) in &b.top_release_digests {
                out.push_str(&format!("d={idx} {} {work}\n", digest.to_hex()));
            }
        }
        for (&idx, ab) in &self.author_buckets {
            out.push_str(&format!(
                "ab={idx} {} {} {} {} {}\n",
                ab.total_work,
                ab.epoch_overflow_sum,
                ab.fallback_total_work,
                ab.fallback_largest_work,
                ab.fallback_top_six_work
            ));
            for (&addr, &work) in &ab.authors {
                out.push_str(&format!("a={idx} {} {work}\n", hex_encode(&addr.0)));
            }
        }
        out
    }

    /// Parses a text-serialized [`CompactSealedComputeWindow`], returning `None` on any format or
    /// size violation (`> MAX_COMPACT_COMPUTE_WINDOW_BYTES`).
    pub fn from_text(text: &str, window_epochs: u64) -> Option<Self> {
        if text.len() > MAX_COMPACT_COMPUTE_WINDOW_BYTES {
            return None;
        }
        let mut out = Self::new(window_epochs);
        let mut format_ok = false;
        let mut window_seen = false;
        let max_lines = 4
            + (MAX_COMPACT_COMPUTE_WINDOW_BUCKETS + 1) * (1 + MAX_TRACKED_RELEASE_DIGESTS)
            + (MAX_COMPACT_AUTHOR_BUCKETS + 1) * (1 + MAX_AUTHOR_BUCKET_ENTRIES);
        let mut lines = 0usize;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            lines = lines.checked_add(1)?;
            if lines > max_lines {
                return None;
            }
            let (k, v) = line.split_once('=')?;
            match k {
                "format" => {
                    if format_ok || v != COMPACT_COMPUTE_WINDOW_TEXT_FORMAT {
                        return None;
                    }
                    format_ok = true;
                }
                "window" => {
                    if window_seen || v.parse::<u64>().ok()? != out.window_epochs {
                        return None;
                    }
                    window_seen = true;
                }
                "first" => {
                    if out.first_epoch.is_some() {
                        return None;
                    }
                    out.first_epoch = Some(v.parse().ok()?);
                }
                "last" => {
                    if out.last_epoch.is_some() {
                        return None;
                    }
                    out.last_epoch = Some(v.parse().ok()?);
                }
                "e" => {
                    let mut parts = v.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let epoch: u64 = parts.next()?.parse().ok()?;
                    let total: u128 = parts.next()?.parse().ok()?;
                    let largest: u128 = parts.next()?.parse().ok()?;
                    let top_six: u128 = parts.next()?.parse().ok()?;
                    if parts.next().is_some()
                        || out.buckets.len() > MAX_COMPACT_COMPUTE_WINDOW_BUCKETS
                    {
                        return None;
                    }
                    if out
                        .buckets
                        .insert(
                            idx,
                            EpochReleaseWorkTally::with_concentration(
                                epoch,
                                total,
                                largest,
                                top_six,
                                Vec::new(),
                            ),
                        )
                        .is_some()
                    {
                        return None;
                    }
                }
                "d" => {
                    let mut parts = v.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let digest = Hash32(decode_hex_32(parts.next()?)?);
                    let work: u128 = parts.next()?.parse().ok()?;
                    if parts.next().is_some() || digest == Hash32::ZERO || work == 0 {
                        return None;
                    }
                    let bucket = out.buckets.get_mut(&idx)?;
                    if work > bucket.total_epoch_physical_ponc_work
                        || bucket.top_release_digests.len() >= MAX_TRACKED_RELEASE_DIGESTS
                    {
                        return None;
                    }
                    bucket.top_release_digests = merge_top_release_digests(
                        &bucket.top_release_digests,
                        &[(digest, work)],
                        bucket.total_epoch_physical_ponc_work,
                    );
                }
                "ab" => {
                    let mut parts = v.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let total_work: u128 = parts.next()?.parse().ok()?;
                    let epoch_overflow_sum: u128 = parts.next()?.parse().ok()?;
                    let fallback_total_work: u128 = parts.next()?.parse().ok()?;
                    let fallback_largest_work: u128 = parts.next()?.parse().ok()?;
                    let fallback_top_six_work: u128 = parts.next()?.parse().ok()?;
                    if parts.next().is_some()
                        || out.author_buckets.len() > MAX_COMPACT_AUTHOR_BUCKETS
                        || epoch_overflow_sum > total_work
                        || fallback_total_work > total_work
                        || fallback_largest_work > fallback_total_work
                        || fallback_top_six_work > fallback_total_work
                    {
                        return None;
                    }
                    if out
                        .author_buckets
                        .insert(
                            idx,
                            AuthorSketchBucket {
                                total_work,
                                epoch_overflow_sum,
                                fallback_total_work,
                                fallback_largest_work,
                                fallback_top_six_work,
                                authors: BTreeMap::new(),
                            },
                        )
                        .is_some()
                    {
                        return None;
                    }
                }
                "a" => {
                    let mut parts = v.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let addr = Address(decode_hex_32(parts.next()?)?);
                    let work: u128 = parts.next()?.parse().ok()?;
                    if parts.next().is_some() || work == 0 {
                        return None;
                    }
                    let ab = out.author_buckets.get_mut(&idx)?;
                    if work > ab.total_work
                        || ab.authors.len() >= MAX_AUTHOR_BUCKET_ENTRIES
                        || ab.authors.insert(addr, work).is_some()
                    {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if !format_ok
            || !window_seen
            || out.first_epoch.is_some() != out.last_epoch.is_some()
            || out.first_epoch > out.last_epoch
        {
            return None;
        }
        if let Some(last) = out.last_epoch {
            if out.buckets.keys().next_back().copied() > Some(last / out.bucket_epochs()) {
                return None;
            }
            if out.author_buckets.keys().next_back().copied()
                > Some(last / out.author_bucket_epochs())
            {
                return None;
            }
        }
        if !out.is_bucket_author_totals_consistent() {
            return None;
        }
        Some(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseHandoverRules {
    pub window_epochs: u64,
    pub grace_epochs: u64,
}

impl ReleaseHandoverRules {
    pub const PHASE2: Self = Self {
        window_epochs: 43_200,
        grace_epochs: 43_200,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseAuthorityPhase {
    Keyholders,
    Network { keys_retired_at_epoch: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputeVote {
    pub largest_share_bps: u64,
    pub authors_for_half: u64,
}

impl ComputeVote {
    pub const fn is_meaningful(&self) -> bool {
        self.largest_share_bps <= COMPUTE_VOTE_MAX_AUTHOR_BPS
            && self.authors_for_half >= COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedComputeWindow {
    window_epochs: u64,
    first_epoch: Option<u64>,
    last_epoch: Option<u64>,
    buckets: BTreeMap<u64, BTreeMap<Address, u64>>,
}

impl SealedComputeWindow {
    pub fn new(window_epochs: u64) -> Self {
        Self {
            window_epochs: window_epochs.max(1),
            first_epoch: None,
            last_epoch: None,
            buckets: BTreeMap::new(),
        }
    }

    fn bucket_epochs(&self) -> u64 {
        self.window_epochs.div_ceil(WINDOW_BUCKETS).max(1)
    }

    pub fn observe_seal(
        &mut self,
        epoch: u64,
        shares: impl IntoIterator<Item = (Address, u64)>,
    ) -> bool {
        if let Some(last) = self.last_epoch
            && epoch <= last
        {
            return false;
        }
        self.last_epoch = Some(epoch);
        let width = self.bucket_epochs();
        let bucket = self.buckets.entry(epoch / width).or_default();
        for (author, weight) in shares {
            if weight > 0 {
                let w = bucket.entry(author).or_default();
                *w = w.saturating_add(weight);
            }
        }
        let window_start = epoch.saturating_sub(self.window_epochs - 1);
        self.buckets
            .retain(|idx, _| (u128::from(*idx) + 1) * u128::from(width) > u128::from(window_start));
        self.first_epoch = self
            .buckets
            .keys()
            .next()
            .map(|idx| idx.saturating_mul(width));
        true
    }

    pub fn compute_vote(&self) -> ComputeVote {
        let weights = self.weights();
        let total: u128 = weights.values().map(|w| u128::from(*w)).sum();
        if total == 0 {
            return ComputeVote {
                largest_share_bps: 10_000,
                authors_for_half: 0,
            };
        }
        let mut vals: Vec<u128> = weights.values().map(|w| u128::from(*w)).collect();
        vals.sort_unstable_by(|a, b| b.cmp(a));
        let largest = vals[0].saturating_mul(10_000) / total;
        let mut acc = 0u128;
        let mut authors_for_half = 0u64;
        for v in vals {
            acc = acc.saturating_add(v);
            authors_for_half = authors_for_half.saturating_add(1);
            if acc.saturating_mul(2) >= total {
                break;
            }
        }
        ComputeVote {
            largest_share_bps: u64::try_from(largest).unwrap_or(u64::MAX),
            authors_for_half,
        }
    }

    pub fn requires_supermajority(&self) -> bool {
        self.covers_full_window() && self.compute_vote().is_meaningful()
    }

    pub fn covers_full_window(&self) -> bool {
        match (self.first_epoch, self.last_epoch) {
            (Some(first), Some(last)) => {
                last >= first && u128::from(last - first) + 1 >= u128::from(self.window_epochs)
            }
            _ => false,
        }
    }

    pub const fn last_epoch(&self) -> Option<u64> {
        self.last_epoch
    }

    pub fn weights(&self) -> BTreeMap<Address, u64> {
        let mut out: BTreeMap<Address, u64> = BTreeMap::new();
        for bucket in self.buckets.values() {
            for (author, w) in bucket {
                let e = out.entry(*author).or_default();
                *e = e.saturating_add(*w);
            }
        }
        out
    }

    pub fn total_weight(&self) -> u128 {
        self.buckets
            .values()
            .flat_map(|b| b.values())
            .map(|w| u128::from(*w))
            .sum()
    }

    pub fn to_text(&self) -> String {
        self.closed_buckets_text() + &self.open_bucket_text()
    }

    pub fn open_bucket(&self) -> Option<u64> {
        self.last_epoch.map(|e| e / self.bucket_epochs())
    }

    pub fn closed_buckets_text(&self) -> String {
        let open = self.open_bucket();
        let mut out = format!("window={}\n", self.window_epochs);
        for (idx, bucket) in &self.buckets {
            if Some(*idx) != open {
                Self::bucket_lines(&mut out, *idx, bucket);
            }
        }
        out
    }

    pub fn open_bucket_text(&self) -> String {
        let mut out = format!("window={}\n", self.window_epochs);
        if let (Some(first), Some(last)) = (self.first_epoch, self.last_epoch) {
            out.push_str(&format!("first={first}\nlast={last}\n"));
        }
        if let Some(open) = self.open_bucket()
            && let Some(bucket) = self.buckets.get(&open)
        {
            Self::bucket_lines(&mut out, open, bucket);
        }
        out
    }

    fn bucket_lines(out: &mut String, idx: u64, bucket: &BTreeMap<Address, u64>) {
        for (author, w) in bucket {
            out.push_str(&format!("b={idx} {} {w}\n", hex_encode(&author.0)));
        }
    }

    pub fn from_text(text: &str, window_epochs: u64) -> Self {
        Self::parse(text, window_epochs).unwrap_or_else(|| Self::new(window_epochs))
    }

    fn parse(text: &str, window_epochs: u64) -> Option<Self> {
        if text.len() > MAX_COMPUTE_WINDOW_TEXT_BYTES {
            return None;
        }
        let mut out = Self::new(window_epochs);
        let mut line_count = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            line_count = line_count.checked_add(1)?;
            if line_count > MAX_COMPUTE_WINDOW_LINES {
                return None;
            }
            let (key, val) = trimmed.split_once('=')?;
            match key {
                "window" => {
                    if val.parse::<u64>().ok()? != out.window_epochs {
                        return None;
                    }
                }
                "first" => {
                    if out.first_epoch.is_some() {
                        return None;
                    }
                    out.first_epoch = Some(val.parse().ok()?);
                }
                "last" => {
                    if out.last_epoch.is_some() {
                        return None;
                    }
                    out.last_epoch = Some(val.parse().ok()?);
                }
                "b" => {
                    let mut parts = val.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let author = Address(decode_hex_32(parts.next()?)?);
                    let w: u64 = parts.next()?.parse().ok()?;
                    if parts.next().is_some() {
                        return None;
                    }
                    if !out.buckets.contains_key(&idx)
                        && out.buckets.len() >= MAX_COMPUTE_WINDOW_BUCKETS
                    {
                        return None;
                    }
                    let bucket = out.buckets.entry(idx).or_default();
                    if bucket.len() >= MAX_COMPUTE_WINDOW_SIGNERS_PER_BUCKET {
                        return None;
                    }
                    if bucket.insert(author, w).is_some() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if out.first_epoch.is_some() != out.last_epoch.is_some() || out.first_epoch > out.last_epoch
        {
            return None;
        }
        if let Some(first) = out.first_epoch {
            let width = out.bucket_epochs();
            out.buckets
                .retain(|idx, _| (u128::from(*idx) + 1) * u128::from(width) > u128::from(first));
        }
        if out.buckets.keys().next_back().copied() > out.open_bucket() {
            return None;
        }
        Some(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseBuildSignal {
    pub build_hash: Hash32,
    pub source_tree_root: Hash32,
    pub toolchain_digest: Hash32,
    pub signer: PublicKey,
    pub signature: Vec<u8>,
}

impl ReleaseBuildSignal {
    pub fn digest(
        build_hash: &Hash32,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Hash32 {
        domain_hash(
            REPRO_BUILD_ATTEST_DOMAIN,
            &[
                build_hash.as_bytes(),
                source_tree_root.as_bytes(),
                toolchain_digest.as_bytes(),
            ],
        )
    }

    pub fn sign(
        miner: &mut Keypair,
        build_hash: Hash32,
        source_tree_root: Hash32,
        toolchain_digest: Hash32,
    ) -> Option<Self> {
        let signer = miner.public_key();
        if !is_agile_pq_scheme(signer.scheme) {
            return None;
        }
        let digest = Self::digest(&build_hash, &source_tree_root, &toolchain_digest);
        let signature = sign_agile_envelope(miner, digest.as_bytes()).ok()?;
        Some(Self {
            build_hash,
            source_tree_root,
            toolchain_digest,
            signer,
            signature,
        })
    }

    pub fn signer_address(&self) -> Address {
        self.signer.to_address()
    }

    pub fn signed_digest(&self) -> Hash32 {
        Self::digest(
            &self.build_hash,
            &self.source_tree_root,
            &self.toolchain_digest,
        )
    }

    #[must_use]
    pub fn verify(&self) -> bool {
        is_agile_pq_scheme(self.signer.scheme)
            && is_valid_self_contained_agile_sig_bytes(&self.signature)
            && self.signature.first() == Some(&(self.signer.scheme as u8))
            && verify_agile_signature_bytes(
                &self.signer,
                self.signed_digest().as_bytes(),
                &self.signature,
                None,
                None,
            )
            .is_ok()
    }

    pub fn to_text(&self) -> String {
        format!(
            "format={RELEASE_SIGNAL_FORMAT}\nbuild_hash={}\nsource_tree_root={}\ntoolchain_digest={}\nsigner={}\nsignature={}\n",
            self.build_hash.to_hex(),
            self.source_tree_root.to_hex(),
            self.toolchain_digest.to_hex(),
            self.signer.merkle_root.to_hex(),
            hex_encode(&self.signature)
        )
    }

    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_SIGNAL_BYTES {
            return None;
        }
        let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
        let mut line_count = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            line_count = line_count.checked_add(1)?;
            if line_count > MAX_RELEASE_SIGNAL_LINES || fields.len() >= 6 {
                return None;
            }
            let (k, v) = line.split_once('=')?;
            if fields.insert(k.trim(), v.trim()).is_some() {
                return None;
            }
        }
        if fields.len() != 6 || fields.get("format") != Some(&RELEASE_SIGNAL_FORMAT) {
            return None;
        }
        let hash = |k: &str| decode_hex_32(fields.get(k)?).map(Hash32);
        let signature =
            decode_hex_bounded(fields.get("signature")?, 1, MAX_RELEASE_SINGLE_SIG_BYTES)?;
        if !is_valid_self_contained_agile_sig_bytes(&signature) {
            return None;
        }
        let scheme = SignatureScheme::from_u8(signature[0])?;
        Some(Self {
            build_hash: hash("build_hash")?,
            source_tree_root: hash("source_tree_root")?,
            toolchain_digest: hash("toolchain_digest")?,
            signer: PublicKey {
                scheme,
                merkle_root: hash("signer")?,
            },
            signature,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalRefused {
    BadSignature,
    NotARebuild,
    NotAComputeNode,
    TooManyBuilds,
    TooManySigners,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseSignalTally {
    by_digest: BTreeMap<Hash32, (Hash32, BTreeSet<Address>)>,
}

impl ReleaseSignalTally {
    pub fn add(
        &mut self,
        signal: &ReleaseBuildSignal,
        weights: &BTreeMap<Address, u64>,
        evicted: &mut Option<Hash32>,
    ) -> Result<bool, SignalRefused> {
        let signer = signal.signer_address();
        let signer_weight = weights.get(&signer).copied().unwrap_or(0);
        if signer_weight == 0 {
            return Err(SignalRefused::NotAComputeNode);
        }
        let digest = signal.signed_digest();
        if self
            .by_digest
            .get(&digest)
            .is_some_and(|(_, signers)| signers.contains(&signer))
        {
            return Ok(false);
        }
        if !signal.verify() {
            return Err(SignalRefused::BadSignature);
        }
        if signal.source_tree_root == Hash32::ZERO || signal.toolchain_digest == Hash32::ZERO {
            return Err(SignalRefused::NotARebuild);
        }
        // Each compute node holds at most 1 active signal across all tracked digests: moving a
        // vote to a new digest replaces the signer's prior signal cleanly (and reclaims that slot
        // if it becomes empty), preventing a single miner from occupying all 16 build slots.
        let prior_digest = self.by_digest.iter().find_map(|(d, (_, signers))| {
            (*d != digest && signers.contains(&signer)).then_some(*d)
        });
        let prior_slot_will_empty = prior_digest
            .and_then(|d| self.by_digest.get(&d))
            .is_some_and(|(_, signers)| signers.len() == 1);

        let mut victim_to_evict: Option<Hash32> = None;
        if !self.by_digest.contains_key(&digest) {
            let effective_len = self
                .by_digest
                .len()
                .saturating_sub(usize::from(prior_slot_will_empty));
            if effective_len >= MAX_TRACKED_RELEASE_BUILDS {
                let weakest = self
                    .by_digest
                    .iter()
                    .map(|(d, (_, signers))| {
                        let mut w = Self::signed_weight(signers, weights);
                        if Some(*d) == prior_digest {
                            w = w.saturating_sub(u128::from(signer_weight));
                        }
                        (w, *d)
                    })
                    .min();
                match weakest {
                    Some((w, d)) if w < u128::from(signer_weight) => {
                        victim_to_evict = Some(d);
                    }
                    _ => return Err(SignalRefused::TooManyBuilds),
                }
            }
        }
        let mut weakest_signer_to_evict: Option<Address> = None;
        if let Some((_, signers)) = self.by_digest.get(&digest)
            && signers.len() >= MAX_SIGNERS_PER_RELEASE_DIGEST
        {
            let weakest_signer = signers
                .iter()
                .map(|a| (weights.get(a).copied().unwrap_or(0), *a))
                .min();
            match weakest_signer {
                Some((w, addr)) if w < signer_weight => {
                    weakest_signer_to_evict = Some(addr);
                }
                _ => return Err(SignalRefused::TooManySigners),
            }
        }

        // All admission checks passed; now apply mutations atomically.
        if let Some(old_d) = prior_digest {
            let remove_old = if let Some((_, old_signers)) = self.by_digest.get_mut(&old_d) {
                old_signers.remove(&signer);
                old_signers.is_empty()
            } else {
                false
            };
            if remove_old {
                self.by_digest.remove(&old_d);
            }
        }
        if let Some(victim) = victim_to_evict {
            self.by_digest.remove(&victim);
            *evicted = Some(victim);
        }
        if let Some(weak_addr) = weakest_signer_to_evict
            && let Some((_, signers)) = self.by_digest.get_mut(&digest)
        {
            signers.remove(&weak_addr);
        }
        Ok(self
            .by_digest
            .entry(digest)
            .or_insert_with(|| (signal.build_hash, BTreeSet::new()))
            .1
            .insert(signer))
    }

    fn signed_weight(signers: &BTreeSet<Address>, weights: &BTreeMap<Address, u64>) -> u128 {
        signers
            .iter()
            .map(|a| u128::from(weights.get(a).copied().unwrap_or(0)))
            .sum()
    }

    pub(crate) fn signed_weight_for_build(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
    ) -> u128 {
        let mut union_signers: BTreeSet<Address> = BTreeSet::new();
        for (b, signers) in self.by_digest.values() {
            if b == build_hash {
                for s in signers {
                    union_signers.insert(*s);
                }
            }
        }
        Self::signed_weight(&union_signers, weights)
    }

    pub fn backing_bps(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
        total_weight: u128,
    ) -> u64 {
        work_ratio_bps(
            self.signed_weight_for_build(build_hash, weights),
            total_weight,
        )
    }

    pub fn is_backed(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
        total_weight: u128,
    ) -> bool {
        self.backing_bps(build_hash, weights, total_weight) >= REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS
    }

    pub fn build_hashes(&self) -> BTreeSet<Hash32> {
        self.by_digest.values().map(|(b, _)| *b).collect()
    }
}

// ── XCRSIG01 Compact Release-Signal Store Wire Codec ────────────────────────────────────────────

/// 8-byte binary header magic for persisted compact release-signal logs (`"XCRSIG01"`).
pub const SIGNAL_LOG_MAGIC: [u8; 8] = *b"XCRSIG01";

/// Maximum byte size of a single digest's `XCRSIG01` release-signal log (`64 MiB`).
pub const MAX_SIGNAL_LOG_BYTES: usize = 64 * 1024 * 1024;

/// SHAKE256-256 domain tag for authenticating/digesting `XCRSIG01` release-signal store files.
pub const RELEASE_SIGNAL_STORE_DOMAIN: &str = "XCR.RELEASE.SIGNAL_STORE.V1";

/// Encodes one length-prefixed UTF-8 release-signal record for appending to an `XCRSIG01` log,
/// prepending [`SIGNAL_LOG_MAGIC`] when `include_header` is `true`.
///
/// Returns `None` if `signal_text` is empty or exceeds [`MAX_RELEASE_SIGNAL_BYTES`].
#[must_use]
pub fn encode_signal_log_record(signal_text: &str, include_header: bool) -> Option<Vec<u8>> {
    let payload = signal_text.as_bytes();
    if payload.is_empty() || payload.len() > MAX_RELEASE_SIGNAL_BYTES {
        return None;
    }
    let header_len = if include_header {
        SIGNAL_LOG_MAGIC.len()
    } else {
        0
    };
    let len_u32 = u32::try_from(payload.len()).ok()?;
    let mut out = Vec::with_capacity(header_len + 4 + payload.len());
    if include_header {
        out.extend_from_slice(&SIGNAL_LOG_MAGIC);
    }
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// Encodes a slice of release-signal text records into a complete `XCRSIG01` binary log,
/// enforcing [`MAX_SIGNERS_PER_RELEASE_DIGEST`], [`MAX_RELEASE_SIGNAL_BYTES`], and
/// [`MAX_SIGNAL_LOG_BYTES`].
#[must_use]
pub fn encode_signal_log(records: &[String]) -> Option<Vec<u8>> {
    if records.len() > MAX_SIGNERS_PER_RELEASE_DIGEST {
        return None;
    }
    let mut out = Vec::with_capacity(SIGNAL_LOG_MAGIC.len() + records.len() * 64);
    out.extend_from_slice(&SIGNAL_LOG_MAGIC);
    for rec in records {
        let payload = rec.as_bytes();
        if payload.is_empty() || payload.len() > MAX_RELEASE_SIGNAL_BYTES {
            return None;
        }
        let next_len = out.len().checked_add(4)?.checked_add(payload.len())?;
        if next_len > MAX_SIGNAL_LOG_BYTES {
            return None;
        }
        let len_u32 = u32::try_from(payload.len()).ok()?;
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(payload);
    }
    Some(out)
}

/// Decodes up to [`MAX_SIGNERS_PER_RELEASE_DIGEST`] release-signal text records from an
/// `XCRSIG01` binary log, stopping cleanly on a truncated trailing record and returning `None`
/// only when the header magic is invalid or `bytes` exceeds [`MAX_SIGNAL_LOG_BYTES`].
#[must_use]
pub fn decode_signal_log(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() > MAX_SIGNAL_LOG_BYTES
        || bytes.len() < SIGNAL_LOG_MAGIC.len()
        || bytes[..SIGNAL_LOG_MAGIC.len()] != SIGNAL_LOG_MAGIC
    {
        return None;
    }
    let mut pos = SIGNAL_LOG_MAGIC.len();
    let mut out = Vec::new();
    while pos < bytes.len() && out.len() < MAX_SIGNERS_PER_RELEASE_DIGEST {
        let Some(len_end) = pos.checked_add(4) else {
            break;
        };
        let Some(len_slice) = bytes.get(pos..len_end) else {
            break;
        };
        let Ok(len_arr) = <[u8; 4]>::try_from(len_slice) else {
            break;
        };
        let len = u32::from_le_bytes(len_arr) as usize;
        if len == 0 || len > MAX_RELEASE_SIGNAL_BYTES {
            break;
        }
        let Some(payload_end) = len_end.checked_add(len) else {
            break;
        };
        let Some(payload) = bytes.get(len_end..payload_end) else {
            break;
        };
        pos = payload_end;
        if let Ok(text) = core::str::from_utf8(payload) {
            out.push(text.to_owned());
        }
    }
    Some(out)
}

/// Computes the canonical domain-separated integrity digest (`XCR.RELEASE.SIGNAL_STORE.V1`) over
/// an `XCRSIG01` release-signal log (optionally keyed by a local 32-byte store secret).
#[must_use]
pub fn release_signal_store_digest(key: &[u8; 32], log_bytes: &[u8]) -> Hash32 {
    domain_hash_shake256_256(RELEASE_SIGNAL_STORE_DOMAIN, &[key, log_bytes])
}
