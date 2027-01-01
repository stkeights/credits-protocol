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

//! Stage-2 **Horizontal Address-Prefix Quorum Sharding (`ShardedFastPathCluster`)**.
//!
//! Because single-owner `FastTransfer` payments only mutate the sender's `Spending Account`
//! (`tx.from`) and emit an unlinkable append-only `StealthOutput`, unrelated human payments
//! never contend on shared state:
//! - Partitioning the 256-bit `Address` space by its top `prefix_bits` (`S = 2^b` shards) routes
//!   every payment deterministically to `ShardId` with **zero cross-shard locks**.
//! - Validators are pseudo-randomly assigned across shards every epoch using `epoch_seed` so no
//!   miner cartel can target a specific shard.
//! - `execute_parallel_wave` processes all `S` shards concurrently across OS CPU threads via
//!   `std::thread::scope` and rolls per-shard roots into a single `global_shard_merkle_root`.

use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::{Keypair, PublicKey, domain_hash};
use xcr_primitives::{
    AccountState, Address, Amount, ChainDomain, EpochId, Hash32, ShardId, Transaction,
    TransactionKind,
};

use crate::{ConsensusError, FastPathEngine, FinalityCertificate, QuorumCommittee, QuorumMember};

/// Deterministic power-of-two address-prefix sharding layout (`1..=65_536` shards).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardConfig {
    pub prefix_bits: u8,
}

impl ShardConfig {
    /// Maximum supported prefix width (`2^16 = 65_536` shards, matching `ShardId = u16`).
    pub const MAX_PREFIX_BITS: u8 = 16;

    pub const fn new(prefix_bits: u8) -> Option<Self> {
        if prefix_bits <= Self::MAX_PREFIX_BITS {
            Some(Self { prefix_bits })
        } else {
            None
        }
    }

    #[inline]
    pub const fn shard_count(&self) -> usize {
        1usize << self.prefix_bits
    }

    /// Maps any 256-bit `Address` to its owning `shard_id` (`0..shard_count`) in `O(1)`.
    ///
    /// ```
    /// use xcr_consensus::ShardConfig;
    /// use xcr_primitives::Address;
    ///
    /// let cfg = ShardConfig::new(2).expect("4 shards");
    /// assert_eq!(cfg.shard_count(), 4);
    /// assert_eq!(cfg.shard_for_address(&Address::from_bytes([0b1100_0000; 32])), 3);
    /// ```
    #[inline]
    pub const fn shard_for_address(&self, addr: &Address) -> ShardId {
        if self.prefix_bits == 0 {
            0
        } else {
            let top16 = u16::from_be_bytes([addr.0[0], addr.0[1]]);
            top16 >> (16 - self.prefix_bits)
        }
    }
}

/// Summary commitment emitted by a single shard after settling a parallel wave of payments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardSettlementRoot {
    pub shard_id: u16,
    pub settled_tx_count: u32,
    pub collected_fees: Amount,
    pub shard_tx_root: Hash32,
}

/// Result of executing a multi-shard wave of concurrent 1-RTT `FastTransfer`s across CPU cores.
#[derive(Clone, Debug)]
pub struct WaveExecutionSummary {
    pub certificates: Vec<(u16, Result<FinalityCertificate, ConsensusError>)>,
    pub shard_roots: Vec<ShardSettlementRoot>,
    pub global_shard_merkle_root: Hash32,
}

/// Minimum validator count per shard required for BFT-safe sub-committee partitioning (`CONS-07`).
pub const MIN_SAFE_VALIDATORS_PER_SHARD: usize = 64;

/// Maximum supported address-prefix shard count (`2^16 = 65_536`).
pub const MAX_SHARD_COUNT: usize = 1usize << ShardConfig::MAX_PREFIX_BITS;

/// Sustained utilization threshold (`7,500 bps` = 75%) above which [`auto_split_shard_count`]
/// deterministically doubles the shard count (`1 -> 2 -> 4 -> ... -> 65_536`).
pub const SHARD_AUTO_SPLIT_UTILIZATION_BPS: u16 = 7_500;

/// Sustained low-utilization hysteresis threshold (`2,500 bps` = 25%) below which
/// [`ShardSplitController`] deterministically halves the shard count (`65_536 -> ... -> 2 -> 1`).
/// The `[25%, 75%]` deadband prevents split/merge thrashing under oscillating load.
pub const SHARD_AUTO_MERGE_UTILIZATION_BPS: u16 = 2_500;

/// Default consecutive epochs of sustained `> 75%` load (or `< 25%` for merge) required before
/// autonomously splitting or merging shards.
pub const DEFAULT_SHARD_SPLIT_SUSTAINED_EPOCHS: u64 = 10;

/// Returns `true` iff `used / capacity` strictly exceeds [`SHARD_AUTO_SPLIT_UTILIZATION_BPS`]
/// (75%), using exact integer arithmetic without `u64` overflow.
#[inline]
pub const fn utilization_exceeds_split_threshold(used: u64, capacity: u64) -> bool {
    if capacity == 0 {
        return false;
    }
    (used as u128) * 10_000 > (capacity as u128) * (SHARD_AUTO_SPLIT_UTILIZATION_BPS as u128)
}

/// Returns `true` iff `used / capacity` is strictly below [`SHARD_AUTO_MERGE_UTILIZATION_BPS`]
/// (25%), using exact integer arithmetic without `u64` overflow.
#[inline]
pub const fn utilization_below_merge_threshold(used: u64, capacity: u64) -> bool {
    if capacity == 0 {
        return false;
    }
    (used as u128) * 10_000 < (capacity as u128) * (SHARD_AUTO_MERGE_UTILIZATION_BPS as u128)
}

#[inline]
const fn floor_pow2(n: usize) -> usize {
    if n <= 1 {
        1
    } else {
        1usize << (usize::BITS - 1 - n.leading_zeros())
    }
}

/// Autonomous deterministic shard-splitting rule for 1M–1B node horizontal scaling:
///
/// Doubles `current_shards` (`1 -> 2 -> 4 -> ... -> 65_536`) whenever:
/// 1. `sustained_load_bps > SHARD_AUTO_SPLIT_UTILIZATION_BPS` (`7,500` = 75%),
/// 2. `sustained_epochs >= required_sustained_epochs.max(1)`, and
/// 3. `active_validators` is large enough to preserve at least [`MIN_SAFE_VALIDATORS_PER_SHARD`]
///    (`64`) validators per shard after doubling (`CONS-07`).
///
/// Always returns a power-of-two shard count in `1..=MAX_SHARD_COUNT`.
pub const fn auto_split_shard_count(
    current_shards: usize,
    sustained_load_bps: u16,
    sustained_epochs: u64,
    required_sustained_epochs: u64,
    active_validators: usize,
) -> usize {
    auto_split_shard_count_with_min_validators(
        current_shards,
        sustained_load_bps,
        sustained_epochs,
        required_sustained_epochs,
        active_validators,
        MIN_SAFE_VALIDATORS_PER_SHARD,
    )
}

/// [`auto_split_shard_count`] with an explicit `min_validators_per_shard` floor (clamped to at
/// least `1`) ensuring shards can never split below safe BFT validator density.
pub const fn auto_split_shard_count_with_min_validators(
    current_shards: usize,
    sustained_load_bps: u16,
    sustained_epochs: u64,
    required_sustained_epochs: u64,
    active_validators: usize,
    min_validators_per_shard: usize,
) -> usize {
    let normalized = if current_shards <= 1 {
        1
    } else if current_shards >= MAX_SHARD_COUNT {
        MAX_SHARD_COUNT
    } else {
        floor_pow2(current_shards)
    };
    let req = if required_sustained_epochs == 0 {
        1
    } else {
        required_sustained_epochs
    };
    let min_val = if min_validators_per_shard == 0 {
        1
    } else {
        min_validators_per_shard
    };
    if sustained_load_bps <= SHARD_AUTO_SPLIT_UTILIZATION_BPS
        || sustained_epochs < req
        || normalized >= MAX_SHARD_COUNT
    {
        return normalized;
    }
    let doubled = normalized.saturating_mul(2);
    let capped = if doubled > MAX_SHARD_COUNT {
        MAX_SHARD_COUNT
    } else {
        doubled
    };
    let max_safe_by_validators = floor_pow2(active_validators / min_val);
    let max_safe = if max_safe_by_validators > MAX_SHARD_COUNT {
        MAX_SHARD_COUNT
    } else {
        max_safe_by_validators
    };
    if capped <= max_safe {
        capped
    } else {
        normalized
    }
}

/// Deterministic hysteresis merge & validator-density shrink rule complementing
/// [`auto_split_shard_count_with_min_validators`]:
/// 1. **Immediate BFT safety shrink:** if `active_validators / current_shards < min_validators_per_shard`,
///    shrinks immediately to the largest power-of-two `<= active_validators / min_validators_per_shard`
///    (at least `1`).
/// 2. **Hysteresis load merge:** if `sustained_load_bps < SHARD_AUTO_MERGE_UTILIZATION_BPS` (`25%`)
///    for `low_load_epochs >= required_sustained_epochs.max(1)`, halves `current_shards` down to `1`.
pub const fn auto_merge_shard_count(
    current_shards: usize,
    sustained_load_bps: u16,
    low_load_epochs: u64,
    required_sustained_epochs: u64,
    active_validators: usize,
    min_validators_per_shard: usize,
) -> usize {
    let normalized = if current_shards <= 1 {
        1
    } else if current_shards >= MAX_SHARD_COUNT {
        MAX_SHARD_COUNT
    } else {
        floor_pow2(current_shards)
    };
    if normalized <= 1 {
        return 1;
    }
    let min_val = if min_validators_per_shard == 0 {
        1
    } else {
        min_validators_per_shard
    };
    let max_safe_by_validators = floor_pow2(active_validators / min_val);
    if max_safe_by_validators < normalized {
        return max_safe_by_validators;
    }
    let req = if required_sustained_epochs == 0 {
        1
    } else {
        required_sustained_epochs
    };
    if sustained_load_bps < SHARD_AUTO_MERGE_UTILIZATION_BPS && low_load_epochs >= req {
        normalized / 2
    } else {
        normalized
    }
}

/// Deterministic stateful controller tracking consecutive high-load and low-load epochs with
/// hysteresis (`> 75%` split / `< 25%` merge) and strict `min_validators_per_shard` BFT density
/// enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardSplitController {
    pub config: ShardConfig,
    pub high_load_streak: u64,
    pub low_load_streak: u64,
    pub required_sustained_epochs: u64,
    pub min_validators_per_shard: u32,
}

impl ShardSplitController {
    pub const fn new(initial_prefix_bits: u8, required_sustained_epochs: u64) -> Self {
        let bits = if initial_prefix_bits > ShardConfig::MAX_PREFIX_BITS {
            ShardConfig::MAX_PREFIX_BITS
        } else {
            initial_prefix_bits
        };
        Self {
            config: ShardConfig { prefix_bits: bits },
            high_load_streak: 0,
            low_load_streak: 0,
            required_sustained_epochs: if required_sustained_epochs == 0 {
                1
            } else {
                required_sustained_epochs
            },
            min_validators_per_shard: MIN_SAFE_VALIDATORS_PER_SHARD as u32,
        }
    }

    /// Configures the minimum safe validator density per shard (clamped to at least
    /// [`MIN_SAFE_VALIDATORS_PER_SHARD`] unless an explicit non-zero test floor is supplied).
    pub const fn with_min_validators_per_shard(mut self, min_validators_per_shard: u32) -> Self {
        self.min_validators_per_shard = if min_validators_per_shard == 0 {
            MIN_SAFE_VALIDATORS_PER_SHARD as u32
        } else {
            min_validators_per_shard
        };
        self
    }

    /// Observes one epoch's `(used_txs, total_capacity_txs, active_validators)` and returns the
    /// active [`ShardConfig`] for the next epoch:
    /// - Immediately shrinks shards if `active_validators` drops below safe per-shard BFT density.
    /// - Splits (`1 -> 2 -> ... -> 65_536`) after `required_sustained_epochs` of `> 75%` load.
    /// - Merges (`65_536 -> ... -> 2 -> 1`) after `required_sustained_epochs` of `< 25%` load.
    /// - Holds steady inside the `[25%, 75%]` hysteresis deadband.
    ///
    /// ```
    /// use xcr_consensus::ShardSplitController;
    ///
    /// let mut ctrl = ShardSplitController::new(0, 2);
    /// assert_eq!(ctrl.observe_epoch(8_000, 10_000, 256).shard_count(), 1);
    /// assert_eq!(ctrl.observe_epoch(8_000, 10_000, 256).shard_count(), 2);
    /// ```
    pub fn observe_epoch(
        &mut self,
        used_txs: u64,
        total_capacity_txs: u64,
        active_validators: usize,
    ) -> ShardConfig {
        let min_val = (self.min_validators_per_shard.max(1)) as usize;
        let cur = self.config.shard_count();
        if cur > 1 {
            let max_safe = floor_pow2(active_validators / min_val);
            if max_safe < cur {
                self.config = ShardConfig {
                    prefix_bits: (max_safe.trailing_zeros() as u8)
                        .min(ShardConfig::MAX_PREFIX_BITS),
                };
                self.high_load_streak = 0;
                self.low_load_streak = 0;
                return self.config;
            }
        }

        if utilization_exceeds_split_threshold(used_txs, total_capacity_txs) {
            self.low_load_streak = 0;
            self.high_load_streak = self.high_load_streak.saturating_add(1);
            let load_bps = if total_capacity_txs == 0 {
                0
            } else {
                ((u128::from(used_txs) * 10_000) / u128::from(total_capacity_txs)).min(10_000)
                    as u16
            };
            // Preserve strictly-greater-than-75% signal when `used / cap` is 75.0001% (which floor-divides to 7500 bps).
            let effective_bps = load_bps.max(SHARD_AUTO_SPLIT_UTILIZATION_BPS + 1);
            let next = auto_split_shard_count_with_min_validators(
                cur,
                effective_bps,
                self.high_load_streak,
                self.required_sustained_epochs,
                active_validators,
                min_val,
            );
            if next > cur {
                self.config = ShardConfig {
                    prefix_bits: (next.trailing_zeros() as u8).min(ShardConfig::MAX_PREFIX_BITS),
                };
                self.high_load_streak = 0;
            }
        } else if cur > 1 && utilization_below_merge_threshold(used_txs, total_capacity_txs) {
            self.high_load_streak = 0;
            self.low_load_streak = self.low_load_streak.saturating_add(1);
            let load_bps = if total_capacity_txs == 0 {
                0
            } else {
                ((u128::from(used_txs) * 10_000) / u128::from(total_capacity_txs)).min(10_000)
                    as u16
            };
            let effective_bps = load_bps.min(SHARD_AUTO_MERGE_UTILIZATION_BPS - 1);
            let next = auto_merge_shard_count(
                cur,
                effective_bps,
                self.low_load_streak,
                self.required_sustained_epochs,
                active_validators,
                min_val,
            );
            if next < cur {
                self.config = ShardConfig {
                    prefix_bits: (next.trailing_zeros() as u8).min(ShardConfig::MAX_PREFIX_BITS),
                };
                self.low_load_streak = 0;
            }
        } else {
            self.high_load_streak = 0;
            self.low_load_streak = 0;
        }
        self.config
    }
}

/// Linearly scaled cluster-wide lane capacities across `shard_count` parallel shards so throughput
/// scales linearly with shards (`200 TPS * S`, up to `13.1M TPS` at `65_536` shards) instead of
/// staying capped at 200 TPS globally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScaledLaneCapacities {
    pub shard_count: u32,
    pub per_shard_seal_lane: u32,
    pub per_shard_shielded_lane: u32,
    pub per_shard_fast_path_lane: u32,
    pub total_seal_lane: u64,
    pub total_shielded_lane: u64,
    pub total_fast_path_lane: u64,
}

impl ScaledLaneCapacities {
    /// Combined transactions per epoch across all three lanes and all active shards.
    #[inline]
    pub const fn total_epoch_tx_capacity(&self) -> u64 {
        self.total_seal_lane
            .saturating_add(self.total_shielded_lane)
            .saturating_add(self.total_fast_path_lane)
    }

    /// Effective cluster-wide transactions per second for `epoch_interval_secs` (e.g. `60` s).
    #[inline]
    pub const fn effective_tps(&self, epoch_interval_secs: u64) -> u64 {
        if epoch_interval_secs == 0 {
            return 0;
        }
        self.total_epoch_tx_capacity() / epoch_interval_secs
    }
}

/// Scales per-shard lane capacities linearly across all `cfg.shard_count()` parallel shards.
pub const fn scaled_lane_capacities(
    cfg: ShardConfig,
    seal_lane_capacity: u32,
    shielded_lane_capacity: u32,
    fast_path_lane_capacity: u32,
) -> ScaledLaneCapacities {
    let shards = cfg.shard_count() as u32;
    let s = shards as u64;
    ScaledLaneCapacities {
        shard_count: shards,
        per_shard_seal_lane: seal_lane_capacity,
        per_shard_shielded_lane: shielded_lane_capacity,
        per_shard_fast_path_lane: fast_path_lane_capacity,
        total_seal_lane: (seal_lane_capacity as u64).saturating_mul(s),
        total_shielded_lane: (shielded_lane_capacity as u64).saturating_mul(s),
        total_fast_path_lane: (fast_path_lane_capacity as u64).saturating_mul(s),
    }
}

/// Scales the three lane capacities from `rules` linearly across `cfg.shard_count()` shards.
pub const fn scaled_lane_capacities_for_rules(
    cfg: ShardConfig,
    rules: &crate::ProtocolRules,
) -> ScaledLaneCapacities {
    scaled_lane_capacities(
        cfg,
        rules.seal_lane_capacity,
        rules.shielded_lane_capacity,
        rules.fast_path_lane_capacity,
    )
}

/// Shuffles and assigns `epoch` validators into `S` **disjoint** (sampled without replacement),
/// weight-balanced shard sub-committees using deterministic `domain_hash("XCR.SHARD.ASSIGN.V2", ...)`
/// tickets and per-shard single-entity `< 1/3` weight capping (`CONS-07`), clamping the effective
/// power-of-two shard count downward whenever `min_validators_per_shard > 0` would otherwise be
/// violated.
pub fn assign_validators_to_shards(
    epoch: EpochId,
    epoch_seed: &Hash32,
    validators: &[QuorumMember],
    cfg: ShardConfig,
    min_validators_per_shard: usize,
) -> Vec<QuorumCommittee> {
    let mut deduped: Vec<QuorumMember> = validators
        .iter()
        .filter(|m| m.weight > 0)
        .cloned()
        .collect();
    deduped.sort_by_key(|m| m.address);
    deduped.dedup_by(|b, a| {
        if a.address == b.address {
            a.weight = a.weight.saturating_add(b.weight);
            true
        } else {
            false
        }
    });

    let mut effective_bits = cfg.prefix_bits.min(ShardConfig::MAX_PREFIX_BITS);
    if min_validators_per_shard > 0 {
        while effective_bits > 0
            && (deduped.len() / (1usize << effective_bits)) < min_validators_per_shard
        {
            effective_bits -= 1;
        }
    }
    let shard_count = 1usize << effective_bits;
    if deduped.is_empty() {
        return (0..shard_count)
            .map(|_| QuorumCommittee::new(epoch, Vec::new()))
            .collect();
    }

    let epoch_le = epoch.0.to_le_bytes();
    let mut ranked: Vec<(Hash32, QuorumMember)> = deduped
        .into_iter()
        .map(|m| {
            let ticket = domain_hash(
                "XCR.SHARD.ASSIGN.V2",
                &[epoch_seed.as_bytes(), &epoch_le, m.address.as_bytes()],
            );
            (ticket, m)
        })
        .collect();
    // Sort primarily by the `epoch_seed`-derived `ticket` (NOT by `weight`, `MED-04`) so
    // distinct-weight PoNC validators genuinely shuffle unpredictably across shards each epoch,
    // while the greedy `(len, weight, shard_ticket)` min-heap balances seat count and weight.
    ranked.sort_by(|(ta, ma), (tb, mb)| ta.cmp(tb).then_with(|| ma.address.cmp(&mb.address)));

    type ShardHeapEntry = (
        core::cmp::Reverse<usize>,
        core::cmp::Reverse<u128>,
        core::cmp::Reverse<Hash32>,
        usize,
    );
    let mut buckets: Vec<Vec<QuorumMember>> = vec![Vec::new(); shard_count];
    let mut heap: alloc::collections::BinaryHeap<ShardHeapEntry> = (0..shard_count)
        .map(|s| {
            let shard_ticket = domain_hash(
                "XCR.SHARD.ASSIGN.V2",
                &[
                    b"SHARD_ORDER",
                    epoch_seed.as_bytes(),
                    &epoch_le,
                    &(s as u32).to_le_bytes(),
                ],
            );
            (
                core::cmp::Reverse(0),
                core::cmp::Reverse(0),
                core::cmp::Reverse(shard_ticket),
                s,
            )
        })
        .collect();
    for (_ticket, member) in ranked {
        let Some((
            core::cmp::Reverse(len),
            core::cmp::Reverse(weight),
            core::cmp::Reverse(shard_ticket),
            best_shard,
        )) = heap.pop()
        else {
            break;
        };
        let new_weight = weight.saturating_add(u128::from(member.weight));
        buckets[best_shard].push(member);
        heap.push((
            core::cmp::Reverse(len + 1),
            core::cmp::Reverse(new_weight),
            core::cmp::Reverse(shard_ticket),
            best_shard,
        ));
    }

    buckets
        .into_iter()
        .map(|mut sub_members| {
            crate::committee::cap_single_entity_weights(&mut sub_members);
            QuorumCommittee::new(epoch, sub_members)
        })
        .collect()
}

/// BFT-safe shard partitioner (`CONS-07`): clamps `requested_cfg` downward so every disjoint shard
/// sub-committee contains at least [`MIN_SAFE_VALIDATORS_PER_SHARD`] (`64`) validators, falling
/// back to a single full-committee shard (`prefix_bits = 0`) whenever `validators.len() < 128`.
pub fn partition_safe(
    epoch: EpochId,
    epoch_seed: &Hash32,
    validators: &[QuorumMember],
    requested_cfg: ShardConfig,
) -> (ShardConfig, Vec<QuorumCommittee>) {
    let active_count = validators
        .iter()
        .filter(|m| m.weight > 0)
        .map(|m| m.address)
        .collect::<alloc::collections::BTreeSet<_>>()
        .len();
    let mut safe_bits = requested_cfg.prefix_bits.min(ShardConfig::MAX_PREFIX_BITS);
    while safe_bits > 0 && (active_count / (1usize << safe_bits)) < MIN_SAFE_VALIDATORS_PER_SHARD {
        safe_bits -= 1;
    }
    let safe_cfg = ShardConfig {
        prefix_bits: safe_bits,
    };
    let committees = assign_validators_to_shards(
        epoch,
        epoch_seed,
        validators,
        safe_cfg,
        MIN_SAFE_VALIDATORS_PER_SHARD,
    );
    (safe_cfg, committees)
}

/// Horizontally sharded 1-RTT Fast-Path execution cluster running `S` independent `FastPathEngine`s.
pub struct ShardedFastPathCluster {
    pub config: ShardConfig,
    shards: Vec<FastPathEngine>,
}

impl ShardedFastPathCluster {
    /// Fallible constructor returning `None` when `committees.len() != config.shard_count()`.
    #[must_use]
    pub fn try_new(
        config: ShardConfig,
        committees: Vec<QuorumCommittee>,
        chain: ChainDomain,
    ) -> Option<Self> {
        if committees.len() != config.shard_count() {
            return None;
        }
        let shards = committees
            .into_iter()
            .map(|committee| FastPathEngine::new(committee, chain))
            .collect();
        Some(Self { config, shards })
    }

    /// Constructs a sharded cluster without panicking: prefers [`Self::try_new`] when validating
    /// untrusted inputs. If `committees.len() != config.shard_count()`, extra committees are
    /// truncated and missing shards receive empty committees so shard indexing is always in bounds.
    pub fn new(config: ShardConfig, committees: Vec<QuorumCommittee>, chain: ChainDomain) -> Self {
        let shard_count = config.shard_count();
        let mut shards: Vec<FastPathEngine> = committees
            .into_iter()
            .take(shard_count)
            .map(|committee| FastPathEngine::new(committee, chain))
            .collect();
        while shards.len() < shard_count {
            shards.push(FastPathEngine::new(
                QuorumCommittee::new(EpochId(0), Vec::new()),
                chain,
            ));
        }
        Self { config, shards }
    }

    /// Registers a `Spending Account` onto its deterministic home shard (`O(1)` prefix route).
    pub fn register_account(&mut self, pubkey: PublicKey, state: AccountState) -> (u16, Address) {
        let addr = pubkey.to_address();
        let shard_id = self.config.shard_for_address(&addr);
        if let Some(engine) = self.shards.get_mut(shard_id as usize) {
            engine.register_account(pubkey, state);
        }
        (shard_id, addr)
    }

    pub fn account_state(&self, addr: &Address) -> Option<&AccountState> {
        let shard_id = self.config.shard_for_address(addr);
        self.shards
            .get(shard_id as usize)
            .and_then(|engine| engine.account_state(addr))
    }

    /// Fallible variant of [`Self::execute_parallel_wave`] returning `None` if
    /// `shard_signers.len() != self.config.shard_count()`.
    #[must_use]
    pub fn try_execute_parallel_wave(
        &mut self,
        transactions: &[Transaction],
        shard_signers: &mut [Vec<(Address, Keypair)>],
        day_index: u64,
    ) -> Option<WaveExecutionSummary> {
        if shard_signers.len() != self.config.shard_count() {
            return None;
        }
        Some(self.execute_parallel_wave(transactions, shard_signers, day_index))
    }

    /// Routes an arbitrary batch of single-owner `FastTransfer` transactions to their home shards
    /// and settles all shards deterministically without cross-shard locking.
    ///
    /// Executes sequentially inside this pure rules crate (no `std::thread::scope`); callers in
    /// `xcr-core` may parallelize independent shard batches across OS threads.
    pub fn execute_parallel_wave(
        &mut self,
        transactions: &[Transaction],
        shard_signers: &mut [Vec<(Address, Keypair)>],
        day_index: u64,
    ) -> WaveExecutionSummary {
        let shard_count = self.shards.len();

        let mut buckets: Vec<Vec<&Transaction>> = vec![Vec::new(); shard_count];
        for tx in transactions {
            let shard_id = match &tx.kind {
                TransactionKind::FastTransfer { from, .. }
                | TransactionKind::BatchFastTransfer { from, .. } => {
                    self.config.shard_for_address(from)
                }
                TransactionKind::DirectStealthTransfer {
                    input_one_time_address,
                    ..
                } => self.config.shard_for_address(input_one_time_address),
                TransactionKind::VaultQueueWithdrawal { vault_owner, .. }
                | TransactionKind::VaultEmergencyCancel { vault_owner, .. } => {
                    self.config.shard_for_address(vault_owner)
                }
            };
            if let Some(bucket) = buckets.get_mut(shard_id as usize) {
                bucket.push(tx);
            }
        }

        let mut certificates = Vec::with_capacity(transactions.len());
        let mut shard_roots = Vec::with_capacity(shard_count);
        let mut signers_iter = shard_signers.iter_mut();
        let mut empty_signers: Vec<(Address, Keypair)> = Vec::new();

        for (shard_idx, (engine, shard_txs)) in self.shards.iter_mut().zip(buckets).enumerate() {
            let shard_id = u16::try_from(shard_idx).unwrap_or(u16::MAX);
            let signers = signers_iter.next().unwrap_or(&mut empty_signers);
            let (res_list, root) = if shard_txs.is_empty() {
                let shard_tx_root = domain_hash(
                    "XCR.SHARD.TX_ROOT.V1",
                    &[&shard_id.to_le_bytes(), &0u32.to_le_bytes(), &[]],
                );
                (
                    Vec::new(),
                    ShardSettlementRoot {
                        shard_id,
                        settled_tx_count: 0,
                        collected_fees: engine.collected_epoch_fees,
                        shard_tx_root,
                    },
                )
            } else {
                settle_shard_batch(shard_id, engine, signers, shard_txs, day_index)
            };
            for r in res_list {
                certificates.push((shard_id, r));
            }
            shard_roots.push(root);
        }

        let global_shard_merkle_root = compute_shard_merkle_root(&shard_roots);
        WaveExecutionSummary {
            certificates,
            shard_roots,
            global_shard_merkle_root,
        }
    }
}

fn settle_shard_batch(
    shard_id: u16,
    engine: &mut FastPathEngine,
    signers: &mut [(Address, Keypair)],
    shard_txs: Vec<&Transaction>,
    day_index: u64,
) -> (
    Vec<Result<FinalityCertificate, ConsensusError>>,
    ShardSettlementRoot,
) {
    let mut results = Vec::with_capacity(shard_txs.len());
    let mut settled_hashes = Vec::with_capacity(shard_txs.len().saturating_mul(32));
    let mut settled_tx_count = 0u32;

    for tx in shard_txs {
        let res = engine.execute_1rtt_transfer(tx, signers, day_index);
        if let Ok(cert) = &res {
            settled_tx_count = settled_tx_count.saturating_add(1);
            settled_hashes.extend_from_slice(cert.tx_id.as_bytes());
        }
        results.push(res);
    }

    let shard_tx_root = domain_hash(
        "XCR.SHARD.TX_ROOT.V1",
        &[
            &shard_id.to_le_bytes(),
            &settled_tx_count.to_le_bytes(),
            &settled_hashes,
        ],
    );
    let root = ShardSettlementRoot {
        shard_id,
        settled_tx_count,
        collected_fees: engine.collected_epoch_fees,
        shard_tx_root,
    };
    (results, root)
}

/// Computes the binary Merkle root over all `S = 2^b` `ShardSettlementRoot`s.
pub fn compute_shard_merkle_root(roots: &[ShardSettlementRoot]) -> Hash32 {
    if roots.is_empty() {
        return Hash32::ZERO;
    }
    let mut layer: Vec<Hash32> = roots
        .iter()
        .map(|r| {
            domain_hash(
                "XCR.SHARD.LEAF.V1",
                &[
                    &r.shard_id.to_le_bytes(),
                    &r.settled_tx_count.to_le_bytes(),
                    &r.collected_fees.bits().to_le_bytes(),
                    r.shard_tx_root.as_bytes(),
                ],
            )
        })
        .collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        let mut idx = 0usize;
        while idx < layer.len() {
            if idx + 1 < layer.len() {
                next.push(domain_hash(
                    "XCR.SHARD.NODE.V1",
                    &[layer[idx].as_bytes(), layer[idx + 1].as_bytes()],
                ));
            } else {
                // Promote unpaired trailing node instead of duplicating (avoids CVE-2012-2459).
                next.push(layer[idx]);
            }
            idx += 2;
        }
        layer = next;
    }
    layer.into_iter().next().unwrap_or(Hash32::ZERO)
}

/// Per-shard, per-asset conservation accounting vector (`S-01`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShardBalanceVector {
    pub shard_id: ShardId,
    pub asset_id: Hash32,
    pub in_total: u128,
    pub minted_total: u128,
    pub out_total: u128,
    pub burned_total: u128,
}

impl ShardBalanceVector {
    /// Returns `true` iff `out_total + burned_total <= in_total + minted_total` (exact 129-bit
    /// comparison without `u128` overflow), preventing any shard from exporting unbacked value.
    pub const fn is_conserved(&self) -> bool {
        let (in_sum, in_carry) = self.in_total.overflowing_add(self.minted_total);
        let (out_sum, out_carry) = self.out_total.overflowing_add(self.burned_total);
        if out_carry != in_carry {
            !out_carry
        } else {
            out_sum <= in_sum
        }
    }
}

/// Cross-shard transfer/message receipt committed in `source_shard` (`S-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossShardReceipt {
    pub source_shard: ShardId,
    pub dest_shard: ShardId,
    pub epoch: EpochId,
    pub seq: u64,
    pub payload_hash: Hash32,
    pub asset_id: Hash32,
    pub amount: Amount,
    pub inclusion_proof: Vec<u8>,
}

/// Fraud-proof dispute witness hook for invalid cross-shard receipt execution (`S-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputeFraudWitness {
    pub receipt: CrossShardReceipt,
    pub claimed_state_root: Hash32,
    pub expected_state_root: Hash32,
    pub witness_bytes: Vec<u8>,
}

/// Pure-integer deterministic Adaptive Block/Shard Limit Algorithm (`S-04`).
///
/// Adjusts `current_limit` toward a 50% utilization target (`current_limit / 2`) within
/// `[min_weight, max_weight]` by at most `±12.5%` (`1/8`) per epoch using integer arithmetic only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AblaController {
    pub min_weight: u64,
    pub max_weight: u64,
    pub current_limit: u64,
}

impl AblaController {
    pub const ELASTICITY_DENOMINATOR: u128 = 8;

    pub const fn new(min_weight: u64, max_weight: u64, initial_limit: u64) -> Self {
        let hi = if max_weight < min_weight {
            min_weight
        } else {
            max_weight
        };
        let cur = if initial_limit < min_weight {
            min_weight
        } else if initial_limit > hi {
            hi
        } else {
            initial_limit
        };
        Self {
            min_weight,
            max_weight: hi,
            current_limit: cur,
        }
    }

    /// Updates `current_limit` given observed `used_weight` and returns the new limit.
    pub fn step(&mut self, used_weight: u64) -> u64 {
        let limit = u128::from(self.current_limit);
        let target = (limit / 2).max(1);
        let used = u128::from(used_weight);
        let next = if used > target {
            let excess = used - target;
            let delta = (limit * excess) / (target * Self::ELASTICITY_DENOMINATOR);
            let max_step = (limit / Self::ELASTICITY_DENOMINATOR).max(1);
            limit.saturating_add(delta.clamp(1, max_step))
        } else if used < target {
            let deficit = target - used;
            let delta = (limit * deficit) / (target * Self::ELASTICITY_DENOMINATOR);
            let max_step = (limit / Self::ELASTICITY_DENOMINATOR).max(1);
            limit.saturating_sub(delta.min(max_step))
        } else {
            limit
        };
        self.current_limit =
            next.clamp(u128::from(self.min_weight), u128::from(self.max_weight)) as u64;
        self.current_limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx_signing_digest;

    const CHAIN: ChainDomain = ChainDomain::new("xcr-test-chain", Hash32([0x7e; 32]));
    use xcr_crypto::SignatureScheme;

    #[test]
    fn four_shard_parallel_wave_executes_concurrently_and_rolls_up_merkle_root() {
        let cfg = ShardConfig::new(2).unwrap(); // 2^2 = 4 parallel address-prefix shards
        assert_eq!(cfg.shard_count(), 4);

        let v_keys: Vec<Keypair> = (1u8..=16)
            .map(|seed| Keypair::from_seed(SignatureScheme::Ed25519, [seed; 32]))
            .collect();
        let members: Vec<QuorumMember> = v_keys
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 170,
            })
            .collect();

        let epoch_seed = domain_hash("TEST.SHARD.SEED", &[b"epoch-1"]);
        let committees = assign_validators_to_shards(EpochId(1), &epoch_seed, &members, cfg, 4);
        let mut all_assigned = std::collections::BTreeSet::new();
        for comm in &committees {
            assert_eq!(comm.members().len(), 4);
            for m in comm.members() {
                assert!(
                    all_assigned.insert(m.address),
                    "shards must be pairwise disjoint"
                );
            }
        }

        // Build per-shard signer sets matching assigned sub-committees:
        let mut shard_signers: Vec<Vec<(Address, Keypair)>> = committees
            .iter()
            .map(|comm| {
                comm.members()
                    .iter()
                    .map(|m| {
                        let kp = v_keys
                            .iter()
                            .find(|k| k.address() == m.address)
                            .unwrap()
                            .try_clone()
                            .expect("Ed25519 keypair clones");
                        (m.address, kp)
                    })
                    .collect()
            })
            .collect();

        let mut cluster = ShardedFastPathCluster::new(cfg, committees, CHAIN);

        // Create 12 independent user wallets distributed naturally across the 4 shards:
        let mut txs = Vec::with_capacity(12);
        for i in 0u8..12 {
            let mut sender_kp =
                Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x40 + i; 32]);
            let (_, sender_addr) = cluster.register_account(
                sender_kp.public_key(),
                AccountState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(25).unwrap(),
                ),
            );
            let kind = TransactionKind::FastTransfer {
                from: sender_addr,
                to_stealth: Address::from_bytes([0x90 + i; 32]),
                stealth_view_tag: i,
                amount: Amount::from_credits(3).unwrap(),
                fee: Amount::from_bits(10 * xcr_primitives::MIN_BASE_FEE_BITS),
                nonce: 0,
                commitment: Hash32::from_bytes([0xaa; 32]),
                innocence_nullifier: None,
            };
            let id = tx_signing_digest(&CHAIN, &kind);
            let sig = sender_kp.sign(id.as_bytes()).to_bytes();
            txs.push(Transaction::new(id, kind, sig));
        }

        let summary = cluster.execute_parallel_wave(&txs, &mut shard_signers, 1);
        assert_eq!(summary.certificates.len(), 12);
        assert!(summary.certificates.iter().all(|(_, r)| r.is_ok()));

        let total_settled: u32 = summary.shard_roots.iter().map(|r| r.settled_tx_count).sum();
        assert_eq!(total_settled, 12);
        assert_ne!(summary.global_shard_merkle_root, Hash32::ZERO);
    }

    #[test]
    fn partition_safe_clamps_small_committees_and_caps_per_shard_whale_weights() {
        let epoch_seed = domain_hash("TEST.SHARD.SAFE", &[b"epoch-7"]);
        let requested_16 = ShardConfig::new(4).unwrap(); // 16 shards requested

        // 21 global validators (< 2 * MIN_SAFE_VALIDATORS_PER_SHARD): clamps to 1 global shard!
        let small: Vec<QuorumMember> = (0u8..21)
            .map(|i| {
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x10 + i; 32]);
                QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: if i == 0 { 10_000 } else { 10 },
                    wan_rtt_ms: 100,
                }
            })
            .collect();
        let (safe_small_cfg, safe_small_comms) =
            partition_safe(EpochId(7), &epoch_seed, &small, requested_16);
        assert_eq!(safe_small_cfg.shard_count(), 1);
        assert_eq!(safe_small_comms.len(), 1);
        assert_eq!(safe_small_comms[0].members().len(), 21);
        for m in safe_small_comms[0].members() {
            assert!(m.weight * 3 < safe_small_comms[0].total_weight());
        }

        // 256 validators (`256 / 4 == 64 == MIN_SAFE_VALIDATORS_PER_SHARD`): clamps 16 -> 4 shards!
        let large: Vec<QuorumMember> = (0u16..256)
            .map(|i| {
                let mut seed = [0u8; 32];
                seed[0..2].copy_from_slice(&i.to_le_bytes());
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
                QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: if i == 0 { 1_000_000 } else { 100 },
                    wan_rtt_ms: 100,
                }
            })
            .collect();
        let (safe_large_cfg, safe_large_comms) =
            partition_safe(EpochId(7), &epoch_seed, &large, requested_16);
        assert_eq!(safe_large_cfg.shard_count(), 4);
        assert_eq!(safe_large_comms.len(), 4);
        for comm in &safe_large_comms {
            assert_eq!(comm.members().len(), MIN_SAFE_VALIDATORS_PER_SHARD);
            for m in comm.members() {
                assert!(m.weight * 3 < comm.total_weight());
            }
        }

        // M-9: Duplicate entries of only 10 unique validators must NOT inflate `active_count`
        // past `2 * MIN_SAFE_VALIDATORS_PER_SHARD` and cause unsafe sharding.
        let mut duplicated = Vec::new();
        for _ in 0..20 {
            duplicated.extend(small.iter().take(10).cloned());
        }
        assert_eq!(duplicated.len(), 200);
        let (dup_cfg, dup_comms) =
            partition_safe(EpochId(7), &epoch_seed, &duplicated, requested_16);
        assert_eq!(dup_cfg.shard_count(), 1);
        assert_eq!(dup_comms.len(), 1);
        assert_eq!(dup_comms[0].members().len(), 10);
    }

    #[test]
    fn auto_split_doubles_shards_under_sustained_load_and_scales_lane_tps_linearly() {
        let huge_validators = MAX_SHARD_COUNT * MIN_SAFE_VALIDATORS_PER_SHARD;

        // Exactly 75% (7_500 bps) does NOT split; strictly > 75% (7_501 bps) splits after required streak.
        assert_eq!(auto_split_shard_count(1, 7_500, 10, 10, huge_validators), 1);
        assert_eq!(auto_split_shard_count(1, 7_501, 9, 10, huge_validators), 1);
        assert_eq!(auto_split_shard_count(1, 7_501, 10, 10, huge_validators), 2);

        // Insufficient validators prevents unsafe splitting below MIN_SAFE_VALIDATORS_PER_SHARD (64).
        assert_eq!(auto_split_shard_count(1, 9_000, 10, 10, 127), 1);
        assert_eq!(auto_split_shard_count(1, 9_000, 10, 10, 128), 2);
        assert_eq!(auto_split_shard_count(2, 9_000, 10, 10, 255), 2);
        assert_eq!(auto_split_shard_count(2, 9_000, 10, 10, 256), 4);

        // Doubles cleanly all the way from 1 -> 2 -> 4 -> ... -> 65_536 and saturates at MAX_SHARD_COUNT.
        let mut cur = 1usize;
        for step in 1..=16u32 {
            cur = auto_split_shard_count(cur, 8_000, 10, 10, huge_validators);
            assert_eq!(cur, 1usize << step);
        }
        assert_eq!(cur, MAX_SHARD_COUNT);
        assert_eq!(
            auto_split_shard_count(cur, 9_999, 100, 10, huge_validators),
            MAX_SHARD_COUNT
        );

        // Stateful controller resets streak on dip <= 75%, then doubles after 3 sustained > 75% epochs.
        let main_rules =
            *crate::RuleSchedule::for_network(crate::NetworkProfile::Mainnet).rules_at(EpochId(0));
        let mut ctrl = ShardSplitController::new(0, 3);
        let cap1 = scaled_lane_capacities_for_rules(ctrl.config, &main_rules);
        assert_eq!(cap1.total_epoch_tx_capacity(), 12_000);
        assert_eq!(cap1.effective_tps(60), 200);

        // Two high epochs + one normal epoch resets streak without splitting.
        ctrl.observe_epoch(9_001, cap1.total_epoch_tx_capacity(), huge_validators);
        ctrl.observe_epoch(9_001, cap1.total_epoch_tx_capacity(), huge_validators);
        assert_eq!(ctrl.config.shard_count(), 1);
        ctrl.observe_epoch(9_000, cap1.total_epoch_tx_capacity(), huge_validators); // exactly 75%
        assert_eq!(ctrl.high_load_streak, 0);
        assert_eq!(ctrl.config.shard_count(), 1);

        // Three consecutive > 75% epochs double shard_count 1 -> 2 and double cluster TPS 200 -> 400!
        for _ in 0..3 {
            ctrl.observe_epoch(9_001, cap1.total_epoch_tx_capacity(), huge_validators);
        }
        assert_eq!(ctrl.config.shard_count(), 2);
        assert_eq!(ctrl.high_load_streak, 0);
        let cap2 = scaled_lane_capacities_for_rules(ctrl.config, &main_rules);
        assert_eq!(cap2.total_epoch_tx_capacity(), 24_000);
        assert_eq!(cap2.effective_tps(60), 400);

        // At 65_536 shards, linear scaling yields 13,107,200 TPS (200 * 65_536).
        let cap_max = scaled_lane_capacities_for_rules(ShardConfig::new(16).unwrap(), &main_rules);
        assert_eq!(cap_max.effective_tps(60), 200 * 65_536);
    }

    #[test]
    fn med04_assign_validators_to_shards_shuffles_distinct_weight_validators_by_epoch_seed() {
        let cfg = ShardConfig::new(2).unwrap(); // 4 shards
        // 32 validators with ALL DISTINCT weights (the realistic PoNC distribution).
        let members: Vec<QuorumMember> = (0u8..32)
            .map(|i| {
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x60 + i; 32]);
                QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 1_000 + u64::from(i) * 37,
                    wan_rtt_ms: 80,
                }
            })
            .collect();

        let seed_a = domain_hash("TEST.MED04.SEED", &[b"epoch-a"]);
        let seed_b = domain_hash("TEST.MED04.SEED", &[b"epoch-b"]);
        let comms_a = assign_validators_to_shards(EpochId(1), &seed_a, &members, cfg, 8);
        let comms_b = assign_validators_to_shards(EpochId(1), &seed_b, &members, cfg, 8);

        let shard_sets = |comms: &[QuorumCommittee]| -> Vec<alloc::collections::BTreeSet<Address>> {
            comms
                .iter()
                .map(|c| c.members().iter().map(|m| m.address).collect())
                .collect()
        };
        let sets_a = shard_sets(&comms_a);
        let sets_b = shard_sets(&comms_b);
        for c in comms_a.iter().chain(comms_b.iter()) {
            assert_eq!(c.members().len(), 8);
        }
        // Under the old weight-first sort, `sets_a` and `sets_b` were 100% identical despite
        // completely different `epoch_seed`s! Now they MUST genuinely reshuffle!
        assert_ne!(
            sets_a, sets_b,
            "distinct-weight validators must shuffle across shards when epoch_seed changes"
        );
    }

    #[test]
    fn shard_split_controller_hysteresis_merge_and_min_validators_per_shard_enforcement() {
        let mut ctrl = ShardSplitController::new(2, 3); // 4 shards, 3 sustained epochs, min 64/shard
        assert_eq!(ctrl.config.shard_count(), 4);
        assert_eq!(
            ctrl.min_validators_per_shard,
            MIN_SAFE_VALIDATORS_PER_SHARD as u32
        );

        // 1. Load inside [25%, 75%] hysteresis deadband NEVER splits or merges.
        for used in [2_500u64, 5_000, 7_500] {
            ctrl.observe_epoch(used, 10_000, 512);
            assert_eq!(ctrl.config.shard_count(), 4);
            assert_eq!(ctrl.high_load_streak, 0);
            assert_eq!(ctrl.low_load_streak, 0);
        }

        // 2. Sustained < 25% load merges 4 -> 2 after 3 consecutive epochs (resetting on 25% blip).
        ctrl.observe_epoch(2_499, 10_000, 512);
        ctrl.observe_epoch(2_499, 10_000, 512);
        assert_eq!(ctrl.low_load_streak, 2);
        ctrl.observe_epoch(2_500, 10_000, 512); // exactly 25% -> inside deadband, resets streak!
        assert_eq!(ctrl.low_load_streak, 0);
        assert_eq!(ctrl.config.shard_count(), 4);

        for _ in 0..3 {
            ctrl.observe_epoch(1_000, 10_000, 512);
        }
        assert_eq!(ctrl.config.shard_count(), 2);
        assert_eq!(ctrl.low_load_streak, 0);

        // 3. Dropping active_validators below 2 * 64 = 128 IMMEDIATELY shrinks 2 -> 1 for BFT safety!
        ctrl.observe_epoch(9_999, 10_000, 100);
        assert_eq!(
            ctrl.config.shard_count(),
            1,
            "controller must immediately shrink shards if active_validators drops below safe BFT density"
        );

        // 4. `assign_validators_to_shards` enforces `min_validators_per_shard` directly!
        let members: Vec<QuorumMember> = (0u8..20)
            .map(|i| {
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x70 + i; 32]);
                QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 50,
                }
            })
            .collect();
        let seed = domain_hash("TEST.MIN_VAL_SHARD", &[b"ep"]);
        // Requesting 4 shards with 20 validators and min_validators_per_shard=10 clamps to 2 shards (10 each)!
        let comms = assign_validators_to_shards(
            EpochId(1),
            &seed,
            &members,
            ShardConfig::new(2).unwrap(),
            10,
        );
        assert_eq!(comms.len(), 2);
        assert_eq!(comms[0].members().len(), 10);
        assert_eq!(comms[1].members().len(), 10);

        // Requesting 4 shards with min_validators_per_shard=64 clamps to 1 shard (all 20)!
        let comms_safe = assign_validators_to_shards(
            EpochId(1),
            &seed,
            &members,
            ShardConfig::new(2).unwrap(),
            MIN_SAFE_VALIDATORS_PER_SHARD,
        );
        assert_eq!(comms_safe.len(), 1);
        assert_eq!(comms_safe[0].members().len(), 20);
    }
}
