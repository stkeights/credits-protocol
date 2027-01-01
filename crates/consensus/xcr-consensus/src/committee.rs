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

//! The epoch's committee: how its members are drawn from the work they did, how one entity's
//! weight is capped, and the quorum their votes must reach.

use super::*;
use alloc::vec;
use alloc::vec::Vec;

/// Active validator elected from the sliding-window Epoch Share-DAG (no staking monopoly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumMember {
    pub address: Address,
    pub public_key: PublicKey,
    pub weight: u64,
    pub wan_rtt_ms: u16,
}

/// Default genesis committee size that votes on finality in one epoch (`21` members): with
/// quantum-safe hybrid votes (about 3.4 KB each) a quorum certificate of 21 members still fits
/// one 64 KiB transport packet.
pub const DEFAULT_COMMITTEE_MEMBERS: usize = 21;

/// Maximum committee size supported per epoch (`64` members), matching
/// [`crate::sharding::MIN_SAFE_VALIDATORS_PER_SHARD`] so BFT-safe sharding is reachable.
pub const MAX_COMMITTEE_MEMBERS: usize = 64;

/// Fixed top-K candidate pool bound (`60` epochs × `192` shares = `11,520`) for deterministic
/// `O(N log N)` committee selection.
pub const MAX_ELECTION_CANDIDATES: usize = 11_520;

/// Maximum validator seats admitted from any single public `/24` IPv4 (including IPv4-mapped
/// IPv6 `::ffff:a.b.c.d`) or `/48` IPv6 routing prefix during committee candidate filtering
/// (`S4-12`).
pub const MAX_VALIDATORS_PER_SUBNET: usize = 2;

/// Maximum validator seats admitted with unknown/relayed (`None`) IP addresses during committee
/// candidate filtering so unknown-IP Sybils can never capture a BFT quorum.
pub const MAX_UNKNOWN_IP_VALIDATORS: usize = 2;

/// Inactivity-leak decay divisor applied per non-mining epoch to a retained incumbent's carried
/// weight via [`crate::work_credit::apply_inactivity_leak_weight`] (`w -> w - floor(w / 4)`,
/// i.e. 25% decay per non-mining epoch, `HI-03`).
pub const COHORT_CARRY_WEIGHT_DECAY_DIVISOR: u64 = 4;

/// Maximum multiple (`1×`) of the current-epoch active miner median weight that a retained
/// non-mining incumbent may carry (`HI-03`, `RA2-HIGH-04`, `RA3-H1`), combined with the
/// active-miner mean cap `min(median_all_active, mean_all_active)` and post-selection active-mean
/// clamp so `< 1/3` offline pre-blackout incumbents can NEVER hold `>= 1/3` BFT blocking weight
/// over live post-blackout miners under ANY weight distribution.
pub const COHORT_CARRY_MEDIAN_CAP_MULTIPLIER: u64 = 1;

/// Canonical routing-prefix bucket used to cap single-datacenter cloud VM concentration while
/// exempting only local loopback addresses and avoiding `/32` IPv6 ISP collateral DoS (`S4-12`).
/// Unspecified addresses (`0.0.0.0`, `[::]`) are placed in a dedicated capped bucket
/// ([`Self::Unspecified`]) rather than uncapped [`Self::Loopback`] (`HIGH-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IpSubnetBucket {
    Loopback,
    Unspecified,
    V4Slash24([u8; 3]),
    V6Slash48([u8; 6]),
}

impl IpSubnetBucket {
    /// Classifies `ip` into its subnet diversity bucket (`S4-12`):
    /// - Loopback (`127.0.0.0/8`, `[::1]`) maps to [`Self::Loopback`] so local multi-node test
    ///   setups never throttle.
    /// - Unspecified (`0.0.0.0`, `[::]`) maps to [`Self::Unspecified`] (`HIGH-04`) so spoofed or
    ///   unbound listener addresses NEVER bypass subnet caps as uncapped `Loopback`.
    /// - IPv4 `a.b.c.d` and IPv4-mapped IPv6 `::ffff:a.b.c.d` (`ip.to_canonical()`) both map to
    ///   [`Self::V4Slash24`] (`[a, b, c]`) so dual-stack hosts share one `/24` seat quota.
    /// - All other IPv6 addresses map to [`Self::V6Slash48`] (first 48 bits, big-endian,
    ///   preventing `/32` consumer-ISP collateral DoS while aligning with P2P admission tables).
    pub fn of_ip(ip: core::net::IpAddr) -> Self {
        let canonical = ip.to_canonical();
        if canonical.is_loopback() {
            return Self::Loopback;
        }
        if canonical.is_unspecified() {
            return Self::Unspecified;
        }
        match canonical {
            core::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                Self::V4Slash24([octets[0], octets[1], octets[2]])
            }
            core::net::IpAddr::V6(v6) => {
                let octets = v6.octets();
                Self::V6Slash48([
                    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5],
                ])
            }
        }
    }
}

/// Equalizes every candidate with `weight >= min_weight.max(1)` to `weight = 1` during the
/// initial launch window (`epoch.0 < launch_equal_seat_epochs`), giving every distinct
/// PoNC-verified worker one equal lottery ticket and one equal voting seat while leaving epoch
/// mining rewards untouched.
///
/// **Sybil cap:** Callers MUST gate candidates by verified PoNC difficulty (e.g.
/// [`crate::MAINNET_GENESIS_CPU_ZERO_BITS`] = 13) and subnet diversity
/// ([`filter_candidates_by_subnet_cap`]); candidates below `min_weight` are zeroed out during the
/// launch window so dust identities cannot dilute equal seats.
pub fn equalize_launch_hour_weights_with_floor(
    epoch: EpochId,
    launch_equal_seat_epochs: u64,
    min_weight: u64,
    candidates: &mut [QuorumMember],
) {
    let floor = min_weight.max(1);
    if epoch.0 < launch_equal_seat_epochs {
        for m in candidates.iter_mut() {
            if m.weight >= floor {
                m.weight = 1;
            } else {
                m.weight = 0;
            }
        }
    }
}

/// Equalizes every positive-weight candidate to `weight = 1` during the initial launch window
/// (`epoch.0 < launch_equal_seat_epochs`), delegating to
/// [`equalize_launch_hour_weights_with_floor`] with `min_weight = 1`.
///
/// **Sybil cap:** See [`equalize_launch_hour_weights_with_floor`].
pub fn equalize_launch_hour_weights(
    epoch: EpochId,
    launch_equal_seat_epochs: u64,
    candidates: &mut [QuorumMember],
) {
    equalize_launch_hour_weights_with_floor(epoch, launch_equal_seat_epochs, 1, candidates);
}

/// Filters committee candidates by public `/24` IPv4 and `/48` IPv6 subnet diversity (`S4-12`):
/// - Orders candidates deterministically by `(member.weight DESC, member.address ASC)` before
///   counting per-subnet admissions, then restores deterministic `address ASC` order.
/// - Admits all [`IpSubnetBucket::Loopback`] entries without limit (local test networks), caps
///   `None` (unknown/relayed IP) seats at [`MAX_UNKNOWN_IP_VALIDATORS`]` .min(max_per_subnet.max(1))`
///   so unknown-IP Sybils cannot capture a BFT quorum, and admits at most `max_per_subnet.max(1)`
///   entries per [`IpSubnetBucket::V4Slash24`] or [`IpSubnetBucket::V6Slash48`] bucket.
/// - If `candidates.len() >= 3` and strict subnet capping would leave fewer than `3` candidates,
///   admits overflow candidates in rank order up to `3` total seats so a small single-LAN
///   bootstrap never stalls below the 3-member BFT minimum.
pub fn filter_candidates_by_subnet_cap(
    mut candidates: Vec<(QuorumMember, Option<core::net::IpAddr>)>,
    max_per_subnet: usize,
) -> Vec<QuorumMember> {
    let cap = max_per_subnet.max(1);
    let unknown_cap = MAX_UNKNOWN_IP_VALIDATORS.min(cap);
    let total_candidates = candidates.len();
    candidates.sort_by(|(a, _), (b, _)| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| a.address.cmp(&b.address))
    });
    let mut bucket_counts: BTreeMap<IpSubnetBucket, usize> = BTreeMap::new();
    let mut unknown_ip_count = 0usize;
    let mut admitted: Vec<QuorumMember> = Vec::with_capacity(total_candidates);
    let mut overflow: Vec<QuorumMember> = Vec::new();
    for (member, maybe_ip) in candidates {
        match maybe_ip.map(IpSubnetBucket::of_ip) {
            Some(IpSubnetBucket::Loopback) => {
                admitted.push(member);
            }
            None | Some(IpSubnetBucket::Unspecified) => {
                if unknown_ip_count < unknown_cap {
                    unknown_ip_count += 1;
                    admitted.push(member);
                } else {
                    overflow.push(member);
                }
            }
            Some(bucket) => {
                let count = bucket_counts.entry(bucket).or_insert(0);
                if *count < cap {
                    *count += 1;
                    admitted.push(member);
                } else {
                    overflow.push(member);
                }
            }
        }
    }
    if total_candidates >= 3 && admitted.len() < 3 {
        let needed = 3 - admitted.len();
        admitted.extend(overflow.into_iter().take(needed));
    }
    admitted.sort_by_key(|m| m.address);
    admitted
}

/// Compact 1-indexed Fenwick tree (Binary Indexed Tree) over `u128` weights for `O(log N)`
/// deterministic weighted sampling without replacement (no `Vec::remove` `O(kN)` `memmove`).
struct WeightFenwick {
    tree: Vec<u128>,
    highest_bit: usize,
}

impl WeightFenwick {
    fn new(weights: &[u64]) -> Self {
        let n = weights.len();
        let mut tree = vec![0u128; n.saturating_add(1)];
        for (i, &w) in weights.iter().enumerate() {
            let idx = i + 1;
            tree[idx] = tree[idx].saturating_add(u128::from(w));
            let parent = idx.saturating_add(idx.isolate_lowest_one());
            if parent <= n {
                tree[parent] = tree[parent].saturating_add(tree[idx]);
            }
        }
        let highest_bit = if n == 0 {
            0
        } else {
            1usize << (usize::BITS - 1 - n.leading_zeros())
        };
        Self { tree, highest_bit }
    }

    fn sub(&mut self, index: usize, delta: u128) {
        let n = self.tree.len().saturating_sub(1);
        let mut idx = index.saturating_add(1);
        while idx <= n {
            self.tree[idx] = self.tree[idx].saturating_sub(delta);
            let step = idx.isolate_lowest_one();
            if step == 0 {
                break;
            }
            idx = idx.saturating_add(step);
        }
    }

    /// Returns the smallest 0-based index `i` whose prefix sum `sum(0..=i) > target`.
    fn find_by_prefix(&self, mut target: u128) -> usize {
        let n = self.tree.len().saturating_sub(1);
        let mut idx = 0usize;
        let mut bit = self.highest_bit;
        while bit > 0 {
            let next = idx.saturating_add(bit);
            if next <= n && self.tree[next] <= target {
                target = target.saturating_sub(self.tree[next]);
                idx = next;
            }
            bit >>= 1;
        }
        idx.min(n.saturating_sub(1))
    }
}

/// Draws up to `max_members` of `candidates` without replacement, each draw in proportion to
/// weight, deterministically from `seed`. Bounds input to the top [`MAX_ELECTION_CANDIDATES`] by
/// `(weight DESC, address ASC)` via `select_nth_unstable_by` and uses a Fenwick tree for
/// `O(N log N)` total work with zero `Vec::remove` shifts. Integer arithmetic only.
fn draw_committee(
    mut candidates: Vec<QuorumMember>,
    epoch: EpochId,
    seed: &Hash32,
    max_members: usize,
) -> Vec<QuorumMember> {
    if candidates.len() <= max_members {
        return candidates;
    }
    if candidates.len() > MAX_ELECTION_CANDIDATES {
        candidates.select_nth_unstable_by(MAX_ELECTION_CANDIDATES - 1, |a, b| {
            b.weight
                .cmp(&a.weight)
                .then_with(|| a.address.cmp(&b.address))
        });
        candidates.truncate(MAX_ELECTION_CANDIDATES);
    }
    candidates.sort_by_key(|m| m.address);
    let weights: Vec<u64> = candidates.iter().map(|m| m.weight).collect();
    let mut remaining: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    let mut fenwick = WeightFenwick::new(&weights);
    let mut slots: Vec<Option<QuorumMember>> = candidates.into_iter().map(Some).collect();
    let mut chosen = Vec::with_capacity(max_members);
    let draw_rounds = u32::try_from(max_members).unwrap_or(u32::MAX);
    for round in 0..draw_rounds {
        if remaining == 0 {
            break;
        }
        let h = domain_hash(
            "XCR.CONSENSUS.COMMITTEE_LOTTERY.V1",
            &[
                seed.as_bytes(),
                &epoch.0.to_le_bytes(),
                &round.to_le_bytes(),
            ],
        );
        let mut draw_bytes = [0u8; 16];
        draw_bytes.copy_from_slice(&h.as_bytes()[..16]);
        let draw = u128::from_le_bytes(draw_bytes);
        let target = draw % remaining;
        let pick = fenwick.find_by_prefix(target);
        if let Some(member) = slots[pick].take() {
            let w = u128::from(member.weight);
            fenwick.sub(pick, w);
            remaining = remaining.saturating_sub(w);
            chosen.push(member);
        }
    }
    chosen
}

/// Enforces the BFT single-entity voting weight cap (`<= total / 3`, and strictly `3 * cap < total`
/// when `>= 4` members serve so no single entity can unilaterally finalize or stall quorum) via
/// deterministic integer water-filling binary search.
pub(crate) fn cap_single_entity_weights(members: &mut [QuorumMember]) {
    let n = members.len();
    if n < 3 {
        return;
    }
    let max_raw = members.iter().map(|m| m.weight).max().unwrap_or(0);
    if max_raw <= 1 {
        return;
    }
    let satisfies = |cap: u64| -> bool {
        let sum: u128 = members.iter().map(|m| m.weight.min(cap) as u128).sum();
        let triple = (cap as u128) * 3;
        if n >= 4 { sum > triple } else { sum >= triple }
    };
    if satisfies(max_raw) {
        return;
    }
    let mut lo = 1u64;
    let mut hi = max_raw;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if satisfies(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    for m in members.iter_mut() {
        if m.weight > lo {
            m.weight = lo;
        }
    }
}

/// Meritocratic BFT signing committee for a given epoch.
#[derive(Clone, Debug)]
pub struct QuorumCommittee {
    pub epoch: EpochId,
    members: Vec<QuorumMember>,
    total_weight: u64,
    total_weight_u128: u128,
    quorum_latency_ms: u16,
    /// Hybrid (Schnorr + ML-DSA-65) validators' key bundles, needed to verify their votes.
    /// Only bundles matching a member's committed key are kept.
    key_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// Hybrid (Schnorr + ML-DSA-87) validators' key bundles (`[E-04]`).
    key_bundles_87: BTreeMap<Address, xcr_crypto::HybridKeyBundle87>,
}

impl QuorumCommittee {
    pub fn new(epoch: EpochId, mut members: Vec<QuorumMember>) -> Self {
        members.retain(|m| m.weight > 0);
        members.sort_by_key(|a| a.address);
        members.dedup_by(|b, a| {
            if a.address == b.address {
                a.weight = a.weight.saturating_add(b.weight);
                true
            } else {
                false
            }
        });
        let mut total_weight_u128: u128 = members.iter().map(|m| u128::from(m.weight)).sum();
        while total_weight_u128 > u128::from(u64::MAX) {
            let mut all_one = true;
            for m in &mut members {
                m.weight = (m.weight >> 1).max(1);
                if m.weight > 1 {
                    all_one = false;
                }
            }
            total_weight_u128 = members.iter().map(|m| u128::from(m.weight)).sum();
            if all_one {
                break;
            }
        }
        let total_weight = u64::try_from(total_weight_u128).unwrap_or(u64::MAX);
        let threshold_u128 = (total_weight_u128.saturating_mul(2) / 3).saturating_add(1);
        let quorum_latency_ms = if members.is_empty() {
            0
        } else {
            let mut by_rtt: Vec<(u16, u64)> =
                members.iter().map(|m| (m.wan_rtt_ms, m.weight)).collect();
            by_rtt.sort_unstable_by_key(|&(rtt, _)| rtt);
            let mut acc = 0u128;
            let mut lat = 0u16;
            for (rtt, weight) in by_rtt {
                acc = acc.saturating_add(u128::from(weight));
                if acc >= threshold_u128 {
                    lat = rtt;
                    break;
                }
            }
            lat
        };
        Self {
            epoch,
            members,
            total_weight,
            total_weight_u128,
            quorum_latency_ms,
            key_bundles: BTreeMap::new(),
            key_bundles_87: BTreeMap::new(),
        }
    }

    /// Strictly validates and constructs a [`QuorumCommittee`] from untrusted wire seats
    /// (`CONS-06`): rejects empty committees, zero-weight seats, duplicate addresses, public-key
    /// address mismatches, or total weight overflowing `u64::MAX`.
    pub fn try_new(epoch: EpochId, mut members: Vec<QuorumMember>) -> Option<Self> {
        if members.is_empty() {
            return None;
        }
        let mut total_u128 = 0u128;
        for m in &members {
            if m.weight == 0 || m.public_key.to_address() != m.address {
                return None;
            }
            total_u128 = total_u128.checked_add(u128::from(m.weight))?;
        }
        if total_u128 > u128::from(u64::MAX) {
            return None;
        }
        members.sort_by_key(|a| a.address);
        if members.windows(2).any(|w| w[0].address == w[1].address) {
            return None;
        }
        Some(Self::new(epoch, members))
    }

    /// Records a hybrid validator's key bundle if it belongs to a member of this committee
    /// (it must hash to that member's committed key). Returns `true` if newly recorded.
    pub fn attach_key_bundle(&mut self, bundle: &HybridKeyBundle) -> bool {
        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: bundle.commitment(),
        };
        let addr = pk.to_address();
        if self.key_bundles.contains_key(&addr)
            || !self.get_member(&addr).is_some_and(|m| m.public_key == pk)
        {
            return false;
        }
        self.key_bundles.insert(addr, bundle.clone());
        true
    }

    /// The key bundle recorded for member `addr`, if any.
    pub fn key_bundle(&self, addr: &Address) -> Option<&HybridKeyBundle> {
        self.key_bundles.get(addr)
    }

    /// Records a Hybrid ML-DSA-87 validator's key bundle if it belongs to a member of this
    /// committee (`[E-04]`). Returns `true` if newly recorded.
    pub fn attach_key_bundle87(&mut self, bundle: &xcr_crypto::HybridKeyBundle87) -> bool {
        let pk = PublicKey {
            scheme: SignatureScheme::HybridMlDsa87,
            merkle_root: bundle.commitment(),
        };
        let addr = pk.to_address();
        if self.key_bundles_87.contains_key(&addr)
            || !self.get_member(&addr).is_some_and(|m| m.public_key == pk)
        {
            return false;
        }
        self.key_bundles_87.insert(addr, bundle.clone());
        true
    }

    /// The Hybrid ML-DSA-87 key bundle recorded for member `addr`, if any (`[E-04]`).
    pub fn key_bundle87(&self, addr: &Address) -> Option<&xcr_crypto::HybridKeyBundle87> {
        self.key_bundles_87.get(addr)
    }

    /// Returns `true` iff `scheme` is a supported post-quantum validator BFT signature suite
    /// (`ML-DSA-65 Hybrid`, `ML-DSA-87 Hybrid`, `SLH-DSA-128s/f`, or post-lattice `SLH-DSA-256s`
    /// `0x07`) (`[E-04]`).
    #[inline]
    pub const fn is_post_quantum_validator_scheme(scheme: SignatureScheme) -> bool {
        matches!(
            scheme,
            SignatureScheme::HybridSchnorr25519MlDsa65
                | SignatureScheme::HybridMlDsa87
                | SignatureScheme::SlhDsa
                | SignatureScheme::SlhDsa256s
        )
    }

    /// Hybrid members whose key bundle hasn't been recorded yet (their votes can't be checked).
    pub fn members_missing_key_bundles(&self) -> Vec<Address> {
        self.members
            .iter()
            .filter(|m| {
                m.public_key.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && !self.key_bundles.contains_key(&m.address)
            })
            .map(|m| m.address)
            .collect()
    }

    /// Elects the next epoch's committee from a finalized PoNC `EpochSettlement`, seeding the
    /// lottery from the settlement itself. Live nodes use [`Self::elect_by_weighted_lottery`]
    /// with the epoch seed; this form serves simulations and the single-node daemon.
    pub fn elect_from_settlement(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
    ) -> Self {
        let mut payout_bytes = Vec::with_capacity(settlement.payouts.len().saturating_mul(40));
        for (addr, _, weight) in &settlement.payouts {
            payout_bytes.extend_from_slice(addr.as_bytes());
            payout_bytes.extend_from_slice(&weight.to_le_bytes());
        }
        let seed = domain_hash(
            "XCR.CONSENSUS.SETTLEMENT_SEED.V1",
            &[&settlement.epoch.0.to_le_bytes(), &payout_bytes],
        );
        Self::elect_by_weighted_lottery(next_epoch, settlement, directory, &seed)
    }

    /// Elects the next epoch's committee directly from an [`EpochShareDag`], drawing up to
    /// [`MAX_COMMITTEE_MEMBERS`] weighted by verified work, and enforcing the `<= 1/3`
    /// single-entity BFT weight cap.
    pub fn elect_from_shares(
        next_epoch: EpochId,
        dag: &EpochShareDag,
        directory: &[(Address, PublicKey, u16)],
    ) -> Self {
        let mut settlement = dag.settle_epoch(Amount::ZERO);
        settlement.payouts.retain(|(_, _, w)| *w > 0);
        let mut payout_bytes = Vec::with_capacity(settlement.payouts.len().saturating_mul(40));
        for (addr, _, weight) in &settlement.payouts {
            payout_bytes.extend_from_slice(addr.as_bytes());
            payout_bytes.extend_from_slice(&weight.to_le_bytes());
        }
        let seed = domain_hash(
            "XCR.CONSENSUS.SHARES_SEED.V1",
            &[
                &dag.epoch.0.to_le_bytes(),
                dag.epoch_seed.as_bytes(),
                &payout_bytes,
            ],
        );
        Self::elect_by_weighted_lottery_capped(
            next_epoch,
            &settlement,
            directory,
            &seed,
            MAX_COMMITTEE_MEMBERS,
        )
    }

    /// Elects the next epoch's committee: every miner in the settlement that has a known
    /// validator key is a candidate. With at most [`MAX_COMMITTEE_MEMBERS`] candidates all of
    /// them serve; otherwise [`MAX_COMMITTEE_MEMBERS`] are drawn without replacement, each draw
    /// in proportion to verified work, from `seed` (the epoch seed, known to every node and fixed
    /// before the epoch's shares are mined). Anyone can be drawn; heavier miners more often.
    ///
    /// The cap keeps quorum certificates of quantum-safe (hybrid) votes within one transport
    /// packet (`docs/QUANTUM_READINESS.md` item 7). Mining rewards are unaffected: they still go to
    /// every miner in the settlement.
    ///
    /// When `>= 3` members serve, any single machine's *voting* weight is capped at `<= 1/3` of
    /// the committee (`others_sum / 2`), so no one rig can finalize alone or stall the quorum.
    pub fn elect_by_weighted_lottery(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
    ) -> Self {
        Self::elect_by_weighted_lottery_capped(
            next_epoch,
            settlement,
            directory,
            seed,
            MAX_COMMITTEE_MEMBERS,
        )
    }

    /// Builds the positive-weight candidate list from a finalized [`EpochSettlement`] and known
    /// validator `directory` without modifying `settlement.payouts`.
    pub fn candidates_from_settlement(
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
    ) -> Vec<QuorumMember> {
        let mut candidates = Vec::with_capacity(settlement.payouts.len());
        let is_strictly_sorted = directory.windows(2).all(|w| w[0].0 < w[1].0);
        if is_strictly_sorted {
            for (addr, _reward, weight) in &settlement.payouts {
                if *weight == 0 {
                    continue;
                }
                if let Ok(idx) = directory.binary_search_by(|(a, _, _)| a.cmp(addr)) {
                    let (_, pk, rtt_ms) = directory[idx];
                    candidates.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        } else {
            let mut dir_map: BTreeMap<Address, (PublicKey, u16)> = BTreeMap::new();
            for &(addr, pk, rtt_ms) in directory {
                dir_map.entry(addr).or_insert((pk, rtt_ms));
            }
            for (addr, _reward, weight) in &settlement.payouts {
                if *weight == 0 {
                    continue;
                }
                if let Some(&(pk, rtt_ms)) = dir_map.get(addr) {
                    candidates.push(QuorumMember {
                        address: *addr,
                        public_key: pk,
                        weight: *weight,
                        wan_rtt_ms: rtt_ms,
                    });
                }
            }
        }
        candidates
    }

    /// Elects up to `max_members` from pre-filtered/pre-weighted `candidates` by deterministic
    /// weighted lottery and enforces the single-entity `< 1/3` BFT voting weight cap.
    ///
    /// Deduplicates candidates by `address` (merging weights) BEFORE lottery drawing and single-
    /// entity capping so duplicate entries can never win multiple seats or bypass the `< 1/3`
    /// cap (`LOW-03`).
    pub fn elect_candidates_by_weighted_lottery_capped(
        next_epoch: EpochId,
        mut candidates: Vec<QuorumMember>,
        seed: &Hash32,
        max_members: usize,
    ) -> Self {
        candidates.retain(|m| m.weight > 0);
        candidates.sort_by_key(|m| m.address);
        candidates.dedup_by(|b, a| {
            if a.address == b.address {
                a.weight = a.weight.saturating_add(b.weight);
                true
            } else {
                false
            }
        });
        let mut members = draw_committee(candidates, next_epoch, seed, max_members.max(1));
        cap_single_entity_weights(&mut members);
        Self::new(next_epoch, members)
    }

    /// [`Self::elect_by_weighted_lottery`] with the committee cap taken from the rules in force
    /// (`ProtocolRules::max_committee_members`) instead of the genesis value.
    pub fn elect_by_weighted_lottery_capped(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
        max_members: usize,
    ) -> Self {
        let candidates = Self::candidates_from_settlement(settlement, directory);
        Self::elect_candidates_by_weighted_lottery_capped(next_epoch, candidates, seed, max_members)
    }

    /// Staggered 3-cohort committee election from pre-filtered/pre-weighted `all_candidates` with
    /// PoNC warmup filtering and optional slashed/excluded validator filtering
    /// (`docs/SELF_REGULATION.md` §2.2 `SR-03`, `docs/CONSENSUS_PONC.md` §4.2.2, `S2-3.5`, `HI-03`):
    /// - Retains up to `2 * max_members / 3` non-excluded incumbents from `prev_committee`
    ///   uniformly by keyed hash `(cohort_seed, member.address)` — strictly independent of stale
    ///   weight — so a whale with 100× weight has the exact same `1/3` per-epoch rotation exit
    ///   probability as every other incumbent and cannot camp forever with zero PoNC work.
    /// - Decays non-mining carried incumbent weights via
    ///   [`crate::work_credit::apply_inactivity_leak_weight`], caps them at
    ///   `min(median_all_active, mean_all_active)` across ALL active current-epoch miners
    ///   (including active mining incumbents, `RA3-H1`), and clamps every retained non-mining
    ///   incumbent after selection & single-entity capping to
    ///   `<= min(floor(selected_active_weight_sum / selected_active_count), median_all_active)`,
    ///   provably guaranteeing `W_offline < W_total / 3` and `W_active >= floor(2 * W_total / 3) + 1`
    ///   for every `< 1/3` offline minority across ALL weight distributions.
    /// - Fills rotating / remaining seats strictly from active current-epoch miners first (never
    ///   backfilling non-mining rotated-out incumbents ahead of active miners or beyond the `2/3`
    ///   cohort retention budget) and strictly enforces `excluded` slashing exclusions and the
    ///   `< 1/3` single-entity BFT weight cap.
    pub fn elect_candidates_with_cohort_warmup_and_exclusions(
        next_epoch: EpochId,
        mut all_candidates: Vec<QuorumMember>,
        seed: &Hash32,
        max_members: usize,
        prev_committee: Option<&QuorumCommittee>,
        proven_miners: Option<&BTreeSet<Address>>,
        excluded: Option<&BTreeSet<Address>>,
    ) -> Self {
        let cap = max_members.max(1);
        all_candidates
            .retain(|m| m.weight > 0 && !excluded.is_some_and(|ex| ex.contains(&m.address)));
        // Deduplicate candidates by `address` (merging weights) BEFORE warmup filtering, cohort
        // retention, lottery drawing, and `< 1/3` capping so a single validator can never occupy
        // multiple cohort slots or bypass the single-entity weight cap.
        all_candidates.sort_by_key(|m| m.address);
        all_candidates.dedup_by(|b, a| {
            if a.address == b.address {
                a.weight = a.weight.saturating_add(b.weight);
                true
            } else {
                false
            }
        });

        let (pool, mut fallback_active_miners) = if let Some(proven) = proven_miners {
            let mut warm = Vec::with_capacity(all_candidates.len());
            let mut cold = Vec::new();
            for m in all_candidates {
                if proven.contains(&m.address) {
                    warm.push(m);
                } else {
                    cold.push(m);
                }
            }
            let total_active = warm.len().saturating_add(cold.len());
            if warm.len() >= cap.min(total_active) && !warm.is_empty() {
                (warm, cold)
            } else {
                warm.extend(cold);
                warm.sort_by_key(|m| m.address);
                (warm, Vec::new())
            }
        } else {
            (all_candidates, Vec::new())
        };

        let keep_limit = cap.saturating_mul(2) / 3;
        let mut selected = Vec::with_capacity(cap);
        let mut challengers = pool;
        let mut non_mining_incumbent_addrs: BTreeSet<Address> = BTreeSet::new();
        let mut median_all_active: Option<u64> = None;

        if keep_limit > 0
            && let Some(prev) = prev_committee
            && !prev.members().is_empty()
        {
            let active_all_unit = !challengers.is_empty()
                && challengers.iter().all(|c| c.weight == 1)
                && fallback_active_miners.iter().all(|c| c.weight == 1);
            let exiting_launch_equal_weight = !challengers.is_empty()
                && prev.members().iter().all(|m| m.weight == 1)
                && (challengers.iter().any(|c| c.weight > 1)
                    || fallback_active_miners.iter().any(|c| c.weight > 1));

            let mut pool_by_addr: BTreeMap<Address, QuorumMember> = BTreeMap::new();
            for m in challengers {
                pool_by_addr.insert(m.address, m);
            }
            let mut fallback_by_addr: BTreeMap<Address, QuorumMember> = BTreeMap::new();
            for m in fallback_active_miners {
                fallback_by_addr.insert(m.address, m);
            }

            // `RA3-H1`: Compute current-epoch active weight stats across ALL active current-epoch
            // miners (INCLUDING active mining incumbents — never filtering `!prev_addrs.contains`,
            // which allowed 1 outlier challenger to hijack the cap for offline incumbents!) and
            // cap carried non-mining weights at `min(median_all_active, mean_all_active)`.
            let mut all_active_weights: Vec<u64> = pool_by_addr
                .values()
                .chain(fallback_by_addr.values())
                .map(|m| m.weight)
                .collect();
            let carry_cap: Option<u64> = if all_active_weights.is_empty() {
                None
            } else {
                all_active_weights.sort_unstable();
                let med = all_active_weights[all_active_weights.len() / 2].max(1);
                let sum_all_active: u128 = all_active_weights.iter().map(|&w| u128::from(w)).sum();
                let mean_all_active =
                    u64::try_from(sum_all_active / (all_active_weights.len() as u128))
                        .unwrap_or(u64::MAX)
                        .max(1);
                median_all_active = Some(med);
                Some(
                    med.saturating_mul(COHORT_CARRY_MEDIAN_CAP_MULTIPLIER)
                        .min(mean_all_active)
                        .max(1),
                )
            };

            // S2-3.5 / HI-03 / RA2-HIGH-04 / RA3-H1: Retain non-excluded incumbents from
            // `prev_committee` across their staggered term. Incumbents who mined this epoch refresh
            // to their live PoNC weight; non-mining incumbents have their carried weight decayed
            // via `apply_inactivity_leak_weight` AND clamped to `<= min(median_all_active, mean_all_active)`.
            let mut eligible_incumbents: Vec<QuorumMember> = Vec::new();
            let mut incumbent_mined_this_epoch: BTreeSet<Address> = BTreeSet::new();
            for m in prev.members() {
                if m.weight == 0 || excluded.is_some_and(|ex| ex.contains(&m.address)) {
                    continue;
                }
                if let Some(fresh) = pool_by_addr
                    .remove(&m.address)
                    .or_else(|| fallback_by_addr.remove(&m.address))
                {
                    incumbent_mined_this_epoch.insert(fresh.address);
                    eligible_incumbents.push(fresh);
                } else {
                    let mut carried = m.clone();
                    non_mining_incumbent_addrs.insert(carried.address);
                    if active_all_unit {
                        carried.weight = 1;
                    } else {
                        let base_weight = if exiting_launch_equal_weight {
                            carry_cap.unwrap_or(1)
                        } else {
                            carried.weight
                        };
                        let decayed = crate::work_credit::apply_inactivity_leak_weight(
                            base_weight,
                            1,
                            COHORT_CARRY_WEIGHT_DECAY_DIVISOR,
                        );
                        let capped = match carry_cap {
                            Some(cap_w) => decayed.min(cap_w),
                            None => decayed,
                        };
                        carried.weight = capped.max(1);
                    }
                    eligible_incumbents.push(carried);
                }
            }

            let mut next_challengers: Vec<QuorumMember> = pool_by_addr.into_values().collect();
            fallback_active_miners = fallback_by_addr.into_values().collect();

            // HI-03 (Flaw #1): Deterministic uniform keyed-hash rotation over `(cohort_seed,
            // member.address)` — strictly independent of stale weight — so every incumbent has an
            // identical 1/3 per-epoch rotation exit probability and cannot camp indefinitely.
            let cohort_seed = domain_hash(
                "XCR.CONSENSUS.COHORT_ROTATION.V1",
                &[seed.as_bytes(), &next_epoch.0.to_le_bytes()],
            );
            eligible_incumbents.sort_by_cached_key(|m| {
                (
                    domain_hash(
                        "XCR.CONSENSUS.COHORT_ROTATION.V1",
                        &[cohort_seed.as_bytes(), m.address.as_bytes()],
                    ),
                    m.address,
                )
            });

            let retain_count = keep_limit.min(eligible_incumbents.len());
            for (idx, m) in eligible_incumbents.into_iter().enumerate() {
                if idx < retain_count {
                    selected.push(m);
                } else if incumbent_mined_this_epoch.contains(&m.address) {
                    next_challengers.push(m);
                }
                // HI-03 (Flaw #3): Rotated-out non-mining incumbents are NEVER backfilled ahead of
                // active current-epoch miners or beyond the `keep_limit` cohort retention budget.
            }
            challengers = next_challengers;
        }

        // Fill rotating and open seats from active current-epoch miners first (`challengers` from
        // the warmed pool, then any remaining non-warm active miners from `all_candidates`).
        let need = cap.saturating_sub(selected.len());
        if need > 0 && !challengers.is_empty() {
            selected.extend(draw_committee(challengers, next_epoch, seed, need));
        }
        let still_need = cap.saturating_sub(selected.len());
        if still_need > 0 && !fallback_active_miners.is_empty() {
            let selected_addrs: BTreeSet<Address> = selected.iter().map(|m| m.address).collect();
            fallback_active_miners.retain(|m| !selected_addrs.contains(&m.address));
            if !fallback_active_miners.is_empty() {
                selected.extend(draw_committee(
                    fallback_active_miners,
                    next_epoch,
                    seed,
                    still_need,
                ));
            }
        }
        cap_single_entity_weights(&mut selected);
        // `RA3-H1`: Post-selection active-mean clamp + fixed-point `< 1/3` single-entity cap.
        // For any `k` retained non-mining incumbents and `m` selected active miners with
        // `k < (k + m) / 3` (`2k < m`), clamping every retained non-mining incumbent to
        // `<= min(floor(W_active / m), median_all_active)` guarantees
        // `W_offline <= k * floor(W_active / m) < W_active / 2` => `3 * W_offline < W_total` and
        // `W_active >= floor(2 * W_total / 3) + 1` unconditionally across ALL weight distributions.
        if !non_mining_incumbent_addrs.is_empty()
            && let Some(med_active) = median_all_active
        {
            for _ in 0..64 {
                let mut selected_active_weight_sum: u128 = 0;
                let mut selected_active_count: u128 = 0;
                for m in &selected {
                    if !non_mining_incumbent_addrs.contains(&m.address) {
                        selected_active_weight_sum =
                            selected_active_weight_sum.saturating_add(u128::from(m.weight));
                        selected_active_count += 1;
                    }
                }
                if selected_active_count == 0 {
                    break;
                }
                let mean_selected_active =
                    u64::try_from(selected_active_weight_sum / selected_active_count)
                        .unwrap_or(u64::MAX)
                        .max(1);
                let offline_cap = mean_selected_active.min(med_active).max(1);
                let mut changed = false;
                for m in &mut selected {
                    if non_mining_incumbent_addrs.contains(&m.address) && m.weight > offline_cap {
                        m.weight = offline_cap;
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
                cap_single_entity_weights(&mut selected);
            }
        }
        Self::new(next_epoch, selected)
    }

    /// Staggered 3-cohort committee election from pre-filtered/pre-weighted `all_candidates` with
    /// PoNC warmup filtering (`docs/SELF_REGULATION.md` §2.2 `SR-03`, `docs/CONSENSUS_PONC.md`
    /// §4.2.2, `S2-3.5`).
    pub fn elect_candidates_with_cohort_and_warmup(
        next_epoch: EpochId,
        all_candidates: Vec<QuorumMember>,
        seed: &Hash32,
        max_members: usize,
        prev_committee: Option<&QuorumCommittee>,
        proven_miners: Option<&BTreeSet<Address>>,
    ) -> Self {
        Self::elect_candidates_with_cohort_warmup_and_exclusions(
            next_epoch,
            all_candidates,
            seed,
            max_members,
            prev_committee,
            proven_miners,
            None,
        )
    }

    /// Staggered 3-cohort committee election with PoNC warmup filtering
    /// (`docs/SELF_REGULATION.md` §2.2 `SR-03`, `docs/CONSENSUS_PONC.md` §4.2.2, `S2-3.5`):
    /// 1. Prefers candidates in `proven_miners` (miners who already completed prior sealed work)
    ///    whenever at least `max_members` such miners participate in `settlement`, filtering out
    ///    single-epoch launch-day curiosity churn while gracefully falling back on small meshes.
    /// 2. Retains up to `2 * max_members / 3` (`14` of `21`) active non-excluded incumbents from
    ///    `prev_committee` unconditionally across their staggered term (without requiring them to
    ///    re-win a 60s PoNC share in the same epoch), guaranteeing `> 33.3%` adjacent-epoch
    ///    committee overlap even at 1M–1B miners while rotating `1/3` of seats every epoch.
    /// 3. Draws the remaining rotating seats from `settlement` without replacement proportional to
    ///    verified PoNC weight and enforces the `< 1/3` single-entity BFT weight cap.
    pub fn elect_with_cohort_and_warmup(
        next_epoch: EpochId,
        settlement: &EpochSettlement,
        directory: &[(Address, PublicKey, u16)],
        seed: &Hash32,
        max_members: usize,
        prev_committee: Option<&QuorumCommittee>,
        proven_miners: Option<&BTreeSet<Address>>,
    ) -> Self {
        let all_candidates = Self::candidates_from_settlement(settlement, directory);
        Self::elect_candidates_with_cohort_and_warmup(
            next_epoch,
            all_candidates,
            seed,
            max_members,
            prev_committee,
            proven_miners,
        )
    }

    #[inline]
    pub fn members(&self) -> &[QuorumMember] {
        &self.members
    }

    #[inline]
    pub fn get_member(&self, addr: &Address) -> Option<&QuorumMember> {
        let mut idx = self
            .members
            .binary_search_by(|m| m.address.cmp(addr))
            .ok()?;
        while idx > 0 && self.members[idx - 1].address == *addr {
            idx -= 1;
        }
        Some(&self.members[idx])
    }

    #[inline]
    pub const fn total_weight(&self) -> u64 {
        self.total_weight
    }

    /// Byzantine fault-tolerant quorum threshold in `u128`: `floor(2 * W / 3) + 1`.
    #[inline]
    pub const fn quorum_threshold_u128(&self) -> u128 {
        (self.total_weight_u128.saturating_mul(2) / 3).saturating_add(1)
    }

    /// Byzantine fault-tolerant quorum threshold: `floor(2 * W / 3) + 1`, computed in `u128`
    /// so large weights `> u64::MAX / 2` never saturate early to `1/3` (`CONS-06`).
    #[inline]
    pub const fn quorum_threshold(&self) -> u64 {
        let q = self.quorum_threshold_u128();
        if q > u64::MAX as u128 {
            u64::MAX
        } else {
            q as u64
        }
    }

    /// Optimistic 1-RTT fast-finality threshold in `u128` (`C-01`): `floor(5 * W / 6) + 1`.
    #[inline]
    pub const fn optimistic_quorum_threshold_u128(&self) -> u128 {
        (self.total_weight_u128.saturating_mul(5) / 6).saturating_add(1)
    }

    /// Optimistic 1-RTT fast-finality threshold (`C-01`): `floor(5 * W / 6) + 1`, computed in
    /// `u128` so large weights never overflow.
    #[inline]
    pub const fn optimistic_quorum_threshold(&self) -> u64 {
        let q = self.optimistic_quorum_threshold_u128();
        if q > u64::MAX as u128 {
            u64::MAX
        } else {
            q as u64
        }
    }

    /// Returns the precomputed 1-RTT WAN latency (in ms) when cumulative vote weight reaches `2f + 1`.
    #[inline]
    pub const fn fast_path_quorum_latency_ms(&self) -> u16 {
        self.quorum_latency_ms
    }

    /// Strict BFT safety: quorum never drops below `floor(2W/3)+1`; prolonged outages recover via
    /// `C-03` inactivity leak or social checkpoint.
    ///
    /// The legacy `SR-20` time-based quorum step-down has been removed so two conflicting forks
    /// can never be certified during an extended network partition.
    pub fn quorum_threshold_after_silence(
        &self,
        _silent_intervals: u64,
        _verified_cpu_shares: usize,
    ) -> u64 {
        self.quorum_threshold()
    }
}

// ---------------------------------------------------------------------------------------------- //
// C-02: Secret Post-Quantum Hash-Chain VRF Sortition                                             //
// ---------------------------------------------------------------------------------------------- //

/// Default length of a validator's SHA3-256 hash chain for `C-02` PQ VRF sortition.
pub const VRF_CHAIN_LEN: u32 = 256;

/// Derives the public VRF anchor `A = H^chain_len(seed)` via iterated SHA3-256 (`C-02`).
pub fn vrf_anchor_from_seed(seed: &[u8; 32], chain_len: u32) -> [u8; 32] {
    let mut cur = *seed;
    for _ in 0..chain_len {
        cur = xcr_crypto::sha3_256(&cur);
    }
    cur
}

/// Computes the secret reveal `s_slot = H^(chain_len - slot)(seed)` for `slot <= chain_len` (`C-02`).
pub fn vrf_reveal_for_slot(seed: &[u8; 32], chain_len: u32, slot: u32) -> Option<[u8; 32]> {
    let steps = chain_len.checked_sub(slot)?;
    Some(vrf_anchor_from_seed(seed, steps))
}

/// Verifies that `H^slot(reveal) == anchor` in constant time (`C-02`).
/// Rejects `slot == 0` and `slot > VRF_CHAIN_LEN`.
pub fn vrf_verify_reveal(anchor: &[u8; 32], reveal: &[u8; 32], slot: u32) -> bool {
    if slot == 0 || slot > VRF_CHAIN_LEN {
        return false;
    }
    let computed = vrf_anchor_from_seed(reveal, slot);
    xcr_crypto::ct_eq_slice(&computed, anchor)
}

/// Incremental `O(slot - prev_slot)` verification: checks `prev_slot < slot <= VRF_CHAIN_LEN`,
/// `slot - prev_slot <= VRF_CHAIN_LEN`, and `H^(slot - prev_slot)(reveal) == prev_reveal` in
/// constant time (`C-02`).
pub fn vrf_verify_step(
    prev_reveal: &[u8; 32],
    prev_slot: u32,
    reveal: &[u8; 32],
    slot: u32,
) -> bool {
    if slot <= prev_slot || slot > VRF_CHAIN_LEN || (slot - prev_slot) > VRF_CHAIN_LEN {
        return false;
    }
    let delta = slot - prev_slot;
    let computed = vrf_anchor_from_seed(reveal, delta);
    xcr_crypto::ct_eq_slice(&computed, prev_reveal)
}

/// Computes the VRF sortition output `SHA3-256("XCR-VRF-v1" || beacon || share_id || reveal)` (`C-02`).
pub fn vrf_output(beacon: &Hash32, share_id: &Hash32, reveal: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 10 + 32 + 32 + 32];
    buf[..10].copy_from_slice(b"XCR-VRF-v1");
    buf[10..42].copy_from_slice(beacon.as_bytes());
    buf[42..74].copy_from_slice(share_id.as_bytes());
    buf[74..106].copy_from_slice(reveal);
    xcr_crypto::sha3_256(&buf)
}

/// Exact integer `256`-bit check for `y_top128 * total_weight < target_committee * weight * 2^128`
/// (`C-02`). Uses zero floating-point arithmetic and never overflows.
pub fn vrf_is_selected(
    output: &[u8; 32],
    weight: u128,
    total_weight: u128,
    target_committee: u32,
) -> bool {
    if weight == 0 || total_weight == 0 || target_committee == 0 {
        return false;
    }
    let Some(rhs_hi) = u128::from(target_committee).checked_mul(weight) else {
        // `target_committee * weight >= 2^128` => `rhs >= 2^256 > y_top128 * total_weight`.
        return true;
    };
    let mut top16 = [0u8; 16];
    top16.copy_from_slice(&output[..16]);
    let y_top128 = u128::from_be_bytes(top16);
    let mask = 0xffff_ffff_ffff_ffffu128;
    let a_lo = y_top128 & mask;
    let a_hi = y_top128 >> 64;
    let b_lo = total_weight & mask;
    let b_hi = total_weight >> 64;
    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;
    let (mid, carry1) = lh.overflowing_add(hl);
    let (_lo, carry2) = ll.overflowing_add(mid << 64);
    let lhs_hi = hh + (mid >> 64) + ((carry1 as u128) << 64) + (carry2 as u128);
    // Since `rhs = (rhs_hi, 0)`, `(lhs_hi, lhs_lo) < (rhs_hi, 0)` iff `lhs_hi < rhs_hi`.
    lhs_hi < rhs_hi
}

#[cfg(test)]
mod committee_hardening_tests {
    use super::*;

    fn sample_committee(weights: &[u64]) -> QuorumCommittee {
        let members = weights
            .iter()
            .enumerate()
            .map(|(i, &weight)| {
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, [(i as u8) + 1; 32]);
                QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight,
                    wan_rtt_ms: 50,
                }
            })
            .collect();
        QuorumCommittee::new(EpochId(1), members)
    }

    #[test]
    fn quorum_threshold_after_silence_always_stays_strict_two_thirds() {
        let committee = sample_committee(&[120, 120, 120, 120, 120, 120]); // W = 720
        let strict = committee.quorum_threshold(); // 481
        assert_eq!(strict, 481);

        // Quorum NEVER drops below floor(2W/3)+1 regardless of silence duration or share count.
        for intervals in [0u64, 1_440, 4_320, 10_000, 1_000_000, u64::MAX] {
            for shares in [0usize, 32, 64, 512] {
                assert_eq!(
                    committee.quorum_threshold_after_silence(intervals, shares),
                    strict
                );
            }
        }
    }

    #[test]
    fn pq_hash_chain_vrf_sortition_round_trips_and_selects_exactly() {
        let seed = [0x42u8; 32];
        let anchor = vrf_anchor_from_seed(&seed, VRF_CHAIN_LEN);
        assert!(vrf_reveal_for_slot(&seed, VRF_CHAIN_LEN, VRF_CHAIN_LEN + 1).is_none());

        let r1 = vrf_reveal_for_slot(&seed, VRF_CHAIN_LEN, 1).unwrap();
        let r5 = vrf_reveal_for_slot(&seed, VRF_CHAIN_LEN, 5).unwrap();
        assert!(vrf_verify_reveal(&anchor, &r1, 1));
        assert!(vrf_verify_reveal(&anchor, &r5, 5));
        assert!(!vrf_verify_reveal(&anchor, &r5, 4));
        assert!(vrf_verify_step(&r1, 1, &r5, 5));
        assert!(!vrf_verify_step(&r1, 1, &r1, 1));
        assert!(!vrf_verify_step(&r5, 5, &r1, 1));
        assert!(!vrf_verify_reveal(&anchor, &anchor, 0));
        assert!(!vrf_verify_reveal(&anchor, &r1, VRF_CHAIN_LEN + 1));
        assert!(!vrf_verify_reveal(&anchor, &r1, u32::MAX));
        assert!(!vrf_verify_step(&r1, 1, &r5, VRF_CHAIN_LEN + 1));
        assert!(!vrf_verify_step(&r1, 1, &r5, u32::MAX));

        let out = vrf_output(&Hash32([0xaa; 32]), &Hash32([0xbb; 32]), &r5);
        assert_ne!(out, [0u8; 32]);

        // Exact boundary checks for 50% selection probability:
        let mut just_below = [0u8; 32];
        just_below[..16].copy_from_slice(&((1u128 << 127) - 1).to_be_bytes());
        let mut exact_half = [0u8; 32];
        exact_half[..16].copy_from_slice(&(1u128 << 127).to_be_bytes());
        assert!(vrf_is_selected(&just_below, 1, 2, 1));
        assert!(!vrf_is_selected(&exact_half, 1, 2, 1));
        assert!(vrf_is_selected(&[0xff; 32], 1, 1, 1));
        assert!(!vrf_is_selected(&[0x00; 32], 0, 100, 1));
    }

    fn make_member(seed_idx: u16, weight: u64) -> QuorumMember {
        let mut seed = [0u8; 32];
        seed[..2].copy_from_slice(&seed_idx.to_le_bytes());
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
        QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight,
            wan_rtt_ms: 40,
        }
    }

    #[test]
    fn equalize_launch_hour_weights_applies_only_before_epoch_60_and_preserves_zero_weights() {
        let base = vec![
            make_member(1, 50_000),
            make_member(2, 250),
            make_member(3, 1),
            make_member(4, 0),
        ];

        // Epochs 0..60 equalize every positive-weight candidate to 1 seat:
        for ep in [0u64, 1, 30, 59] {
            let mut cands = base.clone();
            equalize_launch_hour_weights(EpochId(ep), crate::LAUNCH_EQUAL_SEAT_EPOCHS, &mut cands);
            assert_eq!(
                cands.iter().map(|m| m.weight).collect::<Vec<_>>(),
                vec![1, 1, 1, 0],
                "epoch {ep}"
            );
        }

        // Epoch >= 60 (and networks with `launch_equal_seat_epochs == 0`) keep proportional weights:
        for (ep, window) in [(60u64, 60u64), (61, 60), (0, 0), (5, 0)] {
            let mut cands = base.clone();
            equalize_launch_hour_weights(EpochId(ep), window, &mut cands);
            assert_eq!(
                cands.iter().map(|m| m.weight).collect::<Vec<_>>(),
                vec![50_000, 250, 1, 0],
                "epoch {ep} window {window}"
            );
        }

        // Equalized lottery prevents a 500x whale from dominating draws during launch hour:
        let whale = make_member(10, 50_000);
        let mut raw_pool = vec![whale.clone()];
        for i in 11..=50u16 {
            raw_pool.push(make_member(i, 100));
        }
        let mut whale_drawn_launch = 0usize;
        let mut whale_drawn_post_launch = 0usize;
        for round in 0..50u8 {
            let seed = Hash32([round; 32]);
            let mut launch_pool = raw_pool.clone();
            equalize_launch_hour_weights(EpochId(10), 60, &mut launch_pool);
            let comm_launch = QuorumCommittee::elect_candidates_by_weighted_lottery_capped(
                EpochId(10),
                launch_pool,
                &seed,
                10,
            );
            assert!(comm_launch.members().iter().all(|m| m.weight == 1));
            if comm_launch.get_member(&whale.address).is_some() {
                whale_drawn_launch += 1;
            }

            let mut post_pool = raw_pool.clone();
            equalize_launch_hour_weights(EpochId(60), 60, &mut post_pool);
            let comm_post = QuorumCommittee::elect_candidates_by_weighted_lottery_capped(
                EpochId(60),
                post_pool,
                &seed,
                10,
            );
            if comm_post.get_member(&whale.address).is_some() {
                whale_drawn_post_launch += 1;
            }
        }
        // Under 1-seat equal lottery (10 of 41 seats ~ 24.4%), whale is drawn far less than post-launch (~100%):
        assert!(
            whale_drawn_launch <= 25 && whale_drawn_post_launch >= 45,
            "launch={whale_drawn_launch}, post_launch={whale_drawn_post_launch}"
        );
    }

    #[test]
    fn subnet_diversity_cap_throttles_ipv4_slash24_ipv4_mapped_v6_ipv6_slash48_and_unknown_ips() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // 1. Bucket equivalence: IPv4 /24, IPv4-mapped IPv6 /24, IPv6 /48, loopback, and unspecified.
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            IpSubnetBucket::Loopback
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            IpSubnetBucket::Unspecified
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            IpSubnetBucket::Loopback
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            IpSubnetBucket::Unspecified
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped())),
            IpSubnetBucket::Unspecified
        );
        assert_eq!(
            IpSubnetBucket::of_ip(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())),
            IpSubnetBucket::Loopback
        );

        let v4 = IpAddr::V4(Ipv4Addr::new(54, 210, 12, 9));
        let v4_mapped = IpAddr::V6(Ipv4Addr::new(54, 210, 12, 201).to_ipv6_mapped());
        let v4_other_24 = IpAddr::V4(Ipv4Addr::new(54, 210, 13, 9));
        assert_eq!(
            IpSubnetBucket::of_ip(v4),
            IpSubnetBucket::V4Slash24([54, 210, 12])
        );
        assert_eq!(
            IpSubnetBucket::of_ip(v4_mapped),
            IpSubnetBucket::V4Slash24([54, 210, 12]),
            "dual-stack ::ffff:a.b.c.d must share the IPv4 /24 quota"
        );
        assert_ne!(
            IpSubnetBucket::of_ip(v4),
            IpSubnetBucket::of_ip(v4_other_24),
            "distinct IPv4 /24 prefixes must not collide"
        );

        // Same /48 shares one bucket, while distinct /48 home prefixes inside the same ISP /32
        // get distinct buckets (preventing /32 ISP collateral DoS, `S4-12`).
        let v6_a: IpAddr = "2001:0db8:85a3:0001::1".parse().unwrap();
        let v6_b: IpAddr = "2001:0db8:85a3:0002::99".parse().unwrap();
        let v6_other_48: IpAddr = "2001:0db8:85a4:0001::1".parse().unwrap();
        assert_eq!(
            IpSubnetBucket::of_ip(v6_a),
            IpSubnetBucket::V6Slash48([0x20, 0x01, 0x0d, 0xb8, 0x85, 0xa3])
        );
        assert_eq!(IpSubnetBucket::of_ip(v6_a), IpSubnetBucket::of_ip(v6_b));
        assert_ne!(
            IpSubnetBucket::of_ip(v6_a),
            IpSubnetBucket::of_ip(v6_other_48),
            "distinct customer /48s within one ISP /32 must not suffer collateral DoS"
        );

        // 2. 100 cloud VMs in one `/24` (50 IPv4 + 50 IPv4-mapped IPv6 `::ffff:54.210.12.x`)
        //    plus 10 cloud VMs inside one IPv6 `/48`, plus 4 distinct home miners (two on
        //    different `/48`s inside the same ISP `/32`), 3 loopback nodes, and 15 high-weight
        //    unknown-IP (`None`) Sybils.
        let mut candidates: Vec<(QuorumMember, Option<IpAddr>)> = Vec::new();
        for i in 0..100u16 {
            let member = make_member(100 + i, u64::from(1_000 + i)); // highest weights: i=99 (1099), i=98 (1098)
            let ip = if i % 2 == 0 {
                IpAddr::V4(Ipv4Addr::new(54, 210, 12, (i + 1) as u8))
            } else {
                IpAddr::V6(Ipv4Addr::new(54, 210, 12, (i + 1) as u8).to_ipv6_mapped())
            };
            candidates.push((member, Some(ip)));
        }
        let top_v4_a = make_member(100 + 99, 1_099).address;
        let top_v4_b = make_member(100 + 98, 1_098).address;

        for i in 0..10u16 {
            let member = make_member(300 + i, u64::from(500 + i));
            // Distinct /64 subnets inside the same 2600:1f18:2400::/48 allocation.
            let ip: IpAddr = format!("2600:1f18:2400:{:04x}::1", i + 1).parse().unwrap();
            candidates.push((member, Some(ip)));
        }
        let top_v6_a = make_member(300 + 9, 509).address;
        let top_v6_b = make_member(300 + 8, 508).address;

        // 4 distinct residential subnets (home3 & home4 share an ISP /32 but have distinct /48s)
        // + 3 loopback entries:
        let home1 = make_member(1, 50);
        let home2 = make_member(2, 60);
        let home3 = make_member(3, 70);
        let home4 = make_member(7, 75);
        candidates.push((home1.clone(), Some("73.15.44.9".parse().unwrap())));
        candidates.push((home2.clone(), Some("88.42.10.2".parse().unwrap())));
        candidates.push((home3.clone(), Some("2a01:04f8:0c17:1::2".parse().unwrap())));
        candidates.push((home4.clone(), Some("2a01:04f8:0c18:1::2".parse().unwrap())));

        let loop_v4 = make_member(4, 10);
        let loop_v6 = make_member(5, 10);
        let loop_mapped = make_member(6, 10);
        candidates.push((loop_v4.clone(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST))));
        candidates.push((loop_v6.clone(), Some(IpAddr::V6(Ipv6Addr::LOCALHOST))));
        candidates.push((
            loop_mapped.clone(),
            Some(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())),
        ));

        // 15 high-weight unknown-IP (`None`) Sybils: at most MAX_UNKNOWN_IP_VALIDATORS (2) admitted!
        for i in 0..15u16 {
            candidates.push((make_member(700 + i, u64::from(5_000 + i)), None));
        }
        let top_unknown_a = make_member(700 + 14, 5_014).address;
        let top_unknown_b = make_member(700 + 13, 5_013).address;
        let blocked_unknown = make_member(700 + 12, 5_012).address;

        // Reverse copy must produce the exact same deterministic result regardless of input order:
        let mut reversed = candidates.clone();
        reversed.reverse();

        let filtered = filter_candidates_by_subnet_cap(candidates, MAX_VALIDATORS_PER_SUBNET);
        let filtered_rev = filter_candidates_by_subnet_cap(reversed, MAX_VALIDATORS_PER_SUBNET);
        assert_eq!(filtered, filtered_rev);

        // Expect: 2 from 54.210.12/24 + 2 from 2600:1f18:2400::/48 + 4 home + 3 loopback + 2 unknown = 13 total!
        assert_eq!(filtered.len(), 13);
        assert!(filtered.windows(2).all(|w| w[0].address < w[1].address));
        let addrs: BTreeSet<Address> = filtered.iter().map(|m| m.address).collect();
        for expected in [
            top_v4_a,
            top_v4_b,
            top_v6_a,
            top_v6_b,
            home1.address,
            home2.address,
            home3.address,
            home4.address,
            loop_v4.address,
            loop_v6.address,
            loop_mapped.address,
            top_unknown_a,
            top_unknown_b,
        ] {
            assert!(addrs.contains(&expected));
        }
        assert!(!addrs.contains(&blocked_unknown));

        // 3. Single-LAN tiny bootstrap fallback: 5 nodes all in `198.51.100.x` (`/24` = `198.51.100`)
        //    must still admit 3 candidates (in rank order) so BFT minimum 3 never deadlocks!
        let lan: Vec<(QuorumMember, Option<IpAddr>)> = (0..5u16)
            .map(|i| {
                (
                    make_member(500 + i, u64::from(10 + i)),
                    Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i + 1) as u8))),
                )
            })
            .collect();
        let lan_filtered = filter_candidates_by_subnet_cap(lan, MAX_VALIDATORS_PER_SUBNET);
        assert_eq!(lan_filtered.len(), 3);
        let lan_addrs: BTreeSet<Address> = lan_filtered.iter().map(|m| m.address).collect();
        assert!(lan_addrs.contains(&make_member(504, 14).address));
        assert!(lan_addrs.contains(&make_member(503, 13).address));
        assert!(lan_addrs.contains(&make_member(502, 12).address));

        // 4. HIGH-04: Unspecified IPv4 (`0.0.0.0`) & IPv6 (`[::]`) Sybils MUST NOT bypass subnet
        //    capping as uncapped `Loopback` — they share the strict `MAX_UNKNOWN_IP_VALIDATORS` cap!
        let mut unspec_flood: Vec<(QuorumMember, Option<IpAddr>)> = Vec::new();
        for i in 0..10u16 {
            unspec_flood.push((
                make_member(800 + i, 9_000 + u64::from(i)),
                Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ));
            unspec_flood.push((
                make_member(820 + i, 9_000 + u64::from(i)),
                Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            ));
        }
        // Add 3 honest residential miners so we don't hit the <3 LAN bootstrap fallback.
        unspec_flood.push((make_member(901, 100), Some("11.1.1.1".parse().unwrap())));
        unspec_flood.push((make_member(902, 100), Some("22.2.2.2".parse().unwrap())));
        unspec_flood.push((make_member(903, 100), Some("33.3.3.3".parse().unwrap())));
        let unspec_filtered =
            filter_candidates_by_subnet_cap(unspec_flood, MAX_VALIDATORS_PER_SUBNET);
        // Exactly 3 honest + at most MAX_UNKNOWN_IP_VALIDATORS (2) unspecified = 5 total!
        assert_eq!(unspec_filtered.len(), 3 + MAX_UNKNOWN_IP_VALIDATORS);

        // 5. LOW-03: Duplicate addresses passed to `elect_candidates_by_weighted_lottery_capped`
        //    are merged BEFORE drawing & `< 1/3` capping so a duplicate whale cannot bypass the cap!
        let whale = make_member(950, 500);
        let dup_pool = vec![
            whale.clone(),
            whale.clone(),
            whale.clone(),
            make_member(951, 100),
            make_member(952, 100),
            make_member(953, 100),
        ];
        let comm = QuorumCommittee::elect_candidates_by_weighted_lottery_capped(
            EpochId(2),
            dup_pool,
            &Hash32([0x33; 32]),
            4,
        );
        assert_eq!(comm.members().len(), 4);
        let whale_w = comm.get_member(&whale.address).unwrap().weight;
        assert!(
            u128::from(whale_w) * 3 < u128::from(comm.total_weight()),
            "merged duplicate whale weight {whale_w} must stay strictly < 1/3 of {}",
            comm.total_weight()
        );

        // 6. Duplicate addresses passed to `elect_candidates_with_cohort_and_warmup` MUST be
        //    merged BEFORE cohort retention so one incumbent cannot occupy multiple cohort seats
        //    or bypass the `< 1/3` BFT single-entity cap!
        let inc_whale = make_member(960, 400);
        let prev_members: Vec<QuorumMember> = (960..966u16).map(|i| make_member(i, 100)).collect();
        let prev_comm = QuorumCommittee::new(EpochId(1), prev_members);
        let mut cohort_dups = vec![
            inc_whale.clone(),
            inc_whale.clone(),
            inc_whale.clone(),
            inc_whale.clone(),
        ];
        for i in 961..970u16 {
            cohort_dups.push(make_member(i, 100));
        }
        let cohort_comm = QuorumCommittee::elect_candidates_with_cohort_and_warmup(
            EpochId(2),
            cohort_dups,
            &Hash32([0x44; 32]),
            6,
            Some(&prev_comm),
            None,
        );
        assert_eq!(
            cohort_comm.members().len(),
            6,
            "duplicate incumbent entries must not shrink committee below cap"
        );
        if let Some(m) = cohort_comm.get_member(&inc_whale.address) {
            assert!(
                u128::from(m.weight) * 3 < u128::from(cohort_comm.total_weight()),
                "merged duplicate cohort incumbent weight {} must stay strictly < 1/3 of {}",
                m.weight,
                cohort_comm.total_weight()
            );
        }
    }

    #[test]
    fn s2_35_cohort_rotation_retains_two_thirds_incumbents_at_one_million_miners_and_drops_slashed()
    {
        // Simulate a 1,000,000-miner Mainnet epoch where `prev_committee` has 21 incumbents and
        // the current 60s Epoch Share-DAG settles 192 completely disjoint PoNC winners (representing
        // 192 / 1,000,000 = 0.0192% per-epoch share-win rate -> 0 incumbents re-win in 60s!).
        const ONE_MILLION_MINERS: u64 = 1_000_000;
        const SEAL_WINNERS: u32 = 192;
        const COMMITTEE_CAP: usize = DEFAULT_COMMITTEE_MEMBERS; // 21

        let make_miner_u32 = |miner_id: u32, weight: u64| -> QuorumMember {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&miner_id.to_le_bytes());
            let pk = PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32(seed),
            };
            QuorumMember {
                address: pk.to_address(),
                public_key: pk,
                weight,
                wan_rtt_ms: 45,
            }
        };

        // Initial committee elected from miners 0..21 out of 1,000,000.
        let initial_members: Vec<QuorumMember> = (0..COMMITTEE_CAP as u32)
            .map(|i| make_miner_u32(i, 10_000))
            .collect();
        let mut prev = QuorumCommittee::new(EpochId(100), initial_members);
        assert_eq!(prev.members().len(), COMMITTEE_CAP);

        // Simulate 5 consecutive 60s epochs where each epoch's 192 PoNC winners come from disjoint
        // slices of the 1,000,000-miner population (zero overlap with `prev` incumbents!).
        for step in 0..5u64 {
            let epoch = EpochId(101 + step);
            let offset = (10_000 + step * 50_000) as u32;
            assert!(u64::from(offset + SEAL_WINNERS) < ONE_MILLION_MINERS);
            let settlement_winners: Vec<QuorumMember> = (0..SEAL_WINNERS)
                .map(|j| make_miner_u32(offset + j, 10_000 + u64::from(j)))
                .collect();
            let prev_addrs: BTreeSet<Address> = prev.members().iter().map(|m| m.address).collect();
            let winner_addrs: BTreeSet<Address> =
                settlement_winners.iter().map(|m| m.address).collect();
            assert!(
                prev_addrs.is_disjoint(&winner_addrs),
                "disjoint 1M-miner settlement winners must have 0% overlap with prev_committee"
            );

            let seed = Hash32([0x60 + (step as u8); 32]);
            let next = QuorumCommittee::elect_candidates_with_cohort_and_warmup(
                epoch,
                settlement_winners.clone(),
                &seed,
                COMMITTEE_CAP,
                Some(&prev),
                None,
            );
            assert_eq!(next.members().len(), COMMITTEE_CAP);
            let next_addrs: BTreeSet<Address> = next.members().iter().map(|m| m.address).collect();
            let retained_count = next_addrs.intersection(&prev_addrs).count();
            let fresh_count = next_addrs.intersection(&winner_addrs).count();
            assert_eq!(
                retained_count,
                (COMMITTEE_CAP * 2) / 3,
                "epoch {epoch:?}: must retain exact 2/3 (14/21) incumbents at 1M miners instead of 0%"
            );
            assert_eq!(
                fresh_count,
                COMMITTEE_CAP - (COMMITTEE_CAP * 2) / 3,
                "epoch {epoch:?}: rotating 1/3 (7/21) cohort must come from current-epoch PoNC winners"
            );

            // Determinism check: reversed input order yields bit-identical committee.
            let mut reversed = settlement_winners;
            reversed.reverse();
            let next_rev = QuorumCommittee::elect_candidates_with_cohort_and_warmup(
                epoch,
                reversed,
                &seed,
                COMMITTEE_CAP,
                Some(&prev),
                None,
            );
            assert_eq!(next.members(), next_rev.members());
            prev = next;
        }

        // Slashed / excluded incumbents MUST NOT be retained and MUST NOT be drawn as challengers!
        let slashed: BTreeSet<Address> =
            prev.members().iter().take(10).map(|m| m.address).collect();
        let fresh_pool: Vec<QuorumMember> = (900_000..900_192u32)
            .map(|id| make_miner_u32(id, 10_000))
            .collect();
        let after_slash = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(106),
            fresh_pool,
            &Hash32([0x99; 32]),
            COMMITTEE_CAP,
            Some(&prev),
            None,
            Some(&slashed),
        );
        assert_eq!(after_slash.members().len(), COMMITTEE_CAP);
        for s in &slashed {
            assert!(
                after_slash.get_member(s).is_none(),
                "slashed/excluded incumbent must NEVER be retained"
            );
        }
        let honest_prev: BTreeSet<Address> = prev
            .members()
            .iter()
            .map(|m| m.address)
            .filter(|a| !slashed.contains(a))
            .collect();
        assert_eq!(honest_prev.len(), 11);
        let retained_honest = after_slash
            .members()
            .iter()
            .filter(|m| honest_prev.contains(&m.address))
            .count();
        assert_eq!(
            retained_honest, 11,
            "all 11 un-slashed incumbents (< keep_limit 14) must be retained, with 10 fresh challengers filling the rest"
        );
    }

    #[test]
    fn hi03_cohort_rotation_is_weight_independent_caps_and_decays_stale_whales_and_never_backfills_offline()
     {
        const CAP: usize = DEFAULT_COMMITTEE_MEMBERS; // 21
        const KEEP_LIMIT: usize = (CAP * 2) / 3; // 14

        // (a) A 100x whale incumbent who stops mining MUST face the exact same ~1/3 per-epoch
        //     rotation exit probability as every normal member (cannot camp forever!) AND has its
        //     carried weight decayed & clamped to <= 1 * median_challenger_weight while retained!
        let whale = make_member(1, 100_000);
        let mut prev_members = vec![whale.clone()];
        for i in 2..=(CAP as u16) {
            prev_members.push(make_member(i, 1_000));
        }
        let prev_comm = QuorumCommittee::new(EpochId(10), prev_members);
        let challengers_1k: Vec<QuorumMember> =
            (100..150u16).map(|i| make_member(i, 1_000)).collect();

        let mut whale_retained_count = 0usize;
        let trials = 60u64;
        for t in 0..trials {
            let seed = Hash32([0x10u8.wrapping_add(t as u8); 32]);
            let next = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
                EpochId(11 + t),
                challengers_1k.clone(),
                &seed,
                CAP,
                Some(&prev_comm),
                None,
                None,
            );
            assert_eq!(next.members().len(), CAP);
            if let Some(m) = next.get_member(&whale.address) {
                whale_retained_count += 1;
                // Carried weight MUST be clamped to <= 1 * 1_000 = 1_000 (down from 100_000!).
                assert!(
                    m.weight <= 1_000,
                    "stale 100x whale weight {} exceeded 1 * challenger median (1000)",
                    m.weight
                );
            }
        }
        // Under uniform 14/21 = 66.7% retention, expected retained is ~40/60; a weight-proportional
        // draw would retain a 100x whale ~60/60 times. Verify the whale gets rotated out repeatedly!
        assert!(
            (25..=52).contains(&whale_retained_count),
            "100x whale retained {whale_retained_count}/{trials} times; expected ~2/3 uniform rotation"
        );

        // Even with ZERO challengers, carried non-mining incumbent weight decays via
        // `apply_inactivity_leak_weight` on every non-mining epoch and NEVER backfills past keep_limit!
        let empty_next = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(20),
            Vec::new(),
            &Hash32([0x55; 32]),
            CAP,
            Some(&prev_comm),
            None,
            None,
        );
        assert_eq!(
            empty_next.members().len(),
            KEEP_LIMIT,
            "with 0 active miners, non-mining incumbents must stay strictly <= keep_limit (no offline backfill!)"
        );
        for m in empty_next.members() {
            let prev_w = prev_comm.get_member(&m.address).unwrap().weight;
            assert!(
                m.weight < prev_w,
                "carried non-mining weight {} must decay below previous weight {prev_w}",
                m.weight
            );
        }

        // (b) Post-blackout difficulty drop: 3 stale pre-blackout whales (weight 10^9 each) in
        //     `prev_committee` MUST NOT hold > 99% of committee weight or outvote 18 live
        //     post-blackout miners (weight 100 each)!
        let stale_whales = QuorumCommittee::new(
            EpochId(50),
            vec![
                make_member(1, 1_000_000_000),
                make_member(2, 1_000_000_000),
                make_member(3, 1_000_000_000),
            ],
        );
        let live_miners: Vec<QuorumMember> = (200..218u16).map(|i| make_member(i, 100)).collect();
        let post_blackout = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(51),
            live_miners.clone(),
            &Hash32([0x77; 32]),
            CAP,
            Some(&stale_whales),
            None,
            None,
        );
        assert_eq!(post_blackout.members().len(), CAP);
        let whale_addrs: BTreeSet<Address> =
            stale_whales.members().iter().map(|m| m.address).collect();
        let stale_total: u128 = post_blackout
            .members()
            .iter()
            .filter(|m| whale_addrs.contains(&m.address))
            .map(|m| u128::from(m.weight))
            .sum();
        let live_total: u128 = post_blackout
            .members()
            .iter()
            .filter(|m| !whale_addrs.contains(&m.address))
            .map(|m| u128::from(m.weight))
            .sum();
        assert!(
            live_total >= post_blackout.quorum_threshold_u128(),
            "18 live post-blackout miners (weight {live_total}) must reach >= 2/3 quorum ({}) over 3 stale whales (weight {stale_total})",
            post_blackout.quorum_threshold_u128()
        );
        assert!(
            stale_total * 3 < u128::from(post_blackout.total_weight()),
            "3 stale whales (weight {stale_total}) must hold < 1/3 of committee total ({})",
            post_blackout.total_weight()
        );

        // (c) Partial outage with only 3 active miners: ALL 3 active miners enter, non-mining
        //     incumbents stay strictly capped at `keep_limit` (14) with ZERO offline backfill!
        let three_active: Vec<QuorumMember> = (300..303u16).map(|i| make_member(i, 500)).collect();
        let partial = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(60),
            three_active.clone(),
            &Hash32([0x88; 32]),
            CAP,
            Some(&prev_comm),
            None,
            None,
        );
        assert_eq!(
            partial.members().len(),
            KEEP_LIMIT + 3,
            "must admit all 3 active miners + at most keep_limit=14 incumbents without backfilling rotated-out offline incumbents"
        );
        for active in &three_active {
            assert!(
                partial.get_member(&active.address).is_some(),
                "active current-epoch miner must be admitted ahead of rotated-out offline incumbents"
            );
        }

        // (d) Excluded equivocators are NEVER retained even when they are in both `prev_committee`
        //     AND `all_candidates`!
        let equivocators: BTreeSet<Address> = prev_comm
            .members()
            .iter()
            .take(5)
            .map(|m| m.address)
            .collect();
        let mut mixed_cands: Vec<QuorumMember> = prev_comm.members().to_vec();
        mixed_cands.extend((400..420u16).map(|i| make_member(i, 1_000)));
        let cleaned = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(61),
            mixed_cands,
            &Hash32([0xaa; 32]),
            CAP,
            Some(&prev_comm),
            None,
            Some(&equivocators),
        );
        assert_eq!(cleaned.members().len(), CAP);
        for eq in &equivocators {
            assert!(
                cleaned.get_member(eq).is_none(),
                "excluded equivocator must NEVER be retained or elected"
            );
        }
    }

    #[test]
    fn ra2_high_04_offline_minority_incumbents_capped_at_1x_median_never_stall_bft_after_difficulty_drop()
     {
        const CAP: usize = DEFAULT_COMMITTEE_MEMBERS; // 21
        const POST_DROP_WEIGHT: u64 = 1_000_000; // 1M weight per active challenger after drop
        const PRE_DROP_WEIGHT: u64 = 100_000_000; // 100M stale weight before difficulty drop

        assert_eq!(COHORT_CARRY_MEDIAN_CAP_MULTIPLIER, 1);

        // 1. Direct RA2-HIGH-04 replication: 5 offline incumbents out of 21 (23.8% < 1/3) with
        //    huge pre-drop weight + 16 active challengers at 1M weight after a difficulty drop.
        //    Under the old 2x median cap, 5 offline incumbents carried 5 * 2M = 10M out of 26M
        //    (38.46% > 1/3), blocking BFT finality! Under the 1x cap they carry <= 5M / 21M
        //    (23.8% < 1/3), and the 16 active challengers hold 16M >= 2W/3 + 1 quorum!
        let offline_5 = QuorumCommittee::new(
            EpochId(100),
            (1..=5u16)
                .map(|i| make_member(i, PRE_DROP_WEIGHT))
                .collect(),
        );
        let offline_5_addrs: BTreeSet<Address> =
            offline_5.members().iter().map(|m| m.address).collect();
        let active_16: Vec<QuorumMember> = (100..116u16)
            .map(|i| make_member(i, POST_DROP_WEIGHT))
            .collect();

        let elected = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(101),
            active_16,
            &Hash32([0x42; 32]),
            CAP,
            Some(&offline_5),
            None,
            None,
        );
        assert_eq!(elected.members().len(), CAP);

        let mut offline_count = 0usize;
        let mut offline_weight: u128 = 0;
        let mut online_weight: u128 = 0;
        for m in elected.members() {
            if offline_5_addrs.contains(&m.address) {
                offline_count += 1;
                assert!(
                    m.weight <= POST_DROP_WEIGHT,
                    "RA2-HIGH-04: offline incumbent weight {} must be <= 1x median ({POST_DROP_WEIGHT})",
                    m.weight
                );
                assert_eq!(m.weight, POST_DROP_WEIGHT);
                offline_weight += u128::from(m.weight);
            } else {
                online_weight += u128::from(m.weight);
            }
        }
        let total_w = u128::from(elected.total_weight());
        assert_eq!(offline_count, 5);
        assert_eq!(offline_weight, 5 * u128::from(POST_DROP_WEIGHT));
        assert_eq!(online_weight, 16 * u128::from(POST_DROP_WEIGHT));
        assert!(
            offline_weight * 3 < total_w,
            "RA2-HIGH-04: 5 offline incumbents ({offline_weight}) must remain strictly < 1/3 of total weight ({total_w})"
        );
        assert!(
            online_weight >= elected.quorum_threshold_u128(),
            "RA2-HIGH-04: 16 online challengers ({online_weight}) must reach >= 2W/3 + 1 quorum ({})",
            elected.quorum_threshold_u128()
        );

        // 2. Maximum strict < 1/3 offline minority in a 21-member committee (6/21 = 28.6% < 1/3)
        //    with 15 active challengers at 1M weight ALSO remains strictly < 1/3 with quorum live.
        let offline_6 = QuorumCommittee::new(
            EpochId(100),
            (1..=6u16)
                .map(|i| make_member(i, PRE_DROP_WEIGHT))
                .collect(),
        );
        let offline_6_addrs: BTreeSet<Address> =
            offline_6.members().iter().map(|m| m.address).collect();
        let active_15: Vec<QuorumMember> = (200..215u16)
            .map(|i| make_member(i, POST_DROP_WEIGHT))
            .collect();
        let elected_6 = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(101),
            active_15,
            &Hash32([0x43; 32]),
            CAP,
            Some(&offline_6),
            None,
            None,
        );
        assert_eq!(elected_6.members().len(), CAP);
        let offline_6_w: u128 = elected_6
            .members()
            .iter()
            .filter(|m| offline_6_addrs.contains(&m.address))
            .map(|m| u128::from(m.weight))
            .sum();
        let online_15_w: u128 = elected_6
            .members()
            .iter()
            .filter(|m| !offline_6_addrs.contains(&m.address))
            .map(|m| u128::from(m.weight))
            .sum();
        assert!(
            offline_6_w * 3 < u128::from(elected_6.total_weight()),
            "6/21 offline incumbents ({offline_6_w}) must stay strictly < 1/3 of {}",
            elected_6.total_weight()
        );
        assert!(
            online_15_w >= elected_6.quorum_threshold_u128(),
            "15/21 online challengers ({online_15_w}) must hold >= 2W/3 + 1 quorum ({})",
            elected_6.quorum_threshold_u128()
        );

        // 3. Full 21-member prev_committee where 5 incumbents go offline (stale 100M weight) and
        //    16 incumbents + fresh challengers actively mine at 1M weight: offline weight stays
        //    strictly < 1/3 and online weight holds >= 2W/3 + 1 across multiple rotation seeds.
        let mut full_prev_members: Vec<QuorumMember> = (1..=5u16)
            .map(|i| make_member(i, PRE_DROP_WEIGHT))
            .collect();
        full_prev_members.extend((6..=21u16).map(|i| make_member(i, PRE_DROP_WEIGHT)));
        let full_prev = QuorumCommittee::new(EpochId(200), full_prev_members);
        let mut mixed_active: Vec<QuorumMember> = (6..=21u16)
            .map(|i| make_member(i, POST_DROP_WEIGHT))
            .collect();
        mixed_active.extend((300..320u16).map(|i| make_member(i, POST_DROP_WEIGHT)));
        for s in 0..10u8 {
            let next = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
                EpochId(201 + u64::from(s)),
                mixed_active.clone(),
                &Hash32([0x70 + s; 32]),
                CAP,
                Some(&full_prev),
                None,
                None,
            );
            assert_eq!(next.members().len(), CAP);
            let off_w: u128 = next
                .members()
                .iter()
                .filter(|m| offline_5_addrs.contains(&m.address))
                .map(|m| {
                    assert!(m.weight <= POST_DROP_WEIGHT);
                    u128::from(m.weight)
                })
                .sum();
            let on_w: u128 = u128::from(next.total_weight()) - off_w;
            assert!(off_w * 3 < u128::from(next.total_weight()));
            assert!(on_w >= next.quorum_threshold_u128());
        }

        // 4. Non-mining incumbents already at <= 1x median STILL decay by 25% via
        //    `COHORT_CARRY_WEIGHT_DECAY_DIVISOR` (`apply_inactivity_leak_weight`).
        let at_median_prev = QuorumCommittee::new(
            EpochId(300),
            (1..=5u16)
                .map(|i| make_member(i, POST_DROP_WEIGHT))
                .collect(),
        );
        let active_after: Vec<QuorumMember> = (400..416u16)
            .map(|i| make_member(i, POST_DROP_WEIGHT))
            .collect();
        let decayed_comm = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(301),
            active_after,
            &Hash32([0x91; 32]),
            CAP,
            Some(&at_median_prev),
            None,
            None,
        );
        for m in decayed_comm.members() {
            if offline_5_addrs.contains(&m.address) {
                assert_eq!(
                    m.weight,
                    POST_DROP_WEIGHT - POST_DROP_WEIGHT / COHORT_CARRY_WEIGHT_DECAY_DIVISOR,
                    "non-mining incumbent at median must still decay via inactivity leak"
                );
            }
        }
    }

    #[test]
    fn ra3_h1_offline_cohort_cap_holds_under_one_challenger_hijack_and_skewed_distributions() {
        const CAP: usize = DEFAULT_COMMITTEE_MEMBERS; // 21
        const HONEST_ACTIVE_W: u64 = 1_000_000; // 1M
        const PRE_DROP_W: u64 = 100_000_000; // 100M
        const CHALLENGER_W: u64 = 10_000_000; // 10M

        // Trace A (1-challenger hijack): 15 honest mining incumbents @ 1M, 5 offline/Byzantine
        // incumbents @ 100M pre-drop, 1 non-incumbent challenger @ 10M.
        // Under the old `!prev_addrs.contains(...)` filter, `median_challenger_weight` saw ONLY
        // `[10M]`, letting the 5 offline incumbents carry 10M each (50M / 75M = 66.7%) and letting
        // 1 colluding challenger + 4 Byzantine incumbents reach >= 2/3!
        let mut prev_a_members: Vec<QuorumMember> =
            (1..=15u16).map(|i| make_member(i, PRE_DROP_W)).collect();
        prev_a_members.extend((16..=20u16).map(|i| make_member(i, PRE_DROP_W)));
        let prev_a = QuorumCommittee::new(EpochId(400), prev_a_members);
        let offline_a_addrs: BTreeSet<Address> = (16..=20u16)
            .map(|i| make_member(i, PRE_DROP_W).address)
            .collect();
        let challenger_a = make_member(500, CHALLENGER_W);
        let mut active_a: Vec<QuorumMember> = (1..=15u16)
            .map(|i| make_member(i, HONEST_ACTIVE_W))
            .collect();
        active_a.push(challenger_a.clone());

        let mut observed_all_five_retained = false;
        for trial in 0..40u8 {
            let elected = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
                EpochId(401 + u64::from(trial)),
                active_a.clone(),
                &Hash32([0x30 + trial; 32]),
                CAP,
                Some(&prev_a),
                None,
                None,
            );
            let total_w = u128::from(elected.total_weight());
            let mut offline_weights: Vec<u128> = Vec::new();
            let mut active_total: u128 = 0;
            let mut challenger_elected_w: u128 = 0;
            for m in elected.members() {
                // Single-entity `< 1/3` cap must hold strictly for every member (n >= 4).
                assert!(
                    u128::from(m.weight) * 3 < total_w,
                    "single-entity cap violated: w={} total={total_w}",
                    m.weight
                );
                if offline_a_addrs.contains(&m.address) {
                    assert!(
                        m.weight <= HONEST_ACTIVE_W,
                        "RA3-H1 Trace A: offline incumbent weight {} must be <= 1M median_all_active, not 10M challenger outlier",
                        m.weight
                    );
                    offline_weights.push(u128::from(m.weight));
                } else {
                    active_total += u128::from(m.weight);
                    if m.address == challenger_a.address {
                        challenger_elected_w = u128::from(m.weight);
                    }
                }
            }
            if offline_weights.len() == 5 {
                observed_all_five_retained = true;
            }
            let offline_total: u128 = offline_weights.iter().sum();
            assert!(
                offline_total * 3 < total_w,
                "RA3-H1 Trace A (trial {trial}): offline incumbents ({offline_total}) must hold < 1/3 of {total_w}"
            );
            assert!(
                active_total >= elected.quorum_threshold_u128(),
                "RA3-H1 Trace A (trial {trial}): active miners ({active_total}) must reach >= 2W/3 + 1 quorum ({})",
                elected.quorum_threshold_u128()
            );
            // Even 1 colluding challenger + 4 (or all retained) Byzantine incumbents MUST stay < 2/3!
            offline_weights.sort_unstable_by(|a, b| b.cmp(a));
            let top4_byz_plus_challenger: u128 =
                challenger_elected_w + offline_weights.iter().take(4).sum::<u128>();
            assert!(
                top4_byz_plus_challenger < elected.quorum_threshold_u128(),
                "RA3-H1 Trace A (trial {trial}): 1 colluding challenger + 4 Byzantine incumbents ({top4_byz_plus_challenger}) must stay < 2/3 quorum ({})",
                elected.quorum_threshold_u128()
            );
            let all_byz_plus_challenger = challenger_elected_w + offline_total;
            assert!(
                all_byz_plus_challenger < elected.quorum_threshold_u128(),
                "RA3-H1 Trace A (trial {trial}): 1 colluding challenger + all retained Byzantine incumbents ({all_byz_plus_challenger}) must stay < 2/3 quorum ({})",
                elected.quorum_threshold_u128()
            );
        }
        assert!(
            observed_all_five_retained,
            "Trace A trials should cover worst-case retention of all 5 offline incumbents"
        );

        // Trace B (skewed distribution): 6 offline incumbents (6/21 = 28.6% < 1/3) @ 100M pre-drop
        // + 15 active challengers (7 @ 100, 8 @ 1_000).
        // Median is 1_000, but mean is floor(8_700 / 15) = 580! Under median-only capping, 6
        // offline incumbents carried 6_000 / 14_700 = 40.8% > 1/3 and stalled finality.
        let offline_b = QuorumCommittee::new(
            EpochId(500),
            (1..=6u16).map(|i| make_member(i, PRE_DROP_W)).collect(),
        );
        let offline_b_addrs: BTreeSet<Address> =
            offline_b.members().iter().map(|m| m.address).collect();
        let mut active_b: Vec<QuorumMember> = (100..107u16).map(|i| make_member(i, 100)).collect();
        active_b.extend((107..115u16).map(|i| make_member(i, 1_000)));
        assert_eq!(active_b.len(), 15);

        let elected_b = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(501),
            active_b,
            &Hash32([0x61; 32]),
            CAP,
            Some(&offline_b),
            None,
            None,
        );
        assert_eq!(elected_b.members().len(), CAP);
        let mut offline_b_w: u128 = 0;
        let mut active_b_w: u128 = 0;
        for m in elected_b.members() {
            if offline_b_addrs.contains(&m.address) {
                assert!(
                    m.weight <= 580,
                    "RA3-H1 Trace B: offline incumbent weight {} must be clamped to <= mean 580",
                    m.weight
                );
                offline_b_w += u128::from(m.weight);
            } else {
                active_b_w += u128::from(m.weight);
            }
        }
        let total_b_w = u128::from(elected_b.total_weight());
        assert_eq!(offline_b_w, 6 * 580);
        assert_eq!(active_b_w, 7 * 100 + 8 * 1_000);
        assert!(
            offline_b_w * 3 < total_b_w,
            "RA3-H1 Trace B: 6 offline incumbents ({offline_b_w}) must hold < 1/3 of {total_b_w}"
        );
        assert!(
            active_b_w >= elected_b.quorum_threshold_u128(),
            "RA3-H1 Trace B: 15 skewed active miners ({active_b_w}) must reach >= 2W/3 + 1 quorum ({})",
            elected_b.quorum_threshold_u128()
        );

        // Trace C (skewed + single active whale reduced by `cap_single_entity_weights`):
        // 6 offline incumbents @ 100M + 15 active challengers (7 @ 100, 7 @ 1_000, 1 whale @ 10M).
        // `mean_all_active` is huge (667k) and `median_all_active` is 1_000, so pre-cap offline
        // incumbents start at 1_000, then `cap_single_entity_weights` trims the whale AND the
        // post-selection active-mean clamp trims offline incumbents so BOTH `< 1/3` single-entity
        // cap AND `< 1/3` offline cohort cap hold simultaneously!
        let mut active_c: Vec<QuorumMember> = (200..207u16).map(|i| make_member(i, 100)).collect();
        active_c.extend((207..214u16).map(|i| make_member(i, 1_000)));
        active_c.push(make_member(214, 10_000_000));
        let elected_c = QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            EpochId(502),
            active_c,
            &Hash32([0x62; 32]),
            CAP,
            Some(&offline_b),
            None,
            None,
        );
        assert_eq!(elected_c.members().len(), CAP);
        let total_c_w = u128::from(elected_c.total_weight());
        let mut offline_c_w: u128 = 0;
        let mut active_c_w: u128 = 0;
        for m in elected_c.members() {
            assert!(
                u128::from(m.weight) * 3 < total_c_w,
                "RA3-H1 Trace C: single-entity < 1/3 cap violated for w={} total={total_c_w}",
                m.weight
            );
            if offline_b_addrs.contains(&m.address) {
                offline_c_w += u128::from(m.weight);
            } else {
                active_c_w += u128::from(m.weight);
            }
        }
        assert!(
            offline_c_w * 3 < total_c_w,
            "RA3-H1 Trace C: 6 offline incumbents ({offline_c_w}) must stay strictly < 1/3 of {total_c_w}"
        );
        assert!(
            active_c_w >= elected_c.quorum_threshold_u128(),
            "RA3-H1 Trace C: 15 active miners ({active_c_w}) must hold >= 2W/3 + 1 quorum ({})",
            elected_c.quorum_threshold_u128()
        );
    }
}
