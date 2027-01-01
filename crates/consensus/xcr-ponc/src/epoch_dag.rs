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

//! The epoch's share DAG and its settlement into rewards.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use xcr_crypto::HybridKeyBundle;
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, FeeSplit, Hash32, U256};

use crate::difficulty::digest_difficulty_q8;
use crate::forwarding_pay::{
    MAX_RELAY_RECEIPTS_PER_BUNDLE, SignedRelayReceipt, compute_receipt_root, score_relay_receipts,
};
use crate::payout_root::{PayoutMerkleRoot, reward_vesting_epoch};
use crate::share::{
    ComputeShare, DIFFICULTY_Q8_ONE_BIT, MAX_CPU_SHARES_PER_WORKER,
    MAX_EDGE_RELAY_PACKETS_PER_SHARE, MAX_SHARE_PARENTS, ShareError, WorkProof,
    compute_share_id_v3_ext, edge_relay_pow_digest, effective_edge_relay_pow_bits,
    effective_zk_min_zero_bits, effective_zk_min_zero_bits_for_tx_count, share_worker,
};
use crate::vm::{PoncVmConfig, execute_ponc_vm_128_with_release_digest};
use crate::zk_fold_vm::{
    CanonicalZkFoldVerifier, MAX_ZK_VERIFIED_TX_COUNT, ZkFoldBatchProof, ZkStateVerifier,
};
use crate::{INITIAL_EPOCH_EMISSION_BITS, TAIL_EPOCH_EMISSION_BITS};
use crate::{
    canonical_cpu_share_weight_at_q8_with_baseline, canonical_zk_share_weight,
    execute_zk_fold_vm_128, physical_share_work_u128,
};

/// Default bounded top-K capacity of [`EpochShareDag`]. When full, the weakest share within its
/// work-class eviction queue is evicted in `O(log K)` and moved to `retired_ids`.
pub const MAX_DAG_SHARES: usize = 2_048;

/// Basis-point share (`15%`) of `EpochShareDag::max_shares` reserved exclusively for weight-0
/// `WorkProof::EdgeRelay` shares when `allow_edge_relay` is enabled, guaranteeing relay
/// commitments are never starved or evicted by `CpuVm` / `RecursiveZkState` shares.
pub const EDGE_RELAY_DAG_QUOTA_BPS: usize = 1_500;

/// Hard basis-point ceiling (`30%`) on the fraction of `EpochShareDag::max_shares` that
/// `WorkProof::RecursiveZkState` shares may ever occupy (`[E-01]`).
pub const MAX_ZK_DAG_QUOTA_BPS: usize = 3_000;

/// Minimum basis-point fraction (`70%`) of `EpochShareDag::max_shares` strictly reserved for
/// memory-hard `WorkProof::CpuVm` shares (`[E-01]`).
pub const MIN_CPU_DAG_RESERVE_BPS: usize = 7_000;

/// Exact `floor(a * b / c)` for `c > 0` without intermediate `u128` overflow (saturates to
/// `u128::MAX` if the true quotient exceeds `u128::MAX`).
#[inline]
pub(crate) const fn mul_div_floor_u128(a: u128, b: u128, c: u128) -> u128 {
    U256::mul_div_floor_saturating(a, b, c)
}

/// Deterministic epoch payout summary produced directly at Layer 1 without mining pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSettlement {
    pub epoch: EpochId,
    /// Epoch at which rewards from this settlement vest and become claimable (`C-03`).
    pub vesting_epoch: EpochId,
    pub minted_emission: Amount,
    pub worker_fee_pool: Amount,
    pub endurance_drip: Amount,
    pub endurance_deposited: Amount,
    pub burned_fees: Amount,
    pub payouts: Vec<(Address, Amount, u64)>, // (worker, XCR earned, verified weight)
}

impl EpochSettlement {
    /// Builds the canonical pull-claimable [`PayoutMerkleRoot`] committing to all `payouts` in
    /// this settlement together with [`Self::vesting_epoch`].
    pub fn payout_merkle_root(&self) -> PayoutMerkleRoot {
        let pairs: Vec<(Address, Amount)> =
            self.payouts.iter().map(|&(a, amt, _)| (a, amt)).collect();
        PayoutMerkleRoot::from_payouts_with_vesting(self.vesting_epoch, &pairs)
    }
}

/// Epoch settlement together with the separate forwarding-pool payout breakdown.
/// Keeps [`EpochSettlement`] fields unchanged while exposing exact per-relay payouts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardingSettlement {
    pub settlement: EpochSettlement,
    pub work_pool_paid: Amount,
    pub forwarding_pool_paid: Amount,
    pub relay_payouts: BTreeMap<Address, Amount>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct WorkerShareIndex {
    total_weight: u64,
    cpu_and_relay_weight: u64,
    zk_weight: u64,
    cpu_indices: Vec<usize>,
    zk_indices: Vec<usize>,
    relay_indices: Vec<usize>,
}

impl WorkerShareIndex {
    #[inline]
    fn recompute_total_weight(&mut self, shares: &[ComputeShare]) {
        // PoNC compute weight strictly excludes `EdgeRelay` shares so relay receipts
        // never inflate PoNC work-pool shares or quorum committee election weight.
        let mut cpu = 0u64;
        for &idx in &self.cpu_indices {
            cpu = cpu.saturating_add(shares[idx].verified_weight);
        }
        let mut zk = 0u64;
        for &idx in &self.zk_indices {
            zk = zk.saturating_add(shares[idx].verified_weight);
        }
        self.cpu_and_relay_weight = cpu;
        self.zk_weight = zk;
        self.total_weight = cpu.saturating_add(zk);
    }
}

#[derive(Clone, Debug, Default)]
struct BeneficiaryShareSlots {
    cpu_indices: Vec<usize>,
    zk_indices: Vec<usize>,
}

/// Protocol-native Share-DAG tracking the top-K valid participant shares within a single epoch.
#[derive(Clone)]
pub struct EpochShareDag {
    pub epoch: EpochId,
    pub epoch_seed: Hash32,
    pub min_cpu_zero_bits: u32,
    /// Fractional `Q8.8` difficulty floor (`min_cpu_zero_bits * 256` unless scaled dynamically).
    pub min_difficulty_q8: u32,
    /// Undecayed epoch baseline `Q8.8` difficulty used for `verified_weight` normalization (`C-4`).
    /// Never lowered by mid-epoch Dead-Man silence decay so pre-decay and post-decay shares retain
    /// one consistent weight scale.
    pub weight_base_q8: u32,
    /// Maximum basis-point share (`0..=10_000`) that `RecursiveZkState` proofs may claim of epoch
    /// settlement & committee weight when CPU shares are present (`10_000` = uncapped).
    pub max_zk_share_bps: u16,
    /// Bounded top-K active share capacity (defaults to [`MAX_DAG_SHARES`]).
    pub max_shares: usize,
    pub vm_config: PoncVmConfig,
    pub allow_recursive_zk: bool,
    pub allow_edge_relay: bool,
    /// Optional cryptographic verifier required to accept `RecursiveZkState` shares.
    /// Without one installed, `RecursiveZkState` shares are unconditionally rejected.
    zk_verifier: Option<Arc<dyn ZkStateVerifier>>,
    /// Tracks whether a caller explicitly installed or cleared `zk_verifier` via
    /// [`Self::with_zk_verifier`] / [`Self::set_zk_verifier`]. When `true`,
    /// [`Self::submit_verified_zk_share`] MUST honor the installed verifier and NEVER swap it out.
    custom_zk_verifier_installed: bool,
    /// Optional authoritative previous ledger state root that `batch_proof.prev_state_root` MUST
    /// match in [`Self::submit_verified_zk_share`].
    pub expected_prev_state_root: Option<Hash32>,
    /// Optional authoritative transaction batch root that `batch_proof.tx_batch_root` MUST match
    /// in [`Self::submit_verified_zk_share`].
    pub expected_tx_batch_root: Option<Hash32>,
    shares: Vec<ComputeShare>,
    /// Maps `share.id -> share_vec_index` for `O(log K)` lookup.
    id_index: BTreeMap<Hash32, usize>,
    /// Maps active `share.id -> child_ref_count` maintained incrementally in `O(log K)`.
    parent_refcounts: BTreeMap<Hash32, usize>,
    /// Share IDs evicted/upgraded out of active slots, kept valid as historical DAG parents
    /// (`validate_parents`) and rejected as duplicate re-submissions (FIFO-bounded at `16 * max_shares`).
    retired_ids: BTreeSet<Hash32>,
    retired_order: VecDeque<Hash32>,
    /// Deduplicates `(author, kind_tag, full_nonce_128)` so a single mined nonce cannot fill
    /// multiple slots (FIFO-bounded at `16 * max_shares`).
    seen_nonces: BTreeSet<(Address, u8, u128)>,
    seen_nonce_order: VecDeque<(Address, u8, u128)>,
    /// Maps `author -> WorkerShareIndex` in deterministic `Address` order for `O(log K)` upserts
    /// and `O(W)` settlement.
    worker_index: BTreeMap<Address, WorkerShareIndex>,
    /// Incrementally maintained total active share count per effective beneficiary
    /// (`reward.unwrap_or(author)`).
    beneficiary_counts: BTreeMap<Address, usize>,
    /// Incrementally maintained `(cpu, zk)` slot indices per effective beneficiary for `O(log K)`
    /// cap checks and weakest-slot lookup without scanning `self.shares`.
    beneficiary_slots: BTreeMap<Address, BeneficiaryShareSlots>,
    /// Min-ordered active `CpuVm` share index `(verified_weight, share_id)` for `O(log K)` top-K
    /// eviction strictly partitioned from `RecursiveZkState` and `EdgeRelay` slots (`[E-01]`).
    cpu_weight_order: BTreeSet<(u128, Hash32)>,
    /// Min-ordered active `RecursiveZkState` share index `(verified_weight, share_id)` capped
    /// strictly at [`Self::max_zk_dag_slots`] so ZK shares can NEVER evict `CpuVm` shares (`[E-01]`).
    zk_weight_order: BTreeSet<(u128, Hash32)>,
    /// Min-ordered active `EdgeRelay` share index `(is_bundle_verified, relayed_packets, share_id)`
    /// bounded to the dedicated `EdgeRelay` slot quota (`reserved_edge_relay_slots`). Verified
    /// receipt-bundle commitments (`true`) strictly outrank PoW-only commitments (`false`) (`C-07`).
    relay_order: BTreeSet<(bool, u32, Hash32)>,
    /// PoNC-eligible relay addresses (e.g. previous-epoch committee / CPU workers) authorized to
    /// submit PoW-authenticated `EdgeRelay` shares even before mining a current-epoch `CpuVm` share.
    eligible_edge_relays: BTreeSet<Address>,
    /// Cryptographically verified receipt-bundle commitments `(receipt_root, verified_packet_count)`
    /// registered per relay address (`C-07`).
    verified_relay_commitments: BTreeMap<Address, (Hash32, u32)>,
    /// Running sum of `verified_weight` across all active shares.
    total_verified_weight: u128,
    /// Running sum of un-normalized physical PoNC expected work across all active `CpuVm` shares
    /// (`[C-03]` fork-choice metric, immune to silence-decay difficulty re-normalization).
    total_physical_work: u128,
}

impl fmt::Debug for EpochShareDag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochShareDag")
            .field("epoch", &self.epoch)
            .field("epoch_seed", &self.epoch_seed)
            .field("min_cpu_zero_bits", &self.min_cpu_zero_bits)
            .field("min_difficulty_q8", &self.min_difficulty_q8)
            .field("weight_base_q8", &self.weight_base_q8)
            .field("max_zk_share_bps", &self.max_zk_share_bps)
            .field("max_shares", &self.max_shares)
            .field("vm_config", &self.vm_config)
            .field("allow_recursive_zk", &self.allow_recursive_zk)
            .field("allow_edge_relay", &self.allow_edge_relay)
            .field("has_zk_verifier", &self.zk_verifier.is_some())
            .field(
                "custom_zk_verifier_installed",
                &self.custom_zk_verifier_installed,
            )
            .field("expected_prev_state_root", &self.expected_prev_state_root)
            .field("expected_tx_batch_root", &self.expected_tx_batch_root)
            .field("shares_len", &self.shares.len())
            .field("cpu_shares_len", &self.cpu_weight_order.len())
            .field("zk_shares_len", &self.zk_weight_order.len())
            .field("retired_len", &self.retired_ids.len())
            .field("total_verified_weight", &self.total_verified_weight)
            .field("total_physical_work", &self.total_physical_work)
            .finish()
    }
}

/// The weight of a share is the one its work digest gives. A copy that claims less is not
/// that share: the id does not cover the weight, so the first copy a node stores would
/// otherwise be the one that is paid.
fn require_exact_weight(claimed: u64, canonical: u64) -> Result<(), ShareError> {
    if claimed == canonical && claimed != 0 {
        Ok(())
    } else {
        Err(ShareError::InvalidWeight {
            claimed,
            max_allowed: canonical,
        })
    }
}

impl EpochShareDag {
    pub fn new(
        epoch: EpochId,
        epoch_seed: Hash32,
        min_cpu_zero_bits: u32,
        vm_config: PoncVmConfig,
    ) -> Self {
        let base_q8 = min_cpu_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT);
        Self {
            epoch,
            epoch_seed,
            min_cpu_zero_bits,
            min_difficulty_q8: base_q8,
            weight_base_q8: base_q8,
            max_zk_share_bps: 10_000,
            max_shares: MAX_DAG_SHARES,
            vm_config,
            allow_recursive_zk: false,
            allow_edge_relay: false,
            zk_verifier: Some(Arc::new(CanonicalZkFoldVerifier::new())),
            custom_zk_verifier_installed: false,
            expected_prev_state_root: None,
            expected_tx_batch_root: None,
            shares: Vec::new(),
            id_index: BTreeMap::new(),
            parent_refcounts: BTreeMap::new(),
            retired_ids: BTreeSet::new(),
            retired_order: VecDeque::new(),
            seen_nonces: BTreeSet::new(),
            seen_nonce_order: VecDeque::new(),
            worker_index: BTreeMap::new(),
            beneficiary_counts: BTreeMap::new(),
            beneficiary_slots: BTreeMap::new(),
            cpu_weight_order: BTreeSet::new(),
            zk_weight_order: BTreeSet::new(),
            relay_order: BTreeSet::new(),
            eligible_edge_relays: BTreeSet::new(),
            verified_relay_commitments: BTreeMap::new(),
            total_verified_weight: 0,
            total_physical_work: 0,
        }
    }

    /// Configures whether `RecursiveZkState` work proofs are accepted in this epoch.
    /// [`Self::new`] installs [`CanonicalZkFoldVerifier`] by default; callers may replace it via
    /// [`Self::with_zk_verifier`] or clear it via [`Self::set_zk_verifier`].
    pub const fn with_recursive_zk(mut self, allow_recursive_zk: bool) -> Self {
        self.allow_recursive_zk = allow_recursive_zk;
        self
    }

    /// Dedicated slot quota (~15% of `max_shares`) reserved for weight-0 `EdgeRelay` shares when
    /// `allow_edge_relay` is enabled. Returns `0` when `allow_edge_relay` is `false` or
    /// `max_shares < 2`.
    #[inline]
    pub const fn reserved_edge_relay_slots(&self) -> usize {
        if !self.allow_edge_relay || self.max_shares < 2 {
            return 0;
        }
        let raw = self.max_shares.saturating_mul(EDGE_RELAY_DAG_QUOTA_BPS) / 10_000;
        let min_one = if raw == 0 { 1 } else { raw };
        let half = self.max_shares / 2;
        if min_one > half { half } else { min_one }
    }

    /// Effective minimum leading-zero bits required for `RecursiveZkState` proofs in this epoch,
    /// scaled dynamically with `self.min_difficulty_q8`.
    #[inline]
    pub const fn effective_zk_min_zero_bits(&self) -> u32 {
        effective_zk_min_zero_bits(self.min_difficulty_q8)
    }

    /// Effective minimum leading-zero bits required for `RecursiveZkState` proofs claiming
    /// `verified_tx_count` transactions in this epoch, combining `min_difficulty_q8` scaling with
    /// tx-count work scaling.
    #[inline]
    pub const fn effective_zk_min_zero_bits_for_tx_count(&self, verified_tx_count: u32) -> u32 {
        effective_zk_min_zero_bits_for_tx_count(self.min_difficulty_q8, verified_tx_count)
    }

    /// Pins the authoritative `expected_prev_state_root` that [`Self::submit_verified_zk_share`]
    /// requires every submitted [`ZkFoldBatchProof`] to match.
    pub const fn with_expected_prev_state_root(mut self, root: Hash32) -> Self {
        self.expected_prev_state_root = Some(root);
        self
    }

    /// Pins the authoritative `expected_tx_batch_root` that [`Self::submit_verified_zk_share`]
    /// requires every submitted [`ZkFoldBatchProof`] to match.
    pub const fn with_expected_tx_batch_root(mut self, root: Hash32) -> Self {
        self.expected_tx_batch_root = Some(root);
        self
    }

    /// Updates or clears the pinned `expected_prev_state_root` for
    /// [`Self::submit_verified_zk_share`].
    pub fn set_expected_prev_state_root(&mut self, root: Option<Hash32>) {
        self.expected_prev_state_root = root;
    }

    /// Updates or clears the pinned `expected_tx_batch_root` for
    /// [`Self::submit_verified_zk_share`].
    pub fn set_expected_tx_batch_root(&mut self, root: Option<Hash32>) {
        self.expected_tx_batch_root = root;
    }

    /// Effective minimum anti-spam PoW leading-zero bits required for non-bundle-verified
    /// `EdgeRelay` shares in this epoch (`C-07`).
    #[inline]
    pub const fn effective_edge_relay_pow_bits(&self) -> u32 {
        effective_edge_relay_pow_bits(self.min_difficulty_q8)
    }

    /// Pre-registers PoNC-eligible relay addresses (for example previous-epoch committee members or
    /// PoNC workers) permitted to submit PoW-authenticated `EdgeRelay` shares (`C-07`).
    pub fn with_eligible_edge_relays(mut self, relays: impl IntoIterator<Item = Address>) -> Self {
        self.eligible_edge_relays.extend(relays);
        self
    }

    /// Adds a PoNC-eligible relay address authorized to submit PoW-authenticated `EdgeRelay` shares.
    pub fn add_eligible_edge_relay(&mut self, relay: Address) {
        self.eligible_edge_relays.insert(relay);
    }

    /// Registers a cryptographically verified receipt-bundle commitment for `relay`, allowing a
    /// matching `WorkProof::EdgeRelay { relayed_packets, receipt_root }` share to enter the
    /// verified tier of `relay_order` (`C-07`).
    pub fn register_verified_relay_bundle(
        &mut self,
        relay: Address,
        receipt_root: Hash32,
        verified_packets: u32,
    ) -> bool {
        if receipt_root == Hash32::ZERO
            || verified_packets == 0
            || verified_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
        {
            return false;
        }
        self.verified_relay_commitments
            .insert(relay, (receipt_root, verified_packets));
        true
    }

    /// Verifies a signed receipt bundle cryptographically against `eligible_cpu_receivers`,
    /// binds its canonical [`compute_receipt_root`] to `share`, and submits `share` into the
    /// verified tier of `EpochShareDag` (`C-07`).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_verified_edge_relay_share(
        &mut self,
        share: ComputeShare,
        chain: &ChainDomain,
        receipts: &[SignedRelayReceipt],
        eligible_cpu_receivers: &BTreeMap<Address, HybridKeyBundle>,
        pair_cap: u64,
        min_distinct_peers: usize,
    ) -> Result<(), ShareError> {
        let WorkProof::EdgeRelay {
            relayed_packets,
            receipt_root,
        } = share.work
        else {
            return Err(ShareError::EdgeRelayDisabled);
        };
        if !self.allow_edge_relay {
            return crate::refuse_edge_relay();
        }
        if receipts.is_empty()
            || receipts.len() > MAX_RELAY_RECEIPTS_PER_BUNDLE
            || relayed_packets == 0
            || relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
            || receipt_root == Hash32::ZERO
        {
            return Err(ShareError::InvalidDigest);
        }
        let expected_root = compute_receipt_root(self.epoch, share.author, receipts);
        if expected_root != receipt_root {
            return Err(ShareError::UnauthenticatedEdgeRelay);
        }
        let scores = score_relay_receipts(
            chain,
            self.epoch,
            receipts,
            eligible_cpu_receivers,
            pair_cap,
            min_distinct_peers,
        );
        let credit = scores.get(&share.author).copied().unwrap_or(0);
        if credit == 0 || u128::from(relayed_packets) > credit {
            return Err(ShareError::UnauthenticatedEdgeRelay);
        }
        let author = share.author;
        // DA-P3-6: Reject non-improving verified relay shares BEFORE overwriting
        // `verified_relay_commitments`, otherwise a weaker verified share would strip the
        // incumbent share's `verified = true` flag inside `submit_share` and evict it.
        if let Some(existing_idx) = self
            .worker_index
            .get(&author)
            .and_then(|w| w.relay_indices.first().copied())
        {
            let existing = &self.shares[existing_idx];
            let old_rank = match existing.work {
                WorkProof::EdgeRelay {
                    relayed_packets: old_pkts,
                    receipt_root: old_root,
                } => (
                    self.is_verified_relay_commitment(&existing.author, &old_root, old_pkts),
                    old_pkts,
                    existing.id,
                ),
                _ => (false, 0, existing.id),
            };
            if old_rank >= (true, relayed_packets, share.id) {
                return Err(ShareError::DagFull {
                    min_weight: 0,
                    claimed: 0,
                });
            }
        }
        let prev_commitment = self.verified_relay_commitments.get(&author).copied();
        self.register_verified_relay_bundle(author, receipt_root, relayed_packets);
        let res = self.submit_share(share);
        if res.is_err() {
            match prev_commitment {
                Some(prev) => {
                    self.verified_relay_commitments.insert(author, prev);
                }
                None => {
                    self.verified_relay_commitments.remove(&author);
                }
            }
        }
        res
    }

    /// Verifies a full cryptographic [`ZkFoldBatchProof`] and submits the matching
    /// `WorkProof::RecursiveZkState` share into this DAG (`C-01`).
    ///
    /// Enforces exact `epoch`, `epoch_seed`, optional `expected_prev_state_root` /
    /// `expected_tx_batch_root`, tx-count-scaled difficulty, and NEVER bypasses an explicitly
    /// installed custom [`ZkStateVerifier`]. On the default fail-closed verifier path, verifies
    /// the Suite-`0x02` DEEP-ALI/FRI STARK exactly ONCE without double verification inside
    /// [`Self::submit_share`].
    pub fn submit_verified_zk_share(
        &mut self,
        share: ComputeShare,
        batch_proof: &ZkFoldBatchProof,
    ) -> Result<(), ShareError> {
        if !self.allow_recursive_zk || self.zk_verifier.is_none() {
            return Err(ShareError::RecursiveZkDisabled);
        }
        let WorkProof::RecursiveZkState {
            verified_tx_count,
            zk_nonce,
            state_root,
            proof_digest,
        } = share.work
        else {
            return Err(ShareError::InvalidZkProof);
        };
        let worker = share_worker(&share.author, share.reward.as_ref());
        let required_zk_bits = self.effective_zk_min_zero_bits_for_tx_count(verified_tx_count);
        if worker == Address::ZERO
            || batch_proof.worker != worker
            || batch_proof.signal_bits != share.signal_bits
            || batch_proof.release_digest != share.release_digest
            || batch_proof.epoch != self.epoch
            || batch_proof.epoch_seed != self.epoch_seed
            || batch_proof.epoch_seed == Hash32::ZERO
            || batch_proof.prev_state_root == Hash32::ZERO
            || batch_proof.tx_batch_root == Hash32::ZERO
            || batch_proof.new_state_root != state_root
            || batch_proof.verified_tx_count != verified_tx_count
            || verified_tx_count == 0
            || verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT
            || proof_digest.leading_zeros() < required_zk_bits
        {
            return Err(ShareError::InvalidZkProof);
        }
        if let Some(expected_prev) = self.expected_prev_state_root
            && (expected_prev == Hash32::ZERO || batch_proof.prev_state_root != expected_prev)
        {
            return Err(ShareError::InvalidZkProof);
        }
        if let Some(expected_tx_root) = self.expected_tx_batch_root
            && (expected_tx_root == Hash32::ZERO || batch_proof.tx_batch_root != expected_tx_root)
        {
            return Err(ShareError::InvalidZkProof);
        }
        // Fail fast on invalid header, duplicate, bad weight, or forged zk_nonce BEFORE running
        // Suite-0x02 FRI verification.
        self.precheck_share_header(&share)?;
        let zk_nonce_128 = ((share.extra_nonce as u128) << 64) | u128::from(zk_nonce);
        let expected_digest = execute_zk_fold_vm_128(
            self.epoch,
            &self.epoch_seed,
            &worker,
            &state_root,
            verified_tx_count,
            zk_nonce_128,
            share.signal_bits,
            share.release_digest.as_ref(),
        );
        if expected_digest != proof_digest {
            return Err(ShareError::InvalidDigest);
        }
        // Cryptographically verify the worker-bound Suite-0x02 DEEP-ALI/FRI STARK ONCE.
        if !batch_proof.verify() {
            return Err(ShareError::InvalidZkProof);
        }
        // Respect any caller-installed custom verifier (e.g. RejectAllZkStateVerifier or an
        // explicitly pinned CanonicalZkFoldVerifier) without ever swapping it out.
        if self.custom_zk_verifier_installed {
            return self.submit_share(share);
        }
        // Default fail-closed CanonicalZkFoldVerifier path: bind the already-verified share-bound
        // transition commitment cleanly without re-running Suite-0x02 FRI verification inside
        // `submit_share` (`HI-05`, `RA2-HIGH-02`).
        let transcript = batch_proof.transcript_digest();
        let bound = CanonicalZkFoldVerifier::with_verified_transition_bound(
            batch_proof.epoch,
            worker,
            batch_proof.signal_bits,
            batch_proof.release_digest,
            batch_proof.prev_state_root,
            batch_proof.new_state_root,
            batch_proof.verified_tx_count,
            batch_proof.epoch_seed,
            transcript,
        );
        if bound.verified_proof_commitment.is_none() {
            return Err(ShareError::InvalidZkProof);
        }
        let prev = self.zk_verifier.replace(Arc::new(bound));
        let res = self.submit_share(share);
        self.zk_verifier = prev;
        res
    }

    #[inline]
    fn is_verified_relay_commitment(
        &self,
        author: &Address,
        receipt_root: &Hash32,
        relayed_packets: u32,
    ) -> bool {
        self.verified_relay_commitments
            .get(author)
            .is_some_and(|&(root, pkts)| root == *receipt_root && pkts == relayed_packets)
    }

    fn check_edge_relay_auth(
        &self,
        share: &ComputeShare,
        relayed_packets: u32,
        receipt_root: &Hash32,
    ) -> Result<bool, ShareError> {
        if relayed_packets == 0
            || relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
            || *receipt_root == Hash32::ZERO
        {
            return Err(ShareError::InvalidDigest);
        }
        if self.is_verified_relay_commitment(&share.author, receipt_root, relayed_packets) {
            return Ok(true);
        }
        let author_has_cpu = self
            .worker_index
            .get(&share.author)
            .is_some_and(|w| !w.cpu_indices.is_empty());
        if !author_has_cpu && !self.eligible_edge_relays.contains(&share.author) {
            return Err(ShareError::UnauthenticatedEdgeRelay);
        }
        if share.vrf_anchor == [0u8; 32] {
            return Err(ShareError::UnauthenticatedEdgeRelay);
        }
        let pow_digest = edge_relay_pow_digest(
            self.epoch,
            &self.epoch_seed,
            &share.author,
            receipt_root,
            relayed_packets,
            &share.vrf_anchor,
        );
        let required_pow = self.effective_edge_relay_pow_bits();
        let actual_pow = pow_digest.leading_zeros();
        if actual_pow < required_pow {
            return Err(ShareError::InsufficientDifficulty {
                required_zeros: required_pow,
                actual_zeros: actual_pow,
            });
        }
        Ok(false)
    }

    /// Installs a cryptographic [`ZkStateVerifier`] used to validate `RecursiveZkState` shares.
    pub fn with_zk_verifier(mut self, verifier: Arc<dyn ZkStateVerifier>) -> Self {
        self.zk_verifier = Some(verifier);
        self.custom_zk_verifier_installed = true;
        self
    }

    /// Replaces or clears the installed [`ZkStateVerifier`].
    pub fn set_zk_verifier(&mut self, verifier: Option<Arc<dyn ZkStateVerifier>>) {
        self.zk_verifier = verifier;
        self.custom_zk_verifier_installed = true;
    }

    /// Returns `true` iff a [`ZkStateVerifier`] is currently installed.
    #[inline]
    pub fn has_zk_verifier(&self) -> bool {
        self.zk_verifier.is_some()
    }

    /// Configures the bounded top-K active share capacity (clamped to at least `1`).
    pub const fn with_max_shares(mut self, max_shares: usize) -> Self {
        self.max_shares = if max_shares == 0 { 1 } else { max_shares };
        self
    }

    /// Minimum number of `EpochShareDag` slots (`>= 70%` of `max_shares`) strictly reserved for
    /// memory-hard `CpuVm` shares so `RecursiveZkState` or `EdgeRelay` floods can never crowd out
    /// honest laptop miners (`[E-01]`).
    #[inline]
    pub const fn reserved_cpu_dag_slots(&self) -> usize {
        self.max_shares
            .saturating_mul(MIN_CPU_DAG_RESERVE_BPS)
            .div_ceil(10_000)
    }

    /// Strict upper bound (`<= 30%` of `max_shares`, and never encroaching on
    /// [`Self::reserved_cpu_dag_slots`] or [`Self::reserved_edge_relay_slots`]) on the number of
    /// `RecursiveZkState` shares admitted into this Share-DAG (`[E-01]`).
    #[inline]
    pub const fn max_zk_dag_slots(&self) -> usize {
        if !self.allow_recursive_zk || self.max_zk_share_bps == 0 {
            return 0;
        }
        let eff_bps = if (self.max_zk_share_bps as usize) < MAX_ZK_DAG_QUOTA_BPS {
            self.max_zk_share_bps as usize
        } else {
            MAX_ZK_DAG_QUOTA_BPS
        };
        let by_bps = self.max_shares.saturating_mul(eff_bps) / 10_000;
        let available = self
            .max_shares
            .saturating_sub(self.reserved_cpu_dag_slots())
            .saturating_sub(self.reserved_edge_relay_slots());
        if by_bps < available {
            by_bps
        } else {
            available
        }
    }

    /// Number of currently active `WorkProof::CpuVm` shares in this DAG.
    #[inline]
    pub fn cpu_share_count(&self) -> usize {
        self.cpu_weight_order.len()
    }

    /// Number of currently active `WorkProof::RecursiveZkState` shares in this DAG.
    #[inline]
    pub fn zk_share_count(&self) -> usize {
        self.zk_weight_order.len()
    }

    /// Returns the sum of `verified_weight` across all currently active shares in this DAG.
    #[inline]
    pub const fn cumulative_work_u128(&self) -> u128 {
        self.total_verified_weight
    }

    /// Returns the sum of un-normalized physical PoNC expected work across all currently active
    /// `CpuVm` shares in this DAG (`[C-03]` fork-choice metric).
    #[inline]
    pub const fn cumulative_physical_work_u128(&self) -> u128 {
        self.total_physical_work
    }

    /// Returns `true` iff `id` was previously accepted and later retired (evicted/upgraded).
    #[inline]
    pub fn is_retired(&self, id: &Hash32) -> bool {
        self.retired_ids.contains(id)
    }

    /// Returns the number of currently active shares that reference `id` as a parent.
    #[inline]
    pub fn parent_refcount(&self, id: &Hash32) -> usize {
        self.parent_refcounts.get(id).copied().unwrap_or(0)
    }

    /// Configures whether `EdgeRelay` receipt-root shares are accepted into this epoch's Share-DAG.
    /// Defaults to [`crate::edge_relay_accepted`] (`false` at genesis).
    pub const fn with_edge_relay(mut self, allow_edge_relay: bool) -> Self {
        self.allow_edge_relay = allow_edge_relay;
        self
    }

    /// Configures the fractional `Q8.8` CPU share difficulty floor and undecayed weight baseline
    /// for this epoch.
    pub const fn with_min_difficulty_q8(mut self, min_difficulty_q8: u32) -> Self {
        self.min_difficulty_q8 = min_difficulty_q8;
        self.weight_base_q8 = min_difficulty_q8;
        self.min_cpu_zero_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
        self
    }

    /// Sets the undecayed epoch baseline `Q8.8` difficulty used for `verified_weight`
    /// normalization without altering the active admission floor `min_difficulty_q8` (`C-4`).
    pub const fn with_weight_base_q8(mut self, weight_base_q8: u32) -> Self {
        self.weight_base_q8 = weight_base_q8;
        self
    }

    /// Updates both the undecayed baseline `weight_base_q8` and active `min_difficulty_q8`
    /// when initializing a new epoch's bounded difficulty (`SR-16`, `C-4`).
    pub fn set_baseline_difficulty_q8(&mut self, baseline_q8: u32) {
        self.weight_base_q8 = baseline_q8;
        self.min_difficulty_q8 = baseline_q8;
        self.min_cpu_zero_bits = baseline_q8 / DIFFICULTY_Q8_ONE_BIT;
    }

    /// Updates the active `Q8.8` admission threshold in-place (used during Dead-Man silence decay)
    /// without lowering `weight_base_q8` so already-mined digests never shift weight (`C-4`).
    pub fn set_min_difficulty_q8(&mut self, min_difficulty_q8: u32) {
        self.min_difficulty_q8 = min_difficulty_q8;
        self.min_cpu_zero_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
    }

    /// Caps the maximum share (`0..=10_000` bps) of epoch settlement & committee weight that
    /// `RecursiveZkState` provers may claim whenever at least one CPU worker participates.
    pub const fn with_max_zk_share_bps(mut self, max_zk_share_bps: u16) -> Self {
        self.max_zk_share_bps = if max_zk_share_bps > 10_000 {
            10_000
        } else {
            max_zk_share_bps
        };
        self
    }

    #[inline]
    fn work_nonce_key(share: &ComputeShare) -> Option<(Address, u8, u128)> {
        match &share.work {
            WorkProof::CpuVm { nonce, .. } => Some((
                share.author,
                0,
                ((share.extra_nonce as u128) << 64) | u128::from(*nonce),
            )),
            WorkProof::RecursiveZkState { zk_nonce, .. } => Some((
                share.author,
                2,
                ((share.extra_nonce as u128) << 64) | u128::from(*zk_nonce),
            )),
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => None,
        }
    }

    /// Returns `true` iff `author` currently holds at least one active `WorkProof::EdgeRelay`
    /// commitment share in this Share-DAG (`DA-P3-5`).
    #[inline]
    pub fn has_active_edge_relay(&self, author: &Address) -> bool {
        self.worker_index
            .get(author)
            .is_some_and(|w| !w.relay_indices.is_empty())
    }

    pub fn shares(&self) -> &[ComputeShare] {
        &self.shares
    }

    /// Returns up to `max_tips` recent Share-DAG tips suitable as mining parents, filtering out
    /// `WorkProof::EdgeRelay` shares unless no non-relay tips exist (`DA-P3-1` Mode 1B).
    pub fn tip_ids(&self, max_tips: usize) -> Vec<Hash32> {
        let non_relay: Vec<Hash32> = self
            .shares
            .iter()
            .rev()
            .filter(|s| !matches!(s.work, WorkProof::EdgeRelay { .. }))
            .take(max_tips)
            .map(|s| s.id)
            .collect();
        if !non_relay.is_empty() {
            return non_relay;
        }
        self.shares
            .iter()
            .rev()
            .take(max_tips)
            .map(|s| s.id)
            .collect()
    }

    fn validate_parents(&self, parents: &[Hash32]) -> Result<(), ShareError> {
        if parents.len() > MAX_SHARE_PARENTS {
            return Err(ShareError::TooManyParents {
                count: parents.len(),
                max_allowed: MAX_SHARE_PARENTS,
            });
        }
        let mut seen = BTreeSet::new();
        for parent in parents {
            if !seen.insert(*parent) {
                return Err(ShareError::DuplicateParent(*parent));
            }
            if !self.id_index.contains_key(parent) && !self.retired_ids.contains(parent) {
                return Err(ShareError::UnknownParent(*parent));
            }
        }
        Ok(())
    }

    /// Fast ~150 ns header, parent, work-gate, `share.id`, difficulty, and weight pre-check that
    /// rejects low-difficulty or malformed spam before allocating or executing the `2 MiB` PoNC VM.
    pub fn precheck_share_header(&self, share: &ComputeShare) -> Result<(), ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Err(ShareError::DuplicateShare(share.id));
        }
        if let Some(nonce_key) = Self::work_nonce_key(share)
            && self.seen_nonces.contains(&nonce_key)
        {
            return Err(ShareError::DuplicateShare(share.id));
        }
        self.validate_parents(&share.parents)?;
        match &share.work {
            // Mining is for nodes: earn-only work, once mined by phones, is never accepted.
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::CpuVm { digest, .. } => {
                Self::check_share_id(share, digest)?;
                let diff_q8 = digest_difficulty_q8(digest);
                if diff_q8 < self.min_difficulty_q8 {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: self.min_difficulty_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT),
                        actual_zeros: digest.leading_zeros(),
                    });
                }
                let max_allowed = canonical_cpu_share_weight_at_q8_with_baseline(
                    digest,
                    self.min_difficulty_q8,
                    self.weight_base_q8,
                );
                require_exact_weight(share.verified_weight, max_allowed)?;
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                proof_digest,
                ..
            } => {
                if !self.allow_recursive_zk || self.zk_verifier.is_none() {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                if *verified_tx_count == 0 || *verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, proof_digest)?;
                let epoch_zk_bits = self.effective_zk_min_zero_bits();
                let required_zk_bits =
                    self.effective_zk_min_zero_bits_for_tx_count(*verified_tx_count);
                let zeros = proof_digest.leading_zeros();
                if zeros < required_zk_bits {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: required_zk_bits,
                        actual_zeros: zeros,
                    });
                }
                let max_allowed =
                    canonical_zk_share_weight(proof_digest, *verified_tx_count, epoch_zk_bits);
                require_exact_weight(share.verified_weight, max_allowed)?;
            }
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if *relayed_packets == 0
                    || *relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
                    || *receipt_root == Hash32::ZERO
                    || share.extra_nonce != 0
                {
                    return Err(ShareError::InvalidDigest);
                }
                if share.signal_bits != 0 || share.release_digest.is_some() {
                    return Err(ShareError::UnboundSignalBits);
                }
                if share.reward.is_some() {
                    return Err(ShareError::UnboundReward);
                }
                Self::check_share_id(share, receipt_root)?;
                if !self.allow_edge_relay {
                    return crate::refuse_edge_relay();
                }
                if share.verified_weight != 0 {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed: 0,
                    });
                }
                let _ = self.check_edge_relay_auth(share, *relayed_packets, receipt_root)?;
            }
        }
        Ok(())
    }

    fn validate_work(&self, share: &ComputeShare) -> Result<(), ShareError> {
        match &share.work {
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::CpuVm { nonce, digest } => {
                // Reject mismatched IDs, low-difficulty, and invalid-weight spam BEFORE executing
                // the 2 MiB PoNC VM (`M-9`, `C-4`):
                Self::check_share_id(share, digest)?;
                let diff_q8 = digest_difficulty_q8(digest);
                if diff_q8 < self.min_difficulty_q8 {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: self.min_difficulty_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT),
                        actual_zeros: digest.leading_zeros(),
                    });
                }
                let max_allowed = canonical_cpu_share_weight_at_q8_with_baseline(
                    digest,
                    self.min_difficulty_q8,
                    self.weight_base_q8,
                );
                require_exact_weight(share.verified_weight, max_allowed)?;
                let worker = share_worker(&share.author, share.reward.as_ref());
                let nonce_128 = ((share.extra_nonce as u128) << 64) | u128::from(*nonce);
                let expected = execute_ponc_vm_128_with_release_digest(
                    &self.epoch_seed,
                    &worker,
                    nonce_128,
                    share.signal_bits,
                    share.release_digest.as_ref(),
                    &self.vm_config,
                );
                if &expected != digest {
                    return Err(ShareError::InvalidDigest);
                }
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                zk_nonce,
                state_root,
                proof_digest,
            } => {
                if !self.allow_recursive_zk || self.zk_verifier.is_none() {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                if *verified_tx_count == 0 || *verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, proof_digest)?;
                let epoch_zk_bits = self.effective_zk_min_zero_bits();
                let required_zk_bits =
                    self.effective_zk_min_zero_bits_for_tx_count(*verified_tx_count);
                let zeros = proof_digest.leading_zeros();
                if zeros < required_zk_bits {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: required_zk_bits,
                        actual_zeros: zeros,
                    });
                }
                let max_allowed =
                    canonical_zk_share_weight(proof_digest, *verified_tx_count, epoch_zk_bits);
                require_exact_weight(share.verified_weight, max_allowed)?;
                let worker = share_worker(&share.author, share.reward.as_ref());
                let zk_nonce_128 = ((share.extra_nonce as u128) << 64) | u128::from(*zk_nonce);
                let expected = execute_zk_fold_vm_128(
                    self.epoch,
                    &self.epoch_seed,
                    &worker,
                    state_root,
                    *verified_tx_count,
                    zk_nonce_128,
                    share.signal_bits,
                    share.release_digest.as_ref(),
                );
                if &expected != proof_digest {
                    return Err(ShareError::InvalidDigest);
                }
                let Some(verifier) = &self.zk_verifier else {
                    return Err(ShareError::RecursiveZkDisabled);
                };
                if !verifier.verify_state_proof(
                    self.epoch,
                    &worker,
                    state_root,
                    *verified_tx_count,
                    share.signal_bits,
                    share.release_digest.as_ref(),
                    proof_digest,
                ) {
                    return Err(ShareError::InvalidZkProof);
                }
            }
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if *relayed_packets == 0
                    || *relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
                    || *receipt_root == Hash32::ZERO
                    || share.extra_nonce != 0
                {
                    return Err(ShareError::InvalidDigest);
                }
                // Relay work doesn't bind signal bits or release digests, so a relay share can't carry any.
                if share.signal_bits != 0 || share.release_digest.is_some() {
                    return Err(ShareError::UnboundSignalBits);
                }
                // Nor can it commit to a reward address.
                if share.reward.is_some() {
                    return Err(ShareError::UnboundReward);
                }
                Self::check_share_id(share, receipt_root)?;
                if !self.allow_edge_relay {
                    return crate::refuse_edge_relay();
                }
                if share.verified_weight != 0 {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed: 0,
                    });
                }
                let _ = self.check_edge_relay_auth(share, *relayed_packets, receipt_root)?;
            }
        }
        Ok(())
    }

    /// The share id must be the one its fields and work digest give, so ids (used for parents,
    /// duplicates and seal commitments) can't be swapped between shares or carry other bits.
    fn check_share_id(share: &ComputeShare, work_digest: &Hash32) -> Result<(), ShareError> {
        let expected = compute_share_id_v3_ext(
            share.epoch,
            &share.author,
            &share.parents,
            work_digest,
            share.signal_bits,
            &share.vrf_anchor,
            share.shard_id,
            share.extra_nonce,
            share.release_digest.as_ref(),
        );
        if share.id == expected {
            Ok(())
        } else {
            Err(ShareError::IdMismatch)
        }
    }

    #[inline]
    fn weakest_slot<'a>(&self, indices: impl IntoIterator<Item = &'a usize>) -> Option<usize> {
        indices
            .into_iter()
            .copied()
            .min_by_key(|&idx| (self.shares[idx].verified_weight, self.shares[idx].id))
    }

    #[inline]
    fn remove_from_beneficiary_index(
        &mut self,
        beneficiary: Address,
        work: &WorkProof,
        idx: usize,
    ) {
        if let Some(cnt) = self.beneficiary_counts.get_mut(&beneficiary) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.beneficiary_counts.remove(&beneficiary);
            }
        }
        let mut remove_entry = false;
        if let Some(slots) = self.beneficiary_slots.get_mut(&beneficiary) {
            match work {
                WorkProof::CpuVm { .. } => slots.cpu_indices.retain(|&i| i != idx),
                WorkProof::RecursiveZkState { .. } => slots.zk_indices.retain(|&i| i != idx),
                WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => {}
            }
            remove_entry = slots.cpu_indices.is_empty() && slots.zk_indices.is_empty();
        }
        if remove_entry {
            self.beneficiary_slots.remove(&beneficiary);
        }
    }

    #[inline]
    fn insert_into_beneficiary_index(
        &mut self,
        beneficiary: Address,
        work: &WorkProof,
        idx: usize,
    ) {
        *self.beneficiary_counts.entry(beneficiary).or_insert(0) += 1;
        match work {
            WorkProof::CpuVm { .. } => {
                self.beneficiary_slots
                    .entry(beneficiary)
                    .or_default()
                    .cpu_indices
                    .push(idx);
            }
            WorkProof::RecursiveZkState { .. } => {
                self.beneficiary_slots
                    .entry(beneficiary)
                    .or_default()
                    .zk_indices
                    .push(idx);
            }
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => {}
        }
    }

    #[inline]
    fn history_cap(&self) -> usize {
        self.max_shares.saturating_mul(16).max(1)
    }

    fn record_retired_id(&mut self, id: Hash32) {
        if self.retired_ids.insert(id) {
            self.retired_order.push_back(id);
            let cap = self.history_cap();
            while self.retired_order.len() > cap {
                if let Some(oldest) = self.retired_order.pop_front() {
                    self.retired_ids.remove(&oldest);
                }
            }
        }
    }

    fn record_seen_nonce(&mut self, key: (Address, u8, u128)) {
        if self.seen_nonces.insert(key) {
            self.seen_nonce_order.push_back(key);
            let cap = self.history_cap();
            while self.seen_nonce_order.len() > cap {
                if let Some(oldest) = self.seen_nonce_order.pop_front() {
                    self.seen_nonces.remove(&oldest);
                }
            }
        }
    }

    fn replace_share_at(&mut self, replace_idx: usize, new_share: ComputeShare) {
        let new_author = new_share.author;
        let new_beneficiary = new_share.reward.unwrap_or(new_author);
        let new_id = new_share.id;
        let new_weight_u128 = u128::from(new_share.verified_weight);
        let new_phys_work = physical_share_work_u128(&new_share, &self.vm_config);
        let new_is_cpu = matches!(new_share.work, WorkProof::CpuVm { .. });
        let new_is_zk = matches!(new_share.work, WorkProof::RecursiveZkState { .. });
        let new_is_relay = matches!(new_share.work, WorkProof::EdgeRelay { .. });
        let nonce_key = Self::work_nonce_key(&new_share);
        let old_share = core::mem::replace(&mut self.shares[replace_idx], new_share);
        let old_author = old_share.author;
        let old_beneficiary = old_share.reward.unwrap_or(old_author);
        let old_weight_u128 = u128::from(old_share.verified_weight);
        let old_phys_work = physical_share_work_u128(&old_share, &self.vm_config);

        self.id_index.remove(&old_share.id);
        self.parent_refcounts.remove(&old_share.id);
        self.record_retired_id(old_share.id);
        match old_share.work {
            WorkProof::EdgeRelay {
                relayed_packets, ..
            } => {
                self.relay_order
                    .remove(&(false, relayed_packets, old_share.id));
                self.relay_order
                    .remove(&(true, relayed_packets, old_share.id));
            }
            WorkProof::RecursiveZkState { .. } => {
                self.zk_weight_order
                    .remove(&(old_weight_u128, old_share.id));
            }
            WorkProof::CpuVm { .. } | WorkProof::EarnOnlyCpu { .. } => {
                self.cpu_weight_order
                    .remove(&(old_weight_u128, old_share.id));
            }
        }
        self.total_verified_weight = self.total_verified_weight.saturating_sub(old_weight_u128);
        self.total_physical_work = self.total_physical_work.saturating_sub(old_phys_work);

        for p in &old_share.parents {
            if let Some(rc) = self.parent_refcounts.get_mut(p) {
                *rc = rc.saturating_sub(1);
                if *rc == 0 {
                    self.parent_refcounts.remove(p);
                }
            }
        }
        self.remove_from_beneficiary_index(old_beneficiary, &old_share.work, replace_idx);

        let mut remove_old_worker = false;
        if let Some(old_entry) = self.worker_index.get_mut(&old_author) {
            match old_share.work {
                WorkProof::CpuVm { .. } => old_entry.cpu_indices.retain(|&i| i != replace_idx),
                WorkProof::RecursiveZkState { .. } => {
                    old_entry.zk_indices.retain(|&i| i != replace_idx);
                }
                WorkProof::EdgeRelay { .. } => {
                    old_entry.relay_indices.retain(|&i| i != replace_idx);
                }
                WorkProof::EarnOnlyCpu { .. } => {}
            }
            old_entry.recompute_total_weight(&self.shares);
            remove_old_worker = old_entry.cpu_indices.is_empty()
                && old_entry.zk_indices.is_empty()
                && old_entry.relay_indices.is_empty();
        }
        if remove_old_worker {
            self.worker_index.remove(&old_author);
        }

        self.id_index.insert(new_id, replace_idx);
        if let Some(key) = nonce_key {
            self.record_seen_nonce(key);
        }
        for p in &self.shares[replace_idx].parents {
            if self.id_index.contains_key(p) {
                *self.parent_refcounts.entry(*p).or_insert(0) += 1;
            }
        }
        match self.shares[replace_idx].work {
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                let verified =
                    self.is_verified_relay_commitment(&new_author, &receipt_root, relayed_packets);
                self.relay_order.insert((verified, relayed_packets, new_id));
            }
            WorkProof::RecursiveZkState { .. } => {
                self.zk_weight_order.insert((new_weight_u128, new_id));
            }
            WorkProof::CpuVm { .. } | WorkProof::EarnOnlyCpu { .. } => {
                self.cpu_weight_order.insert((new_weight_u128, new_id));
            }
        }
        self.total_verified_weight = self.total_verified_weight.saturating_add(new_weight_u128);
        self.total_physical_work = self.total_physical_work.saturating_add(new_phys_work);

        let new_work = self.shares[replace_idx].work.clone();
        self.insert_into_beneficiary_index(new_beneficiary, &new_work, replace_idx);

        let new_entry = self.worker_index.entry(new_author).or_default();
        if new_is_cpu {
            new_entry.cpu_indices.push(replace_idx);
        } else if new_is_zk {
            new_entry.zk_indices.push(replace_idx);
        } else if new_is_relay {
            new_entry.relay_indices.push(replace_idx);
        }
        new_entry.recompute_total_weight(&self.shares);
    }

    /// Validates PoNC proof + DAG parent links and inserts `share` into the Epoch Share-DAG.
    ///
    /// Admission & eviction slots are strictly partitioned by work class (`[E-01]`):
    /// - `CpuVm` shares have at least `70%` of `max_shares` strictly reserved
    ///   ([`Self::reserved_cpu_dag_slots`]) and can NEVER be evicted by `RecursiveZkState` shares.
    /// - `RecursiveZkState` shares are strictly capped at [`Self::max_zk_dag_slots`] (`<= 30%` of
    ///   `max_shares`), compete strictly inside `zk_weight_order`, and never touch `CpuVm` or
    ///   `EdgeRelay` slots.
    /// - When `allow_edge_relay` is enabled, `EdgeRelay` shares receive a dedicated ~15% slot quota
    ///   ([`Self::reserved_edge_relay_slots`]) and compete strictly within `relay_order` once full.
    pub fn submit_share(&mut self, share: ComputeShare) -> Result<(), ShareError> {
        self.precheck_share_header(&share)?;
        let evict_target_id: Option<Hash32> = match share.work {
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                let relay_cap = self.reserved_edge_relay_slots();
                if relay_cap == 0 {
                    return Err(ShareError::DagFull {
                        min_weight: 0,
                        claimed: share.verified_weight,
                    });
                }
                let new_verified = self.is_verified_relay_commitment(
                    &share.author,
                    &receipt_root,
                    relayed_packets,
                );
                let new_rank = (new_verified, relayed_packets, share.id);
                // Enforce at most 1 active `EdgeRelay` commitment per author even through
                // `submit_share` so a single author cannot flood the relay quota (`C-07`, `MED-08`).
                if let Some(existing_idx) = self
                    .worker_index
                    .get(&share.author)
                    .and_then(|w| w.relay_indices.first().copied())
                {
                    let existing = &self.shares[existing_idx];
                    let old_rank = match existing.work {
                        WorkProof::EdgeRelay {
                            relayed_packets: old_pkts,
                            receipt_root: old_root,
                        } => (
                            self.is_verified_relay_commitment(
                                &existing.author,
                                &old_root,
                                old_pkts,
                            ),
                            old_pkts,
                            existing.id,
                        ),
                        _ => (false, 0, existing.id),
                    };
                    if new_rank <= old_rank {
                        return Err(ShareError::DagFull {
                            min_weight: 0,
                            claimed: share.verified_weight,
                        });
                    }
                    Some(existing.id)
                } else if self.relay_order.len() >= relay_cap {
                    let Some(&(weak_verified, weak_pkts, weak_id)) = self.relay_order.first()
                    else {
                        return Err(ShareError::DagFull {
                            min_weight: 0,
                            claimed: share.verified_weight,
                        });
                    };
                    if new_rank <= (weak_verified, weak_pkts, weak_id) {
                        return Err(ShareError::DagFull {
                            min_weight: 0,
                            claimed: share.verified_weight,
                        });
                    }
                    Some(weak_id)
                } else if self.shares.len() >= self.max_shares {
                    // Reclaim a reserved relay slot without EVER reducing `CpuVm` below its
                    // reserved 70% floor (`[E-01]`, `C-07`).
                    let candidate = if self.cpu_weight_order.len() <= self.reserved_cpu_dag_slots()
                    {
                        self.zk_weight_order.first()
                    } else {
                        self.cpu_weight_order
                            .first()
                            .or_else(|| self.zk_weight_order.first())
                    };
                    let Some(&(_, weak_id)) = candidate else {
                        return Err(ShareError::DagFull {
                            min_weight: 0,
                            claimed: share.verified_weight,
                        });
                    };
                    Some(weak_id)
                } else {
                    None
                }
            }
            WorkProof::RecursiveZkState { .. } => {
                // [E-01] / [P-C09] Hard-partition ZK admission & eviction: strictly <=
                // max_zk_dag_slots() (<= 30% of max_shares). When below its quota and the DAG is
                // full, a ZK share may reclaim an UNRESERVED `CpuVm` slot strictly above
                // `reserved_cpu_dag_slots()` (>= 70% floor), so CPU floods never starve ZK while
                // ZK can NEVER reduce `CpuVm` below its reserved 70% floor or evict `EdgeRelay`.
                let zk_cap = self.max_zk_dag_slots();
                if zk_cap == 0 {
                    return Err(ShareError::DagFull {
                        min_weight: 0,
                        claimed: share.verified_weight,
                    });
                }
                if self.zk_weight_order.len() >= zk_cap {
                    let claimed_u128 = u128::from(share.verified_weight);
                    let Some(&(weak_w, weak_id)) = self.zk_weight_order.first() else {
                        return Err(ShareError::DagFull {
                            min_weight: 0,
                            claimed: share.verified_weight,
                        });
                    };
                    if (claimed_u128, share.id) <= (weak_w, weak_id) {
                        return Err(ShareError::DagFull {
                            min_weight: weak_w as u64,
                            claimed: share.verified_weight,
                        });
                    }
                    Some(weak_id)
                } else if self.shares.len() >= self.max_shares {
                    if self.cpu_weight_order.len() > self.reserved_cpu_dag_slots()
                        && let Some(&(_, weak_cpu_id)) = self.cpu_weight_order.first()
                    {
                        Some(weak_cpu_id)
                    } else if let Some(&(weak_w, weak_id)) = self.zk_weight_order.first() {
                        let claimed_u128 = u128::from(share.verified_weight);
                        if (claimed_u128, share.id) <= (weak_w, weak_id) {
                            return Err(ShareError::DagFull {
                                min_weight: weak_w as u64,
                                claimed: share.verified_weight,
                            });
                        }
                        Some(weak_id)
                    } else {
                        return Err(ShareError::DagFull {
                            min_weight: 0,
                            claimed: share.verified_weight,
                        });
                    }
                } else {
                    None
                }
            }
            WorkProof::CpuVm { .. } | WorkProof::EarnOnlyCpu { .. } => {
                if self.shares.len() >= self.max_shares {
                    if self.zk_weight_order.len() > self.max_zk_dag_slots()
                        && let Some(&(_, weak_zk_id)) = self.zk_weight_order.first()
                    {
                        Some(weak_zk_id)
                    } else {
                        let claimed_u128 = u128::from(share.verified_weight);
                        let Some(&(weak_w, weak_id)) = self.cpu_weight_order.first() else {
                            return Err(ShareError::DagFull {
                                min_weight: 0,
                                claimed: share.verified_weight,
                            });
                        };
                        if (claimed_u128, share.id) <= (weak_w, weak_id) {
                            return Err(ShareError::DagFull {
                                min_weight: weak_w as u64,
                                claimed: share.verified_weight,
                            });
                        }
                        Some(weak_id)
                    }
                } else {
                    None
                }
            }
        };
        self.validate_work(&share)?;

        if let Some(weak_id) = evict_target_id {
            let weak_idx = self.id_index[&weak_id];
            self.replace_share_at(weak_idx, share);
            return Ok(());
        }

        let nonce_key = Self::work_nonce_key(&share);
        let idx = self.shares.len();
        for p in &share.parents {
            if self.id_index.contains_key(p) {
                *self.parent_refcounts.entry(*p).or_insert(0) += 1;
            }
        }
        let weight_u128 = u128::from(share.verified_weight);
        let phys_work = physical_share_work_u128(&share, &self.vm_config);
        self.id_index.insert(share.id, idx);
        match share.work {
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                let verified = self.is_verified_relay_commitment(
                    &share.author,
                    &receipt_root,
                    relayed_packets,
                );
                self.relay_order
                    .insert((verified, relayed_packets, share.id));
            }
            WorkProof::RecursiveZkState { .. } => {
                self.zk_weight_order.insert((weight_u128, share.id));
            }
            WorkProof::CpuVm { .. } | WorkProof::EarnOnlyCpu { .. } => {
                self.cpu_weight_order.insert((weight_u128, share.id));
            }
        }
        self.total_verified_weight = self.total_verified_weight.saturating_add(weight_u128);
        self.total_physical_work = self.total_physical_work.saturating_add(phys_work);
        if let Some(key) = nonce_key {
            self.record_seen_nonce(key);
        }

        let author = share.author;
        let beneficiary = share.reward.unwrap_or(author);
        self.insert_into_beneficiary_index(beneficiary, &share.work, idx);

        let worker_entry = self.worker_index.entry(author).or_default();
        match &share.work {
            WorkProof::CpuVm { .. } => worker_entry.cpu_indices.push(idx),
            // Refused by `validate_work` above.
            WorkProof::EarnOnlyCpu { .. } => {}
            WorkProof::RecursiveZkState { .. } => worker_entry.zk_indices.push(idx),
            WorkProof::EdgeRelay { .. } => {
                // Bind the receipt-root share in the DAG without adding any PoNC compute weight.
                worker_entry.relay_indices.push(idx);
            }
        }
        self.shares.push(share);
        if let Some(entry) = self.worker_index.get_mut(&author) {
            entry.recompute_total_weight(&self.shares);
        }
        Ok(())
    }

    /// Validates `share` and retains up to `MAX_CPU_SHARES_PER_WORKER` highest-weight `CpuVm`
    /// shares per `author` and per effective `reward` beneficiary, evicting the weakest slot in
    /// `O(log K)` *even if referenced as a parent* (moving the evicted ID to `retired_ids` so
    /// historical parent links stay valid and attackers cannot pin victim slots with children).
    /// Returns `Ok(true)` if the Share-DAG was newly inserted or upgraded with higher compute weight.
    pub fn upsert_best_cpu_share(&mut self, share: ComputeShare) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let (kind_tag, nonce_128) = match &share.work {
            WorkProof::CpuVm { nonce, .. } => (
                0u8,
                ((share.extra_nonce as u128) << 64) | u128::from(*nonce),
            ),
            WorkProof::EarnOnlyCpu { .. } => return Err(ShareError::EarnOnlyRefused),
            WorkProof::RecursiveZkState { .. } => return self.upsert_best_zk_share(share),
            WorkProof::EdgeRelay { .. } => return self.upsert_best_edge_relay_share(share),
        };
        if self.id_index.contains_key(&share.id)
            || self.retired_ids.contains(&share.id)
            || self
                .seen_nonces
                .contains(&(share.author, kind_tag, nonce_128))
        {
            return Ok(false);
        }

        let beneficiary = share.reward.unwrap_or(share.author);
        let author_cpu_count = self
            .worker_index
            .get(&share.author)
            .map_or(0, |w| w.cpu_indices.len());
        let ben_cpu_count = self
            .beneficiary_slots
            .get(&beneficiary)
            .map_or(0, |b| b.cpu_indices.len());

        let replace_idx = match (
            author_cpu_count >= MAX_CPU_SHARES_PER_WORKER,
            ben_cpu_count >= MAX_CPU_SHARES_PER_WORKER,
        ) {
            (false, false) => {
                return match self.submit_share(share) {
                    Ok(()) => Ok(true),
                    Err(ShareError::DagFull { .. }) => Ok(false),
                    Err(e) => Err(e),
                };
            }
            (true, false) => {
                let slots = &self.worker_index[&share.author].cpu_indices;
                let Some(rep_idx) = self.weakest_slot(slots.iter()) else {
                    return Ok(false);
                };
                rep_idx
            }
            (false, true) => {
                // Beneficiary slots are full across authors (e.g. griefing shares naming
                // `reward = Some(victim)`). Evict the weakest CPU share sharing `beneficiary`
                // across all authors in O(log K) even if referenced as a parent.
                let slots = &self.beneficiary_slots[&beneficiary].cpu_indices;
                let Some(rep_idx) = self.weakest_slot(slots.iter()) else {
                    return Ok(false);
                };
                rep_idx
            }
            (true, true) => {
                // Both author and beneficiary are at capacity: replace the weakest CPU share
                // belonging to `share.author` that also credits `beneficiary` so neither cap
                // can be exceeded.
                let slots = &self.worker_index[&share.author].cpu_indices;
                let Some(rep_idx) = slots
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        self.shares[idx].reward.unwrap_or(self.shares[idx].author) == beneficiary
                    })
                    .min_by_key(|&idx| (self.shares[idx].verified_weight, self.shares[idx].id))
                else {
                    return Ok(false);
                };
                rep_idx
            }
        };

        if share.verified_weight <= self.shares[replace_idx].verified_weight {
            return Ok(false);
        }

        // Cryptographically validate the stronger candidate before replacing in-place:
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(replace_idx, share);
        Ok(true)
    }

    /// Retains at most 1 highest-weight `RecursiveZkState` share per `author` and per effective
    /// `reward` beneficiary in the current epoch, evicting the weakest slot in `O(log K)` even if
    /// referenced as a parent (moving the evicted ID to `retired_ids`).
    pub fn upsert_best_zk_share(&mut self, share: ComputeShare) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let zk_nonce_128 = match &share.work {
            WorkProof::RecursiveZkState { zk_nonce, .. } => {
                if !self.allow_recursive_zk || self.zk_verifier.is_none() {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                ((share.extra_nonce as u128) << 64) | u128::from(*zk_nonce)
            }
            _ => return Err(ShareError::EdgeRelayDisabled),
        };
        if self.id_index.contains_key(&share.id)
            || self.retired_ids.contains(&share.id)
            || self.seen_nonces.contains(&(share.author, 2, zk_nonce_128))
        {
            return Ok(false);
        }
        let beneficiary = share.reward.unwrap_or(share.author);
        let author_zk_idx = self
            .worker_index
            .get(&share.author)
            .and_then(|w| self.weakest_slot(w.zk_indices.iter()));
        let ben_zk_count = self
            .beneficiary_slots
            .get(&beneficiary)
            .map_or(0, |b| b.zk_indices.len());

        let idx = match (author_zk_idx, ben_zk_count >= 1) {
            (None, false) => {
                return match self.submit_share(share) {
                    Ok(()) => Ok(true),
                    Err(ShareError::DagFull { .. }) => Ok(false),
                    Err(e) => Err(e),
                };
            }
            (Some(author_idx), false) => author_idx,
            (None, true) => {
                let slots = &self.beneficiary_slots[&beneficiary].zk_indices;
                let Some(rep_idx) = self.weakest_slot(slots.iter()) else {
                    return Ok(false);
                };
                rep_idx
            }
            (Some(author_idx), true) => {
                let s = &self.shares[author_idx];
                if s.reward.unwrap_or(s.author) != beneficiary {
                    return Ok(false);
                }
                author_idx
            }
        };
        if share.verified_weight <= self.shares[idx].verified_weight {
            return Ok(false);
        }
        // Validate candidate before replacing in-place (preserving old ID in `retired_ids`):
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(idx, share);
        Ok(true)
    }

    /// Retains at most 1 highest-packet-count `EdgeRelay` commitment share per `author` in this
    /// epoch when `allow_edge_relay` is enabled, upgrading in-place even if referenced as a parent
    /// (moving the old ID to `retired_ids`). Never adds any PoNC compute or committee election
    /// weight.
    pub fn upsert_best_edge_relay_share(
        &mut self,
        share: ComputeShare,
    ) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let (relayed_packets, receipt_root) = match &share.work {
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if !self.allow_edge_relay {
                    crate::refuse_edge_relay()?;
                    unreachable!("refuse_edge_relay always errs while EdgeRelay is gated off");
                }
                (*relayed_packets, *receipt_root)
            }
            _ => return Err(ShareError::EdgeRelayDisabled),
        };
        if relayed_packets == 0
            || relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
            || receipt_root == Hash32::ZERO
        {
            return Err(ShareError::InvalidDigest);
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Ok(false);
        }
        let existing_idx = self
            .worker_index
            .get(&share.author)
            .and_then(|w| w.relay_indices.first().copied());
        let Some(idx) = existing_idx else {
            return match self.submit_share(share) {
                Ok(()) => Ok(true),
                Err(ShareError::DagFull { .. }) => Ok(false),
                Err(e) => Err(e),
            };
        };
        let (prev_verified, prev_packets) = match self.shares[idx].work {
            WorkProof::EdgeRelay {
                relayed_packets: prev_pkts,
                receipt_root: prev_root,
            } => (
                self.is_verified_relay_commitment(&self.shares[idx].author, &prev_root, prev_pkts),
                prev_pkts,
            ),
            _ => (false, 0),
        };
        let new_verified =
            self.is_verified_relay_commitment(&share.author, &receipt_root, relayed_packets);
        if (new_verified, relayed_packets) <= (prev_verified, prev_packets) {
            return Ok(false);
        }
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(idx, share);
        Ok(true)
    }

    /// Returns `(author, relayed_packets, receipt_root)` for every `EdgeRelay` commitment share
    /// currently in this epoch's Share-DAG.
    pub fn edge_relay_commitments(&self) -> Vec<(Address, u32, Hash32)> {
        self.shares
            .iter()
            .filter_map(|s| match s.work {
                WorkProof::EdgeRelay {
                    relayed_packets,
                    receipt_root,
                } => Some((s.author, relayed_packets, receipt_root)),
                _ => None,
            })
            .collect()
    }

    /// Returns the sum of `verified_weight` currently credited to `author` in this epoch.
    pub fn worker_weight(&self, author: &Address) -> u64 {
        self.worker_index
            .get(author)
            .map_or(0, |entry| entry.total_weight)
    }

    /// Smooth Phase-1 disinflationary curve approaching `TAIL_EPOCH_EMISSION_BITS`.
    /// Genesis premine before Epoch 0 settlement is strictly `0 XCR`.
    pub fn phase1_epoch_emission(epoch: EpochId) -> Amount {
        // Halves the above-tail bootstrap bonus every 525,600 epochs (~1 year of 1-min epochs).
        let halvings = (epoch.0 / 525_600).min(127);
        let bonus = (INITIAL_EPOCH_EMISSION_BITS - TAIL_EPOCH_EMISSION_BITS) >> halvings;
        Amount::from_bits(TAIL_EPOCH_EMISSION_BITS + bonus)
    }

    /// Distributes epoch emission + `70%` of transaction fees proportionally across all Share-DAG
    /// contributors (convenience wrapper with `endurance_drip = 0`).
    pub fn settle_epoch(&self, collected_fees: Amount) -> EpochSettlement {
        self.settle_epoch_with_endurance(collected_fees, Amount::ZERO)
    }

    /// Distributes epoch emission + `70%` immediate worker fees + `endurance_drip` from the
    /// on-chain `SecurityEndurancePool` proportionally across all Share-DAG contributors, while
    /// routing `15%` to `endurance_deposited` and permanently burning `15%`.
    pub fn settle_epoch_with_endurance(
        &self,
        collected_fees: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(FeeSplit::compute(collected_fees), endurance_drip)
    }

    /// Settles an epoch whose fees were already part-burned as they were charged: the ledger
    /// burns each fee's `15%` the moment it charges it, so a seal settles only the unburned
    /// remainder, `unburned_fees`, and divides it `70 : 15` between the epoch's workers and the
    /// `SecurityEndurancePool` ([`FeeSplit::settle_unburned`]), burning nothing more. What the
    /// payouts and the pool receive is exactly `minted_emission + unburned_fees +
    /// endurance_drip`, to the bit; an epoch with no work pays its whole unburned fees into the
    /// pool and mints nothing.
    pub fn settle_epoch_unburned(
        &self,
        unburned_fees: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(FeeSplit::settle_unburned(unburned_fees), endurance_drip)
    }

    /// Settles an epoch on a network whose seals take the burn (`legacy_supply_floor_bps`): the fees
    /// were charged whole ([`FeeSplit::charged_for_seal`]), and the seal splits them
    /// `70 / 15 / 15` with [`FeeSplit::compute_with_legacy_supply_floor`], so while
    /// `circulating_supply` is below `supply_floor` the `15%` burn goes to the
    /// `SecurityEndurancePool` instead. Workers' `70%` is the same either way.
    pub fn settle_epoch_with_legacy_supply_floor(
        &self,
        fees: Amount,
        circulating_supply: Amount,
        supply_floor: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(
            FeeSplit::compute_with_legacy_supply_floor(fees, circulating_supply, supply_floor),
            endurance_drip,
        )
    }

    /// Settles an epoch with a pre-computed [`FeeSplit`] (such as
    /// [`FeeSplit::compute_with_supply_line`]) and `endurance_drip`.
    pub fn settle_epoch_with_split(
        &self,
        split: FeeSplit,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        self.settle_split(split, endurance_drip)
    }

    /// Settles an epoch with a pre-computed [`FeeSplit`], `endurance_drip`, and separate
    /// forwarding-pool distribution at `phi_bps` over verified `relay_credits`.
    ///
    /// - When `phi_bps == 0` or no relay has positive √-credit weight, delegates directly to the
    ///   work-only settlement path so inactive epochs are bit-for-bit identical.
    /// - When active and PoNC compute work is present, splits total distributable bits into
    ///   `(forwarding_pool_bits, work_pool_bits)` via [`crate::split_reward_pools`] (hard-capped
    ///   at 50% for forwarding), pays `work_pool_bits` by PoNC compute weight, pays
    ///   `forwarding_pool_bits` by `⌊√credit⌋` weight across relays, and merges relay payouts into
    ///   `settlement.payouts` WITHOUT altering any address's PoNC `work_weight` (relay-only nodes
    ///   carry `work_weight = 0`, so they never gain quorum committee election weight).
    /// - Routes integer-division remainder bits from both pools to `endurance_deposited`,
    ///   conserving total bits to the single bit:
    ///   `sum(payouts) + endurance_deposited + burned_fees == minted_emission + split.worker_reward + endurance_drip + split.endurance_deposit + split.burned`.
    pub fn settle_split_with_forwarding(
        &self,
        split: FeeSplit,
        endurance_drip: Amount,
        phi_bps: u16,
        relay_credits: &BTreeMap<Address, u128>,
    ) -> EpochSettlement {
        self.settle_split_with_forwarding_breakdown(split, endurance_drip, phi_bps, relay_credits)
            .settlement
    }

    /// Same as [`Self::settle_split_with_forwarding`], also returning the exact work-pool total,
    /// forwarding-pool total, and per-relay payout breakdown.
    pub fn settle_split_with_forwarding_breakdown(
        &self,
        split: FeeSplit,
        endurance_drip: Amount,
        phi_bps: u16,
        relay_credits: &BTreeMap<Address, u128>,
    ) -> ForwardingSettlement {
        let relay_entries: Vec<(Address, u128, u64)> = if phi_bps > 0 {
            relay_credits
                .iter()
                .filter_map(|(&addr, &credit)| {
                    let w = crate::forwarding_pay::forwarding_weight(credit);
                    (w > 0).then_some((addr, credit, w))
                })
                .collect()
        } else {
            Vec::new()
        };
        let total_relay_weight: u128 = relay_entries.iter().map(|&(_, _, w)| u128::from(w)).sum();

        if phi_bps == 0 || total_relay_weight == 0 {
            let settlement = self.settle_split(split, endurance_drip);
            let work_pool_paid = Amount::from_bits(
                settlement
                    .payouts
                    .iter()
                    .map(|(_, amt, _)| amt.bits())
                    .sum(),
            );
            return ForwardingSettlement {
                settlement,
                work_pool_paid,
                forwarding_pool_paid: Amount::ZERO,
                relay_payouts: BTreeMap::new(),
            };
        }

        let effective_weights = self.effective_work_weights();
        let total_work_weight: u128 = effective_weights.iter().map(|&(_, w)| u128::from(w)).sum();
        if total_work_weight == 0 {
            let settlement = self.settle_split(split, endurance_drip);
            return ForwardingSettlement {
                settlement,
                work_pool_paid: Amount::ZERO,
                forwarding_pool_paid: Amount::ZERO,
                relay_payouts: BTreeMap::new(),
            };
        }

        let minted_emission = Self::phase1_epoch_emission(self.epoch);
        let distributable_bits = minted_emission
            .saturating_add(split.worker_reward)
            .saturating_add(endurance_drip)
            .bits();
        let (forwarding_pool_bits, work_pool_bits) =
            crate::forwarding_pay::split_reward_pools(distributable_bits, phi_bps);

        let mut work_allocated: u128 = 0;
        let mut work_payouts: Vec<(Address, Amount, u64)> =
            Vec::with_capacity(effective_weights.len());
        for (addr, w) in effective_weights {
            let share_bits = mul_div_floor_u128(work_pool_bits, w as u128, total_work_weight);
            work_allocated = work_allocated.saturating_add(share_bits);
            work_payouts.push((addr, Amount::from_bits(share_bits), w));
        }
        let work_remainder = work_pool_bits.saturating_sub(work_allocated);

        let credit_slice: Vec<u128> = relay_entries.iter().map(|&(_, credit, _)| credit).collect();
        let raw_fwd_bits =
            crate::forwarding_pay::split_forwarding_pool(forwarding_pool_bits, &credit_slice);
        let fwd_allocated: u128 = raw_fwd_bits.iter().copied().sum();
        let fwd_remainder = forwarding_pool_bits.saturating_sub(fwd_allocated);
        let total_remainder = work_remainder.saturating_add(fwd_remainder);

        let mut merged: BTreeMap<Address, (Amount, u64)> = BTreeMap::new();
        for (addr, amt, work_w) in work_payouts {
            merged.insert(addr, (amt, work_w));
        }
        let mut relay_payouts: BTreeMap<Address, Amount> = BTreeMap::new();
        for ((addr, _, _), bits) in relay_entries.into_iter().zip(raw_fwd_bits) {
            if bits == 0 {
                continue;
            }
            let fwd_amt = Amount::from_bits(bits);
            relay_payouts.insert(addr, fwd_amt);
            merged
                .entry(addr)
                .and_modify(|(amt, _work_w)| {
                    *amt = amt.saturating_add(fwd_amt);
                })
                .or_insert((fwd_amt, 0));
        }
        let payouts: Vec<(Address, Amount, u64)> = merged
            .into_iter()
            .map(|(addr, (amt, work_w))| (addr, amt, work_w))
            .collect();

        ForwardingSettlement {
            settlement: EpochSettlement {
                epoch: self.epoch,
                vesting_epoch: reward_vesting_epoch(self.epoch),
                minted_emission,
                worker_fee_pool: split.worker_reward,
                endurance_drip,
                endurance_deposited: split
                    .endurance_deposit
                    .saturating_add(Amount::from_bits(total_remainder)),
                burned_fees: split.burned,
                payouts,
            },
            work_pool_paid: Amount::from_bits(work_allocated),
            forwarding_pool_paid: Amount::from_bits(fwd_allocated),
            relay_payouts,
        }
    }

    fn effective_work_weights(&self) -> Vec<(Address, u64)> {
        // `worker_index` (`BTreeMap<Address, WorkerShareIndex>`) is already keyed in canonical `Address` order!
        // Apply `max_zk_share_bps` work-class quota when both CPU and ZK shares participate so
        // specialized datacenter provers can never crowd consumer `CpuVm` laptops out of committees:
        let raw_cpu_total: u128 = self
            .worker_index
            .values()
            .map(|e| e.cpu_and_relay_weight as u128)
            .sum();
        let raw_zk_total: u128 = self
            .worker_index
            .values()
            .map(|e| e.zk_weight as u128)
            .sum();
        let zk_cap_opt: Option<u128> = if raw_zk_total == 0 {
            None
        } else if raw_cpu_total == 0 {
            // [E-01] Never allow uncapped ZK takeover when CPU shares are absent.
            // ZK credit is strictly bounded to `<= max_zk_share_bps / (10_000 - max_zk_share_bps)`
            // of `raw_cpu_total`, which equals `0` whenever `raw_cpu_total == 0`.
            Some(0)
        } else if self.max_zk_share_bps < 10_000 {
            let cap = if self.max_zk_share_bps == 0 {
                0
            } else {
                mul_div_floor_u128(
                    raw_cpu_total,
                    u128::from(self.max_zk_share_bps),
                    u128::from(10_000u16.saturating_sub(self.max_zk_share_bps)),
                )
            };
            (raw_zk_total > cap).then_some(cap)
        } else {
            None
        };

        let zk_top_bonus_addrs: BTreeSet<Address> = match zk_cap_opt {
            Some(cap) if cap > 0 => {
                let sum_scaled: u128 = self
                    .worker_index
                    .values()
                    .map(|entry| mul_div_floor_u128(entry.zk_weight as u128, cap, raw_zk_total))
                    .sum();
                let rem = cap.saturating_sub(sum_scaled) as usize;
                if rem == 0 {
                    BTreeSet::new()
                } else {
                    let mut candidates: Vec<(u64, Address)> = self
                        .worker_index
                        .iter()
                        .filter(|(_, entry)| entry.zk_weight > 0)
                        .map(|(&addr, entry)| (entry.zk_weight, addr))
                        .collect();
                    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    candidates.into_iter().take(rem).map(|(_, a)| a).collect()
                }
            }
            _ => BTreeSet::new(),
        };

        self.worker_index
            .iter()
            .filter_map(|(&addr, entry)| {
                let eff_zk = match zk_cap_opt {
                    Some(0) => 0,
                    Some(cap) => {
                        let scaled_u128 =
                            mul_div_floor_u128(entry.zk_weight as u128, cap, raw_zk_total);
                        let scaled = u64::try_from(scaled_u128).unwrap_or(u64::MAX);
                        if zk_top_bonus_addrs.contains(&addr) {
                            scaled.saturating_add(1)
                        } else {
                            scaled
                        }
                    }
                    None => entry.zk_weight,
                };
                let w = entry.cpu_and_relay_weight.saturating_add(eff_zk);
                (w > 0).then_some((addr, w))
            })
            .collect()
    }

    fn settle_split(&self, split: FeeSplit, endurance_drip: Amount) -> EpochSettlement {
        let minted_emission = Self::phase1_epoch_emission(self.epoch);
        let distributable_bits = minted_emission
            .saturating_add(split.worker_reward)
            .saturating_add(endurance_drip)
            .bits();

        let effective_weights = self.effective_work_weights();

        let total_weight: u128 = effective_weights.iter().map(|&(_, w)| w as u128).sum();
        if total_weight == 0 {
            return EpochSettlement {
                epoch: self.epoch,
                vesting_epoch: reward_vesting_epoch(self.epoch),
                minted_emission: Amount::ZERO,
                worker_fee_pool: Amount::ZERO,
                endurance_drip: Amount::ZERO,
                // Nobody to pay: the workers' share of the fees waits in the pool too, so no
                // fee is lost, and so is the drip the caller already took out of the pool for
                // the workers, which goes back in. Otherwise those bits would leave the pool
                // and reach no one, and issued money would no longer equal circulating plus
                // burned plus pooled.
                endurance_deposited: split
                    .endurance_deposit
                    .saturating_add(split.worker_reward)
                    .saturating_add(endurance_drip),
                burned_fees: split.burned,
                payouts: Vec::new(),
            };
        }

        let mut allocated: u128 = 0;
        let mut payouts = Vec::with_capacity(effective_weights.len());
        for (addr, w) in effective_weights {
            let share_bits = mul_div_floor_u128(distributable_bits, w as u128, total_weight);
            allocated = allocated.saturating_add(share_bits);
            payouts.push((addr, Amount::from_bits(share_bits), w));
        }
        // Route any integer division remainder bits to the Security Endurance Pool rather than
        // gifting 100% of the remainder to a single largest-Address / highest-weight contributor.
        let remainder = distributable_bits.saturating_sub(allocated);

        EpochSettlement {
            epoch: self.epoch,
            vesting_epoch: reward_vesting_epoch(self.epoch),
            minted_emission,
            worker_fee_pool: split.worker_reward,
            endurance_drip,
            endurance_deposited: split
                .endurance_deposit
                .saturating_add(Amount::from_bits(remainder)),
            burned_fees: split.burned,
            payouts,
        }
    }
}
