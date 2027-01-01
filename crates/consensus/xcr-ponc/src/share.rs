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

//! A compute share: the unit of work a miner submits, its proof, id and validity rules.

use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::{Sha256, domain_hash};
use xcr_primitives::{Address, EpochId, Hash32, ShardId};

use crate::vm::{PoncVmConfig, execute_ponc_vm_128_with_release_digest, execute_ponc_vm_core_ext};
use crate::{
    canonical_cpu_share_weight, canonical_cpu_share_weight_at_q8_with_baseline,
    canonical_zk_share_weight, execute_zk_fold_from_context, execute_zk_fold_vm_128,
    zk_fold_context_hash_with_extra_nonce,
};

/// Verifiable work class submitted in an Epoch Share-DAG vertex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkProof {
    /// Consumer laptop / desktop memory-hard CPU VM share.
    CpuVm { nonce: u64, digest: Hash32 },
    /// Dedicated server / GPU recursive ZK epoch state proof (useful scaling work).
    RecursiveZkState {
        verified_tx_count: u32,
        zk_nonce: u64,
        state_root: Hash32,
        proof_digest: Hash32,
    },
    /// Geographically distributed QUIC gossip packet relay work.
    EdgeRelay {
        relayed_packets: u32,
        receipt_root: Hash32,
    },
    /// Retired earn-only CPU work, once mined by phones without a node. Mining is for nodes
    /// only, so no network accepts it: every Share-DAG refuses it
    /// ([`ShareError::EarnOnlyRefused`]). The variant stays so its wire tag (5) still decodes
    /// and is never reused.
    EarnOnlyCpu { nonce: u64, digest: Hash32 },
}

/// The worker address `CpuVm` and `RecursiveZkState` work is computed for.
///
/// A share that names a `reward` address is computed for an address derived from both the author
/// and that reward address, so the work itself commits to where the rewards go: nobody who relays
/// or seals the share can name another reward address without redoing the work as that author.
/// A share without one is computed for its author, as before, and validators pay it only to the
/// author's own key.
pub fn share_worker(author: &Address, reward: Option<&Address>) -> Address {
    match reward {
        Some(reward) => Address::from_bytes(
            domain_hash(
                "XCR.PONC.REWARD_BOUND_WORKER.V1",
                &[author.as_bytes(), reward.as_bytes()],
            )
            .0,
        ),
        None => *author,
    }
}

/// Single pool-free share vertex inside the Epoch Share-DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeShare {
    pub id: Hash32,
    pub epoch: EpochId,
    pub author: Address,
    pub parents: Vec<Hash32>,
    pub work: WorkProof,
    pub verified_weight: u64,
    /// Upgrade signalling bits (`docs/UPGRADES.md`): bit `n` set means the miner supports the
    /// deployment on bit `n`. Bound into the `CpuVm` and `RecursiveZkState` work and the share id,
    /// so only the miner sets them. `EdgeRelay` shares carry no binding work and must leave them
    /// `0`. Validators accept any bits, including ones for deployments they don't know.
    pub signal_bits: u32,
    /// The address this share's rewards are paid to, committed in the work (see [`share_worker`]),
    /// so only the miner chooses it. `None` for a share whose work commits to no reward address:
    /// validators then pay it only to the author's own key. `EdgeRelay` work commits to no reward
    /// address, so those shares must leave it `None`.
    pub reward: Option<Address>,
    /// Hash-chain VRF anchor binding this share to the canonical beacon (`C-02`, default `[0u8; 32]`).
    pub vrf_anchor: [u8; 32],
    /// Target shard identifier (`0` for the primary shard).
    pub shard_id: ShardId,
    /// High 64 bits of the 128-bit PoNC / ZK-fold nonce space (`full_nonce = ((extra_nonce as u128)
    /// << 64) | (nonce as u128)`, `S2-2.3`). Defaults to `0` (preserving exact legacy digests) and
    /// prevents nonce exhaustion at high difficulties (`z >= 64`) across 1M–1B nodes × 1,000 years.
    pub extra_nonce: u64,
    /// Optional Phase-2 decentralized self-update release digest attested by this compute share
    /// (`S2-4.1`, `EX-03`), cryptographically bound directly into BOTH the PoNC/ZK-fold work
    /// digest (under `XCR.PONC.RELEASE_DIGEST.V1`) AND [`Self::share_id`] when `Some`, so no
    /// attacker or relayer can attach or overwrite `release_digest` without re-mining PoW.
    /// Defaults to `None`; `EdgeRelay` shares carry no compute weight and must leave it `None`.
    pub release_digest: Option<Hash32>,
}

/// Domain tag for canonical `ComputeShare` identifiers (V3 binds `vrf_anchor` and `shard_id`).
pub const SHARE_ID_DOMAIN: &str = "XCR.SHAREDAG.ID.V3";

/// Maximum number of top-weighted `CpuVm` shares retained per worker per epoch in `EpochShareDag`.
/// Keeping each miner's top-2 distinct PoNC proofs halves single-epoch luck variance while keeping
/// epoch seals compact.
pub const MAX_CPU_SHARES_PER_WORKER: usize = 2;

/// Maximum number of parent share hashes a single `ComputeShare` may list (`CONS-15`).
pub const MAX_SHARE_PARENTS: usize = 64;

/// Minimum leading zero bits required on a `RecursiveZkState` 8-round folded state proof at
/// baseline devnet/low epoch difficulties (`<= ZK_DIFFICULTY_SCALE_BASE_CPU_BITS`).
pub const MIN_ZK_ZERO_BITS: u32 = 6;

/// Baseline CPU difficulty (in leading-zero bits) above which `RecursiveZkState` minimum zero
/// bits scale linearly with epoch difficulty so fixed `MIN_ZK_ZERO_BITS = 6` cannot be spammed
/// at 1M–1B node network hash rates.
pub const ZK_DIFFICULTY_SCALE_BASE_CPU_BITS: u32 = 10;

/// Maximum scaled leading-zero bit floor for `RecursiveZkState` shares (`120` bits, scaling
/// cleanly across 1M–1B nodes × 1,000 years without hitting a premature 64-bit cap, `S2-2.3`).
pub const MAX_ZK_ZERO_BITS: u32 = 120;

/// Computes the effective minimum leading-zero bits required on a `RecursiveZkState` `proof_digest`
/// for an epoch with `Q8.8` CPU difficulty floor `min_difficulty_q8`:
///
/// `MIN_ZK_ZERO_BITS + (min_difficulty_q8 / 256).saturating_sub(ZK_DIFFICULTY_SCALE_BASE_CPU_BITS)`
///
/// - Devnet / low difficulties (`<= 10` CPU bits): stays at [`MIN_ZK_ZERO_BITS`] (`6`).
/// - Mainnet genesis (`13` CPU bits): `9` zero bits (`512` folds).
/// - 1M nodes (`18` CPU bits): `14` zero bits (`16,384` folds).
/// - 1B nodes (`28` CPU bits): `24` zero bits (`16.7M` folds).
pub const fn effective_zk_min_zero_bits(min_difficulty_q8: u32) -> u32 {
    let cpu_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
    let extra = cpu_bits.saturating_sub(ZK_DIFFICULTY_SCALE_BASE_CPU_BITS);
    let scaled = MIN_ZK_ZERO_BITS.saturating_add(extra);
    if scaled > MAX_ZK_ZERO_BITS {
        MAX_ZK_ZERO_BITS
    } else {
        scaled
    }
}

/// Computes the effective minimum leading-zero bits required on a `RecursiveZkState` `proof_digest`
/// for an epoch with `Q8.8` CPU difficulty floor `min_difficulty_q8` and claimed `verified_tx_count`,
/// combining epoch-difficulty scaling with tx-count work scaling (`C-01`).
pub const fn effective_zk_min_zero_bits_for_tx_count(
    min_difficulty_q8: u32,
    verified_tx_count: u32,
) -> u32 {
    let epoch_floor = effective_zk_min_zero_bits(min_difficulty_q8);
    let tx_floor = crate::zk_fold_vm::min_zk_zero_bits_for_tx_count(verified_tx_count);
    if epoch_floor > tx_floor {
        epoch_floor
    } else {
        tx_floor
    }
}

/// Hard per-share upper bound on `WorkProof::EdgeRelay::relayed_packets`, matching
/// [`crate::forwarding_pay::MAX_RELAY_RECEIPTS_PER_BUNDLE`] so forged `u32::MAX` relay spam
/// can never enter or dominate `EpochShareDag` eviction (`C-07`).
pub const MAX_EDGE_RELAY_PACKETS_PER_SHARE: u32 =
    crate::forwarding_pay::MAX_RELAY_RECEIPTS_PER_BUNDLE as u32;

/// Minimum leading-zero PoW bits required to authenticate a non-bundle-verified `EdgeRelay`
/// commitment share at baseline epoch difficulties (`C-07`).
pub const EDGE_RELAY_POW_MIN_ZERO_BITS: u32 = 8;

/// Upper cap on `EdgeRelay` anti-spam PoW leading-zero bits (`64` bits, scaling cleanly across
/// 1M–1B nodes × 1,000 years without hitting a premature 24-bit ceiling, `S2-2.3`).
pub const EDGE_RELAY_POW_MAX_ZERO_BITS: u32 = 64;

/// Computes the effective minimum anti-spam PoW leading-zero bits for an `EdgeRelay` commitment
/// share at `Q8.8` CPU difficulty `min_difficulty_q8` (`C-07`).
pub const fn effective_edge_relay_pow_bits(min_difficulty_q8: u32) -> u32 {
    let cpu_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
    let extra = cpu_bits.saturating_sub(ZK_DIFFICULTY_SCALE_BASE_CPU_BITS);
    let scaled = EDGE_RELAY_POW_MIN_ZERO_BITS.saturating_add(extra);
    if scaled > EDGE_RELAY_POW_MAX_ZERO_BITS {
        EDGE_RELAY_POW_MAX_ZERO_BITS
    } else {
        scaled
    }
}

/// Deterministic anti-spam PoW digest for an `EdgeRelay` commitment share, binding
/// `(epoch, epoch_seed, author, receipt_root, relayed_packets, auth_nonce)` under the active
/// `XCR.RELAY.RECEIPT_ROOT.V1` domain with an explicit sub-tag (`C-07`).
pub fn edge_relay_pow_digest(
    epoch: EpochId,
    epoch_seed: &Hash32,
    author: &Address,
    receipt_root: &Hash32,
    relayed_packets: u32,
    auth_nonce: &[u8; 32],
) -> Hash32 {
    domain_hash(
        crate::forwarding_pay::RELAY_RECEIPT_ROOT_DOMAIN,
        &[
            b"EDGE_RELAY_POW",
            &epoch.0.to_le_bytes(),
            epoch_seed.as_bytes(),
            author.as_bytes(),
            receipt_root.as_bytes(),
            &relayed_packets.to_le_bytes(),
            auth_nonce,
        ],
    )
}

/// `Q8.8` fixed-point scale for one full leading-zero bit (`256 == 1.00` zero bits, `0.27%` per unit).
pub const DIFFICULTY_Q8_ONE_BIT: u32 = 256;

/// Target sealed Share-DAG share count per 60s epoch (`192`, comfortably inside `512` seal cap).
pub const DEFAULT_TARGET_EPOCH_SHARES: usize = 192;

/// Emergency anti-spam floor (`3.00` zero bits) reached during multi-minute Dead-Man silence decay.
pub const EMERGENCY_MIN_DIFFICULTY_Q8: u32 = 3 * DIFFICULTY_Q8_ONE_BIT;

impl ComputeShare {
    /// Evaluates a single `nonce` and constructs a `ComputeShare` paying `reward` (see
    /// [`ComputeShare::reward`]) if it meets `min_zero_bits`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_cpu_share_at_nonce(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        nonce: u64,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Option<Self> {
        Self::try_cpu_share_at_nonce_with_signals(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            nonce,
            0,
            min_zero_bits,
            cfg,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_cpu_share_at_nonce_with_signals(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        nonce: u64,
        signal_bits: u32,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Option<Self> {
        Self::try_cpu_share_at_nonce_128(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            u128::from(nonce),
            signal_bits,
            min_zero_bits,
            cfg,
        )
    }

    /// Evaluates a single 128-bit nonce (`nonce = nonce_128 as u64`,
    /// `extra_nonce = (nonce_128 >> 64) as u64`) with optional `release_digest` bound directly
    /// into the PoNC VM work digest (`EX-03`, `S2-4.1`), constructing a `CpuVm` [`ComputeShare`]
    /// if it meets `min_zero_bits`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_cpu_share_at_nonce_128_with_release_digest(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        nonce_128: u128,
        signal_bits: u32,
        release_digest: Option<Hash32>,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Option<Self> {
        let nonce = nonce_128 as u64;
        let extra_nonce = (nonce_128 >> 64) as u64;
        let worker = share_worker(&author, reward.as_ref());
        let digest = execute_ponc_vm_128_with_release_digest(
            epoch_seed,
            &worker,
            nonce_128,
            signal_bits,
            release_digest.as_ref(),
            cfg,
        );
        let weight = canonical_cpu_share_weight(&digest, min_zero_bits);
        if weight == 0 {
            return None;
        }
        let id = compute_share_id_v3_ext(
            epoch,
            &author,
            &parents,
            &digest,
            signal_bits,
            &[0u8; 32],
            0,
            extra_nonce,
            release_digest.as_ref(),
        );
        Some(Self {
            id,
            epoch,
            author,
            parents,
            work: WorkProof::CpuVm { nonce, digest },
            verified_weight: weight,
            signal_bits,
            reward,
            vrf_anchor: [0u8; 32],
            shard_id: 0,
            extra_nonce,
            release_digest,
        })
    }

    /// Evaluates a single 128-bit nonce (`nonce = nonce_128 as u64`,
    /// `extra_nonce = (nonce_128 >> 64) as u64`) and constructs a `CpuVm` [`ComputeShare`] if it
    /// meets `min_zero_bits` (`S2-2.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_cpu_share_at_nonce_128(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        nonce_128: u128,
        signal_bits: u32,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Option<Self> {
        Self::try_cpu_share_at_nonce_128_with_release_digest(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            nonce_128,
            signal_bits,
            None,
            min_zero_bits,
            cfg,
        )
    }

    /// Evaluates up to `max_hashes` nonces starting at `start_nonce` against `min_difficulty_q8`
    /// without blocking indefinitely, returning `(best_share_found, next_nonce)` so main-loop
    /// callers never stall P2P or 1-RTT consensus packet processing under high difficulty.
    #[allow(clippy::too_many_arguments)]
    pub fn try_mine_cpu_share_budget(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        max_hashes: u32,
        signal_bits: u32,
        min_difficulty_q8: u32,
        cfg: &PoncVmConfig,
    ) -> (Option<Self>, u64) {
        let (share, next) = Self::try_mine_cpu_share_budget_128(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            u128::from(start_nonce),
            max_hashes,
            signal_bits,
            min_difficulty_q8,
            cfg,
        );
        (share, next as u64)
    }

    /// Evaluates up to `max_hashes` nonces across the full 128-bit nonce space starting at
    /// `start_nonce_128` against `min_difficulty_q8` (`S2-2.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_mine_cpu_share_budget_128(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce_128: u128,
        max_hashes: u32,
        signal_bits: u32,
        min_difficulty_q8: u32,
        cfg: &PoncVmConfig,
    ) -> (Option<Self>, u128) {
        Self::try_mine_cpu_share_budget_128_with_baseline(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            start_nonce_128,
            max_hashes,
            signal_bits,
            min_difficulty_q8,
            min_difficulty_q8,
            cfg,
        )
    }

    /// Evaluates up to `max_hashes` nonces against the active admission floor `min_difficulty_q8`
    /// while normalizing `verified_weight` to the epoch's undecayed `weight_base_q8` (`C-4`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_mine_cpu_share_budget_with_baseline(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        max_hashes: u32,
        signal_bits: u32,
        min_difficulty_q8: u32,
        weight_base_q8: u32,
        cfg: &PoncVmConfig,
    ) -> (Option<Self>, u64) {
        let (share, next) = Self::try_mine_cpu_share_budget_128_with_baseline(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            u128::from(start_nonce),
            max_hashes,
            signal_bits,
            min_difficulty_q8,
            weight_base_q8,
            cfg,
        );
        (share, next as u64)
    }

    /// Evaluates up to `max_hashes` nonces across the full 128-bit nonce space against the active
    /// admission floor `min_difficulty_q8` while normalizing `verified_weight` to the epoch's
    /// undecayed `weight_base_q8` and binding optional `release_digest` directly into the PoNC VM
    /// work digest (`C-4`, `S2-2.3`, `EX-03`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_mine_cpu_share_budget_128_with_baseline_and_release_digest(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce_128: u128,
        max_hashes: u32,
        signal_bits: u32,
        release_digest: Option<Hash32>,
        min_difficulty_q8: u32,
        weight_base_q8: u32,
        cfg: &PoncVmConfig,
    ) -> (Option<Self>, u128) {
        let worker = share_worker(&author, reward.as_ref());
        let words = cfg.normalized_scratchpad_words();
        let mut buf = vec![0u64; words];
        let mut nonce_128 = start_nonce_128;
        let mut best: Option<(u128, Hash32, u64)> = None;
        for _ in 0..max_hashes {
            let nonce = nonce_128 as u64;
            let extra_nonce = (nonce_128 >> 64) as u64;
            let digest = execute_ponc_vm_core_ext(
                epoch_seed,
                &worker,
                nonce,
                extra_nonce,
                signal_bits,
                release_digest.as_ref(),
                cfg.rounds,
                &mut buf[..words],
            );
            let weight = canonical_cpu_share_weight_at_q8_with_baseline(
                &digest,
                min_difficulty_q8,
                weight_base_q8,
            );
            if weight > 0 && best.as_ref().is_none_or(|b| weight > b.2) {
                best = Some((nonce_128, digest, weight));
            }
            nonce_128 = nonce_128.wrapping_add(1);
        }
        let share = best.map(|(found_nonce_128, digest, weight)| {
            let nonce = found_nonce_128 as u64;
            let extra_nonce = (found_nonce_128 >> 64) as u64;
            let id = compute_share_id_v3_ext(
                epoch,
                &author,
                &parents,
                &digest,
                signal_bits,
                &[0u8; 32],
                0,
                extra_nonce,
                release_digest.as_ref(),
            );
            Self {
                id,
                epoch,
                author,
                parents,
                work: WorkProof::CpuVm { nonce, digest },
                verified_weight: weight,
                signal_bits,
                reward,
                vrf_anchor: [0u8; 32],
                shard_id: 0,
                extra_nonce,
                release_digest,
            }
        });
        (share, nonce_128)
    }

    /// Evaluates up to `max_hashes` nonces across the full 128-bit nonce space against the active
    /// admission floor `min_difficulty_q8` while normalizing `verified_weight` to the epoch's
    /// undecayed `weight_base_q8` (`C-4`, `S2-2.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_mine_cpu_share_budget_128_with_baseline(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce_128: u128,
        max_hashes: u32,
        signal_bits: u32,
        min_difficulty_q8: u32,
        weight_base_q8: u32,
        cfg: &PoncVmConfig,
    ) -> (Option<Self>, u128) {
        Self::try_mine_cpu_share_budget_128_with_baseline_and_release_digest(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            start_nonce_128,
            max_hashes,
            signal_bits,
            None,
            min_difficulty_q8,
            weight_base_q8,
            cfg,
        )
    }

    /// Mines a valid `CpuVm` share admitted at `min_difficulty_q8` with `verified_weight`
    /// normalized against `weight_base_q8`, binding optional `release_digest` directly into the
    /// PoNC VM work digest (`C-4`, `S2-2.3`, `EX-03`).
    #[allow(clippy::too_many_arguments)]
    pub fn mine_cpu_share_with_baseline_and_release_digest(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        signal_bits: u32,
        release_digest: Option<Hash32>,
        min_difficulty_q8: u32,
        weight_base_q8: u32,
        cfg: &PoncVmConfig,
    ) -> Self {
        let worker = share_worker(&author, reward.as_ref());
        let words = cfg.normalized_scratchpad_words();
        let mut buf = vec![0u64; words];
        let mut nonce_128 = u128::from(start_nonce);
        let (found_nonce_128, digest, weight) = loop {
            let nonce = nonce_128 as u64;
            let extra_nonce = (nonce_128 >> 64) as u64;
            let digest = execute_ponc_vm_core_ext(
                epoch_seed,
                &worker,
                nonce,
                extra_nonce,
                signal_bits,
                release_digest.as_ref(),
                cfg.rounds,
                &mut buf[..words],
            );
            let weight = canonical_cpu_share_weight_at_q8_with_baseline(
                &digest,
                min_difficulty_q8,
                weight_base_q8,
            );
            if weight > 0 {
                break (nonce_128, digest, weight);
            }
            nonce_128 = nonce_128.wrapping_add(1);
        };
        let nonce = found_nonce_128 as u64;
        let extra_nonce = (found_nonce_128 >> 64) as u64;
        let id = compute_share_id_v3_ext(
            epoch,
            &author,
            &parents,
            &digest,
            signal_bits,
            &[0u8; 32],
            0,
            extra_nonce,
            release_digest.as_ref(),
        );
        Self {
            id,
            epoch,
            author,
            parents,
            work: WorkProof::CpuVm { nonce, digest },
            verified_weight: weight,
            signal_bits,
            reward,
            vrf_anchor: [0u8; 32],
            shard_id: 0,
            extra_nonce,
            release_digest,
        }
    }

    /// Mines a valid `CpuVm` share admitted at `min_difficulty_q8` with `verified_weight`
    /// normalized against the epoch's undecayed `weight_base_q8` (`C-4`), advancing across the
    /// full 128-bit nonce space (`S2-2.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn mine_cpu_share_with_baseline(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        signal_bits: u32,
        min_difficulty_q8: u32,
        weight_base_q8: u32,
        cfg: &PoncVmConfig,
    ) -> Self {
        Self::mine_cpu_share_with_baseline_and_release_digest(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            start_nonce,
            signal_bits,
            None,
            min_difficulty_q8,
            weight_base_q8,
            cfg,
        )
    }

    /// Mines a valid `CpuVm` share meeting `min_zero_bits` with optional `release_digest` bound
    /// directly into the PoNC VM work digest (`EX-03`, `S2-4.1`).
    #[allow(clippy::too_many_arguments)]
    pub fn mine_cpu_share_with_release_digest(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        signal_bits: u32,
        release_digest: Option<Hash32>,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Self {
        let floor_q8 = min_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT);
        Self::mine_cpu_share_with_baseline_and_release_digest(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            start_nonce,
            signal_bits,
            release_digest,
            floor_q8,
            floor_q8,
            cfg,
        )
    }

    /// Computes the canonical domain-separated share identifier for `self`, binding `vrf_anchor`,
    /// `shard_id`, non-zero `extra_nonce` (`S2-2.3`), and `release_digest` when `Some` (`S2-4.1`).
    pub fn share_id(&self) -> Hash32 {
        let digest = match &self.work {
            WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => digest,
            WorkProof::RecursiveZkState { proof_digest, .. } => proof_digest,
            WorkProof::EdgeRelay { receipt_root, .. } => receipt_root,
        };
        compute_share_id_v3_ext(
            self.epoch,
            &self.author,
            &self.parents,
            digest,
            self.signal_bits,
            &self.vrf_anchor,
            self.shard_id,
            self.extra_nonce,
            self.release_digest.as_ref(),
        )
    }

    /// Returns the full 128-bit nonce `((extra_nonce as u128) << 64) | (nonce as u128)` for
    /// `CpuVm` and `RecursiveZkState` shares (`S2-2.3`), or `None` for `EdgeRelay` / `EarnOnlyCpu`.
    #[inline]
    pub const fn full_nonce_u128(&self) -> Option<u128> {
        match self.work {
            WorkProof::CpuVm { nonce, .. } => {
                Some(((self.extra_nonce as u128) << 64) | (nonce as u128))
            }
            WorkProof::RecursiveZkState { zk_nonce, .. } => {
                Some(((self.extra_nonce as u128) << 64) | (zk_nonce as u128))
            }
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => None,
        }
    }

    /// Sets `vrf_anchor` (`C-02`) and `shard_id`, recomputing the canonical V3 `self.id`.
    pub fn with_vrf_anchor_and_shard(mut self, vrf_anchor: [u8; 32], shard_id: ShardId) -> Self {
        self.vrf_anchor = vrf_anchor;
        self.shard_id = shard_id;
        self.id = self.share_id();
        self
    }

    /// Cryptographically verifies `self`'s canonical ID and PoNC / ZK-fold work digest against
    /// `epoch_seed` and `cfg`, including `extra_nonce` and `release_digest` (`EX-03`).
    #[must_use]
    pub fn verify_work(&self, epoch_seed: &Hash32, cfg: &PoncVmConfig) -> bool {
        if !self.has_canonical_id() {
            return false;
        }
        let worker = share_worker(&self.author, self.reward.as_ref());
        match &self.work {
            WorkProof::CpuVm { nonce, digest } => {
                let nonce_128 = ((self.extra_nonce as u128) << 64) | u128::from(*nonce);
                execute_ponc_vm_128_with_release_digest(
                    epoch_seed,
                    &worker,
                    nonce_128,
                    self.signal_bits,
                    self.release_digest.as_ref(),
                    cfg,
                ) == *digest
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                zk_nonce,
                state_root,
                proof_digest,
            } => {
                if *verified_tx_count == 0
                    || *verified_tx_count > crate::zk_fold_vm::MAX_ZK_VERIFIED_TX_COUNT
                {
                    return false;
                }
                let zk_nonce_128 = ((self.extra_nonce as u128) << 64) | u128::from(*zk_nonce);
                execute_zk_fold_vm_128(
                    self.epoch,
                    epoch_seed,
                    &worker,
                    state_root,
                    *verified_tx_count,
                    zk_nonce_128,
                    self.signal_bits,
                    self.release_digest.as_ref(),
                ) == *proof_digest
            }
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => false,
        }
    }

    /// Returns `true` iff `self.id` equals the canonical domain-separated hash of its epoch,
    /// author, parents, work digest, signal bits, VRF anchor, shard id, optional `extra_nonce`,
    /// and optional `release_digest` (rejecting EdgeRelay shares without PoW).
    pub fn has_canonical_id(&self) -> bool {
        match &self.work {
            WorkProof::CpuVm { .. } | WorkProof::RecursiveZkState { .. } => {}
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => return false,
        }
        self.id == self.share_id()
    }

    /// Returns `true` iff `self` is a well-formed `WorkProof::EdgeRelay` share whose `id` equals
    /// the canonical domain-separated hash over `(epoch, author, parents, receipt_root, 0,
    /// vrf_anchor, shard_id)` with non-zero `relayed_packets`, non-zero `receipt_root`, zero
    /// `signal_bits`, zero `extra_nonce`, `reward == None`, and `release_digest == None`.
    pub fn has_canonical_edge_relay_id(&self) -> bool {
        let WorkProof::EdgeRelay {
            relayed_packets,
            receipt_root,
        } = &self.work
        else {
            return false;
        };
        if *relayed_packets == 0
            || *relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
            || *receipt_root == Hash32::ZERO
            || self.signal_bits != 0
            || self.reward.is_some()
            || self.extra_nonce != 0
            || self.release_digest.is_some()
        {
            return false;
        }
        self.id == self.share_id()
    }

    /// Returns `true` iff [`Self::has_canonical_id`] holds, or (when `allow_edge_relay` is true)
    /// [`Self::has_canonical_edge_relay_id`] holds.
    pub fn has_canonical_id_allowing_edge_relay(&self, allow_edge_relay: bool) -> bool {
        self.has_canonical_id() || (allow_edge_relay && self.has_canonical_edge_relay_id())
    }

    /// Constructs a canonical `WorkProof::EdgeRelay` share binding `receipt_root` into the
    /// Share-DAG with `verified_weight = 0` (relay shares never carry PoNC compute or committee
    /// election weight). Returns `None` if `relayed_packets == 0`,
    /// `relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE`, or `receipt_root == Hash32::ZERO`.
    ///
    /// Note: `EpochShareDag` requires either a registered verified receipt bundle matching
    /// `(author, receipt_root, relayed_packets)` OR PoNC eligibility plus an anti-spam PoW
    /// authentication seal produced by [`Self::mine_edge_relay_share`] (`C-07`).
    pub fn new_edge_relay_share(
        epoch: EpochId,
        author: Address,
        parents: Vec<Hash32>,
        relayed_packets: u32,
        receipt_root: Hash32,
    ) -> Option<Self> {
        if relayed_packets == 0
            || relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
            || receipt_root == Hash32::ZERO
        {
            return None;
        }
        let id = compute_share_id(epoch, &author, &parents, &receipt_root, 0);
        Some(Self {
            id,
            epoch,
            author,
            parents,
            work: WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            },
            verified_weight: 0,
            signal_bits: 0,
            reward: None,
            vrf_anchor: [0u8; 32],
            shard_id: 0,
            extra_nonce: 0,
            release_digest: None,
        })
    }

    /// Constructs a canonical `WorkProof::EdgeRelay` share carrying an explicit `auth_nonce`
    /// inside `vrf_anchor` (bound into V3 `share.id`, `C-07`).
    pub fn new_authenticated_edge_relay_share(
        epoch: EpochId,
        author: Address,
        parents: Vec<Hash32>,
        relayed_packets: u32,
        receipt_root: Hash32,
        auth_nonce: [u8; 32],
    ) -> Option<Self> {
        if auth_nonce == [0u8; 32] {
            return None;
        }
        Self::new_edge_relay_share(epoch, author, parents, relayed_packets, receipt_root)
            .map(|sh| sh.with_vrf_anchor_and_shard(auth_nonce, 0))
    }

    /// Mines an anti-spam PoW-authenticated `WorkProof::EdgeRelay` commitment share satisfying
    /// `edge_relay_pow_digest(...).leading_zeros() >= min_pow_zero_bits.max(EDGE_RELAY_POW_MIN_ZERO_BITS)`
    /// (`C-07`).
    pub fn mine_edge_relay_share(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        parents: Vec<Hash32>,
        relayed_packets: u32,
        receipt_root: Hash32,
        min_pow_zero_bits: u32,
    ) -> Option<Self> {
        if relayed_packets == 0
            || relayed_packets > MAX_EDGE_RELAY_PACKETS_PER_SHARE
            || receipt_root == Hash32::ZERO
        {
            return None;
        }
        let target_bits =
            min_pow_zero_bits.clamp(EDGE_RELAY_POW_MIN_ZERO_BITS, EDGE_RELAY_POW_MAX_ZERO_BITS);
        let mut auth_nonce = [0u8; 32];
        auth_nonce[..4].copy_from_slice(b"ERPW");
        let mut ctr = 0u128;
        loop {
            auth_nonce[4..20].copy_from_slice(&ctr.to_le_bytes());
            let d = edge_relay_pow_digest(
                epoch,
                epoch_seed,
                &author,
                &receipt_root,
                relayed_packets,
                &auth_nonce,
            );
            if d.leading_zeros() >= target_bits {
                return Self::new_authenticated_edge_relay_share(
                    epoch,
                    author,
                    parents,
                    relayed_packets,
                    receipt_root,
                    auth_nonce,
                );
            }
            ctr = ctr.wrapping_add(1);
        }
    }

    /// Mines a valid `CpuVm` share paying `reward` (see [`ComputeShare::reward`]) and meeting
    /// `min_zero_bits` difficulty for a laptop/desktop node.
    #[allow(clippy::too_many_arguments)]
    pub fn mine_cpu_share(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Self {
        Self::mine_cpu_share_with_signals(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            start_nonce,
            0,
            min_zero_bits,
            cfg,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mine_cpu_share_with_signals(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        signal_bits: u32,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Self {
        let floor_q8 = min_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT);
        Self::mine_cpu_share_with_baseline(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            start_nonce,
            signal_bits,
            floor_q8,
            floor_q8,
            cfg,
        )
    }

    /// Evaluates a single 128-bit `zk_nonce_128` (`zk_nonce = zk_nonce_128 as u64`,
    /// `extra_nonce = (zk_nonce_128 >> 64) as u64`) with optional `signal_bits` and
    /// `release_digest` bound directly into the ZK-fold PoW context (`S2-2.3`, `EX-03`),
    /// constructing a `RecursiveZkState` share paying `reward` if it meets `min_zk_zero_bits`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_zk_prover_share_at_nonce_128_with_difficulty_and_release_digest(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
        zk_nonce_128: u128,
        signal_bits: u32,
        release_digest: Option<Hash32>,
        min_zk_zero_bits: u32,
    ) -> Option<Self> {
        if verified_tx_count == 0 || verified_tx_count > crate::zk_fold_vm::MAX_ZK_VERIFIED_TX_COUNT
        {
            return None;
        }
        let min_bits = min_zk_zero_bits.max(MIN_ZK_ZERO_BITS);
        let zk_nonce = zk_nonce_128 as u64;
        let extra_nonce = (zk_nonce_128 >> 64) as u64;
        let proof_digest = execute_zk_fold_vm_128(
            epoch,
            epoch_seed,
            &share_worker(&author, reward.as_ref()),
            &state_root,
            verified_tx_count,
            zk_nonce_128,
            signal_bits,
            release_digest.as_ref(),
        );
        let weight = canonical_zk_share_weight(&proof_digest, verified_tx_count, min_bits);
        if weight == 0 {
            return None;
        }
        let id = compute_share_id_v3_ext(
            epoch,
            &author,
            &parents,
            &proof_digest,
            signal_bits,
            &[0u8; 32],
            0,
            extra_nonce,
            release_digest.as_ref(),
        );
        Some(Self {
            id,
            epoch,
            author,
            parents,
            work: WorkProof::RecursiveZkState {
                verified_tx_count,
                zk_nonce,
                state_root,
                proof_digest,
            },
            verified_weight: weight,
            signal_bits,
            reward,
            vrf_anchor: [0u8; 32],
            shard_id: 0,
            extra_nonce,
            release_digest,
        })
    }

    /// Evaluates a single 128-bit `zk_nonce_128` (`zk_nonce = zk_nonce_128 as u64`,
    /// `extra_nonce = (zk_nonce_128 >> 64) as u64`) and constructs a `RecursiveZkState` share
    /// paying `reward` if it meets `min_zk_zero_bits` (`S2-2.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_zk_prover_share_at_nonce_128_with_difficulty(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
        zk_nonce_128: u128,
        min_zk_zero_bits: u32,
    ) -> Option<Self> {
        Self::try_zk_prover_share_at_nonce_128_with_difficulty_and_release_digest(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            verified_tx_count,
            state_root,
            zk_nonce_128,
            0,
            None,
            min_zk_zero_bits,
        )
    }

    /// Evaluates a single `zk_nonce` and constructs a `RecursiveZkState` share paying `reward`
    /// (see [`ComputeShare::reward`]) if it meets `min_zk_zero_bits`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_zk_prover_share_at_nonce_with_difficulty(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
        zk_nonce: u64,
        min_zk_zero_bits: u32,
    ) -> Option<Self> {
        Self::try_zk_prover_share_at_nonce_128_with_difficulty(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            verified_tx_count,
            state_root,
            u128::from(zk_nonce),
            min_zk_zero_bits,
        )
    }

    /// Evaluates a single `zk_nonce` and constructs a `RecursiveZkState` share paying `reward`
    /// (see [`ComputeShare::reward`]) if it meets `MIN_ZK_ZERO_BITS`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_zk_prover_share_at_nonce(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
        zk_nonce: u64,
    ) -> Option<Self> {
        Self::try_zk_prover_share_at_nonce_with_difficulty(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            verified_tx_count,
            state_root,
            zk_nonce,
            MIN_ZK_ZERO_BITS,
        )
    }

    /// Mines a valid `RecursiveZkState` share paying `reward` at `min_zk_zero_bits`, binding
    /// `signal_bits` and optional `release_digest` directly into the ZK-fold PoW context (`EX-03`,
    /// `S2-2.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_zk_prover_share_with_difficulty_and_release_digest(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
        signal_bits: u32,
        release_digest: Option<Hash32>,
        min_zk_zero_bits: u32,
    ) -> Self {
        let tx_count = verified_tx_count.clamp(1, crate::zk_fold_vm::MAX_ZK_VERIFIED_TX_COUNT);
        let epoch_min_bits = min_zk_zero_bits.max(MIN_ZK_ZERO_BITS);
        let required_bits =
            epoch_min_bits.max(crate::zk_fold_vm::min_zk_zero_bits_for_tx_count(tx_count));
        let worker = share_worker(&author, reward.as_ref());
        let mut extra_nonce = 0u64;
        loop {
            let ctx = zk_fold_context_hash_with_extra_nonce(
                epoch,
                epoch_seed,
                &worker,
                &state_root,
                tx_count,
                signal_bits,
                extra_nonce,
                release_digest.as_ref(),
            );
            let mut zk_nonce = 0u64;
            loop {
                let proof_digest = execute_zk_fold_from_context(&ctx, zk_nonce);
                if proof_digest.leading_zeros() >= required_bits {
                    let weight = canonical_zk_share_weight(&proof_digest, tx_count, epoch_min_bits);
                    if weight > 0 {
                        let id = compute_share_id_v3_ext(
                            epoch,
                            &author,
                            &parents,
                            &proof_digest,
                            signal_bits,
                            &[0u8; 32],
                            0,
                            extra_nonce,
                            release_digest.as_ref(),
                        );
                        return Self {
                            id,
                            epoch,
                            author,
                            parents,
                            work: WorkProof::RecursiveZkState {
                                verified_tx_count: tx_count,
                                zk_nonce,
                                state_root,
                                proof_digest,
                            },
                            verified_weight: weight,
                            signal_bits,
                            reward,
                            vrf_anchor: [0u8; 32],
                            shard_id: 0,
                            extra_nonce,
                            release_digest,
                        };
                    }
                }
                if zk_nonce == u64::MAX {
                    break;
                }
                zk_nonce += 1;
            }
            extra_nonce = extra_nonce.wrapping_add(1);
        }
    }

    /// Mines a valid `RecursiveZkState` share paying `reward` at `min_zk_zero_bits` (see
    /// [`effective_zk_min_zero_bits`]); the CPU fallback when testing or without a GPU. Sweeps
    /// across the full 128-bit nonce space (`extra_nonce`, `zk_nonce`) without exhaustion (`S2-2.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_zk_prover_share_with_difficulty(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
        min_zk_zero_bits: u32,
    ) -> Self {
        Self::new_zk_prover_share_with_difficulty_and_release_digest(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            verified_tx_count,
            state_root,
            0,
            None,
            min_zk_zero_bits,
        )
    }

    /// Mines a valid `RecursiveZkState` share paying `reward` (see [`ComputeShare::reward`]); the
    /// CPU fallback when testing or without a GPU.
    pub fn new_zk_prover_share(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
    ) -> Self {
        Self::new_zk_prover_share_with_difficulty(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            verified_tx_count,
            state_root,
            MIN_ZK_ZERO_BITS,
        )
    }
}

/// Computes the canonical V3 share identifier (`XCR.SHAREDAG.ID.V3`) binding `vrf_anchor` (`C-02`),
/// `shard_id`, optional non-zero `extra_nonce` (`S2-2.3`), and optional `release_digest` (`S2-4.1`).
///
/// Bit-identical to [`compute_share_id_v3`] whenever `extra_nonce == 0 && release_digest.is_none()`.
#[allow(clippy::too_many_arguments)]
pub fn compute_share_id_v3_ext(
    epoch: EpochId,
    author: &Address,
    parents: &[Hash32],
    work_digest: &Hash32,
    signal_bits: u32,
    vrf_anchor: &[u8; 32],
    shard_id: ShardId,
    extra_nonce: u64,
    release_digest: Option<&Hash32>,
) -> Hash32 {
    let dom = SHARE_ID_DOMAIN.as_bytes();
    let part_count = 7u32 + u32::from(extra_nonce != 0) + u32::from(release_digest.is_some());
    let mut hasher = Sha256::new();
    hasher.update(&(dom.len() as u32).to_le_bytes());
    hasher.update(dom);
    hasher.update(&part_count.to_le_bytes());

    hasher.update(&8u64.to_le_bytes());
    hasher.update(&epoch.0.to_le_bytes());

    hasher.update(&32u64.to_le_bytes());
    hasher.update(author.as_bytes());

    hasher.update(&((parents.len() as u64).saturating_mul(32)).to_le_bytes());
    for p in parents {
        hasher.update(p.as_bytes());
    }

    hasher.update(&32u64.to_le_bytes());
    hasher.update(work_digest.as_bytes());

    hasher.update(&4u64.to_le_bytes());
    hasher.update(&signal_bits.to_le_bytes());

    hasher.update(&32u64.to_le_bytes());
    hasher.update(vrf_anchor);

    hasher.update(&2u64.to_le_bytes());
    hasher.update(&shard_id.to_le_bytes());

    if extra_nonce != 0 {
        hasher.update(&9u64.to_le_bytes());
        hasher.update(&[0x01]);
        hasher.update(&extra_nonce.to_le_bytes());
    }

    if let Some(rd) = release_digest {
        hasher.update(&33u64.to_le_bytes());
        hasher.update(&[0x02]);
        hasher.update(rd.as_bytes());
    }

    Hash32(hasher.finalize())
}

/// Computes the canonical V3 share identifier (`XCR.SHAREDAG.ID.V3`) binding `vrf_anchor` (`C-02`)
/// and `shard_id` in addition to epoch, author, parents, work digest, and signal bits.
pub fn compute_share_id_v3(
    epoch: EpochId,
    author: &Address,
    parents: &[Hash32],
    work_digest: &Hash32,
    signal_bits: u32,
    vrf_anchor: &[u8; 32],
    shard_id: ShardId,
) -> Hash32 {
    compute_share_id_v3_ext(
        epoch,
        author,
        parents,
        work_digest,
        signal_bits,
        vrf_anchor,
        shard_id,
        0,
        None,
    )
}

/// Computes the canonical V3 share identifier with default `vrf_anchor = [0u8; 32]` and
/// `shard_id = 0`.
pub fn compute_share_id(
    epoch: EpochId,
    author: &Address,
    parents: &[Hash32],
    work_digest: &Hash32,
    signal_bits: u32,
) -> Hash32 {
    compute_share_id_v3(
        epoch,
        author,
        parents,
        work_digest,
        signal_bits,
        &[0u8; 32],
        0,
    )
}

/// Encodes parent share indices into a compact LSB-first bitfield of length `ceil(num_shares / 8)`
/// bytes (e.g. `512` shares = `64` bytes instead of `64 × 32 = 2,048` bytes of full hashes).
///
/// Indices `>= num_shares` are ignored; duplicate indices are idempotent.
pub fn encode_parent_bitfield(parent_indices: &[u16], num_shares: usize) -> Vec<u8> {
    let byte_len = num_shares.div_ceil(8);
    let mut out = vec![0u8; byte_len];
    for &idx in parent_indices {
        let i = idx as usize;
        if i < num_shares {
            out[i >> 3] |= 1u8 << (i & 7);
        }
    }
    out
}

/// Decodes a canonical LSB-first parent bitfield produced by [`encode_parent_bitfield`], returning
/// parent indices in strictly ascending order.
///
/// Returns `None` if `bitfield.len() != ceil(num_shares / 8)`, if `num_shares > u16::MAX + 1`, or
/// if any unused trailing padding bit in the final byte is non-zero (rejecting non-canonical
/// encodings).
pub fn decode_parent_bitfield(bitfield: &[u8], num_shares: usize) -> Option<Vec<u16>> {
    if num_shares > (u16::MAX as usize) + 1 {
        return None;
    }
    let expected_len = num_shares.div_ceil(8);
    if bitfield.len() != expected_len {
        return None;
    }
    let rem = num_shares & 7;
    if rem != 0 {
        let padding_mask = !((1u8 << rem) - 1);
        if bitfield[expected_len - 1] & padding_mask != 0 {
            return None;
        }
    }
    let mut out = Vec::new();
    for (byte_idx, &byte) in bitfield.iter().enumerate() {
        if byte == 0 {
            continue;
        }
        for bit in 0..8usize {
            if (byte >> bit) & 1 != 0 {
                let idx = (byte_idx << 3) | bit;
                if idx < num_shares {
                    out.push(idx as u16);
                }
            }
        }
    }
    Some(out)
}

/// Errors rejected when validating an incoming `ComputeShare` in the Epoch Share-DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareError {
    WrongEpoch {
        expected: EpochId,
        actual: EpochId,
    },
    DuplicateShare(Hash32),
    DuplicateParent(Hash32),
    TooManyParents {
        count: usize,
        max_allowed: usize,
    },
    UnknownParent(Hash32),
    InvalidDigest,
    /// The share id isn't the one its fields and work give.
    IdMismatch,
    /// An `EdgeRelay` share set signal bits, which its work can't bind.
    UnboundSignalBits,
    /// An `EdgeRelay` share named a reward address, which its work can't bind.
    UnboundReward,
    /// Unauthenticated `EdgeRelay` shares cannot claim consensus PoNC weight without verifiable receipts.
    /// Also returned while [`crate::edge_relay_accepted`] is false (sims-green gate + activation latch).
    EdgeRelayDisabled,
    /// `EdgeRelay` share failed anti-spam authentication: neither backed by a registered verified
    /// receipt bundle nor by a PoNC-eligible relay author with valid anti-spam PoW (`C-07`).
    UnauthenticatedEdgeRelay,
    /// Earn-only work (`WorkProof::EarnOnlyCpu`) is retired: no network accepts it.
    EarnOnlyRefused,
    /// `RecursiveZkState` shares are disabled by the active network's protocol rules, or no
    /// [`crate::ZkStateVerifier`] is installed on the `EpochShareDag`.
    RecursiveZkDisabled,
    /// Installed [`crate::ZkStateVerifier`] rejected the claimed `RecursiveZkState` proof.
    InvalidZkProof,
    /// The `EpochShareDag` is at its bounded `max_shares` capacity and this share does not exceed
    /// the weakest retained share.
    DagFull {
        min_weight: u64,
        claimed: u64,
    },
    InsufficientDifficulty {
        required_zeros: u32,
        actual_zeros: u32,
    },
    InvalidWeight {
        claimed: u64,
        max_allowed: u64,
    },
}
