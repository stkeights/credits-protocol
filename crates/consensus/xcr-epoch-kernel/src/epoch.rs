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

//! The rules of an epoch's work: its seed and difficulty, which shares a node takes and where
//! their rewards may go.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use xcr_consensus::sequential_seed_delay::VdfSeedProof;
use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_ponc::{
    ComputeShare, DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT, EpochShareDag, WorkProof,
    digest_difficulty_q8,
};
use xcr_primitives::{Address, EpochId, Hash32};

/// The seed of `epoch`: fixed for Epoch 0, and otherwise drawn from the state root the previous
/// seal left.
///
/// Callers without a delay proof keep this hash. A seal on a `supply_line` network uses
/// [`derive_epoch_seed_with_delay_proof`] so the same domain is taken from the proof's output.
pub fn derive_epoch_seed(
    network: NetworkProfile,
    epoch: EpochId,
    prev_state_root: &Hash32,
) -> Hash32 {
    if epoch == EpochId(0) {
        domain_hash(
            "XCR.MESH.EPOCH0_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                b"Credits-Fair-Genesis-Epoch-0",
            ],
        )
    } else {
        domain_hash(
            "XCR.MESH.NEXT_EPOCH_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                &epoch.0.to_le_bytes(),
                prev_state_root.as_bytes(),
            ],
        )
    }
}

/// Previous epoch seed, outgoing quorum certificate, and sorted Share-DAG root, with the delay
/// proof bound to those three.
#[derive(Clone, Copy, Debug)]
pub struct EpochSeedDelay<'a> {
    pub prev_seed: &'a Hash32,
    pub quorum_cert_digest: &'a Hash32,
    pub sorted_share_root: &'a Hash32,
    pub proof: &'a VdfSeedProof,
}

/// Next-epoch seed bound to a sequential-delay proof when `delay` is present.
///
/// With no proof this returns [`derive_epoch_seed`]: the genesis constant at Epoch 0, and
/// otherwise the domain hash of the undelayed previous-seal digest `prev_state_root`. With a
/// proof, the seed is [`derive_epoch_seed`] of the output of
/// [`xcr_consensus::sequential_seed_delay::committed_seed_after_delay_for_network`] (requiring
/// `65_536` sequential SHA-256 steps on Mainnet and `4_096` on practice/devnet). A proof that
/// fails that check, a proof for another epoch, or any proof offered for Epoch 0 returns `None`.
/// Epoch 0 stays the genesis constant from [`derive_epoch_seed`].
pub fn derive_epoch_seed_with_delay_proof(
    network: NetworkProfile,
    epoch: EpochId,
    prev_state_root: &Hash32,
    delay: Option<EpochSeedDelay<'_>>,
) -> Option<Hash32> {
    let Some(delay) = delay else {
        return Some(derive_epoch_seed(network, epoch, prev_state_root));
    };
    if epoch == EpochId(0) || delay.proof.epoch != epoch {
        return None;
    }
    let committed = xcr_consensus::sequential_seed_delay::committed_seed_after_delay_for_network(
        network,
        delay.prev_seed,
        delay.quorum_cert_digest,
        delay.sorted_share_root,
        delay.proof,
    )?;
    let seed = derive_epoch_seed(network, epoch, &committed);
    let skipped_seal = derive_epoch_seed(network, epoch, prev_state_root);
    let skipped_preimage = derive_epoch_seed(network, epoch, &delay.proof.pre_delay_seed);
    if seed == skipped_seal || seed == skipped_preimage {
        return None;
    }
    Some(seed)
}

/// Like [`derive_epoch_seed_with_delay_proof`], verifying `delay.proof` against an explicit
/// `expected_iterations` count via
/// [`xcr_consensus::sequential_seed_delay::verify_ungrindable_epoch_seed_exact`].
pub fn derive_epoch_seed_with_delay_proof_exact(
    network: NetworkProfile,
    epoch: EpochId,
    prev_state_root: &Hash32,
    delay: Option<EpochSeedDelay<'_>>,
    expected_iterations: u32,
) -> Option<Hash32> {
    let Some(delay) = delay else {
        return Some(derive_epoch_seed(network, epoch, prev_state_root));
    };
    if epoch == EpochId(0) || delay.proof.epoch != epoch || expected_iterations == 0 {
        return None;
    }
    if !xcr_consensus::sequential_seed_delay::verify_ungrindable_epoch_seed_exact(
        delay.prev_seed,
        delay.quorum_cert_digest,
        delay.sorted_share_root,
        delay.proof,
        expected_iterations,
    ) {
        return None;
    }
    let seed = derive_epoch_seed(network, epoch, &delay.proof.output_seed);
    let skipped_seal = derive_epoch_seed(network, epoch, prev_state_root);
    let skipped_preimage = derive_epoch_seed(network, epoch, &delay.proof.pre_delay_seed);
    if seed == skipped_seal || seed == skipped_preimage {
        return None;
    }
    Some(seed)
}

/// The reward address this node's own shares commit to under `rules`: its reward key's, once
/// shares are reward-bound ([`ProtocolRules::reward_bound_shares`]).
pub fn own_share_reward(rules: &ProtocolRules, reward_pk: &PublicKey) -> Option<Address> {
    rules.reward_bound_shares.then(|| reward_pk.to_address())
}

/// Whether `share`'s rewards may be paid to `reward_pk` under `rules`. With reward-bound shares
/// ([`ProtocolRules::reward_bound_shares`]) only the miner chooses: a share whose work commits to
/// a reward address pays only the key with that address, and a share committing to none pays
/// only its author's own key. So no node that relays, syncs or seals a share can redirect it.
pub fn share_reward_key_allowed(
    rules: &ProtocolRules,
    share: &ComputeShare,
    author_pk: &PublicKey,
    reward_pk: &PublicKey,
) -> bool {
    match (rules.reward_bound_shares, share.reward) {
        (true, Some(reward)) => reward_pk.to_address() == reward,
        (true, None) => reward_pk == author_pk,
        // Before the rule, work committing to a reward address is a kind no node takes yet.
        (false, Some(_)) => false,
        (false, None) => true,
    }
}

/// Takes a share heard from a peer (gossip or catch-up sync) into the epoch's Share-DAG, and its
/// author and reward keys into `share_meta`, when: it's for `active_epoch`; `author_pk` is its
/// author's; its reward key is one its miner chose ([`share_reward_key_allowed`]); the keys match
/// those of the author's other shares this epoch; and its work verifies and improves the author's
/// best shares. Returns whether it was taken. A copy naming another reward key is refused without
/// touching the miner's entry, so the miner is still paid.
pub fn take_peer_share(
    rules: &RuleSchedule,
    active_epoch: EpochId,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    share: &ComputeShare,
    author_pk: PublicKey,
    reward_pk: PublicKey,
) -> bool {
    if share.epoch != active_epoch
        || author_pk.to_address() != share.author
        || !share_reward_key_allowed(rules.rules_at(share.epoch), share, &author_pk, &reward_pk)
        || share_meta
            .get(&share.author)
            .is_some_and(|keys| *keys != (author_pk, reward_pk))
        || share_dag.upsert_best_cpu_share(share.clone()) != Ok(true)
    {
        return false;
    }
    let beneficiary = share.reward.unwrap_or(share.author);
    share_meta.insert(share.author, (author_pk, reward_pk));
    // C-3 / DA-P3-5: Prune evicted authors sharing `beneficiary` whose weight dropped to 0 so
    // `share_meta` stays consistent with `share_dag` after cross-author beneficiary eviction,
    // while retaining any author that still holds an active `EdgeRelay` commitment share.
    share_meta.retain(|addr, (_, rew_pk)| {
        *addr == share.author
            || share_dag.worker_weight(addr) > 0
            || share_dag.has_active_edge_relay(addr)
            || rew_pk.to_address() != beneficiary
    });
    true
}

/// Emergency floor (`3` leading zero bits in `Q8.8`) during bootstrap or `>99%` miner blackouts.
pub const EMERGENCY_DIFFICULTY_FLOOR_Q8: u32 = 3 * DIFFICULTY_Q8_ONE_BIT;

/// Low-miner band threshold: below 16 sealed CPU shares, difficulty may stay below the normal
/// `10-bit` floor down to [`EMERGENCY_DIFFICULTY_FLOOR_Q8`] so small meshes seal without halting.
pub const LOW_MINER_SHARE_BAND: usize = 16;

/// Maximum downward `Q8.8` difficulty step (`1.00` zero bit) allowed across a single sparse epoch
/// so a brief dip below `DEFAULT_TARGET_EPOCH_SHARES` clamps relative to the parent epoch rather
/// than collapsing immediately to the genesis floor (`CONS-10`).
pub const MAX_SPARSE_EPOCH_DROP_Q8: u32 = DIFFICULTY_Q8_ONE_BIT;

/// Maximum upward `Q8.8` difficulty step (`+1.00` zero bit per 60-second epoch, `2x/min` or
/// `1,024x` across 10 minutes) so a single-epoch compute burst cannot strand honest miners
/// after the burst departs (`SR-16`).
pub const MAX_UPWARD_EPOCH_STEP_Q8: u32 = DIFFICULTY_Q8_ONE_BIT;

/// Stateless catch-up-safe `Q8.8` PoNC admission difficulty derived deterministically from
/// `rules` and the prior epoch's `prev_sealed` shares (`docs/LONG_TERM_SUSTAINABILITY.md` §3,
/// `docs/SELF_REGULATION.md` §2.1 `SR-02`).
pub fn derive_epoch_difficulty_q8(
    rules: &ProtocolRules,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> u32 {
    let floor_q8 = rules
        .min_cpu_zero_bits
        .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    if !rules.dynamic_ponc_difficulty || prev_sealed.is_empty() {
        return floor_q8;
    }
    let mut cpu_q8s: Vec<u32> = prev_sealed
        .iter()
        .filter_map(|(sh, _, _)| match &sh.work {
            WorkProof::CpuVm { digest, .. } => Some(digest_difficulty_q8(digest)),
            WorkProof::RecursiveZkState { .. }
            | WorkProof::EdgeRelay { .. }
            | WorkProof::EarnOnlyCpu { .. } => None,
        })
        .collect();
    if cpu_q8s.is_empty() {
        return floor_q8;
    }
    cpu_q8s.sort_unstable_by(|a, b| b.cmp(a));
    if cpu_q8s.len() >= DEFAULT_TARGET_EPOCH_SHARES {
        // Target `DEFAULT_TARGET_EPOCH_SHARES` (`192`) directly (`-0.25 bits` margin so mean stays ~192).
        // [H-03] When recovering from a post-blackout epoch whose 192nd share is still below
        // `floor_q8`, ramp smoothly upward by `+0.25 bits/epoch` toward `floor_q8` instead of
        // snapping `+3..+10 bits` in one step and re-triggering a Dead-Man stall.
        let cutoff_q8 = cpu_q8s[DEFAULT_TARGET_EPOCH_SHARES - 1];
        let target_q8 = cutoff_q8.saturating_sub(DIFFICULTY_Q8_ONE_BIT / 4);
        if target_q8 < floor_q8 {
            return cutoff_q8
                .saturating_add(DIFFICULTY_Q8_ONE_BIT / 4)
                .min(floor_q8)
                .max(EMERGENCY_DIFFICULTY_FLOOR_Q8);
        }
        return target_q8;
    }
    let weakest_sealed = *cpu_q8s.last().unwrap_or(&floor_q8);
    if weakest_sealed < floor_q8 {
        // [H-03] Post-blackout / small-mesh continuity across ALL `1..191` surviving laptops
        // (eliminating the `16..191`-laptop sawtooth snap back to `floor_q8`!):
        // - `< LOW_MINER_SHARE_BAND` (`< 16`): gentle `-0.25 bits/epoch` ease down to emergency floor.
        // - `16..191`: damped proportional ease (`0` at 191 shares down to `-0.25 bits` at 16 shares)
        //   floored at `EMERGENCY_DIFFICULTY_FLOOR_Q8` so 16..191 laptops keep steady 60-second
        //   liveness without oscillating between emergency decay and `floor_q8`.
        let max_damped_drop = u64::from(DIFFICULTY_Q8_ONE_BIT / 4);
        let damped_drop_q8 = if cpu_q8s.len() < LOW_MINER_SHARE_BAND {
            max_damped_drop as u32
        } else {
            let span = (DEFAULT_TARGET_EPOCH_SHARES - LOW_MINER_SHARE_BAND) as u64;
            let deficit = (DEFAULT_TARGET_EPOCH_SHARES - cpu_q8s.len()) as u64;
            ((max_damped_drop * deficit) / span.max(1)) as u32
        };
        return weakest_sealed
            .saturating_sub(damped_drop_q8)
            .max(EMERGENCY_DIFFICULTY_FLOOR_Q8);
    }
    // CONS-10: Sparse window (`1 <= cpu_q8s.len() < DEFAULT_TARGET_EPOCH_SHARES` with parent
    // shares at or above `floor_q8`): linearly interpolate the downward drop from `-0.25` bits at
    // `DEFAULT_TARGET_EPOCH_SHARES` down to `-1.00` bit ([`MAX_SPARSE_EPOCH_DROP_Q8`]) at 1 share,
    // eliminating the 0.75-bit cliff discontinuity between 191 and 192 shares.
    let target = DEFAULT_TARGET_EPOCH_SHARES as u64;
    let count = cpu_q8s.len() as u64;
    let min_drop = u64::from(DIFFICULTY_Q8_ONE_BIT / 4);
    let max_drop = u64::from(MAX_SPARSE_EPOCH_DROP_Q8);
    let deficit = target.saturating_sub(count);
    let span = target.saturating_sub(1).max(1);
    let drop_q8 = (min_drop + (max_drop.saturating_sub(min_drop) * deficit) / span) as u32;
    weakest_sealed.saturating_sub(drop_q8).max(floor_q8)
}

/// Symmetric maximum single-epoch downward difficulty step (`-1.00 bit/epoch`, `[C-02]`) so a
/// zero-CPU (e.g. ZK-only) or sparse seal can never collapse difficulty to `floor_q8` in one epoch
/// without genuine prolonged wall-clock silence.
pub const MAX_DOWNWARD_EPOCH_STEP_Q8: u32 = MAX_SPARSE_EPOCH_DROP_Q8;

/// Resolves the canonical previous-epoch `Q8.8` difficulty anchor for `epoch` (`[C-02]`):
/// - When `dynamic_ponc_difficulty` is disabled, returns `None`.
/// - When `persisted_prev_q8` (`LedgerState::last_epoch_difficulty_q8_opt()`) is `Some(q8)`,
///   returns `Some(q8)` so both `+1 bit/epoch` and `-1 bit/epoch` step strictly from the
///   persisted previous epoch difficulty.
/// - Falls back to `Some(floor_q8)` **only** at `epoch == EpochId(0)`; for `epoch > EpochId(0)`
///   returns `None` when omitted so high-difficulty chains are never silently clamped down to
///   `floor_q8 + 1 bit`.
pub const fn effective_prev_difficulty_q8(
    rules: &ProtocolRules,
    epoch: EpochId,
    persisted_prev_q8: Option<u32>,
) -> Option<u32> {
    if !rules.dynamic_ponc_difficulty {
        return None;
    }
    match persisted_prev_q8 {
        Some(prev_q8) => Some(prev_q8),
        None if epoch.0 == 0 => Some(
            rules
                .min_cpu_zero_bits
                .saturating_mul(DIFFICULTY_Q8_ONE_BIT),
        ),
        None => None,
    }
}

/// Derives the epoch's `Q8.8` PoNC admission difficulty with symmetric `[-1.00, +1.00] bit/epoch`
/// step caps ([`MAX_DOWNWARD_EPOCH_STEP_Q8`], [`MAX_UPWARD_EPOCH_STEP_Q8`]) relative to
/// `prev_difficulty_q8` (`SR-16`, `[H-03]`, `[C-02]`), ensuring:
/// - a burst cannot jump upward by more than `+1.00 bit/epoch`,
/// - a sparse epoch (`< DEFAULT_TARGET_EPOCH_SHARES` CPU shares) can never raise difficulty above
///   `prev_difficulty_q8`, and
/// - a zero-CPU or sparse seal can never drop difficulty by more than `-1.00 bit/epoch` without
///   genuine prolonged wall-clock silence.
pub fn derive_epoch_difficulty_bounded_q8(
    rules: &ProtocolRules,
    prev_difficulty_q8: Option<u32>,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> u32 {
    let raw = derive_epoch_difficulty_q8(rules, prev_sealed);
    if !rules.dynamic_ponc_difficulty {
        return raw;
    }
    let Some(prev_q8) = prev_difficulty_q8 else {
        return raw;
    };
    let down_floor_q8 = prev_q8
        .saturating_sub(MAX_DOWNWARD_EPOCH_STEP_Q8)
        .max(EMERGENCY_DIFFICULTY_FLOOR_Q8.min(prev_q8));
    let cpu_count = prev_sealed
        .iter()
        .filter(|(sh, _, _)| matches!(sh.work, WorkProof::CpuVm { .. }))
        .count();
    if cpu_count < DEFAULT_TARGET_EPOCH_SHARES {
        // A sparse or zero-CPU epoch must neither raise above `prev_q8` nor drop below
        // `prev_q8 - 1.0 bit` without genuine wall-clock silence decay.
        return raw.clamp(down_floor_q8, prev_q8);
    }
    // [H-03] / [C-02]: Symmetric `[-1.00, +1.00] bit/epoch` step cap directly from `prev_q8`
    // without snapping upward via `.max(floor_q8)` or collapsing downward in 1 epoch.
    let ceiling_q8 = prev_q8.saturating_add(MAX_UPWARD_EPOCH_STEP_Q8);
    raw.clamp(down_floor_q8, ceiling_q8)
}

/// Applies consensus-verifiable Dead-Man silence decay (`-1.0 bit` per silent interval, down to
/// [`EMERGENCY_DIFFICULTY_FLOOR_Q8`]) on networks with `dynamic_ponc_difficulty` enabled
/// (`docs/SELF_REGULATION.md` §2.1 `SR-02`, `S2-2.4`).
pub fn derive_decayed_difficulty_q8(
    rules: &ProtocolRules,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
    extra_silent_intervals: u64,
) -> u32 {
    let base_q8 = derive_epoch_difficulty_q8(rules, prev_sealed);
    if !rules.dynamic_ponc_difficulty || extra_silent_intervals == 0 {
        return base_q8;
    }
    let decay_q8 = (extra_silent_intervals.min(256) as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    base_q8
        .saturating_sub(decay_q8)
        .max(EMERGENCY_DIFFICULTY_FLOOR_Q8.min(base_q8))
}

/// [`derive_decayed_difficulty_q8`] starting from [`derive_epoch_difficulty_bounded_q8`] so
/// upward bursts stay bounded by [`MAX_UPWARD_EPOCH_STEP_Q8`] before any silence decay (`SR-16`,
/// `S2-2.4`).
pub fn derive_decayed_difficulty_bounded_q8(
    rules: &ProtocolRules,
    prev_difficulty_q8: Option<u32>,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
    extra_silent_intervals: u64,
) -> u32 {
    let base_q8 = derive_epoch_difficulty_bounded_q8(rules, prev_difficulty_q8, prev_sealed);
    if !rules.dynamic_ponc_difficulty || extra_silent_intervals == 0 {
        return base_q8;
    }
    let decay_q8 = (extra_silent_intervals.min(256) as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    base_q8
        .saturating_sub(decay_q8)
        .max(EMERGENCY_DIFFICULTY_FLOOR_Q8.min(base_q8))
}

/// Computes how many extra silent intervals elapsed between `last_seal_time_unix` and
/// `seal_time_unix`, used identically by miners and seal verifiers so blackout-decayed shares
/// pass `verify_seal_shares_with_bounded_decay`.
///
/// `[C-02]` / `06 HIGH-02`: Ignores `_proposal_round` strictly so BFT round escalation or a
/// Byzantine coalition driving timeouts cannot artificially collapse PoNC difficulty; silence
/// intervals advance solely from elapsed monotonic consensus wall-clock time via
/// [`prolonged_silence_elapsed_intervals`].
pub const fn consensus_silence_intervals(
    last_seal_time_unix: u64,
    seal_time_unix: u64,
    epoch_interval_secs: u64,
    _proposal_round: u32,
) -> u64 {
    if last_seal_time_unix == 0 || epoch_interval_secs == 0 || seal_time_unix <= last_seal_time_unix
    {
        return 0;
    }
    prolonged_silence_elapsed_intervals(last_seal_time_unix, seal_time_unix, epoch_interval_secs)
        .saturating_sub(1)
}

/// Computes monotonic wall-clock silence intervals elapsed between `last_seal_time_unix` and
/// `seal_time_unix` (`SR-20`, `C-2`), ignoring `certificate.round` so a malicious subset cannot
/// spoof a high round number to bypass the 72-hour prolonged-silence quorum step-down or trigger
/// emergency difficulty decay.
pub const fn prolonged_silence_elapsed_intervals(
    last_seal_time_unix: u64,
    seal_time_unix: u64,
    epoch_interval_secs: u64,
) -> u64 {
    if last_seal_time_unix == 0 || seal_time_unix <= last_seal_time_unix {
        return 0;
    }
    let interval = if epoch_interval_secs == 0 {
        1
    } else {
        epoch_interval_secs
    };
    seal_time_unix.saturating_sub(last_seal_time_unix) / interval
}

/// An empty Share-DAG for `epoch`, checking shares with the bounded PoNC difficulty, work-class
/// cap, and VM profile in force at that epoch given the prior epoch's explicit
/// `prev_difficulty_q8` (`LedgerState::last_epoch_difficulty_q8_opt()`) and `prev_sealed` shares
/// (`SR-16`, `[C-02]`).
///
/// When `prev_difficulty_q8` is `None`, anchors to `floor_q8` **only** at `epoch == EpochId(0)`;
/// for `epoch > EpochId(0)` callers should pass `LedgerState::last_epoch_difficulty_q8_opt()`.
pub fn new_share_dag_with_bounded_history(
    rules: &RuleSchedule,
    epoch: EpochId,
    seed: Hash32,
    prev_difficulty_q8: Option<u32>,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> EpochShareDag {
    let r = rules.rules_at(epoch);
    let prev_q8 = effective_prev_difficulty_q8(r, epoch, prev_difficulty_q8);
    let min_q8 = derive_epoch_difficulty_bounded_q8(r, prev_q8, prev_sealed);
    EpochShareDag::new(epoch, seed, r.min_cpu_zero_bits, r.ponc_vm)
        .with_recursive_zk(r.recursive_zk_fold_enabled)
        .with_edge_relay(r.edge_relay_rewards && xcr_ponc::edge_relay_accepted())
        .with_min_difficulty_q8(min_q8)
        .with_max_zk_share_bps(r.max_zk_work_share_bps)
}

/// An empty Share-DAG for `epoch`, checking shares with the bounded PoNC difficulty, work-class
/// cap, and VM profile in force at that epoch given the prior epoch's `prev_sealed` shares.
///
/// Anchors the upward difficulty step cap (`SR-16`) to `floor_q8` when no prior difficulty is
/// supplied; callers tracking prior epoch difficulty should use
/// [`new_share_dag_with_bounded_history`].
pub fn new_share_dag_with_history(
    rules: &RuleSchedule,
    epoch: EpochId,
    seed: Hash32,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> EpochShareDag {
    new_share_dag_with_bounded_history(rules, epoch, seed, None, prev_sealed)
}

/// An empty Share-DAG for `epoch`, checking shares with the base PoNC difficulty and VM profile in
/// force at that epoch.
pub fn new_share_dag(rules: &RuleSchedule, epoch: EpochId, seed: Hash32) -> EpochShareDag {
    new_share_dag_with_history(rules, epoch, seed, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};

    #[test]
    fn upward_difficulty_step_cap_bounds_256x_single_epoch_compute_burst() {
        let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let rules = *schedule.rules_at(EpochId(0));
        assert!(rules.dynamic_ponc_difficulty);
        let floor_q8 = rules
            .min_cpu_zero_bits
            .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
        assert_eq!(
            floor_q8,
            xcr_consensus::MAINNET_GENESIS_CPU_ZERO_BITS * DIFFICULTY_Q8_ONE_BIT
        );

        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x21; 32]);
        let pk = kp.public_key();
        // Construct >= 192 CPU shares at >= 21.25 leading zero bits (>= 256x above 13.0-bit floor):
        // bytes 0..2 are zero (16 bits) and byte 2 = 0x03 (`0b0000_0011`, 6 more zero bits = 22 bits).
        let mut burst_digest = [0xffu8; 32];
        burst_digest[0] = 0;
        burst_digest[1] = 0;
        burst_digest[2] = 0x03;
        let burst_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = (0
            ..DEFAULT_TARGET_EPOCH_SHARES)
            .map(|i| {
                let sh = ComputeShare {
                    id: Hash32([(i & 0xff) as u8; 32]),
                    epoch: EpochId(0),
                    author: kp.address(),
                    parents: vec![],
                    work: WorkProof::CpuVm {
                        nonce: i as u64,
                        digest: Hash32(burst_digest),
                    },
                    verified_weight: 1 << 9,
                    signal_bits: 0,
                    reward: None,
                    vrf_anchor: [0u8; 32],
                    shard_id: 0,
                    extra_nonce: 0,
                    release_digest: None,
                };
                (sh, pk, pk)
            })
            .collect();

        // Unbounded difficulty jumps >= +8.0 bits in a single epoch (`>= 18.0` zero bits).
        let raw_q8 = derive_epoch_difficulty_q8(&rules, &burst_shares);
        assert!(
            raw_q8 >= floor_q8 + 8 * DIFFICULTY_Q8_ONE_BIT,
            "unbounded burst difficulty expected >= +8.0 bits above floor, got {raw_q8}"
        );

        // Bounded difficulty steps upward by at most +1.00 bit (`MAX_UPWARD_EPOCH_STEP_Q8`).
        let bounded_q8 = derive_epoch_difficulty_bounded_q8(&rules, Some(floor_q8), &burst_shares);
        assert_eq!(bounded_q8, floor_q8 + MAX_UPWARD_EPOCH_STEP_Q8);

        // Sustained compute across consecutive epochs climbs smoothly at +1.00 bit per epoch.
        let mut cur_q8 = floor_q8;
        for step in 1..=8u32 {
            cur_q8 = derive_epoch_difficulty_bounded_q8(&rules, Some(cur_q8), &burst_shares);
            assert_eq!(cur_q8, floor_q8 + step * MAX_UPWARD_EPOCH_STEP_Q8);
        }

        // Without prior difficulty context (`None`), matches `derive_epoch_difficulty_q8`.
        assert_eq!(
            derive_epoch_difficulty_bounded_q8(&rules, None, &burst_shares),
            raw_q8
        );
    }

    /// Two delay proofs, and a missing proof beside a proof, must not yield the seed hashed
    /// from the previous seal with no sequential delay. The same proof yields the same seed.
    #[test]
    fn epoch_seed_delay_proof_cannot_skip_the_delay() {
        use xcr_consensus::sequential_seed_delay::{
            DEFAULT_SEED_VDF_ITERATIONS, MAINNET_SEED_VDF_ITERATIONS, prove_ungrindable_epoch_seed,
            seed_vdf_iterations_for_network, verify_ungrindable_epoch_seed,
        };

        let network = NetworkProfile::Mainnet;
        let mainnet_iters = seed_vdf_iterations_for_network(network);
        assert_eq!(mainnet_iters, MAINNET_SEED_VDF_ITERATIONS);
        assert_eq!(
            seed_vdf_iterations_for_network(NetworkProfile::TestnetBeta),
            DEFAULT_SEED_VDF_ITERATIONS
        );
        let epoch = EpochId(4);
        let prev_seed = Hash32::from_bytes([0x11; 32]);
        let prev_state_root = Hash32::from_bytes([0x55; 32]);
        let certificate = Hash32::from_bytes([0x22; 32]);
        let shares_a = Hash32::from_bytes([0x33; 32]);
        let shares_b = Hash32::from_bytes([0x44; 32]);

        let epoch0 = derive_epoch_seed(network, EpochId(0), &prev_state_root);
        assert_eq!(epoch0, derive_epoch_seed(network, EpochId(0), &prev_seed));
        assert_eq!(
            epoch0,
            domain_hash(
                "XCR.MESH.EPOCH0_SEED.V1",
                &[
                    network.chain_id().as_bytes(),
                    b"Credits-Fair-Genesis-Epoch-0",
                ],
            )
        );
        let skipped = derive_epoch_seed(network, epoch, &prev_state_root);
        assert_eq!(
            skipped,
            domain_hash(
                "XCR.MESH.NEXT_EPOCH_SEED.V1",
                &[
                    network.chain_id().as_bytes(),
                    &epoch.0.to_le_bytes(),
                    prev_state_root.as_bytes(),
                ],
            )
        );
        assert_ne!(skipped, derive_epoch_seed(network, epoch, &shares_b));
        assert_eq!(
            derive_epoch_seed_with_delay_proof(network, epoch, &prev_state_root, None),
            Some(skipped)
        );
        assert_eq!(
            derive_epoch_seed_with_delay_proof(network, EpochId(0), &prev_state_root, None),
            Some(epoch0)
        );

        let proof_a =
            prove_ungrindable_epoch_seed(&prev_seed, epoch, &certificate, &shares_a, mainnet_iters);
        let proof_a_again =
            prove_ungrindable_epoch_seed(&prev_seed, epoch, &certificate, &shares_a, mainnet_iters);
        let proof_b =
            prove_ungrindable_epoch_seed(&prev_seed, epoch, &certificate, &shares_b, mainnet_iters);
        let proof_testnet = prove_ungrindable_epoch_seed(
            &prev_seed,
            epoch,
            &certificate,
            &shares_a,
            DEFAULT_SEED_VDF_ITERATIONS,
        );
        let delay_a = EpochSeedDelay {
            prev_seed: &prev_seed,
            quorum_cert_digest: &certificate,
            sorted_share_root: &shares_a,
            proof: &proof_a,
        };
        // Mainnet MUST reject a 4,096-iteration proof (requires 65,536 iterations).
        assert!(
            derive_epoch_seed_with_delay_proof(
                network,
                epoch,
                &prev_state_root,
                Some(EpochSeedDelay {
                    proof: &proof_testnet,
                    ..delay_a
                }),
            )
            .is_none(),
            "Mainnet must reject 4,096-step VDF proof"
        );
        let seed_a =
            derive_epoch_seed_with_delay_proof(network, epoch, &prev_state_root, Some(delay_a))
                .expect("a full Mainnet 65,536-step delay proof binds the next epoch seed");
        assert_eq!(
            seed_a,
            derive_epoch_seed_with_delay_proof(network, epoch, &prev_state_root, Some(delay_a))
                .unwrap()
        );
        assert_eq!(
            seed_a,
            derive_epoch_seed_with_delay_proof(
                network,
                epoch,
                &prev_state_root,
                Some(EpochSeedDelay {
                    proof: &proof_a_again,
                    ..delay_a
                }),
            )
            .unwrap()
        );
        assert_eq!(
            seed_a,
            derive_epoch_seed(network, epoch, &proof_a.output_seed)
        );
        assert_ne!(seed_a, skipped);
        assert_ne!(
            seed_a,
            derive_epoch_seed(network, epoch, &proof_a.pre_delay_seed)
        );
        assert_ne!(seed_a, derive_epoch_seed(network, epoch, &prev_seed));

        let seed_b = derive_epoch_seed_with_delay_proof(
            network,
            epoch,
            &prev_state_root,
            Some(EpochSeedDelay {
                sorted_share_root: &shares_b,
                proof: &proof_b,
                ..delay_a
            }),
        )
        .expect("withholding a share binds a different seed");
        assert_ne!(seed_a, seed_b);
        assert_ne!(seed_b, skipped);
        assert_ne!(
            seed_b,
            derive_epoch_seed(network, epoch, &proof_b.pre_delay_seed)
        );
        assert!(
            derive_epoch_seed_with_delay_proof(
                network,
                epoch,
                &prev_state_root,
                Some(EpochSeedDelay {
                    proof: &proof_b,
                    ..delay_a
                }),
            )
            .is_none()
        );

        let skipped_steps =
            prove_ungrindable_epoch_seed(&prev_seed, epoch, &certificate, &shares_a, 0);
        assert!(!verify_ungrindable_epoch_seed(
            &prev_seed,
            &certificate,
            &shares_a,
            &skipped_steps
        ));
        assert!(
            derive_epoch_seed_with_delay_proof(
                network,
                epoch,
                &prev_state_root,
                Some(EpochSeedDelay {
                    proof: &skipped_steps,
                    ..delay_a
                }),
            )
            .is_none()
        );
        assert_ne!(
            seed_a,
            derive_epoch_seed(network, epoch, &skipped_steps.output_seed)
        );

        assert!(
            derive_epoch_seed_with_delay_proof(
                network,
                EpochId(0),
                &prev_state_root,
                Some(delay_a)
            )
            .is_none()
        );
        assert!(
            derive_epoch_seed_with_delay_proof(
                network,
                EpochId(epoch.0 + 1),
                &prev_state_root,
                Some(delay_a),
            )
            .is_none()
        );

        let practice = derive_epoch_seed_with_delay_proof(
            NetworkProfile::TestnetBeta,
            epoch,
            &prev_state_root,
            Some(EpochSeedDelay {
                proof: &proof_testnet,
                ..delay_a
            }),
        )
        .expect("a 4,096-step delay proof binds a seed on the practice network");
        assert_ne!(practice, seed_a);
    }

    #[test]
    fn sparse_difficulty_transition_has_no_cliff_and_never_raises_above_prev() {
        let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let rules = *schedule.rules_at(EpochId(0));
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x29; 32]);
        let pk = kp.public_key();
        let mut digest = [0xffu8; 32];
        digest[0] = 0;
        digest[1] = 0;
        digest[2] = 0; // 24 leading zero bits
        let make = |n: usize| -> Vec<(ComputeShare, PublicKey, PublicKey)> {
            (0..n)
                .map(|i| {
                    (
                        ComputeShare {
                            id: Hash32([(i & 0xff) as u8; 32]),
                            epoch: EpochId(0),
                            author: kp.address(),
                            parents: vec![],
                            work: WorkProof::CpuVm {
                                nonce: i as u64,
                                digest: Hash32(digest),
                            },
                            verified_weight: 1 << 24,
                            signal_bits: 0,
                            reward: None,
                            vrf_anchor: [0u8; 32],
                            shard_id: 0,
                            extra_nonce: 0,
                            release_digest: None,
                        },
                        pk,
                        pk,
                    )
                })
                .collect()
        };

        let at_192 = derive_epoch_difficulty_q8(&rules, &make(DEFAULT_TARGET_EPOCH_SHARES));
        let at_191 = derive_epoch_difficulty_q8(&rules, &make(DEFAULT_TARGET_EPOCH_SHARES - 1));
        let at_96 = derive_epoch_difficulty_q8(&rules, &make(96));
        let at_1 = derive_epoch_difficulty_q8(&rules, &make(1));

        assert!(at_192 >= at_191);
        assert!(
            at_192 - at_191 <= DIFFICULTY_Q8_ONE_BIT / 4,
            "missing 1 share must not drop difficulty by > 0.25 bits: 192={at_192}, 191={at_191}"
        );
        assert!(at_191 >= at_96 && at_96 >= at_1);

        // A single high-difficulty share must not raise difficulty above `prev_q8`.
        let prev_q8 = 16 * DIFFICULTY_Q8_ONE_BIT;
        let bounded_sparse = derive_epoch_difficulty_bounded_q8(&rules, Some(prev_q8), &make(1));
        assert!(
            bounded_sparse <= prev_q8,
            "sparse epoch must not raise difficulty above prev_q8: got {bounded_sparse} > {prev_q8}"
        );
        // [C-02]: Symmetric downward step cap (`-1.0 bit/epoch`) prevents a 0-CPU (e.g. ZK-only)
        // or empty seal from collapsing high difficulty down to `floor_q8` in 1 epoch.
        let high_prev_q8 = 22 * DIFFICULTY_Q8_ONE_BIT;
        let after_zero_cpu = derive_epoch_difficulty_bounded_q8(&rules, Some(high_prev_q8), &[]);
        assert_eq!(
            after_zero_cpu,
            high_prev_q8 - MAX_DOWNWARD_EPOCH_STEP_Q8,
            "0-CPU seal must drop difficulty by at most -1.0 bit/epoch"
        );
        // [C-02] / 06 HIGH-02: `consensus_silence_intervals` ignores spoofed `proposal_round`.
        assert_eq!(consensus_silence_intervals(1_000, 1_060, 60, 400), 0);
        assert_eq!(consensus_silence_intervals(1_000, 1_180, 60, 0), 2);
        assert_eq!(consensus_silence_intervals(1_000, 1_180, 60, 999), 2);

        // [C-02]: `effective_prev_difficulty_q8` falls back to `floor_q8` ONLY at `EpochId(0)`;
        // at `epoch > 0` with `None` it does NOT silently clamp a high-difficulty chain down to
        // `floor_q8 + 1 bit`, while explicit persisted `Some(prev_q8)` enforces symmetric `[-1, +1]`.
        let burst_192 = make(192);
        let dag_ep0 = new_share_dag_with_bounded_history(
            &schedule,
            EpochId(0),
            Hash32([0x01; 32]),
            None,
            &burst_192,
        );
        assert_eq!(
            dag_ep0.min_difficulty_q8,
            (rules.min_cpu_zero_bits + 1) * DIFFICULTY_Q8_ONE_BIT
        );
        let dag_ep20_unpinned =
            new_share_dag_with_history(&schedule, EpochId(20), Hash32([0x01; 32]), &burst_192);
        assert_eq!(
            dag_ep20_unpinned.min_difficulty_q8, at_192,
            "epoch > 0 with prev_difficulty_q8=None must not silently clamp a 24-bit chain to floor+1"
        );
        // Explicit persisted prior difficulty steps upward by +1 bit/epoch from `prev_q8`.
        for ep in [EpochId(1), EpochId(20), EpochId(1_000)] {
            let dag_explicit = new_share_dag_with_bounded_history(
                &schedule,
                ep,
                Hash32([0x01; 32]),
                Some(prev_q8),
                &burst_192,
            );
            assert_eq!(
                dag_explicit.min_difficulty_q8,
                prev_q8 + MAX_UPWARD_EPOCH_STEP_Q8,
                "SR-16 +1 bit/epoch cap must hold at epoch {}",
                ep.0
            );
        }

        // On Mainnet (`edge_relay_rewards: true` + `EDGE_RELAY_ACTIVATED: true`), zero-PoW
        // unauthenticated EdgeRelay spam is rejected, while verified receipt-bundle or PoW-backed
        // EdgeRelay shares are admitted; on LocalDevnet (`edge_relay_rewards: false`), all
        // EdgeRelay shares are refused.
        let mut dag_main =
            new_share_dag_with_history(&schedule, EpochId(1), Hash32([0x01; 32]), &burst_192);
        let unauth_relay_share = ComputeShare::new_edge_relay_share(
            EpochId(1),
            kp.address(),
            vec![],
            1,
            Hash32([0xaa; 32]),
        )
        .unwrap();
        assert!(
            dag_main.submit_share(unauth_relay_share.clone()).is_err(),
            "unauthenticated zero-PoW EdgeRelay spam must be rejected"
        );
        let auth_relay_share = ComputeShare::mine_edge_relay_share(
            EpochId(1),
            &Hash32([0x01; 32]),
            kp.address(),
            vec![],
            1,
            Hash32([0xaa; 32]),
            dag_main.effective_edge_relay_pow_bits(),
        )
        .expect("mine authenticated EdgeRelay share");
        dag_main.add_eligible_edge_relay(kp.address());
        assert!(dag_main.submit_share(auth_relay_share.clone()).is_ok());

        let devnet = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut dag_dev = new_share_dag_with_history(&devnet, EpochId(1), Hash32([0x01; 32]), &[]);
        assert!(dag_dev.submit_share(unauth_relay_share).is_err());
        assert!(dag_dev.submit_share(auth_relay_share).is_err());
    }

    #[test]
    fn h03_post_blackout_16_to_191_laptops_recover_smoothly_without_sawtooth_stalls() {
        let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let rules = *schedule.rules_at(EpochId(0));
        let floor_q8 = rules.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT; // 13 * 256 = 3328
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x7c; 32]);
        let pk = kp.public_key();

        let make_at_bits =
            |n: usize, zero_bits: u32| -> Vec<(ComputeShare, PublicKey, PublicKey)> {
                let mut digest = [0xffu8; 32];
                let full_bytes = (zero_bits / 8) as usize;
                let rem_bits = zero_bits % 8;
                for b in digest.iter_mut().take(full_bytes) {
                    *b = 0;
                }
                if rem_bits > 0 && full_bytes < 32 {
                    digest[full_bytes] = 0xffu8 >> rem_bits;
                }
                (0..n)
                    .map(|i| {
                        (
                            ComputeShare {
                                id: Hash32([(i & 0xff) as u8; 32]),
                                epoch: EpochId(10),
                                author: kp.address(),
                                parents: vec![],
                                work: WorkProof::CpuVm {
                                    nonce: i as u64,
                                    digest: Hash32(digest),
                                },
                                verified_weight: 50,
                                signal_bits: 0,
                                reward: None,
                                vrf_anchor: [0u8; 32],
                                shard_id: 0,
                                extra_nonce: 0,
                                release_digest: None,
                            },
                            pk,
                            pk,
                        )
                    })
                    .collect()
            };

        // 1. For every surviving-laptop count in 16..=191 after blackout decay to 9 bits (< 13 bits),
        //    difficulty MUST stay smoothly below floor_q8 (NO +4-bit snap back to 13 bits!).
        let nine_bits_q8 = 9 * DIFFICULTY_Q8_ONE_BIT;
        for laptops in [16usize, 32, 50, 100, 150, 191] {
            let shares = make_at_bits(laptops, 9);
            let next_raw = derive_epoch_difficulty_q8(&rules, &shares);
            assert!(
                next_raw <= nine_bits_q8 + DIFFICULTY_Q8_ONE_BIT / 4 && next_raw < floor_q8,
                "{laptops} surviving laptops at 9 bits snapped upward to {next_raw} (floor={floor_q8})"
            );
            assert!(
                next_raw >= EMERGENCY_DIFFICULTY_FLOOR_Q8,
                "must stay above emergency floor"
            );
            let next_bounded =
                derive_epoch_difficulty_bounded_q8(&rules, Some(nine_bits_q8), &shares);
            assert!(
                next_bounded <= nine_bits_q8,
                "bounded sparse epoch for {laptops} laptops must never jump above prev_q8"
            );
        }

        // 2. When 192+ shares return while still below floor_q8 (9 bits), recovery ramps smoothly
        //    by +0.25 bits/epoch (<= +1.00 bit/epoch), NEVER snapping +4 bits straight to 13 bits!
        let mut cur_q8 = 9 * DIFFICULTY_Q8_ONE_BIT;
        for step in 0..16 {
            let cur_bits = cur_q8 / DIFFICULTY_Q8_ONE_BIT;
            let recovery_shares = make_at_bits(DEFAULT_TARGET_EPOCH_SHARES, cur_bits);
            let next_q8 =
                derive_epoch_difficulty_bounded_q8(&rules, Some(cur_q8), &recovery_shares);
            assert!(
                next_q8 >= cur_q8,
                "recovery with >= 192 shares must not drop at step {step}"
            );
            assert!(
                next_q8 - cur_q8 <= MAX_UPWARD_EPOCH_STEP_Q8,
                "recovery step {step} exceeded +1 bit/epoch cap: {cur_q8} -> {next_q8}"
            );
            assert!(
                next_q8 <= floor_q8,
                "recovery below floor must not overshoot floor_q8"
            );
            cur_q8 = next_q8;
        }
    }

    #[test]
    fn s2_2_4_dead_man_silence_decay_at_75_bits_reaches_emergency_floor() {
        let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let rules = *schedule.rules_at(EpochId(0));
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x75; 32]);
        let pk = kp.public_key();

        // Construct >= 192 CPU shares at z = 75 leading zero bits (bytes 0..9 = 0x00,
        // byte 9 = 0x1f -> 9 * 8 + 3 = 75 leading zero bits, exceeding the old 67-bit ceiling!).
        let mut digest_75 = [0xffu8; 32];
        for b in digest_75.iter_mut().take(9) {
            *b = 0;
        }
        digest_75[9] = 0x1f;
        assert_eq!(Hash32(digest_75).leading_zeros(), 75);

        let high_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = (0
            ..DEFAULT_TARGET_EPOCH_SHARES)
            .map(|i| {
                (
                    ComputeShare {
                        id: Hash32([(i & 0xff) as u8; 32]),
                        epoch: EpochId(100),
                        author: kp.address(),
                        parents: vec![],
                        work: WorkProof::CpuVm {
                            nonce: i as u64,
                            digest: Hash32(digest_75),
                        },
                        verified_weight: 100,
                        signal_bits: 0,
                        reward: None,
                        vrf_anchor: [0u8; 32],
                        shard_id: 0,
                        extra_nonce: 0,
                        release_digest: None,
                    },
                    pk,
                    pk,
                )
            })
            .collect();

        let prev_75_q8 = 75 * DIFFICULTY_Q8_ONE_BIT;
        // At 64 silent intervals, difficulty is still > EMERGENCY_DIFFICULTY_FLOOR_Q8 (11 bits).
        let at_64 = derive_decayed_difficulty_q8(&rules, &high_shares, 64);
        assert!(at_64 > EMERGENCY_DIFFICULTY_FLOOR_Q8);
        let bounded_at_64 =
            derive_decayed_difficulty_bounded_q8(&rules, Some(prev_75_q8), &high_shares, 64);
        assert!(bounded_at_64 > EMERGENCY_DIFFICULTY_FLOOR_Q8);

        // Past 72+ silent intervals (up to 256 and u64::MAX), BOTH unbounded and bounded decay
        // cleanly all the way down to `EMERGENCY_DIFFICULTY_FLOOR_Q8` (3.0 zero bits), proving
        // global blackout recovery works above z = 67.0 zero bits without overflow.
        for intervals in [73u64, 100, 256, 10_000, u64::MAX] {
            assert_eq!(
                derive_decayed_difficulty_q8(&rules, &high_shares, intervals),
                EMERGENCY_DIFFICULTY_FLOOR_Q8,
                "unbounded silence decay stalled at intervals={intervals}"
            );
            assert_eq!(
                derive_decayed_difficulty_bounded_q8(
                    &rules,
                    Some(prev_75_q8),
                    &high_shares,
                    intervals,
                ),
                EMERGENCY_DIFFICULTY_FLOOR_Q8,
                "bounded silence decay stalled at intervals={intervals}"
            );
        }
    }

    /// `DA-P3-5`: A `CpuVm` share naming an active `EdgeRelay` author as its `reward` beneficiary
    /// MUST NEVER evict that relay author from `share_meta` inside `take_peer_share`.
    #[test]
    fn da_p3_5_take_peer_share_retains_active_edge_relay_author_when_named_as_cpu_reward_beneficiary()
     {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.reward_bound_shares = true;
            })
            .expect("test schedule");
        let epoch = EpochId(1);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32([0x44; 32]));
        let r1 = rules.rules_at(epoch);

        let relay_wallet = Keypair::from_seed(SignatureScheme::Ed25519, [0x51; 32]);
        let miner_node = Keypair::from_seed(SignatureScheme::Ed25519, [0x52; 32]);
        let relay_addr = relay_wallet.address();
        assert_ne!(relay_addr, miner_node.address());

        let mut share_dag = new_share_dag(&rules, epoch, seed);
        share_dag.add_eligible_edge_relay(relay_addr);
        let pow_bits = share_dag.effective_edge_relay_pow_bits();
        let relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_addr,
            Vec::new(),
            3,
            Hash32([0x77; 32]),
            pow_bits,
        )
        .expect("authenticated relay share");
        share_dag.submit_share(relay_share).unwrap();
        assert!(share_dag.has_active_edge_relay(&relay_addr));
        assert_eq!(share_dag.worker_weight(&relay_addr), 0);

        let mut share_meta = BTreeMap::new();
        share_meta.insert(
            relay_addr,
            (relay_wallet.public_key(), relay_wallet.public_key()),
        );

        // Miner submits a CpuVm share whose reward beneficiary IS `relay_addr`.
        let cpu_share = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner_node.address(),
            Some(relay_addr),
            Vec::new(),
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        assert!(take_peer_share(
            &rules,
            epoch,
            &mut share_dag,
            &mut share_meta,
            &cpu_share,
            miner_node.public_key(),
            relay_wallet.public_key(),
        ));
        assert!(
            share_meta.contains_key(&relay_addr),
            "DA-P3-5: active EdgeRelay author must remain in share_meta when a CpuVm share names it as reward beneficiary"
        );
        assert!(share_meta.contains_key(&miner_node.address()));
    }
}
