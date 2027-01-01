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

//! The chain of certified seals, and how a node that catches up checks it.
//!
//! A node that falls behind must not take a peer's word for the epoch, its seed or its
//! committee, nor for the ledger it would adopt (audit finding XCR-04). It checks instead a
//! chain of seal headers from a point it already trusts: Epoch 0's seal, valid by its work, or
//! the latest seal it applied itself. Each later seal must carry the certificate of the
//! committee the seal before it elected, and names in its header the committee it elects in
//! turn, so trust is handed from committee to committee and never taken from the peer.
//!
//! A ledger snapshot is taken right after one of those seals. The ledger's state root cannot be
//! in a seal's id (instant payments are not ordered by seals), so it is attested by the next
//! seal's certificate: its precommits name the state root each signer held when it applied the
//! seal, and a snapshot is adopted only when precommits holding more than a third of that
//! committee's weight name its root ([`check_certified_snapshot`]). Members holding less than a
//! third may be faulty, so at least one honest member held exactly that state.
//!
//! **Checkpoints.** Walking every seal from Epoch 0 grows without bound (each certificate holds
//! up to 21 hybrid signatures, about 50 KB). Every [`checkpoint_interval`] epochs, the members of
//! the committee that the previous checkpoint seal elected also sign a handover to the new
//! checkpoint seal ([`HandoverCertificate`]). A chain may then go from one checkpoint to the
//! next with a single link proven by that handover ([`SealProof::Handover`]), so a joiner checks
//! one link per checkpoint interval plus the seals since the last checkpoint, and a node keeps
//! only those. Trust still passes only from a committee to the committee it elected or vouched
//! for, starting from a seal the joiner already trusts.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_consensus::{
    HandoverCertificate, MAINNET_GENESIS_CONVERGENCE_EPOCHS, MAINNET_GENESIS_UNIX, NetworkProfile,
    QuorumCommittee, QuorumMember, RuleSchedule, SealCertificate,
};
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_ponc::{ComputeShare, DIFFICULTY_Q8_ONE_BIT, PoncVmConfig, physical_share_work_u128};
use xcr_primitives::{
    Address, Amount, ChainDomain, DigestWidth, EpochId, Hash32, SecurityEndurancePool,
    StateCommitment,
};
use xcr_wire_protocol::p2p::{MAX_EPOCH_SEAL_SHARES, SealHeader, SealReserves};

use crate::epoch::prolonged_silence_elapsed_intervals;
use crate::seal::{
    RelaySealContext, SEAL_TIME_MAX_AHEAD_SECS, SealShares, SupplyBeforeSeal, committee_root,
    seal_chain_domain_hash, seal_outcome, seal_outcome_with_relay_context, try_seal_body_digest_v3,
    try_seal_header_id, verify_seal_shares_with_bounded_decay,
    verify_seal_shares_with_zk_verifier_and_eligible_relays,
};

/// Canonical Mainnet `Epoch 0` seal pin (`None` prior to launch; set in the first post-launch
/// release to refuse costless post-launch Sybil `Epoch 0` seal forgeries, `CONS-02`).
pub const MAINNET_GENESIS_SEAL_ID: Option<Hash32> = None;

/// Deterministic Mainnet Genesis Convergence Window (`60` epochs = 1 hour) during which disjoint
/// zero-seed islands anchored to the same `ChainDomain` + Bitcoin genesis checkpoint converge onto
/// the strictly heavier cumulative physical-PoNC-work chain (`[LB-1]`).
pub const GENESIS_CONVERGENCE_EPOCHS: u64 = MAINNET_GENESIS_CONVERGENCE_EPOCHS;

/// Validates that an `Epoch 0` genesis seal respects the network's minimum open mining window
/// (`min_genesis_open_secs`: `1,800` s on Mainnet, `120` s on TestnetBeta, `0` s on LocalDevnet)
/// after the Bitcoin genesis unlock timestamp (`[LB-2]`, `P-C02`).
///
/// On [`NetworkProfile::Mainnet`], `btc_genesis_unlock_unix` is **strictly required** (`Some`);
/// missing unlock timestamps fail closed instead of falling back to `MAINNET_GENESIS_UNIX`.
pub fn validate_genesis_open_window(
    network: NetworkProfile,
    seal_time_unix: u64,
    btc_genesis_unlock_unix: Option<u64>,
) -> Result<(), ChainRejected> {
    let min_open = network.min_genesis_open_secs();
    if min_open == 0 {
        return Ok(());
    }
    let unlock_base = match (network, btc_genesis_unlock_unix) {
        (NetworkProfile::Mainnet, Some(t)) => t.max(MAINNET_GENESIS_UNIX),
        (NetworkProfile::Mainnet, None) => {
            return Err(ChainRejected(
                "Mainnet Epoch 0 requires a verified Bitcoin genesis unlock timestamp",
            ));
        }
        (_, Some(t)) => t,
        (_, None) => return Ok(()),
    };
    let earliest_legal = unlock_base.saturating_add(min_open);
    if seal_time_unix < earliest_legal {
        return Err(ChainRejected(
            "Epoch 0's seal closed before the minimum genesis open mining window elapsed",
        ));
    }
    Ok(())
}

/// Wall-clock-bound [`validate_genesis_open_window`] (`P-C02`): rejects future-dated genesis seals
/// (`seal_time_unix > now_unix + SEAL_TIME_MAX_AHEAD_SECS`) AND requires BOTH `seal_time_unix` and
/// the local wall clock `now_unix` to clear the minimum genesis open window so 3 Sybils cannot
/// bypass `MIN_GENESIS_OPEN_SECS` (`1,800` s) by forging `header.time_unix = T_conf + 1_800` at
/// `now_unix = T_conf + 1`.
pub fn validate_genesis_open_window_at(
    network: NetworkProfile,
    seal_time_unix: u64,
    now_unix: u64,
    btc_genesis_unlock_unix: Option<u64>,
) -> Result<(), ChainRejected> {
    if seal_time_unix > now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) {
        return Err(ChainRejected(
            "a seal is dated ahead of the local wall clock",
        ));
    }
    validate_genesis_open_window(network, seal_time_unix, btc_genesis_unlock_unix)?;
    validate_genesis_open_window(network, now_unix, btc_genesis_unlock_unix)?;
    Ok(())
}

/// Hard physical upper bound on the un-normalized PoNC work (`u128`) a single epoch seal may ever
/// legitimately produce (`MAX_EPOCH_SEAL_SHARES * 2^108 * mem_mib_factor`, `S2-2.2`, `P-C01`).
///
/// Delegates directly to [`xcr_ponc::max_epoch_physical_work_for_vm_u128`] so a valid lucky
/// `CpuVm` share with `z in 106..=108` leading zero bits is never falsely rejected by
/// [`check_seal_link`], while forged `u128::MAX` and physically impossible `cumulative_ponc_work`
/// jumps remain unconditionally blocked on every `Certified` / `Handover` link.
#[inline]
pub const fn max_epoch_physical_work_u128(vm_config: &PoncVmConfig) -> u128 {
    xcr_ponc::max_epoch_physical_work_for_vm_u128(MAX_EPOCH_SEAL_SHARES as u128, vm_config)
}

/// Global hard ceiling on cumulative physical PoNC work accepted in a
/// [`VerifiedRecursiveCheckpoint`] (`2^124 - 1`, `RA2-CRIT-03`), ensuring `u128::MAX - 1`
/// fork-choice work poisoning is unconditionally rejected at every epoch while leaving `16x`
/// headroom below `u128::MAX` for MESS multiplication and exceeding 1,000 years of planetary
/// memory-hard PoNC by `> 10^13x`.
pub const MAX_RECURSIVE_CHECKPOINT_CUMULATIVE_WORK_U128: u128 = u128::MAX >> 4;

/// Realistic hard upper bound on cumulative physical PoNC work (`u128`) at `anchor_epoch`
/// (`RA2-CRIT-03`):
/// `min((anchor_epoch.0 + 1) * max_epoch_physical_work_u128(vm_config), MAX_RECURSIVE_CHECKPOINT_CUMULATIVE_WORK_U128)`.
///
/// Any valid single-epoch (`max_epoch_physical_work_u128`) or multi-century chain passes cleanly,
/// while forged `u128::MAX - 1` and physically impossible work jumps fail closed at every epoch.
#[inline]
pub const fn max_cumulative_physical_work_at_epoch_u128(
    anchor_epoch: EpochId,
    vm_config: &PoncVmConfig,
) -> u128 {
    let per_epoch = max_epoch_physical_work_u128(vm_config);
    let epochs_inclusive = (anchor_epoch.0 as u128).saturating_add(1);
    let scaled = per_epoch.saturating_mul(epochs_inclusive);
    if scaled < MAX_RECURSIVE_CHECKPOINT_CUMULATIVE_WORK_U128 {
        scaled
    } else {
        MAX_RECURSIVE_CHECKPOINT_CUMULATIVE_WORK_U128
    }
}

/// Canonical proof suite ID for verified recursive STARK / fold finality checkpoints (`S2-3.3`).
pub const RECURSIVE_CHECKPOINT_PROOF_SUITE_ID: u8 = 0x04;

/// Verified recursive-proof checkpoint anchor (`S2-3.3`, Suite `0x04`) behind which historical
/// `HandoverCertificate` links have been compacted out of [`SealChain`] so a 1,000-year full
/// node stores `O(1)` links instead of `365,000` daily handovers (`18.6–467 GB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveCheckpointAnchor {
    /// Epoch of the verified recursive checkpoint seal.
    pub anchor_epoch: EpochId,
    /// Verified checkpoint seal ID (`anchor_link.seal_id(chain)`).
    pub anchor_seal_id: Hash32,
    /// Verified ledger / recursive-checkpoint state root at `anchor_epoch`.
    pub anchor_root: Hash32,
    /// Verified `committee_root` of the committee elected by `anchor_link` for
    /// `EpochId(anchor_epoch.0 + 1)`.
    pub anchor_committee_root: Hash32,
    /// Proof suite ID that attested this checkpoint (default [`RECURSIVE_CHECKPOINT_PROOF_SUITE_ID`] = `0x04`).
    pub proof_suite_id: u8,
}

/// Cryptographic share/body witness binding a certified epoch seal's shares directly to
/// `header.body_digest` and `header.cumulative_ponc_work` (`P-C01`).
///
/// Without a verified [`EpochWorkWitness`], a `SealProof::Certified` or `SealProof::Handover`
/// link NEVER inflates a chain's verified `cumulative_work`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochWorkWitness {
    pub ops: Vec<Hash32>,
    pub reserves: SealReserves,
    pub settled_fees: Amount,
    pub shares: SealShares,
    pub trailing_fee_ems_after_bits: Option<u128>,
    pub prev_difficulty_q8: Option<u32>,
    pub prev_seal_shares: SealShares,
    pub silent_intervals: u64,
}

/// Deterministic fork-choice comparator for zero-seed multi-island genesis convergence (`[LB-1]`,
/// `[C-03]`): returns `true` iff `(candidate_work, candidate_epoch0_seal_id)` strictly beats
/// `(local_work, local_epoch0_seal_id)` by:
/// 1. Strictly higher cumulative physical PoNC work (`candidate_work > local_work`), OR
/// 2. On an exact physical-work tie, strictly lower `epoch_0_seal_id` (lexicographic bytes),
///    guaranteeing symmetric total-order convergence across all islands.
#[inline]
pub fn rival_chain_beats_local_in_convergence(
    local_work: u128,
    local_epoch0_seal_id: &Hash32,
    candidate_work: u128,
    candidate_epoch0_seal_id: &Hash32,
) -> bool {
    candidate_work > local_work
        || (candidate_work == local_work
            && candidate_epoch0_seal_id.as_bytes() < local_epoch0_seal_id.as_bytes())
}

/// Why a chain of seals was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainRejected(pub &'static str);

impl core::fmt::Display for ChainRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

/// Epochs between two checkpoints: a checkpoint seal is the seal of an epoch that is a
/// multiple of this (Epoch 0's seal is the first). About a day on the public networks (one
/// epoch a minute) and a few seconds on a development network.
pub const fn checkpoint_interval(network: NetworkProfile) -> u64 {
    match network {
        NetworkProfile::Mainnet | NetworkProfile::TestnetBeta => 1_440,
        NetworkProfile::LocalDevnet => 8,
    }
}

/// Whether the seal of `epoch` is a checkpoint seal on `network`.
pub const fn is_checkpoint(network: NetworkProfile, epoch: EpochId) -> bool {
    epoch.0.is_multiple_of(checkpoint_interval(network))
}

/// Modified Exponential Subjective Scoring (MESS, `C-04`, `A2-MED-01`): returns the minimum
/// cumulative PoNC work threshold a surprise rival chain delayed by `delay_secs` must strictly
/// exceed to overtake `local_work`:
/// `local_work * (1 + min(31, ceil(delay_secs / base_secs)^2))`.
///
/// Uses ceiling division (`div_ceil`) and overflow-free `u128` saturating arithmetic so any
/// non-zero delay (`delay_secs >= 1`) incurs at least a `2x` penalty (eliminating the `59s`
/// zero-penalty bypass). When `delay_secs == 0`, returns `local_work`; when `base_secs == 0`
/// and `delay_secs > 0`, applies the maximum `32x` multiplier.
pub const fn mess_required_work(local_work: u128, delay_secs: u64, base_secs: u64) -> u128 {
    if delay_secs == 0 {
        return local_work;
    }
    let penalty: u128 = if base_secs == 0 {
        31
    } else {
        let ratio = delay_secs.div_ceil(base_secs);
        let r = ratio as u128;
        let sq = r.saturating_mul(r);
        if sq > 31 { 31 } else { sq }
    };
    local_work.saturating_mul(1 + penalty)
}

/// What proves one seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealProof {
    /// Epoch 0's seal, valid by the work of its shares (no committee exists before it).
    Genesis(SealShares),
    /// A later seal: precommits of its epoch's committee worth a quorum.
    Certified(SealCertificate),
    /// A checkpoint seal, vouched for by the committee the previous checkpoint seal elected
    /// (see the module documentation). It follows that previous checkpoint seal directly.
    Handover(HandoverCertificate),
}

/// One seal in the chain: its header, what proves it, and the committee it elects for the next
/// epoch (address, key, voting weight, in address order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealLink {
    pub header: SealHeader,
    pub proof: SealProof,
    pub next_committee: Vec<(Address, PublicKey, u64)>,
}

impl SealLink {
    /// Fallible seal id on `chain`, failing closed if `self.header` cannot be canonically encoded.
    pub fn try_seal_id(&self, chain: &ChainDomain) -> Result<Hash32, &'static str> {
        try_seal_header_id(chain, &self.header)
    }

    /// The seal's id on `chain`.
    pub fn seal_id(&self, chain: &ChainDomain) -> Hash32 {
        crate::seal::seal_header_id(chain, &self.header)
    }

    /// The committee this seal elects, as a [`QuorumCommittee`] (without key bundles).
    pub fn elected_committee(&self) -> QuorumCommittee {
        QuorumCommittee::new(
            EpochId(self.header.epoch.0.saturating_add(1)),
            self.next_committee
                .iter()
                .map(|&(address, public_key, weight)| QuorumMember {
                    address,
                    public_key,
                    weight,
                    wan_rtt_ms: 165,
                })
                .collect(),
        )
    }

    /// Strictly validates `self.header.epoch.0.checked_add(1)` and constructs the elected
    /// [`QuorumCommittee`] via [`QuorumCommittee::try_new`] (`CONS-03`, `CONS-06`).
    pub fn try_elected_committee(&self) -> Option<QuorumCommittee> {
        let next_epoch = EpochId(self.header.epoch.0.checked_add(1)?);
        QuorumCommittee::try_new(
            next_epoch,
            self.next_committee
                .iter()
                .map(|&(address, public_key, weight)| QuorumMember {
                    address,
                    public_key,
                    weight,
                    wan_rtt_ms: 165,
                })
                .collect(),
        )
    }

    /// The seats of `committee`, as a link lists them.
    pub fn seats_of(committee: &QuorumCommittee) -> Vec<(Address, PublicKey, u64)> {
        committee
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect()
    }
}

/// Where a chain of seals has got to: the last seal checked and what it leads to.
#[derive(Clone, Debug)]
pub struct ChainTip {
    /// The epoch the last seal opened (Epoch 0 before any seal).
    pub next_epoch: EpochId,
    /// The last seal's id (zero before any seal).
    pub seal_id: Hash32,
    /// The seed of `next_epoch`.
    pub next_epoch_seed: Hash32,
    /// The committee of `next_epoch` (none before Epoch 0 is sealed).
    pub committee: Option<QuorumCommittee>,
    /// The time the last seal carries (zero before any seal).
    pub time_unix: u64,
    /// The Security Endurance Pool after the last seal.
    pub endurance: Amount,
    /// Cryptographically verified cumulative physical PoNC work along this chain (`CONS-02`,
    /// `P-C01`). Only `SealProof::Genesis` shares and certified links verified with an
    /// [`EpochWorkWitness`] contribute to this value; self-asserted header claims NEVER inflate it.
    pub cumulative_work: u128,
    /// Latest monotonically checked `header.cumulative_ponc_work` observed along this chain
    /// (bounded by [`max_epoch_physical_work_u128`]; never trusted for rival fork-choice).
    pub claimed_header_work: u128,
}

impl ChainTip {
    /// The start of the chain: nothing sealed yet, Epoch 0 with seed `epoch0_seed`.
    pub fn genesis(epoch0_seed: Hash32) -> Self {
        Self {
            next_epoch: EpochId(0),
            seal_id: Hash32::ZERO,
            next_epoch_seed: epoch0_seed,
            committee: None,
            time_unix: 0,
            endurance: Amount::ZERO,
            cumulative_work: 0,
            claimed_header_work: 0,
        }
    }

    /// The tip after `link`, which must already have been checked against this tip.
    ///
    /// Prefer [`Self::after_with_rules`] or [`Self::after_with_vm`] whenever the network's
    /// [`PoncVmConfig`] is known so Mainnet's 2 MiB scratchpad factor is preserved.
    pub fn after(chain: &ChainDomain, link: &SealLink) -> Self {
        Self::after_with_vm(chain, link, &PoncVmConfig::devnet_profile())
    }

    /// [`Self::after`] using `rules.rules_at(link.header.epoch).ponc_vm` and overflow-safe
    /// saturating accumulation.
    pub fn after_with_rules(chain: &ChainDomain, rules: &RuleSchedule, link: &SealLink) -> Self {
        let vm_config = rules.rules_at(link.header.epoch).ponc_vm;
        Self::after_with_vm(chain, link, &vm_config)
    }

    /// [`Self::after`] parameterized by an explicit [`PoncVmConfig`] with saturating sum
    /// (never panicking on overflow).
    ///
    /// `RA2-LOW-01`: Only `SealProof::Genesis(shares)` contributes verified physical share work;
    /// `SealProof::Certified` and `SealProof::Handover` links add `0` unverified work (self-asserted
    /// `link.header.cumulative_ponc_work` is recorded in `claimed_header_work` only and NEVER copied
    /// into `cumulative_work` without an [`EpochWorkWitness`]).
    pub fn after_with_vm(chain: &ChainDomain, link: &SealLink, vm_config: &PoncVmConfig) -> Self {
        let cumulative_work: u128 = match &link.proof {
            SealProof::Genesis(shares) => shares
                .iter()
                .map(|(sh, _, _)| physical_share_work_u128(sh, vm_config))
                .fold(0u128, u128::saturating_add),
            SealProof::Certified(_) | SealProof::Handover(_) => 0,
        };
        let claimed_header_work = if link.header.cumulative_ponc_work > 0 {
            link.header.cumulative_ponc_work
        } else {
            cumulative_work
        };
        Self {
            next_epoch: EpochId(link.header.epoch.0.saturating_add(1)),
            seal_id: link.seal_id(chain),
            next_epoch_seed: link.header.next_epoch_seed,
            committee: Some(link.elected_committee()),
            time_unix: link.header.time_unix,
            endurance: link.header.endurance_after,
            cumulative_work,
            claimed_header_work,
        }
    }
}

/// Attaches every bundle in `bundles` that belongs to a member of `committee`.
fn attach_bundles(committee: &mut QuorumCommittee, bundles: &BTreeMap<Address, HybridKeyBundle>) {
    for member in committee.members_missing_key_bundles() {
        if let Some(bundle) = bundles.get(&member) {
            committee.attach_key_bundle(bundle);
        }
    }
}

/// Verifies `certificate` against `committee`.
///
/// The legacy `SR-20` prolonged-silence quorum step-down has been removed: this function **always**
/// enforces the strict Byzantine quorum `floor(2 * W / 3) + 1`, matching
/// [`SealCertificate::verify`], regardless of `_silent_intervals` or `_verified_cpu_shares`.
#[must_use]
pub fn verify_certificate_after_silence(
    chain: &ChainDomain,
    committee: &QuorumCommittee,
    certificate: &SealCertificate,
    _silent_intervals: u64,
    _verified_cpu_shares: usize,
) -> bool {
    if committee.epoch != certificate.epoch
        || certificate.precommits.is_empty()
        || certificate.precommits.len() > committee.members().len()
    {
        return false;
    }
    certificate.verify(chain, committee)
}

/// [`verify_certificate_after_silence`] enforcing `median_seal_clock` and `state_commitment_width`
/// policy on every precommit.
#[must_use]
pub fn verify_certificate_after_silence_with_policy(
    chain: &ChainDomain,
    committee: &QuorumCommittee,
    certificate: &SealCertificate,
    silent_intervals: u64,
    verified_cpu_shares: usize,
    require_clock_samples: bool,
    expected_width: DigestWidth,
) -> bool {
    if !certificate
        .precommits
        .iter()
        .all(|p| p.matches_policy(require_clock_samples, expected_width))
    {
        return false;
    }
    verify_certificate_after_silence(
        chain,
        committee,
        certificate,
        silent_intervals,
        verified_cpu_shares,
    )
}

/// Checks `link` against `tip` and returns the tip after it. `bundles` holds the hybrid
/// validator key bundles the certificate's signers need; `min_genesis_authors` is how many
/// distinct authors Epoch 0's seal needs (`min_quorum_peers`).
pub fn check_seal_link(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    let default_pin = if rules.network() == NetworkProfile::Mainnet {
        MAINNET_GENESIS_SEAL_ID
    } else {
        None
    };
    check_seal_link_with_genesis_pin(
        chain,
        rules,
        min_genesis_authors,
        default_pin,
        tip,
        link,
        bundles,
    )
}

pub fn check_seal_link_with_genesis_pin(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        None,
        None,
        None,
        tip,
        link,
        bundles,
    )
}

/// [`check_seal_link_with_genesis_pin`] with an explicit Bitcoin 6th-confirmation unlock timestamp
/// (`btc_genesis_unlock_unix`) enforcing `header.time_unix >= unlock_unix + min_genesis_open_secs`
/// on `Epoch 0` genesis seals (`[LB-2]`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_with_genesis_unlock_time(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        None,
        None,
        tip,
        link,
        bundles,
    )
}

/// Primary wall-clock-enforcing seal link verifier (`P-C01`, `P-C02`): enforces
/// `header.time_unix <= now_unix + SEAL_TIME_MAX_AHEAD_SECS` on every link and
/// [`validate_genesis_open_window_at`] on `Epoch 0` genesis links.
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_with_clock(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: u64,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        Some(now_unix),
        None,
        tip,
        link,
        bundles,
    )
}

/// Primary wall-clock- and share-witness-enforcing seal link verifier (`P-C01`, `P-C02`):
/// verifies `work_witness` (when supplied on a `Certified` link) directly against
/// `header.body_digest` and `header.cumulative_ponc_work` so verified physical PoNC work
/// accumulates cryptographically without trusting self-asserted headers.
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_with_witness_at(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: u64,
    work_witness: Option<&EpochWorkWitness>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        Some(now_unix),
        work_witness,
        tip,
        link,
        bundles,
    )
}

/// Checks a certified `link` after prolonged unsealed silence, verifying `recovery_shares`
/// against `(link.header.epoch, link.header.epoch_seed)` with silence-decayed difficulty and
/// real pre-halt `supply_before`.
///
/// The legacy `SR-20` reduced-quorum recovery has been removed:
/// - **Strict `floor(2W/3) + 1` quorum** is always enforced (never drops to `floor(W/2) + 1`).
/// - **Wall-clock bound** `link.header.time_unix <= now_unix + SEAL_TIME_MAX_AHEAD_SECS` is
///   enforced so a committee cannot fast-forward `time_unix` by 96h to forge a decayed seal.
/// - **Real pre-halt `supply_before`** is used instead of `SupplyBeforeSeal::default()`.
/// - **Exact `cumulative_ponc_work` & `endurance_after` binding (`06 HIGH-07`)**: recomputes
///   `tip.cumulative_work.saturating_add(outcome.epoch_physical_work_u128)` and
///   `outcome.endurance_after.balance` from `recovery_shares` — never trusting header fields
///   verbatim!
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_after_prolonged_silence(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    now_unix: u64,
    epoch_interval_secs: u64,
    prev_difficulty_q8: Option<u32>,
    supply_before: SupplyBeforeSeal,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    recovery_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Result<ChainTip, ChainRejected> {
    check_seal_link_after_prolonged_silence_with_context(
        chain,
        rules,
        min_genesis_authors,
        tip,
        link,
        bundles,
        now_unix,
        epoch_interval_secs,
        prev_difficulty_q8,
        supply_before,
        last_seal_shares,
        recovery_shares,
        None,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        None,
    )
}

/// [`check_seal_link_after_prolonged_silence`] with full recovery seal context (`proven_miners`,
/// `ops`, `reserves`, `settled_fees`, and optional `relay_context`) (`06 HIGH-07`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_link_after_prolonged_silence_with_context(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    now_unix: u64,
    epoch_interval_secs: u64,
    prev_difficulty_q8: Option<u32>,
    supply_before: SupplyBeforeSeal,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    recovery_shares: &[(ComputeShare, PublicKey, PublicKey)],
    proven_miners: Option<&BTreeSet<Address>>,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    relay_context: Option<&RelaySealContext>,
) -> Result<ChainTip, ChainRejected> {
    let default_pin = if rules.network() == NetworkProfile::Mainnet {
        MAINNET_GENESIS_SEAL_ID
    } else {
        None
    };
    let mut verified_recovery_work: Option<u128> = None;
    if let SealProof::Certified(_) = &link.proof {
        if link.header.time_unix > now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) {
            return Err(ChainRejected(
                "a recovery seal is dated ahead of the local wall clock",
            ));
        }
        // Compute prolonged silence strictly from monotonic wall-clock timestamps — NEVER from
        // `certificate.round`.
        let silent_intervals = prolonged_silence_elapsed_intervals(
            tip.time_unix,
            link.header.time_unix,
            epoch_interval_secs,
        );
        let committee_relays: Option<BTreeSet<Address>> = tip
            .committee
            .as_ref()
            .map(|c| c.members().iter().map(|m| m.address).collect());
        let verified = verify_seal_shares_with_zk_verifier_and_eligible_relays(
            rules,
            link.header.epoch,
            &link.header.epoch_seed,
            prev_difficulty_q8,
            last_seal_shares,
            recovery_shares,
            silent_intervals,
            None,
            committee_relays.as_ref(),
        )
        .map_err(|r| ChainRejected(r.0))?;
        let outcome = seal_outcome_with_relay_context(
            rules,
            link.header.epoch,
            &link.header.epoch_seed,
            settled_fees,
            supply_before,
            &verified,
            SecurityEndurancePool {
                balance: tip.endurance,
            },
            tip.committee.as_ref(),
            proven_miners,
            relay_context,
        );
        // [06 HIGH-07]: Compute exact `expected_cumulative` from verified recovery work matching
        // `seal_header_v2` — NEVER trust `link.header.cumulative_ponc_work` verbatim!
        let expected_cumulative = tip
            .claimed_header_work
            .max(tip.cumulative_work)
            .saturating_add(outcome.epoch_physical_work_u128);
        if link.header.cumulative_ponc_work != expected_cumulative {
            return Err(ChainRejected(
                "a recovery seal's cumulative PoNC work does not match its verified shares",
            ));
        }
        verified_recovery_work = Some(
            tip.cumulative_work
                .saturating_add(outcome.epoch_physical_work_u128),
        );
        if link.header.endurance_after != outcome.endurance_after.balance {
            return Err(ChainRejected(
                "a recovery seal's endurance_after does not match its verified settlement",
            ));
        }
        let expected_body = try_seal_body_digest_v3(
            ops,
            reserves,
            settled_fees,
            recovery_shares,
            outcome
                .uses_supply_line_body_v2
                .then_some(outcome.trailing_fee_ems_after_bits),
            outcome.relay_context_digest,
            outcome.payout_root,
            expected_cumulative,
            link.header.shard_id,
            link.header.chain_domain_hash,
            link.header.state_root,
        )
        .map_err(ChainRejected)?;
        if link.header.body_digest != expected_body {
            return Err(ChainRejected(
                "a recovery seal's body digest does not match its verified shares",
            ));
        }
        if outcome.next_epoch_seed != link.header.next_epoch_seed
            || committee_root(&outcome.next_committee) != link.header.next_committee_root
            || outcome.payout_root != link.header.payout_root
            || outcome.relay_context_digest != link.header.relay_context_digest
        {
            return Err(ChainRejected(
                "a recovery seal does not lead where its verified shares dictate",
            ));
        }
        let next_epoch = link
            .header
            .epoch
            .0
            .checked_add(1)
            .map(EpochId)
            .ok_or(ChainRejected("seal epoch overflow"))?;
        let cohort_retained_allowed = rules.rules_at(next_epoch).cohort_committee_rotation;
        for (addr, pk, _) in &link.next_committee {
            let backed_by_shares = verified
                .directory
                .binary_search_by(|(a, _, _)| a.cmp(addr))
                .is_ok_and(|idx| verified.directory[idx].1 == *pk);
            // `HI-02`: Under `cohort_committee_rotation`, non-mining incumbents retained from
            // `tip.committee` carry their prior `(address, public_key)` even when absent from
            // `recovery_shares`.
            let retained_incumbent = cohort_retained_allowed
                && tip
                    .committee
                    .as_ref()
                    .and_then(|c| c.get_member(addr))
                    .is_some_and(|m| m.public_key == *pk);
            if !backed_by_shares && !retained_incumbent {
                return Err(ChainRejected(
                    "the committee a seal elects is not backed by its verified shares",
                ));
            }
        }
        verify_committee_weight_cap(&link.next_committee)?;
    }
    let mut next_tip = check_seal_link_inner(
        chain,
        rules,
        min_genesis_authors,
        default_pin,
        None,
        Some(now_unix),
        None,
        tip,
        link,
        bundles,
    )?;
    if let Some(verified_work) = verified_recovery_work {
        next_tip.cumulative_work = verified_work;
    }
    Ok(next_tip)
}

#[allow(clippy::too_many_arguments)]
fn check_seal_link_inner(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: Option<u64>,
    work_witness: Option<&EpochWorkWitness>,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    let header = &link.header;
    // CONS-03: Reject `EpochId(u64::MAX)` before any arithmetic or committee construction.
    let next_epoch = header
        .epoch
        .0
        .checked_add(1)
        .map(EpochId)
        .ok_or(ChainRejected("seal epoch overflow"))?;
    // P-C02: Enforce wall-clock upper bound whenever `now_unix` is supplied.
    if let Some(now) = now_unix
        && header.time_unix > now.saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
    {
        return Err(ChainRejected(
            "a seal is dated ahead of the local wall clock",
        ));
    }

    if let SealProof::Handover(_) = &link.proof {
        // A skip link: from the checkpoint seal the tip is at to the next checkpoint seal. Its
        // previous seal and seed belong to seals it skips, so the handover vouches for them.
        let interval = checkpoint_interval(rules.network());
        let Some(from) = tip.next_epoch.0.checked_sub(1) else {
            return Err(ChainRejected("only Epoch 0's seal is proven by work"));
        };
        if !from.is_multiple_of(interval) || Some(header.epoch.0) != from.checked_add(interval) {
            return Err(ChainRejected(
                "a handover does not lead from one checkpoint to the next",
            ));
        }
    } else {
        if header.epoch != tip.next_epoch {
            return Err(ChainRejected("a seal is missing from the chain"));
        }
        if header.prev_seal_id != tip.seal_id {
            return Err(ChainRejected("a seal does not follow the seal before it"));
        }
        if header.epoch_seed != tip.next_epoch_seed {
            return Err(ChainRejected("a seal names the wrong epoch seed"));
        }
    }
    if header.time_unix < tip.time_unix {
        return Err(ChainRejected("a seal is dated before the seal before it"));
    }
    // CONS-08: Accommodate signalled `max_committee_members` upgrades across `Handover` skip-links
    // when intermediate epochs were skipped, while sequential links enforce exact `rules_at`.
    let max_members = if matches!(link.proof, SealProof::Handover(_)) {
        rules.max_signalled_committee_bound_at(next_epoch)
    } else {
        rules.rules_at(next_epoch).max_committee_members
    };
    if link.next_committee.is_empty()
        || link.next_committee.len() > max_members
        || link
            .next_committee
            .windows(2)
            .any(|pair| pair[0].0 >= pair[1].0)
    {
        return Err(ChainRejected("a seal elects a malformed committee"));
    }
    // CONS-06: Validate zero weights, public-key addresses, and `u64` weight-sum overflow via
    // `try_elected_committee` (`QuorumCommittee::try_new`) BEFORE certificate verification.
    let Some(elected) = link.try_elected_committee() else {
        return Err(ChainRejected("a seal elects a malformed committee"));
    };
    if elected.members().len() != link.next_committee.len() {
        return Err(ChainRejected("a seal elects a malformed committee"));
    }
    if committee_root(&elected) != header.next_committee_root {
        return Err(ChainRejected(
            "the committee a seal elects is not the one its header names",
        ));
    }
    let id = link.try_seal_id(chain).map_err(ChainRejected)?;
    let prev_claimed_work = tip.claimed_header_work.max(tip.cumulative_work);
    let (next_verified_work, next_claimed_work): (u128, u128) = match (&link.proof, &tip.committee)
    {
        (SealProof::Genesis(shares), None) => {
            if header.epoch != EpochId(0) || tip.seal_id != Hash32::ZERO {
                return Err(ChainRejected("only Epoch 0's seal is proven by work"));
            }
            // [LB-2] / [P-C02] Enforce the minimum genesis open mining window (`1,800` s on
            // Mainnet, `120` s on TestnetBeta, `0` s on LocalDevnet) AND wall-clock bound when
            // `now_unix` is supplied, requiring an explicit Bitcoin unlock timestamp on Mainnet.
            match now_unix {
                Some(now) => validate_genesis_open_window_at(
                    rules.network(),
                    header.time_unix,
                    now,
                    btc_genesis_unlock_unix,
                )?,
                None => validate_genesis_open_window(
                    rules.network(),
                    header.time_unix,
                    btc_genesis_unlock_unix,
                )?,
            }
            if let Some(pinned) = expected_genesis_seal_id
                && id != pinned
            {
                return Err(ChainRejected(
                    "Epoch 0's seal does not match the pinned genesis seal",
                ));
            }
            if header.chain_domain_hash != Hash32::ZERO
                && header.chain_domain_hash != seal_chain_domain_hash(chain)
            {
                return Err(ChainRejected("Epoch 0's seal names the wrong chain domain"));
            }
            let floor_q8 = rules
                .rules_at(EpochId(0))
                .min_cpu_zero_bits
                .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
            let verified = verify_seal_shares_with_bounded_decay(
                rules,
                EpochId(0),
                &header.epoch_seed,
                Some(floor_q8),
                &[],
                shares,
                0,
            )
            .map_err(|rejected| ChainRejected(rejected.0))?;
            if verified.cpu_voting_author_count() < min_genesis_authors.max(1) {
                return Err(ChainRejected(
                    "Epoch 0's seal carries work from too few authors",
                ));
            }
            let outcome = seal_outcome(
                rules,
                EpochId(0),
                &header.epoch_seed,
                Amount::ZERO,
                SupplyBeforeSeal::default(),
                &verified,
                SecurityEndurancePool {
                    balance: tip.endurance,
                },
            );
            // [C-03] Accumulate un-normalized physical PoNC expected work (NEVER divided by
            // `2^base_z`), preventing silence-decayed forks from beating honest Mainnet.
            let genesis_work = verified.dag.cumulative_physical_work_u128();
            let expected_body = try_seal_body_digest_v3(
                &[],
                &SealReserves::default(),
                Amount::ZERO,
                shares,
                outcome
                    .uses_supply_line_body_v2
                    .then_some(outcome.trailing_fee_ems_after_bits),
                outcome.relay_context_digest,
                outcome.payout_root,
                genesis_work,
                header.shard_id,
                header.chain_domain_hash,
                header.state_root,
            )
            .map_err(ChainRejected)?;
            if header.body_digest != expected_body {
                return Err(ChainRejected(
                    "Epoch 0's seal is not the one its header names",
                ));
            }
            if outcome.next_epoch_seed != header.next_epoch_seed
                || committee_root(&outcome.next_committee) != header.next_committee_root
                || outcome.endurance_after.balance != header.endurance_after
                || outcome.payout_root != header.payout_root
                || outcome.relay_context_digest != header.relay_context_digest
                || header.cumulative_ponc_work != genesis_work
            {
                return Err(ChainRejected(
                    "Epoch 0's seal does not lead where its header says",
                ));
            }
            (genesis_work, genesis_work)
        }
        (SealProof::Certified(certificate), Some(committee)) => {
            if committee.epoch != header.epoch
                || certificate.epoch != header.epoch
                || certificate.seal_id != id
            {
                return Err(ChainRejected("a certificate is for another seal"));
            }
            if header.cumulative_ponc_work < prev_claimed_work {
                return Err(ChainRejected("a seal's cumulative PoNC work decreased"));
            }
            let rules_at_epoch = rules.rules_at(header.epoch);
            let max_delta = max_epoch_physical_work_u128(&rules_at_epoch.ponc_vm);
            if header.cumulative_ponc_work == u128::MAX
                || header
                    .cumulative_ponc_work
                    .saturating_sub(prev_claimed_work)
                    > max_delta
            {
                return Err(ChainRejected(
                    "a seal's cumulative PoNC work exceeds the physical epoch upper bound",
                ));
            }
            let mut committee = committee.clone();
            attach_bundles(&mut committee, bundles);
            let verified_ok = certificate.verify_with_policy(
                chain,
                &committee,
                rules_at_epoch.median_seal_clock,
                rules_at_epoch.state_commitment_width,
            );
            if !verified_ok {
                return Err(ChainRejected(
                    "a seal's certificate is not signed by a quorum of its committee",
                ));
            }
            // P-C01: NEVER trust self-asserted `header.cumulative_ponc_work` on `Certified` links!
            // Only cryptographically verified shares bound to `header.body_digest` via an
            // `EpochWorkWitness` may advance `next_verified_work`.
            if let Some(witness) = work_witness {
                let committee_relays: BTreeSet<Address> =
                    committee.members().iter().map(|m| m.address).collect();
                let verified = verify_seal_shares_with_zk_verifier_and_eligible_relays(
                    rules,
                    header.epoch,
                    &header.epoch_seed,
                    witness.prev_difficulty_q8,
                    &witness.prev_seal_shares,
                    &witness.shares,
                    witness.silent_intervals,
                    None,
                    Some(&committee_relays),
                )
                .map_err(|r| ChainRejected(r.0))?;
                let verified_epoch_work = verified.dag.cumulative_physical_work_u128();
                let expected_cumulative = prev_claimed_work.saturating_add(verified_epoch_work);
                if header.cumulative_ponc_work != expected_cumulative {
                    return Err(ChainRejected(
                        "a certified seal's cumulative PoNC work does not match its verified shares",
                    ));
                }
                let expected_body = try_seal_body_digest_v3(
                    &witness.ops,
                    &witness.reserves,
                    witness.settled_fees,
                    &witness.shares,
                    witness.trailing_fee_ems_after_bits,
                    header.relay_context_digest,
                    header.payout_root,
                    expected_cumulative,
                    header.shard_id,
                    header.chain_domain_hash,
                    header.state_root,
                )
                .map_err(ChainRejected)?;
                if header.body_digest != expected_body {
                    return Err(ChainRejected(
                        "a certified seal's body digest does not match its verified shares",
                    ));
                }
                (
                    tip.cumulative_work.saturating_add(verified_epoch_work),
                    expected_cumulative,
                )
            } else {
                (tip.cumulative_work, header.cumulative_ponc_work)
            }
        }
        (SealProof::Handover(handover), Some(committee)) => {
            if handover.from_epoch.0.checked_add(1) != Some(tip.next_epoch.0)
                || handover.from_seal_id != tip.seal_id
                || handover.to_epoch != header.epoch
                || handover.to_seal_id != id
            {
                return Err(ChainRejected("a handover is for another seal"));
            }
            if header.cumulative_ponc_work < prev_claimed_work {
                return Err(ChainRejected("a seal's cumulative PoNC work decreased"));
            }
            let interval = checkpoint_interval(rules.network());
            let rules_at_epoch = rules.rules_at(header.epoch);
            let max_delta = max_epoch_physical_work_u128(&rules_at_epoch.ponc_vm)
                .saturating_mul(u128::from(interval));
            if header.cumulative_ponc_work == u128::MAX
                || header
                    .cumulative_ponc_work
                    .saturating_sub(prev_claimed_work)
                    > max_delta
            {
                return Err(ChainRejected(
                    "a seal's cumulative PoNC work exceeds the physical epoch upper bound",
                ));
            }
            let mut committee = committee.clone();
            attach_bundles(&mut committee, bundles);
            if !handover.verify_with_interval(chain, &committee, interval) {
                return Err(ChainRejected(
                    "a handover is not signed by a quorum of the checkpoint committee",
                ));
            }
            // P-C01: Handover links carry no per-epoch shares, so they NEVER inflate verified
            // `cumulative_work`.
            (tip.cumulative_work, header.cumulative_ponc_work)
        }
        (SealProof::Genesis(_), Some(_)) => {
            return Err(ChainRejected("only Epoch 0's seal is proven by work"));
        }
        (SealProof::Certified(_) | SealProof::Handover(_), None) => {
            return Err(ChainRejected("Epoch 0's seal must be proven by its work"));
        }
    };
    let mut next_tip = ChainTip::after_with_rules(chain, rules, link);
    next_tip.next_epoch = next_epoch;
    next_tip.committee = Some(elected);
    next_tip.cumulative_work = next_verified_work;
    next_tip.claimed_header_work = next_claimed_work;
    Ok(next_tip)
}

/// Whether a node whose only seal is an Epoch 0 that no certificate has followed yet may leave
/// it for the chain `links`, which starts from a different Epoch 0.
///
/// Epoch 0's seal is valid by work alone, so nodes that start a network together can each seal
/// one, and a seal elects the next committee from the authors it credits. `own` is the committee
/// the node's own Epoch 0 seal elected. While no certificate of `own` follows that seal, the node
/// holds it provisionally: it leaves it only for a chain that members of `own` holding **more
/// than a third** of its weight have signed, by a precommit in one of the chain's certificates or
/// a signature in one of its handovers. Members holding a third or less may be faulty, so at
/// least one honest member of the node's own committee follows that chain; and once that much of
/// `own` follows another chain, `own` can no longer certify a seal of the node's chain without
/// some of them signing twice. A minority that seals an Epoch 0 of its own, and certifies seals
/// after it among itself, therefore cannot pull the node over. The chain itself must still be
/// checked from Epoch 0 ([`check_seal_chain`]): this only decides whether the node may start
/// from Epoch 0 rather than from its own seal. "More work" plays no part.
pub fn backs_rival_genesis(chain: &ChainDomain, own: &QuorumCommittee, links: &[SealLink]) -> bool {
    let mut signers: BTreeMap<Address, u64> = BTreeMap::new();
    for link in links {
        let signed = match &link.proof {
            SealProof::Genesis(_) => continue,
            SealProof::Certified(certificate) => certificate.signers_in(chain, own),
            SealProof::Handover(handover) => handover.signers_in(chain, own),
        };
        signers.extend(signed);
    }
    let weight: u128 = signers.values().map(|w| u128::from(*w)).sum();
    weight * 3 > u128::from(own.total_weight())
}

/// Checks a chain of seals from a point this node already trusts, and returns the tips after
/// each seal it had not yet reached.
///
/// `trusted` lists the points this node trusts, latest first: the last seal it applied, the
/// last checkpoint seal it holds, and Epoch 0 ([`ChainTip::genesis`]). The chain is checked
/// from the latest of them it reaches: the link that opened that tip's epoch must have the
/// tip's seal id (a different one is a fork, which refuses the whole chain). A chain that keeps
/// only checkpoints and recent seals may skip a node's last seal; it must then reach the node's
/// last checkpoint seal instead. A gap, a link out of order or a fork refuses the whole chain.
pub fn check_seal_chain(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    let default_pin = if rules.network() == NetworkProfile::Mainnet {
        MAINNET_GENESIS_SEAL_ID
    } else {
        None
    };
    check_seal_chain_with_genesis_pin(
        chain,
        rules,
        min_genesis_authors,
        default_pin,
        trusted,
        links,
        bundles,
    )
}

pub fn check_seal_chain_with_genesis_pin(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    check_seal_chain_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        None,
        None,
        None,
        trusted,
        links,
        bundles,
    )
    .map(|(_, _, tips)| tips)
}

/// [`check_seal_chain_with_genesis_pin`] with an explicit Bitcoin 6th-confirmation unlock timestamp
/// enforcing the minimum genesis open mining window (`[LB-2]`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_chain_with_genesis_unlock_time(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    check_seal_chain_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        None,
        None,
        trusted,
        links,
        bundles,
    )
    .map(|(_, _, tips)| tips)
}

/// Primary wall-clock-enforcing seal-chain verifier (`P-C01`, `P-C02`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_chain_with_clock(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: u64,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    check_seal_chain_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        Some(now_unix),
        None,
        trusted,
        links,
        bundles,
    )
    .map(|(_, _, tips)| tips)
}

/// Primary wall-clock- and share-witness-enforcing seal-chain verifier (`P-C01`, `P-C02`).
#[allow(clippy::too_many_arguments)]
pub fn check_seal_chain_with_witnesses_at(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: u64,
    witnesses: &BTreeMap<EpochId, EpochWorkWitness>,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    check_seal_chain_inner(
        chain,
        rules,
        min_genesis_authors,
        expected_genesis_seal_id,
        btc_genesis_unlock_unix,
        Some(now_unix),
        Some(witnesses),
        trusted,
        links,
        bundles,
    )
    .map(|(_, _, tips)| tips)
}

#[allow(clippy::too_many_arguments)]
fn check_seal_chain_inner(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    now_unix: Option<u64>,
    witnesses: Option<&BTreeMap<EpochId, EpochWorkWitness>>,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<(usize, usize, Vec<ChainTip>), ChainRejected> {
    // CONS-03: Reject `EpochId(u64::MAX)` on any untrusted link upfront before matching `trusted`.
    if links
        .iter()
        .any(|link| link.header.epoch.0.checked_add(1).is_none())
    {
        return Err(ChainRejected("seal epoch overflow"));
    }
    let mut start = None;
    for (trusted_idx, from) in trusted.iter().enumerate() {
        if from.next_epoch == EpochId(0) {
            start = Some((trusted_idx, 0, from));
            break;
        }
        let Some(joined) = links
            .iter()
            .position(|link| link.header.epoch.0.checked_add(1) == Some(from.next_epoch.0))
        else {
            continue;
        };
        if links[joined].try_seal_id(chain).map_err(ChainRejected)? != from.seal_id {
            return Err(ChainRejected(
                "the chain forks from the seals this node has applied",
            ));
        }
        start = Some((trusted_idx, joined + 1, from));
        break;
    }
    let Some((trusted_idx, start, from)) = start else {
        return Err(ChainRejected(
            "the chain does not reach the last seal this node trusts",
        ));
    };
    let mut tip = from.clone();
    let mut tips = Vec::with_capacity(links.len() - start);
    for link in &links[start..] {
        let witness = witnesses.and_then(|w| w.get(&link.header.epoch));
        tip = check_seal_link_inner(
            chain,
            rules,
            min_genesis_authors,
            expected_genesis_seal_id,
            btc_genesis_unlock_unix,
            now_unix,
            witness,
            &tip,
            link,
            bundles,
        )?;
        tips.push(tip.clone());
    }
    Ok((trusted_idx, start, tips))
}

/// Checks a peer's catch-up snapshot: `links` from a point this node trusts (`trusted`, as for
/// [`check_seal_chain`]), through the seal the snapshot was taken right after and one more seal,
/// whose certificate attests the snapshot's state root. `staged_root` is the root this node computed itself from the
/// snapshot's state. Returns the tip at the snapshot (the seal it was taken after) and the
/// tips after every seal this node had not reached.
///
/// The snapshot is refused unless every link checks out and the last seal's certificate has
/// precommits holding more than a third of its committee's weight that name `staged_root`.
pub fn check_certified_snapshot(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    staged_root: &Hash32,
) -> Result<(ChainTip, Vec<ChainTip>), ChainRejected> {
    check_certified_snapshot_commitment(
        chain,
        rules,
        min_genesis_authors,
        trusted,
        links,
        bundles,
        &StateCommitment::v1(*staged_root),
    )
}

/// Checks a peer's catch-up snapshot against a versioned [`StateCommitment`]:
/// verifies the seal chain, checks that `staged_commitment.digest_width()` matches
/// `rules.rules_at(at_epoch).state_commitment_width`, and requires precommits holding more than a
/// third of the attesting committee's weight to attest `staged_commitment`.
pub fn check_certified_snapshot_commitment(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    staged_commitment: &StateCommitment,
) -> Result<(ChainTip, Vec<ChainTip>), ChainRejected> {
    let tips = check_seal_chain(chain, rules, min_genesis_authors, trusted, links, bundles)?;
    let (Some(last), true) = (links.last(), tips.len() >= 2) else {
        return Err(ChainRejected(
            "the chain does not reach past the seals this node has applied",
        ));
    };
    let at = &tips[tips.len() - 2];
    let SealProof::Certified(certificate) = &last.proof else {
        return Err(ChainRejected("no certificate attests the snapshot"));
    };
    let Some(committee) = at.committee.as_ref() else {
        return Err(ChainRejected("no committee attests the snapshot"));
    };
    let expected_width = rules.rules_at(last.header.epoch).state_commitment_width;
    if staged_commitment.digest_width() != expected_width {
        return Err(ChainRejected(
            "the snapshot's state commitment width does not match the rules in force",
        ));
    }
    if !certificate.attests_state_commitment(committee, staged_commitment) {
        return Err(ChainRejected(
            "the snapshot's state root is not the one the committee attests",
        ));
    }
    Ok((at.clone(), tips))
}

/// Enforces the BFT `< 1/3` single-entity voting weight cap (`<= total / 3` at `n == 3`,
/// strictly `3 * w < total` at `n >= 4`) on an elected committee seat list (`HI-04`).
pub fn verify_committee_weight_cap(
    seats: &[(Address, PublicKey, u64)],
) -> Result<(), ChainRejected> {
    if seats.len() >= 3 {
        let total: u128 = seats.iter().map(|&(_, _, w)| u128::from(w)).sum();
        let n = seats.len();
        if seats.iter().any(|&(_, _, w)| {
            if n >= 4 {
                u128::from(w) * 3 >= total
            } else {
                u128::from(w) * 3 > total
            }
        }) {
            return Err(ChainRejected("a seal elects a malformed committee"));
        }
    }
    Ok(())
}

/// Sealed capability token proving that a real Suite-`0x04`
/// [`xcr_state::RecursiveLightClientCheckpoint`] verified cryptographically via
/// [`xcr_state::verify_recursive_light_client_transition`] (`HI-04`).
///
/// All fields are private so external callers can ONLY mint this capability via [`Self::verify`],
/// preventing unverified or forged recursive checkpoint anchors from ever reaching
/// [`SealChain::from_recursive_checkpoint`] or [`SealChain::compact_behind_recursive_checkpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRecursiveCheckpoint {
    chain: ChainDomain,
    epoch0_seed: Hash32,
    prev_epoch: EpochId,
    prev_state_root: Hash32,
    anchor_epoch: EpochId,
    anchor_root: Hash32,
    anchor_committee_root: Hash32,
    anchor_seal_id: Hash32,
    prev_committee_root: Hash32,
    total_committee_weight: u128,
    cumulative_work: u128,
}

impl VerifiedRecursiveCheckpoint {
    /// Verifies a real Suite-`0x04` [`xcr_state::RecursiveLightClientCheckpoint`] via
    /// [`xcr_state::verify_recursive_light_client_transition`] against a mandatory non-zero
    /// trusted RPO-256 `expected_prev_committee_root` (`RA2-CRIT-03`, `RA3-H2`) and mints a sealed
    /// [`VerifiedRecursiveCheckpoint`] binding `(chain, epoch0_seed, prev_epoch, prev_state_root,
    /// anchor_epoch, anchor_root, anchor_committee_root, prev_committee_root,
    /// total_committee_weight, cumulative_work)`.
    pub fn verify(
        chain: ChainDomain,
        epoch0_seed: Hash32,
        checkpoint: &xcr_state::RecursiveLightClientCheckpoint,
        expected_prev_committee_root: Hash32,
        cumulative_work: u128,
    ) -> Result<Self, ChainRejected> {
        if checkpoint.suite_id != RECURSIVE_CHECKPOINT_PROOF_SUITE_ID {
            return Err(ChainRejected(
                "recursive checkpoint must use Suite-0x04 recursive STARK proof",
            ));
        }
        if checkpoint.next_epoch.0 <= checkpoint.prev_epoch.0 {
            return Err(ChainRejected(
                "recursive checkpoint next_epoch must strictly advance past prev_epoch",
            ));
        }
        if cumulative_work == 0 || cumulative_work > MAX_RECURSIVE_CHECKPOINT_CUMULATIVE_WORK_U128 {
            return Err(ChainRejected(
                "recursive checkpoint cumulative_work must be in 1..=MAX_RECURSIVE_CHECKPOINT_CUMULATIVE_WORK_U128",
            ));
        }
        if expected_prev_committee_root == Hash32::ZERO {
            return Err(ChainRejected(
                "recursive checkpoint requires a non-zero trusted expected_prev_committee_root",
            ));
        }
        if checkpoint.next_state_root == Hash32::ZERO
            || checkpoint.next_committee_root == Hash32::ZERO
            || checkpoint.prev_committee_root == Hash32::ZERO
            || checkpoint.seal_id == Hash32::ZERO
            || checkpoint.total_committee_weight == 0
        {
            return Err(ChainRejected(
                "recursive checkpoint anchor root, committee root, seal_id, and weight must be non-zero",
            ));
        }
        if checkpoint.prev_committee_root != expected_prev_committee_root {
            return Err(ChainRejected(
                "recursive checkpoint prev_committee_root does not match trusted committee",
            ));
        }
        if !xcr_state::verify_recursive_light_client_transition(checkpoint) {
            return Err(ChainRejected(
                "recursive checkpoint failed Suite-0x04 STARK transition verification",
            ));
        }
        Ok(Self {
            chain,
            epoch0_seed,
            prev_epoch: checkpoint.prev_epoch,
            prev_state_root: checkpoint.prev_state_root,
            anchor_epoch: checkpoint.next_epoch,
            anchor_root: checkpoint.next_state_root,
            anchor_committee_root: checkpoint.next_committee_root,
            anchor_seal_id: checkpoint.seal_id,
            prev_committee_root: checkpoint.prev_committee_root,
            total_committee_weight: checkpoint.total_committee_weight,
            cumulative_work,
        })
    }

    #[inline]
    pub const fn chain(&self) -> &ChainDomain {
        &self.chain
    }

    #[inline]
    pub const fn epoch0_seed(&self) -> Hash32 {
        self.epoch0_seed
    }

    #[inline]
    pub const fn prev_epoch(&self) -> EpochId {
        self.prev_epoch
    }

    #[inline]
    pub const fn prev_state_root(&self) -> Hash32 {
        self.prev_state_root
    }

    #[inline]
    pub const fn anchor_epoch(&self) -> EpochId {
        self.anchor_epoch
    }

    #[inline]
    pub const fn anchor_root(&self) -> Hash32 {
        self.anchor_root
    }

    #[inline]
    pub const fn anchor_committee_root(&self) -> Hash32 {
        self.anchor_committee_root
    }

    #[inline]
    pub const fn anchor_seal_id(&self) -> Hash32 {
        self.anchor_seal_id
    }

    #[inline]
    pub const fn prev_committee_root(&self) -> Hash32 {
        self.prev_committee_root
    }

    #[inline]
    pub const fn total_committee_weight(&self) -> u128 {
        self.total_committee_weight
    }

    #[inline]
    pub const fn cumulative_work(&self) -> u128 {
        self.cumulative_work
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn new_for_test(
        chain: ChainDomain,
        epoch0_seed: Hash32,
        prev_epoch: EpochId,
        prev_state_root: Hash32,
        anchor_epoch: EpochId,
        anchor_root: Hash32,
        anchor_committee_root: Hash32,
        anchor_seal_id: Hash32,
        prev_committee_root: Hash32,
        total_committee_weight: u128,
        cumulative_work: u128,
    ) -> Self {
        Self {
            chain,
            epoch0_seed,
            prev_epoch,
            prev_state_root,
            anchor_epoch,
            anchor_root,
            anchor_committee_root,
            anchor_seal_id,
            prev_committee_root,
            total_committee_weight,
            cumulative_work,
        }
    }
}

/// Stateful seal-chain verifier (`CONS-02`, `[LB-1]`, `[LB-2]`, `[C-03]`) supporting:
/// - Optional post-launch genesis seal pin (`expected_genesis_seal_id`),
/// - Minimum genesis open mining window enforcement (`btc_genesis_unlock_unix` +
///   `NetworkProfile::min_genesis_open_secs`),
/// - Deterministic zero-seed multi-island convergence during `epoch <= genesis_convergence_epochs`
///   onto the strictly heavier cumulative physical-PoNC-work chain (with lowest `epoch_0_seal_id`
///   tie-breaker) without requiring `> 1/3` committee overlap across disjoint islands,
/// - Strict `backs_rival_genesis` overlap and MESS fork resistance (`mess_required_work`) once
///   outside the convergence window so long-range reorgs remain impossible.
#[derive(Clone, Debug)]
pub struct SealChain {
    chain: ChainDomain,
    rules: RuleSchedule,
    min_genesis_authors: usize,
    epoch0_seed: Hash32,
    expected_genesis_seal_id: Option<Hash32>,
    btc_genesis_unlock_unix: Option<u64>,
    genesis_convergence_epochs: u64,
    links: Vec<SealLink>,
    tips: Vec<ChainTip>,
    cumulative_work: u128,
    /// Preserved `Epoch 0` seal ID even after compacting historical links behind a verified
    /// recursive checkpoint (`S2-3.3`).
    epoch0_seal_id_cached: Option<Hash32>,
    /// Optional verified Suite-`0x04` recursive checkpoint anchor behind which older handovers
    /// were compacted (`S2-3.3`).
    recursive_checkpoint_anchor: Option<RecursiveCheckpointAnchor>,
}

impl SealChain {
    pub fn new(
        chain: ChainDomain,
        rules: RuleSchedule,
        min_genesis_authors: usize,
        epoch0_seed: Hash32,
    ) -> Self {
        let expected_genesis_seal_id = if rules.network() == NetworkProfile::Mainnet {
            MAINNET_GENESIS_SEAL_ID
        } else {
            None
        };
        let genesis_convergence_epochs = rules.network().genesis_convergence_epochs();
        Self {
            chain,
            rules,
            min_genesis_authors,
            epoch0_seed,
            expected_genesis_seal_id,
            btc_genesis_unlock_unix: None,
            genesis_convergence_epochs,
            links: Vec::new(),
            tips: Vec::new(),
            cumulative_work: 0,
            epoch0_seal_id_cached: None,
            recursive_checkpoint_anchor: None,
        }
    }

    /// Bootstraps a [`SealChain`] directly from a cryptographically verified Suite-`0x04`
    /// [`VerifiedRecursiveCheckpoint`] (`S2-3.3`, `HI-04`), starting with `O(1)` links
    /// (`[anchor_link]`) instead of replaying centuries of daily `HandoverCertificate`s.
    pub fn from_recursive_checkpoint(
        chain: ChainDomain,
        rules: RuleSchedule,
        min_genesis_authors: usize,
        epoch0_seed: Hash32,
        verified: &VerifiedRecursiveCheckpoint,
        anchor_link: SealLink,
    ) -> Result<Self, ChainRejected> {
        let mut sc = Self::new(chain, rules, min_genesis_authors, epoch0_seed);
        let _ = sc.compact_behind_recursive_checkpoint(verified, anchor_link)?;
        Ok(sc)
    }

    /// Returns the active verified recursive checkpoint anchor, if this chain has been compacted
    /// or bootstrapped behind one (`S2-3.3`).
    #[inline]
    pub fn recursive_checkpoint_anchor(&self) -> Option<&RecursiveCheckpointAnchor> {
        self.recursive_checkpoint_anchor.as_ref()
    }

    /// Compacts `self` behind a cryptographically verified Suite-`0x04`
    /// [`VerifiedRecursiveCheckpoint`] (`S2-3.3`, `HI-04`), dropping all historical
    /// `HandoverCertificate` / `SealLink` entries strictly older than `verified.anchor_epoch()`
    /// so a 1,000-year full node never accumulates `365,000` daily handovers (`18.6–467 GB`).
    ///
    /// Strictly enforces:
    /// - `(verified.chain, verified.epoch0_seed)` match `self`,
    /// - `verified.prev_committee_root != Hash32::ZERO`,
    /// - `anchor_link.header.chain_domain_hash == seal_chain_domain_hash(&self.chain)`,
    /// - `anchor_link.header.state_root != Hash32::ZERO && == verified.anchor_root`,
    /// - `anchor_link.seal_id(&self.chain) == verified.anchor_seal_id`,
    /// - `< 1/3` single-entity BFT committee weight cap ([`verify_committee_weight_cap`]),
    /// - `0 < verified.cumulative_work <= max_cumulative_physical_work_at_epoch_u128(anchor_epoch, vm)`
    ///   AND `anchor_link.header.cumulative_ponc_work == verified.cumulative_work` (`RA2-CRIT-03`),
    /// - when `self.links` is non-empty, FORBIDS wiping `self.links` unless EITHER:
    ///   (a) `anchor_epoch` matches an existing verified link in `self.links` with matching
    ///   `seal_id` and `cumulative_ponc_work`, OR
    ///   (b) `verified` chains directly from `last = self.links.last()` via exact
    ///   `(verified.prev_epoch == last.header.epoch, last.header.state_root != Hash32::ZERO,
    ///   verified.prev_state_root == last.header.state_root)` and non-decreasing
    ///   `verified.cumulative_work >= self.cumulative_work` (`RA3-H2`, never comparing RPO-256
    ///   `verified.prev_committee_root` against SHA-256 `committee_root(tip_committee)`).
    ///
    /// Returns the number of historical links dropped from `self.links`.
    pub fn compact_behind_recursive_checkpoint(
        &mut self,
        verified: &VerifiedRecursiveCheckpoint,
        anchor_link: SealLink,
    ) -> Result<usize, ChainRejected> {
        self.compact_behind_recursive_checkpoint_with_expected_rpo_committee(
            verified,
            anchor_link,
            None,
        )
    }

    /// Like [`Self::compact_behind_recursive_checkpoint`], additionally verifying in Branch (b)
    /// that `verified.prev_committee_root()` matches a caller-supplied non-zero trusted RPO-256
    /// tip committee root when `expected_tip_rpo_committee_root` is `Some(...)` (`RA3-H2`).
    pub fn compact_behind_recursive_checkpoint_with_expected_rpo_committee(
        &mut self,
        verified: &VerifiedRecursiveCheckpoint,
        anchor_link: SealLink,
        expected_tip_rpo_committee_root: Option<Hash32>,
    ) -> Result<usize, ChainRejected> {
        if verified.chain != self.chain {
            return Err(ChainRejected(
                "recursive checkpoint chain does not match seal chain",
            ));
        }
        if verified.epoch0_seed != self.epoch0_seed {
            return Err(ChainRejected(
                "recursive checkpoint epoch0_seed does not match seal chain",
            ));
        }
        let anchor_epoch = verified.anchor_epoch;
        let max_cumulative_work = max_cumulative_physical_work_at_epoch_u128(
            anchor_epoch,
            &self.rules.rules_at(anchor_epoch).ponc_vm,
        );
        if verified.cumulative_work == 0 || verified.cumulative_work > max_cumulative_work {
            return Err(ChainRejected(
                "recursive checkpoint cumulative_work exceeds physical epoch ceiling",
            ));
        }
        if anchor_link.header.cumulative_ponc_work != verified.cumulative_work {
            return Err(ChainRejected(
                "recursive checkpoint cumulative_work does not match anchor link header",
            ));
        }
        let anchor_root = verified.anchor_root;
        let anchor_committee_root = verified.anchor_committee_root;
        let next_epoch = anchor_epoch
            .0
            .checked_add(1)
            .map(EpochId)
            .ok_or(ChainRejected("seal epoch overflow"))?;
        if anchor_link.header.chain_domain_hash != seal_chain_domain_hash(&self.chain) {
            return Err(ChainRejected(
                "recursive checkpoint link chain_domain_hash does not match chain",
            ));
        }
        if anchor_link.header.epoch != anchor_epoch {
            return Err(ChainRejected(
                "recursive checkpoint link epoch does not match anchor_epoch",
            ));
        }
        if anchor_root == Hash32::ZERO
            || anchor_committee_root == Hash32::ZERO
            || verified.prev_committee_root == Hash32::ZERO
            || verified.anchor_seal_id == Hash32::ZERO
        {
            return Err(ChainRejected(
                "recursive checkpoint anchor root, committee roots, and seal_id must be non-zero",
            ));
        }
        if anchor_link.header.state_root == Hash32::ZERO
            || anchor_link.header.state_root != anchor_root
        {
            return Err(ChainRejected(
                "recursive checkpoint link state_root must be non-zero and match anchor_root",
            ));
        }
        let max_members = self.rules.max_signalled_committee_bound_at(next_epoch);
        if anchor_link.next_committee.is_empty()
            || anchor_link.next_committee.len() > max_members
            || anchor_link
                .next_committee
                .windows(2)
                .any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(ChainRejected("a seal elects a malformed committee"));
        }
        let Some(elected) = anchor_link.try_elected_committee() else {
            return Err(ChainRejected("a seal elects a malformed committee"));
        };
        if elected.members().len() != anchor_link.next_committee.len() {
            return Err(ChainRejected("a seal elects a malformed committee"));
        }
        verify_committee_weight_cap(&anchor_link.next_committee)?;
        let computed_comm_root = committee_root(&elected);
        if computed_comm_root != anchor_link.header.next_committee_root
            || computed_comm_root != anchor_committee_root
        {
            return Err(ChainRejected(
                "recursive checkpoint committee root does not match anchor link",
            ));
        }
        if let Some(prev) = &self.recursive_checkpoint_anchor
            && anchor_epoch < prev.anchor_epoch
        {
            return Err(ChainRejected(
                "recursive checkpoint anchor cannot roll back to an earlier epoch",
            ));
        }

        let anchor_seal_id = anchor_link
            .try_seal_id(&self.chain)
            .map_err(ChainRejected)?;
        if anchor_seal_id != verified.anchor_seal_id {
            return Err(ChainRejected(
                "recursive checkpoint link seal_id does not match verified checkpoint",
            ));
        }
        if self.epoch0_seal_id_cached.is_none()
            && let Some(first) = self.links.first()
            && first.header.epoch == EpochId(0)
        {
            self.epoch0_seal_id_cached =
                Some(first.try_seal_id(&self.chain).map_err(ChainRejected)?);
        }

        let removed = if self.links.is_empty() {
            // Fresh bootstrap (e.g. `from_recursive_checkpoint`): `verified` was already verified
            // against a non-zero trusted `expected_prev_committee_root`.
            let mut anchor_tip = ChainTip::after_with_rules(&self.chain, &self.rules, &anchor_link);
            anchor_tip.next_epoch = next_epoch;
            anchor_tip.committee = Some(elected);
            anchor_tip.cumulative_work = verified.cumulative_work;
            self.cumulative_work = verified.cumulative_work;
            self.links.push(anchor_link);
            self.tips.push(anchor_tip);
            0
        } else if let Ok(pos) = self
            .links
            .binary_search_by_key(&anchor_epoch, |l| l.header.epoch)
        {
            // (a) Anchor matches an existing verified link in `self.links`: enforce exact
            // `seal_id` AND `cumulative_ponc_work` match before dropping older history!
            if self.links[pos]
                .try_seal_id(&self.chain)
                .map_err(ChainRejected)?
                != anchor_seal_id
            {
                return Err(ChainRejected(
                    "recursive checkpoint anchor forks from the local seal chain",
                ));
            }
            if self.links[pos].header.cumulative_ponc_work != verified.cumulative_work
                || verified.cumulative_work < self.tips[pos].cumulative_work
            {
                return Err(ChainRejected(
                    "recursive checkpoint cumulative_work does not match existing local link",
                ));
            }
            if pos > 0 {
                self.links.drain(..pos);
                self.tips.drain(..pos);
            }
            if let Some(tip0) = self.tips.first_mut() {
                tip0.cumulative_work = tip0.cumulative_work.max(verified.cumulative_work);
            }
            self.cumulative_work = self.cumulative_work.max(verified.cumulative_work);
            pos
        } else {
            // (b) Anchor is strictly ahead of `self.links`: FORBID wiping `self.links` unless
            // the verified checkpoint chains directly from `last = self.links.last()` via exact
            // `(prev_epoch, prev_state_root)` linkage (`RA3-H2`), non-decreasing cumulative work,
            // and (when provided) the caller's trusted RPO-256 tip committee root!
            // NEVER compare RPO-256 `verified.prev_committee_root` against SHA-256
            // `seal::committee_root(tip_committee)` (incompatible hash domains).
            let Some(last) = self.links.last() else {
                return Err(ChainRejected(
                    "recursive checkpoint cannot replace an empty seal chain via forward branch",
                ));
            };
            if last.header.epoch > anchor_epoch {
                return Err(ChainRejected(
                    "recursive checkpoint anchor epoch is absent from existing longer seal chain",
                ));
            }
            if verified.prev_epoch != last.header.epoch {
                return Err(ChainRejected(
                    "recursive checkpoint prev_epoch does not match local seal chain tip epoch",
                ));
            }
            if last.header.state_root == Hash32::ZERO
                || verified.prev_state_root == Hash32::ZERO
                || verified.prev_state_root != last.header.state_root
            {
                return Err(ChainRejected(
                    "recursive checkpoint prev_state_root does not chain from local seal chain tip",
                ));
            }
            if let Some(expected_rpo) = expected_tip_rpo_committee_root
                && (expected_rpo == Hash32::ZERO || verified.prev_committee_root != expected_rpo)
            {
                return Err(ChainRejected(
                    "recursive checkpoint prev_committee_root does not match trusted RPO tip committee",
                ));
            }
            if verified.cumulative_work < self.cumulative_work {
                return Err(ChainRejected(
                    "recursive checkpoint cumulative_work cannot decrease below local chain work",
                ));
            }
            let prev_len = self.links.len();
            let mut anchor_tip = ChainTip::after_with_rules(&self.chain, &self.rules, &anchor_link);
            anchor_tip.next_epoch = next_epoch;
            anchor_tip.committee = Some(elected);
            anchor_tip.cumulative_work = verified.cumulative_work;
            self.cumulative_work = verified.cumulative_work;
            self.links.clear();
            self.tips.clear();
            self.links.push(anchor_link);
            self.tips.push(anchor_tip);
            prev_len
        };

        self.recursive_checkpoint_anchor = Some(RecursiveCheckpointAnchor {
            anchor_epoch,
            anchor_seal_id,
            anchor_root,
            anchor_committee_root,
            proof_suite_id: RECURSIVE_CHECKPOINT_PROOF_SUITE_ID,
        });
        Ok(removed)
    }

    /// Configures an explicit genesis `Epoch 0` seal pin (`Some(seal_id)` post-launch).
    pub fn with_expected_genesis_seal(mut self, expected_genesis_seal_id: Option<Hash32>) -> Self {
        self.expected_genesis_seal_id = expected_genesis_seal_id;
        self
    }

    /// Configures the verified Bitcoin 6th-confirmation unlock timestamp (`[LB-2]`).
    pub fn with_btc_genesis_unlock_unix(mut self, unlock_unix: u64) -> Self {
        self.btc_genesis_unlock_unix = Some(unlock_unix);
        self
    }

    /// Configures the Genesis Convergence Window length in epochs (`[LB-1]`).
    pub fn with_genesis_convergence_epochs(mut self, epochs: u64) -> Self {
        self.genesis_convergence_epochs = epochs;
        self
    }

    #[inline]
    pub const fn expected_genesis_seal_id(&self) -> Option<Hash32> {
        self.expected_genesis_seal_id
    }

    #[inline]
    pub const fn btc_genesis_unlock_unix(&self) -> Option<u64> {
        self.btc_genesis_unlock_unix
    }

    #[inline]
    pub const fn genesis_convergence_epochs(&self) -> u64 {
        self.genesis_convergence_epochs
    }

    #[inline]
    pub const fn cumulative_work(&self) -> u128 {
        self.cumulative_work
    }

    pub fn links(&self) -> &[SealLink] {
        &self.links
    }

    /// Returns the `Epoch 0` genesis seal ID of the currently held chain, if any (preserved even
    /// after compacting historical links behind a verified recursive checkpoint).
    pub fn epoch0_seal_id(&self) -> Option<Hash32> {
        if let Some(first) = self.links.first()
            && first.header.epoch == EpochId(0)
        {
            return Some(first.seal_id(&self.chain));
        }
        self.epoch0_seal_id_cached
    }

    pub fn latest_tip(&self) -> ChainTip {
        self.tips
            .last()
            .cloned()
            .unwrap_or_else(|| ChainTip::genesis(self.epoch0_seed))
    }

    /// Returns `true` iff this chain currently holds only an unpinned, unfinalized `Epoch 0` seal
    /// with zero `Certified` or `Handover` follow-up seals.
    pub fn is_unfinalized_epoch0_only(&self) -> bool {
        self.expected_genesis_seal_id.is_none()
            && self.recursive_checkpoint_anchor.is_none()
            && self.links.len() == 1
            && matches!(self.links[0].proof, SealProof::Genesis(_))
    }

    /// Returns `true` iff this chain is unpinned and still inside the deterministic Genesis
    /// Convergence Window (`epoch <= genesis_convergence_epochs`) (`[LB-1]`).
    pub fn is_in_genesis_convergence_window(&self) -> bool {
        self.expected_genesis_seal_id.is_none()
            && self.recursive_checkpoint_anchor.is_none()
            && self.genesis_convergence_epochs > 0
            && !self.links.is_empty()
            && self.latest_tip().next_epoch.0 <= self.genesis_convergence_epochs
    }

    /// Returns `true` iff this chain holds a provisional genesis root (either unfinalized Epoch 0
    /// only OR still inside the Genesis Convergence Window) (`[LB-1]`).
    pub fn holds_provisional_genesis(&self) -> bool {
        self.is_unfinalized_epoch0_only() || self.is_in_genesis_convergence_window()
    }

    /// Returns `true` iff a post-convergence delayed rival fork carrying `candidate_work` strictly
    /// exceeds the Modified Exponential Subjective Scoring (MESS) threshold [`mess_required_work`]
    /// for `delay_secs` relative to `self.cumulative_work` (`[LB-1]`, `C-04`, `A2-MED-01`).
    #[inline]
    pub fn post_convergence_fork_meets_mess(&self, candidate_work: u128, delay_secs: u64) -> bool {
        let base_secs = self.rules.network().epoch_interval_secs().max(1);
        let required = mess_required_work(self.cumulative_work, delay_secs, base_secs);
        candidate_work > required
    }

    fn trusted_anchors(&self) -> (Vec<(usize, ChainTip)>, Vec<ChainTip>) {
        let mut trusted_entries: Vec<(usize, ChainTip)> = Vec::with_capacity(2);
        if let Some(last) = self.tips.last() {
            trusted_entries.push((self.tips.len(), last.clone()));
        }
        for (idx, (link, tip)) in self.links.iter().zip(self.tips.iter()).enumerate().rev() {
            if is_checkpoint(self.rules.network(), link.header.epoch)
                && trusted_entries.first().map(|(_, t)| t.seal_id) != Some(tip.seal_id)
            {
                trusted_entries.push((idx + 1, tip.clone()));
                break;
            }
        }
        let trusted: Vec<ChainTip> = trusted_entries.iter().map(|(_, t)| t.clone()).collect();
        (trusted_entries, trusted)
    }

    /// Verifies `incoming` and replaces the local chain if `incoming` is strictly better (`[LB-1]`,
    /// `[C-03]`, `P-C01`, `P-C02`).
    ///
    /// Prefer [`Self::replace_chain_if_better_at`] or
    /// [`Self::replace_chain_if_better_with_witnesses_at`] on live nodes so `now_unix` wall-clock
    /// bounds and certified-epoch share witnesses are enforced on every link.
    pub fn replace_chain_if_better(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        delay_secs: u64,
    ) -> Result<bool, ChainRejected> {
        self.replace_chain_if_better_inner(incoming, None, bundles, delay_secs, None)
    }

    /// Primary wall-clock-enforcing [`Self::replace_chain_if_better`] (`P-C01`, `P-C02`).
    pub fn replace_chain_if_better_at(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        delay_secs: u64,
        now_unix: u64,
    ) -> Result<bool, ChainRejected> {
        self.replace_chain_if_better_inner(incoming, None, bundles, delay_secs, Some(now_unix))
    }

    /// Primary wall-clock- and share-witness-enforcing [`Self::replace_chain_if_better`]
    /// (`P-C01`, `P-C02`): verifies `witnesses` on certified epochs so genuine convergence-window
    /// PoNC work accumulates cryptographically while forged self-asserted work is rejected.
    pub fn replace_chain_if_better_with_witnesses_at(
        &mut self,
        incoming: &[SealLink],
        witnesses: &BTreeMap<EpochId, EpochWorkWitness>,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        delay_secs: u64,
        now_unix: u64,
    ) -> Result<bool, ChainRejected> {
        self.replace_chain_if_better_inner(
            incoming,
            Some(witnesses),
            bundles,
            delay_secs,
            Some(now_unix),
        )
    }

    fn replace_chain_if_better_inner(
        &mut self,
        incoming: &[SealLink],
        witnesses: Option<&BTreeMap<EpochId, EpochWorkWitness>>,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        delay_secs: u64,
        now_unix: Option<u64>,
    ) -> Result<bool, ChainRejected> {
        if incoming.is_empty() {
            return Ok(false);
        }
        let genesis_tip = ChainTip::genesis(self.epoch0_seed);
        if self.links.is_empty() {
            let (_, _, new_tips) = check_seal_chain_inner(
                &self.chain,
                &self.rules,
                self.min_genesis_authors,
                self.expected_genesis_seal_id,
                self.btc_genesis_unlock_unix,
                now_unix,
                witnesses,
                core::slice::from_ref(&genesis_tip),
                incoming,
                bundles,
            )?;
            if let Some(last) = new_tips.last() {
                self.cumulative_work = last.cumulative_work;
                self.links = incoming.to_vec();
                self.tips = new_tips;
                return Ok(true);
            }
            return Ok(false);
        }

        let (trusted_entries, trusted) = self.trusted_anchors();
        match check_seal_chain_inner(
            &self.chain,
            &self.rules,
            self.min_genesis_authors,
            self.expected_genesis_seal_id,
            self.btc_genesis_unlock_unix,
            now_unix,
            witnesses,
            &trusted,
            incoming,
            bundles,
        ) {
            Ok((trusted_idx, start_idx, appended_tips)) => {
                if let Some(last) = appended_tips.last()
                    && last.next_epoch > self.latest_tip().next_epoch
                {
                    let keep_len = trusted_entries[trusted_idx].0;
                    self.links.truncate(keep_len);
                    self.tips.truncate(keep_len);
                    self.cumulative_work = last.cumulative_work;
                    self.links.extend_from_slice(&incoming[start_idx..]);
                    self.tips.extend(appended_tips);
                    return Ok(true);
                }
                Ok(false)
            }
            Err(err) if self.is_in_genesis_convergence_window() => {
                // [LB-1] / [P-C01] Inside the Genesis Convergence Window: disjoint zero-seed
                // islands converge strictly by CRYPTOGRAPHICALLY VERIFIED cumulative physical PoNC
                // work (`candidate_last.cumulative_work`, NEVER unverified self-asserted headers!).
                let (_, _, candidate_tips) = check_seal_chain_inner(
                    &self.chain,
                    &self.rules,
                    self.min_genesis_authors,
                    self.expected_genesis_seal_id,
                    self.btc_genesis_unlock_unix,
                    now_unix,
                    witnesses,
                    core::slice::from_ref(&genesis_tip),
                    incoming,
                    bundles,
                )?;
                let (Some(candidate_last), Some(cand_e0), Some(local_e0_id)) = (
                    candidate_tips.last(),
                    incoming.first(),
                    self.epoch0_seal_id(),
                ) else {
                    return Err(err);
                };
                if !matches!(cand_e0.proof, SealProof::Genesis(_)) {
                    return Err(err);
                }
                let cand_e0_id = cand_e0.seal_id(&self.chain);
                if rival_chain_beats_local_in_convergence(
                    self.cumulative_work,
                    &local_e0_id,
                    candidate_last.cumulative_work,
                    &cand_e0_id,
                ) {
                    self.cumulative_work = candidate_last.cumulative_work;
                    self.links = incoming.to_vec();
                    self.tips = candidate_tips;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            Err(err) if self.is_unfinalized_epoch0_only() => {
                let (_, _, candidate_tips) = check_seal_chain_inner(
                    &self.chain,
                    &self.rules,
                    self.min_genesis_authors,
                    self.expected_genesis_seal_id,
                    self.btc_genesis_unlock_unix,
                    now_unix,
                    witnesses,
                    core::slice::from_ref(&genesis_tip),
                    incoming,
                    bundles,
                )?;
                let Some(candidate_last) = candidate_tips.last() else {
                    return Err(err);
                };
                // Post-convergence / C-6: require > 1/3 own-committee backing (`backs_rival_genesis`)
                // AND MESS work penalty when delayed (`delay_secs > 0`).
                let own_backs = self
                    .tips
                    .first()
                    .and_then(|t| t.committee.as_ref())
                    .is_some_and(|own| {
                        let mut own_with_bundles = own.clone();
                        attach_bundles(&mut own_with_bundles, bundles);
                        backs_rival_genesis(&self.chain, &own_with_bundles, incoming)
                    });
                let mess_ok = delay_secs == 0
                    || self.post_convergence_fork_meets_mess(
                        candidate_last.cumulative_work,
                        delay_secs,
                    );
                if own_backs && mess_ok {
                    self.cumulative_work = candidate_last.cumulative_work;
                    self.links = incoming.to_vec();
                    self.tips = candidate_tips;
                    Ok(true)
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Computes the conservative MESS fork-surprise delay in seconds (`RA2-MED-01`).
    ///
    /// Anchors `delay_secs` to BOTH the incoming tip timestamp AND the common-ancestor /
    /// fork-point timestamp (taking the maximum) so an attacker who withholds a rival fork cannot
    /// zero out MESS `delay_secs` by stamping `incoming.last().header.time_unix = now_unix`.
    fn compute_mess_delay_secs(&self, incoming: &[SealLink], reference_unix: u64) -> u64 {
        if self.links.is_empty() || incoming.is_empty() {
            return 0;
        }
        let incoming_tip_time = incoming.last().map_or(0, |l| l.header.time_unix);
        let tip_delay = reference_unix.saturating_sub(incoming_tip_time);

        let mut common_ancestor_time: Option<u64> = None;
        let mut first_divergent_incoming_time: Option<u64> = None;
        for link in incoming {
            let matches_local = self
                .links
                .binary_search_by_key(&link.header.epoch, |local| local.header.epoch)
                .ok()
                .is_some_and(|idx| {
                    self.links[idx].seal_id(&self.chain) == link.seal_id(&self.chain)
                });
            if matches_local {
                common_ancestor_time = Some(link.header.time_unix);
            } else {
                first_divergent_incoming_time = Some(link.header.time_unix);
                break;
            }
        }

        let Some(first_div_time) = first_divergent_incoming_time else {
            return tip_delay;
        };
        let fork_point_time = match common_ancestor_time {
            Some(anc_time) => anc_time.min(first_div_time),
            None => self
                .links
                .first()
                .map_or(first_div_time, |l| l.header.time_unix.min(first_div_time)),
        };
        let fork_delay = reference_unix.saturating_sub(fork_point_time);
        tip_delay.max(fork_delay)
    }

    /// Verifies and adopts an incoming batch of seals / handovers (`CONS-02`, `[LB-1]`, `[LB-2]`,
    /// `A2-MED-02`, `RA2-MED-01`), passing the fork-point-anchored MESS delay into fork scoring.
    pub fn accept_handover_batch(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Result<ChainTip, ChainRejected> {
        if incoming.is_empty() {
            return Ok(self.latest_tip());
        }
        let had_links = !self.links.is_empty();
        let prev_e0 = self.epoch0_seal_id();
        let delay_secs = if had_links {
            let local_time = self.latest_tip().time_unix;
            self.compute_mess_delay_secs(incoming, local_time)
        } else {
            0
        };
        let changed = self.replace_chain_if_better(incoming, bundles, delay_secs)?;
        if !changed
            && had_links
            && incoming.first().is_some_and(|l| {
                matches!(l.proof, SealProof::Genesis(_)) && Some(l.seal_id(&self.chain)) != prev_e0
            })
        {
            return Err(ChainRejected(
                "a rival chain during genesis convergence has insufficient physical PoNC work",
            ));
        }
        Ok(self.latest_tip())
    }

    /// Primary wall-clock-enforcing [`Self::accept_handover_batch`] (`P-C02`, `A2-MED-02`,
    /// `RA2-MED-01`): enforces `now_unix` on every link and computes the fork-point-anchored MESS
    /// surprise delay `max(reference_unix - incoming_tip_time, reference_unix - fork_point_time)`.
    pub fn accept_handover_batch_at(
        &mut self,
        incoming: &[SealLink],
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        now_unix: u64,
    ) -> Result<ChainTip, ChainRejected> {
        self.accept_handover_batch_with_witnesses_at(incoming, &BTreeMap::new(), bundles, now_unix)
    }

    /// Primary wall-clock- and share-witness-enforcing [`Self::accept_handover_batch`] (`P-C01`,
    /// `P-C02`, `A2-MED-02`, `RA2-MED-01`).
    pub fn accept_handover_batch_with_witnesses_at(
        &mut self,
        incoming: &[SealLink],
        witnesses: &BTreeMap<EpochId, EpochWorkWitness>,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
        now_unix: u64,
    ) -> Result<ChainTip, ChainRejected> {
        if incoming.is_empty() {
            return Ok(self.latest_tip());
        }
        let had_links = !self.links.is_empty();
        let prev_e0 = self.epoch0_seal_id();
        let delay_secs = if had_links {
            let reference_unix = self.latest_tip().time_unix.max(now_unix);
            self.compute_mess_delay_secs(incoming, reference_unix)
        } else {
            0
        };
        let witness_opt = (!witnesses.is_empty()).then_some(witnesses);
        let changed = self.replace_chain_if_better_inner(
            incoming,
            witness_opt,
            bundles,
            delay_secs,
            Some(now_unix),
        )?;
        if !changed
            && had_links
            && incoming.first().is_some_and(|l| {
                matches!(l.proof, SealProof::Genesis(_)) && Some(l.seal_id(&self.chain)) != prev_e0
            })
        {
            return Err(ChainRejected(
                "a rival chain during genesis convergence has insufficient physical PoNC work",
            ));
        }
        Ok(self.latest_tip())
    }
}

#[cfg(test)]
mod prolonged_silence_chain_tests {
    use super::*;
    use crate::seal::{seal_body_digest_v3, seal_header_id};
    use xcr_consensus::{SealPrecommit, SealVoteKind, seal_vote_signing_bytes};
    use xcr_crypto::{Keypair, SignatureScheme, domain_hash};

    #[test]
    fn prolonged_silence_enforces_strict_two_thirds_quorum_wall_clock_and_supply() {
        let chain = ChainDomain::new("xcr-silence-test", Hash32::ZERO);
        let fast_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("fast test schedule");
        let r1 = fast_rules.rules_at(EpochId(1));

        // 6 equal-weight committee members (`W = 600`, strict = `401` -> 5 of 6 required).
        let mut keys: Vec<Keypair> = (0..6u8)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x20 + i; 32]))
            .collect();
        keys.sort_by_key(|k| k.address());
        let committee = QuorumCommittee::new(
            EpochId(1),
            keys.iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 40,
                })
                .collect(),
        );
        let tip = ChainTip {
            next_epoch: EpochId(1),
            seal_id: domain_hash("XCR.TEST", &[b"parent"]),
            next_epoch_seed: domain_hash("XCR.TEST", &[b"seed1"]),
            committee: Some(committee.clone()),
            time_unix: 10_000,
            endurance: Amount::ZERO,
            cumulative_work: 600,
            claimed_header_work: 600,
        };

        let recovery_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = (0..64)
            .map(|idx| {
                let mut s = [0x80u8; 32];
                s[0] = idx as u8;
                let miner = Keypair::from_seed(SignatureScheme::Ed25519, s);
                let sh = ComputeShare::mine_cpu_share(
                    EpochId(1),
                    &tip.next_epoch_seed,
                    miner.address(),
                    None,
                    vec![],
                    0,
                    r1.min_cpu_zero_bits,
                    &r1.ponc_vm,
                );
                (sh, miner.public_key(), miner.public_key())
            })
            .collect();

        let silent_intervals = 5_760u64; // 96 hours
        let real_elapsed_secs = silent_intervals * 60;
        let now_unix = tip.time_unix + real_elapsed_secs;
        let prev_q8 = r1.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT;
        let verified_recovery = verify_seal_shares_with_bounded_decay(
            &fast_rules,
            EpochId(1),
            &tip.next_epoch_seed,
            Some(prev_q8),
            &[],
            &recovery_shares,
            silent_intervals,
        )
        .expect("recovery shares verify");
        let supply_before = SupplyBeforeSeal {
            circulating: Amount::from_bits(1_000_000_000_000),
            burned: Amount::from_bits(50_000_000_000),
            trailing_fee_ems_bits: 123_456,
            ..Default::default()
        };
        let outcome = crate::seal::seal_outcome_with_context(
            &fast_rules,
            EpochId(1),
            &tip.next_epoch_seed,
            Amount::ZERO,
            supply_before,
            &verified_recovery,
            SecurityEndurancePool {
                balance: tip.endurance,
            },
            tip.committee.as_ref(),
            None,
        );
        let next_comm = outcome.next_committee.clone();
        let header = crate::seal::seal_header_v2(
            &chain,
            0,
            EpochId(1),
            &tip.next_epoch_seed,
            &tip.seal_id,
            now_unix,
            Hash32::ZERO,
            tip.cumulative_work,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &recovery_shares,
            &outcome,
        );

        let sign_header_with =
            |hdr: &SealHeader, round: u32, count: usize, keys: &mut [Keypair]| -> SealCertificate {
                let sid = seal_header_id(&chain, hdr);
                let root = domain_hash("XCR.TEST", &[b"state"]);
                let precommits = keys[..count]
                    .iter_mut()
                    .map(|kp| {
                        let reported_unix = Some(hdr.time_unix);
                        let msg = seal_vote_signing_bytes(
                            &chain,
                            EpochId(1),
                            round,
                            SealVoteKind::Precommit,
                            Some(sid),
                            root,
                            reported_unix,
                            None,
                        );
                        SealPrecommit {
                            validator: kp.address(),
                            state_root: root,
                            signature: kp.sign(&msg).to_bytes(),
                            reported_unix,
                            wide_state_commitment: None,
                        }
                    })
                    .collect();
                SealCertificate {
                    epoch: EpochId(1),
                    round,
                    seal_id: sid,
                    precommits,
                }
            };

        let cert_quorum = sign_header_with(&header, 0, 5, &mut keys); // weight 500 >= 401
        let cert_majority = sign_header_with(&header, 0, 4, &mut keys); // weight 400 < 401
        let cert_half = sign_header_with(&header, 0, 3, &mut keys); // weight 300

        // 1. SR-20 removed: 4 of 6 (weight 400, >50% but <2/3+1) is REJECTED even after 96h!
        assert!(!verify_certificate_after_silence(
            &chain,
            &committee,
            &cert_majority,
            u64::MAX,
            1_000,
        ));
        assert!(!verify_certificate_after_silence(
            &chain,
            &committee,
            &cert_half,
            u64::MAX,
            1_000,
        ));
        let link_majority = SealLink {
            header: header.clone(),
            proof: SealProof::Certified(cert_majority),
            next_committee: SealLink::seats_of(&next_comm),
        };
        assert!(
            check_seal_link_after_prolonged_silence(
                &chain,
                &fast_rules,
                3,
                &tip,
                &link_majority,
                &BTreeMap::new(),
                now_unix,
                60,
                Some(prev_q8),
                supply_before,
                &[],
                &recovery_shares,
            )
            .is_err(),
            "SR-20 removed: 400 < 401 must be rejected even after 96h silence"
        );

        // 2. Strict 5 of 6 quorum (weight 500 >= 401) succeeds when `time_unix <= now_unix + 10`.
        let link_quorum = SealLink {
            header: header.clone(),
            proof: SealProof::Certified(cert_quorum),
            next_committee: SealLink::seats_of(&next_comm),
        };
        let next_tip = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_quorum,
            &BTreeMap::new(),
            now_unix,
            60,
            Some(prev_q8),
            supply_before,
            &[],
            &recovery_shares,
        )
        .expect("strict 2/3+1 quorum must recover after silence");
        assert_eq!(next_tip.next_epoch, EpochId(2));
        assert_eq!(
            next_tip.cumulative_work,
            tip.cumulative_work + outcome.epoch_physical_work_u128
        );

        // 3. Fast-forwarding `time_unix` ahead of `now_unix + SEAL_TIME_MAX_AHEAD_SECS` is REJECTED!
        let err_ahead = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_quorum,
            &BTreeMap::new(),
            now_unix - SEAL_TIME_MAX_AHEAD_SECS - 1,
            60,
            Some(prev_q8),
            supply_before,
            &[],
            &recovery_shares,
        )
        .expect_err("fast-forwarded time_unix must be rejected");
        assert_eq!(
            err_ahead,
            ChainRejected("a recovery seal is dated ahead of the local wall clock")
        );

        // 4. Detached/tampered `body_digest` not bound to `recovery_shares` is REJECTED.
        let mut tampered_header = header.clone();
        tampered_header.body_digest = domain_hash("XCR.TEST", &[b"detached-body"]);
        let cert_tampered = sign_header_with(&tampered_header, 0, 5, &mut keys);
        let link_tampered = SealLink {
            header: tampered_header,
            proof: SealProof::Certified(cert_tampered),
            next_committee: SealLink::seats_of(&next_comm),
        };
        assert!(
            check_seal_link_after_prolonged_silence(
                &chain,
                &fast_rules,
                3,
                &tip,
                &link_tampered,
                &BTreeMap::new(),
                now_unix,
                60,
                Some(prev_q8),
                supply_before,
                &[],
                &recovery_shares,
            )
            .is_err()
        );

        // 5. [06 HIGH-07]: Forged `cumulative_ponc_work = u128::MAX` (even with recomputed
        //    `body_digest` and valid quorum signatures!) MUST be REJECTED!
        let mut forged_work_header = header.clone();
        forged_work_header.cumulative_ponc_work = u128::MAX;
        forged_work_header.body_digest = seal_body_digest_v3(
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            &recovery_shares,
            outcome
                .uses_supply_line_body_v2
                .then_some(outcome.trailing_fee_ems_after_bits),
            outcome.relay_context_digest,
            outcome.payout_root,
            u128::MAX,
            forged_work_header.shard_id,
            forged_work_header.chain_domain_hash,
            forged_work_header.state_root,
        );
        let cert_forged_work = sign_header_with(&forged_work_header, 0, 5, &mut keys);
        let link_forged_work = SealLink {
            header: forged_work_header,
            proof: SealProof::Certified(cert_forged_work),
            next_committee: SealLink::seats_of(&next_comm),
        };
        let err_forged_work = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_forged_work,
            &BTreeMap::new(),
            now_unix,
            60,
            Some(prev_q8),
            supply_before,
            &[],
            &recovery_shares,
        )
        .expect_err("forged cumulative_ponc_work = u128::MAX must be rejected");
        assert_eq!(
            err_forged_work,
            ChainRejected(
                "a recovery seal's cumulative PoNC work does not match its verified shares"
            )
        );

        // 6. [06 HIGH-07]: Tampered `endurance_after` MUST be REJECTED!
        let mut forged_endurance_header = header;
        forged_endurance_header.endurance_after = Amount::from_bits(999_999_999);
        let cert_forged_endurance = sign_header_with(&forged_endurance_header, 0, 5, &mut keys);
        let link_forged_endurance = SealLink {
            header: forged_endurance_header,
            proof: SealProof::Certified(cert_forged_endurance),
            next_committee: SealLink::seats_of(&next_comm),
        };
        let err_forged_endurance = check_seal_link_after_prolonged_silence(
            &chain,
            &fast_rules,
            3,
            &tip,
            &link_forged_endurance,
            &BTreeMap::new(),
            now_unix,
            60,
            Some(prev_q8),
            supply_before,
            &[],
            &recovery_shares,
        )
        .expect_err("tampered endurance_after must be rejected");
        assert_eq!(
            err_forged_endurance,
            ChainRejected(
                "a recovery seal's endurance_after does not match its verified settlement"
            )
        );
    }

    #[test]
    fn mess_required_work_scales_quadratically_and_caps_at_32x_without_overflow() {
        assert_eq!(mess_required_work(1_000, 0, 60), 1_000);
        // A2-MED-01: Any non-zero delay (`1..=60` s) uses `div_ceil` -> ratio 1 -> 2x penalty!
        assert_eq!(mess_required_work(1_000, 1, 60), 2_000);
        assert_eq!(mess_required_work(1_000, 59, 60), 2_000);
        assert_eq!(mess_required_work(1_000, 60, 60), 2_000);
        assert_eq!(mess_required_work(1_000, 61, 60), 5_000);
        assert_eq!(mess_required_work(1_000, 120, 60), 5_000);
        assert_eq!(mess_required_work(1_000, 300, 60), 26_000);
        assert_eq!(mess_required_work(1_000, 301, 60), 32_000);
        assert_eq!(mess_required_work(1_000, 360, 60), 32_000);
        assert_eq!(mess_required_work(1_000, u64::MAX, 60), 32_000);
        assert_eq!(mess_required_work(u128::MAX, 360, 60), u128::MAX);
        assert_eq!(mess_required_work(1_000, 1, 0), 32_000);
    }

    #[test]
    fn s2_2_2_lucky_z106_to_108_share_passes_check_seal_link_while_impossible_jump_rejected() {
        let mainnet_vm = PoncVmConfig::laptop_l3_profile();
        let devnet_vm = PoncVmConfig::devnet_profile();
        assert_eq!(
            max_epoch_physical_work_u128(&mainnet_vm),
            xcr_ponc::max_epoch_physical_work_for_vm_u128(
                MAX_EPOCH_SEAL_SHARES as u128,
                &mainnet_vm,
            )
        );
        assert_eq!(max_epoch_physical_work_u128(&mainnet_vm), 1u128 << 118);
        assert_eq!(max_epoch_physical_work_u128(&devnet_vm), 1u128 << 117);

        // Old broken 2^96 cap on Mainnet was `512 * 2^96 * 2 = 2^106`; a single lucky share at
        // z in 106..=108 produces physical work in `2^107..=2^109 > 2^106`!
        let old_broken_cap = (MAX_EPOCH_SEAL_SHARES as u128) * (1u128 << 96) * 2;
        for z in [106usize, 107, 108] {
            let mut bytes = [0u8; 32];
            bytes[z >> 3] = 1u8 << (7 - (z & 7));
            let single_work = xcr_ponc::physical_cpu_digest_work_u128(&Hash32(bytes), &mainnet_vm);
            assert!(
                single_work > old_broken_cap,
                "z={z} lucky share ({single_work}) exceeded old broken 2^96 cap ({old_broken_cap})"
            );
            assert!(
                single_work <= max_epoch_physical_work_u128(&mainnet_vm),
                "z={z} lucky share must fit cleanly inside delegated S2-2.2 cap"
            );
        }

        // End-to-end `check_seal_link` with a certified Epoch 1 link carrying a legitimate lucky
        // z = 108 share work delta (`2^108` on devnet profile > old `512 * 2^96 = 2^105` cap!):
        let chain = ChainDomain::new("xcr-s2-2-2-test", Hash32::ZERO);
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x41; 32]);
        let mut v2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x42; 32]);
        let mut v3 = Keypair::from_seed(SignatureScheme::Ed25519, [0x43; 32]);
        let committee = QuorumCommittee::new(
            EpochId(1),
            vec![
                QuorumMember {
                    address: v1.address(),
                    public_key: v1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 10,
                },
                QuorumMember {
                    address: v2.address(),
                    public_key: v2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 10,
                },
                QuorumMember {
                    address: v3.address(),
                    public_key: v3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 10,
                },
            ],
        );
        let next_seats = SealLink::seats_of(&committee);
        let next_comm_root = committee_root(&QuorumCommittee::new(
            EpochId(2),
            committee.members().to_vec(),
        ));
        let tip = ChainTip {
            next_epoch: EpochId(1),
            seal_id: Hash32([0x10; 32]),
            next_epoch_seed: Hash32([0x11; 32]),
            committee: Some(committee),
            time_unix: 1_800_000_000,
            endurance: Amount::ZERO,
            cumulative_work: 500,
            claimed_header_work: 500,
        };
        let sign_link = |claimed_work: u128,
                         s1: &mut Keypair,
                         s2: &mut Keypair,
                         s3: &mut Keypair|
         -> SealLink {
            let header = SealHeader {
                version: xcr_wire_protocol::p2p::SEAL_HEADER_VERSION_V2,
                shard_id: 0,
                epoch: EpochId(1),
                epoch_seed: tip.next_epoch_seed,
                prev_seal_id: tip.seal_id,
                time_unix: 1_800_000_060,
                chain_domain_hash: seal_chain_domain_hash(&chain),
                state_root: Hash32([0x22; 32]),
                cumulative_ponc_work: claimed_work,
                payout_root: Hash32([0x33; 32]),
                relay_context_digest: Hash32::ZERO,
                body_digest: Hash32([0x44; 32]),
                next_epoch_seed: Hash32([0x55; 32]),
                next_committee_root: next_comm_root,
                endurance_after: Amount::ZERO,
                extensions: Vec::new(),
            };
            let seal_id = seal_header_id(&chain, &header);
            let mut precommits = Vec::new();
            for signer in [s1, s2, s3] {
                let msg = seal_vote_signing_bytes(
                    &chain,
                    EpochId(1),
                    0,
                    SealVoteKind::Precommit,
                    Some(seal_id),
                    Hash32([0x22; 32]),
                    Some(1_800_000_060),
                    None,
                );
                precommits.push(SealPrecommit {
                    validator: signer.address(),
                    signature: signer.sign(&msg).to_bytes(),
                    state_root: Hash32([0x22; 32]),
                    wide_state_commitment: None,
                    reported_unix: Some(1_800_000_060),
                });
            }
            SealLink {
                header,
                proof: SealProof::Certified(SealCertificate {
                    epoch: EpochId(1),
                    round: 0,
                    seal_id,
                    precommits,
                }),
                next_committee: next_seats.clone(),
            }
        };

        // 1. Valid lucky z = 108 share work delta (`1u128 << 108`, strictly > old `2^105` cap):
        //    MUST pass `check_seal_link`!
        let lucky_z108_link = sign_link(
            tip.cumulative_work + (1u128 << 108),
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let ok_tip = check_seal_link(&chain, &rules, 1, &tip, &lucky_z108_link, &BTreeMap::new())
            .expect("valid lucky z=108 share work delta must not be falsely rejected");
        assert_eq!(
            ok_tip.claimed_header_work,
            tip.cumulative_work + (1u128 << 108)
        );

        // 2. Physically impossible jump (`max_epoch_physical_work_u128 + 1`) & `u128::MAX`:
        //    MUST still be rejected!
        let impossible_work = tip.cumulative_work
            + max_epoch_physical_work_u128(&rules.rules_at(EpochId(1)).ponc_vm)
            + 1;
        let impossible_link = sign_link(impossible_work, &mut v1, &mut v2, &mut v3);
        assert_eq!(
            check_seal_link(&chain, &rules, 1, &tip, &impossible_link, &BTreeMap::new()).err(),
            Some(ChainRejected(
                "a seal's cumulative PoNC work exceeds the physical epoch upper bound"
            ))
        );
        let max_link = sign_link(u128::MAX, &mut v1, &mut v2, &mut v3);
        assert_eq!(
            check_seal_link(&chain, &rules, 1, &tip, &max_link, &BTreeMap::new()).err(),
            Some(ChainRejected(
                "a seal's cumulative PoNC work exceeds the physical epoch upper bound"
            ))
        );
    }

    #[test]
    fn s2_3_3_seal_chain_compacts_behind_verified_recursive_checkpoint_and_continues() {
        let chain = ChainDomain::new("xcr-s2-3-3-test", Hash32::ZERO);
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let epoch0_seed =
            crate::epoch::derive_epoch_seed(NetworkProfile::LocalDevnet, EpochId(0), &Hash32::ZERO);
        let mut v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let mut v2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x62; 32]);
        let mut v3 = Keypair::from_seed(SignatureScheme::Ed25519, [0x63; 32]);

        let make_comm = |ep: u64, k1: &Keypair, k2: &Keypair, k3: &Keypair| {
            QuorumCommittee::new(
                EpochId(ep),
                vec![
                    QuorumMember {
                        address: k1.address(),
                        public_key: k1.public_key(),
                        weight: 100,
                        wan_rtt_ms: 10,
                    },
                    QuorumMember {
                        address: k2.address(),
                        public_key: k2.public_key(),
                        weight: 100,
                        wan_rtt_ms: 10,
                    },
                    QuorumMember {
                        address: k3.address(),
                        public_key: k3.public_key(),
                        weight: 100,
                        wan_rtt_ms: 10,
                    },
                ],
            )
        };
        let sign_certified = |ep: u64,
                              prev_seal_id: Hash32,
                              seed: Hash32,
                              next_seed: Hash32,
                              time_unix: u64,
                              state_root: Hash32,
                              cum_work: u128,
                              s1: &mut Keypair,
                              s2: &mut Keypair,
                              s3: &mut Keypair|
         -> SealLink {
            let next_comm = make_comm(ep + 1, s1, s2, s3);
            let header = SealHeader {
                version: xcr_wire_protocol::p2p::SEAL_HEADER_VERSION_V2,
                shard_id: 0,
                epoch: EpochId(ep),
                epoch_seed: seed,
                prev_seal_id,
                time_unix,
                chain_domain_hash: seal_chain_domain_hash(&chain),
                state_root,
                cumulative_ponc_work: cum_work,
                payout_root: Hash32([ep as u8; 32]),
                relay_context_digest: Hash32::ZERO,
                body_digest: Hash32([(ep as u8).wrapping_add(1); 32]),
                next_epoch_seed: next_seed,
                next_committee_root: committee_root(&next_comm),
                endurance_after: Amount::ZERO,
                extensions: Vec::new(),
            };
            let seal_id = seal_header_id(&chain, &header);
            let mut precommits = Vec::new();
            for signer in [s1, s2, s3] {
                let msg = seal_vote_signing_bytes(
                    &chain,
                    EpochId(ep),
                    0,
                    SealVoteKind::Precommit,
                    Some(seal_id),
                    state_root,
                    Some(time_unix),
                    None,
                );
                precommits.push(SealPrecommit {
                    validator: signer.address(),
                    signature: signer.sign(&msg).to_bytes(),
                    state_root,
                    wide_state_commitment: None,
                    reported_unix: Some(time_unix),
                });
            }
            SealLink {
                header,
                proof: SealProof::Certified(SealCertificate {
                    epoch: EpochId(ep),
                    round: 0,
                    seal_id,
                    precommits,
                }),
                next_committee: SealLink::seats_of(&next_comm),
            }
        };

        // 1. Bootstrap a full-node SealChain directly at Year-1000 Epoch 525_600_000 via a
        //    verified Suite-0x04 recursive checkpoint (O(1) memory instead of 365,000 handovers!).
        let anchor_ep = EpochId(525_600_000);
        let anchor_root = Hash32([0xaa; 32]);
        let anchor_next_seed = Hash32([0xbb; 32]);
        let anchor_link = sign_certified(
            anchor_ep.0,
            Hash32([0x99; 32]),
            Hash32([0x98; 32]),
            anchor_next_seed,
            33_000_000_000,
            anchor_root,
            1_000_000,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let anchor_comm_root = anchor_link.header.next_committee_root;
        let anchor_seal_id = anchor_link.seal_id(&chain);
        let prev_comm_root = Hash32([0x55; 32]);

        let mk_verified =
            |ep: EpochId, root: Hash32, comm_root: Hash32, seal_id: Hash32, cum_work: u128| {
                VerifiedRecursiveCheckpoint::new_for_test(
                    chain,
                    epoch0_seed,
                    EpochId(ep.0.saturating_sub(1)),
                    Hash32([0x54; 32]),
                    ep,
                    root,
                    comm_root,
                    seal_id,
                    prev_comm_root,
                    300,
                    cum_work,
                )
            };

        // Forged / mismatched committee root, zero anchor root, zero state_root, wrong chain
        // domain hash, `cumulative_work == 0` / `u128::MAX`, or `>= 1/3` committee weight MUST
        // all be refused (`HI-04`).
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                rules.clone(),
                1,
                epoch0_seed,
                &mk_verified(
                    anchor_ep,
                    Hash32::ZERO,
                    anchor_comm_root,
                    anchor_seal_id,
                    1_000_000
                ),
                anchor_link.clone(),
            )
            .is_err()
        );
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                rules.clone(),
                1,
                epoch0_seed,
                &mk_verified(
                    anchor_ep,
                    anchor_root,
                    Hash32([0xff; 32]),
                    anchor_seal_id,
                    1_000_000
                ),
                anchor_link.clone(),
            )
            .is_err()
        );
        // Zero `anchor_link.header.state_root` MUST be rejected!
        let mut zero_sr_link = anchor_link.clone();
        zero_sr_link.header.state_root = Hash32::ZERO;
        let zero_sr_id = zero_sr_link.seal_id(&chain);
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                rules.clone(),
                1,
                epoch0_seed,
                &mk_verified(
                    anchor_ep,
                    anchor_root,
                    anchor_comm_root,
                    zero_sr_id,
                    1_000_000
                ),
                zero_sr_link,
            )
            .is_err()
        );
        // Wrong `chain_domain_hash` MUST be rejected!
        let mut wrong_domain_link = anchor_link.clone();
        wrong_domain_link.header.chain_domain_hash = Hash32([0xde; 32]);
        let wrong_domain_id = wrong_domain_link.seal_id(&chain);
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                rules.clone(),
                1,
                epoch0_seed,
                &mk_verified(
                    anchor_ep,
                    anchor_root,
                    anchor_comm_root,
                    wrong_domain_id,
                    1_000_000
                ),
                wrong_domain_link,
            )
            .is_err()
        );
        // `cumulative_work == u128::MAX` or `0` MUST be rejected!
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                rules.clone(),
                1,
                epoch0_seed,
                &mk_verified(
                    anchor_ep,
                    anchor_root,
                    anchor_comm_root,
                    anchor_seal_id,
                    u128::MAX
                ),
                anchor_link.clone(),
            )
            .is_err()
        );
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                rules.clone(),
                1,
                epoch0_seed,
                &mk_verified(anchor_ep, anchor_root, anchor_comm_root, anchor_seal_id, 0),
                anchor_link.clone(),
            )
            .is_err()
        );
        // Committee violating `< 1/3` single-entity weight cap (`w = 100` out of `total = 300`
        // for `n = 4` -> `100 * 3 >= 300`) MUST be rejected!
        let v4 = Keypair::from_seed(SignatureScheme::Ed25519, [0x64; 32]);
        let over_cap_comm = QuorumCommittee::new(
            EpochId(anchor_ep.0 + 1),
            vec![
                QuorumMember {
                    address: v1.address(),
                    public_key: v1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 10,
                },
                QuorumMember {
                    address: v2.address(),
                    public_key: v2.public_key(),
                    weight: 70,
                    wan_rtt_ms: 10,
                },
                QuorumMember {
                    address: v3.address(),
                    public_key: v3.public_key(),
                    weight: 70,
                    wan_rtt_ms: 10,
                },
                QuorumMember {
                    address: v4.address(),
                    public_key: v4.public_key(),
                    weight: 60,
                    wan_rtt_ms: 10,
                },
            ],
        );
        let mut over_cap_link = anchor_link.clone();
        over_cap_link.next_committee = SealLink::seats_of(&over_cap_comm);
        over_cap_link.header.next_committee_root = committee_root(&over_cap_comm);
        let over_cap_id = over_cap_link.seal_id(&chain);
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                rules.clone(),
                1,
                epoch0_seed,
                &mk_verified(
                    anchor_ep,
                    anchor_root,
                    over_cap_link.header.next_committee_root,
                    over_cap_id,
                    1_000_000,
                ),
                over_cap_link,
            )
            .is_err()
        );
        // Malformed Suite-0x04 checkpoint bytes are unconditionally refused by decoder.
        assert!(
            xcr_state::RecursiveLightClientCheckpoint::from_bytes(b"XRC2\x04\x02bad").is_none()
        );

        let verified_anchor = mk_verified(
            anchor_ep,
            anchor_root,
            anchor_comm_root,
            anchor_seal_id,
            1_000_000,
        );
        let mut sc = SealChain::from_recursive_checkpoint(
            chain,
            rules,
            1,
            epoch0_seed,
            &verified_anchor,
            anchor_link.clone(),
        )
        .expect("valid Suite-0x04 recursive checkpoint bootstrap");
        assert_eq!(sc.links().len(), 1);
        assert_eq!(
            sc.cumulative_work(),
            1_000_000,
            "HI-04: bootstrap from verified recursive checkpoint must preserve cumulative_work (never 0)"
        );
        assert_eq!(sc.latest_tip().cumulative_work, 1_000_000);
        let cp = sc.recursive_checkpoint_anchor().expect("anchor recorded");
        assert_eq!(cp.anchor_epoch, anchor_ep);
        assert_eq!(cp.anchor_root, anchor_root);
        assert_eq!(cp.anchor_committee_root, anchor_comm_root);
        assert_eq!(cp.proof_suite_id, RECURSIVE_CHECKPOINT_PROOF_SUITE_ID);

        // 2. Extend chain past the recursive checkpoint with certified seals for anchor+1, anchor+2.
        let link1 = sign_certified(
            anchor_ep.0 + 1,
            anchor_link.seal_id(&chain),
            anchor_next_seed,
            Hash32([0xcc; 32]),
            33_000_000_060,
            Hash32([0xab; 32]),
            1_000_500,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let link2 = sign_certified(
            anchor_ep.0 + 2,
            link1.seal_id(&chain),
            Hash32([0xcc; 32]),
            Hash32([0xdd; 32]),
            33_000_000_120,
            Hash32([0xac; 32]),
            1_001_000,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let changed = sc
            .replace_chain_if_better(
                &[anchor_link, link1.clone(), link2.clone()],
                &BTreeMap::new(),
                0,
            )
            .expect("chain extends cleanly past recursive checkpoint");
        assert!(changed);
        assert_eq!(sc.links().len(), 3);
        assert_eq!(sc.latest_tip().next_epoch, EpochId(anchor_ep.0 + 3));

        // 3. Compact again behind link2: drops anchor_link + link1 (2 historical links) -> O(1)!
        let verified_link2 = mk_verified(
            EpochId(anchor_ep.0 + 2),
            Hash32([0xac; 32]),
            link2.header.next_committee_root,
            link2.seal_id(&chain),
            1_001_000,
        );
        let dropped = sc
            .compact_behind_recursive_checkpoint(&verified_link2, link2)
            .expect("compaction behind newer verified checkpoint succeeds");
        assert_eq!(dropped, 2);
        assert_eq!(sc.links().len(), 1);
        assert_eq!(sc.cumulative_work(), 1_001_000);
        assert_eq!(
            sc.recursive_checkpoint_anchor().unwrap().anchor_epoch,
            EpochId(anchor_ep.0 + 2)
        );

        // 4. Rollback to an older checkpoint epoch MUST fail closed!
        let verified_link1 = mk_verified(
            EpochId(anchor_ep.0 + 1),
            Hash32([0xab; 32]),
            link1.header.next_committee_root,
            link1.seal_id(&chain),
            1_000_500,
        );
        assert!(
            sc.compact_behind_recursive_checkpoint(&verified_link1, link1)
                .is_err()
        );

        // 5. `RA2-CRIT-03`: Adversarial hardening regression checks!
        // (a) Mismatched `cumulative_ponc_work` between `verified` and `anchor_link.header` MUST fail!
        let mut mismatched_work_link = sc.links()[0].clone();
        mismatched_work_link.header.cumulative_ponc_work = 1_001_000;
        let wrong_work_verified = mk_verified(
            mismatched_work_link.header.epoch,
            mismatched_work_link.header.state_root,
            mismatched_work_link.header.next_committee_root,
            mismatched_work_link.seal_id(&chain),
            1_001_001, // differs by 1 from anchor_link.header.cumulative_ponc_work
        );
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                RuleSchedule::for_network(NetworkProfile::LocalDevnet),
                1,
                epoch0_seed,
                &wrong_work_verified,
                mismatched_work_link.clone(),
            )
            .is_err(),
            "RA2-CRIT-03: from_recursive_checkpoint must reject mismatched cumulative_ponc_work"
        );
        assert!(
            sc.compact_behind_recursive_checkpoint(&wrong_work_verified, mismatched_work_link)
                .is_err(),
            "RA2-CRIT-03: compact_behind_recursive_checkpoint must reject mismatched cumulative_ponc_work"
        );

        // (b) `u128::MAX - 1` (and `max_cumulative_physical_work_at_epoch_u128 + 1`) work poisoning
        //     MUST be unconditionally rejected even when `anchor_link.header.cumulative_ponc_work`
        //     also claims the poisoned value!
        let poisoned_link = sign_certified(
            anchor_ep.0 + 10,
            sc.links()[0].seal_id(&chain),
            Hash32([0xdd; 32]),
            Hash32([0xee; 32]),
            33_000_000_600,
            Hash32([0xad; 32]),
            u128::MAX - 1,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let tip_epoch = sc.links()[0].header.epoch;
        let tip_state_root = sc.links()[0].header.state_root;
        let rpo_tip_comm_root = Hash32([0x01; 32]); // canonical RPO-256 committee root (distinct from SHA-256 `committee_root`)
        let poisoned_verified = VerifiedRecursiveCheckpoint::new_for_test(
            chain,
            epoch0_seed,
            tip_epoch,
            tip_state_root,
            poisoned_link.header.epoch,
            poisoned_link.header.state_root,
            poisoned_link.header.next_committee_root,
            poisoned_link.seal_id(&chain),
            rpo_tip_comm_root,
            300,
            u128::MAX - 1,
        );
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                RuleSchedule::for_network(NetworkProfile::LocalDevnet),
                1,
                epoch0_seed,
                &poisoned_verified,
                poisoned_link.clone(),
            )
            .is_err(),
            "RA2-CRIT-03: u128::MAX - 1 work poisoning MUST be rejected in from_recursive_checkpoint"
        );
        assert!(
            sc.compact_behind_recursive_checkpoint(&poisoned_verified, poisoned_link)
                .is_err(),
            "RA2-CRIT-03: u128::MAX - 1 work poisoning MUST be rejected in compact_behind_recursive_checkpoint"
        );
        // Also verify single-epoch ceiling enforcement at Epoch 0 (`max_epoch_physical_work_u128 + 1`).
        let ep0_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ep0_ceiling = max_cumulative_physical_work_at_epoch_u128(
            EpochId(0),
            &ep0_rules.rules_at(EpochId(0)).ponc_vm,
        );
        let over_ep0_link = sign_certified(
            0,
            Hash32::ZERO,
            epoch0_seed,
            Hash32([0xee; 32]),
            33_000_000_000,
            Hash32([0xae; 32]),
            ep0_ceiling + 1,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let over_ep0_verified = VerifiedRecursiveCheckpoint::new_for_test(
            chain,
            epoch0_seed,
            EpochId(0),
            Hash32::ZERO,
            EpochId(0),
            over_ep0_link.header.state_root,
            over_ep0_link.header.next_committee_root,
            over_ep0_link.seal_id(&chain),
            prev_comm_root,
            300,
            ep0_ceiling + 1,
        );
        assert!(
            SealChain::from_recursive_checkpoint(
                chain,
                ep0_rules,
                1,
                epoch0_seed,
                &over_ep0_verified,
                over_ep0_link,
            )
            .is_err(),
            "RA2-CRIT-03: cumulative_work above max_cumulative_physical_work_at_epoch_u128 MUST be rejected"
        );

        // (c) Unanchored `(prev_epoch, prev_state_root)` / chain-wipe attack (`RA2-CRIT-03`,
        //     `RA3-H2`): non-empty `SealChain` MUST FORBID wiping `self.links` unless
        //     `(verified.prev_epoch, verified.prev_state_root)` matches `self.links.last()`!
        let future_link = sign_certified(
            anchor_ep.0 + 50,
            Hash32([0x77; 32]),
            Hash32([0x78; 32]),
            Hash32([0x79; 32]),
            33_000_003_000,
            Hash32([0xaf; 32]),
            1_050_000,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let wrong_prev_root_verified = VerifiedRecursiveCheckpoint::new_for_test(
            chain,
            epoch0_seed,
            tip_epoch,
            Hash32([0xde; 32]), // mismatched prev_state_root!
            future_link.header.epoch,
            future_link.header.state_root,
            future_link.header.next_committee_root,
            future_link.seal_id(&chain),
            rpo_tip_comm_root,
            300,
            1_050_000,
        );
        let before_anchor = sc.recursive_checkpoint_anchor().cloned();
        let before_work = sc.cumulative_work();
        assert_eq!(
            sc.compact_behind_recursive_checkpoint(&wrong_prev_root_verified, future_link.clone())
                .err(),
            Some(ChainRejected(
                "recursive checkpoint prev_state_root does not chain from local seal chain tip"
            )),
            "RA3-H2: chain-wipe with mismatched prev_state_root MUST be rejected"
        );
        assert_eq!(sc.links().len(), 1);
        assert_eq!(sc.cumulative_work(), before_work);
        assert_eq!(sc.recursive_checkpoint_anchor().cloned(), before_anchor);

        // Mismatched `prev_epoch` MUST also fail closed!
        let wrong_prev_epoch_verified = VerifiedRecursiveCheckpoint::new_for_test(
            chain,
            epoch0_seed,
            EpochId(tip_epoch.0 + 1),
            tip_state_root,
            future_link.header.epoch,
            future_link.header.state_root,
            future_link.header.next_committee_root,
            future_link.seal_id(&chain),
            rpo_tip_comm_root,
            300,
            1_050_000,
        );
        assert_eq!(
            sc.compact_behind_recursive_checkpoint(&wrong_prev_epoch_verified, future_link.clone())
                .err(),
            Some(ChainRejected(
                "recursive checkpoint prev_epoch does not match local seal chain tip epoch"
            )),
            "RA3-H2: chain-wipe with mismatched prev_epoch MUST be rejected"
        );

        // Zero `prev_committee_root` is ALSO unconditionally rejected!
        let zero_prev_verified = VerifiedRecursiveCheckpoint::new_for_test(
            chain,
            epoch0_seed,
            tip_epoch,
            tip_state_root,
            future_link.header.epoch,
            future_link.header.state_root,
            future_link.header.next_committee_root,
            future_link.seal_id(&chain),
            Hash32::ZERO,
            300,
            1_050_000,
        );
        assert!(
            sc.compact_behind_recursive_checkpoint(&zero_prev_verified, future_link.clone())
                .is_err()
        );

        // Chaining directly from `last.header` (`prev_epoch == tip_epoch && prev_state_root == tip_state_root`)
        // with an RPO-256 `prev_committee_root` distinct from SHA-256 `committee_root(tip_committee)`
        // succeeds cleanly (`RA3-H2`)!
        let chained_verified = VerifiedRecursiveCheckpoint::new_for_test(
            chain,
            epoch0_seed,
            tip_epoch,
            tip_state_root,
            future_link.header.epoch,
            future_link.header.state_root,
            future_link.header.next_committee_root,
            future_link.seal_id(&chain),
            rpo_tip_comm_root,
            300,
            1_050_000,
        );
        assert_ne!(
            chained_verified.prev_committee_root(),
            committee_root(sc.latest_tip().committee.as_ref().unwrap())
        );
        let wiped = sc
            .compact_behind_recursive_checkpoint(&chained_verified, future_link)
            .expect(
                "RA3-H2: compacting forward when (prev_epoch, prev_state_root) chains from local tip succeeds",
            );
        assert_eq!(wiped, 1);
        assert_eq!(sc.links().len(), 1);
        assert_eq!(sc.cumulative_work(), 1_050_000);
        assert_eq!(
            sc.recursive_checkpoint_anchor().unwrap().anchor_epoch,
            EpochId(anchor_ep.0 + 50)
        );

        // (d) `VerifiedRecursiveCheckpoint::verify(...)` requires non-zero trusted
        //     `expected_prev_committee_root: Hash32` and rejects `u128::MAX - 1` / mismatched
        //     `prev_committee_root` / invalid STARK fail-closed before touching `SealChain`.
        let canonical_prev_comm = Hash32([0x01; 32]); // all 4 u64 LE limbs < Goldilocks P
        let mut l0_bytes = Vec::new();
        l0_bytes.extend_from_slice(canonical_prev_comm.as_bytes()); // committee_root (32)
        l0_bytes.extend_from_slice(&1u16.to_le_bytes()); // committee_size (2)
        l0_bytes.extend_from_slice(&300u128.to_le_bytes()); // total_committee_weight (16)
        l0_bytes.extend_from_slice(&[0x02; 32]); // vote_msg (32)
        l0_bytes.extend_from_slice(&1u16.to_le_bytes()); // chunk_voter_count (2)
        l0_bytes.extend_from_slice(&0u16.to_le_bytes()); // first_member_index (2)
        l0_bytes.extend_from_slice(&0u16.to_le_bytes()); // last_member_index (2)
        l0_bytes.extend_from_slice(&201u128.to_le_bytes()); // chunk_weight (16)
        l0_bytes.extend_from_slice(&[0x01; 32]); // chunk_start_digest (32)
        l0_bytes.extend_from_slice(&[0x02; 32]); // chunk_end_digest (32)
        l0_bytes.extend_from_slice(&1u16.to_le_bytes()); // chunk_steps (2)
        l0_bytes.extend_from_slice(&0u16.to_le_bytes()); // chunk_slot_offset (2)
        l0_bytes.extend_from_slice(&[0x03; 32]); // statement_digest (32)
        l0_bytes.push(0x01); // outer_suite = SHA256_V1
        l0_bytes.extend_from_slice(&1u32.to_le_bytes()); // proof_bytes.len()
        l0_bytes.push(0xaa); // bogus proof byte

        let mut agg_bytes = Vec::new();
        agg_bytes.push(1u8); // AGGREGATED_PROOF_VERSION = 1
        agg_bytes.extend_from_slice(&1u16.to_le_bytes()); // inner_count = 1
        agg_bytes.extend_from_slice(&1u16.to_le_bytes()); // inner_steps = 1
        agg_bytes.extend_from_slice(&1u16.to_le_bytes()); // RpoStatement.steps = 1
        agg_bytes.extend_from_slice(&[0x01; 32]); // RpoStatement.start_digest
        agg_bytes.extend_from_slice(&[0x02; 32]); // RpoStatement.end_digest
        agg_bytes.push(0x01); // outer_suite = SHA256_V1
        agg_bytes.extend_from_slice(&1u32.to_le_bytes()); // outer_proof_bytes.len()
        agg_bytes.push(0xbb); // bogus outer proof byte
        agg_bytes.extend_from_slice(&[0x04; 32]); // public_inputs_digest

        let mut trans_bytes = Vec::new();
        trans_bytes.push(2u8); // EPOCH_COMMITTEE_PROOF_VERSION = 2
        trans_bytes.extend_from_slice(&anchor_ep.0.to_le_bytes());
        trans_bytes.extend_from_slice(&(anchor_ep.0 + 1).to_le_bytes());
        trans_bytes.extend_from_slice(anchor_root.as_bytes());
        trans_bytes.extend_from_slice(&[0xab; 32]);
        trans_bytes.extend_from_slice(canonical_prev_comm.as_bytes());
        trans_bytes.extend_from_slice(&300u128.to_le_bytes());
        trans_bytes.extend_from_slice(&201u128.to_le_bytes());
        trans_bytes.extend_from_slice(&201u128.to_le_bytes());
        trans_bytes.extend_from_slice(&2u16.to_le_bytes());
        trans_bytes.extend_from_slice(&1u16.to_le_bytes()); // committee_size
        trans_bytes.extend_from_slice(&1u16.to_le_bytes()); // leaf_fan_in
        trans_bytes.extend_from_slice(&1u16.to_le_bytes()); // agg_fan_in
        trans_bytes.extend_from_slice(&[0x05; 32]); // votes_root
        trans_bytes.extend_from_slice(&1u16.to_le_bytes()); // l0_count = 1
        trans_bytes.extend_from_slice(&(l0_bytes.len() as u32).to_le_bytes());
        trans_bytes.extend_from_slice(&l0_bytes);
        trans_bytes.push(1u8); // num_layers = 1
        trans_bytes.extend_from_slice(&1u16.to_le_bytes()); // layer[0].len() = 1
        trans_bytes.extend_from_slice(&(agg_bytes.len() as u32).to_le_bytes());
        trans_bytes.extend_from_slice(&agg_bytes);

        let mut raw_ckpt = Vec::new();
        raw_ckpt.extend_from_slice(b"XRC2");
        raw_ckpt.push(RECURSIVE_CHECKPOINT_PROOF_SUITE_ID);
        raw_ckpt.push(2u8);
        raw_ckpt.extend_from_slice(&anchor_ep.0.to_le_bytes());
        raw_ckpt.extend_from_slice(&(anchor_ep.0 + 1).to_le_bytes());
        raw_ckpt.extend_from_slice(anchor_root.as_bytes());
        raw_ckpt.extend_from_slice(&[0xab; 32]);
        raw_ckpt.extend_from_slice(canonical_prev_comm.as_bytes());
        raw_ckpt.extend_from_slice(anchor_comm_root.as_bytes());
        raw_ckpt.extend_from_slice(anchor_seal_id.as_bytes());
        raw_ckpt.extend_from_slice(&300u128.to_le_bytes());
        raw_ckpt.extend_from_slice(&201u128.to_le_bytes());
        raw_ckpt.extend_from_slice(&201u128.to_le_bytes());
        raw_ckpt.extend_from_slice(&2u16.to_le_bytes());
        raw_ckpt.extend_from_slice(&(trans_bytes.len() as u32).to_le_bytes());
        raw_ckpt.extend_from_slice(&trans_bytes);

        let dummy_ckpt = xcr_state::RecursiveLightClientCheckpoint::from_bytes(&raw_ckpt)
            .expect("synthetic v2 checkpoint wire frame decodes");
        assert_eq!(
            VerifiedRecursiveCheckpoint::verify(
                chain,
                epoch0_seed,
                &dummy_ckpt,
                Hash32::ZERO,
                1_000_000,
            )
            .err(),
            Some(ChainRejected(
                "recursive checkpoint requires a non-zero trusted expected_prev_committee_root"
            ))
        );
        assert_eq!(
            VerifiedRecursiveCheckpoint::verify(
                chain,
                epoch0_seed,
                &dummy_ckpt,
                Hash32([0x99; 32]),
                1_000_000,
            )
            .err(),
            Some(ChainRejected(
                "recursive checkpoint prev_committee_root does not match trusted committee"
            ))
        );
        assert_eq!(
            VerifiedRecursiveCheckpoint::verify(
                chain,
                epoch0_seed,
                &dummy_ckpt,
                canonical_prev_comm,
                u128::MAX - 1,
            )
            .err(),
            Some(ChainRejected(
                "recursive checkpoint cumulative_work must be in 1..=MAX_RECURSIVE_CHECKPOINT_CUMULATIVE_WORK_U128"
            ))
        );
        assert_eq!(
            VerifiedRecursiveCheckpoint::verify(
                chain,
                epoch0_seed,
                &dummy_ckpt,
                canonical_prev_comm,
                1_000_000,
            )
            .err(),
            Some(ChainRejected(
                "recursive checkpoint failed Suite-0x04 STARK transition verification"
            ))
        );
    }

    #[test]
    fn hi02_prolonged_silence_recovery_accepts_cohort_retained_incumbents_under_mainnet_rules() {
        let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let chain = NetworkProfile::Mainnet.chain_domain();
        let epoch = EpochId(xcr_consensus::LAUNCH_EQUAL_SEAT_EPOCHS + 5);
        assert!(
            rules
                .rules_at(EpochId(epoch.0 + 1))
                .cohort_committee_rotation
        );

        // 4 incumbent validators on `tip.committee`; during prolonged silence only 2 new active
        // miners produce decayed recovery shares, so cohort rotation retains non-mining incumbents
        // from `tip.committee` whose addresses are NOT in `verified.directory`.
        let mut inc_kps: Vec<Keypair> = (0u8..4)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x80 + i; 32]))
            .collect();
        let active_kps: Vec<Keypair> = (0u8..2)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x90 + i; 32]))
            .collect();
        let incumbent_comm = QuorumCommittee::new(
            epoch,
            inc_kps
                .iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 10,
                })
                .collect(),
        );
        let tip_time = 1_850_000_000u64;
        let recovery_time = tip_time + 6 * 3_600; // 6-hour silence -> full emergency decay
        let epoch_seed = Hash32([0x2a; 32]);
        let tip_seal_id = Hash32([0x2b; 32]);
        let tip = ChainTip {
            next_epoch: epoch,
            seal_id: tip_seal_id,
            next_epoch_seed: epoch_seed,
            committee: Some(incumbent_comm.clone()),
            time_unix: tip_time,
            endurance: Amount::ZERO,
            cumulative_work: 500_000,
            claimed_header_work: 500_000,
        };

        let r_sealing = rules.rules_at(epoch);
        let prev_high_q8 = 28 * DIFFICULTY_Q8_ONE_BIT;
        let silent = prolonged_silence_elapsed_intervals(tip_time, recovery_time, 60);
        let base_q8 = crate::epoch::derive_decayed_difficulty_bounded_q8(
            r_sealing,
            Some(prev_high_q8),
            &[],
            0,
        );
        let decayed_q8 = crate::epoch::derive_decayed_difficulty_bounded_q8(
            r_sealing,
            Some(prev_high_q8),
            &[],
            silent,
        );
        let recovery_shares: Vec<_> = active_kps
            .iter()
            .map(|kp| {
                let sh = ComputeShare::mine_cpu_share_with_baseline(
                    epoch,
                    &epoch_seed,
                    kp.address(),
                    None,
                    vec![],
                    0,
                    0,
                    decayed_q8,
                    base_q8,
                    &r_sealing.ponc_vm,
                );
                (sh, kp.public_key(), kp.public_key())
            })
            .collect();
        let verified = verify_seal_shares_with_bounded_decay(
            &rules,
            epoch,
            &epoch_seed,
            Some(prev_high_q8),
            &[],
            &recovery_shares,
            silent,
        )
        .expect("decayed recovery shares verify");

        let supply_before = SupplyBeforeSeal::default();
        let outcome = seal_outcome_with_relay_context(
            &rules,
            epoch,
            &epoch_seed,
            Amount::ZERO,
            supply_before,
            &verified,
            SecurityEndurancePool {
                balance: tip.endurance,
            },
            tip.committee.as_ref(),
            None,
            None,
        );
        // Confirm at least one incumbent NOT in `verified.directory` was cohort-retained!
        assert!(
            outcome.next_committee.members().iter().any(|m| {
                !verified.directory.iter().any(|(a, _, _)| *a == m.address)
                    && incumbent_comm.get_member(&m.address).is_some()
            }),
            "Mainnet cohort rotation must retain at least one non-mining incumbent"
        );

        let reserves = SealReserves::default();
        let state_root = Hash32([0x77; 32]);
        let header = crate::seal::seal_header_v2(
            &chain,
            0,
            epoch,
            &epoch_seed,
            &tip_seal_id,
            recovery_time,
            state_root,
            tip.cumulative_work,
            &[],
            &reserves,
            Amount::ZERO,
            &recovery_shares,
            &outcome,
        );
        let seal_id = seal_header_id(&chain, &header);
        let mut precommits = Vec::new();
        for kp in &mut inc_kps[..3] {
            let msg = seal_vote_signing_bytes(
                &chain,
                epoch,
                0,
                SealVoteKind::Precommit,
                Some(seal_id),
                state_root,
                Some(recovery_time),
                None,
            );
            precommits.push(SealPrecommit {
                validator: kp.address(),
                signature: kp.sign(&msg).to_bytes(),
                state_root,
                wide_state_commitment: None,
                reported_unix: Some(recovery_time),
            });
        }
        let link = SealLink {
            header,
            proof: SealProof::Certified(SealCertificate {
                epoch,
                round: 0,
                seal_id,
                precommits,
            }),
            next_committee: SealLink::seats_of(&outcome.next_committee),
        };

        let next_tip = check_seal_link_after_prolonged_silence_with_context(
            &chain,
            &rules,
            1,
            &tip,
            &link,
            &BTreeMap::new(),
            recovery_time,
            60,
            Some(prev_high_q8),
            supply_before,
            &[],
            &recovery_shares,
            None,
            &[],
            &reserves,
            Amount::ZERO,
            None,
        )
        .expect("HI-02: prolonged-silence recovery must accept cohort-retained incumbents under Mainnet rules");
        assert_eq!(next_tip.next_epoch, EpochId(epoch.0 + 1));

        // Adversarial check: replacing a retained incumbent with an unbacked phantom key MUST fail!
        let phantom = Keypair::from_seed(SignatureScheme::Ed25519, [0xff; 32]);
        let mut bad_link = link;
        if let Some(slot) = bad_link
            .next_committee
            .iter_mut()
            .find(|(a, _, _)| !verified.directory.iter().any(|(d, _, _)| d == a))
        {
            slot.0 = phantom.address();
            slot.1 = phantom.public_key();
        }
        bad_link.next_committee.sort_by_key(|(a, _, _)| *a);
        assert!(
            check_seal_link_after_prolonged_silence_with_context(
                &chain,
                &rules,
                1,
                &tip,
                &bad_link,
                &BTreeMap::new(),
                recovery_time,
                60,
                Some(prev_high_q8),
                supply_before,
                &[],
                &recovery_shares,
                None,
                &[],
                &reserves,
                Amount::ZERO,
                None,
            )
            .is_err(),
            "phantom key in neither verified.directory nor tip.committee must still be rejected"
        );
    }

    #[test]
    fn ra3_h2_real_stark_recursive_checkpoint_exercises_branch_a_and_branch_b_without_domain_mismatch()
     {
        use xcr_stark::{
            CommitteeMember, EpochCommitteeVote, RpoXmssKeypair, compute_committee_root,
        };
        use xcr_state::{
            RECURSIVE_LC_INNER_PARAMS, RECURSIVE_LC_OUTER_PARAMS, RecursiveLightClientCheckpoint,
        };

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch0_seed = Hash32([0x41; 32]);

        let mut v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x71; 32]);
        let mut v2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x72; 32]);
        let mut v3 = Keypair::from_seed(SignatureScheme::Ed25519, [0x73; 32]);

        // Real 2-validator RPO-XMSS committee (weights `[201, 99]`, total 300, BFT quorum 201)
        // where validator 0 supplies the >= 2/3 supermajority vote for fast real Suite-0x04 STARKs.
        let mut rpo_voter0 = RpoXmssKeypair::from_seed([0x81; 32]);
        let rpo_voter1 = RpoXmssKeypair::from_seed([0x82; 32]);
        let rpo_committee = vec![
            CommitteeMember {
                public_key: rpo_voter0.public_key(),
                weight: 201,
            },
            CommitteeMember {
                public_key: rpo_voter1.public_key(),
                weight: 99,
            },
        ];
        let rpo_comm_root = Hash32(compute_committee_root(&rpo_committee));
        let total_rpo_weight = 300u128;
        let rpo_quorum_threshold = 201u128;

        #[allow(clippy::too_many_arguments)]
        let sign_certified = |ep: u64,
                              prev_seal_id: Hash32,
                              epoch_seed: Hash32,
                              next_seed: Hash32,
                              time_unix: u64,
                              state_root: Hash32,
                              cumulative_ponc_work: u128,
                              s1: &mut Keypair,
                              s2: &mut Keypair,
                              s3: &mut Keypair|
         -> SealLink {
            let next_comm = QuorumCommittee::new(
                EpochId(ep + 1),
                vec![
                    QuorumMember {
                        address: s1.address(),
                        public_key: s1.public_key(),
                        weight: 100,
                        wan_rtt_ms: 10,
                    },
                    QuorumMember {
                        address: s2.address(),
                        public_key: s2.public_key(),
                        weight: 100,
                        wan_rtt_ms: 10,
                    },
                    QuorumMember {
                        address: s3.address(),
                        public_key: s3.public_key(),
                        weight: 100,
                        wan_rtt_ms: 10,
                    },
                ],
            );
            let header = SealHeader {
                version: xcr_wire_protocol::p2p::SEAL_HEADER_VERSION_V2,
                shard_id: 0,
                epoch: EpochId(ep),
                epoch_seed,
                prev_seal_id,
                time_unix,
                chain_domain_hash: seal_chain_domain_hash(&chain),
                state_root,
                cumulative_ponc_work,
                payout_root: Hash32([ep as u8; 32]),
                relay_context_digest: Hash32::ZERO,
                body_digest: Hash32([(ep as u8).wrapping_add(1); 32]),
                next_epoch_seed: next_seed,
                next_committee_root: committee_root(&next_comm),
                endurance_after: Amount::ZERO,
                extensions: Vec::new(),
            };
            let seal_id = seal_header_id(&chain, &header);
            let mut precommits = Vec::new();
            for signer in [s1, s2, s3] {
                let msg = seal_vote_signing_bytes(
                    &chain,
                    EpochId(ep),
                    0,
                    SealVoteKind::Precommit,
                    Some(seal_id),
                    state_root,
                    Some(time_unix),
                    None,
                );
                precommits.push(SealPrecommit {
                    validator: signer.address(),
                    signature: signer.sign(&msg).to_bytes(),
                    state_root,
                    wide_state_commitment: None,
                    reported_unix: Some(time_unix),
                });
            }
            SealLink {
                header,
                proof: SealProof::Certified(SealCertificate {
                    epoch: EpochId(ep),
                    round: 0,
                    seal_id,
                    precommits,
                }),
                next_committee: SealLink::seats_of(&next_comm),
            }
        };

        let mut prove_real_verified = |prev_epoch: EpochId,
                                       prev_state_root: Hash32,
                                       target: &SealLink,
                                       xmss_slot: u8,
                                       prover_seed: [u8; 32]|
         -> VerifiedRecursiveCheckpoint {
            let target_seal_id = target.seal_id(&chain);
            let vote_msg = RecursiveLightClientCheckpoint::vote_message(
                prev_epoch,
                target.header.epoch,
                prev_state_root,
                target.header.state_root,
                rpo_comm_root,
                target.header.next_committee_root,
                target_seal_id,
                total_rpo_weight,
                rpo_quorum_threshold,
                rpo_quorum_threshold,
                1,
            );
            let votes = vec![EpochCommitteeVote {
                member_index: 0,
                signature: rpo_voter0.sign_for_slot(0, xmss_slot, &vote_msg).unwrap(),
            }];
            let ckpt = RecursiveLightClientCheckpoint::prove_with_params(
                prev_epoch,
                target.header.epoch,
                prev_state_root,
                target.header.state_root,
                target.header.next_committee_root,
                target_seal_id,
                rpo_quorum_threshold,
                &rpo_committee,
                &votes,
                &RECURSIVE_LC_INNER_PARAMS,
                &RECURSIVE_LC_OUTER_PARAMS,
                prover_seed,
            )
            .expect("real Suite-0x04 RecursiveLightClientCheckpoint::prove_with_params succeeds");
            VerifiedRecursiveCheckpoint::verify(
                chain,
                epoch0_seed,
                &ckpt,
                rpo_comm_root,
                target.header.cumulative_ponc_work,
            )
            .expect("real VerifiedRecursiveCheckpoint::verify succeeds under production params")
        };

        // Build local chain `[link0 (ep 100), link1 (ep 101), link2 (ep 102)]` bootstrapped from a
        // REAL Suite-0x04 STARK checkpoint (ZERO `new_for_test`!).
        let ep0 = 100u64;
        let link0 = sign_certified(
            ep0,
            Hash32([0x90; 32]),
            Hash32([0x91; 32]),
            Hash32([0x92; 32]),
            1_900_000_000,
            Hash32([0xa0; 32]),
            50_000,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let verified_boot =
            prove_real_verified(EpochId(ep0 - 1), Hash32([0x9f; 32]), &link0, 0, [0xc0; 32]);
        let mut sc = SealChain::from_recursive_checkpoint(
            chain,
            rules,
            1,
            epoch0_seed,
            &verified_boot,
            link0.clone(),
        )
        .expect("bootstrap from real Suite-0x04 STARK checkpoint succeeds");

        let link1 = sign_certified(
            ep0 + 1,
            link0.seal_id(&chain),
            Hash32([0x92; 32]),
            Hash32([0x93; 32]),
            1_900_000_060,
            Hash32([0xa1; 32]),
            50_500,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        let link2 = sign_certified(
            ep0 + 2,
            link1.seal_id(&chain),
            Hash32([0x93; 32]),
            Hash32([0x94; 32]),
            1_900_000_120,
            Hash32([0xa2; 32]),
            51_000,
            &mut v1,
            &mut v2,
            &mut v3,
        );
        assert!(
            sc.replace_chain_if_better(&[link0, link1, link2.clone()], &BTreeMap::new(), 0)
                .expect("extend local chain to [100, 101, 102]")
        );
        assert_eq!(sc.links().len(), 3);

        // Confirm the SHA-256 tip committee root and RPO-256 `prev_committee_root` live in
        // completely distinct hash domains (this mismatch broke Branch (b) before RA3-H2!).
        let sha_tip_comm_root = committee_root(sc.latest_tip().committee.as_ref().unwrap());
        assert_ne!(
            rpo_comm_root, sha_tip_comm_root,
            "RPO-256 prev_committee_root and SHA-256 seal::committee_root are distinct domains"
        );

        // 1. Branch (a): Real STARK checkpoint compacting verified local history behind `link2`!
        let verified_branch_a =
            prove_real_verified(EpochId(ep0), Hash32([0xa0; 32]), &link2, 1, [0xc1; 32]);
        let dropped_a = sc
            .compact_behind_recursive_checkpoint(&verified_branch_a, link2.clone())
            .expect(
                "RA3-H2 Branch (a): real STARK compaction behind existing local link2 succeeds",
            );
        assert_eq!(dropped_a, 2);
        assert_eq!(sc.links().len(), 1);
        assert_eq!(sc.links()[0].header.epoch, EpochId(ep0 + 2));
        assert_eq!(sc.cumulative_work(), 51_000);

        // 2. Branch (b): Forward compaction past `link2` (`ep 102 -> ep 112`) with REAL STARK!
        let future_link = sign_certified(
            ep0 + 12,
            Hash32([0x95; 32]),
            Hash32([0x96; 32]),
            Hash32([0x97; 32]),
            1_900_000_720,
            Hash32([0xb2; 32]),
            56_000,
            &mut v1,
            &mut v2,
            &mut v3,
        );

        // 2a. Mismatched `prev_state_root` (even with a REAL valid STARK proof!) MUST fail closed!
        let verified_bad_prev_root = prove_real_verified(
            link2.header.epoch,
            Hash32([0xfe; 32]), // wrong prev_state_root != link2.header.state_root
            &future_link,
            2,
            [0xc2; 32],
        );
        assert_eq!(
            sc.compact_behind_recursive_checkpoint(&verified_bad_prev_root, future_link.clone())
                .err(),
            Some(ChainRejected(
                "recursive checkpoint prev_state_root does not chain from local seal chain tip"
            )),
            "RA3-H2 Branch (b): real STARK with mismatched prev_state_root MUST fail closed"
        );
        assert_eq!(sc.links().len(), 1);
        assert_eq!(sc.links()[0].header.epoch, EpochId(ep0 + 2));
        assert_eq!(sc.cumulative_work(), 51_000);

        // 2b. Matching `(prev_epoch, prev_state_root)` with REAL RPO-256 `prev_committee_root`!
        let verified_branch_b = prove_real_verified(
            link2.header.epoch,
            link2.header.state_root,
            &future_link,
            3,
            [0xc3; 32],
        );
        assert_eq!(verified_branch_b.prev_epoch(), link2.header.epoch);
        assert_eq!(verified_branch_b.prev_state_root(), link2.header.state_root);
        assert_eq!(verified_branch_b.prev_committee_root(), rpo_comm_root);

        // Explicit wrong `expected_tip_rpo_committee_root` fails closed without mutating `sc`.
        assert_eq!(
            sc.compact_behind_recursive_checkpoint_with_expected_rpo_committee(
                &verified_branch_b,
                future_link.clone(),
                Some(sha_tip_comm_root),
            )
            .err(),
            Some(ChainRejected(
                "recursive checkpoint prev_committee_root does not match trusted RPO tip committee"
            ))
        );
        assert_eq!(sc.links()[0].header.epoch, EpochId(ep0 + 2));

        // Explicit matching `Some(rpo_comm_root)` succeeds cleanly on a clone.
        let mut sc_explicit_rpo = sc.clone();
        assert_eq!(
            sc_explicit_rpo
                .compact_behind_recursive_checkpoint_with_expected_rpo_committee(
                    &verified_branch_b,
                    future_link.clone(),
                    Some(rpo_comm_root),
                )
                .expect("RA3-H2 Branch (b) with explicit matching RPO tip committee root succeeds"),
            1
        );
        assert_eq!(sc_explicit_rpo.links()[0].header.epoch, EpochId(ep0 + 12));

        // Standard `compact_behind_recursive_checkpoint` succeeds cleanly via `(prev_epoch, prev_state_root)`!
        let dropped_b = sc
            .compact_behind_recursive_checkpoint(&verified_branch_b, future_link)
            .expect(
                "RA3-H2 Branch (b): real STARK forward jump with matching (prev_epoch, prev_state_root) succeeds",
            );
        assert_eq!(dropped_b, 1);
        assert_eq!(sc.links().len(), 1);
        assert_eq!(sc.links()[0].header.epoch, EpochId(ep0 + 12));
        assert_eq!(sc.cumulative_work(), 56_000);
        assert_eq!(
            sc.recursive_checkpoint_anchor().unwrap().anchor_epoch,
            EpochId(ep0 + 12)
        );
    }

    #[test]
    fn rp2_defect3_certified_witness_and_blackout_recovery_accept_committee_edge_relay() {
        use xcr_consensus::{SealPrecommit, SealVoteKind, seal_vote_signing_bytes};
        use xcr_crypto::{Keypair, SignatureScheme};

        let chain = NetworkProfile::Mainnet.chain_domain();
        let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let epoch = EpochId(10);

        let mut inc_kps: Vec<Keypair> = (0u8..4)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x41 + i; 32]))
            .collect();
        // Incumbent 0 acts strictly as an EdgeRelay-only validator (does NOT mine CpuVm);
        // incumbents 1..=3 mine decayed CpuVm shares.
        let relay_kp = &inc_kps[0];
        let outsider_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x99; 32]);

        let incumbent_comm = QuorumCommittee::new(
            epoch,
            inc_kps
                .iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 10,
                })
                .collect(),
        );
        let tip_time = 1_850_000_000u64;
        let recovery_time = tip_time + 6 * 3_600;
        let epoch_seed = Hash32([0x5a; 32]);
        let tip_seal_id = Hash32([0x5b; 32]);
        let tip = ChainTip {
            next_epoch: epoch,
            seal_id: tip_seal_id,
            next_epoch_seed: epoch_seed,
            committee: Some(incumbent_comm.clone()),
            time_unix: tip_time,
            endurance: Amount::ZERO,
            cumulative_work: 500_000,
            claimed_header_work: 500_000,
        };

        let r_sealing = rules.rules_at(epoch);
        let prev_high_q8 = 28 * DIFFICULTY_Q8_ONE_BIT;
        let silent = prolonged_silence_elapsed_intervals(tip_time, recovery_time, 60);
        let base_q8 = crate::epoch::derive_decayed_difficulty_bounded_q8(
            r_sealing,
            Some(prev_high_q8),
            &[],
            0,
        );
        let decayed_q8 = crate::epoch::derive_decayed_difficulty_bounded_q8(
            r_sealing,
            Some(prev_high_q8),
            &[],
            silent,
        );

        let mut shares: Vec<(ComputeShare, PublicKey, PublicKey)> = inc_kps[1..]
            .iter()
            .map(|kp| {
                let sh = ComputeShare::mine_cpu_share_with_baseline(
                    epoch,
                    &epoch_seed,
                    kp.address(),
                    None,
                    vec![],
                    0,
                    0,
                    decayed_q8,
                    base_q8,
                    &r_sealing.ponc_vm,
                );
                (sh, kp.public_key(), kp.public_key())
            })
            .collect();
        let relay_pow_bits = xcr_ponc::EpochShareDag::new(
            epoch,
            epoch_seed,
            r_sealing.min_cpu_zero_bits,
            r_sealing.ponc_vm,
        )
        .with_edge_relay(true)
        .effective_edge_relay_pow_bits();
        let parent_id = shares[0].0.id;
        let relay_sh = ComputeShare::mine_edge_relay_share(
            epoch,
            &epoch_seed,
            relay_kp.address(),
            vec![parent_id],
            16,
            Hash32([0x7c; 32]),
            relay_pow_bits,
        )
        .expect("authenticated committee edge relay share");
        shares.push((relay_sh, relay_kp.public_key(), relay_kp.public_key()));

        let committee_relays: BTreeSet<Address> =
            incumbent_comm.members().iter().map(|m| m.address).collect();
        let verified = verify_seal_shares_with_zk_verifier_and_eligible_relays(
            &rules,
            epoch,
            &epoch_seed,
            Some(prev_high_q8),
            &[],
            &shares,
            silent,
            None,
            Some(&committee_relays),
        )
        .expect("committee-eligible EdgeRelay share verifies cleanly");

        let supply_before = SupplyBeforeSeal::default();
        let outcome = seal_outcome_with_relay_context(
            &rules,
            epoch,
            &epoch_seed,
            Amount::ZERO,
            supply_before,
            &verified,
            SecurityEndurancePool {
                balance: tip.endurance,
            },
            tip.committee.as_ref(),
            None,
            None,
        );
        let reserves = SealReserves::default();
        let state_root = Hash32([0x78; 32]);
        let header = crate::seal::seal_header_v2(
            &chain,
            0,
            epoch,
            &epoch_seed,
            &tip_seal_id,
            recovery_time,
            state_root,
            tip.cumulative_work,
            &[],
            &reserves,
            Amount::ZERO,
            &shares,
            &outcome,
        );
        let seal_id = seal_header_id(&chain, &header);
        let mut precommits = Vec::new();
        for kp in &mut inc_kps[..3] {
            let msg = seal_vote_signing_bytes(
                &chain,
                epoch,
                0,
                SealVoteKind::Precommit,
                Some(seal_id),
                state_root,
                Some(recovery_time),
                None,
            );
            precommits.push(SealPrecommit {
                validator: kp.address(),
                signature: kp.sign(&msg).to_bytes(),
                state_root,
                wide_state_commitment: None,
                reported_unix: Some(recovery_time),
            });
        }
        let link = SealLink {
            header,
            proof: SealProof::Certified(SealCertificate {
                epoch,
                round: 0,
                seal_id,
                precommits,
            }),
            next_committee: SealLink::seats_of(&outcome.next_committee),
        };

        // 1. Prolonged-silence recovery accepts incumbent committee EdgeRelay-only share.
        let next_tip = check_seal_link_after_prolonged_silence_with_context(
            &chain,
            &rules,
            1,
            &tip,
            &link,
            &BTreeMap::new(),
            recovery_time,
            60,
            Some(prev_high_q8),
            supply_before,
            &[],
            &shares,
            None,
            &[],
            &reserves,
            Amount::ZERO,
            None,
        )
        .expect(
            "RP-2 Defect 3: prolonged-silence recovery must accept incumbent committee EdgeRelay",
        );
        assert_eq!(next_tip.next_epoch, EpochId(epoch.0 + 1));

        // 2. Certified `EpochWorkWitness` verification accepts incumbent committee EdgeRelay-only share.
        let witness = EpochWorkWitness {
            prev_difficulty_q8: Some(prev_high_q8),
            prev_seal_shares: Vec::new(),
            shares: shares.clone(),
            silent_intervals: silent,
            ops: Vec::new(),
            reserves: reserves.clone(),
            settled_fees: Amount::ZERO,
            trailing_fee_ems_after_bits: outcome
                .uses_supply_line_body_v2
                .then_some(outcome.trailing_fee_ems_after_bits),
        };
        let next_tip_witness = check_seal_link_with_witness_at(
            &chain,
            &rules,
            1,
            None,
            None,
            recovery_time,
            Some(&witness),
            &tip,
            &link,
            &BTreeMap::new(),
        )
        .expect(
            "RP-2 Defect 3: certified EpochWorkWitness must accept incumbent committee EdgeRelay",
        );
        assert_eq!(next_tip_witness.next_epoch, EpochId(epoch.0 + 1));

        // 3. Adversarial check: a non-committee outsider EdgeRelay-only share MUST still be rejected!
        let mut bad_shares = shares;
        bad_shares.pop();
        let bad_relay_sh = ComputeShare::mine_edge_relay_share(
            epoch,
            &epoch_seed,
            outsider_kp.address(),
            vec![parent_id],
            16,
            Hash32([0x7d; 32]),
            relay_pow_bits,
        )
        .expect("authenticated outsider edge relay share");
        bad_shares.push((
            bad_relay_sh,
            outsider_kp.public_key(),
            outsider_kp.public_key(),
        ));
        let bad_witness = EpochWorkWitness {
            shares: bad_shares.clone(),
            ..witness
        };
        assert_eq!(
            check_seal_link_with_witness_at(
                &chain,
                &rules,
                1,
                None,
                None,
                recovery_time,
                Some(&bad_witness),
                &tip,
                &link,
                &BTreeMap::new(),
            )
            .err(),
            Some(ChainRejected("a seal's PoNC proof is invalid")),
            "non-committee outsider EdgeRelay-only share MUST be rejected specifically by PoNC share verification in work witness"
        );
        assert_eq!(
            check_seal_link_after_prolonged_silence_with_context(
                &chain,
                &rules,
                1,
                &tip,
                &link,
                &BTreeMap::new(),
                recovery_time,
                60,
                Some(prev_high_q8),
                supply_before,
                &[],
                &bad_shares,
                None,
                &[],
                &reserves,
                Amount::ZERO,
                None,
            )
            .err(),
            Some(ChainRejected("a seal's PoNC proof is invalid")),
            "non-committee outsider EdgeRelay-only share MUST be rejected specifically by PoNC share verification in recovery"
        );
    }
}
