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

//! The rules of a seal: what its votes are cast on, which shares it may hold, and when a
//! validator may vote for it.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Seal admission, voting, settlement, and hashing `P2pMessage::GossipShare`
//!   wire bytes into `seal_body_digest` (`XCR.MESH.SEAL.SHARE.V3`) are mainnet consensus rules;
//!   unilateral edits fork the network.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_consensus::{
    NetworkProfile, QuorumCommittee, RuleSchedule, WorkPerCreditEma128, work_credit::MICRO_SCALE,
};
use xcr_crypto::{
    HybridKeyBundle, HybridKeyBundle87, PreparedKeyCache, PublicKey, SignatureScheme,
    chain_domain_hash, domain_hash,
};
use xcr_ponc::{
    ComputeShare, DIFFICULTY_Q8_ONE_BIT, EpochSettlement, EpochShareDag, ForwardingPhi,
    MAX_CPU_SHARES_PER_WORKER, MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
    MIN_DISTINCT_RELAY_PEERS_DEVNET, MIN_DISTINCT_RELAY_PEERS_MAINNET, ReceiptInclusionProof,
    RelayAntiCartelPolicy, RelayScoringOptions, SignedRelayReceipt, TARGET_MAX_MS, WorkProof,
    compute_receipt_root, compute_relay_context_digest, digest_difficulty_q8,
    score_relay_receipts_hardened, verify_committed_receipt_subset,
};
use xcr_primitives::{
    Address, Amount, ChainDomain, DigestWidth, EpochId, FEE_EMS_TIME_CONSTANT_EPOCHS, FeeSplit,
    Hash32, SecurityEndurancePool, ShardId, next_trailing_fee_ems_bits,
};
use xcr_wire_protocol::p2p::{
    MAX_EPOCH_SEAL_SHARES, MAX_SEAL_SHARES_WIRE_BYTES, P2pMessage, SEAL_HEADER_VERSION_V2,
    SealHeader, SealReserves, seal_shares_wire_bytes,
};

use crate::epoch::{
    EpochSeedDelay, derive_decayed_difficulty_bounded_q8, derive_decayed_difficulty_q8,
    derive_epoch_seed, derive_epoch_seed_with_delay_proof_exact, effective_prev_difficulty_q8,
    new_share_dag, share_reward_key_allowed,
};
use crate::seal_shares::{
    AuthorShares, MAX_ZK_SEAL_BYTES, MAX_ZK_SEAL_SHARES, author_shares, dag_shares,
    omission_is_justified_with_closure, select_seal_shares_from_parts, shares_with_parents_present,
};

/// A seal's shares, each with its author's key and the reward key its miner chose.
pub type SealShares = Vec<(ComputeShare, PublicKey, PublicKey)>;

/// A newly proposed seal may be dated at most this far behind a validator's clock.
pub const SEAL_TIME_MAX_BEHIND_SECS: u64 = 30;
/// A seal may be dated at most this far ahead of a node's clock.
pub const SEAL_TIME_MAX_AHEAD_SECS: u64 = 10;
/// Maximum allowed deviation between a proposed seal's timestamp and the prior committee's
/// certified median-time-past clamped into `[floor, cap]` (`CLAIM-SAFE-10b`).
pub const MEDIAN_CLOCK_TOLERANCE_SECS: u64 = 30;
/// Maximum allowed wall-clock skew (`120s`) between a blackout-recovery seal's timestamp and a
/// validator's local wall clock (`CR-03`), ensuring honest validators agree on real prolonged
/// outage duration within normal NTP skew while blocking arbitrary clock manipulation.
pub const MAX_BLACKOUT_RECOVERY_SKEW_SECS: u64 = 120;
/// How many epoch lengths a seal's time may move past the previous seal's
/// ([`seal_time_cap_secs`], `docs/CONSENSUS_PONC.md` §4.2.4). One is the seal's own epoch; the
/// second covers rounds that fail and a seal that is slow to spread (a whole epoch of failed
/// rounds, far more than the round timeouts of §4.2 add up to in practice); the third lets
/// consensus time, once it has fallen behind (after a halt, say), catch up with the clocks at
/// twice the speed they run, without ever jumping.
pub const SEAL_TIME_CAP_EPOCHS: u64 = 3;

/// Longest duration (in seconds) a validator waits before insisting that work it knows of is
/// credited in a proposed seal.
pub const KNOWN_WORK_GRACE_MAX_SECS: u64 = 2;

/// Pure millisecond computation of the known-work gossip grace period:
/// `min(epoch_interval_ms / 4, KNOWN_WORK_GRACE_MAX_SECS * 1_000)`.
pub const fn known_work_grace_ms(epoch_interval_ms: u64) -> u64 {
    let quarter = epoch_interval_ms / 4;
    let cap = KNOWN_WORK_GRACE_MAX_SECS * 1_000;
    if quarter < cap { quarter } else { cap }
}

/// At Epoch 0 (before any committee exists), how many seconds each author in address order has
/// to seal before the next author may propose.
pub const GENESIS_TURN_STAGGER_SECS: u64 = 12;

/// Maximum Epoch-0 stagger slot index before the turn delay caps
/// ([`xcr_consensus::DEFAULT_COMMITTEE_MEMBERS`] = `21`, bounding worst-case turn delay to
/// `252s` instead of stalling for days at large launches, Node Audit H-5).
pub const GENESIS_TURN_STAGGER_MAX_SLOTS: usize = xcr_consensus::DEFAULT_COMMITTEE_MEMBERS;

/// Bounded Epoch-0 turn delay (in seconds) for an author at `rank` in canonical address order.
///
/// Top active genesis slots (`0..GENESIS_TURN_STAGGER_MAX_SLOTS`) take collision-free
/// [`GENESIS_TURN_STAGGER_SECS`]-spaced turns (`0s, 12s, 24s, ...`), while all higher ranks cap
/// at `GENESIS_TURN_STAGGER_MAX_SLOTS * GENESIS_TURN_STAGGER_SECS` (`252s`) so 1M-node launches
/// never stall for days (Node Audit H-5).
pub const fn genesis_turn_delay_secs(rank: usize) -> u64 {
    let capped = if rank < GENESIS_TURN_STAGGER_MAX_SLOTS {
        rank
    } else {
        GENESIS_TURN_STAGGER_MAX_SLOTS
    };
    (capped as u64).saturating_mul(GENESIS_TURN_STAGGER_SECS)
}

/// The least a seal's time must move past the previous seal's: one second, the resolution of
/// seal times, so seal times strictly increase. Epochs shorter than a second (test networks
/// only) cannot each take a new second without running ahead of every clock, so there seal times
/// only may not go back.
pub const fn seal_time_floor_secs(epoch_interval_ms: u64) -> u64 {
    if epoch_interval_ms >= 1_000 { 1 } else { 0 }
}

/// The most a seal's time may move past the previous seal's: [`SEAL_TIME_CAP_EPOCHS`] epoch
/// lengths, in whole seconds rounded up, and never less than the floor. A quorum whose clocks are
/// all wrong (spoofed NTP, say) can move consensus time this far per seal and no further, so no
/// single seal makes every timelock expire at once.
pub const fn seal_time_cap_secs(epoch_interval_ms: u64) -> u64 {
    let cap = (SEAL_TIME_CAP_EPOCHS.saturating_mul(epoch_interval_ms)).div_ceil(1_000);
    let floor = seal_time_floor_secs(epoch_interval_ms);
    if cap > floor { cap } else { floor }
}

/// The time a proposer gives a new seal: its clock, kept between the floor and the cap from the
/// previous seal ([`seal_time_floor_secs`], [`seal_time_cap_secs`]) where the rules turn them on
/// (`seal_time_cap_epoch_ms` is the epoch length then, `None` otherwise: the clock, never
/// earlier than the previous seal). Epoch 0's seal, with no previous seal
/// (`last_seal_time_unix == 0`), takes the clock as it is.
pub fn proposed_seal_time(
    now_unix: u64,
    last_seal_time_unix: u64,
    seal_time_cap_epoch_ms: Option<u64>,
) -> u64 {
    let Some(epoch_interval_ms) = seal_time_cap_epoch_ms else {
        return now_unix.max(last_seal_time_unix);
    };
    if last_seal_time_unix == 0 {
        return now_unix;
    }
    let floor = last_seal_time_unix.saturating_add(seal_time_floor_secs(epoch_interval_ms));
    let cap = last_seal_time_unix.saturating_add(seal_time_cap_secs(epoch_interval_ms));
    now_unix.clamp(floor, cap)
}

/// Like [`proposed_seal_time`], but when the network has been silent strictly longer than
/// `seal_time_cap_secs` (`last_seal_time_unix > 0 && now_unix > last_seal_time_unix + cap_secs`),
/// proposes `now_unix` directly so consensus-verifiable Dead-Man `-1 bit/interval` silence decay
/// activates cleanly under simultaneous `seal_time_cap = true` and `median_seal_clock = true`
/// (`CR-03`, `RA2-CRIT-02`).
///
/// Aligned with [`judge_seal_with_ops`], which admits blackout-recovery timestamps strictly past
/// `cap` whenever `view.now_unix + SEAL_TIME_MAX_AHEAD_SECS > cap` so normal `±5s` NTP skew at
/// the `cap` boundary never splits proposer and validator verdicts.
pub fn propose_seal_time_with_blackout_recovery(
    now_unix: u64,
    last_seal_time_unix: u64,
    seal_time_cap_epoch_ms: Option<u64>,
) -> u64 {
    let Some(epoch_interval_ms) = seal_time_cap_epoch_ms else {
        return now_unix.max(last_seal_time_unix);
    };
    if last_seal_time_unix == 0 {
        return now_unix;
    }
    let floor = last_seal_time_unix.saturating_add(seal_time_floor_secs(epoch_interval_ms));
    let cap = last_seal_time_unix.saturating_add(seal_time_cap_secs(epoch_interval_ms));
    if now_unix > cap {
        return now_unix;
    }
    now_unix.clamp(floor, cap)
}

/// Canonical proposer seal timestamp combining committee-certified `prev_cert_mtp_unix`
/// (`median_seal_clock`) with Dead-Man blackout recovery under simultaneous `seal_time_cap`
/// (`DA-P3-2`, `CR-03`):
/// - When `seal_time_cap_epoch_ms` is `Some(ms)` and the network has been silent strictly longer
///   than `seal_time_cap_secs(ms)` past `last_seal_time_unix > 0`
///   (`now_unix > last_seal_time_unix + seal_time_cap_secs(ms)`), returns `now_unix` directly so
///   `judge_seal_with_ops` cleanly enters `in_blackout_recovery` and Dead-Man `-1 bit/interval`
///   difficulty decay activates instead of deadlocking at stale `prev_cert_mtp_unix`.
/// - Otherwise anchors to `prev_cert_mtp_unix.unwrap_or(now_unix)` clamped into `[floor, cap]` via
///   [`proposed_seal_time`].
pub fn propose_seal_time_with_median_and_blackout_recovery(
    now_unix: u64,
    last_seal_time_unix: u64,
    prev_cert_mtp_unix: Option<u64>,
    seal_time_cap_epoch_ms: Option<u64>,
) -> u64 {
    if let Some(ms) = seal_time_cap_epoch_ms
        && last_seal_time_unix > 0
        && now_unix > last_seal_time_unix.saturating_add(seal_time_cap_secs(ms))
    {
        return now_unix;
    }
    proposed_seal_time(
        prev_cert_mtp_unix.unwrap_or(now_unix),
        last_seal_time_unix,
        seal_time_cap_epoch_ms,
    )
}

/// Checked variant of [`seal_body_digest`] failing closed on any structurally invalid reserve
/// or share wire payload instead of panicking.
pub fn try_seal_body_digest(
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Result<Hash32, &'static str> {
    let ops_len = u32::try_from(ops.len()).map_err(|_| "seal ops count exceeds u32::MAX")?;
    let shares_len =
        u32::try_from(shares.len()).map_err(|_| "seal shares count exceeds u32::MAX")?;
    let mut reserved = Vec::with_capacity(reserves.encoded_len());
    reserves
        .try_encode_into(&mut reserved)
        .map_err(|_| "seal reserves failed canonical wire encoding")?;
    let mut op_ids = Vec::with_capacity(ops.len().saturating_mul(32));
    for op in ops {
        op_ids.extend_from_slice(op.as_bytes());
    }
    let mut share_hashes = Vec::with_capacity(shares.len().saturating_mul(32));
    for (share, author_pubkey, reward_pubkey) in shares {
        let encoded = P2pMessage::GossipShare {
            share: share.clone(),
            author_pubkey: *author_pubkey,
            reward_pubkey: *reward_pubkey,
        }
        .try_encode()
        .map_err(|_| "seal share failed canonical wire encoding")?;
        share_hashes
            .extend_from_slice(domain_hash("XCR.MESH.SEAL.SHARE.V3", &[&encoded]).as_bytes());
    }
    Ok(domain_hash(
        "XCR.MESH.SEAL_BODY.V1",
        &[
            &ops_len.to_le_bytes(),
            &op_ids,
            &reserved,
            &settled_fees.bits().to_le_bytes(),
            &shares_len.to_le_bytes(),
            &share_hashes,
        ],
    ))
}

/// The contents of a seal, as its id commits to them: the contract operations in the order they
/// run, what is reserved for them, the fees it settles, and every share exactly as it is
/// gossiped (its work, weight and reward) with the keys named for it.
///
/// Delegates to [`try_seal_body_digest`] without panicking; malformed inputs fail closed to a
/// distinct domain-separated error sentinel digest.
pub fn seal_body_digest(
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    try_seal_body_digest(ops, reserves, settled_fees, shares).unwrap_or_else(|_| {
        domain_hash(
            "XCR.MESH.SEAL_BODY.V1",
            &[
                b"XCR.SEAL_BODY.ENCODE_ERR",
                &(ops.len() as u64).to_le_bytes(),
                &settled_fees.bits().to_le_bytes(),
                &(shares.len() as u64).to_le_bytes(),
            ],
        )
    })
}

/// Fallible supply-line body digest (`XCR.MESH.SEAL_BODY.V2`), failing closed if any reserve or
/// share fails canonical wire encoding.
pub fn try_seal_body_digest_v2(
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    trailing_fee_ems_after_bits: u128,
) -> Result<Hash32, &'static str> {
    let v1 = try_seal_body_digest(ops, reserves, settled_fees, shares)?;
    Ok(domain_hash(
        "XCR.MESH.SEAL_BODY.V2",
        &[v1.as_bytes(), &trailing_fee_ems_after_bits.to_le_bytes()],
    ))
}

/// Supply-line body digest (`XCR.MESH.SEAL_BODY.V2`, `docs/SUPPLY_MANAGEMENT.md` §2.4,
/// `docs/SELF_REGULATION.md` `SR-01`), committing to `trailing_fee_ems_after_bits` without altering
/// `SealHeader::ENCODED_LEN`.
pub fn seal_body_digest_v2(
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    trailing_fee_ems_after_bits: u128,
) -> Hash32 {
    let v1 = seal_body_digest(ops, reserves, settled_fees, shares);
    domain_hash(
        "XCR.MESH.SEAL_BODY.V2",
        &[v1.as_bytes(), &trailing_fee_ems_after_bits.to_le_bytes()],
    )
}

/// Dust-stall-free trailing fee EMS update (`[M-02]`):
/// - Matches [`next_trailing_fee_ems_bits`] identically whenever `settled_fees > 0` or
///   `trailing_fee_ems_bits == 0`.
/// - During 0-fee epochs (`settled_fees.is_zero()`), subtracts
///   `trailing_fee_ems_bits.div_ceil(FEE_EMS_TIME_CONSTANT_EPOCHS)` (`>= 1` whenever non-zero),
///   so 1,000 years of idle 0-fee epochs decays smoothly to exact `0` instead of stalling
///   permanently at `< 525,600` bits (`< 5.26e-7 XCR`) due to integer floor truncation.
///
/// ```
/// use xcr_epoch_kernel::next_trailing_fee_ems_bits_no_stall;
/// use xcr_primitives::Amount;
///
/// assert_eq!(next_trailing_fee_ems_bits_no_stall(1, Amount::ZERO), 0);
/// assert_eq!(next_trailing_fee_ems_bits_no_stall(0, Amount::from_bits(500)), 500);
/// ```
#[inline]
#[must_use]
pub const fn next_trailing_fee_ems_bits_no_stall(
    trailing_fee_ems_bits: u128,
    settled_fees: Amount,
) -> u128 {
    if settled_fees.is_zero() {
        let decay = trailing_fee_ems_bits.div_ceil(FEE_EMS_TIME_CONSTANT_EPOCHS);
        trailing_fee_ems_bits.saturating_sub(decay)
    } else {
        next_trailing_fee_ems_bits(trailing_fee_ems_bits, settled_fees)
    }
}

/// Computes the canonical `body_digest` (`V1` or `V2`) before a seal is applied, given the
/// ledger's `fee_year_before_bits`.
pub fn seal_body_digest_for_epoch(
    rules: &xcr_consensus::ProtocolRules,
    fee_year_before_bits: u128,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    if rules.supply_line {
        let after = next_trailing_fee_ems_bits_no_stall(fee_year_before_bits, settled_fees);
        seal_body_digest_v2(ops, reserves, settled_fees, shares, after)
    } else {
        seal_body_digest(ops, reserves, settled_fees, shares)
    }
}

/// Computes the canonical `body_digest` (`V1` or `V2`) from a snapshot taken right after the seal
/// was applied (`trailing_fee_ems_after_bits`).
pub fn seal_body_digest_after_apply(
    rules: &xcr_consensus::ProtocolRules,
    trailing_fee_ems_after_bits: u128,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    if rules.supply_line {
        seal_body_digest_v2(
            ops,
            reserves,
            settled_fees,
            shares,
            trailing_fee_ems_after_bits,
        )
    } else {
        seal_body_digest(ops, reserves, settled_fees, shares)
    }
}

/// Domain-separated commitment to `chain` embedded in V2 [`SealHeader::chain_domain_hash`].
pub fn seal_chain_domain_hash(chain: &ChainDomain) -> Hash32 {
    chain_domain_hash("XCR.MESH.CHAIN_DOMAIN.V1", chain, &[])
}

/// Fallible V3 seal body digest (`XCR.MESH.SEAL_BODY.V3`), failing closed if any reserve or share
/// fails canonical wire encoding.
#[allow(clippy::too_many_arguments)]
pub fn try_seal_body_digest_v3(
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    trailing_fee_ems_after_bits: Option<u128>,
    relay_context_digest: Hash32,
    payout_root: Hash32,
    cumulative_ponc_work: u128,
    shard_id: ShardId,
    chain_domain_commitment: Hash32,
    state_root: Hash32,
) -> Result<Hash32, &'static str> {
    let base = match trailing_fee_ems_after_bits {
        Some(after) => try_seal_body_digest_v2(ops, reserves, settled_fees, shares, after)?,
        None => try_seal_body_digest(ops, reserves, settled_fees, shares)?,
    };
    Ok(domain_hash(
        "XCR.MESH.SEAL_BODY.V3",
        &[
            base.as_bytes(),
            relay_context_digest.as_bytes(),
            payout_root.as_bytes(),
            &cumulative_ponc_work.to_le_bytes(),
            &shard_id.to_le_bytes(),
            chain_domain_commitment.as_bytes(),
            state_root.as_bytes(),
        ],
    ))
}

/// V3 seal body digest (`XCR.MESH.SEAL_BODY.V3`), extending `V1`/`V2` by committing to
/// `relay_context_digest`, `payout_root`, `cumulative_ponc_work`, `shard_id`,
/// `chain_domain_hash`, and `state_root`.
#[allow(clippy::too_many_arguments)]
pub fn seal_body_digest_v3(
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    trailing_fee_ems_after_bits: Option<u128>,
    relay_context_digest: Hash32,
    payout_root: Hash32,
    cumulative_ponc_work: u128,
    shard_id: ShardId,
    chain_domain_commitment: Hash32,
    state_root: Hash32,
) -> Hash32 {
    let base = match trailing_fee_ems_after_bits {
        Some(after) => seal_body_digest_v2(ops, reserves, settled_fees, shares, after),
        None => seal_body_digest(ops, reserves, settled_fees, shares),
    };
    domain_hash(
        "XCR.MESH.SEAL_BODY.V3",
        &[
            base.as_bytes(),
            relay_context_digest.as_bytes(),
            payout_root.as_bytes(),
            &cumulative_ponc_work.to_le_bytes(),
            &shard_id.to_le_bytes(),
            chain_domain_commitment.as_bytes(),
            state_root.as_bytes(),
        ],
    )
}

/// Canonical consensus-deterministic `tx_batch_root` every `RecursiveZkState` /
/// [`xcr_ponc::ZkFoldBatchProof`] for `sealing_epoch` MUST commit to (`B-04` / `B-05`).
///
/// It is anchored to `last_seal_id` (the id of the seal that opened `sealing_epoch`), which every
/// honest node holds identically and which is unpredictable before that seal is certified, so a
/// fold can neither be precomputed against a dummy digest nor diverge between validators.
#[must_use]
pub fn canonical_epoch_tx_batch_root(
    chain: &ChainDomain,
    last_seal_id: &Hash32,
    sealing_epoch: EpochId,
) -> Hash32 {
    chain_domain_hash(
        "XCR.EPOCH.TX_BATCH_ROOT.V1",
        chain,
        &[last_seal_id.as_bytes(), &sealing_epoch.0.to_le_bytes()],
    )
}

/// Checked variant of [`seal_header_id`] failing closed on any structurally invalid
/// [`SealHeader`] wire payload instead of panicking.
pub fn try_seal_header_id(
    chain: &ChainDomain,
    header: &SealHeader,
) -> Result<Hash32, &'static str> {
    let mut bytes = Vec::with_capacity(header.encoded_len());
    header
        .try_encode_into(&mut bytes)
        .map_err(|_| "seal header failed canonical wire encoding")?;
    Ok(chain_domain_hash("XCR.MESH.SEAL.V6", chain, &[&bytes]))
}

/// A seal's id: what its votes are cast on. It commits, bound to the network and its genesis,
/// to everything in `header`: the version, shard, epoch and its seed, the seal before it, the
/// time, chain domain commitment, state root, cumulative PoNC work, payout root, relay context
/// digest, body digest, and what applying the seal leads to (the next epoch's seed and committee
/// and the Security Endurance Pool). Changing any of them gives a different seal, so a
/// certificate on this id proves the whole header.
pub fn seal_header_id(chain: &ChainDomain, header: &SealHeader) -> Hash32 {
    try_seal_header_id(chain, header).unwrap_or_else(|_| {
        chain_domain_hash(
            "XCR.MESH.SEAL.V6",
            chain,
            &[
                b"XCR.SEAL_HEADER.ENCODE_ERR",
                &header.epoch.0.to_le_bytes(),
                header.body_digest.as_bytes(),
            ],
        )
    })
}

/// The root of a committee: its epoch and every member's address, key and voting weight, in
/// address order. A seal names the committee it elects by this root.
pub fn committee_root(committee: &QuorumCommittee) -> Hash32 {
    let members = committee.members();
    let member_count = u32::try_from(members.len()).unwrap_or(u32::MAX);
    let mut bytes = Vec::with_capacity(members.len().saturating_mul(73));
    for m in members {
        bytes.extend_from_slice(m.address.as_bytes());
        bytes.push(m.public_key.scheme as u8);
        bytes.extend_from_slice(m.public_key.merkle_root.as_bytes());
        bytes.extend_from_slice(&m.weight.to_le_bytes());
    }
    domain_hash(
        "XCR.MESH.COMMITTEE.V1",
        &[
            &committee.epoch.0.to_le_bytes(),
            &member_count.to_le_bytes(),
            &bytes,
        ],
    )
}

/// What applying a seal leads to, which every node computes alike from the seal: the epoch's
/// payouts, the next epoch's committee and seed, and the Security Endurance Pool afterwards.
pub struct SealOutcome {
    pub settlement: EpochSettlement,
    pub next_committee: QuorumCommittee,
    pub next_epoch_seed: Hash32,
    pub endurance_after: SecurityEndurancePool,
    pub trailing_fee_ems_after_bits: u128,
    pub unreplenished_archived_after_bits: u128,
    pub uses_supply_line_body_v2: bool,
    /// Updated verified work-per-credit EMA rate in micro-units after this seal (`CLAIM-SAFE-06`,
    /// `CLAIM-SAFE-24`, `S2-2.1`, widened to `u128` for 1B-node / 1,000-year scale).
    pub work_per_credit_micros_after: u128,
    /// Exact total verified PoNC work weight credited in this epoch's Share-DAG (`S2-2.1`, `u128`).
    pub epoch_verified_work: u128,
    /// Exact total verified PoNC work weight credited in this epoch's Share-DAG (`u128`).
    pub epoch_verified_work_u128: u128,
    /// Un-normalized physical PoNC expected work across all verified `CpuVm` shares in this epoch
    /// (`[C-03]`, immune to silence-decay difficulty re-normalization; accumulated in
    /// `SealHeader::cumulative_ponc_work`).
    pub epoch_physical_work_u128: u128,
    /// Total bits distributed across all payouts in this epoch's settlement (12-decimal `u128`).
    pub epoch_distributed_bits: u128,
    /// Canonical Merkle root of this epoch's miner/relay payouts (`C-03`).
    pub payout_root: Hash32,
    /// Canonical digest of this epoch's [`RelaySealContext`] (`Hash32::ZERO` when inactive/absent).
    pub relay_context_digest: Hash32,
    /// Active ledger state-commitment digest width at `sealing_epoch` (`CLAIM-SAFE-14`).
    pub state_commitment_width: DigestWidth,
    /// Updated EdgeRelay forwarding thermostat state after this seal (`CLAIM-MINE-02`).
    pub forwarding_phi_after: ForwardingPhi,
    /// Total bits paid from the EdgeRelay forwarding pool in this seal (`0` when inactive).
    pub relay_payout_total_bits: u128,
    /// Pending swept dust bits dripped into the Security Endurance Pool during this seal (`[M-01]`).
    pub dust_swept_deposited_bits: u128,
    /// Cumulative `dust_swept_bits` accounted into the Security Endurance Pool after this seal (`[M-01]`).
    pub dust_swept_dripped_after_bits: u128,
    /// `true` iff depositing epoch endurance inflows or swept dust overflowed `u128::MAX` (`E-03`).
    pub endurance_overflowed: bool,
}

/// The money supply as a seal finds it, before its own operations run: what circulates (the
/// ledger's `circulating_supply`, the Endurance Pool and fees waiting for a seal included),
/// everything ever burned, and—on networks with `supply_line`—archived cold balances and the
/// 1-year fee moving sum (`A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupplyBeforeSeal {
    pub circulating: Amount,
    pub burned: Amount,
    pub archived_bits: u128,
    pub trailing_fee_ems_bits: u128,
    pub unreplenished_archived_bits: u128,
    /// Smoothed verified work-per-credit EMA rate entering this seal (`0` initializes to
    /// `MICRO_SCALE`, `S2-2.1`, widened to `u128` for 1B-node / 1,000-year scale).
    pub work_per_credit_micros_ema: u128,
    /// EdgeRelay forwarding thermostat state entering this seal (defaults to `ForwardingPhi::genesis()`).
    pub forwarding_phi_before: ForwardingPhi,
    /// Cumulative swept dust bits from `LedgerState::dust_swept_bits` (`[M-01]`).
    pub dust_swept_bits: u128,
    /// Cumulative swept dust bits already deposited into the Security Endurance Pool by prior seals (`[M-01]`).
    pub dust_swept_dripped_bits: u128,
}

impl Default for SupplyBeforeSeal {
    fn default() -> Self {
        Self {
            circulating: Amount::ZERO,
            burned: Amount::ZERO,
            archived_bits: 0,
            trailing_fee_ems_bits: 0,
            unreplenished_archived_bits: 0,
            work_per_credit_micros_ema: 0,
            forwarding_phi_before: ForwardingPhi::genesis(),
            dust_swept_bits: 0,
            dust_swept_dripped_bits: 0,
        }
    }
}

/// Optional EdgeRelay receipt and confirmation-latency inputs for
/// [`seal_outcome_with_relay_context`] (`CLAIM-MINE-02`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelaySealContext {
    /// Chain domain binding [`SignedRelayReceipt`] signatures (`None` uses
    /// `rules.network().chain_domain()`).
    pub chain: Option<ChainDomain>,
    /// Signed forwarding receipts collected during the sealing epoch.
    pub relay_receipts: Vec<SignedRelayReceipt>,
    /// Observed epoch confirmation latency in milliseconds, used to step [`ForwardingPhi`]
    /// when [`xcr_consensus::ProtocolRules::edge_relay_rewards`] is active.
    pub epoch_confirm_ms: Option<u64>,
    /// Hybrid key bundles for verified CPU share authors (in addition to bundles attached to
    /// `current_committee`), used to authenticate [`SignedRelayReceipt`] issuers.
    pub receiver_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// Optional Merkle inclusion proofs keyed by [`SignedRelayReceipt::receipt_digest`], proving
    /// each receipt belongs to its relay's committed `receipt_root` without requiring the entire
    /// local receipt set to equal the committed set (prevents unsolicited-receipt griefing).
    pub receipt_proofs: BTreeMap<Hash32, ReceiptInclusionProof>,
    /// Optional set of authentic epoch packet digests observed/sealed by the node (`05 HIGH-07`).
    /// Passed into [`RelayAntiCartelPolicy::valid_packet_digests`] so receipts referencing
    /// synthetic or out-of-epoch `packet_digest`s are rejected when known.
    pub valid_packet_digests: Option<BTreeSet<Hash32>>,
}

/// Finalized quorum certificate and committee VRF reveal inputs binding `next_epoch_seed`
/// against proposer seed grinding (`Q-03` / `SR-21`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedEntropyContext<'a> {
    /// Finalized quorum certificate digest (falls back to `seal_digest` only at genesis/pre-QC
    /// when `None`).
    pub quorum_cert_digest: Option<Hash32>,
    /// Committee hash-chain VRF reveals combined via
    /// [`xcr_consensus::sequential_seed_delay::combine_vrf_reveals`].
    pub vrf_reveals: &'a [[u8; 32]],
    /// Exact expected VDF iteration count (defaults to
    /// [`xcr_consensus::sequential_seed_delay::DEFAULT_SEED_VDF_ITERATIONS`] when `None`).
    pub expected_vdf_iterations: Option<u32>,
}

impl SupplyBeforeSeal {
    /// `floor_bps` basis points of everything ever issued (overflow-free `u128`).
    pub fn floor(&self, floor_bps: u16) -> Amount {
        let issued = self.circulating.bits().saturating_add(self.burned.bits());
        let bps = u128::from(floor_bps);
        let floor = (issued / 10_000)
            .saturating_mul(bps)
            .saturating_add(((issued % 10_000) * bps) / 10_000);
        Amount::from_bits(floor)
    }

    /// Live non-archived money supply (`S - archived_bits`) compared against the 1-year fee line.
    pub const fn live_supply_bits(&self) -> u128 {
        self.circulating.bits().saturating_sub(self.archived_bits)
    }

    /// Pending swept dust bits not yet deposited into the Security Endurance Pool (`[M-01]`).
    pub const fn pending_dust_swept_bits(&self) -> u128 {
        self.dust_swept_bits
            .saturating_sub(self.dust_swept_dripped_bits)
    }
}

/// Commitment to the share ids in the order already used for seal entropy (`id` ascending).
fn sorted_share_id_commitment(sorted_share_ids: &[Hash32]) -> Hash32 {
    let count = u32::try_from(sorted_share_ids.len()).unwrap_or(u32::MAX);
    let mut bytes =
        Vec::with_capacity(4usize.saturating_add(sorted_share_ids.len().saturating_mul(32)));
    bytes.extend_from_slice(&count.to_le_bytes());
    for id in sorted_share_ids {
        bytes.extend_from_slice(id.as_bytes());
    }
    domain_hash("XCR.MESH.SORTED_SHARE_IDS.V1", &[&bytes])
}

/// Computes what applying a seal for `sealing_epoch` leads to (see [`SealOutcome`]).
pub fn seal_outcome(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
) -> SealOutcome {
    seal_outcome_with_context(
        rules,
        sealing_epoch,
        epoch_seed,
        settled_fees,
        supply,
        verified,
        endurance_before,
        None,
        None,
    )
}

/// Verifies and scores `EdgeRelay` receipts against the sealing epoch's verified CPU share authors
/// and prior committee bundles, requiring each paid relay's `EdgeRelay` commitment share
/// `receipt_root` in `verified.dag` to match the canonical root of its verified receipts.
fn score_verified_seal_relay_receipts(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    verified: &VerifiedSeal,
    current_committee: Option<&QuorumCommittee>,
    relay_ctx: &RelaySealContext,
) -> BTreeMap<Address, u128> {
    let commitments = verified.dag.edge_relay_commitments();
    if commitments.is_empty() || relay_ctx.relay_receipts.is_empty() {
        return BTreeMap::new();
    }
    let chain = relay_ctx
        .chain
        .unwrap_or_else(|| rules.network().chain_domain());

    // Build `eligible_cpu_receivers` strictly from verified PoNC (`CpuVm` / `RecursiveZkState`,
    // `HI-12`) share authors in this seal plus members of `current_committee` (non-mining Sybils
    // can never issue valid receipts). Also collect PoNC-backed `eligible_relays` =
    // `eligible_addrs` PLUS the explicit `sh.reward` pay-to wallet address of any verified
    // `CpuVm` or `RecursiveZkState` share (whose author holds real PoNC work and whose
    // beneficiary count is capped 1-to-1 by `CONS-10`), while recording `author_to_reward` so a
    // validator can never issue self-receipts to its own `pay_to` wallet.
    let mut eligible_addrs: BTreeSet<Address> = BTreeSet::new();
    let mut eligible_relays: BTreeSet<Address> = BTreeSet::new();
    let mut author_to_reward: BTreeMap<Address, Address> = BTreeMap::new();
    let mut beneficiary_of: BTreeMap<Address, Address> = BTreeMap::new();
    for sh in verified.dag.shares() {
        let beneficiary = sh.reward.unwrap_or(sh.author);
        beneficiary_of.entry(sh.author).or_insert(beneficiary);
        if matches!(
            sh.work,
            WorkProof::CpuVm { .. } | WorkProof::RecursiveZkState { .. }
        ) {
            eligible_addrs.insert(sh.author);
            eligible_relays.insert(sh.author);
            if let Some(rew) = sh.reward {
                eligible_relays.insert(rew);
                author_to_reward.insert(sh.author, rew);
                beneficiary_of.insert(sh.author, rew);
            }
        }
    }
    if let Some(comm) = current_committee {
        for m in comm.members() {
            eligible_addrs.insert(m.address);
            eligible_relays.insert(m.address);
        }
    }
    let mut eligible_cpu_receivers: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
    let mut eligible_receiver_pks: BTreeMap<Address, PublicKey> = BTreeMap::new();
    let mut eligible_receiver_bundles87: BTreeMap<Address, HybridKeyBundle87> = BTreeMap::new();
    for &(addr, pk, _) in &verified.directory {
        if eligible_addrs.contains(&addr) && pk.to_address() == addr {
            eligible_receiver_pks.insert(addr, pk);
        }
    }
    if let Some(comm) = current_committee {
        for m in comm.members() {
            if eligible_addrs.contains(&m.address) && m.public_key.to_address() == m.address {
                eligible_receiver_pks
                    .entry(m.address)
                    .or_insert(m.public_key);
                if let Some(b87) = comm.key_bundle87(&m.address) {
                    eligible_receiver_bundles87.insert(m.address, b87.clone());
                }
            }
        }
    }
    for addr in eligible_addrs {
        let bundle = relay_ctx
            .receiver_bundles
            .get(&addr)
            .or_else(|| current_committee.and_then(|c| c.key_bundle(&addr)));
        if let Some(bundle) = bundle {
            let pk = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: bundle.commitment(),
            };
            if pk.to_address() == addr {
                eligible_cpu_receivers.insert(addr, bundle.clone());
                eligible_receiver_pks.entry(addr).or_insert(pk);
            }
        }
    }
    if eligible_cpu_receivers.is_empty() && eligible_receiver_pks.is_empty() {
        return BTreeMap::new();
    }

    let commitment_map: BTreeMap<Address, Hash32> = commitments
        .into_iter()
        .map(|(author, _packets, receipt_root)| (author, receipt_root))
        .collect();

    // Verify each receipt signature **once** across Hybrid ML-DSA-65, Hybrid ML-DSA-87,
    // SLH-DSA-128s, and post-lattice SLH-DSA-256s (`0x07`, 29,857 B) (`[E-04]`) using a shared
    // `PreparedKeyCache` and pass `preverified: true` to `score_relay_receipts_with_keys`.
    let key_cache = PreparedKeyCache::default();
    let mut verified_by_relay: BTreeMap<Address, Vec<SignedRelayReceipt>> = BTreeMap::new();
    for receipt in &relay_ctx.relay_receipts {
        if !commitment_map.contains_key(&receipt.relay_node)
            || !eligible_relays.contains(&receipt.relay_node)
        {
            continue;
        }
        // Reject self-receipts from a validator to its own `pay_to` wallet address.
        if author_to_reward.get(&receipt.receiver_node) == Some(&receipt.relay_node) {
            continue;
        }
        let bundle = eligible_cpu_receivers.get(&receipt.receiver_node);
        let receiver_pk = eligible_receiver_pks.get(&receipt.receiver_node);
        let valid = if let Some(pk) = receiver_pk {
            let b87 = eligible_receiver_bundles87.get(&receipt.receiver_node);
            receipt.verify_with_public_key(&chain, sealing_epoch, pk, bundle, b87, Some(&key_cache))
        } else if let Some(b) = bundle {
            receipt.verify_with_cache(&chain, sealing_epoch, b, &key_cache)
        } else {
            false
        };
        if valid {
            verified_by_relay
                .entry(receipt.relay_node)
                .or_default()
                .push(receipt.clone());
        }
    }

    let mut root_verified_receipts: Vec<SignedRelayReceipt> = Vec::new();
    for (relay_node, claimed_root) in &commitment_map {
        if *claimed_root == Hash32::ZERO {
            continue;
        }
        let Some(receipts_for_relay) = verified_by_relay.get(relay_node) else {
            continue;
        };
        // Prefer committed-subset inclusion proofs when supplied so a single unsolicited extra
        // valid receipt injected by an attacker cannot alter the root and zero out a relay's pay.
        let proven_subset: Vec<(SignedRelayReceipt, ReceiptInclusionProof)> = receipts_for_relay
            .iter()
            .filter_map(|r| {
                let proof = relay_ctx.receipt_proofs.get(&r.receipt_digest())?;
                let pair = (r.clone(), proof.clone());
                verify_committed_receipt_subset(
                    sealing_epoch,
                    *relay_node,
                    claimed_root,
                    core::slice::from_ref(&pair),
                )
                .then_some(pair)
            })
            .collect();
        if !proven_subset.is_empty()
            && verify_committed_receipt_subset(
                sealing_epoch,
                *relay_node,
                claimed_root,
                &proven_subset,
            )
        {
            root_verified_receipts.extend(proven_subset.into_iter().map(|(r, _)| r));
        } else if compute_receipt_root(sealing_epoch, *relay_node, receipts_for_relay)
            == *claimed_root
        {
            root_verified_receipts.extend(receipts_for_relay.iter().cloned());
        }
    }
    if root_verified_receipts.is_empty() {
        return BTreeMap::new();
    }

    let min_distinct_peers = match rules.network() {
        NetworkProfile::LocalDevnet => MIN_DISTINCT_RELAY_PEERS_DEVNET,
        NetworkProfile::Mainnet | NetworkProfile::TestnetBeta => MIN_DISTINCT_RELAY_PEERS_MAINNET,
    };
    let options = RelayScoringOptions {
        known_packet_digests: None,
        preverified: true,
        key_cache: Some(&key_cache),
        eligible_relays: Some(&eligible_relays),
    };
    let policy = RelayAntiCartelPolicy {
        valid_packet_digests: relay_ctx.valid_packet_digests.as_ref(),
        beneficiary_of: Some(&beneficiary_of),
        max_issued_per_receiver: None,
        max_mutual_pair_credit: None,
    };
    score_relay_receipts_hardened(
        &chain,
        sealing_epoch,
        &root_verified_receipts,
        &eligible_cpu_receivers,
        &eligible_receiver_pks,
        &eligible_receiver_bundles87,
        MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
        min_distinct_peers,
        &options,
        &policy,
    )
}

/// [`seal_outcome`] with optional incumbent committee and proven multi-epoch miner set for
/// networks that run staggered 3-cohort committee rotation (`ProtocolRules::cohort_committee_rotation`).
#[allow(clippy::too_many_arguments)]
pub fn seal_outcome_with_context(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
    current_committee: Option<&QuorumCommittee>,
    proven_miners: Option<&BTreeSet<Address>>,
) -> SealOutcome {
    seal_outcome_with_relay_context(
        rules,
        sealing_epoch,
        epoch_seed,
        settled_fees,
        supply,
        verified,
        endurance_before,
        current_committee,
        proven_miners,
        None,
    )
}

/// [`seal_outcome_with_context`] with optional [`RelaySealContext`] for networks where
/// `ProtocolRules::edge_relay_rewards` is active.
#[allow(clippy::too_many_arguments)]
pub fn seal_outcome_with_relay_context(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
    current_committee: Option<&QuorumCommittee>,
    proven_miners: Option<&BTreeSet<Address>>,
    relay_context: Option<&RelaySealContext>,
) -> SealOutcome {
    seal_outcome_with_relay_context_and_exclusions(
        rules,
        sealing_epoch,
        epoch_seed,
        settled_fees,
        supply,
        verified,
        endurance_before,
        current_committee,
        proven_miners,
        relay_context,
        None,
    )
}

/// [`seal_outcome_with_relay_context`] additionally excluding slashed / equivocating validators
/// in `excluded_validators` from next-epoch committee election (`HI-03`).
#[allow(clippy::too_many_arguments)]
pub fn seal_outcome_with_relay_context_and_exclusions(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
    current_committee: Option<&QuorumCommittee>,
    proven_miners: Option<&BTreeSet<Address>>,
    relay_context: Option<&RelaySealContext>,
    excluded_validators: Option<&BTreeSet<Address>>,
) -> SealOutcome {
    seal_outcome_with_seed_context_and_exclusions(
        rules,
        sealing_epoch,
        epoch_seed,
        settled_fees,
        supply,
        verified,
        endurance_before,
        current_committee,
        proven_miners,
        relay_context,
        SeedEntropyContext::default(),
        excluded_validators,
    )
}

/// [`seal_outcome_with_relay_context`] with explicit [`SeedEntropyContext`] binding
/// `next_epoch_seed` to a finalized quorum certificate digest and committee VRF reveals.
#[allow(clippy::too_many_arguments)]
pub fn seal_outcome_with_seed_context(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
    current_committee: Option<&QuorumCommittee>,
    proven_miners: Option<&BTreeSet<Address>>,
    relay_context: Option<&RelaySealContext>,
    seed_context: SeedEntropyContext<'_>,
) -> SealOutcome {
    seal_outcome_with_seed_context_and_exclusions(
        rules,
        sealing_epoch,
        epoch_seed,
        settled_fees,
        supply,
        verified,
        endurance_before,
        current_committee,
        proven_miners,
        relay_context,
        seed_context,
        None,
    )
}

/// [`seal_outcome_with_seed_context`] with optional `excluded_validators` slashing exclusions
/// forwarded directly into [`QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions`]
/// (`HI-03`).
#[allow(clippy::too_many_arguments)]
pub fn seal_outcome_with_seed_context_and_exclusions(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
    current_committee: Option<&QuorumCommittee>,
    proven_miners: Option<&BTreeSet<Address>>,
    relay_context: Option<&RelaySealContext>,
    seed_context: SeedEntropyContext<'_>,
    excluded_validators: Option<&BTreeSet<Address>>,
) -> SealOutcome {
    let mut endurance_after = endurance_before;
    let r_sealing = rules.rules_at(sealing_epoch);
    let edge_relay_active = r_sealing.edge_relay_rewards && xcr_ponc::edge_relay_accepted();

    let relay_context_digest = match (edge_relay_active, relay_context) {
        (true, Some(ctx)) => compute_relay_context_digest(
            sealing_epoch,
            &ctx.relay_receipts,
            ctx.epoch_confirm_ms.unwrap_or(0),
        ),
        _ => Hash32::ZERO,
    };

    let (forwarding_phi_after, phi_bps_for_epoch, relay_credits) = if edge_relay_active {
        let mut phi = supply.forwarding_phi_before.sanitize();
        let phi_bps = phi.phi_bps;
        let credits = relay_context
            .map(|ctx| {
                score_verified_seal_relay_receipts(
                    rules,
                    sealing_epoch,
                    verified,
                    current_committee,
                    ctx,
                )
            })
            .unwrap_or_default();
        if let Some(confirm_ms) = relay_context.and_then(|ctx| ctx.epoch_confirm_ms) {
            phi.observe_epoch(confirm_ms.clamp(1, TARGET_MAX_MS));
        }
        (phi, phi_bps, credits)
    } else {
        (supply.forwarding_phi_before, 0, BTreeMap::new())
    };

    let (split, drip, trailing_fee_ems_after_bits, unreplenished_archived_after_bits) =
        if r_sealing.supply_line {
            let emission = EpochShareDag::phase1_epoch_emission(sealing_epoch);
            let (split, relief_used) = FeeSplit::compute_with_supply_line(
                settled_fees,
                emission,
                supply.live_supply_bits(),
                supply.trailing_fee_ems_bits,
                supply.unreplenished_archived_bits,
            );
            let drip = endurance_after.release_for_epoch_with_inflow(split.endurance_deposit);
            (
                split,
                drip,
                next_trailing_fee_ems_bits_no_stall(supply.trailing_fee_ems_bits, settled_fees),
                supply
                    .unreplenished_archived_bits
                    .saturating_sub(relief_used),
            )
        } else {
            let drip = endurance_after.release_for_epoch();
            (
                FeeSplit::settle_unburned(settled_fees),
                drip,
                supply.trailing_fee_ems_bits,
                supply.unreplenished_archived_bits,
            )
        };

    let (settlement, relay_payout_total_bits) = if edge_relay_active && !relay_credits.is_empty() {
        let fwd = verified.dag.settle_split_with_forwarding_breakdown(
            split,
            drip,
            phi_bps_for_epoch,
            &relay_credits,
        );
        (fwd.settlement, fwd.forwarding_pool_paid.bits())
    } else {
        (verified.dag.settle_epoch_with_split(split, drip), 0)
    };
    let mut endurance_overflowed = false;
    if endurance_after
        .deposit(settlement.endurance_deposited)
        .is_err()
    {
        endurance_overflowed = true;
        endurance_after.balance = Amount::from_bits(u128::MAX);
    }
    // [M-01] Drip any pending `dust_swept_bits` cleanly into the Security Endurance Pool
    // so swept dust is never stranded in an unread accumulator.
    let dust_swept_deposited_bits = supply.pending_dust_swept_bits();
    if dust_swept_deposited_bits > 0
        && endurance_after
            .deposit(Amount::from_bits(dust_swept_deposited_bits))
            .is_err()
    {
        endurance_overflowed = true;
        endurance_after.balance = Amount::from_bits(u128::MAX);
    }
    let dust_swept_dripped_after_bits = supply
        .dust_swept_dripped_bits
        .saturating_add(dust_swept_deposited_bits);

    let payout_root = settlement.payout_merkle_root().root;
    let epoch_verified_work_u128: u128 = verified.dag.cumulative_work_u128();
    let epoch_physical_work_u128: u128 = verified.dag.cumulative_physical_work_u128();
    let epoch_verified_work = epoch_verified_work_u128;
    let epoch_distributed_bits: u128 = settlement
        .payouts
        .iter()
        .fold(0u128, |acc, (_, amt, _)| acc.saturating_add(amt.bits()));
    let work_per_credit_micros_after = if r_sealing.records_work_rate {
        let initial_rate = if supply.work_per_credit_micros_ema == 0 {
            u128::from(MICRO_SCALE)
        } else {
            supply.work_per_credit_micros_ema
        };
        let mut ema = WorkPerCreditEma128::new(initial_rate);
        let ema_work = if epoch_physical_work_u128 > 0 {
            epoch_physical_work_u128
        } else {
            epoch_verified_work_u128
        };
        ema.observe_epoch(ema_work, Amount::from_bits(epoch_distributed_bits))
    } else {
        supply.work_per_credit_micros_ema
    };
    let next_epoch = EpochId(sealing_epoch.0.saturating_add(1));
    let r_next = rules.rules_at(next_epoch);
    let mut candidates =
        QuorumCommittee::candidates_from_settlement(&settlement, &verified.directory);
    if next_epoch.0 < r_next.launch_equal_seat_epochs {
        // [C-01]: Gate launch-hour equal-seat weight strictly on genuine `WorkProof::CpuVm`
        // shares meeting the epoch CPU floor weight (NEVER `min_weight = 1` or fake/ZK/relay
        // shares).
        let floor_q8 = r_sealing
            .min_cpu_zero_bits
            .saturating_mul(DIFFICULTY_Q8_ONE_BIT)
            .min(verified.dag.min_difficulty_q8);
        let launch_cpu_min_weight =
            launch_hour_cpu_floor_weight(floor_q8, verified.dag.weight_base_q8);
        let mut genuine_cpu_weight: BTreeMap<Address, u64> = BTreeMap::new();
        for sh in verified.dag.shares() {
            if let WorkProof::CpuVm { digest, .. } = &sh.work
                && digest_difficulty_q8(digest) >= floor_q8
            {
                let entry = genuine_cpu_weight.entry(sh.author).or_insert(0);
                *entry = entry.saturating_add(sh.verified_weight);
            }
        }
        for c in &mut candidates {
            c.weight = genuine_cpu_weight.get(&c.address).copied().unwrap_or(0);
        }
        xcr_consensus::equalize_launch_hour_weights_with_floor(
            next_epoch,
            r_next.launch_equal_seat_epochs,
            launch_cpu_min_weight,
            &mut candidates,
        );
        candidates.retain(|c| c.weight > 0);
    }
    let next_committee = if r_next.cohort_committee_rotation {
        QuorumCommittee::elect_candidates_with_cohort_warmup_and_exclusions(
            next_epoch,
            candidates,
            epoch_seed,
            r_next.max_committee_members,
            current_committee,
            proven_miners,
            excluded_validators,
        )
    } else {
        if let Some(ex) = excluded_validators {
            candidates.retain(|c| !ex.contains(&c.address));
        }
        QuorumCommittee::elect_candidates_by_weighted_lottery_capped(
            next_epoch,
            candidates,
            epoch_seed,
            r_next.max_committee_members,
        )
    };
    // CONS-11: Mix canonical sorted `(share.id, pow_digest)` across all verified shares without
    // malleable `settled_fees` so proposers cannot grind `next_epoch_seed` by tweaking fee bits.
    let mut share_entropy: Vec<(Hash32, Hash32)> = verified
        .dag
        .shares()
        .iter()
        .map(|sh| {
            let pow = match &sh.work {
                WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => *digest,
                WorkProof::RecursiveZkState { proof_digest, .. } => *proof_digest,
                WorkProof::EdgeRelay { receipt_root, .. } => *receipt_root,
            };
            (sh.id, pow)
        })
        .collect();
    share_entropy.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let entropy_count = u32::try_from(share_entropy.len()).unwrap_or(u32::MAX);
    let mut commitment =
        Vec::with_capacity(44usize.saturating_add(share_entropy.len().saturating_mul(64)));
    commitment.extend_from_slice(epoch_seed.as_bytes());
    commitment.extend_from_slice(&sealing_epoch.0.to_le_bytes());
    commitment.extend_from_slice(&entropy_count.to_le_bytes());
    for (id, pow) in &share_entropy {
        commitment.extend_from_slice(id.as_bytes());
        commitment.extend_from_slice(pow.as_bytes());
    }
    let mut seal_digest = domain_hash("XCR.MESH.SEAL_ENTROPY.V2", &[&commitment]);
    for step in 0u32..64 {
        seal_digest = domain_hash(
            "XCR.MESH.SEAL_ENTROPY_STEP.V2",
            &[&step.to_le_bytes(), seal_digest.as_bytes()],
        );
    }
    // SR-21 / Q-03: Bind the sequential delay input to the finalized `quorum_cert_digest` and
    // XOR-combined committee VRF reveals (falling back to `seal_digest` only at genesis/pre-QC
    // when neither is supplied), and check `verify_ungrindable_epoch_seed_exact` with exact
    // expected iterations. Networks without `supply_line` keep the undelayed digest.
    let qc_binding = match (
        seed_context.quorum_cert_digest,
        seed_context.vrf_reveals.is_empty(),
    ) {
        (Some(qc), false) => {
            let combined_vrf =
                xcr_consensus::sequential_seed_delay::combine_vrf_reveals(seed_context.vrf_reveals);
            domain_hash(
                "XCR.MESH.SEED_QC_VRF.V1",
                &[qc.as_bytes(), &combined_vrf, seal_digest.as_bytes()],
            )
        }
        (Some(qc), true) => domain_hash(
            "XCR.MESH.SEED_QC_VRF.V1",
            &[qc.as_bytes(), &[0u8; 32], seal_digest.as_bytes()],
        ),
        (None, false) => {
            let combined_vrf =
                xcr_consensus::sequential_seed_delay::combine_vrf_reveals(seed_context.vrf_reveals);
            domain_hash(
                "XCR.MESH.SEED_QC_VRF.V1",
                &[seal_digest.as_bytes(), &combined_vrf],
            )
        }
        (None, true) => seal_digest,
    };
    let next_epoch_seed = if r_sealing.supply_line {
        let sorted_share_ids: Vec<Hash32> = share_entropy.iter().map(|(id, _)| *id).collect();
        let sorted_share_root = sorted_share_id_commitment(&sorted_share_ids);
        let expected_iterations = seed_context
            .expected_vdf_iterations
            .filter(|&it| it > 0)
            .map(|it| it.min(xcr_consensus::MAX_SEED_VDF_ITERATIONS))
            .unwrap_or_else(|| {
                xcr_consensus::sequential_seed_delay::seed_vdf_iterations_for_epoch(
                    rules.network(),
                    verified.dag.min_difficulty_q8,
                )
            });
        let proof = xcr_consensus::sequential_seed_delay::prove_ungrindable_epoch_seed(
            epoch_seed,
            next_epoch,
            &qc_binding,
            &sorted_share_root,
            expected_iterations,
        );
        #[allow(clippy::expect_used)]
        // INVARIANT (`B-19`): `proof` was just produced with exact `expected_iterations` and
        // MUST verify via `derive_epoch_seed_with_delay_proof_exact`; never fall back to an
        // unverified output seed.
        derive_epoch_seed_with_delay_proof_exact(
            rules.network(),
            next_epoch,
            &qc_binding,
            Some(EpochSeedDelay {
                prev_seed: epoch_seed,
                quorum_cert_digest: &qc_binding,
                sorted_share_root: &sorted_share_root,
                proof: &proof,
            }),
            expected_iterations,
        )
        .expect("freshly proved VDF seed proof must satisfy exact verification")
    } else {
        derive_epoch_seed(rules.network(), next_epoch, &qc_binding)
    };
    SealOutcome {
        settlement,
        next_epoch_seed,
        next_committee,
        endurance_after,
        trailing_fee_ems_after_bits,
        unreplenished_archived_after_bits,
        uses_supply_line_body_v2: r_sealing.supply_line,
        work_per_credit_micros_after,
        epoch_verified_work,
        epoch_verified_work_u128,
        epoch_physical_work_u128,
        epoch_distributed_bits,
        payout_root,
        relay_context_digest,
        state_commitment_width: r_sealing.state_commitment_width,
        forwarding_phi_after,
        relay_payout_total_bits,
        dust_swept_deposited_bits,
        dust_swept_dripped_after_bits,
        endurance_overflowed,
    }
}

/// Minimum canonical weight of a genuine `WorkProof::CpuVm` share meeting `min_difficulty_q8`
/// relative to `weight_base_q8`, matching [`xcr_ponc::canonical_cpu_share_weight_at_q8_with_baseline`]
/// at the worst-case valid mantissa (`denom = 511`) (`[C-01]`).
pub(crate) fn launch_hour_cpu_floor_weight(min_difficulty_q8: u32, weight_base_q8: u32) -> u64 {
    let z = (min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT).min(255);
    let base_z = (weight_base_q8 / DIFFICULTY_Q8_ONE_BIT).saturating_sub(10);
    let denom = 511u128;
    if z >= base_z {
        let rel_z = (z - base_z).min(36);
        let numer = (100u128 * 256u128) << rel_z;
        (numer / denom).max(1) as u64
    } else {
        let deficit = base_z - z;
        if deficit >= 64 {
            1
        } else {
            let scaled_denom = denom.checked_shl(deficit).unwrap_or(u128::MAX);
            ((100u128 * 256u128) / scaled_denom).max(1) as u64
        }
    }
}

/// Exact overflow-free `floor(a * b / d)` for positive `d`, delegating to canonical 256-bit
/// [`xcr_primitives::U256::mul_div_floor_saturating`].
#[inline]
fn mul_div_floor_u128(a: u128, b: u128, d: u128) -> u128 {
    xcr_primitives::U256::mul_div_floor_saturating(a, b, d)
}

/// Computes bounded `(effective_weight, signal_bits)` pairs across `shares` for upgrade
/// signalling (`[C-01]`):
/// - `WorkProof::CpuVm` shares contribute their verified weight.
/// - `WorkProof::RecursiveZkState` shares are strictly capped to `r_sealing.max_zk_work_share_bps`
///   (`<= 30%` of combined `CPU + ZK` signalling weight, and `0` whenever total CPU weight is `0`
///   or `recursive_zk_fold_enabled` is `false`), mirroring `EpochShareDag::effective_work_weights`
///   so raw uncapped ZK `verified_weight` can NEVER dominate upgrade signalling.
/// - `WorkProof::EdgeRelay` and `WorkProof::EarnOnlyCpu` shares contribute `0` signalling weight.
fn bounded_share_signals<'a>(
    r_sealing: &xcr_consensus::ProtocolRules,
    shares: impl Iterator<Item = &'a ComputeShare> + Clone,
) -> Vec<(u64, u32)> {
    let mut total_cpu_weight = 0u128;
    let mut total_zk_raw_weight = 0u128;
    for sh in shares.clone() {
        match &sh.work {
            WorkProof::CpuVm { .. } => {
                total_cpu_weight = total_cpu_weight.saturating_add(u128::from(sh.verified_weight));
            }
            WorkProof::RecursiveZkState { .. } => {
                total_zk_raw_weight =
                    total_zk_raw_weight.saturating_add(u128::from(sh.verified_weight));
            }
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => {}
        }
    }

    let zk_bps_u16 = r_sealing.max_zk_work_share_bps.min(10_000);
    let zk_bps = u128::from(zk_bps_u16);
    let max_zk_total: u128 =
        if !r_sealing.recursive_zk_fold_enabled || zk_bps == 0 || total_cpu_weight == 0 {
            0
        } else if zk_bps_u16 >= 10_000 {
            total_zk_raw_weight
        } else {
            // Cap ZK so `zk / (cpu + zk) <= zk_bps / 10_000` => `zk <= cpu * zk_bps / (10_000 - zk_bps)`.
            mul_div_floor_u128(
                total_cpu_weight,
                zk_bps,
                u128::from(10_000u16.saturating_sub(zk_bps_u16)),
            )
        };

    shares
        .map(|sh| {
            let effective_weight = match &sh.work {
                WorkProof::CpuVm { .. } => sh.verified_weight,
                WorkProof::RecursiveZkState { .. } => {
                    if max_zk_total == 0 || total_zk_raw_weight == 0 {
                        0
                    } else if total_zk_raw_weight <= max_zk_total {
                        sh.verified_weight
                    } else {
                        let scaled = mul_div_floor_u128(
                            u128::from(sh.verified_weight),
                            max_zk_total,
                            total_zk_raw_weight,
                        );
                        u64::try_from(scaled).unwrap_or(u64::MAX)
                    }
                }
                WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => 0,
            };
            (effective_weight, sh.signal_bits)
        })
        .collect()
}

/// Adds the upgrade signals of the shares a seal for `sealed_epoch` paid to the signalling tally
/// (`docs/UPGRADES.md` §3), bounding `RecursiveZkState` share weight to the active
/// `max_zk_work_share_bps` cap (`<= 30%`, `0` without CPU work, `[C-01]`) and discounting stale
/// releases ([`RuleSchedule::record_epoch_share_signals`]).
///
/// Every node calls it once a seal is applied, with the seal's own shares, so all of them count
/// the same compute.
pub fn record_seal_signals(
    rules: &mut RuleSchedule,
    sealed_epoch: EpochId,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) {
    let r_sealing = *rules.rules_at(sealed_epoch);
    let signals = bounded_share_signals(&r_sealing, sealed_shares.iter().map(|(sh, _, _)| sh));
    rules.record_epoch_share_signals(sealed_epoch, &signals);
}

/// Like [`record_seal_signals`], sourcing shares directly from a [`VerifiedSeal`] whose PoNC
/// weights have already been verified by [`EpochShareDag`] (`[C-01]`).
pub fn record_seal_signals_verified(
    rules: &mut RuleSchedule,
    sealed_epoch: EpochId,
    verified: &VerifiedSeal,
) {
    let r_sealing = *rules.rules_at(sealed_epoch);
    let signals = bounded_share_signals(&r_sealing, verified.dag.shares().iter());
    rules.record_epoch_share_signals(sealed_epoch, &signals);
}

/// Canonical seal placement inputs shared by header construction (`header_of`) and verified-seal
/// application (`apply_verified_seal`) so both produce bit-identical [`SealOutcome`] and V2
/// [`SealHeader`] values (including `relay_context_digest`, `payout_root`, and `body_digest`)
/// whenever `ProtocolRules::edge_relay_rewards` is enabled.
#[derive(Clone, Copy)]
pub struct SealHeaderContext<'a> {
    pub chain: ChainDomain,
    pub shard_id: ShardId,
    pub rules: &'a RuleSchedule,
    pub epoch: EpochId,
    pub epoch_seed: Hash32,
    pub prev_seal_id: Hash32,
    pub state_root: Hash32,
    pub prev_cumulative_ponc_work: u128,
    pub endurance_before: SecurityEndurancePool,
    pub supply: SupplyBeforeSeal,
    pub current_committee: Option<&'a QuorumCommittee>,
    pub proven_miners: Option<&'a BTreeSet<Address>>,
}

/// Computes both the canonical V2 [`SealHeader`] and [`SealOutcome`] in one unified pass over
/// [`seal_outcome_with_relay_context`] and [`seal_header_v2`].
///
/// Both header construction (`header_of`) and seal application (`apply_verified_seal`) must pass
/// the same `relay_context` through this helper (or [`seal_outcome_with_relay_context`]) so
/// `relay_context_digest`, `payout_root`, and `body_digest` never diverge when
/// `ProtocolRules::edge_relay_rewards` is active.
#[allow(clippy::too_many_arguments)]
pub fn seal_header_v2_with_relay_context(
    ctx: &SealHeaderContext<'_>,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    relay_context: Option<&RelaySealContext>,
) -> (SealHeader, SealOutcome) {
    let outcome = seal_outcome_with_relay_context(
        ctx.rules,
        ctx.epoch,
        &ctx.epoch_seed,
        settled_fees,
        ctx.supply,
        verified,
        ctx.endurance_before,
        ctx.current_committee,
        ctx.proven_miners,
        relay_context,
    );
    let header = seal_header_v2(
        &ctx.chain,
        ctx.shard_id,
        ctx.epoch,
        &ctx.epoch_seed,
        &ctx.prev_seal_id,
        time_unix,
        ctx.state_root,
        ctx.prev_cumulative_ponc_work,
        ops,
        reserves,
        settled_fees,
        shares,
        &outcome,
    );
    (header, outcome)
}

/// Builds a V2 [`SealHeader`] committing all outcome and V2 metadata fields (including
/// `chain_domain_hash`, `shard_id`, `state_root`, `cumulative_ponc_work`, `payout_root`, and
/// `relay_context_digest`) into both the header and `body_digest` (`seal_body_digest_v3`).
#[allow(clippy::too_many_arguments)]
pub fn seal_header_v2(
    chain: &ChainDomain,
    shard_id: ShardId,
    epoch: EpochId,
    epoch_seed: &Hash32,
    prev_seal_id: &Hash32,
    time_unix: u64,
    state_root: Hash32,
    prev_cumulative_ponc_work: u128,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    outcome: &SealOutcome,
) -> SealHeader {
    let chain_domain_commitment = seal_chain_domain_hash(chain);
    let cumulative_ponc_work =
        prev_cumulative_ponc_work.saturating_add(outcome.epoch_physical_work_u128);
    let body_digest = seal_body_digest_v3(
        ops,
        reserves,
        settled_fees,
        shares,
        outcome
            .uses_supply_line_body_v2
            .then_some(outcome.trailing_fee_ems_after_bits),
        outcome.relay_context_digest,
        outcome.payout_root,
        cumulative_ponc_work,
        shard_id,
        chain_domain_commitment,
        state_root,
    );
    SealHeader {
        version: SEAL_HEADER_VERSION_V2,
        shard_id,
        epoch,
        epoch_seed: *epoch_seed,
        prev_seal_id: *prev_seal_id,
        time_unix,
        chain_domain_hash: chain_domain_commitment,
        state_root,
        cumulative_ponc_work,
        payout_root: outcome.payout_root,
        relay_context_digest: outcome.relay_context_digest,
        body_digest,
        next_epoch_seed: outcome.next_epoch_seed,
        next_committee_root: committee_root(&outcome.next_committee),
        endurance_after: outcome.endurance_after.balance,
        extensions: Vec::new(),
    }
}

/// The V2 header of a seal for `epoch` with these contents and this outcome (shard `0`, zero
/// `chain_domain_hash` / `state_root`, `cumulative_ponc_work = outcome.epoch_verified_work_u128`).
/// Prefer [`seal_header_v2`] when chain domain, shard, state root, and prior cumulative work are
/// known.
#[allow(clippy::too_many_arguments)]
pub fn seal_header(
    epoch: EpochId,
    epoch_seed: &Hash32,
    prev_seal_id: &Hash32,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    outcome: &SealOutcome,
) -> SealHeader {
    let body_digest = seal_body_digest_v3(
        ops,
        reserves,
        settled_fees,
        shares,
        outcome
            .uses_supply_line_body_v2
            .then_some(outcome.trailing_fee_ems_after_bits),
        outcome.relay_context_digest,
        outcome.payout_root,
        outcome.epoch_physical_work_u128,
        0,
        Hash32::ZERO,
        Hash32::ZERO,
    );
    SealHeader {
        version: SEAL_HEADER_VERSION_V2,
        shard_id: 0,
        epoch,
        epoch_seed: *epoch_seed,
        prev_seal_id: *prev_seal_id,
        time_unix,
        chain_domain_hash: Hash32::ZERO,
        state_root: Hash32::ZERO,
        cumulative_ponc_work: outcome.epoch_physical_work_u128,
        payout_root: outcome.payout_root,
        relay_context_digest: outcome.relay_context_digest,
        body_digest,
        next_epoch_seed: outcome.next_epoch_seed,
        next_committee_root: committee_root(&outcome.next_committee),
        endurance_after: outcome.endurance_after.balance,
        extensions: Vec::new(),
    }
}

/// Why a seal's shares were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealRejected(pub &'static str);

impl core::fmt::Display for SealRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

/// A verified seal under judgement: its time, the fees it settles, its shares as verified and
/// each author's shares in it.
pub struct SealToJudge<'a> {
    pub time_unix: u64,
    pub settled_fees: Amount,
    pub verified: &'a VerifiedSeal,
    pub authors: &'a BTreeMap<Address, AuthorShares>,
}

/// What the judging validator knows: its clock, the last seal's time, the weight each author
/// has had for the grace period, its own Share-DAG and the fees it has seen paid.
pub struct ValidatorView<'a> {
    pub now_unix: u64,
    /// The previous seal's time (0 before Epoch 0's seal).
    pub last_seal_time_unix: u64,
    /// The network's epoch length where the rules bound how far one seal's time may move
    /// (`ProtocolRules::seal_time_cap`; [`seal_time_floor_secs`], [`seal_time_cap_secs`]).
    /// `None` where they don't: a seal's time then only may not go back.
    pub seal_time_cap_epoch_ms: Option<u64>,
    /// Committee-weighted median timestamp from the previous epoch's certified precommits
    /// (`ProtocolRules::median_seal_clock`, `CLAIM-SAFE-10b`). `None` at Epoch 0 or when
    /// `median_seal_clock` is disabled.
    pub prev_cert_mtp_unix: Option<u64>,
    /// Each author's weight this validator has known of for the grace period.
    pub settled_work: &'a [(Address, u64)],
    pub dag: &'a EpochShareDag,
    pub share_meta: &'a BTreeMap<Address, (PublicKey, PublicKey)>,
    pub unsettled_fee_bits: i128,
}

/// The shares of a seal after every one has been checked ([`verify_seal_shares`]): the Share-DAG
/// they form, the authors who may be drawn for the next committee, and the key each author's
/// rewards are paid to.
pub struct VerifiedSeal {
    /// The seal's shares, checked, as a Share-DAG.
    pub dag: EpochShareDag,
    /// The seal's authors, by address, with their keys and vote weight. Each runs a node, so
    /// each may vote.
    pub directory: Vec<(Address, PublicKey, u16)>,
    /// The reward key of every author.
    pub reward_pks: BTreeMap<Address, PublicKey>,
}

impl VerifiedSeal {
    /// The work the seal credits to `author`.
    pub fn author_weight(&self, author: &Address) -> u64 {
        self.dag.worker_weight(author)
    }

    /// Authors in the seal: each runs a node, so each may vote.
    pub fn voting_author_count(&self) -> usize {
        self.directory.len()
    }

    /// Count of distinct authors in `self.directory` that contributed at least one verified
    /// memory-hard `WorkProof::CpuVm` share (`P-C09`).
    ///
    /// Used to gate `min_genesis_authors` so ZK-only authors (which are excluded from Epoch 1's
    /// launch-hour CPU committee) can never satisfy the Epoch 0 author quorum.
    pub fn cpu_voting_author_count(&self) -> usize {
        let mut cpu_authors: BTreeSet<Address> = BTreeSet::new();
        for sh in self.dag.shares() {
            if matches!(sh.work, WorkProof::CpuVm { .. }) {
                cpu_authors.insert(sh.author);
            }
        }
        self.directory
            .iter()
            .filter(|(addr, _, _)| cpu_authors.contains(addr))
            .count()
    }
}

/// Checks every share of a seal for `sealing_epoch` against `rules` and the epoch's seed: its
/// epoch and author, the reward key its miner chose, its parents and its work. Changes nothing.
pub fn verify_seal_shares(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_decay(
        rules,
        sealing_epoch,
        epoch_seed,
        last_seal_shares,
        sealed_shares,
        0,
    )
}

/// [`verify_seal_shares`] with consensus-verifiable Dead-Man silence decay
/// (`max_silent_intervals`, derived from `seal.time_unix - last_seal_time_unix` and BFT round).
pub fn verify_seal_shares_with_decay(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_bounded_decay(
        rules,
        sealing_epoch,
        epoch_seed,
        None,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
    )
}

/// [`verify_seal_shares_with_decay`] with an optional explicit `prev_difficulty_q8` for the
/// upward difficulty step cap (`SR-16`).
///
/// When `prev_difficulty_q8` is `None`, anchors safely to `floor_q8` (never synthesizing an
/// unbounded epoch ramp `floor_q8 + (epoch - 1) * step`) so the `+1 bit/epoch` upward step cap
/// always holds. Callers verifying epochs on a steady high-difficulty chain pass their tracked
/// `Some(prev_difficulty_q8)` explicitly.
pub fn verify_seal_shares_with_bounded_decay(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_zk_verifier(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        None,
    )
}

/// [`verify_seal_shares`] with consensus-eligible `EdgeRelay` addresses (for example incumbent
/// `current_committee` members permitted to submit PoW-authenticated `EdgeRelay` shares without a
/// simultaneous current-epoch `CpuVm` share, `DA-P3-1`).
pub fn verify_seal_shares_with_eligible_relays(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    eligible_edge_relays: Option<&BTreeSet<Address>>,
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_zk_verifier_and_eligible_relays(
        rules,
        sealing_epoch,
        epoch_seed,
        None,
        last_seal_shares,
        sealed_shares,
        0,
        None,
        eligible_edge_relays,
    )
}

/// [`verify_seal_shares_with_zk_proofs_pinned`] with optional consensus-eligible `EdgeRelay`
/// addresses (`current_committee` members, `DA-P3-1`).
#[allow(clippy::too_many_arguments)]
pub fn verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    expected_prev_state_root: Option<Hash32>,
    expected_tx_batch_root: Option<&Hash32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_batch_proofs: &[xcr_ponc::ZkFoldBatchProof],
    eligible_edge_relays: Option<&BTreeSet<Address>>,
) -> Result<VerifiedSeal, SealRejected> {
    let verifier: Option<alloc::sync::Arc<dyn xcr_ponc::ZkStateVerifier>> = if zk_batch_proofs
        .is_empty()
    {
        None
    } else {
        let mut canonical = xcr_ponc::CanonicalZkFoldVerifier::new();
        canonical.expected_epoch = Some(sealing_epoch);
        for bp in zk_batch_proofs {
            if bp.epoch != sealing_epoch
                || bp.epoch_seed != *epoch_seed
                || bp.tx_batch_root == Hash32::ZERO
                || bp.prev_state_root == Hash32::ZERO
            {
                return Err(SealRejected("a seal's ZK batch proof is invalid"));
            }
            if let Some(expected_prev) = expected_prev_state_root
                && expected_prev != Hash32::ZERO
                && bp.prev_state_root != expected_prev
            {
                return Err(SealRejected(
                    "a seal's ZK batch proof prev_state_root does not match ledger state",
                ));
            }
            if let Some(expected_tx_root) = expected_tx_batch_root {
                if bp.tx_batch_root != *expected_tx_root {
                    return Err(SealRejected(
                        "a seal's ZK batch proof tx_batch_root does not match epoch tx batch root",
                    ));
                }
            } else if rules.network() == NetworkProfile::Mainnet {
                return Err(SealRejected(
                    "Mainnet ZK batch proof requires pinned expected_tx_batch_root (B-04)",
                ));
            }
            if !bp.verify() || !canonical.register_verified_batch_proof(bp.clone()) {
                return Err(SealRejected("a seal's ZK batch proof is invalid"));
            }
        }
        Some(alloc::sync::Arc::new(canonical))
    };
    verify_seal_shares_with_zk_verifier_and_eligible_relays(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        verifier,
        eligible_edge_relays,
    )
}

/// [`verify_seal_shares_with_bounded_decay`] verifying all `RecursiveZkState` shares against a
/// [`xcr_ponc::CanonicalZkFoldVerifier`] deterministically populated from verified
/// `zk_batch_proofs` (`P-C09`), additionally pinning BOTH:
/// - every batch proof's `prev_state_root` to `expected_prev_state_root` when `Some(root)` with
///   `root != Hash32::ZERO` (`C-01`), and
/// - every batch proof's `tx_batch_root` to `expected_tx_batch_root` when `Some(tx_root)`
///   (`RA1-M1`), preventing arbitrary dummy transaction-batch folding!
#[allow(clippy::too_many_arguments)]
pub fn verify_seal_shares_with_zk_proofs_pinned(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    expected_prev_state_root: Option<Hash32>,
    expected_tx_batch_root: Option<&Hash32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_batch_proofs: &[xcr_ponc::ZkFoldBatchProof],
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        expected_prev_state_root,
        expected_tx_batch_root,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        zk_batch_proofs,
        None,
    )
}

/// [`verify_seal_shares_with_zk_proofs_bound`] with optional consensus-eligible `EdgeRelay`
/// addresses (`current_committee` members, `DA-P3-1`).
#[allow(clippy::too_many_arguments)]
pub fn verify_seal_shares_with_zk_proofs_bound_and_eligible_relays(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    expected_prev_state_root: Option<Hash32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_batch_proofs: &[xcr_ponc::ZkFoldBatchProof],
    eligible_edge_relays: Option<&BTreeSet<Address>>,
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        expected_prev_state_root,
        None,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        zk_batch_proofs,
        eligible_edge_relays,
    )
}

/// [`verify_seal_shares_with_bounded_decay`] verifying all `RecursiveZkState` shares against a
/// [`xcr_ponc::CanonicalZkFoldVerifier`] deterministically populated from verified
/// `zk_batch_proofs` (`P-C09`), additionally binding every batch proof's `prev_state_root` to the
/// authoritative previous epoch's ledger `state_root` when `expected_prev_state_root` is
/// `Some(root)` with `root != Hash32::ZERO` (`C-01`).
///
/// Callers that also know the epoch's settled `tx_batch_root` SHOULD call
/// [`verify_seal_shares_with_zk_proofs_pinned`] directly (`RA1-M1`).
#[allow(clippy::too_many_arguments)]
pub fn verify_seal_shares_with_zk_proofs_bound(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    expected_prev_state_root: Option<Hash32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_batch_proofs: &[xcr_ponc::ZkFoldBatchProof],
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_zk_proofs_pinned(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        expected_prev_state_root,
        None,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        zk_batch_proofs,
    )
}

/// [`verify_seal_shares_with_bounded_decay`] verifying all `RecursiveZkState` shares against a
/// [`xcr_ponc::CanonicalZkFoldVerifier`] deterministically populated from verified
/// `zk_batch_proofs` (`P-C09`).
///
/// Fails closed if any supplied batch proof fails cryptographic verification or mismatches
/// `(sealing_epoch, epoch_seed)`. Callers verifying a seal against a known previous ledger
/// `state_root` SHOULD call [`verify_seal_shares_with_zk_proofs_bound`] directly (`C-01`).
#[allow(clippy::too_many_arguments)]
pub fn verify_seal_shares_with_zk_proofs(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_batch_proofs: &[xcr_ponc::ZkFoldBatchProof],
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_zk_proofs_bound(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        None,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        zk_batch_proofs,
    )
}

/// [`verify_seal_shares_with_bounded_decay`] with an optional custom [`xcr_ponc::ZkStateVerifier`]
/// override (when `None`, retains the default [`xcr_ponc::CanonicalZkFoldVerifier`] installed by
/// [`EpochShareDag::new`]).
#[allow(clippy::too_many_arguments)]
pub fn verify_seal_shares_with_zk_verifier(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_verifier: Option<alloc::sync::Arc<dyn xcr_ponc::ZkStateVerifier>>,
) -> Result<VerifiedSeal, SealRejected> {
    verify_seal_shares_with_zk_verifier_and_eligible_relays(
        rules,
        sealing_epoch,
        epoch_seed,
        prev_difficulty_q8,
        last_seal_shares,
        sealed_shares,
        max_silent_intervals,
        zk_verifier,
        None,
    )
}

/// [`verify_seal_shares_with_zk_verifier`] additionally accepting consensus-eligible `EdgeRelay`
/// addresses (such as incumbent `current_committee` members, `DA-P3-1` Mode 1A) and resolving
/// parent-closed `CpuVm`-after-`EdgeRelay` parent chains cleanly while enforcing post-loop
/// cryptographic verification of every `EdgeRelay` author's eligibility (`DA-P3-1` Mode 1B).
#[allow(clippy::too_many_arguments)]
pub fn verify_seal_shares_with_zk_verifier_and_eligible_relays(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    prev_difficulty_q8: Option<u32>,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    max_silent_intervals: u64,
    zk_verifier: Option<alloc::sync::Arc<dyn xcr_ponc::ZkStateVerifier>>,
    eligible_edge_relays: Option<&BTreeSet<Address>>,
) -> Result<VerifiedSeal, SealRejected> {
    if sealing_epoch.0.checked_add(1).is_none() {
        return Err(SealRejected("seal epoch overflow"));
    }
    if sealed_shares.len() > MAX_EPOCH_SEAL_SHARES
        || seal_shares_wire_bytes(sealed_shares) > MAX_SEAL_SHARES_WIRE_BYTES
    {
        return Err(SealRejected(
            "a seal exceeds the maximum share or wire-byte cap",
        ));
    }
    let r_sealing = rules.rules_at(sealing_epoch);
    let effective_prev_q8 =
        effective_prev_difficulty_q8(r_sealing, sealing_epoch, prev_difficulty_q8);
    let max_k = max_silent_intervals.min(256);
    let candidate_q8 = |k: u64| match effective_prev_q8 {
        Some(prev_q8) => {
            derive_decayed_difficulty_bounded_q8(r_sealing, Some(prev_q8), last_seal_shares, k)
        }
        None => derive_decayed_difficulty_q8(r_sealing, last_seal_shares, k),
    };
    // C-4: Keep the undecayed epoch baseline `base_q8` for `verified_weight` normalization while
    // using the decayed `effective_q8` strictly as the admission floor, so pre-decay and post-decay
    // shares verify side-by-side in one seal without `2^k` weight divergence.
    let base_q8 = candidate_q8(0);
    let effective_q8 = candidate_q8(max_k);
    let mut verified_dag = new_share_dag(rules, sealing_epoch, *epoch_seed)
        .with_min_difficulty_q8(effective_q8)
        .with_weight_base_q8(base_q8);
    if let Some(verifier) = zk_verifier {
        verified_dag.set_zk_verifier(Some(verifier));
    }
    // `DA-P3-1` Mode 1A + Mode 1B: Pre-seed `verified_dag` with consensus-eligible relays (e.g.
    // `current_committee` members) PLUS the provisional authors and `sh.reward` pay-to addresses
    // of `CpuVm`/`RecursiveZkState` shares in `sealed_shares` BEFORE the topological loop so a
    // valid `CpuVm` share referencing an `EdgeRelay` share as a DAG parent verifies cleanly.
    // Every `CpuVm`/`RecursiveZkState` share is then cryptographically verified inside the loop,
    // and after the loop completes we explicitly re-verify every admitted `EdgeRelay` share's
    // author against `{verified CpuVm/ZK authors} ∪ {their sh.reward} ∪ eligible_edge_relays`.
    if let Some(relays) = eligible_edge_relays {
        for &relay_addr in relays {
            verified_dag.add_eligible_edge_relay(relay_addr);
        }
    }
    for (sh, _, _) in sealed_shares {
        if matches!(
            sh.work,
            WorkProof::CpuVm { .. } | WorkProof::RecursiveZkState { .. }
        ) {
            verified_dag.add_eligible_edge_relay(sh.author);
            if let Some(rew_addr) = sh.reward {
                verified_dag.add_eligible_edge_relay(rew_addr);
            }
        }
    }
    let mut directory = Vec::with_capacity(sealed_shares.len());
    let mut reward_pks: BTreeMap<Address, PublicKey> = BTreeMap::new();

    // One reward key per author, so a seal can't pay an author's shares to different keys.
    let mut keys_named: BTreeMap<Address, &PublicKey> = BTreeMap::new();
    for (sh, _, rew_pk) in sealed_shares {
        if keys_named
            .insert(sh.author, rew_pk)
            .is_some_and(|earlier| earlier != rew_pk)
        {
            return Err(SealRejected(
                "a seal names two reward keys for one share author",
            ));
        }
    }

    // A seal credits each author (and each effective reward beneficiary, `CONS-10`) with no more
    // shares than a node keeps for it (its best two CPU shares, best one state proof, and at most
    // one EdgeRelay commitment share), AND enforces the hard `<= 30%` RecursiveZkState seal quota
    // (`[E-01]`) so ZK shares can never crowd out `CpuVm` shares.
    let mut kept: BTreeMap<Address, [usize; 2]> = BTreeMap::new();
    let mut kept_beneficiaries: BTreeMap<Address, [usize; 2]> = BTreeMap::new();
    let mut kept_relay: BTreeSet<Address> = BTreeSet::new();
    let (mut zk_share_count, mut zk_share_bytes) = (0usize, 0usize);
    for entry in sealed_shares {
        let sh = &entry.0;
        let (slot, most) = match &sh.work {
            WorkProof::CpuVm { .. } => (0, MAX_CPU_SHARES_PER_WORKER),
            WorkProof::RecursiveZkState { .. } => {
                zk_share_count = zk_share_count.saturating_add(1);
                zk_share_bytes = zk_share_bytes
                    .saturating_add(seal_shares_wire_bytes(core::slice::from_ref(entry)));
                (1, 1)
            }
            WorkProof::EdgeRelay { .. } => {
                if !kept_relay.insert(sh.author) {
                    return Err(SealRejected(
                        "a seal credits an author with more shares than a node keeps for it",
                    ));
                }
                continue;
            }
            // Mining is for nodes: no network accepts the earn-only work phones once did.
            WorkProof::EarnOnlyCpu { .. } => {
                return Err(SealRejected(
                    "a seal carries earn-only work, which no network accepts",
                ));
            }
        };
        let counts = kept.entry(sh.author).or_default();
        counts[slot] += 1;
        let ben_counts = kept_beneficiaries
            .entry(sh.reward.unwrap_or(sh.author))
            .or_default();
        ben_counts[slot] += 1;
        if counts[slot] > most || ben_counts[slot] > most {
            return Err(SealRejected(
                "a seal credits an author with more shares than a node keeps for it",
            ));
        }
    }
    let rule_zk_cap = if r_sealing.max_zk_work_share_bps == 0 {
        0
    } else {
        (MAX_EPOCH_SEAL_SHARES * (r_sealing.max_zk_work_share_bps as usize)) / 10_000
    };
    let effective_max_zk_seal_shares = rule_zk_cap.min(MAX_ZK_SEAL_SHARES);
    if zk_share_count > effective_max_zk_seal_shares || zk_share_bytes > MAX_ZK_SEAL_BYTES {
        return Err(SealRejected(
            "a seal exceeds the maximum RecursiveZkState share quota",
        ));
    }

    let next_epoch = EpochId(sealing_epoch.0.saturating_add(1));
    let require_cpu_for_voting = sealing_epoch == EpochId(0)
        || next_epoch.0 < rules.rules_at(next_epoch).launch_equal_seat_epochs;
    let mut ready_ids: BTreeSet<Hash32> = BTreeSet::new();
    let mut voting_authors: BTreeSet<Address> = BTreeSet::new();
    let mut verified_work_eligible: BTreeSet<Address> = BTreeSet::new();
    let mut admitted_relay_authors: Vec<Address> = Vec::new();
    let mut remaining: Vec<(ComputeShare, PublicKey, PublicKey)> = sealed_shares.to_vec();
    // Process non-relay shares before `EdgeRelay` shares when parents allow.
    remaining.sort_by_key(|(sh, _, _)| matches!(sh.work, WorkProof::EdgeRelay { .. }) as u8);
    while !remaining.is_empty() {
        let before = remaining.len();
        let mut next_pass = Vec::new();
        for (sh, val_pk, rew_pk) in remaining {
            if sh.epoch != sealing_epoch || val_pk.to_address() != sh.author {
                return Err(SealRejected("invalid share author or epoch in a seal"));
            }
            // Whoever builds the seal chooses its shares, but not where their rewards go.
            if !share_reward_key_allowed(rules.rules_at(sealing_epoch), &sh, &val_pk, &rew_pk) {
                return Err(SealRejected(
                    "a share in a seal pays a reward key its miner didn't choose",
                ));
            }
            let parents_ready = sh.parents.iter().all(|p| ready_ids.contains(p));
            if parents_ready {
                let sh_id = sh.id;
                let sh_author = sh.author;
                let is_cpu = matches!(sh.work, WorkProof::CpuVm { .. });
                let is_zk = matches!(sh.work, WorkProof::RecursiveZkState { .. });
                let is_relay = matches!(sh.work, WorkProof::EdgeRelay { .. });
                let work_pay_to = (is_cpu || is_zk).then_some(sh.reward).flatten();
                verified_dag
                    .submit_share(sh.clone())
                    .map_err(|_| SealRejected("a seal's PoNC proof is invalid"))?;
                if is_cpu || is_zk {
                    verified_work_eligible.insert(sh_author);
                    if let Some(rew_addr) = work_pay_to {
                        verified_work_eligible.insert(rew_addr);
                    }
                } else if is_relay {
                    admitted_relay_authors.push(sh_author);
                }
                ready_ids.insert(sh_id);
                let voting_eligible = if require_cpu_for_voting {
                    is_cpu
                } else {
                    !is_relay
                };
                if voting_eligible && voting_authors.insert(sh_author) {
                    directory.push((sh_author, val_pk, 165u16));
                }
                reward_pks.insert(sh_author, rew_pk);
                // `EX-04`: Also index `rew_pk.to_address()` so `EdgeRelay` payouts keyed by
                // `pay_to` wallet `W != sh.author` always resolve their reward public key in
                // `reward_upserts` without dropping minted supply.
                reward_pks.entry(rew_pk.to_address()).or_insert(rew_pk);
            } else {
                next_pass.push((sh, val_pk, rew_pk));
            }
        }
        if next_pass.len() == before {
            return Err(SealRejected(
                "a seal contains an unresolvable Share-DAG parent",
            ));
        }
        remaining = next_pass;
    }
    // `DA-P3-1` defense-in-depth post-verification gate: guarantee every admitted `EdgeRelay`
    // share's author is cryptographically backed by at least one verified `CpuVm`/`RecursiveZkState`
    // share (author or `sh.reward` pay-to) in this seal OR is explicitly in `eligible_edge_relays`.
    for relay_author in &admitted_relay_authors {
        let backed_by_verified_work = verified_work_eligible.contains(relay_author);
        let backed_by_explicit_eligible =
            eligible_edge_relays.is_some_and(|set| set.contains(relay_author));
        if !backed_by_verified_work && !backed_by_explicit_eligible {
            return Err(SealRejected(
                "a seal contains an unauthenticated EdgeRelay share",
            ));
        }
    }
    directory.sort_by_key(|(addr, _, _)| *addr);
    Ok(VerifiedSeal {
        dag: verified_dag,
        directory,
        reward_pks,
    })
}

/// Whether `seal` credits every settled author achievable inside a valid parent-closed seal
/// (`select_seal_shares(view.dag, view.share_meta)`, `CONS-01`) with at least that work, leaving
/// an author out only where the seal had no capacity for it or its ancestor closure.
pub fn covers_known_work(view: &ValidatorView<'_>, seal: &SealToJudge<'_>) -> bool {
    type SelectableCache = (
        SealShares,
        BTreeMap<Address, AuthorShares>,
        BTreeMap<Address, AuthorShares>,
        u128,
    );
    let mut selectable_cache: Option<SelectableCache> = None;
    let proposal_work: u128 = seal.verified.dag.cumulative_work_u128();
    for &(author, settled) in view.settled_work {
        if settled == 0 {
            continue;
        }
        let credited = seal.verified.author_weight(&author);
        if credited >= settled {
            continue;
        }
        if credited > 0 {
            return false;
        }
        let (all_shares, all_per_author, selectable_authors, selectable_settled_work) =
            selectable_cache.get_or_insert_with(|| {
                let all = shares_with_parents_present(dag_shares(view.dag, view.share_meta));
                let all_map = author_shares(&all, |a| view.dag.worker_weight(a));
                let selected = select_seal_shares_from_parts(all.clone(), &all_map);
                let map = author_shares(&selected, |a| view.dag.worker_weight(a));
                let settled_map: BTreeMap<Address, u64> =
                    view.settled_work.iter().copied().collect();
                let achievable_settled: u128 = map
                    .keys()
                    .filter_map(|a| settled_map.get(a))
                    .map(|&w| u128::from(w))
                    .sum();
                (all, all_map, map, achievable_settled)
            });
        // CONS-01: If `author` is not even included in `select_seal_shares(view.dag, view.share_meta)`
        // (either missing from `view.dag` or excluded by parent-closed capacity bounds), do not
        // demand its inclusion in `seal`.
        let Some(own) = selectable_authors.get(&author) else {
            continue;
        };
        let omitted = AuthorShares {
            weight: settled,
            ..*own
        };
        if !omission_is_justified_with_closure(
            seal.authors,
            all_shares,
            all_per_author,
            &author,
            omitted,
        ) && proposal_work < *selectable_settled_work
        {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// A validator's verdict on a proposed seal.
pub enum Verdict {
    Valid,
    Invalid,
    /// Everything checks out except that the seal settles fees this node hasn't seen paid yet.
    AwaitingFees,
    /// The seal lists contract operations this node does not hold yet.
    AwaitingOps,
    /// The seal reserves Accounts or stealth outputs whose payments have not all reached this
    /// node yet.
    AwaitingReserves,
}

/// Derives the canonical `(ops_requiring_fee, matured_fee_floor_bits)` fee-starvation guard
/// inputs (`CONS-11` / `B-09`) from the count of sealed contract operations `ops_len` and the
/// validator's `unsettled_fee_bits`.
///
/// Whenever `unsettled_fee_bits > 0`, requires at least `90%` of `unsettled_fee_bits` (minimum
/// `1` bit) so a proposer cannot withhold fees by settling `1` bit out of a large accrued total
/// while tolerating minor late-gossip variance; when `unsettled_fee_bits <= 0`, both values are `0`.
pub const fn seal_fee_floor_for_ops(ops_len: usize, unsettled_fee_bits: i128) -> (usize, u128) {
    if unsettled_fee_bits > 0 {
        let seen = unsettled_fee_bits as u128;
        let ninety_pct = seen.saturating_mul(9) / 10;
        let floor = if ninety_pct > 1 { ninety_pct } else { 1 };
        (ops_len, floor)
    } else {
        (0, 0)
    }
}

/// A validator's verdict on a seal whose shares already verified. `first_proposal` is whether
/// the seal is proposed for the first time (a seal proposed again in a later round keeps the
/// time a quorum accepted then).
pub fn judge_seal(
    seal: &SealToJudge<'_>,
    first_proposal: bool,
    view: &ValidatorView<'_>,
) -> Verdict {
    judge_seal_with_ops(seal, first_proposal, view, 0, 0)
}

/// Canonical seal judgment deriving `ops_requiring_fee` and `matured_fee_floor_bits` directly
/// from `ops_count` and `view.unsettled_fee_bits` via [`seal_fee_floor_for_ops`] (`CONS-11`),
/// then delegating to [`judge_seal_with_ops`].
pub fn judge_seal_with_ops_and_unsettled_fees(
    seal: &SealToJudge<'_>,
    first_proposal: bool,
    view: &ValidatorView<'_>,
    ops_count: usize,
) -> Verdict {
    let (ops_requiring_fee, matured_fee_floor_bits) =
        seal_fee_floor_for_ops(ops_count, view.unsettled_fee_bits);
    judge_seal_with_ops(
        seal,
        first_proposal,
        view,
        ops_requiring_fee,
        matured_fee_floor_bits,
    )
}

/// [`judge_seal`] with explicit `ops_count` (contract operations included in the seal body) and
/// `matured_fee_floor_bits` (`CONS-11`): rejects `settled_fees == 0` transaction/fee starvation
/// whenever known valid operations are sealed (`ops_count > 0`) or matured unsettled fees exist.
pub fn judge_seal_with_ops(
    seal: &SealToJudge<'_>,
    first_proposal: bool,
    view: &ValidatorView<'_>,
    ops_count: usize,
    matured_fee_floor_bits: u128,
) -> Verdict {
    if seal.time_unix > view.now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) {
        return Verdict::Invalid;
    }
    // Consensus time moves forward by at least the floor and at most the cap per seal, whatever
    // the clocks say (`docs/CONSENSUS_PONC.md` §4.2.4). Epoch 0's seal has no previous seal.
    let last = view.last_seal_time_unix;
    let (catching_up, in_blackout_recovery) = match view.seal_time_cap_epoch_ms {
        None if seal.time_unix < last => return Verdict::Invalid,
        None => (false, false),
        Some(_) if last == 0 => (false, false),
        Some(epoch_interval_ms) => {
            let floor = last.saturating_add(seal_time_floor_secs(epoch_interval_ms));
            let cap = last.saturating_add(seal_time_cap_secs(epoch_interval_ms));
            if seal.time_unix < floor {
                return Verdict::Invalid;
            }
            // `CR-03` & `RA2-CRIT-02`:
            // - Activate blackout-recovery acceptance whenever the validator's local clock is
            //   within `SEAL_TIME_MAX_AHEAD_SECS` of crossing `cap`
            //   (`view.now_unix + SEAL_TIME_MAX_AHEAD_SECS > cap`) and `seal.time_unix > cap`,
            //   preventing split-brain rejections under normal `±5s` NTP skew at the `cap`
            //   boundary.
            // - On a first proposal (`first_proposal == true`), enforce
            //   `seal.time_unix.abs_diff(view.now_unix) <= MAX_BLACKOUT_RECOVERY_SKEW_SECS`
            //   (in addition to `seal.time_unix <= view.now_unix + SEAL_TIME_MAX_AHEAD_SECS`)
            //   so arbitrary clock manipulation remains blocked.
            // - On a locked Tendermint re-proposal (`!first_proposal`), do NOT reject simply
            //   because `view.now_unix` later moved `> MAX_BLACKOUT_RECOVERY_SKEW_SECS` past
            //   `seal.time_unix`; `seal.time_unix <= view.now_unix + SEAL_TIME_MAX_AHEAD_SECS`
            //   and `seal.time_unix > last` (via `seal.time_unix > cap >= floor >= last`) are
            //   already satisfied so locked proposals always finish without deadlocking.
            let blackout_recovery = view.now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) > cap
                && seal.time_unix > cap
                && (!first_proposal
                    || seal.time_unix.abs_diff(view.now_unix) <= MAX_BLACKOUT_RECOVERY_SKEW_SECS);
            if seal.time_unix > cap && !blackout_recovery {
                return Verdict::Invalid;
            }
            (seal.time_unix == cap, blackout_recovery)
        }
    };
    // A seal proposed again in a later round was dated when it was first proposed, and a quorum
    // of the committee accepted its time then. A seal dated exactly at the cap is consensus time
    // catching up after falling behind, so it may be further behind the clock.
    if !in_blackout_recovery {
        if let Some(mtp) = view.prev_cert_mtp_unix {
            // CLAIM-SAFE-10b: Anchor seal time to the prior committee's certified median timestamp
            // clamped into `[floor, cap]`. Do not apply `SEAL_TIME_MAX_BEHIND_SECS` against raw
            // `now_unix`, because `prev_cert_mtp` lags wall-clock by one epoch (and catches up
            // smoothly at `+3 epochs/seal` after a halt).
            let expected = proposed_seal_time(mtp, last, view.seal_time_cap_epoch_ms);
            if seal.time_unix.abs_diff(expected) > MEDIAN_CLOCK_TOLERANCE_SECS {
                return Verdict::Invalid;
            }
        } else if first_proposal
            && !catching_up
            && seal.time_unix.saturating_add(SEAL_TIME_MAX_BEHIND_SECS) < view.now_unix
        {
            return Verdict::Invalid;
        }
    }
    if seal.verified.voting_author_count() == 0 {
        return Verdict::Invalid;
    }
    if !covers_known_work(view, seal) {
        return Verdict::Invalid;
    }
    let seen_fees = view.unsettled_fee_bits.max(0) as u128;
    if seal.settled_fees.bits() > seen_fees {
        return Verdict::AwaitingFees;
    }
    // CONS-11: Prevent `settled_fees = 0` starvation when sealed ops or matured fees exist.
    let required_floor = matured_fee_floor_bits
        .min(seen_fees)
        .max(u128::from(ops_count > 0 && seen_fees > 0));
    if seal.settled_fees.bits() < required_floor || (ops_count > 0 && seal.settled_fees.is_zero()) {
        return Verdict::Invalid;
    }
    Verdict::Valid
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::{DIFFICULTY_Q8_ONE_BIT, WorkProof, digest_difficulty_q8};
    use xcr_wire_protocol::p2p::MAX_EPOCH_SEAL_SHARES;

    use crate::epoch::{derive_epoch_difficulty_q8, new_share_dag};
    use crate::seal_shares::{author_shares, select_seal_shares};

    #[test]
    fn parent_closed_share_selection_prevents_over_cap_deadlock_and_eviction_orphaning() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let r0 = rules.rules_at(EpochId(0));
        let seed = Hash32([0x31; 32]);

        // --- Part A (`CONS-01` parent-eviction griefing attempt) ---
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        let mut meta = BTreeMap::new();
        let kp_a = Keypair::from_seed(SignatureScheme::Ed25519, [0x11; 32]);
        let kp_b = Keypair::from_seed(SignatureScheme::Ed25519, [0x22; 32]);
        meta.insert(kp_a.address(), (kp_a.public_key(), kp_a.public_key()));
        meta.insert(kp_b.address(), (kp_b.public_key(), kp_b.public_key()));

        let s_a0 = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp_a.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        dag.submit_share(s_a0.clone()).expect("s_a0 valid");

        // Honest miner B chains off `s_a0`.
        let s_b = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp_b.address(),
            None,
            vec![s_a0.id],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        dag.submit_share(s_b.clone()).expect("s_b valid");

        // Miner A attempts to flood upgrades via live share intake (`upsert_best_cpu_share`) to
        // evict `s_a0` while `s_b` depends on it.
        let mut nonce_cursor = 1_000;
        for _ in 0..8 {
            let replacement = ComputeShare::mine_cpu_share(
                EpochId(0),
                &seed,
                kp_a.address(),
                None,
                vec![],
                nonce_cursor,
                r0.min_cpu_zero_bits + 2,
                &r0.ponc_vm,
            );
            nonce_cursor = match &replacement.work {
                WorkProof::CpuVm { nonce, .. } => nonce + 1,
                _ => nonce_cursor + 1,
            };
            let _ = dag.upsert_best_cpu_share(replacement).expect("no error");
        }

        // Upstream `EpochShareDag::upsert_best_cpu_share` evicts the weakest slot even when
        // referenced as a parent (moving `s_a0` to `retired_ids`) so an attacker cannot pin a
        // victim's weak slot by attaching a child share. `select_seal_shares` must strip any
        // newly orphaned descendant (`s_b`) so the seal remains parent-closed and `judge_seal`
        // accepts it without deadlocking.
        let selected = select_seal_shares(&dag, &meta);
        let selected_ids: BTreeSet<Hash32> = selected.iter().map(|(s, _, _)| s.id).collect();
        if dag.is_retired(&s_a0.id) {
            assert!(
                !selected_ids.contains(&s_a0.id) && !selected_ids.contains(&s_b.id),
                "once s_a0 is retired, orphaned descendant s_b must not enter the seal"
            );
            assert!(
                !selected.is_empty(),
                "stronger replacement shares of miner A must remain selectable"
            );
        } else {
            assert!(
                selected_ids.contains(&s_a0.id) && selected_ids.contains(&s_b.id),
                "when s_a0 is retained, both s_a0 and s_b stay in the seal"
            );
        }
        let verified_a =
            verify_seal_shares(&rules, EpochId(0), &seed, &[], &selected).expect("selected valid");
        let authors_a = author_shares(&selected, |addr| verified_a.author_weight(addr));
        let settled_a: Vec<(Address, u64)> = meta
            .keys()
            .map(|addr| (*addr, dag.worker_weight(addr)))
            .collect();
        let verdict_a = judge_seal(
            &SealToJudge {
                time_unix: 1_000,
                verified: &verified_a,
                authors: &authors_a,
                settled_fees: Amount::ZERO,
            },
            true,
            &ValidatorView {
                now_unix: 1_000,
                last_seal_time_unix: 0,
                seal_time_cap_epoch_ms: Some(60_000),
                prev_cert_mtp_unix: None,
                settled_work: &settled_a,
                dag: &dag,
                share_meta: &meta,
                unsettled_fee_bits: 0,
            },
        );
        assert_eq!(verdict_a, Verdict::Valid);

        // --- Part B (`CONS-01` > MAX_EPOCH_SEAL_SHARES cap parent-closed selection & liveness) ---
        let fast_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("fast local test rules");
        let rf = fast_rules.rules_at(EpochId(1));
        let mut big_dag = new_share_dag(&fast_rules, EpochId(1), seed);
        let mut big_meta = BTreeMap::new();
        let total_authors = MAX_EPOCH_SEAL_SHARES + 8; // 520 > 512 cap

        // Mine `heavy_child`'s parent `light_parent` with exact 1-zero-bit difficulty so every
        // 2-zero-bit middle author outranks `light_parent` (`ranked 520th` overall).
        let kp_light = Keypair::from_seed(SignatureScheme::Ed25519, [0xff; 32]);
        big_meta.insert(
            kp_light.address(),
            (kp_light.public_key(), kp_light.public_key()),
        );
        let mut light_nonce = 0u64;
        let light_parent = loop {
            if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
                EpochId(1),
                &seed,
                kp_light.address(),
                None,
                vec![],
                light_nonce,
                rf.min_cpu_zero_bits,
                &rf.ponc_vm,
            ) && ComputeShare::try_cpu_share_at_nonce(
                EpochId(1),
                &seed,
                kp_light.address(),
                None,
                vec![],
                light_nonce,
                rf.min_cpu_zero_bits + 1,
                &rf.ponc_vm,
            )
            .is_none()
            {
                break sh;
            }
            light_nonce += 1;
        };
        big_dag.submit_share(light_parent.clone()).unwrap();

        let mut max_mid_weight = 0u64;
        // Insert 518 middle authors with strictly higher weight (`>= min_cpu_zero_bits + 1`).
        for idx in 1..(total_authors - 1) {
            let mut seed_bytes = [0x50u8; 32];
            seed_bytes[0] = (idx & 0xff) as u8;
            seed_bytes[1] = ((idx >> 8) & 0xff) as u8;
            let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed_bytes);
            big_meta.insert(kp.address(), (kp.public_key(), kp.public_key()));
            let sh = ComputeShare::mine_cpu_share(
                EpochId(1),
                &seed,
                kp.address(),
                None,
                vec![],
                0,
                rf.min_cpu_zero_bits + 1,
                &rf.ponc_vm,
            );
            assert!(sh.verified_weight > light_parent.verified_weight);
            max_mid_weight = max_mid_weight.max(sh.verified_weight);
            big_dag.submit_share(sh).unwrap();
        }

        // Heaviest author chains directly off `light_parent` (`ranked 520th`)!
        // Naive top-512 truncation would drop `light_parent` and cascade-orphan `heavy_child`,
        // deadlocking `judge_seal`!
        let kp_heavy = Keypair::from_seed(SignatureScheme::Ed25519, [0x01; 32]);
        big_meta.insert(
            kp_heavy.address(),
            (kp_heavy.public_key(), kp_heavy.public_key()),
        );
        let mut heavy_nonce = 0u64;
        let heavy_child = loop {
            let sh = ComputeShare::mine_cpu_share(
                EpochId(1),
                &seed,
                kp_heavy.address(),
                None,
                vec![light_parent.id],
                heavy_nonce,
                rf.min_cpu_zero_bits + 4,
                &rf.ponc_vm,
            );
            if sh.verified_weight > max_mid_weight {
                break sh;
            }
            heavy_nonce = match &sh.work {
                WorkProof::CpuVm { nonce, .. } => nonce + 1,
                _ => heavy_nonce + 1,
            };
        };
        big_dag.submit_share(heavy_child.clone()).unwrap();
        assert_eq!(big_dag.shares().len(), total_authors);

        let selected_big = select_seal_shares(&big_dag, &big_meta);
        assert_eq!(selected_big.len(), MAX_EPOCH_SEAL_SHARES);
        let selected_big_ids: BTreeSet<Hash32> =
            selected_big.iter().map(|(s, _, _)| s.id).collect();
        assert!(
            selected_big_ids.contains(&heavy_child.id)
                && selected_big_ids.contains(&light_parent.id),
            "parent-closed selection must retain light_parent so heavy_child is not orphaned"
        );

        let verified_big = verify_seal_shares(&fast_rules, EpochId(1), &seed, &[], &selected_big)
            .expect("512-share parent-closed selection must verify cleanly");
        let authors_big = author_shares(&selected_big, |addr| verified_big.author_weight(addr));
        // Every one of the 520 authors is settled in `ValidatorView`: proves `covers_known_work`
        // compares against parent-closed selectable work rather than raw 520-author settled work!
        let settled_big: Vec<(Address, u64)> = big_meta
            .keys()
            .map(|addr| (*addr, big_dag.worker_weight(addr)))
            .collect();
        let verdict_big = judge_seal(
            &SealToJudge {
                time_unix: 1_000,
                verified: &verified_big,
                authors: &authors_big,
                settled_fees: Amount::ZERO,
            },
            true,
            &ValidatorView {
                now_unix: 1_000,
                last_seal_time_unix: 0,
                seal_time_cap_epoch_ms: Some(60_000),
                prev_cert_mtp_unix: None,
                settled_work: &settled_big,
                dag: &big_dag,
                share_meta: &big_meta,
                unsettled_fee_bits: 0,
            },
        );
        assert_eq!(
            verdict_big,
            Verdict::Valid,
            "judge_seal must compare against parent-closed achievable work and never deadlock >512"
        );
    }

    #[test]
    fn sparse_difficulty_clamp_fee_starvation_guard_and_multi_share_entropy() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut dyn_rules = *rules.rules_at(EpochId(0));
        dyn_rules.dynamic_ponc_difficulty = true;
        dyn_rules.min_cpu_zero_bits = 10;

        // 1. CONS-10: Sparse window (10 shares at 24.0 zero bits, < 192 target) steps down by at
        //    most 1.0 bit (`23.0` bits) instead of collapsing toward the `10.0`-bit genesis floor.
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x77; 32]);
        let mut digest_24 = [0xffu8; 32];
        digest_24[0] = 0;
        digest_24[1] = 0;
        digest_24[2] = 0; // 24 leading zero bits (`24 * 256` + frac)
        let sparse_shares: Vec<(ComputeShare, PublicKey, PublicKey)> = (0..10u64)
            .map(|n| {
                let s = ComputeShare {
                    id: Hash32([n as u8; 32]),
                    epoch: EpochId(0),
                    author: kp.address(),
                    parents: vec![],
                    work: WorkProof::CpuVm {
                        nonce: n,
                        digest: Hash32(digest_24),
                    },
                    verified_weight: 1 << 24,
                    signal_bits: 0,
                    reward: None,
                    vrf_anchor: [0u8; 32],
                    shard_id: 0,
                    extra_nonce: 0,
                    release_digest: None,
                };
                (s, kp.public_key(), kp.public_key())
            })
            .collect();
        let next_q8 = derive_epoch_difficulty_q8(&dyn_rules, &sparse_shares);
        assert!(
            (23 * DIFFICULTY_Q8_ONE_BIT..24 * DIFFICULTY_Q8_ONE_BIT + 256).contains(&next_q8),
            "sparse window must step down by <= 1.0 bit from parent shares, got {next_q8}"
        );

        // 2. CONS-11: `judge_seal_with_ops` rejects `settled_fees == 0` starvation when ops or
        //    matured fees exist, and `seal_outcome` entropy is invariant to `settled_fees` while
        //    mixing every share's PoW digest.
        let seed = Hash32([0x88; 32]);
        let r0 = rules.rules_at(EpochId(0));
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        let mut meta = BTreeMap::new();
        let kp1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x91; 32]);
        let kp2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x92; 32]);
        meta.insert(kp1.address(), (kp1.public_key(), kp1.public_key()));
        meta.insert(kp2.address(), (kp2.public_key(), kp2.public_key()));
        let sh1 = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp1.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let sh2 = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp2.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let sh2_alt = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp2.address(),
            None,
            vec![],
            999,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        dag.submit_share(sh1.clone()).unwrap();
        dag.submit_share(sh2.clone()).unwrap();

        let selected = select_seal_shares(&dag, &meta);
        let verified = verify_seal_shares(&rules, EpochId(0), &seed, &[], &selected).unwrap();
        let authors = author_shares(&selected, |addr| verified.author_weight(addr));
        let settled_two: Vec<(Address, u64)> = meta
            .keys()
            .map(|addr| (*addr, dag.worker_weight(addr)))
            .collect();
        let view = ValidatorView {
            now_unix: 1_000,
            last_seal_time_unix: 0,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: None,
            settled_work: &settled_two,
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 5_000,
        };

        // Starving fees (`settled_fees = 0`) when `ops_count = 1` or `matured_fee_floor_bits = 500` -> Invalid!
        assert_eq!(
            judge_seal_with_ops(
                &SealToJudge {
                    time_unix: 1_000,
                    verified: &verified,
                    authors: &authors,
                    settled_fees: Amount::ZERO,
                },
                true,
                &view,
                1,
                0,
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_seal_with_ops(
                &SealToJudge {
                    time_unix: 1_000,
                    verified: &verified,
                    authors: &authors,
                    settled_fees: Amount::from_bits(499),
                },
                true,
                &view,
                1,
                500,
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_seal_with_ops(
                &SealToJudge {
                    time_unix: 1_000,
                    verified: &verified,
                    authors: &authors,
                    settled_fees: Amount::from_bits(500),
                },
                true,
                &view,
                1,
                500,
            ),
            Verdict::Valid
        );

        // `next_epoch_seed` is invariant to `settled_fees` (no fee-omission seed grinding)
        // and changes when any share's PoW digest changes.
        let out_zero_fee = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
        );
        let out_nonzero_fee = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::from_bits(5_000),
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
        );
        assert_eq!(
            out_zero_fee.next_epoch_seed, out_nonzero_fee.next_epoch_seed,
            "proposer fee selection must not grind next_epoch_seed"
        );

        let alt_shares = vec![
            (sh1, kp1.public_key(), kp1.public_key()),
            (sh2_alt, kp2.public_key(), kp2.public_key()),
        ];
        let verified_alt = verify_seal_shares(&rules, EpochId(0), &seed, &[], &alt_shares).unwrap();
        let out_alt = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified_alt,
            SecurityEndurancePool::default(),
        );
        assert_ne!(
            out_zero_fee.next_epoch_seed, out_alt.next_epoch_seed,
            "changing any share's PoW digest must change multi-share next_epoch_seed"
        );
    }

    /// CLAIM-SAFE-18
    #[test]
    fn supply_line_sequential_seed_delay_and_bounded_difficulty_verification() {
        // 1. SR-21: Networks with `supply_line` enabled run `DEFAULT_SEED_VDF_ITERATIONS` (4,096)
        //    sequential delay steps over the canonical Share-DAG commitment before deriving
        //    `next_epoch_seed`.
        let supply_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.supply_line = true;
            })
            .expect("supply_line test schedule");
        let seed = Hash32([0x44; 32]);
        let r1 = supply_rules.rules_at(EpochId(1));
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let sh = ComputeShare::mine_cpu_share(
            EpochId(1),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let shares = vec![(sh.clone(), kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares(&supply_rules, EpochId(1), &seed, &[], &shares).unwrap();
        let outcome = seal_outcome(
            &supply_rules,
            EpochId(1),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
        );
        let pow = match &sh.work {
            WorkProof::CpuVm { digest, .. } => *digest,
            _ => unreachable!(),
        };
        let mut commitment = Vec::new();
        commitment.extend_from_slice(seed.as_bytes());
        commitment.extend_from_slice(&1u64.to_le_bytes());
        commitment.extend_from_slice(&1u32.to_le_bytes());
        commitment.extend_from_slice(sh.id.as_bytes());
        commitment.extend_from_slice(pow.as_bytes());
        let mut seal_digest = domain_hash("XCR.MESH.SEAL_ENTROPY.V2", &[&commitment]);
        for step in 0u32..64 {
            seal_digest = domain_hash(
                "XCR.MESH.SEAL_ENTROPY_STEP.V2",
                &[&step.to_le_bytes(), seal_digest.as_bytes()],
            );
        }
        let sorted_share_root = sorted_share_id_commitment(&[sh.id]);
        assert_ne!(seal_digest, sorted_share_root);
        let vdf = xcr_consensus::sequential_seed_delay::prove_ungrindable_epoch_seed(
            &seed,
            EpochId(2),
            &seal_digest,
            &sorted_share_root,
            xcr_consensus::sequential_seed_delay::DEFAULT_SEED_VDF_ITERATIONS,
        );
        let expected_seed = derive_epoch_seed(supply_rules.network(), EpochId(2), &vdf.output_seed);
        let undelayed_seed = derive_epoch_seed(supply_rules.network(), EpochId(2), &seal_digest);
        assert_eq!(outcome.next_epoch_seed, expected_seed);
        assert_ne!(outcome.next_epoch_seed, undelayed_seed);

        // 2. SR-16: `verify_seal_shares_with_decay` and `verify_seal_shares_with_bounded_decay`
        //    bound upward single-epoch bursts by `+1.0` bit without allowing low-difficulty spam
        //    on steady high-difficulty chains.
        let dyn_schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.dynamic_ponc_difficulty = true;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("dynamic test schedule");
        let rd = dyn_schedule.rules_at(EpochId(1));
        let floor_q8 = rd.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT; // 1.0 bit = 256
        let mut burst_digest = [0xffu8; 32];
        burst_digest[0] = 0; // >= 8 leading zero bits (vs 1-bit parent floor)
        let parent_weight =
            xcr_ponc::canonical_cpu_share_weight_at_q8(&Hash32(burst_digest), floor_q8);
        let parent_burst: Vec<(ComputeShare, PublicKey, PublicKey)> = (0
            ..xcr_ponc::DEFAULT_TARGET_EPOCH_SHARES)
            .map(|i| {
                let s = ComputeShare {
                    id: Hash32([(i & 0xff) as u8; 32]),
                    epoch: EpochId(0),
                    author: kp.address(),
                    parents: vec![],
                    work: WorkProof::CpuVm {
                        nonce: i as u64,
                        digest: Hash32(burst_digest),
                    },
                    verified_weight: parent_weight,
                    signal_bits: 0,
                    reward: None,
                    vrf_anchor: [0u8; 32],
                    shard_id: 0,
                    extra_nonce: 0,
                    release_digest: None,
                };
                (s, kp.public_key(), kp.public_key())
            })
            .collect();

        let bounded_child_q8 =
            crate::epoch::derive_epoch_difficulty_bounded_q8(rd, Some(floor_q8), &parent_burst);
        assert_eq!(
            bounded_child_q8,
            floor_q8 + crate::epoch::MAX_UPWARD_EPOCH_STEP_Q8
        ); // 2.0 bits, not 8.0 bits

        // Mine a child share at 2 zero bits (`bounded_child_q8`), well below the 8-bit burst.
        let seed1 = Hash32([0x55; 32]);
        let mut nonce = 0u64;
        let child_share = loop {
            let candidate = ComputeShare::mine_cpu_share(
                EpochId(1),
                &seed1,
                kp.address(),
                None,
                vec![],
                nonce,
                2,
                &rd.ponc_vm,
            );
            let d = match &candidate.work {
                WorkProof::CpuVm { digest, .. } => digest,
                _ => unreachable!(),
            };
            if digest_difficulty_q8(d) < 6 * DIFFICULTY_Q8_ONE_BIT {
                break candidate;
            }
            nonce = match &candidate.work {
                WorkProof::CpuVm { nonce: n, .. } => n + 1,
                _ => nonce + 1,
            };
        };
        let child_sealed = vec![(child_share, kp.public_key(), kp.public_key())];
        verify_seal_shares_with_bounded_decay(
            &dyn_schedule,
            EpochId(1),
            &seed1,
            Some(floor_q8),
            &parent_burst,
            &child_sealed,
            0,
        )
        .expect(
            "bounded +1.0 bit child share at Epoch 1 must verify with persisted Epoch 0 floor_q8",
        );

        // [C-02]: At Epoch 20, omitting `prev_difficulty_q8` (`None`) MUST NOT silently clamp an
        // 8-bit high-difficulty chain back down to `floor_q8 + 1 bit` (2 bits), while explicit
        // persisted `Some(floor_q8)` enforces the SR-16 `+1.0 bit/epoch` cap cleanly.
        let mut nonce20 = 0u64;
        let share_e20 = loop {
            let candidate = ComputeShare::mine_cpu_share(
                EpochId(20),
                &seed1,
                kp.address(),
                None,
                vec![],
                nonce20,
                2,
                &rd.ponc_vm,
            );
            let d = match &candidate.work {
                WorkProof::CpuVm { digest, .. } => digest,
                _ => unreachable!(),
            };
            if digest_difficulty_q8(d) < 6 * DIFFICULTY_Q8_ONE_BIT {
                break candidate;
            }
            nonce20 = match &candidate.work {
                WorkProof::CpuVm { nonce: n, .. } => n + 1,
                _ => nonce20 + 1,
            };
        };
        let sealed_e20 = vec![(share_e20, kp.public_key(), kp.public_key())];
        assert!(
            verify_seal_shares(
                &dyn_schedule,
                EpochId(20),
                &seed1,
                &parent_burst,
                &sealed_e20,
            )
            .is_err(),
            "[C-02]: prev_difficulty_q8 = None at Epoch 20 must not clamp an 8-bit chain down to 2 bits"
        );
        // Steady high-difficulty chain explicitly passing `Some(8 bits)` rejects 2-bit spam!
        assert!(
            verify_seal_shares_with_bounded_decay(
                &dyn_schedule,
                EpochId(20),
                &seed1,
                Some(8 * DIFFICULTY_Q8_ONE_BIT),
                &parent_burst,
                &sealed_e20,
                0,
            )
            .is_err(),
            "steady high-difficulty chain with explicit prev_difficulty_q8 = 8 bits must reject 2-bit spam"
        );
        verify_seal_shares_with_bounded_decay(
            &dyn_schedule,
            EpochId(20),
            &seed1,
            Some(floor_q8),
            &parent_burst,
            &sealed_e20,
            0,
        )
        .expect("explicit prev_difficulty_q8 = floor_q8 caps upward step at Epoch 20");
    }

    #[test]
    fn launch_hour_equalizes_committee_seats_without_altering_work_proportional_payouts() {
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.launch_equal_seat_epochs = xcr_consensus::LAUNCH_EQUAL_SEAT_EPOCHS;
                r.cohort_committee_rotation = true;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("launch-hour test schedule");

        let kps: Vec<Keypair> = (0..4u8)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x70 + i; 32]))
            .collect();
        let heavy_addr = kps[0].address();

        // Seal both inside launch hour (`sealing_epoch = 1` -> `next_epoch = 2 < 60`, and
        // `sealing_epoch = 58` -> `next_epoch = 59 < 60`) and right at exit
        // (`sealing_epoch = 59` -> `next_epoch = 60 >= 60`).
        for &sealing_ep in &[1u64, 58, 59] {
            let epoch = EpochId(sealing_ep);
            let r = schedule.rules_at(epoch);
            let seed = Hash32([sealing_ep as u8; 32]);

            let mut shares = Vec::with_capacity(4);
            // Miner 0 mines a much heavier share (`min_cpu_zero_bits + 5`); Miners 1..=3 mine
            // exact `min_cpu_zero_bits` shares so Miner 0 has >= 16x the raw PoNC work!
            let heavy_sh = ComputeShare::mine_cpu_share(
                epoch,
                &seed,
                heavy_addr,
                None,
                vec![],
                0,
                r.min_cpu_zero_bits + 5,
                &r.ponc_vm,
            );
            shares.push((heavy_sh.clone(), kps[0].public_key(), kps[0].public_key()));

            let mut max_light_weight = 0u64;
            for kp in &kps[1..] {
                let mut nonce = 0u64;
                let light_sh = loop {
                    if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
                        epoch,
                        &seed,
                        kp.address(),
                        None,
                        vec![],
                        nonce,
                        r.min_cpu_zero_bits,
                        &r.ponc_vm,
                    ) && ComputeShare::try_cpu_share_at_nonce(
                        epoch,
                        &seed,
                        kp.address(),
                        None,
                        vec![],
                        nonce,
                        r.min_cpu_zero_bits + 1,
                        &r.ponc_vm,
                    )
                    .is_none()
                    {
                        break sh;
                    }
                    nonce += 1;
                };
                max_light_weight = max_light_weight.max(light_sh.verified_weight);
                shares.push((light_sh, kp.public_key(), kp.public_key()));
            }
            assert!(heavy_sh.verified_weight >= max_light_weight * 16);

            let verified = verify_seal_shares(&schedule, epoch, &seed, &[], &shares).unwrap();
            let outcome = seal_outcome(
                &schedule,
                epoch,
                &seed,
                Amount::ZERO,
                SupplyBeforeSeal::default(),
                &verified,
                SecurityEndurancePool::default(),
            );

            // 1. Mining payouts (`100 XCR` = `10^14` bits) remain 100% work-proportional in ALL epochs
            //    (with any integer-division remainder routed to `endurance_deposited`).
            let total_paid: u128 = outcome
                .settlement
                .payouts
                .iter()
                .map(|(_, amt, _)| amt.bits())
                .sum();
            assert_eq!(
                total_paid + outcome.settlement.endurance_deposited.bits(),
                crate::money::epoch_emission(epoch).bits()
            );
            let heavy_payout = outcome
                .settlement
                .payouts
                .iter()
                .find(|(a, _, _)| *a == heavy_addr)
                .expect("heavy miner paid");
            assert_eq!(heavy_payout.2, heavy_sh.verified_weight);
            for (addr, amt, raw_w) in &outcome.settlement.payouts {
                if *addr != heavy_addr {
                    assert!(
                        heavy_payout.1.bits() >= amt.bits() * 16,
                        "epoch {sealing_ep}: heavy payout {} must stay >= 16x light payout {}",
                        heavy_payout.1.bits(),
                        amt.bits()
                    );
                    assert!(*raw_w <= max_light_weight);
                }
            }

            // 2. Committee weights equalize to `1` for `next_epoch < 60` (`2` and `59`), and switch
            //    to proportional PoNC weights (with `< 1/3` BFT cap) at `next_epoch == 60`!
            let next_epoch = sealing_ep + 1;
            assert_eq!(outcome.next_committee.epoch, EpochId(next_epoch));
            assert_eq!(outcome.next_committee.members().len(), 4);
            if next_epoch < xcr_consensus::LAUNCH_EQUAL_SEAT_EPOCHS {
                for m in outcome.next_committee.members() {
                    assert_eq!(
                        m.weight, 1,
                        "next_epoch {next_epoch} must use 1-seat equal weight"
                    );
                }
                assert_eq!(outcome.next_committee.total_weight(), 4);
                assert_eq!(outcome.next_committee.quorum_threshold(), 3);
            } else {
                let heavy_member = outcome
                    .next_committee
                    .get_member(&heavy_addr)
                    .expect("heavy miner in committee");
                for m in outcome.next_committee.members() {
                    if m.address != heavy_addr {
                        assert!(
                            heavy_member.weight > m.weight,
                            "next_epoch {next_epoch} must restore proportional PoNC voting weight"
                        );
                    }
                }
                assert!(
                    u128::from(heavy_member.weight) * 3
                        < u128::from(outcome.next_committee.total_weight())
                );
            }
        }
    }

    #[test]
    fn c4_mixed_pre_and_post_silence_decay_shares_verify_in_one_seal() {
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.dynamic_ponc_difficulty = true;
                r.min_cpu_zero_bits = 13;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("dynamic 13-bit test schedule");
        let r1 = schedule.rules_at(EpochId(1));
        let base_q8 = 13 * DIFFICULTY_Q8_ONE_BIT;
        let decayed_q8 = 12 * DIFFICULTY_Q8_ONE_BIT;
        let seed = Hash32([0xc4; 32]);

        let kp_pre = Keypair::from_seed(SignatureScheme::Ed25519, [0x11; 32]);
        let kp_post = Keypair::from_seed(SignatureScheme::Ed25519, [0x22; 32]);
        let kp_low = Keypair::from_seed(SignatureScheme::Ed25519, [0x33; 32]);

        // Pre-decay share meeting the 13-bit baseline:
        let pre_share = ComputeShare::mine_cpu_share_with_baseline(
            EpochId(1),
            &seed,
            kp_pre.address(),
            None,
            vec![],
            0,
            0,
            base_q8,
            base_q8,
            &r1.ponc_vm,
        );
        // Post-decay share in [12 bits, 13 bits) with weight normalized to undecayed 13-bit base_q8:
        let mut nonce = 0u64;
        let post_share = loop {
            let sh = ComputeShare::mine_cpu_share_with_baseline(
                EpochId(1),
                &seed,
                kp_post.address(),
                None,
                vec![],
                nonce,
                0,
                decayed_q8,
                base_q8,
                &r1.ponc_vm,
            );
            let WorkProof::CpuVm {
                nonce: found_nonce,
                digest,
            } = sh.work
            else {
                unreachable!()
            };
            if digest_difficulty_q8(&digest) < base_q8 {
                break sh;
            }
            nonce = found_nonce.wrapping_add(1);
        };
        // Below-decayed-floor share (< 12 bits) that must still be rejected at 1 silent interval:
        let mut low_nonce = 0u64;
        let low_share = loop {
            let sh = ComputeShare::mine_cpu_share_with_baseline(
                EpochId(1),
                &seed,
                kp_low.address(),
                None,
                vec![],
                low_nonce,
                0,
                11 * DIFFICULTY_Q8_ONE_BIT,
                base_q8,
                &r1.ponc_vm,
            );
            let WorkProof::CpuVm {
                nonce: found_nonce,
                digest,
            } = sh.work
            else {
                unreachable!()
            };
            if digest_difficulty_q8(&digest) < decayed_q8 {
                break sh;
            }
            low_nonce = found_nonce.wrapping_add(1);
        };

        let mixed = vec![
            (pre_share.clone(), kp_pre.public_key(), kp_pre.public_key()),
            (
                post_share.clone(),
                kp_post.public_key(),
                kp_post.public_key(),
            ),
        ];
        // Both orderings (`[pre, post]` and `[post, pre]`) MUST verify cleanly at 1 silent interval!
        let verified_a =
            verify_seal_shares_with_decay(&schedule, EpochId(1), &seed, &[], &mixed, 1)
                .expect("mixed pre-decay (13-bit) + post-decay (12-bit) seal must verify");
        assert_eq!(verified_a.dag.shares().len(), 2);
        assert_eq!(
            verified_a.author_weight(&kp_pre.address()),
            pre_share.verified_weight
        );
        assert_eq!(
            verified_a.author_weight(&kp_post.address()),
            post_share.verified_weight
        );

        let mixed_rev = vec![mixed[1].clone(), mixed[0].clone()];
        let verified_b =
            verify_seal_shares_with_decay(&schedule, EpochId(1), &seed, &[], &mixed_rev, 1)
                .expect("reversed post+pre seal must verify identically");
        assert_eq!(verified_b.dag.shares().len(), 2);

        // Without silence decay (`max_silent_intervals = 0`), the 12-bit share is rejected:
        assert!(
            verify_seal_shares_with_decay(&schedule, EpochId(1), &seed, &[], &mixed, 0).is_err()
        );

        // An 11-bit share is still rejected at `max_silent_intervals = 1`:
        let with_low = vec![
            mixed[0].clone(),
            (low_share, kp_low.public_key(), kp_low.public_key()),
        ];
        assert!(
            verify_seal_shares_with_decay(&schedule, EpochId(1), &seed, &[], &with_low, 1).is_err()
        );
    }

    #[test]
    fn work_rate_ema_tracks_verified_work_and_respects_records_work_rate_rule() {
        let devnet = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let testnet = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let seed = Hash32([0xaa; 32]);
        let r0 = devnet.rules_at(EpochId(0));
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x41; 32]);
        let sh = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let shares = vec![(sh.clone(), kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares(&devnet, EpochId(0), &seed, &[], &shares).unwrap();

        // LocalDevnet (`records_work_rate == true`): initializes EMA at MICRO_SCALE when 0,
        // records `epoch_verified_work`, `epoch_distributed_bits`, and steps by at most ±1%.
        let out = seal_outcome(
            &devnet,
            EpochId(0),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
        );
        assert_eq!(out.epoch_verified_work, u128::from(sh.verified_weight));
        assert_eq!(out.epoch_verified_work_u128, u128::from(sh.verified_weight));
        assert_eq!(
            out.epoch_distributed_bits + out.settlement.endurance_deposited.bits(),
            crate::money::epoch_emission(EpochId(0)).bits()
        );
        assert_eq!(out.state_commitment_width, DigestWidth::Bits256);
        assert!(out.work_per_credit_micros_after > 0);
        let diff = out
            .work_per_credit_micros_after
            .abs_diff(u128::from(MICRO_SCALE));
        assert!(diff <= u128::from(MICRO_SCALE) / 100);

        // TestnetBeta v1 (`records_work_rate == false`): preserves incoming EMA unchanged.
        let verified_tn = verify_seal_shares(&testnet, EpochId(0), &seed, &[], &shares).unwrap();
        let out_tn = seal_outcome(
            &testnet,
            EpochId(0),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal {
                work_per_credit_micros_ema: 777_000,
                ..Default::default()
            },
            &verified_tn,
            SecurityEndurancePool::default(),
        );
        assert_eq!(out_tn.work_per_credit_micros_after, 777_000);
    }

    #[test]
    fn judge_seal_enforces_median_clock_tolerance_and_halt_catchup() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let r0 = rules.rules_at(EpochId(0));
        let seed = Hash32([0xab; 32]);
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x42; 32]);
        let sh = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let shares = vec![(sh, kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares(&rules, EpochId(0), &seed, &[], &shares).unwrap();
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        dag.submit_share(shares[0].0.clone()).unwrap();
        let mut meta = BTreeMap::new();
        meta.insert(kp.address(), (kp.public_key(), kp.public_key()));
        let authors = author_shares(&shares, |a| verified.author_weight(a));

        // Normal 60s steady state: `last = 10_000`, `prev_cert_mtp = 10_060`, `now = 10_120`
        // (prev_cert_mtp lags raw `now_unix` by 60s > SEAL_TIME_MAX_BEHIND_SECS = 30s!).
        let view_steady = ValidatorView {
            now_unix: 10_120,
            last_seal_time_unix: 10_000,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: Some(10_060),
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };
        let seal_at = |time_unix: u64| SealToJudge {
            time_unix,
            settled_fees: Amount::ZERO,
            verified: &verified,
            authors: &authors,
        };
        // Exact expected MTP (10_060) and within ±MEDIAN_CLOCK_TOLERANCE_SECS (30s) pass even though
        // 60s behind raw `now_unix`:
        assert_eq!(
            judge_seal(&seal_at(10_060), true, &view_steady),
            Verdict::Valid
        );
        assert_eq!(
            judge_seal(
                &seal_at(10_060 + MEDIAN_CLOCK_TOLERANCE_SECS),
                true,
                &view_steady
            ),
            Verdict::Valid
        );
        assert_eq!(
            judge_seal(
                &seal_at(10_060 - MEDIAN_CLOCK_TOLERANCE_SECS),
                true,
                &view_steady
            ),
            Verdict::Valid
        );
        // Byzantine proposer jumping > +30s ahead of MTP (even inside [floor, cap=10_180]) is rejected!
        assert_eq!(
            judge_seal(
                &seal_at(10_060 + MEDIAN_CLOCK_TOLERANCE_SECS + 1),
                true,
                &view_steady
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_seal(
                &seal_at(10_060 - MEDIAN_CLOCK_TOLERANCE_SECS - 1),
                true,
                &view_steady
            ),
            Verdict::Invalid
        );
        // Even on re-proposal (`first_proposal = false`), expected MTP is deterministic so >30s fails!
        assert_eq!(
            judge_seal(&seal_at(10_120), false, &view_steady),
            Verdict::Invalid
        );
        // Above `now_unix + SEAL_TIME_MAX_AHEAD_SECS` is still rejected.
        let view_ahead = ValidatorView {
            now_unix: 10_070,
            ..view_steady
        };
        assert_eq!(
            judge_seal(
                &seal_at(10_070 + SEAL_TIME_MAX_AHEAD_SECS + 1),
                true,
                &view_ahead
            ),
            Verdict::Invalid
        );

        // Post-halt catchup: 10-minute halt (`now = 10_600`, `prev_cert_mtp = 10_540`),
        // `expected = proposed_seal_time(10_540, 10_000, Some(60_000)) = 10_180` (the +3-epoch cap).
        let view_halt = ValidatorView {
            now_unix: 10_600,
            last_seal_time_unix: 10_000,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: Some(10_540),
            ..view_steady
        };
        assert_eq!(
            judge_seal(&seal_at(10_180), true, &view_halt),
            Verdict::Valid
        );
        // Above cap (10_181) is still rejected by strict CLAIM-SAFE-10 `[floor, cap]`.
        assert_eq!(
            judge_seal(&seal_at(10_181), true, &view_halt),
            Verdict::Invalid
        );
    }

    #[test]
    fn edge_relay_rewards_verifies_receipt_root_steps_phi_and_settles_forwarding_pool() {
        use xcr_ponc::RelayTrafficKind;

        let base_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let active_rules = base_rules
            .clone()
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("edge_relay test schedule");
        let chain = active_rules.network().chain_domain();
        let epoch = EpochId(1);
        let seed = Hash32([0xee; 32]);
        let r1 = active_rules.rules_at(epoch);

        // Two hybrid CPU miners (eligible receivers) + one relay-only node + one non-mining Sybil.
        let mut miner_a =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let mut miner_b =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let relay = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x33; 32]);
        let mut sybil = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x44; 32]);

        let cpu_a = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner_a.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let cpu_b = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner_b.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );

        let rec_a = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay.address(),
            RelayTrafficKind::FastPayment,
            Hash32([0xa1; 32]),
            &mut miner_a,
        )
        .expect("hybrid receipt a");
        let rec_b = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay.address(),
            RelayTrafficKind::ContractOp,
            Hash32([0xb2; 32]),
            &mut miner_b,
        )
        .expect("hybrid receipt b");
        let receipts = vec![rec_a.clone(), rec_b.clone()];
        let receipt_root = compute_receipt_root(epoch, relay.address(), &receipts);
        let cpu_relay = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            relay.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let unauth_relay_share = ComputeShare::new_edge_relay_share(
            epoch,
            relay.address(),
            vec![cpu_a.id],
            2,
            receipt_root,
        )
        .expect("canonical edge relay share");
        let relay_pow_bits = EpochShareDag::new(epoch, seed, r1.min_cpu_zero_bits, r1.ponc_vm)
            .with_edge_relay(true)
            .effective_edge_relay_pow_bits();
        let relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay.address(),
            vec![cpu_a.id],
            2,
            receipt_root,
            relay_pow_bits,
        )
        .expect("authenticated edge relay share");

        let sealed_shares = vec![
            (cpu_a.clone(), miner_a.public_key(), miner_a.public_key()),
            (cpu_b.clone(), miner_b.public_key(), miner_b.public_key()),
            (cpu_relay.clone(), relay.public_key(), relay.public_key()),
            (relay_share.clone(), relay.public_key(), relay.public_key()),
        ];

        // 1. With `edge_relay_rewards == false` (default genesis rules), EdgeRelay share is refused!
        assert!(verify_seal_shares(&base_rules, epoch, &seed, &[], &sealed_shares).is_err());

        // 1b. Zero-PoW unauthenticated EdgeRelay spam is refused even when `edge_relay_rewards == true`!
        let spam_shares = vec![
            (cpu_a.clone(), miner_a.public_key(), miner_a.public_key()),
            (cpu_b.clone(), miner_b.public_key(), miner_b.public_key()),
            (cpu_relay.clone(), relay.public_key(), relay.public_key()),
            (
                unauth_relay_share.clone(),
                relay.public_key(),
                relay.public_key(),
            ),
        ];
        assert!(
            verify_seal_shares(&active_rules, epoch, &seed, &[], &spam_shares).is_err(),
            "zero-PoW unauthenticated EdgeRelay share must be rejected"
        );

        // 2. With `edge_relay_rewards == true` and `EDGE_RELAY_ACTIVATED == true`, `verify_seal_shares`
        //    genuinely accepts the PoW-authenticated EdgeRelay commitment share!
        assert!(xcr_ponc::edge_relay_accepted());
        verify_seal_shares(&active_rules, epoch, &seed, &[], &sealed_shares)
            .expect("edge_relay_rewards == true must admit authenticated EdgeRelay share");

        let mut bundles = BTreeMap::new();
        bundles.insert(
            miner_a.address(),
            miner_a.hybrid_key_bundle().expect("bundle a").clone(),
        );
        bundles.insert(
            miner_b.address(),
            miner_b.hybrid_key_bundle().expect("bundle b").clone(),
        );
        bundles.insert(
            sybil.address(),
            sybil.hybrid_key_bundle().expect("bundle sybil").clone(),
        );

        let (miner_a_addr, miner_a_pk) = (miner_a.address(), miner_a.public_key());
        let (miner_b_addr, miner_b_pk) = (miner_b.address(), miner_b.public_key());
        let (relay_addr, relay_pk) = (relay.address(), relay.public_key());
        let build_verified_with_relay = |r_share: ComputeShare,
                                         include_relay_cpu: bool|
         -> VerifiedSeal {
            let mut dag = EpochShareDag::new(epoch, seed, r1.min_cpu_zero_bits, r1.ponc_vm)
                .with_edge_relay(true);
            dag.submit_share(cpu_a.clone()).unwrap();
            dag.submit_share(cpu_b.clone()).unwrap();
            if include_relay_cpu {
                dag.submit_share(cpu_relay.clone()).unwrap();
            } else if let WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } = r_share.work
            {
                dag.register_verified_relay_bundle(r_share.author, receipt_root, relayed_packets);
            }
            dag.submit_share(r_share).unwrap();
            let mut directory = vec![
                (miner_a_addr, miner_a_pk, 165u16),
                (miner_b_addr, miner_b_pk, 165u16),
            ];
            if include_relay_cpu {
                directory.push((relay_addr, relay_pk, 165u16));
            }
            directory.sort_by_key(|(a, _, _)| *a);
            let mut reward_pks = BTreeMap::new();
            reward_pks.insert(miner_a_addr, miner_a_pk);
            reward_pks.insert(miner_b_addr, miner_b_pk);
            reward_pks.insert(relay_addr, relay_pk);
            VerifiedSeal {
                dag,
                directory,
                reward_pks,
            }
        };

        let mut receipt_proofs = BTreeMap::new();
        for r in &receipts {
            let d = r.receipt_digest();
            receipt_proofs.insert(d, xcr_ponc::prove_receipt_inclusion(&receipts, &d).unwrap());
        }
        // A zero-PoW relay-only address (no CPU share / bundle) earns 0 forwarding credits.
        let verified_no_pow = build_verified_with_relay(unauth_relay_share, false);
        let no_pow_ctx = RelaySealContext {
            chain: Some(chain),
            relay_receipts: receipts.clone(),
            epoch_confirm_ms: Some(2_500),
            receiver_bundles: bundles.clone(),
            receipt_proofs: receipt_proofs.clone(),
            valid_packet_digests: None,
        };
        assert!(
            score_verified_seal_relay_receipts(
                &active_rules,
                epoch,
                &verified_no_pow,
                None,
                &no_pow_ctx
            )
            .is_empty(),
            "zero-PoW relay address without CPU share must earn 0 credits"
        );

        // Once the relay is an eligible PoNC CPU worker with its hybrid bundle, receipts score.
        bundles.insert(
            relay_addr,
            relay.hybrid_key_bundle().expect("bundle relay").clone(),
        );
        let verified = build_verified_with_relay(relay_share, true);
        let valid_pkts: BTreeSet<Hash32> = receipts.iter().map(|r| r.packet_digest).collect();
        let relay_ctx = RelaySealContext {
            chain: Some(chain),
            relay_receipts: receipts.clone(),
            epoch_confirm_ms: Some(2_500),
            receiver_bundles: bundles.clone(),
            receipt_proofs: receipt_proofs.clone(),
            valid_packet_digests: Some(valid_pkts),
        };
        let credits =
            score_verified_seal_relay_receipts(&active_rules, epoch, &verified, None, &relay_ctx);
        assert!(credits.get(&relay_addr).copied().unwrap_or(0) > 0);

        // 2a. Anti-cartel packet allowlist (`RelayAntiCartelPolicy::valid_packet_digests`):
        //     synthetic/unobserved packet digests earn 0 credits when allowlist is enforced.
        let synthetic_filter_ctx = RelaySealContext {
            valid_packet_digests: Some([Hash32([0x09; 32])].into_iter().collect()),
            ..relay_ctx.clone()
        };
        assert!(
            score_verified_seal_relay_receipts(
                &active_rules,
                epoch,
                &verified,
                None,
                &synthetic_filter_ctx
            )
            .is_empty(),
            "receipts outside valid_packet_digests must earn 0 credits"
        );

        // 2b. Unsolicited-receipt griefing defense: adding an extra valid receipt not in the
        //     relay's committed `receipt_root` must NOT zero out the honest relay's credits!
        let extra_unsolicited = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            Hash32([0xd9; 32]),
            &mut miner_a,
        )
        .unwrap();
        let mut griefed_receipts = receipts;
        griefed_receipts.push(extra_unsolicited);
        let griefed_ctx = RelaySealContext {
            chain: Some(chain),
            relay_receipts: griefed_receipts,
            epoch_confirm_ms: Some(2_500),
            receiver_bundles: bundles.clone(),
            receipt_proofs,
            valid_packet_digests: None,
        };
        let griefed_credits =
            score_verified_seal_relay_receipts(&active_rules, epoch, &verified, None, &griefed_ctx);
        assert_eq!(
            griefed_credits, credits,
            "unsolicited valid extra receipt must not grief honest relay payout"
        );

        // Verify settlement math directly when forwarding credits are present.
        let split = FeeSplit::settle_unburned(Amount::ZERO);
        let fwd =
            verified
                .dag
                .settle_split_with_forwarding_breakdown(split, Amount::ZERO, 500, &credits);
        assert_eq!(
            fwd.forwarding_pool_paid.bits(),
            crate::money::epoch_emission(epoch).bits() * 500 / 10_000
        );
        let relay_payout = fwd
            .settlement
            .payouts
            .iter()
            .find(|(a, _, _)| *a == relay_addr)
            .expect("relay paid");
        assert!(relay_payout.1.bits() > fwd.forwarding_pool_paid.bits());
        let total_settled: u128 = fwd
            .settlement
            .payouts
            .iter()
            .map(|(_, a, _)| a.bits())
            .sum::<u128>()
            + fwd.settlement.endurance_deposited.bits();
        assert_eq!(total_settled, crate::money::epoch_emission(epoch).bits());

        // With `edge_relay_rewards: true` and `edge_relay_accepted() == true`,
        // `seal_outcome_with_relay_context` genuinely pays forwarding rewards and steps `ForwardingPhi`!
        let out_active = seal_outcome_with_relay_context(
            &active_rules,
            epoch,
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            Some(&relay_ctx),
        );
        assert_eq!(
            out_active.relay_payout_total_bits,
            fwd.forwarding_pool_paid.bits()
        );
        assert_ne!(out_active.relay_context_digest, Hash32::ZERO);
        assert_eq!(out_active.forwarding_phi_after.day_epochs, 1);

        // 3. Forged receipt_root earns 0 forwarding credits!
        let forged_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_addr,
            vec![cpu_a.id],
            2,
            Hash32([0xff; 32]),
            relay_pow_bits,
        )
        .unwrap();
        let verified_forged = build_verified_with_relay(forged_share, true);
        let forged_credits = score_verified_seal_relay_receipts(
            &active_rules,
            epoch,
            &verified_forged,
            None,
            &relay_ctx,
        );
        assert!(forged_credits.is_empty());

        // 4. Receipts signed by non-mining Sybils earn 0 forwarding credits!
        let sybil_rec = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            Hash32([0xc3; 32]),
            &mut sybil,
        )
        .unwrap();
        let sybil_receipts = vec![rec_a, sybil_rec];
        let sybil_root = compute_receipt_root(epoch, relay_addr, &sybil_receipts);
        let sybil_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_addr,
            vec![cpu_a.id],
            2,
            sybil_root,
            relay_pow_bits,
        )
        .unwrap();
        let verified_sybil = build_verified_with_relay(sybil_share, true);
        let sybil_credits = score_verified_seal_relay_receipts(
            &active_rules,
            epoch,
            &verified_sybil,
            None,
            &RelaySealContext {
                chain: Some(chain),
                relay_receipts: sybil_receipts,
                epoch_confirm_ms: Some(1_000),
                receiver_bundles: bundles,
                receipt_proofs: BTreeMap::new(),
                valid_packet_digests: None,
            },
        );
        assert!(
            sybil_credits.is_empty(),
            "sybil receipt must not satisfy receipt_root or min_distinct_peers"
        );
    }

    #[test]
    fn edge_relay_pay_to_wallet_earns_rewards_and_blocks_self_and_sybil() {
        use xcr_ponc::RelayTrafficKind;

        let active_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
            })
            .unwrap();
        let chain = active_rules.network().chain_domain();
        let epoch = EpochId(1);
        let r1 = active_rules.rules_at(epoch);
        let seed = Hash32([0x5e; 32]);

        let mut miner_a =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let mut miner_b =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let mut relay_val =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x33; 32]);
        let relay_wallet = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]);
        let sybil_relay = Keypair::from_seed(SignatureScheme::Ed25519, [0x55; 32]);

        let cpu_a = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner_a.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let cpu_b = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner_b.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        // Relay node mines CPU with a separate `pay_to` wallet (`relay_wallet`) and authors its
        // EdgeRelay commitment share under `relay_wallet.address()`, matching `xcr-node`.
        let cpu_relay = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            relay_val.address(),
            Some(relay_wallet.address()),
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );

        let mut bundles = BTreeMap::new();
        bundles.insert(
            miner_a.address(),
            miner_a.hybrid_key_bundle().unwrap().clone(),
        );
        bundles.insert(
            miner_b.address(),
            miner_b.hybrid_key_bundle().unwrap().clone(),
        );
        bundles.insert(
            relay_val.address(),
            relay_val.hybrid_key_bundle().unwrap().clone(),
        );

        // 1. Two independent eligible receivers sign receipts for `relay_wallet` -> earns credit!
        let rec_a = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_wallet.address(),
            RelayTrafficKind::FastPayment,
            Hash32([0xa1; 32]),
            &mut miner_a,
        )
        .unwrap();
        let rec_b = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_wallet.address(),
            RelayTrafficKind::ContractOp,
            Hash32([0xb2; 32]),
            &mut miner_b,
        )
        .unwrap();
        let valid_receipts = vec![rec_a.clone(), rec_b];
        let valid_root = compute_receipt_root(epoch, relay_wallet.address(), &valid_receipts);
        let relay_pow_bits = EpochShareDag::new(epoch, seed, r1.min_cpu_zero_bits, r1.ponc_vm)
            .with_edge_relay(true)
            .effective_edge_relay_pow_bits();
        let relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_wallet.address(),
            vec![cpu_a.id],
            2,
            valid_root,
            relay_pow_bits,
        )
        .unwrap();
        let verified = verify_seal_shares(
            &active_rules,
            epoch,
            &seed,
            &[],
            &[
                (cpu_a.clone(), miner_a.public_key(), miner_a.public_key()),
                (cpu_b.clone(), miner_b.public_key(), miner_b.public_key()),
                (
                    cpu_relay.clone(),
                    relay_val.public_key(),
                    relay_wallet.public_key(),
                ),
                (
                    relay_share,
                    relay_wallet.public_key(),
                    relay_wallet.public_key(),
                ),
            ],
        )
        .expect("seal with pay_to EdgeRelay share verifies");
        let credits = score_verified_seal_relay_receipts(
            &active_rules,
            epoch,
            &verified,
            None,
            &RelaySealContext {
                chain: Some(chain),
                relay_receipts: valid_receipts,
                epoch_confirm_ms: Some(1_000),
                receiver_bundles: bundles.clone(),
                receipt_proofs: BTreeMap::new(),
                valid_packet_digests: None,
            },
        );
        assert_eq!(credits.get(&relay_wallet.address()), Some(&2));

        // 2. Self-receipt from `relay_val` to its own `pay_to` wallet `relay_wallet` is rejected!
        let self_rec = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_wallet.address(),
            RelayTrafficKind::FastPayment,
            Hash32([0xc3; 32]),
            &mut relay_val,
        )
        .unwrap();
        let self_receipts = vec![rec_a, self_rec];
        let self_root = compute_receipt_root(epoch, relay_wallet.address(), &self_receipts);
        let self_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_wallet.address(),
            vec![cpu_a.id],
            2,
            self_root,
            relay_pow_bits,
        )
        .unwrap();
        let verified_self = verify_seal_shares(
            &active_rules,
            epoch,
            &seed,
            &[],
            &[
                (cpu_a.clone(), miner_a.public_key(), miner_a.public_key()),
                (cpu_b.clone(), miner_b.public_key(), miner_b.public_key()),
                (
                    cpu_relay.clone(),
                    relay_val.public_key(),
                    relay_wallet.public_key(),
                ),
                (
                    self_share,
                    relay_wallet.public_key(),
                    relay_wallet.public_key(),
                ),
            ],
        )
        .unwrap();
        let self_credits = score_verified_seal_relay_receipts(
            &active_rules,
            epoch,
            &verified_self,
            None,
            &RelaySealContext {
                chain: Some(chain),
                relay_receipts: self_receipts,
                epoch_confirm_ms: Some(1_000),
                receiver_bundles: bundles.clone(),
                receipt_proofs: BTreeMap::new(),
                valid_packet_digests: None,
            },
        );
        assert!(
            self_credits.is_empty(),
            "self-receipt to validator's own pay_to wallet must be rejected"
        );

        // 3. Zero-PoW Sybil relay address (not a CPU author, committee member, or CPU pay_to) is
        //    rejected at seal share verification AND earns 0 credits even if registered directly!
        let syb_a = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            sybil_relay.address(),
            RelayTrafficKind::FastPayment,
            Hash32([0xd1; 32]),
            &mut miner_a,
        )
        .unwrap();
        let syb_b = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            sybil_relay.address(),
            RelayTrafficKind::ContractOp,
            Hash32([0xd2; 32]),
            &mut miner_b,
        )
        .unwrap();
        let syb_receipts = vec![syb_a, syb_b];
        let syb_root = compute_receipt_root(epoch, sybil_relay.address(), &syb_receipts);
        let syb_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            sybil_relay.address(),
            vec![cpu_a.id],
            2,
            syb_root,
            relay_pow_bits,
        )
        .unwrap();
        assert!(
            verify_seal_shares(
                &active_rules,
                epoch,
                &seed,
                &[],
                &[
                    (cpu_a.clone(), miner_a.public_key(), miner_a.public_key()),
                    (cpu_b.clone(), miner_b.public_key(), miner_b.public_key()),
                    (
                        cpu_relay.clone(),
                        relay_val.public_key(),
                        relay_wallet.public_key(),
                    ),
                    (
                        syb_share.clone(),
                        sybil_relay.public_key(),
                        sybil_relay.public_key(),
                    ),
                ],
            )
            .is_err(),
            "non-PoNC sybil EdgeRelay share must be rejected by verify_seal_shares"
        );
        let mut syb_dag =
            EpochShareDag::new(epoch, seed, r1.min_cpu_zero_bits, r1.ponc_vm).with_edge_relay(true);
        syb_dag.submit_share(cpu_a).unwrap();
        syb_dag.submit_share(cpu_b).unwrap();
        syb_dag.submit_share(cpu_relay).unwrap();
        syb_dag.register_verified_relay_bundle(sybil_relay.address(), syb_root, 2);
        syb_dag.submit_share(syb_share).unwrap();
        let mut syb_dir = vec![
            (miner_a.address(), miner_a.public_key(), 165u16),
            (miner_b.address(), miner_b.public_key(), 165u16),
            (relay_val.address(), relay_val.public_key(), 165u16),
        ];
        syb_dir.sort_by_key(|(a, _, _)| *a);
        let verified_syb = VerifiedSeal {
            dag: syb_dag,
            directory: syb_dir,
            reward_pks: BTreeMap::new(),
        };
        let syb_credits = score_verified_seal_relay_receipts(
            &active_rules,
            epoch,
            &verified_syb,
            None,
            &RelaySealContext {
                chain: Some(chain),
                relay_receipts: syb_receipts,
                epoch_confirm_ms: Some(1_000),
                receiver_bundles: bundles,
                receipt_proofs: BTreeMap::new(),
                valid_packet_digests: None,
            },
        );
        assert!(
            syb_credits.is_empty(),
            "zero-PoW Sybil relay address must earn 0 forwarding credits"
        );
    }

    #[test]
    fn seed_entropy_context_binds_qc_digest_and_vrf_reveals_and_wire_cap_rejects_oversized() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.supply_line = true;
            })
            .unwrap();
        let r1 = rules.rules_at(EpochId(1));
        let seed = Hash32([0x49; 32]);
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x67; 32]);
        let sh = ComputeShare::mine_cpu_share(
            EpochId(1),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let shares = vec![(sh.clone(), kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares(&rules, EpochId(1), &seed, &[], &shares).unwrap();

        let base = seal_outcome_with_seed_context(
            &rules,
            EpochId(1),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            None,
            SeedEntropyContext::default(),
        );
        let with_qc = seal_outcome_with_seed_context(
            &rules,
            EpochId(1),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            None,
            SeedEntropyContext {
                quorum_cert_digest: Some(Hash32([0xab; 32])),
                vrf_reveals: &[[0x11; 32], [0x22; 32]],
                expected_vdf_iterations: None,
            },
        );
        assert_ne!(base.next_epoch_seed, with_qc.next_epoch_seed);
        // Order-independent VRF reveals produce the exact same seed.
        let with_qc_reordered = seal_outcome_with_seed_context(
            &rules,
            EpochId(1),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            None,
            SeedEntropyContext {
                quorum_cert_digest: Some(Hash32([0xab; 32])),
                vrf_reveals: &[[0x22; 32], [0x11; 32]],
                expected_vdf_iterations: None,
            },
        );
        assert_eq!(with_qc.next_epoch_seed, with_qc_reordered.next_epoch_seed);

        // Over-cap share vector is rejected upfront before share verification.
        let too_many: SealShares = (0..=MAX_EPOCH_SEAL_SHARES)
            .map(|_| (sh.clone(), kp.public_key(), kp.public_key()))
            .collect();
        assert_eq!(
            verify_seal_shares(&rules, EpochId(1), &seed, &[], &too_many)
                .err()
                .map(|e| e.0),
            Some("a seal exceeds the maximum share or wire-byte cap")
        );
    }

    #[test]
    fn recursive_zk_shares_verify_with_default_verifier_and_scaled_difficulty_in_seals() {
        let zk_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.recursive_zk_fold_enabled = true;
                r.min_cpu_zero_bits = 13; // Mainnet genesis difficulty -> 9 ZK bits required!
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .unwrap();
        let seed = Hash32([0x71; 32]);
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x72; 32]);
        let state_root = Hash32([0x99; 32]);

        // 1. A 6..8-bit ZK share fails scaled Mainnet difficulty (9 bits required).
        let mut nonce = 0u64;
        let weak_zk = loop {
            if let Some(sh) = ComputeShare::try_zk_prover_share_at_nonce(
                EpochId(1),
                &seed,
                kp.address(),
                None,
                vec![],
                42,
                state_root,
                nonce,
            ) {
                let z = match &sh.work {
                    WorkProof::RecursiveZkState { proof_digest, .. } => {
                        proof_digest.leading_zeros()
                    }
                    _ => 0,
                };
                if z < 9 {
                    break sh;
                }
            }
            nonce += 1;
        };
        assert!(
            verify_seal_shares(
                &zk_rules,
                EpochId(1),
                &seed,
                &[],
                &[(weak_zk, kp.public_key(), kp.public_key())]
            )
            .is_err(),
            "6-bit ZK spam must be rejected at 13-bit Mainnet genesis difficulty"
        );

        // 2. [E-01] A 9-bit scaled ZK share is REJECTED by the unbound fail-closed default
        //    CanonicalZkFoldVerifier installed by verify_seal_shares, and accepted ONLY when a
        //    real cryptographic proof commitment is bound via `with_verified_transition`!
        let valid_zk = ComputeShare::new_zk_prover_share_with_difficulty(
            EpochId(1),
            &seed,
            kp.address(),
            None,
            vec![],
            42,
            state_root,
            9,
        );
        assert!(
            verify_seal_shares(
                &zk_rules,
                EpochId(1),
                &seed,
                &[],
                &[(valid_zk.clone(), kp.public_key(), kp.public_key())],
            )
            .is_err(),
            "unbound default CanonicalZkFoldVerifier must fail closed on placeholder ZK shares"
        );
        let verifier = alloc::sync::Arc::new(
            xcr_ponc::CanonicalZkFoldVerifier::with_verified_transition_for_worker(
                EpochId(1),
                kp.address(),
                Hash32([0x11; 32]),
                state_root,
                42,
                seed,
                Hash32([0xaa; 32]),
            ),
        );
        let verified = verify_seal_shares_with_zk_verifier(
            &zk_rules,
            EpochId(1),
            &seed,
            None,
            &[],
            &[(valid_zk, kp.public_key(), kp.public_key())],
            0,
            Some(verifier),
        )
        .expect("scaled 9-bit RecursiveZkState share must verify with bound proof commitment");
        assert!(verified.author_weight(&kp.address()) > 0);
    }

    #[test]
    fn seal_header_v2_with_relay_context_unifies_header_and_seal_apply_outcomes() {
        use xcr_ponc::RelayTrafficKind;
        use xcr_wire_protocol::p2p::SealRelayRef;

        let active_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("edge_relay test schedule");
        let chain = active_rules.network().chain_domain();
        let epoch = EpochId(1);
        let seed = Hash32([0xd1; 32]);
        let r1 = active_rules.rules_at(epoch);

        let mut miner_a =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
        let mut miner_b =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);
        let relay = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x53; 32]);

        let cpu_a = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner_a.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let cpu_b = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner_b.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let cpu_relay = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            relay.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );

        let rec_a = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay.address(),
            RelayTrafficKind::FastPayment,
            Hash32([0x61; 32]),
            &mut miner_a,
        )
        .unwrap();
        let rec_b = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay.address(),
            RelayTrafficKind::ContractOp,
            Hash32([0x62; 32]),
            &mut miner_b,
        )
        .unwrap();
        let receipts = vec![rec_a, rec_b];
        let receipt_root = compute_receipt_root(epoch, relay.address(), &receipts);
        let relay_pow_bits = EpochShareDag::new(epoch, seed, r1.min_cpu_zero_bits, r1.ponc_vm)
            .with_edge_relay(true)
            .effective_edge_relay_pow_bits();
        let relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay.address(),
            vec![cpu_a.id],
            2,
            receipt_root,
            relay_pow_bits,
        )
        .unwrap();

        let shares = vec![
            (cpu_a, miner_a.public_key(), miner_a.public_key()),
            (cpu_b, miner_b.public_key(), miner_b.public_key()),
            (cpu_relay, relay.public_key(), relay.public_key()),
            (relay_share, relay.public_key(), relay.public_key()),
        ];
        let verified = verify_seal_shares(&active_rules, epoch, &seed, &[], &shares).unwrap();

        let mut receiver_bundles = BTreeMap::new();
        receiver_bundles.insert(
            miner_a.address(),
            miner_a.hybrid_key_bundle().unwrap().clone(),
        );
        receiver_bundles.insert(
            miner_b.address(),
            miner_b.hybrid_key_bundle().unwrap().clone(),
        );
        receiver_bundles.insert(relay.address(), relay.hybrid_key_bundle().unwrap().clone());

        let relay_ctx = RelaySealContext {
            chain: Some(chain),
            relay_receipts: receipts,
            epoch_confirm_ms: Some(1_800),
            receiver_bundles,
            receipt_proofs: BTreeMap::new(),
            valid_packet_digests: None,
        };
        let reserves = SealReserves {
            relay: Some(SealRelayRef {
                receipt_bundle_digest: crate::relay_bundle::compute_seal_relay_bundle_digest(
                    epoch,
                    &verified.dag.edge_relay_commitments(),
                ),
                confirm_ms: 1_800,
                relay_count: 1,
            }),
            ..SealReserves::default()
        };

        let ctx = SealHeaderContext {
            chain,
            shard_id: 0,
            rules: &active_rules,
            epoch,
            epoch_seed: seed,
            prev_seal_id: Hash32([0x10; 32]),
            state_root: Hash32([0x20; 32]),
            prev_cumulative_ponc_work: 123,
            endurance_before: SecurityEndurancePool::default(),
            supply: SupplyBeforeSeal::default(),
            current_committee: None,
            proven_miners: None,
        };

        // Unified helper produces identical header + outcome to `apply_verified_seal`.
        let (header, header_outcome) = seal_header_v2_with_relay_context(
            &ctx,
            1_800_000_000,
            &[],
            &reserves,
            Amount::ZERO,
            &shares,
            &verified,
            Some(&relay_ctx),
        );
        let apply_outcome = seal_outcome_with_relay_context(
            &active_rules,
            epoch,
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            Some(&relay_ctx),
        );

        assert_ne!(header.relay_context_digest, Hash32::ZERO);
        assert_eq!(
            header.relay_context_digest,
            apply_outcome.relay_context_digest
        );
        assert_eq!(header.payout_root, apply_outcome.payout_root);
        assert_eq!(header_outcome.payout_root, apply_outcome.payout_root);
        assert_eq!(
            header_outcome.relay_payout_total_bits,
            apply_outcome.relay_payout_total_bits
        );
        assert!(apply_outcome.relay_payout_total_bits > 0);
        let rebuilt_header = seal_header_v2(
            &chain,
            0,
            epoch,
            &seed,
            &ctx.prev_seal_id,
            1_800_000_000,
            ctx.state_root,
            ctx.prev_cumulative_ponc_work,
            &[],
            &reserves,
            Amount::ZERO,
            &shares,
            &apply_outcome,
        );
        assert_eq!(header, rebuilt_header);

        // Passing `None` instead of `Some(&relay_ctx)` diverges in all three committed fields!
        let (stale_header, _) = seal_header_v2_with_relay_context(
            &ctx,
            1_800_000_000,
            &[],
            &reserves,
            Amount::ZERO,
            &shares,
            &verified,
            None,
        );
        assert_eq!(stale_header.relay_context_digest, Hash32::ZERO);
        assert_ne!(
            stale_header.relay_context_digest,
            header.relay_context_digest
        );
        assert_ne!(stale_header.payout_root, header.payout_root);
        assert_ne!(stale_header.body_digest, header.body_digest);
    }

    #[test]
    fn judge_seal_with_ops_and_unsettled_fees_enforces_fee_floor_and_allows_free_epochs() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let r0 = rules.rules_at(EpochId(0));
        let seed = Hash32([0x9a; 32]);
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x9b; 32]);
        let sh = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let shares = vec![(sh.clone(), kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares(&rules, EpochId(0), &seed, &[], &shares).unwrap();
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        dag.submit_share(sh).unwrap();
        let mut meta = BTreeMap::new();
        meta.insert(kp.address(), (kp.public_key(), kp.public_key()));
        let authors = author_shares(&shares, |a| verified.author_weight(a));

        assert_eq!(seal_fee_floor_for_ops(3, 500), (3, 450));
        assert_eq!(seal_fee_floor_for_ops(0, 500), (0, 450));
        assert_eq!(seal_fee_floor_for_ops(3, 1), (3, 1));
        assert_eq!(seal_fee_floor_for_ops(3, 0), (0, 0));
        assert_eq!(seal_fee_floor_for_ops(3, -10), (0, 0));

        let view_with_fees = ValidatorView {
            now_unix: 1_000,
            last_seal_time_unix: 0,
            seal_time_cap_epoch_ms: Some(60_000),
            prev_cert_mtp_unix: None,
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 500,
        };
        // With unsettled fees > 0, settled_fees == 0 is rejected even with 0 ops.
        assert_eq!(
            judge_seal_with_ops_and_unsettled_fees(
                &SealToJudge {
                    time_unix: 1_000,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &view_with_fees,
                0,
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_seal_with_ops_and_unsettled_fees(
                &SealToJudge {
                    time_unix: 1_000,
                    settled_fees: Amount::from_bits(449),
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &view_with_fees,
                2,
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_seal_with_ops_and_unsettled_fees(
                &SealToJudge {
                    time_unix: 1_000,
                    settled_fees: Amount::from_bits(450),
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &view_with_fees,
                2,
            ),
            Verdict::Valid
        );
        assert_eq!(
            judge_seal_with_ops_and_unsettled_fees(
                &SealToJudge {
                    time_unix: 1_000,
                    settled_fees: Amount::from_bits(501),
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &view_with_fees,
                2,
            ),
            Verdict::AwaitingFees
        );

        // When unsettled_fee_bits == 0 (free-transfer-only ops), settled_fees == 0 is valid.
        let view_free = ValidatorView {
            unsettled_fee_bits: 0,
            ..view_with_fees
        };
        assert_eq!(
            judge_seal_with_ops_and_unsettled_fees(
                &SealToJudge {
                    time_unix: 1_000,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &view_free,
                3,
            ),
            Verdict::Valid
        );
    }

    #[test]
    fn known_work_grace_and_bounded_genesis_turn_delay_cap_1m_nodes() {
        assert_eq!(KNOWN_WORK_GRACE_MAX_SECS, 2);
        assert_eq!(known_work_grace_ms(60_000), 2_000);
        assert_eq!(known_work_grace_ms(4_000), 1_000);
        assert_eq!(known_work_grace_ms(0), 0);

        assert_eq!(GENESIS_TURN_STAGGER_SECS, 12);
        assert_eq!(
            GENESIS_TURN_STAGGER_MAX_SLOTS,
            xcr_consensus::DEFAULT_COMMITTEE_MEMBERS
        );
        assert_eq!(genesis_turn_delay_secs(0), 0);
        assert_eq!(genesis_turn_delay_secs(1), 12);
        assert_eq!(genesis_turn_delay_secs(5), 60);
        assert_eq!(
            genesis_turn_delay_secs(GENESIS_TURN_STAGGER_MAX_SLOTS - 1),
            ((GENESIS_TURN_STAGGER_MAX_SLOTS - 1) as u64) * GENESIS_TURN_STAGGER_SECS
        );
        let cap = (GENESIS_TURN_STAGGER_MAX_SLOTS as u64) * GENESIS_TURN_STAGGER_SECS;
        assert_eq!(cap, 252);
        assert_eq!(genesis_turn_delay_secs(GENESIS_TURN_STAGGER_MAX_SLOTS), cap);
        // Node Audit H-5: rank 1_000_000 (and usize::MAX) never stalls for days!
        assert_eq!(genesis_turn_delay_secs(1_000_000), cap);
        assert_eq!(genesis_turn_delay_secs(usize::MAX), cap);
    }

    #[test]
    fn m01_dust_swept_bits_drips_into_endurance_pool_without_double_counting() {
        let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let seed = Hash32([0x51; 32]);
        let verified = verify_seal_shares(&rules, EpochId(0), &seed, &[], &[]).unwrap();

        let supply_with_dust = SupplyBeforeSeal {
            dust_swept_bits: 500_000,
            dust_swept_dripped_bits: 0,
            ..Default::default()
        };
        let out1 = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            supply_with_dust,
            &verified,
            SecurityEndurancePool::default(),
        );
        assert_eq!(out1.dust_swept_deposited_bits, 500_000);
        assert_eq!(out1.dust_swept_dripped_after_bits, 500_000);
        assert_eq!(out1.endurance_after.balance.bits(), 500_000);

        // Next seal carrying `dust_swept_dripped_bits = 500_000` does NOT double-credit dust.
        let supply_next = SupplyBeforeSeal {
            dust_swept_bits: 500_000,
            dust_swept_dripped_bits: out1.dust_swept_dripped_after_bits,
            ..Default::default()
        };
        let out2 = seal_outcome(
            &rules,
            EpochId(1),
            &seed,
            Amount::ZERO,
            supply_next,
            &verified,
            out1.endurance_after,
        );
        assert_eq!(out2.dust_swept_deposited_bits, 0);
        assert_eq!(out2.dust_swept_dripped_after_bits, 500_000);
    }

    #[test]
    fn m02_trailing_fee_ems_decays_to_exact_zero_without_dust_stall() {
        // Below `FEE_EMS_TIME_CONSTANT_EPOCHS` (`525_600`), integer floor division previously
        // stalled forever (`floor(525_599 / 525_600) == 0`).
        let mut ems = 10u128;
        for _ in 0..10 {
            let next = next_trailing_fee_ems_bits_no_stall(ems, Amount::ZERO);
            assert_eq!(next, ems - 1);
            ems = next;
        }
        assert_eq!(ems, 0);
        assert_eq!(next_trailing_fee_ems_bits_no_stall(0, Amount::ZERO), 0);

        // Verify exact boundary `525_599` steps down strictly on a 0-fee Mainnet seal!
        let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let seed = Hash32([0x52; 32]);
        let verified = verify_seal_shares(&rules, EpochId(0), &seed, &[], &[]).unwrap();
        let out = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal {
                trailing_fee_ems_bits: 525_599,
                ..Default::default()
            },
            &verified,
            SecurityEndurancePool::default(),
        );
        assert_eq!(out.trailing_fee_ems_after_bits, 525_598);
    }

    #[test]
    fn e01_verify_seal_shares_rejects_oversized_zk_quota_over_30_percent() {
        let zk_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.recursive_zk_fold_enabled = true;
                r.max_zk_work_share_bps = 3_000;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .unwrap();
        let seed = Hash32([0x88; 32]);
        let root = Hash32([0x99; 32]);
        let over_cap = MAX_ZK_SEAL_SHARES + 1; // 154 > 153 (30%)
        let shares: SealShares = (0..over_cap)
            .map(|i| {
                let mut s = [0x30u8; 32];
                s[0..2].copy_from_slice(&(i as u16).to_le_bytes());
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, s);
                let sh = ComputeShare::new_zk_prover_share(
                    EpochId(1),
                    &seed,
                    kp.address(),
                    None,
                    vec![],
                    10,
                    root,
                );
                (sh, kp.public_key(), kp.public_key())
            })
            .collect();
        struct AcceptQuotaTestZk;
        impl xcr_ponc::ZkStateVerifier for AcceptQuotaTestZk {
            fn verify_state_proof(
                &self,
                _epoch: EpochId,
                _worker: &Address,
                _state_root: &Hash32,
                _verified_tx_count: u32,
                _signal_bits: u32,
                _release_digest: Option<&Hash32>,
                _proof_digest: &Hash32,
            ) -> bool {
                true
            }
        }
        let verifier = alloc::sync::Arc::new(AcceptQuotaTestZk);
        let err = verify_seal_shares_with_zk_verifier(
            &zk_rules,
            EpochId(1),
            &seed,
            None,
            &[],
            &shares,
            0,
            Some(verifier),
        )
        .err()
        .expect("seal with > 30% RecursiveZkState shares must be rejected");
        assert_eq!(
            err,
            SealRejected("a seal exceeds the maximum RecursiveZkState share quota")
        );
    }

    #[test]
    fn e04_slh_dsa_256s_edge_relay_receipts_verify_and_earn_payout_in_seal() {
        use xcr_ponc::RelayTrafficKind;

        let active_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .unwrap();
        let chain = active_rules.network().chain_domain();
        let seed = Hash32([0xe4; 32]);
        let r1 = active_rules.rules_at(EpochId(1));

        // 3 PoNC CPU miners using SLH-DSA-256s (`0x07`, 29,857 B wire signatures!):
        // relay_kp mines CPU + submits EdgeRelay share; rx1 & rx2 mine CPU and sign SLH-DSA-256s receipts!
        let relay_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xe1; 32]);
        let mut rx1 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xe2; 32]);
        let mut rx2 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xe3; 32]);

        let pkt1 = domain_hash("TEST.E04.SEAL.PKT", &[b"p1"]);
        let pkt2 = domain_hash("TEST.E04.SEAL.PKT", &[b"p2"]);
        let rcpt1 = SignedRelayReceipt::sign_with_keypair(
            chain,
            EpochId(1),
            relay_kp.address(),
            RelayTrafficKind::FastPayment,
            pkt1,
            &mut rx1,
        )
        .expect("SLH-DSA-256s receipt 1 signs");
        let rcpt2 = SignedRelayReceipt::sign_with_keypair(
            chain,
            EpochId(1),
            relay_kp.address(),
            RelayTrafficKind::SealConsensus,
            pkt2,
            &mut rx2,
        )
        .expect("SLH-DSA-256s receipt 2 signs");
        assert_eq!(rcpt1.signature.len(), 29_857);

        let receipts = vec![rcpt1, rcpt2];
        let mut receiver_pks = BTreeMap::new();
        receiver_pks.insert(rx1.address(), rx1.public_key());
        receiver_pks.insert(rx2.address(), rx2.public_key());
        let root = crate::relay_bundle::verify_relay_receipt_bundle_with_keys(
            &chain,
            EpochId(1),
            relay_kp.address(),
            &receipts,
            &BTreeMap::new(),
            &receiver_pks,
            &BTreeMap::new(),
        )
        .expect("SLH-DSA-256s relay receipt bundle must verify");

        let relay_cpu = ComputeShare::mine_cpu_share(
            EpochId(1),
            &seed,
            relay_kp.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let rx1_cpu = ComputeShare::mine_cpu_share(
            EpochId(1),
            &seed,
            rx1.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let rx2_cpu = ComputeShare::mine_cpu_share(
            EpochId(1),
            &seed,
            rx2.address(),
            None,
            vec![],
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let relay_pow_bits = EpochShareDag::new(EpochId(1), seed, r1.min_cpu_zero_bits, r1.ponc_vm)
            .with_edge_relay(true)
            .effective_edge_relay_pow_bits();
        let relay_commit = ComputeShare::mine_edge_relay_share(
            EpochId(1),
            &seed,
            relay_kp.address(),
            vec![],
            2,
            root,
            relay_pow_bits,
        )
        .unwrap();

        let sealed_shares = vec![
            (relay_cpu, relay_kp.public_key(), relay_kp.public_key()),
            (rx1_cpu, rx1.public_key(), rx1.public_key()),
            (rx2_cpu, rx2.public_key(), rx2.public_key()),
            (relay_commit, relay_kp.public_key(), relay_kp.public_key()),
        ];
        let verified =
            verify_seal_shares(&active_rules, EpochId(1), &seed, &[], &sealed_shares).unwrap();
        let relay_ctx = RelaySealContext {
            chain: Some(chain),
            relay_receipts: receipts,
            epoch_confirm_ms: Some(400),
            receiver_bundles: BTreeMap::new(),
            receipt_proofs: BTreeMap::new(),
            valid_packet_digests: None,
        };
        let outcome = seal_outcome_with_relay_context(
            &active_rules,
            EpochId(1),
            &seed,
            Amount::from_bits(1_000_000),
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            Some(&relay_ctx),
        );
        assert!(
            outcome.relay_payout_total_bits > 0,
            "SLH-DSA-256s signed EdgeRelay receipts must earn forwarding payout in seal"
        );
    }

    #[test]
    fn c01_record_seal_signals_caps_zk_weight_at_30_percent_and_zero_without_cpu() {
        use xcr_consensus::{SIGNAL_VERSION_SHIFT, SignalledDeploymentStatus};

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.recursive_zk_fold_enabled = true;
                r.max_zk_work_share_bps = 3_000;
            })
            .unwrap()
            .with_local_test_signalled_activation(0, EpochId(2), 1, 1, |_| {})
            .unwrap();
        let version_bits = 3u32 << SIGNAL_VERSION_SHIFT;
        let yes_bits = version_bits | 1;
        let no_bits = version_bits;
        let pk = Keypair::from_seed(SignatureScheme::Ed25519, [0x71; 32]).public_key();

        let make_cpu = |tag: u8, weight: u64, bits: u32| {
            (
                ComputeShare {
                    id: Hash32([tag; 32]),
                    epoch: EpochId(2),
                    author: Address::from_bytes([tag; 32]),
                    parents: vec![],
                    work: WorkProof::CpuVm {
                        nonce: u64::from(tag),
                        digest: Hash32::ZERO,
                    },
                    verified_weight: weight,
                    signal_bits: bits,
                    reward: None,
                    vrf_anchor: [0u8; 32],
                    shard_id: 0,
                    extra_nonce: 0,
                    release_digest: None,
                },
                pk,
                pk,
            )
        };
        let make_zk = |tag: u8, weight: u64, bits: u32| {
            (
                ComputeShare {
                    id: Hash32([tag; 32]),
                    epoch: EpochId(2),
                    author: Address::from_bytes([tag; 32]),
                    parents: vec![],
                    work: WorkProof::RecursiveZkState {
                        proof_digest: Hash32([tag; 32]),
                        verified_tx_count: 100,
                        state_root: Hash32([tag; 32]),
                        zk_nonce: u64::from(tag),
                    },
                    verified_weight: weight,
                    signal_bits: bits,
                    reward: None,
                    vrf_anchor: [0u8; 32],
                    shard_id: 0,
                    extra_nonce: 0,
                    release_digest: None,
                },
                pk,
                pk,
            )
        };

        // Honest CPU has 700 NO weight; attacker injects a ZK share with raw weight 100_000_000 YES.
        // Without C-01 cap, ZK would score 99.99% YES and lock in the upgrade!
        // With C-01 30% cap, ZK is capped at `floor(700 * 3000 / 7000) = 300`, so YES = 300 / 1000 = 30% -> Failed!
        let shares = [make_cpu(1, 700, no_bits), make_zk(2, 100_000_000, yes_bits)];
        record_seal_signals(&mut rules, EpochId(2), &shares);
        match rules.signalled_statuses(EpochId(3))[0] {
            SignalledDeploymentStatus::Failed { achieved_bps, .. } => {
                assert!(
                    achieved_bps <= 3_000,
                    "ZK share must never exceed 30% signalling cap, got {achieved_bps} bps"
                );
            }
            other => panic!("uncapped ZK share hijacked upgrade signalling: {other:?}"),
        }

        // Zero-CPU seal with huge ZK YES weight must contribute 0 signalling weight.
        let mut zero_cpu_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.recursive_zk_fold_enabled = true;
                r.max_zk_work_share_bps = 3_000;
            })
            .unwrap()
            .with_local_test_signalled_activation(0, EpochId(2), 1, 1, |_| {})
            .unwrap();
        record_seal_signals(
            &mut zero_cpu_rules,
            EpochId(2),
            &[make_zk(9, 100_000_000, yes_bits)],
        );
        let (_, tally_rows) = zero_cpu_rules.signal_tally_snapshot();
        assert!(
            tally_rows
                .iter()
                .all(|r| r.yes_weight == 0 && r.total_weight == 0),
            "ZK-only seal without CPU work must record 0 signalling weight"
        );
    }

    #[test]
    fn c01_launch_hour_equal_seats_require_genuine_cpu_floor_weight() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.launch_equal_seat_epochs = 60;
                r.recursive_zk_fold_enabled = true;
                r.max_zk_work_share_bps = 3_000;
            })
            .unwrap();
        let epoch = EpochId(0);
        let r0 = rules.rules_at(epoch);
        let seed = Hash32([0x51; 32]);

        let honest_cpu = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let zk_only = Keypair::from_seed(SignatureScheme::Ed25519, [0x62; 32]);
        let cpu_share = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            honest_cpu.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        // Construct a synthetic VerifiedSeal containing both an honest floor-difficulty CPU miner
        // and a ZK-only author (0 CPU shares) to prove launch-hour equalization excludes ZK-only.
        struct AcceptTestZk;
        impl xcr_ponc::ZkStateVerifier for AcceptTestZk {
            fn verify_state_proof(
                &self,
                _epoch: EpochId,
                _worker: &Address,
                _state_root: &Hash32,
                _verified_tx_count: u32,
                _signal_bits: u32,
                _release_digest: Option<&Hash32>,
                _proof_digest: &Hash32,
            ) -> bool {
                true
            }
        }
        let zk_share = ComputeShare::new_zk_prover_share(
            epoch,
            &seed,
            zk_only.address(),
            None,
            vec![],
            10,
            Hash32([0xaa; 32]),
        );
        let mut dag = EpochShareDag::new(epoch, seed, r0.min_cpu_zero_bits, r0.ponc_vm)
            .with_recursive_zk(true)
            .with_max_zk_share_bps(3_000)
            .with_zk_verifier(alloc::sync::Arc::new(AcceptTestZk));
        dag.submit_share(cpu_share).unwrap();
        dag.submit_share(zk_share).unwrap();
        let mut directory = vec![
            (honest_cpu.address(), honest_cpu.public_key(), 165u16),
            (zk_only.address(), zk_only.public_key(), 165u16),
        ];
        directory.sort_by_key(|(a, _, _)| *a);
        let mut reward_pks = BTreeMap::new();
        reward_pks.insert(honest_cpu.address(), honest_cpu.public_key());
        reward_pks.insert(zk_only.address(), zk_only.public_key());
        let verified = VerifiedSeal {
            dag,
            directory,
            reward_pks,
        };

        let outcome = seal_outcome(
            &rules,
            epoch,
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
        );
        assert!(
            outcome
                .next_committee
                .get_member(&honest_cpu.address())
                .is_some(),
            "genuine floor-weight CPU miner must receive a launch-hour equal seat"
        );
        assert!(
            outcome
                .next_committee
                .get_member(&zk_only.address())
                .is_none(),
            "ZK-only author without genuine floor CPU PoNC work must NOT receive a launch-hour equal seat"
        );
    }

    #[test]
    fn pc09_verify_seal_shares_with_zk_proofs_genesis_cpu_counting_and_vdf_clamp() {
        let zk_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.recursive_zk_fold_enabled = true;
                r.max_zk_work_share_bps = 3_000;
                r.min_cpu_zero_bits = 1;
                r.supply_line = true;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .unwrap();
        let epoch0 = EpochId(0);
        let seed = Hash32([0x55; 32]);
        let r0 = zk_rules.rules_at(epoch0);

        let cpu_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let zk_kp1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x62; 32]);
        let zk_kp2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x63; 32]);

        let cpu_sh = ComputeShare::mine_cpu_share(
            epoch0,
            &seed,
            cpu_kp.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let bp1 = xcr_ponc::ZkFoldBatchProof::prove(
            epoch0,
            zk_kp1.address(),
            seed,
            Hash32([0x11; 32]),
            &[Hash32([0xa1; 32]), Hash32([0xa2; 32])],
            0,
            None,
        )
        .expect("bp1");
        let bp2 = xcr_ponc::ZkFoldBatchProof::prove(
            epoch0,
            zk_kp2.address(),
            seed,
            Hash32([0x22; 32]),
            &[Hash32([0xb1; 32]), Hash32([0xb2; 32]), Hash32([0xb3; 32])],
            0,
            None,
        )
        .expect("bp2");
        let zk_sh1 = ComputeShare::new_zk_prover_share_with_difficulty(
            epoch0,
            &seed,
            zk_kp1.address(),
            None,
            vec![],
            bp1.verified_tx_count,
            bp1.new_state_root,
            xcr_ponc::min_zk_zero_bits_for_tx_count(bp1.verified_tx_count),
        );
        let zk_sh2 = ComputeShare::new_zk_prover_share_with_difficulty(
            epoch0,
            &seed,
            zk_kp2.address(),
            None,
            vec![],
            bp2.verified_tx_count,
            bp2.new_state_root,
            xcr_ponc::min_zk_zero_bits_for_tx_count(bp2.verified_tx_count),
        );
        let shares = vec![
            (cpu_sh, cpu_kp.public_key(), cpu_kp.public_key()),
            (zk_sh1, zk_kp1.public_key(), zk_kp1.public_key()),
            (zk_sh2, zk_kp2.public_key(), zk_kp2.public_key()),
        ];

        // 1. Without zk_batch_proofs -> rejected fail-closed!
        assert!(
            verify_seal_shares_with_zk_proofs(&zk_rules, epoch0, &seed, None, &[], &shares, 0, &[])
                .is_err()
        );

        // 2. With forged / tampered batch proof -> rejected fail-closed!
        let mut tampered_bp = bp1.clone();
        tampered_bp.new_state_root = Hash32([0xff; 32]);
        assert_eq!(
            verify_seal_shares_with_zk_proofs(
                &zk_rules,
                epoch0,
                &seed,
                None,
                &[],
                &shares,
                0,
                &[tampered_bp, bp2.clone()],
            )
            .err(),
            Some(SealRejected("a seal's ZK batch proof is invalid"))
        );

        // 3. With valid batch proofs -> verifies deterministically AND counts ONLY the 1 CPU author
        //    toward voting_author_count / cpu_voting_author_count at Epoch 0 (NOT the 2 ZK-only authors)!
        let verified = verify_seal_shares_with_zk_proofs(
            &zk_rules,
            epoch0,
            &seed,
            None,
            &[],
            &shares,
            0,
            &[bp1, bp2],
        )
        .expect("valid ZK batch proofs verify");
        assert_eq!(verified.voting_author_count(), 1);
        assert_eq!(verified.cpu_voting_author_count(), 1);
        assert!(verified.reward_pks.contains_key(&zk_kp1.address()));
        assert!(verified.reward_pks.contains_key(&zk_kp2.address()));

        // 4. Oversized `expected_vdf_iterations` (`Some(u32::MAX)`) MUST clamp to
        //    `MAX_SEED_VDF_ITERATIONS` instead of panicking inside `seal_outcome_with_seed_context`!
        let outcome = seal_outcome_with_seed_context(
            &zk_rules,
            epoch0,
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            None,
            SeedEntropyContext {
                quorum_cert_digest: None,
                vrf_reveals: &[],
                expected_vdf_iterations: Some(xcr_consensus::MAX_SEED_VDF_ITERATIONS + 100),
            },
        );
        assert_ne!(outcome.next_epoch_seed, Hash32::ZERO);
    }

    #[test]
    fn c01_verify_seal_shares_with_zk_proofs_bound_enforces_prev_state_root() {
        let zk_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.recursive_zk_fold_enabled = true;
                r.max_zk_work_share_bps = 3_000;
                r.min_cpu_zero_bits = 1;
                r.supply_line = true;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .unwrap();
        let epoch0 = EpochId(0);
        let seed = Hash32([0x5A; 32]);
        let r0 = zk_rules.rules_at(epoch0);
        let real_prev_root = Hash32([0x19; 32]);
        let dummy_prev_root = Hash32([0xDE; 32]);

        let cpu_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x71; 32]);
        let zk_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x72; 32]);
        let cpu_sh = ComputeShare::mine_cpu_share(
            epoch0,
            &seed,
            cpu_kp.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );

        let dummy_bp = xcr_ponc::ZkFoldBatchProof::prove(
            epoch0,
            zk_kp.address(),
            seed,
            dummy_prev_root,
            &[Hash32([0xa1; 32]), Hash32([0xa2; 32])],
            0,
            None,
        )
        .expect("dummy_bp");
        let dummy_zk_sh = ComputeShare::new_zk_prover_share_with_difficulty(
            epoch0,
            &seed,
            zk_kp.address(),
            None,
            vec![],
            dummy_bp.verified_tx_count,
            dummy_bp.new_state_root,
            xcr_ponc::min_zk_zero_bits_for_tx_count(dummy_bp.verified_tx_count),
        );
        let dummy_shares = vec![
            (cpu_sh.clone(), cpu_kp.public_key(), cpu_kp.public_key()),
            (dummy_zk_sh, zk_kp.public_key(), zk_kp.public_key()),
        ];

        // Folding from arbitrary `dummy_prev_root` when ledger state root is `real_prev_root` MUST fail!
        assert_eq!(
            verify_seal_shares_with_zk_proofs_bound(
                &zk_rules,
                epoch0,
                &seed,
                None,
                Some(real_prev_root),
                &[],
                &dummy_shares,
                0,
                &[dummy_bp],
            )
            .err(),
            Some(SealRejected(
                "a seal's ZK batch proof prev_state_root does not match ledger state"
            ))
        );

        // Folding from the real previous ledger `state_root` MUST pass!
        let real_bp = xcr_ponc::ZkFoldBatchProof::prove(
            epoch0,
            zk_kp.address(),
            seed,
            real_prev_root,
            &[Hash32([0xb1; 32]), Hash32([0xb2; 32])],
            0,
            None,
        )
        .expect("real_bp");
        let real_zk_sh = ComputeShare::new_zk_prover_share_with_difficulty(
            epoch0,
            &seed,
            zk_kp.address(),
            None,
            vec![],
            real_bp.verified_tx_count,
            real_bp.new_state_root,
            xcr_ponc::min_zk_zero_bits_for_tx_count(real_bp.verified_tx_count),
        );
        let real_shares = vec![
            (cpu_sh, cpu_kp.public_key(), cpu_kp.public_key()),
            (real_zk_sh, zk_kp.public_key(), zk_kp.public_key()),
        ];

        // Zero `tx_batch_root` is rejected even when `prev_state_root` matches!
        let mut zero_tx_root = real_bp.clone();
        zero_tx_root.tx_batch_root = Hash32::ZERO;
        assert_eq!(
            verify_seal_shares_with_zk_proofs_bound(
                &zk_rules,
                epoch0,
                &seed,
                None,
                Some(real_prev_root),
                &[],
                &real_shares,
                0,
                &[zero_tx_root],
            )
            .err(),
            Some(SealRejected("a seal's ZK batch proof is invalid"))
        );

        // `RA1-M1`: `verify_seal_shares_with_zk_proofs_pinned` rejects mismatched `tx_batch_root`
        // and accepts the exact settled `tx_batch_root`!
        let wrong_tx_root = Hash32([0x99; 32]);
        assert_eq!(
            verify_seal_shares_with_zk_proofs_pinned(
                &zk_rules,
                epoch0,
                &seed,
                None,
                Some(real_prev_root),
                Some(&wrong_tx_root),
                &[],
                &real_shares,
                0,
                core::slice::from_ref(&real_bp),
            )
            .err(),
            Some(SealRejected(
                "a seal's ZK batch proof tx_batch_root does not match epoch tx batch root"
            ))
        );
        let pinned_verified = verify_seal_shares_with_zk_proofs_pinned(
            &zk_rules,
            epoch0,
            &seed,
            None,
            Some(real_prev_root),
            Some(&real_bp.tx_batch_root),
            &[],
            &real_shares,
            0,
            core::slice::from_ref(&real_bp),
        )
        .expect("exact tx_batch_root pinned ZK batch proof must verify");
        assert!(pinned_verified.reward_pks.contains_key(&zk_kp.address()));

        // Authentic ledger-bound proof passes cleanly!
        let verified = verify_seal_shares_with_zk_proofs_bound(
            &zk_rules,
            epoch0,
            &seed,
            None,
            Some(real_prev_root),
            &[],
            &real_shares,
            0,
            &[real_bp],
        )
        .expect("ledger-bound ZK batch proof must verify");
        assert!(verified.reward_pks.contains_key(&zk_kp.address()));
    }

    #[test]
    fn s2_2_1_day1_billion_node_work_rate_ema_never_saturates_u64() {
        use alloc::sync::Arc;
        use xcr_ponc::ZkStateVerifier;

        struct AcceptAllZk;
        impl ZkStateVerifier for AcceptAllZk {
            fn verify_state_proof(
                &self,
                _epoch: EpochId,
                _worker: &Address,
                _state_root: &Hash32,
                _verified_tx_count: u32,
                _signal_bits: u32,
                _release_digest: Option<&Hash32>,
                _proof_digest: &Hash32,
            ) -> bool {
                true
            }
        }

        // 1. Direct Day-1 10^9-node physical work sample (> u64::MAX):
        //    10^9 nodes * ~10^8 hashes/min = 10^17 physical hashes/epoch * 2 MiB = 2 * 10^17;
        //    Day-1 emission = 100 XCR -> sample = 2 * 10^17 * 10^6 / 100 = 2 * 10^21 >> u64::MAX!
        let day1_emission = crate::money::epoch_emission(EpochId(0));
        let billion_node_work: u128 = 200_000_000_000_000_000u128; // 2 * 10^17
        let starting_rate: u128 = u128::from(u64::MAX) * 10; // ~1.84 * 10^20 > u64::MAX
        let mut ema = WorkPerCreditEma128::new(starting_rate);
        let after = ema.observe_epoch(billion_node_work, day1_emission);
        assert!(
            after > starting_rate && after > u128::from(u64::MAX),
            "10^9-node Day-1 EMA must advance smoothly above u64::MAX, got {after}"
        );
        // Must respect the 1% per-epoch step cap cleanly above u64::MAX without saturating.
        assert_eq!(after, starting_rate + starting_rate / 100);

        // 2. End-to-end `seal_outcome` with real verified shares and `work_per_credit_micros_ema`
        //    strictly above `u64::MAX`, proving `SealOutcome` preserves exact `u128` EMA &
        //    `epoch_verified_work` without `u64::try_from` truncation!
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.records_work_rate = true;
                r.recursive_zk_fold_enabled = true;
                r.max_zk_work_share_bps = 10_000;
            })
            .expect("test schedule");
        let seed = Hash32([0x9a; 32]);
        let base_dag = new_share_dag(&rules, EpochId(0), seed);
        let epoch_zk_bits = base_dag.effective_zk_min_zero_bits();
        let tx_count = 64u32;
        let mut sealed_shares = Vec::new();
        let mut expected_total_work = 0u128;
        for i in 0u8..4 {
            let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0xb0 + i; 32]);
            let state_root = Hash32([0xd0 + i; 32]);
            let sh = ComputeShare::new_zk_prover_share_with_difficulty(
                EpochId(0),
                &seed,
                kp.address(),
                None,
                vec![],
                tx_count,
                state_root,
                epoch_zk_bits,
            );
            expected_total_work += u128::from(sh.verified_weight);
            sealed_shares.push((sh, kp.public_key(), kp.public_key()));
        }
        let verified = verify_seal_shares_with_zk_verifier(
            &rules,
            EpochId(0),
            &seed,
            None,
            &[],
            &sealed_shares,
            0,
            Some(Arc::new(AcceptAllZk)),
        )
        .expect("verified high-work seal");

        // Supply an entering EMA rate strictly > u64::MAX (`starting_rate`), verifying
        // `seal_outcome` runs `WorkPerCreditEma128` directly in `u128` without saturating to
        // `u64::MAX`!
        let mut ref_ema = WorkPerCreditEma128::new(starting_rate);
        let out = seal_outcome(
            &rules,
            EpochId(0),
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal {
                work_per_credit_micros_ema: starting_rate,
                ..Default::default()
            },
            &verified,
            SecurityEndurancePool::default(),
        );
        let expected_ema_after = ref_ema.observe_epoch(
            expected_total_work,
            Amount::from_bits(out.epoch_distributed_bits),
        );
        assert_eq!(out.epoch_verified_work, expected_total_work);
        assert_eq!(out.epoch_verified_work_u128, expected_total_work);
        assert_eq!(out.work_per_credit_micros_after, expected_ema_after);
        assert!(
            out.work_per_credit_micros_after > u128::from(u64::MAX),
            "seal_outcome must retain exact u128 EMA above u64::MAX"
        );

        // Also test exact upward step when `sample > starting_rate > u64::MAX`:
        // tiny distributed amount (`1` bit) with verified share work produces `sample >> u64::MAX`.
        let mut upward_ema = WorkPerCreditEma128::new(starting_rate);
        let upward_after = upward_ema.observe_epoch(expected_total_work, Amount::from_bits(1));
        assert_eq!(upward_after, starting_rate + starting_rate / 100);
        assert!(upward_after > starting_rate);
    }

    #[test]
    fn s2_2_4_verify_seal_shares_decays_past_64_intervals_from_75_bit_difficulty() {
        let dyn_schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.dynamic_ponc_difficulty = true;
                r.min_cpu_zero_bits = 13;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("dynamic test schedule");
        let rd = dyn_schedule.rules_at(EpochId(1));
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x76; 32]);
        let seed = Hash32([0x77; 32]);

        let prev_75_q8 = 75 * DIFFICULTY_Q8_ONE_BIT;
        let base_q8 =
            crate::epoch::derive_decayed_difficulty_bounded_q8(rd, Some(prev_75_q8), &[], 0);
        // Mine an honest emergency share admitted at `EMERGENCY_DIFFICULTY_FLOOR_Q8` (3.0 zero
        // bits) with weight normalized against the undecayed epoch baseline `base_q8` (`C-4`),
        // strictly below 10 leading zeros (so the old `.min(64)` clamp at `74 - 64 = 10` bits
        // would permanently reject it!).
        let mut start_nonce = 0u64;
        let emergency_share = loop {
            let candidate = ComputeShare::mine_cpu_share_with_baseline(
                EpochId(1),
                &seed,
                kp.address(),
                None,
                vec![],
                start_nonce,
                0,
                crate::epoch::EMERGENCY_DIFFICULTY_FLOOR_Q8,
                base_q8,
                &rd.ponc_vm,
            );
            if let WorkProof::CpuVm { digest, nonce } = candidate.work {
                if digest.leading_zeros() < 10 {
                    break candidate;
                }
                start_nonce = nonce.saturating_add(1);
            }
        };
        let sealed = vec![(emergency_share, kp.public_key(), kp.public_key())];

        // At 64 silent intervals from z = 75 (base = 74 bits), required floor is still 10 bits ->
        // the 3..9-bit emergency share is rejected.
        assert!(
            verify_seal_shares_with_bounded_decay(
                &dyn_schedule,
                EpochId(1),
                &seed,
                Some(prev_75_q8),
                &[],
                &sealed,
                64,
            )
            .is_err(),
            "64 silent intervals from 74-bit base still requires 10 bits"
        );

        // At 73 silent intervals (past old `.min(64)` ceiling!), difficulty decays cleanly to
        // `EMERGENCY_DIFFICULTY_FLOOR_Q8` (3.0 bits) and accepts the emergency share!
        let verified = verify_seal_shares_with_bounded_decay(
            &dyn_schedule,
            EpochId(1),
            &seed,
            Some(prev_75_q8),
            &[],
            &sealed,
            73,
        )
        .expect(
            "73 silent intervals from z=75 must decay cleanly to EMERGENCY_DIFFICULTY_FLOOR_Q8",
        );
        assert_eq!(
            verified.dag.min_difficulty_q8,
            crate::epoch::EMERGENCY_DIFFICULTY_FLOOR_Q8
        );
    }

    #[test]
    fn ex04_edge_relay_pay_to_conserves_exact_circulating_supply() {
        use xcr_ponc::RelayTrafficKind;
        use xcr_state::LedgerState;

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.reward_bound_shares = true;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("test schedule");
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(1);
        let seed = Hash32([0xe4; 32]);
        let r = rules.rules_at(epoch);

        // Miner A mines CPU work with `pay_to = Some(W)` (`W != A`), and submits an EdgeRelay
        // commitment authored by `W` with verified receipts from distinct peers B and C.
        let miner_a = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let wallet_w = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x12; 32]);
        let mut peer_b = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x13; 32]);
        let mut peer_c = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x14; 32]);
        assert_ne!(miner_a.address(), wallet_w.address());

        let sh_a = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner_a.address(),
            Some(wallet_w.address()),
            vec![],
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );
        let sh_b = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            peer_b.address(),
            None,
            vec![],
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );
        let sh_c = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            peer_c.address(),
            None,
            vec![],
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );

        let pkt_b = crate::relay_bundle::relay_packet_digest(1, &Hash32([0x51; 32]));
        let pkt_c = crate::relay_bundle::relay_packet_digest(1, &Hash32([0x52; 32]));
        let rec_b = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            wallet_w.address(),
            RelayTrafficKind::FastPayment,
            pkt_b,
            &mut peer_b,
        )
        .unwrap();
        let rec_c = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            wallet_w.address(),
            RelayTrafficKind::FastPayment,
            pkt_c,
            &mut peer_c,
        )
        .unwrap();
        let receipts = vec![rec_b, rec_c];
        let receipt_root = compute_receipt_root(epoch, wallet_w.address(), &receipts);
        let relay_pow_bits = new_share_dag(&rules, epoch, seed).effective_edge_relay_pow_bits();
        let relay_w = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            wallet_w.address(),
            vec![],
            2,
            receipt_root,
            relay_pow_bits,
        )
        .expect("relay share");

        let sealed_shares = vec![
            (sh_a, miner_a.public_key(), wallet_w.public_key()),
            (sh_b, peer_b.public_key(), peer_b.public_key()),
            (sh_c, peer_c.public_key(), peer_c.public_key()),
            (relay_w, wallet_w.public_key(), wallet_w.public_key()),
        ];
        let verified = verify_seal_shares(&rules, epoch, &seed, &[], &sealed_shares)
            .expect("verify_seal_shares must succeed and index pay_to reward_pk");
        assert_eq!(
            verified.reward_pks.get(&miner_a.address()),
            Some(&wallet_w.public_key())
        );
        assert_eq!(
            verified.reward_pks.get(&wallet_w.address()),
            Some(&wallet_w.public_key())
        );

        let mut receiver_bundles = BTreeMap::new();
        receiver_bundles.insert(
            peer_b.address(),
            peer_b.hybrid_key_bundle().unwrap().clone(),
        );
        receiver_bundles.insert(
            peer_c.address(),
            peer_c.hybrid_key_bundle().unwrap().clone(),
        );
        let relay_ctx = RelaySealContext {
            chain: Some(chain),
            relay_receipts: receipts,
            receiver_bundles,
            epoch_confirm_ms: Some(250),
            receipt_proofs: BTreeMap::new(),
            valid_packet_digests: None,
        };
        let mut ledger = LedgerState::new();
        let supply = crate::seal_apply_plan::supply_before_seal(&ledger);
        let outcome = seal_outcome_with_relay_context(
            &rules,
            epoch,
            &seed,
            Amount::ZERO,
            supply,
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            Some(&relay_ctx),
        );
        assert!(
            outcome.relay_payout_total_bits > 0,
            "EdgeRelay pay_to wallet W must earn positive forwarding rewards"
        );
        assert!(
            outcome
                .settlement
                .payouts
                .iter()
                .any(|(addr, amt, _)| *addr == wallet_w.address() && !amt.is_zero()),
            "settlement payouts must contain EdgeRelay payout keyed by wallet W"
        );

        let wal_records = crate::seal_apply_plan::build_seal_wal_records(
            &mut rules,
            &ledger,
            epoch,
            Amount::ZERO,
            &sealed_shares,
            &verified,
            &outcome,
        )
        .expect("build_seal_wal_records must conserve every minted bit");
        for rec in wal_records {
            ledger.apply_in_memory(rec, true);
        }
        let payouts_sum: u128 = outcome
            .settlement
            .payouts
            .iter()
            .fold(0u128, |acc, (_, amt, _)| acc + amt.bits());
        let accounts_sum: u128 = ledger
            .accounts
            .values()
            .fold(0u128, |acc, sp| acc + sp.state.balance.bits());
        assert_eq!(
            accounts_sum, payouts_sum,
            "EX-04: every bit of settlement payouts (including EdgeRelay pay_to wallet W) must land in accounts"
        );
        assert_eq!(
            accounts_sum + outcome.settlement.endurance_deposited.bits(),
            ledger.circulating_supply.bits(),
            "EX-04: accounts_sum + endurance_deposited must equal exact circulating_supply with zero vanished bits"
        );
        assert!(
            ledger.accounts[&wallet_w.address()].state.balance.bits()
                >= outcome.relay_payout_total_bits,
            "EX-04: pay_to wallet W must receive its full EdgeRelay forwarding reward"
        );
    }

    #[test]
    fn cr03_mainnet_blackout_recovery_enables_dead_man_decay_and_rejects_normal_jumps() {
        let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let r1 = mainnet.rules_at(EpochId(1));
        assert!(r1.seal_time_cap);
        assert!(r1.median_seal_clock);
        assert!(r1.dynamic_ponc_difficulty);

        let last_seal_time = 1_800_000_000u64;
        let interval_ms = 60_000u64;
        let interval_secs = 60u64;
        let cap_secs = seal_time_cap_secs(interval_ms);
        assert_eq!(cap_secs, 180);

        // Simulate a 6-hour (`21,600s`) >4x hashpower blackout at high `prev_difficulty_q8 = 32 bits`.
        let blackout_now = last_seal_time + 6 * 3_600;
        let proposed_time = propose_seal_time_with_blackout_recovery(
            blackout_now,
            last_seal_time,
            Some(interval_ms),
        );
        assert_eq!(proposed_time, blackout_now);

        let silent_intervals = crate::epoch::consensus_silence_intervals(
            last_seal_time,
            proposed_time,
            interval_secs,
            0,
        );
        assert_eq!(silent_intervals, 359);

        let prev_high_q8 = 32 * DIFFICULTY_Q8_ONE_BIT;
        let base_q8 =
            crate::epoch::derive_decayed_difficulty_bounded_q8(r1, Some(prev_high_q8), &[], 0);
        let decayed_q8 = crate::epoch::derive_decayed_difficulty_bounded_q8(
            r1,
            Some(prev_high_q8),
            &[],
            silent_intervals,
        );
        assert_eq!(decayed_q8, crate::epoch::EMERGENCY_DIFFICULTY_FLOOR_Q8);

        let seed = Hash32([0xc3; 32]);
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0xc4; 32]);
        let share = ComputeShare::mine_cpu_share_with_baseline(
            EpochId(1),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            0,
            decayed_q8,
            base_q8,
            &r1.ponc_vm,
        );
        let sealed = vec![(share, kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares_with_bounded_decay(
            &mainnet,
            EpochId(1),
            &seed,
            Some(prev_high_q8),
            &[],
            &sealed,
            silent_intervals,
        )
        .expect("decayed blackout-recovery share verifies under Mainnet rules");

        let dag = new_share_dag(&mainnet, EpochId(1), seed);
        let meta = BTreeMap::new();
        let authors = author_shares(&sealed, |a| verified.author_weight(a));

        // 1. Blackout recovery seal at `now_unix` with stale `prev_cert_mtp_unix = Some(last_seal_time)`
        //    MUST be accepted (`Verdict::Valid`) under Mainnet `seal_time_cap + median_seal_clock`!
        let blackout_view = ValidatorView {
            now_unix: blackout_now,
            last_seal_time_unix: last_seal_time,
            seal_time_cap_epoch_ms: Some(interval_ms),
            prev_cert_mtp_unix: Some(last_seal_time),
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: proposed_time,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &blackout_view,
            ),
            Verdict::Valid
        );

        // 2. Future-clock manipulation (`now + MAX_AHEAD + 1`) and excessive skew
        //    (`now - MAX_BLACKOUT_RECOVERY_SKEW_SECS - 1`) MUST still be rejected during blackout!
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: blackout_now + SEAL_TIME_MAX_AHEAD_SECS + 1,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &blackout_view,
            ),
            Verdict::Invalid
        );
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: blackout_now - MAX_BLACKOUT_RECOVERY_SKEW_SECS - 1,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &blackout_view,
            ),
            Verdict::Invalid
        );

        // 3. During normal non-blackout operation (`now <= last + cap`), unprovoked timestamp
        //    jumps above `cap` OR > 30s off `prev_cert_mtp` MUST STILL be strictly rejected!
        let normal_now = last_seal_time + 120;
        assert_eq!(
            propose_seal_time_with_blackout_recovery(normal_now, last_seal_time, Some(interval_ms)),
            normal_now
        );
        let normal_view = ValidatorView {
            now_unix: normal_now,
            last_seal_time_unix: last_seal_time,
            seal_time_cap_epoch_ms: Some(interval_ms),
            prev_cert_mtp_unix: Some(last_seal_time + 60),
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: last_seal_time + 60 + MEDIAN_CLOCK_TOLERANCE_SECS + 1,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &normal_view,
            ),
            Verdict::Invalid
        );
        let edge_normal_view = ValidatorView {
            // Strictly below the `cap - SEAL_TIME_MAX_AHEAD_SECS` blackout boundary -> NOT blackout!
            now_unix: last_seal_time + cap_secs - SEAL_TIME_MAX_AHEAD_SECS,
            last_seal_time_unix: last_seal_time,
            seal_time_cap_epoch_ms: Some(interval_ms),
            prev_cert_mtp_unix: Some(last_seal_time + 60),
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: last_seal_time + cap_secs + 1,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &edge_normal_view,
            ),
            Verdict::Invalid
        );
    }

    #[test]
    fn ra2_crit_02_post_blackout_clock_resync_locked_reproposal_and_cap_boundary_skew() {
        use crate::seal_apply_plan::advance_consensus_clock;
        use crate::seal_chain::SealProof;
        use xcr_consensus::{
            ConsensusClock, QuorumCommittee, QuorumMember, SealCertificate, SealPrecommit,
        };

        let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let r1 = mainnet.rules_at(EpochId(1));
        let interval_ms = 60_000u64;
        let interval_secs = 60u64;
        let cap_secs = seal_time_cap_secs(interval_ms);
        assert_eq!(cap_secs, 180);

        let last_seal_time = 1_800_000_000u64;
        let blackout_now = last_seal_time + 86_400; // 24-hour blackout!
        let seed = Hash32([0xd1; 32]);
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0xd2; 32]);

        let silent_intervals = crate::epoch::consensus_silence_intervals(
            last_seal_time,
            blackout_now,
            interval_secs,
            0,
        );
        let base_q8 = crate::epoch::derive_decayed_difficulty_bounded_q8(r1, None, &[], 0);
        let decayed_q8 =
            crate::epoch::derive_decayed_difficulty_bounded_q8(r1, None, &[], silent_intervals);
        let share = ComputeShare::mine_cpu_share_with_baseline(
            EpochId(1),
            &seed,
            kp.address(),
            None,
            vec![],
            0,
            0,
            decayed_q8,
            base_q8,
            &r1.ponc_vm,
        );
        let sealed = vec![(share, kp.public_key(), kp.public_key())];
        let verified = verify_seal_shares_with_bounded_decay(
            &mainnet,
            EpochId(1),
            &seed,
            None,
            &[],
            &sealed,
            silent_intervals,
        )
        .expect("decayed blackout share verifies");
        let dag = new_share_dag(&mainnet, EpochId(1), seed);
        let meta = BTreeMap::new();
        let authors = author_shares(&sealed, |a| verified.author_weight(a));

        // 1. 24-hour blackout recovery seal at epoch e=2 -> `advance_consensus_clock` resyncs
        //    `ConsensusClock` immediately -> normal 60-second epoch e+1=3 succeeds with zero 3-min stall!
        let blackout_proposal_time = propose_seal_time_with_blackout_recovery(
            blackout_now,
            last_seal_time,
            Some(interval_ms),
        );
        assert_eq!(blackout_proposal_time, blackout_now);
        let blackout_view = ValidatorView {
            now_unix: blackout_now,
            last_seal_time_unix: last_seal_time,
            seal_time_cap_epoch_ms: Some(interval_ms),
            prev_cert_mtp_unix: Some(last_seal_time),
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: blackout_proposal_time,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &blackout_view,
            ),
            Verdict::Valid
        );

        // Certify epoch e=2 blackout recovery seal with validator precommits reporting `blackout_now`.
        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0xd3; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [0xd4; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [0xd5; 32]);
        let comm = QuorumCommittee::new(
            EpochId(2),
            vec![
                QuorumMember {
                    address: v1.address(),
                    public_key: v1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 0,
                },
                QuorumMember {
                    address: v2.address(),
                    public_key: v2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 0,
                },
                QuorumMember {
                    address: v3.address(),
                    public_key: v3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 0,
                },
            ],
        );
        let cert_e = SealCertificate {
            epoch: EpochId(2),
            round: 0,
            seal_id: Hash32([0x22; 32]),
            precommits: [v1.address(), v2.address(), v3.address()]
                .into_iter()
                .map(|validator| SealPrecommit {
                    validator,
                    signature: Vec::new(),
                    state_root: Hash32::ZERO,
                    wide_state_commitment: None,
                    reported_unix: Some(blackout_now),
                })
                .collect(),
        };
        let mut clock = ConsensusClock {
            current_mtp_unix: last_seal_time,
            last_epoch: EpochId(1),
        };
        let resynced_mtp = advance_consensus_clock(
            &mut clock,
            EpochId(2),
            blackout_proposal_time,
            &SealProof::Certified(cert_e),
            Some(&comm),
            interval_ms,
        );
        assert_eq!(
            resynced_mtp,
            Some(blackout_now),
            "RA2-CRIT-02: certified blackout recovery MUST resync ConsensusClock immediately"
        );
        assert_eq!(clock.current_mtp_unix, blackout_now);

        // Epoch e+1=3 runs 60 seconds later under normal cadence (NO 3-minute blackout wait!):
        let next_now = blackout_now + 60;
        let next_proposed = proposed_seal_time(
            resynced_mtp.unwrap(),
            blackout_proposal_time,
            Some(interval_ms),
        );
        let next_view = ValidatorView {
            now_unix: next_now,
            last_seal_time_unix: blackout_proposal_time,
            seal_time_cap_epoch_ms: Some(interval_ms),
            prev_cert_mtp_unix: resynced_mtp,
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: next_proposed,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &next_view,
            ),
            Verdict::Valid,
            "RA2-CRIT-02: normal 60-second epoch e+1 immediately after blackout recovery must pass"
        );
        let cert_next = SealCertificate {
            epoch: EpochId(3),
            round: 0,
            seal_id: Hash32([0x33; 32]),
            precommits: [v1.address(), v2.address(), v3.address()]
                .into_iter()
                .map(|validator| SealPrecommit {
                    validator,
                    signature: Vec::new(),
                    state_root: Hash32::ZERO,
                    wide_state_commitment: None,
                    reported_unix: Some(next_now),
                })
                .collect(),
        };
        let next_mtp = advance_consensus_clock(
            &mut clock,
            EpochId(3),
            next_proposed,
            &SealProof::Certified(cert_next),
            Some(&comm),
            interval_ms,
        );
        assert_eq!(next_mtp, Some(next_now));
        assert_eq!(clock.current_mtp_unix, next_now);

        // 2. Locked Tendermint re-proposal (`first_proposal = false`) at `+200s` (> MAX_BLACKOUT_RECOVERY_SKEW_SECS)
        //    MUST succeed without deadlocking, whereas a fresh `first_proposal = true` at `+200s`
        //    MUST still be rejected!
        let locked_view = ValidatorView {
            now_unix: blackout_proposal_time + 200,
            last_seal_time_unix: last_seal_time,
            seal_time_cap_epoch_ms: Some(interval_ms),
            prev_cert_mtp_unix: Some(last_seal_time),
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: blackout_proposal_time,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &locked_view,
            ),
            Verdict::Invalid,
            "fresh first_proposal > MAX_BLACKOUT_RECOVERY_SKEW_SECS behind wall clock stays rejected"
        );
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: blackout_proposal_time,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                false,
                &locked_view,
            ),
            Verdict::Valid,
            "RA2-CRIT-02: locked Tendermint re-proposal (`first_proposal = false`) at +200s MUST succeed"
        );
        // Locked re-proposal still enforces `seal.time_unix <= view.now_unix + SEAL_TIME_MAX_AHEAD_SECS`.
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: locked_view.now_unix + SEAL_TIME_MAX_AHEAD_SECS + 1,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                false,
                &locked_view,
            ),
            Verdict::Invalid
        );

        // 3. `cap` boundary ±5s NTP skew (`proposer = cap + 3`, `validator = cap - 2`) MUST succeed!
        let cap = last_seal_time + cap_secs;
        let proposer_now = cap + 3;
        let validator_now = cap - 2;
        let skewed_proposal_time = propose_seal_time_with_blackout_recovery(
            proposer_now,
            last_seal_time,
            Some(interval_ms),
        );
        assert_eq!(skewed_proposal_time, cap + 3);
        let skewed_view = ValidatorView {
            now_unix: validator_now,
            last_seal_time_unix: last_seal_time,
            seal_time_cap_epoch_ms: Some(interval_ms),
            prev_cert_mtp_unix: Some(last_seal_time),
            settled_work: &[],
            dag: &dag,
            share_meta: &meta,
            unsettled_fee_bits: 0,
        };
        assert_eq!(
            judge_seal(
                &SealToJudge {
                    time_unix: skewed_proposal_time,
                    settled_fees: Amount::ZERO,
                    verified: &verified,
                    authors: &authors,
                },
                true,
                &skewed_view,
            ),
            Verdict::Valid,
            "RA2-CRIT-02: proposer at cap+3 and validator at cap-2 must agree cleanly across ±5s NTP skew"
        );
    }

    #[test]
    fn ra2_high_02_verify_seal_shares_with_zk_proofs_pinned_blocks_relayer_signal_and_release_tampering()
     {
        let zk_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.recursive_zk_fold_enabled = true;
                r.max_zk_work_share_bps = 3_000;
                r.min_cpu_zero_bits = 1;
                r.reward_bound_shares = true;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .unwrap();
        let epoch0 = EpochId(0);
        let seed = Hash32([0x6b; 32]);
        let r0 = zk_rules.rules_at(epoch0);
        let prev_root = Hash32([0x1c; 32]);
        let txs = [Hash32([0xd1; 32]), Hash32([0xd2; 32])];

        let cpu_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x7a; 32]);
        let zk_author = Keypair::from_seed(SignatureScheme::Ed25519, [0x7b; 32]);
        let zk_reward = Keypair::from_seed(SignatureScheme::Ed25519, [0x7c; 32]);
        let worker = xcr_ponc::share_worker(&zk_author.address(), Some(&zk_reward.address()));
        let honest_sig = 0b0001u32;
        let tampered_sig = 0b0010u32;
        let honest_rel = Some(Hash32([0x91; 32]));
        let tampered_rel = Some(Hash32([0x92; 32]));

        let cpu_sh = ComputeShare::mine_cpu_share(
            epoch0,
            &seed,
            cpu_kp.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let honest_bp = xcr_ponc::ZkFoldBatchProof::prove(
            epoch0, worker, seed, prev_root, &txs, honest_sig, honest_rel,
        )
        .expect("honest share-bound ZkFoldBatchProof");

        let min_bits = xcr_ponc::min_zk_zero_bits_for_tx_count(honest_bp.verified_tx_count);
        let honest_zk = ComputeShare::new_zk_prover_share_with_difficulty_and_release_digest(
            epoch0,
            &seed,
            zk_author.address(),
            Some(zk_reward.address()),
            vec![],
            honest_bp.verified_tx_count,
            honest_bp.new_state_root,
            honest_sig,
            honest_rel,
            min_bits,
        );
        // Relayer keeps the SAME `(author, reward)` (same `worker`), tampers `signal_bits` or
        // `release_digest`, and grinds a `bonus_z = 12` weight-maximizing nonce!
        let mut hijacked_sig_zk =
            ComputeShare::new_zk_prover_share_with_difficulty_and_release_digest(
                epoch0,
                &seed,
                zk_author.address(),
                Some(zk_reward.address()),
                vec![],
                honest_bp.verified_tx_count,
                honest_bp.new_state_root,
                tampered_sig,
                honest_rel,
                min_bits + 12,
            );
        if let WorkProof::RecursiveZkState { proof_digest, .. } = hijacked_sig_zk.work {
            hijacked_sig_zk.verified_weight = xcr_ponc::canonical_zk_share_weight(
                &proof_digest,
                honest_bp.verified_tx_count,
                xcr_ponc::MIN_ZK_ZERO_BITS,
            );
        }
        let mut hijacked_rel_zk =
            ComputeShare::new_zk_prover_share_with_difficulty_and_release_digest(
                epoch0,
                &seed,
                zk_author.address(),
                Some(zk_reward.address()),
                vec![],
                honest_bp.verified_tx_count,
                honest_bp.new_state_root,
                honest_sig,
                tampered_rel,
                min_bits + 12,
            );
        if let WorkProof::RecursiveZkState { proof_digest, .. } = hijacked_rel_zk.work {
            hijacked_rel_zk.verified_weight = xcr_ponc::canonical_zk_share_weight(
                &proof_digest,
                honest_bp.verified_tx_count,
                xcr_ponc::MIN_ZK_ZERO_BITS,
            );
        }

        // Tampered `signal_bits` and tampered `release_digest` shares MUST both be rejected!
        let bad_sig_shares = vec![
            (cpu_sh.clone(), cpu_kp.public_key(), cpu_kp.public_key()),
            (
                hijacked_sig_zk,
                zk_author.public_key(),
                zk_reward.public_key(),
            ),
        ];
        assert!(
            verify_seal_shares_with_zk_proofs_pinned(
                &zk_rules,
                epoch0,
                &seed,
                None,
                Some(prev_root),
                Some(&honest_bp.tx_batch_root),
                &[],
                &bad_sig_shares,
                0,
                core::slice::from_ref(&honest_bp),
            )
            .is_err(),
            "RA2-HIGH-02: relayer tampering signal_bits with bonus_z=12 MUST be rejected"
        );

        let bad_rel_shares = vec![
            (cpu_sh.clone(), cpu_kp.public_key(), cpu_kp.public_key()),
            (
                hijacked_rel_zk,
                zk_author.public_key(),
                zk_reward.public_key(),
            ),
        ];
        assert!(
            verify_seal_shares_with_zk_proofs_pinned(
                &zk_rules,
                epoch0,
                &seed,
                None,
                Some(prev_root),
                Some(&honest_bp.tx_batch_root),
                &[],
                &bad_rel_shares,
                0,
                core::slice::from_ref(&honest_bp),
            )
            .is_err(),
            "RA2-HIGH-02: relayer tampering release_digest with bonus_z=12 MUST be rejected"
        );

        // Honest share matching exact `(worker, signal_bits, release_digest)` MUST verify cleanly!
        let good_shares = vec![
            (cpu_sh, cpu_kp.public_key(), cpu_kp.public_key()),
            (honest_zk, zk_author.public_key(), zk_reward.public_key()),
        ];
        let verified = verify_seal_shares_with_zk_proofs_pinned(
            &zk_rules,
            epoch0,
            &seed,
            None,
            Some(prev_root),
            Some(&honest_bp.tx_batch_root),
            &[],
            &good_shares,
            0,
            core::slice::from_ref(&honest_bp),
        )
        .expect("honest share matching (worker, signal_bits, release_digest) verifies");
        assert!(verified.reward_pks.contains_key(&zk_author.address()));
    }

    #[test]
    fn hi12_recursive_zk_state_miner_with_pay_to_earns_edge_relay_rewards_and_blocks_self_receipts()
    {
        use xcr_ponc::RelayTrafficKind;
        use xcr_state::LedgerState;

        let mut rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
                r.recursive_zk_fold_enabled = true;
                r.reward_bound_shares = true;
                r.max_zk_work_share_bps = 3_000;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("test schedule");
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(1);
        let seed = Hash32([0x12; 32]);
        let r = rules.rules_at(epoch);

        let mut zk_miner =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x21; 32]);
        let wallet_w = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let mut peer_b = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x23; 32]);
        let mut peer_c = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x24; 32]);

        // Prove real worker-bound Suite-0x02 STARK ZkFoldBatchProof for `worker = share_worker(author, reward)`.
        let zk_worker = xcr_ponc::share_worker(&zk_miner.address(), Some(&wallet_w.address()));
        let bp = xcr_ponc::ZkFoldBatchProof::prove(
            epoch,
            zk_worker,
            seed,
            Hash32([0x31; 32]),
            &[Hash32([0x32; 32]), Hash32([0x33; 32])],
            0,
            None,
        )
        .expect("real worker-bound ZkFoldBatchProof");
        let zk_sh = ComputeShare::new_zk_prover_share_with_difficulty(
            epoch,
            &seed,
            zk_miner.address(),
            Some(wallet_w.address()),
            vec![],
            bp.verified_tx_count,
            bp.new_state_root,
            xcr_ponc::min_zk_zero_bits_for_tx_count(bp.verified_tx_count),
        );
        let cpu_b = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            peer_b.address(),
            None,
            vec![],
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );
        let cpu_c = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            peer_c.address(),
            None,
            vec![],
            0,
            r.min_cpu_zero_bits,
            &r.ponc_vm,
        );

        let pkt_b = crate::relay_bundle::relay_packet_digest(1, &Hash32([0x61; 32]));
        let pkt_c = crate::relay_bundle::relay_packet_digest(1, &Hash32([0x62; 32]));
        let rec_b = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            wallet_w.address(),
            RelayTrafficKind::FastPayment,
            pkt_b,
            &mut peer_b,
        )
        .unwrap();
        let rec_c = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            wallet_w.address(),
            RelayTrafficKind::FastPayment,
            pkt_c,
            &mut peer_c,
        )
        .unwrap();
        let receipts = vec![rec_b, rec_c];
        let receipt_root = compute_receipt_root(epoch, wallet_w.address(), &receipts);
        let relay_pow_bits = new_share_dag(&rules, epoch, seed).effective_edge_relay_pow_bits();
        let relay_w = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            wallet_w.address(),
            vec![],
            2,
            receipt_root,
            relay_pow_bits,
        )
        .expect("relay share");

        let sealed_shares = vec![
            (zk_sh, zk_miner.public_key(), wallet_w.public_key()),
            (cpu_b, peer_b.public_key(), peer_b.public_key()),
            (cpu_c, peer_c.public_key(), peer_c.public_key()),
            (relay_w, wallet_w.public_key(), wallet_w.public_key()),
        ];
        let verified = verify_seal_shares_with_zk_proofs(
            &rules,
            epoch,
            &seed,
            None,
            &[],
            &sealed_shares,
            0,
            &[bp],
        )
        .expect("RecursiveZkState + pay_to EdgeRelay share must verify");

        let mut receiver_bundles = BTreeMap::new();
        receiver_bundles.insert(
            peer_b.address(),
            peer_b.hybrid_key_bundle().unwrap().clone(),
        );
        receiver_bundles.insert(
            peer_c.address(),
            peer_c.hybrid_key_bundle().unwrap().clone(),
        );
        receiver_bundles.insert(
            zk_miner.address(),
            zk_miner.hybrid_key_bundle().unwrap().clone(),
        );
        let relay_ctx = RelaySealContext {
            chain: Some(chain),
            relay_receipts: receipts,
            receiver_bundles: receiver_bundles.clone(),
            epoch_confirm_ms: Some(250),
            receipt_proofs: BTreeMap::new(),
            valid_packet_digests: None,
        };
        let mut ledger = LedgerState::new();
        let outcome = seal_outcome_with_relay_context(
            &rules,
            epoch,
            &seed,
            Amount::ZERO,
            crate::seal_apply_plan::supply_before_seal(&ledger),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            Some(&relay_ctx),
        );
        assert!(
            outcome.relay_payout_total_bits > 0,
            "HI-12: RecursiveZkState miner with pay_to must earn full EdgeRelay forwarding rewards"
        );
        let wal = crate::seal_apply_plan::build_seal_wal_records(
            &mut rules,
            &ledger,
            epoch,
            Amount::ZERO,
            &sealed_shares,
            &verified,
            &outcome,
        )
        .expect("supply-conserving WAL build");
        for rec in wal {
            ledger.apply_in_memory(rec, true);
        }
        let payouts_sum: u128 = outcome
            .settlement
            .payouts
            .iter()
            .fold(0u128, |a, (_, amt, _)| a + amt.bits());
        let sum_bal: u128 = ledger
            .accounts
            .values()
            .fold(0u128, |a, sp| a + sp.state.balance.bits());
        assert_eq!(sum_bal, payouts_sum);
        assert_eq!(
            sum_bal + outcome.settlement.endurance_deposited.bits(),
            ledger.circulating_supply.bits()
        );
        assert!(
            ledger.accounts[&wallet_w.address()].state.balance.bits()
                >= outcome.relay_payout_total_bits
        );

        // Self-receipt from `zk_miner` to its own `pay_to` wallet `wallet_w` MUST be blocked!
        let self_rec = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            wallet_w.address(),
            RelayTrafficKind::FastPayment,
            pkt_b,
            &mut zk_miner,
        )
        .unwrap();
        let self_ctx = RelaySealContext {
            chain: Some(chain),
            relay_receipts: vec![self_rec],
            receiver_bundles,
            epoch_confirm_ms: Some(250),
            receipt_proofs: BTreeMap::new(),
            valid_packet_digests: None,
        };
        let self_out = seal_outcome_with_relay_context(
            &rules,
            epoch,
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            None,
            None,
            Some(&self_ctx),
        );
        assert_eq!(
            self_out.relay_payout_total_bits, 0,
            "self-receipts from a RecursiveZkState author to its own pay_to wallet must score 0"
        );
    }

    #[test]
    fn hi03_excluded_validators_are_evicted_from_next_committee() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.cohort_committee_rotation = true;
                r.launch_equal_seat_epochs = 0;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = xcr_ponc::PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .expect("test schedule");
        let epoch = EpochId(1);
        let seed = Hash32([0x33; 32]);
        let r = rules.rules_at(epoch);

        let kps: Vec<Keypair> = (0u8..5)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x40 + i; 32]))
            .collect();
        let shares: Vec<_> = kps
            .iter()
            .map(|kp| {
                let sh = ComputeShare::mine_cpu_share(
                    epoch,
                    &seed,
                    kp.address(),
                    None,
                    vec![],
                    0,
                    r.min_cpu_zero_bits,
                    &r.ponc_vm,
                );
                (sh, kp.public_key(), kp.public_key())
            })
            .collect();
        let verified = verify_seal_shares(&rules, epoch, &seed, &[], &shares).unwrap();
        let incumbent_comm = QuorumCommittee::new(
            epoch,
            kps.iter()
                .map(|kp| xcr_consensus::QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 0,
                })
                .collect(),
        );
        let equivocator = kps[0].address();
        let excluded: BTreeSet<Address> = [equivocator].into_iter().collect();

        let out = seal_outcome_with_relay_context_and_exclusions(
            &rules,
            epoch,
            &seed,
            Amount::ZERO,
            SupplyBeforeSeal::default(),
            &verified,
            SecurityEndurancePool::default(),
            Some(&incumbent_comm),
            None,
            None,
            Some(&excluded),
        );
        assert!(
            out.next_committee.get_member(&equivocator).is_none(),
            "HI-03: equivocating validator in excluded_validators must be evicted from next_committee"
        );
        assert_eq!(out.next_committee.members().len(), 4);
    }

    /// `DA-P3-2` / `TG-2`: `propose_seal_time_with_median_and_blackout_recovery` fed directly into
    /// `judge_seal` under Mainnet's simultaneous `seal_time_cap = true` + `median_seal_clock = true`
    /// MUST preserve normal 60s steady-state agreement AND recover cleanly from a 6h+ Mainnet
    /// blackout with Dead-Man `-1 bit/interval` difficulty decay down to `EMERGENCY_DIFFICULTY_FLOOR_Q8`.
    #[test]
    fn da_p3_2_tg2_propose_seal_time_with_median_and_blackout_recovery_end_to_end() {
        use crate::epoch::{EMERGENCY_DIFFICULTY_FLOOR_Q8, consensus_silence_intervals};

        let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let r1 = mainnet.rules_at(EpochId(1));
        assert!(r1.seal_time_cap && r1.median_seal_clock && r1.dynamic_ponc_difficulty);
        let epoch_ms = 60_000u64;
        let last_seal = 1_800_000_000u64;

        let dev_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let epoch = EpochId(1);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32([0x19; 32]));
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x91; 32]);
        let r_dev = dev_rules.rules_at(epoch);
        let share = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner.address(),
            None,
            Vec::new(),
            0,
            r_dev.min_cpu_zero_bits,
            &r_dev.ponc_vm,
        );
        let sealed = alloc::vec![(share.clone(), miner.public_key(), miner.public_key())];
        let verified = verify_seal_shares(&dev_rules, epoch, &seed, &[], &sealed).unwrap();
        let authors = author_shares(&sealed, |a| verified.author_weight(a));
        let mut dag = new_share_dag(&dev_rules, epoch, seed);
        dag.submit_share(share).unwrap();
        let mut share_meta = BTreeMap::new();
        share_meta.insert(miner.address(), (miner.public_key(), miner.public_key()));
        let settled_work = alloc::vec![(miner.address(), verified.author_weight(&miner.address()))];

        // 1. Normal 60s steady-state with `prev_cert_mtp_unix = Some(last_seal)`:
        let steady_now = last_seal + 60;
        let steady_t = propose_seal_time_with_median_and_blackout_recovery(
            steady_now,
            last_seal,
            Some(last_seal),
            Some(epoch_ms),
        );
        assert_eq!(steady_t, last_seal + 1);
        assert_eq!(consensus_silence_intervals(last_seal, steady_t, 60, 0), 0);
        let steady_seal = SealToJudge {
            time_unix: steady_t,
            settled_fees: Amount::ZERO,
            verified: &verified,
            authors: &authors,
        };
        let steady_view = ValidatorView {
            now_unix: steady_now,
            last_seal_time_unix: last_seal,
            seal_time_cap_epoch_ms: Some(epoch_ms),
            prev_cert_mtp_unix: Some(last_seal),
            settled_work: &settled_work,
            dag: &dag,
            share_meta: &share_meta,
            unsettled_fee_bits: 0,
        };
        assert_eq!(
            judge_seal(&steady_seal, true, &steady_view),
            Verdict::Valid,
            "steady-state proposal with prev_cert_mtp_unix = Some(last) must be Valid"
        );

        // 2. 6-hour+ Mainnet blackout (`now = last_seal + 21_600s`) with stale `prev_cert_mtp_unix = Some(last_seal)`:
        let blackout_now = last_seal + 6 * 3_600;
        let recovery_t = propose_seal_time_with_median_and_blackout_recovery(
            blackout_now,
            last_seal,
            Some(last_seal),
            Some(epoch_ms),
        );
        assert_eq!(
            recovery_t, blackout_now,
            "DA-P3-2: 6h+ blackout must break out of stale prev_cert_mtp_unix and propose now_unix"
        );
        // Feed directly into `judge_seal` under both exact clock and ±10s NTP skew.
        for skew_now in [blackout_now - 10, blackout_now, blackout_now + 10] {
            let recovery_seal = SealToJudge {
                time_unix: recovery_t,
                settled_fees: Amount::ZERO,
                verified: &verified,
                authors: &authors,
            };
            let recovery_view = ValidatorView {
                now_unix: skew_now,
                last_seal_time_unix: last_seal,
                seal_time_cap_epoch_ms: Some(epoch_ms),
                prev_cert_mtp_unix: Some(last_seal),
                settled_work: &settled_work,
                dag: &dag,
                share_meta: &share_meta,
                unsettled_fee_bits: 0,
            };
            assert_eq!(
                judge_seal(&recovery_seal, true, &recovery_view),
                Verdict::Valid,
                "6h+ blackout recovery seal must be Valid at validator clock {skew_now}"
            );
        }

        // 3. Verify Dead-Man `-1 bit/interval` difficulty decay triggers cleanly on Mainnet!
        let silent_intervals = consensus_silence_intervals(last_seal, recovery_t, 60, 0);
        assert_eq!(silent_intervals, 359);
        let decayed_q8 = derive_decayed_difficulty_bounded_q8(
            r1,
            Some(r1.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT),
            &[],
            silent_intervals,
        );
        assert_eq!(
            decayed_q8, EMERGENCY_DIFFICULTY_FLOOR_Q8,
            "6h blackout must decay Mainnet difficulty cleanly to EMERGENCY_DIFFICULTY_FLOOR_Q8 (3 bits)"
        );

        // Verify a 3-bit Mainnet recovery share actually passes `verify_seal_shares_with_bounded_decay`!
        let mainnet_seed = derive_epoch_seed(NetworkProfile::Mainnet, epoch, &Hash32([0x29; 32]));
        let base_q8 = r1.min_cpu_zero_bits * DIFFICULTY_Q8_ONE_BIT;
        let (recovery_share, _) = ComputeShare::try_mine_cpu_share_budget_128_with_baseline(
            epoch,
            &mainnet_seed,
            miner.address(),
            Some(miner.address()),
            Vec::new(),
            0,
            2_048,
            0,
            decayed_q8,
            base_q8,
            &r1.ponc_vm,
        );
        let recovery_share = recovery_share.expect("3-bit recovery share found quickly");
        let verified_mainnet = verify_seal_shares_with_bounded_decay(
            &mainnet,
            epoch,
            &mainnet_seed,
            Some(base_q8),
            &[],
            &[(recovery_share, miner.public_key(), miner.public_key())],
            silent_intervals,
        )
        .expect("Mainnet 3-bit recovery share must verify under 6h blackout silence decay");
        assert_eq!(
            verified_mainnet.dag.min_difficulty_q8,
            EMERGENCY_DIFFICULTY_FLOOR_Q8
        );
    }

    /// `TG-5`: Multi-epoch quiet/zero-fee drought cycle under Mainnet `supply_line +
    /// elastic_fee_rooms + edge_relay_rewards` verifying:
    /// - `trailing_fee_ems_bits` decays smoothly to exact `0` without dust stall;
    /// - `LaneFeeMarket` decays all three rooms down to the `1 bit` quiet floor;
    /// - `SecurityEndurancePool` enters `3Y` drought rationing on zero fees and exits cleanly back
    ///   to `1Y` drip once fees recover;
    /// - `ForwardingPhi` stays strictly bounded within `[PHI_FLOOR_MIN_BPS, PHI_HARD_CAP_BPS]`
    ///   across both fast and slow confirmation latencies.
    #[test]
    fn da_p3_tg5_multi_epoch_quiet_drought_cycle_mainnet_supply_line_fees_endurance_and_phi() {
        use crate::seal_apply_plan::next_lane_fee_market_for_seal;
        use xcr_ponc::{PHI_FLOOR_MIN_BPS, PHI_HARD_CAP_BPS};
        use xcr_primitives::{
            BITS_PER_CREDIT, ELASTIC_FEE_FLOOR_BITS, ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS,
            MIN_BASE_FEE_BITS,
        };
        use xcr_state::{LedgerState, StoredLaneFeeMarket};

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.supply_line = true;
                r.elastic_fee_rooms = true;
                r.edge_relay_rewards = true;
                r.reward_bound_shares = true;
                r.records_work_rate = true;
                r.min_base_fee_bits = MIN_BASE_FEE_BITS;
            })
            .expect("drought cycle rules");
        let r0 = *rules.rules_at(EpochId(0));
        assert!(r0.supply_line && r0.elastic_fee_rooms && r0.edge_relay_rewards);

        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x85; 32]);
        let mut ledger = LedgerState::new();
        // Start with elevated lane fees at `MIN_BASE_FEE_BITS` (`10x` above `ELASTIC_FEE_FLOOR_BITS`).
        ledger.lane_fee_market = Some(StoredLaneFeeMarket::new_with_capacities(
            r0.min_base_fee_bits,
            true,
            r0.fast_path_lane_capacity,
            r0.seal_lane_capacity,
            r0.shielded_lane_capacity,
        ));
        assert!(ledger.lane_fee_market.unwrap().fast_pay_base_fee_bits > ELASTIC_FEE_FLOOR_BITS);

        // Start with small trailing_fee_ems dust (`40` bits < FEE_EMS_TIME_CONSTANT_EPOCHS) that
        // previously stalled forever under integer floor division (`[M-02]`), plus a large
        // SecurityEndurancePool (`525_600 XCR` so normal 1Y drip = `1 XCR` and 3Y drought drip =
        // `BITS_PER_CREDIT / 3`).
        let mut trailing_ems = 40u128;
        let mut endurance = SecurityEndurancePool {
            balance: Amount::from_credits(u128::from(ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS))
                .unwrap(),
        };
        let mut phi = ForwardingPhi::genesis();

        // Phase 1: 45 consecutive quiet zero-fee epochs (alternating slow/fast confirm_ms).
        let mut saw_drought_rationing = false;
        for step in 0..45u64 {
            let epoch = EpochId(step);
            let seed = derive_epoch_seed(
                NetworkProfile::LocalDevnet,
                epoch,
                &Hash32([step as u8; 32]),
            );
            let share = ComputeShare::mine_cpu_share(
                epoch,
                &seed,
                miner.address(),
                Some(miner.address()),
                Vec::new(),
                0,
                r0.min_cpu_zero_bits,
                &r0.ponc_vm,
            );
            let sealed = alloc::vec![(share, miner.public_key(), miner.public_key())];
            let verified = verify_seal_shares(&rules, epoch, &seed, &[], &sealed).unwrap();

            let supply = SupplyBeforeSeal {
                circulating: Amount::from_credits(1_000_000).unwrap(),
                burned: Amount::ZERO,
                archived_bits: 0,
                trailing_fee_ems_bits: trailing_ems,
                unreplenished_archived_bits: 0,
                work_per_credit_micros_ema: 0,
                forwarding_phi_before: phi,
                dust_swept_bits: 0,
                dust_swept_dripped_bits: 0,
            };
            let confirm_ms = if step % 2 == 0 { 5_000 } else { 200 };
            let relay_ctx = RelaySealContext {
                chain: Some(NetworkProfile::LocalDevnet.chain_domain()),
                relay_receipts: Vec::new(),
                epoch_confirm_ms: Some(confirm_ms),
                receiver_bundles: BTreeMap::new(),
                receipt_proofs: BTreeMap::new(),
                valid_packet_digests: None,
            };
            let bal_before = endurance.balance.bits();
            let normal_1y_drip = bal_before / u128::from(ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS);
            let expected_3y_drip =
                (bal_before / (u128::from(ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS) * 3)).max(1);

            let out = seal_outcome_with_relay_context(
                &rules,
                epoch,
                &seed,
                Amount::ZERO,
                supply,
                &verified,
                endurance,
                None,
                None,
                Some(&relay_ctx),
            );
            assert_eq!(
                out.settlement.endurance_drip.bits(),
                expected_3y_drip,
                "zero-fee drought epoch {step} must ration Endurance Pool drip to 1/(3Y)"
            );
            assert!(out.settlement.endurance_drip.bits() < normal_1y_drip);
            saw_drought_rationing = true;

            trailing_ems = out.trailing_fee_ems_after_bits;
            endurance = out.endurance_after;
            phi = out.forwarding_phi_after;
            assert!(
                phi.phi_bps >= PHI_FLOOR_MIN_BPS && phi.phi_bps <= PHI_HARD_CAP_BPS,
                "ForwardingPhi drifted out of bounds at epoch {step}: {}",
                phi.phi_bps
            );

            // Step LaneFeeMarket with zero usage across all three rooms.
            let next_mkt = next_lane_fee_market_for_seal(&r0, &r0, &ledger, 0, 0, 0);
            ledger.lane_fee_market = Some(next_mkt);
        }

        assert!(saw_drought_rationing);
        assert_eq!(
            trailing_ems, 0,
            "TG-5: trailing_fee_ems_bits must decay cleanly to exact 0 across quiet zero-fee epochs"
        );
        let quiet_mkt = ledger.lane_fee_market.expect("lane fee market present");
        assert_eq!(quiet_mkt.fast_pay_base_fee_bits, ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(
            quiet_mkt.contract_seal_base_fee_bits,
            ELASTIC_FEE_FLOOR_BITS
        );
        assert_eq!(
            quiet_mkt.shielded_pool_base_fee_bits,
            ELASTIC_FEE_FLOOR_BITS
        );

        // Phase 2: Drought exit — a high-fee recovery epoch whose Endurance Pool inflow satisfies
        // `inflow * 2 >= normal_1y_drip` exits 3Y rationing back to normal 1Y drip!
        let recovery_epoch = EpochId(45);
        let rec_seed = derive_epoch_seed(
            NetworkProfile::LocalDevnet,
            recovery_epoch,
            &Hash32([45; 32]),
        );
        let rec_share = ComputeShare::mine_cpu_share(
            recovery_epoch,
            &rec_seed,
            miner.address(),
            Some(miner.address()),
            Vec::new(),
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let rec_sealed = alloc::vec![(rec_share, miner.public_key(), miner.public_key())];
        let rec_verified =
            verify_seal_shares(&rules, recovery_epoch, &rec_seed, &[], &rec_sealed).unwrap();
        let bal_before_exit = endurance.balance.bits();
        let expected_1y_drip = bal_before_exit / u128::from(ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS);
        // Settle 20 XCR of fees so the Endurance Pool deposit comfortably exceeds `normal_1y_drip / 2`.
        let recovery_fees = Amount::from_credits(20).unwrap();
        let exit_out = seal_outcome_with_relay_context(
            &rules,
            recovery_epoch,
            &rec_seed,
            recovery_fees,
            SupplyBeforeSeal {
                circulating: Amount::from_credits(1_000_000).unwrap(),
                burned: Amount::ZERO,
                archived_bits: 0,
                trailing_fee_ems_bits: trailing_ems,
                unreplenished_archived_bits: 0,
                work_per_credit_micros_ema: 0,
                forwarding_phi_before: phi,
                dust_swept_bits: 0,
                dust_swept_dripped_bits: 0,
            },
            &rec_verified,
            endurance,
            None,
            None,
            None,
        );
        assert_eq!(
            exit_out.settlement.endurance_drip.bits(),
            expected_1y_drip,
            "TG-5: fee recovery must cleanly exit 3Y drought rationing back to 1Y drip"
        );
        assert!(exit_out.trailing_fee_ems_after_bits > 0);
        assert!(exit_out.settlement.endurance_deposited.bits() * 2 >= expected_1y_drip);
        assert!(exit_out.settlement.endurance_drip.bits() >= BITS_PER_CREDIT / 2);
    }
}

#[cfg(test)]
mod canonical_tx_batch_root_tests {
    use super::*;

    #[test]
    fn b04_canonical_epoch_tx_batch_root_is_deterministic_and_binds_seal_epoch_and_chain() {
        let main = NetworkProfile::Mainnet.chain_domain();
        let test = NetworkProfile::TestnetBeta.chain_domain();
        let seal_a = Hash32([0xA1; 32]);
        let seal_b = Hash32([0xB2; 32]);
        let r = canonical_epoch_tx_batch_root(&main, &seal_a, EpochId(7));
        assert_eq!(r, canonical_epoch_tx_batch_root(&main, &seal_a, EpochId(7)));
        assert_ne!(r, Hash32::ZERO);
        assert_ne!(r, canonical_epoch_tx_batch_root(&main, &seal_b, EpochId(7)));
        assert_ne!(r, canonical_epoch_tx_batch_root(&main, &seal_a, EpochId(8)));
        assert_ne!(r, canonical_epoch_tx_batch_root(&test, &seal_a, EpochId(7)));
    }
}
