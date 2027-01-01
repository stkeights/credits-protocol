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

//! Pure deterministic BFT DAG wave-ordering commitment and seal validation rules (`CLAIM-CONS-01`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Canonical `SealDagOrderRef` commitments, wave flattening, and
//!   prefix/order/anti-omission checks bind certified contract-operation prefixes into epoch seals;
//!   unilateral edits fork Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_consensus::{DagOrderCertificate, QuorumCommittee, compute_batch_digest};
use xcr_crypto::domain_hash;
use xcr_primitives::{ChainDomain, EpochId, Hash32};
use xcr_wire_protocol::p2p::{MAX_SEAL_OPS, SealDagOrderRef, SealReserves};

use crate::seal::Verdict;

/// Domain tag for canonical `SealDagOrderRef` digests committing to certified BFT DAG waves.
pub const BFT_DAG_ORDER_DOMAIN: &str = "XCR.SEAL.BFTDAG.ORDER.V1";

/// Maximum number of pipelined BFT DAG waves permitted in one epoch (24 rounds = 8 waves).
pub const MAX_DAG_WAVES_PER_EPOCH: u64 = 8;

/// Maximum BFT DAG round authored in one epoch (`3 * MAX_DAG_WAVES_PER_EPOCH`).
pub const MAX_DAG_ROUNDS_PER_EPOCH: u64 = MAX_DAG_WAVES_PER_EPOCH * 3;

/// Computes the canonical [`SealDagOrderRef`] committing to all non-empty certified waves in
/// ascending `wave` order. Returns `None` when no non-empty certified waves exist.
pub fn compute_dag_order_ref(
    epoch: EpochId,
    certified_waves: &BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
) -> Option<SealDagOrderRef> {
    let mut wave_count = 0u32;
    let mut unique_ops = BTreeSet::new();
    let mut payload = Vec::new();
    for (&wave, (cert, ordered_ops)) in certified_waves {
        if ordered_ops.is_empty() {
            continue;
        }
        wave_count = wave_count.saturating_add(1);
        for &op_id in ordered_ops {
            if unique_ops.len() < MAX_SEAL_OPS {
                unique_ops.insert(op_id);
            }
        }
        payload.extend_from_slice(&wave.to_le_bytes());
        payload.extend_from_slice(cert.anchor_id.as_bytes());
        payload.extend_from_slice(cert.batch_digest.as_bytes());
    }
    if wave_count == 0 {
        return None;
    }
    let op_count = unique_ops.len() as u32;
    let digest = domain_hash(
        BFT_DAG_ORDER_DOMAIN,
        &[
            &epoch.0.to_le_bytes(),
            &wave_count.to_le_bytes(),
            &op_count.to_le_bytes(),
            &payload,
        ],
    );
    Some(SealDagOrderRef {
        digest,
        wave_count,
        op_count,
    })
}

/// Flattens certified wave operations in strict `(wave asc, position asc)` order, deduplicated and
/// capped at [`MAX_SEAL_OPS`].
pub fn flatten_certified_ops(
    certified_waves: &BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
) -> Vec<Hash32> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (_, ordered_ops) in certified_waves.values() {
        for &op_id in ordered_ops {
            if out.len() >= MAX_SEAL_OPS {
                return out;
            }
            if seen.insert(op_id) {
                out.push(op_id);
            }
        }
    }
    out
}

/// Validates that `proposed_ops` respects `certified_ops`:
/// 0. `proposed_ops.len() <= MAX_SEAL_OPS` and all proposed op IDs are unique.
/// 1. No uncertified op appears before any certified op (prefix property).
/// 2. All certified ops present in `proposed_ops` appear in their exact certified relative order
///    (anti-reordering property).
/// 3. Every op in the first `min(runnable_certified_ops.len(), MAX_SEAL_OPS)` runnable certified
///    ops (in canonical `certified_ops` order) MUST appear in `proposed_ops`, regardless of whether
///    uncertified ops pad `proposed_ops` up to `MAX_SEAL_OPS` (`[C-06]` anti-censorship property).
///
/// ```
/// use std::collections::BTreeSet;
/// use xcr_epoch_kernel::verify_certified_op_order;
/// use xcr_primitives::Hash32;
///
/// let a = Hash32::from_bytes([0x01; 32]);
/// let b = Hash32::from_bytes([0x02; 32]);
/// let runnable: BTreeSet<Hash32> = [a, b].into_iter().collect();
/// assert!(verify_certified_op_order(&[a, b], &[a, b], &runnable));
/// assert!(!verify_certified_op_order(&[b, a], &[a, b], &runnable));
/// ```
#[must_use]
pub fn verify_certified_op_order(
    proposed_ops: &[Hash32],
    certified_ops: &[Hash32],
    runnable_certified_ops: &BTreeSet<Hash32>,
) -> bool {
    if proposed_ops.len() > MAX_SEAL_OPS {
        return false;
    }
    let mut seen_proposed = BTreeSet::new();
    for &op_id in proposed_ops {
        if !seen_proposed.insert(op_id) {
            return false;
        }
    }
    if certified_ops.is_empty() {
        return true;
    }
    let mut cert_pos: BTreeMap<Hash32, usize> = BTreeMap::new();
    for (idx, &id) in certified_ops.iter().enumerate() {
        cert_pos.entry(id).or_insert(idx);
    }

    let mut seen_uncertified = false;
    let mut last_cert_idx: Option<usize> = None;
    let mut present_certified = BTreeSet::new();

    for &op_id in proposed_ops {
        match cert_pos.get(&op_id) {
            Some(&idx) => {
                if seen_uncertified {
                    return false;
                }
                if last_cert_idx.is_some_and(|prev| idx <= prev) {
                    return false;
                }
                last_cert_idx = Some(idx);
                present_certified.insert(op_id);
            }
            None => {
                seen_uncertified = true;
            }
        }
    }

    // [C-06]: Enforce anti-omission unconditionally over the earliest `MAX_SEAL_OPS` runnable
    // certified ops in canonical `certified_ops` order. Padding `proposed_ops` with uncertified
    // ops up to `MAX_SEAL_OPS` — or skipping earlier runnable certified ops to cherry-pick later
    // ones — can NEVER censor a runnable certified operation.
    let mut required_seen = BTreeSet::new();
    let mut required_count = 0usize;
    for &op_id in certified_ops {
        if required_count >= MAX_SEAL_OPS {
            break;
        }
        if runnable_certified_ops.contains(&op_id) && required_seen.insert(op_id) {
            if !present_certified.contains(&op_id) {
                return false;
            }
            required_count += 1;
        }
    }
    if present_certified.len() < MAX_SEAL_OPS {
        for op_id in runnable_certified_ops {
            if !present_certified.contains(op_id) {
                return false;
            }
        }
    }
    true
}

/// Verifies a single certified BFT DAG wave batch against `expected_epoch`, `chain`, and
/// `committee`: enforces wave/op bounds, `batch_digest` binding, and quorum signature threshold.
#[must_use]
pub fn verify_certified_wave(
    expected_epoch: EpochId,
    chain: &ChainDomain,
    committee: &QuorumCommittee,
    cert: &DagOrderCertificate,
    ordered_ops: &[Hash32],
) -> bool {
    if cert.epoch != expected_epoch
        || cert.wave >= MAX_DAG_WAVES_PER_EPOCH
        || ordered_ops.len() > MAX_SEAL_OPS
    {
        return false;
    }
    if compute_batch_digest(cert.epoch, cert.wave, cert.anchor_id, ordered_ops) != cert.batch_digest
    {
        return false;
    }
    cert.verify(chain, committee)
}

/// Checks whether a claimed [`SealDagOrderRef`] satisfies canonical protocol bounds.
#[must_use]
pub const fn is_valid_dag_order_ref_bounds(claimed_ref: &SealDagOrderRef) -> bool {
    claimed_ref.wave_count > 0
        && (claimed_ref.wave_count as u64) <= MAX_DAG_WAVES_PER_EPOCH
        && (claimed_ref.op_count as usize) <= MAX_SEAL_OPS
}

/// Pure result of validating `reserves.dag_batches` against locally held certified waves before
/// inspecting individual op bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DagOrderRefCheck {
    /// No certified waves apply (either feature inactive or both proposal and local state have
    /// zero certified ops).
    ValidNoWaves,
    /// Proposal's `SealDagOrderRef` matches local certified waves; caller should evaluate
    /// `certified_ops` runnability and call [`verify_certified_op_order`].
    CheckOps { certified_ops: Vec<Hash32> },
    /// Proposal names more certified waves than held locally; caller should fetch missing batches
    /// for `claimed_ref` and defer with [`Verdict::AwaitingOps`].
    AwaitingWaves(SealDagOrderRef),
    /// Local state has at least as many certified waves as `claimed_ref`, yet the digest differs;
    /// caller should request missing batches, broadcast local certified waves, and reject with
    /// [`Verdict::Invalid`].
    MismatchNeedsSync(SealDagOrderRef),
    /// Proposal omitted `reserves.dag_batches` while local state holds certified ops; caller
    /// should broadcast local certified waves and reject with [`Verdict::Invalid`].
    MissingCommitment,
    /// Proposal violated bounds or included `dag_batches` while the feature is inactive.
    Invalid,
}

/// Pure validation of `reserves.dag_batches` against `certified_waves` for `epoch`.
#[must_use]
pub fn check_seal_dag_order_ref(
    dag_ordering_active: bool,
    epoch: EpochId,
    reserves: &SealReserves,
    certified_waves: &BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
) -> DagOrderRefCheck {
    check_seal_dag_order_ref_with_voted_waves(
        dag_ordering_active,
        epoch,
        reserves,
        certified_waves,
        None,
    )
}

/// Like [`check_seal_dag_order_ref`], additionally enforcing (`C-04`) that if this validator
/// already persisted a `DagOrderVote` for any wave in `voted_wave_ids` during `epoch`, a seal
/// omitting `reserves.dag_batches` or carrying fewer waves than `voted_wave_ids.len()` MUST NOT
/// return `ValidNoWaves` (returns `MissingCommitment` / `MismatchNeedsSync` so the validator
/// refuses omission until the certified wave is included or resolved).
#[must_use]
pub fn check_seal_dag_order_ref_with_voted_waves(
    dag_ordering_active: bool,
    epoch: EpochId,
    reserves: &SealReserves,
    certified_waves: &BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
    voted_wave_ids: Option<&alloc::collections::BTreeSet<u64>>,
) -> DagOrderRefCheck {
    if !dag_ordering_active {
        return if reserves.dag_batches.is_some() {
            DagOrderRefCheck::Invalid
        } else {
            DagOrderRefCheck::ValidNoWaves
        };
    }

    let voted_non_empty = voted_wave_ids.is_some_and(|s| !s.is_empty());
    let local_ref = compute_dag_order_ref(epoch, certified_waves);

    if let Some(claimed_ref) = reserves.dag_batches {
        if !is_valid_dag_order_ref_bounds(&claimed_ref) {
            return DagOrderRefCheck::Invalid;
        }
        if let Some(voted) = voted_wave_ids
            && (claimed_ref.wave_count as usize) < voted.len()
        {
            return DagOrderRefCheck::MismatchNeedsSync(claimed_ref);
        }
        if local_ref != Some(claimed_ref) {
            let local_waves = local_ref.map_or(0, |r| r.wave_count);
            if local_waves < claimed_ref.wave_count {
                return DagOrderRefCheck::AwaitingWaves(claimed_ref);
            }
            return DagOrderRefCheck::MismatchNeedsSync(claimed_ref);
        }
    } else if voted_non_empty {
        return DagOrderRefCheck::MissingCommitment;
    }

    let certified_ops = flatten_certified_ops(certified_waves);
    if certified_ops.is_empty() {
        return DagOrderRefCheck::ValidNoWaves;
    }
    if reserves.dag_batches.is_none() {
        return DagOrderRefCheck::MissingCommitment;
    }
    DagOrderRefCheck::CheckOps { certified_ops }
}

/// Pure verdict over a proposed seal's `proposed_ops` and `reserves.dag_batches` given locally
/// held `certified_waves` and `runnable_certified_ops` (`None` if any certified op body is missing
/// locally).
///
/// Returns `None` when valid, `Some(Verdict::AwaitingOps)` when waiting on waves or op bodies, or
/// `Some(Verdict::Invalid)` on any ordering/omission/commitment violation.
#[must_use]
pub fn judge_seal_dag_order_pure(
    dag_ordering_active: bool,
    epoch: EpochId,
    proposed_ops: &[Hash32],
    reserves: &SealReserves,
    certified_waves: &BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)>,
    runnable_certified_ops: Option<&BTreeSet<Hash32>>,
) -> Option<Verdict> {
    match check_seal_dag_order_ref(dag_ordering_active, epoch, reserves, certified_waves) {
        DagOrderRefCheck::ValidNoWaves => None,
        DagOrderRefCheck::AwaitingWaves(_) => Some(Verdict::AwaitingOps),
        DagOrderRefCheck::MismatchNeedsSync(_)
        | DagOrderRefCheck::MissingCommitment
        | DagOrderRefCheck::Invalid => Some(Verdict::Invalid),
        DagOrderRefCheck::CheckOps { certified_ops } => {
            let Some(runnable) = runnable_certified_ops else {
                return Some(Verdict::AwaitingOps);
            };
            if verify_certified_op_order(proposed_ops, &certified_ops, runnable) {
                None
            } else {
                Some(Verdict::Invalid)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{
        NetworkProfile, QuorumMember, compute_batch_digest, dag_order_vote_message,
    };
    use xcr_crypto::{Keypair, SignatureScheme};

    fn fake_cert(epoch: EpochId, wave: u64, anchor: u8, ops: &[Hash32]) -> DagOrderCertificate {
        let anchor_id = Hash32([anchor; 32]);
        let batch_digest = compute_batch_digest(epoch, wave, anchor_id, ops);
        DagOrderCertificate {
            epoch,
            wave,
            anchor_id,
            batch_digest,
            votes: Vec::new(),
        }
    }

    #[test]
    fn compute_dag_order_ref_matches_canonical_layout_and_skips_empty_waves() {
        let epoch = EpochId(7);
        let op_a = Hash32([0x11; 32]);
        let op_b = Hash32([0x22; 32]);
        let op_c = Hash32([0x33; 32]);

        let empty_map: BTreeMap<u64, (DagOrderCertificate, Vec<Hash32>)> = BTreeMap::new();
        assert_eq!(compute_dag_order_ref(epoch, &empty_map), None);

        let mut waves = BTreeMap::new();
        waves.insert(0, (fake_cert(epoch, 0, 0xaa, &[]), Vec::new()));
        assert_eq!(compute_dag_order_ref(epoch, &waves), None);

        let c1 = fake_cert(epoch, 1, 0xbb, &[op_a, op_b]);
        let c2 = fake_cert(epoch, 2, 0xcc, &[op_b, op_c]);
        waves.insert(1, (c1.clone(), vec![op_a, op_b]));
        waves.insert(2, (c2.clone(), vec![op_b, op_c]));

        let dag_ref = compute_dag_order_ref(epoch, &waves).expect("non-empty ref");
        assert_eq!(dag_ref.wave_count, 2);
        assert_eq!(dag_ref.op_count, 3); // deduplicated {op_a, op_b, op_c}

        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.extend_from_slice(c1.anchor_id.as_bytes());
        payload.extend_from_slice(c1.batch_digest.as_bytes());
        payload.extend_from_slice(&2u64.to_le_bytes());
        payload.extend_from_slice(c2.anchor_id.as_bytes());
        payload.extend_from_slice(c2.batch_digest.as_bytes());
        let expected_digest = domain_hash(
            "XCR.SEAL.BFTDAG.ORDER.V1",
            &[
                &epoch.0.to_le_bytes(),
                &2u32.to_le_bytes(),
                &3u32.to_le_bytes(),
                &payload,
            ],
        );
        assert_eq!(dag_ref.digest, expected_digest);
        assert_eq!(flatten_certified_ops(&waves), vec![op_a, op_b, op_c]);
    }

    #[test]
    fn verify_certified_op_order_enforces_prefix_order_and_anti_omission() {
        let op_a = Hash32([0x11; 32]);
        let op_b = Hash32([0x22; 32]);
        let op_c = Hash32([0x33; 32]);
        let cert_ops = vec![op_a, op_b];
        let runnable: BTreeSet<Hash32> = [op_a, op_b].into_iter().collect();

        // Valid prefix + uncertified tail
        assert!(verify_certified_op_order(
            &[op_a, op_b, op_c],
            &cert_ops,
            &runnable
        ));
        // Reordered certified ops -> invalid
        assert!(!verify_certified_op_order(
            &[op_b, op_a, op_c],
            &cert_ops,
            &runnable
        ));
        // Duplicate certified op -> invalid
        assert!(!verify_certified_op_order(
            &[op_a, op_a, op_b],
            &cert_ops,
            &runnable
        ));
        // Uncertified op before certified op -> prefix violation
        assert!(!verify_certified_op_order(
            &[op_c, op_a, op_b],
            &cert_ops,
            &runnable
        ));
        // Omitted runnable certified op -> anti-omission violation
        assert!(!verify_certified_op_order(
            &[op_a, op_c],
            &cert_ops,
            &runnable
        ));
        // Non-runnable certified op may be omitted
        let only_a_runnable: BTreeSet<Hash32> = [op_a].into_iter().collect();
        assert!(verify_certified_op_order(
            &[op_a, op_c],
            &cert_ops,
            &only_a_runnable
        ));
        // Empty certified list allows any proposal
        assert!(verify_certified_op_order(&[op_c], &[], &BTreeSet::new()));
    }

    #[test]
    fn verify_certified_op_order_allows_omission_only_at_max_seal_ops_cap() {
        let mut cert_ops = Vec::new();
        let mut runnable = BTreeSet::new();
        for i in 0..=MAX_SEAL_OPS {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let h = Hash32(b);
            cert_ops.push(h);
            runnable.insert(h);
        }
        // Full `MAX_SEAL_OPS` prefix satisfies cap exception.
        assert!(verify_certified_op_order(
            &cert_ops[..MAX_SEAL_OPS],
            &cert_ops,
            &runnable
        ));
        // One short of `MAX_SEAL_OPS` omits runnable ops -> rejected.
        assert!(!verify_certified_op_order(
            &cert_ops[..MAX_SEAL_OPS - 1],
            &cert_ops,
            &runnable
        ));
        // [C-06]: Cherry-picking certified ops `[1..=MAX_SEAL_OPS]` while starving `cert_ops[0]`
        // MUST be rejected.
        assert!(!verify_certified_op_order(
            &cert_ops[1..=MAX_SEAL_OPS],
            &cert_ops,
            &runnable
        ));
    }

    #[test]
    fn c06_padding_with_256_uncertified_ops_cannot_censor_a_certified_op() {
        let victim_cert_op = Hash32([0xfe; 32]);
        let cert_ops = vec![victim_cert_op];
        let runnable: BTreeSet<Hash32> = [victim_cert_op].into_iter().collect();

        let make_uncert = |i: usize| -> Hash32 {
            let mut b = [0x10u8; 32];
            b[..8].copy_from_slice(&(i as u64).to_le_bytes());
            Hash32(b)
        };

        // 1. Padding `proposed_ops` with 256 uncertified ops while omitting 1 certified op -> REJECTED.
        let padded_256: Vec<Hash32> = (0..MAX_SEAL_OPS).map(make_uncert).collect();
        assert_eq!(padded_256.len(), MAX_SEAL_OPS);
        assert!(!verify_certified_op_order(
            &padded_256,
            &cert_ops,
            &runnable
        ));

        // 2. Partial inclusion + padding to 256 while omitting a second certified op -> REJECTED.
        let cert_op_2 = Hash32([0xfd; 32]);
        let two_cert = vec![victim_cert_op, cert_op_2];
        let two_runnable: BTreeSet<Hash32> = [victim_cert_op, cert_op_2].into_iter().collect();
        let mut partial_padded = vec![victim_cert_op];
        partial_padded.extend((0..MAX_SEAL_OPS - 1).map(make_uncert));
        assert_eq!(partial_padded.len(), MAX_SEAL_OPS);
        assert!(!verify_certified_op_order(
            &partial_padded,
            &two_cert,
            &two_runnable
        ));

        // 3. Duplicate uncertified op or exceeding `MAX_SEAL_OPS` -> REJECTED.
        let dup_uncert = vec![victim_cert_op, make_uncert(0), make_uncert(0)];
        assert!(!verify_certified_op_order(
            &dup_uncert,
            &cert_ops,
            &runnable
        ));
        let mut over_cap = vec![victim_cert_op];
        over_cap.extend((0..MAX_SEAL_OPS).map(make_uncert));
        assert!(!verify_certified_op_order(&over_cap, &cert_ops, &runnable));

        // 4. Legitimate path: include all runnable certified ops first, then pad tail up to 256 -> ACCEPTED.
        let mut legitimate = vec![victim_cert_op];
        legitimate.extend((0..MAX_SEAL_OPS - 1).map(make_uncert));
        assert_eq!(legitimate.len(), MAX_SEAL_OPS);
        assert!(verify_certified_op_order(&legitimate, &cert_ops, &runnable));
    }

    #[test]
    fn check_and_judge_seal_dag_order_cover_all_verdict_paths() {
        let epoch = EpochId(3);
        let op_a = Hash32([0xa1; 32]);
        let op_b = Hash32([0xb2; 32]);
        let c0 = fake_cert(epoch, 0, 0x01, &[op_a, op_b]);
        let mut waves = BTreeMap::new();
        waves.insert(0, (c0, vec![op_a, op_b]));
        let local_ref = compute_dag_order_ref(epoch, &waves).unwrap();
        let runnable: BTreeSet<Hash32> = [op_a, op_b].into_iter().collect();

        // Feature inactive: rejects any `dag_batches`, accepts `None`.
        let mut reserves = SealReserves::default();
        assert_eq!(
            judge_seal_dag_order_pure(false, epoch, &[op_a], &reserves, &waves, Some(&runnable)),
            None
        );
        reserves.dag_batches = Some(local_ref);
        assert_eq!(
            judge_seal_dag_order_pure(false, epoch, &[op_a], &reserves, &waves, Some(&runnable)),
            Some(Verdict::Invalid)
        );

        // Feature active & matching ref -> valid when ops match, AwaitingOps when bodies missing.
        assert_eq!(
            judge_seal_dag_order_pure(
                true,
                epoch,
                &[op_a, op_b],
                &reserves,
                &waves,
                Some(&runnable)
            ),
            None
        );
        assert_eq!(
            judge_seal_dag_order_pure(true, epoch, &[op_a, op_b], &reserves, &waves, None),
            Some(Verdict::AwaitingOps)
        );

        // Missing commitment when local waves exist -> Invalid.
        assert_eq!(
            check_seal_dag_order_ref(true, epoch, &SealReserves::default(), &waves),
            DagOrderRefCheck::MissingCommitment
        );

        // Proposal claims more waves than held locally -> AwaitingWaves / AwaitingOps.
        let higher_ref = SealDagOrderRef {
            digest: Hash32([0xee; 32]),
            wave_count: 2,
            op_count: 3,
        };
        reserves.dag_batches = Some(higher_ref);
        assert_eq!(
            check_seal_dag_order_ref(true, epoch, &reserves, &waves),
            DagOrderRefCheck::AwaitingWaves(higher_ref)
        );
        assert_eq!(
            judge_seal_dag_order_pure(
                true,
                epoch,
                &[op_a, op_b],
                &reserves,
                &waves,
                Some(&runnable)
            ),
            Some(Verdict::AwaitingOps)
        );

        // Same wave count but mismatched digest -> MismatchNeedsSync / Invalid.
        let wrong_digest_ref = SealDagOrderRef {
            digest: Hash32([0xff; 32]),
            wave_count: 1,
            op_count: 2,
        };
        reserves.dag_batches = Some(wrong_digest_ref);
        assert_eq!(
            check_seal_dag_order_ref(true, epoch, &reserves, &waves),
            DagOrderRefCheck::MismatchNeedsSync(wrong_digest_ref)
        );

        // Out-of-bounds wave count -> Invalid.
        reserves.dag_batches = Some(SealDagOrderRef {
            digest: Hash32([0x01; 32]),
            wave_count: (MAX_DAG_WAVES_PER_EPOCH + 1) as u32,
            op_count: 1,
        });
        assert_eq!(
            check_seal_dag_order_ref(true, epoch, &reserves, &waves),
            DagOrderRefCheck::Invalid
        );
    }

    #[test]
    fn verify_certified_wave_checks_quorum_and_batch_digest() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(4);
        let mut kps: Vec<Keypair> = (0..4)
            .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x40 + i; 32]))
            .collect();
        let members: Vec<QuorumMember> = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 0,
            })
            .collect();
        let mut comm = QuorumCommittee::new(epoch, members);
        for kp in &kps {
            comm.attach_key_bundle(kp.hybrid_key_bundle().unwrap());
        }

        let ops = vec![Hash32([0x10; 32]), Hash32([0x20; 32])];
        let anchor_id = Hash32([0x99; 32]);
        let batch_digest = compute_batch_digest(epoch, 0, anchor_id, &ops);
        let msg = dag_order_vote_message(&chain, epoch, 0, anchor_id, batch_digest);

        let votes: Vec<_> = kps
            .iter_mut()
            .take(3)
            .map(|kp| (kp.address(), kp.sign(msg.as_bytes()).to_bytes()))
            .collect();
        let cert = DagOrderCertificate {
            epoch,
            wave: 0,
            anchor_id,
            batch_digest,
            votes,
        };
        assert!(verify_certified_wave(epoch, &chain, &comm, &cert, &ops));
        // Wrong op order breaks batch_digest.
        assert!(!verify_certified_wave(
            epoch,
            &chain,
            &comm,
            &cert,
            &[ops[1], ops[0]]
        ));
        // Wrong epoch fails.
        assert!(!verify_certified_wave(
            EpochId(epoch.0 + 1),
            &chain,
            &comm,
            &cert,
            &ops
        ));
    }
}
