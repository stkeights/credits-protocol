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

//! Pure deterministic `EdgeRelay` receipt bundle digests, selection, and seal judgment rules
//! (`CLAIM-MINE-02`, `docs/CONSENSUS_PONC.md` §2.3).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: `SealRelayRef` bundle digests, packet digest derivation, receipt
//!   bundle verification, and `RelaySealContext` assembly govern epoch relay payouts and state
//!   roots; unilateral edits fork Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_consensus::{NetworkProfile, SealVote, SealVoteKind};
use xcr_crypto::{HybridKeyBundle, HybridKeyBundle87, PublicKey, domain_hash};
use xcr_ponc::{
    MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH, MAX_RELAY_RECEIPT_SIGNATURE_BYTES,
    MAX_RELAY_RECEIPTS_PER_BUNDLE, MIN_DISTINCT_RELAY_PEERS_DEVNET,
    MIN_DISTINCT_RELAY_PEERS_MAINNET, RELAY_RECEIPT_DOMAIN, SignedRelayReceipt, TARGET_GENESIS_MS,
    TARGET_MAX_MS, compute_receipt_root,
};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};
use xcr_wire_protocol::p2p::{SealRelayRef, SealReserves};

use crate::seal::{RelaySealContext, Verdict, VerifiedSeal};

/// Domain tag for canonical `SealRelayRef::receipt_bundle_digest` commitments.
pub const SEAL_RELAY_BUNDLE_DOMAIN: &str = "XCR.SEAL.RELAY_BUNDLE.V1";

/// Domain tag for canonical seal-vote relay receipt digests.
pub const SEAL_VOTE_RELAY_DOMAIN: &str = "XCR.SEAL.VOTE.RELAY.V1";

/// Wire-safe byte budget for one locally published `RelayReceiptBundle` packet (leaves ample
/// headroom under `MAX_FRAGMENTED_PACKET_BYTES` for AEAD and framing overhead).
pub const MAX_LOCAL_RELAY_BUNDLE_WIRE_BYTES: usize = 96 * 1024;

/// Maximum number of receipts published in one node's local `RelayReceiptBundle`.
pub const MAX_LOCAL_RELAY_BUNDLE_RECEIPTS: usize = 24;

/// Canonical domain-separated commitment over the sorted `(relay_node, receipt_root)` pairs of
/// every `EdgeRelay` commitment share included in a seal.
///
/// Returns `Hash32::ZERO` when `commitments` is empty so a seal with zero active relays still
/// carries a canonical `SealRelayRef { receipt_bundle_digest: Hash32::ZERO, confirm_ms, relay_count: 0 }`.
pub fn compute_seal_relay_bundle_digest(
    epoch: EpochId,
    commitments: &[(Address, u32, Hash32)],
) -> Hash32 {
    if commitments.is_empty() {
        return Hash32::ZERO;
    }
    let mut pairs: Vec<(Address, Hash32)> = commitments
        .iter()
        .map(|&(relay, _, root)| (relay, root))
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    let count_le = (pairs.len() as u32).to_le_bytes();
    let epoch_le = epoch.0.to_le_bytes();
    let mut payload = Vec::with_capacity(pairs.len().saturating_mul(64));
    for (relay, root) in &pairs {
        payload.extend_from_slice(relay.as_bytes());
        payload.extend_from_slice(root.as_bytes());
    }
    domain_hash(SEAL_RELAY_BUNDLE_DOMAIN, &[&epoch_le, &count_le, &payload])
}

/// Computes the domain-separated packet digest attested by a [`SignedRelayReceipt`].
pub fn relay_packet_digest(tag_byte: u8, item_digest: &Hash32) -> Hash32 {
    domain_hash(
        RELAY_RECEIPT_DOMAIN,
        &[b"pkt", &[tag_byte], item_digest.as_bytes()],
    )
}

/// Computes the canonical relay-receipt digest for a seal vote's identifying fields under
/// [`SEAL_VOTE_RELAY_DOMAIN`] (`"XCR.SEAL.VOTE.RELAY.V1"`).
pub fn seal_vote_relay_digest_parts(
    epoch: EpochId,
    round: u32,
    kind: SealVoteKind,
    validator: &Address,
    seal_id: Option<&Hash32>,
) -> Hash32 {
    domain_hash(
        SEAL_VOTE_RELAY_DOMAIN,
        &[
            &epoch.0.to_le_bytes(),
            &round.to_le_bytes(),
            &[kind as u8],
            validator.as_bytes(),
            seal_id.map_or(&[0u8; 32][..], |h| h.as_bytes().as_slice()),
        ],
    )
}

/// Computes the canonical relay-receipt digest for `vote` under [`SEAL_VOTE_RELAY_DOMAIN`]
/// (`"XCR.SEAL.VOTE.RELAY.V1"`).
pub fn seal_vote_relay_digest(vote: &SealVote) -> Hash32 {
    seal_vote_relay_digest_parts(
        vote.epoch,
        vote.round,
        vote.kind,
        &vote.validator,
        vote.seal_id.as_ref(),
    )
}

/// Constructs a canonical [`SealRelayRef`] from `epoch`'s verified `EdgeRelay` commitments and
/// clamped confirmation latency (`confirm_ms` clamped to `[1, TARGET_MAX_MS]`).
pub fn build_seal_relay_ref(
    epoch: EpochId,
    commitments: &[(Address, u32, Hash32)],
    confirm_ms: u64,
) -> SealRelayRef {
    SealRelayRef {
        receipt_bundle_digest: compute_seal_relay_bundle_digest(epoch, commitments),
        confirm_ms: confirm_ms.clamp(1, TARGET_MAX_MS),
        relay_count: commitments.len() as u32,
    }
}

/// Minimum distinct eligible PoNC receivers required for a relay to earn forwarding credit on `net`.
pub const fn min_distinct_relay_peers(net: NetworkProfile) -> usize {
    match net {
        NetworkProfile::LocalDevnet => MIN_DISTINCT_RELAY_PEERS_DEVNET,
        NetworkProfile::Mainnet | NetworkProfile::TestnetBeta => MIN_DISTINCT_RELAY_PEERS_MAINNET,
    }
}

/// Canonical median confirmation latency (ms) from observed samples, defaulting to
/// [`TARGET_GENESIS_MS`] (`1_000`) when empty, clamped to `[1, TARGET_MAX_MS]`.
pub fn median_confirm_ms(samples_ms: &[u64]) -> u64 {
    if samples_ms.is_empty() {
        return TARGET_GENESIS_MS;
    }
    let mut sorted: Vec<u64> = samples_ms
        .iter()
        .map(|&ms| ms.clamp(1, TARGET_MAX_MS))
        .collect();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

/// Selects a deterministic, wire-budgeted subset of `earned` receipts that maximizes distinct
/// receivers first (round-robin across receivers, up to [`MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH`]
/// per receiver) while enforcing global `packet_digest` uniqueness (matching
/// [`xcr_ponc::score_relay_receipts_hardened`]), skipping `Hash32::ZERO` packet digests and
/// empty/oversized signatures, and staying within [`MAX_LOCAL_RELAY_BUNDLE_RECEIPTS`] and
/// [`MAX_LOCAL_RELAY_BUNDLE_WIRE_BYTES`] (`A2-HIGH-03`).
pub fn select_publishable_bundle(
    epoch: EpochId,
    relay_node: Address,
    earned: &[SignedRelayReceipt],
) -> Vec<SignedRelayReceipt> {
    // 1. Filter structurally valid receipts and deduplicate per `(receiver, packet_digest)`
    //    keeping the canonical lowest `receipt_digest`.
    let mut by_receiver_pkt: BTreeMap<Address, BTreeMap<Hash32, SignedRelayReceipt>> =
        BTreeMap::new();
    for receipt in earned {
        if receipt.epoch != epoch
            || receipt.relay_node != relay_node
            || receipt.receiver_node == relay_node
            || receipt.packet_digest == Hash32::ZERO
            || receipt.signature.is_empty()
            || receipt.signature.len() > MAX_RELAY_RECEIPT_SIGNATURE_BYTES
        {
            continue;
        }
        let per_recv = by_receiver_pkt.entry(receipt.receiver_node).or_default();
        match per_recv.get(&receipt.packet_digest) {
            Some(existing) if existing.receipt_digest() <= receipt.receipt_digest() => {}
            _ => {
                per_recv.insert(receipt.packet_digest, receipt.clone());
            }
        }
    }

    // 2. Count how many distinct receivers signed each `packet_digest` so receivers prefer their
    //    unique (frequency-1) packets first and leave shared packets available for scarcer peers.
    let mut packet_freq: BTreeMap<Hash32, usize> = BTreeMap::new();
    for pkts in by_receiver_pkt.values() {
        for &pkt in pkts.keys() {
            *packet_freq.entry(pkt).or_insert(0) += 1;
        }
    }

    let mut receivers: Vec<(Address, Vec<SignedRelayReceipt>)> = by_receiver_pkt
        .into_iter()
        .map(|(recv, pkts)| {
            let mut list: Vec<SignedRelayReceipt> = pkts.into_values().collect();
            list.sort_by_key(|r| {
                (
                    packet_freq.get(&r.packet_digest).copied().unwrap_or(1),
                    r.receipt_digest(),
                )
            });
            (recv, list)
        })
        .collect();
    // Order scarce receivers (fewest distinct candidate packets) first so single-packet peers are
    // not starved by multi-packet peers during round-robin selection.
    receivers.sort_by_key(|(recv, list)| (list.len(), *recv));

    // 3. Round-robin across distinct receivers with GLOBAL `packet_digest` deduplication.
    let mut selected = Vec::new();
    let mut selected_packets: BTreeSet<Hash32> = BTreeSet::new();
    let mut receiver_counts: Vec<u64> = alloc::vec![0u64; receivers.len()];
    let mut cursors: Vec<usize> = alloc::vec![0usize; receivers.len()];
    let mut approx_bytes = 64usize;

    while selected.len() < MAX_LOCAL_RELAY_BUNDLE_RECEIPTS {
        let mut added_this_round = false;
        for idx in 0..receivers.len() {
            if selected.len() >= MAX_LOCAL_RELAY_BUNDLE_RECEIPTS {
                break;
            }
            if receiver_counts[idx] >= MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH {
                continue;
            }
            let list = &receivers[idx].1;
            let mut pos = cursors[idx];
            while pos < list.len() {
                let receipt = &list[pos];
                pos += 1;
                if selected_packets.contains(&receipt.packet_digest) {
                    continue;
                }
                let item_bytes = 128usize.saturating_add(receipt.signature.len());
                if approx_bytes.saturating_add(item_bytes) <= MAX_LOCAL_RELAY_BUNDLE_WIRE_BYTES {
                    approx_bytes = approx_bytes.saturating_add(item_bytes);
                    selected_packets.insert(receipt.packet_digest);
                    receiver_counts[idx] += 1;
                    selected.push(receipt.clone());
                    added_this_round = true;
                    break;
                }
            }
            cursors[idx] = pos;
        }
        if !added_this_round {
            break;
        }
    }
    selected
}

/// Failure classification when verifying a `RelayReceiptBundle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayBundleVerifyError {
    /// At least one receipt's `receiver_node` hybrid key bundle is missing locally (caller may
    /// buffer and retry once the key bundle arrives).
    MissingReceiverBundle(Address),
    /// The bundle is invalid (empty, over cap, wrong chain/epoch/relay, self-signed, forged
    /// signature, or zero receipt root).
    Invalid,
}

/// Verifies every receipt in a `RelayReceiptBundle` for `(chain, epoch, relay_node)` against
/// `receiver_bundles` and returns its canonical `receipt_root`.
pub fn verify_relay_receipt_bundle(
    chain: &ChainDomain,
    epoch: EpochId,
    relay_node: Address,
    receipts: &[SignedRelayReceipt],
    receiver_bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Hash32, RelayBundleVerifyError> {
    let empty_pks = BTreeMap::new();
    let empty_b87 = BTreeMap::new();
    verify_relay_receipt_bundle_with_keys(
        chain,
        epoch,
        relay_node,
        receipts,
        receiver_bundles,
        &empty_pks,
        &empty_b87,
    )
}

/// Suite-agile version of [`verify_relay_receipt_bundle`] supporting `HybridSchnorr25519MlDsa65`,
/// `HybridMlDsa87`, `SLH-DSA-128s`, and post-lattice `SLH-DSA-256s` (`0x07`, `29,857 B`) receipts
/// up to [`MAX_RELAY_RECEIPT_SIGNATURE_BYTES`] (`36,864 B`) (`[E-04]`).
pub fn verify_relay_receipt_bundle_with_keys(
    chain: &ChainDomain,
    epoch: EpochId,
    relay_node: Address,
    receipts: &[SignedRelayReceipt],
    receiver_bundles: &BTreeMap<Address, HybridKeyBundle>,
    receiver_pks: &BTreeMap<Address, PublicKey>,
    receiver_bundles87: &BTreeMap<Address, HybridKeyBundle87>,
) -> Result<Hash32, RelayBundleVerifyError> {
    if receipts.is_empty() || receipts.len() > MAX_RELAY_RECEIPTS_PER_BUNDLE {
        return Err(RelayBundleVerifyError::Invalid);
    }
    for receipt in receipts {
        if &receipt.chain != chain
            || receipt.epoch != epoch
            || receipt.relay_node != relay_node
            || receipt.receiver_node == relay_node
            || receipt.packet_digest == Hash32::ZERO
            || receipt.signature.is_empty()
            || receipt.signature.len() > MAX_RELAY_RECEIPT_SIGNATURE_BYTES
        {
            return Err(RelayBundleVerifyError::Invalid);
        }
        let bundle = receiver_bundles.get(&receipt.receiver_node);
        let pk = receiver_pks.get(&receipt.receiver_node);
        let valid = if let Some(receiver_pk) = pk {
            let b87 = receiver_bundles87.get(&receipt.receiver_node);
            receipt.verify_with_public_key(chain, epoch, receiver_pk, bundle, b87, None)
        } else if let Some(b) = bundle {
            receipt.verify_with_bundle(chain, epoch, b)
        } else {
            return Err(RelayBundleVerifyError::MissingReceiverBundle(
                receipt.receiver_node,
            ));
        };
        if !valid {
            return Err(RelayBundleVerifyError::Invalid);
        }
    }
    let root = compute_receipt_root(epoch, relay_node, receipts);
    if root == Hash32::ZERO {
        return Err(RelayBundleVerifyError::Invalid);
    }
    Ok(root)
}

/// Collects all verified receipts required by `commitments` (`(relay_node, packets, root)`).
/// Returns `None` if any commitment has a zero root or its verified bundle is not present in
/// `bundles_by_root`.
pub fn collect_receipts_for_commitments(
    commitments: &[(Address, u32, Hash32)],
    bundles_by_root: &BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
) -> Option<Vec<SignedRelayReceipt>> {
    let mut out = Vec::new();
    for &(relay_node, _, receipt_root) in commitments {
        if receipt_root == Hash32::ZERO {
            return None;
        }
        let bundle = bundles_by_root.get(&(relay_node, receipt_root))?;
        out.extend(bundle.iter().cloned());
    }
    Some(out)
}

/// Pure judgment of a proposed seal's `reserves.relay` field against `commitments` (`EdgeRelay`
/// shares inside `verified.dag.edge_relay_commitments()`).
///
/// Returns:
/// - `None` when valid and all required receipt bundles are held in `bundles_by_root`;
/// - `Some(Verdict::AwaitingOps)` when `reserves.relay` is structurally valid and matches
///   `commitments`, but one or more committed bundles are missing from `bundles_by_root`;
/// - `Some(Verdict::Invalid)` on any rule/bound/digest/count mismatch.
pub fn judge_seal_relay_commitments(
    edge_relay_active: bool,
    epoch: EpochId,
    commitments: &[(Address, u32, Hash32)],
    reserves: &SealReserves,
    bundles_by_root: &BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
) -> Option<Verdict> {
    judge_seal_relay_commitments_with_observed_latency(
        edge_relay_active,
        epoch,
        commitments,
        reserves,
        bundles_by_root,
        None,
    )
}

/// Like [`judge_seal_relay_commitments`], additionally binding `reserves.relay.confirm_ms`
/// within a `4x` band of the validator's locally observed confirmation latency
/// (`local_observed_confirm_ms`, `E-01`) so a proposer cannot unilaterally bias the forwarding
/// thermostat with extreme `1 ms` or `TARGET_MAX_MS` values.
pub fn judge_seal_relay_commitments_with_observed_latency(
    edge_relay_active: bool,
    epoch: EpochId,
    commitments: &[(Address, u32, Hash32)],
    reserves: &SealReserves,
    bundles_by_root: &BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
    local_observed_confirm_ms: Option<u64>,
) -> Option<Verdict> {
    if !edge_relay_active {
        return reserves.relay.is_some().then_some(Verdict::Invalid);
    }
    let Some(relay_ref) = reserves.relay else {
        return Some(Verdict::Invalid);
    };
    let claimed_ms = relay_ref.confirm_ms;
    if claimed_ms == 0 || claimed_ms > TARGET_MAX_MS {
        return Some(Verdict::Invalid);
    }
    if let Some(local_ms) = local_observed_confirm_ms.filter(|&ms| ms > 0) {
        let min_ok = (local_ms / 4).max(1);
        let max_ok = local_ms.saturating_mul(4).min(TARGET_MAX_MS);
        if claimed_ms < min_ok || claimed_ms > max_ok {
            return Some(Verdict::Invalid);
        }
    }
    if relay_ref.relay_count as usize != commitments.len() {
        return Some(Verdict::Invalid);
    }
    let expected_digest = compute_seal_relay_bundle_digest(epoch, commitments);
    if relay_ref.receipt_bundle_digest != expected_digest {
        return Some(Verdict::Invalid);
    }
    if !commitments.is_empty()
        && collect_receipts_for_commitments(commitments, bundles_by_root).is_none()
    {
        return Some(Verdict::AwaitingOps);
    }
    None
}

/// Pure construction of [`RelaySealContext`] for applying `epoch`'s verified seal.
///
/// `valid_packet_digests` stays `None` so settlement is bit-identical on every node (see
/// [`build_relay_seal_context_with_packets`] for the `B-08` determinism analysis).
pub fn build_relay_seal_context(
    edge_relay_active: bool,
    chain: ChainDomain,
    verified: &VerifiedSeal,
    reserves: &SealReserves,
    bundles_by_root: &BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
    receiver_bundles: BTreeMap<Address, HybridKeyBundle>,
) -> Option<RelaySealContext> {
    if !edge_relay_active {
        return None;
    }
    let relay_ref = reserves.relay?;
    let commitments = verified.dag.edge_relay_commitments();
    let relay_receipts = collect_receipts_for_commitments(&commitments, bundles_by_root)?;
    Some(RelaySealContext {
        chain: Some(chain),
        relay_receipts,
        epoch_confirm_ms: Some(relay_ref.confirm_ms.clamp(1, TARGET_MAX_MS)),
        receiver_bundles,
        receipt_proofs: BTreeMap::new(),
        valid_packet_digests: None,
    })
}

/// Like [`build_relay_seal_context`], attaching an explicit **consensus-deterministic** set of
/// authentic packet digests (`valid_packet_digests`) for [`xcr_ponc::RelayAntiCartelPolicy`]
/// enforcement (`B-08`).
///
/// The set feeds epoch settlement (payout root, state root), so it MUST be derived only from data
/// every node holds identically at seal time (never node-local gossip observations, which would
/// fork Mainnet). Production seals therefore pass `None` and rely on the deterministic receipt
/// defenses: receipts are signed only by verified committee receivers, bound by Merkle inclusion
/// to each relay's committed `receipt_root`, capped per relay/peer by `RelayAntiCartelPolicy`, and
/// paid only from the bounded `ForwardingPhi` pool.
pub fn build_relay_seal_context_with_packets(
    edge_relay_active: bool,
    chain: ChainDomain,
    verified: &VerifiedSeal,
    reserves: &SealReserves,
    bundles_by_root: &BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
    receiver_bundles: BTreeMap<Address, HybridKeyBundle>,
    valid_packet_digests: Option<BTreeSet<Hash32>>,
) -> Option<RelaySealContext> {
    let mut ctx = build_relay_seal_context(
        edge_relay_active,
        chain,
        verified,
        reserves,
        bundles_by_root,
        receiver_bundles,
    )?;
    ctx.valid_packet_digests = valid_packet_digests;
    Some(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::RelayTrafficKind;
    use xcr_wire_protocol::p2p::SealRelayRef;

    #[test]
    fn compute_seal_relay_bundle_digest_is_order_independent_deduped_and_zero_when_empty() {
        let epoch = EpochId(12);
        assert_eq!(compute_seal_relay_bundle_digest(epoch, &[]), Hash32::ZERO);

        let r1 = Address::from_bytes([0x11; 32]);
        let r2 = Address::from_bytes([0x22; 32]);
        let h1 = Hash32([0xaa; 32]);
        let h2 = Hash32([0xbb; 32]);

        let d_ab = compute_seal_relay_bundle_digest(epoch, &[(r1, 3, h1), (r2, 5, h2)]);
        let d_ba =
            compute_seal_relay_bundle_digest(epoch, &[(r2, 9, h2), (r1, 1, h1), (r1, 2, h1)]);
        assert_eq!(d_ab, d_ba);
        assert_ne!(d_ab, Hash32::ZERO);

        let mut payload = Vec::with_capacity(128);
        payload.extend_from_slice(r1.as_bytes());
        payload.extend_from_slice(h1.as_bytes());
        payload.extend_from_slice(r2.as_bytes());
        payload.extend_from_slice(h2.as_bytes());
        let expected = domain_hash(
            "XCR.SEAL.RELAY_BUNDLE.V1",
            &[&epoch.0.to_le_bytes(), &2u32.to_le_bytes(), &payload],
        );
        assert_eq!(d_ab, expected);
    }

    #[test]
    fn relay_packet_digest_matches_exact_domain_and_tag() {
        let item = Hash32([0x5a; 32]);
        let got = relay_packet_digest(7, &item);
        let expected = domain_hash(RELAY_RECEIPT_DOMAIN, &[b"pkt", &[7u8], item.as_bytes()]);
        assert_eq!(got, expected);
        assert_ne!(got, relay_packet_digest(8, &item));
    }

    #[test]
    fn median_confirm_ms_defaults_and_clamps() {
        assert_eq!(median_confirm_ms(&[]), TARGET_GENESIS_MS);
        assert_eq!(median_confirm_ms(&[0]), 1);
        assert_eq!(median_confirm_ms(&[u64::MAX]), TARGET_MAX_MS);
        assert_eq!(median_confirm_ms(&[400, 120, 200]), 200);
        assert_eq!(median_confirm_ms(&[0, 500, u64::MAX]), 500);
    }

    #[test]
    fn verify_and_judge_seal_relay_commitments_cover_all_cases() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(3);
        let relay = Address::from_bytes([0xaa; 32]);

        let mut r1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [1u8; 32]);
        let mut r2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [2u8; 32]);
        let mut sybil = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [3u8; 32]);

        let mut known_bundles = BTreeMap::new();
        known_bundles.insert(r1.address(), r1.hybrid_key_bundle().unwrap().clone());
        known_bundles.insert(r2.address(), r2.hybrid_key_bundle().unwrap().clone());

        let pkt1 = relay_packet_digest(1, &Hash32([0x10; 32]));
        let pkt2 = relay_packet_digest(2, &Hash32([0x20; 32]));
        let good1 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            &mut r1,
        )
        .unwrap();
        let good2 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::ContractOp,
            pkt2,
            &mut r2,
        )
        .unwrap();
        let sybil_rcpt = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            &mut sybil,
        )
        .unwrap();

        // Missing receiver key bundle reports MissingReceiverBundle.
        assert_eq!(
            verify_relay_receipt_bundle(&chain, epoch, relay, &[sybil_rcpt], &known_bundles),
            Err(RelayBundleVerifyError::MissingReceiverBundle(
                sybil.address()
            ))
        );

        // Forged signature reports Invalid.
        let mut forged = good1.clone();
        forged.signature[5] ^= 0xff;
        assert_eq!(
            verify_relay_receipt_bundle(&chain, epoch, relay, &[forged], &known_bundles),
            Err(RelayBundleVerifyError::Invalid)
        );

        // Valid bundle computes canonical receipt_root.
        let receipts = vec![good1.clone(), good2.clone()];
        let root = verify_relay_receipt_bundle(&chain, epoch, relay, &receipts, &known_bundles)
            .expect("valid bundle");
        assert_eq!(root, compute_receipt_root(epoch, relay, &receipts));

        // Selection maximizes distinct receivers first.
        let selected = select_publishable_bundle(epoch, relay, &receipts);
        assert_eq!(selected.len(), 2);

        let commitments = vec![(relay, 2u32, root)];
        let digest = compute_seal_relay_bundle_digest(epoch, &commitments);
        let mut reserves = SealReserves {
            relay: Some(SealRelayRef {
                receipt_bundle_digest: digest,
                confirm_ms: 250,
                relay_count: 1,
            }),
            ..SealReserves::default()
        };

        let mut bundles_by_root = BTreeMap::new();
        // Inactive feature rejects present `reserves.relay`.
        assert_eq!(
            judge_seal_relay_commitments(false, epoch, &commitments, &reserves, &bundles_by_root),
            Some(Verdict::Invalid)
        );
        // Active feature, missing local bundle -> AwaitingOps.
        assert_eq!(
            judge_seal_relay_commitments(true, epoch, &commitments, &reserves, &bundles_by_root),
            Some(Verdict::AwaitingOps)
        );
        // Once held locally -> valid (`None`).
        bundles_by_root.insert((relay, root), receipts);
        assert_eq!(
            judge_seal_relay_commitments(true, epoch, &commitments, &reserves, &bundles_by_root),
            None
        );

        // Zero confirm_ms -> Invalid.
        reserves.relay.as_mut().unwrap().confirm_ms = 0;
        assert_eq!(
            judge_seal_relay_commitments(true, epoch, &commitments, &reserves, &bundles_by_root),
            Some(Verdict::Invalid)
        );

        // Mismatched count -> Invalid.
        reserves.relay.as_mut().unwrap().confirm_ms = 250;
        reserves.relay.as_mut().unwrap().relay_count = 2;
        assert_eq!(
            judge_seal_relay_commitments(true, epoch, &commitments, &reserves, &bundles_by_root),
            Some(Verdict::Invalid)
        );
    }

    #[test]
    fn select_publishable_bundle_maximizes_distinct_receivers_and_caps_per_pair() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(6);
        let relay = Address::from_bytes([0xee; 32]);
        let mut r1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [11u8; 32]);
        let mut r2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [12u8; 32]);
        let mut earned = Vec::new();
        // Give r1 20 distinct packets (above MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH=16) and r2 2 packets.
        for i in 0..20u64 {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.to_le_bytes());
            earned.push(
                SignedRelayReceipt::sign_with_hybrid(
                    chain,
                    epoch,
                    relay,
                    RelayTrafficKind::FastPayment,
                    Hash32(b),
                    &mut r1,
                )
                .unwrap(),
            );
        }
        for i in 0..2u64 {
            let mut b = [0xffu8; 32];
            b[..8].copy_from_slice(&i.to_le_bytes());
            earned.push(
                SignedRelayReceipt::sign_with_hybrid(
                    chain,
                    epoch,
                    relay,
                    RelayTrafficKind::ContractOp,
                    Hash32(b),
                    &mut r2,
                )
                .unwrap(),
            );
        }

        let selected = select_publishable_bundle(epoch, relay, &earned);
        // Round-robin puts both receivers in the first two slots, and caps r1 at 16 => total 18.
        assert_eq!(selected.len(), 18);
        let first_two: BTreeSet<Address> = selected[..2].iter().map(|r| r.receiver_node).collect();
        assert_eq!(first_two.len(), 2);
        let r1_count = selected
            .iter()
            .filter(|r| r.receiver_node == r1.address())
            .count();
        let r2_count = selected
            .iter()
            .filter(|r| r.receiver_node == r2.address())
            .count();
        assert_eq!(r1_count as u64, MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH);
        assert_eq!(r2_count, 2);
    }

    #[test]
    fn build_relay_seal_context_clamps_confirm_ms_and_collects_bundles() {
        use crate::epoch::derive_epoch_seed;
        use crate::seal::verify_seal_shares;
        use xcr_consensus::RuleSchedule;
        use xcr_ponc::ComputeShare;

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(0);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32::ZERO);
        let r0 = rules.rules_at(epoch);
        let miner = Keypair::from_seed(SignatureScheme::Ed25519, [0x21; 32]);
        let share = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            miner.address(),
            None,
            Vec::new(),
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let verified = verify_seal_shares(
            &rules,
            epoch,
            &seed,
            &[],
            &[(share, miner.public_key(), miner.public_key())],
        )
        .unwrap();

        let reserves = SealReserves {
            relay: Some(SealRelayRef {
                receipt_bundle_digest: Hash32::ZERO,
                confirm_ms: u64::MAX,
                relay_count: 0,
            }),
            ..SealReserves::default()
        };
        assert!(
            build_relay_seal_context(
                false,
                chain,
                &verified,
                &reserves,
                &BTreeMap::new(),
                BTreeMap::new(),
            )
            .is_none()
        );
        let ctx = build_relay_seal_context(
            true,
            chain,
            &verified,
            &reserves,
            &BTreeMap::new(),
            BTreeMap::new(),
        )
        .expect("active relay context");
        assert_eq!(ctx.chain, Some(chain));
        assert_eq!(ctx.epoch_confirm_ms, Some(TARGET_MAX_MS));
        assert!(ctx.relay_receipts.is_empty());
    }

    #[test]
    fn seal_vote_relay_digest_matches_canonical_domain_and_handles_nil_and_some() {
        let validator = Address::from_bytes([0x42; 32]);
        let seal_id = Hash32([0x99; 32]);
        let vote_some = SealVote {
            epoch: EpochId(11),
            round: 3,
            kind: SealVoteKind::Precommit,
            seal_id: Some(seal_id),
            state_root: Hash32([0x11; 32]),
            validator,
            signature: Vec::new(),
            reported_unix: Some(1_800_000_000),
            wide_state_commitment: None,
        };
        let expected_some = domain_hash(
            "XCR.SEAL.VOTE.RELAY.V1",
            &[
                &11u64.to_le_bytes(),
                &3u32.to_le_bytes(),
                &[SealVoteKind::Precommit as u8],
                validator.as_bytes(),
                seal_id.as_bytes(),
            ],
        );
        assert_eq!(seal_vote_relay_digest(&vote_some), expected_some);

        let vote_nil = SealVote {
            seal_id: None,
            kind: SealVoteKind::Prevote,
            ..vote_some.clone()
        };
        let expected_nil = domain_hash(
            "XCR.SEAL.VOTE.RELAY.V1",
            &[
                &11u64.to_le_bytes(),
                &3u32.to_le_bytes(),
                &[SealVoteKind::Prevote as u8],
                validator.as_bytes(),
                &[0u8; 32],
            ],
        );
        assert_eq!(seal_vote_relay_digest(&vote_nil), expected_nil);
        assert_ne!(
            seal_vote_relay_digest(&vote_some),
            seal_vote_relay_digest(&vote_nil)
        );

        let rref = build_seal_relay_ref(
            EpochId(11),
            &[(validator, 4, seal_id)],
            0, // clamps to 1
        );
        assert_eq!(rref.confirm_ms, 1);
        assert_eq!(rref.relay_count, 1);
        assert_eq!(
            rref.receipt_bundle_digest,
            compute_seal_relay_bundle_digest(EpochId(11), &[(validator, 4, seal_id)])
        );
    }

    #[test]
    fn a2_high03_select_publishable_bundle_dedups_packets_globally_skips_zero_and_fits_3_slh_dsa_256s_receivers()
     {
        let chain = NetworkProfile::Mainnet.chain_domain();
        let epoch = EpochId(20);
        let relay = Address::from_bytes([0xaa; 32]);
        let r1 = Address::from_bytes([0x01; 32]);
        let r2 = Address::from_bytes([0x02; 32]);
        let r3 = Address::from_bytes([0x03; 32]);

        // Simulate 29,857-byte SLH-DSA-256s signatures (at most 3 fit in the 96 KiB bundle budget!).
        let mk = |receiver: Address, kind: RelayTrafficKind, pkt: Hash32, tag: u8| {
            let mut sig = alloc::vec![tag; 29_857];
            sig[0] = receiver.0[0];
            SignedRelayReceipt {
                chain,
                epoch,
                relay_node: relay,
                receiver_node: receiver,
                traffic_kind: kind,
                packet_digest: pkt,
                signature: sig,
            }
        };

        let shared_pkt = relay_packet_digest(1, &Hash32([0x10; 32]));
        let unique_r1 = relay_packet_digest(1, &Hash32([0x11; 32]));
        let unique_r3 = relay_packet_digest(2, &Hash32([0x33; 32]));

        // r1 has Hash32::ZERO, shared_pkt (under TWO traffic kinds!), and unique_r1.
        // r2 ONLY has shared_pkt!
        // r3 has shared_pkt and unique_r3.
        let earned = vec![
            mk(r1, RelayTrafficKind::FastPayment, Hash32::ZERO, 1),
            mk(r1, RelayTrafficKind::FastPayment, shared_pkt, 2),
            mk(r1, RelayTrafficKind::ContractOp, shared_pkt, 3),
            mk(r1, RelayTrafficKind::PoolSpend, unique_r1, 4),
            mk(r2, RelayTrafficKind::FastPayment, shared_pkt, 5),
            mk(r3, RelayTrafficKind::FastPayment, shared_pkt, 6),
            mk(r3, RelayTrafficKind::SealConsensus, unique_r3, 7),
        ];

        let selected = select_publishable_bundle(epoch, relay, &earned);
        assert_eq!(
            selected.len(),
            3,
            "96 KiB wire cap admits 3 SLH-DSA-256s receipts"
        );
        // Zero packet_digest must be skipped, all 3 packet_digests globally unique, and all 3
        // distinct receivers represented (meeting MIN_DISTINCT_RELAY_PEERS_MAINNET = 3)!
        let unique_pkts: BTreeSet<Hash32> = selected.iter().map(|r| r.packet_digest).collect();
        let unique_recvs: BTreeSet<Address> = selected.iter().map(|r| r.receiver_node).collect();
        assert!(!unique_pkts.contains(&Hash32::ZERO));
        assert_eq!(
            unique_pkts.len(),
            3,
            "all selected receipts must carry globally unique packet_digests"
        );
        assert_eq!(
            unique_recvs.len(),
            3,
            "all 3 distinct receivers must be selected (r2 must get shared_pkt while r1 & r3 take unique packets)"
        );
    }

    /// `DA-P3-4`: `build_relay_seal_context` MUST fail closed (`None`) when any committed
    /// `EdgeRelay` receipt bundle is missing from `bundles_by_root`, rather than silently
    /// computing a divergent 0-payout context.
    #[test]
    fn da_p3_4_build_relay_seal_context_fails_closed_when_committed_bundle_is_missing() {
        use crate::epoch::{derive_epoch_seed, new_share_dag};
        use crate::seal::verify_seal_shares;
        use xcr_consensus::RuleSchedule;
        use xcr_ponc::ComputeShare;

        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(1), |r| {
                r.edge_relay_rewards = true;
            })
            .expect("test schedule");
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(1);
        let seed = derive_epoch_seed(NetworkProfile::LocalDevnet, epoch, &Hash32([0x55; 32]));
        let r1 = rules.rules_at(epoch);

        let miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
        let mut peer = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x62; 32]);
        let relay_addr = miner.address();

        let pkt = relay_packet_digest(1, &Hash32([0x88; 32]));
        let receipt = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_addr,
            RelayTrafficKind::FastPayment,
            pkt,
            &mut peer,
        )
        .unwrap();
        let receipts = alloc::vec![receipt];
        let receipt_root = compute_receipt_root(epoch, relay_addr, &receipts);

        let cpu_share = ComputeShare::mine_cpu_share(
            epoch,
            &seed,
            relay_addr,
            None,
            Vec::new(),
            0,
            r1.min_cpu_zero_bits,
            &r1.ponc_vm,
        );
        let pow_bits = new_share_dag(&rules, epoch, seed).effective_edge_relay_pow_bits();
        let relay_share = ComputeShare::mine_edge_relay_share(
            epoch,
            &seed,
            relay_addr,
            Vec::new(),
            1,
            receipt_root,
            pow_bits,
        )
        .expect("relay share");

        let verified = verify_seal_shares(
            &rules,
            epoch,
            &seed,
            &[],
            &[
                (cpu_share, miner.public_key(), miner.public_key()),
                (relay_share, miner.public_key(), miner.public_key()),
            ],
        )
        .unwrap();
        let commitments = verified.dag.edge_relay_commitments();
        assert_eq!(commitments, alloc::vec![(relay_addr, 1, receipt_root)]);

        let reserves = SealReserves {
            relay: Some(build_seal_relay_ref(epoch, &commitments, 250)),
            ..SealReserves::default()
        };

        // Missing bundle -> MUST return None (fail closed!).
        assert!(
            build_relay_seal_context(
                true,
                chain,
                &verified,
                &reserves,
                &BTreeMap::new(),
                BTreeMap::new(),
            )
            .is_none(),
            "DA-P3-4: missing committed receipt bundle must fail closed with None"
        );

        // Once the committed bundle is present -> returns Some with exact collected receipts.
        let mut bundles = BTreeMap::new();
        bundles.insert((relay_addr, receipt_root), receipts.clone());
        let ctx =
            build_relay_seal_context(true, chain, &verified, &reserves, &bundles, BTreeMap::new())
                .expect("present committed bundle must yield RelaySealContext");
        assert_eq!(ctx.relay_receipts, receipts);
        assert_eq!(ctx.epoch_confirm_ms, Some(250));
    }
}
