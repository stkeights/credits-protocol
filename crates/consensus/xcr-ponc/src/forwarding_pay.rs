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

//! **Forwarding pay** (`docs/CONSENSUS_PONC.md` §2.3): the integer φ thermostat and √-credit
//! weights that will split epoch rewards between verified work and verified EdgeRelay forwarding.
//!
//! Once any network accepts an `EdgeRelay` share, this formula joins `docs/UPGRADES.md` §5
//! permanently. Until then [`edge_relay_accepted`] stays false: the Share-DAG still returns
//! [`crate::ShareError::EdgeRelayDisabled`]. The sims in this module must stay green before that
//! latch may flip; [`FORWARDING_PAY_SIMS_GREEN`] records that they are.
//!
//! All arithmetic is integer-only and epoch-indexed. φ is stored in basis points and never exceeds
//! one half ([`PHI_HARD_CAP_BPS`]).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use xcr_crypto::{
    HybridKeyBundle, HybridKeyBundle87, Keypair, PreparedKeyCache, PublicKey, Signature,
    SignatureScheme, chain_domain_hash, domain_hash, verify_hybrid_with_cache,
};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

use crate::epoch_dag::mul_div_floor_u128;
use crate::payout_root::{merkle_prove_promote, merkle_root_promote, merkle_verify_promote};

/// Epochs in one Mainnet day (60-second epochs).
pub const EPOCHS_PER_DAY: u64 = 1_440;
/// Trailing window for the self-adjusting confirmation-time target (~one year).
pub const TARGET_WINDOW_EPOCHS: u64 = 525_600;
/// How long φ must sit on a bound before the floor or ceiling moves (~30 days).
pub const BOUND_ADJUST_WINDOW_EPOCHS: u64 = 43_200;
/// Genesis floor: 1% of epoch rewards.
pub const PHI_FLOOR_GENESIS_BPS: u16 = 100;
/// Genesis ceiling: 20% of epoch rewards.
pub const PHI_CEILING_GENESIS_BPS: u16 = 2_000;
/// Genesis φ: 5% of epoch rewards.
pub const PHI_GENESIS_BPS: u16 = 500;
/// Hard cap: φ never exceeds one half.
pub const PHI_HARD_CAP_BPS: u16 = 5_000;
/// Floor never reaches zero (1 basis point minimum).
pub const PHI_FLOOR_MIN_BPS: u16 = 1;
/// Bound step when the floor or ceiling self-adjusts (0.10%).
pub const BOUND_STEP_BPS: u16 = 10;
/// Deadband around the target as parts-per-thousand (50 = 5%). Inside it, φ does not step.
pub const CONFIRM_DEADBAND_PPT: u64 = 50;
/// Genesis confirmation-time target, in milliseconds (quiet-network starting point).
pub const TARGET_GENESIS_MS: u64 = 1_000;
/// Cap on the self-adjusting confirmation-time target (one day). Prevents EMS saturation from
/// trapping φ inside the deadband under a permanent latency attack.
pub const TARGET_MAX_MS: u64 = 86_400_000;

/// Maximum verified forwarding receipts credited per `(relay_node, receiver_node)` pair in one epoch.
pub const MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH: u64 = 16;
/// Default multiplier on `pair_cap` bounding the total receipts a single `receiver_node` may
/// issue across ALL relays in one epoch (`4 * 16 = 64`). Together with the undirected mutual pair
/// cap, this bounds an `M`-node cartel's total `√`-weighted forwarding share strictly to `O(M)`
/// instead of `O(M^{1.5})` (`HIGH-07`).
pub const MAX_RELAY_ISSUED_PER_RECEIVER_MULTIPLIER: u64 = 4;
/// Minimum distinct eligible PoNC receiver peers required for a relay to earn forwarding credit on Mainnet.
pub const MIN_DISTINCT_RELAY_PEERS_MAINNET: usize = 3;
/// Minimum distinct eligible PoNC receiver peers required for a relay to earn forwarding credit on Devnet.
pub const MIN_DISTINCT_RELAY_PEERS_DEVNET: usize = 2;
/// Maximum number of signed relay receipts permitted in a single receipt bundle.
pub const MAX_RELAY_RECEIPTS_PER_BUNDLE: usize = 256;
/// Maximum encoded wire size (bytes) of a single [`SignedRelayReceipt::signature`], sized at
/// `36_864 B` (`36 KiB`) so post-lattice `SLH-DSA-256s` (`29,857 B`) receipts deserialize and
/// verify cleanly alongside `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, and `SLH-DSA-128s`
/// (`[E-04]`).
pub const MAX_RELAY_RECEIPT_SIGNATURE_BYTES: usize = 36_864;

/// Returns `true` iff `scheme` is a post-quantum signature scheme permitted to authenticate
/// [`SignedRelayReceipt`] forwarding receipts (`[E-04]`).
#[inline]
pub const fn is_supported_relay_receipt_scheme(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::HybridSchnorr25519MlDsa65
            | SignatureScheme::HybridMlDsa87
            | SignatureScheme::SlhDsa
            | SignatureScheme::SlhDsa256s
    )
}
/// Chain-bound signing domain for individual verified forwarding receipts.
pub const RELAY_RECEIPT_DOMAIN: &str = "XCR.RELAY.RECEIPT.V1";
/// Domain-separated digest tag over all fields of a [`SignedRelayReceipt`].
pub const RELAY_RECEIPT_DIGEST_DOMAIN: &str = "XCR.RELAY.RECEIPT_DIGEST.V1";
/// Domain for canonical root commitment over sorted unique relay receipt digests.
pub const RELAY_RECEIPT_ROOT_DOMAIN: &str = "XCR.RELAY.RECEIPT_ROOT.V1";
/// Domain for canonical relay receipt Merkle leaves.
pub const RELAY_RECEIPT_LEAF_DOMAIN: &str = "XCR.RELAY.RECEIPT_LEAF.V1";
/// Domain for canonical relay receipt Merkle internal nodes.
pub const RELAY_RECEIPT_NODE_DOMAIN: &str = "XCR.RELAY.RECEIPT_NODE.V1";
/// Domain for canonical relay seal context digest committed by `xcr-epoch-kernel`.
pub const RELAY_CONTEXT_DIGEST_DOMAIN: &str = "XCR.RELAY.CONTEXT.V1";
/// Legacy little-endian encoded byte length of [`ForwardingPhi`] prior to `target_ems_ms`.
pub const LEGACY_FORWARDING_PHI_BYTES: usize = 36;
/// Canonical little-endian encoded byte length of [`ForwardingPhi`].
pub const FORWARDING_PHI_BYTES: usize = 44;

/// Sender-motivated traffic classes eligible for verified forwarding receipts.
/// Excludes discovery and peer-exchange chatter so nodes cannot farm relay credit from noise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RelayTrafficKind {
    FastPayment = 1,
    PoolSpend = 2,
    ContractOp = 3,
    SealConsensus = 4,
}

impl RelayTrafficKind {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::FastPayment),
            2 => Some(Self::PoolSpend),
            3 => Some(Self::ContractOp),
            4 => Some(Self::SealConsensus),
            _ => None,
        }
    }
}

/// Cryptographically signed forwarding receipt issued by an eligible PoNC receiver node to the
/// relay node that forwarded a sender-motivated packet during `epoch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRelayReceipt {
    pub chain: ChainDomain,
    pub epoch: EpochId,
    pub relay_node: Address,
    pub receiver_node: Address,
    pub traffic_kind: RelayTrafficKind,
    pub packet_digest: Hash32,
    pub signature: Vec<u8>,
}

impl SignedRelayReceipt {
    /// Chain- and epoch-bound signing message covered by `self.signature`.
    pub fn signing_message(&self) -> Hash32 {
        chain_domain_hash(
            RELAY_RECEIPT_DOMAIN,
            &self.chain,
            &[
                &self.epoch.0.to_le_bytes(),
                self.relay_node.as_bytes(),
                self.receiver_node.as_bytes(),
                &[self.traffic_kind.as_u8()],
                self.packet_digest.as_bytes(),
            ],
        )
    }

    /// Deterministic digest over all receipt fields (including chain and signature), used for
    /// receipt deduplication and [`compute_receipt_root`].
    pub fn receipt_digest(&self) -> Hash32 {
        chain_domain_hash(
            RELAY_RECEIPT_DIGEST_DOMAIN,
            &self.chain,
            &[
                &self.epoch.0.to_le_bytes(),
                self.relay_node.as_bytes(),
                self.receiver_node.as_bytes(),
                &[self.traffic_kind.as_u8()],
                self.packet_digest.as_bytes(),
                &self.signature,
            ],
        )
    }

    /// Constructs and signs a forwarding receipt with any supported post-quantum keypair
    /// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SLH-DSA-128s`, or `SLH-DSA-256s`) (`[E-04]`).
    /// Returns `None` if `receiver_keypair` uses an unsupported scheme or if
    /// `relay_node == receiver_keypair.address()`.
    pub fn sign_with_keypair(
        chain: ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        traffic_kind: RelayTrafficKind,
        packet_digest: Hash32,
        receiver_keypair: &mut Keypair,
    ) -> Option<Self> {
        if !is_supported_relay_receipt_scheme(receiver_keypair.public_key().scheme()) {
            return None;
        }
        let receiver_node = receiver_keypair.address();
        if relay_node == receiver_node {
            return None;
        }
        let mut receipt = Self {
            chain,
            epoch,
            relay_node,
            receiver_node,
            traffic_kind,
            packet_digest,
            signature: Vec::new(),
        };
        let msg = receipt.signing_message();
        let sig_bytes = receiver_keypair.sign(msg.as_bytes()).to_bytes();
        if sig_bytes.is_empty() || sig_bytes.len() > MAX_RELAY_RECEIPT_SIGNATURE_BYTES {
            return None;
        }
        receipt.signature = sig_bytes;
        Some(receipt)
    }

    /// Constructs and signs a forwarding receipt with the receiver's hybrid
    /// (`Schnorr25519 + ML-DSA-65`) keypair. Returns `None` if `receiver_keypair` is not a hybrid
    /// keypair or if `relay_node == receiver_keypair.address()`.
    pub fn sign_with_hybrid(
        chain: ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        traffic_kind: RelayTrafficKind,
        packet_digest: Hash32,
        receiver_keypair: &mut Keypair,
    ) -> Option<Self> {
        if receiver_keypair.public_key().scheme() != SignatureScheme::HybridSchnorr25519MlDsa65 {
            return None;
        }
        Self::sign_with_keypair(
            chain,
            epoch,
            relay_node,
            traffic_kind,
            packet_digest,
            receiver_keypair,
        )
    }

    /// Deterministic hybrid receipt signing using caller-supplied hedge inputs for golden vector
    /// tests. Production callers must use [`Self::sign_with_hybrid`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_hybrid_aux(
        chain: ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        traffic_kind: RelayTrafficKind,
        packet_digest: Hash32,
        receiver_keypair: &Keypair,
        schnorr_aux: &[u8; 32],
        ml_dsa_os_rnd: &[u8; 32],
    ) -> Option<Self> {
        if receiver_keypair.public_key().scheme() != SignatureScheme::HybridSchnorr25519MlDsa65 {
            return None;
        }
        let receiver_node = receiver_keypair.address();
        if relay_node == receiver_node {
            return None;
        }
        let mut receipt = Self {
            chain,
            epoch,
            relay_node,
            receiver_node,
            traffic_kind,
            packet_digest,
            signature: Vec::new(),
        };
        let msg = receipt.signing_message();
        let sig = receiver_keypair.sign_hybrid_with_aux(
            msg.as_bytes(),
            schnorr_aux,
            ml_dsa_os_rnd,
            false,
        )?;
        receipt.signature = sig.to_bytes();
        Some(receipt)
    }

    /// Verifies that this receipt is bound to `(expected_chain, expected_epoch)`, is not a
    /// self-receipt, matches `receiver_bundle`'s canonical hybrid address, and carries a valid
    /// hybrid (`Schnorr25519 + ML-DSA-65`) signature over [`Self::signing_message`].
    #[must_use]
    pub fn verify_with_bundle(
        &self,
        expected_chain: &ChainDomain,
        expected_epoch: EpochId,
        receiver_bundle: &HybridKeyBundle,
    ) -> bool {
        let Some((pk, sig, msg)) =
            self.prepare_verification(expected_chain, expected_epoch, receiver_bundle)
        else {
            return false;
        };
        pk.verify_with_key_bundle(msg.as_bytes(), &sig, receiver_bundle)
    }

    /// Same as [`Self::verify_with_bundle`], reusing a shared [`PreparedKeyCache`] so callers do
    /// not repeatedly expand the receiver's ML-DSA-65 public key.
    #[must_use]
    pub fn verify_with_cache(
        &self,
        expected_chain: &ChainDomain,
        expected_epoch: EpochId,
        receiver_bundle: &HybridKeyBundle,
        cache: &PreparedKeyCache,
    ) -> bool {
        let Some((_pk, sig, msg)) =
            self.prepare_verification(expected_chain, expected_epoch, receiver_bundle)
        else {
            return false;
        };
        verify_hybrid_with_cache(receiver_bundle, msg.as_bytes(), &sig, cache)
    }

    /// Verifies that this receipt is bound to `(expected_chain, expected_epoch)`, is not a
    /// self-receipt, fits within [`MAX_RELAY_RECEIPT_SIGNATURE_BYTES`], matches `receiver_pk`'s
    /// canonical address, and carries a valid post-quantum signature (`HybridSchnorr25519MlDsa65`,
    /// `HybridMlDsa87`, `SLH-DSA-128s`, or `SLH-DSA-256s` `0x07`) over [`Self::signing_message`]
    /// (`[E-04]`).
    #[must_use]
    pub fn verify_with_public_key(
        &self,
        expected_chain: &ChainDomain,
        expected_epoch: EpochId,
        receiver_pk: &PublicKey,
        receiver_bundle: Option<&HybridKeyBundle>,
        receiver_bundle87: Option<&HybridKeyBundle87>,
        cache: Option<&PreparedKeyCache>,
    ) -> bool {
        if &self.chain != expected_chain
            || self.epoch != expected_epoch
            || self.relay_node == self.receiver_node
            || self.signature.is_empty()
            || self.signature.len() > MAX_RELAY_RECEIPT_SIGNATURE_BYTES
            || !is_supported_relay_receipt_scheme(receiver_pk.scheme)
            || receiver_pk.to_address() != self.receiver_node
        {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.signature) else {
            return false;
        };
        let msg = self.signing_message();
        match receiver_pk.scheme {
            SignatureScheme::HybridSchnorr25519MlDsa65 => {
                if !matches!(sig, Signature::Hybrid { .. }) {
                    return false;
                }
                if let Some(bundle) = receiver_bundle {
                    if bundle.commitment() != receiver_pk.merkle_root {
                        return false;
                    }
                    match cache {
                        Some(c) => verify_hybrid_with_cache(bundle, msg.as_bytes(), &sig, c),
                        None => receiver_pk.verify_with_key_bundle(msg.as_bytes(), &sig, bundle),
                    }
                } else {
                    receiver_pk.verify(msg.as_bytes(), &sig)
                }
            }
            SignatureScheme::HybridMlDsa87 => {
                if !matches!(sig, Signature::Hybrid87 { .. }) {
                    return false;
                }
                if let Some(b87) = receiver_bundle87 {
                    receiver_pk.verify_with_key_bundle87(msg.as_bytes(), &sig, b87, cache)
                } else {
                    receiver_pk.verify(msg.as_bytes(), &sig)
                }
            }
            SignatureScheme::SlhDsa | SignatureScheme::SlhDsa256s => {
                matches!(sig, Signature::SlhDsa(_)) && receiver_pk.verify(msg.as_bytes(), &sig)
            }
            SignatureScheme::AccountSchnorr25519
            | SignatureScheme::Ed25519
            | SignatureScheme::WotsPlusMerkle
            | SignatureScheme::HybridMultisig => false,
        }
    }

    fn prepare_verification(
        &self,
        expected_chain: &ChainDomain,
        expected_epoch: EpochId,
        receiver_bundle: &HybridKeyBundle,
    ) -> Option<(PublicKey, Signature, Hash32)> {
        if &self.chain != expected_chain || self.epoch != expected_epoch {
            return None;
        }
        if self.relay_node == self.receiver_node
            || self.signature.is_empty()
            || self.signature.len() > MAX_RELAY_RECEIPT_SIGNATURE_BYTES
        {
            return None;
        }
        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: receiver_bundle.commitment(),
        };
        if pk.to_address() != self.receiver_node {
            return None;
        }
        let sig = Signature::from_bytes(&self.signature)?;
        if !matches!(sig, Signature::Hybrid { .. }) {
            return None;
        }
        let msg = self.signing_message();
        Some((pk, sig, msg))
    }
}

#[inline]
fn receipt_leaf_hash(digest: &Hash32) -> Hash32 {
    domain_hash(RELAY_RECEIPT_LEAF_DOMAIN, &[digest.as_bytes()])
}

#[inline]
fn receipt_node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(
        RELAY_RECEIPT_NODE_DOMAIN,
        &[left.as_bytes(), right.as_bytes()],
    )
}

#[inline]
fn wrap_receipt_root(
    epoch: EpochId,
    relay_node: Address,
    leaf_count: u64,
    merkle: &Hash32,
) -> Hash32 {
    domain_hash(
        RELAY_RECEIPT_ROOT_DOMAIN,
        &[
            &epoch.0.to_le_bytes(),
            relay_node.as_bytes(),
            &leaf_count.to_le_bytes(),
            merkle.as_bytes(),
        ],
    )
}

/// Merkle inclusion proof for a single [`SignedRelayReceipt`] inside a relay's committed
/// [`compute_receipt_root`], enabling committed-subset verification without allowing one
/// unsolicited attacker receipt to invalidate the relay's payout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptInclusionProof {
    pub leaf_index: u64,
    pub leaf_count: u64,
    /// Bottom-to-top sibling hashes as `(sibling_hash, sibling_is_right)`.
    pub siblings: Vec<(Hash32, bool)>,
}

/// Computes the canonical, order-independent Merkle root commitment over the sorted unique
/// [`SignedRelayReceipt::receipt_digest`] values for `(epoch, relay_node)` (promoting odd trailing
/// nodes without duplication). Returns [`Hash32::ZERO`] when `receipts` is empty.
pub fn compute_receipt_root(
    epoch: EpochId,
    relay_node: Address,
    receipts: &[SignedRelayReceipt],
) -> Hash32 {
    if receipts.is_empty() {
        return Hash32::ZERO;
    }
    let unique: BTreeSet<Hash32> = receipts
        .iter()
        .map(SignedRelayReceipt::receipt_digest)
        .collect();
    let leaves: Vec<Hash32> = unique.iter().map(receipt_leaf_hash).collect();
    let merkle = merkle_root_promote(&leaves, receipt_node_hash);
    wrap_receipt_root(epoch, relay_node, unique.len() as u64, &merkle)
}

/// Builds a Merkle inclusion proof for `target_receipt_digest` within `receipts`.
pub fn prove_receipt_inclusion(
    receipts: &[SignedRelayReceipt],
    target_receipt_digest: &Hash32,
) -> Option<ReceiptInclusionProof> {
    if receipts.is_empty() {
        return None;
    }
    let unique: Vec<Hash32> = receipts
        .iter()
        .map(SignedRelayReceipt::receipt_digest)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let target_index = unique.binary_search(target_receipt_digest).ok()?;
    let leaves: Vec<Hash32> = unique.iter().map(receipt_leaf_hash).collect();
    let siblings = merkle_prove_promote(&leaves, target_index, receipt_node_hash)?;
    Some(ReceiptInclusionProof {
        leaf_index: target_index as u64,
        leaf_count: unique.len() as u64,
        siblings,
    })
}

/// Verifies that `receipt` belongs to the committed receipt root `root` for `(epoch, relay_node)`.
#[must_use]
pub fn verify_receipt_inclusion(
    epoch: EpochId,
    relay_node: Address,
    root: &Hash32,
    receipt: &SignedRelayReceipt,
    proof: &ReceiptInclusionProof,
) -> bool {
    if *root == Hash32::ZERO || receipt.epoch != epoch || receipt.relay_node != relay_node {
        return false;
    }
    let leaf = receipt_leaf_hash(&receipt.receipt_digest());
    merkle_verify_promote(
        leaf,
        proof.leaf_index,
        proof.leaf_count,
        &proof.siblings,
        receipt_node_hash,
    )
    .is_some_and(|merkle| &wrap_receipt_root(epoch, relay_node, proof.leaf_count, &merkle) == root)
}

/// Verifies that a **committed subset** of receipts all lie under `root` for `(epoch, relay_node)`
/// without requiring every receipt in a peer's local mempool to match `root`.
#[must_use]
pub fn verify_committed_receipt_subset(
    epoch: EpochId,
    relay_node: Address,
    root: &Hash32,
    subset: &[(SignedRelayReceipt, ReceiptInclusionProof)],
) -> bool {
    if *root == Hash32::ZERO || subset.is_empty() {
        return false;
    }
    subset
        .iter()
        .all(|(receipt, proof)| verify_receipt_inclusion(epoch, relay_node, root, receipt, proof))
}

/// Computes the canonical, order-independent digest over an epoch's relay settlement context
/// `(epoch, unique_receipts_merkle_root, epoch_confirm_ms)` so `xcr-epoch-kernel` can commit
/// `RelaySealContext` into `SealHeader` / `seal_body_digest`.
pub fn compute_relay_context_digest(
    epoch: EpochId,
    receipts: &[SignedRelayReceipt],
    epoch_confirm_ms: u64,
) -> Hash32 {
    let unique: BTreeSet<Hash32> = receipts
        .iter()
        .map(SignedRelayReceipt::receipt_digest)
        .collect();
    let leaves: Vec<Hash32> = unique.iter().map(receipt_leaf_hash).collect();
    let receipts_root = merkle_root_promote(&leaves, receipt_node_hash);
    domain_hash(
        RELAY_CONTEXT_DIGEST_DOMAIN,
        &[
            &epoch.0.to_le_bytes(),
            &(unique.len() as u64).to_le_bytes(),
            receipts_root.as_bytes(),
            &epoch_confirm_ms.to_le_bytes(),
        ],
    )
}

/// Optional verification and deduplication controls for [`score_relay_receipts_with_options`].
#[derive(Default)]
pub struct RelayScoringOptions<'a> {
    /// Previously claimed `packet_digest` values to reject as duplicates across bundles/epochs.
    pub known_packet_digests: Option<&'a BTreeSet<Hash32>>,
    /// When `true`, skips re-verifying hybrid signatures (callers assert receipts were already
    /// cryptographically verified). Chain, epoch, self-receipt, eligibility, and dedup checks are
    /// always enforced.
    pub preverified: bool,
    /// Optional shared [`PreparedKeyCache`] to avoid re-expanding ML-DSA-65 public keys.
    pub key_cache: Option<&'a PreparedKeyCache>,
    /// Optional explicit set of PoNC-backed eligible `relay_node` addresses.
    ///
    /// When `None` (default), `relay_node` must be present in `eligible_cpu_receivers`.
    /// When `Some(set)`, `relay_node` must belong to `set` (e.g. verified `CpuVm` share authors,
    /// current committee members, and `sh.reward` pay-to beneficiaries of verified `CpuVm` shares),
    /// while `receiver_node` is always strictly verified against `eligible_cpu_receivers`.
    pub eligible_relays: Option<&'a BTreeSet<Address>>,
}

/// Verifies and scores signed forwarding receipts for `(chain, epoch)` with strict anti-collusion
/// bounds:
/// 1. **Both** `relay_node` and `receiver_node` must be present in `eligible_cpu_receivers`
///    (eliminates zero-PoW Sybil relay addresses and non-mining receipt signers).
/// 2. Each receipt must pass hybrid signature verification for `(chain, epoch)` (forged, tampered,
///    wrong-epoch, wrong-chain, wrong-bundle, and self-receipts score 0).
/// 3. `packet_digest` is **globally unique across all relays** (first verified claim in canonical
///    `(packet_digest, relay_node, receiver_node, traffic_kind)` order wins; forged receipts cannot
///    poison deduplication).
/// 4. Accepted receipts per `(relay_node, receiver_node)` pair are capped at `pair_cap`.
/// 5. Each qualifying relay must have verified receipts from at least `min_distinct_peers`
///    distinct eligible receivers (strictly enforced).
/// 6. Returns `BTreeMap<Address, u128>` mapping each qualifying relay to its summed capped credit.
pub fn score_relay_receipts(
    chain: &ChainDomain,
    epoch: EpochId,
    receipts: &[SignedRelayReceipt],
    eligible_cpu_receivers: &BTreeMap<Address, HybridKeyBundle>,
    pair_cap: u64,
    min_distinct_peers: usize,
) -> BTreeMap<Address, u128> {
    score_relay_receipts_with_options(
        chain,
        epoch,
        receipts,
        eligible_cpu_receivers,
        pair_cap,
        min_distinct_peers,
        &RelayScoringOptions::default(),
    )
}

/// Same as [`score_relay_receipts`], accepting [`RelayScoringOptions`] for cross-bundle
/// `known_packet_digests` deduplication, `preverified` bypass, and shared [`PreparedKeyCache`].
pub fn score_relay_receipts_with_options(
    chain: &ChainDomain,
    epoch: EpochId,
    receipts: &[SignedRelayReceipt],
    eligible_cpu_receivers: &BTreeMap<Address, HybridKeyBundle>,
    pair_cap: u64,
    min_distinct_peers: usize,
    options: &RelayScoringOptions<'_>,
) -> BTreeMap<Address, u128> {
    let empty_pks = BTreeMap::new();
    let empty_b87 = BTreeMap::new();
    score_relay_receipts_with_keys(
        chain,
        epoch,
        receipts,
        eligible_cpu_receivers,
        &empty_pks,
        &empty_b87,
        pair_cap,
        min_distinct_peers,
        options,
    )
}

/// Anti-cartel policy controls for [`score_relay_receipts_hardened`] (`HIGH-07`).
#[derive(Default)]
pub struct RelayAntiCartelPolicy<'a> {
    /// Optional set of authentic epoch packet digests observed/sealed by the node. When `Some`,
    /// receipts referencing any synthetic or out-of-epoch `packet_digest` are rejected.
    pub valid_packet_digests: Option<&'a BTreeSet<Hash32>>,
    /// Optional mapping from worker/author `Address` to canonical payout beneficiary `Address`
    /// (for example `share.reward.unwrap_or(share.author)`). Prevents `author -> reward`
    /// self-receipts and shared-beneficiary Sybil splitting across `√`-credit pools.
    pub beneficiary_of: Option<&'a BTreeMap<Address, Address>>,
    /// Maximum total verified receipts credited from any single canonical receiver across all
    /// relays in one epoch. Defaults to `pair_cap.saturating_mul(MAX_RELAY_ISSUED_PER_RECEIVER_MULTIPLIER)`.
    pub max_issued_per_receiver: Option<u64>,
    /// Maximum combined verified receipts credited across BOTH directions of an undirected pair
    /// `{A, B}` (`A -> B` plus `B -> A`). Defaults to `pair_cap`, stopping reciprocal cross-signing
    /// pairs from doubling credit.
    pub max_mutual_pair_credit: Option<u64>,
}

/// Suite-agile version of [`score_relay_receipts_with_options`] supporting
/// `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SLH-DSA-128s`, and post-lattice `SLH-DSA-256s`
/// (`0x07`, `29,857 B`) receiver keys (`[E-04]`), with default anti-cartel bounds (`HIGH-07`).
#[allow(clippy::too_many_arguments)]
pub fn score_relay_receipts_with_keys(
    chain: &ChainDomain,
    epoch: EpochId,
    receipts: &[SignedRelayReceipt],
    eligible_cpu_receivers: &BTreeMap<Address, HybridKeyBundle>,
    eligible_receiver_pks: &BTreeMap<Address, PublicKey>,
    eligible_receiver_bundles87: &BTreeMap<Address, HybridKeyBundle87>,
    pair_cap: u64,
    min_distinct_peers: usize,
    options: &RelayScoringOptions<'_>,
) -> BTreeMap<Address, u128> {
    score_relay_receipts_hardened(
        chain,
        epoch,
        receipts,
        eligible_cpu_receivers,
        eligible_receiver_pks,
        eligible_receiver_bundles87,
        pair_cap,
        min_distinct_peers,
        options,
        &RelayAntiCartelPolicy::default(),
    )
}

/// Anti-cartel hardened relay receipt scoring (`HIGH-07`):
/// - Rejects `packet_digest == Hash32::ZERO` and (when `policy.valid_packet_digests` is `Some`)
///   any packet digest not observed in the authentic epoch packet set.
/// - Canonicalizes relay & receiver identities via `policy.beneficiary_of`, rejecting self-receipts
///   including `author -> reward` and shared-beneficiary aliases.
/// - Enforces global `packet_digest` uniqueness per epoch.
/// - Enforces directed `(relay, receiver) <= pair_cap` AND undirected mutual `{A, B} <= max_mutual`
///   caps so reciprocal cross-signing pairs cannot double credit.
/// - Enforces a per-receiver issuance budget (`max_issued_per_receiver`, defaulting to
///   `4 * pair_cap`), strictly bounding any `M`-node cartel's summed `√`-credit to `O(M)`.
#[allow(clippy::too_many_arguments)]
pub fn score_relay_receipts_hardened(
    chain: &ChainDomain,
    epoch: EpochId,
    receipts: &[SignedRelayReceipt],
    eligible_cpu_receivers: &BTreeMap<Address, HybridKeyBundle>,
    eligible_receiver_pks: &BTreeMap<Address, PublicKey>,
    eligible_receiver_bundles87: &BTreeMap<Address, HybridKeyBundle87>,
    pair_cap: u64,
    min_distinct_peers: usize,
    options: &RelayScoringOptions<'_>,
    policy: &RelayAntiCartelPolicy<'_>,
) -> BTreeMap<Address, u128> {
    if pair_cap == 0
        || receipts.is_empty()
        || (eligible_cpu_receivers.is_empty() && eligible_receiver_pks.is_empty())
    {
        return BTreeMap::new();
    }

    let max_issued = policy
        .max_issued_per_receiver
        .unwrap_or_else(|| pair_cap.saturating_mul(MAX_RELAY_ISSUED_PER_RECEIVER_MULTIPLIER));
    let max_mutual = policy.max_mutual_pair_credit.unwrap_or(pair_cap);
    if max_issued == 0 || max_mutual == 0 {
        return BTreeMap::new();
    }

    let mut order: Vec<usize> = (0..receipts.len()).collect();
    order.sort_by(|&a, &b| {
        let ra = &receipts[a];
        let rb = &receipts[b];
        ra.packet_digest
            .cmp(&rb.packet_digest)
            .then_with(|| ra.relay_node.cmp(&rb.relay_node))
            .then_with(|| ra.receiver_node.cmp(&rb.receiver_node))
            .then_with(|| ra.traffic_kind.cmp(&rb.traffic_kind))
            .then_with(|| a.cmp(&b))
    });

    let cache_cap = eligible_cpu_receivers
        .len()
        .saturating_add(eligible_receiver_pks.len())
        .max(16);
    let owned_cache = (!options.preverified && options.key_cache.is_none())
        .then(|| PreparedKeyCache::with_capacity(cache_cap));
    let active_cache = options.key_cache.or(owned_cache.as_ref());

    let mut seen_packets: BTreeSet<Hash32> = BTreeSet::new();
    let mut pair_counts: BTreeMap<(Address, Address), u64> = BTreeMap::new();
    let mut mutual_pair_counts: BTreeMap<(Address, Address), u64> = BTreeMap::new();
    let mut receiver_issued: BTreeMap<Address, u64> = BTreeMap::new();

    for idx in order {
        let receipt = &receipts[idx];
        if &receipt.chain != chain
            || receipt.epoch != epoch
            || receipt.relay_node == receipt.receiver_node
            || receipt.packet_digest == Hash32::ZERO
            || receipt.signature.len() > MAX_RELAY_RECEIPT_SIGNATURE_BYTES
        {
            continue;
        }
        if policy
            .valid_packet_digests
            .is_some_and(|valid| !valid.contains(&receipt.packet_digest))
        {
            continue;
        }
        let relay_owner = policy
            .beneficiary_of
            .and_then(|map| map.get(&receipt.relay_node).copied())
            .unwrap_or(receipt.relay_node);
        let receiver_owner = policy
            .beneficiary_of
            .and_then(|map| map.get(&receipt.receiver_node).copied())
            .unwrap_or(receipt.receiver_node);
        if relay_owner == receiver_owner {
            continue;
        }
        // Require BOTH relay_node and receiver_node to be PoNC-backed eligible workers
        // (eliminates zero-PoW Sybil relay addresses and non-mining receipt signers).
        let relay_eligible = match options.eligible_relays {
            Some(set) => set.contains(&receipt.relay_node),
            None => {
                eligible_cpu_receivers.contains_key(&receipt.relay_node)
                    || eligible_receiver_pks.contains_key(&receipt.relay_node)
            }
        };
        if !relay_eligible {
            continue;
        }
        let receiver_bundle = eligible_cpu_receivers.get(&receipt.receiver_node);
        let receiver_pk = eligible_receiver_pks.get(&receipt.receiver_node);
        if receiver_bundle.is_none() && receiver_pk.is_none() {
            continue;
        }
        let pair_key = (relay_owner, receiver_owner);
        let current_pair_count = pair_counts.get(&pair_key).copied().unwrap_or(0);
        if current_pair_count >= pair_cap {
            continue;
        }
        let unordered_pair = if relay_owner <= receiver_owner {
            (relay_owner, receiver_owner)
        } else {
            (receiver_owner, relay_owner)
        };
        let current_mutual_count = mutual_pair_counts
            .get(&unordered_pair)
            .copied()
            .unwrap_or(0);
        if current_mutual_count >= max_mutual {
            continue;
        }
        let current_issued = receiver_issued.get(&receiver_owner).copied().unwrap_or(0);
        if current_issued >= max_issued {
            continue;
        }
        if options
            .known_packet_digests
            .is_some_and(|known| known.contains(&receipt.packet_digest))
            || seen_packets.contains(&receipt.packet_digest)
        {
            continue;
        }
        if !options.preverified {
            let valid = if let Some(pk) = receiver_pk {
                let b87 = eligible_receiver_bundles87.get(&receipt.receiver_node);
                receipt.verify_with_public_key(chain, epoch, pk, receiver_bundle, b87, active_cache)
            } else if let Some(bundle) = receiver_bundle {
                match active_cache {
                    Some(cache) => receipt.verify_with_cache(chain, epoch, bundle, cache),
                    None => receipt.verify_with_bundle(chain, epoch, bundle),
                }
            } else {
                false
            };
            if !valid {
                continue;
            }
        }
        seen_packets.insert(receipt.packet_digest);
        pair_counts.insert(pair_key, current_pair_count + 1);
        mutual_pair_counts.insert(unordered_pair, current_mutual_count + 1);
        receiver_issued.insert(receiver_owner, current_issued + 1);
    }

    let mut relay_totals: BTreeMap<Address, (usize, u128)> = BTreeMap::new();
    for ((relay_owner, _receiver_owner), count) in pair_counts {
        if count == 0 {
            continue;
        }
        let entry = relay_totals.entry(relay_owner).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(u128::from(count));
    }

    relay_totals
        .into_iter()
        .filter_map(|(relay_owner, (distinct_peers, total_credit))| {
            (distinct_peers >= min_distinct_peers && total_credit > 0)
                .then_some((relay_owner, total_credit))
        })
        .collect()
}

/// Long-horizon sims of this formula are green (see tests in this module). Required by
/// [`edge_relay_accepted`]. Do not set false to “disable” EdgeRelay — use [`EDGE_RELAY_ACTIVATED`].
pub const FORWARDING_PAY_SIMS_GREEN: bool = true;

/// Activation latch for EdgeRelay forwarding rewards. Enabled so `ProtocolRules::edge_relay_rewards`
/// is the authoritative per-network activation switch (active at genesis on Mainnet, opt-in on
/// TestnetBeta/LocalDevnet).
pub const EDGE_RELAY_ACTIVATED: bool = true;

/// Whether any network may accept an `EdgeRelay` share. Both the sims-green pin and the
/// activation latch must be true.
pub const fn edge_relay_accepted() -> bool {
    EDGE_RELAY_ACTIVATED && FORWARDING_PAY_SIMS_GREEN
}

/// Share-DAG refusal for EdgeRelay while the activation gate is closed. Call sites use this
/// instead of a bare `EdgeRelayDisabled` so flipping [`EDGE_RELAY_ACTIVATED`] without green sims
/// cannot open an accept path.
pub fn refuse_edge_relay() -> Result<(), crate::ShareError> {
    const {
        assert!(
            FORWARDING_PAY_SIMS_GREEN,
            "EdgeRelay activation requires green forwarding-pay sims"
        );
    }
    let _ = edge_relay_accepted();
    Err(crate::ShareError::EdgeRelayDisabled)
}

/// Integer square root of `n` (`⌊√n⌋`), for √-credit weighting inside the forwarding pool (`MD-05`).
pub const fn isqrt_u128(n: u128) -> u64 {
    if n == 0 {
        return 0;
    }
    if n < 4 {
        return 1;
    }
    // Initial upper bound `1 << ceil(bit_len / 2)` guarantees strict monotonic Newton convergence
    // to exact `floor(sqrt(n))` for every `n in 4..=u128::MAX` without overflow.
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x0 = if shift >= 64 {
        1u128 << 64
    } else {
        1u128 << shift
    };
    loop {
        let x1 = (x0 + n / x0) >> 1;
        if x1 >= x0 {
            return x0 as u64;
        }
        x0 = x1;
    }
}

/// √-credit weight of one node's verified forwarding credit for the epoch.
pub const fn forwarding_weight(credit: u128) -> u64 {
    isqrt_u128(credit)
}

/// Splits `total_bits` rewards into `(forwarding_pool, work_pool)` at `phi_bps` without `u128`
/// overflow. Forwarding takes `⌊total · φ / 10_000⌋`; work takes the remainder (conserves bits).
pub const fn split_reward_pools(total_bits: u128, phi_bps: u16) -> (u128, u128) {
    let phi = if phi_bps > PHI_HARD_CAP_BPS {
        PHI_HARD_CAP_BPS as u128
    } else {
        phi_bps as u128
    };
    let forwarding = (total_bits / 10_000) * phi + ((total_bits % 10_000) * phi) / 10_000;
    (forwarding, total_bits.saturating_sub(forwarding))
}

/// Divides `pool_bits` across nodes by √ credit using overflow-safe integer division. Returns one
/// payout per credit entry; leftover bits from floor division are routed to the Security Endurance
/// Pool by settlement callers.
pub fn split_forwarding_pool(pool_bits: u128, credits: &[u128]) -> Vec<u128> {
    if pool_bits == 0 || credits.is_empty() {
        return vec![0; credits.len()];
    }
    let weights: Vec<u64> = credits.iter().map(|&c| forwarding_weight(c)).collect();
    let total_w: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if total_w == 0 {
        return vec![0; credits.len()];
    }
    weights
        .iter()
        .map(|&w| mul_div_floor_u128(pool_bits, w as u128, total_w))
        .collect()
}

/// Thermostat state carried across seals once EdgeRelay is active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardingPhi {
    pub phi_bps: u16,
    pub floor_bps: u16,
    pub ceiling_bps: u16,
    /// Self-adjusting confirmation-time target (milliseconds), derived as `floor(target_ems_ms / Y)`.
    pub target_ms: u64,
    /// Trailing-year exponential moving sum of confirmation times (`ms * TARGET_WINDOW_EPOCHS`),
    /// eliminating integer floor-division collapse in [`Self::observe_epoch`].
    pub target_ems_ms: u64,
    pub epochs_at_floor: u64,
    pub epochs_at_ceiling: u64,
    /// Epochs observed inside the current day (`0..EPOCHS_PER_DAY`).
    pub day_epochs: u16,
    pub day_slow: u16,
    pub day_fast: u16,
}

impl ForwardingPhi {
    /// Genesis thermostat (before any EdgeRelay seal).
    pub const fn genesis() -> Self {
        Self {
            phi_bps: PHI_GENESIS_BPS,
            floor_bps: PHI_FLOOR_GENESIS_BPS,
            ceiling_bps: PHI_CEILING_GENESIS_BPS,
            target_ms: TARGET_GENESIS_MS,
            target_ems_ms: TARGET_GENESIS_MS * TARGET_WINDOW_EPOCHS,
            epochs_at_floor: 0,
            epochs_at_ceiling: 0,
            day_epochs: 0,
            day_slow: 0,
            day_fast: 0,
        }
    }

    /// Encodes every thermostat state field losslessly in canonical little-endian byte order
    /// ([`FORWARDING_PHI_BYTES`] = 44 bytes) for durable WAL persistence (`SetForwardingPhi`).
    pub const fn to_bytes(&self) -> [u8; FORWARDING_PHI_BYTES] {
        let mut out = [0u8; FORWARDING_PHI_BYTES];
        let p = self.phi_bps.to_le_bytes();
        let fl = self.floor_bps.to_le_bytes();
        let ce = self.ceiling_bps.to_le_bytes();
        let t = self.target_ms.to_le_bytes();
        let ef = self.epochs_at_floor.to_le_bytes();
        let ec = self.epochs_at_ceiling.to_le_bytes();
        let de = self.day_epochs.to_le_bytes();
        let ds = self.day_slow.to_le_bytes();
        let df = self.day_fast.to_le_bytes();
        let ems = self.target_ems_ms.to_le_bytes();
        out[0] = p[0];
        out[1] = p[1];
        out[2] = fl[0];
        out[3] = fl[1];
        out[4] = ce[0];
        out[5] = ce[1];
        out[6] = t[0];
        out[7] = t[1];
        out[8] = t[2];
        out[9] = t[3];
        out[10] = t[4];
        out[11] = t[5];
        out[12] = t[6];
        out[13] = t[7];
        out[14] = ef[0];
        out[15] = ef[1];
        out[16] = ef[2];
        out[17] = ef[3];
        out[18] = ef[4];
        out[19] = ef[5];
        out[20] = ef[6];
        out[21] = ef[7];
        out[22] = ec[0];
        out[23] = ec[1];
        out[24] = ec[2];
        out[25] = ec[3];
        out[26] = ec[4];
        out[27] = ec[5];
        out[28] = ec[6];
        out[29] = ec[7];
        out[30] = de[0];
        out[31] = de[1];
        out[32] = ds[0];
        out[33] = ds[1];
        out[34] = df[0];
        out[35] = df[1];
        out[36] = ems[0];
        out[37] = ems[1];
        out[38] = ems[2];
        out[39] = ems[3];
        out[40] = ems[4];
        out[41] = ems[5];
        out[42] = ems[6];
        out[43] = ems[7];
        out
    }

    /// Decodes a [`ForwardingPhi`] from its canonical [`FORWARDING_PHI_BYTES`]-byte little-endian
    /// encoding (losslessly), or from the [`LEGACY_FORWARDING_PHI_BYTES`]-byte (36-byte) encoding
    /// (reconstructing `target_ems_ms = target_ms.clamp(1, TARGET_MAX_MS) * TARGET_WINDOW_EPOCHS`).
    /// Returns `None` for any other byte length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FORWARDING_PHI_BYTES && bytes.len() != LEGACY_FORWARDING_PHI_BYTES {
            return None;
        }
        let target_ms = u64::from_le_bytes(bytes[6..14].try_into().ok()?);
        let target_ems_ms = if bytes.len() == FORWARDING_PHI_BYTES {
            u64::from_le_bytes(bytes[36..44].try_into().ok()?)
        } else {
            target_ms
                .clamp(1, TARGET_MAX_MS)
                .saturating_mul(TARGET_WINDOW_EPOCHS)
        };
        Some(Self {
            phi_bps: u16::from_le_bytes([bytes[0], bytes[1]]),
            floor_bps: u16::from_le_bytes([bytes[2], bytes[3]]),
            ceiling_bps: u16::from_le_bytes([bytes[4], bytes[5]]),
            target_ms,
            target_ems_ms,
            epochs_at_floor: u64::from_le_bytes(bytes[14..22].try_into().ok()?),
            epochs_at_ceiling: u64::from_le_bytes(bytes[22..30].try_into().ok()?),
            day_epochs: u16::from_le_bytes([bytes[30], bytes[31]]),
            day_slow: u16::from_le_bytes([bytes[32], bytes[33]]),
            day_fast: u16::from_le_bytes([bytes[34], bytes[35]]),
        })
    }

    /// Clamps φ into `[floor, min(ceiling, hard cap)]` and keeps floor/ceiling ordered.
    pub const fn sanitize(mut self) -> Self {
        if self.floor_bps < PHI_FLOOR_MIN_BPS {
            self.floor_bps = PHI_FLOOR_MIN_BPS;
        }
        if self.ceiling_bps > PHI_HARD_CAP_BPS {
            self.ceiling_bps = PHI_HARD_CAP_BPS;
        }
        if self.ceiling_bps < self.floor_bps {
            self.ceiling_bps = self.floor_bps;
        }
        if self.phi_bps < self.floor_bps {
            self.phi_bps = self.floor_bps;
        }
        if self.phi_bps > self.ceiling_bps {
            self.phi_bps = self.ceiling_bps;
        }
        if self.phi_bps > PHI_HARD_CAP_BPS {
            self.phi_bps = PHI_HARD_CAP_BPS;
        }
        let min_ems = TARGET_WINDOW_EPOCHS;
        let max_ems = TARGET_MAX_MS * TARGET_WINDOW_EPOCHS;
        if self.target_ems_ms < min_ems {
            self.target_ems_ms = min_ems;
        }
        if self.target_ems_ms > max_ems {
            self.target_ems_ms = max_ems;
        }
        let derived = self.target_ems_ms / TARGET_WINDOW_EPOCHS;
        self.target_ms = if derived < 1 { 1 } else { derived };
        self
    }

    /// One epoch of confirmation time (ms). Classifies slow/fast against the target before the
    /// EMS update, then folds the sample into the trailing target. Once per day, steps φ by at
    /// most 1% of its value. Floor/ceiling self-adjust after a long sit on a bound.
    pub fn observe_epoch(&mut self, confirm_ms: u64) {
        *self = self.sanitize();
        let sample = confirm_ms.max(1);
        let target = self.target_ms.max(1);
        let hi = target.saturating_add(target.saturating_mul(CONFIRM_DEADBAND_PPT) / 1_000);
        let lo = target.saturating_sub(target.saturating_mul(CONFIRM_DEADBAND_PPT) / 1_000);
        if sample > hi {
            self.day_slow = self.day_slow.saturating_add(1);
        } else if sample < lo {
            self.day_fast = self.day_fast.saturating_add(1);
        }
        self.day_epochs = self.day_epochs.saturating_add(1);

        // Trailing-year exponential moving sum: ems' = clamp(ems - ⌊ems / Y⌋ + sample, Y, Y * MAX),
        // deriving target_ms = max(1, ⌊ems' / Y⌋) so integer floor division never stalls or collapses.
        let min_ems = u128::from(TARGET_WINDOW_EPOCHS);
        let max_ems = u128::from(TARGET_MAX_MS) * min_ems;
        let cur_ems = u128::from(self.target_ems_ms);
        let next_ems =
            (cur_ems - cur_ems / min_ems + u128::from(sample)).clamp(min_ems, max_ems) as u64;
        self.target_ems_ms = next_ems;
        self.target_ms = (next_ems / TARGET_WINDOW_EPOCHS).max(1);

        if u64::from(self.day_epochs) >= EPOCHS_PER_DAY {
            self.apply_day_step();
            self.day_epochs = 0;
            self.day_slow = 0;
            self.day_fast = 0;
        }

        if self.phi_bps >= self.ceiling_bps {
            self.epochs_at_ceiling = self.epochs_at_ceiling.saturating_add(1);
            self.epochs_at_floor = 0;
        } else if self.phi_bps <= self.floor_bps {
            self.epochs_at_floor = self.epochs_at_floor.saturating_add(1);
            self.epochs_at_ceiling = 0;
        } else {
            self.epochs_at_floor = 0;
            self.epochs_at_ceiling = 0;
        }

        if self.epochs_at_ceiling >= BOUND_ADJUST_WINDOW_EPOCHS {
            self.ceiling_bps = self
                .ceiling_bps
                .saturating_add(BOUND_STEP_BPS)
                .min(PHI_HARD_CAP_BPS);
            self.epochs_at_ceiling = 0;
        }
        if self.epochs_at_floor >= BOUND_ADJUST_WINDOW_EPOCHS {
            self.floor_bps = self
                .floor_bps
                .saturating_sub(BOUND_STEP_BPS)
                .max(PHI_FLOOR_MIN_BPS);
            if self.floor_bps > self.ceiling_bps {
                self.floor_bps = self.ceiling_bps;
            }
            self.epochs_at_floor = 0;
        }
        *self = self.sanitize();
    }

    fn apply_day_step(&mut self) {
        let step = (u32::from(self.phi_bps) / 100).max(1) as u16;
        if self.day_slow > self.day_fast {
            self.phi_bps = self.phi_bps.saturating_add(step).min(self.ceiling_bps);
        } else if self.day_fast > self.day_slow {
            self.phi_bps = self.phi_bps.saturating_sub(step).max(self.floor_bps);
        }
    }

    /// One Mainnet day of identical confirm samples: iterates [`Self::observe_epoch`] exactly
    /// `EPOCHS_PER_DAY` times so simulations and live per-epoch code are bit-for-bit identical and
    /// can never drift.
    pub fn observe_day(&mut self, confirm_ms: u64) {
        for _ in 0..EPOCHS_PER_DAY {
            self.observe_epoch(confirm_ms);
        }
    }
}

/// Why [`relay_reward_if_activated`] paid nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayPayError {
    /// The claimed receipt is not the verified receipt, or the receipt root is zero.
    ForgedReceipt,
}

/// Relay reward for one epoch when `activated` is passed in explicitly.
///
/// Returns zero when `activated` is false. When `activated` is true, returns the forwarding
/// share of `total_reward_bits` at `phi_bps`, clamped to the 50% hard cap, or
/// [`RelayPayError::ForgedReceipt`] when the claimed receipt does not match.
/// [`EDGE_RELAY_ACTIVATED`] is not read and is not changed. The node does not call this.
pub fn relay_reward_if_activated(
    activated: bool,
    total_reward_bits: u128,
    phi_bps: u16,
    verified_receipt_root: &xcr_primitives::Hash32,
    claimed_receipt_root: &xcr_primitives::Hash32,
) -> Result<u128, RelayPayError> {
    if !activated {
        return Ok(0);
    }
    if claimed_receipt_root != verified_receipt_root
        || *verified_receipt_root == xcr_primitives::Hash32::ZERO
    {
        return Err(RelayPayError::ForgedReceipt);
    }
    let (forwarding, _) = split_reward_pools(total_reward_bits, phi_bps);
    let half = total_reward_bits / 2;
    Ok(forwarding.min(half))
}

/// Compact pin vector for a formula state (release probes / output pins).
pub fn pin_state(phi: &ForwardingPhi) -> (u16, u16, u16, u64) {
    (phi.phi_bps, phi.floor_bps, phi.ceiling_bps, phi.target_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_reward_pays_at_most_half_when_activated_and_rejects_a_forged_receipt() {
        const {
            assert!(EDGE_RELAY_ACTIVATED);
        }
        let receipt = xcr_primitives::Hash32::from_bytes([0xab; 32]);
        let forged = xcr_primitives::Hash32::from_bytes([0xcd; 32]);
        assert_eq!(
            relay_reward_if_activated(false, 1_000_000, PHI_HARD_CAP_BPS, &receipt, &receipt),
            Ok(0)
        );
        assert_eq!(
            relay_reward_if_activated(false, 1_000_000, PHI_HARD_CAP_BPS, &receipt, &forged),
            Ok(0)
        );
        let paid =
            relay_reward_if_activated(true, 1_000_000, u16::MAX, &receipt, &receipt).unwrap();
        assert_eq!(paid, 500_000);
        assert!(paid * 2 <= 1_000_000);
        assert_eq!(
            relay_reward_if_activated(true, 1_000_000, PHI_GENESIS_BPS, &receipt, &forged),
            Err(RelayPayError::ForgedReceipt)
        );
        assert_eq!(
            relay_reward_if_activated(
                true,
                1_000_000,
                PHI_GENESIS_BPS,
                &xcr_primitives::Hash32::ZERO,
                &xcr_primitives::Hash32::ZERO
            ),
            Err(RelayPayError::ForgedReceipt)
        );
        const {
            assert!(EDGE_RELAY_ACTIVATED);
            assert!(FORWARDING_PAY_SIMS_GREEN);
        }
    }

    #[test]
    fn edge_relay_activation_gate_is_open_with_green_sims() {
        const {
            assert!(
                FORWARDING_PAY_SIMS_GREEN,
                "sims must be green in this commit"
            );
            assert!(EDGE_RELAY_ACTIVATED);
        }
        assert!(edge_relay_accepted());
    }

    #[test]
    fn phi_never_exceeds_half_and_reward_split_conserves() {
        for phi in [0u16, 1, 100, 500, 2_000, 5_000, 5_001, u16::MAX] {
            let (fwd, work) = split_reward_pools(1_000_000, phi);
            assert_eq!(fwd + work, 1_000_000);
            assert!(fwd * 2 <= 1_000_000, "φ={phi} took more than half");
        }
        let (fwd, work) = split_reward_pools(7, PHI_HARD_CAP_BPS);
        assert_eq!((fwd, work), (3, 4));
    }

    #[test]
    fn sqrt_credit_weights_are_pinned() {
        assert_eq!(forwarding_weight(0), 0);
        assert_eq!(forwarding_weight(1), 1);
        assert_eq!(forwarding_weight(100), 10);
        assert_eq!(forwarding_weight(10_000), 100);
        // 100× credit ⇒ 10× weight (diminishing returns).
        let pays = split_forwarding_pool(1_000, &[100, 10_000]);
        assert_eq!(pays, vec![90, 909]); // 10/(10+100)*1000, 100/(10+100)*1000
        assert_eq!(pays[0] + pays[1], 999); // 1 bit leftover from floor division
    }

    #[test]
    fn genesis_and_sanitize_pins() {
        let g = ForwardingPhi::genesis();
        assert_eq!(
            pin_state(&g),
            (
                PHI_GENESIS_BPS,
                PHI_FLOOR_GENESIS_BPS,
                PHI_CEILING_GENESIS_BPS,
                TARGET_GENESIS_MS
            )
        );
        let wild = ForwardingPhi {
            phi_bps: 9_000,
            floor_bps: 0,
            ceiling_bps: 9_000,
            target_ms: 1,
            target_ems_ms: 0,
            epochs_at_floor: 0,
            epochs_at_ceiling: 0,
            day_epochs: 0,
            day_slow: 0,
            day_fast: 0,
        }
        .sanitize();
        assert_eq!(wild.floor_bps, PHI_FLOOR_MIN_BPS);
        assert_eq!(wild.ceiling_bps, PHI_HARD_CAP_BPS);
        assert_eq!(wild.phi_bps, PHI_HARD_CAP_BPS);
        assert_eq!(wild.target_ems_ms, TARGET_WINDOW_EPOCHS);
        assert_eq!(wild.target_ms, 1);
    }

    /// Fixed confirm sequence → bit-exact φ / floor / ceiling / target pins.
    #[test]
    fn thermostat_output_pins_for_fixed_sequences() {
        let mut phi = ForwardingPhi::genesis();
        // One quiet day at the target: no step.
        for _ in 0..EPOCHS_PER_DAY {
            phi.observe_epoch(TARGET_GENESIS_MS);
        }
        assert_eq!(
            pin_state(&phi),
            (500, 100, 2_000, TARGET_GENESIS_MS),
            "quiet day at target must leave genesis φ"
        );
        // EMS avoids floor-division collapse when observing `target - 1` or `target + 1`.
        let mut drift_probe = ForwardingPhi::genesis();
        for _ in 0..10 {
            drift_probe.observe_epoch(TARGET_GENESIS_MS + 1);
        }
        assert_eq!(
            drift_probe.target_ems_ms,
            TARGET_GENESIS_MS * TARGET_WINDOW_EPOCHS + 10
        );
        assert_eq!(drift_probe.target_ms, TARGET_GENESIS_MS);

        // One slow day (confirm ≫ target): φ rises by 1% of itself (step = 5).
        for _ in 0..EPOCHS_PER_DAY {
            phi.observe_epoch(TARGET_GENESIS_MS.saturating_mul(4));
        }
        assert_eq!(phi.phi_bps, 505);

        // One fast day: φ falls by max(1, ⌊505/100⌋) = 5.
        for _ in 0..EPOCHS_PER_DAY {
            phi.observe_epoch(1);
        }
        assert_eq!(phi.phi_bps, 500);
    }

    /// Deliberate slow-to-raise-φ attack (always 4× the live target) cannot push φ past ½.
    /// Ceiling self-adjusts upward; after enough bound windows φ pins at the hard cap.
    #[test]
    fn slow_raise_attack_cannot_breach_half() {
        let mut phi = ForwardingPhi::genesis();
        // ~40 years: climb to ceiling, then raise the ceiling to the hard cap (~25y of
        // bound windows from 20% → 50%, plus climb time).
        for _ in 0..(365 * 40) {
            let slow = phi
                .target_ms
                .saturating_mul(4)
                .max(phi.target_ms.saturating_add(1));
            phi.observe_day(slow);
            assert!(phi.phi_bps <= PHI_HARD_CAP_BPS);
            assert!(phi.ceiling_bps <= PHI_HARD_CAP_BPS);
            assert!(phi.floor_bps >= PHI_FLOOR_MIN_BPS);
            assert!(phi.phi_bps >= phi.floor_bps && phi.phi_bps <= phi.ceiling_bps);
        }
        assert_eq!(phi.ceiling_bps, PHI_HARD_CAP_BPS);
        assert_eq!(phi.phi_bps, PHI_HARD_CAP_BPS);
    }

    /// 1,000-year sims: steady, collapse (fast confirms), growth (always-slow), oscillating attack.
    #[test]
    fn thousand_year_forwarding_sims_stay_inside_bounds() {
        const YEARS: u64 = 1_000;
        enum Scenario {
            Steady,
            CollapseFast,
            GrowthSlow,
            Oscillating,
        }
        for scenario in [
            Scenario::Steady,
            Scenario::CollapseFast,
            Scenario::GrowthSlow,
            Scenario::Oscillating,
        ] {
            let name = match scenario {
                Scenario::Steady => "steady",
                Scenario::CollapseFast => "collapse_fast",
                Scenario::GrowthSlow => "growth_slow",
                Scenario::Oscillating => "oscillating_attack",
            };
            let mut phi = ForwardingPhi::genesis();
            let mut max_phi = phi.phi_bps;
            for day in 0..(YEARS * 365) {
                let ms = match scenario {
                    Scenario::Steady => TARGET_GENESIS_MS,
                    Scenario::CollapseFast => 50,
                    Scenario::GrowthSlow => phi
                        .target_ms
                        .saturating_mul(3)
                        .max(phi.target_ms.saturating_add(1)),
                    Scenario::Oscillating => {
                        if day % 2 == 0 {
                            phi.target_ms
                                .saturating_mul(10)
                                .max(phi.target_ms.saturating_add(1))
                        } else {
                            1
                        }
                    }
                };
                phi.observe_day(ms);
                max_phi = max_phi.max(phi.phi_bps);
                assert!(
                    phi.phi_bps <= PHI_HARD_CAP_BPS,
                    "{name}: φ={} > ½ at day {day}",
                    phi.phi_bps
                );
                assert!(phi.floor_bps >= PHI_FLOOR_MIN_BPS);
                assert!(phi.ceiling_bps <= PHI_HARD_CAP_BPS);
                assert!(phi.phi_bps >= phi.floor_bps && phi.phi_bps <= phi.ceiling_bps);
            }
            assert!(
                max_phi <= PHI_HARD_CAP_BPS,
                "{name}: max φ {max_phi} breached hard cap"
            );
            match scenario {
                Scenario::CollapseFast => {
                    // Because `observe_day` now iterates `observe_epoch` bit-for-bit, integer
                    // floor division on `target_ms` adapts from `1_000 ms` down to `50 ms` within
                    // day 1, so `phi_bps` steps strictly below genesis (`500 -> 495`) and then
                    // settles inside the deadband while remaining inside `[floor, ceiling]`.
                    assert!(phi.phi_bps < PHI_GENESIS_BPS, "{name}");
                }
                Scenario::GrowthSlow => {
                    assert_eq!(phi.ceiling_bps, PHI_HARD_CAP_BPS, "{name} ceiling");
                    assert_eq!(phi.phi_bps, PHI_HARD_CAP_BPS, "{name} phi");
                }
                _ => {}
            }
        }
    }

    fn test_chain(tag: &'static str, genesis_byte: u8) -> ChainDomain {
        ChainDomain::new(tag, Hash32([genesis_byte; 32]))
    }

    fn hybrid_keypair(seed_byte: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed_byte; 32])
    }

    fn pkt(tag: u8, idx: u64) -> Hash32 {
        domain_hash("TEST.RELAY.PKT", &[&[tag], &idx.to_le_bytes()])
    }

    #[test]
    fn relay_traffic_kind_round_trips_and_rejects_unknown_tags() {
        let kinds = [
            (1u8, RelayTrafficKind::FastPayment),
            (2u8, RelayTrafficKind::PoolSpend),
            (3u8, RelayTrafficKind::ContractOp),
            (4u8, RelayTrafficKind::SealConsensus),
        ];
        for (raw, kind) in kinds {
            assert_eq!(kind.as_u8(), raw);
            assert_eq!(RelayTrafficKind::from_u8(raw), Some(kind));
        }
        for invalid in [0u8, 5, 6, 128, u8::MAX] {
            assert_eq!(RelayTrafficKind::from_u8(invalid), None);
        }
    }

    #[test]
    fn signed_relay_receipt_rejects_forged_tampered_self_wrong_epoch_wrong_chain_and_non_hybrid() {
        let chain = test_chain("xcr-test-relay", 0x11);
        let wrong_chain_id = test_chain("xcr-other-net", 0x11);
        let wrong_genesis = test_chain("xcr-test-relay", 0x22);
        let epoch = EpochId(7);

        let relay = Address::from_bytes([0xaa; 32]);
        let mut rx_kp = hybrid_keypair(0x01);
        let rx_bundle = rx_kp.hybrid_key_bundle().unwrap().clone();
        let other_kp = hybrid_keypair(0x02);
        let other_bundle = other_kp.hybrid_key_bundle().unwrap().clone();
        let mut ed_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x03; 32]);

        let digest = pkt(1, 42);

        // Non-hybrid keypair is refused by `sign_with_hybrid` and `sign_with_hybrid_aux`.
        assert!(
            SignedRelayReceipt::sign_with_hybrid(
                chain,
                epoch,
                relay,
                RelayTrafficKind::FastPayment,
                digest,
                &mut ed_kp,
            )
            .is_none()
        );
        assert!(
            SignedRelayReceipt::sign_with_hybrid_aux(
                chain,
                epoch,
                relay,
                RelayTrafficKind::FastPayment,
                digest,
                &ed_kp,
                &[0x10; 32],
                &[0x20; 32],
            )
            .is_none()
        );

        // Self-receipt is refused by `sign_with_hybrid`.
        assert!(
            SignedRelayReceipt::sign_with_hybrid(
                chain,
                epoch,
                rx_kp.address(),
                RelayTrafficKind::FastPayment,
                digest,
                &mut rx_kp,
            )
            .is_none()
        );

        // Validly self-signed receipt (constructed manually) is still rejected by `verify_with_bundle`.
        let mut self_receipt = SignedRelayReceipt {
            chain,
            epoch,
            relay_node: rx_kp.address(),
            receiver_node: rx_kp.address(),
            traffic_kind: RelayTrafficKind::FastPayment,
            packet_digest: digest,
            signature: Vec::new(),
        };
        let self_msg = self_receipt.signing_message();
        self_receipt.signature = rx_kp.sign(self_msg.as_bytes()).to_bytes();
        assert!(!self_receipt.verify_with_bundle(&chain, epoch, &rx_bundle));

        // Honest hybrid receipt verifies.
        let receipt = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::PoolSpend,
            digest,
            &mut rx_kp,
        )
        .expect("hybrid receipt signs");
        assert!(receipt.verify_with_bundle(&chain, epoch, &rx_bundle));

        // Deterministic aux signing is repeatable and verifies.
        let det1 = SignedRelayReceipt::sign_with_hybrid_aux(
            chain,
            epoch,
            relay,
            RelayTrafficKind::ContractOp,
            digest,
            &rx_kp,
            &[0x33; 32],
            &[0x44; 32],
        )
        .unwrap();
        let det2 = SignedRelayReceipt::sign_with_hybrid_aux(
            chain,
            epoch,
            relay,
            RelayTrafficKind::ContractOp,
            digest,
            &rx_kp,
            &[0x33; 32],
            &[0x44; 32],
        )
        .unwrap();
        assert_eq!(det1, det2);
        assert!(det1.verify_with_bundle(&chain, epoch, &rx_bundle));

        // Wrong chain id, wrong genesis hash, wrong epoch, wrong bundle all fail.
        assert!(!receipt.verify_with_bundle(&wrong_chain_id, epoch, &rx_bundle));
        assert!(!receipt.verify_with_bundle(&wrong_genesis, epoch, &rx_bundle));
        assert!(!receipt.verify_with_bundle(&chain, EpochId(8), &rx_bundle));
        assert!(!receipt.verify_with_bundle(&chain, epoch, &other_bundle));

        // Flipping 1 bit in Schnorr half OR ML-DSA-65 half fails.
        let mut bad_schnorr = receipt.clone();
        bad_schnorr.signature[1] ^= 0x01;
        assert!(!bad_schnorr.verify_with_bundle(&chain, epoch, &rx_bundle));

        let mut bad_mldsa = receipt.clone();
        bad_mldsa.signature[100] ^= 0x01;
        assert!(!bad_mldsa.verify_with_bundle(&chain, epoch, &rx_bundle));

        // Truncated or classical-only signature fails.
        let mut truncated = receipt.clone();
        truncated.signature.truncate(64);
        assert!(!truncated.verify_with_bundle(&chain, epoch, &rx_bundle));

        let mut classical_sig = receipt.clone();
        classical_sig.signature = ed_kp.sign(receipt.signing_message().as_bytes()).to_bytes();
        assert!(!classical_sig.verify_with_bundle(&chain, epoch, &rx_bundle));

        // Tampering any signed field fails.
        let mut bad_kind = receipt.clone();
        bad_kind.traffic_kind = RelayTrafficKind::SealConsensus;
        assert!(!bad_kind.verify_with_bundle(&chain, epoch, &rx_bundle));

        let mut bad_pkt = receipt.clone();
        bad_pkt.packet_digest = pkt(9, 99);
        assert!(!bad_pkt.verify_with_bundle(&chain, epoch, &rx_bundle));

        let mut bad_relay = receipt.clone();
        bad_relay.relay_node = Address::from_bytes([0xbb; 32]);
        assert!(!bad_relay.verify_with_bundle(&chain, epoch, &rx_bundle));

        let mut bad_receiver = receipt.clone();
        bad_receiver.receiver_node = other_kp.address();
        assert!(!bad_receiver.verify_with_bundle(&chain, epoch, &other_bundle));
    }

    #[test]
    fn compute_receipt_root_is_order_independent_deduplicating_and_domain_bound() {
        let chain = test_chain("xcr-test-root", 0x55);
        let epoch = EpochId(3);
        let relay = Address::from_bytes([0xcc; 32]);
        let other_relay = Address::from_bytes([0xdd; 32]);
        let mut rx = hybrid_keypair(0x05);

        assert_eq!(compute_receipt_root(epoch, relay, &[]), Hash32::ZERO);

        let r1 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt(1, 1),
            &mut rx,
        )
        .unwrap();
        let r2 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::PoolSpend,
            pkt(1, 2),
            &mut rx,
        )
        .unwrap();
        let r3 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::SealConsensus,
            pkt(1, 3),
            &mut rx,
        )
        .unwrap();

        let root_a = compute_receipt_root(epoch, relay, &[r1.clone(), r2.clone(), r3.clone()]);
        let root_b = compute_receipt_root(epoch, relay, &[r3.clone(), r1.clone(), r2.clone()]);
        let root_dup = compute_receipt_root(
            epoch,
            relay,
            &[r2.clone(), r1.clone(), r2.clone(), r3.clone(), r1.clone()],
        );
        assert_ne!(root_a, Hash32::ZERO);
        assert_eq!(root_a, root_b);
        assert_eq!(root_a, root_dup);

        // Domain-bound to epoch, relay_node, and signature bytes.
        assert_ne!(
            root_a,
            compute_receipt_root(EpochId(4), relay, &[r1.clone(), r2.clone(), r3.clone()])
        );
        assert_ne!(
            root_a,
            compute_receipt_root(epoch, other_relay, &[r1.clone(), r2.clone(), r3.clone()])
        );
        let mut r1_mut = r1;
        r1_mut.signature[1] ^= 0x80;
        assert_ne!(
            root_a,
            compute_receipt_root(epoch, relay, &[r1_mut, r2, r3])
        );
    }

    #[test]
    fn score_relay_receipts_enforces_sybil_eligibility_dedup_pair_cap_and_min_distinct_peers() {
        let chain = test_chain("xcr-test-score", 0x77);
        let wrong_chain = test_chain("xcr-wrong-net", 0x77);
        let epoch = EpochId(12);

        // 5 eligible CPU miners + 2 non-mining Sybils.
        let mut miners: Vec<Keypair> = (1u8..=5).map(hybrid_keypair).collect();
        let mut sybils: Vec<Keypair> = (50u8..=51).map(hybrid_keypair).collect();

        let mut eligible: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
        for kp in &miners {
            eligible.insert(kp.address(), kp.hybrid_key_bundle().unwrap().clone());
        }

        let relay_sybil_only_kp = hybrid_keypair(0xa1);
        let relay_one_peer_kp = hybrid_keypair(0xa2);
        let relay_two_peer_cartel_kp = hybrid_keypair(0xa3);
        let relay_honest_3_kp = hybrid_keypair(0xa4);
        let relay_capped_4_kp = hybrid_keypair(0xa5);
        for kp in [
            &relay_sybil_only_kp,
            &relay_one_peer_kp,
            &relay_two_peer_cartel_kp,
            &relay_honest_3_kp,
            &relay_capped_4_kp,
        ] {
            eligible.insert(kp.address(), kp.hybrid_key_bundle().unwrap().clone());
        }

        let relay_sybil_only = relay_sybil_only_kp.address();
        let relay_one_peer = relay_one_peer_kp.address();
        let relay_two_peer_cartel = relay_two_peer_cartel_kp.address();
        let relay_honest_3 = relay_honest_3_kp.address();
        let relay_capped_4 = relay_capped_4_kp.address();
        let relay_zero_pow = Address::from_bytes([0xa9; 32]);

        let mut receipts = Vec::new();

        // 1. Non-mining Sybils issue valid hybrid receipts to `relay_sybil_only` -> must score 0.
        for (i, syb) in sybils.iter_mut().enumerate() {
            for p in 0..5u64 {
                receipts.push(
                    SignedRelayReceipt::sign_with_hybrid(
                        chain,
                        epoch,
                        relay_sybil_only,
                        RelayTrafficKind::FastPayment,
                        pkt(10 + i as u8, p),
                        syb,
                    )
                    .unwrap(),
                );
            }
        }

        // 2. Single eligible peer sends 20 receipts to `relay_one_peer` -> fails min_distinct_peers >= 2.
        for p in 0..20u64 {
            receipts.push(
                SignedRelayReceipt::sign_with_hybrid(
                    chain,
                    epoch,
                    relay_one_peer,
                    RelayTrafficKind::FastPayment,
                    pkt(20, p),
                    &mut miners[0],
                )
                .unwrap(),
            );
        }

        // 3. Two colluding eligible peers send 20 receipts each to `relay_two_peer_cartel`:
        //    earns 0 under Mainnet (min_distinct_peers = 3), capped at 32 under Devnet (= 2).
        for (m, miner) in miners.iter_mut().enumerate().take(2) {
            for p in 0..20u64 {
                receipts.push(
                    SignedRelayReceipt::sign_with_hybrid(
                        chain,
                        epoch,
                        relay_two_peer_cartel,
                        RelayTrafficKind::PoolSpend,
                        pkt(30 + m as u8, p),
                        miner,
                    )
                    .unwrap(),
                );
            }
        }

        // 4. Honest relay across 3 distinct peers:
        //    - peer 0: forged receipt BEFORE honest receipt (must not poison dedup!) + duplicate
        //      hedged signature of same packet (must count once!) + 4 more distinct packets => 5
        //    - peer 1: 10 distinct packets + wrong-epoch & wrong-chain receipts (ignored) => 10
        //    - peer 2: 20 distinct packets (capped at 16) => 16
        //    Total expected = 5 + 10 + 16 = 31.
        let honest_first = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_honest_3,
            RelayTrafficKind::ContractOp,
            pkt(40, 0),
            &mut miners[0],
        )
        .unwrap();
        let mut forged_first = honest_first.clone();
        forged_first.signature[1] ^= 0xff;
        let dup_hedged = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay_honest_3,
            RelayTrafficKind::ContractOp,
            pkt(40, 0),
            &mut miners[0],
        )
        .unwrap();
        assert_ne!(honest_first.signature, dup_hedged.signature);
        receipts.push(forged_first);
        receipts.push(honest_first);
        receipts.push(dup_hedged);
        for p in 1..5u64 {
            receipts.push(
                SignedRelayReceipt::sign_with_hybrid(
                    chain,
                    epoch,
                    relay_honest_3,
                    RelayTrafficKind::ContractOp,
                    pkt(40, p),
                    &mut miners[0],
                )
                .unwrap(),
            );
        }
        // Wrong epoch & wrong chain for peer 1 (must be ignored).
        receipts.push(
            SignedRelayReceipt::sign_with_hybrid(
                chain,
                EpochId(epoch.0 + 1),
                relay_honest_3,
                RelayTrafficKind::FastPayment,
                pkt(41, 999),
                &mut miners[1],
            )
            .unwrap(),
        );
        receipts.push(
            SignedRelayReceipt::sign_with_hybrid(
                wrong_chain,
                epoch,
                relay_honest_3,
                RelayTrafficKind::FastPayment,
                pkt(41, 998),
                &mut miners[1],
            )
            .unwrap(),
        );
        for p in 0..10u64 {
            receipts.push(
                SignedRelayReceipt::sign_with_hybrid(
                    chain,
                    epoch,
                    relay_honest_3,
                    RelayTrafficKind::SealConsensus,
                    pkt(41, p),
                    &mut miners[1],
                )
                .unwrap(),
            );
        }
        for p in 0..20u64 {
            receipts.push(
                SignedRelayReceipt::sign_with_hybrid(
                    chain,
                    epoch,
                    relay_honest_3,
                    RelayTrafficKind::FastPayment,
                    pkt(42, p),
                    &mut miners[2],
                )
                .unwrap(),
            );
        }

        // 5. Honest relay across 4 distinct peers each sending 18 packets -> 4 * 16 = 64.
        for (m, miner) in miners.iter_mut().enumerate().skip(1).take(4) {
            for p in 0..18u64 {
                receipts.push(
                    SignedRelayReceipt::sign_with_hybrid(
                        chain,
                        epoch,
                        relay_capped_4,
                        RelayTrafficKind::FastPayment,
                        pkt(50 + m as u8, p),
                        miner,
                    )
                    .unwrap(),
                );
            }
        }

        // 6. Zero-PoW relay (not in `eligible`) signed by 3 eligible peers -> must score 0.
        for (m, miner) in miners.iter_mut().enumerate().take(3) {
            receipts.push(
                SignedRelayReceipt::sign_with_hybrid(
                    chain,
                    epoch,
                    relay_zero_pow,
                    RelayTrafficKind::FastPayment,
                    pkt(59, m as u64),
                    miner,
                )
                .unwrap(),
            );
        }

        // 7. Self-signed receipt by miner 0 -> must score 0.
        let mut self_rcpt = SignedRelayReceipt {
            chain,
            epoch,
            relay_node: miners[0].address(),
            receiver_node: miners[0].address(),
            traffic_kind: RelayTrafficKind::FastPayment,
            packet_digest: pkt(60, 0),
            signature: Vec::new(),
        };
        let sm = self_rcpt.signing_message();
        self_rcpt.signature = miners[0].sign(sm.as_bytes()).to_bytes();
        receipts.push(self_rcpt);

        // Mainnet scoring (min_distinct_peers = 3):
        let mainnet_scores = score_relay_receipts(
            &chain,
            epoch,
            &receipts,
            &eligible,
            MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
            MIN_DISTINCT_RELAY_PEERS_MAINNET,
        );
        assert!(!mainnet_scores.contains_key(&relay_sybil_only));
        assert!(!mainnet_scores.contains_key(&relay_one_peer));
        assert!(!mainnet_scores.contains_key(&relay_two_peer_cartel));
        assert!(!mainnet_scores.contains_key(&relay_zero_pow));
        assert!(!mainnet_scores.contains_key(&miners[0].address()));
        assert_eq!(mainnet_scores.get(&relay_honest_3), Some(&31));
        assert_eq!(mainnet_scores.get(&relay_capped_4), Some(&64));
        assert_eq!(mainnet_scores.len(), 2);

        // Devnet scoring (min_distinct_peers = 2): 2-peer relay qualifies (capped at 2*16 = 32),
        // 1-peer and Sybil-only still score 0.
        let devnet_scores = score_relay_receipts(
            &chain,
            epoch,
            &receipts,
            &eligible,
            MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
            MIN_DISTINCT_RELAY_PEERS_DEVNET,
        );
        assert!(!devnet_scores.contains_key(&relay_sybil_only));
        assert!(!devnet_scores.contains_key(&relay_one_peer));
        assert_eq!(devnet_scores.get(&relay_two_peer_cartel), Some(&32));
        assert_eq!(devnet_scores.get(&relay_honest_3), Some(&31));
        assert_eq!(devnet_scores.get(&relay_capped_4), Some(&64));

        // Zero pair_cap yields empty map.
        assert!(score_relay_receipts(&chain, epoch, &receipts, &eligible, 0, 1).is_empty());
    }

    #[test]
    fn sqrt_diminishing_returns_4x_and_9x_ratios() {
        let base = 16u128;
        let w1 = forwarding_weight(base);
        let w4 = forwarding_weight(base * 4);
        let w9 = forwarding_weight(base * 9);
        assert_eq!(w1, 4);
        assert_eq!(w4, w1 * 2); // 4x credit => 2x weight
        assert_eq!(w9, w1 * 3); // 9x credit => 3x weight

        // Pool of 600 bits split across weights 1 : 2 : 3 => 100 : 200 : 300.
        let pays = split_forwarding_pool(600, &[base, base * 4, base * 9]);
        assert_eq!(pays, vec![100, 200, 300]);
    }

    #[test]
    fn forwarding_phi_canonical_bytes_round_trip_bit_exactly() {
        let genesis = ForwardingPhi::genesis();
        let g_bytes = genesis.to_bytes();
        assert_eq!(g_bytes.len(), FORWARDING_PHI_BYTES);
        assert_eq!(ForwardingPhi::from_bytes(&g_bytes), Some(genesis));

        let custom = ForwardingPhi {
            phi_bps: 0x1234,
            floor_bps: 0x00ab,
            ceiling_bps: 0x1388,
            target_ms: 0x0102_0304_0506_0708,
            target_ems_ms: 0x3132_3334_3536_3738,
            epochs_at_floor: 0x1112_1314_1516_1718,
            epochs_at_ceiling: 0x2122_2324_2526_2728,
            day_epochs: 0x059f,
            day_slow: 0x02bc,
            day_fast: 0x01a3,
        };
        let bytes = custom.to_bytes();
        assert_eq!(ForwardingPhi::from_bytes(&bytes), Some(custom));
        // Legacy 36-byte decoding reconstructs `target_ems_ms` from clamped `target_ms * Y`.
        let legacy_decoded = ForwardingPhi::from_bytes(&g_bytes[..LEGACY_FORWARDING_PHI_BYTES])
            .expect("legacy 36-byte encoding accepted");
        assert_eq!(legacy_decoded, genesis);

        let extreme = ForwardingPhi {
            phi_bps: u16::MAX,
            floor_bps: u16::MAX,
            ceiling_bps: u16::MAX,
            target_ms: u64::MAX,
            target_ems_ms: u64::MAX,
            epochs_at_floor: u64::MAX,
            epochs_at_ceiling: u64::MAX,
            day_epochs: u16::MAX,
            day_slow: u16::MAX,
            day_fast: u16::MAX,
        };
        assert_eq!(
            ForwardingPhi::from_bytes(&extreme.to_bytes()),
            Some(extreme)
        );

        assert_eq!(ForwardingPhi::from_bytes(&[]), None);
        assert_eq!(
            ForwardingPhi::from_bytes(&bytes[..FORWARDING_PHI_BYTES - 1]),
            None
        );
        let mut too_long = bytes.to_vec();
        too_long.push(0);
        assert_eq!(ForwardingPhi::from_bytes(&too_long), None);
    }

    #[test]
    fn relay_global_packet_dedup_known_set_cache_preverified_and_subset_merkle() {
        let chain = test_chain("xcr-test-w3b-relay", 0x88);
        let epoch = EpochId(21);

        let miners: Vec<Keypair> = (70u8..74).map(hybrid_keypair).collect();
        let mut eligible: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
        for kp in &miners {
            eligible.insert(kp.address(), kp.hybrid_key_bundle().unwrap().clone());
        }
        let r_a = miners[0].address();
        let r_b = miners[1].address();
        let rx0 = miners[2].try_clone().unwrap();
        let rx1 = miners[3].try_clone().unwrap();
        let mut rx0 = rx0;
        let mut rx1 = rx1;

        let shared_pkt = pkt(90, 1);
        let known_pkt = pkt(90, 2);
        let unique_pkt = pkt(90, 3);

        // Both r_a and r_b claim `shared_pkt` from `rx0`: only ONE may win (canonical order).
        let rcpt_a = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            r_a,
            RelayTrafficKind::FastPayment,
            shared_pkt,
            &mut rx0,
        )
        .unwrap();
        let rcpt_b = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            r_b,
            RelayTrafficKind::FastPayment,
            shared_pkt,
            &mut rx0,
        )
        .unwrap();
        let rcpt_known = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            r_a,
            RelayTrafficKind::FastPayment,
            known_pkt,
            &mut rx1,
        )
        .unwrap();
        let rcpt_unique = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            r_b,
            RelayTrafficKind::FastPayment,
            unique_pkt,
            &mut rx1,
        )
        .unwrap();

        let all = vec![
            rcpt_b.clone(),
            rcpt_a.clone(),
            rcpt_known.clone(),
            rcpt_unique.clone(),
        ];
        let all_rev: Vec<_> = all.iter().cloned().rev().collect();
        let cache = PreparedKeyCache::new();
        let mut known = BTreeSet::new();
        known.insert(known_pkt);
        let opts = RelayScoringOptions {
            known_packet_digests: Some(&known),
            preverified: false,
            key_cache: Some(&cache),
            eligible_relays: None,
        };
        let s1 = score_relay_receipts_with_options(&chain, epoch, &all, &eligible, 16, 1, &opts);
        let s2 =
            score_relay_receipts_with_options(&chain, epoch, &all_rev, &eligible, 16, 1, &opts);
        // Order-independent scoring; `shared_pkt` credited once; `known_pkt` excluded; `unique_pkt` credited once => total = 2.
        assert_eq!(s1, s2);
        assert_eq!(s1.values().sum::<u128>(), 2);

        // `preverified: true` yields identical scores for already-verified receipts.
        let opts_pre = RelayScoringOptions {
            known_packet_digests: Some(&known),
            preverified: true,
            key_cache: None,
            eligible_relays: None,
        };
        assert_eq!(
            score_relay_receipts_with_options(&chain, epoch, &all, &eligible, 16, 1, &opts_pre),
            s1
        );

        // Relay context digest is order-independent and binds confirm_ms & epoch.
        let ctx1 = compute_relay_context_digest(epoch, &all, 450);
        let ctx2 = compute_relay_context_digest(epoch, &all_rev, 450);
        assert_eq!(ctx1, ctx2);
        assert_ne!(ctx1, compute_relay_context_digest(epoch, &all, 451));
        assert_ne!(ctx1, compute_relay_context_digest(EpochId(22), &all, 450));

        // Committed-subset Merkle root: relay_a commits [rcpt_a, rcpt_known]; an unsolicited
        // third receipt does not invalidate inclusion of [rcpt_a] or [rcpt_known].
        let committed = vec![rcpt_a.clone(), rcpt_known.clone()];
        let root = compute_receipt_root(epoch, r_a, &committed);
        let proof_a = prove_receipt_inclusion(&committed, &rcpt_a.receipt_digest()).unwrap();
        assert!(verify_receipt_inclusion(
            epoch, r_a, &root, &rcpt_a, &proof_a
        ));
        assert!(verify_committed_receipt_subset(
            epoch,
            r_a,
            &root,
            &[(rcpt_a.clone(), proof_a.clone())]
        ));
        assert!(!verify_committed_receipt_subset(epoch, r_a, &root, &[]));
        // Uncommitted / wrong-relay receipt fails verification.
        assert!(!verify_receipt_inclusion(
            epoch, r_a, &root, &rcpt_b, &proof_a
        ));
        assert!(!verify_receipt_inclusion(
            epoch, r_b, &root, &rcpt_a, &proof_a
        ));
    }

    #[test]
    fn observe_day_matches_epoch_loop_bit_for_bit() {
        let mut by_day = ForwardingPhi::genesis();
        let mut by_epoch = ForwardingPhi::genesis();
        for &ms in &[1_000u64, 4_000, 100, 1_050, 950, 10_000] {
            by_day.observe_day(ms);
            for _ in 0..EPOCHS_PER_DAY {
                by_epoch.observe_epoch(ms);
            }
            assert_eq!(by_day, by_epoch, "drift at sample {ms}");
        }
    }

    #[test]
    fn e04_slh_dsa_256s_edge_relay_receipts_sign_verify_and_score() {
        const { assert!(MAX_RELAY_RECEIPT_SIGNATURE_BYTES >= 36_864) };
        assert!(is_supported_relay_receipt_scheme(
            SignatureScheme::SlhDsa256s
        ));

        let chain = ChainDomain::new("xcr-mainnet-2027", Hash32([0x11; 32]));
        let epoch = EpochId(7);
        let relay = Address::from_bytes([0xaa; 32]);

        let mut rx1 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x21; 32]);
        let mut rx2 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x22; 32]);
        let pkt1 = domain_hash("TEST.E04.PKT", &[b"1"]);
        let pkt2 = domain_hash("TEST.E04.PKT", &[b"2"]);

        let r1 = SignedRelayReceipt::sign_with_keypair(
            chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            &mut rx1,
        )
        .expect("SLH-DSA-256s receipt must sign");
        let r2 = SignedRelayReceipt::sign_with_keypair(
            chain,
            epoch,
            relay,
            RelayTrafficKind::SealConsensus,
            pkt2,
            &mut rx2,
        )
        .expect("SLH-DSA-256s receipt must sign");

        // SLH-DSA-256s wire signature is 29,857 B (1 tag + 64 pk + 29,792 sig), inside 36,864 B cap.
        assert_eq!(r1.signature.len(), 29_857);
        assert!(r1.signature.len() <= MAX_RELAY_RECEIPT_SIGNATURE_BYTES);
        assert!(r1.verify_with_public_key(&chain, epoch, &rx1.public_key(), None, None, None));
        assert!(r2.verify_with_public_key(&chain, epoch, &rx2.public_key(), None, None, None));

        // Tampered signature byte is rejected.
        let mut forged = r1.clone();
        forged.signature[100] ^= 0x01;
        assert!(!forged.verify_with_public_key(&chain, epoch, &rx1.public_key(), None, None, None));

        let mut eligible_pks = BTreeMap::new();
        eligible_pks.insert(rx1.address(), rx1.public_key());
        eligible_pks.insert(rx2.address(), rx2.public_key());
        let mut eligible_relays = BTreeSet::new();
        eligible_relays.insert(relay);
        let opts = RelayScoringOptions {
            eligible_relays: Some(&eligible_relays),
            ..Default::default()
        };
        let scores = score_relay_receipts_with_keys(
            &chain,
            epoch,
            &[r1, r2, forged],
            &BTreeMap::new(),
            &eligible_pks,
            &BTreeMap::new(),
            MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
            2,
            &opts,
        );
        assert_eq!(scores.get(&relay), Some(&2));
    }

    #[test]
    fn md05_isqrt_u128_is_exact_floor_sqrt_across_small_and_full_u128_range() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(2), 1);
        assert_eq!(isqrt_u128(3), 1);
        assert_eq!(isqrt_u128(4), 2);

        let assert_exact_floor_sqrt = |n: u128| {
            let r = u128::from(isqrt_u128(n));
            let r_sq = r.checked_mul(r).expect("r^2 fits in u128");
            assert!(r_sq <= n, "r={r} overshot sqrt({n})");
            if r < u128::from(u64::MAX) {
                let next = r + 1;
                let next_sq = next.checked_mul(next).expect("(r+1)^2 fits in u128");
                assert!(n < next_sq, "r={r} undershot sqrt({n})");
            } else {
                // r == u64::MAX => (r+1)^2 == 2^128 > u128::MAX >= n
                assert_eq!(r, u128::from(u64::MAX));
            }
        };

        for n in 0..=1_000u128 {
            assert_exact_floor_sqrt(n);
        }
        for k in 1..=127u32 {
            let p = 1u128 << k;
            assert_exact_floor_sqrt(p - 1);
            assert_exact_floor_sqrt(p);
            assert_exact_floor_sqrt(p + 1);
        }
        let max_sq = u128::from(u64::MAX) * u128::from(u64::MAX);
        assert_exact_floor_sqrt(max_sq - 1);
        assert_exact_floor_sqrt(max_sq);
        assert_exact_floor_sqrt(max_sq + 1);
        assert_exact_floor_sqrt(u128::MAX - 1);
        assert_exact_floor_sqrt(u128::MAX);
        assert_eq!(isqrt_u128(u128::MAX), u64::MAX);
    }
}
