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

//! Release authority key derivation, threshold policy succession
//! (`XCR_RELEASE_POLICY_ROTATION_V1`), pre-sunset on-chain anchoring, and verified authority
//! checkpoints.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Pinned classical/post-quantum release authority keys, rotation
//!   digests, sunset anchoring, and checkpoint verification are verified by deployed binaries.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::{hex_decode, hex_decode_array, hex_encode};
use xcr_consensus::{QuorumCommittee, SealCertificate};
use xcr_crypto::{
    EdwardsPoint, HYBRID_SIGNATURE_WITH_KEY_BYTES, HYBRID87_SIGNATURE_WITH_KEY_BYTES, Keypair,
    MAX_AGILE_SIG_BYTES, MAX_MULTISIG_AGILE_SIGNATURE_BYTES, MAX_MULTISIG_MEMBERS, MultisigPolicy,
    PublicKey, SLH_DSA_256S_WIRE_SIG_BYTES, SLH_DSA_SHAKE_128F_SIG_BYTES,
    SLH_DSA_SHAKE_128S_SIG_BYTES, Scalar, Signature, SignatureScheme, chain_domain_hash,
    ct_eq_slice, domain_hash, domain_hash_shake256_256, schnorr_verify, sign_agile_envelope,
    verify_agile_signature_bytes,
};
use xcr_primitives::{ChainDomain, EpochId, Hash32};

use super::node_manifest::FOUNDER_RELEASE_KEY_SUNSET_EPOCHS;
use crate::p2p::{MAX_SEAL_HEADER_EXTENSIONS_BYTES, SealHeader};
// ── Hex Helpers ─────────────────────────────────────────────────────────────────────────────────

pub fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(hex)
}

pub fn decode_hex_64(hex: &str) -> Option<[u8; 64]> {
    hex_decode_array::<64>(hex)
}

/// Decodes a hex string only after verifying its length maps to `[min_bytes, max_bytes]`
/// decoded bytes, preventing oversized hex fields from triggering unbounded heap allocations.
pub fn decode_hex_bounded(hex: &str, min_bytes: usize, max_bytes: usize) -> Option<Vec<u8>> {
    let min_hex = min_bytes.checked_mul(2)?;
    let max_hex = max_bytes.checked_mul(2)?;
    let len = hex.len();
    if len < min_hex || len > max_hex || !len.is_multiple_of(2) {
        return None;
    }
    hex_decode(hex)
}

/// Decodes a hex string only after verifying it encodes exactly `exact_bytes` bytes.
pub fn decode_hex_exact(hex: &str, exact_bytes: usize) -> Option<Vec<u8>> {
    decode_hex_bounded(hex, exact_bytes, exact_bytes)
}

// ── Release Authority & Key Derivation ──────────────────────────────────────────────────────────

/// The Curve25519 half of the launch key from `xcr-operator-keys launch-key` (64 hex).
pub const OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX: &str =
    "e040606c01755a9c7c80ea9ef958cb1a3b7ca4814ef84eba14f2545cf357caf0";

/// The quantum-safe release authority commitment (`66` hex chars = scheme byte + 32-byte root).
/// Empty until the Mainnet 3-of-5 `HybridMultisig` (`05…`) key ceremony (`docs/KEY_CEREMONY.md`)
/// is completed and pasted here before the Mainnet launch tag.
pub const OFFICIAL_RELEASE_AUTHORITY_KEY_HEX: &str =
    "047607a9f259aea2fb71c55a7bced469bc9e5cb5b6652e9126d7b39fea3c7cbc35";

/// Most signatures a `k`-of-`n` release policy may require.
pub const MAX_RELEASE_POLICY_THRESHOLD: usize = 6;

/// Most member signers a `k`-of-`n` release policy may name.
pub const MAX_RELEASE_POLICY_SIGNERS: usize = MAX_MULTISIG_MEMBERS;

/// Largest canonical byte encoding of a [`MultisigPolicy`].
pub const MAX_MULTISIG_POLICY_BYTES: usize = 2 + 33 * MAX_RELEASE_POLICY_SIGNERS;

/// Maximum wire length of a single-signer post-quantum release signature (`36,864` bytes,
/// accommodating `SLH-DSA-SHAKE-256s` `29,857 B`, `SLH-DSA-128f`, `SLH-DSA-128s`,
/// `HybridMlDsa87`, and `HybridMlDsa65`, `[E-04]`).
pub const MAX_RELEASE_SINGLE_SIG_BYTES: usize = MAX_AGILE_SIG_BYTES;

/// Maximum wire length of a threshold `k`-of-`n` agile release multisig signature (`295,204`
/// bytes, accommodating up to 8-of-8 `SLH-DSA-SHAKE-256s` unanimous emergency patches, `[E-04]`).
pub const MAX_RELEASE_MULTISIG_SIG_BYTES: usize = MAX_MULTISIG_AGILE_SIGNATURE_BYTES;

/// Domain tag for deriving the Curve25519 classical release-signing scalar from a 32-byte seed.
pub const RELEASE_SIGNING_KEY_DOMAIN: &str = "XCR.RELEASE.SIGNING_KEY.V1";
/// Domain tag for deriving the post-quantum `HybridSchnorr25519MlDsa65` release keypair sub-seed.
pub const RELEASE_HYBRID_KEY_DOMAIN: &str = "XCR.RELEASE.HYBRID_KEY.V1";
/// Domain tag for deriving a post-lattice NIST Level-5 `SLH-DSA-SHAKE-256s` (`0x07`) release
/// keypair sub-seed (`[E-04]`).
pub const RELEASE_SLH_DSA_256S_KEY_DOMAIN: &str = "XCR.RELEASE.SLH_DSA_256S_KEY.V1";

/// Derives the deterministic Curve25519 release-signing `(Scalar, pubkey_bytes32)` from a 32-byte seed.
pub fn derive_release_signing_keypair(master_seed: &[u8; 32]) -> (Scalar, [u8; 32]) {
    let secret = Scalar::hash_from_parts(RELEASE_SIGNING_KEY_DOMAIN, &[master_seed]);
    let pub_bytes = EdwardsPoint::mul_basepoint_ct(&secret).to_bytes();
    (secret, pub_bytes)
}

/// Derives the deterministic post-quantum `HybridSchnorr25519MlDsa65` release-signing keypair
/// and 32-byte key-bundle commitment from a 32-byte seed.
pub fn derive_hybrid_release_keypair(master_seed: &[u8; 32]) -> (Keypair, [u8; 32]) {
    let mut sub_seed = domain_hash(RELEASE_HYBRID_KEY_DOMAIN, &[master_seed]).0;
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, sub_seed);
    xcr_crypto::zeroize_bytes(&mut sub_seed);
    let commitment = kp.public_key().merkle_root.0;
    (kp, commitment)
}

/// Derives a deterministic post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) release-signing keypair
/// and 32-byte public-key commitment from a 32-byte seed (`[E-04]`).
pub fn derive_slh_dsa_256s_release_keypair(master_seed: &[u8; 32]) -> (Keypair, [u8; 32]) {
    let mut sub_seed = domain_hash_shake256_256(RELEASE_SLH_DSA_256S_KEY_DOMAIN, &[master_seed]).0;
    let kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, sub_seed);
    xcr_crypto::zeroize_bytes(&mut sub_seed);
    let commitment = kp.public_key().merkle_root.0;
    (kp, commitment)
}

/// Derives a deterministic single-signer agile post-quantum release keypair for `scheme`
/// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
pub fn derive_agile_release_keypair(
    master_seed: &[u8; 32],
    scheme: SignatureScheme,
) -> Option<(Keypair, [u8; 32])> {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => {
            Some(derive_hybrid_release_keypair(master_seed))
        }
        SignatureScheme::SlhDsa256s => Some(derive_slh_dsa_256s_release_keypair(master_seed)),
        SignatureScheme::HybridMlDsa87 | SignatureScheme::SlhDsa => {
            let tag = [scheme as u8];
            let mut sub_seed =
                domain_hash_shake256_256(RELEASE_SLH_DSA_256S_KEY_DOMAIN, &[&tag, master_seed]).0;
            let kp = Keypair::from_seed(scheme, sub_seed);
            xcr_crypto::zeroize_bytes(&mut sub_seed);
            let commitment = kp.public_key().merkle_root.0;
            Some((kp, commitment))
        }
        _ => None,
    }
}

/// Returns `true` iff `sig_bytes` has a valid self-contained wire length for one of the agile
/// single-signer PQ schemes (`HybridMlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
#[inline]
pub(super) fn is_valid_self_contained_agile_sig_bytes(sig_bytes: &[u8]) -> bool {
    if sig_bytes.is_empty() || sig_bytes.len() > MAX_RELEASE_SINGLE_SIG_BYTES {
        return false;
    }
    match SignatureScheme::from_u8(sig_bytes[0]) {
        Some(SignatureScheme::HybridSchnorr25519MlDsa65) => {
            sig_bytes.len() == HYBRID_SIGNATURE_WITH_KEY_BYTES
        }
        Some(SignatureScheme::HybridMlDsa87) => {
            sig_bytes.len() == HYBRID87_SIGNATURE_WITH_KEY_BYTES
        }
        Some(SignatureScheme::SlhDsa) => matches!(
            sig_bytes.len(),
            len if len == 1 + SLH_DSA_SHAKE_128S_SIG_BYTES
                || len == 1 + SLH_DSA_SHAKE_128F_SIG_BYTES
        ),
        Some(SignatureScheme::SlhDsa256s) => sig_bytes.len() == SLH_DSA_256S_WIRE_SIG_BYTES,
        _ => false,
    }
}

/// The pair of keys an updated version must be signed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseAuthority {
    classical_pubkey: [u8; 32],
    quantum_safe_key: PublicKey,
}

impl ReleaseAuthority {
    /// `None` unless `classical_pubkey` is a canonical prime-order Edwards25519 point (rejecting
    /// the identity point and all 8-torsion / mixed-torsion points) and `quantum_safe_key` is a
    /// hybrid key or a multisig of hybrid keys.
    ///
    /// # Examples
    ///
    /// ```
    /// use xcr_crypto::{EdwardsPoint, Keypair, SignatureScheme};
    /// use xcr_wire_protocol::release_wire::ReleaseAuthority;
    ///
    /// let pq = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]).public_key();
    /// assert!(ReleaseAuthority::new(EdwardsPoint::identity().to_bytes(), pq).is_none());
    /// assert!(ReleaseAuthority::new(EdwardsPoint::basepoint_b().to_bytes(), pq).is_some());
    /// ```
    #[must_use]
    pub fn new(classical_pubkey: [u8; 32], quantum_safe_key: PublicKey) -> Option<Self> {
        (EdwardsPoint::from_bytes(&classical_pubkey)
            .filter(EdwardsPoint::is_prime_order)
            .is_some()
            && quantum_safe_key.scheme.is_quantum_safe_account())
        .then_some(Self {
            classical_pubkey,
            quantum_safe_key,
        })
    }

    /// The authority compiled into this build.
    pub fn official() -> Self {
        if let Some(authority) = Self::from_hex(
            OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
            OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
        ) {
            return authority;
        }
        #[allow(clippy::expect_used)]
        // INVARIANT: OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX is a compiled-in 64-hex constant.
        let classical_pubkey = hex_decode_array::<32>(OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX)
            .expect("the launch key is 64 hex");
        #[allow(clippy::expect_used)]
        // INVARIANT: OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX is a valid prime-order Edwards point.
        Self::new(
            classical_pubkey,
            PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0u8; 32]),
            },
        )
        .expect("the launch key is a curve point")
    }

    /// The authority of a single signer holding `master_seed` (`HybridSchnorr25519MlDsa65`).
    pub fn single_signer(master_seed: &[u8; 32]) -> Self {
        let (_, classical_pubkey) = derive_release_signing_keypair(master_seed);
        let (keypair, _) = derive_hybrid_release_keypair(master_seed);
        Self {
            classical_pubkey,
            quantum_safe_key: keypair.public_key(),
        }
    }

    /// The authority of a single post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) signer derived from
    /// `master_seed` (`[E-04]`).
    pub fn single_signer_slh_dsa_256s(master_seed: &[u8; 32]) -> Self {
        let (_, classical_pubkey) = derive_release_signing_keypair(master_seed);
        let (keypair, _) = derive_slh_dsa_256s_release_keypair(master_seed);
        Self {
            classical_pubkey,
            quantum_safe_key: keypair.public_key(),
        }
    }

    /// The authority of a single agile post-quantum signer (`HybridMlDsa65`, `HybridMlDsa87`,
    /// `SlhDsa`, or `SlhDsa256s`) derived from `master_seed`.
    pub fn single_signer_with_scheme(
        master_seed: &[u8; 32],
        scheme: SignatureScheme,
    ) -> Option<Self> {
        let (_, classical_pubkey) = derive_release_signing_keypair(master_seed);
        let (keypair, _) = derive_agile_release_keypair(master_seed, scheme)?;
        Self::new(classical_pubkey, keypair.public_key())
    }

    /// The authority of a `k`-of-`n` policy, with `classical_pubkey` for the classical signature.
    pub fn threshold(classical_pubkey: [u8; 32], policy: &MultisigPolicy) -> Option<Self> {
        if usize::from(policy.threshold()) > MAX_RELEASE_POLICY_THRESHOLD
            || policy.members().len() > MAX_RELEASE_POLICY_SIGNERS
        {
            return None;
        }
        Self::new(classical_pubkey, policy.account_public_key())
    }

    /// Parses the two pinned values: 64 hex for the classical key, 66 hex for the quantum-safe
    /// key (scheme byte, then commitment).
    pub fn from_hex(classical_pubkey_hex: &str, authority_key_hex: &str) -> Option<Self> {
        let classical_pubkey = hex_decode_array::<32>(classical_pubkey_hex.trim())?;
        let raw = hex_decode_array::<33>(authority_key_hex.trim())?;
        let quantum_safe_key = PublicKey {
            scheme: SignatureScheme::from_u8(raw[0])?,
            merkle_root: Hash32(raw[1..].try_into().ok()?),
        };
        Self::new(classical_pubkey, quantum_safe_key)
    }

    #[inline]
    pub const fn classical_pubkey(&self) -> &[u8; 32] {
        &self.classical_pubkey
    }

    #[inline]
    pub const fn quantum_safe_key(&self) -> &PublicKey {
        &self.quantum_safe_key
    }

    #[inline]
    pub const fn commitment(&self) -> &[u8; 32] {
        &self.quantum_safe_key.merkle_root.0
    }

    #[inline]
    pub fn is_threshold(&self) -> bool {
        self.quantum_safe_key.scheme == SignatureScheme::HybridMultisig
    }

    #[inline]
    pub fn is_pinned(&self) -> bool {
        self.commitment() != &[0u8; 32]
    }

    #[inline]
    pub fn is_mainnet_ready(&self) -> bool {
        self.is_pinned()
    }

    /// Returns `true` iff this authority is both pinned AND a `HybridMultisig` (`05…`) ceremony
    /// threshold policy, matching the canonical Mainnet 3-of-5 launch ceremony policy (`L-08`).
    #[inline]
    pub fn is_mainnet_ceremony_ready(&self) -> bool {
        self.is_pinned() && self.is_threshold()
    }

    pub fn classical_pubkey_hex(&self) -> String {
        hex_encode(&self.classical_pubkey)
    }

    pub fn authority_key_hex(&self) -> String {
        if self.commitment() == &[0u8; 32] {
            return String::new();
        }
        let mut raw = [0u8; 33];
        raw[0] = self.quantum_safe_key.scheme as u8;
        raw[1..].copy_from_slice(self.commitment());
        hex_encode(&raw)
    }

    #[must_use]
    pub fn verify_classical(&self, message: &[u8], sig64: &[u8; 64]) -> bool {
        schnorr_verify(&self.classical_pubkey, message, sig64)
    }

    #[must_use]
    pub fn verify_quantum_safe(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() > MAX_RELEASE_MULTISIG_SIG_BYTES
            || signature.first() != Some(&(self.quantum_safe_key.scheme as u8))
        {
            return false;
        }
        if !self.is_threshold() {
            return verify_agile_signature_bytes(
                &self.quantum_safe_key,
                message,
                signature,
                None,
                None,
            )
            .is_ok();
        }
        let Some(sig) = Signature::from_bytes(signature) else {
            return false;
        };
        if let Signature::Multisig { policy, .. } = &sig
            && (usize::from(policy.threshold()) > MAX_RELEASE_POLICY_THRESHOLD
                || policy.members().len() > MAX_RELEASE_POLICY_SIGNERS)
        {
            return false;
        }
        self.quantum_safe_key.verify(message, &sig)
    }

    /// Like [`Self::verify_quantum_safe`], but for threshold policies requires **exact**
    /// `required_shares` sorted, distinct valid member shares.
    #[must_use]
    pub fn verify_quantum_safe_at(
        &self,
        message: &[u8],
        signature: &[u8],
        required_shares: u8,
    ) -> bool {
        if signature.len() > MAX_RELEASE_MULTISIG_SIG_BYTES
            || signature.first() != Some(&(self.quantum_safe_key.scheme as u8))
        {
            return false;
        }
        if !self.is_threshold() {
            return verify_agile_signature_bytes(
                &self.quantum_safe_key,
                message,
                signature,
                None,
                None,
            )
            .is_ok();
        }
        let Some(sig) = Signature::from_bytes(signature) else {
            return false;
        };
        let Signature::Multisig { policy, shares } = &sig else {
            return false;
        };
        usize::from(policy.threshold()) <= MAX_RELEASE_POLICY_THRESHOLD
            && policy.members().len() <= MAX_RELEASE_POLICY_SIGNERS
            && required_shares >= policy.threshold()
            && usize::from(required_shares) <= policy.members().len()
            && self.quantum_safe_key.scheme == SignatureScheme::HybridMultisig
            && policy.commitment() == self.quantum_safe_key.merkle_root
            && shares.len() == usize::from(required_shares)
            && shares.windows(2).all(|w| w[0].0 < w[1].0)
            && shares
                .iter()
                .all(|(index, share)| policy.verify_share(*index, share, message))
    }
}

// ── Release Policy Succession (XCR_RELEASE_POLICY_ROTATION_V1) ──────────────────────────────────

pub const RELEASE_POLICY_ROTATION_FORMAT: &str = "XCR_RELEASE_POLICY_ROTATION_V1";
pub const RELEASE_AUTHORITY_CHECKPOINT_FORMAT: &str = "XCR_RELEASE_AUTHORITY_CHECKPOINT_V1";
pub const MIN_RELEASE_POLICY_THRESHOLD: u8 = 2;
/// Hard byte cap on a parsed [`ReleasePolicyRotation`] text document (`640 KiB`, sized for
/// hex-encoded `SLH-DSA-SHAKE-256s` (`0x07`) threshold rotation multisigs, `[E-04]`).
pub const MAX_RELEASE_POLICY_ROTATION_BYTES: usize = 640 * 1024;
const _: () =
    assert!(4 * 1024 + 2 * MAX_RELEASE_MULTISIG_SIG_BYTES <= MAX_RELEASE_POLICY_ROTATION_BYTES);
/// Maximum non-empty key=value lines (and comment lines) accepted in a policy rotation document.
pub const MAX_RELEASE_POLICY_ROTATION_LINES: usize = 32;
/// Active rolling window size retained verbatim in a [`ReleaseAuthorityChain`]. Older rotations
/// compact automatically into [`ReleaseAuthorityCheckpoint`] so 1,000+ years of rotations never
/// hit `ChainFull` (`[S3-03]`).
pub const MAX_RELEASE_POLICY_CHAIN: usize = 64;
/// Maximum historical rotations replayed in a single [`ReleaseAuthorityChain::rebuild_at_epoch`]
/// call (`4,096` rotations covers `1,000+` years of quarterly key rotations without `ChainFull`).
pub const MAX_RELEASE_POLICY_REPLAY_ROTATIONS: usize = 4_096;
/// Hard byte cap on a legacy flat serialized [`ReleaseAuthorityChain`] document parsed from disk.
pub const MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES: usize =
    MAX_RELEASE_POLICY_CHAIN * (MAX_RELEASE_POLICY_ROTATION_BYTES + 4);
pub const MAX_RELEASE_POLICY_ROTATION_REASON: usize = 512;
pub const RELEASE_POLICY_ROTATION_DOMAIN: &str = "XCR.RELEASE.POLICY_ROTATION.V1";
/// Signed-epoch rotation domain binding `rotation_epoch` into the rotation certificate so
/// historical `founder -> M1` rotations stay valid on restarts at Year 10, 100, and 1,000 (`[S3-03]`).
pub const RELEASE_POLICY_ROTATION_EPOCH_DOMAIN: &str = "XCR.RELEASE.POLICY_ROTATION.V2";
/// Rolling SHAKE256 commitment domain chaining compacted release authority rotations (`[S3-03]`).
pub const RELEASE_POLICY_CHAIN_HASH_DOMAIN: &str = "XCR.RELEASE.POLICY_CHAIN_HASH.V1";
/// Domain tag for fingerprinting a [`ReleaseAuthority`] in the compacted seen-authority set.
pub const RELEASE_AUTHORITY_FINGERPRINT_DOMAIN: &str = "XCR.RELEASE.AUTHORITY_FINGERPRINT.V1";
/// 4-byte record tag inside `SealHeader::extensions` committing a finalized pre-sunset seal to a
/// single-signer founder [`ReleasePolicyRotation::signing_digest`] (`P-C05`).
pub const PRE_SUNSET_ROTATION_EXT_MAGIC: [u8; 4] = *b"XCRP";
/// 4-byte record tag inside `SealHeader::extensions` committing a finalized seal to a
/// [`ReleaseAuthorityCheckpoint::checkpoint_digest`] (`P-C05`).
pub const CHECKPOINT_SEAL_EXT_MAGIC: [u8; 4] = *b"XCRC";
/// Maximum serialized byte size of a [`ReleaseAuthorityCheckpoint`] text record (sized to carry
/// compacted `proof_rotations` and `seen_authority_hashes`).
pub const MAX_RELEASE_AUTHORITY_CHECKPOINT_TEXT_BYTES: usize =
    MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES;

/// How many of `members` approve an updated version: strictly more than half.
pub fn release_approval_threshold(members: usize) -> Option<u8> {
    if !(2..=xcr_crypto::MAX_MULTISIG_MEMBERS).contains(&members) {
        return None;
    }
    let votes = members / 2 + 1;
    (votes <= MAX_RELEASE_POLICY_THRESHOLD).then_some(votes as u8)
}

/// How many of `members` must approve a change to the group: one more than approval threshold.
pub fn release_group_change_threshold(members: usize) -> Option<u8> {
    let approve = usize::from(release_approval_threshold(members)?);
    Some(members.min(approve + 1) as u8)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasePolicyRotation {
    pub previous: ReleaseAuthority,
    pub next_classical_pubkey: [u8; 32],
    pub next_policy: MultisigPolicy,
    pub reason: String,
    /// Optional cryptographically signed epoch at which this rotation was enacted (`[S3-03]`).
    /// When `Some(ep)`, `FOUNDER_RELEASE_KEY_SUNSET_EPOCHS` is checked against `ep` (with strict
    /// monotonicity `prev_epoch < ep <= current_epoch`), never against `current_epoch`, so
    /// historical `founder -> M1` rotations survive restarts at Year 10, 100, and 1,000.
    pub rotation_epoch: Option<u64>,
    pub authority_sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationRefused {
    Invalid,
    DoesNotExtend,
    Conflict,
    Reused,
    FounderKeySunset,
    /// Signed `rotation_epoch` is strictly greater than `current_epoch`.
    FutureRotationEpoch,
    /// Signed `rotation_epoch` is not strictly greater than the previous rotation's `rotation_epoch`.
    NonMonotonicEpoch,
    ChainFull,
    KeysRetired,
    /// A [`ReleaseAuthorityCheckpoint`] failed cryptographic verification against its `root`
    /// (missing/invalid `proof_rotations`, tampered `seen_authority_hashes`, or unverified
    /// on-chain seal commitment, `P-C05`).
    UnverifiedCheckpoint,
}

impl fmt::Display for RotationRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => {
                "the replacement policy is not signed by the policy it replaces, or is not a k-of-n policy with k >= 2"
            }
            Self::DoesNotExtend => {
                "the replacement policy does not hand over from the current release authority"
            }
            Self::Conflict => {
                "the current release authority already signed a different replacement policy"
            }
            Self::Reused => "the replacement policy names an authority already used",
            Self::FounderKeySunset => {
                "the single founder release key has sunset and can no longer hand over"
            }
            Self::FutureRotationEpoch => {
                "the replacement policy's signed rotation_epoch is in the future"
            }
            Self::NonMonotonicEpoch => {
                "the replacement policy's signed rotation_epoch is not strictly greater than the previous rotation"
            }
            Self::ChainFull => "too many replacement policies",
            Self::KeysRetired => {
                "the release keys retired when releases passed to the network; no policy can replace them"
            }
            Self::UnverifiedCheckpoint => {
                "the release authority checkpoint lacks a valid cryptographic proof linking it to the pinned root"
            }
        })
    }
}

impl ReleasePolicyRotation {
    pub fn draft(
        previous: ReleaseAuthority,
        next_classical_pubkey: [u8; 32],
        next_policy: MultisigPolicy,
        reason: &str,
    ) -> Option<Self> {
        let reason = reason.replace(['\r', '\n'], " ").trim().to_owned();
        let rotation = Self {
            previous,
            next_classical_pubkey,
            next_policy,
            reason,
            rotation_epoch: None,
            authority_sig: Vec::new(),
        };
        rotation.checked_next_authority().map(|_| rotation)
    }

    /// Drafts a policy rotation whose `rotation_epoch` is cryptographically bound into the
    /// signed digest (`RELEASE_POLICY_ROTATION_EPOCH_DOMAIN`), allowing restarts at Year 10, 100,
    /// and 1,000 to verify historical `founder -> M1` rotations against their signed epoch (`[S3-03]`).
    pub fn draft_at_epoch(
        previous: ReleaseAuthority,
        next_classical_pubkey: [u8; 32],
        next_policy: MultisigPolicy,
        reason: &str,
        rotation_epoch: u64,
    ) -> Option<Self> {
        let reason = reason.replace(['\r', '\n'], " ").trim().to_owned();
        let rotation = Self {
            previous,
            next_classical_pubkey,
            next_policy,
            reason,
            rotation_epoch: Some(rotation_epoch),
            authority_sig: Vec::new(),
        };
        rotation.checked_next_authority().map(|_| rotation)
    }

    fn checked_next_authority(&self) -> Option<ReleaseAuthority> {
        if self.next_policy.threshold()
            != release_approval_threshold(self.next_policy.members().len())?
            || self.reason.len() > MAX_RELEASE_POLICY_ROTATION_REASON
            || self.reason.contains(['\r', '\n'])
        {
            return None;
        }
        let next = ReleaseAuthority::threshold(self.next_classical_pubkey, &self.next_policy)?;
        (next != self.previous).then_some(next)
    }

    pub fn next_authority(&self) -> Option<ReleaseAuthority> {
        self.checked_next_authority()
    }

    pub fn signing_digest(&self) -> Hash32 {
        let mut prev_key = [0u8; 33];
        prev_key[0] = self.previous.quantum_safe_key().scheme as u8;
        prev_key[1..].copy_from_slice(self.previous.commitment());
        let policy = self.next_policy.to_bytes();
        if let Some(ep) = self.rotation_epoch {
            let ep_bytes = ep.to_le_bytes();
            domain_hash_shake256_256(
                RELEASE_POLICY_ROTATION_EPOCH_DOMAIN,
                &[
                    self.previous.classical_pubkey(),
                    &prev_key,
                    &self.next_classical_pubkey,
                    &policy,
                    self.reason.as_bytes(),
                    &ep_bytes,
                ],
            )
        } else {
            domain_hash(
                RELEASE_POLICY_ROTATION_DOMAIN,
                &[
                    self.previous.classical_pubkey(),
                    &prev_key,
                    &self.next_classical_pubkey,
                    &policy,
                    self.reason.as_bytes(),
                ],
            )
        }
    }

    #[must_use]
    pub fn verify(&self) -> bool {
        if self.checked_next_authority().is_none() {
            return false;
        }
        let digest = self.signing_digest();
        if !self.previous.is_threshold() {
            return self
                .previous
                .verify_quantum_safe(digest.as_bytes(), &self.authority_sig);
        }
        let Some(Signature::Multisig { policy, .. }) = Signature::from_bytes(&self.authority_sig)
        else {
            return false;
        };
        let Some(need) = release_group_change_threshold(policy.members().len()) else {
            return false;
        };
        let classical_rotated = self.next_classical_pubkey != *self.previous.classical_pubkey();
        self.previous
            .verify_quantum_safe_at(digest.as_bytes(), &self.authority_sig, need)
            && allowed_group_change(
                policy.members(),
                self.next_policy.members(),
                classical_rotated,
            )
    }

    pub fn attach_authority_signature(&mut self, signature: &Signature) -> bool {
        let mut signed = self.clone();
        signed.authority_sig = signature.to_bytes();
        if !signed.verify() {
            return false;
        }
        *self = signed;
        true
    }

    /// Attaches raw agile signature bytes (e.g. from [`sign_agile_envelope`]) and verifies the
    /// rotation before mutating `self`.
    pub fn attach_authority_signature_bytes(&mut self, sig_bytes: Vec<u8>) -> bool {
        let mut signed = self.clone();
        signed.authority_sig = sig_bytes;
        if !signed.verify() {
            return false;
        }
        *self = signed;
        true
    }

    pub fn sign_as_single_signer(&mut self, master_seed: &[u8; 32]) -> bool {
        if self.previous != ReleaseAuthority::single_signer(master_seed) {
            return false;
        }
        let (mut keypair, _) = derive_hybrid_release_keypair(master_seed);
        let Some(sig) = keypair.sign_publishing_key_bundle(self.signing_digest().as_bytes()) else {
            return false;
        };
        self.attach_authority_signature(&sig)
    }

    /// Signs a single-signer rotation using a post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) founder
    /// authority derived from `master_seed` (`[E-04]`).
    pub fn sign_as_single_signer_slh_dsa_256s(&mut self, master_seed: &[u8; 32]) -> bool {
        if self.previous != ReleaseAuthority::single_signer_slh_dsa_256s(master_seed) {
            return false;
        }
        let (mut keypair, _) = derive_slh_dsa_256s_release_keypair(master_seed);
        let Ok(sig_bytes) = sign_agile_envelope(&mut keypair, self.signing_digest().as_bytes())
        else {
            return false;
        };
        self.attach_authority_signature_bytes(sig_bytes)
    }

    /// Signs a single-signer rotation using any agile PQ keypair matching `self.previous`.
    pub fn sign_as_single_signer_with_keypair(&mut self, keypair: &mut Keypair) -> bool {
        if self.previous.is_threshold() || keypair.public_key() != *self.previous.quantum_safe_key()
        {
            return false;
        }
        let Ok(sig_bytes) = sign_agile_envelope(keypair, self.signing_digest().as_bytes()) else {
            return false;
        };
        self.attach_authority_signature_bytes(sig_bytes)
    }

    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(
            512usize.saturating_add(self.authority_sig.len().saturating_mul(2)),
        );
        out.push_str(&format!("format={RELEASE_POLICY_ROTATION_FORMAT}\n"));
        out.push_str(&format!(
            "previous_classical={}\n",
            self.previous.classical_pubkey_hex()
        ));
        out.push_str(&format!(
            "previous_authority={}\n",
            self.previous.authority_key_hex()
        ));
        out.push_str(&format!(
            "next_classical={}\n",
            hex_encode(&self.next_classical_pubkey)
        ));
        out.push_str(&format!(
            "next_policy={}\n",
            hex_encode(&self.next_policy.to_bytes())
        ));
        if let Some(ep) = self.rotation_epoch {
            out.push_str(&format!("rotation_epoch={ep}\n"));
        }
        out.push_str(&format!("reason={}\n", self.reason));
        if !self.authority_sig.is_empty() {
            out.push_str(&format!(
                "authority_sig={}\n",
                hex_encode(&self.authority_sig)
            ));
        }
        out
    }

    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_POLICY_ROTATION_BYTES {
            return None;
        }
        let mut seen = BTreeSet::new();
        let (
            mut format_ok,
            mut prev_c,
            mut prev_a,
            mut next_c,
            mut policy,
            mut rotation_epoch,
            mut reason,
            mut sig,
        ) = (false, None, None, None, None, None, None, Vec::new());
        let mut field_lines = 0usize;
        let mut comment_lines = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                comment_lines = comment_lines.checked_add(1)?;
                if comment_lines > MAX_RELEASE_POLICY_ROTATION_LINES {
                    return None;
                }
                continue;
            }
            field_lines = field_lines.checked_add(1)?;
            if field_lines > MAX_RELEASE_POLICY_ROTATION_LINES {
                return None;
            }
            let (key, val) = line.split_once('=')?;
            let (key, val) = (key.trim(), val.trim());
            if !seen.insert(key) {
                return None;
            }
            match key {
                "format" => format_ok = val == RELEASE_POLICY_ROTATION_FORMAT,
                "previous_classical" => {
                    if val.len() != 64 {
                        return None;
                    }
                    prev_c = Some(val.to_owned());
                }
                "previous_authority" => {
                    if val.len() != 66 {
                        return None;
                    }
                    prev_a = Some(val.to_owned());
                }
                "next_classical" => next_c = Some(decode_hex_32(val)?),
                "next_policy" => {
                    let raw = decode_hex_bounded(val, 2, MAX_MULTISIG_POLICY_BYTES)?;
                    let (p, used) = MultisigPolicy::from_bytes_prefix(&raw)?;
                    if used != raw.len() || p.members().len() > MAX_RELEASE_POLICY_SIGNERS {
                        return None;
                    }
                    policy = Some(p);
                }
                "rotation_epoch" => rotation_epoch = Some(val.parse::<u64>().ok()?),
                "reason" => {
                    if val.len() > MAX_RELEASE_POLICY_ROTATION_REASON {
                        return None;
                    }
                    reason = Some(val.to_owned());
                }
                "authority_sig" => {
                    sig = decode_hex_bounded(val, 1, MAX_RELEASE_MULTISIG_SIG_BYTES)?;
                }
                _ => return None,
            }
        }
        if !format_ok {
            return None;
        }
        let rotation = Self {
            previous: ReleaseAuthority::from_hex(&prev_c?, &prev_a?)?,
            next_classical_pubkey: next_c?,
            next_policy: policy?,
            reason: reason.unwrap_or_default(),
            rotation_epoch,
            authority_sig: sig,
        };
        rotation.checked_next_authority().map(|_| rotation)
    }
}

fn allowed_group_change(
    previous: &[PublicKey],
    next: &[PublicKey],
    classical_rotated: bool,
) -> bool {
    let removed = previous.iter().filter(|m| !next.contains(m)).count();
    let added = next.iter().filter(|m| !previous.contains(m)).count();
    matches!((removed, added), (0, 1) | (1, 0) | (1, 1))
        || (classical_rotated && removed == 0 && added == 0)
}

/// Finalized on-chain pre-sunset seal proof anchoring a single-signer founder
/// [`ReleasePolicyRotation`] before [`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`] (`P-C05`).
///
/// Once `current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`, a compromised single founder key
/// cannot forge a backdated `rotation_epoch: Some(1)` rotation because it cannot retroactively
/// produce a BFT-certified [`SealHeader`] at `epoch < FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`
/// committing to the forged rotation's [`ReleasePolicyRotation::signing_digest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreSunsetAnchor {
    pub header: SealHeader,
    pub certificate: SealCertificate,
}

impl PreSunsetAnchor {
    /// Canonical 36-byte `SealHeader::extensions` record committing a seal to `rotation_digest`.
    pub fn extension_commitment(rotation_digest: &Hash32) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[..4].copy_from_slice(&PRE_SUNSET_ROTATION_EXT_MAGIC);
        out[4..].copy_from_slice(rotation_digest.as_bytes());
        out
    }

    /// Appends the canonical pre-sunset rotation commitment for `rotation` to `header.extensions`
    /// if room remains within [`MAX_SEAL_HEADER_EXTENSIONS_BYTES`].
    pub fn append_to_seal_header(
        header: &mut SealHeader,
        rotation: &ReleasePolicyRotation,
    ) -> bool {
        let record = Self::extension_commitment(&rotation.signing_digest());
        if header.extensions.len().saturating_add(record.len()) > MAX_SEAL_HEADER_EXTENSIONS_BYTES {
            return false;
        }
        header.extensions.extend_from_slice(&record);
        true
    }

    /// Returns `true` iff `header.extensions` carries a canonical `XCRP || rotation_digest` record.
    pub fn header_commits_rotation(header: &SealHeader, rotation_digest: &Hash32) -> bool {
        header.extensions.windows(36).any(|w| {
            w[..4] == PRE_SUNSET_ROTATION_EXT_MAGIC
                && ct_eq_slice(&w[4..], rotation_digest.as_bytes())
        })
    }

    /// Fallible canonical V6 seal header id (`"XCR.MESH.SEAL.V6"`) matching
    /// `xcr_epoch_kernel::seal::try_seal_header_id`, failing closed on encoding overflow.
    pub fn try_seal_header_id(
        chain: &ChainDomain,
        header: &SealHeader,
    ) -> Result<Hash32, xcr_codec::wire::WireError> {
        let mut bytes = Vec::with_capacity(header.encoded_len());
        header.try_encode_into(&mut bytes)?;
        Ok(chain_domain_hash("XCR.MESH.SEAL.V6", chain, &[&bytes]))
    }

    /// Computes the canonical V6 seal header id (`"XCR.MESH.SEAL.V6"`) matching
    /// `xcr_epoch_kernel::seal::seal_header_id`.
    #[must_use]
    pub fn seal_header_id(chain: &ChainDomain, header: &SealHeader) -> Hash32 {
        Self::try_seal_header_id(chain, header).unwrap_or(Hash32::ZERO)
    }

    /// Fallible canonical V6 seal id for this anchor on `chain`.
    pub fn try_seal_id(&self, chain: &ChainDomain) -> Result<Hash32, xcr_codec::wire::WireError> {
        Self::try_seal_header_id(chain, &self.header)
    }

    /// Computes this anchor's canonical V6 seal id on `chain`.
    #[must_use]
    pub fn seal_id(&self, chain: &ChainDomain) -> Hash32 {
        Self::seal_header_id(chain, &self.header)
    }

    /// Verifies that this anchor's `header` was sealed strictly before
    /// [`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`], is at or after `rotation.rotation_epoch`, commits to
    /// `rotation.signing_digest()`, and carries a valid BFT [`SealCertificate`] under `committee`.
    #[must_use]
    pub fn verify_for_rotation(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        rotation: &ReleasePolicyRotation,
    ) -> bool {
        if self.header.epoch.0 >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS {
            return false;
        }
        if let Some(rot_ep) = rotation.rotation_epoch
            && rot_ep > self.header.epoch.0
        {
            return false;
        }
        let rot_digest = rotation.signing_digest();
        if !Self::header_commits_rotation(&self.header, &rot_digest) {
            return false;
        }
        let Ok(seal_id) = self.try_seal_id(chain) else {
            return false;
        };
        self.certificate.epoch == self.header.epoch
            && self.certificate.seal_id == seal_id
            && self.certificate.verify(chain, committee)
    }

    /// Verifies that this anchor's pre-sunset `header` commits to `rotation` and matches an
    /// already-verified finalized on-chain `trusted_seal_id`.
    #[must_use]
    pub fn verify_against_trusted_seal(
        &self,
        chain: &ChainDomain,
        trusted_seal_id: &Hash32,
        rotation: &ReleasePolicyRotation,
    ) -> bool {
        if self.header.epoch.0 >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS {
            return false;
        }
        if let Some(rot_ep) = rotation.rotation_epoch
            && rot_ep > self.header.epoch.0
        {
            return false;
        }
        let rot_digest = rotation.signing_digest();
        if !Self::header_commits_rotation(&self.header, &rot_digest) {
            return false;
        }
        let Ok(seal_id) = self.try_seal_id(chain) else {
            return false;
        };
        ct_eq_slice(seal_id.as_bytes(), trusted_seal_id.as_bytes())
    }
}

/// Compacted checkpoint summarizing an arbitrarily long prefix of verified
/// [`ReleasePolicyRotation`]s (`[S3-03]`, `P-C05`, `S2-4.3`, `S4-07`).
///
/// Carries a bounded recent window of retired [`Self::seen_authority_hashes`] (up to
/// `MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1`, always including `root` and `checkpoint_authority`)
/// plus a 32-byte rolling SHAKE256 accumulator [`Self::retired_authorities_root`] committing to
/// every older evicted authority beyond that window, and either:
/// 1. The verifiable [`Self::proof_rotations`] chain linking `root` to `checkpoint_authority`
///    (verified via [`Self::verify_checkpoint_against_root`]), or
/// 2. A pruned seal-anchored checkpoint (`proof_rotations` cleared via
///    [`Self::pruned_for_seal_anchor`] / [`Self::pruned_for_seal_anchor_at_epoch`]) verified
///    against a finalized on-chain [`SealHeader`] + [`SealCertificate`] committing to
///    [`Self::checkpoint_digest`] via [`Self::verify_checkpoint_with_seal_anchor`] or
///    [`Self::verify_checkpoint_with_trusted_digest`] (supporting unlimited `compacted_rotations`
///    across 1,000+ years without exceeding [`MAX_RELEASE_AUTHORITY_CHECKPOINT_TEXT_BYTES`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAuthorityCheckpoint {
    pub root: ReleaseAuthority,
    pub checkpoint_authority: ReleaseAuthority,
    pub compacted_rotations: u64,
    pub last_compacted_epoch: Option<u64>,
    pub policy_chain_hash: Hash32,
    pub anchor_seal_hash: Option<Hash32>,
    /// Optional finalized on-chain seal epoch anchoring this checkpoint (`S4-07`).
    pub seal_anchor_epoch: Option<u64>,
    /// Rolling SHAKE256 accumulator committing to all retired authorities evicted beyond the
    /// bounded `seen_authority_hashes` window (`Hash32::ZERO` while `<= 4,096` rotations have
    /// been compacted, `S2-4.3` / `S4-07`).
    pub retired_authorities_root: Hash32,
    /// Bounded canonical recent window of retired authority fingerprints (including `root` and
    /// `checkpoint_authority`), preventing revoked-key reuse after compaction (`P-C05`).
    pub seen_authority_hashes: Vec<Hash32>,
    /// Compacted rotation chain proving `root -> ... -> checkpoint_authority`. Empty when
    /// `compacted_rotations == 0` or when pruned for external on-chain seal verification (`P-C05`).
    pub proof_rotations: Vec<ReleasePolicyRotation>,
}

impl ReleaseAuthorityCheckpoint {
    /// Deterministic domain-separated digest committing to every security-relevant checkpoint
    /// field — `root`, `checkpoint_authority`, `compacted_rotations`, `last_compacted_epoch`,
    /// `policy_chain_hash`, `retired_authorities_root` (when non-zero), and the exact
    /// chronological FIFO `seen_authority_hashes` sequence (`P-C05`, `S2-4.3`, `CR-07`).
    pub fn checkpoint_digest(&self) -> Hash32 {
        let root_fp = ReleaseAuthorityChain::authority_fingerprint(&self.root);
        let ck_fp = ReleaseAuthorityChain::authority_fingerprint(&self.checkpoint_authority);
        let count_bytes = self.compacted_rotations.to_le_bytes();
        let (has_ep, ep_bytes) = match self.last_compacted_epoch {
            Some(ep) => ([1u8], ep.to_le_bytes()),
            None => ([0u8], 0u64.to_le_bytes()),
        };
        let mut seen_dedup = BTreeSet::new();
        let mut ordered_seen: Vec<[u8; 32]> = Vec::with_capacity(self.seen_authority_hashes.len());
        for h in &self.seen_authority_hashes {
            if seen_dedup.insert(h.0) {
                ordered_seen.push(h.0);
            }
        }
        let seen_len = (ordered_seen.len() as u64).to_le_bytes();
        let mut seen_flat = Vec::with_capacity(ordered_seen.len() * 32);
        for h in &ordered_seen {
            seen_flat.extend_from_slice(h);
        }
        if self.retired_authorities_root == Hash32::ZERO {
            domain_hash_shake256_256(
                RELEASE_POLICY_CHAIN_HASH_DOMAIN,
                &[
                    b"checkpoint_v2",
                    root_fp.as_bytes(),
                    ck_fp.as_bytes(),
                    &count_bytes,
                    &has_ep,
                    &ep_bytes,
                    self.policy_chain_hash.as_bytes(),
                    &seen_len,
                    &seen_flat,
                ],
            )
        } else {
            domain_hash_shake256_256(
                RELEASE_POLICY_CHAIN_HASH_DOMAIN,
                &[
                    b"checkpoint_v3",
                    root_fp.as_bytes(),
                    ck_fp.as_bytes(),
                    &count_bytes,
                    &has_ep,
                    &ep_bytes,
                    self.policy_chain_hash.as_bytes(),
                    self.retired_authorities_root.as_bytes(),
                    &seen_len,
                    &seen_flat,
                ],
            )
        }
    }

    /// Canonical 36-byte `SealHeader::extensions` record committing a finalized seal to this
    /// checkpoint's [`Self::checkpoint_digest`].
    pub fn seal_extension_commitment(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[..4].copy_from_slice(&CHECKPOINT_SEAL_EXT_MAGIC);
        out[4..].copy_from_slice(self.checkpoint_digest().as_bytes());
        out
    }

    /// Appends this checkpoint's `XCRC || checkpoint_digest` commitment to `header.extensions` if
    /// room remains within [`MAX_SEAL_HEADER_EXTENSIONS_BYTES`].
    pub fn append_to_seal_header(&self, header: &mut SealHeader) -> bool {
        let record = self.seal_extension_commitment();
        if header.extensions.len().saturating_add(record.len()) > MAX_SEAL_HEADER_EXTENSIONS_BYTES {
            return false;
        }
        header.extensions.extend_from_slice(&record);
        true
    }

    /// Returns `true` iff `header.extensions` carries `XCRC || checkpoint_digest`.
    pub fn header_commits_checkpoint(header: &SealHeader, checkpoint_digest: &Hash32) -> bool {
        header.extensions.windows(36).any(|w| {
            w[..4] == CHECKPOINT_SEAL_EXT_MAGIC
                && ct_eq_slice(&w[4..], checkpoint_digest.as_bytes())
        })
    }

    /// Returns a compact copy with `proof_rotations` cleared (while retaining
    /// `seen_authority_hashes`, `retired_authorities_root`, and `checkpoint_digest()`), suitable
    /// for persistence and gossip once an on-chain finalized seal commits to
    /// [`Self::checkpoint_digest`].
    pub fn pruned_for_seal_anchor(&self, anchor_seal_id: Hash32) -> Self {
        let mut out = self.clone();
        out.anchor_seal_hash = Some(anchor_seal_id);
        out.proof_rotations.clear();
        out
    }

    /// Like [`Self::pruned_for_seal_anchor`], also recording the finalized `seal_anchor_epoch`
    /// verified against `SealHeader::epoch` (`S4-07`).
    pub fn pruned_for_seal_anchor_at_epoch(
        &self,
        anchor_seal_id: Hash32,
        seal_anchor_epoch: EpochId,
    ) -> Self {
        let mut out = self.pruned_for_seal_anchor(anchor_seal_id);
        out.seal_anchor_epoch = Some(seal_anchor_epoch.0);
        out
    }

    /// Cryptographically verifies that this checkpoint derives validly from `expected_root` via
    /// its embedded [`Self::proof_rotations`] chain, that every retired authority in
    /// [`Self::seen_authority_hashes`] matches the exact replayed set, and that any founder
    /// rotation satisfies [`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`] (requiring a verified
    /// [`PreSunsetAnchor`] whenever `current_epoch` or the checkpoint reaches Year 10, `P-C05`).
    pub fn verify_checkpoint_against_root(
        &self,
        expected_root: &ReleaseAuthority,
        current_epoch: Option<EpochId>,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> Result<(), RotationRefused> {
        self.verify_checkpoint_against_root_inner(
            expected_root,
            current_epoch,
            pre_sunset_anchor,
            None,
        )
    }

    fn verify_checkpoint_against_root_inner(
        &self,
        expected_root: &ReleaseAuthority,
        current_epoch: Option<EpochId>,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
        trusted_pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &Hash32)>,
    ) -> Result<(), RotationRefused> {
        if self.root != *expected_root || self.retired_authorities_root != Hash32::ZERO {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        let expected_count = usize::try_from(self.compacted_rotations)
            .map_err(|_| RotationRefused::UnverifiedCheckpoint)?;
        if expected_count > MAX_RELEASE_POLICY_REPLAY_ROTATIONS
            || self.proof_rotations.len() != expected_count
        {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        let max_chain_ep = self
            .last_compacted_epoch
            .into_iter()
            .chain(self.proof_rotations.iter().filter_map(|r| r.rotation_epoch))
            .max();
        let eval_epoch = match (current_epoch, max_chain_ep) {
            (Some(cur), _) => Some(cur.0),
            (None, Some(ep)) if ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS => Some(ep),
            (None, _) => None,
        };
        let mut replayed = ReleaseAuthorityChain::new(*expected_root);
        for rot in &self.proof_rotations {
            replayed.extend_checked(
                rot.clone(),
                eval_epoch,
                pre_sunset_anchor,
                trusted_pre_sunset_anchor,
            )?;
        }
        if *replayed.head() != self.checkpoint_authority
            || replayed.total_rotations() != self.compacted_rotations
            || replayed.last_rotation_epoch() != self.last_compacted_epoch
            || replayed.policy_chain_hash() != self.policy_chain_hash
        {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        let mut expected_seen_order = Vec::with_capacity(replayed.seen_authority_hashes.len());
        let mut emitted = BTreeSet::new();
        let root_fp = ReleaseAuthorityChain::authority_fingerprint(&replayed.root);
        if emitted.insert(root_fp) {
            expected_seen_order.push(root_fp);
        }
        for &fp in &replayed.checkpoint_seen_authority_order {
            if emitted.insert(fp) {
                expected_seen_order.push(fp);
            }
        }
        for auth in &replayed.authorities {
            let fp = ReleaseAuthorityChain::authority_fingerprint(auth);
            if emitted.insert(fp) {
                expected_seen_order.push(fp);
            }
        }
        if self.seen_authority_hashes != expected_seen_order {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        Ok(())
    }

    fn verify_seen_authority_structural_invariants(&self) -> Result<(), RotationRefused> {
        let root_fp = ReleaseAuthorityChain::authority_fingerprint(&self.root);
        let ck_fp = ReleaseAuthorityChain::authority_fingerprint(&self.checkpoint_authority);
        if self.seen_authority_hashes.len() > MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1 {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        let mut seen = BTreeSet::new();
        for &fp in &self.seen_authority_hashes {
            if !seen.insert(fp) {
                return Err(RotationRefused::UnverifiedCheckpoint);
            }
        }
        if !seen.contains(&root_fp) || !seen.contains(&ck_fp) {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        if self.compacted_rotations == 0 {
            if self.checkpoint_authority != self.root
                || seen.len() != 1
                || self.last_compacted_epoch.is_some()
                || self.retired_authorities_root != Hash32::ZERO
                || self.policy_chain_hash != ReleaseAuthorityChain::initial_chain_hash(&self.root)
            {
                return Err(RotationRefused::UnverifiedCheckpoint);
            }
        } else if self.checkpoint_authority == self.root
            || seen.len() < 2
            || (self.compacted_rotations > MAX_RELEASE_POLICY_REPLAY_ROTATIONS as u64
                && self.retired_authorities_root == Hash32::ZERO)
        {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        Ok(())
    }

    /// Verifies a (possibly pruned) checkpoint against a finalized on-chain [`SealHeader`] and
    /// BFT [`SealCertificate`] committing to [`Self::checkpoint_digest`] (`P-C05`, `S2-4.3`, `S4-07`).
    ///
    /// Accepts arbitrary `compacted_rotations: u64` (`> 4,096`) when `proof_rotations` are pruned
    /// and evicted authorities are accumulated into [`Self::retired_authorities_root`].
    pub fn verify_checkpoint_with_seal_anchor(
        &self,
        expected_root: &ReleaseAuthority,
        seal_header: &SealHeader,
        seal_cert: &SealCertificate,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> Result<(), RotationRefused> {
        if self.root != *expected_root {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        if let Some(ep) = self.seal_anchor_epoch
            && ep != seal_header.epoch.0
        {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        self.verify_seen_authority_structural_invariants()?;
        let digest = self.checkpoint_digest();
        if !Self::header_commits_checkpoint(seal_header, &digest) {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        let Ok(seal_id) = PreSunsetAnchor::try_seal_header_id(chain, seal_header) else {
            return Err(RotationRefused::UnverifiedCheckpoint);
        };
        if self.anchor_seal_hash != Some(seal_id)
            || seal_cert.epoch != seal_header.epoch
            || seal_cert.seal_id != seal_id
            || !seal_cert.verify(chain, committee)
        {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        Ok(())
    }

    /// Verifies a (possibly pruned) checkpoint against an already-verified on-chain
    /// `trusted_checkpoint_digest` (`P-C05`).
    pub fn verify_checkpoint_with_trusted_digest(
        &self,
        expected_root: &ReleaseAuthority,
        trusted_checkpoint_digest: &Hash32,
    ) -> Result<(), RotationRefused> {
        if self.root != *expected_root {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        self.verify_seen_authority_structural_invariants()?;
        if !ct_eq_slice(
            self.checkpoint_digest().as_bytes(),
            trusted_checkpoint_digest.as_bytes(),
        ) {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        Ok(())
    }

    fn encode_inline_proof_rotation(rot: &ReleasePolicyRotation) -> String {
        let ep = match rot.rotation_epoch {
            Some(e) => format!("{e}"),
            None => "-".to_owned(),
        };
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            rot.previous.classical_pubkey_hex(),
            rot.previous.authority_key_hex(),
            hex_encode(&rot.next_classical_pubkey),
            hex_encode(&rot.next_policy.to_bytes()),
            ep,
            hex_encode(rot.reason.as_bytes()),
            hex_encode(&rot.authority_sig),
        )
    }

    fn decode_inline_proof_rotation(val: &str) -> Option<ReleasePolicyRotation> {
        let mut parts = val.split('|');
        let prev_c = parts.next()?;
        let prev_a = parts.next()?;
        let next_c = parts.next()?;
        let policy_hex = parts.next()?;
        let ep_raw = parts.next()?;
        let reason_hex = parts.next()?;
        let sig_hex = parts.next()?;
        if parts.next().is_some() || prev_c.len() != 64 || prev_a.len() != 66 {
            return None;
        }
        let previous = ReleaseAuthority::from_hex(prev_c, prev_a)?;
        let next_classical_pubkey = decode_hex_32(next_c)?;
        let policy_raw = decode_hex_bounded(policy_hex, 2, MAX_MULTISIG_POLICY_BYTES)?;
        let (next_policy, used) = MultisigPolicy::from_bytes_prefix(&policy_raw)?;
        if used != policy_raw.len() || next_policy.members().len() > MAX_RELEASE_POLICY_SIGNERS {
            return None;
        }
        let rotation_epoch = if ep_raw == "-" {
            None
        } else {
            Some(ep_raw.parse::<u64>().ok()?)
        };
        let reason_bytes = decode_hex_bounded(reason_hex, 0, MAX_RELEASE_POLICY_ROTATION_REASON)?;
        let reason = String::from_utf8(reason_bytes).ok()?;
        let authority_sig = if sig_hex.is_empty() {
            Vec::new()
        } else {
            decode_hex_bounded(sig_hex, 1, MAX_RELEASE_MULTISIG_SIG_BYTES)?
        };
        let rot = ReleasePolicyRotation {
            previous,
            next_classical_pubkey,
            next_policy,
            reason,
            rotation_epoch,
            authority_sig,
        };
        rot.checked_next_authority().map(|_| rot)
    }

    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(
            512 + self.seen_authority_hashes.len() * 80 + self.proof_rotations.len() * 1024,
        );
        out.push_str(&format!("format={RELEASE_AUTHORITY_CHECKPOINT_FORMAT}\n"));
        out.push_str(&format!(
            "root_classical={}\n",
            self.root.classical_pubkey_hex()
        ));
        out.push_str(&format!(
            "root_authority={}\n",
            self.root.authority_key_hex()
        ));
        out.push_str(&format!(
            "checkpoint_classical={}\n",
            self.checkpoint_authority.classical_pubkey_hex()
        ));
        out.push_str(&format!(
            "checkpoint_authority={}\n",
            self.checkpoint_authority.authority_key_hex()
        ));
        out.push_str(&format!(
            "compacted_rotations={}\n",
            self.compacted_rotations
        ));
        if let Some(ep) = self.last_compacted_epoch {
            out.push_str(&format!("last_compacted_epoch={ep}\n"));
        }
        out.push_str(&format!(
            "policy_chain_hash={}\n",
            self.policy_chain_hash.to_hex()
        ));
        if let Some(seal) = self.anchor_seal_hash {
            out.push_str(&format!("anchor_seal_hash={}\n", seal.to_hex()));
        }
        if let Some(ep) = self.seal_anchor_epoch {
            out.push_str(&format!("seal_anchor_epoch={ep}\n"));
        }
        if self.retired_authorities_root != Hash32::ZERO {
            out.push_str(&format!(
                "retired_authorities_root={}\n",
                self.retired_authorities_root.to_hex()
            ));
        }
        for fp in &self.seen_authority_hashes {
            out.push_str(&format!("seen_authority={}\n", fp.to_hex()));
        }
        for rot in &self.proof_rotations {
            out.push_str("proof_rotation=");
            out.push_str(&Self::encode_inline_proof_rotation(rot));
            out.push('\n');
        }
        out
    }

    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_AUTHORITY_CHECKPOINT_TEXT_BYTES {
            return None;
        }
        let mut seen_scalars = BTreeSet::new();
        let mut format_ok = false;
        let (mut root_c, mut root_a, mut ck_c, mut ck_a) = (None, None, None, None);
        let mut compacted_rotations = None;
        let mut last_compacted_epoch = None;
        let mut policy_chain_hash = None;
        let mut anchor_seal_hash = None;
        let mut seal_anchor_epoch = None;
        let mut retired_authorities_root = Hash32::ZERO;
        let mut seen_authority_hashes = Vec::new();
        let mut seen_authority_dedup = BTreeSet::new();
        let mut proof_rotations = Vec::new();
        let max_lines = 24 + 2 * (MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1);
        let mut lines = 0usize;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            lines = lines.checked_add(1)?;
            if lines > max_lines {
                return None;
            }
            let (k, v) = line.split_once('=')?;
            let (k, v) = (k.trim(), v.trim());
            match k {
                "seen_authority" => {
                    if seen_authority_hashes.len() > MAX_RELEASE_POLICY_REPLAY_ROTATIONS {
                        return None;
                    }
                    let fp = Hash32(decode_hex_32(v)?);
                    if !seen_authority_dedup.insert(fp) {
                        return None;
                    }
                    seen_authority_hashes.push(fp);
                }
                "proof_rotation" => {
                    if proof_rotations.len() >= MAX_RELEASE_POLICY_REPLAY_ROTATIONS {
                        return None;
                    }
                    proof_rotations.push(Self::decode_inline_proof_rotation(v)?);
                }
                _ => {
                    if !seen_scalars.insert(k) {
                        return None;
                    }
                    match k {
                        "format" => format_ok = v == RELEASE_AUTHORITY_CHECKPOINT_FORMAT,
                        "root_classical" => root_c = Some(v),
                        "root_authority" => root_a = Some(v),
                        "checkpoint_classical" => ck_c = Some(v),
                        "checkpoint_authority" => ck_a = Some(v),
                        "compacted_rotations" => compacted_rotations = Some(v.parse::<u64>().ok()?),
                        "last_compacted_epoch" => {
                            last_compacted_epoch = Some(v.parse::<u64>().ok()?)
                        }
                        "policy_chain_hash" => policy_chain_hash = Some(Hash32(decode_hex_32(v)?)),
                        "anchor_seal_hash" => anchor_seal_hash = Some(Hash32(decode_hex_32(v)?)),
                        "seal_anchor_epoch" => seal_anchor_epoch = Some(v.parse::<u64>().ok()?),
                        "retired_authorities_root" => {
                            retired_authorities_root = Hash32(decode_hex_32(v)?)
                        }
                        _ => return None,
                    }
                }
            }
        }
        if !format_ok {
            return None;
        }
        Some(Self {
            root: ReleaseAuthority::from_hex(root_c?, root_a?)?,
            checkpoint_authority: ReleaseAuthority::from_hex(ck_c?, ck_a?)?,
            compacted_rotations: compacted_rotations?,
            last_compacted_epoch,
            policy_chain_hash: policy_chain_hash?,
            anchor_seal_hash,
            seal_anchor_epoch,
            retired_authorities_root,
            seen_authority_hashes,
            proof_rotations,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAuthorityChain {
    root: ReleaseAuthority,
    checkpoint_authority: ReleaseAuthority,
    compacted_rotations: u64,
    last_compacted_epoch: Option<u64>,
    last_rotation_epoch: Option<u64>,
    checkpoint_policy_chain_hash: Hash32,
    policy_chain_hash: Hash32,
    anchor_seal_hash: Option<Hash32>,
    seal_anchor_epoch: Option<u64>,
    retired_authorities_root: Hash32,
    compacted_proof_rotations: Vec<ReleasePolicyRotation>,
    checkpoint_seen_authority_hashes: BTreeSet<Hash32>,
    checkpoint_seen_authority_order: VecDeque<Hash32>,
    rotations: Vec<ReleasePolicyRotation>,
    authorities: Vec<ReleaseAuthority>,
    seen_authority_hashes: BTreeSet<Hash32>,
}

impl ReleaseAuthorityChain {
    pub(crate) fn authority_fingerprint(auth: &ReleaseAuthority) -> Hash32 {
        let scheme = [auth.quantum_safe_key().scheme as u8];
        domain_hash_shake256_256(
            RELEASE_AUTHORITY_FINGERPRINT_DOMAIN,
            &[auth.classical_pubkey(), &scheme, auth.commitment()],
        )
    }

    pub(crate) fn initial_chain_hash(root: &ReleaseAuthority) -> Hash32 {
        let fp = Self::authority_fingerprint(root);
        domain_hash_shake256_256(RELEASE_POLICY_CHAIN_HASH_DOMAIN, &[fp.as_bytes()])
    }

    pub(crate) fn fold_retired_authority(prev_root: &Hash32, evicted_fp: &Hash32) -> Hash32 {
        domain_hash_shake256_256(
            RELEASE_POLICY_CHAIN_HASH_DOMAIN,
            &[
                b"retired_authority_v1",
                prev_root.as_bytes(),
                evicted_fp.as_bytes(),
            ],
        )
    }

    fn record_compacted_authority_fp(&mut self, next_fp: Hash32) {
        let root_fp = Self::authority_fingerprint(&self.root);
        if self.checkpoint_seen_authority_hashes.insert(next_fp) && next_fp != root_fp {
            self.checkpoint_seen_authority_order.push_back(next_fp);
        }
        while self.checkpoint_seen_authority_hashes.len() > MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1
        {
            let Some(evicted) = self.checkpoint_seen_authority_order.pop_front() else {
                break;
            };
            if evicted == root_fp || evicted == next_fp {
                continue;
            }
            if self.checkpoint_seen_authority_hashes.remove(&evicted) {
                self.retired_authorities_root =
                    Self::fold_retired_authority(&self.retired_authorities_root, &evicted);
                if !self
                    .authorities
                    .iter()
                    .any(|a| Self::authority_fingerprint(a) == evicted)
                {
                    self.seen_authority_hashes.remove(&evicted);
                }
            }
        }
    }

    fn step_chain_hash(
        prev_hash: &Hash32,
        rotation: &ReleasePolicyRotation,
        next: &ReleaseAuthority,
    ) -> Hash32 {
        let rot_digest = rotation.signing_digest();
        let next_fp = Self::authority_fingerprint(next);
        let ep_bytes = rotation.rotation_epoch.unwrap_or(0).to_le_bytes();
        domain_hash_shake256_256(
            RELEASE_POLICY_CHAIN_HASH_DOMAIN,
            &[
                prev_hash.as_bytes(),
                rot_digest.as_bytes(),
                next_fp.as_bytes(),
                &ep_bytes,
            ],
        )
    }

    pub fn new(root: ReleaseAuthority) -> Self {
        let mut seen = BTreeSet::new();
        seen.insert(Self::authority_fingerprint(&root));
        let initial_hash = Self::initial_chain_hash(&root);
        Self {
            root,
            checkpoint_authority: root,
            compacted_rotations: 0,
            last_compacted_epoch: None,
            last_rotation_epoch: None,
            checkpoint_policy_chain_hash: initial_hash,
            policy_chain_hash: initial_hash,
            anchor_seal_hash: None,
            seal_anchor_epoch: None,
            retired_authorities_root: Hash32::ZERO,
            compacted_proof_rotations: Vec::new(),
            checkpoint_seen_authority_hashes: seen.clone(),
            checkpoint_seen_authority_order: VecDeque::new(),
            rotations: Vec::new(),
            authorities: vec![root],
            seen_authority_hashes: seen,
        }
    }

    fn from_verified_checkpoint_unchecked(checkpoint: ReleaseAuthorityCheckpoint) -> Self {
        let root_fp = Self::authority_fingerprint(&checkpoint.root);
        let ck_fp = Self::authority_fingerprint(&checkpoint.checkpoint_authority);
        let mut seen = BTreeSet::new();
        let mut order = VecDeque::new();
        for fp in checkpoint.seen_authority_hashes {
            if seen.insert(fp) && fp != root_fp && fp != ck_fp {
                order.push_back(fp);
            }
        }
        seen.insert(root_fp);
        seen.insert(ck_fp);
        if ck_fp != root_fp {
            order.push_back(ck_fp);
        }
        Self {
            root: checkpoint.root,
            checkpoint_authority: checkpoint.checkpoint_authority,
            compacted_rotations: checkpoint.compacted_rotations,
            last_compacted_epoch: checkpoint.last_compacted_epoch,
            last_rotation_epoch: checkpoint.last_compacted_epoch,
            checkpoint_policy_chain_hash: checkpoint.policy_chain_hash,
            policy_chain_hash: checkpoint.policy_chain_hash,
            anchor_seal_hash: checkpoint.anchor_seal_hash,
            seal_anchor_epoch: checkpoint.seal_anchor_epoch,
            retired_authorities_root: checkpoint.retired_authorities_root,
            compacted_proof_rotations: checkpoint.proof_rotations,
            checkpoint_seen_authority_hashes: seen.clone(),
            checkpoint_seen_authority_order: order,
            rotations: Vec::new(),
            authorities: vec![checkpoint.checkpoint_authority],
            seen_authority_hashes: seen,
        }
    }

    /// Verifies `checkpoint` against `expected_root` (enforcing `P-C05` founder-sunset anchoring
    /// when `current_epoch` or the checkpoint reaches Year 10) and restores all retired
    /// `seen_authority_hashes`.
    pub fn try_from_verified_checkpoint(
        checkpoint: ReleaseAuthorityCheckpoint,
        expected_root: &ReleaseAuthority,
        current_epoch: Option<EpochId>,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> Result<Self, RotationRefused> {
        checkpoint.verify_checkpoint_against_root(
            expected_root,
            current_epoch,
            pre_sunset_anchor,
        )?;
        Ok(Self::from_verified_checkpoint_unchecked(checkpoint))
    }

    /// Verifies a (possibly pruned) checkpoint against a finalized on-chain [`SealHeader`] and
    /// BFT [`SealCertificate`] committing to `checkpoint.checkpoint_digest()`, restoring all
    /// retired `seen_authority_hashes` (`P-C05`).
    pub fn try_from_sealed_checkpoint(
        checkpoint: ReleaseAuthorityCheckpoint,
        expected_root: &ReleaseAuthority,
        seal_header: &SealHeader,
        seal_cert: &SealCertificate,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> Result<Self, RotationRefused> {
        checkpoint.verify_checkpoint_with_seal_anchor(
            expected_root,
            seal_header,
            seal_cert,
            chain,
            committee,
        )?;
        Ok(Self::from_verified_checkpoint_unchecked(checkpoint))
    }

    /// Verifies a (possibly pruned) checkpoint against an already-verified on-chain
    /// `trusted_checkpoint_digest`, restoring all retired `seen_authority_hashes` (`P-C05`).
    pub fn try_from_trusted_checkpoint_digest(
        checkpoint: ReleaseAuthorityCheckpoint,
        expected_root: &ReleaseAuthority,
        trusted_checkpoint_digest: &Hash32,
    ) -> Result<Self, RotationRefused> {
        checkpoint
            .verify_checkpoint_with_trusted_digest(expected_root, trusted_checkpoint_digest)?;
        Ok(Self::from_verified_checkpoint_unchecked(checkpoint))
    }

    pub const fn root(&self) -> &ReleaseAuthority {
        &self.root
    }

    pub fn head(&self) -> &ReleaseAuthority {
        self.authorities.last().unwrap_or(&self.root)
    }

    pub fn rotations(&self) -> &[ReleasePolicyRotation] {
        &self.rotations
    }

    /// Number of rotations compacted out of the active rolling window into the checkpoint prefix.
    #[inline]
    pub const fn compacted_rotations(&self) -> u64 {
        self.compacted_rotations
    }

    /// Total verified rotations applied across the full lifetime of this chain (compacted + active).
    #[inline]
    pub fn total_rotations(&self) -> u64 {
        self.compacted_rotations
            .saturating_add(self.rotations.len() as u64)
    }

    /// Most recent signed `rotation_epoch` observed on this chain, if any.
    #[inline]
    pub const fn last_rotation_epoch(&self) -> Option<u64> {
        self.last_rotation_epoch
    }

    /// Cumulative SHAKE256 hash committing to the root authority and every verified rotation.
    #[inline]
    pub const fn policy_chain_hash(&self) -> Hash32 {
        self.policy_chain_hash
    }

    /// Rolling SHAKE256 accumulator committing to all retired authorities evicted beyond the
    /// bounded recent `seen_authority_hashes` window (`Hash32::ZERO` while `<= 4,096` rotations
    /// have been compacted, `S2-4.3`).
    #[inline]
    pub const fn retired_authorities_root(&self) -> Hash32 {
        self.retired_authorities_root
    }

    /// Finalized on-chain seal epoch anchoring this chain's checkpoint, if anchored (`S4-07`).
    #[inline]
    pub const fn seal_anchor_epoch(&self) -> Option<u64> {
        self.seal_anchor_epoch
    }

    /// Returns `true` iff `authority` has already appeared in this chain (root, compacted recent
    /// window, or active window), preventing revoked-key reuse (`P-C05`).
    pub fn has_seen_authority(&self, authority: &ReleaseAuthority) -> bool {
        self.seen_authority_hashes
            .contains(&Self::authority_fingerprint(authority))
    }

    /// Returns a verified [`ReleaseAuthorityCheckpoint`] representing the compacted prefix of this
    /// chain, including the bounded `seen_authority_hashes` window in exact chronological FIFO
    /// order (`root_fp` followed by `checkpoint_seen_authority_order`, excluding duplicates,
    /// `CR-07`), `retired_authorities_root`, `seal_anchor_epoch`, and any retained
    /// `proof_rotations`.
    pub fn checkpoint(&self) -> ReleaseAuthorityCheckpoint {
        let root_fp = Self::authority_fingerprint(&self.root);
        let mut emitted = BTreeSet::new();
        let mut seen_authority_hashes =
            Vec::with_capacity(self.checkpoint_seen_authority_hashes.len());
        if self.checkpoint_seen_authority_hashes.contains(&root_fp) && emitted.insert(root_fp) {
            seen_authority_hashes.push(root_fp);
        }
        for &fp in &self.checkpoint_seen_authority_order {
            if self.checkpoint_seen_authority_hashes.contains(&fp) && emitted.insert(fp) {
                seen_authority_hashes.push(fp);
            }
        }
        // Defensive fallback if any entry existed in the set without an order slot.
        for &fp in &self.checkpoint_seen_authority_hashes {
            if emitted.insert(fp) {
                seen_authority_hashes.push(fp);
            }
        }
        ReleaseAuthorityCheckpoint {
            root: self.root,
            checkpoint_authority: self.checkpoint_authority,
            compacted_rotations: self.compacted_rotations,
            last_compacted_epoch: self.last_compacted_epoch,
            policy_chain_hash: self.checkpoint_policy_chain_hash,
            anchor_seal_hash: self.anchor_seal_hash,
            seal_anchor_epoch: self.seal_anchor_epoch,
            retired_authorities_root: self.retired_authorities_root,
            seen_authority_hashes,
            proof_rotations: self.compacted_proof_rotations.clone(),
        }
    }

    /// Compacts all active rotations into a finalized checkpoint anchored to `seal_header_hash`,
    /// resetting the active rolling window to zero while preserving `head()`, `total_rotations()`,
    /// `last_rotation_epoch()`, `policy_chain_hash()`, bounded `seen_authority_hashes`,
    /// `retired_authorities_root`, and `proof_rotations`.
    pub fn compact_and_anchor(&mut self, seal_header_hash: Hash32) -> ReleaseAuthorityCheckpoint {
        let head = *self.head();
        let active_len = self.rotations.len() as u64;
        let drained = core::mem::take(&mut self.rotations);
        for rot in drained {
            if let Some(next) = rot.next_authority() {
                self.checkpoint_policy_chain_hash =
                    Self::step_chain_hash(&self.checkpoint_policy_chain_hash, &rot, &next);
                self.record_compacted_authority_fp(Self::authority_fingerprint(&next));
            }
            if self.compacted_proof_rotations.len() < MAX_RELEASE_POLICY_REPLAY_ROTATIONS {
                self.compacted_proof_rotations.push(rot);
            }
        }
        self.compacted_rotations = self.compacted_rotations.saturating_add(active_len);
        self.checkpoint_authority = head;
        self.last_compacted_epoch = self.last_rotation_epoch;
        self.anchor_seal_hash = Some(seal_header_hash);
        self.authorities.clear();
        self.authorities.push(head);
        self.checkpoint()
    }

    /// Compacts all active rotations into a seal-anchored checkpoint at `seal_anchor_epoch` and
    /// prunes `compacted_proof_rotations` to empty (`S2-4.3` / `S4-07`), keeping serialized text
    /// compact well below `MAX_RELEASE_AUTHORITY_CHECKPOINT_TEXT_BYTES` even after 10,000+
    /// `SLH-DSA-256s` rotations.
    pub fn compact_and_anchor_pruned(
        &mut self,
        seal_header_hash: Hash32,
        seal_anchor_epoch: EpochId,
    ) -> ReleaseAuthorityCheckpoint {
        let _ = self.compact_and_anchor(seal_header_hash);
        self.seal_anchor_epoch = Some(seal_anchor_epoch.0);
        self.compacted_proof_rotations.clear();
        self.checkpoint()
    }

    fn extend_checked(
        &mut self,
        rotation: ReleasePolicyRotation,
        current_epoch: Option<u64>,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
        trusted_pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &Hash32)>,
    ) -> Result<bool, RotationRefused> {
        if self.rotations.contains(&rotation) {
            return Ok(false);
        }
        // Reject rotations that do not extend `self.head()` before expensive PQ verification.
        if rotation.previous != *self.head() {
            let prev_fp = Self::authority_fingerprint(&rotation.previous);
            if !self.seen_authority_hashes.contains(&prev_fp) {
                return Err(RotationRefused::DoesNotExtend);
            }
            if !rotation.verify() {
                return Err(RotationRefused::Invalid);
            }
            return Err(RotationRefused::Conflict);
        }
        let next = rotation.next_authority().ok_or(RotationRefused::Invalid)?;
        let next_fp = Self::authority_fingerprint(&next);
        if self.seen_authority_hashes.contains(&next_fp) {
            return Err(RotationRefused::Reused);
        }

        // `P-C05`: Enforce 10-year founder sunset against BOTH `rotation_epoch` AND
        // `current_epoch`. A compromised single founder key at Year 20 cannot bypass sunset by
        // backdating `rotation_epoch: Some(1)`: once `current_epoch >=
        // FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`, a single-signer founder rotation MUST carry a
        // cryptographically verified pre-sunset on-chain seal anchor (`PreSunsetAnchor`).
        let is_founder_rotation = !rotation.previous.is_threshold();
        let verify_anchor = |rot: &ReleasePolicyRotation| -> bool {
            match (pre_sunset_anchor, trusted_pre_sunset_anchor) {
                (Some((anchor, chain, committee)), _) => {
                    anchor.verify_for_rotation(chain, committee, rot)
                }
                (_, Some((anchor, chain, trusted_seal_id))) => {
                    anchor.verify_against_trusted_seal(chain, trusted_seal_id, rot)
                }
                (None, None) => false,
            }
        };
        match (rotation.rotation_epoch, current_epoch) {
            (Some(rot_ep), Some(cur_ep)) => {
                if rot_ep > cur_ep {
                    return Err(RotationRefused::FutureRotationEpoch);
                }
                if self
                    .last_rotation_epoch
                    .is_some_and(|prev_ep| rot_ep <= prev_ep)
                {
                    return Err(RotationRefused::NonMonotonicEpoch);
                }
                if is_founder_rotation && rot_ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS {
                    return Err(RotationRefused::FounderKeySunset);
                }
                if is_founder_rotation
                    && cur_ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
                    && !verify_anchor(&rotation)
                {
                    return Err(RotationRefused::FounderKeySunset);
                }
            }
            (Some(rot_ep), None) => {
                if self
                    .last_rotation_epoch
                    .is_some_and(|prev_ep| rot_ep <= prev_ep)
                {
                    return Err(RotationRefused::NonMonotonicEpoch);
                }
                if is_founder_rotation && rot_ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS {
                    return Err(RotationRefused::FounderKeySunset);
                }
            }
            (None, Some(cur_ep)) => {
                if is_founder_rotation
                    && cur_ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
                    && !verify_anchor(&rotation)
                {
                    return Err(RotationRefused::FounderKeySunset);
                }
            }
            (None, None) => {}
        }

        if !rotation.verify() {
            return Err(RotationRefused::Invalid);
        }

        // Rolling compaction when the active window reaches `MAX_RELEASE_POLICY_CHAIN`: compact the
        // oldest verified rotation into the checkpoint prefix instead of bricking with `ChainFull`.
        if self.rotations.len() >= MAX_RELEASE_POLICY_CHAIN {
            let oldest = self.rotations.remove(0);
            if let Some(oldest_next) = oldest.next_authority() {
                self.checkpoint_policy_chain_hash = Self::step_chain_hash(
                    &self.checkpoint_policy_chain_hash,
                    &oldest,
                    &oldest_next,
                );
                self.record_compacted_authority_fp(Self::authority_fingerprint(&oldest_next));
                self.checkpoint_authority = oldest_next;
            }
            if let Some(ep) = oldest.rotation_epoch {
                self.last_compacted_epoch = Some(ep);
            }
            if self.anchor_seal_hash.is_none()
                && self.compacted_proof_rotations.len() < MAX_RELEASE_POLICY_REPLAY_ROTATIONS
            {
                self.compacted_proof_rotations.push(oldest);
            }
            self.compacted_rotations = self.compacted_rotations.saturating_add(1);
            if self.authorities.len() > 1 {
                self.authorities.remove(0);
            }
        }

        self.policy_chain_hash = Self::step_chain_hash(&self.policy_chain_hash, &rotation, &next);
        if let Some(rot_ep) = rotation.rotation_epoch {
            self.last_rotation_epoch = Some(rot_ep);
        }
        self.seen_authority_hashes.insert(next_fp);
        self.rotations.push(rotation);
        self.authorities.push(next);
        Ok(true)
    }

    pub fn extend(
        &mut self,
        rotation: ReleasePolicyRotation,
        current_epoch: u64,
    ) -> Result<bool, RotationRefused> {
        self.extend_checked(rotation, Some(current_epoch), None, None)
    }

    /// Extends the chain with an optional finalized pre-sunset [`PreSunsetAnchor`] (required when
    /// verifying a single-signer founder rotation at or after [`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`],
    /// `P-C05`).
    pub fn extend_with_anchor(
        &mut self,
        rotation: ReleasePolicyRotation,
        current_epoch: u64,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> Result<bool, RotationRefused> {
        self.extend_checked(rotation, Some(current_epoch), pre_sunset_anchor, None)
    }

    /// Extends the chain with a pre-sunset anchor verified against an already-trusted finalized
    /// on-chain seal id (`P-C05`).
    pub fn extend_with_trusted_anchor(
        &mut self,
        rotation: ReleasePolicyRotation,
        current_epoch: u64,
        trusted_pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &Hash32)>,
    ) -> Result<bool, RotationRefused> {
        self.extend_checked(
            rotation,
            Some(current_epoch),
            None,
            trusted_pre_sunset_anchor,
        )
    }

    /// Rebuilds a verified release-authority succession chain from `root` and `stored` rotations
    /// at `current_epoch`, failing closed on any unanchored founder rotation once
    /// `current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS` (`P-C05`).
    pub fn rebuild_at_epoch(
        root: ReleaseAuthority,
        stored: Vec<ReleasePolicyRotation>,
        current_epoch: EpochId,
    ) -> Self {
        Self::rebuild_at_epoch_with_anchor(root, stored, current_epoch, None)
    }

    /// Rebuilds a verified release-authority succession chain from `root` and `stored` rotations
    /// at `current_epoch`, accepting a pre-sunset founder rotation after Year 10 iff
    /// `pre_sunset_anchor` proves that exact rotation was committed to a finalized pre-sunset seal
    /// (`P-C05`).
    pub fn rebuild_at_epoch_with_anchor(
        root: ReleaseAuthority,
        stored: Vec<ReleasePolicyRotation>,
        current_epoch: EpochId,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> Self {
        let mut chain = Self::new(root);
        let start = stored
            .iter()
            .position(|r| r.previous == root)
            .unwrap_or(stored.len());
        for rotation in stored
            .into_iter()
            .skip(start)
            .take(MAX_RELEASE_POLICY_REPLAY_ROTATIONS)
        {
            if chain
                .extend_checked(rotation, Some(current_epoch.0), pre_sunset_anchor, None)
                .is_err()
            {
                break;
            }
        }
        chain
    }

    pub fn to_text(&self) -> String {
        self.rotations
            .iter()
            .map(ReleasePolicyRotation::to_text)
            .collect::<Vec<_>>()
            .join("---\n")
    }

    /// Serializes this chain including its [`ReleaseAuthorityCheckpoint`] header when compacted or
    /// anchored, so restarts preserve the compacted prefix across 1,000+ years (`[S3-03]`).
    pub fn to_checkpointed_text(&self) -> String {
        if self.compacted_rotations == 0 && self.anchor_seal_hash.is_none() {
            return self.to_text();
        }
        let mut parts = Vec::with_capacity(self.rotations.len() + 1);
        parts.push(self.checkpoint().to_text());
        for rot in &self.rotations {
            parts.push(rot.to_text());
        }
        parts.join("---\n")
    }

    /// Rebuilds a chain from either a legacy flat rotation text or a checkpointed text produced by
    /// [`Self::to_checkpointed_text`], cryptographically verifying any checkpoint against `root`
    /// and failing closed on tampered, unverified, or backdated inputs (`P-C05`).
    pub fn from_stored_text_at_epoch(
        root: ReleaseAuthority,
        text: &str,
        current_epoch: EpochId,
    ) -> Self {
        Self::from_stored_text_with_anchor(root, text, current_epoch, None)
    }

    /// Like [`Self::from_stored_text_at_epoch`], supplying an optional finalized
    /// [`PreSunsetAnchor`] for post-Year-10 verification of historical founder rotations (`P-C05`).
    pub fn from_stored_text_with_anchor(
        root: ReleaseAuthority,
        text: &str,
        current_epoch: EpochId,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> Self {
        if text.len()
            > MAX_RELEASE_AUTHORITY_CHECKPOINT_TEXT_BYTES
                .saturating_add(MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES)
        {
            return Self::new(root);
        }
        let mut segments = text.split("---\n");
        let Some(first) = segments.next() else {
            return Self::new(root);
        };
        if let Some(ck) = ReleaseAuthorityCheckpoint::from_text(first) {
            let Ok(mut chain) = Self::try_from_verified_checkpoint(
                ck,
                &root,
                Some(current_epoch),
                pre_sunset_anchor,
            ) else {
                return Self::new(root);
            };
            for seg in segments.take(MAX_RELEASE_POLICY_CHAIN) {
                let Some(rot) = ReleasePolicyRotation::from_text(seg) else {
                    break;
                };
                if chain
                    .extend_checked(rot, Some(current_epoch.0), pre_sunset_anchor, None)
                    .is_err()
                {
                    break;
                }
            }
            return chain;
        }
        let stored = Self::parse_stored(text);
        Self::rebuild_at_epoch_with_anchor(root, stored, current_epoch, pre_sunset_anchor)
    }

    pub fn parse_stored(text: &str) -> Vec<ReleasePolicyRotation> {
        if text.len() > MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES {
            return Vec::new();
        }
        text.split("---\n")
            .take(MAX_RELEASE_POLICY_CHAIN)
            .filter_map(ReleasePolicyRotation::from_text)
            .collect()
    }
}

/// Verifies an entire release-authority rotation chain starting from `root` at `current_epoch`,
/// enforcing strict `P-C05` founder-sunset anchoring: if
/// `current_epoch >= Some(EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS))`, any single-signer founder
/// rotation MUST carry a verified pre-sunset on-chain [`PreSunsetAnchor`] committing to its
/// signing digest.
pub fn verify_authority_chain_at_epoch(
    root: ReleaseAuthority,
    rotations: &[ReleasePolicyRotation],
    current_epoch: Option<EpochId>,
    pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
) -> Result<ReleaseAuthorityChain, RotationRefused> {
    if rotations.len() > MAX_RELEASE_POLICY_REPLAY_ROTATIONS {
        return Err(RotationRefused::ChainFull);
    }
    let eval_epoch = match current_epoch {
        Some(ep) => Some(ep.0),
        None => rotations
            .iter()
            .filter_map(|r| r.rotation_epoch)
            .max()
            .filter(|&ep| ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS),
    };
    let mut chain = ReleaseAuthorityChain::new(root);
    for rot in rotations {
        chain.extend_checked(rot.clone(), eval_epoch, pre_sunset_anchor, None)?;
    }
    Ok(chain)
}
