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

//! Signed node release manifest (`XCR_NODE_RELEASE_V1`), `32 KiB` binary chunk Merkle trees,
//! and unified release-installability verification.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Node release manifest grammar, chunk Merkle hashing, frozen mainnet
//!   constitution checks, and installability gates are verified by deployed binaries.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::hex_encode;
use xcr_consensus::{Activation, NetworkProfile, RuleEntry, RuleSchedule};
use xcr_crypto::{
    Keypair, PublicKey, Signature, SignatureScheme, ct_eq_slice, domain_hash, sha256,
    sign_agile_envelope, verify_agile_signature_bytes,
};
use xcr_primitives::{Address, EpochId, Hash32};

use super::authority::{
    MAX_RELEASE_MULTISIG_SIG_BYTES, MAX_RELEASE_POLICY_SIGNERS, MAX_RELEASE_SINGLE_SIG_BYTES,
    ReleaseAuthority, decode_hex_32, decode_hex_64, decode_hex_bounded,
    derive_agile_release_keypair, derive_release_signing_keypair,
    is_valid_self_contained_agile_sig_bytes,
};
use super::desktop_manifest::{DEFAULT_PROTOCOL_VERSION, ReleaseProtocol};
use super::signals::{
    CompactSealedComputeWindow, MAX_SIGNERS_PER_RELEASE_DIGEST, ReleaseAuthorityPhase,
    ReleaseBuildSignal, ReleaseHandoverRules, ReleaseSignalTally, SealedComputeWindow,
};
// ── Node Release Manifest (XCR_NODE_RELEASE_V1) & 32 KiB Binary Merkle Chunker ──────────────────

pub const NODE_RELEASE_MANIFEST_FORMAT: &str = "XCR_NODE_RELEASE_V1";
pub const NODE_RELEASE_CHUNK_BYTES: usize = 32 * 1024;
pub const MAX_NODE_RELEASE_BINARY_BYTES: usize = 64 * 1024 * 1024;
/// Canonical hard byte limit for parsed `XCR_NODE_RELEASE_V1` manifests (`768 KiB`, sized so hex-encoded
/// `SLH-DSA-SHAKE-256s` (`0x07`) single and 8-of-8 multisig release signatures fit cleanly, `[E-04]`).
pub const MAX_NODE_RELEASE_MANIFEST_BYTES: usize = 768 * 1024;
/// Canonical hard byte limit for parsed `XCR_NODE_RELEASE_V1` manifests.
pub const MAX_RELEASE_MANIFEST_BYTES: usize = MAX_NODE_RELEASE_MANIFEST_BYTES;
/// Maximum non-empty key=value lines (and comment lines) accepted in a release manifest.
pub const MAX_RELEASE_MANIFEST_LINES: usize = 128;
/// Maximum byte length of a release version string.
pub const MAX_RELEASE_VERSION_BYTES: usize = 128;
/// Maximum byte length of release notes in a manifest.
pub const MAX_RELEASE_NOTES_BYTES: usize = 4 * 1024;
/// Maximum byte length of an HTTPS artifact URL in a manifest.
pub const MAX_RELEASE_URL_BYTES: usize = 1_024;
const MANIFEST_BODY_RESERVE_BYTES: usize = 8 * 1024;
const _: () = assert!(
    MANIFEST_BODY_RESERVE_BYTES
        + 2 * MAX_RELEASE_SINGLE_SIG_BYTES
        + 2 * MAX_RELEASE_MULTISIG_SIG_BYTES
        <= MAX_NODE_RELEASE_MANIFEST_BYTES
);

pub const CHUNK_LEAF_DOMAIN: &str = "XCR.NODE_RELEASE.CHUNK.V1";
pub const CHUNK_NODE_DOMAIN: &str = "XCR.NODE_RELEASE.NODE.V1";
pub const MANIFEST_SIGN_V1_DOMAIN: &str = "XCR.NODE_RELEASE.MANIFEST.V1";
pub const MANIFEST_SIGN_HYBRID_DOMAIN: &str = "XCR.NODE_RELEASE.MANIFEST.HYBRID.V1";
pub const BUILD_HASH_DOMAIN: &str = "XCR.NODE_RELEASE.BUILD_HASH.V1";
pub const ROLLOUT_SLOT_DOMAIN: &str = "XCR.NODE_RELEASE.ROLLOUT_SLOT.V1";

/// Epochs (`10 years` = `5,256,000` 1-minute epochs) after which a single founder release key
/// is no longer accepted.
pub const FOUNDER_RELEASE_KEY_SUNSET_EPOCHS: u64 = 5_256_000;

/// Emergency security patch notice window (`24 hours` = `1,440` 1-minute epochs).
pub const EMERGENCY_PATCH_GRACE_EPOCHS: u64 = 1_440;

/// Custodian-extinction dead-man sunset (`5 years` = `2,628,000` 1-minute epochs).
pub const CUSTODIAN_INACTIVITY_SUNSET_EPOCHS: u64 = 2_628_000;

/// Share of the window's compute (`85.00% = 8,500 bps`) required to back a build.
pub const REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS: u64 = 8_500;

/// Canonical OS + CPU target labels for prebuilt `xcr-console` node binaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PlatformTarget {
    LinuxX86_64 = 0,
    LinuxAarch64 = 1,
    WindowsX86_64 = 2,
    MacosArm64 = 3,
    MacosX86_64 = 4,
}

const _: () = assert!(core::mem::size_of::<PlatformTarget>() == 1);

impl PlatformTarget {
    pub const ALL: [Self; 5] = [
        Self::LinuxX86_64,
        Self::LinuxAarch64,
        Self::WindowsX86_64,
        Self::MacosArm64,
        Self::MacosX86_64,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
            Self::WindowsX86_64 => "windows-x86_64",
            Self::MacosArm64 => "macos-arm64",
            Self::MacosX86_64 => "macos-x86_64",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "linux-x86_64" => Some(Self::LinuxX86_64),
            "linux-aarch64" => Some(Self::LinuxAarch64),
            "windows-x86_64" => Some(Self::WindowsX86_64),
            "macos-arm64" => Some(Self::MacosArm64),
            "macos-x86_64" => Some(Self::MacosX86_64),
            _ => None,
        }
    }

    pub const fn current() -> Option<Self> {
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Some(Self::LinuxX86_64)
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            Some(Self::LinuxAarch64)
        } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
            Some(Self::WindowsX86_64)
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            Some(Self::MacosArm64)
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            Some(Self::MacosX86_64)
        } else {
            None
        }
    }
}

/// Binary Merkle tree over fixed `32 KiB` slices of a release binary.
#[derive(Clone, Debug)]
pub struct BinaryChunkTree {
    levels: Vec<Vec<Hash32>>,
    total_chunks: u32,
    root: Hash32,
}

impl BinaryChunkTree {
    pub fn build(binary_bytes: &[u8]) -> Option<Self> {
        if binary_bytes.is_empty() || binary_bytes.len() > MAX_NODE_RELEASE_BINARY_BYTES {
            return None;
        }
        let leaves: Vec<Hash32> = binary_bytes
            .chunks(NODE_RELEASE_CHUNK_BYTES)
            .enumerate()
            .map(|(idx, slice)| chunk_leaf_hash(u32::try_from(idx).unwrap_or(u32::MAX), slice))
            .collect();
        let total_chunks = u32::try_from(leaves.len()).ok()?;
        let mut levels = vec![leaves];
        while let Some(cur) = levels.last() {
            if cur.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            for pair in cur.chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                next.push(chunk_parent_hash(&left, &right));
            }
            levels.push(next);
        }
        let root = levels.last().and_then(|l| l.first().copied())?;
        Some(Self {
            levels,
            total_chunks,
            root,
        })
    }

    pub const fn root(&self) -> Hash32 {
        self.root
    }

    pub const fn total_chunks(&self) -> u32 {
        self.total_chunks
    }

    pub fn prove(&self, chunk_index: u32) -> Option<Vec<Hash32>> {
        if chunk_index >= self.total_chunks {
            return None;
        }
        let mut idx = chunk_index as usize;
        let mut path = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for level in &self.levels[..self.levels.len() - 1] {
            let sib_idx = if idx.is_multiple_of(2) {
                idx.saturating_add(1).min(level.len().saturating_sub(1))
            } else {
                idx - 1
            };
            path.push(level[sib_idx]);
            idx /= 2;
        }
        Some(path)
    }
}

#[inline]
pub fn chunk_leaf_hash(chunk_index: u32, chunk_bytes: &[u8]) -> Hash32 {
    domain_hash(
        CHUNK_LEAF_DOMAIN,
        &[&chunk_index.to_le_bytes(), chunk_bytes],
    )
}

#[inline]
fn chunk_parent_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(CHUNK_NODE_DOMAIN, &[left.as_bytes(), right.as_bytes()])
}

/// Verifies a single `32 KiB` (or final tail) chunk against the signed `expected_root`.
#[must_use]
pub fn verify_binary_chunk(
    chunk_index: u32,
    total_chunks: u32,
    chunk_bytes: &[u8],
    proof: &[Hash32],
    expected_root: &Hash32,
) -> bool {
    if total_chunks == 0
        || chunk_index >= total_chunks
        || chunk_bytes.is_empty()
        || chunk_bytes.len() > NODE_RELEASE_CHUNK_BYTES
        || proof.len() > 16
    {
        return false;
    }
    if chunk_index < total_chunks - 1 && chunk_bytes.len() != NODE_RELEASE_CHUNK_BYTES {
        return false;
    }
    let expected_depth = if total_chunks <= 1 {
        0
    } else {
        (total_chunks - 1).ilog2() as usize + 1
    };
    if proof.len() != expected_depth {
        return false;
    }
    let mut cur = chunk_leaf_hash(chunk_index, chunk_bytes);
    let mut idx = chunk_index as usize;
    let mut level_len = total_chunks as usize;
    for sib in proof {
        if idx.is_multiple_of(2) {
            if idx.saturating_add(1) >= level_len && sib != &cur {
                return false;
            }
            cur = chunk_parent_hash(&cur, sib);
        } else {
            cur = chunk_parent_hash(sib, &cur);
        }
        idx /= 2;
        level_len = level_len.div_ceil(2);
    }
    ct_eq_slice(cur.as_bytes(), expected_root.as_bytes())
}

/// Signed metadata for one platform's `xcr-console` node binary inside a [`NodeReleaseManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeBinaryArtifact {
    pub target: PlatformTarget,
    pub byte_len: u64,
    pub sha256: [u8; 32],
    pub chunk_merkle_root: Hash32,
    pub https_url: Option<String>,
}

impl NodeBinaryArtifact {
    pub fn from_binary(
        target: PlatformTarget,
        binary_bytes: &[u8],
        https_url: Option<String>,
    ) -> Option<Self> {
        let tree = BinaryChunkTree::build(binary_bytes)?;
        Some(Self {
            target,
            byte_len: binary_bytes.len() as u64,
            sha256: sha256(binary_bytes),
            chunk_merkle_root: tree.root(),
            https_url: https_url
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty() && u != "-"),
        })
    }

    pub fn total_chunks(&self) -> u32 {
        if self.byte_len == 0 {
            0
        } else {
            u32::try_from(self.byte_len.div_ceil(NODE_RELEASE_CHUNK_BYTES as u64))
                .unwrap_or(u32::MAX)
        }
    }

    #[must_use]
    pub fn verify_complete_binary(&self, binary_bytes: &[u8]) -> bool {
        if binary_bytes.len() as u64 != self.byte_len {
            return false;
        }
        let got_sha = sha256(binary_bytes);
        if !ct_eq_slice(&got_sha, &self.sha256) {
            return false;
        }
        let Some(tree) = BinaryChunkTree::build(binary_bytes) else {
            return false;
        };
        ct_eq_slice(tree.root().as_bytes(), self.chunk_merkle_root.as_bytes())
    }
}

/// Which rollout cohort a node belongs to for a given `build_number`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CanaryWave {
    CanaryOnePercent = 0,
    EarlyNinePercent = 1,
    MainRollingWave = 2,
}

const _: () = assert!(core::mem::size_of::<CanaryWave>() == 1);

/// Signed multi-platform release manifest gossiped across the `xcr-console` P2P mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeReleaseManifest {
    pub version: String,
    pub build_number: u64,
    pub protocol_version: u16,
    pub practice_network_run: u32,
    pub required_by_epoch: Option<u64>,
    pub rollout_window_epochs: u64,
    pub notes: String,
    pub artifacts: BTreeMap<PlatformTarget, NodeBinaryArtifact>,
    pub schnorr_sig: [u8; 64],
    pub hybrid_commitment: [u8; 32],
    pub hybrid_sig: Vec<u8>,
    pub multisig_policy_root: Option<Hash32>,
    pub multisig_sig: Option<Vec<u8>>,
}

impl NodeReleaseManifest {
    pub fn protocol(&self) -> ReleaseProtocol {
        ReleaseProtocol {
            protocol_version: self.protocol_version,
            required_by_epoch: self.required_by_epoch,
        }
    }

    fn canonical_body_bytes(&self) -> Vec<u8> {
        let mut raw =
            Vec::with_capacity(256usize.saturating_add(self.artifacts.len().saturating_mul(128)));
        let ver_len = u32::try_from(self.version.len()).unwrap_or(u32::MAX);
        raw.extend_from_slice(&ver_len.to_le_bytes());
        raw.extend_from_slice(self.version.as_bytes());
        raw.extend_from_slice(&self.build_number.to_le_bytes());
        raw.extend_from_slice(&self.protocol_version.to_le_bytes());
        raw.extend_from_slice(&self.practice_network_run.to_le_bytes());
        match self.required_by_epoch {
            Some(ep) => {
                raw.push(1);
                raw.extend_from_slice(&ep.to_le_bytes());
            }
            None => raw.push(0),
        }
        raw.extend_from_slice(&self.rollout_window_epochs.to_le_bytes());
        let notes_len = u32::try_from(self.notes.len()).unwrap_or(u32::MAX);
        raw.extend_from_slice(&notes_len.to_le_bytes());
        raw.extend_from_slice(self.notes.as_bytes());
        let art_len = u32::try_from(self.artifacts.len()).unwrap_or(u32::MAX);
        raw.extend_from_slice(&art_len.to_le_bytes());
        for (target, art) in &self.artifacts {
            let t_bytes = target.as_str().as_bytes();
            let t_len = u32::try_from(t_bytes.len()).unwrap_or(u32::MAX);
            raw.extend_from_slice(&t_len.to_le_bytes());
            raw.extend_from_slice(t_bytes);
            raw.extend_from_slice(&art.byte_len.to_le_bytes());
            raw.extend_from_slice(&art.sha256);
            raw.extend_from_slice(art.chunk_merkle_root.as_bytes());
            let url_s = art.https_url.as_deref().unwrap_or("");
            let url_len = u32::try_from(url_s.len()).unwrap_or(u32::MAX);
            raw.extend_from_slice(&url_len.to_le_bytes());
            raw.extend_from_slice(url_s.as_bytes());
        }
        raw
    }

    pub fn reproducible_build_hash(&self) -> Hash32 {
        domain_hash(BUILD_HASH_DOMAIN, &[&self.canonical_body_bytes()])
    }

    pub fn signing_digest(&self) -> Hash32 {
        let body = self.canonical_body_bytes();
        domain_hash(MANIFEST_SIGN_V1_DOMAIN, &[&body])
    }

    pub fn hybrid_signing_digest(&self) -> Hash32 {
        let body = self.canonical_body_bytes();
        domain_hash(
            MANIFEST_SIGN_HYBRID_DOMAIN,
            &[&body, &self.hybrid_commitment],
        )
    }

    /// Returns `true` iff the manifest's metadata and artifact descriptors satisfy all structural
    /// bounds (checked even for keyholder-free Phase 2 manifests).
    pub fn is_structurally_valid(&self) -> bool {
        if self.version.is_empty()
            || self.version.len() > MAX_RELEASE_VERSION_BYTES
            || self.version.chars().any(char::is_control)
            || self.notes.len() > MAX_RELEASE_NOTES_BYTES
            || self.notes.chars().any(char::is_control)
            || self.artifacts.is_empty()
            || self.artifacts.len() > PlatformTarget::ALL.len()
        {
            return false;
        }
        self.artifacts.iter().all(|(target, art)| {
            art.target == *target
                && art.byte_len > 0
                && art.byte_len <= MAX_NODE_RELEASE_BINARY_BYTES as u64
                && art.https_url.as_deref().is_none_or(|u| {
                    !u.is_empty()
                        && u.len() <= MAX_RELEASE_URL_BYTES
                        && u.starts_with("https://")
                        && !u.chars().any(char::is_control)
                })
        })
    }

    /// Returns `true` iff this manifest carries keyholder signature material (as opposed to an
    /// explicit keyholder-free Phase 2 manifest verified solely by `>= 85%` sealed PoNC compute).
    #[inline]
    pub fn has_keyholder_signatures(&self) -> bool {
        !self.hybrid_sig.is_empty() || self.multisig_sig.is_some()
    }

    /// Builds a deterministic, unsigned Phase-2 [`NodeReleaseManifest`] with zero keyholder
    /// signatures, verifiable exclusively via `>= 85%` sealed PoNC compute consensus (`[S3-03]`).
    #[allow(clippy::too_many_arguments)]
    pub fn unsigned(
        version: impl Into<String>,
        build_number: u64,
        protocol_version: u16,
        practice_network_run: u32,
        required_by_epoch: Option<u64>,
        rollout_window_epochs: u64,
        notes: impl Into<String>,
        artifacts: Vec<NodeBinaryArtifact>,
    ) -> Option<Self> {
        if artifacts.is_empty() {
            return None;
        }
        let mut map = BTreeMap::new();
        for a in artifacts {
            map.insert(a.target, a);
        }
        let clean_notes = notes.into().replace(['\r', '\n'], " ").trim().to_owned();
        let manifest = Self {
            version: version.into().trim().to_owned(),
            build_number,
            protocol_version: protocol_version.max(DEFAULT_PROTOCOL_VERSION),
            practice_network_run: practice_network_run.max(1),
            required_by_epoch,
            rollout_window_epochs,
            notes: clean_notes,
            artifacts: map,
            schnorr_sig: [0u8; 64],
            hybrid_commitment: [0u8; 32],
            hybrid_sig: Vec::new(),
            multisig_policy_root: None,
            multisig_sig: None,
        };
        manifest.is_structurally_valid().then_some(manifest)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        protocol_version: u16,
        practice_network_run: u32,
        required_by_epoch: Option<u64>,
        rollout_window_epochs: u64,
        notes: impl Into<String>,
        artifacts: Vec<NodeBinaryArtifact>,
    ) -> Option<(Self, ReleaseAuthority)> {
        Self::sign_with_scheme(
            master_seed,
            SignatureScheme::HybridSchnorr25519MlDsa65,
            version,
            build_number,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        )
    }

    /// Signs a release manifest with a post-lattice NIST Level-5 `SLH-DSA-SHAKE-256s` (`0x07`)
    /// single-signer release authority derived from `master_seed` (`[E-04]`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_slh_dsa_256s(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        protocol_version: u16,
        practice_network_run: u32,
        required_by_epoch: Option<u64>,
        rollout_window_epochs: u64,
        notes: impl Into<String>,
        artifacts: Vec<NodeBinaryArtifact>,
    ) -> Option<(Self, ReleaseAuthority)> {
        Self::sign_with_scheme(
            master_seed,
            SignatureScheme::SlhDsa256s,
            version,
            build_number,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        )
    }

    /// Signs a release manifest with an agile single-signer post-quantum scheme (`HybridMlDsa65`,
    /// `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_scheme(
        master_seed: &[u8; 32],
        scheme: SignatureScheme,
        version: impl Into<String>,
        build_number: u64,
        protocol_version: u16,
        practice_network_run: u32,
        required_by_epoch: Option<u64>,
        rollout_window_epochs: u64,
        notes: impl Into<String>,
        artifacts: Vec<NodeBinaryArtifact>,
    ) -> Option<(Self, ReleaseAuthority)> {
        let mut manifest = Self::unsigned(
            version,
            build_number,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
        )?;
        let (secret, classical_pk) = derive_release_signing_keypair(master_seed);
        let (mut agile_kp, hybrid_commitment) = derive_agile_release_keypair(master_seed, scheme)?;
        manifest.hybrid_commitment = hybrid_commitment;
        let d_v1 = manifest.signing_digest();
        let aux = domain_hash(
            "XCR.RELEASE.CLASSICAL_HEDGE.V1",
            &[secret.as_bytes(), d_v1.as_bytes()],
        );
        manifest.schnorr_sig =
            xcr_crypto::schnorr_sign_hedged(&secret, &classical_pk, d_v1.as_bytes(), &aux.0);
        let d_hyb = manifest.hybrid_signing_digest();
        manifest.hybrid_sig = sign_agile_envelope(&mut agile_kp, d_hyb.as_bytes()).ok()?;
        let authority = ReleaseAuthority::single_signer_with_scheme(master_seed, scheme)?;
        Some((manifest, authority))
    }

    /// Re-signs the classical Curve25519 Schnorr half using fresh caller-supplied OS entropy
    /// (`aux_rand`) via [`xcr_crypto::schnorr_sign_hedged`] (`K-04`), resisting fault-injection
    /// key recovery on repeated release signing.
    pub fn sign_classical_hedged(&mut self, master_seed: &[u8; 32], aux_rand: &[u8; 32]) {
        let (mut secret, classical_pk) = derive_release_signing_keypair(master_seed);
        let d_v1 = self.signing_digest();
        self.schnorr_sig =
            xcr_crypto::schnorr_sign_hedged(&secret, &classical_pk, d_v1.as_bytes(), aux_rand);
        secret.zeroize();
    }

    pub fn authority_signing_digest(&self) -> Hash32 {
        self.signing_digest()
    }

    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        if !authority.is_threshold() {
            return false;
        }
        let mut signed = self.clone();
        signed.multisig_policy_root = Some(authority.quantum_safe_key().merkle_root);
        signed.multisig_sig = Some(signature.to_bytes());
        if !signed.verify_signatures(authority) {
            return false;
        }
        *self = signed;
        true
    }

    fn verify_base_signatures(&self, authority: &ReleaseAuthority) -> bool {
        if !self.is_structurally_valid()
            || !is_valid_self_contained_agile_sig_bytes(&self.hybrid_sig)
        {
            return false;
        }
        if !authority.verify_classical(self.signing_digest().as_bytes(), &self.schnorr_sig) {
            return false;
        }
        let Some(scheme) = SignatureScheme::from_u8(self.hybrid_sig[0]) else {
            return false;
        };
        let hyb_pk = PublicKey {
            scheme,
            merkle_root: Hash32(self.hybrid_commitment),
        };
        verify_agile_signature_bytes(
            &hyb_pk,
            self.hybrid_signing_digest().as_bytes(),
            &self.hybrid_sig,
            None,
            None,
        )
        .is_ok()
    }

    fn verify_unanimous_multisig_inner(
        authority: &ReleaseAuthority,
        digest: &[u8],
        ms_bytes: &[u8],
    ) -> bool {
        if ms_bytes.len() > MAX_RELEASE_MULTISIG_SIG_BYTES
            || ms_bytes.first() != Some(&(SignatureScheme::HybridMultisig as u8))
        {
            return false;
        }
        let Some(Signature::Multisig { policy, shares }) = Signature::from_bytes(ms_bytes) else {
            return false;
        };
        let Ok(member_count) = u8::try_from(policy.members().len()) else {
            return false;
        };
        member_count >= 2
            && policy.members().len() <= MAX_RELEASE_POLICY_SIGNERS
            && shares.len() == usize::from(member_count)
            && authority.verify_quantum_safe_at(digest, ms_bytes, member_count)
    }

    #[must_use]
    pub fn verify_signatures(&self, authority: &ReleaseAuthority) -> bool {
        if !self.verify_base_signatures(authority) {
            return false;
        }
        if authority.is_threshold() {
            let (Some(got_root), Some(ms_bytes)) = (&self.multisig_policy_root, &self.multisig_sig)
            else {
                return false;
            };
            if !ct_eq_slice(got_root.as_bytes(), authority.commitment()) {
                return false;
            }
            let digest = self.authority_signing_digest();
            authority.verify_quantum_safe(digest.as_bytes(), ms_bytes)
                || Self::verify_unanimous_multisig_inner(authority, digest.as_bytes(), ms_bytes)
        } else {
            self.hybrid_sig.first() == Some(&(authority.quantum_safe_key().scheme as u8))
                && ct_eq_slice(&self.hybrid_commitment, authority.commitment())
        }
    }

    #[must_use]
    pub fn verify_unanimous_threshold_signatures(&self, authority: &ReleaseAuthority) -> bool {
        if !authority.is_threshold() || !self.verify_base_signatures(authority) {
            return false;
        }
        let (Some(got_root), Some(ms_bytes)) = (&self.multisig_policy_root, &self.multisig_sig)
        else {
            return false;
        };
        ct_eq_slice(got_root.as_bytes(), authority.commitment())
            && Self::verify_unanimous_multisig_inner(
                authority,
                self.authority_signing_digest().as_bytes(),
                ms_bytes,
            )
    }
}

/// Maximum target Canary cohort size across billion-node swarms (`10,000` nodes, `S4-08`).
pub const MAX_CANARY_COHORT_NODES: u64 = 10_000;

/// Computes smooth continuous deterministic per-node rollout cohort and delay across
/// `CanaryOnePercent` (`[0, window/16)`), `EarlyNinePercent` (`[window/16, window/4)`), and
/// `MainRollingWave` (`[window/4, window)`), capping Canary count at `min(1%, 10_000 / N_est)`
/// (`S4-08`). Preserves strict wave ordering `Canary < Early < Main` whenever `window >= 8`.
pub(crate) fn compute_smooth_rollout_wave_and_delay(
    slot_u64: u64,
    jitter_u64: u64,
    window: u64,
    estimated_network_nodes: u64,
) -> (CanaryWave, u64, u64) {
    let slot_bps = slot_u64 % 10_000;
    if window == 0 {
        return (CanaryWave::CanaryOnePercent, 0, slot_bps);
    }
    let is_canary = if estimated_network_nodes > MAX_CANARY_COHORT_NODES.saturating_mul(100) {
        u128::from(slot_u64).saturating_mul(u128::from(estimated_network_nodes))
            < u128::from(MAX_CANARY_COHORT_NODES).saturating_mul(1u128 << 64)
    } else {
        slot_bps < 100
    };
    let canary_end = window / 16;
    let early_end = (window / 4).max(1);
    let early_start = canary_end.max(1).min(early_end);
    let main_start = early_end;

    if is_canary {
        let offset = if canary_end == 0 {
            0
        } else {
            ((u128::from(jitter_u64).saturating_mul(u128::from(canary_end))) >> 64) as u64
        };
        (CanaryWave::CanaryOnePercent, offset, slot_bps)
    } else if slot_bps < 1_000 {
        let span = early_end.saturating_sub(early_start);
        let offset = if span == 0 {
            0
        } else {
            ((u128::from(jitter_u64).saturating_mul(u128::from(span))) >> 64) as u64
        };
        (
            CanaryWave::EarlyNinePercent,
            early_start.saturating_add(offset),
            slot_bps,
        )
    } else {
        let span = window.saturating_sub(main_start);
        let offset = if span == 0 {
            0
        } else {
            ((u128::from(jitter_u64).saturating_mul(u128::from(span))) >> 64) as u64
        };
        (
            CanaryWave::MainRollingWave,
            main_start.saturating_add(offset),
            slot_bps,
        )
    }
}

/// Scale-aware rollout helper capping the Canary cohort at `min(1%, 10_000 / N_est)` with smooth
/// continuous deterministic per-node jitter inside every wave (`S4-08`).
#[must_use]
pub fn rollout_schedule_for_node_at_scale(
    node_id: &Address,
    manifest: &NodeReleaseManifest,
    first_seen_epoch: u64,
    estimated_network_nodes: u64,
) -> (CanaryWave, u64) {
    manifest.rollout_schedule_for_node_at_scale(node_id, first_seen_epoch, estimated_network_nodes)
}

impl NodeReleaseManifest {
    /// Computes this node's deterministic smooth-jittered rollout cohort and unlock epoch
    /// (`CanaryOnePercent` in `[0, window/16)`, `EarlyNinePercent` in `[window/16, window/4)`,
    /// `MainRollingWave` in `[window/4, window)`, `S4-08`).
    pub fn rollout_schedule_for_node(
        &self,
        node_id: &Address,
        first_seen_epoch: u64,
    ) -> (CanaryWave, u64) {
        self.rollout_schedule_for_node_at_scale(node_id, first_seen_epoch, 0)
    }

    /// Scale-aware smooth-jittered rollout schedule capping Canary nodes at
    /// `min(1%, 10_000 / N_est)` (`S4-08`).
    pub fn rollout_schedule_for_node_at_scale(
        &self,
        node_id: &Address,
        first_seen_epoch: u64,
        estimated_network_nodes: u64,
    ) -> (CanaryWave, u64) {
        let build_hash = self.reproducible_build_hash();
        let h = domain_hash(
            ROLLOUT_SLOT_DOMAIN,
            &[node_id.as_bytes(), build_hash.as_bytes()],
        );
        let slot_u64 = u64::from_le_bytes([
            h.0[0], h.0[1], h.0[2], h.0[3], h.0[4], h.0[5], h.0[6], h.0[7],
        ]);
        let jitter_u64 = u64::from_le_bytes([
            h.0[8], h.0[9], h.0[10], h.0[11], h.0[12], h.0[13], h.0[14], h.0[15],
        ]);
        let (wave, raw_delay, _) = compute_smooth_rollout_wave_and_delay(
            slot_u64,
            jitter_u64,
            self.rollout_window_epochs,
            estimated_network_nodes,
        );
        let mut unlock = first_seen_epoch.saturating_add(raw_delay);
        if let Some(deadline) = self.required_by_epoch {
            unlock = unlock.min(deadline.saturating_sub(1));
        }
        (wave, unlock)
    }

    pub fn to_manifest_text(&self) -> String {
        let mut out = String::with_capacity(
            12_000usize
                .saturating_add(self.hybrid_sig.len().saturating_mul(2))
                .saturating_add(
                    self.multisig_sig
                        .as_ref()
                        .map_or(0, |ms| ms.len().saturating_mul(2)),
                ),
        );
        out.push_str(&format!("format={NODE_RELEASE_MANIFEST_FORMAT}\n"));
        out.push_str(&format!("version={}\n", self.version));
        out.push_str(&format!("build_number={}\n", self.build_number));
        out.push_str(&format!("protocol_version={}\n", self.protocol_version));
        out.push_str(&format!(
            "practice_network_run={}\n",
            self.practice_network_run
        ));
        if let Some(req) = self.required_by_epoch {
            out.push_str(&format!("required_by_epoch={req}\n"));
        }
        out.push_str(&format!(
            "rollout_window_epochs={}\n",
            self.rollout_window_epochs
        ));
        out.push_str(&format!("notes={}\n", self.notes));
        for (target, art) in &self.artifacts {
            let url = art.https_url.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "artifact={}|{}|{}|{}|{}\n",
                target.as_str(),
                art.byte_len,
                hex_encode(&art.sha256),
                art.chunk_merkle_root.to_hex(),
                url
            ));
        }
        if !self.has_keyholder_signatures()
            && self.schnorr_sig == [0u8; 64]
            && self.hybrid_commitment == [0u8; 32]
            && self.multisig_policy_root.is_none()
        {
            out.push_str("unsigned_phase2=true\n");
        } else {
            out.push_str(&format!("schnorr_sig={}\n", hex_encode(&self.schnorr_sig)));
            out.push_str(&format!(
                "hybrid_commitment={}\n",
                hex_encode(&self.hybrid_commitment)
            ));
            out.push_str(&format!("hybrid_sig={}\n", hex_encode(&self.hybrid_sig)));
            if let (Some(root), Some(ms)) = (&self.multisig_policy_root, &self.multisig_sig) {
                out.push_str(&format!("multisig_policy_root={}\n", root.to_hex()));
                out.push_str(&format!("multisig_sig={}\n", hex_encode(ms)));
            }
        }
        out
    }

    pub fn from_manifest_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_MANIFEST_BYTES {
            return None;
        }
        let mut format_ok = false;
        let mut version = None;
        let mut build_number = None;
        let mut protocol_version = DEFAULT_PROTOCOL_VERSION;
        let mut practice_network_run = 1u32;
        let mut required_by_epoch = None;
        let mut rollout_window_epochs = 0u64;
        let mut notes = String::new();
        let mut artifacts = BTreeMap::new();
        let mut unsigned_phase2 = false;
        let mut schnorr_sig = None;
        let mut hybrid_commitment = None;
        let mut hybrid_sig = None;
        let mut multisig_policy_root = None;
        let mut multisig_sig = None;

        let mut seen = BTreeSet::new();
        let mut field_lines = 0usize;
        let mut comment_lines = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') {
                comment_lines = comment_lines.checked_add(1)?;
                if comment_lines > MAX_RELEASE_MANIFEST_LINES {
                    return None;
                }
                continue;
            }
            field_lines = field_lines.checked_add(1)?;
            if field_lines > MAX_RELEASE_MANIFEST_LINES {
                return None;
            }
            let (k, v) = trimmed.split_once('=')?;
            let key = k.trim();
            let val = v.trim();
            if key != "artifact" && !seen.insert(key) {
                return None;
            }
            match key {
                "format" => {
                    if val != NODE_RELEASE_MANIFEST_FORMAT {
                        return None;
                    }
                    format_ok = true;
                }
                "version" => {
                    if val.is_empty()
                        || val.len() > MAX_RELEASE_VERSION_BYTES
                        || val.chars().any(char::is_control)
                    {
                        return None;
                    }
                    version = Some(val.to_owned());
                }
                "build_number" => build_number = Some(val.parse::<u64>().ok()?),
                "protocol_version" => protocol_version = val.parse::<u16>().ok()?.max(1),
                "practice_network_run" => practice_network_run = val.parse::<u32>().ok()?.max(1),
                "required_by_epoch" => required_by_epoch = Some(val.parse::<u64>().ok()?),
                "rollout_window_epochs" => rollout_window_epochs = val.parse::<u64>().ok()?,
                "notes" => {
                    if val.len() > MAX_RELEASE_NOTES_BYTES || val.chars().any(char::is_control) {
                        return None;
                    }
                    notes = val.to_owned();
                }
                "artifact" => {
                    if artifacts.len() >= PlatformTarget::ALL.len() {
                        return None;
                    }
                    let mut parts = val.splitn(5, '|');
                    let (target_s, len_s, sha_s, root_s, url_s) = (
                        parts.next()?,
                        parts.next()?,
                        parts.next()?,
                        parts.next()?,
                        parts.next()?,
                    );
                    let target = PlatformTarget::parse(target_s)?;
                    let byte_len = len_s.parse::<u64>().ok()?;
                    if byte_len == 0 || byte_len > MAX_NODE_RELEASE_BINARY_BYTES as u64 {
                        return None;
                    }
                    let sha256 = decode_hex_32(sha_s)?;
                    let chunk_merkle_root = Hash32(decode_hex_32(root_s)?);
                    let u = url_s.trim();
                    let https_url = if u.is_empty() || u == "-" {
                        None
                    } else {
                        if u.len() > MAX_RELEASE_URL_BYTES
                            || !u.starts_with("https://")
                            || u.chars().any(char::is_control)
                        {
                            return None;
                        }
                        Some(u.to_owned())
                    };
                    if artifacts
                        .insert(
                            target,
                            NodeBinaryArtifact {
                                target,
                                byte_len,
                                sha256,
                                chunk_merkle_root,
                                https_url,
                            },
                        )
                        .is_some()
                    {
                        return None;
                    }
                }
                "unsigned_phase2" => {
                    if val != "true" {
                        return None;
                    }
                    unsigned_phase2 = true;
                }
                "schnorr_sig" => schnorr_sig = Some(decode_hex_64(val)?),
                "hybrid_commitment" => hybrid_commitment = Some(decode_hex_32(val)?),
                "hybrid_sig" => {
                    let raw = decode_hex_bounded(val, 1, MAX_RELEASE_SINGLE_SIG_BYTES)?;
                    if !is_valid_self_contained_agile_sig_bytes(&raw) {
                        return None;
                    }
                    hybrid_sig = Some(raw);
                }
                "multisig_policy_root" => multisig_policy_root = Some(Hash32(decode_hex_32(val)?)),
                "multisig_sig" => {
                    multisig_sig =
                        Some(decode_hex_bounded(val, 1, MAX_RELEASE_MULTISIG_SIG_BYTES)?);
                }
                _ => {}
            }
        }
        if !format_ok
            || artifacts.is_empty()
            || multisig_policy_root.is_some() != multisig_sig.is_some()
        {
            return None;
        }
        if unsigned_phase2 {
            if schnorr_sig.is_some()
                || hybrid_commitment.is_some()
                || hybrid_sig.is_some()
                || multisig_policy_root.is_some()
                || multisig_sig.is_some()
            {
                return None;
            }
            return Some(Self {
                version: version.filter(|s| !s.is_empty())?,
                build_number: build_number?,
                protocol_version,
                practice_network_run,
                required_by_epoch,
                rollout_window_epochs,
                notes,
                artifacts,
                schnorr_sig: [0u8; 64],
                hybrid_commitment: [0u8; 32],
                hybrid_sig: Vec::new(),
                multisig_policy_root: None,
                multisig_sig: None,
            });
        }
        Some(Self {
            version: version.filter(|s| !s.is_empty())?,
            build_number: build_number?,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
            schnorr_sig: schnorr_sig?,
            hybrid_commitment: hybrid_commitment?,
            hybrid_sig: hybrid_sig?,
            multisig_policy_root,
            multisig_sig,
        })
    }
}

/// One miner's signed confirmation that it rebuilt the release reproducibly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproducibleBuildAttestation {
    pub validator: Address,
    pub validator_pubkey: PublicKey,
    pub signature: Vec<u8>,
}

/// A release together with miners' signals for its reproducible build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeAttestedRelease {
    pub manifest: NodeReleaseManifest,
    pub source_tree_root: Hash32,
    pub toolchain_digest: Hash32,
    pub attestations: Vec<ReproducibleBuildAttestation>,
}

impl ComputeAttestedRelease {
    pub fn attestation_digest(
        manifest: &NodeReleaseManifest,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Hash32 {
        ReleaseBuildSignal::digest(
            &manifest.reproducible_build_hash(),
            source_tree_root,
            toolchain_digest,
        )
    }

    pub fn sign_attestation(
        validator_kp: &mut Keypair,
        manifest: &NodeReleaseManifest,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Option<ReproducibleBuildAttestation> {
        let signal = ReleaseBuildSignal::sign(
            validator_kp,
            manifest.reproducible_build_hash(),
            *source_tree_root,
            *toolchain_digest,
        )?;
        Some(ReproducibleBuildAttestation {
            validator: signal.signer_address(),
            validator_pubkey: signal.signer,
            signature: signal.signature,
        })
    }

    pub fn signals(&self) -> impl Iterator<Item = ReleaseBuildSignal> + '_ {
        let build_hash = self.manifest.reproducible_build_hash();
        self.attestations.iter().map(move |att| ReleaseBuildSignal {
            build_hash,
            source_tree_root: self.source_tree_root,
            toolchain_digest: self.toolchain_digest,
            signer: att.validator_pubkey,
            signature: att.signature.clone(),
        })
    }

    #[must_use]
    pub fn verify_compute_supermajority(
        &self,
        eligible_weights: &BTreeMap<Address, u64>,
        total_eligible_weight: u128,
    ) -> bool {
        if self.attestations.len() > MAX_SIGNERS_PER_RELEASE_DIGEST {
            return false;
        }
        let mut tally = ReleaseSignalTally::default();
        for (att, signal) in self.attestations.iter().zip(self.signals()) {
            if att.validator != signal.signer_address() {
                continue;
            }
            let _ = tally.add(&signal, eligible_weights, &mut None);
        }
        tally.is_backed(
            &self.manifest.reproducible_build_hash(),
            eligible_weights,
            total_eligible_weight,
        )
    }
}

/// Why [`verify_release_installable`] or [`check_frozen_mainnet_release`] refused a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseInstallRefused {
    /// Mainnet builds with an unpinned placeholder release authority refuse Phase-1 releases.
    AuthorityNotPinned,
    /// Release manifest metadata or artifact descriptors are malformed or out of bounds.
    MalformedManifest,
    /// Single-signer founder release authority has reached [`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`].
    FounderKeySunset,
    /// Classical, hybrid PQ, or threshold release signatures do not verify under the authority.
    InvalidSignature,
    /// `current_rules.network()` or `candidate_rules.network()` does not match `network`.
    NetworkScheduleMismatch,
    /// Mainnet protocol is frozen: manifest `protocol_version` differs from `max_known_version()`.
    FrozenMainnetProtocolVersionChange,
    /// Mainnet protocol is frozen: `RuleSchedule` adds/mutates an entry or contains a pause rule.
    FrozenMainnetRuleScheduleMutation,
    /// Phase 2 or broad compute-vote gate requires a full [`SealedComputeWindow`] or
    /// [`CompactSealedComputeWindow`].
    IncompleteComputeWindow,
    /// Fewer than `85.00%` (`8,500 bps`) of sealed compute signalled for this reproducible build.
    InsufficientComputeSupermajority,
    /// The build has not remained continuously backed for the required grace window
    /// (`ReleaseHandoverRules::grace_epochs`, or [`EMERGENCY_PATCH_GRACE_EPOCHS`] for unanimous
    /// `n`-of-`n` threshold emergency patches).
    GracePeriodNotElapsed,
}

impl fmt::Display for ReleaseInstallRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthorityNotPinned => {
                "this Mainnet build has no pinned release authority and installs no Phase-1 update"
            }
            Self::MalformedManifest => {
                "release manifest metadata or artifact descriptors are malformed"
            }
            Self::FounderKeySunset => {
                "the single founder release key has sunset and can no longer authorize releases"
            }
            Self::InvalidSignature => {
                "release manifest signatures failed verification under the active release authority"
            }
            Self::NetworkScheduleMismatch => {
                "rule schedule network does not match the active network profile"
            }
            Self::FrozenMainnetProtocolVersionChange => {
                "Mainnet protocol is frozen: manifest protocol_version must equal max_known_version()"
            }
            Self::FrozenMainnetRuleScheduleMutation => {
                "Mainnet protocol is frozen: releases may not add or mutate RuleSchedule or pause rules"
            }
            Self::IncompleteComputeWindow => {
                "compute supermajority gate requires a full sealed compute window"
            }
            Self::InsufficientComputeSupermajority => {
                "fewer than 85% of sealed compute signalled for this reproducible build"
            }
            Self::GracePeriodNotElapsed => {
                "reproducible-build backing grace period has not elapsed"
            }
        })
    }
}

impl core::error::Error for ReleaseInstallRefused {}

/// Outcome of a passing [`verify_release_installable`] check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseInstallVerdict {
    /// Whether the 85% compute supermajority + grace period gate was enforced.
    pub supermajority_required: bool,
    /// Whether unanimous `n`-of-`n` threshold emergency-patch grace (`EMERGENCY_PATCH_GRACE_EPOCHS`)
    /// applied instead of the full `ReleaseHandoverRules::grace_epochs`.
    pub emergency_unanimous_grace: bool,
    /// Effective grace window in epochs enforced for this release (`0` when supermajority was not required).
    pub required_grace_epochs: u64,
    /// `true` when keyholder-free Phase 2 governed this release (no keyholder signature required,
    /// `[S3-03]`).
    pub keyholder_free_phase2: bool,
    /// `true` when [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] automatically transitioned governance
    /// from `Keyholders` into keyholder-free Phase 2 (`[S3-03]`).
    pub custodian_inactivity_sunset_triggered: bool,
}

/// Authoritative verification context evaluated by [`verify_release_installable`].
#[derive(Clone, Copy, Debug)]
pub struct ReleaseInstallContext<'a> {
    /// Network profile this node enforces (`Mainnet` activates the Frozen Mainnet Protocol Invariant).
    pub network: NetworkProfile,
    /// Active consensus epoch at which installability is evaluated.
    pub current_epoch: EpochId,
    /// Current head of the verified [`super::authority::ReleaseAuthorityChain`].
    pub authority: &'a ReleaseAuthority,
    /// Active release authority phase (`Keyholders` or ledger-recorded `Network`).
    pub phase: ReleaseAuthorityPhase,
    /// Compute-window and grace-period parameters (`ReleaseHandoverRules::PHASE2` in production).
    pub handover_rules: ReleaseHandoverRules,
    /// Legacy sliding window of sealed compute weights observed by this node.
    pub compute_window: &'a SealedComputeWindow,
    /// Verified reproducible-build signals observed from compute nodes (used when
    /// `compact_compute_window` is `None`).
    pub signals: &'a ReleaseSignalTally,
    /// Epoch at which `manifest.reproducible_build_hash()` continuously reached `>= 85%` compute backing.
    pub backed_since_epoch: Option<EpochId>,
    /// Running node's active [`RuleSchedule`].
    pub current_rules: &'a RuleSchedule,
    /// Optional candidate release's [`RuleSchedule`]; on Mainnet, checked against the frozen
    /// canonical Mainnet schedule so no release can add or mutate any rule or `PauseModule` entry.
    pub candidate_rules: Option<&'a RuleSchedule>,
    /// Optional explicit candidate [`RuleEntry`] table (e.g. parsed from a release constitution
    /// report or candidate rule table); on Mainnet, must match the frozen canonical Mainnet
    /// entries identically with zero added/mutated rules or `Activation::PauseModule` entries.
    pub candidate_rule_entries: Option<&'a [RuleEntry]>,
    /// Most recent epoch in which the active keyholder authority signed a release or policy
    /// rotation. When `Some(last)` and `phase == Keyholders`, inactivity of at least
    /// [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] (`5 years`) automatically transitions governance
    /// into keyholder-free Phase 2 (`[S3-03]`).
    pub last_authority_activity_epoch: Option<EpochId>,
    /// Optional scalable per-epoch aggregated PoNC-work release window (`[S3-04]`). When `Some`,
    /// supermajority checks evaluate directly against this compact window (supporting 1B+ miners
    /// in `< 2 MiB` with zero 16,384 signer cap).
    pub compact_compute_window: Option<&'a CompactSealedComputeWindow>,
}

/// Resolves the effective [`ReleaseAuthorityPhase`] at `current_epoch`, automatically enforcing
/// [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] (`5 years`) when custodians go silent (`[S3-03]`).
#[inline]
pub const fn effective_release_phase(
    phase: ReleaseAuthorityPhase,
    current_epoch: u64,
    last_authority_activity_epoch: u64,
) -> ReleaseAuthorityPhase {
    match phase {
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch,
        } => ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch,
        },
        ReleaseAuthorityPhase::Keyholders => {
            if current_epoch.saturating_sub(last_authority_activity_epoch)
                >= CUSTODIAN_INACTIVITY_SUNSET_EPOCHS
            {
                ReleaseAuthorityPhase::Network {
                    keys_retired_at_epoch: last_authority_activity_epoch
                        .saturating_add(CUSTODIAN_INACTIVITY_SUNSET_EPOCHS),
                }
            } else {
                ReleaseAuthorityPhase::Keyholders
            }
        }
    }
}

/// Returns `true` iff transitioning from `base` to `next` on Mainnet is strictly a precommitted
/// monotonic **cryptographic-defense ratchet** (`H-01`, `H-07`, `H-08`, `H-13`):
/// - `next.version == base.version + 1`;
/// - EVERY monetary, fee, quorum, and Genesis feature flag stays bit-identical to `base`;
/// - At least one of the three emergency cryptographic-defense switches strictly ratchets upward
///   (never downward):
///   1. `state_commitment_width`: `Bits256 -> Bits384 -> Bits512`;
///   2. `key_rotation.escape_signed_only`: `false -> true`;
///   3. `pq_pool_sunset_active`: `false -> true`.
#[must_use]
pub fn is_allowed_mainnet_crypto_defense_ratchet(
    base: &xcr_consensus::ProtocolRules,
    next: &xcr_consensus::ProtocolRules,
) -> bool {
    let Some(expected_version) = base.version.checked_add(1) else {
        return false;
    };
    if next.version != expected_version {
        return false;
    }
    let width_rank = |w: xcr_primitives::DigestWidth| -> u8 {
        match w {
            xcr_primitives::DigestWidth::Bits256 => 0,
            xcr_primitives::DigestWidth::Bits384 => 1,
            xcr_primitives::DigestWidth::Bits512 => 2,
        }
    };
    let width_ok =
        width_rank(next.state_commitment_width) >= width_rank(base.state_commitment_width);
    let escape_ok = !base.key_rotation.escape_signed_only || next.key_rotation.escape_signed_only;
    let sunset_ok = !base.pq_pool_sunset_active || next.pq_pool_sunset_active;
    if !(width_ok && escape_ok && sunset_ok) {
        return false;
    }
    let changed = next.state_commitment_width != base.state_commitment_width
        || next.key_rotation.escape_signed_only != base.key_rotation.escape_signed_only
        || next.pq_pool_sunset_active != base.pq_pool_sunset_active;
    if !changed {
        return false;
    }
    let mut expected = *base;
    expected.version = next.version;
    expected.state_commitment_width = next.state_commitment_width;
    expected.key_rotation.escape_signed_only = next.key_rotation.escape_signed_only;
    expected.pq_pool_sunset_active = next.pq_pool_sunset_active;
    *next == expected
}

/// Verifies that a Mainnet [`RuleEntry`] table preserves the canonical frozen Mainnet genesis
/// entry verbatim and rejects any [`Activation::PauseModule`], [`Activation::Fixed`], or
/// non-cryptographic rule mutation; only precommitted monotonic cryptographic-defense
/// `Activation::Signalled` ratchets are permitted (`H-01`, `H-07`, `H-08`, `C-02`).
pub fn check_frozen_mainnet_rule_entries(
    entries: &[RuleEntry],
) -> Result<(), ReleaseInstallRefused> {
    let canonical = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let Some(genesis) = canonical.entries().first() else {
        return Err(ReleaseInstallRefused::FrozenMainnetRuleScheduleMutation);
    };
    if entries.first() != Some(genesis) {
        return Err(ReleaseInstallRefused::FrozenMainnetRuleScheduleMutation);
    }
    for pair in entries.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        if !matches!(next.activation, Activation::Signalled { .. }) {
            return Err(ReleaseInstallRefused::FrozenMainnetRuleScheduleMutation);
        }
        if !is_allowed_mainnet_crypto_defense_ratchet(&prev.rules, &next.rules) {
            return Err(ReleaseInstallRefused::FrozenMainnetRuleScheduleMutation);
        }
    }
    Ok(())
}

/// Enforces the **Frozen Mainnet Protocol Invariant** (`H-01`): on [`NetworkProfile::Mainnet`],
/// monetary, fee, quorum, and Genesis feature rules are permanently immutable and
/// [`Activation::PauseModule`] / [`Activation::Fixed`] are unconditionally forbidden. A candidate
/// release may advance `protocol_version` ONLY when introducing a precommitted monotonic
/// cryptographic-defense ratchet validated by [`check_frozen_mainnet_rule_entries`].
pub fn check_frozen_mainnet_release(
    network: NetworkProfile,
    manifest: &NodeReleaseManifest,
    current_rules: &RuleSchedule,
    candidate_rules: Option<&RuleSchedule>,
) -> Result<(), ReleaseInstallRefused> {
    if current_rules.network() != network {
        return Err(ReleaseInstallRefused::NetworkScheduleMismatch);
    }
    if let Some(cand) = candidate_rules
        && cand.network() != network
    {
        return Err(ReleaseInstallRefused::NetworkScheduleMismatch);
    }
    if network != NetworkProfile::Mainnet {
        return Ok(());
    }
    check_frozen_mainnet_rule_entries(current_rules.entries())?;
    if let Some(cand) = candidate_rules {
        check_frozen_mainnet_rule_entries(cand.entries())?;
        // Candidate must strictly extend `current_rules` (never drop or alter existing entries).
        if cand.entries().len() < current_rules.entries().len()
            || cand.entries()[..current_rules.entries().len()] != *current_rules.entries()
        {
            return Err(ReleaseInstallRefused::FrozenMainnetRuleScheduleMutation);
        }
        if manifest.protocol_version != cand.max_known_version() {
            return Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange);
        }
    } else if manifest.protocol_version != current_rules.max_known_version() {
        return Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange);
    }
    Ok(())
}

/// Computes the required backing grace period in epochs for `manifest` under `authority` and
/// `rules`: unanimous `n`-of-`n` (`n >= 2`) threshold emergency patches use
/// `rules.grace_epochs.min(EMERGENCY_PATCH_GRACE_EPOCHS)` (`24h`), while standard releases wait
/// the full `rules.grace_epochs` (`30d` in production).
pub fn required_release_grace_epochs(
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    rules: ReleaseHandoverRules,
) -> u64 {
    if manifest.verify_unanimous_threshold_signatures(authority) {
        rules.grace_epochs.min(EMERGENCY_PATCH_GRACE_EPOCHS)
    } else {
        rules.grace_epochs
    }
}

/// Single authoritative release-installability gate consolidating:
/// 1. Structural manifest bounds & **Frozen Mainnet Protocol Invariant** (`protocol_version ==
///    max_known_version()` and no added/mutated `RuleSchedule` or `PauseModule` entries);
/// 2. Automatic [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] dead-man transition into keyholder-free
///    Phase 2 (`[S3-03]`);
/// 3. Phase 1 (`Keyholders`): Mainnet pinned-authority requirement, single-founder sunset
///    (`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`), and classical + agile post-quantum / threshold
///    signature verification;
/// 4. Phase 2 (`ReleaseAuthorityPhase::Network`, true keyholder-free): NO custodian signature
///    required — governed exclusively by `>= 85%` sealed PoNC compute supermajority (via either
///    [`CompactSealedComputeWindow`] or legacy [`SealedComputeWindow`] + [`ReleaseSignalTally`])
///    plus continuous grace period (`EMERGENCY_PATCH_GRACE_EPOCHS` only when an active threshold
///    authority also supplies verified unanimous `n`-of-`n` signatures and inactivity sunset has
///    not triggered).
pub fn verify_release_installable(
    manifest: &NodeReleaseManifest,
    ctx: &ReleaseInstallContext<'_>,
) -> Result<ReleaseInstallVerdict, ReleaseInstallRefused> {
    if !manifest.is_structurally_valid() {
        return Err(ReleaseInstallRefused::MalformedManifest);
    }

    let (effective_phase, custodian_inactivity_sunset_triggered) =
        match (ctx.phase, ctx.last_authority_activity_epoch) {
            (ReleaseAuthorityPhase::Keyholders, Some(last_activity)) => {
                let resolved =
                    effective_release_phase(ctx.phase, ctx.current_epoch.0, last_activity.0);
                let triggered = matches!(resolved, ReleaseAuthorityPhase::Network { .. });
                (resolved, triggered)
            }
            (ReleaseAuthorityPhase::Keyholders, None)
            | (ReleaseAuthorityPhase::Network { .. }, _) => (ctx.phase, false),
        };
    let keyholder_free_phase2 = matches!(effective_phase, ReleaseAuthorityPhase::Network { .. });

    // `R-07`: An unpinned Mainnet `Keyholders` placeholder MUST NEVER bypass `AuthorityNotPinned`
    // via inactivity sunset into keyholder-free Phase 2. Genuine Phase 2 (`ctx.phase == Network`)
    // remains keyholder-free once Mainnet has explicitly entered Phase 2.
    let explicit_phase2 = matches!(ctx.phase, ReleaseAuthorityPhase::Network { .. });
    if !explicit_phase2
        && ctx.network == NetworkProfile::Mainnet
        && !ctx.authority.is_mainnet_ready()
    {
        return Err(ReleaseInstallRefused::AuthorityNotPinned);
    }

    check_frozen_mainnet_release(
        ctx.network,
        manifest,
        ctx.current_rules,
        ctx.candidate_rules,
    )?;
    if ctx.network == NetworkProfile::Mainnet
        && let Some(entries) = ctx.candidate_rule_entries
    {
        check_frozen_mainnet_rule_entries(entries)?;
    }

    if !keyholder_free_phase2 {
        if !ctx.authority.is_threshold() && ctx.current_epoch.0 >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
        {
            return Err(ReleaseInstallRefused::FounderKeySunset);
        }
        if !manifest.verify_signatures(ctx.authority) {
            return Err(ReleaseInstallRefused::InvalidSignature);
        }
    }

    let window_requires_supermajority = match ctx.compact_compute_window {
        Some(compact) => compact.requires_supermajority(),
        None => ctx.compute_window.requires_supermajority(),
    };
    let supermajority_required = keyholder_free_phase2 || window_requires_supermajority;
    if !supermajority_required {
        return Ok(ReleaseInstallVerdict {
            supermajority_required: false,
            emergency_unanimous_grace: false,
            required_grace_epochs: 0,
            keyholder_free_phase2: false,
            custodian_inactivity_sunset_triggered: false,
        });
    }

    let build_hash = manifest.reproducible_build_hash();
    match ctx.compact_compute_window {
        Some(compact) => {
            if !compact.covers_full_window() {
                return Err(ReleaseInstallRefused::IncompleteComputeWindow);
            }
            if !compact.is_backed(&build_hash) {
                return Err(ReleaseInstallRefused::InsufficientComputeSupermajority);
            }
        }
        None => {
            if !ctx.compute_window.covers_full_window() {
                return Err(ReleaseInstallRefused::IncompleteComputeWindow);
            }
            let weights = ctx.compute_window.weights();
            let total_weight = ctx.compute_window.total_weight();
            if !ctx.signals.is_backed(&build_hash, &weights, total_weight) {
                return Err(ReleaseInstallRefused::InsufficientComputeSupermajority);
            }
        }
    }

    // Unanimous n-of-n emergency grace (24h) is permitted only when custodians have NOT sunset
    // via inactivity, the Mainnet authority is pinned, and all n-of-n threshold shares verify.
    let emergency_unanimous_grace = !custodian_inactivity_sunset_triggered
        && (ctx.network != NetworkProfile::Mainnet || ctx.authority.is_mainnet_ready())
        && manifest.verify_unanimous_threshold_signatures(ctx.authority);
    let required_grace_epochs = if emergency_unanimous_grace {
        ctx.handover_rules
            .grace_epochs
            .min(EMERGENCY_PATCH_GRACE_EPOCHS)
    } else {
        ctx.handover_rules.grace_epochs
    };
    let Some(since) = ctx.backed_since_epoch else {
        return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
    };
    let Some(ready_epoch) = since.0.checked_add(required_grace_epochs) else {
        return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
    };
    if ctx.current_epoch.0 < ready_epoch {
        return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
    }

    Ok(ReleaseInstallVerdict {
        supermajority_required: true,
        emergency_unanimous_grace,
        required_grace_epochs,
        keyholder_free_phase2,
        custodian_inactivity_sunset_triggered,
    })
}

/// Checks whether `manifest` is authorized at `current_epoch` under `authority` and `phase`.
///
/// In Phase 2 (`ReleaseAuthorityPhase::Network`), keyholder signatures are **not** required
/// (`[S3-03]`): a structurally valid reproducible build backed by `>= 85%` sealed compute passes
/// even if all custodians are extinct.
#[must_use]
pub fn verify_release_authority_at_epoch(
    current_epoch: u64,
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    phase: ReleaseAuthorityPhase,
    compute_attested: Option<(&ComputeAttestedRelease, &BTreeMap<Address, u64>, u128)>,
) -> bool {
    verify_release_authority_at_epoch_with_sunset(
        current_epoch,
        None,
        manifest,
        authority,
        phase,
        compute_attested,
        None,
    )
}

/// Like [`verify_release_authority_at_epoch`], also enforcing [`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`]
/// when `last_authority_activity_epoch` is supplied and accepting a [`CompactSealedComputeWindow`]
/// (`[S3-03]`, `[S3-04]`).
#[must_use]
pub fn verify_release_authority_at_epoch_with_sunset(
    current_epoch: u64,
    last_authority_activity_epoch: Option<u64>,
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    phase: ReleaseAuthorityPhase,
    compute_attested: Option<(&ComputeAttestedRelease, &BTreeMap<Address, u64>, u128)>,
    compact_window: Option<&CompactSealedComputeWindow>,
) -> bool {
    if !manifest.is_structurally_valid() {
        return false;
    }
    let effective = match last_authority_activity_epoch {
        Some(last) => effective_release_phase(phase, current_epoch, last),
        None => phase,
    };
    match effective {
        ReleaseAuthorityPhase::Keyholders => {
            if current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS && !authority.is_threshold() {
                return false;
            }
            manifest.verify_signatures(authority)
        }
        ReleaseAuthorityPhase::Network { .. } => {
            if let Some(compact) = compact_window {
                return compact.covers_full_window()
                    && compact.is_backed(&manifest.reproducible_build_hash());
            }
            compute_attested.is_some_and(|(bundle, eligible, total_w)| {
                bundle.manifest.reproducible_build_hash() == manifest.reproducible_build_hash()
                    && bundle.verify_compute_supermajority(eligible, total_w)
            })
        }
    }
}
