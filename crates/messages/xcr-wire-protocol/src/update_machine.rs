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

//! Pure, zero-I/O self-update chunk assembly, notice-period & staggered rollout gating, trial
//! conduct monitoring, and the sealed [`MaySwapBinary`] swap-authorization capability token.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Enforces `32 KiB` Merkle/SHA-256 swarm assembly, notice-period and
//!   deterministic canary wave timing, trial conduct rollback thresholds, and indivisible 5-gate
//!   pre-swap verification with zero filesystem, process, or wall-clock I/O.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_crypto::{ct_eq_slice, domain_hash, sha256};
use xcr_primitives::{Address, Hash32};

use crate::release_wire::{
    ArchiveManifest, BinaryChunkTree, CanaryWave, MAX_NODE_RELEASE_BINARY_BYTES,
    NODE_RELEASE_CHUNK_BYTES, NodeReleaseManifest, PlatformTarget, ROLLOUT_SLOT_DOMAIN,
    ReleaseAuthority, ReleaseInstallContext, ReleaseInstallRefused, ReleaseInstallVerdict,
    verify_binary_chunk, verify_release_installable,
};
use crate::update_abi::{
    ConstitutionReportError, SHADOW_FAILED_PREFIX, SHADOW_MONEY_RULE_BROKEN_PREFIX,
    ShadowCheckpointLine, parse_self_check_ok, parse_shadow_alive, parse_shadow_checkpoint,
    required_shadow_seals, verify_constitution_report_evidence,
};

// ── Swarm Chunk Assembler ───────────────────────────────────────────────────────────────────────

/// Errors returned by [`SwarmChunkAssembler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkAssemblyError {
    InvalidManifestSignature,
    MissingTargetArtifact,
    InvalidBinaryLength,
    ChunkCountMismatch,
    ChunkIndexOutOfRange {
        index: u32,
        total_chunks: u32,
    },
    DuplicateChunk(u32),
    InvalidChunkLength {
        index: u32,
        expected: usize,
        got: usize,
    },
    CorruptedChunk(u32),
    Incomplete {
        missing: u32,
    },
    AssembledDigestMismatch,
}

impl fmt::Display for ChunkAssemblyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifestSignature => {
                f.write_str("release manifest signature failed verification under authority")
            }
            Self::MissingTargetArtifact => {
                f.write_str("release manifest contains no artifact for the requested target")
            }
            Self::InvalidBinaryLength => f.write_str(
                "declared binary length is zero or exceeds MAX_NODE_RELEASE_BINARY_BYTES",
            ),
            Self::ChunkCountMismatch => {
                f.write_str("provided chunk hash count does not match declared binary length")
            }
            Self::ChunkIndexOutOfRange {
                index,
                total_chunks,
            } => write!(f, "chunk index {index} out of range (total {total_chunks})"),
            Self::DuplicateChunk(idx) => write!(f, "duplicate chunk {idx} already verified"),
            Self::InvalidChunkLength {
                index,
                expected,
                got,
            } => write!(
                f,
                "chunk {index} length {got} does not match expected {expected} bytes"
            ),
            Self::CorruptedChunk(idx) => write!(f, "chunk {idx} failed cryptographic verification"),
            Self::Incomplete { missing } => {
                write!(
                    f,
                    "cannot assemble binary: {missing} chunk(s) still missing"
                )
            }
            Self::AssembledDigestMismatch => {
                f.write_str("assembled binary failed final SHA-256 or Merkle root verification")
            }
        }
    }
}

impl core::error::Error for ChunkAssemblyError {}

/// Outcome of accepting one verified chunk into [`SwarmChunkAssembler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkIngestStatus {
    Accepted { received: u32, total: u32 },
    Complete,
}

#[derive(Clone, Debug)]
enum ChunkVerificationMode {
    MerkleRoot(Hash32),
    PerChunkSha256(Vec<[u8; 32]>),
}

/// Pure Sans-I/O `32 KiB` release binary chunk verifier and assembler.
#[derive(Clone, Debug)]
pub struct SwarmChunkAssembler {
    build_number: Option<u64>,
    reproducible_build_hash: Option<Hash32>,
    target_label: String,
    expected_byte_len: u64,
    expected_sha256: [u8; 32],
    total_chunks: u32,
    verification: ChunkVerificationMode,
    verified_chunks: BTreeMap<u32, Vec<u8>>,
    missing: BTreeSet<u32>,
}

impl SwarmChunkAssembler {
    /// Initializes an assembler from a verified [`ArchiveManifest`] and explicit per-chunk
    /// `32 KiB` SHA-256 hashes (or a single-chunk hash for binaries `<= 32 KiB`).
    pub fn from_archive_manifest(
        manifest: &ArchiveManifest,
        authority: &ReleaseAuthority,
        target: &str,
        expected_byte_len: u64,
        chunk_sha256s: Vec<[u8; 32]>,
    ) -> Result<Self, ChunkAssemblyError> {
        if !manifest.verify(authority) {
            return Err(ChunkAssemblyError::InvalidManifestSignature);
        }
        let archive = manifest
            .archive(target)
            .ok_or(ChunkAssemblyError::MissingTargetArtifact)?;
        if expected_byte_len == 0 || expected_byte_len > MAX_NODE_RELEASE_BINARY_BYTES as u64 {
            return Err(ChunkAssemblyError::InvalidBinaryLength);
        }
        let total_chunks =
            u32::try_from(expected_byte_len.div_ceil(NODE_RELEASE_CHUNK_BYTES as u64))
                .map_err(|_| ChunkAssemblyError::InvalidBinaryLength)?;
        if chunk_sha256s.len() != total_chunks as usize {
            return Err(ChunkAssemblyError::ChunkCountMismatch);
        }
        let missing = (0..total_chunks).collect();
        Ok(Self {
            build_number: None,
            reproducible_build_hash: None,
            target_label: String::from(target),
            expected_byte_len,
            expected_sha256: archive.sha256,
            total_chunks,
            verification: ChunkVerificationMode::PerChunkSha256(chunk_sha256s),
            verified_chunks: BTreeMap::new(),
            missing,
        })
    }

    /// Initializes an assembler from a verified [`NodeReleaseManifest`] for `target`, verifying
    /// every incoming `32 KiB` chunk against the manifest's signed `chunk_merkle_root`.
    pub fn from_node_manifest(
        manifest: &NodeReleaseManifest,
        authority: &ReleaseAuthority,
        target: PlatformTarget,
    ) -> Result<Self, ChunkAssemblyError> {
        if !manifest.verify_signatures(authority) {
            return Err(ChunkAssemblyError::InvalidManifestSignature);
        }
        Self::from_verified_manifest_inner(manifest, target)
    }

    /// Initializes an assembler from a [`NodeReleaseManifest`] that passed
    /// [`verify_release_installable`] (including keyholder-free Phase 2 manifests verified via
    /// `>= 85%` sealed PoNC compute consensus, `[S3-03]`).
    pub fn from_installable_node_manifest(
        manifest: &NodeReleaseManifest,
        ctx: &ReleaseInstallContext<'_>,
        target: PlatformTarget,
    ) -> Result<Self, ChunkAssemblyError> {
        if verify_release_installable(manifest, ctx).is_err() {
            return Err(ChunkAssemblyError::InvalidManifestSignature);
        }
        Self::from_verified_manifest_inner(manifest, target)
    }

    fn from_verified_manifest_inner(
        manifest: &NodeReleaseManifest,
        target: PlatformTarget,
    ) -> Result<Self, ChunkAssemblyError> {
        let art = manifest
            .artifacts
            .get(&target)
            .ok_or(ChunkAssemblyError::MissingTargetArtifact)?;
        if art.byte_len == 0 || art.byte_len > MAX_NODE_RELEASE_BINARY_BYTES as u64 {
            return Err(ChunkAssemblyError::InvalidBinaryLength);
        }
        let total_chunks = art.total_chunks();
        if total_chunks == 0 {
            return Err(ChunkAssemblyError::InvalidBinaryLength);
        }
        let missing = (0..total_chunks).collect();
        Ok(Self {
            build_number: Some(manifest.build_number),
            reproducible_build_hash: Some(manifest.reproducible_build_hash()),
            target_label: String::from(target.as_str()),
            expected_byte_len: art.byte_len,
            expected_sha256: art.sha256,
            total_chunks,
            verification: ChunkVerificationMode::MerkleRoot(art.chunk_merkle_root),
            verified_chunks: BTreeMap::new(),
            missing,
        })
    }

    /// Expected byte length of chunk `index`.
    fn expected_chunk_len(&self, index: u32) -> Option<usize> {
        if index >= self.total_chunks {
            return None;
        }
        if index + 1 < self.total_chunks {
            Some(NODE_RELEASE_CHUNK_BYTES)
        } else {
            let full_prefix = u64::from(index).checked_mul(NODE_RELEASE_CHUNK_BYTES as u64)?;
            let rem = self.expected_byte_len.checked_sub(full_prefix)?;
            usize::try_from(rem).ok()
        }
    }

    /// Verifies and inserts chunk `chunk_index`.
    ///
    /// Rejects out-of-range indices, duplicates, wrong-length slices, and chunks failing
    /// SHA-256 or Merkle proof verification.
    pub fn ingest_chunk(
        &mut self,
        chunk_index: u32,
        chunk_bytes: Vec<u8>,
        merkle_proof: &[Hash32],
    ) -> Result<ChunkIngestStatus, ChunkAssemblyError> {
        if chunk_index >= self.total_chunks {
            return Err(ChunkAssemblyError::ChunkIndexOutOfRange {
                index: chunk_index,
                total_chunks: self.total_chunks,
            });
        }
        if self.verified_chunks.contains_key(&chunk_index) {
            return Err(ChunkAssemblyError::DuplicateChunk(chunk_index));
        }
        let expected_len = self.expected_chunk_len(chunk_index).ok_or(
            ChunkAssemblyError::ChunkIndexOutOfRange {
                index: chunk_index,
                total_chunks: self.total_chunks,
            },
        )?;
        if chunk_bytes.len() != expected_len {
            return Err(ChunkAssemblyError::InvalidChunkLength {
                index: chunk_index,
                expected: expected_len,
                got: chunk_bytes.len(),
            });
        }

        let valid = match &self.verification {
            ChunkVerificationMode::MerkleRoot(root) => verify_binary_chunk(
                chunk_index,
                self.total_chunks,
                &chunk_bytes,
                merkle_proof,
                root,
            ),
            ChunkVerificationMode::PerChunkSha256(hashes) => {
                let got = sha256(&chunk_bytes);
                ct_eq_slice(&got, &hashes[chunk_index as usize])
            }
        };
        if !valid {
            return Err(ChunkAssemblyError::CorruptedChunk(chunk_index));
        }

        self.verified_chunks.insert(chunk_index, chunk_bytes);
        self.missing.remove(&chunk_index);
        if self.missing.is_empty() {
            Ok(ChunkIngestStatus::Complete)
        } else {
            Ok(ChunkIngestStatus::Accepted {
                received: u32::try_from(self.verified_chunks.len()).unwrap_or(u32::MAX),
                total: self.total_chunks,
            })
        }
    }

    /// Deterministically ordered list of chunk indices still missing.
    #[must_use]
    pub fn missing_chunks(&self) -> Vec<u32> {
        self.missing.iter().copied().collect()
    }

    /// Lowest missing chunk index, or `None` when all chunks have been verified.
    #[must_use]
    pub fn next_missing_chunk(&self) -> Option<u32> {
        self.missing.first().copied()
    }

    /// Returns `true` iff 100% of expected chunks have been verified.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && self.verified_chunks.len() == self.total_chunks as usize
    }

    /// Total number of chunks expected for this binary.
    #[must_use]
    pub const fn total_chunks(&self) -> u32 {
        self.total_chunks
    }

    /// Number of verified chunks collected so far.
    #[must_use]
    pub fn received_chunks(&self) -> u32 {
        u32::try_from(self.verified_chunks.len()).unwrap_or(u32::MAX)
    }

    /// Target label (`linux-x86_64`, `windows-x86_64`, etc.).
    #[must_use]
    pub fn target_label(&self) -> &str {
        &self.target_label
    }

    /// Manifest build number if initialized from [`NodeReleaseManifest`].
    #[must_use]
    pub const fn build_number(&self) -> Option<u64> {
        self.build_number
    }

    /// Manifest reproducible build hash if initialized from [`NodeReleaseManifest`].
    #[must_use]
    pub const fn reproducible_build_hash(&self) -> Option<Hash32> {
        self.reproducible_build_hash
    }

    /// Assembles the full binary bytes ONLY when 100% of chunks are present and the complete
    /// image passes final SHA-256 (and Merkle root when present) verification.
    pub fn assemble_verified(&self) -> Result<Vec<u8>, ChunkAssemblyError> {
        if !self.is_complete() {
            return Err(ChunkAssemblyError::Incomplete {
                missing: u32::try_from(self.missing.len()).unwrap_or(u32::MAX),
            });
        }
        let expected_usize = usize::try_from(self.expected_byte_len)
            .map_err(|_| ChunkAssemblyError::InvalidBinaryLength)?;
        let mut out = Vec::with_capacity(expected_usize);
        for idx in 0..self.total_chunks {
            let Some(chunk) = self.verified_chunks.get(&idx) else {
                return Err(ChunkAssemblyError::Incomplete { missing: 1 });
            };
            out.extend_from_slice(chunk);
        }
        if out.len() as u64 != self.expected_byte_len {
            return Err(ChunkAssemblyError::AssembledDigestMismatch);
        }
        let full_sha = sha256(&out);
        if !ct_eq_slice(&full_sha, &self.expected_sha256) {
            return Err(ChunkAssemblyError::AssembledDigestMismatch);
        }
        if let ChunkVerificationMode::MerkleRoot(expected_root) = &self.verification {
            let Some(tree) = BinaryChunkTree::build(&out) else {
                return Err(ChunkAssemblyError::AssembledDigestMismatch);
            };
            if !ct_eq_slice(tree.root().as_bytes(), expected_root.as_bytes()) {
                return Err(ChunkAssemblyError::AssembledDigestMismatch);
            }
        }
        Ok(out)
    }
}

// ── Notice Period & Staggered Rollout Gate ──────────────────────────────────────────────────────

/// Canonical Credits epoch duration in seconds (`60` seconds per epoch, `1,440` epochs = `24` h).
pub const EPOCH_SECS: u64 = 60;

/// Default release notice period in seconds (`24` hours = `1,440` epochs = `86,400` seconds).
pub const DEFAULT_RELEASE_NOTICE_SECS: u64 = 24 * 3_600;

/// Computed rollout cohort and unlock schedule for one `(node_address, build_hash)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RolloutSchedule {
    pub wave: CanaryWave,
    pub slot_bps: u64,
    pub notice_ready_unix: u64,
    pub unlock_unix: u64,
}

/// Why [`NoticePeriodAndRolloutGate::evaluate`] refused immediate rollout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RolloutGateRefused {
    TimestampOverflow,
    NoticePeriodBelowMinimum {
        required: u64,
        provided: u64,
    },
    RolloutWindowBelowManifest {
        manifest_window: u64,
        provided: u64,
    },
    DeadlineWithoutMandatoryEpoch,
    DeadlineBeforeMandatoryEpoch {
        min_deadline_unix: u64,
        provided: u64,
    },
    NoticePeriodNotElapsed {
        now_unix: u64,
        notice_ready_unix: u64,
    },
    RolloutWaveNotOpen {
        wave: CanaryWave,
        now_unix: u64,
        unlock_unix: u64,
    },
}

impl fmt::Display for RolloutGateRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimestampOverflow => {
                f.write_str("release notice or rollout schedule timestamp overflowed u64")
            }
            Self::NoticePeriodBelowMinimum { required, provided } => write!(
                f,
                "release notice period {provided} is below protocol minimum {required}"
            ),
            Self::RolloutWindowBelowManifest {
                manifest_window,
                provided,
            } => write!(
                f,
                "rollout window {provided}s is shorter than manifest rollout window {manifest_window}s"
            ),
            Self::DeadlineWithoutMandatoryEpoch => {
                f.write_str("rollout deadline cannot be set when manifest has no required_by_epoch")
            }
            Self::DeadlineBeforeMandatoryEpoch {
                min_deadline_unix,
                provided,
            } => write!(
                f,
                "rollout deadline {provided}s collapses ahead of mandatory epoch deadline {min_deadline_unix}s"
            ),
            Self::NoticePeriodNotElapsed {
                now_unix,
                notice_ready_unix,
            } => write!(
                f,
                "release notice period has not elapsed ({now_unix} < {notice_ready_unix})"
            ),
            Self::RolloutWaveNotOpen {
                wave,
                now_unix,
                unlock_unix,
            } => write!(
                f,
                "rollout wave {wave:?} has not opened yet ({now_unix} < {unlock_unix})"
            ),
        }
    }
}

impl core::error::Error for RolloutGateRefused {}

/// Pure Sans-I/O release notice-period and deterministic per-node staggered rollout gate.
///
/// All fields are strictly private so callers cannot mutate notice or rollout window invariants
/// after construction; [`authorize_binary_swap`] additionally verifies the gate against the
/// signed [`NodeReleaseManifest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoticePeriodAndRolloutGate {
    announced_unix: u64,
    required_notice_secs: u64,
    rollout_window_secs: u64,
    deadline_unix: Option<u64>,
}

impl NoticePeriodAndRolloutGate {
    /// Creates a gate from announcement timestamp, notice period, rollout window, and optional
    /// mandatory deadline.
    #[must_use]
    pub const fn new(
        announced_unix: u64,
        required_notice_secs: u64,
        rollout_window_secs: u64,
        deadline_unix: Option<u64>,
    ) -> Self {
        Self {
            announced_unix,
            required_notice_secs,
            rollout_window_secs,
            deadline_unix,
        }
    }

    /// Creates a gate bound directly to `manifest`'s `rollout_window_epochs` converted to seconds
    /// (`rollout_window_epochs * EPOCH_SECS`, `A3-HIGH-04`).
    ///
    /// Callers with an active epoch that also want mandatory `required_by_epoch` deadline clamping
    /// in Unix seconds should use [`Self::for_manifest_at_epoch`].
    #[must_use]
    pub const fn for_manifest(
        announced_unix: u64,
        required_notice_secs: u64,
        manifest: &NodeReleaseManifest,
    ) -> Self {
        Self {
            announced_unix,
            required_notice_secs,
            rollout_window_secs: manifest.rollout_window_epochs.saturating_mul(EPOCH_SECS),
            deadline_unix: None,
        }
    }

    /// Creates a gate bound directly to `manifest`'s `rollout_window_epochs` and optional
    /// `required_by_epoch` deadline converted consistently into Unix seconds using
    /// [`EPOCH_SECS`] (`60` s/epoch) relative to `(announced_unix, active_epoch)` (`A3-HIGH-04`).
    #[must_use]
    pub const fn for_manifest_at_epoch(
        announced_unix: u64,
        active_epoch: u64,
        required_notice_secs: u64,
        manifest: &NodeReleaseManifest,
    ) -> Self {
        let deadline_unix = match manifest.required_by_epoch {
            Some(req) => {
                let remaining_epochs = req.saturating_sub(1).saturating_sub(active_epoch);
                Some(announced_unix.saturating_add(remaining_epochs.saturating_mul(EPOCH_SECS)))
            }
            None => None,
        };
        Self {
            announced_unix,
            required_notice_secs,
            rollout_window_secs: manifest.rollout_window_epochs.saturating_mul(EPOCH_SECS),
            deadline_unix,
        }
    }

    /// Unix timestamp (seconds) when this node first observed the release.
    #[must_use]
    pub const fn announced_unix(&self) -> u64 {
        self.announced_unix
    }

    /// Required notice delay in seconds before the rollout window opens.
    #[must_use]
    pub const fn required_notice_secs(&self) -> u64 {
        self.required_notice_secs
    }

    /// Staggered rollout window duration in seconds across canary/early/main cohorts.
    #[must_use]
    pub const fn rollout_window_secs(&self) -> u64 {
        self.rollout_window_secs
    }

    /// Optional mandatory upgrade deadline (Unix seconds) clamping rollout delay.
    #[must_use]
    pub const fn deadline_unix(&self) -> Option<u64> {
        self.deadline_unix
    }

    /// Verifies that this gate satisfies the signed `manifest`'s rollout window, mandatory
    /// deadline binding, and protocol minimum notice period at `active_epoch` — converting both
    /// `required_shadow_seals` (epochs) and `manifest.rollout_window_epochs` (epochs) to seconds
    /// via [`EPOCH_SECS`] (`60` s/epoch, `A3-HIGH-04`).
    pub fn check_manifest_invariants(
        &self,
        manifest: &NodeReleaseManifest,
        active_epoch: u64,
    ) -> Result<(), RolloutGateRefused> {
        let min_notice_secs = required_shadow_seals(manifest.required_by_epoch, active_epoch)
            .saturating_mul(EPOCH_SECS);
        if self.required_notice_secs < min_notice_secs {
            return Err(RolloutGateRefused::NoticePeriodBelowMinimum {
                required: min_notice_secs,
                provided: self.required_notice_secs,
            });
        }
        let manifest_window_secs = manifest.rollout_window_epochs.saturating_mul(EPOCH_SECS);
        if self.rollout_window_secs < manifest_window_secs {
            return Err(RolloutGateRefused::RolloutWindowBelowManifest {
                manifest_window: manifest_window_secs,
                provided: self.rollout_window_secs,
            });
        }
        match (self.deadline_unix, manifest.required_by_epoch) {
            (Some(_), None) => return Err(RolloutGateRefused::DeadlineWithoutMandatoryEpoch),
            (Some(deadline), Some(req)) => {
                let remaining_epochs = req.saturating_sub(1).saturating_sub(active_epoch);
                let min_deadline_unix = self
                    .announced_unix
                    .checked_add(remaining_epochs.saturating_mul(EPOCH_SECS))
                    .ok_or(RolloutGateRefused::TimestampOverflow)?;
                if deadline < min_deadline_unix {
                    return Err(RolloutGateRefused::DeadlineBeforeMandatoryEpoch {
                        min_deadline_unix,
                        provided: deadline,
                    });
                }
            }
            (None, _) => {}
        }
        Ok(())
    }

    /// Deterministic rollout bucket in `[0, 10_000)` seeded by `node_address` and `build_hash`.
    #[must_use]
    pub fn rollout_bucket_bps(node_address: &Address, build_hash: &Hash32) -> u64 {
        let h = domain_hash(
            ROLLOUT_SLOT_DOMAIN,
            &[node_address.as_bytes(), build_hash.as_bytes()],
        );
        u64::from_le_bytes([
            h.0[0], h.0[1], h.0[2], h.0[3], h.0[4], h.0[5], h.0[6], h.0[7],
        ]) % 10_000
    }

    /// Computes this node's smooth-jittered deterministic canary wave and unlock timestamp for
    /// `build_hash` (`CanaryOnePercent` in `[0, window/16)`, `EarlyNinePercent` in
    /// `[window/16, window/4)`, `MainRollingWave` in `[window/4, window)`, `S4-08`).
    pub fn schedule_for_node(
        &self,
        node_address: &Address,
        build_hash: &Hash32,
    ) -> Result<RolloutSchedule, RolloutGateRefused> {
        self.schedule_for_node_at_scale(node_address, build_hash, 0)
    }

    /// Scale-aware smooth-jittered rollout schedule capping Canary cohort size at
    /// `min(1%, 10_000 / N_est)` (`S4-08`).
    pub fn schedule_for_node_at_scale(
        &self,
        node_address: &Address,
        build_hash: &Hash32,
        estimated_network_nodes: u64,
    ) -> Result<RolloutSchedule, RolloutGateRefused> {
        let notice_ready_unix = self
            .announced_unix
            .checked_add(self.required_notice_secs)
            .ok_or(RolloutGateRefused::TimestampOverflow)?;
        let h = domain_hash(
            ROLLOUT_SLOT_DOMAIN,
            &[node_address.as_bytes(), build_hash.as_bytes()],
        );
        let slot_u64 = u64::from_le_bytes([
            h.0[0], h.0[1], h.0[2], h.0[3], h.0[4], h.0[5], h.0[6], h.0[7],
        ]);
        let jitter_u64 = u64::from_le_bytes([
            h.0[8], h.0[9], h.0[10], h.0[11], h.0[12], h.0[13], h.0[14], h.0[15],
        ]);
        let (wave, delay_secs, slot_bps) =
            crate::release_wire::compute_smooth_rollout_wave_and_delay(
                slot_u64,
                jitter_u64,
                self.rollout_window_secs,
                estimated_network_nodes,
            );
        let mut unlock_unix = notice_ready_unix.saturating_add(delay_secs);
        if let Some(deadline) = self.deadline_unix {
            unlock_unix = unlock_unix.min(deadline).max(notice_ready_unix);
        }
        Ok(RolloutSchedule {
            wave,
            slot_bps,
            notice_ready_unix,
            unlock_unix,
        })
    }

    /// Evaluates whether both the notice period and this node's staggered rollout bucket are open
    /// at `now_unix`.
    pub fn evaluate(
        &self,
        node_address: &Address,
        build_hash: &Hash32,
        now_unix: u64,
    ) -> Result<RolloutSchedule, RolloutGateRefused> {
        let schedule = self.schedule_for_node(node_address, build_hash)?;
        if now_unix < schedule.notice_ready_unix {
            return Err(RolloutGateRefused::NoticePeriodNotElapsed {
                now_unix,
                notice_ready_unix: schedule.notice_ready_unix,
            });
        }
        if now_unix < schedule.unlock_unix {
            return Err(RolloutGateRefused::RolloutWaveNotOpen {
                wave: schedule.wave,
                now_unix,
                unlock_unix: schedule.unlock_unix,
            });
        }
        Ok(schedule)
    }
}

// ── Trial Conduct Gate & Rollback Verdict ───────────────────────────────────────────────────────

/// Default consecutive network-silence watchdog misses before escalating to permanent rollback.
pub const DEFAULT_MAX_WATCHDOG_MISSES: u32 = 3;
/// Default boot/runtime crash count triggering automatic rollback.
pub const DEFAULT_MAX_CRASH_RESTARTS: u32 = 2;
/// Default retry cooldown in seconds for transient network-silence watchdog misses (`6` hours).
pub const DEFAULT_SILENCE_COOLDOWN_SECS: u64 = 6 * 3_600;
/// Default seal slowdown threshold percentage (`150%` of baseline).
pub const DEFAULT_SEAL_SLOWDOWN_PERCENT: u64 = 150;
/// Default minimum absolute seal slowdown delta (`30,000 ms`).
pub const DEFAULT_SEAL_SLOWER_BY_MS: u64 = 30_000;
/// Default payment confirmation slowdown threshold percentage (`200%` of baseline).
pub const DEFAULT_CONFIRM_SLOWDOWN_PERCENT: u64 = 200;
/// Default minimum absolute confirmation slowdown delta (`500 ms`).
pub const DEFAULT_CONFIRM_SLOWER_BY_MS: u64 = 500;

/// Prohibited trial subprocess behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConductBreachKind {
    OpenedNetworkSocket,
    OpenedSecretFile,
    UnexpectedStdout,
}

/// Specific reason [`TrialConductGate`] issued an automatic rollback verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialRollbackReason {
    WatchdogTimeout { misses: u32 },
    CrashLoop { crashes: u32 },
    MoneyRuleBroken,
    ConductBreach(ConductBreachKind),
    SealSlowdown { baseline_ms: u64, observed_ms: u64 },
    ConfirmSlowdown { baseline_ms: u64, observed_ms: u64 },
}

/// Current verdict of [`TrialConductGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialVerdict {
    Healthy,
    Warning { crashes: u32 },
    CooldownRetry { retry_after_secs: u64, misses: u32 },
    Rollback(TrialRollbackReason),
}

/// Policy thresholds for [`TrialConductGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialConductPolicy {
    pub max_watchdog_misses: u32,
    pub max_crash_restarts: u32,
    pub silence_cooldown_secs: u64,
    pub seal_slowdown_percent: u64,
    pub seal_slower_by_ms: u64,
    pub confirm_slowdown_percent: u64,
    pub confirm_slower_by_ms: u64,
}

impl Default for TrialConductPolicy {
    fn default() -> Self {
        Self {
            max_watchdog_misses: DEFAULT_MAX_WATCHDOG_MISSES,
            max_crash_restarts: DEFAULT_MAX_CRASH_RESTARTS,
            silence_cooldown_secs: DEFAULT_SILENCE_COOLDOWN_SECS,
            seal_slowdown_percent: DEFAULT_SEAL_SLOWDOWN_PERCENT,
            seal_slower_by_ms: DEFAULT_SEAL_SLOWER_BY_MS,
            confirm_slowdown_percent: DEFAULT_CONFIRM_SLOWDOWN_PERCENT,
            confirm_slower_by_ms: DEFAULT_CONFIRM_SLOWER_BY_MS,
        }
    }
}

/// Pure Sans-I/O trial and post-swap conduct monitor tracking watchdog misses, crashes,
/// money-rule violations, trial isolation breaches, and latency degradation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialConductGate {
    policy: TrialConductPolicy,
    watchdog_misses: u32,
    crash_count: u32,
    money_rule_breaks: u32,
    verdict: TrialVerdict,
}

impl Default for TrialConductGate {
    fn default() -> Self {
        Self::new(TrialConductPolicy::default())
    }
}

impl TrialConductGate {
    /// Creates a healthy trial conduct gate with `policy`.
    #[must_use]
    pub const fn new(policy: TrialConductPolicy) -> Self {
        Self {
            policy,
            watchdog_misses: 0,
            crash_count: 0,
            money_rule_breaks: 0,
            verdict: TrialVerdict::Healthy,
        }
    }

    /// Records a seal-watchdog timeout. When `connected_peers == 0` (local ISP disconnect),
    /// transient silence is ignored instead of falsely blacklisting a healthy build.
    pub fn record_watchdog_miss(&mut self, connected_peers: usize) -> TrialVerdict {
        if matches!(self.verdict, TrialVerdict::Rollback(_)) {
            return self.verdict;
        }
        if connected_peers == 0 {
            return self.verdict;
        }
        self.watchdog_misses = self.watchdog_misses.saturating_add(1);
        let limit = self.policy.max_watchdog_misses.max(1);
        if self.watchdog_misses >= limit {
            self.verdict = TrialVerdict::Rollback(TrialRollbackReason::WatchdogTimeout {
                misses: self.watchdog_misses,
            });
        } else {
            self.verdict = TrialVerdict::CooldownRetry {
                retry_after_secs: self.policy.silence_cooldown_secs,
                misses: self.watchdog_misses,
            };
        }
        self.verdict
    }

    /// Records a binary crash during trial or boot-guard window.
    pub fn record_crash(&mut self) -> TrialVerdict {
        if matches!(self.verdict, TrialVerdict::Rollback(_)) {
            return self.verdict;
        }
        self.crash_count = self.crash_count.saturating_add(1);
        let limit = self.policy.max_crash_restarts.max(1);
        if self.crash_count >= limit {
            self.verdict = TrialVerdict::Rollback(TrialRollbackReason::CrashLoop {
                crashes: self.crash_count,
            });
        } else {
            self.verdict = TrialVerdict::Warning {
                crashes: self.crash_count,
            };
        }
        self.verdict
    }

    /// Records a broken money rule: immediately escalates to permanent rollback.
    pub fn record_money_rule_broken(&mut self) -> TrialVerdict {
        self.money_rule_breaks = self.money_rule_breaks.saturating_add(1);
        self.verdict = TrialVerdict::Rollback(TrialRollbackReason::MoneyRuleBroken);
        self.verdict
    }

    /// Records a trial isolation violation: immediately escalates to permanent rollback.
    pub fn record_conduct_breach(&mut self, kind: ConductBreachKind) -> TrialVerdict {
        self.verdict = TrialVerdict::Rollback(TrialRollbackReason::ConductBreach(kind));
        self.verdict
    }

    /// Checks observed median seal and payment-confirmation latencies against pre-swap baselines
    /// using overflow-free `u128` arithmetic.
    pub fn evaluate_latency_degradation(
        &mut self,
        baseline_seal_ms: Option<u64>,
        observed_seal_ms: Option<u64>,
        baseline_confirm_ms: Option<u64>,
        observed_confirm_ms: Option<u64>,
    ) -> TrialVerdict {
        if matches!(self.verdict, TrialVerdict::Rollback(_)) {
            return self.verdict;
        }
        if let (Some(base), Some(obs)) = (baseline_seal_ms, observed_seal_ms)
            && u128::from(obs) * 100
                > u128::from(base) * u128::from(self.policy.seal_slowdown_percent)
            && u128::from(obs)
                > u128::from(base).saturating_add(u128::from(self.policy.seal_slower_by_ms))
        {
            self.verdict = TrialVerdict::Rollback(TrialRollbackReason::SealSlowdown {
                baseline_ms: base,
                observed_ms: obs,
            });
            return self.verdict;
        }
        if let (Some(base), Some(obs)) = (baseline_confirm_ms, observed_confirm_ms)
            && u128::from(obs) * 100
                > u128::from(base) * u128::from(self.policy.confirm_slowdown_percent)
            && u128::from(obs)
                > u128::from(base).saturating_add(u128::from(self.policy.confirm_slower_by_ms))
        {
            self.verdict = TrialVerdict::Rollback(TrialRollbackReason::ConfirmSlowdown {
                baseline_ms: base,
                observed_ms: obs,
            });
            return self.verdict;
        }
        self.verdict
    }

    /// Current verdict.
    #[must_use]
    pub const fn verdict(&self) -> TrialVerdict {
        self.verdict
    }

    /// Returns `true` only when no warning, cooldown, or rollback has been recorded.
    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        matches!(self.verdict, TrialVerdict::Healthy)
    }

    /// Total watchdog misses recorded.
    #[must_use]
    pub const fn watchdog_misses(&self) -> u32 {
        self.watchdog_misses
    }

    /// Total crashes recorded.
    #[must_use]
    pub const fn crash_count(&self) -> u32 {
        self.crash_count
    }

    /// Total money-rule breaks recorded.
    #[must_use]
    pub const fn money_rule_breaks(&self) -> u32 {
        self.money_rule_breaks
    }
}

// ── Sealed Swap Authorization Capability Token (`MaySwapBinary`) ────────────────────────────────

/// Pure evidence from the staged binary's `--constitution-report` and `--shadow-replay` runs.
#[derive(Clone, Copy, Debug)]
pub struct ShadowReplayEvidence<'a> {
    /// Random 32-byte challenge passed to `<staged_bin> --constitution-report <challenge>`.
    pub constitution_challenge: Hash32,
    /// Complete stdout lines computed by the running node for `constitution_challenge`.
    pub own_constitution_report_lines: &'a [String],
    /// Complete stdout lines captured from `<staged_bin> --constitution-report <challenge>`.
    pub constitution_report_lines: &'a [String],
    /// Expected checkpoints recorded by the running node in strictly ascending epoch order.
    pub expected_checkpoints: &'a [ShadowCheckpointLine],
    /// Raw stdout lines emitted by `<staged_bin> --shadow-replay`.
    pub observed_shadow_lines: &'a [String],
    /// Trial conduct monitor state accumulated during staging and shadow execution.
    pub trial_conduct: &'a TrialConductGate,
}

/// Complete error taxonomy explaining which of the five pre-swap gates refused binary replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapAuthorizationError {
    ReleaseNotInstallable(ReleaseInstallRefused),
    RolloutGateNotSatisfied(RolloutGateRefused),
    ChunkAssemblyFailed(ChunkAssemblyError),
    ManifestBuildHashMismatch,
    SelfCheckParseFailed,
    SelfCheckVersionMismatch,
    SelfCheckBuildMismatch { expected: u64, reported: u64 },
    ConstitutionReportIncomplete,
    ConstitutionReportRejected(ConstitutionReportError),
    TrialConductNotHealthy(TrialVerdict),
    ShadowMoneyRuleBroken,
    ShadowReplayFailed,
    UnexpectedShadowOutput,
    DuplicateShadowCheckpoint { epoch: u64 },
    UnexpectedShadowCheckpoint { epoch: u64 },
    ShadowCheckpointSkipped { expected_epoch: u64, got_epoch: u64 },
    ShadowCheckpointMismatch { epoch: u64 },
    InsufficientShadowSeals { agreed: u64, required: u64 },
}

impl fmt::Display for SwapAuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReleaseNotInstallable(e) => write!(f, "gate 1 failed: {e}"),
            Self::RolloutGateNotSatisfied(e) => write!(f, "gate 2 failed: {e}"),
            Self::ChunkAssemblyFailed(e) => write!(f, "gate 3 failed: {e}"),
            Self::ManifestBuildHashMismatch => {
                f.write_str("gate 3 failed: assembled binary or build hash does not match manifest")
            }
            Self::SelfCheckParseFailed => {
                f.write_str("gate 4 failed: --self-check stdout missing valid SELF_CHECK_OK line")
            }
            Self::SelfCheckVersionMismatch => {
                f.write_str("gate 4 failed: --self-check version does not match manifest.version")
            }
            Self::SelfCheckBuildMismatch { expected, reported } => write!(
                f,
                "gate 4 failed: --self-check reported build {reported}, manifest requires {expected}"
            ),
            Self::ConstitutionReportIncomplete => {
                f.write_str("gate 5 failed: --constitution-report missing terminating 'end' line")
            }
            Self::ConstitutionReportRejected(err) => {
                write!(f, "gate 5 failed: {err}")
            }
            Self::TrialConductNotHealthy(v) => {
                write!(
                    f,
                    "gate 5 failed: trial conduct gate is not healthy ({v:?})"
                )
            }
            Self::ShadowMoneyRuleBroken => {
                f.write_str("gate 5 failed: shadow replay reported a broken money rule")
            }
            Self::ShadowReplayFailed => {
                f.write_str("gate 5 failed: shadow replay reported an execution failure")
            }
            Self::UnexpectedShadowOutput => {
                f.write_str("gate 5 failed: shadow replay emitted unexpected stdout")
            }
            Self::DuplicateShadowCheckpoint { epoch } => {
                write!(
                    f,
                    "gate 5 failed: duplicate shadow replay checkpoint for epoch {epoch}"
                )
            }
            Self::UnexpectedShadowCheckpoint { epoch } => {
                write!(
                    f,
                    "gate 5 failed: unexpected shadow replay checkpoint for epoch {epoch}"
                )
            }
            Self::ShadowCheckpointSkipped {
                expected_epoch,
                got_epoch,
            } => write!(
                f,
                "gate 5 failed: shadow replay skipped epoch {expected_epoch} and jumped to {got_epoch}"
            ),
            Self::ShadowCheckpointMismatch { epoch } => {
                write!(
                    f,
                    "gate 5 failed: shadow replay checkpoint diverged at epoch {epoch}"
                )
            }
            Self::InsufficientShadowSeals { agreed, required } => write!(
                f,
                "gate 5 failed: only {agreed} agreeing shadow seals verified, {required} required"
            ),
        }
    }
}

impl core::error::Error for SwapAuthorizationError {}

/// Sealed capability token proving that all five protocol self-update gates passed for a release
/// binary.
///
/// All fields are strictly private; [`authorize_binary_swap`] is the sole constructor in the
/// entire crate, making it structurally impossible to forge a swap authorization without passing
/// every gate.
#[derive(Debug, PartialEq, Eq)]
pub struct MaySwapBinary {
    build_number: u64,
    reproducible_build_hash: Hash32,
    verified_bytes: Vec<u8>,
    install_verdict: ReleaseInstallVerdict,
    rollout_schedule: RolloutSchedule,
}

impl MaySwapBinary {
    /// Verified release build number authorized for binary replacement.
    #[must_use]
    pub const fn build_number(&self) -> u64 {
        self.build_number
    }

    /// Reproducible build hash committed in the verified release manifest.
    #[must_use]
    pub const fn reproducible_build_hash(&self) -> Hash32 {
        self.reproducible_build_hash
    }

    /// Read-only slice of the fully verified binary image bytes.
    #[must_use]
    pub fn verified_bytes(&self) -> &[u8] {
        &self.verified_bytes
    }

    /// Consumes the token and returns the verified binary image bytes.
    #[must_use]
    pub fn into_verified_bytes(self) -> Vec<u8> {
        self.verified_bytes
    }

    /// Release-installability verdict produced by gate 1.
    #[must_use]
    pub const fn install_verdict(&self) -> ReleaseInstallVerdict {
        self.install_verdict
    }

    /// Notice-period and canary rollout schedule verified by gate 2.
    #[must_use]
    pub const fn rollout_schedule(&self) -> RolloutSchedule {
        self.rollout_schedule
    }
}

/// Sole constructor for [`MaySwapBinary`]: enforces all five pre-swap protocol gates atomically
/// in a single pure call:
///
/// 1. Release authority & Frozen Mainnet / supermajority installability
///    ([`verify_release_installable`]);
/// 2. Notice period and deterministic staggered rollout bucket
///    ([`NoticePeriodAndRolloutGate::evaluate`]);
/// 3. 100% verified `32 KiB` chunk assembly and manifest `build_hash` + artifact verification
///    ([`SwarmChunkAssembler::assemble_verified`]);
/// 4. Pre-flight `--self-check` stdout matching `manifest.build_number`
///    ([`parse_self_check_ok`]);
/// 5. Complete `--constitution-report` (`end` sentinel) + healthy trial conduct + strict
///    consecutive `--shadow-replay` agreement across at least `required_shadow_seals` with zero
///    money-rule breaks.
#[allow(clippy::too_many_arguments)]
pub fn authorize_binary_swap(
    manifest: &NodeReleaseManifest,
    install_ctx: &ReleaseInstallContext<'_>,
    rollout_gate: &NoticePeriodAndRolloutGate,
    node_address: &Address,
    now_unix: u64,
    target: PlatformTarget,
    assembler: &SwarmChunkAssembler,
    self_check_stdout: &str,
    shadow_evidence: &ShadowReplayEvidence<'_>,
) -> Result<MaySwapBinary, SwapAuthorizationError> {
    // Gate 1: Cryptographic release authority, Frozen Mainnet Invariant, and supermajority/grace.
    let install_verdict = verify_release_installable(manifest, install_ctx)
        .map_err(SwapAuthorizationError::ReleaseNotInstallable)?;

    // Gate 2: Notice period elapsed, manifest rollout invariants satisfied, and per-node wave open.
    rollout_gate
        .check_manifest_invariants(manifest, install_ctx.current_epoch.0)
        .map_err(SwapAuthorizationError::RolloutGateNotSatisfied)?;
    let expected_build_hash = manifest.reproducible_build_hash();
    let rollout_schedule = rollout_gate
        .evaluate(node_address, &expected_build_hash, now_unix)
        .map_err(SwapAuthorizationError::RolloutGateNotSatisfied)?;

    // Gate 3: 100% verified chunk assembly matching manifest target artifact and build_hash.
    let verified_bytes = assembler
        .assemble_verified()
        .map_err(SwapAuthorizationError::ChunkAssemblyFailed)?;
    let artifact =
        manifest
            .artifacts
            .get(&target)
            .ok_or(SwapAuthorizationError::ChunkAssemblyFailed(
                ChunkAssemblyError::MissingTargetArtifact,
            ))?;
    if !artifact.verify_complete_binary(&verified_bytes) {
        return Err(SwapAuthorizationError::ManifestBuildHashMismatch);
    }
    if let Some(asm_build) = assembler.build_number()
        && asm_build != manifest.build_number
    {
        return Err(SwapAuthorizationError::ManifestBuildHashMismatch);
    }
    if let Some(asm_hash) = assembler.reproducible_build_hash()
        && !ct_eq_slice(asm_hash.as_bytes(), expected_build_hash.as_bytes())
    {
        return Err(SwapAuthorizationError::ManifestBuildHashMismatch);
    }

    // Gate 4: Staged binary `--self-check` banner matches both `manifest.version` and `build_number`.
    let (reported_ver, reported_build) = parse_self_check_ok(self_check_stdout)
        .ok_or(SwapAuthorizationError::SelfCheckParseFailed)?;
    if reported_ver != manifest.version {
        return Err(SwapAuthorizationError::SelfCheckVersionMismatch);
    }
    if reported_build != manifest.build_number {
        return Err(SwapAuthorizationError::SelfCheckBuildMismatch {
            expected: manifest.build_number,
            reported: reported_build,
        });
    }

    // Gate 5: Full constitution report (magic, challenge, pool guards, money rules, and Frozen
    // Mainnet invariants), healthy trial conduct, and strict shadow-replay agreement.
    if let Err(err) = verify_constitution_report_evidence(
        shadow_evidence.own_constitution_report_lines,
        shadow_evidence.constitution_report_lines,
        &shadow_evidence.constitution_challenge,
        install_ctx.network,
    ) {
        return Err(match err {
            ConstitutionReportError::MissingEnd => {
                SwapAuthorizationError::ConstitutionReportIncomplete
            }
            other => SwapAuthorizationError::ConstitutionReportRejected(other),
        });
    }
    if !shadow_evidence.trial_conduct.is_healthy() {
        return Err(SwapAuthorizationError::TrialConductNotHealthy(
            shadow_evidence.trial_conduct.verdict(),
        ));
    }
    let required = required_shadow_seals(manifest.required_by_epoch, install_ctx.current_epoch.0);
    verify_shadow_replay_transcript(
        shadow_evidence.expected_checkpoints,
        shadow_evidence.observed_shadow_lines,
        required,
    )?;

    Ok(MaySwapBinary {
        build_number: manifest.build_number,
        reproducible_build_hash: expected_build_hash,
        verified_bytes,
        install_verdict,
        rollout_schedule,
    })
}

fn verify_shadow_replay_transcript(
    expected_checkpoints: &[ShadowCheckpointLine],
    observed_shadow_lines: &[String],
    required_seals: u64,
) -> Result<(), SwapAuthorizationError> {
    let mut expected_map: BTreeMap<u64, ShadowCheckpointLine> = BTreeMap::new();
    for &cp in expected_checkpoints {
        if expected_map.insert(cp.epoch, cp).is_some() {
            return Err(SwapAuthorizationError::DuplicateShadowCheckpoint { epoch: cp.epoch });
        }
    }
    let mut seen_observed: BTreeSet<u64> = BTreeSet::new();
    let mut agreed = 0u64;
    for raw_line in observed_shadow_lines {
        let line = raw_line.trim();
        if line.starts_with(SHADOW_MONEY_RULE_BROKEN_PREFIX) {
            return Err(SwapAuthorizationError::ShadowMoneyRuleBroken);
        }
        if line.starts_with(SHADOW_FAILED_PREFIX) {
            return Err(SwapAuthorizationError::ShadowReplayFailed);
        }
        if parse_shadow_alive(line).is_some() {
            continue;
        }
        let parsed =
            parse_shadow_checkpoint(line).ok_or(SwapAuthorizationError::UnexpectedShadowOutput)?;
        if !seen_observed.insert(parsed.epoch) {
            return Err(SwapAuthorizationError::DuplicateShadowCheckpoint {
                epoch: parsed.epoch,
            });
        }
        if let Some(&earliest_expected) = expected_map.keys().next()
            && earliest_expected < parsed.epoch
        {
            return Err(SwapAuthorizationError::ShadowCheckpointSkipped {
                expected_epoch: earliest_expected,
                got_epoch: parsed.epoch,
            });
        }
        let Some(expected) = expected_map.remove(&parsed.epoch) else {
            return Err(SwapAuthorizationError::UnexpectedShadowCheckpoint {
                epoch: parsed.epoch,
            });
        };
        if parsed != expected {
            return Err(SwapAuthorizationError::ShadowCheckpointMismatch {
                epoch: parsed.epoch,
            });
        }
        agreed = agreed.saturating_add(1);
    }
    if agreed < required_seals {
        return Err(SwapAuthorizationError::InsufficientShadowSeals {
            agreed,
            required: required_seals,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::ToOwned;
    use alloc::vec;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_primitives::EpochId;

    use crate::release_wire::{
        NodeBinaryArtifact, ReleaseArchive, ReleaseAuthorityPhase, ReleaseHandoverRules,
        ReleaseSignalTally, SealedComputeWindow,
    };
    use crate::update_abi::{
        CONSTITUTION_CHALLENGE_PREFIX, CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT,
        CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL, CONSTITUTION_REPORT_END,
        CONSTITUTION_REPORT_MAGIC, MIN_SHADOW_SEALS, format_self_check_ok, format_shadow_alive,
        format_shadow_checkpoint,
    };

    struct SwapFixture {
        binary: Vec<u8>,
        manifest: NodeReleaseManifest,
        authority: ReleaseAuthority,
        rules: RuleSchedule,
        window: SealedComputeWindow,
        signals: ReleaseSignalTally,
        assembler: SwarmChunkAssembler,
        rollout_gate: NoticePeriodAndRolloutGate,
        node_address: Address,
        now_unix: u64,
        self_check_stdout: String,
        constitution_challenge: Hash32,
        own_constitution_lines: Vec<String>,
        constitution_lines: Vec<String>,
        expected_checkpoints: Vec<ShadowCheckpointLine>,
        observed_shadow_lines: Vec<String>,
        trial_conduct: TrialConductGate,
    }

    impl SwapFixture {
        fn new() -> Self {
            let binary = vec![0x7c; NODE_RELEASE_CHUNK_BYTES * 2 + 512];
            let art = NodeBinaryArtifact::from_binary(
                PlatformTarget::LinuxX86_64,
                &binary,
                Some("https://example.invalid/xcr-console".to_owned()),
            )
            .unwrap();
            let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
            let proto_ver = rules.max_known_version();
            // `required_by_epoch = Some(120)` at `current_epoch = 10` -> `required_shadow_seals = 60` (`MIN_SHADOW_SEALS` = 3,600 s).
            // `rollout_window_epochs = 60` -> `60 * EPOCH_SECS = 3,600` seconds (1 hour).
            let (manifest, authority) = NodeReleaseManifest::sign(
                &[0x31; 32],
                "0.6.1",
                42,
                proto_ver,
                1,
                Some(120),
                60,
                "fixture release",
                vec![art],
            )
            .unwrap();

            let mut assembler = SwarmChunkAssembler::from_node_manifest(
                &manifest,
                &authority,
                PlatformTarget::LinuxX86_64,
            )
            .unwrap();
            let tree = BinaryChunkTree::build(&binary).unwrap();
            for idx in 0..tree.total_chunks() {
                let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
                let end = (start + NODE_RELEASE_CHUNK_BYTES).min(binary.len());
                let proof = tree.prove(idx).unwrap();
                assembler
                    .ingest_chunk(idx, binary[start..end].to_vec(), &proof)
                    .unwrap();
            }

            let rollout_gate = NoticePeriodAndRolloutGate::new(
                1_700_000_000,
                DEFAULT_RELEASE_NOTICE_SECS,
                3_600,
                None,
            );
            let node_address = Address([0x44; 32]);
            let schedule = rollout_gate
                .schedule_for_node(&node_address, &manifest.reproducible_build_hash())
                .unwrap();
            let now_unix = schedule.unlock_unix;

            let self_check_stdout = format_self_check_ok(&manifest.version, manifest.build_number);
            let constitution_challenge = Hash32([0x5a; 32]);
            let constitution_lines = vec![
                CONSTITUTION_REPORT_MAGIC.to_owned(),
                alloc::format!(
                    "{CONSTITUTION_CHALLENGE_PREFIX}{}",
                    xcr_primitives::hex_encode(constitution_challenge.as_bytes())
                ),
                "emission 0 1000".to_owned(),
                "rules mainnet entries=1".to_owned(),
                "rule mainnet 0 version=1".to_owned(),
                CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT.to_owned(),
                CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL.to_owned(),
                CONSTITUTION_REPORT_END.to_owned(),
            ];
            let own_constitution_lines = constitution_lines.clone();

            let mut expected_checkpoints = Vec::new();
            let mut observed_shadow_lines = vec![format_shadow_alive(1)];
            for i in 0..MIN_SHADOW_SEALS {
                let cp = ShadowCheckpointLine {
                    epoch: 11 + i,
                    state_root: Hash32([i as u8; 32]),
                    circulating_bits: 1_000_000 + u128::from(i),
                    burned_bits: 100,
                    pool_bits: 50_000,
                    pockets_bits: 900_000,
                    stealth_bits: 50_000,
                    archived_bits: 0,
                };
                observed_shadow_lines.push(format_shadow_checkpoint(&cp));
                expected_checkpoints.push(cp);
            }

            Self {
                binary,
                manifest,
                authority,
                rules,
                window: SealedComputeWindow::new(10),
                signals: ReleaseSignalTally::default(),
                assembler,
                rollout_gate,
                node_address,
                now_unix,
                self_check_stdout,
                constitution_challenge,
                own_constitution_lines,
                constitution_lines,
                expected_checkpoints,
                observed_shadow_lines,
                trial_conduct: TrialConductGate::default(),
            }
        }

        fn install_ctx(&self) -> ReleaseInstallContext<'_> {
            ReleaseInstallContext {
                network: NetworkProfile::LocalDevnet,
                current_epoch: EpochId(10),
                authority: &self.authority,
                phase: ReleaseAuthorityPhase::Keyholders,
                handover_rules: ReleaseHandoverRules::PHASE2,
                compute_window: &self.window,
                signals: &self.signals,
                backed_since_epoch: None,
                current_rules: &self.rules,
                candidate_rules: None,
                candidate_rule_entries: None,
                last_authority_activity_epoch: None,
                compact_compute_window: None,
            }
        }

        fn evidence(&self) -> ShadowReplayEvidence<'_> {
            ShadowReplayEvidence {
                constitution_challenge: self.constitution_challenge,
                own_constitution_report_lines: &self.own_constitution_lines,
                constitution_report_lines: &self.constitution_lines,
                expected_checkpoints: &self.expected_checkpoints,
                observed_shadow_lines: &self.observed_shadow_lines,
                trial_conduct: &self.trial_conduct,
            }
        }
    }

    #[test]
    fn swarm_chunk_assembler_verifies_archive_manifest_chunks_and_rejects_hostile_inputs() {
        let data = vec![0x9a; NODE_RELEASE_CHUNK_BYTES + 777];
        let chunk_hashes = vec![
            sha256(&data[..NODE_RELEASE_CHUNK_BYTES]),
            sha256(&data[NODE_RELEASE_CHUNK_BYTES..]),
        ];
        let mut archive_manifest = ArchiveManifest::new(
            "v0.6.1",
            "mainnet",
            vec![ReleaseArchive {
                target: "linux-x86_64".to_owned(),
                file_name: "credits-v0.6.1-linux-x86_64.tar.gz".to_owned(),
                sha256: sha256(&data),
            }],
        )
        .unwrap();
        let auth = archive_manifest.sign_single(&[0x22; 32]);
        let wrong_auth = ReleaseAuthority::single_signer(&[0x23; 32]);

        // Unverified manifest rejected.
        assert_eq!(
            SwarmChunkAssembler::from_archive_manifest(
                &archive_manifest,
                &wrong_auth,
                "linux-x86_64",
                data.len() as u64,
                chunk_hashes.clone()
            )
            .unwrap_err(),
            ChunkAssemblyError::InvalidManifestSignature
        );

        let mut asm = SwarmChunkAssembler::from_archive_manifest(
            &archive_manifest,
            &auth,
            "linux-x86_64",
            data.len() as u64,
            chunk_hashes,
        )
        .unwrap();
        assert_eq!(asm.missing_chunks(), vec![0, 1]);
        assert_eq!(
            asm.assemble_verified().unwrap_err(),
            ChunkAssemblyError::Incomplete { missing: 2 }
        );

        // Out-of-range, wrong-length, and corrupted chunks rejected.
        assert_eq!(
            asm.ingest_chunk(2, vec![0; 10], &[]),
            Err(ChunkAssemblyError::ChunkIndexOutOfRange {
                index: 2,
                total_chunks: 2
            })
        );
        assert_eq!(
            asm.ingest_chunk(0, vec![0x9a; 100], &[]),
            Err(ChunkAssemblyError::InvalidChunkLength {
                index: 0,
                expected: NODE_RELEASE_CHUNK_BYTES,
                got: 100
            })
        );
        let mut bad_c0 = data[..NODE_RELEASE_CHUNK_BYTES].to_vec();
        bad_c0[0] ^= 0xff;
        assert_eq!(
            asm.ingest_chunk(0, bad_c0, &[]),
            Err(ChunkAssemblyError::CorruptedChunk(0))
        );

        // Out-of-order valid chunks assemble cleanly; duplicates are rejected.
        assert_eq!(
            asm.ingest_chunk(1, data[NODE_RELEASE_CHUNK_BYTES..].to_vec(), &[]),
            Ok(ChunkIngestStatus::Accepted {
                received: 1,
                total: 2
            })
        );
        assert_eq!(asm.missing_chunks(), vec![0]);
        assert_eq!(
            asm.ingest_chunk(1, data[NODE_RELEASE_CHUNK_BYTES..].to_vec(), &[]),
            Err(ChunkAssemblyError::DuplicateChunk(1))
        );
        assert_eq!(
            asm.ingest_chunk(0, data[..NODE_RELEASE_CHUNK_BYTES].to_vec(), &[]),
            Ok(ChunkIngestStatus::Complete)
        );
        assert_eq!(asm.assemble_verified().unwrap(), data);
    }

    #[test]
    fn trial_conduct_gate_tracks_watchdog_crashes_latency_and_money_rule_breaks() {
        let mut gate = TrialConductGate::default();
        assert!(gate.is_healthy());

        // Disconnected node (0 peers) does not penalize a healthy build on watchdog silence.
        assert_eq!(gate.record_watchdog_miss(0), TrialVerdict::Healthy);
        assert_eq!(gate.watchdog_misses(), 0);

        // Connected watchdog misses use cooldown retry until max_watchdog_misses -> rollback.
        assert_eq!(
            gate.record_watchdog_miss(4),
            TrialVerdict::CooldownRetry {
                retry_after_secs: DEFAULT_SILENCE_COOLDOWN_SECS,
                misses: 1
            }
        );
        assert_eq!(
            gate.record_watchdog_miss(4),
            TrialVerdict::CooldownRetry {
                retry_after_secs: DEFAULT_SILENCE_COOLDOWN_SECS,
                misses: 2
            }
        );
        assert_eq!(
            gate.record_watchdog_miss(4),
            TrialVerdict::Rollback(TrialRollbackReason::WatchdogTimeout { misses: 3 })
        );

        // Crash loop escalates at 2 crashes.
        let mut crash_gate = TrialConductGate::default();
        assert_eq!(
            crash_gate.record_crash(),
            TrialVerdict::Warning { crashes: 1 }
        );
        assert_eq!(
            crash_gate.record_crash(),
            TrialVerdict::Rollback(TrialRollbackReason::CrashLoop { crashes: 2 })
        );

        // Money rule break & conduct breach trigger immediate rollback.
        let mut money_gate = TrialConductGate::default();
        assert_eq!(
            money_gate.record_money_rule_broken(),
            TrialVerdict::Rollback(TrialRollbackReason::MoneyRuleBroken)
        );
        let mut breach_gate = TrialConductGate::default();
        assert_eq!(
            breach_gate.record_conduct_breach(ConductBreachKind::OpenedNetworkSocket),
            TrialVerdict::Rollback(TrialRollbackReason::ConductBreach(
                ConductBreachKind::OpenedNetworkSocket
            ))
        );

        // Overflow-safe latency degradation check.
        let mut lat_gate = TrialConductGate::default();
        assert_eq!(
            lat_gate.evaluate_latency_degradation(Some(u64::MAX), Some(u64::MAX), None, None),
            TrialVerdict::Healthy
        );
        assert_eq!(
            lat_gate.evaluate_latency_degradation(Some(60_000), Some(95_000), None, None),
            TrialVerdict::Rollback(TrialRollbackReason::SealSlowdown {
                baseline_ms: 60_000,
                observed_ms: 95_000
            })
        );
    }

    #[test]
    fn authorize_binary_swap_succeeds_when_all_five_gates_pass_and_rejects_any_missing_gate() {
        let fixture = SwapFixture::new();
        let token = authorize_binary_swap(
            &fixture.manifest,
            &fixture.install_ctx(),
            &fixture.rollout_gate,
            &fixture.node_address,
            fixture.now_unix,
            PlatformTarget::LinuxX86_64,
            &fixture.assembler,
            &fixture.self_check_stdout,
            &fixture.evidence(),
        )
        .expect("all 5 gates pass");
        assert_eq!(token.build_number(), fixture.manifest.build_number);
        assert_eq!(
            token.reproducible_build_hash(),
            fixture.manifest.reproducible_build_hash()
        );
        assert_eq!(token.verified_bytes(), fixture.binary.as_slice());

        // Gate 1 missing/failed: wrong release authority.
        let bad_auth = ReleaseAuthority::single_signer(&[0x99; 32]);
        let mut ctx1 = fixture.install_ctx();
        ctx1.authority = &bad_auth;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &ctx1,
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &fixture.evidence(),
            )
            .unwrap_err(),
            SwapAuthorizationError::ReleaseNotInstallable(ReleaseInstallRefused::InvalidSignature)
        );

        // Gate 2 missing/failed: notice period not elapsed.
        assert!(matches!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.rollout_gate.announced_unix() + DEFAULT_RELEASE_NOTICE_SECS - 1,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &fixture.evidence(),
            )
            .unwrap_err(),
            SwapAuthorizationError::RolloutGateNotSatisfied(
                RolloutGateRefused::NoticePeriodNotElapsed { .. }
            )
        ));

        // Gate 2 hardened: forged zero-notice or truncated rollout window rejected.
        let short_notice_gate = NoticePeriodAndRolloutGate::new(1_700_000_000, 0, 3_600, None);
        assert!(matches!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &short_notice_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &fixture.evidence(),
            )
            .unwrap_err(),
            SwapAuthorizationError::RolloutGateNotSatisfied(
                RolloutGateRefused::NoticePeriodBelowMinimum { .. }
            )
        ));
        let short_window_gate =
            NoticePeriodAndRolloutGate::new(1_700_000_000, DEFAULT_RELEASE_NOTICE_SECS, 10, None);
        assert!(matches!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &short_window_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &fixture.evidence(),
            )
            .unwrap_err(),
            SwapAuthorizationError::RolloutGateNotSatisfied(
                RolloutGateRefused::RolloutWindowBelowManifest { .. }
            )
        ));

        // Gate 3 missing/failed: incomplete SwarmChunkAssembler.
        let incomplete_asm = SwarmChunkAssembler::from_node_manifest(
            &fixture.manifest,
            &fixture.authority,
            PlatformTarget::LinuxX86_64,
        )
        .unwrap();
        assert!(matches!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &incomplete_asm,
                &fixture.self_check_stdout,
                &fixture.evidence(),
            )
            .unwrap_err(),
            SwapAuthorizationError::ChunkAssemblyFailed(ChunkAssemblyError::Incomplete { .. })
        ));

        // Gate 4 missing/failed: wrong version or wrong build_number in `--self-check`.
        let wrong_ver_self_check =
            format_self_check_ok("0.9.9-spoof", fixture.manifest.build_number);
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &wrong_ver_self_check,
                &fixture.evidence(),
            )
            .unwrap_err(),
            SwapAuthorizationError::SelfCheckVersionMismatch
        );
        let wrong_self_check = format_self_check_ok(&fixture.manifest.version, 999);
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &wrong_self_check,
                &fixture.evidence(),
            )
            .unwrap_err(),
            SwapAuthorizationError::SelfCheckBuildMismatch {
                expected: 42,
                reported: 999
            }
        );

        // Gate 5a missing/failed: constitution report missing `end`.
        let mut no_end_evidence = fixture.evidence();
        let truncated_const = vec![CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT.to_owned()];
        no_end_evidence.constitution_report_lines = &truncated_const;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &no_end_evidence,
            )
            .unwrap_err(),
            SwapAuthorizationError::ConstitutionReportIncomplete
        );

        // Gate 5b missing/failed: shadow replay money rule broken.
        let mut broken_lines = fixture.observed_shadow_lines.clone();
        broken_lines.push("SHADOW_MONEY_RULE_BROKEN excess mint".to_owned());
        let mut broken_ev = fixture.evidence();
        broken_ev.observed_shadow_lines = &broken_lines;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &broken_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::ShadowMoneyRuleBroken
        );

        // Gate 5c missing/failed: insufficient shadow seals (1 short of required 60).
        let short_lines =
            fixture.observed_shadow_lines[..fixture.observed_shadow_lines.len() - 1].to_vec();
        let mut short_ev = fixture.evidence();
        short_ev.observed_shadow_lines = &short_lines;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &short_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::InsufficientShadowSeals {
                agreed: MIN_SHADOW_SEALS - 1,
                required: MIN_SHADOW_SEALS
            }
        );

        // Gate 5d missing/failed: unhealthy trial conduct gate.
        let mut bad_conduct = TrialConductGate::default();
        bad_conduct.record_money_rule_broken();
        let mut bad_conduct_ev = fixture.evidence();
        bad_conduct_ev.trial_conduct = &bad_conduct;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &bad_conduct_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::TrialConductNotHealthy(TrialVerdict::Rollback(
                TrialRollbackReason::MoneyRuleBroken
            ))
        );

        // Gate 5e missing/failed: skipped shadow checkpoint & mismatched checkpoint & unexpected stdout.
        let mut skipped_lines = fixture.observed_shadow_lines.clone();
        skipped_lines.remove(1); // drop epoch 11 while epoch 12+ remain
        let mut skipped_ev = fixture.evidence();
        skipped_ev.observed_shadow_lines = &skipped_lines;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &skipped_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::ShadowCheckpointSkipped {
                expected_epoch: 11,
                got_epoch: 12,
            }
        );

        let mut diverged_lines = fixture.observed_shadow_lines.clone();
        let mut bad_cp = fixture.expected_checkpoints[0];
        bad_cp.circulating_bits += 1;
        diverged_lines[1] = format_shadow_checkpoint(&bad_cp);
        let mut diverged_ev = fixture.evidence();
        diverged_ev.observed_shadow_lines = &diverged_lines;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &diverged_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::ShadowCheckpointMismatch { epoch: 11 }
        );

        // Gate 5f hardened: bare ["end"], missing pool guards, duplicate shadow epoch,
        // unexpected shadow epoch, and spoofed SHADOW_ALIVE trailing text all rejected.
        let bare_end = vec![CONSTITUTION_REPORT_END.to_owned()];
        let mut bare_end_ev = fixture.evidence();
        bare_end_ev.constitution_report_lines = &bare_end;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &bare_end_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::ConstitutionReportRejected(
                ConstitutionReportError::MissingMagic
            )
        );

        let mut dup_shadow_lines = fixture.observed_shadow_lines.clone();
        let mut diverged_dup = fixture.expected_checkpoints[0];
        diverged_dup.circulating_bits += 999;
        dup_shadow_lines.insert(2, format_shadow_checkpoint(&diverged_dup));
        let mut dup_ev = fixture.evidence();
        dup_ev.observed_shadow_lines = &dup_shadow_lines;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &dup_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::DuplicateShadowCheckpoint { epoch: 11 }
        );

        let mut extra_shadow_lines = fixture.observed_shadow_lines.clone();
        let mut extra_cp = *fixture.expected_checkpoints.last().unwrap();
        extra_cp.epoch += 1;
        extra_shadow_lines.push(format_shadow_checkpoint(&extra_cp));
        let mut extra_ev = fixture.evidence();
        extra_ev.observed_shadow_lines = &extra_shadow_lines;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &extra_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::UnexpectedShadowCheckpoint {
                epoch: extra_cp.epoch
            }
        );

        let mut bad_alive_lines = fixture.observed_shadow_lines.clone();
        bad_alive_lines[0] = "SHADOW_ALIVE 1 injected_garbage".to_owned();
        let mut bad_alive_ev = fixture.evidence();
        bad_alive_ev.observed_shadow_lines = &bad_alive_lines;
        assert_eq!(
            authorize_binary_swap(
                &fixture.manifest,
                &fixture.install_ctx(),
                &fixture.rollout_gate,
                &fixture.node_address,
                fixture.now_unix,
                PlatformTarget::LinuxX86_64,
                &fixture.assembler,
                &fixture.self_check_stdout,
                &bad_alive_ev,
            )
            .unwrap_err(),
            SwapAuthorizationError::UnexpectedShadowOutput
        );

        // NoticePeriodAndRolloutGate overflow and wave clamping checks.
        let overflow_gate = NoticePeriodAndRolloutGate::new(u64::MAX - 5, 10, 60, None);
        assert_eq!(
            overflow_gate.evaluate(
                &fixture.node_address,
                &fixture.manifest.reproducible_build_hash(),
                u64::MAX
            ),
            Err(RolloutGateRefused::TimestampOverflow)
        );
    }

    #[test]
    fn notice_period_and_rollout_gate_enforces_seconds_not_60x_shrunk_epochs() {
        let binary = vec![0x5c; NODE_RELEASE_CHUNK_BYTES + 128];
        let art =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &binary, None).unwrap();
        // Routine non-mandatory release with 120-epoch (2-hour = 7,200 s) rollout window.
        let (routine_manifest, _) = NodeReleaseManifest::sign(
            &[0x61; 32],
            "1.2.0",
            100,
            1,
            1,
            None,
            120,
            "routine staggered release",
            vec![art.clone()],
        )
        .unwrap();
        let build_hash = routine_manifest.reproducible_build_hash();

        // A3-HIGH-04 regression: passing raw epoch counts (1,440 s = 24 min instead of 86,400 s = 24 h)
        // MUST be rejected with NoticePeriodBelowMinimum { required: 86_400, provided: 1_440 }!
        let shrunk_notice = NoticePeriodAndRolloutGate::new(1_800_000_000, 1_440, 7_200, None);
        assert_eq!(
            shrunk_notice.check_manifest_invariants(&routine_manifest, 500),
            Err(RolloutGateRefused::NoticePeriodBelowMinimum {
                required: DEFAULT_RELEASE_NOTICE_SECS,
                provided: 1_440,
            })
        );

        // Passing raw rollout_window_epochs (120 s = 2 min instead of 7,200 s = 2 h) MUST be rejected!
        let shrunk_window =
            NoticePeriodAndRolloutGate::new(1_800_000_000, DEFAULT_RELEASE_NOTICE_SECS, 120, None);
        assert_eq!(
            shrunk_window.check_manifest_invariants(&routine_manifest, 500),
            Err(RolloutGateRefused::RolloutWindowBelowManifest {
                manifest_window: 120 * EPOCH_SECS,
                provided: 120,
            })
        );

        // `for_manifest` scales rollout_window_epochs by EPOCH_SECS (7,200 s), and staggered cohorts
        // spread across the full 2-hour window rather than collapsing into 120 seconds!
        let gate = NoticePeriodAndRolloutGate::for_manifest(
            1_800_000_000,
            DEFAULT_RELEASE_NOTICE_SECS,
            &routine_manifest,
        );
        assert_eq!(gate.rollout_window_secs(), 7_200);
        assert_eq!(
            gate.check_manifest_invariants(&routine_manifest, 500),
            Ok(())
        );

        let mut canary_delays = alloc::collections::BTreeSet::new();
        let mut early_delays = alloc::collections::BTreeSet::new();
        let mut canary_max_delay = 0u64;
        let mut early_min_delay = u64::MAX;
        let mut early_max_delay = 0u64;
        let mut main_min_delay = u64::MAX;
        let mut saw_main_max_delay = 0u64;
        for i in 0u32..2_000 {
            let mut addr = [0u8; 32];
            addr[..4].copy_from_slice(&i.to_le_bytes());
            let sched = gate.schedule_for_node(&Address(addr), &build_hash).unwrap();
            assert_eq!(sched.notice_ready_unix, 1_800_000_000 + 86_400);
            let delay = sched.unlock_unix - sched.notice_ready_unix;
            match sched.wave {
                CanaryWave::CanaryOnePercent => {
                    // Window / 16 = 7,200 / 16 = 450s continuous jitter (`S4-08`).
                    assert!(delay < 450, "canary delay {delay} >= 450");
                    canary_delays.insert(delay);
                    canary_max_delay = canary_max_delay.max(delay);
                }
                CanaryWave::EarlyNinePercent => {
                    // [window/16, window/4) = [450, 1,800) continuous jitter (`S4-08`).
                    assert!(
                        (450..1_800).contains(&delay),
                        "early delay {delay} out of [450, 1800)"
                    );
                    early_delays.insert(delay);
                    early_min_delay = early_min_delay.min(delay);
                    early_max_delay = early_max_delay.max(delay);
                }
                CanaryWave::MainRollingWave => {
                    assert!(
                        (1_800..7_200).contains(&delay),
                        "main delay {delay} out of [1800, 7200)"
                    );
                    main_min_delay = main_min_delay.min(delay);
                    saw_main_max_delay = saw_main_max_delay.max(delay);
                }
            }
        }
        assert!(
            canary_delays.len() > 1,
            "canary wave must spread smoothly, not cliff at 0"
        );
        assert!(
            early_delays.len() > 10,
            "early wave must spread smoothly, not cliff at window/4"
        );
        assert!(
            canary_max_delay < early_min_delay,
            "strict Canary < Early ordering"
        );
        assert!(
            early_max_delay < main_min_delay,
            "strict Early < Main ordering"
        );
        assert!(
            saw_main_max_delay > 6_500,
            "main wave must spread across the 7,200s window, got max {saw_main_max_delay}s"
        );

        // `S4-08` billion-node scale cap: Canary shrinks to `10,000 / 1,000,000,000` (0.001%)!
        let mut scaled_canaries = 0usize;
        for i in 0u32..5_000 {
            let mut addr = [0u8; 32];
            addr[..4].copy_from_slice(&i.to_le_bytes());
            let sched = gate
                .schedule_for_node_at_scale(&Address(addr), &build_hash, 1_000_000_000)
                .unwrap();
            if sched.wave == CanaryWave::CanaryOnePercent {
                scaled_canaries += 1;
            }
        }
        assert!(
            scaled_canaries <= 3,
            "at 1B nodes expected ~0.05 canaries in 5,000 samples, got {scaled_canaries}"
        );

        // Mandatory release (`required_by_epoch = Some(700)` at `active_epoch = 500`):
        // `for_manifest_at_epoch` computes deadline in Unix seconds (`announced + 199 * 60 = +11,940s`),
        // NEVER stuffing raw epoch `699` into `deadline_unix`!
        let (mandatory_manifest, _) = NodeReleaseManifest::sign(
            &[0x61; 32],
            "1.2.1",
            101,
            1,
            1,
            Some(700),
            120,
            "mandatory emergency patch",
            vec![art],
        )
        .unwrap();
        let min_notice_secs = 100 * EPOCH_SECS; // (700 - 500) / 2 = 100 epochs = 6,000 s
        let m_gate = NoticePeriodAndRolloutGate::for_manifest_at_epoch(
            1_800_000_000,
            500,
            min_notice_secs,
            &mandatory_manifest,
        );
        assert_eq!(
            m_gate.deadline_unix(),
            Some(1_800_000_000 + 199 * EPOCH_SECS)
        );
        assert_eq!(
            m_gate.check_manifest_invariants(&mandatory_manifest, 500),
            Ok(())
        );
        // 60x-shrunk notice (100s instead of 6,000s) is rejected!
        let bad_m_gate = NoticePeriodAndRolloutGate::for_manifest_at_epoch(
            1_800_000_000,
            500,
            100,
            &mandatory_manifest,
        );
        assert_eq!(
            bad_m_gate.check_manifest_invariants(&mandatory_manifest, 500),
            Err(RolloutGateRefused::NoticePeriodBelowMinimum {
                required: 6_000,
                provided: 100,
            })
        );

        // MD-08 regression: `deadline_unix = Some(0)` or any premature deadline before
        // `announced_unix + (required_by_epoch - 1 - active_epoch) * EPOCH_SECS` MUST be rejected
        // so callers cannot collapse staggered canary/early/main rollout waves to 0 delay!
        let expected_min_deadline = 1_800_000_000 + 199 * EPOCH_SECS;
        for forged_deadline in [
            0u64,
            1_800_000_000,
            1_800_000_000 + min_notice_secs,
            expected_min_deadline - 1,
        ] {
            let collapsed_gate = NoticePeriodAndRolloutGate::new(
                1_800_000_000,
                min_notice_secs,
                120 * EPOCH_SECS,
                Some(forged_deadline),
            );
            assert_eq!(
                collapsed_gate.check_manifest_invariants(&mandatory_manifest, 500),
                Err(RolloutGateRefused::DeadlineBeforeMandatoryEpoch {
                    min_deadline_unix: expected_min_deadline,
                    provided: forged_deadline,
                }),
                "forged deadline {forged_deadline} must be rejected"
            );
        }

        // Exact mandatory deadline passes and preserves staggered rollout spread (> 0 delay).
        let valid_mandatory_gate = NoticePeriodAndRolloutGate::new(
            1_800_000_000,
            min_notice_secs,
            120 * EPOCH_SECS,
            Some(expected_min_deadline),
        );
        assert_eq!(
            valid_mandatory_gate.check_manifest_invariants(&mandatory_manifest, 500),
            Ok(())
        );
        let mandatory_build_hash = mandatory_manifest.reproducible_build_hash();
        let max_staggered_delay = (0u32..500)
            .map(|i| {
                let mut raw = [0u8; 32];
                raw[..4].copy_from_slice(&i.to_le_bytes());
                let sched = valid_mandatory_gate
                    .schedule_for_node(&Address(raw), &mandatory_build_hash)
                    .unwrap();
                sched.unlock_unix - sched.notice_ready_unix
            })
            .max()
            .unwrap();
        assert!(
            max_staggered_delay > 5_000,
            "staggered rollout must remain spread across [notice_ready, deadline], got {max_staggered_delay}s"
        );
    }

    #[test]
    fn da_p3_tg7_phase2_keyholder_free_authorize_binary_swap() {
        use crate::release_wire::{CompactSealedComputeWindow, EpochReleaseWorkTally};

        let binary = vec![0x3e; NODE_RELEASE_CHUNK_BYTES * 2 + 257];
        let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &binary, None)
            .expect("artifact");
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let proto_ver = rules.max_known_version();
        let manifest = NodeReleaseManifest::unsigned(
            "2.0.0-phase2",
            200,
            proto_ver,
            1,
            None,
            60,
            "keyholder-free phase 2 compute-attested release",
            vec![art],
        )
        .expect("unsigned Phase-2 manifest");
        assert!(!manifest.has_keyholder_signatures());
        let build_hash = manifest.reproducible_build_hash();

        // Build a dispersed 10-epoch CompactSealedComputeWindow where 10 distinct miners each
        // contribute 10% of PoNC work (max single author 10% <= 15%, top 6 = 60% wait: need
        // >= 7 authors for 50%, so use 20 distinct miners at 5% each -> top 6 = 30% < 50%!).
        let handover_rules = ReleaseHandoverRules {
            window_epochs: 10,
            grace_epochs: 5,
        };
        let mut compact = CompactSealedComputeWindow::new(handover_rules.window_epochs);
        let authors: Vec<(Address, u128)> =
            (0u8..20).map(|i| (Address([0xa0 + i; 32]), 50)).collect();
        for ep in 101..=110 {
            let mut tally = EpochReleaseWorkTally::new(ep, 1_000, vec![(build_hash, 900)]);
            tally.author_works = authors.clone();
            tally.largest_author_work = 50;
            tally.top_six_authors_work = 300;
            assert!(compact.observe_epoch(tally));
        }
        assert!(compact.covers_full_window());
        assert!(compact.is_backed(&build_hash));

        // Arbitrary unrelated keyholder authority (keys are retired in Phase 2!).
        let retired_authority = ReleaseAuthority::single_signer(&[0xfe; 32]);
        let empty_legacy_window = SealedComputeWindow::new(10);
        let empty_signals = ReleaseSignalTally::default();
        let install_ctx = ReleaseInstallContext {
            network: NetworkProfile::LocalDevnet,
            current_epoch: EpochId(115),
            authority: &retired_authority,
            phase: ReleaseAuthorityPhase::Network {
                keys_retired_at_epoch: 100,
            },
            handover_rules,
            compute_window: &empty_legacy_window,
            signals: &empty_signals,
            backed_since_epoch: Some(EpochId(110)), // 115 - 110 = 5 >= grace_epochs (5)
            current_rules: &rules,
            candidate_rules: None,
            candidate_rule_entries: None,
            last_authority_activity_epoch: None,
            compact_compute_window: Some(&compact),
        };

        let mut assembler = SwarmChunkAssembler::from_installable_node_manifest(
            &manifest,
            &install_ctx,
            PlatformTarget::LinuxX86_64,
        )
        .expect("Phase-2 installable assembler");
        let tree = BinaryChunkTree::build(&binary).unwrap();
        for idx in 0..tree.total_chunks() {
            let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
            let end = (start + NODE_RELEASE_CHUNK_BYTES).min(binary.len());
            let proof = tree.prove(idx).unwrap();
            assembler
                .ingest_chunk(idx, binary[start..end].to_vec(), &proof)
                .unwrap();
        }

        let rollout_gate = NoticePeriodAndRolloutGate::for_manifest(
            1_900_000_000,
            DEFAULT_RELEASE_NOTICE_SECS,
            &manifest,
        );
        let node_address = Address([0x77; 32]);
        let sched = rollout_gate
            .schedule_for_node(&node_address, &build_hash)
            .unwrap();
        let self_check = format_self_check_ok(&manifest.version, manifest.build_number);
        let challenge = Hash32([0x9c; 32]);
        let constitution_lines = vec![
            CONSTITUTION_REPORT_MAGIC.to_owned(),
            alloc::format!(
                "{CONSTITUTION_CHALLENGE_PREFIX}{}",
                xcr_primitives::hex_encode(challenge.as_bytes())
            ),
            "emission 0 1000".to_owned(),
            "rules mainnet entries=1".to_owned(),
            "rule mainnet 0 version=1".to_owned(),
            CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT.to_owned(),
            CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL.to_owned(),
            CONSTITUTION_REPORT_END.to_owned(),
        ];
        let required =
            required_shadow_seals(manifest.required_by_epoch, install_ctx.current_epoch.0);
        let mut expected_checkpoints = Vec::new();
        let mut observed_shadow_lines = vec![format_shadow_alive(1)];
        for i in 0..required {
            let cp = ShadowCheckpointLine {
                epoch: 116 + i,
                state_root: Hash32([(i & 0xff) as u8; 32]),
                circulating_bits: 2_000_000 + u128::from(i),
                burned_bits: 200,
                pool_bits: 100_000,
                pockets_bits: 1_800_000,
                stealth_bits: 100_000,
                archived_bits: 0,
            };
            observed_shadow_lines.push(format_shadow_checkpoint(&cp));
            expected_checkpoints.push(cp);
        }
        let conduct = TrialConductGate::default();
        let evidence = ShadowReplayEvidence {
            constitution_challenge: challenge,
            own_constitution_report_lines: &constitution_lines,
            constitution_report_lines: &constitution_lines,
            expected_checkpoints: &expected_checkpoints,
            observed_shadow_lines: &observed_shadow_lines,
            trial_conduct: &conduct,
        };

        let token = authorize_binary_swap(
            &manifest,
            &install_ctx,
            &rollout_gate,
            &node_address,
            sched.unlock_unix,
            PlatformTarget::LinuxX86_64,
            &assembler,
            &self_check,
            &evidence,
        )
        .expect("Phase-2 keyholder-free authorize_binary_swap succeeds");
        assert_eq!(token.build_number(), 200);
        assert_eq!(token.reproducible_build_hash(), build_hash);
        assert_eq!(token.verified_bytes(), binary.as_slice());

        // Grace period not yet elapsed MUST still fail closed in Phase 2!
        let mut premature_ctx = install_ctx;
        premature_ctx.backed_since_epoch = Some(EpochId(112)); // 115 - 112 = 3 < 5
        assert!(
            authorize_binary_swap(
                &manifest,
                &premature_ctx,
                &rollout_gate,
                &node_address,
                sched.unlock_unix,
                PlatformTarget::LinuxX86_64,
                &assembler,
                &self_check,
                &evidence,
            )
            .is_err()
        );
    }

    #[test]
    fn da_p3_tg7_swarm_chunk_assembler_one_byte_tail_and_max_binary_boundary() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let proto_ver = rules.max_known_version();
        let window = SealedComputeWindow::new(10);
        let signals = ReleaseSignalTally::default();

        // 1. 1-byte tail chunk (`NODE_RELEASE_CHUNK_BYTES + 1` = 32,769 B) AND 1-byte total binary.
        for binary_len in [1usize, NODE_RELEASE_CHUNK_BYTES + 1] {
            let binary: Vec<u8> = (0..binary_len)
                .map(|i| ((i * 17 + 5) & 0xff) as u8)
                .collect();
            let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &binary, None)
                .unwrap();
            let (manifest, auth) = NodeReleaseManifest::sign(
                &[0x45; 32],
                "1.5.0",
                55,
                proto_ver,
                1,
                None,
                60,
                "1-byte tail boundary",
                vec![art],
            )
            .unwrap();
            let ctx = ReleaseInstallContext {
                network: NetworkProfile::LocalDevnet,
                current_epoch: EpochId(10),
                authority: &auth,
                phase: ReleaseAuthorityPhase::Keyholders,
                handover_rules: ReleaseHandoverRules::PHASE2,
                compute_window: &window,
                signals: &signals,
                backed_since_epoch: None,
                current_rules: &rules,
                candidate_rules: None,
                candidate_rule_entries: None,
                last_authority_activity_epoch: None,
                compact_compute_window: None,
            };
            let mut asm = SwarmChunkAssembler::from_installable_node_manifest(
                &manifest,
                &ctx,
                PlatformTarget::LinuxX86_64,
            )
            .expect("from_installable_node_manifest");
            let tree = BinaryChunkTree::build(&binary).unwrap();
            let last_idx = tree.total_chunks() - 1;
            // Wrong tail length (2 bytes instead of 1) MUST be rejected.
            assert_eq!(
                asm.ingest_chunk(last_idx, vec![0u8; 2], &tree.prove(last_idx).unwrap()),
                Err(ChunkAssemblyError::InvalidChunkLength {
                    index: last_idx,
                    expected: 1,
                    got: 2,
                })
            );
            for idx in 0..tree.total_chunks() {
                let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
                let end = (start + NODE_RELEASE_CHUNK_BYTES).min(binary.len());
                let proof = tree.prove(idx).unwrap();
                asm.ingest_chunk(idx, binary[start..end].to_vec(), &proof)
                    .unwrap();
            }
            assert_eq!(asm.assemble_verified().unwrap(), binary);
        }

        // 2. `MAX_NODE_RELEASE_BINARY_BYTES` boundary: exact max initializes with expected chunk
        //    count; `MAX_NODE_RELEASE_BINARY_BYTES + 1` and `0` are refused by both
        //    `NodeReleaseManifest::sign` and `SwarmChunkAssembler`.
        let try_sign_with_len = |byte_len: u64| {
            let art = NodeBinaryArtifact {
                target: PlatformTarget::LinuxX86_64,
                byte_len,
                sha256: [0x11; 32],
                chunk_merkle_root: Hash32([0x22; 32]),
                https_url: None,
            };
            NodeReleaseManifest::sign(
                &[0x46; 32],
                "1.5.1",
                56,
                proto_ver,
                1,
                None,
                60,
                "max binary boundary",
                vec![art],
            )
        };

        let (max_manifest, max_auth) =
            try_sign_with_len(MAX_NODE_RELEASE_BINARY_BYTES as u64).unwrap();
        let max_ctx = ReleaseInstallContext {
            network: NetworkProfile::LocalDevnet,
            current_epoch: EpochId(10),
            authority: &max_auth,
            phase: ReleaseAuthorityPhase::Keyholders,
            handover_rules: ReleaseHandoverRules::PHASE2,
            compute_window: &window,
            signals: &signals,
            backed_since_epoch: None,
            current_rules: &rules,
            candidate_rules: None,
            candidate_rule_entries: None,
            last_authority_activity_epoch: None,
            compact_compute_window: None,
        };
        let max_asm = SwarmChunkAssembler::from_installable_node_manifest(
            &max_manifest,
            &max_ctx,
            PlatformTarget::LinuxX86_64,
        )
        .expect("exact MAX_NODE_RELEASE_BINARY_BYTES initializes cleanly");
        assert_eq!(
            max_asm.total_chunks(),
            (MAX_NODE_RELEASE_BINARY_BYTES / NODE_RELEASE_CHUNK_BYTES) as u32
        );

        // Over-max (`MAX_NODE_RELEASE_BINARY_BYTES + 1`) and zero-length artifacts are refused at
        // manifest creation, at `from_installable_node_manifest`, and at `from_archive_manifest`.
        assert!(try_sign_with_len(MAX_NODE_RELEASE_BINARY_BYTES as u64 + 1).is_none());
        assert!(try_sign_with_len(0).is_none());
        for bad_len in [MAX_NODE_RELEASE_BINARY_BYTES as u64 + 1, 0] {
            let mut tampered = max_manifest.clone();
            tampered
                .artifacts
                .get_mut(&PlatformTarget::LinuxX86_64)
                .unwrap()
                .byte_len = bad_len;
            assert!(
                SwarmChunkAssembler::from_installable_node_manifest(
                    &tampered,
                    &max_ctx,
                    PlatformTarget::LinuxX86_64,
                )
                .is_err()
            );
        }

        let mut arch = ArchiveManifest::new(
            "v1.5.1",
            "mainnet",
            vec![ReleaseArchive {
                target: "linux-x86_64".to_owned(),
                file_name: "credits-v1.5.1-linux-x86_64.tar.gz".to_owned(),
                sha256: [0x11; 32],
            }],
        )
        .unwrap();
        let arch_auth = arch.sign_single(&[0x46; 32]);
        assert_eq!(
            SwarmChunkAssembler::from_archive_manifest(
                &arch,
                &arch_auth,
                "linux-x86_64",
                MAX_NODE_RELEASE_BINARY_BYTES as u64 + 1,
                Vec::new(),
            )
            .unwrap_err(),
            ChunkAssemblyError::InvalidBinaryLength
        );
        assert_eq!(
            SwarmChunkAssembler::from_archive_manifest(
                &arch,
                &arch_auth,
                "linux-x86_64",
                0,
                Vec::new(),
            )
            .unwrap_err(),
            ChunkAssemblyError::InvalidBinaryLength
        );
    }

    #[test]
    fn da_p3_tg7_trial_conduct_isp_disconnect_interleaving_and_u64_max_latency() {
        let mut gate = TrialConductGate::default();

        // Interleave ISP disconnects (`connected_peers == 0`) before, between, and after connected
        // watchdog misses: disconnected ticks NEVER advance misses or trigger rollback.
        for _ in 0..10 {
            assert_eq!(gate.record_watchdog_miss(0), TrialVerdict::Healthy);
        }
        assert_eq!(gate.watchdog_misses(), 0);

        assert_eq!(
            gate.record_watchdog_miss(3),
            TrialVerdict::CooldownRetry {
                retry_after_secs: DEFAULT_SILENCE_COOLDOWN_SECS,
                misses: 1,
            }
        );
        for _ in 0..25 {
            assert_eq!(
                gate.record_watchdog_miss(0),
                TrialVerdict::CooldownRetry {
                    retry_after_secs: DEFAULT_SILENCE_COOLDOWN_SECS,
                    misses: 1,
                }
            );
        }
        assert_eq!(gate.watchdog_misses(), 1);

        assert_eq!(
            gate.record_watchdog_miss(2),
            TrialVerdict::CooldownRetry {
                retry_after_secs: DEFAULT_SILENCE_COOLDOWN_SECS,
                misses: 2,
            }
        );
        for _ in 0..25 {
            assert_eq!(
                gate.record_watchdog_miss(0),
                TrialVerdict::CooldownRetry {
                    retry_after_secs: DEFAULT_SILENCE_COOLDOWN_SECS,
                    misses: 2,
                }
            );
        }
        assert_eq!(
            gate.record_watchdog_miss(1),
            TrialVerdict::Rollback(TrialRollbackReason::WatchdogTimeout { misses: 3 })
        );

        // `u64::MAX` overflow-free latency checks for BOTH seal and confirmation latencies.
        let mut seal_max_ok = TrialConductGate::default();
        assert_eq!(
            seal_max_ok.evaluate_latency_degradation(Some(u64::MAX), Some(u64::MAX), None, None),
            TrialVerdict::Healthy
        );
        assert_eq!(
            seal_max_ok.evaluate_latency_degradation(
                Some(u64::MAX - 10),
                Some(u64::MAX),
                Some(u64::MAX - 10),
                Some(u64::MAX),
            ),
            TrialVerdict::Healthy
        );

        let mut seal_max_breach = TrialConductGate::default();
        assert_eq!(
            seal_max_breach.evaluate_latency_degradation(Some(1), Some(u64::MAX), None, None),
            TrialVerdict::Rollback(TrialRollbackReason::SealSlowdown {
                baseline_ms: 1,
                observed_ms: u64::MAX,
            })
        );

        let mut confirm_max_breach = TrialConductGate::default();
        assert_eq!(
            confirm_max_breach.evaluate_latency_degradation(None, None, Some(1), Some(u64::MAX)),
            TrialVerdict::Rollback(TrialRollbackReason::ConfirmSlowdown {
                baseline_ms: 1,
                observed_ms: u64::MAX,
            })
        );
    }

    #[test]
    fn da_p3_tg7_rollout_schedule_parity_at_1b_nodes() {
        let binary_a = vec![0x1a; NODE_RELEASE_CHUNK_BYTES + 64];
        let art_a =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &binary_a, None).unwrap();
        let (manifest_a, _) = NodeReleaseManifest::sign(
            &[0x81; 32],
            "3.0.0",
            300,
            1,
            1,
            None,
            1_600,
            "parity release A",
            vec![art_a],
        )
        .unwrap();
        let build_hash_a = manifest_a.reproducible_build_hash();

        // Use equal window units (`1_600`) to assert exact wave AND delay parity at `N = 1B` and `N = 0`.
        let gate = NoticePeriodAndRolloutGate::new(
            1_800_000_000,
            DEFAULT_RELEASE_NOTICE_SECS,
            manifest_a.rollout_window_epochs,
            None,
        );
        let mut saw_early_1b = false;
        let mut saw_main_1b = false;
        for scale in [0u64, 1_000_000_000u64] {
            for i in 0u32..5_000 {
                let mut raw = [0u8; 32];
                raw[..4].copy_from_slice(&i.to_le_bytes());
                let addr = Address(raw);
                let (m_wave, m_unlock) =
                    manifest_a.rollout_schedule_for_node_at_scale(&addr, 1_000, scale);
                let g_sched = gate
                    .schedule_for_node_at_scale(&addr, &build_hash_a, scale)
                    .unwrap();
                assert_eq!(
                    m_wave, g_sched.wave,
                    "wave mismatch at scale={scale}, node={i}"
                );
                assert_eq!(
                    m_unlock - 1_000,
                    g_sched.unlock_unix - g_sched.notice_ready_unix,
                    "delay mismatch at scale={scale}, node={i}"
                );
                if scale == 1_000_000_000 {
                    if m_wave == CanaryWave::EarlyNinePercent {
                        saw_early_1b = true;
                    } else if m_wave == CanaryWave::MainRollingWave {
                        saw_main_1b = true;
                    }
                }
            }
        }
        assert!(saw_early_1b && saw_main_1b);

        // `DA-P3-9`: Two manifests with the SAME `build_number` (300) but DIFFERENT binary hash
        // MUST produce different per-node rollout schedules (proving `reproducible_build_hash()`
        // is hashed rather than `build_number`).
        let binary_b = vec![0x2b; NODE_RELEASE_CHUNK_BYTES + 64];
        let art_b =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &binary_b, None).unwrap();
        let (manifest_b, _) = NodeReleaseManifest::sign(
            &[0x81; 32],
            "3.0.0",
            300,
            1,
            1,
            None,
            1_600,
            "parity release B",
            vec![art_b],
        )
        .unwrap();
        assert_ne!(build_hash_a, manifest_b.reproducible_build_hash());
        let diffs = (0u32..64)
            .filter(|&i| {
                let mut raw = [0u8; 32];
                raw[..4].copy_from_slice(&i.to_le_bytes());
                let addr = Address(raw);
                manifest_a.rollout_schedule_for_node_at_scale(&addr, 1_000, 1_000_000_000)
                    != manifest_b.rollout_schedule_for_node_at_scale(&addr, 1_000, 1_000_000_000)
            })
            .count();
        assert!(
            diffs > 32,
            "same build_number with distinct build_hash must re-salt rollout slots"
        );
    }
}
