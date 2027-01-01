// Frozen. A change here breaks the network.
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

//! **Hash-based zero-knowledge STARK engine** (`docs/QUANTUM_READINESS.md` §6.7, stages 1-3),
//! with the Goldilocks field, SHA-256 Merkle commitments, DEEP-ALI + FRI prover and verifier,
//! and the RPO algebraic hash and permutation circuit ([`rpo`], [`rpo_air`]). Application circuits
//! (shielded pool, proofs of innocence, holder signals, and proof of reserves) live in
//! `xcr-stark-circuits`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Suite `0x01` (`PROOF_SUITE_GOLDILOCKS_SHA256_V1`), active verifier rules,
//!   and default parameters are frozen; post-launch suite agility (`0x02..=0x05` via
//!   `ProofEnvelope`) is safe ONLY through built-in governance activation.
//!
//! Everything here rests on hash functions and finite-field arithmetic, with no elliptic curves
//! or pairings, so a quantum computer only gets generic (Grover-type) speedups:
//!
//! - **Field:** Goldilocks `p = 2^64 - 2^32 + 1` for the trace; challenges come from the cubic
//!   extension (192 bits).
//! - **Commitments:** SHA-256 Merkle trees (suite `0x01`, [`PROOF_SUITE_GOLDILOCKS_SHA256_V1`])
//!   or SHA3-384 Merkle trees (suite `0x02`, [`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`], 128-bit
//!   quantum BHT collision resistance). **Fiat-Shamir:** a matching SHA-256 ([`transcript::Transcript`])
//!   or SHA3-384 ([`transcript::Transcript384`]) transcript. [`prove`] / [`verify`] execute
//!   suite `0x01`; [`prove_384`] / [`verify_384`] execute suite `0x02`; [`prove_envelope`] /
//!   [`verify_envelope`] dispatch both suites via [`ProofEnvelope`].
//! - **Protocol:** DEEP-ALI with an FRI low-degree test (one fold by 2, then by 8; remainder sent in clear),
//!   plus proof-of-work grinding before the queries.
//! - **Zero knowledge:** the prover appends random rows to the trace (as many as the values the
//!   proof reveals about each trace column), masks the composition chunks with random
//!   polynomials that cancel in their sum, and adds a committed random polynomial to the FRI
//!   input. Openings, out-of-domain values and FRI layers are then statistically independent of
//!   the witness. This follows the standard construction but **has not been formally proven or
//!   audited for this code**.
//!
//! Security of the defaults ([`StarkParams::DEFAULT`]: blowup 32, 36 queries, 20 grinding bits)
//! is stated as **proven** soundness (XCR-21): at least 109 bits for every statement the node
//! verifies, from the Johnson-regime DEEP-ALI + FRI bound in the `soundness` module (89 bits from
//! the queries alone, 20 from grinding). The usual *conjectured* estimate
//! `queries x log2(blowup) + grinding = 36 x 5 + 20 = 200` bits is no longer what the parameters
//! are chosen by; the previous set (blowup 16, 27 queries) met 128 conjectured bits but only 73
//! proven.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

#[doc(hidden)]
pub mod __sealed {
    /// Internal marker trait sealing [`crate::Air`] and [`crate::M31Air`] to protocol-internal
    /// circuits (`xcr-stark` and `xcr-stark-circuits`).
    pub trait Sealed {}
}

pub mod air;
pub mod committee_air;
pub mod field;
pub mod fri;
pub mod m31_suite;
pub mod merkle;
pub mod par;
pub mod poly;
pub mod proof;
pub mod prover;
pub mod recursive;
pub mod rpo;
pub mod rpo_air;
pub mod rpo_merkle;
pub mod rpo_transcript;
pub mod rpo_xmss;
#[cfg(all(feature = "std", any(test, feature = "release-suite")))]
pub mod soundness;
pub mod transcript;

#[cfg(test)]
mod transcript_binding_tests;

pub mod verifier;

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;
#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

pub use air::{Air, BoundaryConstraint};
use alloc::vec;
use alloc::vec::Vec;
pub use committee_air::{
    COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES, CommitteeQuorumChunkProof,
    CommitteeQuorumChunkStatement, CommitteeQuorumLayer0Air, CommitteeVoterWitness,
    compute_committee_member_leaf, compute_layer0_vote_attestation_digest,
    prove_committee_quorum_chunk, verify_committee_quorum_chunk,
    verify_committee_quorum_chunk_with_suite,
};
pub use field::{FieldElement, Fp, Fp3, try_batch_inverse};
#[cfg(any(test, feature = "release-suite"))]
pub use m31_suite::verify_m31_unchecked_params;
pub use m31_suite::{
    CM31, CM31_TWO_ADICITY, DigestShake384, M31, M31_BACKUP_PARAMS, M31Air, M31BoundaryConstraint,
    M31FieldElement, OpeningM31, P_M31, QM31, Shake256MerkleTree, Shake256Transcript,
    StarkProofM31, cm31_domain_root, prove_m31, prove_m31_envelope, shake256_384, verify_m31,
    verify_m31_envelope,
};
pub use merkle::Digest384;
pub use proof::{Opening384, OpeningRpo, StarkProof, StarkProof384, StarkProofRpo};
pub use prover::{prove, prove_384, prove_envelope, prove_rpo};
pub use recursive::{
    AGGREGATED_PROOF_VERSION, AggregatedProof, CommitteeMember, DOMAIN_RPO_STARK_STMT,
    EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN, EPOCH_COMMITTEE_MAX_FAN_IN, EPOCH_COMMITTEE_MAX_VALIDATORS,
    EPOCH_COMMITTEE_PROOF_VERSION, EPOCH_COMMITTEE_STATEMENT_BYTES, EpochCommitteeLayerShape,
    EpochCommitteeTransitionProof, EpochCommitteeTransitionStatement, EpochCommitteeVote,
    MAX_EPOCH_COMMITTEE_PROOF_BYTES, RecursiveVerifierAir, RpoStatement, RpoStatementAir,
    VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES, VerifiedEpochCheckpoint,
    VerifiedEpochCheckpointStatement, aggregate_rpo_proofs, aggregate_rpo_proofs_with_suite,
    bft_supermajority_quorum, compute_committee_root, compute_epoch_vote_digest,
    epoch_transition_vote_message, plan_epoch_committee_tree, prove_epoch_committee_transition,
    prove_epoch_committee_transition_with_options, prove_verified_epoch_checkpoint,
    prove_verified_epoch_checkpoint_with_options, prove_verified_epoch_checkpoint_with_suite,
    rpo_statement_trace, try_compute_committee_root, verify_aggregated_envelope,
    verify_aggregated_envelope_with_suite, verify_aggregated_proof,
    verify_aggregated_proof_with_suite, verify_epoch_checkpoint_chain,
    verify_epoch_checkpoint_chain_with_suite, verify_epoch_committee_transition,
    verify_epoch_committee_transition_envelope,
    verify_epoch_committee_transition_envelope_with_suite,
    verify_epoch_committee_transition_with_suite, verify_verified_epoch_checkpoint,
    verify_verified_epoch_checkpoint_with_suite,
};
#[cfg(any(test, feature = "release-suite"))]
pub use recursive::{
    verify_aggregated_proof_unchecked_params, verify_aggregated_proof_with_suite_unchecked_params,
    verify_epoch_checkpoint_chain_unchecked_params,
    verify_epoch_committee_transition_unchecked_params,
    verify_epoch_committee_transition_with_suite_unchecked_params,
    verify_verified_epoch_checkpoint_unchecked_params,
    verify_verified_epoch_checkpoint_with_suite_unchecked_params,
};
pub use rpo_merkle::{DOMAIN_RPO_STARK_LEAF, DOMAIN_RPO_STARK_NODE, DigestRpo, RpoMerkleTree};
pub use rpo_transcript::{DOMAIN_RPO_STARK_POW, DOMAIN_RPO_STARK_TRANSCRIPT, RpoTranscript};
pub use rpo_xmss::{
    RPO_WOTS_CHAINS, RPO_WOTS_LEN1, RPO_WOTS_LEN2, RPO_WOTS_W, RPO_XMSS_HEIGHT,
    RPO_XMSS_HYPERTREE_HEIGHT, RPO_XMSS_HYPERTREE_MAX_LEAVES, RPO_XMSS_HYPERTREE_SIGNATURE_BYTES,
    RPO_XMSS_MAX_LEAVES, RPO_XMSS_PUBLIC_KEY_BYTES, RPO_XMSS_SIGNATURE_BYTES,
    RPO_XMSS_STEPS_PER_ROUND, RpoXmssError, RpoXmssHypertreeKeypair, RpoXmssHypertreePublicKey,
    RpoXmssHypertreeSignature, RpoXmssKeypair, RpoXmssPersistError, RpoXmssPublicKey,
    RpoXmssSignature, hypertree_leaf_index as rpo_xmss_hypertree_leaf_index,
    leaf_index as rpo_xmss_leaf_index,
};
pub use verifier::{
    MIN_VERIFIER_BLOWUP, MIN_VERIFIER_QUERIES, VerifyError, verify, verify_384, verify_envelope,
    verify_envelope_with_expected_suite, verify_rpo,
};
#[cfg(any(test, feature = "release-suite"))]
pub use verifier::{
    verify_384_unchecked_params, verify_envelope_unchecked_params,
    verify_envelope_with_expected_suite_unchecked_params, verify_rpo_unchecked_params,
    verify_unchecked_params,
};

use field::GENERATOR;

/// Active proof suite: Goldilocks field + DEEP-ALI/FRI + SHA-256 Merkle/transcript (`32 B`
/// digests; ~85.33-bit quantum BHT collision bound).
pub const PROOF_SUITE_GOLDILOCKS_SHA256_V1: u8 = 0x01;

/// Post-quantum collision-hardened proof suite: Goldilocks field + DEEP-ALI/FRI + SHA3-384
/// Merkle/transcript (`48 B` digests; 128-bit quantum BHT collision bound). Executed by
/// [`prove_384`] / [`verify_384`] (and dispatched alongside suite `0x01` by [`prove_envelope`] /
/// [`verify_envelope`]) using [`merkle::MerkleTree384`] and [`transcript::Transcript384`].
pub const PROOF_SUITE_GOLDILOCKS_SHA3_384_V1: u8 = 0x02;

/// Active backup proof suite (`[E-06]`): Mersenne-31 (`M31` / `CM31` / `QM31`, >124-bit field)
/// plus `SHAKE256-384` (128-bit quantum BHT collision resistance) DEEP-ALI / FRI STARK — 100%
/// algebraically and cryptographically independent of Goldilocks, RPO-256, and SHA-256.
pub const PROOF_SUITE_BACKUP_M31_SHAKE256_V1: u8 = 0x03;

/// Active proof suite: recursive STARK batch proof aggregation (verifies multiple suite-`0x05`
/// RPO-256 inner proofs inside an outer suite-`0x01` or suite-`0x02` STARK).
pub const PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1: u8 = 0x04;

/// Active proof suite: Goldilocks field + DEEP-ALI/FRI + RPO-256 Merkle/transcript (`32 B`
/// canonical digests of 4 Goldilocks limbs; STARK-friendly inner suite for recursive aggregation).
pub const PROOF_SUITE_GOLDILOCKS_RPO256_V1: u8 = 0x05;

/// Commitment and Fiat-Shamir digest mode (`Sha256` = 32 B legacy/fast, `Sha3_384` = 48 B
/// providing 128-bit post-quantum BHT collision resistance, `Rpo256` = 32 B algebraic RPO-256
/// for recursion-friendly inner proofs).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DigestMode {
    /// RFC 6234 SHA-256 (`32` bytes; `256 / 3 ≈ 85.33` bits quantum BHT collision resistance).
    #[default]
    Sha256 = PROOF_SUITE_GOLDILOCKS_SHA256_V1,
    /// FIPS 202 SHA3-384 (`48` bytes; `384 / 3 = 128.0` bits quantum BHT collision resistance).
    Sha3_384 = PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
    /// RPO-256 over Goldilocks (`32` bytes; `4` canonical `Fp` limbs; `256 / 3 ≈ 85.33` bits BHT).
    Rpo256 = PROOF_SUITE_GOLDILOCKS_RPO256_V1,
}

const _: () = {
    assert!(PROOF_SUITE_GOLDILOCKS_SHA256_V1 != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
    assert!(PROOF_SUITE_GOLDILOCKS_SHA256_V1 != PROOF_SUITE_BACKUP_M31_SHAKE256_V1);
    assert!(PROOF_SUITE_GOLDILOCKS_SHA256_V1 != PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1);
    assert!(PROOF_SUITE_GOLDILOCKS_SHA256_V1 != PROOF_SUITE_GOLDILOCKS_RPO256_V1);
    assert!(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 != PROOF_SUITE_BACKUP_M31_SHAKE256_V1);
    assert!(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 != PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1);
    assert!(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 != PROOF_SUITE_GOLDILOCKS_RPO256_V1);
    assert!(PROOF_SUITE_BACKUP_M31_SHAKE256_V1 != PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1);
    assert!(PROOF_SUITE_BACKUP_M31_SHAKE256_V1 != PROOF_SUITE_GOLDILOCKS_RPO256_V1);
    assert!(PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1 != PROOF_SUITE_GOLDILOCKS_RPO256_V1);
    assert!(core::mem::size_of::<DigestMode>() == 1);
};

impl DigestMode {
    /// Output width in bytes (`32` or `48`).
    #[inline]
    pub const fn digest_bytes(self) -> usize {
        match self {
            Self::Sha256 | Self::Rpo256 => 32,
            Self::Sha3_384 => 48,
        }
    }

    /// Output width in bits (`256` or `384`).
    #[inline]
    pub const fn digest_bits(self) -> usize {
        self.digest_bytes() * 8
    }

    /// Quantum BHT collision-resistance bound (`d / 3` bits).
    /// Gated out of default production builds so consensus-critical code contains zero `f64`.
    #[cfg(any(test, feature = "release-suite"))]
    #[inline]
    pub const fn bht_collision_bits(self) -> f64 {
        match self {
            Self::Sha256 | Self::Rpo256 => 256.0 / 3.0,
            Self::Sha3_384 => 128.0,
        }
    }

    /// Corresponding [`ProofEnvelope`] suite identifier.
    #[inline]
    pub const fn suite_id(self) -> u8 {
        match self {
            Self::Sha256 => PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            Self::Sha3_384 => PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            Self::Rpo256 => PROOF_SUITE_GOLDILOCKS_RPO256_V1,
        }
    }

    /// Resolves a [`ProofEnvelope`] suite identifier to its digest mode, if supported.
    #[inline]
    pub const fn from_suite_id(suite_id: u8) -> Option<Self> {
        match suite_id {
            PROOF_SUITE_GOLDILOCKS_SHA256_V1 => Some(Self::Sha256),
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => Some(Self::Sha3_384),
            PROOF_SUITE_GOLDILOCKS_RPO256_V1 => Some(Self::Rpo256),
            _ => None,
        }
    }
}

/// Versioned, self-delimiting proof envelope (`P-02`) enabling seamless crypto-agility across
/// hash widths and future Phase-2 proof systems without rewriting outer transaction layouts.
///
/// Wire encoding: `[suite_id: u8][payload_len: u32 LE][payload: payload_len bytes]`.
///
/// # Examples
///
/// ```
/// use xcr_stark::{PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, ProofEnvelope};
///
/// let env = ProofEnvelope::new(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, vec![1, 2, 3, 4]);
/// let wire = env.try_encode().unwrap();
/// assert_eq!(ProofEnvelope::decode(&wire), Some(env));
/// assert!(ProofEnvelope::decode(&wire[..wire.len() - 1]).is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofEnvelope {
    pub suite_id: u8,
    pub payload: Vec<u8>,
}

impl ProofEnvelope {
    #[inline]
    pub const fn new(suite_id: u8, payload: Vec<u8>) -> Self {
        Self { suite_id, payload }
    }

    /// Wraps a suite `0x01` ([`StarkProof`]) in a versioned envelope.
    pub fn from_stark_proof(proof: &StarkProof) -> Self {
        Self::new(PROOF_SUITE_GOLDILOCKS_SHA256_V1, proof.to_bytes())
    }

    /// Wraps a suite `0x02` ([`StarkProof384`]) in a versioned envelope.
    pub fn from_stark_proof_384(proof: &StarkProof384) -> Self {
        Self::new(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, proof.to_bytes())
    }

    /// Wraps a suite `0x05` ([`StarkProofRpo`]) in a versioned envelope.
    pub fn from_stark_proof_rpo(proof: &StarkProofRpo) -> Self {
        Self::new(PROOF_SUITE_GOLDILOCKS_RPO256_V1, proof.to_bytes())
    }

    /// Wraps a suite `0x03` ([`StarkProofM31`]) backup proof in a versioned envelope.
    pub fn from_stark_proof_m31(proof: &StarkProofM31) -> Self {
        Self::new(PROOF_SUITE_BACKUP_M31_SHAKE256_V1, proof.to_bytes())
    }

    /// Fallibly encodes the envelope as `[suite_id][payload_len_u32_le][payload]`, returning
    /// `None` if `payload.len()` exceeds `u32::MAX`.
    pub fn try_encode(&self) -> Option<Vec<u8>> {
        let len = u32::try_from(self.payload.len()).ok()?;
        let mut out = Vec::with_capacity(5usize.checked_add(self.payload.len())?);
        out.push(self.suite_id);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Some(out)
    }

    /// Encodes the envelope as `[suite_id][payload_len_u32_le][payload]`.
    pub fn encode(&self) -> Vec<u8> {
        let len = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(5 + self.payload.len());
        out.push(self.suite_id);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decodes an envelope, rejecting truncated inputs, length overflow, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 5 {
            return None;
        }
        let suite_id = bytes[0];
        let len = u32::from_le_bytes(bytes[1..5].try_into().ok()?) as usize;
        if bytes.len() != 5usize.checked_add(len)? {
            return None;
        }
        Some(Self {
            suite_id,
            payload: bytes[5..].to_vec(),
        })
    }
}

/// Proof parameters. Prover and verifier must use the same ones (they are bound into the
/// transcript).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarkParams {
    /// Low-degree extension factor (a power of two, larger than the constraint degree).
    pub blowup: usize,
    pub queries: usize,
    pub grinding_bits: u32,
    /// FRI folds by 2 once, then by this arity (a power of two, 2 to 16) per committed layer.
    pub fri_arity: usize,
    /// FRI stops folding once the degree bound is at most this (a power of two).
    pub remainder_degree: usize,
}

impl StarkParams {
    /// The consensus parameter set: every pool, clean-origin and solvency proof is made and
    /// checked with it. Chosen for at least 100 bits of proven soundness on every statement shape
    /// (tests in `xcr-stark-circuits`), with the largest pool transaction
    /// (two inputs, two outputs with full memos, a hybrid-signed deposit and a withdrawal) at
    /// about 83 KB, inside `MAX_POOL_TX_BYTES` (100 KiB).
    pub const DEFAULT: Self = Self {
        blowup: 32,
        queries: 36,
        grinding_bits: 20,
        fri_arity: 8,
        remainder_degree: 16,
    };

    /// Post-quantum-hardened parameter profile targeting >= 120 bits of proven quantum soundness
    /// when paired with [`DigestMode::Sha3_384`] ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]):
    /// `48` queries plus `20` grinding bits (`10` bits after Grover halving) and `128`-bit BHT
    /// collision resistance (`384 / 3`).
    pub const PQ_128: Self = Self {
        blowup: 32,
        queries: 48,
        grinding_bits: 20,
        fri_arity: 8,
        remainder_degree: 16,
    };

    /// Recursion-friendly inner-proof parameter profile for suite `0x05` ([`DigestMode::Rpo256`]):
    /// `fri_arity = 2` and `grinding_bits = 0` eliminate in-circuit grinding bit-decomposition,
    /// while `48` queries at `blowup = 16` satisfy [`MIN_VERIFIER_QUERIES`] /
    /// [`MIN_VERIFIER_BLOWUP`] and saturate RPO-256's `85.33`-bit quantum BHT collision bound.
    pub const RECURSION_INNER: Self = Self {
        blowup: 16,
        queries: 48,
        grinding_bits: 0,
        fri_arity: 2,
        remainder_degree: 16,
    };

    /// Conjectured soundness in bits (the ethSTARK / FRI proximity-gap conjecture). Parameters
    /// are chosen by `StarkParams::proven_security` instead; see the `soundness` module.
    pub fn conjectured_security_bits(&self) -> u32 {
        self.queries as u32 * self.blowup.trailing_zeros() + self.grinding_bits
    }

    /// Zero-knowledge randomizer count (`[CRY-03]` / H-01): `4 * queries` trace evaluations
    /// (`2 * queries` paired trace openings `T_c(±x_q)` plus `2 * queries` shifted evaluations
    /// `T_c(±g·x_q)` exposed via `H(±x_q)`) plus `6` extra randomizer degrees of freedom covering
    /// out-of-domain (`T_c(z)`, `T_c(z·g)`) and DEEP composition evaluations (`0` when
    /// `queries == 0`).
    #[inline]
    pub const fn zk(&self) -> usize {
        if self.queries == 0 {
            0
        } else {
            4 * self.queries + 6
        }
    }

    pub(crate) fn to_bytes(self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out[..4].copy_from_slice(&(self.blowup as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(self.queries as u32).to_le_bytes());
        out[8..12].copy_from_slice(&self.grinding_bits.to_le_bytes());
        out[12..16].copy_from_slice(&(self.fri_arity as u32).to_le_bytes());
        out[16..].copy_from_slice(&(self.remainder_degree as u32).to_le_bytes());
        out
    }
}

/// Why a proof could not be produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StarkError {
    InvalidParams(&'static str),
    InvalidTrace(&'static str),
    /// The trace does not satisfy the AIR (or the AIR understates its constraint degree).
    ConstraintsNotSatisfied,
}

impl core::fmt::Display for StarkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidParams(m) => write!(f, "invalid STARK parameters: {m}"),
            Self::InvalidTrace(m) => write!(f, "invalid trace: {m}"),
            Self::ConstraintsNotSatisfied => write!(f, "the trace does not satisfy the AIR"),
        }
    }
}

/// Sizes derived from the AIR and the parameters, shared by prover and verifier.
#[derive(Clone, Debug)]
pub struct Layout {
    pub rows: usize,
    pub width: usize,
    /// Padded trace length (power of two).
    pub n: usize,
    /// Low-degree-extension domain size `n * blowup`.
    pub lde: usize,
    /// Random rows (and mask degree): the number of values revealed per committed polynomial.
    pub zk: usize,
    /// Coefficients per composition chunk, `n - zk`.
    pub chunk_size: usize,
    pub chunks: usize,
    pub fri_arity: usize,
    /// Committed FRI layers (each folded by `fri_arity`); the first fold, by 2, is uncommitted.
    pub fri_layers: usize,
    pub remainder_len: usize,
    pub offset: Fp,
    /// Trace-domain generator.
    pub g: Fp,
    /// LDE-domain generator.
    pub w: Fp,
    pub periodic: Vec<Vec<Fp>>,
    pub boundaries: Vec<BoundaryConstraint>,
    pub num_constraints: usize,
}

/// Allocation-free STARK layout dimensions used to validate outer proof structure and grinding
/// proof-of-work BEFORE materializing large periodic schedules (`compile_schedule`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct LayoutDims {
    pub rows: usize,
    pub width: usize,
    pub n: usize,
    pub lde: usize,
    pub zk: usize,
    pub chunk_size: usize,
    pub chunks: usize,
    pub fri_arity: usize,
    pub fri_layers: usize,
    pub remainder_len: usize,
    pub offset: Fp,
    pub num_constraints: usize,
}

impl LayoutDims {
    pub(crate) fn compute(
        rows: usize,
        width: usize,
        num_constraints: usize,
        constraint_degree: usize,
        longest_period: usize,
        p: &StarkParams,
    ) -> Result<Self, StarkError> {
        if !p.blowup.is_power_of_two() || p.blowup < 2 {
            return Err(StarkError::InvalidParams(
                "blowup must be a power of two >= 2",
            ));
        }
        if constraint_degree == 0 || constraint_degree >= p.blowup {
            return Err(StarkError::InvalidParams(
                "constraint degree must be between 1 and blowup - 1",
            ));
        }
        if p.queries == 0 || p.queries > 255 || p.grinding_bits > 32 {
            return Err(StarkError::InvalidParams(
                "1..255 queries, at most 32 grinding bits",
            ));
        }
        if !p.fri_arity.is_power_of_two() || !(2..=16).contains(&p.fri_arity) {
            return Err(StarkError::InvalidParams("FRI arity must be 2, 4, 8 or 16"));
        }
        if !p.remainder_degree.is_power_of_two() || p.remainder_degree < p.fri_arity {
            return Err(StarkError::InvalidParams(
                "remainder degree must be a power of two >= fri_arity",
            ));
        }
        if rows < 2 || width == 0 {
            return Err(StarkError::InvalidTrace(
                "need at least 2 rows and 1 column",
            ));
        }
        let zk = p.zk();
        let min_rows = rows
            .checked_add(zk)
            .ok_or(StarkError::InvalidParams("trace too long"))?;
        let min_rem = p
            .remainder_degree
            .checked_mul(2)
            .ok_or(StarkError::InvalidParams("remainder degree too large"))?;
        let n = min_rows
            .max(longest_period)
            .max(min_rem)
            .max(16)
            .checked_next_power_of_two()
            .ok_or(StarkError::InvalidParams("trace too long"))?;
        let lde = n
            .checked_mul(p.blowup)
            .ok_or(StarkError::InvalidParams("trace too long"))?;
        if lde.trailing_zeros() > field::TWO_ADICITY {
            return Err(StarkError::InvalidParams("trace too long"));
        }
        let comp_bound = (constraint_degree * (n - 1) + 2 - rows).max(n - 1);
        let chunk_size = n - zk;
        let chunks = comp_bound.div_ceil(chunk_size).max(2);
        let mut bound = n / 2;
        let mut size = lde / 2;
        let mut fri_layers = 0;
        while bound > p.remainder_degree {
            if bound < p.fri_arity || size < p.fri_arity {
                return Err(StarkError::InvalidParams("FRI fold exceeds domain size"));
            }
            bound /= p.fri_arity;
            size /= p.fri_arity;
            fri_layers += 1;
        }
        Ok(Self {
            rows,
            width,
            n,
            lde,
            zk,
            chunk_size,
            chunks,
            fri_arity: p.fri_arity,
            fri_layers,
            remainder_len: bound,
            offset: GENERATOR,
            num_constraints,
        })
    }
}

impl Layout {
    pub fn new<A: Air>(air: &A, params: &StarkParams) -> Result<Self, StarkError> {
        let rows = air.trace_rows();
        let width = air.width();
        if rows < 2 || width == 0 {
            return Err(StarkError::InvalidTrace(
                "need at least 2 rows and 1 column",
            ));
        }
        let periodic = air.periodic_columns();
        if periodic
            .iter()
            .any(|c| c.len() < 2 || !c.len().is_power_of_two())
        {
            return Err(StarkError::InvalidParams(
                "periodic columns need a power-of-two length >= 2",
            ));
        }
        let boundaries = air.boundaries();
        if boundaries
            .iter()
            .any(|b| b.row >= rows || b.column >= width)
        {
            return Err(StarkError::InvalidParams("boundary outside the trace"));
        }
        let longest_period = periodic.iter().map(Vec::len).max().unwrap_or(0);
        let dims = LayoutDims::compute(
            rows,
            width,
            air.num_constraints(),
            air.constraint_degree(),
            longest_period,
            params,
        )?;
        Ok(Self {
            rows: dims.rows,
            width: dims.width,
            n: dims.n,
            lde: dims.lde,
            zk: dims.zk,
            chunk_size: dims.chunk_size,
            chunks: dims.chunks,
            fri_arity: dims.fri_arity,
            fri_layers: dims.fri_layers,
            remainder_len: dims.remainder_len,
            offset: dims.offset,
            g: poly::domain_root(dims.n),
            w: poly::domain_root(dims.lde),
            periodic,
            boundaries,
            num_constraints: dims.num_constraints,
        })
    }

    /// The transcript's starting point: statement, public inputs, parameters and shape.
    pub fn transcript<A: Air>(&self, air: &A, params: &StarkParams) -> transcript::Transcript {
        self.init_transcript(air, params)
    }

    /// The suite `0x02` (SHA3-384) transcript's starting point: statement, public inputs,
    /// parameters and shape.
    pub fn transcript_384<A: Air>(
        &self,
        air: &A,
        params: &StarkParams,
    ) -> transcript::Transcript384 {
        self.init_transcript(air, params)
    }

    /// The suite `0x05` (RPO-256) transcript's starting point: statement, public inputs,
    /// parameters and shape.
    pub fn transcript_rpo<A: Air>(
        &self,
        air: &A,
        params: &StarkParams,
    ) -> rpo_transcript::RpoTranscript {
        self.init_transcript(air, params)
    }

    pub(crate) fn init_transcript<A: Air, T: transcript::FiatShamirTranscript>(
        &self,
        air: &A,
        params: &StarkParams,
    ) -> T {
        let mut t = T::new(air.id().as_bytes());
        if let Some(elems) = air.public_input_elements() {
            t.absorb_elements(&elems);
        } else {
            t.absorb(&air.public_inputs());
        }
        t.absorb(&params.to_bytes());
        let mut shape = Vec::with_capacity(24);
        shape.extend_from_slice(&(self.rows as u64).to_le_bytes());
        shape.extend_from_slice(&(self.width as u64).to_le_bytes());
        shape.extend_from_slice(&(self.num_constraints as u64).to_le_bytes());
        t.absorb(&shape);
        t
    }

    /// `x^n - 1` over the product of `(x - g^r)` for the rows where no transition applies
    /// (`r >= rows - 1`): the transition zerofier, inverted.
    pub fn transition_zerofier_inv<E: FieldElement>(&self, x: E) -> E {
        let mut excluded = E::ONE;
        let mut gr = self.g.pow((self.rows - 1) as u64);
        for _ in self.rows - 1..self.n {
            excluded *= x - E::from(gr);
            gr *= self.g;
        }
        excluded * (x.pow(self.n as u64) - E::ONE).inverse()
    }

    /// Each periodic column's coefficients (as a polynomial in `y = x^(n / period)`).
    pub fn periodic_polys(&self) -> Vec<Vec<Fp>> {
        self.periodic
            .iter()
            .map(|cycle| poly::coset_interpolate(cycle, Fp::ONE))
            .collect()
    }
}

impl Layout {
    /// The composition polynomial's value at `z`, computed from claimed trace values at `z`
    /// and `z g` (what the out-of-domain composition chunks must add up to).
    pub fn composition_at<A: Air>(
        &self,
        air: &A,
        alphas: &[Fp3],
        betas: &[Fp3],
        at_z: &[Fp3],
        at_zg: &[Fp3],
        z: Fp3,
    ) -> Fp3 {
        let periodic_at_z: Vec<Fp3> = self
            .periodic_polys()
            .iter()
            .zip(&self.periodic)
            .map(|(coeffs, cycle)| poly::eval_base(coeffs, z.pow((self.n / cycle.len()) as u64)))
            .collect();
        let mut out = vec![Fp3::ZERO; self.num_constraints];
        air.evaluate(at_z, at_zg, &periodic_at_z, &mut out);
        let mut h = Fp3::ZERO;
        for (a, v) in alphas.iter().zip(&out) {
            h += *a * *v;
        }
        h *= self.transition_zerofier_inv(z);
        if !self.boundaries.is_empty() {
            let denoms: Vec<Fp3> = self
                .boundaries
                .iter()
                .map(|b| z - Fp3::from(self.g.pow(b.row as u64)))
                .collect();
            let inv_denoms = field::batch_inverse(&denoms);
            for ((b, beta), inv_d) in self.boundaries.iter().zip(betas).zip(inv_denoms) {
                h += *beta * (at_z[b.column] - Fp3::from(b.value)) * inv_d;
            }
        }
        h
    }
}
