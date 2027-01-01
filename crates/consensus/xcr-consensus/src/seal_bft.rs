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

//! **Byzantine fault tolerant agreement on epoch seals** (audit findings XCR-01 and XCR-18).
//!
//! An epoch is sealed only when validators holding at least [`QuorumCommittee::quorum_threshold`]
//! (`floor(2W/3) + 1`) of the epoch committee's weight have signed a precommit for the same seal.
//! Those precommits form a [`SealCertificate`], which every node checks before it applies a seal.
//! There is no smaller quorum and no time-based step-down: if more than a third of the committee
//! weight is unreachable, sealing waits until it returns.
//!
//! The protocol is the Tendermint agreement algorithm (Buchman, Kwon, Milosevic, "The latest
//! gossip on BFT consensus", Algorithm 1) with weighted votes:
//!
//! 1. Each round has one proposer, taken in turn from a seeded ordering of the committee. The
//!    proposer names a seal by its id in a signed [`SealProposal`].
//! 2. Validators **prevote** the seal if they judge it valid and are not locked on another one,
//!    otherwise they prevote nil.
//! 3. A validator that sees a quorum of prevotes for a valid seal **locks** on it and
//!    **precommits** it. A quorum of precommits for one seal decides the epoch.
//! 4. Rounds that don't decide time out and the next proposer tries, re-proposing a seal that
//!    already gathered a prevote quorum if there is one.
//!
//! Safety (no two different seals are ever certified for one epoch) holds while validators with
//! less than a third of the weight are faulty, whatever the network does. Liveness needs the
//! network to deliver messages eventually and more than two thirds of the weight to be online.
//!
//! [`SealEngine`] is a pure state machine: it performs no I/O, reads no clock and holds no keys.
//! The host feeds it messages and expired timeouts, and carries out the [`SealAction`]s it
//! returns (sign and gossip a vote, build a proposal, arm a timeout, apply the decided seal).
//! The host has two duties the engine can't perform itself:
//!
//! - **Durability.** Write [`SealEngine::safety_state`] to disk **before** gossiping a vote, and
//!   pass it back through [`SealEngine::resume`] after a restart, so a restarted validator can
//!   never sign two different votes for the same round.
//! - **Gossip.** Relay every proposal and vote it accepts, and re-send
//!   [`SealEngine::gossip_messages`] at intervals. A round's timeouts only start once a quorum
//!   has been heard from, so validators that can't hear a quorum simply wait.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_crypto::{
    Signature, SignatureScheme, chain_domain_hash, chain_domain_hash_384, chain_domain_hash_512,
    domain_hash,
};
use xcr_primitives::{Address, ChainDomain, DigestWidth, EpochId, Hash32, StateCommitment};

use crate::QuorumCommittee;

const PROPOSAL_TAG: &str = "XCR.CONSENSUS.SEAL_PROPOSAL.V2";
const VOTE_TAG: &str = "XCR.CONSENSUS.SEAL_VOTE.V2";
/// Versioned vote signing domain committing to optional validator clock samples (`CLAIM-SAFE-10b`)
/// and optional wide (`384`/`512`-bit) state commitments (`CLAIM-SAFE-14`).
pub const VOTE_TAG_V3: &str = "XCR.CONSENSUS.SEAL_VOTE.V3";
const PROPOSER_ORDER_TAG: &str = "XCR.CONSENSUS.SEAL_PROPOSER_ORDER.V1";

/// Longest accepted signature on a seal/BFT/handover message (`36,864 B` = `36 KiB`) (`[E-04]`).
/// Comfortably carries post-lattice `SLH-DSA-256s` (`0x07`, `29,857 B`) validator signatures
/// alongside `HybridSchnorr25519MlDsa65` (`<= 5,359 B`), `HybridMlDsa87`, and `SLH-DSA-128s`.
pub const MAX_SEAL_SIGNATURE_BYTES: usize = 36_864;

/// How many rounds ahead of its own round an engine keeps one validator's votes. A validator
/// only ever moves forward, so its latest rounds are the ones that matter; older future-round
/// votes are dropped, which bounds memory against a member that signs votes for endless rounds.
pub const MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR: usize = 2;

/// How many rounds ahead of its own round an engine keeps proposals.
pub const MAX_PROPOSAL_ROUNDS_AHEAD: u32 = 8;

/// Longest timeout the engine ever asks for (rounds lengthen their timeouts up to this).
pub const MAX_SEAL_TIMEOUT_MS: u64 = 60_000;

/// Largest vote record accepted when decoding a [`SealSafetyState`].
const MAX_SAFETY_STATE_VOTES: usize = 4_096;

/// The two voting steps of a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SealVoteKind {
    Prevote = 1,
    Precommit = 2,
}

impl SealVoteKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Prevote),
            2 => Some(Self::Precommit),
            _ => None,
        }
    }
}

/// Where an engine is within its current round.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SealStep {
    Propose = 0,
    Prevote = 1,
    Precommit = 2,
    Decided = 3,
}

/// The message a proposer signs: bound to the network and its genesis, the epoch, the round,
/// the round in which the seal earlier gathered a prevote quorum (if any) and the seal itself.
pub fn seal_proposal_message(
    chain: &ChainDomain,
    epoch: EpochId,
    round: u32,
    valid_round: Option<u32>,
    seal_id: &Hash32,
) -> Hash32 {
    let (flag, vr) = match valid_round {
        Some(vr) => (1u8, vr),
        None => (0u8, 0),
    };
    chain_domain_hash(
        PROPOSAL_TAG,
        chain,
        &[
            &epoch.0.to_le_bytes(),
            &round.to_le_bytes(),
            &[flag],
            &vr.to_le_bytes(),
            seal_id.as_bytes(),
        ],
    )
}

/// The message a validator signs for a prevote or precommit, bound to the network and its
/// genesis. `seal_id` is `None` for a nil vote. `state_root` is the state root the validator's
/// ledger had right after it applied the previous seal (zero if it holds none): a certificate's
/// precommits therefore also say which ledger state their signers held when the epoch opened,
/// which is what lets a node that catches up check a peer's snapshot (`docs/CONSENSUS_PONC.md`
/// §4.2.3).
pub fn seal_vote_message(
    chain: &ChainDomain,
    epoch: EpochId,
    round: u32,
    kind: SealVoteKind,
    seal_id: Option<&Hash32>,
    state_root: &Hash32,
) -> Hash32 {
    let zero = Hash32::from_bytes([0u8; 32]);
    let (flag, id) = match seal_id {
        Some(id) => (1u8, id),
        None => (0u8, &zero),
    };
    chain_domain_hash(
        VOTE_TAG,
        chain,
        &[
            &epoch.0.to_le_bytes(),
            &round.to_le_bytes(),
            &[kind as u8],
            &[flag],
            id.as_bytes(),
            state_root.as_bytes(),
        ],
    )
}

/// Computes the canonical signing bytes for a prevote or precommit:
///
/// - When both `reported_unix` and `wide_state_commitment` are `None`, returns the exact 32-byte
///   V2 [`seal_vote_message`] digest (100% backward-compatible with V1/V2 votes).
/// - Otherwise commits canonically under [`VOTE_TAG_V3`] to all vote fields including
///   `reported_unix` and `wide_state_commitment`, outputting:
///   - `32` bytes (`SHA-256`) when `wide_state_commitment` is `None` or `V1_256`;
///   - `48` bytes (`SHA3-384`) when `wide_state_commitment` is `Some(StateCommitment::V2_384(_))`;
///   - `64` bytes (`SHA3-512`) when `wide_state_commitment` is `Some(StateCommitment::V3_512(_))`.
#[allow(clippy::too_many_arguments)]
pub fn seal_vote_signing_bytes(
    chain: &ChainDomain,
    epoch: EpochId,
    round: u32,
    kind: SealVoteKind,
    seal_id: Option<Hash32>,
    state_root: Hash32,
    reported_unix: Option<u64>,
    wide_state_commitment: Option<StateCommitment>,
) -> Vec<u8> {
    if reported_unix.is_none() && wide_state_commitment.is_none() {
        return seal_vote_message(chain, epoch, round, kind, seal_id.as_ref(), &state_root)
            .0
            .to_vec();
    }
    let epoch_le = epoch.0.to_le_bytes();
    let round_le = round.to_le_bytes();
    let kind_byte = [kind as u8];
    let zero = Hash32::from_bytes([0u8; 32]);
    let (seal_flag, id_ref) = match seal_id.as_ref() {
        Some(id) => ([1u8], id),
        None => ([0u8], &zero),
    };
    let clock_le_buf: [u8; 8];
    let (clock_flag, clock_slice): ([u8; 1], &[u8]) = match reported_unix {
        Some(ts) => {
            clock_le_buf = ts.to_le_bytes();
            ([1u8], &clock_le_buf)
        }
        None => ([0u8], &[]),
    };
    let wide_vec: Vec<u8>;
    let (wide_flag, wide_slice): ([u8; 1], &[u8]) = match wide_state_commitment {
        Some(c) => {
            wide_vec = c.to_bytes();
            ([1u8], &wide_vec)
        }
        None => ([0u8], &[]),
    };
    let parts: [&[u8]; 10] = [
        &epoch_le,
        &round_le,
        &kind_byte,
        &seal_flag,
        id_ref.as_bytes(),
        state_root.as_bytes(),
        &clock_flag,
        clock_slice,
        &wide_flag,
        wide_slice,
    ];
    match wide_state_commitment {
        None | Some(StateCommitment::V1_256(_)) => {
            chain_domain_hash(VOTE_TAG_V3, chain, &parts).0.to_vec()
        }
        Some(StateCommitment::V2_384(_)) => {
            chain_domain_hash_384(VOTE_TAG_V3, chain, &parts).to_vec()
        }
        Some(StateCommitment::V3_512(_)) => {
            chain_domain_hash_512(VOTE_TAG_V3, chain, &parts).to_vec()
        }
    }
}

/// Checks `signature` over raw `message` bytes (32B, 48B, or 64B digest) against committee member
/// `validator` and returns the member's weight. Hybrid members verify through the committee's key
/// bundle registry, optionally reusing a [`xcr_crypto::PreparedKeyCache`].
#[must_use]
pub(crate) fn verify_member_signature_bytes_cached(
    committee: &QuorumCommittee,
    validator: &Address,
    message: &[u8],
    signature: &[u8],
    cache: Option<&xcr_crypto::PreparedKeyCache>,
) -> Option<u64> {
    let member = committee.get_member(validator)?;
    if signature.is_empty() || signature.len() > MAX_SEAL_SIGNATURE_BYTES {
        return None;
    }
    let sig = Signature::from_bytes(signature)?;
    let valid = match member.public_key.scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => {
            committee.key_bundle(validator).is_some_and(|bundle| {
                if let Some(c) = cache {
                    member
                        .public_key
                        .verify_with_key_bundle_cached(message, &sig, bundle, c)
                } else {
                    member
                        .public_key
                        .verify_with_key_bundle(message, &sig, bundle)
                }
            })
        }
        SignatureScheme::HybridMlDsa87 => {
            if let Some(bundle87) = committee.key_bundle87(validator) {
                member
                    .public_key
                    .verify_with_key_bundle87(message, &sig, bundle87, cache)
            } else {
                member.public_key.verify(message, &sig)
            }
        }
        SignatureScheme::SlhDsa | SignatureScheme::SlhDsa256s => {
            member.public_key.verify(message, &sig)
        }
        SignatureScheme::AccountSchnorr25519
        | SignatureScheme::Ed25519
        | SignatureScheme::WotsPlusMerkle
        | SignatureScheme::HybridMultisig => member.public_key.verify(message, &sig),
    };
    valid.then_some(member.weight)
}

/// Checks `signature` over raw `message` bytes (32B, 48B, or 64B digest) against committee member
/// `validator` and returns the member's weight. Hybrid members verify through the committee's key
/// bundle registry.
#[must_use]
pub(crate) fn verify_member_signature_bytes(
    committee: &QuorumCommittee,
    validator: &Address,
    message: &[u8],
    signature: &[u8],
) -> Option<u64> {
    verify_member_signature_bytes_cached(committee, validator, message, signature, None)
}

/// Checks `signature` over `message` against committee member `validator` using an optional
/// [`xcr_crypto::PreparedKeyCache`], returning the member's weight.
#[must_use]
pub(crate) fn verify_member_signature_cached(
    committee: &QuorumCommittee,
    validator: &Address,
    message: &Hash32,
    signature: &[u8],
    cache: Option<&xcr_crypto::PreparedKeyCache>,
) -> Option<u64> {
    verify_member_signature_bytes_cached(committee, validator, message.as_bytes(), signature, cache)
}

/// Checks `signature` over `message` against committee member `validator` and returns the
/// member's weight. Hybrid members verify through the committee's key bundle registry.
#[must_use]
pub(crate) fn verify_member_signature(
    committee: &QuorumCommittee,
    validator: &Address,
    message: &Hash32,
    signature: &[u8],
) -> Option<u64> {
    verify_member_signature_bytes_cached(committee, validator, message.as_bytes(), signature, None)
}

mod engine;
mod engine_rounds;
mod handover;
mod messages;
mod state;

pub use engine::*;
pub use handover::*;
pub use messages::*;
pub use state::*;

#[cfg(test)]
#[path = "seal_bft_tests.rs"]
mod tests;
