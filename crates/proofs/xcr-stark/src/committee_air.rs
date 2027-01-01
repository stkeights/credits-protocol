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

//! **In-Circuit Layer-0 Committee Quorum Verification AIR** (`CommitteeQuorumLayer0Air`).
//!
//! Permanently closes `[E-02]` (zero-key forgery of suite-`0x04` epoch committee transitions) by
//! verifying EVERY participating validator's `RpoXmss` WOTS+ + height-10 Merkle signature,
//! committee Merkle inclusion against `committee_root`, strictly ascending `member_index`,
//! exact `u128` weight accumulation, and vote-chain digest binding **100% inside STARK AIR
//! constraints**.

use alloc::vec;
use alloc::vec::Vec;

use crate::air::{Air, BoundaryConstraint};
use crate::field::{FieldElement, Fp};
use crate::merkle::{MerkleTree, MerkleTree384};
use crate::proof::{MAX_PROOF_BYTES, StarkProof, StarkProof384};
use crate::prover::{prove, prove_384};
use crate::recursive::{
    CommitteeMember, DOMAIN_EPOCH_COMMITTEE_MEMBER, DOMAIN_EPOCH_COMMITTEE_NODE,
    DOMAIN_EPOCH_COMMITTEE_ROOT, DOMAIN_EPOCH_COMMITTEE_VOTE, DOMAIN_RPO_STARK_STMT,
    EPOCH_COMMITTEE_MAX_FAN_IN, EPOCH_COMMITTEE_MAX_VALIDATORS, EpochCommitteeVote,
    compute_committee_meta_digest, epoch_pad_digest,
};
use crate::rpo::{self, ALPHA, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
use crate::rpo_air::{self, CYCLE};
use crate::rpo_merkle::{digest_from_bytes, digest_to_bytes};
use crate::rpo_xmss::{
    self, DOMAIN_CHAIN, DOMAIN_LEAF, DOMAIN_MSG, DOMAIN_NODE, RPO_WOTS_CHAINS, RPO_WOTS_LEN1,
    RPO_WOTS_W, RPO_XMSS_HEIGHT,
};
use crate::transcript::{Transcript, Transcript384};
use crate::verifier::{VerifyError, check_security_floor, precheck_outer_proof_pow, verify_inner};
use crate::{
    LayoutDims, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, StarkError,
    StarkParams,
};

const COMMITTEE_L0_AIR_ID: &str = "xcr-stark-committee-quorum-l0-v2";

/// Canonical wire length in bytes of [`CommitteeQuorumChunkStatement`]:
/// `32 + 2 + 16 + 32 + 2 + 2 + 2 + 16 + 32 + 32 + 2 + 2 + 32 = 204` bytes.
pub const COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES: usize = 204;

const TWO_POW_32: Fp = Fp::new(1u64 << 32);
const U32_MAX_FP: Fp = Fp::new(u32::MAX as u64);

// ============================================================================================== //
// Column layout (62 trace columns)                                                               //
// ============================================================================================== //

const COL_RPO: usize = 0; // 12
const COL_PUB_SEED: usize = 12; // 4
const COL_PK: usize = 16; // 4
const COL_MSG: usize = 20; // 4
const COL_CUR: usize = 24; // 4 (WOTS chain digest; holds binary carries c0..c2 at Msg0)
const COL_PEND: usize = 28; // 4 (pub_seed / odd WOTS ep; holds member_leaf after CommLeaf1)
const COL_SPONGE_CAP: usize = 32; // 4 (leaf-hash sponge cap; holds xmss_leaf_hash after LeafAbsorb(33))
const COL_WEIGHT: usize = 36; // 4 (member weight u128 as 4x u32 limbs)
const COL_W_ACC: usize = 40; // 4 (chunk weight accumulator u128 as 4x u32 limbs)
const COL_VOTES_ACC: usize = 44; // 4 (running Layer-0 vote digest chain)
const COL_XMSS_IDX: usize = 48; // 1
const COL_MEM_IDX: usize = 49; // 1
const COL_POS_SHIFT: usize = 50; // 1
const COL_ACTIVE: usize = 51; // 1
const COL_D_ACC: usize = 52; // 1
const COL_HALF_ACC: usize = 53; // 1
const COL_HI_SAVED: usize = 54; // 1
const COL_CSUM_ACC: usize = 55; // 1
const COL_AUX_BIT: usize = 56; // 1
const COL_AUX_INV: usize = 57; // 1
const COL_RC_A: usize = 58; // 1
const COL_RB_A: usize = 59; // 1
const COL_RC_B: usize = 60; // 1
const COL_RB_B: usize = 61; // 1
const TRACE_WIDTH: usize = 62;

// Periodic columns after the 25 RPO round columns (`0..25`):
const P_BASE: usize = 25;
const P_MSG0: usize = P_BASE;
const P_MSG0_GT0: usize = P_BASE + 1;
const P_MSG1: usize = P_BASE + 2;
const P_MSG2: usize = P_BASE + 3;
const P_WOTS_START: usize = P_BASE + 4;
const P_WOTS_CONT: usize = P_BASE + 5;
const P_LATCH_MSG: usize = P_BASE + 6;
const P_ADD_CSUM: usize = P_BASE + 7;
const P_CHAIN_END_NORM: usize = P_BASE + 8;
const P_CHAIN_END_HI: usize = P_BASE + 9;
const P_CHAIN_END_LO: usize = P_BASE + 10;
const P_CHAIN_END_CSUM: usize = P_BASE + 11;
const P_LATCH_PEND: usize = P_BASE + 12;
const P_LEAF_ABSORB0: usize = P_BASE + 13;
const P_LEAF_ABSORB_N: usize = P_BASE + 14;
const P_SAVE_CAP: usize = P_BASE + 15;
const P_XMSS_PATH0: usize = P_BASE + 16;
const P_XMSS_PATH_N: usize = P_BASE + 17;
const P_COMM_LEAF0: usize = P_BASE + 18;
const P_COMM_LEAF1: usize = P_BASE + 19;
const P_COMM_PATH0: usize = P_BASE + 20;
const P_COMM_PATH_N: usize = P_BASE + 21;
const P_COMM_ROOT: usize = P_BASE + 22;
const P_VOTE_DIGEST: usize = P_BASE + 23;
const P_VOTE_CHAIN: usize = P_BASE + 24;
const P_PAD_CHAIN: usize = P_BASE + 25;
const P_LATCH_VOTES: usize = P_BASE + 26;
const P_PARAM_A: usize = P_BASE + 27;
const P_PARAM_B: usize = P_BASE + 28;
const P_CHECK_CARRY: usize = P_BASE + 29;
const P_RC_WIN: usize = P_BASE + 30;
const P_RC_END: usize = P_BASE + 31;
const P_LOAD_WACC_LO: usize = P_BASE + 32;
const P_LOAD_WACC_HI: usize = P_BASE + 33;
const P_LOAD_W_LO: usize = P_BASE + 34;
const P_LOAD_W_HI: usize = P_BASE + 35;
const NUM_SEL: usize = 36;

const NUM_CONSTRAINTS: usize = 78;

// ============================================================================================== //
// Public statement, witness, and proof types                                                     //
// ============================================================================================== //

/// Public statement proven by [`CommitteeQuorumLayer0Air`] for one Layer-0 chunk of verified
/// committee votes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitteeQuorumChunkStatement {
    pub committee_root: [u8; 32],
    pub committee_size: u16,
    pub total_committee_weight: u128,
    pub vote_msg: [u8; 32],
    pub chunk_voter_count: u16,
    pub first_member_index: u16,
    pub last_member_index: u16,
    pub chunk_weight: u128,
    pub chunk_start_digest: Digest,
    pub chunk_end_digest: Digest,
    pub chunk_steps: u16,
    pub chunk_slot_offset: u16,
    pub statement_digest: Digest,
}

impl CommitteeQuorumChunkStatement {
    /// Serializes canonically into [`COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES`] (`204`) bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES] {
        let mut out = [0u8; COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES];
        out[0..32].copy_from_slice(&self.committee_root);
        out[32..34].copy_from_slice(&self.committee_size.to_le_bytes());
        out[34..50].copy_from_slice(&self.total_committee_weight.to_le_bytes());
        out[50..82].copy_from_slice(&self.vote_msg);
        out[82..84].copy_from_slice(&self.chunk_voter_count.to_le_bytes());
        out[84..86].copy_from_slice(&self.first_member_index.to_le_bytes());
        out[86..88].copy_from_slice(&self.last_member_index.to_le_bytes());
        out[88..104].copy_from_slice(&self.chunk_weight.to_le_bytes());
        out[104..136].copy_from_slice(&digest_to_bytes(&self.chunk_start_digest));
        out[136..168].copy_from_slice(&digest_to_bytes(&self.chunk_end_digest));
        out[168..170].copy_from_slice(&self.chunk_steps.to_le_bytes());
        out[170..172].copy_from_slice(&self.chunk_slot_offset.to_le_bytes());
        out[172..204].copy_from_slice(&digest_to_bytes(&self.statement_digest));
        out
    }

    /// Parses a canonical [`COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES`]-byte statement.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES {
            return None;
        }
        let committee_root: [u8; 32] = bytes[0..32].try_into().ok()?;
        let committee_size = u16::from_le_bytes(bytes[32..34].try_into().ok()?);
        let total_committee_weight = u128::from_le_bytes(bytes[34..50].try_into().ok()?);
        let vote_msg: [u8; 32] = bytes[50..82].try_into().ok()?;
        let chunk_voter_count = u16::from_le_bytes(bytes[82..84].try_into().ok()?);
        let first_member_index = u16::from_le_bytes(bytes[84..86].try_into().ok()?);
        let last_member_index = u16::from_le_bytes(bytes[86..88].try_into().ok()?);
        let chunk_weight = u128::from_le_bytes(bytes[88..104].try_into().ok()?);
        let chunk_start_digest = digest_from_bytes(&bytes[104..136].try_into().ok()?)?;
        let chunk_end_digest = digest_from_bytes(&bytes[136..168].try_into().ok()?)?;
        let chunk_steps = u16::from_le_bytes(bytes[168..170].try_into().ok()?);
        let chunk_slot_offset = u16::from_le_bytes(bytes[170..172].try_into().ok()?);
        let statement_digest = digest_from_bytes(&bytes[172..204].try_into().ok()?)?;
        let stmt = Self {
            committee_root,
            committee_size,
            total_committee_weight,
            vote_msg,
            chunk_voter_count,
            first_member_index,
            last_member_index,
            chunk_weight,
            chunk_start_digest,
            chunk_end_digest,
            chunk_steps,
            chunk_slot_offset,
            statement_digest,
        };
        stmt.check_invariants().then_some(stmt)
    }

    #[inline]
    pub(crate) fn check_invariants(&self) -> bool {
        let cs = usize::from(self.committee_size);
        let vc = usize::from(self.chunk_voter_count);
        let steps = usize::from(self.chunk_steps);
        digest_from_bytes(&self.committee_root).is_some()
            && (1..=EPOCH_COMMITTEE_MAX_VALIDATORS).contains(&cs)
            && self.total_committee_weight > 0
            && self.chunk_weight <= self.total_committee_weight
            && (1..=EPOCH_COMMITTEE_MAX_FAN_IN).contains(&vc)
            && steps >= vc
            && steps <= EPOCH_COMMITTEE_MAX_FAN_IN
            && self.first_member_index <= self.last_member_index
            && usize::from(self.last_member_index) < cs
            && (usize::from(self.last_member_index) - usize::from(self.first_member_index)) + 1
                >= vc
    }

    #[inline]
    pub(crate) fn tree_depth(&self) -> usize {
        usize::from(self.committee_size)
            .next_power_of_two()
            .trailing_zeros() as usize
    }
}

/// Self-contained STARK proof for one Layer-0 committee quorum chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeQuorumChunkProof {
    pub statement: CommitteeQuorumChunkStatement,
    pub outer_suite: u8,
    pub proof_bytes: Vec<u8>,
}

impl CommitteeQuorumChunkProof {
    /// Fallibly serializes canonically into bytes, returning `None` if `proof_bytes.len()`
    /// exceeds `u32::MAX`.
    #[must_use]
    pub fn try_to_bytes(&self) -> Option<Vec<u8>> {
        let len = u32::try_from(self.proof_bytes.len()).ok()?;
        let cap = COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES
            .checked_add(1)?
            .checked_add(4)?
            .checked_add(self.proof_bytes.len())?;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.statement.to_bytes());
        out.push(self.outer_suite);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.proof_bytes);
        Some(out)
    }

    /// Serializes canonically into bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let len = u32::try_from(self.proof_bytes.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(
            COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES + 1 + 4 + self.proof_bytes.len(),
        );
        out.extend_from_slice(&self.statement.to_bytes());
        out.push(self.outer_suite);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.proof_bytes);
        out
    }

    /// Parses a canonical [`CommitteeQuorumChunkProof`], enforcing bounds and no trailing bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        const HDR: usize = COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES + 1 + 4;
        if bytes.len() < HDR {
            return None;
        }
        let statement = CommitteeQuorumChunkStatement::from_bytes(
            &bytes[..COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES],
        )?;
        let outer_suite = bytes[COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES];
        if outer_suite != PROOF_SUITE_GOLDILOCKS_SHA256_V1
            && outer_suite != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        {
            return None;
        }
        let len = u32::from_le_bytes(
            bytes[COMMITTEE_QUORUM_CHUNK_STATEMENT_BYTES + 1..HDR]
                .try_into()
                .ok()?,
        ) as usize;
        if len > MAX_PROOF_BYTES || bytes.len() != HDR.checked_add(len)? {
            return None;
        }
        Some(Self {
            statement,
            outer_suite,
            proof_bytes: bytes[HDR..].to_vec(),
        })
    }
}

/// Witness for a single participating committee member inside [`CommitteeQuorumLayer0Air`].
#[derive(Clone, Debug)]
pub struct CommitteeVoterWitness {
    pub member_index: u16,
    pub member: CommitteeMember,
    pub signature: crate::rpo_xmss::RpoXmssSignature,
    pub committee_auth_path: Vec<Digest>,
}

/// Computes the canonical Layer-0 in-circuit committee member leaf digest:
/// `RPO(member_index || pk[0..4] || weight_u32[0..4]; DOMAIN_EPOCH_COMMITTEE_MEMBER)`.
#[must_use]
pub fn compute_committee_member_leaf(
    member_index: u16,
    member: &CommitteeMember,
) -> Option<Digest> {
    let pk = rpo_xmss::limbs_to_digest(&member.public_key.0)?;
    let w = u128_to_u32_fps(member.weight);
    let elems = [
        Fp::new(u64::from(member_index)),
        pk[0],
        pk[1],
        pk[2],
        pk[3],
        w[0],
        w[1],
        w[2],
        w[3],
    ];
    Some(rpo::hash_elements_in_domain(
        &elems,
        Fp::new(DOMAIN_EPOCH_COMMITTEE_MEMBER),
    ))
}

/// Computes the canonical in-circuit Layer-0 attestation digest binding an authenticated
/// committee member leaf and authenticated `RpoXmss` WOTS+ leaf digest.
#[must_use]
pub fn compute_layer0_vote_attestation_digest(
    member_leaf: &Digest,
    xmss_leaf_hash: &Digest,
) -> Digest {
    rpo::merge_in_domain(
        member_leaf,
        xmss_leaf_hash,
        Fp::new(DOMAIN_EPOCH_COMMITTEE_VOTE),
    )
}

/// Builds committee Merkle inclusion paths for all members in `committee`.
pub(crate) fn committee_merkle_path(
    committee: &[CommitteeMember],
    index: usize,
) -> Option<Vec<Digest>> {
    if committee.is_empty() || index >= committee.len() {
        return None;
    }
    let mut leaves = Vec::with_capacity(committee.len().next_power_of_two());
    for (i, m) in committee.iter().enumerate() {
        leaves.push(compute_committee_member_leaf(i as u16, m)?);
    }
    let pad = rpo::hash_elements_in_domain(&[], Fp::new(DOMAIN_EPOCH_COMMITTEE_MEMBER));
    let target = leaves.len().next_power_of_two();
    leaves.resize(target, pad);
    let depth = target.trailing_zeros() as usize;
    let mut path = Vec::with_capacity(depth);
    let mut idx = index;
    while leaves.len() > 1 {
        path.push(leaves[idx ^ 1]);
        let mut next = Vec::with_capacity(leaves.len() / 2);
        for pair in leaves.as_chunks::<2>().0 {
            next.push(rpo::merge_in_domain(
                &pair[0],
                &pair[1],
                Fp::new(DOMAIN_EPOCH_COMMITTEE_NODE),
            ));
        }
        leaves = next;
        idx >>= 1;
    }
    Some(path)
}

// ============================================================================================== //
// Schedule & AIR definition                                                                      //
// ============================================================================================== //

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Dummy,
    Msg0(usize),
    Msg1(usize),
    Msg2(usize),
    WotsStep(usize, usize, usize),
    LeafAbsorb(usize, usize),
    XmssPath(usize, usize),
    CommLeaf0(usize),
    CommLeaf1(usize),
    CommPath(usize, usize),
    CommRoot(usize),
    VoteDigest(usize),
    VoteChain(usize),
    PadChain(usize),
}

fn build_schedule(voter_count: usize, tree_depth: usize, pad_count: usize) -> Vec<Kind> {
    let per_voter = 3 + RPO_WOTS_CHAINS * 15 + 34 + RPO_XMSS_HEIGHT + 2 + tree_depth + 1 + 2;
    let mut sched = Vec::with_capacity(1 + voter_count * per_voter + pad_count + 1);
    sched.push(Kind::Dummy);
    for v in 0..voter_count {
        sched.push(Kind::Msg0(v));
        sched.push(Kind::Msg1(v));
        sched.push(Kind::Msg2(v));
        for c in 0..RPO_WOTS_CHAINS {
            for s in 0..(RPO_WOTS_W as usize - 1) {
                sched.push(Kind::WotsStep(v, c, s));
            }
            if c % 2 == 0 {
                sched.push(Kind::LeafAbsorb(v, c / 2));
            }
        }
        for lvl in 0..RPO_XMSS_HEIGHT {
            sched.push(Kind::XmssPath(v, lvl));
        }
        sched.push(Kind::CommLeaf0(v));
        sched.push(Kind::CommLeaf1(v));
        for lvl in 0..tree_depth {
            sched.push(Kind::CommPath(v, lvl));
        }
        sched.push(Kind::CommRoot(v));
        sched.push(Kind::VoteDigest(v));
        sched.push(Kind::VoteChain(v));
    }
    for p in 0..pad_count {
        sched.push(Kind::PadChain(p));
    }
    // Trailing dummy cycle lets the last VoteChain/PadChain latch into VOTES_ACC cleanly.
    sched.push(Kind::Dummy);
    sched
}

/// Real in-circuit STARK AIR verifying a chunk of committee `RpoXmss` votes, committee Merkle
/// inclusion, strict `member_index` monotonicity, exact `u128` weight summation, and Layer-0
/// vote-chain commitment binding.
pub struct CommitteeQuorumLayer0Air {
    pub statement: CommitteeQuorumChunkStatement,
    committee_root_digest: Digest,
    comm_meta_digest: Digest,
    vote_msg_fps: [Fp; 8],
    tree_depth: usize,
    sched: Vec<Kind>,
}

impl CommitteeQuorumLayer0Air {
    /// Constructs a [`CommitteeQuorumLayer0Air`] if `statement` satisfies all invariants.
    #[must_use]
    pub fn new(statement: CommitteeQuorumChunkStatement) -> Option<Self> {
        if !statement.check_invariants() {
            return None;
        }
        let committee_root_digest = digest_from_bytes(&statement.committee_root)?;
        let comm_meta_digest = compute_committee_meta_digest(
            usize::from(statement.committee_size),
            statement.total_committee_weight,
        );
        let vote_msg_fps = bytes32_to_u32_fps(&statement.vote_msg);
        let tree_depth = statement.tree_depth();
        let pad_count =
            usize::from(statement.chunk_steps) - usize::from(statement.chunk_voter_count);
        let sched = build_schedule(
            usize::from(statement.chunk_voter_count),
            tree_depth,
            pad_count,
        );
        Some(Self {
            statement,
            committee_root_digest,
            comm_meta_digest,
            vote_msg_fps,
            tree_depth,
            sched,
        })
    }

    fn rows(&self) -> usize {
        CYCLE * self.sched.len()
    }

    /// Builds the execution trace for `voters` (which must be sorted in strictly ascending
    /// `member_index` order and satisfy every committee & `RpoXmss` constraint).
    pub fn build_trace(
        &self,
        voters: &[CommitteeVoterWitness],
    ) -> Result<Vec<Vec<Fp>>, StarkError> {
        let vc = usize::from(self.statement.chunk_voter_count);
        if voters.len() != vc {
            return Err(StarkError::InvalidTrace(
                "layer-0 voter witness count mismatch",
            ));
        }
        if voters[0].member_index != self.statement.first_member_index
            || voters[vc - 1].member_index != self.statement.last_member_index
        {
            return Err(StarkError::InvalidTrace(
                "layer-0 first/last member_index mismatch",
            ));
        }
        for w in voters.windows(2) {
            if w[0].member_index >= w[1].member_index {
                return Err(StarkError::InvalidTrace(
                    "layer-0 voter member_index must be strictly ascending",
                ));
            }
        }

        // Precompute per-voter unpacked witness data and verify off-circuit first.
        struct UnpackedVoter {
            member_index: u16,
            pub_seed: Digest,
            pk: Digest,
            xmss_idx: u16,
            weight_limbs: [Fp; 4],
            wots_starts: Vec<Digest>,
            digits: [u32; RPO_WOTS_CHAINS],
            xmss_auth: [Digest; RPO_XMSS_HEIGHT],
            comm_auth: Vec<Digest>,
        }

        let mut unpacked = Vec::with_capacity(vc);
        let mut total_weight = 0u128;
        for vw in voters {
            if usize::from(vw.member_index) >= usize::from(self.statement.committee_size) {
                return Err(StarkError::InvalidTrace("voter member_index out of bounds"));
            }
            if vw.committee_auth_path.len() != self.tree_depth {
                return Err(StarkError::InvalidTrace(
                    "committee auth path depth mismatch",
                ));
            }
            let pk = rpo_xmss::limbs_to_digest(&vw.member.public_key.0)
                .ok_or(StarkError::InvalidTrace("non-canonical committee pk limb"))?;
            let pub_seed = rpo_xmss::limbs_to_digest(&vw.signature.pub_seed)
                .ok_or(StarkError::InvalidTrace("non-canonical pub_seed limb"))?;
            if usize::from(vw.signature.leaf_index) >= rpo_xmss::RPO_XMSS_MAX_LEAVES {
                return Err(StarkError::InvalidTrace("xmss leaf_index out of range"));
            }
            let mut wots_starts = Vec::with_capacity(RPO_WOTS_CHAINS);
            for chain in vw.signature.wots.iter() {
                wots_starts.push(
                    rpo_xmss::limbs_to_digest(chain)
                        .ok_or(StarkError::InvalidTrace("non-canonical wots limb"))?,
                );
            }
            let mut xmss_auth = [[Fp::ZERO; 4]; RPO_XMSS_HEIGHT];
            for (dst, src) in xmss_auth.iter_mut().zip(&vw.signature.auth_path) {
                *dst = rpo_xmss::limbs_to_digest(src)
                    .ok_or(StarkError::InvalidTrace("non-canonical xmss auth limb"))?;
            }
            let msg_digest = rpo_xmss::hash_message(
                &pub_seed,
                &pk,
                u32::from(vw.signature.leaf_index),
                &self.statement.vote_msg,
            );
            let digits = rpo_xmss::message_digits(&msg_digest);
            total_weight = total_weight
                .checked_add(vw.member.weight)
                .ok_or(StarkError::InvalidTrace("chunk weight overflow"))?;
            unpacked.push(UnpackedVoter {
                member_index: vw.member_index,
                pub_seed,
                pk,
                xmss_idx: vw.signature.leaf_index,
                weight_limbs: u128_to_u32_fps(vw.member.weight),
                wots_starts,
                digits,
                xmss_auth,
                comm_auth: vw.committee_auth_path.clone(),
            });
        }
        if total_weight != self.statement.chunk_weight {
            return Err(StarkError::ConstraintsNotSatisfied);
        }

        let rows = self.rows();
        let mut t = vec![vec![Fp::ZERO; rows]; TRACE_WIDTH];

        // Running register state across cycles.
        let mut pub_seed = [Fp::ZERO; 4];
        let mut pk = [Fp::ZERO; 4];
        let mut msg = [Fp::ZERO; 4];
        let mut cur_wots = [Fp::ZERO; 4];
        let mut pend = [Fp::ZERO; 4];
        let mut sponge_cap = [Fp::ZERO; 4];
        let mut weight = [Fp::ZERO; 4];
        let mut w_acc = [Fp::ZERO; 4];
        let mut votes_acc = self.statement.chunk_start_digest;
        let mut xmss_idx = Fp::ZERO;
        let mut mem_idx = Fp::ZERO;
        let mut pos_shift = Fp::ZERO;
        let mut active = Fp::ZERO;
        let mut d_acc = Fp::ZERO;
        let mut half_acc = Fp::ZERO;
        let mut hi_saved = Fp::ZERO;
        let mut csum_acc = Fp::ZERO;

        let mut prev_rpo = [Fp::ZERO; STATE_WIDTH];

        // Track where each voter's Msg0 starts so we can populate RC_A/RB_A/RC_B/RB_B afterward.
        struct VoterRcPlan {
            start_row: usize,
            rem_max: u64,
            delta_prev: u64,
            w_acc: [u64; 4],
            weight: [u64; 4],
        }
        let mut voter_rc_plans: Vec<VoterRcPlan> = Vec::with_capacity(vc);

        for (c_idx, &kind) in self.sched.iter().enumerate() {
            let start_row = CYCLE * c_idx;
            let prev_kind = if c_idx > 0 {
                Some(self.sched[c_idx - 1])
            } else {
                None
            };

            // 1. Handle end-of-previous-cycle latches before setting up current cycle.
            if let Some(pk_kind) = prev_kind {
                match pk_kind {
                    Kind::Msg2(_) => {
                        msg = rpo::digest_of(&prev_rpo);
                        pend = pub_seed;
                    }
                    Kind::WotsStep(_, chain, step) => {
                        if chain < RPO_WOTS_LEN1 {
                            csum_acc += active;
                        }
                        if step < (RPO_WOTS_W as usize - 2) {
                            // Transition to next step in same chain (handled below in WotsStep).
                        } else {
                            // Chain finished! Compute final endpoint & nibble.
                            let ep = if active == Fp::ONE {
                                rpo::digest_of(&prev_rpo)
                            } else {
                                cur_wots
                            };
                            let d_c = d_acc + (Fp::ONE - active);
                            let half_next = half_acc * Fp::new(16) + d_c;
                            if chain % 16 == 7 && chain < RPO_WOTS_LEN1 {
                                hi_saved = half_next;
                                half_acc = Fp::ZERO;
                            } else if chain % 16 == 15 && chain < RPO_WOTS_LEN1 {
                                // Shift MSG left by 1 limb.
                                msg = [msg[1], msg[2], msg[3], Fp::ZERO];
                                half_acc = Fp::ZERO;
                            } else if chain == RPO_WOTS_CHAINS - 1 {
                                half_acc = Fp::ZERO;
                            } else {
                                half_acc = half_next;
                            }
                            if chain % 2 == 1 {
                                pend = ep;
                            }
                        }
                    }
                    Kind::LeafAbsorb(_, k) => {
                        if k < 33 {
                            sponge_cap.copy_from_slice(&prev_rpo[CAPACITY_START..STATE_WIDTH]);
                        } else {
                            sponge_cap = rpo::digest_of(&prev_rpo);
                        }
                    }
                    Kind::CommLeaf1(_) => {
                        pend = rpo::digest_of(&prev_rpo);
                    }
                    Kind::VoteChain(_) | Kind::PadChain(_) => {
                        votes_acc = rpo::digest_of(&prev_rpo);
                    }
                    _ => {}
                }
            }

            // 2. Setup current cycle RPO state & registers.
            let mut rpo_state = [Fp::ZERO; STATE_WIDTH];
            let mut row0_aux_bit = Fp::ZERO;

            match kind {
                Kind::Dummy => {}
                Kind::Msg0(v) => {
                    let uv = &unpacked[v];
                    let prev_m_idx = mem_idx.value();
                    pub_seed = uv.pub_seed;
                    pk = uv.pk;
                    xmss_idx = Fp::new(u64::from(uv.xmss_idx));
                    mem_idx = Fp::new(u64::from(uv.member_index));
                    weight = uv.weight_limbs;
                    half_acc = Fp::ZERO;
                    csum_acc = Fp::ZERO;

                    // Compute exact u128 limb addition with binary carries stored in cur_wots[0..3].
                    let mut carries = [Fp::ZERO; 4];
                    let mut carry_in = 0u64;
                    let mut new_w_acc = [Fp::ZERO; 4];
                    for j in 0..4 {
                        let sum = w_acc[j].value() + weight[j].value() + carry_in;
                        let lo = sum & 0xffff_ffff;
                        let cy = sum >> 32;
                        new_w_acc[j] = Fp::new(lo);
                        if j < 3 {
                            carries[j] = Fp::new(cy);
                            carry_in = cy;
                        } else if cy != 0 {
                            return Err(StarkError::InvalidTrace("u128 chunk weight overflow"));
                        }
                    }
                    w_acc = new_w_acc;
                    cur_wots = carries;

                    let rem_max =
                        u64::from(self.statement.committee_size - 1) - u64::from(uv.member_index);
                    let delta_prev = if v == 0 {
                        0
                    } else {
                        u64::from(uv.member_index) - prev_m_idx - 1
                    };
                    voter_rc_plans.push(VoterRcPlan {
                        start_row,
                        rem_max,
                        delta_prev,
                        w_acc: w_acc.map(Fp::value),
                        weight: weight.map(Fp::value),
                    });

                    rpo_state[0..4].copy_from_slice(&pub_seed);
                    rpo_state[4..8].copy_from_slice(&pk);
                    rpo_state[CAPACITY_START] = Fp::new(2);
                    rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_MSG);
                    rpo_state[CAPACITY_START + 2] = Fp::ONE;
                }
                Kind::Msg1(_) => {
                    rpo_state[0] = xmss_idx;
                    rpo_state[1] = Fp::new(32);
                    rpo_state[2..8].copy_from_slice(&self.vote_msg_fps[0..6]);
                    rpo_state[CAPACITY_START..STATE_WIDTH]
                        .copy_from_slice(&prev_rpo[CAPACITY_START..STATE_WIDTH]);
                }
                Kind::Msg2(_) => {
                    rpo_state[0] = self.vote_msg_fps[6];
                    rpo_state[1] = self.vote_msg_fps[7];
                    rpo_state[CAPACITY_START..STATE_WIDTH]
                        .copy_from_slice(&prev_rpo[CAPACITY_START..STATE_WIDTH]);
                }
                Kind::WotsStep(v, chain, step) => {
                    let uv = &unpacked[v];
                    let d = uv.digits[chain] as usize;
                    if step == 0 {
                        cur_wots = uv.wots_starts[chain];
                        d_acc = Fp::ZERO;
                    } else {
                        if active == Fp::ONE {
                            cur_wots = rpo::digest_of(&prev_rpo);
                        }
                        d_acc += Fp::ONE - active;
                    }
                    active = if step >= d { Fp::ONE } else { Fp::ZERO };
                    rpo_state[0..4].copy_from_slice(&cur_wots);
                    rpo_state[4] = pub_seed[0];
                    rpo_state[5] = pub_seed[1];
                    rpo_state[6] = Fp::new((u64::from(uv.xmss_idx) << 16) | (chain as u64));
                    rpo_state[7] = Fp::new(step as u64);
                    rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_CHAIN);
                }
                Kind::LeafAbsorb(_, k) => {
                    let ep = if active == Fp::ONE {
                        rpo::digest_of(&prev_rpo)
                    } else {
                        cur_wots
                    };
                    rpo_state[0..4].copy_from_slice(&pend);
                    rpo_state[4..8].copy_from_slice(&ep);
                    if k == 0 {
                        rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_LEAF) + xmss_idx;
                        rpo_state[CAPACITY_START + 2] = Fp::ONE;
                    } else {
                        rpo_state[CAPACITY_START..STATE_WIDTH].copy_from_slice(&sponge_cap);
                    }
                }
                Kind::XmssPath(v, lvl) => {
                    let uv = &unpacked[v];
                    let node = rpo::digest_of(&prev_rpo);
                    let cur_pos = if lvl == 0 {
                        xmss_idx.value()
                    } else {
                        pos_shift.value()
                    };
                    let bit = cur_pos & 1;
                    let parent = cur_pos >> 1;
                    pos_shift = Fp::new(parent);
                    row0_aux_bit = Fp::new(bit);
                    let sib = uv.xmss_auth[lvl];
                    if bit == 0 {
                        rpo_state[0..4].copy_from_slice(&node);
                        rpo_state[4..8].copy_from_slice(&sib);
                    } else {
                        rpo_state[0..4].copy_from_slice(&sib);
                        rpo_state[4..8].copy_from_slice(&node);
                    }
                    rpo_state[CAPACITY_START + 1] =
                        Fp::new(DOMAIN_NODE + (((lvl + 1) as u64) << 12) + parent);
                }
                Kind::CommLeaf0(_) => {
                    rpo_state[0] = mem_idx;
                    rpo_state[1..5].copy_from_slice(&pk);
                    rpo_state[5..8].copy_from_slice(&weight[0..3]);
                    rpo_state[CAPACITY_START] = Fp::ONE;
                    rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_EPOCH_COMMITTEE_MEMBER);
                    rpo_state[CAPACITY_START + 2] = Fp::ONE;
                }
                Kind::CommLeaf1(_) => {
                    rpo_state[0] = weight[3];
                    rpo_state[CAPACITY_START..STATE_WIDTH]
                        .copy_from_slice(&prev_rpo[CAPACITY_START..STATE_WIDTH]);
                }
                Kind::CommPath(v, lvl) => {
                    let uv = &unpacked[v];
                    let node = rpo::digest_of(&prev_rpo);
                    let cur_pos = if lvl == 0 {
                        mem_idx.value()
                    } else {
                        pos_shift.value()
                    };
                    let bit = cur_pos & 1;
                    let parent = cur_pos >> 1;
                    pos_shift = Fp::new(parent);
                    row0_aux_bit = Fp::new(bit);
                    let sib = uv.comm_auth[lvl];
                    if bit == 0 {
                        rpo_state[0..4].copy_from_slice(&node);
                        rpo_state[4..8].copy_from_slice(&sib);
                    } else {
                        rpo_state[0..4].copy_from_slice(&sib);
                        rpo_state[4..8].copy_from_slice(&node);
                    }
                    rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_EPOCH_COMMITTEE_NODE);
                }
                Kind::CommRoot(_) => {
                    let tree_root = rpo::digest_of(&prev_rpo);
                    rpo_state[0..4].copy_from_slice(&tree_root);
                    rpo_state[4..8].copy_from_slice(&self.comm_meta_digest);
                    rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_EPOCH_COMMITTEE_ROOT);
                }
                Kind::VoteDigest(_) => {
                    rpo_state[0..4].copy_from_slice(&pend);
                    rpo_state[4..8].copy_from_slice(&sponge_cap);
                    rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_EPOCH_COMMITTEE_VOTE);
                }
                Kind::VoteChain(_) => {
                    let vote_dig = rpo::digest_of(&prev_rpo);
                    rpo_state[0..4].copy_from_slice(&votes_acc);
                    rpo_state[4..8].copy_from_slice(&vote_dig);
                    rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_RPO_STARK_STMT);
                }
                Kind::PadChain(p) => {
                    let global_slot = usize::from(self.statement.chunk_slot_offset)
                        + usize::from(self.statement.chunk_voter_count)
                        + p;
                    let pad = epoch_pad_digest(&self.statement.statement_digest, 0, global_slot);
                    rpo_state[0..4].copy_from_slice(&votes_acc);
                    rpo_state[4..8].copy_from_slice(&pad);
                    rpo_state[CAPACITY_START + 1] = Fp::new(DOMAIN_RPO_STARK_STMT);
                }
            }

            // Prepare end-of-cycle canonicality witness when finishing limb low-half (c in {15,31,47,63}).
            let mut end_aux_bit = Fp::ZERO;
            let mut end_aux_inv = Fp::ZERO;
            if let Kind::WotsStep(_, chain, step) = kind
                && step == RPO_WOTS_W as usize - 2
                && chain < RPO_WOTS_LEN1
                && chain % 16 == 15
            {
                if hi_saved == U32_MAX_FP {
                    end_aux_bit = Fp::ONE;
                    end_aux_inv = Fp::ZERO;
                } else {
                    end_aux_bit = Fp::ZERO;
                    end_aux_inv = (U32_MAX_FP - hi_saved).inverse();
                }
            }

            // 3. Emit 8 rows of this cycle.
            for r in 0..CYCLE {
                let row = start_row + r;
                for j in 0..STATE_WIDTH {
                    t[COL_RPO + j][row] = rpo_state[j];
                }
                for j in 0..4 {
                    t[COL_PUB_SEED + j][row] = pub_seed[j];
                    t[COL_PK + j][row] = pk[j];
                    t[COL_MSG + j][row] = msg[j];
                    t[COL_CUR + j][row] = cur_wots[j];
                    t[COL_PEND + j][row] = pend[j];
                    t[COL_SPONGE_CAP + j][row] = sponge_cap[j];
                    t[COL_WEIGHT + j][row] = weight[j];
                    t[COL_W_ACC + j][row] = w_acc[j];
                    t[COL_VOTES_ACC + j][row] = votes_acc[j];
                }
                t[COL_XMSS_IDX][row] = xmss_idx;
                t[COL_MEM_IDX][row] = mem_idx;
                t[COL_POS_SHIFT][row] = pos_shift;
                t[COL_ACTIVE][row] = active;
                t[COL_D_ACC][row] = d_acc;
                t[COL_HALF_ACC][row] = half_acc;
                t[COL_HI_SAVED][row] = hi_saved;
                t[COL_CSUM_ACC][row] = csum_acc;
                t[COL_AUX_BIT][row] = if r == 0 {
                    row0_aux_bit
                } else if r == CYCLE - 1 {
                    end_aux_bit
                } else {
                    Fp::ZERO
                };
                t[COL_AUX_INV][row] = if r == CYCLE - 1 {
                    end_aux_inv
                } else {
                    Fp::ZERO
                };
                if r < NUM_ROUNDS {
                    rpo::apply_round(&mut rpo_state, r);
                }
            }
            prev_rpo = rpo_state;
        }

        // Verify final computed votes_acc matches statement.
        if votes_acc != self.statement.chunk_end_digest {
            return Err(StarkError::ConstraintsNotSatisfied);
        }

        // Populate RC_A/RB_A/RC_B/RB_B for every voter's 16-bit + 4x32-bit range checks.
        let fill_rc = |t: &mut [Vec<Fp>],
                       col_rc: usize,
                       col_rb: usize,
                       start: usize,
                       bits: usize,
                       mut val: u64| {
            for k in 0..bits {
                t[col_rc][start + k] = Fp::new(val);
                t[col_rb][start + k] = Fp::new(val & 1);
                val >>= 1;
            }
            t[col_rc][start + bits] = Fp::new(val);
            debug_assert_eq!(val, 0);
        };
        for plan in voter_rc_plans {
            let start = plan.start_row;
            fill_rc(&mut t, COL_RC_A, COL_RB_A, start, 16, plan.rem_max);
            fill_rc(&mut t, COL_RC_B, COL_RB_B, start, 16, plan.delta_prev);
            fill_rc(&mut t, COL_RC_A, COL_RB_A, start + 17, 32, plan.w_acc[0]);
            fill_rc(&mut t, COL_RC_B, COL_RB_B, start + 17, 32, plan.w_acc[1]);
            fill_rc(&mut t, COL_RC_A, COL_RB_A, start + 50, 32, plan.w_acc[2]);
            fill_rc(&mut t, COL_RC_B, COL_RB_B, start + 50, 32, plan.w_acc[3]);
            fill_rc(&mut t, COL_RC_A, COL_RB_A, start + 83, 32, plan.weight[0]);
            fill_rc(&mut t, COL_RC_B, COL_RB_B, start + 83, 32, plan.weight[1]);
            fill_rc(&mut t, COL_RC_A, COL_RB_A, start + 116, 32, plan.weight[2]);
            fill_rc(&mut t, COL_RC_B, COL_RB_B, start + 116, 32, plan.weight[3]);
        }

        Ok(t)
    }
}

impl crate::__sealed::Sealed for CommitteeQuorumLayer0Air {}

impl Air for CommitteeQuorumLayer0Air {
    fn id(&self) -> &'static str {
        COMMITTEE_L0_AIR_ID
    }
    fn width(&self) -> usize {
        TRACE_WIDTH
    }
    fn trace_rows(&self) -> usize {
        self.rows()
    }
    fn constraint_degree(&self) -> usize {
        ALPHA as usize + 1
    }
    fn num_constraints(&self) -> usize {
        NUM_CONSTRAINTS
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = rpo_air::round_periodic_columns();
        let len = self.rows().next_power_of_two();
        let mut sel = vec![vec![Fp::ZERO; len]; NUM_SEL];
        let mut set = |p_col: usize, row: usize, val: Fp| sel[p_col - P_BASE][row] = val;

        for (c_idx, &kind) in self.sched.iter().enumerate() {
            let t = CYCLE * c_idx;
            let t_end = t + CYCLE - 1;
            match kind {
                Kind::Dummy => {}
                Kind::Msg0(v) => {
                    set(P_MSG0, t - 1, Fp::ONE);
                    if v > 0 {
                        set(P_MSG0_GT0, t - 1, Fp::ONE);
                    }
                    set(P_CHECK_CARRY, t, Fp::ONE);
                    // Range checks inside voter `v` (148 rows << 8,500 rows per voter):
                    for k in 0..16 {
                        set(P_RC_WIN, t + k, Fp::ONE);
                    }
                    set(P_RC_END, t + 16, Fp::ONE);
                    set(P_LOAD_WACC_LO, t + 16, Fp::ONE);
                    for k in 0..32 {
                        set(P_RC_WIN, t + 17 + k, Fp::ONE);
                    }
                    set(P_RC_END, t + 49, Fp::ONE);
                    set(P_LOAD_WACC_HI, t + 49, Fp::ONE);
                    for k in 0..32 {
                        set(P_RC_WIN, t + 50 + k, Fp::ONE);
                    }
                    set(P_RC_END, t + 82, Fp::ONE);
                    set(P_LOAD_W_LO, t + 82, Fp::ONE);
                    for k in 0..32 {
                        set(P_RC_WIN, t + 83 + k, Fp::ONE);
                    }
                    set(P_RC_END, t + 115, Fp::ONE);
                    set(P_LOAD_W_HI, t + 115, Fp::ONE);
                    for k in 0..32 {
                        set(P_RC_WIN, t + 116 + k, Fp::ONE);
                    }
                    set(P_RC_END, t + 148, Fp::ONE);
                }
                Kind::Msg1(_) => set(P_MSG1, t - 1, Fp::ONE),
                Kind::Msg2(_) => {
                    set(P_MSG2, t - 1, Fp::ONE);
                    set(P_LATCH_MSG, t_end, Fp::ONE);
                }
                Kind::WotsStep(_, chain, step) => {
                    if step == 0 {
                        set(P_WOTS_START, t - 1, Fp::ONE);
                    } else {
                        set(P_WOTS_CONT, t - 1, Fp::ONE);
                    }
                    set(P_PARAM_A, t - 1, Fp::new(chain as u64));
                    set(P_PARAM_B, t - 1, Fp::new(step as u64));
                    if chain < RPO_WOTS_LEN1 {
                        set(P_ADD_CSUM, t_end, Fp::ONE);
                    }
                    if step == RPO_WOTS_W as usize - 2 {
                        if chain % 16 == 7 && chain < RPO_WOTS_LEN1 {
                            set(P_CHAIN_END_HI, t_end, Fp::ONE);
                        } else if chain % 16 == 15 && chain < RPO_WOTS_LEN1 {
                            set(P_CHAIN_END_LO, t_end, Fp::ONE);
                        } else if chain == RPO_WOTS_CHAINS - 1 {
                            set(P_CHAIN_END_CSUM, t_end, Fp::ONE);
                        } else {
                            set(P_CHAIN_END_NORM, t_end, Fp::ONE);
                        }
                        if chain % 2 == 1 {
                            set(P_LATCH_PEND, t_end, Fp::ONE);
                        }
                    }
                }
                Kind::LeafAbsorb(_, k) => {
                    if k == 0 {
                        set(P_LEAF_ABSORB0, t - 1, Fp::ONE);
                    } else {
                        set(P_LEAF_ABSORB_N, t - 1, Fp::ONE);
                    }
                    if k < 33 {
                        set(P_SAVE_CAP, t_end, Fp::ONE);
                    }
                }
                Kind::XmssPath(_, lvl) => {
                    if lvl == 0 {
                        set(P_XMSS_PATH0, t - 1, Fp::ONE);
                    } else {
                        set(P_XMSS_PATH_N, t - 1, Fp::ONE);
                    }
                    set(P_PARAM_A, t - 1, Fp::new(((lvl + 1) as u64) << 12));
                }
                Kind::CommLeaf0(_) => set(P_COMM_LEAF0, t - 1, Fp::ONE),
                Kind::CommLeaf1(_) => set(P_COMM_LEAF1, t - 1, Fp::ONE),
                Kind::CommPath(_, lvl) => {
                    if lvl == 0 {
                        set(P_COMM_PATH0, t - 1, Fp::ONE);
                    } else {
                        set(P_COMM_PATH_N, t - 1, Fp::ONE);
                    }
                }
                Kind::CommRoot(_) => set(P_COMM_ROOT, t - 1, Fp::ONE),
                Kind::VoteDigest(_) => set(P_VOTE_DIGEST, t - 1, Fp::ONE),
                Kind::VoteChain(_) => {
                    set(P_VOTE_CHAIN, t - 1, Fp::ONE);
                    set(P_LATCH_VOTES, t_end, Fp::ONE);
                }
                Kind::PadChain(_) => {
                    set(P_PAD_CHAIN, t - 1, Fp::ONE);
                    set(P_LATCH_VOTES, t_end, Fp::ONE);
                }
            }
        }
        cols.extend(sel);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let one = E::ONE;
        let zero = E::ZERO;
        let f = per[0];
        let round = rpo_air::round_constraints(cur, next, &per[1..13], &per[13..25]);

        let p_msg0 = per[P_MSG0];
        let p_msg0_gt0 = per[P_MSG0_GT0];
        let p_msg1 = per[P_MSG1];
        let p_msg2 = per[P_MSG2];
        let p_wots_start = per[P_WOTS_START];
        let p_wots_cont = per[P_WOTS_CONT];
        let p_wots = p_wots_start + p_wots_cont;
        let p_latch_msg = per[P_LATCH_MSG];
        let p_add_csum = per[P_ADD_CSUM];
        let p_ce_norm = per[P_CHAIN_END_NORM];
        let p_ce_hi = per[P_CHAIN_END_HI];
        let p_ce_lo = per[P_CHAIN_END_LO];
        let p_ce_csum = per[P_CHAIN_END_CSUM];
        let p_latch_pend = per[P_LATCH_PEND];
        let p_leaf0 = per[P_LEAF_ABSORB0];
        let p_leaf_n = per[P_LEAF_ABSORB_N];
        let p_save_cap = per[P_SAVE_CAP];
        let p_xmss0 = per[P_XMSS_PATH0];
        let p_xmss_n = per[P_XMSS_PATH_N];
        let p_xmss = p_xmss0 + p_xmss_n;
        let p_cleaf0 = per[P_COMM_LEAF0];
        let p_cleaf1 = per[P_COMM_LEAF1];
        let p_cpath0 = per[P_COMM_PATH0];
        let p_cpath_n = per[P_COMM_PATH_N];
        let p_cpath = p_cpath0 + p_cpath_n;
        let p_croot = per[P_COMM_ROOT];
        let p_vdig = per[P_VOTE_DIGEST];
        let p_vchain = per[P_VOTE_CHAIN];
        let p_pchain = per[P_PAD_CHAIN];
        let p_latch_votes = per[P_LATCH_VOTES];
        let param_a = per[P_PARAM_A];
        let param_b = per[P_PARAM_B];
        let p_check_carry = per[P_CHECK_CARRY];
        let p_rc_win = per[P_RC_WIN];
        let p_rc_end = per[P_RC_END];
        let p_load_wacc_lo = per[P_LOAD_WACC_LO];
        let p_load_wacc_hi = per[P_LOAD_WACC_HI];
        let p_load_w_lo = per[P_LOAD_W_LO];
        let p_load_w_hi = per[P_LOAD_W_HI];

        let act = cur[COL_ACTIVE];
        let ep: [E; 4] = [
            act * cur[0] + (one - act) * cur[COL_CUR],
            act * cur[1] + (one - act) * cur[COL_CUR + 1],
            act * cur[2] + (one - act) * cur[COL_CUR + 2],
            act * cur[3] + (one - act) * cur[COL_CUR + 3],
        ];
        let d_c = cur[COL_D_ACC] + (one - act);
        let half_next = cur[COL_HALF_ACC] * E::from(Fp::new(16)) + d_c;
        let b_next = next[COL_AUX_BIT];

        let two = E::from(Fp::new(2));
        let two_pow_32 = E::from(TWO_POW_32);
        let u32_max = E::from(U32_MAX_FP);
        let dom_msg = E::from(Fp::new(DOMAIN_MSG));
        let dom_chain = E::from(Fp::new(DOMAIN_CHAIN));
        let dom_leaf = E::from(Fp::new(DOMAIN_LEAF));
        let dom_node = E::from(Fp::new(DOMAIN_NODE));
        let dom_cmem = E::from(Fp::new(DOMAIN_EPOCH_COMMITTEE_MEMBER));
        let dom_cnode = E::from(Fp::new(DOMAIN_EPOCH_COMMITTEE_NODE));
        let dom_croot = E::from(Fp::new(DOMAIN_EPOCH_COMMITTEE_ROOT));
        let dom_vote = E::from(Fp::new(DOMAIN_EPOCH_COMMITTEE_VOTE));
        let dom_stmt = E::from(Fp::new(DOMAIN_RPO_STARK_STMT));

        // 1. RPO 12 state columns (slots 0..12).
        for j in 0..STATE_WIDTH {
            let n = next[j];
            let m0 = if j < 4 {
                n - next[COL_PUB_SEED + j]
            } else if j < 8 {
                n - next[COL_PK + (j - 4)]
            } else if j == CAPACITY_START {
                n - two
            } else if j == CAPACITY_START + 1 {
                n - dom_msg
            } else if j == CAPACITY_START + 2 {
                n - one
            } else {
                n
            };
            let m1 = if j == 0 {
                n - cur[COL_XMSS_IDX]
            } else if j == 1 {
                n - E::from(Fp::new(32))
            } else if j < 8 {
                n - E::from(self.vote_msg_fps[j - 2])
            } else {
                n - cur[j]
            };
            let m2 = if j < 2 {
                n - E::from(self.vote_msg_fps[6 + j])
            } else if j < 8 {
                n
            } else {
                n - cur[j]
            };
            let ws = if j < 4 {
                n - next[COL_CUR + j]
            } else if j == 4 {
                n - cur[COL_PUB_SEED]
            } else if j == 5 {
                n - cur[COL_PUB_SEED + 1]
            } else if j == 6 {
                n - (cur[COL_XMSS_IDX] * E::from(Fp::new(65_536)) + param_a)
            } else if j == 7 {
                n - param_b
            } else if j == CAPACITY_START + 1 {
                n - dom_chain
            } else {
                n
            };
            let la0 = if j < 4 {
                n - cur[COL_PEND + j]
            } else if j < 8 {
                n - ep[j - 4]
            } else if j == CAPACITY_START + 1 {
                n - (dom_leaf + cur[COL_XMSS_IDX])
            } else if j == CAPACITY_START + 2 {
                n - one
            } else {
                n
            };
            let lan = if j < 4 {
                n - cur[COL_PEND + j]
            } else if j < 8 {
                n - ep[j - 4]
            } else {
                n - cur[COL_SPONGE_CAP + (j - CAPACITY_START)]
            };
            let xp = if j < 4 {
                (one - b_next) * (n - cur[j])
            } else if j < 8 {
                b_next * (n - cur[j - 4])
            } else if j == CAPACITY_START + 1 {
                n - (dom_node + param_a + next[COL_POS_SHIFT])
            } else {
                n
            };
            let cl0 = if j == 0 {
                n - cur[COL_MEM_IDX]
            } else if j < 5 {
                n - cur[COL_PK + (j - 1)]
            } else if j < 8 {
                n - cur[COL_WEIGHT + (j - 5)]
            } else if j == CAPACITY_START {
                n - one
            } else if j == CAPACITY_START + 1 {
                n - dom_cmem
            } else if j == CAPACITY_START + 2 {
                n - one
            } else {
                n
            };
            let cl1 = if j == 0 {
                n - cur[COL_WEIGHT + 3]
            } else if j < 8 {
                n
            } else {
                n - cur[j]
            };
            let cp = if j < 4 {
                (one - b_next) * (n - cur[j])
            } else if j < 8 {
                b_next * (n - cur[j - 4])
            } else if j == CAPACITY_START + 1 {
                n - dom_cnode
            } else {
                n
            };
            let cr = if j < 4 {
                n - cur[j]
            } else if j < 8 {
                n - E::from(self.comm_meta_digest[j - 4])
            } else if j == CAPACITY_START + 1 {
                n - dom_croot
            } else {
                n
            };
            let vd = if j < 4 {
                n - cur[COL_PEND + j]
            } else if j < 8 {
                n - cur[COL_SPONGE_CAP + (j - 4)]
            } else if j == CAPACITY_START + 1 {
                n - dom_vote
            } else {
                n
            };
            let vc = if j < 4 {
                n - cur[COL_VOTES_ACC + j]
            } else if j < 8 {
                n - cur[j - 4]
            } else if j == CAPACITY_START + 1 {
                n - dom_stmt
            } else {
                n
            };
            let pc = if j < 4 {
                n - cur[j]
            } else if j < 8 {
                zero // pinned by boundary constraints
            } else if j == CAPACITY_START + 1 {
                n - dom_stmt
            } else {
                n
            };

            out[j] = f * round[j]
                + p_msg0 * m0
                + p_msg1 * m1
                + p_msg2 * m2
                + p_wots * ws
                + p_leaf0 * la0
                + p_leaf_n * lan
                + p_xmss * xp
                + p_cleaf0 * cl0
                + p_cleaf1 * cl1
                + p_cpath * cp
                + p_croot * cr
                + p_vdig * vd
                + p_vchain * vc
                + p_pchain * pc;
        }

        let mut c = 12;

        // 2. Held-per-voter registers (free at P_MSG0): PUB_SEED(4), PK(4), WEIGHT(4), XMSS_IDX(1), MEM_IDX(1). (14 slots -> c=26)
        let hold_voter = one - p_msg0;
        for j in 0..4 {
            out[c] = hold_voter * (next[COL_PUB_SEED + j] - cur[COL_PUB_SEED + j]);
            c += 1;
        }
        for j in 0..4 {
            out[c] = hold_voter * (next[COL_PK + j] - cur[COL_PK + j]);
            c += 1;
        }
        for j in 0..4 {
            out[c] = hold_voter * (next[COL_WEIGHT + j] - cur[COL_WEIGHT + j]);
            c += 1;
        }
        out[c] = hold_voter * (next[COL_XMSS_IDX] - cur[COL_XMSS_IDX]);
        c += 1;
        out[c] = hold_voter * (next[COL_MEM_IDX] - cur[COL_MEM_IDX]);
        c += 1;

        // 3. MSG[0..4] (4 slots -> c=30)
        let hold_msg = one - p_latch_msg - p_ce_lo;
        for j in 0..4 {
            let shifted = if j < 3 { cur[COL_MSG + j + 1] } else { zero };
            out[c] = p_latch_msg * (next[COL_MSG + j] - cur[j])
                + p_ce_lo * (next[COL_MSG + j] - shifted)
                + hold_msg * (next[COL_MSG + j] - cur[COL_MSG + j]);
            c += 1;
        }

        // 4. CUR[0..4] (4 slots -> c=34)
        let hold_cur = one - p_msg0 - p_wots_start - p_wots_cont;
        for j in 0..4 {
            out[c] = p_wots_cont * (next[COL_CUR + j] - ep[j])
                + hold_cur * (next[COL_CUR + j] - cur[COL_CUR + j]);
            c += 1;
        }

        // 5. PEND[0..4] (4 slots -> c=38)
        let latch_mleaf = if self.tree_depth > 0 {
            p_cpath0
        } else {
            p_croot
        };
        let hold_pend = one - p_latch_msg - p_latch_pend - latch_mleaf;
        for j in 0..4 {
            out[c] = p_latch_msg * (next[COL_PEND + j] - cur[COL_PUB_SEED + j])
                + p_latch_pend * (next[COL_PEND + j] - ep[j])
                + latch_mleaf * (next[COL_PEND + j] - cur[j])
                + hold_pend * (next[COL_PEND + j] - cur[COL_PEND + j]);
            c += 1;
        }

        // 6. SPONGE_CAP[0..4] (4 slots -> c=42)
        let hold_cap = one - p_save_cap - p_xmss0;
        for j in 0..4 {
            out[c] = p_save_cap * (next[COL_SPONGE_CAP + j] - cur[CAPACITY_START + j])
                + p_xmss0 * (next[COL_SPONGE_CAP + j] - cur[j])
                + hold_cap * (next[COL_SPONGE_CAP + j] - cur[COL_SPONGE_CAP + j]);
            c += 1;
        }

        // 7. W_ACC[0..4] with exact u128 carry propagation at P_MSG0 (4 slots -> c=46)
        let cy0 = next[COL_CUR];
        let cy1 = next[COL_CUR + 1];
        let cy2 = next[COL_CUR + 2];
        out[c] = p_msg0 * (next[COL_W_ACC] + cy0 * two_pow_32 - cur[COL_W_ACC] - next[COL_WEIGHT])
            + hold_voter * (next[COL_W_ACC] - cur[COL_W_ACC]);
        c += 1;
        out[c] = p_msg0
            * (next[COL_W_ACC + 1] + cy1 * two_pow_32
                - cur[COL_W_ACC + 1]
                - next[COL_WEIGHT + 1]
                - cy0)
            + hold_voter * (next[COL_W_ACC + 1] - cur[COL_W_ACC + 1]);
        c += 1;
        out[c] = p_msg0
            * (next[COL_W_ACC + 2] + cy2 * two_pow_32
                - cur[COL_W_ACC + 2]
                - next[COL_WEIGHT + 2]
                - cy1)
            + hold_voter * (next[COL_W_ACC + 2] - cur[COL_W_ACC + 2]);
        c += 1;
        out[c] = p_msg0 * (next[COL_W_ACC + 3] - cur[COL_W_ACC + 3] - next[COL_WEIGHT + 3] - cy2)
            + hold_voter * (next[COL_W_ACC + 3] - cur[COL_W_ACC + 3]);
        c += 1;

        // 8. VOTES_ACC[0..4] (4 slots -> c=50)
        let hold_votes = one - p_latch_votes;
        for j in 0..4 {
            out[c] = p_latch_votes * (next[COL_VOTES_ACC + j] - cur[j])
                + hold_votes * (next[COL_VOTES_ACC + j] - cur[COL_VOTES_ACC + j]);
            c += 1;
        }

        // 9. POS_SHIFT (1 slot -> c=51)
        let pos_step = p_xmss_n + p_cpath_n;
        let hold_pos = one - p_xmss0 - p_cpath0 - pos_step;
        out[c] = p_xmss0 * (cur[COL_XMSS_IDX] - two * next[COL_POS_SHIFT] - b_next)
            + p_cpath0 * (cur[COL_MEM_IDX] - two * next[COL_POS_SHIFT] - b_next)
            + pos_step * (cur[COL_POS_SHIFT] - two * next[COL_POS_SHIFT] - b_next)
            + hold_pos * (next[COL_POS_SHIFT] - cur[COL_POS_SHIFT]);
        c += 1;

        // 10. ACTIVE binary, monotonicity, hold (3 slots -> c=54)
        out[c] = act * (act - one);
        c += 1;
        let d_act = next[COL_ACTIVE] - act;
        out[c] = p_wots_cont * d_act * (d_act - one);
        c += 1;
        out[c] = (one - p_wots_start - p_wots_cont) * (next[COL_ACTIVE] - act);
        c += 1;

        // 11. D_ACC, HALF_ACC, HI_SAVED, CSUM_ACC (4 slots -> c=58)
        out[c] = p_wots_start * next[COL_D_ACC]
            + p_wots_cont * (next[COL_D_ACC] - (cur[COL_D_ACC] + one - act))
            + (one - p_wots_start - p_wots_cont) * (next[COL_D_ACC] - cur[COL_D_ACC]);
        c += 1;
        let reset_half = p_msg0 + p_ce_hi + p_ce_lo + p_ce_csum;
        out[c] = reset_half * next[COL_HALF_ACC]
            + p_ce_norm * (next[COL_HALF_ACC] - half_next)
            + (one - reset_half - p_ce_norm) * (next[COL_HALF_ACC] - cur[COL_HALF_ACC]);
        c += 1;
        out[c] = p_ce_hi * (next[COL_HI_SAVED] - half_next)
            + (one - p_ce_hi) * (next[COL_HI_SAVED] - cur[COL_HI_SAVED]);
        c += 1;
        out[c] = p_msg0 * next[COL_CSUM_ACC]
            + p_add_csum * (next[COL_CSUM_ACC] - (cur[COL_CSUM_ACC] + act))
            + (one - p_msg0 - p_add_csum) * (next[COL_CSUM_ACC] - cur[COL_CSUM_ACC]);
        c += 1;

        // 12. AUX_BIT binary + canonicality + checksum + XMSS/Comm terminal checks (11 slots -> c=69)
        let ab = cur[COL_AUX_BIT];
        out[c] = ab * (ab - one);
        c += 1;
        out[c] = p_ce_lo * (cur[COL_HI_SAVED] * two_pow_32 + half_next - cur[COL_MSG]);
        c += 1;
        out[c] = p_ce_lo * ab * (cur[COL_HI_SAVED] - u32_max);
        c += 1;
        out[c] = p_ce_lo * ab * half_next;
        c += 1;
        out[c] = p_ce_lo * (one - ab) * ((u32_max - cur[COL_HI_SAVED]) * cur[COL_AUX_INV] - one);
        c += 1;
        out[c] = p_ce_csum * (half_next - cur[COL_CSUM_ACC]);
        c += 1;
        let pos_zero_sel = if self.tree_depth > 0 {
            p_cleaf0 + p_croot
        } else {
            p_cleaf0
        };
        out[c] = pos_zero_sel * cur[COL_POS_SHIFT];
        c += 1;
        for j in 0..4 {
            out[c] = p_cleaf0 * (cur[j] - cur[COL_PK + j]);
            c += 1;
        }

        // 13. Binary carries check at P_CHECK_CARRY (3 slots -> c=72)
        for j in 0..3 {
            let cy = cur[COL_CUR + j];
            out[c] = p_check_carry * cy * (cy - one);
            c += 1;
        }

        // 14. Range checks RC_A/RB_A and RC_B/RB_B (6 slots -> c=78)
        out[c] = cur[COL_RB_A] * (cur[COL_RB_A] - one);
        c += 1;
        out[c] = cur[COL_RB_B] * (cur[COL_RB_B] - one);
        c += 1;
        out[c] = p_rc_end * cur[COL_RC_A];
        c += 1;
        out[c] = p_rc_end * cur[COL_RC_B];
        c += 1;
        let comm_max = E::from(Fp::new(u64::from(self.statement.committee_size - 1)));
        out[c] = p_rc_win * (cur[COL_RC_A] - cur[COL_RB_A] - two * next[COL_RC_A])
            + p_msg0 * (next[COL_RC_A] - (comm_max - next[COL_MEM_IDX]))
            + p_load_wacc_lo * (next[COL_RC_A] - cur[COL_W_ACC])
            + p_load_wacc_hi * (next[COL_RC_A] - cur[COL_W_ACC + 2])
            + p_load_w_lo * (next[COL_RC_A] - cur[COL_WEIGHT])
            + p_load_w_hi * (next[COL_RC_A] - cur[COL_WEIGHT + 2]);
        c += 1;
        out[c] = p_rc_win * (cur[COL_RC_B] - cur[COL_RB_B] - two * next[COL_RC_B])
            + (p_msg0 - p_msg0_gt0) * next[COL_RC_B]
            + p_msg0_gt0 * (next[COL_RC_B] - (next[COL_MEM_IDX] - cur[COL_MEM_IDX] - one))
            + p_load_wacc_lo * (next[COL_RC_B] - cur[COL_W_ACC + 1])
            + p_load_wacc_hi * (next[COL_RC_B] - cur[COL_W_ACC + 3])
            + p_load_w_lo * (next[COL_RC_B] - cur[COL_WEIGHT + 1])
            + p_load_w_hi * (next[COL_RC_B] - cur[COL_WEIGHT + 3]);
        c += 1;
        debug_assert_eq!(c, NUM_CONSTRAINTS);
    }

    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let mut b = Vec::new();
        let vc = usize::from(self.statement.chunk_voter_count);
        // Row 0 initial accumulators:
        for (j, &start_val) in self.statement.chunk_start_digest.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: COL_VOTES_ACC + j,
                row: 0,
                value: start_val,
            });
            b.push(BoundaryConstraint {
                column: COL_W_ACC + j,
                row: 0,
                value: Fp::ZERO,
            });
        }
        // Per-voter boundary pins: first/last member_index, committee_root, and pad digests:
        for (c_idx, &kind) in self.sched.iter().enumerate() {
            let start = CYCLE * c_idx;
            let end = start + CYCLE - 1;
            match kind {
                Kind::Msg0(v) => {
                    if v == 0 {
                        b.push(BoundaryConstraint {
                            column: COL_MEM_IDX,
                            row: start,
                            value: Fp::new(u64::from(self.statement.first_member_index)),
                        });
                    }
                    if v == vc - 1 {
                        b.push(BoundaryConstraint {
                            column: COL_MEM_IDX,
                            row: start,
                            value: Fp::new(u64::from(self.statement.last_member_index)),
                        });
                    }
                }
                Kind::CommRoot(_) => {
                    for (j, &val) in self.committee_root_digest.iter().enumerate() {
                        b.push(BoundaryConstraint {
                            column: COL_RPO + j,
                            row: end,
                            value: val,
                        });
                    }
                }
                Kind::PadChain(p) => {
                    let global_slot = usize::from(self.statement.chunk_slot_offset)
                        + usize::from(self.statement.chunk_voter_count)
                        + p;
                    let pad = epoch_pad_digest(&self.statement.statement_digest, 0, global_slot);
                    for (j, &val) in pad.iter().enumerate() {
                        b.push(BoundaryConstraint {
                            column: COL_RPO + 4 + j,
                            row: start,
                            value: val,
                        });
                    }
                }
                _ => {}
            }
        }
        // Final row accumulators:
        let last = self.rows() - 1;
        let final_w = u128_to_u32_fps(self.statement.chunk_weight);
        for j in 0..4 {
            b.push(BoundaryConstraint {
                column: COL_VOTES_ACC + j,
                row: last,
                value: self.statement.chunk_end_digest[j],
            });
            b.push(BoundaryConstraint {
                column: COL_W_ACC + j,
                row: last,
                value: final_w[j],
            });
        }
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        self.statement.to_bytes().to_vec()
    }
}

// ============================================================================================== //
// Prover & Verifier entrypoints                                                                  //
// ============================================================================================== //

/// Proves one Layer-0 committee quorum chunk inside [`CommitteeQuorumLayer0Air`] under
/// `outer_suite` (`0x01` SHA-256 or `0x02` SHA3-384).
pub fn prove_committee_quorum_chunk(
    statement: &CommitteeQuorumChunkStatement,
    voters: &[CommitteeVoterWitness],
    outer_params: &StarkParams,
    outer_suite: u8,
    seed: [u8; 32],
) -> Result<CommitteeQuorumChunkProof, StarkError> {
    if outer_suite != PROOF_SUITE_GOLDILOCKS_SHA256_V1
        && outer_suite != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
    {
        return Err(StarkError::InvalidParams(
            "outer_suite must be 0x01 (SHA-256) or 0x02 (SHA3-384)",
        ));
    }
    let air = CommitteeQuorumLayer0Air::new(*statement)
        .ok_or(StarkError::InvalidParams("invalid layer-0 chunk statement"))?;
    let trace = air.build_trace(voters)?;
    let proof_bytes = match outer_suite {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => prove(&air, &trace, outer_params, seed)?.to_bytes(),
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            prove_384(&air, &trace, outer_params, seed)?.to_bytes()
        }
        _ => {
            return Err(StarkError::InvalidParams(
                "outer_suite must be 0x01 (SHA-256) or 0x02 (SHA3-384)",
            ));
        }
    };
    Ok(CommitteeQuorumChunkProof {
        statement: *statement,
        outer_suite,
        proof_bytes,
    })
}

/// Verifies a [`CommitteeQuorumChunkProof`], enforcing [`crate::MIN_VERIFIER_QUERIES`] and
/// [`crate::MIN_VERIFIER_BLOWUP`].
pub fn verify_committee_quorum_chunk(
    proof: &CommitteeQuorumChunkProof,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(outer_params)?;
    verify_committee_quorum_chunk_inner(proof, outer_params, None)
}

/// Suite-pinned companion to [`verify_committee_quorum_chunk`], rejecting any proof whose
/// `outer_suite` does not match `expected_outer_suite`.
pub fn verify_committee_quorum_chunk_with_suite(
    proof: &CommitteeQuorumChunkProof,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    check_security_floor(outer_params)?;
    verify_committee_quorum_chunk_inner(proof, outer_params, Some(expected_outer_suite))
}

pub(crate) fn verify_committee_quorum_chunk_inner(
    proof: &CommitteeQuorumChunkProof,
    outer_params: &StarkParams,
    expected_outer_suite: Option<u8>,
) -> Result<(), VerifyError> {
    if let Some(expected) = expected_outer_suite
        && proof.outer_suite != expected
    {
        return Err(VerifyError::BadStatement);
    }
    if !proof.statement.check_invariants() {
        return Err(VerifyError::BadStatement);
    }
    // Pre-validate outer proof shape and grinding PoW using allocation-free `LayoutDims`
    // BEFORE allocating `CommitteeQuorumLayer0Air`'s schedule or multi-megabyte periodic columns.
    let vc = usize::from(proof.statement.chunk_voter_count);
    let tree_depth = proof.statement.tree_depth();
    let pad_count = usize::from(proof.statement.chunk_steps) - vc;
    let per_voter = 3
        + RPO_WOTS_CHAINS * (RPO_WOTS_W as usize - 1)
        + 34
        + RPO_XMSS_HEIGHT
        + 2
        + tree_depth
        + 1
        + 2;
    let sched_len = 1 + vc * per_voter + pad_count + 1;
    let rows = CYCLE * sched_len;
    let longest_period = rows.next_power_of_two();
    let boundaries_len = 18 + 4 * usize::from(proof.statement.chunk_steps);
    let dims = LayoutDims::compute(
        rows,
        TRACE_WIDTH,
        NUM_CONSTRAINTS,
        ALPHA as usize + 1,
        longest_period,
        outer_params,
    )
    .map_err(|_| VerifyError::BadStatement)?;
    let public_inputs = proof.statement.to_bytes();

    match proof.outer_suite {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
            let sp = StarkProof::from_bytes(&proof.proof_bytes).ok_or(VerifyError::Malformed)?;
            precheck_outer_proof_pow::<MerkleTree, Transcript>(
                COMMITTEE_L0_AIR_ID,
                &public_inputs,
                &dims,
                boundaries_len,
                &sp.as_ref(),
                outer_params,
            )?;
            let air =
                CommitteeQuorumLayer0Air::new(proof.statement).ok_or(VerifyError::BadStatement)?;
            verify_inner::<_, MerkleTree, Transcript>(&air, &sp.as_ref(), outer_params)
        }
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            let sp = StarkProof384::from_bytes(&proof.proof_bytes).ok_or(VerifyError::Malformed)?;
            precheck_outer_proof_pow::<MerkleTree384, Transcript384>(
                COMMITTEE_L0_AIR_ID,
                &public_inputs,
                &dims,
                boundaries_len,
                &sp.as_ref(),
                outer_params,
            )?;
            let air =
                CommitteeQuorumLayer0Air::new(proof.statement).ok_or(VerifyError::BadStatement)?;
            verify_inner::<_, MerkleTree384, Transcript384>(&air, &sp.as_ref(), outer_params)
        }
        _ => Err(VerifyError::BadStatement),
    }
}

/// Builds a [`CommitteeVoterWitness`] and computes the Layer-0 attestation digest for a single
/// verified vote against `committee` and `vote_msg`.
pub(crate) fn build_verified_voter_witness(
    committee: &[CommitteeMember],
    vote: &EpochCommitteeVote,
    vote_msg: &[u8; 32],
) -> Result<(CommitteeVoterWitness, Digest), StarkError> {
    let idx = usize::from(vote.member_index);
    let member = committee.get(idx).ok_or(StarkError::InvalidTrace(
        "vote member_index out of committee bounds",
    ))?;
    let xmss_leaf_hash = member
        .public_key
        .verify_and_leaf_hash(vote_msg, &vote.signature)
        .ok_or(StarkError::ConstraintsNotSatisfied)?;
    let member_leaf = compute_committee_member_leaf(vote.member_index, member).ok_or(
        StarkError::InvalidTrace("non-canonical committee member pk limb"),
    )?;
    let committee_auth_path = committee_merkle_path(committee, idx).ok_or(
        StarkError::InvalidTrace("failed to construct committee auth path"),
    )?;
    let attestation_digest = compute_layer0_vote_attestation_digest(&member_leaf, &xmss_leaf_hash);
    Ok((
        CommitteeVoterWitness {
            member_index: vote.member_index,
            member: *member,
            signature: vote.signature.clone(),
            committee_auth_path,
        },
        attestation_digest,
    ))
}

#[inline]
fn bytes32_to_u32_fps(bytes: &[u8; 32]) -> [Fp; 8] {
    let mut out = [Fp::ZERO; 8];
    for (slot, chunk) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *slot = Fp::new(u64::from(u32::from_le_bytes(*chunk)));
    }
    out
}

#[inline]
fn u128_to_u32_fps(v: u128) -> [Fp; 4] {
    [
        Fp::new((v & 0xffff_ffff) as u64),
        Fp::new(((v >> 32) & 0xffff_ffff) as u64),
        Fp::new(((v >> 64) & 0xffff_ffff) as u64),
        Fp::new((v >> 96) as u64),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recursive::{compute_committee_root, epoch_transition_vote_message};
    use crate::rpo_xmss::RpoXmssKeypair;

    fn assert_air_satisfied<A: Air>(air: &A, trace: &[Vec<Fp>]) {
        let rows = air.trace_rows();
        let w = air.width();
        let periodic = air.periodic_columns();
        let mut cur = vec![Fp::ZERO; w];
        let mut next = vec![Fp::ZERO; w];
        let mut per = vec![Fp::ZERO; periodic.len()];
        let mut out = vec![Fp::ZERO; air.num_constraints()];
        for r in 0..rows - 1 {
            for c in 0..w {
                cur[c] = trace[c][r];
                next[c] = trace[c][r + 1];
            }
            for (p, col) in per.iter_mut().zip(&periodic) {
                *p = col[r % col.len()];
            }
            air.evaluate(&cur, &next, &per, &mut out);
            if let Some((ci, &val)) = out.iter().enumerate().find(|(_, v)| **v != Fp::ZERO) {
                panic!(
                    "CommitteeQuorumLayer0Air transition constraint {ci} failed at row {r} (cycle={}, mod8={}, val={val:?})",
                    r / CYCLE,
                    r % CYCLE
                );
            }
        }
        for b in air.boundaries() {
            assert_eq!(
                trace[b.column][b.row], b.value,
                "CommitteeQuorumLayer0Air boundary failed at row {} col {}",
                b.row, b.column
            );
        }
    }

    #[test]
    fn layer0_air_satisfies_all_constraints_for_single_and_multi_member_committees() {
        for committee_len in [1usize, 5] {
            let mut keypairs: Vec<RpoXmssKeypair> = (0..committee_len)
                .map(|i| RpoXmssKeypair::from_seed([0x21 + i as u8; 32]))
                .collect();
            let committee: Vec<CommitteeMember> = keypairs
                .iter()
                .enumerate()
                .map(|(i, kp)| CommitteeMember {
                    public_key: kp.public_key(),
                    weight: 100u128 + (i as u128) * 77 + (1u128 << 33), // exercises u128 carries!
                })
                .collect();
            let total_committee_weight: u128 = committee.iter().map(|m| m.weight).sum();
            let committee_root = compute_committee_root(&committee);
            let vote_msg = epoch_transition_vote_message(
                10,
                11,
                &[0xaa; 32],
                &[0xbb; 32],
                &committee_root,
                total_committee_weight,
            );
            let indices: Vec<usize> = if committee_len == 1 {
                vec![0]
            } else {
                vec![0, 2, 4]
            };
            let start = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
            let stmt_dig = [Fp::new(9), Fp::new(8), Fp::new(7), Fp::new(6)];
            let mut acc = start;
            let mut witnesses = Vec::new();
            let mut chunk_weight = 0u128;
            for &idx in &indices {
                let sig = keypairs[idx].sign_for_slot(3, 1, &vote_msg).unwrap();
                let vote = EpochCommitteeVote {
                    member_index: idx as u16,
                    signature: sig,
                };
                let (w, dig) = build_verified_voter_witness(&committee, &vote, &vote_msg).unwrap();
                acc = rpo::merge_in_domain(&acc, &dig, Fp::new(DOMAIN_RPO_STARK_STMT));
                chunk_weight += committee[idx].weight;
                witnesses.push(w);
            }
            let chunk_steps = (indices.len() + 1) as u16;
            let pad = epoch_pad_digest(&stmt_dig, 0, indices.len());
            acc = rpo::merge_in_domain(&acc, &pad, Fp::new(DOMAIN_RPO_STARK_STMT));

            let stmt = CommitteeQuorumChunkStatement {
                committee_root,
                committee_size: committee_len as u16,
                total_committee_weight,
                vote_msg,
                chunk_voter_count: indices.len() as u16,
                first_member_index: indices[0] as u16,
                last_member_index: *indices.last().unwrap() as u16,
                chunk_weight,
                chunk_start_digest: start,
                chunk_end_digest: acc,
                chunk_steps,
                chunk_slot_offset: 0,
                statement_digest: stmt_dig,
            };
            let air = CommitteeQuorumLayer0Air::new(stmt).unwrap();
            let trace = air.build_trace(&witnesses).unwrap();
            assert_air_satisfied(&air, &trace);

            // Statement wire roundtrip:
            let bytes = stmt.to_bytes();
            assert_eq!(
                CommitteeQuorumChunkStatement::from_bytes(&bytes),
                Some(stmt)
            );

            // Prove & verify with toy params for fast sanity check:
            let toy = StarkParams {
                blowup: 16,
                queries: 2,
                grinding_bits: 0,
                fri_arity: 8,
                remainder_degree: 16,
            };
            let proof = prove_committee_quorum_chunk(
                &stmt,
                &witnesses,
                &toy,
                PROOF_SUITE_GOLDILOCKS_SHA256_V1,
                [0x55; 32],
            )
            .unwrap();
            assert_eq!(
                verify_committee_quorum_chunk_inner(&proof, &toy, None),
                Ok(())
            );
            assert_eq!(
                verify_committee_quorum_chunk_inner(
                    &proof,
                    &toy,
                    Some(PROOF_SUITE_GOLDILOCKS_SHA256_V1),
                ),
                Ok(())
            );
            assert_eq!(
                verify_committee_quorum_chunk_inner(
                    &proof,
                    &toy,
                    Some(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1),
                ),
                Err(VerifyError::BadStatement)
            );
            // Tampering vote_msg, committee_root, or chunk_weight MUST fail verification!
            let mut bad_msg = proof.clone();
            bad_msg.statement.vote_msg[0] ^= 1;
            assert!(verify_committee_quorum_chunk_inner(&bad_msg, &toy, None).is_err());

            let mut bad_weight = proof.clone();
            bad_weight.statement.chunk_weight += 1;
            assert!(verify_committee_quorum_chunk_inner(&bad_weight, &toy, None).is_err());

            // Tampering total_committee_weight MUST fail in-circuit CommRoot constraint!
            let mut bad_total = proof.clone();
            bad_total.statement.total_committee_weight += 1;
            assert!(verify_committee_quorum_chunk_inner(&bad_total, &toy, None).is_err());
        }
    }

    #[test]
    fn committee_l0_precheck_pow_rejects_before_allocating_air_and_matches_exact_dims() {
        use crate::field::Fp3;
        use crate::proof::Opening384;

        // Verify allocation-free dimension formulas match `CommitteeQuorumLayer0Air` identically
        // across single-voter, multi-voter, padded, and unpadded chunks:
        for (committee_size, vc, steps) in [(1u16, 1u16, 1u16), (5, 1, 2), (16, 4, 4), (64, 3, 8)] {
            let stmt = CommitteeQuorumChunkStatement {
                committee_root: digest_to_bytes(&[Fp::new(1); 4]),
                committee_size,
                total_committee_weight: 1_000,
                vote_msg: [0x11; 32],
                chunk_voter_count: vc,
                first_member_index: 0,
                last_member_index: vc - 1,
                chunk_weight: 100,
                chunk_start_digest: [Fp::new(2); 4],
                chunk_end_digest: [Fp::new(3); 4],
                chunk_steps: steps,
                chunk_slot_offset: 0,
                statement_digest: [Fp::new(4); 4],
            };
            let air = CommitteeQuorumLayer0Air::new(stmt).unwrap();
            let tree_depth = stmt.tree_depth();
            let pad_count = usize::from(steps) - usize::from(vc);
            let per_voter = 3
                + RPO_WOTS_CHAINS * (RPO_WOTS_W as usize - 1)
                + 34
                + RPO_XMSS_HEIGHT
                + 2
                + tree_depth
                + 1
                + 2;
            let expected_sched_len = 1 + usize::from(vc) * per_voter + pad_count + 1;
            assert_eq!(air.sched.len(), expected_sched_len);
            assert_eq!(air.trace_rows(), CYCLE * expected_sched_len);
            assert_eq!(air.boundaries().len(), 18 + 4 * usize::from(steps));
        }

        // Hostile max-fan-in chunk with bogus PoW MUST fail immediately in `precheck_outer_proof_pow`
        // with `VerifyError::ProofOfWork` (zero multi-hundred-MiB periodic column allocation):
        let params = StarkParams::DEFAULT;
        let max_vc = EPOCH_COMMITTEE_MAX_FAN_IN as u16;
        let stmt = CommitteeQuorumChunkStatement {
            committee_root: digest_to_bytes(&[Fp::new(1); 4]),
            committee_size: EPOCH_COMMITTEE_MAX_VALIDATORS as u16,
            total_committee_weight: 10_000,
            vote_msg: [0x22; 32],
            chunk_voter_count: max_vc,
            first_member_index: 0,
            last_member_index: max_vc - 1,
            chunk_weight: 1000,
            chunk_start_digest: [Fp::new(2); 4],
            chunk_end_digest: [Fp::new(3); 4],
            chunk_steps: max_vc,
            chunk_slot_offset: 0,
            statement_digest: [Fp::new(4); 4],
        };
        let tree_depth = stmt.tree_depth();
        let per_voter = 3
            + RPO_WOTS_CHAINS * (RPO_WOTS_W as usize - 1)
            + 34
            + RPO_XMSS_HEIGHT
            + 2
            + tree_depth
            + 1
            + 2;
        let rows = CYCLE * (1 + usize::from(max_vc) * per_voter + 1);
        let dims = LayoutDims::compute(
            rows,
            TRACE_WIDTH,
            NUM_CONSTRAINTS,
            ALPHA as usize + 1,
            rows.next_power_of_two(),
            &params,
        )
        .unwrap();
        let bogus_sp = StarkProof384 {
            trace_root: [0x11; 48],
            composition_root: [0x22; 48],
            ood_trace: vec![Fp3::ZERO; dims.width],
            ood_trace_next: vec![Fp3::ZERO; dims.width],
            ood_composition: vec![Fp3::ZERO; dims.chunks],
            fri_roots: vec![[0x33; 48]; dims.fri_layers],
            fri_remainder: vec![Fp3::ZERO; dims.remainder_len],
            pow_nonce: 0,
            trace: Opening384::default(),
            composition: Opening384::default(),
            fri: Vec::new(),
        };
        let fake_chunk = CommitteeQuorumChunkProof {
            statement: stmt,
            outer_suite: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof_bytes: bogus_sp.to_bytes(),
        };
        assert_eq!(
            verify_committee_quorum_chunk(&fake_chunk, &params),
            Err(VerifyError::ProofOfWork)
        );
    }

    #[test]
    fn da_p2_tg2_committee_l0_direct_cheating_trace_attacks_fail_air() {
        fn air_has_violation(air: &CommitteeQuorumLayer0Air, trace: &[Vec<Fp>]) -> bool {
            let rows = air.trace_rows();
            let w = air.width();
            let periodic = air.periodic_columns();
            let mut cur = vec![Fp::ZERO; w];
            let mut next = vec![Fp::ZERO; w];
            let mut per = vec![Fp::ZERO; periodic.len()];
            let mut out = vec![Fp::ZERO; air.num_constraints()];
            for r in 0..rows - 1 {
                for c in 0..w {
                    cur[c] = trace[c][r];
                    next[c] = trace[c][r + 1];
                }
                for (p, col) in per.iter_mut().zip(&periodic) {
                    *p = col[r % col.len()];
                }
                air.evaluate(&cur, &next, &per, &mut out);
                if out.iter().any(|&v| v != Fp::ZERO) {
                    return true;
                }
            }
            air.boundaries()
                .iter()
                .any(|b| trace[b.column][b.row] != b.value)
        }

        // Honest 5-member committee with 2 voters (indices 1 and 3) to exercise multi-voter
        // monotonicity, member_index bounds, u128 carry, WOTS+, canonicality, and CommRoot.
        let mut keypairs: Vec<RpoXmssKeypair> = (0..5)
            .map(|i| RpoXmssKeypair::from_seed([0x61 + i as u8; 32]))
            .collect();
        let committee: Vec<CommitteeMember> = keypairs
            .iter()
            .enumerate()
            .map(|(i, kp)| CommitteeMember {
                public_key: kp.public_key(),
                weight: 0xffff_ff00u128 + (i as u128) * 1_000 + (1u128 << 33),
            })
            .collect();
        let total_committee_weight: u128 = committee.iter().map(|m| m.weight).sum();
        let committee_root = compute_committee_root(&committee);
        let vote_msg = epoch_transition_vote_message(
            40,
            41,
            &[0x12; 32],
            &[0x34; 32],
            &committee_root,
            total_committee_weight,
        );
        let indices = [1usize, 3usize];
        let start = [Fp::new(11), Fp::new(22), Fp::new(33), Fp::new(44)];
        let stmt_dig = [Fp::new(55), Fp::new(66), Fp::new(77), Fp::new(88)];
        let mut acc = start;
        let mut witnesses = Vec::new();
        let mut chunk_weight = 0u128;
        for &idx in &indices {
            let sig = keypairs[idx].sign_for_slot(2, 0, &vote_msg).unwrap();
            let vote = EpochCommitteeVote {
                member_index: idx as u16,
                signature: sig,
            };
            let (w, dig) = build_verified_voter_witness(&committee, &vote, &vote_msg).unwrap();
            acc = rpo::merge_in_domain(&acc, &dig, Fp::new(DOMAIN_RPO_STARK_STMT));
            chunk_weight += committee[idx].weight;
            witnesses.push(w);
        }
        let stmt = CommitteeQuorumChunkStatement {
            committee_root,
            committee_size: 5,
            total_committee_weight,
            vote_msg,
            chunk_voter_count: 2,
            first_member_index: 1,
            last_member_index: 3,
            chunk_weight,
            chunk_start_digest: start,
            chunk_end_digest: acc,
            chunk_steps: 2,
            chunk_slot_offset: 0,
            statement_digest: stmt_dig,
        };
        let air = CommitteeQuorumLayer0Air::new(stmt).unwrap();
        let honest = air.build_trace(&witnesses).unwrap();
        assert!(!air_has_violation(&air, &honest));

        // 1a. WOTS+ `COL_ACTIVE` monotonicity forgery (`1 -> 0` drop inside a chain):
        {
            let mut forged = honest.clone();
            let mut found = false;
            for (c_idx, &kind) in air.sched.iter().enumerate() {
                if let Kind::WotsStep(0, _chain, step) = kind
                    && step > 0
                {
                    let prev_end = CYCLE * c_idx - 1;
                    let cur_start = CYCLE * c_idx;
                    if forged[COL_ACTIVE][prev_end] == Fp::ONE
                        && forged[COL_ACTIVE][cur_start] == Fp::ONE
                    {
                        for r in 0..CYCLE {
                            forged[COL_ACTIVE][cur_start + r] = Fp::ZERO;
                        }
                        found = true;
                        break;
                    }
                }
            }
            assert!(found, "must locate an active WOTS+ continuation step");
            assert!(
                air_has_violation(&air, &forged),
                "WOTS+ active 1->0 monotonicity forgery must fail AIR"
            );
        }

        // 1b. WOTS+ checksum forgery at `P_CHAIN_END_CSUM`:
        {
            let mut forged = honest.clone();
            let csum_end_c = air
                .sched
                .iter()
                .position(|&k| k == Kind::WotsStep(0, RPO_WOTS_CHAINS - 1, RPO_WOTS_W as usize - 2))
                .expect("checksum final step present");
            let t_end = CYCLE * csum_end_c + CYCLE - 1;
            forged[COL_CSUM_ACC][t_end] += Fp::ONE;
            assert!(
                air_has_violation(&air, &forged),
                "WOTS+ checksum forgery must fail AIR"
            );
        }

        // 2. Non-canonical `< P` wrap (`hi_saved = u32::MAX`, `half_next = 1`, `P = u32::MAX * 2^32 + 1`):
        {
            let lo_end_c = air
                .sched
                .iter()
                .position(|&k| k == Kind::WotsStep(0, 15, RPO_WOTS_W as usize - 2))
                .expect("limb-0 lo end present");
            let t_end = CYCLE * lo_end_c + CYCLE - 1;
            let periodic = air.periodic_columns();
            let mut out = vec![Fp::ZERO; air.num_constraints()];
            for aux_bit in [Fp::ZERO, Fp::ONE] {
                let mut cur: Vec<Fp> = (0..TRACE_WIDTH).map(|c| honest[c][t_end]).collect();
                let next: Vec<Fp> = (0..TRACE_WIDTH).map(|c| honest[c][t_end + 1]).collect();
                let per: Vec<Fp> = periodic.iter().map(|col| col[t_end % col.len()]).collect();
                // Forge `hi_saved = u32::MAX`, `half_next = 1` (`d_c = 1`, `half_acc = 0`) and
                // matching `COL_MSG = 0` so `hi*2^32 + half_next == msg (mod P)` holds, yet
                // canonicality constraints MUST fail for BOTH `aux_bit = 0` and `aux_bit = 1`!
                cur[COL_HI_SAVED] = U32_MAX_FP;
                cur[COL_HALF_ACC] = Fp::ZERO;
                cur[COL_D_ACC] = Fp::ONE;
                cur[COL_ACTIVE] = Fp::ONE;
                cur[COL_MSG] = Fp::ZERO;
                cur[COL_AUX_BIT] = aux_bit;
                cur[COL_AUX_INV] = Fp::new(12345);
                air.evaluate(&cur, &next, &per, &mut out);
                assert!(
                    out.iter().any(|&v| v != Fp::ZERO),
                    "non-canonical < P wrap must fail AIR for aux_bit={aux_bit:?}"
                );
            }
        }

        // Helper to write a 16-bit low decomposition into an RC lane (forging a wrapped value):
        let forge_rc16 = |tr: &mut [Vec<Fp>], col_rc: usize, col_rb: usize, start: usize, v: Fp| {
            let mut cur_v = v.value();
            for k in 0..16 {
                tr[col_rc][start + k] = Fp::new(cur_v);
                tr[col_rb][start + k] = Fp::new(cur_v & 1);
                cur_v >>= 1;
            }
            tr[col_rc][start + 16] = Fp::new(cur_v);
        };

        // 3. Duplicate (`1, 1`) and non-ascending (`1, 0`) `member_index` forgery on voter 1:
        {
            let msg0_v1 = air
                .sched
                .iter()
                .position(|&k| k == Kind::Msg0(1))
                .expect("voter 1 Msg0 present");
            let t1 = CYCLE * msg0_v1;
            for bad_idx in [1u64, 0u64] {
                let mut forged = honest.clone();
                let mut bad_stmt = stmt;
                bad_stmt.last_member_index = bad_idx as u16;
                let bad_air = CommitteeQuorumLayer0Air::new(bad_stmt);
                // Even if an attacker mutates voter 1's `COL_MEM_IDX` and tries to decompose the
                // wrapped `delta_prev = bad_idx - 1 - 1 (mod P)` in RC_B, the 16-bit range check
                // MUST reject it (and `new()` also rejects `last < first` / insufficient span).
                let target_air = bad_air.as_ref().unwrap_or(&air);
                forged[COL_MEM_IDX][t1] = Fp::new(bad_idx);
                let delta_wrapped = Fp::new(bad_idx) - Fp::new(1) - Fp::ONE;
                forge_rc16(&mut forged, COL_RC_B, COL_RB_B, t1, delta_wrapped);
                assert!(
                    air_has_violation(target_air, &forged),
                    "duplicate/non-ascending member_index={bad_idx} must fail AIR"
                );
            }
        }

        // 4. Out-of-bounds `member_index >= committee_size` (`5 >= 5`) forgery on voter 0:
        {
            let msg0_v0 = air
                .sched
                .iter()
                .position(|&k| k == Kind::Msg0(0))
                .expect("voter 0 Msg0 present");
            let t0 = CYCLE * msg0_v0;
            let mut forged = honest.clone();
            forged[COL_MEM_IDX][t0] = Fp::new(u64::from(stmt.committee_size));
            let rem_wrapped = Fp::new(u64::from(stmt.committee_size - 1))
                - Fp::new(u64::from(stmt.committee_size));
            forge_rc16(&mut forged, COL_RC_A, COL_RB_A, t0, rem_wrapped);
            assert!(
                air_has_violation(&air, &forged),
                "member_index >= committee_size must fail AIR"
            );
        }

        // 5. Forged `u128` weight carry (`cy0 = 2` non-binary, plus forged `W_ACC` limb):
        {
            let msg0_v0 = air
                .sched
                .iter()
                .position(|&k| k == Kind::Msg0(0))
                .expect("voter 0 Msg0 present");
            let t0 = CYCLE * msg0_v0;
            let mut forged_cy = honest.clone();
            let two_pow_32 = TWO_POW_32;
            // Shift `cy0` from its honest binary value to `2`, adjusting `W_ACC[0]` and `W_ACC[1]`
            // to satisfy the linear addition equations — `P_CHECK_CARRY * cy0 * (cy0 - 1)` catches it!
            let old_cy0 = forged_cy[COL_CUR][t0];
            let delta_cy = Fp::new(2) - old_cy0;
            forged_cy[COL_CUR][t0] = Fp::new(2);
            forged_cy[COL_W_ACC][t0] -= delta_cy * two_pow_32;
            forged_cy[COL_W_ACC + 1][t0] += delta_cy;
            assert!(
                air_has_violation(&air, &forged_cy),
                "forged non-binary u128 weight carry must fail AIR"
            );

            let mut forged_wacc = honest.clone();
            forged_wacc[COL_W_ACC][t0] += Fp::ONE;
            assert!(
                air_has_violation(&air, &forged_wacc),
                "forged W_ACC limb must fail AIR"
            );
        }

        // 6. Forged `CommRoot` sibling (recomputed honestly through RPO -> breaks CommRoot boundary):
        {
            let mut forged = honest;
            let cp0 = air
                .sched
                .iter()
                .position(|&k| k == Kind::CommPath(0, 0))
                .expect("CommPath(0,0) present");
            let cr0 = air
                .sched
                .iter()
                .position(|&k| k == Kind::CommRoot(0))
                .expect("CommRoot(0) present");
            let start0 = CYCLE * cp0;
            let bit0 = forged[COL_AUX_BIT][start0].value();
            let sib_col = if bit0 == 0 { COL_RPO + 4 } else { COL_RPO };
            forged[sib_col][start0] += Fp::ONE;
            // Re-run RPO rounds honestly from `cp0` through `cr0` so every transition constraint
            // inside CommPath..=CommRoot stays satisfied while the final CommRoot digest diverges!
            let mut prev_state = [Fp::ZERO; STATE_WIDTH];
            for (c_idx, &kind) in air.sched.iter().enumerate().take(cr0 + 1).skip(cp0) {
                let st_row = CYCLE * c_idx;
                let mut s = [Fp::ZERO; STATE_WIDTH];
                for j in 0..STATE_WIDTH {
                    s[j] = forged[COL_RPO + j][st_row];
                }
                if c_idx > cp0 {
                    let prev_dig = rpo::digest_of(&prev_state);
                    match kind {
                        Kind::CommPath(_, _) => {
                            let b = forged[COL_AUX_BIT][st_row].value();
                            if b == 0 {
                                s[0..4].copy_from_slice(&prev_dig);
                            } else {
                                s[4..8].copy_from_slice(&prev_dig);
                            }
                        }
                        Kind::CommRoot(_) => {
                            s[0..4].copy_from_slice(&prev_dig);
                        }
                        _ => {}
                    }
                }
                for r in 0..CYCLE {
                    for j in 0..STATE_WIDTH {
                        forged[COL_RPO + j][st_row + r] = s[j];
                    }
                    if r < NUM_ROUNDS {
                        rpo::apply_round(&mut s, r);
                    }
                }
                prev_state = s;
            }
            assert!(
                air_has_violation(&air, &forged),
                "forged CommRoot sibling must fail AIR CommRoot boundary"
            );
        }
    }
}
