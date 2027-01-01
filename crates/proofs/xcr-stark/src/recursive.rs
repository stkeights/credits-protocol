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

//! **Recursive STARK aggregation** (suite `0x04`, [`crate::PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1`]).
//!
//! Verifies `M >= 1` inner suite-`0x05` ([`StarkProofRpo`]) proofs of [`RpoStatementAir`] (each
//! proving an RPO-256 digest chain from `start_digest` to `end_digest` across `steps`
//! domain-separated merges) inside a single outer Goldilocks STARK ([`RecursiveVerifierAir`],
//! degree `<= 8`), and wraps the outer suite-`0x01` (SHA-256) or suite-`0x02` (SHA3-384) proof in
//! an [`AggregatedProof`].
//!
//! Inside [`RecursiveVerifierAir`], every inner proof is verified with **zero unverified witness
//! shortcuts**:
//! 1. **RPO-256 Fiat-Shamir transcript** over the 12-column RPO-256 sponge, absorbing circuit id,
//!    public statement (`steps`, `start_digest`, `end_digest`), parameters, shape, Merkle roots,
//!    OOD evaluations, FRI remainder, and PoW nonce (`grinding_bits == 0`), and squeezing all
//!    `Fp3` challenges and query indices (with canonical 64-bit Goldilocks bit decomposition).
//! 2. **OOD quotient check** in `Fp3`, evaluating all 12 [`RpoStatementAir`] transition
//!    constraints at `(z, z*g)`, `transition_zerofier_inv(z)` (plus `z^n != 1`,
//!    `z^lde != offset^lde`), all 12 boundary quotients, and `eval(ood_composition, z^chunk_size)`.
//! 3. **RPO-256 Merkle path checks** for every query opening (trace, composition, and every
//!    committed FRI layer), hashing the exact opened leaf elements used by DEEP/FRI, walking all
//!    `depth` levels with boolean index muxing, checking the reconstructed index, and matching
//!    the committed root.
//! 4. **DEEP quotient composition & arity-2 FRI folding** in `Fp3`, checking `x * x_inv == 1`,
//!    slot selection `(v0, v1)` against `pos_k`, domain point doubling with sign flip
//!    `(1 - 2 * bit) * x^2`, and final polynomial evaluation against `fri_remainder`.

use crate::air::{Air, BoundaryConstraint};
use crate::committee_air::{
    CommitteeQuorumChunkProof, CommitteeQuorumChunkStatement, build_verified_voter_witness,
    prove_committee_quorum_chunk, verify_committee_quorum_chunk_inner,
};
use crate::field::{FieldElement, Fp, Fp3};
use crate::merkle::{MerkleTree, MerkleTree384};
use crate::poly;
use crate::proof::{MAX_PROOF_BYTES, StarkProof, StarkProof384, StarkProofRpo, query_leaves};
use crate::prover::{prove, prove_384, prove_rpo};
use crate::rpo::{
    self, ALPHA, CAPACITY_START, Digest, MDS_ROW, NUM_ROUNDS, RATE_WIDTH, STATE_WIDTH,
};
use crate::rpo_air::{self, CYCLE};
use crate::rpo_merkle::{
    DOMAIN_RPO_STARK_LEAF, DOMAIN_RPO_STARK_NODE, RpoMerkleTree, digest_from_bytes,
    digest_to_bytes, expand_batch_paths,
};
use crate::rpo_transcript::{
    DOMAIN_RPO_STARK_TRANSCRIPT, RpoTranscript, absorb_bytes_cap_delta, absorb_elements_cap_delta,
    pack_bytes_to_elements,
};
use crate::rpo_xmss::{RpoXmssPublicKey, RpoXmssSignature};
use crate::transcript::{Transcript, Transcript384};
use crate::verifier::{
    VerifyError, check_rpo_roots, check_security_floor, precheck_outer_proof_pow, verify_inner,
};
use crate::{
    Layout, LayoutDims, PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1,
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope,
    StarkError, StarkParams,
};
use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

/// RPO domain separator for [`RpoStatementAir`] state-transition merges.
pub const DOMAIN_RPO_STARK_STMT: u64 = 0x5950_0000;

/// RPO domain separator for [`AggregatedProof::public_inputs_digest`].
const DOMAIN_RPO_STARK_AGG: u64 = 0x5948_0000;

/// Wire format version for [`AggregatedProof`].
pub const AGGREGATED_PROOF_VERSION: u8 = 1;

/// Maximum inner proofs permitted in a single [`AggregatedProof`].
pub const MAX_AGGREGATED_PROOFS: usize = 64;

/// Maximum chain steps permitted in a single [`RpoStatement`].
pub const MAX_STATEMENT_STEPS: usize = 64;

const INNER_W: usize = STATE_WIDTH; // 12
const INNER_CONSTR: usize = STATE_WIDTH; // 12
const INNER_BOUNDS: usize = 12;
const RPO_STMT_AIR_ID: &str = "xcr-stark-rpo-stmt-v1";
const REC_AIR_ID: &str = "xcr-stark-recursive-agg-v1";
const NUM_RPO_PERIODIC: usize = 1 + 2 * STATE_WIDTH; // 25
const INV_TWO: Fp = Fp::new(2).inverse();
const TWO_POW_32: Fp = Fp::new(1u64 << 32);
const U32_MAX_FP: Fp = Fp::new(u32::MAX as u64);

// ============================================================================================== //
// 1. Inner statement AIR: RpoStatement & RpoStatementAir                                         //
// ============================================================================================== //

/// Public statement of a fixed-length RPO-256 state-transition digest chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpoStatement {
    pub steps: u16,
    pub start_digest: Digest,
    pub end_digest: Digest,
}

impl RpoStatement {
    /// Encodes `steps` (u16 LE) followed by `start_digest` and `end_digest` (66 bytes total).
    pub fn to_bytes(&self) -> [u8; 66] {
        let mut out = [0u8; 66];
        out[0..2].copy_from_slice(&self.steps.to_le_bytes());
        out[2..34].copy_from_slice(&digest_to_bytes(&self.start_digest));
        out[34..66].copy_from_slice(&digest_to_bytes(&self.end_digest));
        out
    }

    /// Decodes a canonical 66-byte [`RpoStatement`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 66 {
            return None;
        }
        let steps = u16::from_le_bytes(bytes[0..2].try_into().ok()?);
        let start_b: [u8; 32] = bytes[2..34].try_into().ok()?;
        let end_b: [u8; 32] = bytes[34..66].try_into().ok()?;
        Some(Self {
            steps,
            start_digest: digest_from_bytes(&start_b)?,
            end_digest: digest_from_bytes(&end_b)?,
        })
    }

    /// Native 9-element public input representation: `[steps, start[0..4], end[0..4]]`.
    pub fn public_elements(&self) -> [Fp; 9] {
        [
            Fp::new(u64::from(self.steps)),
            self.start_digest[0],
            self.start_digest[1],
            self.start_digest[2],
            self.start_digest[3],
            self.end_digest[0],
            self.end_digest[1],
            self.end_digest[2],
            self.end_digest[3],
        ]
    }
}

/// Inner AIR proving knowledge of `steps` secret 4-element step inputs chaining `start_digest`
/// to `end_digest` via `rpo::merge_in_domain(acc, input, Fp::new(DOMAIN_RPO_STARK_STMT))`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpoStatementAir {
    pub statement: RpoStatement,
}

impl crate::__sealed::Sealed for RpoStatementAir {}

impl Air for RpoStatementAir {
    fn id(&self) -> &'static str {
        RPO_STMT_AIR_ID
    }
    fn width(&self) -> usize {
        INNER_W
    }
    fn trace_rows(&self) -> usize {
        CYCLE * self.statement.steps as usize
    }
    fn constraint_degree(&self) -> usize {
        ALPHA as usize + 1
    }
    fn num_constraints(&self) -> usize {
        INNER_CONSTR
    }
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        rpo_air::round_periodic_columns()
    }
    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let flag = per[0];
        let round = rpo_air::round_constraints(cur, next, &per[1..13], &per[13..25]);
        let dom = E::from(Fp::new(DOMAIN_RPO_STARK_STMT));
        for j in 0..STATE_WIDTH {
            let between = if j < 4 {
                next[j] - cur[j]
            } else if j < CAPACITY_START {
                E::ZERO
            } else if j == CAPACITY_START + 1 {
                next[j] - dom
            } else {
                next[j]
            };
            out[j] = flag * round[j] + (E::ONE - flag) * between;
        }
    }
    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let mut b = Vec::with_capacity(INNER_BOUNDS);
        for (col, &value) in self.statement.start_digest.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: col,
                row: 0,
                value,
            });
        }
        let init_cap = [Fp::ZERO, Fp::new(DOMAIN_RPO_STARK_STMT), Fp::ZERO, Fp::ZERO];
        for (i, &val) in init_cap.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: CAPACITY_START + i,
                row: 0,
                value: val,
            });
        }
        let last = self.trace_rows() - 1;
        for (col, &value) in self.statement.end_digest.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: col,
                row: last,
                value,
            });
        }
        b
    }
    fn public_inputs(&self) -> Vec<u8> {
        let elems = self.statement.public_elements();
        let mut out = Vec::with_capacity(elems.len() * 8);
        for e in elems {
            out.extend_from_slice(&e.value().to_le_bytes());
        }
        out
    }
    fn public_input_elements(&self) -> Option<Vec<Fp>> {
        Some(self.statement.public_elements().to_vec())
    }
}

/// Builds the execution trace and matching [`RpoStatement`] for an RPO-256 digest chain starting
/// at `start` and merging each element of `step_inputs` (`1..=MAX_STATEMENT_STEPS`).
pub fn rpo_statement_trace(start: Digest, step_inputs: &[Digest]) -> (Vec<Vec<Fp>>, RpoStatement) {
    assert!(
        !step_inputs.is_empty() && step_inputs.len() <= MAX_STATEMENT_STEPS,
        "step_inputs length must be in 1..={MAX_STATEMENT_STEPS}"
    );
    let steps = step_inputs.len();
    let mut cols: Vec<Vec<Fp>> = (0..STATE_WIDTH)
        .map(|_| Vec::with_capacity(CYCLE * steps))
        .collect();
    let mut state = [Fp::ZERO; STATE_WIDTH];
    state[..4].copy_from_slice(&start);
    state[CAPACITY_START + 1] = Fp::new(DOMAIN_RPO_STARK_STMT);
    for (step, input) in step_inputs.iter().enumerate() {
        if step > 0 {
            state[CAPACITY_START..].fill(Fp::ZERO);
            state[CAPACITY_START + 1] = Fp::new(DOMAIN_RPO_STARK_STMT);
        }
        state[4..8].copy_from_slice(input);
        for r in 0..CYCLE {
            for (c, &v) in cols.iter_mut().zip(&state) {
                c.push(v);
            }
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut state, r);
            }
        }
    }
    let end_digest = rpo::digest_of(&state);
    (
        cols,
        RpoStatement {
            steps: steps as u16,
            start_digest: start,
            end_digest,
        },
    )
}

// ============================================================================================== //
// 2. RecursiveVerifierAir column & control layout                                                //
// ============================================================================================== //

const COL_RPO: usize = 0; // 12
const COL_SAVED_RPO: usize = 12; // 12 (latched on permutation end so idle rows never corrupt state)
const COL_RPO_OUT: usize = 24; // 8
const COL_BUF: usize = 32; // 8
const COL_FP3_BUF: usize = 40; // 3
const COL_WIT: usize = 43; // 1
const COL_BIT: usize = 44; // 1
const COL_LO_ACC: usize = 45; // 1
const COL_HI_ACC: usize = 46; // 1
const COL_HI_IS_MAX: usize = 47; // 1
const COL_POS_ACC: usize = 48; // 1
const COL_X_ACC: usize = 49; // 1
const COL_M_POS: usize = 50; // 1
const COL_M_POW2: usize = 51; // 1
const COL_POS_CUR: usize = 52; // 1
const COL_X_CUR: usize = 53; // 1
const COL_TRACE_ROOT: usize = 54; // 4
const COL_COMP_ROOT: usize = 58; // 4
const COL_REGS: usize = 62; // 16 * 3 = 48
const NUM_REGS: usize = 16;
const COL_BANKS_START: usize = COL_REGS + NUM_REGS * 3; // 110

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum Reg {
    Acc = 0,
    OpA = 1,
    OpB = 2,
    Z = 3,
    ZPow = 4,
    H = 5,
    AtZ = 6,
    AtZg = 7,
    AtZgHi = 8,
    FriV0 = 9,
    FriV1 = 10,
    FriCur = 11,
    Inv1 = 12,
    Inv2 = 13,
    Flag = 14,
    Tmp = 15,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum Fp3Bank {
    Ood = 0,
    OodN = 1,
    OodC = 2,
    A = 3,
    An = 4,
    B = 5,
    S12 = 6,
    Rem = 7,
    FriB = 8,
}

const NUM_FP3_BANKS: usize = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FpSrc {
    Wit,
    Const,
    RpoOut,
    XCur,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fp3Src {
    Reg(Reg),
    Fp3Buf,
    LiftFp,
    Bank(Fp3Bank),
}

impl Fp3Src {
    fn index(self) -> usize {
        match self {
            Self::Reg(r) => r as usize,
            Self::Fp3Buf => NUM_REGS,
            Self::LiftFp => NUM_REGS + 1,
            Self::Bank(b) => NUM_REGS + 2 + b as usize,
        }
    }
}

const NUM_FP3_SRCS: usize = NUM_REGS + 2 + NUM_FP3_BANKS; // 27

// Control periodic column indices (offset by `NUM_RPO_PERIODIC = 25` in `per`).
const C_FP: usize = 0;
const C_CAP_DELTA: usize = 1;
const C_RPO_INIT: usize = 2;
const C_RPO_ABSORB: usize = 3;
const C_RPO_SQUEEZE: usize = 4;
const C_RPO_HASH_START: usize = 5;
const C_RPO_MERKLE: usize = 6;
const C_RPO_SAVE: usize = 7;
const C_RPO_OUT_LATCH: usize = 8;
const C_RPO_OUT_SHIFT: usize = 9;
const C_BUF_PUSH: usize = 10;
const C_BUF_LOAD_FREE: usize = 11;
const C_FP3_PACK: usize = 12;
const C_WR_TRACE_ROOT: usize = 13;
const C_WR_COMP_ROOT: usize = 14;
const C_CHK_ROOT_TRACE: usize = 15;
const C_CHK_ROOT_COMP: usize = 16;
const C_CHK_ROOT_FRI: usize = 17;
const C_DECOMP_INIT: usize = 18;
const C_DECOMP_HI: usize = 19;
const C_DECOMP_LO: usize = 20;
const C_DECOMP_POS: usize = 21;
const C_DECOMP_X_OFF: usize = 22;
const C_DECOMP_VERIFY: usize = 23;
const C_M_INIT: usize = 24;
const C_M_STEP: usize = 25;
const C_POS_LD_BANK: usize = 26;
const C_POS_CHK_EQ: usize = 27;
const C_POS_CHK_FRI: usize = 28;
const C_X_SQ: usize = 29;
const C_FRI_SEL_CHK: usize = 30;
const C_FP_SRC_WIT: usize = 31;
const C_FP_SRC_CONST: usize = 32;
const C_FP_SRC_RPO_OUT: usize = 33;
const C_FP_SRC_X_CUR: usize = 34;
const C_ALU_ZERO: usize = 35;
const C_ALU_SET: usize = 36;
const C_ALU_ADD: usize = 37;
const C_ALU_SUB: usize = 38;
const C_ALU_ADD_C: usize = 39;
const C_ALU_SCALE: usize = 40;
const C_ALU_MUL: usize = 41;
const C_ALU_MADD: usize = 42;
const C_ALU_MUL_A: usize = 43;
const C_ALU_MUL_C: usize = 44;
const C_ALU_SQ: usize = 45;
const C_ALU_POW7: usize = 46;
const C_ALU_HORNER_C: usize = 47;
const C_ALU_INV_CHK: usize = 48;
const C_ALU_EQ_CHK: usize = 49;
const C_LD_OP_A: usize = 50;
const C_LD_OP_B: usize = 51;
const C_WR_NEXT_ACC: usize = 52; // WR_REG writes `next[Acc]` (degree-1 trace column) instead of `bus_fp3`
const C_LD_A_NEXT_ACC: usize = 53; // OpA writes `next[Acc]` instead of `bus_fp3`
const C_WR_REG_BASE: usize = 54; // 13 bits for Reg::Z..=Reg::Tmp (indices 3..16)
const C_FP3_SRC_BASE: usize = C_WR_REG_BASE + 13; // 27 bits
const C_FP3_BANK_LOAD_BASE: usize = C_FP3_SRC_BASE + NUM_FP3_SRCS; // 9 bits
const C_FP3_BANK_SHIFT_BASE: usize = C_FP3_BANK_LOAD_BASE + NUM_FP3_BANKS; // 9 bits
const C_FRI_R_LOAD: usize = C_FP3_BANK_SHIFT_BASE + NUM_FP3_BANKS;
const C_FRI_R_SHIFT: usize = C_FRI_R_LOAD + 1;
const C_POS_BANK_LOAD: usize = C_FRI_R_SHIFT + 1;
const C_POS_BANK_SHIFT: usize = C_POS_BANK_LOAD + 1;
const C_X_BANK_LOAD: usize = C_POS_BANK_SHIFT + 1;
const C_X_BANK_SHIFT: usize = C_X_BANK_LOAD + 1;
const NUM_CTRL: usize = C_X_BANK_SHIFT + 1; // 114

#[derive(Clone, Debug)]
struct Shape {
    inner_steps: usize,
    inner_rows: usize,
    inner_n: usize,
    inner_lde: usize,
    inner_blowup: usize,
    inner_g: Fp,
    inner_w: Fp,
    inner_offset: Fp,
    chunk_size: usize,
    chunks: usize,
    fri_layers: usize,
    rem_len: usize,
    queries: usize,
    depth0: usize,
    fp3_bank_lens: [usize; NUM_FP3_BANKS],
    fp3_bank_cols: [usize; NUM_FP3_BANKS],
    fri_r_len: usize,
    fri_r_col: usize,
    pos_bank_col: usize,
    x_bank_col: usize,
    width: usize,
    num_constraints: usize,
    params_bytes: [u8; 20],
}

impl Shape {
    fn from_inner(inner_steps: usize, inner_params: &StarkParams) -> Result<Self, StarkError> {
        if inner_steps == 0 || inner_steps > MAX_STATEMENT_STEPS {
            return Err(StarkError::InvalidParams(
                "inner_steps must be in 1..=MAX_STATEMENT_STEPS",
            ));
        }
        if inner_params.fri_arity != 2 {
            return Err(StarkError::InvalidParams(
                "recursive verification requires inner fri_arity == 2",
            ));
        }
        if inner_params.grinding_bits != 0 {
            return Err(StarkError::InvalidParams(
                "recursive verification requires inner grinding_bits == 0",
            ));
        }
        let dummy = RpoStatementAir {
            statement: RpoStatement {
                steps: inner_steps as u16,
                start_digest: [Fp::ZERO; 4],
                end_digest: [Fp::ZERO; 4],
            },
        };
        let lay = Layout::new(&dummy, inner_params)?;
        let fp3_bank_lens = [
            INNER_W,
            INNER_W,
            lay.chunks,
            INNER_W,
            INNER_BOUNDS,
            lay.chunks,
            INNER_W,
            lay.remainder_len,
            lay.fri_layers + 1,
        ];
        let mut cur_col = COL_BANKS_START;
        let mut fp3_bank_cols = [0usize; NUM_FP3_BANKS];
        for (i, &len) in fp3_bank_lens.iter().enumerate() {
            fp3_bank_cols[i] = cur_col;
            cur_col += len * 3;
        }
        let fri_r_len = lay.fri_layers.max(1);
        let fri_r_col = cur_col;
        cur_col += fri_r_len * 4;
        let pos_bank_col = cur_col;
        cur_col += inner_params.queries;
        let x_bank_col = cur_col;
        cur_col += inner_params.queries;
        let width = cur_col;

        // Constraint count:
        // rpo (12) + rpo_out (8) + buf (8) + fp3_buf (3) + bit_bool (1) +
        // decomp_regs (lo, hi, pos, x_acc = 4) + merkle_regs (m_pos, m_pow2 = 2) +
        // cur_regs (pos_cur, x_cur = 2) + trace_root (4) + comp_root (4) +
        // root_chk (4) + decomp_verify (3) + pos_chk (1) + fri_sel_chk (3) +
        // fp3_regs (16 * 3 = 48) + alu_inv_chk (3) + alu_eq_chk (3) +
        // fp3_banks (sum len * 3) + fri_r (fri_r_len * 4) + pos_bank (queries) + x_bank (queries).
        let bank_fps: usize = fp3_bank_lens.iter().sum::<usize>() * 3;
        let num_constraints = 125 + bank_fps + fri_r_len * 4 + inner_params.queries * 2;

        Ok(Self {
            inner_steps,
            inner_rows: lay.rows,
            inner_n: lay.n,
            inner_lde: lay.lde,
            inner_blowup: inner_params.blowup,
            inner_g: lay.g,
            inner_w: lay.w,
            inner_offset: lay.offset,
            chunk_size: lay.chunk_size,
            chunks: lay.chunks,
            fri_layers: lay.fri_layers,
            rem_len: lay.remainder_len,
            queries: inner_params.queries,
            depth0: (lay.lde / 2).trailing_zeros() as usize,
            fp3_bank_lens,
            fp3_bank_cols,
            fri_r_len,
            fri_r_col,
            pos_bank_col,
            x_bank_col,
            width,
            num_constraints,
            params_bytes: inner_params.to_bytes(),
        })
    }

    #[inline]
    fn reg_col(r: Reg) -> usize {
        COL_REGS + (r as usize) * 3
    }
}

/// Extension-field `Fp3` multiplication over generic `E: FieldElement` (`x^3 = 7`).
#[inline]
fn fp3_mul<E: FieldElement>(a: [E; 3], b: [E; 3]) -> [E; 3] {
    let w = Fp::new(7);
    [
        a[0] * b[0] + (a[1] * b[2] + a[2] * b[1]).mul_base(w),
        a[0] * b[1] + a[1] * b[0] + (a[2] * b[2]).mul_base(w),
        a[0] * b[2] + a[1] * b[1] + a[2] * b[0],
    ]
}

#[inline]
fn fp3_add<E: FieldElement>(a: [E; 3], b: [E; 3]) -> [E; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

#[inline]
fn fp3_sub<E: FieldElement>(a: [E; 3], b: [E; 3]) -> [E; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

#[inline]
fn fp3_scale<E: FieldElement>(a: [E; 3], s: E) -> [E; 3] {
    [a[0] * s, a[1] * s, a[2] * s]
}

#[inline]
fn fp3_pow7<E: FieldElement>(x: [E; 3]) -> [E; 3] {
    let x2 = fp3_mul(x, x);
    let x4 = fp3_mul(x2, x2);
    fp3_mul(fp3_mul(x4, x2), x)
}

#[inline]
fn read_fp3<E: FieldElement>(row: &[E], col: usize) -> [E; 3] {
    [row[col], row[col + 1], row[col + 2]]
}

/// Evaluates all transition constraints of [`RecursiveVerifierAir`] for one step.
fn eval_step<E: FieldElement>(s: &Shape, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
    let flag = per[0];
    let c = &per[NUM_RPO_PERIODIC..];
    let c_fp = c[C_FP];
    let cap_delta = c[C_CAP_DELTA];
    let mut k = 0usize;

    // 2. Single Fp bus (degree 2).
    let bus_fp = c[C_FP_SRC_WIT] * cur[COL_WIT]
        + c[C_FP_SRC_CONST] * c_fp
        + c[C_FP_SRC_RPO_OUT] * cur[COL_RPO_OUT]
        + c[C_FP_SRC_X_CUR] * cur[COL_X_CUR];

    let b_push = c[C_BUF_PUSH];
    let b_free = c[C_BUF_LOAD_FREE];
    let b_stay = E::ONE - b_push - b_free;
    let mut buf_eff = [E::ZERO; 8];
    for j in 0..8 {
        let pushed = if j < 7 { cur[COL_BUF + j + 1] } else { bus_fp };
        buf_eff[j] = b_push * pushed + (E::ONE - b_push) * cur[COL_BUF + j];
    }

    // 1. RPO-256 state (12 constraints, degree <= 8) + saved_rpo (12 constraints).
    let round = rpo_air::round_constraints(cur, next, &per[1..13], &per[13..25]);
    let rpo_init = c[C_RPO_INIT];
    let rpo_absorb = c[C_RPO_ABSORB];
    let rpo_squeeze = c[C_RPO_SQUEEZE];
    let rpo_hash_start = c[C_RPO_HASH_START];
    let rpo_merkle = c[C_RPO_MERKLE];
    let rpo_stay = E::ONE - rpo_init - rpo_absorb - rpo_squeeze - rpo_hash_start - rpo_merkle;
    let bit = cur[COL_BIT];
    let dom_tr = E::from(Fp::new(DOMAIN_RPO_STARK_TRANSCRIPT));
    let dom_leaf = E::from(Fp::new(DOMAIN_RPO_STARK_LEAF));
    let dom_node = E::from(Fp::new(DOMAIN_RPO_STARK_NODE));
    let rpo_save = c[C_RPO_SAVE];
    let load_buf = rpo_init + rpo_absorb + rpo_hash_start;
    for j in 0..STATE_WIDTH {
        // When `rpo_save` fires on the same cycle boundary as the next RPO op, forward the
        // just-finished `cur[COL_RPO + j]` directly so chained Merkle/absorb/squeeze cycles take 8 rows.
        let sv = rpo_save * cur[COL_RPO + j] + (E::ONE - rpo_save) * cur[COL_SAVED_RPO + j];
        let merkle_j = if j < 4 {
            sv + bit * (cur[COL_BUF + j] - sv)
        } else if j < 8 {
            let sv_lo =
                rpo_save * cur[COL_RPO + j - 4] + (E::ONE - rpo_save) * cur[COL_SAVED_RPO + j - 4];
            cur[COL_BUF + j - 4] + bit * (sv_lo - cur[COL_BUF + j - 4])
        } else if j == 9 {
            dom_node
        } else {
            E::ZERO
        };
        let target = if j < 8 {
            load_buf * buf_eff[j]
                + rpo_squeeze * sv
                + rpo_merkle * merkle_j
                + rpo_stay * cur[COL_RPO + j]
        } else if j == 8 {
            rpo_absorb * (sv + cap_delta)
                + rpo_squeeze * sv
                + (rpo_init + rpo_hash_start) * cap_delta
                + rpo_stay * cur[COL_RPO + 8]
        } else if j == 9 {
            rpo_init * dom_tr
                + rpo_hash_start * dom_leaf
                + rpo_merkle * dom_node
                + (rpo_absorb + rpo_squeeze) * sv
                + rpo_stay * cur[COL_RPO + 9]
        } else if j == 10 {
            rpo_hash_start + (rpo_absorb + rpo_squeeze) * sv + rpo_stay * cur[COL_RPO + 10]
        } else {
            (rpo_absorb + rpo_squeeze) * sv + rpo_stay * cur[COL_RPO + j]
        };
        out[k] = flag * round[j] + (E::ONE - flag) * (next[COL_RPO + j] - target);
        k += 1;
    }
    for j in 0..STATE_WIDTH {
        out[k] = next[COL_SAVED_RPO + j]
            - rpo_save * cur[COL_RPO + j]
            - (E::ONE - rpo_save) * cur[COL_SAVED_RPO + j];
        k += 1;
    }

    // 3. rpo_out[0..8] (8 constraints).
    let ro_latch = c[C_RPO_OUT_LATCH];
    let ro_shift = c[C_RPO_OUT_SHIFT];
    let ro_stay = E::ONE - ro_latch - ro_shift;
    for j in 0..8 {
        let shifted = if j < 7 {
            cur[COL_RPO_OUT + j + 1]
        } else {
            E::ZERO
        };
        let tgt = ro_latch * cur[COL_RPO + j] + ro_shift * shifted + ro_stay * cur[COL_RPO_OUT + j];
        out[k] = next[COL_RPO_OUT + j] - tgt;
        k += 1;
    }

    // 4. buf[0..8] (8 constraints).
    for j in 0..8 {
        let pushed = if j < 7 { cur[COL_BUF + j + 1] } else { bus_fp };
        let tgt = b_push * pushed + b_stay * cur[COL_BUF + j];
        let keep_free = if j < 4 {
            E::ZERO
        } else {
            b_free * cur[COL_BUF + j]
        };
        let active = if j < 4 { E::ONE - b_free } else { E::ONE };
        out[k] = active * next[COL_BUF + j] - tgt - keep_free;
        k += 1;
    }

    // 5. fp3_buf[0..3] (3 constraints).
    let pack = c[C_FP3_PACK];
    let pack_stay = E::ONE - pack;
    let mut fbuf_eff = [E::ZERO; 3];
    for j in 0..3 {
        let pushed = if j < 2 {
            cur[COL_FP3_BUF + j + 1]
        } else {
            bus_fp
        };
        fbuf_eff[j] = pack * pushed + pack_stay * cur[COL_FP3_BUF + j];
        out[k] = next[COL_FP3_BUF + j] - fbuf_eff[j];
        k += 1;
    }

    // 6. bit booleanity (1 constraint).
    out[k] = bit * (bit - E::ONE);
    k += 1;

    // 7. Decomposition & x_acc registers (4 constraints).
    let d_init = c[C_DECOMP_INIT];
    let d_hi = c[C_DECOMP_HI];
    let d_lo = c[C_DECOMP_LO];
    let d_pos = c[C_DECOMP_POS];
    let d_off = c[C_DECOMP_X_OFF];
    let two = Fp::new(2);
    out[k] = next[COL_LO_ACC]
        - d_lo * (cur[COL_LO_ACC].mul_base(two) + bit)
        - (E::ONE - d_init - d_lo) * cur[COL_LO_ACC];
    k += 1;
    out[k] = next[COL_HI_ACC]
        - d_hi * (cur[COL_HI_ACC].mul_base(two) + bit)
        - (E::ONE - d_init - d_hi) * cur[COL_HI_ACC];
    k += 1;
    out[k] = next[COL_POS_ACC]
        - d_pos * (cur[COL_POS_ACC].mul_base(two) + bit)
        - (E::ONE - d_init - d_pos) * cur[COL_POS_ACC];
    k += 1;
    let wm1 = s.inner_w - Fp::ONE;
    let x_step = cur[COL_X_ACC].square() * (E::ONE + bit.mul_base(wm1));
    out[k] = next[COL_X_ACC]
        - d_init
        - d_pos * x_step
        - d_off * cur[COL_X_ACC].mul_base(s.inner_offset)
        - (E::ONE - d_init - d_pos - d_off) * cur[COL_X_ACC];
    k += 1;

    // 8. Merkle walk position & pow2 (2 constraints).
    let m_init = c[C_M_INIT];
    let m_step = c[C_M_STEP];
    let m_stay = E::ONE - m_init - m_step;
    out[k] = next[COL_M_POS]
        - m_step * (cur[COL_M_POS] + bit * cur[COL_M_POW2])
        - m_stay * cur[COL_M_POS];
    k += 1;
    out[k] = next[COL_M_POW2]
        - m_init
        - m_step * cur[COL_M_POW2].mul_base(two)
        - m_stay * cur[COL_M_POW2];
    k += 1;

    // 9. pos_cur & x_cur (2 constraints).
    let p_ld = c[C_POS_LD_BANK];
    let p_fri = c[C_POS_CHK_FRI];
    let x_sq = c[C_X_SQ];
    out[k] = next[COL_POS_CUR]
        - p_ld * cur[s.pos_bank_col]
        - p_fri * cur[COL_M_POS]
        - (E::ONE - p_ld - p_fri) * cur[COL_POS_CUR];
    k += 1;
    let sign = E::ONE - bit.mul_base(two);
    let x_fri = cur[COL_X_CUR].square() * sign;
    out[k] = next[COL_X_CUR]
        - p_ld * cur[s.x_bank_col]
        - p_fri * x_fri
        - x_sq * cur[COL_X_CUR].square()
        - (E::ONE - p_ld - p_fri - x_sq) * cur[COL_X_CUR];
    k += 1;

    // 10. trace_root & comp_root latches (8 constraints).
    let wr_tr = c[C_WR_TRACE_ROOT];
    let wr_cr = c[C_WR_COMP_ROOT];
    for j in 0..4 {
        out[k] = next[COL_TRACE_ROOT + j]
            - wr_tr * cur[COL_BUF + j]
            - (E::ONE - wr_tr) * cur[COL_TRACE_ROOT + j];
        k += 1;
    }
    for j in 0..4 {
        out[k] = next[COL_COMP_ROOT + j]
            - wr_cr * cur[COL_BUF + j]
            - (E::ONE - wr_cr) * cur[COL_COMP_ROOT + j];
        k += 1;
    }

    // 11. Merkle root assertions (4 constraints).
    let chk_tr = c[C_CHK_ROOT_TRACE];
    let chk_cr = c[C_CHK_ROOT_COMP];
    let chk_fr = c[C_CHK_ROOT_FRI];
    for j in 0..4 {
        out[k] = chk_tr * (cur[COL_SAVED_RPO + j] - cur[COL_TRACE_ROOT + j])
            + chk_cr * (cur[COL_SAVED_RPO + j] - cur[COL_COMP_ROOT + j])
            + chk_fr * (cur[COL_SAVED_RPO + j] - cur[s.fri_r_col + j]);
        k += 1;
    }

    // 12. Canonical 64-bit decomposition verification (3 constraints).
    let dv = c[C_DECOMP_VERIFY];
    let recomb = cur[COL_LO_ACC] + cur[COL_HI_ACC].mul_base(TWO_POW_32);
    out[k] = dv * (recomb - bus_fp);
    k += 1;
    out[k] =
        dv * (cur[COL_WIT] * (cur[COL_HI_ACC] - E::from(U32_MAX_FP)) + cur[COL_HI_IS_MAX] - E::ONE);
    k += 1;
    out[k] = dv * cur[COL_HI_IS_MAX] * cur[COL_LO_ACC];
    k += 1;

    // 13. Merkle position check (1 constraint).
    let p_eq = c[C_POS_CHK_EQ];
    out[k] = p_eq * (cur[COL_M_POS] - cur[COL_POS_CUR])
        + p_fri * (cur[COL_M_POS] + bit * c_fp - cur[COL_POS_CUR]);
    k += 1;

    // 14. FRI slot selection check (3 constraints).
    let fri_sel = c[C_FRI_SEL_CHK];
    let v0 = read_fp3(cur, Shape::reg_col(Reg::FriV0));
    let v1 = read_fp3(cur, Shape::reg_col(Reg::FriV1));
    let fc = read_fp3(cur, Shape::reg_col(Reg::FriCur));
    for l in 0..3 {
        out[k] = fri_sel * (fc[l] - v0[l] - bit * (v1[l] - v0[l]));
        k += 1;
    }

    // 15. Single Fp3 bus (degree 2; 3 for LiftFp when using bus_fp).
    let mut bus_fp3 = [E::ZERO; 3];
    for r_idx in 0..NUM_REGS {
        let sel = c[C_FP3_SRC_BASE + r_idx];
        let v = read_fp3(cur, COL_REGS + r_idx * 3);
        bus_fp3 = fp3_add(bus_fp3, fp3_scale(v, sel));
    }
    let sel_fbuf = c[C_FP3_SRC_BASE + NUM_REGS];
    bus_fp3 = fp3_add(bus_fp3, fp3_scale(fbuf_eff, sel_fbuf));
    bus_fp3[0] += c[C_FP3_SRC_BASE + NUM_REGS + 1] * bus_fp;
    for b_idx in 0..NUM_FP3_BANKS {
        let sel = c[C_FP3_SRC_BASE + NUM_REGS + 2 + b_idx];
        let v = read_fp3(cur, s.fp3_bank_cols[b_idx]);
        bus_fp3 = fp3_add(bus_fp3, fp3_scale(v, sel));
    }

    // 16. Fp3 ALU & named registers (16 * 3 = 48 constraints).
    let acc = read_fp3(cur, Shape::reg_col(Reg::Acc));
    let op_a = read_fp3(cur, Shape::reg_col(Reg::OpA));
    let op_b = read_fp3(cur, Shape::reg_col(Reg::OpB));
    let a_zero = c[C_ALU_ZERO];
    let a_set = c[C_ALU_SET];
    let a_add = c[C_ALU_ADD];
    let a_sub = c[C_ALU_SUB];
    let a_add_c = c[C_ALU_ADD_C];
    let a_scale = c[C_ALU_SCALE];
    let a_mul = c[C_ALU_MUL];
    let a_madd = c[C_ALU_MADD];
    let a_mul_a = c[C_ALU_MUL_A];
    let a_mul_c = c[C_ALU_MUL_C];
    let a_sq = c[C_ALU_SQ];
    let a_pow7 = c[C_ALU_POW7];
    let a_horner = c[C_ALU_HORNER_C];
    let a_stay = E::ONE
        - a_zero
        - a_set
        - a_add
        - a_sub
        - a_add_c
        - a_scale
        - a_mul
        - a_madd
        - a_mul_a
        - a_mul_c
        - a_sq
        - a_pow7
        - a_horner;

    let ab = fp3_mul(op_a, op_b);
    let a_bus = fp3_mul(op_a, bus_fp3);
    let aa = fp3_mul(acc, op_a);
    let sq = fp3_mul(acc, acc);
    let p7 = fp3_pow7(acc);
    let c_ext = [c_fp, E::ZERO, E::ZERO];
    let mut acc_tgt = [E::ZERO; 3];
    for l in 0..3 {
        acc_tgt[l] = a_stay * acc[l]
            + a_set * bus_fp3[l]
            + a_add * (acc[l] + bus_fp3[l])
            + a_sub * (acc[l] - bus_fp3[l])
            + a_add_c * (acc[l] + c_ext[l])
            + a_scale * (acc[l] + c_fp * bus_fp3[l])
            + a_mul * ab[l]
            + a_madd * (acc[l] + a_bus[l])
            + a_mul_a * aa[l]
            + a_mul_c * (acc[l] * c_fp)
            + a_sq * sq[l]
            + a_pow7 * p7[l]
            + a_horner * (aa[l] + c_ext[l]);
    }
    let next_acc = read_fp3(next, Shape::reg_col(Reg::Acc));
    for l in 0..3 {
        out[k] = next_acc[l] - acc_tgt[l];
        k += 1;
    }

    let ld_a = c[C_LD_OP_A];
    let ld_a_na = c[C_LD_A_NEXT_ACC];
    let next_a = read_fp3(next, Shape::reg_col(Reg::OpA));
    for l in 0..3 {
        out[k] = next_a[l]
            - ld_a * bus_fp3[l]
            - ld_a_na * next_acc[l]
            - (E::ONE - ld_a - ld_a_na) * op_a[l];
        k += 1;
    }
    let ld_b = c[C_LD_OP_B];
    let next_b = read_fp3(next, Shape::reg_col(Reg::OpB));
    for l in 0..3 {
        out[k] = next_b[l] - ld_b * bus_fp3[l] - (E::ONE - ld_b) * op_b[l];
        k += 1;
    }
    let wr_na = c[C_WR_NEXT_ACC];
    for r_idx in 3..NUM_REGS {
        let wr = c[C_WR_REG_BASE + (r_idx - 3)];
        let stay = E::ONE - wr;
        let col = COL_REGS + r_idx * 3;
        for l in 0..3 {
            let val = wr_na * next_acc[l] + (E::ONE - wr_na) * bus_fp3[l];
            out[k] = next[col + l] - wr * val - stay * cur[col + l];
            k += 1;
        }
    }

    // 17. ALU assertions: inv_chk (3) & eq_chk (3).
    let inv_chk = c[C_ALU_INV_CHK];
    let one_ext = [E::ONE, E::ZERO, E::ZERO];
    for l in 0..3 {
        out[k] = inv_chk * (aa[l] - one_ext[l]);
        k += 1;
    }
    let eq_chk = c[C_ALU_EQ_CHK];
    for l in 0..3 {
        out[k] = eq_chk * (acc[l] - bus_fp3[l]);
        k += 1;
    }

    // 18. Fp3 FIFO banks.
    for b_idx in 0..NUM_FP3_BANKS {
        let len = s.fp3_bank_lens[b_idx];
        let base = s.fp3_bank_cols[b_idx];
        let ld = c[C_FP3_BANK_LOAD_BASE + b_idx];
        let sh = c[C_FP3_BANK_SHIFT_BASE + b_idx];
        let mv = ld + sh;
        let stay = E::ONE - mv;
        for i in 0..len {
            let ci = base + i * 3;
            for l in 0..3 {
                let tgt = if i + 1 < len {
                    mv * cur[base + (i + 1) * 3 + l] + stay * cur[ci + l]
                } else {
                    sh * cur[base + l] + ld * bus_fp3[l] + stay * cur[ci + l]
                };
                out[k] = next[ci + l] - tgt;
                k += 1;
            }
        }
    }

    // 19. FRI root Digest FIFO bank (loaded from buf[0..4]).
    {
        let len = s.fri_r_len;
        let base = s.fri_r_col;
        let ld = c[C_FRI_R_LOAD];
        let sh = c[C_FRI_R_SHIFT];
        let mv = ld + sh;
        let stay = E::ONE - mv;
        for i in 0..len {
            let ci = base + i * 4;
            for l in 0..4 {
                let tgt = if i + 1 < len {
                    mv * cur[base + (i + 1) * 4 + l] + stay * cur[ci + l]
                } else {
                    sh * cur[base + l] + ld * cur[COL_BUF + l] + stay * cur[ci + l]
                };
                out[k] = next[ci + l] - tgt;
                k += 1;
            }
        }
    }

    // 20. pos_bank & x_bank (1 Fp per slot, loaded from pos_acc / x_acc).
    for (base, ld, sh, src_col) in [
        (
            s.pos_bank_col,
            c[C_POS_BANK_LOAD],
            c[C_POS_BANK_SHIFT],
            COL_POS_ACC,
        ),
        (s.x_bank_col, c[C_X_BANK_LOAD], c[C_X_BANK_SHIFT], COL_X_ACC),
    ] {
        let len = s.queries;
        let mv = ld + sh;
        let stay = E::ONE - mv;
        for i in 0..len {
            let tgt = if i + 1 < len {
                mv * cur[base + i + 1] + stay * cur[base + i]
            } else {
                sh * cur[base] + ld * cur[src_col] + stay * cur[base + i]
            };
            out[k] = next[base + i] - tgt;
            k += 1;
        }
    }
    debug_assert_eq!(k, s.num_constraints);
}

// ============================================================================================== //
// 3. Unified schedule & witness builder                                                          //
// ============================================================================================== //

/// Decoded, unbatched witness data for one inner [`StarkProofRpo`].
struct InnerWitness {
    stmt: RpoStatement,
    trace_root: Digest,
    comp_root: Digest,
    ood_trace: Vec<Fp3>,
    ood_trace_next: Vec<Fp3>,
    ood_comp: Vec<Fp3>,
    fri_roots: Vec<Digest>,
    fri_rem: Vec<Fp3>,
    pow_nonce: Fp,
    // Pre-expanded per-query openings & paths (length `queries`).
    trace_leaves: Vec<Vec<Fp>>,
    trace_paths: Vec<Vec<Digest>>,
    comp_leaves: Vec<Vec<Fp3>>,
    comp_paths: Vec<Vec<Digest>>,
    fri_leaves: Vec<Vec<[Fp3; 2]>>, // [query][layer]
    fri_paths: Vec<Vec<Vec<Digest>>>,
    // Precomputed inverses checked in-circuit.
    z: Fp3,
    zg: Fp3,
    query_pos: Vec<usize>,
    query_x: Vec<Fp>,
    query_squeezed: Vec<Fp>,
}

fn extract_witness(
    stmt: &RpoStatement,
    proof: &StarkProofRpo,
    params: &StarkParams,
) -> Result<InnerWitness, StarkError> {
    let air = RpoStatementAir { statement: *stmt };
    let lay = Layout::new(&air, params)?;
    let trace_root = digest_from_bytes(&proof.trace_root)
        .ok_or(StarkError::InvalidTrace("non-canonical trace_root"))?;
    let comp_root = digest_from_bytes(&proof.composition_root)
        .ok_or(StarkError::InvalidTrace("non-canonical comp_root"))?;
    let fri_roots: Vec<Digest> = proof
        .fri_roots
        .iter()
        .map(|b| digest_from_bytes(b).ok_or(StarkError::InvalidTrace("non-canonical fri_root")))
        .collect::<Result<_, _>>()?;
    let pow_nonce = Fp::from_canonical(proof.pow_nonce)
        .ok_or(StarkError::InvalidTrace("non-canonical pow_nonce"))?;
    let half = lay.lde / 2;
    let depth0 = half.trailing_zeros() as usize;
    if proof.ood_trace.len() != lay.width
        || proof.ood_trace_next.len() != lay.width
        || proof.ood_composition.len() != lay.chunks
        || proof.fri_roots.len() != lay.fri_layers
        || proof.fri_remainder.len() != lay.remainder_len
        || proof.fri.len() != lay.fri_layers
    {
        return Err(StarkError::InvalidTrace("malformed inner proof dimensions"));
    }

    // Replay RpoTranscript to get exact `z`, squeezed query `Fp`s, and `positions`.
    let mut tr = lay.init_transcript::<_, RpoTranscript>(&air, params);
    tr.absorb_elements(&trace_root);
    for _ in 0..lay.num_constraints + lay.boundaries.len() {
        let _ = tr.draw_fp3();
    }
    tr.absorb_elements(&comp_root);
    let z = tr.draw_fp3();
    if z.pow(lay.n as u64) == Fp3::ONE
        || z.pow(lay.lde as u64) == Fp3::from(lay.offset.pow(lay.lde as u64))
    {
        return Err(StarkError::InvalidTrace("degenerate OOD challenge z"));
    }
    let zg = z.mul_base(lay.g);
    let mut ood_elems = Vec::new();
    for e in proof
        .ood_trace
        .iter()
        .chain(&proof.ood_trace_next)
        .chain(&proof.ood_composition)
    {
        ood_elems.extend_from_slice(&e.0);
    }
    tr.absorb_elements(&ood_elems);
    for _ in 0..(2 * lay.width + lay.chunks) {
        let _ = tr.draw_fp3();
    }
    for r in &fri_roots {
        let _ = tr.draw_fp3();
        tr.absorb_elements(r);
    }
    let _ = tr.draw_fp3();
    let mut rem_elems = Vec::new();
    for c in &proof.fri_remainder {
        rem_elems.extend_from_slice(&c.0);
    }
    tr.absorb_elements(&rem_elems);
    if !tr.check_pow(proof.pow_nonce, params.grinding_bits) {
        return Err(StarkError::InvalidTrace("inner PoW failed"));
    }
    let mut query_squeezed = Vec::with_capacity(params.queries);
    let mut query_pos = Vec::with_capacity(params.queries);
    let mut query_x = Vec::with_capacity(params.queries);
    for _ in 0..params.queries {
        let v = tr.draw_fp();
        let p = (v.value() as usize) & (half - 1);
        query_squeezed.push(v);
        query_pos.push(p);
        query_x.push(lay.offset * lay.w.pow(p as u64));
    }

    let mut layer_leaves = Vec::with_capacity(lay.fri_layers);
    let mut sz = half;
    for _ in 0..lay.fri_layers {
        layer_leaves.push(sz / 2);
        sz /= 2;
    }
    let leaves = query_leaves(&query_pos, &layer_leaves);
    let decode_proof = |ps: &[[u8; 32]]| -> Result<Vec<Digest>, StarkError> {
        ps.iter()
            .map(|b| digest_from_bytes(b).ok_or(StarkError::InvalidTrace("bad Merkle node")))
            .collect()
    };

    let comp_w = lay.chunks + 1;
    let expected_trace_vals = leaves[0]
        .len()
        .checked_mul(2)
        .and_then(|v| v.checked_mul(INNER_W));
    let expected_comp_vals = leaves[0]
        .len()
        .checked_mul(2)
        .and_then(|v| v.checked_mul(comp_w));
    if expected_trace_vals != Some(proof.trace.values.len())
        || expected_comp_vals != Some(proof.composition.values.len())
        || proof
            .fri
            .iter()
            .enumerate()
            .any(|(k, opening)| leaves[k + 1].len().checked_mul(2) != Some(opening.values.len()))
    {
        return Err(StarkError::InvalidTrace(
            "malformed inner proof opening vector lengths",
        ));
    }

    let trace_stride = 2usize
        .checked_mul(INNER_W)
        .ok_or(StarkError::InvalidTrace("trace stride overflow"))?;
    let comp_stride = 2usize
        .checked_mul(comp_w)
        .ok_or(StarkError::InvalidTrace("composition stride overflow"))?;

    let mut trace_entries: Vec<(usize, Vec<Fp>)> = Vec::with_capacity(leaves[0].len());
    for (i, &idx) in leaves[0].iter().enumerate() {
        let start = i
            .checked_mul(trace_stride)
            .ok_or(StarkError::InvalidTrace("trace index overflow"))?;
        let end = start
            .checked_add(trace_stride)
            .ok_or(StarkError::InvalidTrace("trace index overflow"))?;
        let slice = proof
            .trace
            .values
            .get(start..end)
            .ok_or(StarkError::InvalidTrace("truncated trace opening values"))?;
        trace_entries.push((idx, slice.to_vec()));
    }
    let trace_exp = expand_batch_paths(
        &trace_root,
        depth0,
        &trace_entries,
        &decode_proof(&proof.trace.proof)?,
    )
    .ok_or(StarkError::InvalidTrace("trace Merkle expansion failed"))?;

    let mut comp_entries: Vec<(usize, Vec<Fp>)> = Vec::with_capacity(leaves[0].len());
    for (i, &idx) in leaves[0].iter().enumerate() {
        let start = i
            .checked_mul(comp_stride)
            .ok_or(StarkError::InvalidTrace("composition index overflow"))?;
        let end = start
            .checked_add(comp_stride)
            .ok_or(StarkError::InvalidTrace("composition index overflow"))?;
        let slice = proof
            .composition
            .values
            .get(start..end)
            .ok_or(StarkError::InvalidTrace(
                "truncated composition opening values",
            ))?;
        let fps = slice.iter().flat_map(|e| e.0).collect();
        comp_entries.push((idx, fps));
    }
    let comp_exp = expand_batch_paths(
        &comp_root,
        depth0,
        &comp_entries,
        &decode_proof(&proof.composition.proof)?,
    )
    .ok_or(StarkError::InvalidTrace("comp Merkle expansion failed"))?;

    let mut fri_exp_all = Vec::with_capacity(lay.fri_layers);
    for (k, opening) in proof.fri.iter().enumerate() {
        let layer_idx_list = leaves
            .get(k + 1)
            .ok_or(StarkError::InvalidTrace("missing FRI leaf index layer"))?;
        let mut entries: Vec<(usize, Vec<Fp>)> = Vec::with_capacity(layer_idx_list.len());
        for (i, &idx) in layer_idx_list.iter().enumerate() {
            let start = i
                .checked_mul(2)
                .ok_or(StarkError::InvalidTrace("FRI index overflow"))?;
            let end = start
                .checked_add(2)
                .ok_or(StarkError::InvalidTrace("FRI index overflow"))?;
            let slice = opening
                .values
                .get(start..end)
                .ok_or(StarkError::InvalidTrace("truncated FRI opening values"))?;
            let fps = slice.iter().flat_map(|e| e.0).collect();
            entries.push((idx, fps));
        }
        let depth_k = layer_leaves[k].trailing_zeros() as usize;
        let exp = expand_batch_paths(
            &fri_roots[k],
            depth_k,
            &entries,
            &decode_proof(&opening.proof)?,
        )
        .ok_or(StarkError::InvalidTrace("FRI Merkle expansion failed"))?;
        fri_exp_all.push(exp);
    }

    let mut trace_leaves = Vec::with_capacity(params.queries);
    let mut trace_paths = Vec::with_capacity(params.queries);
    let mut comp_leaves = Vec::with_capacity(params.queries);
    let mut comp_paths = Vec::with_capacity(params.queries);
    let mut fri_leaves = Vec::with_capacity(params.queries);
    let mut fri_paths = Vec::with_capacity(params.queries);
    for &p in &query_pos {
        let i0 = leaves[0]
            .binary_search(&p)
            .map_err(|_| StarkError::InvalidTrace("missing trace query leaf"))?;
        trace_leaves.push(
            trace_entries
                .get(i0)
                .ok_or(StarkError::InvalidTrace("missing trace leaf entry"))?
                .1
                .clone(),
        );
        trace_paths.push(
            trace_exp
                .get(i0)
                .ok_or(StarkError::InvalidTrace("missing trace leaf path"))?
                .clone(),
        );
        let c_start = i0
            .checked_mul(comp_stride)
            .ok_or(StarkError::InvalidTrace("composition index overflow"))?;
        let c_end = c_start
            .checked_add(comp_stride)
            .ok_or(StarkError::InvalidTrace("composition index overflow"))?;
        let comp_slice =
            proof
                .composition
                .values
                .get(c_start..c_end)
                .ok_or(StarkError::InvalidTrace(
                    "truncated composition opening values",
                ))?;
        comp_leaves.push(comp_slice.to_vec());
        comp_paths.push(
            comp_exp
                .get(i0)
                .ok_or(StarkError::InvalidTrace("missing composition path"))?
                .clone(),
        );
        let mut fl = Vec::with_capacity(lay.fri_layers);
        let mut fp = Vec::with_capacity(lay.fri_layers);
        let mut pos = p;
        for (k, opening) in proof.fri.iter().enumerate() {
            let leaf = pos % layer_leaves[k];
            let ik = leaves
                .get(k + 1)
                .ok_or(StarkError::InvalidTrace("missing FRI leaf layer"))?
                .binary_search(&leaf)
                .map_err(|_| StarkError::InvalidTrace("missing FRI query leaf"))?;
            let f0_idx = ik
                .checked_mul(2)
                .ok_or(StarkError::InvalidTrace("FRI leaf index overflow"))?;
            let f1_idx = f0_idx
                .checked_add(1)
                .ok_or(StarkError::InvalidTrace("FRI leaf index overflow"))?;
            let f0 = *opening
                .values
                .get(f0_idx)
                .ok_or(StarkError::InvalidTrace("missing FRI leaf value 0"))?;
            let f1 = *opening
                .values
                .get(f1_idx)
                .ok_or(StarkError::InvalidTrace("missing FRI leaf value 1"))?;
            fl.push([f0, f1]);
            fp.push(
                fri_exp_all
                    .get(k)
                    .and_then(|v| v.get(ik))
                    .ok_or(StarkError::InvalidTrace("missing FRI expansion path"))?
                    .clone(),
            );
            pos = leaf;
        }
        fri_leaves.push(fl);
        fri_paths.push(fp);
    }

    Ok(InnerWitness {
        stmt: *stmt,
        trace_root,
        comp_root,
        ood_trace: proof.ood_trace.clone(),
        ood_trace_next: proof.ood_trace_next.clone(),
        ood_comp: proof.ood_composition.clone(),
        fri_roots,
        fri_rem: proof.fri_remainder.clone(),
        pow_nonce,
        trace_leaves,
        trace_paths,
        comp_leaves,
        comp_paths,
        fri_leaves,
        fri_paths,
        z,
        zg,
        query_pos,
        query_x,
        query_squeezed,
    })
}

/// Public-statement boundary pin recorded inside a single inner-proof schedule.
#[derive(Clone, Copy, Debug)]
struct StmtPin {
    row_offset: usize,
    is_end: bool,
    limb: usize,
}

#[derive(Clone, Copy)]
struct StepCtrl {
    bits: [Fp; NUM_CTRL],
    wit: Fp,
    bit: Fp,
    hi_is_max: Fp,
    free_sib: Digest,
}

impl StepCtrl {
    fn empty() -> Self {
        Self {
            bits: [Fp::ZERO; NUM_CTRL],
            wit: Fp::ZERO,
            bit: Fp::ZERO,
            hi_is_max: Fp::ZERO,
            free_sib: [Fp::ZERO; 4],
        }
    }
    fn set(&mut self, idx: usize) {
        self.bits[idx] = Fp::ONE;
    }
    fn fp_src(&mut self, src: FpSrc) {
        match src {
            FpSrc::Wit => self.set(C_FP_SRC_WIT),
            FpSrc::Const => self.set(C_FP_SRC_CONST),
            FpSrc::RpoOut => self.set(C_FP_SRC_RPO_OUT),
            FpSrc::XCur => self.set(C_FP_SRC_X_CUR),
        }
    }
    fn fp3_src(&mut self, src: Fp3Src) {
        self.set(C_FP3_SRC_BASE + src.index());
    }
    fn wr_reg(&mut self, r: Reg) {
        debug_assert!((r as usize) >= 3);
        self.set(C_WR_REG_BASE + (r as usize - 3));
    }
    fn bank_load(&mut self, b: Fp3Bank) {
        self.set(C_FP3_BANK_LOAD_BASE + b as usize);
    }
    fn bank_shift(&mut self, b: Fp3Bank) {
        self.set(C_FP3_BANK_SHIFT_BASE + b as usize);
    }
}

/// Deterministic machine simulator that records both the periodic control columns and (when a
/// witness is supplied) the exact execution trace columns.
struct Builder<'a> {
    s: &'a Shape,
    record_ctrl: bool,
    record_trace: bool,
    ctrl: Vec<Vec<Fp>>,
    cols: Vec<Vec<Fp>>,
    state: Vec<Fp>,
    row: usize,
    pins: Vec<StmtPin>,
    pins_count: usize,
    // Track how many elements are currently buffered in `rpo_out` for streaming squeezes.
    rpo_out_rem: usize,
}

impl<'a> Builder<'a> {
    fn new(s: &'a Shape, record_ctrl: bool, record_trace: bool) -> Self {
        let ctrl = if record_ctrl {
            vec![Vec::new(); NUM_CTRL]
        } else {
            Vec::new()
        };
        let cols = if record_trace {
            vec![Vec::new(); s.width]
        } else {
            Vec::new()
        };
        Self {
            s,
            record_ctrl,
            record_trace,
            ctrl,
            cols,
            state: vec![Fp::ZERO; s.width],
            row: 0,
            pins: Vec::new(),
            pins_count: 0,
            rpo_out_rem: 0,
        }
    }

    fn emit(&mut self, step: StepCtrl) {
        let r = self.row;
        let round_idx = r % CYCLE;
        if self.record_ctrl {
            for (col, &v) in self.ctrl.iter_mut().zip(&step.bits) {
                col.push(v);
            }
        }
        if self.record_trace {
            self.state[COL_WIT] = step.wit;
            self.state[COL_BIT] = step.bit;
            self.state[COL_HI_IS_MAX] = step.hi_is_max;
            for (col, &v) in self.cols.iter_mut().zip(&self.state) {
                col.push(v);
            }
            self.advance(&step, round_idx);
        }
        self.row += 1;
    }

    fn noop(&mut self) {
        self.emit(StepCtrl::empty());
    }

    fn advance(&mut self, step: &StepCtrl, round_idx: usize) {
        let cur = &self.state;
        let c = &step.bits;
        let c_fp = c[C_FP];
        let cap_delta = c[C_CAP_DELTA];
        let mut next = vec![Fp::ZERO; self.s.width];

        // 2. bus_fp (needed for buf_eff / fbuf_eff forwarding)
        let bus_fp = if c[C_FP_SRC_WIT] == Fp::ONE {
            cur[COL_WIT]
        } else if c[C_FP_SRC_CONST] == Fp::ONE {
            c_fp
        } else if c[C_FP_SRC_RPO_OUT] == Fp::ONE {
            cur[COL_RPO_OUT]
        } else if c[C_FP_SRC_X_CUR] == Fp::ONE {
            cur[COL_X_CUR]
        } else {
            Fp::ZERO
        };

        let mut buf_eff = [Fp::ZERO; 8];
        if c[C_BUF_PUSH] == Fp::ONE {
            buf_eff[..7].copy_from_slice(&cur[COL_BUF + 1..COL_BUF + 8]);
            buf_eff[7] = bus_fp;
        } else {
            buf_eff.copy_from_slice(&cur[COL_BUF..COL_BUF + 8]);
        }

        // 1. RPO state
        let sv_save = c[C_RPO_SAVE] == Fp::ONE;
        let sv_at = |j: usize| {
            if sv_save {
                cur[COL_RPO + j]
            } else {
                cur[COL_SAVED_RPO + j]
            }
        };
        if round_idx < NUM_ROUNDS {
            let mut st = [Fp::ZERO; STATE_WIDTH];
            st.copy_from_slice(&cur[COL_RPO..COL_RPO + STATE_WIDTH]);
            rpo::apply_round(&mut st, round_idx);
            next[COL_RPO..COL_RPO + STATE_WIDTH].copy_from_slice(&st);
        } else if c[C_RPO_INIT] == Fp::ONE {
            next[COL_RPO..COL_RPO + 8].copy_from_slice(&buf_eff);
            next[COL_RPO + 8] = cap_delta;
            next[COL_RPO + 9] = Fp::new(DOMAIN_RPO_STARK_TRANSCRIPT);
        } else if c[C_RPO_ABSORB] == Fp::ONE {
            next[COL_RPO..COL_RPO + 8].copy_from_slice(&buf_eff);
            next[COL_RPO + 8] = sv_at(8) + cap_delta;
            for j in 9..12 {
                next[COL_RPO + j] = sv_at(j);
            }
        } else if c[C_RPO_SQUEEZE] == Fp::ONE {
            for j in 0..12 {
                next[COL_RPO + j] = sv_at(j);
            }
        } else if c[C_RPO_HASH_START] == Fp::ONE {
            next[COL_RPO..COL_RPO + 8].copy_from_slice(&buf_eff);
            next[COL_RPO + 8] = cap_delta;
            next[COL_RPO + 9] = Fp::new(DOMAIN_RPO_STARK_LEAF);
            next[COL_RPO + 10] = Fp::ONE;
        } else if c[C_RPO_MERKLE] == Fp::ONE {
            let b = cur[COL_BIT];
            for j in 0..4 {
                if b == Fp::ZERO {
                    next[COL_RPO + j] = sv_at(j);
                    next[COL_RPO + 4 + j] = cur[COL_BUF + j];
                } else {
                    next[COL_RPO + j] = cur[COL_BUF + j];
                    next[COL_RPO + 4 + j] = sv_at(j);
                }
            }
            next[COL_RPO + 9] = Fp::new(DOMAIN_RPO_STARK_NODE);
        } else {
            next[COL_RPO..COL_RPO + 12].copy_from_slice(&cur[COL_RPO..COL_RPO + 12]);
        }
        if sv_save {
            next[COL_SAVED_RPO..COL_SAVED_RPO + 12].copy_from_slice(&cur[COL_RPO..COL_RPO + 12]);
        } else {
            next[COL_SAVED_RPO..COL_SAVED_RPO + 12]
                .copy_from_slice(&cur[COL_SAVED_RPO..COL_SAVED_RPO + 12]);
        }

        // 3. rpo_out
        if c[C_RPO_OUT_LATCH] == Fp::ONE {
            next[COL_RPO_OUT..COL_RPO_OUT + 8].copy_from_slice(&cur[COL_RPO..COL_RPO + 8]);
        } else if c[C_RPO_OUT_SHIFT] == Fp::ONE {
            next[COL_RPO_OUT..COL_RPO_OUT + 7]
                .copy_from_slice(&cur[COL_RPO_OUT + 1..COL_RPO_OUT + 8]);
        } else {
            next[COL_RPO_OUT..COL_RPO_OUT + 8].copy_from_slice(&cur[COL_RPO_OUT..COL_RPO_OUT + 8]);
        }

        // 4. buf
        if c[C_BUF_PUSH] == Fp::ONE {
            next[COL_BUF..COL_BUF + 7].copy_from_slice(&cur[COL_BUF + 1..COL_BUF + 8]);
            next[COL_BUF + 7] = bus_fp;
        } else if c[C_BUF_LOAD_FREE] == Fp::ONE {
            next[COL_BUF..COL_BUF + 4].copy_from_slice(&step.free_sib);
            next[COL_BUF + 4..COL_BUF + 8].copy_from_slice(&cur[COL_BUF + 4..COL_BUF + 8]);
        } else {
            next[COL_BUF..COL_BUF + 8].copy_from_slice(&cur[COL_BUF..COL_BUF + 8]);
        }

        // 5. fp3_buf
        if c[C_FP3_PACK] == Fp::ONE {
            next[COL_FP3_BUF] = cur[COL_FP3_BUF + 1];
            next[COL_FP3_BUF + 1] = cur[COL_FP3_BUF + 2];
            next[COL_FP3_BUF + 2] = bus_fp;
        } else {
            next[COL_FP3_BUF..COL_FP3_BUF + 3].copy_from_slice(&cur[COL_FP3_BUF..COL_FP3_BUF + 3]);
        }

        // 6. decomp
        let bit = cur[COL_BIT];
        let two = Fp::new(2);
        next[COL_LO_ACC] = if c[C_DECOMP_INIT] == Fp::ONE {
            Fp::ZERO
        } else if c[C_DECOMP_LO] == Fp::ONE {
            cur[COL_LO_ACC] * two + bit
        } else {
            cur[COL_LO_ACC]
        };
        next[COL_HI_ACC] = if c[C_DECOMP_INIT] == Fp::ONE {
            Fp::ZERO
        } else if c[C_DECOMP_HI] == Fp::ONE {
            cur[COL_HI_ACC] * two + bit
        } else {
            cur[COL_HI_ACC]
        };
        next[COL_POS_ACC] = if c[C_DECOMP_INIT] == Fp::ONE {
            Fp::ZERO
        } else if c[C_DECOMP_POS] == Fp::ONE {
            cur[COL_POS_ACC] * two + bit
        } else {
            cur[COL_POS_ACC]
        };
        next[COL_X_ACC] = if c[C_DECOMP_INIT] == Fp::ONE {
            Fp::ONE
        } else if c[C_DECOMP_POS] == Fp::ONE {
            cur[COL_X_ACC].square()
                * (if bit == Fp::ONE {
                    self.s.inner_w
                } else {
                    Fp::ONE
                })
        } else if c[C_DECOMP_X_OFF] == Fp::ONE {
            cur[COL_X_ACC] * self.s.inner_offset
        } else {
            cur[COL_X_ACC]
        };

        // 7. merkle pos/pow2
        if c[C_M_INIT] == Fp::ONE {
            next[COL_M_POS] = Fp::ZERO;
            next[COL_M_POW2] = Fp::ONE;
        } else if c[C_M_STEP] == Fp::ONE {
            next[COL_M_POS] = cur[COL_M_POS] + bit * cur[COL_M_POW2];
            next[COL_M_POW2] = cur[COL_M_POW2] * two;
        } else {
            next[COL_M_POS] = cur[COL_M_POS];
            next[COL_M_POW2] = cur[COL_M_POW2];
        }

        // 8. pos_cur / x_cur
        if c[C_POS_LD_BANK] == Fp::ONE {
            next[COL_POS_CUR] = cur[self.s.pos_bank_col];
            next[COL_X_CUR] = cur[self.s.x_bank_col];
        } else if c[C_POS_CHK_FRI] == Fp::ONE {
            next[COL_POS_CUR] = cur[COL_M_POS];
            let sq = cur[COL_X_CUR].square();
            next[COL_X_CUR] = if bit == Fp::ONE { -sq } else { sq };
        } else if c[C_X_SQ] == Fp::ONE {
            next[COL_POS_CUR] = cur[COL_POS_CUR];
            next[COL_X_CUR] = cur[COL_X_CUR].square();
        } else {
            next[COL_POS_CUR] = cur[COL_POS_CUR];
            next[COL_X_CUR] = cur[COL_X_CUR];
        }

        // 9. roots
        if c[C_WR_TRACE_ROOT] == Fp::ONE {
            next[COL_TRACE_ROOT..COL_TRACE_ROOT + 4].copy_from_slice(&cur[COL_BUF..COL_BUF + 4]);
        } else {
            next[COL_TRACE_ROOT..COL_TRACE_ROOT + 4]
                .copy_from_slice(&cur[COL_TRACE_ROOT..COL_TRACE_ROOT + 4]);
        }
        if c[C_WR_COMP_ROOT] == Fp::ONE {
            next[COL_COMP_ROOT..COL_COMP_ROOT + 4].copy_from_slice(&cur[COL_BUF..COL_BUF + 4]);
        } else {
            next[COL_COMP_ROOT..COL_COMP_ROOT + 4]
                .copy_from_slice(&cur[COL_COMP_ROOT..COL_COMP_ROOT + 4]);
        }

        // 10. bus_fp3
        let mut bus_fp3 = [Fp::ZERO; 3];
        for r_idx in 0..NUM_REGS {
            if c[C_FP3_SRC_BASE + r_idx] == Fp::ONE {
                bus_fp3 = read_fp3(cur, COL_REGS + r_idx * 3);
            }
        }
        let fbuf_eff = if c[C_FP3_PACK] == Fp::ONE {
            [cur[COL_FP3_BUF + 1], cur[COL_FP3_BUF + 2], bus_fp]
        } else {
            read_fp3(cur, COL_FP3_BUF)
        };
        if c[C_FP3_SRC_BASE + NUM_REGS] == Fp::ONE {
            bus_fp3 = fbuf_eff;
        }
        if c[C_FP3_SRC_BASE + NUM_REGS + 1] == Fp::ONE {
            bus_fp3 = [bus_fp, Fp::ZERO, Fp::ZERO];
        }
        for b_idx in 0..NUM_FP3_BANKS {
            if c[C_FP3_SRC_BASE + NUM_REGS + 2 + b_idx] == Fp::ONE {
                bus_fp3 = read_fp3(cur, self.s.fp3_bank_cols[b_idx]);
            }
        }

        // 11. ALU & regs
        let acc = read_fp3(cur, Shape::reg_col(Reg::Acc));
        let op_a = read_fp3(cur, Shape::reg_col(Reg::OpA));
        let op_b = read_fp3(cur, Shape::reg_col(Reg::OpB));
        let next_acc = if c[C_ALU_ZERO] == Fp::ONE {
            [Fp::ZERO; 3]
        } else if c[C_ALU_SET] == Fp::ONE {
            bus_fp3
        } else if c[C_ALU_ADD] == Fp::ONE {
            fp3_add(acc, bus_fp3)
        } else if c[C_ALU_SUB] == Fp::ONE {
            fp3_sub(acc, bus_fp3)
        } else if c[C_ALU_ADD_C] == Fp::ONE {
            [acc[0] + c_fp, acc[1], acc[2]]
        } else if c[C_ALU_SCALE] == Fp::ONE {
            fp3_add(acc, fp3_scale(bus_fp3, c_fp))
        } else if c[C_ALU_MUL] == Fp::ONE {
            fp3_mul(op_a, op_b)
        } else if c[C_ALU_MADD] == Fp::ONE {
            fp3_add(acc, fp3_mul(op_a, bus_fp3))
        } else if c[C_ALU_MUL_A] == Fp::ONE {
            fp3_mul(acc, op_a)
        } else if c[C_ALU_MUL_C] == Fp::ONE {
            fp3_scale(acc, c_fp)
        } else if c[C_ALU_SQ] == Fp::ONE {
            fp3_mul(acc, acc)
        } else if c[C_ALU_POW7] == Fp::ONE {
            fp3_pow7(acc)
        } else if c[C_ALU_HORNER_C] == Fp::ONE {
            let mut v = fp3_mul(acc, op_a);
            v[0] += c_fp;
            v
        } else {
            acc
        };
        next[COL_REGS..COL_REGS + 3].copy_from_slice(&next_acc);
        let na = if c[C_LD_A_NEXT_ACC] == Fp::ONE {
            next_acc
        } else if c[C_LD_OP_A] == Fp::ONE {
            bus_fp3
        } else {
            op_a
        };
        next[COL_REGS + 3..COL_REGS + 6].copy_from_slice(&na);
        let nb = if c[C_LD_OP_B] == Fp::ONE {
            bus_fp3
        } else {
            op_b
        };
        next[COL_REGS + 6..COL_REGS + 9].copy_from_slice(&nb);
        let wr_na = c[C_WR_NEXT_ACC] == Fp::ONE;
        for r_idx in 3..NUM_REGS {
            let col = COL_REGS + r_idx * 3;
            let v = if c[C_WR_REG_BASE + (r_idx - 3)] == Fp::ONE {
                if wr_na { next_acc } else { bus_fp3 }
            } else {
                read_fp3(cur, col)
            };
            next[col..col + 3].copy_from_slice(&v);
        }

        // 12. Fp3 banks
        for b_idx in 0..NUM_FP3_BANKS {
            let len = self.s.fp3_bank_lens[b_idx];
            let base = self.s.fp3_bank_cols[b_idx];
            let ld = c[C_FP3_BANK_LOAD_BASE + b_idx] == Fp::ONE;
            let sh = c[C_FP3_BANK_SHIFT_BASE + b_idx] == Fp::ONE;
            if ld || sh {
                for i in 0..len - 1 {
                    let v = read_fp3(cur, base + (i + 1) * 3);
                    next[base + i * 3..base + (i + 1) * 3].copy_from_slice(&v);
                }
                let last = if ld { bus_fp3 } else { read_fp3(cur, base) };
                next[base + (len - 1) * 3..base + len * 3].copy_from_slice(&last);
            } else {
                next[base..base + len * 3].copy_from_slice(&cur[base..base + len * 3]);
            }
        }

        // 13. fri_r bank
        {
            let len = self.s.fri_r_len;
            let base = self.s.fri_r_col;
            let ld = c[C_FRI_R_LOAD] == Fp::ONE;
            let sh = c[C_FRI_R_SHIFT] == Fp::ONE;
            if ld || sh {
                for i in 0..len - 1 {
                    next[base + i * 4..base + (i + 1) * 4]
                        .copy_from_slice(&cur[base + (i + 1) * 4..base + (i + 2) * 4]);
                }
                let src = if ld { COL_BUF } else { base };
                next[base + (len - 1) * 4..base + len * 4].copy_from_slice(&cur[src..src + 4]);
            } else {
                next[base..base + len * 4].copy_from_slice(&cur[base..base + len * 4]);
            }
        }

        // 14. pos_bank & x_bank
        for (base, ld_i, sh_i, src_col) in [
            (
                self.s.pos_bank_col,
                C_POS_BANK_LOAD,
                C_POS_BANK_SHIFT,
                COL_POS_ACC,
            ),
            (self.s.x_bank_col, C_X_BANK_LOAD, C_X_BANK_SHIFT, COL_X_ACC),
        ] {
            let len = self.s.queries;
            let ld = c[ld_i] == Fp::ONE;
            let sh = c[sh_i] == Fp::ONE;
            if ld || sh {
                for i in 0..len - 1 {
                    next[base + i] = cur[base + i + 1];
                }
                next[base + len - 1] = if ld { cur[src_col] } else { cur[base] };
            } else {
                next[base..base + len].copy_from_slice(&cur[base..base + len]);
            }
        }

        self.state = next;
    }

    // ---- High-level instruction helpers ----

    fn push_buf_const(&mut self, val: Fp) {
        let mut st = StepCtrl::empty();
        st.fp_src(FpSrc::Const);
        st.bits[C_FP] = val;
        st.set(C_BUF_PUSH);
        self.emit(st);
    }

    fn push_buf_and_pack_wit(&mut self, val: Fp) {
        let mut st = StepCtrl::empty();
        st.fp_src(FpSrc::Wit);
        st.wit = val;
        st.set(C_BUF_PUSH);
        st.set(C_FP3_PACK);
        self.emit(st);
    }

    fn align_to_cycle_end(&mut self) {
        while self.row % CYCLE != CYCLE - 1 {
            self.noop();
        }
    }

    fn fire_rpo_and_save(&mut self, mode: usize, cap_delta: Fp, extra: impl FnOnce(&mut StepCtrl)) {
        self.align_to_cycle_end();
        let mut st = StepCtrl::empty();
        st.set(mode);
        st.bits[C_CAP_DELTA] = cap_delta;
        extra(&mut st);
        self.emit(st);
        // Run the 7 rounds and save the resulting 12-element state into `saved_rpo`.
        self.align_to_cycle_end();
        let mut sv = StepCtrl::empty();
        sv.set(C_RPO_SAVE);
        sv.set(C_RPO_OUT_LATCH);
        self.emit(sv);
        self.rpo_out_rem = RATE_WIDTH;
    }

    /// Absorbs `len` elements into the RPO transcript sponge at full throughput (8 rows per
    /// 8-element block once aligned to a cycle boundary). Each element's `StepCtrl` is built by
    /// `build_one(builder, idx, &mut st)` (setting `fp_src`, `wit`/`C_FP`, `C_BUF_PUSH`, and
    /// optionally `C_FP3_PACK` + `bank_load` on limb 2 via `fbuf_eff` forwarding).
    fn absorb_fp_stream(
        &mut self,
        is_init: bool,
        cap_delta: u64,
        len: usize,
        mut build_one: impl FnMut(&mut Self, usize, &mut StepCtrl),
    ) {
        // Align to start of an 8-row cycle (`row % 8 == 0`) so all 8 pushes land in rows 0..=7
        // and the 8th push fires the RPO op simultaneously at row 7 via `buf_eff` forwarding.
        while !self.row.is_multiple_of(CYCLE) {
            self.noop();
        }
        let mut idx = 0usize;
        let mut first = true;
        loop {
            for slot in 0..RATE_WIDTH {
                let mut st = StepCtrl::empty();
                if idx < len {
                    build_one(self, idx, &mut st);
                    idx += 1;
                } else {
                    st.fp_src(FpSrc::Const);
                    st.bits[C_FP] = Fp::ZERO;
                    st.set(C_BUF_PUSH);
                }
                if slot == RATE_WIDTH - 1 {
                    let mode = if first && is_init {
                        C_RPO_INIT
                    } else {
                        C_RPO_ABSORB
                    };
                    if !first {
                        st.set(C_RPO_SAVE);
                    }
                    st.set(mode);
                    st.bits[C_CAP_DELTA] = if first { Fp::new(cap_delta) } else { Fp::ZERO };
                }
                self.emit(st);
            }
            first = false;
            if idx >= len {
                break;
            }
        }
        self.align_to_cycle_end();
        let mut sv = StepCtrl::empty();
        sv.set(C_RPO_SAVE);
        sv.set(C_RPO_OUT_LATCH);
        self.emit(sv);
        self.rpo_out_rem = RATE_WIDTH;
    }

    /// Absorbs a 4-element digest (from `wit`), latching it into `extra_latch` (e.g.
    /// `C_WR_TRACE_ROOT`, `C_WR_COMP_ROOT`, or `C_FRI_R_LOAD`) right when `buf[0..4]` holds it.
    fn absorb_digest_wit(&mut self, d: Digest, extra_latch: usize) {
        while !self.row.is_multiple_of(CYCLE) {
            self.noop();
        }
        for slot in 0..RATE_WIDTH {
            let mut st = StepCtrl::empty();
            if let Some(&limb) = d.get(slot) {
                st.fp_src(FpSrc::Wit);
                st.wit = limb;
            } else {
                st.fp_src(FpSrc::Const);
                st.bits[C_FP] = Fp::ZERO;
            }
            st.set(C_BUF_PUSH);
            if slot == 7 {
                st.set(C_RPO_ABSORB);
                st.bits[C_CAP_DELTA] = Fp::new(absorb_elements_cap_delta(4));
            }
            self.emit(st);
        }
        // Latch `buf[0..4]` into `extra_latch` on the very first round row (`buf` still holds it!).
        let mut lt = StepCtrl::empty();
        lt.set(extra_latch);
        self.emit(lt);
        self.align_to_cycle_end();
        let mut sv = StepCtrl::empty();
        sv.set(C_RPO_SAVE);
        sv.set(C_RPO_OUT_LATCH);
        self.emit(sv);
        self.rpo_out_rem = RATE_WIDTH;
    }

    /// Ensures `rpo_out[0]` holds the next squeezed element (triggering a squeeze permutation if
    /// all 8 buffered elements have been consumed).
    fn ensure_rpo_out(&mut self) {
        if self.rpo_out_rem == 0 {
            self.fire_rpo_and_save(C_RPO_SQUEEZE, Fp::ZERO, |_| {});
        }
    }

    fn squeeze_fp3_with(&mut self, extra_last: impl FnOnce(&mut StepCtrl)) {
        let mut extra = Some(extra_last);
        for limb in 0..3 {
            self.ensure_rpo_out();
            let mut st = StepCtrl::empty();
            st.fp_src(FpSrc::RpoOut);
            st.set(C_FP3_PACK);
            st.set(C_RPO_OUT_SHIFT);
            if limb == 2 {
                st.fp3_src(Fp3Src::Fp3Buf);
                if let Some(f) = extra.take() {
                    f(&mut st);
                }
            }
            self.emit(st);
            self.rpo_out_rem -= 1;
        }
    }

    fn squeeze_fp3_to_reg(&mut self, r: Reg) {
        self.squeeze_fp3_with(|st| match r {
            Reg::Acc => st.set(C_ALU_SET),
            Reg::OpA => st.set(C_LD_OP_A),
            Reg::OpB => st.set(C_LD_OP_B),
            _ => st.wr_reg(r),
        });
    }

    fn squeeze_fp3_to_bank(&mut self, b: Fp3Bank) {
        self.squeeze_fp3_with(|st| st.bank_load(b));
    }

    fn mov(&mut self, dst: Reg, src: Fp3Src) {
        let mut st = StepCtrl::empty();
        st.fp3_src(src);
        match dst {
            Reg::Acc => st.set(C_ALU_SET),
            Reg::OpA => st.set(C_LD_OP_A),
            Reg::OpB => st.set(C_LD_OP_B),
            _ => st.wr_reg(dst),
        }
        self.emit(st);
    }

    fn load_bank(&mut self, b: Fp3Bank, src: Fp3Src) {
        let mut st = StepCtrl::empty();
        st.fp3_src(src);
        st.bank_load(b);
        self.emit(st);
    }

    fn shift_bank(&mut self, b: Fp3Bank) {
        let mut st = StepCtrl::empty();
        st.bank_shift(b);
        self.emit(st);
    }

    fn alu_zero(&mut self) {
        let mut st = StepCtrl::empty();
        st.set(C_ALU_ZERO);
        self.emit(st);
    }

    fn alu_const(&mut self, v: Fp) {
        let mut st = StepCtrl::empty();
        st.fp_src(FpSrc::Const);
        st.bits[C_FP] = v;
        st.fp3_src(Fp3Src::LiftFp);
        st.set(C_ALU_SET);
        self.emit(st);
    }

    fn alu_add(&mut self, src: Fp3Src) {
        let mut st = StepCtrl::empty();
        st.fp3_src(src);
        st.set(C_ALU_ADD);
        self.emit(st);
    }

    fn alu_sub(&mut self, src: Fp3Src) {
        let mut st = StepCtrl::empty();
        st.fp3_src(src);
        st.set(C_ALU_SUB);
        self.emit(st);
    }

    fn alu_add_c(&mut self, v: Fp) {
        let mut st = StepCtrl::empty();
        st.bits[C_FP] = v;
        st.set(C_ALU_ADD_C);
        self.emit(st);
    }

    fn alu_mul_c(&mut self, v: Fp) {
        let mut st = StepCtrl::empty();
        st.bits[C_FP] = v;
        st.set(C_ALU_MUL_C);
        self.emit(st);
    }

    fn alu_sq(&mut self) {
        let mut st = StepCtrl::empty();
        st.set(C_ALU_SQ);
        self.emit(st);
    }

    fn alu_pow7(&mut self) {
        let mut st = StepCtrl::empty();
        st.set(C_ALU_POW7);
        self.emit(st);
    }

    fn alu_mul_regs(&mut self, a: Fp3Src, b: Fp3Src) {
        self.mov(Reg::OpA, a);
        self.mov(Reg::OpB, b);
        let mut st = StepCtrl::empty();
        st.set(C_ALU_MUL);
        self.emit(st);
    }

    fn alu_madd_reg(&mut self, accum: Reg, a: Fp3Src, b: Fp3Src) {
        self.alu_madd_reg_shift(accum, a, b, &[]);
    }

    fn alu_madd_reg_shift(&mut self, accum: Reg, a: Fp3Src, b: Fp3Src, shifts: &[Fp3Bank]) {
        self.mov(Reg::OpA, a);
        self.alu_madd_opa_shift(accum, b, shifts);
    }

    /// Accumulates `accum += OpA * b` (in 2 rows) and shifts `shifts`.
    fn alu_madd_opa_shift(&mut self, accum: Reg, b: Fp3Src, shifts: &[Fp3Bank]) {
        self.mov(Reg::Acc, Fp3Src::Reg(accum));
        let mut st = StepCtrl::empty();
        st.fp3_src(b);
        st.set(C_ALU_MADD);
        st.set(C_WR_NEXT_ACC);
        st.wr_reg(accum);
        for &bk in shifts {
            st.bank_shift(bk);
        }
        self.emit(st);
    }

    /// Loads `inv` into `OpA` via `fp3_buf`, asserts `Acc * OpA == 1`, and writes `OpA` to `dst`.
    fn invert_acc_into(&mut self, inv: Fp3, dst: Reg) {
        for (limb, &val) in inv.0.iter().enumerate() {
            let mut st = StepCtrl::empty();
            st.fp_src(FpSrc::Wit);
            st.wit = val;
            st.set(C_FP3_PACK);
            if limb == 2 {
                st.fp3_src(Fp3Src::Fp3Buf);
                st.set(C_LD_OP_A);
            }
            self.emit(st);
        }
        let mut st = StepCtrl::empty();
        st.set(C_ALU_INV_CHK);
        if dst != Reg::OpA {
            st.fp3_src(Fp3Src::Reg(Reg::OpA));
            if dst == Reg::Acc {
                st.set(C_ALU_SET);
            } else {
                st.wr_reg(dst);
            }
        }
        self.emit(st);
    }

    fn assert_acc_eq(&mut self, src: Fp3Src) {
        let mut st = StepCtrl::empty();
        st.fp3_src(src);
        st.set(C_ALU_EQ_CHK);
        self.emit(st);
    }

    /// Evaluates a degree-<8 base-field polynomial `coeffs` at `OpA` (which must hold `z^(n/8)`).
    fn horner8_into_acc(&mut self, coeffs: &[Fp]) {
        self.alu_zero();
        for &c_val in coeffs.iter().rev() {
            let mut st = StepCtrl::empty();
            st.bits[C_FP] = c_val;
            st.set(C_ALU_HORNER_C);
            self.emit(st);
        }
    }

    /// Walks `depth` Merkle levels starting from the leaf hash just placed in `rpo[0..4]` (after
    /// `rpo` finishes its current cycle), checks the root via `root_chk_ctrl`, and leaves
    /// `m_pos` holding the reconstructed LSB-first leaf index.
    fn walk_merkle(
        &mut self,
        depth: usize,
        leaf_idx: usize,
        path: &[Digest],
        root_chk_ctrl: usize,
    ) {
        let mut init = StepCtrl::empty();
        init.set(C_M_INIT);
        self.emit(init);
        for level in 0..depth {
            while self.row % CYCLE != CYCLE - 2 {
                self.noop();
            }
            let mut ld = StepCtrl::empty();
            ld.set(C_BUF_LOAD_FREE);
            ld.free_sib = path.get(level).copied().unwrap_or([Fp::ZERO; 4]);
            self.emit(ld);
            // At `r % 8 == 7`: forward the just-finished RPO digest from level - 1 (when level > 0)
            // straight into the next Merkle merge (8 rows per level instead of 16).
            let mut st = StepCtrl::empty();
            if level > 0 {
                st.set(C_RPO_SAVE);
            }
            st.set(C_RPO_MERKLE);
            st.set(C_M_STEP);
            st.bit = Fp::new(((leaf_idx >> level) & 1) as u64);
            self.emit(st);
        }
        if depth > 0 {
            self.align_to_cycle_end();
            let mut sv = StepCtrl::empty();
            sv.set(C_RPO_SAVE);
            self.emit(sv);
        }
        let mut chk = StepCtrl::empty();
        chk.set(root_chk_ctrl);
        self.emit(chk);
    }

    /// Emits the complete verification schedule for one inner proof (deterministic row count).
    fn emit_inner(&mut self, w: Option<&InnerWitness>, base_row: usize) {
        let s = self.s;
        let z = w.map_or(Fp3::ONE, |x| x.z);
        let zg = w.map_or(Fp3::ONE, |x| x.zg);
        let dummy_d = [Fp::ZERO; 4];

        // ---- Phase 1: RPO-256 Fiat-Shamir transcript ----
        let id_elems = pack_bytes_to_elements(RPO_STMT_AIR_ID.as_bytes());
        self.absorb_fp_stream(
            true,
            absorb_bytes_cap_delta(RPO_STMT_AIR_ID.len()),
            id_elems.len(),
            |_, i, st| {
                st.fp_src(FpSrc::Const);
                st.bits[C_FP] = id_elems[i];
                st.set(C_BUF_PUSH);
            },
        );

        // Public inputs: [steps, start[0..4], end[0..4]] (start/end pinned via boundaries!).
        self.absorb_fp_stream(false, absorb_elements_cap_delta(9), 9, |b, i, st| {
            if i == 0 {
                st.fp_src(FpSrc::Const);
                st.bits[C_FP] = Fp::new(s.inner_steps as u64);
                st.set(C_BUF_PUSH);
            } else {
                let is_end = i >= 5;
                let limb = if is_end { i - 5 } else { i - 1 };
                let val = w.map_or(Fp::ZERO, |x| {
                    if is_end {
                        x.stmt.end_digest[limb]
                    } else {
                        x.stmt.start_digest[limb]
                    }
                });
                b.pins_count += 1;
                if b.record_ctrl {
                    b.pins.push(StmtPin {
                        row_offset: b.row - base_row,
                        is_end,
                        limb,
                    });
                }
                st.fp_src(FpSrc::Wit);
                st.wit = val;
                st.set(C_BUF_PUSH);
            }
        });

        // Params (20 bytes) and shape (24 bytes: rows, width, num_constraints).
        let p_elems = pack_bytes_to_elements(&s.params_bytes);
        self.absorb_fp_stream(
            false,
            absorb_bytes_cap_delta(s.params_bytes.len()),
            p_elems.len(),
            |_, i, st| {
                st.fp_src(FpSrc::Const);
                st.bits[C_FP] = p_elems[i];
                st.set(C_BUF_PUSH);
            },
        );
        let mut shape_bytes = [0u8; 24];
        shape_bytes[0..8].copy_from_slice(&(s.inner_rows as u64).to_le_bytes());
        shape_bytes[8..16].copy_from_slice(&(INNER_W as u64).to_le_bytes());
        shape_bytes[16..24].copy_from_slice(&(INNER_CONSTR as u64).to_le_bytes());
        let sh_elems = pack_bytes_to_elements(&shape_bytes);
        self.absorb_fp_stream(
            false,
            absorb_bytes_cap_delta(shape_bytes.len()),
            sh_elems.len(),
            |_, i, st| {
                st.fp_src(FpSrc::Const);
                st.bits[C_FP] = sh_elems[i];
                st.set(C_BUF_PUSH);
            },
        );

        // trace_root -> squeeze alphas (bank A) & betas (bank An).
        self.absorb_digest_wit(w.map_or(dummy_d, |x| x.trace_root), C_WR_TRACE_ROOT);
        for _ in 0..INNER_CONSTR {
            self.squeeze_fp3_to_bank(Fp3Bank::A);
        }
        for _ in 0..INNER_BOUNDS {
            self.squeeze_fp3_to_bank(Fp3Bank::An);
        }

        // comp_root -> squeeze z.
        self.absorb_digest_wit(w.map_or(dummy_d, |x| x.comp_root), C_WR_COMP_ROOT);
        self.squeeze_fp3_to_reg(Reg::Z);

        // Absorb OOD values (ood_trace, ood_trace_next, ood_comp) & load into FIFO banks.
        let total_ood_fp = (2 * INNER_W + s.chunks) * 3;
        self.absorb_fp_stream(
            false,
            absorb_elements_cap_delta(total_ood_fp),
            total_ood_fp,
            |_, i, st| {
                let fp3_idx = i / 3;
                let limb = i % 3;
                let (bank, val) = if fp3_idx < INNER_W {
                    (
                        Fp3Bank::Ood,
                        w.map_or(Fp::ZERO, |x| x.ood_trace[fp3_idx].0[limb]),
                    )
                } else if fp3_idx < 2 * INNER_W {
                    (
                        Fp3Bank::OodN,
                        w.map_or(Fp::ZERO, |x| x.ood_trace_next[fp3_idx - INNER_W].0[limb]),
                    )
                } else {
                    (
                        Fp3Bank::OodC,
                        w.map_or(Fp::ZERO, |x| x.ood_comp[fp3_idx - 2 * INNER_W].0[limb]),
                    )
                };
                st.fp_src(FpSrc::Wit);
                st.wit = val;
                st.set(C_BUF_PUSH);
                st.set(C_FP3_PACK);
                if limb == 2 {
                    st.fp3_src(Fp3Src::Fp3Buf);
                    st.bank_load(bank);
                }
            },
        );

        // ---- Phase 2: OOD quotient check in Fp3 (uses alphas in A, betas in An) ----
        // `saved_rpo` and `rpo_out` stay completely frozen while Phase 2 runs!
        let log_n = s.inner_n.trailing_zeros() as usize;
        let log_blowup = s.inner_blowup.trailing_zeros() as usize;

        // z^(n/8) -> ZPow, z^n -> Tmp
        self.mov(Reg::Acc, Fp3Src::Reg(Reg::Z));
        for _ in 0..(log_n - 3) {
            self.alu_sq();
        }
        self.mov(Reg::ZPow, Fp3Src::Reg(Reg::Acc));
        for _ in 0..3 {
            self.alu_sq();
        }
        self.mov(Reg::Tmp, Fp3Src::Reg(Reg::Acc));

        // Check z^n != 1 and save inv_zn = (z^n - 1)^-1 -> Inv1.
        self.alu_add_c(-Fp::ONE);
        let inv_zn = (z.pow(s.inner_n as u64) - Fp3::ONE).inverse();
        self.invert_acc_into(inv_zn, Reg::Inv1);

        // Check z^lde != offset^lde.
        self.mov(Reg::Acc, Fp3Src::Reg(Reg::Tmp));
        for _ in 0..log_blowup {
            self.alu_sq();
        }
        let off_lde = s.inner_offset.pow(s.inner_lde as u64);
        self.alu_add_c(-off_lde);
        let inv_zlde = (z.pow(s.inner_lde as u64) - Fp3::from(off_lde)).inverse();
        self.invert_acc_into(inv_zlde, Reg::OpA);

        // excluded = prod_{r = inner_rows - 1 .. inner_n} (z - g^r) -> AtZ.
        self.alu_const(Fp::ONE);
        self.mov(Reg::OpA, Fp3Src::Reg(Reg::Acc));
        let mut gr = s.inner_g.pow((s.inner_rows - 1) as u64);
        for _ in (s.inner_rows - 1)..s.inner_n {
            self.mov(Reg::Acc, Fp3Src::Reg(Reg::Z));
            self.alu_add_c(-gr);
            let mut st = StepCtrl::empty();
            st.set(C_ALU_MUL_A);
            st.set(C_LD_A_NEXT_ACC);
            self.emit(st);
            gr *= s.inner_g;
        }
        // Z_T_inv = excluded * inv_zn -> Inv1.
        self.mov(Reg::OpB, Fp3Src::Reg(Reg::Inv1));
        {
            let mut st = StepCtrl::empty();
            st.set(C_ALU_MUL);
            self.emit(st);
        }
        self.mov(Reg::Inv1, Fp3Src::Reg(Reg::Acc));

        // Interpolate the 25 period-8 RPO periodic columns once (public constants).
        let per_polys: Vec<Vec<Fp>> = rpo_air::round_periodic_columns()
            .iter()
            .map(|cycle| poly::coset_interpolate(cycle, Fp::ONE))
            .collect();

        // Evaluate flag_at_z -> Flag.
        self.mov(Reg::OpA, Fp3Src::Reg(Reg::ZPow));
        self.horner8_into_acc(&per_polys[0]);
        self.mov(Reg::Flag, Fp3Src::Reg(Reg::Acc));

        // First half-round: s[i] = (MDS(ood_trace)[i] + ark1_at_z[i])^7 -> bank S12.
        for i in 0..STATE_WIDTH {
            self.mov(Reg::OpA, Fp3Src::Reg(Reg::ZPow));
            self.horner8_into_acc(&per_polys[1 + i]);
            for j in 0..STATE_WIDTH {
                let mut st = StepCtrl::empty();
                st.bits[C_FP] = Fp::new(MDS_ROW[(j + STATE_WIDTH - i) % STATE_WIDTH]);
                st.fp3_src(Fp3Src::Bank(Fp3Bank::Ood));
                st.set(C_ALU_SCALE);
                st.bank_shift(Fp3Bank::Ood);
                self.emit(st);
            }
            self.alu_pow7();
            self.load_bank(Fp3Bank::S12, Fp3Src::Reg(Reg::Acc));
        }

        // Second half-round + between + alpha batching -> H.
        self.alu_zero();
        self.mov(Reg::H, Fp3Src::Reg(Reg::Acc));
        let dom_stmt = Fp::new(DOMAIN_RPO_STARK_STMT);
        for i in 0..STATE_WIDTH {
            self.mov(Reg::OpA, Fp3Src::Reg(Reg::ZPow));
            self.horner8_into_acc(&per_polys[1 + STATE_WIDTH + i]);
            for j in 0..STATE_WIDTH {
                let mut st = StepCtrl::empty();
                st.bits[C_FP] = Fp::new(MDS_ROW[(j + STATE_WIDTH - i) % STATE_WIDTH]);
                st.fp3_src(Fp3Src::Bank(Fp3Bank::S12));
                st.set(C_ALU_SCALE);
                st.bank_shift(Fp3Bank::S12);
                self.emit(st);
            }
            self.mov(Reg::Tmp, Fp3Src::Reg(Reg::Acc));
            // next[i]^7 -> AtZ
            self.mov(Reg::Acc, Fp3Src::Bank(Fp3Bank::OodN));
            self.alu_pow7();
            self.mov(Reg::AtZ, Fp3Src::Reg(Reg::Acc));
            // round[i] = Tmp - AtZ; Tmp = flag * round[i]
            self.mov(Reg::Acc, Fp3Src::Reg(Reg::Tmp));
            self.alu_sub(Fp3Src::Reg(Reg::AtZ));
            self.alu_mul_regs(Fp3Src::Reg(Reg::Acc), Fp3Src::Reg(Reg::Flag));
            self.mov(Reg::Tmp, Fp3Src::Reg(Reg::Acc));
            // between[i] -> AtZ
            if i < 4 {
                self.mov(Reg::Acc, Fp3Src::Bank(Fp3Bank::OodN));
                self.alu_sub(Fp3Src::Bank(Fp3Bank::Ood));
            } else if i < CAPACITY_START {
                self.alu_zero();
            } else if i == CAPACITY_START + 1 {
                self.mov(Reg::Acc, Fp3Src::Bank(Fp3Bank::OodN));
                self.alu_add_c(-dom_stmt);
            } else {
                self.mov(Reg::Acc, Fp3Src::Bank(Fp3Bank::OodN));
            }
            self.mov(Reg::AtZ, Fp3Src::Reg(Reg::Acc));
            // out[i] = Tmp + (1 - Flag) * AtZ
            self.alu_const(Fp::ONE);
            self.alu_sub(Fp3Src::Reg(Reg::Flag));
            self.alu_madd_reg(Reg::Tmp, Fp3Src::Reg(Reg::Acc), Fp3Src::Reg(Reg::AtZ));
            // H += alpha[i] * out[i], shifting A, Ood, OodN inline.
            self.alu_madd_reg_shift(
                Reg::H,
                Fp3Src::Reg(Reg::Tmp),
                Fp3Src::Bank(Fp3Bank::A),
                &[Fp3Bank::A, Fp3Bank::Ood, Fp3Bank::OodN],
            );
        }

        // H *= Z_T_inv (Inv1).
        self.alu_mul_regs(Fp3Src::Reg(Reg::H), Fp3Src::Reg(Reg::Inv1));
        self.mov(Reg::H, Fp3Src::Reg(Reg::Acc));

        // 12 boundary quotients:
        //   0..4: col 0..4 at row 0, start_digest[0..4]
        //   4..8: col 8..12 at row 0, [0, DOMAIN_RPO_STARK_STMT, 0, 0]
        //   8..12: col 0..4 at row inner_rows - 1, end_digest[0..4]
        let g0 = Fp::ONE;
        let glast = s.inner_g.pow((s.inner_rows - 1) as u64);
        self.mov(Reg::Acc, Fp3Src::Reg(Reg::Z));
        self.alu_add_c(-g0);
        self.invert_acc_into((z - Fp3::from(g0)).inverse(), Reg::Inv1);
        self.mov(Reg::Acc, Fp3Src::Reg(Reg::Z));
        self.alu_add_c(-glast);
        self.invert_acc_into((z - Fp3::from(glast)).inverse(), Reg::Inv2);

        let init_cap = [Fp::ZERO, dom_stmt, Fp::ZERO, Fp::ZERO];
        for b_idx in 0..INNER_BOUNDS {
            if b_idx == 4 {
                // Skip Ood columns 4..8 so bank_ood[0] aligns with column 8.
                for _ in 0..4 {
                    self.shift_bank(Fp3Bank::Ood);
                }
            }
            let inv_reg = if b_idx < 8 { Reg::Inv1 } else { Reg::Inv2 };
            self.mov(Reg::Acc, Fp3Src::Bank(Fp3Bank::Ood));
            if b_idx < 4 {
                let limb = b_idx;
                self.pins_count += 1;
                if self.record_ctrl {
                    self.pins.push(StmtPin {
                        row_offset: self.row - base_row,
                        is_end: false,
                        limb,
                    });
                }
                let mut st = StepCtrl::empty();
                st.fp_src(FpSrc::Wit);
                st.wit = w.map_or(Fp::ZERO, |x| x.stmt.start_digest[limb]);
                st.fp3_src(Fp3Src::LiftFp);
                st.set(C_ALU_SUB);
                st.bank_shift(Fp3Bank::Ood);
                self.emit(st);
            } else if b_idx < 8 {
                let mut st = StepCtrl::empty();
                st.bits[C_FP] = -init_cap[b_idx - 4];
                st.set(C_ALU_ADD_C);
                st.bank_shift(Fp3Bank::Ood);
                self.emit(st);
            } else {
                let limb = b_idx - 8;
                self.pins_count += 1;
                if self.record_ctrl {
                    self.pins.push(StmtPin {
                        row_offset: self.row - base_row,
                        is_end: true,
                        limb,
                    });
                }
                let mut st = StepCtrl::empty();
                st.fp_src(FpSrc::Wit);
                st.wit = w.map_or(Fp::ZERO, |x| x.stmt.end_digest[limb]);
                st.fp3_src(Fp3Src::LiftFp);
                st.set(C_ALU_SUB);
                st.bank_shift(Fp3Bank::Ood);
                self.emit(st);
            }
            self.alu_mul_regs(Fp3Src::Reg(Reg::Acc), Fp3Src::Reg(inv_reg));
            self.mov(Reg::Tmp, Fp3Src::Reg(Reg::Acc));
            self.alu_madd_reg_shift(
                Reg::H,
                Fp3Src::Reg(Reg::Tmp),
                Fp3Src::Bank(Fp3Bank::An),
                &[Fp3Bank::An],
            );
        }
        // Finish rotating bank_ood (currently at col 4) back to col 0.
        for _ in 0..8 {
            self.shift_bank(Fp3Bank::Ood);
        }

        // Evaluate claimed = sum_{j=0}^{chunks-1} ood_comp[j] * z^{j * chunk_size}.
        self.emit_pow_z(s.chunk_size, Reg::ZPow);
        self.alu_const(Fp::ONE);
        self.mov(Reg::AtZ, Fp3Src::Reg(Reg::Acc));
        self.alu_zero();
        self.mov(Reg::Tmp, Fp3Src::Reg(Reg::Acc));
        for _ in 0..s.chunks {
            self.alu_madd_reg_shift(
                Reg::Tmp,
                Fp3Src::Bank(Fp3Bank::OodC),
                Fp3Src::Reg(Reg::AtZ),
                &[Fp3Bank::OodC],
            );
            self.mov(Reg::Acc, Fp3Src::Reg(Reg::AtZ));
            self.mov(Reg::OpA, Fp3Src::Reg(Reg::ZPow));
            let mut st = StepCtrl::empty();
            st.set(C_ALU_MUL_A);
            st.set(C_WR_NEXT_ACC);
            st.wr_reg(Reg::AtZ);
            self.emit(st);
        }
        // Assert H == claimed!
        self.mov(Reg::Acc, Fp3Src::Reg(Reg::H));
        self.assert_acc_eq(Fp3Src::Reg(Reg::Tmp));

        // ---- Phase 3: Finish Fiat-Shamir transcript (a, a_next, b, FRI, PoW, queries) ----
        for _ in 0..INNER_W {
            self.squeeze_fp3_to_bank(Fp3Bank::A);
        }
        for _ in 0..INNER_W {
            self.squeeze_fp3_to_bank(Fp3Bank::An);
        }
        for _ in 0..s.chunks {
            self.squeeze_fp3_to_bank(Fp3Bank::B);
        }
        for k in 0..s.fri_layers {
            self.squeeze_fp3_to_bank(Fp3Bank::FriB);
            let root_k = w.map_or(dummy_d, |x| x.fri_roots[k]);
            self.absorb_digest_wit(root_k, C_FRI_R_LOAD);
        }
        self.squeeze_fp3_to_bank(Fp3Bank::FriB);

        // Absorb fri_remainder & load into bank_rem.
        let total_rem_fp = s.rem_len * 3;
        self.absorb_fp_stream(
            false,
            absorb_elements_cap_delta(total_rem_fp),
            total_rem_fp,
            |_, i, st| {
                let fp3_idx = i / 3;
                let limb = i % 3;
                let val = w.map_or(Fp::ZERO, |x| x.fri_rem[fp3_idx].0[limb]);
                st.fp_src(FpSrc::Wit);
                st.wit = val;
                st.set(C_BUF_PUSH);
                st.set(C_FP3_PACK);
                if limb == 2 {
                    st.fp3_src(Fp3Src::Fp3Buf);
                    st.bank_load(Fp3Bank::Rem);
                }
            },
        );

        // Absorb pow_nonce (grinding_bits == 0).
        let pow_nonce = w.map_or(Fp::ZERO, |x| x.pow_nonce);
        self.absorb_fp_stream(false, absorb_elements_cap_delta(1), 1, |_, _, st| {
            st.fp_src(FpSrc::Wit);
            st.wit = pow_nonce;
            st.set(C_BUF_PUSH);
        });

        // Squeeze & canonically decompose `queries` query indices, computing `x_q = offset * w^p`.
        for q in 0..s.queries {
            self.ensure_rpo_out();
            let v_u64 = w.map_or(0u64, |x| x.query_squeezed[q].value());
            let mut init = StepCtrl::empty();
            init.set(C_DECOMP_INIT);
            self.emit(init);
            for bit_idx in (32..64).rev() {
                let mut st = StepCtrl::empty();
                st.set(C_DECOMP_HI);
                st.bit = Fp::new((v_u64 >> bit_idx) & 1);
                self.emit(st);
            }
            for bit_idx in (s.depth0..32).rev() {
                let mut st = StepCtrl::empty();
                st.set(C_DECOMP_LO);
                st.bit = Fp::new((v_u64 >> bit_idx) & 1);
                self.emit(st);
            }
            for bit_idx in (0..s.depth0).rev() {
                let mut st = StepCtrl::empty();
                st.set(C_DECOMP_LO);
                st.set(C_DECOMP_POS);
                st.bit = Fp::new((v_u64 >> bit_idx) & 1);
                self.emit(st);
            }
            let hi32 = v_u64 >> 32;
            let (hi_is_max, hi_diff_inv) = if hi32 == u64::from(u32::MAX) {
                (Fp::ONE, Fp::ZERO)
            } else {
                (Fp::ZERO, (Fp::new(hi32) - U32_MAX_FP).inverse())
            };
            let mut ver = StepCtrl::empty();
            ver.set(C_DECOMP_VERIFY);
            ver.set(C_DECOMP_X_OFF);
            ver.fp_src(FpSrc::RpoOut);
            ver.wit = hi_diff_inv;
            ver.hi_is_max = hi_is_max;
            self.emit(ver);
            let mut push_q = StepCtrl::empty();
            push_q.set(C_POS_BANK_LOAD);
            push_q.set(C_X_BANK_LOAD);
            push_q.set(C_RPO_OUT_SHIFT);
            self.emit(push_q);
            self.rpo_out_rem -= 1;
        }

        // ---- Phase 4: Per-query Merkle + DEEP + arity-2 FRI + remainder verification ----
        // Keep `zg = Z * g` in `ZPow` (reused as `y_pow` at the end of each query, so reload).
        for q in 0..s.queries {
            let mut ld_q = StepCtrl::empty();
            ld_q.set(C_POS_LD_BANK);
            ld_q.set(C_POS_BANK_SHIFT);
            ld_q.set(C_X_BANK_SHIFT);
            self.emit(ld_q);

            let pos_q = w.map_or(0usize, |x| x.query_pos[q]);
            let x_q = w.map_or(Fp::ONE, |x| x.query_x[q]);

            // ZPow = z * g
            self.mov(Reg::Acc, Fp3Src::Reg(Reg::Z));
            self.alu_mul_c(s.inner_g);
            self.mov(Reg::ZPow, Fp3Src::Reg(Reg::Acc));

            // Precompute 4 DEEP denominator inverses:
            // Inv1 = (x - z)^-1, Inv2 = (x - zg)^-1, Flag = (-x - z)^-1, Tmp = (-x - zg)^-1.
            let mut set_x = StepCtrl::empty();
            set_x.fp_src(FpSrc::XCur);
            set_x.fp3_src(Fp3Src::LiftFp);
            set_x.set(C_ALU_SET);
            self.emit(set_x);
            self.alu_sub(Fp3Src::Reg(Reg::Z));
            self.invert_acc_into((Fp3::from(x_q) - z).inverse(), Reg::Inv1);

            self.emit(set_x);
            self.alu_sub(Fp3Src::Reg(Reg::ZPow));
            self.invert_acc_into((Fp3::from(x_q) - zg).inverse(), Reg::Inv2);

            self.emit(set_x);
            self.alu_mul_c(-Fp::ONE);
            self.mov(Reg::FriV0, Fp3Src::Reg(Reg::Acc)); // -x temp
            self.alu_sub(Fp3Src::Reg(Reg::Z));
            self.invert_acc_into((Fp3::from(-x_q) - z).inverse(), Reg::Flag);

            self.mov(Reg::Acc, Fp3Src::Reg(Reg::FriV0));
            self.alu_sub(Fp3Src::Reg(Reg::ZPow));
            self.invert_acc_into((Fp3::from(-x_q) - zg).inverse(), Reg::Tmp);

            // Zero DEEP accumulators: AtZ (at_z_lo), AtZg (at_zg_lo), H (at_z_hi), AtZgHi (at_zg_hi).
            self.alu_zero();
            self.mov(Reg::AtZ, Fp3Src::Reg(Reg::Acc));
            self.mov(Reg::AtZg, Fp3Src::Reg(Reg::Acc));
            self.mov(Reg::H, Fp3Src::Reg(Reg::Acc));
            self.mov(Reg::AtZgHi, Fp3Src::Reg(Reg::Acc));

            // 4a. Trace leaf (2 * INNER_W = 24 Fp = 3 full RPO blocks of 8).
            let trace_leaf_len = 2 * INNER_W;
            let mut in_buf = 0usize;
            let mut first_blk = true;
            for i in 0..trace_leaf_len {
                let val = w.map_or(Fp::ZERO, |x| x.trace_leaves[q][i]);
                let is_hi = i >= INNER_W;
                let (az_reg, azg_reg) = if is_hi {
                    (Reg::H, Reg::AtZgHi)
                } else {
                    (Reg::AtZ, Reg::AtZg)
                };
                // Push leaf element into RPO `buf` AND copy into `FriV0` & `Acc` for DEEP!
                let mut st = StepCtrl::empty();
                st.fp_src(FpSrc::Wit);
                st.wit = val;
                st.set(C_BUF_PUSH);
                st.fp3_src(Fp3Src::LiftFp);
                st.wr_reg(Reg::FriV0);
                st.set(C_ALU_SET);
                self.emit(st);
                in_buf += 1;

                // az_reg += a * (t - ood_trace), forwarding `next[Acc]` -> `OpA`.
                {
                    let mut st = StepCtrl::empty();
                    st.fp3_src(Fp3Src::Bank(Fp3Bank::Ood));
                    st.set(C_ALU_SUB);
                    st.set(C_LD_A_NEXT_ACC);
                    st.bank_shift(Fp3Bank::Ood);
                    self.emit(st);
                }
                self.alu_madd_opa_shift(az_reg, Fp3Src::Bank(Fp3Bank::A), &[Fp3Bank::A]);
                // azg_reg += a_next * (t - ood_trace_next).
                self.mov(Reg::Acc, Fp3Src::Reg(Reg::FriV0));
                {
                    let mut st = StepCtrl::empty();
                    st.fp3_src(Fp3Src::Bank(Fp3Bank::OodN));
                    st.set(C_ALU_SUB);
                    st.set(C_LD_A_NEXT_ACC);
                    st.bank_shift(Fp3Bank::OodN);
                    self.emit(st);
                }
                self.alu_madd_opa_shift(azg_reg, Fp3Src::Bank(Fp3Bank::An), &[Fp3Bank::An]);

                if in_buf == RATE_WIDTH {
                    let mode = if first_blk {
                        C_RPO_HASH_START
                    } else {
                        C_RPO_ABSORB
                    };
                    let delta = if first_blk {
                        Fp::new((trace_leaf_len % RATE_WIDTH) as u64)
                    } else {
                        Fp::ZERO
                    };
                    self.fire_rpo_and_save(mode, delta, |_| {});
                    in_buf = 0;
                    first_blk = false;
                }
            }
            if in_buf > 0 {
                for _ in in_buf..RATE_WIDTH {
                    self.push_buf_const(Fp::ZERO);
                }
                let mode = if first_blk {
                    C_RPO_HASH_START
                } else {
                    C_RPO_ABSORB
                };
                let delta = if first_blk {
                    Fp::new((trace_leaf_len % RATE_WIDTH) as u64)
                } else {
                    Fp::ZERO
                };
                self.fire_rpo_and_save(mode, delta, |_| {});
            }
            self.walk_merkle(
                s.depth0,
                pos_q,
                w.map_or(&[], |x| &x.trace_paths[q]),
                C_CHK_ROOT_TRACE,
            );
            let mut pchk = StepCtrl::empty();
            pchk.set(C_POS_CHK_EQ);
            self.emit(pchk);

            // 4b. Composition leaf (2 * (chunks + 1) Fp3s).
            let comp_w = s.chunks + 1;
            let comp_leaf_fp = 2 * comp_w * 3;
            let mut in_buf = 0usize;
            let mut first_blk = true;
            for i in 0..(2 * comp_w) {
                let elem = w.map_or(Fp3::ZERO, |x| x.comp_leaves[q][i]);
                for &limb_val in &elem.0 {
                    self.push_buf_and_pack_wit(limb_val);
                    in_buf += 1;
                    if in_buf == RATE_WIDTH {
                        let mode = if first_blk {
                            C_RPO_HASH_START
                        } else {
                            C_RPO_ABSORB
                        };
                        let delta = if first_blk {
                            Fp::new((comp_leaf_fp % RATE_WIDTH) as u64)
                        } else {
                            Fp::ZERO
                        };
                        self.fire_rpo_and_save(mode, delta, |_| {});
                        in_buf = 0;
                        first_blk = false;
                    }
                }
                let is_hi = i >= comp_w;
                let j = if is_hi { i - comp_w } else { i };
                let (az_reg, azg_reg, iz_reg, izg_reg, out_v_reg) = if is_hi {
                    (Reg::H, Reg::AtZgHi, Reg::Flag, Reg::Tmp, Reg::FriV1)
                } else {
                    (Reg::AtZ, Reg::AtZg, Reg::Inv1, Reg::Inv2, Reg::FriV0)
                };
                if j < s.chunks {
                    self.mov(Reg::Acc, Fp3Src::Fp3Buf);
                    {
                        let mut st = StepCtrl::empty();
                        st.fp3_src(Fp3Src::Bank(Fp3Bank::OodC));
                        st.set(C_ALU_SUB);
                        st.set(C_LD_A_NEXT_ACC);
                        st.bank_shift(Fp3Bank::OodC);
                        self.emit(st);
                    }
                    self.alu_madd_opa_shift(az_reg, Fp3Src::Bank(Fp3Bank::B), &[Fp3Bank::B]);
                } else {
                    // FRI mask: out_v_reg = az_reg * iz_reg + azg_reg * izg_reg + mask
                    self.mov(out_v_reg, Fp3Src::Fp3Buf);
                    self.alu_madd_reg(out_v_reg, Fp3Src::Reg(az_reg), Fp3Src::Reg(iz_reg));
                    self.alu_madd_reg(out_v_reg, Fp3Src::Reg(azg_reg), Fp3Src::Reg(izg_reg));
                }
            }
            if in_buf > 0 {
                for _ in in_buf..RATE_WIDTH {
                    self.push_buf_const(Fp::ZERO);
                }
                let mode = if first_blk {
                    C_RPO_HASH_START
                } else {
                    C_RPO_ABSORB
                };
                let delta = if first_blk {
                    Fp::new((comp_leaf_fp % RATE_WIDTH) as u64)
                } else {
                    Fp::ZERO
                };
                self.fire_rpo_and_save(mode, delta, |_| {});
            }
            self.walk_merkle(
                s.depth0,
                pos_q,
                w.map_or(&[], |x| &x.comp_paths[q]),
                C_CHK_ROOT_COMP,
            );
            let mut pchk = StepCtrl::empty();
            pchk.set(C_POS_CHK_EQ);
            self.emit(pchk);

            // 4c. Layer 0 (uncommitted) arity-2 FRI fold: (FriV0, FriV1) -> FriCur.
            self.emit_fri_fold(x_q);

            // 4d. Committed FRI layers (arity 2).
            let mut cur_pos = pos_q;
            let mut cur_x = x_q;
            for k in 0..s.fri_layers {
                let depth_k = s.depth0 - 1 - k;
                let cosets = 1usize << depth_k;
                let leaf = cur_pos % cosets;
                let slot = cur_pos / cosets;
                let pair = w.map_or([Fp3::ZERO; 2], |x| x.fri_leaves[q][k]);

                // Hash coset leaf (2 Fp3 = 6 Fp, 1 block with 2 zero padding) & load FriV0, FriV1.
                for (t, dst) in [(0usize, Reg::FriV0), (1usize, Reg::FriV1)] {
                    for &limb_val in &pair[t].0 {
                        self.push_buf_and_pack_wit(limb_val);
                    }
                    self.mov(dst, Fp3Src::Fp3Buf);
                }
                for _ in 0..2 {
                    self.push_buf_const(Fp::ZERO);
                }
                self.fire_rpo_and_save(C_RPO_HASH_START, Fp::new(6), |_| {});
                self.walk_merkle(
                    depth_k,
                    leaf,
                    w.map_or(&[], |x| &x.fri_paths[q][k]),
                    C_CHK_ROOT_FRI,
                );
                // Check slot selection & index & update pos_cur / x_cur, then shift fri_r bank.
                let mut fchk = StepCtrl::empty();
                fchk.set(C_FRI_SEL_CHK);
                fchk.set(C_POS_CHK_FRI);
                fchk.set(C_FRI_R_SHIFT);
                fchk.bits[C_FP] = Fp::new(cosets as u64);
                fchk.bit = Fp::new(slot as u64);
                self.emit(fchk);

                cur_pos = leaf;
                let sq = cur_x.square();
                cur_x = if slot == 1 { -sq } else { sq };
                self.emit_fri_fold(cur_x);
            }

            // 4e. Final remainder evaluation at y = cur_x^2.
            let mut xsq = StepCtrl::empty();
            xsq.set(C_X_SQ);
            self.emit(xsq);
            // ZPow = (y, 0, 0)
            let mut set_y = StepCtrl::empty();
            set_y.fp_src(FpSrc::XCur);
            set_y.fp3_src(Fp3Src::LiftFp);
            set_y.wr_reg(Reg::ZPow);
            self.emit(set_y);
            self.alu_const(Fp::ONE);
            self.mov(Reg::AtZ, Fp3Src::Reg(Reg::Acc)); // y_pow
            self.alu_zero();
            self.mov(Reg::Tmp, Fp3Src::Reg(Reg::Acc)); // rem_acc
            for _ in 0..s.rem_len {
                self.alu_madd_reg_shift(
                    Reg::Tmp,
                    Fp3Src::Bank(Fp3Bank::Rem),
                    Fp3Src::Reg(Reg::AtZ),
                    &[Fp3Bank::Rem],
                );
                self.mov(Reg::Acc, Fp3Src::Reg(Reg::AtZ));
                self.mov(Reg::OpA, Fp3Src::Reg(Reg::ZPow));
                let mut st = StepCtrl::empty();
                st.set(C_ALU_MUL_A);
                st.set(C_WR_NEXT_ACC);
                st.wr_reg(Reg::AtZ);
                self.emit(st);
            }
            self.mov(Reg::Acc, Fp3Src::Reg(Reg::FriCur));
            self.assert_acc_eq(Fp3Src::Reg(Reg::Tmp));
        }
    }

    /// Computes `Z^exp` via square-and-multiply into `dst`.
    fn emit_pow_z(&mut self, exp: usize, dst: Reg) {
        self.alu_const(Fp::ONE);
        if exp > 0 {
            self.mov(Reg::OpA, Fp3Src::Reg(Reg::Z));
            let bits = (usize::BITS - exp.leading_zeros()) as usize;
            for b in (0..bits).rev() {
                self.alu_sq();
                if (exp >> b) & 1 == 1 {
                    let mut st = StepCtrl::empty();
                    st.set(C_ALU_MUL_A);
                    self.emit(st);
                }
            }
        }
        self.mov(dst, Fp3Src::Reg(Reg::Acc));
    }

    /// Enforces `x_cur * x_inv == 1` and computes
    /// `FriCur = ((FriV0 + FriV1) + (FriV0 - FriV1) * FriB[0] * x_inv) * 2^-1`, shifting `FriB`.
    fn emit_fri_fold(&mut self, x_val: Fp) {
        // Check x_cur * x_inv == 1 -> Inv1.
        let mut st = StepCtrl::empty();
        st.fp_src(FpSrc::XCur);
        st.fp3_src(Fp3Src::LiftFp);
        st.set(C_ALU_SET);
        self.emit(st);
        self.invert_acc_into(Fp3::from(x_val.inverse()), Reg::Inv1);

        // AtZ = FriV0 + FriV1
        self.mov(Reg::Acc, Fp3Src::Reg(Reg::FriV0));
        self.alu_add(Fp3Src::Reg(Reg::FriV1));
        self.mov(Reg::AtZ, Fp3Src::Reg(Reg::Acc));

        // Tmp = FriB[0] * x_inv, shift FriB
        self.alu_mul_regs(Fp3Src::Bank(Fp3Bank::FriB), Fp3Src::Reg(Reg::Inv1));
        self.mov(Reg::Tmp, Fp3Src::Reg(Reg::Acc));
        self.shift_bank(Fp3Bank::FriB);

        // Acc = FriV0 - FriV1; AtZ += Acc * Tmp; FriCur = AtZ * INV_TWO
        self.mov(Reg::Acc, Fp3Src::Reg(Reg::FriV0));
        self.alu_sub(Fp3Src::Reg(Reg::FriV1));
        self.alu_madd_reg(Reg::AtZ, Fp3Src::Reg(Reg::Acc), Fp3Src::Reg(Reg::Tmp));
        self.mov(Reg::Acc, Fp3Src::Reg(Reg::AtZ));
        self.alu_mul_c(INV_TWO);
        self.mov(Reg::FriCur, Fp3Src::Reg(Reg::Acc));
    }
}

/// Lightweight zero-allocation schedule measurement returning `(raw_len, period_len, pins_len)`
/// without allocating the `NUM_CTRL` periodic columns. Used to pre-verify outer proof structure
/// and grinding PoW before allocating multi-megabyte schedules (`03 H-02`).
fn measure_schedule(s: &Shape) -> (usize, usize, usize) {
    let mut b = Builder::new(s, false, false);
    b.emit_inner(None, 0);
    let raw_len = b.row + 1;
    let p_len = raw_len.max(CYCLE).next_power_of_two();
    (raw_len, p_len, b.pins_count)
}

/// Computes the active row count `raw_len` (+1 trailing row so the final assertion is checked),
/// the padded power-of-two period `p_len` (one inner proof), its `NUM_CTRL` periodic control
/// columns, and the public-statement boundary pin offsets.
fn compile_schedule(s: &Shape) -> (usize, usize, Vec<Vec<Fp>>, Vec<StmtPin>) {
    let mut b = Builder::new(s, true, false);
    b.emit_inner(None, 0);
    // Keep one trailing row so the final `assert_acc_eq` row participates in `r -> r + 1`.
    let raw_len = b.row + 1;
    let p_len = raw_len.max(CYCLE).next_power_of_two();
    for col in &mut b.ctrl {
        col.resize(p_len, Fp::ZERO);
    }
    (raw_len, p_len, b.ctrl, b.pins)
}

// ============================================================================================== //
// 4. RecursiveVerifierAir                                                                        //
// ============================================================================================== //

/// Outer Goldilocks STARK AIR (degree `<= 8`) that verifies `statements.len()` inner suite-`0x05`
/// [`StarkProofRpo`] proofs of [`RpoStatementAir`] in a single execution trace.
#[derive(Clone, Debug)]
pub struct RecursiveVerifierAir {
    statements: Vec<RpoStatement>,
    inner_params: StarkParams,
    outer_suite: u8,
    shape: Shape,
    raw_len: usize,
    period_len: usize,
    ctrl_cols: Vec<Vec<Fp>>,
    pins: Vec<StmtPin>,
}

impl RecursiveVerifierAir {
    /// Builds the recursive verifier AIR for `statements` under `inner_params`, binding default
    /// outer suite `0x01` (SHA-256). Use [`Self::new_with_suite`] to bind suite `0x02` (SHA3-384).
    pub fn new(
        statements: Vec<RpoStatement>,
        inner_params: StarkParams,
    ) -> Result<Self, StarkError> {
        Self::new_with_suite(statements, inner_params, PROOF_SUITE_GOLDILOCKS_SHA256_V1)
    }

    /// Builds the recursive verifier AIR for `statements` under `inner_params` bound explicitly
    /// to `outer_suite` (`0x01` SHA-256 or `0x02` SHA3-384).
    pub fn new_with_suite(
        statements: Vec<RpoStatement>,
        inner_params: StarkParams,
        outer_suite: u8,
    ) -> Result<Self, StarkError> {
        if outer_suite != PROOF_SUITE_GOLDILOCKS_SHA256_V1
            && outer_suite != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        {
            return Err(StarkError::InvalidParams(
                "outer_suite must be 0x01 (SHA-256) or 0x02 (SHA3-384)",
            ));
        }
        if statements.is_empty() || statements.len() > MAX_AGGREGATED_PROOFS {
            return Err(StarkError::InvalidParams(
                "statements count must be in 1..=MAX_AGGREGATED_PROOFS",
            ));
        }
        let steps = statements[0].steps;
        if steps == 0
            || steps as usize > MAX_STATEMENT_STEPS
            || statements.iter().any(|st| st.steps != steps)
        {
            return Err(StarkError::InvalidParams(
                "all statements must share the same valid step count",
            ));
        }
        let shape = Shape::from_inner(steps as usize, &inner_params)?;
        let (raw_len, period_len, ctrl_cols, pins) = compile_schedule(&shape);
        Ok(Self {
            statements,
            inner_params,
            outer_suite,
            shape,
            raw_len,
            period_len,
            ctrl_cols,
            pins,
        })
    }

    /// Number of active rows occupied by one inner-proof verification cycle (before power-of-two
    /// padding to [`Self::period_len`]).
    #[inline]
    pub fn raw_len(&self) -> usize {
        self.raw_len
    }

    /// Number of rows occupied by each inner-proof verification cycle (power of two).
    #[inline]
    pub fn period_len(&self) -> usize {
        self.period_len
    }

    /// Builds the execution trace for `inner_proofs` (matching `self.statements`).
    pub fn build_trace(&self, inner_proofs: &[StarkProofRpo]) -> Result<Vec<Vec<Fp>>, StarkError> {
        if inner_proofs.len() != self.statements.len() {
            return Err(StarkError::InvalidTrace(
                "inner_proofs length does not match statements",
            ));
        }
        let mut b = Builder::new(&self.shape, false, true);
        let last_m = self.statements.len() - 1;
        for (m, (stmt, proof)) in self.statements.iter().zip(inner_proofs).enumerate() {
            let base_row = m * self.period_len;
            let wit = extract_witness(stmt, proof, &self.inner_params)?;
            b.rpo_out_rem = 0;
            b.emit_inner(Some(&wit), base_row);
            let target_end = if m == last_m {
                base_row + self.raw_len
            } else {
                base_row + self.period_len
            };
            while b.row < target_end {
                b.noop();
            }
        }
        debug_assert_eq!(b.row, self.trace_rows());
        Ok(b.cols)
    }

    /// Number of rows and column index of `COL_WIT`, `COL_BUF`, `COL_BIT`, and `Reg::Z` for
    /// white-box negative soundness testing.
    #[cfg(any(test, feature = "release-suite"))]
    pub fn trace_debug_columns() -> (usize, usize, usize, usize) {
        (COL_WIT, COL_BUF, COL_BIT, Shape::reg_col(Reg::Z))
    }
}

impl crate::__sealed::Sealed for RecursiveVerifierAir {}

impl Air for RecursiveVerifierAir {
    fn id(&self) -> &'static str {
        REC_AIR_ID
    }
    fn width(&self) -> usize {
        self.shape.width
    }
    fn trace_rows(&self) -> usize {
        (self.statements.len() - 1) * self.period_len + self.raw_len
    }
    fn constraint_degree(&self) -> usize {
        ALPHA as usize + 1 // 8
    }
    fn num_constraints(&self) -> usize {
        self.shape.num_constraints
    }
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = rpo_air::round_periodic_columns();
        cols.extend(self.ctrl_cols.iter().cloned());
        cols
    }
    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        eval_step(&self.shape, cur, next, per, out);
    }
    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let mut out = Vec::with_capacity(self.statements.len() * self.pins.len());
        for (m, stmt) in self.statements.iter().enumerate() {
            let base = m * self.period_len;
            for pin in &self.pins {
                let value = if pin.is_end {
                    stmt.end_digest[pin.limb]
                } else {
                    stmt.start_digest[pin.limb]
                };
                out.push(BoundaryConstraint {
                    column: COL_WIT,
                    row: base + pin.row_offset,
                    value,
                });
            }
        }
        out
    }
    fn public_inputs(&self) -> Vec<u8> {
        let digest = compute_public_inputs_digest(
            AGGREGATED_PROOF_VERSION,
            self.statements[0].steps,
            self.outer_suite,
            &self.statements,
            &self.inner_params,
        );
        digest.to_vec()
    }
}

// ============================================================================================== //
// 5. AggregatedProof & public prove/verify API (suite 0x04)                                      //
// ============================================================================================== //

/// Computes the canonical RPO-256 commitment to the aggregated statements, outer proof suite, and
/// inner parameters. Binding `outer_suite` prevents silent post-quantum downgrade (`03 H-03`).
pub fn compute_public_inputs_digest(
    version: u8,
    inner_steps: u16,
    outer_suite: u8,
    statements: &[RpoStatement],
    inner_params: &StarkParams,
) -> [u8; 32] {
    let mut elems = Vec::with_capacity(4 + 5 + statements.len() * 9);
    elems.push(Fp::new(u64::from(version)));
    elems.push(Fp::new(u64::from(outer_suite)));
    elems.push(Fp::new(statements.len() as u64));
    elems.push(Fp::new(u64::from(inner_steps)));
    elems.push(Fp::new(inner_params.blowup as u64));
    elems.push(Fp::new(inner_params.queries as u64));
    elems.push(Fp::new(u64::from(inner_params.grinding_bits)));
    elems.push(Fp::new(inner_params.fri_arity as u64));
    elems.push(Fp::new(inner_params.remainder_degree as u64));
    for st in statements {
        elems.extend_from_slice(&st.public_elements());
    }
    digest_to_bytes(&rpo::hash_elements_in_domain(
        &elems,
        Fp::new(DOMAIN_RPO_STARK_AGG),
    ))
}

/// Recursive STARK aggregation proof (suite `0x04`, [`PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregatedProof {
    pub version: u8,
    pub inner_count: u16,
    pub inner_steps: u16,
    pub statements: Vec<RpoStatement>,
    pub outer_suite: u8,
    pub outer_proof_bytes: Vec<u8>,
    pub public_inputs_digest: [u8; 32],
}

impl AggregatedProof {
    /// Serializes canonically into bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + 2 + 2 + self.statements.len() * 66 + 1 + 4 + self.outer_proof_bytes.len() + 32,
        );
        out.push(self.version);
        out.extend_from_slice(&self.inner_count.to_le_bytes());
        out.extend_from_slice(&self.inner_steps.to_le_bytes());
        for st in &self.statements {
            out.extend_from_slice(&st.to_bytes());
        }
        out.push(self.outer_suite);
        let len = u32::try_from(self.outer_proof_bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.outer_proof_bytes);
        out.extend_from_slice(&self.public_inputs_digest);
        out
    }

    /// Parses a canonical [`AggregatedProof`], enforcing [`MAX_PROOF_BYTES`], canonical `Fp`
    /// statement limbs, bounded counts, and no trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PROOF_BYTES || bytes.len() < 5 {
            return None;
        }
        let mut pos = 0usize;
        let version = bytes[pos];
        pos += 1;
        if version != AGGREGATED_PROOF_VERSION {
            return None;
        }
        let inner_count = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        if inner_count == 0 || inner_count as usize > MAX_AGGREGATED_PROOFS {
            return None;
        }
        let inner_steps = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        if inner_steps == 0 || inner_steps as usize > MAX_STATEMENT_STEPS {
            return None;
        }
        let mut statements = Vec::with_capacity(inner_count as usize);
        for _ in 0..inner_count {
            let st = RpoStatement::from_bytes(bytes.get(pos..pos + 66)?)?;
            pos += 66;
            statements.push(st);
        }
        let outer_suite = *bytes.get(pos)?;
        pos += 1;
        let outer_len = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        let outer_proof_bytes = bytes.get(pos..pos.checked_add(outer_len)?)?.to_vec();
        pos += outer_len;
        let public_inputs_digest: [u8; 32] = bytes.get(pos..pos + 32)?.try_into().ok()?;
        pos += 32;
        (pos == bytes.len()).then_some(Self {
            version,
            inner_count,
            inner_steps,
            statements,
            outer_suite,
            outer_proof_bytes,
            public_inputs_digest,
        })
    }

    /// Wraps this proof in a suite `0x04` [`ProofEnvelope`].
    pub fn to_envelope(&self) -> ProofEnvelope {
        ProofEnvelope::new(PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1, self.to_bytes())
    }
}

/// Aggregates `inner_proofs` (suite `0x05`) for `statements` into a single suite-`0x04`
/// [`AggregatedProof`] proved with outer suite `0x01` (SHA-256).
pub fn aggregate_rpo_proofs(
    statements: &[RpoStatement],
    inner_proofs: &[StarkProofRpo],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    seed: [u8; 32],
) -> Result<AggregatedProof, StarkError> {
    aggregate_rpo_proofs_with_suite(
        statements,
        inner_proofs,
        inner_params,
        outer_params,
        PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        seed,
    )
}

/// Same as [`aggregate_rpo_proofs`], choosing the outer proof suite (`0x01` SHA-256 or
/// `0x02` SHA3-384).
pub fn aggregate_rpo_proofs_with_suite(
    statements: &[RpoStatement],
    inner_proofs: &[StarkProofRpo],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    outer_suite: u8,
    seed: [u8; 32],
) -> Result<AggregatedProof, StarkError> {
    if statements.len() != inner_proofs.len() {
        return Err(StarkError::InvalidTrace(
            "statements and inner_proofs must have equal length",
        ));
    }
    if outer_suite != PROOF_SUITE_GOLDILOCKS_SHA256_V1
        && outer_suite != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
    {
        return Err(StarkError::InvalidParams(
            "outer_suite must be 0x01 (SHA-256) or 0x02 (SHA3-384)",
        ));
    }
    // Verify every inner proof before building the outer witness trace.
    for (stmt, proof) in statements.iter().zip(inner_proofs) {
        let air = RpoStatementAir { statement: *stmt };
        check_rpo_roots(proof).map_err(|_| StarkError::InvalidTrace("malformed inner proof"))?;
        verify_inner::<_, RpoMerkleTree, RpoTranscript>(&air, &proof.as_ref(), inner_params)
            .map_err(|_| StarkError::ConstraintsNotSatisfied)?;
    }
    let rec_air =
        RecursiveVerifierAir::new_with_suite(statements.to_vec(), *inner_params, outer_suite)?;
    let trace = rec_air.build_trace(inner_proofs)?;
    let outer_proof_bytes = match outer_suite {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => prove(&rec_air, &trace, outer_params, seed)?.to_bytes(),
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            prove_384(&rec_air, &trace, outer_params, seed)?.to_bytes()
        }
        _ => {
            return Err(StarkError::InvalidParams(
                "outer_suite must be 0x01 (SHA-256) or 0x02 (SHA3-384)",
            ));
        }
    };
    let inner_steps = statements[0].steps;
    let inner_count = u16::try_from(statements.len())
        .map_err(|_| StarkError::InvalidParams("statement count exceeds u16"))?;
    let public_inputs_digest = compute_public_inputs_digest(
        AGGREGATED_PROOF_VERSION,
        inner_steps,
        outer_suite,
        statements,
        inner_params,
    );
    Ok(AggregatedProof {
        version: AGGREGATED_PROOF_VERSION,
        inner_count,
        inner_steps,
        statements: statements.to_vec(),
        outer_suite,
        outer_proof_bytes,
        public_inputs_digest,
    })
}

/// Verifies an [`AggregatedProof`] under `inner_params` and `outer_params`, enforcing
/// [`crate::MIN_VERIFIER_QUERIES`] and [`crate::MIN_VERIFIER_BLOWUP`] on **both** parameter sets.
///
/// Prefer [`verify_aggregated_proof_with_suite`] when enforcing a pinned outer proof suite
/// (e.g., `0x02` SHA3-384 for 128-bit PQ security).
pub fn verify_aggregated_proof(
    proof: &AggregatedProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(inner_params)?;
    check_security_floor(outer_params)?;
    verify_aggregated_inner(proof, inner_params, outer_params, None)
}

/// Suite-pinned companion to [`verify_aggregated_proof`]: rejects any proof whose `outer_suite`
/// does not equal `expected_outer_suite` (`0x01` SHA-256 or `0x02` SHA3-384).
pub fn verify_aggregated_proof_with_suite(
    proof: &AggregatedProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    check_security_floor(inner_params)?;
    check_security_floor(outer_params)?;
    verify_aggregated_inner(
        proof,
        inner_params,
        outer_params,
        Some(expected_outer_suite),
    )
}

/// Verifies an [`AggregatedProof`] without enforcing the minimum query/blowup security floors.
/// Exposed strictly for tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_aggregated_proof_unchecked_params(
    proof: &AggregatedProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_aggregated_inner(proof, inner_params, outer_params, None)
}

/// Suite-pinned companion to [`verify_aggregated_proof_unchecked_params`] for tests and probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_aggregated_proof_with_suite_unchecked_params(
    proof: &AggregatedProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    verify_aggregated_inner(
        proof,
        inner_params,
        outer_params,
        Some(expected_outer_suite),
    )
}

/// Verifies a suite-`0x04` [`ProofEnvelope`] carrying an [`AggregatedProof`].
pub fn verify_aggregated_envelope(
    envelope: &ProofEnvelope,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    if envelope.suite_id != PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1 {
        return Err(VerifyError::BadStatement);
    }
    let proof = AggregatedProof::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
    verify_aggregated_proof(&proof, inner_params, outer_params)
}

/// Suite-pinned companion to [`verify_aggregated_envelope`].
pub fn verify_aggregated_envelope_with_suite(
    envelope: &ProofEnvelope,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    if envelope.suite_id != PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1 {
        return Err(VerifyError::BadStatement);
    }
    let proof = AggregatedProof::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
    verify_aggregated_proof_with_suite(&proof, inner_params, outer_params, expected_outer_suite)
}

fn verify_aggregated_inner(
    proof: &AggregatedProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: Option<u8>,
) -> Result<(), VerifyError> {
    if proof.version != AGGREGATED_PROOF_VERSION
        || proof.inner_count == 0
        || proof.statements.len() != proof.inner_count as usize
        || proof.statements.len() > MAX_AGGREGATED_PROOFS
        || proof.inner_steps == 0
        || proof.inner_steps as usize > MAX_STATEMENT_STEPS
        || proof
            .statements
            .iter()
            .any(|s| s.steps != proof.inner_steps)
    {
        return Err(VerifyError::Malformed);
    }
    if proof.outer_suite != PROOF_SUITE_GOLDILOCKS_SHA256_V1
        && proof.outer_suite != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
    {
        return Err(VerifyError::BadStatement);
    }
    if let Some(expected) = expected_outer_suite
        && proof.outer_suite != expected
    {
        return Err(VerifyError::BadStatement);
    }
    let expected_digest = compute_public_inputs_digest(
        proof.version,
        proof.inner_steps,
        proof.outer_suite,
        &proof.statements,
        inner_params,
    );
    if proof.public_inputs_digest != expected_digest {
        return Err(VerifyError::BadStatement);
    }

    // Pre-validate `outer_suite`, parse `outer_proof_bytes`, check structural bounds, and verify
    // outer grinding PoW BEFORE calling `compile_schedule` (~57 MiB periodic column allocation)
    // or running periodic INTTs (`03 H-02`).
    let shape = Shape::from_inner(proof.inner_steps as usize, inner_params)
        .map_err(|_| VerifyError::BadStatement)?;
    let (raw_len, period_len, pins_len) = measure_schedule(&shape);
    let outer_rows = (proof.statements.len() - 1) * period_len + raw_len;
    let longest_period = period_len.max(CYCLE);
    let dims = LayoutDims::compute(
        outer_rows,
        shape.width,
        shape.num_constraints,
        ALPHA as usize + 1,
        longest_period,
        outer_params,
    )
    .map_err(|_| VerifyError::BadStatement)?;
    let boundaries_len = proof.statements.len() * pins_len;

    match proof.outer_suite {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
            let outer =
                StarkProof::from_bytes(&proof.outer_proof_bytes).ok_or(VerifyError::Malformed)?;
            precheck_outer_proof_pow::<MerkleTree, Transcript>(
                REC_AIR_ID,
                &expected_digest,
                &dims,
                boundaries_len,
                &outer.as_ref(),
                outer_params,
            )?;
            let rec_air = RecursiveVerifierAir::new_with_suite(
                proof.statements.clone(),
                *inner_params,
                proof.outer_suite,
            )
            .map_err(|_| VerifyError::BadStatement)?;
            verify_inner::<_, MerkleTree, Transcript>(&rec_air, &outer.as_ref(), outer_params)
        }
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            let outer = StarkProof384::from_bytes(&proof.outer_proof_bytes)
                .ok_or(VerifyError::Malformed)?;
            precheck_outer_proof_pow::<MerkleTree384, Transcript384>(
                REC_AIR_ID,
                &expected_digest,
                &dims,
                boundaries_len,
                &outer.as_ref(),
                outer_params,
            )?;
            let rec_air = RecursiveVerifierAir::new_with_suite(
                proof.statements.clone(),
                *inner_params,
                proof.outer_suite,
            )
            .map_err(|_| VerifyError::BadStatement)?;
            verify_inner::<_, MerkleTree384, Transcript384>(&rec_air, &outer.as_ref(), outer_params)
        }
        _ => Err(VerifyError::BadStatement),
    }
}

// ============================================================================================== //
// 6. EpochCommitteeTransitionProof: bounded-fan-in RpoXmss quorum aggregation (suite 0x04)       //
// ============================================================================================== //

/// Wire format version for [`EpochCommitteeTransitionProof`] (v2 enforces real in-circuit
/// Layer-0 [`crate::committee_air::CommitteeQuorumLayer0Air`] verification, rejecting legacy v1
/// proofs that lacked Layer-0 committee/signature constraints).
pub const EPOCH_COMMITTEE_PROOF_VERSION: u8 = 2;

/// Maximum leaf fan-in per tree layer (`<= 64`), bounding per-layer trace height and prover
/// latency even for 1,024-validator committees.
pub const EPOCH_COMMITTEE_MAX_FAN_IN: usize = 64;

/// Default recursive `AggregatedProof` batch fan-in per layer (`<= 64`), capping peak outer-STARK
/// memory while folding a 1,024-validator committee (`16` leaf chunks) in just 2 tree layers.
pub const EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN: usize = 4;

/// Maximum committee size supported by [`EpochCommitteeTransitionProof`].
pub const EPOCH_COMMITTEE_MAX_VALIDATORS: usize = 4_096;

/// Strict top-level serialized byte cap for [`EpochCommitteeTransitionProof::from_bytes`]
/// (`16 MiB`), preventing multi-hundred-megabyte allocation attacks (`03 H-02`).
pub const MAX_EPOCH_COMMITTEE_PROOF_BYTES: usize = 16 * 1024 * 1024;

/// Canonical wire length in bytes of [`EpochCommitteeTransitionStatement`]:
/// `8 + 8 + 32 + 32 + 32 + 16 + 16 + 16 + 2 = 162` bytes.
pub const EPOCH_COMMITTEE_STATEMENT_BYTES: usize = 162;

const EPOCH_COMMITTEE_MAX_LAYERS: usize = 8;
const EPOCH_COMMITTEE_MAX_TOTAL_AGG_PROOFS: usize = 128;

/// Disjoint RPO-256 domain tags (`0x5960_0000..=0x5998_0000`, all strictly `< 2^32`).
pub(crate) const DOMAIN_EPOCH_COMMITTEE_MEMBER: u64 = 0x5960_0000;
pub(crate) const DOMAIN_EPOCH_COMMITTEE_NODE: u64 = 0x5968_0000;
pub(crate) const DOMAIN_EPOCH_COMMITTEE_VOTE: u64 = 0x5970_0000;
const DOMAIN_EPOCH_COMMITTEE_STMT: u64 = 0x5978_0000;
const DOMAIN_EPOCH_COMMITTEE_PAD: u64 = 0x5980_0000;
const DOMAIN_EPOCH_COMMITTEE_MSG: u64 = 0x5988_0000;
pub(crate) const DOMAIN_EPOCH_COMMITTEE_ROOT: u64 = 0x5990_0000;
const DOMAIN_EPOCH_COMMITTEE_SEED: u64 = 0x5998_0000;
const DOMAIN_EPOCH_CHECKPOINT_BIND: u64 = 0x59A0_0000;

/// Computes the exact, overflow-free strict BFT `> 2/3` supermajority quorum threshold
/// `floor(2 * total / 3) + 1` for a non-zero `total_committee_weight`.
///
/// Returns `None` iff `total_committee_weight == 0`. For all `total >= 1`, the returned value
/// `min_quorum` satisfies `min_quorum <= total` and is the smallest integer such that
/// `3 * min_quorum > 2 * total` (computed without `2 * total` overflow across the full `u128`
/// domain).
#[inline]
#[must_use]
pub const fn bft_supermajority_quorum(total_committee_weight: u128) -> Option<u128> {
    if total_committee_weight == 0 {
        return None;
    }
    let min_quorum = (total_committee_weight / 3) * 2 + ((total_committee_weight % 3) * 2) / 3 + 1;
    Some(min_quorum)
}

/// Public statement for an epoch committee transition attested by a quorum of ephemeral
/// [`RpoXmssPublicKey`] committee signatures and recursively aggregated inside a suite `0x04`
/// Goldilocks STARK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochCommitteeTransitionStatement {
    pub prev_epoch: u64,
    pub next_epoch: u64,
    pub prev_state_root: [u8; 32],
    pub next_state_root: [u8; 32],
    pub committee_root: [u8; 32],
    pub total_committee_weight: u128,
    pub signed_weight: u128,
    pub quorum_threshold: u128,
    pub voter_count: u16,
}

impl EpochCommitteeTransitionStatement {
    /// Serializes canonically in little-endian fixed-width order
    /// ([`EPOCH_COMMITTEE_STATEMENT_BYTES`] = 162 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; EPOCH_COMMITTEE_STATEMENT_BYTES] {
        let mut out = [0u8; EPOCH_COMMITTEE_STATEMENT_BYTES];
        out[0..8].copy_from_slice(&self.prev_epoch.to_le_bytes());
        out[8..16].copy_from_slice(&self.next_epoch.to_le_bytes());
        out[16..48].copy_from_slice(&self.prev_state_root);
        out[48..80].copy_from_slice(&self.next_state_root);
        out[80..112].copy_from_slice(&self.committee_root);
        out[112..128].copy_from_slice(&self.total_committee_weight.to_le_bytes());
        out[128..144].copy_from_slice(&self.signed_weight.to_le_bytes());
        out[144..160].copy_from_slice(&self.quorum_threshold.to_le_bytes());
        out[160..162].copy_from_slice(&self.voter_count.to_le_bytes());
        out
    }

    /// Parses a canonical [`EPOCH_COMMITTEE_STATEMENT_BYTES`]-byte statement, rejecting wrong
    /// lengths.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != EPOCH_COMMITTEE_STATEMENT_BYTES {
            return None;
        }
        Some(Self {
            prev_epoch: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            next_epoch: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            prev_state_root: bytes[16..48].try_into().ok()?,
            next_state_root: bytes[48..80].try_into().ok()?,
            committee_root: bytes[80..112].try_into().ok()?,
            total_committee_weight: u128::from_le_bytes(bytes[112..128].try_into().ok()?),
            signed_weight: u128::from_le_bytes(bytes[128..144].try_into().ok()?),
            quorum_threshold: u128::from_le_bytes(bytes[144..160].try_into().ok()?),
            voter_count: u16::from_le_bytes(bytes[160..162].try_into().ok()?),
        })
    }

    /// Returns the canonical 32-byte vote message signed by each committee validator's ephemeral
    /// `RpoXmss` key for this transition.
    #[must_use]
    pub fn vote_message(&self) -> [u8; 32] {
        epoch_transition_vote_message(
            self.prev_epoch,
            self.next_epoch,
            &self.prev_state_root,
            &self.next_state_root,
            &self.committee_root,
            self.total_committee_weight,
        )
    }

    /// Computes the injective RPO-256 digest committing to every field of this statement.
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut elems = Vec::with_capacity(2 + 2 + 8 + 8 + 8 + 4 + 4 + 4 + 1);
        push_u64_limbs(&mut elems, self.prev_epoch);
        push_u64_limbs(&mut elems, self.next_epoch);
        push_bytes32_limbs(&mut elems, &self.prev_state_root);
        push_bytes32_limbs(&mut elems, &self.next_state_root);
        push_bytes32_limbs(&mut elems, &self.committee_root);
        push_u128_limbs(&mut elems, self.total_committee_weight);
        push_u128_limbs(&mut elems, self.signed_weight);
        push_u128_limbs(&mut elems, self.quorum_threshold);
        elems.push(Fp::new(u64::from(self.voter_count)));
        rpo::hash_elements_in_domain(&elems, Fp::new(DOMAIN_EPOCH_COMMITTEE_STMT))
    }

    #[inline]
    fn check_invariants(&self) -> bool {
        let Some(min_quorum) = bft_supermajority_quorum(self.total_committee_weight) else {
            return false;
        };
        self.next_epoch > self.prev_epoch
            && self.total_committee_weight > 0
            && self.signed_weight <= self.total_committee_weight
            && self.quorum_threshold >= min_quorum
            && self.quorum_threshold <= self.total_committee_weight
            && self.signed_weight >= self.quorum_threshold
            && self.voter_count > 0
            && usize::from(self.voter_count) <= EPOCH_COMMITTEE_MAX_VALIDATORS
    }
}

/// An ordered committee member committed under [`EpochCommitteeTransitionStatement::committee_root`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitteeMember {
    pub public_key: RpoXmssPublicKey,
    pub weight: u128,
}

/// A committee validator's ephemeral `RpoXmss` vote for an epoch transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochCommitteeVote {
    /// Zero-based index of the validator in the epoch's ordered committee slice.
    pub member_index: u16,
    /// Ephemeral `RpoXmss` signature over [`epoch_transition_vote_message`].
    pub signature: RpoXmssSignature,
}

/// Deterministic shape of one layer in the bounded-fan-in [`EpochCommitteeTransitionProof`] tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochCommitteeLayerShape {
    /// Number of input digests entering this layer (voters at layer 0; child proofs at layer > 0).
    pub input_count: usize,
    /// Number of `RpoStatementAir` chunks in this layer (`ceil(input_count / leaf_fan_in)`).
    pub chunk_count: usize,
    /// Uniform `steps` (`1..=64`) proved by each chunk in this layer.
    pub chunk_steps: usize,
    /// Number of suite `0x04` [`AggregatedProof`] batches in this layer.
    pub agg_proof_count: usize,
}

/// Recursive suite-`0x04` Goldilocks STARK proof attesting an [`EpochCommitteeTransitionStatement`]
/// with **real in-circuit Layer-0 committee verification** ([`CommitteeQuorumChunkProof`]:
/// `RpoXmss` WOTS+ + Merkle signature verification, `committee_root` Merkle inclusion, strictly
/// ascending `member_index`, and exact `u128` quorum weight accumulation) folded through a
/// bounded-fan-in (`<= 64`) recursive aggregation tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochCommitteeTransitionProof {
    pub version: u8,
    pub statement: EpochCommitteeTransitionStatement,
    pub committee_size: u16,
    pub leaf_fan_in: u16,
    pub agg_fan_in: u16,
    pub votes_root: [u8; 32],
    pub layer0_quorum_proofs: Vec<CommitteeQuorumChunkProof>,
    pub layers: Vec<Vec<AggregatedProof>>,
}

impl EpochCommitteeTransitionProof {
    /// Number of recursive aggregation tree layers (`>= 1`).
    #[inline]
    #[must_use]
    pub fn layer_count(&self) -> usize {
        self.layers.len()
    }

    /// Total number of suite `0x04` [`AggregatedProof`] nodes across all layers.
    #[must_use]
    pub fn proof_count(&self) -> usize {
        self.layers.iter().map(Vec::len).sum()
    }

    /// Serializes canonically into bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.version);
        out.extend_from_slice(&self.statement.to_bytes());
        out.extend_from_slice(&self.committee_size.to_le_bytes());
        out.extend_from_slice(&self.leaf_fan_in.to_le_bytes());
        out.extend_from_slice(&self.agg_fan_in.to_le_bytes());
        out.extend_from_slice(&self.votes_root);
        let l0_count = u16::try_from(self.layer0_quorum_proofs.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&l0_count.to_le_bytes());
        for l0 in &self.layer0_quorum_proofs {
            let encoded = l0.to_bytes();
            let len = u32::try_from(encoded.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&encoded);
        }
        let num_layers = u8::try_from(self.layers.len()).unwrap_or(u8::MAX);
        out.push(num_layers);
        for layer in &self.layers {
            let count = u16::try_from(layer.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&count.to_le_bytes());
            for agg in layer {
                let encoded = agg.to_bytes();
                let len = u32::try_from(encoded.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&encoded);
            }
        }
        out
    }

    /// Parses a canonical [`EpochCommitteeTransitionProof`], enforcing version `2`,
    /// [`MAX_EPOCH_COMMITTEE_PROOF_BYTES`], real Layer-0 quorum chunk proofs, fan-in bounds,
    /// per-proof [`MAX_PROOF_BYTES`], bounded layer/proof counts, and no trailing bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        const HEADER_LEN: usize = 1 + EPOCH_COMMITTEE_STATEMENT_BYTES + 2 + 2 + 2 + 32 + 2;
        if bytes.len() < HEADER_LEN || bytes.len() > MAX_EPOCH_COMMITTEE_PROOF_BYTES {
            return None;
        }
        let mut pos = 0usize;
        let version = bytes[pos];
        pos += 1;
        if version != EPOCH_COMMITTEE_PROOF_VERSION {
            return None;
        }
        let statement = EpochCommitteeTransitionStatement::from_bytes(
            bytes.get(pos..pos + EPOCH_COMMITTEE_STATEMENT_BYTES)?,
        )?;
        pos += EPOCH_COMMITTEE_STATEMENT_BYTES;
        let committee_size = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        if committee_size == 0 || usize::from(committee_size) > EPOCH_COMMITTEE_MAX_VALIDATORS {
            return None;
        }
        let leaf_fan_in = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        let agg_fan_in = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        if leaf_fan_in == 0
            || usize::from(leaf_fan_in) > EPOCH_COMMITTEE_MAX_FAN_IN
            || agg_fan_in == 0
            || usize::from(agg_fan_in) > EPOCH_COMMITTEE_MAX_FAN_IN
        {
            return None;
        }
        let votes_root: [u8; 32] = bytes.get(pos..pos + 32)?.try_into().ok()?;
        pos += 32;
        let l0_count = usize::from(u16::from_le_bytes(
            bytes.get(pos..pos + 2)?.try_into().ok()?,
        ));
        pos += 2;
        if l0_count == 0 || l0_count > EPOCH_COMMITTEE_MAX_VALIDATORS {
            return None;
        }
        let mut layer0_quorum_proofs = Vec::with_capacity(l0_count);
        for _ in 0..l0_count {
            let len = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
            pos += 4;
            if len > MAX_PROOF_BYTES + 256 {
                return None;
            }
            let end = pos.checked_add(len)?;
            let l0 = CommitteeQuorumChunkProof::from_bytes(bytes.get(pos..end)?)?;
            pos = end;
            layer0_quorum_proofs.push(l0);
        }
        let num_layers = usize::from(*bytes.get(pos)?);
        pos += 1;
        if num_layers == 0 || num_layers > EPOCH_COMMITTEE_MAX_LAYERS {
            return None;
        }
        let mut layers = Vec::with_capacity(num_layers);
        let mut total_proofs = 0usize;
        for _ in 0..num_layers {
            let count = usize::from(u16::from_le_bytes(
                bytes.get(pos..pos + 2)?.try_into().ok()?,
            ));
            pos += 2;
            if count == 0 || count > EPOCH_COMMITTEE_MAX_FAN_IN {
                return None;
            }
            total_proofs = total_proofs.checked_add(count)?;
            if total_proofs > EPOCH_COMMITTEE_MAX_TOTAL_AGG_PROOFS {
                return None;
            }
            let mut layer = Vec::with_capacity(count);
            for _ in 0..count {
                let len = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if len > MAX_PROOF_BYTES {
                    return None;
                }
                let end = pos.checked_add(len)?;
                let agg = AggregatedProof::from_bytes(bytes.get(pos..end)?)?;
                pos = end;
                layer.push(agg);
            }
            layers.push(layer);
        }
        (pos == bytes.len()).then_some(Self {
            version,
            statement,
            committee_size,
            leaf_fan_in,
            agg_fan_in,
            votes_root,
            layer0_quorum_proofs,
            layers,
        })
    }

    /// Wraps this proof in a suite `0x04` ([`PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1`])
    /// [`ProofEnvelope`].
    #[must_use]
    pub fn to_envelope(&self) -> ProofEnvelope {
        ProofEnvelope::new(PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1, self.to_bytes())
    }
}

#[inline]
fn push_u64_limbs(out: &mut Vec<Fp>, v: u64) {
    out.push(Fp::new(v & 0xffff_ffff));
    out.push(Fp::new(v >> 32));
}

#[inline]
fn push_u128_limbs(out: &mut Vec<Fp>, v: u128) {
    out.push(Fp::new((v & 0xffff_ffff) as u64));
    out.push(Fp::new(((v >> 32) & 0xffff_ffff) as u64));
    out.push(Fp::new(((v >> 64) & 0xffff_ffff) as u64));
    out.push(Fp::new((v >> 96) as u64));
}

#[inline]
fn push_bytes32_limbs(out: &mut Vec<Fp>, bytes: &[u8; 32]) {
    for chunk in bytes.as_chunks::<4>().0 {
        out.push(Fp::new(u64::from(u32::from_le_bytes(*chunk))));
    }
}

/// Computes the canonical 32-byte vote message signed by committee validators for an epoch
/// transition `(prev_epoch -> next_epoch, prev_state_root -> next_state_root, committee_root,
/// total_committee_weight)`.
#[must_use]
pub fn epoch_transition_vote_message(
    prev_epoch: u64,
    next_epoch: u64,
    prev_state_root: &[u8; 32],
    next_state_root: &[u8; 32],
    committee_root: &[u8; 32],
    total_committee_weight: u128,
) -> [u8; 32] {
    let mut elems = Vec::with_capacity(2 + 2 + 8 + 8 + 8 + 4);
    push_u64_limbs(&mut elems, prev_epoch);
    push_u64_limbs(&mut elems, next_epoch);
    push_bytes32_limbs(&mut elems, prev_state_root);
    push_bytes32_limbs(&mut elems, next_state_root);
    push_bytes32_limbs(&mut elems, committee_root);
    push_u128_limbs(&mut elems, total_committee_weight);
    digest_to_bytes(&rpo::hash_elements_in_domain(
        &elems,
        Fp::new(DOMAIN_EPOCH_COMMITTEE_MSG),
    ))
}

/// Computes the canonical 4-limb RPO-256 metadata commitment binding `(committee_size,
/// total_committee_weight)` (4 canonical `u32` limbs) folded into [`compute_committee_root`] and
/// constrained in-circuit inside [`crate::committee_air::CommitteeQuorumLayer0Air`].
#[must_use]
pub(crate) fn compute_committee_meta_digest(
    committee_size: usize,
    total_committee_weight: u128,
) -> Digest {
    let mut elems = Vec::with_capacity(5);
    elems.push(Fp::new(committee_size as u64));
    push_u128_limbs(&mut elems, total_committee_weight);
    rpo::hash_elements_in_domain(&elems, Fp::new(DOMAIN_EPOCH_COMMITTEE_ROOT))
}

/// Fallible companion to [`compute_committee_root`] returning `None` if `members.len()` exceeds
/// [`EPOCH_COMMITTEE_MAX_VALIDATORS`], any member public-key limb is non-canonical (`>= P`), or
/// summing member weights overflows `u128`; otherwise returning
/// `(committee_root, total_committee_weight)`.
#[must_use]
pub fn try_compute_committee_root(members: &[CommitteeMember]) -> Option<([u8; 32], u128)> {
    if members.len() > EPOCH_COMMITTEE_MAX_VALIDATORS {
        return None;
    }
    if members.is_empty() {
        return Some((
            digest_to_bytes(&rpo::hash_elements_in_domain(
                &[],
                Fp::new(DOMAIN_EPOCH_COMMITTEE_ROOT),
            )),
            0,
        ));
    }
    let mut total_weight = 0u128;
    let mut leaves = Vec::with_capacity(members.len().next_power_of_two());
    for (idx, member) in members.iter().enumerate() {
        total_weight = total_weight.checked_add(member.weight)?;
        let mut elems = Vec::with_capacity(1 + 4 + 4);
        elems.push(Fp::new(idx as u64));
        for &limb in &member.public_key.0 {
            elems.push(Fp::from_canonical(limb)?);
        }
        push_u128_limbs(&mut elems, member.weight);
        leaves.push(rpo::hash_elements_in_domain(
            &elems,
            Fp::new(DOMAIN_EPOCH_COMMITTEE_MEMBER),
        ));
    }
    let pad = rpo::hash_elements_in_domain(&[], Fp::new(DOMAIN_EPOCH_COMMITTEE_MEMBER));
    let target = leaves.len().next_power_of_two();
    leaves.resize(target, pad);
    while leaves.len() > 1 {
        let mut next = Vec::with_capacity(leaves.len() / 2);
        for pair in leaves.as_chunks::<2>().0 {
            next.push(rpo::merge_in_domain(
                &pair[0],
                &pair[1],
                Fp::new(DOMAIN_EPOCH_COMMITTEE_NODE),
            ));
        }
        leaves = next;
    }
    let meta_digest = compute_committee_meta_digest(members.len(), total_weight);
    Some((
        digest_to_bytes(&rpo::merge_in_domain(
            &leaves[0],
            &meta_digest,
            Fp::new(DOMAIN_EPOCH_COMMITTEE_ROOT),
        )),
        total_weight,
    ))
}

/// Computes the canonical RPO-256 Merkle commitment [`EpochCommitteeTransitionStatement::committee_root`]
/// binding the ordered committee slice `(index, RpoXmssPublicKey, weight)`, exact member count,
/// and exact checked `total_committee_weight` (`u128`, 4 canonical `u32` limbs).
#[must_use]
pub fn compute_committee_root(members: &[CommitteeMember]) -> [u8; 32] {
    #[allow(clippy::expect_used)]
    // FAIL-CLOSED: infallible-signature public API; fallible callers use try_compute_committee_root.
    try_compute_committee_root(members)
        .expect("committee satisfies validator cap, canonical limbs, and u128 total weight")
        .0
}

/// Computes the canonical RPO-256 digest of a single verified committee vote, binding the voter's
/// index, public key, voting weight, signature bytes, and epoch-transition vote message.
///
/// Returns `None` if `member.public_key` or `signature` contains a non-canonical Goldilocks limb.
#[must_use]
pub fn compute_epoch_vote_digest(
    member_index: u16,
    member: &CommitteeMember,
    signature: &RpoXmssSignature,
    vote_msg: &[u8; 32],
) -> Option<Digest> {
    let mut pk_fps = [Fp::ZERO; 4];
    for (slot, &limb) in pk_fps.iter_mut().zip(&member.public_key.0) {
        *slot = Fp::from_canonical(limb)?;
    }
    let sig_bytes = signature.to_bytes();
    // Validate every limb in the signature is canonical Goldilocks (`< P`).
    RpoXmssSignature::from_bytes(&sig_bytes)?;

    let mut sig_elems =
        Vec::with_capacity(1 + 4 + signature.wots.len() * 4 + signature.auth_path.len() * 4);
    sig_elems.push(Fp::new(u64::from(signature.leaf_index)));
    for &limb in &signature.pub_seed {
        sig_elems.push(Fp::from_canonical(limb)?);
    }
    for chain in signature.wots.iter() {
        for &limb in chain {
            sig_elems.push(Fp::from_canonical(limb)?);
        }
    }
    for node in &signature.auth_path {
        for &limb in node {
            sig_elems.push(Fp::from_canonical(limb)?);
        }
    }
    let sig_digest = rpo::hash_elements_in_domain(&sig_elems, Fp::new(DOMAIN_EPOCH_COMMITTEE_VOTE));

    let mut vote_elems = Vec::with_capacity(1 + 4 + 4 + 4 + 8);
    vote_elems.push(Fp::new(u64::from(member_index)));
    vote_elems.extend_from_slice(&pk_fps);
    push_u128_limbs(&mut vote_elems, member.weight);
    vote_elems.extend_from_slice(&sig_digest);
    push_bytes32_limbs(&mut vote_elems, vote_msg);
    Some(rpo::hash_elements_in_domain(
        &vote_elems,
        Fp::new(DOMAIN_EPOCH_COMMITTEE_VOTE),
    ))
}

/// Computes the deterministic multi-layer tree plan for `voter_count` verified votes under
/// `leaf_fan_in` (`<= 64`) and `agg_fan_in` (`<= 64`).
///
/// Guarantees every layer has fan-in `<= EPOCH_COMMITTEE_MAX_FAN_IN` (`64`), strictly shrinks
/// until the final layer has exactly `1` root [`AggregatedProof`], and stays within
/// `EPOCH_COMMITTEE_MAX_LAYERS` and `EPOCH_COMMITTEE_MAX_TOTAL_AGG_PROOFS`.
#[must_use]
pub fn plan_epoch_committee_tree(
    voter_count: usize,
    leaf_fan_in: usize,
    agg_fan_in: usize,
) -> Option<Vec<EpochCommitteeLayerShape>> {
    if voter_count == 0
        || voter_count > EPOCH_COMMITTEE_MAX_VALIDATORS
        || leaf_fan_in == 0
        || leaf_fan_in > EPOCH_COMMITTEE_MAX_FAN_IN
        || agg_fan_in == 0
        || agg_fan_in > EPOCH_COMMITTEE_MAX_FAN_IN
    {
        return None;
    }
    if voter_count > 1 && leaf_fan_in.saturating_mul(agg_fan_in) < 2 {
        return None;
    }
    let mut plan = Vec::new();
    let mut items = voter_count;
    let mut total_agg = 0usize;
    loop {
        if plan.len() >= EPOCH_COMMITTEE_MAX_LAYERS {
            return None;
        }
        let chunk_count = items.div_ceil(leaf_fan_in);
        let chunk_steps = if chunk_count == 1 { items } else { leaf_fan_in };
        let agg_proof_count = chunk_count.div_ceil(agg_fan_in);
        if agg_proof_count > EPOCH_COMMITTEE_MAX_FAN_IN {
            return None;
        }
        total_agg = total_agg.checked_add(agg_proof_count)?;
        if total_agg > EPOCH_COMMITTEE_MAX_TOTAL_AGG_PROOFS {
            return None;
        }
        plan.push(EpochCommitteeLayerShape {
            input_count: items,
            chunk_count,
            chunk_steps,
            agg_proof_count,
        });
        if agg_proof_count == 1 {
            break;
        }
        if agg_proof_count >= items {
            return None;
        }
        items = agg_proof_count;
    }
    Some(plan)
}

fn epoch_chunk_start_digest(
    statement_digest: &Digest,
    layer_idx: usize,
    chunk_idx: usize,
    chunk_count: usize,
    leaf_fan_in: u16,
    agg_fan_in: u16,
) -> Digest {
    let mut elems = Vec::with_capacity(9);
    elems.extend_from_slice(statement_digest);
    elems.push(Fp::new(layer_idx as u64));
    elems.push(Fp::new(chunk_idx as u64));
    elems.push(Fp::new(chunk_count as u64));
    elems.push(Fp::new(u64::from(leaf_fan_in)));
    elems.push(Fp::new(u64::from(agg_fan_in)));
    rpo::hash_elements_in_domain(&elems, Fp::new(DOMAIN_EPOCH_COMMITTEE_STMT))
}

pub(crate) fn epoch_pad_digest(
    statement_digest: &Digest,
    layer_idx: usize,
    slot_idx: usize,
) -> Digest {
    let mut elems = Vec::with_capacity(6);
    elems.extend_from_slice(statement_digest);
    elems.push(Fp::new(layer_idx as u64));
    elems.push(Fp::new(slot_idx as u64));
    rpo::hash_elements_in_domain(&elems, Fp::new(DOMAIN_EPOCH_COMMITTEE_PAD))
}

fn derive_epoch_prover_seed(
    seed: &[u8; 32],
    kind: u64,
    layer_idx: usize,
    item_idx: usize,
) -> [u8; 32] {
    let mut elems = Vec::with_capacity(11);
    push_bytes32_limbs(&mut elems, seed);
    elems.push(Fp::new(kind));
    elems.push(Fp::new(layer_idx as u64));
    elems.push(Fp::new(item_idx as u64));
    digest_to_bytes(&rpo::hash_elements_in_domain(
        &elems,
        Fp::new(DOMAIN_EPOCH_COMMITTEE_SEED),
    ))
}

fn compute_epoch_votes_root(
    root_agg: &AggregatedProof,
    statement_digest: &Digest,
) -> Option<[u8; 32]> {
    let root_pub = digest_from_bytes(&root_agg.public_inputs_digest)?;
    Some(digest_to_bytes(&rpo::merge_in_domain(
        &root_pub,
        statement_digest,
        Fp::new(DOMAIN_EPOCH_COMMITTEE_ROOT),
    )))
}

/// Proves an [`EpochCommitteeTransitionStatement`] by validating every submitted `RpoXmss`
/// committee vote against `committee` and aggregating the verified vote digests inside a
/// bounded-fan-in (`<= 64`) suite `0x04` recursive Goldilocks STARK (outer suite `0x01`).
pub fn prove_epoch_committee_transition(
    statement: &EpochCommitteeTransitionStatement,
    committee: &[CommitteeMember],
    votes: &[EpochCommitteeVote],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    seed: [u8; 32],
) -> Result<EpochCommitteeTransitionProof, StarkError> {
    prove_epoch_committee_transition_with_options(
        statement,
        committee,
        votes,
        inner_params,
        outer_params,
        PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        EPOCH_COMMITTEE_MAX_FAN_IN,
        EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN,
        seed,
    )
}

/// Like [`prove_epoch_committee_transition`], allowing explicit selection of `outer_suite`
/// (`0x01` SHA-256 or `0x02` SHA3-384) and per-layer fan-in bounds (`1..=64`).
#[allow(clippy::too_many_arguments)]
pub fn prove_epoch_committee_transition_with_options(
    statement: &EpochCommitteeTransitionStatement,
    committee: &[CommitteeMember],
    votes: &[EpochCommitteeVote],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    outer_suite: u8,
    max_leaf_fan_in: usize,
    max_agg_fan_in: usize,
    seed: [u8; 32],
) -> Result<EpochCommitteeTransitionProof, StarkError> {
    if !statement.check_invariants() {
        return Err(StarkError::InvalidParams(
            "epoch committee transition statement violates epoch/quorum/count invariants",
        ));
    }
    if committee.is_empty() || committee.len() > EPOCH_COMMITTEE_MAX_VALIDATORS {
        return Err(StarkError::InvalidParams(
            "committee size must be in 1..=EPOCH_COMMITTEE_MAX_VALIDATORS",
        ));
    }
    if committee
        .iter()
        .any(|m| m.public_key.0.iter().any(|&v| v >= crate::field::P))
    {
        return Err(StarkError::InvalidTrace(
            "committee contains non-canonical RpoXmssPublicKey limb",
        ));
    }
    let Some((computed_committee_root, committee_total_weight)) =
        try_compute_committee_root(committee)
    else {
        return Err(StarkError::InvalidTrace("committee total weight overflow"));
    };
    if committee_total_weight != statement.total_committee_weight
        || computed_committee_root != statement.committee_root
    {
        return Err(StarkError::InvalidTrace(
            "committee slice does not match statement.committee_root",
        ));
    }
    if votes.len() != usize::from(statement.voter_count) {
        return Err(StarkError::InvalidTrace(
            "votes length does not match statement.voter_count",
        ));
    }
    let plan = plan_epoch_committee_tree(votes.len(), max_leaf_fan_in, max_agg_fan_in).ok_or(
        StarkError::InvalidParams("invalid epoch committee tree fan-in configuration"),
    )?;
    let leaf_fan_in = max_leaf_fan_in as u16;
    let agg_fan_in = max_agg_fan_in as u16;

    // Validate distinct committee membership, canonical RpoXmss signatures, Merkle inclusion,
    // and exact quorum weight, constructing real in-circuit Layer-0 witnesses.
    let vote_msg = statement.vote_message();
    let mut seen = BTreeSet::new();
    let mut verified_votes: Vec<(u16, crate::committee_air::CommitteeVoterWitness, Digest)> =
        Vec::with_capacity(votes.len());
    let mut total_weight = 0u128;
    for vote in votes {
        let idx = usize::from(vote.member_index);
        let Some(member) = committee.get(idx) else {
            return Err(StarkError::InvalidTrace(
                "vote member_index out of committee bounds",
            ));
        };
        if !seen.insert(vote.member_index) {
            return Err(StarkError::InvalidTrace(
                "duplicate member_index in epoch committee votes",
            ));
        }
        let (witness, vote_digest) = build_verified_voter_witness(committee, vote, &vote_msg)?;
        total_weight = total_weight
            .checked_add(member.weight)
            .ok_or(StarkError::InvalidTrace("committee weight overflow"))?;
        verified_votes.push((vote.member_index, witness, vote_digest));
    }
    if total_weight != statement.signed_weight || total_weight < statement.quorum_threshold {
        return Err(StarkError::ConstraintsNotSatisfied);
    }
    // Canonical order by `member_index` for strict determinism regardless of network arrival order.
    verified_votes.sort_unstable_by_key(|(idx, _, _)| *idx);

    let stmt_digest = statement.digest();
    let committee_size = u16::try_from(committee.len())
        .map_err(|_| StarkError::InvalidParams("committee size exceeds u16"))?;
    let sorted_witnesses: Vec<_> = verified_votes.iter().map(|(_, w, _)| w.clone()).collect();
    let mut current_inputs: Vec<Digest> = verified_votes.into_iter().map(|(_, _, d)| d).collect();
    let mut layer0_quorum_proofs: Vec<CommitteeQuorumChunkProof> =
        Vec::with_capacity(plan[0].chunk_count);
    let mut layers: Vec<Vec<AggregatedProof>> = Vec::with_capacity(plan.len());

    for (layer_idx, shape) in plan.iter().enumerate() {
        debug_assert_eq!(current_inputs.len(), shape.input_count);

        let mut chunk_stmts = Vec::with_capacity(shape.chunk_count);
        let mut chunk_proofs = Vec::with_capacity(shape.chunk_count);
        for chunk_idx in 0..shape.chunk_count {
            let start = epoch_chunk_start_digest(
                &stmt_digest,
                layer_idx,
                chunk_idx,
                shape.chunk_count,
                leaf_fan_in,
                agg_fan_in,
            );
            let slice_start = chunk_idx * max_leaf_fan_in;
            let slice_end = (slice_start + shape.chunk_steps).min(current_inputs.len());
            let mut step_inputs = Vec::with_capacity(shape.chunk_steps);
            step_inputs.extend_from_slice(&current_inputs[slice_start..slice_end]);
            while step_inputs.len() < shape.chunk_steps {
                let global_slot = slice_start + step_inputs.len();
                step_inputs.push(epoch_pad_digest(&stmt_digest, layer_idx, global_slot));
            }
            let (trace, rpo_stmt) = rpo_statement_trace(start, &step_inputs);
            if layer_idx == 0 {
                // Prove real in-circuit CommitteeQuorumLayer0Air for every Layer-0 chunk!
                let chunk_witnesses = &sorted_witnesses[slice_start..slice_end];
                let chunk_weight: u128 = chunk_witnesses
                    .iter()
                    .try_fold(0u128, |acc, w| acc.checked_add(w.member.weight))
                    .ok_or(StarkError::InvalidTrace("chunk weight overflow"))?;
                let chunk_voter_count = u16::try_from(chunk_witnesses.len())
                    .map_err(|_| StarkError::InvalidParams("chunk voter count exceeds u16"))?;
                let chunk_steps_u16 = u16::try_from(shape.chunk_steps)
                    .map_err(|_| StarkError::InvalidParams("chunk steps exceed u16"))?;
                let chunk_slot_offset = u16::try_from(slice_start)
                    .map_err(|_| StarkError::InvalidParams("chunk slot offset exceeds u16"))?;
                let l0_stmt = CommitteeQuorumChunkStatement {
                    committee_root: statement.committee_root,
                    committee_size,
                    total_committee_weight: statement.total_committee_weight,
                    vote_msg,
                    chunk_voter_count,
                    first_member_index: chunk_witnesses[0].member_index,
                    last_member_index: chunk_witnesses[chunk_witnesses.len() - 1].member_index,
                    chunk_weight,
                    chunk_start_digest: start,
                    chunk_end_digest: rpo_stmt.end_digest,
                    chunk_steps: chunk_steps_u16,
                    chunk_slot_offset,
                    statement_digest: stmt_digest,
                };
                let l0_seed = derive_epoch_prover_seed(&seed, 3, 0, chunk_idx);
                let l0_proof = prove_committee_quorum_chunk(
                    &l0_stmt,
                    chunk_witnesses,
                    outer_params,
                    outer_suite,
                    l0_seed,
                )?;
                layer0_quorum_proofs.push(l0_proof);
            }
            let air = RpoStatementAir {
                statement: rpo_stmt,
            };
            let inner_seed = derive_epoch_prover_seed(&seed, 1, layer_idx, chunk_idx);
            let inner_proof = prove_rpo(&air, &trace, inner_params, inner_seed)?;
            chunk_stmts.push(rpo_stmt);
            chunk_proofs.push(inner_proof);
        }

        let mut layer_aggs = Vec::with_capacity(shape.agg_proof_count);
        for batch_idx in 0..shape.agg_proof_count {
            let b_start = batch_idx * max_agg_fan_in;
            let b_end = (b_start + max_agg_fan_in).min(shape.chunk_count);
            let agg_seed = derive_epoch_prover_seed(&seed, 2, layer_idx, batch_idx);
            let agg = aggregate_rpo_proofs_with_suite(
                &chunk_stmts[b_start..b_end],
                &chunk_proofs[b_start..b_end],
                inner_params,
                outer_params,
                outer_suite,
                agg_seed,
            )?;
            layer_aggs.push(agg);
        }

        let mut next_inputs = Vec::with_capacity(layer_aggs.len());
        for agg in &layer_aggs {
            let d = digest_from_bytes(&agg.public_inputs_digest).ok_or(
                StarkError::InvalidTrace("non-canonical AggregatedProof public_inputs_digest"),
            )?;
            next_inputs.push(d);
        }
        layers.push(layer_aggs);
        current_inputs = next_inputs;
    }

    let root_agg = layers
        .last()
        .and_then(|l| l.first())
        .ok_or(StarkError::InvalidTrace("empty recursive aggregation tree"))?;
    let votes_root = compute_epoch_votes_root(root_agg, &stmt_digest).ok_or(
        StarkError::InvalidTrace("non-canonical root AggregatedProof digest"),
    )?;

    Ok(EpochCommitteeTransitionProof {
        version: EPOCH_COMMITTEE_PROOF_VERSION,
        statement: *statement,
        committee_size,
        leaf_fan_in,
        agg_fan_in,
        votes_root,
        layer0_quorum_proofs,
        layers,
    })
}

/// Verifies an [`EpochCommitteeTransitionProof`] against `statement` under `inner_params` and
/// `outer_params`, enforcing [`crate::MIN_VERIFIER_QUERIES`] and [`crate::MIN_VERIFIER_BLOWUP`]
/// on **both** parameter sets.
///
/// Prefer [`verify_epoch_committee_transition_with_suite`] when enforcing a pinned outer proof
/// suite (e.g., `0x02` SHA3-384).
pub fn verify_epoch_committee_transition(
    statement: &EpochCommitteeTransitionStatement,
    proof: &EpochCommitteeTransitionProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(inner_params)?;
    check_security_floor(outer_params)?;
    verify_epoch_committee_transition_inner(statement, proof, inner_params, outer_params, None)
}

/// Suite-pinned companion to [`verify_epoch_committee_transition`]: enforces that every Layer-0
/// quorum chunk proof and every recursive layer proof uses `expected_outer_suite`.
pub fn verify_epoch_committee_transition_with_suite(
    statement: &EpochCommitteeTransitionStatement,
    proof: &EpochCommitteeTransitionProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    check_security_floor(inner_params)?;
    check_security_floor(outer_params)?;
    verify_epoch_committee_transition_inner(
        statement,
        proof,
        inner_params,
        outer_params,
        Some(expected_outer_suite),
    )
}

/// Verifies an [`EpochCommitteeTransitionProof`] without enforcing the minimum query/blowup
/// security floors. Exposed strictly for tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_epoch_committee_transition_unchecked_params(
    statement: &EpochCommitteeTransitionStatement,
    proof: &EpochCommitteeTransitionProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_epoch_committee_transition_inner(statement, proof, inner_params, outer_params, None)
}

/// Suite-pinned companion to [`verify_epoch_committee_transition_unchecked_params`].
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_epoch_committee_transition_with_suite_unchecked_params(
    statement: &EpochCommitteeTransitionStatement,
    proof: &EpochCommitteeTransitionProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    verify_epoch_committee_transition_inner(
        statement,
        proof,
        inner_params,
        outer_params,
        Some(expected_outer_suite),
    )
}

/// Verifies a suite-`0x04` [`ProofEnvelope`] carrying an [`EpochCommitteeTransitionProof`].
pub fn verify_epoch_committee_transition_envelope(
    statement: &EpochCommitteeTransitionStatement,
    envelope: &ProofEnvelope,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    if envelope.suite_id != PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1 {
        return Err(VerifyError::BadStatement);
    }
    let proof = EpochCommitteeTransitionProof::from_bytes(&envelope.payload)
        .ok_or(VerifyError::Malformed)?;
    verify_epoch_committee_transition(statement, &proof, inner_params, outer_params)
}

/// Suite-pinned companion to [`verify_epoch_committee_transition_envelope`].
pub fn verify_epoch_committee_transition_envelope_with_suite(
    statement: &EpochCommitteeTransitionStatement,
    envelope: &ProofEnvelope,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    if envelope.suite_id != PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1 {
        return Err(VerifyError::BadStatement);
    }
    let proof = EpochCommitteeTransitionProof::from_bytes(&envelope.payload)
        .ok_or(VerifyError::Malformed)?;
    verify_epoch_committee_transition_with_suite(
        statement,
        &proof,
        inner_params,
        outer_params,
        expected_outer_suite,
    )
}

fn verify_epoch_committee_transition_inner(
    statement: &EpochCommitteeTransitionStatement,
    proof: &EpochCommitteeTransitionProof,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: Option<u8>,
) -> Result<(), VerifyError> {
    if !statement.check_invariants() {
        return Err(VerifyError::BadStatement);
    }
    if proof.version != EPOCH_COMMITTEE_PROOF_VERSION {
        return Err(VerifyError::Malformed);
    }
    if proof.statement != *statement {
        return Err(VerifyError::BadStatement);
    }
    if proof.committee_size == 0
        || usize::from(proof.committee_size) > EPOCH_COMMITTEE_MAX_VALIDATORS
        || statement.voter_count > proof.committee_size
    {
        return Err(VerifyError::BadStatement);
    }
    let max_leaf_fan_in = usize::from(proof.leaf_fan_in);
    let max_agg_fan_in = usize::from(proof.agg_fan_in);
    let plan = plan_epoch_committee_tree(
        usize::from(statement.voter_count),
        max_leaf_fan_in,
        max_agg_fan_in,
    )
    .ok_or(VerifyError::Malformed)?;
    if proof.layers.len() != plan.len() {
        return Err(VerifyError::Malformed);
    }

    // 1. Verify EVERY Layer-0 in-circuit `CommitteeQuorumLayer0Air` STARK proof!
    //    This cryptographically binds `committee_root`, `vote_msg`, `RpoXmss` signatures,
    //    strictly ascending `member_index` (no duplicates), exact `signed_weight >= quorum_threshold`,
    //    and every Layer-0 chunk's `end_digest` — eliminating `[E-02]` zero-key forgery permanently.
    let l0_shape = plan[0];
    if proof.layer0_quorum_proofs.len() != l0_shape.chunk_count {
        return Err(VerifyError::Malformed);
    }
    let stmt_digest = statement.digest();
    let expected_vote_msg = statement.vote_message();
    let mut expected_layer0_ends = Vec::with_capacity(l0_shape.chunk_count);
    let mut prev_last_member_index: Option<u16> = None;
    let mut verified_voter_count: usize = 0;
    let mut verified_weight: u128 = 0;

    for (chunk_idx, l0_proof) in proof.layer0_quorum_proofs.iter().enumerate() {
        let qs = &l0_proof.statement;
        let expected_slot_offset = chunk_idx * max_leaf_fan_in;
        let expected_chunk_voters = usize::from(statement.voter_count)
            .saturating_sub(expected_slot_offset)
            .min(l0_shape.chunk_steps);
        let expected_start = epoch_chunk_start_digest(
            &stmt_digest,
            0,
            chunk_idx,
            l0_shape.chunk_count,
            proof.leaf_fan_in,
            proof.agg_fan_in,
        );
        if qs.committee_root != statement.committee_root
            || qs.committee_size != proof.committee_size
            || qs.total_committee_weight != statement.total_committee_weight
            || qs.vote_msg != expected_vote_msg
            || usize::from(qs.chunk_voter_count) != expected_chunk_voters
            || usize::from(qs.chunk_steps) != l0_shape.chunk_steps
            || usize::from(qs.chunk_slot_offset) != expected_slot_offset
            || qs.statement_digest != stmt_digest
            || qs.chunk_start_digest != expected_start
        {
            return Err(VerifyError::BadStatement);
        }
        if let Some(prev_last) = prev_last_member_index
            && qs.first_member_index <= prev_last
        {
            // Strictly ascending across chunk boundaries prevents cross-chunk voter replay!
            return Err(VerifyError::BadStatement);
        }
        prev_last_member_index = Some(qs.last_member_index);
        verified_voter_count = verified_voter_count
            .checked_add(usize::from(qs.chunk_voter_count))
            .ok_or(VerifyError::BadStatement)?;
        verified_weight = verified_weight
            .checked_add(qs.chunk_weight)
            .ok_or(VerifyError::BadStatement)?;

        verify_committee_quorum_chunk_inner(l0_proof, outer_params, expected_outer_suite)?;
        expected_layer0_ends.push(qs.chunk_end_digest);
    }

    let Some(min_quorum) = bft_supermajority_quorum(statement.total_committee_weight) else {
        return Err(VerifyError::BadStatement);
    };
    if verified_voter_count != usize::from(statement.voter_count)
        || verified_weight != statement.signed_weight
        || verified_weight > statement.total_committee_weight
        || statement.quorum_threshold < min_quorum
        || verified_weight < statement.quorum_threshold
    {
        return Err(VerifyError::BadStatement);
    }

    // 2. Verify recursive aggregation tree layers, binding Layer 0 strictly to the
    //    in-circuit-verified `expected_layer0_ends` (NEVER unconstrained!).
    let mut prev_layer_digests: Option<Vec<Digest>> = None;

    for (layer_idx, (shape, layer_aggs)) in plan.iter().zip(&proof.layers).enumerate() {
        if layer_aggs.len() != shape.agg_proof_count {
            return Err(VerifyError::Malformed);
        }
        let mut next_layer_digests = Vec::with_capacity(layer_aggs.len());
        let mut chunk_idx = 0usize;
        for (batch_idx, agg) in layer_aggs.iter().enumerate() {
            let b_start = batch_idx * max_agg_fan_in;
            let b_end = (b_start + max_agg_fan_in).min(shape.chunk_count);
            let expected_inner_count = b_end - b_start;
            if usize::from(agg.inner_count) != expected_inner_count
                || agg.statements.len() != expected_inner_count
                || usize::from(agg.inner_steps) != shape.chunk_steps
            {
                return Err(VerifyError::Malformed);
            }
            for stmt in &agg.statements {
                let expected_start = epoch_chunk_start_digest(
                    &stmt_digest,
                    layer_idx,
                    chunk_idx,
                    shape.chunk_count,
                    proof.leaf_fan_in,
                    proof.agg_fan_in,
                );
                if stmt.start_digest != expected_start {
                    return Err(VerifyError::BadStatement);
                }
                if let Some(ref prev) = prev_layer_digests {
                    let slice_start = chunk_idx * max_leaf_fan_in;
                    let slice_end = (slice_start + shape.chunk_steps).min(prev.len());
                    let mut acc = expected_start;
                    for d in &prev[slice_start..slice_end] {
                        acc = rpo::merge_in_domain(&acc, d, Fp::new(DOMAIN_RPO_STARK_STMT));
                    }
                    let real_count = slice_end - slice_start;
                    for pad_offset in real_count..shape.chunk_steps {
                        let pad =
                            epoch_pad_digest(&stmt_digest, layer_idx, slice_start + pad_offset);
                        acc = rpo::merge_in_domain(&acc, &pad, Fp::new(DOMAIN_RPO_STARK_STMT));
                    }
                    if stmt.end_digest != acc {
                        return Err(VerifyError::BadStatement);
                    }
                } else if stmt.end_digest != expected_layer0_ends[chunk_idx] {
                    // Layer 0 MUST match the verified `CommitteeQuorumLayer0Air` chunk end digest!
                    return Err(VerifyError::BadStatement);
                }
                chunk_idx += 1;
            }
            verify_aggregated_inner(agg, inner_params, outer_params, expected_outer_suite)?;
            let pub_digest =
                digest_from_bytes(&agg.public_inputs_digest).ok_or(VerifyError::Malformed)?;
            next_layer_digests.push(pub_digest);
        }
        debug_assert_eq!(chunk_idx, shape.chunk_count);
        prev_layer_digests = Some(next_layer_digests);
    }

    let root_layer = proof.layers.last().ok_or(VerifyError::Malformed)?;
    if root_layer.len() != 1 {
        return Err(VerifyError::Malformed);
    }
    let expected_votes_root =
        compute_epoch_votes_root(&root_layer[0], &stmt_digest).ok_or(VerifyError::Malformed)?;
    if proof.votes_root != expected_votes_root {
        return Err(VerifyError::BadStatement);
    }
    Ok(())
}

// ============================================================================================== //
// 7. VerifiedEpochCheckpoint: hardened light-client checkpoint binding committee handoff & seal  //
// ============================================================================================== //

/// Canonical byte length of [`VerifiedEpochCheckpointStatement`]:
/// `8 + 8 + 32 + 32 + 32 + 32 + 32 + 16 + 16 + 16 + 2 = 226` bytes.
pub const VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES: usize = 226;

/// Full light-client epoch checkpoint statement binding `(prev_epoch, next_epoch,
/// prev_state_root, next_state_root, prev_committee_root, next_committee_root, seal_id,
/// total_committee_weight, signed_weight, quorum_threshold, voter_count)` directly into an
/// in-circuit Layer-0 verified [`EpochCommitteeTransitionProof`].
///
/// Unlike raw [`RpoStatementAir`] chains, a [`VerifiedEpochCheckpoint`] **cannot** be forged
/// without a strict `> 2/3` BFT supermajority of private `RpoXmss` keys committed in
/// `prev_committee_root` (which binds exact `total_committee_weight`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedEpochCheckpointStatement {
    pub prev_epoch: u64,
    pub next_epoch: u64,
    pub prev_state_root: [u8; 32],
    pub next_state_root: [u8; 32],
    pub prev_committee_root: [u8; 32],
    pub next_committee_root: [u8; 32],
    pub seal_id: [u8; 32],
    pub total_committee_weight: u128,
    pub signed_weight: u128,
    pub quorum_threshold: u128,
    pub voter_count: u16,
}

impl VerifiedEpochCheckpointStatement {
    /// Derives the injective 32-byte commitment folding `(next_state_root, next_committee_root,
    /// seal_id)` into the [`EpochCommitteeTransitionStatement::next_state_root`] slot so every
    /// committee validator's in-circuit `RpoXmss` signature binds the entire handoff & seal.
    #[must_use]
    pub fn bound_transition_root(&self) -> [u8; 32] {
        let mut elems = Vec::with_capacity(24);
        push_bytes32_limbs(&mut elems, &self.next_state_root);
        push_bytes32_limbs(&mut elems, &self.next_committee_root);
        push_bytes32_limbs(&mut elems, &self.seal_id);
        digest_to_bytes(&rpo::hash_elements_in_domain(
            &elems,
            Fp::new(DOMAIN_EPOCH_CHECKPOINT_BIND),
        ))
    }

    /// Projects this full checkpoint statement to its bound [`EpochCommitteeTransitionStatement`].
    #[must_use]
    pub fn to_transition_statement(&self) -> EpochCommitteeTransitionStatement {
        EpochCommitteeTransitionStatement {
            prev_epoch: self.prev_epoch,
            next_epoch: self.next_epoch,
            prev_state_root: self.prev_state_root,
            next_state_root: self.bound_transition_root(),
            committee_root: self.prev_committee_root,
            total_committee_weight: self.total_committee_weight,
            signed_weight: self.signed_weight,
            quorum_threshold: self.quorum_threshold,
            voter_count: self.voter_count,
        }
    }

    /// Canonical 32-byte vote message signed by validators in `prev_committee_root`.
    #[must_use]
    pub fn vote_message(&self) -> [u8; 32] {
        self.to_transition_statement().vote_message()
    }

    /// Computes the injective RPO-256 digest committing to every field of this checkpoint
    /// statement (via its bound [`EpochCommitteeTransitionStatement`]).
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.to_transition_statement().digest()
    }

    /// Serializes canonically into [`VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES`] (`226`) bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES] {
        let mut out = [0u8; VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES];
        out[0..8].copy_from_slice(&self.prev_epoch.to_le_bytes());
        out[8..16].copy_from_slice(&self.next_epoch.to_le_bytes());
        out[16..48].copy_from_slice(&self.prev_state_root);
        out[48..80].copy_from_slice(&self.next_state_root);
        out[80..112].copy_from_slice(&self.prev_committee_root);
        out[112..144].copy_from_slice(&self.next_committee_root);
        out[144..176].copy_from_slice(&self.seal_id);
        out[176..192].copy_from_slice(&self.total_committee_weight.to_le_bytes());
        out[192..208].copy_from_slice(&self.signed_weight.to_le_bytes());
        out[208..224].copy_from_slice(&self.quorum_threshold.to_le_bytes());
        out[224..226].copy_from_slice(&self.voter_count.to_le_bytes());
        out
    }

    /// Parses a canonical 226-byte [`VerifiedEpochCheckpointStatement`].
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES {
            return None;
        }
        Some(Self {
            prev_epoch: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            next_epoch: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            prev_state_root: bytes[16..48].try_into().ok()?,
            next_state_root: bytes[48..80].try_into().ok()?,
            prev_committee_root: bytes[80..112].try_into().ok()?,
            next_committee_root: bytes[112..144].try_into().ok()?,
            seal_id: bytes[144..176].try_into().ok()?,
            total_committee_weight: u128::from_le_bytes(bytes[176..192].try_into().ok()?),
            signed_weight: u128::from_le_bytes(bytes[192..208].try_into().ok()?),
            quorum_threshold: u128::from_le_bytes(bytes[208..224].try_into().ok()?),
            voter_count: u16::from_le_bytes(bytes[224..226].try_into().ok()?),
        })
    }
}

/// Hardened suite-`0x04` light-client checkpoint backed by a Layer-0-verified
/// [`EpochCommitteeTransitionProof`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEpochCheckpoint {
    pub statement: VerifiedEpochCheckpointStatement,
    pub transition_proof: EpochCommitteeTransitionProof,
}

impl VerifiedEpochCheckpoint {
    /// Serializes canonically into bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let proof_bytes = self.transition_proof.to_bytes();
        let len = u32::try_from(proof_bytes.len()).unwrap_or(u32::MAX);
        let mut out =
            Vec::with_capacity(VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES + 4 + proof_bytes.len());
        out.extend_from_slice(&self.statement.to_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&proof_bytes);
        out
    }

    /// Decodes a canonical [`VerifiedEpochCheckpoint`].
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        const HDR: usize = VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES + 4;
        if bytes.len() < HDR {
            return None;
        }
        let statement = VerifiedEpochCheckpointStatement::from_bytes(
            &bytes[..VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES],
        )?;
        let len = u32::from_le_bytes(
            bytes[VERIFIED_EPOCH_CHECKPOINT_STATEMENT_BYTES..HDR]
                .try_into()
                .ok()?,
        ) as usize;
        if bytes.len() != HDR.checked_add(len)? {
            return None;
        }
        let transition_proof = EpochCommitteeTransitionProof::from_bytes(&bytes[HDR..])?;
        Some(Self {
            statement,
            transition_proof,
        })
    }
}

/// Proves a hardened [`VerifiedEpochCheckpoint`] attested by a real `>= quorum_threshold` subset
/// of `prev_committee` using default outer suite `0x01` (SHA-256).
pub fn prove_verified_epoch_checkpoint(
    statement: &VerifiedEpochCheckpointStatement,
    prev_committee: &[CommitteeMember],
    votes: &[EpochCommitteeVote],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    seed: [u8; 32],
) -> Result<VerifiedEpochCheckpoint, StarkError> {
    prove_verified_epoch_checkpoint_with_options(
        statement,
        prev_committee,
        votes,
        inner_params,
        outer_params,
        PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        EPOCH_COMMITTEE_MAX_FAN_IN,
        EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN,
        seed,
    )
}

/// Like [`prove_verified_epoch_checkpoint`], allowing explicit selection of `outer_suite`
/// (`0x01` SHA-256 or `0x02` SHA3-384) with default fan-in bounds.
#[allow(clippy::too_many_arguments)]
pub fn prove_verified_epoch_checkpoint_with_suite(
    statement: &VerifiedEpochCheckpointStatement,
    prev_committee: &[CommitteeMember],
    votes: &[EpochCommitteeVote],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    outer_suite: u8,
    seed: [u8; 32],
) -> Result<VerifiedEpochCheckpoint, StarkError> {
    prove_verified_epoch_checkpoint_with_options(
        statement,
        prev_committee,
        votes,
        inner_params,
        outer_params,
        outer_suite,
        EPOCH_COMMITTEE_MAX_FAN_IN,
        EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN,
        seed,
    )
}

/// Like [`prove_verified_epoch_checkpoint`], allowing explicit selection of `outer_suite`
/// (`0x01` SHA-256 or `0x02` SHA3-384) and per-layer fan-in bounds (`1..=64`).
#[allow(clippy::too_many_arguments)]
pub fn prove_verified_epoch_checkpoint_with_options(
    statement: &VerifiedEpochCheckpointStatement,
    prev_committee: &[CommitteeMember],
    votes: &[EpochCommitteeVote],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    outer_suite: u8,
    max_leaf_fan_in: usize,
    max_agg_fan_in: usize,
    seed: [u8; 32],
) -> Result<VerifiedEpochCheckpoint, StarkError> {
    if statement.next_state_root == [0u8; 32]
        || statement.prev_committee_root == [0u8; 32]
        || statement.next_committee_root == [0u8; 32]
        || statement.seal_id == [0u8; 32]
    {
        return Err(StarkError::InvalidParams(
            "checkpoint roots and seal_id must be non-zero",
        ));
    }
    let trans_stmt = statement.to_transition_statement();
    let transition_proof = prove_epoch_committee_transition_with_options(
        &trans_stmt,
        prev_committee,
        votes,
        inner_params,
        outer_params,
        outer_suite,
        max_leaf_fan_in,
        max_agg_fan_in,
        seed,
    )?;
    Ok(VerifiedEpochCheckpoint {
        statement: *statement,
        transition_proof,
    })
}

/// Verifies a single [`VerifiedEpochCheckpoint`] with full security floors enforced.
pub fn verify_verified_epoch_checkpoint(
    checkpoint: &VerifiedEpochCheckpoint,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(inner_params)?;
    check_security_floor(outer_params)?;
    verify_verified_epoch_checkpoint_inner(checkpoint, inner_params, outer_params, None)
}

/// Suite-pinned companion to [`verify_verified_epoch_checkpoint`].
pub fn verify_verified_epoch_checkpoint_with_suite(
    checkpoint: &VerifiedEpochCheckpoint,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    check_security_floor(inner_params)?;
    check_security_floor(outer_params)?;
    verify_verified_epoch_checkpoint_inner(
        checkpoint,
        inner_params,
        outer_params,
        Some(expected_outer_suite),
    )
}

#[cfg(any(test, feature = "release-suite"))]
pub fn verify_verified_epoch_checkpoint_unchecked_params(
    checkpoint: &VerifiedEpochCheckpoint,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_verified_epoch_checkpoint_inner(checkpoint, inner_params, outer_params, None)
}

#[cfg(any(test, feature = "release-suite"))]
pub fn verify_verified_epoch_checkpoint_with_suite_unchecked_params(
    checkpoint: &VerifiedEpochCheckpoint,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(), VerifyError> {
    verify_verified_epoch_checkpoint_inner(
        checkpoint,
        inner_params,
        outer_params,
        Some(expected_outer_suite),
    )
}

fn verify_verified_epoch_checkpoint_inner(
    checkpoint: &VerifiedEpochCheckpoint,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: Option<u8>,
) -> Result<(), VerifyError> {
    let s = &checkpoint.statement;
    if s.next_state_root == [0u8; 32]
        || s.prev_committee_root == [0u8; 32]
        || s.next_committee_root == [0u8; 32]
        || s.seal_id == [0u8; 32]
    {
        return Err(VerifyError::BadStatement);
    }
    let Some(min_quorum) = bft_supermajority_quorum(s.total_committee_weight) else {
        return Err(VerifyError::BadStatement);
    };
    if s.signed_weight > s.total_committee_weight
        || s.quorum_threshold < min_quorum
        || s.quorum_threshold > s.total_committee_weight
        || s.signed_weight < s.quorum_threshold
    {
        return Err(VerifyError::BadStatement);
    }
    let expected_trans = s.to_transition_statement();
    verify_epoch_committee_transition_inner(
        &expected_trans,
        &checkpoint.transition_proof,
        inner_params,
        outer_params,
        expected_outer_suite,
    )
}

/// Verifies a contiguous chain of [`VerifiedEpochCheckpoint`]s anchored at a trusted
/// `(trusted_epoch, trusted_state_root, trusted_committee_root)`, returning the verified tip
/// `(epoch, state_root, committee_root)`.
pub fn verify_epoch_checkpoint_chain(
    trusted_epoch: u64,
    trusted_state_root: [u8; 32],
    trusted_committee_root: [u8; 32],
    checkpoints: &[VerifiedEpochCheckpoint],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(u64, [u8; 32], [u8; 32]), VerifyError> {
    check_security_floor(inner_params)?;
    check_security_floor(outer_params)?;
    verify_epoch_checkpoint_chain_inner(
        trusted_epoch,
        trusted_state_root,
        trusted_committee_root,
        checkpoints,
        inner_params,
        outer_params,
        None,
    )
}

/// Suite-pinned companion to [`verify_epoch_checkpoint_chain`].
pub fn verify_epoch_checkpoint_chain_with_suite(
    trusted_epoch: u64,
    trusted_state_root: [u8; 32],
    trusted_committee_root: [u8; 32],
    checkpoints: &[VerifiedEpochCheckpoint],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: u8,
) -> Result<(u64, [u8; 32], [u8; 32]), VerifyError> {
    check_security_floor(inner_params)?;
    check_security_floor(outer_params)?;
    verify_epoch_checkpoint_chain_inner(
        trusted_epoch,
        trusted_state_root,
        trusted_committee_root,
        checkpoints,
        inner_params,
        outer_params,
        Some(expected_outer_suite),
    )
}

#[cfg(any(test, feature = "release-suite"))]
pub fn verify_epoch_checkpoint_chain_unchecked_params(
    trusted_epoch: u64,
    trusted_state_root: [u8; 32],
    trusted_committee_root: [u8; 32],
    checkpoints: &[VerifiedEpochCheckpoint],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> Result<(u64, [u8; 32], [u8; 32]), VerifyError> {
    verify_epoch_checkpoint_chain_inner(
        trusted_epoch,
        trusted_state_root,
        trusted_committee_root,
        checkpoints,
        inner_params,
        outer_params,
        None,
    )
}

fn verify_epoch_checkpoint_chain_inner(
    trusted_epoch: u64,
    trusted_state_root: [u8; 32],
    trusted_committee_root: [u8; 32],
    checkpoints: &[VerifiedEpochCheckpoint],
    inner_params: &StarkParams,
    outer_params: &StarkParams,
    expected_outer_suite: Option<u8>,
) -> Result<(u64, [u8; 32], [u8; 32]), VerifyError> {
    if checkpoints.is_empty() {
        return Err(VerifyError::BadStatement);
    }
    let mut cur_epoch = trusted_epoch;
    let mut cur_state = trusted_state_root;
    let mut cur_comm = trusted_committee_root;
    for ckpt in checkpoints {
        if ckpt.statement.prev_epoch != cur_epoch
            || ckpt.statement.prev_state_root != cur_state
            || ckpt.statement.prev_committee_root != cur_comm
        {
            return Err(VerifyError::BadStatement);
        }
        verify_verified_epoch_checkpoint_inner(
            ckpt,
            inner_params,
            outer_params,
            expected_outer_suite,
        )?;
        cur_epoch = ckpt.statement.next_epoch;
        cur_state = ckpt.statement.next_state_root;
        cur_comm = ckpt.statement.next_committee_root;
    }
    Ok((cur_epoch, cur_state, cur_comm))
}

#[cfg(test)]
mod epoch_committee_tests {
    use super::*;
    use crate::rpo_xmss::RpoXmssKeypair;

    fn test_params() -> (StarkParams, StarkParams) {
        let inner = StarkParams {
            blowup: 16,
            queries: 2,
            grinding_bits: 0,
            fri_arity: 2,
            remainder_degree: 16,
        };
        let outer = StarkParams {
            blowup: 16,
            queries: 2,
            grinding_bits: 0,
            fri_arity: 8,
            remainder_degree: 16,
        };
        (inner, outer)
    }

    #[test]
    fn tree_plan_bounds_1024_validator_committee_and_statement_codec() {
        let plan_1024 = plan_epoch_committee_tree(
            1_024,
            EPOCH_COMMITTEE_MAX_FAN_IN,
            EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN,
        )
        .unwrap();
        assert_eq!(plan_1024.len(), 2);
        assert_eq!(
            plan_1024[0],
            EpochCommitteeLayerShape {
                input_count: 1_024,
                chunk_count: 16,
                chunk_steps: 64,
                agg_proof_count: 4,
            }
        );
        assert_eq!(
            plan_1024[1],
            EpochCommitteeLayerShape {
                input_count: 4,
                chunk_count: 1,
                chunk_steps: 4,
                agg_proof_count: 1,
            }
        );
        for layer in &plan_1024 {
            assert!(layer.chunk_steps <= EPOCH_COMMITTEE_MAX_FAN_IN);
            assert!(layer.agg_proof_count <= EPOCH_COMMITTEE_MAX_FAN_IN);
        }

        let plan_4096 = plan_epoch_committee_tree(
            4_096,
            EPOCH_COMMITTEE_MAX_FAN_IN,
            EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN,
        )
        .unwrap();
        assert_eq!(plan_4096.len(), 2);
        assert_eq!(plan_4096[0].chunk_count, 64);
        assert_eq!(plan_4096[0].agg_proof_count, 16);
        assert_eq!(plan_4096[1].agg_proof_count, 1);

        // Invalid plans rejected cleanly:
        assert!(plan_epoch_committee_tree(0, 64, 4).is_none());
        assert!(plan_epoch_committee_tree(EPOCH_COMMITTEE_MAX_VALIDATORS + 1, 64, 4).is_none());
        assert!(plan_epoch_committee_tree(10, 0, 4).is_none());
        assert!(plan_epoch_committee_tree(10, 65, 4).is_none());
        assert!(plan_epoch_committee_tree(10, 64, 0).is_none());
        assert!(plan_epoch_committee_tree(10, 64, 65).is_none());
        assert!(plan_epoch_committee_tree(5, 1, 1).is_none());

        // Statement wire round-trip and exact-length enforcement:
        let stmt = EpochCommitteeTransitionStatement {
            prev_epoch: 41,
            next_epoch: 42,
            prev_state_root: [0x11; 32],
            next_state_root: [0x22; 32],
            committee_root: [0x33; 32],
            total_committee_weight: 1_000,
            signed_weight: 850,
            quorum_threshold: 667,
            voter_count: 4,
        };
        let bytes = stmt.to_bytes();
        assert_eq!(bytes.len(), EPOCH_COMMITTEE_STATEMENT_BYTES);
        assert_eq!(
            EpochCommitteeTransitionStatement::from_bytes(&bytes),
            Some(stmt)
        );
        assert_eq!(
            EpochCommitteeTransitionStatement::from_bytes(&bytes[..bytes.len() - 1]),
            None
        );
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert_eq!(EpochCommitteeTransitionStatement::from_bytes(&extra), None);
    }

    #[test]
    fn epoch_committee_transition_proves_verifies_and_rejects_tamper_and_under_quorum() {
        let (inner_params, outer_params) = test_params();

        let weights: [u128; 5] = [300, 250, 200, 150, 100];
        let mut keypairs: Vec<RpoXmssKeypair> = (0..5u8)
            .map(|i| RpoXmssKeypair::from_seed([0x40 + i; 32]))
            .collect();
        let committee: Vec<CommitteeMember> = keypairs
            .iter()
            .zip(weights)
            .map(|(kp, weight)| CommitteeMember {
                public_key: kp.public_key(),
                weight,
            })
            .collect();
        let committee_root = compute_committee_root(&committee);

        let stmt = EpochCommitteeTransitionStatement {
            prev_epoch: 99,
            next_epoch: 100,
            prev_state_root: [0xaa; 32],
            next_state_root: [0xbb; 32],
            committee_root,
            total_committee_weight: 1_000,
            signed_weight: 850,
            quorum_threshold: 667,
            voter_count: 4,
        };
        let vote_msg = stmt.vote_message();
        let voter_indices: [usize; 4] = [0, 1, 2, 4];
        let votes: Vec<EpochCommitteeVote> = voter_indices
            .iter()
            .map(|&idx| EpochCommitteeVote {
                member_index: idx as u16,
                signature: keypairs[idx].sign_for_slot(0, 0, &vote_msg).unwrap(),
            })
            .collect();

        // 1. Valid quorum transition proves, verifies, and round-trips canonically.
        let proof = prove_epoch_committee_transition(
            &stmt,
            &committee,
            &votes,
            &inner_params,
            &outer_params,
            [0x71; 32],
        )
        .unwrap();
        assert_eq!(proof.layer_count(), 1);
        assert_eq!(proof.proof_count(), 1);
        assert_eq!(
            verify_epoch_committee_transition_unchecked_params(
                &stmt,
                &proof,
                &inner_params,
                &outer_params
            ),
            Ok(())
        );
        // Full security-floor verifier rejects toy params.
        assert_eq!(
            verify_epoch_committee_transition(&stmt, &proof, &inner_params, &outer_params),
            Err(VerifyError::BadStatement)
        );
        let env = proof.to_envelope();
        assert_eq!(env.suite_id, PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1);
        assert_eq!(
            verify_epoch_committee_transition_envelope(&stmt, &env, &inner_params, &outer_params),
            Err(VerifyError::BadStatement)
        );

        let wire = proof.to_bytes();
        let decoded = EpochCommitteeTransitionProof::from_bytes(&wire).unwrap();
        assert_eq!(decoded, proof);
        assert_eq!(
            verify_epoch_committee_transition_unchecked_params(
                &stmt,
                &decoded,
                &inner_params,
                &outer_params
            ),
            Ok(())
        );

        // Vote order independence: reversed input order produces the exact same proof.
        let mut reversed_votes = votes.clone();
        reversed_votes.reverse();
        let proof_rev = prove_epoch_committee_transition(
            &stmt,
            &committee,
            &reversed_votes,
            &inner_params,
            &outer_params,
            [0x71; 32],
        )
        .unwrap();
        assert_eq!(proof_rev, proof);

        // 2. Multi-layer bounded-fan-in tree (`max_leaf_fan_in = 2, max_agg_fan_in = 2` on 5 voters
        //    -> Layer 0: 3 chunks with padding -> 2 AggregatedProofs; Layer 1: 1 root AggregatedProof).
        let mut all5_votes = votes.clone();
        all5_votes.push(EpochCommitteeVote {
            member_index: 3,
            signature: keypairs[3].sign_for_slot(0, 0, &vote_msg).unwrap(),
        });
        let stmt5 = EpochCommitteeTransitionStatement {
            signed_weight: 1_000,
            voter_count: 5,
            ..stmt
        };
        let multi = prove_epoch_committee_transition_with_options(
            &stmt5,
            &committee,
            &all5_votes,
            &inner_params,
            &outer_params,
            PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            2,
            2,
            [0x72; 32],
        )
        .unwrap();
        assert_eq!(multi.layer_count(), 2);
        assert_eq!(multi.layers[0].len(), 2);
        assert_eq!(multi.layers[1].len(), 1);
        assert_eq!(
            verify_epoch_committee_transition_unchecked_params(
                &stmt5,
                &multi,
                &inner_params,
                &outer_params
            ),
            Ok(())
        );
        assert_eq!(
            EpochCommitteeTransitionProof::from_bytes(&multi.to_bytes()),
            Some(multi.clone())
        );

        // Tampering Layer-1 statement end_digest (breaking layer-to-layer linkage) fails.
        {
            let mut bad_multi = multi.clone();
            bad_multi.layers[1][0].statements[0].end_digest[0] += Fp::ONE;
            assert!(
                verify_epoch_committee_transition_unchecked_params(
                    &stmt5,
                    &bad_multi,
                    &inner_params,
                    &outer_params
                )
                .is_err()
            );
        }

        // 3. Tampered roots, epochs, weights, or votes_root ALL fail verification.
        let mut bad_prev_root = stmt;
        bad_prev_root.prev_state_root[0] ^= 0x01;
        let mut bad_next_root = stmt;
        bad_next_root.next_state_root[31] ^= 0x01;
        let mut bad_comm_root = stmt;
        bad_comm_root.committee_root[7] ^= 0x01;
        let mut bad_epoch = stmt;
        bad_epoch.next_epoch = 101;
        let mut bad_weight = stmt;
        bad_weight.signed_weight = 900;

        for tampered_stmt in [
            bad_prev_root,
            bad_next_root,
            bad_comm_root,
            bad_epoch,
            bad_weight,
        ] {
            // Against original proof:
            assert!(
                verify_epoch_committee_transition_unchecked_params(
                    &tampered_stmt,
                    &proof,
                    &inner_params,
                    &outer_params
                )
                .is_err()
            );
            // Even when attacker copies tampered statement into proof.statement:
            let mut forged = proof.clone();
            forged.statement = tampered_stmt;
            assert!(
                verify_epoch_committee_transition_unchecked_params(
                    &tampered_stmt,
                    &forged,
                    &inner_params,
                    &outer_params
                )
                .is_err()
            );
        }

        // Tampered votes_root or outer proof byte rejected:
        {
            let mut bad = proof.clone();
            bad.votes_root[0] ^= 0x80;
            assert_eq!(
                verify_epoch_committee_transition_unchecked_params(
                    &stmt,
                    &bad,
                    &inner_params,
                    &outer_params
                ),
                Err(VerifyError::BadStatement)
            );
        }
        {
            let mut bad = proof.clone();
            let mid = bad.layers[0][0].outer_proof_bytes.len() / 2;
            bad.layers[0][0].outer_proof_bytes[mid] ^= 0x01;
            assert!(
                verify_epoch_committee_transition_unchecked_params(
                    &stmt,
                    &bad,
                    &inner_params,
                    &outer_params
                )
                .is_err()
            );
        }

        // 4. Under-quorum weights fail on both prover and verifier.
        let under_quorum_stmt = EpochCommitteeTransitionStatement {
            signed_weight: 550, // votes[0..2] = 300 + 250 = 550 < 667
            voter_count: 2,
            ..stmt
        };
        assert_eq!(
            prove_epoch_committee_transition(
                &under_quorum_stmt,
                &committee,
                &votes[..2],
                &inner_params,
                &outer_params,
                [0x73; 32],
            ),
            Err(StarkError::InvalidParams(
                "epoch committee transition statement violates epoch/quorum/count invariants"
            ))
        );
        // Claiming higher weight than actual submitted votes fails with ConstraintsNotSatisfied:
        let inflated_stmt = EpochCommitteeTransitionStatement {
            signed_weight: 700,
            voter_count: 2,
            ..stmt
        };
        assert_eq!(
            prove_epoch_committee_transition(
                &inflated_stmt,
                &committee,
                &votes[..2],
                &inner_params,
                &outer_params,
                [0x74; 32],
            ),
            Err(StarkError::ConstraintsNotSatisfied)
        );
        // Verifier rejects under-quorum statement directly:
        let mut under_proof = proof.clone();
        under_proof.statement = under_quorum_stmt;
        assert_eq!(
            verify_epoch_committee_transition_unchecked_params(
                &under_quorum_stmt,
                &under_proof,
                &inner_params,
                &outer_params
            ),
            Err(VerifyError::BadStatement)
        );

        // 5. Forged RpoXmss signature, duplicate voter, and wrong committee_root rejected by prover.
        let mut forged_votes = votes.clone();
        forged_votes[0].signature.wots[0][0] ^= 1;
        assert_eq!(
            prove_epoch_committee_transition(
                &stmt,
                &committee,
                &forged_votes,
                &inner_params,
                &outer_params,
                [0x75; 32],
            ),
            Err(StarkError::ConstraintsNotSatisfied)
        );

        let dup_votes = vec![
            votes[0].clone(),
            votes[0].clone(),
            votes[1].clone(),
            votes[2].clone(),
        ];
        assert_eq!(
            prove_epoch_committee_transition(
                &stmt,
                &committee,
                &dup_votes,
                &inner_params,
                &outer_params,
                [0x76; 32],
            ),
            Err(StarkError::InvalidTrace(
                "duplicate member_index in epoch committee votes"
            ))
        );

        assert_eq!(
            prove_epoch_committee_transition(
                &bad_comm_root,
                &committee,
                &votes,
                &inner_params,
                &outer_params,
                [0x77; 32],
            ),
            Err(StarkError::InvalidTrace(
                "committee slice does not match statement.committee_root"
            ))
        );

        // 6. Wire codec rejects truncation, trailing bytes, bad version (including legacy v1),
        //    and fan-in > 64.
        assert!(EpochCommitteeTransitionProof::from_bytes(&wire[..wire.len() - 1]).is_none());
        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(EpochCommitteeTransitionProof::from_bytes(&trailing).is_none());
        let mut bad_ver = wire.clone();
        bad_ver[0] = 99;
        assert!(EpochCommitteeTransitionProof::from_bytes(&bad_ver).is_none());
        let mut legacy_v1 = wire.clone();
        legacy_v1[0] = 1;
        assert!(EpochCommitteeTransitionProof::from_bytes(&legacy_v1).is_none());
        let mut bad_fan = wire;
        // Layout: version(1) || statement(146) || committee_size(2) || leaf_fan_in(2)
        let fan_off = 1 + EPOCH_COMMITTEE_STATEMENT_BYTES + 2;
        bad_fan[fan_off..fan_off + 2].copy_from_slice(&65u16.to_le_bytes());
        assert!(EpochCommitteeTransitionProof::from_bytes(&bad_fan).is_none());
    }

    #[test]
    fn e02_adversarial_zero_key_dummy_digest_forgery_is_strictly_rejected() {
        let (inner_params, outer_params) = test_params();

        // Honest committee whose private keys the attacker does NOT possess.
        let mut honest_kps: Vec<RpoXmssKeypair> = (0..4u8)
            .map(|i| RpoXmssKeypair::from_seed([0x90 + i; 32]))
            .collect();
        let committee: Vec<CommitteeMember> = honest_kps
            .iter()
            .map(|kp| CommitteeMember {
                public_key: kp.public_key(),
                weight: 250,
            })
            .collect();
        let real_committee_root = compute_committee_root(&committee);

        // Attacker chooses an arbitrary forged `next_state_root` with ZERO validator keys!
        let forged_stmt = EpochCommitteeTransitionStatement {
            prev_epoch: 500,
            next_epoch: 501,
            prev_state_root: [0x11; 32],
            next_state_root: [0xde; 32],
            committee_root: real_committee_root,
            total_committee_weight: 1_000,
            signed_weight: 750,
            quorum_threshold: 667,
            voter_count: 3,
        };
        let stmt_digest = forged_stmt.digest();
        let start = epoch_chunk_start_digest(
            &stmt_digest,
            0,
            0,
            1,
            EPOCH_COMMITTEE_MAX_FAN_IN as u16,
            EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN as u16,
        );
        // Exact `[E-02]` zero-key exploit: feed dummy `[Fp::ZERO; 4]` digests into `RpoStatementAir`!
        let dummy_digests = vec![[Fp::ZERO; 4]; 3];
        let (trace, rpo_stmt) = rpo_statement_trace(start, &dummy_digests);
        let inner_proof = prove_rpo(
            &RpoStatementAir {
                statement: rpo_stmt,
            },
            &trace,
            &inner_params,
            [0x1a; 32],
        )
        .unwrap();
        let root_agg = aggregate_rpo_proofs_with_suite(
            &[rpo_stmt],
            &[inner_proof],
            &inner_params,
            &outer_params,
            PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            [0x1b; 32],
        )
        .unwrap();
        let forged_votes_root = compute_epoch_votes_root(&root_agg, &stmt_digest).unwrap();

        // Attempt A: Empty `layer0_quorum_proofs` (old v1 zero-key forgery).
        let forged_empty_l0 = EpochCommitteeTransitionProof {
            version: EPOCH_COMMITTEE_PROOF_VERSION,
            statement: forged_stmt,
            committee_size: 4,
            leaf_fan_in: EPOCH_COMMITTEE_MAX_FAN_IN as u16,
            agg_fan_in: EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN as u16,
            votes_root: forged_votes_root,
            layer0_quorum_proofs: Vec::new(),
            layers: vec![vec![root_agg.clone()]],
        };
        assert!(
            verify_epoch_committee_transition_unchecked_params(
                &forged_stmt,
                &forged_empty_l0,
                &inner_params,
                &outer_params
            )
            .is_err()
        );

        // Attempt B: Attacker fabricates a fake `CommitteeQuorumChunkProof` with attacker-owned
        // keys (different committee) and patches its statement to `real_committee_root`!
        let mut fake_kps: Vec<RpoXmssKeypair> = (0..4u8)
            .map(|i| RpoXmssKeypair::from_seed([0xc0 + i; 32]))
            .collect();
        let fake_committee: Vec<CommitteeMember> = fake_kps
            .iter()
            .map(|kp| CommitteeMember {
                public_key: kp.public_key(),
                weight: 250,
            })
            .collect();
        let fake_comm_root = compute_committee_root(&fake_committee);
        let fake_stmt = EpochCommitteeTransitionStatement {
            committee_root: fake_comm_root,
            ..forged_stmt
        };
        let fake_msg = fake_stmt.vote_message();
        let fake_votes: Vec<EpochCommitteeVote> = (0..3)
            .map(|i| EpochCommitteeVote {
                member_index: i as u16,
                signature: fake_kps[i].sign_for_slot(0, 0, &fake_msg).unwrap(),
            })
            .collect();
        let attacker_proof = prove_epoch_committee_transition(
            &fake_stmt,
            &fake_committee,
            &fake_votes,
            &inner_params,
            &outer_params,
            [0x1c; 32],
        )
        .unwrap();
        // Substituting real_committee_root MUST fail!
        let mut patched = attacker_proof.clone();
        patched.statement = forged_stmt;
        patched.layer0_quorum_proofs[0].statement.committee_root = real_committee_root;
        patched.layer0_quorum_proofs[0].statement.vote_msg = forged_stmt.vote_message();
        patched.layer0_quorum_proofs[0].statement.statement_digest = stmt_digest;
        assert!(
            verify_epoch_committee_transition_unchecked_params(
                &forged_stmt,
                &patched,
                &inner_params,
                &outer_params
            )
            .is_err()
        );

        // Attempt C: Stealing a legitimate proof for a DIFFERENT `next_state_root` and swapping
        // `next_state_root` MUST fail!
        let honest_stmt = EpochCommitteeTransitionStatement {
            next_state_root: [0x22; 32],
            ..forged_stmt
        };
        let honest_msg = honest_stmt.vote_message();
        let honest_votes: Vec<EpochCommitteeVote> = (0..3)
            .map(|i| EpochCommitteeVote {
                member_index: i as u16,
                signature: honest_kps[i].sign_for_slot(0, 0, &honest_msg).unwrap(),
            })
            .collect();
        let honest_proof = prove_epoch_committee_transition(
            &honest_stmt,
            &committee,
            &honest_votes,
            &inner_params,
            &outer_params,
            [0x1d; 32],
        )
        .unwrap();
        assert_eq!(
            verify_epoch_committee_transition_unchecked_params(
                &honest_stmt,
                &honest_proof,
                &inner_params,
                &outer_params
            ),
            Ok(())
        );
        let mut replayed = honest_proof.clone();
        replayed.statement = forged_stmt;
        replayed.layer0_quorum_proofs[0].statement.vote_msg = forged_stmt.vote_message();
        assert!(
            verify_epoch_committee_transition_unchecked_params(
                &forged_stmt,
                &replayed,
                &inner_params,
                &outer_params
            )
            .is_err()
        );

        // Attempt D: Duplicate voter across Layer-0 chunks (cross-chunk replay) MUST fail!
        let dup_stmt = EpochCommitteeTransitionStatement {
            signed_weight: 750,
            quorum_threshold: 667,
            voter_count: 3,
            ..honest_stmt
        };
        let dup_stmt_digest = dup_stmt.digest();
        let (w0, d0) =
            build_verified_voter_witness(&committee, &honest_votes[0], &honest_msg).unwrap();
        let chunk_start0 = epoch_chunk_start_digest(&dup_stmt_digest, 0, 0, 3, 1, 4);
        let chunk_end0 = rpo::merge_in_domain(&chunk_start0, &d0, Fp::new(DOMAIN_RPO_STARK_STMT));
        let l0_chunk0 = crate::committee_air::prove_committee_quorum_chunk(
            &CommitteeQuorumChunkStatement {
                committee_root: real_committee_root,
                committee_size: 4,
                total_committee_weight: 1_000,
                vote_msg: honest_msg,
                chunk_voter_count: 1,
                first_member_index: 0,
                last_member_index: 0,
                chunk_weight: 250,
                chunk_start_digest: chunk_start0,
                chunk_end_digest: chunk_end0,
                chunk_steps: 1,
                chunk_slot_offset: 0,
                statement_digest: dup_stmt_digest,
            },
            &[w0],
            &outer_params,
            PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            [0x1e; 32],
        )
        .unwrap();
        let mut dup_proof = honest_proof.clone();
        dup_proof.statement = dup_stmt;
        dup_proof.leaf_fan_in = 1;
        dup_proof.layer0_quorum_proofs = vec![l0_chunk0.clone(), l0_chunk0.clone(), l0_chunk0];
        assert!(
            verify_epoch_committee_transition_unchecked_params(
                &dup_stmt,
                &dup_proof,
                &inner_params,
                &outer_params
            )
            .is_err()
        );
    }

    #[test]
    fn verified_epoch_checkpoint_chain_proves_verifies_and_rejects_tamper() {
        let (inner_params, outer_params) = test_params();

        let mut kp0 = [
            RpoXmssKeypair::from_seed([0x31; 32]),
            RpoXmssKeypair::from_seed([0x32; 32]),
        ];
        let comm0: Vec<CommitteeMember> = kp0
            .iter()
            .map(|k| CommitteeMember {
                public_key: k.public_key(),
                weight: 500,
            })
            .collect();
        let root0 = compute_committee_root(&comm0);

        let mut kp1 = [
            RpoXmssKeypair::from_seed([0x41; 32]),
            RpoXmssKeypair::from_seed([0x42; 32]),
        ];
        let comm1: Vec<CommitteeMember> = kp1
            .iter()
            .map(|k| CommitteeMember {
                public_key: k.public_key(),
                weight: 600,
            })
            .collect();
        let root1 = compute_committee_root(&comm1);
        let root2 = [0x99; 32];

        let s1 = VerifiedEpochCheckpointStatement {
            prev_epoch: 10,
            next_epoch: 11,
            prev_state_root: [0x10; 32],
            next_state_root: [0x11; 32],
            prev_committee_root: root0,
            next_committee_root: root1,
            seal_id: [0xa1; 32],
            total_committee_weight: 1_000,
            signed_weight: 1_000,
            quorum_threshold: 667,
            voter_count: 2,
        };
        let msg1 = s1.vote_message();
        let v1 = vec![
            EpochCommitteeVote {
                member_index: 0,
                signature: kp0[0].sign_for_slot(0, 0, &msg1).unwrap(),
            },
            EpochCommitteeVote {
                member_index: 1,
                signature: kp0[1].sign_for_slot(0, 0, &msg1).unwrap(),
            },
        ];
        let ckpt1 = prove_verified_epoch_checkpoint(
            &s1,
            &comm0,
            &v1,
            &inner_params,
            &outer_params,
            [0x61; 32],
        )
        .unwrap();

        let s2 = VerifiedEpochCheckpointStatement {
            prev_epoch: 11,
            next_epoch: 12,
            prev_state_root: [0x11; 32],
            next_state_root: [0x12; 32],
            prev_committee_root: root1,
            next_committee_root: root2,
            seal_id: [0xa2; 32],
            total_committee_weight: 1_200,
            signed_weight: 1_200,
            quorum_threshold: 801,
            voter_count: 2,
        };
        let msg2 = s2.vote_message();
        let v2 = vec![
            EpochCommitteeVote {
                member_index: 0,
                signature: kp1[0].sign_for_slot(0, 0, &msg2).unwrap(),
            },
            EpochCommitteeVote {
                member_index: 1,
                signature: kp1[1].sign_for_slot(0, 0, &msg2).unwrap(),
            },
        ];
        let ckpt2 = prove_verified_epoch_checkpoint(
            &s2,
            &comm1,
            &v2,
            &inner_params,
            &outer_params,
            [0x62; 32],
        )
        .unwrap();

        // Canonical wire round-trip:
        let bytes1 = ckpt1.to_bytes();
        assert_eq!(
            VerifiedEpochCheckpoint::from_bytes(&bytes1),
            Some(ckpt1.clone())
        );

        // Valid chain advances from epoch 10 -> 12:
        let tip = verify_epoch_checkpoint_chain_unchecked_params(
            10,
            [0x10; 32],
            root0,
            &[ckpt1.clone(), ckpt2.clone()],
            &inner_params,
            &outer_params,
        )
        .unwrap();
        assert_eq!(tip, (12, [0x12; 32], root2));

        // Tampering seal_id or next_committee_root or breaking linkage MUST fail!
        let mut bad_seal = ckpt1.clone();
        bad_seal.statement.seal_id[0] ^= 1;
        assert!(
            verify_verified_epoch_checkpoint_unchecked_params(
                &bad_seal,
                &inner_params,
                &outer_params
            )
            .is_err()
        );

        let mut bad_next_comm = ckpt1.clone();
        bad_next_comm.statement.next_committee_root[0] ^= 1;
        assert!(
            verify_verified_epoch_checkpoint_unchecked_params(
                &bad_next_comm,
                &inner_params,
                &outer_params
            )
            .is_err()
        );

        assert!(
            verify_epoch_checkpoint_chain_unchecked_params(
                10,
                [0x10; 32],
                root0,
                &[ckpt2], // skipped epoch 10 -> 11!
                &inner_params,
                &outer_params,
            )
            .is_err()
        );
    }

    #[test]
    fn epoch_committee_transition_enforces_byte_cap_and_suite_pinning() {
        // Regression test (03 H-02): top-level byte cap rejects >16 MiB payloads immediately.
        let oversized = vec![EPOCH_COMMITTEE_PROOF_VERSION; MAX_EPOCH_COMMITTEE_PROOF_BYTES + 1];
        assert!(EpochCommitteeTransitionProof::from_bytes(&oversized).is_none());

        // Regression test (03 H-03): suite-0x01 proof cannot downgrade a suite-0x02 pinned verifier.
        let (inner_params, outer_params) = test_params();
        let kp = RpoXmssKeypair::from_seed([0x61; 32]);
        let committee = vec![CommitteeMember {
            public_key: kp.public_key(),
            weight: 100,
        }];
        let root = compute_committee_root(&committee);
        let stmt = EpochCommitteeTransitionStatement {
            prev_epoch: 1,
            next_epoch: 2,
            prev_state_root: [0xaa; 32],
            next_state_root: [0xbb; 32],
            committee_root: root,
            total_committee_weight: 100,
            signed_weight: 100,
            quorum_threshold: 67,
            voter_count: 1,
        };
        let mut kp_mut = kp;
        let sig = kp_mut.sign_for_slot(0, 0, &stmt.vote_message()).unwrap();
        let votes = vec![EpochCommitteeVote {
            member_index: 0,
            signature: sig,
        }];
        let proof_01 = prove_epoch_committee_transition_with_options(
            &stmt,
            &committee,
            &votes,
            &inner_params,
            &outer_params,
            PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            EPOCH_COMMITTEE_MAX_FAN_IN,
            EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN,
            [0x62; 32],
        )
        .unwrap();
        assert_eq!(
            verify_epoch_committee_transition_with_suite_unchecked_params(
                &stmt,
                &proof_01,
                &inner_params,
                &outer_params,
                PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            ),
            Ok(())
        );
        assert_eq!(
            verify_epoch_committee_transition_with_suite_unchecked_params(
                &stmt,
                &proof_01,
                &inner_params,
                &outer_params,
                PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            ),
            Err(VerifyError::BadStatement)
        );
    }

    #[test]
    fn aggregated_verifier_prechecks_outer_bytes_and_pow_before_schedule() {
        // Regression test (03 H-02): malformed empty outer proof or zero-PoW outer proof for
        // max-cost `inner_steps = 64` + `RECURSION_INNER` rejects cheaply BEFORE `compile_schedule`.
        let inner = StarkParams::RECURSION_INNER;
        let outer = StarkParams::DEFAULT; // grinding_bits = 20
        let stmt = RpoStatement {
            steps: MAX_STATEMENT_STEPS as u16,
            start_digest: [Fp::ONE; 4],
            end_digest: [Fp::new(2); 4],
        };
        let digest = compute_public_inputs_digest(
            AGGREGATED_PROOF_VERSION,
            stmt.steps,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &[stmt],
            &inner,
        );

        // 1. Empty outer_proof_bytes -> immediate `Malformed` without compiling schedule.
        let empty_outer = AggregatedProof {
            version: AGGREGATED_PROOF_VERSION,
            inner_count: 1,
            inner_steps: stmt.steps,
            statements: vec![stmt],
            outer_suite: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            outer_proof_bytes: Vec::new(),
            public_inputs_digest: digest,
        };
        assert_eq!(
            verify_aggregated_proof_with_suite(
                &empty_outer,
                &inner,
                &outer,
                PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
            ),
            Err(VerifyError::Malformed)
        );

        // 2. Syntactically shaped outer proof with `pow_nonce = 0` -> fails `ProofOfWork`
        //    BEFORE compiling the 57 MiB periodic schedule or running 114x65536 INTTs!
        let shape = Shape::from_inner(stmt.steps as usize, &inner).unwrap();
        let (raw_len, period_len, pins_len) = measure_schedule(&shape);
        assert_eq!(pins_len, 16);
        assert_eq!(pins_len, compile_schedule(&shape).3.len());
        let dims = LayoutDims::compute(
            raw_len,
            shape.width,
            shape.num_constraints,
            ALPHA as usize + 1,
            period_len.max(CYCLE),
            &outer,
        )
        .unwrap();
        let fake_outer = StarkProof384 {
            trace_root: [0x11; 48],
            composition_root: [0x22; 48],
            ood_trace: vec![Fp3::ZERO; dims.width],
            ood_trace_next: vec![Fp3::ZERO; dims.width],
            ood_composition: vec![Fp3::ZERO; dims.chunks],
            fri_roots: vec![[0x33; 48]; dims.fri_layers],
            fri_remainder: vec![Fp3::ZERO; dims.remainder_len],
            pow_nonce: 0,
            trace: crate::proof::Opening384 {
                values: Vec::new(),
                proof: Vec::new(),
            },
            composition: crate::proof::Opening384 {
                values: Vec::new(),
                proof: Vec::new(),
            },
            fri: Vec::new(),
        };
        let zero_pow = AggregatedProof {
            version: AGGREGATED_PROOF_VERSION,
            inner_count: 1,
            inner_steps: stmt.steps,
            statements: vec![stmt],
            outer_suite: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            outer_proof_bytes: fake_outer.to_bytes(),
            public_inputs_digest: digest,
        };
        assert_eq!(
            verify_aggregated_proof_with_suite(
                &zero_pow,
                &inner,
                &outer,
                PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
            ),
            Err(VerifyError::ProofOfWork)
        );
    }

    #[test]
    fn recursive_build_trace_rejects_malformed_inner_proof_without_panicking() {
        // Regression test (M-04): calling `RecursiveVerifierAir::build_trace` directly on a
        // truncated/malformed `StarkProofRpo` must return `Err(StarkError::InvalidTrace(_))`,
        // never panic with index-out-of-bounds.
        let (inner_params, _) = test_params();
        let (trace, stmt) = rpo_statement_trace([Fp::ONE; 4], &[[Fp::new(2); 4]; 4]);
        let valid_inner = prove_rpo(
            &RpoStatementAir { statement: stmt },
            &trace,
            &inner_params,
            [0x77; 32],
        )
        .unwrap();
        assert!(!valid_inner.fri.is_empty());
        let rec_air = RecursiveVerifierAir::new(vec![stmt], inner_params).unwrap();

        let mut bad_trace_vals = valid_inner.clone();
        bad_trace_vals.trace.values.pop();
        assert!(matches!(
            rec_air.build_trace(&[bad_trace_vals]),
            Err(StarkError::InvalidTrace(_))
        ));

        let mut bad_comp_vals = valid_inner.clone();
        bad_comp_vals.composition.values.clear();
        assert!(matches!(
            rec_air.build_trace(&[bad_comp_vals]),
            Err(StarkError::InvalidTrace(_))
        ));

        let mut bad_ood = valid_inner.clone();
        bad_ood.ood_trace.pop();
        assert!(matches!(
            rec_air.build_trace(&[bad_ood]),
            Err(StarkError::InvalidTrace(_))
        ));

        let mut bad_fri = valid_inner;
        if let Some(first) = bad_fri.fri.first_mut() {
            first.values.pop();
        }
        assert!(matches!(
            rec_air.build_trace(&[bad_fri]),
            Err(StarkError::InvalidTrace(_))
        ));
    }

    #[test]
    fn ex01_single_weight_1_validator_cannot_forge_light_client_checkpoint_over_1000_committee() {
        let (inner_params, outer_params) = test_params();

        // Exact overflow-free BFT supermajority quorum boundary checks across full u128 domain:
        assert_eq!(bft_supermajority_quorum(0), None);
        assert_eq!(bft_supermajority_quorum(1), Some(1));
        assert_eq!(bft_supermajority_quorum(2), Some(2));
        assert_eq!(bft_supermajority_quorum(3), Some(3));
        assert_eq!(bft_supermajority_quorum(4), Some(3));
        assert_eq!(bft_supermajority_quorum(100), Some(67));
        assert_eq!(bft_supermajority_quorum(1_000), Some(667));
        assert_eq!(bft_supermajority_quorum(1_200), Some(801));
        let max_q = bft_supermajority_quorum(u128::MAX).unwrap();
        assert!(max_q > (u128::MAX / 3) * 2 && max_q < u128::MAX);

        // Honest committee with total weight = 1000; attacker controls ONLY validator 0 (weight 1).
        let weights: [u128; 5] = [1, 249, 250, 250, 250];
        let mut kps: Vec<RpoXmssKeypair> = (0..5u8)
            .map(|i| RpoXmssKeypair::from_seed([0x80 + i; 32]))
            .collect();
        let committee: Vec<CommitteeMember> = kps
            .iter()
            .zip(weights)
            .map(|(kp, weight)| CommitteeMember {
                public_key: kp.public_key(),
                weight,
            })
            .collect();
        let (real_committee_root, total_w) = try_compute_committee_root(&committee).unwrap();
        assert_eq!(total_w, 1_000);
        assert_eq!(real_committee_root, compute_committee_root(&committee));

        // Committee root MUST change if total_committee_weight changes (even with same keys).
        let mut altered_committee = committee.clone();
        altered_committee[1].weight = 250;
        assert_ne!(
            compute_committee_root(&altered_committee),
            real_committee_root
        );

        // Attempt 1: Attacker declares truthful `total_committee_weight = 1000` but lowers
        // `quorum_threshold = 1` so their single weight-1 signature passes `signed >= quorum`!
        let low_quorum_stmt = VerifiedEpochCheckpointStatement {
            prev_epoch: 10,
            next_epoch: 11,
            prev_state_root: [0x10; 32],
            next_state_root: [0xde; 32],
            prev_committee_root: real_committee_root,
            next_committee_root: [0xad; 32],
            seal_id: [0xbe; 32],
            total_committee_weight: 1_000,
            signed_weight: 1,
            quorum_threshold: 1,
            voter_count: 1,
        };
        let low_msg = low_quorum_stmt.vote_message();
        let solo_vote_low = vec![EpochCommitteeVote {
            member_index: 0,
            signature: kps[0].sign_for_slot(0, 0, &low_msg).unwrap(),
        }];
        assert!(
            prove_verified_epoch_checkpoint(
                &low_quorum_stmt,
                &committee,
                &solo_vote_low,
                &inner_params,
                &outer_params,
                [0x91; 32],
            )
            .is_err(),
            "prover must reject quorum_threshold = 1 < 667"
        );

        // Attempt 2: Attacker lies that `total_committee_weight = 1` (so `quorum_threshold = 1`
        // would satisfy `> 2/3` of 1) while keeping `prev_committee_root = real_committee_root`.
        let lied_total_stmt = VerifiedEpochCheckpointStatement {
            total_committee_weight: 1,
            signed_weight: 1,
            quorum_threshold: 1,
            voter_count: 1,
            ..low_quorum_stmt
        };
        let lied_msg = lied_total_stmt.vote_message();
        let solo_vote_lied = vec![EpochCommitteeVote {
            member_index: 0,
            signature: kps[0].sign_for_slot(1, 0, &lied_msg).unwrap(),
        }];
        assert!(
            prove_verified_epoch_checkpoint(
                &lied_total_stmt,
                &committee,
                &solo_vote_lied,
                &inner_params,
                &outer_params,
                [0x92; 32],
            )
            .is_err(),
            "prover must reject lied total_committee_weight != sum(committee)"
        );

        // Attempt 3: Even if attacker generates a REAL valid proof for a fake 1-member weight-1
        // committee and splices `prev_committee_root = real_committee_root` onto the checkpoint,
        // the verifier MUST reject it (in-circuit `CommRoot` binds `(size, total_weight)` into
        // `committee_root`!).
        let solo_committee = vec![committee[0]];
        let solo_root = compute_committee_root(&solo_committee);
        assert_ne!(solo_root, real_committee_root);
        let solo_stmt = VerifiedEpochCheckpointStatement {
            prev_committee_root: solo_root,
            total_committee_weight: 1,
            signed_weight: 1,
            quorum_threshold: 1,
            voter_count: 1,
            ..low_quorum_stmt
        };
        let solo_msg = solo_stmt.vote_message();
        let solo_votes = vec![EpochCommitteeVote {
            member_index: 0,
            signature: kps[0].sign_for_slot(2, 0, &solo_msg).unwrap(),
        }];
        let solo_ckpt = prove_verified_epoch_checkpoint(
            &solo_stmt,
            &solo_committee,
            &solo_votes,
            &inner_params,
            &outer_params,
            [0x93; 32],
        )
        .unwrap();

        // Trying to pass `solo_ckpt` against the trusted `real_committee_root` fails chain verify!
        assert!(
            verify_epoch_checkpoint_chain_unchecked_params(
                10,
                [0x10; 32],
                real_committee_root,
                core::slice::from_ref(&solo_ckpt),
                &inner_params,
                &outer_params,
            )
            .is_err()
        );

        // Even patching `prev_committee_root` / `committee_root` directly onto `solo_ckpt` fails!
        let mut forged_ckpt = solo_ckpt;
        forged_ckpt.statement.prev_committee_root = real_committee_root;
        forged_ckpt.transition_proof.statement.committee_root = real_committee_root;
        forged_ckpt.transition_proof.layer0_quorum_proofs[0]
            .statement
            .committee_root = real_committee_root;
        assert!(
            verify_verified_epoch_checkpoint_unchecked_params(
                &forged_ckpt,
                &inner_params,
                &outer_params,
            )
            .is_err()
        );
        assert!(
            verify_epoch_checkpoint_chain_unchecked_params(
                10,
                [0x10; 32],
                real_committee_root,
                &[forged_ckpt],
                &inner_params,
                &outer_params,
            )
            .is_err()
        );

        // Sanity check: honest >= 667 weight (validators 1, 2, 3 = 249 + 250 + 250 = 749) succeeds!
        let honest_stmt = VerifiedEpochCheckpointStatement {
            total_committee_weight: 1_000,
            signed_weight: 749,
            quorum_threshold: 667,
            voter_count: 3,
            ..low_quorum_stmt
        };
        let honest_msg = honest_stmt.vote_message();
        let honest_votes: Vec<EpochCommitteeVote> = [1usize, 2, 3]
            .iter()
            .map(|&idx| EpochCommitteeVote {
                member_index: idx as u16,
                signature: kps[idx].sign_for_slot(0, 0, &honest_msg).unwrap(),
            })
            .collect();
        let honest_ckpt = prove_verified_epoch_checkpoint(
            &honest_stmt,
            &committee,
            &honest_votes,
            &inner_params,
            &outer_params,
            [0x94; 32],
        )
        .unwrap();
        let tip = verify_epoch_checkpoint_chain_unchecked_params(
            10,
            [0x10; 32],
            real_committee_root,
            &[honest_ckpt],
            &inner_params,
            &outer_params,
        )
        .unwrap();
        assert_eq!(tip, (11, [0xde; 32], [0xad; 32]));
    }

    #[test]
    fn ra1_l3_try_compute_committee_root_enforces_canonical_limbs_and_max_validators() {
        use crate::field::P;

        let valid_member = CommitteeMember {
            public_key: RpoXmssPublicKey([1, 2, 3, 4]),
            weight: 10,
        };
        let (root, total) = try_compute_committee_root(&[valid_member]).unwrap();
        assert_eq!(total, 10);
        assert_eq!(root, compute_committee_root(&[valid_member]));

        // Non-canonical limb == P must be rejected (no silent reduction aliasing 0).
        let limb_p = CommitteeMember {
            public_key: RpoXmssPublicKey([P, 2, 3, 4]),
            weight: 10,
        };
        assert!(try_compute_committee_root(&[limb_p]).is_none());

        // Non-canonical limb == u64::MAX must be rejected in any slot.
        for slot in 0..4 {
            let mut limbs = [1u64, 2, 3, 4];
            limbs[slot] = u64::MAX;
            let bad = CommitteeMember {
                public_key: RpoXmssPublicKey(limbs),
                weight: 10,
            };
            assert!(
                try_compute_committee_root(&[valid_member, bad]).is_none(),
                "non-canonical limb in slot {slot} must fail"
            );
        }

        // Exact cap succeeds; EPOCH_COMMITTEE_MAX_VALIDATORS + 1 is rejected cleanly.
        let oversized = vec![valid_member; EPOCH_COMMITTEE_MAX_VALIDATORS + 1];
        assert!(try_compute_committee_root(&oversized).is_none());

        // Weight u128 overflow is still rejected.
        let max_w = CommitteeMember {
            public_key: RpoXmssPublicKey([5, 6, 7, 8]),
            weight: u128::MAX,
        };
        assert!(try_compute_committee_root(&[max_w, valid_member]).is_none());
    }

    #[test]
    fn da_p2_tg1_verified_epoch_checkpoint_with_options_pq128_suite_0x02() {
        let (inner_params, outer_params) = test_params();

        // Confirm `measure_schedule` pins_len matches `compile_schedule().3.len() == 16` across
        // both small and production inner parameters.
        for (steps, params) in [
            (4usize, inner_params),
            (MAX_STATEMENT_STEPS, StarkParams::RECURSION_INNER),
        ] {
            let shape = Shape::from_inner(steps, &params).unwrap();
            let (_raw, _period, pins_len) = measure_schedule(&shape);
            assert_eq!(pins_len, 16);
            assert_eq!(pins_len, compile_schedule(&shape).3.len());
        }

        let mut kp = [
            RpoXmssKeypair::from_seed([0xc1; 32]),
            RpoXmssKeypair::from_seed([0xc2; 32]),
        ];
        let committee: Vec<CommitteeMember> = kp
            .iter()
            .map(|k| CommitteeMember {
                public_key: k.public_key(),
                weight: 500,
            })
            .collect();
        let root0 = compute_committee_root(&committee);
        let stmt = VerifiedEpochCheckpointStatement {
            prev_epoch: 50,
            next_epoch: 51,
            prev_state_root: [0x50; 32],
            next_state_root: [0x51; 32],
            prev_committee_root: root0,
            next_committee_root: [0x52; 32],
            seal_id: [0x53; 32],
            total_committee_weight: 1_000,
            signed_weight: 1_000,
            quorum_threshold: 667,
            voter_count: 2,
        };
        let msg = stmt.vote_message();
        let votes = vec![
            EpochCommitteeVote {
                member_index: 0,
                signature: kp[0].sign_for_slot(0, 0, &msg).unwrap(),
            },
            EpochCommitteeVote {
                member_index: 1,
                signature: kp[1].sign_for_slot(0, 0, &msg).unwrap(),
            },
        ];

        // Prove PQ-128 Suite 0x02 via `prove_verified_epoch_checkpoint_with_options`:
        let ckpt_02 = prove_verified_epoch_checkpoint_with_options(
            &stmt,
            &committee,
            &votes,
            &inner_params,
            &outer_params,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            EPOCH_COMMITTEE_MAX_FAN_IN,
            EPOCH_COMMITTEE_DEFAULT_AGG_FAN_IN,
            [0xc3; 32],
        )
        .unwrap();
        assert_eq!(
            ckpt_02.transition_proof.layer0_quorum_proofs[0].outer_suite,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        );
        assert_eq!(
            ckpt_02.transition_proof.layers[0][0].outer_suite,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        );
        assert_eq!(
            verify_verified_epoch_checkpoint_with_suite_unchecked_params(
                &ckpt_02,
                &inner_params,
                &outer_params,
                PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            ),
            Ok(())
        );
        // Suite 0x01 pinned verifier MUST reject a Suite 0x02 checkpoint (no cross-suite confusion):
        assert_eq!(
            verify_verified_epoch_checkpoint_with_suite_unchecked_params(
                &ckpt_02,
                &inner_params,
                &outer_params,
                PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            ),
            Err(VerifyError::BadStatement)
        );
        // Wire round-trip preserves Suite 0x02 cleanly:
        let bytes = ckpt_02.to_bytes();
        let rt = VerifiedEpochCheckpoint::from_bytes(&bytes).unwrap();
        assert_eq!(rt, ckpt_02);

        // `prove_verified_epoch_checkpoint_with_suite` produces identical Suite 0x02 checkpoint:
        let ckpt_02_suite = prove_verified_epoch_checkpoint_with_suite(
            &stmt,
            &committee,
            &votes,
            &inner_params,
            &outer_params,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            [0xc3; 32],
        )
        .unwrap();
        assert_eq!(ckpt_02_suite, ckpt_02);
    }
}
