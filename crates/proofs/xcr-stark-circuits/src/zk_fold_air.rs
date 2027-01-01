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

//! **Full-Trace Dual-Sponge Lockstep ZK-Fold Batch STARK AIR** (`ZkFoldBatchAir`).
//!
//! Replaces probabilistic spot-checking with a real, cryptographically sound DEEP-ALI / FRI STARK
//! over Goldilocks (`Fp`/`Fp3`) + RPO-256 + SHA3-384 (Suite `0x02`,
//! [`xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`], [`xcr_stark::StarkParams::DEFAULT`],
//! at least 107-bit proven Johnson-regime soundness across all 1..=10,000 steps — 109+ bits for
//! typical batches — and 128-bit quantum BHT collision resistance).
//!
//! Every single transaction step `k = 0..N-1` (`1 <= N <= MAX_ZK_FOLD_STARK_STEPS`) is
//! algebraically constrained across two lockstep 12-column RPO-256 sponges plus 8 witness-inverse
//! non-zero enforcement columns (`width = 32`):
//! - Columns `0..12`: State RPO-256 sponge transitioning `state_{k+1} = RPO(state_k, tx_k; STATE_STEP)`
//!   from `state_0` (committed to `prev_state_root` and `epoch_ctx`) to public `new_state`.
//! - Columns `12..24`: Tx-Batch RPO-256 sponge transitioning `tx_acc_{k+1} = RPO(tx_acc_k, tx_k; TX_STEP)`
//!   from `tx_acc_0` (committed to `epoch_ctx` and `verified_tx_count`) to public `tx_batch_root`.
//! - Columns `24..28`: Witness inverse vector `u[0..4]` enforcing in-circuit that every step's
//!   `tx_k != [Fp::ZERO; 4]` (`sum_j tx_k[j] * u[j] == 1`).
//! - Columns `28..32`: Witness inverse vector `w[0..4]` enforcing in-circuit that every step's
//!   `tx_k != ZERO_TX_RPO_DIGEST` (`sum_j (tx_k[j] - z[j]) * w[j] == 1`, rejecting `Hash32::ZERO`
//!   dummy transactions with zero linear-combination cancellation bypass).
//! - Lockstep constraints force `tx_sponge_input[k] == state_sponge_input[k]` on row `0` AND on
//!   every step `k = 0..N-1`, proving with zero spot-checking that `new_state` is the exact
//!   sequential fold of ALL `N` non-zero transactions committed by `tx_batch_root`.

use alloc::vec;
use alloc::vec::Vec;

use xcr_primitives::Hash32;
use xcr_stark::air::{Air, BoundaryConstraint};
use xcr_stark::field::{FieldElement, Fp};
use xcr_stark::rpo::{self, ALPHA, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
use xcr_stark::rpo_air::{self, CYCLE};
use xcr_stark::rpo_merkle::{digest_from_bytes, digest_to_bytes};
use xcr_stark::rpo_transcript::pack_bytes_to_elements;
use xcr_stark::{
    DigestMode, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, ProofEnvelope, StarkParams, prove_envelope,
    verify_envelope_with_expected_suite,
};

/// AIR identifier for [`ZkFoldBatchAir`].
pub const ZK_FOLD_BATCH_AIR_ID: &str = "xcr-stark-zk-fold-batch-v1";

/// Domain tag binding a [`ZkFoldBatchAir`] STARK proof's Fiat-Shamir transcript to the proving
/// worker's identity (`[u8; 32]`), preventing cross-worker proof replay.
pub const ZK_FOLD_WORKER_DOMAIN: &str = xcr_crypto::ZKFOLD_WORKER_DOMAIN;

/// Maximum transaction steps verified by a single [`ZkFoldBatchAir`] STARK proof.
pub const MAX_ZK_FOLD_STARK_STEPS: u32 = 10_000;

/// Maximum serialized [`ProofEnvelope`] byte length accepted for a ZK-Fold batch STARK proof.
pub const MAX_ZK_FOLD_STARK_PROOF_BYTES: usize = 256 * 1024;

/// Canonical wire byte length of [`ZkFoldBatchStatement`]:
/// `8 (epoch) + 32 (epoch_seed) + 32 (prev_state_root) + 32 (tx_batch_root) + 32 (new_state) + 4 (count) = 140`.
pub const ZK_FOLD_BATCH_STATEMENT_BYTES: usize = 140;

/// Numeric RPO-256 domain constants (`0x5A10_0000..=0x5A70_0000`, strictly `< 2^32` and disjoint
/// from all pool, XMSS, and recursive STARK domains).
pub const DOMAIN_ZK_FOLD_HASH32: u64 = 0x5A10_0000;
pub const DOMAIN_ZK_FOLD_CTX: u64 = 0x5A20_0000;
pub const DOMAIN_ZK_FOLD_STATE_INIT: u64 = 0x5A30_0000;
pub const DOMAIN_ZK_FOLD_TX_INIT: u64 = 0x5A40_0000;
pub const DOMAIN_ZK_FOLD_STATE_STEP: u64 = 0x5A50_0000;
pub const DOMAIN_ZK_FOLD_TX_STEP: u64 = 0x5A60_0000;
const DOMAIN_ZK_FOLD_PROVER_SEED: u64 = 0x5A70_0000;

/// Canonical RPO-256 digest of [`Hash32::ZERO`] under [`DOMAIN_ZK_FOLD_HASH32`], forbidden in-circuit
/// on every step-start row so a cheating prover cannot fold `Hash32::ZERO` dummy transactions.
pub const ZERO_TX_RPO_DIGEST: Digest = [
    Fp::new(10_595_182_489_367_022_175),
    Fp::new(16_141_996_492_346_218_304),
    Fp::new(2_731_529_957_152_540_481),
    Fp::new(3_378_824_343_724_105_999),
];

const TRACE_WIDTH: usize = 2 * STATE_WIDTH + 8; // 32
const COL_NONZERO_INV: usize = 2 * STATE_WIDTH; // 24..28
const COL_NON_ZERO_TX_INV: usize = 2 * STATE_WIDTH + 4; // 28..32
const NUM_CONSTRAINTS: usize = 2 * STATE_WIDTH + 6; // 30
const NUM_BOUNDARIES: usize = 24;
const P_STEP_START: usize = 1 + 2 * STATE_WIDTH; // 25

// ============================================================================================== //
// 1. Canonical RPO-256 Encodings & Batch Fold Functions                                          //
// ============================================================================================== //

/// Collision-resistantly absorbs all 32 bytes of `h` into a 4-limb Goldilocks RPO-256 [`Digest`]
/// by injectively packing bytes into 56-bit canonical field elements (`pack_bytes_to_elements`)
/// and hashing under [`DOMAIN_ZK_FOLD_HASH32`] (zero lossy truncation).
#[must_use]
pub fn rpo_digest_from_hash32(h: &Hash32) -> Digest {
    let elems = pack_bytes_to_elements(h.as_bytes());
    rpo::hash_elements_in_domain(&elems, Fp::new(DOMAIN_ZK_FOLD_HASH32))
}

#[inline]
fn zk_fold_epoch_ctx(epoch: u64, epoch_seed: &Hash32, verified_tx_count: u32) -> Digest {
    rpo::merge_in_domain(
        &rpo_digest_from_hash32(epoch_seed),
        &[
            Fp::new(epoch),
            Fp::new(u64::from(verified_tx_count)),
            Fp::ZERO,
            Fp::ZERO,
        ],
        Fp::new(DOMAIN_ZK_FOLD_CTX),
    )
}

#[inline]
fn zk_fold_state_init(prev_state_root: &Hash32, epoch_ctx: &Digest) -> Digest {
    rpo::merge_in_domain(
        &rpo_digest_from_hash32(prev_state_root),
        epoch_ctx,
        Fp::new(DOMAIN_ZK_FOLD_STATE_INIT),
    )
}

#[inline]
fn zk_fold_tx_init(epoch_ctx: &Digest, verified_tx_count: u32) -> Digest {
    rpo::merge_in_domain(
        epoch_ctx,
        &[
            Fp::new(u64::from(verified_tx_count)),
            Fp::ZERO,
            Fp::ZERO,
            Fp::ZERO,
        ],
        Fp::new(DOMAIN_ZK_FOLD_TX_INIT),
    )
}

/// Computes the canonical RPO-256 batch accumulator root over ALL `tx_digests` for
/// `(epoch, epoch_seed)`, returning `None` if `epoch_seed` is zero, `tx_digests.len()` is not
/// in `1..=MAX_ZK_FOLD_STARK_STEPS`, or any element is [`Hash32::ZERO`].
#[must_use]
pub fn rpo_zk_tx_batch_root(
    epoch: u64,
    epoch_seed: &Hash32,
    tx_digests: &[Hash32],
) -> Option<Digest> {
    if *epoch_seed == Hash32::ZERO
        || tx_digests.is_empty()
        || tx_digests.len() > MAX_ZK_FOLD_STARK_STEPS as usize
        || tx_digests.contains(&Hash32::ZERO)
    {
        return None;
    }
    let count = u32::try_from(tx_digests.len()).ok()?;
    let ctx = zk_fold_epoch_ctx(epoch, epoch_seed, count);
    let mut tx_acc = zk_fold_tx_init(&ctx, count);
    let tx_step_dom = Fp::new(DOMAIN_ZK_FOLD_TX_STEP);
    for tx in tx_digests {
        let tx_rpo = rpo_digest_from_hash32(tx);
        tx_acc = rpo::merge_in_domain(&tx_acc, &tx_rpo, tx_step_dom);
    }
    Some(tx_acc)
}

/// Computes the canonical RPO-256 final folded state over ALL `tx_digests` starting from
/// `prev_state_root` in `(epoch, epoch_seed)`, returning `None` if `epoch_seed` or
/// `prev_state_root` is zero, `tx_digests.len()` is not in `1..=MAX_ZK_FOLD_STARK_STEPS`,
/// or any element is [`Hash32::ZERO`].
#[must_use]
pub fn rpo_zk_fold_final_state(
    epoch: u64,
    epoch_seed: &Hash32,
    prev_state_root: &Hash32,
    tx_digests: &[Hash32],
) -> Option<Digest> {
    if *epoch_seed == Hash32::ZERO
        || *prev_state_root == Hash32::ZERO
        || tx_digests.is_empty()
        || tx_digests.len() > MAX_ZK_FOLD_STARK_STEPS as usize
        || tx_digests.contains(&Hash32::ZERO)
    {
        return None;
    }
    let count = u32::try_from(tx_digests.len()).ok()?;
    let ctx = zk_fold_epoch_ctx(epoch, epoch_seed, count);
    let mut state = zk_fold_state_init(prev_state_root, &ctx);
    let state_step_dom = Fp::new(DOMAIN_ZK_FOLD_STATE_STEP);
    for tx in tx_digests {
        let tx_rpo = rpo_digest_from_hash32(tx);
        state = rpo::merge_in_domain(&state, &tx_rpo, state_step_dom);
    }
    Some(state)
}

// ============================================================================================== //
// 2. Public Statement & Dual-Sponge Lockstep AIR                                                 //
// ============================================================================================== //

/// Public statement proven by [`ZkFoldBatchAir`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZkFoldBatchStatement {
    pub epoch: u64,
    pub epoch_seed: Hash32,
    pub prev_state_root: Hash32,
    pub tx_batch_root: Digest,
    pub new_state: Digest,
    pub verified_tx_count: u32,
}

impl ZkFoldBatchStatement {
    /// Checks structural non-zero and step-bound invariants.
    #[inline]
    #[must_use]
    pub fn check_invariants(&self) -> bool {
        self.epoch_seed != Hash32::ZERO
            && self.prev_state_root != Hash32::ZERO
            && self.tx_batch_root != [Fp::ZERO; 4]
            && self.new_state != [Fp::ZERO; 4]
            && self.verified_tx_count >= 1
            && self.verified_tx_count <= MAX_ZK_FOLD_STARK_STEPS
    }

    /// Encodes canonically into [`ZK_FOLD_BATCH_STATEMENT_BYTES`] (`140`) little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ZK_FOLD_BATCH_STATEMENT_BYTES] {
        let mut out = [0u8; ZK_FOLD_BATCH_STATEMENT_BYTES];
        out[0..8].copy_from_slice(&self.epoch.to_le_bytes());
        out[8..40].copy_from_slice(self.epoch_seed.as_bytes());
        out[40..72].copy_from_slice(self.prev_state_root.as_bytes());
        out[72..104].copy_from_slice(&digest_to_bytes(&self.tx_batch_root));
        out[104..136].copy_from_slice(&digest_to_bytes(&self.new_state));
        out[136..140].copy_from_slice(&self.verified_tx_count.to_le_bytes());
        out
    }

    /// Decodes a canonical [`ZK_FOLD_BATCH_STATEMENT_BYTES`]-byte statement, rejecting wrong
    /// lengths and any non-canonical Goldilocks limb `>= P`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ZK_FOLD_BATCH_STATEMENT_BYTES {
            return None;
        }
        let epoch = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let epoch_seed = Hash32::from_bytes(bytes[8..40].try_into().ok()?);
        let prev_state_root = Hash32::from_bytes(bytes[40..72].try_into().ok()?);
        let tx_batch_root = digest_from_bytes(&bytes[72..104].try_into().ok()?)?;
        let new_state = digest_from_bytes(&bytes[104..136].try_into().ok()?)?;
        let verified_tx_count = u32::from_le_bytes(bytes[136..140].try_into().ok()?);
        Some(Self {
            epoch,
            epoch_seed,
            prev_state_root,
            tx_batch_root,
            new_state,
            verified_tx_count,
        })
    }
}

/// Dual-sponge lockstep RPO-256 AIR (`width = 32`, degree `8`) verifying every single transaction
/// step `k = 0..verified_tx_count - 1` of a ZK-Fold batch with zero spot-checking and enforcing
/// in-circuit that no step folds `[Fp::ZERO; 4]` or `rpo_digest_from_hash32(&Hash32::ZERO)`.
///
/// The proof transcript cryptographically absorbs `(worker, signal_bits, release_digest)` under
/// [`ZK_FOLD_WORKER_DOMAIN`] so a proof generated for one worker/signal/release cannot be replayed
/// or tampered with across different share metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZkFoldBatchAir {
    pub statement: ZkFoldBatchStatement,
    pub worker: [u8; 32],
    pub signal_bits: u32,
    pub release_digest: Option<Hash32>,
}

impl ZkFoldBatchAir {
    /// Constructs a [`ZkFoldBatchAir`] with default zero worker/signal/release binding.
    #[inline]
    #[must_use]
    pub const fn new(statement: ZkFoldBatchStatement) -> Self {
        Self {
            statement,
            worker: [0u8; 32],
            signal_bits: 0,
            release_digest: None,
        }
    }

    /// Constructs a worker-bound [`ZkFoldBatchAir`] absorbing `worker` (with `signal_bits = 0`,
    /// `release_digest = None`) into the proof's Fiat-Shamir transcript under
    /// [`ZK_FOLD_WORKER_DOMAIN`].
    #[inline]
    #[must_use]
    pub const fn for_worker(statement: ZkFoldBatchStatement, worker: [u8; 32]) -> Self {
        Self {
            statement,
            worker,
            signal_bits: 0,
            release_digest: None,
        }
    }

    /// Constructs a fully share-bound [`ZkFoldBatchAir`] absorbing `(worker, signal_bits,
    /// release_digest)` into the proof's Fiat-Shamir transcript under [`ZK_FOLD_WORKER_DOMAIN`].
    #[inline]
    #[must_use]
    pub const fn bound(
        statement: ZkFoldBatchStatement,
        worker: [u8; 32],
        signal_bits: u32,
        release_digest: Option<Hash32>,
    ) -> Self {
        Self {
            statement,
            worker,
            signal_bits,
            release_digest,
        }
    }

    /// Computes the injective domain-separated binding digest over `(statement, worker,
    /// signal_bits, release_digest)` under [`ZK_FOLD_WORKER_DOMAIN`].
    #[must_use]
    pub fn binding_hash(&self) -> Hash32 {
        let stmt_bytes = self.statement.to_bytes();
        let signal_bytes = self.signal_bits.to_le_bytes();
        let release_tag = [u8::from(self.release_digest.is_some())];
        let release_bytes = self.release_digest.map_or([0u8; 32], |d| d.0);
        xcr_crypto::domain_hash(
            ZK_FOLD_WORKER_DOMAIN,
            &[
                &stmt_bytes,
                &self.worker,
                &signal_bytes,
                &release_tag,
                &release_bytes,
            ],
        )
    }
    /// Builds the exact 32-column execution trace and matching [`ZkFoldBatchStatement`] for
    /// non-zero `tx_digests` (`1 <= tx_digests.len() <= MAX_ZK_FOLD_STARK_STEPS`).
    #[must_use]
    pub fn build_trace(
        epoch: u64,
        epoch_seed: &Hash32,
        prev_state_root: &Hash32,
        tx_digests: &[Hash32],
    ) -> Option<(ZkFoldBatchStatement, Vec<Vec<Fp>>)> {
        if *epoch_seed == Hash32::ZERO
            || *prev_state_root == Hash32::ZERO
            || tx_digests.is_empty()
            || tx_digests.len() > MAX_ZK_FOLD_STARK_STEPS as usize
            || tx_digests.contains(&Hash32::ZERO)
        {
            return None;
        }
        let steps = tx_digests.len();
        let count = steps as u32;
        let ctx = zk_fold_epoch_ctx(epoch, epoch_seed, count);
        let state_0 = zk_fold_state_init(prev_state_root, &ctx);
        let tx_acc_0 = zk_fold_tx_init(&ctx, count);

        let mut cols: Vec<Vec<Fp>> = (0..TRACE_WIDTH)
            .map(|_| Vec::with_capacity(CYCLE * steps))
            .collect();

        let state_step_dom = Fp::new(DOMAIN_ZK_FOLD_STATE_STEP);
        let tx_step_dom = Fp::new(DOMAIN_ZK_FOLD_TX_STEP);

        let mut state_sponge = [Fp::ZERO; STATE_WIDTH];
        state_sponge[..4].copy_from_slice(&state_0);
        state_sponge[CAPACITY_START + 1] = state_step_dom;

        let mut tx_sponge = [Fp::ZERO; STATE_WIDTH];
        tx_sponge[..4].copy_from_slice(&tx_acc_0);
        tx_sponge[CAPACITY_START + 1] = tx_step_dom;

        for (step, tx) in tx_digests.iter().enumerate() {
            let tx_rpo = rpo_digest_from_hash32(tx);
            let nonzero_idx = tx_rpo.iter().position(|&v| v != Fp::ZERO)?;
            let mut u_inv = [Fp::ZERO; 4];
            u_inv[nonzero_idx] = tx_rpo[nonzero_idx].inverse();

            let diff_idx = tx_rpo
                .iter()
                .zip(ZERO_TX_RPO_DIGEST.iter())
                .position(|(&a, &b)| a != b)?;
            let mut w_inv = [Fp::ZERO; 4];
            w_inv[diff_idx] = (tx_rpo[diff_idx] - ZERO_TX_RPO_DIGEST[diff_idx]).inverse();

            if step > 0 {
                state_sponge[CAPACITY_START..].fill(Fp::ZERO);
                state_sponge[CAPACITY_START + 1] = state_step_dom;
                tx_sponge[CAPACITY_START..].fill(Fp::ZERO);
                tx_sponge[CAPACITY_START + 1] = tx_step_dom;
            }
            state_sponge[4..8].copy_from_slice(&tx_rpo);
            tx_sponge[4..8].copy_from_slice(&tx_rpo);

            for r in 0..CYCLE {
                for j in 0..STATE_WIDTH {
                    cols[j].push(state_sponge[j]);
                    cols[STATE_WIDTH + j].push(tx_sponge[j]);
                }
                if r == 0 {
                    for j in 0..4 {
                        cols[COL_NONZERO_INV + j].push(u_inv[j]);
                        cols[COL_NON_ZERO_TX_INV + j].push(w_inv[j]);
                    }
                } else {
                    for j in 0..4 {
                        cols[COL_NONZERO_INV + j].push(Fp::ZERO);
                        cols[COL_NON_ZERO_TX_INV + j].push(Fp::ZERO);
                    }
                }
                if r < NUM_ROUNDS {
                    rpo::apply_round(&mut state_sponge, r);
                    rpo::apply_round(&mut tx_sponge, r);
                }
            }
        }

        let statement = ZkFoldBatchStatement {
            epoch,
            epoch_seed: *epoch_seed,
            prev_state_root: *prev_state_root,
            tx_batch_root: rpo::digest_of(&tx_sponge),
            new_state: rpo::digest_of(&state_sponge),
            verified_tx_count: count,
        };
        if !statement.check_invariants() {
            return None;
        }
        Some((statement, cols))
    }
}

impl xcr_stark::__sealed::Sealed for ZkFoldBatchAir {}

impl Air for ZkFoldBatchAir {
    fn id(&self) -> &'static str {
        ZK_FOLD_BATCH_AIR_ID
    }
    fn width(&self) -> usize {
        TRACE_WIDTH
    }
    fn trace_rows(&self) -> usize {
        CYCLE * (self.statement.verified_tx_count as usize)
    }
    fn constraint_degree(&self) -> usize {
        // Periodic flag (degree 1) * RPO round constraint (degree ALPHA = 7) = 8.
        ALPHA as usize + 1
    }
    fn num_constraints(&self) -> usize {
        NUM_CONSTRAINTS
    }
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = rpo_air::round_periodic_columns();
        let mut step_start = vec![Fp::ZERO; CYCLE];
        step_start[0] = Fp::ONE;
        cols.push(step_start);
        cols
    }
    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let flag = per[0];
        let is_step_start = per[P_STEP_START];
        let ark1 = &per[1..13];
        let ark2 = &per[13..25];

        let round_state =
            rpo_air::round_constraints(&cur[..STATE_WIDTH], &next[..STATE_WIDTH], ark1, ark2);
        let round_tx = rpo_air::round_constraints(
            &cur[STATE_WIDTH..2 * STATE_WIDTH],
            &next[STATE_WIDTH..2 * STATE_WIDTH],
            ark1,
            ark2,
        );

        let dom_state = E::from(Fp::new(DOMAIN_ZK_FOLD_STATE_STEP));
        let dom_tx = E::from(Fp::new(DOMAIN_ZK_FOLD_TX_STEP));

        // 1. State RPO-256 sponge (cols 0..12)
        for j in 0..STATE_WIDTH {
            let between = if j < 4 {
                next[j] - cur[j]
            } else if j < CAPACITY_START {
                E::ZERO
            } else if j == CAPACITY_START + 1 {
                next[j] - dom_state
            } else {
                next[j]
            };
            out[j] = flag * round_state[j] + (E::ONE - flag) * between;
        }

        // 2. Tx-Batch RPO-256 sponge (cols 12..24) with lockstep input equality on transitions
        for j in 0..STATE_WIDTH {
            let col = STATE_WIDTH + j;
            let between = if j < 4 {
                next[col] - cur[col]
            } else if j < CAPACITY_START {
                next[col] - next[j]
            } else if j == CAPACITY_START + 1 {
                next[col] - dom_tx
            } else {
                next[col]
            };
            out[col] = flag * round_tx[j] + (E::ONE - flag) * between;
        }

        // 3. Step-start lockstep equality (`cur[16..20] == cur[4..8]` on row 0 AND every `r = 8k`),
        //    closing step `k = 0` where no prior inter-step transition exists.
        for j in 0..4 {
            out[2 * STATE_WIDTH + j] = is_step_start * (cur[STATE_WIDTH + 4 + j] - cur[4 + j]);
        }

        // 4. Step-start in-circuit non-zero tx input enforcement:
        //    (a) `cur[4..8] != [0; 4]` via witness inverse dot-product `sum_j cur[4+j] * u[j] == 1`
        //        (if `cur[4..8] == [0; 4]`, every term is 0, so no `u` can ever satisfy `== 1`).
        let mut dot_nonzero = E::ZERO;
        for j in 0..4 {
            dot_nonzero += cur[4 + j] * cur[COL_NONZERO_INV + j];
        }
        out[2 * STATE_WIDTH + 4] = is_step_start * (dot_nonzero - E::ONE);

        //    (b) `cur[4..8] != ZERO_TX_RPO_DIGEST` via witness inverse dot-product
        //        `sum_j (cur[4+j] - z[j]) * w[j] == 1` (zero linear-combination forgery possible).
        let mut dot_non_zero_tx = E::ZERO;
        for j in 0..4 {
            let zj = E::from(ZERO_TX_RPO_DIGEST[j]);
            dot_non_zero_tx += (cur[4 + j] - zj) * cur[COL_NON_ZERO_TX_INV + j];
        }
        out[2 * STATE_WIDTH + 5] = is_step_start * (dot_non_zero_tx - E::ONE);
    }
    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let s = &self.statement;
        let ctx = zk_fold_epoch_ctx(s.epoch, &s.epoch_seed, s.verified_tx_count);
        let state_0 = zk_fold_state_init(&s.prev_state_root, &ctx);
        let tx_acc_0 = zk_fold_tx_init(&ctx, s.verified_tx_count);

        let mut b = Vec::with_capacity(NUM_BOUNDARIES);
        // Row 0: State sponge init state & capacity
        for (j, &value) in state_0.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: j,
                row: 0,
                value,
            });
        }
        let state_cap = [
            Fp::ZERO,
            Fp::new(DOMAIN_ZK_FOLD_STATE_STEP),
            Fp::ZERO,
            Fp::ZERO,
        ];
        for (i, &value) in state_cap.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: CAPACITY_START + i,
                row: 0,
                value,
            });
        }
        // Row 0: Tx-Batch sponge init state & capacity
        for (j, &value) in tx_acc_0.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: STATE_WIDTH + j,
                row: 0,
                value,
            });
        }
        let tx_cap = [
            Fp::ZERO,
            Fp::new(DOMAIN_ZK_FOLD_TX_STEP),
            Fp::ZERO,
            Fp::ZERO,
        ];
        for (i, &value) in tx_cap.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: STATE_WIDTH + CAPACITY_START + i,
                row: 0,
                value,
            });
        }
        // Final row (`CYCLE * N - 1`): State sponge == `new_state`, Tx-Batch sponge == `tx_batch_root`
        let last = self.trace_rows() - 1;
        for (j, &value) in s.new_state.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: j,
                row: last,
                value,
            });
        }
        for (j, &value) in s.tx_batch_root.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: STATE_WIDTH + j,
                row: last,
                value,
            });
        }
        b
    }
    fn public_inputs(&self) -> Vec<u8> {
        let stmt_bytes = self.statement.to_bytes();
        let worker_bind = self.binding_hash();
        let mut out = Vec::with_capacity(ZK_FOLD_BATCH_STATEMENT_BYTES + 32);
        out.extend_from_slice(&stmt_bytes);
        out.extend_from_slice(worker_bind.as_bytes());
        out
    }
}

// ============================================================================================== //
// 3. Public Prover & Verifier Entrypoints                                                        //
// ============================================================================================== //

/// Fully share-bound full-trace dual-sponge lockstep ZK-Fold batch STARK prover using Suite `0x02`
/// ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]) and [`StarkParams::DEFAULT`].
///
/// Cryptographically binds the proof's Fiat-Shamir transcript and blinding seed to
/// `(worker, signal_bits, release_digest)` under [`ZK_FOLD_WORKER_DOMAIN`], so mutating the
/// worker, signaling bits, or release digest invalidates the proof.
#[must_use]
pub fn prove_zk_fold_batch_bound(
    epoch: u64,
    epoch_seed: &Hash32,
    prev_state_root: &Hash32,
    tx_digests: &[Hash32],
    worker: &[u8; 32],
    signal_bits: u32,
    release_digest: Option<&Hash32>,
) -> Option<(ZkFoldBatchStatement, Vec<u8>)> {
    if tx_digests.contains(&Hash32::ZERO) {
        return None;
    }
    let (statement, trace) =
        ZkFoldBatchAir::build_trace(epoch, epoch_seed, prev_state_root, tx_digests)?;
    let air = ZkFoldBatchAir::bound(statement, *worker, signal_bits, release_digest.copied());
    // `tx_digests`, `statement`, `worker`, `signal_bits`, and `release_digest` are public share
    // data; derive a deterministic blinding seed purely via RPO-256 over the full binding digest
    // so proving remains 100% deterministic and `no_std` pure.
    let base_seed = rpo::merge_in_domain(
        &statement.tx_batch_root,
        &statement.new_state,
        Fp::new(DOMAIN_ZK_FOLD_PROVER_SEED),
    );
    let bind_rpo = rpo_digest_from_hash32(&air.binding_hash());
    let seed_digest =
        rpo::merge_in_domain(&base_seed, &bind_rpo, Fp::new(DOMAIN_ZK_FOLD_PROVER_SEED));
    let seed = digest_to_bytes(&seed_digest);
    let envelope = prove_envelope(
        &air,
        &trace,
        &StarkParams::PQ_128,
        seed,
        DigestMode::Sha3_384,
    )
    .ok()?;
    let encoded = envelope.try_encode()?;
    if encoded.len() > MAX_ZK_FOLD_STARK_PROOF_BYTES {
        return None;
    }
    Some((statement, encoded))
}

/// Fully share-bound verifier companion to [`prove_zk_fold_batch_bound`], enforcing exact
/// `(worker, signal_bits, release_digest)` transcript binding under [`ZK_FOLD_WORKER_DOMAIN`],
/// non-zero inputs, `1 <= verified_tx_count <= MAX_ZK_FOLD_STARK_STEPS`, proof byte cap,
/// Suite `0x02` ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]), and [`StarkParams::PQ_128`] (`Z-06`).
#[must_use]
pub fn verify_zk_fold_batch_bound(
    statement: &ZkFoldBatchStatement,
    envelope_bytes: &[u8],
    worker: &[u8; 32],
    signal_bits: u32,
    release_digest: Option<&Hash32>,
) -> bool {
    if !statement.check_invariants() {
        return false;
    }
    if envelope_bytes.is_empty() || envelope_bytes.len() > MAX_ZK_FOLD_STARK_PROOF_BYTES {
        return false;
    }
    let Some(envelope) = ProofEnvelope::decode(envelope_bytes) else {
        return false;
    };
    let air = ZkFoldBatchAir::bound(*statement, *worker, signal_bits, release_digest.copied());
    verify_envelope_with_expected_suite(
        &air,
        &envelope,
        &StarkParams::PQ_128,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
    )
    .is_ok()
}

/// Worker-bound full-trace dual-sponge lockstep ZK-Fold batch STARK prover forwarding
/// `signal_bits = 0` and `release_digest = None` to [`prove_zk_fold_batch_bound`].
///
/// Prefer [`prove_zk_fold_batch_bound`] whenever share signaling bits or release digests are
/// present.
#[must_use]
pub fn prove_zk_fold_batch_for_worker(
    epoch: u64,
    epoch_seed: &Hash32,
    prev_state_root: &Hash32,
    tx_digests: &[Hash32],
    worker: &[u8; 32],
) -> Option<(ZkFoldBatchStatement, Vec<u8>)> {
    prove_zk_fold_batch_bound(
        epoch,
        epoch_seed,
        prev_state_root,
        tx_digests,
        worker,
        0,
        None,
    )
}

/// Worker-bound verifier companion to [`prove_zk_fold_batch_for_worker`], forwarding
/// `signal_bits = 0` and `release_digest = None` to [`verify_zk_fold_batch_bound`].
#[must_use]
pub fn verify_zk_fold_batch_for_worker(
    statement: &ZkFoldBatchStatement,
    envelope_bytes: &[u8],
    worker: &[u8; 32],
) -> bool {
    verify_zk_fold_batch_bound(statement, envelope_bytes, worker, 0, None)
}

/// Proves a full-trace dual-sponge lockstep ZK-Fold batch STARK over ALL `tx_digests` using
/// Suite `0x02` ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]) and [`StarkParams::DEFAULT`],
/// delegating to [`prove_zk_fold_batch_for_worker`] with `worker = &[0u8; 32]`.
///
/// Prefer [`prove_zk_fold_batch_for_worker`] whenever binding proofs to a specific worker/author.
#[must_use]
pub fn prove_zk_fold_batch_stark(
    epoch: u64,
    epoch_seed: &Hash32,
    prev_state_root: &Hash32,
    tx_digests: &[Hash32],
) -> Option<(ZkFoldBatchStatement, Vec<u8>)> {
    prove_zk_fold_batch_for_worker(epoch, epoch_seed, prev_state_root, tx_digests, &[0u8; 32])
}

/// Verifies a full-trace dual-sponge lockstep ZK-Fold batch STARK proof against `statement`,
/// delegating to [`verify_zk_fold_batch_for_worker`] with `worker = &[0u8; 32]`.
///
/// Prefer [`verify_zk_fold_batch_for_worker`] whenever enforcing worker/author proof binding.
#[must_use]
pub fn verify_zk_fold_batch_stark(statement: &ZkFoldBatchStatement, envelope_bytes: &[u8]) -> bool {
    verify_zk_fold_batch_for_worker(statement, envelope_bytes, &[0u8; 32])
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_stark::StarkError;

    fn sample_txs(n: usize, tag: u8) -> Vec<Hash32> {
        (0..n)
            .map(|k| {
                let mut b = [tag; 32];
                b[0..8].copy_from_slice(&(k as u64).to_le_bytes());
                b[24..32].copy_from_slice(&((k as u64).wrapping_mul(0x9e37_79b9)).to_le_bytes());
                Hash32(b)
            })
            .collect()
    }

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
                panic!("ZkFoldBatchAir constraint {ci} failed at row {r}: {val:?}");
            }
        }
        for b in air.boundaries() {
            assert_eq!(
                trace[b.column][b.row], b.value,
                "ZkFoldBatchAir boundary failed at row {} col {}",
                b.row, b.column
            );
        }
    }

    #[test]
    fn rpo_digest_from_hash32_absorbs_all_256_bits_without_truncation() {
        let base = Hash32([0x42; 32]);
        let d_base = rpo_digest_from_hash32(&base);
        for byte_idx in 0..32 {
            let mut flipped = base;
            flipped.0[byte_idx] ^= 0x80;
            assert_ne!(
                rpo_digest_from_hash32(&flipped),
                d_base,
                "flipping byte {byte_idx} must change rpo_digest_from_hash32"
            );
        }
    }

    #[test]
    fn zk_fold_batch_stark_verifies_power_and_non_power_of_two_step_counts() {
        let epoch = 42u64;
        let epoch_seed = Hash32([0x11; 32]);
        let prev_state_root = Hash32([0x22; 32]);

        for n in [1usize, 2, 3, 17, 64] {
            let txs = sample_txs(n, 0x55);
            let expected_tx_root = rpo_zk_tx_batch_root(epoch, &epoch_seed, &txs).unwrap();
            let expected_state =
                rpo_zk_fold_final_state(epoch, &epoch_seed, &prev_state_root, &txs).unwrap();

            let (stmt, trace) =
                ZkFoldBatchAir::build_trace(epoch, &epoch_seed, &prev_state_root, &txs).unwrap();
            assert_eq!(stmt.tx_batch_root, expected_tx_root);
            assert_eq!(stmt.new_state, expected_state);
            assert_eq!(stmt.verified_tx_count, n as u32);
            assert_eq!(
                ZkFoldBatchStatement::from_bytes(&stmt.to_bytes()),
                Some(stmt)
            );
            assert_air_satisfied(&ZkFoldBatchAir::new(stmt), &trace);

            let (proved_stmt, envelope_bytes) =
                prove_zk_fold_batch_stark(epoch, &epoch_seed, &prev_state_root, &txs).unwrap();
            assert_eq!(proved_stmt, stmt);
            assert!(
                envelope_bytes.len() <= MAX_ZK_FOLD_STARK_PROOF_BYTES,
                "proof for N={n} exceeded cap: {} bytes",
                envelope_bytes.len()
            );
            assert!(
                verify_zk_fold_batch_stark(&proved_stmt, &envelope_bytes),
                "honest ZK-Fold batch STARK failed for N={n}"
            );
        }
    }

    #[cfg(feature = "release-suite")]
    #[test]
    fn zk_fold_batch_stark_meets_proven_soundness_up_to_max_steps() {
        let epoch_seed = Hash32([0x11; 32]);
        let prev_state_root = Hash32([0x22; 32]);
        for count in [1u32, 17, 64, MAX_ZK_FOLD_STARK_STEPS] {
            let air = ZkFoldBatchAir::new(ZkFoldBatchStatement {
                epoch: 1,
                epoch_seed,
                prev_state_root,
                tx_batch_root: [Fp::new(1); 4],
                new_state: [Fp::new(2); 4],
                verified_tx_count: count,
            });
            let report = StarkParams::DEFAULT
                .proven_security_with_mode(&air, DigestMode::Sha3_384)
                .unwrap();
            let min_classical = if count <= 64 { 109.0 } else { 107.0 };
            assert!(
                report.proven_bits >= min_classical,
                "count={count} proven bits < {min_classical}: {report:?}"
            );
            assert!(
                report.quantum_proven_bits >= 97.0,
                "count={count} quantum proven bits: {report:?}"
            );
        }
    }

    #[test]
    fn zk_fold_batch_stark_rejects_any_single_tx_mutation_statement_tamper_or_desync_trace() {
        let epoch = 99u64;
        let epoch_seed = Hash32([0x33; 32]);
        let prev_state_root = Hash32([0x44; 32]);
        let txs = sample_txs(17, 0x77);

        let (stmt, envelope_bytes) =
            prove_zk_fold_batch_stark(epoch, &epoch_seed, &prev_state_root, &txs).unwrap();
        assert!(verify_zk_fold_batch_stark(&stmt, &envelope_bytes));

        // 1. Flipping ANY single middle tx (step k = 7 of 17) changes BOTH roots and cannot verify!
        let mut txs_flipped = txs.clone();
        txs_flipped[7].0[15] ^= 0x01;
        let flipped_tx_root = rpo_zk_tx_batch_root(epoch, &epoch_seed, &txs_flipped).unwrap();
        let flipped_state =
            rpo_zk_fold_final_state(epoch, &epoch_seed, &prev_state_root, &txs_flipped).unwrap();
        assert_ne!(flipped_tx_root, stmt.tx_batch_root);
        assert_ne!(flipped_state, stmt.new_state);

        // Using original proof against mutated batch root or mutated final state MUST fail!
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                tx_batch_root: flipped_tx_root,
                ..stmt
            },
            &envelope_bytes
        ));
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                new_state: flipped_state,
                ..stmt
            },
            &envelope_bytes
        ));
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                tx_batch_root: flipped_tx_root,
                new_state: flipped_state,
                ..stmt
            },
            &envelope_bytes
        ));

        // 2. Mutating ANY single statement field MUST fail verification:
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                new_state: [
                    stmt.new_state[0] + Fp::ONE,
                    stmt.new_state[1],
                    stmt.new_state[2],
                    stmt.new_state[3]
                ],
                ..stmt
            },
            &envelope_bytes
        ));
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                tx_batch_root: [
                    stmt.tx_batch_root[0] + Fp::ONE,
                    stmt.tx_batch_root[1],
                    stmt.tx_batch_root[2],
                    stmt.tx_batch_root[3]
                ],
                ..stmt
            },
            &envelope_bytes
        ));
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                verified_tx_count: stmt.verified_tx_count + 1,
                ..stmt
            },
            &envelope_bytes
        ));
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                verified_tx_count: stmt.verified_tx_count - 1,
                ..stmt
            },
            &envelope_bytes
        ));
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                epoch: epoch + 1,
                ..stmt
            },
            &envelope_bytes
        ));
        let mut bad_seed = epoch_seed;
        bad_seed.0[0] ^= 1;
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                epoch_seed: bad_seed,
                ..stmt
            },
            &envelope_bytes
        ));
        let mut bad_prev = prev_state_root;
        bad_prev.0[31] ^= 1;
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                prev_state_root: bad_prev,
                ..stmt
            },
            &envelope_bytes
        ));

        // 3. Suite downgrade to 0x01 (SHA-256) MUST be rejected by `verify_zk_fold_batch_stark`:
        let (_, trace) =
            ZkFoldBatchAir::build_trace(epoch, &epoch_seed, &prev_state_root, &txs).unwrap();
        let sha256_env = prove_envelope(
            &ZkFoldBatchAir::new(stmt),
            &trace,
            &StarkParams::DEFAULT,
            [0x19; 32],
            DigestMode::Sha256,
        )
        .unwrap()
        .encode();
        assert!(!verify_zk_fold_batch_stark(&stmt, &sha256_env));

        // 4. Forged desynchronized state-vs-tx trace (real tx_batch_root for `txs`, forged state
        //    sponge fed `txs_flipped` at step k = 7 OR at step k = 0!) MUST be rejected by AIR!
        for desync_step in [0usize, 7usize] {
            let mut state_txs = txs.clone();
            state_txs[desync_step].0[0] ^= 0xFF;
            let (_, state_trace) =
                ZkFoldBatchAir::build_trace(epoch, &epoch_seed, &prev_state_root, &state_txs)
                    .unwrap();
            let (_, tx_trace) =
                ZkFoldBatchAir::build_trace(epoch, &epoch_seed, &prev_state_root, &txs).unwrap();

            // Splice forged state sponge (cols 0..12) with honest tx sponge (cols 12..24):
            let mut desync_trace: Vec<Vec<Fp>> = Vec::with_capacity(TRACE_WIDTH);
            for col in state_trace.iter().take(STATE_WIDTH) {
                desync_trace.push(col.clone());
            }
            for col in tx_trace.iter().skip(STATE_WIDTH) {
                desync_trace.push(col.clone());
            }
            let forged_state =
                rpo_zk_fold_final_state(epoch, &epoch_seed, &prev_state_root, &state_txs).unwrap();
            let forged_stmt = ZkFoldBatchStatement {
                new_state: forged_state,
                ..stmt
            };
            let forged_air = ZkFoldBatchAir::new(forged_stmt);
            assert_eq!(
                prove_envelope(
                    &forged_air,
                    &desync_trace,
                    &StarkParams::DEFAULT,
                    [0x88; 32],
                    DigestMode::Sha3_384,
                ),
                Err(StarkError::ConstraintsNotSatisfied),
                "desynchronized state-vs-tx trace at step {desync_step} MUST violate lockstep AIR"
            );
        }

        // 5. Boundary / invariant rejections (zero inputs, count = 0, count > MAX, oversized proof):
        assert!(prove_zk_fold_batch_stark(epoch, &Hash32::ZERO, &prev_state_root, &txs).is_none());
        assert!(prove_zk_fold_batch_stark(epoch, &epoch_seed, &Hash32::ZERO, &txs).is_none());
        assert!(prove_zk_fold_batch_stark(epoch, &epoch_seed, &prev_state_root, &[]).is_none());
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                verified_tx_count: 0,
                ..stmt
            },
            &envelope_bytes
        ));
        assert!(!verify_zk_fold_batch_stark(
            &ZkFoldBatchStatement {
                verified_tx_count: MAX_ZK_FOLD_STARK_STEPS + 1,
                ..stmt
            },
            &envelope_bytes
        ));
        assert!(!verify_zk_fold_batch_stark(&stmt, &[]));
    }

    #[test]
    fn ra1_m1_zero_tx_rpo_digest_const_pinned_and_in_circuit_nonzero_tx_enforced() {
        assert_eq!(
            ZERO_TX_RPO_DIGEST,
            rpo_digest_from_hash32(&Hash32::ZERO),
            "ZERO_TX_RPO_DIGEST constant must exactly match rpo_digest_from_hash32(&Hash32::ZERO)"
        );

        let epoch = 77u64;
        let epoch_seed = Hash32([0x51; 32]);
        let prev_state_root = Hash32([0x62; 32]);

        // 1. Out-of-circuit builders MUST reject any batch containing `Hash32::ZERO` (index 0 or middle).
        for bad_idx in [0usize, 2usize] {
            let mut txs = sample_txs(4, 0x91);
            txs[bad_idx] = Hash32::ZERO;
            assert!(rpo_zk_tx_batch_root(epoch, &epoch_seed, &txs).is_none());
            assert!(rpo_zk_fold_final_state(epoch, &epoch_seed, &prev_state_root, &txs).is_none());
            assert!(
                ZkFoldBatchAir::build_trace(epoch, &epoch_seed, &prev_state_root, &txs).is_none()
            );
            assert!(
                prove_zk_fold_batch_stark(epoch, &epoch_seed, &prev_state_root, &txs).is_none()
            );
        }

        // 2. Cheating prover bypassing `build_trace` to fold EITHER `[Fp::ZERO; 4]` OR
        //    `ZERO_TX_RPO_DIGEST` at step 0 OR a middle step MUST fail both direct AIR evaluation
        //    AND full Suite-0x02 STARK proving/verification!
        let honest_txs = sample_txs(4, 0x92);
        for &bad_step in &[0usize, 2usize] {
            for (bad_tx_rpo, expected_failed_constraint, label) in [
                ([Fp::ZERO; 4], 2 * STATE_WIDTH + 4, "all-zero [Fp::ZERO; 4]"),
                (
                    ZERO_TX_RPO_DIGEST,
                    2 * STATE_WIDTH + 5,
                    "ZERO_TX_RPO_DIGEST (Hash32::ZERO)",
                ),
            ] {
                let count = honest_txs.len() as u32;
                let ctx = zk_fold_epoch_ctx(epoch, &epoch_seed, count);
                let state_0 = zk_fold_state_init(&prev_state_root, &ctx);
                let tx_acc_0 = zk_fold_tx_init(&ctx, count);
                let state_step_dom = Fp::new(DOMAIN_ZK_FOLD_STATE_STEP);
                let tx_step_dom = Fp::new(DOMAIN_ZK_FOLD_TX_STEP);

                let mut cols: Vec<Vec<Fp>> = (0..TRACE_WIDTH)
                    .map(|_| Vec::with_capacity(CYCLE * honest_txs.len()))
                    .collect();
                let mut state_sponge = [Fp::ZERO; STATE_WIDTH];
                state_sponge[..4].copy_from_slice(&state_0);
                state_sponge[CAPACITY_START + 1] = state_step_dom;
                let mut tx_sponge = [Fp::ZERO; STATE_WIDTH];
                tx_sponge[..4].copy_from_slice(&tx_acc_0);
                tx_sponge[CAPACITY_START + 1] = tx_step_dom;

                for (step, tx) in honest_txs.iter().enumerate() {
                    let tx_rpo = if step == bad_step {
                        bad_tx_rpo
                    } else {
                        rpo_digest_from_hash32(tx)
                    };
                    // Attacker tries arbitrary witness inverses for the bad step:
                    let mut u_inv = [Fp::new(0xDEAD_BEEF); 4];
                    if let Some(i) = tx_rpo.iter().position(|&v| v != Fp::ZERO) {
                        u_inv = [Fp::ZERO; 4];
                        u_inv[i] = tx_rpo[i].inverse();
                    }
                    let mut w_inv = [Fp::new(0xCAFE_BABE); 4];
                    if let Some(i) = tx_rpo
                        .iter()
                        .zip(ZERO_TX_RPO_DIGEST.iter())
                        .position(|(&a, &b)| a != b)
                    {
                        w_inv = [Fp::ZERO; 4];
                        w_inv[i] = (tx_rpo[i] - ZERO_TX_RPO_DIGEST[i]).inverse();
                    }

                    if step > 0 {
                        state_sponge[CAPACITY_START..].fill(Fp::ZERO);
                        state_sponge[CAPACITY_START + 1] = state_step_dom;
                        tx_sponge[CAPACITY_START..].fill(Fp::ZERO);
                        tx_sponge[CAPACITY_START + 1] = tx_step_dom;
                    }
                    state_sponge[4..8].copy_from_slice(&tx_rpo);
                    tx_sponge[4..8].copy_from_slice(&tx_rpo);

                    for r in 0..CYCLE {
                        for j in 0..STATE_WIDTH {
                            cols[j].push(state_sponge[j]);
                            cols[STATE_WIDTH + j].push(tx_sponge[j]);
                        }
                        for j in 0..4 {
                            cols[COL_NONZERO_INV + j].push(if r == 0 {
                                u_inv[j]
                            } else {
                                Fp::ZERO
                            });
                            cols[COL_NON_ZERO_TX_INV + j].push(if r == 0 {
                                w_inv[j]
                            } else {
                                Fp::ZERO
                            });
                        }
                        if r < NUM_ROUNDS {
                            rpo::apply_round(&mut state_sponge, r);
                            rpo::apply_round(&mut tx_sponge, r);
                        }
                    }
                }

                let forged_stmt = ZkFoldBatchStatement {
                    epoch,
                    epoch_seed,
                    prev_state_root,
                    tx_batch_root: rpo::digest_of(&tx_sponge),
                    new_state: rpo::digest_of(&state_sponge),
                    verified_tx_count: count,
                };
                let forged_air = ZkFoldBatchAir::new(forged_stmt);

                // Direct AIR constraint evaluation at row `bad_step * CYCLE` MUST fail on the exact
                // non-zero enforcement constraint (evaluates to `-1 = P - 1 != 0`)!
                let bad_row = bad_step * CYCLE;
                let periodic = forged_air.periodic_columns();
                let cur: Vec<Fp> = (0..TRACE_WIDTH).map(|c| cols[c][bad_row]).collect();
                let next: Vec<Fp> = (0..TRACE_WIDTH).map(|c| cols[c][bad_row + 1]).collect();
                let per: Vec<Fp> = periodic
                    .iter()
                    .map(|col| col[bad_row % col.len()])
                    .collect();
                let mut out = vec![Fp::ZERO; forged_air.num_constraints()];
                forged_air.evaluate(&cur, &next, &per, &mut out);
                assert_ne!(
                    out[expected_failed_constraint],
                    Fp::ZERO,
                    "{label} at step {bad_step} MUST violate AIR constraint {expected_failed_constraint}"
                );

                // Full STARK prover MUST reject with `ConstraintsNotSatisfied`!
                assert_eq!(
                    prove_envelope(
                        &forged_air,
                        &cols,
                        &StarkParams::DEFAULT,
                        [0x77; 32],
                        DigestMode::Sha3_384,
                    ),
                    Err(StarkError::ConstraintsNotSatisfied),
                    "{label} at step {bad_step} MUST fail STARK proving"
                );
            }
        }
    }

    #[test]
    fn hi05_worker_bound_zk_fold_batch_proof_rejects_cross_worker_replay() {
        let epoch = 108u64;
        let epoch_seed = Hash32([0x71; 32]);
        let prev_state_root = Hash32([0x82; 32]);
        let txs = sample_txs(5, 0x39);
        let worker_a = [0xAAu8; 32];
        let worker_b = [0xBBu8; 32];
        let mut worker_a_flipped = worker_a;
        worker_a_flipped[31] ^= 0x01;

        let (stmt_a, proof_a) =
            prove_zk_fold_batch_for_worker(epoch, &epoch_seed, &prev_state_root, &txs, &worker_a)
                .expect("worker_a proof succeeds");
        assert!(verify_zk_fold_batch_for_worker(
            &stmt_a, &proof_a, &worker_a
        ));

        // Cross-worker replay (different worker, 1-bit flip, or zero worker) MUST fail!
        assert!(!verify_zk_fold_batch_for_worker(
            &stmt_a, &proof_a, &worker_b
        ));
        assert!(!verify_zk_fold_batch_for_worker(
            &stmt_a,
            &proof_a,
            &worker_a_flipped
        ));
        assert!(!verify_zk_fold_batch_for_worker(
            &stmt_a, &proof_a, &[0u8; 32]
        ));
        assert!(!verify_zk_fold_batch_stark(&stmt_a, &proof_a));

        // Unbound (`[0u8; 32]`) proof MUST NOT verify for any non-zero worker!
        let (stmt_zero, proof_zero) =
            prove_zk_fold_batch_stark(epoch, &epoch_seed, &prev_state_root, &txs)
                .expect("zero-worker compatibility proof succeeds");
        assert_eq!(stmt_zero, stmt_a);
        assert!(verify_zk_fold_batch_stark(&stmt_zero, &proof_zero));
        assert!(!verify_zk_fold_batch_for_worker(
            &stmt_zero,
            &proof_zero,
            &worker_a
        ));
    }

    #[test]
    fn ra2_high_02_zk_fold_batch_bound_rejects_signal_bits_or_release_digest_mutation() {
        let epoch = 204u64;
        let epoch_seed = Hash32([0x91; 32]);
        let prev_state_root = Hash32([0xa2; 32]);
        let txs = sample_txs(4, 0x6b);
        let worker = [0xCCu8; 32];
        let signal_bits = 0x0005_A501u32;
        let release = Hash32([0x4du8; 32]);

        let (stmt, proof) = prove_zk_fold_batch_bound(
            epoch,
            &epoch_seed,
            &prev_state_root,
            &txs,
            &worker,
            signal_bits,
            Some(&release),
        )
        .expect("bound proof succeeds");
        assert!(verify_zk_fold_batch_bound(
            &stmt,
            &proof,
            &worker,
            signal_bits,
            Some(&release),
        ));

        // Mutating `signal_bits` by 1 bit or clearing to 0 MUST fail verification!
        assert!(!verify_zk_fold_batch_bound(
            &stmt,
            &proof,
            &worker,
            signal_bits ^ 1,
            Some(&release),
        ));
        assert!(!verify_zk_fold_batch_bound(
            &stmt,
            &proof,
            &worker,
            0,
            Some(&release),
        ));

        // Mutating `release_digest` (1-bit flip, zero hash, or stripping to None) MUST fail!
        let mut flipped_release = release;
        flipped_release.0[15] ^= 0x80;
        assert!(!verify_zk_fold_batch_bound(
            &stmt,
            &proof,
            &worker,
            signal_bits,
            Some(&flipped_release),
        ));
        assert!(!verify_zk_fold_batch_bound(
            &stmt,
            &proof,
            &worker,
            signal_bits,
            Some(&Hash32::ZERO),
        ));
        assert!(!verify_zk_fold_batch_bound(
            &stmt,
            &proof,
            &worker,
            signal_bits,
            None,
        ));

        // Mutating `worker` or verifying via unbound helper MUST fail!
        let mut flipped_worker = worker;
        flipped_worker[0] ^= 1;
        assert!(!verify_zk_fold_batch_bound(
            &stmt,
            &proof,
            &flipped_worker,
            signal_bits,
            Some(&release),
        ));
        assert!(!verify_zk_fold_batch_for_worker(&stmt, &proof, &worker));

        // `None` release_digest MUST remain strictly domain-separated from `Some(Hash32::ZERO)`!
        let (stmt_none, proof_none) = prove_zk_fold_batch_bound(
            epoch,
            &epoch_seed,
            &prev_state_root,
            &txs,
            &worker,
            signal_bits,
            None,
        )
        .expect("none-release bound proof succeeds");
        assert_eq!(stmt_none, stmt);
        assert!(verify_zk_fold_batch_bound(
            &stmt_none,
            &proof_none,
            &worker,
            signal_bits,
            None,
        ));
        assert!(!verify_zk_fold_batch_bound(
            &stmt_none,
            &proof_none,
            &worker,
            signal_bits,
            Some(&Hash32::ZERO),
        ));
    }

    #[test]
    fn da_p2_tg4_strided_proof_byte_corruption_and_non_canonical_statement_limbs() {
        use xcr_stark::field::P;

        let epoch = 314u64;
        let epoch_seed = Hash32([0x41; 32]);
        let prev_state_root = Hash32([0x52; 32]);
        let txs = sample_txs(4, 0x63);

        let (stmt, envelope_bytes) =
            prove_zk_fold_batch_stark(epoch, &epoch_seed, &prev_state_root, &txs).unwrap();
        assert!(verify_zk_fold_batch_stark(&stmt, &envelope_bytes));

        // 1. Strided proof-byte corruption sweep covering header, commitments, OOD, FRI, openings:
        let stride = (envelope_bytes.len() / 64).max(1);
        for off in [0usize, 1]
            .into_iter()
            .chain((0..envelope_bytes.len()).step_by(stride))
            .chain(core::iter::once(envelope_bytes.len() - 1))
        {
            let mut corrupted = envelope_bytes.clone();
            corrupted[off] ^= 0x01;
            assert!(
                !verify_zk_fold_batch_stark(&stmt, &corrupted),
                "corrupted ZK-Fold proof byte at offset {off} must fail verification"
            );
        }

        // 2. Non-canonical `>= P` limb rejection on `ZkFoldBatchStatement::from_bytes` for all
        //    8 Goldilocks limbs (`tx_batch_root` @ 72..104, `new_state` @ 104..136) + bad lengths:
        let wire = stmt.to_bytes();
        assert_eq!(ZkFoldBatchStatement::from_bytes(&wire), Some(stmt));
        assert!(ZkFoldBatchStatement::from_bytes(&wire[..wire.len() - 1]).is_none());
        let mut long = wire.to_vec();
        long.push(0);
        assert!(ZkFoldBatchStatement::from_bytes(&long).is_none());

        for digest_off in [72usize, 104usize] {
            for limb in 0..4 {
                for bad_val in [P, P + 1, u64::MAX] {
                    let mut bad_wire = wire;
                    bad_wire[digest_off + limb * 8..digest_off + (limb + 1) * 8]
                        .copy_from_slice(&bad_val.to_le_bytes());
                    assert!(
                        ZkFoldBatchStatement::from_bytes(&bad_wire).is_none(),
                        "non-canonical limb {bad_val} at offset {digest_off}+{limb} must be rejected"
                    );
                }
            }
        }
    }
}
