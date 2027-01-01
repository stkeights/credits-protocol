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

//! The spend statement, the circuit, and the check every node runs.

use super::{
    ACC, ASSET_CM_DOMAIN, Air, BIT, BoundaryConstraint, CAPACITY_START, CM_DOMAIN, CMR, CYCLE,
    DEFAULT_SCRIPT_ROOT, DIVERSIFIER_BYTES, DIVERSIFY_OWNER_RPO_DOMAIN, Digest, FieldElement, Fp,
    Hash32, K_AK, K_ASSET, K_CM, K_DIV, K_NF, K_NKC, K_OUT, K_OWNER, K_PATH, Kind, LOAD_CMR, LVL,
    MAX_NOTE_ERA, MAX_NOTE_VALUE, NATIVE_ASSET_ID, NK, NKC_DOMAIN, NUM_ROUNDS, Note, OWNER_DOMAIN,
    POS, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope, RB,
    RC, RC_END, RC_WIN, STATE_WIDTH, StarkError, StarkParams, StarkProof, StarkProof384,
    TREE_DEPTH, VALUE_BITS, VerifyError, WIDTH, asset_digest, digest_bytes, diversifier_to_fps,
    diversify_owner, konst, nf_base, nullifier_in_era, nullifier_key_commitment, owner_of,
    push_era_and_asset, round_constraints, round_periodic_columns, rpo, schedule_with_asset,
};
use crate::pool::{AK_DOMAIN, spend_auth_key};
use alloc::vec;
use alloc::vec::Vec;

#[cfg(test)]
use super::NF_DOMAIN;

/// The public statement of a spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendStatement {
    pub root: Digest,
    /// The note-tree era `root` belongs to. Every input sits in it, and each nullifier is scoped
    /// by the input's global position `era * 2^32 + index`. Era 0 adds nothing to the public
    /// inputs, so era-0 statements and proofs are unchanged.
    pub era: u32,
    /// Native L1 asset identifier (`Hash32::ZERO` = native `XCR`). Every input and output note in
    /// the spend MUST carry this exact `asset_id`; `SpendAir` enforces asset commitment binding
    /// and per-asset value conservation so cross-asset forgery is mathematically rejected.
    pub asset_id: Hash32,
    pub nullifiers: Vec<Digest>,
    pub commitments: Vec<Digest>,
    /// `sum(inputs) - sum(outputs)` denominated in `asset_id`.
    pub value_balance: i64,
    /// Hash of the rest of the transaction (fee, recipients of public value, ciphertexts...).
    pub binding: [u8; 32],
}

pub struct SpendAir {
    pub(super) statement: SpendStatement,
    pub(super) asset_digest: Option<Digest>,
    sched: Vec<Kind>,
}

impl SpendAir {
    /// `None` unless 0-2 inputs (0 for a pure deposit), 1-2 outputs and distinct nullifiers.
    pub fn new(statement: SpendStatement) -> Option<Self> {
        let (i, o) = (statement.nullifiers.len(), statement.commitments.len());
        if i > 2
            || !(1..=2).contains(&o)
            || statement.value_balance.unsigned_abs() > 4 * MAX_NOTE_VALUE
            || (i == 2 && statement.nullifiers[0] == statement.nullifiers[1])
            || statement.era > MAX_NOTE_ERA
        {
            return None;
        }
        let asset_dig =
            (statement.asset_id.0 != NATIVE_ASSET_ID).then(|| asset_digest(&statement.asset_id));
        Some(Self {
            sched: schedule_with_asset(i, o, asset_dig.is_some()),
            asset_digest: asset_dig,
            statement,
        })
    }

    #[inline]
    pub(super) fn has_asset(&self) -> bool {
        self.asset_digest.is_some()
    }

    fn rows(&self) -> usize {
        CYCLE * self.sched.len()
    }

    fn balance(&self) -> Fp {
        let b = self.statement.value_balance;
        if b >= 0 {
            Fp::new(b as u64)
        } else {
            -Fp::new(b.unsigned_abs())
        }
    }
}

impl xcr_stark::__sealed::Sealed for SpendAir {}

impl Air for SpendAir {
    fn id(&self) -> &'static str {
        crate::closed_pool_freeze::POOL_SPEND_AIR_ID
    }
    fn width(&self) -> usize {
        WIDTH
    }
    fn trace_rows(&self) -> usize {
        self.rows()
    }
    fn constraint_degree(&self) -> usize {
        8
    }
    fn num_constraints(&self) -> usize {
        26
    }

    fn longest_periodic_column_len(&self) -> usize {
        self.rows().next_power_of_two().max(CYCLE)
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();
        let len = self.rows().next_power_of_two();
        let has_asset = self.has_asset();
        let sel_count = if has_asset { 13 } else { 12 };
        let mut sel = vec![vec![Fp::ZERO; len]; sel_count];
        let mut set = |col: usize, row: usize, v: Fp| sel[col - K_AK][row] = v;
        for (c, kind) in self.sched.iter().enumerate() {
            let t = CYCLE * c; // start row of this cycle
            if c > 0 {
                let k = match kind {
                    Kind::Dummy => None,
                    Kind::Out(_) => Some(K_OUT),
                    Kind::AssetBindIn(_) | Kind::AssetBindOut(_) => Some(K_ASSET),
                    Kind::Ak(_) => Some(K_AK),
                    Kind::Nkc(_) => Some(K_NKC),
                    Kind::Owner(_) => Some(K_OWNER),
                    Kind::Diversify(_) => Some(K_DIV),
                    Kind::Cm(_) => Some(K_CM),
                    Kind::Path(_, _) => Some(K_PATH),
                    Kind::Nf(_) => Some(K_NF),
                };
                if let Some(k) = k {
                    set(k, t - 1, Fp::ONE);
                }
                if let Kind::Path(_, l) = kind {
                    set(LVL, t - 1, Fp::new(1 << l));
                }
            }
            // Load `CMR` after `Ak` (holding `ak` for `Owner`), after `Owner` (holding base
            // `owner` across `Diversify`), and after `Cm` / `AssetBindIn` (holding `cm` for `Nf`).
            let load_cmr = if has_asset {
                matches!(kind, Kind::Ak(_) | Kind::Owner(_) | Kind::AssetBindIn(_))
            } else {
                matches!(kind, Kind::Ak(_) | Kind::Owner(_) | Kind::Cm(_))
            };
            if load_cmr {
                set(LOAD_CMR, t + CYCLE - 1, Fp::ONE);
            }
            // Range-check BOTH output note values (`Kind::Out`) AND input note values
            // (`Kind::Cm`) to `< 2^60` in-circuit (`STARK-M03`).
            if matches!(kind, Kind::Out(_) | Kind::Cm(_)) {
                for r in t..t + VALUE_BITS {
                    set(RC_WIN, r, Fp::ONE);
                }
                set(RC_END, t + VALUE_BITS, Fp::ONE);
            }
        }
        cols.extend(sel);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let one = E::ONE;
        let f = per[0];
        let round = round_constraints(cur, next, &per[1..13], &per[13..25]);
        let (k_ak, k_nkc, k_owner, k_div, k_cm) =
            (per[K_AK], per[K_NKC], per[K_OWNER], per[K_DIV], per[K_CM]);
        let (k_path, lvl, k_nf, k_out) = (per[K_PATH], per[LVL], per[K_NF], per[K_OUT]);
        let k_asset = self.asset_digest.map(|_| per[K_ASSET]);
        let b = next[BIT];

        // RPO state: rounds inside a permutation, the selected wiring between permutations.
        for j in 0..STATE_WIDTH {
            let n = next[j];
            let cap = |len: u64, domain: E, is_hash: bool| -> E {
                match j - CAPACITY_START {
                    0 => n - konst::<E>(len),
                    1 => n - domain,
                    2 if is_hash => n - one,
                    _ => n,
                }
            };
            let wire = |left: E, right: E, len: u64, domain: E| -> E {
                if j < 4 {
                    n - left
                } else if j < CAPACITY_START {
                    n - right
                } else {
                    cap(len, domain, false)
                }
            };
            let zero = E::ZERO;
            // A free half is expressed by comparing `n` with itself.
            let ak = if j < CAPACITY_START {
                if j < 4 { zero } else { n }
            } else {
                cap(4, konst(AK_DOMAIN), true)
            };
            let nkc = if j < 4 {
                n - cur[NK + j]
            } else if j < CAPACITY_START {
                n
            } else {
                cap(4, konst(NKC_DOMAIN), true)
            };
            let owner = wire(cur[CMR + j % 4], cur[j % 4], 0, konst(OWNER_DOMAIN));
            // Diversify: `RPO_merge_in_domain(base_owner, diversifier_fps, DIVERSIFY_OWNER_RPO_DOMAIN)`.
            // `base_owner` is also saved in `CMR` across this cycle; `cur[BIT]` at `Cm` selects
            // either `base_owner` (`BIT == 0`) or the diversified digest (`BIT == 1`) in zero knowledge.
            let div_step = if j < 4 {
                n - cur[j]
            } else if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(DIVERSIFY_OWNER_RPO_DOMAIN), false)
            };
            let cm = if j < 4 {
                let eff_owner = cur[CMR + j] + cur[BIT] * (cur[j] - cur[CMR + j]);
                n - eff_owner
            } else if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN), false)
            };
            let path = if j < 4 {
                (one - b) * (n - cur[j])
            } else if j < CAPACITY_START {
                b * (n - cur[j - 4])
            } else {
                n
            };
            let nf = wire(
                cur[CMR + j % 4],
                cur[NK + j % 4],
                0,
                E::from(nf_base(self.statement.era)) + cur[POS],
            );
            let out_note = if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN), false)
            };
            let mut term = f * round[j]
                + k_ak * ak
                + k_nkc * nkc
                + k_owner * owner
                + k_div * div_step
                + k_cm * cm
                + k_path * path
                + k_nf * nf
                + k_out * out_note;
            if let (Some(ka), Some(ad)) = (k_asset, self.asset_digest) {
                let asset_bind = wire(cur[j % 4], E::from(ad[j % 4]), 0, konst(ASSET_CM_DOMAIN));
                term += ka * asset_bind;
            }
            out[j] = term;
        }
        let mut c = STATE_WIDTH;
        // NK: held, except when a new input starts.
        for j in 0..4 {
            out[c] = (one - k_ak) * (next[NK + j] - cur[NK + j]);
            c += 1;
        }
        // CMR: held, or loaded with the digest just computed.
        let load = per[LOAD_CMR];
        for j in 0..4 {
            out[c] =
                (one - load) * (next[CMR + j] - cur[CMR + j]) + load * (next[CMR + j] - cur[j]);
            c += 1;
        }
        // POS: reset per input, plus 2^level for each right turn on the path.
        out[c] = k_ak * next[POS]
            + k_path * (next[POS] - cur[POS] - b * lvl)
            + (one - k_ak - k_path) * (next[POS] - cur[POS]);
        c += 1;
        // BIT: binary, and constant within a permutation.
        out[c] = cur[BIT] * (cur[BIT] - one);
        c += 1;
        out[c] = f * (next[BIT] - cur[BIT]);
        c += 1;
        // ACC: + each input value, - each output value.
        out[c] = next[ACC] - cur[ACC] - k_cm * next[4] + k_out * next[4];
        c += 1;
        // Range check: RC starts at each output AND input note value and sheds one bit per row,
        // ending at 0 after 60 rows (`0 <= v < 2^60`).
        out[c] = per[RC_WIN] * (cur[RC] - cur[RB] - konst::<E>(2) * next[RC])
            + (k_out + k_cm) * (next[RC] - next[4])
            + per[RC_END] * cur[RC];
        c += 1;
        out[c] = cur[RB] * (cur[RB] - one);
        debug_assert_eq!(c + 1, 26);
    }

    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let s = &self.statement;
        let mut b = Vec::new();
        let digest_at = |b: &mut Vec<BoundaryConstraint>, row: usize, d: &Digest| {
            for (column, &value) in d.iter().enumerate() {
                b.push(BoundaryConstraint { column, row, value });
            }
        };
        let has_asset = self.has_asset();
        for (c, kind) in self.sched.iter().enumerate() {
            let end = CYCLE * c + CYCLE - 1;
            match *kind {
                Kind::Path(_, l) if l == TREE_DEPTH - 1 => digest_at(&mut b, end, &s.root),
                Kind::Nf(i) => digest_at(&mut b, end, &s.nullifiers[i]),
                Kind::Out(o) if !has_asset => digest_at(&mut b, end, &s.commitments[o]),
                Kind::AssetBindOut(o) if has_asset => digest_at(&mut b, end, &s.commitments[o]),
                _ => {}
            }
        }
        b.push(BoundaryConstraint {
            column: ACC,
            row: 0,
            value: Fp::ZERO,
        });
        b.push(BoundaryConstraint {
            column: ACC,
            row: self.rows() - 1,
            value: self.balance(),
        });
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let s = &self.statement;
        let mut v = vec![s.nullifiers.len() as u8, s.commitments.len() as u8];
        v.extend_from_slice(&digest_bytes(&s.root));
        for d in s.nullifiers.iter().chain(&s.commitments) {
            v.extend_from_slice(&digest_bytes(d));
        }
        v.extend_from_slice(&s.value_balance.to_le_bytes());
        v.extend_from_slice(&s.binding);
        push_era_and_asset(&mut v, s.era, &s.asset_id);
        v
    }
}

mod prover;
pub use prover::{
    GlobalSpendInput, SpendInput, prove_spend, prove_spend_asset_in_era,
    prove_spend_envelope_in_era, prove_spend_global, prove_spend_in_era, prove_spend_pq128,
    prove_spend_pq128_asset, prove_spend_pq128_asset_in_era, prove_spend_pq128_global,
    prove_spend_pq128_in_era, spend_trace, spend_trace_global, spend_trace_in_era,
    spend_trace_in_era_for_asset,
};

/// Verifies a suite `0x01` (SHA-256, [`StarkParams::DEFAULT`]) spend proof against its public
/// statement.
pub fn verify_spend(statement: &SpendStatement, proof: &StarkProof) -> Result<(), VerifyError> {
    let air = SpendAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    xcr_stark::verify(&air, proof, &StarkParams::DEFAULT)
}

/// Verifies a suite `0x02` (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`, [`StarkParams::PQ_128`])
/// post-quantum 128-bit BHT-hardened spend proof against its public statement.
pub fn verify_spend_pq128(
    statement: &SpendStatement,
    proof: &StarkProof384,
) -> Result<(), VerifyError> {
    let air = SpendAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    xcr_stark::verify_384(&air, proof, &StarkParams::PQ_128)
}

/// Verifies a versioned [`ProofEnvelope`] spend proof, dispatching suite `0x01`
/// ([`StarkParams::DEFAULT`]) and suite `0x02` ([`StarkParams::PQ_128`], SHA3-384).
pub fn verify_spend_envelope(
    statement: &SpendStatement,
    envelope: &ProofEnvelope,
) -> Result<(), VerifyError> {
    let air = SpendAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    match envelope.suite_id {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
            let proof = StarkProof::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
            xcr_stark::verify(&air, &proof, &StarkParams::DEFAULT)
        }
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            let proof =
                StarkProof384::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
            xcr_stark::verify_384(&air, &proof, &StarkParams::PQ_128)
        }
        _ => Err(VerifyError::BadStatement),
    }
}
