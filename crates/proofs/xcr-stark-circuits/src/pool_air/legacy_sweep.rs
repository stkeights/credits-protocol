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

//! Legacy-sweep statement, witness, AIR, prover, and verifier.

use super::{
    ACC, Air, BIT, BoundaryConstraint, CAPACITY_START, CM_DOMAIN, CMR, CYCLE, DIVERSIFIER_BYTES,
    DIVERSIFY_OWNER_RPO_DOMAIN, Digest, FieldElement, Fp, K_AK, K_CM, K_DIV, K_NF, K_NKC, K_OUT,
    K_OWNER, K_PATH, Kind, LOAD_CMR, LVL, MAX_NOTE_ERA, MAX_NOTE_VALUE, NK, NKC_DOMAIN, NUM_ROUNDS,
    Note, OWNER_DOMAIN, POS, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1,
    ProofEnvelope, RB, RC, RC_END, RC_WIN, STATE_WIDTH, StarkError, StarkParams, StarkProof,
    StarkProof384, TREE_DEPTH, VALUE_BITS, VerifyError, WIDTH, digest_bytes, diversifier_to_fps,
    diversify_owner, konst, nf_base, nullifier_in_era, nullifier_key_commitment, owner_of,
    push_era, round_constraints, round_periodic_columns, rpo, schedule,
};
use crate::pool::{LK_DOMAIN, legacy_auth_key};
use alloc::vec;
use alloc::vec::Vec;

// =============================================================================================
// Branch B: Estate / Legacy Sweep Circuit (`LegacySweepAir`)
// =============================================================================================

/// Public statement for a **Branch-B (`LegacySweepAir`)** shielded estate sweep.
///
/// Proves without `ask` that:
/// 1. The executor knows `lsk` such that `H_LK(lsk) == lk`.
/// 2. The executor knows `(ak, nk)` such that `H_OWNER(ak, H_NKC(nk)) == owner`.
/// 3. Each input note belongs to `owner`, sits in `root`, and produces `nullifiers[i]`.
/// 4. Every output dummy note has **exact value `0`**, forcing `100%` of `sum(inputs) - fee` out
///    into `value_balance` where consensus routes it strictly through `account`'s finalized
///    `LegacySplitPolicy` basis-point splitter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySweepStatement {
    pub root: Digest,
    /// The note-tree era `root` belongs to (as in [`super::SpendStatement::era`]).
    pub era: u32,
    pub owner: Digest,
    pub lk: Digest,
    pub nullifiers: Vec<Digest>,
    pub commitments: Vec<Digest>,
    pub value_balance: i64,
    pub binding: [u8; 32],
}

/// Witness for one input note in a Branch-B [`LegacySweepAir`] proof (requires no `ask`).
/// Secret fields (`nk`, `lsk`) are redacted in `Debug` output and zeroized on `Drop`.
#[derive(Clone)]
pub struct LegacySweepInput {
    pub note: Note,
    pub position: u32,
    pub path: Vec<Digest>,
    pub ak: Digest,
    pub nk: [Fp; 4],
    pub lsk: [Fp; 4],
}

impl LegacySweepInput {
    /// Splits a 64-bit global note position (`> u32::MAX` supported cleanly for Era 1+) into
    /// `(era, LegacySweepInput)`, returning `None` if `global_position` exceeds [`MAX_NOTE_ERA`].
    pub fn from_global_position(
        note: Note,
        global_position: u64,
        path: Vec<Digest>,
        ak: Digest,
        nk: [Fp; 4],
        lsk: [Fp; 4],
    ) -> Option<(u32, Self)> {
        let (era, position) = crate::pool::split_global_position(global_position)?;
        Some((
            era,
            Self {
                note,
                position,
                path,
                ak,
                nk,
                lsk,
            },
        ))
    }

    #[inline]
    pub const fn global_position(&self, era: u32) -> u64 {
        crate::pool::global_position(era, self.position)
    }
}

impl core::fmt::Debug for LegacySweepInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LegacySweepInput")
            .field("note", &self.note)
            .field("position", &self.position)
            .field("path_len", &self.path.len())
            .field("ak", &self.ak)
            .field("nk", &"[REDACTED]")
            .field("lsk", &"[REDACTED]")
            .finish()
    }
}

impl Drop for LegacySweepInput {
    fn drop(&mut self) {
        crate::pool::zeroize_fp4(&mut self.nk);
        crate::pool::zeroize_fp4(&mut self.lsk);
    }
}

pub struct LegacySweepAir {
    statement: LegacySweepStatement,
    sched: Vec<Kind>,
}

impl LegacySweepAir {
    pub fn new(statement: LegacySweepStatement) -> Option<Self> {
        let (i, o) = (statement.nullifiers.len(), statement.commitments.len());
        if !(1..=2).contains(&i)
            || o != 1
            || statement.value_balance <= 0
            || (statement.value_balance as u64) > 2 * MAX_NOTE_VALUE
            || (i == 2 && statement.nullifiers[0] == statement.nullifiers[1])
            || statement.era > MAX_NOTE_ERA
        {
            return None;
        }
        Some(Self {
            sched: schedule(i, o),
            statement,
        })
    }

    fn rows(&self) -> usize {
        CYCLE * self.sched.len()
    }
}

impl xcr_stark::__sealed::Sealed for LegacySweepAir {}

impl Air for LegacySweepAir {
    fn id(&self) -> &'static str {
        crate::closed_pool_freeze::POOL_LEGACY_SWEEP_AIR_ID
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
        let mut sel = vec![vec![Fp::ZERO; len]; 12];
        let mut set = |col: usize, row: usize, v: Fp| sel[col - K_AK][row] = v;
        for (c, kind) in self.sched.iter().enumerate() {
            let t = CYCLE * c;
            if c > 0 {
                let k = match kind {
                    Kind::Dummy | Kind::AssetBindIn(_) | Kind::AssetBindOut(_) => None,
                    Kind::Out(_) => Some(K_OUT),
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
            if matches!(kind, Kind::Owner(_) | Kind::Cm(_)) {
                set(LOAD_CMR, t + CYCLE - 1, Fp::ONE);
            }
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
        let (k_lk, k_nkc, k_owner, k_div, k_cm) =
            (per[K_AK], per[K_NKC], per[K_OWNER], per[K_DIV], per[K_CM]);
        let (k_path, lvl, k_nf, k_out) = (per[K_PATH], per[LVL], per[K_NF], per[K_OUT]);
        let b = next[BIT];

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
            let zero = E::ZERO;
            let lk_step = if j < CAPACITY_START {
                if j < 4 { zero } else { n }
            } else {
                cap(4, konst(LK_DOMAIN), true)
            };
            let nkc = if j < 4 {
                n - cur[NK + j]
            } else if j < CAPACITY_START {
                n
            } else {
                cap(4, konst(NKC_DOMAIN), true)
            };
            // `left` (`ak`) is witnessed freely and locked by the `Kind::Owner` output boundary;
            // `right` is wired to `cur[0..4]` (`H_NKC(NK)`).
            let owner = if j < 4 {
                zero
            } else if j < CAPACITY_START {
                n - cur[j % 4]
            } else {
                cap(0, konst(OWNER_DOMAIN), false)
            };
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
            let nf = if j < 4 {
                n - cur[CMR + j % 4]
            } else if j < CAPACITY_START {
                n - cur[NK + j % 4]
            } else {
                cap(0, E::from(nf_base(self.statement.era)) + cur[POS], false)
            };
            let out_note = if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN), false)
            };
            out[j] = f * round[j]
                + k_lk * lk_step
                + k_nkc * nkc
                + k_owner * owner
                + k_div * div_step
                + k_cm * cm
                + k_path * path
                + k_nf * nf
                + k_out * out_note;
        }
        let mut c = STATE_WIDTH;
        for j in 0..4 {
            out[c] = (one - k_lk) * (next[NK + j] - cur[NK + j]);
            c += 1;
        }
        let load = per[LOAD_CMR];
        for j in 0..4 {
            out[c] =
                (one - load) * (next[CMR + j] - cur[CMR + j]) + load * (next[CMR + j] - cur[j]);
            c += 1;
        }
        out[c] = k_lk * next[POS]
            + k_path * (next[POS] - cur[POS] - b * lvl)
            + (one - k_lk - k_path) * (next[POS] - cur[POS]);
        c += 1;
        out[c] = cur[BIT] * (cur[BIT] - one);
        c += 1;
        out[c] = f * (next[BIT] - cur[BIT]);
        c += 1;
        out[c] = next[ACC] - cur[ACC] - k_cm * next[4] + k_out * next[4];
        c += 1;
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
        for (c, kind) in self.sched.iter().enumerate() {
            let start = CYCLE * c;
            let end = start + CYCLE - 1;
            match *kind {
                Kind::Ak(_) => digest_at(&mut b, end, &s.lk),
                Kind::Owner(_) => digest_at(&mut b, end, &s.owner),
                Kind::Path(_, l) if l == TREE_DEPTH - 1 => digest_at(&mut b, end, &s.root),
                Kind::Nf(i) => digest_at(&mut b, end, &s.nullifiers[i]),
                Kind::Out(o) => {
                    // Enforce `output.value == 0` so 100% of value exits to the LegacySplitPolicy!
                    b.push(BoundaryConstraint {
                        column: RC,
                        row: start,
                        value: Fp::ZERO,
                    });
                    digest_at(&mut b, end, &s.commitments[o]);
                }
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
            value: Fp::new(s.value_balance as u64),
        });
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let s = &self.statement;
        let mut v = vec![
            u8::try_from(s.nullifiers.len()).unwrap_or(u8::MAX),
            u8::try_from(s.commitments.len()).unwrap_or(u8::MAX),
        ];
        v.extend_from_slice(&digest_bytes(&s.root));
        v.extend_from_slice(&digest_bytes(&s.owner));
        v.extend_from_slice(&digest_bytes(&s.lk));
        for d in s.nullifiers.iter().chain(&s.commitments) {
            v.extend_from_slice(&digest_bytes(d));
        }
        v.extend_from_slice(&s.value_balance.to_le_bytes());
        v.extend_from_slice(&s.binding);
        push_era(&mut v, s.era);
        v
    }
}

/// Proves a Branch-B legacy estate sweep (`zero_output` must have `value == 0`).
pub fn prove_legacy_sweep(
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(LegacySweepStatement, StarkProof), StarkError> {
    prove_legacy_sweep_in_era(0, root, inputs, zero_output, binding, seed)
}

fn legacy_sweep_trace_in_era(
    era: u32,
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
) -> Result<(LegacySweepAir, Vec<Vec<Fp>>), StarkError> {
    let bad = StarkError::InvalidTrace;
    if !zero_output.is_native_standard() || inputs.iter().any(|i| !i.note.is_native_standard()) {
        return Err(bad(
            "non-native asset_id or custom script_root requires Phase-2 multi-asset AIR",
        ));
    }
    if era > MAX_NOTE_ERA {
        return Err(bad("note era out of range"));
    }
    if inputs.is_empty() || inputs.len() > 2 {
        return Err(bad("legacy sweep requires 1 or 2 input notes"));
    }
    if zero_output.value != 0 {
        return Err(bad("legacy sweep dummy output note must have value 0"));
    }
    if inputs.iter().any(|i| i.note.value > MAX_NOTE_VALUE) {
        return Err(bad("legacy sweep input value exceeds 60-bit bound"));
    }
    // `LegacySweepStatement::owner` pins the account's canonical base owner committed in its
    // on-chain `LegacySplitPolicy`; diversified notes derive `owner_d` in-circuit via `Diversify`.
    let owner = owner_of(&inputs[0].ak, &nullifier_key_commitment(&inputs[0].nk));
    let lk = legacy_auth_key(&inputs[0].lsk);
    let mut nullifiers = Vec::with_capacity(inputs.len());
    let mut total_in: u64 = 0;
    for inp in inputs {
        let computed_owner = owner_of(&inp.ak, &nullifier_key_commitment(&inp.nk));
        let expected_note_owner = diversify_owner(&owner, &inp.note.diversifier);
        if computed_owner != owner
            || inp.note.owner != expected_note_owner
            || legacy_auth_key(&inp.lsk) != lk
            || inp.path.len() != TREE_DEPTH
        {
            return Err(bad("legacy sweep keys do not match note owner"));
        }
        total_in = total_in
            .checked_add(inp.note.value)
            .ok_or(bad("legacy sweep input sum overflow"))?;
        nullifiers.push(nullifier_in_era(
            &inp.note.commitment(),
            &inp.nk,
            era,
            inp.position,
        ));
    }
    let statement = LegacySweepStatement {
        root,
        era,
        owner,
        lk,
        nullifiers,
        commitments: vec![zero_output.commitment()],
        value_balance: i64::try_from(total_in)
            .map_err(|_| bad("legacy sweep balance out of range"))?,
        binding,
    };
    let air = LegacySweepAir::new(statement).ok_or(bad("invalid legacy sweep statement"))?;
    let rows = air.rows();
    let era = air.statement.era;
    let mut t = vec![vec![Fp::ZERO; rows]; WIDTH];
    let (mut nk, mut cmr, mut pos, mut acc) = ([Fp::ZERO; 4], [Fp::ZERO; 4], Fp::ZERO, Fp::ZERO);
    let mut prev = [Fp::ZERO; STATE_WIDTH];

    for (c, kind) in air.sched.iter().enumerate() {
        let digest = rpo::digest_of(&prev);
        let mut s = [Fp::ZERO; STATE_WIDTH];
        let mut bit = Fp::ZERO;
        let mut set = |l: &[Fp], r: &[Fp], len: u64, domain: Fp, is_hash: bool| {
            s[..4].copy_from_slice(l);
            s[4..8].copy_from_slice(r);
            s[CAPACITY_START] = Fp::new(len);
            s[CAPACITY_START + 1] = domain;
            s[CAPACITY_START + 2] = if is_hash { Fp::ONE } else { Fp::ZERO };
        };
        match *kind {
            Kind::Dummy | Kind::AssetBindIn(_) | Kind::AssetBindOut(_) => {}
            Kind::Out(_) => {
                set(
                    &zero_output.owner,
                    &[
                        Fp::ZERO,
                        zero_output.r[0],
                        zero_output.r[1],
                        zero_output.r[2],
                    ],
                    0,
                    Fp::new(CM_DOMAIN),
                    false,
                );
            }
            Kind::Ak(i) => {
                nk = inputs[i].nk;
                pos = Fp::ZERO;
                set(&inputs[i].lsk, &[Fp::ZERO; 4], 4, Fp::new(LK_DOMAIN), true);
            }
            Kind::Nkc(_) => set(&nk, &[Fp::ZERO; 4], 4, Fp::new(NKC_DOMAIN), true),
            Kind::Owner(i) => set(&inputs[i].ak, &digest, 0, Fp::new(OWNER_DOMAIN), false),
            Kind::Diversify(i) => {
                let d = &inputs[i].note.diversifier;
                if *d != [0u8; DIVERSIFIER_BYTES] {
                    bit = Fp::ONE;
                }
                let d_fps = diversifier_to_fps(d);
                set(
                    &digest,
                    &d_fps,
                    0,
                    Fp::new(DIVERSIFY_OWNER_RPO_DOMAIN),
                    false,
                );
            }
            Kind::Cm(i) => {
                let n = &inputs[i].note;
                let eff_owner = if n.diversifier == [0u8; DIVERSIFIER_BYTES] {
                    cmr
                } else {
                    digest
                };
                set(
                    &eff_owner,
                    &[Fp::new(n.value), n.r[0], n.r[1], n.r[2]],
                    0,
                    Fp::new(CM_DOMAIN),
                    false,
                );
                acc += Fp::new(n.value);
            }
            Kind::Path(i, l) => {
                let sib = inputs[i].path[l];
                if (inputs[i].position >> l) & 1 == 1 {
                    bit = Fp::ONE;
                    pos += Fp::new(1 << l);
                    set(&sib, &digest, 0, Fp::ZERO, false);
                } else {
                    set(&digest, &sib, 0, Fp::ZERO, false);
                }
            }
            Kind::Nf(_) => set(&cmr, &nk, 0, nf_base(era) + pos, false),
        }
        for r in 0..CYCLE {
            let row = CYCLE * c + r;
            for j in 0..STATE_WIDTH {
                t[j][row] = s[j];
            }
            for j in 0..4 {
                t[NK + j][row] = nk[j];
                t[CMR + j][row] = cmr[j];
            }
            t[POS][row] = pos;
            t[BIT][row] = bit;
            t[ACC][row] = acc;
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut s, r);
            }
        }
        if matches!(kind, Kind::Owner(_) | Kind::Cm(_)) {
            cmr = rpo::digest_of(&s);
        }
        if let Kind::Cm(i) = *kind {
            let v = inputs[i].note.value;
            let start = CYCLE * c;
            for k in 0..=VALUE_BITS {
                t[RC][start + k] = Fp::new(v >> k);
                if k < VALUE_BITS {
                    t[RB][start + k] = Fp::new((v >> k) & 1);
                }
            }
        }
        prev = s;
    }
    Ok((air, t))
}

/// [`prove_legacy_sweep`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn prove_legacy_sweep_in_era(
    era: u32,
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(LegacySweepStatement, StarkProof), StarkError> {
    let (air, t) = legacy_sweep_trace_in_era(era, root, inputs, zero_output, binding)?;
    let t = crate::pool::ZeroizeMatrix(t);
    let proof = xcr_stark::prove(&air, &t, &StarkParams::DEFAULT, seed)?;
    Ok((air.statement, proof))
}

/// Proves a Branch-B legacy estate sweep using suite `0x02` (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`)
/// and [`StarkParams::PQ_128`] (128-bit quantum BHT collision resistance).
pub fn prove_legacy_sweep_pq128(
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(LegacySweepStatement, StarkProof384), StarkError> {
    prove_legacy_sweep_pq128_in_era(0, root, inputs, zero_output, binding, seed)
}

/// [`prove_legacy_sweep_pq128`] for inputs in note-tree era `era`.
pub fn prove_legacy_sweep_pq128_in_era(
    era: u32,
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(LegacySweepStatement, StarkProof384), StarkError> {
    let (air, t) = legacy_sweep_trace_in_era(era, root, inputs, zero_output, binding)?;
    let t = crate::pool::ZeroizeMatrix(t);
    let proof = xcr_stark::prove_384(&air, &t, &StarkParams::PQ_128, seed)?;
    Ok((air.statement, proof))
}

/// Verifies a suite `0x01` Branch-B legacy sweep STARK proof against its public statement.
pub fn verify_legacy_sweep(
    statement: &LegacySweepStatement,
    proof: &StarkProof,
) -> Result<(), VerifyError> {
    let air = LegacySweepAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    xcr_stark::verify(&air, proof, &StarkParams::DEFAULT)
}

/// Verifies a suite `0x02` (`StarkParams::PQ_128`, SHA3-384) Branch-B legacy sweep STARK proof.
pub fn verify_legacy_sweep_pq128(
    statement: &LegacySweepStatement,
    proof: &StarkProof384,
) -> Result<(), VerifyError> {
    let air = LegacySweepAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    xcr_stark::verify_384(&air, proof, &StarkParams::PQ_128)
}

/// Verifies a versioned [`ProofEnvelope`] legacy sweep proof (`0x01` or `0x02`).
pub fn verify_legacy_sweep_envelope(
    statement: &LegacySweepStatement,
    envelope: &ProofEnvelope,
) -> Result<(), VerifyError> {
    let air = LegacySweepAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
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
