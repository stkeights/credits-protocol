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
//! Building a spend proof.
//!
//! A wallet uses this to make a proof. Every node checks the proof with [`super::verify_spend`]
//! and does not need this file to agree on the result.

use super::*;
use alloc::vec;
use alloc::vec::Vec;

/// One input note and the secrets to spend it.
/// Secret fields (`ask`, `nk`) are redacted in `Debug` output and zeroized on `Drop`.
#[derive(Clone)]
pub struct SpendInput {
    pub note: Note,
    pub position: u32,
    pub path: Vec<Digest>,
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
}

impl SpendInput {
    /// Splits a 64-bit global note position (`> u32::MAX` supported cleanly for Era 1+) into
    /// `(era, SpendInput)`, returning `None` if `global_position` exceeds [`MAX_NOTE_ERA`].
    pub fn from_global_position(
        note: Note,
        global_position: u64,
        path: Vec<Digest>,
        ask: [Fp; 4],
        nk: [Fp; 4],
    ) -> Option<(u32, Self)> {
        let (era, position) = crate::pool::split_global_position(global_position)?;
        Some((
            era,
            Self {
                note,
                position,
                path,
                ask,
                nk,
            },
        ))
    }

    /// Reconstructs the 64-bit global note position `(era << 32) | position`.
    #[inline]
    pub const fn global_position(&self, era: u32) -> u64 {
        crate::pool::global_position(era, self.position)
    }
}

/// Input note carrying its full 64-bit `global_position` (`u64`, zero `u32` Era-1 ceiling).
/// Secret fields (`ask`, `nk`) are redacted in `Debug` output and zeroized on `Drop`.
#[derive(Clone)]
pub struct GlobalSpendInput {
    pub note: Note,
    pub global_position: u64,
    pub path: Vec<Digest>,
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
}

impl GlobalSpendInput {
    #[inline]
    pub const fn era(&self) -> Option<u32> {
        match crate::pool::split_global_position(self.global_position) {
            Some((era, _)) => Some(era),
            None => None,
        }
    }

    #[inline]
    pub const fn local_position(&self) -> u32 {
        (self.global_position & 0xffff_ffff) as u32
    }

    pub fn to_era_input(&self) -> Option<(u32, SpendInput)> {
        SpendInput::from_global_position(
            self.note.clone(),
            self.global_position,
            self.path.clone(),
            self.ask,
            self.nk,
        )
    }
}

impl core::fmt::Debug for GlobalSpendInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GlobalSpendInput")
            .field("note", &self.note)
            .field("global_position", &self.global_position)
            .field("path_len", &self.path.len())
            .field("ask", &"[REDACTED]")
            .field("nk", &"[REDACTED]")
            .finish()
    }
}

impl Drop for GlobalSpendInput {
    fn drop(&mut self) {
        crate::pool::zeroize_fp4(&mut self.ask);
        crate::pool::zeroize_fp4(&mut self.nk);
    }
}

impl core::fmt::Debug for SpendInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpendInput")
            .field("note", &self.note)
            .field("position", &self.position)
            .field("path_len", &self.path.len())
            .field("ask", &"[REDACTED]")
            .field("nk", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SpendInput {
    fn drop(&mut self) {
        crate::pool::zeroize_fp4(&mut self.ask);
        crate::pool::zeroize_fp4(&mut self.nk);
    }
}

/// Builds the statement and trace for a spend, checking the witness along the way.
pub fn spend_trace(
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
    spend_trace_in_era(0, root, inputs, outputs, binding)
}

/// [`spend_trace`] for native `XCR` inputs in note-tree era `era` (`root` is a root of that era).
pub fn spend_trace_in_era(
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
    spend_trace_in_era_for_asset(era, Hash32(NATIVE_ASSET_ID), root, inputs, outputs, binding)
}

/// Builds the statement and trace for a single-asset PQ-MASP spend in note-tree era `era` for
/// `asset_id` (`Hash32::ZERO` = native `XCR`). Every input and output note must carry `asset_id`
/// and the standard script root.
pub fn spend_trace_in_era_for_asset(
    era: u32,
    asset_id: Hash32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
    let bad = StarkError::InvalidTrace;
    if outputs.iter().any(|o| o.script_root != DEFAULT_SCRIPT_ROOT)
        || inputs
            .iter()
            .any(|i| i.note.script_root != DEFAULT_SCRIPT_ROOT)
    {
        return Err(bad(
            "custom script_root requires Phase-2 scripted spend AIR",
        ));
    }
    if outputs.iter().any(|o| o.asset_id != asset_id.0)
        || inputs.iter().any(|i| i.note.asset_id != asset_id.0)
    {
        return Err(bad(
            "input/output asset_id must match spend statement asset_id",
        ));
    }
    if outputs.iter().any(|o| o.value > MAX_NOTE_VALUE)
        || inputs.iter().any(|i| i.note.value > MAX_NOTE_VALUE)
    {
        return Err(bad("note value too large"));
    }
    let mut nullifiers = Vec::new();
    for inp in inputs {
        let base_owner = owner_of(
            &spend_auth_key(&inp.ask),
            &nullifier_key_commitment(&inp.nk),
        );
        let expected_owner = diversify_owner(&base_owner, &inp.note.diversifier);
        if expected_owner != inp.note.owner || inp.path.len() != TREE_DEPTH {
            return Err(bad("input keys don't own the note"));
        }
        if era > MAX_NOTE_ERA {
            return Err(bad("note era out of range"));
        }
        nullifiers.push(nullifier_in_era(
            &inp.note.commitment(),
            &inp.nk,
            era,
            inp.position,
        ));
    }
    let sum = |v: &mut dyn Iterator<Item = u64>| v.map(i128::from).sum::<i128>();
    let balance =
        sum(&mut inputs.iter().map(|i| i.note.value)) - sum(&mut outputs.iter().map(|o| o.value));
    let statement = SpendStatement {
        root,
        era,
        asset_id,
        nullifiers,
        commitments: outputs.iter().map(Note::commitment).collect(),
        value_balance: i64::try_from(balance).map_err(|_| bad("balance out of range"))?,
        binding,
    };
    let air = SpendAir::new(statement).ok_or(bad("unsupported shape or repeated nullifier"))?;
    build_trace(air, inputs, outputs, &mut |_, _, _| {})
}

/// The trace for `air` from a witness, without checking it (the circuit does that).
/// `tamper` sees each permutation's input state and registers before they are written
/// (a no-op for honest proofs; soundness tests use it to play a cheating prover).
type Tamper<'a> = dyn FnMut(Kind, &mut [Fp; STATE_WIDTH], &mut Registers) + 'a;

/// The registers a permutation starts with (tamperable in soundness tests).
struct Registers {
    nk: [Fp; 4],
    cmr: [Fp; 4],
    pos: Fp,
    acc: Fp,
}

fn build_trace(
    air: SpendAir,
    inputs: &[SpendInput],
    outputs: &[Note],
    tamper: &mut Tamper<'_>,
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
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
            Kind::Dummy => {}
            Kind::Out(o) => {
                let n = &outputs[o];
                set(
                    &n.owner,
                    &[Fp::new(n.value), n.r[0], n.r[1], n.r[2]],
                    0,
                    Fp::new(CM_DOMAIN),
                    false,
                );
                acc -= Fp::new(n.value);
            }
            Kind::AssetBindIn(_) | Kind::AssetBindOut(_) => {
                let ad = air.asset_digest.ok_or(StarkError::InvalidTrace(
                    "missing asset_digest for non-native asset",
                ))?;
                set(&digest, &ad, 0, Fp::new(ASSET_CM_DOMAIN), false);
            }
            Kind::Ak(i) => {
                nk = inputs[i].nk;
                pos = Fp::ZERO;
                set(&inputs[i].ask, &[Fp::ZERO; 4], 4, Fp::new(AK_DOMAIN), true);
            }
            Kind::Nkc(_) => set(&nk, &[Fp::ZERO; 4], 4, Fp::new(NKC_DOMAIN), true),
            Kind::Owner(_) => set(&cmr, &digest, 0, Fp::new(OWNER_DOMAIN), false),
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
        let mut regs = Registers { nk, cmr, pos, acc };
        tamper(*kind, &mut s, &mut regs);
        (nk, cmr, pos, acc) = (regs.nk, regs.cmr, regs.pos, regs.acc);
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
        let load_cmr = if air.has_asset() {
            matches!(kind, Kind::Ak(_) | Kind::Owner(_) | Kind::AssetBindIn(_))
        } else {
            matches!(kind, Kind::Ak(_) | Kind::Owner(_) | Kind::Cm(_))
        };
        if load_cmr {
            cmr = rpo::digest_of(&s);
        }
        let rc_val = match *kind {
            Kind::Out(o) => Some(outputs[o].value),
            Kind::Cm(i) => Some(inputs[i].note.value),
            _ => None,
        };
        if let Some(v) = rc_val {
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

/// Proves a spend. `seed` must be fresh secret randomness.
pub fn prove_spend(
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof), StarkError> {
    prove_spend_in_era(0, root, inputs, outputs, binding, seed)
}

/// [`prove_spend`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn prove_spend_in_era(
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof), StarkError> {
    let (air, trace) = spend_trace_in_era(era, root, inputs, outputs, binding)?;
    let trace = crate::pool::ZeroizeMatrix(trace);
    let proof = xcr_stark::prove(&air, &trace, &StarkParams::DEFAULT, seed)?;
    Ok((air.statement, proof))
}

/// [`prove_spend_in_era`] for an arbitrary L1 `asset_id` (`Hash32::ZERO` = native `XCR`).
pub fn prove_spend_asset_in_era(
    era: u32,
    asset_id: Hash32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof), StarkError> {
    let (air, trace) = spend_trace_in_era_for_asset(era, asset_id, root, inputs, outputs, binding)?;
    let trace = crate::pool::ZeroizeMatrix(trace);
    let proof = xcr_stark::prove(&air, &trace, &StarkParams::DEFAULT, seed)?;
    Ok((air.statement, proof))
}

/// Proves a spend using suite `0x02` (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`) and
/// [`StarkParams::PQ_128`] (128-bit quantum BHT collision resistance).
pub fn prove_spend_pq128(
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof384), StarkError> {
    prove_spend_pq128_in_era(0, root, inputs, outputs, binding, seed)
}

/// [`prove_spend_pq128`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn prove_spend_pq128_in_era(
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof384), StarkError> {
    prove_spend_pq128_asset_in_era(
        era,
        Hash32(NATIVE_ASSET_ID),
        root,
        inputs,
        outputs,
        binding,
        seed,
    )
}

/// Proves a PQ-MASP spend for arbitrary L1 `asset_id` using suite `0x02`
/// (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`, [`StarkParams::PQ_128`]).
pub fn prove_spend_pq128_asset(
    asset_id: Hash32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof384), StarkError> {
    prove_spend_pq128_asset_in_era(0, asset_id, root, inputs, outputs, binding, seed)
}

/// [`prove_spend_pq128_asset`] for inputs in note-tree era `era`.
pub fn prove_spend_pq128_asset_in_era(
    era: u32,
    asset_id: Hash32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof384), StarkError> {
    let (air, trace) = spend_trace_in_era_for_asset(era, asset_id, root, inputs, outputs, binding)?;
    let trace = crate::pool::ZeroizeMatrix(trace);
    let proof = xcr_stark::prove_384(&air, &trace, &StarkParams::PQ_128, seed)?;
    Ok((air.statement, proof))
}

/// Builds the statement and trace for inputs addressed by full 64-bit `global_position`
/// (`> u32::MAX` supported cleanly for Era 1+; all inputs in one spend must share the same era).
pub fn spend_trace_global(
    root: Digest,
    asset_id: Hash32,
    inputs: &[GlobalSpendInput],
    outputs: &[Note],
    binding: [u8; 32],
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
    let mut era: Option<u32> = None;
    let mut local_inputs = Vec::with_capacity(inputs.len());
    for inp in inputs {
        let (e, si) = inp.to_era_input().ok_or(StarkError::InvalidTrace(
            "global_position exceeds MAX_NOTE_ERA",
        ))?;
        if let Some(prev_era) = era {
            if prev_era != e {
                return Err(StarkError::InvalidTrace(
                    "all inputs in a single spend must belong to the same era",
                ));
            }
        } else {
            era = Some(e);
        }
        local_inputs.push(si);
    }
    spend_trace_in_era_for_asset(
        era.unwrap_or(0),
        asset_id,
        root,
        &local_inputs,
        outputs,
        binding,
    )
}

/// Proves a suite-`0x01` spend for inputs addressed by 64-bit `global_position` (`u64`, supports
/// Era 1+ note positions `> u32::MAX` natively).
pub fn prove_spend_global(
    root: Digest,
    asset_id: Hash32,
    inputs: &[GlobalSpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof), StarkError> {
    let (air, trace) = spend_trace_global(root, asset_id, inputs, outputs, binding)?;
    let trace = crate::pool::ZeroizeMatrix(trace);
    let proof = xcr_stark::prove(&air, &trace, &StarkParams::DEFAULT, seed)?;
    Ok((air.statement, proof))
}

/// Proves a suite-`0x02` (`PQ_128`, SHA3-384) spend for inputs addressed by 64-bit
/// `global_position` (`u64`, supports Era 1+ note positions `> u32::MAX` natively).
pub fn prove_spend_pq128_global(
    root: Digest,
    asset_id: Hash32,
    inputs: &[GlobalSpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof384), StarkError> {
    let (air, trace) = spend_trace_global(root, asset_id, inputs, outputs, binding)?;
    let trace = crate::pool::ZeroizeMatrix(trace);
    let proof = xcr_stark::prove_384(&air, &trace, &StarkParams::PQ_128, seed)?;
    Ok((air.statement, proof))
}

/// Proves a spend into a versioned [`ProofEnvelope`] for `suite_id` (`0x01` with
/// [`StarkParams::DEFAULT`] or `0x02` with [`StarkParams::PQ_128`]).
pub fn prove_spend_envelope_in_era(
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
    suite_id: u8,
) -> Result<(SpendStatement, ProofEnvelope), StarkError> {
    match suite_id {
        PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
            let (st, proof) = prove_spend_in_era(era, root, inputs, outputs, binding, seed)?;
            Ok((st, ProofEnvelope::from_stark_proof(&proof)))
        }
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            let (st, proof) = prove_spend_pq128_in_era(era, root, inputs, outputs, binding, seed)?;
            Ok((st, ProofEnvelope::from_stark_proof_384(&proof)))
        }
        _ => Err(StarkError::InvalidParams("unsupported spend proof suite")),
    }
}

#[cfg(test)]
mod cheating {
    use super::*;
    use crate::pool::{NoteTree, SpendingKey, nullifier};

    fn note(owner: Digest, value: u64, tag: u64) -> Note {
        Note {
            owner,
            value,
            r: [Fp::new(tag), Fp::new(tag + 1), Fp::new(tag + 2)],
            memo: Vec::new(),
            asset_id: crate::pool::NATIVE_ASSET_ID,
            script_root: crate::pool::DEFAULT_SCRIPT_ROOT,
            diversifier: [0u8; DIVERSIFIER_BYTES],
        }
    }

    struct World {
        tree: NoteTree,
        alice: SpendingKey,
        input: SpendInput,
    }

    fn world() -> World {
        let alice = SpendingKey::from_seed(&[0xA1; 32]);
        let mut tree = NoteTree::new();
        tree.append([Fp::new(77); 4]).unwrap();
        let n = note(alice.owner(), 100, 10);
        let position = tree.append(n.commitment()).unwrap() as u32;
        tree.append([Fp::new(78); 4]).unwrap();
        let input = SpendInput {
            note: n,
            position,
            path: tree.path(u64::from(position)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
        };
        World { tree, alice, input }
    }

    fn try_prove(
        statement: SpendStatement,
        inputs: &[SpendInput],
        outputs: &[Note],
    ) -> Result<StarkProof, StarkError> {
        let air = SpendAir::new(statement).expect("well-formed statement");
        let (air, trace) = build_trace(air, inputs, outputs, &mut |_, _, _| {})?;
        xcr_stark::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32])
    }

    fn try_tampered(
        statement: SpendStatement,
        inputs: &[SpendInput],
        outputs: &[Note],
        tamper: &mut Tamper<'_>,
    ) -> Result<StarkProof, StarkError> {
        let air = SpendAir::new(statement).expect("well-formed statement");
        let (air, trace) = build_trace(air, inputs, outputs, tamper)?;
        xcr_stark::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32])
    }

    fn honest_statement(w: &World, outputs: &[Note], value_balance: i64) -> SpendStatement {
        SpendStatement {
            root: w.tree.root(),
            era: 0,
            asset_id: Hash32::ZERO,
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position,
            )],
            commitments: outputs.iter().map(Note::commitment).collect(),
            value_balance,
            binding: [0; 32],
        }
    }

    #[test]
    fn the_honest_baseline_proves() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = honest_statement(&w, &outs, 10);
        let proof = try_prove(st.clone(), std::slice::from_ref(&w.input), &outs).unwrap();
        assert_eq!(verify_spend(&st, &proof), Ok(()));
    }

    #[test]
    fn creating_value_is_impossible() {
        let w = world();
        // 100 in, 150 out, claiming a zero balance.
        let outs = [note(w.alice.owner(), 150, 50)];
        let st = honest_statement(&w, &outs, 0);
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }

    #[test]
    fn faking_the_running_balance_is_refused() {
        // 100 in, 150 out, claiming zero: the cheater resets the accumulator before the end.
        // Stopped by the ACC constraint.
        let w = world();
        let outs = [note(w.alice.owner(), 150, 50)];
        let st = honest_statement(&w, &outs, 0);
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Nf(0) {
                    regs.acc = Fp::ZERO;
                }
            },
        ));
    }

    #[test]
    fn an_out_of_range_output_is_impossible() {
        let w = world();
        // Wrapping around the field: an output worth 2^60 + 100 "balanced" against 100 in
        // and a huge deposit claim would mint value if values weren't range checked.
        for value in [1u64 << VALUE_BITS, u64::MAX >> 1] {
            let outs = [note(w.alice.owner(), value, 50)];
            let balance = 100 - i128::from(value);
            let st = SpendStatement {
                value_balance: balance.clamp(-(4 * MAX_NOTE_VALUE as i128), 0) as i64,
                ..honest_statement(&w, &outs, 0)
            };
            assert_eq!(
                try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }
    }

    /// Regression test for STARK-M03: even if an out-of-range input note (`value >= 2^60`,
    /// e.g. `2^60` or `P - 100`) were somehow inserted into a `NoteTree` bypassing output checks,
    /// `SpendAir` and `LegacySweepAir` enforce an in-circuit 60-bit range decomposition on every
    /// input note value (`Kind::Cm`), blocking modular wraparound minting.
    #[test]
    fn an_out_of_range_input_is_impossible_in_spend_and_legacy_sweep() {
        use crate::pool_air::legacy_sweep::{
            LegacySweepAir, LegacySweepInput, LegacySweepStatement, prove_legacy_sweep,
        };
        use xcr_stark::field::P;

        let alice = SpendingKey::from_seed(&[0xAA; 32]);
        for bad_val in [1u64 << VALUE_BITS, P - 100] {
            let bad_note = note(alice.owner(), bad_val, 77);
            let mut tree = NoteTree::new();
            let pos = tree.append(bad_note.commitment()).unwrap() as u32;
            let input = SpendInput {
                note: bad_note.clone(),
                position: pos,
                path: tree.path(u64::from(pos)).unwrap(),
                ask: alice.ask,
                nk: alice.nk,
            };
            let out_val = if bad_val == P - 100 { 100 } else { 0 };
            let outs = [note(alice.owner(), out_val, 88)];

            // 1. Honest prover refuses input `> MAX_NOTE_VALUE`:
            assert!(
                prove_spend(
                    tree.root(),
                    std::slice::from_ref(&input),
                    &outs,
                    [0; 32],
                    [1; 32],
                )
                .is_err()
            );

            // 2. Cheating prover calling raw `SpendAir` + `build_trace` directly fails AIR constraints!
            // Choose `value_balance` so the modular balance equation holds (`bad_val - out_val == vb mod P`):
            let vb = if bad_val == P - 100 { -200i64 } else { 0i64 };
            let st = SpendStatement {
                root: tree.root(),
                era: 0,
                asset_id: Hash32::ZERO,
                nullifiers: vec![nullifier(&bad_note.commitment(), &alice.nk, pos)],
                commitments: vec![outs[0].commitment()],
                value_balance: vb,
                binding: [0; 32],
            };
            assert_eq!(
                try_prove(st, std::slice::from_ref(&input), &outs).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );

            // 3. LegacySweep prover also rejects out-of-range input value:
            let sweep_key = alice.legacy_sweep_key();
            let sweep_in = LegacySweepInput {
                note: bad_note.clone(),
                position: pos,
                path: tree.path(u64::from(pos)).unwrap(),
                ak: sweep_key.ak,
                nk: sweep_key.fvk.nk,
                lsk: sweep_key.lsk,
            };
            let zero_out = note(alice.owner(), 0, 99);
            assert!(
                prove_legacy_sweep(tree.root(), &[sweep_in], &zero_out, [0; 32], [2; 32]).is_err()
            );
            // Sanity check LegacySweepAir statement creation for valid shape:
            assert!(
                LegacySweepAir::new(LegacySweepStatement {
                    root: tree.root(),
                    era: 0,
                    owner: alice.owner(),
                    lk: sweep_key.lk(),
                    nullifiers: vec![nullifier(&bad_note.commitment(), &alice.nk, pos)],
                    commitments: vec![zero_out.commitment()],
                    value_balance: 1,
                    binding: [0; 32],
                })
                .is_some()
            );
        }
    }

    #[test]
    fn someone_elses_note_cannot_be_spent() {
        let w = world();
        let mallory = SpendingKey::from_seed(&[0xBB; 32]);
        let outs = [note(mallory.owner(), 90, 50)];
        // Mallory knows the note's contents and position (say, from a viewing key) but not
        // Alice's spend secret.
        for (ask, nk) in [
            (mallory.ask, w.alice.nk),
            (w.alice.ask, mallory.nk),
            (mallory.ask, mallory.nk),
        ] {
            let mut input = w.input.clone();
            input.ask = ask;
            input.nk = nk;
            let st = SpendStatement {
                nullifiers: vec![nullifier(&w.input.note.commitment(), &nk, w.input.position)],
                ..honest_statement(&w, &outs, 10)
            };
            assert_eq!(
                try_prove(st, &[input], &outs).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }
    }

    #[test]
    fn a_note_outside_the_tree_or_a_wrong_nullifier_is_impossible() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        // A note that was never added to the tree.
        let fake = note(w.alice.owner(), 1_000_000, 99);
        let mut input = w.input.clone();
        input.note = fake.clone();
        let st = SpendStatement {
            nullifiers: vec![nullifier(&fake.commitment(), &w.alice.nk, w.input.position)],
            ..honest_statement(&w, &outs, 1_000_000 - 90)
        };
        assert_eq!(
            try_prove(st, &[input], &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
        // The real note with a nullifier for another position (a second spend of the same note).
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position + 1,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
        // A forged path position (claiming another leaf's place) breaks the root.
        let mut input = w.input.clone();
        input.position = w.input.position + 1;
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position + 1,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        assert_eq!(
            try_prove(st, &[input], &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }

    #[test]
    fn an_output_commitment_must_match_its_contents() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let mut st = honest_statement(&w, &outs, 10);
        st.commitments[0][0] += Fp::ONE;
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }
    // Each test below is a real attack aimed at one constraint: it builds a trace that is
    // consistent everywhere except that constraint, so removing the constraint lets it prove.

    fn refused(r: Result<StarkProof, StarkError>) {
        assert_eq!(r.unwrap_err(), StarkError::ConstraintsNotSatisfied);
    }

    #[test]
    fn double_spend_with_a_second_nullifier_key_is_refused() {
        // Alice spends her note again under a made-up nk, wiring her real H(nk) into the owner
        // so the commitment and root still match. Stopped by the owner wiring.
        let w = world();
        let fake_nk = [Fp::new(5); 4];
        let real_nkc = nullifier_key_commitment(&w.alice.nk);
        let mut input = w.input.clone();
        input.nk = fake_nk;
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &fake_nk,
                w.input.position,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(st, &[input], &outs, &mut |k, s, _| {
            if k == Kind::Owner(0) {
                s[4..8].copy_from_slice(&real_nkc);
            }
        }));
    }

    #[test]
    fn an_arbitrary_nullifier_is_refused() {
        // Stopped by the nullifier wiring (right half must be NK).
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let junk = [Fp::new(9); 4];
        let st = SpendStatement {
            nullifiers: vec![rpo::merge_in_domain(
                &w.input.note.commitment(),
                &junk,
                Fp::new(NF_DOMAIN + u64::from(w.input.position)),
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, s, _| {
                if k == Kind::Nf(0) {
                    s[4..8].copy_from_slice(&junk);
                }
            },
        ));
    }

    #[test]
    fn switching_nullifier_key_mid_spend_is_refused() {
        // nk is right for the owner check, then swapped before the nullifier. Stopped by the
        // NK register hold.
        let w = world();
        let fake = [Fp::new(6); 4];
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &fake,
                w.input.position,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Cm(0) {
                    regs.nk = fake;
                }
            },
        ));
    }

    #[test]
    fn switching_the_commitment_before_the_nullifier_is_refused() {
        // Stopped by the CMR register hold.
        let w = world();
        let other = [Fp::new(4); 4];
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(&other, &w.alice.nk, w.input.position)],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Path(0, 1) {
                    regs.cmr = other;
                }
            },
        ));
    }

    #[test]
    fn a_fake_position_in_the_nullifier_is_refused() {
        // Stopped by the POS register (only path bits may change it).
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let fake_pos = w.input.position + (1 << 20);
        let st = SpendStatement {
            nullifiers: vec![nullifier(&w.input.note.commitment(), &w.alice.nk, fake_pos)],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Path(0, 5) {
                    regs.pos += Fp::new(1 << 20);
                }
            },
        ));
    }

    #[test]
    fn spending_a_fake_note_with_another_leafs_path_is_refused() {
        // A million-credit note that was never added, proven with leaf 0's real path. Stopped
        // by the path wiring (the path must start from the note's own commitment).
        let w = world();
        let fake = note(w.alice.owner(), 1_000_000, 99);
        let leaf0 = [Fp::new(77); 4];
        let mut input = w.input.clone();
        input.note = fake.clone();
        input.position = 0;
        input.path = w.tree.path(0).unwrap();
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(&fake.commitment(), &w.alice.nk, 0)],
            ..honest_statement(&w, &outs, 1_000_000 - 90)
        };
        refused(try_tampered(st, &[input], &outs, &mut |k, s, _| {
            if k == Kind::Path(0, 0) {
                s[..4].copy_from_slice(&leaf0);
            }
        }));
    }

    #[test]
    fn multi_asset_spend_binds_asset_id_and_refuses_cross_asset_forgery() {
        let alice = SpendingKey::from_seed(&[0xE1; 32]);
        let asset_a = Hash32([0xAA; 32]);
        let asset_b = Hash32([0xBB; 32]);

        let mut tree = NoteTree::new();
        let note_a = Note::new_asset(
            1_000,
            alice.owner(),
            [Fp::new(11), Fp::new(12), Fp::new(13)],
            asset_a,
            Vec::new(),
        );
        let pos_a = tree.append(note_a.commitment()).unwrap() as u32;
        let note_xcr = note(alice.owner(), 1_000, 21);
        let pos_xcr = tree.append(note_xcr.commitment()).unwrap() as u32;

        let input_a = SpendInput {
            note: note_a.clone(),
            position: pos_a,
            path: tree.path(u64::from(pos_a)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
        };
        let input_xcr = SpendInput {
            note: note_xcr.clone(),
            position: pos_xcr,
            path: tree.path(u64::from(pos_xcr)).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
        };

        // 1. Honest Asset A spend proves and verifies under PQ-128 (suite 0x02).
        let out_a = Note::new_asset(
            990,
            alice.owner(),
            [Fp::new(31), Fp::new(32), Fp::new(33)],
            asset_a,
            Vec::new(),
        );
        let (st_a, proof_a) = prove_spend_pq128_asset(
            asset_a,
            tree.root(),
            std::slice::from_ref(&input_a),
            std::slice::from_ref(&out_a),
            [0x44; 32],
            [0x55; 32],
        )
        .expect("honest multi-asset PQ-128 spend proves");
        assert_eq!(st_a.asset_id, asset_a);
        assert_eq!(st_a.value_balance, 10);
        assert_eq!(verify_spend_pq128(&st_a, &proof_a), Ok(()));

        // Relabelling the verified proof's statement to Asset B or native XCR fails verification!
        let mut st_relabel_b = st_a.clone();
        st_relabel_b.asset_id = asset_b;
        assert!(verify_spend_pq128(&st_relabel_b, &proof_a).is_err());
        let mut st_relabel_xcr = st_a;
        st_relabel_xcr.asset_id = Hash32::ZERO;
        assert!(verify_spend_pq128(&st_relabel_xcr, &proof_a).is_err());

        // 2. Cheating prover tries to burn Asset A (1000) to mint Asset B (990) by bypassing
        //    prover witness checks and directly building traces under Asset B, Asset A, and XCR.
        let out_b = Note::new_asset(
            990,
            alice.owner(),
            [Fp::new(41), Fp::new(42), Fp::new(43)],
            asset_b,
            Vec::new(),
        );
        for claimed_asset in [asset_b, asset_a, Hash32::ZERO] {
            let forged_st = SpendStatement {
                root: tree.root(),
                era: 0,
                asset_id: claimed_asset,
                nullifiers: vec![nullifier(&note_a.commitment(), &alice.nk, pos_a)],
                commitments: vec![out_b.commitment()],
                value_balance: 10,
                binding: [0x44; 32],
            };
            refused(try_prove(
                forged_st,
                std::slice::from_ref(&input_a),
                std::slice::from_ref(&out_b),
            ));
        }

        // 3. Even tampering AssetBindIn to inject Asset A's digest while proving under Asset B is
        //    stopped by the K_ASSET transition constraint!
        let forged_st = SpendStatement {
            root: tree.root(),
            era: 0,
            asset_id: asset_b,
            nullifiers: vec![nullifier(&note_a.commitment(), &alice.nk, pos_a)],
            commitments: vec![out_b.commitment()],
            value_balance: 10,
            binding: [0x44; 32],
        };
        let ad_a = asset_digest(&asset_a);
        refused(try_tampered(
            forged_st,
            std::slice::from_ref(&input_a),
            std::slice::from_ref(&out_b),
            &mut |k, s, _| {
                if k == Kind::AssetBindIn(0) {
                    s[4..8].copy_from_slice(&ad_a);
                }
            },
        ));

        // 4. Burning native XCR to mint Asset B (and burning Asset A to mint native XCR) is refused!
        let forged_xcr_to_b = SpendStatement {
            root: tree.root(),
            era: 0,
            asset_id: asset_b,
            nullifiers: vec![nullifier(&note_xcr.commitment(), &alice.nk, pos_xcr)],
            commitments: vec![out_b.commitment()],
            value_balance: 10,
            binding: [0x44; 32],
        };
        refused(try_prove(
            forged_xcr_to_b,
            std::slice::from_ref(&input_xcr),
            std::slice::from_ref(&out_b),
        ));

        let out_xcr = note(alice.owner(), 990, 51);
        let forged_a_to_xcr = SpendStatement {
            root: tree.root(),
            era: 0,
            asset_id: Hash32::ZERO,
            nullifiers: vec![nullifier(&note_a.commitment(), &alice.nk, pos_a)],
            commitments: vec![out_xcr.commitment()],
            value_balance: 10,
            binding: [0x44; 32],
        };
        refused(try_prove(
            forged_a_to_xcr,
            std::slice::from_ref(&input_a),
            std::slice::from_ref(&out_xcr),
        ));
    }
}
