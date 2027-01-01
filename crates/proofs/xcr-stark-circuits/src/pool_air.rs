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

//! **The shielded pool's spend circuit** (`docs/QUANTUM_READINESS.md` §6.7, stage 4).
//!
//! One STARK proves, for up to two input notes and two output notes, in zero knowledge:
//!
//! 1. **Authority:** the spender knows `ask` and `nk` with `owner = H(H(ask), H(nk))`, the
//!    owner of each input note.
//! 2. **Membership:** each input commitment `cm = H(owner, v, r)` is a leaf of the note tree
//!    with the public `root`, at a secret position.
//! 3. **Nullifiers:** each public nullifier is `H(cm, nk; position)` for that note.
//! 4. **Outputs:** each public output commitment is `H(owner', v', r')`, with `v' < 2^60`.
//! 5. **Balance:** `sum(inputs) - sum(outputs) = value_balance` (public: positive leaves the
//!    pool as fee or withdrawal, negative enters it as a deposit).
//!
//! The statement includes a 32-byte `binding` (the hash of the rest of the transaction), which
//! the Fiat-Shamir transcript absorbs. The proof is therefore also the spend authorization: it
//! can't be moved to another transaction without knowing `ask`, and no public key is revealed.
//!
//! **Layout.** Columns 0-11 are the RPO state, one permutation per 8 rows ([`xcr_stark::rpo_air`]).
//! Between permutations, public selector columns choose how the next permutation's input is
//! wired. The extra columns are:
//! - `NK`: the current input's nullifier key, held across its permutations.
//! - `CMR`: a register that holds `ak`, then `cm`.
//! - `POS`: the leaf position, built from the path bits.
//! - `BIT`: the Merkle direction bit for each path permutation.
//! - `ACC`: the running value balance.
//! - `RC` and `RB`: a 60-row bit decomposition (range check) after each output.
//!
//! The permutation schedule per input is `H(ask)`, `H(nk)`, owner, commitment, 32 path steps
//! and the nullifier. Each output is one commitment.

pub(super) use crate::pool::{
    ASSET_CM_DOMAIN, CM_DOMAIN, DEFAULT_SCRIPT_ROOT, DIVERSIFIER_BYTES, DIVERSIFY_OWNER_RPO_DOMAIN,
    MAX_NOTE_ERA, MAX_NOTE_VALUE, NATIVE_ASSET_ID, NKC_DOMAIN, Note, OWNER_DOMAIN, TREE_DEPTH,
    VALUE_BITS, asset_digest, digest_bytes, diversifier_to_fps, diversify_owner, nullifier_in_era,
    nullifier_key_commitment, owner_of,
};
use crate::pool::{NF_DOMAIN, global_position, nullifier_domain};
use alloc::vec;
use alloc::vec::Vec;
pub(super) use xcr_primitives::Hash32;
pub(super) use xcr_stark::air::{Air, BoundaryConstraint};
pub(super) use xcr_stark::field::{FieldElement, Fp};
pub(super) use xcr_stark::rpo::{self, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
pub(super) use xcr_stark::rpo_air::{CYCLE, round_constraints, round_periodic_columns};
pub(super) use xcr_stark::{
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope,
    StarkError, StarkParams, StarkProof, StarkProof384, VerifyError,
};

pub(super) const NK: usize = 12;
pub(super) const CMR: usize = 16;
pub(super) const POS: usize = 20;
pub(super) const BIT: usize = 21;
pub(super) const ACC: usize = 22;
pub(super) const RC: usize = 23;
pub(super) const RB: usize = 24;
pub(super) const WIDTH: usize = 25;

/// Selector columns (after the 25 round columns), each a full-schedule periodic column.
pub(super) const K_AK: usize = 25;
pub(super) const K_NKC: usize = 26;
pub(super) const K_OWNER: usize = 27;
pub(super) const K_CM: usize = 28;
pub(super) const K_PATH: usize = 29;
pub(super) const LVL: usize = 30;
pub(super) const K_NF: usize = 31;
pub(super) const K_OUT: usize = 32;
pub(super) const LOAD_CMR: usize = 33;
pub(super) const RC_WIN: usize = 34;
pub(super) const RC_END: usize = 35;
/// Selector column activating the in-circuit RPO diversifier permutation (`Kind::Diversify`)
/// immediately between `Owner` and `Cm`, enabling zero-knowledge spending of diversified addresses
/// without leaking whether `diversifier == 0` or `diversifier != 0`.
pub(super) const K_DIV: usize = 36;
/// Optional 13th selector column present only when `SpendStatement::asset_id != Hash32::ZERO`
/// (PQ-MASP multi-asset note commitment binding).
pub(super) const K_ASSET: usize = 37;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Dummy,
    Out(usize),
    AssetBindOut(usize),
    Ak(usize),
    Nkc(usize),
    Owner(usize),
    Diversify(usize),
    Cm(usize),
    AssetBindIn(usize),
    Path(usize, usize),
    Nf(usize),
}

pub(super) fn schedule(inputs: usize, outputs: usize) -> Vec<Kind> {
    schedule_with_asset(inputs, outputs, false)
}

pub(super) fn schedule_with_asset(inputs: usize, outputs: usize, has_asset: bool) -> Vec<Kind> {
    let mut s = vec![Kind::Dummy];
    // Track the cycle index of the most recent range-checked value (`Kind::Out` or `Kind::Cm`)
    // so no two 60-bit range-check windows ever overlap (`STARK-M03`).
    let mut last_rc: Option<usize> = None;
    for i in 0..inputs.max(outputs) {
        if i < outputs {
            while last_rc.is_some_and(|prev| CYCLE * (s.len() - prev) <= VALUE_BITS + 1) {
                s.push(Kind::Dummy);
            }
            last_rc = Some(s.len());
            s.push(Kind::Out(i));
            if has_asset {
                s.push(Kind::AssetBindOut(i));
            }
        }
        if i < inputs {
            // `Kind::Cm(i)` sits 4 cycles after `Kind::Ak(i)` (`Ak, Nkc, Owner, Diversify, Cm`),
            // so ensure `Cm(i)` starts strictly past the previous range-check window.
            while last_rc.is_some_and(|prev| CYCLE * (s.len() + 4 - prev) <= VALUE_BITS + 1) {
                s.push(Kind::Dummy);
            }
            s.extend([
                Kind::Ak(i),
                Kind::Nkc(i),
                Kind::Owner(i),
                Kind::Diversify(i),
            ]);
            last_rc = Some(s.len());
            s.push(Kind::Cm(i));
            if has_asset {
                s.push(Kind::AssetBindIn(i));
            }
            s.extend((0..TREE_DEPTH).map(|l| Kind::Path(i, l)));
            s.push(Kind::Nf(i));
        }
    }
    // Every range check needs VALUE_BITS + 2 rows after its `Out` / `Cm` starts.
    while last_rc.is_some_and(|prev| CYCLE * s.len() < CYCLE * prev + VALUE_BITS + 2) {
        s.push(Kind::Dummy);
    }
    s
}

pub(super) fn konst<E: FieldElement>(v: u64) -> E {
    E::from(Fp::new(v))
}

/// The nullifier domain of index 0 in note-tree era `era`: `NF_DOMAIN + era * 2^32`. The `POS`
/// register adds the in-era index from the path bits. `NF_DOMAIN` itself in era 0.
pub(super) fn nf_base(era: u32) -> Fp {
    nullifier_domain(global_position(era.min(MAX_NOTE_ERA), 0)).unwrap_or(Fp::new(NF_DOMAIN))
}

/// Appends the era to a statement's public inputs, only when it is not 0: era-0 public inputs
/// (and so era-0 proofs) are byte-identical to those from before eras existed. The encoding stays
/// injective because every statement's other inputs have a length fixed by its leading counts.
pub(super) fn push_era(v: &mut Vec<u8>, era: u32) {
    if era != 0 {
        v.extend_from_slice(&era.to_le_bytes());
    }
}

/// Appends `(era, asset_id)` to a statement's public inputs injectively while preserving
/// byte-identical native XCR (`asset_id == Hash32::ZERO`) public inputs:
/// - `asset_id == ZERO && era == 0`: 0 trailing bytes
/// - `asset_id == ZERO && era != 0`: 4 trailing bytes (`era`)
/// - `asset_id != ZERO`: 36 trailing bytes (`era || asset_id`)
pub(super) fn push_era_and_asset(v: &mut Vec<u8>, era: u32, asset_id: &Hash32) {
    if asset_id.0 == NATIVE_ASSET_ID {
        push_era(v, era);
    } else {
        v.extend_from_slice(&era.to_le_bytes());
        v.extend_from_slice(asset_id.as_bytes());
    }
}

mod era_migration;
mod legacy_sweep;
mod spend;

pub use era_migration::{
    ERA_MIGRATION_REVIVAL_AIR_ID, ERA_MIGRATION_REVIVAL_BINDING_DOMAIN,
    ERA_MIGRATION_REVIVAL_STATEMENT_BYTES, EraMigrationAuth, EraMigrationLegacyRevivalWitness,
    EraMigrationRevivalAir, EraMigrationRevivalProof, EraMigrationRevivalStatement,
    EraMigrationRevivalWitness, MAX_REVIVAL_GAP_DEPTH, NullifierGapWitness,
    REVIVAL_GAP_LEAF_DOMAIN, REVIVAL_NF_DOMAIN, RetiredEraNullifierSet, compute_revival_nullifier,
    era_migration_revival_binding, prove_era_migration_revival,
    prove_era_migration_revival_legacy_sweep, prove_era_migration_revival_legacy_sweep_pq128,
    prove_era_migration_revival_legacy_sweep_with_suite, prove_era_migration_revival_pq128,
    prove_era_migration_revival_with_suite, revival_gap_leaf, revival_nullifier_key,
    verify_era_migration_revival, verify_era_migration_revival_legacy_sweep,
    verify_era_migration_revival_legacy_sweep_pq128, verify_era_migration_revival_pq128,
};
pub use legacy_sweep::{
    LegacySweepAir, LegacySweepInput, LegacySweepStatement, prove_legacy_sweep,
    prove_legacy_sweep_in_era, prove_legacy_sweep_pq128, prove_legacy_sweep_pq128_in_era,
    verify_legacy_sweep, verify_legacy_sweep_envelope, verify_legacy_sweep_pq128,
};
pub use spend::{
    GlobalSpendInput, SpendAir, SpendInput, SpendStatement, prove_spend, prove_spend_asset_in_era,
    prove_spend_envelope_in_era, prove_spend_global, prove_spend_in_era, prove_spend_pq128,
    prove_spend_pq128_asset, prove_spend_pq128_asset_in_era, prove_spend_pq128_global,
    prove_spend_pq128_in_era, spend_trace, spend_trace_global, spend_trace_in_era,
    spend_trace_in_era_for_asset, verify_spend, verify_spend_envelope, verify_spend_pq128,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// XCR-21: every shape of spend and legacy-sweep proof the pool accepts has at least 100
    /// bits of *proven* soundness under the consensus parameters.
    #[cfg(feature = "release-suite")]
    #[test]
    fn every_pool_statement_shape_has_100_proven_bits() {
        let d = |t: u64| [Fp::new(t), Fp::ZERO, Fp::ZERO, Fp::ZERO];
        for (i, o) in [(0, 1), (0, 2), (1, 1), (1, 2), (2, 1), (2, 2)] {
            let air = SpendAir::new(SpendStatement {
                root: d(1),
                era: 0,
                asset_id: Hash32::ZERO,
                nullifiers: (0..i).map(|k| d(10 + k as u64)).collect(),
                commitments: (0..o).map(|k| d(20 + k as u64)).collect(),
                value_balance: 0,
                binding: [0; 32],
            })
            .unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "spend {i}x{o}: {r:?}");
        }
        for i in 1..=2 {
            let air = LegacySweepAir::new(LegacySweepStatement {
                root: d(1),
                era: 0,
                owner: d(2),
                lk: d(3),
                nullifiers: (0..i).map(|k| d(10 + k as u64)).collect(),
                commitments: vec![d(20)],
                value_balance: 1,
                binding: [0; 32],
            })
            .unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "legacy sweep {i}: {r:?}");
        }
    }

    #[cfg(feature = "release-suite")]
    #[test]
    fn every_pool_statement_shape_under_pq128_sha3_384_breaks_sha256_bht_cap() {
        let d = |t: u64| [Fp::new(t), Fp::ZERO, Fp::ZERO, Fp::ZERO];
        for asset_id in [Hash32::ZERO, Hash32([0xA5; 32])] {
            for (i, o) in [(0, 1), (0, 2), (1, 1), (1, 2), (2, 1), (2, 2)] {
                let air = SpendAir::new(SpendStatement {
                    root: d(1),
                    era: 0,
                    asset_id,
                    nullifiers: (0..i).map(|k| d(10 + k as u64)).collect(),
                    commitments: (0..o).map(|k| d(20 + k as u64)).collect(),
                    value_balance: 0,
                    binding: [0; 32],
                })
                .unwrap();
                let r = StarkParams::PQ_128
                    .proven_security_with_mode(&air, xcr_stark::DigestMode::Sha3_384)
                    .unwrap();
                assert!(
                    r.quantum_proven_bits > 100.0,
                    "spend pq128 {i}x{o} asset={asset_id}: {r:?}"
                );
                assert!(
                    r.proven_bits >= 120.0,
                    "spend pq128 classical {i}x{o} asset={asset_id}: {r:?}"
                );
            }
        }
        for i in 1..=2 {
            let air = LegacySweepAir::new(LegacySweepStatement {
                root: d(1),
                era: 0,
                owner: d(2),
                lk: d(3),
                nullifiers: (0..i).map(|k| d(10 + k as u64)).collect(),
                commitments: vec![d(20)],
                value_balance: 1,
                binding: [0; 32],
            })
            .unwrap();
            let r = StarkParams::PQ_128
                .proven_security_with_mode(&air, xcr_stark::DigestMode::Sha3_384)
                .unwrap();
            assert!(
                r.quantum_proven_bits > 100.0,
                "legacy sweep pq128 {i}: {r:?}"
            );
            assert!(
                r.proven_bits >= 120.0,
                "legacy sweep pq128 classical {i}: {r:?}"
            );
        }
    }

    #[test]
    fn schedules_leave_room_for_every_range_check() {
        for has_asset in [false, true] {
            for (i, o) in [(0, 1), (0, 2), (1, 1), (1, 2), (2, 1), (2, 2)] {
                let s = schedule_with_asset(i, o, has_asset);
                let rc_cycles: Vec<usize> = s
                    .iter()
                    .enumerate()
                    .filter(|(_, k)| matches!(k, Kind::Out(_) | Kind::Cm(_)))
                    .map(|(c, _)| c)
                    .collect();
                let last_rc = *rc_cycles.last().unwrap();
                assert!(CYCLE * s.len() >= CYCLE * last_rc + VALUE_BITS + 2);
                // Range windows never overlap across outputs and inputs.
                assert!(
                    rc_cycles
                        .windows(2)
                        .all(|w| CYCLE * (w[1] - w[0]) > VALUE_BITS + 1)
                );
            }
        }
    }
}
