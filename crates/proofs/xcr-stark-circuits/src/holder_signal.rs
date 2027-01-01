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

//! **Private holder signals** (`docs/UPGRADES.md` §12 item 3): a coin holder's yes or no on a
//! proposed rule change, weighted by coins they already held at the **snapshot**, proven in zero
//! knowledge.
//!
//! The snapshot set is a Merkle tree of the shielded pool's notes at the snapshot epoch, each
//! leaf naming a note at its pool position ([`crate::association_set_air::clean_leaf_in_era`]). A
//! signal proves, without revealing the note, its owner or either position, that the signer
//! knows the spending key of a note in that set, and states:
//!
//! - the note's **value**, which is the signal's weight;
//! - the **proposal** (32 bytes) and the **choice**, yes or no, both bound into the proof's
//!   transcript, so neither can be changed after proving;
//! - a **signal nullifier** `H(H(cm, nk), H(proposal))` in domains of its own. A note gives one
//!   nullifier per proposal whatever the choice, so it signals once; it is unlinkable to the
//!   note's spend nullifier and to its nullifier for any other proposal.
//!
//! The note must also have been **unspent at the snapshot**, or a holder could send coins to
//! themselves before it and signal with both the old note and the new one. The proof computes
//! the note's spend nullifier privately and shows that its first element (its *key*) lies
//! strictly inside a gap `(low, next)` of the snapshot's **spent-key gap tree**
//! ([`SpentKeyGaps`]): a Merkle tree over the sorted keys of every nullifier spent by the
//! snapshot, one leaf per gap between neighbours. Every node builds the same tree from its
//! ledger; the statement names its root. (A note whose key happens to equal a spent key's
//! cannot signal; with 64-bit keys that is negligible.)
//!
//! There is no spend nullifier in the statement: a signal never reveals which note, or which
//! later spend, it came from. Coins that entered the pool after the snapshot are not in the
//! set, so coins bought, borrowed or lent after it carry no weight.
//!
//! The proof is the clean-origin AIR ([`crate::association_set_air`]) with the spend nullifier kept
//! private, the gap check added and the value boundary-constrained to the statement, in the
//! domains below.

use crate::association_set_air::{
    CleanOriginAir, CleanOriginProof, CleanOriginStatement, CleanOriginWitness, GAP_TREE_DEPTH,
    GapWitness, MAX_CLEAN_ASSOC_DEPTH, Variant, bound_nullifier, build_trace, clean_leaf_in_era,
};
use crate::pool::{
    MAX_NOTE_ERA, MAX_NOTE_VALUE, NoteTree, digest_bytes, digest_from_bytes, diversify_owner,
    note_commitment, nullifier_in_era, nullifier_key_commitment, owner_of, root_from_path_u64,
    spend_auth_key,
};
use alloc::vec::Vec;
use xcr_crypto::domain_hash;
use xcr_stark::field::P;
use xcr_stark::rpo::{self, Digest};
use xcr_stark::{Fp, ProofEnvelope, StarkError, StarkParams, VerifyError};

/// Domain tags of the holder signal's hashes, apart from every clean-origin and pool domain.
pub const SIGNAL_CM_NK_DOMAIN: u64 = 0x5349_4731;
pub const SIGNAL_BIND_DOMAIN: u64 = 0x5349_4732;
pub const SIGNAL_NF_DOMAIN: u64 = 0x5349_4733;
pub const GAP_LEAF_DOMAIN: u64 = 0x5349_4734;

/// The spent-key gap tree always holds these keys, so no gap is wider than `2^61`: `0`, every
/// multiple of this step below the field modulus, and `p - 1`.
pub const GAP_SENTINEL_STEP: u64 = 1 << 61;

/// The leaf of the gap `(low, next)`.
pub fn gap_leaf(low: u64, next: u64) -> Digest {
    rpo::merge_in_domain(
        &[Fp::new(low), Fp::new(next), Fp::ZERO, Fp::ZERO],
        &[Fp::ZERO; 4],
        Fp::new(GAP_LEAF_DOMAIN),
    )
}

/// The key of a spend nullifier in the gap tree: its first element.
pub fn spent_key(nullifier: &Digest) -> u64 {
    nullifier[0].value()
}

/// The spent-key gap tree of a snapshot: the sorted keys of every nullifier spent by then, with
/// the sentinels, and a Merkle tree (depth [`GAP_TREE_DEPTH`] = 48, `2^48` gaps) with one leaf
/// per gap between neighbours.
pub struct SpentKeyGaps {
    keys: Vec<u64>,
    tree: NoteTree,
}

impl SpentKeyGaps {
    /// The tree for these spent keys. Keys of `p` or more (bytes that are no field element) can
    /// equal no nullifier's key and are left out.
    pub fn new(spent_keys: impl IntoIterator<Item = u64>) -> Self {
        let mut keys: Vec<u64> = spent_keys.into_iter().filter(|&k| k < P).collect();
        keys.extend((0..=(P - 1) / GAP_SENTINEL_STEP).map(|i| i * GAP_SENTINEL_STEP));
        keys.push(P - 1);
        keys.sort_unstable();
        keys.dedup();
        let mut tree = NoteTree::with_depth(GAP_TREE_DEPTH);
        for w in keys.windows(2) {
            #[allow(clippy::expect_used)]
            // INVARIANT: GAP_TREE_DEPTH (48) capacity (2^48) far exceeds any in-memory gap vector.
            tree.append(gap_leaf(w[0], w[1]))
                .expect("spent-key gap tree depth 48 capacity");
        }
        Self { keys, tree }
    }

    /// Builds the spent-key gap tree directly from canonical RPO-256 pool spend nullifiers
    /// (`Digest` = `[Fp; 4]` as emitted in `PoolTx::nullifiers`).
    ///
    /// Prefer this constructor over raw-byte constructors so non-pool SHA-256 nullifier keys
    /// (such as `LedgerState::spent_nullifiers` / `pq_nullifier_key`) can never be mixed in.
    pub fn from_pool_nullifiers<'a>(spent: impl IntoIterator<Item = &'a Digest>) -> Self {
        Self::new(spent.into_iter().map(spent_key))
    }

    /// Strictly parses raw 32-byte canonical RPO-256 pool spend nullifiers (4 little-endian
    /// Goldilocks limbs, each `< P`). Returns `None` if ANY entry is non-canonical instead of
    /// silently dropping or truncating malformed/non-pool entries.
    ///
    /// **Security requirement:** Callers MUST pass raw canonical RPO pool nullifiers (never
    /// SHA-256 `pq_nullifier_key` ledger storage keys or contract nullifiers).
    pub fn try_from_pool_nullifier_bytes<'a>(
        spent: impl IntoIterator<Item = &'a [u8; 32]>,
    ) -> Option<Self> {
        let mut keys = Vec::new();
        for raw in spent {
            let nf = digest_from_bytes(raw)?;
            keys.push(spent_key(&nf));
        }
        Some(Self::new(keys))
    }

    /// The tree for raw 32-byte canonical RPO-256 pool spend nullifiers (4 little-endian
    /// Goldilocks elements). Non-canonical 32-byte blobs are skipped.
    ///
    /// **Warning:** Do NOT pass SHA-256 `pq_nullifier_key` entries from
    /// `LedgerState::spent_nullifiers` — those are domain-hashed away from `spend_nf[0]`.
    /// Prefer [`SpentKeyGaps::from_pool_nullifiers`] or
    /// [`SpentKeyGaps::try_from_pool_nullifier_bytes`].
    pub fn from_spent_nullifiers<'a>(spent: impl IntoIterator<Item = &'a [u8; 32]>) -> Self {
        Self::new(
            spent
                .into_iter()
                .filter_map(|b| digest_from_bytes(b).map(|nf| spent_key(&nf))),
        )
    }

    /// Returns `true` if `key` is recorded as spent (or a boundary sentinel) in this gap tree.
    pub fn contains_spent_key(&self, key: u64) -> bool {
        self.keys.binary_search(&key).is_ok()
    }

    /// Returns `true` if the canonical pool spend nullifier `nf` is blocked by this gap tree.
    pub fn contains_pool_nullifier(&self, nf: &Digest) -> bool {
        self.contains_spent_key(spent_key(nf))
    }

    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// The gap strictly holding `key`, or `None` if `key` is spent (or a sentinel).
    pub(crate) fn gap_of(&self, key: u64) -> Option<GapWitness> {
        let i = match self.keys.binary_search(&key) {
            Ok(_) => return None,
            Err(i) => i.checked_sub(1)?,
        };
        let next = *self.keys.get(i + 1)?;
        let position = u64::try_from(i).ok()?;
        Some(GapWitness {
            low: self.keys[i],
            next,
            position,
            siblings: self.tree.path(position)?,
        })
    }
}

/// A holder's choice on a proposal.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HolderChoice {
    /// Refuse the change.
    No = 0,
    /// Accept the change.
    Yes = 1,
}

const _: () = assert!(core::mem::size_of::<HolderChoice>() == 1);

impl HolderChoice {
    /// The byte the proof binds.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::No => 0,
            Self::Yes => 1,
        }
    }

    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::No),
            1 => Some(Self::Yes),
            _ => None,
        }
    }
}

/// What a holder signal states publicly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderSignalStatement {
    /// The root of the pool's note set at the snapshot.
    pub snapshot_root: Digest,
    /// The root of the snapshot's spent-key gap tree ([`SpentKeyGaps::root`]).
    pub unspent_root: Digest,
    /// The proposal signalled on (for example the hash of its release or rule entry).
    pub proposal: [u8; 32],
    pub choice: HolderChoice,
    /// The signal's weight: the note's value, in bits (`< 2^60`, encoded as 128-bit LE to match
    /// `xcr_consensus::SealedHolderSignal::STATEMENT_BYTES` = 145 bytes).
    ///
    /// Note: Phase 1 reveals `value` directly so observers can sum exact vote weights across
    /// individual signals. Full value-hiding tallying (keeping per-note weights private inside a
    /// recursive aggregation proof) is provided by [`AggregatedHolderTally`] in Phase 2.
    pub value: u128,
    /// One per note and proposal, whatever the choice.
    pub signal_nullifier: Digest,
}

/// Phase-2 recursive/batched holder-signal tally envelope: proves aggregate `yes_total` and
/// `no_total` (`u128` for 12-decimal `Amount`) across `signal_count` distinct unspent notes
/// without revealing individual note values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregatedHolderTally {
    pub snapshot_root: Digest,
    pub unspent_root: Digest,
    pub proposal: [u8; 32],
    pub yes_total: u128,
    pub no_total: u128,
    pub signal_count: u64,
    pub proof: ProofEnvelope,
}

impl HolderSignalStatement {
    /// Canonical wire statement size (`145` bytes), byte-for-byte identical to
    /// `xcr_consensus::SealedHolderSignal::STATEMENT_BYTES`:
    /// `snapshot_root (32) || unspent_root (32) || proposal (32) || choice (1) || value_u128_le (16) || signal_nullifier (32)`.
    pub const WIRE_BYTES: usize = 32 + 32 + 32 + 1 + 16 + 32;

    /// Coarse log2 bucket (`0` for zero, `1..=60` for `2^(k-1) <= value < 2^k`) for
    /// privacy-preserving telemetry/UI summaries without publishing exact note values.
    #[inline]
    pub const fn value_bucket(&self) -> u8 {
        if self.value == 0 {
            0
        } else {
            (128 - self.value.leading_zeros()) as u8
        }
    }

    /// Blinded SHA-256 commitment to `self.value` under `"XCR.HOLDER_SIGNAL.VALUE_COMMIT.V1"`
    /// for Phase-2 value-hiding aggregation pipelines.
    #[inline]
    pub fn value_commitment(&self, blind: &[u8; 32]) -> [u8; 32] {
        domain_hash(
            "XCR.HOLDER_SIGNAL.VALUE_COMMIT.V1",
            &[&self.value.to_le_bytes(), blind],
        )
        .0
    }

    /// Exact weight as `u128` matching 12-decimal `Amount::bits()`.
    #[inline]
    pub const fn value_u128(&self) -> u128 {
        self.value
    }

    pub fn to_bytes(&self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..32].copy_from_slice(&digest_bytes(&self.snapshot_root));
        out[32..64].copy_from_slice(&digest_bytes(&self.unspent_root));
        out[64..96].copy_from_slice(&self.proposal);
        out[96] = self.choice.to_byte();
        out[97..113].copy_from_slice(&self.value.to_le_bytes());
        out[113..145].copy_from_slice(&digest_bytes(&self.signal_nullifier));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        let value = u128::from_le_bytes(bytes[97..113].try_into().ok()?);
        if value > u128::from(MAX_NOTE_VALUE) {
            return None;
        }
        Some(Self {
            snapshot_root: digest_from_bytes(&bytes[0..32])?,
            unspent_root: digest_from_bytes(&bytes[32..64])?,
            proposal: bytes[64..96].try_into().ok()?,
            choice: HolderChoice::from_byte(bytes[96])?,
            value,
            signal_nullifier: digest_from_bytes(&bytes[113..145])?,
        })
    }

    fn variant(&self) -> Option<Variant> {
        let value = u64::try_from(self.value)
            .ok()
            .filter(|&v| v <= MAX_NOTE_VALUE)?;
        Some(Variant::HolderSignal {
            value,
            choice: self.choice.to_byte(),
            unspent_root: self.unspent_root,
        })
    }

    fn as_air_statement(&self) -> CleanOriginStatement {
        CleanOriginStatement {
            association_root: self.snapshot_root,
            spend_nullifier: [Fp::ZERO; 4],
            exclusion_nullifier: self.signal_nullifier,
            tx_binding: self.proposal,
        }
    }
}

/// A holder signal's proof: the snapshot tree's depth and the STARK (suite `0x01` SHA-256 or
/// PQ-128 suite `0x02` SHA3-384).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderSignalProof(pub CleanOriginProof);

impl HolderSignalProof {
    /// Active proof suite identifier (`0x01` SHA-256 or `0x02` SHA3-384).
    pub fn suite_id(&self) -> u8 {
        self.0.suite_id()
    }

    /// Wraps the inner STARK proof in a versioned [`ProofEnvelope`].
    pub fn to_envelope(&self) -> ProofEnvelope {
        self.0.to_envelope()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        CleanOriginProof::from_bytes(bytes).map(Self)
    }
}

/// The signal nullifier of the note `cm` with nullifier key `nk` on `proposal`.
pub fn signal_nullifier(cm: &Digest, nk: &[Fp; 4], proposal: &[u8; 32]) -> Digest {
    bound_nullifier(
        Variant::HolderSignal {
            value: 0,
            choice: 0,
            unspent_root: [Fp::ZERO; 4],
        },
        cm,
        nk,
        proposal,
    )
}

fn prepare_holder_signal(
    snapshot_root: Digest,
    spent: &SpentKeyGaps,
    witness: &CleanOriginWitness,
    proposal: [u8; 32],
    choice: HolderChoice,
) -> Result<(HolderSignalStatement, CleanOriginAir, GapWitness, usize), StarkError> {
    let depth = witness.merkle_siblings.len();
    if !(1..=MAX_CLEAN_ASSOC_DEPTH).contains(&depth) {
        return Err(StarkError::InvalidTrace(
            "holder-signal Merkle path depth must be between 1 and 48",
        ));
    }
    if depth < 64 && (witness.position >> depth) != 0 {
        return Err(StarkError::InvalidTrace(
            "leaf position exceeds snapshot tree depth",
        ));
    }
    if witness.value > MAX_NOTE_VALUE {
        return Err(StarkError::InvalidTrace("note value exceeds 60-bit range"));
    }
    if witness.pool_era > MAX_NOTE_ERA {
        return Err(StarkError::InvalidTrace("note era out of range"));
    }
    let ak = spend_auth_key(&witness.ask);
    let nkc = nullifier_key_commitment(&witness.nk);
    let owner = diversify_owner(&owner_of(&ak, &nkc), &witness.diversifier);
    let cm = note_commitment(&owner, witness.value, &witness.rcv);
    let leaf = clean_leaf_in_era(&cm, witness.pool_era, witness.pool_position);
    if root_from_path_u64(&leaf, witness.position, &witness.merkle_siblings) != snapshot_root {
        return Err(StarkError::ConstraintsNotSatisfied);
    }
    let spend_nf = nullifier_in_era(&cm, &witness.nk, witness.pool_era, witness.pool_position);
    let gap = spent
        .gap_of(spent_key(&spend_nf))
        .ok_or(StarkError::InvalidTrace(
            "the note was spent by the snapshot",
        ))?;
    let statement = HolderSignalStatement {
        snapshot_root,
        unspent_root: spent.root(),
        proposal,
        choice,
        value: u128::from(witness.value),
        signal_nullifier: signal_nullifier(&cm, &witness.nk, &proposal),
    };
    let variant = statement
        .variant()
        .ok_or(StarkError::InvalidTrace("note value exceeds 60-bit range"))?;
    let air = CleanOriginAir::for_variant(statement.as_air_statement(), depth, variant).ok_or(
        StarkError::InvalidParams("invalid holder-signal tree depth"),
    )?;
    Ok((statement, air, gap, depth))
}

/// Proves a signal of `choice` on `proposal` by the note `witness` opens in the snapshot set
/// `snapshot_root` (the witness's `position` and `merkle_siblings` are its place in that set,
/// and `pool_position` and `pool_era` its place in the pool), unspent in `spent` at the
/// snapshot (suite `0x01`, `StarkParams::DEFAULT`).
pub fn prove_holder_signal(
    snapshot_root: Digest,
    spent: &SpentKeyGaps,
    witness: &CleanOriginWitness,
    proposal: [u8; 32],
    choice: HolderChoice,
    seed: [u8; 32],
) -> Result<(HolderSignalStatement, HolderSignalProof), StarkError> {
    let (statement, air, gap, depth) =
        prepare_holder_signal(snapshot_root, spent, witness, proposal, choice)?;
    let trace = crate::pool::ZeroizeMatrix(build_trace(&air, witness, Some(&gap)));
    let stark_proof = xcr_stark::prove(&air, &trace, &StarkParams::DEFAULT, seed)?;
    Ok((
        statement,
        HolderSignalProof(CleanOriginProof::new_sha256(depth as u8, stark_proof)),
    ))
}

/// PQ-128 (suite `0x02`, SHA3-384, `StarkParams::PQ_128`) variant of [`prove_holder_signal`].
pub fn prove_holder_signal_pq128(
    snapshot_root: Digest,
    spent: &SpentKeyGaps,
    witness: &CleanOriginWitness,
    proposal: [u8; 32],
    choice: HolderChoice,
    seed: [u8; 32],
) -> Result<(HolderSignalStatement, HolderSignalProof), StarkError> {
    let (statement, air, gap, depth) =
        prepare_holder_signal(snapshot_root, spent, witness, proposal, choice)?;
    let trace = crate::pool::ZeroizeMatrix(build_trace(&air, witness, Some(&gap)));
    let stark_proof_384 = xcr_stark::prove_384(&air, &trace, &StarkParams::PQ_128, seed)?;
    Ok((
        statement,
        HolderSignalProof(CleanOriginProof::new_pq128(depth as u8, stark_proof_384)),
    ))
}

/// Verifies a holder signal against its statement, dispatching suite `0x01`
/// (`StarkParams::DEFAULT`) and PQ-128 suite `0x02` (`StarkParams::PQ_128`).
pub fn verify_holder_signal(
    statement: &HolderSignalStatement,
    proof: &HolderSignalProof,
) -> Result<(), VerifyError> {
    let variant = statement.variant().ok_or(VerifyError::BadStatement)?;
    let air = CleanOriginAir::for_variant(
        statement.as_air_statement(),
        proof.0.tree_depth as usize,
        variant,
    )
    .ok_or(VerifyError::BadStatement)?;
    if let Some(ref p384) = proof.0.stark_proof_384 {
        xcr_stark::verify_384(&air, p384, &StarkParams::PQ_128)
    } else {
        xcr_stark::verify(&air, &proof.0.stark_proof, &StarkParams::DEFAULT)
    }
}

/// Suite-pinned verifier requiring a PQ-128 (suite `0x02`, SHA3-384, `StarkParams::PQ_128`)
/// `HolderSignalProof`; rejects suite `0x01` downgrades with [`VerifyError::BadStatement`].
pub fn verify_holder_signal_pq128(
    statement: &HolderSignalStatement,
    proof: &HolderSignalProof,
) -> Result<(), VerifyError> {
    let p384 = proof
        .0
        .stark_proof_384
        .as_ref()
        .ok_or(VerifyError::BadStatement)?;
    let variant = statement.variant().ok_or(VerifyError::BadStatement)?;
    let air = CleanOriginAir::for_variant(
        statement.as_air_statement(),
        proof.0.tree_depth as usize,
        variant,
    )
    .ok_or(VerifyError::BadStatement)?;
    xcr_stark::verify_384(&air, p384, &StarkParams::PQ_128)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::association_set_air::{clean_leaf, compute_exclusion_nullifier};
    use crate::pool::{SpendingKey, create_note, nullifier};

    /// Holder signals of every snapshot-tree depth have at least 100 bits of proven soundness.
    #[cfg(feature = "release-suite")]
    #[test]
    fn every_holder_signal_depth_has_100_proven_bits() {
        let st = HolderSignalStatement {
            snapshot_root: [Fp::ONE; 4],
            unspent_root: [Fp::ONE; 4],
            proposal: [0; 32],
            choice: HolderChoice::No,
            value: 1,
            signal_nullifier: [Fp::ONE; 4],
        };
        for depth in 1..=MAX_CLEAN_ASSOC_DEPTH {
            let air =
                CleanOriginAir::for_variant(st.as_air_statement(), depth, st.variant().unwrap())
                    .unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "depth {depth}: {r:?}");
        }
    }

    /// No gap of the spent-key tree is wider than the sentinels allow, so honest range checks
    /// always fit, and a spent key has no gap.
    #[test]
    fn the_gap_tree_bounds_every_gap_and_has_none_for_a_spent_key() {
        let spent = SpentKeyGaps::new([5, 1 << 40, P - 2, P + 3]);
        for w in spent.keys.windows(2) {
            assert!(w[1] - w[0] <= GAP_SENTINEL_STEP, "{w:?}");
        }
        assert!(spent.gap_of(5).is_none());
        assert!(spent.gap_of(1 << 40).is_none());
        assert!(spent.gap_of(0).is_none());
        let g = spent.gap_of(6).unwrap();
        assert_eq!((g.low, g.next), (5, 1 << 40));
        assert_eq!(
            root_from_path_u64(&gap_leaf(g.low, g.next), g.position, &g.siblings),
            spent.root()
        );
    }

    struct Pool {
        alice: SpendingKey,
        snapshot: NoteTree,
        notes: Vec<(crate::pool::Note, Digest)>,
    }

    impl Pool {
        /// Alice's notes of these values, all in the pool at the snapshot.
        fn new(values: &[u64]) -> Self {
            let alice = SpendingKey::from_seed(&[0x51; 32]);
            let mut snapshot = NoteTree::new();
            let mut notes = Vec::new();
            for (i, &v) in values.iter().enumerate() {
                let (note, enc) =
                    create_note(&alice.address(), v, b"held", &[0x20 + i as u8; 32]).unwrap();
                snapshot.append(clean_leaf(&enc.cm, i as u32)).unwrap();
                notes.push((note, enc.cm));
            }
            Self {
                alice,
                snapshot,
                notes,
            }
        }

        fn witness(&self, i: usize) -> CleanOriginWitness {
            let pos = i as u32;
            CleanOriginWitness::from_note(
                &self.notes[i].0,
                self.alice.ask,
                self.alice.nk,
                pos,
                u64::from(pos),
                self.snapshot.path(u64::from(pos)).unwrap(),
            )
        }

        fn spend_key(&self, i: usize) -> u64 {
            spent_key(&nullifier(&self.notes[i].1, &self.alice.nk, i as u32))
        }
    }

    /// A holder proves a signal over a note held, unspent, at the snapshot, weighted by its value
    /// and revealing nothing else; the choice, value, proposal and roots can't be changed after
    /// proving, and a note gives one nullifier per proposal whatever it chooses.
    #[test]
    fn a_holder_signals_privately_once_per_note_with_the_value_held_at_the_snapshot() {
        let pool = Pool::new(&[700, 42_000]);
        let root = pool.snapshot.root();
        let spent = SpentKeyGaps::new([pool.spend_key(0)]);
        let witness = pool.witness(1);
        let proposal = [0xa1; 32];
        let (st, proof) =
            prove_holder_signal(root, &spent, &witness, proposal, HolderChoice::No, [9; 32])
                .unwrap();
        assert_eq!(st.value, 42_000);
        assert_eq!(st.choice, HolderChoice::No);
        assert_eq!(st.unspent_root, spent.root());
        verify_holder_signal(&st, &proof).unwrap();
        let st2 = HolderSignalStatement::from_bytes(&st.to_bytes()).unwrap();
        let proof2 = HolderSignalProof::from_bytes(&proof.to_bytes()).unwrap();
        verify_holder_signal(&st2, &proof2).unwrap();

        // Nothing in the statement is the note, its spend nullifier or its clean-origin one.
        let cm = pool.notes[1].1;
        let public = st.to_bytes();
        for secret in [
            digest_bytes(&cm),
            digest_bytes(&nullifier(&cm, &pool.alice.nk, 1)),
            digest_bytes(&compute_exclusion_nullifier(&cm, &pool.alice.nk, &proposal)),
        ] {
            assert!(!public.windows(32).any(|w| w == secret));
        }

        // Neither the choice, the weight, the proposal nor either root can be changed.
        let mut flipped = st.clone();
        flipped.choice = HolderChoice::Yes;
        assert!(verify_holder_signal(&flipped, &proof).is_err());
        let mut heavier = st.clone();
        heavier.value += 1;
        assert!(verify_holder_signal(&heavier, &proof).is_err());
        let mut elsewhere = st.clone();
        elsewhere.proposal[0] ^= 1;
        assert!(verify_holder_signal(&elsewhere, &proof).is_err());
        let mut other_root = st.clone();
        other_root.snapshot_root[0] += Fp::ONE;
        assert!(verify_holder_signal(&other_root, &proof).is_err());
        let mut other_spent = st.clone();
        other_spent.unspent_root = SpentKeyGaps::new([]).root();
        assert!(verify_holder_signal(&other_spent, &proof).is_err());

        // The same note on the same proposal gives the same nullifier whatever it chooses, so
        // it is counted once; on another proposal it gives an unrelated one.
        let (yes, _) = prove_holder_signal(
            root,
            &spent,
            &witness,
            proposal,
            HolderChoice::Yes,
            [10; 32],
        )
        .unwrap();
        assert_eq!(yes.signal_nullifier, st.signal_nullifier);
        let (next, _) = prove_holder_signal(
            root,
            &spent,
            &witness,
            [0xa2; 32],
            HolderChoice::Yes,
            [11; 32],
        )
        .unwrap();
        assert_ne!(next.signal_nullifier, st.signal_nullifier);

        // Nor can someone without the spending key signal with another's note.
        let bob = SpendingKey::from_seed(&[0x52; 32]);
        let mut thief = pool.witness(1);
        thief.ask = bob.ask;
        thief.nk = bob.nk;
        assert!(
            prove_holder_signal(root, &spent, &thief, proposal, HolderChoice::No, [13; 32])
                .is_err()
        );
    }

    /// Coins sent to oneself before the snapshot weigh once: the note they left was spent by the
    /// snapshot and can't signal, even with a forged gap, and a note that entered the pool after
    /// the snapshot is not in its set.
    #[test]
    fn coins_moved_before_the_snapshot_signal_only_once() {
        // Note 0 was spent by the snapshot into note 1, the same coins.
        let pool = Pool::new(&[5_000, 5_000]);
        let root = pool.snapshot.root();
        let spent = SpentKeyGaps::new([pool.spend_key(0), 77, 1 << 50]);
        let proposal = [0xb1; 32];
        assert!(
            prove_holder_signal(
                root,
                &spent,
                &pool.witness(0),
                proposal,
                HolderChoice::No,
                [1; 32]
            )
            .is_err()
        );
        prove_holder_signal(
            root,
            &spent,
            &pool.witness(1),
            proposal,
            HolderChoice::No,
            [2; 32],
        )
        .unwrap();

        // Forcing the proof with a gap that does not hold the spent key fails: either range
        // check is out of bounds whichever gap is used.
        let key = pool.spend_key(0);
        let w = pool.witness(0);
        let ak = spend_auth_key(&w.ask);
        let cm = note_commitment(
            &owner_of(&ak, &nullifier_key_commitment(&w.nk)),
            w.value,
            &w.rcv,
        );
        for (i, pair) in spent.keys.windows(2).enumerate() {
            let gap = GapWitness {
                low: pair[0],
                next: pair[1],
                position: i as u64,
                siblings: spent.tree.path(i as u64).unwrap(),
            };
            let st = HolderSignalStatement {
                snapshot_root: root,
                unspent_root: spent.root(),
                proposal,
                choice: HolderChoice::No,
                value: u128::from(w.value),
                signal_nullifier: signal_nullifier(&cm, &w.nk, &proposal),
            };
            let air = CleanOriginAir::for_variant(
                st.as_air_statement(),
                w.merkle_siblings.len(),
                st.variant().unwrap(),
            )
            .unwrap();
            let trace = build_trace(&air, &w, Some(&gap));
            let forged =
                xcr_stark::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32]).and_then(|p| {
                    verify_holder_signal(
                        &st,
                        &HolderSignalProof(CleanOriginProof::new_sha256(
                            w.merkle_siblings.len() as u8,
                            p,
                        )),
                    )
                    .map_err(|_| StarkError::ConstraintsNotSatisfied)
                });
            assert!(forged.is_err(), "gap {pair:?} vouched for spent key {key}");
        }

        // A note that entered the pool after the snapshot is not in the set.
        let later = Pool::new(&[5_000, 5_000, 9_000]);
        assert!(
            prove_holder_signal(
                root,
                &spent,
                &later.witness(2),
                proposal,
                HolderChoice::No,
                [4; 32]
            )
            .is_err()
        );
    }

    /// Regression test for C-15 (STARK-C03) and STARK-M05:
    /// - `HolderSignalStatement` encodes to the exact 145-byte `u128` schema matching
    ///   `xcr_consensus::SealedHolderSignal::STATEMENT_BYTES`.
    /// - `SpentKeyGaps::from_pool_nullifiers` and `try_from_pool_nullifier_bytes` enforce
    ///   canonical RPO pool spend nullifiers and reject non-canonical bytes with `None`.
    /// - PQ-128 (suite 0x02, SHA3-384) holder signals prove, verify, round-trip, and block
    ///   suite 0x01 downgrade under `verify_holder_signal_pq128`.
    #[test]
    fn holder_signal_145_byte_schema_canonical_pool_nullifiers_and_pq128() {
        let pool = Pool::new(&[5_000, 12_345]);
        let nf0 = nullifier(&pool.notes[0].1, &pool.alice.nk, 0);
        let nf1 = nullifier(&pool.notes[1].1, &pool.alice.nk, 1);

        // 1. Canonical pool nullifier gap tree blocks spent note 0 and allows unspent note 1:
        let spent = SpentKeyGaps::from_pool_nullifiers(&[nf0]);
        assert!(spent.contains_pool_nullifier(&nf0));
        assert!(!spent.contains_pool_nullifier(&nf1));

        let nf0_bytes = digest_bytes(&nf0);
        let spent_from_bytes = SpentKeyGaps::try_from_pool_nullifier_bytes(&[nf0_bytes])
            .expect("canonical RPO pool nullifier bytes parse");
        assert_eq!(spent_from_bytes.root(), spent.root());

        // Non-canonical 32-byte input (first limb >= P) is rejected explicitly with `None`:
        let mut non_canonical = nf0_bytes;
        non_canonical[0..8].copy_from_slice(&P.to_le_bytes());
        assert!(SpentKeyGaps::try_from_pool_nullifier_bytes(&[non_canonical]).is_none());
        // Second limb >= P is ALSO rejected (catches non-RPO 32-byte blobs even if limb 0 < P):
        let mut bad_limb1 = nf0_bytes;
        bad_limb1[8..16].copy_from_slice(&P.to_le_bytes());
        assert!(SpentKeyGaps::try_from_pool_nullifier_bytes(&[bad_limb1]).is_none());

        // Proving with spent note 0 fails; proving with unspent note 1 under PQ-128 succeeds:
        let proposal = [0xc5; 32];
        assert!(
            prove_holder_signal_pq128(
                pool.snapshot.root(),
                &spent,
                &pool.witness(0),
                proposal,
                HolderChoice::Yes,
                [0x11; 32],
            )
            .is_err()
        );
        let (st_pq, pf_pq) = prove_holder_signal_pq128(
            pool.snapshot.root(),
            &spent,
            &pool.witness(1),
            proposal,
            HolderChoice::Yes,
            [0x12; 32],
        )
        .expect("PQ-128 holder signal proves");
        assert_eq!(
            pf_pq.suite_id(),
            xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        );

        // 2. Exact 145-byte SealedHolderSignal statement layout check:
        assert_eq!(HolderSignalStatement::WIRE_BYTES, 145);
        let wire = st_pq.to_bytes();
        assert_eq!(wire.len(), 145);
        assert_eq!(&wire[0..32], &digest_bytes(&st_pq.snapshot_root));
        assert_eq!(&wire[32..64], &digest_bytes(&st_pq.unspent_root));
        assert_eq!(&wire[64..96], &proposal);
        assert_eq!(wire[96], HolderChoice::Yes.to_byte());
        assert_eq!(&wire[97..113], &12_345u128.to_le_bytes());
        assert_eq!(&wire[113..145], &digest_bytes(&st_pq.signal_nullifier));
        assert_eq!(
            HolderSignalStatement::from_bytes(&wire),
            Some(st_pq.clone())
        );

        let mut overflow = wire;
        overflow[97..113].copy_from_slice(&(u128::from(MAX_NOTE_VALUE) + 1).to_le_bytes());
        assert!(HolderSignalStatement::from_bytes(&overflow).is_none());

        // 3. PQ-128 round-trip + suite-downgrade rejection:
        let pf_wire = pf_pq.to_bytes();
        let pf_decoded = HolderSignalProof::from_bytes(&pf_wire).expect("PQ-128 proof decodes");
        assert_eq!(pf_decoded, pf_pq);
        assert_eq!(verify_holder_signal(&st_pq, &pf_decoded), Ok(()));
        assert_eq!(verify_holder_signal_pq128(&st_pq, &pf_decoded), Ok(()));

        let (st_01, pf_01) = prove_holder_signal(
            pool.snapshot.root(),
            &spent,
            &pool.witness(1),
            proposal,
            HolderChoice::Yes,
            [0x13; 32],
        )
        .unwrap();
        assert_eq!(verify_holder_signal(&st_01, &pf_01), Ok(()));
        assert_eq!(
            verify_holder_signal_pq128(&st_01, &pf_01),
            Err(VerifyError::BadStatement)
        );
    }
}
