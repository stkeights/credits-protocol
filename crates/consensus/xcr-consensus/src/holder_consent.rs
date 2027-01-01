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

//! **Holder consent** (`docs/UPGRADES.md` §12 item 3): the rule that lets coin holders refuse a
//! signalled change that compute backs, from private signals (`xcr_stark_circuits::holder_signal`).
//!
//! Holders can refuse but never start a change: this rule only ever fails a deployment that the
//! 85% compute rule (§3) would let through, and is meant to be called beside it. Silence is
//! consent, so low turnout can't block an upgrade. Weight is the value of shielded-pool notes
//! that existed at the **snapshot**, [`HOLDER_SNAPSHOT_EPOCHS`] before the signalling window
//! opens, so coins bought or borrowed after it carry none.
//!
//! Signals travel as **sealed operations**: [`encode_holder_signal_op`] / [`holder_signal_op_id`]
//! freeze the bytes a seal commits to. Pool deposits may stay closed (no notes ⇒ no signals);
//! the encoding and refusal thresholds are still constitutional.
//!
//! The values are those of `docs/UPGRADES.md` §12 ("Values chosen").

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use xcr_crypto::{chain_domain_hash, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, U256};

/// How long before a signalling window opens the holder snapshot is taken (30 days).
pub const HOLDER_SNAPSHOT_EPOCHS: u64 = 43_200;

/// The least share of the pool's value at the snapshot, in basis points, that must signal no
/// for holders to refuse (10%).
pub const HOLDER_REFUSAL_BPS: u128 = 1_000;

/// The epoch whose pool note set the holders of a window opening at `window_start` signal with:
/// [`HOLDER_SNAPSHOT_EPOCHS`] before it, or genesis for a window that opens sooner.
pub const fn holder_snapshot_epoch(window_start: EpochId) -> EpochId {
    EpochId(window_start.0.saturating_sub(HOLDER_SNAPSHOT_EPOCHS))
}

/// The holder signals counted for one proposal: shielded pool weight for and against, separate
/// transparent snapshot weight for and against (`HIGH-06`), the signal nullifiers already counted,
/// and the frozen snapshot denominators once initialized (`M-2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HolderTally {
    pub yes_weight: u128,
    pub no_weight: u128,
    /// Transparent snapshot-weighted yes votes kept strictly separate from shielded `yes_weight`
    /// so transparent votes are never divided by the shielded-only `pool_value_at_snapshot`
    /// (`HIGH-06`).
    pub transparent_yes_weight: u128,
    /// Transparent snapshot-weighted no votes kept strictly separate from shielded `no_weight`
    /// (`HIGH-06`).
    pub transparent_no_weight: u128,
    counted: BTreeSet<[u8; 32]>,
    snapshot_pool_value: Option<u128>,
    pub snapshot_transparent_supply: Option<u128>,
    transparent_context: Option<([u8; 32], u16, EpochId)>,
}

impl HolderTally {
    /// Counts a verified signal of `value` (as `u128`, matching 12-decimal `Amount`) whose signal
    /// nullifier is `nullifier`. A note gives one nullifier per proposal, so its first signal
    /// counts and any later one is refused, whatever it chooses. Returns whether it was counted.
    pub fn count(&mut self, nullifier: [u8; 32], value: u128, yes: bool) -> bool {
        if !self.counted.insert(nullifier) {
            return false;
        }
        if yes {
            self.yes_weight = self.yes_weight.saturating_add(value);
        } else {
            self.no_weight = self.no_weight.saturating_add(value);
        }
        true
    }

    /// Counts a verified signal against the **authoritative** `authoritative_pool_value` supplied
    /// by `LedgerState` (instead of trusting whatever snapshot value the first voter submits).
    ///
    /// Rejects `authoritative_pool_value == 0`, `pool_value_at_snapshot != authoritative_pool_value`,
    /// `value > authoritative_pool_value`, or any mismatch with an already-frozen
    /// `snapshot_pool_value`.
    pub fn count_with_snapshot(
        &mut self,
        nullifier: [u8; 32],
        value: u128,
        yes: bool,
        pool_value_at_snapshot: u128,
        authoritative_pool_value: u128,
    ) -> bool {
        if authoritative_pool_value == 0
            || pool_value_at_snapshot != authoritative_pool_value
            || value > authoritative_pool_value
        {
            return false;
        }
        if let Some(frozen) = self.snapshot_pool_value
            && frozen != authoritative_pool_value
        {
            return false;
        }
        if !self.count(nullifier, value, yes) {
            return false;
        }
        self.snapshot_pool_value = Some(authoritative_pool_value);
        true
    }

    /// Counts a verified transparent snapshot-weighted signal (after the caller verifies
    /// `signal.signature` and `signal.snapshot_balance` against `LedgerState` at
    /// `signal.snapshot_epoch`).
    pub fn count_transparent_signal(
        &mut self,
        signal: &TransparentHolderSignal,
        authoritative_supply_at_snapshot: u128,
    ) -> bool {
        let val = signal.snapshot_balance.bits();
        if authoritative_supply_at_snapshot == 0
            || val == 0
            || val > authoritative_supply_at_snapshot
        {
            return false;
        }
        if let Some(frozen) = self.snapshot_transparent_supply
            && frozen != authoritative_supply_at_snapshot
        {
            return false;
        }
        let ctx = (signal.proposal, signal.version, signal.snapshot_epoch);
        if let Some(frozen_ctx) = self.transparent_context
            && frozen_ctx != ctx
        {
            return false;
        }
        if !self.counted.insert(signal.nullifier()) {
            return false;
        }
        if signal.choice.is_yes() {
            self.transparent_yes_weight = self.transparent_yes_weight.saturating_add(val);
        } else {
            self.transparent_no_weight = self.transparent_no_weight.saturating_add(val);
        }
        self.snapshot_transparent_supply = Some(authoritative_supply_at_snapshot);
        self.transparent_context = Some(ctx);
        true
    }

    /// The frozen snapshot pool value once initialized via [`Self::count_with_snapshot`] or
    /// [`Self::from_row`].
    #[inline]
    pub const fn snapshot_pool_value(&self) -> Option<u128> {
        self.snapshot_pool_value
    }

    /// The frozen `(proposal, version, snapshot_epoch)` context for transparent holder signals.
    #[inline]
    pub const fn transparent_context(&self) -> Option<([u8; 32], u16, EpochId)> {
        self.transparent_context
    }

    /// Evaluates refusal strictly over shielded pool signals against `pool_value_at_snapshot`.
    pub fn refuses_shielded(&self, pool_value_at_snapshot: u128) -> bool {
        holders_refuse(self.yes_weight, self.no_weight, pool_value_at_snapshot)
    }

    /// Evaluates refusal strictly over transparent snapshot signals against
    /// `transparent_supply_at_snapshot`.
    pub fn refuses_transparent(&self, transparent_supply_at_snapshot: u128) -> bool {
        holders_refuse(
            self.transparent_yes_weight,
            self.transparent_no_weight,
            transparent_supply_at_snapshot,
        )
    }

    /// Whether these signals refuse the proposal, given the shielded pool's value at the snapshot.
    ///
    /// Shielded and transparent veto pools are evaluated independently against their own snapshot
    /// denominators (`self.refuses_shielded(pool_value_at_snapshot) || self.refuses_transparent(t_supply)`):
    /// - Transparent votes are NEVER divided by a small shielded-only denominator (`HIGH-06`), AND
    /// - A 1-bit transparent signal NEVER switches the shielded pool's denominator to
    ///   `pool_value_at_snapshot + t_supply` to dilute or collapse a valid `>= 10%` shielded veto
    ///   (`S1-03`).
    pub fn refuses(&self, pool_value_at_snapshot: u128) -> bool {
        let shielded_refuses = self.refuses_shielded(pool_value_at_snapshot);
        let transparent_refuses = self
            .snapshot_transparent_supply
            .is_some_and(|t_supply| self.refuses_transparent(t_supply));
        shielded_refuses || transparent_refuses
    }
}

/// Holders refuse a change when, over its window, the snapshot pool is non-empty, the weight
/// signalling no is more than the weight signalling yes, **and** at least [`HOLDER_REFUSAL_BPS`]
/// of the value the pool held at the snapshot. Uses exact 256-bit comparison so large `u128`
/// values never saturate. With an empty pool nobody can refuse.
///
/// ```
/// use xcr_consensus::holders_refuse;
///
/// assert!(!holders_refuse(0, 999, 10_000));
/// assert!(holders_refuse(0, 1_000, 10_000));
/// assert!(!holders_refuse(1_000, 1_000, 10_000));
/// ```
#[must_use]
pub fn holders_refuse(yes_weight: u128, no_weight: u128, pool_value_at_snapshot: u128) -> bool {
    if pool_value_at_snapshot == 0 || no_weight <= yes_weight || no_weight == 0 {
        return false;
    }
    let lhs = U256::mul_u128_wide(no_weight, 10_000);
    let rhs = U256::mul_u128_wide(pool_value_at_snapshot, HOLDER_REFUSAL_BPS);
    lhs >= rhs
}

/// Yes / no choice byte on the wire (matches `xcr_stark_circuits::holder_signal::HolderChoice`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HolderChoiceWire {
    No = 0,
    Yes = 1,
}

impl HolderChoiceWire {
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::No),
            1 => Some(Self::Yes),
            _ => None,
        }
    }

    pub const fn is_yes(self) -> bool {
        matches!(self, Self::Yes)
    }
}

/// Public fields of a holder signal as sealed (matches the STARK statement wire layout with
/// full 128-bit `value` so notes exceeding `u64::MAX` ≈ 18.45M XCR never truncate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedHolderSignal {
    pub snapshot_root: [u8; 32],
    pub unspent_root: [u8; 32],
    pub proposal: [u8; 32],
    pub choice: HolderChoiceWire,
    pub value: u128,
    pub signal_nullifier: [u8; 32],
    /// Deployment version this signal votes on (`RuleEntry::rules.version`).
    pub version: u16,
    /// Pool value at the snapshot, committed with the op so every node tallies the same refuse bar.
    pub pool_value_at_snapshot: u128,
    /// STARK proof bytes (`HolderSignalProof::to_bytes`). Empty is refused by [`decode_holder_signal_op`].
    pub proof: Vec<u8>,
}

impl SealedHolderSignal {
    /// Statement body size (without version / pool / proof): `32 + 32 + 32 + 1 + 16 + 32 = 145` bytes
    /// (matching the 128-bit `value` `HolderSignalStatement` layout, `HIGH-06`).
    pub const STATEMENT_BYTES: usize = 32 + 32 + 32 + 1 + 16 + 32;

    /// Canonical 145-byte `u128` statement encoding:
    /// `snapshot_root (32) ‖ unspent_root (32) ‖ proposal (32) ‖ choice (1) ‖ value_u128_le (16) ‖ signal_nullifier (32)`.
    pub fn statement_bytes(&self) -> [u8; Self::STATEMENT_BYTES] {
        let mut out = [0u8; Self::STATEMENT_BYTES];
        out[0..32].copy_from_slice(&self.snapshot_root);
        out[32..64].copy_from_slice(&self.unspent_root);
        out[64..96].copy_from_slice(&self.proposal);
        out[96] = self.choice.to_byte();
        out[97..113].copy_from_slice(&self.value.to_le_bytes());
        out[113..145].copy_from_slice(&self.signal_nullifier);
        out
    }

    /// Parses the canonical 145-byte `u128` statement prefix produced by [`Self::statement_bytes`].
    #[allow(clippy::type_complexity)]
    pub fn parse_statement_bytes(
        bytes: &[u8; Self::STATEMENT_BYTES],
    ) -> Option<(
        [u8; 32],
        [u8; 32],
        [u8; 32],
        HolderChoiceWire,
        u128,
        [u8; 32],
    )> {
        let choice = HolderChoiceWire::from_byte(bytes[96])?;
        let value = u128::from_le_bytes(bytes[97..113].try_into().ok()?);
        Some((
            bytes[0..32].try_into().ok()?,
            bytes[32..64].try_into().ok()?,
            bytes[64..96].try_into().ok()?,
            choice,
            value,
            bytes[113..145].try_into().ok()?,
        ))
    }
}

/// Domain for the sealed-op id a seal lists in its body.
pub const HOLDER_SIGNAL_OP_DOMAIN: &str = "XCR.HOLDER.SIGNAL.OP.V1";

/// Largest STARK proof a sealed holder signal may carry.
pub const MAX_HOLDER_SIGNAL_PROOF_BYTES: usize = 256 * 1024;

/// Encodes a holder signal as sealed-operation bytes: statement (145 B `u128`) ‖ version ‖ pool ‖ proof.
pub fn encode_holder_signal_op(signal: &SealedHolderSignal) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(SealedHolderSignal::STATEMENT_BYTES + 2 + 16 + 4 + signal.proof.len());
    out.extend_from_slice(&signal.statement_bytes());
    out.extend_from_slice(&signal.version.to_le_bytes());
    out.extend_from_slice(&signal.pool_value_at_snapshot.to_le_bytes());
    out.extend_from_slice(&(signal.proof.len() as u32).to_le_bytes());
    out.extend_from_slice(&signal.proof);
    out
}

/// Parses [`encode_holder_signal_op`]. Refuses truncated bodies, unknown choice bytes, empty
/// proofs, and proofs above [`MAX_HOLDER_SIGNAL_PROOF_BYTES`].
pub fn decode_holder_signal_op(bytes: &[u8]) -> Option<SealedHolderSignal> {
    const HEAD: usize = SealedHolderSignal::STATEMENT_BYTES + 2 + 16 + 4;
    if bytes.len() < HEAD {
        return None;
    }
    let stmt_arr: [u8; SealedHolderSignal::STATEMENT_BYTES] = bytes
        [0..SealedHolderSignal::STATEMENT_BYTES]
        .try_into()
        .ok()?;
    let (snapshot_root, unspent_root, proposal, choice, value, signal_nullifier) =
        SealedHolderSignal::parse_statement_bytes(&stmt_arr)?;
    let version = u16::from_le_bytes(bytes[145..147].try_into().ok()?);
    let pool_value_at_snapshot = u128::from_le_bytes(bytes[147..163].try_into().ok()?);
    let proof_len = u32::from_le_bytes(bytes[163..167].try_into().ok()?) as usize;
    if proof_len == 0 || proof_len > MAX_HOLDER_SIGNAL_PROOF_BYTES {
        return None;
    }
    if bytes.len() != HEAD + proof_len {
        return None;
    }
    Some(SealedHolderSignal {
        snapshot_root,
        unspent_root,
        proposal,
        choice,
        value,
        signal_nullifier,
        version,
        pool_value_at_snapshot,
        proof: bytes[167..].to_vec(),
    })
}

/// Seal body op id for an encoded holder signal.
pub fn holder_signal_op_id(encoded: &[u8]) -> Hash32 {
    domain_hash(HOLDER_SIGNAL_OP_DOMAIN, &[encoded])
}

/// Domain for transparent snapshot-weighted holder signals.
pub const TRANSPARENT_HOLDER_SIGNAL_DOMAIN: &str = "XCR.HOLDER.TRANSPARENT.SIGNAL.V1";

/// Transparent snapshot-weighted holder veto signal, enabling the holder veto from genesis
/// alongside shielded ZK signals while the shielded pool is closed or small.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransparentHolderSignal {
    pub voter: Address,
    pub proposal: [u8; 32],
    pub version: u16,
    pub choice: HolderChoiceWire,
    pub snapshot_balance: Amount,
    pub snapshot_epoch: EpochId,
    pub signature: Vec<u8>,
}

impl TransparentHolderSignal {
    /// Chain-bound signing digest that `voter` signs over.
    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        chain_domain_hash(
            TRANSPARENT_HOLDER_SIGNAL_DOMAIN,
            chain,
            &[
                self.voter.as_bytes(),
                &self.proposal,
                &self.version.to_le_bytes(),
                &[self.choice.to_byte()],
                &self.snapshot_balance.bits().to_le_bytes(),
                &self.snapshot_epoch.0.to_le_bytes(),
            ],
        )
    }

    /// Deterministic per-`(proposal, voter)` nullifier (domain-separated from shielded nullifiers).
    pub fn nullifier(&self) -> [u8; 32] {
        domain_hash(
            "XCR.HOLDER.TRANSPARENT.NF.V1",
            &[
                &self.proposal,
                &self.version.to_le_bytes(),
                self.voter.as_bytes(),
            ],
        )
        .0
    }
}

/// Phase-2 STARK-aggregated holder tally proof hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregatedHolderTally {
    pub proposal_id: [u8; 32],
    pub yes_weight: u128,
    pub no_weight: u128,
    pub voter_count: u64,
    pub proof_suite_id: u8,
    pub proof: Vec<u8>,
}

/// Censorship-evidence bundle hook for proving valid holder signals were omitted from seals (`C-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CensorshipEvidenceBundle {
    pub proposal_id: [u8; 32],
    pub epoch: EpochId,
    pub excluded_signal_digests: Vec<Hash32>,
    pub validator_attestations: Vec<(Address, Vec<u8>)>,
}

/// Counts a decoded sealed signal into `tally` against the authoritative `authoritative_pool_value`
/// from `LedgerState`. Does not verify the STARK (callers verify first); enforces nullifier-once
/// and authoritative snapshot pool value equality.
pub fn count_sealed_holder_signal(
    tally: &mut HolderTally,
    signal: &SealedHolderSignal,
    authoritative_pool_value: u128,
) -> bool {
    tally.count_with_snapshot(
        signal.signal_nullifier,
        signal.value,
        signal.choice.is_yes(),
        signal.pool_value_at_snapshot,
        authoritative_pool_value,
    )
}

/// One deployment's holder tally as the ledger stores it after a seal, preserving both shielded
/// and transparent snapshot weights & metadata across WAL / catch-up restarts (`HIGH-06`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HolderTallyRow {
    pub version: u16,
    pub yes_weight: u128,
    pub no_weight: u128,
    pub pool_value_at_snapshot: u128,
    pub nullifiers: Vec<[u8; 32]>,
    pub transparent_yes_weight: u128,
    pub transparent_no_weight: u128,
    pub snapshot_transparent_supply: Option<u128>,
    pub transparent_context: Option<([u8; 32], u16, EpochId)>,
}

impl HolderTallyRow {
    /// Constructs a shielded-only [`HolderTallyRow`] with zeroed transparent fields.
    pub fn new_shielded(
        version: u16,
        yes_weight: u128,
        no_weight: u128,
        pool_value_at_snapshot: u128,
        nullifiers: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            version,
            yes_weight,
            no_weight,
            pool_value_at_snapshot,
            nullifiers,
            transparent_yes_weight: 0,
            transparent_no_weight: 0,
            snapshot_transparent_supply: None,
            transparent_context: None,
        }
    }
}

impl HolderTally {
    /// Snapshot rows for WAL / catch-up (`nullifiers` sorted), preserving transparent snapshot
    /// metadata (`HIGH-06`).
    pub fn to_row(&self, version: u16, pool_value_at_snapshot: u128) -> HolderTallyRow {
        let mut nullifiers: Vec<[u8; 32]> = self.counted.iter().copied().collect();
        nullifiers.sort_unstable();
        HolderTallyRow {
            version,
            yes_weight: self.yes_weight,
            no_weight: self.no_weight,
            pool_value_at_snapshot,
            nullifiers,
            transparent_yes_weight: self.transparent_yes_weight,
            transparent_no_weight: self.transparent_no_weight,
            snapshot_transparent_supply: self.snapshot_transparent_supply,
            transparent_context: self.transparent_context,
        }
    }

    /// Restores a row written by [`Self::to_row`], preserving transparent snapshot metadata
    /// (`HIGH-06`).
    pub fn from_row(row: &HolderTallyRow) -> Self {
        let mut counted = BTreeSet::new();
        for nf in &row.nullifiers {
            counted.insert(*nf);
        }
        Self {
            yes_weight: row.yes_weight,
            no_weight: row.no_weight,
            transparent_yes_weight: row.transparent_yes_weight,
            transparent_no_weight: row.transparent_no_weight,
            counted,
            snapshot_pool_value: (row.pool_value_at_snapshot > 0)
                .then_some(row.pool_value_at_snapshot),
            snapshot_transparent_supply: row.snapshot_transparent_supply.filter(|&v| v > 0),
            transparent_context: row.transparent_context,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Holders refuse only with more no than yes and at least a tenth of the pool's value at the
    /// snapshot; silence never refuses, and a note counts once.
    #[test]
    fn holders_refuse_with_a_tenth_of_the_pool_and_more_no_than_yes() {
        let pool = 1_000_000u128;
        // Silence is consent.
        assert!(!holders_refuse(0, 0, pool));
        assert!(!HolderTally::default().refuses(pool));
        // A tenth of the pool saying no, nobody saying yes: refused; one bit less is not.
        assert!(holders_refuse(0, 100_000, pool));
        assert!(!holders_refuse(0, 99_999, pool));
        // More yes than no keeps the change, however much says no.
        assert!(!holders_refuse(600_000, 400_000, pool));
        assert!(!holders_refuse(400_000, 400_000, pool));
        assert!(holders_refuse(399_999, 400_000, pool));
        // An empty pool can never refuse anything (M-2).
        assert!(!holders_refuse(0, 0, 0));
        assert!(!holders_refuse(0, 1, 0));

        let mut t = HolderTally::default();
        assert!(t.count([1; 32], 60_000, false));
        assert!(t.count([2; 32], 50_000, false));
        // The same note again, even changing its mind, is not counted.
        assert!(!t.count([1; 32], 60_000, true));
        assert_eq!((t.yes_weight, t.no_weight), (0, 110_000));
        assert!(t.refuses(pool));
        assert!(t.count([3; 32], 200_000, true));
        assert!(!t.refuses(pool));
    }

    #[test]
    fn the_snapshot_is_thirty_days_before_the_window() {
        assert_eq!(HOLDER_SNAPSHOT_EPOCHS, 43_200);
        assert_eq!(HOLDER_REFUSAL_BPS, 1_000);
        assert_eq!(holder_snapshot_epoch(EpochId(100_000)), EpochId(56_800));
        assert_eq!(holder_snapshot_epoch(EpochId(1_000)), EpochId(0));
    }

    #[test]
    fn sealed_holder_signal_round_trips_and_pins_op_id() {
        let signal = SealedHolderSignal {
            snapshot_root: [0x11; 32],
            unspent_root: [0x22; 32],
            proposal: [0x33; 32],
            choice: HolderChoiceWire::No,
            value: 100_000,
            signal_nullifier: [0x44; 32],
            version: 2,
            pool_value_at_snapshot: 1_000_000,
            proof: vec![0xAB; 64],
        };
        let encoded = encode_holder_signal_op(&signal);
        assert_eq!(decode_holder_signal_op(&encoded).as_ref(), Some(&signal));
        assert!(decode_holder_signal_op(&encoded[..encoded.len() - 1]).is_none());
        assert!(decode_holder_signal_op(&[]).is_none());
        let mut empty_proof = signal.clone();
        empty_proof.proof.clear();
        assert!(decode_holder_signal_op(&encode_holder_signal_op(&empty_proof)).is_none());

        let id = holder_signal_op_id(&encoded);
        assert_ne!(id, Hash32::ZERO);
        assert_eq!(id, holder_signal_op_id(&encoded));

        let mut tally = HolderTally::default();
        let auth_pool = signal.pool_value_at_snapshot;
        // Rejects signal whose claimed pool_value differs from authoritative ledger pool value.
        let mut spoofed_first = signal.clone();
        spoofed_first.pool_value_at_snapshot = 1;
        assert!(!count_sealed_holder_signal(
            &mut tally,
            &spoofed_first,
            auth_pool
        ));
        assert_eq!(tally.snapshot_pool_value(), None);
        // Rejects signal whose value exceeds authoritative pool value.
        let mut oversized = signal.clone();
        oversized.pool_value_at_snapshot = 50;
        assert!(!count_sealed_holder_signal(&mut tally, &oversized, 50));

        assert!(count_sealed_holder_signal(&mut tally, &signal, auth_pool));
        assert!(!count_sealed_holder_signal(&mut tally, &signal, auth_pool));
        // M-2: A second signal naming a different `pool_value_at_snapshot` is rejected without
        // mutating the frozen snapshot value or weights.
        let mut mismatched = signal.clone();
        mismatched.signal_nullifier = [0x55; 32];
        mismatched.pool_value_at_snapshot = 1;
        assert!(!count_sealed_holder_signal(
            &mut tally,
            &mismatched,
            auth_pool
        ));
        assert_eq!(
            tally.snapshot_pool_value(),
            Some(signal.pool_value_at_snapshot)
        );
        assert_eq!(tally.no_weight, signal.value);
        assert!(tally.refuses(signal.pool_value_at_snapshot));

        let row = tally.to_row(signal.version, signal.pool_value_at_snapshot);
        let restored = HolderTally::from_row(&row);
        assert_eq!(restored.yes_weight, tally.yes_weight);
        assert_eq!(restored.no_weight, tally.no_weight);
        assert!(restored.refuses(signal.pool_value_at_snapshot));
        assert!(!count_sealed_holder_signal(
            &mut HolderTally::from_row(&row),
            &signal,
            auth_pool
        ));

        // P1 #19: transparent supply is stored separately from shielded `snapshot_pool_value`
        // and enforces `(proposal, version, snapshot_epoch)` consistency across transparent signals.
        let t_sig1 = TransparentHolderSignal {
            voter: Address::from_bytes([0x01; 32]),
            proposal: signal.proposal,
            version: signal.version,
            choice: HolderChoiceWire::No,
            snapshot_balance: Amount::from_bits(50_000),
            snapshot_epoch: EpochId(100),
            signature: vec![1, 2, 3],
        };
        let auth_supply = 9_000_000u128; // distinct from auth_pool (1_000_000)
        assert!(tally.count_transparent_signal(&t_sig1, auth_supply));
        assert_eq!(tally.snapshot_pool_value(), Some(auth_pool));
        assert_eq!(tally.snapshot_transparent_supply, Some(auth_supply));
        // Duplicate transparent voter rejected.
        assert!(!tally.count_transparent_signal(&t_sig1, auth_supply));
        // Mismatched supply, proposal, version, or snapshot_epoch rejected.
        let mut t_sig2 = t_sig1.clone();
        t_sig2.voter = Address::from_bytes([0x02; 32]);
        assert!(!tally.count_transparent_signal(&t_sig2, auth_supply + 1));
        t_sig2.proposal = [0x99; 32];
        assert!(!tally.count_transparent_signal(&t_sig2, auth_supply));
        t_sig2.proposal = signal.proposal;
        t_sig2.version = signal.version + 1;
        assert!(!tally.count_transparent_signal(&t_sig2, auth_supply));
        t_sig2.version = signal.version;
        t_sig2.snapshot_epoch = EpochId(101);
        assert!(!tally.count_transparent_signal(&t_sig2, auth_supply));
    }

    /// Refusal boundary pins: exact tenth, silence, yes≥no, unspent-at-snapshot params frozen.
    #[test]
    fn refusal_boundaries_are_pinned() {
        const POOL: u128 = 10_000;
        let tenth = POOL * HOLDER_REFUSAL_BPS / 10_000;
        assert_eq!(tenth, 1_000);
        assert!(holders_refuse(0, tenth, POOL));
        assert!(!holders_refuse(0, tenth - 1, POOL));
        assert!(!holders_refuse(0, 0, POOL), "silence is consent");
        assert!(
            !holders_refuse(tenth, tenth, POOL),
            "yes == no is not refuse"
        );
        assert!(holders_refuse(tenth - 1, tenth, POOL));
        assert_eq!(
            holder_snapshot_epoch(EpochId(HOLDER_SNAPSHOT_EPOCHS)),
            EpochId(0)
        );
        assert_eq!(
            holder_snapshot_epoch(EpochId(HOLDER_SNAPSHOT_EPOCHS + 7)),
            EpochId(7)
        );
    }

    #[test]
    fn a_tally_under_the_ten_percent_line_does_not_trip_and_silence_is_not_a_refusal() {
        const POOL: u128 = 1_000_000;
        let line = POOL * HOLDER_REFUSAL_BPS / 10_000;
        assert_eq!(line, 100_000);
        assert!(!holders_refuse(0, line - 1, POOL), "under the 10% line");
        assert!(holders_refuse(0, line, POOL), "at the 10% line");
        assert!(holders_refuse(0, line + 1, POOL), "above the 10% line");
        assert!(!holders_refuse(0, 0, POOL), "silence is not a refusal");
        assert!(!HolderTally::default().refuses(POOL));
    }

    #[test]
    fn holder_signals_exceeding_u64_max_never_truncate() {
        // 50,000,000 XCR in 12-decimal bits (well above u64::MAX ~ 18.45M XCR).
        let huge_note: u128 = 50_000_000u128 * xcr_primitives::BITS_PER_CREDIT;
        assert!(huge_note > u128::from(u64::MAX));
        let huge_pool: u128 = 400_000_000u128 * xcr_primitives::BITS_PER_CREDIT;

        let signal = SealedHolderSignal {
            snapshot_root: [0x12; 32],
            unspent_root: [0x34; 32],
            proposal: [0x56; 32],
            choice: HolderChoiceWire::No,
            value: huge_note,
            signal_nullifier: [0x78; 32],
            version: 2,
            pool_value_at_snapshot: huge_pool,
            proof: vec![0xcd; 32],
        };
        let encoded = encode_holder_signal_op(&signal);
        let decoded = decode_holder_signal_op(&encoded).expect("u128 signal decodes");
        assert_eq!(decoded, signal);
        assert_eq!(decoded.value, huge_note);

        let mut tally = HolderTally::default();
        assert!(count_sealed_holder_signal(&mut tally, &decoded, huge_pool));
        assert_eq!(tally.no_weight, huge_note);
        // 50M / 400M = 12.5% >= 10% -> refuses!
        assert!(tally.refuses(huge_pool));
    }

    #[test]
    fn high06_transparent_and_shielded_denominators_are_separated_and_round_trip() {
        let mut tally = HolderTally::default();
        let small_pool = 100_000u128;
        let large_transparent_supply = 10_000_000u128;

        // A 1% transparent holder (100_000 / 10_000_000) votes No.
        // Under the old denominator-mixing bug, 100_000 was compared against `small_pool` (100_000)
        // and falsely triggered a 100% refusal!
        let t_sig = TransparentHolderSignal {
            voter: Address::from_bytes([0x11; 32]),
            proposal: [0xaa; 32],
            version: 3,
            choice: HolderChoiceWire::No,
            snapshot_balance: Amount::from_bits(100_000),
            snapshot_epoch: EpochId(500),
            signature: vec![0x99; 4],
        };
        assert!(tally.count_transparent_signal(&t_sig, large_transparent_supply));
        assert_eq!(tally.no_weight, 0);
        assert_eq!(tally.transparent_no_weight, 100_000);
        assert!(
            !tally.refuses(small_pool),
            "1% of combined supply (100k / 10.1M) must NEVER trigger a 10% refusal"
        );
        assert!(!tally.refuses_transparent(large_transparent_supply));
        assert!(!tally.refuses_shielded(small_pool));

        // Round-trip via `to_row`/`from_row` MUST preserve transparent weights & metadata!
        let row = tally.to_row(3, small_pool);
        assert_eq!(row.transparent_no_weight, 100_000);
        assert_eq!(
            row.snapshot_transparent_supply,
            Some(large_transparent_supply)
        );
        assert_eq!(row.transparent_context, Some(([0xaa; 32], 3, EpochId(500))));
        let mut restored = HolderTally::from_row(&row);
        assert_eq!(restored.yes_weight, tally.yes_weight);
        assert_eq!(restored.no_weight, tally.no_weight);
        assert_eq!(
            restored.transparent_yes_weight,
            tally.transparent_yes_weight
        );
        assert_eq!(restored.transparent_no_weight, tally.transparent_no_weight);
        assert_eq!(
            restored.snapshot_transparent_supply,
            tally.snapshot_transparent_supply
        );
        assert_eq!(restored.transparent_context(), tally.transparent_context());
        assert_eq!(restored.snapshot_pool_value(), Some(small_pool));
        assert!(!restored.refuses(small_pool));

        // After restart, conflicting transparent supply or epoch MUST still be rejected!
        let mut bad_t_sig = t_sig.clone();
        bad_t_sig.voter = Address::from_bytes([0x22; 32]);
        assert!(!restored.count_transparent_signal(&bad_t_sig, large_transparent_supply + 1));
        bad_t_sig.snapshot_epoch = EpochId(501);
        assert!(!restored.count_transparent_signal(&bad_t_sig, large_transparent_supply));

        // A genuine >= 10% combined refusal (1_010_000 / 10_100_000 = 10%) DOES refuse!
        let big_no = TransparentHolderSignal {
            voter: Address::from_bytes([0x33; 32]),
            proposal: [0xaa; 32],
            version: 3,
            choice: HolderChoiceWire::No,
            snapshot_balance: Amount::from_bits(910_000),
            snapshot_epoch: EpochId(500),
            signature: vec![0x99; 4],
        };
        assert!(restored.count_transparent_signal(&big_no, large_transparent_supply));
        assert!(restored.refuses(small_pool));

        // Statement bytes alignment: 145B `u128` prefix round-trips cleanly.
        let sig = SealedHolderSignal {
            snapshot_root: [1; 32],
            unspent_root: [2; 32],
            proposal: [3; 32],
            choice: HolderChoiceWire::Yes,
            value: u128::from(u64::MAX) + 42,
            signal_nullifier: [4; 32],
            version: 7,
            pool_value_at_snapshot: u128::from(u64::MAX) * 10,
            proof: vec![0xab; 16],
        };
        let stmt = sig.statement_bytes();
        assert_eq!(stmt.len(), 145);
        assert_eq!(
            SealedHolderSignal::parse_statement_bytes(&stmt),
            Some((
                [1; 32],
                [2; 32],
                [3; 32],
                HolderChoiceWire::Yes,
                u128::from(u64::MAX) + 42,
                [4; 32]
            ))
        );
    }

    #[test]
    fn s1_03_one_bit_transparent_signal_never_dilutes_or_defeats_shielded_veto() {
        let pool_value = 1_000_000u128;
        let huge_transparent_supply = 1_000_000_000_000u128; // 1,000,000x larger than pool

        // Shielded holders vote 100% No (or exact 10% No) against the shielded snapshot pool.
        for shielded_no in [100_000u128, pool_value] {
            for attacker_choice in [HolderChoiceWire::Yes, HolderChoiceWire::No] {
                let mut tally = HolderTally::default();
                assert!(tally.count_with_snapshot(
                    [0xaa; 32],
                    shielded_no,
                    false,
                    pool_value,
                    pool_value,
                ));
                assert!(
                    tally.refuses(pool_value),
                    "shielded_no={shielded_no} >= 10% of pool must refuse before transparent vote"
                );

                // Attacker casts a 1-bit transparent signal (either Yes or No).
                let dust_transparent = TransparentHolderSignal {
                    voter: Address::from_bytes([0xee; 32]),
                    proposal: [0x11; 32],
                    version: 4,
                    choice: attacker_choice,
                    snapshot_balance: Amount::from_bits(1),
                    snapshot_epoch: EpochId(200),
                    signature: vec![0x01; 4],
                };
                assert!(tally.count_transparent_signal(&dust_transparent, huge_transparent_supply));

                // 1-bit transparent signal MUST NEVER dilute the shielded veto!
                assert!(tally.refuses_shielded(pool_value));
                assert!(!tally.refuses_transparent(huge_transparent_supply));
                assert!(
                    tally.refuses(pool_value),
                    "1-bit transparent {attacker_choice:?} vote must NEVER defeat a shielded veto"
                );
            }
        }
    }
}
