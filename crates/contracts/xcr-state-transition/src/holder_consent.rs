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

//! Constitutional Holder Consent state transitions (`docs/UPGRADES.md` §12, RPC tags 219-220):
//!
//! - [`submit_holder_signal`] (`NodeRpcRequest::SubmitHolderSignal`): verifies a private ZK
//!   `HolderSignalProof` against `SpentKeyGaps` built strictly from canonical raw RPO pool
//!   nullifiers (`LedgerState::pq_pool_raw_nullifiers`, `C-15`), enforces authoritative
//!   `pool_value_at_snapshot` and `O(log N)` per-(version, nullifier) replay protection via
//!   [`LedgerState::holder_signal_recorded`], and emits `O(1)` [`WalRecord::RecordHolderSignal`].
//! - [`get_holder_tally`] (`NodeRpcRequest::GetHolderTally`): answers the current holder-consent
//!   tally and constitutional refusal predicate (`xcr_consensus::holders_refuse`) for a proposal.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::holder_consent::{
    HOLDER_SIGNAL_OP_DOMAIN, decode_holder_signal_op, holder_signal_op_id, holders_refuse,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::{PublicKey, Signature, chain_domain_hash, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_stark_circuits::association_set_air::try_clean_leaf_in_era;
use xcr_stark_circuits::holder_signal::{
    HolderChoice, HolderSignalProof, HolderSignalStatement, SpentKeyGaps,
    verify_holder_signal_pq128,
};
use xcr_stark_circuits::pool::{NoteTree, digest_bytes, digest_from_bytes, split_global_position};
use xcr_state::{HolderProposalSnapshot, LedgerState, MAX_HOLDER_TALLY_ROWS, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, unchanged};

/// Minimum shielded note weight (in bits) required to submit an anonymous holder-consent signal,
/// preventing zero-cost 1-bit spam (`P-C04`). Combined dynamically with
/// `snapshot_pool_bits / HOLDER_SIGNAL_POOL_FLOOR_DIVISOR` (`0.001%` of snapshot pool, `S2-4.2`).
pub const MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS: u128 = 1_000;

/// Divisor for the dynamic anti-spam holder-signal note-value floor (`snapshot_pool_bits / 100_000`,
/// `S2-4.2`): caps worst-case signal cardinality at `100,000` distinct notes regardless of pool size.
pub const HOLDER_SIGNAL_POOL_FLOOR_DIVISOR: u128 = 100_000;

/// Legacy constant retained for documentation; `O(1)` [`WalRecord::RecordHolderSignal`] removes
/// per-version and global voter caps (`S2-4.2`).
pub const MAX_HOLDER_NULLIFIERS_PER_VERSION: usize = usize::MAX;

/// Precomputed per-epoch holder-consent snapshot context avoiding `O(N log N)` `SpentKeyGaps`
/// rebuilds on every submitted signal (`P-C04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderSnapshotContext {
    pub snapshot_root: [u8; 32],
    pub unspent_root: [u8; 32],
    pub authoritative_pool_value: u128,
    pub min_note_value_bits: u128,
}

impl HolderSnapshotContext {
    /// Constructs a reusable snapshot context from a pinned `snapshot_root` and a cached
    /// [`SpentKeyGaps`] tree (`O(1)` root copy, zero per-signal rebuild).
    #[must_use]
    pub fn from_cached_gaps(
        snapshot_root: [u8; 32],
        gaps: &SpentKeyGaps,
        authoritative_pool_value: u128,
        min_note_value_bits: u128,
    ) -> Self {
        Self {
            snapshot_root,
            unspent_root: digest_bytes(&gaps.root()),
            authoritative_pool_value,
            min_note_value_bits: min_note_value_bits.max(MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS),
        }
    }

    /// Constructs a reusable snapshot context directly from an immutable on-chain
    /// [`HolderProposalSnapshot`] (`RA3-CRIT-03`).
    #[must_use]
    pub fn from_proposal_snapshot(
        snap: &HolderProposalSnapshot,
        min_note_value_bits: u128,
    ) -> Self {
        Self {
            snapshot_root: snap.snapshot_root,
            unspent_root: snap.unspent_root,
            authoritative_pool_value: snap.pool_value_at_snapshot,
            min_note_value_bits: min_note_value_bits.max(MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS),
        }
    }

    /// Derives a reusable snapshot context directly from on-chain `state` using a pre-built
    /// [`SpentKeyGaps`] tree, returning `None` if no authoritative on-chain snapshot root can be
    /// derived (`P-C04`, fail-closed).
    #[must_use]
    pub fn from_ledger_with_gaps(
        state: &LedgerState,
        gaps: &SpentKeyGaps,
        min_note_value_bits: u128,
    ) -> Option<Self> {
        let snapshot_root = derive_onchain_clean_snapshot_root(state)?;
        Some(Self::from_cached_gaps(
            snapshot_root,
            gaps,
            state.pq_pool_balance.bits(),
            min_note_value_bits,
        ))
    }
}

/// Captures the immutable on-chain [`HolderProposalSnapshot`] once when an upgrade signalling
/// proposal `version` opens (`RA3-CRIT-03`), returning both the snapshot struct and the
/// [`WalRecord::SetHolderProposalSnapshot`] WAL record to persist.
///
/// Returns `None` (fail-closed) if `version == 0`, if a snapshot for `version` is already recorded
/// on-chain (immutability), if `state.pq_pool_balance == 0`, or if the on-chain note/nullifier
/// window cannot derive canonical roots.
#[must_use]
pub fn capture_holder_proposal_snapshot(
    state: &LedgerState,
    version: u16,
    snapshot_epoch: EpochId,
) -> Option<(HolderProposalSnapshot, WalRecord)> {
    if version == 0 || state.holder_proposal_snapshot(version).is_some() {
        return None;
    }
    // `RA3-M1`: Refuse snapshot capture if `pq_pool_clean_frontier` still points to an era whose
    // hot nullifiers have already been compacted out of `pq_pool_raw_nullifiers`.
    if state
        .pq_pool_clean_frontier_era()
        .is_some_and(|era| state.is_era_compacted(era))
    {
        return None;
    }
    let pool_value_at_snapshot = state.pq_pool_balance.bits();
    if pool_value_at_snapshot == 0 {
        return None;
    }
    let snapshot_root = derive_onchain_clean_snapshot_root(state)?;
    let gaps = SpentKeyGaps::try_from_pool_nullifier_bytes(state.pq_pool_raw_nullifiers.iter())?;
    let unspent_root = digest_bytes(&gaps.root());
    let snapshot = HolderProposalSnapshot {
        snapshot_root,
        unspent_root,
        pool_value_at_snapshot,
        snapshot_epoch,
    };
    Some((
        snapshot,
        WalRecord::SetHolderProposalSnapshot { version, snapshot },
    ))
}

/// Captures an immutable on-chain [`HolderProposalSnapshot`] for proposal `version` from
/// consensus-pinned `(snapshot_root, unspent_root, pool_value_at_snapshot)` roots (supporting
/// pools whose `pq_pool_total_notes > 4_096` and whose hot `pq_pool_notes` cache has windowed
/// past index `0`, `RA3-CRIT-03`).
#[must_use]
pub fn capture_holder_proposal_snapshot_from_roots(
    state: &LedgerState,
    version: u16,
    snapshot_root: [u8; 32],
    unspent_root: [u8; 32],
    pool_value_at_snapshot: u128,
    snapshot_epoch: EpochId,
) -> Option<(HolderProposalSnapshot, WalRecord)> {
    if version == 0
        || state.holder_proposal_snapshot(version).is_some()
        || snapshot_root == [0u8; 32]
        || unspent_root == [0u8; 32]
        || pool_value_at_snapshot == 0
        || digest_from_bytes(&snapshot_root).is_none()
        || digest_from_bytes(&unspent_root).is_none()
    {
        return None;
    }
    let snapshot = HolderProposalSnapshot {
        snapshot_root,
        unspent_root,
        pool_value_at_snapshot,
        snapshot_epoch,
    };
    Some((
        snapshot,
        WalRecord::SetHolderProposalSnapshot { version, snapshot },
    ))
}

/// Deterministic proposal identifier for deployment `version` used by `GetHolderTally`
/// (`UPGRADES.md` §12).
#[inline]
pub fn holder_proposal_id_for_version(version: u16) -> Hash32 {
    domain_hash(
        HOLDER_SIGNAL_OP_DOMAIN,
        &[b"proposal_version", &version.to_le_bytes()],
    )
}

/// Returns `true` iff `version` currently has an active (open, neither locked-in nor failed)
/// upgrade-signalling window recorded in `state.signal_tally` (`P-C04`).
#[inline]
pub fn is_active_holder_proposal(state: &LedgerState, version: u16) -> bool {
    version > 0
        && state
            .signal_tally
            .rows
            .iter()
            .any(|&(v, _, _, locked_in, failed)| {
                v == version && locked_in.is_none() && failed.is_none()
            })
}

/// Derives the authoritative clean-origin snapshot `NoteTree` root for `HolderSignalAir` proofs
/// directly from on-chain state (`CR-05`):
/// 1. Whenever `state.pq_pool_clean_frontier` is non-empty, computes its `O(32)` canonical root via
///    [`LedgerState::pq_pool_clean_frontier_root`] (which incrementally hashes
///    `try_clean_leaf_in_era(&cm, era, local_pos)` leaves and remains exact past `4,096` notes).
/// 2. Falls back to constructing a `NoteTree` of `try_clean_leaf_in_era` leaves ONLY when
///    `pq_pool_clean_frontier` is empty, `pq_pool_notes_window_start == 0`, and
///    `pq_pool_notes.len() as u64 == pq_pool_total_notes`.
///
/// Fails closed (`None`) otherwise — NEVER falls back to raw-commitment `pq_pool_frontier`,
/// `retired_era_note_roots`, or BLAKE3 `pq_pool_live_root` / `pq_pool_recent_roots`.
pub fn derive_onchain_clean_snapshot_root(state: &LedgerState) -> Option<[u8; 32]> {
    if state.pq_pool_total_notes == 0 {
        return None;
    }
    if !state.pq_pool_clean_frontier.is_empty() {
        if state
            .pq_pool_clean_frontier_era()
            .is_some_and(|era| state.is_era_compacted(era))
        {
            return None;
        }
        return state.pq_pool_clean_frontier_root();
    }
    if state.pq_pool_notes_window_start == 0
        && !state.pq_pool_notes.is_empty()
        && (state.pq_pool_notes.len() as u64) == state.pq_pool_total_notes
    {
        if state.is_era_compacted(0) {
            return None;
        }
        let mut tree = NoteTree::new();
        for (idx, raw_note) in state.pq_pool_notes.iter().enumerate() {
            let cm_bytes = raw_note.get(..32)?;
            let cm = digest_from_bytes(cm_bytes)?;
            let global_pos = u64::try_from(idx).ok()?;
            let (era, local_pos) = split_global_position(global_pos)?;
            let leaf = try_clean_leaf_in_era(&cm, era, local_pos)?;
            tree.append(leaf).ok()?;
        }
        return Some(digest_bytes(&tree.root()));
    }
    None
}

/// Computes the weight-scaled anti-spam minimum fee for a fee-sponsored holder signal submission
/// (`ceil(max(len, 1) / 512) + 8` STARK verification weight units, `P-C04`).
#[inline]
pub fn holder_signal_weight_min_fee(signal_bytes_len: usize, ctx: &Ctx) -> Amount {
    let units = (signal_bytes_len.max(1) as u64)
        .div_ceil(512)
        .max(1)
        .saturating_add(8);
    Amount::from_bits(ctx.min_fee.bits().saturating_mul(u128::from(units)))
}

/// Canonical digest signed by a transparent fee relayer in [`submit_holder_signal_with_fee`].
#[inline]
pub fn holder_signal_fee_digest(
    chain: &ChainDomain,
    op_id: &Hash32,
    payer: &Address,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        HOLDER_SIGNAL_OP_DOMAIN,
        chain,
        &[
            b"fee_sponsor",
            op_id.as_bytes(),
            payer.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Validates and tallies a [`NodeRpcRequest::SubmitHolderSignal`] strictly against the immutable
/// on-chain [`HolderProposalSnapshot`] persisted in `LedgerState::holder_proposal_snapshots`
/// (`RA3-CRIT-03`, `RA3-HIGH-02`, `S2-4.2`), verifying PQ-128 STARK proofs via
/// [`verify_holder_signal_pq128`], enforcing `yes + no <= pool_value_at_snapshot`, and emitting
/// `O(1)` [`WalRecord::RecordHolderSignal`].
///
/// Never recomputes live `NoteTree` or `SpentKeyGaps` on RPC submission: fails closed in `O(1)`
/// when no immutable on-chain `HolderProposalSnapshot` exists for `signal.version`.
pub fn submit_holder_signal(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::SubmitHolderSignal { signal_bytes } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    submit_holder_signal_inner(
        signal_bytes,
        state,
        None,
        None,
        None,
        None,
        MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS,
    )
}

/// Context-aware entrypoint wired by `crate::execute`: checks cheap preconditions first
/// (`RA3-HIGH-02`), binds strictly to the immutable on-chain [`HolderProposalSnapshot`]
/// (`RA3-CRIT-03`), and enforces `max(MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS, ctx.min_fee.bits())`.
pub fn submit_holder_signal_in_ctx(
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::SubmitHolderSignal { signal_bytes } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let min_value = MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS.max(ctx.min_fee.bits());
    submit_holder_signal_inner(signal_bytes, state, None, None, None, None, min_value)
}

/// Validates and tallies a sealed holder signal against a precomputed [`HolderSnapshotContext`]
/// that MUST match the immutable on-chain [`HolderProposalSnapshot`] in `O(1)` time (`P-C04`,
/// `RA3-CRIT-03`).
pub fn submit_holder_signal_with_context(
    signal_bytes: &[u8],
    state: &LedgerState,
    snapshot: &HolderSnapshotContext,
) -> Outcome {
    submit_holder_signal_inner(
        signal_bytes,
        state,
        Some(snapshot.snapshot_root),
        Some(snapshot.unspent_root),
        None,
        Some(snapshot.authoritative_pool_value),
        snapshot.min_note_value_bits,
    )
}

/// Like [`submit_holder_signal_with_context`], additionally requiring a transparent relayer /
/// payer to pay at least [`holder_signal_weight_min_fee`] atomically alongside the tally update
/// (`P-C04`, `RA3-HIGH-02`, `RA3-LOW-01`).
#[allow(clippy::too_many_arguments)]
pub fn submit_holder_signal_with_fee(
    chain: &ChainDomain,
    signal_bytes: &[u8],
    payer: Address,
    payer_pubkey: &PublicKey,
    fee: Amount,
    signature_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
    snapshot: &HolderSnapshotContext,
) -> Outcome {
    let op_id = holder_signal_op_id(signal_bytes);
    let min_fee = holder_signal_weight_min_fee(signal_bytes.len(), ctx);
    if fee < min_fee {
        return reject(
            state,
            op_id,
            "holder signal fee below weight-scaled minimum",
        );
    }
    let fee_digest = holder_signal_fee_digest(chain, &op_id, &payer, fee);
    if !may_act(state, &payer, payer_pubkey)
        || Signature::from_bytes(signature_bytes)
            .is_none_or(|sig| !payer_pubkey.verify(fee_digest.as_bytes(), &sig))
    {
        return reject(state, op_id, "invalid holder signal fee-payer signature");
    }
    let new_payer_bal = match debit_balance_checked(state, &payer, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, op_id, err),
    };
    let mut change = match submit_holder_signal_with_context(signal_bytes, state, snapshot) {
        Outcome::Write(ch) => ch,
        other => return other,
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = Vec::with_capacity(change.records.len() + 1);
    records.push(WalRecord::UpsertLaneOrBundle {
        tx_id: fee_digest,
        lane_update: None,
        order_updates: Vec::new(),
        asset_updates: Vec::new(),
        account_updates: vec![(payer, new_payer_bal)],
        fee_burned: fs.burned,
    });
    records.append(&mut change.records);
    change.records = records;
    change.fees.push(fs);
    Outcome::Write(change)
}

/// Like [`submit_holder_signal`], allowing an epoch-kernel caller to pin an explicit historical
/// `(expected_snapshot_root, expected_unspent_root, authoritative_pool_value)` from
/// `HOLDER_SNAPSHOT_EPOCHS` earlier (`docs/UPGRADES.md` §12), which MUST match the immutable
/// on-chain [`HolderProposalSnapshot`] (`RA3-CRIT-03`).
///
/// **Fail-closed (`P-C04`):** `expected_snapshot_root` MUST be `Some(...)`; passing `None` is
/// unconditionally rejected so no attacker can forge a local `NoteTree`.
pub fn submit_holder_signal_with_snapshot(
    signal_bytes: &[u8],
    state: &LedgerState,
    expected_snapshot_root: Option<[u8; 32]>,
    expected_unspent_root: Option<[u8; 32]>,
    authoritative_pool_value_override: Option<u128>,
) -> Outcome {
    if expected_snapshot_root.is_none() {
        return reject(
            state,
            holder_signal_op_id(signal_bytes),
            "holder signal requires authoritative on-chain snapshot_root",
        );
    }
    submit_holder_signal_inner(
        signal_bytes,
        state,
        expected_snapshot_root,
        expected_unspent_root,
        None,
        authoritative_pool_value_override,
        MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS,
    )
}

/// Like [`submit_holder_signal_with_snapshot`], accepting a reusable cached [`SpentKeyGaps`]
/// reference that MUST match the immutable on-chain [`HolderProposalSnapshot`] (`P-C04`,
/// `RA3-CRIT-03`).
pub fn submit_holder_signal_with_cached_gaps(
    signal_bytes: &[u8],
    state: &LedgerState,
    expected_snapshot_root: Option<[u8; 32]>,
    cached_gaps: Option<&SpentKeyGaps>,
    authoritative_pool_value_override: Option<u128>,
    min_note_value_bits: u128,
) -> Outcome {
    if expected_snapshot_root.is_none() {
        return reject(
            state,
            holder_signal_op_id(signal_bytes),
            "holder signal requires authoritative on-chain snapshot_root",
        );
    }
    submit_holder_signal_inner(
        signal_bytes,
        state,
        expected_snapshot_root,
        None,
        cached_gaps,
        authoritative_pool_value_override,
        min_note_value_bits.max(MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS),
    )
}

#[allow(clippy::too_many_arguments)]
fn submit_holder_signal_inner(
    signal_bytes: &[u8],
    state: &LedgerState,
    expected_snapshot_root: Option<[u8; 32]>,
    expected_unspent_root: Option<[u8; 32]>,
    cached_gaps: Option<&SpentKeyGaps>,
    authoritative_pool_value_override: Option<u128>,
    min_note_value_bits: u128,
) -> Outcome {
    let op_id = holder_signal_op_id(signal_bytes);
    // `RA3-HIGH-02`: Decode and validate ALL cheap preconditions BEFORE any heavy STARK work.
    let Some(signal) = decode_holder_signal_op(signal_bytes) else {
        return reject(state, op_id, "malformed sealed holder signal");
    };
    if signal.version == 0 || signal.value == 0 {
        return reject(
            state,
            op_id,
            "holder signal requires non-zero version and note value",
        );
    }
    // `P-C04(c)`: Gate `signal.version` strictly against an active on-chain signalling proposal.
    if !is_active_holder_proposal(state, signal.version) {
        return reject(
            state,
            op_id,
            "holder signal version does not match an active signalling proposal",
        );
    }
    // `P-C04(a)`: Bind `signal.proposal` strictly to `holder_proposal_id_for_version(signal.version)`
    // so a single note produces at most one signal nullifier per version (kills vote amplification).
    if signal.proposal != holder_proposal_id_for_version(signal.version).0 {
        return reject(
            state,
            op_id,
            "holder signal proposal does not match canonical version proposal id",
        );
    }
    // `P-C04(c)`: Anti-spam minimum note-value floor.
    let min_floor = min_note_value_bits.max(MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS);
    if signal.value < min_floor {
        return reject(
            state,
            op_id,
            "holder signal note value below anti-spam minimum floor",
        );
    }
    let nf_hash = Hash32::from_bytes(signal.signal_nullifier);
    // `S2-4.2`: `O(log N)` replay check against `spent_nullifiers` (and legacy `holder_tally.nullifiers`).
    if state.holder_signal_recorded(signal.version, &nf_hash) {
        return unchanged(state, op_id, Amount::ZERO, "holder signal already counted");
    }

    // Check simultaneous active-deployment row cap BEFORE snapshot/STARK work; `O(1)`
    // `WalRecord::RecordHolderSignal` removes the `1,024`/proposal and `8,192` lifetime caps (`S2-4.2`).
    let existing_row = state
        .holder_tally
        .rows
        .iter()
        .find(|(v, _, _, _)| *v == signal.version)
        .copied();
    if existing_row.is_none() && state.holder_tally.rows.len() >= MAX_HOLDER_TALLY_ROWS {
        return reject(
            state,
            op_id,
            "maximum active holder tally deployments reached",
        );
    }

    // `RA3-CRIT-03`: Require an immutable on-chain `HolderProposalSnapshot` captured ONCE when
    // the proposal opened. Never recompute from live `pq_pool_notes` or `pq_pool_raw_nullifiers`,
    // eliminating self-spend churn amplification, the `> 4,096` note liveness brick, and the
    // `O(N log N)` `SpentKeyGaps` rebuild DoS simultaneously.
    let Some(snap) = state.holder_proposal_snapshot(signal.version) else {
        return reject(
            state,
            op_id,
            "no immutable on-chain HolderProposalSnapshot recorded for proposal version",
        );
    };
    if snap.snapshot_root == [0u8; 32]
        || snap.unspent_root == [0u8; 32]
        || snap.pool_value_at_snapshot == 0
    {
        return reject(
            state,
            op_id,
            "on-chain HolderProposalSnapshot is invalid or empty",
        );
    }
    // `S2-4.2`: Dynamic anti-spam floor `max(MIN_HOLDER_SIGNAL_NOTE_VALUE_BITS, snapshot_pool_bits / 100_000)`
    // stops `< 0.001%` dust-note zero-fee censorship BEFORE heavy STARK verification.
    let dynamic_min_floor =
        min_floor.max(snap.pool_value_at_snapshot / HOLDER_SIGNAL_POOL_FLOOR_DIVISOR);
    if signal.value < dynamic_min_floor {
        return reject(
            state,
            op_id,
            "holder signal note value below dynamic anti-spam minimum floor",
        );
    }

    if let Some(expected_snap) = expected_snapshot_root
        && expected_snap != snap.snapshot_root
    {
        return reject(
            state,
            op_id,
            "caller snapshot_root does not match immutable on-chain HolderProposalSnapshot",
        );
    }
    if let Some(expected_unspent) = expected_unspent_root
        && expected_unspent != snap.unspent_root
    {
        return reject(
            state,
            op_id,
            "caller unspent_root does not match immutable on-chain HolderProposalSnapshot",
        );
    }
    if let Some(gaps) = cached_gaps
        && digest_bytes(&gaps.root()) != snap.unspent_root
    {
        return reject(
            state,
            op_id,
            "cached SpentKeyGaps root does not match immutable on-chain HolderProposalSnapshot",
        );
    }
    if let Some(override_pv) = authoritative_pool_value_override
        && override_pv != snap.pool_value_at_snapshot
    {
        return reject(
            state,
            op_id,
            "caller pool_value_at_snapshot does not match immutable on-chain HolderProposalSnapshot",
        );
    }

    let authoritative_pool_value = snap.pool_value_at_snapshot;
    if signal.pool_value_at_snapshot != authoritative_pool_value
        || signal.value > authoritative_pool_value
    {
        return reject(
            state,
            op_id,
            "holder signal snapshot pool value does not match immutable HolderProposalSnapshot",
        );
    }
    if signal.snapshot_root != snap.snapshot_root {
        return reject(
            state,
            op_id,
            "holder signal snapshot_root does not match immutable HolderProposalSnapshot",
        );
    }
    if signal.unspent_root != snap.unspent_root {
        return reject(
            state,
            op_id,
            "holder signal unspent_root does not match immutable HolderProposalSnapshot",
        );
    }

    // `RA3-CRIT-03`: Strictly cap cumulative `yes_weight + no_weight <= pool_value_at_snapshot`
    // BEFORE running heavy STARK verification.
    let (cur_yes, cur_no) = existing_row.map_or((0, 0), |(_, y, n, _)| (y, n));
    let (next_yes, next_no) = if signal.choice.is_yes() {
        let Some(y) = cur_yes.checked_add(signal.value) else {
            return reject(state, op_id, "holder tally yes weight overflow");
        };
        (y, cur_no)
    } else {
        let Some(n) = cur_no.checked_add(signal.value) else {
            return reject(state, op_id, "holder tally no weight overflow");
        };
        (cur_yes, n)
    };
    let Some(next_total_weight) = next_yes.checked_add(next_no) else {
        return reject(state, op_id, "holder tally total weight overflow");
    };
    if next_total_weight > authoritative_pool_value {
        return reject(
            state,
            op_id,
            "holder tally yes + no weight exceeds pool_value_at_snapshot",
        );
    }

    let Some(snapshot_root) = digest_from_bytes(&signal.snapshot_root) else {
        return reject(state, op_id, "non-canonical holder signal snapshot_root");
    };
    let Some(unspent_root) = digest_from_bytes(&signal.unspent_root) else {
        return reject(state, op_id, "non-canonical holder signal unspent_root");
    };
    let Some(signal_nullifier) = digest_from_bytes(&signal.signal_nullifier) else {
        return reject(state, op_id, "non-canonical holder signal nullifier");
    };
    let Some(choice) = HolderChoice::from_byte(signal.choice.to_byte()) else {
        return reject(state, op_id, "invalid holder signal choice");
    };

    let Some(proof) = HolderSignalProof::from_bytes(&signal.proof) else {
        return reject(state, op_id, "malformed holder signal STARK proof");
    };
    let statement = HolderSignalStatement {
        snapshot_root,
        unspent_root,
        proposal: signal.proposal,
        choice,
        value: signal.value,
        signal_nullifier,
    };
    if verify_holder_signal_pq128(&statement, &proof).is_err() {
        return reject(
            state,
            op_id,
            "holder signal PQ-128 STARK proof verification failed",
        );
    }

    // `S2-4.2`: Emit `O(1)` `WalRecord::RecordHolderSignal` storing the domain-namespaced
    // nullifier in `spent_nullifiers` with zero voter-count brick walls.
    Change::receipt(
        vec![WalRecord::RecordHolderSignal {
            version: signal.version,
            choice_yes: signal.choice.is_yes(),
            weight_bits: signal.value,
            nullifier: nf_hash,
            snapshot_pool_bits: authoritative_pool_value,
        }],
        None,
        op_id,
        Amount::from_bits(signal.value),
        format!(
            "holder consent signal counted for v{} ({}, weight {})",
            signal.version,
            if signal.choice.is_yes() { "yes" } else { "no" },
            Amount::from_bits(signal.value).format_symbolic()
        ),
    )
}

/// Answers [`NodeRpcRequest::GetHolderTally`] with the recorded constitutional holder-consent
/// tally and refusal predicate for `proposal_id`.
pub fn get_holder_tally(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetHolderTally { proposal_id } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let direct_version = if proposal_id.0[2..].iter().all(|&b| b == 0) {
        let v = u16::from_le_bytes([proposal_id.0[0], proposal_id.0[1]]);
        (v > 0).then_some(v)
    } else {
        None
    };
    let matched = state
        .holder_tally
        .rows
        .iter()
        .copied()
        .find(|&(v, _, _, _)| {
            holder_proposal_id_for_version(v) == *proposal_id || direct_version == Some(v)
        });
    match matched {
        Some((version, yes_weight, no_weight, pool_value_at_snapshot)) => {
            let legacy_count = state
                .holder_tally
                .nullifiers
                .iter()
                .filter(|&&(v, _)| v == version)
                .count() as u64;
            let signal_count = if legacy_count > 0 {
                legacy_count
            } else {
                u64::from(yes_weight > 0 || no_weight > 0)
            };
            let refuses = holders_refuse(yes_weight, no_weight, pool_value_at_snapshot);
            Outcome::Answer(NodeRpcResponse::HolderTally {
                found: true,
                proposal_id: *proposal_id,
                version,
                yes_weight,
                no_weight,
                pool_value_at_snapshot,
                transparent_yes_weight: 0,
                transparent_no_weight: 0,
                snapshot_transparent_supply: None,
                signal_count,
                refuses,
            })
        }
        None => Outcome::Answer(NodeRpcResponse::HolderTally {
            found: false,
            proposal_id: *proposal_id,
            version: direct_version.unwrap_or(0),
            yes_weight: 0,
            no_weight: 0,
            pool_value_at_snapshot: 0,
            transparent_yes_weight: 0,
            transparent_no_weight: 0,
            snapshot_transparent_supply: None,
            signal_count: 0,
            refuses: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::holder_consent::{
        HolderChoiceWire, SealedHolderSignal, encode_holder_signal_op,
    };
    use xcr_primitives::EpochId;
    use xcr_stark_circuits::association_set_air::{CleanOriginWitness, clean_leaf};
    use xcr_stark_circuits::holder_signal::{prove_holder_signal, prove_holder_signal_pq128};
    use xcr_stark_circuits::pool::NoteFrontier;
    use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note, digest_bytes, nullifier};
    use xcr_stark_circuits::pool_tx::note_bytes;

    #[test]
    fn holder_signal_verifies_stark_against_raw_pool_nullifiers_updates_tally_and_blocks_replay() {
        let alice = SpendingKey::from_seed(&[0x51; 32]);
        let mut snapshot = NoteTree::new();
        let (note_spent, enc_spent) =
            create_note(&alice.address(), 1_000, b"spent", &[0x21; 32]).unwrap();
        let (note_live, enc_live) =
            create_note(&alice.address(), 5_000, b"live", &[0x22; 32]).unwrap();
        snapshot.append(clean_leaf(&enc_spent.cm, 0)).unwrap();
        snapshot.append(clean_leaf(&enc_live.cm, 1)).unwrap();

        let spent_nf_raw = nullifier(&enc_spent.cm, &alice.nk, 0);
        let spent_nf_bytes = digest_bytes(&spent_nf_raw);
        let _ = note_spent;

        let mut state = LedgerState::new();
        // Seed a funded depositor account so `UpsertPqPool` passes turnstile conservation (`10_000` bits).
        let depositor = xcr_contracts::keys::account_keypair(&[0xD1; 32]);
        let seed_bal = Amount::from_bits(10_000);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: depositor.address(),
                public_key: depositor.public_key(),
                state: xcr_primitives::AccountState::new(seed_bal, seed_bal),
            },
            true,
        );
        // Seed the actual on-chain shielded-pool notes so `derive_onchain_clean_snapshot_root`
        // matches `snapshot.root()`, and open an active signalling window for v2 (`P-C04`).
        state.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32([0xA1; 32]),
                nullifiers: Vec::new(),
                notes: vec![note_bytes(&enc_spent), note_bytes(&enc_live)],
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: seed_bal,
                account_updates: vec![(depositor.address(), Amount::ZERO)],
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(5)),
                rows: vec![(2, 100, 200, None, None)],
            },
            true,
        );
        // Record canonical raw RPO pool nullifier via `RecordPqPoolEraNullifiers` (`C-15`).
        state.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: vec![Hash32::from_bytes(spent_nf_bytes)],
            },
            true,
        );
        assert!(state.pq_pool_raw_nullifiers.contains(&spent_nf_bytes));
        assert_eq!(
            derive_onchain_clean_snapshot_root(&state),
            Some(digest_bytes(&snapshot.root()))
        );

        let gaps = SpentKeyGaps::try_from_pool_nullifier_bytes(state.pq_pool_raw_nullifiers.iter())
            .unwrap();
        let witness = CleanOriginWitness::from_note(
            &note_live,
            alice.ask,
            alice.nk,
            1,
            1,
            snapshot.path(1).unwrap(),
        );
        let proposal = holder_proposal_id_for_version(2);
        let (stmt, proof) = prove_holder_signal_pq128(
            snapshot.root(),
            &gaps,
            &witness,
            proposal.0,
            HolderChoice::No,
            [0x77; 32],
        )
        .expect("prove holder signal pq128");
        let sealed = SealedHolderSignal {
            snapshot_root: digest_bytes(&stmt.snapshot_root),
            unspent_root: digest_bytes(&stmt.unspent_root),
            proposal: stmt.proposal,
            choice: HolderChoiceWire::No,
            value: stmt.value,
            signal_nullifier: digest_bytes(&stmt.signal_nullifier),
            version: 2,
            pool_value_at_snapshot: 10_000,
            proof: proof.to_bytes(),
        };
        let signal_bytes = encode_holder_signal_op(&sealed);
        let req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: signal_bytes.clone(),
        };

        // 0a. BEFORE `SetHolderProposalSnapshot` is persisted, `submit_holder_signal` MUST fail
        // closed (`RA3-CRIT-03`).
        assert!(matches!(
            submit_holder_signal(&req, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // Capture immutable snapshot ONCE when proposal v2 opens.
        let (snap_v2, snap_rec) =
            capture_holder_proposal_snapshot(&state, 2, EpochId(5)).expect("capture snapshot");
        state.apply_in_memory(snap_rec, true);
        assert_eq!(state.holder_proposal_snapshot(2), Some(&snap_v2));
        // Second capture for same version MUST return `None` (immutable!).
        assert!(capture_holder_proposal_snapshot(&state, 2, EpochId(6)).is_none());

        // 0b. `submit_holder_signal_with_snapshot(..., None, ...)` MUST fail closed (`P-C04(b)`).
        assert!(matches!(
            submit_holder_signal_with_snapshot(&signal_bytes, &state, None, None, None),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 0c. Suite-0x01 downgrade (`prove_holder_signal`) MUST be rejected by `verify_holder_signal_pq128`!
        let (legacy_stmt, legacy_proof) = prove_holder_signal(
            snapshot.root(),
            &gaps,
            &witness,
            proposal.0,
            HolderChoice::No,
            [0x78; 32],
        )
        .expect("prove legacy holder signal");
        let legacy_req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: digest_bytes(&legacy_stmt.snapshot_root),
                unspent_root: digest_bytes(&legacy_stmt.unspent_root),
                proposal: legacy_stmt.proposal,
                choice: HolderChoiceWire::No,
                value: legacy_stmt.value,
                signal_nullifier: digest_bytes(&legacy_stmt.signal_nullifier),
                version: 2,
                pool_value_at_snapshot: 10_000,
                proof: legacy_proof.to_bytes(),
            }),
        };
        assert!(matches!(
            submit_holder_signal(&legacy_req, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 1. Valid PQ-128 signal verifies against immutable HolderProposalSnapshot and emits O(1) RecordHolderSignal.
        let Outcome::Write(ch) = submit_holder_signal(&req, &state) else {
            panic!("valid holder signal must write RecordHolderSignal");
        };
        assert!(matches!(
            &ch.records[..],
            [WalRecord::RecordHolderSignal {
                version: 2,
                choice_yes: false,
                weight_bits: 5_000,
                nullifier,
                snapshot_pool_bits: 10_000,
            }] if *nullifier == Hash32::from_bytes(sealed.signal_nullifier)
        ));
        for rec in ch.records {
            state.apply_in_memory(rec, true);
        }

        // 2. GetHolderTally reports 5_000 / 10_000 (50% >= 10%) -> refuses == true!
        let query = NodeRpcRequest::GetHolderTally {
            proposal_id: proposal,
        };
        match get_holder_tally(&query, &state) {
            Outcome::Answer(NodeRpcResponse::HolderTally {
                found,
                version,
                yes_weight,
                no_weight,
                pool_value_at_snapshot,
                signal_count,
                refuses,
                ..
            }) => {
                assert!(found);
                assert_eq!(version, 2);
                assert_eq!(yes_weight, 0);
                assert_eq!(no_weight, 5_000);
                assert_eq!(pool_value_at_snapshot, 10_000);
                assert_eq!(signal_count, 1);
                assert!(refuses);
            }
            other => panic!("expected HolderTally, got {other:?}"),
        }

        // 3. Replaying the exact same signal nullifier is idempotent (unchanged, no double-count).
        assert!(matches!(
            submit_holder_signal(&req, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted: true, .. })
        ));

        // 4. Signal with wrong `unspent_root` (ignoring `spent_nf_bytes`) is REJECTED!
        let empty_gaps = SpentKeyGaps::new(core::iter::empty::<u64>());
        let (bad_stmt, bad_proof) = prove_holder_signal_pq128(
            snapshot.root(),
            &empty_gaps,
            &witness,
            proposal.0,
            HolderChoice::Yes,
            [0x88; 32],
        )
        .unwrap();
        let bad_sealed = SealedHolderSignal {
            snapshot_root: digest_bytes(&bad_stmt.snapshot_root),
            unspent_root: digest_bytes(&bad_stmt.unspent_root),
            proposal: bad_stmt.proposal,
            choice: HolderChoiceWire::Yes,
            value: bad_stmt.value,
            signal_nullifier: [0xEE; 32], // fresh nullifier so we hit unspent_root check
            version: 2,
            pool_value_at_snapshot: 10_000,
            proof: bad_proof.to_bytes(),
        };
        let bad_req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&bad_sealed),
        };
        assert!(matches!(
            submit_holder_signal(&bad_req, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
    }

    #[test]
    fn p_c04_rejects_forged_local_tree_proposal_amplification_inactive_version_and_cap_starvation()
    {
        let alice = SpendingKey::from_seed(&[0x61; 32]);
        let attacker = SpendingKey::from_seed(&[0x62; 32]);

        let (real_note, real_enc) =
            create_note(&alice.address(), 5_000, b"onchain-note", &[0x31; 32]).unwrap();
        let mut onchain_tree = NoteTree::new();
        onchain_tree.append(clean_leaf(&real_enc.cm, 0)).unwrap();

        let mut state = LedgerState::new();
        let depositor = xcr_contracts::keys::account_keypair(&[0xD2; 32]);
        let seed_bal = Amount::from_bits(10_000);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: depositor.address(),
                public_key: depositor.public_key(),
                state: xcr_primitives::AccountState::new(seed_bal, seed_bal),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32([0xC1; 32]),
                nullifiers: Vec::new(),
                notes: vec![note_bytes(&real_enc)],
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: seed_bal,
                account_updates: vec![(depositor.address(), Amount::ZERO)],
                fee_burned: Amount::ZERO,
            },
            true,
        );
        // Active proposal v2, locked-in proposal v3, failed proposal v4, active v5.
        state.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(10)),
                rows: vec![
                    (2, 50, 100, None, None),
                    (3, 90, 100, Some(20), None),
                    (4, 10, 100, None, Some(1_000)),
                    (5, 50, 100, None, None),
                ],
            },
            true,
        );
        let (snap_v2, rec_v2) = capture_holder_proposal_snapshot(&state, 2, EpochId(10)).unwrap();
        state.apply_in_memory(rec_v2, true);
        let (_, rec_v5) = capture_holder_proposal_snapshot(&state, 5, EpochId(10)).unwrap();
        state.apply_in_memory(rec_v5, true);

        let gaps = SpentKeyGaps::try_from_pool_nullifier_bytes(state.pq_pool_raw_nullifiers.iter())
            .unwrap();
        let snap_ctx = HolderSnapshotContext::from_proposal_snapshot(&snap_v2, 1_000);

        // Attack 1 (`P-C04(b)`): 0-XCR attacker builds a fabricated local NoteTree with a fake
        // 10,000-bit note and submits a valid STARK proof against the fake tree -> MUST FAIL!
        let (fake_note, fake_enc) =
            create_note(&attacker.address(), 10_000, b"forged", &[0x99; 32]).unwrap();
        let mut fake_tree = NoteTree::new();
        fake_tree.append(clean_leaf(&fake_enc.cm, 0)).unwrap();
        let fake_witness = CleanOriginWitness::from_note(
            &fake_note,
            attacker.ask,
            attacker.nk,
            0,
            0,
            fake_tree.path(0).unwrap(),
        );
        let prop2 = holder_proposal_id_for_version(2);
        let (fake_stmt, fake_proof) = prove_holder_signal_pq128(
            fake_tree.root(),
            &gaps,
            &fake_witness,
            prop2.0,
            HolderChoice::No,
            [0xAA; 32],
        )
        .unwrap();
        let fake_req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: digest_bytes(&fake_stmt.snapshot_root),
                unspent_root: digest_bytes(&fake_stmt.unspent_root),
                proposal: fake_stmt.proposal,
                choice: HolderChoiceWire::No,
                value: fake_stmt.value,
                signal_nullifier: digest_bytes(&fake_stmt.signal_nullifier),
                version: 2,
                pool_value_at_snapshot: 10_000,
                proof: fake_proof.to_bytes(),
            }),
        };
        assert!(matches!(
            submit_holder_signal(&fake_req, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // Attack 2 (`P-C04(a)`): Real note attempts vote amplification by supplying a mismatched
        // random `signal.proposal` to mint a fresh nullifier under `version = 2` -> MUST FAIL!
        let real_witness = CleanOriginWitness::from_note(
            &real_note,
            alice.ask,
            alice.nk,
            0,
            0,
            onchain_tree.path(0).unwrap(),
        );
        let (amp_stmt, amp_proof) = prove_holder_signal_pq128(
            onchain_tree.root(),
            &gaps,
            &real_witness,
            [0xDE; 32], // NOT `holder_proposal_id_for_version(2)`
            HolderChoice::No,
            [0xAB; 32],
        )
        .unwrap();
        let amp_req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: digest_bytes(&amp_stmt.snapshot_root),
                unspent_root: digest_bytes(&amp_stmt.unspent_root),
                proposal: amp_stmt.proposal,
                choice: HolderChoiceWire::No,
                value: amp_stmt.value,
                signal_nullifier: digest_bytes(&amp_stmt.signal_nullifier),
                version: 2,
                pool_value_at_snapshot: 10_000,
                proof: amp_proof.to_bytes(),
            }),
        };
        assert!(matches!(
            submit_holder_signal(&amp_req, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // Attack 3 (`P-C04(c)`): Signals targeting inactive (v99), locked-in (v3), or failed (v4)
        // proposals MUST be rejected immediately!
        for bad_ver in [3u16, 4u16, 99u16] {
            let p = holder_proposal_id_for_version(bad_ver);
            let bad_ver_bytes = encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: snap_ctx.snapshot_root,
                unspent_root: snap_ctx.unspent_root,
                proposal: p.0,
                choice: HolderChoiceWire::No,
                value: 5_000,
                signal_nullifier: [0x11; 32],
                version: bad_ver,
                pool_value_at_snapshot: 10_000,
                proof: vec![0x01; 16],
            });
            assert!(matches!(
                submit_holder_signal_with_context(&bad_ver_bytes, &state, &snap_ctx),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                })
            ));
        }

        // Attack 4 (`S2-4.2`): Recording > 1,024 distinct holder signals on v2 via `O(1)`
        // `RecordHolderSignal` neither starves v5 NOR bricks v2 at 1,024!
        let mut high_turnout = state.clone();
        // Bump snapshot pool value on v2 so 1,100 votes fit within `pool_value_at_snapshot`.
        let mut big_snap_v2 = snap_v2;
        big_snap_v2.pool_value_at_snapshot = 10_000_000;
        high_turnout
            .holder_proposal_snapshots
            .insert(2, big_snap_v2);
        for i in 0..1_100u64 {
            let mut nf = [0u8; 32];
            nf[..8].copy_from_slice(&(i + 1).to_le_bytes());
            high_turnout.apply_in_memory(
                WalRecord::RecordHolderSignal {
                    version: 2,
                    choice_yes: true,
                    weight_bits: 1_000,
                    nullifier: Hash32(nf),
                    snapshot_pool_bits: 10_000_000,
                },
                true,
            );
        }
        let prop5 = holder_proposal_id_for_version(5);
        let (v5_stmt, v5_proof) = prove_holder_signal_pq128(
            onchain_tree.root(),
            &gaps,
            &real_witness,
            prop5.0,
            HolderChoice::Yes,
            [0xAC; 32],
        )
        .unwrap();
        let v5_bytes = encode_holder_signal_op(&SealedHolderSignal {
            snapshot_root: digest_bytes(&v5_stmt.snapshot_root),
            unspent_root: digest_bytes(&v5_stmt.unspent_root),
            proposal: v5_stmt.proposal,
            choice: HolderChoiceWire::Yes,
            value: v5_stmt.value,
            signal_nullifier: digest_bytes(&v5_stmt.signal_nullifier),
            version: 5,
            pool_value_at_snapshot: 10_000,
            proof: v5_proof.to_bytes(),
        });
        let Outcome::Write(v5_ch) =
            submit_holder_signal_with_context(&v5_bytes, &high_turnout, &snap_ctx)
        else {
            panic!("active v5 signal must succeed even with > 1,024 votes on v2");
        };
        assert!(!v5_ch.records.is_empty());

        // Meanwhile v2 ALSO accepts the 1,101st distinct vote cleanly (`S2-4.2`)!
        let (v2_stmt, v2_proof) = prove_holder_signal_pq128(
            onchain_tree.root(),
            &gaps,
            &real_witness,
            prop2.0,
            HolderChoice::No,
            [0xAD; 32],
        )
        .unwrap();
        let v2_bytes = encode_holder_signal_op(&SealedHolderSignal {
            snapshot_root: digest_bytes(&v2_stmt.snapshot_root),
            unspent_root: digest_bytes(&v2_stmt.unspent_root),
            proposal: v2_stmt.proposal,
            choice: HolderChoiceWire::No,
            value: v2_stmt.value,
            signal_nullifier: digest_bytes(&v2_stmt.signal_nullifier),
            version: 2,
            pool_value_at_snapshot: 10_000_000,
            proof: v2_proof.to_bytes(),
        });
        let big_snap_ctx = HolderSnapshotContext::from_proposal_snapshot(&big_snap_v2, 1_000);
        let Outcome::Write(v2_ch) =
            submit_holder_signal_with_context(&v2_bytes, &high_turnout, &big_snap_ctx)
        else {
            panic!("v2 must accept > 1,024 signals via O(1) RecordHolderSignal");
        };
        for rec in v2_ch.records {
            high_turnout.apply_in_memory(rec, true);
        }
        assert!(
            high_turnout
                .holder_signal_recorded(2, &Hash32(digest_bytes(&v2_stmt.signal_nullifier)))
        );
    }

    #[test]
    fn ra3_crit03_high02_immutable_snapshot_blocks_self_churn_enforces_cap_and_survives_windowing()
    {
        let alice = SpendingKey::from_seed(&[0x71; 32]);
        let (note0, enc0) = create_note(&alice.address(), 6_000, b"n0", &[0x41; 32]).unwrap();
        let mut snap_tree = NoteTree::new();
        snap_tree.append(clean_leaf(&enc0.cm, 0)).unwrap();

        let mut state = LedgerState::new();
        let depositor = xcr_contracts::keys::account_keypair(&[0xD3; 32]);
        let pool_bal = Amount::from_bits(6_000);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: depositor.address(),
                public_key: depositor.public_key(),
                state: xcr_primitives::AccountState::new(pool_bal, pool_bal),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32([0xE1; 32]),
                nullifiers: Vec::new(),
                notes: vec![note_bytes(&enc0)],
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: pool_bal,
                account_updates: vec![(depositor.address(), Amount::ZERO)],
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(20)),
                rows: vec![(7, 50, 100, None, None)],
            },
            true,
        );

        // Capture immutable snapshot ONCE at epoch 20 (`N_0` is the sole note at snapshot).
        let (snap_v7, snap_rec) =
            capture_holder_proposal_snapshot(&state, 7, EpochId(20)).expect("snapshot v7");
        state.apply_in_memory(snap_rec, true);

        let gaps_at_snap =
            SpentKeyGaps::try_from_pool_nullifier_bytes(state.pq_pool_raw_nullifiers.iter())
                .unwrap();
        let prop7 = holder_proposal_id_for_version(7);

        // Vote #1 with `N_0` against immutable snapshot succeeds!
        let w0 = CleanOriginWitness::from_note(
            &note0,
            alice.ask,
            alice.nk,
            0,
            0,
            snap_tree.path(0).unwrap(),
        );
        let (s0, p0) = prove_holder_signal_pq128(
            snap_tree.root(),
            &gaps_at_snap,
            &w0,
            prop7.0,
            HolderChoice::No,
            [0x51; 32],
        )
        .unwrap();
        let req0 = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: digest_bytes(&s0.snapshot_root),
                unspent_root: digest_bytes(&s0.unspent_root),
                proposal: s0.proposal,
                choice: HolderChoiceWire::No,
                value: s0.value,
                signal_nullifier: digest_bytes(&s0.signal_nullifier),
                version: 7,
                pool_value_at_snapshot: 6_000,
                proof: p0.to_bytes(),
            }),
        };
        let Outcome::Write(ch0) = submit_holder_signal(&req0, &state) else {
            panic!("first vote with N_0 must succeed");
        };
        for rec in ch0.records {
            state.apply_in_memory(rec, true);
        }

        // (i) Self-spend churn attack: Alice spends `N_0 -> N_1` AFTER snapshot capture, adding
        // `N_1` to live `pq_pool_notes` and `nf(N_0)` to live `pq_pool_raw_nullifiers`.
        // Trying to vote a SECOND time with `N_1` against the updated live tree MUST FAIL!
        let (note1, enc1) = create_note(&alice.address(), 6_000, b"n1", &[0x42; 32]).unwrap();
        let nf0_bytes = digest_bytes(&nullifier(&enc0.cm, &alice.nk, 0));
        state.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32([0xE2; 32]),
                nullifiers: vec![xcr_state::pq_nullifier_key(&nf0_bytes)],
                notes: vec![note_bytes(&enc1)],
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: pool_bal,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: vec![Hash32(nf0_bytes)],
            },
            true,
        );
        let mut live_tree = snap_tree.clone();
        live_tree.append(clean_leaf(&enc1.cm, 1)).unwrap();
        let live_gaps =
            SpentKeyGaps::try_from_pool_nullifier_bytes(state.pq_pool_raw_nullifiers.iter())
                .unwrap();
        let w1 = CleanOriginWitness::from_note(
            &note1,
            alice.ask,
            alice.nk,
            1,
            1,
            live_tree.path(1).unwrap(),
        );
        let (s1, p1) = prove_holder_signal_pq128(
            live_tree.root(),
            &live_gaps,
            &w1,
            prop7.0,
            HolderChoice::No,
            [0x52; 32],
        )
        .unwrap();
        let req1 = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: digest_bytes(&s1.snapshot_root),
                unspent_root: digest_bytes(&s1.unspent_root),
                proposal: s1.proposal,
                choice: HolderChoiceWire::No,
                value: s1.value,
                signal_nullifier: digest_bytes(&s1.signal_nullifier),
                version: 7,
                pool_value_at_snapshot: 6_000,
                proof: p1.to_bytes(),
            }),
        };
        assert!(
            matches!(
                submit_holder_signal(&req1, &state),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("HolderProposalSnapshot")
            ),
            "post-snapshot self-spend note N_1 must be rejected against immutable snapshot"
        );

        // (ii) Cumulative `yes + no > pool_value_at_snapshot` fails closed BEFORE STARK verify!
        let over_cap_req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: snap_v7.snapshot_root,
                unspent_root: snap_v7.unspent_root,
                proposal: prop7.0,
                choice: HolderChoiceWire::Yes,
                value: 1_000, // 6_000 already tallied + 1_000 = 7_000 > 6_000!
                signal_nullifier: [0x99; 32],
                version: 7,
                pool_value_at_snapshot: 6_000,
                proof: vec![0xFF; 16], // deliberately malformed proof: must fail BEFORE STARK!
            }),
        };
        assert!(
            matches!(
                submit_holder_signal(&over_cap_req, &state),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("yes + no")
            ),
            "yes + no > pool_value_at_snapshot must fail closed before STARK verify"
        );

        // (iii) Garbage / malformed RPCs fail cheaply without touching note/gap trees!
        let garbage_req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        assert!(matches!(
            submit_holder_signal(&garbage_req, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("malformed")
        ));

        // (iv) Voting still succeeds cleanly when `pq_pool_total_notes > 4_096` (hot note window
        // moved past index 0), and an empty `pq_pool_clean_frontier` with windowed notes fails
        // closed (`CR-05`).
        let mut windowed_state = state.clone();
        windowed_state.holder_tally.rows.clear();
        windowed_state.holder_tally.nullifiers.clear();
        windowed_state.spent_nullifiers.clear();
        windowed_state.pq_pool_total_notes = 5_000;
        windowed_state.pq_pool_notes_window_start = 904;
        windowed_state.pq_pool_clean_frontier.clear();
        assert!(
            derive_onchain_clean_snapshot_root(&windowed_state).is_none(),
            "sanity: empty clean frontier + windowed notes must fail closed"
        );
        let Outcome::Write(win_ch) = submit_holder_signal(&req0, &windowed_state) else {
            panic!("holder signal must still succeed when pq_pool_total_notes > 4_096");
        };
        assert!(matches!(
            &win_ch.records[..],
            [WalRecord::RecordHolderSignal {
                version: 7,
                choice_yes: false,
                weight_bits: 6_000,
                snapshot_pool_bits: 6_000,
                ..
            }]
        ));
    }

    #[test]
    fn s2_4_2_dynamic_note_floor_and_post_4096_note_snapshot_capture_work_cleanly() {
        let alice = SpendingKey::from_seed(&[0x91; 32]);
        let (_note, enc) = create_note(&alice.address(), 5_000, b"big-pool", &[0x92; 32]).unwrap();

        let mut state = LedgerState::new();
        // Raw-cm `pq_pool_frontier` alone MUST NEVER be returned as a clean snapshot root (`CR-05`).
        let mut raw_frontier = NoteFrontier::default();
        raw_frontier.append(enc.cm).unwrap();
        state.pq_pool_balance = Amount::from_credits(100_000).unwrap(); // 10^17 bits -> floor = 10^12 bits (1 XCR)
        state.pq_pool_total_notes = 10_000;
        state.pq_pool_notes_window_start = 5_904;
        state.pq_pool_frontier = raw_frontier.to_bytes();
        assert!(
            derive_onchain_clean_snapshot_root(&state).is_none(),
            "CR-05: raw-cm pq_pool_frontier must never be used for HolderSignalAir snapshot roots"
        );

        // Build a non-empty incremental clean-origin `pq_pool_clean_frontier` simulating > 4,096 notes.
        let mut clean_frontier = NoteFrontier::default();
        let clean_leaf0 = try_clean_leaf_in_era(&enc.cm, 0, 0).unwrap();
        clean_frontier.append(clean_leaf0).unwrap();
        let expected_frontier_root = digest_bytes(&clean_frontier.root());
        state.pq_pool_clean_frontier = clean_frontier.to_bytes();
        state.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(30)),
                rows: vec![(9, 100, 200, None, None)],
            },
            true,
        );

        // 1. `derive_onchain_clean_snapshot_root` AND `capture_holder_proposal_snapshot` MUST
        //    succeed from `pq_pool_clean_frontier` even after `pq_pool_notes_window_start != 0`!
        assert_eq!(
            derive_onchain_clean_snapshot_root(&state),
            Some(expected_frontier_root)
        );
        let (snap_v9, snap_rec) =
            capture_holder_proposal_snapshot(&state, 9, EpochId(30)).expect("post-4096 snapshot");
        assert_eq!(snap_v9.snapshot_root, expected_frontier_root);
        assert_eq!(snap_v9.pool_value_at_snapshot, state.pq_pool_balance.bits());
        state.apply_in_memory(snap_rec, true);

        // 2. Dynamic minimum note value (`snapshot_pool_bits / 100_000 = 1 XCR = 10^12 bits`)
        //    rejects `< 0.002 XCR` dust signals BEFORE STARK verification!
        let dust_signal = encode_holder_signal_op(&SealedHolderSignal {
            snapshot_root: snap_v9.snapshot_root,
            unspent_root: snap_v9.unspent_root,
            proposal: holder_proposal_id_for_version(9).0,
            choice: HolderChoiceWire::No,
            value: 5_000, // above static 1_000, but far below 10^17 / 100_000 = 10^12!
            signal_nullifier: [0x9A; 32],
            version: 9,
            pool_value_at_snapshot: snap_v9.pool_value_at_snapshot,
            proof: vec![0x01; 16],
        });
        let dust_req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: dust_signal,
        };
        assert!(matches!(
            submit_holder_signal(&dust_req, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("dynamic anti-spam")
        ));
    }

    #[test]
    fn w1e_cr05_clean_snapshot_root_and_real_stark_proof_succeed_past_4096_notes() {
        let alice = SpendingKey::from_seed(&[0xB1; 32]);
        let (alice_note, alice_enc) =
            create_note(&alice.address(), 50_000, b"alice-4096+", &[0xB2; 32]).unwrap();
        let mut clean_tree = NoteTree::new();
        clean_tree
            .append(try_clean_leaf_in_era(&alice_enc.cm, 0, 0).unwrap())
            .unwrap();

        let total_notes: usize = 4_098; // strictly > MAX_HOT_POOL_NOTE_CIPHERTEXTS (4,096)
        let mut encoded_notes = Vec::with_capacity(total_notes);
        encoded_notes.push(note_bytes(&alice_enc));
        for idx in 1..total_notes {
            let mut cm_bytes = [0u8; 32];
            cm_bytes[0..8].copy_from_slice(&(idx as u64 + 1).to_le_bytes());
            // Keep limbs well below Goldilocks modulus `P` so `digest_from_bytes` always succeeds.
            let cm = digest_from_bytes(&cm_bytes).unwrap();
            let leaf = try_clean_leaf_in_era(&cm, 0, idx as u32).unwrap();
            clean_tree.append(leaf).unwrap();
            encoded_notes.push(cm_bytes.to_vec());
        }

        let mut state = LedgerState::new();
        let depositor = xcr_contracts::keys::account_keypair(&[0xB3; 32]);
        let pool_bal = Amount::from_bits(50_000);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: depositor.address(),
                public_key: depositor.public_key(),
                state: xcr_primitives::AccountState::new(pool_bal, pool_bal),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32([0xB4; 32]),
                nullifiers: Vec::new(),
                notes: encoded_notes,
                roots: vec![Hash32([0xB5; 32])],
                frontier: Vec::new(),
                new_pool_balance: pool_bal,
                account_updates: vec![(depositor.address(), Amount::ZERO)],
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(40)),
                rows: vec![(11, 50, 100, None, None)],
            },
            true,
        );

        assert_eq!(state.pq_pool_total_notes, total_notes as u64);
        assert_eq!(
            state.pq_pool_notes_window_start, 2,
            "hot ciphertext window must have slid past index 0 (> 4,096 notes)"
        );
        assert!(!state.pq_pool_clean_frontier.is_empty());

        let derived_root = derive_onchain_clean_snapshot_root(&state)
            .expect("CR-05: derive_onchain_clean_snapshot_root must succeed past 4,096 notes");
        assert_eq!(derived_root, digest_bytes(&clean_tree.root()));

        let (snap_v11, snap_rec) =
            capture_holder_proposal_snapshot(&state, 11, EpochId(40)).expect("snapshot v11");
        assert_eq!(snap_v11.snapshot_root, derived_root);
        state.apply_in_memory(snap_rec, true);

        // Verify a REAL PQ-128 `HolderSignalAir` STARK proof for note #0 against the post-4096 root!
        let gaps = SpentKeyGaps::try_from_pool_nullifier_bytes(state.pq_pool_raw_nullifiers.iter())
            .unwrap();
        let witness = CleanOriginWitness::from_note(
            &alice_note,
            alice.ask,
            alice.nk,
            0,
            0,
            clean_tree.path(0).unwrap(),
        );
        let prop11 = holder_proposal_id_for_version(11);
        let (stmt, proof) = prove_holder_signal_pq128(
            clean_tree.root(),
            &gaps,
            &witness,
            prop11.0,
            HolderChoice::No,
            [0xB6; 32],
        )
        .unwrap();
        let req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: digest_bytes(&stmt.snapshot_root),
                unspent_root: digest_bytes(&stmt.unspent_root),
                proposal: stmt.proposal,
                choice: HolderChoiceWire::No,
                value: stmt.value,
                signal_nullifier: digest_bytes(&stmt.signal_nullifier),
                version: 11,
                pool_value_at_snapshot: 50_000,
                proof: proof.to_bytes(),
            }),
        };
        let Outcome::Write(ch) = submit_holder_signal(&req, &state) else {
            panic!("CR-05: real HolderSignalAir STARK proof must verify past 4,096 notes");
        };
        assert!(!ch.records.is_empty());

        // Never fall back to raw-cm frontier, retired era roots, live root, or recent roots!
        let mut no_clean = state.clone();
        no_clean.pq_pool_clean_frontier.clear();
        let mut raw_f = NoteFrontier::default();
        raw_f.append(alice_enc.cm).unwrap();
        no_clean.pq_pool_frontier = raw_f.to_bytes();
        no_clean.pq_pool_live_root = Some(Hash32([0xB7; 32]));
        no_clean.pq_pool_recent_roots.push_back(Hash32([0xB8; 32]));
        assert!(
            derive_onchain_clean_snapshot_root(&no_clean).is_none(),
            "CR-05: must fail closed instead of falling back to raw-cm or BLAKE3 roots"
        );
    }

    #[test]
    fn ra1_c1_unspent_gap_root_matches_stark_circuit_and_verifies_in_ctx_past_4096_notes() {
        use xcr_consensus::{NetworkProfile, RuleSchedule};

        // 1. Bit-identity check between `xcr_state::compute_holder_signal_unspent_gap_root` and
        //    `SpentKeyGaps::try_from_pool_nullifier_bytes(...).root()` for empty AND populated
        //    nullifier sets (including real RPO nullifiers, unsorted order, and duplicates).
        let empty_state_root =
            xcr_state::compute_holder_signal_unspent_gap_root(core::iter::empty::<&[u8; 32]>());
        let empty_circuit_gaps =
            SpentKeyGaps::try_from_pool_nullifier_bytes(core::iter::empty::<&[u8; 32]>())
                .expect("empty SpentKeyGaps");
        assert_eq!(
            empty_state_root,
            digest_bytes(&empty_circuit_gaps.root()),
            "RA1-C1: empty unspent gap root must be bit-identical across xcr-state and xcr-stark-circuits"
        );

        let alice = SpendingKey::from_seed(&[0xC1; 32]);
        let bob = SpendingKey::from_seed(&[0xC2; 32]);
        let note_value_u64: u64 = u64::try_from(Amount::from_credits(1).unwrap().bits()).unwrap();
        let note_value = u128::from(note_value_u64);
        let (_spent0, enc_spent0) =
            create_note(&alice.address(), note_value_u64, b"spent-0", &[0xC3; 32]).unwrap();
        let (alice_live, enc_live) =
            create_note(&alice.address(), note_value_u64, b"live-1", &[0xC4; 32]).unwrap();
        let (_spent2, enc_spent2) =
            create_note(&bob.address(), note_value_u64, b"spent-2", &[0xC5; 32]).unwrap();

        let nf_spent0 = digest_bytes(&nullifier(&enc_spent0.cm, &alice.nk, 0));
        let nf_spent2 = digest_bytes(&nullifier(&enc_spent2.cm, &bob.nk, 2));
        let populated = [&nf_spent2, &nf_spent0, &nf_spent2];
        let populated_state_root = xcr_state::compute_holder_signal_unspent_gap_root(populated);
        let populated_circuit_gaps =
            SpentKeyGaps::try_from_pool_nullifier_bytes(populated).expect("populated SpentKeyGaps");
        assert_eq!(
            populated_state_root,
            digest_bytes(&populated_circuit_gaps.root()),
            "RA1-C1: populated unspent gap root must be bit-identical across xcr-state and xcr-stark-circuits"
        );
        assert_ne!(populated_state_root, empty_state_root);

        // 2. End-to-end STARK proof past 4,096 notes using `HolderProposalSnapshot` built directly
        //    from `derive_onchain_clean_snapshot_root(&state)` and
        //    `xcr_state::compute_holder_signal_unspent_gap_root(state.pq_pool_raw_nullifiers.iter())`,
        //    verified through `submit_holder_signal_in_ctx`!
        let mut clean_tree = NoteTree::new();
        clean_tree
            .append(try_clean_leaf_in_era(&enc_spent0.cm, 0, 0).unwrap())
            .unwrap();
        clean_tree
            .append(try_clean_leaf_in_era(&enc_live.cm, 0, 1).unwrap())
            .unwrap();
        clean_tree
            .append(try_clean_leaf_in_era(&enc_spent2.cm, 0, 2).unwrap())
            .unwrap();

        let total_notes: usize = 4_099; // strictly > MAX_HOT_POOL_NOTE_CIPHERTEXTS (4,096)
        let mut encoded_notes = Vec::with_capacity(total_notes);
        encoded_notes.push(note_bytes(&enc_spent0));
        encoded_notes.push(note_bytes(&enc_live));
        encoded_notes.push(note_bytes(&enc_spent2));
        for idx in 3..total_notes {
            let mut cm_bytes = [0u8; 32];
            cm_bytes[0..8].copy_from_slice(&(idx as u64 + 100).to_le_bytes());
            let cm = digest_from_bytes(&cm_bytes).unwrap();
            clean_tree
                .append(try_clean_leaf_in_era(&cm, 0, idx as u32).unwrap())
                .unwrap();
            encoded_notes.push(cm_bytes.to_vec());
        }

        let mut state = LedgerState::new();
        let depositor = xcr_contracts::keys::account_keypair(&[0xC6; 32]);
        let pool_bal = Amount::from_credits(3).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: depositor.address(),
                public_key: depositor.public_key(),
                state: xcr_primitives::AccountState::new(pool_bal, pool_bal),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32([0xC7; 32]),
                nullifiers: Vec::new(),
                notes: encoded_notes,
                roots: vec![Hash32([0xC8; 32])],
                frontier: Vec::new(),
                new_pool_balance: pool_bal,
                account_updates: vec![(depositor.address(), Amount::ZERO)],
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: Vec::new(),
                raw_nullifiers: vec![Hash32(nf_spent0), Hash32(nf_spent2)],
            },
            true,
        );
        let proposal_version = 12u16;
        state.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(50)),
                rows: vec![(proposal_version, 50, 100, None, None)],
            },
            true,
        );
        assert_eq!(state.pq_pool_total_notes, total_notes as u64);
        assert_eq!(state.pq_pool_notes_window_start, 3);

        let derived_clean_root = derive_onchain_clean_snapshot_root(&state)
            .expect("clean snapshot root must derive past 4,096 notes");
        let computed_unspent_root =
            xcr_state::compute_holder_signal_unspent_gap_root(state.pq_pool_raw_nullifiers.iter());
        let gaps = SpentKeyGaps::try_from_pool_nullifier_bytes(state.pq_pool_raw_nullifiers.iter())
            .expect("SpentKeyGaps from state.pq_pool_raw_nullifiers");
        assert_eq!(derived_clean_root, digest_bytes(&clean_tree.root()));
        assert_eq!(computed_unspent_root, digest_bytes(&gaps.root()));

        let snapshot = HolderProposalSnapshot {
            snapshot_root: derived_clean_root,
            unspent_root: computed_unspent_root,
            pool_value_at_snapshot: state.pq_pool_balance.bits(),
            snapshot_epoch: EpochId(50),
        };
        state.apply_in_memory(
            WalRecord::SetHolderProposalSnapshot {
                version: proposal_version,
                snapshot,
            },
            true,
        );

        let witness = CleanOriginWitness::from_note(
            &alice_live,
            alice.ask,
            alice.nk,
            1,
            1,
            clean_tree.path(1).unwrap(),
        );
        let prop_id = holder_proposal_id_for_version(proposal_version);
        let (stmt, proof) = prove_holder_signal_pq128(
            clean_tree.root(),
            &gaps,
            &witness,
            prop_id.0,
            HolderChoice::No,
            [0xC9; 32],
        )
        .expect("real prove_holder_signal_pq128 proof must succeed");
        assert_eq!(digest_bytes(&stmt.snapshot_root), snapshot.snapshot_root);
        assert_eq!(digest_bytes(&stmt.unspent_root), snapshot.unspent_root);

        let req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: digest_bytes(&stmt.snapshot_root),
                unspent_root: digest_bytes(&stmt.unspent_root),
                proposal: stmt.proposal,
                choice: HolderChoiceWire::No,
                value: stmt.value,
                signal_nullifier: digest_bytes(&stmt.signal_nullifier),
                version: proposal_version,
                pool_value_at_snapshot: snapshot.pool_value_at_snapshot,
                proof: proof.to_bytes(),
            }),
        };
        let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(50)), 1_900_000_000);
        let Outcome::Write(ch) = submit_holder_signal_in_ctx(&req, &state, &ctx) else {
            panic!(
                "RA1-C1: real PQ-128 STARK proof against xcr_state::compute_holder_signal_unspent_gap_root must verify through submit_holder_signal_in_ctx past 4,096 notes"
            );
        };
        assert!(matches!(
            &ch.records[..],
            [WalRecord::RecordHolderSignal {
                version,
                choice_yes: false,
                weight_bits,
                snapshot_pool_bits,
                ..
            }] if *version == proposal_version
                && *weight_bits == note_value
                && *snapshot_pool_bits == pool_bal.bits()
        ));
        for rec in ch.records {
            state.apply_in_memory(rec, true);
        }
        match get_holder_tally(
            &NodeRpcRequest::GetHolderTally {
                proposal_id: prop_id,
            },
            &state,
        ) {
            Outcome::Answer(NodeRpcResponse::HolderTally {
                found: true,
                version,
                no_weight,
                pool_value_at_snapshot,
                refuses: true,
                ..
            }) => {
                assert_eq!(version, proposal_version);
                assert_eq!(no_weight, note_value);
                assert_eq!(pool_value_at_snapshot, pool_bal.bits());
            }
            other => panic!("expected updated HolderTally with refuses=true, got {other:?}"),
        }
    }

    #[test]
    fn ra3_m1_spent_era0_notes_cannot_capture_snapshot_or_vote_after_compact_retired_era() {
        use xcr_consensus::{NetworkProfile, RuleSchedule};
        use xcr_state::{PQ_POOL_ERA_CAPACITY, pq_nullifier_key};

        // Construct a real Era 0 note held by Alice that was ALREADY SPENT in Era 0, then roll
        // Era 0 across `PQ_POOL_ERA_CAPACITY` (`2^32`) with 0 notes in Era 1 yet.
        let alice = SpendingKey::from_seed(&[0xD1; 32]);
        let note_value_u64: u64 = u64::try_from(Amount::from_credits(2).unwrap().bits()).unwrap();
        let (alice_spent_note, alice_spent_enc) = create_note(
            &alice.address(),
            note_value_u64,
            b"alice-spent-era0",
            &[0xD2; 32],
        )
        .unwrap();
        let alice_raw_nf = digest_bytes(&nullifier(&alice_spent_enc.cm, &alice.nk, 0));
        let alice_keyed_nf = pq_nullifier_key(&alice_raw_nf);

        // Build a matching depth-32 clean tree containing Alice's spent note at Era 0 index 0 and
        // materialize its frontier into `state` at exact `2^32 - 1` before appending the final
        // Era 0 note (preserving Era 0's completed clean frontier across rollover).
        let mut clean_tree = NoteTree::new();
        clean_tree
            .append(try_clean_leaf_in_era(&alice_spent_enc.cm, 0, 0).unwrap())
            .unwrap();
        let mut pre_rollover_cf = vec![0u8; xcr_state::PQ_POOL_FRONTIER_ENCODED_LEN];
        pre_rollover_cf[0..8].copy_from_slice(&(PQ_POOL_ERA_CAPACITY - 1).to_le_bytes());
        let leaf0_bytes = digest_bytes(&try_clean_leaf_in_era(&alice_spent_enc.cm, 0, 0).unwrap());
        pre_rollover_cf[8..40].copy_from_slice(&leaf0_bytes);

        let mut state = LedgerState::new();
        let depositor = xcr_contracts::keys::account_keypair(&[0xD3; 32]);
        let pool_bal = Amount::from_credits(2).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: depositor.address(),
                public_key: depositor.public_key(),
                state: xcr_primitives::AccountState::new(pool_bal, pool_bal),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::SetPqPoolMeta {
                total_notes: PQ_POOL_ERA_CAPACITY - 1,
                active_era: 0,
                note_acc: Hash32([0xD4; 32]),
                backup_root_384: [0xD5; 48],
                retired_era_note_roots: Vec::new(),
                retired_era_nullifier_roots: Vec::new(),
                revival_nullifiers: Vec::new(),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::SetPqPoolCleanFrontier {
                frontier: pre_rollover_cf,
            },
            true,
        );
        let era0_frozen_root = Hash32([0xD6; 32]);
        let mut final_note = vec![0u8; 64];
        final_note[0] = 0x11;
        final_note[8] = 0x22;
        final_note[16] = 0x33;
        final_note[24] = 0x44;
        state.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32([0xD7; 32]),
                nullifiers: Vec::new(),
                notes: vec![final_note],
                roots: vec![era0_frozen_root],
                frontier: Vec::new(),
                new_pool_balance: pool_bal,
                account_updates: vec![(depositor.address(), Amount::ZERO)],
                fee_burned: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::RecordPqPoolEraNullifiers {
                era: 0,
                keyed_nullifiers: vec![alice_keyed_nf],
                raw_nullifiers: vec![Hash32(alice_raw_nf)],
            },
            true,
        );
        state.record_retired_era_note_root_mem(0, era0_frozen_root.0, true);
        let proposal_version = 13u16;
        state.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(60)),
                rows: vec![(proposal_version, 60, 120, None, None)],
            },
            true,
        );

        let saved_completed_era0_frontier = state.pq_pool_clean_frontier.clone();
        assert_eq!(state.pq_pool_clean_frontier_era(), Some(0));
        assert!(state.pq_pool_raw_nullifiers.contains(&alice_raw_nf));

        // Compact retired Era 0: evicts Alice's spent nullifier AND clears `pq_pool_clean_frontier`!
        state.apply_in_memory(WalRecord::CompactRetiredEra { era: 0 }, true);
        assert!(state.is_era_compacted(0));
        assert!(!state.pq_pool_raw_nullifiers.contains(&alice_raw_nf));
        assert!(state.pq_pool_clean_frontier.is_empty());

        // Snapshot capture and clean-root derivation MUST both fail closed (`None`)!
        assert_eq!(derive_onchain_clean_snapshot_root(&state), None);
        assert!(
            capture_holder_proposal_snapshot(&state, proposal_version, EpochId(60)).is_none(),
            "RA3-M1: capture_holder_proposal_snapshot must fail closed after CompactRetiredEra(0)"
        );

        // Even if Alice crafts a REAL PQ-128 `HolderSignalAir` STARK proof for her ALREADY-SPENT
        // Era 0 note against the now-evicted `SpentKeyGaps`, `submit_holder_signal_in_ctx` MUST
        // reject it fail-closed because no snapshot could be captured for compacted Era 0!
        let post_compaction_gaps =
            SpentKeyGaps::try_from_pool_nullifier_bytes(state.pq_pool_raw_nullifiers.iter())
                .unwrap();
        let witness = CleanOriginWitness::from_note(
            &alice_spent_note,
            alice.ask,
            alice.nk,
            0,
            0,
            clean_tree.path(0).unwrap(),
        );
        let prop_id = holder_proposal_id_for_version(proposal_version);
        let (stmt, proof) = prove_holder_signal_pq128(
            clean_tree.root(),
            &post_compaction_gaps,
            &witness,
            prop_id.0,
            HolderChoice::No,
            [0xD8; 32],
        )
        .expect("spent note proves unspent against post-compaction empty SpentKeyGaps");
        let req = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: encode_holder_signal_op(&SealedHolderSignal {
                snapshot_root: digest_bytes(&stmt.snapshot_root),
                unspent_root: digest_bytes(&stmt.unspent_root),
                proposal: stmt.proposal,
                choice: HolderChoiceWire::No,
                value: stmt.value,
                signal_nullifier: digest_bytes(&stmt.signal_nullifier),
                version: proposal_version,
                pool_value_at_snapshot: pool_bal.bits(),
                proof: proof.to_bytes(),
            }),
        };
        let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(60)), 1_900_000_000);
        assert!(
            matches!(
                submit_holder_signal_in_ctx(&req, &state, &ctx),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                })
            ),
            "RA3-M1: spent Era 0 note MUST NOT vote after CompactRetiredEra(0)"
        );

        // Defense-in-depth check: even if Era 0's completed clean frontier is artificially restored
        // while `state.is_era_compacted(0) == true`, BOTH `capture_holder_proposal_snapshot` AND
        // `derive_onchain_clean_snapshot_root` STILL refuse fail-closed (`None`)!
        let mut tampered = state.clone();
        tampered.apply_in_memory(
            WalRecord::SetPqPoolCleanFrontier {
                frontier: saved_completed_era0_frontier,
            },
            true,
        );
        assert_eq!(tampered.pq_pool_clean_frontier_era(), Some(0));
        assert!(tampered.is_era_compacted(0));
        assert_eq!(
            derive_onchain_clean_snapshot_root(&tampered),
            None,
            "RA3-M1 defense-in-depth: derive_onchain_clean_snapshot_root must reject compacted era"
        );
        assert!(
            capture_holder_proposal_snapshot(&tampered, proposal_version, EpochId(60)).is_none(),
            "RA3-M1 defense-in-depth: capture_holder_proposal_snapshot must reject compacted era"
        );
    }
}
