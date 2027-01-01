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

//! Unified `#![no_std]` Sans-I/O transaction and shielded-pool execution driver.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Fast-pay admission ordering, cross-path `SealReserves` freeze
//!   enforcement, shielded-pool spend admission, and indivisible WAL batch commit semantics govern
//!   transaction validity and deterministic ledger roots across all nodes; any unilateral edit
//!   forks Mainnet.
//! - `[CUSTODY-STORAGE-FROZEN]`: Write-before-send anti-equivocation journal persistence
//!   (`XCRPGRD1` `payment_guards.bin` and `XCRPSV01` `pool_spend_votes.bin`) and atomic `XCRWAL02`
//!   batch writes are frozen for crash-safe validator custody and recovery across upgrades.
//!
//! This module seals the invariants that `xcr-node` and `xcr-ledger-executor` must never reorder,
//! omit, or partially execute:
//! 1. **Write-before-send vote capability tokens** ([`PersistedFastPayVote`] and
//!    [`PersistedPoolSpendVote`]) can only be minted after every admission check passes and the
//!    canonical `XCRPGRD1` / `XCRPSV01` anti-equivocation entry has been durably flushed via
//!    [`DurableGuardSink::append_and_fsync`] *before* invoking the caller's signer closure.
//! 2. **Indivisible WAL application** ([`apply_certified_fast_pay_into_wal`],
//!    [`apply_sealed_pool_spends_into_wal`], and [`execute_contract_op_into_wal`]) commits every
//!    generated `Vec<WalRecord>` atomically through [`WalEngine::validate_and_append_batch`] so
//!    validation or durability failures leave ledger state bit-for-bit unchanged.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::ProtocolRules;
use xcr_primitives::{
    Address, ChainDomain, EpochId, FeeSplit, Hash32, Transaction, TransactionKind,
};
use xcr_state::disk_formats::{
    DiskFormatError, PaymentGuardEntry, RecordedPoolSpendVotes, encode_payment_guard_entry_into,
    encode_pool_spend_votes,
};
use xcr_state::{LedgerState, WalByteSink, WalEngine, WalEngineError};
use xcr_wire_protocol::p2p::{P2pMessage, SealPoolSpendList};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::fast_pay::{
    PaymentRejection, SenderKey, apply_fast_transfer_records, bulletproof_verdict,
    check_fast_transfer_signature, fast_path_slot, plaintext_commitment_verdict,
    validate_fast_transfer_state,
};
use crate::pool_spends::{
    PoolSpend, PoolSpendOutcomes, apply_sealed_pool_spends, check_spend, may_vote_pool_spend,
    member_vote_cap, pool_spend_vote_digest,
};
use crate::pq_pool::CorruptFrontier;
use crate::{Ctx, Outcome};

// ============================================================================================== //
// Pure `#![no_std]` write-before-send durability sink
// ============================================================================================== //

/// Pure `#![no_std]` write-before-send durability sink for validator anti-equivocation journals.
pub trait DurableGuardSink {
    type Error;

    /// Appends and durably `fsync`s an anti-equivocation journal entry (`XCRPGRD1` or `XCRPSV01`)
    /// BEFORE the validator transmits its signed vote.
    fn append_and_fsync(&mut self, encoded_entry: &[u8]) -> Result<(), Self::Error>;
}

// ============================================================================================== //
// Error types
// ============================================================================================== //

/// Deterministic error returned by [`admit_and_persist_fast_pay_vote`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FastPayVoteError<E> {
    /// Fast-path payment failed admission checks (freeze, equivocation lock, state, signature,
    /// commitment, or Bulletproof).
    Rejected(PaymentRejection),
    /// Encoding the canonical `XCRPGRD1` locked-payment journal entry failed.
    GuardEncode(DiskFormatError),
    /// Persisting and `fsync`ing the `XCRPGRD1` journal entry failed; no vote was signed or
    /// minted, and the in-memory lock table was not mutated.
    Sink(E),
}

impl<E: fmt::Display> fmt::Display for FastPayVoteError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(err) => fmt::Display::fmt(err, f),
            Self::GuardEncode(err) => write!(f, "payment guard encode failed: {err}"),
            Self::Sink(err) => write!(f, "payment guard durability sink failed: {err}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for FastPayVoteError<E> {}

/// Deterministic error returned by [`admit_and_persist_pool_spend_vote`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolSpendVoteError<E> {
    /// Shielded-pool spend failed ledger, anchor-window, nullifier, or STARK proof checks.
    SpendRejected(&'static str),
    /// Validator vote-book policy refused the vote (seal already began, per-epoch cap reached, or
    /// nullifier already locked to a competing spend).
    VoteRefused(&'static str),
    /// Persisting and `fsync`ing the `XCRPSV01` vote log failed; no vote was signed or minted,
    /// and the in-memory vote state was not mutated.
    Sink(E),
}

impl<E: fmt::Display> fmt::Display for PoolSpendVoteError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpendRejected(msg) => write!(f, "pool spend rejected: {msg}"),
            Self::VoteRefused(msg) => write!(f, "pool spend vote refused: {msg}"),
            Self::Sink(err) => write!(f, "pool spend vote durability sink failed: {err}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for PoolSpendVoteError<E> {}

/// Deterministic error returned by [`apply_certified_fast_pay_into_wal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FastPayApplyError<E> {
    /// The certified payment is already finalized, expired, or inapplicable against current state.
    NotApplicable,
    /// Atomic [`WalEngine`] validation, encoding, or durability sink commit failed.
    Wal(WalEngineError<E>),
}

impl<E: fmt::Display> fmt::Display for FastPayApplyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotApplicable => {
                f.write_str("certified fast-path payment is not applicable to current ledger state")
            }
            Self::Wal(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for FastPayApplyError<E> {}

/// Deterministic error returned by [`apply_sealed_pool_spends_into_wal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealedPoolSpendApplyError<E> {
    /// The ledger's shielded-pool note frontier bytes could not be decoded.
    CorruptFrontier(CorruptFrontier),
    /// Atomic [`WalEngine`] validation, encoding, or durability sink commit failed.
    Wal(WalEngineError<E>),
}

impl<E: fmt::Display> fmt::Display for SealedPoolSpendApplyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorruptFrontier(_) => f.write_str("shielded-pool note frontier is corrupt"),
            Self::Wal(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for SealedPoolSpendApplyError<E> {}

/// Deterministic error returned by [`execute_contract_op_into_wal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContractOpExecError<E> {
    /// The request is not handled by [`crate::execute`].
    UnhandledRequest,
    /// Atomic [`WalEngine`] validation, encoding, or durability sink commit failed; ledger state
    /// was rolled back bit-for-bit.
    Wal(WalEngineError<E>),
}

impl<E: fmt::Display> fmt::Display for ContractOpExecError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnhandledRequest => f.write_str("contract RPC request is not handled"),
            Self::Wal(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for ContractOpExecError<E> {}

// ============================================================================================== //
// Sealed write-before-send capability tokens (non-Copy, non-Clone, private fields)
// ============================================================================================== //

/// Sealed write-before-send capability token proving that a 1-RTT fast-path payment passed every
/// consensus admission check, violated no `SealReserves` freeze or anti-equivocation slot lock,
/// and durably `fsync`ed its `XCRPGRD1` journal entry before the validator signed its vote.
///
/// Intentionally non-`Copy` and non-`Clone` with private fields so only
/// [`admit_and_persist_fast_pay_vote`] can mint one.
#[derive(Debug, PartialEq, Eq)]
pub struct PersistedFastPayVote<V> {
    tx_id: Hash32,
    epoch: EpochId,
    lock_slot: (Address, u64),
    encoded_guard_entry: Vec<u8>,
    signed_vote: V,
}

impl<V> PersistedFastPayVote<V> {
    /// Transaction identifier bound by this vote.
    #[inline]
    pub const fn tx_id(&self) -> Hash32 {
        self.tx_id
    }

    /// Active epoch in which this payment vote was admitted and persisted.
    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.epoch
    }

    /// Single-owner anti-equivocation lock slot `(address, nonce_or_zero)`.
    #[inline]
    pub const fn lock_slot(&self) -> (Address, u64) {
        self.lock_slot
    }

    /// Exact `XCRPGRD1` journal entry bytes durably flushed to [`DurableGuardSink`] before
    /// signing.
    #[inline]
    pub fn encoded_guard_entry(&self) -> &[u8] {
        &self.encoded_guard_entry
    }

    /// Shared reference to the validator's signed vote payload produced after durability flush.
    #[inline]
    pub fn signed_vote(&self) -> &V {
        &self.signed_vote
    }

    /// Consumes this capability token and returns the validator's signed vote payload for
    /// transmission.
    #[inline]
    pub fn into_signed_vote(self) -> V {
        self.signed_vote
    }
}

/// Sealed write-before-send capability token proving that a fast shielded-pool spend passed every
/// ledger, anchor-window, STARK-proof, nullifier, and per-epoch vote-cap check and durably
/// `fsync`ed its `XCRPSV01` vote log before the validator signed its vote.
///
/// Intentionally non-`Copy` and non-`Clone` with private fields so only
/// [`admit_and_persist_pool_spend_vote`] can mint one.
#[derive(Debug, PartialEq, Eq)]
pub struct PersistedPoolSpendVote<V> {
    spend_id: Hash32,
    vote_digest: Hash32,
    epoch: EpochId,
    nullifiers: Vec<Hash32>,
    encoded_vote_log: Vec<u8>,
    signed_vote: V,
}

impl<V> PersistedPoolSpendVote<V> {
    /// Chain-bound transaction identifier of the admitted shielded-pool spend.
    #[inline]
    pub const fn spend_id(&self) -> Hash32 {
        self.spend_id
    }

    /// Canonical [`pool_spend_vote_digest`] signed by the validator.
    #[inline]
    pub const fn vote_digest(&self) -> Hash32 {
        self.vote_digest
    }

    /// Active epoch in which this pool-spend vote was admitted and persisted.
    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.epoch
    }

    /// Ledger nullifier keys locked by this vote for `epoch`.
    #[inline]
    pub fn nullifiers(&self) -> &[Hash32] {
        &self.nullifiers
    }

    /// Exact `XCRPSV01` authenticated vote-log image durably flushed to [`DurableGuardSink`]
    /// before signing.
    #[inline]
    pub fn encoded_vote_log(&self) -> &[u8] {
        &self.encoded_vote_log
    }

    /// Shared reference to the validator's signed vote payload produced after durability flush.
    #[inline]
    pub fn signed_vote(&self) -> &V {
        &self.signed_vote
    }

    /// Consumes this capability token and returns the validator's signed vote payload for
    /// transmission.
    #[inline]
    pub fn into_signed_vote(self) -> V {
        self.signed_vote
    }
}

// ============================================================================================== //
// Admission contexts & persistent pool-spend vote state
// ============================================================================================== //

/// Read-only consensus context for admitting a 1-RTT fast-path payment vote.
#[derive(Clone, Copy)]
pub struct FastPayAdmissionCtx<'a> {
    pub chain: &'a ChainDomain,
    pub state: &'a LedgerState,
    pub min_fee_bits: u128,
    pub active_epoch: EpochId,
    pub day: u64,
    /// Accounts frozen by seals voted for in `active_epoch` (`SealReserves`).
    pub frozen_accounts: Option<&'a BTreeSet<Address>>,
    /// Stealth outputs frozen by seals voted for in `active_epoch` (`SealReserves`).
    pub frozen_stealth: Option<&'a BTreeSet<Address>>,
}

/// Read-only consensus context for admitting a fast shielded-pool spend vote.
#[derive(Clone, Copy)]
pub struct PoolSpendAdmissionCtx<'a> {
    pub chain: &'a ChainDomain,
    pub state: &'a LedgerState,
    pub min_fee_bits: u128,
    pub active_epoch: EpochId,
    /// Maximum committee members in `active_epoch` (derives the per-member vote cap via
    /// [`member_vote_cap`]).
    pub max_committee_members: usize,
}

/// Validator's per-epoch shielded-pool anti-equivocation vote book backed by `XCRPSV01`
/// (`pool_spend_votes.bin`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolSpendVoteState {
    /// Epoch to which `my_votes` and `seal_began` belong.
    pub votes_epoch: EpochId,
    /// Spends voted for in `votes_epoch`, mapped to their ledger nullifier keys.
    pub my_votes: BTreeMap<Hash32, Vec<Hash32>>,
    /// Whether this validator has begun voting on `votes_epoch`'s seal, closing further
    /// pool-spend votes for the epoch.
    pub seal_began: bool,
}

impl PoolSpendVoteState {
    /// Constructs a [`PoolSpendVoteState`] from the decoded `XCRPSV01` tuple
    /// `(votes_epoch, seal_began, my_votes)`.
    pub fn from_recorded(recorded: RecordedPoolSpendVotes) -> Self {
        let (votes_epoch, seal_began, my_votes) = recorded;
        Self {
            votes_epoch,
            my_votes,
            seal_began,
        }
    }

    /// Encodes the current state as a canonical MAC-authenticated `XCRPSV01` byte image.
    pub fn encode_xcrpsv01(&self) -> Vec<u8> {
        encode_pool_spend_votes(self.votes_epoch, self.seal_began, &self.my_votes)
    }

    /// Marks `epoch`'s seal vote as started, durably persisting the updated `XCRPSV01` image to
    /// `sink` *before* updating in-memory state so no subsequent pool-spend vote can be cast in
    /// `epoch` even across a crash.
    pub fn begin_seal_and_persist<S: DurableGuardSink>(
        &mut self,
        epoch: EpochId,
        sink: &mut S,
    ) -> Result<Vec<u8>, S::Error> {
        let next_votes = if self.votes_epoch == epoch {
            self.my_votes.clone()
        } else {
            BTreeMap::new()
        };
        let encoded = encode_pool_spend_votes(epoch, true, &next_votes);
        sink.append_and_fsync(&encoded)?;
        self.votes_epoch = epoch;
        self.my_votes = next_votes;
        self.seal_began = true;
        Ok(encoded)
    }
}

// ============================================================================================== //
// Write-before-send admission & persistence entry points
// ============================================================================================== //

/// Runs the complete, non-bypassable 1-RTT fast-pay admission and write-before-send persistence
/// pipeline:
///
/// 1. Resolves the single-owner anti-equivocation slot via [`fast_path_slot`].
/// 2. Enforces cross-path `SealReserves` freeze (`frozen_accounts` / `frozen_stealth`) for the
///    active epoch.
/// 3. Checks the anti-equivocation slot lock, rejecting any conflicting transaction on the same
///    `(address, nonce_or_zero)` slot.
/// 4. Validates full ledger state via [`validate_fast_transfer_state`] (without mutating `locks`).
/// 5. Verifies sender or direct stealth-spend signature via [`SenderKey::of`] and
///    [`check_fast_transfer_signature`].
/// 6. Verifies the commitment / 64-bit Bulletproof via [`plaintext_commitment_verdict`] and
///    [`bulletproof_verdict`].
/// 7. Encodes the canonical `XCRPGRD1` locked-payment journal entry via
///    [`encode_payment_guard_entry_into`].
/// 8. Calls `sink.append_and_fsync(&encoded_guard_entry)?` **before** inserting into `locks` or
///    invoking `sign_vote`.
/// 9. Inserts the slot lock, calls `sign_vote(&tx.id)`, and mints [`PersistedFastPayVote`].
#[allow(clippy::too_many_arguments)]
pub fn admit_and_persist_fast_pay_vote<S, V>(
    ctx: &FastPayAdmissionCtx<'_>,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    sink: &mut S,
    verify_bulletproof: impl FnOnce(&[u8; 32], &[u8]) -> bool,
    sign_vote: impl FnOnce(&Hash32) -> V,
) -> Result<PersistedFastPayVote<V>, FastPayVoteError<S::Error>>
where
    S: DurableGuardSink,
{
    let lock_slot = fast_path_slot(tx).ok_or(FastPayVoteError::Rejected(
        PaymentRejection::NotFastTransfer,
    ))?;

    // 1. Cross-path `SealReserves` freeze check before any crypto or I/O.
    match &tx.kind {
        TransactionKind::FastTransfer { from, .. }
        | TransactionKind::BatchFastTransfer { from, .. } => {
            if ctx
                .frozen_accounts
                .is_some_and(|frozen| frozen.contains(from))
            {
                return Err(FastPayVoteError::Rejected(PaymentRejection::HeldForSeal));
            }
        }
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            ..
        } => {
            if ctx
                .frozen_stealth
                .is_some_and(|frozen| frozen.contains(input_one_time_address))
            {
                return Err(FastPayVoteError::Rejected(PaymentRejection::HeldForSeal));
            }
        }
        _ => {
            return Err(FastPayVoteError::Rejected(
                PaymentRejection::NotFastTransfer,
            ));
        }
    }

    // 2. Anti-equivocation slot lock check before crypto or I/O.
    if let Some(&locked_tx_id) = locks.get(&lock_slot)
        && locked_tx_id != tx.id
    {
        return Err(FastPayVoteError::Rejected(
            PaymentRejection::EquivocationLock,
        ));
    }

    // 3. Full deterministic fast-pay state check (`record_lock = false` so `locks` stays clean
    //    until after durability flush).
    validate_fast_transfer_state(
        ctx.chain,
        tx,
        value_commitment,
        bulletproof_672,
        ctx.state,
        locks,
        false,
        ctx.min_fee_bits,
        ctx.active_epoch,
        ctx.day,
        ctx.frozen_accounts,
        ctx.frozen_stealth,
    )
    .map_err(FastPayVoteError::Rejected)?;

    // 4. Sender / direct-stealth signature verification.
    let sender = SenderKey::of(tx, ctx.state)
        .ok_or(FastPayVoteError::Rejected(PaymentRejection::UnknownSender))?;
    check_fast_transfer_signature(ctx.chain, tx, &sender).map_err(FastPayVoteError::Rejected)?;

    // 5. Commitment & optional 672-byte Bulletproof verification.
    match plaintext_commitment_verdict(tx, value_commitment, bulletproof_672) {
        Some(verdict) => verdict.map_err(FastPayVoteError::Rejected)?,
        None => {
            let ok = verify_bulletproof(value_commitment, bulletproof_672);
            bulletproof_verdict(ok).map_err(FastPayVoteError::Rejected)?;
        }
    }

    // 6. Encode canonical `XCRPGRD1` locked-payment journal entry.
    let encoded_msg = P2pMessage::QuorumVoteRequest {
        request_id: 0,
        tx: tx.clone(),
        value_commitment: *value_commitment,
        bulletproof_672: bulletproof_672.to_vec(),
    }
    .encode();
    let mut encoded_guard_entry = Vec::with_capacity(5 + encoded_msg.len());
    encode_payment_guard_entry_into(
        &PaymentGuardEntry::LockedPayment(&encoded_msg),
        &mut encoded_guard_entry,
    )
    .map_err(FastPayVoteError::GuardEncode)?;

    // 7. Write-before-send durability barrier: MUST succeed BEFORE locking in memory or signing!
    sink.append_and_fsync(&encoded_guard_entry)
        .map_err(FastPayVoteError::Sink)?;

    locks.insert(lock_slot, tx.id);
    let signed_vote = sign_vote(&tx.id);
    Ok(PersistedFastPayVote {
        tx_id: tx.id,
        epoch: ctx.active_epoch,
        lock_slot,
        encoded_guard_entry,
        signed_vote,
    })
}

/// Runs the complete, non-bypassable fast shielded-pool spend admission and write-before-send
/// persistence pipeline:
///
/// 1. Enforces per-epoch vote-book policy via [`may_vote_pool_spend`] (seal not begun, per-member
///    vote cap, nullifier non-equivocation).
/// 2. Enforces full ledger, anchor-window, nullifier, solvency, and STARK proof validation via
///    [`check_spend`] with `verify_proof = true` against `ctx.state.pq_pool_fast.anchors`.
/// 3. Encodes the updated `XCRPSV01` authenticated vote log via [`encode_pool_spend_votes`]
///    without mutating `vote_state` yet.
/// 4. Calls `sink.append_and_fsync(&encoded_vote_log)?` **before** updating `vote_state` or
///    invoking `sign_vote`.
/// 5. Updates `vote_state`, computes [`pool_spend_vote_digest`], calls `sign_vote(&vote_digest)`,
///    and mints [`PersistedPoolSpendVote`].
pub fn admit_and_persist_pool_spend_vote<S, V>(
    ctx: &PoolSpendAdmissionCtx<'_>,
    spend: &PoolSpend,
    vote_state: &mut PoolSpendVoteState,
    sink: &mut S,
    sign_vote: impl FnOnce(&Hash32) -> V,
) -> Result<PersistedPoolSpendVote<V>, PoolSpendVoteError<S::Error>>
where
    S: DurableGuardSink,
{
    let cap = member_vote_cap(ctx.max_committee_members);
    may_vote_pool_spend(
        vote_state.votes_epoch,
        &vote_state.my_votes,
        vote_state.seal_began,
        ctx.active_epoch,
        spend,
        cap,
    )
    .map_err(PoolSpendVoteError::VoteRefused)?;

    check_spend(
        ctx.chain,
        spend,
        ctx.state,
        ctx.min_fee_bits,
        &ctx.state.pq_pool_fast.anchors,
        true,
    )
    .map_err(PoolSpendVoteError::SpendRejected)?;

    let (mut next_votes, next_seal_began) = if vote_state.votes_epoch == ctx.active_epoch {
        (vote_state.my_votes.clone(), vote_state.seal_began)
    } else {
        (BTreeMap::new(), false)
    };
    next_votes.insert(spend.id, spend.nullifiers.clone());
    let encoded_vote_log = encode_pool_spend_votes(ctx.active_epoch, next_seal_began, &next_votes);

    // Write-before-send durability barrier: MUST succeed BEFORE mutating vote state or signing!
    sink.append_and_fsync(&encoded_vote_log)
        .map_err(PoolSpendVoteError::Sink)?;

    vote_state.votes_epoch = ctx.active_epoch;
    vote_state.my_votes = next_votes;
    vote_state.seal_began = next_seal_began;

    let vote_digest = pool_spend_vote_digest(ctx.chain, &spend.id);
    let signed_vote = sign_vote(&vote_digest);
    Ok(PersistedPoolSpendVote {
        spend_id: spend.id,
        vote_digest,
        epoch: ctx.active_epoch,
        nullifiers: spend.nullifiers.clone(),
        encoded_vote_log,
        signed_vote,
    })
}

// ============================================================================================== //
// Unified indivisible WAL application steps
// ============================================================================================== //

/// Result of atomically committing a certified fast-path payment into [`WalEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedFastPay {
    pub tx_id: Hash32,
    pub lock_slot: (Address, u64),
    pub fee_split: FeeSplit,
    pub records_applied: usize,
    pub new_state_root: Hash32,
}

/// Builds the canonical [`xcr_state::WalRecord`] batch for a certified fast-path payment via
/// [`apply_fast_transfer_records`] and commits it indivisibly through
/// [`WalEngine::validate_and_append_batch`] with `sync_now = true`.
///
/// Updates `locks` only after the WAL batch commit succeeds. On any validation, encoding, or sink
/// error, both `engine` and `locks` remain bit-for-bit unchanged.
#[allow(clippy::too_many_arguments)]
pub fn apply_certified_fast_pay_into_wal<S: WalByteSink>(
    engine: &mut WalEngine,
    sink: &mut S,
    tx: &Transaction,
    epoch: EpochId,
    day: u64,
    legacy_supply_floor_bps: u16,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
) -> Result<AppliedFastPay, FastPayApplyError<S::Error>> {
    let applied =
        apply_fast_transfer_records(tx, epoch, day, legacy_supply_floor_bps, engine.state())
            .ok_or(FastPayApplyError::NotApplicable)?;
    let records_applied = applied.records.len();
    engine
        .validate_and_append_batch(sink, applied.records, true)
        .map_err(FastPayApplyError::Wal)?;
    locks.insert(applied.lock_slot, tx.id);
    Ok(AppliedFastPay {
        tx_id: tx.id,
        lock_slot: applied.lock_slot,
        fee_split: applied.fee_split,
        records_applied,
        new_state_root: engine.state().state_merkle_root(),
    })
}

/// Result of atomically committing a decided seal's [`SealPoolSpendList`] into [`WalEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedSealPoolSpends {
    pub fees: Vec<FeeSplit>,
    pub outcomes: PoolSpendOutcomes,
    pub records_applied: usize,
    pub new_state_root: Hash32,
}

/// Verifies and applies a decided seal's [`SealPoolSpendList`] via [`apply_sealed_pool_spends`]
/// and commits all produced [`xcr_state::WalRecord`]s atomically through
/// [`WalEngine::validate_and_append_batch`].
///
/// On any frontier corruption, WAL validation failure, encoding failure, or sink error, `engine`
/// remains bit-for-bit unchanged.
#[allow(clippy::too_many_arguments)]
pub fn apply_sealed_pool_spends_into_wal<S: WalByteSink>(
    engine: &mut WalEngine,
    sink: &mut S,
    chain: &ChainDomain,
    epoch: EpochId,
    list: &SealPoolSpendList,
    lookup: &dyn Fn(&Hash32) -> Option<PoolSpend>,
    rules: &ProtocolRules,
    sync_now: bool,
) -> Result<CommittedSealPoolSpends, SealedPoolSpendApplyError<S::Error>> {
    let applied = apply_sealed_pool_spends(chain, epoch, list, lookup, engine.state(), rules)
        .map_err(SealedPoolSpendApplyError::CorruptFrontier)?;
    let records_applied = applied.records.len();
    engine
        .validate_and_append_batch(sink, applied.records, sync_now)
        .map_err(SealedPoolSpendApplyError::Wal)?;
    Ok(CommittedSealPoolSpends {
        fees: applied.fees,
        outcomes: applied.outcomes,
        records_applied,
        new_state_root: engine.state().state_merkle_root(),
    })
}

/// Result of executing a contract RPC request through [`execute_contract_op_into_wal`].
#[derive(Debug)]
pub struct ExecutedContractOp {
    /// Canonical RPC reply with `new_state_root` populated from post-commit ledger state.
    pub response: NodeRpcResponse,
    /// Fee splits collected by the operation (empty for read-only or refused requests).
    pub fees: Vec<FeeSplit>,
    /// `true` when at least one [`xcr_state::WalRecord`] was committed into [`WalEngine`].
    pub mutated: bool,
    /// Number of [`xcr_state::WalRecord`]s atomically committed into [`WalEngine`].
    pub records_applied: usize,
}

/// Executes a contract RPC request via [`crate::execute`] and, when it produces ledger mutations,
/// commits the exact canonical `Vec<WalRecord>` atomically through
/// [`WalEngine::validate_and_append_batch`].
///
/// If [`WalEngine`] validation, frame encoding, or `sink.append_bytes` rejects the batch, `engine`
/// rolls back cleanly leaving `engine.state_merkle_root()` bit-identical to before the call.
pub fn execute_contract_op_into_wal<S: WalByteSink>(
    engine: &mut WalEngine,
    sink: &mut S,
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ctx: &Ctx,
    sync_now: bool,
) -> Result<ExecutedContractOp, ContractOpExecError<S::Error>> {
    let outcome = crate::execute(chain, req, engine.state(), ctx)
        .ok_or(ContractOpExecError::UnhandledRequest)?;
    match outcome {
        Outcome::Answer(response) => Ok(ExecutedContractOp {
            response,
            fees: Vec::new(),
            mutated: false,
            records_applied: 0,
        }),
        Outcome::Write(change) => {
            let records_applied = change.records.len();
            engine
                .validate_and_append_batch(sink, change.records, sync_now)
                .map_err(ContractOpExecError::Wal)?;
            let new_state_root = engine.state().state_merkle_root();
            Ok(ExecutedContractOp {
                response: change.reply.into_response(new_state_root),
                fees: change.fees,
                mutated: records_applied > 0,
                records_applied,
            })
        }
    }
}

// ============================================================================================== //
// Unit tests
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::cell::RefCell;

    use xcr_consensus::{
        NetworkProfile, RuleSchedule, plain_wire_value_commitment,
        plaintext_fast_transfer_commitment, tx_signing_digest,
    };
    use xcr_contracts::burn_receipts::sign_burn_receipt_with_fee;
    use xcr_contracts::keys::account_keypair;
    use xcr_crypto::{Keypair, SignatureScheme, StealthKeypair, derive_stealth_output};
    use xcr_primitives::{
        AccountState, Amount, DEFAULT_ACCOUNT_DAILY_LIMIT, MIN_BASE_FEE_BITS, StealthTransferOutput,
    };
    use xcr_stark_circuits::pool::{NoteFrontier, NoteTree, SpendingKey, anchor_key, create_note};
    use xcr_stark_circuits::pool_air::SpendInput;
    use xcr_stark_circuits::pool_tx::{build_pool_tx, note_bytes};
    use xcr_state::disk_formats::{
        POOL_SPEND_VOTES_MAGIC, decode_payment_guard_entry, decode_pool_spend_votes,
    };
    use xcr_state::{WAL_MAGIC, WalRecord};
    use xcr_wire_protocol::rpc::POOL_SPEND_SETTLED;

    use crate::fast_pay::fast_transfer_commit_tag;
    use crate::pool_spends::record_seal_anchor;

    struct RecordingGuardSink<'a> {
        events: &'a RefCell<Vec<&'static str>>,
        entries: Vec<Vec<u8>>,
        fail_with: Option<&'static str>,
    }

    impl<'a> RecordingGuardSink<'a> {
        fn ok(events: &'a RefCell<Vec<&'static str>>) -> Self {
            Self {
                events,
                entries: Vec::new(),
                fail_with: None,
            }
        }

        fn failing(events: &'a RefCell<Vec<&'static str>>, msg: &'static str) -> Self {
            Self {
                events,
                entries: Vec::new(),
                fail_with: Some(msg),
            }
        }
    }

    impl DurableGuardSink for RecordingGuardSink<'_> {
        type Error = &'static str;

        fn append_and_fsync(&mut self, encoded_entry: &[u8]) -> Result<(), Self::Error> {
            self.events.borrow_mut().push("fsync");
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            self.entries.push(encoded_entry.to_vec());
            Ok(())
        }
    }

    struct MemWalSink {
        bytes: Vec<u8>,
        sync_calls: usize,
        last_sync_now: Option<bool>,
        fail_with: Option<&'static str>,
    }

    impl MemWalSink {
        fn new() -> Self {
            Self {
                bytes: WAL_MAGIC.to_vec(),
                sync_calls: 0,
                last_sync_now: None,
                fail_with: None,
            }
        }
    }

    impl WalByteSink for MemWalSink {
        type Error = &'static str;

        fn append_bytes(&mut self, bytes: &[u8], sync_now: bool) -> Result<(), Self::Error> {
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            self.bytes.extend_from_slice(bytes);
            self.last_sync_now = Some(sync_now);
            if sync_now {
                self.sync_calls += 1;
            }
            Ok(())
        }

        fn sync_durably(&mut self) -> Result<(), Self::Error> {
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            self.sync_calls += 1;
            Ok(())
        }
    }

    fn test_chain() -> ChainDomain {
        NetworkProfile::LocalDevnet.chain_domain()
    }

    fn seed_account_in_engine(
        engine: &mut WalEngine,
        sink: &mut MemWalSink,
        seed: [u8; 32],
        balance: Amount,
    ) -> Keypair {
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed);
        engine
            .validate_and_append(
                sink,
                WalRecord::RecordEpochSettlement {
                    epoch: EpochId(engine.state().latest_epoch.0 + 1),
                    minted_emission: balance,
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: Vec::new(),
                },
                true,
            )
            .unwrap();
        engine
            .validate_and_append(
                sink,
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(balance, DEFAULT_ACCOUNT_DAILY_LIMIT),
                },
                true,
            )
            .unwrap();
        kp
    }

    fn build_fast_transfer(
        chain: &ChainDomain,
        sender: &mut Keypair,
        to_stealth: Address,
        amount: Amount,
        fee: Amount,
        nonce: u64,
    ) -> (Transaction, [u8; 32]) {
        let (vc, commit) = plaintext_fast_transfer_commitment(&sender.address(), nonce, amount);
        let kind = TransactionKind::FastTransfer {
            from: sender.address(),
            to_stealth,
            stealth_view_tag: 5,
            amount,
            fee,
            nonce,
            commitment: commit,
            innocence_nullifier: None,
        };
        let id = tx_signing_digest(chain, &kind);
        let sig = sender.sign_publishing_key_bundle(id.as_bytes()).unwrap();
        (Transaction::new(id, kind, sig.to_bytes()), vc)
    }

    fn seed_pool_note_in_engine(
        engine: &mut WalEngine,
        sink: &mut MemWalSink,
        owner: &SpendingKey,
        value: u64,
        seed: [u8; 32],
    ) -> (NoteTree, xcr_stark_circuits::pool::Note, u32) {
        let (note, enc) = create_note(&owner.address(), value, b"", &seed).unwrap();
        let mut tree = NoteTree::new();
        let pos = tree.append(enc.cm).unwrap() as u32;
        let mut frontier = NoteFrontier::default();
        frontier.append(enc.cm).unwrap();
        let root_key = anchor_key(0, &frontier.root());
        engine
            .append_snapshot_record(
                sink,
                WalRecord::SnapshotPqPool {
                    nullifiers: Vec::new(),
                    notes: vec![note_bytes(&enc)],
                    roots: vec![root_key],
                    frontier: frontier.to_bytes(),
                    pool_balance: Amount::from_bits(u128::from(value)),
                },
                true,
            )
            .unwrap();
        engine
            .validate_and_append(
                sink,
                WalRecord::RecordEpochSettlement {
                    epoch: EpochId(engine.state().latest_epoch.0 + 1),
                    minted_emission: Amount::from_bits(u128::from(value)),
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: Vec::new(),
                },
                true,
            )
            .unwrap();
        let anchor_rec = record_seal_anchor(engine.state()).unwrap();
        engine.validate_and_append(sink, anchor_rec, true).unwrap();
        (tree, note, pos)
    }

    #[test]
    fn fast_pay_vote_fsyncs_xcrpgrd1_before_signing_and_aborts_on_sink_failure() {
        let chain = test_chain();
        let mut engine = WalEngine::new_empty();
        let mut wal_sink = MemWalSink::new();
        let mut alice = seed_account_in_engine(
            &mut engine,
            &mut wal_sink,
            [0x11; 32],
            Amount::from_credits(100).unwrap(),
        );
        let (tx, vc) = build_fast_transfer(
            &chain,
            &mut alice,
            Address::from_bytes([0x22; 32]),
            Amount::from_credits(10).unwrap(),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            0,
        );
        let ctx = FastPayAdmissionCtx {
            chain: &chain,
            state: engine.state(),
            min_fee_bits: MIN_BASE_FEE_BITS,
            active_epoch: EpochId(1),
            day: 0,
            frozen_accounts: None,
            frozen_stealth: None,
        };

        // 1. Failing DurableGuardSink aborts BEFORE calling signer closure and leaves locks clean.
        let fail_events = RefCell::new(Vec::new());
        let mut failing_sink = RecordingGuardSink::failing(&fail_events, "fsync failed");
        let mut locks = BTreeMap::new();
        let mut signer_called = false;
        let err = admit_and_persist_fast_pay_vote(
            &ctx,
            &tx,
            &vc,
            &[],
            &mut locks,
            &mut failing_sink,
            |_, _| unreachable!("plaintext fast transfer does not invoke Bulletproof verifier"),
            |_| {
                signer_called = true;
                [0xAAu8; 4]
            },
        )
        .unwrap_err();
        assert_eq!(err, FastPayVoteError::Sink("fsync failed"));
        assert!(!signer_called);
        assert!(locks.is_empty());
        assert_eq!(*fail_events.borrow(), vec!["fsync"]);

        // 2. Succeeding DurableGuardSink writes exact XCRPGRD1 entry strictly BEFORE signing.
        let ok_events = RefCell::new(Vec::new());
        let mut ok_sink = RecordingGuardSink::ok(&ok_events);
        let token = admit_and_persist_fast_pay_vote(
            &ctx,
            &tx,
            &vc,
            &[],
            &mut locks,
            &mut ok_sink,
            |_, _| unreachable!("plaintext fast transfer does not invoke Bulletproof verifier"),
            |digest| {
                ok_events.borrow_mut().push("sign");
                *digest
            },
        )
        .expect("admit and persist fast-pay vote");

        assert_eq!(*ok_events.borrow(), vec!["fsync", "sign"]);
        assert_eq!(token.tx_id(), tx.id);
        assert_eq!(token.epoch(), EpochId(1));
        assert_eq!(token.lock_slot(), (alice.address(), 0));
        assert_eq!(token.signed_vote(), &tx.id);
        assert_eq!(locks.get(&(alice.address(), 0)), Some(&tx.id));
        assert_eq!(ok_sink.entries.len(), 1);
        assert_eq!(ok_sink.entries[0].as_slice(), token.encoded_guard_entry());

        // Verify exact XCRPGRD1 PaymentGuardEntry::LockedPayment round-trip.
        let mut rest = token.encoded_guard_entry();
        let entry = decode_payment_guard_entry(&mut rest).expect("decode XCRPGRD1 entry");
        assert!(rest.is_empty());
        match entry {
            PaymentGuardEntry::LockedPayment(msg_bytes) => match P2pMessage::decode(msg_bytes) {
                Some(P2pMessage::QuorumVoteRequest {
                    request_id,
                    tx: decoded_tx,
                    value_commitment: decoded_vc,
                    bulletproof_672: decoded_bp,
                }) => {
                    assert_eq!(request_id, 0);
                    assert_eq!(decoded_tx.id, tx.id);
                    assert_eq!(decoded_vc, vc);
                    assert!(decoded_bp.is_empty());
                }
                other => panic!("expected QuorumVoteRequest, got {other:?}"),
            },
            other => panic!("expected LockedPayment, got {other:?}"),
        }
        assert_eq!(token.into_signed_vote(), tx.id);
    }

    #[test]
    fn fast_pay_vote_rejects_frozen_equivocation_and_bad_bulletproof_before_sink_or_signer() {
        let chain = test_chain();
        let mut engine = WalEngine::new_empty();
        let mut wal_sink = MemWalSink::new();
        let mut alice = seed_account_in_engine(
            &mut engine,
            &mut wal_sink,
            [0x12; 32],
            Amount::from_credits(100).unwrap(),
        );
        let (tx1, vc1) = build_fast_transfer(
            &chain,
            &mut alice,
            Address::from_bytes([0x23; 32]),
            Amount::from_credits(5).unwrap(),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            0,
        );
        let (tx2_conflict, vc2) = build_fast_transfer(
            &chain,
            &mut alice,
            Address::from_bytes([0x24; 32]),
            Amount::from_credits(6).unwrap(),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            0,
        );

        // A. Frozen account -> HeldForSeal without touching sink or signer.
        let frozen_accounts = BTreeSet::from([alice.address()]);
        let frozen_ctx = FastPayAdmissionCtx {
            chain: &chain,
            state: engine.state(),
            min_fee_bits: MIN_BASE_FEE_BITS,
            active_epoch: EpochId(2),
            day: 0,
            frozen_accounts: Some(&frozen_accounts),
            frozen_stealth: None,
        };
        let events = RefCell::new(Vec::new());
        let mut sink = RecordingGuardSink::ok(&events);
        let mut locks = BTreeMap::new();
        let err = admit_and_persist_fast_pay_vote(
            &frozen_ctx,
            &tx1,
            &vc1,
            &[],
            &mut locks,
            &mut sink,
            |_, _| true,
            |_| {
                events.borrow_mut().push("sign");
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            FastPayVoteError::Rejected(PaymentRejection::HeldForSeal)
        );
        assert!(events.borrow().is_empty());

        // B. Frozen stealth output on DirectStealthTransfer -> HeldForSeal without sink/signer.
        let skp = StealthKeypair::from_seed(&[0x44; 32]);
        let (derived, tweak) = derive_stealth_output(&skp.meta_address(), &[0x55; 32]).unwrap();
        let input_addr = derived.one_time_address;
        let input_amount = Amount::from_credits(5).unwrap();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        engine
            .validate_and_append(
                &mut wal_sink,
                WalRecord::KeepStealthRemainder {
                    one_time_address: input_addr,
                    amount: input_amount,
                },
                true,
            )
            .unwrap();
        let dst_kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: input_addr,
            input_amount,
            spend_pub: skp.meta_address().spend_pub,
            stealth_tweak: tweak,
            outputs: vec![StealthTransferOutput {
                to_stealth: Address::from_bytes([0x66; 32]),
                stealth_view_tag: 7,
                amount: input_amount.checked_sub(fee).unwrap(),
            }],
            fee,
            expires_epoch: EpochId(10),
        };
        let dst_id = tx_signing_digest(&chain, &dst_kind);
        let dst_sig = skp
            .sign_claim(&chain, &input_addr, &Address(dst_id.0), &tweak)
            .to_bytes();
        let dst_tx = Transaction::new(dst_id, dst_kind, dst_sig);
        let dst_vc = plain_wire_value_commitment(&dst_tx.id);
        let frozen_stealth = BTreeSet::from([input_addr]);
        let stealth_frozen_ctx = FastPayAdmissionCtx {
            chain: &chain,
            state: engine.state(),
            min_fee_bits: MIN_BASE_FEE_BITS,
            active_epoch: EpochId(2),
            day: 0,
            frozen_accounts: None,
            frozen_stealth: Some(&frozen_stealth),
        };
        let err = admit_and_persist_fast_pay_vote(
            &stealth_frozen_ctx,
            &dst_tx,
            &dst_vc,
            &[],
            &mut locks,
            &mut sink,
            |_, _| true,
            |_| {
                events.borrow_mut().push("sign");
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            FastPayVoteError::Rejected(PaymentRejection::HeldForSeal)
        );
        assert!(events.borrow().is_empty());

        // C. Equivocation attempt on locked (alice, 0) slot -> EquivocationLock without sink/signer.
        let open_ctx = FastPayAdmissionCtx {
            chain: &chain,
            state: engine.state(),
            min_fee_bits: MIN_BASE_FEE_BITS,
            active_epoch: EpochId(2),
            day: 0,
            frozen_accounts: None,
            frozen_stealth: None,
        };
        let _first = admit_and_persist_fast_pay_vote(
            &open_ctx,
            &tx1,
            &vc1,
            &[],
            &mut locks,
            &mut sink,
            |_, _| true,
            |d| {
                events.borrow_mut().push("sign");
                *d
            },
        )
        .expect("first tx locks slot");
        events.borrow_mut().clear();

        let err = admit_and_persist_fast_pay_vote(
            &open_ctx,
            &tx2_conflict,
            &vc2,
            &[],
            &mut locks,
            &mut sink,
            |_, _| true,
            |_| {
                events.borrow_mut().push("sign");
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            FastPayVoteError::Rejected(PaymentRejection::EquivocationLock)
        );
        assert!(events.borrow().is_empty());

        // D. Bulletproof-carrying FastTransfer: false verifier rejects before sink/signer;
        //    true verifier succeeds in ["fsync", "sign"] order.
        let bp_vc = [0x77u8; 32];
        let bp_bytes = vec![0x88u8; 672];
        let bp_kind = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth: Address::from_bytes([0x25; 32]),
            stealth_view_tag: 9,
            amount: Amount::from_credits(3).unwrap(),
            fee,
            nonce: 0,
            commitment: fast_transfer_commit_tag(&bp_vc),
            innocence_nullifier: None,
        };
        let bp_id = tx_signing_digest(&chain, &bp_kind);
        let bp_sig = alice.sign_publishing_key_bundle(bp_id.as_bytes()).unwrap();
        let bp_tx = Transaction::new(bp_id, bp_kind, bp_sig.to_bytes());
        let mut fresh_locks = BTreeMap::new();

        let err = admit_and_persist_fast_pay_vote(
            &open_ctx,
            &bp_tx,
            &bp_vc,
            &bp_bytes,
            &mut fresh_locks,
            &mut sink,
            |_, _| false,
            |_| {
                events.borrow_mut().push("sign");
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            FastPayVoteError::Rejected(PaymentRejection::InvalidBulletproof)
        );
        assert!(events.borrow().is_empty());
        assert!(fresh_locks.is_empty());

        let bp_token = admit_and_persist_fast_pay_vote(
            &open_ctx,
            &bp_tx,
            &bp_vc,
            &bp_bytes,
            &mut fresh_locks,
            &mut sink,
            |vc, bp| vc == &bp_vc && bp.len() == 672,
            |d| {
                events.borrow_mut().push("sign");
                *d
            },
        )
        .expect("valid Bulletproof admitted");
        assert_eq!(*events.borrow(), vec!["fsync", "sign"]);
        assert_eq!(bp_token.tx_id(), bp_tx.id);
    }

    #[test]
    fn pool_spend_vote_fsyncs_xcrpsv01_before_signing_and_enforces_anti_equivocation() {
        let chain = test_chain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(1));
        let fee =
            crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, rules.min_base_fee_bits) as u64;
        let value = fee.saturating_mul(10);
        let alice = SpendingKey::from_seed(&[0x31; 32]);

        let mut engine = WalEngine::new_empty();
        let mut wal_sink = MemWalSink::new();
        let (tree, note, pos) =
            seed_pool_note_in_engine(&mut engine, &mut wal_sink, &alice, value, [0x32; 32]);

        let make_spend = |seed: u8| {
            let input = SpendInput {
                note: note.clone(),
                position: pos,
                path: tree.path(u64::from(pos)).unwrap(),
                ask: alice.ask,
                nk: alice.nk,
            };
            let out = create_note(&alice.address(), value - fee, b"", &[seed; 32]).unwrap();
            let tx = build_pool_tx(
                &chain,
                tree.root(),
                &[input],
                &[out],
                fee,
                None,
                None,
                [seed; 32],
            )
            .unwrap();
            PoolSpend::decode(&chain, &tx.to_bytes()).unwrap()
        };

        let s1 = make_spend(0x41);
        let s2 = make_spend(0x42);

        let ctx = PoolSpendAdmissionCtx {
            chain: &chain,
            state: engine.state(),
            min_fee_bits: rules.min_base_fee_bits,
            active_epoch: EpochId(1),
            max_committee_members: rules.max_committee_members,
        };

        // 1. Failing DurableGuardSink aborts without calling signer or mutating vote_state.
        let fail_events = RefCell::new(Vec::new());
        let mut failing_sink = RecordingGuardSink::failing(&fail_events, "xcrpsv01 write failed");
        let mut vote_state = PoolSpendVoteState::default();
        let mut signer_called = false;
        let err = admit_and_persist_pool_spend_vote(
            &ctx,
            &s1,
            &mut vote_state,
            &mut failing_sink,
            |_| {
                signer_called = true;
                Hash32::ZERO
            },
        )
        .unwrap_err();
        assert_eq!(err, PoolSpendVoteError::Sink("xcrpsv01 write failed"));
        assert!(!signer_called);
        assert!(vote_state.my_votes.is_empty());
        assert_eq!(*fail_events.borrow(), vec!["fsync"]);

        // 2. Succeeding DurableGuardSink writes XCRPSV01 strictly BEFORE signing.
        let ok_events = RefCell::new(Vec::new());
        let mut ok_sink = RecordingGuardSink::ok(&ok_events);
        let token =
            admit_and_persist_pool_spend_vote(&ctx, &s1, &mut vote_state, &mut ok_sink, |digest| {
                ok_events.borrow_mut().push("sign");
                *digest
            })
            .expect("admit and persist pool-spend vote");

        assert_eq!(*ok_events.borrow(), vec!["fsync", "sign"]);
        assert_eq!(token.spend_id(), s1.id);
        assert_eq!(token.vote_digest(), pool_spend_vote_digest(&chain, &s1.id));
        assert_eq!(token.epoch(), EpochId(1));
        assert_eq!(token.nullifiers(), s1.nullifiers.as_slice());
        assert_eq!(token.signed_vote(), &pool_spend_vote_digest(&chain, &s1.id));
        assert_eq!(&token.encoded_vote_log()[..8], &POOL_SPEND_VOTES_MAGIC);

        let decoded = decode_pool_spend_votes(token.encoded_vote_log()).expect("decode XCRPSV01");
        assert_eq!(decoded.0, EpochId(1));
        assert!(!decoded.1);
        assert_eq!(decoded.2.get(&s1.id), Some(&s1.nullifiers));
        assert_eq!(PoolSpendVoteState::from_recorded(decoded), vote_state);

        // 3. Competing spend sharing the same nullifier is rejected before sink or signer.
        ok_events.borrow_mut().clear();
        let err =
            admit_and_persist_pool_spend_vote(&ctx, &s2, &mut vote_state, &mut ok_sink, |_| {
                ok_events.borrow_mut().push("sign");
                Hash32::ZERO
            })
            .unwrap_err();
        assert!(matches!(err, PoolSpendVoteError::VoteRefused(_)));
        assert!(ok_events.borrow().is_empty());

        // 4. After begin_seal_and_persist, even re-voting for s1 is refused before sink or signer.
        let seal_bytes = vote_state
            .begin_seal_and_persist(EpochId(1), &mut ok_sink)
            .expect("persist seal_began");
        assert!(decode_pool_spend_votes(&seal_bytes).unwrap().1);
        ok_events.borrow_mut().clear();
        let err =
            admit_and_persist_pool_spend_vote(&ctx, &s1, &mut vote_state, &mut ok_sink, |_| {
                ok_events.borrow_mut().push("sign");
                Hash32::ZERO
            })
            .unwrap_err();
        assert!(matches!(err, PoolSpendVoteError::VoteRefused(_)));
        assert!(ok_events.borrow().is_empty());
    }

    #[test]
    fn apply_certified_fast_pay_and_sealed_pool_spends_into_wal_are_atomic() {
        let chain = test_chain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(1));

        let mut engine = WalEngine::new_empty();
        let mut wal_sink = MemWalSink::new();
        let mut alice = seed_account_in_engine(
            &mut engine,
            &mut wal_sink,
            [0x15; 32],
            Amount::from_credits(50).unwrap(),
        );
        let to_stealth = Address::from_bytes([0x29; 32]);
        let amount = Amount::from_credits(7).unwrap();
        let (tx, _) = build_fast_transfer(
            &chain,
            &mut alice,
            to_stealth,
            amount,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            0,
        );

        // Failing WAL sink leaves state root, next_seq, and locks bit-identical.
        let root_before = engine.state().state_merkle_root();
        let seq_before = engine.next_seq();
        let mut locks = BTreeMap::new();
        wal_sink.fail_with = Some("wal write failed");
        let err = apply_certified_fast_pay_into_wal(
            &mut engine,
            &mut wal_sink,
            &tx,
            EpochId(1),
            0,
            0,
            &mut locks,
        )
        .unwrap_err();
        assert_eq!(
            err,
            FastPayApplyError::Wal(WalEngineError::Sink("wal write failed"))
        );
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert!(locks.is_empty());

        // Succeeding WAL sink commits atomically with sync_now = true and replays bit-identically.
        wal_sink.fail_with = None;
        let applied = apply_certified_fast_pay_into_wal(
            &mut engine,
            &mut wal_sink,
            &tx,
            EpochId(1),
            0,
            0,
            &mut locks,
        )
        .expect("commit certified fast pay");
        assert_eq!(wal_sink.last_sync_now, Some(true));
        assert_eq!(applied.tx_id, tx.id);
        assert_eq!(applied.lock_slot, (alice.address(), 0));
        assert_eq!(applied.records_applied, 2);
        assert_eq!(applied.new_state_root, engine.state().state_merkle_root());
        assert_eq!(engine.state().stealth_utxos.get(&to_stealth), Some(&amount));
        assert_eq!(locks.get(&(alice.address(), 0)), Some(&tx.id));

        // Now test sealed pool spend atomic WAL commit and rollback on sink error.
        let fee =
            crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, rules.min_base_fee_bits) as u64;
        let value = fee.saturating_mul(10);
        let pool_owner = SpendingKey::from_seed(&[0x33; 32]);
        let (tree, note, pos) =
            seed_pool_note_in_engine(&mut engine, &mut wal_sink, &pool_owner, value, [0x34; 32]);
        let input = SpendInput {
            note,
            position: pos,
            path: tree.path(u64::from(pos)).unwrap(),
            ask: pool_owner.ask,
            nk: pool_owner.nk,
        };
        let out = create_note(&pool_owner.address(), value - fee, b"", &[0x45; 32]).unwrap();
        let pool_tx = build_pool_tx(
            &chain,
            tree.root(),
            &[input],
            &[out],
            fee,
            None,
            None,
            [0x45; 32],
        )
        .unwrap();
        let spend = PoolSpend::decode(&chain, &pool_tx.to_bytes()).unwrap();
        let list = SealPoolSpendList {
            spends: vec![spend.id],
            releases: Vec::new(),
        };
        let held = BTreeMap::from([(spend.id, spend.clone())]);

        let root_before_pool = engine.state().state_merkle_root();
        wal_sink.fail_with = Some("pool wal failed");
        let err = apply_sealed_pool_spends_into_wal(
            &mut engine,
            &mut wal_sink,
            &chain,
            EpochId(2),
            &list,
            &|id| held.get(id).cloned(),
            rules,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err,
            SealedPoolSpendApplyError::Wal(WalEngineError::Sink("pool wal failed"))
        );
        assert_eq!(engine.state().state_merkle_root(), root_before_pool);

        wal_sink.fail_with = None;
        let committed = apply_sealed_pool_spends_into_wal(
            &mut engine,
            &mut wal_sink,
            &chain,
            EpochId(2),
            &list,
            &|id| held.get(id).cloned(),
            rules,
            true,
        )
        .expect("commit sealed pool spend");
        assert_eq!(committed.outcomes, vec![(spend.id, POOL_SPEND_SETTLED)]);
        assert_eq!(committed.fees.len(), 1);
        assert_eq!(committed.new_state_root, engine.state().state_merkle_root());
        assert!(engine.state().spent_nullifiers.contains(&spend.id));
        let raw_nf = xcr_stark_circuits::pool::digest_bytes(&spend.tx.nullifiers[0]);
        assert!(
            engine.state().pq_pool_raw_nullifiers.contains(&raw_nf),
            "08 HIGH-09 / C-15: every PQ pool spend must record its raw 32-byte RPO nullifier"
        );

        // Full WAL replay must reproduce the exact state Merkle root.
        let replayed =
            WalEngine::from_replayed_wal_bytes(&wal_sink.bytes, None).expect("replay WAL bytes");
        assert_eq!(
            replayed.engine.state().state_merkle_root(),
            engine.state().state_merkle_root()
        );
        assert!(
            replayed
                .engine
                .state()
                .pq_pool_raw_nullifiers
                .contains(&raw_nf),
            "raw 32-byte RPO nullifier must survive WAL replay"
        );
    }

    #[test]
    fn execute_contract_op_into_wal_commits_and_rolls_back_cleanly_on_sink_error() {
        let chain = NetworkProfile::TestnetBeta.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let ctx = Ctx {
            legacy_supply_floor_bps: 0,
            ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
        };

        let alice_seed = [0xA1; 32];
        let kp = account_keypair(&alice_seed);
        let mut engine = WalEngine::new_empty();
        let mut wal_sink = MemWalSink::new();
        engine
            .validate_and_append(
                &mut wal_sink,
                WalRecord::RecordEpochSettlement {
                    epoch: EpochId(1),
                    minted_emission: Amount::from_credits(10).unwrap(),
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: Vec::new(),
                },
                true,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut wal_sink,
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_credits(10).unwrap(),
                        Amount::from_credits(10).unwrap(),
                    ),
                },
                true,
            )
            .unwrap();

        let fee = crate::test_fee(&ctx);
        let burn_amount = Amount::from_credits(2).unwrap();
        let (burner, burner_pubkey, burn_id, signature_bytes) = sign_burn_receipt_with_fee(
            &chain,
            &alice_seed,
            None,
            burn_amount.bits(),
            "rollback-test",
            fee,
            [7; 16],
        )
        .unwrap();
        let req = NodeRpcRequest::BurnWithReceipt {
            burn_id,
            burner,
            burner_pubkey,
            asset_id: None,
            amount_bits_or_units: burn_amount.bits(),
            memo: alloc::string::String::from("rollback-test"),
            fee,
            salt: [7; 16],
            signature_bytes,
        };

        // 1. Failing WalByteSink leaves engine.state_merkle_root() and next_seq() bit-identical.
        let root_before = engine.state().state_merkle_root();
        let seq_before = engine.next_seq();
        wal_sink.fail_with = Some("disk full");
        let err =
            execute_contract_op_into_wal(&mut engine, &mut wal_sink, &chain, &req, &ctx, true)
                .unwrap_err();
        assert_eq!(
            err,
            ContractOpExecError::Wal(WalEngineError::Sink("disk full"))
        );
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);

        // 2. Succeeding WalByteSink commits canonically and returns receipt with post-commit root.
        wal_sink.fail_with = None;
        let exec =
            execute_contract_op_into_wal(&mut engine, &mut wal_sink, &chain, &req, &ctx, true)
                .expect("execute contract op");
        assert!(exec.mutated);
        assert!(exec.records_applied >= 1);
        assert_eq!(exec.fees.len(), 1);
        let post_root = engine.state().state_merkle_root();
        assert_ne!(post_root, root_before);
        match exec.response {
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                ..
            } => {
                assert!(accepted);
                assert_eq!(contract_id, burn_id);
                assert_eq!(amount, burn_amount);
                assert_eq!(new_state_root, post_root);
            }
            other => panic!("expected ContractReceipt, got {other:?}"),
        }

        // 3. Read-only query does not touch sink or mutate state.
        let syncs_before = wal_sink.sync_calls;
        let query = execute_contract_op_into_wal(
            &mut engine,
            &mut wal_sink,
            &chain,
            &NodeRpcRequest::GetSupplyAndContractsSummary,
            &ctx,
            true,
        )
        .expect("read-only summary");
        assert!(!query.mutated);
        assert_eq!(query.records_applied, 0);
        assert_eq!(wal_sink.sync_calls, syncs_before);

        // 4. Unhandled request returns UnhandledRequest without touching sink.
        let unhandled = execute_contract_op_into_wal(
            &mut engine,
            &mut wal_sink,
            &chain,
            &NodeRpcRequest::GetStatus,
            &ctx,
            true,
        )
        .unwrap_err();
        assert_eq!(unhandled, ContractOpExecError::UnhandledRequest);

        // 5. Full WAL replay reproduces the exact post-commit Merkle root.
        let replayed = WalEngine::from_replayed_wal_bytes(&wal_sink.bytes, None)
            .expect("replay contract op WAL");
        assert_eq!(replayed.engine.state().state_merkle_root(), post_root);
    }

    #[test]
    fn admission_and_wal_guards_reject_bad_sig_stale_anchor_cap_and_blocked_spender() {
        let chain = test_chain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(1));

        // 1. Bad fast-pay signature rejected before sink or signer.
        let mut engine = WalEngine::new_empty();
        let mut wal_sink = MemWalSink::new();
        let mut alice = seed_account_in_engine(
            &mut engine,
            &mut wal_sink,
            [0x51; 32],
            Amount::from_credits(50).unwrap(),
        );
        let (mut bad_tx, vc) = build_fast_transfer(
            &chain,
            &mut alice,
            Address::from_bytes([0x52; 32]),
            Amount::from_credits(1).unwrap(),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            0,
        );
        if let Some(last) = bad_tx.signature_bytes.last_mut() {
            *last ^= 0xFF;
        }
        let fp_ctx = FastPayAdmissionCtx {
            chain: &chain,
            state: engine.state(),
            min_fee_bits: MIN_BASE_FEE_BITS,
            active_epoch: EpochId(1),
            day: 0,
            frozen_accounts: None,
            frozen_stealth: None,
        };
        let events = RefCell::new(Vec::new());
        let mut guard_sink = RecordingGuardSink::ok(&events);
        let mut locks = BTreeMap::new();
        let err = admit_and_persist_fast_pay_vote(
            &fp_ctx,
            &bad_tx,
            &vc,
            &[],
            &mut locks,
            &mut guard_sink,
            |_, _| true,
            |_| events.borrow_mut().push("sign"),
        )
        .unwrap_err();
        assert_eq!(
            err,
            FastPayVoteError::Rejected(PaymentRejection::InvalidSignature)
        );
        assert!(events.borrow().is_empty());
        assert!(locks.is_empty());

        // 2. Pool spend with stale/missing anchor and per-epoch vote cap rejected before sink/signer.
        let fee = rules.min_base_fee_bits as u64;
        let value = fee.saturating_mul(100);
        let pool_owner = SpendingKey::from_seed(&[0x53; 32]);
        let (tree, note, pos) =
            seed_pool_note_in_engine(&mut engine, &mut wal_sink, &pool_owner, value, [0x54; 32]);
        let input = SpendInput {
            note,
            position: pos,
            path: tree.path(u64::from(pos)).unwrap(),
            ask: pool_owner.ask,
            nk: pool_owner.nk,
        };
        let out = create_note(&pool_owner.address(), value - fee, b"", &[0x55; 32]).unwrap();
        let pool_tx = build_pool_tx(
            &chain,
            tree.root(),
            &[input],
            &[out],
            fee,
            None,
            None,
            [0x55; 32],
        )
        .unwrap();
        let spend = PoolSpend::decode(&chain, &pool_tx.to_bytes()).unwrap();

        // Stale anchor: empty state without anchors.
        let empty_engine = WalEngine::new_empty();
        let stale_ctx = PoolSpendAdmissionCtx {
            chain: &chain,
            state: empty_engine.state(),
            min_fee_bits: rules.min_base_fee_bits,
            active_epoch: EpochId(1),
            max_committee_members: rules.max_committee_members,
        };
        let mut vote_state = PoolSpendVoteState::default();
        let err = admit_and_persist_pool_spend_vote(
            &stale_ctx,
            &spend,
            &mut vote_state,
            &mut guard_sink,
            |_| events.borrow_mut().push("sign"),
        )
        .unwrap_err();
        assert!(matches!(err, PoolSpendVoteError::SpendRejected(_)));
        assert!(events.borrow().is_empty());

        // Vote cap reached: fill `my_votes` to cap for epoch 1.
        let cap = member_vote_cap(rules.max_committee_members);
        vote_state.votes_epoch = EpochId(1);
        for i in 0..cap {
            let mut id_bytes = [0u8; 32];
            id_bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            id_bytes[31] = 0xEE;
            vote_state.my_votes.insert(Hash32(id_bytes), Vec::new());
        }
        let live_ctx = PoolSpendAdmissionCtx {
            chain: &chain,
            state: engine.state(),
            min_fee_bits: rules.min_base_fee_bits,
            active_epoch: EpochId(1),
            max_committee_members: rules.max_committee_members,
        };
        let err = admit_and_persist_pool_spend_vote(
            &live_ctx,
            &spend,
            &mut vote_state,
            &mut guard_sink,
            |_| events.borrow_mut().push("sign"),
        )
        .unwrap_err();
        assert!(matches!(err, PoolSpendVoteError::VoteRefused(_)));
        assert!(events.borrow().is_empty());

        // 3. WalSpendGuard blocking a contract op leaves state_merkle_root() bit-identical and
        //    never touches the WAL sink.
        let testnet = NetworkProfile::TestnetBeta.chain_domain();
        let testnet_sched = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let op_ctx = Ctx {
            legacy_supply_floor_bps: 0,
            ..Ctx::new(testnet_sched.rules_at(EpochId(0)), 1_900_000_000)
        };
        let bob_seed = [0xB2; 32];
        let bob_kp = account_keypair(&bob_seed);
        engine
            .validate_and_append(
                &mut wal_sink,
                WalRecord::RecordEpochSettlement {
                    epoch: EpochId(engine.state().latest_epoch.0 + 1),
                    minted_emission: Amount::from_credits(10).unwrap(),
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: Vec::new(),
                },
                true,
            )
            .unwrap();
        engine
            .validate_and_append(
                &mut wal_sink,
                WalRecord::UpsertAccount {
                    address: bob_kp.address(),
                    public_key: bob_kp.public_key(),
                    state: AccountState::new(
                        Amount::from_credits(10).unwrap(),
                        Amount::from_credits(10).unwrap(),
                    ),
                },
                true,
            )
            .unwrap();
        let burn_fee = crate::test_fee(&op_ctx);
        let burn_amt = Amount::from_credits(1).unwrap();
        let (burner, burner_pubkey, burn_id, signature_bytes) = sign_burn_receipt_with_fee(
            &testnet,
            &bob_seed,
            None,
            burn_amt.bits(),
            "guarded",
            burn_fee,
            [9; 16],
        )
        .unwrap();
        let burn_req = NodeRpcRequest::BurnWithReceipt {
            burn_id,
            burner,
            burner_pubkey,
            asset_id: None,
            amount_bits_or_units: burn_amt.bits(),
            memo: alloc::string::String::from("guarded"),
            fee: burn_fee,
            salt: [9; 16],
            signature_bytes,
        };
        engine.forbid_debited_accounts(BTreeSet::from([burner]));
        let root_before = engine.state().state_merkle_root();
        let wal_len_before = wal_sink.bytes.len();
        let err = execute_contract_op_into_wal(
            &mut engine,
            &mut wal_sink,
            &testnet,
            &burn_req,
            &op_ctx,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ContractOpExecError::Wal(WalEngineError::SpendGuardBlocked(burner))
        );
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(wal_sink.bytes.len(), wal_len_before);
    }
}
