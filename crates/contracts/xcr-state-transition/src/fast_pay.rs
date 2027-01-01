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

//! Pure deterministic 1-RTT fast-pay state validation, record emission, and cross-path
//! `SealReserves` / fast-pay lock conflict rules (`docs/CONSENSUS_PONC.md` §4.3).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Instant-payment state validation, commitment binding, stealth claim
//!   nullifier derivation, finalized record construction, and mutual-exclusion conflict rules
//!   between instant-payment votes and epoch-seal reserves must match identically across all
//!   validators and nodes; any unilateral edit forks Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::{
    NetworkProfile, plain_wire_value_commitment, plaintext_fast_transfer_commitment,
    tx_signing_digest_for_tx,
};
use xcr_crypto::{
    HybridKeyBundle, PublicKey, Signature, SignatureScheme, SpendSignatureError, StealthClaim,
    domain_hash, verify_account_spend, verify_stealth_claim,
};
use xcr_primitives::{
    AccountError, Address, Amount, ChainDomain, EpochId, FeeSplit, Hash32, Transaction,
    TransactionKind,
};
use xcr_stark_circuits::association_set_air::verify_clean_origin;
use xcr_stark_circuits::association_set_proof::PoolInnocence;
use xcr_stark_circuits::pool::digest_bytes;
use xcr_state::{LedgerState, WalRecord, fast_nullifier_key};
use xcr_wire_protocol::p2p::SealReserves;
use xcr_wire_protocol::rpc::MAX_STEALTH_CLAIM_V3_BYTES;

use crate::charge_split;

/// Number of seconds in one canonical UTC ledger day (`86_400`).
pub const SECS_PER_DAY: u64 = 86_400;

/// Canonical UTC day index derived from a seal timestamp (`seal_time_unix / SECS_PER_DAY`).
#[inline]
pub const fn day_index(seal_time_unix: u64) -> u64 {
    seal_time_unix / SECS_PER_DAY
}

/// Domain-separation tag for Pedersen value commitments carried on `FastTransfer` transactions.
pub const COMMIT_TAG: &str = "XCR.CLI.COMMIT_TAG.V1";
/// Domain-separation tag for the wave-0 stealth output claim nullifier.
pub const STEALTH_CLAIM_NULL_V1: &str = "XCR.STEALTH.CLAIM_NULL.V1";
/// Domain-separation tag for wave `>= 1` stealth output claim nullifiers.
pub const STEALTH_CLAIM_NULL_V2: &str = "XCR.STEALTH.CLAIM_NULL.V2";
/// Maximum wave index scanned when deriving an unused stealth claim nullifier.
pub const MAX_STEALTH_CLAIM_WAVES: u64 = 1_024;

/// Computes the signed `FastTransfer::commitment` binding a 32-byte Pedersen `value_commitment`.
#[inline]
pub fn fast_transfer_commit_tag(value_commitment: &[u8; 32]) -> Hash32 {
    domain_hash(COMMIT_TAG, &[value_commitment])
}

/// Computes the wave-0 stealth output claim nullifier (`XCR.STEALTH.CLAIM_NULL.V1`).
#[inline]
pub fn stealth_claim_nullifier_v1(one_time_address: &Address) -> Hash32 {
    domain_hash(STEALTH_CLAIM_NULL_V1, &[one_time_address.as_bytes()])
}

/// Computes the wave `>= 1` stealth output claim nullifier (`XCR.STEALTH.CLAIM_NULL.V2`).
#[inline]
pub fn stealth_claim_nullifier_v2(one_time_address: &Address, wave: u64) -> Hash32 {
    domain_hash(
        STEALTH_CLAIM_NULL_V2,
        &[one_time_address.as_bytes(), &wave.to_le_bytes()],
    )
}

/// Finds the first unspent stealth claim nullifier for `one_time_address` (wave `0` via
/// [`stealth_claim_nullifier_v1`], then waves `1..=MAX_STEALTH_CLAIM_WAVES` via
/// [`stealth_claim_nullifier_v2`]).
pub fn next_stealth_claim_nullifier(
    state: &LedgerState,
    one_time_address: &Address,
) -> Option<Hash32> {
    let base_nullifier = stealth_claim_nullifier_v1(one_time_address);
    let mut wave = 0u64;
    loop {
        let nf = if wave == 0 {
            base_nullifier
        } else {
            stealth_claim_nullifier_v2(one_time_address, wave)
        };
        if !state.spent_nullifiers.contains(&nf) {
            return Some(nf);
        }
        wave += 1;
        if wave > MAX_STEALTH_CLAIM_WAVES {
            return None;
        }
    }
}

/// The sender's active account key and optional cached hybrid key bundle copied from
/// [`LedgerState`] for deterministic signature verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderKey {
    pub public_key: PublicKey,
    pub bundle: Option<HybridKeyBundle>,
}

impl SenderKey {
    /// Resolves the signing key material required to verify `tx` against `state`.
    pub fn of(tx: &Transaction, state: &LedgerState) -> Option<Self> {
        match &tx.kind {
            TransactionKind::FastTransfer { from, .. }
            | TransactionKind::BatchFastTransfer { from, .. } => {
                let account = state.accounts.get(from)?;
                let public_key = state
                    .key_records
                    .get(from)
                    .map_or(account.public_key, |record| record.active_pubkey);
                Some(Self {
                    public_key,
                    bundle: state.key_bundles.get(from).cloned(),
                })
            }
            TransactionKind::DirectStealthTransfer {
                input_one_time_address,
                spend_pub,
                ..
            } => {
                if !state
                    .stealth_utxos
                    .get(input_one_time_address)
                    .is_some_and(|amt| !amt.is_zero())
                {
                    return None;
                }
                Some(Self {
                    public_key: PublicKey {
                        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                        merkle_root: Hash32(*spend_pub),
                    },
                    bundle: None,
                })
            }
            TransactionKind::VaultQueueWithdrawal { .. }
            | TransactionKind::VaultEmergencyCancel { .. } => None,
        }
    }
}

/// Returns the single-owner non-equivocation lock slot `(address, nonce_or_zero)` for any
/// 1-RTT fast-path payment variant (`FastTransfer`, `BatchFastTransfer`, `DirectStealthTransfer`).
pub fn fast_path_slot(tx: &Transaction) -> Option<(Address, u64)> {
    match &tx.kind {
        TransactionKind::FastTransfer { from, nonce, .. }
        | TransactionKind::BatchFastTransfer { from, nonce, .. } => Some((*from, *nonce)),
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            ..
        } => Some((*input_one_time_address, 0)),
        TransactionKind::VaultQueueWithdrawal { .. }
        | TransactionKind::VaultEmergencyCancel { .. } => None,
    }
}

/// Returns `true` when `tx` funds `target` with a non-zero stealth output across any fast-path
/// payment variant (`FastTransfer`, `BatchFastTransfer`, or `DirectStealthTransfer`).
pub fn tx_funds_stealth_output(tx: &Transaction, target: &Address) -> bool {
    match &tx.kind {
        TransactionKind::FastTransfer {
            to_stealth, amount, ..
        } => to_stealth == target && !amount.is_zero(),
        TransactionKind::BatchFastTransfer { outputs, .. }
        | TransactionKind::DirectStealthTransfer { outputs, .. } => outputs
            .iter()
            .any(|o| o.to_stealth == *target && !o.amount.is_zero()),
        TransactionKind::VaultQueueWithdrawal { .. }
        | TransactionKind::VaultEmergencyCancel { .. } => false,
    }
}

/// Result of verifying a fast-path payment.
pub type Verdict = Result<(), PaymentRejection>;

/// Converts a Bulletproof verification boolean into a canonical [`Verdict`].
#[inline]
pub const fn bulletproof_verdict(ok: bool) -> Verdict {
    if ok {
        Ok(())
    } else {
        Err(PaymentRejection::InvalidBulletproof)
    }
}

/// Deterministic reason a fast-path payment is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentRejection {
    Duplicate,
    NotFastTransfer,
    CommitmentMismatch,
    FeeTooLow,
    EquivocationLock,
    UnknownSender,
    InvalidSignature,
    MalformedSignature,
    KeyBundleRequired(SpendSignatureError),
    AmountOverflow,
    Account(AccountError),
    InvalidBulletproof,
    /// The committee is deciding a seal whose operations spend from the sender's Account or
    /// stealth output.
    HeldForSeal,
    /// The payment's `expires_epoch` has passed or exceeds the 24-hour maximum horizon (`IFR-12`).
    Expired(&'static str),
    /// A `FastTransfer` carried a non-zero `innocence_nullifier` without a valid cryptographic
    /// Proof-of-Innocence (`PoolInnocence`) committing to `(innocence_nullifier, tx.id)` (`C-16`).
    InvalidInnocenceProof,
}

impl fmt::Display for PaymentRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate => f.write_str("rejected: duplicate transaction"),
            Self::NotFastTransfer => f.write_str("rejected: expected FastTransfer"),
            Self::CommitmentMismatch => f.write_str(
                "rejected: Pedersen value_commitment does not match signed tx commitment",
            ),
            Self::FeeTooLow => f.write_str("rejected: fee below base minimum"),
            Self::EquivocationLock => {
                f.write_str("rejected: double-spend equivocation lock conflict")
            }
            Self::UnknownSender => f.write_str("rejected: unknown sender Pocket"),
            Self::InvalidSignature => f.write_str("rejected: invalid sender signature"),
            Self::MalformedSignature => f.write_str("rejected: malformed sender signature"),
            Self::KeyBundleRequired(e) => write!(f, "rejected: {e}"),
            Self::AmountOverflow => write!(f, "{}", AccountError::AmountOverflow),
            Self::Account(e) => write!(f, "rejected: {e}"),
            Self::InvalidBulletproof => {
                f.write_str("rejected: 64-bit Bulletproof verification failed")
            }
            Self::HeldForSeal => f.write_str(
                "rejected: a contract operation of this Pocket is being sealed; send the \
                 payment again in a moment",
            ),
            Self::Expired(msg) => {
                if let Some(rest) = msg.strip_prefix("rejected: ") {
                    write!(f, "rejected: {rest}")
                } else {
                    write!(f, "rejected: {msg}")
                }
            }
            Self::InvalidInnocenceProof => f.write_str(
                "rejected: invalid or missing Proof-of-Innocence for innocence_nullifier",
            ),
        }
    }
}

impl core::error::Error for PaymentRejection {}

/// Evaluates compact zero-range-proof commitment bindings (`IFR-11`):
/// - Returns `None` only for `FastTransfer` carrying a non-empty 672-byte `BulletproofRange64`.
/// - Returns `Some(Ok(()))` when `bulletproof_672.is_empty()` and `value_commitment` matches the
///   exact plaintext commitment rule.
/// - Fails closed (`Some(Err(..))`) on any forged commitment or unexpected proof payload.
pub fn plaintext_commitment_verdict(
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
) -> Option<Verdict> {
    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            amount,
            fee,
            nonce,
            commitment,
            ..
        } => {
            if !bulletproof_672.is_empty() {
                return None;
            }
            if amount.checked_add(*fee).is_none() {
                return Some(Err(PaymentRejection::AmountOverflow));
            }
            let (expected_vc, expected_commit) =
                plaintext_fast_transfer_commitment(from, *nonce, *amount);
            if *value_commitment == expected_vc && *commitment == expected_commit {
                Some(Ok(()))
            } else {
                Some(Err(PaymentRejection::CommitmentMismatch))
            }
        }
        TransactionKind::BatchFastTransfer { fee, .. }
        | TransactionKind::DirectStealthTransfer { fee, .. } => {
            if !bulletproof_672.is_empty() {
                return Some(Err(PaymentRejection::InvalidBulletproof));
            }
            let Some(sum) = tx.checked_output_sum() else {
                return Some(Err(PaymentRejection::AmountOverflow));
            };
            if sum.checked_add(*fee).is_none() {
                return Some(Err(PaymentRejection::AmountOverflow));
            }
            if *value_commitment == plain_wire_value_commitment(&tx.id) {
                Some(Ok(()))
            } else {
                Some(Err(PaymentRejection::CommitmentMismatch))
            }
        }
        _ => Some(Err(PaymentRejection::NotFastTransfer)),
    }
}

/// Verifies that a [`StealthClaim`] binds cleanly to a declared `spend_pub` (`C-11`/`C-12`):
/// - `PqHybridWithSpendKey`: requires exact `claim.spend_pub == declared_spend_pub`.
/// - `PostLatticeSpendBound`: requires `declared_spend_pub` to be all-zero (unlinkable) or equal
///   to `claim.pq_spend_root`.
/// - `Unlinkable`: publishes no static spend key, so `declared_spend_pub` MUST be all-zero
///   (`Z-03`: never leak a linkable static key alongside an unlinkable claim).
#[inline]
pub(crate) fn stealth_claim_matches_spend_pub(
    claim: &StealthClaim,
    declared_spend_pub: &[u8; 32],
) -> bool {
    match claim {
        StealthClaim::PqHybridWithSpendKey { spend_pub, .. } => spend_pub == declared_spend_pub,
        StealthClaim::PostLatticeSpendBound { pq_spend_root, .. } => {
            *declared_spend_pub == [0u8; 32] || pq_spend_root == declared_spend_pub
        }
        StealthClaim::Unlinkable { .. } => *declared_spend_pub == [0u8; 32],
    }
}

/// Verifies a `FastTransfer`'s optional `innocence_nullifier` (`C-16`):
/// 1. Rejects `Hash32::ZERO` (never emit an empty nullifier).
/// 2. Checks replay against the domain-namespaced ledger key `fast_nullifier_key(nf)`.
/// 3. Requires `tx.extensions` (after any `XCRE` expiry header, `Z-10`) to decode as a
///    single-proof [`PoolInnocence`] whose statement binds `exclusion_nullifier == nf` and
///    `tx_binding == tx.id`, whose `association_root` equals the ledger's consensus
///    clean-origin frontier root (`Z-01`: never a self-made association set), and passes PQ-128
///    suite `0x02` STARK verification via [`verify_clean_origin`] (`Z-02`).
fn verify_fast_transfer_innocence(
    tx: &Transaction,
    nf: &Hash32,
    state: &LedgerState,
) -> Result<(), PaymentRejection> {
    if *nf == Hash32::ZERO {
        return Err(PaymentRejection::InvalidInnocenceProof);
    }
    if state.spent_nullifiers.contains(&fast_nullifier_key(nf)) {
        return Err(PaymentRejection::Duplicate);
    }
    let Some(trusted_root) = state
        .pq_pool_clean_frontier_root()
        .filter(|r| *r != [0u8; 32])
    else {
        return Err(PaymentRejection::InvalidInnocenceProof);
    };
    let Some(poi) = PoolInnocence::from_bytes(tx.extensions_without_expiry()) else {
        return Err(PaymentRejection::InvalidInnocenceProof);
    };
    if poi.proofs.len() != 1 {
        return Err(PaymentRejection::InvalidInnocenceProof);
    }
    let (st, pf) = &poi.proofs[0];
    if digest_bytes(&st.exclusion_nullifier) != *nf.as_bytes()
        || st.tx_binding != *tx.id.as_bytes()
        || digest_bytes(&st.association_root) != trusted_root
        || verify_clean_origin(st, pf).is_err()
    {
        return Err(PaymentRejection::InvalidInnocenceProof);
    }
    Ok(())
}

/// Checks a fast-path payment's sender or direct stealth-spend signature (`IFR-10`, D4, `C-11/C-12`).
pub fn check_fast_transfer_signature(
    chain: &ChainDomain,
    tx: &Transaction,
    sender: &SenderKey,
) -> Verdict {
    if let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        spend_pub,
        ..
    } = &tx.kind
    {
        if tx.signature_bytes.len() > MAX_STEALTH_CLAIM_V3_BYTES {
            return Err(PaymentRejection::MalformedSignature);
        }
        let Some(claim) = StealthClaim::from_bytes(&tx.signature_bytes) else {
            return Err(PaymentRejection::MalformedSignature);
        };
        let digest = tx_signing_digest_for_tx(chain, tx);
        if tx.id != digest
            || !sender.public_key.scheme.is_quantum_safe_account()
            || sender.public_key.merkle_root != Hash32(*spend_pub)
            || !stealth_claim_matches_spend_pub(&claim, spend_pub)
            || !verify_stealth_claim(chain, input_one_time_address, &Address(digest.0), &claim)
        {
            return Err(PaymentRejection::InvalidSignature);
        }
        return Ok(());
    }
    let sig =
        Signature::from_bytes(&tx.signature_bytes).ok_or(PaymentRejection::MalformedSignature)?;
    let digest = tx_signing_digest_for_tx(chain, tx);
    if tx.id != digest {
        return Err(PaymentRejection::InvalidSignature);
    }
    verify_account_spend(
        &sender.public_key,
        digest.as_bytes(),
        &sig,
        sender.bundle.as_ref(),
    )
    .map_err(|e| match e {
        SpendSignatureError::Invalid => PaymentRejection::InvalidSignature,
        SpendSignatureError::KeyBundleRequired => PaymentRejection::KeyBundleRequired(e),
    })
    .map(|_| ())
}

/// Deterministic state validation of a `DirectStealthTransfer` against `state` and active
/// non-equivocation `locks`.
#[allow(clippy::too_many_arguments)]
pub fn validate_direct_stealth_transfer_state(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    state: &LedgerState,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u128,
    active_epoch: EpochId,
    frozen_stealth: Option<&BTreeSet<Address>>,
) -> Result<(), PaymentRejection> {
    if state.is_tx_finalized(&tx.id) {
        return Err(PaymentRejection::Duplicate);
    }
    tx.check_expiry_at(active_epoch)
        .map_err(PaymentRejection::Expired)?;
    validate_direct_stealth_transfer_body(
        chain,
        tx,
        value_commitment,
        bulletproof_672,
        state,
        locks,
        record_lock,
        min_fee_bits,
        frozen_stealth,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_direct_stealth_transfer_body(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    state: &LedgerState,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u128,
    frozen_stealth: Option<&BTreeSet<Address>>,
) -> Result<(), PaymentRejection> {
    let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        input_amount,
        fee,
        ..
    } = &tx.kind
    else {
        return Err(PaymentRejection::NotFastTransfer);
    };
    if !bulletproof_672.is_empty() {
        return Err(PaymentRejection::InvalidBulletproof);
    }
    if input_amount.is_zero() {
        return Err(PaymentRejection::AmountOverflow);
    }
    let total_out = tx
        .checked_output_sum()
        .ok_or(PaymentRejection::AmountOverflow)?;
    let total_spent = total_out
        .checked_add(*fee)
        .ok_or(PaymentRejection::AmountOverflow)?;
    if total_spent != *input_amount {
        return Err(PaymentRejection::Account(
            AccountError::InsufficientBalance {
                available: *input_amount,
                requested: total_spent,
            },
        ));
    }
    if *value_commitment != plain_wire_value_commitment(&tx.id) {
        return Err(PaymentRejection::CommitmentMismatch);
    }
    if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
        return Err(PaymentRejection::FeeTooLow);
    }
    if let Some(&locked) = locks.get(&(*input_one_time_address, 0))
        && locked != tx.id
    {
        return Err(PaymentRejection::EquivocationLock);
    }
    if frozen_stealth.is_some_and(|frozen| frozen.contains(input_one_time_address)) {
        return Err(PaymentRejection::HeldForSeal);
    }
    let held = state
        .stealth_utxos
        .get(input_one_time_address)
        .copied()
        .filter(|a| !a.is_zero())
        .ok_or(PaymentRejection::UnknownSender)?;
    // `C-22`: Commutative `>=` spend check so an unordered dust top-up arriving before or after
    // this direct stealth spend always debits `*input_amount` and leaves any dust residual intact,
    // converging to identical `state_merkle_root()` across all nodes!
    if held < *input_amount {
        return Err(PaymentRejection::Account(
            AccountError::InsufficientBalance {
                available: held,
                requested: *input_amount,
            },
        ));
    }
    // `08 MED-01`: Verify a wave nullifier is still available (<= MAX_STEALTH_CLAIM_WAVES) so
    // validators never certify a wave-1,025 spend that `apply_fast_transfer_records` would drop.
    if next_stealth_claim_nullifier(state, input_one_time_address).is_none() {
        return Err(PaymentRejection::Duplicate);
    }
    if tx.id != tx_signing_digest_for_tx(chain, tx) {
        return Err(PaymentRejection::InvalidSignature);
    }
    if record_lock {
        locks.insert((*input_one_time_address, 0), tx.id);
    }
    Ok(())
}

/// Deterministic state validation of a fast-path payment (`FastTransfer`, `BatchFastTransfer`, or
/// `DirectStealthTransfer`) against `state`, active non-equivocation `locks`, and active seal
/// reserve freezes (`docs/CONSENSUS_PONC.md` §4.3).
///
/// The signature and optional 672-byte Bulletproof are verified separately.
#[allow(clippy::too_many_arguments)]
pub fn validate_fast_transfer_state(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    state: &LedgerState,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u128,
    active_epoch: EpochId,
    day: u64,
    frozen_accounts: Option<&BTreeSet<Address>>,
    frozen_stealth: Option<&BTreeSet<Address>>,
) -> Result<(), PaymentRejection> {
    validate_fast_transfer_state_with_innocence_mode(
        chain,
        tx,
        value_commitment,
        bulletproof_672,
        state,
        locks,
        record_lock,
        min_fee_bits,
        active_epoch,
        day,
        frozen_accounts,
        frozen_stealth,
        true,
    )
}

/// Like [`validate_fast_transfer_state`], with explicit `verify_innocence` control (`DA-C3 F-12`)
/// so callers checking an already-verified or deferred innocence proof can validate a
/// `FastTransfer { innocence_nullifier: Some(nf) }` against the real `tx.id` and
/// `non_equivocation_locks` without mutating `tx.id`.
#[allow(clippy::too_many_arguments)]
pub fn validate_fast_transfer_state_with_innocence_mode(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    state: &LedgerState,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u128,
    active_epoch: EpochId,
    day: u64,
    frozen_accounts: Option<&BTreeSet<Address>>,
    frozen_stealth: Option<&BTreeSet<Address>>,
    verify_innocence: bool,
) -> Result<(), PaymentRejection> {
    if state.is_tx_finalized(&tx.id) {
        return Err(PaymentRejection::Duplicate);
    }
    tx.check_expiry_at(active_epoch)
        .map_err(PaymentRejection::Expired)?;

    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
            ..
        } => {
            if amount.is_zero() || amount.checked_add(*fee).is_none() {
                return Err(PaymentRejection::AmountOverflow);
            }
            // `Z-10` / `IFR-12`: Every Mainnet `FastTransfer` MUST carry a signed `XCRE` expiry.
            if *chain == NetworkProfile::Mainnet.chain_domain()
                && tx.fast_transfer_expires_epoch().is_none()
            {
                return Err(PaymentRejection::Expired(
                    "Mainnet FastTransfer requires a signed XCRE expires_epoch",
                ));
            }
            if verify_innocence && let Some(nf) = innocence_nullifier {
                verify_fast_transfer_innocence(tx, nf, state)?;
            }
            if bulletproof_672.is_empty() {
                let (expected_vc, expected_commit) =
                    plaintext_fast_transfer_commitment(from, *nonce, *amount);
                if *value_commitment != expected_vc || *commitment != expected_commit {
                    return Err(PaymentRejection::CommitmentMismatch);
                }
            } else {
                let expected_commitment = fast_transfer_commit_tag(value_commitment);
                if *commitment != expected_commitment {
                    return Err(PaymentRejection::CommitmentMismatch);
                }
            }
            if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
                return Err(PaymentRejection::FeeTooLow);
            }
            if let Some(&locked) = locks.get(&(*from, *nonce))
                && locked != tx.id
            {
                return Err(PaymentRejection::EquivocationLock);
            }
            if frozen_accounts.is_some_and(|frozen| frozen.contains(from)) {
                return Err(PaymentRejection::HeldForSeal);
            }
            let stored = state
                .accounts
                .get(from)
                .ok_or(PaymentRejection::UnknownSender)?;
            if tx.id != tx_signing_digest_for_tx(chain, tx) {
                return Err(PaymentRejection::InvalidSignature);
            }
            let mut dry_run = stored.state.clone();
            let debit = amount
                .checked_add(*fee)
                .ok_or(PaymentRejection::AmountOverflow)?;
            dry_run
                .spend_fast(debit, *nonce, day)
                .map_err(PaymentRejection::Account)?;
            if record_lock {
                locks.insert((*from, *nonce), tx.id);
            }
            Ok(())
        }
        TransactionKind::BatchFastTransfer {
            from, fee, nonce, ..
        } => {
            if !bulletproof_672.is_empty() {
                return Err(PaymentRejection::InvalidBulletproof);
            }
            let total_out = tx
                .checked_output_sum()
                .ok_or(PaymentRejection::AmountOverflow)?;
            if total_out.checked_add(*fee).is_none() {
                return Err(PaymentRejection::AmountOverflow);
            }
            if *value_commitment != plain_wire_value_commitment(&tx.id) {
                return Err(PaymentRejection::CommitmentMismatch);
            }
            if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
                return Err(PaymentRejection::FeeTooLow);
            }
            if let Some(&locked) = locks.get(&(*from, *nonce))
                && locked != tx.id
            {
                return Err(PaymentRejection::EquivocationLock);
            }
            if frozen_accounts.is_some_and(|frozen| frozen.contains(from)) {
                return Err(PaymentRejection::HeldForSeal);
            }
            let stored = state
                .accounts
                .get(from)
                .ok_or(PaymentRejection::UnknownSender)?;
            if tx.id != tx_signing_digest_for_tx(chain, tx) {
                return Err(PaymentRejection::InvalidSignature);
            }
            let mut dry_run = stored.state.clone();
            let debit = total_out
                .checked_add(*fee)
                .ok_or(PaymentRejection::AmountOverflow)?;
            dry_run
                .spend_fast(debit, *nonce, day)
                .map_err(PaymentRejection::Account)?;
            if record_lock {
                locks.insert((*from, *nonce), tx.id);
            }
            Ok(())
        }
        TransactionKind::DirectStealthTransfer { .. } => validate_direct_stealth_transfer_body(
            chain,
            tx,
            value_commitment,
            bulletproof_672,
            state,
            locks,
            record_lock,
            min_fee_bits,
            frozen_stealth,
        ),
        TransactionKind::VaultQueueWithdrawal { .. }
        | TransactionKind::VaultEmergencyCancel { .. } => Err(PaymentRejection::NotFastTransfer),
    }
}

/// Pure deterministic records produced when committing a certified fast-path payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FastTransferRecords {
    /// WAL records to append atomically as one batch (or sequentially for `FastTransfer`).
    pub records: Vec<WalRecord>,
    /// Fee split charged under `legacy_supply_floor_bps`.
    pub fee_split: FeeSplit,
    /// Non-equivocation lock slot `(address, nonce_or_zero)` bound by this transaction.
    pub lock_slot: (Address, u64),
}

/// Builds the exact deterministic [`WalRecord`] batch for a certified fast-path payment
/// (`FastTransfer`, `BatchFastTransfer`, or `DirectStealthTransfer`) without touching disk.
///
/// Returns `None` if `tx` is already finalized, expired at `epoch`, or cannot apply against `state`.
#[must_use]
pub fn apply_fast_transfer_records(
    tx: &Transaction,
    epoch: EpochId,
    day: u64,
    legacy_supply_floor_bps: u16,
    state: &LedgerState,
) -> Option<FastTransferRecords> {
    if state.is_tx_finalized(&tx.id) || tx.check_expiry_at(epoch).is_err() {
        return None;
    }
    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            amount,
            fee,
            nonce,
            innocence_nullifier,
            ..
        } => {
            if amount.is_zero() {
                return None;
            }
            if let Some(nf) = innocence_nullifier
                && verify_fast_transfer_innocence(tx, nf, state).is_err()
            {
                return None;
            }
            let stored = state.accounts.get(from)?;
            let split = charge_split(legacy_supply_floor_bps, *fee);
            let mut next_state = stored.state.clone();
            let debit = amount.checked_add(*fee)?;
            next_state.spend_fast(debit, *nonce, day).ok()?;
            let sig = Signature::from_bytes(&tx.signature_bytes);
            let mut records = Vec::with_capacity(2);
            if let Some(bundle) = sig.as_ref().and_then(Signature::hybrid_key_bundle)
                && state.key_bundle_fits(from, bundle)
            {
                records.push(WalRecord::PublishKeyBundle {
                    address: *from,
                    bundle: bundle.clone(),
                });
            }
            records.push(WalRecord::RecordFastFinality {
                tx_id: tx.id,
                sender: *from,
                new_nonce: next_state.nonce,
                new_balance: next_state.balance,
                new_daily_spent: next_state.daily_spent,
                day_index: next_state.current_day,
                recipient_stealth: *to_stealth,
                stealth_amount: *amount,
                fee_worker: split.worker_reward,
                fee_burned: split.burned,
                nullifier: *innocence_nullifier,
                epoch,
            });
            Some(FastTransferRecords {
                records,
                fee_split: split,
                lock_slot: (*from, *nonce),
            })
        }
        TransactionKind::BatchFastTransfer {
            from,
            outputs,
            fee,
            nonce,
            ..
        } => {
            let total_out = tx.checked_output_sum()?;
            let stored = state.accounts.get(from)?;
            let split = charge_split(legacy_supply_floor_bps, *fee);
            let mut next_state = stored.state.clone();
            let debit = total_out.checked_add(*fee)?;
            next_state.spend_fast(debit, *nonce, day).ok()?;
            let sig = Signature::from_bytes(&tx.signature_bytes);
            let mut records = Vec::with_capacity(outputs.len() + 2);
            if let Some(bundle) = sig.as_ref().and_then(Signature::hybrid_key_bundle)
                && state.key_bundle_fits(from, bundle)
            {
                records.push(WalRecord::PublishKeyBundle {
                    address: *from,
                    bundle: bundle.clone(),
                });
            }
            let recipient_stealth = outputs.first().map_or(Address::ZERO, |o| o.to_stealth);
            let stealth_amount = outputs.first().map_or(Amount::ZERO, |o| o.amount);
            records.push(WalRecord::RecordFastFinality {
                tx_id: tx.id,
                sender: *from,
                new_nonce: next_state.nonce,
                new_balance: next_state.balance,
                new_daily_spent: next_state.daily_spent,
                day_index: next_state.current_day,
                recipient_stealth,
                stealth_amount,
                fee_worker: split.worker_reward,
                fee_burned: split.burned,
                nullifier: None,
                epoch,
            });
            for extra in outputs.iter().skip(1) {
                records.push(WalRecord::KeepStealthRemainder {
                    one_time_address: extra.to_stealth,
                    amount: extra.amount,
                });
            }
            Some(FastTransferRecords {
                records,
                fee_split: split,
                lock_slot: (*from, *nonce),
            })
        }
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            input_amount,
            outputs,
            fee,
            ..
        } => {
            if input_amount.is_zero() {
                return None;
            }
            let total_out = tx.checked_output_sum()?;
            if total_out.checked_add(*fee) != Some(*input_amount) {
                return None;
            }
            // `C-22`: Commutative `held >= *input_amount` debit; leave any dust top-up residual
            // intact via `KeepStealthRemainder` so unordered dust credits commute identically.
            let held = state
                .stealth_utxos
                .get(input_one_time_address)
                .copied()
                .filter(|a| !a.is_zero())?;
            let residual = held.checked_sub(*input_amount)?;
            let claim_nullifier = next_stealth_claim_nullifier(state, input_one_time_address)?;
            let split = charge_split(legacy_supply_floor_bps, *fee);
            let mut records =
                Vec::with_capacity(outputs.len() + 1 + usize::from(!residual.is_zero()));
            records.push(WalRecord::ClaimStealthUtxo {
                tx_id: tx.id,
                one_time_address: *input_one_time_address,
                claimant_account: Address::ZERO,
                new_account_balance: Amount::ZERO,
                fee_burned: split.burned,
                claim_nullifier,
            });
            if !residual.is_zero() {
                records.push(WalRecord::KeepStealthRemainder {
                    one_time_address: *input_one_time_address,
                    amount: residual,
                });
            }
            for out in outputs {
                records.push(WalRecord::KeepStealthRemainder {
                    one_time_address: out.to_stealth,
                    amount: out.amount,
                });
            }
            Some(FastTransferRecords {
                records,
                fee_split: split,
                lock_slot: (*input_one_time_address, 0),
            })
        }
        _ => None,
    }
}

/// Whether a node's ledger state matches a seal's [`SealReserves`] preconditions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReserveCheck {
    /// Accounts that have made fewer payments locally than the seal pins, with local nonce.
    pub accounts_behind: Vec<(Address, u64)>,
    /// Stealth outputs holding less locally than the seal reserves.
    pub stealth_behind: Vec<Address>,
    /// First Account that has made more payments locally than the seal pins.
    pub account_ahead: Option<Address>,
}

impl ReserveCheck {
    /// Returns `true` when every reserved account nonce matches and every reserved stealth output
    /// holds at least the reserved amount.
    pub fn ready(&self) -> bool {
        self.accounts_behind.is_empty()
            && self.stealth_behind.is_empty()
            && self.account_ahead.is_none()
    }
}

/// Compares what `reserves` says a seal's operations start from with what `state` holds.
///
/// # Examples
/// ```
/// use xcr_state::LedgerState;
/// use xcr_state_transition::fast_pay::check_reserves;
/// use xcr_wire_protocol::p2p::SealReserves;
///
/// let state = LedgerState::new();
/// let check = check_reserves(&SealReserves::default(), &state);
/// assert!(check.ready());
/// ```
#[must_use]
pub fn check_reserves(reserves: &SealReserves, state: &LedgerState) -> ReserveCheck {
    let mut check = ReserveCheck::default();
    for &(account, payments_made) in &reserves.account_nonce_pins {
        let here = state
            .accounts
            .get(&account)
            .map_or(0, |held| held.state.nonce);
        if here < payments_made {
            check.accounts_behind.push((account, here));
        } else if here > payments_made {
            check.account_ahead.get_or_insert(account);
        }
    }
    for &(output, amount) in &reserves.stealth {
        let here = state
            .stealth_utxos
            .get(&output)
            .copied()
            .unwrap_or(Amount::ZERO);
        if here < amount {
            check.stealth_behind.push(output);
        }
    }
    check
}

/// A direct stealth spend applies whenever the live output still holds at least `input_amount`
/// (`C-22` commutative residual). Returns `true` only when the live output amount dropped strictly
/// below `input_amount` so the spend can no longer apply.
pub fn direct_stealth_spend_cannot_apply(state: &LedgerState, tx: &Transaction) -> bool {
    let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        input_amount,
        ..
    } = &tx.kind
    else {
        return false;
    };
    state
        .stealth_utxos
        .get(input_one_time_address)
        .is_some_and(|live| live < input_amount)
}

/// Whether the fast-path lock slot `(addr, number)` for `tx_id` has already been spent or
/// overtaken in `state`.
pub fn payment_slot_is_spent(
    state: &LedgerState,
    addr: &Address,
    number: u64,
    tx_id: &Hash32,
) -> bool {
    if state.is_tx_finalized(tx_id) {
        return true;
    }
    if let Some(held) = state.accounts.get(addr) {
        return held.state.nonce > number;
    }
    // `DA-C3 F-02` + `RP-2` Defect 2: Once an account has been cold-archived out of
    // `state.accounts`, pre-archival slots strictly below `stub.nonce_floor` are permanently
    // superseded and may be GC'd out of `PaymentGuards`, while unspent slots `number >=
    // stub.nonce_floor` MUST remain locked across `Archive -> Revive` to preserve Fast-Pay
    // anti-equivocation safety.
    if let Some(stub) = state.archived_stub(addr) {
        return stub.nonce_floor > number;
    }
    number == 0
        && !state.stealth_utxos.contains_key(addr)
        && state
            .spent_nullifiers
            .contains(&stealth_claim_nullifier_v1(addr))
}

/// First unapplied fast-path payment of `account` numbered `>= from_number` present in `locks`.
pub fn unapplied_payment_vote(
    state: &LedgerState,
    locks: &BTreeMap<(Address, u64), Hash32>,
    account: Address,
    from_number: u64,
) -> Option<(u64, Hash32)> {
    locks
        .range((account, from_number)..=(account, u64::MAX))
        .find(|(_, tx_id)| !state.is_tx_finalized(tx_id))
        .map(|(&(_, number), &tx_id)| (number, tx_id))
}

/// Whether a locked payment vote for `addr` has been superseded by either an Account key rotation
/// (making its signature invalid against the active key) or a live stealth output amount change
/// (`docs/KEY_ROTATION_PLAN.md` §4, `IFR-10`).
///
/// Resolves `record.active_pubkey` directly from `state.key_records` without requiring `addr` to
/// be hot in `state.accounts` (preserving active anti-equivocation locks across `Archive`/`Revive`
/// and `ArchiveRootOnly`/`ReviveRootOnly`), and never treats a missing or evicted local hybrid key
/// bundle (`PaymentRejection::KeyBundleRequired`) as key rotation (`RP3-HIGH-01`).
pub fn locked_payment_superseded(
    chain: &ChainDomain,
    state: &LedgerState,
    addr: &Address,
    tx: &Transaction,
) -> bool {
    let stale_after_key_rotation = match &tx.kind {
        TransactionKind::FastTransfer { from, .. }
        | TransactionKind::BatchFastTransfer { from, .. }
            if from == addr =>
        {
            if let Some(record) = state.key_records.get(addr) {
                let bundle = (record.active_pubkey.scheme
                    == SignatureScheme::HybridSchnorr25519MlDsa65)
                    .then(|| {
                        state
                            .key_bundles
                            .get(addr)
                            .filter(|b| b.commitment() == record.active_pubkey.merkle_root)
                            .cloned()
                    })
                    .flatten();
                let key = SenderKey {
                    public_key: record.active_pubkey,
                    bundle,
                };
                matches!(
                    check_fast_transfer_signature(chain, tx, &key),
                    Err(PaymentRejection::InvalidSignature | PaymentRejection::MalformedSignature)
                )
            } else {
                false
            }
        }
        _ => false,
    };
    let stealth_stale = matches!(
        &tx.kind,
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            ..
        } if input_one_time_address == addr
    ) && direct_stealth_spend_cannot_apply(state, tx);
    stale_after_key_rotation || stealth_stale
}

/// Unapplied `DirectStealthTransfer` spending `stealth_addr` recorded in `locks` or via
/// `lookup_locked_tx_id` (`IFR-10`, rule 1).
pub fn unapplied_stealth_payment_vote_with(
    state: &LedgerState,
    locks: &BTreeMap<(Address, u64), Hash32>,
    lookup_locked_tx_id: impl Fn(&(Address, u64)) -> Option<Hash32>,
    stealth_addr: Address,
) -> Option<Hash32> {
    let slot = (stealth_addr, 0);
    let tx_id = locks
        .get(&slot)
        .copied()
        .or_else(|| lookup_locked_tx_id(&slot))?;
    (!state.is_tx_finalized(&tx_id)).then_some(tx_id)
}

/// Unapplied `DirectStealthTransfer` spending `stealth_addr` recorded in `locks` or
/// `locked_payments` (`IFR-10`, rule 1).
pub fn unapplied_stealth_payment_vote(
    state: &LedgerState,
    locks: &BTreeMap<(Address, u64), Hash32>,
    locked_payments: Option<&BTreeMap<(Address, u64), Hash32>>,
    stealth_addr: Address,
) -> Option<Hash32> {
    unapplied_stealth_payment_vote_with(
        state,
        locks,
        |slot| locked_payments.and_then(|m| m.get(slot).copied()),
        stealth_addr,
    )
}

/// First Account or stealth output among `reserves` blocked by an unapplied fast-path payment
/// vote (`docs/CONSENSUS_PONC.md` §4.3 rule 1), querying any secondary locked-payment journal via
/// `lookup_locked_tx_id` without allocating an intermediate map.
pub fn reserve_blocked_by_payment_with(
    state: &LedgerState,
    reserves: &SealReserves,
    locks: &BTreeMap<(Address, u64), Hash32>,
    lookup_locked_tx_id: impl Fn(&(Address, u64)) -> Option<Hash32>,
) -> Option<(Address, u64)> {
    if let Some(blocked_account) =
        reserves
            .account_nonce_pins
            .iter()
            .find_map(|&(account, payments_made)| {
                unapplied_payment_vote(state, locks, account, payments_made)
                    .map(|(number, _)| (account, number))
            })
    {
        return Some(blocked_account);
    }
    reserves.stealth.iter().find_map(|&(stealth_addr, _)| {
        unapplied_stealth_payment_vote_with(state, locks, &lookup_locked_tx_id, stealth_addr)
            .map(|_| (stealth_addr, 0))
    })
}

/// First Account or stealth output among `reserves` blocked by an unapplied fast-path payment
/// vote (`docs/CONSENSUS_PONC.md` §4.3 rule 1).
pub fn reserve_blocked_by_payment(
    state: &LedgerState,
    reserves: &SealReserves,
    locks: &BTreeMap<(Address, u64), Hash32>,
    locked_payments: Option<&BTreeMap<(Address, u64), Hash32>>,
) -> Option<(Address, u64)> {
    reserve_blocked_by_payment_with(state, reserves, locks, |slot| {
        locked_payments.and_then(|m| m.get(slot).copied())
    })
}

/// First stealth output in `reserves` that conflicts with a locked `DirectStealthTransfer` slot
/// `(addr, 0)` (`IFR-10`, rule 1).
pub fn blocked_stealth_reserve<V>(
    reserves: &SealReserves,
    locked_slots: &BTreeMap<(Address, u64), V>,
) -> Option<Address> {
    reserves
        .stealth
        .iter()
        .find_map(|&(addr, _)| locked_slots.contains_key(&(addr, 0)).then_some(addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use xcr_consensus::NetworkProfile;
    use xcr_consensus::tx_signing_digest;
    use xcr_crypto::{Keypair, StealthKeypair, derive_stealth_output};
    use xcr_primitives::{
        AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT, MIN_BASE_FEE_BITS, StealthTransferOutput,
    };

    fn test_chain() -> ChainDomain {
        NetworkProfile::LocalDevnet.chain_domain()
    }

    fn seed_account(state: &mut LedgerState, seed: [u8; 32], balance: Amount) -> Keypair {
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed);
        state.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(state.latest_epoch.0 + 1),
                minted_emission: balance,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(balance, DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            true,
        );
        kp
    }

    fn sign_account_tx(
        chain: &ChainDomain,
        kp: &mut Keypair,
        kind: TransactionKind,
        publish_bundle: bool,
    ) -> Transaction {
        let id = tx_signing_digest(chain, &kind);
        let sig = if publish_bundle {
            kp.sign_publishing_key_bundle(id.as_bytes()).unwrap()
        } else {
            kp.sign(id.as_bytes())
        };
        Transaction::new(id, kind, sig.to_bytes())
    }

    #[test]
    fn domain_hashes_match_canonical_strings() {
        let vc = [0x42u8; 32];
        assert_eq!(
            fast_transfer_commit_tag(&vc),
            domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&vc])
        );
        let addr = Address::from_bytes([0x19u8; 32]);
        assert_eq!(
            stealth_claim_nullifier_v1(&addr),
            domain_hash("XCR.STEALTH.CLAIM_NULL.V1", &[addr.as_bytes()])
        );
        assert_eq!(
            stealth_claim_nullifier_v2(&addr, 7),
            domain_hash(
                "XCR.STEALTH.CLAIM_NULL.V2",
                &[addr.as_bytes(), &7u64.to_le_bytes()]
            )
        );
    }

    #[test]
    fn fast_transfer_validation_signature_and_record_emission() {
        let chain = test_chain();
        let mut state = LedgerState::new();
        let mut alice = seed_account(&mut state, [0x11; 32], Amount::from_credits(50).unwrap());

        let amount = Amount::from_credits(7).unwrap();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let to_stealth = Address::from_bytes([0x22; 32]);
        let (vc, commit) = plaintext_fast_transfer_commitment(&alice.address(), 0, amount);
        let kind = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth,
            stealth_view_tag: 3,
            amount,
            fee,
            nonce: 0,
            commitment: commit,
            innocence_nullifier: None,
        };
        let tx = sign_account_tx(&chain, &mut alice, kind, true);

        let mut locks = BTreeMap::new();
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx,
                &vc,
                &[],
                &state,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                0,
                None,
                None,
            ),
            Ok(())
        );
        assert_eq!(locks.get(&(alice.address(), 0)), Some(&tx.id));
        assert_eq!(plaintext_commitment_verdict(&tx, &vc, &[]), Some(Ok(())));

        let sender = SenderKey::of(&tx, &state).expect("sender key");
        assert_eq!(check_fast_transfer_signature(&chain, &tx, &sender), Ok(()));

        // Frozen account must be rejected with HeldForSeal.
        let frozen = BTreeSet::from([alice.address()]);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx,
                &vc,
                &[],
                &state,
                &mut locks,
                false,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                0,
                Some(&frozen),
                None,
            ),
            Err(PaymentRejection::HeldForSeal)
        );

        let applied = apply_fast_transfer_records(&tx, EpochId(1), 0, 0, &state)
            .expect("fast transfer records");
        assert_eq!(applied.records.len(), 2);
        assert!(matches!(
            applied.records[0],
            WalRecord::PublishKeyBundle { .. }
        ));
        assert!(matches!(
            applied.records[1],
            WalRecord::RecordFastFinality { .. }
        ));
        assert_eq!(applied.lock_slot, (alice.address(), 0));

        for rec in applied.records {
            state.apply_in_memory(rec, true);
        }
        assert_eq!(state.stealth_utxos.get(&to_stealth), Some(&amount));
        assert!(payment_slot_is_spent(&state, &alice.address(), 0, &tx.id));
    }

    #[test]
    fn direct_stealth_transfer_validates_and_advances_nullifier_wave() {
        let chain = test_chain();
        let mut state = LedgerState::new();
        let stealth_seed = [0x44; 32];
        let skp = StealthKeypair::from_seed(&stealth_seed);
        let (derived, tweak) = derive_stealth_output(&skp.meta_address(), &[0x55; 32]).unwrap();
        let input_addr = derived.one_time_address;
        let input_amount = Amount::from_credits(5).unwrap();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let out_amount = input_amount.checked_sub(fee).unwrap();

        state.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: input_addr,
                amount: input_amount,
            },
            true,
        );
        // Simulate wave 0 already spent so wave 1 must be chosen.
        state.insert_nullifier_mem(stealth_claim_nullifier_v1(&input_addr), true);

        let kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: input_addr,
            input_amount,
            spend_pub: [0u8; 32],
            stealth_tweak: tweak,
            outputs: vec![StealthTransferOutput {
                to_stealth: Address::from_bytes([0x66; 32]),
                stealth_view_tag: 7,
                amount: out_amount,
            }],
            fee,
            expires_epoch: EpochId(10),
        };
        let id = tx_signing_digest(&chain, &kind);
        let sig_bytes = skp
            .sign_claim(&chain, &input_addr, &Address(id.0), &tweak)
            .to_bytes();
        let tx = Transaction::new(id, kind, sig_bytes);
        let vc = plain_wire_value_commitment(&tx.id);

        let mut locks = BTreeMap::new();
        assert_eq!(
            validate_direct_stealth_transfer_state(
                &chain,
                &tx,
                &vc,
                &[],
                &state,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(2),
                None,
            ),
            Ok(())
        );
        let sender = SenderKey::of(&tx, &state).expect("stealth sender");
        assert_eq!(check_fast_transfer_signature(&chain, &tx, &sender), Ok(()));

        let applied = apply_fast_transfer_records(&tx, EpochId(2), 0, 0, &state)
            .expect("direct stealth records");
        assert_eq!(applied.records.len(), 2);
        match &applied.records[0] {
            WalRecord::ClaimStealthUtxo {
                claim_nullifier, ..
            } => assert_eq!(*claim_nullifier, stealth_claim_nullifier_v2(&input_addr, 1)),
            other => panic!("expected ClaimStealthUtxo, got {other:?}"),
        }

        // Cross-path reserve conflict check.
        let reserves = SealReserves {
            account_nonce_pins: Vec::new(),
            stealth: vec![(input_addr, input_amount)],
            pool: None,
            relay: None,
            dag_batches: None,
        };
        assert_eq!(blocked_stealth_reserve(&reserves, &locks), Some(input_addr));
        assert_eq!(
            reserve_blocked_by_payment(&state, &reserves, &locks, None),
            Some((input_addr, 0))
        );
        assert!(check_reserves(&reserves, &state).ready());
        assert_eq!(
            PaymentRejection::Expired("rejected: tx expired").to_string(),
            "rejected: tx expired"
        );
        assert_eq!(bulletproof_verdict(true), Ok(()));
        assert_eq!(
            bulletproof_verdict(false),
            Err(PaymentRejection::InvalidBulletproof)
        );
        // Generic `blocked_stealth_reserve` and `_with` helpers accept arbitrary locked-journal values.
        let custom_journal: BTreeMap<(Address, u64), (Hash32, u8)> =
            BTreeMap::from([((input_addr, 0), (tx.id, 1))]);
        assert_eq!(
            blocked_stealth_reserve(&reserves, &custom_journal),
            Some(input_addr)
        );
        assert_eq!(
            reserve_blocked_by_payment_with(&state, &reserves, &BTreeMap::new(), |slot| {
                custom_journal.get(slot).map(|(id, _)| *id)
            }),
            Some((input_addr, 0))
        );
        assert!(!locked_payment_superseded(&chain, &state, &input_addr, &tx));
        // `C-22`: Topping up the stealth output by +1 bit MUST NOT supersede the commutative
        // direct stealth spend; it still applies cleanly leaving the +1 bit dust residual!
        state.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: input_addr,
                amount: Amount::from_bits(1),
            },
            true,
        );
        assert!(!locked_payment_superseded(&chain, &state, &input_addr, &tx));
        // Dropping the live output strictly below `input_amount` DOES supersede it.
        state.stealth_utxos.insert(
            input_addr,
            input_amount.checked_sub(Amount::from_bits(1)).unwrap(),
        );
        assert!(locked_payment_superseded(&chain, &state, &input_addr, &tx));
    }

    #[test]
    fn c16_blocks_arbitrary_unverified_innocence_nullifier_and_zero_amount_fast_transfer() {
        let chain = test_chain();
        let mut state = LedgerState::new();
        let mut alice = seed_account(&mut state, [0x71; 32], Amount::from_credits(50).unwrap());
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let to_stealth = Address::from_bytes([0x72; 32]);

        // 1. 0-amount FastTransfer is rejected (`08 MED-01` + `C-16`).
        let (vc0, commit0) = plaintext_fast_transfer_commitment(&alice.address(), 0, Amount::ZERO);
        let kind0 = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth,
            stealth_view_tag: 1,
            amount: Amount::ZERO,
            fee,
            nonce: 0,
            commitment: commit0,
            innocence_nullifier: None,
        };
        let tx0 = sign_account_tx(&chain, &mut alice, kind0, true);
        let mut locks = BTreeMap::new();
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx0,
                &vc0,
                &[],
                &state,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                0,
                None,
                None,
            ),
            Err(PaymentRejection::AmountOverflow)
        );
        assert!(apply_fast_transfer_records(&tx0, EpochId(1), 0, 0, &state).is_none());

        // 2. Arbitrary unverified `innocence_nullifier` (e.g., targeting a contract escrow/cheque
        //    id!) with NO valid `PoolInnocence` STARK proof MUST be rejected in BOTH validation
        //    and record application (`C-16`)!
        let victim_escrow_id = Hash32([0xEE; 32]);
        let amt = Amount::from_credits(1).unwrap();
        let (vc1, commit1) = plaintext_fast_transfer_commitment(&alice.address(), 0, amt);
        let kind_inj = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth,
            stealth_view_tag: 1,
            amount: amt,
            fee,
            nonce: 0,
            commitment: commit1,
            innocence_nullifier: Some(victim_escrow_id),
        };
        let tx_inj = sign_account_tx(&chain, &mut alice, kind_inj, true);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx_inj,
                &vc1,
                &[],
                &state,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                0,
                None,
                None,
            ),
            Err(PaymentRejection::InvalidInnocenceProof)
        );
        assert!(apply_fast_transfer_records(&tx_inj, EpochId(1), 0, 0, &state).is_none());

        // 3. Pre-existing `fast_nullifier_key(&nf)` in `spent_nullifiers` rejects with `Duplicate`.
        state.insert_nullifier_mem(fast_nullifier_key(&victim_escrow_id), true);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx_inj,
                &vc1,
                &[],
                &state,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                0,
                None,
                None,
            ),
            Err(PaymentRejection::Duplicate)
        );
    }

    #[test]
    fn c22_and_c11_c12_and_med01_dust_commutativity_v4_spend_pub_binding_and_wave_1025() {
        use xcr_crypto::{StealthKeypairV4, derive_stealth_output_v4};

        let chain = test_chain();
        let mut base = LedgerState::new();
        let mut alice = seed_account(&mut base, [0x81; 32], Amount::from_credits(50).unwrap());

        // Create a V4 post-lattice spend-bound stealth output (`C-11/C-12`).
        let mut bob_v4 = StealthKeypairV4::from_seed(&[0x82; 32]);
        let bob_meta_v4 = bob_v4.meta_address();
        let (out_v4, kem_ss, _) =
            derive_stealth_output_v4(&bob_meta_v4, &[0x83; 32], None).unwrap();
        let s_addr = out_v4.one_time_address;
        let input_amount = Amount::from_credits(5).unwrap();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let out_amount = input_amount.checked_sub(fee).unwrap();

        base.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: s_addr,
                amount: input_amount,
            },
            true,
        );

        // Build T_spend (`DirectStealthTransfer` with V4 `PostLatticeSpendBound` claim).
        let spend_kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: s_addr,
            input_amount,
            spend_pub: bob_meta_v4.pq_spend_root,
            stealth_tweak: [0u8; 32],
            outputs: vec![StealthTransferOutput {
                to_stealth: Address::from_bytes([0x84; 32]),
                stealth_view_tag: 5,
                amount: out_amount,
            }],
            fee,
            expires_epoch: EpochId(10),
        };
        let spend_id = tx_signing_digest(&chain, &spend_kind);
        let claim_v4 = bob_v4.sign_claim_v4(&chain, &out_v4, &Address(spend_id.0), &kem_ss);
        let tx_spend = Transaction::new(spend_id, spend_kind, claim_v4.to_bytes());
        let sender_v4 = SenderKey::of(&tx_spend, &base).unwrap();
        assert_eq!(
            check_fast_transfer_signature(&chain, &tx_spend, &sender_v4),
            Ok(())
        );

        // Mismatched `spend_pub` on DirectStealthTransfer MUST be rejected (`C-11/C-12` V1 sibling)!
        let mut bad_spend_kind = tx_spend.kind.clone();
        if let TransactionKind::DirectStealthTransfer { spend_pub, .. } = &mut bad_spend_kind {
            *spend_pub = [0x99; 32];
        }
        let bad_id = tx_signing_digest(&chain, &bad_spend_kind);
        let bad_claim = bob_v4.sign_claim_v4(&chain, &out_v4, &Address(bad_id.0), &kem_ss);
        let bad_tx = Transaction::new(bad_id, bad_spend_kind, bad_claim.to_bytes());
        let bad_sender = SenderKey::of(&bad_tx, &base).unwrap();
        assert_eq!(
            check_fast_transfer_signature(&chain, &bad_tx, &bad_sender),
            Err(PaymentRejection::InvalidSignature)
        );

        // Build T_dust (`FastTransfer` sending +1 bit to `s_addr`).
        let dust = Amount::from_bits(1);
        let (vc_dust, commit_dust) = plaintext_fast_transfer_commitment(&alice.address(), 0, dust);
        let dust_kind = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth: s_addr,
            stealth_view_tag: 1,
            amount: dust,
            fee,
            nonce: 0,
            commitment: commit_dust,
            innocence_nullifier: None,
        };
        let tx_dust = sign_account_tx(&chain, &mut alice, dust_kind, true);
        let _ = vc_dust;

        // Node A applies `T_spend` then `T_dust`.
        let mut node_a = base.clone();
        for rec in apply_fast_transfer_records(&tx_spend, EpochId(2), 0, 0, &node_a)
            .unwrap()
            .records
        {
            node_a.apply_in_memory(rec, true);
        }
        for rec in apply_fast_transfer_records(&tx_dust, EpochId(2), 0, 0, &node_a)
            .unwrap()
            .records
        {
            node_a.apply_in_memory(rec, true);
        }

        // Node B applies `T_dust` then `T_spend` (reverse arrival order!).
        let mut node_b = base.clone();
        for rec in apply_fast_transfer_records(&tx_dust, EpochId(2), 0, 0, &node_b)
            .unwrap()
            .records
        {
            node_b.apply_in_memory(rec, true);
        }
        let mut locks_b = BTreeMap::new();
        assert_eq!(
            validate_direct_stealth_transfer_state(
                &chain,
                &tx_spend,
                &plain_wire_value_commitment(&tx_spend.id),
                &[],
                &node_b,
                &mut locks_b,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(2),
                None,
            ),
            Ok(())
        );
        for rec in apply_fast_transfer_records(&tx_spend, EpochId(2), 0, 0, &node_b)
            .unwrap()
            .records
        {
            node_b.apply_in_memory(rec, true);
        }

        // EXACT COMMUTATIVITY (`C-22`): identical dust residual AND identical `state_merkle_root`!
        assert_eq!(node_a.stealth_utxos.get(&s_addr), Some(&dust));
        assert_eq!(node_b.stealth_utxos.get(&s_addr), Some(&dust));
        assert_eq!(node_a.state_merkle_root(), node_b.state_merkle_root());

        // `08 MED-01`: Exhausting waves 0..=1024 makes `validate_direct_stealth_transfer_state`
        // reject with `Duplicate` matching `apply_fast_transfer_records == None`!
        let mut exhausted = base;
        exhausted.insert_nullifier_mem(stealth_claim_nullifier_v1(&s_addr), true);
        for w in 1..=MAX_STEALTH_CLAIM_WAVES {
            exhausted.insert_nullifier_mem(stealth_claim_nullifier_v2(&s_addr, w), true);
        }
        let mut locks_ex = BTreeMap::new();
        assert_eq!(
            validate_direct_stealth_transfer_state(
                &chain,
                &tx_spend,
                &plain_wire_value_commitment(&tx_spend.id),
                &[],
                &exhausted,
                &mut locks_ex,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(2),
                None,
            ),
            Err(PaymentRejection::Duplicate)
        );
        assert!(apply_fast_transfer_records(&tx_spend, EpochId(2), 0, 0, &exhausted).is_none());
    }

    #[test]
    fn day_index_matches_utc_day_boundaries() {
        assert_eq!(SECS_PER_DAY, 86_400);
        assert_eq!(day_index(0), 0);
        assert_eq!(day_index(SECS_PER_DAY - 1), 0);
        assert_eq!(day_index(SECS_PER_DAY), 1);
        assert_eq!(day_index(20_000 * SECS_PER_DAY + 43_200), 20_000);
    }
}
