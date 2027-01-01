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

//! Hard-turnstile extension-rollup registration and batch submission (`S-05`).
//!
//! Enables real post-quantum STARK proof suites (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 = 0x02` and
//! `PROOF_SUITE_RECURSIVE_STARK = 0x04`) while unconditionally rejecting unknown or unverified
//! proof suites. Every batch enforces monotonic `batch_nonce`, `spent_nullifiers` replay
//! protection, weight-scaled fee charging, [`check_turnstile_conservation`] across all withdrawn
//! assets using checked `u128` arithmetic, and atomic decrement of `state.extension_locked`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::extension_rollup::{
    ExtensionBatchSubmission, ExtensionDaCommitment, ExtensionRegistryEntry, MAX_WITHDRAWALS,
    check_turnstile_conservation, extension_batch_digest, extension_batch_digest_with_da,
};
pub use xcr_contracts::extension_rollup::{
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_RECURSIVE_STARK,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::{
    PublicKey, Signature, SignatureScheme, chain_domain_hash, verify_agile_account_signature_bytes,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_stark::recursive::{
    AggregatedProof, DOMAIN_RPO_STARK_STMT, MAX_STATEMENT_STEPS, RpoStatement, RpoStatementAir,
    rpo_statement_trace, verify_aggregated_proof_with_suite,
};
use xcr_stark::rpo;
use xcr_stark::{Fp, StarkError, StarkParams, StarkProof384, prove_384, verify_384};
use xcr_state::{ArchivedAccountStub, LedgerState, WalRecord};
use xcr_wire_protocol::shred::{Da2DCellSample, MAX_DA_2D_K};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, weight_min_fee_for_bytes,
};

/// Maximum number of withdrawals allowed in a single extension batch (aligned with
/// [`MAX_WITHDRAWALS`]).
pub const MAX_EXTENSION_BATCH_WITHDRAWALS: usize = MAX_WITHDRAWALS;

/// Canonical 8-byte wire prefix inside [`ExtensionBatchSubmission::proof`] carrying the
/// authenticated rollup operator signature (`entry.owner` via `may_act`) alongside the inner
/// STARK proof (`RA3-CRIT-04`):
/// `XCREXTA1 (8 B) || scheme (1 B) || root (32 B) || sig_len (u32_le) || operator_sig ||
/// stark_len (u32_le) || stark_proof`.
pub const EXTENSION_AUTH_PROOF_MAGIC: [u8; 8] = *b"XCREXTA1";

/// Encodes an authenticated extension batch proof envelope combining `(operator_pubkey,
/// operator_signature)` over `batch_digest` with the inner STARK `stark_proof` (`RA3-CRIT-04`).
pub fn encode_authenticated_extension_proof(
    operator_pubkey: &PublicKey,
    operator_signature: &[u8],
    stark_proof: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if operator_signature.is_empty() || stark_proof.is_empty() {
        return Err("operator signature and inner STARK proof must be non-empty");
    }
    let sig_len =
        u32::try_from(operator_signature.len()).map_err(|_| "operator signature exceeds u32")?;
    let stark_len = u32::try_from(stark_proof.len()).map_err(|_| "STARK proof exceeds u32")?;
    let total = EXTENSION_AUTH_PROOF_MAGIC
        .len()
        .checked_add(1 + 32 + 4 + 4)
        .and_then(|v| v.checked_add(operator_signature.len()))
        .and_then(|v| v.checked_add(stark_proof.len()))
        .ok_or("authenticated extension proof length overflow")?;
    if total > xcr_contracts::consensus_tx::MAX_CONSENSUS_PAYLOAD_BYTES {
        return Err("authenticated extension proof exceeds payload cap");
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&EXTENSION_AUTH_PROOF_MAGIC);
    out.push(operator_pubkey.scheme as u8);
    out.extend_from_slice(operator_pubkey.merkle_root.as_bytes());
    out.extend_from_slice(&sig_len.to_le_bytes());
    out.extend_from_slice(operator_signature);
    out.extend_from_slice(&stark_len.to_le_bytes());
    out.extend_from_slice(stark_proof);
    Ok(out)
}

/// Decodes a canonical `XCREXTA1` authenticated extension batch proof envelope (`RA3-CRIT-04`),
/// returning `(operator_pubkey, operator_signature, inner_stark_proof)`.
/// Never panics on untrusted input and rejects trailing bytes.
pub fn decode_authenticated_extension_proof(raw: &[u8]) -> Option<(PublicKey, &[u8], &[u8])> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = raw.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    if take(&mut pos, EXTENSION_AUTH_PROOF_MAGIC.len())? != EXTENSION_AUTH_PROOF_MAGIC {
        return None;
    }
    let scheme = SignatureScheme::from_u8(take(&mut pos, 1)?[0])?;
    let merkle_root = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let operator_pubkey = PublicKey {
        scheme,
        merkle_root,
    };
    let sig_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
    if sig_len == 0 {
        return None;
    }
    let operator_signature = take(&mut pos, sig_len)?;
    let stark_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
    if stark_len == 0 {
        return None;
    }
    let inner_stark_proof = take(&mut pos, stark_len)?;
    if pos != raw.len() {
        return None;
    }
    Some((operator_pubkey, operator_signature, inner_stark_proof))
}

fn verify_extension_operator_sig(
    state: &LedgerState,
    owner: &Address,
    operator_pubkey: &PublicKey,
    digest_bytes: &[u8],
    sig_bytes: &[u8],
) -> bool {
    if !may_act(state, owner, operator_pubkey) || sig_bytes.is_empty() {
        return false;
    }
    Signature::from_bytes(sig_bytes).is_some_and(|sig| operator_pubkey.verify(digest_bytes, &sig))
        || verify_agile_account_signature_bytes(
            operator_pubkey,
            digest_bytes,
            sig_bytes,
            None,
            None,
        )
        .is_ok()
}

/// Cryptographic fraud proof authorizing [`slash_extension_bond`] (`RA3-HIGH-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtensionFraudProof {
    /// Operator equivocation: two conflicting batches signed by `entry.owner`'s authorized key
    /// for the SAME `(extension_id, batch_nonce)` committing to DIFFERENT `new_state_root`s.
    Equivocation {
        operator_pubkey: PublicKey,
        batch_a: ExtensionBatchSubmission,
        da_a: Option<ExtensionDaCommitment>,
        sig_a: Vec<u8>,
        batch_b: ExtensionBatchSubmission,
        da_b: Option<ExtensionDaCommitment>,
        sig_b: Vec<u8>,
    },
}

/// Returns whether `suite_id` is an activated extension-rollup proof verifier suite.
///
/// Activated suites:
/// - `0x02` ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]): Goldilocks STARK with SHA3-384 commitments.
/// - `0x04` ([`PROOF_SUITE_RECURSIVE_STARK`]): Recursive STARK aggregation proof.
#[inline]
pub const fn is_supported_proof_suite(suite_id: u8) -> bool {
    matches!(
        suite_id,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 | PROOF_SUITE_RECURSIVE_STARK
    )
}

/// Computes the weight-scaled minimum fee for an extension rollup batch submission (`SR-19`).
pub fn extension_batch_weight_min_fee(submission: &ExtensionBatchSubmission, ctx: &Ctx) -> Amount {
    let encoded_len = submission.encoded_len_hint();
    let weight_units = (encoded_len.max(1) as u64).div_ceil(512).max(1);
    Amount::from_bits(ctx.min_fee.bits().saturating_mul(u128::from(weight_units)))
}

/// Domain separator for collision-free 32-byte [`Hash32`] injection into Goldilocks RPO digests.
const EXTENSION_HASH32_DOMAIN: Fp = Fp::new(0x4558_5448_3332_0001);
/// Domain separator binding an extension rollup's VK/program digest (`extension_id`) into the
/// verified STARK start digest (`C-13`, `P-C06`).
const EXTENSION_VK_START_DOMAIN: Fp = Fp::new(0x4558_5456_4B53_5401);

fn hash32_to_rpo_digest(h: &Hash32) -> [Fp; 4] {
    let b = h.as_bytes();
    let u32_fp = |i: usize| -> Fp {
        let raw = u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        Fp::new(u64::from(raw))
    };
    let lo = [u32_fp(0), u32_fp(1), u32_fp(2), u32_fp(3)];
    let hi = [u32_fp(4), u32_fp(5), u32_fp(6), u32_fp(7)];
    rpo::merge_in_domain(&lo, &hi, EXTENSION_HASH32_DOMAIN)
}

/// Returns the canonical 2-step `RpoStatementAir` transition inputs `[batch_dig, vk_dig]`
/// chaining `start_digest` to `end_digest` under `DOMAIN_RPO_STARK_STMT` (`P-C06`).
pub fn extension_statement_step_inputs(
    extension_vk_digest: &Hash32,
    batch_digest: &Hash32,
) -> [[Fp; 4]; 2] {
    [
        hash32_to_rpo_digest(batch_digest),
        hash32_to_rpo_digest(extension_vk_digest),
    ]
}

/// Derives the VK-bound `(start_digest, end_digest)` RPO digests for an extension batch transition
/// (`C-13`, `P-C06`), committing `extension_vk_digest` (`extension_id`), `prev_state_root`, and
/// `batch_digest` (which binds `new_state_root`, `batch_nonce`, withdrawals, and optional DA
/// commitment) via two `DOMAIN_RPO_STARK_STMT` steps genuinely provable by [`RpoStatementAir`]
/// (Suite `0x02`) and [`AggregatedProof`] (Suite `0x04`).
pub fn extension_statement_digests(
    extension_vk_digest: &Hash32,
    prev_state_root: &Hash32,
    batch_digest: &Hash32,
) -> ([Fp; 4], [Fp; 4]) {
    let vk = hash32_to_rpo_digest(extension_vk_digest);
    let prev = hash32_to_rpo_digest(prev_state_root);
    let [step1, step2] = extension_statement_step_inputs(extension_vk_digest, batch_digest);
    let start_digest = rpo::merge_in_domain(&vk, &prev, EXTENSION_VK_START_DOMAIN);
    let stmt_dom = Fp::new(DOMAIN_RPO_STARK_STMT);
    let mid_digest = rpo::merge_in_domain(&start_digest, &step1, stmt_dom);
    let end_digest = rpo::merge_in_domain(&mid_digest, &step2, stmt_dom);
    (start_digest, end_digest)
}

/// Proves a real Suite-`0x02` (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`) extension batch STARK proof
/// matching [`verify_extension_stark_proof`] and [`submit_extension_batch`] (`P-C06`).
pub fn prove_extension_stark_proof_384(
    extension_vk_digest: &Hash32,
    prev_state_root: &Hash32,
    batch_digest: &Hash32,
    seed: [u8; 32],
) -> Result<Vec<u8>, StarkError> {
    if *extension_vk_digest == Hash32::ZERO {
        return Err(StarkError::InvalidParams(
            "extension_vk_digest must be non-zero",
        ));
    }
    let (start_digest, expected_end) =
        extension_statement_digests(extension_vk_digest, prev_state_root, batch_digest);
    let step_inputs = extension_statement_step_inputs(extension_vk_digest, batch_digest);
    let (trace, statement) = rpo_statement_trace(start_digest, &step_inputs);
    debug_assert_eq!(statement.end_digest, expected_end);
    let air = RpoStatementAir { statement };
    let stark_proof = prove_384(&air, &trace, &StarkParams::DEFAULT, seed)?;
    let proof_bytes = stark_proof.to_bytes();
    let mut out = Vec::with_capacity(4 + proof_bytes.len());
    out.extend_from_slice(&u32::from(statement.steps).to_le_bytes());
    out.extend_from_slice(&proof_bytes);
    Ok(out)
}

/// Verifies a real STARK proof for an activated extension-rollup proof suite (`0x02` or `0x04`),
/// binding `extension_vk_digest` (`extension_id`) into the verified statement root, enforcing
/// contiguous intermediate statement chaining for suite `0x04`, and verifying recursive proofs with
/// [`StarkParams::RECURSION_INNER`] + pinned outer suite `0x02` (`C-13`).
#[must_use]
pub fn verify_extension_stark_proof(
    suite_id: u8,
    extension_vk_digest: &Hash32,
    prev_state_root: &Hash32,
    batch_digest: &Hash32,
    proof: &[u8],
) -> bool {
    if proof.is_empty()
        || !is_supported_proof_suite(suite_id)
        || *extension_vk_digest == Hash32::ZERO
    {
        return false;
    }
    let (start_digest, end_digest) =
        extension_statement_digests(extension_vk_digest, prev_state_root, batch_digest);
    verify_extension_stark_proof_digests(suite_id, start_digest, end_digest, proof)
}

fn verify_extension_stark_proof_digests(
    suite_id: u8,
    start_digest: [Fp; 4],
    end_digest: [Fp; 4],
    proof: &[u8],
) -> bool {
    let outer_params = StarkParams::DEFAULT;
    match suite_id {
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            if proof.len() < 4 {
                return false;
            }
            let Ok(steps) =
                u16::try_from(u32::from_le_bytes([proof[0], proof[1], proof[2], proof[3]]))
            else {
                return false;
            };
            if steps == 0 || usize::from(steps) > MAX_STATEMENT_STEPS {
                return false;
            }
            let Some(stark_proof) = StarkProof384::from_bytes(&proof[4..]) else {
                return false;
            };
            let air = RpoStatementAir {
                statement: RpoStatement {
                    start_digest,
                    end_digest,
                    steps,
                },
            };
            verify_384(&air, &stark_proof, &outer_params).is_ok()
        }
        PROOF_SUITE_RECURSIVE_STARK => {
            let Some(agg) = AggregatedProof::from_bytes(proof) else {
                return false;
            };
            if agg.statements.is_empty() {
                return false;
            }
            let first_matches = agg
                .statements
                .first()
                .is_some_and(|s| s.start_digest == start_digest);
            let last_matches = agg
                .statements
                .last()
                .is_some_and(|s| s.end_digest == end_digest);
            let chain_contiguous = agg
                .statements
                .windows(2)
                .all(|w| w[0].end_digest == w[1].start_digest);
            if !first_matches || !last_matches || !chain_contiguous {
                return false;
            }
            verify_aggregated_proof_with_suite(
                &agg,
                &StarkParams::RECURSION_INNER,
                &outer_params,
                xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            )
            .is_ok()
        }
        _ => false,
    }
}

/// Canonical digest signed by `entry.owner` when registering an extension rollup.
pub fn register_extension_digest(
    chain: &ChainDomain,
    entry: &ExtensionRegistryEntry,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.EXTENSION.REGISTER.V1",
        chain,
        &[
            entry.extension_id.as_bytes(),
            &[entry.verifier_suite_id],
            entry.state_root.as_bytes(),
            &entry.batch_nonce.to_le_bytes(),
            entry.owner.as_bytes(),
            &entry.bond.bits().to_le_bytes(),
            &[u8::from(entry.paused)],
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Fixed wire overhead of [`register_extension`] excluding `signature_bytes` (`tag(1) +
/// extension_id(32) + verifier_suite_id(1) + state_root(32) + batch_nonce(8) + owner(32) +
/// bond(16) + paused(1) + owner_pubkey(33) + fee(16) + sig_len(4) = 176`).
const REGISTER_EXTENSION_FIXED_WIRE_BYTES: usize = 176;

/// Registers a new extension rollup (`S-05`), rejecting unknown proof suites.
pub fn register_extension(
    chain: &ChainDomain,
    entry: ExtensionRegistryEntry,
    owner_pubkey: &PublicKey,
    signature_bytes: &[u8],
    fee: Amount,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if entry.extension_id == Hash32::ZERO {
        return reject(state, entry.extension_id, "extension id must be non-zero");
    }
    if entry.batch_nonce != 0 {
        return reject(
            state,
            entry.extension_id,
            "initial extension batch_nonce must be 0",
        );
    }
    let required_fee = weight_min_fee_for_bytes(
        REGISTER_EXTENSION_FIXED_WIRE_BYTES.saturating_add(signature_bytes.len()),
        ctx,
    );
    if fee < required_fee {
        return reject(state, entry.extension_id, "fee below weight-scaled minimum");
    }
    if !is_supported_proof_suite(entry.verifier_suite_id) {
        return reject(
            state,
            entry.extension_id,
            "unknown or unverified extension proof suite",
        );
    }
    if state.extensions.contains_key(&entry.extension_id) {
        return reject(state, entry.extension_id, "extension already registered");
    }
    // `RA3-CRIT-05` defense-in-depth: never allow registering an extension over an `extension_id`
    // that already holds non-zero locked turnstile balance.
    if state
        .extension_locked
        .iter()
        .any(|(&(ext_id, _), amt)| ext_id == entry.extension_id && !amt.is_zero())
    {
        return reject(
            state,
            entry.extension_id,
            "extension id already has non-zero locked turnstile balance",
        );
    }
    let digest = register_extension_digest(chain, &entry, fee);
    if !verify_extension_operator_sig(
        state,
        &entry.owner,
        owner_pubkey,
        digest.as_bytes(),
        signature_bytes,
    ) {
        return reject(
            state,
            entry.extension_id,
            "invalid extension owner signature",
        );
    }
    let Some(total_debit) = entry.bond.checked_add(fee) else {
        return reject(state, entry.extension_id, "extension bond overflow");
    };
    let new_owner_bal = match debit_balance_checked(state, &entry.owner, total_debit) {
        Ok(b) => b,
        Err(err) => return reject(state, entry.extension_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![
            WalRecord::RecordExtensionEntry { entry },
            WalRecord::UpsertLaneOrBundle {
                tx_id: digest,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(entry.owner, new_owner_bal)],
                fee_burned: fs.burned,
            },
        ],
        Some(fs),
        entry.extension_id,
        entry.bond,
        "extension rollup registered",
    )
}

/// Locks native XCR (`asset_id == Hash32::ZERO`) or an issued token from `depositor` into
/// `state.extension_locked[(extension_id, asset_id)]`, preserving strict turnstile and
/// `locked_contracts_total_bits` conservation (`P-C06`).
#[allow(clippy::too_many_arguments)]
pub fn deposit_to_extension(
    chain: &ChainDomain,
    extension_id: Hash32,
    depositor: Address,
    depositor_pubkey: &PublicKey,
    asset_id: Hash32,
    amount: Amount,
    fee: Amount,
    nonce: u64,
    signature_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let digest = chain_domain_hash(
        "XCR.EXTENSION.REGISTER.V1",
        chain,
        &[
            b"DEPOSIT",
            extension_id.as_bytes(),
            depositor.as_bytes(),
            asset_id.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            &nonce.to_le_bytes(),
        ],
    );
    if state.spent_nullifiers.contains(&digest) {
        return reject(state, digest, "extension deposit already recorded");
    }
    let Some(&entry) = state.extensions.get(&extension_id) else {
        return reject(state, digest, "extension not registered");
    };
    if entry.paused {
        return reject(state, digest, "extension is paused");
    }
    if amount.is_zero() {
        return reject(state, digest, "extension deposit amount must be positive");
    }
    let required_fee =
        weight_min_fee_for_bytes(173usize.saturating_add(signature_bytes.len()), ctx);
    if fee < required_fee {
        return reject(state, digest, "fee below weight-scaled minimum");
    }
    if !verify_extension_operator_sig(
        state,
        &depositor,
        depositor_pubkey,
        digest.as_bytes(),
        signature_bytes,
    ) {
        return reject(state, digest, "invalid extension depositor signature");
    }
    let cur_locked = state
        .extension_locked
        .get(&(extension_id, asset_id))
        .copied()
        .unwrap_or(Amount::ZERO);
    let Some(next_locked) = cur_locked.checked_add(amount) else {
        return reject(state, digest, "extension locked balance overflow");
    };
    let mut accounts = Vec::new();
    let mut assets = Vec::new();
    if asset_id == Hash32::ZERO {
        let Some(total_debit) = amount.checked_add(fee) else {
            return reject(state, digest, "extension deposit debit overflow");
        };
        let new_bal = match debit_balance_checked(state, &depositor, total_debit) {
            Ok(b) => b,
            Err(err) => return reject(state, digest, err),
        };
        accounts.push((depositor, new_bal));
    } else {
        let Ok(units) = u64::try_from(amount.bits()) else {
            return reject(state, digest, "token deposit exceeds u64");
        };
        let cur_tok = state
            .asset_balances
            .get(&(depositor, asset_id))
            .copied()
            .unwrap_or(0);
        let Some(next_tok) = cur_tok.checked_sub(units) else {
            return reject(state, digest, "insufficient token balance");
        };
        let new_bal = match debit_balance_checked(state, &depositor, fee) {
            Ok(b) => b,
            Err(err) => return reject(state, digest, err),
        };
        accounts.push((depositor, new_bal));
        assets.push((depositor, asset_id, next_tok));
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![
            WalRecord::SetExtensionLocked {
                extension_id,
                asset_id,
                amount: next_locked,
            },
            WalRecord::UpsertLaneOrBundle {
                tx_id: digest,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: assets,
                account_updates: accounts,
                fee_burned: fs.burned,
            },
        ],
        Some(fs),
        digest,
        amount,
        "extension rollup turnstile deposit locked",
    )
}

/// Slashes `slash_amount` from `entry.bond` and burns it ONLY when backed by a verified
/// cryptographic [`ExtensionFraudProof`] (`RA3-HIGH-03`), preserving exact
/// `locked_contracts_total_bits + total_burned` conservation (`P-C06`).
pub fn slash_extension_bond(
    chain: &ChainDomain,
    extension_id: Hash32,
    slash_amount: Amount,
    fraud_proof: &ExtensionFraudProof,
    state: &LedgerState,
) -> Outcome {
    let Some(&entry) = state.extensions.get(&extension_id) else {
        return reject(state, extension_id, "extension not registered");
    };
    let batch_nonce = match fraud_proof {
        ExtensionFraudProof::Equivocation {
            operator_pubkey,
            batch_a,
            da_a,
            sig_a,
            batch_b,
            da_b,
            sig_b,
        } => {
            if batch_a.extension_id != extension_id || batch_b.extension_id != extension_id {
                return reject(
                    state,
                    extension_id,
                    "extension fraud proof extension_id mismatch",
                );
            }
            if batch_a.batch_nonce == 0 || batch_a.batch_nonce != batch_b.batch_nonce {
                return reject(
                    state,
                    extension_id,
                    "extension equivocation proof requires matching non-zero batch_nonce",
                );
            }
            if batch_a.new_state_root == batch_b.new_state_root {
                return reject(
                    state,
                    extension_id,
                    "extension equivocation proof requires distinct conflicting new_state_root values",
                );
            }
            if let Some(da) = da_a
                && !da.is_valid()
            {
                return reject(
                    state,
                    extension_id,
                    "invalid DA commitment in fraud proof batch_a",
                );
            }
            if let Some(da) = da_b
                && !da.is_valid()
            {
                return reject(
                    state,
                    extension_id,
                    "invalid DA commitment in fraud proof batch_b",
                );
            }
            let digest_a = match da_a {
                Some(da) => extension_batch_digest_with_da(chain, batch_a, da),
                None => extension_batch_digest(chain, batch_a),
            };
            let digest_b = match da_b {
                Some(da) => extension_batch_digest_with_da(chain, batch_b, da),
                None => extension_batch_digest(chain, batch_b),
            };
            if digest_a == digest_b {
                return reject(
                    state,
                    extension_id,
                    "extension equivocation proof requires two distinct batch digests",
                );
            }
            if !verify_extension_operator_sig(
                state,
                &entry.owner,
                operator_pubkey,
                digest_a.as_bytes(),
                sig_a,
            ) || !verify_extension_operator_sig(
                state,
                &entry.owner,
                operator_pubkey,
                digest_b.as_bytes(),
                sig_b,
            ) {
                return reject(
                    state,
                    extension_id,
                    "invalid extension owner equivocation signatures in fraud proof",
                );
            }
            batch_a.batch_nonce
        }
    };
    let tx_id = chain_domain_hash(
        "XCR.EXTENSION.REGISTER.V1",
        chain,
        &[
            b"SLASH_BOND",
            extension_id.as_bytes(),
            &batch_nonce.to_le_bytes(),
        ],
    );
    if state.spent_nullifiers.contains(&tx_id) {
        return reject(
            state,
            tx_id,
            "extension bond slash already recorded for nonce",
        );
    }
    if entry.bond.is_zero() {
        return reject(state, tx_id, "extension has no bond to slash");
    }
    // `S1-17`: Protocol-fixed deterministic 100% bond slash on verified operator equivocation.
    // Unconditionally refuses caller-chosen partial (e.g. 1-bit) self-slash griefing so an
    // equivocating operator can never burn 1 bit, mark `tx_id` spent, and withdraw the rest!
    if slash_amount != entry.bond {
        return reject(
            state,
            tx_id,
            "extension equivocation slash must burn 100% of entry.bond",
        );
    }
    let burned_bond = entry.bond;
    let updated = ExtensionRegistryEntry {
        bond: Amount::ZERO,
        paused: true,
        ..entry
    };
    Change::receipt(
        vec![
            WalRecord::RecordExtensionEntry { entry: updated },
            WalRecord::UpsertLaneOrBundle {
                tx_id,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: Vec::new(),
                fee_burned: burned_bond,
            },
        ],
        None,
        tx_id,
        burned_bond,
        "extension rollup bond slashed (100%) and burned on verified operator equivocation",
    )
}

/// Canonical digest signed by `entry.owner` when voluntarily pausing an extension rollup so
/// the operator can exit cleanly via [`withdraw_extension_bond`] without slashing (`DA-P4-HIGH-03`).
#[must_use]
pub fn pause_extension_digest(chain: &ChainDomain, extension_id: Hash32, fee: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.EXTENSION.REGISTER.V1",
        chain,
        &[
            b"PAUSE_EXTENSION",
            extension_id.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Owner-authenticated voluntary pause of an active extension rollup (`DA-P4-HIGH-03`),
/// preserving `entry.bond` and setting `entry.paused = true` so honest operators can complete the
/// full `register_extension -> pause_extension -> withdraw_extension_bond` lifecycle without
/// triggering equivocation slashing.
#[allow(clippy::too_many_arguments)]
pub fn pause_extension(
    chain: &ChainDomain,
    extension_id: Hash32,
    owner_pubkey: &PublicKey,
    fee: Amount,
    signature_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let Some(&entry) = state.extensions.get(&extension_id) else {
        return reject(state, extension_id, "extension not registered");
    };
    let digest = pause_extension_digest(chain, extension_id, fee);
    if state.spent_nullifiers.contains(&digest) {
        return reject(state, digest, "extension pause already recorded");
    }
    if entry.paused {
        return reject(state, digest, "extension is already paused");
    }
    let required_fee = weight_min_fee_for_bytes(85usize.saturating_add(signature_bytes.len()), ctx);
    if fee < required_fee {
        return reject(state, digest, "fee below weight-scaled minimum");
    }
    if !verify_extension_operator_sig(
        state,
        &entry.owner,
        owner_pubkey,
        digest.as_bytes(),
        signature_bytes,
    ) {
        return reject(state, digest, "invalid extension owner signature");
    }
    let next_bal = match debit_balance_checked(state, &entry.owner, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, digest, err),
    };
    let updated = ExtensionRegistryEntry {
        paused: true,
        ..entry
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![
            WalRecord::RecordExtensionEntry { entry: updated },
            WalRecord::UpsertLaneOrBundle {
                tx_id: digest,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(entry.owner, next_bal)],
                fee_burned: fs.burned,
            },
        ],
        Some(fs),
        digest,
        Amount::ZERO,
        "extension rollup paused by owner",
    )
}

/// Exits a paused extension rollup with zero remaining locked turnstile assets, returning
/// `entry.bond` to `entry.owner` and releasing `locked_contracts_total_bits` in lockstep (`P-C06`).
#[allow(clippy::too_many_arguments)]
pub fn withdraw_extension_bond(
    chain: &ChainDomain,
    extension_id: Hash32,
    owner_pubkey: &PublicKey,
    fee: Amount,
    signature_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let Some(&entry) = state.extensions.get(&extension_id) else {
        return reject(state, extension_id, "extension not registered");
    };
    let digest = chain_domain_hash(
        "XCR.EXTENSION.REGISTER.V1",
        chain,
        &[
            b"WITHDRAW_BOND",
            extension_id.as_bytes(),
            entry.owner.as_bytes(),
            &entry.bond.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    );
    if state.spent_nullifiers.contains(&digest) {
        return reject(state, digest, "extension bond already withdrawn");
    }
    if !entry.paused {
        return reject(state, digest, "extension must be paused before bond exit");
    }
    if entry.bond.is_zero() {
        return reject(state, digest, "extension has no bond to withdraw");
    }
    if state
        .extension_locked
        .iter()
        .any(|(&(ext_id, _), amt)| ext_id == extension_id && !amt.is_zero())
    {
        return reject(
            state,
            digest,
            "cannot withdraw extension bond while turnstile assets remain locked",
        );
    }
    let required_fee = weight_min_fee_for_bytes(85usize.saturating_add(signature_bytes.len()), ctx);
    if fee < required_fee {
        return reject(state, digest, "fee below weight-scaled minimum");
    }
    if !verify_extension_operator_sig(
        state,
        &entry.owner,
        owner_pubkey,
        digest.as_bytes(),
        signature_bytes,
    ) {
        return reject(state, digest, "invalid extension owner signature");
    }
    let Some(owner_acc) = state.accounts.get(&entry.owner) else {
        return reject(state, digest, "extension owner account not found");
    };
    let Some(gross_bal) = owner_acc.state.balance.checked_add(entry.bond) else {
        return reject(state, digest, "owner balance overflow on bond refund");
    };
    let Some(final_bal) = gross_bal.checked_sub(fee) else {
        return reject(state, digest, "insufficient balance for bond exit fee");
    };
    let updated = ExtensionRegistryEntry {
        bond: Amount::ZERO,
        paused: true,
        ..entry
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![
            WalRecord::RecordExtensionEntry { entry: updated },
            WalRecord::UpsertLaneOrBundle {
                tx_id: digest,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(entry.owner, final_bal)],
                fee_burned: fs.burned,
            },
        ],
        Some(fs),
        digest,
        entry.bond,
        "extension rollup bond returned to owner",
    )
}

/// Hook for `OP_VERIFY_EXTENSION_BATCH` using the protocol's active STARK proof-suite registry.
///
/// Requires `submission.proof` to carry a valid `XCREXTA1` authenticated operator signature
/// envelope signed by `entry.owner`'s active authorized key (`may_act`) over `batch_digest`
/// (`RA3-CRIT-04`).
pub fn submit_extension_batch(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    submit_extension_batch_with_verifier(
        chain,
        submission,
        state,
        ctx,
        |suite_id, batch_digest, proof| {
            verify_extension_stark_proof(
                suite_id,
                &submission.extension_id,
                &submission.prev_state_root,
                batch_digest,
                proof,
            )
        },
    )
}

/// Authenticated convenience entrypoint for `OP_VERIFY_EXTENSION_BATCH` accepting explicit
/// `(operator_pubkey, operator_signature)` over `extension_batch_digest(chain, submission)`
/// alongside a raw STARK proof in `submission.proof` (`RA3-CRIT-04`).
pub fn submit_extension_batch_authenticated(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    operator_pubkey: &PublicKey,
    operator_signature: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let wrapped_proof = match encode_authenticated_extension_proof(
        operator_pubkey,
        operator_signature,
        &submission.proof,
    ) {
        Ok(p) => p,
        Err(err) => return reject(state, submission.extension_id, err),
    };
    let mut wrapped = submission.clone();
    wrapped.proof = wrapped_proof;
    submit_extension_batch(chain, &wrapped, state, ctx)
}

/// Verifies a slice of 2D Cauchy Reed-Solomon [`Da2DCellSample`] proofs against an
/// [`ExtensionDaCommitment`] (`[E-07]`):
/// - `da` must be valid and non-empty.
/// - `1 <= matrix_k <= MAX_DA_2D_K` and `usize::from(da.shred_count) == 4 * matrix_k * matrix_k`.
/// - Every provided sample must pass `O(log k)` verification against `da.blob_commitment`.
#[must_use]
pub fn verify_extension_da_samples(
    da: &ExtensionDaCommitment,
    matrix_k: usize,
    samples: &[Da2DCellSample],
) -> bool {
    if !da.is_valid()
        || da.is_empty()
        || matrix_k == 0
        || matrix_k > MAX_DA_2D_K
        || samples.is_empty()
    {
        return false;
    }
    let expected_shreds = 4usize.saturating_mul(matrix_k).saturating_mul(matrix_k);
    if usize::from(da.shred_count) != expected_shreds {
        return false;
    }
    samples
        .iter()
        .all(|s| s.verify(&da.blob_commitment.0, matrix_k))
}

/// Canonical wire encoder for a `ConsensusTx` (`OP_VERIFY_EXTENSION_BATCH`) payload carrying an
/// [`ExtensionBatchSubmission`] and an optional [`ExtensionDaCommitment`].
pub fn encode_extension_batch_payload(
    submission: &ExtensionBatchSubmission,
    da: Option<&ExtensionDaCommitment>,
) -> Result<Vec<u8>, &'static str> {
    if submission.withdrawals.len() > MAX_EXTENSION_BATCH_WITHDRAWALS.min(MAX_WITHDRAWALS) {
        return Err("too many withdrawals in extension batch");
    }
    let mut out = Vec::with_capacity(submission.encoded_len_hint() + 40);
    out.extend_from_slice(submission.extension_id.as_bytes());
    out.extend_from_slice(&submission.batch_nonce.to_le_bytes());
    out.extend_from_slice(submission.prev_state_root.as_bytes());
    out.extend_from_slice(submission.new_state_root.as_bytes());
    out.push(submission.proof_suite_id);
    out.extend_from_slice(&(submission.withdrawals.len() as u32).to_le_bytes());
    for (recipient, asset_id, amount) in &submission.withdrawals {
        out.extend_from_slice(recipient.as_bytes());
        out.extend_from_slice(asset_id.as_bytes());
        out.extend_from_slice(&amount.bits().to_le_bytes());
    }
    let proof_len =
        u32::try_from(submission.proof.len()).map_err(|_| "extension proof exceeds u32")?;
    out.extend_from_slice(&proof_len.to_le_bytes());
    out.extend_from_slice(&submission.proof);
    match da {
        None => out.push(0),
        Some(c) => {
            out.push(1);
            out.extend_from_slice(&c.encode());
        }
    }
    Ok(out)
}

/// Canonical wire decoder for [`encode_extension_batch_payload`].
pub fn decode_extension_batch_payload(
    bytes: &[u8],
) -> Option<(ExtensionBatchSubmission, Option<ExtensionDaCommitment>)> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    let extension_id = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let batch_nonce = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
    let prev_state_root = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let new_state_root = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let proof_suite_id = take(&mut pos, 1)?[0];
    let w_count = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
    if w_count > MAX_EXTENSION_BATCH_WITHDRAWALS.min(MAX_WITHDRAWALS) {
        return None;
    }
    let mut withdrawals = Vec::with_capacity(w_count);
    for _ in 0..w_count {
        let recipient = Address::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
        let asset_id = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
        let amount = Amount::from_bits(u128::from_le_bytes(take(&mut pos, 16)?.try_into().ok()?));
        withdrawals.push((recipient, asset_id, amount));
    }
    let proof_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
    if proof_len > xcr_contracts::consensus_tx::MAX_CONSENSUS_PAYLOAD_BYTES {
        return None;
    }
    let proof = take(&mut pos, proof_len)?.to_vec();
    let has_da = take(&mut pos, 1)?[0];
    let da = match has_da {
        0 => None,
        1 => Some(ExtensionDaCommitment::decode(take(
            &mut pos,
            ExtensionDaCommitment::ENCODED_LEN,
        )?)?),
        _ => return None,
    };
    if pos != bytes.len() {
        return None;
    }
    Some((
        ExtensionBatchSubmission {
            extension_id,
            batch_nonce,
            prev_state_root,
            new_state_root,
            withdrawals,
            proof_suite_id,
            proof,
        },
        da,
    ))
}

/// Validates and settles an extension-rollup batch bound to a 2D Cauchy RS
/// [`ExtensionDaCommitment`] (`[E-07]`) using the protocol's active STARK verifier.
#[allow(clippy::too_many_arguments)]
pub fn submit_extension_batch_with_da(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    da: &ExtensionDaCommitment,
    matrix_k: Option<usize>,
    da_samples: &[Da2DCellSample],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    submit_extension_batch_with_da_and_verifier(
        chain,
        submission,
        da,
        matrix_k,
        da_samples,
        state,
        ctx,
        |suite_id, batch_digest, proof| {
            verify_extension_stark_proof(
                suite_id,
                &submission.extension_id,
                &submission.prev_state_root,
                batch_digest,
                proof,
            )
        },
    )
}

/// Like [`submit_extension_batch_with_da`], taking an explicit proof verification closure.
#[allow(clippy::too_many_arguments)]
pub fn submit_extension_batch_with_da_and_verifier<F>(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    da: &ExtensionDaCommitment,
    matrix_k: Option<usize>,
    da_samples: &[Da2DCellSample],
    state: &LedgerState,
    ctx: &Ctx,
    verify_proof: F,
) -> Outcome
where
    F: FnOnce(u8, &Hash32, &[u8]) -> bool,
{
    if !da.is_valid() {
        return reject(
            state,
            submission.extension_id,
            "invalid ExtensionDaCommitment",
        );
    }
    if !da.is_empty() {
        let Some(k) = matrix_k else {
            return reject(
                state,
                submission.extension_id,
                "2D DA matrix dimension k required for non-empty ExtensionDaCommitment",
            );
        };
        if !verify_extension_da_samples(da, k, da_samples) {
            return reject(
                state,
                submission.extension_id,
                "2D Cauchy RS DA cell sample verification failed",
            );
        }
    }
    let batch_digest = extension_batch_digest_with_da(chain, submission, da);
    submit_extension_batch_inner(chain, submission, batch_digest, state, ctx, verify_proof)
}

/// Validates and applies an extension-rollup batch submission using `verify_proof` for the
/// registered proof suite, strictly enforcing monotonic `batch_nonce`, `spent_nullifiers` replay
/// protection, weight-scaled fee payment, [`check_turnstile_conservation`], and atomic turnstile
/// `extension_locked` decrements.
pub fn submit_extension_batch_with_verifier<F>(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    state: &LedgerState,
    ctx: &Ctx,
    verify_proof: F,
) -> Outcome
where
    F: FnOnce(u8, &Hash32, &[u8]) -> bool,
{
    let batch_digest = extension_batch_digest(chain, submission);
    submit_extension_batch_inner(chain, submission, batch_digest, state, ctx, verify_proof)
}

fn submit_extension_batch_inner<F>(
    _chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    batch_digest: Hash32,
    state: &LedgerState,
    ctx: &Ctx,
    verify_proof: F,
) -> Outcome
where
    F: FnOnce(u8, &Hash32, &[u8]) -> bool,
{
    let Some(&entry) = state.extensions.get(&submission.extension_id) else {
        return reject(state, submission.extension_id, "extension not registered");
    };
    if entry.paused {
        return reject(state, submission.extension_id, "extension is paused");
    }
    if submission.prev_state_root != entry.state_root {
        return reject(state, submission.extension_id, "stale extension state root");
    }
    let Some(expected_nonce) = entry.batch_nonce.checked_add(1) else {
        return reject(
            state,
            submission.extension_id,
            "extension batch_nonce overflow",
        );
    };
    if submission.batch_nonce != expected_nonce {
        return reject(
            state,
            submission.extension_id,
            "invalid extension batch_nonce",
        );
    }
    if !is_supported_proof_suite(submission.proof_suite_id)
        || submission.proof_suite_id != entry.verifier_suite_id
    {
        return reject(state, submission.extension_id, "proof suite mismatch");
    }
    if submission.withdrawals.len() > MAX_EXTENSION_BATCH_WITHDRAWALS.min(MAX_WITHDRAWALS) {
        return reject(
            state,
            submission.extension_id,
            "too many withdrawals in extension batch",
        );
    }
    if state.spent_nullifiers.contains(&batch_digest) {
        return reject(
            state,
            submission.extension_id,
            "extension batch already settled",
        );
    }
    // `RA3-CRIT-04`: Mandatorily authenticate the rollup operator (`entry.owner` via `may_act`)
    // over `batch_digest` BEFORE verifying the STARK proof or debiting `entry.owner`'s batch fee.
    // Kills both public-input tautological STARK drains and unauthenticated owner fee debits.
    let Some((operator_pubkey, operator_sig, inner_stark_proof)) =
        decode_authenticated_extension_proof(&submission.proof)
    else {
        return reject(
            state,
            submission.extension_id,
            "extension batch requires authenticated operator signature envelope (XCREXTA1)",
        );
    };
    if !verify_extension_operator_sig(
        state,
        &entry.owner,
        &operator_pubkey,
        batch_digest.as_bytes(),
        operator_sig,
    ) {
        return reject(
            state,
            submission.extension_id,
            "invalid or unauthorized extension operator signature",
        );
    }
    if inner_stark_proof.is_empty()
        || !verify_proof(submission.proof_suite_id, &batch_digest, inner_stark_proof)
    {
        return reject(
            state,
            submission.extension_id,
            "unknown, unverified, or invalid extension batch proof",
        );
    }

    // Charge weight-scaled batch submission fee strictly from the authenticated rollup owner.
    let batch_fee = extension_batch_weight_min_fee(submission, ctx);
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut archived_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if !batch_fee.is_zero() {
        let new_owner_bal = match debit_balance_checked(state, &entry.owner, batch_fee) {
            Ok(b) => b,
            Err(err) => return reject(state, submission.extension_id, err),
        };
        accounts.insert(entry.owner, new_owner_bal);
    }

    // Aggregate per-asset withdrawals and enforce hard-turnstile conservation.
    let mut totals: BTreeMap<Hash32, Amount> = BTreeMap::new();
    for (_, asset_id, amt) in &submission.withdrawals {
        let cur = totals.get(asset_id).copied().unwrap_or(Amount::ZERO);
        let Some(next) = cur.checked_add(*amt) else {
            return reject(state, submission.extension_id, "withdrawal sum overflow");
        };
        totals.insert(*asset_id, next);
    }
    let mut locked_updates: Vec<(Hash32, Amount)> = Vec::new();
    for (asset_id, sum) in &totals {
        if sum.is_zero() {
            continue;
        }
        let locked = state
            .extension_locked
            .get(&(submission.extension_id, *asset_id))
            .copied()
            .unwrap_or(Amount::ZERO);
        if !check_turnstile_conservation(locked, *sum) {
            return reject(
                state,
                submission.extension_id,
                "extension withdrawal exceeds locked turnstile balance",
            );
        }
        let Some(new_locked) = locked.checked_sub(*sum) else {
            return reject(
                state,
                submission.extension_id,
                "extension withdrawal exceeds locked turnstile balance",
            );
        };
        locked_updates.push((*asset_id, new_locked));
    }

    let mut assets: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
    for (recipient, asset_id, amt) in &submission.withdrawals {
        if amt.is_zero() {
            continue;
        }
        if *asset_id == Hash32::ZERO {
            if let Err(err) = credit_account_or_archived(
                state,
                &mut accounts,
                &mut archived_stubs,
                recipient,
                *amt,
            ) {
                return reject(state, submission.extension_id, err);
            }
        } else {
            let Ok(units) = u64::try_from(amt.bits()) else {
                return reject(
                    state,
                    submission.extension_id,
                    "token withdrawal exceeds u64",
                );
            };
            let cur = assets
                .get(&(*recipient, *asset_id))
                .copied()
                .or_else(|| state.asset_balances.get(&(*recipient, *asset_id)).copied())
                .unwrap_or(0);
            let Some(next) = cur.checked_add(units) else {
                return reject(state, submission.extension_id, "token balance overflow");
            };
            assets.insert((*recipient, *asset_id), next);
        }
    }

    let updated = ExtensionRegistryEntry {
        state_root: submission.new_state_root,
        batch_nonce: submission.batch_nonce,
        ..entry
    };
    let xcr_total = totals.get(&Hash32::ZERO).copied().unwrap_or(Amount::ZERO);
    let fs = (!batch_fee.is_zero()).then(|| charge_split(ctx.legacy_supply_floor_bps, batch_fee));
    let mut records = vec![WalRecord::RecordExtensionEntry { entry: updated }];
    for (asset_id, new_locked) in locked_updates {
        records.push(WalRecord::SetExtensionLocked {
            extension_id: submission.extension_id,
            asset_id,
            amount: new_locked,
        });
    }
    records.push(WalRecord::UpsertLaneOrBundle {
        tx_id: batch_digest,
        lane_update: None,
        order_updates: Vec::new(),
        asset_updates: assets.into_iter().map(|((o, a), u)| (o, a, u)).collect(),
        account_updates: accounts.into_iter().collect(),
        fee_burned: fs.map_or(Amount::ZERO, |f| f.burned),
    });
    if let Some(archive_rec) = archive_stub_record(archived_stubs) {
        records.push(archive_rec);
    }
    Change::receipt(
        records,
        fs,
        submission.extension_id,
        xcr_total,
        "extension rollup batch verified and settled",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::keys::{account_keypair, sign_self_contained};
    use xcr_primitives::{AccountState, EpochId};
    use xcr_wire_protocol::rpc::NodeRpcResponse;

    fn test_env() -> (ChainDomain, Ctx, LedgerState, [u8; 32], Address, Address) {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        let owner_seed = [0x61; 32];
        let user_seed = [0x62; 32];
        let owner_kp = account_keypair(&owner_seed);
        let user_kp = account_keypair(&user_seed);
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(100).unwrap();
        for kp in [&owner_kp, &user_kp] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }
        (
            chain,
            ctx,
            state,
            owner_seed,
            owner_kp.address(),
            user_kp.address(),
        )
    }

    #[test]
    fn supported_suites_and_withdrawal_cap_are_aligned() {
        assert!(is_supported_proof_suite(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1));
        assert!(is_supported_proof_suite(PROOF_SUITE_RECURSIVE_STARK));
        assert!(!is_supported_proof_suite(0x00));
        assert!(!is_supported_proof_suite(0x01));
        assert!(!is_supported_proof_suite(0x03));
        assert!(!is_supported_proof_suite(0xFF));
        assert_eq!(MAX_EXTENSION_BATCH_WITHDRAWALS, MAX_WITHDRAWALS);
    }

    #[test]
    fn batch_enforces_nonce_replay_fee_and_decrements_extension_locked() {
        let (chain, ctx, mut state, owner_seed, owner, user) = test_env();
        let mut owner_kp = account_keypair(&owner_seed);
        let ext_id = Hash32([0xE1; 32]);
        let root0 = Hash32([0x01; 32]);
        let root1 = Hash32([0x02; 32]);
        let root2 = Hash32([0x03; 32]);
        let bond = Amount::from_credits(10).unwrap();
        let entry = ExtensionRegistryEntry::new(
            ext_id,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            root0,
            owner,
            bond,
        );
        let reg_fee = crate::test_fee(&ctx);
        let reg_digest = register_extension_digest(&chain, &entry, reg_fee);
        let reg_sig = sign_self_contained(&mut owner_kp, reg_digest.as_bytes());
        let Outcome::Write(reg_ch) = register_extension(
            &chain,
            entry,
            &owner_kp.public_key(),
            &reg_sig,
            reg_fee,
            &state,
            &ctx,
        ) else {
            panic!("extension registration for suite 0x02 must succeed");
        };
        for r in reg_ch.records {
            state.apply_in_memory(r, true);
        }
        // Lock 10 XCR into the turnstile.
        let locked_amt = Amount::from_credits(10).unwrap();
        state.set_extension_locked_mem(ext_id, Hash32::ZERO, locked_amt, true);

        // Wrong batch_nonce (0 or 2) rejected.
        for bad_nonce in [0u64, 2u64] {
            let bad = ExtensionBatchSubmission {
                extension_id: ext_id,
                batch_nonce: bad_nonce,
                prev_state_root: root0,
                new_state_root: root1,
                withdrawals: vec![(user, Hash32::ZERO, Amount::from_credits(6).unwrap())],
                proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
                proof: vec![0xAA; 64],
            };
            let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
                submit_extension_batch_with_verifier(&chain, &bad, &state, &ctx, |_, _, _| true)
            else {
                panic!("bad nonce must reject");
            };
            assert!(!accepted);
        }

        // Default verifier rejects malformed/forged STARK proof bytes even when operator-signed.
        let mut sub1 = ExtensionBatchSubmission {
            extension_id: ext_id,
            batch_nonce: 1,
            prev_state_root: root0,
            new_state_root: root1,
            withdrawals: vec![(user, Hash32::ZERO, Amount::from_credits(6).unwrap())],
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: Vec::new(),
        };
        let sub1_digest = extension_batch_digest(&chain, &sub1);
        let sub1_sig = sign_self_contained(&mut owner_kp, sub1_digest.as_bytes());
        sub1.proof = encode_authenticated_extension_proof(
            &owner_kp.public_key(),
            &sub1_sig,
            &[0xDE, 0xAD, 0xBE, 0xEF],
        )
        .unwrap();
        let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
            submit_extension_batch(&chain, &sub1, &state, &ctx)
        else {
            panic!("forged proof must reject");
        };
        assert!(!accepted);

        // Valid batch 1 withdraws 6 XCR, charges weight_min_fee, and emits SetExtensionLocked(4 XCR).
        let owner_bal_before = state.accounts[&owner].state.balance;
        let expected_fee = extension_batch_weight_min_fee(&sub1, &ctx);
        let Outcome::Write(ch1) =
            submit_extension_batch_with_verifier(&chain, &sub1, &state, &ctx, |_, _, _| true)
        else {
            panic!("batch 1 must succeed");
        };
        assert_eq!(
            ch1.fees,
            vec![charge_split(ctx.legacy_supply_floor_bps, expected_fee)]
        );
        assert!(ch1.records.iter().any(|r| matches!(
            r,
            WalRecord::SetExtensionLocked {
                extension_id,
                asset_id,
                amount,
            } if *extension_id == ext_id
                && *asset_id == Hash32::ZERO
                && *amount == Amount::from_credits(4).unwrap()
        )));
        for r in ch1.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.extensions[&ext_id].batch_nonce, 1);
        assert_eq!(
            state.extension_locked[&(ext_id, Hash32::ZERO)],
            Amount::from_credits(4).unwrap()
        );
        assert_eq!(
            state.accounts[&owner].state.balance,
            owner_bal_before.checked_sub(expected_fee).unwrap()
        );

        // Batch 2 attempting to withdraw 6 XCR again (exceeds remaining 4 XCR) MUST be rejected!
        let mut sub2 = ExtensionBatchSubmission {
            extension_id: ext_id,
            batch_nonce: 2,
            prev_state_root: root1,
            new_state_root: root2,
            withdrawals: vec![(user, Hash32::ZERO, Amount::from_credits(6).unwrap())],
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: Vec::new(),
        };
        let sub2_digest = extension_batch_digest(&chain, &sub2);
        let sub2_sig = sign_self_contained(&mut owner_kp, sub2_digest.as_bytes());
        sub2.proof =
            encode_authenticated_extension_proof(&owner_kp.public_key(), &sub2_sig, &[0xBB; 64])
                .unwrap();
        let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
            submit_extension_batch_with_verifier(&chain, &sub2, &state, &ctx, |_, _, _| true)
        else {
            panic!("over-withdrawal must reject");
        };
        assert!(!accepted);
    }

    #[test]
    fn c13_verify_extension_stark_proof_binds_vk_chains_statements_and_rejects_downgrade() {
        use xcr_stark::recursive::{AGGREGATED_PROOF_VERSION, rpo_statement_trace};
        use xcr_stark::{PROOF_SUITE_GOLDILOCKS_SHA256_V1, VerifyError, prove_384};

        let ext_a = Hash32([0xA1; 32]);
        let ext_b = Hash32([0xB2; 32]);
        let prev_root = Hash32([0x11; 32]);
        let batch_digest = Hash32([0x22; 32]);
        let step_in_1 = [Fp::new(11), Fp::new(22), Fp::new(33), Fp::new(44)];

        // 1. Zero VK / extension_id is always rejected.
        assert!(!verify_extension_stark_proof(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &Hash32::ZERO,
            &prev_root,
            &batch_digest,
            &[1, 0, 0, 0, 0xAA],
        ));

        // 2. Real suite 0x02 proof bound to `ext_a` verifies for `ext_a`'s derived digests,
        //    and FAILS for any mismatched end digest or wrong extension VK (`ext_b`).
        let (start_a, end_a) = extension_statement_digests(&ext_a, &prev_root, &batch_digest);
        let (start_b, end_b) = extension_statement_digests(&ext_b, &prev_root, &batch_digest);
        assert_ne!(start_a, start_b);
        assert_ne!(end_a, end_b);

        let (trace_02, stmt_02) = rpo_statement_trace(start_a, &[step_in_1]);
        let air_02 = RpoStatementAir { statement: stmt_02 };
        let proof_02 = prove_384(&air_02, &trace_02, &StarkParams::DEFAULT, [0x33; 32])
            .expect("valid suite 0x02 proof");
        let mut wire_02 = Vec::new();
        wire_02.extend_from_slice(&1u32.to_le_bytes());
        wire_02.extend_from_slice(&proof_02.to_bytes());
        assert!(verify_extension_stark_proof_digests(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            stmt_02.start_digest,
            stmt_02.end_digest,
            &wire_02,
        ));
        assert!(!verify_extension_stark_proof_digests(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            start_b,
            stmt_02.end_digest,
            &wire_02,
        ));
        assert!(!verify_extension_stark_proof(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &ext_a,
            &prev_root,
            &batch_digest,
            &wire_02,
        ));

        // 3. Suite 0x04 recursive aggregation verifier checks:
        //    (a) Disjoint intermediate statements (`s1.end != s2.start`) where endpoints DO match
        //        `(start_a, end_a)` MUST be rejected by contiguous statement chaining!
        let mid_1 = [Fp::new(101), Fp::new(102), Fp::new(103), Fp::new(104)];
        let mid_2 = [Fp::new(201), Fp::new(202), Fp::new(203), Fp::new(204)];
        let disjoint = AggregatedProof {
            version: AGGREGATED_PROOF_VERSION,
            inner_count: 2,
            inner_steps: 1,
            statements: vec![
                RpoStatement {
                    steps: 1,
                    start_digest: start_a,
                    end_digest: mid_1,
                },
                RpoStatement {
                    steps: 1,
                    start_digest: mid_2,
                    end_digest: end_a,
                },
            ],
            outer_suite: xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            outer_proof_bytes: vec![0xAA; 16],
            public_inputs_digest: [0xBB; 32],
        };
        assert!(!verify_extension_stark_proof(
            PROOF_SUITE_RECURSIVE_STARK,
            &ext_a,
            &prev_root,
            &batch_digest,
            &disjoint.to_bytes(),
        ));

        //    (b) Outer suite downgrade (`0x01` SHA-256) on contiguous `(start_a -> mid_1 -> end_a)`
        //        is rejected immediately with `BadStatement` by pinned outer suite `0x02` and
        //        `StarkParams::RECURSION_INNER`!
        let downgraded = AggregatedProof {
            version: AGGREGATED_PROOF_VERSION,
            inner_count: 2,
            inner_steps: 1,
            statements: vec![
                RpoStatement {
                    steps: 1,
                    start_digest: start_a,
                    end_digest: mid_1,
                },
                RpoStatement {
                    steps: 1,
                    start_digest: mid_1,
                    end_digest: end_a,
                },
            ],
            outer_suite: PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            outer_proof_bytes: vec![0xAA; 16],
            public_inputs_digest: [0xBB; 32],
        };
        assert_eq!(
            verify_aggregated_proof_with_suite(
                &downgraded,
                &StarkParams::RECURSION_INNER,
                &StarkParams::DEFAULT,
                xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            ),
            Err(VerifyError::BadStatement)
        );
        assert!(!verify_extension_stark_proof(
            PROOF_SUITE_RECURSIVE_STARK,
            &ext_a,
            &prev_root,
            &batch_digest,
            &downgraded.to_bytes(),
        ));
    }

    #[test]
    fn p_c06_real_stark_proof_passes_production_submit_extension_batch_and_conserves_bond_supply() {
        let (chain, ctx, mut state, owner_seed, owner, user) = test_env();
        let mut owner_kp = account_keypair(&owner_seed);
        let initial_supply = state.accounts_total_bits;
        // Mirror live circulating supply so `burn_supply_enforced` is active and `state.total_burned`
        // accounts for every fee burn and bond slash bit-for-bit.
        state.circulating_supply = Amount::from_bits(initial_supply);
        let mut unsettled_worker_fees_bits = 0u128;
        let assert_conserved = |st: &LedgerState, worker_fees: u128| {
            assert_eq!(
                st.accounts_total_bits
                    + st.locked_contracts_total_bits
                    + st.total_burned.bits()
                    + worker_fees,
                initial_supply,
                "supply conservation violated"
            );
        };

        let ext_id = Hash32([0xE6; 32]);
        let root0 = Hash32([0x10; 32]);
        let root1 = Hash32([0x20; 32]);
        let bond = Amount::from_credits(10).unwrap();
        let entry = ExtensionRegistryEntry::new(
            ext_id,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            root0,
            owner,
            bond,
        );
        let reg_fee = crate::test_fee(&ctx);
        let reg_digest = register_extension_digest(&chain, &entry, reg_fee);
        let reg_sig = sign_self_contained(&mut owner_kp, reg_digest.as_bytes());
        let Outcome::Write(reg_ch) = register_extension(
            &chain,
            entry,
            &owner_kp.public_key(),
            &reg_sig,
            reg_fee,
            &state,
            &ctx,
        ) else {
            panic!("extension registration must succeed");
        };
        unsettled_worker_fees_bits += reg_ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum::<u128>();
        for r in reg_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.locked_contracts_total_bits, bond.bits());
        assert_conserved(&state, unsettled_worker_fees_bits);

        // Lock 6 XCR into the turnstile via `deposit_to_extension`.
        let deposit_amt = Amount::from_credits(6).unwrap();
        let dep_fee = crate::test_fee(&ctx);
        let dep_digest = chain_domain_hash(
            "XCR.EXTENSION.REGISTER.V1",
            &chain,
            &[
                b"DEPOSIT",
                ext_id.as_bytes(),
                owner.as_bytes(),
                Hash32::ZERO.as_bytes(),
                &deposit_amt.bits().to_le_bytes(),
                &dep_fee.bits().to_le_bytes(),
                &1u64.to_le_bytes(),
            ],
        );
        let dep_sig = sign_self_contained(&mut owner_kp, dep_digest.as_bytes());
        let Outcome::Write(dep_ch) = deposit_to_extension(
            &chain,
            ext_id,
            owner,
            &owner_kp.public_key(),
            Hash32::ZERO,
            deposit_amt,
            dep_fee,
            1,
            &dep_sig,
            &state,
            &ctx,
        ) else {
            panic!("deposit_to_extension must succeed");
        };
        unsettled_worker_fees_bits += dep_ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum::<u128>();
        for r in dep_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.locked_contracts_total_bits,
            bond.bits() + deposit_amt.bits()
        );
        assert_conserved(&state, unsettled_worker_fees_bits);

        // Construct a real Suite-0x02 STARK proof for batch 1 withdrawing all 6 XCR to `user`.
        let mut sub1 = ExtensionBatchSubmission {
            extension_id: ext_id,
            batch_nonce: 1,
            prev_state_root: root0,
            new_state_root: root1,
            withdrawals: vec![(user, Hash32::ZERO, deposit_amt)],
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: Vec::new(),
        };
        let batch_dig = extension_batch_digest(&chain, &sub1);
        let raw_stark_proof =
            prove_extension_stark_proof_384(&ext_id, &root0, &batch_dig, [0x66; 32]).unwrap();
        sub1.proof = raw_stark_proof.clone();

        // Adversarial `RA3-CRIT-04`: Unauthenticated outsider calling `prove_extension_stark_proof_384`
        // + `submit_extension_batch` (either bare STARK proof OR signed by outsider `user`) MUST BE
        // REJECTED and NEVER drain locked funds or debit `entry.owner`!
        let owner_bal_pre_attack = state.accounts[&owner].state.balance;
        assert!(matches!(
            submit_extension_batch(&chain, &sub1, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("XCREXTA1")
        ));
        let mut outsider_kp = account_keypair(&[0x62; 32]);
        let outsider_sig = sign_self_contained(&mut outsider_kp, batch_dig.as_bytes());
        assert!(matches!(
            submit_extension_batch_authenticated(
                &chain,
                &sub1,
                &outsider_kp.public_key(),
                &outsider_sig,
                &state,
                &ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("operator signature")
        ));
        assert_eq!(state.accounts[&owner].state.balance, owner_bal_pre_attack);
        assert_eq!(state.extension_locked[&(ext_id, Hash32::ZERO)], deposit_amt);

        // Wrap with genuine operator (`entry.owner`) signature for authenticated batch 1.
        let owner_batch_sig = sign_self_contained(&mut owner_kp, batch_dig.as_bytes());
        sub1.proof = encode_authenticated_extension_proof(
            &owner_kp.public_key(),
            &owner_batch_sig,
            &raw_stark_proof,
        )
        .unwrap();

        // Negative 1: tampered new_state_root fails production `submit_extension_batch`!
        let mut tampered_root = sub1.clone();
        tampered_root.new_state_root = Hash32([0x99; 32]);
        assert!(matches!(
            submit_extension_batch(&chain, &tampered_root, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // Negative 2: tampered withdrawal recipient/amount (batch_digest) fails production `submit_extension_batch`!
        let mut tampered_w = sub1.clone();
        tampered_w.withdrawals[0].2 = Amount::from_credits(5).unwrap();
        assert!(matches!(
            submit_extension_batch(&chain, &tampered_w, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // Negative 3: tampered VK, prev_state_root, batch_digest, or proof bytes fail `verify_extension_stark_proof`!
        assert!(verify_extension_stark_proof(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &ext_id,
            &root0,
            &batch_dig,
            &raw_stark_proof,
        ));
        assert!(!verify_extension_stark_proof(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &Hash32([0xE7; 32]),
            &root0,
            &batch_dig,
            &raw_stark_proof,
        ));
        assert!(!verify_extension_stark_proof(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &ext_id,
            &Hash32([0x19; 32]),
            &batch_dig,
            &raw_stark_proof,
        ));
        assert!(!verify_extension_stark_proof(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &ext_id,
            &root0,
            &Hash32([0x55; 32]),
            &raw_stark_proof,
        ));
        let mut flipped_proof = raw_stark_proof.clone();
        let last = flipped_proof.len() - 1;
        flipped_proof[last] ^= 0x01;
        assert!(!verify_extension_stark_proof(
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            &ext_id,
            &root0,
            &batch_dig,
            &flipped_proof,
        ));

        // Positive: Authenticated operator + REAL STARK proof passes production `submit_extension_batch` end-to-end!
        let user_before = state.accounts[&user].state.balance;
        let Outcome::Write(ch1) = submit_extension_batch(&chain, &sub1, &state, &ctx) else {
            panic!("authenticated real STARK proof must pass production submit_extension_batch");
        };
        unsettled_worker_fees_bits += ch1
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum::<u128>();
        for r in ch1.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.extensions[&ext_id].state_root, root1);
        assert_eq!(state.extensions[&ext_id].batch_nonce, 1);
        assert_eq!(
            state.accounts[&user].state.balance,
            user_before.checked_add(deposit_amt).unwrap()
        );
        assert_eq!(state.locked_contracts_total_bits, bond.bits());
        assert_conserved(&state, unsettled_worker_fees_bits);

        // Bond lifecycle (`RA3-HIGH-03`, `S1-17`): unauthenticated / bogus fraud proofs AND
        // partial/1-bit self-slash attempts MUST BE REJECTED!
        let conflicting_b = ExtensionBatchSubmission {
            new_state_root: Hash32([0x29; 32]),
            proof: Vec::new(),
            ..sub1.clone()
        };
        let dig_b = extension_batch_digest(&chain, &conflicting_b);
        let outsider_sig_a = sign_self_contained(&mut outsider_kp, batch_dig.as_bytes());
        let outsider_sig_b = sign_self_contained(&mut outsider_kp, dig_b.as_bytes());
        let fake_fraud = ExtensionFraudProof::Equivocation {
            operator_pubkey: outsider_kp.public_key(),
            batch_a: sub1.clone(),
            da_a: None,
            sig_a: outsider_sig_a,
            batch_b: conflicting_b.clone(),
            da_b: None,
            sig_b: outsider_sig_b,
        };
        assert!(matches!(
            slash_extension_bond(&chain, ext_id, bond, &fake_fraud, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        // Identical new_state_root (not an equivocation!) MUST also be rejected!
        let non_equiv = ExtensionFraudProof::Equivocation {
            operator_pubkey: owner_kp.public_key(),
            batch_a: sub1.clone(),
            da_a: None,
            sig_a: owner_batch_sig.clone(),
            batch_b: sub1.clone(),
            da_b: None,
            sig_b: owner_batch_sig.clone(),
        };
        assert!(matches!(
            slash_extension_bond(&chain, ext_id, bond, &non_equiv, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // Real operator-signed equivocation on batch_nonce 1:
        let owner_sig_b = sign_self_contained(&mut owner_kp, dig_b.as_bytes());
        let real_fraud = ExtensionFraudProof::Equivocation {
            operator_pubkey: owner_kp.public_key(),
            batch_a: sub1.clone(),
            da_a: None,
            sig_a: owner_batch_sig,
            batch_b: conflicting_b,
            da_b: None,
            sig_b: owner_sig_b,
        };

        // `S1-17`: 1-bit self-slash griefing attempt MUST be refused without consuming `tx_id`!
        assert!(matches!(
            slash_extension_bond(&chain, ext_id, Amount::from_bits(1), &real_fraud, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("100%")
        ));
        assert_eq!(state.extensions[&ext_id].bond, bond);

        // Full 100% slash burns entire bond & pauses extension cleanly!
        let Outcome::Write(slash_ch) =
            slash_extension_bond(&chain, ext_id, bond, &real_fraud, &state)
        else {
            panic!("verified equivocation 100% slash_extension_bond must succeed");
        };
        unsettled_worker_fees_bits += slash_ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum::<u128>();
        for r in slash_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.extensions[&ext_id].bond, Amount::ZERO);
        assert!(state.extensions[&ext_id].paused);
        assert_eq!(state.locked_contracts_total_bits, 0);
        assert_conserved(&state, unsettled_worker_fees_bits);

        // Replaying the same equivocation MUST be rejected!
        assert!(matches!(
            slash_extension_bond(&chain, ext_id, bond, &real_fraud, &state),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // `RA3-CRIT-05` defense-in-depth: registering an extension_id that already holds locked
        // balance in `state.extension_locked` MUST be rejected!
        let prelocked_id = Hash32([0xE9; 32]);
        state.set_extension_locked_mem(prelocked_id, Hash32::ZERO, Amount::from_bits(1_000), true);
        let hijack_entry = ExtensionRegistryEntry::new(
            prelocked_id,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            root0,
            owner,
            Amount::from_credits(1).unwrap(),
        );
        let hijack_dig = register_extension_digest(&chain, &hijack_entry, reg_fee);
        let hijack_sig = sign_self_contained(&mut owner_kp, hijack_dig.as_bytes());
        assert!(matches!(
            register_extension(
                &chain,
                hijack_entry,
                &owner_kp.public_key(),
                &hijack_sig,
                reg_fee,
                &state,
                &ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("locked")
        ));
        state.set_extension_locked_mem(prelocked_id, Hash32::ZERO, Amount::ZERO, true);

        // Clean voluntary pause + full `withdraw_extension_bond` on a second extension:
        let ext_id_2 = Hash32([0xEA; 32]);
        let bond2 = Amount::from_credits(7).unwrap();
        let entry2 = ExtensionRegistryEntry {
            paused: true,
            ..ExtensionRegistryEntry::new(
                ext_id_2,
                PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
                root0,
                owner,
                bond2,
            )
        };
        let reg2_dig = register_extension_digest(&chain, &entry2, reg_fee);
        let reg2_sig = sign_self_contained(&mut owner_kp, reg2_dig.as_bytes());
        let Outcome::Write(reg2_ch) = register_extension(
            &chain,
            entry2,
            &owner_kp.public_key(),
            &reg2_sig,
            reg_fee,
            &state,
            &ctx,
        ) else {
            panic!("paused extension registration must succeed");
        };
        unsettled_worker_fees_bits += reg2_ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum::<u128>();
        for r in reg2_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_conserved(&state, unsettled_worker_fees_bits);

        let wd_fee = crate::test_fee(&ctx);
        let wd_digest = chain_domain_hash(
            "XCR.EXTENSION.REGISTER.V1",
            &chain,
            &[
                b"WITHDRAW_BOND",
                ext_id_2.as_bytes(),
                owner.as_bytes(),
                &bond2.bits().to_le_bytes(),
                &wd_fee.bits().to_le_bytes(),
            ],
        );
        let wd_sig = sign_self_contained(&mut owner_kp, wd_digest.as_bytes());
        let Outcome::Write(wd_ch) = withdraw_extension_bond(
            &chain,
            ext_id_2,
            &owner_kp.public_key(),
            wd_fee,
            &wd_sig,
            &state,
            &ctx,
        ) else {
            panic!("withdraw_extension_bond must succeed");
        };
        unsettled_worker_fees_bits += wd_ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum::<u128>();
        for r in wd_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.extensions[&ext_id_2].bond, Amount::ZERO);
        assert_eq!(state.locked_contracts_total_bits, 0);
        assert_conserved(&state, unsettled_worker_fees_bits);
    }

    #[test]
    fn s1_10_hybrid_multisig_owner_can_register_deposit_and_withdraw_extension_bond() {
        use xcr_crypto::{Keypair, MultisigPolicy};

        let (chain, ctx, mut state, _, _, _) = test_env();
        let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xA1; 32]);
        let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xA2; 32]);
        let policy = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
        let msig_pk = policy.account_public_key();
        let msig_addr = msig_pk.to_address();
        let bal = Amount::from_credits(100).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: msig_addr,
                public_key: msig_pk,
                state: AccountState::new(bal, bal),
            },
            true,
        );

        let sign_msig = |m0: &mut Keypair, m1: &mut Keypair, digest: &Hash32| -> Vec<u8> {
            let s0 = policy.sign_share(m0, digest.as_bytes()).unwrap();
            let s1 = policy.sign_share(m1, digest.as_bytes()).unwrap();
            policy
                .combine(&[s0, s1], digest.as_bytes())
                .unwrap()
                .to_bytes()
        };

        // 1. HybridMultisig owner registers an extension rollup (initially active).
        let ext_id = Hash32([0xD1; 32]);
        let bond = Amount::from_credits(15).unwrap();
        let entry = ExtensionRegistryEntry::new(
            ext_id,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            Hash32([0x11; 32]),
            msig_addr,
            bond,
        );
        let msig_fee = crate::test_fee(&ctx);
        let reg_dig = register_extension_digest(&chain, &entry, msig_fee);
        let reg_sig = sign_msig(&mut m0, &mut m1, &reg_dig);
        let Outcome::Write(reg_ch) =
            register_extension(&chain, entry, &msig_pk, &reg_sig, msig_fee, &state, &ctx)
        else {
            panic!("HybridMultisig register_extension must succeed");
        };
        for r in reg_ch.records {
            state.apply_in_memory(r, true);
        }

        // 2. HybridMultisig account deposits into the extension turnstile (paying weight-scaled fee).
        let dep_amt = Amount::from_credits(5).unwrap();
        let dep_dig = chain_domain_hash(
            "XCR.EXTENSION.REGISTER.V1",
            &chain,
            &[
                b"DEPOSIT",
                ext_id.as_bytes(),
                msig_addr.as_bytes(),
                Hash32::ZERO.as_bytes(),
                &dep_amt.bits().to_le_bytes(),
                &msig_fee.bits().to_le_bytes(),
                &1u64.to_le_bytes(),
            ],
        );
        let dep_sig = sign_msig(&mut m0, &mut m1, &dep_dig);
        let Outcome::Write(dep_ch) = deposit_to_extension(
            &chain,
            ext_id,
            msig_addr,
            &msig_pk,
            Hash32::ZERO,
            dep_amt,
            msig_fee,
            1,
            &dep_sig,
            &state,
            &ctx,
        ) else {
            panic!("HybridMultisig deposit_to_extension must succeed");
        };
        for r in dep_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.extension_locked[&(ext_id, Hash32::ZERO)], dep_amt);

        // 3. After turnstile clears and extension is paused, HybridMultisig owner withdraws bond!
        let mut paused_entry = state.extensions[&ext_id];
        paused_entry.paused = true;
        state.apply_in_memory(
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::RecordExtensionEntry {
                entry: paused_entry,
            },
            true,
        );

        let wd_dig = chain_domain_hash(
            "XCR.EXTENSION.REGISTER.V1",
            &chain,
            &[
                b"WITHDRAW_BOND",
                ext_id.as_bytes(),
                msig_addr.as_bytes(),
                &bond.bits().to_le_bytes(),
                &msig_fee.bits().to_le_bytes(),
            ],
        );
        let wd_sig = sign_msig(&mut m0, &mut m1, &wd_dig);
        let bal_before_wd = state.accounts[&msig_addr].state.balance;
        let Outcome::Write(wd_ch) =
            withdraw_extension_bond(&chain, ext_id, &msig_pk, msig_fee, &wd_sig, &state, &ctx)
        else {
            panic!("HybridMultisig withdraw_extension_bond must succeed without permanent lock");
        };
        for r in wd_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.extensions[&ext_id].bond, Amount::ZERO);
        assert_eq!(
            state.accounts[&msig_addr].state.balance,
            bal_before_wd
                .checked_add(bond)
                .unwrap()
                .checked_sub(msig_fee)
                .unwrap()
        );
    }

    #[test]
    fn w1e_hi10_extension_deposit_and_withdraw_enforce_weight_scaled_fee_for_slh_dsa_256s() {
        use xcr_crypto::{Keypair, sign_agile_envelope};

        let (chain, ctx, mut state, _, _, _) = test_env();
        let flat_fee = ctx.min_fee;
        let slh_fee = Amount::from_bits(ctx.min_fee.bits().saturating_mul(64));

        let mut owner = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF1; 32]);
        let owner_addr = owner.address();
        let rich = Amount::from_credits(200).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: owner_addr,
                public_key: owner.public_key(),
                state: AccountState::new(rich, rich),
            },
            true,
        );

        let ext_id = Hash32([0xF2; 32]);
        let bond = Amount::from_credits(10).unwrap();
        let entry = ExtensionRegistryEntry::new(
            ext_id,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            Hash32([0x11; 32]),
            owner_addr,
            bond,
        );
        // 0. `RA2-MED-01`: ~30 KB SLH-DSA-256s `register_extension` paying flat `ctx.min_fee`
        //    MUST be rejected before accepting at the weight-scaled fee!
        let flat_reg_dig = register_extension_digest(&chain, &entry, flat_fee);
        let flat_reg_sig = sign_agile_envelope(&mut owner, flat_reg_dig.as_bytes()).unwrap();
        assert!(flat_reg_sig.len() > 25_000);
        assert!(matches!(
            register_extension(
                &chain,
                entry,
                &owner.public_key(),
                &flat_reg_sig,
                flat_fee,
                &state,
                &ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("weight-scaled")
        ));

        let reg_dig = register_extension_digest(&chain, &entry, slh_fee);
        let reg_sig = sign_agile_envelope(&mut owner, reg_dig.as_bytes()).unwrap();
        assert!(reg_sig.len() > 25_000);
        let Outcome::Write(reg_ch) = register_extension(
            &chain,
            entry,
            &owner.public_key(),
            &reg_sig,
            slh_fee,
            &state,
            &ctx,
        ) else {
            panic!("extension registration must succeed");
        };
        for r in reg_ch.records {
            state.apply_in_memory(r, true);
        }

        // 1. `deposit_to_extension`: flat `ctx.min_fee` rejected; weight-scaled fee accepted.
        let dep_amt = Amount::from_credits(5).unwrap();
        let mk_dep_dig = |fee: Amount, nonce: u64| {
            chain_domain_hash(
                "XCR.EXTENSION.REGISTER.V1",
                &chain,
                &[
                    b"DEPOSIT",
                    ext_id.as_bytes(),
                    owner_addr.as_bytes(),
                    Hash32::ZERO.as_bytes(),
                    &dep_amt.bits().to_le_bytes(),
                    &fee.bits().to_le_bytes(),
                    &nonce.to_le_bytes(),
                ],
            )
        };
        let flat_dep_sig =
            sign_agile_envelope(&mut owner, mk_dep_dig(flat_fee, 1).as_bytes()).unwrap();
        assert!(matches!(
            deposit_to_extension(
                &chain,
                ext_id,
                owner_addr,
                &owner.public_key(),
                Hash32::ZERO,
                dep_amt,
                flat_fee,
                1,
                &flat_dep_sig,
                &state,
                &ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("weight-scaled")
        ));

        let ok_dep_sig =
            sign_agile_envelope(&mut owner, mk_dep_dig(slh_fee, 2).as_bytes()).unwrap();
        let Outcome::Write(dep_ch) = deposit_to_extension(
            &chain,
            ext_id,
            owner_addr,
            &owner.public_key(),
            Hash32::ZERO,
            dep_amt,
            slh_fee,
            2,
            &ok_dep_sig,
            &state,
            &ctx,
        ) else {
            panic!("weight-scaled deposit_to_extension must succeed");
        };
        for r in dep_ch.records {
            state.apply_in_memory(r, true);
        }

        // Pause extension and clear locked funds to test `withdraw_extension_bond`.
        let mut paused = state.extensions[&ext_id];
        paused.paused = true;
        state.apply_in_memory(
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::ZERO,
            },
            true,
        );
        state.apply_in_memory(WalRecord::RecordExtensionEntry { entry: paused }, true);

        // 2. `withdraw_extension_bond`: flat `ctx.min_fee` rejected; weight-scaled fee accepted.
        let mk_wd_dig = |fee: Amount| {
            chain_domain_hash(
                "XCR.EXTENSION.REGISTER.V1",
                &chain,
                &[
                    b"WITHDRAW_BOND",
                    ext_id.as_bytes(),
                    owner_addr.as_bytes(),
                    &bond.bits().to_le_bytes(),
                    &fee.bits().to_le_bytes(),
                ],
            )
        };
        let flat_wd_sig = sign_agile_envelope(&mut owner, mk_wd_dig(flat_fee).as_bytes()).unwrap();
        assert!(matches!(
            withdraw_extension_bond(
                &chain,
                ext_id,
                &owner.public_key(),
                flat_fee,
                &flat_wd_sig,
                &state,
                &ctx,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("weight-scaled")
        ));

        let ok_wd_sig = sign_agile_envelope(&mut owner, mk_wd_dig(slh_fee).as_bytes()).unwrap();
        assert!(matches!(
            withdraw_extension_bond(
                &chain,
                ext_id,
                &owner.public_key(),
                slh_fee,
                &ok_wd_sig,
                &state,
                &ctx,
            ),
            Outcome::Write(_)
        ));
    }
}
