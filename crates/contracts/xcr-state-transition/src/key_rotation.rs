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

//! Changing an account's key without changing its address (RPC tags 213-215,
//! `docs/KEY_ROTATION_PLAN.md`, `docs/FORMAL_SPECIFICATION.md` §8.5).
//!
//! - `RotateAccountKey`: runs a key rotation certificate
//!   ([`xcr_contracts::key_rotation::check_key_rotation`]) in the seal of its epoch and stores
//!   the account's new key record. The seal reserves the account's Account (a key change spends
//!   from it), so no payment signed by the old key is voted on across the change, and from this
//!   seal on every check of "may this key act for this account" takes the new key only. The
//!   change charges the network's base fee from the Account and counts as a sign of life for the
//!   account's inheritance plan.
//! - `RegisterEscapeKey`: registers the account's hash-only escape key, once
//!   ([`xcr_contracts::key_rotation::check_escape_root_registration`]), optionally accepting
//!   only escape-signed key changes from then on.
//! - `ReplaceEscapeKey`: replaces the escape root, signed by the current escape key
//!   ([`xcr_contracts::key_rotation::check_escape_root_replacement`]); consumes one FORS budget
//!   slot under the old root.
//! - `GetKeyRecord`: read-only.
//!
//! Both operations are refused, with [`NOT_ACTIVE`], until a signalled upgrade switches key
//! rotation on (`xcr_consensus::KeyRotationRules::enabled`). Refused too, for now: accounts
//! whose key is a multisig policy (`docs/KEY_ROTATION_PLAN.md` §4, problem 12), and accounts
//! whose Account is archived (revive it first).

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
#[cfg(any(test, feature = "release-suite"))]
use xcr_contracts::key_rotation::sign_escape_root_register;
use xcr_contracts::key_rotation::{
    KeyRecord, MAX_MULTISIG_FORS_ESCAPE_USES, MultisigEscapePolicy, MultisigEscapeShare,
    RotationLimits, authorised_spend_key, check_escape_root_registration_with_pop,
    check_escape_root_replacement_with_pop, check_key_rotation,
    check_multisig_escape_registration_with_pop_envelope, escape_root_pop_digest,
    escape_root_register_digest_for, escape_sig_use_nullifier, multisig_fors_use_nullifier,
    next_escape_sig_nullifier,
};
use xcr_contracts::wire::MAX_MULTISIG_AGILE_SIG_BYTES;
#[cfg(any(test, feature = "release-suite"))]
use xcr_crypto::ForsFewTimeKeypair;
use xcr_crypto::{
    ForsFewTimePublicKey, KeyRotationCert, PublicKey, RotationAuth, Signature, SignatureScheme,
    chain_domain_hash, fors_escape_rotation_nullifier,
};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_key_rotation::{
    EscapeKeyRegistrationWire, EscapeKeyReplacementWire, KeyRotationWire,
};

use crate::inheritance::touch_owner_liveness;
use crate::{Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, unchanged};

/// Wire prefix inside [`EscapeKeyRegistrationWire::sig`] carrying both the account signature and
/// the mandatory FORS proof-of-possession signature (`08 HIGH-07`):
/// `XCRPOP01 (8 B) || u32_le(account_sig_len) || account_sig || u32_le(pop_sig_len) || pop_sig`.
pub const ESCAPE_REG_POP_MAGIC: [u8; 8] = *b"XCRPOP01";

/// Encodes `(account_sig, escape_pop_sig)` into the canonical `XCRPOP01` envelope carried in
/// [`EscapeKeyRegistrationWire::sig`] (`08 HIGH-07`).
pub fn encode_escape_reg_sig_with_pop(
    account_sig: &[u8],
    escape_pop_sig: &[u8],
) -> Option<Vec<u8>> {
    if account_sig.is_empty() || escape_pop_sig.is_empty() {
        return None;
    }
    let total = 8usize
        .checked_add(4)?
        .checked_add(account_sig.len())?
        .checked_add(4)?
        .checked_add(escape_pop_sig.len())?;
    if total > MAX_MULTISIG_AGILE_SIG_BYTES {
        return None;
    }
    let account_len = u32::try_from(account_sig.len()).ok()?;
    let pop_len = u32::try_from(escape_pop_sig.len()).ok()?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&ESCAPE_REG_POP_MAGIC);
    out.extend_from_slice(&account_len.to_le_bytes());
    out.extend_from_slice(account_sig);
    out.extend_from_slice(&pop_len.to_le_bytes());
    out.extend_from_slice(escape_pop_sig);
    Some(out)
}

/// Decodes a canonical `XCRPOP01` `(account_sig, escape_pop_sig)` envelope (`08 HIGH-07`).
/// Never panics on untrusted input and rejects trailing bytes.
pub fn decode_escape_reg_sig_with_pop(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if raw.len() < 16 || raw.get(..8)? != ESCAPE_REG_POP_MAGIC.as_slice() {
        return None;
    }
    let account_len = u32::from_le_bytes(raw.get(8..12)?.try_into().ok()?) as usize;
    let account_end = 12usize.checked_add(account_len)?;
    let account_sig = raw.get(12..account_end)?;
    let pop_len_end = account_end.checked_add(4)?;
    let pop_len = u32::from_le_bytes(raw.get(account_end..pop_len_end)?.try_into().ok()?) as usize;
    let pop_end = pop_len_end.checked_add(pop_len)?;
    if pop_end != raw.len() || account_sig.is_empty() || pop_len == 0 {
        return None;
    }
    let escape_pop_sig = raw.get(pop_len_end..pop_end)?;
    Some((account_sig, escape_pop_sig))
}

/// Builds a fully signed [`EscapeKeyRegistrationWire`] embedding the mandatory FORS
/// proof-of-possession inside `sig` via [`encode_escape_reg_sig_with_pop`] (`08 HIGH-07`).
///
/// Uses the volatile in-memory FORS counter, so it is restricted to tests and the release suite
/// (`K-02`); production wallets MUST use `xcr-sdk`'s durable-reservation escape signing.
#[cfg(any(test, feature = "release-suite"))]
pub fn sign_escape_root_register_with_pop(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    escape: &mut ForsFewTimeKeypair,
    fee: Amount,
    escape_signed_only: bool,
) -> Result<EscapeKeyRegistrationWire, &'static str> {
    let escape_pk = escape.public_key();
    let (account, pubkey, tx_id, account_sig) =
        sign_escape_root_register(chain, master_seed, &escape_pk, fee, escape_signed_only);
    let pop_digest = escape_root_pop_digest(chain, &account, &escape_pk.root);
    let pop_sig = escape
        .sign(pop_digest.as_bytes())
        .map_err(|_| "FORS escape signature budget exhausted")?;
    let pop_bytes = match escape.hash_suite() {
        xcr_crypto::ForsHashSuite::Sha256V1 => pop_sig.to_bytes(),
        xcr_crypto::ForsHashSuite::Shake256V2 => {
            pop_sig.to_versioned_bytes(xcr_crypto::ForsHashSuite::Shake256V2)
        }
    };
    let sig = encode_escape_reg_sig_with_pop(&account_sig, &pop_bytes)
        .ok_or("escape registration PoP envelope too large")?;
    Ok(EscapeKeyRegistrationWire {
        tx_id,
        account,
        pubkey,
        escape_root: escape_pk.root,
        fee,
        escape_signed_only,
        sig,
    })
}

/// Verifies a FORS proof-of-possession signature over [`escape_root_pop_digest`] for `escape_root`
/// (supporting both V1 SHA-256 and V2 SHAKE256 FORS suites, `08 HIGH-07`).
#[must_use]
pub fn verify_escape_root_pop(
    chain: &ChainDomain,
    account: &Address,
    escape_root: &Hash32,
    pop_sig_bytes: &[u8],
) -> bool {
    xcr_contracts::key_rotation::verify_escape_root_pop(chain, account, escape_root, pop_sig_bytes)
}

/// Global `O(log N)` claim marker recorded in `state.spent_nullifiers` when any account registers
/// or replaces a PoP-verified escape root / multisig escape policy commitment, avoiding `O(N)`
/// full-table `state.key_records` scans (`A3-HIGH-09`).
#[inline]
pub fn escape_root_global_claim_marker(chain: &ChainDomain, escape_root: &Hash32) -> Hash32 {
    chain_domain_hash(
        "XCR.ACCOUNT.KEY_ROTATION.V2",
        chain,
        &[b"ESCAPE_ROOT_CLAIMED", escape_root.as_bytes()],
    )
}

/// Returns `true` in `O(log N)` time when `escape_root` is already bound to another account that
/// proved cryptographic FORS proof-of-possession or registered a multisig escape policy (`08 HIGH-07`,
/// `A3-HIGH-09`).
fn is_escape_root_claimed_with_pop(
    chain: &ChainDomain,
    state: &LedgerState,
    self_account: &Address,
    escape_root: &Hash32,
) -> bool {
    if state
        .key_records
        .get(self_account)
        .and_then(|r| r.escape_root)
        == Some(*escape_root)
    {
        return false;
    }
    state
        .spent_nullifiers
        .contains(&escape_root_global_claim_marker(chain, escape_root))
}

/// What a node answers to a key change or escape key registration before key rotation is
/// switched on.
pub const NOT_ACTIVE: &str = "key rotation is built but not active on this network: it \
    switches on only through a signalled upgrade (docs/UPGRADES.md section 3); until then \
    move funds to a new wallet to retire an exposed key (docs/GETTING_STARTED.md section 6)";

/// The post-quantum-safe schemes an account may rotate to: default hybrid ML-DSA-65,
/// hash-based FIPS 205 SLH-DSA-SHAKE-128s/f or NIST Level-5 SLH-DSA-SHAKE-256s (post-lattice
/// fallback), or NIST Category-5 Hybrid ML-DSA-87.
const ALLOWED_NEW_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::HybridSchnorr25519MlDsa65,
    SignatureScheme::SlhDsa,
    SignatureScheme::SlhDsa256s,
    SignatureScheme::HybridMlDsa87,
];

/// Post-quantum-safe destination schemes for a `HybridMultisig` account rotating via its
/// [`MultisigEscapePolicy`] (`[C-05]`): any post-quantum single-signer fallback (`SLH-DSA-256s`,
/// `SLH-DSA-128s/f`, `HybridMlDsa87`, `HybridSchnorr25519MlDsa65`) or a fresh `HybridMultisig`.
const ALLOWED_MULTISIG_ESCAPE_NEW_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::HybridSchnorr25519MlDsa65,
    SignatureScheme::SlhDsa,
    SignatureScheme::SlhDsa256s,
    SignatureScheme::HybridMlDsa87,
    SignatureScheme::HybridMultisig,
];

/// A key rotation request run in the seal of `epoch`, or `None` for any other request.
pub fn execute_at_epoch(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Option<Outcome> {
    Some(match req {
        NodeRpcRequest::RotateAccountKey(w) => rotate(chain, w, state, ctx, epoch),
        NodeRpcRequest::RegisterEscapeKey(r) => register_escape_key(chain, r, state, ctx, epoch),
        NodeRpcRequest::ReplaceEscapeKey(r) => replace_escape_key(chain, r, state, ctx, epoch),
        NodeRpcRequest::GetKeyRecord { account } => {
            Outcome::Answer(NodeRpcResponse::KeyRecordInfo {
                account: *account,
                record: state.key_records.get(account).copied(),
            })
        }
        _ => return None,
    })
}

/// Computes the canonical weight-scaled fee floor (`ceil(encoded_len / 512).max(1) * ctx.min_fee`)
/// enforced across all key-rotation and escape-key entrypoints (`S1-11`).
#[inline]
fn key_rotation_weight_fee(encoded_len: usize, ctx: &Ctx) -> Amount {
    let weight_units = (encoded_len.max(1) as u64).div_ceil(512).max(1);
    Amount::from_bits(ctx.min_fee.bits().saturating_mul(u128::from(weight_units)))
}

/// The id of a key change: the digest both its keys signed.
pub fn rotation_id(chain: &ChainDomain, w: &KeyRotationWire) -> Hash32 {
    KeyRotationCert::signing_digest(
        chain,
        &w.account,
        w.generation,
        &w.previous_pubkey,
        &w.new_pubkey,
        w.effective_epoch,
    )
}

/// `RotateAccountKey`: one `SetKeyRecord` record, and the plan's heartbeat if it has one.
pub fn rotate(
    chain: &ChainDomain,
    w: &KeyRotationWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let id = rotation_id(chain, w);
    if !ctx.key_rotation.enabled {
        return reject(state, id, NOT_ACTIVE);
    }
    let Some(cert) = w.to_cert() else {
        return reject(state, id, "malformed key change certificate");
    };
    let account = cert.account;
    let Some(stored) = state.accounts.get(&account) else {
        return reject(
            state,
            id,
            "the account has no Pocket here: revive an archived Pocket before changing its key",
        );
    };
    if stored.public_key.scheme == SignatureScheme::HybridMultisig {
        return reject(
            state,
            id,
            "a multisig account can't change its key yet: change the policy by moving to a new \
             multisig account",
        );
    }
    if ctx.hybrid_accounts_only && !cert.new_pubkey.scheme.is_pq_safe() {
        return reject(
            state,
            id,
            "the new key's signature scheme must be post-quantum safe on this network",
        );
    }
    let limits = RotationLimits {
        max_future_epochs: ctx.key_rotation.max_future_epochs,
        max_age_epochs: ctx.key_rotation.max_age_epochs,
        allowed_new_schemes: ALLOWED_NEW_SCHEMES,
        escape_signed_only: ctx.key_rotation.escape_signed_only,
    };
    let record = match check_key_rotation(
        chain,
        &account,
        state.key_records.get(&account),
        &cert,
        epoch,
        &limits,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, id, &e.to_string()),
    };
    // `RA1-H1`: Never allow two distinct accounts to share the same `active_pubkey` or rotate onto
    // another registered/archived account's genesis key.
    if state.is_active_pubkey_claimed_by_other(&record.active_pubkey, &account) {
        return reject(
            state,
            id,
            "new active public key is already claimed by another account",
        );
    }
    let escape_nullifier = if matches!(cert.auth, RotationAuth::PostLatticeEscape { .. }) {
        let Some(root) = record.escape_root else {
            return reject(state, id, "this account has no escape key registered");
        };
        match next_escape_sig_nullifier(&root, |n| state.spent_nullifiers.contains(n)) {
            Ok(n) => Some(n),
            Err(e) => return reject(state, id, &e.to_string()),
        }
    } else {
        None
    };
    // `S1-11`: Charge weight-scaled fee covering large PQ/FORS rotation certificates.
    let encoded_len = 1usize
        .saturating_add(32 + 4 + 33 + 33 + 8 + 1 + 4 + 4)
        .saturating_add(w.outgoing_sig.as_ref().map_or(0, Vec::len))
        .saturating_add(w.escape.as_ref().map_or(0, |(_, s)| 32 + 4 + s.len()))
        .saturating_add(w.new_key_pop_sig.len());
    let fee = key_rotation_weight_fee(encoded_len, ctx);
    let new_bal = match debit_balance_checked(state, &account, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = vec![WalRecord::SetKeyRecord {
        tx_id: Some(id),
        address: account,
        record,
        fee_burned: fs.burned,
        account_updates: vec![(account, new_bal)],
    }];
    // `RP4-HIGH-02`: Atomically cache the new hybrid key bundle already proven in
    // `cert.new_key_pop_sig` so post-rotation `locked_payment_superseded` immediately supersedes
    // any pre-rotation compact `FastTransfer` lock instead of hitting a `KeyBundleRequired`
    // Catch-22 deadlock.
    if let Some(bundle) = cert.new_key_pop_sig.hybrid_key_bundle() {
        records.push(WalRecord::PublishKeyBundle {
            address: account,
            bundle: bundle.clone(),
        });
    }
    if let Some(nullifier) = escape_nullifier {
        records.push(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![nullifier],
        });
    }
    // The owner acting is a sign of life for their inheritance plan (`docs/KEY_ROTATION_PLAN.md`
    // §3).
    records.extend(touch_owner_liveness(state, &account, epoch));
    Change::receipt(
        records,
        Some(fs),
        id,
        fee,
        format!(
            "account key changed (change {}): from this seal only the new key can act for {}",
            record.generation,
            account.short_hex()
        ),
    )
}

/// `RegisterEscapeKey`: one `SetKeyRecord` record plus the mandatory FORS proof-of-possession
/// marker (`08 HIGH-07`). Expects `r.sig` to carry the canonical `XCRPOP01` envelope produced by
/// [`encode_escape_reg_sig_with_pop`] (or the test-only `sign_escape_root_register_with_pop`).
pub fn register_escape_key(
    chain: &ChainDomain,
    r: &EscapeKeyRegistrationWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if !ctx.key_rotation.enabled {
        return reject(state, r.tx_id, NOT_ACTIVE);
    }
    let Some((account_sig, escape_pop_sig)) = decode_escape_reg_sig_with_pop(&r.sig) else {
        return reject(
            state,
            r.tx_id,
            "escape key registration requires FORS proof-of-possession (XCRPOP01)",
        );
    };
    register_escape_key_inner(chain, r, account_sig, escape_pop_sig, state, ctx, epoch)
}

/// [`register_escape_key`] accepting detached `(r.sig, escape_pop_sig)` slices (`08 HIGH-07`).
pub fn register_escape_key_with_pop(
    chain: &ChainDomain,
    r: &EscapeKeyRegistrationWire,
    escape_pop_sig: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if !ctx.key_rotation.enabled {
        return reject(state, r.tx_id, NOT_ACTIVE);
    }
    register_escape_key_inner(chain, r, &r.sig, escape_pop_sig, state, ctx, epoch)
}

fn register_escape_key_inner(
    chain: &ChainDomain,
    r: &EscapeKeyRegistrationWire,
    account_sig: &[u8],
    escape_pop_sig: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if state.spent_nullifiers.contains(&r.tx_id) {
        return unchanged(
            state,
            r.tx_id,
            Amount::ZERO,
            "escape key already registered",
        );
    }
    let Some(stored) = state.accounts.get(&r.account) else {
        return reject(state, r.tx_id, "account not found");
    };
    if stored.public_key.scheme == SignatureScheme::HybridMultisig {
        return reject(
            state,
            r.tx_id,
            "a multisig account can't register an escape key yet",
        );
    }
    // `S1-11`: Enforce weight-scaled minimum fee covering account sig + FORS PoP envelope.
    let encoded_len = 1usize
        .saturating_add(32 + 32 + 33 + 32 + 16 + 1 + 16)
        .saturating_add(account_sig.len())
        .saturating_add(escape_pop_sig.len());
    if r.fee < key_rotation_weight_fee(encoded_len, ctx) {
        return reject(state, r.tx_id, "fee below weight-scaled minimum");
    }
    let expected = xcr_contracts::key_rotation::escape_root_register_digest_for(
        chain,
        &r.account,
        &r.pubkey,
        &r.escape_root,
        r.fee,
        r.escape_signed_only,
    );
    if expected != r.tx_id {
        return reject(state, r.tx_id, "escape key registration id mismatch");
    }
    if r.escape_root == Hash32::ZERO {
        return reject(state, r.tx_id, "invalid all-zero escape key root");
    }
    let new_bal = match debit_balance_checked(state, &r.account, r.fee) {
        Ok(b) => b,
        Err(err) => return reject(state, r.tx_id, err),
    };
    // Verify BOTH account signature AND FORS proof-of-possession BEFORE scanning `state.key_records`
    // (`08 HIGH-07`: prevents mempool front-running DoS against global escape-root uniqueness).
    let record = match check_escape_root_registration_with_pop(
        chain,
        &r.account,
        state.key_records.get(&r.account),
        &r.pubkey,
        &r.escape_root,
        r.fee,
        r.escape_signed_only,
        account_sig,
        escape_pop_sig,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    };
    if is_escape_root_claimed_with_pop(chain, state, &r.account, &r.escape_root) {
        return reject(
            state,
            r.tx_id,
            "escape key root is already registered to another account",
        );
    }
    let pop_marker = escape_root_pop_digest(chain, &r.account, &r.escape_root);
    let global_claim = escape_root_global_claim_marker(chain, &r.escape_root);
    let fs = charge_split(ctx.legacy_supply_floor_bps, r.fee);
    let mut records = vec![
        WalRecord::SetKeyRecord {
            tx_id: Some(r.tx_id),
            address: r.account,
            record,
            fee_burned: fs.burned,
            account_updates: vec![(r.account, new_bal)],
        },
        WalRecord::RecordSpentNullifiers {
            nullifiers: vec![pop_marker, global_claim],
        },
    ];
    records.extend(touch_owner_liveness(state, &r.account, epoch));
    Change::receipt(
        records,
        Some(fs),
        r.tx_id,
        r.fee,
        if r.escape_signed_only {
            "escape key registered; this account now accepts only key changes it signs"
        } else {
            "escape key registered"
        },
    )
}

/// `ReplaceEscapeKey`: one `SetKeyRecord` plus a FORS-use nullifier under the old root and a
/// mandatory FORS proof-of-possession marker over `r.new_escape_root` (`Audit 2A #7`).
///
/// Requires `r.escape_sig` to carry an `XCRPOP01`-framed `(old_escape_sig, new_escape_pop)`
/// envelope ([`encode_escape_reg_sig_with_pop`]). Unverified raw-wire replacements without a FORS
/// PoP over `r.new_escape_root` are unconditionally rejected fail-closed.
pub fn replace_escape_key(
    chain: &ChainDomain,
    r: &EscapeKeyReplacementWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if !ctx.key_rotation.enabled {
        return reject(state, r.tx_id, NOT_ACTIVE);
    }
    let Some((old_escape_sig, new_escape_pop)) = decode_escape_reg_sig_with_pop(&r.escape_sig)
    else {
        return reject(
            state,
            r.tx_id,
            "escape key replacement requires XCRPOP01 FORS proof-of-possession over new_escape_root",
        );
    };
    replace_escape_key_inner(chain, r, old_escape_sig, new_escape_pop, state, ctx, epoch)
}

/// [`replace_escape_key`] enforcing mandatory FORS proof-of-possession over `r.new_escape_root`
/// (`08 HIGH-07`, `Audit 2A #7`).
pub fn replace_escape_key_with_pop(
    chain: &ChainDomain,
    r: &EscapeKeyReplacementWire,
    new_escape_pop_sig: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if !ctx.key_rotation.enabled {
        return reject(state, r.tx_id, NOT_ACTIVE);
    }
    replace_escape_key_inner(
        chain,
        r,
        &r.escape_sig,
        new_escape_pop_sig,
        state,
        ctx,
        epoch,
    )
}

fn replace_escape_key_inner(
    chain: &ChainDomain,
    r: &EscapeKeyReplacementWire,
    old_escape_sig: &[u8],
    new_escape_pop_sig: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if state.spent_nullifiers.contains(&r.tx_id) {
        return unchanged(state, r.tx_id, Amount::ZERO, "escape key already replaced");
    }
    if !state.accounts.contains_key(&r.account) {
        return reject(state, r.tx_id, "account not found");
    }
    // `S1-11`: Enforce weight-scaled minimum fee covering old FORS sig + new FORS PoP envelope.
    let encoded_len = 1usize
        .saturating_add(32 + 32 + 32 + 32 + 16 + 1 + 16)
        .saturating_add(old_escape_sig.len())
        .saturating_add(new_escape_pop_sig.len());
    if r.fee < key_rotation_weight_fee(encoded_len, ctx) {
        return reject(state, r.tx_id, "fee below weight-scaled minimum");
    }
    let expected = xcr_contracts::key_rotation::escape_root_replace_digest(
        chain,
        &r.account,
        &r.old_escape_root,
        &r.new_escape_root,
        r.fee,
        r.escape_sig_slot,
    );
    if expected != r.tx_id {
        return reject(state, r.tx_id, "escape key replacement id mismatch");
    }
    let Some(current) = state.key_records.get(&r.account) else {
        return reject(state, r.tx_id, "this account has no escape key to replace");
    };
    if current.escape_root != Some(r.old_escape_root) {
        return reject(
            state,
            r.tx_id,
            "old escape key root does not match the record",
        );
    }
    if r.new_escape_root == Hash32::ZERO || r.new_escape_root == r.old_escape_root {
        return reject(state, r.tx_id, "invalid escape key root");
    }
    let nullifier = escape_sig_use_nullifier(&r.old_escape_root, r.escape_sig_slot);
    if state.spent_nullifiers.contains(&nullifier) {
        return reject(
            state,
            r.tx_id,
            "that escape signature budget slot is already used",
        );
    }
    // Prefer the next free slot so replacements cannot skip ahead and strand earlier budget.
    match next_escape_sig_nullifier(&r.old_escape_root, |n| state.spent_nullifiers.contains(n)) {
        Ok(next) if next == nullifier => {}
        Ok(_) => {
            return reject(
                state,
                r.tx_id,
                "escape signature budget slot is not the next unused slot",
            );
        }
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    }
    let new_bal = match debit_balance_checked(state, &r.account, r.fee) {
        Ok(b) => b,
        Err(err) => return reject(state, r.tx_id, err),
    };
    // Verify old-root signature AND mandatory FORS PoP over `r.new_escape_root` BEFORE scanning
    // `state.key_records` (`Audit 2A #7`).
    let old_pk = ForsFewTimePublicKey {
        root: r.old_escape_root,
    };
    let record = match check_escape_root_replacement_with_pop(
        chain,
        &r.account,
        current,
        &old_pk,
        &r.new_escape_root,
        r.fee,
        r.escape_sig_slot,
        old_escape_sig,
        new_escape_pop_sig,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    };
    if is_escape_root_claimed_with_pop(chain, state, &r.account, &r.new_escape_root) {
        return reject(
            state,
            r.tx_id,
            "escape key root is already registered to another account",
        );
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, r.fee);
    let nullifiers = vec![
        nullifier,
        escape_root_pop_digest(chain, &r.account, &r.new_escape_root),
        escape_root_global_claim_marker(chain, &r.new_escape_root),
    ];
    let mut records = vec![
        WalRecord::SetKeyRecord {
            tx_id: Some(r.tx_id),
            address: r.account,
            record,
            fee_burned: fs.burned,
            account_updates: vec![(r.account, new_bal)],
        },
        WalRecord::RecordSpentNullifiers { nullifiers },
    ];
    records.extend(touch_owner_liveness(state, &r.account, epoch));
    Change::receipt(
        records,
        Some(fs),
        r.tx_id,
        r.fee,
        "escape key replaced (escape-signed)",
    )
}

/// Registers a [`MultisigEscapePolicy`] commitment for a `HybridMultisig` account (`[C-05]`).
#[allow(clippy::too_many_arguments)]
pub fn register_multisig_escape_policy(
    chain: &ChainDomain,
    account: &Address,
    presented_pubkey: &PublicKey,
    policy: &MultisigEscapePolicy,
    fee: Amount,
    multisig_sig_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let commitment = policy.commitment();
    let tx_id = escape_root_register_digest_for(
        chain,
        account,
        presented_pubkey,
        &commitment,
        fee,
        policy.escape_signed_only,
    );
    if !ctx.key_rotation.enabled {
        return reject(state, tx_id, NOT_ACTIVE);
    }
    if state.spent_nullifiers.contains(&tx_id) {
        return unchanged(
            state,
            tx_id,
            Amount::ZERO,
            "multisig escape policy already registered",
        );
    }
    if !state.accounts.contains_key(account) {
        return reject(state, tx_id, "account not found");
    }
    // `S1-11`: Enforce weight-scaled minimum fee covering policy + multisig sig + FORS PoPs.
    let encoded_len = 1usize
        .saturating_add(32 + 33 + 4 + 16 + 4)
        .saturating_add(policy.encode().len())
        .saturating_add(multisig_sig_bytes.len());
    if fee < key_rotation_weight_fee(encoded_len, ctx) {
        return reject(state, tx_id, "fee below weight-scaled minimum");
    }
    let new_bal = match debit_balance_checked(state, account, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, tx_id, err),
    };
    // `S1-01`: Require valid `XCRPOP01` FORS Proof-of-Possession for EVERY FORS member in `policy`
    // BEFORE claiming any `escape_root_global_claim_marker` in `spent_nullifiers`! Pure SLH-DSA
    // policies (zero FORS members) accept either plain `multisig_sig_bytes` or an empty `XCRPOP01`.
    let record = match check_multisig_escape_registration_with_pop_envelope(
        chain,
        account,
        state.key_records.get(account),
        presented_pubkey,
        policy,
        fee,
        multisig_sig_bytes,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, tx_id, &e.to_string()),
    };
    if is_escape_root_claimed_with_pop(chain, state, account, &commitment) {
        return reject(
            state,
            tx_id,
            "multisig escape policy commitment is already registered to another account",
        );
    }
    // `RA3-MED-02`: Claim EVERY individual FORS member root in the unified
    // `escape_root_global_claim_marker` namespace so the same FORS root CANNOT be registered in
    // BOTH a single-sig account (8 uses) AND a multisig policy (4 uses) — killing 8+4=12 reuse!
    let mut claim_nullifiers = vec![escape_root_global_claim_marker(chain, &commitment)];
    for kind in &policy.escape_keys {
        if kind.fors_suite().is_some() {
            let member_root = kind.root();
            let member_marker = escape_root_global_claim_marker(chain, &member_root);
            if state.spent_nullifiers.contains(&member_marker)
                || is_escape_root_claimed_with_pop(chain, state, account, &member_root)
            {
                return reject(
                    state,
                    tx_id,
                    "multisig FORS escape member root is already claimed by an account or policy",
                );
            }
            claim_nullifiers.push(member_marker);
            claim_nullifiers.push(escape_root_pop_digest(chain, account, &member_root));
        }
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = vec![
        WalRecord::SetKeyRecord {
            tx_id: Some(tx_id),
            address: *account,
            record,
            fee_burned: fs.burned,
            account_updates: vec![(*account, new_bal)],
        },
        WalRecord::RecordSpentNullifiers {
            nullifiers: claim_nullifiers,
        },
    ];
    records.extend(touch_owner_liveness(state, account, epoch));
    Change::receipt(
        records,
        Some(fs),
        tx_id,
        fee,
        "multisig escape policy registered",
    )
}

/// Rotates a `HybridMultisig` account authorized by its registered [`MultisigEscapePolicy`]
/// (`[C-05]`, `A3-HIGH-09`):
/// - Enforces generation monotonicity, active key authorization, PQ replacement scheme, epoch
///   validity window, and mandatory proof-of-possession (`new_key_pop_sig`) on the replacement key.
/// - Replaces leaf-index collision nullifiers (`fors_signature_leaf_nullifiers`, which hit a
///   52.9% birthday-paradox self-DoS over 4 uses!) with collision-free
///   [`fors_escape_rotation_nullifier`] + monotonic per-member `use_count <= 4` budget slots
///   (`O(log N)` lookup in `state.spent_nullifiers`), allowing all 4 consecutive escape rotations
///   cleanly while rejecting replays and `use_count > 4`.
#[allow(clippy::too_many_arguments)]
pub fn rotate_multisig_with_escape(
    chain: &ChainDomain,
    account: &Address,
    previous_pubkey: &PublicKey,
    new_pubkey: &PublicKey,
    generation: u32,
    effective_epoch: EpochId,
    policy: &MultisigEscapePolicy,
    escape_shares: &[MultisigEscapeShare],
    new_key_pop_sig: &Signature,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let id = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        previous_pubkey,
        new_pubkey,
        effective_epoch,
    );
    if !ctx.key_rotation.enabled {
        return reject(state, id, NOT_ACTIVE);
    }
    if state.spent_nullifiers.contains(&id) {
        return reject(state, id, "multisig escape rotation already recorded");
    }
    if !state.accounts.contains_key(account) {
        return reject(
            state,
            id,
            "the account has no Pocket here: revive an archived Pocket before changing its key",
        );
    }
    if ctx.hybrid_accounts_only && !new_pubkey.scheme.is_pq_safe() {
        return reject(
            state,
            id,
            "the new key's signature scheme must be post-quantum safe on this network",
        );
    }
    if policy.account != *account {
        return reject(state, id, "multisig escape policy account mismatch");
    }
    let current_key_record = state.key_records.get(account);
    let stored_generation = current_key_record.map_or(0, |r| r.generation);
    let Some(expected_gen) = stored_generation.checked_add(1) else {
        return reject(state, id, "key rotation generation exhausted");
    };
    if generation != expected_gen {
        return reject(state, id, "key rotation generation mismatch");
    }
    if !authorised_spend_key(account, current_key_record, previous_pubkey) {
        return reject(state, id, "previous_pubkey is not the active spend key");
    }
    if *new_pubkey == *previous_pubkey {
        return reject(state, id, "replacement key must differ from active key");
    }
    if !ALLOWED_MULTISIG_ESCAPE_NEW_SCHEMES.contains(&new_pubkey.scheme)
        || !new_pubkey.scheme.is_pq_safe()
    {
        return reject(
            state,
            id,
            "replacement key signature scheme not allowed for multisig escape rotation",
        );
    }
    let effective = effective_epoch.0;
    if effective > epoch.0.saturating_add(ctx.key_rotation.max_future_epochs) {
        return reject(
            state,
            id,
            "key rotation effective_epoch is too far in the future",
        );
    }
    if epoch.0 > effective.saturating_add(ctx.key_rotation.max_age_epochs) {
        return reject(state, id, "key rotation certificate expired");
    }
    // Verify mandatory Proof-of-Possession on the replacement key (`A3-HIGH-09`).
    if !new_pubkey.verify(id.as_bytes(), new_key_pop_sig) {
        return reject(
            state,
            id,
            "missing or invalid proof of possession on replacement key",
        );
    }
    let Some(stored_root) = current_key_record.and_then(|r| r.escape_root) else {
        return reject(
            state,
            id,
            "account has no registered multisig escape policy",
        );
    };
    let Some(validated) = MultisigEscapePolicy::decode(&policy.encode()) else {
        return reject(state, id, "malformed multisig escape policy");
    };
    if validated.commitment() != stored_root {
        return reject(state, id, "multisig escape policy commitment mismatch");
    }
    if !validated.verify_escape_shares(&id, escape_shares) {
        return reject(state, id, "invalid multisig escape share signatures");
    }
    // `RA1-H1`: Never allow two distinct accounts to share the same `active_pubkey` or rotate onto
    // another registered/archived account's genesis key.
    if state.is_active_pubkey_claimed_by_other(new_pubkey, account) {
        return reject(
            state,
            id,
            "new active public key is already claimed by another account",
        );
    }

    // Allocate monotonic per-member FORS use slots (`1..=MAX_MULTISIG_FORS_ESCAPE_USES = 4`)
    // and derive collision-free `fors_escape_rotation_nullifier` (`A3-HIGH-09`).
    let mut fors_nullifiers: Vec<Hash32> = Vec::new();
    for share in escape_shares {
        let Some(&kind) = validated.escape_keys.get(usize::from(share.index())) else {
            return reject(state, id, "escape share index out of policy bounds");
        };
        if kind.fors_suite().is_some() {
            let root = kind.root();
            let mut allocated = None;
            for slot in 0..MAX_MULTISIG_FORS_ESCAPE_USES {
                let slot_nf = multisig_fors_use_nullifier(&root, slot);
                if !state.spent_nullifiers.contains(&slot_nf) {
                    allocated = Some((slot, slot_nf));
                    break;
                }
            }
            let Some((slot, slot_nf)) = allocated else {
                return reject(
                    state,
                    id,
                    "multisig FORS escape signature budget exhausted (use_count > 4)",
                );
            };
            let use_count = slot + 1;
            let rot_nf = fors_escape_rotation_nullifier(&root, &id, u32::from(use_count));
            if state.spent_nullifiers.contains(&rot_nf) {
                return reject(state, id, "FORS escape rotation nullifier already spent");
            }
            fors_nullifiers.push(slot_nf);
            fors_nullifiers.push(rot_nf);
        }
    }

    let record = KeyRecord {
        generation: expected_gen,
        active_pubkey: *new_pubkey,
        escape_root: Some(stored_root),
        escape_signed_only: current_key_record.is_some_and(|r| r.escape_signed_only),
    };
    // `RA3-MED-02`: Charge weight-scaled fee covering up to 16 large `SLH-DSA-256s` escape shares
    // + policy + replacement PoP (`ceil(encoded_len / 512).max(1) * ctx.min_fee`) instead of flat
    // `ctx.min_fee`.
    let shares_encoded_len: usize = escape_shares
        .iter()
        .map(|s| match s {
            MultisigEscapeShare::Fors { escape_sig, .. } => {
                1usize + 1 + 32 + 4 + escape_sig.to_bytes().len()
            }
            MultisigEscapeShare::SlhDsa { signature, .. } => {
                1usize + 1 + 4 + signature.to_bytes().len()
            }
        })
        .sum();
    let encoded_len = 1usize
        .saturating_add(32 + 33 + 33 + 4 + 8 + 4 + 4 + 4)
        .saturating_add(validated.encode().len())
        .saturating_add(shares_encoded_len)
        .saturating_add(new_key_pop_sig.to_bytes().len());
    let weight_units = (encoded_len.max(1) as u64).div_ceil(512).max(1);
    let fee = Amount::from_bits(ctx.min_fee.bits().saturating_mul(u128::from(weight_units)));
    let new_bal = match debit_balance_checked(state, account, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = vec![WalRecord::SetKeyRecord {
        tx_id: Some(id),
        address: *account,
        record,
        fee_burned: fs.burned,
        account_updates: vec![(*account, new_bal)],
    }];
    // `RP4-HIGH-02`: Atomically cache the new hybrid key bundle already proven in
    // `new_key_pop_sig` so post-rotation `locked_payment_superseded` immediately supersedes
    // pre-rotation compact locks.
    if let Some(bundle) = new_key_pop_sig.hybrid_key_bundle() {
        records.push(WalRecord::PublishKeyBundle {
            address: *account,
            bundle: bundle.clone(),
        });
    }
    if !fors_nullifiers.is_empty() {
        records.push(WalRecord::RecordSpentNullifiers {
            nullifiers: fors_nullifiers,
        });
    }
    records.extend(touch_owner_liveness(state, account, epoch));
    Change::receipt(
        records,
        Some(fs),
        id,
        fee,
        format!(
            "multisig key rotated via escape policy (change {}) for {}",
            record.generation,
            account.short_hex()
        ),
    )
}

#[cfg(test)]
mod crypto_03_tests {
    use super::*;
    use xcr_consensus::{KeyRotationRules, NetworkProfile, RuleSchedule};
    use xcr_contracts::key_rotation::{
        escape_keypair, sign_escape_root_register, sign_key_rotation_with_escape,
    };
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::AccountState;

    #[test]
    fn rejects_cross_account_escape_root_reuse_and_caps_fors_escape_rotations_crypto_03() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let mut ctx = Ctx::new(rules, 1_900_000_000);
        ctx.key_rotation = KeyRotationRules {
            enabled: true,
            max_future_epochs: 4,
            max_age_epochs: 100,
            escape_signed_only: false,
        };
        let s_alice = [0x11; 32];
        let s_bob = [0x22; 32];
        let alice = account_keypair(&s_alice);
        let bob = account_keypair(&s_bob);
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(50).unwrap();
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }

        let mut esc = escape_keypair(&s_alice);
        // 08 HIGH-07: Front-running Bob without Alice's FORS secret is rejected BEFORE Alice
        // even registers, and legacy raw-sig registration without PoP is rejected too!
        let (_, b_pk_front, b_tx_front, b_sig_front) =
            sign_escape_root_register(&chain, &s_bob, &esc.public_key(), ctx.min_fee, false);
        let reg_bob_no_pop = EscapeKeyRegistrationWire {
            tx_id: b_tx_front,
            account: bob.address(),
            pubkey: b_pk_front,
            escape_root: esc.public_key().root,
            fee: ctx.min_fee,
            escape_signed_only: false,
            sig: b_sig_front.clone(),
        };
        match register_escape_key(&chain, &reg_bob_no_pop, &state, &ctx, EpochId(10)) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                assert!(!accepted, "registration without FORS PoP must be rejected");
            }
            other => panic!("expected rejection without PoP, got {other:?}"),
        }
        // Bob attempting to forge a PoP with his own FORS key for Alice's root is also rejected!
        let mut bob_esc = escape_keypair(&s_bob);
        let forged_pop = bob_esc
            .sign(escape_root_pop_digest(&chain, &bob.address(), &esc.public_key().root).as_bytes())
            .unwrap()
            .to_bytes();
        let reg_bob_forged_pop = EscapeKeyRegistrationWire {
            sig: encode_escape_reg_sig_with_pop(&b_sig_front, &forged_pop).unwrap(),
            ..reg_bob_no_pop
        };
        match register_escape_key(&chain, &reg_bob_forged_pop, &state, &ctx, EpochId(10)) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                assert!(!accepted, "forged FORS PoP front-run must be rejected");
            }
            other => panic!("expected rejection on forged PoP, got {other:?}"),
        }

        let weight_fee = Amount::from_bits(ctx.min_fee.bits() * 64);
        // Alice registers with genuine FORS PoP -> succeeds!
        let reg_alice =
            sign_escape_root_register_with_pop(&chain, &s_alice, &mut esc, weight_fee, true)
                .expect("Alice PoP registration");
        let Outcome::Write(c_reg) =
            register_escape_key(&chain, &reg_alice, &state, &ctx, EpochId(10))
        else {
            panic!("Alice escape registration must succeed");
        };
        for r in c_reg.records {
            state.apply_in_memory(r, true);
        }

        // Even if Bob steals Alice's FORS key and produces a valid PoP for Bob's account,
        // cross-account escape_root reuse against Alice's PoP-verified root is STILL rejected!
        let mut stolen_esc = escape_keypair(&s_alice);
        let reg_bob_reuse =
            sign_escape_root_register_with_pop(&chain, &s_bob, &mut stolen_esc, weight_fee, false)
                .expect("Bob reuse wire");
        match register_escape_key(&chain, &reg_bob_reuse, &state, &ctx, EpochId(10)) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                assert!(
                    !accepted,
                    "cross-account escape_root reuse must be rejected"
                );
            }
            other => panic!("expected rejection, got {other:?}"),
        }

        // Alice's on-chain FORS escape budget allows 8 rotations; 9th is rejected on-chain!
        let mut fresh_esc = escape_keypair(&s_alice);
        let mut cur_pk = alice.public_key();
        for g in 1..=9u32 {
            let next_seed = [g as u8 + 0x30; 32];
            if g == 9 {
                fresh_esc = escape_keypair(&s_alice);
            }
            let cert = sign_key_rotation_with_escape(
                &chain,
                &alice.address(),
                g,
                &cur_pk,
                &mut fresh_esc,
                &next_seed,
                EpochId(10),
            )
            .unwrap();
            let wire = KeyRotationWire::from_cert(&cert);
            let out = rotate(&chain, &wire, &state, &ctx, EpochId(10));
            if g <= 8 {
                let Outcome::Write(ch) = out else {
                    panic!("FORS escape rotation #{g} must succeed");
                };
                for r in ch.records {
                    state.apply_in_memory(r, true);
                }
                cur_pk = account_keypair(&next_seed).public_key();
            } else {
                match out {
                    Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                        assert!(!accepted, "9th FORS escape signature must be rejected");
                    }
                    other => panic!("expected rejection on 9th FORS rotation, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn high07_replace_escape_key_with_pop_blocks_front_running_and_verifies_v2_shake256() {
        use xcr_contracts::key_rotation::{escape_keypair_shake256, sign_escape_root_replace};

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let mut ctx = Ctx::new(rules, 1_900_000_000);
        ctx.key_rotation = KeyRotationRules::DEPLOYMENT;

        let s_alice = [0x71; 32];
        let s_bob = [0x72; 32];
        let alice = account_keypair(&s_alice);
        let bob = account_keypair(&s_bob);
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(50).unwrap();
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }

        let weight_fee = Amount::from_bits(ctx.min_fee.bits() * 64);
        // Bob registers his own escape root first.
        let mut bob_esc1 = escape_keypair(&s_bob);
        let bob_reg =
            sign_escape_root_register_with_pop(&chain, &s_bob, &mut bob_esc1, weight_fee, false)
                .unwrap();
        let Outcome::Write(ch_bob) =
            register_escape_key(&chain, &bob_reg, &state, &ctx, EpochId(5))
        else {
            panic!("Bob registration must succeed");
        };
        for r in ch_bob.records {
            state.apply_in_memory(r, true);
        }

        // Bob attempts to front-run Alice's V2 SHAKE256 escape root via raw ReplaceEscapeKey
        // without possessing Alice's FORS key: even if Bob burns a slot on his own key, Bob gets
        // NO PoP marker, so Alice's PoP-verified registration MUST still succeed!
        let mut alice_esc_v2 = escape_keypair_shake256(&s_alice);
        let (b_acct, b_old_pk, target_root, r_tx, r_sig) =
            sign_escape_root_replace(&chain, &s_bob, &alice_esc_v2.public_key(), weight_fee, 0);
        let bob_replace = EscapeKeyReplacementWire {
            tx_id: r_tx,
            account: b_acct,
            old_escape_root: b_old_pk.root,
            new_escape_root: target_root,
            fee: weight_fee,
            escape_sig_slot: 0,
            escape_sig: r_sig,
        };
        // Detaching bad PoP MUST fail `replace_escape_key_with_pop`:
        assert!(matches!(
            replace_escape_key_with_pop(&chain, &bob_replace, &[0u8; 64], &state, &ctx, EpochId(5)),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        // Raw wire `replace_escape_key` without XCRPOP01 FORS PoP MUST be rejected fail-closed (`Audit 2A #7`)!
        assert!(matches!(
            replace_escape_key(&chain, &bob_replace, &state, &ctx, EpochId(5)),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
        // Legitimate Bob replacement with a genuine XCRPOP01 FORS PoP over Bob's own new V2 SHAKE256
        // escape key SUCCEEDS and records the PoP nullifier!
        let mut bob_esc_v2 = escape_keypair_shake256(&[0x73; 32]);
        let (b2_acct, b2_old_pk, b2_new_root, b2_tx, b2_old_sig) =
            sign_escape_root_replace(&chain, &s_bob, &bob_esc_v2.public_key(), weight_fee, 0);
        let b2_pop_digest = escape_root_pop_digest(&chain, &b2_acct, &b2_new_root);
        let b2_pop_sig = bob_esc_v2
            .sign(b2_pop_digest.as_bytes())
            .expect("sign new escape PoP")
            .to_versioned_bytes(xcr_crypto::ForsHashSuite::Shake256V2);
        let bob_replace_pop = EscapeKeyReplacementWire {
            tx_id: b2_tx,
            account: b2_acct,
            old_escape_root: b2_old_pk.root,
            new_escape_root: b2_new_root,
            fee: weight_fee,
            escape_sig_slot: 0,
            escape_sig: encode_escape_reg_sig_with_pop(&b2_old_sig, &b2_pop_sig).unwrap(),
        };
        let Outcome::Write(ch_rep) =
            replace_escape_key(&chain, &bob_replace_pop, &state, &ctx, EpochId(5))
        else {
            panic!("XCRPOP01-wrapped replace_escape_key with valid PoP must succeed");
        };
        for r in ch_rep.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.key_records[&bob.address()].escape_root,
            Some(b2_new_root)
        );
        assert!(state.spent_nullifiers.contains(&b2_pop_digest));
        let alice_reg_v2 = sign_escape_root_register_with_pop(
            &chain,
            &s_alice,
            &mut alice_esc_v2,
            weight_fee,
            false,
        )
        .expect("V2 SHAKE256 PoP registration");
        let Outcome::Write(ch_alice) =
            register_escape_key(&chain, &alice_reg_v2, &state, &ctx, EpochId(5))
        else {
            panic!("Alice V2 SHAKE256 PoP registration must not be blocked by Bob front-run");
        };
        for r in ch_alice.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.key_records[&alice.address()].escape_root,
            Some(alice_esc_v2.public_key().root)
        );
    }

    #[test]
    fn allows_post_lattice_rotation_to_slh_dsa_and_hybrid_ml_dsa_87() {
        use xcr_crypto::{Keypair, SlhDsaParams};

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let mut ctx = Ctx::new(rules, 1_900_000_000);
        ctx.key_rotation = KeyRotationRules {
            enabled: true,
            max_future_epochs: 4,
            max_age_epochs: 100,
            escape_signed_only: false,
        };

        let s_alice = [0x41; 32];
        let mut alice = account_keypair(&s_alice);
        let addr = alice.address();
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(50).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: alice.public_key(),
                state: AccountState::new(bal, bal),
            },
            true,
        );

        // 1. Rotate off ML-DSA-65 to Category-5 HybridMlDsa87.
        let mut kp87 = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x42; 32]);
        let pk87 = kp87.public_key();
        let d1 = KeyRotationCert::signing_digest(
            &chain,
            &addr,
            1,
            &alice.public_key(),
            &pk87,
            EpochId(10),
        );
        let cert87 = KeyRotationCert {
            account: addr,
            generation: 1,
            previous_pubkey: alice.public_key(),
            new_pubkey: pk87,
            effective_epoch: EpochId(10),
            auth: RotationAuth::OutgoingSpendKey(
                alice.sign_publishing_key_bundle(d1.as_bytes()).unwrap(),
            ),
            new_key_pop_sig: kp87.sign_publishing_key_bundle(d1.as_bytes()).unwrap(),
        };
        let Outcome::Write(ch1) = rotate(
            &chain,
            &KeyRotationWire::from_cert(&cert87),
            &state,
            &ctx,
            EpochId(10),
        ) else {
            panic!("rotation to HybridMlDsa87 must succeed");
        };
        for r in ch1.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.key_records[&addr].active_pubkey, pk87);

        // 2. Rotate off lattices entirely to hash-based FIPS 205 SLH-DSA (SHAKE-128s).
        let mut slh = Keypair::from_slh_dsa_seed(SlhDsaParams::SHAKE_128S, [0x43; 48]);
        let pk_slh = slh.public_key();
        let d2 = KeyRotationCert::signing_digest(&chain, &addr, 2, &pk87, &pk_slh, EpochId(11));
        let cert_slh = KeyRotationCert {
            account: addr,
            generation: 2,
            previous_pubkey: pk87,
            new_pubkey: pk_slh,
            effective_epoch: EpochId(11),
            auth: RotationAuth::OutgoingSpendKey(
                kp87.sign_publishing_key_bundle(d2.as_bytes()).unwrap(),
            ),
            new_key_pop_sig: slh.sign(d2.as_bytes()),
        };
        let Outcome::Write(ch2) = rotate(
            &chain,
            &KeyRotationWire::from_cert(&cert_slh),
            &state,
            &ctx,
            EpochId(11),
        ) else {
            panic!("rotation to hash-based SLH-DSA must succeed");
        };
        for r in ch2.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.key_records[&addr].active_pubkey, pk_slh);
        assert_eq!(state.key_records[&addr].generation, 2);
    }

    #[test]
    fn ra3_med02_blocks_cross_domain_fors_reuse_and_charges_weight_scaled_multisig_escape_fee() {
        use xcr_contracts::key_rotation::{
            EscapeKeyKind, MultisigEscapeMemberPop, encode_multisig_escape_reg_sig_with_pops,
            escape_keypair_shake256,
        };
        use xcr_crypto::{ForsHashSuite, Keypair, MultisigPolicy, SignatureScheme};

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let mut ctx = Ctx::new(rules, 1_900_000_000);
        ctx.key_rotation = KeyRotationRules {
            enabled: true,
            max_future_epochs: 4,
            max_age_epochs: 100,
            escape_signed_only: false,
        };
        let epoch = EpochId(10);

        let s_alice = [0x81; 32];
        let alice = account_keypair(&s_alice);
        let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x82; 32]);
        let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x83; 32]);
        let msig_policy = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
        let msig_pk = msig_policy.account_public_key();
        let msig_addr = msig_pk.to_address();

        let mut state = LedgerState::new();
        let bal = Amount::from_credits(100).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice.address(),
                public_key: alice.public_key(),
                state: AccountState::new(bal, bal),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: msig_addr,
                public_key: msig_pk,
                state: AccountState::new(bal, bal),
            },
            true,
        );

        let weight_fee = Amount::from_bits(ctx.min_fee.bits() * 64);
        // Direction 1: Register FORS root `R_a` on single-sig Alice -> attempting to reuse `R_a`
        // inside a multisig escape policy (even WITH a valid FORS PoP!) MUST BE REJECTED!
        let mut fors_a = escape_keypair(&[0x84; 32]);
        let wire_alice =
            sign_escape_root_register_with_pop(&chain, &s_alice, &mut fors_a, weight_fee, false)
                .unwrap();
        let Outcome::Write(ch_a) = register_escape_key(&chain, &wire_alice, &state, &ctx, epoch)
        else {
            panic!("single-sig escape registration must succeed");
        };
        for r in ch_a.records {
            state.apply_in_memory(r, true);
        }

        let reuse_policy =
            MultisigEscapePolicy::single_fors(msig_addr, fors_a.public_key().root, false).unwrap();
        let reuse_dig = escape_root_register_digest_for(
            &chain,
            &msig_addr,
            &msig_pk,
            &reuse_policy.commitment(),
            weight_fee,
            false,
        );
        let sh0 = msig_policy
            .sign_share(&mut m0, reuse_dig.as_bytes())
            .unwrap();
        let sh1 = msig_policy
            .sign_share(&mut m1, reuse_dig.as_bytes())
            .unwrap();
        let reuse_sig = msig_policy
            .combine(&[sh0, sh1], reuse_dig.as_bytes())
            .unwrap()
            .to_bytes();
        let reuse_pop_dig = escape_root_pop_digest(&chain, &msig_addr, &fors_a.public_key().root);
        let reuse_pop = fors_a.sign(reuse_pop_dig.as_bytes()).unwrap().to_bytes();
        let reuse_env = encode_multisig_escape_reg_sig_with_pops(
            &reuse_sig,
            &[MultisigEscapeMemberPop {
                member_index: 0,
                pop_sig_bytes: reuse_pop,
            }],
        )
        .unwrap();
        assert!(
            matches!(
                register_multisig_escape_policy(
                    &chain,
                    &msig_addr,
                    &msig_pk,
                    &reuse_policy,
                    weight_fee,
                    &reuse_env,
                    &state,
                    &ctx,
                    epoch,
                ),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("FORS escape member root")
            ),
            "reusing single-sig FORS root inside multisig escape policy must be rejected"
        );

        // Direction 2: Register fresh FORS root `R_b` + SLH-DSA-256s in multisig policy ->
        // attempting to reuse `R_b` on another single-sig account MUST BE REJECTED!
        let mut fors_b = escape_keypair_shake256(&[0x85; 32]);
        let mut slh_b = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x86; 32]);
        let msig_esc = MultisigEscapePolicy::new(
            msig_addr,
            2,
            vec![
                EscapeKeyKind::ForsShake256Root(fors_b.public_key().root),
                EscapeKeyKind::SlhDsa256sKey(slh_b.public_key().merkle_root),
            ],
            false,
        )
        .unwrap();
        let reg_dig_b = escape_root_register_digest_for(
            &chain,
            &msig_addr,
            &msig_pk,
            &msig_esc.commitment(),
            weight_fee,
            false,
        );
        let sh0b = msig_policy
            .sign_share(&mut m0, reg_dig_b.as_bytes())
            .unwrap();
        let sh1b = msig_policy
            .sign_share(&mut m1, reg_dig_b.as_bytes())
            .unwrap();
        let reg_sig_b = msig_policy
            .combine(&[sh0b, sh1b], reg_dig_b.as_bytes())
            .unwrap()
            .to_bytes();
        let fors_b_idx = msig_esc
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::ForsShake256Root(_)))
            .unwrap() as u8;
        let fors_b_pop_dig = escape_root_pop_digest(&chain, &msig_addr, &fors_b.public_key().root);
        let fors_b_pop = fors_b
            .sign(fors_b_pop_dig.as_bytes())
            .unwrap()
            .to_versioned_bytes(ForsHashSuite::Shake256V2);
        let reg_env_b = encode_multisig_escape_reg_sig_with_pops(
            &reg_sig_b,
            &[MultisigEscapeMemberPop {
                member_index: fors_b_idx,
                pop_sig_bytes: fors_b_pop,
            }],
        )
        .unwrap();
        let Outcome::Write(ch_msig) = register_multisig_escape_policy(
            &chain, &msig_addr, &msig_pk, &msig_esc, weight_fee, &reg_env_b, &state, &ctx, epoch,
        ) else {
            panic!("multisig escape policy registration must succeed");
        };
        for r in ch_msig.records {
            state.apply_in_memory(r, true);
        }

        let s_bob = [0x87; 32];
        let bob = account_keypair(&s_bob);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: bob.address(),
                public_key: bob.public_key(),
                state: AccountState::new(bal, bal),
            },
            true,
        );
        let mut fors_b_copy = escape_keypair_shake256(&[0x85; 32]);
        let wire_bob =
            sign_escape_root_register_with_pop(&chain, &s_bob, &mut fors_b_copy, weight_fee, false)
                .unwrap();
        assert!(
            matches!(
                register_escape_key(&chain, &wire_bob, &state, &ctx, epoch),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                })
            ),
            "reusing multisig FORS root on a single-sig account must be rejected"
        );

        // Weight-scaled fee check on `rotate_multisig_with_escape`:
        // Rotate with FORS + SLH-DSA-256s shares -> fee MUST strictly exceed flat `ctx.min_fee`!
        let mut target = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x88; 32]);
        let rot_dig = KeyRotationCert::signing_digest(
            &chain,
            &msig_addr,
            1,
            &msig_pk,
            &target.public_key(),
            epoch,
        );
        let pop = target.sign(rot_dig.as_bytes());
        let fors_idx = msig_esc
            .escape_keys
            .iter()
            .position(|k| k.fors_suite().is_some())
            .unwrap() as u8;
        let slh_idx = msig_esc
            .escape_keys
            .iter()
            .position(|k| k.fors_suite().is_none())
            .unwrap() as u8;
        let mut shares = vec![
            MultisigEscapeShare::Fors {
                index: fors_idx,
                escape_pubkey: fors_b.public_key(),
                escape_sig: fors_b.sign(rot_dig.as_bytes()).unwrap(),
            },
            MultisigEscapeShare::SlhDsa {
                index: slh_idx,
                signature: slh_b.sign(rot_dig.as_bytes()),
            },
        ];
        shares.sort_by_key(MultisigEscapeShare::index);

        // If account only holds flat `ctx.min_fee`, rotation MUST be rejected for insufficient balance!
        let mut low_bal_state = state.clone();
        low_bal_state
            .accounts
            .get_mut(&msig_addr)
            .unwrap()
            .state
            .balance = ctx.min_fee;
        assert!(matches!(
            rotate_multisig_with_escape(
                &chain,
                &msig_addr,
                &msig_pk,
                &target.public_key(),
                1,
                epoch,
                &msig_esc,
                &shares,
                &pop,
                &low_bal_state,
                &ctx,
                epoch,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        let bal_before = state.accounts[&msig_addr].state.balance;
        let Outcome::Write(rot_ch) = rotate_multisig_with_escape(
            &chain,
            &msig_addr,
            &msig_pk,
            &target.public_key(),
            1,
            epoch,
            &msig_esc,
            &shares,
            &pop,
            &state,
            &ctx,
            epoch,
        ) else {
            panic!("funded multisig escape rotation must succeed");
        };
        let charged_fee = rot_ch.fees[0].total;
        assert!(
            charged_fee > ctx.min_fee,
            "SLH-DSA-256s multisig escape rotation must charge weight-scaled fee > flat ctx.min_fee (charged={charged_fee:?}, min={:?})",
            ctx.min_fee
        );
        for r in rot_ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.accounts[&msig_addr].state.balance,
            bal_before.checked_sub(charged_fee).unwrap()
        );
    }

    #[test]
    fn s1_01_and_s1_11_multisig_escape_requires_fors_pop_and_all_rotation_ops_enforce_weight_fee() {
        use xcr_contracts::key_rotation::{
            EscapeKeyKind, MultisigEscapeMemberPop, escape_keypair_shake256,
            sign_escape_root_replace, sign_key_rotation,
        };
        use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme};

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        ctx.key_rotation = KeyRotationRules::DEPLOYMENT;
        let epoch = EpochId(12);
        let weight_fee = Amount::from_bits(ctx.min_fee.bits() * 64);

        let s_victim = [0xC1; 32];
        let victim = account_keypair(&s_victim);
        let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xC2; 32]);
        let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xC3; 32]);
        let attacker_msig = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
        let attacker_pk = attacker_msig.account_public_key();
        let attacker_addr = attacker_pk.to_address();

        let mut state = LedgerState::new();
        let bal = Amount::from_credits(100).unwrap();
        for (addr, pk) in [
            (victim.address(), victim.public_key()),
            (attacker_addr, attacker_pk),
        ] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: pk,
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }

        // `S1-01`: Attacker attempts to front-run victim's FORS root via `register_multisig_escape_policy`
        // WITHOUT a valid `XCRPOP01` FORS PoP -> MUST BE REJECTED and MUST NOT burn victim's global claim marker!
        let mut victim_fors = escape_keypair_shake256(&[0xC4; 32]);
        let hijack_policy = MultisigEscapePolicy::single_fors_shake256(
            attacker_addr,
            victim_fors.public_key().root,
            false,
        )
        .unwrap();
        let hijack_dig = escape_root_register_digest_for(
            &chain,
            &attacker_addr,
            &attacker_pk,
            &hijack_policy.commitment(),
            weight_fee,
            false,
        );
        let s0 = attacker_msig
            .sign_share(&mut m0, hijack_dig.as_bytes())
            .unwrap();
        let s1 = attacker_msig
            .sign_share(&mut m1, hijack_dig.as_bytes())
            .unwrap();
        let hijack_sig = attacker_msig
            .combine(&[s0, s1], hijack_dig.as_bytes())
            .unwrap()
            .to_bytes();
        assert!(
            matches!(
                register_multisig_escape_policy(
                    &chain,
                    &attacker_addr,
                    &attacker_pk,
                    &hijack_policy,
                    weight_fee,
                    &hijack_sig,
                    &state,
                    &ctx,
                    epoch,
                ),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                })
            ),
            "multisig FORS policy without XCRPOP01 PoP must fail closed"
        );
        assert!(
            !state
                .spent_nullifiers
                .contains(&escape_root_global_claim_marker(
                    &chain,
                    &victim_fors.public_key().root
                )),
            "failed front-run must not burn victim's global FORS root claim marker"
        );

        // Victim STILL registers their own FORS root cleanly afterwards!
        // First verify `S1-11`: flat `ctx.min_fee` is REJECTED on `register_escape_key`!
        let mut victim_fors_low = escape_keypair_shake256(&[0xC4; 32]);
        let low_fee_wire = sign_escape_root_register_with_pop(
            &chain,
            &s_victim,
            &mut victim_fors_low,
            ctx.min_fee,
            false,
        )
        .unwrap();
        assert!(matches!(
            register_escape_key(&chain, &low_fee_wire, &state, &ctx, epoch),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("weight-scaled")
        ));

        let ok_wire = sign_escape_root_register_with_pop(
            &chain,
            &s_victim,
            &mut victim_fors,
            weight_fee,
            false,
        )
        .unwrap();
        let Outcome::Write(ch_vic) = register_escape_key(&chain, &ok_wire, &state, &ctx, epoch)
        else {
            panic!("victim registration with weight-scaled fee must succeed");
        };
        for r in ch_vic.records {
            state.apply_in_memory(r, true);
        }

        // `S1-11`: `replace_escape_key` rejects flat `ctx.min_fee`!
        let mut next_fors = escape_keypair_shake256(&[0xC5; 32]);
        let (v_acct, v_old_pk, v_new_root, rep_tx_low, rep_sig_low) =
            sign_escape_root_replace(&chain, &s_victim, &next_fors.public_key(), ctx.min_fee, 0);
        let pop_dig = escape_root_pop_digest(&chain, &v_acct, &v_new_root);
        let pop_bytes = next_fors
            .sign(pop_dig.as_bytes())
            .unwrap()
            .to_versioned_bytes(xcr_crypto::ForsHashSuite::Shake256V2);
        let rep_wire_low = EscapeKeyReplacementWire {
            tx_id: rep_tx_low,
            account: v_acct,
            old_escape_root: v_old_pk.root,
            new_escape_root: v_new_root,
            fee: ctx.min_fee,
            escape_sig_slot: 0,
            escape_sig: encode_escape_reg_sig_with_pop(&rep_sig_low, &pop_bytes).unwrap(),
        };
        assert!(matches!(
            replace_escape_key(&chain, &rep_wire_low, &state, &ctx, epoch),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("weight-scaled")
        ));

        // `S1-11`: `rotate` charges weight-scaled fee strictly exceeding flat `ctx.min_fee`!
        let cert =
            sign_key_rotation(&chain, &victim.address(), 1, &s_victim, &[0xC6; 32], epoch).unwrap();
        let rot_wire = KeyRotationWire::from_cert(&cert);
        let Outcome::Write(rot_ch) = rotate(&chain, &rot_wire, &state, &ctx, epoch) else {
            panic!("funded rotate must succeed");
        };
        assert!(
            rot_ch.fees[0].total > ctx.min_fee,
            "rotate must charge weight-scaled fee > ctx.min_fee"
        );

        // `S1-01` + `S1-11`: Pure SLH-DSA multisig policy (zero FORS members) rejects flat `ctx.min_fee`
        // AND accepts plain `multisig_sig_bytes` once weight-scaled fee is paid!
        let slh_pk = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xC7; 32]).public_key();
        let slh_policy =
            MultisigEscapePolicy::single_slh_dsa_256s(attacker_addr, slh_pk.merkle_root, false)
                .unwrap();
        let slh_low_dig = escape_root_register_digest_for(
            &chain,
            &attacker_addr,
            &attacker_pk,
            &slh_policy.commitment(),
            ctx.min_fee,
            false,
        );
        let sh0 = attacker_msig
            .sign_share(&mut m0, slh_low_dig.as_bytes())
            .unwrap();
        let sh1 = attacker_msig
            .sign_share(&mut m1, slh_low_dig.as_bytes())
            .unwrap();
        let slh_low_sig = attacker_msig
            .combine(&[sh0, sh1], slh_low_dig.as_bytes())
            .unwrap()
            .to_bytes();
        assert!(matches!(
            register_multisig_escape_policy(
                &chain,
                &attacker_addr,
                &attacker_pk,
                &slh_policy,
                ctx.min_fee,
                &slh_low_sig,
                &state,
                &ctx,
                epoch,
            ),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("weight-scaled")
        ));

        let slh_ok_dig = escape_root_register_digest_for(
            &chain,
            &attacker_addr,
            &attacker_pk,
            &slh_policy.commitment(),
            weight_fee,
            false,
        );
        let sh0 = attacker_msig
            .sign_share(&mut m0, slh_ok_dig.as_bytes())
            .unwrap();
        let sh1 = attacker_msig
            .sign_share(&mut m1, slh_ok_dig.as_bytes())
            .unwrap();
        let slh_ok_sig = attacker_msig
            .combine(&[sh0, sh1], slh_ok_dig.as_bytes())
            .unwrap()
            .to_bytes();
        assert!(matches!(
            register_multisig_escape_policy(
                &chain,
                &attacker_addr,
                &attacker_pk,
                &slh_policy,
                weight_fee,
                &slh_ok_sig,
                &state,
                &ctx,
                epoch,
            ),
            Outcome::Write(_)
        ));
        let _ = (
            EscapeKeyKind::SlhDsa256sKey(slh_pk.merkle_root),
            MultisigEscapeMemberPop {
                member_index: 0,
                pop_sig_bytes: Vec::new(),
            },
        );
    }

    #[test]
    fn ra1_h1_rejects_duplicate_active_pubkey_across_accounts_on_rotate_and_multisig_escape() {
        use xcr_contracts::key_rotation::{sign_key_rotation, sign_key_rotation_with_escape};
        use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme};

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        ctx.key_rotation = KeyRotationRules::DEPLOYMENT;
        let epoch = EpochId(15);
        let weight_fee = Amount::from_bits(ctx.min_fee.bits() * 64);

        let s_alice = [0xD1; 32];
        let s_bob = [0xD2; 32];
        let s_carol = [0xD3; 32];
        let s_rot_a = [0xD4; 32];
        let s_fresh_b = [0xD5; 32];

        let alice = account_keypair(&s_alice);
        let bob = account_keypair(&s_bob);
        let carol = account_keypair(&s_carol);
        let rot_a_kp = account_keypair(&s_rot_a);

        let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xD6; 32]);
        let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xD7; 32]);
        let msig_pol = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
        let msig_pk = msig_pol.account_public_key();
        let msig_addr = msig_pk.to_address();

        let mut state = LedgerState::new();
        let bal = Amount::from_credits(100).unwrap();
        for (addr, pk) in [
            (alice.address(), alice.public_key()),
            (bob.address(), bob.public_key()),
            (carol.address(), carol.public_key()),
            (msig_addr, msig_pk),
        ] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: pk,
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }

        // 1. Alice rotates her active key to `rot_a_kp` -> succeeds!
        let cert_a =
            sign_key_rotation(&chain, &alice.address(), 1, &s_alice, &s_rot_a, epoch).unwrap();
        let Outcome::Write(ch_a) = rotate(
            &chain,
            &KeyRotationWire::from_cert(&cert_a),
            &state,
            &ctx,
            epoch,
        ) else {
            panic!("Alice initial rotation must succeed");
        };
        for r in ch_a.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.key_records[&alice.address()].active_pubkey,
            rot_a_kp.public_key()
        );

        // 2. Account B tries to rotate (via outgoing spend key) to Account A's ALREADY-ACTIVE
        //    rotated key `rot_a_kp` -> MUST BE REJECTED!
        let cert_b_dup_rot =
            sign_key_rotation(&chain, &bob.address(), 1, &s_bob, &s_rot_a, epoch).unwrap();
        assert!(
            matches!(
                rotate(
                    &chain,
                    &KeyRotationWire::from_cert(&cert_b_dup_rot),
                    &state,
                    &ctx,
                    epoch,
                ),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("already claimed")
            ),
            "Bob must not rotate onto Alice's already-active rotated key"
        );

        // 3. Account B tries to rotate to Account C's registered genesis key -> MUST BE REJECTED!
        let cert_b_dup_carol =
            sign_key_rotation(&chain, &bob.address(), 1, &s_bob, &s_carol, epoch).unwrap();
        assert!(
            matches!(
                rotate(
                    &chain,
                    &KeyRotationWire::from_cert(&cert_b_dup_carol),
                    &state,
                    &ctx,
                    epoch,
                ),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("already claimed")
            ),
            "Bob must not rotate onto Carol's registered genesis key"
        );

        // 4. Account B tries to rotate to Account A's genesis key (even though A rotated away) ->
        //    MUST STILL BE REJECTED!
        let cert_b_dup_alice_gen =
            sign_key_rotation(&chain, &bob.address(), 1, &s_bob, &s_alice, epoch).unwrap();
        assert!(
            matches!(
                rotate(
                    &chain,
                    &KeyRotationWire::from_cert(&cert_b_dup_alice_gen),
                    &state,
                    &ctx,
                    epoch,
                ),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("already claimed")
            ),
            "Bob must not rotate onto Alice's registered genesis key"
        );

        // 5. Account B tries to rotate via FORS escape key onto `rot_a_kp` -> MUST BE REJECTED!
        let mut bob_esc = escape_keypair(&s_bob);
        let bob_reg =
            sign_escape_root_register_with_pop(&chain, &s_bob, &mut bob_esc, weight_fee, false)
                .unwrap();
        let Outcome::Write(ch_bob_esc) = register_escape_key(&chain, &bob_reg, &state, &ctx, epoch)
        else {
            panic!("Bob escape registration must succeed");
        };
        for r in ch_bob_esc.records {
            state.apply_in_memory(r, true);
        }
        let cert_b_esc_dup = sign_key_rotation_with_escape(
            &chain,
            &bob.address(),
            1,
            &bob.public_key(),
            &mut bob_esc,
            &s_rot_a,
            epoch,
        )
        .unwrap();
        assert!(
            matches!(
                rotate(
                    &chain,
                    &KeyRotationWire::from_cert(&cert_b_esc_dup),
                    &state,
                    &ctx,
                    epoch,
                ),
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ref message,
                    ..
                }) if message.contains("already claimed")
            ),
            "Bob escape rotation onto Alice's already-active rotated key must be rejected"
        );

        // 6. Multisig account tries `rotate_multisig_with_escape` onto `rot_a_kp` or Carol's
        //    genesis key -> MUST BE REJECTED!
        let mut slh_esc = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xD8; 32]);
        let msig_esc = MultisigEscapePolicy::single_slh_dsa_256s(
            msig_addr,
            slh_esc.public_key().merkle_root,
            false,
        )
        .unwrap();
        let reg_dig = escape_root_register_digest_for(
            &chain,
            &msig_addr,
            &msig_pk,
            &msig_esc.commitment(),
            weight_fee,
            false,
        );
        let sh0 = msig_pol.sign_share(&mut m0, reg_dig.as_bytes()).unwrap();
        let sh1 = msig_pol.sign_share(&mut m1, reg_dig.as_bytes()).unwrap();
        let reg_sig = msig_pol
            .combine(&[sh0, sh1], reg_dig.as_bytes())
            .unwrap()
            .to_bytes();
        let Outcome::Write(ch_msig_reg) = register_multisig_escape_policy(
            &chain, &msig_addr, &msig_pk, &msig_esc, weight_fee, &reg_sig, &state, &ctx, epoch,
        ) else {
            panic!("multisig escape policy registration must succeed");
        };
        for r in ch_msig_reg.records {
            state.apply_in_memory(r, true);
        }
        for collide_seed in [&s_rot_a, &s_carol] {
            let mut target = account_keypair(collide_seed);
            let rot_dig = KeyRotationCert::signing_digest(
                &chain,
                &msig_addr,
                1,
                &msig_pk,
                &target.public_key(),
                epoch,
            );
            let pop = target
                .sign_publishing_key_bundle(rot_dig.as_bytes())
                .unwrap();
            let shares = vec![MultisigEscapeShare::SlhDsa {
                index: 0,
                signature: slh_esc.sign(rot_dig.as_bytes()),
            }];
            assert!(
                matches!(
                    rotate_multisig_with_escape(
                        &chain,
                        &msig_addr,
                        &msig_pk,
                        &target.public_key(),
                        1,
                        epoch,
                        &msig_esc,
                        &shares,
                        &pop,
                        &state,
                        &ctx,
                        epoch,
                    ),
                    Outcome::Answer(NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        ref message,
                        ..
                    }) if message.contains("already claimed")
                ),
                "multisig escape rotation must not claim another account's active or genesis key"
            );
        }

        // 7. Account B rotating to a genuinely fresh key STILL succeeds cleanly!
        let cert_b_fresh =
            sign_key_rotation(&chain, &bob.address(), 1, &s_bob, &s_fresh_b, epoch).unwrap();
        assert!(matches!(
            rotate(
                &chain,
                &KeyRotationWire::from_cert(&cert_b_fresh),
                &state,
                &ctx,
                epoch,
            ),
            Outcome::Write(_)
        ));
    }
}
