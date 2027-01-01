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

//! **Changing an account's key without changing its address.**
//!
//! An account's address is the hash of the key it was first opened with. Until an account
//! rotates, "this key may act for this address" means exactly "this key hashes to this
//! address". After a rotation that is no longer true: the address stays, the key is another,
//! and the first key must stop working. So the ledger keeps a [`KeyRecord`] for each account
//! that has rotated, and every handler asks one question, [`authorised_spend_key`], instead of
//! comparing a hash.
//!
//! A rotation is a [`KeyRotationCert`] (`xcr-crypto`): it names the account, the next
//! generation number, the key going out and the key coming in, and carries two signatures over
//! one digest: the incoming key's (so nobody rotates to a key they do not hold) and either the
//! outgoing key's or a signature under the account's *escape root*, a hash-only key the owner
//! registered beforehand for the day the account's signature algorithms are broken.
//! [`check_key_rotation`] is the whole rule.
//!
//! **A certificate can be used once.** It is accepted only for the generation after the stored
//! one and only when its outgoing key is the active key, and accepting it raises the stored
//! generation, so the same certificate is refused ever after. A certificate that was signed and
//! never sent goes stale: it is accepted only in seals within a fixed number of epochs of the
//! epoch it names ([`RotationLimits`]).

use alloc::vec::Vec;
use xcr_crypto::{
    FORS_SIGNATURE_BYTES, FORS_VERSIONED_SIGNATURE_BYTES, ForsFewTimePublicKey,
    ForsFewTimeSignature, ForsHashSuite, KeyRotationCert, Keypair,
    MAX_MULTISIG_AGILE_SIGNATURE_BYTES, MAX_MULTISIG_MEMBERS, PublicKey, RotationAuth, Signature,
    SignatureScheme, domain_hash, domain_hash_shake256_256, fors_escape_use_nullifier,
    fors_signature_leaf_nullifiers, verify_agile_account_signature_bytes,
};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};

/// What the ledger keeps for an account whose key is no longer simply "the key that hashes to
/// the address": one that has rotated, or has registered an escape root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    /// How many rotations the account has made. 0 for an account that has only registered an
    /// escape root.
    pub generation: u32,
    /// The one key that may act for the account. 33 bytes on disk: scheme and root.
    pub active_pubkey: PublicKey,
    /// The root of the account's hash-only escape key, if it registered one.
    pub escape_root: Option<Hash32>,
    /// The owner chose, when registering the escape key, to accept only key changes signed by
    /// it: a change signed by the outgoing key is refused for this account
    /// ([`KeyRotationError::OutgoingKeyNotAccepted`]).
    pub escape_signed_only: bool,
}

/// Domain tag of [`key_record_commitment`].
pub const KEY_RECORD_COMMITMENT_TAG: &str = "XCR.ACCOUNT.KEY_RECORD.V1";

/// What an account's Account commits to in its reserved slot (`AccountState::aux_commitment`):
/// the hash of its key record, so the state root commits to who may act for the account. An
/// account with no record keeps the slot at zero, as every Account had before rotation existed.
pub fn key_record_commitment(account: &Address, record: Option<&KeyRecord>) -> Hash32 {
    let Some(r) = record else {
        return Hash32::ZERO;
    };
    let (has_escape, escape) = match r.escape_root {
        Some(root) => (1u8, root),
        None => (0u8, Hash32::ZERO),
    };
    domain_hash(
        KEY_RECORD_COMMITMENT_TAG,
        &[
            account.as_bytes(),
            &r.generation.to_le_bytes(),
            &[r.active_pubkey.scheme as u8],
            r.active_pubkey.merkle_root.as_bytes(),
            &[has_escape],
            escape.as_bytes(),
            &[u8::from(r.escape_signed_only)],
        ],
    )
}

/// Where a check learns an account's key record. A node passes its ledger; a wallet or merchant
/// without one passes [`NotRotated`].
pub trait AccountKeys {
    /// The key record of `account`, `None` if it has never rotated nor registered an escape
    /// key.
    fn key_record(&self, account: &Address) -> Option<KeyRecord>;
}

/// No ledger at hand: every account is taken never to have rotated. A check made through it
/// means "valid if the account has not rotated its key" (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1): after a rotation it refuses what the new key signs and accepts what the old key
/// signs, which the chain refuses.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotRotated;

impl AccountKeys for NotRotated {
    fn key_record(&self, _account: &Address) -> Option<KeyRecord> {
        None
    }
}

/// One fixed key record, for a verifier that was handed an account's record with a proof
/// (`xcr_sdk::light_client`).
impl AccountKeys for (Address, Option<KeyRecord>) {
    fn key_record(&self, account: &Address) -> Option<KeyRecord> {
        (self.0 == *account).then_some(self.1).flatten()
    }
}

/// [`authorised_spend_key`] with the record `keys` holds for `account`.
pub fn may_act(keys: &dyn AccountKeys, account: &Address, presented_pubkey: &PublicKey) -> bool {
    authorised_spend_key(account, keys.key_record(account).as_ref(), presented_pubkey)
}

/// [`verify_account_sig`] with the record `keys` holds for `account`. Every node-side check of
/// an account's own signature goes through this or [`may_act`].
#[must_use]
pub fn verify_account_sig_in(
    keys: &dyn AccountKeys,
    account: &Address,
    pubkey: &PublicKey,
    digest: &Hash32,
    sig: &[u8],
) -> bool {
    verify_account_sig(
        account,
        keys.key_record(account).as_ref(),
        pubkey,
        digest,
        sig,
    )
}

/// The one test of "may this key act for this account". Every handler that today compares
/// `pubkey.to_address()` with an address must ask this instead.
///
/// - No record: the key must hash to the account's address, as today.
/// - A record: the key must be the record's active key. The key that hashes to the address no
///   longer counts, unless it is the active key again.
pub fn authorised_spend_key(
    account: &Address,
    key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
) -> bool {
    match key_record {
        None => presented_pubkey.to_address() == *account,
        Some(record) => record.active_pubkey == *presented_pubkey,
    }
}

/// Checks a signature the way handlers check an account's own signature, but through
/// [`authorised_spend_key`]: `pubkey` may act for `account` and `sig` is its signature over
/// `digest`.
#[must_use]
pub fn verify_account_sig(
    account: &Address,
    key_record: Option<&KeyRecord>,
    pubkey: &PublicKey,
    digest: &Hash32,
    sig: &[u8],
) -> bool {
    authorised_spend_key(account, key_record, pubkey)
        && Signature::from_bytes(sig).is_some_and(|s| pubkey.verify(digest.as_bytes(), &s))
}

/// Suite-agile post-quantum account signature check accepting all stateless PQ schemes
/// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, `SlhDsa256s` `0x07`, and
/// `HybridMultisig` with agile members) through [`authorised_spend_key`] (`[E-04]`).
#[must_use]
pub fn verify_agile_account_sig(
    account: &Address,
    key_record: Option<&KeyRecord>,
    pubkey: &PublicKey,
    digest: &Hash32,
    sig: &[u8],
) -> bool {
    authorised_spend_key(account, key_record, pubkey)
        && verify_agile_account_signature_bytes(pubkey, digest.as_bytes(), sig, None, None).is_ok()
}

/// [`verify_agile_account_sig`] against the ledger `keys`.
#[must_use]
pub fn verify_agile_account_sig_in(
    keys: &dyn AccountKeys,
    account: &Address,
    pubkey: &PublicKey,
    digest: &Hash32,
    sig: &[u8],
) -> bool {
    verify_agile_account_sig(
        account,
        keys.key_record(account).as_ref(),
        pubkey,
        digest,
        sig,
    )
}

/// The limits a network puts on rotations. The handler takes them from its rule table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationLimits<'a> {
    /// How many epochs before the epoch a certificate names it may already run. 0 means a
    /// certificate never runs before its own epoch.
    pub max_future_epochs: u64,
    /// How many epochs after the epoch a certificate names it may still run. A certificate
    /// signed and not sent within this time can never be used.
    pub max_age_epochs: u64,
    /// The signature schemes an incoming key may have.
    pub allowed_new_schemes: &'a [SignatureScheme],
    /// The network accepts only key changes signed by an escape key
    /// (`xcr_consensus::KeyRotationRules::escape_signed_only`).
    pub escape_signed_only: bool,
}

/// Why a rotation is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRotationError {
    /// The certificate is for another account.
    WrongAccount,
    /// The account has made 2^32 - 1 rotations.
    GenerationExhausted,
    /// The certificate's generation is not the one after the stored generation. A certificate
    /// already used, or one skipping ahead, lands here.
    WrongGeneration { expected: u32, got: u32 },
    /// The certificate's outgoing key is not the account's active key.
    NotTheActiveKey,
    /// The incoming key is the outgoing key.
    SameKey,
    /// The incoming key's scheme is not one the network accepts for accounts.
    SchemeNotAllowed,
    /// The certificate names an epoch too far ahead of the seal.
    NotYetValid {
        effective_epoch: u64,
        seal_epoch: u64,
    },
    /// The certificate names an epoch too long before the seal.
    Expired {
        effective_epoch: u64,
        seal_epoch: u64,
    },
    /// The incoming key did not sign the certificate.
    NoProofOfPossession,
    /// The outgoing key did not sign the certificate.
    BadOutgoingSignature,
    /// The certificate is signed under an escape key but the account registered no escape root.
    NoEscapeRoot,
    /// The escape key is not the one whose root the account registered.
    WrongEscapeKey,
    /// The escape key did not sign the certificate.
    BadEscapeSignature,
    /// The certificate is signed by the outgoing key, and the network or the account accepts
    /// only key changes signed by the escape key.
    OutgoingKeyNotAccepted,
    /// The FORS escape key has reached its maximum safe signature budget (`MAX_ESCAPE_SIGNATURES`).
    EscapeSignaturesExhausted,
    /// A FORS escape-use or revealed-leaf nullifier was already spent in an earlier escape (`[C-05]`).
    ForsEscapeNullifierReused,
}

impl core::fmt::Display for KeyRotationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongAccount => f.write_str("key change is for another account"),
            Self::GenerationExhausted => f.write_str("this account can't change its key again"),
            Self::WrongGeneration { expected, got } => write!(
                f,
                "key change number {got} is not the next one for this account ({expected}); \
                 it may already have been used"
            ),
            Self::NotTheActiveKey => {
                f.write_str("key change does not start from the account's current key")
            }
            Self::SameKey => f.write_str("the new key is the same as the current key"),
            Self::SchemeNotAllowed => {
                f.write_str("the new key's signature scheme is not accepted on this network")
            }
            Self::NotYetValid {
                effective_epoch,
                seal_epoch,
            } => write!(
                f,
                "key change is not valid yet: it is for epoch {effective_epoch}, now {seal_epoch}"
            ),
            Self::Expired {
                effective_epoch,
                seal_epoch,
            } => write!(
                f,
                "key change has expired: it was for epoch {effective_epoch}, now {seal_epoch}; \
                 sign it again"
            ),
            Self::NoProofOfPossession => f.write_str("the new key did not sign the key change"),
            Self::BadOutgoingSignature => {
                f.write_str("the current key did not sign the key change")
            }
            Self::NoEscapeRoot => f.write_str("this account has no escape key registered"),
            Self::WrongEscapeKey => {
                f.write_str("that is not the escape key this account registered")
            }
            Self::BadEscapeSignature => f.write_str("the escape key did not sign the key change"),
            Self::OutgoingKeyNotAccepted => f.write_str(
                "only key changes signed by the escape key are accepted for this account",
            ),
            Self::EscapeSignaturesExhausted => f.write_str(
                "escape key signature budget exhausted: at most 8 escape-signed key changes are allowed",
            ),
            Self::ForsEscapeNullifierReused => f.write_str(
                "FORS escape signature or revealed leaf nullifier has already been spent",
            ),
        }
    }
}

/// The key record to store when `cert` runs for `account` in the seal of epoch `seal_epoch`.
///
/// `current_key_record` is what the ledger holds for the account, `None` if it has never
/// rotated nor registered an escape root. The rule, in order:
///
/// 1. The certificate names this account.
/// 2. Its generation is exactly the stored generation plus one (1 for an account with no
///    record).
/// 3. Its outgoing key is the account's active key: the record's, or with no record the key
///    that hashes to the address.
/// 4. The incoming key differs from the outgoing key and has a scheme the network accepts.
/// 5. `effective_epoch - max_future_epochs <= seal_epoch <= effective_epoch + max_age_epochs`.
///    The rotation takes effect in the seal that runs it; the epoch in the certificate only
///    bounds when that may be.
/// 6. The incoming key signed the certificate's digest.
/// 7. The outgoing key signed it, or the escape key whose root the account registered did. A
///    certificate signed by the outgoing key is refused while the network
///    ([`RotationLimits::escape_signed_only`]) or the account ([`KeyRecord::escape_signed_only`])
///    accepts only escape-signed changes.
///
/// The digest (`KeyRotationCert::signing_digest`) commits to the account, the generation, both
/// keys and the epoch, so no signature can be moved to another account, generation or key.
/// The new record keeps the escape root.
pub fn check_key_rotation(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    cert: &KeyRotationCert,
    seal_epoch: EpochId,
    limits: &RotationLimits<'_>,
) -> Result<KeyRecord, KeyRotationError> {
    if cert.account != *account {
        return Err(KeyRotationError::WrongAccount);
    }
    let stored_generation = current_key_record.map_or(0, |r| r.generation);
    let expected = stored_generation
        .checked_add(1)
        .ok_or(KeyRotationError::GenerationExhausted)?;
    if cert.generation != expected {
        return Err(KeyRotationError::WrongGeneration {
            expected,
            got: cert.generation,
        });
    }
    if !authorised_spend_key(account, current_key_record, &cert.previous_pubkey) {
        return Err(KeyRotationError::NotTheActiveKey);
    }
    if cert.new_pubkey == cert.previous_pubkey {
        return Err(KeyRotationError::SameKey);
    }
    if !limits.allowed_new_schemes.contains(&cert.new_pubkey.scheme)
        || !cert.new_pubkey.scheme.is_pq_safe()
    {
        return Err(KeyRotationError::SchemeNotAllowed);
    }
    let effective = cert.effective_epoch.0;
    if effective > seal_epoch.0.saturating_add(limits.max_future_epochs) {
        return Err(KeyRotationError::NotYetValid {
            effective_epoch: effective,
            seal_epoch: seal_epoch.0,
        });
    }
    if seal_epoch.0 > effective.saturating_add(limits.max_age_epochs) {
        return Err(KeyRotationError::Expired {
            effective_epoch: effective,
            seal_epoch: seal_epoch.0,
        });
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        &cert.account,
        cert.generation,
        &cert.previous_pubkey,
        &cert.new_pubkey,
        cert.effective_epoch,
    );
    if !cert
        .new_pubkey
        .verify(digest.as_bytes(), &cert.new_key_pop_sig)
    {
        return Err(KeyRotationError::NoProofOfPossession);
    }
    let escape_root = current_key_record.and_then(|r| r.escape_root);
    let escape_signed_only = current_key_record.is_some_and(|r| r.escape_signed_only);
    match &cert.auth {
        RotationAuth::OutgoingSpendKey(_) if limits.escape_signed_only || escape_signed_only => {
            return Err(KeyRotationError::OutgoingKeyNotAccepted);
        }
        RotationAuth::OutgoingSpendKey(sig) => {
            if !cert.previous_pubkey.verify(digest.as_bytes(), sig) {
                return Err(KeyRotationError::BadOutgoingSignature);
            }
        }
        RotationAuth::PostLatticeEscape {
            escape_pubkey,
            escape_sig,
        } => {
            let Some(root) = escape_root else {
                return Err(KeyRotationError::NoEscapeRoot);
            };
            if escape_pubkey.root != root {
                return Err(KeyRotationError::WrongEscapeKey);
            }
            if !escape_pubkey.verify(digest.as_bytes(), escape_sig)
                && !escape_pubkey.verify_shake256(digest.as_bytes(), escape_sig)
            {
                return Err(KeyRotationError::BadEscapeSignature);
            }
        }
    }
    Ok(KeyRecord {
        generation: expected,
        active_pubkey: cert.new_pubkey,
        escape_root,
        escape_signed_only,
    })
}

/// Allocates the next unused FORS signature budget slot (`0..MAX_ESCAPE_SIGNATURES`) for
/// `escape_root`, or refuses with [`KeyRotationError::EscapeSignaturesExhausted`] (`CRYPTO-03`).
pub fn next_escape_sig_nullifier(
    escape_root: &Hash32,
    mut is_spent: impl FnMut(&Hash32) -> bool,
) -> Result<Hash32, KeyRotationError> {
    for slot in 0..MAX_ESCAPE_SIGNATURES {
        let nullifier = escape_sig_use_nullifier(escape_root, slot);
        if !is_spent(&nullifier) {
            return Ok(nullifier);
        }
    }
    Err(KeyRotationError::EscapeSignaturesExhausted)
}

/// Signs a routine rotation of `account` from the key of `outgoing_seed` to the key of
/// `incoming_seed`, as generation `generation`, for epoch `effective_epoch`. Both seeds are
/// wallet seeds ([`crate::keys::account_keypair`]).
pub fn sign_key_rotation(
    chain: &ChainDomain,
    account: &Address,
    generation: u32,
    outgoing_seed: &[u8; 32],
    incoming_seed: &[u8; 32],
    effective_epoch: EpochId,
) -> Result<KeyRotationCert, &'static str> {
    let mut outgoing = crate::keys::account_keypair(outgoing_seed);
    let mut incoming = crate::keys::account_keypair(incoming_seed);
    let previous_pubkey = outgoing.public_key();
    let new_pubkey = incoming.public_key();
    if previous_pubkey == new_pubkey {
        return Err("the new key is the same as the current key");
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        &previous_pubkey,
        &new_pubkey,
        effective_epoch,
    );
    Ok(KeyRotationCert {
        account: *account,
        generation,
        previous_pubkey,
        new_pubkey,
        effective_epoch,
        auth: RotationAuth::OutgoingSpendKey(sign_cert(&mut outgoing, &digest)?),
        new_key_pop_sig: sign_cert(&mut incoming, &digest)?,
    })
}

/// Rotation signing digest binding an explicit `max_fee` cap.
#[allow(clippy::too_many_arguments)]
pub fn key_rotation_digest_with_fee(
    chain: &ChainDomain,
    account: &Address,
    generation: u32,
    previous_pubkey: &PublicKey,
    new_pubkey: &PublicKey,
    effective_epoch: EpochId,
    max_fee: Amount,
) -> Hash32 {
    xcr_crypto::chain_domain_hash(
        "XCR.ACCOUNT.KEY_ROTATION_FEE.V1",
        chain,
        &[
            account.as_bytes(),
            &generation.to_le_bytes(),
            &[previous_pubkey.scheme as u8],
            previous_pubkey.merkle_root.as_bytes(),
            &[new_pubkey.scheme as u8],
            new_pubkey.merkle_root.as_bytes(),
            &effective_epoch.0.to_le_bytes(),
            &max_fee.bits().to_le_bytes(),
        ],
    )
}

/// Signs a rotation of `account` away from `previous_pubkey` under the account's escape key,
/// for when the outgoing key can no longer be trusted to sign.
///
/// Uses the volatile in-memory FORS counter, so it is restricted to tests and the release suite
/// (K-02); production wallets MUST use the durable-reservation variants in `xcr-sdk`.
#[cfg(any(test, feature = "release-suite"))]
pub fn sign_key_rotation_with_escape(
    chain: &ChainDomain,
    account: &Address,
    generation: u32,
    previous_pubkey: &PublicKey,
    escape: &mut ForsFewTimeKeypair,
    incoming_seed: &[u8; 32],
    effective_epoch: EpochId,
) -> Result<KeyRotationCert, &'static str> {
    let mut incoming = crate::keys::account_keypair(incoming_seed);
    let new_pubkey = incoming.public_key();
    if *previous_pubkey == new_pubkey {
        return Err("the new key is the same as the current key");
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        previous_pubkey,
        &new_pubkey,
        effective_epoch,
    );
    Ok(KeyRotationCert {
        account: *account,
        generation,
        previous_pubkey: *previous_pubkey,
        new_pubkey,
        effective_epoch,
        auth: RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig: escape
                .sign(digest.as_bytes())
                .map_err(|_| "FORS escape signature budget exhausted")?,
        },
        new_key_pop_sig: sign_cert(&mut incoming, &digest)?,
    })
}

/// Signs a routine rotation of `account` using explicit stateless post-quantum keypairs
/// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s` `0x07`, `[E-04]`).
pub fn sign_key_rotation_with_keypairs(
    chain: &ChainDomain,
    account: &Address,
    generation: u32,
    outgoing: &mut Keypair,
    incoming: &mut Keypair,
    effective_epoch: EpochId,
) -> Result<KeyRotationCert, &'static str> {
    let previous_pubkey = outgoing.public_key();
    let new_pubkey = incoming.public_key();
    if previous_pubkey == new_pubkey {
        return Err("the new key is the same as the current key");
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        &previous_pubkey,
        &new_pubkey,
        effective_epoch,
    );
    Ok(KeyRotationCert {
        account: *account,
        generation,
        previous_pubkey,
        new_pubkey,
        effective_epoch,
        auth: RotationAuth::OutgoingSpendKey(sign_cert(outgoing, &digest)?),
        new_key_pop_sig: sign_cert(incoming, &digest)?,
    })
}

/// Signs an escape rotation of `account` away from `previous_pubkey` to an explicit stateless
/// post-quantum target keypair `incoming` (e.g., `SLH-DSA-256s` `0x07` post-lattice fallback).
/// Volatile FORS counter: tests and release suite only (`K-02`).
#[cfg(any(test, feature = "release-suite"))]
pub fn sign_key_rotation_with_escape_to_keypair(
    chain: &ChainDomain,
    account: &Address,
    generation: u32,
    previous_pubkey: &PublicKey,
    escape: &mut ForsFewTimeKeypair,
    incoming: &mut Keypair,
    effective_epoch: EpochId,
) -> Result<KeyRotationCert, &'static str> {
    let new_pubkey = incoming.public_key();
    if *previous_pubkey == new_pubkey {
        return Err("the new key is the same as the current key");
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        previous_pubkey,
        &new_pubkey,
        effective_epoch,
    );
    Ok(KeyRotationCert {
        account: *account,
        generation,
        previous_pubkey: *previous_pubkey,
        new_pubkey,
        effective_epoch,
        auth: RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig: escape
                .sign(digest.as_bytes())
                .map_err(|_| "FORS escape signature budget exhausted")?,
        },
        new_key_pop_sig: sign_cert(incoming, &digest)?,
    })
}

fn sign_cert(kp: &mut Keypair, digest: &Hash32) -> Result<Signature, &'static str> {
    kp.sign_self_contained(digest.as_bytes())
        .ok_or("only stateless post-quantum account keys can sign a key change")
}

/// Maximum per-member FORS escape uses permitted under a [`MultisigEscapePolicy`] (`[C-05]`).
pub const MAX_MULTISIG_FORS_ESCAPE_USES: u8 = 4;

/// Deterministic SHAKE256 nullifier slot recording one FORS escape use for a member root
/// inside a [`MultisigEscapePolicy`] (`[C-05]`).
pub fn multisig_fors_use_nullifier(fors_root: &Hash32, slot: u8) -> Hash32 {
    domain_hash_shake256_256(
        "XCR.NULLIFIER.MULTISIG_FORS_USE.V1",
        &[fors_root.as_bytes(), &[slot]],
    )
}

/// Domain tag for [`MultisigEscapePolicy::commitment`].
pub const MULTISIG_ESCAPE_POLICY_TAG: &str = "XCR.MULTISIG.ESCAPE_POLICY.V1";

/// Pure hash-based post-lattice escape key bound inside a [`MultisigEscapePolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeKeyKind {
    /// FORS-SHA256-32x8 (V1) few-time hash-based escape root.
    ForsRoot(Hash32),
    /// Stateless FIPS 205 SLH-DSA-SHAKE-128s/f 32-byte public key.
    SlhDsaKey(Hash32),
    /// Century-hardened FORS-SHAKE256-32x8 (`ForsHashSuite::Shake256V2`) few-time escape root
    /// immune to a Year-150 SHA-256 collision break (`[C-05]`, `[E-06]`).
    ForsShake256Root(Hash32),
    /// Stateless FIPS 205 NIST Level-5 `SLH-DSA-SHAKE-256s` (`0x07`) 32-byte key commitment
    /// (`[C-05]`, `[E-04]`).
    SlhDsa256sKey(Hash32),
}

impl EscapeKeyKind {
    #[inline]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ForsRoot(_) => 1,
            Self::SlhDsaKey(_) => 2,
            Self::ForsShake256Root(_) => 3,
            Self::SlhDsa256sKey(_) => 4,
        }
    }

    #[inline]
    pub const fn root(self) -> Hash32 {
        match self {
            Self::ForsRoot(h)
            | Self::SlhDsaKey(h)
            | Self::ForsShake256Root(h)
            | Self::SlhDsa256sKey(h) => h,
        }
    }

    /// Returns the [`ForsHashSuite`] if this escape key is a FORS few-time root (`None` for
    /// stateless SLH-DSA keys).
    #[inline]
    pub const fn fors_suite(self) -> Option<ForsHashSuite> {
        match self {
            Self::ForsRoot(_) => Some(ForsHashSuite::Sha256V1),
            Self::ForsShake256Root(_) => Some(ForsHashSuite::Shake256V2),
            Self::SlhDsaKey(_) | Self::SlhDsa256sKey(_) => None,
        }
    }
}

/// Single hash-based escape signature share presented against a [`MultisigEscapePolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MultisigEscapeShare {
    /// FORS few-time escape signature matching `EscapeKeyKind::ForsRoot` at `index`.
    Fors {
        index: u8,
        escape_pubkey: ForsFewTimePublicKey,
        escape_sig: ForsFewTimeSignature,
    },
    /// Stateless SLH-DSA signature matching `EscapeKeyKind::SlhDsaKey` at `index`.
    SlhDsa { index: u8, signature: Signature },
}

impl MultisigEscapeShare {
    #[inline]
    pub const fn index(&self) -> u8 {
        match self {
            Self::Fors { index, .. } | Self::SlhDsa { index, .. } => *index,
        }
    }
}

/// Post-lattice escape policy binding a `k`-of-`n` `HybridMultisig` account to one or more
/// pure hash-based (`FORS` / `SLH-DSA`) escape keys with an explicit `escape_threshold`.
///
/// Allows `HybridMultisig` accounts to register a hash-based escape root and execute either
/// routine `k`-of-`n` multisig key rotations or emergency post-lattice escapes to `SlhDsa`,
/// `HybridMlDsa87`, or a replacement `HybridMultisig` policy without barring multisig accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigEscapePolicy {
    pub account: Address,
    pub escape_threshold: u8,
    pub escape_keys: Vec<EscapeKeyKind>,
    pub escape_signed_only: bool,
}

impl MultisigEscapePolicy {
    /// Constructs a canonical [`MultisigEscapePolicy`], sorting `escape_keys` deterministically
    /// and enforcing `1 <= escape_threshold <= escape_keys.len() <= MAX_MULTISIG_MEMBERS` with
    /// distinct, non-zero hash-based roots.
    pub fn new(
        account: Address,
        escape_threshold: u8,
        mut escape_keys: Vec<EscapeKeyKind>,
        escape_signed_only: bool,
    ) -> Option<Self> {
        if escape_threshold == 0
            || usize::from(escape_threshold) > escape_keys.len()
            || escape_keys.len() > MAX_MULTISIG_MEMBERS
        {
            return None;
        }
        if escape_keys.iter().any(|k| k.root() == Hash32::ZERO) {
            return None;
        }
        escape_keys.sort_by(|a, b| {
            a.tag()
                .cmp(&b.tag())
                .then_with(|| a.root().as_bytes().cmp(b.root().as_bytes()))
        });
        if escape_keys.windows(2).any(|w| w[0] == w[1]) {
            return None;
        }
        Some(Self {
            account,
            escape_threshold,
            escape_keys,
            escape_signed_only,
        })
    }

    /// Convenience constructor for a 1-of-1 FORS escape policy on a multisig account.
    pub fn single_fors(
        account: Address,
        fors_root: Hash32,
        escape_signed_only: bool,
    ) -> Option<Self> {
        Self::new(
            account,
            1,
            alloc::vec![EscapeKeyKind::ForsRoot(fors_root)],
            escape_signed_only,
        )
    }

    /// Convenience constructor for a 1-of-1 SLH-DSA escape policy on a multisig account.
    pub fn single_slh_dsa(
        account: Address,
        slh_dsa_pk: Hash32,
        escape_signed_only: bool,
    ) -> Option<Self> {
        Self::new(
            account,
            1,
            alloc::vec![EscapeKeyKind::SlhDsaKey(slh_dsa_pk)],
            escape_signed_only,
        )
    }

    /// Convenience constructor for a 1-of-1 SHAKE256 FORS (`ForsHashSuite::Shake256V2`) escape
    /// policy on a multisig account (`[C-05]`).
    pub fn single_fors_shake256(
        account: Address,
        fors_root: Hash32,
        escape_signed_only: bool,
    ) -> Option<Self> {
        Self::new(
            account,
            1,
            alloc::vec![EscapeKeyKind::ForsShake256Root(fors_root)],
            escape_signed_only,
        )
    }

    /// Convenience constructor for a 1-of-1 NIST Level-5 `SLH-DSA-SHAKE-256s` (`0x07`) escape
    /// policy on a multisig account (`[C-05]`).
    pub fn single_slh_dsa_256s(
        account: Address,
        slh_dsa_256s_commitment: Hash32,
        escape_signed_only: bool,
    ) -> Option<Self> {
        Self::new(
            account,
            1,
            alloc::vec![EscapeKeyKind::SlhDsa256sKey(slh_dsa_256s_commitment)],
            escape_signed_only,
        )
    }

    /// Canonical encoding: `account (32) || threshold (1) || escape_signed_only (1) || n (1) || n * (tag (1) || root (32))`.
    pub fn encode(&self) -> Vec<u8> {
        let count = u8::try_from(self.escape_keys.len()).unwrap_or(u8::MAX);
        let mut out =
            Vec::with_capacity(35usize.saturating_add(usize::from(count).saturating_mul(33)));
        out.extend_from_slice(self.account.as_bytes());
        out.push(self.escape_threshold);
        out.push(u8::from(self.escape_signed_only));
        out.push(count);
        for k in self.escape_keys.iter().take(usize::from(count)) {
            out.push(k.tag());
            out.extend_from_slice(k.root().as_bytes());
        }
        out
    }

    /// Decodes a canonical [`MultisigEscapePolicy`], rejecting non-canonical key order,
    /// duplicates, zero roots, invalid flags, and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 35 {
            return None;
        }
        let account = Address::from_bytes(bytes[0..32].try_into().ok()?);
        let escape_threshold = bytes[32];
        let escape_signed_only = match bytes[33] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let n = usize::from(bytes[34]);
        if n == 0 || n > MAX_MULTISIG_MEMBERS || bytes.len() != 35 + n * 33 {
            return None;
        }
        let mut keys = Vec::with_capacity(n);
        for i in 0..n {
            let off = 35 + i * 33;
            let tag = bytes[off];
            let root = Hash32::from_bytes(bytes[off + 1..off + 33].try_into().ok()?);
            let kind = match tag {
                1 => EscapeKeyKind::ForsRoot(root),
                2 => EscapeKeyKind::SlhDsaKey(root),
                3 => EscapeKeyKind::ForsShake256Root(root),
                4 => EscapeKeyKind::SlhDsa256sKey(root),
                _ => return None,
            };
            keys.push(kind);
        }
        let canonical = Self::new(account, escape_threshold, keys.clone(), escape_signed_only)?;
        (canonical.escape_keys == keys).then_some(canonical)
    }

    /// Canonical 32-byte commitment stored in [`KeyRecord::escape_root`].
    pub fn commitment(&self) -> Hash32 {
        domain_hash(MULTISIG_ESCAPE_POLICY_TAG, &[&self.encode()])
    }

    /// Verifies exactly `escape_threshold` strictly ascending distinct hash-based escape shares
    /// over `digest` (supporting FORS V1 SHA-256, FORS V2 SHAKE256, SLH-DSA-128s/f, and NIST
    /// Level-5 `SLH-DSA-256s` `0x07`).
    #[must_use]
    pub fn verify_escape_shares(&self, digest: &Hash32, shares: &[MultisigEscapeShare]) -> bool {
        if shares.len() != usize::from(self.escape_threshold) {
            return false;
        }
        if !shares.windows(2).all(|w| w[0].index() < w[1].index()) {
            return false;
        }
        for share in shares {
            let Some(&kind) = self.escape_keys.get(usize::from(share.index())) else {
                return false;
            };
            let ok = match (kind, share) {
                (
                    EscapeKeyKind::ForsRoot(expected_root),
                    MultisigEscapeShare::Fors {
                        escape_pubkey,
                        escape_sig,
                        ..
                    },
                ) => {
                    escape_pubkey.root == expected_root
                        && escape_pubkey.verify(digest.as_bytes(), escape_sig)
                }
                (
                    EscapeKeyKind::ForsShake256Root(expected_root),
                    MultisigEscapeShare::Fors {
                        escape_pubkey,
                        escape_sig,
                        ..
                    },
                ) => {
                    escape_pubkey.root == expected_root
                        && escape_pubkey.verify_shake256(digest.as_bytes(), escape_sig)
                }
                (
                    EscapeKeyKind::SlhDsaKey(pk_root),
                    MultisigEscapeShare::SlhDsa { signature, .. },
                ) => {
                    let pk = PublicKey {
                        scheme: SignatureScheme::SlhDsa,
                        merkle_root: pk_root,
                    };
                    pk.verify(digest.as_bytes(), signature)
                }
                (
                    EscapeKeyKind::SlhDsa256sKey(pk_commitment),
                    MultisigEscapeShare::SlhDsa { signature, .. },
                ) => {
                    let pk = PublicKey {
                        scheme: SignatureScheme::SlhDsa256s,
                        merkle_root: pk_commitment,
                    };
                    pk.verify(digest.as_bytes(), signature)
                }
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        true
    }

    /// Extracts all deterministic FORS escape-use and revealed-leaf nullifiers for `shares`
    /// over `digest` (`[C-05]`).
    ///
    /// For every FORS share (`ForsRoot` or `ForsShake256Root`), emits:
    /// 1. The single escape-use nullifier ([`fors_escape_use_nullifier`]).
    /// 2. All `32` per-tree revealed leaf nullifiers ([`fors_signature_leaf_nullifiers`]).
    ///
    /// Stateless `SLH-DSA` (`128s`/`128f`/`256s`) shares emit no FORS nullifiers. Returns `None`
    /// if `shares` violates threshold/ordering or any share does not match its policy key.
    pub fn escape_nullifiers(
        &self,
        digest: &Hash32,
        shares: &[MultisigEscapeShare],
    ) -> Option<Vec<Hash32>> {
        if shares.len() != usize::from(self.escape_threshold) {
            return None;
        }
        if !shares.windows(2).all(|w| w[0].index() < w[1].index()) {
            return None;
        }
        let mut out = Vec::new();
        for share in shares {
            let &kind = self.escape_keys.get(usize::from(share.index()))?;
            match (kind, share) {
                (
                    EscapeKeyKind::ForsRoot(expected_root)
                    | EscapeKeyKind::ForsShake256Root(expected_root),
                    MultisigEscapeShare::Fors {
                        escape_pubkey,
                        escape_sig,
                        ..
                    },
                ) => {
                    if escape_pubkey.root != expected_root {
                        return None;
                    }
                    let suite = kind.fors_suite()?;
                    out.push(fors_escape_use_nullifier(
                        &expected_root,
                        &escape_sig.pub_seed,
                        digest.as_bytes(),
                        suite,
                    ));
                    out.extend_from_slice(&fors_signature_leaf_nullifiers(
                        &expected_root,
                        &escape_sig.pub_seed,
                        digest.as_bytes(),
                        suite,
                    ));
                }
                (
                    EscapeKeyKind::SlhDsaKey(_) | EscapeKeyKind::SlhDsa256sKey(_),
                    MultisigEscapeShare::SlhDsa { .. },
                ) => {}
                _ => return None,
            }
        }
        Some(out)
    }

    /// Verifies `shares` over `digest` AND enforces FORS reuse protection against `is_spent`
    /// (`[C-05]`).
    ///
    /// Rejects with [`KeyRotationError::ForsEscapeNullifierReused`] if any FORS escape-use or
    /// revealed-leaf nullifier is already spent, and rejects with
    /// [`KeyRotationError::EscapeSignaturesExhausted`] if any participating FORS member has
    /// exhausted its [`MAX_MULTISIG_FORS_ESCAPE_USES`] (`4`) budget slots.
    ///
    /// Returns the complete deterministic list of nullifiers (FORS escape-use, revealed leaves,
    /// and per-member budget slot nullifiers) that the caller MUST record in `spent_nullifiers`
    /// atomically upon committing the rotation.
    pub fn verify_escape_shares_with_nullifiers(
        &self,
        digest: &Hash32,
        shares: &[MultisigEscapeShare],
        mut is_spent: impl FnMut(&Hash32) -> bool,
    ) -> Result<Vec<Hash32>, KeyRotationError> {
        if !self.verify_escape_shares(digest, shares) {
            return Err(KeyRotationError::BadEscapeSignature);
        }
        let mut nullifiers = self
            .escape_nullifiers(digest, shares)
            .ok_or(KeyRotationError::BadEscapeSignature)?;
        for nf in &nullifiers {
            if is_spent(nf) {
                return Err(KeyRotationError::ForsEscapeNullifierReused);
            }
        }
        for share in shares {
            let Some(&kind) = self.escape_keys.get(usize::from(share.index())) else {
                return Err(KeyRotationError::BadEscapeSignature);
            };
            if kind.fors_suite().is_some() {
                let root = kind.root();
                let mut allocated = None;
                for slot in 0..MAX_MULTISIG_FORS_ESCAPE_USES {
                    let slot_nf = multisig_fors_use_nullifier(&root, slot);
                    if !is_spent(&slot_nf) {
                        allocated = Some(slot_nf);
                        break;
                    }
                }
                let slot_nf = allocated.ok_or(KeyRotationError::EscapeSignaturesExhausted)?;
                nullifiers.push(slot_nf);
            }
        }
        Ok(nullifiers)
    }

    /// Returns the canonical indices of every FORS escape member (`ForsRoot` and
    /// `ForsShake256Root`) in [`Self::escape_keys`] in strictly ascending order.
    pub fn fors_member_indices(&self) -> Vec<u8> {
        let mut indices = Vec::new();
        for (idx, kind) in self.escape_keys.iter().enumerate() {
            if kind.fors_suite().is_some() {
                indices.push(idx as u8);
            }
        }
        indices
    }

    /// Verifies that `pops` provides a valid FORS Proof-of-Possession signature for EVERY FORS
    /// member root (`EscapeKeyKind::ForsRoot` and `EscapeKeyKind::ForsShake256Root`) in
    /// [`Self::escape_keys`], bound to `(chain, self.account, member_root)` and matching the
    /// exact [`ForsHashSuite`] of each member.
    ///
    /// Rejects missing FORS members, non-canonical or duplicate `member_index`, PoP attached to a
    /// non-FORS (`SlhDsaKey` / `SlhDsa256sKey`) member, wrong FORS hash suite, or invalid signature.
    /// Policies with zero FORS members succeed iff `pops.is_empty()`.
    #[must_use]
    pub fn verify_fors_member_pops(
        &self,
        chain: &ChainDomain,
        pops: &[MultisigEscapeMemberPop],
    ) -> bool {
        let expected_indices = self.fors_member_indices();
        if pops.len() != expected_indices.len() {
            return false;
        }
        for (pop, expected_idx) in pops.iter().zip(expected_indices.iter().copied()) {
            if pop.member_index != expected_idx {
                return false;
            }
            let Some(&kind) = self.escape_keys.get(usize::from(expected_idx)) else {
                return false;
            };
            let Some(suite) = kind.fors_suite() else {
                return false;
            };
            if !verify_escape_root_pop_for_suite(
                chain,
                &self.account,
                &kind.root(),
                suite,
                &pop.pop_sig_bytes,
            ) {
                return false;
            }
        }
        true
    }
}

/// Wire magic prefix for a multisig escape registration signature carrying per-member FORS
/// Proof-of-Possession signatures (`S1-01`):
/// `XCRPOP01 (8 B) || u32_le(multisig_sig_len) || multisig_sig || u32_le(pop_bundle_len) || pop_bundle`.
pub const MULTISIG_ESCAPE_POP_MAGIC: [u8; 8] = *b"XCRPOP01";

/// Maximum encoded size of a multisig escape registration `XCRPOP01` envelope carrying up to
/// [`MAX_MULTISIG_MEMBERS`] FORS member Proof-of-Possession signatures.
pub const MAX_MULTISIG_ESCAPE_POP_ENVELOPE_BYTES: usize = MAX_MULTISIG_AGILE_SIGNATURE_BYTES
    + 16
    + 1
    + MAX_MULTISIG_MEMBERS * (5 + FORS_VERSIONED_SIGNATURE_BYTES);

/// Proof-of-Possession signature proving ownership of the FORS member root at `member_index`
/// inside a [`MultisigEscapePolicy`] (`S1-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigEscapeMemberPop {
    /// Canonical index in [`MultisigEscapePolicy::escape_keys`].
    pub member_index: u8,
    /// Encoded FORS signature (`9,248 B` for V1 SHA-256 or `9,249 B` versioned for V2 SHAKE256)
    /// over [`escape_root_pop_digest`] for `(chain, policy.account, member_root)`.
    pub pop_sig_bytes: Vec<u8>,
}

/// Encodes a canonical per-member FORS PoP bundle (`u8(count) || count * (u8(member_index) ||
/// u32_le(sig_len) || pop_sig_bytes)`), requiring strictly ascending `member_index` and exact
/// FORS signature lengths (`9,248 B` or `9,249 B`).
#[must_use]
pub fn encode_multisig_escape_pop_bundle(pops: &[MultisigEscapeMemberPop]) -> Option<Vec<u8>> {
    if pops.len() > MAX_MULTISIG_MEMBERS {
        return None;
    }
    if !pops
        .windows(2)
        .all(|w| w[0].member_index < w[1].member_index)
    {
        return None;
    }
    let mut total = 1usize;
    for pop in pops {
        if usize::from(pop.member_index) >= MAX_MULTISIG_MEMBERS {
            return None;
        }
        let len = pop.pop_sig_bytes.len();
        if len != FORS_SIGNATURE_BYTES && len != FORS_VERSIONED_SIGNATURE_BYTES {
            return None;
        }
        total = total.checked_add(5)?.checked_add(len)?;
    }
    let count = u8::try_from(pops.len()).ok()?;
    let mut out = Vec::with_capacity(total);
    out.push(count);
    for pop in pops {
        out.push(pop.member_index);
        let sig_len = u32::try_from(pop.pop_sig_bytes.len()).ok()?;
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&pop.pop_sig_bytes);
    }
    Some(out)
}

/// Decodes a canonical per-member FORS PoP bundle produced by [`encode_multisig_escape_pop_bundle`].
/// Never panics on untrusted bytes; rejects unsorted/duplicate indices, invalid lengths, and
/// trailing bytes.
#[must_use]
pub fn decode_multisig_escape_pop_bundle(raw: &[u8]) -> Option<Vec<MultisigEscapeMemberPop>> {
    let count = usize::from(*raw.first()?);
    if count > MAX_MULTISIG_MEMBERS {
        return None;
    }
    let mut pos = 1usize;
    let mut out = Vec::with_capacity(count);
    let mut prev_idx: Option<u8> = None;
    for _ in 0..count {
        let member_index = *raw.get(pos)?;
        pos = pos.checked_add(1)?;
        if usize::from(member_index) >= MAX_MULTISIG_MEMBERS {
            return None;
        }
        if let Some(prev) = prev_idx
            && member_index <= prev
        {
            return None;
        }
        prev_idx = Some(member_index);
        let sig_len = u32::from_le_bytes(raw.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos = pos.checked_add(4)?;
        if sig_len != FORS_SIGNATURE_BYTES && sig_len != FORS_VERSIONED_SIGNATURE_BYTES {
            return None;
        }
        let end = pos.checked_add(sig_len)?;
        let pop_sig_bytes = raw.get(pos..end)?.to_vec();
        pos = end;
        out.push(MultisigEscapeMemberPop {
            member_index,
            pop_sig_bytes,
        });
    }
    if pos != raw.len() {
        return None;
    }
    Some(out)
}

/// Encodes `(multisig_sig, member_pops)` into the canonical `XCRPOP01` envelope carried in
/// `RegisterMultisigEscapePolicy::multisig_sig_bytes` (`S1-01`).
#[must_use]
pub fn encode_multisig_escape_reg_sig_with_pops(
    multisig_sig: &[u8],
    member_pops: &[MultisigEscapeMemberPop],
) -> Option<Vec<u8>> {
    if multisig_sig.is_empty() || multisig_sig.len() > MAX_MULTISIG_AGILE_SIGNATURE_BYTES {
        return None;
    }
    let bundle = encode_multisig_escape_pop_bundle(member_pops)?;
    let total = 8usize
        .checked_add(4)?
        .checked_add(multisig_sig.len())?
        .checked_add(4)?
        .checked_add(bundle.len())?;
    if total > MAX_MULTISIG_ESCAPE_POP_ENVELOPE_BYTES {
        return None;
    }
    let sig_len = u32::try_from(multisig_sig.len()).ok()?;
    let bundle_len = u32::try_from(bundle.len()).ok()?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MULTISIG_ESCAPE_POP_MAGIC);
    out.extend_from_slice(&sig_len.to_le_bytes());
    out.extend_from_slice(multisig_sig);
    out.extend_from_slice(&bundle_len.to_le_bytes());
    out.extend_from_slice(&bundle);
    Some(out)
}

/// Decodes a canonical `XCRPOP01` `(multisig_sig, member_pops)` envelope produced by
/// [`encode_multisig_escape_reg_sig_with_pops`] (`S1-01`). Never panics on untrusted bytes and
/// rejects trailing bytes.
#[must_use]
pub fn decode_multisig_escape_reg_sig_with_pops(
    raw: &[u8],
) -> Option<(&[u8], Vec<MultisigEscapeMemberPop>)> {
    if raw.len() < 17
        || raw.len() > MAX_MULTISIG_ESCAPE_POP_ENVELOPE_BYTES
        || raw.get(..8)? != MULTISIG_ESCAPE_POP_MAGIC.as_slice()
    {
        return None;
    }
    let sig_len = u32::from_le_bytes(raw.get(8..12)?.try_into().ok()?) as usize;
    if sig_len == 0 || sig_len > MAX_MULTISIG_AGILE_SIGNATURE_BYTES {
        return None;
    }
    let sig_end = 12usize.checked_add(sig_len)?;
    let multisig_sig = raw.get(12..sig_end)?;
    let bundle_len_end = sig_end.checked_add(4)?;
    let bundle_len =
        u32::from_le_bytes(raw.get(sig_end..bundle_len_end)?.try_into().ok()?) as usize;
    let bundle_end = bundle_len_end.checked_add(bundle_len)?;
    if bundle_end != raw.len() || bundle_len == 0 {
        return None;
    }
    let pops = decode_multisig_escape_pop_bundle(raw.get(bundle_len_end..bundle_end)?)?;
    Some((multisig_sig, pops))
}

/// Registers a [`MultisigEscapePolicy`] for a `HybridMultisig` account, verified by a `k`-of-`n`
/// multisig signature over [`escape_root_register_digest_for`] committing to
/// `policy.commitment()`.
///
/// For policies containing any FORS escape root (`ForsRoot` or `ForsShake256Root`), callers MUST
/// enforce per-member FORS Proof-of-Possession via [`check_multisig_escape_registration_with_pops`]
/// or [`check_multisig_escape_registration_with_pop_envelope`] before claiming global root markers
/// (`S1-01`).
#[allow(clippy::too_many_arguments)]
pub fn check_multisig_escape_registration(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
    policy: &MultisigEscapePolicy,
    fee: Amount,
    multisig_sig_bytes: &[u8],
) -> Result<KeyRecord, EscapeRootError> {
    if presented_pubkey.scheme != SignatureScheme::HybridMultisig {
        return Err(EscapeRootError::NotTheActiveKey);
    }
    if policy.account != *account {
        return Err(EscapeRootError::InvalidEscapeRoot);
    }
    let validated =
        MultisigEscapePolicy::decode(&policy.encode()).ok_or(EscapeRootError::InvalidEscapeRoot)?;
    let commitment = validated.commitment();
    check_escape_root_registration(
        chain,
        account,
        current_key_record,
        presented_pubkey,
        &commitment,
        fee,
        validated.escape_signed_only,
        multisig_sig_bytes,
    )
}

/// [`check_multisig_escape_registration`] plus mandatory per-member FORS Proof-of-Possession
/// verification for EVERY `EscapeKeyKind::ForsRoot` and `EscapeKeyKind::ForsShake256Root` member
/// in `policy.escape_keys` (`S1-01`), preventing an attacker from front-running and burning a
/// victim's global FORS escape-root claim marker.
#[allow(clippy::too_many_arguments)]
pub fn check_multisig_escape_registration_with_pops(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
    policy: &MultisigEscapePolicy,
    fee: Amount,
    multisig_sig_bytes: &[u8],
    member_pops: &[MultisigEscapeMemberPop],
) -> Result<KeyRecord, EscapeRootError> {
    let record = check_multisig_escape_registration(
        chain,
        account,
        current_key_record,
        presented_pubkey,
        policy,
        fee,
        multisig_sig_bytes,
    )?;
    let validated =
        MultisigEscapePolicy::decode(&policy.encode()).ok_or(EscapeRootError::InvalidEscapeRoot)?;
    if !validated.verify_fors_member_pops(chain, member_pops) {
        return Err(EscapeRootError::BadEscapePop);
    }
    Ok(record)
}

/// Verifies a [`MultisigEscapePolicy`] registration whose `sig_or_pop_envelope` carries an
/// `XCRPOP01` envelope ([`encode_multisig_escape_reg_sig_with_pops`]) containing per-member FORS
/// PoP signatures (`S1-01`).
///
/// - If `policy` contains ANY FORS member (`ForsRoot` or `ForsShake256Root`), a valid `XCRPOP01`
///   envelope with a matching PoP for EVERY FORS member is mandatory; raw signatures fail closed
///   with [`EscapeRootError::BadEscapePop`].
/// - If `policy` contains ONLY stateless `SLH-DSA` keys, either a valid `XCRPOP01` envelope with
///   zero PoPs or a plain `multisig_sig_bytes` is accepted.
#[allow(clippy::too_many_arguments)]
pub fn check_multisig_escape_registration_with_pop_envelope(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
    policy: &MultisigEscapePolicy,
    fee: Amount,
    sig_or_pop_envelope: &[u8],
) -> Result<KeyRecord, EscapeRootError> {
    if sig_or_pop_envelope.starts_with(&MULTISIG_ESCAPE_POP_MAGIC) {
        let (multisig_sig, member_pops) =
            decode_multisig_escape_reg_sig_with_pops(sig_or_pop_envelope)
                .ok_or(EscapeRootError::BadEscapePop)?;
        check_multisig_escape_registration_with_pops(
            chain,
            account,
            current_key_record,
            presented_pubkey,
            policy,
            fee,
            multisig_sig,
            &member_pops,
        )
    } else if policy.escape_keys.iter().any(|k| k.fors_suite().is_some()) {
        Err(EscapeRootError::BadEscapePop)
    } else {
        check_multisig_escape_registration_with_pops(
            chain,
            account,
            current_key_record,
            presented_pubkey,
            policy,
            fee,
            sig_or_pop_envelope,
            &[],
        )
    }
}

/// Verifies an emergency post-lattice escape rotation of a `HybridMultisig` account authorized by
/// its registered [`MultisigEscapePolicy`] (`FORS` V1/V2 and/or `SLH-DSA` 128s/f/256s threshold
/// shares), enforcing FORS one-time leaf/escape-use nullifiers and per-member use limits against
/// `is_spent` (`[C-05]`).
///
/// Returns `(new_key_record, nullifiers_to_record)`. Production state-transition callers MUST use
/// this function (and record every returned nullifier in `spent_nullifiers`) rather than the
/// stateless [`check_multisig_escape_rotation`] helper.
#[allow(clippy::too_many_arguments)]
pub fn check_multisig_escape_rotation_with_nullifiers(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    previous_pubkey: &PublicKey,
    new_pubkey: &PublicKey,
    generation: u32,
    effective_epoch: EpochId,
    seal_epoch: EpochId,
    limits: &RotationLimits<'_>,
    policy: &MultisigEscapePolicy,
    escape_shares: &[MultisigEscapeShare],
    new_key_pop_sig: &Signature,
    is_spent: impl FnMut(&Hash32) -> bool,
) -> Result<(KeyRecord, Vec<Hash32>), KeyRotationError> {
    if policy.account != *account {
        return Err(KeyRotationError::WrongAccount);
    }
    let stored_generation = current_key_record.map_or(0, |r| r.generation);
    let expected = stored_generation
        .checked_add(1)
        .ok_or(KeyRotationError::GenerationExhausted)?;
    if generation != expected {
        return Err(KeyRotationError::WrongGeneration {
            expected,
            got: generation,
        });
    }
    if !authorised_spend_key(account, current_key_record, previous_pubkey) {
        return Err(KeyRotationError::NotTheActiveKey);
    }
    if *new_pubkey == *previous_pubkey {
        return Err(KeyRotationError::SameKey);
    }
    if !limits.allowed_new_schemes.contains(&new_pubkey.scheme) || !new_pubkey.scheme.is_pq_safe() {
        return Err(KeyRotationError::SchemeNotAllowed);
    }
    let effective = effective_epoch.0;
    if effective > seal_epoch.0.saturating_add(limits.max_future_epochs) {
        return Err(KeyRotationError::NotYetValid {
            effective_epoch: effective,
            seal_epoch: seal_epoch.0,
        });
    }
    if seal_epoch.0 > effective.saturating_add(limits.max_age_epochs) {
        return Err(KeyRotationError::Expired {
            effective_epoch: effective,
            seal_epoch: seal_epoch.0,
        });
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        previous_pubkey,
        new_pubkey,
        effective_epoch,
    );
    if !new_pubkey.verify(digest.as_bytes(), new_key_pop_sig) {
        return Err(KeyRotationError::NoProofOfPossession);
    }
    let Some(stored_root) = current_key_record.and_then(|r| r.escape_root) else {
        return Err(KeyRotationError::NoEscapeRoot);
    };
    let Some(validated) = MultisigEscapePolicy::decode(&policy.encode()) else {
        return Err(KeyRotationError::WrongEscapeKey);
    };
    if validated.commitment() != stored_root {
        return Err(KeyRotationError::WrongEscapeKey);
    }
    let nullifiers =
        validated.verify_escape_shares_with_nullifiers(&digest, escape_shares, is_spent)?;
    Ok((
        KeyRecord {
            generation: expected,
            active_pubkey: *new_pubkey,
            escape_root: Some(stored_root),
            escape_signed_only: current_key_record.is_some_and(|r| r.escape_signed_only),
        },
        nullifiers,
    ))
}

/// Stateless verification helper for an emergency post-lattice escape rotation of a
/// `HybridMultisig` account authorized by its registered [`MultisigEscapePolicy`].
///
/// Consensus callers MUST prefer [`check_multisig_escape_rotation_with_nullifiers`] to enforce
/// FORS one-time leaf/escape nullifier tracking across rotations.
#[allow(clippy::too_many_arguments)]
pub fn check_multisig_escape_rotation(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    previous_pubkey: &PublicKey,
    new_pubkey: &PublicKey,
    generation: u32,
    effective_epoch: EpochId,
    seal_epoch: EpochId,
    limits: &RotationLimits<'_>,
    policy: &MultisigEscapePolicy,
    escape_shares: &[MultisigEscapeShare],
    new_key_pop_sig: &Signature,
) -> Result<KeyRecord, KeyRotationError> {
    check_multisig_escape_rotation_with_nullifiers(
        chain,
        account,
        current_key_record,
        previous_pubkey,
        new_pubkey,
        generation,
        effective_epoch,
        seal_epoch,
        limits,
        policy,
        escape_shares,
        new_key_pop_sig,
        |_| false,
    )
    .map(|(record, _)| record)
}

mod escape_root;
#[cfg(any(test, feature = "release-suite"))]
pub use escape_root::sign_escape_root_replace;
pub use escape_root::{
    ESCAPE_KEY_SHAKE256_TAG, ESCAPE_KEY_TAG, ESCAPE_ROOT_REPLACE_TAG, EscapeRootError,
    MAX_ESCAPE_SIGNATURES, SignedEscapeRootReplace, check_escape_root_registration,
    check_escape_root_registration_with_pop, check_escape_root_replacement,
    check_escape_root_replacement_with_pop, escape_keypair, escape_keypair_shake256,
    escape_root_pop_digest, escape_root_register_digest, escape_root_register_digest_for,
    escape_root_replace_digest, escape_sig_use_nullifier, sign_escape_root_pop,
    sign_escape_root_pop_durable, sign_escape_root_register, sign_escape_root_replace_durable,
    verify_escape_root_pop, verify_escape_root_pop_for_suite,
};
#[cfg(any(test, feature = "release-suite"))]
use xcr_crypto::ForsFewTimeKeypair;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{ACCOUNT_SCHEME, account_keypair};
    use xcr_primitives::Amount;

    const S0: [u8; 32] = [0x11; 32];
    const S1: [u8; 32] = [0x22; 32];
    const S2: [u8; 32] = [0x33; 32];
    const THIEF: [u8; 32] = [0x66; 32];
    const E: EpochId = EpochId(1_000);

    const LIMITS: RotationLimits<'static> = RotationLimits {
        max_future_epochs: 2,
        max_age_epochs: 100,
        allowed_new_schemes: &[ACCOUNT_SCHEME],
        escape_signed_only: false,
    };

    fn pk(seed: &[u8; 32]) -> PublicKey {
        account_keypair(seed).public_key()
    }

    fn account() -> Address {
        pk(&S0).to_address()
    }

    fn rec(generation: u32, seed: &[u8; 32]) -> KeyRecord {
        KeyRecord {
            generation,
            active_pubkey: pk(seed),
            escape_root: None,
            escape_signed_only: false,
        }
    }

    fn rotate(
        record: Option<&KeyRecord>,
        cert: &KeyRotationCert,
        epoch: u64,
    ) -> Result<KeyRecord, KeyRotationError> {
        check_key_rotation(
            &crate::TEST_CHAIN,
            &account(),
            record,
            cert,
            EpochId(epoch),
            &LIMITS,
        )
    }

    #[test]
    fn the_single_predicate() {
        let a = account();
        // No record: the key that hashes to the address, and no other.
        assert!(authorised_spend_key(&a, None, &pk(&S0)));
        assert!(!authorised_spend_key(&a, None, &pk(&S1)));
        // A record: its active key, and no other. The first key no longer counts.
        let r1 = rec(1, &S1);
        assert!(authorised_spend_key(&a, Some(&r1), &pk(&S1)));
        assert!(!authorised_spend_key(&a, Some(&r1), &pk(&S0)));
        assert!(!authorised_spend_key(&a, Some(&r1), &pk(&S2)));
        // The new key hashes to another address. With no record there it controls that
        // address, as any key does; it never controls a third one.
        let b = pk(&S1).to_address();
        assert!(authorised_spend_key(&b, None, &pk(&S1)));
        assert!(!authorised_spend_key(
            &Address::from_bytes([7; 32]),
            None,
            &pk(&S1)
        ));
        // Rotated back to the first key: it counts again, through the record.
        assert!(authorised_spend_key(&a, Some(&rec(2, &S0)), &pk(&S0)));
        // A generation-0 record (escape root only) keeps the first key.
        assert!(authorised_spend_key(&a, Some(&rec(0, &S0)), &pk(&S0)));
        assert!(!authorised_spend_key(&a, Some(&rec(0, &S0)), &pk(&S1)));
        // Same root under another scheme is another key.
        let twin = PublicKey {
            scheme: SignatureScheme::AccountSchnorr25519,
            merkle_root: pk(&S1).merkle_root,
        };
        assert!(!authorised_spend_key(&a, Some(&r1), &twin));

        // The signature check built on it.
        let digest = Hash32::from_bytes([5; 32]);
        let mut old = account_keypair(&S0);
        let mut new = account_keypair(&S1);
        let old_sig = crate::keys::sign_self_contained(&mut old, digest.as_bytes());
        let new_sig = crate::keys::sign_self_contained(&mut new, digest.as_bytes());
        assert!(verify_account_sig(&a, None, &pk(&S0), &digest, &old_sig));
        // After rotation a perfectly good signature by the first key is refused...
        assert!(!verify_account_sig(
            &a,
            Some(&r1),
            &pk(&S0),
            &digest,
            &old_sig
        ));
        // ...and the new key's is accepted, for that digest only.
        assert!(verify_account_sig(
            &a,
            Some(&r1),
            &pk(&S1),
            &digest,
            &new_sig
        ));
        assert!(!verify_account_sig(
            &a,
            Some(&r1),
            &pk(&S1),
            &Hash32::from_bytes([6; 32]),
            &new_sig
        ));
        assert!(!verify_account_sig(
            &a,
            Some(&r1),
            &pk(&S1),
            &digest,
            &old_sig
        ));
        assert!(!verify_account_sig(&a, Some(&r1), &pk(&S1), &digest, &[]));
    }

    #[test]
    fn first_and_later_rotations() {
        let a = account();
        let c1 = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        // The rule agrees with the certificate's own check.
        assert!(c1.verify(&crate::TEST_CHAIN, 1, &pk(&S0), None));
        let r1 = rotate(None, &c1, 1_000).unwrap();
        assert_eq!(r1, rec(1, &S1));
        // The same from a generation-0 record.
        assert_eq!(rotate(Some(&rec(0, &S0)), &c1, 1_000), Ok(rec(1, &S1)));
        let c2 = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S1, &S2, E).unwrap();
        let r2 = rotate(Some(&r1), &c2, 1_000).unwrap();
        assert_eq!(r2, rec(2, &S2));
        // Back to the first key is allowed, as a new generation.
        let c3 = sign_key_rotation(&crate::TEST_CHAIN, &a, 3, &S2, &S0, E).unwrap();
        assert_eq!(rotate(Some(&r2), &c3, 1_000), Ok(rec(3, &S0)));
    }

    #[test]
    fn a_certificate_cannot_be_replayed_or_reordered() {
        let a = account();
        let c1 = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        let r1 = rotate(None, &c1, 1_000).unwrap();
        // The same certificate again.
        assert_eq!(
            rotate(Some(&r1), &c1, 1_000),
            Err(KeyRotationError::WrongGeneration {
                expected: 2,
                got: 1
            })
        );
        // The account went S0 -> S1 -> S0. The first certificate (S0 -> S1) starts from the
        // key that is active again, but its generation is spent.
        let c2 = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S1, &S0, E).unwrap();
        let r2 = rotate(Some(&r1), &c2, 1_000).unwrap();
        assert_eq!(r2.active_pubkey, pk(&S0));
        assert_eq!(
            rotate(Some(&r2), &c1, 1_000),
            Err(KeyRotationError::WrongGeneration {
                expected: 3,
                got: 1
            })
        );
        // Relabelled with the generation that would fit: the signatures no longer cover it.
        let mut relabelled = c1.clone();
        relabelled.generation = 3;
        assert_eq!(
            rotate(Some(&r2), &relabelled, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
        // Skipping ahead, and generation 0.
        let c5 = sign_key_rotation(&crate::TEST_CHAIN, &a, 5, &S0, &S1, E).unwrap();
        assert!(matches!(
            rotate(None, &c5, 1_000),
            Err(KeyRotationError::WrongGeneration {
                expected: 1,
                got: 5
            })
        ));
        let c0 = sign_key_rotation(&crate::TEST_CHAIN, &a, 0, &S0, &S1, E).unwrap();
        assert!(matches!(
            rotate(None, &c0, 1_000),
            Err(KeyRotationError::WrongGeneration {
                expected: 1,
                got: 0
            })
        ));
        // The last generation there is.
        let full = rec(u32::MAX, &S0);
        let c = sign_key_rotation(&crate::TEST_CHAIN, &a, u32::MAX, &S0, &S1, E).unwrap();
        assert_eq!(
            rotate(Some(&full), &c, 1_000),
            Err(KeyRotationError::GenerationExhausted)
        );
        // A certificate for another account with the same keys.
        let other = Address::from_bytes([9; 32]);
        let foreign = sign_key_rotation(&crate::TEST_CHAIN, &other, 1, &S0, &S1, E).unwrap();
        assert_eq!(
            rotate(None, &foreign, 1_000),
            Err(KeyRotationError::WrongAccount)
        );
        let mut moved = foreign.clone();
        moved.account = a;
        assert_eq!(
            rotate(None, &moved, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
    }

    #[test]
    fn the_outgoing_key_must_be_the_active_key() {
        let a = account();
        let r1 = rec(1, &S1);
        // The first key tries to rotate again after it was rotated away: a stolen old key
        // cannot take the account back.
        let stale = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S0, &THIEF, E).unwrap();
        assert_eq!(
            rotate(Some(&r1), &stale, 1_000),
            Err(KeyRotationError::NotTheActiveKey)
        );
        // A stranger's key as the outgoing key, with or without a record.
        let stranger = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &THIEF, &S2, E).unwrap();
        assert_eq!(
            rotate(None, &stranger, 1_000),
            Err(KeyRotationError::NotTheActiveKey)
        );
        let stranger2 = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &THIEF, &S2, E).unwrap();
        assert_eq!(
            rotate(Some(&r1), &stranger2, 1_000),
            Err(KeyRotationError::NotTheActiveKey)
        );
        // The thief names the real active key as outgoing but signs with their own.
        let mut forged = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S1, &THIEF, E).unwrap();
        let digest =
            KeyRotationCert::signing_digest(&crate::TEST_CHAIN, &a, 2, &pk(&S1), &pk(&THIEF), E);
        forged.auth = RotationAuth::OutgoingSpendKey(
            account_keypair(&THIEF)
                .sign_publishing_key_bundle(digest.as_bytes())
                .unwrap(),
        );
        assert_eq!(
            rotate(Some(&r1), &forged, 1_000),
            Err(KeyRotationError::BadOutgoingSignature)
        );
        // The incoming key's own signature offered as the outgoing key's.
        let mut doubled = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S1, &THIEF, E).unwrap();
        doubled.auth = RotationAuth::OutgoingSpendKey(doubled.new_key_pop_sig.clone());
        assert_eq!(
            rotate(Some(&r1), &doubled, 1_000),
            Err(KeyRotationError::BadOutgoingSignature)
        );
    }

    #[test]
    fn the_incoming_key_must_prove_possession_and_be_allowed() {
        let a = account();
        // Rotating to a key the signer does not hold: the outgoing key signs, and the
        // "proof" is the outgoing key's signature again.
        let mut no_pop = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        let RotationAuth::OutgoingSpendKey(out_sig) = no_pop.auth.clone() else {
            unreachable!()
        };
        no_pop.new_key_pop_sig = out_sig;
        assert_eq!(
            rotate(None, &no_pop, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
        // The incoming key swapped after signing.
        let mut swapped = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        swapped.new_pubkey = pk(&THIEF);
        assert_eq!(
            rotate(None, &swapped, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
        // The same key in and out.
        assert!(sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S0, E).is_err());
        let mut same = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        same.new_pubkey = pk(&S0);
        assert_eq!(rotate(None, &same, 1_000), Err(KeyRotationError::SameKey));
        // An incoming key of a scheme the network does not accept for accounts.
        let mut weak = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        weak.new_pubkey.scheme = SignatureScheme::AccountSchnorr25519;
        assert_eq!(
            rotate(None, &weak, 1_000),
            Err(KeyRotationError::SchemeNotAllowed)
        );
        let none = RotationLimits {
            allowed_new_schemes: &[],
            ..LIMITS
        };
        let good = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        assert_eq!(
            check_key_rotation(&crate::TEST_CHAIN, &a, None, &good, E, &none),
            Err(KeyRotationError::SchemeNotAllowed)
        );
    }

    #[test]
    fn the_epoch_window_has_two_exact_edges() {
        let a = account();
        let c = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        // Two epochs early is in; three is not.
        assert!(rotate(None, &c, 998).is_ok());
        assert_eq!(
            rotate(None, &c, 997),
            Err(KeyRotationError::NotYetValid {
                effective_epoch: 1_000,
                seal_epoch: 997
            })
        );
        assert!(rotate(None, &c, 0).is_err());
        // A hundred epochs late is in; a hundred and one is not: a certificate signed and
        // kept in a drawer cannot be sent years later.
        assert!(rotate(None, &c, 1_100).is_ok());
        assert_eq!(
            rotate(None, &c, 1_101),
            Err(KeyRotationError::Expired {
                effective_epoch: 1_000,
                seal_epoch: 1_101
            })
        );
        assert!(rotate(None, &c, u64::MAX).is_err());
        // Moving the epoch in the certificate breaks its signatures.
        let mut moved = c.clone();
        moved.effective_epoch = EpochId(1_101);
        assert_eq!(
            rotate(None, &moved, 1_101),
            Err(KeyRotationError::NoProofOfPossession)
        );
        // Epochs at the end of the range neither wrap nor panic.
        let far =
            sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, EpochId(u64::MAX)).unwrap();
        assert!(rotate(None, &far, u64::MAX).is_ok());
        assert!(rotate(None, &far, u64::MAX - 2).is_ok());
        assert!(rotate(None, &far, u64::MAX - 3).is_err());
        let zero = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, EpochId(0)).unwrap();
        assert!(rotate(None, &zero, 0).is_ok());
        assert!(rotate(None, &zero, 101).is_err());
        // A network with no tolerance at all.
        let strict = RotationLimits {
            max_future_epochs: 0,
            max_age_epochs: 0,
            ..LIMITS
        };
        assert!(
            check_key_rotation(&crate::TEST_CHAIN, &a, None, &c, EpochId(1_000), &strict).is_ok()
        );
        assert!(
            check_key_rotation(&crate::TEST_CHAIN, &a, None, &c, EpochId(999), &strict).is_err()
        );
        assert!(
            check_key_rotation(&crate::TEST_CHAIN, &a, None, &c, EpochId(1_001), &strict).is_err()
        );
    }

    #[test]
    fn escape_rotation_needs_the_registered_root() {
        let a = account();
        let mut escape = escape_keypair(&S0);
        let root = escape.public_key().root;
        // Registration by the active key creates a generation-0 record.
        let fee = Amount::from_bits(500);
        let (acct, key, tx_id, sig) =
            sign_escape_root_register(&crate::TEST_CHAIN, &S0, &escape.public_key(), fee, false);
        assert_eq!(acct, a);
        assert_eq!(
            tx_id,
            escape_root_register_digest(&crate::TEST_CHAIN, &a, &key, &root, fee)
        );
        let r0 = check_escape_root_registration(
            &crate::TEST_CHAIN,
            &a,
            None,
            &key,
            &root,
            fee,
            false,
            &sig,
        )
        .unwrap();
        assert_eq!(
            r0,
            KeyRecord {
                generation: 0,
                active_pubkey: pk(&S0),
                escape_root: Some(root),
                escape_signed_only: false,
            }
        );

        // Rotate with the escape key alone: the outgoing key signs nothing.
        let c =
            sign_key_rotation_with_escape(&crate::TEST_CHAIN, &a, 1, &pk(&S0), &mut escape, &S1, E)
                .unwrap();
        assert!(c.verify(&crate::TEST_CHAIN, 1, &pk(&S0), Some(&root)));
        let r1 = rotate(Some(&r0), &c, 1_000).unwrap();
        assert_eq!(r1.generation, 1);
        assert_eq!(r1.active_pubkey, pk(&S1));
        // The root survives the rotation, and the certificate cannot be used twice.
        assert_eq!(r1.escape_root, Some(root));
        assert!(matches!(
            rotate(Some(&r1), &c, 1_000),
            Err(KeyRotationError::WrongGeneration { .. })
        ));

        // No root registered: an escape certificate is refused, whoever made the escape key.
        assert_eq!(rotate(None, &c, 1_000), Err(KeyRotationError::NoEscapeRoot));
        assert_eq!(
            rotate(Some(&rec(0, &S0)), &c, 1_000),
            Err(KeyRotationError::NoEscapeRoot)
        );
        // A thief's own escape key against an account with a root.
        let mut thief_escape = escape_keypair(&THIEF);
        let t = sign_key_rotation_with_escape(
            &crate::TEST_CHAIN,
            &a,
            1,
            &pk(&S0),
            &mut thief_escape,
            &THIEF,
            E,
        )
        .unwrap();
        assert_eq!(
            rotate(Some(&r0), &t, 1_000),
            Err(KeyRotationError::WrongEscapeKey)
        );
        // The thief's signature under the owner's escape public key.
        let mut mixed = t.clone();
        let RotationAuth::PostLatticeEscape { escape_sig, .. } = t.auth.clone() else {
            unreachable!()
        };
        mixed.auth = RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig,
        };
        assert_eq!(
            rotate(Some(&r0), &mixed, 1_000),
            Err(KeyRotationError::BadEscapeSignature)
        );
        // The owner's real escape signature moved to a certificate for the thief's key.
        let RotationAuth::PostLatticeEscape { escape_sig, .. } = c.auth.clone() else {
            unreachable!()
        };
        let mut stolen = t.clone();
        stolen.auth = RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig,
        };
        assert_eq!(
            rotate(Some(&r0), &stolen, 1_000),
            Err(KeyRotationError::BadEscapeSignature)
        );
        // The escape path still requires the outgoing key to be the active key...
        let wrong_prev =
            sign_key_rotation_with_escape(&crate::TEST_CHAIN, &a, 1, &pk(&S2), &mut escape, &S1, E)
                .unwrap();
        assert_eq!(
            rotate(Some(&r0), &wrong_prev, 1_000),
            Err(KeyRotationError::NotTheActiveKey)
        );
        // ...and the incoming key to prove possession.
        let mut no_pop = c.clone();
        no_pop.new_pubkey = pk(&THIEF);
        assert_eq!(
            rotate(Some(&r0), &no_pop, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
    }

    #[test]
    fn the_escape_root_is_registered_once_by_the_active_key_and_replaced_by_escape() {
        let a = account();
        let escape = escape_keypair(&S0);
        let root = escape.public_key().root;
        let fee = Amount::from_bits(500);
        let (_, key, _, sig) =
            sign_escape_root_register(&crate::TEST_CHAIN, &S0, &escape.public_key(), fee, false);
        let r0 = check_escape_root_registration(
            &crate::TEST_CHAIN,
            &a,
            None,
            &key,
            &root,
            fee,
            false,
            &sig,
        )
        .unwrap();
        // A second registration, by the same (ordinary) key, is refused: use escape-signed replace.
        let thief_root = escape_keypair(&THIEF).public_key().root;
        let mut kp = account_keypair(&S0);
        let again = crate::keys::sign_self_contained(
            &mut kp,
            escape_root_register_digest(&crate::TEST_CHAIN, &a, &key, &thief_root, fee).as_bytes(),
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                Some(&r0),
                &key,
                &thief_root,
                fee,
                false,
                &again,
            ),
            Err(EscapeRootError::AlreadyRegistered)
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                Some(&r0),
                &key,
                &root,
                fee,
                false,
                &sig,
            ),
            Err(EscapeRootError::AlreadyRegistered)
        );
        // Escape-signed replacement updates the root; ordinary key cannot authorize it.
        let new_escape = escape_keypair(&[0x77; 32]);
        let (_, old_pk, new_root, _, escape_sig) =
            sign_escape_root_replace(&crate::TEST_CHAIN, &S0, &new_escape.public_key(), fee, 0);
        let replaced = check_escape_root_replacement(
            &crate::TEST_CHAIN,
            &a,
            &r0,
            &old_pk,
            &new_root,
            fee,
            0,
            &escape_sig,
        )
        .unwrap();
        assert_eq!(replaced.escape_root, Some(new_root));
        assert_eq!(replaced.active_pubkey, r0.active_pubkey);
        assert_ne!(
            key_record_commitment(&a, Some(&replaced)),
            key_record_commitment(&a, Some(&r0))
        );
        // Someone else's key cannot register a root on this account.
        let (_, thief_key, _, thief_sig) = sign_escape_root_register(
            &crate::TEST_CHAIN,
            &THIEF,
            &escape_keypair(&THIEF).public_key(),
            fee,
            false,
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &thief_key,
                &thief_root,
                fee,
                false,
                &thief_sig,
            ),
            Err(EscapeRootError::NotTheActiveKey)
        );
        // After a rotation the first key cannot register one either; the active key can.
        let r1 = rec(1, &S1);
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                Some(&r1),
                &key,
                &root,
                fee,
                false,
                &sig,
            ),
            Err(EscapeRootError::NotTheActiveKey)
        );
        let mut new_kp = account_keypair(&S1);
        let new_sig = crate::keys::sign_self_contained(
            &mut new_kp,
            escape_root_register_digest(&crate::TEST_CHAIN, &a, &pk(&S1), &root, fee).as_bytes(),
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                Some(&r1),
                &pk(&S1),
                &root,
                fee,
                false,
                &new_sig,
            ),
            Ok(KeyRecord {
                generation: 1,
                active_pubkey: pk(&S1),
                escape_root: Some(root),
                escape_signed_only: false,
            })
        );
        // The signature covers the root and the fee.
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &key,
                &thief_root,
                fee,
                false,
                &sig,
            ),
            Err(EscapeRootError::BadSignature)
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &key,
                &root,
                Amount::from_bits(501),
                false,
                &sig,
            ),
            Err(EscapeRootError::BadSignature)
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &key,
                &root,
                fee,
                false,
                &[]
            ),
            Err(EscapeRootError::BadSignature)
        );
        // The registration digest is not a rotation digest.
        assert_ne!(
            escape_root_register_digest(&crate::TEST_CHAIN, &a, &key, &root, fee),
            KeyRotationCert::signing_digest(&crate::TEST_CHAIN, &a, 1, &key, &pk(&S1), E)
        );
        // The escape key is the wallet's own and repeatable.
        assert_eq!(escape_keypair(&S0).public_key().root, root);
        assert_ne!(escape_keypair(&S1).public_key().root, root);
    }

    #[test]
    fn the_rule_never_accepts_what_the_certificate_check_refuses() {
        // Every tampering above, once more against `KeyRotationCert::verify`, which the rule
        // must never be laxer than.
        let a = account();
        let good = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        let mut cases = vec![good.clone()];
        let mut c = good.clone();
        c.generation = 2;
        cases.push(c);
        let mut c = good.clone();
        c.new_pubkey = pk(&THIEF);
        cases.push(c);
        let mut c = good.clone();
        c.previous_pubkey = pk(&THIEF);
        cases.push(c);
        let mut c = good.clone();
        c.effective_epoch = EpochId(999);
        cases.push(c);
        let mut c = good.clone();
        c.account = Address::from_bytes([9; 32]);
        cases.push(c);
        let mut c = good.clone();
        c.auth = RotationAuth::OutgoingSpendKey(good.new_key_pop_sig.clone());
        cases.push(c);
        for cert in &cases {
            let by_cert = cert.verify(&crate::TEST_CHAIN, 1, &pk(&S0), None);
            let by_rule =
                check_key_rotation(&crate::TEST_CHAIN, &cert.account, None, cert, E, &LIMITS)
                    .is_ok()
                    && cert.account == a;
            assert!(by_cert || !by_rule);
        }
        assert!(rotate(None, &good, 1_000).is_ok());
    }

    /// A ledger holding one account's record, for the `_in` twins.
    struct OneRecord(Address, KeyRecord);

    impl AccountKeys for OneRecord {
        fn key_record(&self, account: &Address) -> Option<KeyRecord> {
            (self.0 == *account).then_some(self.1)
        }
    }

    #[test]
    fn the_record_commitment_is_zero_without_a_record_and_binds_every_field() {
        let a = account();
        assert_eq!(key_record_commitment(&a, None), Hash32::ZERO);
        let r = rec(1, &S1);
        let c = key_record_commitment(&a, Some(&r));
        assert_ne!(c, Hash32::ZERO);
        let variants = [
            KeyRecord { generation: 2, ..r },
            KeyRecord {
                active_pubkey: pk(&S2),
                ..r
            },
            KeyRecord {
                escape_root: Some(Hash32::ZERO),
                ..r
            },
            KeyRecord {
                escape_signed_only: true,
                ..r
            },
        ];
        for v in variants {
            assert_ne!(key_record_commitment(&a, Some(&v)), c, "{v:?}");
        }
        assert_ne!(key_record_commitment(&pk(&S2).to_address(), Some(&r)), c);
    }

    #[test]
    fn ledger_aware_twins_follow_the_record_and_stateless_forms_do_not() {
        let a = account();
        let digest = Hash32::from_bytes([7; 32]);
        let sign = |seed: &[u8; 32]| {
            crate::keys::sign_self_contained(&mut account_keypair(seed), digest.as_bytes())
        };
        let (old_sig, new_sig) = (sign(&S0), sign(&S1));
        let rotated = OneRecord(a, rec(1, &S1));
        // Before any rotation the twin and the stateless form agree.
        assert!(crate::keys::verify_address_sig(
            &pk(&S0),
            &a,
            &digest,
            &old_sig
        ));
        assert!(crate::keys::verify_address_sig_in(
            &NotRotated,
            &pk(&S0),
            &a,
            &digest,
            &old_sig
        ));
        // After it, only the ledger-aware twin follows: the first key is refused and the new
        // key accepted for the same address.
        assert!(!crate::keys::verify_address_sig_in(
            &rotated,
            &pk(&S0),
            &a,
            &digest,
            &old_sig
        ));
        assert!(crate::keys::verify_address_sig_in(
            &rotated,
            &pk(&S1),
            &a,
            &digest,
            &new_sig
        ));
        assert!(!crate::keys::verify_address_sig(
            &pk(&S1),
            &a,
            &digest,
            &new_sig
        ));
        assert!(!crate::handles::verify_handle_sig_in(
            &rotated,
            &pk(&S0),
            &a,
            &digest,
            &old_sig
        ));
        assert!(crate::handles::verify_handle_sig_in(
            &rotated,
            &pk(&S1),
            &a,
            &digest,
            &new_sig
        ));
        assert!(!crate::vault::verify_owner_sig_in(
            &rotated,
            &a,
            &pk(&S0),
            &digest,
            &old_sig
        ));
        assert!(crate::vault::verify_owner_sig_in(
            &rotated,
            &a,
            &pk(&S1),
            &digest,
            &new_sig
        ));
        assert!(may_act(&(a, Some(rec(1, &S1))), &a, &pk(&S1)));
        assert!(may_act(&(a, None), &a, &pk(&S0)));
    }

    #[test]
    fn escape_signed_only_refuses_the_outgoing_key_form() {
        let a = account();
        let mut escape = escape_keypair(&S0);
        let root = escape.public_key().root;
        let r0 = KeyRecord {
            generation: 0,
            active_pubkey: pk(&S0),
            escape_root: Some(root),
            escape_signed_only: false,
        };
        let routine = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        let by_escape =
            sign_key_rotation_with_escape(&crate::TEST_CHAIN, &a, 1, &pk(&S0), &mut escape, &S1, E)
                .unwrap();
        // The network flag.
        let strict = RotationLimits {
            escape_signed_only: true,
            ..LIMITS
        };
        assert_eq!(
            check_key_rotation(&crate::TEST_CHAIN, &a, Some(&r0), &routine, E, &strict),
            Err(KeyRotationError::OutgoingKeyNotAccepted)
        );
        assert!(
            check_key_rotation(&crate::TEST_CHAIN, &a, Some(&r0), &by_escape, E, &strict).is_ok()
        );
        // The account's own choice, made when it registered the escape key, and kept by the
        // rotation.
        let (_, key, _, sig) = sign_escape_root_register(
            &crate::TEST_CHAIN,
            &S0,
            &escape.public_key(),
            Amount::from_bits(10),
            true,
        );
        let opted = check_escape_root_registration(
            &crate::TEST_CHAIN,
            &a,
            None,
            &key,
            &root,
            Amount::from_bits(10),
            true,
            &sig,
        )
        .unwrap();
        assert!(opted.escape_signed_only);
        // The opt-in signature is not a plain registration's, and the other way round.
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &key,
                &root,
                Amount::from_bits(10),
                false,
                &sig,
            ),
            Err(EscapeRootError::BadSignature)
        );
        assert_eq!(
            check_key_rotation(&crate::TEST_CHAIN, &a, Some(&opted), &routine, E, &LIMITS),
            Err(KeyRotationError::OutgoingKeyNotAccepted)
        );
        let after =
            check_key_rotation(&crate::TEST_CHAIN, &a, Some(&opted), &by_escape, E, &LIMITS)
                .unwrap();
        assert!(after.escape_signed_only);
        assert_eq!(after.escape_root, Some(root));
    }

    #[test]
    fn two_of_three_multisig_registers_post_lattice_escape_and_rotates_to_slh_dsa_and_hybrid87() {
        use xcr_crypto::{MultisigPolicy, SlhDsaParams};

        let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xa1; 32]);
        let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xa2; 32]);
        let mut m2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xa3; 32]);
        let msig_policy =
            MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key(), m2.public_key()])
                .unwrap();
        let msig_pk = msig_policy.account_public_key();
        let msig_account = msig_pk.to_address();
        assert_eq!(msig_pk.scheme, SignatureScheme::HybridMultisig);

        // Bind a 2-of-2 post-lattice escape policy (one FORS root + one SLH-DSA key) to the
        // 2-of-3 HybridMultisig account, authorized by a 2-of-3 multisig signature.
        let mut escape_fors = ForsFewTimeKeypair::from_seed([0xb1; 32]);
        let mut escape_slh = Keypair::from_slh_dsa_seed(SlhDsaParams::SHAKE_128F, [0xb2; 48]);
        let escape_policy = MultisigEscapePolicy::new(
            msig_account,
            2,
            vec![
                EscapeKeyKind::ForsRoot(escape_fors.public_key().root),
                EscapeKeyKind::SlhDsaKey(escape_slh.public_key().merkle_root),
            ],
            false,
        )
        .unwrap();
        assert_eq!(
            MultisigEscapePolicy::decode(&escape_policy.encode()),
            Some(escape_policy.clone())
        );
        // Indices in canonical policy order: 0 = ForsRoot (tag 1), 1 = SlhDsaKey (tag 2).
        assert_eq!(
            escape_policy.escape_keys[0],
            EscapeKeyKind::ForsRoot(escape_fors.public_key().root)
        );
        assert_eq!(
            escape_policy.escape_keys[1],
            EscapeKeyKind::SlhDsaKey(escape_slh.public_key().merkle_root)
        );

        let fee = Amount::from_bits(500);
        let reg_digest = escape_root_register_digest_for(
            &crate::TEST_CHAIN,
            &msig_account,
            &msig_pk,
            &escape_policy.commitment(),
            fee,
            false,
        );
        let sh0 = msig_policy
            .sign_share(&mut m0, reg_digest.as_bytes())
            .unwrap();
        let sh1 = msig_policy
            .sign_share(&mut m1, reg_digest.as_bytes())
            .unwrap();
        let msig_reg_sig = msig_policy
            .combine(&[sh0, sh1], reg_digest.as_bytes())
            .unwrap();

        let rec0 = check_multisig_escape_registration(
            &crate::TEST_CHAIN,
            &msig_account,
            None,
            &msig_pk,
            &escape_policy,
            fee,
            &msig_reg_sig.to_bytes(),
        )
        .unwrap();
        assert_eq!(rec0.generation, 0);
        assert_eq!(rec0.active_pubkey, msig_pk);
        assert_eq!(rec0.escape_root, Some(escape_policy.commitment()));

        let all_pq_limits = RotationLimits {
            max_future_epochs: 2,
            max_age_epochs: 100,
            allowed_new_schemes: &[
                SignatureScheme::HybridSchnorr25519MlDsa65,
                SignatureScheme::HybridMlDsa87,
                SignatureScheme::HybridMultisig,
                SignatureScheme::SlhDsa,
            ],
            escape_signed_only: false,
        };

        // 1. Routine 2-of-3 multisig key rotation directly to HybridMlDsa87 (without barring multisig!):
        let mut cat5_target = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0xc1; 32]);
        let rot1_digest = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &msig_account,
            1,
            &msig_pk,
            &cat5_target.public_key(),
            E,
        );
        let rsh1 = msig_policy
            .sign_share(&mut m1, rot1_digest.as_bytes())
            .unwrap();
        let rsh2 = msig_policy
            .sign_share(&mut m2, rot1_digest.as_bytes())
            .unwrap();
        let msig_rot_sig = msig_policy
            .combine(&[rsh1, rsh2], rot1_digest.as_bytes())
            .unwrap();
        let cert_to_hybrid87 = KeyRotationCert {
            account: msig_account,
            generation: 1,
            previous_pubkey: msig_pk,
            new_pubkey: cat5_target.public_key(),
            effective_epoch: E,
            auth: RotationAuth::OutgoingSpendKey(msig_rot_sig),
            new_key_pop_sig: cat5_target
                .sign_publishing_key_bundle(rot1_digest.as_bytes())
                .unwrap(),
        };
        let rec1 = check_key_rotation(
            &crate::TEST_CHAIN,
            &msig_account,
            Some(&rec0),
            &cert_to_hybrid87,
            E,
            &all_pq_limits,
        )
        .unwrap();
        assert_eq!(rec1.generation, 1);
        assert_eq!(rec1.active_pubkey, cat5_target.public_key());
        assert_eq!(rec1.escape_root, Some(escape_policy.commitment()));

        // 2. Emergency post-lattice escape rotation from the 2-of-3 multisig (rec0) directly to
        //    pure hash-based SlhDsa using the 2-of-2 FORS + SLH-DSA escape policy:
        let mut slh_target = Keypair::from_slh_dsa_seed(SlhDsaParams::SHAKE_128F, [0xd1; 48]);
        let esc_digest = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &msig_account,
            1,
            &msig_pk,
            &slh_target.public_key(),
            E,
        );
        let slh_pop = slh_target.sign(esc_digest.as_bytes());
        let share_fors = MultisigEscapeShare::Fors {
            index: 0,
            escape_pubkey: escape_fors.public_key(),
            escape_sig: escape_fors.sign(esc_digest.as_bytes()).unwrap(),
        };
        let share_slh = MultisigEscapeShare::SlhDsa {
            index: 1,
            signature: escape_slh.sign(esc_digest.as_bytes()),
        };

        // 1-of-2 escape shares must fail (below threshold = 2).
        assert_eq!(
            check_multisig_escape_rotation(
                &crate::TEST_CHAIN,
                &msig_account,
                Some(&rec0),
                &msig_pk,
                &slh_target.public_key(),
                1,
                E,
                E,
                &all_pq_limits,
                &escape_policy,
                core::slice::from_ref(&share_fors),
                &slh_pop,
            ),
            Err(KeyRotationError::BadEscapeSignature)
        );

        // Full 2-of-2 escape shares succeed and migrate the multisig account to SlhDsa!
        let rec_escaped = check_multisig_escape_rotation(
            &crate::TEST_CHAIN,
            &msig_account,
            Some(&rec0),
            &msig_pk,
            &slh_target.public_key(),
            1,
            E,
            E,
            &all_pq_limits,
            &escape_policy,
            &[share_fors, share_slh],
            &slh_pop,
        )
        .unwrap();
        assert_eq!(rec_escaped.generation, 1);
        assert_eq!(rec_escaped.active_pubkey, slh_target.public_key());
        assert_eq!(rec_escaped.active_pubkey.scheme, SignatureScheme::SlhDsa);
    }

    #[test]
    fn rotate_account_to_slh_dsa_256s_and_spend_roundtrips_without_bricking() {
        use crate::cheques::DigitalCheque;
        use crate::wire::{Codec, Pubkey, Sig};

        let mut old_kp = account_keypair(&[0x31; 32]);
        let account = old_kp.address();
        let mut slh256 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x32; 32]);
        let slh256_pk = slh256.public_key();
        assert_eq!(slh256_pk.scheme, SignatureScheme::SlhDsa256s);

        let limits = RotationLimits {
            max_future_epochs: 2,
            max_age_epochs: 100,
            allowed_new_schemes: &[
                SignatureScheme::HybridSchnorr25519MlDsa65,
                SignatureScheme::HybridMlDsa87,
                SignatureScheme::SlhDsa,
                SignatureScheme::SlhDsa256s,
            ],
            escape_signed_only: false,
        };

        // 1. Rotate Hybrid ML-DSA-65 -> SLH-DSA-256s (`0x07`) via `sign_key_rotation_with_keypairs`.
        let cert = sign_key_rotation_with_keypairs(
            &crate::TEST_CHAIN,
            &account,
            1,
            &mut old_kp,
            &mut slh256,
            E,
        )
        .unwrap();
        assert_eq!(
            cert.new_key_pop_sig.to_bytes().len(),
            xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES
        );
        let rotated_record =
            check_key_rotation(&crate::TEST_CHAIN, &account, None, &cert, E, &limits).unwrap();
        assert_eq!(rotated_record.generation, 1);
        assert_eq!(rotated_record.active_pubkey, slh256_pk);

        // 2. Spend after rotation: SLH-DSA-256s (`29,857 B`) passes wire `Sig` codec + account sig verification!
        let spend_digest = Hash32([0x4c; 32]);
        let spend_sig = crate::keys::sign_self_contained(&mut slh256, spend_digest.as_bytes());
        assert_eq!(spend_sig.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);
        let mut wire_buf = Vec::new();
        Pubkey.try_put(&slh256_pk, &mut wire_buf).unwrap();
        Sig.try_put(&spend_sig, &mut wire_buf).unwrap();
        let mut pos = 0;
        let dec_pk = Pubkey.take(&wire_buf, &mut pos).unwrap();
        let dec_sig = Sig.take(&wire_buf, &mut pos).unwrap();
        let ledger_keys = (account, Some(rotated_record));
        assert!(verify_account_sig_in(
            &ledger_keys,
            &account,
            &dec_pk,
            &spend_digest,
            &dec_sig
        ));
        assert!(verify_agile_account_sig_in(
            &ledger_keys,
            &account,
            &dec_pk,
            &spend_digest,
            &dec_sig
        ));
        // Old outgoing key is permanently revoked after rotation.
        let old_sig = crate::keys::sign_self_contained(&mut old_kp, spend_digest.as_bytes());
        assert!(!verify_agile_account_sig_in(
            &ledger_keys,
            &account,
            &old_kp.public_key(),
            &spend_digest,
            &old_sig
        ));

        // 3. Issue and decode a DigitalCheque under the rotated SLH-DSA-256s key!
        let cheque = DigitalCheque::issue_with_keypair(
            &crate::TEST_CHAIN,
            account,
            &mut slh256,
            Address::from_bytes([0x99; 32]),
            Amount::from_credits(5).unwrap(),
            2_000_000_000,
            [0x12; 16],
        )
        .unwrap();
        let raw_cheque = cheque.to_bytes();
        assert!(raw_cheque.len() <= DigitalCheque::MAX_RAW_LEN);
        let decoded_cheque =
            DigitalCheque::from_bytes_in(&ledger_keys, &crate::TEST_CHAIN, &raw_cheque).unwrap();
        assert_eq!(decoded_cheque, cheque);
    }

    #[test]
    fn multisig_escape_policy_enforces_fors_nullifiers_shake256_and_slh_dsa_256s() {
        use alloc::collections::BTreeSet;
        use xcr_crypto::MultisigPolicy;

        let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xe1; 32]);
        let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xe2; 32]);
        let msig_policy =
            MultisigPolicy::new(2, alloc::vec![m0.public_key(), m1.public_key()]).unwrap();
        let msig_pk = msig_policy.account_public_key();
        let msig_account = msig_pk.to_address();

        // Post-lattice Year-150 hardened escape keys: FORS-SHAKE256-32x8 (V2) + SLH-DSA-256s (`0x07`).
        let mut escape_fors_v2 = escape_keypair_shake256(&[0xf1; 32]);
        let mut escape_slh256 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xf2; 32]);
        let escape_policy = MultisigEscapePolicy::new(
            msig_account,
            2,
            alloc::vec![
                EscapeKeyKind::ForsShake256Root(escape_fors_v2.public_key().root),
                EscapeKeyKind::SlhDsa256sKey(escape_slh256.public_key().merkle_root),
            ],
            false,
        )
        .unwrap();

        // Canonical encode/decode roundtrip preserves tags 3 (ForsShake256Root) and 4 (SlhDsa256sKey).
        assert_eq!(
            MultisigEscapePolicy::decode(&escape_policy.encode()),
            Some(escape_policy.clone())
        );

        let fors_idx = escape_policy
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::ForsShake256Root(_)))
            .unwrap() as u8;
        let slh_idx = escape_policy
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::SlhDsa256sKey(_)))
            .unwrap() as u8;

        // Register the multisig escape policy.
        let fee = Amount::from_bits(1_000);
        let reg_digest = escape_root_register_digest_for(
            &crate::TEST_CHAIN,
            &msig_account,
            &msig_pk,
            &escape_policy.commitment(),
            fee,
            false,
        );
        let sh0 = msig_policy
            .sign_share(&mut m0, reg_digest.as_bytes())
            .unwrap();
        let sh1 = msig_policy
            .sign_share(&mut m1, reg_digest.as_bytes())
            .unwrap();
        let reg_sig = msig_policy
            .combine(&[sh0, sh1], reg_digest.as_bytes())
            .unwrap()
            .to_bytes();

        let rec0 = check_multisig_escape_registration(
            &crate::TEST_CHAIN,
            &msig_account,
            None,
            &msig_pk,
            &escape_policy,
            fee,
            &reg_sig,
        )
        .unwrap();

        let limits = RotationLimits {
            max_future_epochs: 2,
            max_age_epochs: 100,
            allowed_new_schemes: &[
                SignatureScheme::HybridSchnorr25519MlDsa65,
                SignatureScheme::HybridMlDsa87,
                SignatureScheme::HybridMultisig,
                SignatureScheme::SlhDsa,
                SignatureScheme::SlhDsa256s,
            ],
            escape_signed_only: false,
        };

        // Target replacement key: NIST Level-5 SLH-DSA-256s (`0x07`).
        let mut target_256s = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xf3; 32]);
        let digest1 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &msig_account,
            1,
            &msig_pk,
            &target_256s.public_key(),
            E,
        );
        let pop1 = target_256s.sign(digest1.as_bytes());
        let mut shares1 = alloc::vec![
            MultisigEscapeShare::Fors {
                index: fors_idx,
                escape_pubkey: escape_fors_v2.public_key(),
                escape_sig: escape_fors_v2.sign(digest1.as_bytes()).unwrap(),
            },
            MultisigEscapeShare::SlhDsa {
                index: slh_idx,
                signature: escape_slh256.sign(digest1.as_bytes()),
            },
        ];
        shares1.sort_by_key(MultisigEscapeShare::index);

        // `escape_nullifiers()` extracts 1 escape-use + 32 revealed leaf nullifiers (33 total).
        let extracted_nfs = escape_policy.escape_nullifiers(&digest1, &shares1).unwrap();
        assert_eq!(extracted_nfs.len(), 1 + xcr_crypto::FORS_TREES);

        let mut spent_nullifiers = BTreeSet::new();
        let (rec1, recorded_nfs) = check_multisig_escape_rotation_with_nullifiers(
            &crate::TEST_CHAIN,
            &msig_account,
            Some(&rec0),
            &msig_pk,
            &target_256s.public_key(),
            1,
            E,
            E,
            &limits,
            &escape_policy,
            &shares1,
            &pop1,
            |nf| spent_nullifiers.contains(nf),
        )
        .unwrap();
        assert_eq!(rec1.active_pubkey, target_256s.public_key());
        assert_eq!(rec1.active_pubkey.scheme, SignatureScheme::SlhDsa256s);
        // Recorded nullifiers = 33 FORS nullifiers + 1 per-member budget slot nullifier = 34.
        assert_eq!(recorded_nfs.len(), 1 + xcr_crypto::FORS_TREES + 1);
        for nf in recorded_nfs {
            assert!(spent_nullifiers.insert(nf));
        }

        // Reusing the exact FORS escape signature is rejected with `ForsEscapeNullifierReused`!
        assert_eq!(
            escape_policy.verify_escape_shares_with_nullifiers(&digest1, &shares1, |nf| {
                spent_nullifiers.contains(nf)
            }),
            Err(KeyRotationError::ForsEscapeNullifierReused)
        );

        // Reusing EVEN A SINGLE previously revealed FORS leaf nullifier on a NEW rotation fails!
        let mut target2 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xf4; 32]);
        let digest2 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &msig_account,
            2,
            &target_256s.public_key(),
            &target2.public_key(),
            E,
        );
        let pop2 = target2.sign(digest2.as_bytes());
        let mut shares2 = alloc::vec![
            MultisigEscapeShare::Fors {
                index: fors_idx,
                escape_pubkey: escape_fors_v2.public_key(),
                escape_sig: escape_fors_v2.sign(digest2.as_bytes()).unwrap(),
            },
            MultisigEscapeShare::SlhDsa {
                index: slh_idx,
                signature: escape_slh256.sign(digest2.as_bytes()),
            },
        ];
        shares2.sort_by_key(MultisigEscapeShare::index);
        let nfs2 = escape_policy.escape_nullifiers(&digest2, &shares2).unwrap();
        // Inject one single leaf nullifier from `shares2` into `spent_nullifiers`:
        let mut single_leaf_spent = BTreeSet::new();
        single_leaf_spent.insert(nfs2[5]);
        assert_eq!(
            check_multisig_escape_rotation_with_nullifiers(
                &crate::TEST_CHAIN,
                &msig_account,
                Some(&rec1),
                &target_256s.public_key(),
                &target2.public_key(),
                2,
                E,
                E,
                &limits,
                &escape_policy,
                &shares2,
                &pop2,
                |nf| single_leaf_spent.contains(nf),
            ),
            Err(KeyRotationError::ForsEscapeNullifierReused)
        );

        // Exhausting all `MAX_MULTISIG_FORS_ESCAPE_USES` (4) budget slots rejects further FORS escapes!
        let mut slots_exhausted = BTreeSet::new();
        for slot in 0..MAX_MULTISIG_FORS_ESCAPE_USES {
            slots_exhausted.insert(multisig_fors_use_nullifier(
                &escape_fors_v2.public_key().root,
                slot,
            ));
        }
        assert_eq!(
            check_multisig_escape_rotation_with_nullifiers(
                &crate::TEST_CHAIN,
                &msig_account,
                Some(&rec1),
                &target_256s.public_key(),
                &target2.public_key(),
                2,
                E,
                E,
                &limits,
                &escape_policy,
                &shares2,
                &pop2,
                |nf| slots_exhausted.contains(nf),
            ),
            Err(KeyRotationError::EscapeSignaturesExhausted)
        );
    }

    #[test]
    fn escape_root_pop_durable_fors_guard_blocks_front_running_on_v1_and_v2() {
        use xcr_crypto::{DurableForsSink, ForsGuardError, ForsLeafGuard};

        struct MemForsSink {
            persisted: u32,
            fail_next: bool,
        }
        impl DurableForsSink for MemForsSink {
            type Error = &'static str;
            fn persist_used_signatures_bytes(
                &mut self,
                _key_root: Hash32,
                expected_prev_used: u32,
                next_used: u32,
                _encoded_counter: &[u8],
            ) -> Result<(), Self::Error> {
                if self.fail_next {
                    return Err("simulated fsync failure");
                }
                assert_eq!(self.persisted, expected_prev_used);
                assert_eq!(next_used, expected_prev_used + 1);
                self.persisted = next_used;
                Ok(())
            }
        }

        let fee = Amount::from_bits(1_000);
        let victim = account_keypair(&S0).address();
        let attacker = account_keypair(&THIEF).address();

        // Test both V1 (SHA-256) and V2 (SHAKE256) FORS escape keys with durable ForsLeafGuard.
        for mut esc in [escape_keypair(&S0), escape_keypair_shake256(&S0)] {
            let root = esc.public_key().root;
            let mut guard = ForsLeafGuard::new_for_key(root, 0);
            let mut sink = MemForsSink {
                persisted: 0,
                fail_next: true,
            };

            // Write-before-sign invariant: sink failure aborts BEFORE signing or advancing guard.
            assert_eq!(
                sign_escape_root_pop_durable(
                    &crate::TEST_CHAIN,
                    &victim,
                    &mut esc,
                    &mut guard,
                    &mut sink,
                ),
                Err(ForsGuardError::PersistFailed("simulated fsync failure"))
            );
            assert_eq!(guard.used_signatures(), 0);
            assert_eq!(esc.used_signatures(), 0);

            sink.fail_next = false;
            let pop = sign_escape_root_pop_durable(
                &crate::TEST_CHAIN,
                &victim,
                &mut esc,
                &mut guard,
                &mut sink,
            )
            .unwrap();
            assert_eq!(guard.used_signatures(), 1);
            assert_eq!(sink.persisted, 1);
            assert!(verify_escape_root_pop(
                &crate::TEST_CHAIN,
                &victim,
                &root,
                &pop
            ));

            // 08 HIGH-07 regression: mempool front-runner trying to register victim's escape_root
            // under attacker's account is refused!
            assert!(!verify_escape_root_pop(
                &crate::TEST_CHAIN,
                &attacker,
                &root,
                &pop
            ));
            let (att_acc, att_pk, _att_tx, att_sig) = sign_escape_root_register(
                &crate::TEST_CHAIN,
                &THIEF,
                &esc.public_key(),
                fee,
                false,
            );
            assert_eq!(
                check_escape_root_registration_with_pop(
                    &crate::TEST_CHAIN,
                    &att_acc,
                    None,
                    &att_pk,
                    &root,
                    fee,
                    false,
                    &att_sig,
                    &pop,
                ),
                Err(EscapeRootError::BadEscapePop)
            );

            // Legitimate victim registration with PoP succeeds!
            let (vic_acc, vic_pk, _vic_tx, vic_sig) =
                sign_escape_root_register(&crate::TEST_CHAIN, &S0, &esc.public_key(), fee, false);
            let rec0 = check_escape_root_registration_with_pop(
                &crate::TEST_CHAIN,
                &vic_acc,
                None,
                &vic_pk,
                &root,
                fee,
                false,
                &vic_sig,
                &pop,
            )
            .unwrap();
            assert_eq!(rec0.escape_root, Some(root));

            // Replacement with durable FORS guard + new escape root PoP succeeds, while missing
            // or cross-account PoP fails closed with `BadEscapePop`!
            let mut next_esc = escape_keypair_shake256(&S1);
            let next_root = next_esc.public_key().root;
            let mut next_guard = ForsLeafGuard::new_for_key(next_root, 0);
            let mut next_sink = MemForsSink {
                persisted: 0,
                fail_next: false,
            };
            let reserved = next_guard.reserve_signature(&mut next_sink).unwrap();
            let next_pop =
                sign_escape_root_pop(&crate::TEST_CHAIN, &victim, &mut next_esc, reserved).unwrap();

            let (_acc, old_pk, _nr, _tx_id, rep_sig) = sign_escape_root_replace_durable(
                &crate::TEST_CHAIN,
                victim,
                &mut esc,
                &mut guard,
                &mut sink,
                &next_esc.public_key(),
                fee,
                0,
            )
            .unwrap();
            assert_eq!(
                check_escape_root_replacement_with_pop(
                    &crate::TEST_CHAIN,
                    &victim,
                    &rec0,
                    &old_pk,
                    &next_root,
                    fee,
                    0,
                    &rep_sig,
                    &[],
                ),
                Err(EscapeRootError::BadEscapePop)
            );
            let rec1 = check_escape_root_replacement_with_pop(
                &crate::TEST_CHAIN,
                &victim,
                &rec0,
                &old_pk,
                &next_root,
                fee,
                0,
                &rep_sig,
                &next_pop,
            )
            .unwrap();
            assert_eq!(rec1.escape_root, Some(next_root));
        }

        // Zero root and malformed bytes never panic and always return false.
        assert!(!verify_escape_root_pop(
            &crate::TEST_CHAIN,
            &victim,
            &Hash32::ZERO,
            &[0u8; 9_248]
        ));
        assert!(!verify_escape_root_pop(
            &crate::TEST_CHAIN,
            &victim,
            &Hash32([0x55; 32]),
            b"short"
        ));
    }

    #[test]
    fn s1_01_multisig_escape_registration_enforces_fors_pop_for_every_fors_member() {
        use xcr_crypto::{DurableForsSink, ForsLeafGuard, MultisigPolicy};

        struct TestForsSink(u32);
        impl DurableForsSink for TestForsSink {
            type Error = &'static str;
            fn persist_used_signatures_bytes(
                &mut self,
                _root: Hash32,
                _old_used: u32,
                new_used: u32,
                _encoded: &[u8],
            ) -> Result<(), Self::Error> {
                self.0 = new_used;
                Ok(())
            }
        }

        let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
        let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
        let msig = MultisigPolicy::new(2, alloc::vec![m0.public_key(), m1.public_key()]).unwrap();
        let msig_pk = msig.account_public_key();
        let msig_addr = msig_pk.to_address();

        let mut fors_v1 = escape_keypair(&[0x51; 32]);
        let mut fors_v2 = escape_keypair_shake256(&[0x52; 32]);
        let slh_pk = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x53; 32]).public_key();

        let policy = MultisigEscapePolicy::new(
            msig_addr,
            2,
            alloc::vec![
                EscapeKeyKind::ForsRoot(fors_v1.public_key().root),
                EscapeKeyKind::ForsShake256Root(fors_v2.public_key().root),
                EscapeKeyKind::SlhDsa256sKey(slh_pk.merkle_root),
            ],
            false,
        )
        .unwrap();

        let fee = Amount::from_bits(1_000);
        let reg_digest = escape_root_register_digest_for(
            &crate::TEST_CHAIN,
            &msig_addr,
            &msig_pk,
            &policy.commitment(),
            fee,
            policy.escape_signed_only,
        );
        let sh0 = msig.sign_share(&mut m0, reg_digest.as_bytes()).unwrap();
        let sh1 = msig.sign_share(&mut m1, reg_digest.as_bytes()).unwrap();
        let reg_sig = msig
            .combine(&[sh0, sh1], reg_digest.as_bytes())
            .unwrap()
            .to_bytes();

        // 1. Raw multisig sig without XCRPOP01 fails closed with BadEscapePop!
        assert_eq!(
            check_multisig_escape_registration_with_pop_envelope(
                &crate::TEST_CHAIN,
                &msig_addr,
                None,
                &msig_pk,
                &policy,
                fee,
                &reg_sig,
            ),
            Err(EscapeRootError::BadEscapePop)
        );

        // Sign valid PoPs for BOTH FORS members (V1 SHA-256 and V2 SHAKE256) bound to msig_addr.
        let mut s_v1 = TestForsSink(0);
        let mut g_v1 = ForsLeafGuard::new_for_key(fors_v1.public_key().root, 0);
        let pop_v1 = sign_escape_root_pop_durable(
            &crate::TEST_CHAIN,
            &msig_addr,
            &mut fors_v1,
            &mut g_v1,
            &mut s_v1,
        )
        .unwrap();

        let mut s_v2 = TestForsSink(0);
        let mut g_v2 = ForsLeafGuard::new_for_key(fors_v2.public_key().root, 0);
        let pop_v2 = sign_escape_root_pop_durable(
            &crate::TEST_CHAIN,
            &msig_addr,
            &mut fors_v2,
            &mut g_v2,
            &mut s_v2,
        )
        .unwrap();

        let fors_indices = policy.fors_member_indices();
        assert_eq!(fors_indices.len(), 2);
        let idx_v1 = policy
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::ForsRoot(_)))
            .unwrap() as u8;
        let idx_v2 = policy
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::ForsShake256Root(_)))
            .unwrap() as u8;
        let mut valid_pops = alloc::vec![
            MultisigEscapeMemberPop {
                member_index: idx_v1,
                pop_sig_bytes: pop_v1.clone(),
            },
            MultisigEscapeMemberPop {
                member_index: idx_v2,
                pop_sig_bytes: pop_v2.clone(),
            },
        ];
        valid_pops.sort_by_key(|p| p.member_index);

        // 2. Valid XCRPOP01 envelope succeeds!
        let env = encode_multisig_escape_reg_sig_with_pops(&reg_sig, &valid_pops).unwrap();
        let rec = check_multisig_escape_registration_with_pop_envelope(
            &crate::TEST_CHAIN,
            &msig_addr,
            None,
            &msig_pk,
            &policy,
            fee,
            &env,
        )
        .unwrap();
        assert_eq!(rec.escape_root, Some(policy.commitment()));

        // 3. Missing one FORS member PoP fails closed with BadEscapePop.
        let partial_env =
            encode_multisig_escape_reg_sig_with_pops(&reg_sig, &valid_pops[..1]).unwrap();
        assert_eq!(
            check_multisig_escape_registration_with_pop_envelope(
                &crate::TEST_CHAIN,
                &msig_addr,
                None,
                &msig_pk,
                &policy,
                fee,
                &partial_env,
            ),
            Err(EscapeRootError::BadEscapePop)
        );

        // 4. Forged/front-run FORS root (wrong account or tampered PoP) fails closed!
        let mut tampered_pops = valid_pops.clone();
        tampered_pops[1].pop_sig_bytes[10] ^= 0xFF;
        let tampered_env =
            encode_multisig_escape_reg_sig_with_pops(&reg_sig, &tampered_pops).unwrap();
        assert_eq!(
            check_multisig_escape_registration_with_pop_envelope(
                &crate::TEST_CHAIN,
                &msig_addr,
                None,
                &msig_pk,
                &policy,
                fee,
                &tampered_env,
            ),
            Err(EscapeRootError::BadEscapePop)
        );

        // 5. Cross-chain PoP fails closed.
        let other_chain = ChainDomain::new("xcr-other-chain", crate::TEST_CHAIN.genesis_hash);
        assert!(!policy.verify_fors_member_pops(&other_chain, &valid_pops));

        // 6. Malformed / truncated XCRPOP01 envelopes fail safely with zero panics.
        assert!(decode_multisig_escape_reg_sig_with_pops(b"XCRPOP01").is_none());
        assert!(decode_multisig_escape_reg_sig_with_pops(&env[..env.len() - 1]).is_none());
        let mut trailing = env.clone();
        trailing.push(0x00);
        assert!(decode_multisig_escape_reg_sig_with_pops(&trailing).is_none());

        // 7. Pure SLH-DSA multisig policy (no FORS keys) accepts both raw sig and empty XCRPOP01.
        let slh_policy =
            MultisigEscapePolicy::single_slh_dsa_256s(msig_addr, slh_pk.merkle_root, false)
                .unwrap();
        let slh_digest = escape_root_register_digest_for(
            &crate::TEST_CHAIN,
            &msig_addr,
            &msig_pk,
            &slh_policy.commitment(),
            fee,
            false,
        );
        let sh0 = msig.sign_share(&mut m0, slh_digest.as_bytes()).unwrap();
        let sh1 = msig.sign_share(&mut m1, slh_digest.as_bytes()).unwrap();
        let slh_reg_sig = msig
            .combine(&[sh0, sh1], slh_digest.as_bytes())
            .unwrap()
            .to_bytes();
        assert!(
            check_multisig_escape_registration_with_pop_envelope(
                &crate::TEST_CHAIN,
                &msig_addr,
                None,
                &msig_pk,
                &slh_policy,
                fee,
                &slh_reg_sig,
            )
            .is_ok()
        );
        let slh_env = encode_multisig_escape_reg_sig_with_pops(&slh_reg_sig, &[]).unwrap();
        assert!(
            check_multisig_escape_registration_with_pop_envelope(
                &crate::TEST_CHAIN,
                &msig_addr,
                None,
                &msig_pk,
                &slh_policy,
                fee,
                &slh_env,
            )
            .is_ok()
        );
    }
}
