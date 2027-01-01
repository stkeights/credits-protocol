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
//! **Registering and replacing an account's escape root.**
//!
//! The escape key is a hash-only key from the same seed as the account key. The owner registers
//! its root for the day the account's ordinary signatures can be forged. First registration is
//! signed by the active account key. Later **replacement** is signed only by the *current*
//! escape key (FORS), never by the ordinary spend key — so a classical forger cannot swap the
//! hatch. Each replacement consumes one FORS escape-signature budget slot under the old root.
//! Changing the account's key stays in `key_rotation`.

use super::{KeyRecord, authorised_spend_key};
use alloc::vec::Vec;
use xcr_crypto::{
    DurableForsSink, FORS_SIGNATURE_BYTES, FORS_VERSIONED_SIGNATURE_BYTES, ForsError,
    ForsFewTimeKeypair, ForsFewTimePublicKey, ForsFewTimeSignature, ForsGuardError, ForsHashSuite,
    ForsLeafGuard, PublicKey, ReservedForsSignature, Signature, chain_domain_hash, domain_hash,
    domain_hash_shake256_256,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Domain tag for a wallet's escape key.
pub const ESCAPE_KEY_TAG: &str = "XCR.WALLET.ESCAPE_KEY.V1";

/// Domain tag for a wallet's century-hardened SHAKE256 (`ForsHashSuite::Shake256V2`) escape key.
pub const ESCAPE_KEY_SHAKE256_TAG: &str = "XCR.WALLET.ESCAPE_KEY.V2";

/// The wallet's hash-only escape keypair. It comes from the same seed as the account key, so
/// it protects against the account's signature algorithms being broken, not against the seed
/// being stolen. Building it hashes 8,192 leaves.
pub fn escape_keypair(master_seed: &[u8; 32]) -> ForsFewTimeKeypair {
    ForsFewTimeKeypair::from_seed(domain_hash(ESCAPE_KEY_TAG, &[master_seed]).0)
}

/// Century-hardened `FORS-SHAKE256-32x8` (`ForsHashSuite::Shake256V2`) escape keypair resilient
/// against a Year-150 SHA-256 collision break (`[C-05]`, `[E-06]`).
pub fn escape_keypair_shake256(master_seed: &[u8; 32]) -> ForsFewTimeKeypair {
    ForsFewTimeKeypair::from_seed_shake256(
        domain_hash_shake256_256(ESCAPE_KEY_SHAKE256_TAG, &[master_seed]).0,
    )
}

/// Proof-of-possession digest signed by the FORS escape key when registering `escape_root` for
/// `account` on `chain`, preventing an attacker from front-running `register_escape_key` with
/// someone else's root or replaying a PoP across chains.
pub fn escape_root_pop_digest(
    chain: &ChainDomain,
    account: &Address,
    escape_root: &Hash32,
) -> Hash32 {
    chain_domain_hash(
        "XCR.ACCOUNT.ESCAPE_ROOT_POP.V1",
        chain,
        &[account.as_bytes(), escape_root.as_bytes()],
    )
}

fn encode_fors_escape_sig(suite: ForsHashSuite, sig: &ForsFewTimeSignature) -> Vec<u8> {
    match suite {
        ForsHashSuite::Sha256V1 => sig.to_bytes(),
        ForsHashSuite::Shake256V2 => sig.to_versioned_bytes(ForsHashSuite::Shake256V2),
    }
}

fn decode_fors_escape_sig(bytes: &[u8]) -> Option<(ForsHashSuite, ForsFewTimeSignature)> {
    if bytes.len() == FORS_SIGNATURE_BYTES {
        Some((
            ForsHashSuite::Sha256V1,
            ForsFewTimeSignature::from_bytes(bytes)?,
        ))
    } else if bytes.len() == FORS_VERSIONED_SIGNATURE_BYTES {
        ForsFewTimeSignature::from_versioned_bytes(bytes)
    } else {
        None
    }
}

/// Signs a FORS proof-of-possession over [`escape_root_pop_digest`] for `(chain, account, root)`
/// consuming a durably reserved single-use [`ReservedForsSignature`] token produced by
/// [`ForsLeafGuard::reserve_signature`] (`08 HIGH-07`).
///
/// Supports both `ForsHashSuite::Sha256V1` (9,248 B raw encoding) and `ForsHashSuite::Shake256V2`
/// (9,249 B suite-tagged encoding), verified identically by [`verify_escape_root_pop`].
pub fn sign_escape_root_pop(
    chain: &ChainDomain,
    account: &Address,
    escape: &mut ForsFewTimeKeypair,
    reserved: ReservedForsSignature,
) -> Result<Vec<u8>, ForsError> {
    let root = escape.public_key().root;
    let digest = escape_root_pop_digest(chain, account, &root);
    let sig = escape.sign_with_reserved_slot(digest.as_bytes(), reserved)?;
    Ok(encode_fors_escape_sig(escape.hash_suite(), &sig))
}

/// Durably reserves a FORS signature slot via [`ForsLeafGuard`] + [`DurableForsSink`] **before**
/// signing a proof-of-possession over [`escape_root_pop_digest`] (`08 HIGH-07`).
pub fn sign_escape_root_pop_durable<S: DurableForsSink>(
    chain: &ChainDomain,
    account: &Address,
    escape: &mut ForsFewTimeKeypair,
    guard: &mut ForsLeafGuard,
    sink: &mut S,
) -> Result<Vec<u8>, ForsGuardError<S::Error>> {
    let root = escape.public_key().root;
    let digest = escape_root_pop_digest(chain, account, &root);
    let sig = escape.sign_durable(digest.as_bytes(), guard, sink)?;
    Ok(encode_fors_escape_sig(escape.hash_suite(), &sig))
}

/// Verifies a FORS proof-of-possession signature over [`escape_root_pop_digest`] for
/// `(chain, account, escape_root)`, preventing mempool front-running DoS on `RegisterEscapeKey`
/// and `ReplaceEscapeKey` (`08 HIGH-07`).
///
/// Accepts both V1 `FORS-SHA256-32x8` (9,248 B) and V2 `FORS-SHAKE256-32x8` (9,249 B versioned)
/// signatures; never panics on untrusted bytes.
#[must_use]
pub fn verify_escape_root_pop(
    chain: &ChainDomain,
    account: &Address,
    escape_root: &Hash32,
    pop_sig_bytes: &[u8],
) -> bool {
    if *escape_root == Hash32::ZERO {
        return false;
    }
    let Some((suite, sig)) = decode_fors_escape_sig(pop_sig_bytes) else {
        return false;
    };
    let digest = escape_root_pop_digest(chain, account, escape_root);
    let pk = ForsFewTimePublicKey { root: *escape_root };
    pk.verify_with_suite(suite, digest.as_bytes(), &sig)
}

/// Like [`verify_escape_root_pop`], additionally requiring that the FORS signature's wire suite
/// matches `expected_suite` (so a SHA-256 V1 PoP cannot satisfy a `ForsShake256Root` member or
/// vice versa).
#[must_use]
pub fn verify_escape_root_pop_for_suite(
    chain: &ChainDomain,
    account: &Address,
    escape_root: &Hash32,
    expected_suite: ForsHashSuite,
    pop_sig_bytes: &[u8],
) -> bool {
    if *escape_root == Hash32::ZERO {
        return false;
    }
    let Some((suite, sig)) = decode_fors_escape_sig(pop_sig_bytes) else {
        return false;
    };
    if suite != expected_suite {
        return false;
    }
    let digest = escape_root_pop_digest(chain, account, escape_root);
    let pk = ForsFewTimePublicKey { root: *escape_root };
    pk.verify_with_suite(suite, digest.as_bytes(), &sig)
}

/// What the account's active key signs to register its escape root. Also the operation's id.
pub fn escape_root_register_digest(
    chain: &ChainDomain,
    account: &Address,
    active_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
) -> Hash32 {
    escape_root_register_digest_for(chain, account, active_pubkey, escape_root, fee, false)
}

/// [`escape_root_register_digest`], or with `escape_signed_only` the digest of a registration
/// that also opts the account into accepting only key changes signed by the escape key. The two
/// use different domains, so neither signature can be read as the other.
pub fn escape_root_register_digest_for(
    chain: &ChainDomain,
    account: &Address,
    active_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
    escape_signed_only: bool,
) -> Hash32 {
    chain_domain_hash(
        if escape_signed_only {
            "XCR.ACCOUNT.ESCAPE_ROOT_REGISTER_ESCAPE_ONLY.V1"
        } else {
            "XCR.ACCOUNT.ESCAPE_ROOT_REGISTER.V2"
        },
        chain,
        &[
            account.as_bytes(),
            &[active_pubkey.scheme as u8],
            active_pubkey.merkle_root.as_bytes(),
            escape_root.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Signs registering `escape` as the escape key of the wallet's own account, which must not
/// have rotated yet: `(account, pubkey, tx_id, signature)`. With `escape_signed_only` the
/// account accepts only key changes signed by the escape key from then on.
pub fn sign_escape_root_register(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    escape: &ForsFewTimePublicKey,
    fee: Amount,
    escape_signed_only: bool,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let account = kp.address();
    let pubkey = kp.public_key();
    let tx_id = escape_root_register_digest_for(
        chain,
        &account,
        &pubkey,
        &escape.root,
        fee,
        escape_signed_only,
    );
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    (account, pubkey, tx_id, sig)
}

/// Maximum FORS escape signatures permitted per registered `escape_root` (`CRYPTO-03`).
pub const MAX_ESCAPE_SIGNATURES: u8 = 8;

/// Deterministic nullifier slot recording one FORS escape signature under `escape_root`.
pub fn escape_sig_use_nullifier(escape_root: &Hash32, slot: u8) -> Hash32 {
    domain_hash(
        "XCR.NULLIFIER.FORS_ESCAPE_USE.V1",
        &[escape_root.as_bytes(), &[slot]],
    )
}

/// Domain for escape-root replacement digests (signed by the current FORS escape key).
pub const ESCAPE_ROOT_REPLACE_TAG: &str = "XCR.ACCOUNT.ESCAPE_ROOT_REPLACE.V1";

/// Why registering or replacing an escape root is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeRootError {
    /// The key is not the account's active key.
    NotTheActiveKey,
    /// The signature is not the active key's over the registration.
    BadSignature,
    /// The account already has an escape root; use escape-signed replacement instead.
    AlreadyRegistered,
    /// The escape root is all-zero, unchanged, or already registered to another account.
    InvalidEscapeRoot,
    /// The account has no escape root to replace.
    NoEscapeRoot,
    /// The presented escape public key does not match the stored escape root.
    WrongEscapeKey,
    /// The FORS escape signature over the replacement digest is invalid.
    BadEscapeSignature,
    /// The FORS proof-of-possession over the new escape root is missing or invalid (`08 HIGH-07`).
    BadEscapePop,
    /// The FORS escape-signature budget under the old root is exhausted.
    EscapeSignaturesExhausted,
}

impl core::fmt::Display for EscapeRootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotTheActiveKey => "that key may not act for this account",
            Self::BadSignature => "invalid escape key registration signature",
            Self::AlreadyRegistered => {
                "this account already has an escape key; replace it with an escape-signed replace"
            }
            Self::InvalidEscapeRoot => "invalid or already-claimed escape key root",
            Self::NoEscapeRoot => "this account has no escape key to replace",
            Self::WrongEscapeKey => "that escape key is not the one registered for this account",
            Self::BadEscapeSignature => "invalid escape key replacement signature",
            Self::BadEscapePop => "invalid FORS proof-of-possession for escape key root",
            Self::EscapeSignaturesExhausted => {
                "this escape key has no remaining signature budget for a replacement"
            }
        })
    }
}

/// The key record to store when `account` first registers `escape_root`.
///
/// First registration is signed by the active account key. If an escape root is already present,
/// this refuses with [`EscapeRootError::AlreadyRegistered`]: only
/// [`check_escape_root_replacement`] (escape-signed) may change it afterward, so a classical
/// forger of the ordinary key cannot swap the hatch.
#[allow(clippy::too_many_arguments)]
pub fn check_escape_root_registration(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
    escape_signed_only: bool,
    sig: &[u8],
) -> Result<KeyRecord, EscapeRootError> {
    if !authorised_spend_key(account, current_key_record, presented_pubkey) {
        return Err(EscapeRootError::NotTheActiveKey);
    }
    if current_key_record.is_some_and(|r| r.escape_root.is_some()) {
        return Err(EscapeRootError::AlreadyRegistered);
    }
    if *escape_root == Hash32::ZERO {
        return Err(EscapeRootError::InvalidEscapeRoot);
    }
    let digest = escape_root_register_digest_for(
        chain,
        account,
        presented_pubkey,
        escape_root,
        fee,
        escape_signed_only,
    );
    if !Signature::from_bytes(sig).is_some_and(|s| presented_pubkey.verify(digest.as_bytes(), &s)) {
        return Err(EscapeRootError::BadSignature);
    }
    Ok(KeyRecord {
        generation: current_key_record.map_or(0, |r| r.generation),
        active_pubkey: *presented_pubkey,
        escape_root: Some(*escape_root),
        escape_signed_only,
    })
}

/// [`check_escape_root_registration`] plus mandatory FORS proof-of-possession verification over
/// [`escape_root_pop_digest`] (`08 HIGH-07`), preventing mempool front-running DoS against global
/// escape-root uniqueness.
#[allow(clippy::too_many_arguments)]
pub fn check_escape_root_registration_with_pop(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
    escape_signed_only: bool,
    sig: &[u8],
    escape_pop_sig: &[u8],
) -> Result<KeyRecord, EscapeRootError> {
    let record = check_escape_root_registration(
        chain,
        account,
        current_key_record,
        presented_pubkey,
        escape_root,
        fee,
        escape_signed_only,
        sig,
    )?;
    if !verify_escape_root_pop(chain, account, escape_root, escape_pop_sig) {
        return Err(EscapeRootError::BadEscapePop);
    }
    Ok(record)
}

/// Digest the current escape key signs to replace the registered root with `new_escape_root`.
///
/// `escape_sig_slot` is the FORS budget slot consumed under the **old** root (0..[`MAX_ESCAPE_SIGNATURES`]).
pub fn escape_root_replace_digest(
    chain: &ChainDomain,
    account: &Address,
    old_escape_root: &Hash32,
    new_escape_root: &Hash32,
    fee: Amount,
    escape_sig_slot: u8,
) -> Hash32 {
    chain_domain_hash(
        ESCAPE_ROOT_REPLACE_TAG,
        chain,
        &[
            account.as_bytes(),
            old_escape_root.as_bytes(),
            new_escape_root.as_bytes(),
            &fee.bits().to_le_bytes(),
            &[escape_sig_slot],
        ],
    )
}

/// Signs replacing this wallet's escape root with `new_escape`'s root. Returns
/// `(account, old_escape_pubkey, new_root, tx_id, escape_sig_bytes, slot)`.
/// Volatile FORS counter: tests and release suite only (`K-02`).
#[cfg(any(test, feature = "release-suite"))]
pub fn sign_escape_root_replace(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    new_escape: &ForsFewTimePublicKey,
    fee: Amount,
    escape_sig_slot: u8,
) -> (Address, ForsFewTimePublicKey, Hash32, Hash32, Vec<u8>) {
    let account = crate::keys::account_keypair(master_seed).address();
    let mut old = escape_keypair(master_seed);
    let old_pk = old.public_key();
    let tx_id = escape_root_replace_digest(
        chain,
        &account,
        &old_pk.root,
        &new_escape.root,
        fee,
        escape_sig_slot,
    );
    #[allow(clippy::expect_used)]
    // INVARIANT: freshly derived FORS escape keypair always has full remaining signature budget.
    let sig = old
        .sign(tx_id.as_bytes())
        .expect("fresh escape keypair has remaining FORS budget");
    (account, old_pk, new_escape.root, tx_id, sig.to_bytes())
}

/// Signed escape-root replacement bundle `(account, old_escape_pubkey, new_escape_root, tx_id, sig_bytes)`.
pub type SignedEscapeRootReplace = (Address, ForsFewTimePublicKey, Hash32, Hash32, Vec<u8>);

/// Durably reserves a FORS slot via `guard` + `sink` before signing an escape-root replacement
/// under `old_escape`, supporting both V1 SHA-256 and V2 SHAKE256 FORS keypairs.
#[allow(clippy::too_many_arguments)]
pub fn sign_escape_root_replace_durable<S: DurableForsSink>(
    chain: &ChainDomain,
    account: Address,
    old_escape: &mut ForsFewTimeKeypair,
    guard: &mut ForsLeafGuard,
    sink: &mut S,
    new_escape: &ForsFewTimePublicKey,
    fee: Amount,
    escape_sig_slot: u8,
) -> Result<SignedEscapeRootReplace, ForsGuardError<S::Error>> {
    let old_pk = old_escape.public_key();
    let tx_id = escape_root_replace_digest(
        chain,
        &account,
        &old_pk.root,
        &new_escape.root,
        fee,
        escape_sig_slot,
    );
    let sig = old_escape.sign_durable(tx_id.as_bytes(), guard, sink)?;
    let sig_bytes = encode_fors_escape_sig(old_escape.hash_suite(), &sig);
    Ok((account, old_pk, new_escape.root, tx_id, sig_bytes))
}

/// The key record to store when `account` replaces its escape root, signed by the **current**
/// escape key. Consumes FORS budget slot `escape_sig_slot` under the old root (caller records the
/// matching nullifier). Ordinary account keys cannot authorize replacement.
#[allow(clippy::too_many_arguments)]
pub fn check_escape_root_replacement(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: &KeyRecord,
    current_escape_pubkey: &ForsFewTimePublicKey,
    new_escape_root: &Hash32,
    fee: Amount,
    escape_sig_slot: u8,
    escape_sig: &[u8],
) -> Result<KeyRecord, EscapeRootError> {
    let Some(old_root) = current_key_record.escape_root else {
        return Err(EscapeRootError::NoEscapeRoot);
    };
    if current_escape_pubkey.root != old_root {
        return Err(EscapeRootError::WrongEscapeKey);
    }
    if *new_escape_root == Hash32::ZERO || *new_escape_root == old_root {
        return Err(EscapeRootError::InvalidEscapeRoot);
    }
    if escape_sig_slot >= MAX_ESCAPE_SIGNATURES {
        return Err(EscapeRootError::EscapeSignaturesExhausted);
    }
    let Some((suite, sig)) = decode_fors_escape_sig(escape_sig) else {
        return Err(EscapeRootError::BadEscapeSignature);
    };
    let digest = escape_root_replace_digest(
        chain,
        account,
        &old_root,
        new_escape_root,
        fee,
        escape_sig_slot,
    );
    if !current_escape_pubkey.verify_with_suite(suite, digest.as_bytes(), &sig) {
        return Err(EscapeRootError::BadEscapeSignature);
    }
    Ok(KeyRecord {
        generation: current_key_record.generation,
        active_pubkey: current_key_record.active_pubkey,
        escape_root: Some(*new_escape_root),
        escape_signed_only: current_key_record.escape_signed_only,
    })
}

/// [`check_escape_root_replacement`] plus mandatory FORS proof-of-possession verification over
/// `new_escape_root` (`08 HIGH-07`), preventing replacement front-running DoS.
#[allow(clippy::too_many_arguments)]
pub fn check_escape_root_replacement_with_pop(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: &KeyRecord,
    current_escape_pubkey: &ForsFewTimePublicKey,
    new_escape_root: &Hash32,
    fee: Amount,
    escape_sig_slot: u8,
    escape_sig: &[u8],
    new_escape_pop_sig: &[u8],
) -> Result<KeyRecord, EscapeRootError> {
    let record = check_escape_root_replacement(
        chain,
        account,
        current_key_record,
        current_escape_pubkey,
        new_escape_root,
        fee,
        escape_sig_slot,
        escape_sig,
    )?;
    if !verify_escape_root_pop(chain, account, new_escape_root, new_escape_pop_sig) {
        return Err(EscapeRootError::BadEscapePop);
    }
    Ok(record)
}
