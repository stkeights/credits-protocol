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

//! **On-chain `@name.xcr` handles.**
//!
//! Resolves human-readable `@alice.xcr` handles directly from Merkle-authenticated Layer-1 state
//! without relying on ICANN domain registrars, DNS servers, or TLS Certificate Authorities:
//! - Canonical names: `3..=24` chars (`a-z`, `0-9`, `_`, `-`), displayed as `@<name>.xcr`.
//! - Anti-squatting fee is **100% protocol-routed** (`85%` PoNC miners + `15%` permanent burn; `0%` company cut).
//! - Maps `@name.xcr` -> `(owner_account, owner_pubkey, stealth_meta_uri)` with `1-RTT` key rotation/transfer.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_crypto::{Keypair, PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Mainnet launch Dutch-auction decay window for scarce `3..=4`-char handles (`30 days` =
/// `43,200` 1-minute epochs, matching `StateHygieneRules::launch_handle_dutch_epochs`).
pub const DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS: u64 = 43_200;

/// Normalizes `@alice.xcr`, `@alice`, or `alice.xcr` into canonical lowercase `alice`.
pub fn normalize_xcr_handle(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(stripped) = s.strip_prefix('@') {
        s = stripped.to_owned();
    }
    if let Some(stripped) = s.strip_suffix(".xcr") {
        s = stripped.to_owned();
    }
    if !(3..=24).contains(&s.len()) || s.starts_with("address") || s.starts_with("node") {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(s)
}

/// Formats a normalized handle (`alice`) in canonical display form (`@alice.xcr`).
pub fn format_xcr_handle(normalized: &str) -> String {
    format!("@{normalized}.xcr")
}

/// Anti-squatting registration fee (`1.00 XCR` for scarce 3-4 char names; `0.10 XCR` for 5+ chars).
#[must_use]
pub const fn registration_fee_for_handle(normalized: &str) -> Amount {
    if normalized.len() <= 4 {
        Amount::from_bits(xcr_primitives::BITS_PER_CREDIT)
    } else {
        Amount::from_bits(10 * xcr_primitives::BITS_PER_CHIP)
    }
}

/// Epoch- and namespace-aware registration fee (`docs/SELF_REGULATION.md` §3.4 `SR-12`):
/// - When `launch_dutch_epochs == 0` (`LocalDevnet`), equals [`registration_fee_for_handle`].
/// - During the launch window (`epoch < launch_dutch_epochs`), scarce `3..=4`-char handles decay
///   linearly from `50.0 XCR` at `Epoch 0` to `1.0 XCR` at `launch_dutch_epochs` (`30 days`).
/// - Above `100,000` active handles, adds `+1x` base fee per `100,000` active handles (up to `17x`)
///   so century-scale namespace squatting stays expensive while human handles stay affordable.
pub fn registration_fee_for_handle_at_epoch(
    normalized: &str,
    epoch: u64,
    launch_dutch_epochs: u64,
    active_handle_count: usize,
) -> Amount {
    let base = registration_fee_for_handle(normalized);
    if launch_dutch_epochs == 0 {
        return base;
    }
    let density_mult = 1u128 + ((active_handle_count / 100_000).min(16) as u128);
    let mut bits = base.bits().saturating_mul(density_mult);
    if normalized.len() <= 4 && epoch < launch_dutch_epochs {
        let remaining = (launch_dutch_epochs - epoch) as u128;
        let dutch_extra = base.bits().saturating_mul(49).saturating_mul(remaining)
            / (launch_dutch_epochs as u128);
        bits = bits.saturating_add(dutch_extra);
    }
    Amount::from_bits(bits)
}

/// Computes the exact consensus handle registration fee in `Amount` for `raw_handle` at
/// `(current_epoch, launch_dutch_epochs, active_handle_count)`, returning `None` if `raw_handle`
/// is invalid (`20 HIGH-11`).
pub fn handle_registration_fee_at(
    raw_handle: &str,
    current_epoch: u64,
    launch_dutch_epochs: u64,
    active_handle_count: usize,
) -> Option<Amount> {
    let name = normalize_xcr_handle(raw_handle)?;
    Some(registration_fee_for_handle_at_epoch(
        &name,
        current_epoch,
        launch_dutch_epochs,
        active_handle_count,
    ))
}

/// Computes the exact Mainnet consensus handle registration fee in base `bits` using
/// [`DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS`] (`43,200` epochs = 30-day 50× -> 1× launch Dutch decay
/// for scarce 3–4 char handles plus `+1×` per `100,000` active handles, `20 HIGH-11`).
pub fn handle_registration_fee_bits_at(
    raw_handle: &str,
    current_epoch: u64,
    active_handle_count: usize,
) -> Option<u128> {
    handle_registration_fee_at(
        raw_handle,
        current_epoch,
        DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
        active_handle_count,
    )
    .map(Amount::bits)
}

/// Validates and normalizes a hierarchical sub-handle `label.parent.xcr` (e.g. `pay.alice.xcr`,
/// `U-03`). `parent` must be a valid canonical handle (`3..=24` chars) and `label` must be
/// `1..=24` chars (`a-z`, `0-9`, `_`, `-`, with no leading or trailing `'-'`).
#[must_use]
pub fn validate_sub_handle(parent: &str, label: &str) -> Option<String> {
    let norm_parent = normalize_xcr_handle(parent)?;
    let norm_label = label.trim().to_ascii_lowercase();
    if !(1..=24).contains(&norm_label.len())
        || norm_label.starts_with('-')
        || norm_label.ends_with('-')
        || !norm_label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(format!("{norm_label}.{norm_parent}.xcr"))
}

/// Blinded commitment for 2-phase commit-reveal handle registration (`U-03`), bound to `chain`.
pub fn handle_commitment(
    chain: &ChainDomain,
    normalized_name: &str,
    owner: &Address,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.COMMITMENT.V1",
        chain,
        &[normalized_name.as_bytes(), owner.as_bytes(), salt],
    )
}

/// Phase-1 commit digest signed by `actor` in 2-phase handle registration (`U-03`).
pub fn handle_commit_digest(
    chain: &ChainDomain,
    commitment: &Hash32,
    actor: &Address,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.COMMIT.V1",
        chain,
        &[
            commitment.as_bytes(),
            actor.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

pub fn handle_register_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    owner: &Address,
    stealth_uri: &str,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.REGISTER.V3",
        chain,
        &[
            normalized_name.as_bytes(),
            owner.as_bytes(),
            stealth_uri.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub type SignedHandleRegistration = (String, Address, PublicKey, Amount, Hash32, Vec<u8>);

/// Signs a handle registration at the flat `1×` base fee (`salt = [0; 16]`).
///
/// NOTE (`20 HIGH-11`): On Mainnet during the 30-day launch Dutch-auction window
/// (`current_epoch < DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS`) for scarce `3..=4`-char handles or when
/// `active_handle_count >= 100_000`, callers MUST use [`sign_handle_register_at_epoch`] or
/// [`sign_handle_register_with_fee`] so the signed fee matches consensus.
pub fn sign_handle_register(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    raw_handle: &str,
    stealth_uri: &str,
) -> Result<SignedHandleRegistration, &'static str> {
    sign_handle_register_with_salt(chain, master_seed, raw_handle, stealth_uri, [0u8; 16])
}

/// Signs a handle registration at the flat `1×` base fee with an explicit `salt` (required when
/// re-registering a previously released handle).
///
/// NOTE (`20 HIGH-11`): During Mainnet's 30-day launch Dutch-auction window or above `100,000`
/// active handles, use [`sign_handle_register_at_epoch`] or [`sign_handle_register_with_fee`].
pub fn sign_handle_register_with_salt(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    raw_handle: &str,
    stealth_uri: &str,
    salt: [u8; 16],
) -> Result<SignedHandleRegistration, &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)");
    };
    let fee = registration_fee_for_handle(&name);
    sign_handle_register_with_fee(chain, master_seed, raw_handle, stealth_uri, fee, salt)
}

/// Signs a handle registration with an explicit consensus `fee` (e.g. from
/// [`registration_fee_for_handle_at_epoch`] or [`handle_registration_fee_at`]) and `salt`
/// (`20 HIGH-11`). Refuses fees below the 1× base floor for the handle length.
pub fn sign_handle_register_with_fee(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    raw_handle: &str,
    stealth_uri: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedHandleRegistration, &'static str> {
    let mut kp = crate::keys::account_keypair(master_seed);
    let owner = kp.address();
    sign_handle_register_with_keypair_and_fee(
        chain,
        owner,
        &mut kp,
        raw_handle,
        stealth_uri,
        fee,
        salt,
    )
}

/// Signs a handle registration at the exact consensus Dutch-decay & namespace-density fee for
/// `(current_epoch, launch_dutch_epochs, active_handle_count)` (`20 HIGH-11`).
#[allow(clippy::too_many_arguments)]
pub fn sign_handle_register_at_epoch(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    raw_handle: &str,
    stealth_uri: &str,
    current_epoch: u64,
    launch_dutch_epochs: u64,
    active_handle_count: usize,
    salt: [u8; 16],
) -> Result<SignedHandleRegistration, &'static str> {
    let Some(fee) = handle_registration_fee_at(
        raw_handle,
        current_epoch,
        launch_dutch_epochs,
        active_handle_count,
    ) else {
        return Err("handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)");
    };
    sign_handle_register_with_fee(chain, master_seed, raw_handle, stealth_uri, fee, salt)
}

/// Signs a handle registration with an explicit active account keypair (supporting rotated
/// post-lattice keys) and explicit consensus `fee` (`20 HIGH-11`).
pub fn sign_handle_register_with_keypair_and_fee(
    chain: &ChainDomain,
    owner: Address,
    owner_kp: &mut Keypair,
    raw_handle: &str,
    stealth_uri: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedHandleRegistration, &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)");
    };
    if stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return Err("stealth URI exceeds STEALTH_URI_MAX_LEN");
    }
    if fee < registration_fee_for_handle(&name) {
        return Err("handle registration fee is below the base handle fee floor");
    }
    let tx_id = handle_register_digest(chain, &name, &owner, stealth_uri, fee, &salt);
    let signature_bytes = crate::keys::sign_self_contained(owner_kp, tx_id.as_bytes());
    Ok((
        name,
        owner,
        owner_kp.public_key(),
        fee,
        tx_id,
        signature_bytes,
    ))
}

pub fn handle_transfer_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    current_owner: &Address,
    new_owner: &Address,
    new_stealth_uri: &str,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.TRANSFER.V2",
        chain,
        &[
            normalized_name.as_bytes(),
            current_owner.as_bytes(),
            new_owner.as_bytes(),
            new_stealth_uri.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_handle_transfer(
    chain: &ChainDomain,
    current_owner_seed: &[u8; 32],
    raw_handle: &str,
    new_owner: &Address,
    new_stealth_uri: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(String, Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("invalid handle name");
    };
    if new_stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return Err("stealth URI exceeds 200 bytes");
    }
    let mut kp = crate::keys::account_keypair(current_owner_seed);
    let owner = kp.address();
    let tx_id =
        handle_transfer_digest(chain, &name, &owner, new_owner, new_stealth_uri, fee, &salt);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((name, owner, kp.public_key(), tx_id, signature_bytes))
}

/// Checks an account's own signature `signature_bytes` over `digest`: `pubkey` may act for `owner` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_handle_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
#[must_use]
pub fn verify_handle_sig(
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_handle_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        owner,
        digest,
        signature_bytes,
    )
}

/// [`verify_handle_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `owner` now ([`crate::key_rotation::authorised_spend_key`]).
#[must_use]
pub fn verify_handle_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, owner, pubkey, digest, signature_bytes)
}

/// Epochs without signed activity (`5 years` = `2,628,000` 1-minute epochs) after which the
/// handle of a wallet holding no XCR becomes due to be freed. A wallet with funds keeps its handle
/// indefinitely and never renews (`docs/LONG_TERM_SUSTAINABILITY.md` #9). The rule table holds
/// the value in force (`xcr_consensus::HandleExpiryRules`).
pub const DEFAULT_HANDLE_LEASE_EPOCHS: u64 = 2_628_000;

/// Grace period (`30 days` = `43,200` epochs) after [`DEFAULT_HANDLE_LEASE_EPOCHS`] before a due
/// handle is actually freed.
pub const DEFAULT_HANDLE_GRACE_EPOCHS: u64 = 43_200;

/// What the owner signs to release `@name.xcr` back to the open namespace. Also the request's id;
/// `salt` lets an owner who takes the handle again release it again later.
pub fn handle_release_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    owner: &Address,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.RELEASE.V1",
        chain,
        &[
            normalized_name.as_bytes(),
            owner.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// A signed release: `(normalized_name, owner, owner_pubkey, tx_id, signature_bytes)`.
pub type SignedHandleRelease = (String, Address, PublicKey, Hash32, Vec<u8>);

/// Signs the release of `raw_handle` with the account key derived from `owner_seed`.
pub fn sign_handle_release(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    raw_handle: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedHandleRelease, &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("invalid handle name");
    };
    let mut kp = crate::keys::account_keypair(owner_seed);
    let owner = kp.address();
    let tx_id = handle_release_digest(chain, &name, &owner, fee, &salt);
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((name, owner, kp.public_key(), tx_id, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_normalization_pricing_and_signing_work() {
        assert_eq!(normalize_xcr_handle("@Alice.XCR").as_deref(), Some("alice"));
        assert_eq!(
            normalize_xcr_handle("bob_2027").as_deref(),
            Some("bob_2027")
        );
        assert!(normalize_xcr_handle("ab").is_none());
        assert!(normalize_xcr_handle("address").is_none());
        assert!(normalize_xcr_handle("node").is_none());

        assert_eq!(
            registration_fee_for_handle("dao"),
            Amount::from_credits(1).unwrap()
        );
        assert_eq!(
            registration_fee_for_handle("alice"),
            Amount::from_chips(10).unwrap()
        );

        let stealth_uri = xcr_crypto::StealthKeypair::from_seed(&[0x77; 32])
            .meta_address()
            .to_uri();
        let (name, owner, pk, _fee, digest, sig) =
            sign_handle_register(&crate::TEST_CHAIN, &[0x77; 32], "@Sam.xcr", &stealth_uri)
                .unwrap();
        assert_eq!(name, "sam");
        assert!(verify_handle_sig(&pk, &owner, &digest, &sig));

        let fee = Amount::from_bits(10);
        let (name, owner, pk, digest, sig) =
            sign_handle_release(&crate::TEST_CHAIN, &[0x77; 32], "@Sam.xcr", fee, [3; 16]).unwrap();
        assert_eq!(name, "sam");
        assert!(verify_handle_sig(&pk, &owner, &digest, &sig));
        assert_ne!(
            digest,
            handle_release_digest(&crate::TEST_CHAIN, "sam", &owner, fee, &[4; 16])
        );
    }

    #[test]
    fn launch_month_dutch_decay_and_density_tier_handle_signing() {
        // 20 HIGH-11 regression: scarce 3-4 char handles start at 50x (50.0 XCR) at Epoch 0,
        // decay linearly to 1x (1.0 XCR) at epoch 43,200, and scale with active_handle_count.
        assert_eq!(
            handle_registration_fee_bits_at("@sam.xcr", 0, 0),
            Some(Amount::from_credits(50).unwrap().bits())
        );
        assert_eq!(
            handle_registration_fee_bits_at("@sam.xcr", DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS / 2, 0),
            Some(Amount::from_chips(2_550).unwrap().bits()) // 25.50 XCR
        );
        assert_eq!(
            handle_registration_fee_bits_at("@sam.xcr", DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS, 0),
            Some(Amount::from_credits(1).unwrap().bits())
        );
        // 5+ char handles are unaffected by launch Dutch decay, but scale +1x per 100k handles.
        assert_eq!(
            handle_registration_fee_bits_at("@alice.xcr", 0, 0),
            Some(Amount::from_chips(10).unwrap().bits())
        );
        assert_eq!(
            handle_registration_fee_bits_at("@alice.xcr", 0, 100_000),
            Some(Amount::from_chips(20).unwrap().bits())
        );
        assert_eq!(
            handle_registration_fee_bits_at("@alice.xcr", 0, 2_000_000),
            Some(Amount::from_chips(170).unwrap().bits()) // capped at 17x
        );

        let (name, owner, pk, signed_fee, tx_id, sig) = sign_handle_register_at_epoch(
            &crate::TEST_CHAIN,
            &[0x77; 32],
            "@dao.xcr",
            "",
            0,
            DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
            0,
            [0x12; 16],
        )
        .unwrap();
        assert_eq!(name, "dao");
        assert_eq!(signed_fee, Amount::from_credits(50).unwrap());
        assert_eq!(
            tx_id,
            handle_register_digest(
                &crate::TEST_CHAIN,
                "dao",
                &owner,
                "",
                signed_fee,
                &[0x12; 16]
            )
        );
        assert!(verify_handle_sig(&pk, &owner, &tx_id, &sig));

        // Explicitly passing a fee below the base floor is refused.
        assert!(
            sign_handle_register_with_fee(
                &crate::TEST_CHAIN,
                &[0x77; 32],
                "@dao.xcr",
                "",
                Amount::from_chips(50).unwrap(),
                [0; 16],
            )
            .is_err()
        );
    }
}
