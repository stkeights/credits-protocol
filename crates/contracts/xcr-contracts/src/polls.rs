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
//! **Polls (advisory, practice network only).**
//!
//! Coin holders can open a poll (`poll-create`), vote (`poll-vote`) or delegate their vote
//! (`poll-delegate`). A poll records opinion and **changes no rule**: rules change only through
//! compute-signalled upgrades (`docs/UPGRADES.md`). Polls about the emission schedule, a premine,
//! or freeze or clawback powers are refused outright, since those can never change.
use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Maximum UTF-8 byte length of an advisory poll title.
pub const MAX_POLL_TITLE_BYTES: usize = 128;
/// Constitutional parameter check enforcing Credit's forever-immutable monetary & sovereignty rules.
pub fn check_poll_parameter(param_key: &str, param_value: u64) -> Result<(), &'static str> {
    match param_key {
        "min_relay_fee_bits" => {
            if (100..=50_000).contains(&param_value) {
                Ok(())
            } else {
                Err("min_relay_fee_bits must remain within constitutional bounds 100..=50_000 bits")
            }
        }
        "max_credscript_ops" => {
            if (16..=128).contains(&param_value) {
                Ok(())
            } else {
                Err("max_credscript_ops must remain within constitutional bounds 16..=128 ops")
            }
        }
        "dormant_threshold_epochs" => {
            if (1_000..=5_000_000).contains(&param_value) {
                Ok(())
            } else {
                Err("dormant_threshold_epochs must remain within 1_000..=5_000_000")
            }
        }
        "public_goods_signal" => Ok(()),
        "max_supply" | "emission_schedule" | "premine" | "freeze_accounts" | "clawback" => Err(
            "UNCONSTITUTIONAL: monetary emission, 0% premine, and bearer sovereignty are forever immutable",
        ),
        _ => Err("unknown poll parameter key"),
    }
}

pub fn poll_create_digest(
    chain: &ChainDomain,
    proposer: &Address,
    title: &str,
    param_key: &str,
    param_value: u64,
    deadline_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POLL.CREATE.V2",
        chain,
        &[
            proposer.as_bytes(),
            title.as_bytes(),
            param_key.as_bytes(),
            &param_value.to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            salt,
        ],
    )
}

/// Poll creation digest binding an explicit `max_fee` cap.
#[allow(clippy::too_many_arguments)]
pub fn poll_create_digest_with_fee(
    chain: &ChainDomain,
    proposer: &Address,
    title: &str,
    param_key: &str,
    param_value: u64,
    deadline_unix: u64,
    max_fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POLL.CREATE.V3",
        chain,
        &[
            proposer.as_bytes(),
            title.as_bytes(),
            param_key.as_bytes(),
            &param_value.to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            &max_fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Poll delegation digest binding an explicit `max_fee` cap.
pub fn poll_delegate_digest_with_fee(
    chain: &ChainDomain,
    delegator: &Address,
    delegate: &Address,
    max_fee: Amount,
    seq_salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POLL.DELEGATE.V3",
        chain,
        &[
            delegator.as_bytes(),
            delegate.as_bytes(),
            &max_fee.bits().to_le_bytes(),
            seq_salt,
        ],
    )
}

/// Poll vote digest binding an explicit `max_fee` cap.
pub fn poll_vote_digest_with_fee(
    chain: &ChainDomain,
    poll_id: &Hash32,
    voter: &Address,
    choice: u8,
    max_fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.POLL.VOTE.V3",
        chain,
        &[
            poll_id.as_bytes(),
            voter.as_bytes(),
            &[choice],
            &max_fee.bits().to_le_bytes(),
        ],
    )
}

pub fn sign_poll_create(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    title: &str,
    param_key: &str,
    param_value: u64,
    deadline_unix: u64,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    let t = title.trim();
    let k = param_key.trim();
    if t.is_empty() || t.len() > 48 {
        return Err("poll title must be 1..=48 bytes");
    }
    check_poll_parameter(k, param_value)?;
    let mut kp = crate::keys::account_keypair(master_seed);
    let proposer = kp.address();
    let prop_id = poll_create_digest(chain, &proposer, t, k, param_value, deadline_unix, &salt);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, prop_id.as_bytes());
    Ok((proposer, kp.public_key(), prop_id, signature_bytes))
}

pub fn poll_delegate_digest(
    chain: &ChainDomain,
    delegator: &Address,
    delegate: &Address,
    seq_salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POLL.DELEGATE.V2",
        chain,
        &[delegator.as_bytes(), delegate.as_bytes(), seq_salt],
    )
}

pub fn sign_poll_delegate(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    delegate: &Address,
    seq_salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let delegator = kp.address();
    let tx_id = poll_delegate_digest(chain, &delegator, delegate, &seq_salt);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    (delegator, kp.public_key(), tx_id, signature_bytes)
}

/// `choice`: `1 = Yes`, `0 = No`, `2 = Abstain`.
pub fn poll_vote_digest(
    chain: &ChainDomain,
    poll_id: &Hash32,
    voter: &Address,
    choice: u8,
) -> Hash32 {
    chain_domain_hash(
        "XCR.POLL.VOTE.V2",
        chain,
        &[poll_id.as_bytes(), voter.as_bytes(), &[choice]],
    )
}

pub fn sign_poll_vote(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    poll_id: &Hash32,
    choice: u8,
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if choice > 2 {
        return Err("vote choice must be 0 (No), 1 (Yes), or 2 (Abstain)");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let voter = kp.address();
    let vote_id = poll_vote_digest(chain, poll_id, &voter, choice);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, vote_id.as_bytes());
    Ok((voter, kp.public_key(), vote_id, signature_bytes))
}
/// Checks an account's own signature `signature_bytes` over `digest`: `pubkey` may act for `actor` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_gov_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
#[must_use]
pub fn verify_gov_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_gov_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        signature_bytes,
    )
}

/// [`verify_gov_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
#[must_use]
pub fn verify_gov_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, signature_bytes)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_parameter_check_blocks_monetary_changes_and_allows_valid_polls() {
        assert!(check_poll_parameter("max_supply", 999_999_999).is_err());
        assert!(check_poll_parameter("freeze_accounts", 1).is_err());
        assert!(check_poll_parameter("min_relay_fee_bits", 500).is_ok());

        let (prop, pk, pid, sig) = sign_poll_create(
            &crate::TEST_CHAIN,
            &[0x21; 32],
            "Lower Relay Fee Floor to 400 bits",
            "min_relay_fee_bits",
            400,
            1_900_000_000,
            [1u8; 16],
        )
        .unwrap();
        assert!(verify_gov_sig(&pk, &prop, &pid, &sig));
    }
}
