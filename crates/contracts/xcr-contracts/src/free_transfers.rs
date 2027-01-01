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

//! **Free daily transfers.**
//!
//! Every funded `Spending Account` gets **3 fee-free transfers every UTC day**, as long as each
//! one leaves at least `1.000000 XCR` in the Account ([`FREE_TRANSFER_MIN_BALANCE_BITS`]):
//! an Account's balance is its own unlocked money (whatever it has put into a contract is no
//! longer in it), and the minimum is measured after the transfer, so it cannot be spent through
//! fee-free transfers. Each one also counts against the Account's daily limit like any spend.
//! - Everyday person-to-person payments cost nothing.
//! - Bots and automated traders pay normal fees once their 3 free transfers are used.

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_primitives::{Address, Amount, BITS_PER_CREDIT, ChainDomain, Hash32};

/// Number of free transfers per UTC day for funded Accounts.
pub const FREE_TRANSFERS_PER_DAY: u8 = 3;

/// The `Spending Account` balance (`1.000000000000 XCR`) a free transfer must leave behind, so
/// that fee-free transfers need money that stays put and cannot be farmed by empty Accounts.
pub const FREE_TRANSFER_MIN_BALANCE_BITS: u128 = BITS_PER_CREDIT;

/// Maximum share of blockspace reserved for fee-free transfers (`500 bps = 5%`, `F-04`).
pub const FREE_TRANSFER_LANE_CAP_BPS: u16 = 500;

/// Checks an optional anti-spam proof-of-work nonce for a free transfer (`F-04`).
#[inline]
pub fn free_transfer_pow_ok(tx_id: &Hash32, nonce: u64, min_zero_bits: u32) -> bool {
    domain_hash(
        "XCR.FREE_TRANSFER.POW.V1",
        &[tx_id.as_bytes(), &nonce.to_le_bytes()],
    )
    .leading_zeros()
        >= min_zero_bits
}

/// Checks an optional PoW nonce: succeeds when `min_zero_bits == 0` or `pow_nonce` satisfies
/// [`free_transfer_pow_ok`].
#[inline]
pub fn free_transfer_opt_pow_ok(
    tx_id: &Hash32,
    pow_nonce: Option<u64>,
    min_zero_bits: u32,
) -> bool {
    if min_zero_bits == 0 {
        return true;
    }
    pow_nonce.is_some_and(|n| free_transfer_pow_ok(tx_id, n, min_zero_bits))
}

/// Deterministic `0..=7` priority bucket derived from `balance` (in bits) and `age_epochs`
/// (`F-04`, zero floating point). Higher buckets receive priority in the free-transfer lane.
pub const fn balance_age_bucket(balance: u128, age_epochs: u64) -> u8 {
    let whole_xcr = balance / BITS_PER_CREDIT;
    let score = whole_xcr.saturating_mul(age_epochs as u128);
    if score == 0 {
        0
    } else if score < 1_000 {
        1
    } else if score < 10_000 {
        2
    } else if score < 100_000 {
        3
    } else if score < 1_000_000 {
        4
    } else if score < 10_000_000 {
        5
    } else if score < 100_000_000 {
        6
    } else {
        7
    }
}

pub fn free_transfer_digest(
    chain: &ChainDomain,
    sender: &Address,
    recipient: &Address,
    utc_day: u64,
    slot_index: u8,
    amount: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.FREE_TRANSFER.V2",
        chain,
        &[
            sender.as_bytes(),
            recipient.as_bytes(),
            &utc_day.to_le_bytes(),
            &[slot_index],
            &amount.bits().to_le_bytes(),
        ],
    )
}

pub fn sign_free_transfer(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    utc_day: u64,
    slot_index: u8,
    amount: Amount,
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if slot_index >= FREE_TRANSFERS_PER_DAY || amount.is_zero() {
        return Err("free transfer slot_index must be 0..3 and amount > 0");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let sender = kp.address();
    let tx_id = free_transfer_digest(chain, &sender, recipient, utc_day, slot_index, amount);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((sender, kp.public_key(), tx_id, signature_bytes))
}

/// Checks an account's own signature `signature_bytes` over `digest`: `pubkey` may act for `sender` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_free_transfer_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
#[must_use]
pub fn verify_free_transfer_sig(
    pubkey: &PublicKey,
    sender: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_free_transfer_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        sender,
        digest,
        signature_bytes,
    )
}

/// [`verify_free_transfer_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `sender` now ([`crate::key_rotation::authorised_spend_key`]).
#[must_use]
pub fn verify_free_transfer_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    sender: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, sender, pubkey, digest, signature_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_daily_transfer_enforces_slot_cap_and_verifies() {
        let rcpt = Address::from_bytes([0x55; 32]);
        assert!(
            sign_free_transfer(
                &crate::TEST_CHAIN,
                &[0x12; 32],
                &rcpt,
                20_000,
                3,
                Amount::from_chips(50).unwrap()
            )
            .is_err()
        );
        let (snd, pk, tx_id, sig) = sign_free_transfer(
            &crate::TEST_CHAIN,
            &[0x12; 32],
            &rcpt,
            20_000,
            0,
            Amount::from_chips(50).unwrap(),
        )
        .unwrap();
        assert!(verify_free_transfer_sig(&pk, &snd, &tx_id, &sig));
    }
}
