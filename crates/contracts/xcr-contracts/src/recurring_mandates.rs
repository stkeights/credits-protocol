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

//! **Bounded on-chain pull subscriptions (`RecurringMandate`, `IFR-18`).**
//!
//! A payer authorizes a payee to pull up to `max_amount_per_period` once per `period_secs` until
//! `expires_unix`, backed by a `0.10 XCR` (`100,000 bits`) refundable storage bond. Optional
//! `undo_window_secs` escrows each pulled installment so the payer can undo an unwanted charge
//! inside the window or cancel the mandate outright at any time and reclaim 100% of the bond.

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Refundable storage bond locked when creating a recurring mandate (`0.10 XCR` = `10^11 bits`).
pub const MANDATE_DEPOSIT_BOND_BITS: u128 = 100_000_000_000;
/// Shortest allowed recurring billing period (`60 seconds`).
pub const MIN_MANDATE_PERIOD_SECS: u64 = 60;
/// Longest allowed recurring billing period (`366 days`).
pub const MAX_MANDATE_PERIOD_SECS: u64 = 366 * 86_400;
/// Longest allowed payer undo window on pulled installments (`7 days`).
pub const MAX_MANDATE_UNDO_WINDOW_SECS: u64 = 7 * 86_400;

/// Immutable terms committed to by a payer when creating a recurring mandate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecurringMandateTerms {
    pub payer: Address,
    pub payer_pubkey: PublicKey,
    pub payee: Address,
    pub max_amount_per_period: Amount,
    pub period_secs: u64,
    pub expires_unix: u64,
    pub undo_window_secs: u64,
    pub deposit_bond: Amount,
    pub fee: Amount,
    pub salt: [u8; 16],
}

impl RecurringMandateTerms {
    /// Deterministic mandate identifier committing to every term on `chain`.
    pub fn id(&self, chain: &ChainDomain) -> Hash32 {
        create_mandate_digest(chain, self)
    }
}

/// Computes the domain-separated creation digest (`mandate_id`) signed by `terms.payer`.
pub fn create_mandate_digest(chain: &ChainDomain, terms: &RecurringMandateTerms) -> Hash32 {
    chain_domain_hash(
        "XCR.MANDATE.CREATE.V1",
        chain,
        &[
            terms.payer.as_bytes(),
            &[terms.payer_pubkey.scheme as u8],
            terms.payer_pubkey.merkle_root.as_bytes(),
            terms.payee.as_bytes(),
            &terms.max_amount_per_period.bits().to_le_bytes(),
            &terms.period_secs.to_le_bytes(),
            &terms.expires_unix.to_le_bytes(),
            &terms.undo_window_secs.to_le_bytes(),
            &terms.deposit_bond.bits().to_le_bytes(),
            &terms.fee.bits().to_le_bytes(),
            &terms.salt,
        ],
    )
}

/// Builds and signs a new recurring mandate as the payer account derived from `master_seed`.
#[allow(clippy::too_many_arguments)]
pub fn sign_create_mandate(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    payee: &Address,
    max_amount_per_period: Amount,
    period_secs: u64,
    expires_unix: u64,
    undo_window_secs: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(RecurringMandateTerms, Hash32, Vec<u8>), &'static str> {
    if max_amount_per_period.is_zero() {
        return Err("max_amount_per_period must be > 0");
    }
    if !(MIN_MANDATE_PERIOD_SECS..=MAX_MANDATE_PERIOD_SECS).contains(&period_secs) {
        return Err("mandate period_secs out of bounds");
    }
    if undo_window_secs > MAX_MANDATE_UNDO_WINDOW_SECS {
        return Err("mandate undo_window_secs exceeds maximum (7 days)");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let payer = kp.address();
    if payer == *payee {
        return Err("mandate payer and payee must differ");
    }
    let terms = RecurringMandateTerms {
        payer,
        payer_pubkey: kp.public_key(),
        payee: *payee,
        max_amount_per_period,
        period_secs,
        expires_unix,
        undo_window_secs,
        deposit_bond: Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS),
        fee,
        salt,
    };
    let mandate_id = create_mandate_digest(chain, &terms);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, mandate_id.as_bytes());
    Ok((terms, mandate_id, signature_bytes))
}

/// Computes the domain-separated pull digest (`pull_id`) signed by `payee`.
pub fn pull_mandate_digest(
    chain: &ChainDomain,
    mandate_id: &Hash32,
    payee: &Address,
    amount: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.MANDATE.PULL.V1",
        chain,
        &[
            mandate_id.as_bytes(),
            payee.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Signs a recurring mandate pull (or matured-escrow settlement when `amount == Amount::ZERO`).
pub fn sign_pull_mandate(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    mandate_id: &Hash32,
    amount: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let payee = kp.address();
    let pull_id = pull_mandate_digest(chain, mandate_id, &payee, amount, fee, &salt);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, pull_id.as_bytes());
    (payee, kp.public_key(), pull_id, signature_bytes)
}

/// Computes the domain-separated undo (`is_cancel = false`) or cancel (`is_cancel = true`) digest
/// signed by `payer`.
pub fn undo_or_cancel_mandate_digest(
    chain: &ChainDomain,
    mandate_id: &Hash32,
    is_cancel: bool,
    payer: &Address,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.MANDATE.UNDO_OR_CANCEL.V1",
        chain,
        &[
            mandate_id.as_bytes(),
            &[u8::from(is_cancel)],
            payer.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Signs a recurring mandate undo (`is_cancel = false`) or full cancellation (`is_cancel = true`).
pub fn sign_undo_or_cancel_mandate(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    mandate_id: &Hash32,
    is_cancel: bool,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let payer = kp.address();
    let tx_id = undo_or_cancel_mandate_digest(chain, mandate_id, is_cancel, &payer, fee, &salt);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    (payer, kp.public_key(), tx_id, signature_bytes)
}

/// Stateless signature check for a non-rotated account over `digest`.
#[must_use]
pub fn verify_mandate_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_mandate_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        signature_bytes,
    )
}

/// Verifies `signature_bytes` over `digest` against `actor`'s active authorized spend key in `keys`.
#[must_use]
pub fn verify_mandate_sig_in(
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
    fn mandate_digests_bind_all_terms_and_verify_hybrid_signatures() {
        let payer_seed = [0x31; 32];
        let payee_seed = [0x32; 32];
        let payee = crate::keys::account_keypair(&payee_seed).address();
        let cap = Amount::from_credits(15).unwrap();
        let fee = Amount::from_bits(10);

        let (terms, mandate_id, create_sig) = sign_create_mandate(
            &crate::TEST_CHAIN,
            &payer_seed,
            &payee,
            cap,
            30 * 86_400,
            1_950_000_000,
            86_400,
            fee,
            [7; 16],
        )
        .unwrap();
        assert_eq!(terms.deposit_bond.bits(), MANDATE_DEPOSIT_BOND_BITS);
        assert_eq!(terms.id(&crate::TEST_CHAIN), mandate_id);
        assert!(verify_mandate_sig(
            &terms.payer_pubkey,
            &terms.payer,
            &mandate_id,
            &create_sig,
        ));

        // Mutating any term changes the digest and invalidates the signature.
        let mut altered = terms;
        altered.undo_window_secs = 0;
        let altered_id = create_mandate_digest(&crate::TEST_CHAIN, &altered);
        assert_ne!(altered_id, mandate_id);
        assert!(!verify_mandate_sig(
            &terms.payer_pubkey,
            &terms.payer,
            &altered_id,
            &create_sig,
        ));

        let (puller, puller_pk, pull_id, pull_sig) = sign_pull_mandate(
            &crate::TEST_CHAIN,
            &payee_seed,
            &mandate_id,
            cap,
            fee,
            [8; 16],
        );
        assert_eq!(puller, payee);
        assert!(verify_mandate_sig(&puller_pk, &puller, &pull_id, &pull_sig));

        let (canceller, canceller_pk, undo_id, undo_sig) = sign_undo_or_cancel_mandate(
            &crate::TEST_CHAIN,
            &payer_seed,
            &mandate_id,
            false,
            fee,
            [9; 16],
        );
        let (_, _, cancel_id, cancel_sig) = sign_undo_or_cancel_mandate(
            &crate::TEST_CHAIN,
            &payer_seed,
            &mandate_id,
            true,
            fee,
            [9; 16],
        );
        assert_ne!(undo_id, cancel_id);
        assert!(verify_mandate_sig(
            &canceller_pk,
            &canceller,
            &undo_id,
            &undo_sig
        ));
        assert!(verify_mandate_sig(
            &canceller_pk,
            &canceller,
            &cancel_id,
            &cancel_sig
        ));
    }

    #[test]
    fn sign_create_mandate_rejects_invalid_bounds_and_self_mandate() {
        let seed = [0x44; 32];
        let self_addr = crate::keys::account_keypair(&seed).address();
        let other = Address::from_bytes([0x55; 32]);
        let cap = Amount::from_bits(1_000);
        let fee = Amount::from_bits(10);

        assert!(
            sign_create_mandate(
                &crate::TEST_CHAIN,
                &seed,
                &other,
                Amount::ZERO,
                MIN_MANDATE_PERIOD_SECS,
                1_900_000_000,
                0,
                fee,
                [1; 16],
            )
            .is_err()
        );
        assert!(
            sign_create_mandate(
                &crate::TEST_CHAIN,
                &seed,
                &other,
                cap,
                MIN_MANDATE_PERIOD_SECS - 1,
                1_900_000_000,
                0,
                fee,
                [1; 16],
            )
            .is_err()
        );
        assert!(
            sign_create_mandate(
                &crate::TEST_CHAIN,
                &seed,
                &other,
                cap,
                MAX_MANDATE_PERIOD_SECS + 1,
                1_900_000_000,
                0,
                fee,
                [1; 16],
            )
            .is_err()
        );
        assert!(
            sign_create_mandate(
                &crate::TEST_CHAIN,
                &seed,
                &other,
                cap,
                MIN_MANDATE_PERIOD_SECS,
                1_900_000_000,
                MAX_MANDATE_UNDO_WINDOW_SECS + 1,
                fee,
                [1; 16],
            )
            .is_err()
        );
        assert!(
            sign_create_mandate(
                &crate::TEST_CHAIN,
                &seed,
                &self_addr,
                cap,
                MIN_MANDATE_PERIOD_SECS,
                1_900_000_000,
                0,
                fee,
                [1; 16],
            )
            .is_err()
        );
    }
}
