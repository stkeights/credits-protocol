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

//! Fiat-indexed invoice settlement digests and signatures (`local_currency_pay_digest`,
//! `sign_local_currency_payment`).

use alloc::string::String;
use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use crate::oracle_feeds::{is_valid_feed_id, verify_price_sig_in};

#[allow(clippy::too_many_arguments)]
pub fn local_currency_pay_digest(
    chain: &ChainDomain,
    payer: &Address,
    recipient: &Address,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.PRICE.LOCAL_CURRENCY_PAY.V2",
        chain,
        &[
            payer.as_bytes(),
            recipient.as_bytes(),
            feed_id.as_bytes(),
            &fiat_cents.to_le_bytes(),
            &max_xcr_spend.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// V3 local-currency payment digest binding `deadline_unix` and `max_fee`.
#[allow(clippy::too_many_arguments)]
pub fn local_currency_pay_digest_v2(
    chain: &ChainDomain,
    payer: &Address,
    recipient: &Address,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    max_fee: Amount,
    deadline_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.PRICE.LOCAL_CURRENCY_PAY.V3",
        chain,
        &[
            payer.as_bytes(),
            recipient.as_bytes(),
            feed_id.as_bytes(),
            &fiat_cents.to_le_bytes(),
            &max_xcr_spend.bits().to_le_bytes(),
            &max_fee.bits().to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            salt,
        ],
    )
}

/// Returns `true` when `deadline_unix` is non-zero and `now_unix` is on or before `deadline_unix`.
#[inline]
pub const fn local_currency_pay_deadline_ok(deadline_unix: u64, now_unix: u64) -> bool {
    deadline_unix > 0 && now_unix <= deadline_unix
}

/// Deadline-bound fiat-indexed payment (`V3` digest, `XCR.PRICE.LOCAL_CURRENCY_PAY.V3`),
/// preventing indefinite retention and opportunistic execution against oracle rate swings (`C-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalCurrencyPayment {
    pub tx_id: Hash32,
    pub payer: Address,
    pub payer_pubkey: PublicKey,
    pub recipient: Address,
    pub feed_id: String,
    pub fiat_cents: u64,
    pub max_xcr_spend: Amount,
    pub max_fee: Amount,
    pub deadline_unix: u64,
    pub salt: [u8; 16],
    pub signature_bytes: Vec<u8>,
}

impl LocalCurrencyPayment {
    /// Canonical `V3` digest binding `deadline_unix` and `max_fee`.
    pub fn expected_digest(&self, chain: &ChainDomain) -> Hash32 {
        local_currency_pay_digest_v2(
            chain,
            &self.payer,
            &self.recipient,
            &self.feed_id,
            self.fiat_cents,
            self.max_xcr_spend,
            self.max_fee,
            self.deadline_unix,
            &self.salt,
        )
    }

    /// Validates that `deadline_unix` is non-zero and not yet expired at `now_unix`.
    pub const fn validate_deadline(&self, now_unix: u64) -> Result<(), &'static str> {
        if self.deadline_unix == 0 {
            return Err("local-currency payment requires a non-zero deadline_unix");
        }
        if !local_currency_pay_deadline_ok(self.deadline_unix, now_unix) {
            return Err("local-currency payment deadline has expired");
        }
        Ok(())
    }

    /// Validates fields, deadline against `now_unix`, `V3` digest, and active payer signature.
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        if !is_valid_feed_id(&self.feed_id) || self.fiat_cents == 0 || self.max_xcr_spend.is_zero()
        {
            return Err("invalid local-currency payment parameters");
        }
        self.validate_deadline(now_unix)?;
        if self.expected_digest(chain) != self.tx_id
            || !verify_price_sig_in(
                keys,
                &self.payer_pubkey,
                &self.payer,
                &self.tx_id,
                &self.signature_bytes,
            )
        {
            return Err("invalid LocalCurrencyPayment V3 signature");
        }
        Ok(())
    }
}

/// Signs a deadline-bound V3 local-currency payment (`XCR.PRICE.LOCAL_CURRENCY_PAY.V3`),
/// rejecting `deadline_unix == 0`.
#[allow(clippy::too_many_arguments)]
pub fn sign_local_currency_payment_v2(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    max_fee: Amount,
    deadline_unix: u64,
    salt: [u8; 16],
) -> Result<LocalCurrencyPayment, &'static str> {
    if !is_valid_feed_id(feed_id) || fiat_cents == 0 || max_xcr_spend.is_zero() {
        return Err("invalid local-currency payment parameters");
    }
    if deadline_unix == 0 {
        return Err("local-currency payment requires a non-zero deadline_unix");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let payer = kp.address();
    let tx_id = local_currency_pay_digest_v2(
        chain,
        &payer,
        recipient,
        feed_id,
        fiat_cents,
        max_xcr_spend,
        max_fee,
        deadline_unix,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok(LocalCurrencyPayment {
        tx_id,
        payer,
        payer_pubkey: kp.public_key(),
        recipient: *recipient,
        feed_id: String::from(feed_id),
        fiat_cents,
        max_xcr_spend,
        max_fee,
        deadline_unix,
        salt,
        signature_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn sign_local_currency_payment(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if !is_valid_feed_id(feed_id) || fiat_cents == 0 || max_xcr_spend.is_zero() {
        return Err("invalid local-currency payment parameters");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let payer = kp.address();
    let tx_id = local_currency_pay_digest(
        chain,
        &payer,
        recipient,
        feed_id,
        fiat_cents,
        max_xcr_spend,
        fee,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((payer, kp.public_key(), tx_id, signature_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_currency_payment_v3_binds_and_enforces_deadline_unix() {
        let recipient = Address::from_bytes([0x22; 32]);
        let deadline = 1_800_000_600;
        let max_spend = Amount::from_credits(10).unwrap();
        let fee = Amount::from_bits(1_000);

        // Zero deadline is rejected at signing and deadline check time.
        assert!(!local_currency_pay_deadline_ok(0, 0));
        assert!(
            sign_local_currency_payment_v2(
                &crate::TEST_CHAIN,
                &[0x11; 32],
                &recipient,
                "USD/XCR",
                1_500,
                max_spend,
                fee,
                0,
                [5u8; 16],
            )
            .is_err()
        );

        let pay = sign_local_currency_payment_v2(
            &crate::TEST_CHAIN,
            &[0x11; 32],
            &recipient,
            "USD/XCR",
            1_500,
            max_spend,
            fee,
            deadline,
            [5u8; 16],
        )
        .unwrap();
        assert!(
            pay.verify_in(
                &crate::key_rotation::NotRotated,
                &crate::TEST_CHAIN,
                deadline
            )
            .is_ok()
        );
        // Expired by 1 second -> rejected.
        assert!(
            pay.verify_in(
                &crate::key_rotation::NotRotated,
                &crate::TEST_CHAIN,
                deadline + 1
            )
            .is_err()
        );
        // Tampering deadline invalidates signature.
        let mut extended = pay.clone();
        extended.deadline_unix = deadline + 3_600;
        assert!(
            extended
                .verify_in(
                    &crate::key_rotation::NotRotated,
                    &crate::TEST_CHAIN,
                    deadline + 1
                )
                .is_err()
        );
    }
}
