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

//! Path-converting FX payments and fee-in-token transfer signing rules.

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

#[allow(clippy::too_many_arguments)]
pub fn converting_payment_digest(
    chain: &ChainDomain,
    payer: &Address,
    recipient: &Address,
    in_asset_id: &Hash32,
    max_in_units: u64,
    out_asset_id: Option<&Hash32>,
    min_out_amount_or_units: u128,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    let mut out_tag = [0u8; 33];
    if let Some(aid) = out_asset_id {
        out_tag[0] = 1;
        out_tag[1..33].copy_from_slice(aid.as_bytes());
    }
    chain_domain_hash(
        "XCR.ORDER_BOOK.CONVERTING_PAY.V2",
        chain,
        &[
            payer.as_bytes(),
            recipient.as_bytes(),
            in_asset_id.as_bytes(),
            &max_in_units.to_le_bytes(),
            &out_tag,
            &min_out_amount_or_units.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_converting_payment(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    in_asset_id: &Hash32,
    max_in_units: u64,
    out_asset_id: Option<&Hash32>,
    min_out_amount_or_units: u128,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if max_in_units == 0 || min_out_amount_or_units == 0 {
        return Err("max_in_units and min_out_amount_or_units must be > 0");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let payer = kp.address();
    let tx_id = converting_payment_digest(
        chain,
        &payer,
        recipient,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out_amount_or_units,
        fee,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((payer, kp.public_key(), tx_id, signature_bytes))
}

/// Digest for a token transfer whose network fee is paid in the token (no XCR needed).
pub fn token_fee_transfer_digest(
    chain: &ChainDomain,
    asset_id: &Hash32,
    sender: &Address,
    recipient: &Address,
    units: u64,
    fee_token_units: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.TOKEN.SEND_FEE_IN_TOKEN.V2",
        chain,
        &[
            asset_id.as_bytes(),
            sender.as_bytes(),
            recipient.as_bytes(),
            &units.to_le_bytes(),
            &fee_token_units.to_le_bytes(),
            salt,
        ],
    )
}

/// Signs a token transfer that pays the network fee in `asset_id` units.
pub fn sign_token_fee_transfer(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: &Hash32,
    recipient: &Address,
    units: u64,
    fee_token_units: u64,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if units == 0 || fee_token_units == 0 || units.checked_add(fee_token_units).is_none() {
        return Err("units and fee_token_units must be > 0 without overflow");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let sender = kp.address();
    let xfer_id = token_fee_transfer_digest(
        chain,
        asset_id,
        &sender,
        recipient,
        units,
        fee_token_units,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, xfer_id.as_bytes());
    Ok((sender, kp.public_key(), xfer_id, signature_bytes))
}

#[cfg(test)]
#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::Signature;

    #[test]
    fn token_fee_transfer_signature_verifies() {
        let asset = Hash32::from_bytes([0x44; 32]);
        let rcpt = Address::from_bytes([0x22; 32]);
        let (snd, pk, xid, sig) = sign_token_fee_transfer(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            &asset,
            &rcpt,
            50,
            2,
            [9u8; 16],
        )
        .unwrap();
        assert_eq!(pk.to_address(), snd);
        let s = Signature::from_bytes(&sig).unwrap();
        assert!(pk.verify(xid.as_bytes(), &s));
    }
}
