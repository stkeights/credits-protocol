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

//! **Opening an Account.** Only an Account's own key may open it: the registration is signed by the
//! key whose address the Account has, over the address, the daily limit, the starting grant it
//! asks for (test networks only) and the network ([`ChainDomain`]). Nobody else can create a
//! Account for someone else's key, or choose its daily limit for them.

use alloc::vec::Vec;
use xcr_crypto::{Keypair, PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// What an Account's key signs to open its Account.
pub fn account_registration_digest(
    chain: &ChainDomain,
    address: &Address,
    daily_limit: Amount,
    grant_from_miner: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.POCKET.REGISTER.V1",
        chain,
        &[
            address.as_bytes(),
            &daily_limit.bits().to_le_bytes(),
            &grant_from_miner.bits().to_le_bytes(),
        ],
    )
}

/// Signs the registration of the wallet's own Account (the account key of `master_seed`). Returns
/// its address, its public key and the signature.
pub fn sign_account_registration(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    daily_limit: Amount,
    grant_from_miner: Amount,
) -> (Address, PublicKey, Vec<u8>) {
    sign_account_registration_with_key(
        chain,
        &mut crate::keys::account_keypair(master_seed),
        daily_limit,
        grant_from_miner,
    )
}

/// Signs the registration of `kp`'s own Account, for a key that is not a wallet's account key
/// (a miner's reward key, a test key).
pub fn sign_account_registration_with_key(
    chain: &ChainDomain,
    kp: &mut Keypair,
    daily_limit: Amount,
    grant_from_miner: Amount,
) -> (Address, PublicKey, Vec<u8>) {
    let address = kp.address();
    let digest = account_registration_digest(chain, &address, daily_limit, grant_from_miner);
    let signature = crate::keys::sign_self_contained(kp, digest.as_bytes());
    (address, kp.public_key(), signature)
}

/// Whether `signature` is `public_key`'s registration of its own Account at `address`.
#[must_use]
pub fn verify_account_registration(
    chain: &ChainDomain,
    address: &Address,
    public_key: &PublicKey,
    daily_limit: Amount,
    grant_from_miner: Amount,
    signature: &[u8],
) -> bool {
    let digest = account_registration_digest(chain, address, daily_limit, grant_from_miner);
    crate::keys::verify_address_sig(public_key, address, &digest, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_accounts_own_key_registers_it_and_the_limit_is_bound() {
        let chain = crate::TEST_CHAIN;
        let limit = Amount::from_credits(40).unwrap();
        let (address, public_key, sig) =
            sign_account_registration(&chain, &[0x31; 32], limit, Amount::ZERO);
        assert!(verify_account_registration(
            &chain,
            &address,
            &public_key,
            limit,
            Amount::ZERO,
            &sig
        ));
        // Another limit, another grant or another network: refused.
        assert!(!verify_account_registration(
            &chain,
            &address,
            &public_key,
            Amount::ZERO,
            Amount::ZERO,
            &sig
        ));
        assert!(!verify_account_registration(
            &chain,
            &address,
            &public_key,
            limit,
            Amount::from_credits(1).unwrap(),
            &sig
        ));
        let other_chain = ChainDomain::new("xcr-other-net", chain.genesis_hash);
        assert!(!verify_account_registration(
            &other_chain,
            &address,
            &public_key,
            limit,
            Amount::ZERO,
            &sig
        ));
        // A third party signing for the owner's address with its own key: refused.
        let (_, other_pk, other_sig) =
            sign_account_registration(&chain, &[0x32; 32], limit, Amount::ZERO);
        assert!(!verify_account_registration(
            &chain,
            &address,
            &other_pk,
            limit,
            Amount::ZERO,
            &other_sig
        ));
    }
}
