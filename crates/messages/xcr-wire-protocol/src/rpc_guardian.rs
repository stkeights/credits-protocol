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

//! Wire encodings for Vault guardian key registration and lookup (`GuardianRegistrationWire`,
//! `GuardianKeyWire`).

use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Flag01, Hash, Pubkey, Sig, U32, U64};
use xcr_crypto::PublicKey;
use xcr_primitives::{Address, Hash32};

/// Registers a fresh vault guardian key for `owner`, signed by the account's hybrid key
/// (`xcr_sdk::guardian_keys`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianRegistrationWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub generation: u32,
    pub new_root: Hash32,
    pub active_from_unix: u64,
    pub sig: Vec<u8>,
}

/// An account's guardian key record. `registered` is false (and the rest zero) when it has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardianKeyWire {
    pub owner: Address,
    pub registered: bool,
    pub generation: u32,
    pub root: Hash32,
    pub active_from_unix: u64,
    pub previous_root: Hash32,
}

struct_codec! {
    /// A guardian key registration.
    pub(crate) GuardianRegistration for GuardianRegistrationWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, generation: U32, new_root: Hash,
        active_from_unix: U64, sig: Sig,
    }
}

struct_codec! {
    /// An account's guardian key record.
    pub(crate) GuardianKey for GuardianKeyWire {
        owner: Addr, registered: Flag01, generation: U32, root: Hash, active_from_unix: U64,
        previous_root: Hash,
    }
}
