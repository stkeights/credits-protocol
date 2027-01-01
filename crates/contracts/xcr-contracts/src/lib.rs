// Frozen. A change here breaks the network.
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

//! Layer-1 contract rules for Credits (`XCR`): deterministic types, signing digests, and
//! signature checks with zero operating-system access.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod account_registration;
pub mod amm_pools;
pub use amm_pools::pool_liquidity_with_curve_digest_u128;
pub mod atomic_swap_offers;
pub mod bundles;
pub mod burn_receipts;
pub mod cancellable_sends;
pub mod century_backup;
pub mod cheques;
pub mod consensus_tx;
pub mod cosigner_cancel;
pub mod credscript;
pub mod cross_shard;
pub mod deeds;
pub mod deposit_filter;
pub mod drops;
pub mod endorsements;
pub mod extension_rollup;
pub mod fee_sponsorship;
pub mod fiat_indexed_pay;
pub mod free_transfers;
pub mod gateway_interop;
pub mod group_pledges;
pub mod guardian_keys;
pub mod handles;
pub mod held_payments;
pub mod htlc;
pub mod inheritance;
pub mod key_rotation;
pub mod keys;
pub mod lanes;
pub mod metered_cheques;
pub mod milestone_pledges;
pub mod mnemonic;
pub mod multipart_qr;
pub mod offline_allowance;
pub mod oracle_feeds;
pub mod order_book;
pub mod paychan;
pub mod payment_uri;
pub mod polls;
pub mod recurring_mandates;
pub mod restricted_keys;
pub mod reward_policy;
pub mod sealed_blobs;
pub mod session_keys;
pub mod shamir_codec;
pub mod smart_order_router;
pub mod token_payments;
pub mod tokens;
pub mod unified_address;
pub mod vault;
pub mod watch_uri;
pub mod wire;

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;

#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

#[cfg(test)]
pub(crate) const TEST_CHAIN: xcr_primitives::ChainDomain =
    xcr_primitives::ChainDomain::new("xcr-contracts-test", xcr_primitives::Hash32([0x9a; 32]));
