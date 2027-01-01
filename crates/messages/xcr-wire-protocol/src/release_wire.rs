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

//! Pure, zero-I/O release-authority verification, signed manifest codecs (`XCR_NODE_RELEASE_V1`,
//! `XCR_RELEASE_POLICY_ROTATION_V1`, `XCR_RELEASE_SIGNAL_V1`, `XCR_ARCHIVES_V1`,
//! `XCR_UPDATE_V1`), `32 KiB` binary chunk Merkle trees, compute-supermajority signal tallies,
//! and PE Authenticode-stripping reproducible build hashing.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Pinned classical/post-quantum release authority keys, manifest text
//!   grammars, signing digests, chunk Merkle hashing, rotation thresholds, and PE Authenticode
//!   stripping are verified by deployed binaries; incompatible edits break trust in future updates.

mod archive_manifest;
mod authority;
mod desktop_manifest;
mod node_manifest;
mod pe_build_hash;
mod signals;

#[cfg(test)]
mod tests;

pub use archive_manifest::*;
pub use authority::*;
pub use desktop_manifest::*;
pub use node_manifest::*;
pub use pe_build_hash::*;
pub use signals::*;
