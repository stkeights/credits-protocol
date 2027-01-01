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

//! Four-dot Credchip hardware and wallet status indicator.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local hardware-card and wallet UI status struct; never serialized on-chain
//!   or committed into consensus state.

/// 4-Dot Credchip visual status indicator surfaced on hardware cards and mobile wallets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredchipStatus {
    /// Dot 1: Spending Account funded and ready for ~200 ms tap-to-pay.
    pub account_active: bool,
    /// Dot 2: Savings Vault withdrawal time-lock and hash-based (WOTS+) guardian root armed.
    pub vault_shielded: bool,
    /// Dot 3: Client-side ZK Proof of Innocence tree synced for regulated commerce.
    pub zk_proof_synced: bool,
    /// Dot 4: Local PoNC CPU / edge relay worker earning epoch micro-rewards.
    pub node_earning: bool,
}

impl CredchipStatus {
    pub const fn active_dots(&self) -> u8 {
        (self.account_active as u8)
            + (self.vault_shielded as u8)
            + (self.zk_proof_synced as u8)
            + (self.node_earning as u8)
    }
}
