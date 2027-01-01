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

//! Planned purchasing-power index (`CLAIM-SAFE-06`). Not used by genesis.
//!
//! The index is an integer count of verified work hashes per credit paid. It cites no
//! national currency and uses no floating-point arithmetic.

/// Hashes of verified work per credit paid.
///
/// `None` when there is no work or no credits, because that input has no price.
/// Both inputs are whole numbers: `verified_work_hashes` is the work, `credits_paid` is
/// the credits paid for it.
pub fn hashes_per_credit(verified_work_hashes: u128, credits_paid: u128) -> Option<u128> {
    if verified_work_hashes == 0 || credits_paid == 0 {
        return None;
    }
    Some(verified_work_hashes / credits_paid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_per_credit_is_an_integer_index_and_zero_inputs_have_no_price() {
        assert_eq!(hashes_per_credit(0, 4), None);
        assert_eq!(hashes_per_credit(1_000, 0), None);
        assert_eq!(hashes_per_credit(0, 0), None);
        assert_eq!(hashes_per_credit(1_000_000, 4), Some(250_000));
        // Work that does not fill one credit is still an integer index.
        assert_eq!(hashes_per_credit(3, 4), Some(0));
        assert_eq!(hashes_per_credit(u128::MAX, 1), Some(u128::MAX));
    }
}
