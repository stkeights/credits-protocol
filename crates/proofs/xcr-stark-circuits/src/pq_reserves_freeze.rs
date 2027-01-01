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

//! PQ STARK proof-of-reserves circuit digest freeze (SHOULD S-C5).
//!
//! Gateway may stay classical at launch; if V2 is retained its frozen circuit ID, RPO domains,
//! and golden liability commitment stay unchanged. Any breaking statement-layout or AIR update
//! (such as gateway activation with an updated proof system) must bump to
//! [`PQ_SOLVENCY_AIR_ID_NEXT`] (`V3`) rather than redefining V2 in place.

use crate::closed_pool_freeze::PQ_SOLVENCY_AIR_ID;
use crate::pool::digest_bytes;
use crate::pq_reserves::{
    PQ_RES_LEAF_DOMAIN, PQ_RES_NODE_DOMAIN, PQ_RES_SUM_DOMAIN, PQ_SOLVENCY_DOMAIN,
    PQ_SOLVENCY_STATEMENT_BYTES, solvency_liability_commitment,
};
use alloc::vec;
use alloc::vec::Vec;
use xcr_stark::field::Fp;

/// Reserved successor AIR identity (gateway activation must bump here, not redefine V2).
pub const PQ_SOLVENCY_AIR_ID_NEXT: &str = "XCR.STARK.PQ_SOLVENCY_RESERVES.V3";

pub const PIN_LIABILITIES: u64 = 1_000;
pub const PIN_ASSETS: u64 = 2_000;
pub const PIN_BLIND: [u64; 3] = [7, 8, 9];

/// Golden liability commitment for the pin inputs under [`PQ_SOLVENCY_DOMAIN`].
pub const PIN_LIABILITY_COMMITMENT: [u8; 32] = [
    213, 3, 154, 200, 61, 62, 224, 7, 5, 217, 86, 111, 20, 58, 115, 132, 170, 137, 84, 195, 171,
    167, 57, 90, 181, 26, 250, 237, 21, 33, 179, 36,
];

/// Compact numeric pins.
pub fn pin_vector() -> Vec<(&'static str, u64)> {
    vec![
        ("pq_res_leaf_domain", PQ_RES_LEAF_DOMAIN),
        ("pq_res_node_domain", PQ_RES_NODE_DOMAIN),
        ("pq_solvency_domain", PQ_SOLVENCY_DOMAIN),
        ("pq_res_sum_domain", PQ_RES_SUM_DOMAIN),
        (
            "pq_solvency_statement_bytes",
            PQ_SOLVENCY_STATEMENT_BYTES as u64,
        ),
        ("pin_liabilities", PIN_LIABILITIES),
        ("pin_assets", PIN_ASSETS),
    ]
}

/// Liability commitment for the freeze pin inputs.
pub fn pin_liability_commitment() -> [u8; 32] {
    let blind = [
        Fp::new(PIN_BLIND[0]),
        Fp::new(PIN_BLIND[1]),
        Fp::new(PIN_BLIND[2]),
    ];
    digest_bytes(&solvency_liability_commitment(
        PIN_LIABILITIES,
        &blind,
        PIN_ASSETS,
    ))
}

/// Live digests match the frozen golden bytes and AIR IDs.
pub fn pq_reserves_digests_match_pins() -> bool {
    PQ_SOLVENCY_AIR_ID == "XCR.STARK.PQ_SOLVENCY_RESERVES.V2"
        && pin_liability_commitment() == PIN_LIABILITY_COMMITMENT
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::DOMAIN_INVENTORY_ACTIVE;

    #[test]
    fn pq_reserves_circuit_digests_are_reserved() {
        assert_eq!(pin_liability_commitment(), PIN_LIABILITY_COMMITMENT);
        assert!(pq_reserves_digests_match_pins());
        assert_eq!(PQ_SOLVENCY_STATEMENT_BYTES, 128);
        assert_eq!(pin_vector()[2], ("pq_solvency_domain", 0x5051_5233));
        assert!(DOMAIN_INVENTORY_ACTIVE.contains(&PQ_SOLVENCY_AIR_ID));
        assert!(DOMAIN_INVENTORY_ACTIVE.contains(&PQ_SOLVENCY_AIR_ID_NEXT));
    }
}
