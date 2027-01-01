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

//! CAVP-inspired checks for STARK hash internals that are *custom* to Credits
//! (domain-separated SHA-256 Merkle + proof decode): deterministic pins, fail-closed
//! decode, and negative path verification. Not a NIST algorithm certificate — STARKs / RPO
//! are outside CAVP's approved-algorithm lists. RPO KATs live in `rpo_vectors.rs`.

use xcr_primitives::Hash32;
use xcr_stark::StarkProof;
use xcr_stark::merkle::{MerkleTree, hash_leaf, verify_path};
use xcr_stark::proof::Opening;

#[test]
fn merkle_leaf_domain_pin_is_deterministic() {
    // Fixed-byte pin so a silent domain rename (`XCR.STARK.MERKLE.LEAF.V1`) breaks CI.
    let leaf = hash_leaf(b"XCR.STARK.LEAF.PIN");
    assert_eq!(
        leaf.to_hex(),
        "87fecb3c25c43e378e0673a012f2a9e0de6dc8ac7e6e5013855b2a5bcf041588"
    );
}

#[test]
fn merkle_wrong_sibling_and_truncated_path_fail_closed() {
    let leaves: Vec<_> = (0..8u8).map(|i| hash_leaf(&[i])).collect();
    let tree = MerkleTree::new(leaves);
    let path = tree.prove(3);
    assert!(verify_path(&tree.root(), 3, &[3], &path));

    assert!(!verify_path(&tree.root(), 3, &[4], &path));
    assert!(!verify_path(&tree.root(), 2, &[3], &path));
    assert!(!verify_path(
        &tree.root(),
        3,
        &[3],
        &path[..path.len().saturating_sub(1)]
    ));
}

#[test]
fn stark_proof_decode_refuses_truncated_and_round_trips_empty() {
    assert!(StarkProof::from_bytes(&[]).is_none());
    assert!(StarkProof::from_bytes(&[0u8; 7]).is_none());

    let empty = StarkProof {
        trace_root: Hash32::ZERO,
        composition_root: Hash32::ZERO,
        ood_trace: Vec::new(),
        ood_trace_next: Vec::new(),
        ood_composition: Vec::new(),
        fri_roots: Vec::new(),
        fri_remainder: Vec::new(),
        pow_nonce: 0,
        trace: Opening::default(),
        composition: Opening::default(),
        fri: Vec::new(),
    };
    let bytes = empty.to_bytes();
    assert_eq!(StarkProof::from_bytes(&bytes).as_ref(), Some(&empty));
    assert!(StarkProof::from_bytes(&bytes[..bytes.len().saturating_sub(1)]).is_none());
}
