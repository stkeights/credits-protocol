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

//! RecursiveZk fold-proof digest freeze (SHOULD S-C4).
//!
//! Mainnet ships with `recursive_zk_fold_enabled = true` verified by `CanonicalZkFoldVerifier`
//! against real Suite-`0x02` Goldilocks + RPO-256 DEEP-ALI/FRI STARK `ZkFoldBatchProof` /
//! `ZkFoldShareProof` cryptographic execution proofs (`xcr_stark_circuits::ZkFoldBatchAir`,
//! `C-01` / `P-C09`). Work-binding digests stay pinned to these frozen 8-round SHA-256 fold and
//! V3 domain digests.

use crate::share::MIN_ZK_ZERO_BITS;
use crate::zk_fold_vm::{execute_zk_fold_from_context, execute_zk_fold_vm, zk_fold_context_hash};
use alloc::vec;
use alloc::vec::Vec;
use xcr_primitives::{Address, EpochId, Hash32};

/// Active fold-context domain (must match [`crate::zk_fold_context_hash`]).
pub const ZK_FOLD_CTX_DOMAIN: &str = "XCR.PONC.ZK_FOLD_CTX.V3";

/// Reserved successor domain (listed in `xcr_crypto::domain_inventory::RESERVED_SUCCESSORS`).
pub const ZK_FOLD_CTX_DOMAIN_NEXT: &str = "XCR.PONC.ZK_FOLD_CTX.V4";

/// Rounds in [`execute_zk_fold_from_context`] (round 0 + recursive 1..N).
pub const ZK_FOLD_ROUNDS: u32 = 8;

/// Bit length of the round-0 padded message (`context ‖ nonce` = 40 bytes).
pub const ZK_FOLD_ROUND0_BITS: u32 = 320;

/// Bit length of recursive round messages (`prev ‖ round` = 36 bytes).
pub const ZK_FOLD_RECURSE_BITS: u32 = 288;

/// Fixed freeze inputs for golden digests.
pub const PIN_EPOCH: EpochId = EpochId(0);
pub const PIN_SEED: [u8; 32] = [0x11; 32];
pub const PIN_AUTHOR: [u8; 32] = [0x22; 32];
pub const PIN_ROOT: [u8; 32] = [0x33; 32];
pub const PIN_TX_COUNT: u32 = 1;
pub const PIN_SIGNAL_BITS: u32 = 0;
pub const PIN_NONCE_0: u64 = 0;
pub const PIN_NONCE_7: u64 = 7;

/// Golden context hash for the pin inputs under V3.
pub const PIN_CTX: [u8; 32] = [
    232, 63, 214, 1, 23, 153, 80, 227, 226, 152, 147, 76, 25, 69, 166, 223, 114, 7, 111, 103, 78,
    230, 248, 36, 187, 229, 143, 129, 37, 30, 17, 199,
];

/// Golden fold digest for `PIN_NONCE_0`.
pub const PIN_FOLD_0: [u8; 32] = [
    56, 167, 82, 40, 100, 25, 219, 201, 20, 182, 109, 190, 70, 143, 213, 8, 100, 75, 133, 72, 72,
    248, 144, 142, 136, 141, 0, 209, 226, 164, 220, 137,
];

/// Golden fold digest for `PIN_NONCE_7`.
pub const PIN_FOLD_7: [u8; 32] = [
    119, 173, 31, 20, 254, 12, 152, 83, 207, 93, 250, 15, 61, 185, 37, 54, 28, 243, 104, 179, 163,
    200, 112, 217, 65, 94, 3, 197, 9, 181, 15, 105,
];

/// Compact pin vector (numeric constants only).
pub fn pin_vector() -> Vec<(&'static str, u64)> {
    vec![
        ("zk_fold_rounds", u64::from(ZK_FOLD_ROUNDS)),
        ("zk_fold_round0_bits", u64::from(ZK_FOLD_ROUND0_BITS)),
        ("zk_fold_recurse_bits", u64::from(ZK_FOLD_RECURSE_BITS)),
        ("min_zk_zero_bits", u64::from(MIN_ZK_ZERO_BITS)),
        ("pin_tx_count", u64::from(PIN_TX_COUNT)),
        ("pin_nonce_0", PIN_NONCE_0),
        ("pin_nonce_7", PIN_NONCE_7),
    ]
}

/// Context + fold digests for the freeze pin inputs.
pub fn pin_digests() -> (Hash32, Hash32, Hash32) {
    let seed = Hash32::from_bytes(PIN_SEED);
    let author = Address::from_bytes(PIN_AUTHOR);
    let root = Hash32::from_bytes(PIN_ROOT);
    let ctx = zk_fold_context_hash(
        PIN_EPOCH,
        &seed,
        &author,
        &root,
        PIN_TX_COUNT,
        PIN_SIGNAL_BITS,
    );
    let fold0 = execute_zk_fold_from_context(&ctx, PIN_NONCE_0);
    let fold7 = execute_zk_fold_vm(
        PIN_EPOCH,
        &seed,
        &author,
        &root,
        PIN_TX_COUNT,
        PIN_NONCE_7,
        PIN_SIGNAL_BITS,
    );
    (ctx, fold0, fold7)
}

/// Whether the live fold matches the frozen golden digests (call after constants are blessed).
pub fn fold_digests_match_pins() -> bool {
    let (ctx, fold0, fold7) = pin_digests();
    ctx.as_bytes() == &PIN_CTX && fold0.as_bytes() == &PIN_FOLD_0 && fold7.as_bytes() == &PIN_FOLD_7
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{DOMAIN_INVENTORY_ACTIVE, RESERVED_SUCCESSORS};

    #[test]
    fn golden_fold_digests_are_pinned() {
        let (ctx, fold0, fold7) = pin_digests();
        assert_ne!(fold0, fold7);
        assert_eq!(ctx.as_bytes(), &PIN_CTX);
        assert_eq!(fold0.as_bytes(), &PIN_FOLD_0);
        assert_eq!(fold7.as_bytes(), &PIN_FOLD_7);
        assert!(fold_digests_match_pins());
    }

    #[test]
    fn recursive_zk_domains_and_fold_constants_stay_frozen() {
        assert!(DOMAIN_INVENTORY_ACTIVE.contains(&ZK_FOLD_CTX_DOMAIN));
        assert!(RESERVED_SUCCESSORS.contains(&ZK_FOLD_CTX_DOMAIN_NEXT));
        assert_eq!(pin_vector()[0], ("zk_fold_rounds", 8));
        assert_eq!(MIN_ZK_ZERO_BITS, 6);
    }

    #[test]
    fn recursive_zk_batch_proof_uses_real_suite_02_stark_air() {
        use crate::zk_fold_vm::{
            MAX_ZK_FOLD_PROOF_BYTES, MAX_ZK_STEP_COMMITMENTS, MAX_ZK_VERIFIED_TX_COUNT,
            ZkFoldBatchProof,
        };
        use xcr_stark::{PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, ProofEnvelope};
        use xcr_stark_circuits::{
            MAX_ZK_FOLD_STARK_PROOF_BYTES, MAX_ZK_FOLD_STARK_STEPS, ZK_FOLD_BATCH_AIR_ID,
        };

        assert_eq!(ZK_FOLD_BATCH_AIR_ID, "xcr-stark-zk-fold-batch-v1");
        assert_eq!(MAX_ZK_VERIFIED_TX_COUNT, MAX_ZK_FOLD_STARK_STEPS);
        assert_eq!(MAX_ZK_FOLD_PROOF_BYTES, MAX_ZK_FOLD_STARK_PROOF_BYTES);
        assert_eq!(MAX_ZK_STEP_COMMITMENTS, 2);

        let seed = Hash32::from_bytes(PIN_SEED);
        let prev_root = Hash32::from_bytes(PIN_ROOT);
        let worker = Address::from_bytes(PIN_AUTHOR);
        let txs = [
            Hash32::from_bytes([0x41; 32]),
            Hash32::from_bytes([0x42; 32]),
        ];
        let proof = ZkFoldBatchProof::prove(PIN_EPOCH, worker, seed, prev_root, &txs, 0, None)
            .expect("Suite-0x02 STARK ZkFoldBatchProof must prove");
        assert!(proof.verify());
        let env = ProofEnvelope::decode(&proof.proof_bytes).expect("valid STARK envelope");
        assert_eq!(env.suite_id, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);

        // Mutating proof bytes or endpoint roots must fail STARK verification.
        let mut bad_bytes = proof.clone();
        bad_bytes.proof_bytes[0] ^= 0x01;
        assert!(!bad_bytes.verify());

        let mut bad_root = proof;
        bad_root.new_state_root.0[0] ^= 0x01;
        assert!(!bad_root.verify());
    }
}
