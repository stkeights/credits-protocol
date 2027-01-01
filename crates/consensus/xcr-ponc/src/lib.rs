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

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
//! Fair-Launch **Proof of Network Compute (PoNC)** & **Protocol-Native Share-DAG**.
//!
//! - **Genesis Supply = `0.000000 XCR`** (zero premine, zero insider allocation).
//! - **CPU-First Egalitarian VM:** Memory-hard scratchpad execution tuned to consumer laptop CPUs.
//! - **Useful Server Scale-Out:** Dedicated servers earn higher weighted shares by producing
//!   verified recursive ZK epoch state proofs and serving QUIC relay traffic.
//! - **Pool-Free Rewards:** Solo nodes insert lower-difficulty shares directly into the on-chain
//!   Epoch Share-DAG and receive deterministic proportional payouts every epoch.

extern crate alloc;

pub mod difficulty;
pub mod epoch_dag;
pub mod forwarding_pay;
pub mod payout_root;
pub mod recursive_zk_fold_freeze;
pub mod share;
pub mod share_weight;
pub mod vm;
pub mod zk_fold_vm;

use xcr_primitives::BITS_PER_CREDIT;

pub use difficulty::*;
pub use epoch_dag::*;
pub use forwarding_pay::{
    BOUND_ADJUST_WINDOW_EPOCHS, BOUND_STEP_BPS, CONFIRM_DEADBAND_PPT, EDGE_RELAY_ACTIVATED,
    EPOCHS_PER_DAY, FORWARDING_PAY_SIMS_GREEN, FORWARDING_PHI_BYTES, ForwardingPhi,
    MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH, MAX_RELAY_ISSUED_PER_RECEIVER_MULTIPLIER,
    MAX_RELAY_RECEIPT_SIGNATURE_BYTES, MAX_RELAY_RECEIPTS_PER_BUNDLE,
    MIN_DISTINCT_RELAY_PEERS_DEVNET, MIN_DISTINCT_RELAY_PEERS_MAINNET, PHI_CEILING_GENESIS_BPS,
    PHI_FLOOR_GENESIS_BPS, PHI_FLOOR_MIN_BPS, PHI_GENESIS_BPS, PHI_HARD_CAP_BPS,
    RELAY_CONTEXT_DIGEST_DOMAIN, RELAY_RECEIPT_DIGEST_DOMAIN, RELAY_RECEIPT_DOMAIN,
    RELAY_RECEIPT_LEAF_DOMAIN, RELAY_RECEIPT_NODE_DOMAIN, RELAY_RECEIPT_ROOT_DOMAIN,
    ReceiptInclusionProof, RelayAntiCartelPolicy, RelayScoringOptions, RelayTrafficKind,
    SignedRelayReceipt, TARGET_GENESIS_MS, TARGET_MAX_MS, TARGET_WINDOW_EPOCHS,
    compute_receipt_root, compute_relay_context_digest, edge_relay_accepted, forwarding_weight,
    is_supported_relay_receipt_scheme, isqrt_u128, pin_state, prove_receipt_inclusion,
    refuse_edge_relay, score_relay_receipts, score_relay_receipts_hardened,
    score_relay_receipts_with_keys, score_relay_receipts_with_options, split_forwarding_pool,
    split_reward_pools, verify_committed_receipt_subset, verify_receipt_inclusion,
};
pub use payout_root::*;
pub use recursive_zk_fold_freeze::{
    PIN_AUTHOR, PIN_CTX, PIN_EPOCH, PIN_FOLD_0, PIN_FOLD_7, PIN_NONCE_0, PIN_NONCE_7, PIN_ROOT,
    PIN_SEED, PIN_SIGNAL_BITS, PIN_TX_COUNT, ZK_FOLD_CTX_DOMAIN, ZK_FOLD_CTX_DOMAIN_NEXT,
    ZK_FOLD_RECURSE_BITS, ZK_FOLD_ROUND0_BITS, ZK_FOLD_ROUNDS, fold_digests_match_pins,
    pin_digests, pin_vector as recursive_zk_fold_pin_vector,
};
pub use share::*;
pub use share_weight::*;
pub use vm::*;
pub use zk_fold_vm::*;

/// Initial Epoch 0 bootstrap issuance (`100 XCR` = `10^14` bits per epoch across all Share-DAG
/// workers, at 12 decimal places).
pub const INITIAL_EPOCH_EMISSION_BITS: u128 = 100 * BITS_PER_CREDIT;

/// Perpetual tail emission: `5 XCR` = `5 × 10^12` bits per epoch (2.628 M XCR a year). That is
/// about 2.1% of supply in year 10, falling slowly as supply grows (about 1% near year 60), before
/// fee burns.
pub const TAIL_EPOCH_EMISSION_BITS: u128 = 5 * BITS_PER_CREDIT;

const _: () = {
    assert!(INITIAL_EPOCH_EMISSION_BITS >= TAIL_EPOCH_EMISSION_BITS);
    assert!(TAIL_EPOCH_EMISSION_BITS > 0);
    assert!(EDGE_RELAY_DAG_QUOTA_BPS + MIN_CPU_DAG_RESERVE_BPS <= 10_000);
    assert!(MAX_ZK_DAG_QUOTA_BPS + MIN_CPU_DAG_RESERVE_BPS == 10_000);
    assert!(MAX_POUSW_EMISSION_BONUS_BPS <= 2_000);
    assert!(MAX_PHYSICAL_WORK_ZERO_BITS == 108);
};

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;

#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

#[cfg(test)]
mod tests;
