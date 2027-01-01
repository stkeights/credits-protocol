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

//! Core deterministic types, fixed-point `XCR` arithmetic, `Account & Vault` state
//! machines, 4-dot `CredchipStatus`, and phased monetary primitives for Credits (`XCR`).
//!
//! Layer 1 deliberately omits any `freeze` or `blacklist` fields on accounts so bearer
//! sovereignty is enforced structurally at the type level.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use core::fmt;

include!(concat!(env!("OUT_DIR"), "/version_meta.rs"));

/// Release series version (`MAJOR.MINOR`, e.g. `"0.4"`).
pub const SEMVER_VERSION: &str = env!("XCR_SEMVER_VERSION");

/// Short 7-character lowercase Git commit SHA embedded at compile time (e.g. `"fe2b71f"`).
pub const GIT_SHORT_SHA: &str = env!("XCR_COMPUTED_GIT_SHA");

/// Canonical dot-separated artifact version (`MAJOR.MINOR.BUILD.SHA`, e.g. `"0.4.113.fe2b71f"`).
pub const FULL_VERSION: &str = env!("XCR_FULL_VERSION");

/// Official supranational-style ticker for Credits (`ISO 4217` `X`-prefix convention).
pub const TICKER: &str = "XCR";

/// Plain-text Unicode symbol fallback (`∀` — "For All", matching the Double-Bar V geometry).
pub const SYMBOL_FALLBACK: char = '∀';

/// Number of base-10 fractional digits in `Amount` (`1 XCR = 10^12 bits`).
pub const AMOUNT_DECIMALS: u32 = 12;

/// Base integer precision: `1 Credit (XCR) = 1,000,000,000,000 bits` (12 decimal places).
pub const BITS_PER_CREDIT: u128 = 1_000_000_000_000;

/// Everyday sub-unit: `1 Chip (Centicredit) = 0.01 XCR = 10,000,000,000 bits`.
pub const BITS_PER_CHIP: u128 = 10_000_000_000;

/// Sticky instant/committee fee floor (`10,000,000 bits = 0.000010 XCR`).
///
/// Intentional vs elastic room quiet floor of [`ELASTIC_FEE_FLOOR_BITS`] (`0.000001 XCR`): rooms
/// may fall to the elastic floor under `elastic_fee_rooms`; this 10x premium stays signalable and
/// must not be collapsed to the elastic floor.
pub const MIN_BASE_FEE_BITS: u128 = 10_000_000;

/// Elastic quiet-era fee floor (`1,000,000 bits = 0.000001 XCR`), matching the legacy 1-bit elastic
/// floor at 6 decimal places.
pub const ELASTIC_FEE_FLOOR_BITS: u128 = 1_000_000;

/// How a node's refusal starts when a payment is turned away by the recipient's own deposit
/// filter, so wallets can recognise it and tell the sender plainly. Reply text only; nothing
/// on-chain depends on it.
pub const DEPOSIT_FILTER_REFUSAL: &str = "refused by the recipient's deposit filter";
/// The node's refusal when the amount is below the recipient's minimum deposit.
pub const DEPOSIT_FILTER_BELOW_MINIMUM: &str =
    "refused by the recipient's deposit filter: the amount is below their minimum deposit";
/// The node's refusal when the recipient only accepts senders they've approved.
pub const DEPOSIT_FILTER_NOT_APPROVED: &str = "refused by the recipient's deposit filter: they only accept payments from senders they've approved";

/// Worker share of transaction fees (`70%` paid immediately to active epoch workers).
pub const FEE_WORKER_SHARE_BPS: u64 = 7_000;

/// Closed-loop Security Endurance Pool share (`15%` recycled smoothly over a 1-year half-life).
pub const FEE_ENDURANCE_SHARE_BPS: u64 = 1_500;

/// Exponential per-epoch drip divisor for `SecurityEndurancePool` (`525,600` 1-min epochs = 1 year).
pub const ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS: u64 = 525_600;

/// Suite-agile single-signer post-quantum signature ceiling (`36,864` bytes = 36 KiB).
///
/// Sized above NIST Level-5 `SLH-DSA-SHAKE-256s` (`29,857 B` = `tag (1) || pk (64) || sig (29,792)`),
/// `SLH-DSA-SHAKE-128f` (`17,089 B`), `SLH-DSA-SHAKE-128s` (`7,857 B`), `HybridMlDsa87` (`7,317 B`),
/// `HybridMlDsa65` (`5,359 B`), and post-lattice stealth claim envelopes so BFT, EdgeRelay, Archival,
/// Release, Handshake, and Stealth paths never wire-reject hash-based migration suites (`[E-04]`).
pub const MAX_AGILE_SIG_BYTES: usize = 36_864;

/// Unwraps a 32-bit Bitcoin `nTime` timestamp into an extended 64-bit Unix timestamp anchored
/// within `±2^31` seconds (`±68.09` years) of `ref_unix_u64`.
///
/// Eliminates the Year-2106 (`2^32 = 4,294,967,296`, `2106-02-07`) 32-bit `nTime` rollover cliff
/// across multi-century genesis and HTLC timestamp comparisons while remaining exact for pre-2106,
/// rollover-boundary, and Year-3027+ timestamps.
#[inline]
#[must_use]
pub const fn unwrap_btc_ntime_u64(ntime_u32: u32, ref_unix_u64: u64) -> u64 {
    let ref_low = ref_unix_u64 as u32;
    let signed_delta = ntime_u32.wrapping_sub(ref_low) as i32;
    if signed_delta >= 0 {
        ref_unix_u64.saturating_add(signed_delta as u64)
    } else {
        let mag = signed_delta.unsigned_abs() as u64;
        if ref_unix_u64 >= mag {
            ref_unix_u64 - mag
        } else {
            ntime_u32 as u64
        }
    }
}

pub mod account_state;
mod amount;
mod chain_domain;
pub mod credchip_status;
pub mod digest_width;
mod fees;
mod hex;
mod ids;
pub mod inheritance;
pub mod state_commitment;
mod transactions;
pub mod u256;
pub mod vault_state;

pub use account_state::*;
pub use amount::*;
pub use chain_domain::*;
pub use credchip_status::*;
pub use digest_width::*;
pub use fees::*;
pub use hex::*;
pub use ids::*;
pub use inheritance::*;
pub use state_commitment::*;
pub use transactions::*;
pub use u256::*;
pub use vault_state::*;

const _: () = {
    assert!(core::mem::size_of::<Hash32>() == 32);
    assert!(core::mem::size_of::<Address>() == 32);
    assert!(core::mem::size_of::<Amount>() == 16);
    assert!(core::mem::size_of::<EpochId>() == 8);
    assert!(core::mem::size_of::<ShardId>() == 2);
    assert!(core::mem::size_of::<DigestWidth>() == 1);
    assert!(core::mem::size_of::<U256>() == 32);
    assert!(BITS_PER_CREDIT == 10u128.pow(AMOUNT_DECIMALS));
    assert!(BITS_PER_CHIP * 100 == BITS_PER_CREDIT);
    assert!(MIN_BASE_FEE_BITS > ELASTIC_FEE_FLOOR_BITS);
    assert!(FEE_WORKER_SHARE_BPS + FEE_ENDURANCE_SHARE_BPS < 10_000);
    assert!(ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS == 525_600);
    assert!(MAX_AGILE_SIG_BYTES >= 29_857);
};

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;

#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;
