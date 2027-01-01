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

//! Zero-dependency **operating-system CSPRNG and volatile memory wipe** (`xcr-csprng`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local OS entropy and memory-wipe primitives never invoked inside consensus
//!   verification; platform support and hardening can evolve locally while keeping the no-fallback contract.
//!
//! Every secret in Credits (wallet seeds, node identities, Shamir entropy, HTLC
//! preimages, ephemeral keys, keystore salts, CSRF tokens) must come from the operating
//! system's cryptographically secure random number generator, never from the clock, process ID
//! or file paths, all of which an attacker can guess.
//!
//! - **Windows:** `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
//! - **Linux, Android, FreeBSD, DragonFly, illumos, Solaris:** `getrandom(2)` (blocking only until
//!   the kernel CSPRNG is initialized; no cached file descriptor; requires glibc 2.25+ on Linux
//!   and Android API 28+).
//! - **Apple (macOS, iOS, tvOS, watchOS, visionOS), OpenBSD, NetBSD:** `getentropy(2)` in
//!   256-byte chunks (requires macOS 10.12+ / iOS 10+ / tvOS 10+ / watchOS 3+ / visionOS 1+ /
//!   NetBSD 10.0+).
//! - **Other Unix:** reads `/dev/urandom` via a cached `OnceLock<File>` descriptor (avoiding file
//!   descriptor exhaustion under `RLIMIT_NOFILE`).
//! - **WebAssembly (`wasm32`):** compiles cleanly and returns
//!   [`CsprngError::UnsupportedTarget`] so hosts can supply `crypto.getRandomValues` (or
//!   `wasi:random`) instead.
//!
//! There is deliberately no fallback: if the OS generator fails or is unavailable, callers get an
//! error instead of weak entropy.
//!
//! It also holds the volatile memory wipe primitives ([`zeroize_bytes`], [`zeroize_slice`],
//! [`zeroize_vec`], and their `wipe_*` aliases) plus the [`Zeroize`] trait and [`Zeroizing`] RAII
//! wrapper: a volatile write per element, which the compiler must perform, followed by a `SeqCst`
//! compiler fence. This crate contains zero network socket code.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

pub mod csprng;
#[cfg(any(all(test, feature = "std"), feature = "release-suite"))]
mod release_probe;
pub mod zeroize;

pub use csprng::{CsprngError, OS_RNG_CONTRACT, fill_bytes, random_32};
#[cfg(any(all(test, feature = "std"), feature = "release-suite"))]
pub use release_probe::release_probe;
pub use zeroize::{
    Zeroize, Zeroizing, wipe_bytes, wipe_slice, wipe_vec, zeroize_bytes, zeroize_slice, zeroize_vec,
};
