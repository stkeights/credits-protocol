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

//! Randomness from the operating system: the only source of secrets in the workspace.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local OS entropy wrapper used off-chain for keys, nonces, and blinding;
//!   safe to refine locally while preserving the no-weaker-fallback OS RNG security contract.
//!
//! Freeze-adjacent contract (SHOULD S-C7): every secret draw goes through [`xcr_csprng`]
//! ([`xcr_csprng::OS_RNG_CONTRACT`]); there is no clock / PID / path / `getrandom`-crate fallback.

/// Re-export of the freeze-adjacent contract string pinned in release / constitution probes.
pub use xcr_csprng::OS_RNG_CONTRACT;

/// Fills `buf` from the operating system's CSPRNG (`BCryptGenRandom` / `/dev/urandom`).
///
/// Use this, never the clock, process ID or file paths, for every secret: seeds, nonces,
/// ephemeral keys, HTLC preimages, Shamir entropy, salts and tokens.
///
/// # Panics
/// Panics if the operating system's generator fails. There is deliberately no weaker fallback:
/// aborting is safer than issuing guessable keys.
pub fn os_random_fill(buf: &mut [u8]) {
    if let Err(e) = xcr_csprng::fill_bytes(buf) {
        #[allow(clippy::panic)]
        // FAIL-CLOSED: OS CSPRNG failure must abort rather than emit guessable secrets.
        {
            panic!("operating-system CSPRNG unavailable, refusing to generate weak secrets: {e}");
        }
    }
}

/// Returns 32 bytes from the operating system's CSPRNG. See [`os_random_fill`].
#[must_use]
pub fn os_random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    os_random_fill(&mut out);
    out
}

/// Returns 16 bytes from the operating system's CSPRNG (e.g. keystore salts). See
/// [`os_random_fill`].
#[must_use]
pub fn os_random_16() -> [u8; 16] {
    let mut out = [0u8; 16];
    os_random_fill(&mut out);
    out
}
