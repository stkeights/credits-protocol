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

//! Constant-time byte comparison preventing timing side-channel leaks on tags and points.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Internal constant-time comparison helper; safe to optimize or harden locally
//!   without affecting wire formats, storage, or consensus outcomes.

/// Constant-time byte-slice equality check preventing timing side-channel leaks on tags and points.
///
/// Each byte pair and the running accumulator pass through `core::hint::black_box` inside the loop
/// so LLVM cannot hoist an early-exit branch or replace the loop with a short-circuiting `memcmp`.
///
/// # Examples
///
/// ```
/// use xcr_crypto::ct_eq_slice;
///
/// assert!(ct_eq_slice(b"auth-tag-01", b"auth-tag-01"));
/// assert!(!ct_eq_slice(b"auth-tag-01", b"auth-tag-02"));
/// assert!(!ct_eq_slice(b"short", b"longer"));
/// ```
#[must_use]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff = core::hint::black_box(diff | (core::hint::black_box(x) ^ core::hint::black_box(y)));
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_slice_handles_equal_diff_and_length_mismatch() {
        assert!(ct_eq_slice(&[], &[]));
        assert!(ct_eq_slice(b"constant-time", b"constant-time"));
        assert!(!ct_eq_slice(b"constant-time", b"Constant-time"));
        assert!(!ct_eq_slice(b"constant-time", b"constant-timE"));
        assert!(!ct_eq_slice(b"constant-time", b"constant-tim"));
        assert!(!ct_eq_slice(&[0u8; 32], &[0u8; 31]));

        let a = [0x5Au8; 32];
        for idx in 0..32 {
            for bit in 0..8 {
                let mut b = a;
                b[idx] ^= 1u8 << bit;
                assert!(!ct_eq_slice(&a, &b));
            }
        }
    }
}
