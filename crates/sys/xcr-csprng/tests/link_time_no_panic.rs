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

//! Zero-dependency link-time panic-freedom proof for `xcr-csprng` volatile zeroization hot paths.
//!
//! Under `--release` (`#[cfg(not(debug_assertions))]`), [`NoPanicGuard`] calls an intentionally
//! undefined extern symbol `__xcr_panic_detected_at_link_time` in its [`Drop`] impl and is
//! bypassed on the normal return path via [`core::mem::forget`]. If LLVM cannot statically prove
//! that the guarded body never unwinds, the unwind landing pad retains the drop call and the
//! linker fails the build with an unresolved symbol error.
//!
//! Run with:
//! `cargo test --offline --release -p xcr-csprng --test link_time_no_panic`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::hint::black_box;
use xcr_csprng::{Zeroize, Zeroizing, wipe_bytes, wipe_slice, zeroize_bytes, zeroize_slice};

/// Link-time unwind detector: compiles cleanly in `--release` only when LLVM proves the guarded
/// scope has zero reachable panic/unwind paths.
struct NoPanicGuard;

impl Drop for NoPanicGuard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(not(debug_assertions))]
        {
            #[allow(unsafe_code)]
            unsafe extern "C" {
                fn __xcr_panic_detected_at_link_time() -> !;
            }
            // SAFETY: This symbol is intentionally undefined so that any surviving unwind edge in
            // optimized release IR fails at link time before the test binary can ever execute.
            #[allow(unsafe_code)]
            unsafe {
                __xcr_panic_detected_at_link_time();
            }
        }
    }
}

#[inline(never)]
fn prove_zeroize_bytes_no_panic(buf: &mut [u8]) {
    let guard = NoPanicGuard;
    zeroize_bytes(buf);
    core::mem::forget(guard);
}

#[inline(never)]
fn prove_wipe_bytes_no_panic(buf: &mut [u8]) {
    let guard = NoPanicGuard;
    wipe_bytes(buf);
    core::mem::forget(guard);
}

#[inline(never)]
fn prove_zeroize_slice_u64_no_panic(buf: &mut [u64]) {
    let guard = NoPanicGuard;
    zeroize_slice(buf);
    core::mem::forget(guard);
}

#[inline(never)]
fn prove_wipe_slice_i32_no_panic(buf: &mut [i32]) {
    let guard = NoPanicGuard;
    wipe_slice(buf);
    core::mem::forget(guard);
}

#[inline(never)]
fn prove_zeroizing_array_drop_no_panic(seed: [u8; 32]) {
    let guard = NoPanicGuard;
    let mut wrapped = Zeroizing::new(seed);
    wrapped.zeroize();
    drop(wrapped);
    core::mem::forget(guard);
}

#[test]
fn link_time_panic_freedom_zeroize_primitives() {
    let mut empty = [];
    prove_zeroize_bytes_no_panic(black_box(&mut empty));

    let mut secret = black_box([0xAAu8; 64]);
    prove_zeroize_bytes_no_panic(black_box(&mut secret));
    assert_eq!(secret, [0u8; 64]);

    let mut scratch = black_box([0x55u8; 37]);
    prove_wipe_bytes_no_panic(black_box(&mut scratch));
    assert_eq!(scratch, [0u8; 37]);

    let mut words = black_box([u64::MAX; 16]);
    prove_zeroize_slice_u64_no_panic(black_box(&mut words));
    assert_eq!(words, [0u64; 16]);

    let mut coeffs = black_box([-12345i32; 32]);
    prove_wipe_slice_i32_no_panic(black_box(&mut coeffs));
    assert_eq!(coeffs, [0i32; 32]);

    prove_zeroizing_array_drop_no_panic(black_box([0xDEu8; 32]));
}
