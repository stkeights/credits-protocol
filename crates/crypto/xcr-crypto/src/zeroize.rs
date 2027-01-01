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

//! Volatile secret zeroization re-exported from the base CSPRNG/zeroize layer, plus
//! zeroizing wrappers for 32-byte seeds and passphrases.

use alloc::borrow::ToOwned;
use alloc::string::String;
use core::fmt;

pub use xcr_csprng::{zeroize_bytes, zeroize_slice, zeroize_vec};

/// Wrapper around a 32-byte secret seed that scrubs its bytes from RAM on `Drop` with volatile
/// writes and a compiler fence. Intentionally omits `Debug` so it cannot be accidentally logged.
#[derive(Clone)]
pub struct ZeroizingSeed([u8; 32]);

impl ZeroizingSeed {
    #[inline]
    pub const fn new(seed: [u8; 32]) -> Self {
        Self(seed)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// A passphrase held only as long as it is needed. Its bytes (including spare capacity) are
/// overwritten on `Drop` with volatile writes, `Debug` prints `<hidden>`, and equality uses
/// constant-time byte comparison.
#[derive(Clone)]
pub struct ZeroizingPassphrase(String);

impl PartialEq for ZeroizingPassphrase {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        crate::constant_time::ct_eq_slice(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for ZeroizingPassphrase {}

impl ZeroizingPassphrase {
    /// Takes ownership of `text`, dropping one trailing line break (`\n` or `\r\n`) as typed at a
    /// terminal or piped from a file.
    pub fn new(mut text: String) -> Self {
        if text.ends_with('\n') {
            text.pop();
            if text.ends_with('\r') {
                text.pop();
            }
        }
        Self(text)
    }

    /// The passphrase.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `true` if it is empty (no passphrase).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for ZeroizingPassphrase {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl fmt::Debug for ZeroizingPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingPassphrase(<hidden>)")
    }
}

impl Drop for ZeroizingPassphrase {
    fn drop(&mut self) {
        let mut bytes = core::mem::take(&mut self.0).into_bytes();
        zeroize_vec(&mut bytes);
    }
}
