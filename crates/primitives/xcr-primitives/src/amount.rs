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

//! Amounts of Credits as whole bits, with checked arithmetic and the two ways they are shown.

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;

/// Fixed-point non-negative amount denominated in base `bits` (`10^-12 XCR`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(u128);

impl Amount {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(u128::MAX);

    #[inline]
    pub const fn from_bits(bits: u128) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn from_chips(chips: u128) -> Option<Self> {
        match chips.checked_mul(BITS_PER_CHIP) {
            Some(bits) => Some(Self(bits)),
            None => None,
        }
    }

    /// Converts whole Credits (`1 XCR = 10^12 bits`) into an [`Amount`], returning `None` on
    /// `u128` overflow.
    ///
    /// ```
    /// use xcr_primitives::{Amount, BITS_PER_CREDIT};
    ///
    /// let one = Amount::from_credits(1).expect("1 XCR fits");
    /// assert_eq!(one.bits(), BITS_PER_CREDIT);
    /// assert!(Amount::from_credits(u128::MAX).is_none());
    /// ```
    #[inline]
    pub const fn from_credits(credits: u128) -> Option<Self> {
        match credits.checked_mul(BITS_PER_CREDIT) {
            Some(bits) => Some(Self(bits)),
            None => None,
        }
    }

    #[inline]
    pub const fn bits(self) -> u128 {
        self.0
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    /// The amount split for display: (`"1,284"`, `".52"`). The fraction keeps every
    /// significant digit, so money is never rounded away, but always at least two. This is
    /// the one place wallet apps get their number format from.
    pub fn display_parts(self) -> (String, String) {
        let whole = self.0 / BITS_PER_CREDIT;
        let frac = format!("{:012}", self.0 % BITS_PER_CREDIT);
        let trimmed = frac.trim_end_matches('0');
        let frac = if trimmed.len() < 2 {
            &frac[..2]
        } else {
            trimmed
        };
        (group_thousands(whole), format!(".{frac}"))
    }

    /// The exact amount as a plain decimal (`12.340000000000`), the form amount inputs and
    /// `parse_decimal_xcr` accept. For machines and input boxes, not for display.
    pub fn to_decimal_string(self) -> String {
        format!(
            "{}.{:012}",
            self.0 / BITS_PER_CREDIT,
            self.0 % BITS_PER_CREDIT
        )
    }

    /// Human-friendly form for wallet screens: `1,284.52 XCR` (never `1284.520000000000 XCR`).
    pub fn format_display(self) -> String {
        let (w, f) = self.display_parts();
        format!("{w}{f} {TICKER}")
    }

    /// Formats with the plain-text Double-Bar V fallback symbol (`∀ 12.340000000000 XCR`).
    pub fn format_symbolic(self) -> String {
        let whole = self.0 / BITS_PER_CREDIT;
        let frac = self.0 % BITS_PER_CREDIT;
        format!("{SYMBOL_FALLBACK} {whole}.{frac:012} {TICKER}")
    }
}

/// Groups thousands for display: `1284` → `1,284`.
pub fn group_thousands(n: u128) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / BITS_PER_CREDIT;
        let frac = self.0 % BITS_PER_CREDIT;
        write!(f, "{whole}.{frac:012} {TICKER}")
    }
}
