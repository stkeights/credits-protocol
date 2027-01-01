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

//! Exact 256-bit unsigned wide-product arithmetic (`U256 { hi, lo }`) for deterministic
//! consensus, fee, emission, and governance math without raw `(u128, u128)` tuples.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Widening multiplication and exact floor division feed deterministic
//!   fee splits, PoNC payout weights, holder-consent thresholds, and governance basis-point math.

/// Exact unsigned 256-bit integer with named `hi` and `lo` limbs (`(hi << 128) | lo`).
///
/// Field declaration order (`hi` then `lo`) ensures the derived [`Ord`] and [`PartialOrd`]
/// implementations compare exact big-endian 256-bit integers and eliminate `(hi, lo)` vs
/// `(lo, hi)` tuple-unpacking mistakes.
///
/// ```
/// use xcr_primitives::U256;
///
/// let wide = U256::mul_u128_wide(1u128 << 100, 1u128 << 40);
/// assert_eq!(wide, U256::from_hi_lo(1u128 << 12, 0));
/// assert!(wide > U256::from_u128(u128::MAX));
/// assert_eq!(U256::mul_div_floor_saturating(u128::MAX, 500, 1_000), u128::MAX / 2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct U256 {
    pub hi: u128,
    pub lo: u128,
}

impl U256 {
    /// Additive identity (`0`).
    pub const ZERO: Self = Self { hi: 0, lo: 0 };

    /// Multiplicative identity (`1`).
    pub const ONE: Self = Self { hi: 0, lo: 1 };

    /// Constructs `U256` from explicit `(hi, lo)` limbs: `(hi << 128) | lo`.
    #[inline]
    #[must_use]
    pub const fn from_hi_lo(hi: u128, lo: u128) -> Self {
        Self { hi, lo }
    }

    /// Widens a `u128` into `U256`.
    #[inline]
    #[must_use]
    pub const fn from_u128(lo: u128) -> Self {
        Self { hi: 0, lo }
    }

    /// Returns `true` iff both limbs are zero.
    #[inline]
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.hi == 0 && self.lo == 0
    }

    /// Exact `u128 * u128 -> U256` widening multiplication without overflow or floating point.
    #[inline]
    #[must_use]
    pub const fn mul_u128_wide(a: u128, b: u128) -> Self {
        let mask = 0xffff_ffff_ffff_ffffu128;
        let a_lo = a & mask;
        let a_hi = a >> 64;
        let b_lo = b & mask;
        let b_hi = b >> 64;

        let ll = a_lo * b_lo;
        let lh = a_lo * b_hi;
        let hl = a_hi * b_lo;
        let hh = a_hi * b_hi;

        let (mid, carry1) = lh.overflowing_add(hl);
        let (lo, carry2) = ll.overflowing_add(mid << 64);
        let hi = hh + (mid >> 64) + ((carry1 as u128) << 64) + (carry2 as u128);
        Self { hi, lo }
    }

    /// Exact `u128 * u16 -> U256` widening multiplication (144-bit result).
    #[inline]
    #[must_use]
    pub const fn mul_u128_u16(x: u128, m: u16) -> Self {
        let m = m as u128;
        let lo_prod = (x & 0xffff_ffff_ffff_ffff) * m;
        let hi_prod = (x >> 64) * m + (lo_prod >> 64);
        let hi = hi_prod >> 64;
        let lo = (hi_prod << 64) | (lo_prod & 0xffff_ffff_ffff_ffff);
        Self { hi, lo }
    }

    /// Exact `floor(self / denom)` saturated to `u128::MAX` if the true quotient exceeds
    /// `u128::MAX` (or `0` if `denom == 0`).
    #[inline]
    #[must_use]
    pub const fn div_floor_u128_saturating(self, denom: u128) -> u128 {
        if denom == 0 {
            return 0;
        }
        if self.hi == 0 {
            return self.lo / denom;
        }
        if self.hi >= denom {
            return u128::MAX;
        }
        let mut rem = self.hi;
        let mut q = 0u128;
        let mut i = 128u32;
        while i > 0 {
            i -= 1;
            let bit = (self.lo >> i) & 1;
            let overflow = rem >> 127;
            let next_rem = (rem << 1) | bit;
            if overflow != 0 || next_rem >= denom {
                rem = next_rem.wrapping_sub(denom);
                q |= 1u128 << i;
            } else {
                rem = next_rem;
            }
        }
        q
    }

    /// Exact `floor(a * b / denom)` for `denom > 0` without intermediate `u128` overflow
    /// (returns `0` when `denom == 0`, and saturates to `u128::MAX` if the true quotient exceeds
    /// `u128::MAX`).
    #[inline]
    #[must_use]
    pub const fn mul_div_floor_saturating(a: u128, b: u128, denom: u128) -> u128 {
        if denom == 0 || a == 0 || b == 0 {
            return 0;
        }
        if let Some(prod) = a.checked_mul(b) {
            return prod / denom;
        }
        Self::mul_u128_wide(a, b).div_floor_u128_saturating(denom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u256_wide_products_ordering_and_div_floor_are_exact() {
        assert!(U256::ZERO.is_zero());
        assert!(!U256::ONE.is_zero());
        assert!(U256::from_hi_lo(2, 0) > U256::from_hi_lo(1, u128::MAX));
        assert!(U256::from_hi_lo(1, 5) > U256::from_hi_lo(1, 4));

        // (2^128 - 1)^2 = (2^128 - 2) * 2^128 + 1
        assert_eq!(
            U256::mul_u128_wide(u128::MAX, u128::MAX),
            U256::from_hi_lo(u128::MAX - 1, 1)
        );
        assert_eq!(
            U256::mul_u128_u16(u128::MAX, 10_000),
            U256::mul_u128_wide(u128::MAX, 10_000)
        );
        assert_eq!(
            U256::mul_div_floor_saturating(u128::MAX, u128::MAX, u128::MAX),
            u128::MAX
        );
        assert_eq!(U256::mul_div_floor_saturating(u128::MAX, 2, 1), u128::MAX);
        assert_eq!(U256::mul_div_floor_saturating(u128::MAX, 100, 0), 0);
        assert_eq!(
            U256::mul_div_floor_saturating(1u128 << 100, 1u128 << 40, 1u128 << 20),
            1u128 << 120
        );
    }
}
