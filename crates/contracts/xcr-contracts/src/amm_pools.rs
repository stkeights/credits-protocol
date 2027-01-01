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

//! Constant-product (`x * y = k`) Automated Market Maker liquidity pool rules.

use alloc::vec::Vec;
use core::cmp::Ordering;
use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Minimum allowed StableSwap amplification coefficient `A`.
pub const MIN_STABLESWAP_AMP: u64 = 1;
/// Maximum allowed StableSwap amplification coefficient `A`.
pub const MAX_STABLESWAP_AMP: u64 = 10_000;
/// Hard upper bound on Newton-Raphson iterations in StableSwap math.
pub const STABLESWAP_MAX_NEWTON_ITERS: usize = 64;

/// AMM pricing curve supported natively on Layer 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolCurve {
    /// Constant-product `x * y = k` curve for general volatile pairs.
    ConstantProduct,
    /// Curve-style 2-asset StableSwap invariant `4 A (x + y) + D = 4 A D + D^3 / (4 x y)`
    /// for low-slippage pegged pairs (`MIN_STABLESWAP_AMP <= amp <= MAX_STABLESWAP_AMP`).
    StableSwap { amp: u64 },
}

impl PoolCurve {
    /// Returns `true` when this curve's parameters lie within canonical consensus bounds.
    #[inline]
    pub const fn is_valid(self) -> bool {
        match self {
            Self::ConstantProduct => true,
            Self::StableSwap { amp } => amp >= MIN_STABLESWAP_AMP && amp <= MAX_STABLESWAP_AMP,
        }
    }

    /// Quotes swap output for `amount_in` against `(reserve_in, reserve_out)` under this curve.
    pub fn swap_out(
        self,
        reserve_in: u128,
        reserve_out: u128,
        amount_in: u128,
        fee_bps: u16,
    ) -> Option<u128> {
        match self {
            Self::ConstantProduct => {
                pool_swap_out_with_fee_bps_u128(reserve_in, reserve_out, amount_in, fee_bps)
            }
            Self::StableSwap { amp } => {
                stableswap_swap_out(reserve_in, reserve_out, amount_in, amp, fee_bps)
            }
        }
    }
}

/// Order-independent canonical identifier for a direct `TokenA <-> TokenB` liquidity pool:
/// hashes `min(asset_a, asset_b) || max(asset_a, asset_b)` under a dedicated domain tag.
pub fn canonical_token_pair_id(asset_a: &Hash32, asset_b: &Hash32) -> Hash32 {
    let (lo, hi) = if asset_a.as_bytes() <= asset_b.as_bytes() {
        (asset_a, asset_b)
    } else {
        (asset_b, asset_a)
    };
    domain_hash("XCR.POOL.TOKEN_PAIR_ID.V1", &[lo.as_bytes(), hi.as_bytes()])
}

/// Derives a canonical pool storage key for a direct `TokenA <-> TokenB` pair, [`PoolCurve`],
/// and `fee_tier_bps` (`< 10_000`). Rejects identical assets (`asset_a == asset_b`) or invalid
/// curve / fee parameters.
pub fn pool_key_for_pair_and_curve(
    asset_a: &Hash32,
    asset_b: &Hash32,
    curve: PoolCurve,
    fee_tier_bps: u16,
) -> Option<Hash32> {
    if asset_a == asset_b || !curve.is_valid() || fee_tier_bps >= 10_000 {
        return None;
    }
    let pair_id = canonical_token_pair_id(asset_a, asset_b);
    let (curve_tag, amp_bytes) = match curve {
        PoolCurve::ConstantProduct => (0u8, 0u64.to_le_bytes()),
        PoolCurve::StableSwap { amp } => (1u8, amp.to_le_bytes()),
    };
    Some(domain_hash(
        "XCR.POOL.PAIR_CURVE_KEY.V1",
        &[
            pair_id.as_bytes(),
            &[curve_tag],
            &amp_bytes,
            &fee_tier_bps.to_le_bytes(),
        ],
    ))
}

/// Stable-pair liquidity pool fee tier: `0.05%` (`5 bps`).
pub const POOL_FEE_TIER_STABLE_BPS: u16 = 5;
/// Standard liquidity pool fee tier: `0.30%` (`30 bps`).
pub const POOL_FEE_TIER_STANDARD_BPS: u16 = 30;
/// Volatile-pair liquidity pool fee tier: `1.00%` (`100 bps`).
pub const POOL_FEE_TIER_VOLATILE_BPS: u16 = 100;
/// Canonical constant-product fee tiers in ascending order (`5`, `30`, `100 bps`).
pub const CANONICAL_POOL_FEE_TIERS_BPS: [u16; 3] = [
    POOL_FEE_TIER_STABLE_BPS,
    POOL_FEE_TIER_STANDARD_BPS,
    POOL_FEE_TIER_VOLATILE_BPS,
];

/// Returns `true` when `fee_bps` is one of the canonical constant-product fee tiers (`5`, `30`, `100 bps`).
pub const fn is_canonical_pool_fee_tier(fee_bps: u16) -> bool {
    matches!(
        fee_bps,
        POOL_FEE_TIER_STABLE_BPS | POOL_FEE_TIER_STANDARD_BPS | POOL_FEE_TIER_VOLATILE_BPS
    )
}

/// Derives the ledger storage key for `(asset_id, fee_tier_bps)`.
///
/// The `30 bps` standard tier maps directly to `*asset_id` so every existing standard pool keeps
/// its exact key; the `5 bps` and `100 bps` tiers derive a domain-separated key.
pub fn pool_key_for_tier(asset_id: &Hash32, fee_tier_bps: u16) -> Option<Hash32> {
    match fee_tier_bps {
        POOL_FEE_TIER_STANDARD_BPS => Some(*asset_id),
        POOL_FEE_TIER_STABLE_BPS | POOL_FEE_TIER_VOLATILE_BPS => Some(domain_hash(
            "XCR.POOL.TIER_KEY.V1",
            &[asset_id.as_bytes(), &fee_tier_bps.to_le_bytes()],
        )),
        _ => None,
    }
}

/// Resolves a `pool_or_asset_id` back to `(base_asset_id, fee_tier_bps)` against `known_assets`.
pub fn resolve_base_asset_and_tier<'a, I>(
    pool_or_asset_id: &Hash32,
    known_assets: I,
) -> Option<(Hash32, u16)>
where
    I: IntoIterator<Item = &'a Hash32>,
{
    for base in known_assets {
        if *pool_or_asset_id == *base {
            return Some((*base, POOL_FEE_TIER_STANDARD_BPS));
        }
        if pool_key_for_tier(base, POOL_FEE_TIER_STABLE_BPS) == Some(*pool_or_asset_id) {
            return Some((*base, POOL_FEE_TIER_STABLE_BPS));
        }
        if pool_key_for_tier(base, POOL_FEE_TIER_VOLATILE_BPS) == Some(*pool_or_asset_id) {
            return Some((*base, POOL_FEE_TIER_VOLATILE_BPS));
        }
    }
    None
}

/// Exact unsigned 256-bit integer with named `hi` and `lo` limbs (`(hi << 128) | lo`).
///
/// Field order (`hi` then `lo`) guarantees derived `Ord` performs exact big-endian 256-bit
/// comparison, eliminating `(hi, lo)` vs `(lo, hi)` tuple-unpacking inversions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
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
    pub const fn from_hi_lo(hi: u128, lo: u128) -> Self {
        Self { hi, lo }
    }

    /// Widens a `u128` into `U256`.
    #[inline]
    pub const fn from_u128(lo: u128) -> Self {
        Self { hi: 0, lo }
    }

    /// Returns `true` when both limbs are zero.
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.hi == 0 && self.lo == 0
    }

    /// Exact `u128 * u128 -> U256` widening multiplication (zero unsafe, zero floating point).
    #[inline]
    pub const fn mul_u128(a: u128, b: u128) -> Self {
        let al = a as u64 as u128;
        let ah = a >> 64;
        let bl = b as u64 as u128;
        let bh = b >> 64;

        let p0 = al * bl;
        let p1 = al * bh;
        let p2 = ah * bl;
        let p3 = ah * bh;

        let (mid, c_mid) = p1.overflowing_add(p2);
        let (lo, c_lo) = p0.overflowing_add(mid << 64);
        let hi = p3 + (mid >> 64) + ((c_mid as u128) << 64) + (c_lo as u128);
        Self { hi, lo }
    }

    /// Wrapping 256-bit addition `(self + rhs) mod 2^256`.
    #[inline]
    pub const fn wrapping_add(self, rhs: Self) -> Self {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        let hi = self.hi.wrapping_add(rhs.hi).wrapping_add(carry as u128);
        Self { hi, lo }
    }

    /// Wrapping 256-bit subtraction `(self - rhs) mod 2^256`.
    #[inline]
    pub const fn wrapping_sub(self, rhs: Self) -> Self {
        let (lo, borrow) = self.lo.overflowing_sub(rhs.lo);
        let hi = self.hi.wrapping_sub(rhs.hi).wrapping_sub(borrow as u128);
        Self { hi, lo }
    }

    /// Exact `(floor(self / denom), self % denom)`, returning `None` if `denom == 0` or the
    /// quotient overflows `u128` (`self.hi >= denom`).
    pub const fn div_rem_u128(self, denom: u128) -> Option<(u128, u128)> {
        if denom == 0 || self.hi >= denom {
            return None;
        }
        let mut rem = self.hi;
        let mut q = 0u128;
        let mut bit = 128u32;
        while bit > 0 {
            bit -= 1;
            let carry = rem >> 127;
            rem = (rem << 1) | ((self.lo >> bit) & 1);
            q <<= 1;
            if carry != 0 || rem >= denom {
                rem = rem.wrapping_sub(denom);
                q |= 1;
            }
        }
        Some((q, rem))
    }

    /// Exact `floor(self / denom)`, returning `None` if `denom == 0` or the quotient overflows `u128`.
    #[inline]
    pub const fn div_floor_u128(self, denom: u128) -> Option<u128> {
        match self.div_rem_u128(denom) {
            Some((q, _)) => Some(q),
            None => None,
        }
    }

    /// Exact `ceil(self / denom)`, returning `None` if `denom == 0` or the rounded-up quotient
    /// overflows `u128`.
    #[inline]
    pub const fn div_ceil_u128(self, denom: u128) -> Option<u128> {
        match self.div_rem_u128(denom) {
            Some((q, 0)) => Some(q),
            Some((q, _)) => q.checked_add(1),
            None => None,
        }
    }

    /// Exact `floor((a * b) / denom)` using 256-bit intermediate precision.
    #[inline]
    pub const fn mul_div_floor(a: u128, b: u128, denom: u128) -> Option<u128> {
        Self::mul_u128(a, b).div_floor_u128(denom)
    }

    /// Exact `ceil((a * b) / denom)` using 256-bit intermediate precision.
    #[inline]
    pub const fn mul_div_ceil(a: u128, b: u128, denom: u128) -> Option<u128> {
        Self::mul_u128(a, b).div_ceil_u128(denom)
    }

    /// Exact integer square root `floor(sqrt(self))` over the full 256-bit unsigned domain.
    ///
    /// Because `self <= 2^256 - 1`, `floor(sqrt(self)) <= 2^128 - 1 = u128::MAX` always fits
    /// losslessly in `u128` without overflow, enabling exact `floor(sqrt(reserve_xcr * reserve_asset))`
    /// initial LP share minting across full `u128` reserves.
    pub const fn isqrt_u128(self) -> u128 {
        if self.hi == 0 && self.lo == 0 {
            return 0;
        }
        let bit_len = if self.hi != 0 {
            128 + (128 - self.hi.leading_zeros())
        } else {
            128 - self.lo.leading_zeros()
        };
        let mut root = 0u128;
        let mut bit = (bit_len - 1) / 2;
        loop {
            let candidate = root | (1u128 << bit);
            let sq = Self::mul_u128(candidate, candidate);
            if sq.hi < self.hi || (sq.hi == self.hi && sq.lo <= self.lo) {
                root = candidate;
            }
            if bit == 0 {
                break;
            }
            bit -= 1;
        }
        root
    }
}

/// Exact `u128 * u128 -> U256 { hi, lo }` widening multiplication (zero unsafe, zero floating point).
#[inline]
#[must_use]
pub const fn mul_u128_wide(a: u128, b: u128) -> U256 {
    U256::mul_u128(a, b)
}

/// Exact `floor(((hi << 128) | lo) / denom)`, returning `None` if `denom == 0` or `hi >= denom`.
const fn div_u256_by_u128_floor(hi: u128, lo: u128, denom: u128) -> Option<u128> {
    U256::from_hi_lo(hi, lo).div_floor_u128(denom)
}

#[inline]
const fn u256_wrapping_add(a: [u128; 2], b: [u128; 2]) -> [u128; 2] {
    let sum = U256::from_hi_lo(a[1], a[0]).wrapping_add(U256::from_hi_lo(b[1], b[0]));
    [sum.lo, sum.hi]
}

#[inline]
const fn u256_wrapping_sub(a: [u128; 2], b: [u128; 2]) -> [u128; 2] {
    let diff = U256::from_hi_lo(a[1], a[0]).wrapping_sub(U256::from_hi_lo(b[1], b[0]));
    [diff.lo, diff.hi]
}

/// Exact `floor((a * b) / denom)` and remainder `(a * b) % denom` using 256-bit intermediate precision.
///
/// Returns `None` if `denom == 0` or the quotient overflows `u128`.
pub const fn mul_div_rem_u128(a: u128, b: u128, denom: u128) -> Option<(u128, u128)> {
    U256::mul_u128(a, b).div_rem_u128(denom)
}

/// Exact `floor((a * b) / denom)` using 256-bit intermediate precision.
///
/// Returns `None` if `denom == 0` or the quotient overflows `u128`.
pub const fn mul_div_floor_u128(a: u128, b: u128, denom: u128) -> Option<u128> {
    U256::mul_div_floor(a, b, denom)
}

/// Exact `ceil((a * b) / denom)` using 256-bit intermediate precision.
///
/// Returns `None` if `denom == 0` or the rounded-up quotient overflows `u128`.
pub const fn mul_div_ceil_u128(a: u128, b: u128, denom: u128) -> Option<u128> {
    U256::mul_div_ceil(a, b, denom)
}

/// Pure safe, deterministic 384-bit unsigned integer (`[u64; 6]` little-endian) for overflow-free
/// StableSwap Newton-Raphson arithmetic up to full `u128` reserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U384([u64; 6]);

impl Ord for U384 {
    fn cmp(&self, other: &Self) -> Ordering {
        let mut i = 6usize;
        while i > 0 {
            i -= 1;
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U384 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl U384 {
    const ZERO: Self = Self([0; 6]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0]);

    #[inline]
    const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0, 0, 0])
    }

    #[inline]
    const fn try_into_u128(self) -> Option<u128> {
        if self.0[2] == 0 && self.0[3] == 0 && self.0[4] == 0 && self.0[5] == 0 {
            Some((self.0[0] as u128) | ((self.0[1] as u128) << 64))
        } else {
            None
        }
    }

    #[inline]
    const fn is_zero(&self) -> bool {
        self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
    }

    #[inline]
    const fn bit_len(&self) -> u32 {
        let mut i = 6usize;
        while i > 0 {
            i -= 1;
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    #[inline]
    const fn one_shl(shift: u32) -> Option<Self> {
        if shift >= 384 {
            return None;
        }
        let mut limbs = [0u64; 6];
        limbs[(shift / 64) as usize] = 1u64 << (shift % 64);
        Some(Self(limbs))
    }

    const fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 6];
        let mut carry = 0u128;
        let mut i = 0usize;
        while i < 6 {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
            i += 1;
        }
        if carry != 0 {
            return None;
        }
        Some(Self(out))
    }

    const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 6];
        let mut borrow = 0u128;
        let mut i = 0usize;
        while i < 6 {
            let a = self.0[i] as u128;
            let b = (rhs.0[i] as u128) + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
            i += 1;
        }
        if borrow != 0 {
            return None;
        }
        Some(Self(out))
    }

    const fn wrapping_sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 6];
        let mut borrow = 0u128;
        let mut i = 0usize;
        while i < 6 {
            let a = self.0[i] as u128;
            let b = (rhs.0[i] as u128) + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
            i += 1;
        }
        Self(out)
    }

    const fn checked_mul_u64(self, rhs: u64) -> Option<Self> {
        let mut out = [0u64; 6];
        let mut carry = 0u128;
        let r = rhs as u128;
        let mut i = 0usize;
        while i < 6 {
            let prod = (self.0[i] as u128) * r + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
            i += 1;
        }
        if carry != 0 {
            return None;
        }
        Some(Self(out))
    }

    fn mul_wide(self, rhs: Self) -> [u64; 12] {
        let mut out = [0u64; 12];
        for i in 0..6 {
            let a = u128::from(self.0[i]);
            if a == 0 {
                continue;
            }
            let mut carry = 0u128;
            for j in 0..6 {
                let prod = a * u128::from(rhs.0[j]) + u128::from(out[i + j]) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + 6] = carry as u64;
        }
        out
    }

    fn div_rem_wide(num: [u64; 12], den: Self) -> Option<(Self, Self)> {
        if den.is_zero() {
            return None;
        }
        let mut top_limb = 12usize;
        while top_limb > 0 && num[top_limb - 1] == 0 {
            top_limb -= 1;
        }
        if top_limb == 0 {
            return Some((Self::ZERO, Self::ZERO));
        }
        let top_bit = (top_limb - 1) * 64 + (64 - num[top_limb - 1].leading_zeros() as usize);
        let mut rem = Self::ZERO;
        let mut q = Self::ZERO;
        let mut bit = top_bit;
        while bit > 0 {
            bit -= 1;
            let num_bit = (num[bit / 64] >> (bit % 64)) & 1;
            let rem_hi = rem.0[5] >> 63;
            let mut next_rem = [0u64; 6];
            next_rem[0] = (rem.0[0] << 1) | num_bit;
            for k in 1..6 {
                next_rem[k] = (rem.0[k] << 1) | (rem.0[k - 1] >> 63);
            }
            rem = Self(next_rem);
            if rem_hi != 0 || rem >= den {
                rem = rem.wrapping_sub(den);
                if bit >= 384 {
                    return None;
                }
                q.0[bit / 64] |= 1u64 << (bit % 64);
            }
        }
        Some((q, rem))
    }

    fn mul_div_floor(a: Self, b: Self, den: Self) -> Option<Self> {
        let (q, _) = Self::div_rem_wide(a.mul_wide(b), den)?;
        Some(q)
    }

    fn mul_div_ceil(a: Self, b: Self, den: Self) -> Option<Self> {
        let (q, rem) = Self::div_rem_wide(a.mul_wide(b), den)?;
        if rem.is_zero() {
            Some(q)
        } else {
            q.checked_add(Self::ONE)
        }
    }
}

/// Computes the Curve 2-asset StableSwap invariant `D` for reserves `(x, y)` and amplification
/// coefficient `amp` (`MIN_STABLESWAP_AMP <= amp <= MAX_STABLESWAP_AMP`) via pure checked integer
/// Newton-Raphson bounded to [`STABLESWAP_MAX_NEWTON_ITERS`] (64) iterations, with zero floating
/// point and overflow-free 384-bit intermediates up to `u128`.
///
/// Solves `4 * amp * (x + y) + D = 4 * amp * D + D^3 / (4 * x * y)`.
pub fn stableswap_invariant_d(x: u128, y: u128, amp: u64) -> Option<u128> {
    if !(MIN_STABLESWAP_AMP..=MAX_STABLESWAP_AMP).contains(&amp) {
        return None;
    }
    if x == 0 && y == 0 {
        return Some(0);
    }
    if x == 0 || y == 0 {
        return None;
    }
    let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
    let ulo = U384::from_u128(lo);
    let uhi = U384::from_u128(hi);
    let sum = ulo.checked_add(uhi)?;
    let ann = 4u64.checked_mul(amp)?;
    let ann_s = sum.checked_mul_u64(ann)?;
    let two_lo = ulo.checked_mul_u64(2)?;
    let two_hi = uhi.checked_mul_u64(2)?;

    // Tight upper bound `D <= min(S, (4 * ann * x * y * S)^(1/3))` ensures convergence in <= 15
    // iterations (bounded to 64) even for extreme reserve ratios up to `u128::MAX`.
    let bits_bound = (64 - ann.leading_zeros()) + ulo.bit_len() + uhi.bit_len() + sum.bit_len() + 2;
    let mut d = match U384::one_shl(bits_bound.div_ceil(3)) {
        Some(cap) if cap < sum => cap,
        _ => sum,
    };

    for _ in 0..STABLESWAP_MAX_NEWTON_ITERS {
        // Divide by `2 * min(x, y)` before `2 * max(x, y)` so extreme reserve skew (`x >> y`)
        // never truncates `d^2 / (2 * hi)` and amplifies rounding error by `d / (2 * lo)` (which
        // can trap Newton-Raphson in a non-converging cycle and lock the pool), and so
        // `stableswap_invariant_d(x, y, amp) == stableswap_invariant_d(y, x, amp)` identically.
        let d_p1 = U384::mul_div_floor(d, d, two_lo)?;
        let d_p = U384::mul_div_floor(d_p1, d, two_hi)?;
        let two_dp = d_p.checked_mul_u64(2)?;
        let three_dp = d_p.checked_mul_u64(3)?;
        let num_factor = ann_s.checked_add(two_dp)?;
        let den = d.checked_mul_u64(ann - 1)?.checked_add(three_dp)?;
        let d_next = U384::mul_div_floor(num_factor, d, den)?;
        let diff = if d_next >= d {
            d_next.checked_sub(d)?
        } else {
            d.checked_sub(d_next)?
        };
        d = d_next;
        if diff <= U384::ONE {
            return d.try_into_u128();
        }
    }
    None
}

/// Computes the exact StableSwap output `dy` for swapping `amount_in` into reserve `x` out of
/// reserve `y` with amplification `amp` (`MIN_STABLESWAP_AMP..=MAX_STABLESWAP_AMP`) and `fee_bps`
/// (`< 10_000`) via bounded 64-iteration checked integer Newton-Raphson.
///
/// Strictly guarantees invariant conservation:
/// `stableswap_invariant_d(x + amount_in, y - dy, amp) >= stableswap_invariant_d(x, y, amp)`.
pub fn stableswap_swap_out(
    x: u128,
    y: u128,
    amount_in: u128,
    amp: u64,
    fee_bps: u16,
) -> Option<u128> {
    if !(MIN_STABLESWAP_AMP..=MAX_STABLESWAP_AMP).contains(&amp)
        || fee_bps >= 10_000
        || x == 0
        || y == 0
        || amount_in == 0
    {
        return None;
    }
    let d_before = stableswap_invariant_d(x, y, amp)?;
    let x_new = x.checked_add(amount_in)?;
    let d_u = U384::from_u128(d_before);
    let x_u = U384::from_u128(x_new);
    let y_orig = U384::from_u128(y);
    let ann = 4u64.checked_mul(amp)?;
    let four_x = x_u.checked_mul_u64(4)?;

    let d_sq = U384::mul_div_ceil(d_u, d_u, U384::ONE)?;
    let c = U384::mul_div_ceil(d_sq, d_u, four_x)?;

    let ann_x_plus_d = x_u.checked_mul_u64(ann)?.checked_add(d_u)?;
    let ann_d = d_u.checked_mul_u64(ann)?;
    let mut y_cur = match U384::mul_div_floor(ann_x_plus_d, d_u, U384::ONE) {
        Some(v) if v >= c => d_u,
        None => d_u,
        _ => y_orig,
    };

    let mut converged = false;
    for _ in 0..STABLESWAP_MAX_NEWTON_ITERS {
        let y_sq = U384::mul_div_floor(y_cur, y_cur, U384::ONE)?;
        let num = y_sq.checked_mul_u64(ann)?.checked_add(c)?;
        let den_pos = y_cur.checked_mul_u64(2 * ann)?.checked_add(ann_x_plus_d)?;
        let den = den_pos.checked_sub(ann_d)?;
        let y_next = U384::mul_div_ceil(num, U384::ONE, den)?;
        let diff = if y_next >= y_cur {
            y_next.checked_sub(y_cur)?
        } else {
            y_cur.checked_sub(y_next)?
        };
        y_cur = y_next;
        if diff <= U384::ONE {
            converged = true;
            break;
        }
    }
    if !converged {
        return None;
    }

    let mut y_new = y_cur.try_into_u128()?;
    // Enforce strict D conservation under integer rounding before applying swap fee.
    for _ in 0..4 {
        match stableswap_invariant_d(x_new, y_new, amp) {
            Some(d_after) if d_after >= d_before => break,
            _ => {
                y_new = y_new.checked_add(1)?;
            }
        }
    }
    if stableswap_invariant_d(x_new, y_new, amp)? < d_before {
        return None;
    }

    let dy_gross = y.checked_sub(y_new)?;
    let keep_bps = 10_000u128.checked_sub(u128::from(fee_bps))?;
    let dy = mul_div_floor_u128(dy_gross, keep_bps, 10_000)?;
    (dy > 0 && dy < y).then_some(dy)
}

/// Fixed-point Q64.64 scale factor for [`TwapAccumulator`].
pub const TWAP_Q64_SCALE: u128 = 1u128 << 64;

/// Time-weighted average price (TWAP) accumulator for a constant-product AMM pool.
///
/// Cumulative prices are stored as 256-bit wrapping little-endian `[lo, hi]` integers in `Q64.64`
/// fixed-point units per epoch, following the Uniswap v2 accumulator model so any two snapshots
/// yield an exact integer average over the elapsed epoch window with zero floating point.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TwapAccumulator {
    pub price0_cumulative: [u128; 2],
    pub price1_cumulative: [u128; 2],
    pub last_epoch: u64,
}

impl TwapAccumulator {
    /// Advances the accumulator to `epoch` using the pool reserves `(reserve0, reserve1)` held
    /// since `last_epoch`. No-op if `epoch <= last_epoch` or either reserve is zero.
    ///
    /// Instantaneous `Q64.64` ratios exceeding `u128::MAX` are clamped to `u128::MAX` rather than
    /// skipped so advancing `last_epoch` never drops extreme-price epochs from the average.
    pub const fn update(&mut self, reserve0: u128, reserve1: u128, epoch: u64) {
        if epoch <= self.last_epoch || reserve0 == 0 || reserve1 == 0 {
            self.last_epoch = if epoch > self.last_epoch {
                epoch
            } else {
                self.last_epoch
            };
            return;
        }
        let elapsed = (epoch - self.last_epoch) as u128;
        let p0 = match mul_div_floor_u128(reserve1, TWAP_Q64_SCALE, reserve0) {
            Some(v) => v,
            None => u128::MAX,
        };
        let p0_wide = U256::mul_u128(p0, elapsed);
        self.price0_cumulative =
            u256_wrapping_add(self.price0_cumulative, [p0_wide.lo, p0_wide.hi]);

        let p1 = match mul_div_floor_u128(reserve0, TWAP_Q64_SCALE, reserve1) {
            Some(v) => v,
            None => u128::MAX,
        };
        let p1_wide = U256::mul_u128(p1, elapsed);
        self.price1_cumulative =
            u256_wrapping_add(self.price1_cumulative, [p1_wide.lo, p1_wide.hi]);

        self.last_epoch = epoch;
    }

    /// Average `price0` (`reserve1 / reserve0` in `Q64.64`) between `earlier` and `self`.
    pub const fn average_price0_q64(&self, earlier: &Self) -> Option<u128> {
        if self.last_epoch <= earlier.last_epoch {
            return None;
        }
        let elapsed = (self.last_epoch - earlier.last_epoch) as u128;
        let delta = u256_wrapping_sub(self.price0_cumulative, earlier.price0_cumulative);
        Some(match div_u256_by_u128_floor(delta[1], delta[0], elapsed) {
            Some(q) => q,
            None => u128::MAX,
        })
    }

    /// Average `price1` (`reserve0 / reserve1` in `Q64.64`) between `earlier` and `self`.
    pub const fn average_price1_q64(&self, earlier: &Self) -> Option<u128> {
        if self.last_epoch <= earlier.last_epoch {
            return None;
        }
        let elapsed = (self.last_epoch - earlier.last_epoch) as u128;
        let delta = u256_wrapping_sub(self.price1_cumulative, earlier.price1_cumulative);
        Some(match div_u256_by_u128_floor(delta[1], delta[0], elapsed) {
            Some(q) => q,
            None => u128::MAX,
        })
    }
}

/// Exact integer floor `sqrt(n)` over `u128` (`#![forbid(unsafe_code)]`, zero floating point).
pub fn isqrt_u128(n: u128) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let y = (x + n / x) >> 1;
        if y >= x {
            return x.min(u64::MAX as u128) as u64;
        }
        x = y;
    }
}

/// Constant-product swap quote over `u128` reserves using exact 256-bit intermediate math.
pub fn pool_swap_out_with_fee_bps_u128(
    reserve_in: u128,
    reserve_out: u128,
    amount_in: u128,
    fee_bps: u16,
) -> Option<u128> {
    if !is_canonical_pool_fee_tier(fee_bps) || reserve_in == 0 || reserve_out == 0 || amount_in == 0
    {
        return None;
    }
    let keep_bps = 10_000u128.checked_sub(u128::from(fee_bps))?;
    let dx_with_fee = amount_in.checked_mul(keep_bps)?;
    let den = reserve_in.checked_mul(10_000)?.checked_add(dx_with_fee)?;
    let dy = mul_div_floor_u128(dx_with_fee, reserve_out, den)?;
    (dy > 0 && dy < reserve_out).then_some(dy)
}

/// Constant-product swap quote for a canonical fee tier `fee_bps` (`5`, `30`, or `100 bps`):
/// `dy = (y * dx * (10_000 - fee_bps)) / (x * 10_000 + dx * (10_000 - fee_bps))`.
///
/// Uses 256-bit intermediate math so `u128` reserves never overflow.
pub fn pool_swap_out_with_fee_bps(
    reserve_in: u128,
    reserve_out: u128,
    amount_in: u128,
    fee_bps: u16,
) -> Option<u128> {
    pool_swap_out_with_fee_bps_u128(reserve_in, reserve_out, amount_in, fee_bps)
}

/// Constant-product swap quote with a `0.30%` pool fee: `dy = (y * dx * 997) / (x * 1000 + dx * 997)`.
pub fn pool_swap_out(reserve_in: u128, reserve_out: u128, amount_in: u128) -> Option<u128> {
    pool_swap_out_with_fee_bps(
        reserve_in,
        reserve_out,
        amount_in,
        POOL_FEE_TIER_STANDARD_BPS,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pool_liquidity_digest(
    chain: &ChainDomain,
    is_remove: bool,
    provider: &Address,
    asset_id: &Hash32,
    xcr_amount: Amount,
    asset_units_or_lp_shares: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POOL.LIQUIDITY.V2",
        chain,
        &[
            &[is_remove as u8],
            provider.as_bytes(),
            asset_id.as_bytes(),
            &xcr_amount.bits().to_le_bytes(),
            &asset_units_or_lp_shares.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Canonical curve-authenticated liquidity signing digest for
/// `NodeRpcRequest::PoolLiquidityWithCurve` (tag 103, `RA2-CRIT-04`), unconditionally committing to
/// `curve_kind`, `stableswap_amp`, and the full 16-byte `u128` `asset_units_or_lp_shares` under
/// dedicated domain `"XCR.POOL.LIQUIDITY_CURVE.V1"`.
///
/// Domain-separated from [`pool_liquidity_digest`] (tag 41) so standard liquidity signatures can
/// never replay as `PoolLiquidityWithCurve` and `curve_kind`/`stableswap_amp` cannot be altered
/// in transit.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn pool_liquidity_with_curve_digest_u128(
    chain: &ChainDomain,
    is_remove: bool,
    provider: &Address,
    asset_id: &Hash32,
    xcr_amount: Amount,
    asset_units_or_lp_shares: u128,
    curve_kind: u8,
    stableswap_amp: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POOL.LIQUIDITY_CURVE.V1",
        chain,
        &[
            &[u8::from(is_remove)],
            provider.as_bytes(),
            asset_id.as_bytes(),
            &xcr_amount.bits().to_le_bytes(),
            &asset_units_or_lp_shares.to_le_bytes(),
            &[curve_kind],
            &stableswap_amp.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// V3 liquidity digest binding `min_token_out` (slippage protection on LP removal) and
/// `deadline_unix` (expiry protection).
#[allow(clippy::too_many_arguments)]
pub fn pool_liquidity_digest_v2(
    chain: &ChainDomain,
    is_remove: bool,
    provider: &Address,
    asset_id: &Hash32,
    xcr_amount: Amount,
    asset_units_or_lp_shares: u64,
    min_token_out: u64,
    deadline_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POOL.LIQUIDITY.V3",
        chain,
        &[
            &[is_remove as u8],
            provider.as_bytes(),
            asset_id.as_bytes(),
            &xcr_amount.bits().to_le_bytes(),
            &asset_units_or_lp_shares.to_le_bytes(),
            &min_token_out.to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_pool_liquidity(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    is_remove: bool,
    asset_id: &Hash32,
    xcr_amount: Amount,
    asset_units_or_lp_shares: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if asset_units_or_lp_shares == 0 || (!is_remove && xcr_amount.is_zero()) {
        return Err("pool liquidity amounts must be > 0");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let provider = kp.address();
    let tx_id = pool_liquidity_digest(
        chain,
        is_remove,
        &provider,
        asset_id,
        xcr_amount,
        asset_units_or_lp_shares,
        fee,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((provider, kp.public_key(), tx_id, signature_bytes))
}

#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn verify_pool_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_pool_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        signature_bytes,
    )
}

/// [`verify_pool_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
#[must_use]
pub fn verify_pool_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, signature_bytes)
}

pub fn pool_matching_units(pool: (u128, u128), xcr_bits: u128) -> Option<u128> {
    let (x, a) = pool;
    if x == 0 || a == 0 {
        return None;
    }
    mul_div_floor_u128(xcr_bits, a, x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniswap_constant_product_math_preserves_k_and_computes_isqrt() {
        assert_eq!(isqrt_u128(10_000_000 * 1_000), 100_000);
        // Pool: 10.00 XCR (10_000_000 bits) & 1,000 tokens -> buy with 1.00 XCR (1_000_000 bits):
        let dy = pool_swap_out(10_000_000, 1_000, 1_000_000).unwrap();
        assert_eq!(dy, 90); // (1000 * 997_000) / 10_997_000 = 90 units
        let k_before = 10_000_000u128 * 1_000u128;
        let k_after = 11_000_000u128 * (1_000 - dy);
        assert!(k_after > k_before);
    }

    #[test]
    fn multi_tier_pool_keys_and_fee_quotes_are_canonical_and_backward_compatible() {
        let base_a = Hash32([0x41; 32]);
        let base_b = Hash32([0x42; 32]);
        assert_eq!(CANONICAL_POOL_FEE_TIERS_BPS, [5, 30, 100]);
        assert!(is_canonical_pool_fee_tier(5));
        assert!(is_canonical_pool_fee_tier(30));
        assert!(is_canonical_pool_fee_tier(100));
        assert!(!is_canonical_pool_fee_tier(0));
        assert!(!is_canonical_pool_fee_tier(25));
        assert!(!is_canonical_pool_fee_tier(10_000));

        // 30 bps maps identically to base asset_id; 5 and 100 bps derive distinct keys.
        let k5 = pool_key_for_tier(&base_a, 5).unwrap();
        let k30 = pool_key_for_tier(&base_a, 30).unwrap();
        let k100 = pool_key_for_tier(&base_a, 100).unwrap();
        assert_eq!(k30, base_a);
        assert_ne!(k5, base_a);
        assert_ne!(k100, base_a);
        assert_ne!(k5, k100);
        assert!(pool_key_for_tier(&base_a, 50).is_none());

        let known = [base_a, base_b];
        assert_eq!(
            resolve_base_asset_and_tier(&k5, known.iter()),
            Some((base_a, 5))
        );
        assert_eq!(
            resolve_base_asset_and_tier(&k30, known.iter()),
            Some((base_a, 30))
        );
        assert_eq!(
            resolve_base_asset_and_tier(&k100, known.iter()),
            Some((base_a, 100))
        );
        assert!(resolve_base_asset_and_tier(&Hash32([0x99; 32]), known.iter()).is_none());

        // 5 bps > 30 bps > 100 bps output for identical reserves, and 30 bps matches 997/1000.
        let out_5 = pool_swap_out_with_fee_bps(100_000_000, 100_000, 10_000_000, 5).unwrap();
        let out_30 = pool_swap_out_with_fee_bps(100_000_000, 100_000, 10_000_000, 30).unwrap();
        let out_100 = pool_swap_out_with_fee_bps(100_000_000, 100_000, 10_000_000, 100).unwrap();
        assert!(out_5 > out_30 && out_30 > out_100);
        assert_eq!(
            out_30,
            pool_swap_out(100_000_000, 100_000, 10_000_000).unwrap()
        );
        assert!(pool_swap_out_with_fee_bps(100_000_000, 100_000, 10_000_000, 25).is_none());

        // Large u64::MAX and >u64::MAX reserves that would overflow naive u128 multiplication succeed via U256.
        let huge =
            pool_swap_out_with_fee_bps(u128::from(u64::MAX), u128::from(u64::MAX), 1_000_000, 30)
                .unwrap();
        assert!(huge > 0 && huge < 1_000_000);
        let wide_reserve = u128::from(u64::MAX) * 100;
        let wide_out =
            pool_swap_out(wide_reserve, wide_reserve, u128::from(u64::MAX) * 10).unwrap();
        assert!(wide_out > u128::from(u64::MAX));
        assert_eq!(
            mul_div_floor_u128(u128::MAX, u128::MAX, u128::MAX),
            Some(u128::MAX)
        );
        assert_eq!(mul_div_floor_u128(u128::MAX, 2, 1), None);

        // TWAP accumulator computes exact Q64.64 average price.
        let mut twap = TwapAccumulator::default();
        twap.update(10, 20, 100);
        let snap = twap;
        twap.update(10, 20, 110);
        assert_eq!(twap.average_price0_q64(&snap), Some(2 * TWAP_Q64_SCALE));
    }

    #[test]
    fn stableswap_low_slippage_strict_d_conservation_and_u128_bounds() {
        // Balanced 1,000,000 : 1,000,000 pool; large 100,000 (10% of reserve!) trade at 0 bps fee:
        let reserve = 1_000_000_000_000u128; // 1e12 bits each side
        let trade = 100_000_000_000u128; // 10% of one side
        let d0 = stableswap_invariant_d(reserve, reserve, 100).unwrap();
        assert_eq!(d0, 2 * reserve);

        // Constant-product at 0 bps equivalent has ~9.09% slippage (100/1100 = 90,909,090,909).
        let cp_out = pool_swap_out_with_fee_bps(reserve, reserve, trade, 5).unwrap();
        // StableSwap (A = 100) at 0 bps achieves < 0.1% slippage (> 99.9% of trade size)!
        let ss_out_0bps = stableswap_swap_out(reserve, reserve, trade, 100, 0).unwrap();
        assert!(
            ss_out_0bps > trade * 999 / 1_000,
            "expected <0.1% slippage on StableSwap (got {ss_out_0bps} vs {trade})"
        );
        // Even with 5 bps fee, StableSwap vastly outperforms constant-product (by > 8.9%).
        let ss_out_5bps = stableswap_swap_out(reserve, reserve, trade, 100, 5).unwrap();
        assert!(ss_out_5bps > trade * 998 / 1_000);
        assert!(ss_out_5bps > cp_out);

        // Strict conservation of invariant D after swap (both 0 bps and 5 bps):
        let d_after_0 =
            stableswap_invariant_d(reserve + trade, reserve - ss_out_0bps, 100).unwrap();
        let d_after_5 =
            stableswap_invariant_d(reserve + trade, reserve - ss_out_5bps, 100).unwrap();
        assert!(d_after_0 >= d0, "D must never decrease: {d_after_0} < {d0}");
        assert!(d_after_5 >= d0, "D must never decrease: {d_after_5} < {d0}");

        // PoolCurve dispatch & amp bounds validation:
        assert!(PoolCurve::ConstantProduct.is_valid());
        assert!(
            PoolCurve::StableSwap {
                amp: MIN_STABLESWAP_AMP
            }
            .is_valid()
        );
        assert!(
            PoolCurve::StableSwap {
                amp: MAX_STABLESWAP_AMP
            }
            .is_valid()
        );
        assert!(!PoolCurve::StableSwap { amp: 0 }.is_valid());
        assert!(
            !PoolCurve::StableSwap {
                amp: MAX_STABLESWAP_AMP + 1
            }
            .is_valid()
        );
        assert_eq!(
            PoolCurve::StableSwap { amp: 100 }.swap_out(reserve, reserve, trade, 5),
            Some(ss_out_5bps)
        );
        assert!(stableswap_invariant_d(reserve, reserve, 0).is_none());
        assert!(stableswap_invariant_d(reserve, reserve, MAX_STABLESWAP_AMP + 1).is_none());
        assert!(stableswap_swap_out(reserve, reserve, trade, 100, 10_000).is_none());
        assert_eq!(stableswap_invariant_d(0, 0, 100), Some(0));
        assert!(stableswap_invariant_d(10, 0, 100).is_none());

        // Zero overflow up to huge u128 reserves (above 2^120) and extreme imbalance ratios:
        let huge = 1u128 << 120;
        let huge_trade = 1u128 << 116;
        let d_huge_before = stableswap_invariant_d(huge, huge, 500).unwrap();
        assert_eq!(d_huge_before, 2 * huge);
        let huge_out = stableswap_swap_out(huge, huge, huge_trade, 500, 5).unwrap();
        assert!(huge_out > mul_div_floor_u128(huge_trade, 998, 1_000).unwrap());
        let d_huge_after = stableswap_invariant_d(huge + huge_trade, huge - huge_out, 500).unwrap();
        assert!(d_huge_after >= d_huge_before);

        // Extreme near-u128::MAX reserve (u128::MAX / 4 each side) and extreme imbalance (1 vs 2^125):
        let quarter_max = u128::MAX / 4;
        let d_q = stableswap_invariant_d(quarter_max, quarter_max, MAX_STABLESWAP_AMP).unwrap();
        assert_eq!(d_q, 2 * quarter_max);
        let q_out = stableswap_swap_out(
            quarter_max,
            quarter_max,
            quarter_max / 10,
            MAX_STABLESWAP_AMP,
            4,
        )
        .unwrap();
        assert!(q_out > mul_div_floor_u128(quarter_max / 10, 999, 1_000).unwrap());
        let d_q_after = stableswap_invariant_d(
            quarter_max + quarter_max / 10,
            quarter_max - q_out,
            MAX_STABLESWAP_AMP,
        )
        .unwrap();
        assert!(d_q_after >= d_q);

        let skewed_d = stableswap_invariant_d(1, 1u128 << 125, MIN_STABLESWAP_AMP).unwrap();
        assert!(skewed_d > 0 && skewed_d < (1u128 << 125));
        // Overflowing sum where D > u128::MAX cleanly returns None instead of panicking.
        assert!(stableswap_invariant_d(u128::MAX, u128::MAX, 100).is_none());
    }

    #[test]
    fn canonical_token_pair_id_is_order_independent_and_domain_separated() {
        let token_a = Hash32([0x11; 32]);
        let token_b = Hash32([0x22; 32]);
        let token_c = Hash32([0x33; 32]);
        assert_eq!(
            canonical_token_pair_id(&token_a, &token_b),
            canonical_token_pair_id(&token_b, &token_a)
        );
        assert_ne!(
            canonical_token_pair_id(&token_a, &token_b),
            canonical_token_pair_id(&token_a, &token_c)
        );
        let k_cp = pool_key_for_pair_and_curve(&token_a, &token_b, PoolCurve::ConstantProduct, 30)
            .unwrap();
        let k_cp_rev =
            pool_key_for_pair_and_curve(&token_b, &token_a, PoolCurve::ConstantProduct, 30)
                .unwrap();
        let k_ss =
            pool_key_for_pair_and_curve(&token_a, &token_b, PoolCurve::StableSwap { amp: 100 }, 5)
                .unwrap();
        assert_eq!(k_cp, k_cp_rev);
        assert_ne!(k_cp, k_ss);
        assert!(
            pool_key_for_pair_and_curve(&token_a, &token_a, PoolCurve::ConstantProduct, 30)
                .is_none()
        );
    }

    #[test]
    fn u256_ordering_and_mul_div_ceil_hold_across_2_pow_128_wrap_boundaries() {
        // C-19 regression: derived Ord on `U256 { hi, lo }` must treat `hi` as most-significant,
        // even when `lo` wraps downward across a `2^128` boundary.
        let k_before = U256::from_hi_lo(1, u128::MAX - 5);
        let k_after = U256::from_hi_lo(2, 10);
        assert!(k_after > k_before);
        assert!(k_after >= k_before);
        assert_ne!(k_after, k_before);

        // Decreasing `hi` while increasing `lo` must strictly decrease `U256`.
        let k_decreased = U256::from_hi_lo(0, u128::MAX);
        assert!(k_decreased < k_before);

        // Realistic deep pool crossing `2^128` (`100M XCR * 4e18` > `3.4e38`).
        let r_xcr: u128 = 100_000_000 * 1_000_000_000_000; // 10^20
        let r_tok: u128 = 4_000_000_000_000_000_000; // 4 * 10^18
        let k0 = U256::mul_u128(r_xcr, r_tok);
        assert!(k0.hi >= 1, "product must exceed 2^128");
        assert_eq!(k0, mul_u128_wide(r_xcr, r_tok));

        let dx = 10_000_000_000_000_000u128; // 10,000 XCR
        let dy = pool_swap_out(r_xcr, r_tok, dx).unwrap();
        let k1 = U256::mul_u128(r_xcr + dx, r_tok - dy);
        assert!(k1 >= k0, "constant-product invariant must hold above 2^128");

        // Exact division with `lo == 0` and `hi != 0` (`(1 << 120) * (1 << 12) = 2^132`).
        let a = 1u128 << 120;
        let b = 1u128 << 12;
        let p = U256::mul_u128(a, b);
        assert_eq!(p, U256::from_hi_lo(16, 0));
        // Exact multiple of `denom = 32`: floor == ceil == 2^127.
        assert_eq!(U256::mul_div_floor(a, b, 32), Some(1u128 << 127));
        assert_eq!(U256::mul_div_ceil(a, b, 32), Some(1u128 << 127));
        // Non-exact divisor `denom = 33`: ceil == floor + 1, even though `p.lo == 0`!
        let floor_33 = U256::mul_div_floor(a, b, 33).unwrap();
        let ceil_33 = U256::mul_div_ceil(a, b, 33).unwrap();
        assert_eq!(ceil_33, floor_33 + 1);
        assert_eq!(mul_div_ceil_u128(a, b, 33), Some(ceil_33));

        // Both `hi != 0` and `lo != 0`: verify `(q * denom) + rem == a * b`.
        let x = u128::MAX - 17;
        let y = (1u128 << 65) + 12345;
        let d = (1u128 << 66) + 7;
        let (q, rem) = U256::mul_u128(x, y).div_rem_u128(d).unwrap();
        assert!(rem < d);
        assert_eq!(U256::mul_div_floor(x, y, d), Some(q));
        assert_eq!(U256::mul_div_ceil(x, y, d), Some(q + u128::from(rem != 0)));
        let reconstructed = U256::mul_u128(q, d).wrapping_add(U256::from_u128(rem));
        assert_eq!(reconstructed, U256::mul_u128(x, y));

        // Edge cases: `denom == 0`, quotient overflow, and ceil bump past `u128::MAX`.
        assert_eq!(U256::mul_div_floor(10, 10, 0), None);
        assert_eq!(U256::mul_div_ceil(10, 10, 0), None);
        assert_eq!(U256::mul_div_floor(u128::MAX, 2, 1), None);
        assert_eq!(
            U256::mul_div_ceil(u128::MAX, u128::MAX, u128::MAX),
            Some(u128::MAX)
        );
        // `(u128::MAX * (u128::MAX - 1) + ...)`: construct `q = u128::MAX, rem = 1`:
        // `U256::mul_u128(u128::MAX, 2) + 1` divided by 2 -> `hi=1, lo=u128::MAX-1` + 1 = `hi=1, lo=u128::MAX`.
        let just_over_max = U256::from_hi_lo(1, u128::MAX);
        assert_eq!(just_over_max.div_floor_u128(2), Some(u128::MAX));
        assert_eq!(just_over_max.div_ceil_u128(2), None);
    }

    #[test]
    fn u256_isqrt_u128_is_exact_across_full_256_bit_domain() {
        assert_eq!(U256::ZERO.isqrt_u128(), 0);
        assert_eq!(U256::ONE.isqrt_u128(), 1);
        assert_eq!(U256::from_u128(3).isqrt_u128(), 1);
        assert_eq!(U256::from_u128(4).isqrt_u128(), 2);
        assert_eq!(
            U256::from_u128(u128::MAX).isqrt_u128(),
            u128::from(u64::MAX)
        );
        assert_eq!(U256::from_hi_lo(1, 0).isqrt_u128(), 1u128 << 64);
        assert_eq!(
            U256::from_hi_lo(u128::MAX, u128::MAX).isqrt_u128(),
            u128::MAX
        );
        assert_eq!(U256::mul_u128(u128::MAX, u128::MAX).isqrt_u128(), u128::MAX);

        // Year-500/1000 deep AMM pool: `reserve_xcr * reserve_asset > 2^128` -> `root > u64::MAX`!
        let r_xcr: u128 = 100_000_000 * 1_000_000_000_000; // 10^20
        let r_tok: u128 = 9_000_000_000_000_000_000_000_000; // 9 * 10^24
        let prod = U256::mul_u128(r_xcr, r_tok);
        assert!(prod.hi > 0, "product must exceed u128::MAX");
        let root = prod.isqrt_u128();
        assert!(
            root > u128::from(u64::MAX),
            "LP shares must exceed u64::MAX"
        );
        assert!(U256::mul_u128(root, root) <= prod);
        assert!(U256::mul_u128(root + 1, root + 1) > prod);

        // Adversarial boundary samples around powers of 2 and max u128.
        for candidate in [
            2u128,
            3,
            1_000_000_007,
            u128::from(u64::MAX),
            1u128 << 64,
            1u128 << 100,
            (1u128 << 127) - 1,
            1u128 << 127,
            u128::MAX - 1,
        ] {
            let sq = U256::mul_u128(candidate, candidate);
            assert_eq!(sq.isqrt_u128(), candidate);
            let sq_minus_1 = sq.wrapping_sub(U256::ONE);
            assert_eq!(sq_minus_1.isqrt_u128(), candidate - 1);
            let sq_plus_1 = sq.wrapping_add(U256::ONE);
            assert_eq!(sq_plus_1.isqrt_u128(), candidate);
        }
    }

    #[test]
    fn ra2_crit04_pool_liquidity_with_curve_digest_u128_authenticates_curve_and_is_domain_separated()
     {
        let chain = crate::TEST_CHAIN;
        let other_chain = xcr_primitives::ChainDomain::new("xcr-other-net", Hash32([0x55; 32]));
        let provider = Address([0x11; 32]);
        let other_provider = Address([0x12; 32]);
        let asset_id = Hash32([0x22; 32]);
        let other_asset = Hash32([0x23; 32]);
        let xcr_amount = Amount::from_bits(1_000_000);
        let fee = Amount::from_bits(5_000);
        let salt = [0x33; 16];
        let other_salt = [0x34; 16];

        let base = crate::pool_liquidity_with_curve_digest_u128(
            &chain, false, &provider, &asset_id, xcr_amount, 50_000, 0, 0, fee, &salt,
        );
        // Crate-root re-export matches `amm_pools::pool_liquidity_with_curve_digest_u128`.
        assert_eq!(
            base,
            pool_liquidity_with_curve_digest_u128(
                &chain, false, &provider, &asset_id, xcr_amount, 50_000, 0, 0, fee, &salt,
            )
        );

        // Must NEVER collide with `pool_liquidity_digest` (tag 41) or `pool_liquidity_digest_v2`
        // even when `curve_kind == 0`, `stableswap_amp == 0`, and shares fit in `u64`!
        let v2_tag41 = pool_liquidity_digest(
            &chain, false, &provider, &asset_id, xcr_amount, 50_000, fee, &salt,
        );
        let v3_deadline = pool_liquidity_digest_v2(
            &chain, false, &provider, &asset_id, xcr_amount, 50_000, 0, 0, fee, &salt,
        );
        assert_ne!(base, v2_tag41);
        assert_ne!(base, v3_deadline);

        // Changing `curve_kind`, `stableswap_amp`, or `asset_units_or_lp_shares` (both `<= u64::MAX`
        // and `> u64::MAX`) MUST change the digest!
        let diff_curve = pool_liquidity_with_curve_digest_u128(
            &chain, false, &provider, &asset_id, xcr_amount, 50_000, 1, 0, fee, &salt,
        );
        let diff_amp = pool_liquidity_with_curve_digest_u128(
            &chain, false, &provider, &asset_id, xcr_amount, 50_000, 1, 100, fee, &salt,
        );
        let diff_amp_2 = pool_liquidity_with_curve_digest_u128(
            &chain, false, &provider, &asset_id, xcr_amount, 50_000, 1, 200, fee, &salt,
        );
        let diff_amp_on_cp = pool_liquidity_with_curve_digest_u128(
            &chain, false, &provider, &asset_id, xcr_amount, 50_000, 0, 100, fee, &salt,
        );
        let diff_shares = pool_liquidity_with_curve_digest_u128(
            &chain, false, &provider, &asset_id, xcr_amount, 50_001, 0, 0, fee, &salt,
        );
        let wide_shares = u128::from(u64::MAX) + 123_456_789;
        let wide_1 = pool_liquidity_with_curve_digest_u128(
            &chain,
            true,
            &provider,
            &asset_id,
            Amount::ZERO,
            wide_shares,
            1,
            100,
            fee,
            &salt,
        );
        let wide_2 = pool_liquidity_with_curve_digest_u128(
            &chain,
            true,
            &provider,
            &asset_id,
            Amount::ZERO,
            wide_shares + 1,
            1,
            100,
            fee,
            &salt,
        );
        assert_ne!(base, diff_curve);
        assert_ne!(diff_curve, diff_amp);
        assert_ne!(diff_amp, diff_amp_2);
        assert_ne!(base, diff_amp_on_cp);
        assert_ne!(base, diff_shares);
        assert_ne!(wide_1, wide_2);
        assert_ne!(base, wide_1);

        // Changing any remaining field (`is_remove`, `chain`, `provider`, `asset_id`, `xcr_amount`,
        // `fee`, `salt`) also changes the digest.
        assert_ne!(
            base,
            pool_liquidity_with_curve_digest_u128(
                &chain, true, &provider, &asset_id, xcr_amount, 50_000, 0, 0, fee, &salt,
            )
        );
        assert_ne!(
            base,
            pool_liquidity_with_curve_digest_u128(
                &other_chain,
                false,
                &provider,
                &asset_id,
                xcr_amount,
                50_000,
                0,
                0,
                fee,
                &salt,
            )
        );
        assert_ne!(
            base,
            pool_liquidity_with_curve_digest_u128(
                &chain,
                false,
                &other_provider,
                &asset_id,
                xcr_amount,
                50_000,
                0,
                0,
                fee,
                &salt,
            )
        );
        assert_ne!(
            base,
            pool_liquidity_with_curve_digest_u128(
                &chain,
                false,
                &provider,
                &other_asset,
                xcr_amount,
                50_000,
                0,
                0,
                fee,
                &salt,
            )
        );
        assert_ne!(
            base,
            pool_liquidity_with_curve_digest_u128(
                &chain,
                false,
                &provider,
                &asset_id,
                Amount::from_bits(1_000_001),
                50_000,
                0,
                0,
                fee,
                &salt,
            )
        );
        assert_ne!(
            base,
            pool_liquidity_with_curve_digest_u128(
                &chain,
                false,
                &provider,
                &asset_id,
                xcr_amount,
                50_000,
                0,
                0,
                Amount::from_bits(5_001),
                &salt,
            )
        );
        assert_ne!(
            base,
            pool_liquidity_with_curve_digest_u128(
                &chain,
                false,
                &provider,
                &asset_id,
                xcr_amount,
                50_000,
                0,
                0,
                fee,
                &other_salt,
            )
        );
    }

    #[test]
    fn stableswap_invariant_d_converges_and_is_symmetric_under_extreme_skew() {
        // Kani reproducer: swapping 50_000 into a (100, 100) pool with amp=1, fee_bps=5 leaves
        // reserves (50_100, 2); dividing by `2 * min(x, y)` first avoids truncation-error
        // amplification that previously trapped Newton-Raphson in a 3-cycle and locked the pool.
        let d_before = stableswap_invariant_d(100, 100, 1).expect("initial D");
        let dy = stableswap_swap_out(100, 100, 50_000, 1, 5).expect("skewed swap succeeds");
        let post_x = 100u128 + 50_000;
        let post_y = 100u128 - dy;
        // Exact analytical root of `4*(50_100 + 2) + D = 4*D + D^3 / (4*50_100*2)` is
        // `D = 4221.792...`, so `floor(D) == 4_221` (`f(4221) < 0 < f(4222)`).
        assert_eq!(stableswap_invariant_d(50_100, 2, 1), Some(4_221));
        assert!(4_221u128.pow(3) + 3 * 4_221 * 400_800 < 200_408 * 400_800);
        assert!(4_222u128.pow(3) + 3 * 4_222 * 400_800 > 200_408 * 400_800);
        let d_after = stableswap_invariant_d(post_x, post_y, 1).expect("post-swap D converges");
        assert!(d_after >= d_before, "D must not decrease after swap");
        // Subsequent swap in the opposite direction must also succeed (pool is never locked).
        let back = stableswap_swap_out(post_y, post_x, 100, 1, 5)
            .expect("reverse swap after skew must succeed");
        assert!(back > 0);

        // Exact symmetry across reserve pairs and amplification factors.
        let cases = [
            (50_100u128, 2u128, 1u64),
            (50_100, 2, 100),
            (1_000_000_000, 1, 1),
            (1_000_000_000, 1, 500),
            (10_000_000_000_000, 3, 10_000),
            (u128::MAX / 4, 1, 1),
            (u128::MAX / 4, 7, 100),
        ];
        for (x, y, amp) in cases {
            let d_xy = stableswap_invariant_d(x, y, amp);
            let d_yx = stableswap_invariant_d(y, x, amp);
            assert!(
                d_xy.is_some(),
                "stableswap_invariant_d({x}, {y}, {amp}) must converge"
            );
            assert_eq!(
                d_xy, d_yx,
                "stableswap_invariant_d must be symmetric for ({x}, {y}, {amp})"
            );
        }
    }
}
