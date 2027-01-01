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

//! Work per credit (`docs/WHITEPAPER.md` §5.3).
//!
//! Each epoch already knows how much verified work was done and how many credits were paid
//! for it. The published rate is a smoothed quotient of those two. It steps by at most 1% in
//! one epoch. It is a measure. It does not move credits between people, and it does not mint
//! a coin.

use xcr_primitives::{Address, Amount, BITS_PER_CREDIT, EpochId, Hash32, U256};

/// Fixed-point unit `1.000000`.
pub const MICRO_SCALE: u64 = 1_000_000;

/// Safe headroom ceiling for [`WorkPerCreditEma`] (`u64::MAX / 2`) so 1B-node / 1,000-year
/// physical hashpower growth never saturates `u64::MAX` or wraps during blending (`[C-03]`).
pub const MAX_WORK_PER_CREDIT_MICROS: u64 = u64::MAX / 2;

/// Safe headroom ceiling for [`WorkPerCreditEma128`] (`u128::MAX / 128`) so 1B-node / 1,000-year
/// un-normalized physical PoNC work never saturates `u128::MAX` or wraps (`[C-03]`).
pub const MAX_WORK_PER_CREDIT_MICROS_U128: u128 = u128::MAX / 128;

/// Exact `floor(a * b / c)` for `c > 0` using 256-bit intermediate product so `work * 10^18`
/// never prematurely saturates `u128::MAX` before dividing by `distributed_xcr.bits()` (`[C-03]`).
#[inline]
pub(crate) const fn mul_div_floor_u128(a: u128, b: u128, c: u128) -> u128 {
    U256::mul_div_floor_saturating(a, b, c)
}

/// Credits paid (in 12-decimal bits) and verified work units for one observation, packed as 32
/// bytes (`u128` each) so values exceeding `u64::MAX` (~18.45M XCR) never truncate. Not a WAL tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkCreditRecord {
    pub credits_paid: u128,
    pub work_units: u128,
}

impl WorkCreditRecord {
    pub const ENCODED_LEN: usize = 32;

    /// Little-endian `credits_paid` (`16` bytes) then little-endian `work_units` (`16` bytes).
    pub const fn to_bytes(self) -> [u8; Self::ENCODED_LEN] {
        let credits = self.credits_paid.to_le_bytes();
        let work = self.work_units.to_le_bytes();
        let mut out = [0u8; Self::ENCODED_LEN];
        let mut i = 0;
        while i < 16 {
            out[i] = credits[i];
            out[16 + i] = work[i];
            i += 1;
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::ENCODED_LEN {
            return None;
        }
        let credits_paid = u128::from_le_bytes(bytes[..16].try_into().ok()?);
        let work_units = u128::from_le_bytes(bytes[16..].try_into().ok()?);
        Some(Self {
            credits_paid,
            work_units,
        })
    }
}

/// Verified work per credit, in micro-units of work per credit.
///
/// A sample is `work * MICRO_SCALE / credits`. The stored rate blends that sample over 64
/// epochs and then clamps the step to 1%. An epoch with no work, or that paid no credits,
/// leaves the rate where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkPerCreditEma {
    pub work_per_credit_micros_ema: u64,
}

impl WorkPerCreditEma {
    pub const fn new(initial_work_per_credit_micros: u64) -> Self {
        Self {
            work_per_credit_micros_ema: if initial_work_per_credit_micros == 0 {
                1
            } else if initial_work_per_credit_micros > MAX_WORK_PER_CREDIT_MICROS {
                MAX_WORK_PER_CREDIT_MICROS
            } else {
                initial_work_per_credit_micros
            },
        }
    }

    pub const fn rate_micros(&self) -> u64 {
        self.work_per_credit_micros_ema
    }

    /// Folds one epoch into the rate using exact 256-bit intermediate division and headroom
    /// clamping (`[C-03]`). Returns the rate after the fold.
    pub fn observe_epoch(&mut self, epoch_verified_work: u128, distributed_xcr: Amount) -> u64 {
        if epoch_verified_work == 0 || distributed_xcr.is_zero() {
            return self.work_per_credit_micros_ema;
        }
        let scale = BITS_PER_CREDIT.saturating_mul(MICRO_SCALE as u128);
        let sample = mul_div_floor_u128(epoch_verified_work, scale, distributed_xcr.bits())
            .clamp(1, MAX_WORK_PER_CREDIT_MICROS as u128) as u64;
        let cur = self
            .work_per_credit_micros_ema
            .clamp(1, MAX_WORK_PER_CREDIT_MICROS);
        let blended = (((cur as u128) * 63 + (sample as u128)) / 64)
            .clamp(1, MAX_WORK_PER_CREDIT_MICROS as u128) as u64;
        let max_step = ((cur as u128) / 100).max(1) as u64;
        let lo = cur.saturating_sub(max_step).max(1);
        let hi = cur.saturating_add(max_step).min(MAX_WORK_PER_CREDIT_MICROS);
        self.work_per_credit_micros_ema = blended.clamp(lo, hi);
        self.work_per_credit_micros_ema
    }
}

/// Wide `u128` work-per-credit EMA (`[C-03]`) immune to 1B-node / 1,000-year physical PoNC hashpower
/// growth saturation (`MAX_WORK_PER_CREDIT_MICROS_U128 = u128::MAX / 128`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkPerCreditEma128 {
    pub work_per_credit_micros_ema: u128,
}

impl WorkPerCreditEma128 {
    pub const fn new(initial_work_per_credit_micros: u128) -> Self {
        Self {
            work_per_credit_micros_ema: if initial_work_per_credit_micros == 0 {
                1
            } else if initial_work_per_credit_micros > MAX_WORK_PER_CREDIT_MICROS_U128 {
                MAX_WORK_PER_CREDIT_MICROS_U128
            } else {
                initial_work_per_credit_micros
            },
        }
    }

    pub const fn rate_micros(&self) -> u128 {
        self.work_per_credit_micros_ema
    }

    /// Folds one epoch of un-normalized physical PoNC work into the 128-bit smoothed rate with
    /// exact 256-bit division and overflow-free 64-epoch blending + 1% per-epoch step clamp.
    pub fn observe_epoch(&mut self, epoch_physical_work: u128, distributed_xcr: Amount) -> u128 {
        if epoch_physical_work == 0 || distributed_xcr.is_zero() {
            return self.work_per_credit_micros_ema;
        }
        let scale = BITS_PER_CREDIT.saturating_mul(MICRO_SCALE as u128);
        let sample = mul_div_floor_u128(epoch_physical_work, scale, distributed_xcr.bits())
            .clamp(1, MAX_WORK_PER_CREDIT_MICROS_U128);
        let cur = self
            .work_per_credit_micros_ema
            .clamp(1, MAX_WORK_PER_CREDIT_MICROS_U128);
        // Overflow-free `(cur * 63 + sample) / 64`:
        let q_cur = cur / 64;
        let r_cur = cur % 64;
        let q_s = sample / 64;
        let r_s = sample % 64;
        let blended = q_cur
            .saturating_mul(63)
            .saturating_add(q_s)
            .saturating_add((r_cur * 63 + r_s) / 64)
            .clamp(1, MAX_WORK_PER_CREDIT_MICROS_U128);
        let max_step = (cur / 100).max(1);
        let lo = cur.saturating_sub(max_step).max(1);
        let hi = cur
            .saturating_add(max_step)
            .min(MAX_WORK_PER_CREDIT_MICROS_U128);
        self.work_per_credit_micros_ema = blended.clamp(lo, hi);
        self.work_per_credit_micros_ema
    }
}

// ---------------------------------------------------------------------------------------------- //
// C-03: Correlation-Scaled Equivocation Slashing & Inactivity Leak                               //
// ---------------------------------------------------------------------------------------------- //

/// Continuous epochs without finalization (60 minutes at 60 s/epoch) before the quadratic
/// inactivity leak begins reducing offline validators' effective voting weight (`C-03`).
pub const INACTIVITY_LEAK_START_EPOCHS: u64 = 60;

/// Share of forfeited unvested rewards paid to the fraud-proof reporter (`500 bps` = 5%;
/// the remaining 95% is burned) (`C-03`).
pub const REPORTER_BOUNTY_BPS: u16 = 500;

/// Maximum correlation-scaled equivocation jail duration (`525,600` epochs = 1 year at 60 s/epoch).
pub const MAX_CORRELATION_JAIL_EPOCHS: u64 = 525_600;

/// Slashing and jail record emitted when a validator is proven to have equivocated (`C-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EquivocationPenalty {
    pub offender: Address,
    pub key_commitment: Hash32,
    pub jail_until_epoch: EpochId,
    pub forfeit_unvested_bps: u16,
    pub reporter_bounty_bps: u16,
}

/// Computes correlation-scaled jail duration: `base_jail * ceil(3 * equivocating_weight / total_weight)^2`,
/// capped at [`MAX_CORRELATION_JAIL_EPOCHS`] (`525,600` = 1 year) (`C-03`).
pub fn compute_correlation_jail_epochs(
    base_jail: u64,
    equivocating_weight: u128,
    total_weight: u128,
) -> u64 {
    if base_jail == 0 || equivocating_weight == 0 || total_weight == 0 {
        return 0;
    }
    if equivocating_weight >= total_weight {
        return base_jail.saturating_mul(9).min(MAX_CORRELATION_JAIL_EPOCHS);
    }
    let factor = if let Some(tripled) = equivocating_weight.checked_mul(3) {
        tripled.div_ceil(total_weight)
    } else {
        // `equivocating_weight < total_weight <= u128::MAX` and `3 * e > u128::MAX`, so `factor`
        // is in `{2, 3}`. `3 * e > 2 * t` iff `e > 2 * (t - e)`.
        let diff = total_weight - equivocating_weight;
        if diff
            .checked_mul(2)
            .is_some_and(|two_diff| equivocating_weight > two_diff)
        {
            3
        } else {
            2
        }
    }
    .min(u128::from(MAX_CORRELATION_JAIL_EPOCHS));
    let sq = factor.saturating_mul(factor);
    u128::from(base_jail)
        .saturating_mul(sq)
        .min(u128::from(MAX_CORRELATION_JAIL_EPOCHS)) as u64
}

/// Applies quadratic inactivity-leak weight decay (`w - floor(w * delta^2 / K)`, floored at `0`)
/// to an offline validator once finalization stalls past [`INACTIVITY_LEAK_START_EPOCHS`], allowing
/// online members to regain `>= 2W/3 + 1` without ever lowering the BFT quorum fraction (`C-03`).
#[must_use]
pub fn apply_inactivity_leak_weight(
    weight: u64,
    missed_epochs_past_start: u64,
    leak_divisor: u64,
) -> u64 {
    if weight == 0 || missed_epochs_past_start == 0 {
        return weight;
    }
    if leak_divisor == 0 {
        return 0;
    }
    let delta = u128::from(missed_epochs_past_start);
    let delta_sq = delta.saturating_mul(delta);
    let divisor = u128::from(leak_divisor);
    if delta_sq >= divisor {
        return 0;
    }
    let penalty = (u128::from(weight) * delta_sq) / divisor;
    weight.saturating_sub(penalty as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_work_spike_moves_the_rate_by_at_most_one_percent() {
        let mut rate = WorkPerCreditEma::new(1_000_000);
        let next = rate.observe_epoch(u128::MAX / 4, Amount::from_bits(1));
        assert!(next > 1_000_000 && next <= 1_010_000);
        let down = rate.observe_epoch(1, Amount::from_credits(1_000_000).unwrap());
        assert!(down < next);
        assert!(down >= next - next / 100);
    }

    #[test]
    fn work_credit_record_round_trips_as_thirty_two_bytes_without_u64_truncation() {
        let huge_credits = 50_000_000u128 * BITS_PER_CREDIT; // > u64::MAX (~18.45M XCR)
        let huge_work = u128::from(u64::MAX) + 0x0102_0304_0506_0708;
        let sample = WorkCreditRecord {
            credits_paid: huge_credits,
            work_units: huge_work,
        };
        let bytes = sample.to_bytes();
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[..16], huge_credits.to_le_bytes());
        assert_eq!(bytes[16..], huge_work.to_le_bytes());
        assert_eq!(WorkCreditRecord::from_bytes(&bytes), Some(sample));
        assert!(WorkCreditRecord::from_bytes(&bytes[..31]).is_none());
        assert!(WorkCreditRecord::from_bytes(&bytes[..16]).is_none());
        let extreme = WorkCreditRecord {
            credits_paid: u128::MAX,
            work_units: 0,
        };
        assert_eq!(
            WorkCreditRecord::from_bytes(&extreme.to_bytes()),
            Some(extreme)
        );
    }

    #[test]
    fn an_epoch_that_paid_nothing_leaves_the_rate_where_it_was() {
        let mut rate = WorkPerCreditEma::new(1_000_000);
        assert_eq!(rate.observe_epoch(50_000, Amount::ZERO), 1_000_000);
        assert_eq!(
            rate.observe_epoch(0, Amount::from_credits(1).unwrap()),
            1_000_000
        );
    }

    #[test]
    fn correlation_jail_and_inactivity_leak_scale_quadratically() {
        assert_eq!(compute_correlation_jail_epochs(0, 100, 1_000), 0);
        assert_eq!(compute_correlation_jail_epochs(100, 0, 1_000), 0);
        assert_eq!(compute_correlation_jail_epochs(100, 100, 0), 0);
        // Single offender (<= 1/3): ceil(3 * 100 / 1000) = 1 -> 1x base_jail.
        assert_eq!(compute_correlation_jail_epochs(100, 100, 1_000), 100);
        // Correlated > 1/3: ceil(3 * 334 / 1000) = 2 -> 4x base_jail.
        assert_eq!(compute_correlation_jail_epochs(100, 334, 1_000), 400);
        // Correlated > 2/3: ceil(3 * 667 / 1000) = 3 -> 9x base_jail.
        assert_eq!(compute_correlation_jail_epochs(100, 667, 1_000), 900);
        // Capped at 1 year (525,600 epochs).
        assert_eq!(
            compute_correlation_jail_epochs(500_000, 1_000, 1_000),
            MAX_CORRELATION_JAIL_EPOCHS
        );
        // Large `u128` weights near `u128::MAX` must not under-penalize via `saturating_mul(3)`.
        assert_eq!(
            compute_correlation_jail_epochs(100, u128::MAX, u128::MAX),
            900
        );
        assert_eq!(
            compute_correlation_jail_epochs(100, u128::MAX / 2, u128::MAX),
            400
        );
        let two_thirds = (u128::MAX / 3) * 2;
        assert_eq!(
            compute_correlation_jail_epochs(100, two_thirds, u128::MAX),
            400
        );
        assert_eq!(
            compute_correlation_jail_epochs(100, two_thirds + 1, u128::MAX),
            900
        );

        // Inactivity leak quadratic decay:
        assert_eq!(apply_inactivity_leak_weight(1_000, 0, 10_000), 1_000);
        assert_eq!(apply_inactivity_leak_weight(1_000, 10, 10_000), 990);
        assert_eq!(apply_inactivity_leak_weight(1_000, 50, 10_000), 750);
        assert_eq!(apply_inactivity_leak_weight(1_000, 100, 10_000), 0);
        assert_eq!(apply_inactivity_leak_weight(1_000, u64::MAX, 10_000), 0);
        assert_eq!(apply_inactivity_leak_weight(1_000, 1, 0), 0);
    }

    #[test]
    fn c03_work_per_credit_ema_1b_nodes_1000_years_never_saturates_or_wraps() {
        // 1. Exact 256-bit intermediate division avoids premature u128::MAX saturation before
        //    dividing by distributed_xcr (5 XCR = 5 * 10^12 bits).
        let five_xcr = Amount::from_credits(5).unwrap();
        let huge_work: u128 = 1u128 << 72; // ~4.7e21 (exceeds u128::MAX / 10^18!)
        let mut ema128 = WorkPerCreditEma128::new(MICRO_SCALE as u128);
        let first = ema128.observe_epoch(huge_work, five_xcr);
        assert!(first > MICRO_SCALE as u128);
        assert!(first <= (MICRO_SCALE as u128) + (MICRO_SCALE as u128) / 100);

        // Simulate extreme 1,000-year compounding near ceiling: never saturates u128::MAX or wraps.
        let mut near_cap = WorkPerCreditEma128::new(MAX_WORK_PER_CREDIT_MICROS_U128);
        for _ in 0..1_000 {
            let r = near_cap.observe_epoch(u128::MAX, Amount::from_bits(1));
            assert_eq!(r, MAX_WORK_PER_CREDIT_MICROS_U128);
            assert!(r < u128::MAX);
        }
        // Dropping work steps down cleanly from ceiling without getting stuck!
        let dropped = near_cap.observe_epoch(1, five_xcr);
        assert!(dropped < MAX_WORK_PER_CREDIT_MICROS_U128);

        // u64 WorkPerCreditEma also clamps cleanly at MAX_WORK_PER_CREDIT_MICROS (< u64::MAX).
        let mut u64_cap = WorkPerCreditEma::new(u64::MAX);
        assert_eq!(u64_cap.rate_micros(), MAX_WORK_PER_CREDIT_MICROS);
        for _ in 0..100 {
            let r = u64_cap.observe_epoch(u128::MAX, Amount::from_bits(1));
            assert_eq!(r, MAX_WORK_PER_CREDIT_MICROS);
        }
        let u64_down = u64_cap.observe_epoch(1, five_xcr);
        assert!(u64_down < MAX_WORK_PER_CREDIT_MICROS);
    }
}
