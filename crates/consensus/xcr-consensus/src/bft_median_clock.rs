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

//! Stake/compute-weighted Byzantine Fault Tolerant Median-Time-Past (`ConsensusClock`).

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use xcr_primitives::{Address, EpochId};

/// Maximum forward consensus-clock advance per 60-second epoch (`180` seconds).
pub const MAX_CLOCK_STEP_PER_EPOCH_SECS: u64 = 180;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorTimeSample {
    pub validator: Address,
    pub weight: u64,
    pub reported_unix: u64,
}

/// Computes the stake/compute-weighted median Unix timestamp from deduplicated positive-weight
/// validator samples whose combined weight reaches `quorum_threshold`.
///
/// Accumulates weights in `u128` so large committee weights never saturate (`M-9`). Returns
/// `None` if `quorum_threshold == 0`, `samples` is empty, or deduplicated positive weight is
/// below `quorum_threshold`.
pub fn weighted_median_unix(
    samples: &[ValidatorTimeSample],
    quorum_threshold: u128,
) -> Option<u64> {
    if quorum_threshold == 0 || samples.is_empty() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut deduped: Vec<(u64, u64)> = Vec::with_capacity(samples.len());
    let mut valid_weight: u128 = 0;
    for s in samples {
        if s.weight > 0 && seen.insert(s.validator) {
            deduped.push((s.reported_unix, s.weight));
            valid_weight += u128::from(s.weight);
        }
    }
    if valid_weight < quorum_threshold || deduped.is_empty() {
        return None;
    }
    deduped.sort_unstable_by_key(|&(ts, _)| ts);

    let mid = valid_weight / 2;
    let mut acc: u128 = 0;
    let mut raw_median = deduped[0].0;
    for &(ts, w) in &deduped {
        acc += u128::from(w);
        if acc > mid {
            raw_median = ts;
            break;
        }
    }
    Some(raw_median)
}

/// Monotonic Byzantine-resilient Median-Time-Past (`MTP`) consensus clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusClock {
    pub current_mtp_unix: u64,
    pub last_epoch: EpochId,
}

impl ConsensusClock {
    pub const fn new(genesis_unix: u64) -> Self {
        Self {
            current_mtp_unix: genesis_unix,
            last_epoch: EpochId(0),
        }
    }

    /// Advances `current_mtp_unix` from deduplicated validator samples reaching `quorum_threshold`,
    /// clamping the step to `[min_step_secs, max(min_step_secs, max_step_secs)]`.
    /// Refuses stale/duplicate epochs (`epoch <= self.last_epoch`) and accumulates weights in
    /// `u128` so large committee weights never saturate (`M-9`).
    pub fn advance_from_quorum_bounded(
        &mut self,
        epoch: EpochId,
        samples: &[ValidatorTimeSample],
        quorum_threshold: u128,
        min_step_secs: u64,
        max_step_secs: u64,
    ) -> Option<u64> {
        if epoch <= self.last_epoch {
            return None;
        }
        let raw_median = weighted_median_unix(samples, quorum_threshold)?;
        let effective_max = max_step_secs.max(min_step_secs);
        let floor = self.current_mtp_unix.saturating_add(min_step_secs);
        let ceiling = self.current_mtp_unix.saturating_add(effective_max);
        self.current_mtp_unix = raw_median.clamp(floor, ceiling);
        self.last_epoch = epoch;
        Some(self.current_mtp_unix)
    }

    /// Advances `current_mtp_unix` from a certified seal and its validator precommit clock
    /// samples, strictly enforcing [`Self::advance_from_quorum_bounded`] during normal operation
    /// while resyncing the clock after a certified prolonged blackout (`RA2-CRIT-02`).
    ///
    /// - Rejects stale/duplicate epochs (`epoch <= self.last_epoch`) with `None`.
    /// - **Normal operation** (`certified_seal_time_unix <= self.current_mtp_unix.saturating_add(max(min_step_secs, max_step_secs))`):
    ///   behaves identically to [`Self::advance_from_quorum_bounded`] — 100% strict
    ///   `[+min_step_secs, +max_step_secs]` cap with zero loosening.
    /// - **Certified blackout recovery** (`certified_seal_time_unix > self.current_mtp_unix.saturating_add(max(min_step_secs, max_step_secs))`):
    ///   computes the deduplicated weighted median from `samples` (falling back to
    ///   `certified_seal_time_unix` if `samples` does not meet `quorum_threshold`), clamps it to
    ///   `[certified_seal_time_unix.saturating_sub(max_future_skew_secs).max(self.current_mtp_unix.saturating_add(min_step_secs.max(1))), certified_seal_time_unix.saturating_add(max_future_skew_secs)]`,
    ///   and advances `self.current_mtp_unix` and `self.last_epoch` so the following epoch
    ///   resumes normal 60-second cadence immediately.
    #[allow(clippy::too_many_arguments)]
    pub fn advance_from_quorum_with_blackout_recovery(
        &mut self,
        epoch: EpochId,
        certified_seal_time_unix: u64,
        samples: &[ValidatorTimeSample],
        quorum_threshold: u128,
        min_step_secs: u64,
        max_step_secs: u64,
        max_future_skew_secs: u64,
    ) -> Option<u64> {
        if epoch <= self.last_epoch {
            return None;
        }
        let effective_max = max_step_secs.max(min_step_secs);
        if certified_seal_time_unix <= self.current_mtp_unix.saturating_add(effective_max) {
            return self.advance_from_quorum_bounded(
                epoch,
                samples,
                quorum_threshold,
                min_step_secs,
                max_step_secs,
            );
        }
        let raw_candidate =
            weighted_median_unix(samples, quorum_threshold).unwrap_or(certified_seal_time_unix);
        let floor = certified_seal_time_unix
            .saturating_sub(max_future_skew_secs)
            .max(self.current_mtp_unix.saturating_add(min_step_secs.max(1)));
        let ceiling = certified_seal_time_unix
            .saturating_add(max_future_skew_secs)
            .max(floor);
        self.current_mtp_unix = raw_candidate.clamp(floor, ceiling);
        self.last_epoch = epoch;
        Some(self.current_mtp_unix)
    }

    /// Advances `current_mtp_unix` from deduplicated validator samples reaching `quorum_threshold`,
    /// clamped to `[+1s, +MAX_CLOCK_STEP_PER_EPOCH_SECS]`.
    pub fn advance_from_quorum(
        &mut self,
        epoch: EpochId,
        samples: &[ValidatorTimeSample],
        quorum_threshold: u64,
    ) -> Option<u64> {
        self.advance_from_quorum_bounded(
            epoch,
            samples,
            u128::from(quorum_threshold),
            1,
            MAX_CLOCK_STEP_PER_EPOCH_SECS,
        )
    }

    /// Partition-safe catch-up advance across one or more elapsed epochs (`#16a`).
    ///
    /// Scales the maximum forward step cleanly across skipped epochs
    /// (`epochs_elapsed * MAX_CLOCK_STEP_PER_EPOCH_SECS`) so multi-day partitions or high-latency
    /// links (e.g. Earth–Mars) heal in a single call while still capping clock spoofing and
    /// preserving exact single-epoch parity with [`Self::advance_from_quorum`].
    pub fn advance_from_quorum_partition_safe(
        &mut self,
        epoch: EpochId,
        samples: &[ValidatorTimeSample],
        quorum_threshold: u128,
    ) -> Option<u64> {
        if epoch <= self.last_epoch {
            return None;
        }
        let epochs_elapsed = epoch.0.saturating_sub(self.last_epoch.0).max(1);
        let max_step = epochs_elapsed.saturating_mul(MAX_CLOCK_STEP_PER_EPOCH_SECS);
        self.advance_from_quorum_bounded(epoch, samples, quorum_threshold, 1, max_step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bft_consensus_clock_ignores_skewed_byzantine_clocks_and_stays_monotonic() {
        let mut clk = ConsensusClock::new(1_800_000_000);
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 300,
                reported_unix: 0, // Byzantine clock reporting 1970!
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 400,
                reported_unix: 1_800_000_060, // Honest +60s
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 300,
                reported_unix: u64::MAX, // Byzantine clock reporting year 584B!
            },
        ];
        let mtp = clk.advance_from_quorum(EpochId(1), &samples, 667).unwrap();
        assert_eq!(mtp, 1_800_000_060);

        // Even if all clocks lag behind `current_mtp_unix`, MTP advances monotonically by +1s:
        let lagging = [ValidatorTimeSample {
            validator: Address::from_bytes([2; 32]),
            weight: 700,
            reported_unix: 1_800_000_055,
        }];
        assert_eq!(
            clk.advance_from_quorum(EpochId(2), &lagging, 667),
            Some(1_800_000_061)
        );
    }

    #[test]
    fn median_of_signed_samples_is_chosen() {
        let median_unix = 1_700_000_000u64;
        let mut clk = ConsensusClock::new(median_unix - 30);
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 10,
                reported_unix: median_unix - 10_000,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 10,
                reported_unix: median_unix,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 10,
                reported_unix: median_unix + 10_000,
            },
        ];
        let mtp = clk
            .advance_from_quorum(EpochId(1), &samples, 1)
            .expect("quorum");
        assert_eq!(mtp, median_unix);
    }

    #[test]
    fn a_minority_outlier_cannot_move_the_clock_more_than_one_step() {
        let start = 1_700_000_000u64;
        let mut clk = ConsensusClock::new(start);
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 100,
                reported_unix: start + 20,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 100,
                reported_unix: start + 20,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 100,
                reported_unix: start + 20,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([4; 32]),
                weight: 10,
                reported_unix: start + 1_000_000,
            },
        ];
        let mtp = clk
            .advance_from_quorum(EpochId(1), &samples, 200)
            .expect("quorum");
        assert_eq!(mtp, start + 20);
        assert!(mtp - start <= MAX_CLOCK_STEP_PER_EPOCH_SECS);
        assert_ne!(mtp, start + 1_000_000);
    }

    #[test]
    fn an_empty_sample_set_does_not_move_the_clock() {
        let start = 1_700_000_000u64;
        let mut clk = ConsensusClock::new(start);
        assert_eq!(clk.advance_from_quorum(EpochId(1), &[], 1), None);
        assert_eq!(clk.current_mtp_unix, start);
        assert_eq!(clk.last_epoch, EpochId(0));
    }

    #[test]
    fn m9_clock_rejects_stale_epochs_and_handles_u128_weight_sums() {
        let start = 1_700_000_000u64;
        let mut clk = ConsensusClock::new(start);
        let half_max = u64::MAX / 2;
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: half_max,
                reported_unix: start + 10,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: half_max,
                reported_unix: start + 50,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: half_max,
                reported_unix: start + 90,
            },
        ];
        // Epoch 0 is <= initial last_epoch (0) -> rejected.
        assert_eq!(clk.advance_from_quorum(EpochId(0), &samples, 1), None);
        // Epoch 2 succeeds and selects the exact weighted median (start + 50) without u64 saturation.
        assert_eq!(
            clk.advance_from_quorum(EpochId(2), &samples, u64::MAX),
            Some(start + 50)
        );
        // Replay of Epoch 2 or regression to Epoch 1 is rejected without moving MTP.
        assert_eq!(clk.advance_from_quorum(EpochId(2), &samples, 1), None);
        assert_eq!(clk.advance_from_quorum(EpochId(1), &samples, 1), None);
        assert_eq!(clk.current_mtp_unix, start + 50);
        assert_eq!(clk.last_epoch, EpochId(2));
    }

    #[test]
    fn weighted_median_unix_and_bounded_clock_respect_dedup_u128_and_custom_bounds() {
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 100,
                reported_unix: 1_000,
            },
            // Duplicate validator 1 with massive weight must be ignored.
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: u64::MAX,
                reported_unix: 9_999,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 200,
                reported_unix: 1_060,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 100,
                reported_unix: 5_000,
            },
        ];
        assert_eq!(weighted_median_unix(&samples, 0), None);
        assert_eq!(weighted_median_unix(&samples, 401), None);
        assert_eq!(weighted_median_unix(&samples, 400), Some(1_060));

        let mut clk = ConsensusClock::new(1_000);
        // Custom [min=5, max=30] clamps 1_060 down to 1_030.
        assert_eq!(
            clk.advance_from_quorum_bounded(EpochId(1), &samples, 300, 5, 30),
            Some(1_030)
        );
        // Custom min_step=0 when median lags keeps current_mtp_unix (clamped to floor = +0).
        let lagging = [ValidatorTimeSample {
            validator: Address::from_bytes([2; 32]),
            weight: 300,
            reported_unix: 900,
        }];
        assert_eq!(
            clk.advance_from_quorum_bounded(EpochId(2), &lagging, 300, 0, 10),
            Some(1_030)
        );
        // Inverted max < min never panics (clamps to min_step).
        assert_eq!(
            clk.advance_from_quorum_bounded(EpochId(3), &samples, 300, 15, 5),
            Some(1_045)
        );
    }

    #[test]
    fn partition_safe_catchup_heals_100_epoch_gap_and_caps_spoofing() {
        let start = 1_800_000_000u64;
        // Scenario 1: honest 100-epoch partition (100 * 60s = 6_000s real elapsed time) recovers
        // cleanly in a single call (unlike single-epoch advance_from_quorum which caps at +180s).
        let mut honest_clk = ConsensusClock::new(start);
        let honest_samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 400,
                reported_unix: start + 6_000,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 400,
                reported_unix: start + 6_005,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 200,
                reported_unix: start + 9_999_999,
            },
        ];
        let recovered = honest_clk
            .advance_from_quorum_partition_safe(EpochId(100), &honest_samples, 667)
            .expect("quorum met");
        assert_eq!(recovered, start + 6_005);
        assert_eq!(honest_clk.last_epoch, EpochId(100));

        // Stale or duplicate epoch is still rejected.
        assert_eq!(
            honest_clk.advance_from_quorum_partition_safe(EpochId(100), &honest_samples, 667),
            None
        );
        assert_eq!(
            honest_clk.advance_from_quorum_partition_safe(EpochId(50), &honest_samples, 667),
            None
        );

        // Scenario 2: spoofed quorum reporting +1_000_000s across a 100-epoch gap is still capped
        // strictly at 100 * MAX_CLOCK_STEP_PER_EPOCH_SECS (100 * 180s = 18_000s).
        let mut spoof_clk = ConsensusClock::new(start);
        let spoof_samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 700,
                reported_unix: start + 1_000_000,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 300,
                reported_unix: start + 2_000_000,
            },
        ];
        let capped = spoof_clk
            .advance_from_quorum_partition_safe(EpochId(100), &spoof_samples, 667)
            .expect("quorum met");
        assert_eq!(capped, start + 100 * MAX_CLOCK_STEP_PER_EPOCH_SECS);
        assert_eq!(spoof_clk.last_epoch, EpochId(100));

        // Scenario 3: single-epoch step matches legacy advance_from_quorum (capped at +180s).
        let next_spoof = [ValidatorTimeSample {
            validator: Address::from_bytes([1; 32]),
            weight: 700,
            reported_unix: capped + 5_000,
        }];
        let single_step = spoof_clk
            .advance_from_quorum_partition_safe(EpochId(101), &next_spoof, 667)
            .expect("quorum met");
        assert_eq!(single_step, capped + MAX_CLOCK_STEP_PER_EPOCH_SECS);
    }

    #[test]
    fn ra2_crit_02_normal_epochs_stay_strictly_clamped_under_blackout_recovery_helper() {
        const SKEW: u64 = 120;
        let t0 = 1_800_000_000u64;
        let mut clk = ConsensusClock::new(t0);

        // 1. Normal +60s epoch behaves identically to `advance_from_quorum_bounded`.
        let normal_samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 300,
                reported_unix: 0, // Byzantine low outlier
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 400,
                reported_unix: t0 + 60,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 300,
                reported_unix: u64::MAX, // Byzantine high outlier
            },
        ];
        assert_eq!(
            clk.advance_from_quorum_with_blackout_recovery(
                EpochId(1),
                t0 + 60,
                &normal_samples,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            ),
            Some(t0 + 60)
        );
        assert_eq!(clk.current_mtp_unix, t0 + 60);
        assert_eq!(clk.last_epoch, EpochId(1));

        // 2. Spoofed samples (+24h) on a normal-dated seal (<= prev + 180s) MUST stay strictly
        //    clamped at `<= prev + 180s` (zero loosening of normal clock step caps!).
        let spoof_samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 500,
                reported_unix: t0 + 86_460,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 500,
                reported_unix: t0 + 90_000,
            },
        ];
        // Test right on the boundary (`certified_seal_time_unix == prev + 180`).
        let prev = clk.current_mtp_unix;
        let capped = clk
            .advance_from_quorum_with_blackout_recovery(
                EpochId(2),
                prev + MAX_CLOCK_STEP_PER_EPOCH_SECS,
                &spoof_samples,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            )
            .expect("quorum met");
        assert_eq!(capped, prev + MAX_CLOCK_STEP_PER_EPOCH_SECS);
        assert_eq!(clk.last_epoch, EpochId(2));

        // 3. Normal mode rejects insufficient sample quorum without mutating clock state.
        let sub_quorum = [ValidatorTimeSample {
            validator: Address::from_bytes([1; 32]),
            weight: 300,
            reported_unix: capped + 60,
        }];
        assert_eq!(
            clk.advance_from_quorum_with_blackout_recovery(
                EpochId(3),
                capped + 60,
                &sub_quorum,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            ),
            None
        );
        assert_eq!(clk.current_mtp_unix, capped);
        assert_eq!(clk.last_epoch, EpochId(2));

        // 4. Stale/duplicate epochs are rejected in normal mode without mutation.
        assert_eq!(
            clk.advance_from_quorum_with_blackout_recovery(
                EpochId(2),
                capped + 60,
                &spoof_samples,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            ),
            None
        );
        assert_eq!(clk.current_mtp_unix, capped);
    }

    #[test]
    fn ra2_crit_02_24h_blackout_recovery_resyncs_clock_and_restores_60s_cadence() {
        const SKEW: u64 = 120;
        const MEDIAN_CLOCK_TOLERANCE_SECS: u64 = 30;
        let t0 = 1_800_000_000u64;
        let blackout_secs = 86_400u64; // 24-hour blackout
        let t_recovery = t0 + blackout_secs;

        let recovery_samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 300,
                reported_unix: 0, // Byzantine low outlier
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 400,
                reported_unix: t_recovery + 60, // End-of-recovery-epoch precommit time
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 300,
                reported_unix: u64::MAX, // Byzantine high outlier
            },
        ];

        // Demonstrate the RA2-CRIT-02 trap in legacy `advance_from_quorum_bounded`: it clamps
        // `current_mtp_unix` to `t0 + 180`, leaving it 86_220s behind `t_recovery`!
        let mut legacy_clk = ConsensusClock::new(t0);
        let stalled_mtp = legacy_clk
            .advance_from_quorum_bounded(
                EpochId(1),
                &recovery_samples,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
            )
            .expect("quorum met");
        assert_eq!(stalled_mtp, t0 + MAX_CLOCK_STEP_PER_EPOCH_SECS);
        let legacy_expected_next = stalled_mtp.clamp(t_recovery + 1, t_recovery + 180);
        assert!(
            (t_recovery + 60).abs_diff(legacy_expected_next) > MEDIAN_CLOCK_TOLERANCE_SECS,
            "legacy bounded clock stalls epoch e+1 outside median_seal_clock tolerance"
        );

        // With `advance_from_quorum_with_blackout_recovery`, a certified 24h blackout recovery
        // seal resyncs `current_mtp_unix` directly into `[t_recovery - skew, t_recovery + skew]`!
        let mut clk = ConsensusClock::new(t0);
        let resynced = clk
            .advance_from_quorum_with_blackout_recovery(
                EpochId(1),
                t_recovery,
                &recovery_samples,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            )
            .expect("certified blackout recovery must resync");
        assert_eq!(resynced, t_recovery + 60);
        assert_eq!(clk.current_mtp_unix, t_recovery + 60);
        assert_eq!(clk.last_epoch, EpochId(1));

        // Epoch e+1 (60s later at `t_next = t_recovery + 60`) immediately passes
        // `median_seal_clock` tolerance (`|t_next - clamped(prev_mtp)| <= 30s`) and returns to
        // normal strictly-bounded operation (`<= prev + 180s`).
        let t_next = t_recovery + 60;
        let expected_next =
            resynced.clamp(t_recovery + 1, t_recovery + MAX_CLOCK_STEP_PER_EPOCH_SECS);
        assert!(
            t_next.abs_diff(expected_next) <= MEDIAN_CLOCK_TOLERANCE_SECS,
            "epoch e+1 at {t_next} must pass median_seal_clock tolerance against {expected_next}"
        );
        let next_samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 400,
                reported_unix: t_next + 60,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 400,
                reported_unix: t_next + 62,
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 200,
                reported_unix: u64::MAX,
            },
        ];
        let mtp_e2 = clk
            .advance_from_quorum_with_blackout_recovery(
                EpochId(2),
                t_next,
                &next_samples,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            )
            .expect("normal epoch e+1 must succeed");
        assert_eq!(mtp_e2, t_next + 62);
        assert_eq!(clk.last_epoch, EpochId(2));

        // Subsequent normal epoch e+2 with spoofed +10_000s samples is strictly clamped at +180s.
        let spoof_after = [ValidatorTimeSample {
            validator: Address::from_bytes([1; 32]),
            weight: 1_000,
            reported_unix: mtp_e2 + 10_000,
        }];
        let capped_e3 = clk
            .advance_from_quorum_with_blackout_recovery(
                EpochId(3),
                t_next + 60,
                &spoof_after,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            )
            .expect("quorum met");
        assert_eq!(capped_e3, mtp_e2 + MAX_CLOCK_STEP_PER_EPOCH_SECS);

        // Edge cases during certified blackout recovery:
        // (a) Extreme sample skew above/below `certified_seal_time_unix` clamps strictly to
        //     `[certified - skew, certified + skew]` (and always `>= prev + 1`).
        let mut high_skew_clk = ConsensusClock::new(t0);
        let all_high = [ValidatorTimeSample {
            validator: Address::from_bytes([1; 32]),
            weight: 1_000,
            reported_unix: u64::MAX,
        }];
        assert_eq!(
            high_skew_clk.advance_from_quorum_with_blackout_recovery(
                EpochId(1),
                t_recovery,
                &all_high,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            ),
            Some(t_recovery + SKEW)
        );

        let mut low_skew_clk = ConsensusClock::new(t0);
        let all_low = [ValidatorTimeSample {
            validator: Address::from_bytes([1; 32]),
            weight: 1_000,
            reported_unix: 0,
        }];
        assert_eq!(
            low_skew_clk.advance_from_quorum_with_blackout_recovery(
                EpochId(1),
                t_recovery,
                &all_low,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            ),
            Some(t_recovery - SKEW)
        );

        // Monotonicity floor (`>= prev + 1`) holds even if `max_future_skew_secs` exceeds the gap.
        let mut mono_clk = ConsensusClock::new(t0);
        assert_eq!(
            mono_clk.advance_from_quorum_with_blackout_recovery(
                EpochId(1),
                t0 + MAX_CLOCK_STEP_PER_EPOCH_SECS + 1,
                &all_low,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                1_000,
            ),
            Some(t0 + 1)
        );

        // (b) Empty/sub-quorum samples on a certified blackout seal fall back to
        //     `certified_seal_time_unix`.
        let mut fallback_clk = ConsensusClock::new(t0);
        assert_eq!(
            fallback_clk.advance_from_quorum_with_blackout_recovery(
                EpochId(1),
                t_recovery,
                &[],
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            ),
            Some(t_recovery)
        );
        assert_eq!(fallback_clk.current_mtp_unix, t_recovery);
        assert_eq!(fallback_clk.last_epoch, EpochId(1));

        // (c) Stale/duplicate epoch is rejected even with a blackout-sized timestamp.
        assert_eq!(
            fallback_clk.advance_from_quorum_with_blackout_recovery(
                EpochId(1),
                t_recovery + blackout_secs,
                &recovery_samples,
                667,
                1,
                MAX_CLOCK_STEP_PER_EPOCH_SECS,
                SKEW,
            ),
            None
        );
        assert_eq!(fallback_clk.current_mtp_unix, t_recovery);
    }
}
