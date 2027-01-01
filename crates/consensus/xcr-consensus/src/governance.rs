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

//! **Zero-Foundation Supermajority Compute Ratification (`UpgradeGovernanceEngine`)**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Unilateral edits to thresholds, voting windows, grace delays, or
//!   zombie-lag decay fork mainnet; changes are safe ONLY via built-in governed activation.
//!
//! Enables Credits (`XCR`) to evolve over decades (e.g., adding next-generation post-quantum
//! signature schemes or tuning protocol bounds) with **zero admin keys, zero foundation multisig,
//! and zero coin-whale plutocracy**:
//! - Proposals require **sustained `>= 85.00%` (`8,500 bps`)** of verified PoNC Share-DAG compute
//!   weight over a full `voting_window_epochs` (default `43,200` epochs = 30 days).
//! - Once locked in, a mandatory **`grace_delay_epochs` (default `43,200` epochs = 30 days)**
//!   elapses before activation so every node operator and user has ample time to audit or upgrade.

use alloc::collections::BTreeMap;
use alloc::string::String;

use xcr_primitives::{EpochId, Hash32, U256};

/// Supermajority PoNC Share-DAG compute threshold required for lock-in (`85.00% = 8,500 bps`).
pub const SUPERMAJORITY_COMPUTE_BPS: u64 = 8_500;

/// Default 30-day signaling window (`43,200` 1-minute epochs).
pub const DEFAULT_SIGNALING_WINDOW_EPOCHS: u64 = 43_200;

/// Default 30-day post-lock-in user review & node upgrade grace period (`43,200` epochs).
pub const DEFAULT_ACTIVATION_GRACE_EPOCHS: u64 = 43_200;

/// Default number of protocol versions a miner may lag behind `active_version` before its
/// non-upgraded weight decays in supermajority denominators (`docs/LONG_TERM_SUSTAINABILITY.md` #11).
pub const DEFAULT_ZOMBIE_VERSION_LAG: u16 = 3;

/// Computes a miner's effective governance weight so decades-old unattended `--auto-update=off`
/// "zombie compute" rigs continue earning 100% of PoNC `XCR` rewards without permanently vetoing
/// `85%` signalled upgrades forever.
#[inline]
pub fn effective_governance_weight(
    raw_weight: u64,
    miner_protocol_version: u16,
    active_protocol_version: u16,
    max_unpenalized_lag: u16,
) -> u64 {
    let lag = active_protocol_version.saturating_sub(miner_protocol_version);
    if lag <= max_unpenalized_lag {
        return raw_weight;
    }
    let shift = lag - max_unpenalized_lag;
    if shift >= 64 {
        return 0;
    }
    raw_weight >> u32::from(shift)
}

/// Lifecycle state of a protocol upgrade proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalState {
    Signaling {
        start_epoch: EpochId,
        end_epoch: EpochId,
    },
    LockedIn {
        activates_at_epoch: EpochId,
    },
    Activated {
        activated_at_epoch: EpochId,
    },
    Rejected {
        achieved_bps: u64,
    },
}

/// On-chain forkless upgrade proposal tracked by `UpgradeGovernanceEngine`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeProposal {
    pub id: Hash32,
    pub title: String,
    pub specification_hash: Hash32,
    pub grace_delay_epochs: u64,
    pub yes_compute_weight: u128,
    pub total_compute_weight: u128,
    pub state: ProposalState,
}

/// Overflow-safe exact `floor(yes * 10_000 / total)` in basis points (`0..=10_000`).
/// Never overflows or panics even when `yes` and `total` approach `u128::MAX`.
/// Overflow-free `floor(yes * 10_000 / total)` in basis points (`0..=10_000`).
///
/// ```
/// use xcr_consensus::compute_bps_u128;
///
/// assert_eq!(compute_bps_u128(85, 100), 8_500);
/// assert_eq!(compute_bps_u128(u128::MAX / 2, u128::MAX), 4_999);
/// assert_eq!(compute_bps_u128(10, 0), 0);
/// ```
#[must_use]
pub const fn compute_bps_u128(yes: u128, total: u128) -> u64 {
    if total == 0 || yes == 0 {
        return 0;
    }
    if yes >= total {
        return 10_000;
    }
    if let Some(num) = yes.checked_mul(10_000) {
        return (num / total) as u64;
    }
    // Exact 144-bit wide comparison: find largest `b` in `0..=10_000` with `b * total <= yes * 10_000`.
    let y = U256::mul_u128_u16(yes, 10_000);
    let mut lo: u16 = 0;
    let mut hi: u16 = 10_000;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let t = U256::mul_u128_u16(total, mid);
        if t.hi < y.hi || (t.hi == y.hi && t.lo <= y.lo) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo as u64
}

impl UpgradeProposal {
    /// Returns the cumulative PoNC Share-DAG approval ratio in basis points (`0..=10_000`),
    /// computed without intermediate `u128` overflow.
    pub fn approval_bps(&self) -> u64 {
        compute_bps_u128(self.yes_compute_weight, self.total_compute_weight)
    }
}

/// Zero-foundation compute-signaling ratification tracker.
#[derive(Clone, Debug, Default)]
pub struct UpgradeGovernanceEngine {
    proposals: BTreeMap<Hash32, UpgradeProposal>,
    last_finalized_epoch: Option<EpochId>,
}

impl UpgradeGovernanceEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_proposal(
        &mut self,
        id: Hash32,
        title: String,
        specification_hash: Hash32,
        start_epoch: EpochId,
        signaling_window_epochs: u64,
        grace_delay_epochs: u64,
    ) -> bool {
        if self.proposals.contains_key(&id) || signaling_window_epochs == 0 {
            return false;
        }
        let end_epoch = EpochId(start_epoch.0.saturating_add(signaling_window_epochs));
        self.proposals.insert(
            id,
            UpgradeProposal {
                id,
                title,
                specification_hash,
                grace_delay_epochs,
                yes_compute_weight: 0,
                total_compute_weight: 0,
                state: ProposalState::Signaling {
                    start_epoch,
                    end_epoch,
                },
            },
        );
        true
    }

    /// Records verified PoNC Share-DAG signaling weights for `epoch` and transitions proposals
    /// deterministically across `Signaling -> LockedIn -> Activated` (or `Rejected`).
    pub fn on_epoch_finalized(
        &mut self,
        epoch: EpochId,
        total_epoch_weight: u64,
        signaling_yes_weights: &[(Hash32, u64)],
    ) {
        if self.last_finalized_epoch.is_some_and(|last| epoch <= last) {
            return;
        }
        self.last_finalized_epoch = Some(epoch);
        for prop in self.proposals.values_mut() {
            match prop.state {
                ProposalState::Signaling {
                    start_epoch,
                    end_epoch,
                } => {
                    if epoch >= start_epoch && epoch < end_epoch {
                        let yes = signaling_yes_weights
                            .iter()
                            .find(|(id, _)| *id == prop.id)
                            .map(|(_, w)| (*w).min(total_epoch_weight))
                            .unwrap_or(0);
                        prop.yes_compute_weight += yes as u128;
                        prop.total_compute_weight += total_epoch_weight as u128;
                    }
                    if epoch.0.saturating_add(1) >= end_epoch.0 && epoch >= start_epoch {
                        let bps = prop.approval_bps();
                        if prop.total_compute_weight > 0 && bps >= SUPERMAJORITY_COMPUTE_BPS {
                            prop.state = ProposalState::LockedIn {
                                activates_at_epoch: EpochId(
                                    end_epoch.0.saturating_add(prop.grace_delay_epochs),
                                ),
                            };
                        } else {
                            prop.state = ProposalState::Rejected { achieved_bps: bps };
                        }
                    }
                }
                ProposalState::LockedIn { activates_at_epoch } => {
                    if epoch >= activates_at_epoch {
                        prop.state = ProposalState::Activated {
                            activated_at_epoch: activates_at_epoch,
                        };
                    }
                }
                ProposalState::Activated { .. } | ProposalState::Rejected { .. } => {}
            }
        }
    }

    pub fn proposal(&self, id: &Hash32) -> Option<&UpgradeProposal> {
        self.proposals.get(id)
    }
}

// ---------------------------------------------------------------------------------------------- //
// G-01: Bounded RiskSteward Tunable Parameters                                                   //
// ---------------------------------------------------------------------------------------------- //

/// Maximum per-window relative parameter change permitted for [`TunableParams`] (`1,000 bps` = 10%).
pub const RISK_STEWARD_MAX_DELTA_BPS: u16 = 1_000;
/// Default cooldown between consecutive [`TunableParams`] transitions (`1,440` epochs = 1 day).
pub const RISK_STEWARD_COOLDOWN_EPOCHS: u64 = 1_440;

/// Minimum/maximum clamp bounds for [`TunableParams`] (`G-01`).
pub const TARGET_WEIGHT_PER_EPOCH_MIN: u64 = 1_000;
pub const TARGET_WEIGHT_PER_EPOCH_MAX: u64 = 100_000_000;
pub const FREE_TRANSFER_CAP_BPS_MIN: u16 = 0;
pub const FREE_TRANSFER_CAP_BPS_MAX: u16 = 2_000;
pub const STORAGE_DEPOSIT_PER_BYTE_MIN: u128 = 1_000;
pub const STORAGE_DEPOSIT_PER_BYTE_MAX: u128 = 100_000_000_000;
pub const ORACLE_DEVIATION_BPS_MIN: u16 = 10;
pub const ORACLE_DEVIATION_BPS_MAX: u16 = 1_000;
pub const VDF_ITERATIONS_MIN: u32 = 1_024;
pub const VDF_ITERATIONS_MAX: u32 = 1_048_576;

/// Bounded operational parameters tunable within strict `(min, max)` clamps and at most
/// [`RISK_STEWARD_MAX_DELTA_BPS`] (10%) step per governance window (`G-01`).
///
/// Constitutional parameters (emission, 0% premine, quorum fraction, absence of freeze/clawback)
/// are intentionally excluded and can never be modified here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunableParams {
    pub target_weight_per_epoch: u64,
    pub free_transfer_cap_bps: u16,
    pub storage_deposit_per_byte: u128,
    pub oracle_deviation_bps: u16,
    pub vdf_iterations: u32,
}

/// Returns `true` iff `|new - old| <= max(1, floor(old * max_delta_bps / 10_000))` when
/// `max_delta_bps > 0`, ensuring small bounded parameters such as `free_transfer_cap_bps` in
/// `0..=9` can still step by `±1` instead of freezing permanently (`MED-03`).
fn within_delta_bps(old: u128, new: u128, max_delta_bps: u16) -> bool {
    if old == new {
        return true;
    }
    if max_delta_bps == 0 {
        return false;
    }
    let diff = old.abs_diff(new);
    let max_step = (old / 10_000)
        .saturating_mul(u128::from(max_delta_bps))
        .saturating_add(((old % 10_000).saturating_mul(u128::from(max_delta_bps))) / 10_000)
        .max(1);
    diff <= max_step
}

impl TunableParams {
    /// Checks that every parameter lies within its constitutional `(min, max)` clamp.
    pub const fn validate_bounds(&self) -> Result<(), &'static str> {
        if self.target_weight_per_epoch < TARGET_WEIGHT_PER_EPOCH_MIN
            || self.target_weight_per_epoch > TARGET_WEIGHT_PER_EPOCH_MAX
        {
            return Err("target_weight_per_epoch out of bounds");
        }
        if self.free_transfer_cap_bps > FREE_TRANSFER_CAP_BPS_MAX {
            return Err("free_transfer_cap_bps out of bounds");
        }
        if self.storage_deposit_per_byte < STORAGE_DEPOSIT_PER_BYTE_MIN
            || self.storage_deposit_per_byte > STORAGE_DEPOSIT_PER_BYTE_MAX
        {
            return Err("storage_deposit_per_byte out of bounds");
        }
        if self.oracle_deviation_bps < ORACLE_DEVIATION_BPS_MIN
            || self.oracle_deviation_bps > ORACLE_DEVIATION_BPS_MAX
        {
            return Err("oracle_deviation_bps out of bounds");
        }
        if self.vdf_iterations < VDF_ITERATIONS_MIN || self.vdf_iterations > VDF_ITERATIONS_MAX {
            return Err("vdf_iterations out of bounds");
        }
        Ok(())
    }

    /// Validates a transition from `old` to `new` under `(min, max)` clamps and the
    /// [`RISK_STEWARD_MAX_DELTA_BPS`] (10%) per-window rate limit.
    pub fn validate_transition(old: &Self, new: &Self) -> Result<(), &'static str> {
        old.validate_bounds()?;
        new.validate_bounds()?;
        if !within_delta_bps(
            u128::from(old.target_weight_per_epoch),
            u128::from(new.target_weight_per_epoch),
            RISK_STEWARD_MAX_DELTA_BPS,
        ) {
            return Err("target_weight_per_epoch step exceeds 10% limit");
        }
        if !within_delta_bps(
            u128::from(old.free_transfer_cap_bps),
            u128::from(new.free_transfer_cap_bps),
            RISK_STEWARD_MAX_DELTA_BPS,
        ) {
            return Err("free_transfer_cap_bps step exceeds 10% limit");
        }
        if !within_delta_bps(
            old.storage_deposit_per_byte,
            new.storage_deposit_per_byte,
            RISK_STEWARD_MAX_DELTA_BPS,
        ) {
            return Err("storage_deposit_per_byte step exceeds 10% limit");
        }
        if !within_delta_bps(
            u128::from(old.oracle_deviation_bps),
            u128::from(new.oracle_deviation_bps),
            RISK_STEWARD_MAX_DELTA_BPS,
        ) {
            return Err("oracle_deviation_bps step exceeds 10% limit");
        }
        if !within_delta_bps(
            u128::from(old.vdf_iterations),
            u128::from(new.vdf_iterations),
            RISK_STEWARD_MAX_DELTA_BPS,
        ) {
            return Err("vdf_iterations step exceeds 10% limit");
        }
        Ok(())
    }

    /// Validates a [`TunableParams`] transition AND enforces that at least `cooldown_epochs` have
    /// elapsed since `last_change_epoch` (`MED-03`).
    pub fn validate_transition_with_cooldown(
        old: &Self,
        new: &Self,
        last_change_epoch: Option<EpochId>,
        current_epoch: EpochId,
        cooldown_epochs: u64,
    ) -> Result<(), &'static str> {
        if let Some(last) = last_change_epoch
            && current_epoch.0 < last.0.saturating_add(cooldown_epochs)
        {
            return Err("tunable parameter transition cooldown has not elapsed");
        }
        Self::validate_transition(old, new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supermajority_85_percent_ratifies_after_grace_delay_and_rejects_70_percent() {
        let mut gov = UpgradeGovernanceEngine::new();
        let pq_upgrade = Hash32::from_bytes([0x01; 32]);
        let contentious = Hash32::from_bytes([0x02; 32]);

        assert!(gov.register_proposal(
            pq_upgrade,
            "XIP-01: Add Falcon-1024 Guardian Scheme".to_owned(),
            Hash32::from_bytes([0xaa; 32]),
            EpochId(10),
            4,
            5,
        ));
        assert!(gov.register_proposal(
            contentious,
            "XIP-02: Contentious Fee Change".to_owned(),
            Hash32::from_bytes([0xbb; 32]),
            EpochId(10),
            4,
            5,
        ));

        // Across epochs 10..14 (`4` epochs): XIP-01 gets 90% compute support; XIP-02 gets 70% (<85%):
        for ep in 10..=14 {
            gov.on_epoch_finalized(EpochId(ep), 1_000, &[(pq_upgrade, 900), (contentious, 700)]);
        }

        assert_eq!(
            gov.proposal(&pq_upgrade).unwrap().state,
            ProposalState::LockedIn {
                activates_at_epoch: EpochId(19)
            }
        );
        assert_eq!(
            gov.proposal(&contentious).unwrap().state,
            ProposalState::Rejected {
                achieved_bps: 7_000
            }
        );

        // Still in mandatory user review grace period at Epoch 18:
        gov.on_epoch_finalized(EpochId(18), 1_000, &[]);
        assert!(matches!(
            gov.proposal(&pq_upgrade).unwrap().state,
            ProposalState::LockedIn { .. }
        ));

        // Activates cleanly at Epoch 19!
        gov.on_epoch_finalized(EpochId(19), 1_000, &[]);
        assert_eq!(
            gov.proposal(&pq_upgrade).unwrap().state,
            ProposalState::Activated {
                activated_at_epoch: EpochId(19)
            }
        );
    }

    #[test]
    fn zombie_compute_lag_decays_stale_governance_denominator_without_touching_recent_miners() {
        // Active version = 8, lag allowance = 3 -> versions 5..=8 retain 100% governance weight:
        assert_eq!(effective_governance_weight(1_000, 8, 8, 3), 1_000);
        assert_eq!(effective_governance_weight(1_000, 5, 8, 3), 1_000);
        // Version 1 ("zombie solar rig" 7 versions behind) decays by `2^(7 - 3) = 16x` -> 62:
        assert_eq!(effective_governance_weight(1_000, 1, 8, 3), 62);
    }

    #[test]
    fn approval_bps_never_overflows_near_u128_max() {
        let mk = |yes: u128, total: u128| UpgradeProposal {
            id: Hash32::ZERO,
            title: String::new(),
            specification_hash: Hash32::ZERO,
            grace_delay_epochs: 0,
            yes_compute_weight: yes,
            total_compute_weight: total,
            state: ProposalState::Signaling {
                start_epoch: EpochId(0),
                end_epoch: EpochId(1),
            },
        };
        assert_eq!(mk(0, 0).approval_bps(), 0);
        assert_eq!(mk(u128::MAX, u128::MAX).approval_bps(), 10_000);
        assert_eq!(mk(u128::MAX / 2, u128::MAX).approval_bps(), 4_999);
        assert_eq!(mk(u128::MAX / 2, u128::MAX - 1).approval_bps(), 5_000);
        // 85% of a huge u128 total (exceeding u128::MAX / 10_000 by >1000x):
        let big_total = u128::MAX - (u128::MAX % 10_000);
        let yes_85 = (big_total / 10_000) * 8_500;
        assert_eq!(mk(yes_85, big_total).approval_bps(), 8_500);
        assert_eq!(mk(yes_85 - 1, big_total).approval_bps(), 8_499);
        assert_eq!(mk(yes_85 + 1, big_total).approval_bps(), 8_500);
    }

    #[test]
    fn med03_tunable_params_free_transfer_cap_unfreezes_in_zero_to_nine_and_enforces_cooldown() {
        let base = TunableParams {
            target_weight_per_epoch: 100_000,
            free_transfer_cap_bps: 0,
            storage_deposit_per_byte: 10_000,
            oracle_deviation_bps: 100,
            vdf_iterations: 65_536,
        };
        // Stepping from 0 -> 1 succeeds (min step = 1), while 0 -> 2 is rejected!
        let step1 = TunableParams {
            free_transfer_cap_bps: 1,
            ..base
        };
        let step2 = TunableParams {
            free_transfer_cap_bps: 2,
            ..base
        };
        assert_eq!(TunableParams::validate_transition(&base, &step1), Ok(()));
        assert!(TunableParams::validate_transition(&base, &step2).is_err());

        // Stepping across 0..=9 by ±1 always succeeds; stepping by ±2 fails.
        for v in 0..=9u16 {
            let cur = TunableParams {
                free_transfer_cap_bps: v,
                ..base
            };
            let up1 = TunableParams {
                free_transfer_cap_bps: v + 1,
                ..base
            };
            let up2 = TunableParams {
                free_transfer_cap_bps: v + 2,
                ..base
            };
            assert_eq!(TunableParams::validate_transition(&cur, &up1), Ok(()));
            assert!(TunableParams::validate_transition(&cur, &up2).is_err());
        }

        // At 100, 10% = 10 -> 110 passes, 111 fails.
        let p100 = TunableParams {
            free_transfer_cap_bps: 100,
            ..base
        };
        assert_eq!(
            TunableParams::validate_transition(
                &p100,
                &TunableParams {
                    free_transfer_cap_bps: 110,
                    ..p100
                }
            ),
            Ok(())
        );
        assert!(
            TunableParams::validate_transition(
                &p100,
                &TunableParams {
                    free_transfer_cap_bps: 111,
                    ..p100
                }
            )
            .is_err()
        );

        // Cooldown enforcement.
        assert!(
            TunableParams::validate_transition_with_cooldown(
                &base,
                &step1,
                Some(EpochId(100)),
                EpochId(100 + RISK_STEWARD_COOLDOWN_EPOCHS - 1),
                RISK_STEWARD_COOLDOWN_EPOCHS,
            )
            .is_err()
        );
        assert_eq!(
            TunableParams::validate_transition_with_cooldown(
                &base,
                &step1,
                Some(EpochId(100)),
                EpochId(100 + RISK_STEWARD_COOLDOWN_EPOCHS),
                RISK_STEWARD_COOLDOWN_EPOCHS,
            ),
            Ok(())
        );
    }

    #[test]
    fn s2_12_zombie_lag_decay_scales_cleanly_past_v255_to_v1000_and_full_u64_zeroing() {
        // Past v255 (v255 -> v256 -> v1000): lag <= 3 keeps 100%, lag 4 halves, lag 5 quarters.
        assert_eq!(
            effective_governance_weight(1_000, 255, 256, DEFAULT_ZOMBIE_VERSION_LAG),
            1_000
        );
        assert_eq!(
            effective_governance_weight(1_000, 252, 256, DEFAULT_ZOMBIE_VERSION_LAG),
            500
        );
        assert_eq!(
            effective_governance_weight(1_000, 997, 1_000, DEFAULT_ZOMBIE_VERSION_LAG),
            1_000
        );
        assert_eq!(
            effective_governance_weight(1_000, 996, 1_000, DEFAULT_ZOMBIE_VERSION_LAG),
            500
        );
        assert_eq!(
            effective_governance_weight(1_000, 995, 1_000, DEFAULT_ZOMBIE_VERSION_LAG),
            250
        );
        // Even u64::MAX decays strictly to 0 once lag - max_lag >= 64 (no lingering 1-bit residue).
        assert_eq!(
            effective_governance_weight(u64::MAX, 1, 1_000, DEFAULT_ZOMBIE_VERSION_LAG),
            0
        );
    }
}
