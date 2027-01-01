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

//! How a fee is divided, the endurance pool it feeds, and the controller that sets the base fee.

use super::*;

#[inline]
const fn mul_div_small(value: u128, num: u64, denom: u64) -> u128 {
    if denom == 0 || value == 0 || num == 0 {
        return 0;
    }
    let n = num as u128;
    let d = denom as u128;
    (value / d)
        .saturating_mul(n)
        .saturating_add(((value % d).saturating_mul(n)) / d)
}

/// Exact `floor(a * b / c)` for `c > 0` without intermediate `u128` overflow (saturates to
/// `u128::MAX` if the true quotient exceeds `u128::MAX`).
#[inline]
const fn mul_div_floor(a: u128, b: u128, c: u128) -> u128 {
    U256::mul_div_floor_saturating(a, b, c)
}

#[inline]
const fn clamp_lane_capacity(cap: usize) -> usize {
    if cap == 0 { 1 } else { cap }
}

/// Closed-loop `70% Worker / 15% Endurance Pool / 15% Burn` anti-gaming fee decomposition.
///
/// Any validator attempting to self-spam loses `30%` (`15%` Endurance lock + `15%` permanent burn)
/// immediately in the current epoch, while busy commercial eras pre-fund future years of node
/// security via `endurance_deposit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeSplit {
    pub total: Amount,
    pub worker_reward: Amount,
    pub endurance_deposit: Amount,
    pub burned: Amount,
}

impl FeeSplit {
    /// Splits `fee` into `70%` immediate worker payout, `15%` `SecurityEndurancePool` deposit,
    /// and `15%` permanent supply burn.
    ///
    /// Bit conservation (`worker_reward + endurance_deposit + burned == total`) holds
    /// unconditionally. The worker and endurance parts are rounded down, so the rounding remainder
    /// (under 2 bits) goes to the burn — except that whenever `fee > 0` and the floored worker
    /// share would be `0` (i.e. `fee == 1 bit`), the split awards `worker = 1`, `endurance = 0`,
    /// `burned = fee - 1` so workers never receive zero reward on a paid transaction.
    ///
    /// ```
    /// use xcr_primitives::{Amount, FeeSplit, MIN_BASE_FEE_BITS};
    ///
    /// let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    /// let split = FeeSplit::compute(fee);
    /// assert_eq!(
    ///     split.worker_reward.bits() + split.endurance_deposit.bits() + split.burned.bits(),
    ///     fee.bits()
    /// );
    /// assert_eq!(split.worker_reward.bits(), 7_000_000);
    /// assert_eq!(split.endurance_deposit.bits(), 1_500_000);
    /// assert_eq!(split.burned.bits(), 1_500_000);
    /// ```
    #[must_use]
    pub const fn compute(fee: Amount) -> Self {
        let bits = fee.bits();
        if bits == 0 {
            return Self {
                total: Amount::ZERO,
                worker_reward: Amount::ZERO,
                endurance_deposit: Amount::ZERO,
                burned: Amount::ZERO,
            };
        }
        let mut worker_bits = mul_div_small(bits, FEE_WORKER_SHARE_BPS, 10_000);
        let mut endurance_bits = mul_div_small(bits, FEE_ENDURANCE_SHARE_BPS, 10_000);
        if worker_bits == 0 {
            worker_bits = 1;
            endurance_bits = 0;
        }
        let burned_bits = bits
            .saturating_sub(worker_bits)
            .saturating_sub(endurance_bits);
        Self {
            total: fee,
            worker_reward: Amount::from_bits(worker_bits),
            endurance_deposit: Amount::from_bits(endurance_bits),
            burned: Amount::from_bits(burned_bits),
        }
    }

    /// The part of the fee that is not burned: the worker and endurance shares. A ledger record
    /// that charges a fee burns [`Self::burned`] at once; this part waits for the epoch's seal,
    /// which divides it with [`Self::settle_unburned`] and burns nothing more.
    ///
    /// Uses saturating addition so arbitrary manually constructed `FeeSplit` values cannot panic.
    #[must_use]
    pub const fn unburned(&self) -> Amount {
        self.worker_reward.saturating_add(self.endurance_deposit)
    }

    /// Divides `unburned`, the sum of the unburned parts of the fees an epoch settles, between
    /// its workers and the `SecurityEndurancePool` in the ratio `70 : 15`, rounding the workers'
    /// share down. Nothing is burned (each fee's burn was taken when it was charged), and
    /// `worker_reward + endurance_deposit == unburned` to the bit, so a seal pays out exactly
    /// what the fees it settles left unburned.
    #[must_use]
    pub const fn settle_unburned(unburned: Amount) -> Self {
        let bits = unburned.bits();
        if bits == 1 {
            return Self {
                total: unburned,
                worker_reward: Amount::from_bits(1),
                endurance_deposit: Amount::ZERO,
                burned: Amount::ZERO,
            };
        }
        let worker_bits = mul_div_small(
            bits,
            FEE_WORKER_SHARE_BPS,
            FEE_WORKER_SHARE_BPS + FEE_ENDURANCE_SHARE_BPS,
        );
        Self {
            total: unburned,
            worker_reward: Amount::from_bits(worker_bits),
            endurance_deposit: Amount::from_bits(bits.saturating_sub(worker_bits)),
            burned: Amount::ZERO,
        }
    }

    /// How a fee is charged on a network whose seals take the burn
    /// (`ProtocolRules::legacy_supply_floor_bps` non-zero): nothing burns when the fee is charged, and
    /// the whole fee waits for the seal ([`Self::unburned`] is all of it), which splits the fees
    /// it settles with [`Self::compute_with_legacy_supply_floor`]. The worker part shown is the `70%`
    /// the seal pays; the rest is the endurance and burn shares, which the seal divides.
    #[must_use]
    pub const fn charged_for_seal(fee: Amount) -> Self {
        let worker_bits = Self::compute(fee).worker_reward.bits();
        Self {
            total: fee,
            worker_reward: Amount::from_bits(worker_bits),
            endurance_deposit: Amount::from_bits(fee.bits().saturating_sub(worker_bits)),
            burned: Amount::ZERO,
        }
    }

    /// Supply-preserving fee split (`docs/LONG_TERM_SUSTAINABILITY.md` #16): keeps the `30%`
    /// anti-self-spam validator haircut intact (`worker_reward == 70%`), while routing the `15%`
    /// burn portion into `SecurityEndurancePool` whenever `circulating_supply < supply_floor` so
    /// high global velocity + natural century key loss can never contract supply toward zero.
    #[must_use]
    pub const fn compute_with_legacy_supply_floor(
        fee: Amount,
        circulating_supply: Amount,
        supply_floor: Amount,
    ) -> Self {
        let base = Self::compute(fee);
        if circulating_supply.bits() < supply_floor.bits() {
            Self {
                total: fee,
                worker_reward: base.worker_reward,
                endurance_deposit: Amount::from_bits(
                    base.endurance_deposit
                        .bits()
                        .saturating_add(base.burned.bits()),
                ),
                burned: Amount::ZERO,
            }
        } else {
            base
        }
    }

    /// Splits `fee` under the network-set 1-year fee supply line (`docs/SUPPLY_MANAGEMENT.md` §2)
    /// with bounded archival live-supply replenishment (`docs/SELF_REGULATION.md` §3.1 `SR-01` &
    /// `SR-07`), returning `(split, archived_relief_used_bits)`:
    /// - Workers always keep `70%` (`worker_reward`), preserving the `30%` anti-self-spam haircut.
    /// - `O = min(B, emission)` offsets new issuance. When `unreplenished_archived_bits == 0`
    ///   (including every fee-spam scenario), `O` burns unconditionally. When `live_supply_bits <
    ///   trailing_fee_ems_bits` and `unreplenished_archived_bits > 0`, `O` is relieved up to
    ///   `min(O, unreplenished_archived_bits, floor(O * (L - S_live) / L))`, routing that relief to
    ///   `SecurityEndurancePool` so existing tail issuance replaces dead/archived coins.
    /// - Above the line (`live_supply_bits > trailing_fee_ems_bits`), the remainder `B - O` burns in
    ///   proportion to `(S_live - L) / S_live`; whatever does not burn goes to the pool.
    #[must_use]
    pub const fn compute_with_supply_line(
        fee: Amount,
        emission: Amount,
        live_supply_bits: u128,
        trailing_fee_ems_bits: u128,
        unreplenished_archived_bits: u128,
    ) -> (Self, u128) {
        let base = Self::compute(fee);
        let nominal_burn = base.burned.bits();
        let offset = if nominal_burn < emission.bits() {
            nominal_burn
        } else {
            emission.bits()
        };
        let (burned_bits, relief_used) = if trailing_fee_ems_bits > 0
            && live_supply_bits < trailing_fee_ems_bits
            && unreplenished_archived_bits > 0
        {
            let max_relief = mul_div_floor(
                offset,
                trailing_fee_ems_bits.saturating_sub(live_supply_bits),
                trailing_fee_ems_bits,
            );
            let relief = if max_relief < unreplenished_archived_bits {
                max_relief
            } else {
                unreplenished_archived_bits
            };
            let relief = if relief < offset { relief } else { offset };
            (offset.saturating_sub(relief), relief)
        } else if live_supply_bits == 0 || live_supply_bits <= trailing_fee_ems_bits {
            (offset, 0)
        } else {
            let rem = nominal_burn.saturating_sub(offset);
            let extra = mul_div_floor(
                rem,
                live_supply_bits.saturating_sub(trailing_fee_ems_bits),
                live_supply_bits,
            );
            let extra = if extra > rem { rem } else { extra };
            (offset.saturating_add(extra), 0)
        };
        let pooled_from_burn = nominal_burn.saturating_sub(burned_bits);
        (
            Self {
                total: fee,
                worker_reward: base.worker_reward,
                endurance_deposit: Amount::from_bits(
                    base.endurance_deposit
                        .bits()
                        .saturating_add(pooled_from_burn),
                ),
                burned: Amount::from_bits(burned_bits),
            },
            relief_used,
        )
    }
}

/// Epochs in one fee year (`525,600` 1-minute epochs), matching issuance halving and endurance drip.
pub const FEE_EMS_TIME_CONSTANT_EPOCHS: u128 = ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS as u128;

/// Updates the ledger's 1-year exponential moving sum of settled fees (`A' = A - floor(A/Y) + U`,
/// `docs/SUPPLY_MANAGEMENT.md` §2).
#[inline]
#[must_use]
pub const fn next_trailing_fee_ems_bits(trailing_fee_ems_bits: u128, settled_fees: Amount) -> u128 {
    trailing_fee_ems_bits
        .saturating_sub(trailing_fee_ems_bits / FEE_EMS_TIME_CONSTANT_EPOCHS)
        .saturating_add(settled_fees.bits())
}

/// On-chain **Security Endurance Pool** recycling `15%` of transaction fees across future epochs
/// along a smooth ~1-year exponential decay curve so security never starves during quiet eras.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityEndurancePool {
    pub balance: Amount,
}

impl SecurityEndurancePool {
    pub const fn new() -> Self {
        Self {
            balance: Amount::ZERO,
        }
    }

    /// Deposits `incoming` into the pool using checked addition so overflow can never silently drop bits.
    pub fn deposit(&mut self, incoming: Amount) -> Result<(), AccountError> {
        self.balance = self
            .balance
            .checked_add(incoming)
            .ok_or(AccountError::AmountOverflow)?;
        Ok(())
    }

    /// Releases `1 / 525,600` (at least `1 bit` when non-empty) of the Endurance Pool to workers.
    pub fn release_for_epoch(&mut self) -> Amount {
        if self.balance.is_zero() {
            return Amount::ZERO;
        }
        let divisor = ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS as u128;
        let drip_bits = (self.balance.bits() / divisor).max(1);
        let drip = Amount::from_bits(drip_bits);
        self.balance = self.balance.checked_sub(drip).unwrap_or(Amount::ZERO);
        drip
    }

    /// Hysteresis-guarded `3Y` drought rationing (`docs/SELF_REGULATION.md` §3.1 `SR-08`):
    /// keeps the `1 / 525,600` drip whenever `incoming_deposit * 2 >= normal_drip`, and stretches
    /// outflow to `1 / (3 * 525,600)` only during severe fee droughts (`incoming_deposit * 2 <
    /// normal_drip`) so boom reserves cushion multi-year recessions without steady-state bloat.
    pub fn release_for_epoch_with_inflow(&mut self, incoming_deposit: Amount) -> Amount {
        if self.balance.is_zero() {
            return Amount::ZERO;
        }
        let bal = self.balance.bits();
        let base_divisor = ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS as u128;
        let normal_drip = bal / base_divisor;
        let divisor = if incoming_deposit.bits().saturating_mul(2) < normal_drip {
            base_divisor.saturating_mul(3)
        } else {
            base_divisor
        };
        let drip_bits = (bal / divisor).max(1).min(bal);
        let drip = Amount::from_bits(drip_bits);
        self.balance = self.balance.checked_sub(drip).unwrap_or(Amount::ZERO);
        drip
    }
}

/// Hard upper ceiling on dynamic lane base fees (`100 XCR = 10^14 bits`).
///
/// Prevents sustained 100% lane utilization at 1M/1B-node scale from exploding exponential
/// `9/8` base-fee steps to `u128::MAX` within hours while preserving strong congestion pricing.
pub const MAX_DYNAMIC_BASE_FEE_BITS: u128 = 100 * BITS_PER_CREDIT;

/// Dynamic base-fee controller targeting ~50% capacity utilization while pinning micro-fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicFeeController {
    base_fee_bits: u128,
    min_fee_bits: u128,
    target_utilization_bps: u32,
}

impl DynamicFeeController {
    /// Default starting base fee (`10 * MIN_BASE_FEE_BITS = 100,000,000 bits = 0.000100 XCR`).
    pub const DEFAULT_INITIAL_BASE_FEE_BITS: u128 = 10 * MIN_BASE_FEE_BITS;

    pub const fn new_default() -> Self {
        Self {
            base_fee_bits: Self::DEFAULT_INITIAL_BASE_FEE_BITS,
            min_fee_bits: MIN_BASE_FEE_BITS,
            target_utilization_bps: 5_000,
        }
    }

    #[inline]
    pub const fn new_elastic_1bit_floor() -> Self {
        Self {
            base_fee_bits: Self::DEFAULT_INITIAL_BASE_FEE_BITS,
            min_fee_bits: ELASTIC_FEE_FLOOR_BITS,
            target_utilization_bps: 5_000,
        }
    }

    #[inline]
    pub const fn new_with_bounds(initial_bits: u128, min_bits: u128) -> Self {
        let min_fee_bits = if min_bits == 0 { 1 } else { min_bits };
        let base_fee_bits = if initial_bits < min_fee_bits {
            min_fee_bits
        } else {
            initial_bits
        };
        Self {
            base_fee_bits,
            min_fee_bits,
            target_utilization_bps: 5_000,
        }
    }

    #[inline]
    pub const fn base_fee(&self) -> Amount {
        Amount::from_bits(self.base_fee_bits)
    }

    /// Steps `base_fee_bits` by ±1/8 per settlement window when utilization is off-target.
    ///
    /// Locked freeze formula (escapes the quiet floor under congestion):
    /// - up: `next = max(min_fee + 1, ⌈fee·9/8⌉)` (so fee=1 becomes 2, never sticks at 1);
    /// - down: `next = max(min_fee, ⌊fee·7/8⌋)`.
    pub fn on_window_utilization(&mut self, utilization_bps: u32) {
        let capped = utilization_bps.min(10_000);
        if capped > self.target_utilization_bps {
            self.base_fee_bits = Self::step_up_escape(self.base_fee_bits, self.min_fee_bits);
        } else if capped < self.target_utilization_bps {
            self.base_fee_bits = Self::step_down(self.base_fee_bits, self.min_fee_bits);
        }
    }

    /// Congestion up-step that cannot stick at the quiet floor and is hard-clamped at
    /// [`MAX_DYNAMIC_BASE_FEE_BITS`] (or `min_fee_bits` if configured higher):
    /// `min(cap, max(min_fee + 1, ⌈fee·9/8⌉))`.
    ///
    /// ```
    /// use xcr_primitives::{DynamicFeeController, MAX_DYNAMIC_BASE_FEE_BITS};
    ///
    /// assert_eq!(DynamicFeeController::step_up_escape(1, 1), 2);
    /// assert_eq!(DynamicFeeController::step_up_escape(MAX_DYNAMIC_BASE_FEE_BITS, 1), MAX_DYNAMIC_BASE_FEE_BITS);
    /// ```
    #[inline]
    #[must_use]
    pub const fn step_up_escape(fee_bits: u128, min_fee_bits: u128) -> u128 {
        let cap = if min_fee_bits > MAX_DYNAMIC_BASE_FEE_BITS {
            min_fee_bits
        } else {
            MAX_DYNAMIC_BASE_FEE_BITS
        };
        let floor_escape = min_fee_bits.saturating_add(1);
        // ⌈fee·9/8⌉ = fee + ⌈fee/8⌉; saturating_add avoids overflow near u128::MAX.
        let ceil_nine_eighths = fee_bits.saturating_add(fee_bits.div_ceil(8));
        let stepped = if ceil_nine_eighths > floor_escape {
            ceil_nine_eighths
        } else {
            floor_escape
        };
        if stepped > cap { cap } else { stepped }
    }

    /// Quiet down-step: `max(min_fee, ⌊fee·7/8⌋)`.
    #[inline]
    pub const fn step_down(fee_bits: u128, min_fee_bits: u128) -> u128 {
        // ⌊fee·7/8⌋ = fee - ⌈fee/8⌉; avoids overflow near u128::MAX.
        let floor_seven_eighths = fee_bits.saturating_sub(fee_bits.div_ceil(8));
        if floor_seven_eighths > min_fee_bits {
            floor_seven_eighths
        } else {
            min_fee_bits
        }
    }
}

/// Three orthogonal congestion fee rooms (`docs/SELF_REGULATION.md` §2.4 & §3.1 `SR-06`):
/// 1. `fast_pay`: 1-RTT committee-certified Account payments (`target = 4,336/epoch`, `cap = 8,672`);
/// 2. `contract_seal`: ordered epoch-sealed contract operations (`target = 128/epoch`, `cap = 256`);
/// 3. `shielded_pool`: STARK shielded-pool spends (`target = 1,536/epoch`, `cap = 3,072`).
///
/// Spamming one room raises only that room's base fee while leaving the other two at micro-fees,
/// and quiet eras step down smoothly to [`crate::ELASTIC_FEE_FLOOR_BITS`]
/// (`1_000_000` bits = `10^-6 XCR`) when `elastic` is enabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneFeeMarket {
    pub fast_pay: DynamicFeeController,
    pub contract_seal: DynamicFeeController,
    pub shielded_pool: DynamicFeeController,
    /// Per-epoch fast-path capacity used for utilization (from `ProtocolRules` at construction).
    pub fast_path_lane_capacity: usize,
    /// Per-seal contract-op capacity used for utilization.
    pub seal_lane_capacity: usize,
    /// Per-seal shielded-spend capacity used for utilization.
    pub shielded_lane_capacity: usize,
}

impl LaneFeeMarket {
    /// Genesis / library default fast-path capacity (matches `ProtocolRules` genesis).
    pub const FAST_PATH_LANE_CAPACITY: usize = 8_672;
    /// Genesis / library default seal-lane capacity (matches `ProtocolRules` genesis).
    pub const SEAL_LANE_CAPACITY: usize = 256;
    /// Genesis / library default shielded-lane capacity (matches `ProtocolRules` genesis).
    pub const SHIELDED_LANE_CAPACITY: usize = 3_072;

    pub const fn new_for_rules(min_base_fee_bits: u128, elastic_1bit_floor: bool) -> Self {
        Self::new_with_capacities(
            min_base_fee_bits,
            elastic_1bit_floor,
            Self::FAST_PATH_LANE_CAPACITY,
            Self::SEAL_LANE_CAPACITY,
            Self::SHIELDED_LANE_CAPACITY,
        )
    }

    /// Builds the three-room market from `ProtocolRules` capacities (signalable after freeze).
    /// Zero capacities are clamped to `1` to match [`Self::reconfigure_for_rules`].
    pub const fn new_with_capacities(
        min_base_fee_bits: u128,
        elastic_1bit_floor: bool,
        fast_path_lane_capacity: usize,
        seal_lane_capacity: usize,
        shielded_lane_capacity: usize,
    ) -> Self {
        let floor = if elastic_1bit_floor {
            ELASTIC_FEE_FLOOR_BITS
        } else {
            min_base_fee_bits
        };
        let ctrl = DynamicFeeController::new_with_bounds(min_base_fee_bits, floor);
        Self {
            fast_pay: DynamicFeeController::new_with_bounds(ctrl.base_fee_bits, ctrl.min_fee_bits),
            contract_seal: DynamicFeeController::new_with_bounds(
                ctrl.base_fee_bits,
                ctrl.min_fee_bits,
            ),
            shielded_pool: DynamicFeeController::new_with_bounds(
                ctrl.base_fee_bits,
                ctrl.min_fee_bits,
            ),
            fast_path_lane_capacity: clamp_lane_capacity(fast_path_lane_capacity),
            seal_lane_capacity: clamp_lane_capacity(seal_lane_capacity),
            shielded_lane_capacity: clamp_lane_capacity(shielded_lane_capacity),
        }
    }

    /// Reconfigures all three fee lanes when active `ProtocolRules` change at an epoch boundary.
    ///
    /// Preserves each lane's live `base_fee_bits` whenever it is already at or above the new
    /// floor so crossing an activation epoch never resets accumulated congestion pricing.
    pub fn reconfigure_for_rules(
        &mut self,
        min_base_fee_bits: u128,
        elastic_1bit_floor: bool,
        fast_cap: usize,
        seal_cap: usize,
        shielded_cap: usize,
    ) {
        let floor = if elastic_1bit_floor {
            ELASTIC_FEE_FLOOR_BITS
        } else {
            min_base_fee_bits.max(1)
        };
        for lane in [
            &mut self.fast_pay,
            &mut self.contract_seal,
            &mut self.shielded_pool,
        ] {
            lane.min_fee_bits = floor;
            if lane.base_fee_bits < floor {
                lane.base_fee_bits = floor;
            }
        }
        self.fast_path_lane_capacity = fast_cap.max(1);
        self.seal_lane_capacity = seal_cap.max(1);
        self.shielded_lane_capacity = shielded_cap.max(1);
    }

    /// Updates all three rooms at an epoch seal from the epoch's observed counts.
    pub fn on_epoch_sealed(
        &mut self,
        fast_pay_count: usize,
        contract_op_count: usize,
        pool_spend_count: usize,
    ) {
        let bps = |count: usize, cap: usize| -> u32 {
            if cap == 0 {
                0
            } else {
                let raw = (count.min(cap) as u128).saturating_mul(10_000) / (cap as u128);
                u32::try_from(raw).unwrap_or(10_000)
            }
        };
        self.fast_pay
            .on_window_utilization(bps(fast_pay_count, self.fast_path_lane_capacity));
        self.contract_seal
            .on_window_utilization(bps(contract_op_count, self.seal_lane_capacity));
        self.shielded_pool
            .on_window_utilization(bps(pool_spend_count, self.shielded_lane_capacity));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fee_controller_never_overflows_and_clamps_at_max_dynamic_base_fee() {
        let mut ctrl = DynamicFeeController {
            base_fee_bits: u128::MAX - 10,
            min_fee_bits: MIN_BASE_FEE_BITS,
            target_utilization_bps: 5_000,
        };
        ctrl.on_window_utilization(10_000);
        assert_eq!(ctrl.base_fee().bits(), MAX_DYNAMIC_BASE_FEE_BITS);
        ctrl.on_window_utilization(0);
        assert!(ctrl.base_fee().bits() < MAX_DYNAMIC_BASE_FEE_BITS);

        // Sustained 100% congestion for 1,000 consecutive epochs never explodes past 100 XCR.
        let mut congested = DynamicFeeController::new_default();
        for _ in 0..1_000 {
            congested.on_window_utilization(10_000);
            assert!(congested.base_fee().bits() <= MAX_DYNAMIC_BASE_FEE_BITS);
        }
        assert_eq!(congested.base_fee().bits(), MAX_DYNAMIC_BASE_FEE_BITS);
        assert_eq!(
            DynamicFeeController::step_up_escape(MAX_DYNAMIC_BASE_FEE_BITS, MIN_BASE_FEE_BITS),
            MAX_DYNAMIC_BASE_FEE_BITS
        );
    }

    /// A fee charged for a seal that takes the burn leaves all of it for the seal.
    #[test]
    fn a_fee_charged_for_the_seal_burns_nothing_yet() {
        for bits in [0u128, 1, 2, 3, 99, 10_000, u64::MAX as u128, u128::MAX] {
            let split = FeeSplit::charged_for_seal(Amount::from_bits(bits));
            assert!(split.burned.is_zero());
            assert_eq!(split.unburned().bits(), bits);
            assert_eq!(
                split.worker_reward,
                FeeSplit::compute(Amount::from_bits(bits)).worker_reward
            );
        }
    }

    /// A fee charged now and settled at the seal is burned once and paid out once: its burn,
    /// and its unburned part divided at the seal, add up to the fee, to the bit.
    #[test]
    fn a_fee_is_burned_once_and_the_rest_settled_exactly() {
        for bits in [
            0u128,
            1,
            2,
            3,
            99,
            10_000,
            123_456_789,
            u64::MAX as u128,
            u128::MAX,
        ] {
            let split = FeeSplit::compute(Amount::from_bits(bits));
            let settled = FeeSplit::settle_unburned(split.unburned());
            assert!(settled.burned.is_zero());
            assert_eq!(
                split.burned.bits()
                    + settled.worker_reward.bits()
                    + settled.endurance_deposit.bits(),
                bits
            );
        }
        // `settle_unburned(1)` matches `compute(1)`: worker = 1, endurance = 0, burned = 0.
        let one = FeeSplit::settle_unburned(Amount::from_bits(1));
        assert_eq!(one, FeeSplit::compute(Amount::from_bits(1)));
        assert_eq!(one.worker_reward.bits(), 1);
        assert_eq!(one.endurance_deposit.bits(), 0);
        assert_eq!(one.burned.bits(), 0);
    }

    /// Freeze pin: `A′ = A − ⌊A/Y⌋ + U` across year-0→1→2 and a quiet (drought) step.
    /// There is no scheduled cliff at epoch `Y`; the sliding line approaches `U·Y` smoothly.
    #[test]
    fn trailing_fee_ems_a_prime_boundaries_are_pinned() {
        let y = FEE_EMS_TIME_CONSTANT_EPOCHS;
        assert_eq!(y, 525_600);

        // Year 0 start: A=0, U=0 → A′=0.
        assert_eq!(next_trailing_fee_ems_bits(0, Amount::ZERO), 0);

        let u = Amount::from_bits(1_000);
        let mut a = 0u128;
        let mut at_year1 = 0u128;
        for step in 0..(2 * y) {
            let prev = a;
            a = next_trailing_fee_ems_bits(a, u);
            assert_eq!(a, prev - prev / y + u.bits());
            // Early life (A < Y): grows by exactly U each epoch — no floor path.
            if prev < y {
                assert_eq!(a, prev + u.bits());
            }
            if step + 1 == y {
                at_year1 = a;
            }
        }
        // After one fee year from zero, A′ is the exact integer EMS mass (≈ (1−1/e)·U·Y),
        // not a cliff to U·Y or to a legacy floor.
        assert_eq!(at_year1, 332_408_748);
        // After two fee years, still no cliff: one more step follows the same recurrence.
        let into_year3 = next_trailing_fee_ems_bits(a, u);
        assert_eq!(into_year3, a - a / y + u.bits());

        // Steady state under constant U is exactly U·Y (fixed point of the recurrence).
        let steady = u.bits() * y;
        assert_eq!(next_trailing_fee_ems_bits(steady, u), steady);

        // Drought: U→0 while A is large — A′ decays by ⌊A/Y⌋ per epoch, never jumps to a floor.
        let mut drought = steady;
        for _ in 0..3 {
            let prev = drought;
            drought = next_trailing_fee_ems_bits(drought, Amount::ZERO);
            assert_eq!(drought, prev - prev / y);
            assert!(drought < prev);
        }
    }

    #[test]
    fn supply_line_conserves_bits_repels_spam_and_replenishes_archived_losses() {
        let emission = Amount::from_credits(5).unwrap();
        let fee = Amount::from_credits(100).unwrap();
        let line = 52_560_000 * BITS_PER_CREDIT;

        // Spam when `unreplenished == 0`: even with `S_live < L`, `O = 5 XCR` still burns in full.
        let (spam_split, relief) =
            FeeSplit::compute_with_supply_line(fee, emission, line / 2, line, 0);
        assert_eq!(relief, 0);
        assert_eq!(spam_split.burned, emission);
        assert_eq!(
            spam_split.worker_reward.bits()
                + spam_split.endurance_deposit.bits()
                + spam_split.burned.bits(),
            fee.bits()
        );

        // Archival key loss (`unreplenished > 0` and `S_live < L`): relieves `O` proportionally,
        // routing the relief to the Endurance Pool while keeping worker reward strictly 70%.
        let (rep_split, used) =
            FeeSplit::compute_with_supply_line(fee, emission, line / 2, line, 10 * BITS_PER_CREDIT);
        assert_eq!(used, emission.bits() / 2);
        assert_eq!(rep_split.burned.bits(), emission.bits() - used);
        assert_eq!(rep_split.worker_reward, spam_split.worker_reward);
        assert_eq!(
            rep_split.worker_reward.bits()
                + rep_split.endurance_deposit.bits()
                + rep_split.burned.bits(),
            fee.bits()
        );
    }

    /// Freeze pin: `relief = 0` branch (spam / no unreplenished archive) — bit-exact vectors.
    #[test]
    fn supply_line_relief_zero_branch_is_pinned() {
        let emission = Amount::from_credits(5).unwrap();
        let fee = Amount::from_credits(100).unwrap();
        let line = 52_560_000 * BITS_PER_CREDIT;
        let base = FeeSplit::compute(fee);
        assert_eq!(base.worker_reward.bits(), 70 * BITS_PER_CREDIT);
        assert_eq!(base.endurance_deposit.bits(), 15 * BITS_PER_CREDIT);
        assert_eq!(base.burned.bits(), 15 * BITS_PER_CREDIT);

        // Below the line with unreplenished=0: O burns in full (spam cannot fake archival relief).
        let (below, r0) = FeeSplit::compute_with_supply_line(fee, emission, line / 2, line, 0);
        assert_eq!(r0, 0);
        assert_eq!(below.worker_reward.bits(), 70 * BITS_PER_CREDIT);
        assert_eq!(below.burned.bits(), 5 * BITS_PER_CREDIT); // O = min(B, M) = emission
        assert_eq!(below.endurance_deposit.bits(), 25 * BITS_PER_CREDIT); // 15 + (15−5) pooled
        assert_eq!(
            below.worker_reward.bits() + below.endurance_deposit.bits() + below.burned.bits(),
            fee.bits()
        );

        // On the line, unreplenished ignored when 0: same O burn.
        let (on_line, r1) = FeeSplit::compute_with_supply_line(fee, emission, line, line, 0);
        assert_eq!(r1, 0);
        assert_eq!(on_line.burned.bits(), 5 * BITS_PER_CREDIT);
        assert_eq!(on_line.endurance_deposit.bits(), 25 * BITS_PER_CREDIT);

        // Above the line: O + proportional extra of (B−O).
        let (above, r2) = FeeSplit::compute_with_supply_line(fee, emission, line * 2, line, 0);
        assert_eq!(r2, 0);
        // extra = (15−5) * (2L−L) / 2L = 10 * 1/2 = 5; burned = 5+5 = 10
        assert_eq!(above.burned.bits(), 10 * BITS_PER_CREDIT);
        assert_eq!(above.endurance_deposit.bits(), 20 * BITS_PER_CREDIT);
        assert_eq!(above.worker_reward.bits(), 70 * BITS_PER_CREDIT);
    }

    /// Freeze pin: `relief > 0` branch (key-loss / archival) — bit-exact vectors.
    #[test]
    fn supply_line_relief_positive_branch_is_pinned() {
        let emission = Amount::from_credits(5).unwrap();
        let fee = Amount::from_credits(100).unwrap();
        let line = 52_560_000 * BITS_PER_CREDIT;

        // S_live = L/2, archived = 10 XCR: max_relief = O*(L−S)/L = 5*1/2 = 2.5 XCR;
        // relief = min(2.5, 10, O=5) = 2.5 XCR; burned = O − relief = 2.5 XCR.
        let (rep, used) =
            FeeSplit::compute_with_supply_line(fee, emission, line / 2, line, 10 * BITS_PER_CREDIT);
        assert_eq!(used, 250 * BITS_PER_CHIP);
        assert_eq!(rep.burned.bits(), 250 * BITS_PER_CHIP);
        assert_eq!(rep.worker_reward.bits(), 70 * BITS_PER_CREDIT);
        // endurance = 15 + (nominal_burn 15 − burned 2.5) = 15 + 12.5 = 27.5 XCR
        assert_eq!(rep.endurance_deposit.bits(), 2_750 * BITS_PER_CHIP);
        assert_eq!(
            rep.worker_reward.bits() + rep.endurance_deposit.bits() + rep.burned.bits(),
            fee.bits()
        );

        // Archived smaller than max_relief: relief capped by archived bits.
        let (capped, used_cap) =
            FeeSplit::compute_with_supply_line(fee, emission, line / 2, line, BITS_PER_CREDIT);
        assert_eq!(used_cap, BITS_PER_CREDIT);
        assert_eq!(capped.burned.bits(), 4 * BITS_PER_CREDIT);
        assert_eq!(capped.endurance_deposit.bits(), 26 * BITS_PER_CREDIT);

        // S_live >= L: no relief even with archived > 0 (branch requires S_live < L).
        let (no_relief, z) =
            FeeSplit::compute_with_supply_line(fee, emission, line, line, 10 * BITS_PER_CREDIT);
        assert_eq!(z, 0);
        assert_eq!(no_relief.burned.bits(), 5 * BITS_PER_CREDIT);
    }

    #[test]
    fn drought_rationed_drip_stretches_outflow_only_during_droughts() {
        let mut normal = SecurityEndurancePool {
            balance: Amount::from_credits(525_600).unwrap(),
        };
        let mut rationed = normal;
        // Normal inflow (`>= 50%` of `1 XCR` normal drip): identical `1Y` drip (`1 XCR`).
        let d1 = normal.release_for_epoch();
        let d2 = rationed.release_for_epoch_with_inflow(Amount::from_chips(60).unwrap());
        assert_eq!(d1, d2);
        // Zero-fee drought: rations at `1 / (3Y)` (`0.333333333333 XCR`).
        let mut crash = SecurityEndurancePool {
            balance: Amount::from_credits(525_600).unwrap(),
        };
        let d_crash = crash.release_for_epoch_with_inflow(Amount::ZERO);
        assert_eq!(d_crash.bits(), BITS_PER_CREDIT / 3);
    }

    #[test]
    fn three_room_controller_isolates_congestion_and_reaches_elastic_floor() {
        let mut rooms = LaneFeeMarket::new_for_rules(MIN_BASE_FEE_BITS, true);
        // Contract room full (256/256), fast-pay & pool quiet (0):
        for _ in 0..40 {
            rooms.on_epoch_sealed(0, 256, 0);
        }
        assert!(rooms.contract_seal.base_fee().bits() > MIN_BASE_FEE_BITS);
        assert_eq!(rooms.fast_pay.base_fee().bits(), ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(
            rooms.shielded_pool.base_fee().bits(),
            ELASTIC_FEE_FLOOR_BITS
        );
    }

    /// Freeze pin: ±1/8 up-step escapes the 1-bit quiet floor (naïve ⌊fee·9/8⌋ sticks forever).
    #[test]
    fn room_fee_plus_minus_one_eighth_escapes_one_bit_floor() {
        assert_eq!(DynamicFeeController::step_up_escape(1, 1), 2);
        assert_eq!(DynamicFeeController::step_up_escape(7, 1), 8);
        assert_eq!(DynamicFeeController::step_up_escape(8, 1), 9);
        assert_eq!(DynamicFeeController::step_down(1, 1), 1);
        assert_eq!(DynamicFeeController::step_down(2, 1), 1);
        assert_eq!(DynamicFeeController::step_down(8, 1), 7);
        assert_eq!(DynamicFeeController::step_down(9, 1), 7);

        let mut ctrl = DynamicFeeController::new_with_bounds(1, 1);
        // Full window must leave 1: naïve floor(1·9/8)=1 would stick; escape yields 2.
        ctrl.on_window_utilization(10_000);
        assert_eq!(ctrl.base_fee().bits(), 2);
        ctrl.on_window_utilization(10_000);
        assert_eq!(ctrl.base_fee().bits(), 3);
        // Down path returns to the quiet floor and stays there.
        for _ in 0..8 {
            ctrl.on_window_utilization(0);
        }
        assert_eq!(ctrl.base_fee().bits(), 1);
        ctrl.on_window_utilization(0);
        assert_eq!(ctrl.base_fee().bits(), 1);
    }

    /// Freeze pin: dual-axis sequences — seal ops vs shielded spends step independently over
    /// empty→full→empty cycles (≥400 seals).
    #[test]
    fn room_fee_dual_axis_empty_full_empty_sequences_are_pinned() {
        let mut rooms = LaneFeeMarket::new_for_rules(10, false);
        rooms.fast_pay.min_fee_bits = 1;
        rooms.contract_seal.min_fee_bits = 1;
        rooms.shielded_pool.min_fee_bits = 1;
        // Drive both rooms to the 1-bit floor first.
        for _ in 0..40 {
            rooms.on_epoch_sealed(0, 0, 0);
        }
        assert_eq!(rooms.contract_seal.base_fee().bits(), 1);
        assert_eq!(rooms.shielded_pool.base_fee().bits(), 1);
        assert_eq!(rooms.fast_pay.base_fee().bits(), 1);

        let mut seal_seq = Vec::with_capacity(420);
        let mut pool_seq = Vec::with_capacity(420);
        // 200 seals: contract full, pool empty — only seal fee rises.
        for _ in 0..200 {
            rooms.on_epoch_sealed(0, rooms.seal_lane_capacity, 0);
            seal_seq.push(rooms.contract_seal.base_fee().bits());
            pool_seq.push(rooms.shielded_pool.base_fee().bits());
        }
        assert!(seal_seq.last().copied().unwrap_or(0) > 1);
        assert!(seal_seq.windows(2).all(|w| w[1] >= w[0]));
        assert!(pool_seq.iter().all(|&b| b == 1));
        assert_eq!(rooms.fast_pay.base_fee().bits(), 1);
        // Escape from 1 on the first full seal:
        assert_eq!(seal_seq[0], 2);

        // 200 seals: contract empty, pool full — seal falls, pool rises independently.
        for _ in 0..200 {
            rooms.on_epoch_sealed(0, 0, rooms.shielded_lane_capacity);
            seal_seq.push(rooms.contract_seal.base_fee().bits());
            pool_seq.push(rooms.shielded_pool.base_fee().bits());
        }
        assert_eq!(seal_seq.len(), 400);
        assert_eq!(rooms.contract_seal.base_fee().bits(), 1);
        assert!(rooms.shielded_pool.base_fee().bits() > 1);
        assert_eq!(rooms.fast_pay.base_fee().bits(), 1);
        // Pool escape from 1 on first full sealed spend window:
        let pool_rise_start = &pool_seq[200..];
        assert_eq!(pool_rise_start[0], 2);

        // Pin a short prefix of the dual-axis fee path (bit-exact freeze vector).
        assert_eq!(&seal_seq[..8], &[2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(&pool_seq[200..208], &[2, 3, 4, 5, 6, 7, 8, 9]);
    }

    /// Freeze SHOULD: `MIN_BASE_FEE_BITS` (`0.000010 XCR`) is the sticky instant/committee
    /// premium; rooms under `elastic_fee_rooms` may fall to `ELASTIC_FEE_FLOOR_BITS`
    /// (`0.000001 XCR`) — intentional, not a bug.
    #[test]
    fn min_base_fee_vs_room_elastic_floor_is_intentional() {
        assert_eq!(MIN_BASE_FEE_BITS, 10_000_000);
        assert_eq!(ELASTIC_FEE_FLOOR_BITS, 1_000_000);
        let mut rooms = LaneFeeMarket::new_for_rules(MIN_BASE_FEE_BITS, true);
        for _ in 0..40 {
            rooms.on_epoch_sealed(0, 0, 0);
        }
        assert_eq!(rooms.fast_pay.base_fee().bits(), ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(
            rooms.shielded_pool.base_fee().bits(),
            ELASTIC_FEE_FLOOR_BITS
        );
        assert_eq!(rooms.contract_seal.min_fee_bits, ELASTIC_FEE_FLOOR_BITS);
        assert_ne!(MIN_BASE_FEE_BITS, ELASTIC_FEE_FLOOR_BITS);
    }

    /// Freeze pin: genesis lane capacities match the library defaults used by `new_for_rules`.
    #[test]
    fn lane_capacity_genesis_defaults_are_pinned() {
        let rooms = LaneFeeMarket::new_for_rules(MIN_BASE_FEE_BITS, true);
        assert_eq!(rooms.seal_lane_capacity, 256);
        assert_eq!(rooms.shielded_lane_capacity, 3_072);
        assert_eq!(rooms.fast_path_lane_capacity, 8_672);
        assert_eq!(LaneFeeMarket::SEAL_LANE_CAPACITY, 256);
        assert_eq!(LaneFeeMarket::SHIELDED_LANE_CAPACITY, 3_072);
        assert_eq!(LaneFeeMarket::FAST_PATH_LANE_CAPACITY, 8_672);

        let clamped = LaneFeeMarket::new_with_capacities(MIN_BASE_FEE_BITS, false, 0, 0, 0);
        assert_eq!(clamped.fast_path_lane_capacity, 1);
        assert_eq!(clamped.seal_lane_capacity, 1);
        assert_eq!(clamped.shielded_lane_capacity, 1);
    }

    /// Freeze pin: `FeeSplit::compute` dust vectors for fees 1..=20 (remainder → burn, except
    /// fee=1 awards `worker = 1, endurance = 0, burn = 0` so workers never earn 0 on a paid tx).
    #[test]
    fn fee_split_dust_vectors_one_through_twenty_are_pinned() {
        // (fee, worker, endurance, burn) — residue after ⌊70%⌋/⌊15%⌋ goes to burn.
        const VECTORS: [(u128, u128, u128, u128); 20] = [
            (1, 1, 0, 0),
            (2, 1, 0, 1),
            (3, 2, 0, 1),
            (4, 2, 0, 2),
            (5, 3, 0, 2),
            (6, 4, 0, 2),
            (7, 4, 1, 2),
            (8, 5, 1, 2),
            (9, 6, 1, 2),
            (10, 7, 1, 2),
            (11, 7, 1, 3),
            (12, 8, 1, 3),
            (13, 9, 1, 3),
            (14, 9, 2, 3),
            (15, 10, 2, 3),
            (16, 11, 2, 3),
            (17, 11, 2, 4),
            (18, 12, 2, 4),
            (19, 13, 2, 4),
            (20, 14, 3, 3),
        ];
        for &(fee, worker, endurance, burned) in &VECTORS {
            let s = FeeSplit::compute(Amount::from_bits(fee));
            assert_eq!(s.worker_reward.bits(), worker, "fee={fee} worker");
            assert_eq!(s.endurance_deposit.bits(), endurance, "fee={fee} endurance");
            assert_eq!(s.burned.bits(), burned, "fee={fee} burn");
            assert_eq!(
                s.worker_reward.bits() + s.endurance_deposit.bits() + s.burned.bits(),
                fee,
                "fee={fee} conservation"
            );
            // Charged-for-seal defers burn: whole fee waits; worker preview matches compute.
            let charged = FeeSplit::charged_for_seal(Amount::from_bits(fee));
            assert!(charged.burned.is_zero(), "fee={fee} charged burn");
            assert_eq!(charged.unburned().bits(), fee, "fee={fee} charged unburned");
            assert_eq!(
                charged.worker_reward.bits(),
                worker,
                "fee={fee} charged worker"
            );
        }
    }

    /// Freeze pin: many 1-bit fees settled under the supply line conserve to the bit
    /// (rounding × N must not mint or lose bits).
    #[test]
    fn multi_fee_seal_sums_conserve_under_supply_line() {
        let emission = Amount::from_credits(5).unwrap();
        let line = 52_560_000 * BITS_PER_CREDIT; // one fee-year of 1 XCR/epoch
        // N one-bit fees charged for the seal (burn deferred).
        for n in [1usize, 7, 16, 64, 256, 1_024] {
            let mut worker = 0u128;
            let mut endurance = 0u128;
            let mut burned = 0u128;
            let mut relief_total = 0u128;
            let fee_sum = Amount::from_bits(n as u128); // n × 1-bit fees
            // Seal settles the sum once (as `settle_epoch` does with the unsettled fee total).
            let (split, relief) = FeeSplit::compute_with_supply_line(
                fee_sum, emission, line, // S_live == L: on the line, burn O = min(B, M) only
                line, 0,
            );
            worker = worker.saturating_add(split.worker_reward.bits());
            endurance = endurance.saturating_add(split.endurance_deposit.bits());
            burned = burned.saturating_add(split.burned.bits());
            relief_total = relief_total.saturating_add(relief);
            assert_eq!(
                relief_total, 0,
                "n={n}: spam/on-line has no archival relief"
            );
            assert_eq!(
                worker + endurance + burned,
                n as u128,
                "n={n}: seal sum must conserve every bit of the fee total"
            );
            // Per-fee charged path: N × charged_for_seal(1) leaves N bits for the seal.
            let mut left = 0u128;
            for _ in 0..n {
                let c = FeeSplit::charged_for_seal(Amount::from_bits(1));
                assert!(c.burned.is_zero());
                left += c.unburned().bits();
            }
            assert_eq!(left, n as u128, "n={n}: charged path leaves every bit");
            // Settling the unburned aggregate (legacy non-line path) also conserves.
            let settled = FeeSplit::settle_unburned(Amount::from_bits(left));
            assert!(settled.burned.is_zero());
            assert_eq!(
                settled.worker_reward.bits() + settled.endurance_deposit.bits(),
                left
            );
        }

        // Above the line with a pile of dust fees: proportional burn of B−O still conserves.
        let dust_pile = Amount::from_bits(20); // fees 1..=20 summed once each would be 210; use 20 ones
        let (above, relief) =
            FeeSplit::compute_with_supply_line(dust_pile, emission, line + line / 2, line, 0);
        assert_eq!(relief, 0);
        assert_eq!(
            above.worker_reward.bits() + above.endurance_deposit.bits() + above.burned.bits(),
            dust_pile.bits()
        );
    }

    /// `worker_reward + endurance_deposit + burned`, or `None` if that sum would wrap.
    fn checked_parts_sum(split: FeeSplit) -> Option<Amount> {
        split
            .worker_reward
            .checked_add(split.endurance_deposit)
            .and_then(|sum| sum.checked_add(split.burned))
    }

    /// 70% worker and 15% endurance, both rounded down (with `fee == 1` giving `worker = 1`).
    fn assert_compute_conserves(bits: u128) {
        let fee = Amount::from_bits(bits);
        let split = FeeSplit::compute(fee);
        assert_eq!(split.total, fee, "fee {bits}: total");
        assert_eq!(
            checked_parts_sum(split),
            Some(fee),
            "fee {bits}: worker_reward + endurance_deposit + burned must equal the fee"
        );

        let mut worker = mul_div_small(bits, FEE_WORKER_SHARE_BPS, 10_000);
        let mut endurance = mul_div_small(bits, FEE_ENDURANCE_SHARE_BPS, 10_000);
        if bits > 0 && worker == 0 {
            worker = 1;
            endurance = 0;
        }
        assert_eq!(
            split.worker_reward.bits(),
            worker,
            "fee {bits}: worker share"
        );
        assert_eq!(
            split.endurance_deposit.bits(),
            endurance,
            "fee {bits}: endurance share"
        );
        let remainder = bits
            .checked_sub(worker)
            .and_then(|left| left.checked_sub(endurance))
            .expect("worker + endurance must fit in the fee");
        assert_eq!(
            split.burned.bits(),
            remainder,
            "fee {bits}: rounding remainder must go to the burn"
        );

        if bits != 1 {
            // Exact burn share is the other 15% (`10_000 - 7_000 - 1_500`).
            // Using remainder decomposition avoids `u128` overflow on `bits * 1_500`:
            let q = bits / 10_000;
            let r = bits % 10_000;
            let burn_floor = q * 1_500 + (r * 1_500) / 10_000;
            assert!(remainder >= burn_floor && remainder <= burn_floor + 2);
        }
    }

    /// Supply-line inputs covering every branch, including magnitudes up to `u128::MAX`.
    /// Relief is not a fourth share of the fee.
    fn assert_supply_line_conserves(bits: u128) {
        // (live_supply_bits, trailing_fee_ems_bits, unreplenished_archived_bits)
        const SUPPLY_LINE_CASES: &[(u128, u128, u128)] = &[
            (0, 0, 0),
            (0, 1, 0),
            (0, 1, u128::MAX),
            (0, u128::MAX, u128::MAX),
            (1, 2, 0),
            (1, 2, 1),
            (1, 2, u128::MAX),
            (1, u128::MAX, u128::MAX),
            (5, 5, 0),
            (5, 5, u128::MAX),
            (9, 4, 0),
            (9, 4, u128::MAX),
            (1, 0, 0),
            (u128::MAX, 0, 0),
            (u128::MAX, u128::MAX, 0),
            (u128::MAX - 1, u128::MAX, 1),
            (u128::MAX / 2, u128::MAX, u128::MAX),
            ((1u128 << 64) + 1, 1, 0),
            (u128::MAX, (1u128 << 64) + 1, 0),
        ];
        let fee = Amount::from_bits(bits);
        let base = FeeSplit::compute(fee);
        let emissions = [0u128, 1, bits, u128::MAX];
        for &(live, trailing, archived) in SUPPLY_LINE_CASES {
            for emission_bits in emissions {
                let (split, relief) = FeeSplit::compute_with_supply_line(
                    fee,
                    Amount::from_bits(emission_bits),
                    live,
                    trailing,
                    archived,
                );
                assert_eq!(split.total, fee, "fee {bits}: supply-line total");
                assert_eq!(
                    split.worker_reward, base.worker_reward,
                    "fee {bits}: supply line keeps the floored 70% worker share \
                     (emission {emission_bits}, live {live}, line {trailing}, archived {archived})"
                );
                assert_eq!(
                    checked_parts_sum(split),
                    Some(fee),
                    "fee {bits}: supply-line worker + endurance + burn must equal the fee \
                     (emission {emission_bits}, live {live}, line {trailing}, \
                     archived {archived}, relief {relief})"
                );
                // The base burn is only relocated into the pool. `relief` is already inside
                // `endurance_deposit`, so it must not be added to the three parts.
                let moved_to_pool = split
                    .endurance_deposit
                    .bits()
                    .checked_sub(base.endurance_deposit.bits());
                assert_eq!(
                    moved_to_pool.and_then(|moved| moved.checked_add(split.burned.bits())),
                    Some(base.burned.bits()),
                    "fee {bits}: burn portion must be burned or pooled, not created or lost \
                     (emission {emission_bits}, live {live}, line {trailing}, archived {archived})"
                );
                assert!(
                    moved_to_pool.is_some_and(|moved| relief <= moved),
                    "fee {bits}: relief {relief} must already sit in the endurance pool \
                     (emission {emission_bits}, live {live}, line {trailing}, archived {archived})"
                );
            }
        }
    }

    /// Every fee from 0 through 10_000, every power of two a `u64` amount can hold, and fees
    /// next to `u64::MAX`. `compute` applies the 70/15/15 dust rule; `compute_with_supply_line`
    /// may move burn into the endurance pool; neither creates nor loses a bit.
    #[test]
    fn fee_split_conserves_the_deterministic_domain() {
        assert_eq!(FEE_WORKER_SHARE_BPS, 7_000);
        assert_eq!(FEE_ENDURANCE_SHARE_BPS, 1_500);
        assert_eq!(
            FEE_WORKER_SHARE_BPS + FEE_ENDURANCE_SHARE_BPS + FEE_ENDURANCE_SHARE_BPS,
            10_000,
            "the third share is the 15% burn; its rounding remainder stays in that bucket"
        );

        for bits in 0u128..=10_000 {
            assert_compute_conserves(bits);
            assert_supply_line_conserves(bits);
        }
        for shift in 0..u128::BITS {
            let bits = 1u128
                .checked_shl(shift)
                .expect("power of two fits in the u128 amount");
            assert_compute_conserves(bits);
            assert_supply_line_conserves(bits);
        }
        let decade = 10_000u128;
        let largest_aligned = u128::MAX
            .checked_div(decade)
            .and_then(|quot| quot.checked_mul(decade))
            .expect("largest multiple of 10_000 fits in u128");
        let near_max = [
            u128::MAX.checked_sub(decade).expect("u128::MAX - 10_000"),
            u128::MAX.checked_sub(2).expect("u128::MAX - 2"),
            u128::MAX.checked_sub(1).expect("u128::MAX - 1"),
            u128::MAX,
            largest_aligned.checked_sub(1).expect("aligned fee - 1"),
            largest_aligned,
            largest_aligned.checked_add(1).expect("aligned fee + 1"),
        ];
        for bits in near_max {
            assert_compute_conserves(bits);
            assert_supply_line_conserves(bits);
        }

        // `unburned()` saturates instead of panicking on manually crafted fields.
        let crafted = FeeSplit {
            total: Amount::MAX,
            worker_reward: Amount::MAX,
            endurance_deposit: Amount::from_bits(5),
            burned: Amount::ZERO,
        };
        assert_eq!(crafted.unburned(), Amount::MAX);
    }

    #[test]
    fn reconfigure_for_rules_enables_elastic_floor_while_preserving_live_fees() {
        let mut rooms = LaneFeeMarket::new_for_rules(MIN_BASE_FEE_BITS, false);
        assert_eq!(rooms.fast_pay.min_fee_bits, MIN_BASE_FEE_BITS);
        assert_eq!(rooms.contract_seal.min_fee_bits, MIN_BASE_FEE_BITS);
        assert_eq!(rooms.shielded_pool.min_fee_bits, MIN_BASE_FEE_BITS);

        // Congest contract_seal while fast_pay and shielded_pool stay quiet at MIN_BASE_FEE_BITS.
        for _ in 0..10 {
            rooms.on_epoch_sealed(0, rooms.seal_lane_capacity, 0);
        }
        let fast_before = rooms.fast_pay.base_fee().bits();
        let seal_before = rooms.contract_seal.base_fee().bits();
        let shielded_before = rooms.shielded_pool.base_fee().bits();
        assert_eq!(fast_before, MIN_BASE_FEE_BITS);
        assert!(seal_before > MIN_BASE_FEE_BITS);
        assert_eq!(shielded_before, MIN_BASE_FEE_BITS);

        // Activate elastic floor and updated lane capacities at an epoch boundary.
        rooms.reconfigure_for_rules(MIN_BASE_FEE_BITS, true, 12_000, 512, 4_096);
        assert_eq!(rooms.fast_path_lane_capacity, 12_000);
        assert_eq!(rooms.seal_lane_capacity, 512);
        assert_eq!(rooms.shielded_lane_capacity, 4_096);
        assert_eq!(rooms.fast_pay.min_fee_bits, ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(rooms.contract_seal.min_fee_bits, ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(rooms.shielded_pool.min_fee_bits, ELASTIC_FEE_FLOOR_BITS);

        // Live fees are preserved across activation (not reset).
        assert_eq!(rooms.fast_pay.base_fee().bits(), fast_before);
        assert_eq!(rooms.contract_seal.base_fee().bits(), seal_before);
        assert_eq!(rooms.shielded_pool.base_fee().bits(), shielded_before);

        // Subsequent quiet epochs step all three lanes down to the elastic floor.
        for _ in 0..64 {
            rooms.on_epoch_sealed(0, 0, 0);
        }
        assert_eq!(rooms.fast_pay.base_fee().bits(), ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(
            rooms.contract_seal.base_fee().bits(),
            ELASTIC_FEE_FLOOR_BITS
        );
        assert_eq!(
            rooms.shielded_pool.base_fee().bits(),
            ELASTIC_FEE_FLOOR_BITS
        );
    }

    #[test]
    fn reconfigure_for_rules_clamps_below_new_floor_and_zero_capacities() {
        let mut rooms = LaneFeeMarket::new_for_rules(MIN_BASE_FEE_BITS, true);
        for _ in 0..32 {
            rooms.on_epoch_sealed(0, 0, 0);
        }
        let elevated_target = 25 * ELASTIC_FEE_FLOOR_BITS;
        // Push contract_seal above 25x elastic floor while other lanes remain at elastic floor.
        for _ in 0..35 {
            rooms.on_epoch_sealed(0, rooms.seal_lane_capacity, 0);
        }
        let elevated_seal = rooms.contract_seal.base_fee().bits();
        assert!(elevated_seal > elevated_target);
        assert_eq!(rooms.fast_pay.base_fee().bits(), ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(
            rooms.shielded_pool.base_fee().bits(),
            ELASTIC_FEE_FLOOR_BITS
        );

        // Disable elastic floor with floor = elevated_target and zero capacities (clamped to >= 1).
        rooms.reconfigure_for_rules(elevated_target, false, 0, 0, 0);
        assert_eq!(rooms.fast_path_lane_capacity, 1);
        assert_eq!(rooms.seal_lane_capacity, 1);
        assert_eq!(rooms.shielded_lane_capacity, 1);
        assert_eq!(rooms.fast_pay.min_fee_bits, elevated_target);
        assert_eq!(rooms.contract_seal.min_fee_bits, elevated_target);
        assert_eq!(rooms.shielded_pool.min_fee_bits, elevated_target);
        assert_eq!(rooms.fast_pay.base_fee().bits(), elevated_target);
        assert_eq!(rooms.shielded_pool.base_fee().bits(), elevated_target);
        assert_eq!(rooms.contract_seal.base_fee().bits(), elevated_seal);

        // Passing min_base_fee_bits = 0 with elastic = false still enforces a minimum floor of 1.
        rooms.reconfigure_for_rules(0, false, 16, 16, 16);
        assert_eq!(rooms.fast_pay.min_fee_bits, 1);
        assert_eq!(rooms.contract_seal.min_fee_bits, 1);
        assert_eq!(rooms.shielded_pool.min_fee_bits, 1);
        assert_eq!(rooms.fast_pay.base_fee().bits(), elevated_target);
    }
}
