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

//! Planned fee floor (`CLAIM-SAFE-05`). Not used by genesis.
//!
//! Genesis keeps [`xcr_primitives::MIN_BASE_FEE_BITS`] at 10^7 bits (12-decimal `0.00001 XCR`).
//! This function is the later step that walks a quoted base fee down toward 1 bit when the
//! network is quiet. It never raises the fee it was given.

use xcr_primitives::{BITS_PER_CREDIT, ELASTIC_FEE_FLOOR_BITS, MIN_BASE_FEE_BITS};

/// Utilisation strictly below this, in parts-per-thousand, is low (25%).
pub const LOW_UTILISATION_PPT: u64 = 250;

/// Quiet floor of the planned step. Distinct from the genesis 10-bit minimum.
pub const FEE_FLOOR_MIN_BITS: u64 = 1;

/// Steps `base_fee_bits` toward [`FEE_FLOOR_MIN_BITS`] when `utilisation_ppt` is low.
///
/// One call moves by at most `max(1, fee / 100)` bits (1 bit, or 1% of the current fee,
/// whichever is larger). The result is never 0. A non-zero input is never increased.
/// Utilisation at or above [`LOW_UTILISATION_PPT`] leaves the fee where it is.
pub fn step_fee_floor(base_fee_bits: u64, utilisation_ppt: u64) -> u64 {
    if base_fee_bits == 0 {
        return FEE_FLOOR_MIN_BITS;
    }
    if utilisation_ppt >= LOW_UTILISATION_PPT {
        return base_fee_bits;
    }
    let step = (base_fee_bits / 100).max(1);
    base_fee_bits.saturating_sub(step).max(FEE_FLOOR_MIN_BITS)
}

/// Independent 4-dimensional EIP-1559 base fee vector (`F-01`): bytes, CPU, state growth, and
/// history retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeVector4D {
    pub byte_fee: u128,
    pub cpu_fee: u128,
    pub state_fee: u128,
    pub hist_fee: u128,
}

impl FeeVector4D {
    /// EIP-1559 adjustment denominator (`8` = `±12.5%` maximum step per epoch).
    pub const ELASTICITY_DENOMINATOR: u128 = 8;

    /// Returns a 4D fee vector with all dimensions initialized to `floor`.
    pub const fn uniform(floor: u128) -> Self {
        Self {
            byte_fee: floor,
            cpu_fee: floor,
            state_fee: floor,
            hist_fee: floor,
        }
    }

    /// Steps one fee dimension using pure integer EIP-1559 (`±12.5%` max step), floored at `floor`.
    ///
    /// Excess utilization above `2 * target` is strictly clamped to `target` (`[C-01]`) so a single
    /// saturated epoch can never explode fees beyond `+12.5%`.
    pub const fn step_dimension(fee: u128, used: u64, target: u64, floor: u128) -> u128 {
        if target == 0 {
            return if fee < floor { floor } else { fee };
        }
        let target_u = target as u128;
        let used_u = used as u128;
        if used_u == target_u {
            return if fee < floor { floor } else { fee };
        }
        let denom = target_u.saturating_mul(Self::ELASTICITY_DENOMINATOR);
        if used_u > target_u {
            let raw_excess = used_u.saturating_sub(target_u);
            let excess = if raw_excess > target_u {
                target_u
            } else {
                raw_excess
            };
            let delta = (fee / denom)
                .saturating_mul(excess)
                .saturating_add(((fee % denom).saturating_mul(excess)) / denom);
            let delta = if delta == 0 { 1 } else { delta };
            let next = fee.saturating_add(delta);
            if next < floor { floor } else { next }
        } else {
            let deficit = target_u.saturating_sub(used_u);
            let delta = (fee / denom)
                .saturating_mul(deficit)
                .saturating_add(((fee % denom).saturating_mul(deficit)) / denom);
            // DA-P3-8: Step down by at least 1 bit whenever `fee > floor` so low fees (< 8 bits)
            // decay cleanly to `floor` instead of stalling forever under integer floor division.
            let delta = if delta == 0 && fee > floor { 1 } else { delta };
            let next = fee.saturating_sub(delta);
            if next < floor { floor } else { next }
        }
    }

    /// Steps all four fee dimensions independently toward their respective `target` utilizations.
    pub const fn step(&self, used: [u64; 4], target: [u64; 4], floor: &Self) -> Self {
        Self {
            byte_fee: Self::step_dimension(self.byte_fee, used[0], target[0], floor.byte_fee),
            cpu_fee: Self::step_dimension(self.cpu_fee, used[1], target[1], floor.cpu_fee),
            state_fee: Self::step_dimension(self.state_fee, used[2], target[2], floor.state_fee),
            hist_fee: Self::step_dimension(self.hist_fee, used[3], target[3], floor.hist_fee),
        }
    }
}

/// Local hot-key contention multiplier (`F-01`, `1..=1024`).
///
/// Remains `1x` while a single state key accounts for at most `2,000 bps` (20%) of block/wave
/// traffic, then doubles every `800 bps` above `2,000 bps` up to `1,024x` at `10,000 bps`.
pub const fn local_contention_multiplier(key_share_bps: u16) -> u16 {
    if key_share_bps <= 2_000 {
        return 1;
    }
    let excess = (key_share_bps - 2_000) as u32;
    let shift = excess.div_ceil(800);
    let capped = if shift > 10 { 10 } else { shift };
    1u16 << capped
}

/// Standardized verification compute-unit (`CU`) cost classes for autonomous 3-axis
/// multidimensional resource pricing (`#18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u64)]
pub enum VerifyComputeClass {
    HybridMlDsa65 = 100,
    HybridMlDsa87 = 160,
    SlhDsa128 = 450,
    SlhDsa256s = 900,
    StarkSha384 = 2_500,
    RecursiveStark = 3_500,
    CredScriptOp = 2,
}

impl VerifyComputeClass {
    /// Deterministic compute-unit cost for this verification primitive.
    #[inline]
    pub const fn compute_units(self) -> u64 {
        self as u64
    }
}

/// 3-axis resource usage of a single transaction (`#18`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxResourceUsage {
    /// Serialized wire bandwidth and history retention footprint in bytes (non-refundable).
    pub wire_bytes: u64,
    /// Verification and execution compute units (non-refundable).
    pub compute_units: u64,
    /// Signed net persistent state entries added (`> 0` locks refundable bond; `< 0` refunds
    /// ONLY the exact originally locked [`Self::locked_bond_bits`]).
    pub net_state_entries_added: i64,
    /// Exact originally locked state bond (in bits) recorded when the deleted state entries were
    /// created (`[C-01]`). State deletions refund strictly `<= locked_bond_bits` and NEVER read
    /// the floating `state_bond_bits_per_entry`, preventing infinite XCR minting across fee spikes.
    pub locked_bond_bits: u128,
}

impl TxResourceUsage {
    /// Constructs a resource footprint from a signature/proof [`VerifyComputeClass`], optional
    /// additional compute units (e.g. CredScript ops), wire byte size, and signed state delta.
    /// Sets `locked_bond_bits = 0`; for state deletions (`net_state_entries_added < 0`), chain
    /// [`Self::with_locked_bond_bits`] or use [`Self::for_state_deletion`].
    #[inline]
    pub const fn for_verify_class(
        wire_bytes: u64,
        class: VerifyComputeClass,
        extra_cu: u64,
        net_state_entries_added: i64,
    ) -> Self {
        Self {
            wire_bytes,
            compute_units: class.compute_units().saturating_add(extra_cu),
            net_state_entries_added,
            locked_bond_bits: 0,
        }
    }

    /// Attaches the exact originally locked state-bond amount (in bits) recorded on the entries
    /// being deleted (`[C-01]`).
    #[inline]
    pub const fn with_locked_bond_bits(mut self, locked_bond_bits: u128) -> Self {
        self.locked_bond_bits = locked_bond_bits;
        self
    }

    /// Constructs a state-deletion resource footprint explicitly carrying the exact
    /// `locked_bond_bits` originally posted when those `entries_deleted` entries were created
    /// (`[C-01]`).
    #[inline]
    pub const fn for_state_deletion(
        wire_bytes: u64,
        class: VerifyComputeClass,
        extra_cu: u64,
        entries_deleted: u64,
        locked_bond_bits: u128,
    ) -> Self {
        let clamped_neg = if entries_deleted > i64::MAX as u64 {
            i64::MIN
        } else {
            -(entries_deleted as i64)
        };
        Self {
            wire_bytes,
            compute_units: class.compute_units().saturating_add(extra_cu),
            net_state_entries_added: clamped_neg,
            locked_bond_bits,
        }
    }
}

/// Autonomous 3-axis multidimensional fee and refundable state-bond market (`#18`).
///
/// Tracks three independent self-adjusting prices (`wire_byte_price_bits`,
/// `compute_unit_price_bits`, `state_bond_bits_per_entry`), each stepping independently by at
/// most `±12.5%` (`1 / 8`) per epoch against its own target utilization using pure integer
/// arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultidimensionalFeeMarket {
    pub wire_byte_price_bits: u128,
    pub compute_unit_price_bits: u128,
    pub state_bond_bits_per_entry: u128,
    pub min_wire_byte_price_bits: u128,
    pub min_compute_unit_price_bits: u128,
    pub min_state_bond_bits_per_entry: u128,
    pub target_bytes_per_epoch: u64,
    pub target_cu_per_epoch: u64,
    pub target_net_state_per_epoch: u64,
}

impl Default for MultidimensionalFeeMarket {
    fn default() -> Self {
        // True 12-decimal (`BITS_PER_CREDIT = 10^12`) defaults (`[C-01]`):
        // - wire / CU initial prices: `MIN_BASE_FEE_BITS` (`10^7` bits = `0.00001 XCR`)
        // - wire / CU floors: `ELASTIC_FEE_FLOOR_BITS` (`10^6` bits = `0.000001 XCR`)
        // - state bond initial price: `1 XCR` (`10^12` bits), floor `0.001 XCR` (`10^9` bits)
        Self {
            wire_byte_price_bits: MIN_BASE_FEE_BITS,
            compute_unit_price_bits: MIN_BASE_FEE_BITS,
            state_bond_bits_per_entry: BITS_PER_CREDIT,
            min_wire_byte_price_bits: ELASTIC_FEE_FLOOR_BITS,
            min_compute_unit_price_bits: ELASTIC_FEE_FLOOR_BITS,
            min_state_bond_bits_per_entry: BITS_PER_CREDIT / 1_000,
            target_bytes_per_epoch: 16 * 1024 * 1024,
            target_cu_per_epoch: 10_000_000,
            target_net_state_per_epoch: 10_000,
        }
    }
}

impl MultidimensionalFeeMarket {
    /// Elasticity denominator (`8` = `±12.5%` maximum price adjustment per epoch).
    pub const ELASTICITY_DENOMINATOR: u128 = 8;

    /// Creates a 3-axis fee market with explicit initial prices and per-epoch targets, defaulting
    /// each axis floor to [`FEE_FLOOR_MIN_BITS`].
    pub const fn new(
        wire_byte_price_bits: u128,
        compute_unit_price_bits: u128,
        state_bond_bits_per_entry: u128,
        target_bytes_per_epoch: u64,
        target_cu_per_epoch: u64,
        target_net_state_per_epoch: u64,
    ) -> Self {
        let floor = FEE_FLOOR_MIN_BITS as u128;
        Self {
            wire_byte_price_bits: if wire_byte_price_bits < floor {
                floor
            } else {
                wire_byte_price_bits
            },
            compute_unit_price_bits: if compute_unit_price_bits < floor {
                floor
            } else {
                compute_unit_price_bits
            },
            state_bond_bits_per_entry: if state_bond_bits_per_entry < floor {
                floor
            } else {
                state_bond_bits_per_entry
            },
            min_wire_byte_price_bits: floor,
            min_compute_unit_price_bits: floor,
            min_state_bond_bits_per_entry: floor,
            target_bytes_per_epoch,
            target_cu_per_epoch,
            target_net_state_per_epoch,
        }
    }

    /// Sets explicit per-axis minimum price floors, lifting any current price below its floor.
    pub const fn with_floors(
        mut self,
        min_wire_byte_price_bits: u128,
        min_compute_unit_price_bits: u128,
        min_state_bond_bits_per_entry: u128,
    ) -> Self {
        self.min_wire_byte_price_bits = min_wire_byte_price_bits;
        self.min_compute_unit_price_bits = min_compute_unit_price_bits;
        self.min_state_bond_bits_per_entry = min_state_bond_bits_per_entry;
        if self.wire_byte_price_bits < min_wire_byte_price_bits {
            self.wire_byte_price_bits = min_wire_byte_price_bits;
        }
        if self.compute_unit_price_bits < min_compute_unit_price_bits {
            self.compute_unit_price_bits = min_compute_unit_price_bits;
        }
        if self.state_bond_bits_per_entry < min_state_bond_bits_per_entry {
            self.state_bond_bits_per_entry = min_state_bond_bits_per_entry;
        }
        self
    }

    /// Steps one independent price axis by at most `±12.5%` (`1 / 8`) against `target`, floored
    /// at `floor`.
    ///
    /// Excess utilization above `2 * target` is clamped to `target` so even a burst epoch never
    /// moves the price by more than `+12.5%`.
    pub const fn step_axis(price: u128, used: u64, target: u64, floor: u128) -> u128 {
        if target == 0 {
            return if price < floor { floor } else { price };
        }
        let target_u = target as u128;
        let used_u = used as u128;
        if used_u == target_u {
            return if price < floor { floor } else { price };
        }
        let denom = target_u.saturating_mul(Self::ELASTICITY_DENOMINATOR);
        if used_u > target_u {
            let raw_excess = used_u.saturating_sub(target_u);
            let excess = if raw_excess > target_u {
                target_u
            } else {
                raw_excess
            };
            let delta = (price / denom)
                .saturating_mul(excess)
                .saturating_add(((price % denom).saturating_mul(excess)) / denom);
            let delta = if delta == 0 { 1 } else { delta };
            let next = price.saturating_add(delta);
            if next < floor { floor } else { next }
        } else {
            let deficit = target_u - used_u;
            let delta = (price / denom)
                .saturating_mul(deficit)
                .saturating_add(((price % denom).saturating_mul(deficit)) / denom);
            let delta = if delta == 0 && price > floor {
                1
            } else {
                delta
            };
            let next = price.saturating_sub(delta);
            if next < floor { floor } else { next }
        }
    }

    /// Returns the updated fee market state after one epoch with observed `(used_bytes, used_cu,
    /// net_state_entries_added)`. Negative net state growth maps to `0` state-growth utilization,
    /// relaxing `state_bond_bits_per_entry` downward by `-12.5%` toward its floor.
    pub const fn next_epoch(
        &self,
        used_bytes: u64,
        used_cu: u64,
        net_state_entries_added: i64,
    ) -> Self {
        let state_used = if net_state_entries_added <= 0 {
            0u64
        } else {
            net_state_entries_added as u64
        };
        Self {
            wire_byte_price_bits: Self::step_axis(
                self.wire_byte_price_bits,
                used_bytes,
                self.target_bytes_per_epoch,
                self.min_wire_byte_price_bits,
            ),
            compute_unit_price_bits: Self::step_axis(
                self.compute_unit_price_bits,
                used_cu,
                self.target_cu_per_epoch,
                self.min_compute_unit_price_bits,
            ),
            state_bond_bits_per_entry: Self::step_axis(
                self.state_bond_bits_per_entry,
                state_used,
                self.target_net_state_per_epoch,
                self.min_state_bond_bits_per_entry,
            ),
            ..*self
        }
    }

    /// Steps all three independent price axes in place for the completed epoch.
    pub fn step_epoch(&mut self, used_bytes: u64, used_cu: u64, net_state_entries_added: i64) {
        *self = self.next_epoch(used_bytes, used_cu, net_state_entries_added);
    }

    /// Quotes `(non_refundable_fee_bits, signed_state_bond_bits)` for `usage`:
    /// - `non_refundable_fee_bits = wire_bytes * wire_byte_price_bits + compute_units * compute_unit_price_bits`
    /// - `signed_state_bond_bits`: positive when `net_state_entries_added > 0` (locks
    ///   `net_state_entries_added * state_bond_bits_per_entry`), zero when `0`, and negative when
    ///   `net_state_entries_added < 0` (**strictly refunds ONLY `usage.locked_bond_bits`**, NEVER
    ///   the current floating `state_bond_bits_per_entry`, eliminating the `[C-01]` money pump).
    pub const fn quote_fee_and_bond(&self, usage: TxResourceUsage) -> (u128, i128) {
        let wire_fee = (usage.wire_bytes as u128).saturating_mul(self.wire_byte_price_bits);
        let compute_fee =
            (usage.compute_units as u128).saturating_mul(self.compute_unit_price_bits);
        let fee = wire_fee.saturating_add(compute_fee);
        let bond = if usage.net_state_entries_added > 0 {
            let locked = (usage.net_state_entries_added as u128)
                .saturating_mul(self.state_bond_bits_per_entry);
            if locked > i128::MAX as u128 {
                i128::MAX
            } else {
                locked as i128
            }
        } else if usage.net_state_entries_added < 0 {
            let refunded = usage.locked_bond_bits;
            if refunded > i128::MAX as u128 {
                i128::MIN
            } else {
                -(refunded as i128)
            }
        } else {
            0
        };
        (fee, bond)
    }

    /// Quotes `(non_refundable_fee_bits, signed_state_bond_bits)` using an explicit state-store
    /// `recorded_locked_bond_bits` ceiling (`[C-01]`): deletion refunds are strictly clamped at
    /// `<= recorded_locked_bond_bits` and never exceed the bits originally escrowed on creation.
    pub const fn quote_fee_and_locked_bond(
        &self,
        mut usage: TxResourceUsage,
        recorded_locked_bond_bits: u128,
    ) -> (u128, i128) {
        if usage.net_state_entries_added < 0 {
            usage.locked_bond_bits = if usage.locked_bond_bits > 0
                && usage.locked_bond_bits < recorded_locked_bond_bits
            {
                usage.locked_bond_bits
            } else {
                recorded_locked_bond_bits
            };
        }
        self.quote_fee_and_bond(usage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_utilisation_steps_down_by_at_most_one_bit_or_one_percent_and_never_up() {
        assert_eq!(LOW_UTILISATION_PPT, 250);
        assert_eq!(FEE_FLOOR_MIN_BITS, 1);

        // 1% of 10_000 is 100 bits, which is larger than 1.
        assert_eq!(step_fee_floor(10_000, 0), 9_900);
        // 1% of 50 is 0, so the step is 1 bit.
        assert_eq!(step_fee_floor(50, 0), 49);
        // At the line, and when the network is full, the fee is not raised.
        assert_eq!(step_fee_floor(10_000, LOW_UTILISATION_PPT), 10_000);
        assert_eq!(step_fee_floor(10_000, 1_000), 10_000);
        assert_eq!(step_fee_floor(10, 1_000), 10);
        assert_eq!(step_fee_floor(1, 0), 1);
        assert_eq!(step_fee_floor(0, 0), 1);
        assert_eq!(step_fee_floor(0, 1_000), 1);

        let mut fee = 10_000u64;
        for _ in 0..20_000 {
            let next = step_fee_floor(fee, 0);
            assert!(next >= 1);
            assert!(next <= fee);
            let cap = (fee / 100).max(1);
            if fee > 1 {
                assert!(fee - next <= cap);
                assert!(next < fee);
            }
            fee = next;
            if fee == 1 {
                break;
            }
        }
        assert_eq!(fee, 1);
        assert_eq!(step_fee_floor(fee, 0), 1);
    }

    #[test]
    fn multidimensional_fee_market_steps_each_axis_independently_by_at_most_12_5_percent() {
        let mut market = MultidimensionalFeeMarket::new(
            800, 1_600, 8_000, 1_000_000, // target wire bytes
            500_000,   // target CU
            1_000,     // target net state entries
        )
        .with_floors(100, 200, 1_000);

        // Epoch 1: wire bytes saturated (3x target -> clamped to +12.5%), CU exactly at target
        // (0% change), net state shrinking (-500 -> 0 utilization -> -12.5%).
        market.step_epoch(3_000_000, 500_000, -500);
        assert_eq!(market.wire_byte_price_bits, 900); // 800 + 12.5% = 900
        assert_eq!(market.compute_unit_price_bits, 1_600); // unchanged
        assert_eq!(market.state_bond_bits_per_entry, 7_000); // 8_000 - 12.5% = 7_000

        // Epoch 2: wire bytes empty (-12.5%), CU overloaded (+12.5%), state at target (0%).
        market.step_epoch(0, 1_000_000, 1_000);
        assert_eq!(market.wire_byte_price_bits, 788); // 900 - floor(900/8 = 112) = 788
        assert_eq!(market.compute_unit_price_bits, 1_800); // 1_600 + 12.5% = 1_800
        assert_eq!(market.state_bond_bits_per_entry, 7_000); // unchanged

        // Sustained empty epochs walk prices down to their floors without crossing below.
        for _ in 0..200 {
            market.step_epoch(0, 0, -100);
        }
        assert_eq!(market.wire_byte_price_bits, 100);
        assert_eq!(market.compute_unit_price_bits, 200);
        assert_eq!(market.state_bond_bits_per_entry, 1_000);
    }

    #[test]
    fn verify_compute_classes_price_slh_dsa_256s_vs_hybrid_mldsa65_and_refund_state_bonds_100pct() {
        assert_eq!(VerifyComputeClass::HybridMlDsa65.compute_units(), 100);
        assert_eq!(VerifyComputeClass::HybridMlDsa87.compute_units(), 160);
        assert_eq!(VerifyComputeClass::SlhDsa128.compute_units(), 450);
        assert_eq!(VerifyComputeClass::SlhDsa256s.compute_units(), 900);
        assert_eq!(VerifyComputeClass::StarkSha384.compute_units(), 2_500);
        assert_eq!(VerifyComputeClass::RecursiveStark.compute_units(), 3_500);
        assert_eq!(VerifyComputeClass::CredScriptOp.compute_units(), 2);

        let market = MultidimensionalFeeMarket::new(
            10,        // 10 bits / wire byte
            100,       // 100 bits / CU
            5_000_000, // 5_000_000 bits / state entry bond
            1_000_000, 1_000_000, 1_000,
        );

        let hybrid_tx = TxResourceUsage::for_verify_class(
            3_500, // ~3.5 KiB Hybrid ML-DSA-65 tx
            VerifyComputeClass::HybridMlDsa65,
            3 * VerifyComputeClass::CredScriptOp.compute_units(),
            2,
        );
        let slh_tx = TxResourceUsage::for_verify_class(
            30_000, // ~30 KiB SLH-DSA-256s tx
            VerifyComputeClass::SlhDsa256s,
            3 * VerifyComputeClass::CredScriptOp.compute_units(),
            2,
        );

        let (hybrid_fee, hybrid_bond) = market.quote_fee_and_bond(hybrid_tx);
        let (slh_fee, slh_bond) = market.quote_fee_and_bond(slh_tx);

        // Hybrid: 3_500 * 10 + 106 * 100 = 35_000 + 10_600 = 45_600 bits.
        assert_eq!(hybrid_fee, 45_600);
        assert_eq!(hybrid_bond, 10_000_000);
        // SLH-DSA-256s: 30_000 * 10 + 906 * 100 = 300_000 + 90_600 = 390_600 bits.
        assert_eq!(slh_fee, 390_600);
        assert_eq!(slh_bond, 10_000_000);
        assert!(slh_fee > hybrid_fee);

        // Deleting those same 2 state entries refunds ONLY the originally locked bond (-10_000_000).
        let cleanup_tx = TxResourceUsage::for_state_deletion(
            400,
            VerifyComputeClass::HybridMlDsa65,
            0,
            2,
            hybrid_bond as u128,
        );
        let (cleanup_fee, cleanup_bond) = market.quote_fee_and_bond(cleanup_tx);
        assert_eq!(cleanup_fee, 400 * 10 + 100 * 100);
        assert_eq!(cleanup_bond, -10_000_000);
        assert_eq!(hybrid_bond + cleanup_bond, 0);

        // Neutral state delta locks/refunds zero bond.
        let (_, zero_bond) = market.quote_fee_and_bond(TxResourceUsage {
            wire_bytes: 512,
            compute_units: VerifyComputeClass::StarkSha384.compute_units(),
            net_state_entries_added: 0,
            locked_bond_bits: 0,
        });
        assert_eq!(zero_bond, 0);
    }

    #[test]
    fn c01_state_deletion_after_1000x_fee_spike_refunds_only_locked_bond_and_12_decimal_defaults_and_2x_clamp()
     {
        // 1. MultidimensionalFeeMarket::default() uses true 12-decimal BITS_PER_CREDIT = 10^12 defaults.
        let mut market = MultidimensionalFeeMarket::default();
        assert_eq!(market.wire_byte_price_bits, MIN_BASE_FEE_BITS);
        assert_eq!(market.compute_unit_price_bits, MIN_BASE_FEE_BITS);
        assert_eq!(market.state_bond_bits_per_entry, BITS_PER_CREDIT);
        assert_eq!(market.min_wire_byte_price_bits, ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(market.min_compute_unit_price_bits, ELASTIC_FEE_FLOOR_BITS);
        assert_eq!(
            market.min_state_bond_bits_per_entry,
            BITS_PER_CREDIT / 1_000
        );

        // 2. State-bond money pump attack: lock 5 entries at 1 XCR each (5 XCR locked), spike
        //    floating `state_bond_bits_per_entry` by 1,000x to 1,000 XCR/entry, then delete all 5.
        let create_tx =
            TxResourceUsage::for_verify_class(1_000, VerifyComputeClass::HybridMlDsa65, 0, 5);
        let (_, locked_bond) = market.quote_fee_and_bond(create_tx);
        assert_eq!(locked_bond, (5 * BITS_PER_CREDIT) as i128);

        // Spike state_bond_bits_per_entry by 1,000x (e.g. 60 epochs of max +12.5% saturation).
        for _ in 0..60 {
            market.step_epoch(0, 0, (market.target_net_state_per_epoch * 10) as i64);
        }
        assert!(
            market.state_bond_bits_per_entry >= 1_000 * BITS_PER_CREDIT,
            "state bond must spike >= 1,000x under sustained saturation, got {}",
            market.state_bond_bits_per_entry
        );

        // Deleting those 5 entries refunds ONLY the originally locked 5 XCR — ZERO net XCR minted!
        let delete_tx = TxResourceUsage::for_state_deletion(
            500,
            VerifyComputeClass::HybridMlDsa65,
            0,
            5,
            locked_bond as u128,
        );
        let (_, refund_bond) = market.quote_fee_and_bond(delete_tx);
        assert_eq!(refund_bond, -locked_bond);
        assert_eq!(locked_bond + refund_bond, 0);

        // Unspecified locked_bond_bits fails closed (refunds 0 instead of floating bond).
        let unrecorded_delete =
            TxResourceUsage::for_verify_class(500, VerifyComputeClass::HybridMlDsa65, 0, -5);
        assert_eq!(market.quote_fee_and_bond(unrecorded_delete).1, 0);

        // quote_fee_and_locked_bond enforces `<= recorded_locked_bond_bits` even if caller claims more.
        let inflated_claim = TxResourceUsage::for_state_deletion(
            500,
            VerifyComputeClass::HybridMlDsa65,
            0,
            5,
            999_999 * BITS_PER_CREDIT,
        );
        let (_, clamped_refund) =
            market.quote_fee_and_locked_bond(inflated_claim, locked_bond as u128);
        assert_eq!(clamped_refund, -locked_bond);

        // 3. FeeVector4D::step_dimension clamps excess utilization at 2x target (+12.5% max step).
        let fee_at_2x = FeeVector4D::step_dimension(1_000_000, 2_000, 1_000, 1);
        let fee_at_100x = FeeVector4D::step_dimension(1_000_000, 100_000, 1_000, 1);
        assert_eq!(fee_at_2x, 1_125_000);
        assert_eq!(
            fee_at_100x, 1_125_000,
            "100x saturated epoch must clamp at +12.5% (2x excess cap)"
        );
    }

    /// `DA-P3-8` / `TG-8`: `FeeVector4D::step_dimension` must step down by at least 1 bit when
    /// `used == 0` and `fee > floor`, decaying cleanly from `fee = 10` all the way to `floor = 1`
    /// instead of stalling at `fee = 7`.
    #[test]
    fn da_p3_8_fee_vector_4d_decays_from_ten_to_floor_one_without_stalling() {
        let mut fee = 10u128;
        let floor = 1u128;
        let target = 1_000u64;
        let mut steps = 0usize;
        while fee > floor {
            let next = FeeVector4D::step_dimension(fee, 0, target, floor);
            assert!(
                next < fee,
                "FeeVector4D::step_dimension stalled at fee={fee} (next={next})"
            );
            assert!(next >= floor);
            fee = next;
            steps += 1;
            assert!(steps <= 10, "decay from 10 to 1 took too many steps");
        }
        assert_eq!(fee, 1);
        assert_eq!(FeeVector4D::step_dimension(1, 0, target, floor), 1);

        // Also verify full 4D vector decays all four axes cleanly to floor = 1.
        let mut vec4 = FeeVector4D::uniform(10);
        let floor4 = FeeVector4D::uniform(1);
        for _ in 0..10 {
            vec4 = vec4.step([0, 0, 0, 0], [1_000, 1_000, 1_000, 1_000], &floor4);
        }
        assert_eq!(vec4, floor4);
    }
}
