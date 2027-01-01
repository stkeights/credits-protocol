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

//! Canonical Q8.8 difficulty-to-weight scoring for CPU scratchpad and ZK-fold shares.

use xcr_primitives::Hash32;

use crate::difficulty::{digest_difficulty_q8, extract_post_one_frac8};
use crate::share::{ComputeShare, DIFFICULTY_Q8_ONE_BIT, WorkProof};
use crate::vm::PoncVmConfig;

/// Maximum leading-zero shift (`108` bits) applied when computing un-normalized physical hash
/// work in `u128`, giving `2^108` expected hashes with `>= 20` bits of headroom for memory
/// scaling and multi-century accumulation without overflow.
pub const MAX_PHYSICAL_WORK_ZERO_BITS: u32 = 108;

/// Canonical per-share leading-zero shift used by both [`physical_cpu_digest_work_u128`] and
/// [`max_epoch_physical_work_u128`] so seal-chain work ceiling verification NEVER rejects a
/// legitimate lucky share with `z in 106..=108` (`S2-2.2`).
pub const MAX_EPOCH_PHYSICAL_WORK_PER_SHARE_BITS: u32 = MAX_PHYSICAL_WORK_ZERO_BITS;

/// Memory scaling factor `max(1, floor(scratchpad_bytes / 1 MiB))` for `vm_config`.
#[inline]
#[must_use]
pub const fn ponc_vm_mem_mib_factor(vm_config: &PoncVmConfig) -> u128 {
    let scratchpad_bytes = (vm_config.scratchpad_words as u128).saturating_mul(8);
    let raw_mib = scratchpad_bytes / (1024 * 1024);
    if raw_mib < 1 { 1 } else { raw_mib }
}

/// Canonical hard physical upper bound on the un-normalized PoNC work (`u128`) a single epoch
/// seal with at most `max_shares` shares may legitimately produce (`S2-2.2`):
///
/// `max_shares * 2^MAX_EPOCH_PHYSICAL_WORK_PER_SHARE_BITS * max(1, mem_mib_factor)`.
///
/// For `512` shares at Mainnet `2 MiB` scratchpad (`mem_mib_factor = 2`), this equals
/// `512 * 2^108 * 2 = 2^118 << u128::MAX`, aligning `xcr-epoch-kernel::seal_chain` with
/// [`physical_cpu_digest_work_u128`] so a lucky `z in 106..=108` share is never falsely rejected
/// while forged `u128::MAX` work jumps are still unconditionally blocked.
#[inline]
#[must_use]
pub const fn max_epoch_physical_work_u128(max_shares: u128, mem_mib_factor: u128) -> u128 {
    let mem = if mem_mib_factor < 1 {
        1
    } else {
        mem_mib_factor
    };
    max_shares
        .saturating_mul(1u128 << MAX_EPOCH_PHYSICAL_WORK_PER_SHARE_BITS)
        .saturating_mul(mem)
}

/// Convenience wrapper computing [`max_epoch_physical_work_u128`] directly from `vm_config`.
#[inline]
#[must_use]
pub const fn max_epoch_physical_work_for_vm_u128(
    max_shares: u128,
    vm_config: &PoncVmConfig,
) -> u128 {
    max_epoch_physical_work_u128(max_shares, ponc_vm_mem_mib_factor(vm_config))
}

/// Computes the un-normalized **physical expected hash work** (`E[hashes] * mem_mib_factor`) of a
/// `CpuVm` digest, NEVER dividing by `2^base_z` (`[C-03]`):
///
/// $$\text{physical\_work} = \left\lfloor \frac{256 \cdot 2^{\min(z,\,108)}}{\text{denom}} \right\rfloor \cdot \max\!\left(1,\,\left\lfloor \frac{\text{scratchpad\_bytes}}{1\text{ MiB}} \right\rfloor\right)$$
///
/// where `z = digest.leading_zeros()` and `denom in [256, 511]` is the exact 8-bit sub-bit
/// mantissa. Because this metric is invariant to the epoch's `weight_base_q8` / silence decay, a
/// silence-decayed attacker fork with `16,384x` less physical work can never overtake honest
/// Mainnet in fork choice.
#[must_use]
pub fn physical_cpu_digest_work_u128(digest: &Hash32, vm_config: &PoncVmConfig) -> u128 {
    let raw_z = digest.leading_zeros();
    let z = raw_z.min(MAX_PHYSICAL_WORK_ZERO_BITS);
    // DA-P3-7: Pin `denom = 256` whenever `raw_z` strictly exceeds the saturation cap so physical
    // work remains strictly monotonic across `z = cap` vs `z = cap + 1` regardless of `frac8`.
    let denom = if raw_z > MAX_PHYSICAL_WORK_ZERO_BITS {
        256u128
    } else {
        256u128.saturating_add(u128::from(extract_post_one_frac8(digest, raw_z)))
    };
    let expected_hashes = ((256u128) << z) / denom;
    let mem_mib_factor = ponc_vm_mem_mib_factor(vm_config);
    expected_hashes.saturating_mul(mem_mib_factor).max(1)
}

/// Computes the un-normalized physical PoNC work (`u128`) contributed by a single verified
/// [`ComputeShare`] toward chain fork-choice (`cumulative_ponc_work`, `[C-03]`).
///
/// Strictly counts memory-hard `WorkProof::CpuVm` shares; `RecursiveZkState`, `EdgeRelay`, and
/// retired `EarnOnlyCpu` shares contribute `0` physical PoNC fork-choice work so cheap or
/// non-memory-hard proofs can never hijack fork choice.
#[must_use]
pub fn physical_share_work_u128(share: &ComputeShare, vm_config: &PoncVmConfig) -> u128 {
    match &share.work {
        WorkProof::CpuVm { digest, .. } => physical_cpu_digest_work_u128(digest, vm_config),
        WorkProof::RecursiveZkState { .. }
        | WorkProof::EdgeRelay { .. }
        | WorkProof::EarnOnlyCpu { .. } => 0,
    }
}

#[must_use]
pub fn canonical_zk_share_weight(
    proof_digest: &Hash32,
    verified_tx_count: u32,
    min_zk_zero_bits: u32,
) -> u64 {
    if verified_tx_count == 0 {
        return 0;
    }
    let z = proof_digest.leading_zeros();
    if z < min_zk_zero_bits {
        return 0;
    }
    let raw_bonus_z = z.saturating_sub(min_zk_zero_bits);
    let bonus_z = raw_bonus_z.min(12);
    // DA-P3-7: Pin `denom = 256` above the 12-bit bonus saturation cap for strict monotonicity.
    let denom = if raw_bonus_z > 12 {
        256u128
    } else {
        256u128.saturating_add(u128::from(extract_post_one_frac8(proof_digest, z)))
    };
    let tx_factor =
        150u128.saturating_add(u128::from(verified_tx_count.min(10_000)).saturating_mul(8));
    let numer = tx_factor.saturating_mul(256u128) << bonus_z;
    u64::try_from((numer / denom).max(1)).unwrap_or(u64::MAX)
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest admitted under
/// `min_difficulty_q8` while normalizing excess zero bits relative to the epoch's undecayed
/// `weight_base_q8` (`(weight_base_q8 / 256).saturating_sub(10)`).
///
/// Decoupling the admission floor (`min_difficulty_q8`) from the weight-normalization baseline
/// (`weight_base_q8`) ensures that mid-epoch Dead-Man silence decay never multiplies an already-mined
/// digest's `verified_weight` by `2^k`, allowing pre-decay and post-decay shares to coexist cleanly
/// in one epoch seal (`C-4`). When silence decay admits a share with `z < base_z`, its weight
/// scales smoothly down by `2^-(base_z - z)` (floored at `1`) instead of collapsing all below-base
/// shares to the same `rel_z = 0` weight (`MED-06`).
#[must_use]
pub fn canonical_cpu_share_weight_at_q8_with_baseline(
    digest: &Hash32,
    min_difficulty_q8: u32,
    weight_base_q8: u32,
) -> u64 {
    if digest_difficulty_q8(digest) < min_difficulty_q8 {
        return 0;
    }
    let z = digest.leading_zeros();
    let base_z = (weight_base_q8 / DIFFICULTY_Q8_ONE_BIT).saturating_sub(10);
    if z >= base_z {
        let raw_rel_z = z.saturating_sub(base_z);
        let rel_z = raw_rel_z.min(36);
        // DA-P3-7: Pin `denom = 256` above the 36-bit saturation cap for strict monotonicity.
        let denom = if raw_rel_z > 36 {
            256u128
        } else {
            256u128.saturating_add(u128::from(extract_post_one_frac8(digest, z)))
        };
        let numer = (100u128 * 256u128) << rel_z;
        u64::try_from((numer / denom).max(1)).unwrap_or(u64::MAX)
    } else {
        let denom = 256u128.saturating_add(u128::from(extract_post_one_frac8(digest, z)));
        let deficit = base_z.saturating_sub(z);
        if deficit >= 64 {
            1
        } else {
            let shifted_denom = denom.checked_shl(deficit).unwrap_or(u128::MAX);
            u64::try_from(((100u128 * 256u128) / shifted_denom).max(1)).unwrap_or(u64::MAX)
        }
    }
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest against a
/// fractional `Q8.8` difficulty floor (`min_difficulty_q8`), normalizing excess zero bits relative
/// to `(min_difficulty_q8 / 256).saturating_sub(10)` so century-scale difficulty growth beyond 36
/// leading zero bits never hits a flat ceiling or overflows `u64`.
///
/// For `min_difficulty_q8 == min_zero_bits * 256` with `min_zero_bits <= 10` and `z < 64`, this
/// produces bit-for-bit identical weights to [`canonical_cpu_share_weight`].
#[must_use]
pub fn canonical_cpu_share_weight_at_q8(digest: &Hash32, min_difficulty_q8: u32) -> u64 {
    canonical_cpu_share_weight_at_q8_with_baseline(digest, min_difficulty_q8, min_difficulty_q8)
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest.
///
/// Uses the exact leading-zero count `z` plus an 8-bit sub-bit mantissa (`denom in [256, 511]`)
/// so share weight scales smoothly and strictly monotonically with hash difficulty (`E[W] ∝ Hashes`)
/// without discrete `2x` cliff jumps, and cannot be forged without computing `execute_ponc_vm`.
///
/// ```
/// use xcr_ponc::canonical_cpu_share_weight;
/// use xcr_primitives::Hash32;
///
/// let weak = Hash32([0xff; 32]);
/// let strong = Hash32([0x00; 32]);
/// assert!(canonical_cpu_share_weight(&strong, 0) > canonical_cpu_share_weight(&weak, 0));
/// assert_eq!(canonical_cpu_share_weight(&weak, 1), 0);
/// ```
#[must_use]
pub fn canonical_cpu_share_weight(digest: &Hash32, min_zero_bits: u32) -> u64 {
    canonical_cpu_share_weight_at_q8(digest, min_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT))
}

#[cfg(test)]
mod freeze_pins {
    use super::*;

    /// Absolute weight digests for the freeze suite: RecursiveZk enable must not redefine these.
    #[test]
    fn cpu_and_zk_weight_digests_are_pinned() {
        let zero = Hash32::ZERO;
        let ff = Hash32([0xff; 32]);
        let mut d24 = [0u8; 32];
        d24[3] = 0x80;
        let mut zk17 = [0u8; 32];
        zk17[2] = 0x80;
        assert_eq!(canonical_cpu_share_weight(&zero, 0), 6_871_947_673_600);
        assert_eq!(canonical_cpu_share_weight(&ff, 0), 50);
        assert_eq!(canonical_cpu_share_weight(&Hash32(d24), 10), 1_677_721_600);
        assert_eq!(canonical_zk_share_weight(&Hash32(zk17), 1, 6), 161_792);
        assert_eq!(canonical_zk_share_weight(&Hash32(zk17), 10, 6), 235_520);
    }

    #[test]
    fn max_epoch_physical_work_covers_all_lucky_shares_up_to_z108_without_overflow() {
        let laptop = PoncVmConfig::laptop_l3_profile();
        assert_eq!(ponc_vm_mem_mib_factor(&laptop), 2);
        let cap = max_epoch_physical_work_for_vm_u128(512, &laptop);
        assert_eq!(cap, max_epoch_physical_work_u128(512, 2));
        assert_eq!(cap, 1u128 << 118);
        assert!(cap < u128::MAX);

        // Even 512 maximally lucky shares at z = 106, 107, 108, or 256 fit <= cap.
        for z in [106usize, 107, 108] {
            let mut bytes = [0u8; 32];
            bytes[z >> 3] = 1u8 << (7 - (z & 7));
            let single = physical_cpu_digest_work_u128(&Hash32(bytes), &laptop);
            assert!(
                single.saturating_mul(512) <= cap,
                "512 shares at z={z} must fit within max_epoch_physical_work_u128"
            );
        }
        let max_single = physical_cpu_digest_work_u128(&Hash32::ZERO, &laptop);
        assert_eq!(max_single, (1u128 << 108) * 2);
        assert_eq!(max_single * 512, cap);
    }

    /// Constructs a Hash32 with exact leading zero bit count `z` (`0..=240`) and exact 8-bit
    /// post-one mantissa `frac8` (`0..=255`).
    fn digest_with_zeros_and_frac8(z: u32, frac8: u8) -> Hash32 {
        let mut bytes = [0u8; 32];
        let mut set_bit = |bit_idx: u32| {
            let byte_idx = (bit_idx / 8) as usize;
            let bit_in_byte = 7 - (bit_idx % 8);
            bytes[byte_idx] |= 1u8 << bit_in_byte;
        };
        set_bit(z);
        for i in 0..8u32 {
            if (frac8 >> (7 - i)) & 1 == 1 {
                set_bit(z + 1 + i);
            }
        }
        let h = Hash32(bytes);
        assert_eq!(h.leading_zeros(), z);
        assert_eq!(extract_post_one_frac8(&h, z), u32::from(frac8));
        h
    }

    /// `DA-P3-7` / `TG-6`: Physical work, ZK share weight, and CPU share weight must remain
    /// strictly monotonic across the saturation boundary (`z = cap` vs `z = cap + 1`) for both
    /// `frac8 = 0` and `frac8 = 255`.
    #[test]
    fn da_p3_7_share_weights_are_monotonic_across_saturation_caps() {
        let laptop = PoncVmConfig::laptop_l3_profile();

        // 1. `physical_cpu_digest_work_u128` across `MAX_PHYSICAL_WORK_ZERO_BITS` (108).
        let phys_cap_f255 = physical_cpu_digest_work_u128(
            &digest_with_zeros_and_frac8(MAX_PHYSICAL_WORK_ZERO_BITS, 255),
            &laptop,
        );
        let phys_cap_f0 = physical_cpu_digest_work_u128(
            &digest_with_zeros_and_frac8(MAX_PHYSICAL_WORK_ZERO_BITS, 0),
            &laptop,
        );
        let phys_over_f255 = physical_cpu_digest_work_u128(
            &digest_with_zeros_and_frac8(MAX_PHYSICAL_WORK_ZERO_BITS + 1, 255),
            &laptop,
        );
        let phys_over_f0 = physical_cpu_digest_work_u128(
            &digest_with_zeros_and_frac8(MAX_PHYSICAL_WORK_ZERO_BITS + 1, 0),
            &laptop,
        );
        assert!(phys_cap_f255 < phys_cap_f0);
        assert_eq!(phys_over_f255, phys_cap_f0);
        assert_eq!(phys_over_f0, phys_cap_f0);
        assert!(phys_over_f255 >= phys_cap_f0);

        // 2. `canonical_zk_share_weight` across `bonus_z = 12` vs `13`.
        let min_zk = 6u32;
        let zk_cap_f255 =
            canonical_zk_share_weight(&digest_with_zeros_and_frac8(min_zk + 12, 255), 50, min_zk);
        let zk_cap_f0 =
            canonical_zk_share_weight(&digest_with_zeros_and_frac8(min_zk + 12, 0), 50, min_zk);
        let zk_over_f255 =
            canonical_zk_share_weight(&digest_with_zeros_and_frac8(min_zk + 13, 255), 50, min_zk);
        let zk_over_f0 =
            canonical_zk_share_weight(&digest_with_zeros_and_frac8(min_zk + 13, 0), 50, min_zk);
        assert!(zk_cap_f255 < zk_cap_f0);
        assert_eq!(zk_over_f255, zk_cap_f0);
        assert_eq!(zk_over_f0, zk_cap_f0);
        assert!(zk_over_f255 >= zk_cap_f0);

        // 3. `canonical_cpu_share_weight_at_q8_with_baseline` across `rel_z = 36` vs `37`.
        let base_q8 = 20 * DIFFICULTY_Q8_ONE_BIT; // base_z = 10
        let base_z = 10u32;
        let cpu_cap_f255 = canonical_cpu_share_weight_at_q8_with_baseline(
            &digest_with_zeros_and_frac8(base_z + 36, 255),
            base_q8,
            base_q8,
        );
        let cpu_cap_f0 = canonical_cpu_share_weight_at_q8_with_baseline(
            &digest_with_zeros_and_frac8(base_z + 36, 0),
            base_q8,
            base_q8,
        );
        let cpu_over_f255 = canonical_cpu_share_weight_at_q8_with_baseline(
            &digest_with_zeros_and_frac8(base_z + 37, 255),
            base_q8,
            base_q8,
        );
        let cpu_over_f0 = canonical_cpu_share_weight_at_q8_with_baseline(
            &digest_with_zeros_and_frac8(base_z + 37, 0),
            base_q8,
            base_q8,
        );
        assert!(cpu_cap_f255 < cpu_cap_f0);
        assert_eq!(cpu_over_f255, cpu_cap_f0);
        assert_eq!(cpu_over_f0, cpu_cap_f0);
        assert!(cpu_over_f255 >= cpu_cap_f0);
    }
}
