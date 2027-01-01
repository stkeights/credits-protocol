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

//! The PoNC work function: the small virtual machine a share's proof of work runs.

use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::blake2b::blake2b_512;
use xcr_crypto::domain_hash;
use xcr_primitives::{Address, EpochId, Hash32};

/// Caller-owned reusable PoNC VM scratchpad avoiding per-hash heap allocations and forbidding
/// global `thread_local!` state inside `xcr-protocol`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoncScratchpad {
    buf: Vec<u64>,
}

impl PoncScratchpad {
    /// Allocates a scratchpad sized for `cfg.normalized_scratchpad_words()`.
    #[must_use]
    pub fn for_config(cfg: &PoncVmConfig) -> Self {
        Self {
            buf: vec![0u64; cfg.normalized_scratchpad_words()],
        }
    }

    /// Ensures the internal buffer holds at least `words` `u64` entries and returns `&mut [u64]`.
    pub fn as_mut_slice_for(&mut self, words: usize) -> &mut [u64] {
        if self.buf.len() < words {
            self.buf.resize(words, 0);
        }
        &mut self.buf[..words]
    }
}

/// Upper cap on `PoncVmConfig::scratchpad_words` before `.next_power_of_two()` (fits on 32-bit
/// and 64-bit targets without overflow).
pub const MAX_PONC_SCRATCHPAD_WORDS: usize = 1 << 30;

/// Memory-hard CPU virtual machine profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoncVmConfig {
    pub scratchpad_words: usize,
    pub rounds: u32,
}

impl PoncVmConfig {
    /// Production laptop/desktop L3-cache profile (`2 MiB = 262,144 u64 words`).
    pub const fn laptop_l3_profile() -> Self {
        Self {
            scratchpad_words: 262_144,
            rounds: 4_096,
        }
    }

    /// Fast deterministic devnet / CI test profile (`32 KiB = 4,096 u64 words`).
    pub const fn devnet_profile() -> Self {
        Self {
            scratchpad_words: 4_096,
            rounds: 256,
        }
    }

    /// Returns the bounded power-of-two scratchpad length (`64..=MAX_PONC_SCRATCHPAD_WORDS`)
    /// so untrusted or extreme configs can never overflow `.next_power_of_two()` or panic.
    #[inline]
    pub const fn normalized_scratchpad_words(&self) -> usize {
        let clamped = if self.scratchpad_words < 64 {
            64
        } else if self.scratchpad_words > MAX_PONC_SCRATCHPAD_WORDS {
            MAX_PONC_SCRATCHPAD_WORDS
        } else {
            self.scratchpad_words
        };
        clamped.next_power_of_two()
    }
}

/// Executes the memory-hard randomized CPU virtual machine over a caller-supplied `scratchpad`
/// (`scratchpad.len() >= cfg.normalized_scratchpad_words()`) with zero allocations.
pub fn execute_ponc_vm_with_buf(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    cfg: &PoncVmConfig,
    scratchpad: &mut [u64],
) -> Hash32 {
    let words = cfg.normalized_scratchpad_words();
    if scratchpad.len() < words {
        let mut fallback = vec![0u64; words];
        return execute_ponc_vm_core(
            epoch_seed,
            worker,
            nonce,
            signal_bits,
            cfg.rounds,
            &mut fallback,
        );
    }
    execute_ponc_vm_core(
        epoch_seed,
        worker,
        nonce,
        signal_bits,
        cfg.rounds,
        &mut scratchpad[..words],
    )
}

/// Domain tag mixing an optional Phase-2 decentralized self-update `release_digest` directly into
/// PoNC CPU VM scratchpad seeding and finalization (`EX-03`, `S2-4.1`). Only applied when
/// `release_digest.is_some()`, preserving `None` digests bit-for-bit.
pub const PONC_RELEASE_DIGEST_DOMAIN: &str = "XCR.PONC.RELEASE_DIGEST.V1";

pub(crate) fn execute_ponc_vm_core(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    rounds: u32,
    pad: &mut [u64],
) -> Hash32 {
    execute_ponc_vm_core_ext(epoch_seed, worker, nonce, 0, signal_bits, None, rounds, pad)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_ponc_vm_core_ext(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    extra_nonce: u64,
    signal_bits: u32,
    release_digest: Option<&Hash32>,
    rounds: u32,
    pad: &mut [u64],
) -> Hash32 {
    let mask = pad.len() - 1;
    let nonce_bytes = nonce.to_le_bytes();
    // The upgrade signal bits are part of the work, so no relaying node can change them.
    let signal_bytes = signal_bits.to_le_bytes();
    let extra_bytes = extra_nonce.to_le_bytes();
    let base_init = if extra_nonce == 0 {
        domain_hash(
            "XCR.PONC.SCRATCH.V2",
            &[
                epoch_seed.as_bytes(),
                worker.as_bytes(),
                &nonce_bytes,
                &signal_bytes,
            ],
        )
    } else {
        domain_hash(
            "XCR.PONC.SCRATCH.V2",
            &[
                epoch_seed.as_bytes(),
                worker.as_bytes(),
                &nonce_bytes,
                &signal_bytes,
                &extra_bytes,
            ],
        )
    };
    let init = match release_digest {
        None => base_init,
        Some(rd) => domain_hash(
            PONC_RELEASE_DIGEST_DOMAIN,
            &[b"SCRATCH", base_init.as_bytes(), rd.as_bytes()],
        ),
    };

    #[inline]
    fn read_le_u64_8(bytes: &[u8], offset: usize) -> u64 {
        let mut buf = [0u8; 8];
        if let Some(chunk) = bytes.get(offset..offset.saturating_add(8)) {
            buf.copy_from_slice(chunk);
        }
        u64::from_le_bytes(buf)
    }

    let mut s0 = read_le_u64_8(&init.0, 0);
    let mut s1 = read_le_u64_8(&init.0, 8) | 1;
    let mut s2 = read_le_u64_8(&init.0, 16);
    let mut s3 = read_le_u64_8(&init.0, 24) | 1;

    // Fill memory-hard scratchpad with non-linear ARX + multiply expansion.
    for slot in pad.iter_mut() {
        s0 = s0.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(s1);
        s1 = s1.rotate_left(17) ^ s2;
        s2 = s2.wrapping_add(s3).rotate_left(31);
        s3 = s3.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ s0;
        *slot = s0 ^ s2;
    }

    // Full-scratchpad data-dependent pseudo-random mixing pass (`CONS-10`): every slot mixes with
    // a pseudo-random distant slot across the 2 MiB buffer so `O(1)` register-checkpoint TMTO
    // recomputation on GPUs/ASICs blows up exponentially in depth while staying < 1 ms on L3 CPUs.
    let mut mix = s1 ^ s3 ^ nonce ^ extra_nonce;
    for i in 0..pad.len() {
        let ref_idx = (mix.rotate_right(19) as usize) & mask;
        let ref_word = pad[ref_idx];
        let cur = pad[i];
        mix = mix
            .wrapping_mul(0xd134_2543_de82_ef95)
            .wrapping_add(cur ^ ref_word.rotate_left(29));
        pad[i] = cur.wrapping_add(mix) ^ ref_word;
    }

    // Data-dependent CPU execution rounds (models RandomX-class cache + ALU dependency chains).
    let mut acc_a = s0 ^ mix ^ nonce ^ extra_nonce;
    let mut acc_b = s1.wrapping_add(nonce).wrapping_add(extra_nonce);
    for r in 0..rounds {
        let idx_a = (acc_a as usize) & mask;
        let mem_a = pad[idx_a];
        // Branch/mux pattern favoring superscalar CPU branch predictors over fixed ASIC pipelines.
        let branch_adj = if (mem_a & 0b101) == 0b101 {
            acc_b.rotate_left(13).wrapping_mul(0x94d0_49bb_1331_11eb)
        } else {
            acc_b.wrapping_add(mem_a ^ (r as u64))
        };
        acc_a = acc_a.wrapping_mul(mem_a | 1).rotate_left(23) ^ branch_adj;
        let idx_b = (acc_a.rotate_right(11) as usize) & mask;
        let mem_b = pad[idx_b];
        acc_b = acc_b.wrapping_add(mem_b) ^ acc_a;
        pad[idx_b] = mem_b.wrapping_add(acc_a);
        pad[idx_a] = mem_a ^ acc_b;
    }

    let fold_a = pad[(acc_a as usize) & mask];
    let fold_b = pad[(acc_b as usize) & mask];
    let base_final = if extra_nonce == 0 {
        domain_hash(
            "XCR.PONC.FINAL.V2",
            &[
                epoch_seed.as_bytes(),
                worker.as_bytes(),
                &nonce_bytes,
                &signal_bytes,
                &acc_a.to_le_bytes(),
                &acc_b.to_le_bytes(),
                &fold_a.to_le_bytes(),
                &fold_b.to_le_bytes(),
            ],
        )
    } else {
        domain_hash(
            "XCR.PONC.FINAL.V2",
            &[
                epoch_seed.as_bytes(),
                worker.as_bytes(),
                &nonce_bytes,
                &signal_bytes,
                &acc_a.to_le_bytes(),
                &acc_b.to_le_bytes(),
                &fold_a.to_le_bytes(),
                &fold_b.to_le_bytes(),
                &extra_bytes,
            ],
        )
    };
    match release_digest {
        None => base_final,
        Some(rd) => domain_hash(
            PONC_RELEASE_DIGEST_DOMAIN,
            &[b"FINAL", base_final.as_bytes(), rd.as_bytes()],
        ),
    }
}

/// Executes the memory-hard randomized CPU virtual machine over a full 128-bit nonce space
/// (`nonce = nonce_128 as u64`, `extra_nonce = (nonce_128 >> 64) as u64`) with optional
/// `release_digest` bound into scratchpad seeding and finalization (`EX-03`, `S2-2.3`, `S2-4.1`),
/// using a caller-supplied `scratchpad` buffer. Bit-identical to [`execute_ponc_vm_128_with_buf`]
/// whenever `release_digest.is_none()`.
pub fn execute_ponc_vm_128_with_buf_and_release_digest(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce_128: u128,
    signal_bits: u32,
    release_digest: Option<&Hash32>,
    cfg: &PoncVmConfig,
    scratchpad: &mut [u64],
) -> Hash32 {
    let nonce = nonce_128 as u64;
    let extra_nonce = (nonce_128 >> 64) as u64;
    let words = cfg.normalized_scratchpad_words();
    if scratchpad.len() < words {
        let mut fallback = vec![0u64; words];
        return execute_ponc_vm_core_ext(
            epoch_seed,
            worker,
            nonce,
            extra_nonce,
            signal_bits,
            release_digest,
            cfg.rounds,
            &mut fallback,
        );
    }
    execute_ponc_vm_core_ext(
        epoch_seed,
        worker,
        nonce,
        extra_nonce,
        signal_bits,
        release_digest,
        cfg.rounds,
        &mut scratchpad[..words],
    )
}

/// Executes the memory-hard randomized CPU virtual machine over a full 128-bit nonce space
/// (`nonce = nonce_128 as u64`, `extra_nonce = (nonce_128 >> 64) as u64`) using a caller-supplied
/// `scratchpad` buffer (`S2-2.3`). Bit-identical to [`execute_ponc_vm_with_buf`] when
/// `nonce_128 <= u64::MAX`.
pub fn execute_ponc_vm_128_with_buf(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce_128: u128,
    signal_bits: u32,
    cfg: &PoncVmConfig,
    scratchpad: &mut [u64],
) -> Hash32 {
    execute_ponc_vm_128_with_buf_and_release_digest(
        epoch_seed,
        worker,
        nonce_128,
        signal_bits,
        None,
        cfg,
        scratchpad,
    )
}

/// Executes the memory-hard randomized CPU virtual machine over a full 128-bit nonce space with
/// optional `release_digest` bound into the PoNC work (`EX-03`, `S2-4.1`), using a caller-owned
/// [`PoncScratchpad`].
pub fn execute_ponc_vm_128_with_scratchpad_and_release_digest(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce_128: u128,
    signal_bits: u32,
    release_digest: Option<&Hash32>,
    cfg: &PoncVmConfig,
    scratchpad: &mut PoncScratchpad,
) -> Hash32 {
    let words = cfg.normalized_scratchpad_words();
    let buf = scratchpad.as_mut_slice_for(words);
    execute_ponc_vm_core_ext(
        epoch_seed,
        worker,
        nonce_128 as u64,
        (nonce_128 >> 64) as u64,
        signal_bits,
        release_digest,
        cfg.rounds,
        buf,
    )
}

/// Executes the memory-hard randomized CPU virtual machine over a full 128-bit nonce space
/// using a caller-owned [`PoncScratchpad`] (`S2-2.3`). Bit-identical to
/// [`execute_ponc_vm_with_scratchpad`] when `nonce_128 <= u64::MAX`.
pub fn execute_ponc_vm_128_with_scratchpad(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce_128: u128,
    signal_bits: u32,
    cfg: &PoncVmConfig,
    scratchpad: &mut PoncScratchpad,
) -> Hash32 {
    execute_ponc_vm_128_with_scratchpad_and_release_digest(
        epoch_seed,
        worker,
        nonce_128,
        signal_bits,
        None,
        cfg,
        scratchpad,
    )
}

/// Executes the memory-hard randomized CPU virtual machine over a full 128-bit nonce space with
/// optional `release_digest` bound into scratchpad seeding and finalization (`EX-03`, `S2-4.1`).
/// Bit-identical to [`execute_ponc_vm_128`] whenever `release_digest.is_none()`.
pub fn execute_ponc_vm_128_with_release_digest(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce_128: u128,
    signal_bits: u32,
    release_digest: Option<&Hash32>,
    cfg: &PoncVmConfig,
) -> Hash32 {
    let words = cfg.normalized_scratchpad_words();
    let mut buf = vec![0u64; words];
    execute_ponc_vm_core_ext(
        epoch_seed,
        worker,
        nonce_128 as u64,
        (nonce_128 >> 64) as u64,
        signal_bits,
        release_digest,
        cfg.rounds,
        &mut buf[..words],
    )
}

/// Executes the memory-hard randomized CPU virtual machine over a full 128-bit nonce space
/// (`S2-2.3`). Bit-identical to [`execute_ponc_vm`] when `nonce_128 <= u64::MAX`.
pub fn execute_ponc_vm_128(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce_128: u128,
    signal_bits: u32,
    cfg: &PoncVmConfig,
) -> Hash32 {
    execute_ponc_vm_128_with_release_digest(epoch_seed, worker, nonce_128, signal_bits, None, cfg)
}

/// Executes the memory-hard randomized CPU virtual machine using a caller-owned
/// [`PoncScratchpad`] with zero per-hash heap allocations and zero global mutable state.
pub fn execute_ponc_vm_with_scratchpad(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    cfg: &PoncVmConfig,
    scratchpad: &mut PoncScratchpad,
) -> Hash32 {
    let words = cfg.normalized_scratchpad_words();
    let buf = scratchpad.as_mut_slice_for(words);
    execute_ponc_vm_core(epoch_seed, worker, nonce, signal_bits, cfg.rounds, buf)
}

/// Executes the memory-hard randomized CPU virtual machine over a fresh scratchpad buffer.
/// Hot mining loops should reuse [`PoncScratchpad`] via [`execute_ponc_vm_with_scratchpad`] or
/// [`execute_ponc_vm_with_buf`] to avoid repeated `2 MiB` heap allocations.
pub fn execute_ponc_vm(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    cfg: &PoncVmConfig,
) -> Hash32 {
    let words = cfg.normalized_scratchpad_words();
    let mut buf = vec![0u64; words];
    execute_ponc_vm_core(
        epoch_seed,
        worker,
        nonce,
        signal_bits,
        cfg.rounds,
        &mut buf[..words],
    )
}

// ============================================================================================== //
// W-01: Growing-Dataset CpuVm v2 with Asymmetric Fast Light Verification                        //
// ============================================================================================== //

/// Byte width of each cache and dataset item in `CpuVm v2` (64 bytes = 512 bits).
pub const CPU_VM_V2_ITEM_BYTES: usize = 64;
/// Mainnet v2 verification cache size: `16 MiB` (`262,144` × 64-byte items).
pub const CPU_VM_V2_MAINNET_CACHE_ITEMS: usize = 262_144;
/// Mainnet v2 initial dataset size at epoch 0: `256 MiB` (`4,194,304` × 64-byte items).
pub const CPU_VM_V2_MAINNET_BASE_DATASET_ITEMS: usize = 4_194_304;
/// Mainnet v2 upper cap on dataset size: `8 GiB` (`134,217,728` × 64-byte items).
pub const CPU_VM_V2_MAINNET_MAX_DATASET_ITEMS: usize = 134_217_728;
/// Epoch interval between `+5%` dataset growth steps (`51,200` epochs ≈ 35.5 days at 60 s/epoch).
pub const CPU_VM_V2_GROWTH_PERIOD_EPOCHS: u64 = 51_200;
/// Mainnet v2 dataset lookups per hash evaluation (`K = 32`).
pub const CPU_VM_V2_MAINNET_ACCESSES: usize = 32;
/// Number of pseudo-random cache items mixed into each 64-byte dataset item.
pub const CPU_VM_V2_ITEM_PARENTS: usize = 4;
/// Devnet v2 cache size: `4 KiB` (`64` × 64-byte items).
pub const CPU_VM_V2_DEVNET_CACHE_ITEMS: usize = 64;
/// Devnet v2 dataset size: `32 KiB` (`512` × 64-byte items).
pub const CPU_VM_V2_DEVNET_DATASET_ITEMS: usize = 512;
/// Devnet v2 dataset lookups per hash evaluation (`K = 8`).
pub const CPU_VM_V2_DEVNET_ACCESSES: usize = 8;

/// Domain tag prefix for `CpuVm v2` epoch cache seeding.
const CPU_VM_V2_CACHE_DOMAIN: &[u8; 20] = b"XCR.PONC.V2.CACHE.V1";
/// Domain tag prefix for `CpuVm v2` initial mix hashing.
const CPU_VM_V2_HASH_DOMAIN: &[u8; 20] = b"XCR.PONC.V2.HASH0.V1";
/// Domain tag for the final 32-byte `CpuVm v2` digest.
pub const CPU_VM_V2_FINAL_DOMAIN: &str = "XCR.PONC.V2.FINAL.V1";

/// Growing-dataset `CpuVm v2` profile supporting asymmetric fast light verification (`W-01`).
///
/// Full miners materialize `dataset_items × 64 B` in RAM (or compute-cache it), while light
/// verifiers hold only `cache_items × 64 B` (`16 MiB` on Mainnet) and compute the `K = accesses`
/// touched 64-byte dataset items on-the-fly from 4 pseudo-random cache items via BLAKE2b-512.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuVmProfile {
    /// Number of 64-byte items in the epoch verification cache.
    pub cache_items: usize,
    /// Number of 64-byte items in the full epoch mining dataset.
    pub dataset_items: usize,
    /// Number of random dataset lookups `K` per hash evaluation.
    pub accesses: usize,
}

impl CpuVmProfile {
    /// Tiny deterministic devnet / unit-test profile (`cache = 4 KiB`, `dataset = 32 KiB`, `K = 8`).
    pub const fn devnet_profile() -> Self {
        Self {
            cache_items: CPU_VM_V2_DEVNET_CACHE_ITEMS,
            dataset_items: CPU_VM_V2_DEVNET_DATASET_ITEMS,
            accesses: CPU_VM_V2_DEVNET_ACCESSES,
        }
    }

    /// Mainnet `CpuVm v2` profile for `epoch`: `16 MiB` cache, dataset starting at `256 MiB` and
    /// growing `+5%` every `51,200` epochs (`size = size + size / 20`), capped at `8 GiB`, with
    /// `K = 32` dataset accesses per hash.
    pub const fn mainnet_v2(epoch: EpochId) -> Self {
        let periods = epoch.0 / CPU_VM_V2_GROWTH_PERIOD_EPOCHS;
        let mut items = CPU_VM_V2_MAINNET_BASE_DATASET_ITEMS as u64;
        let max_items = CPU_VM_V2_MAINNET_MAX_DATASET_ITEMS as u64;
        let mut i = 0u64;
        while i < periods && items < max_items {
            let next = items.saturating_add(items / 20);
            items = if next > max_items { max_items } else { next };
            i += 1;
        }
        Self {
            cache_items: CPU_VM_V2_MAINNET_CACHE_ITEMS,
            dataset_items: items as usize,
            accesses: CPU_VM_V2_MAINNET_ACCESSES,
        }
    }

    /// Cache size in bytes (`cache_items * 64`).
    #[inline]
    pub const fn cache_bytes(&self) -> u64 {
        (self.cache_items as u64) * (CPU_VM_V2_ITEM_BYTES as u64)
    }

    /// Dataset size in bytes (`dataset_items * 64`).
    #[inline]
    pub const fn dataset_bytes(&self) -> u64 {
        (self.dataset_items as u64) * (CPU_VM_V2_ITEM_BYTES as u64)
    }
}

/// Deterministically derives the `CpuVm v2` epoch verification cache (`cache_items` × 64 bytes)
/// from `epoch_seed` using sequential BLAKE2b-512 expansion followed by one RandMemoHash pass.
pub fn compute_epoch_cache(epoch_seed: &Hash32, cache_items: usize) -> Vec<[u8; 64]> {
    let n = cache_items.max(1);
    let mut cache = vec![[0u8; 64]; n];

    let mut seed_buf = [0u8; 52];
    seed_buf[..20].copy_from_slice(CPU_VM_V2_CACHE_DOMAIN);
    seed_buf[20..52].copy_from_slice(epoch_seed.as_bytes());
    cache[0] = blake2b_512(&seed_buf);

    for i in 1..n {
        cache[i] = blake2b_512(&cache[i - 1]);
    }

    // One RandMemoHash mixing pass so streaming cache items without holding the cache requires
    // repeated recomputation.
    for i in 0..n {
        let v = (u64::from_le_bytes([
            cache[i][0],
            cache[i][1],
            cache[i][2],
            cache[i][3],
            cache[i][4],
            cache[i][5],
            cache[i][6],
            cache[i][7],
        ]) % (n as u64)) as usize;
        let prev = cache[(i + n - 1) % n];
        let ref_item = cache[v];
        let mut xored = [0u8; 64];
        for j in 0..64 {
            xored[j] = prev[j] ^ ref_item[j];
        }
        cache[i] = blake2b_512(&xored);
    }

    cache
}

/// Computes a single 64-byte `CpuVm v2` dataset item `idx` on-the-fly from `4` pseudo-random
/// items of `cache` via BLAKE2b-512.
pub fn compute_dataset_item(cache: &[[u8; 64]], idx: usize) -> [u8; 64] {
    if cache.is_empty() {
        return [0u8; 64];
    }
    let n = cache.len();
    let mut seed_in = [0u8; 72];
    seed_in[..64].copy_from_slice(&cache[idx % n]);
    seed_in[64..72].copy_from_slice(&(idx as u64).to_le_bytes());
    let mut mix = blake2b_512(&seed_in);

    for r in 0..CPU_VM_V2_ITEM_PARENTS {
        let off = r * 8;
        let mut word_bytes = [0u8; 8];
        if let Some(chunk) = mix.get(off..off + 8) {
            word_bytes.copy_from_slice(chunk);
        }
        let word = u64::from_le_bytes(word_bytes);
        let parent_idx = (word % (n as u64)) as usize;
        let parent = &cache[parent_idx];
        for j in 0..64 {
            mix[j] ^= parent[j];
        }
        mix = blake2b_512(&mix);
    }

    mix
}

fn hash_v2_with<F>(
    profile: &CpuVmProfile,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    mut fetch_item: F,
) -> Hash32
where
    F: FnMut(usize) -> [u8; 64],
{
    let ds_len = profile.dataset_items.max(1);
    let nonce_le = nonce.to_le_bytes();
    let signal_le = signal_bits.to_le_bytes();
    let ds_le = (ds_len as u64).to_le_bytes();

    let mut init_buf = [0u8; 72];
    init_buf[..20].copy_from_slice(CPU_VM_V2_HASH_DOMAIN);
    init_buf[20..52].copy_from_slice(worker.as_bytes());
    init_buf[52..60].copy_from_slice(&nonce_le);
    init_buf[60..64].copy_from_slice(&signal_le);
    init_buf[64..72].copy_from_slice(&ds_le);
    let mut mix = blake2b_512(&init_buf);

    for k in 0..profile.accesses {
        let lane = (k % 8) * 8;
        let mut word_bytes = [0u8; 8];
        if let Some(chunk) = mix.get(lane..lane + 8) {
            word_bytes.copy_from_slice(chunk);
        }
        let word = u64::from_le_bytes(word_bytes);
        let idx = (word % (ds_len as u64)) as usize;
        let item = fetch_item(idx);
        for j in 0..64 {
            mix[j] ^= item[j];
        }
        mix = blake2b_512(&mix);
    }

    domain_hash(
        CPU_VM_V2_FINAL_DOMAIN,
        &[worker.as_bytes(), &nonce_le, &signal_le, &mix],
    )
}

/// Fail-closed digest (`0` leading zero bits) returned by [`hash_v2_light`] / [`hash_v2_full`] on
/// invalid or mismatched cache/dataset dimensions so malformed inputs can never produce a
/// 256-leading-zero `Hash32::ZERO` digest (`MED-05`).
pub const CPU_VM_V2_FAIL_CLOSED_DIGEST: Hash32 = Hash32([0xff; 32]);

/// Fallible version of [`hash_v2_light`], returning `None` if `cache` is empty,
/// `cache.len() != profile.cache_items`, or `profile.dataset_items == 0`.
pub fn try_hash_v2_light(
    cache: &[[u8; 64]],
    profile: &CpuVmProfile,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
) -> Option<Hash32> {
    if cache.is_empty() || cache.len() != profile.cache_items || profile.dataset_items == 0 {
        return None;
    }
    Some(hash_v2_with(profile, worker, nonce, signal_bits, |idx| {
        compute_dataset_item(cache, idx)
    }))
}

/// Evaluates `CpuVm v2` in **light-verifier** mode using only the epoch `cache`, computing the
/// `profile.accesses` touched 64-byte dataset items on-the-fly.
///
/// Fails closed to [`CPU_VM_V2_FAIL_CLOSED_DIGEST`] (`0` leading zero bits) if `cache` is empty
/// or does not match `profile.cache_items`.
pub fn hash_v2_light(
    cache: &[[u8; 64]],
    profile: &CpuVmProfile,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
) -> Hash32 {
    try_hash_v2_light(cache, profile, worker, nonce, signal_bits)
        .unwrap_or(CPU_VM_V2_FAIL_CLOSED_DIGEST)
}

/// Fallible version of [`hash_v2_full`], returning `None` if `dataset` is empty or
/// `dataset.len() != profile.dataset_items`.
pub fn try_hash_v2_full(
    dataset: &[[u8; 64]],
    profile: &CpuVmProfile,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
) -> Option<Hash32> {
    if dataset.is_empty() || dataset.len() != profile.dataset_items {
        return None;
    }
    Some(hash_v2_with(profile, worker, nonce, signal_bits, |idx| {
        dataset[idx]
    }))
}

/// Evaluates `CpuVm v2` in **full-miner** mode against a pre-materialized `dataset` slice
/// (`dataset[i] == compute_dataset_item(cache, i)`). Bit-identical to [`hash_v2_light`].
///
/// Fails closed to [`CPU_VM_V2_FAIL_CLOSED_DIGEST`] (`0` leading zero bits) if `dataset` is empty
/// or does not match `profile.dataset_items`.
pub fn hash_v2_full(
    dataset: &[[u8; 64]],
    profile: &CpuVmProfile,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
) -> Hash32 {
    try_hash_v2_full(dataset, profile, worker, nonce, signal_bits)
        .unwrap_or(CPU_VM_V2_FAIL_CLOSED_DIGEST)
}

/// Verifies a `CpuVm v2` digest in light mode without materializing the full dataset.
/// Returns `false` if `cache.len() != profile.cache_items`, `profile.dataset_items == 0`, or the
/// computed digest differs.
#[must_use]
pub fn verify_light(
    cache: &[[u8; 64]],
    profile: &CpuVmProfile,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    expected_digest: &Hash32,
) -> bool {
    try_hash_v2_light(cache, profile, worker, nonce, signal_bits)
        .is_some_and(|digest| &digest == expected_digest)
}
