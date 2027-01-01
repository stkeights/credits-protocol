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

//! Bounded, deterministic LRU cache for pre-expanded ML-DSA public keys
//! ([`PreparedMlDsaPublicKey`]).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local in-memory verification cache only; tuning capacity, eviction, or layout
//!   affects local CPU/RAM usage without altering verification outcomes or consensus state.
//!
//! Each pre-expanded ML-DSA-65 key occupies ~37 KB of NTT matrix `Â` and `t₁` polynomials.
//! Keeping it out of [`HybridKeyBundle`] prevents an unbounded RAM bomb when holding millions
//! of account bundles in state or mempool, while hot accounts and validators still enjoy ~3.5x
//! faster verification through a shared [`PreparedKeyCache`].
//!
//! Uses only `BTreeMap` and a monotonic `u64` access counter (no `HashMap`), guaranteeing
//! deterministic eviction and thread safety across shared `Arc<PreparedKeyCache>` handles.

#[cfg(feature = "std")]
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
#[cfg(feature = "std")]
use std::sync::Mutex;

use crate::hybrid::{HybridKeyBundle, HybridKeyBundle87};
use crate::ml_dsa::{ML_DSA_65, ML_DSA_87, MlDsaParams, PreparedMlDsaPublicKey};

/// Default maximum number of pre-expanded ML-DSA public keys retained by [`PreparedKeyCache`].
/// At ~37 KB per ML-DSA-65 entry, `4_096` entries bound cache memory to ~150 MiB.
pub const DEFAULT_PREPARED_KEY_CACHE_CAPACITY: usize = 4_096;

#[cfg(feature = "std")]
struct LruInner {
    capacity: usize,
    tick: u64,
    entries: BTreeMap<[u8; 32], (u64, Arc<PreparedMlDsaPublicKey>)>,
    order: BTreeMap<u64, [u8; 32]>,
}

#[cfg(feature = "std")]
impl LruInner {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    fn next_tick(&mut self) -> u64 {
        if self.tick == u64::MAX {
            self.entries.clear();
            self.order.clear();
            self.tick = 0;
        }
        self.tick += 1;
        self.tick
    }

    fn get(&mut self, key: &[u8; 32]) -> Option<Arc<PreparedMlDsaPublicKey>> {
        let old_tick = self.entries.get(key)?.0;
        let new_tick = self.next_tick();
        if let Some((slot_tick, value)) = self.entries.get_mut(key) {
            self.order.remove(&old_tick);
            *slot_tick = new_tick;
            self.order.insert(new_tick, *key);
            Some(Arc::clone(value))
        } else {
            None
        }
    }

    fn insert(
        &mut self,
        key: [u8; 32],
        value: Arc<PreparedMlDsaPublicKey>,
    ) -> Arc<PreparedMlDsaPublicKey> {
        if self.capacity == 0 {
            return value;
        }
        if let Some((old_tick, existing)) = self.entries.get(&key) {
            if existing.params() == value.params() {
                if let Some(hit) = self.get(&key) {
                    return hit;
                }
            } else {
                let old_tick = *old_tick;
                self.order.remove(&old_tick);
                self.entries.remove(&key);
            }
        }
        while self.entries.len() >= self.capacity {
            let Some((&oldest_tick, _)) = self.order.iter().next() else {
                break;
            };
            if let Some(evicted_key) = self.order.remove(&oldest_tick) {
                self.entries.remove(&evicted_key);
            }
        }
        let tick = self.next_tick();
        self.order.insert(tick, key);
        self.entries.insert(key, (tick, Arc::clone(&value)));
        value
    }
}

/// Thread-safe, bounded LRU cache of pre-expanded [`PreparedMlDsaPublicKey`] values keyed by
/// the 32-byte key-bundle commitment.
pub struct PreparedKeyCache {
    capacity: usize,
    #[cfg(feature = "std")]
    inner: Mutex<LruInner>,
}

impl Default for PreparedKeyCache {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for PreparedKeyCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedKeyCache")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

impl PreparedKeyCache {
    /// Creates a cache with [`DEFAULT_PREPARED_KEY_CACHE_CAPACITY`] entries.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_PREPARED_KEY_CACHE_CAPACITY)
    }

    /// Creates a cache retaining at most `capacity` prepared keys. A `capacity` of `0` disables
    /// caching and prepares keys directly on each call without storing them.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            #[cfg(feature = "std")]
            inner: Mutex::new(LruInner::new(capacity)),
        }
    }

    /// Maximum number of entries this cache will hold.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[cfg(feature = "std")]
    fn lock_inner(&self) -> std::sync::MutexGuard<'_, LruInner> {
        self.inner.lock().unwrap_or_else(|e| {
            let mut guard = e.into_inner();
            guard.entries.clear();
            guard.order.clear();
            guard
        })
    }

    /// Current number of cached entries (always `0` in `no_std` builds without a mutex).
    pub fn len(&self) -> usize {
        #[cfg(feature = "std")]
        {
            self.lock_inner().entries.len()
        }
        #[cfg(not(feature = "std"))]
        {
            0
        }
    }

    /// `true` when the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops all cached prepared keys (no-op in `no_std` builds).
    pub fn clear(&self) {
        #[cfg(feature = "std")]
        {
            let mut guard = self.lock_inner();
            guard.entries.clear();
            guard.order.clear();
        }
    }

    /// Returns the cached [`PreparedMlDsaPublicKey`] for `bundle`, or prepares and inserts it
    /// outside the mutex lock on a miss.
    pub fn get_or_prepare(&self, bundle: &HybridKeyBundle) -> Arc<PreparedMlDsaPublicKey> {
        #[allow(clippy::expect_used)]
        // INVARIANT: HybridKeyBundle validates ML-DSA-65 public key length on construction.
        self.get_or_prepare_raw(bundle.commitment().0, ML_DSA_65, bundle.ml_dsa_public_key())
            .expect("HybridKeyBundle enforces ML-DSA-65 public key length")
    }

    /// Returns the cached [`PreparedMlDsaPublicKey`] for an ML-DSA-87 [`HybridKeyBundle87`],
    /// preparing and inserting it outside the mutex lock on a miss.
    pub fn get_or_prepare87(&self, bundle: &HybridKeyBundle87) -> Arc<PreparedMlDsaPublicKey> {
        #[allow(clippy::expect_used)]
        // INVARIANT: HybridKeyBundle87 validates ML-DSA-87 public key length on construction.
        self.get_or_prepare_raw(bundle.commitment().0, ML_DSA_87, bundle.ml_dsa_public_key())
            .expect("HybridKeyBundle87 enforces ML-DSA-87 public key length")
    }

    /// Looks up `key` or prepares `pk` under `params` (outside the lock on a miss). Returns `None`
    /// only if `pk.len() != params.public_key_bytes`.
    pub(crate) fn get_or_prepare_raw(
        &self,
        #[allow(unused_variables)] key: [u8; 32],
        params: MlDsaParams,
        pk: &[u8],
    ) -> Option<Arc<PreparedMlDsaPublicKey>> {
        #[cfg(not(feature = "std"))]
        {
            params.prepare_public_key(pk).map(Arc::new)
        }
        #[cfg(feature = "std")]
        {
            if self.capacity == 0 {
                return params.prepare_public_key(pk).map(Arc::new);
            }
            {
                let mut guard = self.lock_inner();
                if let Some(hit) = guard.get(&key)
                    && hit.params() == params
                {
                    return Some(hit);
                }
            }
            let prepared = Arc::new(params.prepare_public_key(pk)?);
            let mut guard = self.lock_inner();
            Some(guard.insert(key, prepared))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Keypair, SignatureScheme};

    fn bundle(seed: u8) -> HybridKeyBundle {
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
            .hybrid_key_bundle()
            .unwrap()
            .clone()
    }

    #[test]
    fn lru_evicts_least_recently_used_and_respects_zero_capacity() {
        let b1 = bundle(1);
        let b2 = bundle(2);
        let b3 = bundle(3);

        let zero = PreparedKeyCache::with_capacity(0);
        let p = zero.get_or_prepare(&b1);
        assert_eq!(zero.len(), 0);
        assert!(zero.is_empty());
        assert_eq!(p.params().name, "ML-DSA-65");

        let cache = PreparedKeyCache::with_capacity(2);
        let p1 = cache.get_or_prepare(&b1);
        let _p2 = cache.get_or_prepare(&b2);
        assert_eq!(cache.len(), 2);
        // Touch b1 so b2 becomes least recently used.
        let p1_again = cache.get_or_prepare(&b1);
        assert!(Arc::ptr_eq(&p1, &p1_again));

        let _p3 = cache.get_or_prepare(&b3);
        assert_eq!(cache.len(), 2);
        // b1 is still cached; b2 was evicted.
        assert!(Arc::ptr_eq(&p1, &cache.get_or_prepare(&b1)));
        let p2_new = cache.get_or_prepare(&b2);
        assert_eq!(p2_new.params().name, "ML-DSA-65");
        assert_eq!(cache.len(), 2);

        cache.clear();
        assert!(cache.is_empty());
    }
}
