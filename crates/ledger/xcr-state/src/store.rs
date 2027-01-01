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

//! Storage batch types ([`BatchOp`], [`WriteBatch`]), retired legacy account index
//! registry stub ([`AccountIndexRegistry`]), canonical [`resolve_consensus_account_ref`], and
//! bounded LRU eviction tracking for uncommitted witness key bundles.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Consensus account resolution resolves strictly by canonical 32-byte
//!   [`Address`] ([`AccountRef::Hash32`]). [`AccountIndexRegistry`] and [`AccountRef::Index`] are
//!   permanently retired from consensus (`[E-03]`) so genesis replay and snapshot-synced nodes
//!   never diverge and `LedgerState` never accumulates ~120 GB RAM per 1B accounts.
//! - `[SAFE-LOCAL]`: `WriteBatch` and `KeyBundleLru` (uncommitted witness cache).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_codec::account_ref::AccountRef;
use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Hash32};

/// Maximum number of hybrid public-key bundles retained simultaneously in
/// [`crate::LedgerState::key_bundles`].
///
/// Key bundles are uncommitted witness-only caches (consensus commits only the 32-byte
/// `PublicKey::merkle_root` commitment), so evicting least-recently-used bundles never changes
/// `state_merkle_root()` while preventing unbounded RAM growth (~2.2 TB at 1B accounts).
pub const MAX_CACHED_KEY_BUNDLES: usize = 65_536;

/// One atomic key-value mutation inside a [`WriteBatch`] or [`crate::BlockStreamDiff`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// Ordered collection of atomic key-value mutations applied to a state backend.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteBatch {
    ops: Vec<BatchOp>,
}

impl WriteBatch {
    /// Creates an empty batch.
    #[inline]
    pub const fn new() -> Self {
        Self { ops: Vec::new() }
    }

    /// Appends a `Put(key, value)` operation.
    #[inline]
    pub fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.ops.push(BatchOp::Put(key, value));
    }

    /// Appends a `Delete(key)` operation.
    #[inline]
    pub fn delete(&mut self, key: Vec<u8>) {
        self.ops.push(BatchOp::Delete(key));
    }

    /// Returns the buffered operations in insertion order.
    #[inline]
    pub fn ops(&self) -> &[BatchOp] {
        &self.ops
    }

    /// Consumes the batch and returns its operations.
    #[inline]
    pub fn into_ops(self) -> Vec<BatchOp> {
        self.ops
    }

    /// Number of buffered operations.
    #[inline]
    pub const fn len(&self) -> usize {
        self.ops.len()
    }

    /// Returns `true` when the batch holds no operations.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Removes all buffered operations.
    #[inline]
    pub fn clear(&mut self) {
        self.ops.clear();
    }

    /// Computes a deterministic domain-separated digest over all operations in this batch.
    pub fn ops_hash(&self) -> Hash32 {
        batch_ops_hash(&self.ops)
    }
}

/// Computes a deterministic domain-separated commitment over a slice of [`BatchOp`]s.
pub fn batch_ops_hash(ops: &[BatchOp]) -> Hash32 {
    let mut encoded = Vec::with_capacity(8 + ops.len() * 16);
    encoded.extend_from_slice(&(ops.len() as u64).to_le_bytes());
    for op in ops {
        match op {
            BatchOp::Put(k, v) => {
                encoded.push(0);
                encoded.extend_from_slice(&(k.len() as u32).to_le_bytes());
                encoded.extend_from_slice(k);
                encoded.extend_from_slice(&(v.len() as u32).to_le_bytes());
                encoded.extend_from_slice(v);
            }
            BatchOp::Delete(k) => {
                encoded.push(1);
                encoded.extend_from_slice(&(k.len() as u32).to_le_bytes());
                encoded.extend_from_slice(k);
            }
        }
    }
    domain_hash("XCR.STORE.BATCH_OPS.V1", &[&encoded])
}

/// Pluggable key-value persistence trait for test state overlays.
#[cfg(test)]
pub trait StateStore {
    /// Looks up the raw bytes stored at `key`, if present.
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;
    /// Atomically applies every operation in `ops` in slice order.
    fn put_batch(&mut self, ops: &[BatchOp]);
}

/// Deterministic in-memory [`StateStore`] backed by a [`BTreeMap`], for unit tests.
#[cfg(test)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InMemoryStateStore(pub BTreeMap<Vec<u8>, Vec<u8>>);

#[cfg(test)]
impl InMemoryStateStore {
    /// Creates an empty in-memory store.
    #[inline]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }
}

#[cfg(test)]
impl StateStore for InMemoryStateStore {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key).cloned()
    }

    fn put_batch(&mut self, ops: &[BatchOp]) {
        for op in ops {
            match op {
                BatchOp::Put(k, v) => {
                    self.0.insert(k.clone(), v.clone());
                }
                BatchOp::Delete(k) => {
                    self.0.remove(k);
                }
            }
        }
    }
}

/// Resolves a compact [`AccountRef`] strictly by canonical 32-byte [`Address`].
///
/// [`AccountRef::Index`] is permanently retired from consensus (`[E-03]`) because dense local
/// indices are order-dependent, omitted from snapshots / `state_merkle_root()`, and pin ~120 GB
/// of unbounded RAM per 1B accounts. Every consensus caller must resolve exclusively through
/// canonical 32-byte addresses (`AccountRef::Hash32`).
#[inline]
pub const fn resolve_consensus_account_ref(account_ref: AccountRef) -> Option<Address> {
    match account_ref {
        AccountRef::Hash32(bytes) => Some(Address::from_bytes(bytes)),
        AccountRef::Index(_) => None,
    }
}

/// Permanently retired legacy `Address <-> u64` account index registry (`[E-03]`).
///
/// Retained as an always-empty compatibility stub on [`crate::LedgerState`] so downstream crates
/// compile cleanly during migration while guaranteeing:
/// - Zero RAM accumulation (assignments are strict no-ops returning `None`).
/// - Zero consensus dependence on local insertion order ([`Self::resolve`] unconditionally
///   rejects [`AccountRef::Index`] and resolves only canonical [`AccountRef::Hash32`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountIndexRegistry {
    pub next_index: u64,
    pub addr_to_index: BTreeMap<Address, u64>,
    pub index_to_addr: BTreeMap<u64, Address>,
}

impl AccountIndexRegistry {
    /// Creates an empty retired registry.
    #[inline]
    pub const fn new() -> Self {
        Self {
            next_index: 0,
            addr_to_index: BTreeMap::new(),
            index_to_addr: BTreeMap::new(),
        }
    }

    /// Retired no-op (`[E-03]`): never assigns or stores dense indices in consensus state.
    #[inline]
    pub fn get_or_assign(&mut self, _addr: Address) -> Option<u64> {
        None
    }

    /// Retired no-op (`[E-03]`): always returns `None`.
    #[inline]
    pub fn get_index(&self, _addr: &Address) -> Option<u64> {
        None
    }

    /// Retired no-op (`[E-03]`): always returns `None`.
    #[inline]
    pub fn get_addr(&self, _index: u64) -> Option<Address> {
        None
    }

    /// Resolves a compact [`AccountRef`] using consensus rules (`[E-03]`): accepts canonical
    /// [`AccountRef::Hash32`] and unconditionally rejects [`AccountRef::Index`].
    #[inline]
    pub fn resolve(&self, account_ref: AccountRef) -> Option<Address> {
        resolve_consensus_account_ref(account_ref)
    }

    /// Removes any manually populated entry for `addr` (no-op on an empty retired registry).
    #[inline]
    pub fn remove(&mut self, addr: &Address) {
        if let Some(idx) = self.addr_to_index.remove(addr) {
            self.index_to_addr.remove(&idx);
        }
    }

    /// Clears all entries and resets `next_index` to `0`.
    #[inline]
    pub fn clear(&mut self) {
        self.next_index = 0;
        self.addr_to_index.clear();
        self.index_to_addr.clear();
    }

    /// Number of indexed accounts (always `0` in consensus).
    #[inline]
    pub fn len(&self) -> usize {
        self.addr_to_index.len()
    }

    /// Returns `true` when no accounts have been indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.addr_to_index.is_empty()
    }
}

/// Deterministic `O(log N)` LRU recency tracker for uncommitted witness caches.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyBundleLru {
    tick: u64,
    last_used: BTreeMap<Address, u64>,
    order: BTreeSet<(u64, Address)>,
}

impl KeyBundleLru {
    /// Marks `addr` as most-recently-used.
    pub fn touch(&mut self, addr: Address) {
        if let Some(prev) = self.last_used.insert(addr, self.tick) {
            self.order.remove(&(prev, addr));
        }
        self.order.insert((self.tick, addr));
        self.tick = self.tick.wrapping_add(1);
    }

    /// Removes `addr` from recency tracking.
    pub fn remove(&mut self, addr: &Address) {
        if let Some(prev) = self.last_used.remove(addr) {
            self.order.remove(&(prev, *addr));
        }
    }

    /// Pops the least-recently-used address, if any.
    pub fn pop_lru(&mut self) -> Option<Address> {
        let (_, addr) = self.order.pop_first()?;
        self.last_used.remove(&addr);
        Some(addr)
    }

    /// Returns the current monotonic recency tick counter.
    #[inline]
    pub(crate) const fn current_tick(&self) -> u64 {
        self.tick
    }

    /// Restores the monotonic recency tick counter during undo rollback.
    #[inline]
    pub(crate) fn set_tick(&mut self, tick: u64) {
        self.tick = tick;
    }

    /// Returns the recorded recency tick for `addr`, if tracked.
    #[inline]
    pub(crate) fn last_used_tick(&self, addr: &Address) -> Option<u64> {
        self.last_used.get(addr).copied()
    }

    /// Returns up to `count` least-recently-used addresses excluding `skip`, without mutating the LRU.
    pub(crate) fn oldest_addrs_excluding(&self, count: usize, skip: &Address) -> Vec<Address> {
        self.order
            .iter()
            .filter_map(|&(_, addr)| (addr != *skip).then_some(addr))
            .take(count)
            .collect()
    }

    /// Restores `addr`'s exact recency entry (`Some(tick)` to reinstate, `None` to remove).
    pub(crate) fn restore_entry(&mut self, addr: Address, prev_tick: Option<u64>) {
        if let Some(cur) = self.last_used.remove(&addr) {
            self.order.remove(&(cur, addr));
        }
        if let Some(t) = prev_tick {
            self.last_used.insert(addr, t);
            self.order.insert((t, addr));
        }
    }

    /// Clears all recency tracking entries.
    pub fn clear(&mut self) {
        self.last_used.clear();
        self.order.clear();
        self.tick = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_store_and_write_batch_apply_atomically() {
        let mut store = InMemoryStateStore::new();
        let mut batch = WriteBatch::new();
        batch.put(b"a".to_vec(), b"1".to_vec());
        batch.put(b"b".to_vec(), b"2".to_vec());
        batch.delete(b"a".to_vec());
        assert_eq!(batch.len(), 3);
        let h1 = batch.ops_hash();
        store.put_batch(batch.ops());
        assert_eq!(store.get(b"a"), None);
        assert_eq!(store.get(b"b"), Some(b"2".to_vec()));
        assert_ne!(h1, Hash32::ZERO);
    }

    #[test]
    fn account_index_registry_is_permanently_retired_from_consensus() {
        let mut reg = AccountIndexRegistry::new();
        let a = Address::from_bytes([0x11; 32]);
        let b = Address::from_bytes([0x22; 32]);
        assert_eq!(reg.get_or_assign(a), None);
        assert_eq!(reg.get_or_assign(b), None);
        assert!(reg.is_empty());
        assert_eq!(reg.len(), 0);
        assert_eq!(reg.next_index, 0);
        assert_eq!(reg.get_index(&a), None);
        assert_eq!(reg.get_addr(0), None);
        // `AccountRef::Index` is unconditionally rejected; `Hash32` resolves directly.
        assert_eq!(reg.resolve(AccountRef::Index(0)), None);
        assert_eq!(reg.resolve(AccountRef::Index(1)), None);
        assert_eq!(
            reg.resolve(AccountRef::Hash32([0x33; 32])),
            Some(Address::from_bytes([0x33; 32]))
        );
        assert_eq!(resolve_consensus_account_ref(AccountRef::Index(42)), None);
        assert_eq!(
            resolve_consensus_account_ref(AccountRef::Hash32([0x44; 32])),
            Some(Address::from_bytes([0x44; 32]))
        );
    }

    #[test]
    fn key_bundle_lru_evicts_oldest_used() {
        let mut lru = KeyBundleLru::default();
        let a = Address::from_bytes([1; 32]);
        let b = Address::from_bytes([2; 32]);
        let c = Address::from_bytes([3; 32]);
        lru.touch(a);
        lru.touch(b);
        lru.touch(c);
        lru.touch(a);
        assert_eq!(lru.pop_lru(), Some(b));
        assert_eq!(lru.pop_lru(), Some(c));
        assert_eq!(lru.pop_lru(), Some(a));
        assert_eq!(lru.pop_lru(), None);
    }
}
