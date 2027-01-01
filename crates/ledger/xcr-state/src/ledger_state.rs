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

//! The ledger state every node holds, and builds only by applying records.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_contracts::restricted_keys::{AgentQuotaPolicy, MAX_AGENT_POLICIES_PER_ACCOUNT};
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_primitives::{Address, Amount, EpochId, Hash32, VaultState};

use crate::archival::{ArchivedAccountStub, ArchivedBatchRoot, RetiredEraRecord};
use crate::cancellable_sends::StoredCancellableSend;
use crate::cosigner_cancel::StoredCopilot;
use crate::family::{StoredLimitedKeyLimits, StoredLimitedKeySpend};
use crate::guardian::StoredGuardianKey;
use crate::inheritance::StoredLegacyState;
use crate::offline_allowances::StoredOfflineAllowance;
use crate::radix_merkle::RadixMerkleSet;
use crate::records::{
    BackupNoteFrontier384, HolderProposalSnapshot, PoolSunsetState, StoredAccount, StoredDeed,
    StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge, StoredHeldPayment,
    StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder, StoredPayChannel,
    StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::store::{AccountIndexRegistry, KeyBundleLru, MAX_CACHED_KEY_BUNDLES};

use crate::wal_record::MAX_SWAP_OFFERS;

/// Default retention ceiling for hot `miner_balances` entries before bounded dust/inactive
/// eviction runs (`S2-3.1`), preventing unbounded `112 GB` RAM growth at 1B miners.
pub const MAX_TRACKED_PROVEN_MINERS: usize = 1_048_576;

/// Snapshot chunk size for [`crate::WalRecord::RestoreFinalizedTxOrder`] (`1_024 * 40 + 5 = 40,965 B`,
/// keeping every snapshot frame well under `64 KiB` while preserving decode compatibility up to
/// [`crate::wal_record::MAX_FINALIZED_TX_ORDER_PER_RECORD`] = `8_192`).
pub const SNAPSHOT_FINALIZED_TX_ORDER_CHUNK: usize = 1_024;

/// Everything a node holds about the ledger: every account and contract, the totals, and the
/// state tree behind its root. Records change it only through [`LedgerState::apply_in_memory`],
/// so every node that applies the same records holds the same state.
#[derive(Clone)]
pub struct LedgerState {
    /// The seal whose operations are being applied ([`crate::WalRecord::OpenSeal`]): the day their
    /// spends are charged to and the epoch they show their owners alive at
    /// (`account_spending`). Not part of the state root: every seal sets it before it is used.
    pub seal_clock: Option<crate::account_spending::SealClock>,
    pub state_tree: RadixMerkleSet,
    pub accounts_total_bits: u128,
    pub stealth_utxos_total_bits: u128,
    pub miner_balances_total_bits: u128,
    pub locked_contracts_total_bits: u128,
    /// Exact locked state-rent bonds per canonical object ID (`[C-01]`), ensuring deletion refunds
    /// can never exceed the originally locked bond even when dynamic bond prices rise.
    pub state_bond_locks: BTreeMap<Hash32, u128>,
    /// Refund owner address bound to each locked state-rent bond `object_id` (`P-H02`), preventing
    /// unauthorized third parties from claiming another account's state-rent bond refund.
    pub state_bond_lock_owners: BTreeMap<Hash32, Address>,
    /// Cached sum of [`Self::state_bond_locks`] (also folded into [`Self::locked_contracts_total_bits`]).
    pub state_bonds_total_bits: u128,
    pub open_script_vaults_count: u64,
    pub max_order_seq: u64,
    pub latest_epoch: EpochId,
    /// `true` once at least one `RecordEpochSettlement` has been applied to this state, allowing
    /// genesis epoch `0` to settle on a fresh ledger while strictly rejecting duplicate epoch `0`.
    pub settled_any: bool,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    /// Supply floor in basis points of everything ever issued (`RuleSchedule::legacy_supply_floor_bps`).
    /// `0` means the network has no floor, and settlement burns are applied as they always were.
    /// Not part of the state root: the node copies it from the rule schedule before replay.
    pub legacy_supply_floor_bps: u16,
    /// First epoch at which `legacy_supply_floor_bps` is in force. Earlier settlements keep the
    /// pre-floor rules, so a log from before the floor still replays.
    pub legacy_supply_floor_from_epoch: u64,
    pub accounts: BTreeMap<Address, StoredAccount>,
    /// Uncommitted witness-only cache of published hybrid key bundles (D4), bounded to
    /// [`MAX_CACHED_KEY_BUNDLES`]. Consensus commits only the 32-byte `PublicKey::merkle_root`.
    pub key_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// LRU recency index keeping [`Self::key_bundles`] bounded without altering consensus state.
    pub key_bundle_lru: KeyBundleLru,
    /// Retired no-op legacy account index compatibility stub (`[E-03]`, always empty in consensus).
    pub account_index: AccountIndexRegistry,
    /// Activity-bucketed dormancy expiry index (`(tier, last_touched_epoch, address)`) enabling
    /// `O(k)` proportional archival selection without scanning active accounts (`[S2-CRIT-1]`).
    /// Tiers: `0 = empty (balance == 0)`, `1 = dust (0 < balance < DUST_ACCOUNT_THRESHOLD_BITS)`,
    /// `2 = funded (balance >= DUST_ACCOUNT_THRESHOLD_BITS)`. Query/archival index only (not a
    /// `state_tree` leaf).
    pub dormancy_index: BTreeSet<(u8, u64, Address)>,
    pub stealth_utxos: BTreeMap<Address, Amount>,
    pub miner_balances: BTreeMap<Address, Amount>,
    pub vaults: BTreeMap<Address, VaultState>,
    pub htlcs: BTreeMap<Hash32, StoredHtlc>,
    /// Active cross-chain atomic swap offers, keyed by `offer_id` (bounded to [`MAX_SWAP_OFFERS`]).
    pub swap_offers: BTreeMap<Hash32, AtomicSwapOffer>,
    pub pay_channels: BTreeMap<Hash32, StoredPayChannel>,
    pub script_vaults: BTreeMap<Hash32, StoredScriptVault>,
    pub session_states: BTreeMap<Hash32, StoredSessionState>,
    pub tokens: BTreeMap<Hash32, StoredToken>,
    pub asset_balances: BTreeMap<(Address, Hash32), u64>,
    pub group_pledges: BTreeMap<Hash32, StoredGroupPledge>,
    pub book_orders: BTreeMap<Hash32, StoredOrder>,
    /// Maintained `O(log N)` price-time index of active (open, `remaining_units > 0`) limit orders.
    /// Keyed by `(asset_id, is_bid, sort_price, seq_priority, order_id)` where `sort_price` is
    /// `u128::MAX - price_bits_per_unit` for bids (highest price first) and `price_bits_per_unit`
    /// for asks (lowest price first), so forward range scans yield exact price-time priority
    /// without scanning closed or other-asset orders. Query index only (not a state-root leaf).
    pub open_order_index: BTreeMap<(Hash32, bool, u128, u64, Hash32), ()>,
    pub handles: BTreeMap<String, StoredOnchainHandle>,
    /// `O(log N)` secondary index mapping each owner address to the `@name.xcr` handles it owns
    /// (`S3-07`), eliminating `O(|handles|)` full scans during key rotation.
    pub handles_by_owner: BTreeMap<Address, BTreeSet<String>>,
    pub(crate) handles_by_owner_indexed_count: usize,
    /// `O(log N)` incremental reference count of active non-address-keyed contract objects
    /// protecting each account from dormant archival (`S2-3.4`), eliminating `O(N_contracts)`
    /// full contract scans during archival sweeps.
    pub account_protection_refcount: BTreeMap<Address, u32>,
    pub(crate) account_protection_indexed_objects: usize,
    /// `O(log N)` incremental per-address total of XCR locked in open HTLCs, open payment
    /// channels, and open order-book bids (`S2-3.6`), eliminating quadratic handle-expiry scans.
    pub account_locked_contract_bits: BTreeMap<Address, u128>,
    pub(crate) account_locked_indexed_objects: usize,
    /// `O(log N + k)` secondary due-epoch indices for inheritance claims, finalizations, and
    /// cascading estate escrow windows (`S3-11`), plus an `O(k_cascaded)` index of already-cascaded
    /// estate escrows (`O(1)` when empty).
    pub legacy_claim_due_index: BTreeSet<(u64, Address)>,
    pub legacy_finalize_due_index: BTreeSet<(u64, Address)>,
    pub estate_escrow_due_index: BTreeSet<(u64, Address)>,
    pub cascaded_estate_escrows: BTreeSet<Address>,
    pub(crate) legacy_due_indexed_count: usize,
    pub(crate) estate_escrow_due_indexed_count: usize,
    /// `O(k_due)` secondary indices for settled-legacy compaction and late-inflow estate sweeps
    /// (`DA-P4-HIGH-04`):
    /// - `compactable_legacy_owners`: non-shielded finalized legacies with absent/cascaded escrow
    ///   and 0 XCR remaining (when `policy.is_some()`).
    /// - `finalized_legacy_with_xcr`: finalized legacies whose account or vault holds `> 0` XCR.
    ///
    /// Query/sweep indices only (not `state_tree` leaves).
    pub compactable_legacy_owners: BTreeSet<Address>,
    pub finalized_legacy_with_xcr: BTreeSet<Address>,
    /// `O(log N)` secondary day-ordered index over [`Self::free_transfers_used_today`] (`(day, addr)`),
    /// enabling `O(1)` [`Self::has_free_transfers_before_day`] checks and bounded per-seal pruning.
    pub free_transfers_by_day: BTreeSet<(u64, Address)>,
    pub(crate) free_transfers_by_day_indexed_count: usize,
    /// `O(log N + k)` secondary index mapping each owner to the [`Self::deeds`] they own.
    pub deeds_by_owner: BTreeMap<Address, BTreeSet<Hash32>>,
    pub(crate) deeds_by_owner_indexed_count: usize,
    /// `O(log N + k)` secondary index of vaults with queued pending withdrawals keyed by
    /// `(earliest_unlock_at_ms, owner)`.
    pub vaults_with_pending_withdrawals: BTreeSet<(u64, Address)>,
    pub(crate) vaults_pending_indexed_count: usize,
    /// `O(log N + k)` secondary index of pending cancellable sends keyed by
    /// `(cancel_until_unix, send_id)`.
    pub cancellable_sends_by_expiry: BTreeSet<(u64, Hash32)>,
    pub(crate) cancellable_sends_indexed_count: usize,
    /// `O(log N + k)` secondary index of live milestone pledges keyed by
    /// `(next_action_unix, group_pledge_id)`.
    pub milestone_pledges_due_index: BTreeSet<(u64, Hash32)>,
    pub(crate) milestone_pledges_indexed_count: usize,
    pub lane_nonces: BTreeMap<(Address, u32), u64>,
    pub deeds: BTreeMap<Hash32, StoredDeed>,
    pub endorsements: BTreeMap<Hash32, StoredEndorsement>,
    pub polls: BTreeMap<Hash32, StoredPoll>,
    pub poll_delegations: BTreeMap<Address, Address>,
    pub deposit_filters: BTreeMap<Address, StoredDepositFilter>,
    /// Bounded hot DA window of encrypted shielded-pool notes (capped to
    /// [`crate::ledger_apply::MAX_HOT_POOL_NOTE_CIPHERTEXTS`]; decoupled from consensus
    /// `state_tree` hashing so validator RAM stays `O(1)` across 100B+ historical notes, `[E-05]`).
    pub pq_pool_notes: Vec<Vec<u8>>,
    /// Global note index corresponding to `pq_pool_notes[0]` after sliding-window eviction.
    pub pq_pool_notes_window_start: u64,
    /// Authoritative consensus counter of total shielded-pool notes appended across all eras
    /// (`[E-05]`; never derived from `pq_pool_notes.len()`).
    pub pq_pool_total_notes: u64,
    /// Authoritative active shielded-pool era index advancing deterministically from
    /// [`Self::pq_pool_total_notes`] (`[E-05]`).
    pub pq_pool_active_era: u32,
    /// Compact `O(1)` running commitment over appended pool note ciphertexts (committed in
    /// `state_tree` via [`crate::state_leaves::pq_pool_meta_leaf_hash`] instead of per-note blobs).
    pub pq_pool_note_acc: Hash32,
    /// Parallel `SHAKE256-384` `BackupNoteTree384` root enabling Year-200 Suite `0x03` emergency
    /// exit if Goldilocks / RPO-256 weakens (`[E-05]`, `[E-06]`).
    pub pq_pool_backup_root_384: [u8; 48],
    /// Authoritative count of shielded outputs appended to [`Self::pq_pool_backup_frontier_384`]
    /// (`P-C03`).
    pub pq_pool_backup_tree_384_leaves_count: u64,
    /// Incremental `O(depth)` `SHAKE256-384` Merkle frontier maintaining
    /// [`Self::pq_pool_backup_root_384`] automatically on every shielded deposit/output (`P-C03`).
    pub pq_pool_backup_frontier_384: BackupNoteFrontier384,
    /// Consensus-gated shielded-pool sunset state (`P-C03`): `None` during normal Goldilocks/RPO
    /// operation; `Some(...)` once consensus sunsets the RPO pool and unlocks Suite `0x03` exits.
    pub pq_pool_sunset: Option<PoolSunsetState>,
    /// Active spend-anchor roots of the quantum-safe pool: at most
    /// [`crate::ledger_apply::MAX_RECENT_PQ_POOL_ROOTS`] epoch-seal anchors plus the active
    /// intra-epoch live root ([`Self::pq_pool_live_root`]) and permanent frozen Era roots.
    pub pq_pool_roots: BTreeSet<Hash32>,
    /// FIFO recency queue bounding epoch-seal anchors in [`Self::pq_pool_roots`] (`S3-08`).
    pub pq_pool_recent_roots: VecDeque<Hash32>,
    /// Active intra-epoch shielded-pool note-tree root accepted alongside
    /// [`Self::pq_pool_recent_roots`] without evicting epoch-seal anchors (`S3-08`).
    pub pq_pool_live_root: Option<Hash32>,
    /// Permanent frozen Era roots retained in [`Self::pq_pool_roots`] across rolling evictions.
    pub pq_pool_frozen_era_roots: BTreeSet<Hash32>,
    /// Total value held by the quantum-safe pool (the turnstile).
    pub pq_pool_balance: Amount,
    /// The note tree's current frontier (encoded `xcr_stark_circuits::pool::NoteFrontier`).
    pub pq_pool_frontier: Vec<u8>,
    /// Active-era incremental `O(32)` clean-origin `NoteFrontier` over
    /// `try_clean_leaf_in_era(&cm, era, local_pos)` leaves (`CR-05`, matching `HolderSignalAir`).
    pub pq_pool_clean_frontier: Vec<u8>,
    /// The pool fast path's anchors and frozen nullifiers (`docs/CONSENSUS_PONC.md` §4.3.1).
    pub pq_pool_fast: crate::PqPoolFastState,
    /// The upgrade-signalling tally (`docs/UPGRADES.md` §3). Empty until a window begins.
    pub signal_tally: crate::SignalTallyState,
    pub holder_tally: crate::HolderTallyState,
    /// Frozen shielded-pool snapshots bound to upgrade proposal versions for holder-consent
    /// signalling (`RA3-CRIT-03`, `docs/UPGRADES.md` §12).
    pub holder_proposal_snapshots: BTreeMap<u16, HolderProposalSnapshot>,
    /// Exponential moving 1-year sum of settled fees (`docs/SUPPLY_MANAGEMENT.md` §2).
    pub trailing_fee_ems_bits: u128,
    /// Unreplenished balance (in bits) of cold-archived Accounts available to offset `O = min(B, M)`
    /// when `S_live < L` (`docs/SELF_REGULATION.md` `SR-07`).
    pub unreplenished_archived_bits: u128,
    /// Verified-work-per-credit EMA in micros (`S2-2.1`: widened to `u128` for 1B-node scale).
    pub work_per_credit_micros_ema: u128,
    /// Verified work settled in the most recent epoch (`S2-2.1`: widened to `u128`).
    pub last_epoch_verified_work: u128,
    /// Bits distributed in the most recent epoch (`CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    pub last_epoch_distributed_bits: u128,
    /// Canonical 44-byte `ForwardingPhi::to_bytes()` payload (`CLAIM-MINE-02`), `None` while unset.
    pub forwarding_phi_bytes: Option<[u8; 44]>,
    /// Canonical bounded PoNC admission difficulty (`q8` fixed-point bits) persisted at each seal
    /// (`[C-02]` / `[C-24]`). `0` at genesis until the first seal sets it.
    pub last_epoch_difficulty_q8: u32,
    /// Canonical deterministic three-room congestion fee market state persisted at each seal
    /// (`[C-24]`). `None` at genesis until first set.
    pub lane_fee_market: Option<crate::StoredLaneFeeMarket>,
    pub liquidity_pools: BTreeMap<Hash32, StoredLiquidityPool>,
    pub amm_lp_shares: BTreeMap<(Address, Hash32), u128>,
    pub price_feeds: BTreeMap<String, BTreeMap<Address, (u64, u64)>>,
    pub free_transfers_used_today: BTreeMap<(Address, u64), u8>,
    pub held_payments: BTreeMap<Hash32, StoredHeldPayment>,
    pub drops: BTreeMap<Hash32, StoredDrop>,
    /// Offline allowances, open and recently closed (`offline_allowances`).
    pub offline_allowances: BTreeMap<Hash32, StoredOfflineAllowance>,
    /// Cancellable sends: pending ones, and closed ones until they are pruned.
    pub cancellable_sends: BTreeMap<Hash32, StoredCancellableSend>,
    /// Milestone pledges, by id (`milestone_pledges`).
    pub milestone_pledges: BTreeMap<Hash32, crate::milestone_pledges::StoredMilestonePledge>,
    /// Bounded on-chain pull subscriptions, by `mandate_id` (`recurring_mandates`).
    pub recurring_mandates: BTreeMap<Hash32, crate::recurring_mandates::StoredRecurringMandate>,
    /// Registered co-pilots for cancellable sends, by owner (`cancel_copilots`).
    pub cancel_copilots: BTreeMap<Address, StoredCopilot>,
    /// Protocol-native Heartbeat Legacy Split states, keyed by owner account.
    pub legacy_states: BTreeMap<Address, StoredLegacyState>,
    /// Key records of accounts that changed their key or registered an escape key
    /// (`key_records`). Committed through each Account's `aux_commitment`; kept when an Account is
    /// archived.
    pub key_records: BTreeMap<Address, xcr_contracts::key_rotation::KeyRecord>,
    /// `O(log N)` order-independent secondary reverse index mapping
    /// `record.active_pubkey.to_address()` back to the sorted set of genesis account addresses
    /// whose [`xcr_contracts::key_rotation::KeyRecord`] currently names that active key (`CR-09`, `RA1-H1`). Kept in lockstep
    /// with [`Self::key_records`] so inserting, rotating away, rolling back, or rebuilding accounts
    /// never erases another account sharing an active key. Query index only (not a `state_tree`
    /// leaf).
    pub active_pubkey_to_account: BTreeMap<Address, BTreeSet<Address>>,
    /// The release handover: the measurement and, once they retired, the epoch the release
    /// keys retired at (`release_handover`).
    pub release_handover: crate::release_handover::ReleaseHandoverState,
    pub finalized_legacy_owners: BTreeSet<Address>,
    /// `O(log N)` secondary index mapping each finalized legacy owner to their finalized legacy IDs
    /// (`GetFinalizedLegacyByOwner`, eliminating the 4,096-estate linear scan brick `[S5-E4]`).
    pub finalized_legacies_by_owner: BTreeMap<Address, Vec<Hash32>>,
    /// Compact rolling commitment over settled finalized legacies evicted from hot RAM (`[C-06]`).
    pub compacted_legacy_root: Hash32,
    /// Total count of settled finalized legacies compacted into [`Self::compacted_legacy_root`].
    pub compacted_legacy_count: u64,
    /// Heirs' claim windows of distributed estates, keyed by the deceased owner
    /// (`inheritance::CascadingEstateEscrow`).
    pub estate_escrows: BTreeMap<Address, crate::inheritance::CascadingEstateEscrow>,
    /// Addresses with archived accounts not yet revived, each with its nonce floor (`archival`).
    pub archived_stubs: BTreeMap<Address, ArchivedAccountStub>,
    /// Archive roots that still have accounts to revive, with how many.
    pub archive_roots: BTreeMap<Hash32, u32>,
    /// Root-only cold-archive batch roots (`0 B` hot stub per account, `T-02`).
    pub archived_batch_roots: BTreeMap<Hash32, ArchivedBatchRoot>,
    /// Per-account `(revival_epoch, nonce_floor)` recorded upon `RootOnly` revival (`[C-02]`),
    /// replacing the poisoned global waterline so a high-nonce dust attacker can never brick or
    /// shift any unrelated account's nonce.
    pub revived_account_nonces: BTreeMap<Address, (EpochId, u64)>,
    /// Deprecated legacy global waterline field retained at `0` for wire compatibility (`[C-02]`).
    /// Never populated or enforced on revival/reopen.
    pub root_only_min_post_archive_nonce: u64,
    /// Highest archival epoch recorded by `RootOnly` cold-archival batches.
    pub root_only_archive_epoch_waterline: EpochId,
    /// Cumulative dust bits swept to the Security Endurance Pool during root-only archival (`T-02`).
    pub dust_swept_bits: u128,
    /// Cumulative portion of [`Self::dust_swept_bits`] already dripped into the Security Endurance
    /// Pool (`P-C10`), preventing double-minting across epoch seals and restarts.
    pub dust_swept_dripped_bits: u128,
    /// Monotonic counter included in [`crate::ArchivedAccountLeaf::archive_seq`] so same-epoch
    /// archive/revive/re-archive cycles produce distinct revival nullifiers.
    pub next_archive_seq: u64,
    pub archived_total_bits: u128,
    /// Registered extension rollups (`S-05`), keyed by `extension_id`.
    pub extensions: BTreeMap<Hash32, ExtensionRegistryEntry>,
    /// Locked turnstile balances for extension rollups (`(extension_id, asset_id) -> Amount`, `S-05`).
    pub extension_locked: BTreeMap<(Hash32, Hash32), Amount>,
    /// Dedicated cross-shard locked turnstile balances (`(source_shard, dest_shard, asset_id) -> bits`,
    /// `RA3-CRIT-05`), completely isolated from [`Self::extension_locked`]. Native XCR locks
    /// (`asset_id == Hash32::ZERO`) are folded into [`Self::locked_contracts_total_bits`].
    pub cross_shard_locked: BTreeMap<(u32, u32, Hash32), u128>,
    /// Restricted keys in force, by `(owner, delegate)`: the key, its role and the id of the
    /// bind that put it in force (its bind generation, which every use signs).
    pub role_proxies: BTreeMap<(Address, Address), (PublicKey, u8, Hash32)>,
    /// The limits and daily usage of each trade-only restricted key, by `(owner, delegate)`
    /// (`trade_keys`).
    pub trade_keys: BTreeMap<(Address, Address), crate::trade_keys::StoredTradeKey>,
    /// Registered vault guardian keys, by account (`guardian_and_family`).
    pub guardian_keys: BTreeMap<Address, StoredGuardianKey>,
    /// Persisted autonomous AI-agent spend policies keyed by `(owner, agent_address)`.
    pub agent_quota_policies: BTreeMap<(Address, Address), AgentQuotaPolicy>,
    /// Per-epoch cumulative spend `(epoch, spent_bits)` consumed by each `(owner, agent_address)`
    /// under [`Self::agent_quota_policies`].
    pub agent_quota_epoch_spends: BTreeMap<(Address, Address), (EpochId, u128)>,
    /// Owners' changes to limited keys' caps and end dates, by key.
    pub limited_key_limits: BTreeMap<Hash32, StoredLimitedKeyLimits>,
    /// Each limited key's latest payments, newest first (a query index, not state).
    pub limited_key_spends: BTreeMap<Hash32, VecDeque<StoredLimitedKeySpend>>,
    /// Spent nullifiers (CoW-shared on [Clone] until the next insert).
    pub spent_nullifiers: crate::shared_set::SharedSet<Hash32>,
    /// Finalized transaction ids (CoW-shared on [Clone] until the next insert/remove).
    pub finalized_txs: crate::shared_set::SharedSet<Hash32>,
    /// Epoch-ordered index of finalized transaction ids so `prune_superseded_fast_tx_ids` drops
    /// the oldest entries first rather than the lexicographically lowest hashes.
    pub finalized_tx_order: crate::shared_set::SharedSet<(EpochId, Hash32)>,
    /// Per-epoch set of `state_tree` leaf keys mutated during `apply_record_in_memory`
    /// (`Upgrade #13b`). Ephemeral (not a `state_tree` leaf); automatically consumed on epoch
    /// advance (`OpenSeal`) and drained by [`Self::take_epoch_state_diff_root`] so it never leaks
    /// across epochs (`[C-06]`).
    pub epoch_mutated_keys: BTreeSet<Hash32>,
    /// Most recent epoch state-diff Merkle root captured when [`Self::epoch_mutated_keys`] was
    /// consumed at an epoch boundary (`[C-06]`).
    pub last_epoch_state_diff_root: Hash32,
    /// Per-era index of hot shielded-pool nullifiers tracked for rolling era compaction
    /// (`Upgrade #15b`).
    pub pq_pool_era_nullifiers: BTreeMap<u32, BTreeSet<Hash32>>,
    /// Per-era raw 32-byte RPO spend nullifiers (pre-keyed) retained only for active/uncompacted
    /// eras so compaction can build the exact 128-bit sorted `RetiredEraNullifierSet` gap root
    /// and immediately free the raw set from hot RAM (`[E-05]`).
    pub pq_pool_era_raw_nullifiers: BTreeMap<u32, BTreeSet<[u8; 32]>>,
    /// Canonical flat set of active-era raw 32-byte RPO shielded-pool spend nullifiers (`[C-15]` /
    /// `STARK-C03`), giving `xcr_stark_circuits::holder_signal::SpentKeyGaps` authentic,
    /// pool-only RPO nullifiers without mixing in contract nullifiers or SHA-256 hashes.
    pub pq_pool_raw_nullifiers: BTreeSet<[u8; 32]>,
    /// Explicit retirement epoch recorded for each retired shielded-pool era awaiting grace-window
    /// compaction (`Upgrade #15b`).
    pub pq_pool_era_retired_at: BTreeMap<u32, u64>,
    /// Permanent compact archival commitments for shielded-pool eras whose hot nullifiers have
    /// been compacted out of `spent_nullifiers` (`Upgrade #15b`).
    pub retired_era_archives: BTreeMap<u32, RetiredEraRecord>,
    /// Per-retired-era compacted sorted non-membership nullifier gap roots (`[E-05]`).
    pub retired_era_nullifier_roots: BTreeMap<u32, [u8; 32]>,
    /// Per-retired-era frozen note-tree roots (`[E-05]`).
    pub retired_era_note_roots: BTreeMap<u32, [u8; 32]>,
    /// Per-retired-era frozen depth-32 `SHAKE256-384` emergency backup note roots (`S3-04`).
    pub retired_era_backup_roots_384: BTreeMap<u32, [u8; 48]>,
    /// One-time nullifiers for era-migration revivals and Suite `0x03` emergency pool exits
    /// preventing any retired or exited note from being claimed twice (`[E-05]`).
    pub revival_nullifiers: BTreeSet<[u8; 32]>,
}

impl LedgerState {
    /// An empty ledger.
    pub fn new() -> Self {
        Self {
            seal_clock: None,
            state_tree: RadixMerkleSet::new(),
            accounts_total_bits: 0,
            stealth_utxos_total_bits: 0,
            miner_balances_total_bits: 0,
            locked_contracts_total_bits: 0,
            state_bond_locks: BTreeMap::new(),
            state_bond_lock_owners: BTreeMap::new(),
            state_bonds_total_bits: 0,
            open_script_vaults_count: 0,
            max_order_seq: 0,
            latest_epoch: EpochId(0),
            settled_any: false,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            legacy_supply_floor_bps: 0,
            legacy_supply_floor_from_epoch: 0,
            accounts: BTreeMap::new(),
            key_bundles: BTreeMap::new(),
            key_bundle_lru: KeyBundleLru::default(),
            account_index: AccountIndexRegistry::new(),
            dormancy_index: BTreeSet::new(),
            stealth_utxos: BTreeMap::new(),
            miner_balances: BTreeMap::new(),
            vaults: BTreeMap::new(),
            htlcs: BTreeMap::new(),
            swap_offers: BTreeMap::new(),
            pay_channels: BTreeMap::new(),
            script_vaults: BTreeMap::new(),
            session_states: BTreeMap::new(),
            tokens: BTreeMap::new(),
            asset_balances: BTreeMap::new(),
            group_pledges: BTreeMap::new(),
            book_orders: BTreeMap::new(),
            open_order_index: BTreeMap::new(),
            handles: BTreeMap::new(),
            handles_by_owner: BTreeMap::new(),
            handles_by_owner_indexed_count: 0,
            account_protection_refcount: BTreeMap::new(),
            account_protection_indexed_objects: 0,
            account_locked_contract_bits: BTreeMap::new(),
            account_locked_indexed_objects: 0,
            legacy_claim_due_index: BTreeSet::new(),
            legacy_finalize_due_index: BTreeSet::new(),
            estate_escrow_due_index: BTreeSet::new(),
            cascaded_estate_escrows: BTreeSet::new(),
            legacy_due_indexed_count: 0,
            estate_escrow_due_indexed_count: 0,
            compactable_legacy_owners: BTreeSet::new(),
            finalized_legacy_with_xcr: BTreeSet::new(),
            free_transfers_by_day: BTreeSet::new(),
            free_transfers_by_day_indexed_count: 0,
            deeds_by_owner: BTreeMap::new(),
            deeds_by_owner_indexed_count: 0,
            vaults_with_pending_withdrawals: BTreeSet::new(),
            vaults_pending_indexed_count: 0,
            cancellable_sends_by_expiry: BTreeSet::new(),
            cancellable_sends_indexed_count: 0,
            milestone_pledges_due_index: BTreeSet::new(),
            milestone_pledges_indexed_count: 0,
            lane_nonces: BTreeMap::new(),
            deeds: BTreeMap::new(),
            endorsements: BTreeMap::new(),
            polls: BTreeMap::new(),
            poll_delegations: BTreeMap::new(),
            deposit_filters: BTreeMap::new(),
            pq_pool_notes: Vec::new(),
            pq_pool_notes_window_start: 0,
            pq_pool_total_notes: 0,
            pq_pool_active_era: 0,
            pq_pool_note_acc: Hash32::ZERO,
            pq_pool_backup_root_384: [0u8; 48],
            pq_pool_backup_tree_384_leaves_count: 0,
            pq_pool_backup_frontier_384: BackupNoteFrontier384::default(),
            pq_pool_sunset: None,
            pq_pool_roots: BTreeSet::new(),
            pq_pool_recent_roots: VecDeque::new(),
            pq_pool_live_root: None,
            pq_pool_frozen_era_roots: BTreeSet::new(),
            pq_pool_balance: Amount::ZERO,
            pq_pool_frontier: Vec::new(),
            pq_pool_clean_frontier: Vec::new(),
            pq_pool_fast: crate::PqPoolFastState::default(),
            signal_tally: crate::SignalTallyState::default(),
            holder_tally: crate::HolderTallyState::default(),
            holder_proposal_snapshots: BTreeMap::new(),
            trailing_fee_ems_bits: 0,
            unreplenished_archived_bits: 0,
            work_per_credit_micros_ema: 0,
            last_epoch_verified_work: 0,
            last_epoch_distributed_bits: 0,
            forwarding_phi_bytes: None,
            last_epoch_difficulty_q8: 0,
            lane_fee_market: None,
            liquidity_pools: BTreeMap::new(),
            amm_lp_shares: BTreeMap::new(),
            price_feeds: BTreeMap::new(),
            free_transfers_used_today: BTreeMap::new(),
            held_payments: BTreeMap::new(),
            drops: BTreeMap::new(),
            offline_allowances: BTreeMap::new(),
            cancellable_sends: BTreeMap::new(),
            milestone_pledges: BTreeMap::new(),
            recurring_mandates: BTreeMap::new(),
            cancel_copilots: BTreeMap::new(),
            legacy_states: BTreeMap::new(),
            key_records: BTreeMap::new(),
            active_pubkey_to_account: BTreeMap::new(),
            estate_escrows: BTreeMap::new(),
            release_handover: Default::default(),
            finalized_legacy_owners: BTreeSet::new(),
            finalized_legacies_by_owner: BTreeMap::new(),
            compacted_legacy_root: Hash32::ZERO,
            compacted_legacy_count: 0,
            archived_stubs: BTreeMap::new(),
            archive_roots: BTreeMap::new(),
            archived_batch_roots: BTreeMap::new(),
            revived_account_nonces: BTreeMap::new(),
            root_only_min_post_archive_nonce: 0,
            root_only_archive_epoch_waterline: EpochId(0),
            dust_swept_bits: 0,
            dust_swept_dripped_bits: 0,
            next_archive_seq: 0,
            archived_total_bits: 0,
            extensions: BTreeMap::new(),
            extension_locked: BTreeMap::new(),
            cross_shard_locked: BTreeMap::new(),
            role_proxies: BTreeMap::new(),
            trade_keys: BTreeMap::new(),
            guardian_keys: BTreeMap::new(),
            agent_quota_policies: BTreeMap::new(),
            agent_quota_epoch_spends: BTreeMap::new(),
            limited_key_limits: BTreeMap::new(),
            limited_key_spends: BTreeMap::new(),
            spent_nullifiers: crate::shared_set::SharedSet::new(),
            finalized_txs: crate::shared_set::SharedSet::new(),
            finalized_tx_order: crate::shared_set::SharedSet::new(),
            epoch_mutated_keys: BTreeSet::new(),
            last_epoch_state_diff_root: Hash32::ZERO,
            pq_pool_era_nullifiers: BTreeMap::new(),
            pq_pool_era_raw_nullifiers: BTreeMap::new(),
            pq_pool_raw_nullifiers: BTreeSet::new(),
            pq_pool_era_retired_at: BTreeMap::new(),
            retired_era_archives: BTreeMap::new(),
            retired_era_nullifier_roots: BTreeMap::new(),
            retired_era_note_roots: BTreeMap::new(),
            retired_era_backup_roots_384: BTreeMap::new(),
            revival_nullifiers: BTreeSet::new(),
        }
    }
}

impl LedgerState {
    /// State-root leaf for `(trailing_fee_ems_bits, unreplenished_archived_bits)`, omitted when both are `0`
    /// so networks without the supply line keep identical roots.
    #[inline]
    pub fn fee_year_leaf(&self) -> Option<Hash32> {
        Self::fee_year_leaf_of(self.trailing_fee_ems_bits, self.unreplenished_archived_bits)
    }

    #[inline]
    pub fn fee_year_leaf_of(
        trailing_fee_ems_bits: u128,
        unreplenished_archived_bits: u128,
    ) -> Option<Hash32> {
        if trailing_fee_ems_bits == 0 && unreplenished_archived_bits == 0 {
            None
        } else {
            Some(xcr_crypto::domain_hash(
                "XCR.STATE.FEE_YEAR.V1",
                &[
                    &trailing_fee_ems_bits.to_le_bytes(),
                    &unreplenished_archived_bits.to_le_bytes(),
                ],
            ))
        }
    }

    /// Appends a [`crate::WalRecord::SetTrailingFeeEms`] snapshot record when non-zero.
    pub fn push_fee_year_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if self.trailing_fee_ems_bits != 0 || self.unreplenished_archived_bits != 0 {
            out.push(crate::WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: self.trailing_fee_ems_bits,
                unreplenished_archived_bits: self.unreplenished_archived_bits,
            });
        }
    }

    /// State-root leaf for `(work_per_credit_micros_ema, last_epoch_verified_work,
    /// last_epoch_distributed_bits)`, omitted when all three are `0` so pre-activation
    /// networks keep bit-identical roots.
    #[inline]
    pub fn work_rate_leaf(&self) -> Option<Hash32> {
        Self::work_rate_leaf_of(
            self.work_per_credit_micros_ema,
            self.last_epoch_verified_work,
            self.last_epoch_distributed_bits,
        )
    }

    #[inline]
    pub fn work_rate_leaf_of(
        work_per_credit_micros_ema: u128,
        last_epoch_verified_work: u128,
        last_epoch_distributed_bits: u128,
    ) -> Option<Hash32> {
        if work_per_credit_micros_ema == 0
            && last_epoch_verified_work == 0
            && last_epoch_distributed_bits == 0
        {
            None
        } else {
            Some(xcr_crypto::domain_hash(
                "XCR.STATE.WORK_RATE.V1",
                &[
                    &work_per_credit_micros_ema.to_le_bytes(),
                    &last_epoch_verified_work.to_le_bytes(),
                    &last_epoch_distributed_bits.to_le_bytes(),
                ],
            ))
        }
    }

    /// Appends a [`crate::WalRecord::SetWorkRate`] snapshot record when any field is non-zero.
    pub fn push_work_rate_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if self.work_per_credit_micros_ema != 0
            || self.last_epoch_verified_work != 0
            || self.last_epoch_distributed_bits != 0
        {
            out.push(crate::WalRecord::SetWorkRate {
                work_per_credit_micros_ema: self.work_per_credit_micros_ema,
                last_verified_work: self.last_epoch_verified_work,
                last_distributed_bits: self.last_epoch_distributed_bits,
            });
        }
    }

    /// State-root leaf for `forwarding_phi_bytes`, omitted when `None` so inactive networks
    /// keep bit-identical state roots.
    #[inline]
    pub fn forwarding_phi_leaf(&self) -> Option<Hash32> {
        Self::forwarding_phi_leaf_of(self.forwarding_phi_bytes.as_ref())
    }

    #[inline]
    pub fn forwarding_phi_leaf_of(phi_bytes: Option<&[u8; 44]>) -> Option<Hash32> {
        phi_bytes.map(|bytes| xcr_crypto::domain_hash("XCR.STATE.FORWARDING_PHI.V1", &[bytes]))
    }

    /// Appends a [`crate::WalRecord::SetForwardingPhi`] snapshot record when set.
    pub fn push_forwarding_phi_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if let Some(phi_bytes) = self.forwarding_phi_bytes {
            out.push(crate::WalRecord::SetForwardingPhi { phi_bytes });
        }
    }

    /// Returns the persisted bounded PoNC admission difficulty (`q8`), or `None` while at `0`.
    #[inline]
    pub const fn last_epoch_difficulty_q8_opt(&self) -> Option<u32> {
        if self.last_epoch_difficulty_q8 == 0 {
            None
        } else {
            Some(self.last_epoch_difficulty_q8)
        }
    }

    /// State-root leaf for [`Self::last_epoch_difficulty_q8`], omitted when `0`.
    #[inline]
    pub fn epoch_difficulty_leaf(&self) -> Option<Hash32> {
        Self::epoch_difficulty_leaf_of(self.last_epoch_difficulty_q8)
    }

    #[inline]
    pub fn epoch_difficulty_leaf_of(difficulty_q8: u32) -> Option<Hash32> {
        (difficulty_q8 > 0).then(|| crate::state_leaves::epoch_difficulty_leaf_hash(difficulty_q8))
    }

    /// Appends a [`crate::WalRecord::SetEpochDifficulty`] snapshot record when non-zero.
    pub fn push_epoch_difficulty_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if self.last_epoch_difficulty_q8 > 0 {
            out.push(crate::WalRecord::SetEpochDifficulty {
                difficulty_q8: self.last_epoch_difficulty_q8,
            });
        }
    }

    /// State-root leaf for [`Self::lane_fee_market`], omitted when `None`.
    #[inline]
    pub fn lane_fee_market_leaf(&self) -> Option<Hash32> {
        self.lane_fee_market
            .as_ref()
            .map(crate::StoredLaneFeeMarket::leaf_hash)
    }

    /// Appends a [`crate::WalRecord::SetLaneFeeMarket`] snapshot record when set.
    pub fn push_lane_fee_market_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if let Some(market) = self.lane_fee_market {
            out.push(crate::WalRecord::SetLaneFeeMarket { market });
        }
    }

    /// Appends [`crate::WalRecord::RestoreFinalizedTxOrder`] snapshot records carrying all
    /// non-nullifier `(settled_epoch, tx_id)` entries so synced and compacted nodes evict
    /// identically at `DAILY_ARCHIVAL_INTERVAL` (`[C-09]`).
    pub fn push_finalized_tx_order_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        let ordered: Vec<(EpochId, Hash32)> = self
            .finalized_tx_order
            .iter()
            .filter(|(_, tx_id)| {
                self.finalized_txs.contains(tx_id) && !self.spent_nullifiers.contains(tx_id)
            })
            .copied()
            .collect();
        for chunk in ordered.chunks(SNAPSHOT_FINALIZED_TX_ORDER_CHUNK) {
            out.push(crate::WalRecord::RestoreFinalizedTxOrder {
                entries: chunk.to_vec(),
            });
        }
    }

    /// Returns all active non-frozen epoch-seal shielded-pool anchor roots in exact FIFO insertion
    /// order (oldest first -> newest last, `[C-08]`, `S3-08`), omitting [`Self::pq_pool_live_root`]
    /// when it has not yet been promoted into the epoch-seal anchor ring (snapshots emit it
    /// separately via [`crate::WalRecord::SetPqPoolLiveRoot`]).
    pub fn rolling_pq_pool_roots_fifo(&self) -> Vec<Hash32> {
        let mut rolling = Vec::with_capacity(self.pq_pool_recent_roots.len());
        let mut seen = BTreeSet::new();
        for &r in &self.pq_pool_recent_roots {
            if !self.pq_pool_frozen_era_roots.contains(&r)
                && self.pq_pool_roots.contains(&r)
                && seen.insert(r)
            {
                rolling.push(r);
            }
        }
        for &r in &self.pq_pool_roots {
            if !self.pq_pool_frozen_era_roots.contains(&r)
                && self.pq_pool_live_root != Some(r)
                && seen.insert(r)
            {
                rolling.push(r);
            }
        }
        rolling
    }

    /// Inserts a witness-only hybrid key bundle into the bounded LRU cache (`<= MAX_CACHED_KEY_BUNDLES`).
    pub fn cache_key_bundle(&mut self, address: Address, bundle: HybridKeyBundle) {
        self.key_bundles.insert(address, bundle);
        self.key_bundle_lru.touch(address);
        while self.key_bundles.len() > MAX_CACHED_KEY_BUNDLES {
            if let Some(victim) = self.key_bundle_lru.pop_lru() {
                if victim != address {
                    self.key_bundles.remove(&victim);
                }
            } else {
                // Fallback if entries were inserted directly into `key_bundles` bypassing `cache_key_bundle`.
                if let Some(&first) = self.key_bundles.keys().find(|&&k| k != address) {
                    self.key_bundles.remove(&first);
                } else {
                    break;
                }
            }
        }
    }

    /// Removes a key bundle from the witness cache and its LRU tracker.
    #[inline]
    pub fn remove_cached_key_bundle(&mut self, address: &Address) -> Option<HybridKeyBundle> {
        self.key_bundle_lru.remove(address);
        self.key_bundles.remove(address)
    }

    /// Returns `true` iff `tx_id` has been finalized, either as a recent fast-payment transaction
    /// in [`Self::finalized_txs`] or as a nullifier-tracked contract transaction in
    /// [`Self::spent_nullifiers`] (`DA-P3-3`).
    #[inline]
    pub fn is_tx_finalized(&self, tx_id: &Hash32) -> bool {
        self.finalized_txs.contains(tx_id) || self.spent_nullifiers.contains(tx_id)
    }

    /// Records `tx_id` as finalized at the active seal epoch (or `latest_epoch`) so
    /// [`Self::prune_superseded_fast_tx_ids`] evicts the oldest entries first.
    ///
    /// Contract `tx_id`s already recorded in [`Self::spent_nullifiers`] are skipped so they never
    /// duplicate into `finalized_txs` / `finalized_tx_order` (`DA-P3-3`).
    #[inline]
    pub fn record_finalized_tx(&mut self, tx_id: Hash32) {
        self.record_finalized_tx_mem(tx_id, true);
    }

    /// Records `tx_id` as finalized at the current epoch, updating `state_tree` iff `update_acc`
    /// is true (`S-01` / undo-safe dry-run validation).
    #[inline]
    pub(crate) fn record_finalized_tx_mem(&mut self, tx_id: Hash32, update_acc: bool) {
        let epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
        self.record_finalized_tx_at_mem(tx_id, epoch, update_acc);
    }

    /// Records `tx_id` as finalized at an explicit `epoch` (skipping entries already covered by
    /// [`Self::spent_nullifiers`], `DA-P3-3`).
    #[inline]
    pub fn record_finalized_tx_at(&mut self, tx_id: Hash32, epoch: EpochId) {
        self.record_finalized_tx_at_mem(tx_id, epoch, true);
    }

    /// Records `tx_id` as finalized at `epoch`, committing `(epoch, tx_id)` into `state_tree`
    /// when `update_acc` is true (`S-01`). Skips [`crate::snapshot::SNAPSHOT_NO_ANCHOR_TX_ID`].
    #[inline]
    pub(crate) fn record_finalized_tx_at_mem(
        &mut self,
        tx_id: Hash32,
        epoch: EpochId,
        update_acc: bool,
    ) {
        if tx_id == crate::snapshot::SNAPSHOT_NO_ANCHOR_TX_ID
            || self.spent_nullifiers.contains(&tx_id)
        {
            return;
        }
        if self.finalized_txs.insert(tx_id)
            && self.finalized_tx_order.insert((epoch, tx_id))
            && update_acc
        {
            let _ = self
                .state_tree
                .try_insert(crate::state_leaves::finalized_tx_order_leaf_hash(
                    epoch, &tx_id,
                ));
        }
    }

    /// Prunes all epoch-tagged non-nullifier entries in [`Self::finalized_txs`] finalized strictly
    /// before `cutoff_epoch` (`ep < cutoff_epoch`), keeping `finalized_txs` RAM bounded over
    /// 1,000 years while preserving consensus replay protection (`spent_nullifiers`, account
    /// nonces, and the active epoch TTL window, `[C-06]` / `[S2-HIGH-1]`).
    pub fn prune_finalized_txs_before(&mut self, cutoff_epoch: EpochId) -> usize {
        self.prune_finalized_txs_before_mem(cutoff_epoch, true)
    }

    /// Like [`Self::prune_finalized_txs_before`], keeping `state_tree` synchronized (`S-01`).
    pub(crate) fn prune_finalized_txs_before_mem(
        &mut self,
        cutoff_epoch: EpochId,
        update_acc: bool,
    ) -> usize {
        let expired: Vec<(EpochId, Hash32)> = self
            .finalized_tx_order
            .iter()
            .take_while(|(ep, _)| *ep < cutoff_epoch)
            .copied()
            .collect();
        let mut pruned = 0usize;
        for (ep, tx_id) in expired {
            if self.finalized_tx_order.remove(&(ep, tx_id)) && update_acc {
                self.state_tree
                    .remove(&crate::state_leaves::finalized_tx_order_leaf_hash(
                        ep, &tx_id,
                    ));
            }
            if !self.spent_nullifiers.contains(&tx_id) && self.finalized_txs.remove(&tx_id) {
                pruned += 1;
            }
        }
        pruned
    }

    /// Canonical dormancy tier (`0 = empty`, `1 = dust`, `2 = funded`) for [`Self::dormancy_index`].
    #[inline]
    pub const fn account_dormancy_tier(balance: Amount) -> u8 {
        let bits = balance.bits();
        if bits == 0 {
            0
        } else if bits < crate::archival::DUST_ACCOUNT_THRESHOLD_BITS {
            1
        } else {
            2
        }
    }

    /// Updates [`Self::dormancy_index`] when an account's `(balance, last_touched_epoch)` changes
    /// (or when inserting/removing an account).
    #[inline]
    pub(crate) fn update_dormancy_index(
        &mut self,
        address: Address,
        old: Option<(Amount, EpochId)>,
        new: Option<(Amount, EpochId)>,
    ) {
        if let Some((bal, ep)) = old {
            self.dormancy_index
                .remove(&(Self::account_dormancy_tier(bal), ep.0, address));
        }
        if let Some((bal, ep)) = new {
            self.dormancy_index
                .insert((Self::account_dormancy_tier(bal), ep.0, address));
        }
    }

    /// Rebuilds [`Self::dormancy_index`] from [`Self::accounts`].
    pub fn rebuild_dormancy_index(&mut self) {
        self.dormancy_index.clear();
        for (&addr, sp) in &self.accounts {
            self.dormancy_index.insert((
                Self::account_dormancy_tier(sp.state.balance),
                sp.state.last_touched_epoch.0,
                addr,
            ));
        }
    }

    /// Records or updates the exact state-rent bond locked for `object_id` (`[C-01]`), updating
    /// [`Self::state_bond_locks`], [`Self::state_bonds_total_bits`],
    /// [`Self::locked_contracts_total_bits`], and `state_tree`. Passing `locked_bond_bits == 0`
    /// releases the lock (and clears any owner entry in [`Self::state_bond_lock_owners`]).
    pub fn set_state_bond_lock_mem(
        &mut self,
        object_id: Hash32,
        locked_bond_bits: u128,
        update_acc: bool,
    ) -> u128 {
        let old_owner_if_active = self
            .state_bond_locks
            .get(&object_id)
            .copied()
            .filter(|&b| b > 0)
            .and_then(|_| self.state_bond_lock_owners.get(&object_id).copied());
        let old = if locked_bond_bits == 0 {
            if let Some(old_owner) = self.state_bond_lock_owners.remove(&object_id) {
                self.account_protection_indexed_objects =
                    self.account_protection_indexed_objects.saturating_sub(1);
                if update_acc {
                    self.state_tree
                        .remove(&crate::state_leaves::state_bond_lock_owner_leaf_hash(
                            &object_id, &old_owner,
                        ));
                }
            }
            self.state_bond_locks.remove(&object_id)
        } else {
            self.state_bond_locks.insert(object_id, locked_bond_bits)
        };
        let new_owner_if_active = (locked_bond_bits > 0)
            .then(|| self.state_bond_lock_owners.get(&object_id).copied())
            .flatten();
        self.adjust_state_bond_owner_protection(old_owner_if_active, new_owner_if_active);
        let old_bits = old.unwrap_or(0);
        self.state_bonds_total_bits = self
            .state_bonds_total_bits
            .saturating_sub(old_bits)
            .saturating_add(locked_bond_bits);
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_bits)
            .saturating_add(locked_bond_bits);
        if update_acc && old_bits != locked_bond_bits {
            let old_h = (old_bits > 0)
                .then(|| crate::state_leaves::state_bond_lock_leaf_hash(&object_id, old_bits));
            let new_h = (locked_bond_bits > 0).then(|| {
                crate::state_leaves::state_bond_lock_leaf_hash(&object_id, locked_bond_bits)
            });
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        old_bits
    }

    /// Records or releases an owner-bound state-rent bond lock for `object_id`, committing both
    /// [`Self::state_bond_locks`] and [`Self::state_bond_lock_owners`] into `state_tree`. Passing
    /// `locked_bond_bits == 0` releases both the bond and its owner binding.
    pub(crate) fn set_state_bond_lock_with_owner_mem(
        &mut self,
        object_id: Hash32,
        owner: Address,
        locked_bond_bits: u128,
        update_acc: bool,
    ) -> u128 {
        let old_bits = self.set_state_bond_lock_mem(object_id, locked_bond_bits, update_acc);
        if locked_bond_bits > 0 {
            let prev_owner = self.state_bond_lock_owners.insert(object_id, owner);
            if prev_owner.is_none() {
                self.account_protection_indexed_objects =
                    self.account_protection_indexed_objects.saturating_add(1);
            }
            self.adjust_state_bond_owner_protection(prev_owner, Some(owner));
            if update_acc && prev_owner != Some(owner) {
                let old_h = prev_owner
                    .map(|o| crate::state_leaves::state_bond_lock_owner_leaf_hash(&object_id, &o));
                let new_h =
                    crate::state_leaves::state_bond_lock_owner_leaf_hash(&object_id, &owner);
                self.state_tree.replace(old_h.as_ref(), Some(new_h));
            }
        }
        old_bits
    }

    /// Convenience alias locking `locked_bond_bits` for `object_id` owned by `owner`.
    #[inline]
    pub fn lock_state_bond_with_owner_mem(
        &mut self,
        object_id: Hash32,
        owner: Address,
        locked_bond_bits: u128,
        update_acc: bool,
    ) -> u128 {
        self.set_state_bond_lock_with_owner_mem(object_id, owner, locked_bond_bits, update_acc)
    }

    /// Returns the refund owner recorded for state-rent bond `object_id`, if any.
    #[inline]
    pub fn state_bond_lock_owner(&self, object_id: &Hash32) -> Option<Address> {
        self.state_bond_lock_owners.get(object_id).copied()
    }

    /// Returns `(owner, locked_bond_bits)` for `object_id` when both a non-zero bond and an owner
    /// binding exist.
    #[inline]
    pub fn locked_state_bond_with_owner(&self, object_id: &Hash32) -> Option<(Address, u128)> {
        let bits = self.state_bond_locks.get(object_id).copied()?;
        if bits == 0 {
            return None;
        }
        let owner = self.state_bond_lock_owners.get(object_id).copied()?;
        Some((owner, bits))
    }

    /// Convenience alias locking `locked_bond_bits` for `object_id` (`[C-01]`).
    #[inline]
    pub fn lock_state_bond_mem(
        &mut self,
        object_id: Hash32,
        locked_bond_bits: u128,
        update_acc: bool,
    ) -> u128 {
        self.set_state_bond_lock_mem(object_id, locked_bond_bits, update_acc)
    }

    /// Releases the locked state-rent bond for `object_id` and returns the exact originally locked
    /// amount in bits (`0` if none was recorded), preventing dynamic bond-price refund inflation
    /// (`[C-01]`).
    #[inline]
    pub fn release_state_bond_mem(&mut self, object_id: &Hash32, update_acc: bool) -> u128 {
        self.set_state_bond_lock_mem(*object_id, 0, update_acc)
    }

    /// Returns the exact originally locked state-rent bond (in bits) for `object_id`, or `0`.
    #[inline]
    pub fn locked_state_bond(&self, object_id: &Hash32) -> u128 {
        self.state_bond_locks.get(object_id).copied().unwrap_or(0)
    }

    /// Appends state bond lock snapshot records (`SetStateBondLockWithOwner` when an owner is
    /// recorded, or legacy `SetStateBondLock` otherwise).
    pub fn push_state_bond_locks_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        for (&object_id, &locked_bond_bits) in &self.state_bond_locks {
            if locked_bond_bits > 0 {
                if let Some(&owner) = self.state_bond_lock_owners.get(&object_id) {
                    out.push(crate::WalRecord::SetStateBondLockWithOwner {
                        object_id,
                        owner,
                        locked_bond_bits,
                    });
                } else {
                    out.push(crate::WalRecord::SetStateBondLock {
                        object_id,
                        locked_bond_bits,
                    });
                }
            }
        }
    }

    /// Returns pending swept dust bits not yet dripped into the Security Endurance Pool (`P-C10`).
    #[inline]
    pub const fn pending_dust_swept_bits(&self) -> u128 {
        self.dust_swept_bits
            .saturating_sub(self.dust_swept_dripped_bits)
    }

    /// Sets [`Self::dust_swept_dripped_bits`] to `dripped_bits`, clamping to
    /// `<= self.dust_swept_bits` (`RA2-MED-03`) and updating `state_tree` when `update_acc` is
    /// true (`P-C10`).
    pub(crate) fn set_dust_swept_dripped_mem(&mut self, dripped_bits: u128, update_acc: bool) {
        let clamped = dripped_bits.min(self.dust_swept_bits);
        let prev = self.dust_swept_dripped_bits;
        self.dust_swept_dripped_bits = clamped;
        if update_acc && prev != clamped {
            let old_h = (prev > 0).then(|| crate::state_leaves::dust_swept_dripped_leaf_hash(prev));
            let new_h =
                (clamped > 0).then(|| crate::state_leaves::dust_swept_dripped_leaf_hash(clamped));
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    /// Advances [`Self::dust_swept_dripped_bits`] atomically by `delta_bits` (`P-C10`), clamping
    /// to `<= self.dust_swept_bits` (`RA2-MED-03`) and updating `state_tree` and
    /// `epoch_mutated_keys`.
    pub fn record_dust_swept_dripped(&mut self, delta_bits: u128) {
        if delta_bits == 0 {
            return;
        }
        let prev = self.dust_swept_dripped_bits;
        let next = self
            .dust_swept_dripped_bits
            .saturating_add(delta_bits)
            .min(self.dust_swept_bits);
        self.set_dust_swept_dripped_mem(next, true);
        if prev != next && next > 0 {
            self.epoch_mutated_keys
                .insert(crate::state_leaves::dust_swept_dripped_leaf_hash(next));
        }
    }

    /// Builds the atomic [`crate::WalRecord::SetDustSweptDripped`] advancing
    /// [`Self::dust_swept_dripped_bits`] by `delta_bits` without mutating `&self` (`P-C10`).
    #[inline]
    pub const fn dust_swept_dripped_record(&self, delta_bits: u128) -> crate::WalRecord {
        crate::WalRecord::SetDustSweptDripped {
            dust_swept_dripped_bits: self.dust_swept_dripped_bits.saturating_add(delta_bits),
        }
    }

    /// Appends [`crate::WalRecord::SetDustSweptDripped`] when `dust_swept_dripped_bits > 0`.
    pub fn push_dust_swept_dripped_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if self.dust_swept_dripped_bits > 0 {
            out.push(crate::WalRecord::SetDustSweptDripped {
                dust_swept_dripped_bits: self.dust_swept_dripped_bits,
            });
        }
    }

    /// Returns `true` iff consensus-gated shielded-pool sunset is active (`P-C03`).
    #[inline]
    pub const fn is_pq_pool_sunset(&self) -> bool {
        self.pq_pool_sunset.is_some()
    }

    /// State-root leaf for [`Self::pq_pool_sunset`], omitted while `None`.
    #[inline]
    pub fn pq_pool_sunset_leaf(&self) -> Option<Hash32> {
        self.pq_pool_sunset.as_ref().map(PoolSunsetState::leaf_hash)
    }

    /// Activates or updates [`Self::pq_pool_sunset`] (`P-C03`), updating `state_tree` when
    /// `update_acc` is true.
    pub(crate) fn activate_pq_pool_sunset_mem(
        &mut self,
        sunset: PoolSunsetState,
        update_acc: bool,
    ) {
        let next = Some(sunset);
        if update_acc && self.pq_pool_sunset != next {
            let old_h = self.pq_pool_sunset_leaf();
            let new_h = Some(sunset.leaf_hash());
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        self.pq_pool_sunset = next;
    }

    /// Appends [`crate::WalRecord::SetPqPoolSunset`] when sunset is active.
    pub fn push_pq_pool_sunset_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        if let Some(sunset) = self.pq_pool_sunset {
            out.push(crate::WalRecord::SetPqPoolSunset { sunset });
        }
    }

    /// Returns the persisted [`AgentQuotaPolicy`] for `(owner, agent)`, if any.
    #[inline]
    pub fn agent_quota_policy(
        &self,
        owner: &Address,
        agent: &Address,
    ) -> Option<&AgentQuotaPolicy> {
        self.agent_quota_policies.get(&(*owner, *agent))
    }

    /// Returns the number of [`AgentQuotaPolicy`] entries currently bound to `owner`.
    pub fn agent_quota_policy_count(&self, owner: &Address) -> usize {
        self.agent_quota_policies
            .range(
                (*owner, Address::from_bytes([0x00; 32]))
                    ..=(*owner, Address::from_bytes([0xFF; 32])),
            )
            .count()
    }

    /// Returns the cumulative spend in bits already consumed by `(owner, agent)` during `epoch`
    /// (`0` when no spend has been recorded in `epoch`).
    #[inline]
    pub fn agent_quota_epoch_spent(
        &self,
        owner: &Address,
        agent: &Address,
        epoch: EpochId,
    ) -> u128 {
        match self.agent_quota_epoch_spends.get(&(*owner, *agent)) {
            Some(&(ep, spent)) if ep == epoch => spent,
            _ => 0,
        }
    }

    /// Inserts, updates, or revokes a persisted [`AgentQuotaPolicy`] for `owner`, enforcing
    /// `policy.validate()` and [`MAX_AGENT_POLICIES_PER_ACCOUNT`] for new bindings.
    pub(crate) fn upsert_agent_quota_policy_mem(
        &mut self,
        owner: Address,
        policy: AgentQuotaPolicy,
        update_acc: bool,
    ) -> bool {
        if policy.validate().is_err() {
            return false;
        }
        let agent = policy.agent_key.to_address();
        let key = (owner, agent);
        if !self.agent_quota_policies.contains_key(&key)
            && self.agent_quota_policy_count(&owner) >= MAX_AGENT_POLICIES_PER_ACCOUNT
        {
            return false;
        }
        let new_h =
            update_acc.then(|| crate::state_leaves::agent_quota_policy_leaf_hash(&owner, &policy));
        let new_active = !policy.revoked_by_owner;
        let old = self.agent_quota_policies.insert(key, policy);
        self.adjust_agent_quota_protection(owner, old.as_ref(), Some(new_active));
        if update_acc {
            let old_h = old
                .as_ref()
                .map(|p| crate::state_leaves::agent_quota_policy_leaf_hash(&owner, p));
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        true
    }

    /// Sets the cumulative per-epoch spend for `(owner, agent)` at `epoch` (`epoch_spent_bits == 0`
    /// clears the entry), updating `state_tree` when `update_acc` is true.
    pub(crate) fn record_agent_quota_spend_mem(
        &mut self,
        owner: Address,
        agent: Address,
        epoch: EpochId,
        epoch_spent_bits: u128,
        update_acc: bool,
    ) {
        let key = (owner, agent);
        let old = if epoch_spent_bits == 0 {
            self.agent_quota_epoch_spends.remove(&key)
        } else {
            self.agent_quota_epoch_spends
                .insert(key, (epoch, epoch_spent_bits))
        };
        if update_acc {
            let old_h = old.filter(|&(_, s)| s > 0).map(|(ep, s)| {
                crate::state_leaves::agent_quota_spend_leaf_hash(&owner, &agent, ep, s)
            });
            let new_h = (epoch_spent_bits > 0).then(|| {
                crate::state_leaves::agent_quota_spend_leaf_hash(
                    &owner,
                    &agent,
                    epoch,
                    epoch_spent_bits,
                )
            });
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    /// Appends snapshot WAL records for all persisted [`Self::agent_quota_policies`] and non-zero
    /// [`Self::agent_quota_epoch_spends`].
    pub fn push_agent_quotas_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        for (&(owner, _), policy) in &self.agent_quota_policies {
            out.push(crate::WalRecord::UpsertAgentQuotaPolicy {
                tx_id: None,
                owner,
                policy: policy.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            });
        }
        for (&(owner, agent), &(epoch, epoch_spent_bits)) in &self.agent_quota_epoch_spends {
            if epoch_spent_bits > 0 {
                out.push(crate::WalRecord::RecordAgentQuotaSpend {
                    tx_id: None,
                    owner,
                    agent,
                    epoch,
                    epoch_spent_bits,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
        }
    }

    /// Prunes all parallel `lane_nonces` entries belonging to `owner` (called on archival or
    /// cleanup so dormant accounts never leak `lane_nonces` RAM forever, `[C-06]`), returning the
    /// number of removed lane entries.
    pub fn prune_account_lane_nonces(&mut self, owner: &Address, update_acc: bool) -> usize {
        let lanes: Vec<(u32, u64)> = self
            .lane_nonces
            .range((*owner, 0u32)..=(*owner, u32::MAX))
            .map(|(&(_, lane), &seq)| (lane, seq))
            .collect();
        let count = lanes.len();
        for (lane, seq) in lanes {
            self.lane_nonces.remove(&(*owner, lane));
            if update_acc {
                self.state_tree
                    .remove(&crate::state_leaves::lane_leaf_hash(owner, lane, seq));
            }
        }
        count
    }

    /// `O(log N)` zero-clone check whether `addr` holds a tracked miner balance (`S2-3.1`),
    /// replacing full `BTreeSet<Address>` clones of `miner_balances.keys()` every epoch seal.
    #[inline]
    pub fn is_proven_miner(&self, addr: &Address) -> bool {
        self.miner_balances.get(addr).is_some_and(|a| !a.is_zero())
    }

    /// Evicts all zero-balance entries from [`Self::miner_balances`] (`[C-06]`), returning the
    /// number of removed entries (zero-balance entries are never committed to `state_tree`).
    pub fn evict_zero_miner_balances(&mut self) -> usize {
        let before = self.miner_balances.len();
        self.miner_balances.retain(|_, amt| !amt.is_zero());
        before - self.miner_balances.len()
    }

    /// Default hot cap for `miner_balances` before daily bounded inactive-dust pruning runs (`H-09`).
    pub const MAX_HOT_MINER_BALANCES: usize = 65_536;
    /// Maximum inactive dust miner balances swept per daily epoch cadence (`H-09`).
    pub const MAX_DAILY_MINER_PRUNE: usize = 4_096;

    /// Read-only deterministic preview of the exact victims [`Self::prune_inactive_miner_balances`]
    /// will evict, used by [`crate::LedgerUndoLog`] for exact `O(k)` rollback (`H-09`).
    pub fn preview_prune_inactive_miner_balances(
        &self,
        max_retained: usize,
        dust_threshold: Amount,
        max_evict_per_call: usize,
    ) -> Vec<(Address, Amount)> {
        if max_evict_per_call == 0 || self.miner_balances.len() <= max_retained {
            return Vec::new();
        }
        let target = (self.miner_balances.len() - max_retained).min(max_evict_per_call);
        let scan_cap = target.saturating_mul(8).max(1_024);
        let mut victims = Vec::with_capacity(target);
        for (&addr, &amt) in self.miner_balances.iter().take(scan_cap) {
            if amt.is_zero() || (amt < dust_threshold && !self.accounts.contains_key(&addr)) {
                victims.push((addr, amt));
                if victims.len() >= target {
                    break;
                }
            }
        }
        victims
    }

    /// Bounded RAM-capping eviction for [`Self::miner_balances`] (`S2-3.1`, `H-09`): when
    /// `miner_balances.len() > max_retained`, evicts at most `max_evict_per_call` inactive
    /// entries whose balance is zero or strictly below `dust_threshold` and absent from hot
    /// `accounts` (bounded scan of at most `max_evict_per_call * 8` entries per seal so a 60s
    /// epoch seal never stalls at 1B miners). Updates `miner_balances_total_bits` and `state_tree`
    /// and returns `(evicted_count, evicted_bits)`.
    pub fn prune_inactive_miner_balances(
        &mut self,
        max_retained: usize,
        dust_threshold: Amount,
        max_evict_per_call: usize,
        update_acc: bool,
    ) -> (usize, u128) {
        let victims = self.preview_prune_inactive_miner_balances(
            max_retained,
            dust_threshold,
            max_evict_per_call,
        );
        if victims.is_empty() {
            return (0, 0);
        }
        let mut swept_bits = 0u128;
        for (addr, amt) in &victims {
            self.miner_balances.remove(addr);
            if !amt.is_zero() {
                self.miner_balances_total_bits =
                    self.miner_balances_total_bits.saturating_sub(amt.bits());
                swept_bits = swept_bits.saturating_add(amt.bits());
                if update_acc {
                    self.state_tree
                        .remove(&crate::state_leaves::miner_balance_leaf_hash(addr, *amt));
                }
            }
        }
        (victims.len(), swept_bits)
    }

    /// Sweeps dormant dust/zero entries from [`Self::miner_balances`] whose balance is strictly
    /// below `dust_threshold` and whose owner is absent from hot `accounts` (`[C-06]`), updating
    /// `miner_balances_total_bits` and `state_tree` and returning `(swept_count, swept_bits)`.
    pub fn sweep_dormant_miner_balances(
        &mut self,
        dust_threshold: Amount,
        max_sweep: usize,
        update_acc: bool,
    ) -> (usize, u128) {
        if max_sweep == 0 {
            return (0, 0);
        }
        let victims: Vec<(Address, Amount)> = self
            .miner_balances
            .iter()
            .filter(|&(addr, &amt)| {
                amt.is_zero() || (amt < dust_threshold && !self.accounts.contains_key(addr))
            })
            .take(max_sweep)
            .map(|(&addr, &amt)| (addr, amt))
            .collect();
        let mut swept_bits = 0u128;
        for (addr, amt) in &victims {
            self.miner_balances.remove(addr);
            if !amt.is_zero() {
                self.miner_balances_total_bits =
                    self.miner_balances_total_bits.saturating_sub(amt.bits());
                swept_bits = swept_bits.saturating_add(amt.bits());
                if update_acc {
                    self.state_tree
                        .remove(&crate::state_leaves::miner_balance_leaf_hash(addr, *amt));
                }
            }
        }
        (victims.len(), swept_bits)
    }

    /// Post-seal hygiene hook (`[C-06]`): deterministically consumes `epoch_mutated_keys` into
    /// [`Self::last_epoch_state_diff_root`], evicts zero `miner_balances`, and optionally prunes
    /// non-nullifier `finalized_txs` older than `finalized_tx_cutoff_epoch`.
    pub fn run_post_seal_hygiene(
        &mut self,
        finalized_tx_cutoff_epoch: Option<EpochId>,
    ) -> (Hash32, usize, usize) {
        let diff_root = self.take_epoch_state_diff_root();
        let zero_miners = self.evict_zero_miner_balances();
        let pruned_txs =
            finalized_tx_cutoff_epoch.map_or(0, |cutoff| self.prune_finalized_txs_before(cutoff));
        (diff_root, zero_miners, pruned_txs)
    }

    /// Appends a [`crate::WalRecord::UpsertSwapOffer`] snapshot record for every active swap offer.
    pub fn push_swap_offers_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        for offer in self.swap_offers.values() {
            out.push(crate::WalRecord::UpsertSwapOffer {
                offer: offer.clone(),
            });
        }
    }

    /// Inserts or updates a cross-chain atomic swap offer (bounded to [`MAX_SWAP_OFFERS`]),
    /// updating `locked_contracts_total_bits` and `state_tree`. Returns `false` if inserting a new
    /// offer would exceed capacity.
    #[must_use]
    pub fn apply_upsert_swap_offer_mem(
        &mut self,
        offer: AtomicSwapOffer,
        update_acc: bool,
    ) -> bool {
        let id = offer.offer_id;
        if !self.swap_offers.contains_key(&id) && self.swap_offers.len() >= MAX_SWAP_OFFERS {
            return false;
        }
        let new_bits = offer.xcr_amount.bits();
        let new_maker = offer.maker_address;
        let new_h = update_acc.then(|| crate::state_leaves::swap_offer_leaf_hash(&offer));
        let old = self.swap_offers.insert(id, offer);
        self.adjust_swap_offer_protection(old.as_ref(), Some(new_maker));
        let old_bits = old.as_ref().map_or(0, |prev| prev.xcr_amount.bits());
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_bits)
            .saturating_add(new_bits);
        if update_acc {
            let old_h = old.as_ref().map(crate::state_leaves::swap_offer_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
        true
    }

    /// Removes an active cross-chain atomic swap offer by `offer_id`, updating
    /// `locked_contracts_total_bits` and `state_tree`.
    pub(crate) fn apply_remove_swap_offer_mem(&mut self, offer_id: &Hash32, update_acc: bool) {
        let old = self.swap_offers.remove(offer_id);
        if let Some(prev) = old.as_ref() {
            self.adjust_swap_offer_protection(Some(prev), None);
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(prev.xcr_amount.bits());
            if update_acc {
                let old_h = crate::state_leaves::swap_offer_leaf_hash(prev);
                self.state_tree.replace(Some(&old_h), None);
            }
        }
    }

    /// Inserts or updates an extension rollup registry entry (`S-05`), updating
    /// `locked_contracts_total_bits` (for `entry.bond`) and `state_tree`.
    pub fn apply_extension_entry_mem(&mut self, entry: ExtensionRegistryEntry, update_acc: bool) {
        let id = entry.extension_id;
        let new_bond_bits = entry.bond.bits();
        let new_owner = entry.owner;
        let new_h = update_acc.then(|| crate::state_leaves::extension_leaf_hash(&entry));
        let old = self.extensions.insert(id, entry);
        self.adjust_extension_protection(old.as_ref(), Some(new_owner));
        let old_bond_bits = old.as_ref().map_or(0, |prev| prev.bond.bits());
        self.locked_contracts_total_bits = self
            .locked_contracts_total_bits
            .saturating_sub(old_bond_bits)
            .saturating_add(new_bond_bits);
        if update_acc {
            let old_h = old.as_ref().map(crate::state_leaves::extension_leaf_hash);
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    /// Sets the locked turnstile balance for `(extension_id, asset_id)` (`S-05`), updating
    /// `state_tree` and `locked_contracts_total_bits` (for native XCR `asset_id == Hash32::ZERO`).
    pub fn set_extension_locked_mem(
        &mut self,
        extension_id: Hash32,
        asset_id: Hash32,
        amount: Amount,
        update_acc: bool,
    ) {
        let old = if amount.is_zero() {
            self.extension_locked.remove(&(extension_id, asset_id))
        } else {
            self.extension_locked
                .insert((extension_id, asset_id), amount)
        };
        if asset_id == Hash32::ZERO {
            let old_bits = old.map_or(0, Amount::bits);
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(old_bits)
                .saturating_add(amount.bits());
        }
        if update_acc {
            let old_h = old.filter(|a| !a.is_zero()).map(|a| {
                crate::state_leaves::extension_locked_leaf_hash(&extension_id, &asset_id, a)
            });
            let new_h = (!amount.is_zero()).then(|| {
                crate::state_leaves::extension_locked_leaf_hash(&extension_id, &asset_id, amount)
            });
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    /// Returns the frozen [`HolderProposalSnapshot`] recorded for upgrade proposal `version`, if
    /// any (`RA3-CRIT-03`).
    #[inline]
    pub fn holder_proposal_snapshot(&self, version: u16) -> Option<&HolderProposalSnapshot> {
        self.holder_proposal_snapshots.get(&version)
    }

    /// Records or updates the frozen [`HolderProposalSnapshot`] for upgrade proposal `version`
    /// (`RA3-CRIT-03`), updating `state_tree` when `update_acc` is true.
    pub(crate) fn set_holder_proposal_snapshot_mem(
        &mut self,
        version: u16,
        snapshot: HolderProposalSnapshot,
        update_acc: bool,
    ) {
        let new_h = update_acc
            .then(|| crate::state_leaves::holder_proposal_snapshot_leaf_hash(version, &snapshot));
        let old = self.holder_proposal_snapshots.insert(version, snapshot);
        if update_acc && old != Some(snapshot) {
            let old_h = old
                .as_ref()
                .map(|s| crate::state_leaves::holder_proposal_snapshot_leaf_hash(version, s));
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    /// Appends canonical [`crate::WalRecord::SetHolderProposalSnapshot`] snapshot records in
    /// ascending `version` order (`RA3-CRIT-03`).
    pub fn push_holder_proposal_snapshots_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        for (&version, &snapshot) in &self.holder_proposal_snapshots {
            out.push(crate::WalRecord::SetHolderProposalSnapshot { version, snapshot });
        }
    }

    /// Returns the dedicated cross-shard locked turnstile balance (in bits/units) for
    /// `(source_shard, dest_shard, asset_id)` (`RA3-CRIT-05`).
    #[inline]
    pub fn cross_shard_locked_bits(
        &self,
        source_shard: u32,
        dest_shard: u32,
        asset_id: &Hash32,
    ) -> u128 {
        self.cross_shard_locked
            .get(&(source_shard, dest_shard, *asset_id))
            .copied()
            .unwrap_or(0)
    }

    /// Sets the dedicated cross-shard locked turnstile balance for
    /// `(source_shard, dest_shard, asset_id)` (`RA3-CRIT-05`), updating `state_tree` and folding
    /// native XCR (`asset_id == Hash32::ZERO`) into [`Self::locked_contracts_total_bits`]. Passing
    /// `locked_bits == 0` removes the entry cleanly.
    pub(crate) fn set_cross_shard_locked_mem(
        &mut self,
        source_shard: u32,
        dest_shard: u32,
        asset_id: Hash32,
        locked_bits: u128,
        update_acc: bool,
    ) {
        let key = (source_shard, dest_shard, asset_id);
        let old = if locked_bits == 0 {
            self.cross_shard_locked.remove(&key)
        } else {
            self.cross_shard_locked.insert(key, locked_bits)
        };
        let old_bits = old.unwrap_or(0);
        if asset_id == Hash32::ZERO {
            self.locked_contracts_total_bits = self
                .locked_contracts_total_bits
                .saturating_sub(old_bits)
                .saturating_add(locked_bits);
        }
        if update_acc && old_bits != locked_bits {
            let old_h = (old_bits > 0).then(|| {
                crate::state_leaves::cross_shard_locked_leaf_hash(
                    source_shard,
                    dest_shard,
                    &asset_id,
                    old_bits,
                )
            });
            let new_h = (locked_bits > 0).then(|| {
                crate::state_leaves::cross_shard_locked_leaf_hash(
                    source_shard,
                    dest_shard,
                    &asset_id,
                    locked_bits,
                )
            });
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    /// Appends canonical [`crate::WalRecord::SetCrossShardLocked`] snapshot records for every
    /// non-zero cross-shard turnstile balance in ascending `(source_shard, dest_shard, asset_id)`
    /// order (`RA3-CRIT-05`).
    pub fn push_cross_shard_locked_snapshot(&self, out: &mut Vec<crate::WalRecord>) {
        for (&(source_shard, dest_shard, asset_id), &locked_bits) in &self.cross_shard_locked {
            if locked_bits > 0 {
                out.push(crate::WalRecord::SetCrossShardLocked {
                    source_shard,
                    dest_shard,
                    asset_id,
                    locked_bits,
                });
            }
        }
    }

    /// Canonical price-time key for [`Self::open_order_index`].
    #[inline]
    pub fn order_index_key(order: &StoredOrder) -> (Hash32, bool, u128, u64, Hash32) {
        let is_bid = !order.is_sell_asset;
        let sort_price = if is_bid {
            u128::MAX - order.price_bits_per_unit
        } else {
            order.price_bits_per_unit
        };
        (
            order.asset_id,
            is_bid,
            sort_price,
            order.seq_priority,
            order.order_id,
        )
    }

    /// Rebuilds [`Self::open_order_index`] from active entries in [`Self::book_orders`].
    pub fn rebuild_open_order_index(&mut self) {
        self.open_order_index.clear();
        for order in self.book_orders.values() {
            if !order.closed && order.remaining_units > 0 {
                self.open_order_index
                    .insert(Self::order_index_key(order), ());
            }
        }
    }

    /// Returns up to `limit` best open bids for `asset_id` in `O(log N + limit)` time,
    /// ordered highest price first, then earliest `seq_priority`, then lowest `order_id`.
    pub fn best_open_bids(&self, asset_id: &Hash32, limit: usize) -> Vec<&StoredOrder> {
        self.best_open_bids_above(asset_id, 0, limit)
    }

    /// Returns up to `limit` best open bids for `asset_id` with `price >= min_price_bits`
    /// in `O(log N + limit)` time.
    pub fn best_open_bids_above(
        &self,
        asset_id: &Hash32,
        min_price_bits: u128,
        limit: usize,
    ) -> Vec<&StoredOrder> {
        if limit == 0 {
            return Vec::new();
        }
        let lo = (*asset_id, true, 0u128, 0u64, Hash32::ZERO);
        let hi = (
            *asset_id,
            true,
            u128::MAX - min_price_bits,
            u64::MAX,
            Hash32([0xFF; 32]),
        );
        self.open_order_index
            .range(lo..=hi)
            .filter_map(|((_, _, _, _, oid), ())| {
                self.book_orders
                    .get(oid)
                    .filter(|o| !o.closed && o.remaining_units > 0 && !o.is_sell_asset)
            })
            .take(limit)
            .collect()
    }

    /// Returns up to `limit` best open asks for `asset_id` in `O(log N + limit)` time,
    /// ordered lowest price first, then earliest `seq_priority`, then lowest `order_id`.
    pub fn best_open_asks(&self, asset_id: &Hash32, limit: usize) -> Vec<&StoredOrder> {
        self.best_open_asks_below(asset_id, u128::MAX, limit)
    }

    /// Returns up to `limit` best open asks for `asset_id` with `price <= max_price_bits`
    /// in `O(log N + limit)` time.
    pub fn best_open_asks_below(
        &self,
        asset_id: &Hash32,
        max_price_bits: u128,
        limit: usize,
    ) -> Vec<&StoredOrder> {
        if limit == 0 {
            return Vec::new();
        }
        let lo = (*asset_id, false, 0u128, 0u64, Hash32::ZERO);
        let hi = (
            *asset_id,
            false,
            max_price_bits,
            u64::MAX,
            Hash32([0xFF; 32]),
        );
        self.open_order_index
            .range(lo..=hi)
            .filter_map(|((_, _, _, _, oid), ())| {
                self.book_orders
                    .get(oid)
                    .filter(|o| !o.closed && o.remaining_units > 0 && o.is_sell_asset)
            })
            .take(limit)
            .collect()
    }

    // -----------------------------------------------------------------------------------------
    // Incremental O(log N) secondary indices for archival protection (`S2-3.4`), handle expiry
    // (`S2-3.6`), key-rotation handle updates (`S3-07`), and inheritance scheduling (`S3-11`).
    // -----------------------------------------------------------------------------------------

    #[inline]
    pub(crate) fn inc_account_protection(&mut self, addr: Address) {
        let entry = self.account_protection_refcount.entry(addr).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    #[inline]
    pub(crate) fn dec_account_protection(&mut self, addr: Address) {
        if let Some(count) = self.account_protection_refcount.get_mut(&addr) {
            if *count <= 1 {
                self.account_protection_refcount.remove(&addr);
            } else {
                *count -= 1;
            }
        }
    }

    #[inline]
    pub(crate) fn add_account_locked_bits(&mut self, addr: Address, bits: u128) {
        if bits == 0 {
            return;
        }
        let entry = self.account_locked_contract_bits.entry(addr).or_insert(0);
        *entry = entry.saturating_add(bits);
    }

    #[inline]
    pub(crate) fn sub_account_locked_bits(&mut self, addr: Address, bits: u128) {
        if bits == 0 {
            return;
        }
        if let Some(cur) = self.account_locked_contract_bits.get_mut(&addr) {
            *cur = cur.saturating_sub(bits);
            if *cur == 0 {
                self.account_locked_contract_bits.remove(&addr);
            }
        }
    }

    /// `O(1)` total object count across all 23 collections indexed in
    /// [`Self::account_protection_refcount`].
    #[inline]
    pub(crate) fn protection_source_object_count(&self) -> usize {
        self.handles.len()
            + self.book_orders.len()
            + self.offline_allowances.len()
            + self.htlcs.len()
            + self.pay_channels.len()
            + self.recurring_mandates.len()
            + self.cancellable_sends.len()
            + self.held_payments.len()
            + self.drops.len()
            + self.group_pledges.len()
            + self.milestone_pledges.len()
            + self.asset_balances.len()
            + self.amm_lp_shares.len()
            + self.script_vaults.len()
            + self.deeds.len()
            + self.swap_offers.len()
            + self.extensions.len()
            + self.tokens.len()
            + self.guardian_keys.len()
            + self.cancel_copilots.len()
            + self.deposit_filters.len()
            + self.state_bond_lock_owners.len()
            + self.agent_quota_policies.len()
    }

    #[inline]
    pub(crate) fn account_protection_index_in_sync(&self) -> bool {
        self.account_protection_indexed_objects == self.protection_source_object_count()
    }

    /// `O(log N)` check whether `addr` is protected from dormant archival by any vault, legacy
    /// plan, estate escrow, or active contract/token/LP/handle object (`S2-3.4`).
    #[inline]
    pub fn is_account_protected_fast(&self, addr: &Address) -> bool {
        self.vaults.contains_key(addr)
            || self.legacy_states.contains_key(addr)
            || self.estate_escrows.contains_key(addr)
            || self.guardian_keys.contains_key(addr)
            || self.deposit_filters.contains_key(addr)
            || self
                .cancel_copilots
                .get(addr)
                .is_some_and(|c| !c.is_empty())
            || self
                .account_protection_refcount
                .get(addr)
                .copied()
                .unwrap_or(0)
                > 0
    }

    #[inline]
    pub(crate) fn account_locked_index_in_sync(&self) -> bool {
        self.account_locked_indexed_objects
            == self.htlcs.len() + self.pay_channels.len() + self.book_orders.len()
    }

    #[inline]
    pub(crate) fn handles_by_owner_in_sync(&self) -> bool {
        self.handles_by_owner_indexed_count == self.handles.len()
    }

    #[inline]
    pub(crate) fn legacy_due_index_in_sync(&self) -> bool {
        self.legacy_due_indexed_count == self.legacy_states.len()
    }

    #[inline]
    pub(crate) fn estate_escrow_due_index_in_sync(&self) -> bool {
        self.estate_escrow_due_indexed_count == self.estate_escrows.len()
            && self
                .estate_escrow_due_index
                .len()
                .saturating_add(self.cascaded_estate_escrows.len())
                == self.estate_escrows.len()
    }

    #[inline]
    pub fn finalized_legacy_indices_in_sync(&self) -> bool {
        self.legacy_due_index_in_sync()
            && self.estate_escrow_due_index_in_sync()
            && self.dormancy_index.len() == self.accounts.len()
            && self.vaults_pending_indexed_count == self.vaults.len()
    }

    #[inline]
    pub(crate) fn free_transfers_by_day_in_sync(&self) -> bool {
        self.free_transfers_by_day_indexed_count == self.free_transfers_used_today.len()
            && self.free_transfers_by_day.len() == self.free_transfers_used_today.len()
    }

    #[inline]
    pub(crate) fn deeds_by_owner_in_sync(&self) -> bool {
        self.deeds_by_owner_indexed_count == self.deeds.len()
    }

    #[inline]
    pub(crate) fn vaults_pending_in_sync(&self) -> bool {
        self.vaults_pending_indexed_count == self.vaults.len()
    }

    #[inline]
    pub(crate) fn cancellable_sends_index_in_sync(&self) -> bool {
        self.cancellable_sends_indexed_count == self.cancellable_sends.len()
    }

    #[inline]
    pub(crate) fn milestone_pledges_index_in_sync(&self) -> bool {
        self.milestone_pledges_indexed_count == self.milestone_pledges.len()
    }

    /// `O(1)` check whether any tracked free-transfer counter belongs to a day strictly before
    /// `min_keep_day` (`DA-P4-HIGH-05`).
    #[inline]
    pub fn has_free_transfers_before_day(&self, min_keep_day: u64) -> bool {
        if min_keep_day == 0 {
            return false;
        }
        if self.free_transfers_by_day_in_sync() {
            return self
                .free_transfers_by_day
                .first()
                .is_some_and(|&(day, _)| day < min_keep_day);
        }
        self.free_transfers_used_today
            .keys()
            .any(|&(_, day)| day < min_keep_day)
    }

    /// Returns up to `limit` free-transfer counter entries with `day < min_keep_day`, ordered
    /// oldest-day first (`(day, addr)`), using `O(log N + k)` range scan when indexed.
    pub(crate) fn free_transfers_before_day_capped(
        &self,
        min_keep_day: u64,
        limit: usize,
    ) -> Vec<((Address, u64), u8)> {
        if min_keep_day == 0 || limit == 0 {
            return Vec::new();
        }
        if self.free_transfers_by_day_in_sync() {
            let bound = (min_keep_day, Address::from_bytes([0u8; 32]));
            return self
                .free_transfers_by_day
                .range(..bound)
                .take(limit)
                .filter_map(|&(day, addr)| {
                    self.free_transfers_used_today
                        .get(&(addr, day))
                        .map(|&used| ((addr, day), used))
                })
                .collect();
        }
        let mut stale: Vec<((Address, u64), u8)> = self
            .free_transfers_used_today
            .iter()
            .filter(|&(&(_, day), _)| day < min_keep_day)
            .map(|(&k, &u)| (k, u))
            .collect();
        stale.sort_by_key(|&((addr, day), _)| (day, addr));
        stale.truncate(limit);
        stale
    }

    pub(crate) fn adjust_free_transfer_index(
        &mut self,
        key: (Address, u64),
        had_old: bool,
        has_new: bool,
    ) {
        Self::adjust_obj_count(
            &mut self.free_transfers_by_day_indexed_count,
            had_old,
            has_new,
        );
        if had_old && !has_new {
            self.free_transfers_by_day.remove(&(key.1, key.0));
        } else if !had_old && has_new {
            self.free_transfers_by_day.insert((key.1, key.0));
        }
    }

    /// Rebuilds [`Self::free_transfers_by_day`] from [`Self::free_transfers_used_today`].
    pub fn rebuild_free_transfers_by_day_index(&mut self) {
        self.free_transfers_by_day.clear();
        for &(addr, day) in self.free_transfers_used_today.keys() {
            self.free_transfers_by_day.insert((day, addr));
        }
        self.free_transfers_by_day_indexed_count = self.free_transfers_used_today.len();
    }

    pub(crate) fn adjust_deed_owner_index(
        &mut self,
        deed_id: Hash32,
        old_owner: Option<Address>,
        new_owner: Option<Address>,
    ) {
        Self::adjust_obj_count(
            &mut self.deeds_by_owner_indexed_count,
            old_owner.is_some(),
            new_owner.is_some(),
        );
        if old_owner == new_owner {
            return;
        }
        if let Some(o) = old_owner
            && let Some(set) = self.deeds_by_owner.get_mut(&o)
        {
            set.remove(&deed_id);
            if set.is_empty() {
                self.deeds_by_owner.remove(&o);
            }
        }
        if let Some(n) = new_owner {
            self.deeds_by_owner.entry(n).or_default().insert(deed_id);
        }
    }

    /// Rebuilds [`Self::deeds_by_owner`] from [`Self::deeds`].
    pub fn rebuild_deeds_by_owner_index(&mut self) {
        self.deeds_by_owner.clear();
        for (&id, d) in &self.deeds {
            self.deeds_by_owner.entry(d.owner).or_default().insert(id);
        }
        self.deeds_by_owner_indexed_count = self.deeds.len();
    }

    /// Returns all deed IDs currently owned by `owner` in `O(log N + k_owned)` (`DA-P4-HIGH-05`).
    pub fn deeds_owned_by(&self, owner: &Address) -> Vec<Hash32> {
        if self.deeds_by_owner_in_sync() {
            return self
                .deeds_by_owner
                .get(owner)
                .map_or_else(Vec::new, |set| set.iter().copied().collect());
        }
        self.deeds
            .iter()
            .filter(|(_, d)| d.owner == *owner)
            .map(|(&id, _)| id)
            .collect()
    }

    #[inline]
    pub(crate) fn vault_earliest_pending_unlock(v: &VaultState) -> Option<u64> {
        v.pending.iter().map(|w| w.unlock_at_ms).min()
    }

    pub(crate) fn adjust_vault_pending_index(
        &mut self,
        owner: Address,
        old: Option<&VaultState>,
        new: Option<&VaultState>,
    ) {
        Self::adjust_obj_count(
            &mut self.vaults_pending_indexed_count,
            old.is_some(),
            new.is_some(),
        );
        let old_key = old.and_then(Self::vault_earliest_pending_unlock);
        let new_key = new.and_then(Self::vault_earliest_pending_unlock);
        if old_key != new_key {
            if let Some(t) = old_key {
                self.vaults_with_pending_withdrawals.remove(&(t, owner));
            }
            if let Some(t) = new_key {
                self.vaults_with_pending_withdrawals.insert((t, owner));
            }
        }
    }

    /// Rebuilds [`Self::vaults_with_pending_withdrawals`] from [`Self::vaults`].
    pub fn rebuild_vaults_pending_index(&mut self) {
        self.vaults_with_pending_withdrawals.clear();
        for (&owner, v) in &self.vaults {
            if let Some(t) = Self::vault_earliest_pending_unlock(v) {
                self.vaults_with_pending_withdrawals.insert((t, owner));
            }
        }
        self.vaults_pending_indexed_count = self.vaults.len();
    }

    /// Returns up to `limit` vaults that have at least one pending withdrawal matured at or before
    /// `now_ms`, in `O(log N + k_matured)` (`DA-P4-HIGH-05`).
    pub fn vaults_with_matured_withdrawals(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Vec<(Address, &VaultState)> {
        if limit == 0 {
            return Vec::new();
        }
        if self.vaults_pending_in_sync() {
            let max_addr = Address::from_bytes([0xFF; 32]);
            return self
                .vaults_with_pending_withdrawals
                .range(..=(now_ms, max_addr))
                .take(limit)
                .filter_map(|&(_, owner)| self.vaults.get(&owner).map(|v| (owner, v)))
                .collect();
        }
        self.vaults
            .iter()
            .filter(|(_, v)| v.pending.iter().any(|w| now_ms >= w.unlock_at_ms))
            .take(limit)
            .map(|(&owner, v)| (owner, v))
            .collect()
    }

    pub(crate) fn adjust_cancellable_send_expiry_index(
        &mut self,
        send_id: Hash32,
        old: Option<&StoredCancellableSend>,
        new: Option<&StoredCancellableSend>,
    ) {
        Self::adjust_obj_count(
            &mut self.cancellable_sends_indexed_count,
            old.is_some(),
            new.is_some(),
        );
        let old_key = old.filter(|s| s.is_pending()).map(|s| s.cancel_until_unix);
        let new_key = new.filter(|s| s.is_pending()).map(|s| s.cancel_until_unix);
        if old_key != new_key {
            if let Some(t) = old_key {
                self.cancellable_sends_by_expiry.remove(&(t, send_id));
            }
            if let Some(t) = new_key {
                self.cancellable_sends_by_expiry.insert((t, send_id));
            }
        }
    }

    /// Rebuilds [`Self::cancellable_sends_by_expiry`] from [`Self::cancellable_sends`].
    pub fn rebuild_cancellable_sends_index(&mut self) {
        self.cancellable_sends_by_expiry.clear();
        for (&id, s) in &self.cancellable_sends {
            if s.is_pending() {
                self.cancellable_sends_by_expiry
                    .insert((s.cancel_until_unix, id));
            }
        }
        self.cancellable_sends_indexed_count = self.cancellable_sends.len();
    }

    #[inline]
    pub(crate) fn milestone_pledge_due_unix(
        p: &crate::milestone_pledges::StoredMilestonePledge,
    ) -> Option<u64> {
        use crate::milestone_pledges::{
            MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED, MILESTONE_VETOED,
        };
        if !p.is_live() {
            return None;
        }
        match p.status {
            MILESTONE_OPEN => Some(p.deadline_unix),
            MILESTONE_FUNDED => {
                let released = usize::from(p.released_tranches);
                if released == 0 {
                    if p.tranches.is_empty() { None } else { Some(0) }
                } else {
                    p.tranches.get(released).map(|t| t.unlock_unix)
                }
            }
            MILESTONE_REFUNDED | MILESTONE_VETOED => Some(0),
            _ => None,
        }
    }

    pub(crate) fn adjust_milestone_pledge_due_index(
        &mut self,
        id: Hash32,
        old: Option<&crate::milestone_pledges::StoredMilestonePledge>,
        new: Option<&crate::milestone_pledges::StoredMilestonePledge>,
    ) {
        Self::adjust_obj_count(
            &mut self.milestone_pledges_indexed_count,
            old.is_some(),
            new.is_some(),
        );
        let old_key = old.and_then(Self::milestone_pledge_due_unix);
        let new_key = new.and_then(Self::milestone_pledge_due_unix);
        if old_key != new_key {
            if let Some(t) = old_key {
                self.milestone_pledges_due_index.remove(&(t, id));
            }
            if let Some(t) = new_key {
                self.milestone_pledges_due_index.insert((t, id));
            }
        }
    }

    /// Rebuilds [`Self::milestone_pledges_due_index`] from [`Self::milestone_pledges`].
    pub fn rebuild_milestone_pledges_due_index(&mut self) {
        self.milestone_pledges_due_index.clear();
        for (&id, p) in &self.milestone_pledges {
            if let Some(t) = Self::milestone_pledge_due_unix(p) {
                self.milestone_pledges_due_index.insert((t, id));
            }
        }
        self.milestone_pledges_indexed_count = self.milestone_pledges.len();
    }

    /// Returns up to `limit` live milestone pledge IDs that have an action due at or before
    /// `time_unix`, in `O(log N + k_due)` (`DA-P4-HIGH-05`).
    pub fn milestone_pledges_due_capped(&self, time_unix: u64, limit: usize) -> Vec<Hash32> {
        if limit == 0 {
            return Vec::new();
        }
        if self.milestone_pledges_index_in_sync() {
            let max_id = Hash32([0xFF; 32]);
            return self
                .milestone_pledges_due_index
                .range(..=(time_unix, max_id))
                .take(limit)
                .map(|&(_, id)| id)
                .collect();
        }
        self.milestone_pledges
            .iter()
            .filter(|(_, p)| Self::milestone_pledge_due_unix(p).is_some_and(|due| time_unix >= due))
            .take(limit)
            .map(|(&id, _)| id)
            .collect()
    }

    #[inline]
    pub(crate) fn adjust_obj_count(counter: &mut usize, had_old: bool, has_new: bool) {
        match (had_old, has_new) {
            (false, true) => *counter = counter.saturating_add(1),
            (true, false) => *counter = counter.saturating_sub(1),
            _ => {}
        }
    }

    pub(crate) fn adjust_handle_indices(
        &mut self,
        old: Option<&StoredOnchainHandle>,
        new: Option<&StoredOnchainHandle>,
    ) {
        Self::adjust_obj_count(
            &mut self.handles_by_owner_indexed_count,
            old.is_some(),
            new.is_some(),
        );
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old {
            self.dec_account_protection(o.owner);
            if let Some(set) = self.handles_by_owner.get_mut(&o.owner) {
                set.remove(&o.name);
                if set.is_empty() {
                    self.handles_by_owner.remove(&o.owner);
                }
            }
        }
        if let Some(n) = new {
            self.inc_account_protection(n.owner);
            self.handles_by_owner
                .entry(n.owner)
                .or_default()
                .insert(n.name.clone());
        }
    }

    pub(crate) fn adjust_htlc_indices(
        &mut self,
        old: Option<&StoredHtlc>,
        new: Option<&StoredHtlc>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        Self::adjust_obj_count(
            &mut self.account_locked_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|h| h.status == 0) {
            self.dec_account_protection(o.sender);
            self.dec_account_protection(o.recipient);
            self.sub_account_locked_bits(o.sender, o.amount.bits());
        }
        if let Some(n) = new.filter(|h| h.status == 0) {
            self.inc_account_protection(n.sender);
            self.inc_account_protection(n.recipient);
            self.add_account_locked_bits(n.sender, n.amount.bits());
        }
    }

    pub(crate) fn adjust_pay_channel_indices(
        &mut self,
        old: Option<&StoredPayChannel>,
        new: Option<&StoredPayChannel>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        Self::adjust_obj_count(
            &mut self.account_locked_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|c| !c.closed) {
            self.dec_account_protection(o.payer);
            self.dec_account_protection(o.payee);
            self.sub_account_locked_bits(o.payer, o.deposit.bits());
        }
        if let Some(n) = new.filter(|c| !c.closed) {
            self.inc_account_protection(n.payer);
            self.inc_account_protection(n.payee);
            self.add_account_locked_bits(n.payer, n.deposit.bits());
        }
    }

    pub(crate) fn adjust_book_order_indices(
        &mut self,
        old: Option<&StoredOrder>,
        new: Option<&StoredOrder>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        Self::adjust_obj_count(
            &mut self.account_locked_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|o| !o.closed && o.remaining_units > 0) {
            self.dec_account_protection(o.maker);
            self.sub_account_locked_bits(o.maker, o.escrowed_xcr.bits());
        }
        if let Some(n) = new.filter(|o| !o.closed && o.remaining_units > 0) {
            self.inc_account_protection(n.maker);
            self.add_account_locked_bits(n.maker, n.escrowed_xcr.bits());
        }
    }

    pub(crate) fn adjust_offline_allowance_protection(
        &mut self,
        old: Option<&StoredOfflineAllowance>,
        new: Option<&StoredOfflineAllowance>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|a| !a.closed) {
            self.dec_account_protection(o.owner);
            for c in &o.claims {
                self.dec_account_protection(c.recipient);
            }
        }
        if let Some(n) = new.filter(|a| !a.closed) {
            self.inc_account_protection(n.owner);
            for c in &n.claims {
                self.inc_account_protection(c.recipient);
            }
        }
    }

    pub(crate) fn adjust_recurring_mandate_protection(
        &mut self,
        old: Option<&crate::recurring_mandates::StoredRecurringMandate>,
        new: Option<&crate::recurring_mandates::StoredRecurringMandate>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|m| !m.closed) {
            self.dec_account_protection(o.payer);
            self.dec_account_protection(o.payee);
        }
        if let Some(n) = new.filter(|m| !m.closed) {
            self.inc_account_protection(n.payer);
            self.inc_account_protection(n.payee);
        }
    }

    pub(crate) fn adjust_cancellable_send_protection(
        &mut self,
        old: Option<&StoredCancellableSend>,
        new: Option<&StoredCancellableSend>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|s| s.is_pending()) {
            self.dec_account_protection(o.sender);
            self.dec_account_protection(o.recipient);
        }
        if let Some(n) = new.filter(|s| s.is_pending()) {
            self.inc_account_protection(n.sender);
            self.inc_account_protection(n.recipient);
        }
    }

    pub(crate) fn adjust_held_payment_protection(
        &mut self,
        old: Option<&StoredHeldPayment>,
        new: Option<&StoredHeldPayment>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|h| !h.closed) {
            self.dec_account_protection(o.sender);
            self.dec_account_protection(o.recipient);
        }
        if let Some(n) = new.filter(|h| !h.closed) {
            self.inc_account_protection(n.sender);
            self.inc_account_protection(n.recipient);
        }
    }

    pub(crate) fn adjust_drop_protection(
        &mut self,
        old: Option<&StoredDrop>,
        new: Option<&StoredDrop>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|d| d.remaining_claims > 0) {
            self.dec_account_protection(o.creator);
        }
        if let Some(n) = new.filter(|d| d.remaining_claims > 0) {
            self.inc_account_protection(n.creator);
        }
    }

    pub(crate) fn adjust_group_pledge_protection(
        &mut self,
        old: Option<&StoredGroupPledge>,
        new: Option<&StoredGroupPledge>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|g| g.status == 0) {
            self.dec_account_protection(o.creator);
            self.dec_account_protection(o.beneficiary);
            for &(backer, _) in &o.pledges {
                self.dec_account_protection(backer);
            }
        }
        if let Some(n) = new.filter(|g| g.status == 0) {
            self.inc_account_protection(n.creator);
            self.inc_account_protection(n.beneficiary);
            for &(backer, _) in &n.pledges {
                self.inc_account_protection(backer);
            }
        }
    }

    pub(crate) fn adjust_milestone_pledge_protection(
        &mut self,
        old: Option<&crate::milestone_pledges::StoredMilestonePledge>,
        new: Option<&crate::milestone_pledges::StoredMilestonePledge>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|m| m.held_bits() > 0 || m.status == 0) {
            self.dec_account_protection(o.creator);
            self.dec_account_protection(o.beneficiary);
            for &(backer, _) in &o.pledges {
                self.dec_account_protection(backer);
            }
            for &(backer, _) in &o.owed {
                self.dec_account_protection(backer);
            }
        }
        if let Some(n) = new.filter(|m| m.held_bits() > 0 || m.status == 0) {
            self.inc_account_protection(n.creator);
            self.inc_account_protection(n.beneficiary);
            for &(backer, _) in &n.pledges {
                self.inc_account_protection(backer);
            }
            for &(backer, _) in &n.owed {
                self.inc_account_protection(backer);
            }
        }
    }

    pub(crate) fn adjust_asset_balance_protection(
        &mut self,
        owner: Address,
        old_entry: Option<u64>,
        new_entry: Option<u64>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old_entry.is_some(),
            new_entry.is_some(),
        );
        let was_pos = old_entry.is_some_and(|u| u > 0);
        let is_pos = new_entry.is_some_and(|u| u > 0);
        match (was_pos, is_pos) {
            (false, true) => self.inc_account_protection(owner),
            (true, false) => self.dec_account_protection(owner),
            _ => {}
        }
    }

    pub(crate) fn adjust_amm_lp_protection(
        &mut self,
        owner: Address,
        old_entry: Option<u128>,
        new_entry: Option<u128>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old_entry.is_some(),
            new_entry.is_some(),
        );
        let was_pos = old_entry.is_some_and(|s| s > 0);
        let is_pos = new_entry.is_some_and(|s| s > 0);
        match (was_pos, is_pos) {
            (false, true) => self.inc_account_protection(owner),
            (true, false) => self.dec_account_protection(owner),
            _ => {}
        }
    }

    pub(crate) fn adjust_script_vault_protection(
        &mut self,
        old: Option<&StoredScriptVault>,
        new: Option<&StoredScriptVault>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|v| !v.spent) {
            self.dec_account_protection(o.depositor);
        }
        if let Some(n) = new.filter(|v| !v.spent) {
            self.inc_account_protection(n.depositor);
        }
    }

    pub(crate) fn adjust_deed_protection(
        &mut self,
        old: Option<&StoredDeed>,
        new: Option<&StoredDeed>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old {
            self.dec_account_protection(o.owner);
        }
        if let Some(n) = new {
            self.inc_account_protection(n.owner);
        }
    }

    pub(crate) fn adjust_swap_offer_protection(
        &mut self,
        old: Option<&AtomicSwapOffer>,
        new_maker: Option<Address>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new_maker.is_some(),
        );
        if let Some(o) = old {
            self.dec_account_protection(o.maker_address);
        }
        if let Some(maker) = new_maker {
            self.inc_account_protection(maker);
        }
    }

    pub(crate) fn adjust_extension_protection(
        &mut self,
        old: Option<&ExtensionRegistryEntry>,
        new_owner: Option<Address>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new_owner.is_some(),
        );
        if let Some(o) = old {
            self.dec_account_protection(o.owner);
        }
        if let Some(owner) = new_owner {
            self.inc_account_protection(owner);
        }
    }

    pub(crate) fn adjust_token_protection(
        &mut self,
        old: Option<&StoredToken>,
        new_issuer: Option<Address>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new_issuer.is_some(),
        );
        if let Some(o) = old {
            self.dec_account_protection(o.issuer);
        }
        if let Some(issuer) = new_issuer {
            self.inc_account_protection(issuer);
        }
    }

    pub(crate) fn adjust_guardian_key_protection(
        &mut self,
        map_key: Address,
        old: Option<&StoredGuardianKey>,
        new: Option<&StoredGuardianKey>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old {
            self.dec_account_protection(map_key);
            self.dec_account_protection(o.owner);
        }
        if let Some(n) = new {
            self.inc_account_protection(map_key);
            self.inc_account_protection(n.owner);
        }
    }

    pub(crate) fn adjust_cancel_copilot_protection(
        &mut self,
        map_key: Address,
        old: Option<&StoredCopilot>,
        new: Option<&StoredCopilot>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old.filter(|c| !c.is_empty()) {
            self.dec_account_protection(map_key);
            self.dec_account_protection(o.owner);
        }
        if let Some(n) = new.filter(|c| !c.is_empty()) {
            self.inc_account_protection(map_key);
            self.inc_account_protection(n.owner);
        }
    }

    pub(crate) fn adjust_deposit_filter_protection(
        &mut self,
        map_key: Address,
        old: Option<&StoredDepositFilter>,
        new: Option<&StoredDepositFilter>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old {
            self.dec_account_protection(map_key);
            self.dec_account_protection(o.owner);
        }
        if let Some(n) = new {
            self.inc_account_protection(map_key);
            self.inc_account_protection(n.owner);
        }
    }

    pub(crate) fn adjust_state_bond_owner_protection(
        &mut self,
        old_active_owner: Option<Address>,
        new_active_owner: Option<Address>,
    ) {
        if old_active_owner == new_active_owner {
            return;
        }
        if let Some(old_o) = old_active_owner {
            self.dec_account_protection(old_o);
        }
        if let Some(new_o) = new_active_owner {
            self.inc_account_protection(new_o);
        }
    }

    pub(crate) fn adjust_agent_quota_protection(
        &mut self,
        owner: Address,
        old: Option<&AgentQuotaPolicy>,
        new_active: Option<bool>,
    ) {
        Self::adjust_obj_count(
            &mut self.account_protection_indexed_objects,
            old.is_some(),
            new_active.is_some(),
        );
        if old.is_some_and(|p| !p.revoked_by_owner) {
            self.dec_account_protection(owner);
        }
        if new_active == Some(true) {
            self.inc_account_protection(owner);
        }
    }

    pub(crate) fn legacy_due_keys(state: &StoredLegacyState) -> (Option<u64>, Option<u64>) {
        if state.finalized_epoch.is_some() {
            return (None, None);
        }
        let Some(policy) = &state.policy else {
            return (None, None);
        };
        match state.claim_started_epoch {
            None => (
                Some(
                    state
                        .last_active_epoch
                        .saturating_add(policy.inactivity_epochs),
                ),
                None,
            ),
            Some(started) => (None, Some(started.saturating_add(policy.grace_epochs))),
        }
    }

    pub(crate) fn adjust_legacy_due_indices(
        &mut self,
        owner: Address,
        old: Option<&StoredLegacyState>,
        new: Option<&StoredLegacyState>,
    ) {
        Self::adjust_obj_count(
            &mut self.legacy_due_indexed_count,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old {
            let (c, f) = Self::legacy_due_keys(o);
            if let Some(ep) = c {
                self.legacy_claim_due_index.remove(&(ep, owner));
            }
            if let Some(ep) = f {
                self.legacy_finalize_due_index.remove(&(ep, owner));
            }
        }
        if let Some(n) = new {
            let (c, f) = Self::legacy_due_keys(n);
            if let Some(ep) = c {
                self.legacy_claim_due_index.insert((ep, owner));
            }
            if let Some(ep) = f {
                self.legacy_finalize_due_index.insert((ep, owner));
            }
        }
    }

    pub(crate) fn adjust_estate_escrow_due_index(
        &mut self,
        owner: Address,
        old: Option<&crate::inheritance::CascadingEstateEscrow>,
        new: Option<&crate::inheritance::CascadingEstateEscrow>,
    ) {
        Self::adjust_obj_count(
            &mut self.estate_escrow_due_indexed_count,
            old.is_some(),
            new.is_some(),
        );
        if let Some(o) = old {
            if o.cascaded {
                self.cascaded_estate_escrows.remove(&owner);
            } else {
                self.estate_escrow_due_index
                    .remove(&(o.window_closes_at(), owner));
            }
        }
        if let Some(n) = new {
            if n.cascaded {
                self.cascaded_estate_escrows.insert(owner);
            } else {
                self.estate_escrow_due_index
                    .insert((n.window_closes_at(), owner));
            }
        }
    }

    /// Rebuilds [`Self::handles_by_owner`] from [`Self::handles`] (`S3-07`).
    pub fn rebuild_handles_by_owner_index(&mut self) {
        self.handles_by_owner.clear();
        for h in self.handles.values() {
            self.handles_by_owner
                .entry(h.owner)
                .or_default()
                .insert(h.name.clone());
        }
        self.handles_by_owner_indexed_count = self.handles.len();
    }

    /// Rebuilds [`Self::account_protection_refcount`] and [`Self::account_locked_contract_bits`]
    /// from all active contract collections (`S2-3.4`, `S2-3.6`).
    pub fn rebuild_contract_secondary_indices(&mut self) {
        self.account_protection_refcount.clear();
        self.account_locked_contract_bits.clear();
        let mut prot_counts: BTreeMap<Address, u32> = BTreeMap::new();
        let mut locked_bits: BTreeMap<Address, u128> = BTreeMap::new();
        let inc = |map: &mut BTreeMap<Address, u32>, addr: Address| {
            let e = map.entry(addr).or_insert(0);
            *e = e.saturating_add(1);
        };
        let add_locked = |map: &mut BTreeMap<Address, u128>, addr: Address, bits: u128| {
            if bits > 0 {
                let e = map.entry(addr).or_insert(0);
                *e = e.saturating_add(bits);
            }
        };

        for h in self.handles.values() {
            inc(&mut prot_counts, h.owner);
        }
        for o in self.book_orders.values() {
            if !o.closed && o.remaining_units > 0 {
                inc(&mut prot_counts, o.maker);
                add_locked(&mut locked_bits, o.maker, o.escrowed_xcr.bits());
            }
        }
        for a in self.offline_allowances.values() {
            if !a.closed {
                inc(&mut prot_counts, a.owner);
                for c in &a.claims {
                    inc(&mut prot_counts, c.recipient);
                }
            }
        }
        for h in self.htlcs.values() {
            if h.status == 0 {
                inc(&mut prot_counts, h.sender);
                inc(&mut prot_counts, h.recipient);
                add_locked(&mut locked_bits, h.sender, h.amount.bits());
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                inc(&mut prot_counts, ch.payer);
                inc(&mut prot_counts, ch.payee);
                add_locked(&mut locked_bits, ch.payer, ch.deposit.bits());
            }
        }
        for m in self.recurring_mandates.values() {
            if !m.closed {
                inc(&mut prot_counts, m.payer);
                inc(&mut prot_counts, m.payee);
            }
        }
        for s in self.cancellable_sends.values() {
            if s.is_pending() {
                inc(&mut prot_counts, s.sender);
                inc(&mut prot_counts, s.recipient);
            }
        }
        for hp in self.held_payments.values() {
            if !hp.closed {
                inc(&mut prot_counts, hp.sender);
                inc(&mut prot_counts, hp.recipient);
            }
        }
        for d in self.drops.values() {
            if d.remaining_claims > 0 {
                inc(&mut prot_counts, d.creator);
            }
        }
        for gp in self.group_pledges.values() {
            if gp.status == 0 {
                inc(&mut prot_counts, gp.creator);
                inc(&mut prot_counts, gp.beneficiary);
                for &(backer, _) in &gp.pledges {
                    inc(&mut prot_counts, backer);
                }
            }
        }
        for mp in self.milestone_pledges.values() {
            if mp.held_bits() > 0 || mp.status == 0 {
                inc(&mut prot_counts, mp.creator);
                inc(&mut prot_counts, mp.beneficiary);
                for &(backer, _) in &mp.pledges {
                    inc(&mut prot_counts, backer);
                }
                for &(backer, _) in &mp.owed {
                    inc(&mut prot_counts, backer);
                }
            }
        }
        for (&(owner, _), &units) in &self.asset_balances {
            if units > 0 {
                inc(&mut prot_counts, owner);
            }
        }
        for (&(provider, _), &shares) in &self.amm_lp_shares {
            if shares > 0 {
                inc(&mut prot_counts, provider);
            }
        }
        for sv in self.script_vaults.values() {
            if !sv.spent {
                inc(&mut prot_counts, sv.depositor);
            }
        }
        for d in self.deeds.values() {
            inc(&mut prot_counts, d.owner);
        }
        for o in self.swap_offers.values() {
            inc(&mut prot_counts, o.maker_address);
        }
        for e in self.extensions.values() {
            inc(&mut prot_counts, e.owner);
        }
        for t in self.tokens.values() {
            inc(&mut prot_counts, t.issuer);
        }
        for (&owner, gk) in &self.guardian_keys {
            inc(&mut prot_counts, owner);
            inc(&mut prot_counts, gk.owner);
        }
        for (&owner, cop) in &self.cancel_copilots {
            if !cop.is_empty() {
                inc(&mut prot_counts, owner);
                inc(&mut prot_counts, cop.owner);
            }
        }
        for (&owner, df) in &self.deposit_filters {
            inc(&mut prot_counts, owner);
            inc(&mut prot_counts, df.owner);
        }
        for (&obj_id, &owner) in &self.state_bond_lock_owners {
            if self.state_bond_locks.get(&obj_id).copied().unwrap_or(0) > 0 {
                inc(&mut prot_counts, owner);
            }
        }
        for (&(owner, _), policy) in &self.agent_quota_policies {
            if !policy.revoked_by_owner {
                inc(&mut prot_counts, owner);
            }
        }

        self.account_protection_refcount = prot_counts;
        self.account_protection_indexed_objects = self.protection_source_object_count();
        self.account_locked_contract_bits = locked_bits;
        self.account_locked_indexed_objects =
            self.htlcs.len() + self.pay_channels.len() + self.book_orders.len();
        if !self.estate_escrow_due_index_in_sync() {
            self.rebuild_inheritance_due_indices();
        }
    }

    /// Rebuilds [`Self::legacy_claim_due_index`], [`Self::legacy_finalize_due_index`],
    /// [`Self::estate_escrow_due_index`], and [`Self::cascaded_estate_escrows`] (`S3-11`).
    pub fn rebuild_inheritance_due_indices(&mut self) {
        self.legacy_claim_due_index.clear();
        self.legacy_finalize_due_index.clear();
        for (&owner, st) in &self.legacy_states {
            let (c, f) = Self::legacy_due_keys(st);
            if let Some(ep) = c {
                self.legacy_claim_due_index.insert((ep, owner));
            }
            if let Some(ep) = f {
                self.legacy_finalize_due_index.insert((ep, owner));
            }
        }
        self.legacy_due_indexed_count = self.legacy_states.len();

        self.estate_escrow_due_index.clear();
        self.cascaded_estate_escrows.clear();
        for (&owner, escrow) in &self.estate_escrows {
            if escrow.cascaded {
                self.cascaded_estate_escrows.insert(owner);
            } else {
                self.estate_escrow_due_index
                    .insert((escrow.window_closes_at(), owner));
            }
        }
        self.estate_escrow_due_indexed_count = self.estate_escrows.len();
    }
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
}
