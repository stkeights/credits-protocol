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

//! The records the ledger keeps for each kind of contract and account object.

use alloc::string::String;
use alloc::vec::Vec;
use xcr_contracts::amm_pools::PoolCurve;
use xcr_crypto::PublicKey;
use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};

use crate::WalRecord;

/// Stored `Spending Account` entry pairing public verification key with live balance/nonce state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAccount {
    pub public_key: PublicKey,
    pub state: AccountState,
}

/// Materialized Layer-1 Hash-Time-Locked Conditional Escrow (`HTLC`) for cross-chain atomic swaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHtlc {
    pub escrow_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub hashlock: Hash32,
    pub expiry_unix: u64,
    /// `0 = Open`, `1 = Claimed (preimage revealed)`, `2 = Refunded (expired)`.
    pub status: u8,
    pub revealed_preimage: Option<[u8; 32]>,
}

/// Materialized Layer-1 unidirectional streaming micropayment channel (`PayChan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPayChannel {
    pub channel_id: Hash32,
    pub payer: Address,
    pub payer_pubkey: PublicKey,
    pub payee: Address,
    pub deposit: Amount,
    pub expiry_unix: u64,
    pub closed: bool,
    pub settled_amount: Amount,
}

/// Materialized `CredScript` Pay-to-Script-Hash (`P2SH`) smart vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredScriptVault {
    pub vault_id: Hash32,
    pub depositor: Address,
    pub script_hash: Hash32,
    pub amount: Amount,
    pub spent: bool,
}

/// Materialized cumulative spend & revocation tracker for a `LimitedKeyGrant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSessionState {
    pub session_id: Hash32,
    pub cumulative_spent: Amount,
    pub revoked: bool,
}

/// Materialized fixed-supply token definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredToken {
    pub asset_id: Hash32,
    pub issuer: Address,
    pub ticker: String,
    pub total_supply: u64,
    pub decimals: u8,
}

/// Materialized group pledge: all-or-nothing funding (`PledgeVault`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredGroupPledge {
    pub group_pledge_id: Hash32,
    pub creator: Address,
    pub beneficiary: Address,
    pub title: String,
    pub goal_amount: Amount,
    pub deadline_unix: u64,
    /// `0 = Open`, `1 = Funded (goal met)`, `2 = Refunded (expired below goal)`.
    pub status: u8,
    pub pledges: Vec<(Address, Amount)>,
}

/// Supply check: ledger balance sheet and conservation summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplyCheckReport {
    pub accounts_total: Amount,
    pub stealth_utxos_total: Amount,
    pub locked_contracts_total: Amount,
    /// Held by cold-archived accounts awaiting revival (`archival`).
    pub archived_accounts_total: Amount,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub delta_conservation_verified: bool,
}

/// Materialized limit order (`Ask` escrows `remaining_units` of `asset_id`;
/// `Bid` escrows `escrowed_xcr` in `XCR` bits).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOrder {
    pub order_id: Hash32,
    pub seq_priority: u64,
    pub maker: Address,
    pub asset_id: Hash32,
    pub is_sell_asset: bool,
    pub remaining_units: u64,
    pub price_bits_per_unit: u128,
    pub escrowed_xcr: Amount,
    pub closed: bool,
}

/// Materialized `@name.xcr` handle record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOnchainHandle {
    pub name: String,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub stealth_uri: String,
    /// The epoch the current owner took the handle: by registering it (including re-registering
    /// a handle that was released or freed) or by a transfer from another owner. An owner who
    /// only changes the handle's stealth address keeps it. Under the practice network's genesis
    /// rules every update set it. Apps compare it with the current epoch to warn when a handle
    /// changed owner recently (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
    pub owner_since_epoch: u64,
}

/// Materialized deed: a unique, one-of-a-kind bearer item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDeed {
    pub deed_id: Hash32,
    pub issuer: Address,
    pub owner: Address,
    pub collection: String,
    pub title: String,
    pub content_hash: Hash32,
}

/// Materialized endorsement (a signed claim; only its hash is on-chain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEndorsement {
    pub endorsement_id: Hash32,
    pub endorser: Address,
    pub subject: Address,
    pub schema: String,
    pub claim_commitment: Hash32,
    pub expiry_unix: u64,
    pub revoked: bool,
}

/// Maximum voters allowed in a single advisory poll (`S3-13`, max exact `Counted16` capacity).
pub const MAX_POLL_VOTERS: usize = 65_534;

/// Materialized advisory poll (practice network only; changes no rule).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPoll {
    pub poll_id: Hash32,
    pub proposer: Address,
    pub title: String,
    pub param_key: String,
    pub param_value: u64,
    pub deadline_unix: u64,
    /// `(voter_address, choice: 0=No, 1=Yes, 2=Abstain)`.
    pub votes: Vec<(Address, u8)>,
}

/// Materialized deposit filter: a recipient's opt-in limits on incoming deposits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDepositFilter {
    pub owner: Address,
    pub min_deposit: Amount,
    pub strict_allowlist_only: bool,
    pub allowlist: Vec<Address>,
}

/// Materialized Layer-1 liquidity pool supporting both constant-product (`x * y = k`) and
/// StableSwap (`PoolCurve::StableSwap { amp }`) curves (`[E-07]`, `S2-5.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLiquidityPool {
    /// Pool storage key (`== base_asset_id` for standard 30 bps pools; domain-separated for
    /// 5 bps / 100 bps tiers or token-pair curves).
    pub asset_id: Hash32,
    /// Canonical base token asset ID (`O(1)` tier/base lookup without scanning `tokens`, `S2-5.1`).
    pub base_asset_id: Hash32,
    /// Pool swap fee in basis points (`5`, `30`, `100` for constant-product tiers; `< 10_000`
    /// for StableSwap pairs, `S2-5.1`).
    pub fee_bps: u16,
    pub reserve_xcr: Amount,
    pub reserve_asset: u128,
    pub total_lp_shares: u128,
    /// Pricing curve (`PoolCurve::ConstantProduct` by default; `PoolCurve::StableSwap { amp }` for
    /// low-slippage pegged pairs).
    pub curve: PoolCurve,
}

impl Default for StoredLiquidityPool {
    #[inline]
    fn default() -> Self {
        Self {
            asset_id: Hash32::ZERO,
            base_asset_id: Hash32::ZERO,
            fee_bps: xcr_contracts::amm_pools::POOL_FEE_TIER_STANDARD_BPS,
            reserve_xcr: Amount::ZERO,
            reserve_asset: 0,
            total_lp_shares: 0,
            curve: PoolCurve::ConstantProduct,
        }
    }
}

impl StoredLiquidityPool {
    /// Constructs a standard-tier (`30 bps`) constant-product (`x * y = k`) pool.
    #[inline]
    pub const fn constant_product(
        asset_id: Hash32,
        reserve_xcr: Amount,
        reserve_asset: u128,
        total_lp_shares: u128,
    ) -> Self {
        Self {
            asset_id,
            base_asset_id: asset_id,
            fee_bps: xcr_contracts::amm_pools::POOL_FEE_TIER_STANDARD_BPS,
            reserve_xcr,
            reserve_asset,
            total_lp_shares,
            curve: PoolCurve::ConstantProduct,
        }
    }

    /// Constructs a tiered constant-product pool storing explicit `(base_asset_id, fee_bps)` for
    /// `O(1)` base-asset resolution (`S2-5.1`).
    #[inline]
    pub const fn constant_product_tiered(
        pool_key: Hash32,
        base_asset_id: Hash32,
        fee_bps: u16,
        reserve_xcr: Amount,
        reserve_asset: u128,
        total_lp_shares: u128,
    ) -> Self {
        Self {
            asset_id: pool_key,
            base_asset_id,
            fee_bps,
            reserve_xcr,
            reserve_asset,
            total_lp_shares,
            curve: PoolCurve::ConstantProduct,
        }
    }

    /// Constructs a StableSwap pool with amplification parameter `amp`.
    #[inline]
    pub const fn stable_swap(
        asset_id: Hash32,
        reserve_xcr: Amount,
        reserve_asset: u128,
        total_lp_shares: u128,
        amp: u64,
    ) -> Self {
        Self {
            asset_id,
            base_asset_id: asset_id,
            fee_bps: xcr_contracts::amm_pools::POOL_FEE_TIER_STANDARD_BPS,
            reserve_xcr,
            reserve_asset,
            total_lp_shares,
            curve: PoolCurve::StableSwap { amp },
        }
    }

    /// Constructs a StableSwap pool with explicit `(base_asset_id, fee_bps)` metadata (`S2-5.1`).
    #[inline]
    pub const fn stable_swap_with_tier(
        pool_key: Hash32,
        base_asset_id: Hash32,
        fee_bps: u16,
        reserve_xcr: Amount,
        reserve_asset: u128,
        total_lp_shares: u128,
        amp: u64,
    ) -> Self {
        Self {
            asset_id: pool_key,
            base_asset_id,
            fee_bps,
            reserve_xcr,
            reserve_asset,
            total_lp_shares,
            curve: PoolCurve::StableSwap { amp },
        }
    }

    /// Returns `base_asset_id` when populated, falling back to `asset_id` (`O(1)`).
    #[inline]
    pub fn effective_base_asset_id(&self) -> Hash32 {
        if self.base_asset_id == Hash32::ZERO {
            self.asset_id
        } else {
            self.base_asset_id
        }
    }

    /// Returns the StableSwap amplification parameter `amp`, or `0` for constant-product pools.
    #[inline]
    pub const fn amp(&self) -> u64 {
        match self.curve {
            PoolCurve::ConstantProduct => 0,
            PoolCurve::StableSwap { amp } => amp,
        }
    }
}

/// Materialized held payment, waiting for a recipient who may not be registered yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHeldPayment {
    pub claim_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub expiry_unix: u64,
    pub closed: bool,
}

/// Materialized drop (`xcrdrop1_`): equal shares, one claim per Account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDrop {
    pub drop_id: Hash32,
    pub creator: Address,
    pub each_amount: Amount,
    pub remaining_claims: u16,
    /// Hash of the claim public key the link's secret derives; claims are signed by that key.
    pub claim_key_root: Hash32,
    pub expiry_unix: u64,
    pub claimants: Vec<Address>,
}

/// What the pool fast path keeps in the ledger (`docs/CONSENSUS_PONC.md` §4.3.1): the roots a
/// pool spend may prove against, and the nullifiers frozen because their owner signed two
/// competing spends. Every node holds the same, it is in the state root, and a snapshot
/// carries it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqPoolFastState {
    /// The note-tree root after each of the last seals, oldest first.
    pub anchors: Vec<Hash32>,
    /// `(nullifier key, epoch frozen in, competing transaction id)`, sorted.
    pub frozen: Vec<(Hash32, EpochId, Hash32)>,
}

impl PqPoolFastState {
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty() && self.frozen.is_empty()
    }

    /// Whether `root` is the note-tree root after one of the seals kept as anchors.
    pub fn is_anchor(&self, root: &Hash32) -> bool {
        self.anchors.contains(root)
    }

    /// Whether the nullifier with this key is frozen.
    pub fn is_frozen(&self, nullifier_key: &Hash32) -> bool {
        self.frozen.iter().any(|(nf, _, _)| nf == nullifier_key)
    }

    /// The epoch a nullifier was frozen in and the spends competing for it.
    pub fn frozen_candidates(&self, nullifier_key: &Hash32) -> Option<(EpochId, Vec<Hash32>)> {
        let rows: Vec<&(Hash32, EpochId, Hash32)> = self
            .frozen
            .iter()
            .filter(|(nf, _, _)| nf == nullifier_key)
            .collect();
        let epoch = rows.first()?.1;
        Some((epoch, rows.iter().map(|(_, _, tx)| *tx).collect()))
    }

    /// The state's leaf in the ledger's state root. `frozen` is sorted canonically before hashing.
    pub fn leaf_hash(&self) -> Hash32 {
        let mut anchors = Vec::with_capacity(self.anchors.len() * 32);
        for a in &self.anchors {
            anchors.extend_from_slice(a.as_bytes());
        }
        let mut sorted_frozen = self.frozen.clone();
        sorted_frozen.sort_unstable();
        let mut frozen = Vec::with_capacity(sorted_frozen.len() * 72);
        for (nf, epoch, tx) in &sorted_frozen {
            frozen.extend_from_slice(nf.as_bytes());
            frozen.extend_from_slice(&epoch.0.to_le_bytes());
            frozen.extend_from_slice(tx.as_bytes());
        }
        xcr_crypto::domain_hash(
            "XCR.STATE.POOL_FAST.V1",
            &[
                &(self.anchors.len() as u32).to_le_bytes(),
                &anchors,
                &(sorted_frozen.len() as u32).to_le_bytes(),
                &frozen,
            ],
        )
    }

    /// The record that sets this state.
    pub fn to_record(&self) -> WalRecord {
        WalRecord::SetPqPoolFastState {
            anchors: self.anchors.clone(),
            frozen: self.frozen.clone(),
        }
    }

    /// Emits snapshot records for this fast state chunked to `<= 800` frozen rows (`<= 59.7 KiB`)
    /// per record so every snapshot record stays well within the `64 KiB` / `96 KiB` sync cap.
    ///
    /// Chunk 0 emits [`WalRecord::SetPqPoolFastState`] carrying `self.anchors` and the first slice
    /// of frozen rows (preserving strict atomic-replace semantics unconditionally, even when
    /// `self.anchors` is empty); continuation chunks `idx > 0` emit
    /// [`WalRecord::AppendPqPoolFastFrozen`] to merge remaining frozen rows additively (`RP-2`).
    pub fn to_snapshot_records(&self) -> Vec<WalRecord> {
        const SNAPSHOT_FROZEN_CHUNK: usize = 800;
        if self.is_empty() {
            return Vec::new();
        }
        if self.frozen.is_empty() {
            return alloc::vec![WalRecord::SetPqPoolFastState {
                anchors: self.anchors.clone(),
                frozen: Vec::new(),
            }];
        }
        self.frozen
            .chunks(SNAPSHOT_FROZEN_CHUNK)
            .enumerate()
            .map(|(idx, chunk)| {
                if idx == 0 {
                    WalRecord::SetPqPoolFastState {
                        anchors: self.anchors.clone(),
                        frozen: chunk.to_vec(),
                    }
                } else {
                    WalRecord::AppendPqPoolFastFrozen {
                        frozen: chunk.to_vec(),
                    }
                }
            })
            .collect()
    }
}

/// The upgrade-signalling tally the ledger keeps (`docs/UPGRADES.md` §3, §9): the last epoch
/// counted, and one row per deployment whose window has begun. Every node holds the same, it
/// is in the state root once it is non-empty, and a snapshot carries it. Empty until the first
/// signalling window, so a network with no signalled deployment commits to the same root as before.
#[allow(clippy::type_complexity)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignalTallyState {
    pub last_epoch: Option<EpochId>,
    /// `(version, yes weight, total weight, activation epoch if locked in, basis points if failed)`.
    pub rows: Vec<(u16, u128, u128, Option<u64>, Option<u64>)>,
}

impl SignalTallyState {
    pub fn is_empty(&self) -> bool {
        self.last_epoch.is_none() && self.rows.is_empty()
    }

    /// The state's leaf in the ledger's state root. Row order does not change it.
    pub fn leaf_hash(&self) -> Hash32 {
        let mut rows = self.rows.clone();
        rows.sort_by_key(|row| row.0);
        let mut body = Vec::with_capacity(rows.len() * 42);
        for (version, yes, total, locked, failed) in &rows {
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(&yes.to_le_bytes());
            body.extend_from_slice(&total.to_le_bytes());
            body.extend_from_slice(&locked.unwrap_or(0).to_le_bytes());
            body.push(u8::from(locked.is_some()));
            body.extend_from_slice(&failed.unwrap_or(0).to_le_bytes());
            body.push(u8::from(failed.is_some()));
        }
        let last = self.last_epoch.map_or(0, |epoch| epoch.0);
        xcr_crypto::domain_hash(
            "XCR.STATE.SIGNAL_TALLY.V1",
            &[
                &last.to_le_bytes(),
                &[u8::from(self.last_epoch.is_some())],
                &(rows.len() as u32).to_le_bytes(),
                &body,
            ],
        )
    }

    /// The record that sets this state.
    pub fn to_record(&self) -> WalRecord {
        WalRecord::SetSignalTally {
            last_epoch: self.last_epoch,
            rows: self.rows.clone(),
        }
    }
}

/// Holder-consent tallies the ledger keeps (`docs/UPGRADES.md` §12): one row per deployment
/// whose holders have signalled, plus every signal nullifier counted. Empty until the first
/// sealed holder signal, so a network with a closed pool keeps its prior state root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HolderTallyState {
    /// `(version, yes weight, no weight, pool value at snapshot)`.
    pub rows: Vec<(u16, u128, u128, u128)>,
    /// `(version, signal nullifier)`.
    pub nullifiers: Vec<(u16, Hash32)>,
}

impl HolderTallyState {
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.nullifiers.is_empty()
    }

    pub fn leaf_hash(&self) -> Hash32 {
        let mut rows = self.rows.clone();
        rows.sort_by_key(|row| row.0);
        let mut nullifiers = self.nullifiers.clone();
        nullifiers.sort_unstable();
        let mut body = Vec::with_capacity(rows.len() * 50 + nullifiers.len() * 34);
        for (version, yes, no, pool) in &rows {
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(&yes.to_le_bytes());
            body.extend_from_slice(&no.to_le_bytes());
            body.extend_from_slice(&pool.to_le_bytes());
        }
        for (version, nf) in &nullifiers {
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(nf.as_bytes());
        }
        xcr_crypto::domain_hash(
            "XCR.STATE.HOLDER_TALLY.V1",
            &[
                &(rows.len() as u32).to_le_bytes(),
                &(nullifiers.len() as u32).to_le_bytes(),
                &body,
            ],
        )
    }

    pub fn to_record(&self) -> WalRecord {
        WalRecord::SetHolderTally {
            rows: self.rows.clone(),
            nullifiers: self.nullifiers.clone(),
        }
    }
}

/// Frozen shielded-pool snapshot bound to an upgrade proposal version for holder-consent
/// signalling (`RA3-CRIT-03`, `docs/UPGRADES.md` §12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolderProposalSnapshot {
    pub snapshot_root: [u8; 32],
    pub unspent_root: [u8; 32],
    pub pool_value_at_snapshot: u128,
    pub snapshot_epoch: EpochId,
}

/// Canonical, deterministic, WAL-persisted & state-root-committed snapshot of the three-room
/// [`xcr_primitives::LaneFeeMarket`] congestion fee controller (`[C-24]`).
///
/// Persisting all three lane base fees, minimum fee floors, and capacities inside
/// [`crate::LedgerState`] (WAL, snapshots, `LedgerUndoLog`, and `state_merkle_root()`) guarantees
/// that genesis-replayed, snapshot-synced, and restarted nodes derive bit-exact identical base
/// fees on every epoch seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredLaneFeeMarket {
    pub fast_pay_base_fee_bits: u128,
    pub fast_pay_min_fee_bits: u128,
    pub contract_seal_base_fee_bits: u128,
    pub contract_seal_min_fee_bits: u128,
    pub shielded_pool_base_fee_bits: u128,
    pub shielded_pool_min_fee_bits: u128,
    pub fast_path_lane_capacity: u32,
    pub seal_lane_capacity: u32,
    pub shielded_lane_capacity: u32,
}

impl StoredLaneFeeMarket {
    /// Builds the canonical three-room state matching
    /// [`xcr_primitives::LaneFeeMarket::new_with_capacities`].
    #[inline]
    pub const fn new_with_capacities(
        min_base_fee_bits: u128,
        elastic_1bit_floor: bool,
        fast_path_lane_capacity: u32,
        seal_lane_capacity: u32,
        shielded_lane_capacity: u32,
    ) -> Self {
        let floor = if elastic_1bit_floor {
            xcr_primitives::ELASTIC_FEE_FLOOR_BITS
        } else if min_base_fee_bits == 0 {
            1
        } else {
            min_base_fee_bits
        };
        let initial = if min_base_fee_bits < floor {
            floor
        } else {
            min_base_fee_bits
        };
        Self {
            fast_pay_base_fee_bits: initial,
            fast_pay_min_fee_bits: floor,
            contract_seal_base_fee_bits: initial,
            contract_seal_min_fee_bits: floor,
            shielded_pool_base_fee_bits: initial,
            shielded_pool_min_fee_bits: floor,
            fast_path_lane_capacity: if fast_path_lane_capacity == 0 {
                1
            } else {
                fast_path_lane_capacity
            },
            seal_lane_capacity: if seal_lane_capacity == 0 {
                1
            } else {
                seal_lane_capacity
            },
            shielded_lane_capacity: if shielded_lane_capacity == 0 {
                1
            } else {
                shielded_lane_capacity
            },
        }
    }

    /// Builds the canonical three-room state for default genesis lane capacities.
    #[inline]
    pub const fn new_for_rules(min_base_fee_bits: u128, elastic_1bit_floor: bool) -> Self {
        Self::new_with_capacities(
            min_base_fee_bits,
            elastic_1bit_floor,
            xcr_primitives::LaneFeeMarket::FAST_PATH_LANE_CAPACITY as u32,
            xcr_primitives::LaneFeeMarket::SEAL_LANE_CAPACITY as u32,
            xcr_primitives::LaneFeeMarket::SHIELDED_LANE_CAPACITY as u32,
        )
    }

    /// Captures a [`StoredLaneFeeMarket`] from a live [`xcr_primitives::LaneFeeMarket`] and the
    /// active rules' minimum fee floor.
    #[inline]
    pub fn from_lane_fee_market_for_rules(
        market: &xcr_primitives::LaneFeeMarket,
        min_base_fee_bits: u128,
        elastic_1bit_floor: bool,
    ) -> Self {
        let floor = if elastic_1bit_floor {
            xcr_primitives::ELASTIC_FEE_FLOOR_BITS
        } else {
            min_base_fee_bits.max(1)
        };
        Self::from_lane_fee_market_with_floors(market, floor, floor, floor)
    }

    /// Captures a [`StoredLaneFeeMarket`] from a live [`xcr_primitives::LaneFeeMarket`] with
    /// explicit per-lane minimum fee floors.
    #[inline]
    pub fn from_lane_fee_market_with_floors(
        market: &xcr_primitives::LaneFeeMarket,
        fast_pay_min_fee_bits: u128,
        contract_seal_min_fee_bits: u128,
        shielded_pool_min_fee_bits: u128,
    ) -> Self {
        let clamp_cap = |cap: usize| -> u32 { u32::try_from(cap).unwrap_or(u32::MAX).max(1) };
        let fast_min = fast_pay_min_fee_bits.max(1);
        let seal_min = contract_seal_min_fee_bits.max(1);
        let pool_min = shielded_pool_min_fee_bits.max(1);
        Self {
            fast_pay_base_fee_bits: market.fast_pay.base_fee().bits().max(fast_min),
            fast_pay_min_fee_bits: fast_min,
            contract_seal_base_fee_bits: market.contract_seal.base_fee().bits().max(seal_min),
            contract_seal_min_fee_bits: seal_min,
            shielded_pool_base_fee_bits: market.shielded_pool.base_fee().bits().max(pool_min),
            shielded_pool_min_fee_bits: pool_min,
            fast_path_lane_capacity: clamp_cap(market.fast_path_lane_capacity),
            seal_lane_capacity: clamp_cap(market.seal_lane_capacity),
            shielded_lane_capacity: clamp_cap(market.shielded_lane_capacity),
        }
    }

    /// Materializes a [`xcr_primitives::LaneFeeMarket`] with identical base fees, floors, and
    /// capacities (clamping any zero floors/capacities to `1`).
    #[inline]
    pub fn to_lane_fee_market(&self) -> xcr_primitives::LaneFeeMarket {
        xcr_primitives::LaneFeeMarket {
            fast_pay: xcr_primitives::DynamicFeeController::new_with_bounds(
                self.fast_pay_base_fee_bits,
                self.fast_pay_min_fee_bits,
            ),
            contract_seal: xcr_primitives::DynamicFeeController::new_with_bounds(
                self.contract_seal_base_fee_bits,
                self.contract_seal_min_fee_bits,
            ),
            shielded_pool: xcr_primitives::DynamicFeeController::new_with_bounds(
                self.shielded_pool_base_fee_bits,
                self.shielded_pool_min_fee_bits,
            ),
            fast_path_lane_capacity: (self.fast_path_lane_capacity.max(1)) as usize,
            seal_lane_capacity: (self.seal_lane_capacity.max(1)) as usize,
            shielded_lane_capacity: (self.shielded_lane_capacity.max(1)) as usize,
        }
    }

    /// Reconfigures floors and capacities for active `ProtocolRules` via
    /// [`xcr_primitives::LaneFeeMarket::reconfigure_for_rules`], preserving accumulated congestion
    /// base fees above the new floor.
    pub fn reconfigure_for_rules(
        &mut self,
        min_base_fee_bits: u128,
        elastic_1bit_floor: bool,
        fast_cap: usize,
        seal_cap: usize,
        shielded_cap: usize,
    ) {
        let mut market = self.to_lane_fee_market();
        market.reconfigure_for_rules(
            min_base_fee_bits,
            elastic_1bit_floor,
            fast_cap,
            seal_cap,
            shielded_cap,
        );
        *self =
            Self::from_lane_fee_market_for_rules(&market, min_base_fee_bits, elastic_1bit_floor);
    }

    /// Advances all three fee rooms deterministically at an epoch seal using
    /// [`xcr_primitives::LaneFeeMarket::on_epoch_sealed`].
    pub fn on_epoch_sealed(
        &mut self,
        fast_pay_count: usize,
        contract_op_count: usize,
        pool_spend_count: usize,
    ) {
        let mut market = self.to_lane_fee_market();
        market.on_epoch_sealed(fast_pay_count, contract_op_count, pool_spend_count);
        *self = Self::from_lane_fee_market_with_floors(
            &market,
            self.fast_pay_min_fee_bits,
            self.contract_seal_min_fee_bits,
            self.shielded_pool_min_fee_bits,
        );
    }

    /// Canonical 256-bit state-tree leaf committing all three rooms' base fees, floors, and
    /// capacities (`[C-24]`).
    #[inline]
    pub fn leaf_hash(&self) -> Hash32 {
        xcr_crypto::domain_hash(
            "XCR.STATE.LANE_FEE_MARKET.V1",
            &[
                &self.fast_pay_base_fee_bits.to_le_bytes(),
                &self.fast_pay_min_fee_bits.to_le_bytes(),
                &self.contract_seal_base_fee_bits.to_le_bytes(),
                &self.contract_seal_min_fee_bits.to_le_bytes(),
                &self.shielded_pool_base_fee_bits.to_le_bytes(),
                &self.shielded_pool_min_fee_bits.to_le_bytes(),
                &self.fast_path_lane_capacity.to_le_bytes(),
                &self.seal_lane_capacity.to_le_bytes(),
                &self.shielded_lane_capacity.to_le_bytes(),
            ],
        )
    }
}

/// Consensus-gated shielded-pool sunset state (`P-C03`).
///
/// Once activated in [`crate::LedgerState::pq_pool_sunset`], normal Goldilocks/RPO pool
/// deposits and spends freeze at `frozen_rpo_era` and Year-200 Suite `0x03` (`M31` +
/// `SHAKE256-384`) emergency exits unlock up to `frozen_pool_balance_bits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolSunsetState {
    pub frozen_rpo_era: u32,
    pub activated_epoch: EpochId,
    pub frozen_pool_balance_bits: u128,
    pub reason_code: u8,
}

impl PoolSunsetState {
    /// Canonical 256-bit state-tree leaf committing this consensus-gated pool sunset state.
    #[inline]
    pub fn leaf_hash(&self) -> Hash32 {
        crate::state_leaves::pq_pool_sunset_leaf_hash(self)
    }
}

/// Per-era depth of the parallel `SHAKE256-384` emergency backup note commitment tree
/// (`2^32` notes per era, matching `PQ_POOL_ERA_CAPACITY`), eliminating the Year-385.6 global
/// `2^48` ceiling by rolling over cleanly with each shielded-pool era (`S3-04`).
pub const BACKUP_NOTE_ERA_DEPTH: usize = 32;

/// Maximum depth supported by [`BackupNoteFrontier384`] wire encoding (`48`, covering both
/// depth-32 per-era trees and legacy depth-48 proofs).
pub const BACKUP_NOTE_TREE_384_DEPTH: usize = 48;

const BACKUP_NOTE_384_LEAF_TAG: &str = "XCR.POOL.EMERGENCY.TREE.LEAF.SHAKE256.V1";
const BACKUP_NOTE_384_NODE_TAG: &str = "XCR.POOL.EMERGENCY.TREE.NODE.SHAKE256.V1";

/// Incremental `O(depth)` `SHAKE256-384` Merkle frontier maintaining
/// [`crate::LedgerState::pq_pool_backup_root_384`] bit-identically to
/// `BackupNoteTree384` in `<= 2.4 KiB` RAM (`P-C03`, `S3-04`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupNoteFrontier384 {
    /// Number of backup note commitments appended in the active era (`0..2^32` in per-era mode,
    /// or `0..2^48` in legacy depth-48 mode).
    pub leaves_count: u64,
    /// Filled left-sibling subtrees sorted in ascending level order `d in 0..48`, containing one
    /// entry for each set bit of `leaves_count`.
    pub filled_subtrees: Vec<(u8, [u8; 48])>,
}

/// Outcome of appending one 48-byte backup note commitment in depth-32 per-era mode (`S3-04`):
/// `(pos_in_era, active_root_384, rolled_frozen_era_root_384)`.
pub type BackupNoteEraAppendOutcome = (u64, [u8; 48], Option<[u8; 48]>);

impl BackupNoteFrontier384 {
    /// Per-era note capacity (`2^32` notes, matching `PQ_POOL_ERA_CAPACITY`, `S3-04`).
    #[inline]
    pub const fn era_capacity() -> u64 {
        1u64 << BACKUP_NOTE_ERA_DEPTH
    }

    /// Returns `true` when zero backup commitments have been appended.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.leaves_count == 0 && self.filled_subtrees.is_empty()
    }

    /// Validates structural invariants for a tree of `depth` (`1..=BACKUP_NOTE_TREE_384_DEPTH`).
    pub fn is_valid_for_depth(&self, depth: usize) -> bool {
        if depth == 0 || depth > BACKUP_NOTE_TREE_384_DEPTH {
            return false;
        }
        if self.leaves_count >= (1u64 << depth) {
            return false;
        }
        let mut mask = 0u64;
        let mut prev: Option<u8> = None;
        for &(level, _) in &self.filled_subtrees {
            if usize::from(level) >= depth {
                return false;
            }
            if let Some(p) = prev
                && level <= p
            {
                return false;
            }
            prev = Some(level);
            mask |= 1u64 << level;
        }
        mask == self.leaves_count
    }

    /// Validates structural invariants: `leaves_count < 2^48`, levels strictly ascending and
    /// `< 48`, and levels match the exact set bits of `leaves_count`.
    pub fn is_valid(&self) -> bool {
        self.is_valid_for_depth(BACKUP_NOTE_TREE_384_DEPTH)
    }

    /// Appends one 48-byte `SHAKE256-384` backup note commitment within a depth-32 era (`S3-04`).
    ///
    /// Returns `(pos_in_era, active_root_384, rolled_frozen_era_root_384)`. When the `2^32`-th
    /// note fills the era, `rolled_frozen_era_root_384` carries the frozen 48-byte depth-32 root
    /// for the completed era and `self` resets cleanly to `BackupNoteFrontier384::default()` for
    /// the next era (eliminating any multi-century halt!).
    pub fn append_for_era(
        &mut self,
        backup_cm: [u8; 48],
    ) -> Result<BackupNoteEraAppendOutcome, &'static str> {
        if !self.is_valid_for_depth(BACKUP_NOTE_ERA_DEPTH) {
            return Err("corrupt per-era BackupNoteFrontier384 state");
        }
        let pos = self.leaves_count;
        let mut cur = xcr_stark::m31_suite::shake256_384(BACKUP_NOTE_384_LEAF_TAG, &[&backup_cm]);
        let mut level = 0u8;
        let mut cursor = pos;
        let mut remaining = Vec::with_capacity(self.filled_subtrees.len() + 1);
        let mut iter = self.filled_subtrees.iter().copied().peekable();

        while (cursor & 1) == 1 {
            let Some((lvl, left)) = iter.next() else {
                return Err("corrupt BackupNoteFrontier384 missing left sibling");
            };
            if lvl != level {
                return Err("corrupt BackupNoteFrontier384 level mismatch");
            }
            cur = xcr_stark::m31_suite::shake256_384(BACKUP_NOTE_384_NODE_TAG, &[&left, &cur]);
            cursor >>= 1;
            level = level.saturating_add(1);
        }

        if pos + 1 == Self::era_capacity() {
            // Exact 2^32-th leaf: all 32 levels folded into `cur` (the exact depth-32 era root!).
            let frozen_era_root = cur;
            self.leaves_count = 0;
            self.filled_subtrees.clear();
            return Ok((pos, [0u8; 48], Some(frozen_era_root)));
        }

        remaining.push((level, cur));
        remaining.extend(iter);
        self.filled_subtrees = remaining;
        self.leaves_count = pos + 1;
        let active_root = self.era_root();
        Ok((pos, active_root, None))
    }

    /// Appends one 48-byte `SHAKE256-384` backup note commitment and returns its 64-bit global
    /// position. Fails closed if the tree has reached capacity (`2^48`) or its frontier is invalid.
    pub fn append(&mut self, backup_cm: [u8; 48]) -> Result<u64, &'static str> {
        if !self.is_valid() {
            return Err("corrupt BackupNoteFrontier384 state");
        }
        let pos = self.leaves_count;
        if pos >= (1u64 << BACKUP_NOTE_TREE_384_DEPTH) {
            return Err("BackupNoteFrontier384 capacity exhausted");
        }
        let mut cur = xcr_stark::m31_suite::shake256_384(BACKUP_NOTE_384_LEAF_TAG, &[&backup_cm]);
        let mut level = 0u8;
        let mut cursor = pos;
        let mut remaining = Vec::with_capacity(self.filled_subtrees.len() + 1);
        let mut iter = self.filled_subtrees.iter().copied().peekable();

        while (cursor & 1) == 1 {
            let Some((lvl, left)) = iter.next() else {
                return Err("corrupt BackupNoteFrontier384 missing left sibling");
            };
            if lvl != level {
                return Err("corrupt BackupNoteFrontier384 level mismatch");
            }
            cur = xcr_stark::m31_suite::shake256_384(BACKUP_NOTE_384_NODE_TAG, &[&left, &cur]);
            cursor >>= 1;
            level = level.saturating_add(1);
        }

        remaining.push((level, cur));
        remaining.extend(iter);
        self.filled_subtrees = remaining;
        self.leaves_count = pos + 1;
        Ok(pos)
    }

    /// Computes the exact 48-byte `SHAKE256-384` Merkle root at `depth` (`1..=48`).
    pub fn root_for_depth(&self, depth: usize) -> [u8; 48] {
        let depth = depth.clamp(1, BACKUP_NOTE_TREE_384_DEPTH);
        let mut empty = [0u8; 48];
        if self.leaves_count == 0 {
            for _ in 0..depth {
                empty =
                    xcr_stark::m31_suite::shake256_384(BACKUP_NOTE_384_NODE_TAG, &[&empty, &empty]);
            }
            return empty;
        }
        let mut cur = empty;
        let mut idx = 0usize;
        for d in 0..depth {
            if ((self.leaves_count >> d) & 1) == 1 {
                let left = self
                    .filled_subtrees
                    .get(idx)
                    .filter(|(lvl, _)| usize::from(*lvl) == d)
                    .map_or(empty, |(_, h)| *h);
                if self
                    .filled_subtrees
                    .get(idx)
                    .is_some_and(|(lvl, _)| usize::from(*lvl) == d)
                {
                    idx += 1;
                }
                cur = xcr_stark::m31_suite::shake256_384(BACKUP_NOTE_384_NODE_TAG, &[&left, &cur]);
            } else {
                cur = xcr_stark::m31_suite::shake256_384(BACKUP_NOTE_384_NODE_TAG, &[&cur, &empty]);
            }
            if d + 1 < depth {
                empty =
                    xcr_stark::m31_suite::shake256_384(BACKUP_NOTE_384_NODE_TAG, &[&empty, &empty]);
            }
        }
        cur
    }

    /// Computes the exact 48-byte `SHAKE256-384` per-era depth-32 root (`S3-04`).
    #[inline]
    pub fn era_root(&self) -> [u8; 48] {
        self.root_for_depth(BACKUP_NOTE_ERA_DEPTH)
    }

    /// Computes the exact 48-byte `SHAKE256-384` Merkle root matching
    /// `BackupNoteTree384::with_depth(48).root()`.
    #[inline]
    pub fn root(&self) -> [u8; 48] {
        self.root_for_depth(BACKUP_NOTE_TREE_384_DEPTH)
    }

    /// Canonical 256-bit state-tree leaf committing this backup note frontier.
    #[inline]
    pub fn leaf_hash(&self) -> Hash32 {
        crate::state_leaves::pq_pool_backup_frontier_384_leaf_hash(self)
    }
}

#[cfg(test)]
mod signal_tally_tests {
    use super::*;
    use crate::LedgerState;

    /// An empty tally is not a leaf, so a network with no signalling window keeps its state root.
    /// A counted window is a leaf, and rebuilding the tree from the ledger finds the same root.
    #[test]
    fn a_signal_tally_changes_the_state_root_only_once_a_window_is_counted() {
        let mut ledger = LedgerState::new();
        let before = ledger.compute_state_merkle_root();
        ledger.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: None,
                rows: Vec::new(),
            },
            true,
        );
        assert_eq!(ledger.compute_state_merkle_root(), before);
        ledger.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(8)),
                rows: vec![(2, 900, 1_000, Some(12), None)],
            },
            true,
        );
        let counted = ledger.compute_state_merkle_root();
        assert_ne!(counted, before);
        ledger.recompute_state_tree();
        assert_eq!(ledger.compute_state_merkle_root(), counted);
        ledger.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: None,
                rows: Vec::new(),
            },
            true,
        );
        assert!(ledger.signal_tally.is_empty());
        assert_eq!(ledger.compute_state_merkle_root(), before);
    }
}
