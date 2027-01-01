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

//! How each stored object is laid out inside a write-ahead log record: one line per field,
//! in the order the fields are stored.
//!
//! The record table (`wal_table`) names these for the fields of each record. The objects that
//! belong to one feature have their layouts in that feature's module.

use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_codec::wire::WireError;
use xcr_contracts::amm_pools::{MAX_STABLESWAP_AMP, MIN_STABLESWAP_AMP, PoolCurve};
use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::extension_rollup::ExtensionRegistryEntry;
use xcr_contracts::restricted_keys::{AgentQuotaPolicy, MAX_AGENT_ALLOWLIST};
use xcr_contracts::wire::{
    Addr, Amt, Codec, Epoch, Flag, Hash, Opt, Pubkey, Raw, Sampler, U8, U16, U32, U64, U128,
    ZeroIsUnset,
};
use xcr_crypto::{MAX_AGILE_SIG_BYTES, STEALTH_URI_MAX_LEN};
use xcr_primitives::{AccountState, PendingWithdrawal, VaultState};

use crate::archival::ArchivedBatchRoot;

use crate::records::{
    BACKUP_NOTE_TREE_384_DEPTH, BackupNoteFrontier384, HolderProposalSnapshot, MAX_POLL_VOTERS,
    PoolSunsetState, StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement,
    StoredGroupPledge, StoredHeldPayment, StoredHtlc, StoredLaneFeeMarket, StoredLiquidityPool,
    StoredOnchainHandle, StoredOrder, StoredPayChannel, StoredPoll, StoredScriptVault,
    StoredSessionState, StoredToken,
};
use crate::wal_fields::{ANY, Blob16, Counted16, Fixed, Many, Text8, Text16};

struct_codec! {
    /// An Account's balance, nonce, daily spending, last-touched epoch, and spare commitment.
    pub Account for AccountState {
        balance: Amt, nonce: U64, daily_spent: Amt, daily_limit: Amt, current_day: U64,
        last_touched_epoch: Epoch, aux_commitment: ZeroIsUnset,
    }
}

struct_codec! {
    pub Htlc for StoredHtlc {
        escrow_id: Hash, sender: Addr, recipient: Addr, amount: Amt, hashlock: Hash,
        expiry_unix: U64, status: U8, revealed_preimage: Opt(Raw),
    }
}

struct_codec! {
    pub PayChan for StoredPayChannel {
        channel_id: Hash, payer: Addr, payer_pubkey: Pubkey, payee: Addr, deposit: Amt,
        expiry_unix: U64, closed: Flag, settled_amount: Amt,
    }
}

struct_codec! {
    pub ScriptVault for StoredScriptVault {
        vault_id: Hash, depositor: Addr, script_hash: Hash, amount: Amt, spent: Flag,
    }
}

struct_codec! {
    pub Session for StoredSessionState {
        session_id: Hash, cumulative_spent: Amt, revoked: Flag,
    }
}

struct_codec! {
    pub Token for StoredToken {
        asset_id: Hash, issuer: Addr, ticker: Text8(1..=12), total_supply: U64, decimals: U8,
    }
}

struct_codec! {
    pub Pledge for StoredGroupPledge {
        group_pledge_id: Hash, creator: Addr, beneficiary: Addr, title: Text8(1..=48),
        goal_amount: Amt, deadline_unix: U64, status: U8, pledges: Counted16(ANY, (Addr, Amt)),
    }
}

struct_codec! {
    /// A limit order. Refused if it is open with units left and no price, or an open bid
    /// whose total cost does not fit in a `u128`.
    pub Order for StoredOrder {
        order_id: Hash, seq_priority: U64, maker: Addr, asset_id: Hash, is_sell_asset: Flag,
        remaining_units: U64, price_bits_per_unit: U128, escrowed_xcr: Amt, closed: Flag,
    } accept order_is_valid
}

impl Fixed for Order {
    // 32 + 8 + 32 + 32 + 1 + 8 + 16 + 16 + 1 = 146
    const BYTES: usize = 146;
}

fn order_is_valid(o: &StoredOrder) -> bool {
    if o.closed {
        return true;
    }
    let priced = o.remaining_units == 0 || o.price_bits_per_unit != 0;
    let cost_fits = o.is_sell_asset
        || u128::from(o.remaining_units)
            .checked_mul(o.price_bits_per_unit)
            .is_some();
    priced && cost_fits
}

/// Orders a record adds or changes.
pub const ORDERS: Many<Order> = Many(Order);

struct_codec! {
    pub Handle for StoredOnchainHandle {
        name: Text8(3..=24), owner: Addr, owner_pubkey: Pubkey,
        stealth_uri: Text16(STEALTH_URI_MAX_LEN), owner_since_epoch: U64,
    }
}

struct_codec! {
    pub Deed for StoredDeed {
        deed_id: Hash, issuer: Addr, owner: Addr, collection: Text8(1..=24),
        title: Text8(1..=48), content_hash: Hash,
    }
}

struct_codec! {
    pub Endorsement for StoredEndorsement {
        endorsement_id: Hash, endorser: Addr, subject: Addr, schema: Text8(1..=32),
        claim_commitment: Hash, expiry_unix: U64, revoked: Flag,
    }
}

struct_codec! {
    pub Poll for StoredPoll {
        poll_id: Hash, proposer: Addr, title: Text8(1..=48), param_key: Text8(1..=40),
        param_value: U64, deadline_unix: U64, votes: Counted16(MAX_POLL_VOTERS, (Addr, U8)),
    }
}

struct_codec! {
    pub DepositFilter for StoredDepositFilter {
        owner: Addr, min_deposit: Amt, strict_allowlist_only: Flag, allowlist: Many(Addr),
    }
}

/// Constant-product liquidity pool codec with `u128` reserves/LP shares and `O(1)`
/// `(base_asset_id, fee_bps)` metadata (`S2-5.1`).
pub struct LiquidityPool;

impl Codec<StoredLiquidityPool> for LiquidityPool {
    fn put(&self, value: &StoredLiquidityPool, out: &mut Vec<u8>) {
        Hash.put(&value.asset_id, out);
        Hash.put(&value.base_asset_id, out);
        U16.put(&value.fee_bps, out);
        Amt.put(&value.reserve_xcr, out);
        U128.put(&value.reserve_asset, out);
        U128.put(&value.total_lp_shares, out);
    }

    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<StoredLiquidityPool> {
        let asset_id = Hash.take(bytes, pos)?;
        let base_asset_id = Hash.take(bytes, pos)?;
        let fee_bps = U16.take(bytes, pos)?;
        if fee_bps >= 10_000 {
            return None;
        }
        let reserve_xcr = Amt.take(bytes, pos)?;
        let reserve_asset = U128.take(bytes, pos)?;
        let total_lp_shares = U128.take(bytes, pos)?;
        Some(StoredLiquidityPool {
            asset_id,
            base_asset_id,
            fee_bps,
            reserve_xcr,
            reserve_asset,
            total_lp_shares,
            curve: PoolCurve::ConstantProduct,
        })
    }

    fn len(&self, _value: &StoredLiquidityPool) -> usize {
        32 + 32 + 2 + 16 + 16 + 16
    }

    fn min_encoded_bytes(&self) -> usize {
        32 + 32 + 2 + 16 + 16 + 16
    }

    fn sample(&self, s: &mut Sampler) -> StoredLiquidityPool {
        let asset_id = Hash.sample(s);
        let tier = [
            xcr_contracts::amm_pools::POOL_FEE_TIER_STABLE_BPS,
            xcr_contracts::amm_pools::POOL_FEE_TIER_STANDARD_BPS,
            xcr_contracts::amm_pools::POOL_FEE_TIER_VOLATILE_BPS,
        ][(s.next() as usize) % 3];
        StoredLiquidityPool {
            asset_id,
            base_asset_id: Hash.sample(s),
            fee_bps: tier,
            reserve_xcr: Amt.sample(s),
            reserve_asset: U128.sample(s),
            total_lp_shares: U128.sample(s),
            curve: PoolCurve::ConstantProduct,
        }
    }
}

/// V2 liquidity pool codec encoding curve type (`0 = ConstantProduct`, `1 = StableSwap`) and
/// `amp: u64` (`[E-07]`, `S2-5.1`).
pub struct LiquidityPoolV2;

impl Codec<StoredLiquidityPool> for LiquidityPoolV2 {
    fn put(&self, value: &StoredLiquidityPool, out: &mut Vec<u8>) {
        LiquidityPool.put(value, out);
        let (curve_tag, amp) = match value.curve {
            PoolCurve::ConstantProduct => (0u8, 0u64),
            PoolCurve::StableSwap { amp } => (1u8, amp),
        };
        U8.put(&curve_tag, out);
        U64.put(&amp, out);
    }

    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<StoredLiquidityPool> {
        let mut pool = LiquidityPool.take(bytes, pos)?;
        let curve_tag = U8.take(bytes, pos)?;
        let amp = U64.take(bytes, pos)?;
        let curve = match curve_tag {
            0 if amp == 0 => PoolCurve::ConstantProduct,
            1 => {
                let c = PoolCurve::StableSwap { amp };
                if !c.is_valid() {
                    return None;
                }
                c
            }
            _ => return None,
        };
        pool.curve = curve;
        Some(pool)
    }

    fn len(&self, _value: &StoredLiquidityPool) -> usize {
        32 + 32 + 2 + 16 + 16 + 16 + 1 + 8
    }

    fn min_encoded_bytes(&self) -> usize {
        32 + 32 + 2 + 16 + 16 + 16 + 1 + 8
    }

    fn sample(&self, s: &mut Sampler) -> StoredLiquidityPool {
        let mut pool = LiquidityPool.sample(s);
        let is_stable = (s.next() & 1) == 1;
        pool.curve = if is_stable {
            let span = MAX_STABLESWAP_AMP - MIN_STABLESWAP_AMP + 1;
            let amp = MIN_STABLESWAP_AMP + (s.next() % span);
            PoolCurve::StableSwap { amp }
        } else {
            PoolCurve::ConstantProduct
        };
        pool
    }
}

struct_codec! {
    pub HeldPayment for StoredHeldPayment {
        claim_id: Hash, sender: Addr, recipient: Addr, amount: Amt, expiry_unix: U64,
        closed: Flag,
    }
}

struct_codec! {
    pub DropEntry for StoredDrop {
        drop_id: Hash, creator: Addr, each_amount: Amt, remaining_claims: U16,
        claim_key_root: Hash, expiry_unix: U64, claimants: Counted16(ANY, Addr),
    }
}

struct_codec! {
    /// A withdrawal waiting out a Savings Vault's time lock.
    pub Pending for PendingWithdrawal {
        id: U64, destination: Addr, amount: Amt, unlock_at_ms: U64,
    }
}

struct_codec! {
    /// A Savings Vault with its version and queued withdrawals.
    pub Vault for VaultState {
        version: U8, balance: Amt, timelock_ms: U64, guardian_threshold: U8,
        pq_guardian_root: Hash, next_withdrawal_id: U64, pending: Counted16(ANY, Pending),
    }
}

struct_codec! {
    /// Root-only cold-archive batch summary (`T-02`).
    pub ArchivedBatchRootCodec for ArchivedBatchRoot {
        epoch: Epoch, root: Hash, leaf_count: U64, total_archived_bits: U128,
    }
}

struct_codec! {
    /// Extension rollup registry record (`S-05`).
    pub ExtensionEntry for ExtensionRegistryEntry {
        extension_id: Hash, verifier_suite_id: U8, state_root: Hash, batch_nonce: U64,
        owner: Addr, bond: Amt, paused: Flag,
    }
}

struct_codec! {
    /// Active cross-chain atomic swap offer intent.
    pub SwapOffer for AtomicSwapOffer {
        offer_id: Hash, maker_address: Addr, maker_pubkey: Pubkey, xcr_amount: Amt,
        counter_asset: Text8(1..=24), counter_amount: Text8(1..=32), hashlock: Hash,
        timelock_secs: U64, expiry_unix: U64,
        signature_bytes: Blob16(MAX_AGILE_SIG_BYTES),
    }
}

struct_codec! {
    /// Persisted three-room congestion fee controller state (`[C-24]`).
    pub LaneFeeMarketCodec for StoredLaneFeeMarket {
        fast_pay_base_fee_bits: U128,
        fast_pay_min_fee_bits: U128,
        contract_seal_base_fee_bits: U128,
        contract_seal_min_fee_bits: U128,
        shielded_pool_base_fee_bits: U128,
        shielded_pool_min_fee_bits: U128,
        fast_path_lane_capacity: U32,
        seal_lane_capacity: U32,
        shielded_lane_capacity: U32,
    }
}

struct_codec! {
    /// Consensus-gated shielded-pool sunset state (`P-C03`).
    pub PoolSunsetCodec for PoolSunsetState {
        frozen_rpo_era: U32,
        activated_epoch: Epoch,
        frozen_pool_balance_bits: U128,
        reason_code: U8,
    }
}

/// Canonical codec for [`BackupNoteFrontier384`], enforcing structural validity on decode.
pub struct BackupNoteFrontier384Codec;

impl Codec<BackupNoteFrontier384> for BackupNoteFrontier384Codec {
    fn put(&self, value: &BackupNoteFrontier384, out: &mut Vec<u8>) {
        U64.put(&value.leaves_count, out);
        let count = u8::try_from(value.filled_subtrees.len()).unwrap_or(u8::MAX);
        U8.put(&count, out);
        for (level, hash) in &value.filled_subtrees {
            U8.put(level, out);
            Raw.put(hash, out);
        }
    }

    fn try_put(&self, value: &BackupNoteFrontier384, out: &mut Vec<u8>) -> Result<(), WireError> {
        if !value.is_valid() {
            return Err(WireError::InvalidDiscriminant(0));
        }
        if value.filled_subtrees.len() > BACKUP_NOTE_TREE_384_DEPTH {
            return Err(WireError::LengthOverflow {
                len: value.filled_subtrees.len(),
                max: BACKUP_NOTE_TREE_384_DEPTH,
            });
        }
        self.put(value, out);
        Ok(())
    }

    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<BackupNoteFrontier384> {
        let leaves_count = U64.take(bytes, pos)?;
        let count = usize::from(U8.take(bytes, pos)?);
        if count > BACKUP_NOTE_TREE_384_DEPTH {
            return None;
        }
        let mut filled_subtrees = Vec::with_capacity(count);
        for _ in 0..count {
            let level = U8.take(bytes, pos)?;
            let hash: [u8; 48] = Raw.take(bytes, pos)?;
            filled_subtrees.push((level, hash));
        }
        let frontier = BackupNoteFrontier384 {
            leaves_count,
            filled_subtrees,
        };
        if !frontier.is_valid() {
            return None;
        }
        Some(frontier)
    }

    fn len(&self, value: &BackupNoteFrontier384) -> usize {
        8 + 1 + value.filled_subtrees.len() * (1 + 48)
    }

    fn min_encoded_bytes(&self) -> usize {
        9
    }

    fn sample(&self, s: &mut Sampler) -> BackupNoteFrontier384 {
        let leaves_count = match s.mode {
            xcr_contracts::wire::SampleMode::Smallest => 0u64,
            xcr_contracts::wire::SampleMode::Typical => 5u64, // bits 0 and 2
            xcr_contracts::wire::SampleMode::Largest => (1u64 << 12) - 1,
        };
        let mut filled_subtrees = Vec::new();
        for d in 0..BACKUP_NOTE_TREE_384_DEPTH {
            if ((leaves_count >> d) & 1) == 1 {
                let h: [u8; 48] = Raw.sample(s);
                filled_subtrees.push((d as u8, h));
            }
        }
        BackupNoteFrontier384 {
            leaves_count,
            filled_subtrees,
        }
    }
}

/// Canonical codec for [`AgentQuotaPolicy`], rejecting invalid caps, flags, or oversized allowlists.
pub struct AgentQuotaPolicyCodec;

impl Codec<AgentQuotaPolicy> for AgentQuotaPolicyCodec {
    fn put(&self, value: &AgentQuotaPolicy, out: &mut Vec<u8>) {
        Pubkey.put(&value.agent_key, out);
        U128.put(&value.max_bits_per_epoch, out);
        U128.put(&value.max_bits_per_tx, out);
        U8.put(&u8::from(value.revoked_by_owner), out);
        let len = u8::try_from(value.allowed_recipients.len()).unwrap_or(u8::MAX);
        U8.put(&len, out);
        for addr in &value.allowed_recipients {
            Addr.put(addr, out);
        }
        Opt(U64).put(&value.expiry_epoch, out);
    }

    fn try_put(&self, value: &AgentQuotaPolicy, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.allowed_recipients.len() > MAX_AGENT_ALLOWLIST {
            return Err(WireError::LengthOverflow {
                len: value.allowed_recipients.len(),
                max: MAX_AGENT_ALLOWLIST,
            });
        }
        if value.validate().is_err() {
            return Err(WireError::InvalidDiscriminant(0));
        }
        self.put(value, out);
        Ok(())
    }

    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<AgentQuotaPolicy> {
        let agent_key = Pubkey.take(bytes, pos)?;
        let max_bits_per_epoch = U128.take(bytes, pos)?;
        let max_bits_per_tx = U128.take(bytes, pos)?;
        let revoked_by_owner = match U8.take(bytes, pos)? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let n = usize::from(U8.take(bytes, pos)?);
        if n > MAX_AGENT_ALLOWLIST {
            return None;
        }
        let mut allowed_recipients = Vec::with_capacity(n);
        for _ in 0..n {
            allowed_recipients.push(Addr.take(bytes, pos)?);
        }
        let expiry_epoch = Opt(U64).take(bytes, pos)?;
        let policy = AgentQuotaPolicy {
            agent_key,
            max_bits_per_epoch,
            max_bits_per_tx,
            allowed_recipients,
            revoked_by_owner,
            expiry_epoch,
        };
        policy.validate().ok()?;
        Some(policy)
    }

    fn len(&self, value: &AgentQuotaPolicy) -> usize {
        33 + 16
            + 16
            + 1
            + 1
            + value.allowed_recipients.len() * 32
            + Opt(U64).len(&value.expiry_epoch)
    }

    fn min_encoded_bytes(&self) -> usize {
        68
    }

    fn sample(&self, s: &mut Sampler) -> AgentQuotaPolicy {
        let max_tx = 1u128 + u128::from(U64.sample(s));
        let max_epoch = max_tx.saturating_add(u128::from(U64.sample(s)));
        let n = match s.mode {
            xcr_contracts::wire::SampleMode::Smallest => 0usize,
            xcr_contracts::wire::SampleMode::Typical => 2usize,
            xcr_contracts::wire::SampleMode::Largest => MAX_AGENT_ALLOWLIST,
        };
        let allowed_recipients = (0..n).map(|_| Addr.sample(s)).collect();
        AgentQuotaPolicy {
            agent_key: Pubkey.sample(s),
            max_bits_per_epoch: max_epoch,
            max_bits_per_tx: max_tx,
            allowed_recipients,
            revoked_by_owner: (s.next() & 1) == 1,
            expiry_epoch: Opt(U64).sample(s),
        }
    }
}

struct_codec! {
    /// Frozen shielded-pool snapshot bound to a holder-consent upgrade proposal (`RA3-CRIT-03`).
    pub HolderProposalSnapshotCodec for HolderProposalSnapshot {
        snapshot_root: Raw,
        unspent_root: Raw,
        pool_value_at_snapshot: U128,
        snapshot_epoch: Epoch,
    }
}
