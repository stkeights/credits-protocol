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

//! **Safety Vaults** with a guardian's emergency cancel (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! An owner deposits coins from the Account into the vault ([`deposit`]) and takes them out only
//! by queueing a withdrawal ([`queue_withdrawal`]), which waits out the vault's cooling timelock.
//! Until it matures, the owner or the guardian key in force may cancel it ([`emergency_cancel`]),
//! and the amount goes back into the vault. At each seal, [`settle_matured`] pays out every
//! withdrawal whose timelock has passed. Each vault operation also counts as the owner being
//! alive for their inheritance plan ([`crate::inheritance`]).
//!
//! The operations take the seal's epoch, which is not in [`Ctx`], so the node calls them
//! through [`crate::inheritance::execute_at_epoch`] rather than [`crate::execute`].

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::guardian_keys::verify_guardian_authorization;
use xcr_contracts::vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest, verify_guardian_sig_in, verify_owner_sig_in,
};
use xcr_crypto::{PublicKey, Signature, SignatureScheme, domain_hash};
use xcr_primitives::{
    Address, Amount, ChainDomain, EpochId, Hash32, VaultState, max_rescue_fee_bits_for_lane,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcResponse;
use xcr_wire_protocol::rpc_vault::{
    MAX_VAULT_PENDING_WIRE, VaultCancelWire, VaultDepositWire, VaultInfoWire, VaultQueueWire,
};

use crate::inheritance::{receipt, touch_owner_liveness};
use crate::{
    Change, Ctx, MAX_SWEEP_ITEMS_PER_SEAL, Outcome, charge_split, weight_min_fee_for_bytes,
};

/// Minimum Safety Vault timelock on public networks (`10 minutes` = `600,000 ms`).
pub const MIN_PUBLIC_VAULT_TIMELOCK_MS: u64 = 600_000;
/// Minimum Safety Vault timelock on local devnets (`1 second` = `1,000 ms`).
pub const MIN_LOCAL_VAULT_TIMELOCK_MS: u64 = 1_000;
/// Maximum Safety Vault timelock (`30 days` = `2,592,000,000 ms`).
pub const MAX_VAULT_TIMELOCK_MS: u64 = 30 * 86_400_000;
/// Maximum fee allowed on a Safety Vault operation (`STATE-05`).
pub const MAX_VAULT_OP_FEE_BITS: u128 = 1_000 * xcr_primitives::MIN_BASE_FEE_BITS;
/// Minimum timelock (`24h`) required to exempt a Safety Vault deposit from `daily_limit`.
pub const MIN_EXEMPT_VAULT_TIMELOCK_MS: u64 = 86_400_000;

/// Fixed wire overhead of [`VaultDepositWire`] excluding `sig` (`tag(1) + tx_id(32) + owner(32) +
/// owner_pubkey(33) + amount(16) + timelock_ms(8) + fee(16) + salt(16) + sig_len(4) = 158`).
const VAULT_DEPOSIT_FIXED_WIRE_BYTES: usize = 158;
/// Fixed wire overhead of [`VaultQueueWire`] excluding `sig` (`tag(1) + tx_id(32) + owner(32) +
/// owner_pubkey(33) + destination(32) + amount(16) + fee(16) + salt(16) + sig_len(4) = 182`).
const VAULT_QUEUE_FIXED_WIRE_BYTES: usize = 182;

/// Computes the congestion- and PQ-signature-aware lane fee basis fed to
/// [`max_rescue_fee_bits_for_lane`] (`HI-13`), yielding an upper cap of
/// `MAX_RESCUE_FEE_BITS.max(4 * weight_scaled_min_fee)`.
///
/// Preserves `MAX_RESCUE_FEE_BITS` (`0.01 XCR`) typo/drain protection during normal traffic while
/// preventing congestion deadlocks when large post-quantum signatures (`SLH-DSA-256s` ~59 weight
/// units) or elevated fee floors (`ctx.min_fee > 0.01 XCR`) push weight-scaled fees above
/// `MAX_RESCUE_FEE_BITS`.
#[inline]
fn vault_effective_rescue_lane_fee_bits(encoded_len: usize, ctx: &Ctx) -> u128 {
    let units = (encoded_len.max(1) as u64).div_ceil(512).max(1);
    let weight_min_fee_bits = ctx.min_fee.bits().saturating_mul(u128::from(units));
    weight_min_fee_bits.saturating_mul(2)
}

/// Deterministic one-time nullifier for a WOTS+ Guardian Merkle leaf (`STATE-13`).
pub fn wots_guardian_leaf_nullifier(guardian_root: &Hash32, leaf_index: u32) -> Hash32 {
    domain_hash(
        "XCR.NULLIFIER.WOTS_LEAF.V1",
        &[guardian_root.as_bytes(), &leaf_index.to_le_bytes()],
    )
}

/// Verifies that a stateful WOTS+ Guardian signature leaf index has not already been spent on-chain.
pub fn check_wots_guardian_nullifier(
    state: &LedgerState,
    owner: &Address,
    is_guardian: bool,
    sig: &[u8],
    now_unix: u64,
) -> Result<Option<Hash32>, &'static str> {
    if !is_guardian {
        return Ok(None);
    }
    let Some(parsed) = Signature::from_bytes(sig) else {
        return Err("malformed Guardian signature");
    };
    if let Signature::PqWots { leaf_index, .. } = parsed {
        let Some(guardian_root) = active_guardian_root_at(state, owner, now_unix) else {
            return Err("no active Guardian key registered for owner");
        };
        let nullifier = wots_guardian_leaf_nullifier(&guardian_root, leaf_index);
        if state.spent_nullifiers.contains(&nullifier) {
            return Err("WOTS+ Guardian one-time leaf index has already been used");
        }
        return Ok(Some(nullifier));
    }
    Ok(None)
}

/// Returns the WOTS+ `GuardianKey` Merkle root currently in force for `owner` at `now_unix`.
///
/// During the 7-day rotation delay (`now_unix < active_from_unix`), the *previous* Guardian key
/// stays active so an attacker who steals the hot account key cannot rotate the Guardian key to
/// immediately disable emergency cancels.
pub fn active_guardian_root_at(
    state: &LedgerState,
    owner: &Address,
    now_unix: u64,
) -> Option<Hash32> {
    let k = state.guardian_key(owner)?;
    let root = if now_unix >= k.active_from_unix {
        k.root
    } else {
        k.previous_root
    };
    (root != Hash32::ZERO).then_some(root)
}

/// Whether `sig` is `owner`'s authorization of `digest` at the seal's time: by the account key
/// itself, or (`is_guardian`) by the guardian key in force for `owner` then. A guardian may
/// sign with a stateful `WOTS+` key, or, where the rules allow it
/// ([`Ctx::stateless_guardian_keys`]), with a stateless hybrid key (`StatelessGuardianKey`),
/// checked by `verify_guardian_authorization` (`docs/LONG_TERM_SUSTAINABILITY.md` #20).
/// `actor_pubkey` must name the key in force.
pub fn owner_or_guardian_authorizes(
    state: &LedgerState,
    owner: &Address,
    actor_pubkey: &PublicKey,
    is_guardian: bool,
    digest: &Hash32,
    sig: &[u8],
    ctx: &Ctx,
) -> bool {
    let now_unix = ctx.now_unix;
    if !is_guardian || !ctx.stateless_guardian_keys {
        let active_root = active_guardian_root_at(state, owner, now_unix);
        return if is_guardian {
            verify_guardian_sig_in(actor_pubkey, active_root, digest, sig)
        } else {
            verify_owner_sig_in(state, owner, actor_pubkey, digest, sig)
        };
    }
    let (Some(stored), Some(signature)) = (state.guardian_key(owner), Signature::from_bytes(sig))
    else {
        return false;
    };
    let record = crate::guardian::to_record(stored);
    let scheme_matches = matches!(
        (&signature, actor_pubkey.scheme),
        (Signature::PqWots { .. }, SignatureScheme::WotsPlusMerkle)
            | (
                Signature::Hybrid { .. },
                SignatureScheme::HybridSchnorr25519MlDsa65
            )
            | (Signature::Hybrid87 { .. }, SignatureScheme::HybridMlDsa87)
    ) || matches!(
        (&signature, actor_pubkey.scheme),
        (Signature::SlhDsa(body), SignatureScheme::SlhDsa256s)
            if body.len() == xcr_crypto::SLH_DSA_256S_SIG_WITH_PK_BYTES
    ) || matches!(
        (&signature, actor_pubkey.scheme),
        (Signature::SlhDsa(body), SignatureScheme::SlhDsa)
            if body.len() != xcr_crypto::SLH_DSA_256S_SIG_WITH_PK_BYTES
    );
    scheme_matches
        && record.key_in_force(now_unix) == Some(actor_pubkey.merkle_root)
        && verify_guardian_authorization(&record, now_unix, digest.as_bytes(), &signature)
}

/// Runs a `NodeRpcRequest::VaultDeposit` in the seal of `epoch`.
pub fn deposit(
    chain: &ChainDomain,
    v: &VaultDepositWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let now_unix = ctx.now_unix;
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&v.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            v.tx_id,
            v.amount,
            "Safety Vault deposit already recorded".to_owned(),
        ));
    }
    let expected = vault_deposit_digest(chain, &v.owner, v.amount, v.timelock_ms, v.fee, &v.salt);
    if expected != v.tx_id
        || !verify_owner_sig_in(state, &v.owner, &v.owner_pubkey, &v.tx_id, &v.sig)
    {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "invalid Safety Vault deposit signature".to_owned(),
        ));
    }
    let encoded_wire_len = VAULT_DEPOSIT_FIXED_WIRE_BYTES.saturating_add(v.sig.len());
    let min_vault_fee = weight_min_fee_for_bytes(encoded_wire_len, ctx);
    let effective_rescue_lane_fee = vault_effective_rescue_lane_fee_bits(encoded_wire_len, ctx);
    let max_vault_fee_bits = max_rescue_fee_bits_for_lane(effective_rescue_lane_fee);
    if v.amount.is_zero()
        || v.fee.bits() < min_vault_fee.bits()
        || v.fee.bits() > max_vault_fee_bits
    {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "deposit amount must be positive and fee must be within network bounds".to_owned(),
        ));
    }
    let min_tl = if ctx.legacy_window.min_inactivity_epochs <= 100 {
        MIN_LOCAL_VAULT_TIMELOCK_MS
    } else {
        MIN_PUBLIC_VAULT_TIMELOCK_MS
    };
    let requested_tl = if v.timelock_ms == 0 {
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        v.timelock_ms
    };
    if !(min_tl..=MAX_VAULT_TIMELOCK_MS).contains(&requested_tl) {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            format!(
                "Safety Vault timelock must be between {min_tl} ms and {MAX_VAULT_TIMELOCK_MS} ms"
            ),
        ));
    }
    let Some(total_debit) = v.amount.checked_add(v.fee) else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "amount overflow".to_owned(),
        ));
    };
    let Some(stored_account) = state.accounts.get(&v.owner) else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "owner Pocket not found".to_owned(),
        ));
    };
    let Some(new_account_bal) = stored_account.state.balance.checked_sub(total_debit) else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "insufficient Pocket balance for Safety Vault deposit".to_owned(),
        ));
    };

    let guardian_root = active_guardian_root_at(state, &v.owner, now_unix).unwrap_or(Hash32::ZERO);
    let mut vault = state.vaults.get(&v.owner).cloned().unwrap_or_else(|| {
        VaultState::new(
            Amount::ZERO,
            requested_tl,
            u8::from(guardian_root != Hash32::ZERO),
            guardian_root,
        )
    });
    let Some(next_vault_bal) = vault.balance.checked_add(v.amount) else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "Safety Vault balance overflow".to_owned(),
        ));
    };
    vault.balance = next_vault_bal;
    // Never let a subsequent deposit shorten an existing vault's cooling timelock.
    vault.timelock_ms = vault.timelock_ms.max(requested_tl);
    if guardian_root != Hash32::ZERO {
        vault.pq_guardian_root = guardian_root;
        vault.guardian_threshold = 1;
    }
    let exempt_from_daily_limit = vault.timelock_ms >= MIN_EXEMPT_VAULT_TIMELOCK_MS;
    let new_account_bal = if exempt_from_daily_limit {
        let mut rescue_preview = stored_account.state.clone();
        rescue_preview.nonce = 0;
        if let Err(e) = rescue_preview.rescue_to_own_vault_with_lane_fee(
            v.amount,
            v.fee,
            0,
            effective_rescue_lane_fee,
        ) {
            return Outcome::Answer(receipt(
                state,
                false,
                v.tx_id,
                Amount::ZERO,
                format!("Safety Vault rescue rejected: {e}"),
            ));
        }
        rescue_preview.balance
    } else {
        if let Err(e) = state.contract_debit_preview(&v.owner, total_debit) {
            return Outcome::Answer(receipt(
                state,
                false,
                v.tx_id,
                Amount::ZERO,
                format!(
                    "Safety Vault deposit without >=24h timelock exceeds Pocket daily limit: {e}"
                ),
            ));
        }
        new_account_bal
    };

    let fs = charge_split(ctx.legacy_supply_floor_bps, v.fee);
    records.push(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        account_updates: vec![(v.owner, new_account_bal)],
        fee_burned: fs.burned,
    });
    records.extend(touch_owner_liveness(state, &v.owner, epoch));

    Change::receipt(
        records,
        Some(fs),
        v.tx_id,
        v.amount,
        format!(
            "deposited {} into Safety Vault (balance {}, cooling {}s)",
            v.amount.format_symbolic(),
            vault.balance.format_symbolic(),
            vault.timelock_ms / 1_000
        ),
    )
}

/// Runs a `NodeRpcRequest::VaultQueueWithdrawal` in the seal of `epoch`.
pub fn queue_withdrawal(
    chain: &ChainDomain,
    v: &VaultQueueWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let now_unix = ctx.now_unix;
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&v.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            v.tx_id,
            v.amount,
            "Safety Vault withdrawal already queued".to_owned(),
        ));
    }
    let expected =
        vault_queue_withdrawal_digest(chain, &v.owner, &v.destination, v.amount, v.fee, &v.salt);
    if expected != v.tx_id
        || !verify_owner_sig_in(state, &v.owner, &v.owner_pubkey, &v.tx_id, &v.sig)
    {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "invalid Safety Vault withdrawal signature".to_owned(),
        ));
    }
    let encoded_wire_len = VAULT_QUEUE_FIXED_WIRE_BYTES.saturating_add(v.sig.len());
    let min_vault_fee = weight_min_fee_for_bytes(encoded_wire_len, ctx);
    let effective_rescue_lane_fee = vault_effective_rescue_lane_fee_bits(encoded_wire_len, ctx);
    let max_vault_fee_bits = max_rescue_fee_bits_for_lane(effective_rescue_lane_fee);
    if v.amount.is_zero()
        || v.fee.bits() < min_vault_fee.bits()
        || v.fee.bits() > max_vault_fee_bits
    {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "withdrawal amount must be positive and fee must be within network bounds".to_owned(),
        ));
    }
    if !state.accounts.contains_key(&v.destination) {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "destination Pocket must be registered".to_owned(),
        ));
    }
    let Some(mut vault) = state.vaults.get(&v.owner).cloned() else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "no Safety Vault found for owner".to_owned(),
        ));
    };
    if vault.pending.len() >= MAX_VAULT_PENDING_WIRE {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "too many pending Safety Vault withdrawals".to_owned(),
        ));
    }

    // Pay fee from Account if available (respecting daily_limit when vault is not exempt);
    // otherwise allow deducting fee from Vault balance so an account is never stranded.
    let vault_exempt = vault.timelock_ms >= MIN_EXEMPT_VAULT_TIMELOCK_MS;
    let account_bal = state.accounts.get(&v.owner).map(|p| p.state.balance);
    let account_after_fee = if vault_exempt {
        account_bal.and_then(|pbal| pbal.checked_sub(v.fee))
    } else {
        state
            .contract_debit_preview(&v.owner, v.fee)
            .ok()
            .map(|next| next.balance)
    };
    let account_updates = if let Some(next_pbal) = account_after_fee {
        vec![(v.owner, next_pbal)]
    } else if let Some(after_fee) = vault.balance.checked_sub(v.fee) {
        vault.balance = after_fee;
        Vec::new()
    } else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "insufficient balance for fee".to_owned(),
        ));
    };

    let now_ms = now_unix.saturating_mul(1_000);
    let wid = match vault.queue_withdrawal(v.destination, v.amount, now_ms) {
        Ok(id) => id,
        Err(e) => {
            return Outcome::Answer(receipt(state, false, v.tx_id, Amount::ZERO, e.to_string()));
        }
    };

    let fs = charge_split(ctx.legacy_supply_floor_bps, v.fee);
    records.push(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        account_updates,
        fee_burned: fs.burned,
    });
    records.extend(touch_owner_liveness(state, &v.owner, epoch));

    Change::receipt(
        records,
        Some(fs),
        v.tx_id,
        v.amount,
        format!(
            "queued Safety Vault withdrawal #{wid} for {} (unlocks in {}s)",
            v.amount.format_symbolic(),
            vault.timelock_ms / 1_000
        ),
    )
}

/// Runs a `NodeRpcRequest::VaultEmergencyCancel` by the owner or the guardian in force, in
/// the seal of `epoch`.
pub fn emergency_cancel(
    chain: &ChainDomain,
    v: &VaultCancelWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&v.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            v.tx_id,
            Amount::ZERO,
            "Safety Vault withdrawal already cancelled".to_owned(),
        ));
    }
    let expected = vault_emergency_cancel_digest(
        chain,
        &v.owner,
        v.withdrawal_id,
        v.is_guardian_wots,
        &v.salt,
    );
    if expected != v.tx_id
        || !owner_or_guardian_authorizes(
            state,
            &v.owner,
            &v.actor_pubkey,
            v.is_guardian_wots,
            &v.tx_id,
            &v.sig,
            ctx,
        )
    {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "invalid owner or Guardian emergency cancel signature".to_owned(),
        ));
    }
    let wots_nullifier = match check_wots_guardian_nullifier(
        state,
        &v.owner,
        v.is_guardian_wots,
        &v.sig,
        ctx.now_unix,
    ) {
        Ok(n) => n,
        Err(reason) => {
            return Outcome::Answer(receipt(
                state,
                false,
                v.tx_id,
                Amount::ZERO,
                reason.to_owned(),
            ));
        }
    };
    let Some(mut vault) = state.vaults.get(&v.owner).cloned() else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "no Safety Vault found for owner".to_owned(),
        ));
    };
    let restored = match vault.emergency_cancel(v.withdrawal_id) {
        Ok(amt) => amt,
        Err(e) => {
            return Outcome::Answer(receipt(state, false, v.tx_id, Amount::ZERO, e.to_string()));
        }
    };

    if let Some(nullifier) = wots_nullifier {
        records.push(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![nullifier],
        });
    }
    records.push(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    });
    records.extend(touch_owner_liveness(state, &v.owner, epoch));

    let signer_kind = if v.is_guardian_wots {
        "Guardian key"
    } else {
        "account key"
    };
    Change::receipt(
        records,
        None,
        v.tx_id,
        restored,
        format!(
            "cancelled queued withdrawal #{} via {signer_kind}; {} restored to Safety Vault",
            v.withdrawal_id,
            restored.format_symbolic()
        ),
    )
}

/// Answers a `NodeRpcRequest::GetVaultState` at `now_unix`.
pub fn state_info(owner: &Address, state: &LedgerState, now_unix: u64) -> NodeRpcResponse {
    let now_ms = now_unix.saturating_mul(1_000);
    let has_active_guardian = active_guardian_root_at(state, owner, now_unix).is_some();
    let info = match state.vaults.get(owner) {
        Some(v) => VaultInfoWire {
            owner: *owner,
            balance: v.balance,
            timelock_ms: v.timelock_ms,
            now_ms,
            has_active_guardian,
            pending: v
                .pending
                .iter()
                .take(MAX_VAULT_PENDING_WIRE)
                .map(|w| (w.id, w.destination, w.amount, w.unlock_at_ms))
                .collect(),
            next_withdrawal_id: v.next_withdrawal_id,
        },
        None => VaultInfoWire {
            owner: *owner,
            balance: Amount::ZERO,
            timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            now_ms,
            has_active_guardian,
            pending: Vec::new(),
            next_withdrawal_id: 1,
        },
    };
    NodeRpcResponse::VaultInfo(info)
}

/// The records that release every queued Safety Vault withdrawal whose cooling window has
/// elapsed (`unlock_at_ms <= now_ms`), and how many withdrawals they pay into an Account. Owners
/// are released in address order, and each reads a destination's balance as the releases
/// before it left it.
pub fn settle_matured(state: &LedgerState, now_ms: u64) -> (Vec<WalRecord>, usize) {
    let mut records = Vec::new();
    let mut written: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut released_total = 0usize;
    let mut due = state.vaults_with_matured_withdrawals(now_ms, MAX_SWEEP_ITEMS_PER_SEAL);
    due.sort_by_key(|(owner, _)| *owner);
    for (owner, vault) in due {
        let mut vault = vault.clone();
        let matured = vault.release_matured(now_ms);
        if matured.is_empty() {
            continue;
        }
        let mut bal_map: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut ids_bytes = Vec::with_capacity(matured.len() * 8);
        let mut deferred_pending = Vec::new();
        for w in matured {
            if let Some(cur) = bal_map.get(&w.destination).copied().or_else(|| {
                written
                    .get(&w.destination)
                    .copied()
                    .or_else(|| state.accounts.get(&w.destination).map(|p| p.state.balance))
            }) {
                if let Some(next_bal) = cur.checked_add(w.amount) {
                    ids_bytes.extend_from_slice(&w.id.to_le_bytes());
                    bal_map.insert(w.destination, next_bal);
                    released_total += 1;
                } else {
                    // Destination balance would overflow: keep withdrawal pending so zero XCR is lost.
                    deferred_pending.push(w);
                }
            } else if let Some(next_vault_bal) = vault.balance.checked_add(w.amount) {
                // Destination Account disappeared: return safely to Vault balance so zero XCR is lost.
                ids_bytes.extend_from_slice(&w.id.to_le_bytes());
                vault.balance = next_vault_bal;
            } else {
                // Vault balance would also overflow: keep withdrawal pending so zero XCR is lost.
                deferred_pending.push(w);
            }
        }
        if !deferred_pending.is_empty() {
            vault.pending.extend(deferred_pending);
            vault.pending.sort_by_key(|w| w.id);
        }
        if ids_bytes.is_empty() {
            continue;
        }
        let release_tx = domain_hash(
            "XCR.VAULT.RELEASE_MATURED.V1",
            &[owner.as_bytes(), &ids_bytes],
        );
        if state.spent_nullifiers.contains(&release_tx) {
            continue;
        }
        written.extend(bal_map.iter().map(|(a, b)| (*a, *b)));
        records.push(WalRecord::UpsertVaultState {
            tx_id: Some(release_tx),
            owner,
            vault,
            account_updates: bal_map.into_iter().collect(),
            fee_burned: Amount::ZERO,
        });
    }
    (records, released_total)
}
