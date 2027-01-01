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

//! On-chain names: register, transfer, release and resolve an `@name.xcr` handle.
//!
//! Handle fees are split by [`charge_split`], so on a network with a supply floor they burn
//! nothing when charged and the seal takes the burn (`docs/CLAIMS.md`, CLAIM-SAFE-16).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use xcr_contracts::handles::{
    format_xcr_handle, handle_register_digest, handle_release_digest, handle_transfer_digest,
    normalize_xcr_handle, registration_fee_for_handle_at_epoch, verify_handle_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{LedgerState, StoredOnchainHandle, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, require_weight_fee,
    unchanged, weight_min_fee,
};

/// `RegisterOrTransferHandle`: registers a free handle to the actor for its registration fee,
/// or moves the actor's handle to another registered Account. One `UpsertHandle` record.
pub fn register_or_transfer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer,
        tx_id,
        normalized_name,
        actor,
        actor_pubkey,
        target_owner,
        stealth_uri,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "handle update already finalized",
        );
    }
    let Some(clean) = normalize_xcr_handle(normalized_name) else {
        return reject(state, *tx_id, "invalid @name.xcr format");
    };
    if clean != *normalized_name || stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return reject(state, *tx_id, "non-canonical handle payload");
    }

    let (new_owner, new_pubkey) = if !*is_transfer {
        if state.handles.contains_key(&clean) {
            return reject(state, *tx_id, "handle @name.xcr is already registered");
        }
        let eval_epoch = state.seal_clock.map_or(state.latest_epoch.0, |c| c.epoch.0);
        // Note: `state.handles.len()` is O(1) on BTreeMap; callers registering sequentially within
        // the launch Dutch-auction window should account for the current active handle count.
        let req_fee = registration_fee_for_handle_at_epoch(
            &clean,
            eval_epoch,
            ctx.state_hygiene.launch_handle_dutch_epochs,
            state.handles.len(),
        )
        .max(weight_min_fee(req, ctx));
        let expected = handle_register_digest(chain, &clean, actor, stealth_uri, *fee, salt);
        if *fee < req_fee
            || expected != *tx_id
            || !verify_handle_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
        {
            return reject(
                state,
                *tx_id,
                "invalid handle registration signature or fee",
            );
        }
        (*actor, *actor_pubkey)
    } else {
        let Some(cur_h) = state.handles.get(&clean) else {
            return reject(state, *tx_id, "handle not registered");
        };
        let expected =
            handle_transfer_digest(chain, &clean, actor, target_owner, stealth_uri, *fee, salt);
        if cur_h.owner != *actor
            || require_weight_fee(req, *fee, ctx).is_err()
            || expected != *tx_id
            || !verify_handle_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
            || !state.accounts.contains_key(target_owner)
        {
            return reject(state, *tx_id, "invalid handle transfer");
        }
        let active_target_pk = state
            .key_records
            .get(target_owner)
            .map_or(state.accounts[target_owner].public_key, |r| r.active_pubkey);
        (*target_owner, active_target_pk)
    };

    let new_bal = match debit_balance_checked(state, actor, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *tx_id, err),
    };

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let now_epoch = state.latest_epoch.0;
    // Never reset `owner_since_epoch` on transfer (prevents indefinite lease-expiry reset by
    // bouncing handles between throwaway accounts).
    let owner_since_epoch = match state.handles.get(&clean) {
        Some(h) => h.owner_since_epoch,
        None => now_epoch,
    };
    let message = format!(
        "on-chain handle `{}` bound to {}",
        format_xcr_handle(&clean),
        new_owner.short_hex()
    );
    Change::receipt(
        vec![WalRecord::UpsertHandle {
            tx_id: *tx_id,
            handle: StoredOnchainHandle {
                name: clean,
                owner: new_owner,
                owner_pubkey: new_pubkey,
                stealth_uri: stealth_uri.clone(),
                owner_since_epoch,
            },
            account_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        *fee,
        message,
    )
}

/// `ReleaseHandle`: the owner gives a handle back to the open namespace, paying at least the
/// base fee. Refused before the rule table turns handle release on. One `ReleaseHandle` record.
pub fn release(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ReleaseHandle {
        tx_id,
        normalized_name,
        owner,
        owner_pubkey,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "handle release already finalized",
        );
    }
    if !ctx.handle_expiry.is_on() {
        return reject(
            state,
            *tx_id,
            "handle release is not active on this network yet",
        );
    }
    if normalize_xcr_handle(normalized_name).as_deref() != Some(normalized_name.as_str()) {
        return reject(state, *tx_id, "invalid @name.xcr format");
    }
    let Some(held) = state.handles.get(normalized_name) else {
        return reject(state, *tx_id, "handle not registered");
    };
    let expected = handle_release_digest(chain, normalized_name, owner, *fee, salt);
    if held.owner != *owner
        || expected != *tx_id
        || !verify_handle_sig_in(state, owner_pubkey, owner, tx_id, signature_bytes)
    {
        return reject(
            state,
            *tx_id,
            "only the handle's owner can release it: invalid release signature",
        );
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *tx_id, "fee below weight-scaled minimum");
    }
    let new_bal = match debit_balance_checked(state, owner, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *tx_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::ReleaseHandle {
            tx_id: *tx_id,
            name: normalized_name.clone(),
            account_updates: vec![(*owner, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        *fee,
        format!(
            "released `{}`: anyone may register it now",
            format_xcr_handle(normalized_name)
        ),
    )
}

/// `SponsoredRegisterOrTransferHandle` (`tag 222`, `IFR-06`): registers or transfers an
/// `@name.xcr` handle for `actor` while debiting the registration/transfer `fee` from a signed
/// [`xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire`]'s `sponsor` account and
/// recording the voucher anti-replay nullifier atomically.
pub fn execute_sponsored_register_handle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::SponsoredRegisterOrTransferHandle {
        is_transfer,
        tx_id,
        normalized_name,
        actor,
        actor_pubkey,
        target_owner,
        stealth_uri,
        fee,
        salt,
        signature_bytes,
        sponsor_voucher_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "handle update already finalized",
        );
    }
    let Some(clean) = normalize_xcr_handle(normalized_name) else {
        return reject(state, *tx_id, "invalid @name.xcr format");
    };
    if clean != *normalized_name || stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return reject(state, *tx_id, "non-canonical handle payload");
    }

    let eval_epoch = state.seal_clock.map_or(state.latest_epoch.0, |c| c.epoch.0);
    let (new_owner, new_pubkey) = if !*is_transfer {
        if !state.accounts.contains_key(actor) {
            return reject(state, *tx_id, "actor account is not registered");
        }
        if ctx.hybrid_accounts_only && !actor_pubkey.scheme.is_quantum_safe_account() {
            return reject(
                state,
                *tx_id,
                "sponsored handle registration requires a quantum-safe account key",
            );
        }
        if state.handles.contains_key(&clean) {
            return reject(state, *tx_id, "handle @name.xcr is already registered");
        }
        let req_fee = registration_fee_for_handle_at_epoch(
            &clean,
            eval_epoch,
            ctx.state_hygiene.launch_handle_dutch_epochs,
            state.handles.len(),
        )
        .max(weight_min_fee(req, ctx));
        let expected = handle_register_digest(chain, &clean, actor, stealth_uri, *fee, salt);
        if *fee < req_fee
            || expected != *tx_id
            || !verify_handle_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
        {
            return reject(
                state,
                *tx_id,
                "invalid handle registration signature or fee",
            );
        }
        (*actor, *actor_pubkey)
    } else {
        let Some(cur_h) = state.handles.get(&clean) else {
            return reject(state, *tx_id, "handle not registered");
        };
        let expected =
            handle_transfer_digest(chain, &clean, actor, target_owner, stealth_uri, *fee, salt);
        if cur_h.owner != *actor
            || require_weight_fee(req, *fee, ctx).is_err()
            || expected != *tx_id
            || !verify_handle_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
            || !state.accounts.contains_key(target_owner)
        {
            return reject(state, *tx_id, "invalid handle transfer");
        }
        let active_target_pk = state
            .key_records
            .get(target_owner)
            .map_or(state.accounts[target_owner].public_key, |r| r.active_pubkey);
        (*target_owner, active_target_pk)
    };

    let (voucher, voucher_nf) = match crate::account_ops::verify_sponsor_voucher_for_beneficiary(
        chain,
        sponsor_voucher_bytes,
        actor,
        *fee,
        state,
        ctx,
    ) {
        Ok(v) => v,
        Err(msg) => return reject(state, *tx_id, msg),
    };
    let new_sponsor_bal = match debit_balance_checked(state, &voucher.sponsor, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *tx_id, err),
    };

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let owner_since_epoch = match state.handles.get(&clean) {
        Some(h) => h.owner_since_epoch,
        None => eval_epoch,
    };
    let message = format!(
        "sponsored on-chain handle `{}` bound to {}",
        format_xcr_handle(&clean),
        new_owner.short_hex()
    );
    Change::receipt(
        vec![
            WalRecord::UpsertHandle {
                tx_id: *tx_id,
                handle: StoredOnchainHandle {
                    name: clean,
                    owner: new_owner,
                    owner_pubkey: new_pubkey,
                    stealth_uri: stealth_uri.clone(),
                    owner_since_epoch,
                },
                account_updates: vec![(voucher.sponsor, new_sponsor_bal)],
                fee_burned: fs.burned,
            },
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![voucher_nf],
            },
        ],
        Some(fs),
        *tx_id,
        *fee,
        message,
    )
}

/// `ResolveHandle`: who holds a handle, if anyone.
pub fn resolve(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::ResolveHandle { name } = req else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    let Some(clean) = normalize_xcr_handle(name) else {
        return Outcome::Answer(NodeRpcResponse::HandleResolution {
            found: false,
            normalized_name: String::new(),
            owner: Address::default(),
            stealth_uri: String::new(),
            owner_since_epoch: 0,
        });
    };
    Outcome::Answer(match state.handles.get(&clean) {
        Some(h) => NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: h.name.clone(),
            owner: h.owner,
            stealth_uri: h.stealth_uri.clone(),
            owner_since_epoch: h.owner_since_epoch,
        },
        None => NodeRpcResponse::HandleResolution {
            found: false,
            normalized_name: clean,
            owner: Address::default(),
            stealth_uri: String::new(),
            owner_since_epoch: 0,
        },
    })
}

#[cfg(test)]
mod sponsored_handle_tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::handles::sign_handle_register_with_keypair_and_fee;
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, EpochId};
    use xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire;

    #[test]
    fn ifr06_sponsored_handle_register_charges_sponsor_and_blocks_voucher_replay() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let now_unix = 1_900_000_000u64;
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), now_unix);

        let mut sponsor_kp = account_keypair(&[0xE1; 32]);
        let mut alice_kp = account_keypair(&[0xE2; 32]);
        let mut state = LedgerState::new();
        let sponsor_bal = Amount::from_credits(100).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: sponsor_kp.address(),
                public_key: sponsor_kp.public_key(),
                state: AccountState::new(sponsor_bal, sponsor_bal),
            },
            true,
        );
        // Alice has 0 XCR balance; sponsor pays the handle registration fee!
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice_kp.address(),
                public_key: alice_kp.public_key(),
                state: AccountState::new(Amount::ZERO, Amount::ZERO),
            },
            true,
        );

        let fee = Amount::from_credits(5).unwrap();
        let salt = [0x33; 16];
        let stealth_uri = String::new();
        let (norm, actor, actor_pk, signed_fee, tx_id, sig) =
            sign_handle_register_with_keypair_and_fee(
                &chain,
                alice_kp.address(),
                &mut alice_kp,
                "@alice.xcr",
                &stealth_uri,
                fee,
                salt,
            )
            .unwrap();

        let voucher = SponsoredFeeVoucherWire::sign(
            &chain,
            &mut sponsor_kp,
            alice_kp.address(),
            fee.bits(),
            now_unix + 3_600,
            [0x77; 16],
        )
        .unwrap();
        let req = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            is_transfer: false,
            tx_id,
            normalized_name: norm,
            actor,
            actor_pubkey: actor_pk,
            target_owner: actor,
            stealth_uri: stealth_uri.clone(),
            fee: signed_fee,
            salt,
            signature_bytes: sig,
            sponsor_voucher_bytes: voucher.encode(),
        };
        let Outcome::Write(ch) = execute_sponsored_register_handle(&chain, &req, &state, &ctx)
        else {
            panic!("valid sponsored handle registration must succeed");
        };
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.handles["alice"].owner, alice_kp.address());
        assert_eq!(
            state.accounts[&alice_kp.address()].state.balance,
            Amount::ZERO
        );
        assert_eq!(
            state.accounts[&sponsor_kp.address()].state.balance,
            sponsor_bal.checked_sub(fee).unwrap()
        );

        // Replaying the same sponsor voucher on a second handle (`@alice2.xcr`) MUST be rejected!
        let (norm2, actor2, actor_pk2, signed_fee2, tx_id2, sig2) =
            sign_handle_register_with_keypair_and_fee(
                &chain,
                alice_kp.address(),
                &mut alice_kp,
                "@alice2.xcr",
                &stealth_uri,
                fee,
                [0x34; 16],
            )
            .unwrap();
        let replay_req = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            is_transfer: false,
            tx_id: tx_id2,
            normalized_name: norm2,
            actor: actor2,
            actor_pubkey: actor_pk2,
            target_owner: actor2,
            stealth_uri,
            fee: signed_fee2,
            salt: [0x34; 16],
            signature_bytes: sig2,
            sponsor_voucher_bytes: voucher.encode(),
        };
        assert!(matches!(
            execute_sponsored_register_handle(&chain, &replay_req, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            }) if message.contains("already redeemed")
        ));
    }

    #[test]
    fn s1_05_sponsored_handle_rejects_unregistered_and_classical_accounts_and_uses_seal_clock() {
        use xcr_crypto::{Keypair, SignatureScheme};

        let chain = NetworkProfile::Mainnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let now_unix = 1_900_000_000u64;
        let mut ctx = Ctx::new(schedule.rules_at(EpochId(500)), now_unix);
        ctx.hybrid_accounts_only = true;

        let mut sponsor_kp = account_keypair(&[0xF1; 32]);
        let mut unregistered_kp = account_keypair(&[0xF2; 32]);
        let mut classical_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0xF3; 32]);
        let mut registered_pq_kp = account_keypair(&[0xF4; 32]);

        let mut state = LedgerState::new();
        let sponsor_bal = Amount::from_credits(1_000).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: sponsor_kp.address(),
                public_key: sponsor_kp.public_key(),
                state: AccountState::new(sponsor_bal, sponsor_bal),
            },
            true,
        );
        // Classical account exists on-chain, but `ctx.hybrid_accounts_only` must reject it.
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: classical_kp.address(),
                public_key: classical_kp.public_key(),
                state: AccountState::new(Amount::ZERO, Amount::ZERO),
            },
            true,
        );
        // Registered PQ account exists on-chain; `unregistered_kp` does NOT exist in `state.accounts`.
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: registered_pq_kp.address(),
                public_key: registered_pq_kp.public_key(),
                state: AccountState::new(Amount::ZERO, Amount::ZERO),
            },
            true,
        );
        // Pin `seal_clock` to epoch 777 while `latest_epoch` remains 0 so we verify `owner_since_epoch`.
        state.seal_clock = Some(xcr_state::SealClock::at(EpochId(777), now_unix));

        let fee = Amount::from_credits(100).unwrap();
        let stealth_uri = String::new();

        // 1. Unregistered PQ account MUST be rejected!
        let (norm_u, actor_u, pk_u, sfee_u, tx_u, sig_u) =
            sign_handle_register_with_keypair_and_fee(
                &chain,
                unregistered_kp.address(),
                &mut unregistered_kp,
                "@ghost.xcr",
                &stealth_uri,
                fee,
                [0xA1; 16],
            )
            .unwrap();
        let voucher_u = SponsoredFeeVoucherWire::sign(
            &chain,
            &mut sponsor_kp,
            unregistered_kp.address(),
            fee.bits(),
            now_unix + 3_600,
            [0xB1; 16],
        )
        .unwrap();
        let req_u = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            is_transfer: false,
            tx_id: tx_u,
            normalized_name: norm_u,
            actor: actor_u,
            actor_pubkey: pk_u,
            target_owner: actor_u,
            stealth_uri: stealth_uri.clone(),
            fee: sfee_u,
            salt: [0xA1; 16],
            signature_bytes: sig_u,
            sponsor_voucher_bytes: voucher_u.encode(),
        };
        assert!(matches!(
            execute_sponsored_register_handle(&chain, &req_u, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("not registered")
        ));

        // 2. Classical-only Ed25519 account MUST be rejected when `ctx.hybrid_accounts_only` is true!
        let (norm_c, actor_c, pk_c, sfee_c, tx_c, sig_c) =
            sign_handle_register_with_keypair_and_fee(
                &chain,
                classical_kp.address(),
                &mut classical_kp,
                "@classic.xcr",
                &stealth_uri,
                fee,
                [0xA2; 16],
            )
            .unwrap();
        let voucher_c = SponsoredFeeVoucherWire::sign(
            &chain,
            &mut sponsor_kp,
            classical_kp.address(),
            fee.bits(),
            now_unix + 3_600,
            [0xB2; 16],
        )
        .unwrap();
        let req_c = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            is_transfer: false,
            tx_id: tx_c,
            normalized_name: norm_c,
            actor: actor_c,
            actor_pubkey: pk_c,
            target_owner: actor_c,
            stealth_uri: stealth_uri.clone(),
            fee: sfee_c,
            salt: [0xA2; 16],
            signature_bytes: sig_c,
            sponsor_voucher_bytes: voucher_c.encode(),
        };
        assert!(matches!(
            execute_sponsored_register_handle(&chain, &req_c, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ref message,
                ..
            }) if message.contains("quantum-safe")
        ));

        // 3. Registered quantum-safe account SUCCEEDS and records `owner_since_epoch == eval_epoch` (777)!
        let (norm_ok, actor_ok, pk_ok, sfee_ok, tx_ok, sig_ok) =
            sign_handle_register_with_keypair_and_fee(
                &chain,
                registered_pq_kp.address(),
                &mut registered_pq_kp,
                "@validpq.xcr",
                &stealth_uri,
                fee,
                [0xA3; 16],
            )
            .unwrap();
        let voucher_ok = SponsoredFeeVoucherWire::sign(
            &chain,
            &mut sponsor_kp,
            registered_pq_kp.address(),
            fee.bits(),
            now_unix + 3_600,
            [0xB3; 16],
        )
        .unwrap();
        let req_ok = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            is_transfer: false,
            tx_id: tx_ok,
            normalized_name: norm_ok,
            actor: actor_ok,
            actor_pubkey: pk_ok,
            target_owner: actor_ok,
            stealth_uri,
            fee: sfee_ok,
            salt: [0xA3; 16],
            signature_bytes: sig_ok,
            sponsor_voucher_bytes: voucher_ok.encode(),
        };
        let Outcome::Write(ch_ok) =
            execute_sponsored_register_handle(&chain, &req_ok, &state, &ctx)
        else {
            panic!("registered PQ account sponsored handle must succeed");
        };
        for r in ch_ok.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.handles["validpq"].owner, registered_pq_kp.address());
        assert_eq!(state.handles["validpq"].owner_since_epoch, 777);
    }
}
