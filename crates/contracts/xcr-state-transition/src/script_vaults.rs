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

//! Script vaults: lock funds under a CredScript and spend them with a witness that satisfies
//! it.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::credscript::{
    CovenantEvalCtx, CredScript, CredScriptOutput, CredScriptTxContext, MAX_CREDSCRIPT_COST,
    MAX_CREDSCRIPT_SIGOPS, analyze_script, decode_witness_stack, script_vault_lock_digest,
    script_vault_spend_digest,
};
use xcr_contracts::key_rotation::may_act;
use xcr_contracts::oracle_feeds::{ORACLE_REPORTER_BOND_BITS, compute_trimmed_median_micros};
use xcr_crypto::Signature;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::ledger_apply::MAX_ORACLE_AGE_SECS;
use xcr_state::{ArchivedAccountStub, LedgerState, StoredScriptVault, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, opened_marker, reject,
    require_weight_fee, unchanged,
};

/// Maximum number of payout outputs permitted in a single [`NodeRpcRequest::SpendScriptVault`].
pub const MAX_SCRIPT_VAULT_PAYOUTS: usize = 16;

/// Canonical default oracle feed ID used to populate [`CovenantEvalCtx::oracle_price_bits`]
/// during `SpendScriptVault` evaluation (`[S2-CRIT-3]`).
pub const DEFAULT_COVENANT_ORACLE_FEED: &str = "XCR/USD";

/// Resolves the deterministic on-chain median oracle price (in price micros) for
/// [`CovenantEvalCtx::oracle_price_bits`] strictly from [`DEFAULT_COVENANT_ORACLE_FEED`]
/// (`"XCR/USD"`) in `state.price_feeds` (`[S2-CRIT-3]`, `A3-HIGH-01`).
///
/// Fails closed (`None`) whenever `ctx.now_unix == 0` or `"XCR/USD"` lacks at least
/// `ctx.min_oracle_quorum` active funded reporters within [`MAX_ORACLE_AGE_SECS`] — NEVER
/// substitutes any unrelated price feed (such as `"!A"` or another pair).
pub fn covenant_oracle_price_bits(state: &LedgerState, ctx: &Ctx) -> Option<u128> {
    if ctx.now_unix == 0 {
        return None;
    }
    let reps = state.price_feeds.get(DEFAULT_COVENANT_ORACLE_FEED)?;
    let active: Vec<u64> = reps
        .iter()
        .filter(|&(rep, &(_, ts))| {
            state
                .accounts
                .get(rep)
                .is_some_and(|a| a.state.balance.bits() >= ORACLE_REPORTER_BOND_BITS)
                && ctx.now_unix.saturating_sub(ts) <= MAX_ORACLE_AGE_SECS
        })
        .map(|(_, &(p, _))| p)
        .collect();
    if active.len() < ctx.min_oracle_quorum {
        return None;
    }
    compute_trimmed_median_micros(&active).map(u128::from)
}

/// `LockScriptVault`: moves `amount` from the depositor's Account into a vault that only a
/// witness for the script with `script_hash` can spend, and records that the vault was opened.
pub fn lock(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::LockScriptVault {
        vault_id,
        depositor,
        depositor_pubkey,
        script_hash,
        amount,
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
    if state.script_vaults.contains_key(vault_id) {
        return unchanged(state, *vault_id, *amount, "CredScript vault already locked");
    }
    if state.spent_nullifiers.contains(&opened_marker(vault_id)) {
        return reject(
            state,
            *vault_id,
            "this vault was locked before and has since been spent",
        );
    }
    let expected_id = script_vault_lock_digest(chain, depositor, script_hash, *amount, *fee, salt);
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| depositor_pubkey.verify(expected_id.as_bytes(), &s));
    if !may_act(state, depositor, depositor_pubkey)
        || expected_id != *vault_id
        || amount.is_zero()
        || require_weight_fee(req, *fee, ctx).is_err()
        || !sig_ok
    {
        return reject(state, *vault_id, "invalid CredScript vault lock signature");
    }
    let Some(total_debit) = amount.checked_add(*fee) else {
        return reject(state, *vault_id, "amount overflow");
    };
    let new_dep_bal = match debit_balance_checked(state, depositor, total_debit) {
        Ok(b) => b,
        Err(err) => return reject(state, *vault_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![
            WalRecord::UpsertScriptVault {
                vault: StoredScriptVault {
                    vault_id: *vault_id,
                    depositor: *depositor,
                    script_hash: *script_hash,
                    amount: *amount,
                    spent: false,
                },
                account_updates: vec![(*depositor, new_dep_bal)],
                fee_burned: fs.burned,
            },
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![opened_marker(vault_id)],
            },
        ],
        Some(fs),
        *vault_id,
        *amount,
        "CredScript P2SH smart vault locked on-chain",
    )
}

/// `SpendScriptVault`: pays an unspent vault out in full to registered Accounts, when the
/// witness satisfies the vault's script (including Stage-2 covenants and v2 introspection opcodes)
/// at the seal's time and epoch (`[S2-CRIT-3]`).
pub fn spend(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    spend_with_oracle_price(chain, req, state, ctx, None)
}

/// Like [`spend`], allowing an explicit attested `oracle_price_bits` override (when `None`,
/// resolves deterministically from `state.price_feeds` via [`covenant_oracle_price_bits`]).
pub fn spend_with_oracle_price(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    oracle_price_override: Option<u128>,
) -> Outcome {
    let NodeRpcRequest::SpendScriptVault {
        vault_id,
        script_bytes,
        witness_bytes,
        payouts,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    // Check vault existence BEFORE scanning `script_bytes` or deriving mediator keys.
    let Some(existing) = state.script_vaults.get(vault_id) else {
        return reject(state, *vault_id, "CredScript vault not found");
    };
    if existing.spent {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *vault_id,
            amount: existing.amount,
            new_state_root: state.state_merkle_root(),
            message: "CredScript vault already spent".to_owned(),
        });
    }
    if !ctx.demo_fiat_mediator_enabled {
        let demo_med_seed = xcr_crypto::domain_hash(
            "XCR.P2P_FIAT.COMMUNITY_MEDIATOR.V1",
            &[b"xcr-mainnet-2027-bisq-mediator-council"],
        )
        .0;
        let demo_med_pk = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::AccountSchnorr25519,
            demo_med_seed,
        )
        .public_key();
        if script_bytes
            .windows(32)
            .any(|w| w == demo_med_pk.merkle_root.as_bytes())
        {
            return reject(
                state,
                *vault_id,
                "demo P2P fiat mediator key is disabled on Mainnet",
            );
        }
    }
    let Some(script) = CredScript::from_bytes(script_bytes) else {
        return reject(state, *vault_id, "malformed CredScript bytecode");
    };
    if script.script_hash() != existing.script_hash {
        return reject(state, *vault_id, "script_hash mismatch against P2SH vault");
    }
    match analyze_script(&script) {
        Ok(sc) if sc.cost <= MAX_CREDSCRIPT_COST && sc.sigops <= MAX_CREDSCRIPT_SIGOPS => {}
        Ok(_) => {
            return reject(
                state,
                *vault_id,
                "CredScript exceeds maximum cost or sigop budget",
            );
        }
        Err(err) => return reject(state, *vault_id, &err.to_string()),
    }
    let Some(witness) = decode_witness_stack(witness_bytes) else {
        return reject(state, *vault_id, "malformed CredScript witness");
    };
    if payouts.is_empty() || payouts.len() > MAX_SCRIPT_VAULT_PAYOUTS {
        return reject(
            state,
            *vault_id,
            "CredScript payouts must be between 1 and 16 outputs",
        );
    }
    let mut sum_payout = Amount::ZERO;
    for (dest, amt) in payouts {
        if amt.is_zero() || (!state.accounts.contains_key(dest) && !state.is_archived(dest)) {
            return reject(state, *vault_id, "unregistered or zero payout recipient");
        }
        let Some(next) = sum_payout.checked_add(*amt) else {
            return reject(state, *vault_id, "payout sum overflow");
        };
        sum_payout = next;
    }
    // `SpendScriptVault` carries no separate fee field; the caller leaves `fee >= required_fee`
    // (weight-scaled to `script_bytes.len() + witness_bytes.len() + payouts.len() * 48`, Audit 2A #18)
    // unspent in the vault (`existing.amount - sum_payout`) to pay execution fees.
    let Some(fee) = existing.amount.checked_sub(sum_payout) else {
        return reject(state, *vault_id, "payout sum exceeds vault balance");
    };
    if require_weight_fee(req, fee, ctx).is_err() {
        return reject(
            state,
            *vault_id,
            "CredScript spend must leave at least weight-scaled min_fee in the vault",
        );
    }
    let current_epoch = state
        .seal_clock()
        .map_or(state.latest_epoch.0, |c| c.epoch.0);
    let outputs = CredScriptOutput::vec_from_payouts(payouts, Hash32::ZERO);
    let tx_ctx = CredScriptTxContext {
        epoch: current_epoch,
        in_amount: existing.amount,
        in_asset: Hash32::ZERO,
        outputs: &outputs,
    };
    let oracle_price_bits =
        oracle_price_override.or_else(|| covenant_oracle_price_bits(state, ctx));
    let cov_ctx = CovenantEvalCtx::from_payouts(payouts, current_epoch, oracle_price_bits);
    let spend_digest = script_vault_spend_digest(chain, vault_id, payouts);
    if !script.evaluate_payouts_with_context(
        &witness,
        &spend_digest,
        ctx.now_unix,
        payouts,
        Some(&tx_ctx),
        cov_ctx.as_ref(),
    ) {
        return reject(state, *vault_id, "CredScript predicate evaluated to false");
    }
    let mut bal_map: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stub_map: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    for (dest, amt) in payouts {
        if let Err(err) = credit_account_or_archived(state, &mut bal_map, &mut stub_map, dest, *amt)
        {
            return reject(state, *vault_id, err);
        }
    }
    let updates: Vec<_> = bal_map.into_iter().collect();
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut spent_vault = existing.clone();
    spent_vault.spent = true;
    let mut records = vec![WalRecord::UpsertScriptVault {
        vault: spent_vault,
        account_updates: updates,
        fee_burned: fs.burned,
    }];
    records.extend(archive_stub_record(stub_map));
    Change::receipt(
        records,
        Some(fs),
        *vault_id,
        sum_payout,
        format!(
            "CredScript smart vault spent across {} recipient(s)",
            payouts.len()
        ),
    )
}

#[cfg(test)]
mod state_07_tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::credscript::{CredOp, sign_script_vault_lock, try_encode_witness_stack};
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, EpochId};

    #[test]
    fn require_recipient_rejects_multi_output_siphon_state_07() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let ctx = Ctx::new(rules, 1_900_000_000);
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let attacker = account_keypair(&[0x33; 32]);
        let mut state = LedgerState::new();
        let amt = Amount::from_credits(10).unwrap();
        let init_bal = Amount::from_credits(20).unwrap();
        for kp in [&alice, &bob, &attacker] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(init_bal, init_bal),
                },
                true,
            );
        }

        let script = CredScript::new(vec![CredOp::RequireRecipient(bob.address())]).unwrap();
        let script_hash = script.script_hash();
        let (depositor, depositor_pubkey, vault_id, signature_bytes) = sign_script_vault_lock(
            &chain,
            &[0x11; 32],
            &script_hash,
            amt,
            crate::test_fee(&ctx),
            [0x44; 16],
        );
        let lock_req = NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash,
            amount: amt,
            fee: crate::test_fee(&ctx),
            salt: [0x44; 16],
            signature_bytes,
        };
        let Outcome::Write(c1) = lock(&chain, &lock_req, &state, &ctx) else {
            panic!("lock must succeed");
        };
        for r in c1.records {
            state.apply_in_memory(r, true);
        }

        // Attempt to siphon 9.999999 XCR to attacker while paying 1 bit to bob as payouts[0]:
        let siphon_req = NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.try_to_bytes().unwrap(),
            witness_bytes: try_encode_witness_stack(&[]).unwrap(),
            payouts: vec![
                (bob.address(), Amount::from_bits(1)),
                (
                    attacker.address(),
                    amt.checked_sub(Amount::from_bits(1)).unwrap(),
                ),
            ],
        };
        match spend(&chain, &siphon_req, &state, &ctx) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                assert!(
                    !accepted,
                    "multi-output RequireRecipient siphon must be rejected"
                );
            }
            other => panic!("expected rejection, got {other:?}"),
        }

        // Paying all minus `ctx.min_fee` to bob succeeds.
        let valid_req = NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.try_to_bytes().unwrap(),
            witness_bytes: try_encode_witness_stack(&[]).unwrap(),
            payouts: vec![(bob.address(), amt.checked_sub(ctx.min_fee).unwrap())],
        };
        assert!(matches!(
            spend(&chain, &valid_req, &state, &ctx),
            Outcome::Write(_)
        ));
    }

    #[test]
    fn spend_script_vault_enforces_weight_scaled_fee_for_large_witness_audit_2a_18() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let ctx = Ctx::new(rules, 1_900_000_000);
        let mut alice = account_keypair(&[0x51; 32]);
        let bob = account_keypair(&[0x52; 32]);
        let mut state = LedgerState::new();
        let amt = Amount::from_credits(10).unwrap();
        let init_bal = Amount::from_credits(20).unwrap();
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(init_bal, init_bal),
                },
                true,
            );
        }

        // A hybrid self-contained `CheckSig` witness is ~5,359 bytes (~11 weight units >> 1).
        let script = CredScript::new(vec![CredOp::CheckSig(alice.public_key())]).unwrap();
        let script_hash = script.script_hash();
        let (depositor, depositor_pubkey, vault_id, signature_bytes) = sign_script_vault_lock(
            &chain,
            &[0x51; 32],
            &script_hash,
            amt,
            crate::test_fee(&ctx),
            [0x66; 16],
        );
        let lock_req = NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash,
            amount: amt,
            fee: crate::test_fee(&ctx),
            salt: [0x66; 16],
            signature_bytes,
        };
        let Outcome::Write(c1) = lock(&chain, &lock_req, &state, &ctx) else {
            panic!("lock must succeed");
        };
        for r in c1.records {
            state.apply_in_memory(r, true);
        }

        // Paying only flat `ctx.min_fee` with a large (~5.4 KiB) hybrid witness MUST be rejected!
        let flat_payouts = vec![(bob.address(), amt.checked_sub(ctx.min_fee).unwrap())];
        let flat_digest = script_vault_spend_digest(&chain, &vault_id, &flat_payouts);
        let flat_sig = xcr_contracts::keys::sign_self_contained(&mut alice, flat_digest.as_bytes());
        let flat_req = NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.try_to_bytes().unwrap(),
            witness_bytes: try_encode_witness_stack(&[
                xcr_contracts::credscript::CredWitnessItem::SignatureBytes(flat_sig),
            ])
            .unwrap(),
            payouts: flat_payouts,
        };
        let req_weight_fee = crate::weight_min_fee(&flat_req, &ctx);
        assert!(
            req_weight_fee > ctx.min_fee,
            "hybrid witness spend must require strictly more than flat min_fee"
        );
        match spend(&chain, &flat_req, &state, &ctx) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            }) => {
                assert!(
                    message.contains("weight-scaled"),
                    "expected weight-scaled fee rejection, got: {message}"
                );
            }
            other => panic!("large witness paying flat min_fee must be rejected, got: {other:?}"),
        }

        // Leaving `weight_min_fee` in the vault SUCCEEDS!
        let weighted_payouts = vec![(bob.address(), amt.checked_sub(req_weight_fee).unwrap())];
        let weighted_digest = script_vault_spend_digest(&chain, &vault_id, &weighted_payouts);
        let weighted_sig =
            xcr_contracts::keys::sign_self_contained(&mut alice, weighted_digest.as_bytes());
        let weighted_req = NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.try_to_bytes().unwrap(),
            witness_bytes: try_encode_witness_stack(&[
                xcr_contracts::credscript::CredWitnessItem::SignatureBytes(weighted_sig),
            ])
            .unwrap(),
            payouts: weighted_payouts,
        };
        assert!(matches!(
            spend(&chain, &weighted_req, &state, &ctx),
            Outcome::Write(_)
        ));
    }

    #[test]
    fn a3_high_01_oracle_covenant_fails_closed_without_xcr_usd_quorum_and_blocks_cross_feed_sub() {
        let now_unix = 1_900_000_000u64;
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let ctx = Ctx::new(rules, now_unix);
        let alice = account_keypair(&[0x61; 32]);
        let bob = account_keypair(&[0x62; 32]);
        let mut state = LedgerState::new();
        let bond_bal = Amount::from_bits(ORACLE_REPORTER_BOND_BITS.saturating_mul(2));
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(bond_bal, bond_bal),
                },
                true,
            );
        }
        // Populate an attacker feed `"!A"` (lexicographically before `"XCR/USD"`) with full 7-reporter quorum!
        let mut rogue_feed = BTreeMap::new();
        for i in 0..7u8 {
            let rep = account_keypair(&[0xA0 + i; 32]);
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: rep.address(),
                    public_key: rep.public_key(),
                    state: AccountState::new(bond_bal, bond_bal),
                },
                true,
            );
            rogue_feed.insert(rep.address(), (50_000_000u64, now_unix));
        }
        state
            .price_feeds
            .insert("!A".to_owned(), rogue_feed.clone());
        // Populate `"XCR/USD"` with ONLY 6 reporters (1 short of 7-reporter quorum).
        let under_quorum: BTreeMap<Address, (u64, u64)> =
            rogue_feed.iter().take(6).map(|(&k, &v)| (k, v)).collect();
        state
            .price_feeds
            .insert(DEFAULT_COVENANT_ORACLE_FEED.to_owned(), under_quorum);

        // Must fail closed (`None`) — NEVER substitute `"!A"`!
        assert_eq!(covenant_oracle_price_bits(&state, &ctx), None);

        // Lock a `CheckOraclePrice` vault and verify spend fails closed without `"XCR/USD"` quorum!
        let amt = Amount::from_credits(10).unwrap();
        let script = CredScript::new(vec![CredOp::CheckOraclePrice {
            min_price_bits: 1_000_000,
            max_price_bits: u128::MAX,
        }])
        .unwrap();
        let script_hash = script.script_hash();
        let (depositor, depositor_pubkey, vault_id, signature_bytes) = sign_script_vault_lock(
            &chain,
            &[0x61; 32],
            &script_hash,
            amt,
            crate::test_fee(&ctx),
            [0x77; 16],
        );
        let lock_req = NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash,
            amount: amt,
            fee: crate::test_fee(&ctx),
            salt: [0x77; 16],
            signature_bytes,
        };
        let Outcome::Write(c_lock) = lock(&chain, &lock_req, &state, &ctx) else {
            panic!("lock must succeed");
        };
        for r in c_lock.records {
            state.apply_in_memory(r, true);
        }
        let spend_req = NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.try_to_bytes().unwrap(),
            witness_bytes: try_encode_witness_stack(&[]).unwrap(),
            payouts: vec![(
                bob.address(),
                amt.checked_sub(crate::test_fee(&ctx)).unwrap(),
            )],
        };
        assert!(matches!(
            spend(&chain, &spend_req, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // Once `"XCR/USD"` reaches full 7-reporter quorum, spend succeeds!
        state
            .price_feeds
            .insert(DEFAULT_COVENANT_ORACLE_FEED.to_owned(), rogue_feed);
        assert_eq!(covenant_oracle_price_bits(&state, &ctx), Some(50_000_000));
        assert!(matches!(
            spend(&chain, &spend_req, &state, &ctx),
            Outcome::Write(_)
        ));
    }
}
