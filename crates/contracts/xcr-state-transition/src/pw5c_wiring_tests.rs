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

//! Comprehensive end-to-end integration tests for PW5c `xcr-state-transition` wiring:
//! - `[E-03]` `AccountRef::Index` retirement in consensus (`BuilderTip`)
//! - `[E-04]` `SLH-DSA-256s` (`0x07`, 29,857 B) account rotation + contract signing
//! - `[S2-CRIT-3]` `CredScript` Stage-2 covenants (`CheckRecipient`, `CheckMinAmount`,
//!   `CheckLockEpochs`, `CheckOraclePrice`) + v2 introspection
//! - `[H-02]`/`[E-05]`/`[E-06]` PQ-MASP native turnstile, `pool_shard_id`, `u64` era positions,
//!   `SubmitEraMigrationRevival` (real STARK), and `SubmitEmergencyPoolExit` (real Suite `0x03` STARK)
//! - `[C-05]` `MultisigEscapePolicy` FORS nullifier persistence & replay rejection
//! - `[C-01]` Exact locked state-bond accounting (`MultidimensionalFeeMarket`)
//! - `[E-07]`/`[M-03]`/`[H-05]`/`[H-06]`/`[H-07]` `PoolCurve::StableSwap`, `BundleOpV2` (`u128`
//!   prices), `AtomicOpBundle`, `BatchAuction` + `CommitRevealOrderPool`, `BtcSpvClaimWitness`,
//!   `DtnOfflineVoucher`, `CrossShardReceipt`, `AgentQuotaPolicy`, and `Da2DMatrix` /
//!   `ExtensionDaCommitment` + `ConsensusTx` dispatch.

use alloc::borrow::ToOwned;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::{
    CommitRevealOrderPool, EncryptedOrderCommit, MIN_COMMIT_REVEAL_BOND_BITS,
    MultidimensionalFeeMarket, NetworkProfile, RuleSchedule, VerifyComputeClass,
    compute_commit_ciphertext_hash,
};
use xcr_contracts::amm_pools::{PoolCurve, sign_pool_liquidity, stableswap_invariant_d};
use xcr_contracts::bundles::{
    AtomicBundleOp, AtomicOpBundle, BundleOpV2, OP_ATOMIC_BUNDLE, bundle_digest,
    encode_bundle_ops_v2,
};
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::{
    BuilderTip, CONSENSUS_TX_VERSION_V1, ConsensusTx, consensus_chain_id_hash, opcodes,
};
use xcr_contracts::credscript::{
    CredOp, CredScript, CredWitnessItem, sign_script_vault_lock, try_encode_witness_stack,
};
use xcr_contracts::cross_shard::{
    CrossShardReceipt, build_cross_shard_receipt_proof, compute_outbound_receipts_root,
};
use xcr_contracts::extension_rollup::{
    ExtensionBatchSubmission, ExtensionDaCommitment, ExtensionRegistryEntry,
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
};
use xcr_contracts::htlc::{
    BTC_HEADER_BYTES, BtcSpvClaimWitness, btc_header_hash_le, expand_btc_compact_target,
    generate_htlc_secret, sign_htlc_lock,
};
use xcr_contracts::key_rotation::{
    EscapeKeyKind, MultisigEscapePolicy, MultisigEscapeShare, escape_keypair_shake256,
    escape_root_register_digest_for,
};
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_contracts::oracle_feeds::{ORACLE_REPORTER_BOND_BITS, sign_price_report};
use xcr_contracts::order_book::{BatchAuctionOrder, LimitOrder};
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_contracts::smart_order_router::sign_best_price_swap;
use xcr_contracts::tokens::TokenIssue;
use xcr_crypto::{
    KeyRotationCert, Keypair, MultisigPolicy, SignatureScheme, sha256, sign_agile_envelope,
};
use xcr_primitives::{AccountState, Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_stark::m31_suite::M31_BACKUP_PARAMS;
use xcr_stark::proof::Opening;
use xcr_stark::{
    Fp, PROOF_SUITE_BACKUP_M31_SHAKE256_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, StarkProof,
};
use xcr_stark_circuits::pool::{
    BackupNoteTree384, DIVERSIFIER_BYTES, EmergencyExitOpening, EmergencyExitStatement,
    EmergencyExitWitness, NoteTree, SpendingKey, SunsetTrigger, TurnstileSunsetCondition,
    anchor_key, backup_note_commitment, create_note, derive_emergency_m31_keys,
    derive_rpo_sunset_nk_m31, digest_bytes, global_position, m31_digest_to_bytes,
    m31_exit_nullifier, m31_owner_commitment, nullifier_global, nullifier_key_commitment,
    prove_emergency_exit, prove_rpo_sunset_ask_auth, spend_auth_key,
};
use xcr_stark_circuits::pool_air::{
    EraMigrationLegacyRevivalWitness, EraMigrationRevivalStatement, EraMigrationRevivalWitness,
    RetiredEraNullifierSet, compute_revival_nullifier, prove_era_migration_revival,
    prove_era_migration_revival_legacy_sweep_pq128, prove_era_migration_revival_pq128,
};
use xcr_stark_circuits::pool_tx::{Deposit, PoolTx, Withdrawal, build_pool_tx};
use xcr_state::{
    LedgerState, PoolSunsetState, SealClock, StoredLegacyState, StoredToken, WalRecord,
    pq_nullifier_key,
};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_key_rotation::KeyRotationWire;
use xcr_wire_protocol::shred::Da2DMatrix;

use crate::pool_spends::PoolSpend;
use crate::{Ctx, Outcome};

fn dev_chain_and_ctx(now_unix: u64) -> (ChainDomain, Ctx) {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mut rules = *schedule.rules_at(EpochId(1));
    rules.key_rotation.enabled = true;
    rules.shielded_pool_deposits = true;
    rules.pool_note_eras = true;
    (chain, Ctx::new(&rules, now_unix))
}

fn register_account(state: &mut LedgerState, kp: &Keypair, balance: Amount) {
    let addr = kp.address();
    state.circulating_supply = state
        .circulating_supply
        .checked_add(balance)
        .expect("supply overflow");
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(balance, balance),
        },
        true,
    );
}

fn apply_outcome(state: &mut LedgerState, outcome: Outcome) -> NodeRpcResponse {
    match outcome {
        Outcome::Write(change) => {
            for rec in change.records {
                state.apply_in_memory(rec, true);
            }
            change.reply.into_response(state.state_merkle_root())
        }
        Outcome::Answer(resp) => resp,
    }
}

fn is_accepted(resp: &NodeRpcResponse) -> bool {
    matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    )
}

fn receipt_message(resp: &NodeRpcResponse) -> &str {
    match resp {
        NodeRpcResponse::ContractReceipt { message, .. } => message.as_str(),
        _ => "",
    }
}

fn push_varu128(out: &mut Vec<u8>, mut v: u128) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn mk_builder_tip_addr(addr: Address, amount: Amount) -> BuilderTip {
    let mut raw = Vec::with_capacity(48);
    raw.push(0x01);
    raw.extend_from_slice(addr.as_bytes());
    push_varu128(&mut raw, amount.bits());
    let mut pos = 0;
    BuilderTip::decode_at(&raw, &mut pos).expect("valid canonical BuilderTip")
}

fn mk_builder_tip_index(index: u64, amount: Amount) -> BuilderTip {
    let mut raw = Vec::with_capacity(32);
    raw.push(0x00);
    push_varu128(&mut raw, u128::from(index));
    push_varu128(&mut raw, amount.bits());
    let mut pos = 0;
    BuilderTip::decode_at(&raw, &mut pos).expect("valid indexed BuilderTip")
}

fn dummy_stark_proof() -> StarkProof {
    StarkProof {
        trace_root: Hash32::ZERO,
        composition_root: Hash32::ZERO,
        ood_trace: Vec::new(),
        ood_trace_next: Vec::new(),
        ood_composition: Vec::new(),
        fri_roots: Vec::new(),
        fri_remainder: Vec::new(),
        pow_nonce: 0,
        trace: Opening::default(),
        composition: Opening::default(),
        fri: Vec::new(),
    }
}

fn issue_token(
    chain: &ChainDomain,
    state: &mut LedgerState,
    ctx: &Ctx,
    issuer_seed: &[u8; 32],
    ticker: &str,
    supply: u64,
    salt: [u8; 16],
) -> Hash32 {
    let fee = crate::test_fee(ctx);
    let m =
        TokenIssue::sign_new(chain, issuer_seed, ticker, u128::from(supply), 0, fee, salt).unwrap();
    let req = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply as u64,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        signature_bytes: m.signature_bytes,
    };
    let out = crate::execute(chain, &req, state, ctx).unwrap();
    let resp = apply_outcome(state, out);
    assert!(is_accepted(&resp), "issue_token failed: {resp:?}");
    m.asset_id
}

// ============================================================================================== //
// 1. `[E-03]` AccountRef::Index retired in consensus                                             //
// ============================================================================================== //

#[test]
fn account_ref_index_retired_in_consensus_builder_tip() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_alice = [0x11; 32];
    let s_bob = [0x22; 32];
    let s_builder = [0x33; 32];
    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let builder = account_keypair(&s_builder);
    let bal = Amount::from_credits(100).unwrap();
    register_account(&mut state, &alice, bal);
    register_account(&mut state, &bob, bal);
    register_account(&mut state, &builder, bal);

    let tip_amt = Amount::from_bits(5_000);
    let tip_idx = mk_builder_tip_index(7, tip_amt);
    let tip_addr = mk_builder_tip_addr(builder.address(), tip_amt);
    assert_eq!(state.resolve_account_ref(tip_idx.recipient), None);
    assert_eq!(
        state.resolve_account_ref(tip_addr.recipient),
        Some(builder.address())
    );

    let fee = crate::test_fee(&ctx);
    let m = TokenIssue::sign_new(&chain, &s_alice, "E03", 1_000, 0, fee, [1; 16]).unwrap();
    let inner_req = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply as u64,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        signature_bytes: m.signature_bytes,
    };
    let payload = inner_req.encode();

    let tx_indexed = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        chain_id_hash: consensus_chain_id_hash(&chain),
        shard_id: 0,
        opcode: opcodes::OP_TOKENS,
        expiry_epoch: EpochId(100),
        fee_cap: Amount::from_credits(1).unwrap(),
        access_list: None,
        builder_tip: Some(tip_idx),
        paymaster_voucher: None,
        payload,
        extensions: Vec::new(),
    };
    let rejected =
        crate::consensus_dispatch::execute_consensus_tx(&chain, &tx_indexed, &mut state, &ctx);
    assert!(matches!(
        rejected,
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // Canonical 32-byte `AccountRef::Address` with payer outer auth succeeds and pays exact tip!
    let builder_before = state.accounts[&builder.address()].state.balance;
    let mut tx_addr = ConsensusTx {
        builder_tip: Some(tip_addr),
        ..tx_indexed
    };
    // `C-21`: unsigned `builder_tip` MUST be rejected.
    assert!(matches!(
        crate::consensus_dispatch::execute_consensus_tx(&chain, &tx_addr, &mut state, &ctx),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    let mut alice_signer = account_keypair(&s_alice);
    tx_addr
        .sign_outer_auth(&chain, &mut alice_signer)
        .expect("sign ConsensusTx outer auth");
    let out = crate::consensus_dispatch::execute_consensus_tx(&chain, &tx_addr, &mut state, &ctx);
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "canonical BuilderTip must succeed: {resp:?}"
    );
    assert_eq!(
        state.accounts[&builder.address()].state.balance,
        builder_before.checked_add(tip_amt).unwrap()
    );
}

// ============================================================================================== //
// 2. `[E-04]` SLH-DSA-256s (`0x07`, 29,857 B) account rotation + live contract execution         //
// ============================================================================================== //

#[test]
fn slh_dsa_256s_account_rotation_and_signing_end_to_end() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_alice = [0x41; 32];
    let s_bob = [0x42; 32];
    let mut alice_old = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let bal = Amount::from_credits(100).unwrap();
    register_account(&mut state, &alice_old, bal);
    register_account(&mut state, &bob, bal);

    // Rotate Alice's account to NIST Level-5 `SLH-DSA-256s` (`0x07`).
    let mut alice_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x99; 32]);
    let epoch = EpochId(1);
    let rot_digest = KeyRotationCert::signing_digest(
        &chain,
        &alice_old.address(),
        1,
        &alice_old.public_key(),
        &alice_slh.public_key(),
        epoch,
    );
    let prev_sig = sign_self_contained(&mut alice_old, rot_digest.as_bytes());
    let pop_sig = alice_slh.sign(rot_digest.as_bytes()).to_bytes();
    assert_eq!(pop_sig.len(), 29_857, "SLH-DSA-256s sig must be 29,857 B");

    let rot_req = NodeRpcRequest::RotateAccountKey(KeyRotationWire {
        account: alice_old.address(),
        generation: 1,
        previous_pubkey: alice_old.public_key(),
        new_pubkey: alice_slh.public_key(),
        effective_epoch: epoch,
        outgoing_sig: Some(prev_sig),
        escape: None,
        new_key_pop_sig: pop_sig,
    });
    let rot_out =
        crate::key_rotation::execute_at_epoch(&chain, &rot_req, &state, &ctx, epoch).unwrap();
    let resp = apply_outcome(&mut state, rot_out);
    assert!(is_accepted(&resp), "SLH-DSA-256s rotation failed: {resp:?}");
    assert_eq!(
        state.key_records[&alice_old.address()].active_pubkey.scheme,
        SignatureScheme::SlhDsa256s
    );

    // Execute a `NodeRpcRequest::ExecuteBundle` signed with Alice's 29,857 B `SLH-DSA-256s` key!
    let transfer_amt = Amount::from_credits(3).unwrap();
    let ops_bytes = encode_bundle_ops_v2(&[BundleOpV2::TransferXcr {
        to: bob.address(),
        amount: transfer_amt,
    }]);
    let fee = Amount::from_bits(ctx.min_fee.bits() * 100);
    let salt = [0xA7; 16];
    let max_debit = transfer_amt.checked_add(fee).unwrap();
    let batch_id = bundle_digest(
        &chain,
        &alice_old.address(),
        &ops_bytes,
        max_debit,
        fee,
        &salt,
    );
    let slh_sig = alice_slh.sign(batch_id.as_bytes()).to_bytes();
    assert_eq!(slh_sig.len(), 29_857);

    let bundle_req = NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender: alice_old.address(),
        sender_pubkey: alice_slh.public_key(),
        ops_bytes,
        max_xcr_debit: max_debit,
        fee,
        salt,
        signature_bytes: slh_sig,
    };
    let bob_before = state.accounts[&bob.address()].state.balance;
    let out = crate::execute(&chain, &bundle_req, &state, &ctx).unwrap();
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "SLH-DSA-256s signed ExecuteBundle must succeed: {resp:?}"
    );
    assert_eq!(
        state.accounts[&bob.address()].state.balance,
        bob_before.checked_add(transfer_amt).unwrap()
    );
}

// ============================================================================================== //
// 3. `[S2-CRIT-3]` CredScript Stage-2 Covenants (`CovenantEvalCtx` + `CredScriptTxContext`)      //
// ============================================================================================== //

#[test]
fn credscript_covenants_evaluate_all_stage2_opcodes_and_reject_violations() {
    let now_unix = 1_900_000_000u64;
    let (chain, ctx) = dev_chain_and_ctx(now_unix);
    let mut state = LedgerState::new();
    state.seal_clock = Some(SealClock::at(EpochId(50), now_unix));
    state.latest_epoch = EpochId(50);

    let s_alice = [0x51; 32];
    let s_bob = [0x52; 32];
    let s_charlie = [0x53; 32];
    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let charlie = account_keypair(&s_charlie);
    let rich = Amount::from_credits(1_000).unwrap();
    register_account(&mut state, &alice, rich);
    register_account(&mut state, &bob, rich);
    register_account(&mut state, &charlie, rich);

    let fee = crate::test_fee(&ctx);
    let vault_amt = Amount::from_credits(10).unwrap();
    let spend_fee = ctx.min_fee;
    let full_payout = vault_amt.checked_sub(spend_fee).unwrap();

    let lock_vault = |state: &mut LedgerState, script: &CredScript, salt: [u8; 16]| -> Hash32 {
        let sh = script.script_hash();
        let (dep, dep_pk, vid, sig) =
            sign_script_vault_lock(&chain, &s_alice, &sh, vault_amt, fee, salt);
        let req = NodeRpcRequest::LockScriptVault {
            vault_id: vid,
            depositor: dep,
            depositor_pubkey: dep_pk,
            script_hash: sh,
            amount: vault_amt,
            fee,
            salt,
            signature_bytes: sig,
        };
        let out = crate::execute(&chain, &req, state, &ctx).unwrap();
        let resp = apply_outcome(state, out);
        assert!(is_accepted(&resp), "LockScriptVault failed: {resp:?}");
        vid
    };

    let try_spend = |state: &LedgerState,
                     vid: Hash32,
                     script: &CredScript,
                     witness: &[CredWitnessItem],
                     payouts: Vec<(Address, Amount)>|
     -> Outcome {
        let req = NodeRpcRequest::SpendScriptVault {
            vault_id: vid,
            script_bytes: script.try_to_bytes().unwrap(),
            witness_bytes: try_encode_witness_stack(witness).unwrap(),
            payouts,
        };
        crate::execute(&chain, &req, state, &ctx).unwrap()
    };

    // (a) `CheckRecipient` + `MaxOutCount(1)`: valid payout passes, wrong recipient and 2-output siphon fail.
    let s_recip = CredScript {
        ops: vec![
            CredOp::CheckRecipient(bob.address()),
            CredOp::MaxOutCount(1),
            CredOp::And,
        ],
    };
    let vid_recip = lock_vault(&mut state, &s_recip, [1; 16]);
    assert!(matches!(
        try_spend(
            &state,
            vid_recip,
            &s_recip,
            &[],
            vec![(charlie.address(), full_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    let half = Amount::from_bits(full_payout.bits() / 2);
    let rem = full_payout.checked_sub(half).unwrap();
    assert!(matches!(
        try_spend(
            &state,
            vid_recip,
            &s_recip,
            &[],
            vec![(bob.address(), half), (charlie.address(), rem)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    let out = try_spend(
        &state,
        vid_recip,
        &s_recip,
        &[],
        vec![(bob.address(), full_payout)],
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "CheckRecipient valid spend must pass: {resp:?}"
    );

    // (b) `CheckMinAmount`: rejects payout < min_bits, accepts payout >= min_bits.
    let min_bits = full_payout.bits() - 100;
    let s_min = CredScript {
        ops: vec![CredOp::CheckMinAmount(min_bits)],
    };
    let vid_min = lock_vault(&mut state, &s_min, [2; 16]);
    let low_payout = Amount::from_bits(min_bits - 1);
    assert!(matches!(
        try_spend(
            &state,
            vid_min,
            &s_min,
            &[],
            vec![(bob.address(), low_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    let out = try_spend(
        &state,
        vid_min,
        &s_min,
        &[],
        vec![(bob.address(), full_payout)],
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "CheckMinAmount valid spend must pass: {resp:?}"
    );

    // (c) `CheckLockEpochs`: rejects at epoch 50 when unlock_epoch = 60, passes once epoch == 60.
    let s_lock = CredScript {
        ops: vec![
            CredOp::CheckLockEpochs(60),
            CredOp::TxEpoch(60),
            CredOp::And,
        ],
    };
    let vid_lock = lock_vault(&mut state, &s_lock, [3; 16]);
    assert!(matches!(
        try_spend(
            &state,
            vid_lock,
            &s_lock,
            &[],
            vec![(bob.address(), full_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    state.seal_clock = Some(SealClock::at(EpochId(60), now_unix + 600));
    state.latest_epoch = EpochId(60);
    let out = try_spend(
        &state,
        vid_lock,
        &s_lock,
        &[],
        vec![(bob.address(), full_payout)],
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "CheckLockEpochs at epoch 60 must pass: {resp:?}"
    );

    // (d) `CheckOraclePrice`: fails closed without 7-reporter quorum, passes inside range once
    //     7 funded reporters submit `"XCR/USD"`, and rejects out-of-range covenants!
    let s_oracle_ok = CredScript {
        ops: vec![
            CredOp::CheckOraclePrice {
                min_price_bits: 2_000_000,
                max_price_bits: 3_000_000,
            },
            CredOp::CheckRecipient(bob.address()),
            CredOp::And,
        ],
    };
    let vid_oracle_ok = lock_vault(&mut state, &s_oracle_ok, [4; 16]);
    assert!(matches!(
        try_spend(
            &state,
            vid_oracle_ok,
            &s_oracle_ok,
            &[],
            vec![(bob.address(), full_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    let oracle_bond = Amount::from_bits(ORACLE_REPORTER_BOND_BITS.saturating_mul(2));
    for i in 0u8..7 {
        let seed = [0xC0 + i; 32];
        let rep_kp = account_keypair(&seed);
        register_account(&mut state, &rep_kp, oracle_bond);
        let price = 2_499_997 + u64::from(i);
        let (rep_addr, rep_pk, tx_id, sig) =
            sign_price_report(&chain, &seed, "XCR/USD", price, now_unix).unwrap();
        let req = NodeRpcRequest::SubmitPriceReport {
            tx_id,
            reporter: rep_addr,
            reporter_pubkey: rep_pk,
            feed_id: "XCR/USD".to_owned(),
            price_micros: price,
            timestamp_unix: now_unix,
            signature_bytes: sig,
        };
        let out = crate::execute(&chain, &req, &state, &ctx).unwrap();
        let r = apply_outcome(&mut state, out);
        assert!(is_accepted(&r), "oracle report {i} failed: {r:?}");
    }
    assert_eq!(
        crate::script_vaults::covenant_oracle_price_bits(&state, &ctx),
        Some(2_500_000)
    );

    let s_oracle_bad = CredScript {
        ops: vec![CredOp::CheckOraclePrice {
            min_price_bits: 3_000_001,
            max_price_bits: 4_000_000,
        }],
    };
    let vid_oracle_bad = lock_vault(&mut state, &s_oracle_bad, [5; 16]);
    assert!(matches!(
        try_spend(
            &state,
            vid_oracle_bad,
            &s_oracle_bad,
            &[],
            vec![(bob.address(), full_payout)]
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    let out = try_spend(
        &state,
        vid_oracle_ok,
        &s_oracle_ok,
        &[],
        vec![(bob.address(), full_payout)],
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "CheckOraclePrice in-range spend must pass: {resp:?}"
    );
}

// ============================================================================================== //
// 4. `[H-02]` & `[E-05]` PQ-MASP Turnstile, Shard ID, u64 Era Positions & Compacted Eras         //
// ============================================================================================== //

#[test]
fn pq_pool_rejects_nonzero_asset_id_and_shard_mismatch_and_uses_u64_era_meta() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let bob = account_keypair(&[0x61; 32]);
    register_account(&mut state, &bob, Amount::from_credits(10).unwrap());
    state.pq_pool_balance = Amount::from_credits(10).unwrap();

    let nf_raw = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
    let weight_fee =
        crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, ctx.min_fee.bits()) as u64;
    let base_tx = PoolTx {
        era: 0,
        root: [Fp::ZERO; 4],
        nullifiers: vec![nf_raw],
        outputs: Vec::new(),
        deposit: None,
        withdrawal: Some(Withdrawal {
            to: bob.address(),
            amount: 50_000,
        }),
        legacy_sweep: None,
        fee: weight_fee,
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        proof: dummy_stark_proof(),
        proof_384: None,
        asset_id: Hash32::ZERO,
        pool_shard_id: 0,
    };
    let anchor = anchor_key(0, &base_tx.root);
    let wrap_spend = |tx: &PoolTx| PoolSpend {
        id: tx.tx_id(&chain),
        nullifiers: vec![pq_nullifier_key(&digest_bytes(&nf_raw))],
        bytes: Vec::new(),
        tx: tx.clone(),
    };

    // 1. Non-zero `asset_id` MUST be rejected before touching native XCR turnstile.
    let mut non_native = base_tx.clone();
    non_native.asset_id = Hash32([0xAA; 32]);
    let res = crate::pq_pool::transact_decoded(
        &chain,
        &non_native,
        &state,
        &ctx,
        crate::pq_pool::RootCheck::AnyKnown,
        true,
    )
    .unwrap();
    assert!(
        matches!(res.outcome, Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("asset_id")),
        "non-zero asset_id must be rejected: {:?}",
        res.outcome
    );
    assert!(
        crate::pool_spends::check_spend(
            &chain,
            &wrap_spend(&non_native),
            &state,
            ctx.min_fee.bits(),
            &[anchor],
            false,
        )
        .is_err(),
        "pool_spends::check_spend must also reject non-zero asset_id"
    );

    // 2. Mismatched `pool_shard_id` MUST be rejected cleanly.
    let mut wrong_shard = base_tx.clone();
    wrong_shard.pool_shard_id = 3;
    let res_shard = crate::pq_pool::transact_decoded_on_shard(
        &chain,
        0,
        &wrong_shard,
        &state,
        &ctx,
        crate::pq_pool::RootCheck::AnyKnown,
        true,
    )
    .unwrap();
    assert!(
        matches!(res_shard.outcome, Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("pool_shard_id")),
        "mismatched pool_shard_id must be rejected: {:?}",
        res_shard.outcome
    );
    assert!(
        crate::pool_spends::check_spend_on_shard(
            &chain,
            0,
            &wrap_spend(&wrong_shard),
            &state,
            ctx.min_fee.bits(),
            &[anchor],
            false,
        )
        .is_err()
    );

    // 3. Authoritative `u64` `pq_pool_total_notes` & `u32` `pq_pool_active_era` decoupled from hot cache.
    let era1_base = 1u64 << 32;
    state.pq_pool_total_notes = era1_base + 5;
    state.pq_pool_active_era = 1;
    state.pq_pool_notes_window_start = era1_base;
    state.pq_pool_notes.push(vec![0x55; 64]);
    state.pq_pool_notes.push(vec![0x66; 64]);
    let overlay = crate::pq_pool::PqPoolOverlay::new(&state);
    assert_eq!(overlay.pq_pool_total_notes(), era1_base + 5);
    assert_eq!(overlay.pq_pool_active_era(), 1);
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes, notes, ..
    })) = crate::pq_pool::notes(era1_base, &state)
    else {
        panic!("expected PqPoolNotes");
    };
    assert_eq!(total_notes, era1_base + 5);
    assert_eq!(notes.len(), 2);

    // 4. Compacted era rejects direct spends via both `pq_pool` and `pool_spends`.
    crate::pq_pool::record_tx_era_nullifiers(&mut state, &base_tx, true);
    state.mark_era_retired(0, 1);
    let (evicted, gap_root) = state
        .compact_retired_era_nullifiers_auto(0, 10, 1, Hash32([0x77; 32]))
        .expect("era 0 compaction must succeed");
    assert_eq!(evicted, 1);
    assert_ne!(gap_root, [0u8; 32]);
    assert!(state.is_era_compacted(0));
    let res_compacted = crate::pq_pool::transact_decoded(
        &chain,
        &base_tx,
        &state,
        &ctx,
        crate::pq_pool::RootCheck::AnyKnown,
        true,
    )
    .unwrap();
    assert!(
        matches!(res_compacted.outcome, Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("compacted")),
        "compacted era direct spend must be rejected: {:?}",
        res_compacted.outcome
    );
    assert!(
        crate::pool_spends::check_spend(
            &chain,
            &wrap_spend(&base_tx),
            &state,
            ctx.min_fee.bits(),
            &[anchor],
            false,
        )
        .is_err(),
        "pool_spends must reject compacted era direct spend"
    );
}

// ============================================================================================== //
// 5. `[E-05]` SubmitEraMigrationRevival with Real Consensus STARK Proof                          //
// ============================================================================================== //

#[test]
fn pq_pool_era_migration_revival_verifies_real_stark_and_rejects_replay() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let alice = SpendingKey::from_seed(&[0x11; 32]);
    let bob = SpendingKey::from_seed(&[0x22; 32]);

    let retired_era: u32 = 1;
    let active_era: u32 = 5;
    let mut retired_tree = NoteTree::new();
    let (spent_note, _) = create_note(&alice.address(), 777, b"spent", &[0x01; 32]).unwrap();
    // Use a diversified V2 receiving address to prove diversified notes revive cleanly (`P-C03`).
    let diversifier = [0x5Au8; DIVERSIFIER_BYTES];
    let (unspent_note, _) = create_note(
        &alice.diversified_address(diversifier),
        123_456,
        b"cold-storage-div",
        &[0x02; 32],
    )
    .unwrap();
    let (legacy_note, _) =
        create_note(&alice.address(), 55_555, b"heir-cold-storage", &[0x04; 32]).unwrap();
    let spent_local = retired_tree.append(spent_note.commitment()).unwrap() as u32;
    let unspent_local = retired_tree.append(unspent_note.commitment()).unwrap() as u32;
    let legacy_local = retired_tree.append(legacy_note.commitment()).unwrap() as u32;
    let spent_global = global_position(retired_era, spent_local);
    let unspent_global = global_position(retired_era, unspent_local);
    let legacy_global = global_position(retired_era, legacy_local);
    assert!(unspent_global > u64::from(u32::MAX));

    let spent_nf = nullifier_global(&spent_note.commitment(), &alice.nk, spent_global).unwrap();
    let unspent_nf =
        nullifier_global(&unspent_note.commitment(), &alice.nk, unspent_global).unwrap();
    let legacy_nf = nullifier_global(&legacy_note.commitment(), &alice.nk, legacy_global).unwrap();
    let retired_nf_set = RetiredEraNullifierSet::with_depth(16, [&spent_nf]);
    let gap_witness = retired_nf_set.prove_non_membership(&unspent_nf).unwrap();
    let legacy_gap = retired_nf_set.prove_non_membership(&legacy_nf).unwrap();

    let (revived_note, _) = create_note(&bob.address(), 123_456, b"revived", &[0x03; 32]).unwrap();
    let revival_nf = compute_revival_nullifier(&unspent_nf, u64::from(retired_era));
    let revival_nf_hash = Hash32(digest_bytes(&revival_nf));
    let archive_root = Hash32(digest_bytes(&retired_nf_set.root()));
    let mut new_encrypted_note = digest_bytes(&revived_note.commitment()).to_vec();
    new_encrypted_note.extend_from_slice(b"encrypted-cold-revival-ciphertext");

    let tx_id = Hash32([0xE5; 32]);
    let binding = crate::pq_pool::era_migration_revival_binding(
        &chain,
        &tx_id,
        retired_era,
        unspent_global,
        &revival_nf_hash,
        &archive_root,
        &new_encrypted_note,
        Amount::ZERO,
    );
    let stmt = EraMigrationRevivalStatement {
        retired_era: u64::from(retired_era),
        active_era: u64::from(active_era),
        retired_era_note_root: retired_tree.root(),
        retired_nullifier_root: retired_nf_set.root(),
        asset_id: Hash32::ZERO,
        revival_nullifier: revival_nf,
        new_commitment: revived_note.commitment(),
        binding,
    };
    let witness = EraMigrationRevivalWitness {
        old_note: unspent_note,
        retired_global_position: unspent_global,
        note_merkle_path: retired_tree.path(u64::from(unspent_local)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
        gap_witness,
        new_note: revived_note,
    };
    // Suite-0x01 downgrade proof MUST be rejected (`P-C03` enforces PQ-128 Suite 0x02!).
    let suite01_proof = prove_era_migration_revival(&stmt, &witness, [0x76; 32]).unwrap();
    let suite01_bytes = suite01_proof.to_bytes();
    let proof = prove_era_migration_revival_pq128(&stmt, &witness, [0x77; 32]).unwrap();
    let proof_bytes = proof.to_bytes();

    let mut state = LedgerState::new();
    state.pq_pool_active_era = active_era;
    state.pq_pool_total_notes = u64::from(active_era) << 32;
    state.pq_pool_balance = Amount::from_bits(500_000);
    state
        .retired_era_note_roots
        .insert(retired_era, digest_bytes(&retired_tree.root()));
    state
        .retired_era_nullifier_roots
        .insert(retired_era, archive_root.0);
    let state_for_direct = state.clone();

    let mk_req =
        |id: Hash32, arch: Hash32, pb: Vec<u8>| NodeRpcRequest::SubmitEraMigrationRevival {
            tx_id: id,
            source_era: retired_era,
            note_position: unspent_global,
            nullifier: revival_nf_hash,
            archive_root: arch,
            revival_proof_bytes: pb,
            new_encrypted_note: new_encrypted_note.clone(),
            fee: Amount::ZERO,
        };
    let req = mk_req(tx_id, archive_root, proof_bytes.clone());

    // Negative: Suite-0x01 proof rejected (PQ-128 Suite 0x02 required!)
    let suite01_req = mk_req(tx_id, archive_root, suite01_bytes);
    assert!(matches!(
        crate::execute(&chain, &suite01_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Negative: wrong archive_root rejected
    let bad_root_req = mk_req(tx_id, Hash32([0xFF; 32]), proof_bytes.clone());
    assert!(matches!(
        crate::execute(&chain, &bad_root_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Negative: tampered proof rejected
    let mut bad_proof = proof_bytes.clone();
    bad_proof[10] ^= 0x01;
    let bad_proof_req = mk_req(tx_id, archive_root, bad_proof);
    assert!(matches!(
        crate::execute(&chain, &bad_proof_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Positive: `crate::execute` verifies real PQ-128 STARK, appends note, updates backup frontier 384, preserves 1:1 pool balance!
    let notes_before = state.pq_pool_total_notes;
    let bal_before = state.pq_pool_balance;
    let out = crate::execute(&chain, &req, &state, &ctx).unwrap();
    let resp = apply_outcome(&mut state, out);
    assert!(is_accepted(&resp), "EraMigrationRevival failed: {resp:?}");
    assert_eq!(state.pq_pool_total_notes, notes_before + 1);
    assert_eq!(state.pq_pool_balance, bal_before);
    assert_ne!(state.pq_pool_backup_root_384, [0u8; 48]);
    assert_eq!(state.pq_pool_backup_tree_384_leaves_count, 1);
    assert!(state.revival_nullifiers.contains(&revival_nf_hash.0));
    assert!(
        state
            .spent_nullifiers
            .contains(&pq_nullifier_key(&revival_nf_hash.0))
    );

    // Replay under a fresh tx_id with same revival nullifier MUST be rejected!
    let replay_req = mk_req(Hash32([0xE6; 32]), archive_root, proof_bytes);
    assert!(matches!(
        crate::execute(&chain, &replay_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Direct `apply_era_migration_revival_request` path through `LedgerState::apply_era_migration_revival`
    // (`HI-06`: MUST produce bit-identical `state_merkle_root()` and `state_commitment_true_384()`,
    // and `CR-01`: MUST record strictly `DomainNullifier::era_migration_revival`, never raw `tx_id`!)
    let expected_tx_nf = crate::DomainNullifier::era_migration_revival(&chain, &tx_id).as_hash();
    assert!(state.spent_nullifiers.contains(&expected_tx_nf));
    assert!(
        !state.spent_nullifiers.contains(&tx_id),
        "CR-01: SubmitEraMigrationRevival must not write raw tx_id into spent_nullifiers"
    );

    let mut direct_state = state_for_direct;
    let idx =
        crate::pq_pool::apply_era_migration_revival_request(&chain, &req, &mut direct_state, &ctx)
            .expect("direct apply_era_migration_revival_request must succeed");
    assert_eq!(idx, notes_before);
    assert_eq!(direct_state.pq_pool_total_notes, notes_before + 1);
    assert_ne!(direct_state.pq_pool_backup_root_384, [0u8; 48]);
    assert!(direct_state.revival_nullifiers.contains(&revival_nf_hash.0));
    assert_eq!(direct_state.pq_pool_live_root, state.pq_pool_live_root);
    assert_eq!(
        direct_state.pq_pool_recent_roots,
        state.pq_pool_recent_roots
    );
    assert_eq!(
        direct_state.pq_pool_clean_frontier,
        state.pq_pool_clean_frontier
    );
    assert_eq!(direct_state.spent_nullifiers, state.spent_nullifiers);
    assert_eq!(
        direct_state.state_merkle_root(),
        state.state_merkle_root(),
        "HI-06: direct apply_era_migration_revival_request must match WAL state_merkle_root bit-for-bit"
    );
    assert_eq!(
        direct_state.state_commitment_true_384(),
        state.state_commitment_true_384(),
        "HI-06: direct apply_era_migration_revival_request must match WAL state_commitment_true_384 bit-for-bit"
    );

    // `P-C03` LegacySweep heir revival path: requires finalized LegacySplitPolicy bound to `alice.legacy_pool_commitment()`.
    let deceased = Address::from_bytes([0xDC; 32]);
    let heir = Address::from_bytes([0xAE; 32]);
    let (legacy_revived_note, _) =
        create_note(&alice.address(), 55_555, b"heir-revived", &[0x05; 32]).unwrap();
    let legacy_rev_nf = compute_revival_nullifier(&legacy_nf, u64::from(retired_era));
    let legacy_rev_nf_hash = Hash32(digest_bytes(&legacy_rev_nf));
    let mut legacy_enc_note = digest_bytes(&legacy_revived_note.commitment()).to_vec();
    legacy_enc_note.extend_from_slice(b"heir-revival-note");
    let legacy_tx_id = Hash32([0xE9; 32]);
    let legacy_binding = crate::pq_pool::era_migration_revival_binding(
        &chain,
        &legacy_tx_id,
        retired_era,
        legacy_global,
        &legacy_rev_nf_hash,
        &archive_root,
        &legacy_enc_note,
        Amount::ZERO,
    );
    let legacy_stmt = EraMigrationRevivalStatement {
        retired_era: u64::from(retired_era),
        active_era: u64::from(active_era),
        retired_era_note_root: retired_tree.root(),
        retired_nullifier_root: retired_nf_set.root(),
        asset_id: Hash32::ZERO,
        revival_nullifier: legacy_rev_nf,
        new_commitment: legacy_revived_note.commitment(),
        binding: legacy_binding,
    };
    let lsk = alice.legacy_sweep_key();
    let legacy_witness = EraMigrationLegacyRevivalWitness {
        old_note: legacy_note,
        retired_global_position: legacy_global,
        note_merkle_path: retired_tree.path(u64::from(legacy_local)).unwrap(),
        ak: lsk.ak,
        nk: lsk.fvk.nk,
        lsk: lsk.lsk,
        gap_witness: legacy_gap,
        new_note: legacy_revived_note,
    };
    let legacy_proof = prove_era_migration_revival_legacy_sweep_pq128(
        &legacy_stmt,
        alice.owner(),
        alice.legacy_lk(),
        &legacy_witness,
        [0x78; 32],
    )
    .unwrap();
    let legacy_payload = crate::pq_pool::encode_legacy_sweep_era_revival_payload(
        deceased,
        &alice.owner(),
        &alice.legacy_lk(),
        &legacy_proof,
    );
    let legacy_req = NodeRpcRequest::SubmitEraMigrationRevival {
        tx_id: legacy_tx_id,
        source_era: retired_era,
        note_position: legacy_global,
        nullifier: legacy_rev_nf_hash,
        archive_root,
        revival_proof_bytes: legacy_payload,
        new_encrypted_note: legacy_enc_note,
        fee: Amount::ZERO,
    };
    // Rejected before policy is finalized!
    assert!(matches!(
        crate::execute(&chain, &legacy_req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    let pol = xcr_primitives::LegacySplitPolicy {
        version: 1,
        owner: deceased,
        inactivity_epochs: 10,
        grace_epochs: 5,
        allocations: vec![xcr_primitives::LegacyAllocation {
            destination: heir,
            share_bps: 10_000,
            kem_alg: 1,
            ephemeral_pub: [0u8; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
        }],
        deeds_recipient_index: 0,
        pool_owner_commitment: alice.legacy_pool_commitment(),
    };
    state.apply_in_memory(
        WalRecord::UpsertLegacyState {
            owner: deceased,
            state: StoredLegacyState {
                policy: Some(pol),
                last_active_epoch: 0,
                claim_started_epoch: Some(15),
                finalized_epoch: Some(20),
            },
        },
        true,
    );
    let out_leg = crate::execute(&chain, &legacy_req, &state, &ctx).unwrap();
    let resp_leg = apply_outcome(&mut state, out_leg);
    assert!(
        is_accepted(&resp_leg),
        "LegacySweep EraMigrationRevival failed: {resp_leg:?}"
    );
    assert!(state.revival_nullifiers.contains(&legacy_rev_nf_hash.0));
}

// ============================================================================================== //
// 6. `[E-06]` SubmitEmergencyPoolExit with Real Suite-`0x03` STARK Proof & Turnstile Cap         //
// ============================================================================================== //

#[test]
fn pq_pool_emergency_exit_verifies_real_suite03_stark_and_turnstile_cap() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let depositor_kp = account_keypair(&[0xD1; 32]);
    let recip_kp = account_keypair(&[0xE6; 32]);
    let recipient = recip_kp.address();
    register_account(
        &mut state,
        &depositor_kp,
        Amount::from_credits(100).unwrap(),
    );
    register_account(&mut state, &recip_kp, Amount::from_credits(1).unwrap());

    let wallet_seed = [0x3C; 32];
    let (ask_m31, nk_m31) = derive_emergency_m31_keys(&wallet_seed);
    let owner_m31 = m31_owner_commitment(&ask_m31, &nk_m31);
    let witness = EmergencyExitWitness { ask_m31, nk_m31 };

    // --- Live incremental `BackupNoteFrontier384` via a real shielded deposit (`P-C03`) ---
    let fee_bits =
        crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, ctx.min_fee.bits()) as u64;
    let exit_value = 250_000u64;
    let deposit_gross = exit_value + fee_bits;
    let salt = [0x91; 32];
    let backup_cm = backup_note_commitment(&owner_m31, exit_value, &salt, &Hash32::ZERO);
    let sk = SpendingKey::from_seed(&wallet_seed);
    let (dep_note, mut dep_enc) =
        create_note(&sk.address(), exit_value, b"live-backup-384", &[0x21; 32]).unwrap();
    dep_enc.out_ciphertext = crate::pq_pool::encode_backup_cm_trailer(&backup_cm);
    let mut dep_kp = depositor_kp;
    let deposit = Deposit {
        from: dep_kp.address(),
        amount: deposit_gross,
        public_key: dep_kp.public_key(),
        signature: Vec::new(),
    };
    let mut dep_tx = build_pool_tx(
        &chain,
        NoteTree::new().root(),
        &[],
        &[(dep_note, dep_enc)],
        fee_bits,
        Some(deposit),
        None,
        [0x21; 32],
    )
    .unwrap();
    let dep_sig = dep_kp
        .sign_publishing_key_bundle(dep_tx.tx_id(&chain).as_bytes())
        .unwrap();
    dep_tx.deposit.as_mut().unwrap().signature = dep_sig.to_bytes();
    let dep_done = crate::pq_pool::transact(&chain, &dep_tx.to_bytes(), &state, &ctx).unwrap();
    let dep_resp = apply_outcome(&mut state, dep_done.outcome);
    assert!(is_accepted(&dep_resp), "live deposit failed: {dep_resp:?}");

    // `RA3-CRIT-01` + `S3-04`: Verify `pq_pool_backup_root_384` IGNORES the untrusted `XCRBK384`
    // trailer and commits strictly to the deterministic verified `(cm, global_position, asset_id)`
    // leaf in per-era depth-32 `BackupNoteFrontier384`!
    let mut attacker_btree = BackupNoteTree384::with_depth(xcr_state::BACKUP_NOTE_ERA_DEPTH);
    let pos = attacker_btree.append(backup_cm).unwrap();
    assert_eq!(pos, 0);
    let path = attacker_btree.path(pos).unwrap();
    let mut deterministic_btree = BackupNoteTree384::with_depth(xcr_state::BACKUP_NOTE_ERA_DEPTH);
    let det_cm = crate::pq_pool::deterministic_backup_cm(&dep_tx.outputs[0].cm, pos, &Hash32::ZERO);
    deterministic_btree.append(det_cm).unwrap();
    assert_eq!(state.pq_pool_backup_root_384, deterministic_btree.root());
    assert_ne!(
        state.pq_pool_backup_root_384,
        attacker_btree.root(),
        "untrusted XCRBK384 ciphertext trailer MUST NEVER enter pq_pool_backup_frontier_384"
    );
    assert_ne!(state.pq_pool_backup_root_384, [0u8; 48]);
    assert_eq!(state.pq_pool_backup_tree_384_leaves_count, 1);

    let nf_m31 = m31_exit_nullifier(&nk_m31, pos, exit_value, &Hash32::ZERO);
    let nf_hash = Hash32(m31_digest_to_bytes(&nf_m31));
    let backup_root = attacker_btree.root();
    let sunset_epoch = 105_120_000u64;

    let tx_id = Hash32([0xB1; 32]);
    let binding = crate::pq_pool::emergency_exit_binding(
        &chain,
        &tx_id,
        0,
        pos,
        &nf_hash,
        &recipient,
        Amount::from_bits(u128::from(exit_value)),
        Amount::ZERO,
    );
    let stmt = EmergencyExitStatement {
        sunset: TurnstileSunsetCondition {
            trigger: SunsetTrigger::CryptographicSunset,
            sunset_epoch,
            frozen_pool_balance: state.pq_pool_balance.bits(),
            frozen_total_notes: state.pq_pool_total_notes,
            frozen_rpo_era: 0,
            frozen_rpo_root: [Fp::ZERO; 4],
            frozen_backup_root: backup_root,
        },
        global_position: pos,
        value: exit_value,
        asset_id: Hash32::ZERO,
        recipient,
        owner_m31,
        exit_nullifier_m31: nf_m31,
        opening: EmergencyExitOpening::Suite03BackupRoot {
            backup_salt: salt,
            backup_merkle_path: path,
        },
        binding,
    };
    let proof = prove_emergency_exit(&stmt, &witness, [0x41; 32]).unwrap();
    let exit_proof_bytes = crate::pq_pool::encode_emergency_exit_payload(&stmt, &proof).unwrap();
    let req = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id,
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 0,
        note_position: pos,
        nullifier: nf_hash,
        recipient,
        amount: Amount::from_bits(u128::from(exit_value)),
        fee: Amount::ZERO,
        exit_proof_bytes: exit_proof_bytes.clone(),
    };

    // Adversarial `P-C03`: Emergency exit BEFORE consensus-gated `pq_pool_sunset` is active MUST be rejected!
    assert!(matches!(
        crate::execute(&chain, &req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("pq_pool_sunset")
    ));

    // Activate consensus-gated sunset at era 0!
    state.apply_in_memory(
        WalRecord::SetPqPoolSunset {
            sunset: PoolSunsetState {
                frozen_rpo_era: 0,
                activated_epoch: EpochId(sunset_epoch),
                frozen_pool_balance_bits: state.pq_pool_balance.bits(),
                reason_code: SunsetTrigger::CryptographicSunset as u8,
            },
        },
        true,
    );

    // Adversarial `P-C03`: Once sunset triggers, any fresh RPO `PqPoolTransact` MUST freeze!
    let mut fresh_dep = dep_tx.clone();
    fresh_dep.fee = fresh_dep.fee.saturating_add(1);
    let frozen_dep = crate::pq_pool::transact(&chain, &fresh_dep.to_bytes(), &state, &ctx).unwrap();
    assert!(matches!(
        frozen_dep.outcome,
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("sunset")
    ));

    // Adversarial `RA3-CRIT-01` & `RA3-CRIT-02`: Mode A (`Suite03BackupRoot`) MUST FAIL CLOSED
    // even if someone supplies a matching backup root or crafted `XCRBK384` trailer!
    assert!(matches!(
        crate::execute(&chain, &req, &state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("TransparentRpoSunsetOpening")
    ));
    let mut forced_mode_a_state = state.clone();
    forced_mode_a_state.pq_pool_backup_root_384 = backup_root;
    assert!(matches!(
        crate::execute(&chain, &req, &forced_mode_a_state, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("TransparentRpoSunsetOpening")
    ));
    assert!(
        crate::pq_pool::apply_emergency_pool_exit_request(
            &chain,
            &req,
            None,
            &mut forced_mode_a_state,
        )
        .is_err(),
        "direct apply_emergency_pool_exit_request must also fail closed on unlinked Mode A"
    );
    assert_eq!(state.pq_pool_balance.bits(), u128::from(exit_value));

    // --- Mode B: Hardened Transparent RPO Sunset Opening (diversified V2, ask_auth_proof, compacted gap proof, anti-2x-mint) ---
    let mut state_b = LedgerState::new();
    register_account(&mut state_b, &recip_kp, Amount::from_credits(1).unwrap());
    let diversifier = [0x7du8; DIVERSIFIER_BYTES];
    let (rpo_note, _) = create_note(
        &sk.diversified_address(diversifier),
        88_888,
        b"legacy-rpo-div",
        &[0x55; 32],
    )
    .unwrap();
    let (other_spent, _) =
        create_note(&sk.address(), 1_111, b"already-spent", &[0x56; 32]).unwrap();
    let mut rpo_tree = NoteTree::new();
    let local_idx = rpo_tree.append(rpo_note.commitment()).unwrap() as u32;
    let spent_local = rpo_tree.append(other_spent.commitment()).unwrap() as u32;
    let era1_global = global_position(1, local_idx);
    let spent_era1_global = global_position(1, spent_local);
    let rpo_nf = nullifier_global(&rpo_note.commitment(), &sk.nk, era1_global).unwrap();
    let other_spent_nf =
        nullifier_global(&other_spent.commitment(), &sk.nk, spent_era1_global).unwrap();
    let nk_m31_b = derive_rpo_sunset_nk_m31(&rpo_nf, &rpo_note.commitment(), era1_global, 1);
    let owner_m31_b = m31_owner_commitment(&ask_m31, &nk_m31_b);
    let nf_m31_b = m31_exit_nullifier(&nk_m31_b, era1_global, rpo_note.value, &Hash32::ZERO);
    let nf_b_hash = Hash32(m31_digest_to_bytes(&nf_m31_b));
    let witness_b = EmergencyExitWitness {
        ask_m31,
        nk_m31: nk_m31_b,
    };

    state_b.pq_pool_balance = Amount::from_bits(250_000);
    state_b.locked_contracts_total_bits =
        state_b.locked_contracts_total_bits.saturating_add(250_000);
    state_b.circulating_supply = state_b
        .circulating_supply
        .checked_add(Amount::from_bits(250_000))
        .unwrap();
    state_b.pq_pool_total_notes = era1_global + 2;
    state_b.pq_pool_active_era = 2;
    state_b
        .pq_pool_roots
        .insert(anchor_key(1, &rpo_tree.root()));
    // Mark era 1 compacted with `other_spent_nf` spent so Mode B MUST present a RetiredEraNullifierSet gap proof!
    let compacted_nf_set = RetiredEraNullifierSet::with_depth(16, [&other_spent_nf]);
    let valid_gap = compacted_nf_set.prove_non_membership(&rpo_nf).unwrap();
    state_b.retired_era_archives.insert(
        1,
        xcr_state::RetiredEraRecord {
            era: 1,
            frozen_note_root: Hash32(digest_bytes(&rpo_tree.root())),
            retired_at_epoch: 10,
            unspent_archive_root: Hash32(digest_bytes(&compacted_nf_set.root())),
            evicted_nullifier_count: 1,
            retired_backup_root_384: [0u8; 48],
        },
    );
    state_b
        .retired_era_note_roots
        .insert(1, digest_bytes(&rpo_tree.root()));
    state_b
        .retired_era_nullifier_roots
        .insert(1, digest_bytes(&compacted_nf_set.root()));
    state_b.apply_in_memory(
        WalRecord::SetPqPoolSunset {
            sunset: PoolSunsetState {
                frozen_rpo_era: 1,
                activated_epoch: EpochId(105_120_001),
                frozen_pool_balance_bits: 250_000,
                reason_code: SunsetTrigger::EmergencyTurnstileFreeze as u8,
            },
        },
        true,
    );

    let tx_id_b = Hash32([0xB3; 32]);
    let binding_b = crate::pq_pool::emergency_exit_binding(
        &chain,
        &tx_id_b,
        1,
        era1_global,
        &nf_b_hash,
        &recipient,
        Amount::from_bits(u128::from(rpo_note.value)),
        Amount::ZERO,
    );
    let mut stmt_b = EmergencyExitStatement {
        sunset: TurnstileSunsetCondition {
            trigger: SunsetTrigger::EmergencyTurnstileFreeze,
            sunset_epoch: 105_120_001,
            frozen_pool_balance: 250_000,
            frozen_total_notes: era1_global + 2,
            frozen_rpo_era: 1,
            frozen_rpo_root: rpo_tree.root(),
            frozen_backup_root: [0u8; 48],
        },
        global_position: era1_global,
        value: rpo_note.value,
        asset_id: Hash32::ZERO,
        recipient,
        owner_m31: owner_m31_b,
        exit_nullifier_m31: nf_m31_b,
        opening: EmergencyExitOpening::TransparentRpoSunsetOpening {
            ak_rpo: spend_auth_key(&sk.ask),
            nkc_rpo: nullifier_key_commitment(&sk.nk),
            nk_rpo: sk.nk,
            r_rpo: rpo_note.r,
            diversifier,
            note_merkle_path: rpo_tree.path(u64::from(local_idx)).unwrap(),
            spend_nullifier_rpo: rpo_nf,
            ask_auth_proof: Vec::new(),
        },
        binding: binding_b,
    };
    let ask_auth_proof =
        prove_rpo_sunset_ask_auth(&sk.ask, &stmt_b, &M31_BACKUP_PARAMS, [0x46; 32]).unwrap();
    if let EmergencyExitOpening::TransparentRpoSunsetOpening {
        ask_auth_proof: ref mut slot,
        ..
    } = stmt_b.opening
    {
        *slot = ask_auth_proof;
    }
    let proof_b = prove_emergency_exit(&stmt_b, &witness_b, [0x43; 32]).unwrap();

    // Negative (compacted era): omitting gap witness MUST be rejected!
    let no_gap_bytes = crate::pq_pool::encode_emergency_exit_payload(&stmt_b, &proof_b).unwrap();
    let req_b_no_gap = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: tx_id_b,
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 1,
        note_position: era1_global,
        nullifier: nf_b_hash,
        recipient,
        amount: Amount::from_bits(u128::from(rpo_note.value)),
        fee: Amount::ZERO,
        exit_proof_bytes: no_gap_bytes,
    };
    assert!(matches!(
        crate::execute(&chain, &req_b_no_gap, &state_b, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("gap witness")
    ));

    // Negative (exit+revival 2x-mint prevention): if note was already revived via `SubmitEraMigrationRevival`, Mode B MUST fail!
    let revival_nf_b = compute_revival_nullifier(&rpo_nf, 1);
    let mut already_revived = state_b.clone();
    already_revived
        .revival_nullifiers
        .insert(digest_bytes(&revival_nf_b));
    let exit_b_bytes =
        crate::pq_pool::encode_emergency_exit_payload_with_gap(&stmt_b, &proof_b, Some(&valid_gap))
            .unwrap();
    let req_b = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: tx_id_b,
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 1,
        note_position: era1_global,
        nullifier: nf_b_hash,
        recipient,
        amount: Amount::from_bits(u128::from(rpo_note.value)),
        fee: Amount::ZERO,
        exit_proof_bytes: exit_b_bytes.clone(),
    };
    assert!(matches!(
        crate::execute(&chain, &req_b, &already_revived, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("revived")
    ));

    // Negative (mempool observer replay): attacker substituting own recipient & re-proving Suite 0x03 without `sk.ask` fails `ask_auth_proof`!
    let attacker_recip = Address::from_bytes([0x99; 32]);
    let (atk_ask, _) = derive_emergency_m31_keys(&[0xde; 32]);
    let atk_owner_m31 = m31_owner_commitment(&atk_ask, &nk_m31_b);
    let atk_tx_id = Hash32([0xB4; 32]);
    let atk_binding = crate::pq_pool::emergency_exit_binding(
        &chain,
        &atk_tx_id,
        1,
        era1_global,
        &nf_b_hash,
        &attacker_recip,
        Amount::from_bits(u128::from(rpo_note.value)),
        Amount::ZERO,
    );
    let mut atk_stmt = stmt_b.clone();
    atk_stmt.recipient = attacker_recip;
    atk_stmt.owner_m31 = atk_owner_m31;
    atk_stmt.binding = atk_binding;
    let atk_witness = EmergencyExitWitness {
        ask_m31: atk_ask,
        nk_m31: nk_m31_b,
    };
    // Honest prover rejects immediately because `ask_auth_proof` binds Alice's recipient/binding!
    assert!(prove_emergency_exit(&atk_stmt, &atk_witness, [0x44; 32]).is_err());
    // Replaying Alice's proof under an attacker-mutated recipient/owner/binding is also rejected on-chain!
    let atk_bytes = crate::pq_pool::encode_emergency_exit_payload_with_gap(
        &atk_stmt,
        &proof_b,
        Some(&valid_gap),
    )
    .unwrap();
    let atk_req = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: atk_tx_id,
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 1,
        note_position: era1_global,
        nullifier: nf_b_hash,
        recipient: attacker_recip,
        amount: Amount::from_bits(u128::from(rpo_note.value)),
        fee: Amount::ZERO,
        exit_proof_bytes: atk_bytes,
    };
    assert!(matches!(
        crate::execute(&chain, &atk_req, &state_b, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Positive: valid hardened Mode B succeeds on Era 1, records exit/revival via
    // `RecordSpentNullifiers` (keeping `UpsertPqPool.nullifiers` clean per `RA2-CRIT-02`) and
    // raw RPO via `RecordPqPoolEraNullifiers`!
    let out_b = crate::execute(&chain, &req_b, &state_b, &ctx).unwrap();
    if let Outcome::Write(ref ch_b) = out_b {
        assert!(
            ch_b.records.iter().any(|r| matches!(
                r,
                WalRecord::UpsertPqPool { nullifiers, .. } if nullifiers.is_empty()
            )),
            "RA2-CRIT-02: SubmitEmergencyPoolExit must keep UpsertPqPool.nullifiers empty"
        );
    }
    let resp_b = apply_outcome(&mut state_b, out_b);
    assert!(
        is_accepted(&resp_b),
        "EmergencyPoolExit Mode B (Era 1) failed: {resp_b:?}"
    );
    let rpo_nf_bytes = digest_bytes(&rpo_nf);
    let revival_nf_bytes = digest_bytes(&revival_nf_b);
    assert!(
        state_b
            .spent_nullifiers
            .contains(&pq_nullifier_key(&rpo_nf_bytes)),
        "Mode B must spend the underlying keyed RPO nullifier"
    );
    assert!(
        state_b.revival_nullifiers.contains(&rpo_nf_bytes),
        "Mode B must record the raw RPO nullifier in revival_nullifiers"
    );
    assert!(
        state_b.revival_nullifiers.contains(&revival_nf_bytes),
        "Mode B must record the derived revival nullifier to block 2x-mint"
    );
    assert!(
        state_b
            .spent_nullifiers
            .contains(&pq_nullifier_key(&revival_nf_bytes)),
        "Mode B must spend the keyed revival nullifier"
    );

    let expected_exit_tx_nf =
        crate::DomainNullifier::emergency_pool_exit(&chain, &tx_id_b).as_hash();
    assert!(
        state_b.spent_nullifiers.contains(&expected_exit_tx_nf),
        "CR-01: SubmitEmergencyPoolExit must record DomainNullifier::emergency_pool_exit"
    );
    assert!(
        !state_b.spent_nullifiers.contains(&tx_id_b),
        "CR-01: SubmitEmergencyPoolExit must never write raw tx_id into spent_nullifiers"
    );

    // Double-exit with fresh tx_id MUST be rejected!
    let double_req = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: Hash32([0xB5; 32]),
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 1,
        note_position: era1_global,
        nullifier: nf_b_hash,
        recipient,
        amount: Amount::from_bits(u128::from(rpo_note.value)),
        fee: Amount::ZERO,
        exit_proof_bytes: exit_b_bytes,
    };
    assert!(matches!(
        crate::execute(&chain, &double_req, &state_b, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // `RA3-HIGH-01`: Mode B MUST ALSO succeed for Era 0 (compacted, with `NullifierGapWitness`)
    // when sunset activated at `frozen_rpo_era == 1` (`*era <= sunset_state.frozen_rpo_era`)!
    let (era0_note, _) = create_note(&sk.address(), 44_444, b"era0-note", &[0x57; 32]).unwrap();
    let (era0_spent, _) = create_note(&sk.address(), 2_222, b"era0-spent", &[0x58; 32]).unwrap();
    let mut era0_tree = NoteTree::new();
    let era0_local = era0_tree.append(era0_note.commitment()).unwrap() as u32;
    let era0_spent_local = era0_tree.append(era0_spent.commitment()).unwrap() as u32;
    let era0_global = global_position(0, era0_local);
    let era0_spent_global = global_position(0, era0_spent_local);
    let era0_rpo_nf = nullifier_global(&era0_note.commitment(), &sk.nk, era0_global).unwrap();
    let era0_spent_nf =
        nullifier_global(&era0_spent.commitment(), &sk.nk, era0_spent_global).unwrap();
    let era0_nf_set = RetiredEraNullifierSet::with_depth(16, [&era0_spent_nf]);
    let era0_gap = era0_nf_set.prove_non_membership(&era0_rpo_nf).unwrap();
    state_b.retired_era_archives.insert(
        0,
        xcr_state::RetiredEraRecord {
            era: 0,
            frozen_note_root: Hash32(digest_bytes(&era0_tree.root())),
            retired_at_epoch: 5,
            unspent_archive_root: Hash32(digest_bytes(&era0_nf_set.root())),
            evicted_nullifier_count: 1,
            retired_backup_root_384: [0u8; 48],
        },
    );
    state_b
        .retired_era_note_roots
        .insert(0, digest_bytes(&era0_tree.root()));
    state_b
        .retired_era_nullifier_roots
        .insert(0, digest_bytes(&era0_nf_set.root()));
    let nk_m31_e0 = derive_rpo_sunset_nk_m31(&era0_rpo_nf, &era0_note.commitment(), era0_global, 0);
    let owner_m31_e0 = m31_owner_commitment(&ask_m31, &nk_m31_e0);
    let nf_m31_e0 = m31_exit_nullifier(&nk_m31_e0, era0_global, era0_note.value, &Hash32::ZERO);
    let nf_e0_hash = Hash32(m31_digest_to_bytes(&nf_m31_e0));
    let tx_id_e0 = Hash32([0xB6; 32]);
    let binding_e0 = crate::pq_pool::emergency_exit_binding(
        &chain,
        &tx_id_e0,
        0,
        era0_global,
        &nf_e0_hash,
        &recipient,
        Amount::from_bits(u128::from(era0_note.value)),
        Amount::ZERO,
    );
    let mut stmt_e0 = EmergencyExitStatement {
        sunset: TurnstileSunsetCondition {
            trigger: SunsetTrigger::EmergencyTurnstileFreeze,
            sunset_epoch: 105_120_001,
            frozen_pool_balance: 250_000,
            frozen_total_notes: era1_global + 2,
            frozen_rpo_era: 0,
            frozen_rpo_root: era0_tree.root(),
            frozen_backup_root: [0u8; 48],
        },
        global_position: era0_global,
        value: era0_note.value,
        asset_id: Hash32::ZERO,
        recipient,
        owner_m31: owner_m31_e0,
        exit_nullifier_m31: nf_m31_e0,
        opening: EmergencyExitOpening::TransparentRpoSunsetOpening {
            ak_rpo: spend_auth_key(&sk.ask),
            nkc_rpo: nullifier_key_commitment(&sk.nk),
            nk_rpo: sk.nk,
            r_rpo: era0_note.r,
            diversifier: [0u8; DIVERSIFIER_BYTES],
            note_merkle_path: era0_tree.path(u64::from(era0_local)).unwrap(),
            spend_nullifier_rpo: era0_rpo_nf,
            ask_auth_proof: Vec::new(),
        },
        binding: binding_e0,
    };
    let e0_ask_auth =
        prove_rpo_sunset_ask_auth(&sk.ask, &stmt_e0, &M31_BACKUP_PARAMS, [0x47; 32]).unwrap();
    if let EmergencyExitOpening::TransparentRpoSunsetOpening {
        ask_auth_proof: ref mut slot,
        ..
    } = stmt_e0.opening
    {
        *slot = e0_ask_auth;
    }
    let witness_e0 = EmergencyExitWitness {
        ask_m31,
        nk_m31: nk_m31_e0,
    };
    let proof_e0 = prove_emergency_exit(&stmt_e0, &witness_e0, [0x48; 32]).unwrap();
    let exit_e0_bytes = crate::pq_pool::encode_emergency_exit_payload_with_gap(
        &stmt_e0,
        &proof_e0,
        Some(&era0_gap),
    )
    .unwrap();
    let req_e0 = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: tx_id_e0,
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 0,
        note_position: era0_global,
        nullifier: nf_e0_hash,
        recipient,
        amount: Amount::from_bits(u128::from(era0_note.value)),
        fee: Amount::ZERO,
        exit_proof_bytes: exit_e0_bytes.clone(),
    };
    let recip_before_e0 = state_b.accounts[&recipient].state.balance;
    let out_e0 = crate::execute(&chain, &req_e0, &state_b, &ctx).unwrap();
    let resp_e0 = apply_outcome(&mut state_b, out_e0);
    assert!(
        is_accepted(&resp_e0),
        "RA3-HIGH-01: Era 0 Mode B exit must succeed under Era 1 sunset: {resp_e0:?}"
    );
    assert_eq!(
        state_b.accounts[&recipient].state.balance,
        recip_before_e0
            .checked_add(Amount::from_bits(u128::from(era0_note.value)))
            .unwrap()
    );
    // Double-exit on Era 0 MUST be rejected!
    let double_e0 = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: Hash32([0xB7; 32]),
        proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
        era: 0,
        note_position: era0_global,
        nullifier: nf_e0_hash,
        recipient,
        amount: Amount::from_bits(u128::from(era0_note.value)),
        fee: Amount::ZERO,
        exit_proof_bytes: exit_e0_bytes,
    };
    assert!(matches!(
        crate::execute(&chain, &double_e0, &state_b, &ctx).unwrap(),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
}

// ============================================================================================== //
// 7. `[C-05]` MultisigEscapePolicy FORS Nullifier Persistence & Replay Rejection                 //
// ============================================================================================== //

#[test]
fn multisig_escape_policy_persists_fors_nullifiers_and_rejects_replay() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let epoch = EpochId(10);

    let mut m0 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xE1; 32]);
    let mut m1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xE2; 32]);
    let msig_policy = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
    let msig_pk = msig_policy.account_public_key();
    let msig_addr = msig_pk.to_address();
    let bal = Amount::from_credits(50).unwrap();
    state.circulating_supply = bal;
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: msig_addr,
            public_key: msig_pk,
            state: AccountState::new(bal, bal),
        },
        true,
    );

    let mut escape_fors = escape_keypair_shake256(&[0xF1; 32]);
    let mut escape_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF2; 32]);
    let escape_policy = MultisigEscapePolicy::new(
        msig_addr,
        2,
        vec![
            EscapeKeyKind::ForsShake256Root(escape_fors.public_key().root),
            EscapeKeyKind::SlhDsa256sKey(escape_slh.public_key().merkle_root),
        ],
        false,
    )
    .unwrap();
    let fors_idx = escape_policy
        .escape_keys
        .iter()
        .position(|k| matches!(k, EscapeKeyKind::ForsShake256Root(_)))
        .unwrap() as u8;
    let slh_idx = escape_policy
        .escape_keys
        .iter()
        .position(|k| matches!(k, EscapeKeyKind::SlhDsa256sKey(_)))
        .unwrap() as u8;

    // 1. Register multisig escape policy (with mandatory `S1-01` FORS PoP + `S1-11` weight fee).
    let fee = Amount::from_bits(ctx.min_fee.bits() * 64);
    let reg_digest = escape_root_register_digest_for(
        &chain,
        &msig_addr,
        &msig_pk,
        &escape_policy.commitment(),
        fee,
        false,
    );
    let sh0 = msig_policy
        .sign_share(&mut m0, reg_digest.as_bytes())
        .unwrap();
    let sh1 = msig_policy
        .sign_share(&mut m1, reg_digest.as_bytes())
        .unwrap();
    let reg_sig = msig_policy
        .combine(&[sh0, sh1], reg_digest.as_bytes())
        .unwrap()
        .to_bytes();
    let fors_pop_digest = xcr_contracts::key_rotation::escape_root_pop_digest(
        &chain,
        &msig_addr,
        &escape_fors.public_key().root,
    );
    let mut escape_fors_for_pop = escape_keypair_shake256(&[0xF1; 32]);
    let fors_pop_sig = escape_fors_for_pop
        .sign(fors_pop_digest.as_bytes())
        .unwrap()
        .to_versioned_bytes(xcr_crypto::ForsHashSuite::Shake256V2);
    let reg_sig_with_pops = xcr_contracts::key_rotation::encode_multisig_escape_reg_sig_with_pops(
        &reg_sig,
        &[xcr_contracts::key_rotation::MultisigEscapeMemberPop {
            member_index: fors_idx,
            pop_sig_bytes: fors_pop_sig,
        }],
    )
    .unwrap();
    let reg_out = crate::key_rotation::register_multisig_escape_policy(
        &chain,
        &msig_addr,
        &msig_pk,
        &escape_policy,
        fee,
        &reg_sig_with_pops,
        &state,
        &ctx,
        epoch,
    );
    let reg_resp = apply_outcome(&mut state, reg_out);
    assert!(
        is_accepted(&reg_resp),
        "register_multisig_escape_policy failed: {reg_resp:?}"
    );

    // 2. Execute ALL 4 consecutive FORS-SHAKE256 + SLH-DSA-256s escape rotations cleanly with
    //    ZERO birthday-paradox leaf-collision self-DoS (`A3-HIGH-09`), verifying collision-free
    //    `fors_escape_rotation_nullifier` + monotonic `multisig_fors_use_nullifier` persistence,
    //    rejecting bad PoP, rejecting replays, and rejecting rotation #5 (`use_count > 4`).
    let mut cur_pk = msig_pk;
    let mut first_shares = Vec::new();
    let mut first_target_pk = msig_pk;
    let fors_root = escape_fors.public_key().root;

    for rot_gen in 1..=4u32 {
        let mut target_key =
            Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF2 + rot_gen as u8; 32]);
        let digest = KeyRotationCert::signing_digest(
            &chain,
            &msig_addr,
            rot_gen,
            &cur_pk,
            &target_key.public_key(),
            epoch,
        );
        let pop = target_key.sign(digest.as_bytes());
        let mut shares = vec![
            MultisigEscapeShare::Fors {
                index: fors_idx,
                escape_pubkey: escape_fors.public_key(),
                escape_sig: escape_fors.sign(digest.as_bytes()).unwrap(),
            },
            MultisigEscapeShare::SlhDsa {
                index: slh_idx,
                signature: escape_slh.sign(digest.as_bytes()),
            },
        ];
        shares.sort_by_key(MultisigEscapeShare::index);

        if rot_gen == 1 {
            // Negative: wrong PoP signature on replacement key MUST be rejected (`A3-HIGH-09`)!
            let bad_pop = target_key.sign(b"wrong-pop-message");
            let bad_pop_out = crate::key_rotation::rotate_multisig_with_escape(
                &chain,
                &msig_addr,
                &cur_pk,
                &target_key.public_key(),
                rot_gen,
                epoch,
                &escape_policy,
                &shares,
                &bad_pop,
                &state,
                &ctx,
                epoch,
            );
            assert!(
                matches!(bad_pop_out, Outcome::Answer(ref r) if !is_accepted(r)),
                "rotation with invalid replacement PoP must be rejected"
            );
            first_shares = shares.clone();
            first_target_pk = target_key.public_key();
        }

        let rot_out = crate::key_rotation::rotate_multisig_with_escape(
            &chain,
            &msig_addr,
            &cur_pk,
            &target_key.public_key(),
            rot_gen,
            epoch,
            &escape_policy,
            &shares,
            &pop,
            &state,
            &ctx,
            epoch,
        );
        let rot_resp = apply_outcome(&mut state, rot_out);
        assert!(
            is_accepted(&rot_resp),
            "consecutive multisig escape rotation #{rot_gen}/4 failed: {rot_resp:?}"
        );
        let expected_slot_nf = xcr_contracts::key_rotation::multisig_fors_use_nullifier(
            &fors_root,
            (rot_gen - 1) as u8,
        );
        let expected_rot_nf =
            xcr_crypto::fors_escape_rotation_nullifier(&fors_root, &digest, rot_gen);
        assert!(
            state.spent_nullifiers.contains(&expected_slot_nf),
            "monotonic FORS slot nullifier #{rot_gen} must be persisted"
        );
        assert!(
            state.spent_nullifiers.contains(&expected_rot_nf),
            "collision-free fors_escape_rotation_nullifier #{rot_gen} must be persisted"
        );

        if rot_gen == 1 {
            // Replaying exact shares from gen 1 on gen 2 MUST be rejected!
            let mut replay_target = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xFA; 32]);
            let replay_digest = KeyRotationCert::signing_digest(
                &chain,
                &msig_addr,
                2,
                &first_target_pk,
                &replay_target.public_key(),
                epoch,
            );
            let replay_pop = replay_target.sign(replay_digest.as_bytes());
            let replay_out = crate::key_rotation::rotate_multisig_with_escape(
                &chain,
                &msig_addr,
                &first_target_pk,
                &replay_target.public_key(),
                2,
                epoch,
                &escape_policy,
                &first_shares,
                &replay_pop,
                &state,
                &ctx,
                epoch,
            );
            assert!(
                matches!(replay_out, Outcome::Answer(ref r) if !is_accepted(r)),
                "replaying FORS escape share must be rejected: {replay_out:?}"
            );
        }

        cur_pk = target_key.public_key();
    }

    // 3. Rotation #5 (`use_count > 4`) MUST be rejected once the 4-use FORS budget is exhausted!
    let mut fresh_fors_copy = escape_keypair_shake256(&[0xF1; 32]);
    let mut target5 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xFB; 32]);
    let digest5 = KeyRotationCert::signing_digest(
        &chain,
        &msig_addr,
        5,
        &cur_pk,
        &target5.public_key(),
        epoch,
    );
    let pop5 = target5.sign(digest5.as_bytes());
    let mut shares5 = vec![
        MultisigEscapeShare::Fors {
            index: fors_idx,
            escape_pubkey: fresh_fors_copy.public_key(),
            escape_sig: fresh_fors_copy.sign(digest5.as_bytes()).unwrap(),
        },
        MultisigEscapeShare::SlhDsa {
            index: slh_idx,
            signature: escape_slh.sign(digest5.as_bytes()),
        },
    ];
    shares5.sort_by_key(MultisigEscapeShare::index);
    let over_out = crate::key_rotation::rotate_multisig_with_escape(
        &chain,
        &msig_addr,
        &cur_pk,
        &target5.public_key(),
        5,
        epoch,
        &escape_policy,
        &shares5,
        &pop5,
        &state,
        &ctx,
        epoch,
    );
    assert!(
        matches!(over_out, Outcome::Answer(ref r) if !is_accepted(r)),
        "5th FORS escape rotation (use_count > 4) must be rejected: {over_out:?}"
    );
}

// ============================================================================================== //
// 8. `[C-01]` Exact Locked State-Bond Accounting (Zero Floating-Bond Minting)                    //
// ============================================================================================== //

#[test]
fn exact_state_bond_refund_prevents_floating_bond_arbitrage() {
    let now_unix = 1_900_000_000u64;
    let (chain, ctx) = dev_chain_and_ctx(now_unix);
    let mut state = LedgerState::new();
    let s_alice = [0x81; 32];
    let s_bob = [0x82; 32];
    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    let initial_bal = Amount::from_credits(100).unwrap();
    register_account(&mut state, &alice, initial_bal);
    register_account(&mut state, &bob, initial_bal);

    let mut market = MultidimensionalFeeMarket {
        wire_byte_price_bits: 200_000,
        compute_unit_price_bits: 200_000,
        state_bond_bits_per_entry: 1_000_000,
        ..Default::default()
    };

    let (preimage, hashlock) = generate_htlc_secret(&[0x77; 32]);
    let htlc_amt = Amount::from_credits(5).unwrap();
    let expiry = now_unix + 3_600;
    let underpaid_fee = crate::test_fee(&ctx);
    let (u_sender, u_pk, u_escrow_id, u_sig) = sign_htlc_lock(
        &chain,
        &s_alice,
        &bob.address(),
        htlc_amt,
        underpaid_fee,
        &hashlock,
        expiry,
        [0x11; 16],
    );
    let underpaid_req = NodeRpcRequest::LockHtlc {
        escrow_id: u_escrow_id,
        sender: u_sender,
        sender_pubkey: u_pk,
        recipient: bob.address(),
        amount: htlc_amt,
        hashlock,
        expiry_unix: expiry,
        fee: underpaid_fee,
        salt: [0x11; 16],
        signature_bytes: u_sig,
    };
    let lock_quote = crate::fee_market::quote_request_with_fee_market(
        &market,
        &state,
        &underpaid_req,
        VerifyComputeClass::HybridMlDsa65,
        0,
    );
    assert!(lock_quote.fee_bits > underpaid_fee.bits());
    // `A3-HIGH-07`: Underpaid `tx_fee < quote.fee_bits` MUST be rejected!
    let underpaid_out = crate::fee_market::execute_with_fee_market(
        &chain,
        &underpaid_req,
        &alice.address(),
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    assert!(matches!(
        underpaid_out,
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("fee market quote")
    ));

    // Sign `LockHtlc` paying full `quote.fee_bits`!
    let fee = Amount::from_bits(lock_quote.fee_bits);
    let (sender, sender_pk, escrow_id, sig) = sign_htlc_lock(
        &chain,
        &s_alice,
        &bob.address(),
        htlc_amt,
        fee,
        &hashlock,
        expiry,
        [0x12; 16],
    );
    let lock_req = NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey: sender_pk,
        recipient: bob.address(),
        amount: htlc_amt,
        hashlock,
        expiry_unix: expiry,
        fee,
        salt: [0x12; 16],
        signature_bytes: sig,
    };

    let initial_supply_bits = state.accounts_total_bits;
    let alice_before = state.accounts[&alice.address()].state.balance;
    let lock_out = crate::fee_market::execute_with_fee_market(
        &chain,
        &lock_req,
        &alice.address(),
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    let lock_resp = apply_outcome(&mut state, lock_out);
    assert!(
        is_accepted(&lock_resp),
        "LockHtlc with bond failed: {lock_resp:?}"
    );
    assert_eq!(state.locked_state_bond(&escrow_id), 1_000_000);
    assert_eq!(
        state.state_bond_lock_owner(&escrow_id),
        Some(alice.address()),
        "bond owner must be recorded in state_bond_lock_owners"
    );
    assert_eq!(
        state.accounts[&alice.address()].state.balance,
        alice_before
            .checked_sub(htlc_amt)
            .unwrap()
            .checked_sub(fee)
            .unwrap()
            .checked_sub(Amount::from_bits(1_000_000))
            .unwrap()
    );

    // Spike market state-bond price 1,000x BEFORE closing the HTLC!
    market.state_bond_bits_per_entry = 1_000_000_000;
    let claim_req = NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    };
    let alice_after_lock = state.accounts[&alice.address()].state.balance;
    let quote = crate::fee_market::quote_request_with_fee_market(
        &market,
        &state,
        &claim_req,
        VerifyComputeClass::HybridMlDsa65,
        0,
    );
    assert_eq!(
        quote.bond_delta_bits, -1_000_000,
        "refund must strictly equal the originally locked 1,000,000 bits, never 1,000,000,000"
    );

    // `RA3-HIGH-05`: Legitimate multi-party `ClaimHtlc` submitted by `bob` (`payer != bond_owner`)
    // MUST succeed while crediting `bob` strictly `htlc_amt` (ZERO bond theft) and refunding the
    // exact originally locked `1_000_000` bond strictly to recorded `bond_owner` (`alice`)!
    let bob_before_claim = state.accounts[&bob.address()].state.balance;
    let claim_out = crate::fee_market::execute_with_fee_market(
        &chain,
        &claim_req,
        &bob.address(),
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    let claim_resp = apply_outcome(&mut state, claim_out);
    assert!(
        is_accepted(&claim_resp),
        "ClaimHtlc by counterparty bob with bond release to alice failed: {claim_resp:?}"
    );
    assert_eq!(state.locked_state_bond(&escrow_id), 0);
    assert_eq!(state.state_bond_lock_owner(&escrow_id), None);
    assert_eq!(
        state.accounts[&bob.address()].state.balance,
        bob_before_claim.checked_add(htlc_amt).unwrap(),
        "counterparty bob receives strictly htlc_amt, never alice's locked state bond"
    );
    assert_eq!(
        state.accounts[&alice.address()].state.balance,
        alice_after_lock
            .checked_add(Amount::from_bits(1_000_000))
            .unwrap()
    );

    // `A3-HIGH-07`: Verify bond refunds on (a) order fill, (b) cancellable send auto-settlement,
    // and (c) `prune_closed_contracts_with_bond_refunds` with exact supply conservation!
    // (a) Resting order filled completely returns locked state bond to maker (`alice`), not taker!
    let tok_id = Hash32([0x5E; 32]);
    state.apply_in_memory(
        WalRecord::UpsertToken {
            tx_id: Hash32([0x5F; 32]),
            asset: Some(StoredToken {
                asset_id: tok_id,
                issuer: alice.address(),
                ticker: "BND".to_owned(),
                total_supply: 100,
                decimals: 0,
            }),
            balance_updates: vec![(alice.address(), tok_id, 100)],
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    let ask_ord = LimitOrder::sign_new(
        &chain,
        &s_alice,
        tok_id,
        true,
        10,
        5_000,
        false,
        crate::test_fee(&ctx),
        [0x31; 16],
    )
    .unwrap();
    let ask_req = NodeRpcRequest::PlaceOrder {
        order_id: ask_ord.order_id,
        maker: ask_ord.maker,
        maker_pubkey: ask_ord.maker_pubkey,
        asset_id: ask_ord.asset_id,
        is_sell_asset: ask_ord.is_sell_asset,
        asset_units: ask_ord.asset_units,
        price_bits_per_unit: ask_ord.price_bits_per_unit,
        immediate_or_cancel: ask_ord.immediate_or_cancel,
        fee: ask_ord.fee,
        salt: ask_ord.salt,
        signature_bytes: ask_ord.signature_bytes,
    };
    let ask_out = crate::execute(&chain, &ask_req, &state, &ctx).unwrap();
    assert!(is_accepted(&apply_outcome(&mut state, ask_out)));
    let order_bond = 2_000_000u128;
    let alice_pre_ord_bond = state.accounts[&alice.address()].state.balance;
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(
                alice_pre_ord_bond
                    .checked_sub(Amount::from_bits(order_bond))
                    .unwrap(),
                initial_bal,
            ),
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: ask_ord.order_id,
            owner: alice.address(),
            locked_bond_bits: order_bond,
        },
        true,
    );
    // Bob takes Alice's full 10 units -> Alice gets trade proceeds (50_000) + exact 2_000_000 bond!
    let bid_ord = LimitOrder::sign_new(
        &chain,
        &s_bob,
        tok_id,
        false,
        10,
        5_000,
        true,
        crate::test_fee(&ctx),
        [0x32; 16],
    )
    .unwrap();
    let bid_req = NodeRpcRequest::PlaceOrder {
        order_id: bid_ord.order_id,
        maker: bid_ord.maker,
        maker_pubkey: bid_ord.maker_pubkey,
        asset_id: bid_ord.asset_id,
        is_sell_asset: bid_ord.is_sell_asset,
        asset_units: bid_ord.asset_units,
        price_bits_per_unit: bid_ord.price_bits_per_unit,
        immediate_or_cancel: bid_ord.immediate_or_cancel,
        fee: bid_ord.fee,
        salt: bid_ord.salt,
        signature_bytes: bid_ord.signature_bytes,
    };
    let alice_before_fill = state.accounts[&alice.address()].state.balance;
    let fill_out = crate::execute(&chain, &bid_req, &state, &ctx).unwrap();
    assert!(is_accepted(&apply_outcome(&mut state, fill_out)));
    assert_eq!(state.locked_state_bond(&ask_ord.order_id), 0);
    assert_eq!(
        state.accounts[&alice.address()].state.balance,
        alice_before_fill
            .checked_add(Amount::from_bits(50_000 + order_bond))
            .unwrap()
    );

    // (b) `prune_closed_contracts_with_bond_refunds` refunds trapped bonds on pruned closed objects!
    let pruned_vault_id = Hash32([0x9D; 32]);
    let prune_bond = 3_000_000u128;
    let alice_pre_prune = state.accounts[&alice.address()].state.balance;
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(
                alice_pre_prune
                    .checked_sub(Amount::from_bits(prune_bond))
                    .unwrap(),
                initial_bal,
            ),
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::UpsertScriptVault {
            vault: xcr_state::StoredScriptVault {
                vault_id: pruned_vault_id,
                depositor: alice.address(),
                script_hash: Hash32([0x01; 32]),
                amount: Amount::ZERO,
                spent: true,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: pruned_vault_id,
            owner: alice.address(),
            locked_bond_bits: prune_bond,
        },
        true,
    );
    let (evicted, refunded) = crate::fee_market::prune_closed_contracts_with_bond_refunds(
        &mut state,
        now_unix + 100_000,
        3_600,
    );
    assert!(evicted >= 1);
    assert_eq!(refunded, prune_bond);
    assert_eq!(state.locked_state_bond(&pruned_vault_id), 0);
    assert_eq!(state.state_bonds_total_bits, 0);
    assert_eq!(
        state.accounts[&alice.address()].state.balance,
        alice_pre_prune
    );
    assert!(
        state.accounts_total_bits
            + state.locked_contracts_total_bits
            + state.state_bonds_total_bits
            <= initial_supply_bits,
        "state bond refunds must never inflate total supply"
    );

    // Direct lock/release helpers also enforce exact refunds and 0 on unbonded objects.
    let direct_id = Hash32([0xD1; 32]);
    assert_eq!(
        crate::fee_market::release_state_bond_direct(&mut state, &direct_id, true),
        0
    );
    // `lock_state_bond_mem` returns the previous locked bond (0 on first insert).
    assert_eq!(
        crate::fee_market::lock_state_bond_direct(&mut state, direct_id, 42_000, true),
        0
    );
    assert_eq!(state.locked_state_bond(&direct_id), 42_000);
    assert_eq!(
        crate::fee_market::release_state_bond_direct(&mut state, &direct_id, true),
        42_000
    );
    assert_eq!(
        crate::fee_market::release_state_bond_direct(&mut state, &direct_id, true),
        0
    );
}

// ============================================================================================== //
// 9. `[E-07]` PoolCurve::StableSwap Creation, Direct Swap & Smart Order Router                   //
// ============================================================================================== //

#[test]
fn stableswap_pool_create_and_swap_beats_constant_product_and_conserves_d() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_lp = [0x91; 32];
    let s_trader = [0x92; 32];
    let lp = account_keypair(&s_lp);
    let mut trader = account_keypair(&s_trader);
    let rich = Amount::from_credits(1_000).unwrap();
    register_account(&mut state, &lp, rich);
    register_account(&mut state, &trader, rich);

    let stbl = issue_token(
        &chain,
        &mut state,
        &ctx,
        &s_lp,
        "STBL",
        1_000_000_000,
        [1; 16],
    );
    let cptk = issue_token(
        &chain,
        &mut state,
        &ctx,
        &s_lp,
        "CPTK",
        1_000_000_000,
        [2; 16],
    );

    let fee = crate::test_fee(&ctx);
    let init_reserves: u64 = 10_000_000;
    let init_xcr = Amount::from_bits(u128::from(init_reserves));

    // Create StableSwap (A=100) pool for STBL -> emits `WalRecord::UpsertLiquidityPoolV2`!
    let (prov, prov_pk, tx_stbl, sig_stbl) = sign_pool_liquidity(
        &chain,
        &s_lp,
        false,
        &stbl,
        init_xcr,
        init_reserves,
        fee,
        [3; 16],
    )
    .unwrap();
    let stbl_req = NodeRpcRequest::PoolLiquidity {
        tx_id: tx_stbl,
        provider: prov,
        provider_pubkey: prov_pk,
        asset_id: stbl,
        is_remove: false,
        xcr_amount: init_xcr,
        asset_units_or_lp_shares: init_reserves,
        fee,
        salt: [3; 16],
        signature_bytes: sig_stbl,
    };
    let out_stbl = crate::amm_pools::pool_liquidity_with_curve(
        &chain,
        &stbl_req,
        PoolCurve::StableSwap { amp: 100 },
        &state,
        &ctx,
    );
    match &out_stbl {
        Outcome::Write(ch) => {
            assert!(
                ch.records
                    .iter()
                    .any(|r| matches!(r, WalRecord::UpsertLiquidityPoolV2 { .. })),
                "StableSwap creation must emit UpsertLiquidityPoolV2"
            );
        }
        other => panic!("expected StableSwap pool write, got {other:?}"),
    }
    let resp = apply_outcome(&mut state, out_stbl);
    assert!(is_accepted(&resp));
    assert_eq!(
        state.liquidity_pools[&stbl].curve,
        PoolCurve::StableSwap { amp: 100 }
    );

    // Create matching ConstantProduct pool for CPTK.
    let (prov2, prov_pk2, tx_cp, sig_cp) = sign_pool_liquidity(
        &chain,
        &s_lp,
        false,
        &cptk,
        init_xcr,
        init_reserves,
        fee,
        [4; 16],
    )
    .unwrap();
    let cp_req = NodeRpcRequest::PoolLiquidity {
        tx_id: tx_cp,
        provider: prov2,
        provider_pubkey: prov_pk2,
        asset_id: cptk,
        is_remove: false,
        xcr_amount: init_xcr,
        asset_units_or_lp_shares: init_reserves,
        fee,
        salt: [4; 16],
        signature_bytes: sig_cp,
    };
    let out_cp = crate::execute(&chain, &cp_req, &state, &ctx).unwrap();
    let resp_cp = apply_outcome(&mut state, out_cp);
    assert!(is_accepted(&resp_cp));

    // Swap 2,000,000 bits (20% of reserve) into STBL via `swap_stableswap`.
    let swap_in = 2_000_000u128;
    let d_before = stableswap_invariant_d(
        state.liquidity_pools[&stbl].reserve_xcr.bits(),
        state.liquidity_pools[&stbl].reserve_asset,
        100,
    )
    .unwrap();
    let salt_sw = [5; 16];
    let sw_id = crate::amm_pools::stableswap_swap_digest(
        &chain,
        &trader.address(),
        &stbl,
        true,
        swap_in,
        1,
        fee,
        &salt_sw,
    );
    let sw_sig = sign_self_contained(&mut trader, sw_id.as_bytes());
    let sw_out = crate::amm_pools::swap_stableswap(
        &chain,
        sw_id,
        &trader.address(),
        &trader.public_key(),
        &stbl,
        true,
        swap_in,
        1,
        fee,
        &salt_sw,
        &sw_sig,
        &state,
        &ctx,
    );
    let sw_resp = apply_outcome(&mut state, sw_out);
    assert!(is_accepted(&sw_resp), "swap_stableswap failed: {sw_resp:?}");
    let stbl_out = state.asset_balances[&(trader.address(), stbl)];
    let d_after = stableswap_invariant_d(
        state.liquidity_pools[&stbl].reserve_xcr.bits(),
        state.liquidity_pools[&stbl].reserve_asset,
        100,
    )
    .unwrap();
    assert!(
        d_after >= d_before,
        "StableSwap invariant D must never decrease"
    );

    // Compare against identical ConstantProduct swap via `BestPriceSwap`.
    let (tr, tr_pk, bp_cp_id, bp_cp_sig) =
        sign_best_price_swap(&chain, &s_trader, &cptk, true, swap_in, 1, fee, [6; 16]).unwrap();
    let bp_cp_req = NodeRpcRequest::BestPriceSwap {
        tx_id: bp_cp_id,
        trader: tr,
        trader_pubkey: tr_pk,
        asset_id: cptk,
        is_buy_asset: true,
        amount_in_bits_or_units: swap_in,
        min_out_units_or_bits: 1,
        fee,
        salt: [6; 16],
        signature_bytes: bp_cp_sig,
    };
    let out_bp_cp = crate::execute(&chain, &bp_cp_req, &state, &ctx).unwrap();
    let resp_bp_cp = apply_outcome(&mut state, out_bp_cp);
    assert!(is_accepted(&resp_bp_cp));
    let cptk_out = state.asset_balances[&(trader.address(), cptk)];
    assert!(
        stbl_out > cptk_out,
        "StableSwap ({stbl_out}) must beat ConstantProduct ({cptk_out}) on 20% trade"
    );

    // Reverse swap STBL -> XCR routed through `BestPriceSwap` (`smart_order_router.rs`)!
    let sell_units = 500_000u128;
    let (tr2, tr_pk2, bp_stbl_id, bp_stbl_sig) =
        sign_best_price_swap(&chain, &s_trader, &stbl, false, sell_units, 1, fee, [7; 16]).unwrap();
    let bp_stbl_req = NodeRpcRequest::BestPriceSwap {
        tx_id: bp_stbl_id,
        trader: tr2,
        trader_pubkey: tr_pk2,
        asset_id: stbl,
        is_buy_asset: false,
        amount_in_bits_or_units: sell_units,
        min_out_units_or_bits: 1,
        fee,
        salt: [7; 16],
        signature_bytes: bp_stbl_sig,
    };
    let router_out = crate::execute(&chain, &bp_stbl_req, &state, &ctx).unwrap();
    match &router_out {
        Outcome::Write(ch) => assert!(
            ch.records
                .iter()
                .any(|r| matches!(r, WalRecord::UpsertLiquidityPoolV2 { .. })),
            "BestPriceSwap on StableSwap must emit UpsertLiquidityPoolV2"
        ),
        other => panic!("expected BestPriceSwap StableSwap write, got {other:?}"),
    }
    let resp_router = apply_outcome(&mut state, router_out);
    assert!(is_accepted(&resp_router));
    assert_eq!(
        state.liquidity_pools[&stbl].curve,
        PoolCurve::StableSwap { amp: 100 }
    );
}

// ============================================================================================== //
// 10. `[M-03]` & `[E-07]` BundleOpV2 (`u128` prices) & AtomicOpBundle (`OP_ATOMIC_BUNDLE`)       //
// ============================================================================================== //

#[test]
fn bundle_v2_u128_price_and_atomic_op_bundle_all_or_nothing() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_seller = [0xA1; 32];
    let s_buyer = [0xA2; 32];
    let seller = account_keypair(&s_seller);
    let mut buyer = account_keypair(&s_buyer);
    let whale_bal = Amount::from_bits(u128::from(u64::MAX).saturating_mul(10));
    register_account(&mut state, &seller, whale_bal);
    register_account(&mut state, &buyer, whale_bal);

    let asset = issue_token(&chain, &mut state, &ctx, &s_seller, "WHL", 100, [1; 16]);
    let fee = crate::test_fee(&ctx);
    let wide_price: u128 = u128::from(u64::MAX) + 10_000;

    // 1. Place resting ask above `u64::MAX` price and buy via `BundleOpV2::BuyToken` (`[M-03]`)!
    let ask = LimitOrder::sign_new(
        &chain, &s_seller, asset, true, 2, wide_price, false, fee, [2; 16],
    )
    .unwrap();
    let place_req = NodeRpcRequest::PlaceOrder {
        order_id: ask.order_id,
        maker: ask.maker,
        maker_pubkey: ask.maker_pubkey,
        asset_id: ask.asset_id,
        is_sell_asset: true,
        asset_units: 2,
        price_bits_per_unit: wide_price,
        immediate_or_cancel: false,
        fee,
        salt: [2; 16],
        signature_bytes: ask.signature_bytes,
    };
    let out_place = crate::execute(&chain, &place_req, &state, &ctx).unwrap();
    let r = apply_outcome(&mut state, out_place);
    assert!(is_accepted(&r));

    let ops_v2 = encode_bundle_ops_v2(&[BundleOpV2::BuyToken {
        asset_id: asset,
        units: 1,
        max_price_bits: wide_price,
    }]);
    let salt_b = [3; 16];
    let max_debit = Amount::from_bits(wide_price + fee.bits());
    let batch_id = bundle_digest(&chain, &buyer.address(), &ops_v2, max_debit, fee, &salt_b);
    let sig_b = sign_self_contained(&mut buyer, batch_id.as_bytes());
    let bundle_req = NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender: buyer.address(),
        sender_pubkey: buyer.public_key(),
        ops_bytes: ops_v2,
        max_xcr_debit: max_debit,
        fee,
        salt: salt_b,
        signature_bytes: sig_b,
    };
    let out_bundle = crate::execute(&chain, &bundle_req, &state, &ctx).unwrap();
    let resp = apply_outcome(&mut state, out_bundle);
    assert!(is_accepted(&resp), "BundleOpV2 u128 buy failed: {resp:?}");
    assert_eq!(state.asset_balances[&(buyer.address(), asset)], 1);

    // 2. `AtomicOpBundle` (`OP_ATOMIC_BUNDLE = 0x0103`) signed with `SLH-DSA-256s` via `ConsensusTx`!
    let mut slh_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xA9; 32]);
    let slh_addr = slh_kp.address();
    register_account(&mut state, &slh_kp, Amount::from_credits(100).unwrap());

    let m1 = TokenIssue::sign_new(&chain, &s_buyer, "AT1", 500, 0, fee, [10; 16]).unwrap();
    let m2 = TokenIssue::sign_new(&chain, &s_buyer, "AT2", 700, 0, fee, [11; 16]).unwrap();
    let req1 = NodeRpcRequest::IssueToken {
        asset_id: m1.asset_id,
        issuer: m1.issuer,
        issuer_pubkey: m1.issuer_pubkey,
        ticker: m1.ticker,
        total_supply: 500,
        decimals: 0,
        fee,
        salt: [10; 16],
        signature_bytes: m1.signature_bytes,
    };
    let req2 = NodeRpcRequest::IssueToken {
        asset_id: m2.asset_id,
        issuer: m2.issuer,
        issuer_pubkey: m2.issuer_pubkey,
        ticker: m2.ticker,
        total_supply: 700,
        decimals: 0,
        fee,
        salt: [11; 16],
        signature_bytes: m2.signature_bytes,
    };

    // Case A (all-or-nothing revert): op 2 has corrupted signature -> op 1 MUST NOT persist!
    let mut bad_req2 = req2.clone();
    if let NodeRpcRequest::IssueToken {
        ref mut signature_bytes,
        ..
    } = bad_req2
    {
        signature_bytes[0] ^= 0xFF;
    }
    let bad_bundle = AtomicOpBundle {
        sender: slh_addr,
        nonce: 1,
        expiry_epoch: 100,
        max_fee_bits: fee.bits() * 10,
        ops: vec![
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: req1.encode(),
            },
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: bad_req2.encode(),
            },
        ],
    };
    let bad_sig = bad_bundle.sign(&chain, &mut slh_kp).unwrap();
    let bad_payload =
        crate::bundles::encode_atomic_bundle_payload(&bad_bundle, &slh_kp.public_key(), &bad_sig)
            .unwrap();
    let bad_ctx_tx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        chain_id_hash: consensus_chain_id_hash(&chain),
        shard_id: 0,
        opcode: OP_ATOMIC_BUNDLE,
        expiry_epoch: EpochId(100),
        fee_cap: Amount::from_credits(1).unwrap(),
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        payload: bad_payload,
        extensions: Vec::new(),
    };
    let root_before_bad = state.compute_state_merkle_root();
    let bad_out =
        crate::consensus_dispatch::execute_consensus_tx(&chain, &bad_ctx_tx, &mut state, &ctx);
    assert!(matches!(bad_out, Outcome::Answer(ref r) if !is_accepted(r)));
    assert!(
        !state.tokens.contains_key(&m1.asset_id),
        "op 1 must roll back"
    );
    assert_eq!(
        state.compute_state_merkle_root(),
        root_before_bad,
        "LedgerUndoLog rollback must leave state bit-identical"
    );

    // Case A2 (`A3-HIGH-10`): Underfunded outer bundle `max_fee_bits < outer_min_fee` MUST reject!
    let underfunded_bundle = AtomicOpBundle {
        sender: slh_addr,
        nonce: 99,
        expiry_epoch: 100,
        max_fee_bits: 1,
        ops: vec![AtomicBundleOp {
            opcode: opcodes::OP_TOKENS,
            payload: req1.encode(),
        }],
    };
    let underfunded_sig = underfunded_bundle.sign(&chain, &mut slh_kp).unwrap();
    let underfunded_out = crate::bundles::execute_atomic_op_bundle(
        &chain,
        &underfunded_bundle,
        &slh_kp.public_key(),
        &underfunded_sig,
        &mut state,
        &ctx,
    );
    assert!(matches!(underfunded_out, Outcome::Answer(ref r) if !is_accepted(r)));

    // Case B (both valid): settles BOTH tokens atomically via `ConsensusTx`, then rejects replay!
    let good_bundle = AtomicOpBundle {
        sender: slh_addr,
        nonce: 2,
        expiry_epoch: 100,
        max_fee_bits: fee.bits() * 10,
        ops: vec![
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: req1.encode(),
            },
            AtomicBundleOp {
                opcode: opcodes::OP_TOKENS,
                payload: req2.encode(),
            },
        ],
    };
    let good_sig = good_bundle.sign(&chain, &mut slh_kp).unwrap();
    let good_payload =
        crate::bundles::encode_atomic_bundle_payload(&good_bundle, &slh_kp.public_key(), &good_sig)
            .unwrap();
    let good_ctx_tx = ConsensusTx {
        payload: good_payload,
        ..bad_ctx_tx
    };
    let good_out =
        crate::consensus_dispatch::execute_consensus_tx(&chain, &good_ctx_tx, &mut state, &ctx);
    let good_resp = apply_outcome(&mut state, good_out);
    assert!(
        is_accepted(&good_resp),
        "AtomicOpBundle failed: {good_resp:?}"
    );
    assert!(state.tokens.contains_key(&m1.asset_id));
    assert!(state.tokens.contains_key(&m2.asset_id));

    let replay = crate::bundles::execute_atomic_op_bundle(
        &chain,
        &good_bundle,
        &slh_kp.public_key(),
        &good_sig,
        &mut state,
        &ctx,
    );
    assert!(matches!(replay, Outcome::Answer(_)));
}

// ============================================================================================== //
// 11. `[H-07]` & `[E-07]` Uniform-Price Batch Auction & Commit-Reveal Order Pool                 //
// ============================================================================================== //

#[test]
fn batch_auction_and_commit_reveal_settle_uniform_price_and_reject_overflow() {
    let (_chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let s_buyer = [0xB1; 32];
    let s_seller = [0xB2; 32];
    let buyer = account_keypair(&s_buyer);
    let seller = account_keypair(&s_seller);
    let bal = Amount::from_credits(100).unwrap();
    register_account(&mut state, &buyer, bal);
    register_account(&mut state, &seller, bal);

    let asset = Hash32([0xBA; 32]);
    state.apply_in_memory(
        WalRecord::UpsertToken {
            tx_id: Hash32([0xBB; 32]),
            asset: Some(StoredToken {
                asset_id: asset,
                issuer: seller.address(),
                ticker: "AUC".to_owned(),
                total_supply: 1_000,
                decimals: 0,
            }),
            balance_updates: vec![(seller.address(), asset, 1_000)],
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    let bid = BatchAuctionOrder {
        order_id: Hash32([0x01; 32]),
        owner: buyer.address(),
        is_bid: true,
        limit_price_bits: 1_200,
        units: 50,
        fee_bits: 100,
    };
    let ask = BatchAuctionOrder {
        order_id: Hash32([0x02; 32]),
        owner: seller.address(),
        is_bid: false,
        limit_price_bits: 1_000,
        units: 50,
        fee_bits: 100,
    };

    // Overflow order (`units * limit_price_bits > u128::MAX`) rejected cleanly (`[H-07]`).
    let overflow_bid = BatchAuctionOrder {
        order_id: Hash32([0x09; 32]),
        owner: buyer.address(),
        is_bid: true,
        limit_price_bits: u128::MAX,
        units: 2,
        fee_bits: 0,
    };
    let ov_out = crate::orders::execute_batch_auction_clear(
        &asset,
        Hash32([0xF0; 32]),
        &[overflow_bid, ask],
        &state,
        &ctx,
    );
    assert!(matches!(ov_out, Outcome::Answer(ref r) if !is_accepted(r)));

    // Commit-reveal pool: commit both orders at wave 10, reject early reveal (wave 10), then clear
    // uniformly at wave 11 (midpoint = 1_100 bits/unit)!
    let mut pool = CommitRevealOrderPool::new();
    let salt1 = [0x31; 32];
    let salt2 = [0x32; 32];
    let cid1 = Hash32([0xC1; 32]);
    let cid2 = Hash32([0xC2; 32]);
    let enc1 = crate::orders::encode_batch_auction_order(&bid);
    let enc2 = crate::orders::encode_batch_auction_order(&ask);
    pool.submit_commit(EncryptedOrderCommit {
        commit_id: cid1,
        sender: buyer.address(),
        ciphertext_hash: compute_commit_ciphertext_hash(&salt1, &enc1),
        commit_wave: 10,
        bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
    })
    .unwrap();
    pool.submit_commit(EncryptedOrderCommit {
        commit_id: cid2,
        sender: seller.address(),
        ciphertext_hash: compute_commit_ciphertext_hash(&salt2, &enc2),
        commit_wave: 10,
        bond_bits: MIN_COMMIT_REVEAL_BOND_BITS,
    })
    .unwrap();

    let early = crate::orders::execute_commit_reveal_batch_auction(
        &mut pool,
        10,
        &asset,
        Hash32([0xAA; 32]),
        &[(cid1, bid, salt1), (cid2, ask, salt2)],
        &state,
        &ctx,
    );
    assert!(matches!(early, Outcome::Answer(ref r) if !is_accepted(r)));
    assert_eq!(pool.pending_count(), 2);

    let buyer_before = state.accounts[&buyer.address()].state.balance;
    let seller_before = state.accounts[&seller.address()].state.balance;
    let out = crate::orders::execute_commit_reveal_batch_auction(
        &mut pool,
        11,
        &asset,
        Hash32([0xAA; 32]),
        &[(cid1, bid, salt1), (cid2, ask, salt2)],
        &state,
        &ctx,
    );
    let resp = apply_outcome(&mut state, out);
    assert!(
        is_accepted(&resp),
        "commit-reveal batch auction failed: {resp:?}"
    );
    assert!(pool.is_empty());
    assert_eq!(state.asset_balances[&(buyer.address(), asset)], 50);
    assert_eq!(state.asset_balances[&(seller.address(), asset)], 950);
    assert_eq!(
        state.accounts[&buyer.address()].state.balance,
        buyer_before.checked_sub(Amount::from_bits(55_100)).unwrap()
    );
    assert_eq!(
        state.accounts[&seller.address()].state.balance,
        seller_before
            .checked_add(Amount::from_bits(55_000))
            .unwrap()
            .checked_sub(Amount::from_bits(100))
            .unwrap()
    );
}

// ============================================================================================== //
// 12. `[H-05]` Bitcoin SPV PoW Header-Chain HTLC Claim Verification                              //
// ============================================================================================== //

fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

fn mine_btc_header(
    prev_block_le: [u8; 32],
    merkle_root_le: [u8; 32],
    ntime: u32,
    nbits: u32,
) -> [u8; BTC_HEADER_BYTES] {
    let target_be = expand_btc_compact_target(nbits).expect("valid test nBits");
    let mut hdr = [0u8; BTC_HEADER_BYTES];
    hdr[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    hdr[4..36].copy_from_slice(&prev_block_le);
    hdr[36..68].copy_from_slice(&merkle_root_le);
    hdr[68..72].copy_from_slice(&ntime.to_le_bytes());
    hdr[72..76].copy_from_slice(&nbits.to_le_bytes());
    for nonce in 0u32.. {
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        let mut h_be = sha256d(&hdr);
        h_be.reverse();
        if h_be <= target_be {
            return hdr;
        }
    }
    unreachable!("test nBits must be mineable")
}

#[test]
fn htlc_btc_spv_claim_verifies_real_pow_chain_and_rejects_forgery_and_64b_tx() {
    const TEST_NBITS_8Z: u32 = 0x2000_ffff;
    let now_unix = 1_800_005_000u64;
    let (chain, ctx) = dev_chain_and_ctx(now_unix);
    let mut state = LedgerState::new();
    let s_alice = [0xC1; 32];
    let s_bob = [0xC2; 32];
    let alice = account_keypair(&s_alice);
    let bob = account_keypair(&s_bob);
    register_account(&mut state, &alice, Amount::from_credits(50).unwrap());
    register_account(&mut state, &bob, Amount::from_credits(10).unwrap());

    let (preimage, hashlock) = generate_htlc_secret(&[0xC3; 32]);
    let amt = Amount::from_credits(4).unwrap();
    let fee = crate::test_fee(&ctx);
    let expiry = now_unix + 3_600;
    let (sender, sender_pk, escrow_id, sig) = sign_htlc_lock(
        &chain,
        &s_alice,
        &bob.address(),
        amt,
        fee,
        &hashlock,
        expiry,
        [0x55; 16],
    );
    let lock_req = NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey: sender_pk,
        recipient: bob.address(),
        amount: amt,
        hashlock,
        expiry_unix: expiry,
        fee,
        salt: [0x55; 16],
        signature_bytes: sig,
    };
    let out_lock = crate::execute(&chain, &lock_req, &state, &ctx).unwrap();
    let r = apply_outcome(&mut state, out_lock);
    assert!(is_accepted(&r));

    // Build a 3-tx Bitcoin block containing a valid 96-byte raw tx at index 1.
    let raw_tx = [0x42u8; 96];
    let tx0 = sha256d(b"btc-coinbase");
    let tx1 = sha256d(&raw_tx);
    let tx2 = sha256d(b"btc-tx2");
    let hash_pair = |l: &[u8; 32], r: &[u8; 32]| {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(l);
        buf[32..].copy_from_slice(r);
        sha256d(&buf)
    };
    let n01 = hash_pair(&tx0, &tx1);
    let n22 = hash_pair(&tx2, &tx2);
    let merkle_root = hash_pair(&n01, &n22);

    // Mine 6 real PoW headers at `TEST_NBITS_8Z`.
    let anchor = [0xAA; 32];
    let start_ntime = 1_800_000_000u32;
    let mut headers = Vec::with_capacity(6);
    let mut prev = anchor;
    for i in 0..6 {
        let mr = if i == 0 {
            merkle_root
        } else {
            sha256d(&(i as u64).to_le_bytes())
        };
        let hdr = mine_btc_header(prev, mr, start_ntime + (i as u32) * 600, TEST_NBITS_8Z);
        prev = btc_header_hash_le(&hdr);
        headers.push(hdr);
    }

    let witness = BtcSpvClaimWitness {
        expected_btc_txid_le: tx1,
        expected_min_confirmations: 6,
        tx_index: 1,
        merkle_branch: vec![tx0, n22],
        header_chain: headers,
    };

    // 1. Low-work headers fail mainnet 68-zero-bit check!
    let mainnet_rej = crate::htlc::claim_with_btc_spv_mainnet(
        &escrow_id,
        &preimage,
        &witness,
        Some(&anchor),
        Some(&raw_tx),
        &state,
        &ctx,
    );
    assert!(matches!(mainnet_rej, Outcome::Answer(ref r) if !is_accepted(r)));

    // 2. Ambiguous 64-byte raw BTC tx rejected!
    let bad_64b = [0x11u8; 64];
    let rej_64b = crate::htlc::claim_with_btc_spv_rules(
        &escrow_id,
        &preimage,
        &witness,
        8,
        None,
        Some(&anchor),
        Some(&bad_64b),
        &state,
        &ctx,
    );
    assert!(matches!(rej_64b, Outcome::Answer(ref r) if !is_accepted(r)));

    // 3. Block timestamp exceeding HTLC expiry rejected!
    let mut late_headers = Vec::with_capacity(6);
    let mut prev_late = anchor;
    for i in 0..6 {
        let mr = if i == 0 {
            merkle_root
        } else {
            sha256d(&(100 + i as u64).to_le_bytes())
        };
        let hdr = mine_btc_header(
            prev_late,
            mr,
            (expiry as u32) + 60 + (i as u32) * 600,
            TEST_NBITS_8Z,
        );
        prev_late = btc_header_hash_le(&hdr);
        late_headers.push(hdr);
    }
    let late_witness = BtcSpvClaimWitness {
        header_chain: late_headers,
        ..witness.clone()
    };
    let rej_late = crate::htlc::claim_with_btc_spv_rules(
        &escrow_id,
        &preimage,
        &late_witness,
        8,
        None,
        Some(&anchor),
        Some(&raw_tx),
        &state,
        &ctx,
    );
    assert!(matches!(rej_late, Outcome::Answer(ref r) if !is_accepted(r)));

    // 4. Valid mined PoW chain + 96-byte raw tx + preimage claims HTLC!
    let bob_before = state.accounts[&bob.address()].state.balance;
    let ok_out = crate::htlc::claim_with_btc_spv_rules(
        &escrow_id,
        &preimage,
        &witness,
        8,
        None,
        Some(&anchor),
        Some(&raw_tx),
        &state,
        &ctx,
    );
    let ok_resp = apply_outcome(&mut state, ok_out);
    assert!(
        is_accepted(&ok_resp),
        "valid BTC SPV claim failed: {ok_resp:?}"
    );
    assert!(
        state.htlcs.get(&escrow_id).is_none_or(|h| h.status == 1),
        "claimed HTLC must be pruned or marked status=1"
    );
    assert_eq!(
        state.accounts[&bob.address()].state.balance,
        bob_before.checked_add(amt).unwrap()
    );
}

// ============================================================================================== //
// 13. `[H-06]` & `[E-07]` DtnOfflineVoucher Signed Claim & Replay Rejection                      //
// ============================================================================================== //

#[test]
fn dtn_offline_voucher_signed_claim_and_replay_rejection() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let mut issuer = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xD1; 32]);
    let recipient = account_keypair(&[0xD2; 32]);
    register_account(&mut state, &issuer, Amount::from_credits(50).unwrap());
    register_account(&mut state, &recipient, Amount::from_credits(5).unwrap());

    let amt = Amount::from_credits(2).unwrap();
    let voucher = DtnOfflineVoucher::sign_for_own_address(
        &chain,
        &mut issuer,
        recipient.address(),
        amt,
        10,
        25,
        3,
        Hash32([0xD3; 32]),
    )
    .unwrap();

    assert!(matches!(
        crate::cheques::execute_dtn_offline_voucher(&chain, &voucher, 26, 1, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    assert!(matches!(
        crate::cheques::execute_dtn_offline_voucher(&chain, &voucher, 15, 4, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    let mut tampered = voucher.clone();
    tampered.amount = Amount::from_credits(3).unwrap();
    assert!(matches!(
        crate::cheques::execute_dtn_offline_voucher(&chain, &tampered, 15, 1, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    let recip_before = state.accounts[&recipient.address()].state.balance;
    let ok_out = crate::cheques::execute_dtn_offline_voucher(&chain, &voucher, 15, 2, &state, &ctx);
    let ok_resp = apply_outcome(&mut state, ok_out);
    assert!(
        is_accepted(&ok_resp),
        "DTN voucher claim failed: {ok_resp:?}"
    );
    assert_eq!(
        state.accounts[&recipient.address()].state.balance,
        recip_before.checked_add(amt).unwrap()
    );
    assert!(state.spent_nullifiers.contains(&voucher.replay_id()));

    assert!(matches!(
        crate::cheques::execute_dtn_offline_voucher(&chain, &voucher, 15, 2, &state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
}

// ============================================================================================== //
// 14. `[E-07]` CrossShardReceipt + AgentQuotaPolicy + Da2DMatrix / ExtensionDaCommitment         //
// ============================================================================================== //

#[test]
fn cross_shard_receipt_agent_quota_and_extension_da_2d_matrix() {
    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let mut state = LedgerState::new();
    let owner = account_keypair(&[0xF1; 32]);
    let vendor = account_keypair(&[0xF2; 32]);
    let attacker = account_keypair(&[0xF3; 32]);
    let mut agent = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF4; 32]);
    let mut ext_owner = account_keypair(&[0xF5; 32]);

    let bal = Amount::from_credits(200).unwrap();
    register_account(&mut state, &owner, bal);
    register_account(&mut state, &vendor, bal);
    register_account(&mut state, &attacker, bal);
    register_account(&mut state, &ext_owner, bal);

    // --- (A) CrossShardReceipt Merkle Proof Settlement ---
    let receipts = vec![
        CrossShardReceipt {
            source_shard: 0,
            dest_shard: 2,
            source_epoch: 12,
            sequence: 0,
            sender: owner.address(),
            recipient: vendor.address(),
            asset_id: Hash32::ZERO,
            amount: Amount::from_credits(3).unwrap(),
            payload_hash: Hash32([0x01; 32]),
        },
        CrossShardReceipt {
            source_shard: 0,
            dest_shard: 2,
            source_epoch: 12,
            sequence: 1,
            sender: owner.address(),
            recipient: vendor.address(),
            asset_id: Hash32::ZERO,
            amount: Amount::from_credits(7).unwrap(),
            payload_hash: Hash32([0x02; 32]),
        },
        CrossShardReceipt {
            source_shard: 0,
            dest_shard: 3,
            source_epoch: 12,
            sequence: 2,
            sender: owner.address(),
            recipient: attacker.address(),
            asset_id: Hash32::ZERO,
            amount: Amount::from_credits(1).unwrap(),
            payload_hash: Hash32([0x03; 32]),
        },
    ];
    let root = compute_outbound_receipts_root(&receipts).unwrap();
    let proof1 = build_cross_shard_receipt_proof(&receipts, 1).unwrap();

    // `A3-HIGH-12`: Unbacked claim (before outbound lock parity exists) MUST be rejected!
    assert!(matches!(
        crate::consensus_dispatch::execute_cross_shard_receipt_claim(
            2, &receipts[1], &proof1, &root, &state
        ),
        Outcome::Answer(ref r) if !is_accepted(r) && receipt_message(r).contains("turnstile")
    ));
    // Lock outbound turnstile parity for shard 0 -> shard 2 (7 XCR)!
    let mut owner_signer = account_keypair(&[0xF1; 32]);
    let lock_fee = crate::test_fee(&ctx);
    let lock_amt = Amount::from_credits(7).unwrap();
    let lock_digest = crate::consensus_dispatch::cross_shard_outbound_lock_digest(
        &chain,
        0,
        2,
        1,
        &owner.address(),
        &vendor.address(),
        &Hash32::ZERO,
        lock_amt,
        lock_fee,
    );
    let lock_sig = sign_self_contained(&mut owner_signer, lock_digest.as_bytes());
    let lock_out = crate::consensus_dispatch::execute_cross_shard_outbound_lock(
        &chain,
        0,
        2,
        1,
        owner.address(),
        &owner.public_key(),
        vendor.address(),
        Hash32::ZERO,
        lock_amt,
        lock_fee,
        &lock_sig,
        &state,
        &ctx,
    );
    assert!(is_accepted(&apply_outcome(&mut state, lock_out)));

    assert!(matches!(
        crate::consensus_dispatch::execute_cross_shard_receipt_claim(
            1, &receipts[1], &proof1, &root, &state
        ),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    assert!(matches!(
        crate::consensus_dispatch::execute_cross_shard_receipt_claim(
            2, &receipts[1], &proof1, &Hash32([0xEE; 32]), &state
        ),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));
    let v_before = state.accounts[&vendor.address()].state.balance;
    let out_claim = crate::consensus_dispatch::execute_cross_shard_receipt_claim(
        2,
        &receipts[1],
        &proof1,
        &root,
        &state,
    );
    let r_claim = apply_outcome(&mut state, out_claim);
    assert!(
        is_accepted(&r_claim),
        "CrossShardReceipt claim failed: {r_claim:?}"
    );
    assert_eq!(
        state.accounts[&vendor.address()].state.balance,
        v_before
            .checked_add(Amount::from_credits(7).unwrap())
            .unwrap()
    );
    assert!(
        state
            .spent_nullifiers
            .contains(&receipts[1].receipt_nullifier())
    );
    assert!(matches!(
        crate::consensus_dispatch::execute_cross_shard_receipt_claim(
            2,
            &receipts[1],
            &proof1,
            &root,
            &state
        ),
        Outcome::Answer(_)
    ));

    // --- (B) Persisted AgentQuotaPolicy with SLH-DSA-256s Agent Key (`A3-HIGH-12`, `RA3-CRIT-07`) ---
    // SLH-DSA-256s signatures are ~30 KB (~59 weight units), so pay weight-scaled fee (`HI-10`).
    let fee = Amount::from_bits(ctx.min_fee.bits().saturating_mul(64));
    let policy = AgentQuotaPolicy {
        agent_key: agent.public_key(),
        max_bits_per_epoch: fee.bits() + 700_000,
        max_bits_per_tx: fee.bits() + 400_000,
        allowed_recipients: vec![vendor.address()],
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    let agent_addr = agent.public_key().to_address();
    let reg_pol_d = crate::restricted_keys::agent_quota_policy_register_digest(
        &chain,
        &owner.address(),
        &policy,
        fee,
        &[0xA1; 16],
    );
    let reg_pol_sig = sign_self_contained(&mut owner_signer, reg_pol_d.as_bytes());
    let reg_pol_out = crate::restricted_keys::register_agent_quota_policy(
        &chain,
        &owner.address(),
        &owner.public_key(),
        policy.clone(),
        fee,
        &[0xA1; 16],
        &reg_pol_sig,
        &state,
        &ctx,
    );
    assert!(is_accepted(&apply_outcome(&mut state, reg_pol_out)));
    assert!(
        state
            .agent_quota_policy(&owner.address(), &agent_addr)
            .is_some()
    );

    let sign_agent = |agent_kp: &mut Keypair, to: Address, amt: Amount, ep: u64, salt: [u8; 16]| {
        let d = crate::restricted_keys::agent_quota_spend_digest(
            &chain,
            &owner.address(),
            &to,
            amt,
            fee,
            ep,
            &salt,
        );
        sign_agile_envelope(agent_kp, d.as_bytes()).unwrap()
    };

    // Advance ledger to epoch 1 (`RA3-CRIT-07`: spend epoch MUST equal current ledger epoch!).
    state.latest_epoch = EpochId(1);

    // Spend 1: 400_000 bits + fee in epoch 1 persists `400_000 + fee` in `state.agent_quota_epoch_spends`!
    let sig1 = sign_agent(
        &mut agent,
        vendor.address(),
        Amount::from_bits(400_000),
        1,
        [1; 16],
    );
    let out1 = crate::restricted_keys::execute_persisted_agent_quota_spend(
        &chain,
        &owner.address(),
        &agent_addr,
        &vendor.address(),
        Amount::from_bits(400_000),
        fee,
        1,
        Some(5),
        &[1; 16],
        &sig1,
        &state,
        &ctx,
    );
    assert!(is_accepted(&apply_outcome(&mut state, out1)));
    assert_eq!(
        state.agent_quota_epoch_spent(&owner.address(), &agent_addr, EpochId(1)),
        400_000 + fee.bits()
    );

    // Spend 2: another 400_000 in epoch 1 exceeds persisted 700_000 epoch cap -> REJECTED!
    let sig_over = sign_agent(
        &mut agent,
        vendor.address(),
        Amount::from_bits(400_000),
        1,
        [2; 16],
    );
    let out_over = crate::restricted_keys::execute_persisted_agent_quota_spend(
        &chain,
        &owner.address(),
        &agent_addr,
        &vendor.address(),
        Amount::from_bits(400_000),
        fee,
        1,
        Some(5),
        &[2; 16],
        &sig_over,
        &state,
        &ctx,
    );
    assert!(matches!(out_over, Outcome::Answer(ref r) if !is_accepted(r)));

    // Expired authorization (`epoch 6 > expiry 5`) -> REJECTED!
    state.latest_epoch = EpochId(6);
    let sig_exp = sign_agent(
        &mut agent,
        vendor.address(),
        Amount::from_bits(100_000),
        6,
        [5; 16],
    );
    let out_exp = crate::restricted_keys::execute_persisted_agent_quota_spend(
        &chain,
        &owner.address(),
        &agent_addr,
        &vendor.address(),
        Amount::from_bits(100_000),
        fee,
        6,
        Some(5),
        &[5; 16],
        &sig_exp,
        &state,
        &ctx,
    );
    assert!(matches!(out_exp, Outcome::Answer(ref r) if !is_accepted(r)));

    // Non-allowlisted recipient -> REJECTED!
    state.latest_epoch = EpochId(1);
    let sig_bad_to = sign_agent(
        &mut agent,
        attacker.address(),
        Amount::from_bits(100_000),
        1,
        [3; 16],
    );
    let out_bad_to = crate::restricted_keys::execute_persisted_agent_quota_spend(
        &chain,
        &owner.address(),
        &agent_addr,
        &attacker.address(),
        Amount::from_bits(100_000),
        fee,
        1,
        Some(5),
        &[3; 16],
        &sig_bad_to,
        &state,
        &ctx,
    );
    assert!(matches!(out_bad_to, Outcome::Answer(ref r) if !is_accepted(r)));

    // Persisted owner revocation blocks all future spends!
    let rev_pol_d = crate::restricted_keys::agent_quota_policy_revoke_digest(
        &chain,
        &owner.address(),
        &agent_addr,
        fee,
        &[0xA2; 16],
    );
    let rev_pol_sig = sign_self_contained(&mut owner_signer, rev_pol_d.as_bytes());
    let rev_pol_out = crate::restricted_keys::revoke_agent_quota_policy(
        &chain,
        &owner.address(),
        &owner.public_key(),
        &agent_addr,
        fee,
        &[0xA2; 16],
        &rev_pol_sig,
        &state,
        &ctx,
    );
    assert!(is_accepted(&apply_outcome(&mut state, rev_pol_out)));
    assert!(
        state
            .agent_quota_policy(&owner.address(), &agent_addr)
            .unwrap()
            .revoked_by_owner
    );
    state.latest_epoch = EpochId(2);
    let sig_rev = sign_agent(
        &mut agent,
        vendor.address(),
        Amount::from_bits(100_000),
        2,
        [4; 16],
    );
    let out_rev = crate::restricted_keys::execute_persisted_agent_quota_spend(
        &chain,
        &owner.address(),
        &agent_addr,
        &vendor.address(),
        Amount::from_bits(100_000),
        fee,
        2,
        Some(5),
        &[4; 16],
        &sig_rev,
        &state,
        &ctx,
    );
    assert!(matches!(out_rev, Outcome::Answer(ref r) if !is_accepted(r)));

    // --- (C) Da2DMatrix + ExtensionDaCommitment + OP_VERIFY_EXTENSION_BATCH ---
    let ext_id = Hash32([0xDA; 32]);
    let entry = ExtensionRegistryEntry {
        extension_id: ext_id,
        verifier_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        state_root: Hash32([0x01; 32]),
        batch_nonce: 0,
        owner: ext_owner.address(),
        bond: Amount::from_credits(10).unwrap(),
        paused: false,
    };
    let reg_d = crate::extension_rollup::register_extension_digest(&chain, &entry, fee);
    let reg_sig = sign_self_contained(&mut ext_owner, reg_d.as_bytes());
    let out_ext = crate::extension_rollup::register_extension(
        &chain,
        entry,
        &ext_owner.public_key(),
        &reg_sig,
        fee,
        &state,
        &ctx,
    );
    let r_ext = apply_outcome(&mut state, out_ext);
    assert!(is_accepted(&r_ext), "register_extension failed: {r_ext:?}");
    state.set_extension_locked_mem(
        ext_id,
        Hash32::ZERO,
        Amount::from_credits(20).unwrap(),
        true,
    );
    state.circulating_supply = state
        .circulating_supply
        .checked_add(Amount::from_credits(20).unwrap())
        .unwrap();

    let blob = b"credits-extension-rollup-batch-0001-da-payload-for-2d-cauchy-rs-sampling";
    let matrix = Da2DMatrix::encode(blob, 2, 32).expect("2D Cauchy RS encode");
    let da = ExtensionDaCommitment {
        blob_commitment: Hash32(matrix.commitment),
        shred_count: 16, // 4 * k * k = 16
    };
    let s0 = matrix.sample(0, 0).unwrap();
    let s1 = matrix.sample(3, 3).unwrap();

    let mut submission = ExtensionBatchSubmission {
        extension_id: ext_id,
        batch_nonce: 1,
        prev_state_root: Hash32([0x01; 32]),
        new_state_root: Hash32([0x02; 32]),
        withdrawals: vec![(
            vendor.address(),
            Hash32::ZERO,
            Amount::from_credits(5).unwrap(),
        )],
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        proof: Vec::new(),
    };
    let da_batch_dig =
        xcr_contracts::extension_rollup::extension_batch_digest_with_da(&chain, &submission, &da);
    let da_op_sig = sign_self_contained(&mut ext_owner, da_batch_dig.as_bytes());
    submission.proof = crate::extension_rollup::encode_authenticated_extension_proof(
        &ext_owner.public_key(),
        &da_op_sig,
        &[0xAA; 64],
    )
    .unwrap();

    // Tampered 2D DA cell sample rejected!
    let mut bad_sample = s1.clone();
    bad_sample.cell[0] ^= 0xFF;
    let out_bad_da = crate::extension_rollup::submit_extension_batch_with_da_and_verifier(
        &chain,
        &submission,
        &da,
        Some(2),
        &[s0.clone(), bad_sample],
        &state,
        &ctx,
        |_, _, _| true,
    );
    assert!(matches!(out_bad_da, Outcome::Answer(ref r) if !is_accepted(r)));

    // Wrong shred_count rejected!
    let bad_da = ExtensionDaCommitment {
        shred_count: 15,
        ..da
    };
    assert!(!crate::extension_rollup::verify_extension_da_samples(
        &bad_da,
        2,
        &[s0.clone(), s1.clone()]
    ));

    // ConsensusTx `OP_VERIFY_EXTENSION_BATCH` round-trip encoding & live dispatch check
    let encoded_ext =
        crate::extension_rollup::encode_extension_batch_payload(&submission, Some(&da)).unwrap();
    let (dec_sub, dec_da) =
        crate::extension_rollup::decode_extension_batch_payload(&encoded_ext).unwrap();
    assert_eq!(dec_sub, submission);
    assert_eq!(dec_da, Some(da));
    let ext_ctx_tx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        chain_id_hash: consensus_chain_id_hash(&chain),
        shard_id: 0,
        opcode: opcodes::OP_VERIFY_EXTENSION_BATCH,
        expiry_epoch: EpochId(100),
        fee_cap: Amount::from_credits(1).unwrap(),
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        payload: encoded_ext,
        extensions: Vec::new(),
    };
    assert!(matches!(
        crate::consensus_dispatch::execute_consensus_tx(&chain, &ext_ctx_tx, &mut state, &ctx),
        Outcome::Answer(ref r) if !is_accepted(r)
    ));

    // Valid DA samples + verified batch settles withdrawal and decrements turnstile lock!
    let v_before_ext = state.accounts[&vendor.address()].state.balance;
    let out_ok_ext = crate::extension_rollup::submit_extension_batch_with_da_and_verifier(
        &chain,
        &submission,
        &da,
        Some(2),
        &[s0, s1],
        &state,
        &ctx,
        |suite, _, _| suite == PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
    );
    let ok_ext = apply_outcome(&mut state, out_ok_ext);
    assert!(
        is_accepted(&ok_ext),
        "submit_extension_batch_with_da failed: {ok_ext:?}"
    );
    assert_eq!(state.extensions[&ext_id].batch_nonce, 1);
    assert_eq!(state.extensions[&ext_id].state_root, Hash32([0x02; 32]));
    assert_eq!(
        state.extension_locked[&(ext_id, Hash32::ZERO)],
        Amount::from_credits(15).unwrap()
    );
    assert_eq!(
        state.accounts[&vendor.address()].state.balance,
        v_before_ext
            .checked_add(Amount::from_credits(5).unwrap())
            .unwrap()
    );
}

#[test]
fn w1e_cr01_revival_and_emergency_exit_cannot_poison_victim_markers() {
    use crate::key_rotation::escape_root_global_claim_marker;
    use xcr_contracts::order_book::batch_auction_reveal_nullifier;
    use xcr_stark::m31_suite::M31_BACKUP_PARAMS;
    use xcr_stark_circuits::pool::{
        nullifier_key_commitment, prove_rpo_sunset_ask_auth, spend_auth_key,
    };

    let (chain, ctx) = dev_chain_and_ctx(1_900_000_000);
    let victim_escape_marker = escape_root_global_claim_marker(&chain, &Hash32([0x91; 32]));
    let victim_reveal_nf = batch_auction_reveal_nullifier(&chain, &Hash32([0x92; 32]));
    let victim_opened = crate::opened_marker(&Hash32([0x93; 32]));

    // --- Part 1: `SubmitEraMigrationRevival` with `tx_id == victim_escape_marker` ---
    let alice = SpendingKey::from_seed(&[0x55; 32]);
    let bob = SpendingKey::from_seed(&[0x56; 32]);
    let retired_era: u32 = 1;
    let active_era: u32 = 2;
    let mut retired_tree = NoteTree::new();
    let (spent_note, _) = create_note(&alice.address(), 100, b"sp", &[0x51; 32]).unwrap();
    let (unspent_note, _) = create_note(&alice.address(), 50_000, b"un", &[0x52; 32]).unwrap();
    let spent_local = retired_tree.append(spent_note.commitment()).unwrap() as u32;
    let unspent_local = retired_tree.append(unspent_note.commitment()).unwrap() as u32;
    let spent_global = global_position(retired_era, spent_local);
    let unspent_global = global_position(retired_era, unspent_local);
    let spent_nf = nullifier_global(&spent_note.commitment(), &alice.nk, spent_global).unwrap();
    let unspent_nf =
        nullifier_global(&unspent_note.commitment(), &alice.nk, unspent_global).unwrap();
    let retired_nf_set = RetiredEraNullifierSet::with_depth(16, [&spent_nf]);
    let gap_witness = retired_nf_set.prove_non_membership(&unspent_nf).unwrap();

    let (revived_note, _) = create_note(&bob.address(), 50_000, b"rv", &[0x53; 32]).unwrap();
    let revival_nf = compute_revival_nullifier(&unspent_nf, u64::from(retired_era));
    let revival_nf_hash = Hash32(digest_bytes(&revival_nf));
    let archive_root = Hash32(digest_bytes(&retired_nf_set.root()));
    let mut new_encrypted_note = digest_bytes(&revived_note.commitment()).to_vec();
    new_encrypted_note.extend_from_slice(b"cr01-revival");

    let rev_binding = crate::pq_pool::era_migration_revival_binding(
        &chain,
        &victim_escape_marker,
        retired_era,
        unspent_global,
        &revival_nf_hash,
        &archive_root,
        &new_encrypted_note,
        Amount::ZERO,
    );
    let rev_stmt = EraMigrationRevivalStatement {
        retired_era: u64::from(retired_era),
        active_era: u64::from(active_era),
        retired_era_note_root: retired_tree.root(),
        retired_nullifier_root: retired_nf_set.root(),
        asset_id: Hash32::ZERO,
        revival_nullifier: revival_nf,
        new_commitment: revived_note.commitment(),
        binding: rev_binding,
    };
    let rev_witness = EraMigrationRevivalWitness {
        old_note: unspent_note,
        retired_global_position: unspent_global,
        note_merkle_path: retired_tree.path(u64::from(unspent_local)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
        gap_witness,
        new_note: revived_note,
    };
    let rev_proof = prove_era_migration_revival_pq128(&rev_stmt, &rev_witness, [0x54; 32]).unwrap();
    let rev_req = NodeRpcRequest::SubmitEraMigrationRevival {
        tx_id: victim_escape_marker,
        source_era: retired_era,
        note_position: unspent_global,
        nullifier: revival_nf_hash,
        archive_root,
        revival_proof_bytes: rev_proof.to_bytes(),
        new_encrypted_note,
        fee: Amount::ZERO,
    };

    let mut rev_state = LedgerState::new();
    rev_state.pq_pool_active_era = active_era;
    rev_state.pq_pool_total_notes = u64::from(active_era) << 32;
    rev_state.pq_pool_balance = Amount::from_bits(100_000);
    rev_state
        .retired_era_note_roots
        .insert(retired_era, digest_bytes(&retired_tree.root()));
    rev_state
        .retired_era_nullifier_roots
        .insert(retired_era, archive_root.0);
    let mut rev_direct = rev_state.clone();

    let out_rev = crate::execute(&chain, &rev_req, &rev_state, &ctx).unwrap();
    let resp_rev = apply_outcome(&mut rev_state, out_rev);
    assert!(is_accepted(&resp_rev));
    assert!(
        !rev_state.spent_nullifiers.contains(&victim_escape_marker),
        "CR-01: SubmitEraMigrationRevival MUST NOT poison victim escape_root_global_claim_marker"
    );
    let rev_tx_nf =
        crate::DomainNullifier::era_migration_revival(&chain, &victim_escape_marker).as_hash();
    assert!(rev_state.spent_nullifiers.contains(&rev_tx_nf));

    // Direct apply path matches bit-for-bit and never writes raw `victim_escape_marker`!
    crate::pq_pool::apply_era_migration_revival_request(&chain, &rev_req, &mut rev_direct, &ctx)
        .unwrap();
    assert!(!rev_direct.spent_nullifiers.contains(&victim_escape_marker));
    assert_eq!(
        rev_direct.state_merkle_root(),
        rev_state.state_merkle_root()
    );
    assert_eq!(
        rev_direct.state_commitment_true_384(),
        rev_state.state_commitment_true_384()
    );

    // --- Part 2: `SubmitEmergencyPoolExit` with `tx_id == victim_reveal_nf` and `victim_opened` ---
    let mut state_e = LedgerState::new();
    let recipient_kp = xcr_contracts::keys::account_keypair(&[0x57; 32]);
    let recipient = recipient_kp.address();
    state_e.apply_in_memory(
        WalRecord::UpsertAccount {
            address: recipient,
            public_key: recipient_kp.public_key(),
            state: AccountState::new(Amount::ZERO, Amount::from_credits(100).unwrap()),
        },
        true,
    );
    let sk = SpendingKey::from_seed(&[0x58; 32]);
    let diversifier = [0x59u8; DIVERSIFIER_BYTES];
    let (rpo_note, _) = create_note(
        &sk.diversified_address(diversifier),
        42_000,
        b"e0",
        &[0x5A; 32],
    )
    .unwrap();
    let mut rpo_tree = NoteTree::new();
    let local_idx = rpo_tree.append(rpo_note.commitment()).unwrap() as u32;
    let global_pos = global_position(0, local_idx);
    let rpo_nf = nullifier_global(&rpo_note.commitment(), &sk.nk, global_pos).unwrap();
    let (ask_m31, _) = derive_emergency_m31_keys(&[0x5B; 32]);
    let nk_m31 = derive_rpo_sunset_nk_m31(&rpo_nf, &rpo_note.commitment(), global_pos, 0);
    let owner_m31 = m31_owner_commitment(&ask_m31, &nk_m31);
    let nf_m31 = m31_exit_nullifier(&nk_m31, global_pos, rpo_note.value, &Hash32::ZERO);
    let nf_hash = Hash32(m31_digest_to_bytes(&nf_m31));

    state_e.pq_pool_balance = Amount::from_bits(100_000);
    state_e.locked_contracts_total_bits = 100_000;
    state_e.circulating_supply = Amount::from_bits(100_000);
    state_e.pq_pool_total_notes = 1;
    state_e.pq_pool_active_era = 0;
    state_e
        .pq_pool_roots
        .insert(anchor_key(0, &rpo_tree.root()));
    state_e.apply_in_memory(
        WalRecord::SetPqPoolSunset {
            sunset: PoolSunsetState {
                frozen_rpo_era: 0,
                activated_epoch: EpochId(100),
                frozen_pool_balance_bits: 100_000,
                reason_code: SunsetTrigger::EmergencyTurnstileFreeze as u8,
            },
        },
        true,
    );

    for victim_marker in [victim_reveal_nf, victim_opened] {
        let mut st_wal = state_e.clone();
        let mut st_direct = state_e.clone();
        let binding = crate::pq_pool::emergency_exit_binding(
            &chain,
            &victim_marker,
            0,
            global_pos,
            &nf_hash,
            &recipient,
            Amount::from_bits(u128::from(rpo_note.value)),
            Amount::ZERO,
        );
        let mut stmt = EmergencyExitStatement {
            sunset: TurnstileSunsetCondition {
                trigger: SunsetTrigger::EmergencyTurnstileFreeze,
                sunset_epoch: 100,
                frozen_pool_balance: 100_000,
                frozen_total_notes: 1,
                frozen_rpo_era: 0,
                frozen_rpo_root: rpo_tree.root(),
                frozen_backup_root: [0u8; 48],
            },
            global_position: global_pos,
            value: rpo_note.value,
            asset_id: Hash32::ZERO,
            recipient,
            owner_m31,
            exit_nullifier_m31: nf_m31,
            opening: EmergencyExitOpening::TransparentRpoSunsetOpening {
                ak_rpo: spend_auth_key(&sk.ask),
                nkc_rpo: nullifier_key_commitment(&sk.nk),
                nk_rpo: sk.nk,
                r_rpo: rpo_note.r,
                diversifier,
                note_merkle_path: rpo_tree.path(u64::from(local_idx)).unwrap(),
                spend_nullifier_rpo: rpo_nf,
                ask_auth_proof: Vec::new(),
            },
            binding,
        };
        let ask_auth =
            prove_rpo_sunset_ask_auth(&sk.ask, &stmt, &M31_BACKUP_PARAMS, [0x5C; 32]).unwrap();
        if let EmergencyExitOpening::TransparentRpoSunsetOpening {
            ask_auth_proof: ref mut slot,
            ..
        } = stmt.opening
        {
            *slot = ask_auth;
        }
        let proof =
            prove_emergency_exit(&stmt, &EmergencyExitWitness { ask_m31, nk_m31 }, [0x5D; 32])
                .unwrap();
        let exit_req = NodeRpcRequest::SubmitEmergencyPoolExit {
            tx_id: victim_marker,
            proof_suite_id: PROOF_SUITE_BACKUP_M31_SHAKE256_V1,
            era: 0,
            note_position: global_pos,
            nullifier: nf_hash,
            recipient,
            amount: Amount::from_bits(u128::from(rpo_note.value)),
            fee: Amount::ZERO,
            exit_proof_bytes: crate::pq_pool::encode_emergency_exit_payload(&stmt, &proof).unwrap(),
        };

        let out_exit = crate::execute(&chain, &exit_req, &st_wal, &ctx).unwrap();
        assert!(is_accepted(&apply_outcome(&mut st_wal, out_exit)));
        let expected_exit_nf =
            crate::DomainNullifier::emergency_pool_exit(&chain, &victim_marker).as_hash();
        assert!(st_wal.spent_nullifiers.contains(&expected_exit_nf));
        assert!(
            !st_wal.spent_nullifiers.contains(&victim_marker),
            "CR-01: SubmitEmergencyPoolExit MUST NOT poison victim marker"
        );

        crate::pq_pool::apply_emergency_pool_exit_request(&chain, &exit_req, None, &mut st_direct)
            .unwrap();
        assert!(st_direct.spent_nullifiers.contains(&expected_exit_nf));
        assert!(!st_direct.spent_nullifiers.contains(&victim_marker));
    }
}
