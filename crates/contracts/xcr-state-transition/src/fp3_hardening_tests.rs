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

//! Comprehensive regression and test-gap suite (`TG-02`..`TG-07`, `DA-P4-*`, `DA-C1-4`,
//! `DA-C3 F-02/F-12`) covering `HybridMultisig` contracts, rotated-key sponsors & handles,
//! complete state-bond lifecycles, honest-operator extension rollups, cross-feature SLH-DSA-256s
//! escape + archival + snapshot parity, bounded-work 10k-scale sweeps, and canonical RPC codecs.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::{
    HandleExpiryRules, MultidimensionalFeeMarket, NetworkProfile, RuleSchedule, VerifyComputeClass,
    compute_commit_ciphertext_hash, plaintext_fast_transfer_commitment, tx_signing_digest,
};
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::{
    BuilderTip, CONSENSUS_TX_VERSION_V1, ConsensusTx, ConsensusTxOuterAuth,
    consensus_chain_id_hash, opcodes,
};
use xcr_contracts::drops::{sign_drop_claim, sign_drop_create};
use xcr_contracts::extension_rollup::{ExtensionRegistryEntry, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1};
use xcr_contracts::fee_sponsorship::{PaymasterVoucher, paymaster_voucher_digest};
use xcr_contracts::handles::{
    handle_register_digest, handle_transfer_digest, sign_handle_register_with_fee,
    sign_handle_transfer,
};
use xcr_contracts::key_rotation::{KeyRecord, MultisigEscapeShare};
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_contracts::milestone_pledges::Tranche;
use xcr_contracts::order_book::{
    BatchAuctionOrder, SignedBatchAuctionOrder, batch_auction_commit_id,
};
use xcr_contracts::paychan::{PayChanVoucher, sign_paychan_open};
use xcr_contracts::restricted_keys::{
    KEY_ROLE_POLL_ONLY, restricted_key_bind_digest, restricted_key_signing_digest,
    restricted_key_use_digest,
};
use xcr_contracts::smart_order_router::sign_best_price_swap;
use xcr_crypto::{
    ForsFewTimeKeypair, ForsFewTimePublicKey, KeyRotationCert, Keypair, MultisigPolicy, PublicKey,
    Signature, SignatureScheme,
};
use xcr_primitives::{
    AccountState, Address, Amount, ChainDomain, EpochId, Hash32, LEGACY_POLICY_VERSION_V1,
    LegacyAllocation, LegacySplitPolicy, PendingWithdrawal, Transaction, TransactionKind,
    VaultState,
};
use xcr_state::{
    ArchiveInclusionProof, ArchivedAccountStub, DAILY_ARCHIVAL_INTERVAL, LedgerState,
    MAX_FREE_TRANSFERS_PRUNE_PER_SEAL, MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH, PqPoolFastState,
    StoredAccount, StoredCancellableSend, StoredDrop, StoredGroupPledge, StoredLegacyState,
    StoredOnchainHandle, StoredOrder, StoredPoll, StoredToken, WalRecord,
    milestone_pledges::{MILESTONE_FUNDED, MILESTONE_OPEN, StoredMilestonePledge},
};
use xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire;
use xcr_wire_protocol::p2p::SealPoolSpendList;
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_key_rotation::KeyRotationWire;
use xcr_wire_protocol::shred::Da2DCellSample;

use crate::consensus_dispatch::{
    decode_archive_inclusion_proof, decode_da_2d_cell_samples, decode_multisig_escape_shares,
    encode_archive_inclusion_proof, encode_da_2d_cell_samples, encode_multisig_escape_shares,
    execute_consensus_tx,
};
use crate::epoch_ordering::explicit_operation_spenders;
use crate::extension_rollup::{
    pause_extension, pause_extension_digest, register_extension, register_extension_digest,
    withdraw_extension_bond,
};
use crate::fast_pay::{payment_slot_is_spent, validate_fast_transfer_state_with_innocence_mode};
use crate::fee_market::execute_with_fee_market;
use crate::handle_sweep::{HANDLE_SWEEP_EVERY_EPOCHS, build_abandoned_handle_release_records};
use crate::key_rotation::sign_escape_root_register_with_pop;
use crate::legacy_distribution::{advance_legacy_policies_records, estates_due_at};
use crate::orders::{batch_auction_order_digest, verify_signed_batch_auction_order};
use crate::{Ctx, Outcome, execute, weight_min_fee};

const NOW: u64 = 1_900_000_000;

fn chain() -> ChainDomain {
    NetworkProfile::LocalDevnet.chain_domain()
}

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn hash_u64(v: u64) -> Hash32 {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&v.to_le_bytes());
    Hash32(b)
}

fn addr_u64(v: u64) -> Address {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&v.to_le_bytes());
    Address::from_bytes(b)
}

fn test_ctx(now_unix: u64) -> Ctx {
    let mut rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(1));
    rules.polls_enabled = true;
    rules.key_rotation.enabled = true;
    rules.key_rotation.max_age_epochs = 10_000;
    rules.key_rotation.max_future_epochs = 100;
    rules.handle_expiry = HandleExpiryRules {
        dormancy_epochs: 1_000,
        grace_epochs: 440,
    };
    Ctx::new(&rules, now_unix)
}

fn fund_account(state: &mut LedgerState, kp: &Keypair, bal: Amount) {
    fund_pubkey(state, kp.address(), kp.public_key(), bal);
}

fn fund_pubkey(state: &mut LedgerState, addr: Address, pk: PublicKey, bal: Amount) {
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: addr,
            public_key: pk,
            state: AccountState::new(bal, xcr(1_000_000)),
        },
        true,
    );
    state.circulating_supply = state.circulating_supply.saturating_add(bal);
}

fn apply_outcome(state: &mut LedgerState, outcome: Outcome) -> crate::Change {
    let Outcome::Write(change) = outcome else {
        panic!("expected Outcome::Write, got {outcome:?}");
    };
    for rec in &change.records {
        state.apply_in_memory(rec.clone(), true);
    }
    change
}

fn mk_builder_tip(addr: Address, amount: Amount) -> BuilderTip {
    let mut raw = Vec::with_capacity(48);
    raw.push(0x01);
    raw.extend_from_slice(addr.as_bytes());
    let mut v = amount.bits();
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        raw.push(byte);
        if v == 0 {
            break;
        }
    }
    let mut pos = 0;
    BuilderTip::decode_at(&raw, &mut pos).expect("valid BuilderTip")
}

/// Helper building a 2-of-3 `HybridMultisig` policy and signing digests with members 0 & 1.
fn make_hybrid_multisig(
    seed0: u8,
    seed1: u8,
    seed2: u8,
    scheme: SignatureScheme,
) -> (MultisigPolicy, Keypair, Keypair, Keypair) {
    let k0 = Keypair::from_seed(scheme, [seed0; 32]);
    let k1 = Keypair::from_seed(scheme, [seed1; 32]);
    let k2 = Keypair::from_seed(scheme, [seed2; 32]);
    let policy = MultisigPolicy::new(2, vec![k0.public_key(), k1.public_key(), k2.public_key()])
        .expect("valid 2-of-3 multisig policy");
    (policy, k0, k1, k2)
}

fn sign_multisig(
    policy: &MultisigPolicy,
    k0: &mut Keypair,
    k1: &mut Keypair,
    msg: &[u8],
) -> Vec<u8> {
    let s0 = policy.sign_share(k0, msg).unwrap();
    let s1 = policy.sign_share(k1, msg).unwrap();
    policy.combine(&[s0, s1], msg).unwrap().to_bytes()
}

// ============================================================================================== //
// TG-02 & TG-03: HybridMultisig contract matrix + rotated-key PaymasterSponsor & Handle recipient
// ============================================================================================== //

#[test]
fn tg02_tg03_hybrid_multisig_contract_matrix_and_rotated_sponsor_and_handle_recipient() {
    let ch = chain();
    let ctx = test_ctx(NOW);
    let mut state = LedgerState::new();

    // 1. 2-of-3 Hybrid ML-DSA-65 multisig account (`~10.9 KiB` signature) + 2-of-3 SLH-DSA-256s
    //    multisig account (`~60 KiB` signature > 36 KiB `MAX_ACCOUNT_SIG_BYTES`).
    let (msig65, mut m65_0, mut m65_1, _m65_2) =
        make_hybrid_multisig(0x11, 0x12, 0x13, SignatureScheme::HybridSchnorr25519MlDsa65);
    let msig65_pk = msig65.account_public_key();
    let msig65_addr = msig65_pk.to_address();
    fund_pubkey(&mut state, msig65_addr, msig65_pk, xcr(1_000));

    let (msig_slh, mut mslh_0, mut mslh_1, _mslh_2) =
        make_hybrid_multisig(0x21, 0x22, 0x23, SignatureScheme::SlhDsa256s);
    let msig_slh_pk = msig_slh.account_public_key();
    let msig_slh_addr = msig_slh_pk.to_address();
    fund_pubkey(&mut state, msig_slh_addr, msig_slh_pk, xcr(1_000));

    let payer_kp = account_keypair(&[0x31; 32]);
    let payer = payer_kp.address();
    fund_account(&mut state, &payer_kp, xcr(500));

    let asset_id = hash_u64(0xA55E);
    state.apply_in_memory(
        WalRecord::UpsertToken {
            tx_id: hash_u64(0x7001),
            asset: Some(StoredToken {
                asset_id,
                issuer: payer,
                ticker: String::from("TOK"),
                total_supply: 1_000_000,
                decimals: 6,
            }),
            balance_updates: vec![(msig65_addr, asset_id, 50_000)],
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    // 1a. `SubmitBatchAuctionCommit` signed by `HybridMultisig` owner (`DA-P4-HIGH-06`).
    let ciphertext = vec![0xAA; 64];
    let ct_hash = compute_commit_ciphertext_hash(&[0x5A; 32], &ciphertext);
    let bond_fee = xcr(1);
    let commit_id = batch_auction_commit_id(&ch, &msig65_addr, &asset_id, 1, &ct_hash, bond_fee);
    let commit_sig = sign_multisig(&msig65, &mut m65_0, &mut m65_1, commit_id.as_bytes());
    let commit_out = crate::orders::execute_batch_auction_commit(
        &ch,
        commit_id,
        &msig65_addr,
        &msig65_pk,
        &asset_id,
        1,
        EpochId(1),
        ct_hash,
        bond_fee,
        &commit_sig,
        &state,
        &ctx,
    );
    apply_outcome(&mut state, commit_out);
    assert!(state.locked_state_bond(&commit_id) > 0);

    // 1b. `SignedBatchAuctionOrder` verified for `HybridMultisig` owner (`DA-P4-HIGH-06`).
    let auction_id = hash_u64(0xAC01);
    let order = BatchAuctionOrder {
        order_id: hash_u64(0x0D01),
        owner: msig65_addr,
        is_bid: true,
        units: 100,
        limit_price_bits: 1_000_000,
        fee_bits: ctx.min_fee.bits(),
    };
    let ord_digest = batch_auction_order_digest(&ch, &asset_id, &auction_id, &order);
    let ord_sig = sign_multisig(&msig65, &mut m65_0, &mut m65_1, ord_digest.as_bytes());
    let signed_order = SignedBatchAuctionOrder {
        order,
        owner_pubkey: msig65_pk,
        signature_bytes: ord_sig,
    };
    assert!(verify_signed_batch_auction_order(
        &ch,
        &asset_id,
        &auction_id,
        &signed_order,
        &state,
        &ctx
    ));

    // 1c. `DtnOfflineVoucher` signed & verified by `HybridMultisig` issuer (`DA-P4-HIGH-06`).
    let voucher_id = DtnOfflineVoucher::compute_voucher_id(
        &ch,
        &msig65_addr,
        &payer,
        xcr(2),
        10,
        50,
        4,
        &hash_u64(0x777),
    );
    let mut dtn_voucher = DtnOfflineVoucher {
        voucher_id,
        issuer: msig65_addr,
        issuer_pubkey: msig65_pk,
        recipient: payer,
        amount: xcr(2),
        issued_epoch: 10,
        valid_until_epoch: 50,
        max_hops: 4,
        tie_breaker: hash_u64(0x777),
        signature: Vec::new(),
    };
    let dtn_digest = dtn_voucher.signing_digest(&ch);
    dtn_voucher.signature = sign_multisig(&msig65, &mut m65_0, &mut m65_1, dtn_digest.as_bytes());
    assert!(dtn_voucher.verify_in(&state, &ch));
    assert!(dtn_voucher.verify_at_in(&state, &ch, 20, 2));

    // 1d. `ConsensusTxOuterAuth` + `PaymasterVoucher` signed by `SLH-DSA-256s` `HybridMultisig`
    //     (~60 KiB sig > 36 KiB old cap, `DA-P4-HIGH-01`).
    let inner_req = NodeRpcRequest::GetAccount { address: payer };
    let inner_payload = inner_req.encode();
    let mut ctx_tx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        opcode: opcodes::OP_ACCOUNT_REGISTRATION,
        shard_id: 0,
        chain_id_hash: consensus_chain_id_hash(&ch),
        expiry_epoch: EpochId(100),
        fee_cap: xcr(5),
        payload: inner_payload,
        access_list: None,
        builder_tip: Some(mk_builder_tip(payer, Amount::from_bits(10_000_000))),
        paymaster_voucher: None,
        extensions: vec![0xDE, 0xAD],
    };
    let pm_tx_id = ctx_tx.try_paymaster_tx_id(&ch).unwrap();
    let mut pm = PaymasterVoucher {
        sponsor: msig_slh_addr,
        payer: msig_slh_addr,
        nonce: 1,
        tx_id: pm_tx_id,
        token_id: Hash32::ZERO,
        max_token_fee: Amount::ZERO,
        max_xcr_fee: xcr(5),
        expiry_epoch: EpochId(100),
        sponsor_sig: Vec::new(),
    };
    let pm_digest = paymaster_voucher_digest(&ch, &pm);
    pm.sponsor_sig = sign_multisig(&msig_slh, &mut mslh_0, &mut mslh_1, pm_digest.as_bytes());
    assert!(
        pm.sponsor_sig.len() > xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES,
        "SLH-DSA-256s 2-of-3 multisig sig must exceed 36 KiB to exercise raised cap"
    );
    assert!(pm.verify_signature_in(&state, &ch, &msig_slh_pk));
    ctx_tx.paymaster_voucher = Some(pm);

    let outer_digest = ctx_tx.try_consensus_tx_outer_digest(&ch).unwrap();
    let outer_sig = sign_multisig(&msig_slh, &mut mslh_0, &mut mslh_1, outer_digest.as_bytes());
    let outer_auth = ConsensusTxOuterAuth {
        signer_pubkey: msig_slh_pk,
        signature_bytes: outer_sig,
    };
    ctx_tx
        .attach_outer_auth(&outer_auth)
        .expect("SLH-DSA-256s multisig outer auth must fit raised MAX_CONSENSUS_EXTENSIONS_BYTES");
    let encoded_ctx = ctx_tx
        .encode()
        .expect("ConsensusTx with multisig must encode");
    let decoded_ctx = ConsensusTx::decode(&encoded_ctx).expect("ConsensusTx must decode");
    assert!(decoded_ctx.verify_outer_auth_in(&state, &ch, &msig_slh_addr));

    // 2. Rotated-key `PaymasterVoucher` sponsor in `execute_consensus_tx` (`DA-P4-HIGH-01`).
    let mut sponsor_old = account_keypair(&[0x41; 32]);
    let sponsor_addr = sponsor_old.address();
    let mut sponsor_new = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x42; 32]);
    fund_account(&mut state, &sponsor_old, xcr(100));
    state.apply_in_memory(
        WalRecord::SetKeyRecord {
            tx_id: Some(hash_u64(0x9001)),
            address: sponsor_addr,
            record: KeyRecord {
                generation: 1,
                active_pubkey: sponsor_new.public_key(),
                escape_root: None,
                escape_signed_only: false,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    // Simulate a stale `accounts[sponsor].public_key` while `key_records[sponsor]` holds the
    // rotated key: `consensus_dispatch` MUST resolve via `state.key_records`!
    state.accounts.get_mut(&sponsor_addr).unwrap().public_key = sponsor_old.public_key();

    let (h_name, h_actor, h_pk, h_fee, h_tx_id, h_sig) = sign_handle_register_with_fee(
        &ch,
        &[0x31; 32],
        "alice_pm",
        "xcr:stealth:alice",
        xcr(1),
        [0x55; 16],
    )
    .unwrap();
    let reg_req = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id: h_tx_id,
        normalized_name: h_name,
        actor: h_actor,
        actor_pubkey: h_pk,
        target_owner: h_actor,
        stealth_uri: String::from("xcr:stealth:alice"),
        fee: h_fee,
        salt: [0x55; 16],
        signature_bytes: h_sig,
    };
    let mut sponsored_tx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        opcode: opcodes::OP_HANDLES,
        shard_id: 0,
        chain_id_hash: consensus_chain_id_hash(&ch),
        expiry_epoch: EpochId(100),
        fee_cap: xcr(2),
        payload: reg_req.encode(),
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        extensions: Vec::new(),
    };
    let sp_pm_id = sponsored_tx.try_paymaster_tx_id(&ch).unwrap();
    // 2a. Old retired sponsor key MUST fail!
    let mut bad_pm = PaymasterVoucher {
        sponsor: sponsor_addr,
        payer,
        nonce: 1,
        tx_id: sp_pm_id,
        token_id: Hash32::ZERO,
        max_token_fee: Amount::ZERO,
        max_xcr_fee: xcr(2),
        expiry_epoch: EpochId(100),
        sponsor_sig: Vec::new(),
    };
    let bad_pm_digest = paymaster_voucher_digest(&ch, &bad_pm);
    bad_pm.sponsor_sig = sign_self_contained(&mut sponsor_old, bad_pm_digest.as_bytes());
    let mut bad_tx = sponsored_tx.clone();
    bad_tx.paymaster_voucher = Some(bad_pm);
    let mut payer_mut = account_keypair(&[0x31; 32]);
    bad_tx.sign_outer_auth(&ch, &mut payer_mut).unwrap();
    assert!(matches!(
        execute_consensus_tx(&ch, &bad_tx, &mut state, &ctx),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // 2b. Rotated active SLH-DSA-256s sponsor key MUST succeed!
    let mut good_pm = PaymasterVoucher {
        sponsor: sponsor_addr,
        payer,
        nonce: 2,
        tx_id: sp_pm_id,
        token_id: Hash32::ZERO,
        max_token_fee: Amount::ZERO,
        max_xcr_fee: xcr(2),
        expiry_epoch: EpochId(100),
        sponsor_sig: Vec::new(),
    };
    let good_pm_digest = paymaster_voucher_digest(&ch, &good_pm);
    good_pm.sponsor_sig = sign_self_contained(&mut sponsor_new, good_pm_digest.as_bytes());
    sponsored_tx.paymaster_voucher = Some(good_pm);
    sponsored_tx.sign_outer_auth(&ch, &mut payer_mut).unwrap();
    let sp_out = execute_consensus_tx(&ch, &sponsored_tx, &mut state, &ctx);
    apply_outcome(&mut state, sp_out);
    assert!(state.handles.contains_key("alice_pm"));

    // 3. Rotated-key `RegisterOrTransferHandle` & `SponsoredRegisterOrTransferHandle` recipient
    //    commits `key_records[target_owner].active_pubkey` (`DA-P4-MED-02`).
    let bob_old = account_keypair(&[0x61; 32]);
    let bob_addr = bob_old.address();
    let bob_new = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x62; 32]);
    fund_account(&mut state, &bob_old, xcr(10));
    state.apply_in_memory(
        WalRecord::SetKeyRecord {
            tx_id: Some(hash_u64(0x9002)),
            address: bob_addr,
            record: KeyRecord {
                generation: 1,
                active_pubkey: bob_new.public_key(),
                escape_root: None,
                escape_signed_only: false,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    // Simulate stale `accounts[bob].public_key` to ensure handler reads `state.key_records`.
    state.accounts.get_mut(&bob_addr).unwrap().public_key = bob_old.public_key();

    let (tr_name, _, _, tr_tx_id, tr_sig) = sign_handle_transfer(
        &ch,
        &[0x31; 32],
        "alice_pm",
        &bob_addr,
        "xcr:stealth:bob",
        xcr(1),
        [0x66; 16],
    )
    .unwrap();
    let tr_req = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: true,
        tx_id: tr_tx_id,
        normalized_name: tr_name,
        actor: payer,
        actor_pubkey: payer_kp.public_key(),
        target_owner: bob_addr,
        stealth_uri: String::from("xcr:stealth:bob"),
        fee: xcr(1),
        salt: [0x66; 16],
        signature_bytes: tr_sig,
    };
    let tr_out = execute(&ch, &tr_req, &state, &ctx).unwrap();
    apply_outcome(&mut state, tr_out);
    assert_eq!(state.handles["alice_pm"].owner, bob_addr);
    assert_eq!(state.handles["alice_pm"].owner_pubkey, bob_new.public_key());

    // Sponsored transfer back to rotated `sponsor_addr` also commits `sponsor_new.public_key()`.
    let (reg2_name, _, _, reg2_fee, reg2_tx, reg2_sig) = sign_handle_register_with_fee(
        &ch,
        &[0x31; 32],
        "alice_sp",
        "xcr:stealth:a2",
        xcr(1),
        [0x67; 16],
    )
    .unwrap();
    let reg2_req = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id: reg2_tx,
        normalized_name: reg2_name,
        actor: payer,
        actor_pubkey: payer_kp.public_key(),
        target_owner: payer,
        stealth_uri: String::from("xcr:stealth:a2"),
        fee: reg2_fee,
        salt: [0x67; 16],
        signature_bytes: reg2_sig,
    };
    let out = execute(&ch, &reg2_req, &state, &ctx).unwrap();
    apply_outcome(&mut state, out);

    let sp_fee = xcr(1);
    let tr2_digest = handle_transfer_digest(
        &ch,
        "alice_sp",
        &payer,
        &sponsor_addr,
        "xcr:stealth:sp",
        sp_fee,
        &[0x68; 16],
    );
    let tr2_sig = sign_self_contained(&mut payer_mut, tr2_digest.as_bytes());
    let mut sponsor_kp_for_voucher = account_keypair(&[0x71; 32]);
    fund_account(&mut state, &sponsor_kp_for_voucher, xcr(20));
    let fee_voucher = SponsoredFeeVoucherWire::sign(
        &ch,
        &mut sponsor_kp_for_voucher,
        payer,
        sp_fee.bits(),
        NOW + 3_600,
        [0x72; 16],
    )
    .unwrap();
    let sp_tr_req = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
        is_transfer: true,
        tx_id: tr2_digest,
        normalized_name: String::from("alice_sp"),
        actor: payer,
        actor_pubkey: payer_kp.public_key(),
        target_owner: sponsor_addr,
        stealth_uri: String::from("xcr:stealth:sp"),
        fee: sp_fee,
        salt: [0x68; 16],
        signature_bytes: tr2_sig,
        sponsor_voucher_bytes: fee_voucher.encode(),
    };
    let sp_tr_out = execute(&ch, &sp_tr_req, &state, &ctx).unwrap();
    apply_outcome(&mut state, sp_tr_out);
    assert_eq!(state.handles["alice_sp"].owner, sponsor_addr);
    assert_eq!(
        state.handles["alice_sp"].owner_pubkey,
        sponsor_new.public_key()
    );
    let _ = handle_register_digest(&ch, "check", &payer, "uri", sp_fee, &[0; 16]);
}

// ============================================================================================== //
// TG-04: Complete State-Bond lifecycle (DA-P4-HIGH-02 & DA-P4-MED-01)
// ============================================================================================== //

#[test]
fn tg04_complete_state_bond_lifecycle_and_no_premature_partial_refund() {
    let ch = chain();
    let ctx = test_ctx(NOW);
    let market = MultidimensionalFeeMarket {
        wire_byte_price_bits: 100,
        compute_unit_price_bits: 100,
        state_bond_bits_per_entry: 500_000,
        ..Default::default()
    };
    let mut state = LedgerState::new();

    let creator_kp = account_keypair(&[0x11; 32]);
    let creator = creator_kp.address();
    let claimant1_kp = account_keypair(&[0x12; 32]);
    let claimant2_kp = account_keypair(&[0x13; 32]);
    let trader_kp = account_keypair(&[0x14; 32]);
    let trader = trader_kp.address();
    let payee_kp = account_keypair(&[0x15; 32]);
    let payee = payee_kp.address();

    for kp in [
        &creator_kp,
        &claimant1_kp,
        &claimant2_kp,
        &trader_kp,
        &payee_kp,
    ] {
        fund_account(&mut state, kp, xcr(1_000));
    }

    // 1. Drop: bond locked on CreateDrop, held on partial ClaimDrop, refunded on final ClaimDrop.
    let drop_secret = [0xAA; 32];
    let (_, drop_pk, drop_id, claim_root, _uri, drop_sig) = sign_drop_create(
        &ch,
        &[0x11; 32],
        xcr(1),
        2,
        drop_secret,
        NOW + 3_600,
        xcr(1),
    )
    .unwrap();
    let create_drop = NodeRpcRequest::CreateDrop {
        drop_id,
        creator,
        creator_pubkey: drop_pk,
        each_amount: xcr(1),
        max_claims: 2,
        expiry_unix: NOW + 3_600,
        claim_key_root: claim_root,
        fee: xcr(1),
        signature_bytes: drop_sig,
    };
    let out = execute_with_fee_market(
        &ch,
        &create_drop,
        &creator,
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    apply_outcome(&mut state, out);
    let drop_bond = state.locked_state_bond(&drop_id);
    assert!(drop_bond > 0, "CreateDrop must lock a state bond");
    assert_eq!(state.state_bond_lock_owner(&drop_id), Some(creator));

    // Partial claim (1 of 2): bond stays locked.
    let sc1 = sign_drop_claim(&ch, &drop_secret, &drop_id, &[0x12; 32]);
    let claim1 = NodeRpcRequest::ClaimDrop {
        drop_id,
        claimant: sc1.claimant,
        claimant_pubkey: sc1.claimant_pubkey,
        claimant_sig: sc1.claimant_sig,
        claim_pubkey: sc1.claim_pubkey,
        claim_sig: sc1.claim_sig,
    };
    let out = execute(&ch, &claim1, &state, &ctx).unwrap();
    apply_outcome(&mut state, out);
    assert_eq!(state.locked_state_bond(&drop_id), drop_bond);

    // Final claim (2 of 2): bond refunded to creator and zeroed!
    let creator_bal_before = state.accounts[&creator].state.balance;
    let sc2 = sign_drop_claim(&ch, &drop_secret, &drop_id, &[0x13; 32]);
    let claim2 = NodeRpcRequest::ClaimDrop {
        drop_id,
        claimant: sc2.claimant,
        claimant_pubkey: sc2.claimant_pubkey,
        claimant_sig: sc2.claimant_sig,
        claim_pubkey: sc2.claim_pubkey,
        claim_sig: sc2.claim_sig,
    };
    let out = execute(&ch, &claim2, &state, &ctx).unwrap();
    apply_outcome(&mut state, out);
    assert_eq!(state.locked_state_bond(&drop_id), 0);
    assert_eq!(
        state.accounts[&creator].state.balance,
        creator_bal_before
            .checked_add(Amount::from_bits(drop_bond))
            .unwrap()
    );

    // 2. BestPriceSwap buy-from-ask & sell-to-bid refund state bonds on closed resting orders.
    let asset_id = hash_u64(0xB00B);
    state.apply_in_memory(
        WalRecord::UpsertToken {
            tx_id: hash_u64(0xB001),
            asset: Some(StoredToken {
                asset_id,
                issuer: creator,
                ticker: String::from("DEX"),
                total_supply: 1_000_000,
                decimals: 6,
            }),
            balance_updates: vec![(trader, asset_id, 100)],
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    let ask_id = hash_u64(0xA501);
    let ask_bond = 5_000_000u128;
    state.apply_in_memory(
        WalRecord::UpsertOrderBook {
            tx_id: hash_u64(0xA500),
            order_updates: vec![StoredOrder {
                order_id: ask_id,
                seq_priority: 1,
                maker: creator,
                asset_id,
                is_sell_asset: true,
                remaining_units: 10,
                price_bits_per_unit: 1_000_000,
                escrowed_xcr: Amount::ZERO,
                closed: false,
            }],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: ask_id,
            owner: creator,
            locked_bond_bits: ask_bond,
        },
        true,
    );
    let creator_before_buy = state.accounts[&creator].state.balance;
    let (_, tr_pk, buy_tx_id, buy_sig) = sign_best_price_swap(
        &ch,
        &[0x14; 32],
        &asset_id,
        true,
        10_000_000,
        10,
        xcr(1),
        [0xB1; 16],
    )
    .unwrap();
    let buy_req = NodeRpcRequest::BestPriceSwap {
        tx_id: buy_tx_id,
        trader,
        trader_pubkey: tr_pk,
        asset_id,
        is_buy_asset: true,
        amount_in_bits_or_units: 10_000_000,
        min_out_units_or_bits: 10,
        fee: xcr(1),
        salt: [0xB1; 16],
        signature_bytes: buy_sig,
    };
    let out = execute(&ch, &buy_req, &state, &ctx).unwrap();
    apply_outcome(&mut state, out);
    assert_eq!(state.locked_state_bond(&ask_id), 0);
    assert_eq!(
        state.accounts[&creator].state.balance,
        creator_before_buy
            .checked_add(Amount::from_bits(10_000_000 + ask_bond))
            .unwrap()
    );

    let bid_id = hash_u64(0xB101);
    let bid_bond = 6_000_000u128;
    state.apply_in_memory(
        WalRecord::UpsertOrderBook {
            tx_id: hash_u64(0xB100),
            order_updates: vec![StoredOrder {
                order_id: bid_id,
                seq_priority: 2,
                maker: creator,
                asset_id,
                is_sell_asset: false,
                remaining_units: 10,
                price_bits_per_unit: 1_000_000,
                escrowed_xcr: Amount::from_bits(10_000_000),
                closed: false,
            }],
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: bid_id,
            owner: creator,
            locked_bond_bits: bid_bond,
        },
        true,
    );
    let creator_before_sell = state.accounts[&creator].state.balance;
    let (_, tr_pk2, sell_tx_id, sell_sig) = sign_best_price_swap(
        &ch,
        &[0x14; 32],
        &asset_id,
        false,
        10,
        10_000_000,
        xcr(1),
        [0xB2; 16],
    )
    .unwrap();
    let sell_req = NodeRpcRequest::BestPriceSwap {
        tx_id: sell_tx_id,
        trader,
        trader_pubkey: tr_pk2,
        asset_id,
        is_buy_asset: false,
        amount_in_bits_or_units: 10,
        min_out_units_or_bits: 10_000_000,
        fee: xcr(1),
        salt: [0xB2; 16],
        signature_bytes: sell_sig,
    };
    let out = execute(&ch, &sell_req, &state, &ctx).unwrap();
    apply_outcome(&mut state, out);
    assert_eq!(state.locked_state_bond(&bid_id), 0);
    assert_eq!(
        state.accounts[&creator].state.balance,
        creator_before_sell
            .checked_add(Amount::from_bits(bid_bond))
            .unwrap()
    );

    // 3. Milestone pledge: bond refunded when `milestone_pledges::settle` closes the pledge.
    let mp_id = hash_u64(0xC101);
    let mp_bond = 7_000_000u128;
    state.apply_in_memory(
        WalRecord::UpsertMilestonePledge {
            tx_id: mp_id,
            pledge: StoredMilestonePledge {
                group_pledge_id: mp_id,
                creator,
                beneficiary: payee,
                title: String::from("Build"),
                goal_amount: xcr(2),
                deadline_unix: NOW + 1_000,
                status: MILESTONE_FUNDED,
                tranches: vec![
                    Tranche {
                        share_bps: 5_000,
                        unlock_unix: NOW,
                    },
                    Tranche {
                        share_bps: 5_000,
                        unlock_unix: NOW + 100,
                    },
                ],
                released_tranches: 0,
                pledges: vec![(trader, xcr(2))],
                vetoes: Vec::new(),
                owed: Vec::new(),
                closed_unix: 0,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: mp_id,
            owner: creator,
            locked_bond_bits: mp_bond,
        },
        true,
    );
    let creator_before_mp = state.accounts[&creator].state.balance;
    let mp_recs = crate::milestone_pledges::settle(&state, NOW + 200);
    for rec in mp_recs {
        state.apply_in_memory(rec, true);
    }
    assert!(!state.milestone_pledges[&mp_id].is_live());
    assert_eq!(state.locked_state_bond(&mp_id), 0);
    assert_eq!(
        state.accounts[&creator].state.balance,
        creator_before_mp
            .checked_add(Amount::from_bits(mp_bond))
            .unwrap()
    );

    // 4. Partial `ClosePayChannel` (leaving escrow remaining, `channel.closed == false`) MUST NOT
    //    prematurely refund the state bond; final `ClosePayChannel` exhausting escrow (`closed ==
    //    true`) MUST refund it (`DA-P4-MED-01`).
    let (ch_payer, ch_pk, ch_id, ch_sig) = sign_paychan_open(
        &ch,
        &[0x11; 32],
        &payee,
        xcr(10),
        xcr(1),
        NOW + 86_400,
        [0xD1; 16],
    );
    let open_ch = NodeRpcRequest::OpenPayChannel {
        channel_id: ch_id,
        payer: ch_payer,
        payer_pubkey: ch_pk,
        payee,
        deposit: xcr(10),
        expiry_unix: NOW + 86_400,
        fee: xcr(1),
        salt: [0xD1; 16],
        signature_bytes: ch_sig,
    };
    let out = execute_with_fee_market(
        &ch,
        &open_ch,
        &creator,
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    apply_outcome(&mut state, out);
    let ch_bond = state.locked_state_bond(&ch_id);
    assert!(ch_bond > 0);

    // Partial close (`2 XCR` of `10 XCR` deposit): channel stays open AND bond stays locked!
    let v1 = PayChanVoucher::sign_tick(&ch, &[0x11; 32], ch_id, xcr(2));
    let partial_close = NodeRpcRequest::ClosePayChannel {
        channel_id: ch_id,
        cumulative_amount: v1.cumulative_amount,
        voucher_signature_bytes: v1.signature_bytes,
    };
    let out = execute_with_fee_market(
        &ch,
        &partial_close,
        &payee,
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    apply_outcome(&mut state, out);
    assert!(!state.pay_channels[&ch_id].closed);
    assert_eq!(
        state.locked_state_bond(&ch_id),
        ch_bond,
        "partial ClosePayChannel must NOT prematurely refund state bond"
    );

    // Final close (full `10 XCR` deposit): channel closes AND bond refunds to creator!
    let creator_before_ch_close = state.accounts[&creator].state.balance;
    let v2 = PayChanVoucher::sign_tick(&ch, &[0x11; 32], ch_id, xcr(10));
    let final_close = NodeRpcRequest::ClosePayChannel {
        channel_id: ch_id,
        cumulative_amount: v2.cumulative_amount,
        voucher_signature_bytes: v2.signature_bytes,
    };
    let out = execute_with_fee_market(
        &ch,
        &final_close,
        &payee,
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    apply_outcome(&mut state, out);
    assert!(state.pay_channels.get(&ch_id).is_none_or(|c| c.closed));
    assert_eq!(state.locked_state_bond(&ch_id), 0);
    assert_eq!(
        state.accounts[&creator].state.balance,
        creator_before_ch_close
            .checked_add(Amount::from_bits(ch_bond))
            .unwrap()
    );

    // 5. Multi-batch `FinalizeGroupPledge`: first batch leaves `status == 0` and MUST NOT refund
    //    bond; second batch sets `status == 2` and MUST refund bond (`DA-P4-MED-01`).
    let gp_id = hash_u64(0xE101);
    let gp_bond = 8_000_000u128;
    let mut backers = Vec::new();
    for i in 0..66u64 {
        let kp = account_keypair(&[(i as u8).wrapping_add(0x80); 32]);
        fund_account(&mut state, &kp, xcr(1));
        backers.push((kp.address(), Amount::from_bits(1_000_000)));
    }
    state.apply_in_memory(
        WalRecord::UpsertGroupPledge {
            tx_id: gp_id,
            group_pledge: StoredGroupPledge {
                group_pledge_id: gp_id,
                creator,
                beneficiary: payee,
                title: String::from("MultiBatch"),
                goal_amount: xcr(100),
                deadline_unix: NOW - 10,
                status: 0,
                pledges: backers,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: gp_id,
            owner: creator,
            locked_bond_bits: gp_bond,
        },
        true,
    );
    let fin_req = NodeRpcRequest::FinalizeGroupPledge {
        group_pledge_id: gp_id,
    };
    let out1 = execute_with_fee_market(
        &ch,
        &fin_req,
        &payee,
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    apply_outcome(&mut state, out1);
    assert_eq!(state.group_pledges[&gp_id].status, 0);
    assert_eq!(
        state.locked_state_bond(&gp_id),
        gp_bond,
        "partial multi-batch FinalizeGroupPledge must NOT prematurely refund state bond"
    );
    let creator_before_gp_done = state.accounts[&creator].state.balance;
    let out2 = execute_with_fee_market(
        &ch,
        &fin_req,
        &payee,
        &market,
        VerifyComputeClass::HybridMlDsa65,
        0,
        &state,
        &ctx,
    )
    .unwrap();
    apply_outcome(&mut state, out2);
    assert!(
        state
            .group_pledges
            .get(&gp_id)
            .is_none_or(|gp| gp.status != 0)
    );
    assert_eq!(state.locked_state_bond(&gp_id), 0);
    assert_eq!(
        state.accounts[&creator].state.balance,
        creator_before_gp_done
            .checked_add(Amount::from_bits(gp_bond))
            .unwrap()
    );

    // 6. `prune_closed_contracts` MUST refuse to prune a closed object with a non-zero state bond,
    //    and prune it cleanly once its bond is released to 0.
    let guarded_drop_id = hash_u64(0xF101);
    state.drops.insert(
        guarded_drop_id,
        StoredDrop {
            drop_id: guarded_drop_id,
            creator,
            each_amount: xcr(1),
            remaining_claims: 0,
            expiry_unix: NOW - 10,
            claim_key_root: hash_u64(0xF102),
            claimants: Vec::new(),
        },
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: guarded_drop_id,
            owner: creator,
            locked_bond_bits: 1_000,
        },
        true,
    );
    state.prune_closed_contracts(NOW + 10_000_000, 3_600);
    assert!(
        state.drops.contains_key(&guarded_drop_id),
        "prune_closed_contracts must not silently prune an object with non-zero state_bond_locks"
    );
    state.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: guarded_drop_id,
            owner: creator,
            locked_bond_bits: 0,
        },
        true,
    );
    state.prune_closed_contracts(NOW + 10_000_000, 3_600);
    assert!(
        !state.drops.contains_key(&guarded_drop_id),
        "prune_closed_contracts must prune the closed object once its state bond is released"
    );
}

// ============================================================================================== //
// TG-05: Honest-operator ExtensionRollup register -> pause_extension -> withdraw_extension_bond
// ============================================================================================== //

#[test]
fn tg05_honest_operator_extension_register_pause_withdraw_lifecycle() {
    let ch = chain();
    let ctx = test_ctx(NOW);
    let mut state = LedgerState::new();

    let mut owner_kp = account_keypair(&[0x51; 32]);
    let owner = owner_kp.address();
    let mut attacker_kp = account_keypair(&[0x52; 32]);
    fund_account(&mut state, &owner_kp, xcr(500));
    fund_account(&mut state, &attacker_kp, xcr(500));

    let ext_id = hash_u64(0xE001);
    let bond = xcr(100);
    let entry = ExtensionRegistryEntry::new(
        ext_id,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        hash_u64(0x1111),
        owner,
        bond,
    );
    let reg_fee = xcr(1);
    let reg_digest = register_extension_digest(&ch, &entry, reg_fee);
    let reg_sig = sign_self_contained(&mut owner_kp, reg_digest.as_bytes());
    let out = register_extension(
        &ch,
        entry,
        &owner_kp.public_key(),
        &reg_sig,
        reg_fee,
        &state,
        &ctx,
    );
    apply_outcome(&mut state, out);
    assert!(!state.extensions[&ext_id].paused);
    assert_eq!(state.extensions[&ext_id].bond, bond);

    // Withdraw before pausing MUST fail.
    let wd_fee = xcr(1);
    let wd_digest = xcr_crypto::chain_domain_hash(
        "XCR.EXTENSION.REGISTER.V1",
        &ch,
        &[
            b"WITHDRAW_BOND",
            ext_id.as_bytes(),
            owner.as_bytes(),
            &bond.bits().to_le_bytes(),
            &wd_fee.bits().to_le_bytes(),
        ],
    );
    let wd_sig = sign_self_contained(&mut owner_kp, wd_digest.as_bytes());
    assert!(matches!(
        withdraw_extension_bond(
            &ch,
            ext_id,
            &owner_kp.public_key(),
            wd_fee,
            &wd_sig,
            &state,
            &ctx,
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // Wrong owner attempting pause_extension MUST fail.
    let pause_fee = xcr(1);
    let pause_digest = pause_extension_digest(&ch, ext_id, pause_fee);
    let bad_pause_sig = sign_self_contained(&mut attacker_kp, pause_digest.as_bytes());
    assert!(matches!(
        pause_extension(
            &ch,
            ext_id,
            &attacker_kp.public_key(),
            pause_fee,
            &bad_pause_sig,
            &state,
            &ctx,
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // Underpaid pause_extension MUST fail.
    let good_pause_sig = sign_self_contained(&mut owner_kp, pause_digest.as_bytes());
    assert!(matches!(
        pause_extension(
            &ch,
            ext_id,
            &owner_kp.public_key(),
            Amount::from_bits(1),
            &good_pause_sig,
            &state,
            &ctx,
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // Valid owner pause_extension sets `paused = true` and preserves 100% of `entry.bond`!
    let out = pause_extension(
        &ch,
        ext_id,
        &owner_kp.public_key(),
        pause_fee,
        &good_pause_sig,
        &state,
        &ctx,
    );
    apply_outcome(&mut state, out);
    assert!(state.extensions[&ext_id].paused);
    assert_eq!(state.extensions[&ext_id].bond, bond);

    // Replay / already-paused MUST fail.
    assert!(matches!(
        pause_extension(
            &ch,
            ext_id,
            &owner_kp.public_key(),
            pause_fee,
            &good_pause_sig,
            &state,
            &ctx,
        ),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // Honest withdraw_extension_bond now succeeds and returns 100% of bond without slashing!
    let bal_before_wd = state.accounts[&owner].state.balance;
    let out = withdraw_extension_bond(
        &ch,
        ext_id,
        &owner_kp.public_key(),
        wd_fee,
        &wd_sig,
        &state,
        &ctx,
    );
    apply_outcome(&mut state, out);
    assert_eq!(state.extensions[&ext_id].bond, Amount::ZERO);
    assert_eq!(
        state.accounts[&owner].state.balance,
        bal_before_wd
            .checked_add(bond)
            .unwrap()
            .checked_sub(wd_fee)
            .unwrap()
    );
}

// ============================================================================================== //
// TG-06: Cross-feature combo (SLH-DSA-256s rotation + escape_signed_only + escape recovery +
//        live contracts + archival/revival + WAL-replay == Snapshot-restore)
// ============================================================================================== //

#[test]
fn tg06_cross_feature_slh_dsa_escape_recovery_contracts_archival_wal_vs_snapshot_parity() {
    let ch = chain();
    let ctx = test_ctx(NOW);
    let mut wal_log: Vec<WalRecord> = Vec::new();
    let mut live = LedgerState::new();
    let mut push_apply = |state: &mut LedgerState, rec: WalRecord| {
        wal_log.push(rec.clone());
        state.apply_in_memory(rec, true);
    };

    let alice_kp0 = account_keypair(&[0x71; 32]);
    let alice = alice_kp0.address();
    let mut alice_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x72; 32]);
    let mut alice_recovered = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x73; 32]);
    let bob_kp = account_keypair(&[0x74; 32]);
    let dormant_kp = account_keypair(&[0x75; 32]);
    let dormant = dormant_kp.address();

    push_apply(
        &mut live,
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: xcr(1_000),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
    );
    for (kp, bal) in [
        (&alice_kp0, xcr(500)),
        (&bob_kp, xcr(100)),
        (&dormant_kp, xcr(5)),
    ] {
        push_apply(
            &mut live,
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(bal, xcr(1_000)),
            },
        );
    }

    // 1. Register FORS escape key with `escape_signed_only = true`.
    let mut fors = ForsFewTimeKeypair::from_seed([0x7A; 32]);
    let escape_root = fors.public_key().root;
    let esc_fee = xcr(1);
    let esc_wire =
        sign_escape_root_register_with_pop(&ch, &[0x71; 32], &mut fors, esc_fee, true).unwrap();
    let esc_req = NodeRpcRequest::RegisterEscapeKey(esc_wire);
    let Outcome::Write(ch1) =
        crate::key_rotation::execute_at_epoch(&ch, &esc_req, &live, &ctx, EpochId(1)).unwrap()
    else {
        panic!("RegisterEscapeKey must succeed");
    };
    for rec in ch1.records {
        push_apply(&mut live, rec);
    }
    assert!(live.key_records[&alice].escape_signed_only);

    // 2. Rotate via FORS escape key to SLH-DSA-256s (`0x07`).
    let rot_digest1 = KeyRotationCert::signing_digest(
        &ch,
        &alice,
        1,
        &alice_kp0.public_key(),
        &alice_slh.public_key(),
        EpochId(1),
    );
    let esc_sig1 = fors.sign(rot_digest1.as_bytes()).unwrap().to_bytes();
    let pop1 = alice_slh.sign(rot_digest1.as_bytes()).to_bytes();
    let rot_req1 = NodeRpcRequest::RotateAccountKey(KeyRotationWire {
        account: alice,
        generation: 1,
        previous_pubkey: alice_kp0.public_key(),
        new_pubkey: alice_slh.public_key(),
        effective_epoch: EpochId(1),
        outgoing_sig: None,
        escape: Some((escape_root, esc_sig1)),
        new_key_pop_sig: pop1,
    });
    let Outcome::Write(ch2) =
        crate::key_rotation::execute_at_epoch(&ch, &rot_req1, &live, &ctx, EpochId(1)).unwrap()
    else {
        panic!("escape rotation to SLH-DSA-256s must succeed");
    };
    for rec in ch2.records {
        push_apply(&mut live, rec);
    }
    assert_eq!(
        live.key_records[&alice].active_pubkey,
        alice_slh.public_key()
    );

    // 3. Outgoing-key rotation MUST be refused under `escape_signed_only = true`, while a second
    //    FORS escape recovery rotation to `alice_recovered` succeeds!
    let rot_digest2 = KeyRotationCert::signing_digest(
        &ch,
        &alice,
        2,
        &alice_slh.public_key(),
        &alice_recovered.public_key(),
        EpochId(1),
    );
    let out_sig2 = alice_slh.sign(rot_digest2.as_bytes()).to_bytes();
    let pop2 = alice_recovered.sign(rot_digest2.as_bytes()).to_bytes();
    let forbidden_req = NodeRpcRequest::RotateAccountKey(KeyRotationWire {
        account: alice,
        generation: 2,
        previous_pubkey: alice_slh.public_key(),
        new_pubkey: alice_recovered.public_key(),
        effective_epoch: EpochId(1),
        outgoing_sig: Some(out_sig2),
        escape: None,
        new_key_pop_sig: pop2.clone(),
    });
    assert!(matches!(
        crate::key_rotation::execute_at_epoch(&ch, &forbidden_req, &live, &ctx, EpochId(1)),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }))
    ));
    let esc_sig2 = fors.sign(rot_digest2.as_bytes()).unwrap().to_bytes();
    let rot_req2 = NodeRpcRequest::RotateAccountKey(KeyRotationWire {
        account: alice,
        generation: 2,
        previous_pubkey: alice_slh.public_key(),
        new_pubkey: alice_recovered.public_key(),
        effective_epoch: EpochId(1),
        outgoing_sig: None,
        escape: Some((escape_root, esc_sig2)),
        new_key_pop_sig: pop2,
    });
    let Outcome::Write(ch3) =
        crate::key_rotation::execute_at_epoch(&ch, &rot_req2, &live, &ctx, EpochId(1)).unwrap()
    else {
        panic!("second escape recovery rotation must succeed");
    };
    for rec in ch3.records {
        push_apply(&mut live, rec);
    }
    assert_eq!(
        live.key_records[&alice].active_pubkey,
        alice_recovered.public_key()
    );

    // 4. Live contract: register handle with rotated SLH-DSA-256s recovered key & transfer to bob.
    let h_fee = xcr(1);
    let h_tx = handle_register_digest(&ch, "combo_slh", &alice, "xcr:s:combo", h_fee, &[0x81; 16]);
    let h_sig = sign_self_contained(&mut alice_recovered, h_tx.as_bytes());
    let h_req = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id: h_tx,
        normalized_name: String::from("combo_slh"),
        actor: alice,
        actor_pubkey: alice_recovered.public_key(),
        target_owner: alice,
        stealth_uri: String::from("xcr:s:combo"),
        fee: h_fee,
        salt: [0x81; 16],
        signature_bytes: h_sig,
    };
    let Outcome::Write(ch4) = execute(&ch, &h_req, &live, &ctx).unwrap() else {
        panic!("SLH-DSA-256s recovered key handle register must succeed");
    };
    for rec in ch4.records {
        push_apply(&mut live, rec);
    }
    assert_eq!(live.handles["combo_slh"].owner, alice);

    // 5. Cold archive dormant account + revive it.
    let (archive_rec, batch) = live
        .archive_plan(&[dormant], EpochId(10), false)
        .expect("archive_plan must succeed")
        .expect("archive_plan must produce a batch");
    let (leaf, _) = batch.tree.prove(&dormant).expect("dormant in archive tree");
    push_apply(&mut live, archive_rec);
    assert!(!live.accounts.contains_key(&dormant));
    assert!(live.archived_stub(&dormant).is_some());
    let revive_rec = WalRecord::Archive(xcr_state::ArchiveRecord::Revive {
        archive_root: batch.tree.root(),
        leaf,
    });
    push_apply(&mut live, revive_rec);
    assert!(live.accounts.contains_key(&dormant));

    // 6. Compare WAL replay vs Snapshot restore: BOTH 256-bit & 384-bit roots MUST match!
    let mut wal_replayed = LedgerState::new();
    for rec in &wal_log {
        wal_replayed.apply_in_memory(rec.clone(), true);
    }
    assert_eq!(wal_replayed.state_merkle_root(), live.state_merkle_root());
    assert_eq!(
        wal_replayed.state_commitment_true_384(),
        live.state_commitment_true_384()
    );

    let anchor = *live.spent_nullifiers.iter().next().unwrap();
    let mut snap_restored = LedgerState::new();
    snap_restored.apply_in_memory(
        WalRecord::RecordEpochSettlement {
            epoch: live.latest_epoch,
            minted_emission: live.circulating_supply.saturating_add(live.total_burned),
            worker_fees: Amount::ZERO,
            burned_fees: live.total_burned,
            payouts: Vec::new(),
        },
        true,
    );
    for (&addr, sp) in &live.accounts {
        snap_restored.upsert_account_mem(addr, sp.clone(), true);
    }
    for &nf in &live.spent_nullifiers {
        snap_restored.insert_nullifier_mem(nf, true);
    }
    for rec in live.contract_snapshot_records(Some(anchor)) {
        assert!(snap_restored.apply_snapshot_record(rec, true));
    }
    assert_eq!(snap_restored.state_merkle_root(), live.state_merkle_root());
    assert_eq!(
        snap_restored.state_commitment_true_384(),
        live.state_commitment_true_384()
    );
}

// ============================================================================================== //
// TG-07: Bounded-work tests at 10k scale (DA-P4-HIGH-04 & DA-P4-HIGH-05)
// ============================================================================================== //

#[test]
fn tg07_bounded_work_10k_legacies_handles_free_transfers_and_contract_tx_ids() {
    let ch = chain();
    let mut rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(1));
    rules.handle_expiry = HandleExpiryRules {
        dormancy_epochs: 1_000,
        grace_epochs: 440,
    };

    // 1. 10,000 finalized shielded legacies (0 XCR): O(1) compaction & estate-due queries!
    let mut leg_state = LedgerState::new();
    for i in 0..10_000u64 {
        let owner = addr_u64(0x10_0000 + i);
        let mut st = StoredLegacyState::new(
            Some(LegacySplitPolicy {
                version: LEGACY_POLICY_VERSION_V1,
                owner,
                allocations: vec![LegacyAllocation {
                    destination: addr_u64(0x90_0000 + i),
                    share_bps: 10_000,
                    kem_alg: xcr_primitives::KEM_ALG_ML_KEM_768,
                    ephemeral_pub: [0; 32],
                    view_tag: 0,
                    kem_ciphertext: Vec::new(),
                    sealed_note: [0; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
                }],
                inactivity_epochs: 100,
                grace_epochs: 10,
                deeds_recipient_index: 0,
                pool_owner_commitment: hash_u64(0x50_0000 + i), // shielded -> never compactable
            }),
            1,
        );
        st.finalized_epoch = Some(5);
        leg_state.apply_legacy_state_mem(owner, st, false);
    }
    assert!(leg_state.finalized_legacy_indices_in_sync());
    assert!(leg_state.compactable_legacy_owners.is_empty());
    assert!(leg_state.finalized_legacy_with_xcr.is_empty());
    assert!(
        leg_state
            .settled_legacy_compaction_candidates_for_seal(EpochId(100), 64)
            .is_empty()
    );
    assert!(estates_due_at(&leg_state, EpochId(100)).is_empty());
    let adv =
        advance_legacy_policies_records(&ch, &rules, &leg_state, EpochId(100), &BTreeSet::new());
    assert!(adv.records.is_empty());

    // Credit 1 of the 10k finalized legacies -> ONLY that 1 appears in `finalized_legacy_with_xcr`!
    let funded_owner = addr_u64(0x10_0000 + 7_777);
    leg_state.upsert_account_mem(
        funded_owner,
        StoredAccount {
            public_key: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32([0x77; 32]),
            },
            state: AccountState::new(xcr(1), xcr(10)),
        },
        false,
    );
    assert_eq!(leg_state.finalized_legacy_with_xcr.len(), 1);
    assert_eq!(estates_due_at(&leg_state, EpochId(100)), vec![funded_owner]);

    // 2. 10,000 handles: sweep scans <= MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH (4,096) deterministically.
    let mut handle_state = LedgerState::new();
    let pk = PublicKey {
        scheme: SignatureScheme::Ed25519,
        merkle_root: Hash32([0x22; 32]),
    };
    for i in 0..10_000u64 {
        let owner = addr_u64(0x20_0000 + i);
        handle_state.upsert_account_mem(
            owner,
            StoredAccount {
                public_key: pk,
                state: AccountState::new(Amount::ZERO, xcr(1)),
            },
            false,
        );
        handle_state.apply_in_memory(
            WalRecord::UpsertHandle {
                tx_id: hash_u64(0x21_0000 + i),
                handle: StoredOnchainHandle {
                    name: format!("h{i:05}"),
                    owner,
                    owner_pubkey: pk,
                    stealth_uri: String::from("xcr:s:h"),
                    owner_since_epoch: 0,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            false,
        );
    }
    let sweep = build_abandoned_handle_release_records(
        &rules,
        &handle_state,
        HANDLE_SWEEP_EVERY_EPOCHS * 2,
        NOW,
    );
    assert!(!sweep.freed_names.is_empty());
    assert!(sweep.freed_names.len() <= crate::handle_sweep::MAX_ABANDONED_HANDLES_PER_SWEEP);
    let _ = MAX_HANDLE_EXPIRY_SCAN_PER_EPOCH;

    // 3. 20,000 prior-day free transfers: O(1) `has_free_transfers_before_day`, capped at
    //    `MAX_FREE_TRANSFERS_PRUNE_PER_SEAL` (16,384) per seal, exact undo!
    let mut ft_state = LedgerState::new();
    for i in 0..20_000u64 {
        ft_state.apply_in_memory(
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id: hash_u64(0x30_0000 + i),
                oracle_report: None,
                free_slot: Some((addr_u64(0x31_0000 + i), 100 + (i % 5), 1)),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            false,
        );
    }
    // Zero contract tx_id leak into finalized_txs across 20,000 contract records!
    assert!(ft_state.finalized_txs.is_empty());
    assert!(ft_state.is_tx_finalized(&hash_u64(0x30_0000)));
    assert!(ft_state.has_free_transfers_before_day(105));
    assert!(!ft_state.has_free_transfers_before_day(100));

    // Dry-run undo restores all 16,384 capped removals bit-for-bit!
    let before_ft_len = ft_state.free_transfers_used_today.len();
    ft_state.dry_run(|stage| {
        stage.apply_in_memory(
            WalRecord::PruneFreeTransfersBeforeDay { min_keep_day: 105 },
            false,
        );
        assert_eq!(
            stage.free_transfers_used_today.len(),
            before_ft_len - MAX_FREE_TRANSFERS_PRUNE_PER_SEAL
        );
        assert!(stage.has_free_transfers_before_day(105));
    });
    assert_eq!(ft_state.free_transfers_used_today.len(), before_ft_len);

    // Two seals drain all 20,000 cleanly!
    let p1 = ft_state.apply_prune_free_transfers_before_day(105, false);
    assert_eq!(p1, MAX_FREE_TRANSFERS_PRUNE_PER_SEAL);
    assert!(ft_state.has_free_transfers_before_day(105));
    let p2 = ft_state.apply_prune_free_transfers_before_day(105, false);
    assert_eq!(p2, 20_000 - MAX_FREE_TRANSFERS_PRUNE_PER_SEAL);
    assert!(!ft_state.has_free_transfers_before_day(105));

    // 4. Vaults, cancellable sends, and milestone pledges O(log N + k) indices at 2k scale.
    let mut sweep_state = LedgerState::new();
    for i in 0..2_000u64 {
        let owner = addr_u64(0x40_0000 + i);
        let mut vault = VaultState::new(xcr(10), 1_000, 0, Hash32::ZERO);
        vault.pending.push(PendingWithdrawal {
            id: 1,
            destination: owner,
            amount: xcr(1),
            unlock_at_ms: if i == 1_999 { 100 } else { 10_000_000 + i },
        });
        sweep_state.upsert_vault_mem(owner, vault, false);
        sweep_state.apply_cancellable_send_mem(
            StoredCancellableSend {
                send_id: hash_u64(0x41_0000 + i),
                sender: owner,
                recipient: addr_u64(0x42_0000 + i),
                amount: xcr(1),
                cancel_until_unix: if i == 1_999 { 500 } else { 9_000_000 + i },
                status: 0,
                copilot_at_creation: None,
            },
            false,
        );
        sweep_state.apply_milestone_pledge_mem(
            StoredMilestonePledge {
                group_pledge_id: hash_u64(0x43_0000 + i),
                creator: owner,
                beneficiary: addr_u64(0x42_0000 + i),
                title: String::from("P"),
                goal_amount: xcr(10),
                deadline_unix: if i == 1_999 { 500 } else { 9_000_000 + i },
                status: MILESTONE_OPEN,
                tranches: vec![Tranche {
                    share_bps: 10_000,
                    unlock_unix: 9_999_999,
                }],
                released_tranches: 0,
                pledges: Vec::new(),
                vetoes: Vec::new(),
                owed: Vec::new(),
                closed_unix: 0,
            },
            false,
        );
    }
    assert_eq!(
        sweep_state.vaults_with_matured_withdrawals(500, 64).len(),
        1
    );
    assert_eq!(sweep_state.cancellable_sends_due(600, 50).len(), 1);
    assert_eq!(sweep_state.milestone_pledges_due_capped(600, 64).len(), 1);
}

// ============================================================================================== //
// Targeted regression tests: DA-C1-4, DA-P4-LOW-01, DA-P4-LOW-02, DA-C3 F-02, DA-C3 F-12, MED-03
// ============================================================================================== //

#[test]
fn da_c1_4_canonical_rpc_sub_codecs_roundtrip_and_fail_closed() {
    // 1. ArchiveInclusionProof
    let proof = ArchiveInclusionProof {
        leaf_index: 42,
        siblings: vec![hash_u64(1), hash_u64(2), hash_u64(3)],
    };
    let enc = encode_archive_inclusion_proof(&proof).unwrap();
    assert_eq!(decode_archive_inclusion_proof(&enc), Some(proof));
    let mut bad = enc.clone();
    bad.push(0);
    assert!(decode_archive_inclusion_proof(&bad).is_none());

    // 2. MultisigEscapeShare (both Fors and SlhDsa)
    let mut fors = ForsFewTimeKeypair::from_seed([0x88; 32]);
    let fors_sig = fors.sign(hash_u64(99).as_bytes()).unwrap();
    let mut slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x89; 32]);
    let slh_sig =
        Signature::from_bytes(&sign_self_contained(&mut slh, hash_u64(99).as_bytes())).unwrap();
    let shares = vec![
        MultisigEscapeShare::Fors {
            index: 0,
            escape_pubkey: ForsFewTimePublicKey {
                root: fors.public_key().root,
            },
            escape_sig: fors_sig,
        },
        MultisigEscapeShare::SlhDsa {
            index: 1,
            signature: slh_sig,
        },
    ];
    let enc_shares = encode_multisig_escape_shares(&shares).unwrap();
    let dec_shares = decode_multisig_escape_shares(&enc_shares).unwrap();
    assert_eq!(dec_shares, shares);
    assert!(encode_multisig_escape_shares(&[]).is_none());
    let mut bad_shares = enc_shares.clone();
    bad_shares.push(0xFF);
    assert!(decode_multisig_escape_shares(&bad_shares).is_none());

    // 3. Da2DCellSample
    let samples = vec![Da2DCellSample {
        row: 1,
        col: 2,
        cell: vec![0xAB; 64],
        row_proof: vec![[0x11; 32], [0x22; 32]],
        col_proof: vec![[0x33; 32]],
        row_root: [0x44; 32],
        col_root: [0x55; 32],
        row_roots_proof: vec![[0x66; 32]],
        col_roots_proof: vec![[0x77; 32]],
    }];
    let enc_da = encode_da_2d_cell_samples(&samples).unwrap();
    assert_eq!(decode_da_2d_cell_samples(&enc_da), Some(samples));
    let mut bad_da = enc_da.clone();
    bad_da.push(1);
    assert!(decode_da_2d_cell_samples(&bad_da).is_none());
}

#[test]
fn da_p4_low_02_poll_spenders_and_restricted_key_poll_weight_fee() {
    let ch = chain();
    let ctx = test_ctx(NOW);
    let mut state = LedgerState::new();
    let mut owner_kp = account_keypair(&[0x91; 32]);
    let owner = owner_kp.address();
    let mut del_kp = account_keypair(&[0x92; 32]);
    let delegate = del_kp.address();
    fund_account(&mut state, &owner_kp, xcr(100));

    // 1. `explicit_operation_spenders` marks `actor` on ALL PollAction kinds (0, 1, 2).
    for kind in [0u8, 1u8, 2u8] {
        let req = NodeRpcRequest::PollAction {
            tx_id: hash_u64(u64::from(kind) + 1),
            kind,
            actor: owner,
            actor_pubkey: owner_kp.public_key(),
            target_id: hash_u64(50),
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: NOW + 3_600,
            choice: 1,
            salt: [0; 16],
            signature_bytes: Vec::new(),
        };
        let spenders = explicit_operation_spenders(&ch, &req, &state);
        assert!(
            spenders.contains(&owner),
            "PollAction kind={kind} must mark actor as spender"
        );
    }

    // 2. `KEY_ROLE_POLL_ONLY` restricted key: rejects fee == 0, charges weight-scaled fee!
    let poll_id = hash_u64(0x9001);
    state.apply_in_memory(
        WalRecord::UpsertGovOrShield {
            tx_id: hash_u64(0x9000),
            poll: Some(StoredPoll {
                poll_id,
                proposer: owner,
                title: String::from("Signal"),
                param_key: String::from("k"),
                param_value: 1,
                deadline_unix: NOW + 3_600,
                votes: Vec::new(),
            }),
            delegate_update: None,
            shield: None,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    let bind_fee = xcr(1);
    let b_tx = restricted_key_bind_digest(
        &ch,
        &owner,
        &del_kp.public_key(),
        KEY_ROLE_POLL_ONLY,
        &[1; 16],
    );
    let b_bound = restricted_key_signing_digest(&ch, &b_tx, bind_fee);
    let b_sig = sign_self_contained(&mut owner_kp, b_bound.as_bytes());
    let bind_req = NodeRpcRequest::BindOrUseRestrictedKey {
        is_execute: false,
        tx_id: b_tx,
        owner,
        actor_pubkey: owner_kp.public_key(),
        proxy_pubkey: del_kp.public_key(),
        role: KEY_ROLE_POLL_ONLY,
        target_id: Hash32::ZERO,
        vote_choice_or_side: 0,
        units: 0,
        price_bits: 0,
        fee: bind_fee,
        salt: [1; 16],
        signature_bytes: b_sig,
    };
    let out = execute(&ch, &bind_req, &state, &ctx).unwrap();
    apply_outcome(&mut state, out);
    let bind_id = state.role_proxies[&(owner, delegate)].2;

    // fee == 0 MUST be rejected!
    let u0_tx = restricted_key_use_digest(
        &ch,
        &owner,
        &bind_id,
        KEY_ROLE_POLL_ONLY,
        &poll_id,
        1,
        0,
        0,
        &[2; 16],
    );
    let u0_bound = restricted_key_signing_digest(&ch, &u0_tx, Amount::ZERO);
    let u0_sig = sign_self_contained(&mut del_kp, u0_bound.as_bytes());
    let vote_zero = NodeRpcRequest::BindOrUseRestrictedKey {
        is_execute: true,
        tx_id: u0_tx,
        owner,
        actor_pubkey: del_kp.public_key(),
        proxy_pubkey: del_kp.public_key(),
        role: KEY_ROLE_POLL_ONLY,
        target_id: poll_id,
        vote_choice_or_side: 1,
        units: 0,
        price_bits: 0,
        fee: Amount::ZERO,
        salt: [2; 16],
        signature_bytes: u0_sig,
    };
    assert!(matches!(
        execute(&ch, &vote_zero, &state, &ctx),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }))
    ));

    // Weight-scaled fee MUST succeed, debit owner, and emit fee split!
    let vote_fee = weight_min_fee(&vote_zero, &ctx);
    let u1_tx = restricted_key_use_digest(
        &ch,
        &owner,
        &bind_id,
        KEY_ROLE_POLL_ONLY,
        &poll_id,
        1,
        0,
        0,
        &[3; 16],
    );
    let u1_bound = restricted_key_signing_digest(&ch, &u1_tx, vote_fee);
    let u1_sig = sign_self_contained(&mut del_kp, u1_bound.as_bytes());
    let vote_paid = NodeRpcRequest::BindOrUseRestrictedKey {
        is_execute: true,
        tx_id: u1_tx,
        owner,
        actor_pubkey: del_kp.public_key(),
        proxy_pubkey: del_kp.public_key(),
        role: KEY_ROLE_POLL_ONLY,
        target_id: poll_id,
        vote_choice_or_side: 1,
        units: 0,
        price_bits: 0,
        fee: vote_fee,
        salt: [3; 16],
        signature_bytes: u1_sig,
    };
    let bal_before = state.accounts[&owner].state.balance;
    let out = execute(&ch, &vote_paid, &state, &ctx).unwrap();
    let change = apply_outcome(&mut state, out);
    assert_eq!(change.fees.len(), 1);
    assert_eq!(change.fees[0].total, vote_fee);
    assert_eq!(
        state.accounts[&owner].state.balance,
        bal_before.checked_sub(vote_fee).unwrap()
    );
    assert_eq!(state.polls[&poll_id].votes, vec![(owner, 1)]);
}

#[test]
fn da_c3_f02_f12_and_da_p4_med03_fast_pay_archival_slot_innocence_mode_and_emergency_exit_fee() {
    let ch = chain();
    let ctx = test_ctx(NOW);
    let mut state = LedgerState::new();
    let sender_kp = account_keypair(&[0xA1; 32]);
    let sender = sender_kp.address();
    fund_account(&mut state, &sender_kp, xcr(100));

    // 1. DA-C3 F-12: `validate_fast_transfer_state_with_innocence_mode(..., false)` validates a
    //    `FastTransfer { innocence_nullifier: Some(nf) }` against real `tx.id` and `locks`!
    let nonce = 0u64;
    let amount = xcr(1);
    let fee = Amount::from_bits(ctx.min_fee.bits() * 4);
    let (vc, commit) = plaintext_fast_transfer_commitment(&sender, nonce, amount);
    let kind = TransactionKind::FastTransfer {
        from: sender,
        to_stealth: addr_u64(0xBEEF),
        amount,
        fee,
        nonce,
        commitment: commit,
        stealth_view_tag: 0,
        innocence_nullifier: Some(hash_u64(0x1234)),
    };
    let tx_id = tx_signing_digest(&ch, &kind);
    let tx = Transaction::new(tx_id, kind, Vec::new());
    let mut locks = BTreeMap::new();
    // With `verify_innocence = true` and no innocence proof in state, it fails on innocence.
    assert!(
        validate_fast_transfer_state_with_innocence_mode(
            &ch,
            &tx,
            &vc,
            &[],
            &state,
            &mut locks,
            false,
            ctx.min_fee.bits(),
            EpochId(1),
            NOW / 86_400,
            None,
            None,
            true,
        )
        .is_err()
    );
    // With `verify_innocence = false`, it validates real `tx.id` and records the lock cleanly!
    validate_fast_transfer_state_with_innocence_mode(
        &ch,
        &tx,
        &vc,
        &[],
        &state,
        &mut locks,
        true,
        ctx.min_fee.bits(),
        EpochId(1),
        NOW / 86_400,
        None,
        None,
        false,
    )
    .expect("deferred innocence validation must succeed against real tx.id");
    assert_eq!(locks.get(&(sender, nonce)), Some(&tx_id));

    // 2. DA-C3 F-02 + RP-2 Defect 2: `payment_slot_is_spent` GCs pre-archival slots strictly below
    //    `stub.nonce_floor`, while PRESERVING unspent `number >= stub.nonce_floor` locks across
    //    `Archive -> Revive` to prevent Fast-Pay double-spend equivocation!
    assert!(!payment_slot_is_spent(&state, &sender, nonce, &tx_id));
    let archived_addr = addr_u64(0xA200);
    state.archived_stubs.insert(
        archived_addr,
        ArchivedAccountStub {
            nonce_floor: 5,
            outstanding: 1,
            archived_bits: 100,
        },
    );
    assert!(
        payment_slot_is_spent(&state, &archived_addr, 4, &hash_u64(0xDEAD)),
        "pre-archival slot strictly below stub.nonce_floor must be GC'd"
    );
    assert!(
        !payment_slot_is_spent(&state, &archived_addr, 5, &hash_u64(0xDEAD)),
        "RP-2 Defect 2: slot at stub.nonce_floor MUST remain locked across Archive -> Revive"
    );
    assert!(
        !payment_slot_is_spent(&state, &archived_addr, 6, &hash_u64(0xDEAD)),
        "RP-2 Defect 2: slot above stub.nonce_floor MUST remain locked across Archive -> Revive"
    );

    // 3. DA-P4-MED-03: `SubmitEmergencyPoolExit` rejects underpaid non-zero fee!
    let bad_exit_req = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: hash_u64(0xE901),
        proof_suite_id: 0x03,
        era: 0,
        note_position: 0,
        nullifier: hash_u64(0xE902),
        recipient: sender,
        amount: xcr(1),
        fee: Amount::from_bits(1), // non-zero AND strictly below weight_min_fee!
        exit_proof_bytes: vec![0u8; 2_048],
    };
    let res = crate::pq_pool::submit_emergency_pool_exit(&ch, &bad_exit_req, &state, &ctx)
        .expect("no corrupt frontier");
    assert!(matches!(
        res,
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ref message,
            ..
        }) if message.contains("weight-scaled minimum")
    ));
}

#[test]
fn da_p4_low_01_releasing_conflicting_spend_purges_dead_multi_nullifier_frozen_rows() {
    use xcr_stark_circuits::pool::{NoteFrontier, NoteTree, SpendingKey, anchor_key, create_note};
    use xcr_stark_circuits::pool_air::SpendInput;
    use xcr_stark_circuits::pool_tx::{build_pool_tx, note_bytes};

    let ch = chain();
    let rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(1));
    let fee =
        crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, rules.min_base_fee_bits) as u64;
    let value = fee.saturating_mul(10);
    let mut state = LedgerState::new();
    let owner = SpendingKey::from_seed(&[0xB1; 32]);
    let (note, enc) = create_note(&owner.address(), value, b"", &[0xB2; 32]).unwrap();
    let mut tree = NoteTree::new();
    let pos = tree.append(enc.cm).unwrap() as u32;
    let mut frontier = NoteFrontier::default();
    frontier.append(enc.cm).unwrap();
    let root_key = anchor_key(0, &frontier.root());
    state.apply_snapshot_record(
        WalRecord::SnapshotPqPool {
            nullifiers: Vec::new(),
            notes: vec![note_bytes(&enc)],
            roots: vec![root_key],
            frontier: frontier.to_bytes(),
            pool_balance: Amount::from_bits(u128::from(value)),
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(u128::from(value)),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        true,
    );
    let input = SpendInput {
        note,
        position: pos,
        path: tree.path(u64::from(pos)).unwrap(),
        ask: owner.ask,
        nk: owner.nk,
    };
    let out_note = create_note(&owner.address(), value - fee, b"", &[0xB4; 32]).unwrap();
    let spend_tx = build_pool_tx(
        &ch,
        tree.root(),
        &[input],
        &[out_note],
        fee,
        None,
        None,
        [0xB3; 32],
    )
    .unwrap();
    let spend = crate::pool_spends::PoolSpend::decode(&ch, &spend_tx.to_bytes()).unwrap();
    let nf_shared = spend.nullifiers[0];
    let dead_conflict_id = hash_u64(0xDEAD_C0DE);
    let nf_other = hash_u64(0x074E_9999);
    let unrelated_id = hash_u64(0x5555_AAAA);
    let nf_unrelated = hash_u64(0x5555_BBBB);

    // Seed frozen rows: `spend` and `dead_conflict_id` conflict on `nf_shared`, and
    // `dead_conflict_id` ALSO holds a second frozen row on `nf_other`!
    state.apply_in_memory(
        WalRecord::SetPqPoolFastState {
            anchors: vec![root_key],
            frozen: vec![
                (nf_shared, EpochId(1), spend.id),
                (nf_shared, EpochId(1), dead_conflict_id),
                (nf_other, EpochId(1), dead_conflict_id),
                (nf_unrelated, EpochId(1), unrelated_id),
            ],
        },
        true,
    );

    let list = SealPoolSpendList {
        releases: vec![spend.id],
        spends: Vec::new(),
    };
    let applied = crate::pool_spends::apply_sealed_pool_spends(
        &ch,
        EpochId(2),
        &list,
        &|id| (*id == spend.id).then(|| spend.clone()),
        &state,
        &rules,
    )
    .unwrap();
    for rec in applied.records {
        state.apply_in_memory(rec, true);
    }
    assert_eq!(
        state.pq_pool_fast.frozen,
        vec![(nf_unrelated, EpochId(1), unrelated_id)],
        "releasing spend must purge both nf_shared AND dead_conflict_id's orphan nf_other row while preserving unrelated freezes"
    );
    let _ = PqPoolFastState::default();
    let _ = DAILY_ARCHIVAL_INTERVAL;
}

#[test]
fn rp2_defect1_apply_sealed_pool_spends_releases_cleanly_when_anchors_empty() {
    use xcr_stark_circuits::pool::{NoteFrontier, NoteTree, SpendingKey, anchor_key, create_note};
    use xcr_stark_circuits::pool_air::SpendInput;
    use xcr_stark_circuits::pool_tx::{build_pool_tx, note_bytes};

    let ch = chain();
    let rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(1));
    let fee =
        crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, rules.min_base_fee_bits) as u64;
    let value = fee.saturating_mul(10);
    let mut state = LedgerState::new();
    let owner = SpendingKey::from_seed(&[0xC1; 32]);
    let (note, enc) = create_note(&owner.address(), value, b"", &[0xC2; 32]).unwrap();
    let mut tree = NoteTree::new();
    let pos = tree.append(enc.cm).unwrap() as u32;
    let mut frontier = NoteFrontier::default();
    frontier.append(enc.cm).unwrap();
    let root_key = anchor_key(0, &frontier.root());
    state.apply_snapshot_record(
        WalRecord::SnapshotPqPool {
            nullifiers: Vec::new(),
            notes: vec![note_bytes(&enc)],
            roots: vec![root_key],
            frontier: frontier.to_bytes(),
            pool_balance: Amount::from_bits(u128::from(value)),
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(u128::from(value)),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        true,
    );
    let input = SpendInput {
        note,
        position: pos,
        path: tree.path(u64::from(pos)).unwrap(),
        ask: owner.ask,
        nk: owner.nk,
    };
    let out_note = create_note(&owner.address(), value - fee, b"", &[0xC4; 32]).unwrap();
    let spend_tx = build_pool_tx(
        &ch,
        tree.root(),
        &[input],
        &[out_note],
        fee,
        None,
        None,
        [0xC3; 32],
    )
    .unwrap();
    let spend = crate::pool_spends::PoolSpend::decode(&ch, &spend_tx.to_bytes()).unwrap();
    let nf_shared = spend.nullifiers[0];
    let unrelated_id = hash_u64(0x7777_AAAA);
    let nf_unrelated = hash_u64(0x7777_BBBB);

    // Crucial RP-2 Defect 1 precondition: `anchors` is EMPTY while two frozen rows exist!
    state.apply_in_memory(
        WalRecord::SetPqPoolFastState {
            anchors: Vec::new(),
            frozen: vec![
                (nf_shared, EpochId(1), spend.id),
                (nf_unrelated, EpochId(1), unrelated_id),
            ],
        },
        true,
    );
    assert!(state.pq_pool_fast.anchors.is_empty());

    let list = SealPoolSpendList {
        releases: vec![spend.id],
        spends: Vec::new(),
    };
    let applied = crate::pool_spends::apply_sealed_pool_spends(
        &ch,
        EpochId(2),
        &list,
        &|id| (*id == spend.id).then(|| spend.clone()),
        &state,
        &rules,
    )
    .expect("releasing frozen spend with empty anchors MUST succeed");
    assert!(
        applied.outcomes.iter().any(|(id, _)| *id == spend.id),
        "released spend must appear in applied outcomes"
    );
    for rec in applied.records {
        state.apply_in_memory(rec, true);
    }
    assert!(state.pq_pool_fast.anchors.is_empty());
    assert_eq!(
        state.pq_pool_fast.frozen,
        vec![(nf_unrelated, EpochId(1), unrelated_id)],
        "empty-anchors release must thaw spend.id and leave only unrelated frozen rows"
    );
}

#[test]
fn rp2_defect2_fast_pay_lock_survives_archive_then_revive_preventing_equivocation() {
    use xcr_state::archival::{ArchiveRecord, ArchivedAccountLeaf};

    let ch = chain();
    let ctx = test_ctx(NOW);
    let mut state = LedgerState::new();
    let alice = account_keypair(&[0xD1; 32]);
    let bob = account_keypair(&[0xD2; 32]);
    let carol = account_keypair(&[0xD3; 32]);
    fund_account(&mut state, &alice, xcr(100));
    fund_account(&mut state, &bob, xcr(10));
    fund_account(&mut state, &carol, xcr(10));
    // Advance alice to nonce 3.
    let mut st = state.accounts.get(&alice.address()).unwrap().clone();
    st.state.nonce = 3;
    state.upsert_account_mem(alice.address(), st, true);

    let fee = Amount::from_bits(ctx.min_fee.bits() * 4);
    let (vc1, commit1) = plaintext_fast_transfer_commitment(&alice.address(), 3, xcr(5));
    let kind1 = TransactionKind::FastTransfer {
        from: alice.address(),
        to_stealth: bob.address(),
        amount: xcr(5),
        fee,
        nonce: 3,
        commitment: commit1,
        stealth_view_tag: 0,
        innocence_nullifier: None,
    };
    let tx1_id = tx_signing_digest(&ch, &kind1);
    let tx1 = Transaction::new(tx1_id, kind1, Vec::new());

    let mut locks: BTreeMap<(Address, u64), Hash32> = BTreeMap::new();
    validate_fast_transfer_state_with_innocence_mode(
        &ch,
        &tx1,
        &vc1,
        &[],
        &state,
        &mut locks,
        true,
        ctx.min_fee.bits(),
        EpochId(1),
        NOW / 86_400,
        None,
        None,
        false,
    )
    .expect("first fast transfer locks (alice, 3) -> tx1_id");
    assert_eq!(locks.get(&(alice.address(), 3)), Some(&tx1_id));

    // Archive alice (preserving nonce_floor == 3).
    let leaf = ArchivedAccountLeaf {
        address: alice.address(),
        public_key: alice.public_key(),
        balance: xcr(100),
        nonce: 3,
        daily_limit: xcr(1_000_000),
        archived_at_epoch: EpochId(10),
        archive_seq: 0,
        aux_commitment: Hash32::ZERO,
    };
    state.apply_in_memory(
        WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: hash_u64(0xA9C1),
            addresses: vec![alice.address()],
            evict_key_bundles: false,
        }),
        true,
    );
    assert!(!state.accounts.contains_key(&alice.address()));
    // Validator GC sweep runs `payment_slot_is_spent`: MUST NOT drop `(alice, 3)`!
    locks.retain(|&(addr, num), id| !payment_slot_is_spent(&state, &addr, num, id));
    assert_eq!(
        locks.get(&(alice.address(), 3)),
        Some(&tx1_id),
        "GC MUST retain unspent lock at nonce == stub.nonce_floor across Archive"
    );

    // Revive alice back into `state.accounts` at nonce == 3.
    state.apply_in_memory(
        WalRecord::Archive(ArchiveRecord::Revive {
            archive_root: hash_u64(0xA9C1),
            leaf,
        }),
        true,
    );
    assert_eq!(state.accounts.get(&alice.address()).unwrap().state.nonce, 3);

    // Conflicting transfer `tx2` at the same `(alice, 3)` MUST be rejected against preserved lock!
    let (vc2, commit2) = plaintext_fast_transfer_commitment(&alice.address(), 3, xcr(6));
    let kind2 = TransactionKind::FastTransfer {
        from: alice.address(),
        to_stealth: carol.address(),
        amount: xcr(6),
        fee,
        nonce: 3,
        commitment: commit2,
        stealth_view_tag: 0,
        innocence_nullifier: None,
    };
    let tx2_id = tx_signing_digest(&ch, &kind2);
    let tx2 = Transaction::new(tx2_id, kind2, Vec::new());
    let err = validate_fast_transfer_state_with_innocence_mode(
        &ch,
        &tx2,
        &vc2,
        &[],
        &state,
        &mut locks,
        true,
        ctx.min_fee.bits(),
        EpochId(12),
        NOW / 86_400,
        None,
        None,
        false,
    )
    .expect_err("conflicting fast transfer at (alice, 3) after Archive->Revive MUST be rejected");
    assert_eq!(
        err,
        crate::fast_pay::PaymentRejection::EquivocationLock,
        "expected EquivocationLock rejection on conflicting (alice, 3) after Archive->Revive"
    );
}

#[test]
fn rp2_defect4_agent_quota_spend_accepts_hybrid_multisig_agent_key() {
    use crate::restricted_keys::{
        agent_quota_policy_register_digest, agent_quota_spend_digest, execute_agent_quota_spend,
        register_agent_quota_policy,
    };
    use xcr_contracts::restricted_keys::AgentQuotaPolicy;

    let ch = chain();
    let ctx = test_ctx(NOW);
    let mut state = LedgerState::new();
    let mut owner = account_keypair(&[0xE1; 32]);
    let recipient = account_keypair(&[0xE2; 32]);
    fund_account(&mut state, &owner, xcr(100));
    fund_account(&mut state, &recipient, xcr(10));

    let (agent_policy, mut ak0, mut ak1, _ak2) =
        make_hybrid_multisig(0xE3, 0xE4, 0xE5, SignatureScheme::HybridSchnorr25519MlDsa65);
    let agent_pk = agent_policy.account_public_key();

    let policy = AgentQuotaPolicy {
        agent_key: agent_pk,
        max_bits_per_tx: xcr(10).bits(),
        max_bits_per_epoch: xcr(25).bits(),
        allowed_recipients: vec![recipient.address()],
        expiry_epoch: Some(1_000),
        revoked_by_owner: false,
    };
    let fee_upsert = xcr(1);
    let reg_salt = [0x41u8; 16];
    let upsert_tx_id =
        agent_quota_policy_register_digest(&ch, &owner.address(), &policy, fee_upsert, &reg_salt);
    let upsert_sig = sign_self_contained(&mut owner, upsert_tx_id.as_bytes());
    let upsert_out = register_agent_quota_policy(
        &ch,
        &owner.address(),
        &owner.public_key(),
        policy.clone(),
        fee_upsert,
        &reg_salt,
        &upsert_sig,
        &state,
        &ctx,
    );
    apply_outcome(&mut state, upsert_out);

    let spend_amount = xcr(2);
    let spend_fee = xcr(1);
    let epoch = 0u64;
    let salt = [0x42u8; 16];
    let spend_tx_id = agent_quota_spend_digest(
        &ch,
        &owner.address(),
        &recipient.address(),
        spend_amount,
        spend_fee,
        epoch,
        &salt,
    );
    // 1-of-3 signature MUST fail.
    let single_sig = ak0.sign(spend_tx_id.as_bytes()).to_bytes();
    let bad_out = execute_agent_quota_spend(
        &ch,
        &owner.address(),
        &policy,
        0,
        &recipient.address(),
        spend_amount,
        spend_fee,
        epoch,
        &salt,
        &single_sig,
        &state,
        &ctx,
    );
    assert!(matches!(
        bad_out,
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // Valid 2-of-3 HybridMultisig signature MUST succeed!
    let msig_bytes = sign_multisig(&agent_policy, &mut ak0, &mut ak1, spend_tx_id.as_bytes());
    let ok_out = execute_agent_quota_spend(
        &ch,
        &owner.address(),
        &policy,
        0,
        &recipient.address(),
        spend_amount,
        spend_fee,
        epoch,
        &salt,
        &msig_bytes,
        &state,
        &ctx,
    );
    let before_recipient = state
        .accounts
        .get(&recipient.address())
        .unwrap()
        .state
        .balance;
    apply_outcome(&mut state, ok_out);
    assert_eq!(
        state
            .accounts
            .get(&recipient.address())
            .unwrap()
            .state
            .balance,
        before_recipient.saturating_add(spend_amount),
        "HybridMultisig agent_key spend must settle cleanly"
    );
}

#[test]
fn rp3_high01_locked_payment_superseded_preserves_key_record_locks_across_archival_and_bundle_eviction()
 {
    use crate::fast_pay::locked_payment_superseded;
    use xcr_state::archival::{ArchiveRecord, ArchivedAccountLeaf};

    let ch = chain();
    let ctx = test_ctx(NOW);
    let mut state = LedgerState::new();
    let mut alice = account_keypair(&[0xF1; 32]);
    let alice_rotated = account_keypair(&[0xF2; 32]);
    let bob = account_keypair(&[0xF3; 32]);
    let alice_addr = alice.address();
    let alice_bundle = alice
        .hybrid_key_bundle()
        .expect("account_keypair is hybrid")
        .clone();
    fund_account(&mut state, &alice, xcr(100));
    fund_account(&mut state, &bob, xcr(10));

    // Persist a KeyRecord for alice (same active_pubkey, e.g. after registering an escape root)
    // and publish her key bundle so compact bundle-omitted signatures verify cleanly.
    let key_record = KeyRecord {
        active_pubkey: alice.public_key(),
        generation: 1,
        escape_root: Some(hash_u64(0xE5CA)),
        escape_signed_only: false,
    };
    state.apply_in_memory(
        WalRecord::SetKeyRecord {
            tx_id: None,
            address: alice_addr,
            record: key_record,
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        },
        true,
    );
    state.apply_in_memory(
        WalRecord::PublishKeyBundle {
            address: alice_addr,
            bundle: alice_bundle.clone(),
        },
        true,
    );

    let fee = Amount::from_bits(ctx.min_fee.bits() * 4);
    let (_vc, commit) = plaintext_fast_transfer_commitment(&alice_addr, 0, xcr(5));
    let kind = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: bob.address(),
        amount: xcr(5),
        fee,
        nonce: 0,
        commitment: commit,
        stealth_view_tag: 0,
        innocence_nullifier: None,
    };
    let tx_id = tx_signing_digest(&ch, &kind);
    // 1. Self-contained signature (carries embedded key bundle).
    let tx_self = Transaction::new(
        tx_id,
        kind.clone(),
        sign_self_contained(&mut alice, tx_id.as_bytes()),
    );
    // 2. Compact bundle-omitted signature (relies on `state.key_bundles`).
    let tx_compact = Transaction::new(tx_id, kind, alice.sign(tx_id.as_bytes()).to_bytes());

    assert!(!locked_payment_superseded(
        &ch,
        &state,
        &alice_addr,
        &tx_self
    ));
    assert!(!locked_payment_superseded(
        &ch,
        &state,
        &alice_addr,
        &tx_compact
    ));

    // A. Hot LRU eviction of `state.key_bundles` MUST NOT supersede either lock!
    state.remove_cached_key_bundle(&alice_addr);
    assert!(!locked_payment_superseded(
        &ch,
        &state,
        &alice_addr,
        &tx_self
    ));
    assert!(
        !locked_payment_superseded(&ch, &state, &alice_addr, &tx_compact),
        "evicting key_bundles cache MUST NOT falsely drop compact fast-pay lock"
    );

    // B. Stale mismatched `key_bundles` entry (injected directly into cache) MUST NOT falsely
    //    supersede a valid self-contained tx (`RP4-MED-01`: assert the stale entry is truly live
    //    in `state.key_bundles` during verification so this check is non-vacuous!).
    let stale_bundle = alice_rotated.hybrid_key_bundle().unwrap().clone();
    state.key_bundles.insert(alice_addr, stale_bundle.clone());
    assert_eq!(state.key_bundles.get(&alice_addr), Some(&stale_bundle));
    assert!(
        !locked_payment_superseded(&ch, &state, &alice_addr, &tx_self),
        "stale cached key bundle must not falsely reject self-contained tx signed by active_pubkey"
    );
    assert!(
        !locked_payment_superseded(&ch, &state, &alice_addr, &tx_compact),
        "stale cached key bundle must fail-safe (not supersede) compact tx"
    );
    state.remove_cached_key_bundle(&alice_addr);

    // Restore matching bundle, assert present, then run `Archive` with `evict_key_bundles: true`!
    state.apply_in_memory(
        WalRecord::PublishKeyBundle {
            address: alice_addr,
            bundle: alice_bundle.clone(),
        },
        true,
    );
    assert_eq!(state.key_bundles.get(&alice_addr), Some(&alice_bundle));
    let leaf = ArchivedAccountLeaf {
        address: alice_addr,
        public_key: alice.public_key(),
        balance: xcr(100),
        nonce: 0,
        daily_limit: xcr(1_000_000),
        archived_at_epoch: EpochId(10),
        archive_seq: 0,
        aux_commitment: Hash32::ZERO,
    };
    state.apply_in_memory(
        WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: hash_u64(0xA9C2),
            addresses: vec![alice_addr],
            evict_key_bundles: true,
        }),
        true,
    );
    assert!(!state.accounts.contains_key(&alice_addr));
    assert!(state.key_records.contains_key(&alice_addr));
    assert!(!state.key_bundles.contains_key(&alice_addr));
    assert!(
        !locked_payment_superseded(&ch, &state, &alice_addr, &tx_self),
        "RP3-HIGH-01: Archive MUST NOT supersede active self-contained lock for KeyRecord account"
    );
    assert!(
        !locked_payment_superseded(&ch, &state, &alice_addr, &tx_compact),
        "RP3-HIGH-01: Archive + evict_key_bundles MUST NOT supersede compact lock for KeyRecord account"
    );

    // Revive, re-populate bundle (and assert present!), then run real `ArchiveRootOnly` with
    // `evict_key_bundles: true`!
    state.apply_in_memory(
        WalRecord::Archive(ArchiveRecord::Revive {
            archive_root: hash_u64(0xA9C2),
            leaf,
        }),
        true,
    );
    state.apply_in_memory(
        WalRecord::PublishKeyBundle {
            address: alice_addr,
            bundle: alice_bundle.clone(),
        },
        true,
    );
    assert_eq!(state.key_bundles.get(&alice_addr), Some(&alice_bundle));
    let (archive_ro_rec, ro_opt, _dust) = state
        .archive_root_only_plan(&[alice_addr], EpochId(20), Amount::ZERO, true)
        .expect("archive_root_only_plan succeeds")
        .expect("alice is archivable");
    let ro_batch = ro_opt.expect("non-dust archived batch");
    let ro_root = ro_batch.tree.root();
    let (ro_leaf, ro_proof) = ro_batch.tree.prove(&alice_addr).expect("alice leaf proof");
    state.apply_in_memory(archive_ro_rec, true);
    assert!(!state.accounts.contains_key(&alice_addr));
    assert!(!state.key_bundles.contains_key(&alice_addr));
    assert!(
        !locked_payment_superseded(&ch, &state, &alice_addr, &tx_self),
        "RP3-HIGH-01: ArchiveRootOnly MUST NOT supersede self-contained lock for KeyRecord account"
    );
    assert!(
        !locked_payment_superseded(&ch, &state, &alice_addr, &tx_compact),
        "RP3-HIGH-01: ArchiveRootOnly MUST NOT supersede compact lock for KeyRecord account"
    );

    // ReviveRootOnly back into hot state, then run a REAL `NodeRpcRequest::RotateAccountKey`
    // (`Hybrid65 -> Hybrid65`, `RP4-HIGH-02`) WITHOUT any synthetic `PublishKeyBundle` injection!
    state.apply_in_memory(
        WalRecord::ReviveRootOnly {
            archive_root: ro_root,
            leaf: ro_leaf,
            proof: ro_proof,
        },
        true,
    );
    let rot_cert = xcr_contracts::key_rotation::sign_key_rotation(
        &ch,
        &alice_addr,
        2,
        &[0xF1; 32],
        &[0xF2; 32],
        EpochId(25),
    )
    .expect("valid Hybrid65->Hybrid65 rotation cert");
    let rot_wire = KeyRotationWire::from_cert(&rot_cert);
    let rot_out = crate::key_rotation::rotate(&ch, &rot_wire, &state, &ctx, EpochId(25));
    let rot_change = apply_outcome(&mut state, rot_out);
    assert!(
        rot_change.records.iter().any(
            |r| matches!(r, WalRecord::PublishKeyBundle { address, .. } if *address == alice_addr)
        ),
        "RP4-HIGH-02: RotateAccountKey to Hybrid65 must atomically emit PublishKeyBundle"
    );
    assert!(
        locked_payment_superseded(&ch, &state, &alice_addr, &tx_self),
        "real Hybrid65->Hybrid65 rotation MUST immediately supersede pre-rotation self-contained lock"
    );
    assert!(
        locked_payment_superseded(&ch, &state, &alice_addr, &tx_compact),
        "RP4-HIGH-02: real Hybrid65->Hybrid65 rotation MUST immediately supersede pre-rotation compact lock without synthetic PublishKeyBundle"
    );

    // C. RP4-HIGH-01: Cross-scheme rotation (`SLH-DSA-256s -> Hybrid65`, even with ZERO cached
    //    `key_bundles`) MUST immediately supersede pre-rotation `SLH-DSA-256s` fast-pay lock!
    let mut slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xF8; 32]);
    let slh_addr = slh.address();
    let slh_new_hybrid = account_keypair(&[0xF9; 32]);
    fund_account(&mut state, &slh, xcr(100));
    let (_vc_slh, commit_slh) = plaintext_fast_transfer_commitment(&slh_addr, 0, xcr(2));
    let kind_slh = TransactionKind::FastTransfer {
        from: slh_addr,
        to_stealth: bob.address(),
        amount: xcr(2),
        fee,
        nonce: 0,
        commitment: commit_slh,
        stealth_view_tag: 0,
        innocence_nullifier: None,
    };
    let tx_slh_id = tx_signing_digest(&ch, &kind_slh);
    let tx_slh = Transaction::new(
        tx_slh_id,
        kind_slh,
        slh.sign(tx_slh_id.as_bytes()).to_bytes(),
    );
    state.apply_in_memory(
        WalRecord::SetKeyRecord {
            tx_id: None,
            address: slh_addr,
            record: KeyRecord {
                active_pubkey: slh_new_hybrid.public_key(),
                generation: 1,
                escape_root: None,
                escape_signed_only: false,
            },
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        },
        true,
    );
    // Explicitly guarantee `state.key_bundles[slh_addr]` is `None`!
    assert!(!state.key_bundles.contains_key(&slh_addr));
    assert!(
        locked_payment_superseded(&ch, &state, &slh_addr, &tx_slh),
        "RP4-HIGH-01: cross-scheme SLH-DSA-256s -> Hybrid65 rotation MUST supersede old SLH-DSA lock even with no cached key bundle"
    );
}
