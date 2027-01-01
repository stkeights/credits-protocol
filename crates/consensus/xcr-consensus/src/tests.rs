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

use super::*;
use xcr_crypto::SignatureScheme;

/// The network the in-process engines in these tests run.
const CHAIN: ChainDomain = ChainDomain::new("xcr-test-chain", Hash32([0x7e; 32]));

fn four_validator_engine() -> (FastPathEngine, Vec<(Address, Keypair)>) {
    let validators: Vec<Keypair> = (1u8..=4)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
        .collect();
    let members = validators
        .iter()
        .zip([135u16, 160, 185, 260])
        .map(|(kp, rtt)| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: rtt,
        })
        .collect();
    let engine = FastPathEngine::new(QuorumCommittee::new(EpochId(1), members), CHAIN);
    let signers = validators
        .into_iter()
        .map(|kp| (kp.address(), kp))
        .collect();
    (engine, signers)
}

fn hybrid_transfer(from: Address, nonce: u64) -> (TransactionKind, Hash32) {
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: Address::from_bytes([0x88; 32]),
        stealth_view_tag: 0x1a,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(10 * xcr_primitives::MIN_BASE_FEE_BITS),
        nonce,
        commitment: Hash32::from_bytes([0x55; 32]),
        innocence_nullifier: None,
    };
    let id = tx_signing_digest(&CHAIN, &kind);
    (kind, id)
}

#[test]
fn two_of_three_multisig_account_spends_with_two_member_signatures() {
    let (mut engine, mut signers) = four_validator_engine();
    let mut members: Vec<Keypair> = [0x61, 0x62, 0x63]
        .into_iter()
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let policy =
        xcr_crypto::MultisigPolicy::new(2, members.iter().map(Keypair::public_key).collect())
            .unwrap();
    let treasury = engine.register_account(
        policy.account_public_key(),
        AccountState::new(
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(50).unwrap(),
        ),
    );
    let (kind, id) = hybrid_transfer(treasury, 0);
    let shares: Vec<_> = members
        .iter_mut()
        .map(|m| policy.sign_share(m, id.as_bytes()).unwrap())
        .collect();
    let tx = |sig: Signature| Transaction::new(id, kind.clone(), sig.to_bytes());

    // One member alone can't spend, even by faking the share count.
    let lone = Signature::Multisig {
        policy: policy.clone(),
        shares: vec![shares[0].clone()],
    };
    assert_eq!(
        engine.execute_1rtt_transfer(&tx(lone), &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    // Two members can, with no key bundles stored for the account.
    let sig = policy.combine(&shares[1..], id.as_bytes()).unwrap();
    engine
        .execute_1rtt_transfer(&tx(sig), &mut signers, 1)
        .unwrap();
}

#[test]
fn hybrid_account_publishes_its_key_bundle_on_first_spend_then_omits_it() {
    let (mut engine, mut signers) = four_validator_engine();
    let mut alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
    let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    let alice_addr = engine.register_account(
        alice.public_key(),
        AccountState::new(
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(50).unwrap(),
        ),
    );
    let tx = |kind: &TransactionKind, id: Hash32, sig: Signature| {
        Transaction::new(id, kind.clone(), sig.to_bytes())
    };

    // First spend without the bundle: refused with a clear, retryable error.
    let (k0, id0) = hybrid_transfer(alice_addr, 0);
    let bare = alice.sign(id0.as_bytes());
    assert_eq!(
        engine.execute_1rtt_transfer(&tx(&k0, id0, bare.clone()), &mut signers, 1),
        Err(ConsensusError::HybridKeyBundleRequired(alice_addr))
    );

    // Embedding someone else's bundle is rejected outright.
    let Signature::Hybrid {
        sig64, ml_dsa_sig, ..
    } = bare
    else {
        unreachable!()
    };
    let lying = Signature::Hybrid {
        sig64,
        ml_dsa_sig,
        key_bundle: Some(Box::new(bob.hybrid_key_bundle().unwrap().clone())),
    };
    assert_eq!(
        engine.execute_1rtt_transfer(&tx(&k0, id0, lying), &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    assert!(engine.key_bundle(&alice_addr).is_none());

    // Publishing the bundle settles and records it.
    let published = alice.sign_publishing_key_bundle(id0.as_bytes()).unwrap();
    engine
        .execute_1rtt_transfer(&tx(&k0, id0, published), &mut signers, 1)
        .unwrap();
    assert_eq!(engine.key_bundle(&alice_addr), alice.hybrid_key_bundle());

    // Later spends carry only the two signatures.
    let (k1, id1) = hybrid_transfer(alice_addr, 1);
    let sig1 = alice.sign(id1.as_bytes());
    engine
        .execute_1rtt_transfer(&tx(&k1, id1, sig1), &mut signers, 1)
        .unwrap();

    // ...and both still have to verify.
    let (k2, id2) = hybrid_transfer(alice_addr, 2);
    let Signature::Hybrid {
        sig64, ml_dsa_sig, ..
    } = alice.sign(id2.as_bytes())
    else {
        unreachable!()
    };
    let mut bad_ml = ml_dsa_sig.to_vec();
    bad_ml[7] ^= 1;
    let broken = Signature::Hybrid {
        sig64,
        ml_dsa_sig: bad_ml.into_boxed_slice(),
        key_bundle: None,
    };
    assert_eq!(
        engine.execute_1rtt_transfer(&tx(&k2, id2, broken), &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    assert_eq!(engine.account_state(&alice_addr).unwrap().nonce, 2);
}

#[test]
fn quorum_weight_comes_only_from_verified_signatures() {
    let (mut engine, mut signers) = four_validator_engine();
    let mut alice = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x71; 32]);
    let alice_addr = engine.register_account(
        alice.public_key(),
        AccountState::new(
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(10).unwrap(),
        ),
    );
    let tx_for = |alice: &mut Keypair, nonce| {
        let (kind, id) = hybrid_transfer(alice_addr, nonce);
        Transaction::new(id, kind, alice.sign(id.as_bytes()).to_bytes())
    };

    // Honest quorum: the certificate verifies independently of the engine.
    let tx0 = tx_for(&mut alice, 0);
    let cert = engine
        .execute_1rtt_transfer(&tx0, &mut signers[..3], 1)
        .unwrap();
    assert_eq!(cert.signed_weight, 300);
    assert_eq!(cert.quorum_certificate.votes.len(), 3);
    assert!(
        cert.quorum_certificate
            .verify(&CHAIN, &engine.committee, &tx0.id, None)
    );

    // Two honest validators plus two that hold the wrong key for a member's address: the
    // impostors' signatures don't verify, so they add no weight and no quorum forms.
    let mut mixed: Vec<(Address, Keypair)> = signers.drain(..2).collect();
    for (i, (addr, _)) in signers.iter().enumerate() {
        mixed.push((
            *addr,
            Keypair::from_seed(SignatureScheme::Ed25519, [0xa0 + i as u8; 32]),
        ));
    }
    let tx1 = tx_for(&mut alice, 1);
    assert_eq!(
        engine.execute_1rtt_transfer(&tx1, &mut mixed, 1),
        Err(ConsensusError::InsufficientQuorumWeight {
            collected: 200,
            required: engine.committee.quorum_threshold(),
        })
    );
}

fn settlement_and_directory(n: u32) -> (EpochSettlement, Vec<(Address, PublicKey, u16)>) {
    let mut payouts = Vec::new();
    let mut directory = Vec::new();
    for i in 0..n {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
        // Miner 0 does 50x the work of everyone else.
        let weight = if i == 0 { 5_000 } else { 100 };
        payouts.push((kp.address(), Amount::from_bits(1), weight));
        directory.push((kp.address(), kp.public_key(), 150));
    }
    directory.sort_by_key(|d| d.0);
    let settlement = EpochSettlement {
        epoch: EpochId(1),
        vesting_epoch: EpochId(1 + xcr_ponc::DEFAULT_REWARD_VESTING_EPOCHS),
        minted_emission: Amount::ZERO,
        worker_fee_pool: Amount::ZERO,
        endurance_drip: Amount::ZERO,
        endurance_deposited: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts,
    };
    (settlement, directory)
}

#[test]
fn committee_lottery_is_capped_deterministic_and_weighted() {
    let (settlement, directory) = settlement_and_directory(200);
    let heavy = settlement.payouts[0].0;
    let seed = |s: u8| Hash32::from_bytes([s; 32]);
    let elect = |s: u8| {
        QuorumCommittee::elect_by_weighted_lottery(EpochId(2), &settlement, &directory, &seed(s))
    };

    let a = elect(1);
    assert_eq!(a.members().len(), MAX_COMMITTEE_MEMBERS);
    let addrs = |c: &QuorumCommittee| c.members().iter().map(|m| m.address).collect::<Vec<_>>();
    assert_eq!(addrs(&a), addrs(&elect(1)), "same seed, same committee");
    assert_ne!(
        addrs(&a),
        addrs(&elect(2)),
        "different seed, different committee"
    );

    // Across many epochs, small miners take turns and the heavy miner serves far more often.
    let mut heavy_count = 0;
    let mut ever_served = std::collections::BTreeSet::new();
    for s in 0..100u8 {
        let c = elect(s);
        heavy_count += usize::from(c.get_member(&heavy).is_some());
        ever_served.extend(addrs(&c));
    }
    assert!(heavy_count >= 90, "heavy miner served {heavy_count}/100");
    assert!(
        ever_served.len() > 150,
        "only {} distinct members",
        ever_served.len()
    );

    // Voting weight is still capped at a third, even for the heavy miner.
    let m = a.get_member(&heavy).expect("heavy miner drawn");
    assert!(m.weight * 3 <= a.total_weight());

    // With 21 or fewer candidates everyone serves.
    let (small, small_dir) = settlement_and_directory(10);
    let c = QuorumCommittee::elect_by_weighted_lottery(EpochId(2), &small, &small_dir, &seed(9));
    assert_eq!(c.members().len(), 10);
}

#[test]
fn sync_key_bundle_ignores_bundles_that_do_not_match_the_account() {
    let (mut engine, _) = four_validator_engine();
    let alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
    let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);
    let account = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x53; 32]);
    let state = AccountState::new(Amount::ZERO, Amount::ZERO);
    let alice_addr = engine.register_account(alice.public_key(), state.clone());
    let account_addr = engine.register_account(account.public_key(), state);

    engine.sync_key_bundle(alice_addr, bob.hybrid_key_bundle().unwrap().clone());
    engine.sync_key_bundle(account_addr, alice.hybrid_key_bundle().unwrap().clone());
    assert!(engine.key_bundle(&alice_addr).is_none());
    assert!(engine.key_bundle(&account_addr).is_none());

    engine.sync_key_bundle(alice_addr, alice.hybrid_key_bundle().unwrap().clone());
    assert_eq!(engine.key_bundle(&alice_addr), alice.hybrid_key_bundle());
}

#[test]
fn fast_path_1rtt_settles_and_blocks_double_spend_equivocation() {
    // 4-validator BFT committee (3f + 1 = 4, f = 1): quorum threshold is 267/400,
    // so the fastest 3 validators (135ms, 160ms, 185ms) finalize without waiting on 260ms!
    let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [1u8; 32]);
    let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [2u8; 32]);
    let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [3u8; 32]);
    let v4 = Keypair::from_seed(SignatureScheme::Ed25519, [4u8; 32]);

    let committee = QuorumCommittee::new(
        EpochId(1),
        vec![
            QuorumMember {
                address: v1.address(),
                public_key: v1.public_key(),
                weight: 100,
                wan_rtt_ms: 135,
            },
            QuorumMember {
                address: v2.address(),
                public_key: v2.public_key(),
                weight: 100,
                wan_rtt_ms: 160,
            },
            QuorumMember {
                address: v3.address(),
                public_key: v3.public_key(),
                weight: 100,
                wan_rtt_ms: 185,
            },
            QuorumMember {
                address: v4.address(),
                public_key: v4.public_key(),
                weight: 100,
                wan_rtt_ms: 260,
            },
        ],
    );

    let mut engine = FastPathEngine::new(committee, CHAIN);
    let mut alice_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x44; 32]);
    let alice_addr = engine.register_account(
        alice_kp.public_key(),
        AccountState::new(
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(50).unwrap(),
        ),
    );

    let kind_legit = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x88; 32]),
        stealth_view_tag: 0x1a,
        amount: Amount::from_credits(10).unwrap(),
        fee: Amount::from_bits(100_000_000),
        nonce: 0,
        commitment: Hash32::from_bytes([0x55; 32]),
        innocence_nullifier: None,
    };
    let id_legit = tx_signing_digest(&CHAIN, &kind_legit);
    let sig_legit = alice_kp.sign(id_legit.as_bytes()).to_bytes();
    let tx_legit = Transaction::new(id_legit, kind_legit, sig_legit);

    let mut signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];
    let cert = engine
        .execute_1rtt_transfer(&tx_legit, &mut signers, 1)
        .unwrap();
    assert_eq!(cert.estimated_latency_ms, 185);
    assert_eq!(cert.fee_split.worker_reward.bits(), 70_000_000);
    assert_eq!(cert.fee_split.endurance_deposit.bits(), 15_000_000);
    assert_eq!(cert.fee_split.burned.bits(), 15_000_000);

    // Attempt equivocating double-spend at nonce 0 to a different recipient:
    let kind_double = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x99; 32]),
        stealth_view_tag: 0x2b,
        amount: Amount::from_credits(10).unwrap(),
        fee: Amount::from_bits(100_000_000),
        nonce: 0,
        commitment: Hash32::from_bytes([0x66; 32]),
        innocence_nullifier: None,
    };
    let id_double = tx_signing_digest(&CHAIN, &kind_double);
    let sig_double = alice_kp.sign(id_double.as_bytes()).to_bytes();
    let tx_double = Transaction::new(id_double, kind_double, sig_double);
    assert!(matches!(
        engine.execute_1rtt_transfer(&tx_double, &mut signers, 1),
        Err(ConsensusError::EquivocationDetected { .. })
    ));
    assert_eq!(
        engine.equivocation_proofs(),
        &[EquivocationProof {
            signer: alice_addr,
            nonce: 0,
            first_tx_id: id_legit,
            conflicting_tx_id: id_double,
        }]
    );
}

#[test]
fn fast_path_prechecks_prevent_lock_poisoning_and_forged_equivocation() {
    let (mut engine, mut signers) = four_validator_engine();
    let mut alice = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x45; 32]);
    let mut mallory = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x46; 32]);
    let alice_addr = engine.register_account(
        alice.public_key(),
        AccountState::new(
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(10).unwrap(),
        ),
    );

    // 1. Over-balance validly signed tx fails BEFORE locking `(alice, 0)`:
    let over_kind = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x11; 32]),
        stealth_view_tag: 1,
        amount: Amount::from_credits(50).unwrap(),
        fee: Amount::from_bits(10 * xcr_primitives::MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: Hash32::from_bytes([0x21; 32]),
        innocence_nullifier: None,
    };
    let over_id = tx_signing_digest(&CHAIN, &over_kind);
    let over_tx = Transaction::new(
        over_id,
        over_kind,
        alice.sign(over_id.as_bytes()).to_bytes(),
    );
    assert!(matches!(
        engine.execute_1rtt_transfer(&over_tx, &mut signers, 1),
        Err(ConsensusError::AccountFailure(_))
    ));

    // 2. Wrong-nonce validly signed tx fails BEFORE locking `(alice, 5)`:
    let future_kind = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x12; 32]),
        stealth_view_tag: 2,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(10 * xcr_primitives::MIN_BASE_FEE_BITS),
        nonce: 5,
        commitment: Hash32::from_bytes([0x22; 32]),
        innocence_nullifier: None,
    };
    let future_id = tx_signing_digest(&CHAIN, &future_kind);
    let future_tx = Transaction::new(
        future_id,
        future_kind,
        alice.sign(future_id.as_bytes()).to_bytes(),
    );
    assert!(matches!(
        engine.execute_1rtt_transfer(&future_tx, &mut signers, 1),
        Err(ConsensusError::AccountFailure(_))
    ));

    // 3. Honest tx at `(alice, 0)` still succeeds cleanly because lock was not poisoned:
    let (ok_kind, ok_id) = hybrid_transfer(alice_addr, 0);
    let ok_tx = Transaction::new(ok_id, ok_kind, alice.sign(ok_id.as_bytes()).to_bytes());
    engine
        .execute_1rtt_transfer(&ok_tx, &mut signers, 1)
        .unwrap();
    assert!(engine.equivocation_proofs().is_empty());

    // 4. Forged signature at `(alice, 0)` is rejected as `InvalidClientSignature` without recording equivocation:
    let forge_kind = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x99; 32]),
        stealth_view_tag: 9,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(10 * xcr_primitives::MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: Hash32::from_bytes([0x77; 32]),
        innocence_nullifier: None,
    };
    let forge_id = tx_signing_digest(&CHAIN, &forge_kind);
    let forge_tx = Transaction::new(
        forge_id,
        forge_kind,
        mallory.sign(forge_id.as_bytes()).to_bytes(),
    );
    assert_eq!(
        engine.execute_1rtt_transfer(&forge_tx, &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    assert!(engine.equivocation_proofs().is_empty());

    // 5. Chain-bound signing digests isolate networks:
    let d_main = tx_signing_digest(&NetworkProfile::Mainnet.chain_domain(), &ok_tx.kind);
    let d_test = tx_signing_digest(&NetworkProfile::TestnetBeta.chain_domain(), &ok_tx.kind);
    assert_ne!(d_main, d_test);
    assert_ne!(d_main, ok_id);
}

/// An engine on one network, holding one funded hybrid account, and a payment from it signed
/// for `signed_for`.
fn engine_and_payment_signed_for(
    engine_chain: ChainDomain,
    signed_for: ChainDomain,
) -> (FastPathEngine, Vec<(Address, Keypair)>, Transaction) {
    let (engine, signers) = four_validator_engine();
    let mut engine = FastPathEngine::new(engine.committee, engine_chain);
    let mut kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x21; 32]);
    let from = engine.register_account(
        kp.public_key(),
        AccountState::new(
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(10).unwrap(),
        ),
    );
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: Address::from_bytes([0x31; 32]),
        stealth_view_tag: 3,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(10 * xcr_primitives::MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: Hash32::from_bytes([0x41; 32]),
        innocence_nullifier: None,
    };
    let id = tx_signing_digest(&signed_for, &kind);
    let tx = Transaction::new(id, kind, kp.sign(id.as_bytes()).to_bytes());
    (engine, signers, tx)
}

#[test]
fn a_payment_signed_for_the_practice_network_is_refused_on_mainnet() {
    let testnet = NetworkProfile::TestnetBeta.chain_domain();
    let mainnet = NetworkProfile::Mainnet.chain_domain();

    let (mut engine, mut signers, tx) = engine_and_payment_signed_for(testnet, testnet);
    assert!(engine.execute_1rtt_transfer(&tx, &mut signers, 1).is_ok());

    let (mut engine, mut signers, tx) = engine_and_payment_signed_for(mainnet, testnet);
    assert_eq!(
        engine.execute_1rtt_transfer(&tx, &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
}

#[test]
fn a_payment_signed_for_one_genesis_is_refused_after_the_network_restarts() {
    let chain_id = NetworkProfile::TestnetBeta.chain_id();
    let earlier_run = ChainDomain::new(chain_id, Hash32([1; 32]));
    let this_run = ChainDomain::new(chain_id, Hash32([2; 32]));

    let (mut engine, mut signers, tx) = engine_and_payment_signed_for(this_run, earlier_run);
    assert_eq!(
        engine.execute_1rtt_transfer(&tx, &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    // A signature cut over to the right id does not help: it covers the old digest.
    let mut moved = tx.clone();
    moved.id = tx_signing_digest(&this_run, &tx.kind);
    assert_eq!(
        engine.execute_1rtt_transfer(&moved, &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
}

#[test]
fn every_network_and_run_has_its_own_chain_domain() {
    let all = [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ]
    .map(NetworkProfile::chain_domain);
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a.chain_id, b.chain_id);
            assert_ne!(a.genesis_hash, b.genesis_hash);
        }
    }
    // The genesis hash names the run: the practice network's next run gets a new one.
    let next_run = domain_hash(
        "XCR.GENESIS.V1",
        &[
            NetworkProfile::TestnetBeta.chain_id().as_bytes(),
            &(PRACTICE_NETWORK_RUN + 1).to_le_bytes(),
            &0u64.to_le_bytes(),
            Hash32::ZERO.as_bytes(),
        ],
    );
    assert_ne!(next_run, NetworkProfile::TestnetBeta.genesis_hash());
    assert_eq!(
        NetworkProfile::TestnetBeta.genesis_hash(),
        domain_hash(
            "XCR.GENESIS.V1",
            &[
                NetworkProfile::TestnetBeta.chain_id().as_bytes(),
                &PRACTICE_NETWORK_RUN.to_le_bytes(),
                &0u64.to_le_bytes(),
                Hash32::ZERO.as_bytes(),
            ],
        )
    );
}

#[test]
fn bft_dag_deduplicates_round_authors_and_domain_frames_vertex_slices() {
    let chain = ChainDomain::new("xcr-bft-dag-test", Hash32::from_bytes([0x55; 32]));
    let epoch = EpochId(1);
    let a = Hash32::from_bytes([0x01; 32]);
    let b = Hash32::from_bytes([0x02; 32]);
    let c = Hash32::from_bytes([0x03; 32]);
    let author = Address::from_bytes([0xaa; 32]);

    // Shifting an element between `parents` and `shared_tx_ids` must change `DagVertex::compute_id`:
    let id_left = DagVertex::compute_id(&chain, epoch, 1, &author, &[a, b], &[c]).unwrap();
    let id_right = DagVertex::compute_id(&chain, epoch, 1, &author, &[a], &[b, c]).unwrap();
    assert_ne!(id_left, id_right);
    // Parent bound (> 256) is rejected cleanly with checked arithmetic:
    let too_many = vec![a; MAX_DAG_VERTEX_PARENTS + 1];
    assert!(DagVertex::compute_id(&chain, epoch, 1, &author, &too_many, &[]).is_none());

    let mut kps: Vec<Keypair> = (1u8..=4)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
        .collect();
    let members = kps
        .iter()
        .map(|kp| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 150,
        })
        .collect();
    let mut dag = BftDagEngine::new(QuorumCommittee::new(epoch, members), chain);

    // Forged signature (signed by non-member keypair claiming `kps[0].address()`) is rejected:
    let mut outsider = Keypair::from_seed(SignatureScheme::Ed25519, [0x99; 32]);
    let outsider_v = DagVertex::sign(chain, epoch, 0, &mut outsider, vec![], vec![a]).unwrap();
    assert!(!dag.insert_vertex(outsider_v.clone()));
    let mut impersonated = outsider_v;
    impersonated.author = kps[0].address();
    impersonated.public_key = kps[0].public_key();
    impersonated.id =
        DagVertex::compute_id(&chain, epoch, 0, &impersonated.author, &[], &[a]).unwrap();
    assert!(!dag.insert_vertex(impersonated));

    let anchor = DagVertex::sign(chain, epoch, 0, &mut kps[0], vec![], vec![a]).unwrap();
    let r0_v1 = DagVertex::sign(chain, epoch, 0, &mut kps[1], vec![], vec![b]).unwrap();
    let r0_v2 = DagVertex::sign(chain, epoch, 0, &mut kps[2], vec![], vec![c]).unwrap();
    assert!(dag.insert_vertex(anchor.clone()));
    assert!(dag.insert_vertex(r0_v1.clone()));
    assert!(dag.insert_vertex(r0_v2.clone()));
    let r0_quorum = vec![anchor.id, r0_v1.id, r0_v2.id]; // weight 300 >= 267

    // H-1: A round-1 vertex with fewer than `2f + 1` round-0 parents (weight 100 < 267) is rejected!
    let under_quorum_r1 = DagVertex::sign(
        chain,
        epoch,
        1,
        &mut kps[0],
        vec![anchor.id],
        vec![Hash32::from_bytes([9; 32])],
    )
    .unwrap();
    assert!(!dag.insert_vertex(under_quorum_r1));

    // CONS-04 + H-1: Byzantine validator `kps[0]` attempts to equivocate with 3 distinct vertices in Round 1:
    // the first is accepted, and conflicting vertices in the same `(round, author)` are rejected!
    let r1_v0 = DagVertex::sign(
        chain,
        epoch,
        1,
        &mut kps[0],
        r0_quorum.clone(),
        vec![Hash32::from_bytes([10; 32])],
    )
    .unwrap();
    assert!(dag.insert_vertex(r1_v0.clone()));
    // Idempotent re-insertion of identical vertex succeeds:
    assert!(dag.insert_vertex(r1_v0.clone()));
    for tag in 11u8..13 {
        let equiv = DagVertex::sign(
            chain,
            epoch,
            1,
            &mut kps[0],
            r0_quorum.clone(),
            vec![Hash32::from_bytes([tag; 32])],
        )
        .unwrap();
        // Mysticeti-C liveness: conflicting vertices are stored keyed by id and flagged in equivocators.
        assert!(dag.insert_vertex(equiv));
    }
    assert!(dag.equivocators().contains(&(1, kps[0].address())));

    // Single round-1 parent is below quorum threshold: rejected by `insert_vertex`!
    let r2_under = DagVertex::sign(
        chain,
        epoch,
        2,
        &mut kps[0],
        vec![r1_v0.id],
        vec![Hash32::from_bytes([20; 32])],
    )
    .unwrap();
    assert!(!dag.insert_vertex(r2_under));

    // Single validator round-1 weight (100 < 267 threshold): must NOT commit!
    assert!(!dag.has_2f_plus_1_round2_support(&anchor.id));
    assert!(!dag.is_committed_3round(&anchor.id));

    // Add honest Round 1 support from `kps[1..=2]` (3 total R1 authors = 300 >= 267) and Round 2
    // support from `kps[1..=3]` referencing the round-1 quorum -> commits!
    let r1_v1 = DagVertex::sign(chain, epoch, 1, &mut kps[1], r0_quorum.clone(), vec![b]).unwrap();
    let r1_v2 = DagVertex::sign(chain, epoch, 1, &mut kps[2], r0_quorum.clone(), vec![c]).unwrap();
    assert!(dag.insert_vertex(r1_v1.clone()));
    assert!(dag.insert_vertex(r1_v2.clone()));
    let r1_quorum = vec![r1_v0.id, r1_v1.id, r1_v2.id]; // weight 300 >= 267

    let r2_v1 = DagVertex::sign(chain, epoch, 2, &mut kps[1], r1_quorum.clone(), vec![]).unwrap();
    let r2_v2 = DagVertex::sign(chain, epoch, 2, &mut kps[2], r1_quorum.clone(), vec![]).unwrap();
    let r2_v3 = DagVertex::sign(chain, epoch, 2, &mut kps[3], r1_quorum.clone(), vec![]).unwrap();
    assert!(dag.insert_vertex(r2_v1));
    assert!(dag.insert_vertex(r2_v2));
    assert!(dag.insert_vertex(r2_v3));
    assert!(dag.has_2f_plus_1_round2_support(&anchor.id));
    assert!(dag.is_committed_3round(&anchor.id));

    // H-1: Late equivocation by `kps[1]` in Round 2 (or `kps[0]` in Round 0) is rejected and
    // recorded, and MUST NOT retroactively un-commit the already-committed `anchor`!
    let late_r2_equiv = DagVertex::sign(
        chain,
        epoch,
        2,
        &mut kps[1],
        r1_quorum,
        vec![Hash32::from_bytes([0xee; 32])],
    )
    .unwrap();
    assert!(dag.insert_vertex(late_r2_equiv));
    assert!(dag.equivocators().contains(&(2, kps[1].address())));
    let late_r0_equiv = DagVertex::sign(
        chain,
        epoch,
        0,
        &mut kps[0],
        vec![],
        vec![Hash32::from_bytes([0xef; 32])],
    )
    .unwrap();
    assert!(dag.insert_vertex(late_r0_equiv));
    assert!(dag.equivocators().contains(&(0, kps[0].address())));
    assert!(
        dag.is_committed_3round(&anchor.id),
        "committed anchor must remain monotonic despite late equivocations"
    );
}

#[test]
fn elect_from_shares_skips_authors_without_work_and_caps_multi_whale_weights_below_one_third() {
    let seed = domain_hash("TEST.ELECT.SHARES", &[b"epoch-4"]);
    let cfg = xcr_ponc::PoncVmConfig::devnet_profile();
    let mut dag = EpochShareDag::new(EpochId(4), seed, 2, cfg);

    let kps: Vec<Keypair> = (1u8..=5)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x80 + i; 32]))
        .collect();
    let directory: Vec<(Address, PublicKey, u16)> = kps
        .iter()
        .map(|kp| (kp.address(), kp.public_key(), 140))
        .collect();

    // Validators 0..4 submit CPU shares; participant 4 is in the directory but did no work:
    for (i, kp) in kps[..4].iter().enumerate() {
        let sh = xcr_ponc::ComputeShare::mine_cpu_share(
            EpochId(4),
            &seed,
            kp.address(),
            None,
            vec![],
            (i as u64) * 100,
            2,
            &cfg,
        );
        dag.upsert_best_cpu_share(sh).unwrap();
    }

    let comm = QuorumCommittee::elect_from_shares(EpochId(5), &dag, &directory);
    assert_eq!(comm.members().len(), 4);
    assert!(comm.get_member(&kps[4].address()).is_none());
    for m in comm.members() {
        assert!(m.weight <= comm.total_weight() / 3);
        assert!(comm.total_weight() - m.weight >= comm.quorum_threshold());
    }

    // Two-whale settlement (`[5_000, 5_000, 100, 100]`) must still cap EVERY member at `<= total / 3`:
    let two_whales = EpochSettlement {
        epoch: EpochId(4),
        vesting_epoch: EpochId(4 + xcr_ponc::DEFAULT_REWARD_VESTING_EPOCHS),
        minted_emission: Amount::ZERO,
        worker_fee_pool: Amount::ZERO,
        endurance_drip: Amount::ZERO,
        endurance_deposited: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: vec![
            (kps[0].address(), Amount::ZERO, 5_000),
            (kps[1].address(), Amount::ZERO, 5_000),
            (kps[2].address(), Amount::ZERO, 100),
            (kps[3].address(), Amount::ZERO, 100),
        ],
    };
    let capped_comm =
        QuorumCommittee::elect_from_settlement(EpochId(5), &two_whales, &directory[..4]);
    assert_eq!(capped_comm.members().len(), 4);
    for m in capped_comm.members() {
        assert!(
            m.weight <= capped_comm.total_weight() / 3,
            "member weight {} exceeded total/3 ({})",
            m.weight,
            capped_comm.total_weight() / 3
        );
        assert!(capped_comm.total_weight() - m.weight >= capped_comm.quorum_threshold());
    }
}

#[test]
fn cons06_12_13_committee_u128_quorum_fastpath_retry_and_governance_decay_veto() {
    // CONS-06: `[u64::MAX, u64::MAX]` never panics in `QuorumCommittee::new`, `try_new` rejects
    // overflow/zero/duplicates, and weights `> u64::MAX / 2` keep exact `floor(2W/3) + 1` quorum!
    let kp1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x41; 32]);
    let kp2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x42; 32]);
    let m1_max = QuorumMember {
        address: kp1.address(),
        public_key: kp1.public_key(),
        weight: u64::MAX,
        wan_rtt_ms: 50,
    };
    let m2_max = QuorumMember {
        address: kp2.address(),
        public_key: kp2.public_key(),
        weight: u64::MAX,
        wan_rtt_ms: 60,
    };
    assert!(QuorumCommittee::try_new(EpochId(1), vec![m1_max.clone(), m2_max.clone()]).is_none());
    let saturated = QuorumCommittee::new(EpochId(1), vec![m1_max, m2_max]);
    let scaled_sum: u128 = saturated
        .members()
        .iter()
        .map(|m| u128::from(m.weight))
        .sum();
    assert!(scaled_sum <= u128::from(u64::MAX));
    assert_eq!(u128::from(saturated.total_weight()), scaled_sum);
    assert!(saturated.quorum_threshold() < u64::MAX);
    assert_eq!(
        u128::from(saturated.quorum_threshold()),
        saturated.quorum_threshold_u128()
    );
    assert_eq!(
        u128::from(saturated.optimistic_quorum_threshold()),
        saturated.optimistic_quorum_threshold_u128()
    );
    assert!(
        saturated
            .members()
            .iter()
            .all(|m| m.weight < saturated.quorum_threshold())
    );

    let w_a = u64::MAX / 2 + 100;
    let w_b = u64::MAX / 2 - 100;
    let high_sum = QuorumCommittee::try_new(
        EpochId(1),
        vec![
            QuorumMember {
                address: kp1.address(),
                public_key: kp1.public_key(),
                weight: w_a,
                wan_rtt_ms: 50,
            },
            QuorumMember {
                address: kp2.address(),
                public_key: kp2.public_key(),
                weight: w_b,
                wan_rtt_ms: 60,
            },
        ],
    )
    .expect("fits in u64::MAX");
    let expected_q = (((u128::from(w_a) + u128::from(w_b)) * 2) / 3 + 1) as u64;
    assert_eq!(high_sum.quorum_threshold(), expected_q);
    assert!(high_sum.quorum_threshold() > w_a); // Neither 50% member can finalize alone!

    // CONS-12: Failed 1-RTT quorum does NOT lock `(from, nonce)`, allowing fee-bumped replacement!
    let chain = ChainDomain::new("xcr-cons12-test", Hash32::from_bytes([0x12; 32]));
    let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
    let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x62; 32]);
    let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [0x63; 32]);
    let comm = QuorumCommittee::new(
        EpochId(1),
        vec![
            QuorumMember {
                address: v1.address(),
                public_key: v1.public_key(),
                weight: 100,
                wan_rtt_ms: 10,
            },
            QuorumMember {
                address: v2.address(),
                public_key: v2.public_key(),
                weight: 100,
                wan_rtt_ms: 10,
            },
            QuorumMember {
                address: v3.address(),
                public_key: v3.public_key(),
                weight: 100,
                wan_rtt_ms: 10,
            },
        ],
    );
    let mut fp = FastPathEngine::new(comm, chain);
    let mut sender = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x71; 32]);
    let sender_addr = fp.register_account(
        sender.public_key(),
        AccountState::new(
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(10).unwrap(),
        ),
    );
    let make_tx = |kp: &mut Keypair, fee_bits: u128| {
        let kind = TransactionKind::FastTransfer {
            from: sender_addr,
            to_stealth: Address::from_bytes([0x88; 32]),
            stealth_view_tag: 1,
            amount: Amount::from_credits(1).unwrap(),
            fee: Amount::from_bits(fee_bits),
            nonce: 0,
            commitment: Hash32::from_bytes([0x99; 32]),
            innocence_nullifier: None,
        };
        let id = tx_signing_digest(&chain, &kind);
        let sig = kp.sign(id.as_bytes()).to_bytes();
        Transaction::new(id, kind, sig)
    };
    let tx_low = make_tx(&mut sender, 100 * xcr_primitives::MIN_BASE_FEE_BITS);
    let mut one_signer = vec![(v1.address(), v1.try_clone().expect("Ed25519 clones"))];
    assert!(matches!(
        fp.execute_1rtt_transfer(&tx_low, &mut one_signer, 1),
        Err(ConsensusError::InsufficientQuorumWeight { .. })
    ));
    // Base fee rises; sender signs a fee-bumped replacement at nonce 0 and succeeds!
    fp.fee_controller.on_window_utilization(10_000);
    let tx_bumped = make_tx(&mut sender, 200 * xcr_primitives::MIN_BASE_FEE_BITS);
    let mut full_signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];
    assert!(
        fp.execute_1rtt_transfer(&tx_bumped, &mut full_signers, 1)
            .is_ok()
    );

    // CONS-13: `version == 0` top byte decays like genesis v1 when active version is v6,
    // and `HolderTally` >= 10% refusal vetoes an 85%+ miner deployment!
    let mut sched = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    for ep in 1..=5 {
        sched = sched
            .with_local_test_activation(EpochId(ep), |_| {})
            .unwrap();
    }
    assert_eq!(sched.rules_at(EpochId(10)).version, 6);
    sched = sched
        .with_local_test_signalled_activation(4, EpochId(10), 2, 2, |r| r.min_base_fee_bits = 42)
        .unwrap();
    let v7_yes = (7u32 << SIGNAL_VERSION_SHIFT) | (1 << 4);
    sched.record_epoch_share_signals(EpochId(10), &[(200, v7_yes), (100, 0)]);
    sched.record_epoch_share_signals(EpochId(11), &[(200, v7_yes), (100, 0)]);
    assert_eq!(sched.rules_at(EpochId(14)).min_base_fee_bits, 42);

    let mut vetoed = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_signalled_activation(5, EpochId(20), 2, 2, |r| r.min_base_fee_bits = 999)
        .unwrap();
    // M-2: Empty snapshot pool (0) is rejected, and once initialized at 1_000_000 a later signal
    // naming a different pool_value_at_snapshot (e.g. u128::MAX) cannot overwrite the frozen bar!
    assert!(!vetoed.record_holder_signal(2, [0xa0; 32], 150_000, false, 0, 1_000_000));
    assert!(!vetoed.record_holder_signal(2, [0xa1; 32], 150_000, false, 0, 0));
    assert!(vetoed.record_holder_signal(2, [0xaa; 32], 150_000, false, 1_000_000, 1_000_000));
    assert!(!vetoed.record_holder_signal(2, [0xbb; 32], 1, true, u128::MAX, 1_000_000));
    vetoed.record_epoch_share_signals(
        EpochId(20),
        &[(1_000, (2 << SIGNAL_VERSION_SHIFT) | (1 << 5))],
    );
    vetoed.record_epoch_share_signals(
        EpochId(21),
        &[(1_000, (2 << SIGNAL_VERSION_SHIFT) | (1 << 5))],
    );
    assert_ne!(vetoed.rules_at(EpochId(100)).min_base_fee_bits, 999);
}

#[test]
fn bft_dag_wave_leader_causal_cone_linearization_quorum_cert_and_safety_state() {
    let chain = ChainDomain::new("xcr-bft-dag-cert-test", Hash32::from_bytes([0x42; 32]));
    let epoch = EpochId(3);
    let epoch_seed = Hash32::from_bytes([0x77; 32]);

    // 4 hybrid validators with distinct compute weights so wave_leader exercises weighted selection.
    let mut kps: Vec<Keypair> = (1u8..=4)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [i + 0x20; 32]))
        .collect();
    let weights = [100u64, 150, 200, 150]; // total = 600, quorum = 401
    let members: Vec<QuorumMember> = kps
        .iter()
        .zip(weights)
        .map(|(kp, weight)| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight,
            wan_rtt_ms: 80,
        })
        .collect();
    let mut committee = QuorumCommittee::new(epoch, members);
    for kp in &kps {
        assert!(committee.attach_key_bundle(kp.hybrid_key_bundle().expect("hybrid")));
    }

    // 1. Deterministic wave leader selection.
    let empty_comm = QuorumCommittee::new(epoch, Vec::new());
    assert_eq!(wave_leader(&empty_comm, epoch_seed, 0), None);
    let leader_w0 = wave_leader(&committee, epoch_seed, 0).expect("wave 0 leader");
    assert_eq!(wave_leader(&committee, epoch_seed, 0), Some(leader_w0));
    assert!(committee.get_member(&leader_w0).is_some());
    // Different waves select across members deterministically.
    let leader_set: BTreeSet<Address> = (0..32u64)
        .filter_map(|w| wave_leader(&committee, epoch_seed, w))
        .collect();
    assert!(leader_set.len() >= 3);

    // 2. Build 3 rounds (rounds 0, 1, 2) with overlapping op IDs so wave 0 commits!
    let op_a = Hash32::from_bytes([0xa1; 32]);
    let op_b = Hash32::from_bytes([0xb2; 32]);
    let op_c = Hash32::from_bytes([0xc3; 32]);
    let op_d = Hash32::from_bytes([0xd4; 32]);

    let r0: Vec<DagVertex> = vec![
        DagVertex::sign(chain, epoch, 0, &mut kps[0], vec![], vec![op_a, op_b]).unwrap(),
        DagVertex::sign(chain, epoch, 0, &mut kps[1], vec![], vec![op_b, op_c]).unwrap(),
        DagVertex::sign(chain, epoch, 0, &mut kps[2], vec![], vec![op_c, op_d]).unwrap(),
        DagVertex::sign(chain, epoch, 0, &mut kps[3], vec![], vec![op_d, op_a]).unwrap(),
    ];
    let r0_ids: Vec<Hash32> = r0.iter().map(|v| v.id).collect();
    let r1: Vec<DagVertex> = (0..4)
        .map(|i| DagVertex::sign(chain, epoch, 1, &mut kps[i], r0_ids.clone(), vec![]).unwrap())
        .collect();
    let r1_ids: Vec<Hash32> = r1.iter().map(|v| v.id).collect();
    let r2: Vec<DagVertex> = (0..4)
        .map(|i| DagVertex::sign(chain, epoch, 2, &mut kps[i], r1_ids.clone(), vec![]).unwrap())
        .collect();

    // Feed identical vertices to two engines in OPPOSING insertion orders!
    let mut dag_fwd = BftDagEngine::new(committee.clone(), chain);
    let mut dag_rev = BftDagEngine::new(committee.clone(), chain);
    for v in r0.iter().chain(r1.iter()).chain(r2.iter()) {
        assert!(dag_fwd.insert_vertex(v.clone()));
    }
    for v in r0
        .iter()
        .rev()
        .chain(r1.iter().rev())
        .chain(r2.iter().rev())
    {
        assert!(dag_rev.insert_vertex(v.clone()));
    }

    let wave_fwd = dag_fwd
        .linearize_committed_wave(epoch_seed, 0, 100)
        .expect("wave 0 commits");
    let wave_rev = dag_rev
        .linearize_committed_wave(epoch_seed, 0, 100)
        .expect("wave 0 commits in reverse order");
    assert_eq!(wave_fwd, wave_rev);
    assert_eq!(wave_fwd.epoch, epoch);
    assert_eq!(wave_fwd.wave, 0);
    assert_eq!(
        wave_fwd.batch_digest,
        CommittedDagWave::compute_batch_digest(epoch, 0, wave_fwd.anchor_id, &wave_fwd.ordered_ops)
    );
    // Re-linearizing wave 0 returns None (idempotent / monotonic).
    assert!(
        dag_fwd
            .linearize_committed_wave(epoch_seed, 0, 100)
            .is_none()
    );
    // Unique ops only (`op_a..op_d` appear at most once in the leader's cone).
    let unique_ops: BTreeSet<Hash32> = wave_fwd.ordered_ops.iter().copied().collect();
    assert_eq!(unique_ops.len(), wave_fwd.ordered_ops.len());
    assert_eq!(wave_fwd.ordered_ops.len(), 2); // Round-0 anchor has no parents -> only its own 2 ops!

    // Advance to Wave 1 (rounds 3, 4, 5): round 3 anchor pulls in the remaining uncommitted
    // round-0..=2 vertices and deduplicates ops already ordered in wave 0!
    let r2_ids: Vec<Hash32> = r2.iter().map(|v| v.id).collect();
    let op_e = Hash32::from_bytes([0xe5; 32]);
    let r3: Vec<DagVertex> = (0..4)
        .map(|i| {
            DagVertex::sign(
                chain,
                epoch,
                3,
                &mut kps[i],
                r2_ids.clone(),
                vec![op_e, op_a],
            )
            .unwrap()
        })
        .collect();
    let r3_ids: Vec<Hash32> = r3.iter().map(|v| v.id).collect();
    let r4: Vec<DagVertex> = (0..4)
        .map(|i| DagVertex::sign(chain, epoch, 4, &mut kps[i], r3_ids.clone(), vec![]).unwrap())
        .collect();
    let r4_ids: Vec<Hash32> = r4.iter().map(|v| v.id).collect();
    let r5: Vec<DagVertex> = (0..4)
        .map(|i| DagVertex::sign(chain, epoch, 5, &mut kps[i], r4_ids.clone(), vec![]).unwrap())
        .collect();
    for v in r3.iter().chain(r4.iter()).chain(r5.iter()) {
        assert!(dag_fwd.insert_vertex(v.clone()));
    }
    for v in r3
        .iter()
        .rev()
        .chain(r4.iter().rev())
        .chain(r5.iter().rev())
    {
        assert!(dag_rev.insert_vertex(v.clone()));
    }
    let wave1_fwd = dag_fwd
        .linearize_committed_wave(epoch_seed, 1, 100)
        .expect("wave 1 commits");
    let wave1_rev = dag_rev
        .linearize_committed_wave(epoch_seed, 1, 100)
        .expect("wave 1 commits identically under reverse arrival");
    assert_eq!(wave1_fwd, wave1_rev);
    // Every op from wave 0 is excluded from wave 1; all remaining 3 unique ops appear once.
    for op in &wave_fwd.ordered_ops {
        assert!(!wave1_fwd.ordered_ops.contains(op));
    }
    assert_eq!(wave1_fwd.ordered_ops.len(), 3);
    assert!(wave1_fwd.ordered_ops.contains(&op_e));

    // 3. DagOrderVote & DagOrderCertificate verification with hybrid keys (`>= 2f+1`).
    let sign_order_vote = |kp: &mut Keypair, w: &CommittedDagWave| -> DagOrderVote {
        let msg = dag_order_vote_message(&chain, w.epoch, w.wave, w.anchor_id, w.batch_digest);
        DagOrderVote {
            epoch: w.epoch,
            wave: w.wave,
            anchor_id: w.anchor_id,
            batch_digest: w.batch_digest,
            validator: kp.address(),
            signature: kp.sign(msg.as_bytes()).to_bytes(),
        }
    };
    let votes: Vec<DagOrderVote> = kps
        .iter_mut()
        .map(|kp| sign_order_vote(kp, &wave1_fwd))
        .collect();
    for (v, &w) in votes.iter().zip(&weights) {
        assert_eq!(v.verify(&chain, &committee), Some(w));
        assert_eq!(DagOrderVote::from_bytes(&v.to_bytes()), Some(v.clone()));
    }

    // Quorum of `[kps[1], kps[2], kps[3]]` = 150 + 200 + 150 = 500 >= 401 -> valid cert!
    let cert = DagOrderCertificate::from_votes(&chain, &committee, &votes[1..])
        .expect("quorum cert builds");
    assert!(cert.verify(&chain, &committee));
    let wire = cert.to_bytes();
    assert_eq!(wire.len(), cert.encoded_len());
    assert_eq!(DagOrderCertificate::from_bytes(&wire), Some(cert.clone()));
    assert!(DagOrderCertificate::from_bytes(&wire[..wire.len() - 1]).is_none());

    // Below quorum (`[kps[0], kps[1]]` = 250 < 401) -> rejected!
    assert!(DagOrderCertificate::from_votes(&chain, &committee, &votes[..2]).is_none());
    let short_cert = DagOrderCertificate {
        votes: cert.votes[..2].to_vec(),
        ..cert.clone()
    };
    assert!(!short_cert.verify(&chain, &committee));

    // Duplicate signer -> rejected!
    let mut dup_cert = short_cert.clone();
    dup_cert.votes.push(dup_cert.votes[0].clone());
    assert!(!dup_cert.verify(&chain, &committee));

    // Wrong chain or tampered batch_digest -> rejected!
    let other_chain = ChainDomain::new("xcr-other-dag", Hash32::ZERO);
    assert!(!cert.verify(&other_chain, &committee));
    let mut tampered = cert.clone();
    tampered.batch_digest = Hash32::from_bytes([0xff; 32]);
    assert!(!tampered.verify(&chain, &committee));

    // 4. DagSafetyState anti-equivocation + round-trip.
    let mut safety = DagSafetyState::new(epoch);
    assert!(safety.record_authored_round(0, r0[0].id));
    assert!(safety.record_authored_round(0, r0[0].id)); // idempotent
    assert!(!safety.record_authored_round(0, r0[1].id)); // conflicting vertex refused!
    assert!(safety.record_order_vote(1, wave1_fwd.anchor_id, wave1_fwd.batch_digest));
    assert!(safety.record_order_vote(1, wave1_fwd.anchor_id, wave1_fwd.batch_digest));
    assert!(!safety.record_order_vote(1, wave1_fwd.anchor_id, Hash32::from_bytes([0xee; 32])));

    let encoded = safety.encode();
    assert_eq!(DagSafetyState::decode(&encoded), Some(safety));
    assert!(DagSafetyState::decode(&encoded[..encoded.len() - 1]).is_none());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(DagSafetyState::decode(&trailing).is_none());
}
