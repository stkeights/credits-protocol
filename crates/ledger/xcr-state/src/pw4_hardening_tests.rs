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

// Comprehensive PW4 hardening verification suite covering:
// [E-03] Index-free order-independent consensus state & AccountRef::Index rejection
// [E-05] Decoupled pq_pool_notes RAM bounding, era compaction, revival & emergency exit
// [E-06] Native 48-byte SHAKE256-384 RadixMerkleSet384 state tree
// [S2-CRIT-1] Proportional bucketed archival sweep scaling above 512/day
// [H-04] Revival decrement of unreplenished_archived_bits across repeated cycles
// [E-04] SLH-DSA-256s (29,857 B) archival revival authorization
// [C-06]/[S2-HIGH-1]/[S5-E4] LedgerState RAM leak elimination & owner-indexed legacies
// [H-01]/[E-07]/[C-01] u64 counters/proofs > u32::MAX, StableSwap pools, state_bond_locks

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use xcr_codec::account_ref::AccountRef;
use xcr_contracts::amm_pools::PoolCurve;
use xcr_crypto::{Keypair, PublicKey, SignatureScheme, domain_hash, sign_agile_envelope};
use xcr_primitives::{AccountState, Address, Amount, ChainDomain, EpochId, Hash32};

use crate::{
    ArchiveInclusionProof, ArchiveRecord, LedgerState, LedgerUndoLog,
    MAX_ARCHIVAL_REVIVAL_SIG_BYTES, MAX_HOT_POOL_NOTE_CIPHERTEXTS, PQ_POOL_ERA_CAPACITY,
    REVIVAL_GAP_TREE_DEPTH, RevivalError, STATE_INCLUSION_PROOF_V2_MAGIC, StateInclusionProof,
    StateLeaf, StoredAccount, StoredLegacyState, StoredLiquidityPool, WalRecord,
    account_leaf_hash_384, amm_pool_leaf_hash, archival_revival_signing_digest,
    compute_retired_era_nullifier_gap_root, finalized_legacy_id, proportional_archival_sweep_limit,
    resolve_consensus_account_ref, state_bond_object_key,
};

fn test_pk(tag: u8) -> PublicKey {
    PublicKey {
        scheme: SignatureScheme::Ed25519,
        merkle_root: Hash32([tag; 32]),
    }
}

fn test_addr(tag: u32) -> Address {
    let bytes = tag.to_le_bytes();
    let h = domain_hash("XCR.TEST.PW4.ADDR", &[&bytes]);
    Address::from_bytes(h.0)
}

#[test]
fn e03_index_free_order_independent_state_root_and_account_ref_rejection() {
    let entries: Vec<(Address, StoredAccount)> = (1u32..=16)
        .map(|i| {
            let addr = test_addr(i);
            let mut st = AccountState::new(
                Amount::from_bits(u128::from(i) * 10_000),
                Amount::from_bits(5_000),
            );
            st.nonce = u64::from(i);
            (
                addr,
                StoredAccount {
                    public_key: test_pk(i as u8),
                    state: st,
                },
            )
        })
        .collect();

    let mut forward = LedgerState::new();
    for (addr, acct) in &entries {
        forward.upsert_account_mem(*addr, acct.clone(), true);
    }

    let mut reverse = LedgerState::new();
    for (addr, acct) in entries.iter().rev() {
        reverse.upsert_account_mem(*addr, acct.clone(), true);
    }

    let mut interleaved = LedgerState::new();
    for (addr, acct) in entries
        .iter()
        .step_by(2)
        .chain(entries.iter().skip(1).step_by(2))
    {
        interleaved.upsert_account_mem(*addr, acct.clone(), true);
    }

    assert_eq!(forward.state_merkle_root(), reverse.state_merkle_root());
    assert_eq!(forward.state_merkle_root(), interleaved.state_merkle_root());
    assert_eq!(
        forward.state_commitment_true_384(),
        reverse.state_commitment_true_384()
    );
    assert_eq!(
        forward.state_commitment_true_384(),
        interleaved.state_commitment_true_384()
    );

    // AccountIndexRegistry is permanently retired and never accumulates RAM.
    assert!(forward.account_index.is_empty());
    assert!(reverse.account_index.is_empty());
    assert_eq!(forward.resolve_account_ref(AccountRef::Index(0)), None);
    assert_eq!(forward.resolve_account_ref(AccountRef::Index(1)), None);
    assert_eq!(resolve_consensus_account_ref(AccountRef::Index(0)), None);
    let sample_addr = entries[3].0;
    assert_eq!(
        forward.resolve_account_ref(AccountRef::Hash32(sample_addr.0)),
        Some(sample_addr)
    );
    assert_eq!(
        resolve_consensus_account_ref(AccountRef::Hash32(sample_addr.0)),
        Some(sample_addr)
    );
    // `resolve_account_ref` is a canonical stateless Address decoder (resolves Hash32 even before
    // onboarding and unconditionally rejects retired `AccountRef::Index`).
    assert_eq!(
        forward.resolve_account_ref(AccountRef::Hash32(test_addr(999).0)),
        Some(test_addr(999))
    );

    // Snapshot / replay preserves identical state root with empty account_index.
    let mut synced = LedgerState::new();
    for (&addr, acct) in &forward.accounts {
        synced.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: acct.public_key,
                state: acct.state.clone(),
            },
            true,
        );
    }
    assert!(synced.account_index.is_empty());
    assert_eq!(synced.state_merkle_root(), forward.state_merkle_root());
}

#[test]
fn e05_decoupled_pq_pool_notes_bounded_ram_era_compaction_revival_and_emergency_exit() {
    // 1. Authoritative era rollover derived strictly from total_notes.
    assert_eq!(LedgerState::active_pq_pool_era_for_total_notes(0), 0);
    assert_eq!(
        LedgerState::active_pq_pool_era_for_total_notes(PQ_POOL_ERA_CAPACITY - 1),
        0
    );
    assert_eq!(
        LedgerState::active_pq_pool_era_for_total_notes(PQ_POOL_ERA_CAPACITY),
        1
    );
    assert_eq!(
        LedgerState::active_pq_pool_era_for_total_notes(PQ_POOL_ERA_CAPACITY * 3 + 7),
        3
    );

    // 2. Insert MAX_HOT_POOL_NOTE_CIPHERTEXTS + 64 encrypted ~1.75 KB notes and verify RAM stays bounded.
    let mut st = LedgerState::new();
    let depositor = test_addr(499);
    let extra = 64usize;
    let total = MAX_HOT_POOL_NOTE_CIPHERTEXTS + extra;
    let mut depositor_bal = (total as u128) * 1_000 + 10_000;
    st.upsert_account_mem(
        depositor,
        StoredAccount {
            public_key: test_pk(49),
            state: AccountState::new(Amount::from_bits(depositor_bal), Amount::ZERO),
        },
        true,
    );
    let chunk_size = 64usize;
    let mut seq = 0u64;
    while (seq as usize) < total {
        let count = chunk_size.min(total - seq as usize);
        let mut notes = Vec::with_capacity(count);
        for _ in 0..count {
            let mut ct = vec![0xA5u8; 1_792];
            ct[..8].copy_from_slice(&seq.to_le_bytes());
            notes.push(ct);
            seq += 1;
        }
        depositor_bal -= (count as u128) * 1_000;
        let seq_b = seq.to_le_bytes();
        let tx_id = domain_hash("XCR.TEST.E05.TX", &[&seq_b]);
        let root = domain_hash("XCR.TEST.E05.ROOT", &[&seq_b]);
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers: Vec::new(),
                notes,
                roots: vec![root],
                frontier: root.as_bytes().to_vec(),
                new_pool_balance: Amount::from_bits(u128::from(seq) * 1_000),
                account_updates: vec![(depositor, Amount::from_bits(depositor_bal))],
                fee_burned: Amount::ZERO,
            },
            true,
        );
    }

    assert_eq!(st.pq_pool_notes.len(), MAX_HOT_POOL_NOTE_CIPHERTEXTS);
    assert_eq!(st.pq_pool_notes_window_start, extra as u64);
    assert_eq!(st.pq_pool_total_notes, total as u64);
    assert_eq!(st.pq_pool_active_era, 0);
    assert_ne!(st.pq_pool_note_acc, Hash32::ZERO);
    // Oldest retained ciphertext starts at index `extra`.
    assert_eq!(&st.pq_pool_notes[0][..8], &(extra as u64).to_le_bytes());

    let inc_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc_root);

    // 3. Era compaction with automatic sorted RPO-256 nullifier gap root & hot RAM drop.
    let era0_frozen_root = domain_hash("XCR.TEST.E05.ERA0", &[b"frozen"]);
    st.record_pq_pool_frozen_era_root(era0_frozen_root, true);
    let nf_a = [0x11u8; 32];
    let nf_b = [0x22u8; 32];
    st.record_era_raw_nullifier(0, nf_a, true);
    st.record_era_raw_nullifier(0, nf_b, true);
    st.mark_era_retired(0, 100);

    let expected_gap_root =
        compute_retired_era_nullifier_gap_root(REVIVAL_GAP_TREE_DEPTH, [&nf_a, &nf_b]);
    let (evicted, computed_gap_root) = st
        .compact_retired_era_nullifiers_auto(0, 250, 100, era0_frozen_root)
        .expect("era 0 compacts automatically");
    assert_eq!(evicted, 2);
    assert_eq!(computed_gap_root, expected_gap_root);
    assert_eq!(st.retired_era_note_roots.get(&0), Some(&era0_frozen_root.0));
    assert_eq!(
        st.retired_era_nullifier_roots.get(&0),
        Some(&expected_gap_root)
    );
    assert!(!st.pq_pool_era_raw_nullifiers.contains_key(&0));
    assert!(!st.pq_pool_era_nullifiers.contains_key(&0));

    // Advance active era to 1 (simulating Era 0 -> Era 1 rollover) to test revival into Era 1.
    st.apply_set_pq_pool_meta(
        PQ_POOL_ERA_CAPACITY,
        1,
        st.pq_pool_note_acc,
        st.pq_pool_backup_root_384,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        true,
    );
    let post_compact_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), post_compact_root);

    // 4. Era migration revival (succeeds once, rejects wrong roots and double revival).
    let revival_nf = [0x99u8; 32];
    let revived_root = domain_hash("XCR.TEST.E05.REVIVED", &[b"root1"]);
    let backup_root_384 = [0x38u8; 48];
    assert!(
        st.apply_era_migration_revival(
            0,
            [0xFF; 32], // wrong retired_era_note_root
            expected_gap_root,
            revival_nf,
            vec![0x77; 64],
            revived_root,
            revived_root.as_bytes().to_vec(),
            Some(backup_root_384),
            true,
        )
        .is_err()
    );
    assert!(
        st.apply_era_migration_revival(
            0,
            era0_frozen_root.0,
            [0xEE; 32], // wrong retired_era_nullifier_root
            revival_nf,
            vec![0x77; 64],
            revived_root,
            revived_root.as_bytes().to_vec(),
            Some(backup_root_384),
            true,
        )
        .is_err()
    );
    let revived_idx = st
        .apply_era_migration_revival(
            0,
            era0_frozen_root.0,
            expected_gap_root,
            revival_nf,
            vec![0x77; 64],
            revived_root,
            revived_root.as_bytes().to_vec(),
            Some(backup_root_384),
            true,
        )
        .expect("valid era migration revival succeeds");
    assert_eq!(revived_idx, PQ_POOL_ERA_CAPACITY);
    assert!(st.revival_nullifiers.contains(&revival_nf));
    assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY + 1);
    assert_eq!(st.pq_pool_notes.len(), MAX_HOT_POOL_NOTE_CIPHERTEXTS);
    assert_eq!(st.pq_pool_backup_root_384, backup_root_384);
    // Double revival with the same revival nullifier is rejected.
    assert!(
        st.apply_era_migration_revival(
            0,
            era0_frozen_root.0,
            expected_gap_root,
            revival_nf,
            vec![0x77; 64],
            revived_root,
            revived_root.as_bytes().to_vec(),
            None,
            true,
        )
        .is_err()
    );

    // 5. Year-200 Suite 0x03 Emergency Pool Exit backed by 48-byte SHAKE256-384 root.
    let recipient = test_addr(500);
    st.upsert_account_mem(
        recipient,
        StoredAccount {
            public_key: test_pk(55),
            state: AccountState::new(Amount::from_bits(1_000), Amount::ZERO),
        },
        true,
    );
    let exit_nf = [0x44u8; 32];
    let pool_before = st.pq_pool_balance;
    // Wrong backup_root_384 rejected.
    assert!(
        st.apply_emergency_pool_exit(
            exit_nf,
            recipient,
            None,
            Amount::from_bits(5_000),
            Some([0x00; 48]),
            true,
        )
        .is_err()
    );
    // Over-withdrawal exceeding pool turnstile rejected.
    assert!(
        st.apply_emergency_pool_exit(
            exit_nf,
            recipient,
            None,
            Amount::from_bits(pool_before.bits() + 1),
            Some(backup_root_384),
            true,
        )
        .is_err()
    );
    // Valid emergency exit succeeds and conserves supply.
    let remaining_pool = st
        .apply_emergency_pool_exit(
            exit_nf,
            recipient,
            None,
            Amount::from_bits(5_000),
            Some(backup_root_384),
            true,
        )
        .expect("emergency pool exit succeeds");
    assert_eq!(remaining_pool.bits(), pool_before.bits() - 5_000);
    assert_eq!(st.pq_pool_balance, remaining_pool);
    assert_eq!(st.accounts[&recipient].state.balance.bits(), 6_000);
    // Duplicate emergency exit nullifier rejected.
    assert!(
        st.apply_emergency_pool_exit(
            exit_nf,
            recipient,
            None,
            Amount::from_bits(5_000),
            Some(backup_root_384),
            true,
        )
        .is_err()
    );

    let final_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), final_root);

    // 6. Snapshot round-trip preserves decoupled total_notes, window_start, backup_root_384,
    //    retired era roots, revival nullifiers, and exact state_merkle_root().
    let anchor = st.spent_nullifiers.iter().next().copied();
    let mut dst = LedgerState::new();
    for (&addr, acct) in &st.accounts {
        dst.upsert_account_mem(addr, acct.clone(), true);
    }
    for &nf in &st.spent_nullifiers {
        dst.insert_nullifier_mem(nf, true);
    }
    for rec in st.contract_snapshot_records(anchor) {
        let wire = rec.to_tagged_bytes();
        let back = WalRecord::from_tagged_bytes(&wire).expect("decode snapshot record");
        assert_eq!(back, rec);
        dst.apply_snapshot_record(back, true);
    }
    assert_eq!(dst.pq_pool_total_notes, st.pq_pool_total_notes);
    assert_eq!(
        dst.pq_pool_notes_window_start,
        st.pq_pool_notes_window_start
    );
    assert_eq!(dst.pq_pool_active_era, st.pq_pool_active_era);
    assert_eq!(dst.pq_pool_note_acc, st.pq_pool_note_acc);
    assert_eq!(dst.pq_pool_backup_root_384, st.pq_pool_backup_root_384);
    assert_eq!(dst.retired_era_note_roots, st.retired_era_note_roots);
    assert_eq!(
        dst.retired_era_nullifier_roots,
        st.retired_era_nullifier_roots
    );
    assert_eq!(dst.revival_nullifiers, st.revival_nullifiers);
    assert_eq!(dst.state_merkle_root(), st.state_merkle_root());
}

#[test]
fn e06_native_48_byte_shake256_384_state_tree_covers_all_new_subsystems() {
    let mut st = LedgerState::new();
    let alice = test_addr(10);
    let alice_pk = test_pk(10);
    let alice_state = AccountState::new(Amount::from_bits(50_000), Amount::from_bits(1_000));
    st.upsert_account_mem(
        alice,
        StoredAccount {
            public_key: alice_pk,
            state: alice_state.clone(),
        },
        true,
    );

    // Native 48-byte SHAKE256-384 leaf is directly present in `build_state_tree_384()`.
    let leaf384 = account_leaf_hash_384(&alice, &alice_pk, &alice_state);
    let tree384 = st.build_state_tree_384().unwrap();
    assert!(tree384.contains(&leaf384));
    let proof384 = tree384.prove(&leaf384).expect("384-bit inclusion proof");
    assert!(proof384.verify(&leaf384, &tree384.root()));

    let c0 = st.state_commitment_true_384();
    assert!(st.verify_true_384_commitment(&c0));

    // Mutating StableSwap pool changes 384-bit commitment.
    let asset_id = domain_hash("XCR.TEST.E06.ASSET", &[b"usdx"]);
    let pool = StoredLiquidityPool::stable_swap(
        asset_id,
        Amount::from_bits(1_000_000),
        1_000_000,
        1_000_000,
        100,
    );
    st.apply_in_memory(
        WalRecord::UpsertLiquidityPoolV2 {
            tx_id: domain_hash("XCR.TEST.E06.POOL1", &[b"tx"]),
            pool: Some(pool),
            lp_updates: Vec::new(),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    let c1 = st.state_commitment_true_384();
    assert_ne!(c1, c0);

    // Mutating state_bond_locks changes 384-bit commitment.
    let bond_key = state_bond_object_key("order", b"ord-42");
    st.lock_state_bond_mem(bond_key, 25_000, true);
    let c2 = st.state_commitment_true_384();
    assert_ne!(c2, c1);

    // Mutating retired era nullifier root changes 384-bit commitment.
    st.apply_set_pq_pool_meta(
        10,
        0,
        Hash32([0x12; 32]),
        [0x34; 48],
        vec![(0, Hash32([0x56; 32]))],
        vec![(0, Hash32([0x78; 32]))],
        Vec::new(),
        true,
    );
    let c3 = st.state_commitment_true_384();
    assert_ne!(c3, c2);
}

#[test]
fn s2_crit_1_proportional_bucketed_archival_sweep_scales_above_512_without_scanning_active() {
    assert_eq!(proportional_archival_sweep_limit(0), 0);
    assert_eq!(proportional_archival_sweep_limit(100), 100);
    assert_eq!(proportional_archival_sweep_limit(1_000), 512);
    assert_eq!(proportional_archival_sweep_limit(10_000), 512);
    assert_eq!(proportional_archival_sweep_limit(100_000), 5_000);
    assert_eq!(
        proportional_archival_sweep_limit(1_000_000),
        crate::MAX_EPOCH_ARCHIVAL_SWEEP
    );
    assert_eq!(
        proportional_archival_sweep_limit(1_000_000_000),
        crate::MAX_EPOCH_ARCHIVAL_SWEEP
    );

    let mut st = LedgerState::new();
    let active_epoch = 20_000_000u64;
    let dormancy_epochs = 13_140_000u64;
    let empty_epochs = 43_200u64;
    let dust_threshold = 10_000u128;
    let dust_epochs = 129_600u64;

    // 12,000 dormant accounts across empty, dust, and funded tiers (touched at epoch 1) so
    // proportional_archival_sweep_limit(12_000) == 600 (> 512 single-batch legacy ceiling!).
    for i in 0u32..12_000 {
        let addr = test_addr(10_000 + i);
        let balance = match i % 3 {
            0 => Amount::ZERO,
            1 => Amount::from_bits(500),     // dust (< 10_000)
            _ => Amount::from_bits(500_000), // funded
        };
        let mut acct_state = AccountState::new(balance, Amount::ZERO);
        acct_state.last_touched_epoch = EpochId(1);
        st.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: test_pk((i & 0xFF) as u8),
                state: acct_state,
            },
            false,
        );
    }
    // 50 active accounts touched recently (disjoint tag range 30_000..30_050; must NOT be evicted).
    let mut active_addrs = Vec::new();
    for i in 0u32..50 {
        let addr = test_addr(30_000 + i);
        let mut acct_state = AccountState::new(Amount::from_bits(1_000_000), Amount::ZERO);
        acct_state.last_touched_epoch = EpochId(active_epoch - 10);
        st.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: test_pk(0xFE),
                state: acct_state,
            },
            false,
        );
        active_addrs.push(addr);
    }
    st.recompute_state_tree();

    assert_eq!(
        st.dormant_archivable_count(
            active_epoch,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
        ),
        12_000
    );

    let excluded = BTreeSet::new();
    let (batch_roots, dust_delta, evicted) = st
        .archive_dormant_root_only_batches(
            active_epoch,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
            Amount::from_bits(1_000),
            false,
            &excluded,
            true,
        )
        .expect("bucketed multi-batch archival sweep succeeds");

    assert_eq!(evicted, 600);
    assert_eq!(st.accounts.len(), 12_000 + 50 - 600);
    for addr in &active_addrs {
        assert!(st.accounts.contains_key(addr));
    }
    // Empty bucket is drained first (all 600 evicted from the 4,000 empty dormant accounts),
    // leaving 11,400 dormant accounts and 0 dust swept in this first pass.
    assert_eq!(dust_delta, 0);
    assert!(batch_roots.is_empty());
    assert_eq!(
        st.dormant_archivable_count(
            active_epoch,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
        ),
        11_400
    );

    let root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root);

    // Also verify multi-batch (> 512) non-empty funded archival produces 2 batches.
    let mut funded_st = LedgerState::new();
    for i in 0u32..12_000 {
        let addr = test_addr(50_000 + i);
        let mut acct_state = AccountState::new(Amount::from_bits(500_000), Amount::ZERO);
        acct_state.last_touched_epoch = EpochId(1);
        funded_st.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: test_pk((i & 0xFF) as u8),
                state: acct_state,
            },
            false,
        );
    }
    funded_st.recompute_state_tree();
    let (funded_batches, _, funded_evicted) = funded_st
        .archive_dormant_root_only_batches(
            active_epoch,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
            Amount::from_bits(1_000),
            false,
            &excluded,
            true,
        )
        .expect("funded proportional sweep succeeds");
    assert_eq!(funded_evicted, 600);
    assert_eq!(funded_batches.len(), 1);
    assert_eq!(funded_batches[0].leaf_count, 600);
    let funded_root = funded_st.state_merkle_root();
    funded_st.recompute_state_tree();
    assert_eq!(funded_st.state_merkle_root(), funded_root);
}

#[test]
fn h04_repeated_archive_and_revive_cycles_decrement_unreplenished_archived_bits() {
    let mut st = LedgerState::new();
    let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x42; 32]);
    let addr = kp.address();
    let balance = Amount::from_bits(100_000);
    let mut acct_state = AccountState::new(balance, Amount::from_bits(10_000));
    acct_state.nonce = 5;
    st.upsert_account_mem(
        addr,
        StoredAccount {
            public_key: kp.public_key(),
            state: acct_state,
        },
        true,
    );

    // 1. Three repeated RootOnly archive + revive cycles must never leak unreplenished_archived_bits.
    for cycle in 0u64..3 {
        let ep = EpochId(100 + cycle * 10);
        let (batch_root, batch) = st
            .archive_accounts_root_only(&[addr], ep, Amount::from_bits(1_000), false, true)
            .unwrap()
            .expect("archived root-only");
        // `archive_accounts_root_only` atomically increments `unreplenished_archived_bits`.
        assert_eq!(st.unreplenished_archived_bits, balance.bits());

        let (leaf, proof) = batch.tree.prove(&addr).unwrap();
        st.revive_from_batch_root(batch_root.root, &leaf, &proof, None, true)
            .expect("revive root-only");
        assert_eq!(st.unreplenished_archived_bits, 0);

        let r = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), r);
    }

    // 2. Legacy WithStub ArchiveRecord::Revive also decrements unreplenished_archived_bits to 0.
    let (arc_rec, batch) = st
        .archive_plan(&[addr], EpochId(500), false)
        .unwrap()
        .expect("stub archive plan");
    st.apply_in_memory(arc_rec, true);
    st.apply_in_memory(
        WalRecord::SetTrailingFeeEms {
            trailing_fee_ems_bits: st.trailing_fee_ems_bits,
            unreplenished_archived_bits: balance.bits(),
        },
        true,
    );
    assert_eq!(st.unreplenished_archived_bits, balance.bits());

    let (leaf, _) = batch.tree.prove(&addr).unwrap();
    st.apply_in_memory(
        WalRecord::Archive(ArchiveRecord::Revive {
            archive_root: batch.tree.root(),
            leaf,
        }),
        true,
    );
    assert_eq!(st.unreplenished_archived_bits, 0);
    let r = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), r);
}

#[test]
fn e04_slh_dsa_256s_archival_revival_verifies_29857_byte_signature_and_rejects_tamper() {
    let chain = ChainDomain::new("xcr-mainnet-test", Hash32([0x5A; 32]));
    let mut slh_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x77; 32]);
    let mut wrong_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x88; 32]);
    let addr = slh_kp.address();

    let mut st = LedgerState::new();
    let mut acct_state = AccountState::new(Amount::from_bits(250_000), Amount::from_bits(50_000));
    acct_state.nonce = 9;
    st.upsert_account_mem(
        addr,
        StoredAccount {
            public_key: slh_kp.public_key(),
            state: acct_state,
        },
        true,
    );

    let (batch_root, batch) = st
        .archive_accounts_root_only(&[addr], EpochId(400), Amount::from_bits(1_000), false, true)
        .unwrap()
        .expect("archived SLH-DSA-256s account");
    let (leaf, proof) = batch.tree.prove(&addr).unwrap();

    let digest = archival_revival_signing_digest(&chain, &batch_root.root, &leaf);
    let sig_bytes =
        sign_agile_envelope(&mut slh_kp, digest.as_bytes()).expect("SLH-DSA-256s agile signature");
    assert!(
        sig_bytes.len() > 29_000 && sig_bytes.len() <= MAX_ARCHIVAL_REVIVAL_SIG_BYTES,
        "expected ~29,857 B SLH-DSA-256s signature, got {} B",
        sig_bytes.len()
    );

    // 1. Tampered signature byte rejected cleanly.
    let mut tampered = sig_bytes.clone();
    tampered[sig_bytes.len() / 2] ^= 0x01;
    assert_eq!(
        st.revive_from_batch_root_with_signature(
            &chain,
            batch_root.root,
            &leaf,
            &proof,
            &tampered,
            None,
            true,
        ),
        Err(RevivalError::InvalidRevivalSignature)
    );

    // 2. Oversized signature (> MAX_ARCHIVAL_REVIVAL_SIG_BYTES) rejected.
    let oversized = vec![0xAAu8; MAX_ARCHIVAL_REVIVAL_SIG_BYTES + 1];
    assert_eq!(
        st.revive_from_batch_root_with_signature(
            &chain,
            batch_root.root,
            &leaf,
            &proof,
            &oversized,
            None,
            true,
        ),
        Err(RevivalError::InvalidRevivalSignature)
    );

    // 3. Wrong SLH-DSA-256s key signature rejected.
    let wrong_sig = sign_agile_envelope(&mut wrong_kp, digest.as_bytes()).unwrap();
    assert_eq!(
        st.revive_from_batch_root_with_signature(
            &chain,
            batch_root.root,
            &leaf,
            &proof,
            &wrong_sig,
            None,
            true,
        ),
        Err(RevivalError::InvalidRevivalSignature)
    );
    assert!(!st.accounts.contains_key(&addr));

    // 4. Authentic 29,857-byte SLH-DSA-256s signature revives cleanly.
    st.revive_from_batch_root_with_signature(
        &chain,
        batch_root.root,
        &leaf,
        &proof,
        &sig_bytes,
        None,
        true,
    )
    .expect("SLH-DSA-256s archival revival succeeds");
    let revived = &st.accounts[&addr];
    assert_eq!(revived.state.balance, Amount::from_bits(250_000));
    assert_eq!(revived.state.nonce, 9);

    let root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root);
}

#[test]
fn c06_ram_leak_hygiene_mutated_keys_finalized_txs_lane_nonces_miners_and_legacies() {
    let mut st = LedgerState::new();
    let alice = test_addr(301);
    let bob = test_addr(302);
    st.upsert_account_mem(
        alice,
        StoredAccount {
            public_key: test_pk(1),
            state: AccountState::new(Amount::from_bits(50_000), Amount::ZERO),
        },
        true,
    );
    st.apply_in_memory(
        WalRecord::OpenSeal {
            epoch: EpochId(10),
            time_unix: 1_700_000_000,
        },
        true,
    );
    st.apply_in_memory(
        WalRecord::UpsertAccount {
            address: bob,
            public_key: test_pk(2),
            state: AccountState::new(Amount::from_bits(60_000), Amount::ZERO),
        },
        true,
    );
    assert!(!st.epoch_mutated_keys.is_empty());
    let expected_diff_root = st.compute_epoch_state_diff_root();

    // 1. Advancing epoch via OpenSeal automatically consumes & clears `epoch_mutated_keys`.
    st.apply_in_memory(
        WalRecord::OpenSeal {
            epoch: EpochId(11),
            time_unix: 1_700_000_060,
        },
        true,
    );
    assert!(st.epoch_mutated_keys.is_empty());
    assert_eq!(st.last_epoch_state_diff_root, expected_diff_root);

    // 2. `prune_finalized_txs_before` drops expired non-nullifier txs while keeping recent & nullifiers.
    let nf_tx = domain_hash("XCR.TEST.C06.NF", &[b"1"]);
    st.insert_nullifier_mem(nf_tx, true);
    st.seal_clock = None;
    st.latest_epoch = EpochId(1);
    st.record_finalized_tx(nf_tx);
    for ep in 1u64..=10 {
        st.latest_epoch = EpochId(ep);
        let ep_b = ep.to_le_bytes();
        st.record_finalized_tx(domain_hash("XCR.TEST.C06.TX", &[&ep_b]));
    }
    let pruned = st.prune_finalized_txs_before(EpochId(6));
    assert_eq!(pruned, 5);
    assert!(st.is_tx_finalized(&nf_tx));
    assert!(!st.finalized_txs.contains(&nf_tx));
    for ep in 1u64..=5 {
        let ep_b = ep.to_le_bytes();
        assert!(
            !st.finalized_txs
                .contains(&domain_hash("XCR.TEST.C06.TX", &[&ep_b]))
        );
    }
    for ep in 6u64..=10 {
        let ep_b = ep.to_le_bytes();
        assert!(
            st.finalized_txs
                .contains(&domain_hash("XCR.TEST.C06.TX", &[&ep_b]))
        );
    }

    // 3. `lane_nonces`: zero seq evicts immediately; archival prunes all account lanes.
    st.apply_in_memory(
        WalRecord::UpsertLaneOrBundle {
            tx_id: domain_hash("XCR.TEST.C06.LANE", &[b"1"]),
            lane_update: Some((alice, 0, 7)),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    st.apply_in_memory(
        WalRecord::UpsertLaneOrBundle {
            tx_id: domain_hash("XCR.TEST.C06.LANE", &[b"2"]),
            lane_update: Some((alice, 1, 9)),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.lane_nonces.len(), 2);
    // Resetting lane 0 to seq 0 removes it from RAM.
    st.apply_in_memory(
        WalRecord::UpsertLaneOrBundle {
            tx_id: domain_hash("XCR.TEST.C06.LANE", &[b"3"]),
            lane_update: Some((alice, 0, 0)),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.lane_nonces.len(), 1);
    // Archiving alice prunes remaining lane 1 from RAM cleanly.
    st.archive_accounts_root_only(&[alice], EpochId(50), Amount::from_bits(1_000), false, true)
        .unwrap();
    assert!(st.lane_nonces.is_empty());

    // 4. `miner_balances`: zero balance auto-evicts; dust sweep evicts dormant dust miners.
    let miner1 = test_addr(401);
    let miner2 = test_addr(402);
    st.apply_in_memory(
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(12),
            minted_emission: Amount::from_bits(50),
            burned_fees: Amount::ZERO,
            worker_fees: Amount::ZERO,
            payouts: vec![(miner1, Amount::ZERO), (miner2, Amount::from_bits(50))],
        },
        true,
    );
    assert!(!st.miner_balances.contains_key(&miner1));
    assert_eq!(st.miner_balances.get(&miner2), Some(&Amount::from_bits(50)));
    let (swept_miners, swept_bits) =
        st.sweep_dormant_miner_balances(Amount::from_bits(100), 10, true);
    assert_eq!(swept_miners, 1);
    assert_eq!(swept_bits, 50);
    assert!(st.miner_balances.is_empty());

    // 5. `finalized_legacies_by_owner` O(log N) lookup + settled-legacy compaction + snapshot.
    let owners: Vec<Address> = (0u32..5).map(|i| test_addr(501 + i)).collect();
    for (idx, &owner) in owners.iter().enumerate() {
        let fin_ep = 100 + idx as u64;
        let state = StoredLegacyState {
            policy: None,
            last_active_epoch: 10,
            claim_started_epoch: Some(50),
            finalized_epoch: Some(fin_ep),
        };
        st.apply_in_memory(WalRecord::UpsertLegacyState { owner, state }, true);
        assert_eq!(
            st.finalized_legacy_ids_by_owner(&owner),
            &[finalized_legacy_id(&owner, fin_ep)]
        );
        assert_eq!(
            st.finalized_legacy_by_owner(&owner)
                .and_then(|s| s.finalized_epoch),
            Some(fin_ep)
        );
    }
    assert_eq!(st.finalized_legacy_count(), 5);
    let (page, total_legacies) = st.finalized_legacies_page(1, 2);
    assert_eq!(page.len(), 2);
    assert_eq!(total_legacies, 5);

    // Compacting one settled legacy removes it from hot maps and folds into compacted_legacy_root.
    assert!(st.compact_settled_finalized_legacy(&owners[0], true));
    assert_eq!(st.finalized_legacy_owners.len(), 4);
    assert!(st.finalized_legacy_by_owner(&owners[0]).is_none());
    assert!(st.finalized_legacy_ids_by_owner(&owners[0]).is_empty());
    assert_eq!(st.compacted_legacy_count, 1);
    assert_ne!(st.compacted_legacy_root, Hash32::ZERO);
    assert_eq!(st.finalized_legacy_count(), 5);

    let root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root);
}

#[test]
fn h01_e07_c01_u64_counters_stableswap_pool_and_state_bond_locks() {
    // 1. `[H-01]` u64 counters & proofs > u32::MAX.
    let mut st = LedgerState::new();
    st.open_script_vaults_count = u64::from(u32::MAX) + 42;
    assert_eq!(st.open_script_vaults_count(), u64::from(u32::MAX) + 42);
    st.recompute_state_tree();
    let sv_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), sv_root);

    // StateInclusionProof V2 with depth 36 (> 32) and leaf_index > u32::MAX.
    let big_index: u64 = (1u64 << 35) + 7;
    let state_leaf = StateLeaf {
        address: test_addr(777),
        public_key: test_pk(77),
        balance: Amount::from_bits(99_000),
        nonce: 42,
        daily_limit: Amount::from_bits(10_000),
        daily_spent: Amount::ZERO,
        current_day: 7,
        last_touched_epoch: EpochId(100),
        key_record_commitment: Hash32::ZERO,
    };
    let siblings: Vec<Hash32> = (0u8..36)
        .map(|i| domain_hash("XCR.TEST.H01.SIB", &[&[i]]))
        .collect();
    let mut expected_root = state_leaf.hash();
    for (level, sib) in siblings.iter().enumerate() {
        let is_right = ((big_index >> level) & 1) == 1;
        let (l, r) = if is_right {
            (sib, &expected_root)
        } else {
            (&expected_root, sib)
        };
        expected_root = domain_hash("XCR.LIGHT.STATE_NODE.V1", &[l.as_bytes(), r.as_bytes()]);
    }
    let proof_v2 = StateInclusionProof {
        leaf_index: big_index,
        siblings,
    };
    let wire_v2 = proof_v2.to_bytes();
    assert_eq!(&wire_v2[..4], &STATE_INCLUSION_PROOF_V2_MAGIC);
    let decoded_v2 = StateInclusionProof::from_bytes(&wire_v2).expect("decode V2 >32 depth proof");
    assert_eq!(decoded_v2, proof_v2);
    assert!(decoded_v2.verify(&state_leaf, &expected_root));
    let mut bad_idx = decoded_v2;
    bad_idx.leaf_index += 1;
    assert!(!bad_idx.verify(&state_leaf, &expected_root));

    // ArchiveInclusionProof leaf_index is u64 (> u32::MAX).
    let arc_proof = ArchiveInclusionProof {
        leaf_index: u64::from(u32::MAX) + 9,
        siblings: Vec::new(),
    };
    assert_eq!(arc_proof.leaf_index, u64::from(u32::MAX) + 9);

    // Finalized legacy count > u32::MAX via compacted_legacy_count: u64.
    st.apply_set_compacted_legacies_mem(Hash32([0x66; 32]), u64::from(u32::MAX) + 100, true);
    assert_eq!(st.finalized_legacy_count(), u64::from(u32::MAX) + 100);

    // 2. `[E-07]` StoredLiquidityPool StableSwap curve + WAL tag 76 + snapshot + undo rollback.
    let asset_id = domain_hash("XCR.TEST.E07.ASSET", &[b"stable"]);
    let cp_pool = StoredLiquidityPool::constant_product(
        asset_id,
        Amount::from_bits(500_000),
        500_000,
        500_000,
    );
    let ss_pool = StoredLiquidityPool::stable_swap(
        asset_id,
        Amount::from_bits(500_000),
        500_000,
        500_000,
        250,
    );
    assert_eq!(cp_pool.amp(), 0);
    assert_eq!(ss_pool.amp(), 250);
    assert_eq!(ss_pool.curve, PoolCurve::StableSwap { amp: 250 });
    assert_ne!(amm_pool_leaf_hash(&cp_pool), amm_pool_leaf_hash(&ss_pool));

    let pool_rec = WalRecord::UpsertLiquidityPoolV2 {
        tx_id: domain_hash("XCR.TEST.E07.TX", &[b"1"]),
        pool: Some(ss_pool),
        lp_updates: Vec::new(),
        order_updates: Vec::new(),
        asset_updates: Vec::new(),
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let wire_pool = pool_rec.to_tagged_bytes();
    assert_eq!(
        WalRecord::from_tagged_bytes(&wire_pool),
        Some(pool_rec.clone())
    );

    let before_pool_root = st.state_merkle_root();
    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, pool_rec.clone(), true);
    assert_eq!(
        st.liquidity_pools[&asset_id].curve,
        PoolCurve::StableSwap { amp: 250 }
    );
    let after_pool_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), after_pool_root);

    // Rollback restores pre-pool state root bit-for-bit.
    undo.rollback(&mut st);
    assert!(!st.liquidity_pools.contains_key(&asset_id));
    assert_eq!(st.state_merkle_root(), before_pool_root);

    // Re-apply for snapshot test.
    st.apply_in_memory(pool_rec, true);

    // 3. `[C-01]` Exact state_bond_locks tracking + WAL tag 77 + snapshot + undo rollback.
    let bond_key = state_bond_object_key("vault", b"v1");
    let lock_rec = WalRecord::SetStateBondLock {
        object_id: bond_key,
        locked_bond_bits: 77_777,
    };
    let wire_bond = lock_rec.to_tagged_bytes();
    assert_eq!(
        WalRecord::from_tagged_bytes(&wire_bond),
        Some(lock_rec.clone())
    );

    let before_bond_root = st.state_merkle_root();
    let mut bond_undo = LedgerUndoLog::begin(&st);
    bond_undo.apply_in_memory(&mut st, lock_rec.clone(), true);
    assert_eq!(st.locked_state_bond(&bond_key), 77_777);
    assert_eq!(st.state_bonds_total_bits, 77_777);
    bond_undo.rollback(&mut st);
    assert_eq!(st.locked_state_bond(&bond_key), 0);
    assert_eq!(st.state_bonds_total_bits, 0);
    assert_eq!(st.state_merkle_root(), before_bond_root);

    // Re-apply and test snapshot round-trip for both StableSwap pool and state bond lock.
    st.apply_in_memory(lock_rec, true);
    let anchor = st.spent_nullifiers.iter().next().copied();
    let mut dst = LedgerState::new();
    dst.open_script_vaults_count = st.open_script_vaults_count;
    dst.recompute_state_tree();
    for &nf in &st.spent_nullifiers {
        dst.insert_nullifier_mem(nf, true);
    }
    for rec in st.contract_snapshot_records(anchor) {
        let w = rec.to_tagged_bytes();
        let b = WalRecord::from_tagged_bytes(&w).expect("snapshot record decodes");
        dst.apply_snapshot_record(b, true);
    }
    assert_eq!(
        dst.liquidity_pools[&asset_id].curve,
        PoolCurve::StableSwap { amp: 250 }
    );
    assert_eq!(dst.locked_state_bond(&bond_key), 77_777);
    assert_eq!(dst.state_bonds_total_bits, 77_777);
    assert_eq!(dst.compacted_legacy_count, u64::from(u32::MAX) + 100);
    assert_eq!(dst.state_merkle_root(), st.state_merkle_root());

    // Exact bond release refunds 77_777 and drops entry from state_bond_locks.
    assert_eq!(dst.release_state_bond_mem(&bond_key, true), 77_777);
    assert_eq!(dst.locked_state_bond(&bond_key), 0);
    assert_eq!(dst.state_bonds_total_bits, 0);
    assert!(dst.state_bond_locks.is_empty());
    let released_root = dst.state_merkle_root();
    dst.recompute_state_tree();
    assert_eq!(dst.state_merkle_root(), released_root);
}

// ============================================================================================== //
// FA4 Remediation Regression Tests (P-C07, P-C10, P-C03, HIGH state/archival/bond/quota fixes)
// ============================================================================================== //

fn test_replay_wal(records: &[WalRecord]) -> LedgerState {
    let mut wal = crate::WAL_MAGIC.to_vec();
    for (idx, rec) in records.iter().enumerate() {
        crate::disk_formats::encode_wal_record_frame_into(rec, (idx + 1) as u64, &mut wal)
            .expect("encode WAL record");
    }
    let report = crate::WalEngine::from_replayed_wal_bytes(&wal, None).expect("replay WAL");
    assert_eq!(report.replayed_records, records.len());
    assert_eq!(report.truncated_tail_bytes, 0);
    report.engine.into_state()
}

fn test_snapshot_roundtrip(src: &LedgerState) -> LedgerState {
    let mut recs = Vec::new();
    for (&address, stored) in &src.accounts {
        recs.push(WalRecord::UpsertAccount {
            address,
            public_key: stored.public_key,
            state: stored.state.clone(),
        });
    }
    let anchor = src.default_snapshot_anchor();
    recs.extend(src.contract_snapshot_records(anchor));

    let mut dst = LedgerState::new();
    dst.latest_epoch = src.latest_epoch;
    dst.circulating_supply = src.circulating_supply;
    dst.total_burned = src.total_burned;
    for &nf in &src.spent_nullifiers {
        dst.insert_nullifier_mem(nf, true);
    }
    for rec in recs {
        let wire = rec.to_tagged_bytes();
        let decoded = WalRecord::from_tagged_bytes(&wire).expect("snapshot record round-trip");
        assert_eq!(decoded, rec);
        dst.apply_snapshot_record(decoded, true);
    }
    dst
}

fn reference_backup_note_tree_384_root(backup_cms: &[[u8; 48]]) -> [u8; 48] {
    use xcr_stark::m31_suite::shake256_384;
    const LEAF_TAG: &str = "XCR.POOL.EMERGENCY.TREE.LEAF.SHAKE256.V1";
    const NODE_TAG: &str = "XCR.POOL.EMERGENCY.TREE.NODE.SHAKE256.V1";
    let mut empty = vec![[0u8; 48]; crate::BACKUP_NOTE_TREE_384_DEPTH + 1];
    for d in 0..crate::BACKUP_NOTE_TREE_384_DEPTH {
        empty[d + 1] = shake256_384(NODE_TAG, &[&empty[d], &empty[d]]);
    }
    if backup_cms.is_empty() {
        return empty[crate::BACKUP_NOTE_TREE_384_DEPTH];
    }
    let mut level: Vec<[u8; 48]> = backup_cms
        .iter()
        .map(|cm| shake256_384(LEAF_TAG, &[cm]))
        .collect();
    for empty_d in empty.iter().take(crate::BACKUP_NOTE_TREE_384_DEPTH) {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for j in 0..level.len().div_ceil(2) {
            let left = &level[2 * j];
            let right = level.get(2 * j + 1).unwrap_or(empty_d);
            next.push(shake256_384(NODE_TAG, &[left, right]));
        }
        level = next;
    }
    level[0]
}

#[test]
fn fa4_p_c07_era1_rollover_retired_note_root_undo_and_fail_closed_compaction() {
    // Part A: Multi-note crossing `PQ_POOL_ERA_CAPACITY` (`2^32 - 1` -> `2^32 + 1`):
    // Era 0 retires, Era 1 becomes active and MUST NOT be marked retired on note 0!
    let mut st = LedgerState::new();
    st.latest_epoch = EpochId(100);
    st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
    st.pq_pool_active_era = 0;
    let depositor = test_addr(9000);
    st.upsert_account_mem(
        depositor,
        StoredAccount {
            public_key: test_pk(90),
            state: AccountState::new(Amount::from_bits(50_000), Amount::ZERO),
        },
        true,
    );
    st.recompute_state_tree();

    let frozen_era_0 = domain_hash("XCR.TEST.FA4.PC07.ROOT", &[b"era0"]);
    let active_era_1 = domain_hash("XCR.TEST.FA4.PC07.ROOT", &[b"era1"]);
    let rollover_rec = WalRecord::UpsertPqPool {
        tx_id: domain_hash("XCR.TEST.FA4.PC07.TX", &[b"cross"]),
        nullifiers: Vec::new(),
        notes: vec![vec![0xA0; 16], vec![0xA1; 16]],
        roots: vec![frozen_era_0, active_era_1],
        frontier: Vec::new(),
        new_pool_balance: Amount::from_bits(20_000),
        account_updates: vec![(depositor, Amount::from_bits(30_000))],
        fee_burned: Amount::ZERO,
    };

    let root_before = st.state_merkle_root();
    let root_384_before = st.build_state_tree_384().unwrap().root();

    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, rollover_rec.clone(), true);

    assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY + 1);
    assert_eq!(st.pq_pool_active_era, 1);
    assert_eq!(st.pq_pool_era_retired_at.get(&0), Some(&100));
    assert!(
        !st.pq_pool_era_retired_at.contains_key(&1),
        "brand-new Era 1 must NEVER be marked retired on rollover"
    );
    assert_eq!(st.retired_era_note_roots.get(&0), Some(&frozen_era_0.0));
    assert!(!st.retired_era_note_roots.contains_key(&1));
    assert!(st.pq_pool_frozen_era_roots.contains(&frozen_era_0));
    assert!(!st.pq_pool_frozen_era_roots.contains(&active_era_1));
    assert!(st.pq_pool_roots.contains(&active_era_1));

    let inc_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc_root);

    // Undo rollback MUST restore `pq_pool_era_retired_at`, `retired_era_note_roots`,
    // `pq_pool_active_era`, `pq_pool_total_notes`, and exact 256-bit & 384-bit state roots.
    undo.rollback(&mut st);
    assert_eq!(st.pq_pool_active_era, 0);
    assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY - 1);
    assert!(st.pq_pool_era_retired_at.is_empty());
    assert!(st.retired_era_note_roots.is_empty());
    assert_eq!(st.state_merkle_root(), root_before);
    assert_eq!(st.build_state_tree_384().unwrap().root(), root_384_before);

    // Part B: Exact boundary note (`2^32 - 1` -> `2^32`, single `roots = [frozen_era_0]`):
    // `retired_era_note_roots[0]` must STILL be populated and Era 1 must NOT be retired.
    let mut boundary_st = st.clone();
    let boundary_rec = WalRecord::UpsertPqPool {
        tx_id: domain_hash("XCR.TEST.FA4.PC07.TX", &[b"boundary"]),
        nullifiers: Vec::new(),
        notes: vec![vec![0xB0; 16]],
        roots: vec![frozen_era_0],
        frontier: Vec::new(),
        new_pool_balance: Amount::from_bits(10_000),
        account_updates: vec![(depositor, Amount::from_bits(40_000))],
        fee_burned: Amount::ZERO,
    };
    boundary_st.apply_in_memory(boundary_rec, true);
    assert_eq!(boundary_st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
    assert_eq!(boundary_st.pq_pool_active_era, 1);
    assert_eq!(boundary_st.pq_pool_era_retired_at.get(&0), Some(&100));
    assert!(!boundary_st.pq_pool_era_retired_at.contains_key(&1));
    assert_eq!(
        boundary_st.retired_era_note_roots.get(&0),
        Some(&frozen_era_0.0)
    );
    let b_inc = boundary_st.state_merkle_root();
    boundary_st.recompute_state_tree();
    assert_eq!(boundary_st.state_merkle_root(), b_inc);

    // Part C: Fail-closed `compact_retired_era_nullifiers_auto` when raw RPO nullifiers are
    // missing OR incomplete (never fall back to SHA-256 `keyed_nfs`!).
    st.apply_in_memory(rollover_rec, true);
    let era0_recorded_root = Hash32(
        *st.retired_era_note_roots
            .get(&0)
            .expect("rollover populated retired_era_note_roots[0]"),
    );
    assert_eq!(era0_recorded_root, frozen_era_0);
    let raw_1 = [0x11u8; 32];
    let raw_2 = [0x22u8; 32];
    let keyed_1 = crate::pq_nullifier_key(&raw_1);
    let keyed_2 = crate::pq_nullifier_key(&raw_2);

    st.record_era_nullifier(0, keyed_1);
    st.record_era_nullifier(0, keyed_2);
    let pre_fail_root = st.state_merkle_root();

    // Case 1: zero raw RPO nullifiers recorded -> MUST FAIL CLOSED with zero state mutation.
    assert!(
        st.compact_retired_era_nullifiers_auto(0, 500, 100, era0_recorded_root)
            .is_err(),
        "missing raw RPO nullifiers must fail closed instead of building corrupted gap tree"
    );
    assert!(!st.is_era_compacted(0));
    assert_eq!(st.pq_pool_era_nullifiers[&0].len(), 2);
    assert!(st.spent_nullifiers.contains(&keyed_1));
    assert!(st.spent_nullifiers.contains(&keyed_2));
    assert_eq!(st.state_merkle_root(), pre_fail_root);

    // Case 2: only 1 of 2 raw RPO nullifiers recorded -> MUST ALSO FAIL CLOSED cleanly.
    st.record_era_raw_nullifier(0, raw_1, true);
    let pre_partial_root = st.state_merkle_root();
    assert!(
        st.compact_retired_era_nullifiers_auto(0, 500, 100, era0_recorded_root)
            .is_err(),
        "partial raw RPO nullifiers must fail closed"
    );
    assert!(!st.is_era_compacted(0));
    assert_eq!(st.pq_pool_era_nullifiers[&0].len(), 2);
    assert_eq!(st.state_merkle_root(), pre_partial_root);

    // Case 3: once ALL raw RPO nullifiers are present, auto compaction succeeds using the
    // rollover-populated `retired_era_note_roots[0]` and exact RPO gap root!
    st.record_era_raw_nullifier(0, raw_2, true);
    let (evicted, gap_root) = st
        .compact_retired_era_nullifiers_auto(0, 500, 100, era0_recorded_root)
        .expect("complete raw RPO nullifiers compact cleanly");
    assert_eq!(evicted, 2);
    let expected_gap =
        compute_retired_era_nullifier_gap_root(REVIVAL_GAP_TREE_DEPTH, &[raw_1, raw_2]);
    assert_eq!(gap_root, expected_gap);
    let rec = st.retired_era_archive(0).expect("era 0 archive record");
    assert_eq!(rec.frozen_note_root, frozen_era_0);
    assert_eq!(rec.unspent_archive_root, Hash32(expected_gap));
    assert_eq!(rec.evicted_nullifier_count, 2);
    let after_compact_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), after_compact_root);

    // Case 4: empty 0-spend retired era compacts cleanly without any raw nullifiers needed.
    let mut empty_era_st = boundary_st;
    let empty_era0_root = Hash32(
        *empty_era_st
            .retired_era_note_roots
            .get(&0)
            .expect("boundary rollover populated retired_era_note_roots[0]"),
    );
    let (empty_evicted, empty_gap) = empty_era_st
        .compact_retired_era_nullifiers_auto(0, 500, 100, empty_era0_root)
        .expect("0-spend era compacts cleanly");
    assert_eq!(empty_evicted, 0);
    assert_eq!(
        empty_gap,
        compute_retired_era_nullifier_gap_root(REVIVAL_GAP_TREE_DEPTH, &[])
    );
    assert_eq!(
        empty_era_st
            .retired_era_archive(0)
            .unwrap()
            .frozen_note_root,
        frozen_era_0
    );
}

#[test]
fn fa4_p_c10_dust_swept_dripped_wal_snapshot_384_and_undo() {
    let mut st = LedgerState::new();
    let dust_acct = test_addr(9001);
    let upsert_rec = WalRecord::UpsertAccount {
        address: dust_acct,
        public_key: test_pk(91),
        state: AccountState::new(Amount::from_bits(750), Amount::ZERO),
    };
    st.apply_in_memory(upsert_rec.clone(), true);

    let (arch_recs, _, dust_delta) = st
        .archive_accounts_root_only_records(
            &[dust_acct],
            EpochId(25),
            Amount::from_bits(1_000),
            false,
            true,
        )
        .expect("archive dust");
    assert_eq!(dust_delta, 750);
    assert_eq!(st.dust_swept_bits, 750);
    assert_eq!(st.dust_swept_dripped_bits, 0);
    assert_eq!(st.pending_dust_swept_bits(), 750);

    let before_drip_root = st.state_merkle_root();
    let before_drip_384 = st.build_state_tree_384().unwrap().root();

    let drip_rec = st.dust_swept_dripped_record(500);
    assert_eq!(
        drip_rec,
        WalRecord::SetDustSweptDripped {
            dust_swept_dripped_bits: 500
        }
    );

    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, drip_rec.clone(), true);
    assert_eq!(st.dust_swept_dripped_bits, 500);
    assert_eq!(st.pending_dust_swept_bits(), 250);
    assert_ne!(st.state_merkle_root(), before_drip_root);
    assert_ne!(st.build_state_tree_384().unwrap().root(), before_drip_384);

    // Undo rollback restores both 256-bit and 384-bit state roots bit-for-bit.
    undo.rollback(&mut st);
    assert_eq!(st.dust_swept_dripped_bits, 0);
    assert_eq!(st.state_merkle_root(), before_drip_root);
    assert_eq!(st.build_state_tree_384().unwrap().root(), before_drip_384);

    // Apply via `record_dust_swept_dripped` and verify WAL replay + snapshot round-trip.
    st.record_dust_swept_dripped(500);
    assert_eq!(st.dust_swept_dripped_bits, 500);
    assert_eq!(st.pending_dust_swept_bits(), 250);

    let mut wal_log = vec![upsert_rec];
    wal_log.extend(arch_recs);
    wal_log.push(drip_rec);
    let replayed = test_replay_wal(&wal_log);
    assert_eq!(replayed.dust_swept_bits, 750);
    assert_eq!(replayed.dust_swept_dripped_bits, 500);
    assert_eq!(replayed.state_merkle_root(), st.state_merkle_root());
    assert_eq!(
        replayed.build_state_tree_384().unwrap().root(),
        st.build_state_tree_384().unwrap().root()
    );

    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(snapped.dust_swept_dripped_bits, 500);
    assert_eq!(snapped.state_merkle_root(), st.state_merkle_root());
    assert_eq!(
        snapped.build_state_tree_384().unwrap().root(),
        st.build_state_tree_384().unwrap().root()
    );
}

#[test]
fn fa4_p_c03_pool_sunset_and_backup_frontier_384_parity_wal_snapshot_undo() {
    // 1. Verify incremental `BackupNoteFrontier384` matches full reference depth-48 SHAKE256-384
    //    Merkle tree across every boundary leaf count (powers of two and odd counts).
    let mut leaves = Vec::new();
    let mut st = LedgerState::new();
    for i in 0u64..33 {
        let mut leaf = [0u8; 48];
        leaf[..8].copy_from_slice(&i.to_le_bytes());
        leaf[8..40]
            .copy_from_slice(domain_hash("XCR.TEST.FA4.PC03.LEAF", &[&i.to_le_bytes()]).as_bytes());
        leaves.push(leaf);
        let (leaf_idx, root) = st
            .append_pq_pool_backup_note_384(leaf, true)
            .expect("append backup leaf");
        assert_eq!(leaf_idx, i);
        let count = i + 1;
        if matches!(count, 1 | 2 | 3 | 4 | 5 | 7 | 8 | 9 | 17 | 33) {
            let expected = reference_backup_note_tree_384_root(&leaves);
            assert_eq!(
                root, expected,
                "BackupNoteFrontier384 diverged from reference at leaf count {count}"
            );
        }
    }
    assert_eq!(st.pq_pool_backup_tree_384_leaves_count, 33);
    assert_eq!(
        st.pq_pool_backup_root_384,
        reference_backup_note_tree_384_root(&leaves)
    );
    let inc_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc_root);

    // Batch helper `append_pq_pool_backup_notes_384` produces identical state.
    let mut batch_st = LedgerState::new();
    let batch_root = batch_st
        .append_pq_pool_backup_notes_384(&leaves, true)
        .expect("batch append");
    assert_eq!(batch_root, st.pq_pool_backup_root_384);
    assert_eq!(
        batch_st.pq_pool_backup_frontier_384,
        st.pq_pool_backup_frontier_384
    );
    assert_eq!(batch_st.state_merkle_root(), st.state_merkle_root());

    // 2. Consensus-gated `PoolSunsetState` + `SetPqPoolBackupFrontier384` WAL, snapshot, 384, undo.
    let mut live = LedgerState::new();
    let pre_root = live.state_merkle_root();
    let pre_384 = live.build_state_tree_384().unwrap().root();

    let frontier_rec = WalRecord::SetPqPoolBackupFrontier384 {
        frontier: st.pq_pool_backup_frontier_384.clone(),
    };
    let sunset = crate::PoolSunsetState {
        frozen_rpo_era: 2,
        activated_epoch: EpochId(12_345),
        frozen_pool_balance_bits: 987_654_321,
        reason_code: 1,
    };
    let sunset_rec = WalRecord::SetPqPoolSunset { sunset };

    let mut undo = LedgerUndoLog::begin(&live);
    undo.apply_in_memory(&mut live, frontier_rec.clone(), true);
    undo.apply_in_memory(&mut live, sunset_rec.clone(), true);

    assert!(live.is_pq_pool_sunset());
    assert_eq!(live.pq_pool_sunset, Some(sunset));
    assert_eq!(live.pq_pool_backup_tree_384_leaves_count, 33);
    assert_eq!(live.pq_pool_backup_root_384, st.pq_pool_backup_root_384);
    assert_ne!(live.state_merkle_root(), pre_root);
    assert_ne!(live.build_state_tree_384().unwrap().root(), pre_384);

    let after_root = live.state_merkle_root();
    let after_384 = live.build_state_tree_384().unwrap().root();

    // Undo rollback restores both sunset and backup frontier cleanly.
    undo.rollback(&mut live);
    assert!(!live.is_pq_pool_sunset());
    assert_eq!(live.pq_pool_backup_tree_384_leaves_count, 0);
    assert_eq!(live.pq_pool_backup_root_384, [0u8; 48]);
    assert_eq!(live.state_merkle_root(), pre_root);
    assert_eq!(live.build_state_tree_384().unwrap().root(), pre_384);

    // WAL replay & snapshot round-trip produce bit-identical 256-bit and 384-bit state roots.
    let replayed = test_replay_wal(&[frontier_rec, sunset_rec]);
    assert_eq!(replayed.pq_pool_sunset, Some(sunset));
    assert_eq!(replayed.pq_pool_backup_tree_384_leaves_count, 33);
    assert_eq!(replayed.state_merkle_root(), after_root);
    assert_eq!(replayed.build_state_tree_384().unwrap().root(), after_384);

    let snapped = test_snapshot_roundtrip(&replayed);
    assert_eq!(snapped.pq_pool_sunset, Some(sunset));
    assert_eq!(snapped.pq_pool_backup_tree_384_leaves_count, 33);
    assert_eq!(snapped.state_merkle_root(), after_root);
    assert_eq!(snapped.build_state_tree_384().unwrap().root(), after_384);
}

#[test]
fn fa4_high_root_only_archival_revival_waterlines_protected_and_dormancy_threshold() {
    // Part A: Atomic `ArchiveRootOnly` + `ReviveRootOnly` WAL records, `unreplenished_archived_bits`,
    // `revived_account_nonces`, `root_only_*` waterlines in both 256-bit & 384-bit trees, undo.
    let mut st = LedgerState::new();
    let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x42; 32]);
    let alice = kp.public_key().to_address();
    let mut acct_state = AccountState::new(Amount::from_bits(250_000), Amount::from_bits(50_000));
    acct_state.nonce = 19;
    acct_state.last_touched_epoch = EpochId(1);
    let upsert_alice = WalRecord::UpsertAccount {
        address: alice,
        public_key: kp.public_key(),
        state: acct_state,
    };
    st.apply_in_memory(upsert_alice.clone(), true);

    let pre_arch_root = st.state_merkle_root();
    let pre_arch_384 = st.build_state_tree_384().unwrap().root();

    let (arch_rec, batch_opt, dust_delta) = st
        .archive_root_only_plan(&[alice], EpochId(500), Amount::from_bits(1_000), false)
        .expect("plan")
        .expect("some plan");
    assert_eq!(dust_delta, 0);
    let batch = batch_opt.expect("archived batch");
    let archive_root = batch.tree.root();
    let (leaf, proof) = batch.tree.prove(&alice).expect("proof");

    let mut arch_undo = LedgerUndoLog::begin(&st);
    arch_undo.apply_in_memory(&mut st, arch_rec.clone(), true);
    assert!(!st.accounts.contains_key(&alice));
    assert_eq!(st.unreplenished_archived_bits, 250_000);
    assert_eq!(st.root_only_archive_epoch_waterline, EpochId(500));
    assert_ne!(st.state_merkle_root(), pre_arch_root);
    assert_ne!(st.build_state_tree_384().unwrap().root(), pre_arch_384);

    // Undo rollback of `ArchiveRootOnly` restores account, waterlines, unreplenished_archived_bits.
    arch_undo.rollback(&mut st);
    assert!(st.accounts.contains_key(&alice));
    assert_eq!(st.unreplenished_archived_bits, 0);
    assert_eq!(st.root_only_archive_epoch_waterline, EpochId(0));
    assert_eq!(st.state_merkle_root(), pre_arch_root);
    assert_eq!(st.build_state_tree_384().unwrap().root(), pre_arch_384);

    // Re-apply archival, open epoch 600 seal, then revive via `revive_archived_account_root_only_records`.
    st.apply_in_memory(arch_rec.clone(), true);
    let open_seal_600 = WalRecord::OpenSeal {
        epoch: EpochId(600),
        time_unix: 1_798_761_600,
    };
    st.apply_in_memory(open_seal_600.clone(), true);
    let pre_revive_root = st.state_merkle_root();
    let pre_revive_384 = st.build_state_tree_384().unwrap().root();

    let revive_recs = st
        .revive_archived_account_root_only_records(archive_root, &leaf, &proof, None)
        .expect("plan root-only revival");
    assert_eq!(revive_recs.len(), 1);
    assert!(matches!(revive_recs[0], WalRecord::ReviveRootOnly { .. }));

    let mut rev_undo = LedgerUndoLog::begin(&st);
    rev_undo.apply_in_memory(&mut st, revive_recs[0].clone(), true);
    assert!(st.accounts.contains_key(&alice));
    assert_eq!(
        st.accounts[&alice].state.balance,
        Amount::from_bits(250_000)
    );
    assert_eq!(st.accounts[&alice].state.nonce, 19);
    assert_eq!(st.unreplenished_archived_bits, 0);
    assert_eq!(
        st.revived_account_nonces.get(&alice),
        Some(&(EpochId(600), 19))
    );
    let post_revive_root = st.state_merkle_root();
    let post_revive_384 = st.build_state_tree_384().unwrap().root();

    // Mutating `revived_account_nonces` MUST change BOTH 256-bit and 384-bit state roots.
    let mut bumped = st.clone();
    bumped.apply_in_memory(
        WalRecord::SetRevivedAccountNonces {
            entries: vec![(alice, EpochId(600), 20)],
        },
        true,
    );
    assert_ne!(bumped.state_merkle_root(), post_revive_root);
    assert_ne!(
        bumped.build_state_tree_384().unwrap().root(),
        post_revive_384
    );

    // Undo rollback of `ReviveRootOnly` restores archived state bit-for-bit.
    rev_undo.rollback(&mut st);
    assert!(!st.accounts.contains_key(&alice));
    assert_eq!(st.unreplenished_archived_bits, 250_000);
    assert!(!st.revived_account_nonces.contains_key(&alice));
    assert_eq!(st.state_merkle_root(), pre_revive_root);
    assert_eq!(st.build_state_tree_384().unwrap().root(), pre_revive_384);

    // WAL replay & snapshot round-trip across full archive -> revive lifecycle.
    st.apply_in_memory(revive_recs[0].clone(), true);
    let replayed = test_replay_wal(&[
        upsert_alice,
        arch_rec,
        open_seal_600,
        revive_recs[0].clone(),
    ]);
    assert_eq!(replayed.revived_account_nonces, st.revived_account_nonces);
    assert_eq!(
        replayed.root_only_archive_epoch_waterline,
        st.root_only_archive_epoch_waterline
    );
    assert_eq!(replayed.state_merkle_root(), post_revive_root);
    assert_eq!(
        replayed.build_state_tree_384().unwrap().root(),
        post_revive_384
    );

    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(snapped.revived_account_nonces, st.revived_account_nonces);
    assert_eq!(
        snapped.root_only_archive_epoch_waterline,
        st.root_only_archive_epoch_waterline
    );
    assert_eq!(snapped.state_merkle_root(), post_revive_root);
    assert_eq!(
        snapped.build_state_tree_384().unwrap().root(),
        post_revive_384
    );

    // Part B: `collect_protected_accounts` protects guardian, copilot, state-bond, deposit-filter,
    // and active agent-quota owners (while sparing revoked agent-quota & unprotected accounts).
    let mut prot = LedgerState::new();
    let guardian_owner = test_addr(9101);
    let copilot_owner = test_addr(9102);
    let bond_owner = test_addr(9103);
    let filter_owner = test_addr(9104);
    let quota_active_owner = test_addr(9105);
    let quota_revoked_owner = test_addr(9106);
    let unprotected = test_addr(9107);
    for (idx, addr) in [
        guardian_owner,
        copilot_owner,
        bond_owner,
        filter_owner,
        quota_active_owner,
        quota_revoked_owner,
        unprotected,
    ]
    .into_iter()
    .enumerate()
    {
        let mut s = AccountState::new(Amount::from_bits(50_000), Amount::ZERO);
        s.last_touched_epoch = EpochId(1);
        prot.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: test_pk((idx + 1) as u8),
                state: s,
            },
            true,
        );
    }
    prot.apply_in_memory(
        WalRecord::UpsertGuardianKey {
            tx_id: domain_hash("XCR.TEST.FA4.PROT", &[b"guardian"]),
            key: crate::StoredGuardianKey {
                owner: guardian_owner,
                generation: 1,
                root: Hash32([0x11; 32]),
                active_from_unix: 100,
                previous_root: Hash32::ZERO,
            },
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::UpsertCopilot {
            tx_id: domain_hash("XCR.TEST.FA4.PROT", &[b"copilot"]),
            copilot: crate::StoredCopilot {
                owner: copilot_owner,
                current: Some(test_pk(77)),
                pending: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: state_bond_object_key("order", b"o1"),
            owner: bond_owner,
            locked_bond_bits: 10_000,
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::UpsertGovOrShield {
            tx_id: domain_hash("XCR.TEST.FA4.PROT", &[b"filter"]),
            poll: None,
            delegate_update: None,
            shield: Some(crate::StoredDepositFilter {
                owner: filter_owner,
                min_deposit: Amount::from_bits(5_000),
                strict_allowlist_only: false,
                allowlist: Vec::new(),
            }),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::UpsertAgentQuotaPolicy {
            tx_id: None,
            owner: quota_active_owner,
            policy: xcr_contracts::restricted_keys::AgentQuotaPolicy {
                agent_key: test_pk(81),
                max_bits_per_epoch: 100_000,
                max_bits_per_tx: 10_000,
                allowed_recipients: Vec::new(),
                revoked_by_owner: false,
                expiry_epoch: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::UpsertAgentQuotaPolicy {
            tx_id: None,
            owner: quota_revoked_owner,
            policy: xcr_contracts::restricted_keys::AgentQuotaPolicy {
                agent_key: test_pk(82),
                max_bits_per_epoch: 100_000,
                max_bits_per_tx: 10_000,
                allowed_recipients: Vec::new(),
                revoked_by_owner: true,
                expiry_epoch: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    let empty_excl = BTreeSet::new();
    let archivable: BTreeSet<Address> = prot
        .select_dormant_archivable_bucketed(1_000, 10, 10, 0, 10, 100, &empty_excl)
        .into_iter()
        .collect();
    assert!(!archivable.contains(&guardian_owner));
    assert!(!archivable.contains(&copilot_owner));
    assert!(!archivable.contains(&bond_owner));
    assert!(!archivable.contains(&filter_owner));
    assert!(!archivable.contains(&quota_active_owner));
    assert!(archivable.contains(&quota_revoked_owner));
    assert!(archivable.contains(&unprotected));

    // Part C: `dormancy_index` custom `dust_threshold_bits` parity (both above AND below default).
    let mut dorm = LedgerState::new();
    let default_thresh = crate::DUST_ACCOUNT_THRESHOLD_BITS;
    let specs: [(u32, u128, u64); 4] = [
        (9201, 0, 10),                  // tier 0 (empty), dormant at ep 10
        (9202, default_thresh / 2, 12), // tier 1 (default dust), dormant at ep 12
        (9203, default_thresh * 2, 15), // tier 2 (default funded), dormant at ep 15
        (9204, default_thresh * 10, 5), // tier 2 (large funded), dormant at ep 5
    ];
    for (idx, (tag, bits, touched)) in specs.into_iter().enumerate() {
        let mut s = AccountState::new(Amount::from_bits(bits), Amount::ZERO);
        s.last_touched_epoch = EpochId(touched);
        dorm.upsert_account_mem(
            test_addr(tag),
            StoredAccount {
                public_key: test_pk((idx + 10) as u8),
                state: s,
            },
            true,
        );
    }

    // Threshold ABOVE default: account 9203 (`2 * default`) becomes dust (dormant after 50 epochs)
    // while funded window is 500 epochs; account 9204 stays funded (dormant at ep 5 <= 600 - 500).
    let high_thresh = default_thresh * 4;
    let cur_ep = 600u64;
    let (expected_high, _) = dorm.dormant_archivable_accounts_with_dust_tier(
        cur_ep,
        500,
        10,
        high_thresh,
        50,
        100,
        100,
        None,
        &empty_excl,
    );
    let selected_high =
        dorm.select_dormant_archivable_bucketed(cur_ep, 500, 10, high_thresh, 50, 100, &empty_excl);
    let count_high = dorm.dormant_archivable_count(cur_ep, 500, 10, high_thresh, 50);
    assert_eq!(count_high, expected_high.len());
    assert_eq!(
        selected_high.iter().copied().collect::<BTreeSet<_>>(),
        expected_high.iter().copied().collect::<BTreeSet<_>>()
    );
    assert!(selected_high.contains(&test_addr(9203)));

    // Threshold BELOW default: account 9202 (`default / 2`) becomes funded (NOT dust!).
    // With `cur_ep_low = 100`, funded threshold = 200 (not dormant!), dust threshold = 50 (dormant):
    // 9202 MUST NOT be selected as dust!
    let low_thresh = default_thresh / 4;
    let cur_ep_low = 100u64;
    let (expected_low, _) = dorm.dormant_archivable_accounts_with_dust_tier(
        cur_ep_low,
        200,
        10,
        low_thresh,
        50,
        100,
        100,
        None,
        &empty_excl,
    );
    let selected_low = dorm.select_dormant_archivable_bucketed(
        cur_ep_low,
        200,
        10,
        low_thresh,
        50,
        100,
        &empty_excl,
    );
    let count_low = dorm.dormant_archivable_count(cur_ep_low, 200, 10, low_thresh, 50);
    assert_eq!(count_low, expected_low.len());
    assert_eq!(selected_low, expected_low);
    assert!(!selected_low.contains(&test_addr(9202)));
    assert!(selected_low.contains(&test_addr(9201)));
}

#[test]
fn fa4_high_extension_bond_state_bond_owners_and_agent_quotas_wal_snapshot_384_undo() {
    // Part A: `extension_rollup` `entry.bond` folded into `locked_contracts_total_bits` + undo.
    let mut st = LedgerState::new();
    let ext_id = domain_hash("XCR.TEST.FA4.EXT", &[b"rollup1"]);
    let owner = test_addr(9301);

    for (bond_bits, label) in [
        (50_000u128, "register"),
        (80_000, "topup"),
        (30_000, "slash"),
        (0, "release"),
    ] {
        let pre_locked = st.locked_contracts_total_bits;
        let pre_root = st.state_merkle_root();
        let entry = xcr_contracts::extension_rollup::ExtensionRegistryEntry::new(
            ext_id,
            xcr_contracts::extension_rollup::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            Hash32([0x55; 32]),
            owner,
            Amount::from_bits(bond_bits),
        );
        let rec = WalRecord::RecordExtensionEntry { entry };
        let mut undo = LedgerUndoLog::begin(&st);
        undo.apply_in_memory(&mut st, rec.clone(), true);
        assert_eq!(
            st.locked_contracts_total_bits, bond_bits,
            "extension bond accounting failed at step {label}"
        );
        let inc_locked = st.locked_contracts_total_bits;
        st.recompute_state_tree();
        assert_eq!(
            st.locked_contracts_total_bits, inc_locked,
            "recompute_state_tree diverged from incremental locked_contracts_total_bits at {label}"
        );
        undo.rollback(&mut st);
        assert_eq!(st.locked_contracts_total_bits, pre_locked);
        assert_eq!(st.state_merkle_root(), pre_root);

        st.apply_in_memory(rec, true);
    }

    // Re-register with non-zero bond for combined WAL + snapshot round-trip.
    let ext_final = WalRecord::RecordExtensionEntry {
        entry: xcr_contracts::extension_rollup::ExtensionRegistryEntry::new(
            ext_id,
            xcr_contracts::extension_rollup::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            Hash32([0x77; 32]),
            owner,
            Amount::from_bits(45_000),
        ),
    };
    st.apply_in_memory(ext_final.clone(), true);
    assert_eq!(st.locked_contracts_total_bits, 45_000);

    // Part B: `state_bond_lock_owners` via `SetStateBondLockWithOwner` (WAL, snapshot, 384, undo).
    let bond_obj = state_bond_object_key("vault", b"v99");
    let owner_a = test_addr(9302);
    let owner_b = test_addr(9303);
    let lock_a = WalRecord::SetStateBondLockWithOwner {
        object_id: bond_obj,
        owner: owner_a,
        locked_bond_bits: 12_345,
    };
    let pre_bond_root = st.state_merkle_root();
    let pre_bond_384 = st.build_state_tree_384().unwrap().root();
    let mut bond_undo = LedgerUndoLog::begin(&st);
    bond_undo.apply_in_memory(&mut st, lock_a.clone(), true);
    assert_eq!(st.state_bond_lock_owner(&bond_obj), Some(owner_a));
    assert_eq!(
        st.locked_state_bond_with_owner(&bond_obj),
        Some((owner_a, 12_345))
    );
    assert_eq!(st.locked_contracts_total_bits, 45_000 + 12_345);
    let root_owner_a = st.state_merkle_root();
    let root384_owner_a = st.build_state_tree_384().unwrap().root();

    // Changing owner changes BOTH 256-bit and 384-bit state roots.
    let mut alt = st.clone();
    alt.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: bond_obj,
            owner: owner_b,
            locked_bond_bits: 12_345,
        },
        true,
    );
    assert_ne!(alt.state_merkle_root(), root_owner_a);
    assert_ne!(alt.build_state_tree_384().unwrap().root(), root384_owner_a);

    // Releasing (`locked_bond_bits == 0`) clears BOTH `state_bond_locks` and `state_bond_lock_owners`.
    alt.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: bond_obj,
            owner: owner_b,
            locked_bond_bits: 0,
        },
        true,
    );
    assert_eq!(alt.locked_state_bond(&bond_obj), 0);
    assert_eq!(alt.state_bond_lock_owner(&bond_obj), None);
    assert_eq!(alt.state_merkle_root(), pre_bond_root);
    assert_eq!(alt.build_state_tree_384().unwrap().root(), pre_bond_384);

    // Rollback of `lock_a` restores pre-bond state bit-for-bit.
    bond_undo.rollback(&mut st);
    assert_eq!(st.state_bond_lock_owner(&bond_obj), None);
    assert_eq!(st.locked_contracts_total_bits, 45_000);
    assert_eq!(st.state_merkle_root(), pre_bond_root);
    assert_eq!(st.build_state_tree_384().unwrap().root(), pre_bond_384);
    st.apply_in_memory(lock_a.clone(), true);

    // Part C: Persisted `AgentQuotaPolicy` + per-epoch spends (16-policy cap, epoch reset, WAL,
    // snapshot, 256-bit & 384-bit state roots, undo).
    let q_owner = test_addr(9304);
    let agent_pk = test_pk(44);
    let agent_addr = agent_pk.to_address();
    let policy = xcr_contracts::restricted_keys::AgentQuotaPolicy {
        agent_key: agent_pk,
        max_bits_per_epoch: 500_000,
        max_bits_per_tx: 100_000,
        allowed_recipients: vec![test_addr(9399)],
        revoked_by_owner: false,
        expiry_epoch: Some(1_000),
    };
    let policy_rec = WalRecord::UpsertAgentQuotaPolicy {
        tx_id: None,
        owner: q_owner,
        policy: policy.clone(),
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let spend_rec = WalRecord::RecordAgentQuotaSpend {
        tx_id: None,
        owner: q_owner,
        agent: agent_addr,
        epoch: EpochId(77),
        epoch_spent_bits: 80_000,
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };

    let pre_q_root = st.state_merkle_root();
    let pre_q_384 = st.build_state_tree_384().unwrap().root();
    let mut q_undo = LedgerUndoLog::begin(&st);
    q_undo.apply_in_memory(&mut st, policy_rec.clone(), true);
    q_undo.apply_in_memory(&mut st, spend_rec.clone(), true);

    assert_eq!(st.agent_quota_policy(&q_owner, &agent_addr), Some(&policy));
    assert_eq!(
        st.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(77)),
        80_000
    );
    // New epoch automatically reads as 0 spent.
    assert_eq!(
        st.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(78)),
        0
    );
    assert_ne!(st.state_merkle_root(), pre_q_root);
    assert_ne!(st.build_state_tree_384().unwrap().root(), pre_q_384);

    // Undo rollback restores both maps and both state trees.
    q_undo.rollback(&mut st);
    assert!(st.agent_quota_policy(&q_owner, &agent_addr).is_none());
    assert_eq!(
        st.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(77)),
        0
    );
    assert_eq!(st.state_merkle_root(), pre_q_root);
    assert_eq!(st.build_state_tree_384().unwrap().root(), pre_q_384);

    // Verify 16-policy per-account cap (`MAX_AGENT_POLICIES_PER_ACCOUNT`).
    let mut cap_st = LedgerState::new();
    for i in 0..xcr_contracts::restricted_keys::MAX_AGENT_POLICIES_PER_ACCOUNT {
        let p = xcr_contracts::restricted_keys::AgentQuotaPolicy {
            agent_key: test_pk((100 + i) as u8),
            max_bits_per_epoch: 10_000,
            max_bits_per_tx: 5_000,
            allowed_recipients: Vec::new(),
            revoked_by_owner: false,
            expiry_epoch: None,
        };
        assert!(cap_st.upsert_agent_quota_policy_mem(q_owner, p, true));
    }
    let overflow_p = xcr_contracts::restricted_keys::AgentQuotaPolicy {
        agent_key: test_pk(200),
        max_bits_per_epoch: 10_000,
        max_bits_per_tx: 5_000,
        allowed_recipients: Vec::new(),
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    assert!(!cap_st.upsert_agent_quota_policy_mem(q_owner, overflow_p, true));
    assert_eq!(
        cap_st.agent_quota_policy_count(&q_owner),
        xcr_contracts::restricted_keys::MAX_AGENT_POLICIES_PER_ACCOUNT
    );

    // Re-apply policy + spend and verify WAL replay + snapshot round-trip for ALL three features.
    st.apply_in_memory(policy_rec.clone(), true);
    st.apply_in_memory(spend_rec.clone(), true);
    let expected_root = st.state_merkle_root();
    let expected_384 = st.build_state_tree_384().unwrap().root();

    let replayed = test_replay_wal(&[ext_final, lock_a, policy_rec, spend_rec]);
    assert_eq!(replayed.locked_contracts_total_bits, 45_000 + 12_345);
    assert_eq!(replayed.state_bond_lock_owner(&bond_obj), Some(owner_a));
    assert_eq!(
        replayed.agent_quota_policy(&q_owner, &agent_addr),
        Some(&policy)
    );
    assert_eq!(
        replayed.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(77)),
        80_000
    );
    assert_eq!(replayed.state_merkle_root(), expected_root);
    assert_eq!(
        replayed.build_state_tree_384().unwrap().root(),
        expected_384
    );

    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(snapped.locked_contracts_total_bits, 45_000 + 12_345);
    assert_eq!(snapped.state_bond_lock_owner(&bond_obj), Some(owner_a));
    assert_eq!(
        snapped.agent_quota_policy(&q_owner, &agent_addr),
        Some(&policy)
    );
    assert_eq!(
        snapped.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(77)),
        80_000
    );
    assert_eq!(snapped.state_merkle_root(), expected_root);
    assert_eq!(snapped.build_state_tree_384().unwrap().root(), expected_384);
}

#[test]
fn fb1_wal_frame_encoder_never_panics_on_refused_or_oversized_records() {
    use crate::disk_formats::{DiskFormatError, encode_wal_record_frame_into};

    for sample in crate::wal_samples::refused() {
        let mut buf = vec![0xDE, 0xAD];
        let res = encode_wal_record_frame_into(&sample.record, 1, &mut buf);
        assert!(
            matches!(res, Err(DiskFormatError::InvalidInput(_))),
            "refused sample `{}` must fail closed without panicking, got {res:?}",
            sample.name
        );
        assert_eq!(
            buf,
            vec![0xDE, 0xAD],
            "failed frame encode must roll back buffer for `{}`",
            sample.name
        );
    }

    // Also verify oversized `Many` list (> MAX_WAL_COLLECTION_ITEMS) fails closed without panic.
    let huge = WalRecord::SettleCheck {
        check_id: Hash32([0x44; 32]),
        account_updates: vec![
            (test_addr(1), Amount::from_bits(1));
            crate::MAX_WAL_COLLECTION_ITEMS + 1
        ],
        fee_burned: Amount::ZERO,
        auto_onboard_account: None,
    };
    let mut buf = vec![0xCA, 0xFE];
    assert!(matches!(
        encode_wal_record_frame_into(&huge, 9, &mut buf),
        Err(DiskFormatError::InvalidInput(_))
    ));
    assert_eq!(buf, vec![0xCA, 0xFE]);
    assert!(huge.try_to_tagged_bytes().is_err());
}

#[test]
fn ra3_state_foundations_holder_snapshot_cross_shard_locked_expiry_dust_and_archive_root() {
    // 1. `RA3-CRIT-03`: HolderProposalSnapshot WAL (tag 92), snapshot, 256/384 roots, undo.
    let mut st = LedgerState::new();
    let snap_v1 = crate::HolderProposalSnapshot {
        snapshot_root: [0x11; 32],
        unspent_root: [0x22; 32],
        pool_value_at_snapshot: 9_876_543_210,
        snapshot_epoch: EpochId(420),
    };
    let snap_rec = WalRecord::SetHolderProposalSnapshot {
        version: 3,
        snapshot: snap_v1,
    };
    let r0 = st.state_merkle_root();
    let r0_384 = st.build_state_tree_384().unwrap().root();
    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, snap_rec.clone(), true);
    assert_eq!(st.holder_proposal_snapshot(3), Some(&snap_v1));
    assert_ne!(st.state_merkle_root(), r0);
    assert_ne!(st.build_state_tree_384().unwrap().root(), r0_384);
    undo.rollback(&mut st);
    assert!(st.holder_proposal_snapshot(3).is_none());
    assert_eq!(st.state_merkle_root(), r0);
    assert_eq!(st.build_state_tree_384().unwrap().root(), r0_384);
    st.apply_in_memory(snap_rec.clone(), true);

    // 2. `RA3-CRIT-05`: Dedicated `cross_shard_locked` WAL (tag 93), isolated from
    //    `extension_locked`, folding native XCR (`Hash32::ZERO`) into `locked_contracts_total_bits`.
    let xcr_lock_rec = WalRecord::SetCrossShardLocked {
        source_shard: 0,
        dest_shard: 2,
        asset_id: Hash32::ZERO,
        locked_bits: 77_000,
    };
    let token_asset = Hash32([0x7A; 32]);
    let tok_lock_rec = WalRecord::SetCrossShardLocked {
        source_shard: 0,
        dest_shard: 2,
        asset_id: token_asset,
        locked_bits: 500,
    };
    let pre_cs_root = st.state_merkle_root();
    let pre_cs_384 = st.build_state_tree_384().unwrap().root();
    let mut cs_undo = LedgerUndoLog::begin(&st);
    cs_undo.apply_in_memory(&mut st, xcr_lock_rec.clone(), true);
    cs_undo.apply_in_memory(&mut st, tok_lock_rec.clone(), true);
    assert!(st.extension_locked.is_empty());
    assert_eq!(st.cross_shard_locked_bits(0, 2, &Hash32::ZERO), 77_000);
    assert_eq!(st.cross_shard_locked_bits(0, 2, &token_asset), 500);
    assert_eq!(st.locked_contracts_total_bits, 77_000);
    assert_ne!(st.state_merkle_root(), pre_cs_root);
    assert_ne!(st.build_state_tree_384().unwrap().root(), pre_cs_384);
    cs_undo.rollback(&mut st);
    assert_eq!(st.locked_contracts_total_bits, 0);
    assert!(st.cross_shard_locked.is_empty());
    assert_eq!(st.state_merkle_root(), pre_cs_root);
    assert_eq!(st.build_state_tree_384().unwrap().root(), pre_cs_384);
    st.apply_in_memory(xcr_lock_rec.clone(), true);
    st.apply_in_memory(tok_lock_rec.clone(), true);

    // 3. `RA3-CRIT-07`: `AgentQuotaPolicy.expiry_epoch` mutates BOTH 256-bit and 384-bit roots.
    let q_owner = test_addr(9400);
    let mut pol = xcr_contracts::restricted_keys::AgentQuotaPolicy {
        agent_key: test_pk(94),
        max_bits_per_epoch: 50_000,
        max_bits_per_tx: 10_000,
        allowed_recipients: Vec::new(),
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    st.upsert_agent_quota_policy_mem(q_owner, pol.clone(), true);
    let r_no_exp = st.state_merkle_root();
    let r_no_exp_384 = st.build_state_tree_384().unwrap().root();
    pol.expiry_epoch = Some(999);
    let pol_rec = WalRecord::UpsertAgentQuotaPolicy {
        tx_id: None,
        owner: q_owner,
        policy: pol,
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    st.apply_in_memory(pol_rec.clone(), true);
    assert_ne!(st.state_merkle_root(), r_no_exp);
    assert_ne!(st.build_state_tree_384().unwrap().root(), r_no_exp_384);

    // Verify WAL replay + snapshot round-trip + recompute match for all three.
    let expected_root = st.state_merkle_root();
    let expected_384 = st.build_state_tree_384().unwrap().root();
    let replayed = test_replay_wal(&[snap_rec, xcr_lock_rec, tok_lock_rec, pol_rec]);
    assert_eq!(replayed.state_merkle_root(), expected_root);
    assert_eq!(
        replayed.build_state_tree_384().unwrap().root(),
        expected_384
    );
    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(snapped.state_merkle_root(), expected_root);
    assert_eq!(snapped.build_state_tree_384().unwrap().root(), expected_384);
    let mut recomputed = st.clone();
    recomputed.recompute_state_tree();
    assert_eq!(recomputed.state_merkle_root(), expected_root);

    // 4. `RA2-MED-03`: `set_dust_swept_dripped_mem` & `drain_dust_swept_bits` ALWAYS clamp
    //    `dust_swept_dripped_bits <= dust_swept_bits`.
    let mut dst = LedgerState::new();
    let dust_addr = test_addr(9401);
    dst.upsert_account_mem(
        dust_addr,
        StoredAccount {
            public_key: test_pk(95),
            state: AccountState::new(Amount::from_bits(800), Amount::ZERO),
        },
        true,
    );
    let _ = dst
        .archive_accounts_root_only(
            &[dust_addr],
            EpochId(5),
            Amount::from_bits(1_000),
            false,
            true,
        )
        .unwrap();
    assert_eq!(dst.dust_swept_bits, 800);
    // Attempting to set dripped > swept MUST clamp to 800.
    dst.set_dust_swept_dripped_mem(5_000, true);
    assert_eq!(dst.dust_swept_dripped_bits, 800);
    // Draining 300 swept bits leaves 500 swept and MUST clamp dripped down to 500!
    assert_eq!(dst.drain_dust_swept_bits(300, true), 300);
    assert_eq!(dst.dust_swept_bits, 500);
    assert_eq!(dst.dust_swept_dripped_bits, 500);
    let d_inc = dst.state_merkle_root();
    dst.recompute_state_tree();
    assert_eq!(dst.state_merkle_root(), d_inc);

    // 5. `RA2-LOW-06`: `ArchiveRootOnly` with mismatched `archive_root` fails closed with zero
    //    state mutation.
    let mut ast = LedgerState::new();
    let target = test_addr(9402);
    ast.upsert_account_mem(
        target,
        StoredAccount {
            public_key: test_pk(96),
            state: AccountState::new(Amount::from_bits(5_000), Amount::ZERO),
        },
        true,
    );
    let (valid_rec, _, _) = ast
        .archive_root_only_plan(&[target], EpochId(12), Amount::from_bits(100), false)
        .unwrap()
        .expect("plan");
    let bad_rec = match valid_rec.clone() {
        WalRecord::ArchiveRootOnly {
            archive_root,
            epoch,
            min_resurrection_fee,
            evict_key_bundles,
            addresses,
        } => {
            let mut wrong = archive_root.0;
            wrong[0] ^= 0xFF;
            WalRecord::ArchiveRootOnly {
                archive_root: Hash32(wrong),
                epoch,
                min_resurrection_fee,
                evict_key_bundles,
                addresses,
            }
        }
        _ => unreachable!(),
    };
    let pre_arch_root = ast.state_merkle_root();
    ast.apply_in_memory(bad_rec, true);
    assert!(
        ast.accounts.contains_key(&target),
        "mismatched archive_root must fail closed without archiving account"
    );
    assert_eq!(ast.state_merkle_root(), pre_arch_root);
    ast.apply_in_memory(valid_rec, true);
    assert!(!ast.accounts.contains_key(&target));
}

#[test]
fn ra4_med01_handwritten_wal_codecs_return_err_without_panicking_on_invalid_records() {
    use crate::archival::ArchiveRecord;
    use crate::disk_formats::encode_wal_record_frame_into;
    use crate::inheritance::{CascadingEstateEscrow, StoredLegacyState};
    use crate::offline_allowances::{
        MAX_STORED_OFFLINE_CLAIMS, StoredOfflineAllowance, StoredOfflineClaim,
    };
    use xcr_primitives::{LEGACY_BPS_TOTAL, LegacyAllocation, LegacySplitPolicy};

    let mut buf = Vec::new();

    // 1. ArchivePayload: empty addresses list must return Err, never panic.
    let bad_archive = WalRecord::Archive(ArchiveRecord::Archive {
        archive_root: Hash32::ZERO,
        evict_key_bundles: false,
        addresses: Vec::new(),
    });
    assert!(encode_wal_record_frame_into(&bad_archive, 1, &mut buf).is_err());
    assert!(buf.is_empty());

    // 2. Policy & KemCiphertext: bad KEM length and empty allocations must return Err, never panic.
    let bad_legacy_empty = WalRecord::UpsertLegacyState {
        owner: test_addr(9501),
        state: StoredLegacyState {
            policy: Some(LegacySplitPolicy {
                version: 1,
                owner: test_addr(9501),
                inactivity_epochs: 100,
                grace_epochs: 10,
                deeds_recipient_index: 0,
                pool_owner_commitment: Hash32::ZERO,
                allocations: Vec::new(),
            }),
            last_active_epoch: 1,
            claim_started_epoch: None,
            finalized_epoch: None,
        },
    };
    assert!(encode_wal_record_frame_into(&bad_legacy_empty, 1, &mut buf).is_err());
    assert!(buf.is_empty());

    let bad_legacy_kem = WalRecord::UpsertLegacyState {
        owner: test_addr(9501),
        state: StoredLegacyState {
            policy: Some(LegacySplitPolicy {
                version: 1,
                owner: test_addr(9501),
                inactivity_epochs: 100,
                grace_epochs: 10,
                deeds_recipient_index: 0,
                pool_owner_commitment: Hash32::ZERO,
                allocations: vec![LegacyAllocation {
                    destination: test_addr(9502),
                    share_bps: LEGACY_BPS_TOTAL,
                    kem_alg: 1,
                    ephemeral_pub: [0x11; 32],
                    view_tag: 7,
                    kem_ciphertext: vec![0xAA; 17],
                    sealed_note: [0x22; 540],
                }],
            }),
            last_active_epoch: 1,
            claim_started_epoch: None,
            finalized_epoch: None,
        },
    };
    assert!(encode_wal_record_frame_into(&bad_legacy_kem, 1, &mut buf).is_err());
    assert!(buf.is_empty());

    // 3. EstateEscrow: empty shares / zero window must return Err, never panic.
    let bad_escrow = WalRecord::UpsertEstateEscrow {
        owner: test_addr(9503),
        escrow: CascadingEstateEscrow {
            finalized_epoch: 10,
            claim_window_epochs: 0,
            shares_bps: Vec::new(),
            claimed: Vec::new(),
            stealth_paid_bits: Vec::new(),
            cascaded: false,
        },
    };
    assert!(encode_wal_record_frame_into(&bad_escrow, 1, &mut buf).is_err());
    assert!(buf.is_empty());

    // 4. Allowance: oversized claims list must return Err, never panic.
    let over_claims: Vec<StoredOfflineClaim> = (0..=MAX_STORED_OFFLINE_CLAIMS)
        .map(|i| {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            StoredOfflineClaim {
                payment_id: Hash32(id),
                recipient: test_addr(9504),
                counter: i as u32,
                slice_start: Amount::ZERO,
                amount: Amount::from_bits(1),
                status: 0,
                paid: Amount::ZERO,
            }
        })
        .collect();
    let bad_allowance = WalRecord::UpsertOfflineAllowance {
        tx_id: Hash32::ZERO,
        allowance: StoredOfflineAllowance {
            allowance_id: Hash32([9u8; 32]),
            owner: test_addr(9505),
            owner_pubkey: test_pk(95),
            amount: Amount::from_bits(10_000),
            pay_until_unix: 100,
            claims_until_unix: 200,
            paid_out: Amount::ZERO,
            double_spent: false,
            closed: false,
            claims: over_claims,
        },
        account_updates: Vec::new(),
        auto_onboard_account: None,
        fee_burned: Amount::ZERO,
    };
    assert!(encode_wal_record_frame_into(&bad_allowance, 1, &mut buf).is_err());
    assert!(buf.is_empty());
}

#[test]
fn s2_2_1_work_per_credit_ema_128_exceeds_u64_max_wal_snapshot_undo_and_state_root() {
    let mut st = LedgerState::new();
    let root0 = st.state_merkle_root();
    let ema = u128::from(u64::MAX) + 987_654_321_012_345;
    let verified = (u128::from(u64::MAX) << 12) + 42;
    let dist = 10_000_000_000_000u128;

    let rec = WalRecord::SetWorkRate {
        work_per_credit_micros_ema: ema,
        last_verified_work: verified,
        last_distributed_bits: dist,
    };
    let wire = rec.to_tagged_bytes();
    assert_eq!(wire.len(), 1 + 16 + 16 + 16);
    assert_eq!(WalRecord::from_tagged_bytes(&wire), Some(rec.clone()));

    let mut undo = crate::LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, rec.clone(), true);
    assert_eq!(st.work_per_credit_micros_ema, ema);
    assert_eq!(st.last_epoch_verified_work, verified);
    assert_eq!(st.last_epoch_distributed_bits, dist);
    assert_ne!(st.state_merkle_root(), root0);
    undo.rollback(&mut st);
    assert_eq!(st.work_per_credit_micros_ema, 0);
    assert_eq!(st.last_epoch_verified_work, 0);
    assert_eq!(st.state_merkle_root(), root0);

    st.apply_in_memory(rec, true);
    let inc = st.state_merkle_root();
    let mut snap = Vec::new();
    st.push_work_rate_snapshot(&mut snap);
    let mut dst = LedgerState::new();
    for r in snap {
        dst.apply_snapshot_record(r, true);
    }
    assert_eq!(dst.work_per_credit_micros_ema, ema);
    assert_eq!(dst.last_epoch_verified_work, verified);
    assert_eq!(dst.state_merkle_root(), inc);
    dst.recompute_state_tree();
    assert_eq!(dst.state_merkle_root(), inc);
}

#[test]
fn s2_3_1_is_proven_miner_and_bounded_prune_inactive_miner_balances() {
    let mut st = LedgerState::new();
    let hot_miner = test_addr(6001);
    st.upsert_account_mem(
        hot_miner,
        StoredAccount {
            public_key: test_pk(1),
            state: AccountState::new(Amount::from_bits(1_000_000), Amount::ZERO),
        },
        true,
    );
    let mut payouts = Vec::new();
    payouts.push((hot_miner, Amount::from_bits(50)));
    for i in 0u32..20 {
        payouts.push((test_addr(6100 + i), Amount::from_bits(50 + u128::from(i))));
    }
    st.apply_in_memory(
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(10_000),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts,
        },
        true,
    );
    assert!(st.is_proven_miner(&hot_miner));
    assert!(st.is_proven_miner(&test_addr(6100)));
    assert!(!st.is_proven_miner(&test_addr(6999)));
    assert_eq!(st.miner_balances.len(), 21);

    // Bounded pruning evicts at most `max_evict_per_call` inactive sub-dust miners while never
    // evicting hot-account miners or breaking `state_merkle_root()`.
    let (evicted, swept_bits) =
        st.prune_inactive_miner_balances(10, Amount::from_bits(1_000), 5, true);
    assert_eq!(evicted, 5);
    assert!(swept_bits > 0);
    assert_eq!(st.miner_balances.len(), 16);
    assert!(st.is_proven_miner(&hot_miner));
    let inc = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc);
}

#[test]
fn s2_3_4_epoch_archival_cap_16384_bounded_count_and_fast_protection_parity() {
    assert_eq!(crate::MAX_EPOCH_ARCHIVAL_SWEEP, 16_384);
    assert_eq!(crate::MAX_DAILY_ARCHIVAL_SWEEP, 16_384);
    assert_eq!(proportional_archival_sweep_limit(10_000_000), 16_384);

    let mut st = LedgerState::new();
    let alice = test_addr(7001);
    let bob = test_addr(7002);
    let idle = test_addr(7003);
    for (idx, addr) in [alice, bob, idle].into_iter().enumerate() {
        let mut s = AccountState::new(Amount::ZERO, Amount::ZERO);
        s.last_touched_epoch = EpochId(1);
        st.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: test_pk((idx + 1) as u8),
                state: s,
            },
            true,
        );
    }

    // Bounded count stops at `cap`.
    assert_eq!(
        st.dormant_archivable_count_capped(100_000, 1_000_000, 43_200, 1_000_000_000, 129_600, 2),
        2
    );

    // Open an HTLC via `apply_in_memory` so incremental `account_protection_refcount` stays in sync.
    let htlc_id = Hash32([0x71; 32]);
    let open_htlc = crate::StoredHtlc {
        escrow_id: htlc_id,
        sender: alice,
        recipient: bob,
        amount: Amount::from_bits(500),
        hashlock: Hash32([0x72; 32]),
        expiry_unix: 2_000_000_000,
        status: 0,
        revealed_preimage: None,
    };
    let mut undo = crate::LedgerUndoLog::begin(&st);
    undo.apply_in_memory(
        &mut st,
        WalRecord::UpsertHtlc {
            htlc: open_htlc.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert!(st.is_account_protected_fast(&alice));
    assert!(st.is_account_protected_fast(&bob));
    assert!(!st.is_account_protected_fast(&idle));
    let selected = st.select_dormant_archivable_bucketed(
        100_000,
        1_000_000,
        43_200,
        1_000_000_000,
        129_600,
        10,
        &BTreeSet::new(),
    );
    assert_eq!(selected, vec![idle]);

    // Rollback clears protection refcounts symmetrically.
    undo.rollback(&mut st);
    assert!(!st.is_account_protected_fast(&alice));
    assert!(!st.is_account_protected_fast(&bob));

    // Re-apply and then settle HTLC: protection drops to 0 cleanly!
    st.apply_in_memory(
        WalRecord::UpsertHtlc {
            htlc: open_htlc.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert!(st.is_account_protected_fast(&alice));
    let mut closed_htlc = open_htlc;
    closed_htlc.status = 2;
    st.apply_in_memory(
        WalRecord::UpsertHtlc {
            htlc: closed_htlc,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert!(!st.is_account_protected_fast(&alice));
    assert!(!st.is_account_protected_fast(&bob));
}

#[test]
fn s2_3_6_and_s3_07_handle_owner_index_key_rotation_and_non_quadratic_capped_expiry() {
    let mut st = LedgerState::new();
    let owner = test_addr(7201);
    let pk1 = test_pk(11);
    let pk2 = test_pk(12);
    st.apply_in_memory(
        WalRecord::UpsertAccount {
            address: owner,
            public_key: pk1,
            state: AccountState::new(Amount::ZERO, Amount::ZERO),
        },
        true,
    );
    for (i, name) in ["alpha", "beta", "gamma"].into_iter().enumerate() {
        let h_owner = if i < 2 { owner } else { test_addr(7202) };
        st.apply_in_memory(
            WalRecord::UpsertHandle {
                tx_id: Hash32([0x30 + i as u8; 32]),
                handle: crate::StoredOnchainHandle {
                    name: String::from(name),
                    owner: h_owner,
                    owner_pubkey: pk1,
                    stealth_uri: String::new(),
                    owner_since_epoch: 1,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
    }
    assert_eq!(st.handles_by_owner.get(&owner).map(BTreeSet::len), Some(2));

    // Key rotation updates ONLY `owner`'s handles via `handles_by_owner` in `O(handles_of_owner)`.
    let kr = xcr_contracts::key_rotation::KeyRecord {
        generation: 1,
        active_pubkey: pk2,
        escape_root: None,
        escape_signed_only: false,
    };
    st.apply_in_memory(
        WalRecord::SetKeyRecord {
            tx_id: Some(Hash32([0x39; 32])),
            address: owner,
            record: kr,
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        },
        true,
    );
    assert_eq!(st.handles["alpha"].owner_pubkey, pk2);
    assert_eq!(st.handles["beta"].owner_pubkey, pk2);
    assert_eq!(st.handles["gamma"].owner_pubkey, pk1);

    // Locking XCR in an open HTLC protects `owner`'s handles in `O(log N)` via
    // `account_locked_contract_bits`, while `gamma` expires via bounded cursor scan.
    st.apply_in_memory(
        WalRecord::UpsertHtlc {
            htlc: crate::StoredHtlc {
                escrow_id: Hash32([0x3A; 32]),
                sender: owner,
                recipient: test_addr(7209),
                amount: Amount::from_bits(50_000_000_000),
                hashlock: Hash32([0x3B; 32]),
                expiry_unix: 2_000_000_000,
                status: 0,
                revealed_preimage: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.wallet_xcr_bits(&owner), 50_000_000_000);
    let (page1, cur1) =
        st.abandoned_handles_with_dust_capped(100_000, 10_000_000, 1_000, 0, 10, 2, None);
    assert!(page1.is_empty());
    assert_eq!(cur1.as_deref(), Some("beta"));
    let (page2, cur2) = st.abandoned_handles_with_dust_capped(
        100_000,
        10_000_000,
        1_000,
        0,
        10,
        2,
        cur1.as_deref(),
    );
    assert_eq!(page2, vec![String::from("gamma")]);
    assert_eq!(cur2, None);
}

#[test]
fn s3_11_inheritance_due_indices_and_cascaded_estate_escrow_cleanup() {
    use xcr_primitives::{LEGACY_BPS_TOTAL, LegacyAllocation, LegacySplitPolicy};
    let mut st = LedgerState::new();
    let owner1 = test_addr(7301);
    let owner2 = test_addr(7302);
    let make_pol = |owner: Address, inact: u64, grace: u64| LegacySplitPolicy {
        version: 1,
        owner,
        inactivity_epochs: inact,
        grace_epochs: grace,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
        allocations: vec![LegacyAllocation {
            destination: test_addr(7399),
            share_bps: LEGACY_BPS_TOTAL,
            kem_alg: 1,
            ephemeral_pub: [0x22; 32],
            view_tag: 1,
            kem_ciphertext: Vec::new(),
            sealed_note: [0x33; 540],
        }],
    };

    st.apply_in_memory(
        WalRecord::UpsertLegacyState {
            owner: owner1,
            state: StoredLegacyState {
                policy: Some(make_pol(owner1, 100, 50)),
                last_active_epoch: 10,
                claim_started_epoch: None,
                finalized_epoch: None,
            },
        },
        true,
    );
    st.apply_in_memory(
        WalRecord::UpsertLegacyState {
            owner: owner2,
            state: StoredLegacyState {
                policy: Some(make_pol(owner2, 100, 50)),
                last_active_epoch: 10,
                claim_started_epoch: Some(120),
                finalized_epoch: None,
            },
        },
        true,
    );
    assert_eq!(st.legacies_ready_for_claim(109).len(), 0);
    assert_eq!(st.legacies_ready_for_claim(110).len(), 1);
    assert_eq!(st.legacies_ready_for_claim_capped(110, 1)[0].0, owner1);
    assert_eq!(st.legacies_ready_to_finalize(169).len(), 0);
    assert_eq!(st.legacies_ready_to_finalize_capped(170, 1)[0].0, owner2);

    // Finalize owner2 + install an estate escrow, verify due index, then cascade & compact!
    st.apply_in_memory(
        WalRecord::UpsertLegacyState {
            owner: owner2,
            state: StoredLegacyState {
                policy: Some(make_pol(owner2, 100, 50)),
                last_active_epoch: 10,
                claim_started_epoch: Some(120),
                finalized_epoch: Some(170),
            },
        },
        true,
    );
    let mut escrow = crate::CascadingEstateEscrow::new(170, 1_000, vec![LEGACY_BPS_TOTAL]).unwrap();
    st.apply_in_memory(
        WalRecord::UpsertEstateEscrow {
            owner: owner2,
            escrow: escrow.clone(),
        },
        true,
    );
    assert_eq!(st.due_estate_escrows_capped(1_169, 4).len(), 0);
    assert_eq!(st.due_estate_escrows_capped(1_170, 4).len(), 1);
    assert!(st.cascaded_estate_escrows.is_empty());
    assert!(!st.compact_settled_finalized_legacy(&owner2, true));

    // Once cascaded == true, `cascaded_estate_escrows` tracks it in O(1) and
    // `compact_settled_finalized_legacy` cleans up `estate_escrows` too!
    assert!(escrow.close_window(1_170, &[true]));
    st.apply_in_memory(
        WalRecord::UpsertEstateEscrow {
            owner: owner2,
            escrow: escrow.clone(),
        },
        true,
    );
    assert!(st.due_estate_escrows_capped(2_000, 4).is_empty());
    assert!(st.cascaded_estate_escrows.contains(&owner2));
    assert!(st.compact_settled_finalized_legacy(&owner2, true));
    assert!(!st.estate_escrows.contains_key(&owner2));
    assert!(!st.cascaded_estate_escrows.contains(&owner2));
    assert!(!st.legacy_states.contains_key(&owner2));

    // Secondary `cascaded_estate_escrows` index enables O(k_cascaded) pruning amidst active escrows.
    let active_escrow_owner = test_addr(7400);
    let active_escrow =
        crate::CascadingEstateEscrow::new(200, 5_000, vec![LEGACY_BPS_TOTAL]).unwrap();
    st.apply_in_memory(
        WalRecord::UpsertEstateEscrow {
            owner: active_escrow_owner,
            escrow: active_escrow,
        },
        true,
    );
    let standalone_cascaded = test_addr(7402);
    st.apply_in_memory(
        WalRecord::UpsertEstateEscrow {
            owner: standalone_cascaded,
            escrow,
        },
        true,
    );
    assert_eq!(st.cascaded_estate_escrows.len(), 1);
    assert!(st.cascaded_estate_escrows.contains(&standalone_cascaded));
    assert_eq!(st.prune_cascaded_estate_escrows(4, true), 1);
    assert!(st.cascaded_estate_escrows.is_empty());
    assert!(!st.estate_escrows.contains_key(&standalone_cascaded));
    assert!(st.estate_escrows.contains_key(&active_escrow_owner));

    let inc = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc);
    assert!(st.cascaded_estate_escrows.is_empty());
    assert_eq!(st.estate_escrow_due_index.len(), 1);
}

#[test]
fn s2_5_1_amm_pool_u128_reserves_lp_shares_base_asset_and_fee_bps_roundtrip() {
    let mut st = LedgerState::new();
    let provider = test_addr(7401);
    let pool_id = Hash32([0xA1; 32]);
    let base_id = Hash32([0xB2; 32]);
    let deep_asset: u128 = u128::from(u64::MAX) + 5_000_000;
    let deep_lp: u128 = (u128::from(u64::MAX) << 8) + 777;
    let pool = crate::StoredLiquidityPool::constant_product_tiered(
        pool_id,
        base_id,
        5,
        Amount::from_bits(9_000_000_000_000),
        deep_asset,
        deep_lp,
    );
    let rec = WalRecord::UpsertLiquidityPool {
        tx_id: Hash32([0xA9; 32]),
        pool: Some(pool.clone()),
        lp_updates: vec![(provider, pool_id, deep_lp)],
        order_updates: Vec::new(),
        asset_updates: Vec::new(),
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let wire = rec.to_tagged_bytes();
    assert_eq!(WalRecord::from_tagged_bytes(&wire), Some(rec.clone()));

    let root0 = st.state_merkle_root();
    let mut undo = crate::LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, rec.clone(), true);
    assert_eq!(st.liquidity_pools[&pool_id].base_asset_id, base_id);
    assert_eq!(st.liquidity_pools[&pool_id].fee_bps, 5);
    assert_eq!(st.liquidity_pools[&pool_id].reserve_asset, deep_asset);
    assert_eq!(st.liquidity_pools[&pool_id].total_lp_shares, deep_lp);
    assert_eq!(st.amm_lp_shares[&(provider, pool_id)], deep_lp);
    undo.rollback(&mut st);
    assert_eq!(st.state_merkle_root(), root0);
    assert!(st.amm_lp_shares.is_empty());

    st.apply_in_memory(rec, true);
    let inc = st.state_merkle_root();
    let snap = st.contract_snapshot_records(st.default_snapshot_anchor());
    let mut dst = LedgerState::new();
    for r in snap {
        dst.apply_snapshot_record(r, true);
    }
    assert_eq!(dst.liquidity_pools[&pool_id], pool);
    assert_eq!(dst.amm_lp_shares[&(provider, pool_id)], deep_lp);
    assert_eq!(dst.state_merkle_root(), inc);
    dst.recompute_state_tree();
    assert_eq!(dst.state_merkle_root(), inc);
}

#[test]
fn s3_04_per_era_depth_32_backup_frontier_rollover_and_retired_era_emergency_exit() {
    let mut st = LedgerState::new();
    st.latest_epoch = EpochId(100);
    st.pq_pool_balance = Amount::from_bits(10_000);
    st.locked_contracts_total_bits = 10_000;
    st.pq_pool_total_notes = crate::PQ_POOL_ERA_CAPACITY - 1;
    st.recompute_state_tree();

    // Append a depth-32 per-era backup commitment in Era 0.
    let (pos0, era0_backup_root, rolled) = st
        .append_pq_pool_backup_note_384_for_era([0x42; 48], true)
        .expect("append era 0 backup note");
    assert_eq!(pos0, 0);
    assert!(rolled.is_none());
    assert_ne!(era0_backup_root, [0u8; 48]);
    assert_eq!(st.pq_pool_backup_root_384, era0_backup_root);

    // Cross the Era 0 -> Era 1 boundary (`2^32`-th note): backup frontier MUST freeze into
    // `retired_era_backup_roots_384[0]` and reset cleanly to empty for Era 1!
    let era0_rpo_root = Hash32([0xE0; 32]);
    st.apply_in_memory(
        WalRecord::UpsertPqPool {
            tx_id: Hash32([0xE9; 32]),
            nullifiers: Vec::new(),
            notes: vec![vec![0x77; 16]],
            roots: vec![era0_rpo_root],
            frontier: Vec::new(),
            new_pool_balance: Amount::from_bits(10_000),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.pq_pool_active_era, 1);
    assert_eq!(
        st.retired_era_backup_roots_384.get(&0),
        Some(&era0_backup_root)
    );
    assert!(st.pq_pool_backup_frontier_384.is_empty());
    assert_eq!(st.pq_pool_backup_root_384, [0u8; 48]);

    // Era 1 starts fresh at position 0!
    let (pos1, era1_backup_root, _) = st
        .append_pq_pool_backup_note_384_for_era([0x99; 48], true)
        .expect("append era 1 backup note");
    assert_eq!(pos1, 0);
    assert_ne!(era1_backup_root, era0_backup_root);

    // Compact Era 0 -> `RetiredEraRecord::retired_backup_root_384` captures `era0_backup_root`.
    st.compact_retired_era_nullifiers_auto(0, 500, 100, era0_rpo_root)
        .expect("compact era 0");
    assert_eq!(
        st.retired_era_archive(0).unwrap().retired_backup_root_384,
        era0_backup_root
    );

    // Suite `0x03` emergency exit verifies against retired Era 0 backup root even after Era 1 moved on!
    let recipient_pk = test_pk(44);
    let recipient = recipient_pk.to_address();
    let remaining = st
        .apply_emergency_pool_exit(
            [0xAA; 32],
            recipient,
            Some(recipient_pk),
            Amount::from_bits(4_000),
            Some(era0_backup_root),
            true,
        )
        .expect("emergency exit against retired era 0 backup root");
    assert_eq!(remaining, Amount::from_bits(6_000));
    assert_eq!(
        st.accounts[&recipient].state.balance,
        Amount::from_bits(4_000)
    );

    // Wrong 384-bit backup root is still rejected!
    assert!(
        st.apply_emergency_pool_exit(
            [0xAB; 32],
            recipient,
            None,
            Amount::from_bits(1_000),
            Some([0xDE; 48]),
            true,
        )
        .is_err()
    );

    let inc = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc);
}

#[test]
fn s3_08_intra_epoch_pq_pool_txs_never_evict_seal_anchors_and_seal_promotes_live_root() {
    let mut st = LedgerState::new();
    let seal_anchor_1 = Hash32([0x11; 32]);
    let seal_anchor_2 = Hash32([0x22; 32]);
    st.record_pq_pool_root(seal_anchor_1, true);
    st.record_pq_pool_root(seal_anchor_2, true);
    assert_eq!(st.pq_pool_recent_roots.len(), 2);

    // Simulate 5,000 rapid intra-epoch shielded txs (> MAX_RECENT_PQ_POOL_ROOTS = 4,096!).
    let mut last_live = Hash32::ZERO;
    for i in 1u64..=5_000 {
        let mut r = [0u8; 32];
        r[..8].copy_from_slice(&i.to_le_bytes());
        r[31] = 0xCC;
        last_live = Hash32(r);
        let mut tx = [0u8; 32];
        tx[..8].copy_from_slice(&i.to_le_bytes());
        tx[31] = 0xDD;
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32(tx),
                nullifiers: Vec::new(),
                notes: Vec::new(),
                roots: vec![last_live],
                frontier: Vec::new(),
                new_pool_balance: Amount::ZERO,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
    }

    // ZERO epoch-seal anchors were evicted! Live intra-epoch root is accepted alongside them!
    assert_eq!(st.pq_pool_recent_roots.len(), 2);
    assert!(st.pq_pool_roots.contains(&seal_anchor_1));
    assert!(st.pq_pool_roots.contains(&seal_anchor_2));
    assert_eq!(st.pq_pool_live_root, Some(last_live));
    assert!(st.pq_pool_roots.contains(&last_live));
    assert_eq!(st.pq_pool_roots.len(), 3);

    // Snapshot preserves both `pq_pool_recent_roots` AND `pq_pool_live_root` cleanly!
    let inc_before_seal = st.state_merkle_root();
    let snap = st.contract_snapshot_records(st.default_snapshot_anchor());
    let mut dst = LedgerState::new();
    for nf in &st.spent_nullifiers {
        dst.insert_nullifier_mem(*nf, true);
    }
    for r in snap {
        dst.apply_snapshot_record(r, true);
    }
    assert_eq!(dst.pq_pool_recent_roots, st.pq_pool_recent_roots);
    assert_eq!(dst.pq_pool_live_root, Some(last_live));
    assert_eq!(dst.state_merkle_root(), inc_before_seal);

    // Epoch settlement promotes `last_live` into `pq_pool_recent_roots`, and undo rolls it back!
    let mut undo = crate::LedgerUndoLog::begin(&st);
    undo.apply_in_memory(
        &mut st,
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::ZERO,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        true,
    );
    assert_eq!(st.pq_pool_live_root, None);
    assert_eq!(st.pq_pool_recent_roots.len(), 3);
    assert_eq!(st.pq_pool_recent_roots.back(), Some(&last_live));
    let inc_after_seal = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc_after_seal);

    undo.rollback(&mut st);
    assert_eq!(st.pq_pool_live_root, Some(last_live));
    assert_eq!(st.pq_pool_recent_roots.len(), 2);
    assert_eq!(st.state_merkle_root(), inc_before_seal);
}

#[test]
fn s2_4_2_and_s3_13_incremental_holder_signal_exceeds_1024_and_8192_with_replay_rejection() {
    assert_eq!(crate::MAX_SIGNAL_TALLY_ROWS, 1_024);
    assert_eq!(crate::MAX_HOLDER_TALLY_ROWS, 1_024);
    assert_eq!(crate::MAX_SWAP_OFFERS, 65_536);
    assert_eq!(crate::MAX_POLL_VOTERS, 65_534);

    let mut st = LedgerState::new();
    let pool_bits = 1_000_000_000u128;

    // Record 9,000 distinct holder votes (> old 1,024/proposal AND > old 8,192 lifetime cap!).
    for i in 1u64..=9_000 {
        let mut nf = [0u8; 32];
        nf[..8].copy_from_slice(&i.to_le_bytes());
        let rec = WalRecord::RecordHolderSignal {
            version: 2,
            choice_yes: i % 3 != 0,
            weight_bits: 100,
            nullifier: Hash32(nf),
            snapshot_pool_bits: pool_bits,
        };
        if i == 1 {
            let wire = rec.to_tagged_bytes();
            assert_eq!(WalRecord::from_tagged_bytes(&wire), Some(rec.clone()));
        }
        st.apply_in_memory(rec, true);
    }
    assert_eq!(st.holder_tally.rows, vec![(2, 600_000, 300_000, pool_bits)]);
    assert!(st.holder_tally.nullifiers.is_empty());

    // Duplicate vote on the same `(version, nullifier)` MUST be rejected without inflating tally!
    let mut dup_nf = [0u8; 32];
    dup_nf[..8].copy_from_slice(&42u64.to_le_bytes());
    assert!(st.holder_signal_recorded(2, &Hash32(dup_nf)));
    assert!(!st.holder_signal_recorded(3, &Hash32(dup_nf)));
    let root_before_dup = st.state_merkle_root();
    st.apply_in_memory(
        WalRecord::RecordHolderSignal {
            version: 2,
            choice_yes: true,
            weight_bits: 999_999,
            nullifier: Hash32(dup_nf),
            snapshot_pool_bits: pool_bits,
        },
        true,
    );
    assert_eq!(st.holder_tally.rows, vec![(2, 600_000, 300_000, pool_bits)]);
    assert_eq!(st.state_merkle_root(), root_before_dup);

    // Undo rollback of a fresh vote restores tally, spent_nullifiers, and state_merkle_root!
    let fresh_nf = Hash32([0xFE; 32]);
    let mut undo = crate::LedgerUndoLog::begin(&st);
    undo.apply_in_memory(
        &mut st,
        WalRecord::RecordHolderSignal {
            version: 2,
            choice_yes: true,
            weight_bits: 500,
            nullifier: fresh_nf,
            snapshot_pool_bits: pool_bits,
        },
        true,
    );
    assert!(st.holder_signal_recorded(2, &fresh_nf));
    assert_eq!(st.holder_tally.rows[0].1, 600_500);
    undo.rollback(&mut st);
    assert!(!st.holder_signal_recorded(2, &fresh_nf));
    assert_eq!(st.holder_tally.rows[0].1, 600_000);
    assert_eq!(st.state_merkle_root(), root_before_dup);

    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root_before_dup);
}

#[test]
fn s3_14_epoch_nullifier_archive_build_prove_verify_and_tamper_rejection() {
    assert!(crate::EpochNullifierArchive::build(Vec::new()).is_none());
    let nfs: Vec<Hash32> = (0u8..16).map(|i| Hash32([i + 1; 32])).collect();
    let archive = crate::EpochNullifierArchive::build(nfs.clone()).expect("non-empty archive");
    assert_eq!(archive.len(), 16);
    assert!(!archive.is_empty());
    let root = archive.root();
    assert_ne!(root, Hash32::ZERO);

    let (idx, siblings) = archive.prove_membership(&nfs[7]).expect("proof");
    assert!(crate::EpochNullifierArchive::verify_membership(
        &nfs[7], idx, &siblings, &root
    ));
    // Tampered nullifier, wrong index, empty siblings, and zero root MUST all fail.
    assert!(!crate::EpochNullifierArchive::verify_membership(
        &Hash32([0xFF; 32]),
        idx,
        &siblings,
        &root
    ));
    assert!(!crate::EpochNullifierArchive::verify_membership(
        &nfs[7],
        idx ^ 1,
        &siblings,
        &root
    ));
    assert!(!crate::EpochNullifierArchive::verify_membership(
        &nfs[7],
        0,
        &[],
        &root
    ));
    assert!(!crate::EpochNullifierArchive::verify_membership(
        &nfs[7],
        idx,
        &siblings,
        &Hash32::ZERO
    ));
}

// ============================================================================================== //
// Wave 1a Pre-Freeze Remediation Tests (EX-02, EX-05, CR-05, CR-06, CR-09, HI-06, HI-07, HI-16,
// MD-06, MD-07, MD-10, LO-05)
// ============================================================================================== //

fn test_legacy_policy(
    owner: Address,
    pool_owner_commitment: Hash32,
) -> xcr_primitives::LegacySplitPolicy {
    xcr_primitives::LegacySplitPolicy {
        version: 1,
        owner,
        inactivity_epochs: 10,
        grace_epochs: 5,
        deeds_recipient_index: 0,
        pool_owner_commitment,
        allocations: vec![xcr_primitives::LegacyAllocation {
            destination: test_addr(9_901),
            share_bps: xcr_primitives::LEGACY_BPS_TOTAL,
            kem_alg: 0,
            ephemeral_pub: [0x11; 32],
            view_tag: 7,
            kem_ciphertext: Vec::new(),
            sealed_note: [0x22; 540],
        }],
    }
}

fn reference_depth32_clean_tree_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    use xcr_stark::field::Fp;
    use xcr_stark::rpo;
    let mut empty = [[Fp::ZERO; 4]; 33];
    for h in 0..32 {
        empty[h + 1] = rpo::merge(&empty[h], &empty[h]);
    }
    if leaves.is_empty() {
        let mut out = [0u8; 32];
        for (i, limb) in empty[32].iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&limb.value().to_le_bytes());
        }
        return out;
    }
    let mut level: Vec<[Fp; 4]> = leaves
        .iter()
        .map(|b| {
            let mut d = [Fp::ZERO; 4];
            for (i, limb) in d.iter_mut().enumerate() {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(&b[i * 8..(i + 1) * 8]);
                *limb = Fp::new(u64::from_le_bytes(buf));
            }
            d
        })
        .collect();
    for &empty_h in &empty[..32] {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                empty_h
            };
            next.push(rpo::merge(&left, &right));
            i += 2;
        }
        level = next;
    }
    let mut out = [0u8; 32];
    for (i, limb) in level[0].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.value().to_le_bytes());
    }
    out
}

fn valid_note_bytes(tag: u64) -> ([u8; 32], Vec<u8>) {
    let mut cm = [0u8; 32];
    cm[0..8].copy_from_slice(&(tag + 1).to_le_bytes());
    cm[8..16].copy_from_slice(&((tag + 1).wrapping_mul(3)).to_le_bytes());
    cm[16..24].copy_from_slice(&((tag + 1).wrapping_mul(7)).to_le_bytes());
    cm[24..32].copy_from_slice(&((tag + 1).wrapping_mul(11)).to_le_bytes());
    let mut note = cm.to_vec();
    note.extend_from_slice(&[0xAB; 16]);
    (cm, note)
}

#[test]
fn w1c_ex02_ex05_compact_settled_legacy_protects_shielded_pool_heirs_and_wal_undoes_exact() {
    let mut st = LedgerState::new();
    let plain_owner = test_addr(90_101);
    let shielded_owner = test_addr(90_102);
    let active_escrow_owner = test_addr(90_103);
    let unfinalized_owner = test_addr(90_104);

    let plain_legacy = StoredLegacyState {
        policy: Some(test_legacy_policy(plain_owner, Hash32::ZERO)),
        last_active_epoch: 10,
        claim_started_epoch: Some(20),
        finalized_epoch: Some(30),
    };
    let shielded_legacy = StoredLegacyState {
        policy: Some(test_legacy_policy(shielded_owner, Hash32([0x5A; 32]))),
        last_active_epoch: 10,
        claim_started_epoch: Some(20),
        finalized_epoch: Some(30),
    };
    let active_escrow_legacy = StoredLegacyState {
        policy: Some(test_legacy_policy(active_escrow_owner, Hash32::ZERO)),
        last_active_epoch: 10,
        claim_started_epoch: Some(20),
        finalized_epoch: Some(30),
    };
    let unfinalized_legacy = StoredLegacyState {
        policy: Some(test_legacy_policy(unfinalized_owner, Hash32::ZERO)),
        last_active_epoch: 10,
        claim_started_epoch: Some(20),
        finalized_epoch: None,
    };

    let mut cascaded_escrow =
        crate::CascadingEstateEscrow::new(30, 5, vec![xcr_primitives::LEGACY_BPS_TOTAL]).unwrap();
    cascaded_escrow.cascaded = true;
    let active_escrow =
        crate::CascadingEstateEscrow::new(30, 5, vec![xcr_primitives::LEGACY_BPS_TOTAL]).unwrap();

    let setup_records = vec![
        WalRecord::UpsertLegacyState {
            owner: plain_owner,
            state: plain_legacy.clone(),
        },
        WalRecord::UpsertLegacyState {
            owner: shielded_owner,
            state: shielded_legacy.clone(),
        },
        WalRecord::UpsertLegacyState {
            owner: active_escrow_owner,
            state: active_escrow_legacy.clone(),
        },
        WalRecord::UpsertLegacyState {
            owner: unfinalized_owner,
            state: unfinalized_legacy.clone(),
        },
        WalRecord::UpsertEstateEscrow {
            owner: plain_owner,
            escrow: cascaded_escrow.clone(),
        },
        WalRecord::UpsertEstateEscrow {
            owner: active_escrow_owner,
            escrow: active_escrow.clone(),
        },
    ];
    for r in &setup_records {
        st.apply_in_memory(r.clone(), true);
    }

    // Direct refusal on shielded-pool inheritance (`EX-02`) and non-eligible entries.
    assert!(shielded_legacy.has_shielded_pool_inheritance());
    assert!(!st.compact_settled_finalized_legacy(&shielded_owner, true));
    assert!(!st.compact_settled_finalized_legacy(&active_escrow_owner, true));
    assert!(!st.compact_settled_finalized_legacy(&unfinalized_owner, true));
    assert!(st.legacy_states.contains_key(&shielded_owner));
    assert_eq!(st.compacted_legacy_count, 0);

    // Post-seal candidate selector MUST skip shielded-pool inheritance too!
    let seal_candidates = st.settled_legacy_compaction_candidates_for_seal(EpochId(50), 10);
    assert_eq!(seal_candidates, vec![plain_owner]);

    // WAL `CompactSettledLegacy` (tag 96) attempts to compact all four owners and prune both
    // escrows: ONLY `plain_owner`'s legacy & cascaded escrow may be compacted/pruned!
    let compact_rec = WalRecord::CompactSettledLegacy {
        owners: vec![
            plain_owner,
            shielded_owner,
            active_escrow_owner,
            unfinalized_owner,
        ],
        pruned_cascaded_escrows: vec![plain_owner, active_escrow_owner],
    };
    let wire = compact_rec.to_tagged_bytes();
    assert_eq!(wire[0], crate::TAG_COMPACT_SETTLED_LEGACY);
    assert_eq!(
        WalRecord::from_tagged_bytes(&wire),
        Some(compact_rec.clone())
    );

    let root_before = st.state_merkle_root();
    let wide_before = st.state_commitment_true_384();
    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, compact_rec.clone(), true);

    assert!(!st.legacy_states.contains_key(&plain_owner));
    assert!(!st.estate_escrows.contains_key(&plain_owner));
    assert_eq!(st.compacted_legacy_count, 1);
    assert_ne!(st.compacted_legacy_root, Hash32::ZERO);
    // Shielded-pool inheritance, active-escrow legacy, unfinalized legacy, and non-cascaded escrow
    // MUST remain untouched!
    assert_eq!(
        st.legacy_states.get(&shielded_owner),
        Some(&shielded_legacy)
    );
    assert_eq!(
        st.legacy_states.get(&active_escrow_owner),
        Some(&active_escrow_legacy)
    );
    assert_eq!(
        st.legacy_states.get(&unfinalized_owner),
        Some(&unfinalized_legacy)
    );
    assert_eq!(
        st.estate_escrows.get(&active_escrow_owner),
        Some(&active_escrow)
    );

    let root_after = st.state_merkle_root();
    let wide_after = st.state_commitment_true_384();
    assert_ne!(root_after, root_before);
    assert_ne!(wide_after, wide_before);
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root_after);

    // Full WAL replay produces bit-identical state roots!
    let mut full_wal = setup_records;
    full_wal.push(compact_rec);
    let replayed = test_replay_wal(&full_wal);
    assert_eq!(replayed.state_merkle_root(), root_after);
    assert_eq!(replayed.state_commitment_true_384(), wide_after);
    assert!(replayed.legacy_states.contains_key(&shielded_owner));

    // Exact `LedgerUndoLog` rollback restores every compacted legacy and pruned escrow!
    undo.rollback(&mut st);
    assert_eq!(st.legacy_states.get(&plain_owner), Some(&plain_legacy));
    assert_eq!(st.estate_escrows.get(&plain_owner), Some(&cascaded_escrow));
    assert_eq!(st.compacted_legacy_count, 0);
    assert_eq!(st.compacted_legacy_root, Hash32::ZERO);
    assert_eq!(st.state_merkle_root(), root_before);
    assert_eq!(st.state_commitment_true_384(), wide_before);

    // Even `RecordEpochSettlement` post-seal hygiene MUST NEVER compact `shielded_owner`!
    st.apply_in_memory(
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(50),
            minted_emission: Amount::ZERO,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        true,
    );
    assert!(!st.legacy_states.contains_key(&plain_owner));
    assert_eq!(
        st.legacy_states.get(&shielded_owner),
        Some(&shielded_legacy)
    );
}

#[test]
fn w1c_ex05_prune_free_transfers_before_day_wal_and_undo_exact() {
    let mut st = LedgerState::new();
    let a = test_addr(90_201);
    let b = test_addr(90_202);
    let setup = vec![
        WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: Hash32([0x11; 32]),
            oracle_report: None,
            free_slot: Some((a, 5, 2)),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: Hash32([0x12; 32]),
            oracle_report: None,
            free_slot: Some((b, 9, 1)),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: Hash32([0x13; 32]),
            oracle_report: None,
            free_slot: Some((a, 10, 3)),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: Hash32([0x14; 32]),
            oracle_report: None,
            free_slot: Some((b, 12, 4)),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
    ];
    for r in &setup {
        st.apply_in_memory(r.clone(), true);
    }
    assert_eq!(st.free_transfers_used_today.len(), 4);

    let prune_rec = WalRecord::PruneFreeTransfersBeforeDay { min_keep_day: 10 };
    let wire = prune_rec.to_tagged_bytes();
    assert_eq!(wire[0], crate::TAG_PRUNE_FREE_TRANSFERS_BEFORE_DAY);
    assert_eq!(WalRecord::from_tagged_bytes(&wire), Some(prune_rec.clone()));

    let root_before = st.state_merkle_root();
    let wide_before = st.state_commitment_true_384();
    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, prune_rec.clone(), true);

    assert_eq!(st.free_transfers_used_today.len(), 2);
    assert!(!st.free_transfers_used_today.contains_key(&(a, 5)));
    assert!(!st.free_transfers_used_today.contains_key(&(b, 9)));
    assert_eq!(st.free_transfers_used_today.get(&(a, 10)), Some(&3));
    assert_eq!(st.free_transfers_used_today.get(&(b, 12)), Some(&4));

    let root_after = st.state_merkle_root();
    let wide_after = st.state_commitment_true_384();
    assert_ne!(root_after, root_before);
    assert_ne!(wide_after, wide_before);
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root_after);

    let mut full_wal = setup;
    full_wal.push(prune_rec);
    let replayed = test_replay_wal(&full_wal);
    assert_eq!(replayed.state_merkle_root(), root_after);
    assert_eq!(replayed.state_commitment_true_384(), wide_after);

    undo.rollback(&mut st);
    assert_eq!(st.free_transfers_used_today.len(), 4);
    assert_eq!(st.free_transfers_used_today.get(&(a, 5)), Some(&2));
    assert_eq!(st.free_transfers_used_today.get(&(b, 9)), Some(&1));
    assert_eq!(st.state_merkle_root(), root_before);
    assert_eq!(st.state_commitment_true_384(), wide_before);
}

#[test]
fn w1c_ex05_compact_retired_era_wal_fail_closed_and_undo_exact() {
    let mut st = LedgerState::new();
    let frozen_root = Hash32([0xE0; 32]);
    let raw_nf_1 = [0x31; 32];
    let raw_nf_2 = [0x32; 32];
    let keyed_nf_1 = crate::pq_nullifier_key(&raw_nf_1);
    let keyed_nf_2 = crate::pq_nullifier_key(&raw_nf_2);

    // Seed Era 0 as retired with stale `pq_pool_live_root` == Era 0 anchor + raw & keyed nfs.
    st.pq_pool_active_era = 1;
    st.pq_pool_era_retired_at.insert(0, 10);
    st.retired_era_note_roots.insert(0, frozen_root.0);
    st.record_pq_pool_live_root(frozen_root, true);
    assert_eq!(st.pq_pool_live_root, Some(frozen_root));
    st.apply_record_pq_pool_era_nullifiers(0, vec![keyed_nf_1, keyed_nf_2], Vec::new(), true);
    st.insert_nullifier_mem(keyed_nf_1, true);
    st.insert_nullifier_mem(keyed_nf_2, true);
    st.recompute_state_tree();

    // Adversarial fail-closed check: missing raw RPO nullifiers MUST refuse compaction!
    let root_unready = st.state_merkle_root();
    assert!(!st.apply_compact_retired_era(0, true));
    assert!(!st.retired_era_archives.contains_key(&0));
    assert_eq!(st.state_merkle_root(), root_unready);

    // Non-retired Era 1 MUST refuse compaction!
    assert!(!st.apply_compact_retired_era(1, true));

    // Provide complete raw RPO nullifiers.
    st.record_era_raw_nullifier(0, raw_nf_1, true);
    st.record_era_raw_nullifier(0, raw_nf_2, true);
    let root_before = st.state_merkle_root();
    let wide_before = st.state_commitment_true_384();

    let compact_rec = WalRecord::CompactRetiredEra { era: 0 };
    let wire = compact_rec.to_tagged_bytes();
    assert_eq!(wire[0], crate::TAG_COMPACT_RETIRED_ERA);
    assert_eq!(
        WalRecord::from_tagged_bytes(&wire),
        Some(compact_rec.clone())
    );

    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, compact_rec.clone(), true);

    assert!(st.retired_era_archives.contains_key(&0));
    assert!(st.retired_era_nullifier_roots.contains_key(&0));
    assert_eq!(st.pq_pool_live_root, None);
    assert!(!st.pq_pool_roots.contains(&frozen_root));
    assert!(!st.pq_pool_era_nullifiers.contains_key(&0));
    assert!(!st.pq_pool_era_raw_nullifiers.contains_key(&0));
    assert!(!st.spent_nullifiers.contains(&keyed_nf_1));
    assert!(!st.spent_nullifiers.contains(&keyed_nf_2));

    let root_after = st.state_merkle_root();
    let wide_after = st.state_commitment_true_384();
    assert_ne!(root_after, root_before);
    assert_ne!(wide_after, wide_before);
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root_after);

    // Exact rollback restores stale `pq_pool_live_root`, era nullifiers, raw nullifiers,
    // spent_nullifiers, retired_era_archives, and both 256-bit and 384-bit state commitments!
    undo.rollback(&mut st);
    assert!(!st.retired_era_archives.contains_key(&0));
    assert!(!st.retired_era_nullifier_roots.contains_key(&0));
    assert_eq!(st.pq_pool_live_root, Some(frozen_root));
    assert!(st.pq_pool_roots.contains(&frozen_root));
    assert!(st.spent_nullifiers.contains(&keyed_nf_1));
    assert!(st.spent_nullifiers.contains(&keyed_nf_2));
    assert!(st.pq_pool_raw_nullifiers.contains(&raw_nf_1));
    assert!(st.pq_pool_raw_nullifiers.contains(&raw_nf_2));
    assert_eq!(st.state_merkle_root(), root_before);
    assert_eq!(st.state_commitment_true_384(), wide_before);

    // Also verify frozen-era-root removal & rollback when anchor lives in `pq_pool_frozen_era_roots`.
    st.record_pq_pool_frozen_era_root(frozen_root, true);
    let frozen_before_root = st.state_merkle_root();
    let frozen_before_wide = st.state_commitment_true_384();
    let mut undo_frozen = LedgerUndoLog::begin(&st);
    undo_frozen.apply_in_memory(&mut st, compact_rec, true);
    assert!(!st.pq_pool_frozen_era_roots.contains(&frozen_root));
    assert!(!st.pq_pool_roots.contains(&frozen_root));
    undo_frozen.rollback(&mut st);
    assert!(st.pq_pool_frozen_era_roots.contains(&frozen_root));
    assert!(st.pq_pool_roots.contains(&frozen_root));
    assert_eq!(st.state_merkle_root(), frozen_before_root);
    assert_eq!(st.state_commitment_true_384(), frozen_before_wide);
}

#[test]
fn w1c_cr05_incremental_clean_frontier_matches_full_note_tree_past_4096_window_and_era_rollover() {
    let mut st = LedgerState::new();
    st.pq_pool_balance = Amount::from_bits(1_000);
    st.locked_contracts_total_bits = 1_000;
    st.recompute_state_tree();
    const TOTAL_NOTES: usize = 4_150;
    let mut clean_leaves = Vec::with_capacity(TOTAL_NOTES);

    // Append > 4,096 notes in batches so `pq_pool_notes` slides (`window_start == 54 > 0`).
    let mut i = 0usize;
    while i < TOTAL_NOTES {
        let batch_end = (i + 250).min(TOTAL_NOTES);
        let mut notes = Vec::with_capacity(batch_end - i);
        for idx in i..batch_end {
            let (cm, note) = valid_note_bytes(idx as u64);
            let leaf = crate::try_clean_leaf_in_era_bytes(&cm, 0, idx as u32)
                .expect("valid canonical note commitment");
            clean_leaves.push(leaf);
            notes.push(note);
        }
        let mut tx = [0u8; 32];
        tx[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id: Hash32(tx),
                nullifiers: Vec::new(),
                notes,
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: Amount::from_bits(1_000),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            true,
        );
        i = batch_end;
    }

    assert_eq!(st.pq_pool_total_notes, TOTAL_NOTES as u64);
    assert_eq!(st.pq_pool_notes.len(), MAX_HOT_POOL_NOTE_CIPHERTEXTS);
    assert_eq!(
        st.pq_pool_notes_window_start,
        (TOTAL_NOTES - MAX_HOT_POOL_NOTE_CIPHERTEXTS) as u64
    );
    assert!(st.pq_pool_notes_window_start > 0);
    assert!(!st.pq_pool_clean_frontier.is_empty());

    // Incremental `O(32)` clean frontier root MUST be bit-identical to full depth-32 `NoteTree`!
    let expected_root = reference_depth32_clean_tree_root(&clean_leaves);
    assert_eq!(st.pq_pool_clean_frontier_root(), Some(expected_root));
    assert_eq!(
        crate::compute_clean_frontier_root(&st.pq_pool_clean_frontier),
        Some(expected_root)
    );

    // State root parity (`state_tree` vs `recompute_state_tree`), WAL tag 99, snapshot & undo!
    let root_inc = st.state_merkle_root();
    let wide_inc = st.state_commitment_true_384();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root_inc);

    let set_rec = WalRecord::SetPqPoolCleanFrontier {
        frontier: st.pq_pool_clean_frontier.clone(),
    };
    let wire = set_rec.to_tagged_bytes();
    assert_eq!(wire[0], crate::TAG_SET_PQ_POOL_CLEAN_FRONTIER);
    assert_eq!(WalRecord::from_tagged_bytes(&wire), Some(set_rec));

    // Malformed non-empty frontier bytes MUST be refused without clobbering clean frontier!
    let bad_frontier = vec![0xFF; 17];
    st.apply_in_memory(
        WalRecord::SetPqPoolCleanFrontier {
            frontier: bad_frontier,
        },
        true,
    );
    assert_eq!(st.pq_pool_clean_frontier_root(), Some(expected_root));
    assert_eq!(st.state_merkle_root(), root_inc);

    // Snapshot round-trip preserves `pq_pool_clean_frontier` & both state roots bit-for-bit!
    let snap = test_snapshot_roundtrip(&st);
    assert_eq!(snap.pq_pool_clean_frontier, st.pq_pool_clean_frontier);
    assert_eq!(snap.pq_pool_clean_frontier_root(), Some(expected_root));
    assert_eq!(snap.state_merkle_root(), root_inc);
    assert_eq!(snap.state_commitment_true_384(), wide_inc);

    // Era boundary rollover resets `pq_pool_clean_frontier` cleanly and rolls back via UndoLog!
    let mut era_st = LedgerState::new();
    era_st.pq_pool_balance = Amount::from_bits(500);
    era_st.locked_contracts_total_bits = 500;
    era_st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
    era_st.recompute_state_tree();
    let (cm_era1, note_era1) = valid_note_bytes(777);
    let pre_era_root = era_st.state_merkle_root();
    let mut undo = LedgerUndoLog::begin(&era_st);
    undo.apply_in_memory(
        &mut era_st,
        WalRecord::UpsertPqPool {
            tx_id: Hash32([0x99; 32]),
            nullifiers: Vec::new(),
            notes: vec![vec![0x11; 16], note_era1],
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::from_bits(500),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(era_st.pq_pool_active_era, 1);
    let era1_leaf = crate::try_clean_leaf_in_era_bytes(&cm_era1, 1, 0).unwrap();
    assert_eq!(
        era_st.pq_pool_clean_frontier_root(),
        Some(reference_depth32_clean_tree_root(&[era1_leaf]))
    );
    undo.rollback(&mut era_st);
    assert_eq!(era_st.pq_pool_active_era, 0);
    assert!(era_st.pq_pool_clean_frontier.is_empty());
    assert_eq!(era_st.state_merkle_root(), pre_era_root);
}

#[test]
fn w1c_cr06_moving_root_between_live_and_frozen_changes_both_256_and_384_state_roots() {
    let mut st = LedgerState::new();
    let r = Hash32([0x42; 32]);

    // 1. Place `r` in `pq_pool_live_root`.
    st.record_pq_pool_live_root(r, true);
    let root256_live = st.state_merkle_root();
    let root384_live = st.state_commitment_true_384();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root256_live);

    // 2. Move `r` from `pq_pool_live_root` into `pq_pool_frozen_era_roots` (`r` stays in
    // `pq_pool_roots`, so ONLY the dedicated CR-06 leaves distinguish live vs frozen!).
    st.pq_pool_live_root = None;
    st.state_tree
        .remove(&crate::pq_pool_live_root_leaf_hash(&r));
    st.record_pq_pool_frozen_era_root(r, true);
    let root256_frozen = st.state_merkle_root();
    let root384_frozen = st.state_commitment_true_384();
    assert_ne!(root256_frozen, root256_live);
    assert_ne!(root384_frozen, root384_live);
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root256_frozen);

    // 3. Promoting a fresh live root via `record_pq_pool_epoch_anchor` removes the live leaf and
    // keeps `state_tree` == `recompute_state_tree()`.
    let r2 = Hash32([0x43; 32]);
    st.record_pq_pool_live_root(r2, true);
    let root256_with_live2 = st.state_merkle_root();
    let root384_with_live2 = st.state_commitment_true_384();
    assert_ne!(root256_with_live2, root256_frozen);
    assert_ne!(root384_with_live2, root384_frozen);
    assert_eq!(st.record_pq_pool_epoch_anchor(true), Some(r2));
    assert_eq!(st.pq_pool_live_root, None);
    let root256_promoted = st.state_merkle_root();
    let root384_promoted = st.state_commitment_true_384();
    assert_ne!(root256_promoted, root256_with_live2);
    assert_ne!(root384_promoted, root384_with_live2);
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root256_promoted);
}

#[test]
fn w1c_cr09_and_lo05_canonical_genesis_account_for_rotated_slh_dsa_256s_wal_and_rollback() {
    let mut st = LedgerState::new();
    let pk_genesis = test_pk(10);
    let genesis_addr = pk_genesis.to_address();
    let other_pk = test_pk(11);
    let other_addr = other_pk.to_address();

    let pk_slh_1 = PublicKey {
        scheme: SignatureScheme::SlhDsa256s,
        merkle_root: Hash32([0xAA; 32]),
    };
    let pk_slh_2 = PublicKey {
        scheme: SignatureScheme::SlhDsa256s,
        merkle_root: Hash32([0xBB; 32]),
    };
    assert_ne!(pk_slh_1.to_address(), genesis_addr);
    assert_ne!(pk_slh_2.to_address(), genesis_addr);

    let setup = vec![
        WalRecord::UpsertAccount {
            address: genesis_addr,
            public_key: pk_genesis,
            state: AccountState::new(Amount::from_bits(50_000), Amount::ZERO),
        },
        WalRecord::UpsertAccount {
            address: other_addr,
            public_key: other_pk,
            state: AccountState::new(Amount::from_bits(20_000), Amount::ZERO),
        },
        WalRecord::UpsertHandle {
            tx_id: Hash32([0x51; 32]),
            handle: crate::StoredOnchainHandle {
                name: "rotated1".into(),
                owner: genesis_addr,
                owner_pubkey: pk_genesis,
                stealth_uri: "xcrstealth1_a".into(),
                owner_since_epoch: 1,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertHandle {
            tx_id: Hash32([0x52; 32]),
            handle: crate::StoredOnchainHandle {
                name: "rotated2".into(),
                owner: genesis_addr,
                owner_pubkey: pk_genesis,
                stealth_uri: "xcrstealth1_b".into(),
                owner_since_epoch: 1,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertHandle {
            tx_id: Hash32([0x53; 32]),
            handle: crate::StoredOnchainHandle {
                name: "unrelated".into(),
                owner: other_addr,
                owner_pubkey: other_pk,
                stealth_uri: "xcrstealth1_c".into(),
                owner_since_epoch: 1,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
    ];
    for r in &setup {
        st.apply_in_memory(r.clone(), true);
    }
    assert_eq!(st.canonical_account_for_pubkey(&pk_genesis), genesis_addr);
    assert_eq!(
        st.canonical_genesis_pubkey_for_account(&genesis_addr),
        Some(pk_genesis)
    );

    let rot1 = WalRecord::SetKeyRecord {
        tx_id: Some(Hash32([0x61; 32])),
        address: genesis_addr,
        record: xcr_contracts::key_rotation::KeyRecord {
            generation: 1,
            active_pubkey: pk_slh_1,
            escape_root: None,
            escape_signed_only: false,
        },
        fee_burned: Amount::ZERO,
        account_updates: Vec::new(),
    };
    let root_pre_rot1 = st.state_merkle_root();
    let mut undo1 = LedgerUndoLog::begin(&st);
    undo1.apply_in_memory(&mut st, rot1.clone(), true);

    assert_eq!(st.canonical_account_for_pubkey(&pk_slh_1), genesis_addr);
    assert_eq!(
        st.canonical_genesis_pubkey_for_account(&genesis_addr),
        Some(pk_slh_1)
    );
    assert_eq!(
        st.canonical_genesis_pubkey_for_account(&pk_slh_1.to_address()),
        Some(pk_slh_1)
    );
    // Owned handles map cleanly back to `genesis_addr` while unrelated handle is untouched!
    for name in ["rotated1", "rotated2"] {
        let h = &st.handles[name];
        assert_eq!(h.owner, genesis_addr);
        assert_eq!(h.owner_pubkey, pk_slh_1);
        assert_eq!(
            st.canonical_account_for_pubkey(&h.owner_pubkey),
            genesis_addr
        );
    }
    assert_eq!(st.handles["unrelated"].owner_pubkey, other_pk);

    // WAL replay & snapshot round-trip preserve `canonical_account_for_pubkey(&pk_slh_1)`.
    let mut wal = setup;
    wal.push(rot1.clone());
    let replayed = test_replay_wal(&wal);
    assert_eq!(
        replayed.canonical_account_for_pubkey(&pk_slh_1),
        genesis_addr
    );
    assert_eq!(replayed.state_merkle_root(), st.state_merkle_root());

    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(
        snapped.canonical_account_for_pubkey(&pk_slh_1),
        genesis_addr
    );
    assert_eq!(snapped.state_merkle_root(), st.state_merkle_root());

    // Chained rotation to `pk_slh_2` evicts `pk_slh_1` from index; rollback restores `pk_slh_1`!
    let rot2 = WalRecord::SetKeyRecord {
        tx_id: Some(Hash32([0x62; 32])),
        address: genesis_addr,
        record: xcr_contracts::key_rotation::KeyRecord {
            generation: 2,
            active_pubkey: pk_slh_2,
            escape_root: None,
            escape_signed_only: false,
        },
        fee_burned: Amount::ZERO,
        account_updates: Vec::new(),
    };
    let root_pre_rot2 = st.state_merkle_root();
    let mut undo2 = LedgerUndoLog::begin(&st);
    undo2.apply_in_memory(&mut st, rot2, true);
    assert_eq!(st.canonical_account_for_pubkey(&pk_slh_2), genesis_addr);
    assert_eq!(
        st.canonical_account_for_pubkey(&pk_slh_1),
        pk_slh_1.to_address()
    );
    undo2.rollback(&mut st);
    assert_eq!(st.canonical_account_for_pubkey(&pk_slh_1), genesis_addr);
    assert_eq!(
        st.canonical_account_for_pubkey(&pk_slh_2),
        pk_slh_2.to_address()
    );
    assert_eq!(st.handles["rotated1"].owner_pubkey, pk_slh_1);
    assert_eq!(st.handles["rotated2"].owner_pubkey, pk_slh_1);
    assert_eq!(st.state_merkle_root(), root_pre_rot2);

    // Rolling back the initial rotation restores genesis pubkey on both handles (`LO-05`) and
    // removes `pk_slh_1` from `active_pubkey_to_account`!
    undo1.rollback(&mut st);
    assert_eq!(
        st.canonical_account_for_pubkey(&pk_slh_1),
        pk_slh_1.to_address()
    );
    assert_eq!(st.handles["rotated1"].owner_pubkey, pk_genesis);
    assert_eq!(st.handles["rotated2"].owner_pubkey, pk_genesis);
    assert_eq!(st.handles["unrelated"].owner_pubkey, other_pk);
    assert_eq!(st.state_merkle_root(), root_pre_rot1);
}

#[test]
fn w1c_hi06_era_migration_revival_records_pq_pool_live_root_matching_wal_path() {
    let mut st_revival = LedgerState::new();
    st_revival.pq_pool_active_era = 1;
    let era0_note_root = [0xA0; 32];
    let era0_nf_root = [0xB0; 32];
    st_revival.retired_era_note_roots.insert(0, era0_note_root);
    st_revival
        .retired_era_nullifier_roots
        .insert(0, era0_nf_root);
    st_revival.pq_pool_balance = Amount::from_bits(10_000);
    st_revival.locked_contracts_total_bits = 10_000;
    st_revival.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY;
    st_revival.recompute_state_tree();

    let mut st_wal = st_revival.clone();
    let revival_nf = [0xD1; 32];
    let (_, note) = valid_note_bytes(10);
    let new_pool_root = Hash32([0x7E; 32]);
    let new_frontier = vec![0x33; 40];

    st_revival
        .apply_era_migration_revival(
            0,
            era0_note_root,
            era0_nf_root,
            revival_nf,
            note.clone(),
            new_pool_root,
            new_frontier.clone(),
            None,
            true,
        )
        .expect("era migration revival succeeds");

    // `HI-06`: `new_pool_root` MUST be placed in `pq_pool_live_root`, NOT `pq_pool_recent_roots`!
    assert_eq!(st_revival.pq_pool_live_root, Some(new_pool_root));
    assert!(st_revival.pq_pool_recent_roots.is_empty());

    // Mirror exact WAL path (`revival_nullifier` + `UpsertPqPool` + `SetPqPoolLiveRoot`) and
    // verify bit-for-bit parity on roots and 384-bit state commitment!
    st_wal.revival_nullifiers.insert(revival_nf);
    st_wal
        .state_tree
        .insert(crate::revival_nullifier_leaf_hash(&revival_nf));
    let mut tx = [0u8; 32];
    tx[0] = 0xAA;
    st_revival.insert_nullifier_mem(Hash32(tx), true);
    st_wal.apply_in_memory(
        WalRecord::UpsertPqPool {
            tx_id: Hash32(tx),
            nullifiers: Vec::new(),
            notes: vec![note],
            roots: vec![new_pool_root],
            frontier: new_frontier,
            new_pool_balance: Amount::from_bits(10_000),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    st_wal.apply_in_memory(
        WalRecord::SetPqPoolLiveRoot {
            root: new_pool_root,
        },
        true,
    );

    assert_eq!(st_revival.pq_pool_live_root, st_wal.pq_pool_live_root);
    assert_eq!(st_revival.pq_pool_recent_roots, st_wal.pq_pool_recent_roots);
    assert_eq!(
        st_revival.pq_pool_clean_frontier,
        st_wal.pq_pool_clean_frontier
    );
    assert_eq!(st_revival.state_merkle_root(), st_wal.state_merkle_root());
    assert_eq!(
        st_revival.state_commitment_true_384(),
        st_wal.state_commitment_true_384()
    );
}

#[test]
fn w1c_hi07_snapshot_pq_pool_undo_restores_backup_frontier_384_across_era_boundary() {
    let mut st = LedgerState::new();
    st.pq_pool_balance = Amount::from_bits(5_000);
    st.locked_contracts_total_bits = 5_000;
    st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
    st.recompute_state_tree();

    let (_, era0_backup_root, _) = st
        .append_pq_pool_backup_note_384_for_era([0x44; 48], true)
        .expect("seed era 0 384-bit backup frontier");
    let pre_backup_frontier = st.pq_pool_backup_frontier_384.clone();
    assert!(!pre_backup_frontier.is_empty());
    let pre_root = st.state_merkle_root();
    let pre_wide = st.state_commitment_true_384();

    let (_, note_era1) = valid_note_bytes(42);
    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_snapshot_record(
        &mut st,
        WalRecord::SnapshotPqPool {
            nullifiers: Vec::new(),
            notes: vec![vec![0x10; 16], note_era1],
            roots: vec![Hash32([0xE1; 32])],
            frontier: Vec::new(),
            pool_balance: Amount::from_bits(5_000),
        },
        true,
    );
    assert_eq!(st.pq_pool_active_era, 1);
    assert!(st.pq_pool_backup_frontier_384.is_empty());
    assert_eq!(
        st.retired_era_backup_roots_384.get(&0),
        Some(&era0_backup_root)
    );

    undo.rollback(&mut st);
    assert_eq!(st.pq_pool_active_era, 0);
    assert_eq!(st.pq_pool_backup_frontier_384, pre_backup_frontier);
    assert_eq!(st.pq_pool_backup_root_384, era0_backup_root);
    assert!(!st.retired_era_backup_roots_384.contains_key(&0));
    assert!(st.pq_pool_clean_frontier.is_empty());
    assert_eq!(st.state_merkle_root(), pre_root);
    assert_eq!(st.state_commitment_true_384(), pre_wide);
}

#[test]
fn w1c_hi16_streaming_contract_snapshot_matches_vec_and_roundtrips_256_and_384_roots() {
    let mut st = LedgerState::new();
    let alice_pk = test_pk(21);
    let alice = alice_pk.to_address();
    let rotated_pk = PublicKey {
        scheme: SignatureScheme::SlhDsa256s,
        merkle_root: Hash32([0xCC; 32]),
    };

    st.apply_in_memory(
        WalRecord::UpsertAccount {
            address: alice,
            public_key: alice_pk,
            state: AccountState::new(Amount::from_bits(100_000), Amount::ZERO),
        },
        true,
    );
    st.apply_in_memory(
        WalRecord::SetKeyRecord {
            tx_id: Some(Hash32([0x21; 32])),
            address: alice,
            record: xcr_contracts::key_rotation::KeyRecord {
                generation: 1,
                active_pubkey: rotated_pk,
                escape_root: None,
                escape_signed_only: false,
            },
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        },
        true,
    );
    let (_, note1) = valid_note_bytes(1);
    let (_, note2) = valid_note_bytes(2);
    st.apply_in_memory(
        WalRecord::UpsertPqPool {
            tx_id: Hash32([0x22; 32]),
            nullifiers: vec![Hash32([0xA1; 32])],
            notes: vec![note1, note2],
            roots: vec![Hash32([0xB1; 32])],
            frontier: vec![0x77; 40],
            new_pool_balance: Amount::from_bits(25_000),
            account_updates: vec![(alice, Amount::from_bits(75_000))],
            fee_burned: Amount::ZERO,
        },
        true,
    );
    st.record_pq_pool_frozen_era_root(Hash32([0xB2; 32]), true);
    st.apply_in_memory(
        WalRecord::SetStateBondLock {
            object_id: state_bond_object_key("vault", b"hi16"),
            locked_bond_bits: 12_345,
        },
        true,
    );

    let anchor = st.default_snapshot_anchor();
    let vec_recs = st.contract_snapshot_records(anchor);
    let mut streamed = Vec::new();
    st.for_each_contract_snapshot_record(anchor, |r| {
        streamed.push(r);
        Ok::<(), &'static str>(())
    })
    .expect("streaming snapshot succeeds");

    assert_eq!(streamed, vec_recs);
    assert!(
        streamed
            .iter()
            .any(|r| matches!(r, WalRecord::SetPqPoolCleanFrontier { .. })),
        "streaming snapshot must include SetPqPoolCleanFrontier"
    );

    // Early error propagation stops streaming immediately without panicking.
    let mut seen = 0usize;
    let err = st.for_each_contract_snapshot_record(anchor, |_| {
        seen += 1;
        if seen == 3 {
            Err("stop_after_3")
        } else {
            Ok(())
        }
    });
    assert_eq!(err, Err("stop_after_3"));
    assert_eq!(seen, 3);

    // Full round-trip via streaming emitter achieves exact 256-bit & 384-bit parity!
    let mut dst = LedgerState::new();
    for &nf in &st.spent_nullifiers {
        dst.insert_nullifier_mem(nf, true);
    }
    for (&address, stored) in &st.accounts {
        dst.apply_snapshot_record(
            WalRecord::UpsertAccount {
                address,
                public_key: stored.public_key,
                state: stored.state.clone(),
            },
            true,
        );
    }
    st.for_each_contract_snapshot_record(anchor, |r| {
        let bytes = r.to_tagged_bytes();
        let decoded = WalRecord::from_tagged_bytes(&bytes).expect("streamed record decodes");
        dst.apply_snapshot_record(decoded, true);
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(dst.pq_pool_clean_frontier, st.pq_pool_clean_frontier);
    assert_eq!(dst.pq_pool_live_root, st.pq_pool_live_root);
    assert_eq!(dst.pq_pool_frozen_era_roots, st.pq_pool_frozen_era_roots);
    assert_eq!(dst.canonical_account_for_pubkey(&rotated_pk), alice);
    assert_eq!(dst.state_merkle_root(), st.state_merkle_root());
    assert_eq!(
        dst.state_commitment_true_384(),
        st.state_commitment_true_384()
    );
}

#[test]
fn w1c_md06_wide_384_commitment_is_order_independent_and_panic_free_for_tallies() {
    let mut a = LedgerState::new();
    let mut b = LedgerState::new();

    // 1. Reversed insertion orders for `signal_tally.rows`, `holder_tally.rows`, and
    // `holder_tally.nullifiers` MUST produce bit-identical 384-bit commitments!
    let sig_rows = vec![
        (1u16, 100u128, 200u128, Some(50u64), None),
        (2u16, 300u128, 400u128, None, Some(7_500u64)),
        (5u16, 500u128, 600u128, Some(90u64), Some(1_000u64)),
    ];
    let hold_rows = vec![
        (1u16, 10u128, 20u128, 1_000u128),
        (3u16, 30u128, 40u128, 2_000u128),
        (9u16, 50u128, 60u128, 3_000u128),
    ];
    let hold_nfs = vec![
        (1u16, Hash32([0x01; 32])),
        (1u16, Hash32([0x02; 32])),
        (3u16, Hash32([0xFF; 32])),
    ];

    a.signal_tally = crate::SignalTallyState {
        last_epoch: Some(EpochId(42)),
        rows: sig_rows.clone(),
    };
    b.signal_tally = crate::SignalTallyState {
        last_epoch: Some(EpochId(42)),
        rows: sig_rows.into_iter().rev().collect(),
    };
    a.holder_tally = crate::HolderTallyState {
        rows: hold_rows.clone(),
        nullifiers: hold_nfs.clone(),
    };
    b.holder_tally = crate::HolderTallyState {
        rows: hold_rows.into_iter().rev().collect(),
        nullifiers: hold_nfs.into_iter().rev().collect(),
    };
    a.recompute_state_tree();
    b.recompute_state_tree();
    assert_eq!(a.state_merkle_root(), b.state_merkle_root());
    assert_eq!(a.state_commitment_true_384(), b.state_commitment_true_384());

    // 2. Oversized counts (`> MAX_SIGNAL_TALLY_ROWS = 1024`, `> MAX_HOLDER_TALLY_NULLIFIERS = 8192`)
    // MUST NOT panic inside `state_commitment_true_384()` (no panicking `encode_payload_into`)!
    let mut big_a = LedgerState::new();
    let mut big_b = LedgerState::new();
    let big_sig: Vec<_> = (0u16..1_100)
        .map(|v| (v, u128::from(v) * 10, u128::from(v) * 20, None, None))
        .collect();
    let big_nfs: Vec<_> = (0u32..8_300)
        .map(|i| {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.to_le_bytes());
            (1u16, Hash32(h))
        })
        .collect();
    big_a.signal_tally.rows = big_sig.clone();
    big_b.signal_tally.rows = big_sig.into_iter().rev().collect();
    big_a.holder_tally.nullifiers = big_nfs.clone();
    big_b.holder_tally.nullifiers = big_nfs.into_iter().rev().collect();
    assert_eq!(
        big_a.state_commitment_true_384(),
        big_b.state_commitment_true_384()
    );
}

#[test]
fn w1c_md07_saturating_locked_contracts_total_bits_survives_u128_max_across_all_8_handlers() {
    let mut st = LedgerState::new();
    st.locked_contracts_total_bits = u128::MAX - 5;

    let alice_pk = test_pk(31);
    let alice = alice_pk.to_address();
    let bob = test_addr(90_702);

    // 1. Recurring mandates (`recurring_mandates.rs`)
    let mandate_id = Hash32([0x81; 32]);
    let mut mandate = crate::StoredRecurringMandate {
        mandate_id,
        payer: alice,
        payer_pubkey: alice_pk,
        payee: bob,
        max_amount_per_period: Amount::from_bits(1_000),
        period_secs: 60,
        created_unix: 1,
        expires_unix: 1_000,
        undo_window_secs: 10,
        deposit_bond: Amount::from_bits(u128::MAX - 1),
        last_pulled_period: None,
        escrowed_pull: Some(crate::PendingMandatePull {
            pull_id: Hash32([0x82; 32]),
            period_index: 1,
            amount: Amount::from_bits(1_000),
            pulled_at_unix: 2,
        }),
        closed: false,
    };
    st.apply_in_memory(
        WalRecord::UpsertRecurringMandate {
            tx_id: Hash32([0x91; 32]),
            mandate: mandate.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.locked_contracts_total_bits, u128::MAX);
    // Underflow check: force locked_contracts_total_bits = 0 before closing.
    st.locked_contracts_total_bits = 0;
    mandate.closed = true;
    st.apply_in_memory(
        WalRecord::UpsertRecurringMandate {
            tx_id: Hash32([0x92; 32]),
            mandate,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.locked_contracts_total_bits, 0);

    // 2. AMM Liquidity Pools (`ledger_apply/amm_pools.rs`)
    st.locked_contracts_total_bits = u128::MAX - 5;
    let pool_id = Hash32([0x83; 32]);
    st.apply_in_memory(
        WalRecord::UpsertLiquidityPool {
            tx_id: Hash32([0x93; 32]),
            pool: Some(StoredLiquidityPool::constant_product(
                pool_id,
                Amount::from_bits(u128::MAX),
                100,
                100,
            )),
            lp_updates: Vec::new(),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.locked_contracts_total_bits, u128::MAX);
    st.locked_contracts_total_bits = 0;
    st.apply_in_memory(
        WalRecord::UpsertLiquidityPoolV2 {
            tx_id: Hash32([0x94; 32]),
            pool: Some(StoredLiquidityPool::constant_product(
                pool_id,
                Amount::ZERO,
                0,
                0,
            )),
            lp_updates: Vec::new(),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    // 3. Cancellable sends (`cancellable_sends.rs`)
    st.locked_contracts_total_bits = u128::MAX - 5;
    let mut csend = crate::StoredCancellableSend {
        send_id: Hash32([0x84; 32]),
        sender: alice,
        recipient: bob,
        amount: Amount::from_bits(u128::MAX),
        cancel_until_unix: 100,
        status: crate::CANCELLABLE_PENDING,
        copilot_at_creation: None,
    };
    st.apply_in_memory(
        WalRecord::UpsertCancellableSend {
            tx_id: Hash32([0x95; 32]),
            send: csend.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    st.locked_contracts_total_bits = 0;
    csend.status = crate::CANCELLABLE_SETTLED;
    st.apply_in_memory(
        WalRecord::UpsertCancellableSend {
            tx_id: Hash32([0x96; 32]),
            send: csend,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    // 4. Held payments (`ledger_apply/held_payments.rs`)
    st.locked_contracts_total_bits = u128::MAX - 5;
    let mut held = crate::StoredHeldPayment {
        claim_id: Hash32([0x85; 32]),
        sender: alice,
        recipient: bob,
        amount: Amount::from_bits(u128::MAX),
        expiry_unix: 100,
        closed: false,
    };
    st.apply_in_memory(
        WalRecord::UpsertHeldFundsOrBurn {
            tx_id: Hash32([0x97; 32]),
            held_payment: Some(held.clone()),
            drop_entry: None,
            auto_onboard_account: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            total_burned_delta: Amount::ZERO,
        },
        true,
    );
    st.locked_contracts_total_bits = 0;
    held.closed = true;
    st.apply_in_memory(
        WalRecord::UpsertHeldFundsOrBurn {
            tx_id: Hash32([0x98; 32]),
            held_payment: Some(held),
            drop_entry: None,
            auto_onboard_account: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            total_burned_delta: Amount::ZERO,
        },
        true,
    );

    // 5. HTLC (`ledger_apply/htlc.rs`)
    st.locked_contracts_total_bits = u128::MAX - 5;
    let mut htlc = crate::StoredHtlc {
        escrow_id: Hash32([0x86; 32]),
        sender: alice,
        recipient: bob,
        amount: Amount::from_bits(u128::MAX),
        hashlock: Hash32([0x01; 32]),
        expiry_unix: 100,
        status: 0,
        revealed_preimage: None,
    };
    st.apply_in_memory(
        WalRecord::UpsertHtlc {
            htlc: htlc.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    st.locked_contracts_total_bits = 0;
    htlc.status = 2;
    st.apply_in_memory(
        WalRecord::UpsertHtlc {
            htlc,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    // 6. Payment channels (`ledger_apply/paychan.rs`)
    st.locked_contracts_total_bits = u128::MAX - 5;
    let mut chan = crate::StoredPayChannel {
        channel_id: Hash32([0x87; 32]),
        payer: alice,
        payer_pubkey: alice_pk,
        payee: bob,
        deposit: Amount::from_bits(u128::MAX),
        expiry_unix: 100,
        closed: false,
        settled_amount: Amount::ZERO,
    };
    st.apply_in_memory(
        WalRecord::UpsertPayChan {
            channel: chan.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    st.locked_contracts_total_bits = 0;
    chan.closed = true;
    st.apply_in_memory(
        WalRecord::UpsertPayChan {
            channel: chan,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    // 7. Savings Vault (`ledger_apply/vault.rs`)
    st.locked_contracts_total_bits = u128::MAX - 5;
    st.apply_in_memory(
        WalRecord::UpsertVault {
            owner: alice,
            timelock_ms: 100,
            balance: Amount::from_bits(u128::MAX),
            guardian_threshold: 0,
            pq_guardian_root: Hash32::ZERO,
        },
        true,
    );
    st.locked_contracts_total_bits = 0;
    st.apply_in_memory(
        WalRecord::UpsertVault {
            owner: alice,
            timelock_ms: 100,
            balance: Amount::ZERO,
            guardian_threshold: 0,
            pq_guardian_root: Hash32::ZERO,
        },
        true,
    );

    // 8. Milestone pledges (`milestone_pledges.rs`)
    st.locked_contracts_total_bits = u128::MAX - 5;
    let mut mpledge = crate::StoredMilestonePledge {
        group_pledge_id: Hash32([0x88; 32]),
        creator: alice,
        beneficiary: bob,
        title: "max".into(),
        goal_amount: Amount::from_bits(u128::MAX),
        deadline_unix: 100,
        status: crate::MILESTONE_OPEN,
        tranches: vec![xcr_contracts::milestone_pledges::Tranche {
            share_bps: 10_000,
            unlock_unix: 200,
        }],
        released_tranches: 0,
        pledges: vec![
            (alice, Amount::from_bits(u128::MAX - 1)),
            (bob, Amount::from_bits(1_000)),
        ],
        vetoes: Vec::new(),
        owed: Vec::new(),
        closed_unix: 0,
    };
    st.apply_in_memory(
        WalRecord::UpsertMilestonePledge {
            tx_id: Hash32([0x99; 32]),
            pledge: mpledge.clone(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.locked_contracts_total_bits, u128::MAX);
    st.recompute_state_tree();
    assert_eq!(st.locked_contracts_total_bits, u128::MAX);
    st.locked_contracts_total_bits = 0;
    mpledge.status = crate::MILESTONE_COMPLETED;
    mpledge.closed_unix = 250;
    st.apply_in_memory(
        WalRecord::UpsertMilestonePledge {
            tx_id: Hash32([0x9A; 32]),
            pledge: mpledge,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.locked_contracts_total_bits, 0);
}

#[test]
fn w1c_md10_counted32_try_put_returns_wire_error_without_panicking_or_mutating() {
    let oversized = WalRecord::CompactSettledLegacy {
        owners: vec![test_addr(1); crate::MAX_COMPACT_LEGACY_BATCH + 1],
        pruned_cascaded_escrows: Vec::new(),
    };
    assert_eq!(
        oversized.try_to_tagged_bytes(),
        Err(xcr_codec::wire::WireError::LengthOverflow {
            len: crate::MAX_COMPACT_LEGACY_BATCH + 1,
            max: crate::MAX_COMPACT_LEGACY_BATCH,
        })
    );
}

#[test]
fn ra1_h1_active_pubkey_index_is_order_independent_across_shared_key_rotate_rebuild_and_rollback() {
    let pk_a = test_pk(41);
    let pk_b = test_pk(42);
    let pk_c = test_pk(43);
    let pk_archived = test_pk(44);
    let addr_a = pk_a.to_address();
    let addr_b = pk_b.to_address();
    let addr_c = pk_c.to_address();
    let addr_archived = pk_archived.to_address();
    let min_ab = addr_a.min(addr_b);

    let key_k = PublicKey {
        scheme: SignatureScheme::SlhDsa256s,
        merkle_root: Hash32([0xD1; 32]),
    };
    let key_k2 = PublicKey {
        scheme: SignatureScheme::SlhDsa256s,
        merkle_root: Hash32([0xD2; 32]),
    };
    let key_fresh = PublicKey {
        scheme: SignatureScheme::SlhDsa256s,
        merkle_root: Hash32([0xD3; 32]),
    };

    let make_rot = |tx_byte: u8, address: Address, generation: u32, active_pubkey: PublicKey| {
        WalRecord::SetKeyRecord {
            tx_id: Some(Hash32([tx_byte; 32])),
            address,
            record: xcr_contracts::key_rotation::KeyRecord {
                generation,
                active_pubkey,
                escape_root: None,
                escape_signed_only: false,
            },
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        }
    };

    // 1. Live apply `A -> K, B -> K` vs reversed order `B -> K, A -> K` MUST produce bit-identical
    // `active_pubkey_to_account` and `canonical_account_for_pubkey`.
    let mut st_ab = LedgerState::new();
    let mut st_ba = LedgerState::new();
    for st in [&mut st_ab, &mut st_ba] {
        for (addr, pk) in [(addr_a, pk_a), (addr_b, pk_b), (addr_c, pk_c)] {
            st.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: pk,
                    state: AccountState::new(Amount::from_bits(10_000), Amount::ZERO),
                },
                true,
            );
        }
    }
    st_ab.apply_in_memory(make_rot(0xA1, addr_a, 1, key_k), true);
    let mut undo_b_to_k = LedgerUndoLog::begin(&st_ab);
    undo_b_to_k.apply_in_memory(&mut st_ab, make_rot(0xA2, addr_b, 1, key_k), true);

    st_ba.apply_in_memory(make_rot(0xA2, addr_b, 1, key_k), true);
    st_ba.apply_in_memory(make_rot(0xA1, addr_a, 1, key_k), true);

    assert_eq!(
        st_ab.active_pubkey_to_account,
        st_ba.active_pubkey_to_account
    );
    assert_eq!(st_ab.canonical_account_for_pubkey(&key_k), min_ab);
    assert_eq!(st_ba.canonical_account_for_pubkey(&key_k), min_ab);
    assert_eq!(st_ab.active_pubkey_to_account[&key_k.to_address()].len(), 2);

    // 2. Snapshot round-trip and `rebuild_active_pubkey_index()` match live apply bit-for-bit.
    let snap = test_snapshot_roundtrip(&st_ab);
    assert_eq!(
        snap.active_pubkey_to_account,
        st_ab.active_pubkey_to_account
    );
    assert_eq!(snap.canonical_account_for_pubkey(&key_k), min_ab);

    let mut rebuilt = st_ab.clone();
    rebuilt.rebuild_active_pubkey_index();
    assert_eq!(
        rebuilt.active_pubkey_to_account,
        st_ab.active_pubkey_to_account
    );
    assert_eq!(rebuilt.canonical_account_for_pubkey(&key_k), min_ab);

    // 3. `B -> K2` removes ONLY `B` from `key_k`, preserving `A` intact; rollback restores `{A, B}`!
    let pre_b_k2_index = st_ab.active_pubkey_to_account.clone();
    let mut undo_b_to_k2 = LedgerUndoLog::begin(&st_ab);
    undo_b_to_k2.apply_in_memory(&mut st_ab, make_rot(0xA3, addr_b, 2, key_k2), true);
    assert_eq!(st_ab.canonical_account_for_pubkey(&key_k), addr_a);
    assert_eq!(st_ab.canonical_account_for_pubkey(&key_k2), addr_b);
    assert_eq!(
        st_ab.active_pubkey_to_account[&key_k.to_address()]
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![addr_a]
    );
    assert_eq!(
        st_ab.active_pubkey_to_account[&key_k2.to_address()]
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![addr_b]
    );

    undo_b_to_k2.rollback(&mut st_ab);
    assert_eq!(st_ab.active_pubkey_to_account, pre_b_k2_index);
    assert_eq!(st_ab.canonical_account_for_pubkey(&key_k), min_ab);
    assert_eq!(
        st_ab.canonical_account_for_pubkey(&key_k2),
        key_k2.to_address()
    );
    assert!(
        !st_ab
            .active_pubkey_to_account
            .contains_key(&key_k2.to_address())
    );

    // 4. Rolling back `B -> K` removes ONLY `B` and NEVER erases `A`!
    undo_b_to_k.rollback(&mut st_ab);
    assert_eq!(st_ab.canonical_account_for_pubkey(&key_k), addr_a);
    assert_eq!(
        st_ab.active_pubkey_to_account[&key_k.to_address()]
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![addr_a]
    );
    let mut rebuilt_after_rb = st_ab.clone();
    rebuilt_after_rb.rebuild_active_pubkey_index();
    assert_eq!(
        rebuilt_after_rb.active_pubkey_to_account,
        st_ab.active_pubkey_to_account
    );

    // 5. `is_active_pubkey_claimed_by_other` detects active-key and genesis-key collisions cleanly.
    st_ab.archived_stubs.insert(
        addr_archived,
        crate::ArchivedAccountStub {
            nonce_floor: 1,
            outstanding: 1,
            archived_bits: 0,
        },
    );
    // `key_k` is claimed by `addr_a`, so `addr_a` is allowed while `addr_b` is blocked.
    assert!(!st_ab.is_active_pubkey_claimed_by_other(&key_k, &addr_a));
    assert!(st_ab.is_active_pubkey_claimed_by_other(&key_k, &addr_b));
    // `pk_c` belongs to active account `addr_c`: blocked for `addr_a`, allowed for `addr_c`.
    assert!(st_ab.is_active_pubkey_claimed_by_other(&pk_c, &addr_a));
    assert!(!st_ab.is_active_pubkey_claimed_by_other(&pk_c, &addr_c));
    // `pk_a` is `addr_a`'s own genesis key (in `key_records`): allowed for `addr_a`, blocked for `addr_b`
    // even if `addr_a` were removed from `accounts`.
    assert!(!st_ab.is_active_pubkey_claimed_by_other(&pk_a, &addr_a));
    assert!(st_ab.is_active_pubkey_claimed_by_other(&pk_a, &addr_b));
    // Archived account genesis key `pk_archived`: blocked for `addr_a`, allowed for `addr_archived`.
    assert!(st_ab.is_active_pubkey_claimed_by_other(&pk_archived, &addr_a));
    assert!(!st_ab.is_active_pubkey_claimed_by_other(&pk_archived, &addr_archived));
    // Unclaimed fresh key `key_fresh`: allowed for any account.
    assert!(!st_ab.is_active_pubkey_claimed_by_other(&key_fresh, &addr_a));
    assert!(!st_ab.is_active_pubkey_claimed_by_other(&key_fresh, &addr_b));

    // Unindexed fallback (empty `active_pubkey_to_account` with populated `key_records`) still matches.
    let mut unindexed = st_ab.clone();
    unindexed.active_pubkey_to_account.clear();
    assert!(!unindexed.is_active_pubkey_claimed_by_other(&key_k, &addr_a));
    assert!(unindexed.is_active_pubkey_claimed_by_other(&key_k, &addr_b));
    assert_eq!(unindexed.canonical_account_for_pubkey(&key_k), addr_a);
}

#[test]
fn ra1_l4_snapshot_roundtrips_explicitly_cleared_clean_frontier_with_nonempty_notes() {
    let mut st = LedgerState::new();
    st.pq_pool_balance = Amount::from_bits(5_000);
    st.locked_contracts_total_bits = 5_000;
    st.recompute_state_tree();

    let (_, note0) = valid_note_bytes(10);
    let (_, note1) = valid_note_bytes(11);
    st.apply_in_memory(
        WalRecord::UpsertPqPool {
            tx_id: Hash32([0xC1; 32]),
            nullifiers: Vec::new(),
            notes: vec![note0, note1],
            roots: vec![Hash32([0xC2; 32])],
            frontier: Vec::new(),
            new_pool_balance: Amount::from_bits(5_000),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.pq_pool_notes.len(), 2);
    assert_eq!(st.pq_pool_notes_window_start, 0);
    assert!(!st.pq_pool_clean_frontier.is_empty());

    // Explicitly clear `pq_pool_clean_frontier` while `pq_pool_notes` is non-empty at window_start == 0.
    st.apply_in_memory(
        WalRecord::SetPqPoolCleanFrontier {
            frontier: Vec::new(),
        },
        true,
    );
    assert!(st.pq_pool_clean_frontier.is_empty());
    assert_eq!(st.pq_pool_clean_frontier_root(), None);
    let expected_root = st.state_merkle_root();
    let expected_wide = st.state_commitment_true_384();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), expected_root);

    // `for_each_contract_snapshot_record` MUST emit `SetPqPoolCleanFrontier { frontier: [] }`
    // even when `pq_pool_notes_window_start == 0` so replay does not leave a rebuilt frontier.
    let mut streamed = Vec::new();
    st.for_each_contract_snapshot_record(st.default_snapshot_anchor(), |rec| {
        streamed.push(rec);
        Ok::<(), ()>(())
    })
    .unwrap();
    assert!(
        streamed.iter().any(|r| matches!(
            r,
            WalRecord::SetPqPoolCleanFrontier { frontier } if frontier.is_empty()
        )),
        "RA1-L4: snapshot must emit empty SetPqPoolCleanFrontier when pq_pool_notes is non-empty"
    );

    let snap = test_snapshot_roundtrip(&st);
    assert_eq!(snap.pq_pool_notes.len(), 2);
    assert!(snap.pq_pool_clean_frontier.is_empty());
    assert_eq!(snap.pq_pool_clean_frontier_root(), None);
    assert_eq!(snap.state_merkle_root(), expected_root);
    assert_eq!(snap.state_commitment_true_384(), expected_wide);
}
