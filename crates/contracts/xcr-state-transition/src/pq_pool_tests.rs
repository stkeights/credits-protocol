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

//! The shielded pool as pure functions: a deposit proven and signed for this network writes
//! one pool record and splits its fee by the supply rule, the same transaction again is
//! already recorded, one made for another run of the network is refused, and the reads
//! serve the new note and the tree's root.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32};
use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note, digest_bytes};
use xcr_stark_circuits::pool_tx::{Deposit, PoolTx, build_pool_tx};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcResponse;

use crate::pq_pool::{notes, nullifier_status, transact};
use crate::{Ctx, Outcome, charge_split};

fn deposit_tx(chain: &ChainDomain, account: &mut Keypair, amount: u64, fee: u64) -> PoolTx {
    let alice = SpendingKey::from_seed(&[0x92; 32]);
    let out = create_note(&alice.address(), amount - fee, b"", &[7; 32]).unwrap();
    let deposit = Deposit {
        from: account.address(),
        amount,
        public_key: account.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        chain,
        NoteTree::new().root(),
        &[],
        &[out],
        fee,
        Some(deposit),
        None,
        [7; 32],
    )
    .unwrap();
    let sig = account
        .sign_publishing_key_bundle(tx.tx_id(chain).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    tx
}

#[test]
fn a_deposit_writes_one_pool_record_once_and_only_on_its_own_network() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let ctx = Ctx {
        legacy_supply_floor_bps: 5_000,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    };
    let fee = crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, ctx.min_fee.bits()) as u64;
    let mut account = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: account.address(),
            public_key: account.public_key(),
            state: AccountState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        },
        true,
    );
    let amount = 10 * fee;

    // Underpriced flat 1x `ctx.min_fee` deposit MUST be rejected (`08 HIGH-09`).
    let cheap = deposit_tx(
        &chain,
        &mut account,
        1_000 * ctx.min_fee.bits() as u64,
        ctx.min_fee.bits() as u64,
    );
    let cheap_out = transact(&chain, &cheap.to_bytes(), &state, &ctx).unwrap();
    assert!(matches!(
        cheap_out.outcome,
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // Made for another run of the network: refused, nothing written.
    let other_run = ChainDomain::new(chain.chain_id, Hash32([0xee; 32]));
    let foreign = deposit_tx(&other_run, &mut account, amount, fee);
    let refused = transact(&chain, &foreign.to_bytes(), &state, &ctx).unwrap();
    assert!(matches!(
        refused.outcome,
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    let tx = deposit_tx(&chain, &mut account, amount, fee);
    let done = transact(&chain, &tx.to_bytes(), &state, &ctx).unwrap();
    assert!(done.estate.is_none());
    let Outcome::Write(change) = done.outcome else {
        panic!("a valid deposit writes");
    };
    assert_eq!(
        change.fees,
        vec![charge_split(5_000, Amount::from_bits(u128::from(fee)))]
    );
    assert!(matches!(
        &change.records[..],
        [
            WalRecord::UpsertPqPool { .. },
            WalRecord::SetPqPoolLiveRoot { .. },
            WalRecord::SetPqPoolMeta { .. },
            WalRecord::SetPqPoolBackupFrontier384 { .. }
        ]
    ));
    for record in change.records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(
        state.pq_pool_balance,
        Amount::from_bits(u128::from(amount - fee))
    );
    assert_ne!(state.pq_pool_backup_root_384, [0u8; 48]);
    assert_eq!(state.pq_pool_backup_tree_384_leaves_count, 1);

    // Again: already recorded, accepted, nothing written.
    let again = transact(&chain, &tx.to_bytes(), &state, &ctx).unwrap();
    assert!(matches!(
        again.outcome,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted: true, .. })
    ));

    let mut tree = NoteTree::new();
    tree.append(tx.outputs[0].cm).unwrap();
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes,
        root,
        notes,
        ..
    })) = notes(0, &state)
    else {
        panic!("a page of notes");
    };
    assert_eq!((total_notes, notes.len()), (1, 1));
    assert_eq!(root, digest_bytes(&tree.root()));
    assert!(matches!(
        nullifier_status(&[[3; 32]], &state),
        Outcome::Answer(NodeRpcResponse::PqNullifierStatus { spent }) if spent == vec![false]
    ));
}

#[test]
fn expand_legacy_sweep_with_estate_cascade_avoids_double_crediting_heirs() {
    use crate::pq_pool::{EstatePayout, expand_legacy_sweep_with_estate_cascade};
    use xcr_primitives::{Address, LegacyAllocation, LegacySplitPolicy};

    let heir = Address::from_bytes([0xaa; 32]);
    let deceased = Address::from_bytes([0xbb; 32]);
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: heir,
            public_key: Keypair::from_seed(SignatureScheme::Ed25519, [0xaa; 32]).public_key(),
            state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(100_000)),
        },
        true,
    );
    state.pq_pool_balance = Amount::from_bits(5_000);
    state.locked_contracts_total_bits = 5_000;

    let policy = LegacySplitPolicy {
        version: 1,
        owner: deceased,
        inactivity_epochs: 10,
        grace_epochs: 5,
        allocations: vec![LegacyAllocation {
            destination: heir,
            share_bps: 10_000,
            kem_alg: 1,
            ephemeral_pub: [0u8; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
        }],
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let estate = EstatePayout {
        tx_id: Hash32([0x77; 32]),
        deceased,
        policy,
        amount: Amount::from_bits(5_000),
    };
    let inline_records = vec![
        WalRecord::UpsertPqPool {
            tx_id: estate.tx_id,
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: vec![(heir, Amount::from_bits(6_000))],
            fee_burned: Amount::ZERO,
        },
        WalRecord::KeepStealthRemainder {
            one_time_address: Address::from_bytes([0xcc; 32]),
            amount: Amount::from_bits(5_000),
        },
    ];

    let expanded = expand_legacy_sweep_with_estate_cascade(inline_records, &estate, &state);
    for rec in expanded.records {
        state.apply_in_memory(rec, true);
    }
    // Heir is credited exactly once (1_000 + 5_000 = 6_000), never twice (11_000),
    // and inline KeepStealthRemainder was stripped.
    assert_eq!(
        state.accounts[&heir].state.balance,
        Amount::from_bits(6_000)
    );
    assert!(
        !state
            .stealth_utxos
            .contains_key(&Address::from_bytes([0xcc; 32]))
    );
}

#[test]
fn pq_pool_notes_supports_u64_start_index_beyond_u32_max() {
    let mut state = LedgerState::new();
    let beyond_u32: u64 = u64::from(u32::MAX) + 42;
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes,
        start_index,
        notes: page,
        ..
    })) = notes(beyond_u32, &state)
    else {
        panic!("expected PqPoolNotes response");
    };
    assert_eq!(total_notes, 0u64);
    assert_eq!(start_index, 0u64);
    assert!(page.is_empty());

    // A start_index of 2^32 (which would wrap to 0 if truncated to u32) must clamp to total_notes
    // and return an empty page rather than wrapping around to index 0.
    state.pq_pool_notes.push(vec![0xAA; 64]);
    let wrap_u32: u64 = 1u64 << 32;
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes,
        start_index,
        notes: page,
        ..
    })) = notes(wrap_u32, &state)
    else {
        panic!("expected PqPoolNotes response");
    };
    assert_eq!(total_notes, 1u64);
    assert_eq!(start_index, 1u64);
    assert!(page.is_empty());
}

#[test]
fn zero_clone_expand_legacy_sweep_matches_full_clone_with_active_claim_window() {
    use crate::estate_cascade::pay_estate_records;
    use crate::pq_pool::{
        EstatePayout, expand_legacy_sweep_with_estate_cascade, strip_inline_estate_credits,
    };
    use xcr_crypto::STEALTH_KEM_CT_BYTES;
    use xcr_primitives::{Address, LegacyAllocation, LegacySplitPolicy};
    use xcr_state::CascadingEstateEscrow;

    let deceased = Address::from_bytes([0xbb; 32]);
    let heir_direct = Address::from_bytes([0xaa; 32]);
    let heir_stealth = Address::from_bytes([0xcc; 32]);

    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: heir_direct,
            public_key: Keypair::from_seed(SignatureScheme::Ed25519, [0xaa; 32]).public_key(),
            state: AccountState::new(Amount::from_bits(1_000), Amount::from_bits(100_000)),
        },
        true,
    );
    state.pq_pool_balance = Amount::from_bits(10_000);
    state.locked_contracts_total_bits = 10_000;
    state.apply_in_memory(
        WalRecord::UpsertEstateEscrow {
            owner: deceased,
            escrow: CascadingEstateEscrow::new(5, 20, vec![6_000, 4_000]).unwrap(),
        },
        true,
    );

    let policy = LegacySplitPolicy {
        version: 1,
        owner: deceased,
        inactivity_epochs: 10,
        grace_epochs: 5,
        allocations: vec![
            LegacyAllocation {
                destination: heir_direct,
                share_bps: 6_000,
                kem_alg: 1,
                ephemeral_pub: [0u8; 32],
                view_tag: 0,
                kem_ciphertext: Vec::new(),
                sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
            },
            LegacyAllocation {
                destination: heir_stealth,
                share_bps: 4_000,
                kem_alg: 1,
                ephemeral_pub: [0x99; 32],
                view_tag: 9,
                kem_ciphertext: vec![0x88; STEALTH_KEM_CT_BYTES],
                sealed_note: [0u8; xcr_primitives::LEGACY_NOTE_SEALED_BYTES],
            },
        ],
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let estate = EstatePayout {
        tx_id: Hash32([0x77; 32]),
        deceased,
        policy: policy.clone(),
        amount: Amount::from_bits(10_000),
    };
    let inline_records = vec![
        WalRecord::UpsertPqPool {
            tx_id: estate.tx_id,
            nullifiers: vec![Hash32([0x55; 32])],
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: vec![(heir_direct, Amount::from_bits(7_000))],
            fee_burned: Amount::ZERO,
        },
        WalRecord::KeepStealthRemainder {
            one_time_address: heir_stealth,
            amount: Amount::from_bits(4_000),
        },
    ];

    let zero_clone =
        expand_legacy_sweep_with_estate_cascade(inline_records.clone(), &estate, &state);

    // Reference full-clone evaluation.
    let pool_records = strip_inline_estate_credits(inline_records);
    let mut ref_staged = state.clone();
    for rec in &pool_records {
        ref_staged.apply_in_memory(rec.clone(), false);
    }
    let mut ref_paid = pay_estate_records(
        estate.tx_id,
        estate.deceased,
        &policy,
        estate.amount,
        &ref_staged,
    );
    let mut ref_combined = Vec::with_capacity(pool_records.len() + ref_paid.records.len());
    ref_combined.extend(pool_records);
    ref_combined.append(&mut ref_paid.records);
    ref_paid.records = ref_combined;

    assert_eq!(zero_clone, ref_paid);

    let mut apply_zero = state.clone();
    for rec in zero_clone.records {
        apply_zero.apply_in_memory(rec, true);
    }
    let mut apply_ref = state;
    for rec in ref_paid.records {
        apply_ref.apply_in_memory(rec, true);
    }
    assert_eq!(
        apply_zero.state_merkle_root(),
        apply_ref.state_merkle_root()
    );
    assert_eq!(
        apply_zero.stealth_utxos.get(&heir_stealth),
        Some(&Amount::from_bits(4_000))
    );
}

#[test]
fn pq_pool_overlay_tracks_rolling_and_frozen_roots_identically_to_ledger() {
    use crate::pq_pool::PqPoolOverlay;
    use xcr_state::MAX_RECENT_PQ_POOL_ROOTS;

    let mut base = LedgerState::new();
    let hash = |v: u64| {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&v.to_le_bytes());
        Hash32(b)
    };
    // Fill rolling window almost to capacity in base.
    for i in 0..(MAX_RECENT_PQ_POOL_ROOTS as u64 - 2) {
        base.record_pq_pool_root(hash(i), false);
    }

    let mut ref_ledger = base.clone();
    let mut overlay = PqPoolOverlay::new(&base);

    // Promote root 0 to frozen and roll past MAX_RECENT_PQ_POOL_ROOTS via UpsertPqPool records.
    let recs = vec![
        WalRecord::UpsertPqPool {
            tx_id: hash(100_000),
            nullifiers: vec![hash(200_000)],
            notes: vec![vec![1, 2, 3]],
            roots: vec![hash(0), hash(50_000)],
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPqPool {
            tx_id: hash(100_001),
            nullifiers: vec![hash(200_001)],
            notes: vec![vec![4, 5]],
            roots: vec![hash(50_001)],
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPqPool {
            tx_id: hash(100_002),
            nullifiers: vec![hash(200_002)],
            notes: vec![vec![6]],
            roots: vec![hash(50_002)],
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::UpsertPqPool {
            tx_id: hash(100_003),
            nullifiers: vec![hash(200_003)],
            notes: vec![vec![7]],
            roots: vec![hash(50_003)],
            frontier: Vec::new(),
            new_pool_balance: Amount::ZERO,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
    ];
    for rec in &recs {
        ref_ledger.apply_in_memory(rec.clone(), false);
        overlay.apply_record(rec);
    }

    assert_eq!(overlay.pq_pool_notes_len(), ref_ledger.pq_pool_notes.len());
    // Frozen root 0 survives; oldest non-frozen rolling roots evicted identically.
    for probe in [
        hash(0),
        hash(1),
        hash(2),
        hash(3),
        hash(50_000),
        hash(50_001),
        hash(50_002),
        hash(50_003),
    ] {
        assert_eq!(
            overlay.has_pq_pool_root(&probe),
            ref_ledger.pq_pool_roots.contains(&probe),
            "root mismatch for {probe:?}"
        );
    }
    assert!(overlay.has_pq_pool_root(&hash(0)));
    // `S3-08`: intra-epoch `UpsertPqPool` updates `pq_pool_live_root` without evicting
    // epoch-seal anchors (`hash(1)` survives, superseded live roots `50_000..=50_002` drop,
    // latest live root `50_003` remains valid).
    assert!(overlay.has_pq_pool_root(&hash(1)));
    assert!(!overlay.has_pq_pool_root(&hash(50_000)));
    assert!(!overlay.has_pq_pool_root(&hash(50_002)));
    assert!(overlay.has_pq_pool_root(&hash(50_003)));
    assert!(overlay.has_nullifier(&hash(200_003)));
}

#[test]
fn ra3_high01_ra2_rollover_records_raw_rpo_root_and_eagerly_resets_frontier() {
    use crate::pq_pool::{RootCheck, transact_decoded};
    use xcr_stark_circuits::pool::{NoteFrontier, TREE_DEPTH};
    use xcr_state::{PQ_POOL_ERA_CAPACITY, pq_pool_era_anchor_key, pq_pool_frontier_len};

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mut ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
    ctx.pool_note_eras = true;
    let fee = crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, ctx.min_fee.bits()) as u64;

    let mut account = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x95; 32]);
    let mut state = LedgerState::new();
    state.latest_epoch = EpochId(400);
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: account.address(),
            public_key: account.public_key(),
            state: AccountState::new(
                Amount::from_credits(1_000).unwrap(),
                Amount::from_credits(1_000).unwrap(),
            ),
        },
        true,
    );

    // Helper: construct a canonical `NoteFrontier` one note shy of `PQ_POOL_ERA_CAPACITY` (`2^32 - 1`).
    let mut near_full_bytes = vec![0u8; 8 + 32 * TREE_DEPTH];
    near_full_bytes[..8].copy_from_slice(&(PQ_POOL_ERA_CAPACITY - 1).to_le_bytes());
    let near_full_frontier = NoteFrontier::from_bytes(&near_full_bytes).expect("valid frontier");
    assert_eq!(near_full_frontier.len(), PQ_POOL_ERA_CAPACITY - 1);

    // --- Test 1: Era 0 -> Era 1 exact 2^32 boundary rollover in `transact_decoded` ---
    state.pq_pool_active_era = 0;
    state.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
    state.pq_pool_frontier = near_full_frontier.to_bytes();
    state.recompute_state_tree();

    let tx0 = deposit_tx(&chain, &mut account, 10 * fee, fee);
    let mut expected_e0_frontier = near_full_frontier.clone();
    expected_e0_frontier.append(tx0.outputs[0].cm).unwrap();
    let expected_e0_raw_rpo = digest_bytes(&expected_e0_frontier.root());

    let done0 = transact_decoded(&chain, &tx0, &state, &ctx, RootCheck::AnyKnown, true).unwrap();
    let Outcome::Write(ch0) = done0.outcome else {
        panic!("Era 0 -> 1 boundary deposit must succeed");
    };
    for r in ch0.records {
        state.apply_in_memory(r, true);
    }
    assert_eq!(state.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
    assert_eq!(state.pq_pool_active_era, 1);
    assert_eq!(
        pq_pool_frontier_len(&state.pq_pool_frontier),
        Some(0),
        "RA2-CRIT-01: frontier must eagerly reset to empty at exact 2^32 boundary"
    );
    assert_eq!(
        state.retired_era_note_roots.get(&0),
        Some(&expected_e0_raw_rpo),
        "Era 0 rollover must record exact raw RPO Digest in retired_era_note_roots"
    );
    let inc_root0 = state.state_merkle_root();
    state.recompute_state_tree();
    assert_eq!(state.state_merkle_root(), inc_root0);

    // --- Test 2: Era 1 -> Era 2 exact boundary rollover in `transact_decoded` ---
    // Must record the RAW RPO `Digest` in `retired_era_note_roots[1]`, NEVER the BLAKE3
    // `pq_pool_era_anchor_key(1, raw)`!
    state.pq_pool_active_era = 1;
    state.pq_pool_total_notes = 2 * PQ_POOL_ERA_CAPACITY - 1;
    state.pq_pool_frontier = near_full_frontier.to_bytes();
    state.recompute_state_tree();

    let tx1 = deposit_tx(&chain, &mut account, 12 * fee, fee);
    let mut expected_e1_frontier = near_full_frontier;
    expected_e1_frontier.append(tx1.outputs[0].cm).unwrap();
    let expected_e1_raw_rpo = digest_bytes(&expected_e1_frontier.root());
    let expected_e1_blake3_anchor = pq_pool_era_anchor_key(1, &Hash32(expected_e1_raw_rpo));
    assert_ne!(
        expected_e1_raw_rpo, expected_e1_blake3_anchor.0,
        "sanity: Era 1 raw RPO digest differs from BLAKE3 ERA_ANCHOR key"
    );

    let done1 = transact_decoded(&chain, &tx1, &state, &ctx, RootCheck::AnyKnown, true).unwrap();
    let Outcome::Write(ch1) = done1.outcome else {
        panic!("Era 1 -> 2 boundary deposit must succeed");
    };
    for r in ch1.records {
        state.apply_in_memory(r, true);
    }
    assert_eq!(state.pq_pool_total_notes, 2 * PQ_POOL_ERA_CAPACITY);
    assert_eq!(state.pq_pool_active_era, 2);
    assert_eq!(
        pq_pool_frontier_len(&state.pq_pool_frontier),
        Some(0),
        "RA2-CRIT-01: frontier must eagerly reset to empty at Era 1 -> 2 boundary"
    );
    assert_eq!(
        state.retired_era_note_roots.get(&1),
        Some(&expected_e1_raw_rpo),
        "RA2-HIGH-01 / RA3-HIGH-01: Era 1 rollover MUST record raw RPO Digest (NOT BLAKE3 anchor_key) in retired_era_note_roots[1]"
    );
    assert!(
        state
            .pq_pool_frozen_era_roots
            .contains(&expected_e1_blake3_anchor),
        "Era 1 BLAKE3 spend anchor key must remain permanently frozen in pq_pool_frozen_era_roots"
    );
    let inc_root1 = state.state_merkle_root();
    state.recompute_state_tree();
    assert_eq!(state.state_merkle_root(), inc_root1);
}

#[test]
fn s3_04_and_s3_08_per_era_backup_frontier_rollover_and_4096_intra_epoch_live_roots() {
    use crate::pq_pool::{RootCheck, transact_decoded};
    use xcr_stark_circuits::pool::{NoteFrontier, TREE_DEPTH};
    use xcr_state::{
        BACKUP_NOTE_ERA_DEPTH, BackupNoteFrontier384, MAX_RECENT_PQ_POOL_ROOTS,
        PQ_POOL_ERA_CAPACITY,
    };

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mut ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
    ctx.pool_note_eras = true;
    let fee = crate::pq_pool::pq_pool_weight_min_fee_bits(160 * 1024, ctx.min_fee.bits()) as u64;
    let mut account = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x96; 32]);
    let mut state = LedgerState::new();
    let rich = Amount::from_credits(1_000_000).unwrap();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: account.address(),
            public_key: account.public_key(),
            state: AccountState::new(rich, rich),
        },
        true,
    );

    // --- Part 1 (`S3-04`): Per-era depth-32 `BackupNoteFrontier384` rolls over cleanly at 2^32 ---
    // Construct a near-full depth-32 backup frontier (`leaves_count = 2^32 - 1`) alongside a
    // near-full RPO NoteFrontier (`len = 2^32 - 1`).
    let near_full_rpo = {
        let mut raw = vec![0u8; 8 + 32 * TREE_DEPTH];
        raw[..8].copy_from_slice(&(PQ_POOL_ERA_CAPACITY - 1).to_le_bytes());
        NoteFrontier::from_bytes(&raw).expect("valid frontier")
    };
    let near_full_bf = BackupNoteFrontier384 {
        leaves_count: BackupNoteFrontier384::era_capacity() - 1,
        filled_subtrees: (0..BACKUP_NOTE_ERA_DEPTH as u8)
            .map(|lvl| (lvl, [lvl.wrapping_add(0x11); 48]))
            .collect(),
    };
    assert!(near_full_bf.is_valid_for_depth(BACKUP_NOTE_ERA_DEPTH));
    state.pq_pool_active_era = 0;
    state.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
    state.pq_pool_frontier = near_full_rpo.to_bytes();
    state.set_pq_pool_backup_frontier_384_mem(near_full_bf.clone(), true);
    state.set_pq_pool_backup_root_384(near_full_bf.era_root(), true);
    state.recompute_state_tree();

    let tx_roll = deposit_tx(&chain, &mut account, 10 * fee, fee);
    let det_cm = crate::pq_pool::deterministic_backup_cm(
        &tx_roll.outputs[0].cm,
        PQ_POOL_ERA_CAPACITY - 1,
        &Hash32::ZERO,
    );
    let mut expected_bf = near_full_bf;
    let (_, _, expected_frozen_384) = expected_bf.append_for_era(det_cm).unwrap();
    let expected_frozen_384 = expected_frozen_384.expect("exact 2^32 leaf must freeze era 0");

    let done = transact_decoded(&chain, &tx_roll, &state, &ctx, RootCheck::AnyKnown, true).unwrap();
    let Outcome::Write(ch) = done.outcome else {
        panic!("per-era depth-32 backup rollover deposit must succeed");
    };
    for r in ch.records {
        state.apply_in_memory(r, true);
    }
    assert_eq!(state.pq_pool_active_era, 1);
    assert_eq!(state.pq_pool_backup_frontier_384.leaves_count, 0);
    assert!(state.pq_pool_backup_frontier_384.is_empty());
    assert_eq!(state.pq_pool_backup_root_384, [0u8; 48]);
    assert_eq!(
        state.retired_era_backup_roots_384.get(&0),
        Some(&expected_frozen_384),
        "S3-04: completed era 0 384-bit backup root must freeze into retired_era_backup_roots_384"
    );
    let root_after_roll = state.state_merkle_root();
    state.recompute_state_tree();
    assert_eq!(state.state_merkle_root(), root_after_roll);

    // First note of Era 1 starts cleanly at leaf 0 in depth-32 mode!
    let tx_e1 = deposit_tx(&chain, &mut account, 12 * fee, fee);
    let done_e1 =
        transact_decoded(&chain, &tx_e1, &state, &ctx, RootCheck::AnyKnown, true).unwrap();
    let Outcome::Write(ch_e1) = done_e1.outcome else {
        panic!("Era 1 deposit after backup rollover must succeed");
    };
    for r in ch_e1.records {
        state.apply_in_memory(r, true);
    }
    assert_eq!(state.pq_pool_backup_frontier_384.leaves_count, 1);
    assert_eq!(
        state.pq_pool_backup_root_384,
        state.pq_pool_backup_frontier_384.era_root(),
        "S3-04: active era backup root must match depth-32 era_root()"
    );

    // --- Part 2 (`S3-08`): 4,200+ intra-epoch live roots NEVER evict 4,096 epoch-seal anchors ---
    let mut ring_state = LedgerState::new();
    let mut epoch_anchors = Vec::with_capacity(MAX_RECENT_PQ_POOL_ROOTS);
    for i in 0..MAX_RECENT_PQ_POOL_ROOTS {
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        raw[31] = 0xAA;
        let anchor = Hash32(raw);
        ring_state.record_pq_pool_root(anchor, true);
        epoch_anchors.push(anchor);
    }
    assert_eq!(
        ring_state.pq_pool_recent_roots.len(),
        MAX_RECENT_PQ_POOL_ROOTS
    );

    // Simulate 4,200 intra-epoch shielded txs emitting `SetPqPoolLiveRoot`:
    let mut last_live = Hash32::ZERO;
    for tx_idx in 0..4_200u64 {
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&(tx_idx + 1).to_le_bytes());
        raw[31] = 0xBB;
        last_live = Hash32(raw);
        ring_state.apply_in_memory(WalRecord::SetPqPoolLiveRoot { root: last_live }, true);
    }
    assert_eq!(ring_state.pq_pool_live_root, Some(last_live));
    assert!(ring_state.pq_pool_roots.contains(&last_live));
    assert_eq!(
        ring_state.pq_pool_recent_roots.len(),
        MAX_RECENT_PQ_POOL_ROOTS,
        "S3-08: intra-epoch live root updates must not grow or churn pq_pool_recent_roots"
    );
    for anchor in &epoch_anchors {
        assert!(
            ring_state.pq_pool_roots.contains(anchor),
            "S3-08: epoch-seal anchor must NOT be evicted by 4,200 intra-epoch live root updates"
        );
    }
    let inc = ring_state.state_merkle_root();
    ring_state.recompute_state_tree();
    assert_eq!(ring_state.state_merkle_root(), inc);
}
