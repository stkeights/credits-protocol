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

//! End-to-end shielded pool: wallets send encrypted notes, spend them with a STARK, and audit
//! with viewing keys.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use xcr_stark::Fp;
use xcr_stark_circuits::pool::{
    FullViewingKey, IncomingViewingKey, Note, NoteTree, SpendingKey, create_note,
};
use xcr_stark_circuits::pool_air::{SpendInput, SpendStatement, prove_spend, verify_spend};

struct Wallet {
    key: SpendingKey,
    /// (note, position) pairs found by scanning.
    notes: Vec<(Note, u32)>,
}

fn spend_input(w: &Wallet, tree: &NoteTree, idx: usize) -> SpendInput {
    let (note, position) = w.notes[idx].clone();
    SpendInput {
        note,
        position,
        path: tree.path(u64::from(position)).unwrap(),
        ask: w.key.ask,
        nk: w.key.nk,
    }
}

#[test]
fn send_spend_and_audit() {
    let mut alice = Wallet {
        key: SpendingKey::from_seed(&[0x11; 32]),
        notes: Vec::new(),
    };
    let mut bob = Wallet {
        key: SpendingKey::from_seed(&[0x22; 32]),
        notes: Vec::new(),
    };
    let mut tree = NoteTree::new();
    let mut chain = Vec::new(); // every encrypted note ever published

    // Someone pays Alice twice (and an unrelated note lands in between).
    for (i, (to, value)) in [
        (alice.key.address(), 700u64),
        (bob.key.address(), 5),
        (alice.key.address(), 300),
    ]
    .into_iter()
    .enumerate()
    {
        let (_, enc) = create_note(&to, value, b"payment", &[i as u8 + 1; 32]).unwrap();
        tree.append(enc.cm).unwrap();
        chain.push(enc);
    }

    // Alice finds her notes with her incoming viewing key alone.
    let scan = |ivk: &IncomingViewingKey,
                chain: &[xcr_stark_circuits::pool::EncryptedNote]|
     -> Vec<(Note, u32)> {
        chain
            .iter()
            .enumerate()
            .filter_map(|(pos, enc)| ivk.decrypt(enc).map(|n| (n, pos as u32)))
            .collect()
    };
    alice.notes = scan(&alice.key.incoming_viewing_key(), &chain);
    assert_eq!(
        alice.notes.iter().map(|(n, _)| n.value).collect::<Vec<_>>(),
        [700, 300]
    );

    // Alice pays Bob 850 from both notes, keeps 140 change, pays a 10 fee.
    let (to_bob, enc_bob) = create_note(&bob.key.address(), 850, b"rent", &[0x31; 32]).unwrap();
    let (change, enc_change) = create_note(&alice.key.address(), 140, b"", &[0x32; 32]).unwrap();
    let inputs = [spend_input(&alice, &tree, 0), spend_input(&alice, &tree, 1)];
    let binding = [0x5a; 32];
    let (statement, proof) = prove_spend(
        tree.root(),
        &inputs,
        &[to_bob.clone(), change.clone()],
        binding,
        [0x77; 32],
    )
    .unwrap();
    assert_eq!(statement.value_balance, 10);
    assert_eq!(statement.commitments, vec![enc_bob.cm, enc_change.cm]);
    assert_eq!(verify_spend(&statement, &proof), Ok(()));
    let bytes = proof.to_bytes();
    eprintln!("2-in 2-out spend proof: {} bytes", bytes.len());

    // The ledger appends the outputs; Bob finds and can later spend his.
    for enc in [enc_bob.clone(), enc_change.clone()] {
        tree.append(enc.cm).unwrap();
        chain.push(enc);
    }
    bob.notes = scan(&bob.key.incoming_viewing_key(), &chain);
    assert_eq!(
        bob.notes.iter().map(|(n, _)| n.value).collect::<Vec<_>>(),
        [5, 850]
    );
    assert_eq!(bob.notes[1].0.memo, b"rent");

    // An auditor with Alice's exported full viewing key sees her incoming notes and
    // recognises both spends, but holds no spend secret.
    let fvk = FullViewingKey::from_bytes(&alice.key.full_viewing_key().to_bytes()).unwrap();
    let seen = scan(&fvk.incoming, &chain);
    assert_eq!(
        seen.iter().map(|(n, _)| n.value).collect::<Vec<_>>(),
        [700, 300, 140]
    );
    for ((note, pos), nf) in alice.notes.iter().zip(&statement.nullifiers) {
        assert!(fvk.is_own_spend(note, *pos, nf));
    }
    // Bob's viewing key sees nothing of Alice's spends.
    let bob_fvk = bob.key.full_viewing_key();
    assert!(!bob_fvk.is_own_spend(
        &alice.notes[0].0,
        alice.notes[0].1,
        &statement.nullifiers[0]
    ));

    // No secret appears in the proof: spend keys, nullifier keys or note randomness.
    let secrets: Vec<Fp> = alice
        .key
        .ask
        .iter()
        .chain(&alice.key.nk)
        .chain(alice.notes.iter().flat_map(|(n, _)| n.r.iter()))
        .chain(to_bob.r.iter())
        .copied()
        .collect();
    for s in secrets {
        let needle = s.value().to_le_bytes();
        assert!(
            !bytes.windows(8).any(|w| w == needle),
            "secret {s:?} in proof"
        );
    }

    // Bob spends his 850 to a 1-output withdrawal of 600 public value: 850 in, 250 out.
    let (out, _) = create_note(&alice.key.address(), 250, b"", &[0x41; 32]).unwrap();
    let (st2, proof2) = prove_spend(
        tree.root(),
        &[spend_input(&bob, &tree, 1)],
        &[out],
        [0x6b; 32],
        [0x78; 32],
    )
    .unwrap();
    assert_eq!(st2.value_balance, 600);
    assert_eq!(verify_spend(&st2, &proof2), Ok(()));
}

#[test]
fn every_public_field_is_bound_to_the_proof() {
    let alice = SpendingKey::from_seed(&[0x51; 32]);
    let mut tree = NoteTree::new();
    let (n, enc) = create_note(&alice.address(), 40, b"", &[1; 32]).unwrap();
    let position = tree.append(enc.cm).unwrap() as u32;
    let input = SpendInput {
        note: n,
        position,
        path: tree.path(u64::from(position)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let (out, _) = create_note(&alice.address(), 30, b"", &[2; 32]).unwrap();
    let (st, proof) = prove_spend(
        tree.root(),
        std::slice::from_ref(&input),
        std::slice::from_ref(&out),
        [9; 32],
        [3; 32],
    )
    .unwrap();
    assert_eq!(verify_spend(&st, &proof), Ok(()));

    let mut variants: Vec<SpendStatement> = Vec::new();
    let mut s = st.clone();
    s.root[0] += Fp::ONE;
    variants.push(s);
    let mut s = st.clone();
    s.nullifiers[0][2] += Fp::ONE;
    variants.push(s);
    let mut s = st.clone();
    s.commitments[0][1] += Fp::ONE;
    variants.push(s);
    let mut s = st.clone();
    s.value_balance += 1;
    variants.push(s);
    let mut s = st.clone();
    s.binding[31] ^= 1; // the proof can't be moved to another transaction
    variants.push(s);
    for v in &variants {
        assert!(verify_spend(v, &proof).is_err(), "{v:?}");
    }

    // The same note twice in one spend is refused outright.
    assert!(
        prove_spend(
            tree.root(),
            &[input.clone(), input],
            &[out],
            [9; 32],
            [3; 32]
        )
        .is_err()
    );

    // Another wallet's keys can't build a spend of Alice's note.
    let bob = SpendingKey::from_seed(&[0x52; 32]);
    let stolen = SpendInput {
        note: create_note(&alice.address(), 40, b"", &[1; 32]).unwrap().0,
        position,
        path: tree.path(u64::from(position)).unwrap(),
        ask: bob.ask,
        nk: bob.nk,
    };
    let (o, _) = create_note(&bob.address(), 40, b"", &[4; 32]).unwrap();
    assert!(prove_spend(tree.root(), &[stolen], &[o], [9; 32], [3; 32]).is_err());
}

#[test]
fn u64_note_position_above_u32_max_proves_and_verifies_cleanly() {
    use xcr_primitives::Hash32;
    use xcr_stark_circuits::pool::{
        TREE_DEPTH, nullifier_global, root_from_path_u64, split_global_position,
    };
    use xcr_stark_circuits::pool_air::{GlobalSpendInput, prove_spend_global};

    let alice = SpendingKey::from_seed(&[0x61; 32]);
    let bob = SpendingKey::from_seed(&[0x62; 32]);
    let (note, _) = create_note(&alice.address(), 10_000, b"era1-note", &[0x63; 32]).unwrap();
    let (out, _) = create_note(&bob.address(), 9_500, b"payment", &[0x64; 32]).unwrap();

    // Global note position strictly above u32::MAX (Era 1, local index 705_032_704):
    let global_pos: u64 = 5_000_000_000;
    assert!(global_pos > u64::from(u32::MAX));
    let (era, local_pos) = split_global_position(global_pos).unwrap();
    assert_eq!(era, 1);
    assert_eq!(local_pos, 705_032_704);

    let path: Vec<[Fp; 4]> = (0..TREE_DEPTH)
        .map(|d| {
            [
                Fp::new((d as u64) + 101),
                Fp::new(7),
                Fp::new(13),
                Fp::new(19),
            ]
        })
        .collect();
    let era1_root = root_from_path_u64(&note.commitment(), u64::from(local_pos), &path);

    let input = GlobalSpendInput {
        note: note.clone(),
        global_position: global_pos,
        path,
        ask: alice.ask,
        nk: alice.nk,
    };
    let (stmt, proof) = prove_spend_global(
        era1_root,
        Hash32::ZERO,
        &[input],
        &[out],
        [0x65; 32],
        [0x66; 32],
    )
    .unwrap();
    assert_eq!(stmt.era, 1);
    assert_eq!(stmt.value_balance, 500);
    assert_eq!(
        stmt.nullifiers[0],
        nullifier_global(&note.commitment(), &alice.nk, global_pos).unwrap()
    );
    assert!(
        alice
            .full_viewing_key()
            .is_own_spend_global(&note, global_pos, &stmt.nullifiers[0])
    );
    assert_eq!(verify_spend(&stmt, &proof), Ok(()));

    // Era-0 statement with same proof MUST fail (cross-era replay rejected):
    let mut wrong_era = stmt;
    wrong_era.era = 0;
    assert!(verify_spend(&wrong_era, &proof).is_err());
}

/// Regression test for C-14 (STARK-C01 + STARK-H02):
/// Diversified shielded addresses derive independent `(owner_d, kem_ek_d, scan_pub_d)` (unlinkable)
/// and are 100% scannable, decryptable, spendable via `SpendAir` (suites 0x01 & 0x02), sweepable
/// via `LegacySweepAir` (binding to base `owner`), provable via `CleanOriginAir` (suites 0x01 &
/// 0x02), and signallable via `HolderSignal` (suites 0x01 & 0x02).
#[test]
fn diversified_shielded_addresses_are_unlinkable_spendable_sweepable_clean_and_signallable() {
    use xcr_primitives::{Address, ChainDomain, Hash32};
    use xcr_stark_circuits::association_set_air::{
        CleanOriginWitness, clean_leaf, prove_clean_origin, prove_clean_origin_pq128,
        verify_clean_origin, verify_clean_origin_pq128,
    };
    use xcr_stark_circuits::holder_signal::{
        HolderChoice, SpentKeyGaps, prove_holder_signal, prove_holder_signal_pq128,
        verify_holder_signal, verify_holder_signal_pq128,
    };
    use xcr_stark_circuits::pool::{CompactNoteHeader, nullifier};
    use xcr_stark_circuits::pool_air::{
        LegacySweepInput, prove_legacy_sweep, prove_spend_pq128, verify_legacy_sweep,
        verify_spend_pq128,
    };
    use xcr_stark_circuits::pool_tx::{
        PoolTx, address_from_uri, address_to_uri, build_legacy_sweep_pool_tx, build_pool_tx,
    };

    const CHAIN: ChainDomain = ChainDomain::new("xcr-diversified-e2e", Hash32([0x4d; 32]));

    let bob = SpendingKey::from_seed(&[0xB1; 32]);
    let carol = SpendingKey::from_seed(&[0xC2; 32]);
    let d1 = [0x11u8; 16];
    let d2 = [0x22u8; 16];

    // 1. Unlinkability (STARK-H02): distinct diversifiers produce completely distinct
    //    `(owner, kem_ek, scan_pub)` from each other and from the base address.
    let base_addr = bob.tagged_address();
    let addr1 = bob.diversified_address(d1);
    let addr2 = bob.diversified_address(d2);
    assert_eq!(bob.diversified_address([0u8; 16]), base_addr);
    assert_ne!(addr1.owner, base_addr.owner);
    assert_ne!(addr1.owner, addr2.owner);
    assert_ne!(addr1.kem_ek, base_addr.kem_ek);
    assert_ne!(addr1.kem_ek, addr2.kem_ek);
    assert_ne!(addr1.scan_pub, base_addr.scan_pub);
    assert_ne!(addr1.scan_pub, addr2.scan_pub);

    // URI round-trip preserves diversified address verbatim.
    let uri1 = address_to_uri(&addr1);
    let parsed1 = address_from_uri(&uri1).expect("diversified URI parses");
    assert_eq!(parsed1, addr1);

    // 2. Create note to diversified address `addr1`, scan + decrypt + FVK verify:
    let (note_d1, enc_d1) = create_note(&parsed1, 10_000, b"div-pay", &[0x71; 32]).unwrap();
    assert_eq!(note_d1.diversifier, d1);

    let bob_ivk = bob.incoming_viewing_key();
    let bob_fvk = bob.full_viewing_key();
    // V3 PQ-hardened notes omit classical X25519-only compact headers so a quantum X25519 break
    // cannot cluster diversified notes by view tag alone:
    assert!(enc_d1.pq_view_tag);
    assert!(enc_d1.ephemeral_x25519.is_some());
    assert_eq!(enc_d1.compact_header(0), None);
    let _ = CompactNoteHeader {
        view_tag: enc_d1.view_tag,
        eph_pk: enc_d1
            .ephemeral_x25519
            .expect("diversified note has eph_pk"),
        shard_hint: 0,
    };

    // Decrypt succeeds ONLY with d1, populating `note.diversifier = d1`:
    assert_eq!(bob_ivk.decrypt(&enc_d1), None);
    assert_eq!(bob_ivk.decrypt_diversified(&enc_d1, &d2), None);
    let dec_d1 = bob_ivk
        .decrypt_diversified(&enc_d1, &d1)
        .expect("Bob decrypts diversified note");
    assert_eq!(dec_d1, note_d1);
    assert_eq!(dec_d1.diversifier, d1);

    let mut tree = NoteTree::new();
    let pos = tree.append(enc_d1.cm).unwrap() as u32;
    let nf = nullifier(&dec_d1.commitment(), &bob.nk, pos);
    assert!(bob_fvk.is_own_spend(&dec_d1, pos, &nf));
    assert!(bob_fvk.is_own_spend_diversified_in_era(&dec_d1, &d1, 0, pos, &nf));
    assert!(!bob_fvk.is_own_spend_diversified_in_era(&dec_d1, &d2, 0, pos, &nf));
    assert!(!carol.full_viewing_key().is_own_spend(&dec_d1, pos, &nf));

    // 3. SpendAir (both suite 0x01 and PQ-128 suite 0x02) + PoolTx:
    let spend_in = SpendInput {
        note: dec_d1.clone(),
        position: pos,
        path: tree.path(u64::from(pos)).unwrap(),
        ask: bob.ask,
        nk: bob.nk,
    };
    let (to_carol, to_carol_enc) =
        create_note(&carol.diversified_address(d2), 9_900, b"fwd", &[0x72; 32]).unwrap();
    let (st_01, pf_01) = prove_spend(
        tree.root(),
        std::slice::from_ref(&spend_in),
        std::slice::from_ref(&to_carol),
        [0x73; 32],
        [0x74; 32],
    )
    .expect("diversified note spends under SpendAir suite 0x01");
    assert_eq!(st_01.value_balance, 100);
    assert_eq!(st_01.nullifiers, vec![nf]);
    assert_eq!(verify_spend(&st_01, &pf_01), Ok(()));

    let (st_02, pf_02) = prove_spend_pq128(
        tree.root(),
        std::slice::from_ref(&spend_in),
        std::slice::from_ref(&to_carol),
        [0x73; 32],
        [0x75; 32],
    )
    .expect("diversified note spends under SpendAir suite 0x02 (PQ-128)");
    assert_eq!(verify_spend_pq128(&st_02, &pf_02), Ok(()));

    let tx = build_pool_tx(
        &CHAIN,
        tree.root(),
        std::slice::from_ref(&spend_in),
        &[(to_carol.clone(), to_carol_enc)],
        100,
        None,
        None,
        [0x76; 32],
    )
    .expect("PoolTx spends diversified note");
    assert_eq!(
        PoolTx::from_bytes(&tx.to_bytes())
            .unwrap()
            .verify_proof(&CHAIN),
        Ok(())
    );

    // Wrong diversifier fails SpendAir:
    let mut wrong_div_in = spend_in.clone();
    wrong_div_in.note.diversifier = d2;
    assert!(
        prove_spend(
            tree.root(),
            &[wrong_div_in],
            std::slice::from_ref(&to_carol),
            [0x73; 32],
            [0x77; 32],
        )
        .is_err()
    );

    // 4. LegacySweepAir + LegacySweep PoolTx: sweeps diversified note under canonical base owner!
    let sweep_key = bob.legacy_sweep_key();
    let sweep_in = LegacySweepInput {
        note: dec_d1.clone(),
        position: pos,
        path: tree.path(u64::from(pos)).unwrap(),
        ak: sweep_key.ak,
        nk: sweep_key.fvk.nk,
        lsk: sweep_key.lsk,
    };
    let dummy = create_note(&sweep_key.dummy_address(), 0, b"", &[0x78; 32]).unwrap();
    let (ls_st, ls_pf) = prove_legacy_sweep(
        tree.root(),
        std::slice::from_ref(&sweep_in),
        &dummy.0,
        [0x79; 32],
        [0x7a; 32],
    )
    .expect("diversified note sweeps via LegacySweepAir");
    assert_eq!(ls_st.owner, bob.owner());
    assert_eq!(ls_st.value_balance, 10_000);
    assert_eq!(verify_legacy_sweep(&ls_st, &ls_pf), Ok(()));

    let sweep_tx = build_legacy_sweep_pool_tx(
        &CHAIN,
        tree.root(),
        Address::from_bytes([0xEE; 32]),
        std::slice::from_ref(&sweep_in),
        dummy,
        10,
        [0x7b; 32],
    )
    .expect("LegacySweep PoolTx sweeps diversified note");
    assert_eq!(sweep_tx.legacy_sweep.as_ref().unwrap().owner, bob.owner());
    assert_eq!(
        PoolTx::from_bytes(&sweep_tx.to_bytes())
            .unwrap()
            .verify_proof(&CHAIN),
        Ok(())
    );

    // 5. CleanOriginAir (suites 0x01 & 0x02) for diversified note:
    let mut clean_tree = NoteTree::new();
    let clean_pos = clean_tree.append(clean_leaf(&enc_d1.cm, pos)).unwrap();
    let witness = CleanOriginWitness::from_note(
        &dec_d1,
        bob.ask,
        bob.nk,
        pos,
        clean_pos,
        clean_tree.path(clean_pos).unwrap(),
    );
    let (co_st, co_pf) = prove_clean_origin(clean_tree.root(), &witness, [0x7c; 32], [0x7d; 32])
        .expect("diversified note proves CleanOrigin suite 0x01");
    assert_eq!(co_st.spend_nullifier, nf);
    assert_eq!(verify_clean_origin(&co_st, &co_pf), Ok(()));

    let (co_st_pq, co_pf_pq) =
        prove_clean_origin_pq128(clean_tree.root(), &witness, [0x7c; 32], [0x7e; 32])
            .expect("diversified note proves CleanOrigin suite 0x02");
    assert_eq!(verify_clean_origin(&co_st_pq, &co_pf_pq), Ok(()));
    assert_eq!(verify_clean_origin_pq128(&co_st_pq, &co_pf_pq), Ok(()));
    assert_eq!(verify_clean_origin_pq128(&co_st, &co_pf), Ok(()));
    let mut co_downgraded = co_pf;
    co_downgraded.stark_proof_384 = None;
    assert!(verify_clean_origin(&co_st, &co_downgraded).is_err());
    assert!(verify_clean_origin_pq128(&co_st, &co_downgraded).is_err());

    // 6. HolderSignal (suites 0x01 & 0x02) for diversified note:
    let spent = SpentKeyGaps::from_pool_nullifiers(core::iter::empty());
    let (hs_st, hs_pf) = prove_holder_signal(
        clean_tree.root(),
        &spent,
        &witness,
        [0x7f; 32],
        HolderChoice::Yes,
        [0x80; 32],
    )
    .expect("diversified note proves HolderSignal suite 0x01");
    assert_eq!(hs_st.value, 10_000u128);
    assert_eq!(verify_holder_signal(&hs_st, &hs_pf), Ok(()));

    let (hs_st_pq, hs_pf_pq) = prove_holder_signal_pq128(
        clean_tree.root(),
        &spent,
        &witness,
        [0x7f; 32],
        HolderChoice::Yes,
        [0x81; 32],
    )
    .expect("diversified note proves HolderSignal suite 0x02");
    assert_eq!(verify_holder_signal_pq128(&hs_st_pq, &hs_pf_pq), Ok(()));
    assert!(verify_holder_signal_pq128(&hs_st, &hs_pf).is_err());

    // Wrong diversifier fails CleanOrigin & HolderSignal:
    let bad_witness = witness.with_diversifier(d2);
    assert!(prove_clean_origin(clean_tree.root(), &bad_witness, [0x7c; 32], [0x82; 32]).is_err());
    assert!(
        prove_holder_signal(
            clean_tree.root(),
            &spent,
            &bad_witness,
            [0x7f; 32],
            HolderChoice::Yes,
            [0x83; 32],
        )
        .is_err()
    );
}
