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

//! The zero-knowledge Proof of Innocence for pool payments: it round-trips through its encoding,
//! verifies for the payment it was made for, and the bytes a recipient receives carry no Merkle
//! path, leaf or note commitment.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use xcr_primitives::{ChainDomain, Hash32};
use xcr_stark::Fp;
use xcr_stark_circuits::association_set_air::clean_leaf;
use xcr_stark_circuits::association_set_proof::{
    CarryError, CleanLeaf, CleanSet, InnocenceError, PoolInnocence, prove_pool_innocence,
    verify_pool_innocence,
};
use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note, digest_bytes};
use xcr_stark_circuits::pool_air::SpendInput;
use xcr_stark_circuits::pool_tx::{Deposit, PoolTx, build_pool_tx, build_pool_tx_in_era};

const CHAIN: ChainDomain = ChainDomain::new("xcr-stark-poi-test", Hash32([0x6b; 32]));

/// Alice holds two notes in the pool, both in a published clean set among decoys, and pays Bob
/// with both.
struct Payment {
    tx: PoolTx,
    inputs: Vec<SpendInput>,
    clean: CleanSet,
    leaves: Vec<CleanLeaf>,
}

fn payment() -> Payment {
    let alice = SpendingKey::from_seed(&[0x71; 32]);
    let bob = SpendingKey::from_seed(&[0x72; 32]);
    let mut pool_tree = NoteTree::new();
    let mut clean_notes = Vec::new();
    let mut inputs = Vec::new();
    for (i, value) in [700u64, 500].into_iter().enumerate() {
        let (_, decoy) = create_note(&bob.address(), 9, b"", &[0x80 + i as u8; 32]).unwrap();
        clean_notes.push((decoy.cm, pool_tree.append(decoy.cm).unwrap() as u32));
        let (note, enc) = create_note(&alice.address(), value, b"", &[0x90 + i as u8; 32]).unwrap();
        let position = pool_tree.append(enc.cm).unwrap() as u32;
        clean_notes.push((enc.cm, position));
        inputs.push(SpendInput {
            note,
            position,
            path: Vec::new(),
            ask: alice.ask,
            nk: alice.nk,
        });
    }
    for input in &mut inputs {
        input.path = pool_tree.path(u64::from(input.position)).unwrap();
    }
    let clean = CleanSet::from_notes(&clean_notes);
    let leaves = inputs
        .iter()
        .map(|i| clean.leaf(&i.note.commitment(), i.position).unwrap())
        .collect();
    let out = create_note(&bob.address(), 1_190, b"coffee", &[0xa0; 32]).unwrap();
    let tx = build_pool_tx(
        &CHAIN,
        pool_tree.root(),
        &inputs,
        &[out],
        10,
        None,
        None,
        [0xa1; 32],
    )
    .unwrap();
    Payment {
        tx,
        inputs,
        clean,
        leaves,
    }
}

/// Proves CLAIM-PRIV-02: what the recipient receives identifies no leaf. The encoded proof
/// verifies for its payment (allowed) and a proof against a set the recipient does not accept is
/// refused; and neither the spent notes' commitments, nor any Merkle sibling of the clean set or
/// of the pool tree, nor any field element of a commitment appears in the transmitted bytes.
#[test]
fn the_recipient_learns_no_leaf_path_or_commitment() {
    let p = payment();
    let root = p.clean.root();
    let poi = prove_pool_innocence(&CHAIN, &p.tx, &p.inputs, &p.leaves, root, [0xb0; 32]).unwrap();
    let bytes = poi.to_bytes();
    eprintln!("Proof of Innocence for 2 inputs: {} bytes", bytes.len());
    let received = PoolInnocence::from_bytes(&bytes).unwrap();
    assert_eq!(received, poi);
    assert_eq!(received.association_root(), Some(root));
    assert_eq!(
        verify_pool_innocence(&CHAIN, &p.tx, &received, &[root]),
        Ok(())
    );
    let mut other_root = root;
    other_root[0] += Fp::ONE;
    assert_eq!(
        verify_pool_innocence(&CHAIN, &p.tx, &received, &[other_root]),
        Err(InnocenceError::RootNotAccepted)
    );

    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    for (input, leaf) in p.inputs.iter().zip(&p.leaves) {
        let cm = input.note.commitment();
        assert!(!contains(&digest_bytes(&cm)), "leaf commitment leaked");
        let named = clean_leaf(&cm, input.position);
        assert!(!contains(&digest_bytes(&named)), "clean leaf leaked");
        for felt in cm {
            assert!(
                !contains(&felt.value().to_le_bytes()),
                "commitment element leaked"
            );
        }
        // Both trees hold four leaves, so the siblings at levels 0 and 1 are the real
        // neighbours that locate the leaf; higher ones are roots of empty subtrees, constants
        // of every tree that say nothing.
        for sib in leaf.siblings[..2].iter().chain(&input.path[..2]) {
            assert!(!contains(&digest_bytes(sib)), "Merkle path leaked");
        }
    }
}

/// A Proof of Innocence for a deposit (no shielded input) is refused: its source is public.
#[test]
fn a_payment_that_spends_no_note_has_no_proof_of_innocence() {
    let p = payment();
    let root = p.clean.root();
    let poi = prove_pool_innocence(&CHAIN, &p.tx, &p.inputs, &p.leaves, root, [0xb1; 32]).unwrap();
    let mut deposit_like = p.tx.clone();
    deposit_like.nullifiers.clear();
    assert_eq!(
        verify_pool_innocence(&CHAIN, &deposit_like, &poi, &[root]),
        Err(InnocenceError::NoShieldedInputs)
    );
    assert!(prove_pool_innocence(&CHAIN, &deposit_like, &[], &[], root, [0; 32]).is_err());
    // Truncated or padded encodings never decode.
    let bytes = poi.to_bytes();
    assert!(PoolInnocence::from_bytes(&bytes[..bytes.len() - 1]).is_none());
    let mut padded = bytes.clone();
    padded.push(0);
    assert!(PoolInnocence::from_bytes(&padded).is_none());
}

#[test]
fn mixed_public_deposit_and_clean_shielded_note_is_rejected_and_era_is_carried_forward() {
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_stark_circuits::association_set_air::{CleanOriginWitness, prove_clean_origin};
    use xcr_stark_circuits::pool::{MAX_NOTE_ERA, global_position};

    let alice = SpendingKey::from_seed(&[0xc1; 32]);
    let bob = SpendingKey::from_seed(&[0xc2; 32]);
    let mut pool_tree = NoteTree::new();

    // Alice holds a tiny 1-bit clean shielded note in the pool and in the published CleanSet:
    let (clean_note, clean_enc) = create_note(&alice.address(), 1, b"", &[0xc3; 32]).unwrap();
    let pos = pool_tree.append(clean_enc.cm).unwrap() as u32;
    let mut clean = CleanSet::from_notes(&[(clean_enc.cm, pos)]);
    let leaf = clean.leaf(&clean_enc.cm, pos).unwrap();

    let input = SpendInput {
        note: clean_note.clone(),
        position: pos,
        path: pool_tree.path(u64::from(pos)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };

    // Attacker mixes the 1-bit clean note with a 1,000,000-bit unscreened public Deposit:
    let mut dep_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xc4; 32]);
    let deposit = Deposit {
        from: dep_kp.address(),
        amount: 1_000_000,
        public_key: dep_kp.public_key(),
        signature: Vec::new(),
    };
    let out = create_note(&bob.address(), 999_991, b"launder", &[0xc5; 32]).unwrap();
    let out_cm = out.1.cm;
    let mut mixed_tx = build_pool_tx(
        &CHAIN,
        pool_tree.root(),
        std::slice::from_ref(&input),
        &[out],
        10,
        Some(deposit),
        None,
        [0xc6; 32],
    )
    .unwrap();
    let sig = dep_kp
        .sign_publishing_key_bundle(mixed_tx.tx_id(&CHAIN).as_bytes())
        .unwrap();
    mixed_tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    assert_eq!(mixed_tx.verify_proof(&CHAIN), Ok(()));

    // 1. Honest prover refuses to build a PoolInnocence for a mixed deposit transaction:
    assert!(
        prove_pool_innocence(
            &CHAIN,
            &mixed_tx,
            std::slice::from_ref(&input),
            std::slice::from_ref(&leaf),
            clean.root(),
            [0xc7; 32],
        )
        .is_err()
    );

    // 2. Even if an attacker manually proves CleanOriginProof for the 1-bit spent note bound to
    //    `mixed_tx.tx_id`, BOTH `verify_pool_innocence` and `CleanSet::carry_forward` MUST reject!
    let manual_witness = CleanOriginWitness::from_note(
        &clean_note,
        alice.ask,
        alice.nk,
        pos,
        leaf.position,
        leaf.siblings.clone(),
    );
    let crafted_poi = PoolInnocence {
        proofs: vec![
            prove_clean_origin(
                clean.root(),
                &manual_witness,
                mixed_tx.tx_id(&CHAIN).0,
                [0xc8; 32],
            )
            .unwrap(),
        ],
    };
    assert_eq!(
        verify_pool_innocence(&CHAIN, &mixed_tx, &crafted_poi, clean.roots()),
        Err(InnocenceError::UnscreenedPublicDeposit)
    );
    let pool_with_mixed = vec![clean_enc.cm, out_cm];
    let mixed_tx_id = mixed_tx.tx_id(&CHAIN);
    assert_eq!(
        clean.carry_forward(
            &CHAIN,
            &mixed_tx,
            &crafted_poi,
            &mixed_tx.root,
            &mixed_tx_id,
            0,
            &pool_with_mixed,
        ),
        Err(CarryError::Innocence(
            InnocenceError::UnscreenedPublicDeposit
        ))
    );
    assert!(!clean.contains(&out_cm, 1));

    // 3. Multi-era `carry_forward` binds `tx.era` instead of hardcoding era 0, and `add_notes_global`
    //    preserves full u64 positions without `as u32` truncation:
    let mut era1_set = CleanSet::new();
    era1_set.add_notes_in_era(1, &[(clean_enc.cm, pos)]);
    let era1_leaf = era1_set.leaf_in_era(&clean_enc.cm, 1, pos).unwrap();
    let (era1_note, era1_enc) = create_note(&alice.address(), 500, b"", &[0xc9; 32]).unwrap();
    let mut era1_tree = NoteTree::new();
    let era1_pos = era1_tree.append(era1_enc.cm).unwrap() as u32;
    let mut era1_clean = CleanSet::new();
    era1_clean.add_notes_in_era(1, &[(era1_enc.cm, era1_pos)]);
    let era1_clean_leaf = era1_clean.leaf_in_era(&era1_enc.cm, 1, era1_pos).unwrap();
    let _ = era1_leaf;
    let era1_in = SpendInput {
        note: era1_note,
        position: era1_pos,
        path: era1_tree.path(u64::from(era1_pos)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let era1_out = create_note(&bob.address(), 490, b"", &[0xca; 32]).unwrap();
    let era1_out_cm = era1_out.1.cm;
    let era1_tx = build_pool_tx_in_era(
        &CHAIN,
        1,
        era1_tree.root(),
        std::slice::from_ref(&era1_in),
        &[era1_out],
        10,
        None,
        None,
        [0xcb; 32],
    )
    .unwrap();
    let era1_poi = prove_pool_innocence(
        &CHAIN,
        &era1_tx,
        std::slice::from_ref(&era1_in),
        &[era1_clean_leaf],
        era1_clean.root(),
        [0xcc; 32],
    )
    .unwrap();
    let era1_pool = vec![era1_enc.cm, era1_out_cm];
    let era1_anchor = era1_tree.root();
    let era1_tx_id = era1_tx.tx_id(&CHAIN);
    let mut era1_clean_cross = era1_clean.clone();
    assert_eq!(
        era1_clean.carry_forward(
            &CHAIN,
            &era1_tx,
            &era1_poi,
            &era1_anchor,
            &era1_tx_id,
            1,
            &era1_pool,
        ),
        Ok(1)
    );
    assert!(era1_clean.contains_in_era(&era1_out_cm, 1, 1));
    assert!(!era1_clean.contains_in_era(&era1_out_cm, 0, 1));
    // Re-delivering the exact same settled transaction is idempotent (adds 0).
    assert_eq!(
        era1_clean.carry_forward(
            &CHAIN,
            &era1_tx,
            &era1_poi,
            &era1_anchor,
            &era1_tx_id,
            1,
            &era1_pool,
        ),
        Ok(0)
    );

    // Explicit-era `carry_forward_in_era` records outputs in a newer `output_era > tx.era`
    // (cross-era rollover spend) and rejects `output_era < tx.era` or `> MAX_NOTE_ERA`:
    assert_eq!(
        era1_clean_cross.carry_forward_in_era(
            &CHAIN,
            &era1_tx,
            &era1_poi,
            &era1_anchor,
            &era1_tx_id,
            0,
            &era1_pool,
        ),
        Err(CarryError::PositionOutOfRange)
    );
    assert_eq!(
        era1_clean_cross.carry_forward_in_era(
            &CHAIN,
            &era1_tx,
            &era1_poi,
            &era1_anchor,
            &era1_tx_id,
            MAX_NOTE_ERA + 1,
            &era1_pool,
        ),
        Err(CarryError::PositionOutOfRange)
    );
    let era2_pool = vec![era1_out_cm];
    assert_eq!(
        era1_clean_cross.carry_forward_in_era(
            &CHAIN,
            &era1_tx,
            &era1_poi,
            &era1_anchor,
            &era1_tx_id,
            2,
            &era2_pool,
        ),
        Ok(1)
    );
    assert!(era1_clean_cross.contains_in_era(&era1_out_cm, 2, 0));

    let hi_pos = global_position(2, 7);
    assert_eq!(era1_clean.add_notes_global(&[(era1_out_cm, hi_pos)]), Ok(1));
    assert!(era1_clean.contains_in_era(&era1_out_cm, 2, 7));
    assert!(!era1_clean.contains_in_era(&era1_out_cm, 0, 7));
    assert_eq!(
        era1_clean.add_notes_global(&[(era1_out_cm, global_position(MAX_NOTE_ERA + 1, 0))]),
        Err(CarryError::PositionOutOfRange)
    );
}

/// Regression test for STARK-H01, STARK-M01, and STARK-M04:
/// - Off-chain never-settled PoolTx laundering fails (`UnsettledTransaction`, `UnknownAnchor`).
/// - Nullifier double-carry equivocation across distinct txs fails (`NullifierAlreadyCarried`).
/// - Tampering ANY historical root `roots[0..n-1]` in serialized `CleanSet` fails `from_bytes`.
/// - Out-of-range eras (`> MAX_NOTE_ERA`) are rejected without field aliasing onto era 0.
#[test]
fn carry_forward_hardening_historical_root_validation_and_era_bounds() {
    use xcr_stark_circuits::association_set_air::try_clean_leaf_in_era;
    use xcr_stark_circuits::pool::MAX_NOTE_ERA;

    let alice = SpendingKey::from_seed(&[0xd1; 32]);
    let bob = SpendingKey::from_seed(&[0xd2; 32]);
    let mut pool_tree = NoteTree::new();

    // 1. Clean note A + tainted note D already in the pool:
    let (clean_note, clean_enc) =
        create_note(&alice.address(), 100, b"clean", &[0xd3; 32]).unwrap();
    let clean_pos = pool_tree.append(clean_enc.cm).unwrap() as u32;
    let (_, tainted_enc) = create_note(&bob.address(), 90, b"tainted", &[0xd4; 32]).unwrap();
    let _tainted_pos = pool_tree.append(tainted_enc.cm).unwrap() as u32;

    let mut set = CleanSet::new();
    assert_eq!(set.add_notes(&[(clean_enc.cm, clean_pos)]), 1);
    let leaf_a = set.leaf(&clean_enc.cm, clean_pos).unwrap();

    // Attacker crafts an off-chain never-settled `PoolTx` spending clean A to output the EXACT
    // same commitment as `tainted_enc` (reusing identical randomness):
    let mimic_out = create_note(&bob.address(), 90, b"tainted", &[0xd4; 32]).unwrap();
    assert_eq!(mimic_out.1.cm, tainted_enc.cm);
    let inp = SpendInput {
        note: clean_note,
        position: clean_pos,
        path: pool_tree.path(u64::from(clean_pos)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let fake_tx = build_pool_tx(
        &CHAIN,
        pool_tree.root(),
        std::slice::from_ref(&inp),
        &[mimic_out],
        10,
        None,
        None,
        [0xd5; 32],
    )
    .unwrap();
    let fake_poi = prove_pool_innocence(
        &CHAIN,
        &fake_tx,
        std::slice::from_ref(&inp),
        std::slice::from_ref(&leaf_a),
        set.root(),
        [0xd6; 32],
    )
    .unwrap();
    let era_pool = vec![clean_enc.cm, tainted_enc.cm];

    // STARK-H01: Without matching settled_tx_id (e.g., Hash32::ZERO or a different settled tx),
    // laundering tainted_enc fails with UnsettledTransaction!
    assert_eq!(
        set.carry_forward(
            &CHAIN,
            &fake_tx,
            &fake_poi,
            &pool_tree.root(),
            &Hash32::ZERO,
            0,
            &era_pool,
        ),
        Err(CarryError::UnsettledTransaction)
    );
    let other_settled = Hash32([0x99; 32]);
    assert_eq!(
        set.carry_forward(
            &CHAIN,
            &fake_tx,
            &fake_poi,
            &pool_tree.root(),
            &other_settled,
            0,
            &era_pool,
        ),
        Err(CarryError::UnsettledTransaction)
    );

    // Wrong verified anchor fails with UnknownAnchor!
    let mut wrong_anchor = pool_tree.root();
    wrong_anchor[0] += Fp::ONE;
    let fake_id = fake_tx.tx_id(&CHAIN);
    assert_eq!(
        set.carry_forward(
            &CHAIN,
            &fake_tx,
            &fake_poi,
            &wrong_anchor,
            &fake_id,
            0,
            &era_pool,
        ),
        Err(CarryError::UnknownAnchor)
    );

    // Now suppose tx1 genuinely settles and is carried forward:
    assert_eq!(
        set.carry_forward(
            &CHAIN,
            &fake_tx,
            &fake_poi,
            &pool_tree.root(),
            &fake_id,
            0,
            &era_pool,
        ),
        Ok(1)
    );
    // Attempting to carry forward a DIFFERENT tx spending the SAME nullifier MUST be rejected!
    let second_out = create_note(&bob.address(), 90, b"second", &[0xd7; 32]).unwrap();
    let second_cm = second_out.1.cm;
    let tx2 = build_pool_tx(
        &CHAIN,
        pool_tree.root(),
        std::slice::from_ref(&inp),
        &[second_out],
        10,
        None,
        None,
        [0xd8; 32],
    )
    .unwrap();
    assert_ne!(tx2.tx_id(&CHAIN), fake_id);
    let leaf_a_after = set.leaf(&clean_enc.cm, clean_pos).unwrap();
    let poi2 = prove_pool_innocence(
        &CHAIN,
        &tx2,
        std::slice::from_ref(&inp),
        std::slice::from_ref(&leaf_a_after),
        set.root(),
        [0xd9; 32],
    )
    .unwrap();
    let pool_with_second = vec![clean_enc.cm, tainted_enc.cm, second_cm];
    assert_eq!(
        set.carry_forward(
            &CHAIN,
            &tx2,
            &poi2,
            &pool_tree.root(),
            &tx2.tx_id(&CHAIN),
            0,
            &pool_with_second,
        ),
        Err(CarryError::NullifierAlreadyCarried)
    );

    // STARK-M01: CleanSet serialization round-trips (including carried nullifiers/tx_ids),
    // and tampering with historical `roots[0]` while keeping `roots[last]` intact MUST fail!
    assert_eq!(set.roots().len(), 2);
    let wire = set.to_bytes();
    let restored = CleanSet::from_bytes(&wire).expect("valid XCS3 CleanSet decodes");
    assert_eq!(restored.roots(), set.roots());
    // Restored set still blocks nullifier equivocation across restarts!
    let mut restored_mut = restored;
    assert_eq!(
        restored_mut.carry_forward(
            &CHAIN,
            &tx2,
            &poi2,
            &pool_tree.root(),
            &tx2.tx_id(&CHAIN),
            0,
            &pool_with_second,
        ),
        Err(CarryError::NullifierAlreadyCarried)
    );
    // Flip 1 bit in historical `roots[0]` (offset: 4 magic + 8 n_roots + 8 prefix_len = 20):
    let mut tampered = wire;
    tampered[20] ^= 0x01;
    assert!(
        CleanSet::from_bytes(&tampered).is_none(),
        "tampered historical root[0] must be rejected by CleanSet::from_bytes"
    );

    // STARK-M04: Out-of-range eras (`> MAX_NOTE_ERA`) are rejected and never alias era 0!
    assert!(try_clean_leaf_in_era(&clean_enc.cm, MAX_NOTE_ERA, 0).is_some());
    assert!(try_clean_leaf_in_era(&clean_enc.cm, MAX_NOTE_ERA + 1, 0).is_none());
    assert!(try_clean_leaf_in_era(&clean_enc.cm, u32::MAX, 0).is_none());
    assert_eq!(
        set.try_add_notes_in_era(MAX_NOTE_ERA + 1, &[(clean_enc.cm, 0)]),
        Err(CarryError::PositionOutOfRange)
    );
    assert_eq!(set.add_notes_in_era(u32::MAX, &[(clean_enc.cm, 0)]), 0);
    assert!(!set.contains_in_era(&clean_enc.cm, u32::MAX, 0));
    assert!(set.leaf_in_era(&clean_enc.cm, u32::MAX, 0).is_none());
}

/// Regression test for STARK-M05: PQ-128 (suite 0x02, SHA3-384) Proof of Innocence round-trips
/// and rejects suite 0x01 downgrade under `verify_pool_innocence_pq128`.
#[test]
fn pool_innocence_pq128_roundtrips_and_rejects_suite_downgrade() {
    use xcr_stark_circuits::association_set_proof::{
        prove_pool_innocence_pq128, verify_pool_innocence_pq128,
    };
    use xcr_stark_circuits::pool_tx::build_pool_tx_pq128;

    let alice = SpendingKey::from_seed(&[0xe1; 32]);
    let bob = SpendingKey::from_seed(&[0xe2; 32]);
    let mut tree = NoteTree::new();
    let (note, enc) = create_note(&alice.address(), 1_000, b"pq128", &[0xe3; 32]).unwrap();
    let pos = tree.append(enc.cm).unwrap() as u32;
    let clean = CleanSet::from_notes(&[(enc.cm, pos)]);
    let leaf = clean.leaf(&enc.cm, pos).unwrap();

    let inp = SpendInput {
        note,
        position: pos,
        path: tree.path(u64::from(pos)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let out = create_note(&bob.address(), 990, b"recv", &[0xe4; 32]).unwrap();
    let tx_pq128 = build_pool_tx_pq128(
        &CHAIN,
        tree.root(),
        std::slice::from_ref(&inp),
        std::slice::from_ref(&out),
        10,
        None,
        None,
        [0xe5; 32],
    )
    .unwrap();
    let poi_pq128 = prove_pool_innocence_pq128(
        &CHAIN,
        &tx_pq128,
        std::slice::from_ref(&inp),
        std::slice::from_ref(&leaf),
        clean.root(),
        [0xe6; 32],
    )
    .unwrap();
    assert_eq!(
        poi_pq128.proofs[0].1.suite_id(),
        xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
    );

    let wire = poi_pq128.to_bytes();
    let decoded = PoolInnocence::from_bytes(&wire).expect("PQ-128 PoolInnocence decodes");
    assert_eq!(decoded, poi_pq128);
    assert_eq!(
        verify_pool_innocence(&CHAIN, &tx_pq128, &decoded, clean.roots()),
        Ok(())
    );
    assert_eq!(
        verify_pool_innocence_pq128(&CHAIN, &tx_pq128, &decoded, clean.roots()),
        Ok(())
    );

    // `prove_pool_innocence` defaults to PQ-128 suite 0x02 (`Z-02`), and any suite 0x01
    // downgrade MUST be rejected by both `verify_pool_innocence` and `verify_pool_innocence_pq128`:
    let poi_default = prove_pool_innocence(
        &CHAIN,
        &tx_pq128,
        std::slice::from_ref(&inp),
        std::slice::from_ref(&leaf),
        clean.root(),
        [0xe7; 32],
    )
    .unwrap();
    assert!(verify_pool_innocence(&CHAIN, &tx_pq128, &poi_default, clean.roots()).is_ok());
    assert!(verify_pool_innocence_pq128(&CHAIN, &tx_pq128, &poi_default, clean.roots()).is_ok());

    let mut poi_downgraded = poi_default;
    poi_downgraded.proofs[0].1.stark_proof_384 = None;
    assert!(verify_pool_innocence(&CHAIN, &tx_pq128, &poi_downgraded, clean.roots()).is_err());
    assert!(
        verify_pool_innocence_pq128(&CHAIN, &tx_pq128, &poi_downgraded, clean.roots()).is_err()
    );
}

#[test]
fn carry_forward_indexed_delta_and_clean_era_rotation_work_end_to_end() {
    use xcr_stark_circuits::association_set_proof::{CleanSetDelta, EraPoolIndex};
    use xcr_stark_circuits::pool_tx::build_pool_tx;

    let alice = SpendingKey::from_seed(&[0xf1; 32]);
    let bob = SpendingKey::from_seed(&[0xf2; 32]);
    let mut tree = NoteTree::new();
    let mut era_index = EraPoolIndex::new(0).unwrap();

    let (note, enc) = create_note(&alice.address(), 1_000, b"indexed", &[0xf3; 32]).unwrap();
    let pos = tree.append(enc.cm).unwrap() as u32;
    assert_eq!(era_index.append(&enc.cm), Ok(pos));

    // Depth-32 era-scoped publisher & follower synchronized strictly via compact XCSD1 deltas.
    let mut publisher = CleanSet::for_era_depth_32();
    let mut follower = CleanSet::for_era_depth_32();
    let init_delta = publisher
        .try_add_notes_in_era_delta(0, &[(enc.cm, pos)])
        .unwrap()
        .expect("initial clean deposit delta");
    let init_wire = init_delta.try_to_bytes().unwrap();
    follower
        .apply_delta(&CleanSetDelta::from_bytes(&init_wire).unwrap())
        .unwrap();
    assert_eq!(follower.root(), publisher.root());

    let leaf = publisher.leaf(&enc.cm, pos).unwrap();
    assert_eq!(leaf.siblings.len(), 32);

    let inp = SpendInput {
        note,
        position: pos,
        path: tree.path(u64::from(pos)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let out = create_note(&bob.address(), 990, b"bob-out", &[0xf4; 32]).unwrap();
    let anchor = tree.root();
    let tx = build_pool_tx(
        &CHAIN,
        anchor,
        std::slice::from_ref(&inp),
        std::slice::from_ref(&out),
        10,
        None,
        None,
        [0xf5; 32],
    )
    .unwrap();
    let poi = prove_pool_innocence(
        &CHAIN,
        &tx,
        std::slice::from_ref(&inp),
        std::slice::from_ref(&leaf),
        publisher.root(),
        [0xf6; 32],
    )
    .unwrap();
    let tx_id = tx.tx_id(&CHAIN);

    // Before output is indexed in `era_index`, `carry_forward_indexed` rejects OutputNotInPool.
    assert_eq!(
        publisher.carry_forward_indexed(&CHAIN, &tx, &poi, &anchor, &tx_id, &era_index),
        Err(CarryError::OutputNotInPool)
    );

    // Settle output into pool tree & indexed era map: `carry_forward_indexed_delta` succeeds
    // in O(log N) lookup and emits an XCSD1 delta that brings `follower` to the identical root!
    let out_pos = tree.append(tx.outputs[0].cm).unwrap() as u32;
    assert_eq!(era_index.append(&tx.outputs[0].cm), Ok(out_pos));

    let carry_delta = publisher
        .carry_forward_indexed_delta(&CHAIN, &tx, &poi, &anchor, &tx_id, &era_index)
        .unwrap()
        .expect("carry-forward emits XCSD1 delta");
    assert_eq!(carry_delta.added_leaves.len(), 1);
    assert_eq!(carry_delta.carried_nullifiers, tx.nullifiers);
    assert_eq!(carry_delta.carried_tx_ids, vec![tx_id]);

    let carry_wire = carry_delta.try_to_bytes().unwrap();
    assert_eq!(
        follower.apply_delta(&CleanSetDelta::from_bytes(&carry_wire).unwrap()),
        Ok(1)
    );
    assert_eq!(follower.root(), publisher.root());
    assert!(follower.contains(&tx.outputs[0].cm, out_pos));

    // Idempotent re-delivery returns Ok(None) without double-appending.
    assert_eq!(
        publisher
            .carry_forward_indexed_delta(&CHAIN, &tx, &poi, &anchor, &tx_id, &era_index)
            .unwrap(),
        None
    );

    // Rotate clean era on publisher: pre-rotation PoI (against earlier era-0 root) still verifies
    // against `accepted_roots()`, while anti-replay `carried_nullifiers` persists across rotation!
    let pre_carry_root = init_delta.new_root;
    let (new_era, frozen_root) = publisher.rotate_era().unwrap();
    assert_eq!(new_era, 1);
    assert_eq!(
        verify_pool_innocence(&CHAIN, &tx, &poi, &publisher.accepted_roots()),
        Ok(())
    );
    assert_eq!(publisher.frozen_era_roots(), &[pre_carry_root, frozen_root]);

    // Ambiguous duplicate output in `EraPoolIndex` fails closed with AmbiguousOutput.
    let mut dup_index = era_index.clone();
    dup_index.append(&tx.outputs[0].cm).unwrap();
    let mut fresh_pub = CleanSet::for_era_depth_32();
    fresh_pub.try_add_notes_in_era(0, &[(enc.cm, pos)]).unwrap();
    assert_eq!(
        fresh_pub.carry_forward_indexed(&CHAIN, &tx, &poi, &anchor, &tx_id, &dup_index),
        Err(CarryError::AmbiguousOutput)
    );
}
