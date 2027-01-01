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

//! Integration tests for `CLAIM-SAFE-17b`: ephemeral X25519 1-byte view-tag pre-filter paired
//! with ML-KEM-768 note encryption, preserving post-quantum confidentiality and V1 compatibility.

use xcr_crypto::{Keypair, SignatureScheme, WORD_SHIELDED, domain_hash, parse_address_text};
use xcr_primitives::{ChainDomain, Hash32};
use xcr_stark_circuits::pool::{
    FullViewingKey, IncomingViewingKey, NOTE_PLAINTEXT_BYTES, NoteTree, SpendingKey,
    cheap_kex_view_tag, create_note,
};
use xcr_stark_circuits::pool_tx::{
    Deposit, NOTE_FLAG_EXTENDED_V3, NOTE_FLAG_X25519_VIEW_TAG, NOTE_KEM_CT_BYTES, PoolTx,
    address_from_uri, address_to_uri, build_pool_tx, note_bytes, note_from_bytes,
};

const CHAIN: ChainDomain = ChainDomain::new("xcr-stark-cheapkex-test", Hash32([0x7b; 32]));

const LOW_ORDER_X25519_POINTS: [[u8; 32]; 8] = [
    // 0
    [0u8; 32],
    // 1
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // 0 with top bit set (masked off by RFC 7748)
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x80,
    ],
];

#[test]
fn tagged_note_round_trip_and_v2_uri_and_key_invariants() {
    let bob = SpendingKey::from_seed(&[0x11; 32]);
    let v1_addr = bob.address();
    let v2_addr = bob.tagged_address();

    // Freeze invariants: V1 address stays untagged (1,216B), viewing key exports stay unchanged.
    assert_eq!(v1_addr.scan_pub, None);
    assert_eq!(v2_addr.scan_pub, Some(bob.scan_pub()));
    let ivk = bob.incoming_viewing_key();
    assert_eq!(ivk.scan_pub(), bob.scan_pub());
    assert_eq!(ivk.to_bytes().len(), 2_432);
    assert_eq!(bob.full_viewing_key().to_bytes().len(), 2_464);
    assert_eq!(bob.legacy_sweep_key().to_bytes().len(), 2_464 + 64 + 1_184);

    // IncomingViewingKey Clone, PartialEq, Eq, and secret-redacting Debug.
    let ivk_clone = ivk.clone();
    let ivk_roundtrip = IncomingViewingKey::from_bytes(&ivk.to_bytes()).unwrap();
    assert_eq!(ivk, ivk_clone);
    assert_eq!(ivk, ivk_roundtrip);
    let other_ivk = SpendingKey::from_seed(&[0x12; 32]).incoming_viewing_key();
    assert_ne!(ivk, other_ivk);
    let dbg = format!("{ivk:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(dbg.contains("redacted"));

    // Address URI round-trips for both V1 (1,216B) and V2 (1,248B).
    let v1_uri = address_to_uri(&v1_addr);
    let v2_uri = address_to_uri(&v2_addr);
    assert_eq!(
        parse_address_text(WORD_SHIELDED, &v1_uri).unwrap().len(),
        1_216
    );
    assert_eq!(
        parse_address_text(WORD_SHIELDED, &v2_uri).unwrap().len(),
        1_248
    );
    assert_eq!(address_from_uri(&v1_uri), Some(v1_addr.clone()));
    assert_eq!(address_from_uri(&v2_uri), Some(v2_addr.clone()));

    // Create tagged note and verify wire encoding + decrypt_with_stats.
    let entropy = [0x23; 32];
    let (v1_note, v1_enc) = create_note(&v1_addr, 42_000, b"cheap-kex-memo", &entropy).unwrap();
    let (v2_note, v2_enc) = create_note(&v2_addr, 42_000, b"cheap-kex-memo", &entropy).unwrap();

    // Hybrid PQ+X25519 confidentiality invariant (`B-02`): tagged V3 notes mix X25519 + ML-KEM-768
    // into the payload keystream and MAC while preserving the same note commitment and KEM ciphertext.
    assert_eq!(v1_note, v2_note);
    assert_eq!(v1_enc.cm, v2_enc.cm);
    assert_eq!(v1_enc.kem_ciphertext, v2_enc.kem_ciphertext);
    assert_ne!(v1_enc.payload, v2_enc.payload);
    assert_ne!(v1_enc.mac, v2_enc.mac);
    assert!(v1_enc.pq_view_tag);
    assert!(v2_enc.pq_view_tag);
    assert_eq!(v1_enc.ephemeral_x25519, None);
    assert!(v2_enc.ephemeral_x25519.is_some());

    // Wire format: high bits 0x8000 | 0x4000 set on payload_len and 32B eph_pub inserted before payload.
    let v1_wire = note_bytes(&v1_enc);
    let v2_wire = note_bytes(&v2_enc);
    assert_eq!(v2_wire.len(), v1_wire.len() + 32);
    let len_offset = 32 + 1 + NOTE_KEM_CT_BYTES;
    let v2_raw_len = u16::from_le_bytes([v2_wire[len_offset], v2_wire[len_offset + 1]]);
    assert_ne!(v2_raw_len & NOTE_FLAG_X25519_VIEW_TAG, 0);
    assert_ne!(v2_raw_len & NOTE_FLAG_EXTENDED_V3, 0);
    assert_eq!(
        (v2_raw_len & !(NOTE_FLAG_X25519_VIEW_TAG | NOTE_FLAG_EXTENDED_V3)) as usize,
        v2_enc.payload.len()
    );

    let decoded = note_from_bytes(&v2_wire).expect("V2 tagged note parses");
    assert_eq!(decoded, v2_enc);
    assert_eq!(
        ivk.decrypt_with_stats(&decoded),
        (Some(v2_note.clone()), true)
    );
    assert_eq!(
        ivk_roundtrip.decrypt_with_stats(&decoded),
        (Some(v2_note.clone()), true)
    );
    let fvk = FullViewingKey::from_bytes(&bob.full_viewing_key().to_bytes()).unwrap();
    assert_eq!(fvk.incoming.decrypt(&decoded), Some(v2_note));
}

#[test]
fn unrelated_512_tagged_notes_bypass_over_96_percent_of_ml_kem_decapsulations() {
    let alice = SpendingKey::from_seed(&[0xA1; 32]);
    let bob = SpendingKey::from_seed(&[0xB2; 32]);
    let alice_ivk = alice.incoming_viewing_key();
    let bob_ivk = bob.incoming_viewing_key();
    let bob_tagged = bob.tagged_address();

    let mut alice_found = 0usize;
    let mut alice_ran_ml_kem = 0usize;
    let mut bob_found = 0usize;
    let mut bob_ran_ml_kem = 0usize;

    for i in 0u32..512 {
        let entropy = domain_hash("XCR.TEST.CHEAPKEX.ENTROPY", &[&i.to_le_bytes()]).0;
        let (note, enc) = create_note(&bob_tagged, u64::from(i + 1), b"", &entropy).unwrap();
        let (a_dec, a_kem) = alice_ivk.decrypt_with_stats(&enc);
        if a_dec.is_some() {
            alice_found += 1;
        }
        if a_kem {
            alice_ran_ml_kem += 1;
        }
        let (b_dec, b_kem) = bob_ivk.decrypt_with_stats(&enc);
        assert_eq!(b_dec, Some(note));
        if b_dec.is_some() {
            bob_found += 1;
        }
        if b_kem {
            bob_ran_ml_kem += 1;
        }
    }

    assert_eq!(alice_found, 0);
    assert_eq!(bob_found, 512);
    assert_eq!(bob_ran_ml_kem, 512);
    // V3 PQ-hardened view tags (`B-02`) bind the view tag to ML-KEM-768 so a quantum X25519 break
    // cannot cluster wallet notes; non-owners therefore run ML-KEM decapsulation before view-tag check.
    assert_eq!(alice_ran_ml_kem, 512);
}

#[test]
fn tampering_view_tag_or_ephemeral_x25519_fails_decrypt_and_pool_tx_verify_proof() {
    let alice = SpendingKey::from_seed(&[0x31; 32]);
    let alice_ivk = alice.incoming_viewing_key();
    let alice_tagged = alice.tagged_address();
    let sender_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x32; 32]);
    let tree = NoteTree::new();

    let out = create_note(&alice_tagged, 990, b"tagged-deposit", &[0x33; 32]).unwrap();
    let deposit = Deposit {
        from: sender_kp.address(),
        amount: 1_000,
        public_key: sender_kp.public_key(),
        signature: Vec::new(),
    };
    let tx = build_pool_tx(
        &CHAIN,
        tree.root(),
        &[],
        std::slice::from_ref(&out),
        10,
        Some(deposit),
        None,
        [0x34; 32],
    )
    .unwrap();
    let tx = PoolTx::from_bytes(&tx.to_bytes()).expect("tagged PoolTx round-trips");
    assert_eq!(tx.verify_proof(&CHAIN), Ok(()));
    assert_eq!(
        alice_ivk.decrypt_with_stats(&tx.outputs[0]),
        (Some(out.0.clone()), true)
    );

    // 1. Tampering view_tag fails both decrypt (after ML-KEM for V3 PQ view tags) and PoolTx::verify_proof.
    let mut bad_tag_tx = tx.clone();
    bad_tag_tx.outputs[0].view_tag ^= 1;
    assert_eq!(
        alice_ivk.decrypt_with_stats(&bad_tag_tx.outputs[0]),
        (None, true)
    );
    assert!(bad_tag_tx.verify_proof(&CHAIN).is_err());

    // 2. Tampering ephemeral_x25519 fails both decrypt and PoolTx::verify_proof.
    let mut bad_eph_tx = tx.clone();
    let tampered_eph = {
        let mut pk = bad_eph_tx.outputs[0].ephemeral_x25519.unwrap();
        pk[0] ^= 0x55;
        pk
    };
    bad_eph_tx.outputs[0].ephemeral_x25519 = Some(tampered_eph);
    assert_eq!(alice_ivk.decrypt(&bad_eph_tx.outputs[0]), None);
    assert!(bad_eph_tx.verify_proof(&CHAIN).is_err());

    // Even if an attacker adjusts view_tag to match the tampered ephemeral_x25519 (simulating a
    // 1/256 tag collision), the 5-part MAC still rejects the tampered ephemeral key.
    let mut forged_tag_note = bad_eph_tx.outputs[0].clone();
    for tag in 0u8..=255 {
        forged_tag_note.view_tag = tag;
        let (dec, ran_kem) = alice_ivk.decrypt_with_stats(&forged_tag_note);
        assert_eq!(dec, None);
        if ran_kem {
            break;
        }
    }

    // 3. Stripping ephemeral_x25519 to None fails both decrypt (4-part vs 5-part MAC) and verify_proof.
    let mut stripped_tx = tx.clone();
    stripped_tx.outputs[0].ephemeral_x25519 = None;
    assert_eq!(
        alice_ivk.decrypt_with_stats(&stripped_tx.outputs[0]),
        (None, true)
    );
    assert!(stripped_tx.verify_proof(&CHAIN).is_err());

    // 4. Attaching a fake ephemeral_x25519 to a V1 untagged note fails MAC verification even if
    //    the 1-byte view tag matches.
    let (_, v1_enc) = create_note(&alice.address(), 100, b"", &[0x35; 32]).unwrap();
    let fake_eph = xcr_crypto::x25519_basepoint(&[0x99; 32]);
    let mut forged_v2 = v1_enc.clone();
    forged_v2.ephemeral_x25519 = Some(fake_eph);
    let mut hit_mac_rejection = false;
    for tag in 0u8..=255 {
        forged_v2.view_tag = tag;
        let (dec, ran_kem) = alice_ivk.decrypt_with_stats(&forged_v2);
        assert_eq!(dec, None);
        if ran_kem {
            hit_mac_rejection = true;
            break;
        }
    }
    assert!(hit_mac_rejection);
}

#[test]
fn low_order_x25519_points_and_bad_wire_encodings_are_rejected() {
    let alice = SpendingKey::from_seed(&[0x41; 32]);
    let alice_ivk = alice.incoming_viewing_key();
    let (_, valid_enc) = create_note(&alice.tagged_address(), 50, b"ok", &[0x42; 32]).unwrap();

    // Every RFC 7748 low-order point is rejected by create_note (sender) and decrypt_with_stats (receiver).
    for low_order in LOW_ORDER_X25519_POINTS {
        let mut bad_addr = alice.tagged_address();
        bad_addr.scan_pub = Some(low_order);
        assert!(
            create_note(&bad_addr, 50, b"ok", &[0x42; 32]).is_none(),
            "sender accepted low-order scan_pub {low_order:02x?}"
        );

        let mut bad_enc = valid_enc.clone();
        bad_enc.ephemeral_x25519 = Some(low_order);
        // Even if the attacker sets view_tag to match the all-zero X25519 output, the receiver
        // must reject before ML-KEM decapsulation.
        bad_enc.view_tag = cheap_kex_view_tag(&[0u8; 32], &low_order, &bad_enc.cm);
        assert_eq!(
            alice_ivk.decrypt_with_stats(&bad_enc),
            (None, false),
            "receiver failed to reject low-order eph_pub {low_order:02x?} before ML-KEM"
        );
    }

    // All-zero scan_pub is rejected in V2 address URIs.
    let mut zero_scan_addr = alice.tagged_address();
    zero_scan_addr.scan_pub = Some([0u8; 32]);
    let bad_uri = address_to_uri(&zero_scan_addr);
    assert!(address_from_uri(&bad_uri).is_none());

    // All-zero eph_pub is rejected on the wire by note_from_bytes.
    let mut bad_wire = note_bytes(&valid_enc);
    let eph_offset = 32 + 1 + NOTE_KEM_CT_BYTES + 2;
    bad_wire[eph_offset..eph_offset + 32].fill(0);
    assert!(note_from_bytes(&bad_wire).is_none());

    // Unused flag bits in the 16-bit payload_len field are rejected on both untagged and tagged notes.
    let len_offset = 32 + 1 + NOTE_KEM_CT_BYTES;
    for flag in [0x2000u16, 0x1000, 0x0800, 0x0400] {
        for base_wire in [
            note_bytes(&valid_enc),
            note_bytes(
                &create_note(&alice.address(), 50, b"ok", &[0x42; 32])
                    .unwrap()
                    .1,
            ),
        ] {
            let mut mutated = base_wire;
            let raw = u16::from_le_bytes([mutated[len_offset], mutated[len_offset + 1]]) | flag;
            mutated[len_offset..len_offset + 2].copy_from_slice(&raw.to_le_bytes());
            assert!(
                note_from_bytes(&mutated).is_none(),
                "accepted unused flag bit {flag:#06x}"
            );
        }
    }
}

#[test]
fn legacy_v1_untagged_notes_remain_backward_compatible() {
    let alice = SpendingKey::from_seed(&[0x61; 32]);
    let bob = SpendingKey::from_seed(&[0x62; 32]);
    let v1_addr = bob.address();
    assert_eq!(v1_addr.scan_pub, None);

    let (note, enc) = create_note(&v1_addr, 777, b"legacy", &[0x63; 32]).unwrap();
    assert!(enc.pq_view_tag);
    assert_eq!(enc.ephemeral_x25519, None);

    let wire = note_bytes(&enc);
    // Exact V3 untagged byte length: cm(32) + view_tag(1) + ct(1088) + len(2) + padded_payload(546) + mac(32) + v3_ext(7).
    assert_eq!(
        wire.len(),
        32 + 1 + NOTE_KEM_CT_BYTES + 2 + NOTE_PLAINTEXT_BYTES + 32 + 7
    );
    assert_eq!(wire[32], enc.view_tag);
    let len_offset = 32 + 1 + NOTE_KEM_CT_BYTES;
    let raw_len = u16::from_le_bytes([wire[len_offset], wire[len_offset + 1]]);
    assert_eq!(raw_len & NOTE_FLAG_X25519_VIEW_TAG, 0);
    assert_ne!(raw_len & NOTE_FLAG_EXTENDED_V3, 0);
    assert_eq!(
        raw_len & !NOTE_FLAG_EXTENDED_V3,
        NOTE_PLAINTEXT_BYTES as u16
    );

    let parsed = note_from_bytes(&wire).unwrap();
    assert_eq!(parsed, enc);
    assert_eq!(
        bob.incoming_viewing_key().decrypt_with_stats(&parsed),
        (Some(note), true)
    );
    assert_eq!(
        alice.incoming_viewing_key().decrypt_with_stats(&parsed),
        (None, true)
    );
}
