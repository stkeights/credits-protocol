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

//! Freeze pins for closed-pool circuit / note / era digests.
//! Opening Mainnet deposits later must be flag-only — these bytes stay fixed.

use xcr_crypto::domain_hash;
use xcr_primitives::Hash32;
use xcr_stark::field::Fp;
use xcr_stark::{Air, StarkParams};
use xcr_stark_circuits::closed_pool_freeze::{
    CLEAN_ORIGIN_AIR_ID, HOLDER_SIGNAL_AIR_ID, NOTE_FORMAT_DOMAINS, POOL_LEGACY_SWEEP_AIR_ID,
    POOL_SPEND_AIR_ID, PQ_SOLVENCY_AIR_ID, pin_vector,
};
use xcr_stark_circuits::pool::{
    MAX_NOTE_ERA, MEMO_PADDED_BYTES, NF_DOMAIN, VALUE_BITS, global_position, nullifier_domain,
};
use xcr_stark_circuits::pool_air::{
    LegacySweepAir, LegacySweepStatement, SpendAir, SpendStatement,
};
use xcr_stark_circuits::{PQ_SOLVENCY_AIR_ID_NEXT, pq_reserves_digests_match_pins};

#[test]
fn closed_pool_circuit_ids_are_pinned() {
    let spend_air = SpendAir::new(SpendStatement {
        root: [Fp::ZERO; 4],
        era: 0,
        asset_id: Hash32::ZERO,
        nullifiers: Vec::new(),
        commitments: vec![[Fp::ONE; 4]],
        value_balance: 0,
        binding: [0u8; 32],
    })
    .expect("valid spend statement");
    let legacy_air = LegacySweepAir::new(LegacySweepStatement {
        root: [Fp::ZERO; 4],
        era: 0,
        owner: [Fp::ONE; 4],
        lk: [Fp::ONE; 4],
        nullifiers: vec![[Fp::new(2); 4]],
        commitments: vec![[Fp::ONE; 4]],
        value_balance: 1,
        binding: [0u8; 32],
    })
    .expect("valid legacy sweep statement");

    assert_eq!(spend_air.id(), "xcr-pool-spend-v1");
    assert_eq!(POOL_SPEND_AIR_ID, spend_air.id());
    assert_eq!(legacy_air.id(), "xcr-pool-legacy-sweep-v1");
    assert_eq!(POOL_LEGACY_SWEEP_AIR_ID, legacy_air.id());
    assert_eq!(CLEAN_ORIGIN_AIR_ID, "xcr-stark-clean-origin-v3");
    assert_eq!(HOLDER_SIGNAL_AIR_ID, "xcr-stark-holder-signal-v1");
    assert_eq!(PQ_SOLVENCY_AIR_ID, "XCR.STARK.PQ_SOLVENCY_RESERVES.V2");
    assert_eq!(PQ_SOLVENCY_AIR_ID_NEXT, "XCR.STARK.PQ_SOLVENCY_RESERVES.V3");
    assert!(pq_reserves_digests_match_pins());
}

#[test]
fn closed_pool_note_era_and_nullifier_pins_match_vector() {
    let pins: std::collections::BTreeMap<_, _> = pin_vector().into_iter().collect();
    assert_eq!(pins["ak_domain"], 1);
    assert_eq!(pins["nkc_domain"], 2);
    assert_eq!(pins["owner_domain"], 3);
    assert_eq!(pins["cm_domain"], 4);
    assert_eq!(pins["lk_domain"], 5);
    assert_eq!(pins["nf_domain"], 4_294_967_296);
    assert_eq!(pins["tree_depth"], 32);
    assert_eq!(pins["max_note_era"], 4_294_967_293);
    assert_eq!(pins["clean_nf_domain"], 0x434C_4E33);
    assert_eq!(pins["signal_nf_domain"], 0x5349_4733);
    assert_eq!(pins["era0_pos0"], 0);
    assert_eq!(pins["era1_pos0"], 4_294_967_296);
    assert_eq!(pins["nf_domain_era0"], 4_294_967_296);
    assert_eq!(pins["nf_domain_era1"], 8_589_934_592);
    assert!(pins["clean_nf_domain"] < NF_DOMAIN);
    assert!(pins["signal_nf_domain"] < NF_DOMAIN);
    assert_eq!(VALUE_BITS, 60);
    assert_eq!(MEMO_PADDED_BYTES, 512);
    assert_eq!(
        StarkParams::DEFAULT,
        StarkParams {
            blowup: 32,
            queries: 36,
            grinding_bits: 20,
            fri_arity: 8,
            remainder_degree: 16,
        }
    );

    assert!(nullifier_domain(global_position(MAX_NOTE_ERA, u32::MAX)).is_some());
    assert!(nullifier_domain(global_position(MAX_NOTE_ERA + 1, 0)).is_none());
}

#[test]
fn closed_pool_note_format_domains_hash_stably() {
    const GOLDEN: &[(&str, &str)] = &[
        (
            "XCR.POOL.NOTE.R.V1",
            "825e154ffddfecb84ff0d9febd06cd55d27a92adaa7c2fdcc516ea5deb70bc9c",
        ),
        (
            "XCR.POOL.NOTE.KEM.V1",
            "5978897407787ce5e2a8bf94d9445d6ba1f1515ed555a30ec81198d933ea420d",
        ),
        (
            "XCR.POOL.NOTE.ENC.V1",
            "f4b2b333bc924bd3b930a176fb139cbbc58943214d29ba2ac96270a1bc5117a6",
        ),
        (
            "XCR.POOL.NOTE.MAC.V1",
            "d8330d6207830c5c9c085df3ae25d094fbc054629791f4944d52442c84265097",
        ),
        (
            "XCR.POOL.NOTE.VIEWTAG.V1",
            "8b055996d331d46c0dc9178322a6a9ba5d096f8f9fc19abaf9fbc67d1f335063",
        ),
        (
            "XCR.POOL.NOTE.CHEAPKEX.V1",
            "03f93a122668443c998f4fd03f097280c71e7637b60b7e8fd52ceb9eb003f324",
        ),
        (
            "XCR.POOL.TX.ID.V2",
            "430fd3eb37bf19738c00449353c1e840498659a960f273f01bcdca46b3a3dc15",
        ),
        (
            "XCR.POOL.TX.BINDING.V2",
            "cb9970065ab2d6e0ba0869771d80d88fcff503bbcc89d5c1fbe6c36176f03346",
        ),
        (
            "XCR.POOL.NULLIFIER.KEY.V1",
            "b91af983fa03f307ddd7a4b09c939fe06e006583d4c685094de16629bcd21404",
        ),
    ];
    assert_eq!(NOTE_FORMAT_DOMAINS.len(), GOLDEN.len());
    for (&domain, &(expected_domain, expected_hex)) in NOTE_FORMAT_DOMAINS.iter().zip(GOLDEN) {
        assert_eq!(domain, expected_domain);
        let dig = domain_hash(domain, &[b"closed-pool-freeze"]);
        assert_eq!(dig.to_hex(), expected_hex, "{domain}");
    }
}

#[test]
fn encrypted_note_reserves_view_tag_byte() {
    use xcr_stark_circuits::pool::{SpendingKey, create_note};
    use xcr_stark_circuits::pool_tx::{note_bytes, note_from_bytes};

    let bob = SpendingKey::from_seed(&[0x18; 32]);
    let (_note, enc) = create_note(&bob.address(), 7, b"tag", &[9; 32]).expect("note");
    assert!(
        enc.pq_view_tag,
        "create_note emits V3 PQ-hardened view tag by default"
    );
    let bytes = note_bytes(&enc);
    // cm (32) ‖ view_tag (1) …
    assert_eq!(bytes[32], enc.view_tag);
    let parsed = note_from_bytes(&bytes).expect("round-trip");
    assert_eq!(parsed.view_tag, enc.view_tag);
    assert_eq!(parsed, enc);

    let mut tagged = enc.clone();
    tagged.view_tag = 0xA5;
    let tagged_bytes = note_bytes(&tagged);
    assert_eq!(tagged_bytes[32], 0xA5);
    assert_eq!(
        note_from_bytes(&tagged_bytes).expect("tagged").view_tag,
        0xA5
    );
}

#[test]
fn wave3a_privacy_and_overflow_invariants_hold() {
    use xcr_stark_circuits::association_set_proof::{CleanSet, MAX_CLEAN_SET_BYTES};
    use xcr_stark_circuits::pool::{
        NOTE_PLAINTEXT_BYTES, NoteTree, NoteTreeError, SpendingKey, create_note, create_note_v3,
    };
    use xcr_stark_circuits::pool_air::spend_trace;
    use xcr_stark_circuits::pool_tx::{
        PoolTxEnvelope, address_from_uri, address_to_uri, note_bytes, note_from_bytes,
    };

    // 1. Checked NoteTree overflow (never silently wraps):
    let mut tiny = NoteTree::with_depth(1);
    assert_eq!(tiny.append([Fp::ONE; 4]), Ok(0));
    assert_eq!(tiny.append([Fp::new(2); 4]), Ok(1));
    assert_eq!(
        tiny.append([Fp::new(3); 4]),
        Err(NoteTreeError::TreeFull {
            depth: 1,
            capacity: 2
        })
    );

    // 2. MAX_CLEAN_SET_BYTES DoS cap:
    let oversized = vec![0u8; MAX_CLEAN_SET_BYTES + 1];
    assert!(CleanSet::from_bytes(&oversized).is_none());

    // 3. Fixed-size memo padding hides memo length:
    let bob = SpendingKey::from_seed(&[0x33; 32]);
    let (_, e0) = create_note(&bob.address(), 1, b"", &[1; 32]).unwrap();
    let (_, e1) = create_note(&bob.address(), 1, b"short", &[2; 32]).unwrap();
    let (_, e2) = create_note(&bob.address(), 1, &[0xAB; 512], &[3; 32]).unwrap();
    assert_eq!(e0.payload.len(), NOTE_PLAINTEXT_BYTES);
    assert_eq!(e1.payload.len(), NOTE_PLAINTEXT_BYTES);
    assert_eq!(e2.payload.len(), NOTE_PLAINTEXT_BYTES);

    // 4. Diversified addresses are unlinkable (distinct owner, kem_ek, scan_pub), round-trip via
    //    URI, and decrypt cleanly via decrypt_diversified:
    let d1 = [0x11u8; 16];
    let d2 = [0x22u8; 16];
    let base_tagged = bob.tagged_address();
    let a1 = bob.diversified_address(d1);
    let a2 = bob.diversified_address(d2);
    assert_ne!(a1.owner, bob.owner());
    assert_ne!(a1.owner, a2.owner);
    assert_ne!(a1.kem_ek, base_tagged.kem_ek);
    assert_ne!(a1.kem_ek, a2.kem_ek);
    assert_ne!(a1.scan_pub, base_tagged.scan_pub);
    assert_ne!(a1.scan_pub, a2.scan_pub);
    assert_eq!(address_from_uri(&address_to_uri(&a1)), Some(a1.clone()));
    let (dn, de) = create_note(&a1, 55, b"div", &[4; 32]).unwrap();
    assert_eq!(dn.diversifier, d1);
    let ivk = bob.incoming_viewing_key();
    assert_eq!(ivk.decrypt(&de), None);
    assert_eq!(ivk.decrypt_diversified(&de, &d1), Some(dn));
    assert_eq!(ivk.decrypt_diversified(&de, &d2), None);

    // 5. V3 PQ combined view tag + scan_hint + out_ciphertext:
    let (n3, e3) = create_note_v3(
        &bob.tagged_address(),
        99,
        b"pq-v3",
        &[5; 32],
        [0xDE, 0xAD, 0xBE, 0xEF],
        vec![7, 8, 9],
    )
    .unwrap();
    assert!(e3.pq_view_tag);
    let w3 = note_bytes(&e3);
    let p3 = note_from_bytes(&w3).unwrap();
    assert_eq!(p3, e3);
    assert_eq!(ivk.decrypt_with_stats(&p3), (Some(n3), true));
    let mut bad_hint = p3.clone();
    bad_hint.scan_hint[0] ^= 1;
    assert_eq!(ivk.decrypt(&bad_hint), None);
    let mut bad_ovk = p3.clone();
    bad_ovk.out_ciphertext[0] ^= 1;
    assert_eq!(ivk.decrypt(&bad_ovk), None);

    // 6. PoolTxEnvelope action count validation:
    for c in [2, 4, 8, 16] {
        assert!(PoolTxEnvelope::is_valid_action_count(c));
    }
    for c in [0, 1, 3, 5, 15, 17, 32] {
        assert!(!PoolTxEnvelope::is_valid_action_count(c));
    }

    // 7. Non-native asset_id / custom script_root rejected by SpendAir prover:
    let (mut custom, _) = create_note(&bob.address(), 10, b"", &[6; 32]).unwrap();
    custom.asset_id[0] = 1;
    assert!(spend_trace([Fp::ZERO; 4], &[], &[custom], [0; 32]).is_err());
    let (mut scripted, _) = create_note(&bob.address(), 10, b"", &[7; 32]).unwrap();
    scripted.script_root[0] = 1;
    assert!(spend_trace([Fp::ZERO; 4], &[], &[scripted], [0; 32]).is_err());
}
