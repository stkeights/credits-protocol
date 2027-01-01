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

//! Round-trips every hybrid stealth message (`docs/QUANTUM_READINESS.md` item 9) through its wire
//! encoding with real ML-KEM ciphertexts and hybrid claim signatures, and checks that wrong-size
//! ciphertexts are refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use xcr_crypto::{
    MAX_STEALTH_OUT_CIPHERTEXT_BYTES, PublicKey, SignatureScheme, StealthKeypair,
    derive_stealth_output,
};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_wire_protocol::p2p::P2pMessage;
use xcr_wire_protocol::rpc::{
    MAX_STEALTH_CLAIM_V3_BYTES, MAX_STEALTH_MEMO_V3_BYTES, MAX_STEALTH_OUTPUT_V3_BYTES,
    NodeRpcRequest, NodeRpcResponse,
};
#[cfg(feature = "release-suite")]
use xcr_wire_protocol::rpc::{
    MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, StealthOutputWire, clamp_stealth_outputs_since_max_items,
};

#[allow(clippy::type_complexity)]
fn sample() -> (
    Address,
    [u8; 32],
    u8,
    Vec<u8>,
    [u8; 32],
    [u8; 32],
    Vec<u8>,
    Address,
) {
    let bob = StealthKeypair::from_seed(&[0x61; 32]);
    let (out, stealth_tweak) = derive_stealth_output(&bob.meta_address(), &[0x62; 32]).unwrap();
    let shared_secret = bob.scan_and_open(&out).unwrap();
    let account = Address::from_bytes([0x63; 32]);
    let sig = bob
        .sign_claim(
            &xcr_consensus::NetworkProfile::LocalDevnet.chain_domain(),
            &out.one_time_address,
            &account,
            &shared_secret,
        )
        .to_bytes();
    (
        out.one_time_address,
        out.ephemeral_pub,
        out.view_tag,
        out.kem_ciphertext,
        bob.meta_address().spend_pub,
        stealth_tweak,
        sig,
        account,
    )
}

fn claimant() -> PublicKey {
    PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32::from_bytes([0x64; 32]),
    }
}

#[test]
fn rpc_stealth_messages_round_trip() {
    let (ota, eph, vt, ct, spend_pub, stealth_tweak, sig, account) = sample();
    let requests = [
        NodeRpcRequest::AnnounceStealthOutput {
            one_time_address: ota,
            ephemeral_pub: eph,
            view_tag: vt,
            kem_ciphertext: ct.clone(),
        },
        NodeRpcRequest::AnnounceStealthOutputV2 {
            one_time_address: ota,
            ephemeral_pub: eph,
            view_tag: vt,
            encrypted_memo: vec![7; 20],
            kem_ciphertext: ct.clone(),
        },
        NodeRpcRequest::ClaimStealthUtxo {
            one_time_address: ota,
            claimant_account: account,
            claimant_pubkey: claimant(),
            spend_pub,
            stealth_tweak,
            claim_signature: sig.clone(),
        },
    ];
    for req in requests {
        assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));
    }

    let amount = Amount::from_credits(3).unwrap();
    let responses = [
        NodeRpcResponse::StealthOutputs {
            outputs: vec![(ota, amount, eph, vt, ct.clone()); 32],
        },
        NodeRpcResponse::StealthOutputsV2 {
            outputs: vec![(ota, amount, eph, vt, vec![1; 40], ct.clone()); 32],
        },
    ];
    for resp in responses {
        let bytes = resp.encode();
        // A full page of 32 hybrid outputs still fits one 64 KiB transport packet.
        assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
    }

    // A ciphertext of the wrong size is refused.
    let mut short = vec![8u8];
    short.extend_from_slice(ota.as_bytes());
    short.extend_from_slice(&eph);
    short.push(vt);
    short.extend_from_slice(&((ct.len() - 1) as u32).to_le_bytes());
    short.extend_from_slice(&ct[1..]);
    assert_eq!(NodeRpcRequest::decode(&short), None);
}

#[test]
fn p2p_stealth_messages_round_trip() {
    let (ota, eph, vt, ct, ..) = sample();
    let messages = [
        P2pMessage::GossipStealthOutput {
            one_time_address: ota,
            ephemeral_pub: eph,
            view_tag: vt,
            kem_ciphertext: ct.clone(),
        },
        P2pMessage::GossipStealthOutputV2 {
            one_time_address: ota,
            ephemeral_pub: eph,
            view_tag: vt,
            encrypted_memo: vec![9; 16],
            kem_ciphertext: ct.clone(),
        },
    ];
    for msg in messages {
        assert_eq!(P2pMessage::decode(&msg.encode()), Some(msg));
    }
    let mut short = vec![17u8];
    short.extend_from_slice(ota.as_bytes());
    short.extend_from_slice(&eph);
    short.push(vt);
    short.extend_from_slice(&10u32.to_le_bytes());
    short.extend_from_slice(&[0; 10]);
    assert_eq!(P2pMessage::decode(&short), None);
}

#[test]
fn stealth_directory_messages_round_trip() {
    let meta = StealthKeypair::from_seed(&[0x71; 32]).meta_address();
    let id = meta.id();
    for req in [
        NodeRpcRequest::PublishStealthAddress {
            meta_bytes: meta.to_bytes(),
        },
        NodeRpcRequest::LookupStealthAddress { id },
    ] {
        assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));
    }
    for resp in [
        NodeRpcResponse::StealthAddressPublished { id },
        NodeRpcResponse::StealthAddressLookup {
            id,
            meta_bytes: meta.to_bytes(),
        },
        NodeRpcResponse::StealthAddressLookup {
            id,
            meta_bytes: Vec::new(),
        },
    ] {
        assert_eq!(NodeRpcResponse::decode(&resp.encode()), Some(resp));
    }
    let req_msg = P2pMessage::RequestStealthAddress { id };
    assert_eq!(P2pMessage::decode(&req_msg.encode()), Some(req_msg));
    // Tag 22 (retired GossipStealthAddress) is refused on decode.
    let mut retired = vec![22u8];
    let mb = meta.to_bytes();
    retired.extend_from_slice(&(mb.len() as u32).to_le_bytes());
    retired.extend_from_slice(&mb);
    assert_eq!(P2pMessage::decode(&retired), None);
    // A truncated address is refused on the wire.
    let mut short = vec![65u8];
    short.extend_from_slice(&((mb.len() - 1) as u32).to_le_bytes());
    short.extend_from_slice(&mb[1..]);
    assert_eq!(NodeRpcRequest::decode(&short), None);
}

#[test]
fn rpc_stealth_v3_round_trip_and_hostile_bounds() {
    let bob = StealthKeypair::from_seed(&[0x81; 32]);
    let (out, ss) = derive_stealth_output(&bob.meta_address(), &[0x82; 32]).unwrap();
    let account = Address::from_bytes([0x83; 32]);
    let claim = bob.sign_claim(
        &xcr_consensus::NetworkProfile::LocalDevnet.chain_domain(),
        &out.one_time_address,
        &account,
        &ss,
    );

    let announce = NodeRpcRequest::AnnounceStealthOutputV3 {
        output_bytes: out.to_bytes(),
        encrypted_memo: vec![0x5A; 32],
    };
    let announce_wire = announce.encode();
    assert_eq!(announce_wire[0], 241);
    assert_eq!(announce_wire.len(), announce.encoded_size_hint());
    assert_eq!(NodeRpcRequest::decode(&announce_wire), Some(announce));
    assert_eq!(
        NodeRpcRequest::decode(&announce_wire[..announce_wire.len() - 1]),
        None
    );

    let claim_req = NodeRpcRequest::ClaimStealthUtxoV3 {
        one_time_address: out.one_time_address,
        claimant_account: account,
        claimant_pubkey: claimant(),
        claim_bytes: claim.to_bytes(),
    };
    let claim_wire = claim_req.encode();
    assert_eq!(claim_wire[0], 242);
    assert_eq!(claim_wire.len(), claim_req.encoded_size_hint());
    assert_eq!(NodeRpcRequest::decode(&claim_wire), Some(claim_req));
    assert_eq!(
        NodeRpcRequest::decode(&claim_wire[..claim_wire.len() - 1]),
        None
    );

    // Hostile: empty or oversized output_bytes on tag 241.
    for bad_len in [0usize, MAX_STEALTH_OUTPUT_V3_BYTES + 1] {
        let mut raw = vec![241u8];
        raw.extend_from_slice(&(bad_len as u32).to_le_bytes());
        raw.extend(std::iter::repeat_n(1u8, bad_len));
        raw.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(NodeRpcRequest::decode(&raw), None);
    }

    // Hostile: oversized encrypted_memo on tag 241.
    let mut bad_memo = vec![241u8];
    bad_memo.extend_from_slice(&1u32.to_le_bytes());
    bad_memo.push(3);
    bad_memo.extend_from_slice(&((MAX_STEALTH_MEMO_V3_BYTES + 1) as u32).to_le_bytes());
    bad_memo.extend(std::iter::repeat_n(2u8, MAX_STEALTH_MEMO_V3_BYTES + 1));
    assert_eq!(NodeRpcRequest::decode(&bad_memo), None);

    // Hostile: empty or oversized claim_bytes on tag 242.
    for bad_len in [0usize, MAX_STEALTH_CLAIM_V3_BYTES + 1] {
        let mut raw = vec![242u8];
        raw.extend_from_slice(out.one_time_address.as_bytes());
        raw.extend_from_slice(account.as_bytes());
        raw.push(SignatureScheme::HybridSchnorr25519MlDsa65 as u8);
        raw.extend_from_slice(&[0x64; 32]);
        raw.extend_from_slice(&(bad_len as u32).to_le_bytes());
        raw.extend(std::iter::repeat_n(1u8, bad_len));
        assert_eq!(NodeRpcRequest::decode(&raw), None);
    }

    // GetStealthOutputsV3 (243), GetStealthOutputsV3After (244), StealthOutputsV3 (147).
    let get_v3 = NodeRpcRequest::GetStealthOutputsV3;
    let get_v3_wire = get_v3.encode();
    assert_eq!(get_v3_wire, vec![243u8]);
    assert_eq!(get_v3_wire.len(), get_v3.encoded_size_hint());
    assert_eq!(NodeRpcRequest::decode(&get_v3_wire), Some(get_v3));

    let get_v3_after = NodeRpcRequest::GetStealthOutputsV3After { after: account };
    let get_v3_after_wire = get_v3_after.encode();
    assert_eq!(get_v3_after_wire[0], 244);
    assert_eq!(get_v3_after_wire.len(), get_v3_after.encoded_size_hint());
    assert_eq!(
        NodeRpcRequest::decode(&get_v3_after_wire),
        Some(get_v3_after)
    );
    assert_eq!(
        NodeRpcRequest::decode(&get_v3_after_wire[..get_v3_after_wire.len() - 1]),
        None
    );

    let record_v3 = (
        out.one_time_address,
        Amount::from_bits(42_000_000_000_000),
        out.ephemeral_pub,
        out.view_tag,
        vec![0x3C; MAX_STEALTH_MEMO_V3_BYTES],
        out.kem_ciphertext.clone(),
        out.janus_tag,
        vec![0x7E; 64],
    );
    let resp_v3 = NodeRpcResponse::StealthOutputsV3 {
        outputs: vec![record_v3.clone()],
    };
    let resp_v3_wire = resp_v3.encode();
    assert_eq!(resp_v3_wire[0], 147);
    assert_eq!(resp_v3_wire.len(), resp_v3.encoded_size_hint());
    assert_eq!(NodeRpcResponse::decode(&resp_v3_wire), Some(resp_v3));
    assert_eq!(
        NodeRpcResponse::decode(&resp_v3_wire[..resp_v3_wire.len() - 1]),
        None
    );

    // Hostile: 65 records on tag 147 exceeds STEALTH_OUTPUTS_PER_PAGE (64).
    let single_body = &resp_v3_wire[5..];
    let mut too_many = Vec::with_capacity(5 + single_body.len() * 65);
    too_many.push(147u8);
    too_many.extend_from_slice(&65u32.to_le_bytes());
    for _ in 0..65 {
        too_many.extend_from_slice(single_body);
    }
    assert_eq!(NodeRpcResponse::decode(&too_many), None);

    // Hostile: oversized encrypted_memo (MAX_STEALTH_MEMO_V3_BYTES + 1) on tag 147.
    let mut bad_v3_memo = vec![147u8];
    bad_v3_memo.extend_from_slice(&1u32.to_le_bytes());
    bad_v3_memo.extend_from_slice(out.one_time_address.as_bytes());
    bad_v3_memo.extend_from_slice(&1u128.to_le_bytes());
    bad_v3_memo.extend_from_slice(&out.ephemeral_pub);
    bad_v3_memo.push(out.view_tag);
    bad_v3_memo.extend_from_slice(&((MAX_STEALTH_MEMO_V3_BYTES + 1) as u32).to_le_bytes());
    bad_v3_memo.extend(std::iter::repeat_n(1u8, MAX_STEALTH_MEMO_V3_BYTES + 1));
    bad_v3_memo.extend_from_slice(&(out.kem_ciphertext.len() as u32).to_le_bytes());
    bad_v3_memo.extend_from_slice(&out.kem_ciphertext);
    bad_v3_memo.extend_from_slice(&out.janus_tag);
    bad_v3_memo.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(NodeRpcResponse::decode(&bad_v3_memo), None);

    // Hostile: oversized out_ciphertext on tag 147.
    let mut bad_out_ct = vec![147u8];
    bad_out_ct.extend_from_slice(&1u32.to_le_bytes());
    bad_out_ct.extend_from_slice(out.one_time_address.as_bytes());
    bad_out_ct.extend_from_slice(&1u128.to_le_bytes());
    bad_out_ct.extend_from_slice(&out.ephemeral_pub);
    bad_out_ct.push(out.view_tag);
    bad_out_ct.extend_from_slice(&0u32.to_le_bytes());
    bad_out_ct.extend_from_slice(&(out.kem_ciphertext.len() as u32).to_le_bytes());
    bad_out_ct.extend_from_slice(&out.kem_ciphertext);
    bad_out_ct.extend_from_slice(&out.janus_tag);
    bad_out_ct.extend_from_slice(&((MAX_STEALTH_OUT_CIPHERTEXT_BYTES + 1) as u32).to_le_bytes());
    bad_out_ct.extend(std::iter::repeat_n(
        2u8,
        MAX_STEALTH_OUT_CIPHERTEXT_BYTES + 1,
    ));
    assert_eq!(NodeRpcResponse::decode(&bad_out_ct), None);
}

#[cfg(feature = "release-suite")]
#[test]
fn rpc_stealth_outputs_since_round_trip_bounds_and_hostile_fuzz() {
    use xcr_wire_protocol::wire_test_kit::{
        XorShift, assert_never_panics, hostile_variants, length_bombs, mutations,
    };

    // Clamping helper bounds client `max_items` to <= 256.
    assert_eq!(clamp_stealth_outputs_since_max_items(0), 0);
    assert_eq!(clamp_stealth_outputs_since_max_items(1), 1);
    assert_eq!(
        clamp_stealth_outputs_since_max_items(MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE as u16),
        MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE
    );
    assert_eq!(
        clamp_stealth_outputs_since_max_items(MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE as u16 + 1),
        MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE
    );
    assert_eq!(
        clamp_stealth_outputs_since_max_items(u16::MAX),
        MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE
    );

    let reqs = [
        (
            NodeRpcRequest::GetStealthOutputsSince {
                from_seq: 0,
                view_tag_filter: None,
                max_items: 0,
            },
            12usize,
        ),
        (
            NodeRpcRequest::GetStealthOutputsSince {
                from_seq: 50_000,
                view_tag_filter: Some(0xAB),
                max_items: MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE as u16,
            },
            13usize,
        ),
        (
            NodeRpcRequest::GetStealthOutputsSince {
                from_seq: u64::MAX,
                view_tag_filter: Some(0xFF),
                max_items: u16::MAX,
            },
            13usize,
        ),
    ];

    let mut rng = XorShift::new(0x5345_5153_5445);
    for (req, expected_len) in reqs {
        let bytes = req.encode();
        assert_eq!(bytes[0], 246);
        assert_eq!(bytes.len(), expected_len);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));
        assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut trailed = bytes.clone();
        trailed.push(0);
        assert!(NodeRpcRequest::decode(&trailed).is_none());

        let cookie = NodeRpcRequest::WithCookie {
            cookie: [1, 2, 3, 4, 5, 6, 7, 8],
            inner: Box::new(req.clone()),
        };
        assert_eq!(NodeRpcRequest::decode(&cookie.encode()), Some(cookie));
        let admin = NodeRpcRequest::WithAdminToken {
            token: [0xbb; 32],
            inner: Box::new(req),
        };
        assert_eq!(NodeRpcRequest::decode(&admin.encode()), Some(admin));

        for m in mutations(&bytes) {
            if let Some(accepted) = NodeRpcRequest::decode(&m) {
                assert_eq!(accepted.encode(), m);
            }
        }
        let hostile = hostile_variants(&mut rng, &bytes, 200).chain(length_bombs(&bytes));
        assert_never_panics("GetStealthOutputsSince", hostile, NodeRpcRequest::decode);
    }

    // Invalid Option<u8> discriminant for `view_tag_filter` must be rejected.
    for bad_opt in [2u8, 3, 0x7f, 0xff] {
        let mut bad = vec![246u8];
        bad.extend_from_slice(&0u64.to_le_bytes());
        bad.push(bad_opt);
        bad.extend_from_slice(&64u16.to_le_bytes());
        assert_eq!(NodeRpcRequest::decode(&bad), None);
    }

    // Response roundtrip: empty, chronological page past 32,768 outputs, and exact 256-item cap.
    let bob = StealthKeypair::from_seed(&[0x91; 32]);
    let (out, _) = derive_stealth_output(&bob.meta_address(), &[0x92; 32]).unwrap();
    let item: StealthOutputWire = (
        out.one_time_address,
        Amount::from_bits(7_777_000_000_000),
        out.ephemeral_pub,
        out.view_tag,
        vec![0x3C; MAX_STEALTH_MEMO_V3_BYTES],
        out.kem_ciphertext.clone(),
        out.janus_tag,
        vec![0x7E; 64],
    );

    let empty_resp = NodeRpcResponse::StealthOutputsSince {
        outputs: Vec::new(),
        next_seq: 0,
        total_seq: 0,
        has_more: false,
    };
    let empty_wire = empty_resp.encode();
    assert_eq!(empty_wire[0], 149);
    assert_eq!(empty_wire.len(), 20);
    assert_eq!(empty_wire.len(), empty_resp.encoded_size_hint());
    assert_eq!(NodeRpcResponse::decode(&empty_wire), Some(empty_resp));

    let paged_resp = NodeRpcResponse::StealthOutputsSince {
        outputs: vec![item.clone(); 4],
        next_seq: 40_004,
        total_seq: 100_000,
        has_more: true,
    };
    let paged_wire = paged_resp.encode();
    assert_eq!(paged_wire[0], 149);
    assert_eq!(paged_wire.len(), paged_resp.encoded_size_hint());
    assert_eq!(NodeRpcResponse::decode(&paged_wire), Some(paged_resp));
    assert!(NodeRpcResponse::decode(&paged_wire[..paged_wire.len() - 1]).is_none());
    let mut trailed = paged_wire.clone();
    trailed.push(0);
    assert!(NodeRpcResponse::decode(&trailed).is_none());

    // Invalid `has_more` flag byte (2..=255) must be rejected.
    let mut bad_flag = paged_wire.clone();
    *bad_flag.last_mut().unwrap() = 2;
    assert_eq!(NodeRpcResponse::decode(&bad_flag), None);

    // Full 256-item page fits well inside MAX_FRAGMENTED_PACKET_BYTES and roundtrips cleanly.
    let full_page = NodeRpcResponse::StealthOutputsSince {
        outputs: vec![item.clone(); MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE],
        next_seq: 256,
        total_seq: 500_000,
        has_more: true,
    };
    let full_wire = full_page.encode();
    assert_eq!(full_wire[0], 149);
    assert_eq!(full_wire.len(), full_page.encoded_size_hint());
    assert!(full_wire.len() <= xcr_wire_protocol::MAX_FRAGMENTED_PACKET_BYTES);
    assert_eq!(NodeRpcResponse::decode(&full_wire), Some(full_page));

    // Hostile: 257 items exceeds MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE (256) even with full bytes.
    let one_wire = NodeRpcResponse::StealthOutputsSince {
        outputs: vec![item],
        next_seq: 1,
        total_seq: 1,
        has_more: false,
    }
    .encode();
    let single_item_bytes = &one_wire[3..one_wire.len() - 17];
    let mut over = Vec::with_capacity(
        3 + single_item_bytes.len() * (MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE + 1) + 17,
    );
    over.push(149u8);
    over.extend_from_slice(&((MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE + 1) as u16).to_le_bytes());
    for _ in 0..=MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE {
        over.extend_from_slice(single_item_bytes);
    }
    over.extend_from_slice(&257u64.to_le_bytes());
    over.extend_from_slice(&257u64.to_le_bytes());
    over.push(0);
    assert_eq!(NodeRpcResponse::decode(&over), None);

    // Hostile: forged u16::MAX count in a tiny packet never allocates or panics.
    let mut bomb = vec![149u8];
    bomb.extend_from_slice(&u16::MAX.to_le_bytes());
    bomb.extend_from_slice(&0u64.to_le_bytes());
    bomb.extend_from_slice(&0u64.to_le_bytes());
    bomb.push(1);
    assert_eq!(NodeRpcResponse::decode(&bomb), None);

    let hostile = hostile_variants(&mut rng, &paged_wire, 120).chain(length_bombs(&paged_wire));
    assert_never_panics("StealthOutputsSince", hostile, NodeRpcResponse::decode);
}
