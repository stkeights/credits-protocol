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

//! Frozen canonical hex golden vectors (decode(encode(x)) == x AND
//! encode(decode(hex)) == hex) covering non-table wire codecs in xcr-wire-protocol:
//! WireFrame (XCR1), Xq02Header (XQ02), XQF2/XQF3/XQC1/XQR1, XCRR TLV,
//! XCRRAA01, XCRCWW01, alt_wire (XAL1/XRF1/XDTN/XLB1), discovery_wire
//! (XCL1/XCL2/XDR1), cold_sign_wire (SponsoredFeeVoucherWire), and shred (Shred).

#![cfg(feature = "std")]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_consensus::{SealCertificate, SealPrecommit};
use xcr_crypto::{Keypair, PublicKey, SignatureScheme, x25519_basepoint};
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_wire_protocol::alt_wire::{
    AltLinkEnvelope, DEFAULT_DTN_TTL_SECS, DtnBundle, LoopbackEndpoint, LoopbackMessage,
    TransportLocator, decode_radio_fragment, encode_radio_fragment,
};
use xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire;
use xcr_wire_protocol::discovery_wire::{
    LanRendezvousFrame, SignedLanRendezvousFrame, decode_dht_routers, encode_dht_routers,
};
use xcr_wire_protocol::frame::{ChannelTag, WireFrame};
use xcr_wire_protocol::p2p::{
    DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS, SealHeader, SealReserves, SyncEpochWorkWitness,
    SyncItem, decode_convergence_witnesses, decode_release_authority_anchors,
    encode_convergence_witnesses, encode_release_authority_anchors,
    encode_rpo_committee_root_ext_tlv, extract_rpo_committee_root_ext,
};
use xcr_wire_protocol::release_wire::PRE_SUNSET_ROTATION_EXT_MAGIC;
use xcr_wire_protocol::shred::{self, Shred};
use xcr_wire_protocol::transport_frame::{
    FragmentCookies, FragmentHeader, Xq02Header, decode_cookie_reply, decode_cookie_request,
    encode_cookie_reply, encode_cookie_request, encode_xqf2_fragment, encode_xqf3_fragment,
    parse_fragment, verify_authenticated_fragment,
};

#[test]
fn frozen_golden_hex_wire_frame_and_xq02() {
    let frame = WireFrame {
        channel: ChannelTag::P2pEncryptedMesh,
        payload: b"xcr-mainnet-2027".to_vec(),
    };
    const EXPECTED_XCR1: &str =
        "584352310209100000007863722d6d61696e6e65742d323032372e728f250c1152cd";
    let frame_wire = frame.try_encode().expect("WireFrame try_encode");
    assert_eq!(hex_encode(&frame_wire), EXPECTED_XCR1);
    let raw = hex_decode(EXPECTED_XCR1).unwrap();
    let dec = WireFrame::decode(&raw).unwrap();
    assert_eq!(dec, frame);
    assert_eq!(hex_encode(&dec.try_encode().unwrap()), EXPECTED_XCR1);

    let xq02 = Xq02Header {
        connection_id: 0x0102_0304_0506_0708,
        packet_number: 42,
        frame,
    };
    const EXPECTED_XQ02: &str = concat!(
        "585130320108070605040302012a00000000000000584352310209100000007863722d6d61696e6e",
        "65742d323032372e728f250c1152cd",
    );
    let xq02_wire = xq02.try_encode().expect("Xq02Header try_encode");
    assert_eq!(hex_encode(&xq02_wire), EXPECTED_XQ02);
    let raw_xq = hex_decode(EXPECTED_XQ02).unwrap();
    let dec_xq = Xq02Header::decode(&raw_xq).unwrap();
    assert_eq!(dec_xq, xq02);
    assert_eq!(hex_encode(&dec_xq.try_encode().unwrap()), EXPECTED_XQ02);
}

#[test]
fn frozen_golden_hex_xqf2_xqf3_xqc1_xqr1() {
    let cookies = FragmentCookies {
        echo: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        ret: [0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01],
    };
    const EXPECTED_XQF2: &str =
        "58514632112233445566778899aabbccddeeff01080706050403020101000200787166322d7461696c";
    let xqf2 = encode_xqf2_fragment(cookies, 0x0102_0304_0506_0708, 1, 2, b"xqf2-tail")
        .expect("encode xqf2");
    assert_eq!(hex_encode(&xqf2), EXPECTED_XQF2);
    let raw_xqf2 = hex_decode(EXPECTED_XQF2).unwrap();
    let hdr = FragmentHeader::parse(&raw_xqf2).unwrap();
    assert_eq!(hdr.cookies, cookies);
    assert_eq!(hdr.index, 1u16);
    let p2 = parse_fragment(&raw_xqf2).unwrap();
    assert!(!p2.is_authenticated);
    assert_eq!(
        hex_encode(
            &encode_xqf2_fragment(p2.cookies, p2.message_id, p2.index, p2.count, p2.chunk).unwrap()
        ),
        EXPECTED_XQF2
    );

    let frag_key = [0x5au8; 32];
    const EXPECTED_XQF3: &str =
        "585146333633cebe3225a3570c88dc2fb6781f77080706050403020101000200787166332d61757468";
    let xqf3 = encode_xqf3_fragment(&frag_key, 0x0102_0304_0506_0708, 1, 2, b"xqf3-auth")
        .expect("encode xqf3");
    assert_eq!(hex_encode(&xqf3), EXPECTED_XQF3);
    let raw_xqf3 = hex_decode(EXPECTED_XQF3).unwrap();
    assert!(verify_authenticated_fragment(&raw_xqf3, &frag_key));
    let p3 = parse_fragment(&raw_xqf3).unwrap();
    assert!(p3.is_authenticated);
    assert_eq!(
        hex_encode(
            &encode_xqf3_fragment(&frag_key, p3.message_id, p3.index, p3.count, p3.chunk).unwrap()
        ),
        EXPECTED_XQF3
    );

    let req_cookie = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let xqc1 = encode_cookie_request(req_cookie);
    // XQC1 is fixed 1,200 bytes: 4-byte magic + 8-byte cookie + 1,188 zero-pad bytes.
    const EXPECTED_XQC1_PREFIX: &str = "58514331102030405060708000000000";
    assert_eq!(xqc1.len(), 1_200);
    assert_eq!(hex_encode(&xqc1[..16]), EXPECTED_XQC1_PREFIX);
    assert!(xqc1[12..].iter().all(|&b| b == 0));
    let mut raw_xqc1 = hex_decode(EXPECTED_XQC1_PREFIX).unwrap();
    raw_xqc1.resize(1_200, 0);
    let dec_c = decode_cookie_request(&raw_xqc1).unwrap();
    assert_eq!(dec_c, req_cookie);
    assert_eq!(encode_cookie_request(dec_c), raw_xqc1);

    let echo = [0xaa; 8];
    let issued = [0xbb; 8];
    const EXPECTED_XQR1: &str = "58515231aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb";
    let xqr1 = encode_cookie_reply(echo, issued);
    assert_eq!(hex_encode(&xqr1), EXPECTED_XQR1);
    let raw_xqr1 = hex_decode(EXPECTED_XQR1).unwrap();
    let (dec_echo, dec_issued) = decode_cookie_reply(&raw_xqr1).unwrap();
    assert_eq!((dec_echo, dec_issued), (echo, issued));
    assert_eq!(
        hex_encode(&encode_cookie_reply(dec_echo, dec_issued)),
        EXPECTED_XQR1
    );
}

#[test]
fn frozen_golden_hex_xcrr_xcrraa01_xcrcww01() {
    // 1. XCRR TLV (40 bytes).
    let root = Hash32([0x42; 32]);
    const EXPECTED_XCRR: &str =
        "58435252200000004242424242424242424242424242424242424242424242424242424242424242";
    let tlv = encode_rpo_committee_root_ext_tlv(root);
    assert_eq!(hex_encode(&tlv), EXPECTED_XCRR);
    let raw_tlv = hex_decode(EXPECTED_XCRR).unwrap();
    let hdr = SealHeader {
        extensions: raw_tlv,
        ..SealHeader::default()
    };
    let extracted = extract_rpo_committee_root_ext(&hdr).unwrap();
    assert_eq!(extracted, root);
    assert_eq!(
        hex_encode(&encode_rpo_committee_root_ext_tlv(extracted)),
        EXPECTED_XCRR
    );

    // 2. XCRRAA01.
    let mk_link = |epoch: u64, ext_magic: Option<[u8; 4]>| {
        let mut extensions = Vec::new();
        if let Some(m) = ext_magic {
            extensions.extend_from_slice(&m);
            extensions.extend_from_slice(&[0xaa; 32]);
        }
        SyncItem::SealLink {
            header: SealHeader {
                epoch: EpochId(epoch),
                extensions,
                ..SealHeader::default()
            },
            certificate: SealCertificate {
                epoch: EpochId(epoch),
                round: 0,
                seal_id: Hash32([epoch as u8; 32]),
                precommits: vec![SealPrecommit {
                    validator: Address([0x11; 32]),
                    state_root: Hash32([0x22; 32]),
                    signature: vec![0x33; 65],
                    reported_unix: None,
                    wide_state_commitment: None,
                }],
            },
            next_committee: Vec::new(),
        }
    };
    let pairs = vec![(
        mk_link(9, None),
        mk_link(10, Some(PRE_SUNSET_ROTATION_EXT_MAGIC)),
    )];
    const EXPECTED_XCRRAA01: &str = concat!(
        "58435252414130310100000011020000000900000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000090000",
        "00000000000000000009090909090909090909090909090909090909090909090909090909090909",
        "09010011111111111111111111111111111111111111111111111111111111111111112222222222",
        "22222222222222222222222222222222222222222222222222222241003333333333333333333333",
        "33333333333333333333333333333333333333333333333333333333333333333333333333333333",
        "3333333333333333333333333333000000000011020000000a000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "2400000058435250aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "0a00000000000000000000000a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
        "0a0a0a0a010011111111111111111111111111111111111111111111111111111111111111112222",
        "22222222222222222222222222222222222222222222222222222222222241003333333333333333",
        "33333333333333333333333333333333333333333333333333333333333333333333333333333333",
        "33333333333333333333333333333333330000000000",
    );
    let xcrraa01 = encode_release_authority_anchors(&pairs).unwrap();
    assert_eq!(hex_encode(&xcrraa01), EXPECTED_XCRRAA01);
    let raw_aa = hex_decode(EXPECTED_XCRRAA01).unwrap();
    let dec_aa = decode_release_authority_anchors(&raw_aa).unwrap();
    assert_eq!(dec_aa, pairs);
    assert_eq!(
        hex_encode(&encode_release_authority_anchors(&dec_aa).unwrap()),
        EXPECTED_XCRRAA01
    );

    // 3. XCRCWW01.
    let mut wit_map = BTreeMap::new();
    wit_map.insert(
        EpochId(1),
        SyncEpochWorkWitness {
            ops: vec![Hash32([0x11; 32])],
            reserves: SealReserves::default(),
            settled_fees: Amount::from_bits(10),
            shares: Vec::new(),
            trailing_fee_ems_after_bits: Some(123),
            prev_difficulty_q8: Some(256),
            prev_seal_shares: Vec::new(),
            silent_intervals: 0,
        },
    );
    const EXPECTED_XCRCWW01: &str = concat!(
        "5843524357573031010000006b000000160100000000000000010000001111111111111111111111",
        "11111111111111111111111111111111111111111100000000000000000a00000000000000000000",
        "000000000000000000017b0000000000000000000000000000000100010000000000000000000000",
        "000000",
    );
    let xcrcww01 =
        encode_convergence_witnesses(&wit_map, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS).unwrap();
    assert_eq!(hex_encode(&xcrcww01), EXPECTED_XCRCWW01);
    let raw_cw = hex_decode(EXPECTED_XCRCWW01).unwrap();
    let dec_cw =
        decode_convergence_witnesses(&raw_cw, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS).unwrap();
    assert_eq!(dec_cw, wit_map);
    assert_eq!(
        hex_encode(
            &encode_convergence_witnesses(&dec_cw, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
                .unwrap()
        ),
        EXPECTED_XCRCWW01
    );
}

#[test]
fn frozen_golden_hex_alt_wire_xal1_xrf1_xdtn_xlb1() {
    let key = [0x55u8; 32];
    let src = TransportLocator::SubGhzLoRa {
        freq_khz: 915_000,
        slot: 3,
    };

    // XAL1
    const EXPECTED_XAL1: &str =
        "58414c310438f60d000300010c007863722d616c742d6c696e6b11b0994b8e87e80d6321acecfc83c893";
    let xal1 = AltLinkEnvelope::seal_payload(&src, &key, b"xcr-alt-link").unwrap();
    assert_eq!(hex_encode(&xal1), EXPECTED_XAL1);
    let raw_xal1 = hex_decode(EXPECTED_XAL1).unwrap();
    let dec_xal1 = AltLinkEnvelope::open(&raw_xal1, &key).unwrap();
    assert_eq!(dec_xal1.source, src);
    assert_eq!(dec_xal1.payload, b"xcr-alt-link");
    assert_eq!(hex_encode(&dec_xal1.seal(&key).unwrap()), EXPECTED_XAL1);

    // XRF1
    const EXPECTED_XRF1: &str = "5852463108070605040302010002787266312d7061796c6f6164";
    let xrf1 = encode_radio_fragment(0x0102_0304_0506_0708, 0, 2, b"xrf1-payload");
    assert_eq!(hex_encode(&xrf1), EXPECTED_XRF1);
    let raw_xrf1 = hex_decode(EXPECTED_XRF1).unwrap();
    let dec_xrf1 = decode_radio_fragment(&raw_xrf1).unwrap();
    assert_eq!(dec_xrf1.message_id, 0x0102_0304_0506_0708);
    assert_eq!((dec_xrf1.index, dec_xrf1.count), (0, 2));
    assert_eq!(dec_xrf1.chunk, b"xrf1-payload");
    assert_eq!(
        hex_encode(&encode_radio_fragment(
            dec_xrf1.message_id,
            dec_xrf1.index,
            dec_xrf1.count,
            &dec_xrf1.chunk,
        )),
        EXPECTED_XRF1
    );

    // XDTN
    let bundle = DtnBundle::new(
        "dtn://earth.xcr/a".to_owned(),
        "dtn://lunar.xcr/b".to_owned(),
        1_798_761_600,
        DEFAULT_DTN_TTL_SECS,
        2,
        xal1,
    )
    .unwrap();
    const EXPECTED_XDTN: &str = concat!(
        "5844544e0163b65b6e22c7ba2cff5dc09842c28bf371c1ca5e7ff202838f89787af7ce9ec2116474",
        "6e3a2f2f65617274682e7863722f611164746e3a2f2f6c756e61722e7863722f6280ec366b000000",
        "00803a090000000000020000002a00000058414c310438f60d000300010c007863722d616c742d6c",
        "696e6b11b0994b8e87e80d6321acecfc83c893",
    );
    let xdtn = bundle.encode().unwrap();
    assert_eq!(hex_encode(&xdtn), EXPECTED_XDTN);
    let raw_xdtn = hex_decode(EXPECTED_XDTN).unwrap();
    let dec_xdtn = DtnBundle::decode(&raw_xdtn).unwrap();
    assert_eq!(dec_xdtn, bundle);
    assert_eq!(hex_encode(&dec_xdtn.encode().unwrap()), EXPECTED_XDTN);

    // XLB1
    let ep = LoopbackEndpoint::open(
        TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]),
        [0x77; 32],
    )
    .unwrap();
    const EXPECTED_XLB1: &str =
        "584c423105010203040506010800786c62312d6d73675e0964b4017b9e855771bf0ce4b7c3fa";
    let xlb1 = ep.seal_payload(b"xlb1-msg").unwrap();
    assert_eq!(hex_encode(&xlb1), EXPECTED_XLB1);
    let raw_xlb1 = hex_decode(EXPECTED_XLB1).unwrap();
    let LoopbackMessage::Payload(dec_payload) = ep.open_frame(&raw_xlb1).unwrap() else {
        panic!("expected loopback payload");
    };
    assert_eq!(dec_payload, b"xlb1-msg");
    assert_eq!(
        hex_encode(&ep.seal_payload(&dec_payload).unwrap()),
        EXPECTED_XLB1
    );
}

#[test]
fn frozen_golden_hex_discovery_xcl1_xcl2_xdr1() {
    // XCL1
    let xcl1_frame = LanRendezvousFrame {
        node_address: Address([0x11; 32]),
        static_x25519: x25519_basepoint(&[0x22; 32]),
        p2p_port: 9730,
        nonce: 0x0123_4567_89ab_cdef,
    };
    const EXPECTED_XCL1: &str = concat!(
        "58434c31ac480b5debd27b09afdd594ee00f98861111111111111111111111111111111111111111",
        "1111111111111111111111110faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf26",
        "78570f200226efcdab8967452301cbe68e96d9a28c48",
    );
    let xcl1 = xcl1_frame.encode("xcr-mainnet-2027", 0);
    assert_eq!(hex_encode(&xcl1), EXPECTED_XCL1);
    let raw_xcl1 = hex_decode(EXPECTED_XCL1).unwrap();
    let dec_xcl1 = LanRendezvousFrame::decode(&raw_xcl1, "xcr-mainnet-2027", 0).unwrap();
    assert_eq!(dec_xcl1, xcl1_frame);
    assert_eq!(
        hex_encode(&dec_xcl1.encode("xcr-mainnet-2027", 0)),
        EXPECTED_XCL1
    );

    // XCL2 (FIPS-204 ML-DSA-65 + Schnorr25519 hedged signing: freeze one genuine signed
    // vector and assert both encode(decode_and_verify(hex)) == hex and fresh decode(encode)).
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let valid_x25519 = x25519_basepoint(&[0x11; 32]);
    let now_unix = 1_798_761_600u64;
    const EXPECTED_XCL2: &str = concat!(
        "58434c32ac480b5debd27b09afdd594ee00f98869c6be40c28b98082b7d2639f3fe8138093a58e35",
        "7557637ac90f48df55d10cdd7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892c",
        "b0f73f13032680ec366b00000000efbefecacefaedfe048d79585f665a5d222df28fc143d42c12a9",
        "a0ac250670b79f94ec37f35589f461ef1404a891f4ec7c93e8bce1ff56aec4084dc793dc2e42f1a0",
        "9f87425a0630569bfec336c4768f97ff755fcb117417686a7b5e161d4b3f15feda8172433062149f",
        "4d03d9eb85821ffaab60c81e9be3be39f093759597512632cf9965c5be45318ac4cfada2f9e7ad4d",
        "4fc46fd12317174c061f27841f1071993c5062a74a2f741ad209905b76ba8fa97f791d8dbe94202b",
        "bd675f029733f6675a113095b9da9ab164c4d2158b2306542ef57fa5dcb16f093e0af39d0af72d41",
        "8c568e9bfc771c462398a1d20526ea84179db8181b058aae2525ac76a8115a320c5c82a22563c896",
        "467f518d0a0e558b8ba80015815835c12ef95472e673e521a864e369cdd11ed7360110ea558fd5ab",
        "d4294e0a5788fdbc133f9d98c3a8a74bfeefb4f127d5743e25f0c4a5f6044d8ef32c16ab19fdf7f3",
        "828561f9492e8cc98ec46da8e892cd838ef1683d1c56ddddc87677fa7fbb0e25c39fdb18af956396",
        "7589e29fef76aae886dc01bf33cd413d0048ed98c9806153594b377a443786dc918a9aa980a6ffbe",
        "15ee8b5745a837cf6a0767109eda9c4360d9b3acbde8168bfec5c833275f107c53b8b463079b6440",
        "3004b44d896733898bac1d2bde00e1643276ccb20481d2bce534ba54e17efac793c12051c2b69fcd",
        "e15c74f7afc83fd06a3cf9a2c669e265944aab60f820ee798d95e808b0e1615e8e7824519f067f24",
        "a458df4619e2af01032816420ebe7bb0254238ee8a5f327ed8a043f9705838f2dbd7442ed7251257",
        "d39926c213e10f4eafea66c4fcf82ab9cc9e27fac7682a01257272af0e46e79fef85b5c253092c46",
        "d19ee399cfd2f5ada5389f3fda8e8b4bcac4e9f533ed7b17d1b3058923daf30c1e1c676a53410216",
        "28493a6964152f8e846cffd72edbd14cbe923af6836bb4682ca498f4b1f02f00fdad65b19c59895e",
        "7fd84f7365663877d15ed348f48b3f99b9d934b4867d9ba76f51a7ea6d05d3b6915b0e100925c731",
        "6d5d6bd64dded510479bd5701fe170080874c7b0e6b6fdd17ccdadf67fe4e624ceb9e4b1bdbb9248",
        "9afe80062da6ad6c65837495d7ddfb4f6a725f9ecb2e4978195e2d7878d39bcd535f275a2c711470",
        "357df3143e2e6909fbc0125296c76108455ca01a27c09a4caac9cad5ca94810c70e615d9a54ee9d2",
        "57697bc7fe43178d74e93c17e9588b07ebc0de693dcc7cde2988898b34afa7e6cde3f3105c2358d2",
        "b8ce04acab1e1bbefcf36e0ff4b2359f494ec5fb316bf476d82575d84578c46e2265bad034f9933e",
        "be862658920ae5ed8cae577ff99531087cc4c7f06a8bcfb2b8de6d08baac7b7ccc071b0c75354e31",
        "0bf86ff52f8d88e71cadb855684bce1dde23236809ae93ac212445024f88154eae5632e99bcd7bed",
        "8d82288206bf69deced765e2554ddecdbc6f1bd2923380c3b421ef443f629339a1ec27edacbb349a",
        "e1b0f707dd9a924433dc46de0112ff19fe01464e2aeed3e2c47c3b33009d41a3cd0876ba21a40b8a",
        "701f3975889ac566c54b2d1ae9b05e11b867871d79d34b87dbace42f8d2faab3ae91087bad02d359",
        "aca72e633d845ed70b9bf91cbcdaf1a3c3f6f03457b0d825a25a3c7d675ccaa95dbe303e3aed1755",
        "6a0c4525c76f4b2f1b8491ea2e53c25ffa953e151d8126ebe31fb17fa44f0ba49e863a063f2a9946",
        "0244cd5dac8d15012d2bf1c766585ec1a7edf0be935f21fb0c69488e16f362975e7cc8c2ff17eed9",
        "d4f0fbdf66dfc51f0d57ac7befbb9134a61d637064f2b2e05a95e538fc29d71f4ce7407f54a0da29",
        "e27876a81b53239e574e8ebe19e9560d9b60b9b2fd4073535baf2e3f41edf3ae3d2ed18472a9bdce",
        "e294275341ad4acd0ab26f4f5a4024277161d9032c103645b86d205454f4c38e8d8c3b4f57ade400",
        "f36dec4f18ede318474139d73ff74754a04603c2ec60fe0a91a39998986f00687a1b13fcd60cdb89",
        "55b0e346eb062aabaf943abf1b615d9c495512ccf2551dc9739b22fe623b6022773c48f5d68f92c6",
        "36de78ba84ddad3a87ca3f2f72f93b04d9549358edc332ef786e70da847b1628a4216d10e06d41c6",
        "a30ff044eec60b74761b1864e2b936db14310630bd28c5be8ad95281ebc4aeb0a56a625502f5013a",
        "6ff65b7cdd6d4a69ef7f1e7ce181c8fd08f8a4e52ec86607264dd8e36fda815b0afb6056e57fb667",
        "0384c751ab088a09294a434ad13785984435c12a6313b4205202d70cd1256919c3c03da707a99e50",
        "d19c3564bd30dff95c59d9b401e318955a68d540d64de52e7c9c34df2ba621ea54bb7d93249e49b4",
        "f0e86f2b8ea827feb8147d9aa6b52721048d9da59981cd2e6a38e066c3bb2d7ac8cf37c5c0088ba6",
        "d288d42192ff9ad95ea64e2f88a97918648846cd255f47f56b513f8b5be60dd5bd8eb2b85ae5585a",
        "e1a2c04cddf148943c20b0fe8718b7a62016f23c2ee9a6c836d0e16899f3be1d9cbefe9ee75f0110",
        "2caf9ca25e5735ae5f1ed0fe1b92d81b0f5193ed00dd1f39e22c168a6de6e4771335a678c4e41b61",
        "ea1aeccfdaecbc1747dfda94b5f51b10e4f4c6b3660b0dc7e7afe88283cddd432486ffbc63588164",
        "360a13a3c23681765e305b17e2bcfee3a4aada3815e0b4003b29cdb8c03e49b2631123eabd357a23",
        "060f7a09b7b285900785a1780530964c9f18ed256590022d91626cb65cba3d516737fb0d346048a4",
        "06f07b12d45fc77464e0daa27541733f8852f14f12fe317365b50022c22b03b9815fb72e479b115f",
        "3a5599e7675d668bd472893859be5ccebacec0f1da3ed326f5fc2f74b8064e4c92166059047d7cad",
        "e77b38209764dc7235674307f263106922c00d3dd9556df19babe5744ed179a8c0ad8ec9bbdcbe46",
        "34d371734d34731832d36d1b4de3854081f21e113433437a2655ef008d8dcc7a4fbb55319d3290f8",
        "69cd2b95c391f641f5724fdaf7530d731922248d4c1e8106441e26beedb1f2e40a4e7a9c23b9a304",
        "c4511c33aa328ecd0be0690170b09f17bd800a59641f1db1936cac25a88885381792ffad0d9349c9",
        "c4c9f48ec021fa27ef05d6deed3f10212fe13d403eb4f0acdd6d76e67ddb9d447fca189f4c2d5442",
        "1cb56db9e59ffb916ae1928fc36e8f4a405ca963b7fa9081aff8945cdccff296d590b335e10fbef1",
        "ff13ee4b71789cdb40789cbc2a4713bbd5c01a3ba32bc39241b723404d8f46a21853c72811ff80fa",
        "49dd7d999f96189e35087e7582667d347414df9c052a5c3d32e958807b4ffd1c3bd4bfacaafb6b95",
        "e4998a92deb3feab9f35aa6f4e38fd15c320805a6f639a353ad3694d97fc2dd97f4eaf009b4f85e5",
        "ba025ae2f8f898b22f575ef89241f08b7801440eab643cc325d7c4cc9a67e9bafbb0263062d62e0a",
        "0a12f180fdef7b37fe9cf303b68cb203a84ae992ffbccfa18133c858f2b63286908548663465c3b7",
        "6ec403afde7a33bfe5bceb18c058f7dcb71ded4ee09ac747c280c6f9fd065c7d7dd323c672eb5bf0",
        "b7fed0f5e7554aa629b1735671baf2d5a592f289b92aebecfc539d553197b411064028739ea9002b",
        "5081a52389792a5b739814fca8c1220972bf34c1221378a03ccb590becc7d274fafc946bc9a3887d",
        "a2804367bd1e8f3dc8697fdcc59597e041e348fc3ddb9d2dde74556b82d9995e0fe60193a8835141",
        "b561af55baffa5c3ae860d0a55278876d62a0990ebbd6b7362d3620bb535c75445cd23d259a3f4cb",
        "3d4b5f53f5905a367c67383f24d2bae2e214ea3db33bc6233780da3188af5a7afa657461b19bdf05",
        "dae8b3120df733046e7cb50a3bb811dc64ca4d36cd1d0c22294dc84221573ff3e6b8a91b6882b6f7",
        "59294ca0ba41ddff679fae12edcef72c2162a391dff76119dc348056865e84dc01d66744481a7c53",
        "e87a6c6d3ae16aed3a6664bca90b7e8679b412d561cd8beb0b694eb1539d9970cd7c0892f035d93d",
        "307149255d77dd549c7039fba7f0e1bb7bb98e7dad6beb177589c499bdf339e37341be14d1b0524a",
        "adeb087eb904a331977f41d7e858516c0c0c26ddc5f68dcddda113edfa9b34f02c1104326348396c",
        "141bb8d897b3a0b5cd9f277d9cb303f6d9a9ab31a31f770bea3c81dae1f977d422ac6e56f482f0f7",
        "91fbcf9bab07dbd0063ab6ea512211dd7b1ddbc58edc1688cfbeaeb5011f63576a478de94b3bea9e",
        "f8d581ba10fd364da689d0d569c906e70c1f0a7f6365006fa26cd1970b134f216a1c20a85208ace8",
        "940b7b503ff52ddbc514c1d9aaa150872e77546373c70a8ceb5f6a317bd59c626348112768d06da8",
        "e2b294ea8ba5499dda155bcc79bbd02fb0729862db527e12133617f9b226d8f6a4c34ea9ea560066",
        "b847f42ec2e6ddcdda5bf153a194d25efa04e8ae0e54aba9e8ec01890ace9249b18b10c93c7e6905",
        "005b946edeac574e5f376e0ec4f2ac15f128a7465d86f895604ef1a72c4db6a5d007ec3323bfafb5",
        "a77d1b75340c3697a11080cf444113b95ceea88929ec3871e42f4652039958ae4a2954766699537c",
        "3cb12243f14a63a49072dde39a0912a969d8e85983160900a322292e8889e875e318b8b1aa028450",
        "9cab24bb29aa9599d6ad2029c63703008f3203a9091108f6ad55b1ce73e28ab8de75689cb9db5f2d",
        "b54cea43f9072f4d21617590c0640d1dafa428885bfb0167022f85a6a3bd77efda957bd469eafd35",
        "5ae95e6549d4712159f100298491a8aeafb311282c798a989da7afd9dfe3f6ff1599aed5f208156f",
        "7588d0f6f9040a647e82bf424d838d97a6000000000000000008161b23292f01614b2170e3a1371b",
        "8f47cdd9714b4b12668bba2b9417a0b57526354a45fec9df8b6074e8d671700719d26f42558fdf17",
        "2f7ad31f896120d25562daeaa2a2d14e8a2d1bab30fc3c7374a5ce7e218c07f8bd59bdd17a1a927d",
        "7d05306f62ef5c50ce83f05be0d4133f2ac2680f420327377462ade9bf2781dad0cf339d9b9977df",
        "3b3fe7ddfb86fd90f79cb9e37b4eaceed4f3383d168bfb359e63fd74232b5945fcf82008335559e2",
        "818b63872a967579f80d231fb02699df1bb2625aaf610032d2d7f4da0d2ee1161925e41fcd81840b",
        "231be0969231ad9f942d4a8e7dc5a3f394ab7dc130d4619eb0507b7e15a6e3d709a351306c407c28",
        "4f10fd761c8beff34395c51e979745e2dc68a274f2b59d7208a603c701117ba21bdec104e3146e2c",
        "b8d2ecd1b64cb782ee008555f95737ea726b78516dbaa56cbd4ca655ecaab4a7764c3d88c46e2ca3",
        "297df5175b4fb352d6bd1a154fb7245f9129613dde7fc5f1eea0fd125a0e3884d2ed0b2ab55a93a3",
        "b43d4d55ff992348c507bc6547d3ffb39502733d360296c63cf84f3528b7853cfab86d9ccb411792",
        "d764f2f89186f62d647a083d0a3c6b4a6bcc25fdfbade02c749aa3c4bb780d5898e216b49e73b559",
        "0494e0cd13d73b379906164756dbcd71e52c19db1d167b910d041b2a46124184e6f6f3fee09cf35f",
        "93e10b4b5097546e4333f4cb78e1fdb7fd9e8a9115542527d1b769f79077c7cc70327ac2593a1aa8",
        "196f158cb5ba2006b8f21109e0fc17b74db325ef130b9f422c941d1342dff62c7beddac6a8d4d827",
        "7732f385fe8d6f81439824727af7c6069b1fbe636de7fa9e23ed417e163312b7bf15d06b495025dd",
        "8933dab1664e407acbdc7643a3f0cc5068c078fd4cd28b5c51cd72604b7b0b111d05cc7b0e6c8dfa",
        "83c47381a26872f325e2e4ebc1030e076bef018a94aaaba7ce42064dc903f1852e667bf815820db6",
        "ec8d1f4c14e93d144948401c4c1d65a23ae38c00fd25cae57027720df6f7dd5d84ce1caa5c548d36",
        "1b6bc371045003d0c8388cc1a754591db8d75da9e98e01315cffc40bb8c67d50ae379010af2c14ff",
        "ebdb757a9e9cc17dfd3e836017707916555e5dab25a590668c6d979ee965854f93c23c9e3ea7f9dd",
        "defe15bb6fea54c80169ee5fe9e317d43cfb8e9129891a4522edd6dbe32dca56a34a72ee1d2a948a",
        "443f26598fab557fc2d801259cd3ada61a57af46b7a445f3c44d0dccd289851ed753666f74627d76",
        "4b9b21681b973bd9f8a98364e93fd8daafeba57cffb409fb48bc14e3f771d1c5b9e728694f48e7d0",
        "6a9905ad7d372dbfb7388fcef123c38e70923cc33be39250cab331f4890e84a67e93bad3025fba2d",
        "c01afb2414f67730681ed3ce9e3bfd287c06a01d3737efc21e5a3e203847a76c524f149083a699bd",
        "2e8fd1f9efc062593609290f3ba63f5fd580a2b9ba26b2c41b7bc9ba07c8b030cf70d52eb5a9020c",
        "3569e401674b9bca4bb02b47ceeefd4e17b5e9da43667ec0a0700f3a3b1bf39868b63075685e3acd",
        "3067ed6bb899ff654895b62838ee5f82462d78901bd79ccbb0705f32cb65b4d6bcbc2d1c0db32057",
        "c9425b28eaa1281d74ce3cf39b771a661f204e09e7be6fb3f1e48fba860a9d2e6642798e9e2b5662",
        "9bd7b5050c0c238a0a2b5d1afa1c7cd726f1fd1693d2fb4586971997a898de4965b469c746943e9c",
        "19a17178a7aafe40c4d3a5df5c3ba01d5683be8c423b6f8fc8c95aad485b447fa205bcce6991ca5d",
        "31543359b8e63a2644b84e174f12d70a945a401cc957af3aac442871c5209ac8273b35321c9ef292",
        "0da90d99065358673a297063e57ac21357edc9ed2e8e00ebc401fa7633778cd73742567dde7716af",
        "323474c49d44bfba00aecb0e0da172c47d40e07b879d33498ee3bdaeb6d9ba42f717cb8c5818cc2c",
        "ad5e1439d66c41c7ab0a9deda13f63196254ccbae71d8540827885c77f4c4799a7b9745fd704b7f7",
        "f5d6edcaee4e6da897d37a072937ec0ea487e3fb64d2165cf2d18227262de223931492149835172d",
        "6edc8d79d1bb63681fa00a1379644ca5a48cecd24be6236d21b22c6aa34fa0be848861a585bbe1fe",
        "c08ccf62655118fccb4312875ae08547dc97cff8e66ee40e0401fc0655e77855d68c8c6597bee746",
        "db241ab8cfed5c5c80159fd6469054849fa198d9edf3609051c73cfd31c3353414ac63827ec23947",
        "2bdda4c62235e2b90a947caeb6e198961ff68c3658bb182bb0708c6125c38a58ac9583abda1a053a",
        "bdf7ad3e43932727a1e47eb8e7a695f194228f5c936a5d1d37c5de3a427dc80f6a9aca1e01337f65",
        "65c1f0ef8f71146b5058519b867097a5cf1ef56ec1c08c8561f223d3b4e4c84447e23c60129b5316",
        "e2ea3c58d2aaa5874c84ef9073610374c0bf348f273170dc58c491c79ecc6a2e1bec9713e27d9e30",
        "4c6616c5822e51f6a0eed1621a8bb3969092c842149459c9dae2321ab7d4be5cc525a7f2bc9827e1",
        "d04fa1b152e403a3ead03cdfca16875a12f1de87827dbe2afbf0978d731ff0ec654ef64abfa2828c",
        "d2828a4082b37fdf4988f28da296214c58a5f3ebba67cd2c959fcdd444188c324d25f6cf934d4461",
        "4c377f0bafd719f1faf885467fd0b4625ce1b068e7c5c935274c18799aa5a116e0ba3384bc045c1c",
        "49d39dc51faacd245246e3012f1c3b68bc70e1c075df1fff81d62ae67194b5e8adf66fe3090e4e77",
        "c5c04139a7f2e12bbc6ae0c2fca2dd354a5807a3adb6735c507b6492ea38d3dca06f236dfc54dcd9",
        "26fd3dd9d6dc3b01ac92dd73a5cd39ef",
    );
    let raw_xcl2 = hex_decode(EXPECTED_XCL2).unwrap();
    let dec_xcl2 =
        SignedLanRendezvousFrame::decode_and_verify(&raw_xcl2, "xcr-mainnet-2027", 0, now_unix)
            .expect("verify frozen XCL2 vector");
    assert_eq!(dec_xcl2.node_address, kp.address());
    assert_eq!(dec_xcl2.static_x25519, valid_x25519);
    assert_eq!(dec_xcl2.p2p_port, 9731);
    assert_eq!(dec_xcl2.timestamp_unix, now_unix);
    assert_eq!(dec_xcl2.nonce, 0xfeed_face_cafe_beef);
    assert_eq!(dec_xcl2.public_key, kp.public_key());
    assert_eq!(
        hex_encode(&dec_xcl2.try_encode("xcr-mainnet-2027", 0).unwrap()),
        EXPECTED_XCL2
    );
    let fresh_xcl2 = SignedLanRendezvousFrame::sign(
        &mut kp,
        "xcr-mainnet-2027",
        0,
        valid_x25519,
        9731,
        now_unix,
        0xfeed_face_cafe_beef,
    )
    .expect("sign fresh XCL2");
    let fresh_wire = fresh_xcl2.try_encode("xcr-mainnet-2027", 0).unwrap();
    assert_eq!(
        SignedLanRendezvousFrame::decode_and_verify(&fresh_wire, "xcr-mainnet-2027", 0, now_unix),
        Some(fresh_xcl2)
    );

    // XDR1 (RFC 5737 TEST-NET-2 IPv4 + RFC 3849 documentation IPv6 — zero public IPv4 literals).
    let routers = vec![
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 6881)),
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            6881,
            0,
            0,
        )),
    ];
    const EXPECTED_XDR1: &str =
        "5844523101020004c633640ae11a0620010db8000000000000000000000001e11a6cc66ec2de5aee5b";
    let xdr1 = encode_dht_routers(&routers);
    assert_eq!(hex_encode(&xdr1), EXPECTED_XDR1);
    let raw_xdr1 = hex_decode(EXPECTED_XDR1).unwrap();
    let dec_xdr1 = decode_dht_routers(&raw_xdr1).unwrap();
    assert_eq!(dec_xdr1, routers);
    assert_eq!(hex_encode(&encode_dht_routers(&dec_xdr1)), EXPECTED_XDR1);
}

#[test]
fn frozen_golden_hex_sponsored_fee_voucher_and_shred() {
    // SponsoredFeeVoucherWire
    let voucher = SponsoredFeeVoucherWire {
        sponsor: Address([0x11; 32]),
        sponsor_pubkey: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([0x22; 32]),
        },
        beneficiary: Address([0x33; 32]),
        max_fee_bits: 5_000_000,
        expires_unix: 1_798_765_200,
        nonce: [0x7a; 16],
        signature_bytes: vec![0x02; 65],
    };
    const EXPECTED_VOUCHER: &str = concat!(
        "11111111111111111111111111111111111111111111111111111111111111110422222222222222",
        "22222222222222222222222222222222222222222222222222333333333333333333333333333333",
        "3333333333333333333333333333333333404b4c0000000000000000000000000090fa366b000000",
        "007a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a4100000002020202020202020202020202020202020202",
        "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "020202020202",
    );
    let v_wire = voucher.try_encode().unwrap();
    assert_eq!(hex_encode(&v_wire), EXPECTED_VOUCHER);
    let raw_v = hex_decode(EXPECTED_VOUCHER).unwrap();
    let dec_v = SponsoredFeeVoucherWire::decode(&raw_v).unwrap();
    assert_eq!(dec_v, voucher);
    assert_eq!(hex_encode(&dec_v.try_encode().unwrap()), EXPECTED_VOUCHER);

    // Shred
    let shreds = shred::encode(b"credits-shred-golden-vector-2027", 2, 1).unwrap();
    let shred0 = shreds[0].clone();
    const EXPECTED_SHRED: &str = concat!(
        "0200020120000000b7dacf9fd2ae6153bd258eb975d46b5a0d5e950e22408b30dd6b2cc7e9cee4f2",
        "0233a2982d5e4b33db51b0fe268713254ce5ff58e5996be6eb6f9d2a01ce4968ae93fe5542cf90b5",
        "165272b94c3940756bab2d68dab84c03b42df872ab6d4d16a510000000637265646974732d736872",
        "65642d676f",
    );
    let s_wire = shred0.try_encode().unwrap();
    assert_eq!(hex_encode(&s_wire), EXPECTED_SHRED);
    let raw_s = hex_decode(EXPECTED_SHRED).unwrap();
    let dec_s = Shred::decode(&raw_s).unwrap();
    assert_eq!(dec_s, shred0);
    assert!(dec_s.verify(&shred0.merkle_root));
    assert_eq!(hex_encode(&dec_s.try_encode().unwrap()), EXPECTED_SHRED);
}
