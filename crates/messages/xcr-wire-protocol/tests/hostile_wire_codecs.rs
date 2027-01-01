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

//! `DA-P5-TG2`: Comprehensive hostile-input (`assert_never_panics` / `hostile_variants` /
//! `length_bombs` / `mutations` / random bytes / nesting bombs) fuzz tests covering every
//! non-table wire, framing, discovery, alt-transport, cold-sign, reserves, shred, release,
//! sidecar, PE-stripping, and OMR codec in `xcr-wire-protocol`.

#![cfg(feature = "std")]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use xcr_consensus::{SealCertificate, SealPrecommit};
use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme, StealthKeypair, StealthViewKey};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_wire_protocol::alt_wire::{
    AltLinkEnvelope, DEFAULT_DTN_TTL_SECS, DtnBundle, KissDecoder, LORA_MTU, LocalityBridgeCommit,
    LoopbackEndpoint, MultiTransportPeerRecord, TransportLocator, decode_bridge_commit,
    decode_overlay_bridge_packet, decode_radio_fragment, encode_bridge_commit,
    encode_overlay_bridge_packet, fragment_for_radio, kiss_decode_frame, kiss_encode,
};
use xcr_wire_protocol::cold_sign_wire::{
    AssetClaimWire, ColdClaim, ColdClaimRequest, ColdTransferRequest, RESERVES_ENTRY_PREFIX,
    RESERVES_REPORT_PREFIX, ReservesEntryWire, ReservesReportWire, ReservesSiblingWire,
    SPONSOR_VOUCHER_PREFIX, SignedColdClaims, SignedColdTransfer, SponsoredFeeVoucherWire,
    UnsignedColdTransfer, VIEW_KEY_PREFIX, view_key_from_uri, view_key_to_uri,
};
use xcr_wire_protocol::discovery_wire::{
    HolePunchPlan, LanRendezvousFrame, MainlineDhtNode, MainlineDhtNode6, SignedLanRendezvousFrame,
    decode_dht_routers, decode_dht_routers_allow_loopback, decode_krpc_peers_and_nodes,
    decode_krpc_peers_and_nodes_allow_loopback, encode_announce_peer, encode_dht_routers,
    encode_find_node, encode_get_peers, encode_get_peers_bep32, encode_get_peers_response,
    encode_get_peers_response_dual, encode_get_peers_response_v6,
};
use xcr_wire_protocol::frame::{ChannelTag, WireFrame};
use xcr_wire_protocol::p2p::{
    DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS, SealHeader, SealReserves, SyncEpochWorkWitness,
    SyncItem, decode_convergence_witnesses, decode_release_authority_anchors,
    encode_convergence_witnesses, encode_release_authority_anchors,
};
use xcr_wire_protocol::release_wire::{
    ArchiveManifest, CHECKPOINT_SEAL_EXT_MAGIC, CompactSealedComputeWindow, DesktopUpdateManifest,
    EpochReleaseWorkTally, NodeBinaryArtifact, NodeReleaseManifest, PRE_SUNSET_ROTATION_EXT_MAGIC,
    PlatformTarget, ReleaseArchive, ReleaseAuthorityChain, ReleaseAuthorityCheckpoint,
    ReleaseBuildSignal, ReleasePolicyRotation, SealedComputeWindow, build_sha256,
    decode_signal_log, derive_release_signing_keypair, encode_signal_log, unsigned_form,
};
use xcr_wire_protocol::rpc::{
    decode_omr_digest_reply, decode_pool_note_omr_item, encode_omr_digest_reply,
    encode_pool_note_omr_item,
};
use xcr_wire_protocol::shred::{self, Da2DMatrix, Shred, verify_2d_da_cell_sample};
use xcr_wire_protocol::transport_frame::{
    FragmentCookies, FragmentHeader, Xq02Header, decode_cookie_reply, decode_cookie_request,
    derive_xqf3_directional_keys, encode_cookie_reply, encode_cookie_request, fragment_message_id,
    fragment_packet, fragment_packet_authenticated, packet_channel, parse_fragment,
    verify_authenticated_fragment,
};
use xcr_wire_protocol::wire_test_kit::{
    XorShift, assert_never_panics, hostile_variants, length_bombs, mutations,
};

#[test]
fn hostile_frame_and_transport_frame_codecs_never_panic() {
    let mut rng = XorShift::new(0xFA01_0001);
    let mut tried = 0usize;

    let frame = WireFrame {
        channel: ChannelTag::P2pEncryptedMesh,
        payload: vec![0x42; 1_500],
    };
    let frame_wire = frame.try_encode().unwrap();
    let xq02 = Xq02Header {
        connection_id: 0x0102_0304_0506_0708,
        packet_number: 77,
        frame,
    };
    let xq02_wire = xq02.try_encode().unwrap();
    let cookies = FragmentCookies {
        echo: [1; 8],
        ret: [2; 8],
    };
    let (tx_key, rx_key) = derive_xqf3_directional_keys(&[0x55; 32], true);
    let xqf2_frags = fragment_packet(10, cookies, &xq02_wire).unwrap();
    let xqf3_frags = fragment_packet_authenticated(11, &tx_key, &xq02_wire).unwrap();
    let xqc1 = encode_cookie_request([0xaa; 8]);
    let xqr1 = encode_cookie_reply([0xaa; 8], [0xbb; 8]).to_vec();

    for (name, sample) in [
        ("WireFrame", frame_wire),
        ("Xq02Header", xq02_wire),
        ("XQF2[0]", xqf2_frags[0].clone()),
        ("XQF2[last]", xqf2_frags.last().unwrap().clone()),
        ("XQF3[0]", xqf3_frags[0].clone()),
        ("XQF3[last]", xqf3_frags.last().unwrap().clone()),
        ("XQC1", xqc1),
        ("XQR1", xqr1),
    ] {
        let inputs = hostile_variants(&mut rng, &sample, 250)
            .chain(length_bombs(&sample))
            .chain(mutations(&sample));
        tried += assert_never_panics(name, inputs, |b| {
            let _ = WireFrame::decode(b);
            let _ = Xq02Header::decode(b);
            let _ = packet_channel(b);
            let _ = parse_fragment(b);
            let _ = FragmentHeader::parse(b);
            let _ = fragment_message_id(b);
            let _ = verify_authenticated_fragment(b, &rx_key);
            let _ = decode_cookie_request(b);
            let _ = decode_cookie_reply(b);
        });
    }

    let random = (0..4_000).map(|_| rng.bytes_between(0, 1_400));
    tried += assert_never_panics("random frame/transport", random, |b| {
        let _ = WireFrame::decode(b);
        let _ = Xq02Header::decode(b);
        let _ = parse_fragment(b);
        let _ = verify_authenticated_fragment(b, &rx_key);
        let _ = decode_cookie_request(b);
        let _ = decode_cookie_reply(b);
    });
    assert!(tried > 5_000);
}

#[test]
fn hostile_discovery_wire_codecs_never_panic() {
    let mut rng = XorShift::new(0xFA02_0002);
    let mut tried = 0usize;

    let node_id = [0xaa; 20];
    let ih = [0xbb; 20];
    let v4 = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 6881);
    let v6 = SocketAddrV6::new(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1), 6881, 0, 0);
    let n4 = MainlineDhtNode { node_id, addr: v4 };
    let n6 = MainlineDhtNode6 { node_id, addr: v6 };

    let krpc_samples = [
        encode_get_peers(b"t1", &node_id, &ih),
        encode_find_node(b"t2", &node_id, &ih),
        encode_announce_peer(b"t3", &node_id, &ih, 9501, b"tok", true),
        encode_get_peers_bep32(b"t4", &node_id, &ih),
        encode_get_peers_response(b"t5", &node_id, &[v4], &[n4], b"tok"),
        encode_get_peers_response_v6(b"t6", &node_id, &[v6], &[n6], b"tok"),
        encode_get_peers_response_dual(b"t7", &node_id, &[v4], &[v6], &[n4], &[n6], b"tok"),
        // Deep recursive bencode nesting bombs (`MAX_BENCODE_DEPTH` & `MAX_BENCODE_ITEMS` stress).
        [vec![b'l'; 512], vec![b'e'; 512]].concat(),
        [vec![b'd'; 256], vec![b'e'; 256]].concat(),
        b"d1:ti999999999999999999999999999999ee".to_vec(),
        b"d1:t999999999:abc1:y1:re".to_vec(),
    ];
    for sample in &krpc_samples {
        let inputs = hostile_variants(&mut rng, sample, 200)
            .chain(length_bombs(sample))
            .chain(mutations(sample));
        tried += assert_never_panics("KRPC", inputs, |b| {
            let _ = decode_krpc_peers_and_nodes(b);
            let _ = decode_krpc_peers_and_nodes_allow_loopback(b);
        });
    }

    let now_unix = 1_800_000_000u64;
    let valid_x25519 = xcr_crypto::x25519_basepoint(&[0x11; 32]);
    let xcl1 = LanRendezvousFrame {
        node_address: Address([0x11; 32]),
        static_x25519: valid_x25519,
        p2p_port: 9501,
        nonce: 42,
    }
    .encode("xcr-mainnet-2027", 1)
    .to_vec();
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
    let xcl2 = SignedLanRendezvousFrame::sign(
        &mut kp,
        "xcr-mainnet-2027",
        1,
        valid_x25519,
        9501,
        now_unix,
        99,
    )
    .unwrap()
    .try_encode("xcr-mainnet-2027", 1)
    .unwrap();
    let plan = HolePunchPlan {
        session_nonce: 0x1234_5678,
        target_peer: Address([0x33; 32]),
        target_static_x25519: valid_x25519,
        target_external_addr: SocketAddr::V4(v4),
        probe_packets: 2,
        retry_spacing_ms: 25,
    };
    let xchp = plan.encode();
    let xcpp = plan.encode_probe_payload(&Address([0x11; 32]), 0).to_vec();
    let xdr1 = encode_dht_routers(&[SocketAddr::V4(v4), SocketAddr::V6(v6)]);

    for (name, sample) in [
        ("XCL1", xcl1),
        ("XCL2", xcl2),
        ("XCHP", xchp),
        ("XCPP", xcpp),
        ("XDR1", xdr1),
    ] {
        let rounds = if sample.len() > 2_048 { 80 } else { 250 };
        let inputs = hostile_variants(&mut rng, &sample, rounds)
            .chain(length_bombs(&sample))
            .chain(mutations(&sample));
        tried += assert_never_panics(name, inputs, |b| {
            let _ = LanRendezvousFrame::decode(b, "xcr-mainnet-2027", 1);
            let _ = SignedLanRendezvousFrame::decode_and_verify(b, "xcr-mainnet-2027", 1, now_unix);
            let _ = HolePunchPlan::decode(b);
            let _ = HolePunchPlan::decode_allow_loopback(b);
            let _ = HolePunchPlan::verify_probe_payload(b, &Address([0x33; 32]), Some(0x1234_5678));
            let _ = decode_dht_routers(b);
            let _ = decode_dht_routers_allow_loopback(b);
        });
    }
    assert!(tried > 4_000);
}

#[test]
fn hostile_alt_wire_codecs_never_panic() {
    let mut rng = XorShift::new(0xFA03_0003);
    let mut tried = 0usize;

    let link_key = [0x77; 32];
    let lora = TransportLocator::SubGhzLoRa {
        freq_khz: 915_000,
        slot: 1,
    };
    let ble = TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]);
    let record = MultiTransportPeerRecord {
        node_address: Address([0x11; 32]),
        locators: vec![
            TransportLocator::UdpIpv4 {
                ip: [93, 184, 216, 34],
                port: 9501,
            },
            lora.clone(),
            ble.clone(),
            TransportLocator::DelayTolerantBundle {
                endpoint_id: "dtn://earth.xcr/node".to_owned(),
                one_way_light_secs: 180,
            },
        ],
    }
    .to_bytes()
    .unwrap();
    let commit = LocalityBridgeCommit {
        source_zone_id: 1,
        target_zone_id: 2,
        source_epoch: EpochId(50),
        burned_on_source: Amount::from_bits(1_000),
        claimable_on_target: Amount::from_bits(1_000),
        stark_state_root: Hash32([0x99; 32]),
    };
    let commit_wire = encode_bridge_commit(&commit).to_vec();
    let xal1 = AltLinkEnvelope::seal_bridge_commit(&lora, &link_key, &commit).unwrap();
    let xrf1_frags = fragment_for_radio(&lora, &link_key, LORA_MTU, 12, &[0xab; 400]).unwrap();
    let kiss = kiss_encode(&xrf1_frags[0]);
    let xdtn = DtnBundle::new(
        "dtn://earth.xcr/a".to_owned(),
        "dtn://lunar.xcr/b".to_owned(),
        1_800_000_000,
        DEFAULT_DTN_TTL_SECS,
        2,
        xal1.clone(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let lb_ep = LoopbackEndpoint::open(ble, link_key).unwrap();
    let xlb1 = lb_ep.seal_bridge(&commit).unwrap();
    let overlay_pkt = encode_overlay_bridge_packet(&[0xaa; 32], &[0xbb; 32], &xal1).unwrap();

    for (name, sample) in [
        ("MultiTransportPeerRecord", record),
        ("LocalityBridgeCommit", commit_wire),
        ("XAL1", xal1),
        ("XRF1", xrf1_frags[0].clone()),
        ("KISS", kiss),
        ("XDTN", xdtn),
        ("XLB1", xlb1),
        ("OverlayBridge", overlay_pkt),
    ] {
        let inputs = hostile_variants(&mut rng, &sample, 200)
            .chain(length_bombs(&sample))
            .chain(mutations(&sample));
        tried += assert_never_panics(name, inputs, |b| {
            let _ = MultiTransportPeerRecord::from_bytes(b);
            let _ = TransportLocator::decode_from(b, &mut 0);
            let _ = AltLinkEnvelope::open(b, &link_key);
            let _ = AltLinkEnvelope::open_for_kind(b, &link_key, &lora);
            let _ = decode_radio_fragment(b);
            let _ = kiss_decode_frame(b);
            let mut kiss_dec = KissDecoder::default();
            let _ = kiss_dec.feed(b);
            let _ = DtnBundle::decode(b);
            let _ = lb_ep.open_frame(b);
            let _ = decode_bridge_commit(b);
            let _ = decode_overlay_bridge_packet(b);
        });
    }
    assert!(tried > 3_000);
}

#[test]
fn hostile_cold_sign_and_reserves_codecs_never_panic() {
    let mut rng = XorShift::new(0xFA04_0004);
    let mut tried = 0usize;

    let chain = ChainDomain::new("xcr-mainnet-2027", Hash32([1; 32]));
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x44; 32]);
    let u1 = UnsignedColdTransfer {
        from: kp.address(),
        to_stealth: Address([0x22; 32]),
        stealth_view_tag: 7,
        amount: Amount::from_bits(1_000),
        fee: Amount::from_bits(10),
        nonce: 1,
        value_commitment: [0x33; 32],
    };
    let req2 = ColdTransferRequest {
        transfer: u1.clone(),
        recipient: StealthKeypair::from_seed(&[0x55; 32]).meta_address(),
        entropy: [0x66; 32],
        memo: "hi".to_owned(),
    };
    let tx_id = u1.signing_digest(&chain);
    let sig = kp.sign_publishing_key_bundle(tx_id.as_bytes()).unwrap();
    let signed2 = SignedColdTransfer::new(tx_id, sig).unwrap();
    let view_uri = view_key_to_uri(&StealthViewKey::from_seed(&[0x77; 32]));
    let claim_req = ColdClaimRequest::new(
        Address([0xaa; 32]),
        vec![ColdClaim {
            one_time_address: Address([0xbb; 32]),
            stealth_tweak: [0xcc; 32],
            amount: Amount::from_bits(500),
        }],
    )
    .unwrap();
    let claim_sig = SignedColdClaims::new(
        claim_req.id(),
        vec![vec![0x11; xcr_crypto::STEALTH_UNLINKABLE_CLAIM_BYTES]],
    )
    .unwrap();
    let report = ReservesReportWire {
        label: "Shop".to_owned(),
        as_of_unix: 1_800_000_000,
        entry_count: 8,
        assets: vec![AssetClaimWire {
            address: Address([0x12; 32]),
            balance: Amount::from_bits(100),
            ownership_proof: "xcrown1_deadbeef".to_owned(),
        }],
        surplus_proof: vec![0x99; 32],
    };
    let entry = ReservesEntryWire {
        label: "Shop".to_owned(),
        as_of_unix: 1_800_000_000,
        index: 0,
        customer_id: "alice".to_owned(),
        salt: [0x55; 16],
        balance: Amount::from_bits(50),
        siblings: vec![ReservesSiblingWire {
            hash_bytes: [0u8; 32],
            sum_bits: 50,
        }],
    };
    let sponsor = SponsoredFeeVoucherWire::sign(
        &chain,
        &mut kp,
        Address([0x88; 32]),
        500,
        1_900_000_000,
        [0x11; 16],
    )
    .unwrap();

    let text_samples: [(&str, String); 9] = [
        ("xcrunsigned1_", u1.to_uri()),
        ("xcrunsigned2_", req2.to_uri()),
        ("xcrsigned2_", signed2.to_uri()),
        ("xcrview1_", view_uri),
        ("xcrclaimreq1_", claim_req.to_uri()),
        ("xcrclaimsig1_", claim_sig.to_uri()),
        ("xcrreserves1_", report.try_to_text().unwrap()),
        ("xcrreserve1_", entry.try_to_code().unwrap()),
        ("xcrsponsor1:", sponsor.to_uri()),
    ];
    for (name, uri) in text_samples {
        let bytes = uri.into_bytes();
        let rounds = if bytes.len() > 2_048 { 60 } else { 200 };
        let inputs = hostile_variants(&mut rng, &bytes, rounds)
            .chain(length_bombs(&bytes))
            .chain(mutations(&bytes));
        tried += assert_never_panics(name, inputs, |b| {
            let s = String::from_utf8_lossy(b);
            let _ = UnsignedColdTransfer::from_uri(&s);
            let _ = ColdTransferRequest::from_uri(&s);
            let _ = SignedColdTransfer::from_uri(&s);
            let _ = view_key_from_uri(&s);
            let _ = ColdClaimRequest::from_uri(&s);
            let _ = SignedColdClaims::from_uri(&s);
            let _ = ReservesReportWire::from_text(&s);
            let _ = ReservesEntryWire::from_code(&s);
            let _ = SponsoredFeeVoucherWire::from_uri(&s);
        });
    }

    // Binary inner decoders (`from_bytes` / `decode`) + prefixed random strings.
    for (name, raw) in [
        ("UnsignedColdTransfer::from_bytes", u1.to_bytes().to_vec()),
        ("ColdTransferRequest::from_bytes", req2.to_bytes()),
        ("ColdClaimRequest::from_bytes", claim_req.to_bytes()),
        (
            "ReservesReportWire::from_bytes",
            report.try_to_bytes().unwrap(),
        ),
        (
            "SponsoredFeeVoucherWire::decode",
            sponsor.try_encode().unwrap(),
        ),
    ] {
        let rounds = if raw.len() > 2_048 { 80 } else { 200 };
        let inputs = hostile_variants(&mut rng, &raw, rounds)
            .chain(length_bombs(&raw))
            .chain(mutations(&raw));
        tried += assert_never_panics(name, inputs, |b| {
            let _ = UnsignedColdTransfer::from_bytes(b);
            let _ = ColdTransferRequest::from_bytes(b);
            let _ = ColdClaimRequest::from_bytes(b);
            let _ = ReservesReportWire::from_bytes(b);
            let _ = SponsoredFeeVoucherWire::decode(b);
        });
    }

    let prefixes = [
        UnsignedColdTransfer::PREFIX,
        ColdTransferRequest::PREFIX,
        SignedColdTransfer::PREFIX,
        VIEW_KEY_PREFIX,
        ColdClaimRequest::PREFIX,
        SignedColdClaims::PREFIX,
        RESERVES_REPORT_PREFIX,
        RESERVES_ENTRY_PREFIX,
        SPONSOR_VOUCHER_PREFIX,
    ];
    let random_uris = (0..1_800).map(|i| {
        let p = prefixes[i % prefixes.len()];
        let mut out = p.as_bytes().to_vec();
        out.extend_from_slice(&rng.bytes_between(0, 256));
        out
    });
    tried += assert_never_panics("random prefixed cold/reserves URIs", random_uris, |b| {
        let s = String::from_utf8_lossy(b);
        let _ = UnsignedColdTransfer::from_uri(&s);
        let _ = ColdTransferRequest::from_uri(&s);
        let _ = SignedColdTransfer::from_uri(&s);
        let _ = view_key_from_uri(&s);
        let _ = ColdClaimRequest::from_uri(&s);
        let _ = SignedColdClaims::from_uri(&s);
        let _ = ReservesReportWire::from_text(&s);
        let _ = ReservesEntryWire::from_code(&s);
        let _ = SponsoredFeeVoucherWire::from_uri(&s);
    });
    assert!(tried > 4_000);
}

#[test]
fn hostile_shred_release_sidecar_and_omr_codecs_never_panic() {
    let mut rng = XorShift::new(0xFA05_0005);
    let mut tried = 0usize;

    // 1. `shred.rs` (`Shred::decode` + 2D DA cell sample verifier stress).
    let shreds = shred::encode(&[0x5a; 333], 4, 3).unwrap();
    let shred_wire = shreds[0].try_encode().unwrap();
    let shred_inputs = hostile_variants(&mut rng, &shred_wire, 300)
        .chain(length_bombs(&shred_wire))
        .chain(mutations(&shred_wire));
    tried += assert_never_panics("Shred::decode", shred_inputs, |b| {
        if let Some(s) = Shred::decode(b) {
            let _ = s.verify(&shreds[0].merkle_root);
        }
    });
    let matrix = Da2DMatrix::encode(&[0xab; 64], 2, 16).unwrap();
    let mut sample = matrix.sample(1, 2).unwrap();
    sample.cell.clear();
    assert!(!verify_2d_da_cell_sample(&matrix.commitment, 2, &sample));

    // 2. `release_wire/`: XCRSIG01, CompactSealedComputeWindow, SealedComputeWindow,
    //    NodeReleaseManifest, DesktopUpdateManifest, ArchiveManifest, ReleasePolicyRotation,
    //    ReleaseAuthorityCheckpoint, ReleaseAuthorityChain, PE unsigned_form / build_sha256.
    let mut miner_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
    let signal = ReleaseBuildSignal::sign(
        &mut miner_kp,
        Hash32([0x11; 32]),
        Hash32([0x22; 32]),
        Hash32([0x33; 32]),
    )
    .unwrap();
    let signal_text = signal.to_text();
    let signal_log = encode_signal_log(core::slice::from_ref(&signal_text)).unwrap();

    let mut compact_win = CompactSealedComputeWindow::new(10);
    compact_win.observe_epoch(EpochReleaseWorkTally::new(
        1,
        1_000,
        vec![(Hash32([0x11; 32]), 900)],
    ));
    let compact_bin = compact_win.to_bytes();
    let compact_txt = compact_win.to_text().into_bytes();

    let mut legacy_win = SealedComputeWindow::new(10);
    legacy_win.observe_seal(1, [(Address([0x11; 32]), 10)]);
    let legacy_win_txt = legacy_win.to_text().into_bytes();

    let art =
        NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &[0x7c; 1024], None).unwrap();
    let (node_manifest, root_auth) = NodeReleaseManifest::sign(
        &[0x31; 32],
        "1.0.0",
        10,
        1,
        1,
        None,
        60,
        "fuzz release",
        vec![art],
    )
    .unwrap();
    let node_manifest_txt = node_manifest.to_manifest_text().into_bytes();

    let (desktop_manifest, _) = DesktopUpdateManifest::sign_for_binary(
        &[0x31; 32],
        "1.0.0",
        10,
        "https://example.invalid/credits.exe",
        "fuzz desktop",
        b"binary-bytes",
    );
    let desktop_manifest_txt = desktop_manifest.to_manifest_text().into_bytes();

    let mut archive = ArchiveManifest::new(
        "v1.0.0",
        "mainnet",
        vec![ReleaseArchive {
            target: "linux-x86_64".to_owned(),
            file_name: "credits-v1.0.0.tar.gz".to_owned(),
            sha256: [0xab; 32],
        }],
    )
    .unwrap();
    let _ = archive.sign_single(&[0x31; 32]);
    let archive_txt = archive.to_manifest_text().into_bytes();

    let (m1, m2, m3) = (
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]),
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]),
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x43; 32]),
    );
    let next_policy =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()]).unwrap();
    let (_, next_classical) = derive_release_signing_keypair(&[0x32; 32]);
    let mut rotation =
        ReleasePolicyRotation::draft_at_epoch(root_auth, next_classical, next_policy, "rotate", 10)
            .unwrap();
    assert!(rotation.sign_as_single_signer(&[0x31; 32]));
    let rotation_txt = rotation.to_text().into_bytes();
    let mut chain_auth = ReleaseAuthorityChain::new(root_auth);
    assert_eq!(chain_auth.extend(rotation.clone(), 10), Ok(true));
    let chain_txt = chain_auth.to_text().into_bytes();
    let checkpoint = chain_auth.checkpoint();
    let checkpoint_txt = checkpoint.to_text().into_bytes();

    // Minimal valid MZ/PE32+ image + appended WIN_CERTIFICATE DER table for `pe_build_hash.rs`.
    let mut pe_sample = vec![0u8; 512];
    pe_sample[0..2].copy_from_slice(b"MZ");
    pe_sample[60..64].copy_from_slice(&64u32.to_le_bytes()); // e_lfanew = 64
    pe_sample[64..68].copy_from_slice(b"PE\0\0");
    pe_sample[64 + 6..64 + 8].copy_from_slice(&0u16.to_le_bytes()); // num_sections = 0
    pe_sample[64 + 20..64 + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    let opt = 64 + 24;
    pe_sample[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
    pe_sample[opt + 60..opt + 64].copy_from_slice(&328u32.to_le_bytes()); // SizeOfHeaders
    pe_sample[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    let sec_dir = opt + 112 + 4 * 8;
    pe_sample[sec_dir..sec_dir + 4].copy_from_slice(&496u32.to_le_bytes()); // offset = 496
    pe_sample[sec_dir + 4..sec_dir + 8].copy_from_slice(&16u32.to_le_bytes()); // size = 16
    pe_sample[496..500].copy_from_slice(&16u32.to_le_bytes()); // dwLength
    pe_sample[500..502].copy_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
    pe_sample[502..504].copy_from_slice(&0x0002u16.to_le_bytes()); // PKCS_SIGNED_DATA
    pe_sample[504..506].copy_from_slice(&[0x30, 0x06]); // ASN.1 SEQUENCE len 6 (total 8 bytes)

    for (name, sample) in [
        ("XCRSIG01", signal_log),
        ("ReleaseBuildSignal", signal_text.into_bytes()),
        ("CompactSealedComputeWindow::bin", compact_bin),
        ("CompactSealedComputeWindow::txt", compact_txt),
        ("SealedComputeWindow::txt", legacy_win_txt),
        ("NodeReleaseManifest", node_manifest_txt),
        ("DesktopUpdateManifest", desktop_manifest_txt),
        ("ArchiveManifest", archive_txt),
        ("ReleasePolicyRotation", rotation_txt),
        ("ReleaseAuthorityCheckpoint", checkpoint_txt),
        ("ReleaseAuthorityChain", chain_txt),
        ("PE unsigned_form", pe_sample),
    ] {
        let rounds = if sample.len() > 4_096 { 40 } else { 180 };
        let inputs = hostile_variants(&mut rng, &sample, rounds)
            .chain(length_bombs(&sample))
            .chain(mutations(&sample));
        tried += assert_never_panics(name, inputs, |b| {
            let _ = decode_signal_log(b);
            let _ = CompactSealedComputeWindow::from_bytes(b);
            let _ = unsigned_form(b);
            let _ = build_sha256(b);
            let s = String::from_utf8_lossy(b);
            let _ = ReleaseBuildSignal::from_text(&s);
            let _ = CompactSealedComputeWindow::from_text(&s, 10);
            let _ = SealedComputeWindow::from_text(&s, 10);
            let _ = NodeReleaseManifest::from_manifest_text(&s);
            let _ = DesktopUpdateManifest::from_manifest_text(&s);
            let _ = ArchiveManifest::from_manifest_text(&s);
            let _ = ReleasePolicyRotation::from_text(&s);
            let _ = ReleaseAuthorityCheckpoint::from_text(&s);
            let _ = ReleaseAuthorityChain::parse_stored(&s);
            let _ = ReleaseAuthorityChain::from_stored_text_at_epoch(root_auth, &s, EpochId(10));
        });
    }

    // 3. `p2p/sync_envelopes.rs` (`XCRRAA01`, `XCRCWW01`).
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
    let xcrraa01 = encode_release_authority_anchors(&[
        (
            mk_link(99, None),
            mk_link(100, Some(PRE_SUNSET_ROTATION_EXT_MAGIC)),
        ),
        (
            mk_link(199, None),
            mk_link(200, Some(CHECKPOINT_SEAL_EXT_MAGIC)),
        ),
    ])
    .unwrap();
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
    let xcrcww01 =
        encode_convergence_witnesses(&wit_map, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS).unwrap();

    // 4. `rpc.rs` (`XCROMR01` `decode_omr_digest_reply` & `b"XOMI"` `decode_pool_note_omr_item`).
    let xcromr01 = encode_omr_digest_reply(&Hash32([0xaa; 32]), 10, 20, &[1, 2, 3, 4]);
    let prod_params = xcr_crypto::omr::OmrParams::PRODUCTION;
    let xomi_item = xcr_crypto::omr::OmrItem {
        clue: xcr_crypto::omr::OmrClue {
            a: vec![1u16; prod_params.pvw_n],
            b: vec![2u16; prod_params.pvw_ell],
        },
        payload: vec![0x5a; 32],
        tag: xcr_crypto::omr::OmrPayloadTag {
            ephemeral_pk: xcr_crypto::x25519_basepoint(&[0x09; 32]),
            kem_ct: vec![0x33; xcr_crypto::omr::OMR_TAG_KEM_CT_BYTES],
            mac: [0x77; xcr_crypto::omr::OMR_TAG_BYTES],
        },
    };
    let xomi = encode_pool_note_omr_item(&prod_params, &xomi_item).unwrap();

    for (name, sample) in [
        ("XCRRAA01", xcrraa01),
        ("XCRCWW01", xcrcww01),
        ("XCROMR01", xcromr01),
        ("XOMI", xomi),
    ] {
        let rounds = if sample.len() > 2_048 { 120 } else { 250 };
        let inputs = hostile_variants(&mut rng, &sample, rounds)
            .chain(length_bombs(&sample))
            .chain(mutations(&sample));
        tried += assert_never_panics(name, inputs, |b| {
            let _ = decode_release_authority_anchors(b);
            let _ = decode_convergence_witnesses(b, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS);
            let _ = decode_omr_digest_reply(b);
            let _ = decode_pool_note_omr_item(b);
        });
    }
    assert!(tried > 4_000);
}
