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

#![cfg_attr(not(test), allow(dead_code))]

//! Checks on the P2P tables: every message and sync item survives a round trip, its size is
//! exact, a corrupted one is refused or decodes to something that itself round-trips, and the
//! bytes of each match the pinned vectors.
//!
//! The tables replaced hand-written encoders and decoders. Before those were removed, this
//! file ran both side by side: the same bytes and sizes for every sample here, and the same
//! answer on 274,387 corrupted copies of them and on 3,660,000 random inputs.
//! `tests/vectors/p2p_wire.txt` was written by the old encoders.

use xcr_contracts::wire::{Codec, SampleMode, Sampler};

use super::fields::SealShares;
use super::*;
use crate::wire_test_kit::hex;
#[cfg(test)]
use crate::wire_test_kit::{
    XorShift, assert_never_panics, hostile_variants, length_bombs, mutations,
};

const MODES: [SampleMode; 3] = [
    SampleMode::Smallest,
    SampleMode::Typical,
    SampleMode::Largest,
];

fn label(mode: SampleMode) -> String {
    format!("{mode:?}").to_lowercase()
}

/// Messages the table does not sample: those written by hand, and shapes worth pinning.
fn special_messages() -> Vec<(&'static str, P2pMessage)> {
    use xcr_primitives::{
        MAX_BATCH_FAST_OUTPUTS, MAX_DIRECT_STEALTH_OUTPUTS, StealthTransferOutput,
    };
    let hello = P2pMessage::Hello {
        chain_id_hash: hello_chain_id_hash("xcr-test", 3, &Hash32::from_bytes([0xaa; 32])),
        protocol_version: 2,
        max_known_version: 3,
        build_number: 53,
        feature_bits: 0,
    };
    let genesis = |mode| P2pMessage::GenesisSeal {
        time_unix: 1_800_000_000,
        shares: SealShares.sample(&mut Sampler::new(44, mode)),
    };
    let relayed = P2pMessage::ReliableGossip {
        id: 9,
        payload: hello.encode(),
    };
    let pool_spends_smallest = P2pMessage::SealPoolSpends {
        spends: vec![Hash32::from_bytes([0x01; 32])],
        releases: Vec::new(),
    };
    let pool_spends_typical = P2pMessage::SealPoolSpends {
        spends: vec![
            Hash32::from_bytes([0x01; 32]),
            Hash32::from_bytes([0x02; 32]),
        ],
        releases: vec![Hash32::from_bytes([0x03; 32])],
    };
    let sender = Address::from_bytes([0x11; 32]);
    let mk_out = |i: u8| StealthTransferOutput {
        to_stealth: Address::from_bytes([0x20 + i; 32]),
        stealth_view_tag: 0x80 + i,
        amount: Amount::from_bits(1_000 * u128::from(i)),
    };
    let batch_empty = P2pMessage::QuorumVoteRequest {
        request_id: 1,
        tx: Transaction::new(
            Hash32::from_bytes([0x41; 32]),
            TransactionKind::BatchFastTransfer {
                from: sender,
                outputs: Vec::new(),
                fee: Amount::from_bits(20),
                nonce: 1,
                expires_epoch: EpochId(50),
            },
            vec![0x5a; 65],
        ),
        value_commitment: [0; 32],
        bulletproof_672: Vec::new(),
    };
    let batch_full = P2pMessage::QuorumVoteRequest {
        request_id: 2,
        tx: Transaction::new(
            Hash32::from_bytes([0x42; 32]),
            TransactionKind::BatchFastTransfer {
                from: sender,
                outputs: (1..=MAX_BATCH_FAST_OUTPUTS as u8).map(mk_out).collect(),
                fee: Amount::from_bits(45),
                nonce: 2,
                expires_epoch: EpochId(100),
            },
            vec![0x5b; 65],
        ),
        value_commitment: [0; 32],
        bulletproof_672: Vec::new(),
    };
    let direct_stealth = P2pMessage::QuorumVoteRequest {
        request_id: 3,
        tx: Transaction::new(
            Hash32::from_bytes([0x43; 32]),
            TransactionKind::DirectStealthTransfer {
                input_one_time_address: Address::from_bytes([0x31; 32]),
                input_amount: Amount::from_bits(3_015),
                spend_pub: [0x41; 32],
                stealth_tweak: [0x51; 32],
                outputs: (1..=MAX_DIRECT_STEALTH_OUTPUTS as u8).map(mk_out).collect(),
                fee: Amount::from_bits(15),
                expires_epoch: EpochId(200),
            },
            vec![0x5c; 65],
        ),
        value_commitment: [0; 32],
        bulletproof_672: Vec::new(),
    };
    vec![
        ("Hello", hello),
        ("GenesisSeal.smallest", genesis(SampleMode::Smallest)),
        ("GenesisSeal.typical", genesis(SampleMode::Typical)),
        ("GenesisSeal.largest", genesis(SampleMode::Largest)),
        ("SealPoolSpends.smallest", pool_spends_smallest),
        ("SealPoolSpends.typical", pool_spends_typical),
        ("ReliableGossip.hello", relayed),
        ("BatchFastTransfer.empty", batch_empty),
        ("BatchFastTransfer.max", batch_full),
        ("DirectStealthTransfer.max", direct_stealth),
    ]
}

fn all_messages() -> Vec<(String, P2pMessage)> {
    let mut all = Vec::new();
    for mode in MODES {
        for (sample, (tag, name)) in message_table::samples(mode)
            .into_iter()
            .zip(message_table::TAGS)
        {
            all.push((format!("{tag} {name} {}", label(mode)), sample));
        }
    }
    for (name, sample) in special_messages() {
        all.push((format!("special {name}"), sample));
    }
    all
}

fn all_items() -> Vec<(String, SyncItem)> {
    let mut all = Vec::new();
    for mode in MODES {
        for (sample, (tag, name)) in sync_item_table::samples(mode)
            .into_iter()
            .zip(sync_item_table::TAGS)
        {
            all.push((format!("{tag} {name} {}", label(mode)), sample));
        }
    }
    for critical in [false, true] {
        all.push((
            format!("special Unrecognized critical={critical}"),
            SyncItem::Unrecognized {
                critical,
                body: vec![200, 1, 2, 3],
            },
        ));
    }
    all
}

#[test]
fn every_message_round_trips_and_survives_corruption() {
    let mut probed = 0usize;
    let all = all_messages();
    for (name, message) in &all {
        let bytes = message.encode();
        assert_eq!(bytes.len(), message.encoded_size_hint(), "size of {name}");
        assert_eq!(P2pMessage::decode(&bytes).as_ref(), Some(message), "{name}");
        for m in mutations(&bytes) {
            if let Some(accepted) = P2pMessage::decode(&m) {
                let again = accepted.encode_unchecked();
                assert_eq!(
                    P2pMessage::decode(&again),
                    Some(accepted.clone()),
                    "unstable: {name}"
                );
                // Canonical non-malleability (`encode(decode(m)) == m`), exempting ONLY
                // forward-compatible `P2pMessage::Hello` which ignores trailing future fields.
                let is_hello_forward_compat =
                    matches!(accepted, P2pMessage::Hello { .. }) && m.len() > again.len();
                if !is_hello_forward_compat {
                    assert_eq!(
                        again, m,
                        "non-canonical / malleable P2pMessage decode for {name}"
                    );
                }
            }
            probed += 1;
        }
    }
    println!("{} messages, {probed} corrupted inputs probed", all.len());
    assert_eq!(message_table::TAGS.len(), 68);
}

#[test]
fn every_sync_item_round_trips_and_survives_corruption() {
    let mut probed = 0usize;
    let all = all_items();
    for (name, item) in &all {
        let mut framed = Vec::new();
        item.encode_framed(&mut framed);
        assert_eq!(framed.len(), item.framed_len(), "size of {name}");
        let mut pos = 0;
        assert_eq!(
            SyncItem::decode_framed(&framed, &mut pos).as_ref(),
            Some(item),
            "{name}"
        );
        assert_eq!(pos, framed.len(), "{name}");
        for m in mutations(&framed) {
            let mut pos = 0;
            if let Some(accepted) = SyncItem::decode_framed(&m, &mut pos) {
                let mut again = Vec::new();
                accepted.encode_framed(&mut again);
                assert_eq!(
                    SyncItem::decode_framed(&again, &mut 0),
                    Some(accepted),
                    "unstable: {name}"
                );
                assert_eq!(
                    again,
                    &m[..pos],
                    "non-canonical / malleable SyncItem decode for {name}"
                );
            }
            probed += 1;
        }
    }
    println!("{} items, {probed} corrupted inputs probed", all.len());
    assert_eq!(sync_item_table::TAGS.len(), 18);
}

/// One line per sample: what it is, how long it is and the SHA-256 of its bytes.
pub(super) fn vector_lines() -> String {
    let mut out = String::new();
    let mut line = |kind: &str, name: &str, bytes: &[u8]| {
        let digest = hex(&xcr_crypto::sha256(bytes));
        out.push_str(&format!(
            "{kind} {name} len={} sha256={digest}",
            bytes.len()
        ));
        if bytes.len() <= 96 {
            out.push_str(&format!(" hex={}", hex(bytes)));
        }
        out.push('\n');
    };
    for (name, message) in all_messages() {
        line("message", &name, &message.encode());
    }
    for (name, item) in all_items() {
        let mut framed = Vec::new();
        item.encode_framed(&mut framed);
        line("item", &name, &framed);
    }
    out
}

/// This build's peer-message bytes against the pins compiled into it.
#[allow(dead_code)]
pub(super) fn check_pinned_vectors() -> Result<usize, String> {
    crate::release_suite::pinned_matches(
        "p2p",
        &vector_lines(),
        include_str!("../../tests/vectors/p2p_wire.txt"),
    )
}

/// The bytes of every P2P message and framed sync item are pinned in
/// `tests/vectors/p2p_wire.txt`, which the hand-written encoders wrote before the tables
/// replaced them. A line may only change together with a deliberate, announced change to the
/// wire format; to record one, run this test with `XCR_BLESS_VECTORS=1` and commit the file.
/// New messages add lines.
#[test]
fn wire_bytes_match_the_pinned_vectors() {
    let actual = vector_lines();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/p2p_wire.txt");
    if std::env::var_os("XCR_BLESS_VECTORS").is_some() {
        std::fs::write(path, &actual).expect("write vectors");
    }
    let pinned = std::fs::read_to_string(path)
        .expect("read vectors")
        .replace("\r\n", "\n");
    for (want, got) in pinned.lines().zip(actual.lines()) {
        assert_eq!(want, got, "the bytes of a P2P message changed");
    }
    assert_eq!(
        pinned.lines().count(),
        actual.lines().count(),
        "a vector was added or removed"
    );
}

/// Hostile-input rounds for a sample of `len` bytes: many for short ones, fewer for the
/// multi-kilobyte ones so the test stays quick.
fn rounds_for(len: usize) -> usize {
    match len {
        0..=4_096 => 600,
        4_097..=65_536 => 120,
        _ => 24,
    }
}

/// Every P2P message decoder, fed random bytes, truncations, changed bytes and huge declared
/// lengths derived from every sample, returns `None` or a message; none of them panics.
#[test]
fn hostile_p2p_messages_never_panic() {
    let mut rng = XorShift::new(0x5032_5000_0001);
    let mut tried = 0;
    for (name, message) in all_messages() {
        let valid = message.encode();
        // The same corruption one layer down, inside a relayed gossip envelope.
        let relayed = P2pMessage::ReliableGossip {
            id: 7,
            payload: valid.clone(),
        }
        .encode();
        let inputs = hostile_variants(&mut rng, &valid, rounds_for(valid.len()))
            .chain(length_bombs(&valid))
            .chain(hostile_variants(&mut rng, &relayed, 16));
        tried += assert_never_panics(&name, inputs, P2pMessage::decode);
    }
    // Random bytes behind every tag, known or not.
    let random = (0..60_000).map(|i| {
        let mut m = rng.bytes_between(0, 1_500);
        if let Some(first) = m.first_mut() {
            *first = i as u8;
        }
        m
    });
    tried += assert_never_panics("random P2P bytes", random, P2pMessage::decode);
    println!("{tried} hostile P2P inputs decoded without a panic");
}

#[test]
fn hostile_sync_items_never_panic() {
    let mut rng = XorShift::new(0x5359_4e43_0002);
    let mut tried = 0;
    let decode = |bytes: &[u8]| {
        // A page is a run of frames; keep reading until one is refused.
        let mut pos = 0;
        let mut items = 0;
        while pos < bytes.len() && SyncItem::decode_framed(bytes, &mut pos).is_some() {
            items += 1;
        }
        items
    };
    for (name, item) in all_items() {
        let mut framed = Vec::new();
        item.encode_framed(&mut framed);
        // Two frames back to back, so a bad length runs into the next frame.
        let mut twice = framed.clone();
        twice.extend_from_slice(&framed);
        let inputs = hostile_variants(&mut rng, &framed, rounds_for(framed.len()))
            .chain(length_bombs(&framed))
            .chain(hostile_variants(&mut rng, &twice, 32));
        tried += assert_never_panics(&name, inputs, decode);
        let mut unframed = Vec::new();
        item.encode_into(&mut unframed);
        let inputs = hostile_variants(&mut rng, &unframed, rounds_for(unframed.len()) / 4)
            .chain(length_bombs(&unframed));
        tried += assert_never_panics(&name, inputs, |b| SyncItem::decode_from(b, &mut 0));
    }
    let random = (0..40_000).map(|_| rng.bytes_between(0, 1_200));
    tried += assert_never_panics("random sync pages", random, decode);
    println!("{tried} hostile sync inputs decoded without a panic");
}

/// The unencrypted handshake flights are the first bytes a stranger can send.
#[test]
fn hostile_handshake_flights_never_panic() {
    use xcr_crypto::{InitiatorHandshake, PeerIdentity, ResponderHandshake, handshake_network_id};
    let alice = PeerIdentity::from_seed([0xa1; 32]);
    let bob = PeerIdentity::from_seed([0xb0; 32]);
    let net = handshake_network_id("xcr-hostile-test", 1);
    let (mut state, init) = InitiatorHandshake::start(&alice, &net, &[3; 32]);
    let (_, resp) = ResponderHandshake::accept(&bob, &net, &init, &[4; 32]).expect("flight 2");
    let auth = state.answer(&alice, &resp).expect("flight 3");
    let flights = [
        P2pHandshakePacket::Init {
            cookie: [0x5c; 8],
            init,
        },
        P2pHandshakePacket::Resp(resp),
        P2pHandshakePacket::InitiatorAuth(auth.clone()),
        P2pHandshakePacket::ResponderAuth(auth),
        P2pHandshakePacket::HolePunchProbe {
            sender: alice.address(),
        },
    ];
    let mut rng = XorShift::new(0x4853_4b00_0003);
    let mut tried = 0;
    for flight in &flights {
        let valid = flight.encode();
        assert_eq!(P2pHandshakePacket::decode(&valid).as_ref(), Some(flight));
        let inputs = hostile_variants(&mut rng, &valid, 1_500)
            .chain(length_bombs(&valid))
            .chain(mutations(&valid));
        tried += assert_never_panics("handshake flight", inputs, P2pHandshakePacket::decode);
    }
    let random = (0..20_000).map(|i| {
        let mut m = rng.bytes_between(0, 4_000);
        if let Some(first) = m.first_mut() {
            *first = (i % 9) as u8;
        }
        m
    });
    tried += assert_never_panics("random handshake bytes", random, P2pHandshakePacket::decode);
    println!("{tried} hostile handshake inputs decoded without a panic");
}

/// `DA-P5-TG3`: Handshake V4 (`tags 16..=19`) + `NegotiatedHandshakePacket` full 4-flight
/// roundtrip (`HybridMlDsa65`/`ML-KEM-768` + `SLH-DSA-256s`/`ML-KEM-1024`), fallible overflow
/// rejection, pinned golden vectors, and hostile-input fuzzing.
#[test]
fn handshake_v4_roundtrip_golden_vectors_and_hostile_inputs() {
    use xcr_codec::wire::WireError;
    use xcr_crypto::{
        AgilePeerIdentity, HANDSHAKE_VERSION_V4, HandshakeAuthV4, InitiatorHandshakeV4, KemSuiteId,
        ResponderHandshakeV4, SUITE_MASK_V4_MLKEM768_HYBRID65, SUITE_MASK_V4_MLKEM1024_SLHDSA256S,
        SignatureScheme, VersionedKemEnvelope, handshake_network_id,
    };

    let net = handshake_network_id("xcr-v4-wire-test", 1);

    // 1. Deterministic golden wire vectors for all 4 V4 tags (16..=19), pinning exact tag bytes,
    //    header structure, and bit-exact encoding parity with `HandshakePacketV4::try_encode`.
    let alice_h65 = AgilePeerIdentity::from_seed_with_scheme(
        [0xa1; 32],
        SignatureScheme::HybridSchnorr25519MlDsa65,
    )
    .expect("hybrid65 identity");
    let bob_h65 = AgilePeerIdentity::from_seed_with_scheme(
        [0xb1; 32],
        SignatureScheme::HybridSchnorr25519MlDsa65,
    )
    .expect("hybrid65 identity");
    let (mut init_st65, init65) = InitiatorHandshakeV4::start_with_entropy(
        &alice_h65,
        &net,
        KemSuiteId::X25519MlKem768,
        SUITE_MASK_V4_MLKEM768_HYBRID65,
        &[0x13; 32],
    )
    .expect("v4 flight 1 (ML-KEM-768)");
    let (resp_st65, resp65) =
        ResponderHandshakeV4::accept_with_entropy(&bob_h65, &net, &init65, &[0x24; 32])
            .expect("v4 flight 2 (ML-KEM-768)");
    let auth_i65 = init_st65
        .answer(&alice_h65, &resp65)
        .expect("v4 flight 3 (ML-KEM-768)");
    let (_, auth_r65, _) = resp_st65
        .finish(&bob_h65, &auth_i65)
        .expect("v4 flight 4 (ML-KEM-768)");

    let pkt_init65 = HandshakePacketV4::Init {
        cookie: [0x5c; 8],
        init: init65,
    };
    let pkt_resp65 = HandshakePacketV4::Resp(resp65);
    let pkt_auth_i65 = HandshakePacketV4::InitiatorAuth(auth_i65);
    let pkt_auth_r65 = HandshakePacketV4::ResponderAuth(auth_r65);

    let init65_wire = pkt_init65.try_encode().expect("v4 init try_encode");
    assert_eq!(init65_wire, pkt_init65.encode());
    assert_eq!(init65_wire[0], HANDSHAKE_V4_TAG_INIT);
    assert_eq!(&init65_wire[1..9], &[0x5c; 8]);
    assert_eq!(init65_wire[9], HANDSHAKE_VERSION_V4);
    assert_eq!(init65_wire.len(), 1 + 8 + 1 + 32 + 2 + 32 + 1 + 2 + 1_184);

    let resp65_wire = pkt_resp65.try_encode().expect("v4 resp try_encode");
    assert_eq!(resp65_wire, pkt_resp65.encode());
    assert_eq!(resp65_wire[0], HANDSHAKE_V4_TAG_RESP);
    assert_eq!(resp65_wire[1], HANDSHAKE_VERSION_V4);
    assert_eq!(resp65_wire.len(), 1 + 1 + 1 + 32 + 1 + 2 + 1_088);

    // Canonical fixed-payload golden wire vectors for tags 18 & 19 (independent of hedged signing).
    let fixed_auth = HandshakeAuthV4 {
        ciphertext: vec![0x6a; 128],
        tag: [0x9e; 16],
    };
    let fixed_f3 = HandshakePacketV4::InitiatorAuth(fixed_auth.clone());
    let fixed_f4 = HandshakePacketV4::ResponderAuth(fixed_auth);
    let f3_fixed_wire = fixed_f3.try_encode().expect("fixed f3");
    let f4_fixed_wire = fixed_f4.try_encode().expect("fixed f4");
    assert_eq!(f3_fixed_wire[0], HANDSHAKE_V4_TAG_INITIATOR_AUTH);
    assert_eq!(f4_fixed_wire[0], HANDSHAKE_V4_TAG_RESPONDER_AUTH);
    assert_eq!(f3_fixed_wire.len(), 1 + 1 + 2 + 128 + 16);
    assert_eq!(f4_fixed_wire.len(), 1 + 1 + 2 + 128 + 16);
    assert_eq!(
        HandshakePacketV4::decode(&f3_fixed_wire),
        Some(fixed_f3.clone())
    );
    assert_eq!(
        HandshakePacketV4::decode(&f4_fixed_wire),
        Some(fixed_f4.clone())
    );
    assert_eq!(
        NegotiatedHandshakePacket::decode(&f3_fixed_wire),
        Some(NegotiatedHandshakePacket::V4(fixed_f3))
    );
    assert_eq!(
        NegotiatedHandshakePacket::decode(&f4_fixed_wire),
        Some(NegotiatedHandshakePacket::V4(fixed_f4))
    );

    // 2. Full post-lattice `SLH-DSA-256s` (`0x07`) + `ML-KEM-1024` 4-flight V4 roundtrip.
    let alice_slh =
        AgilePeerIdentity::from_seed_with_scheme([0xc1; 32], SignatureScheme::SlhDsa256s)
            .expect("slh-dsa-256s identity");
    let bob_slh = AgilePeerIdentity::from_seed_with_scheme([0xd1; 32], SignatureScheme::SlhDsa256s)
        .expect("slh-dsa-256s identity");
    let (mut init_slh, init1024) = InitiatorHandshakeV4::start_with_entropy(
        &alice_slh,
        &net,
        KemSuiteId::X25519MlKem1024Shake256,
        SUITE_MASK_V4_MLKEM1024_SLHDSA256S,
        &[0x35; 32],
    )
    .expect("v4 flight 1 (ML-KEM-1024)");
    let (resp_slh, resp1024) =
        ResponderHandshakeV4::accept_with_entropy(&bob_slh, &net, &init1024, &[0x46; 32])
            .expect("v4 flight 2 (ML-KEM-1024)");
    let auth_i_slh = init_slh
        .answer(&alice_slh, &resp1024)
        .expect("v4 flight 3 (SLH-DSA-256s)");
    let (_, auth_r_slh, _) = resp_slh
        .finish(&bob_slh, &auth_i_slh)
        .expect("v4 flight 4 (SLH-DSA-256s)");

    let flights_v4 = [
        pkt_init65,
        pkt_resp65,
        pkt_auth_i65,
        pkt_auth_r65,
        HandshakePacketV4::Init {
            cookie: [0xa5; 8],
            init: init1024,
        },
        HandshakePacketV4::Resp(resp1024),
        HandshakePacketV4::InitiatorAuth(auth_i_slh),
        HandshakePacketV4::ResponderAuth(auth_r_slh),
    ];

    // 3. Fallible `try_encode` rejects `ciphertext.len() > u16::MAX` and `kem.payload.len() > u16::MAX`.
    let oversized_auth = HandshakePacketV4::InitiatorAuth(HandshakeAuthV4 {
        ciphertext: vec![0xab; usize::from(u16::MAX) + 1],
        tag: [0; 16],
    });
    assert_eq!(
        oversized_auth.try_encode(),
        Err(WireError::LengthOverflow {
            len: usize::from(u16::MAX) + 1,
            max: usize::from(u16::MAX),
        })
    );
    assert_eq!(
        NegotiatedHandshakePacket::V4(oversized_auth).try_encode(),
        Err(WireError::LengthOverflow {
            len: usize::from(u16::MAX) + 1,
            max: usize::from(u16::MAX),
        })
    );
    let oversized_resp = HandshakePacketV4::Resp(HandshakeRespV4 {
        chosen_suite: 1,
        ephemeral_pub: xcr_crypto::x25519_basepoint(&[0x09; 32]),
        kem_ciphertext: VersionedKemEnvelope {
            suite: KemSuiteId::X25519MlKem768,
            payload: vec![0xcd; usize::from(u16::MAX) + 1],
        },
    });
    assert!(oversized_resp.try_encode().is_err());

    // 4. `NegotiatedHandshakePacket` cleanly disambiguates V3 and V4 without tag collisions.
    let v3_probe = NegotiatedHandshakePacket::V3(P2pHandshakePacket::HolePunchProbe {
        sender: Address::from_bytes([0x55; 32]),
    });
    let v3_wire = v3_probe.try_encode().expect("v3 try_encode");
    assert_eq!(v3_wire, v3_probe.encode());
    assert_eq!(NegotiatedHandshakePacket::decode(&v3_wire), Some(v3_probe));
    assert!(HandshakePacketV4::decode(&v3_wire).is_none());

    // 5. Roundtrip + hostile-input fuzzing across all 8 V4 flights.
    let mut rng = XorShift::new(0x4853_5634_0004);
    let mut tried = 0;
    for flight in &flights_v4 {
        let valid = flight.try_encode().expect("valid V4 flight try_encode");
        assert_eq!(valid, flight.encode());
        assert_eq!(HandshakePacketV4::decode(&valid).as_ref(), Some(flight));
        let neg = NegotiatedHandshakePacket::V4(flight.clone());
        assert_eq!(neg.try_encode().as_deref(), Ok(valid.as_slice()));
        assert_eq!(NegotiatedHandshakePacket::decode(&valid), Some(neg));
        assert!(P2pHandshakePacket::decode(&valid).is_none());

        let rounds = if valid.len() > 8_192 { 150 } else { 600 };
        let inputs = hostile_variants(&mut rng, &valid, rounds)
            .chain(length_bombs(&valid))
            .chain(mutations(&valid));
        tried += assert_never_panics("V4 handshake flight", inputs, |b| {
            let _ = HandshakePacketV4::decode(b);
            let _ = NegotiatedHandshakePacket::decode(b);
        });
    }
    let random = (0..12_000).map(|i| {
        let mut m = rng.bytes_between(0, 2_048);
        if let Some(first) = m.first_mut() {
            *first = HANDSHAKE_V4_TAG_INIT + (i % 4) as u8;
        }
        m
    });
    tried += assert_never_panics("random V4 handshake bytes", random, |b| {
        let _ = HandshakePacketV4::decode(b);
        let _ = NegotiatedHandshakePacket::decode(b);
    });
    println!("{tried} hostile V4 handshake inputs decoded without a panic");
}

/// `DA-P5-TG4`: Table-wide `try_encode() == Ok(encode())` parity across `P2pMessage` and
/// `SyncItem` + verification that violated `if` guards fail closed on `try_encode` and leave
/// `out` unchanged on `try_encode_into`.
#[test]
fn p2p_and_sync_item_try_encode_parity_and_guard_enforcement() {
    for (name, message) in all_messages() {
        let legacy = message.encode();
        let checked = message
            .try_encode()
            .unwrap_or_else(|e| panic!("P2pMessage::try_encode failed for {name}: {e:?}"));
        assert_eq!(checked, legacy, "P2pMessage try_encode mismatch for {name}");
        let mut out = vec![0xaa, 0xbb];
        message
            .try_encode_into(&mut out)
            .unwrap_or_else(|e| panic!("P2pMessage::try_encode_into failed for {name}: {e:?}"));
        assert_eq!(&out[..2], &[0xaa, 0xbb]);
        assert_eq!(&out[2..], legacy.as_slice());
    }

    for (name, item) in all_items() {
        let mut legacy = Vec::new();
        item.encode_into(&mut legacy);
        let checked = item
            .try_encode()
            .unwrap_or_else(|e| panic!("SyncItem::try_encode failed for {name}: {e:?}"));
        assert_eq!(checked, legacy, "SyncItem try_encode mismatch for {name}");

        let mut legacy_framed = Vec::new();
        item.encode_framed(&mut legacy_framed);
        let mut checked_framed = Vec::new();
        item.try_encode_framed(&mut checked_framed)
            .unwrap_or_else(|e| panic!("SyncItem::try_encode_framed failed for {name}: {e:?}"));
        assert_eq!(
            checked_framed, legacy_framed,
            "SyncItem try_encode_framed mismatch for {name}"
        );
    }

    // Violated `if` guards on `P2pMessage` MUST be rejected by `try_encode` & `try_encode_into`
    // (leaving `out` completely untouched!).
    let invalid_guarded = [
        P2pMessage::SyncChunkResponse {
            snapshot_id: 1,
            page: 0,
            total_pages: 0,
            items: Vec::new(),
        },
        P2pMessage::SyncChunkResponse {
            snapshot_id: 1,
            page: 5,
            total_pages: 5,
            items: Vec::new(),
        },
        P2pMessage::ReleaseChunkData {
            build_number: 1,
            target: "linux-x86_64".to_owned(),
            chunk_index: 0,
            total_chunks: 0,
            chunk_bytes: vec![1],
            merkle_proof: Vec::new(),
        },
        P2pMessage::ReleaseChunkData {
            build_number: 1,
            target: "linux-x86_64".to_owned(),
            chunk_index: 3,
            total_chunks: 3,
            chunk_bytes: vec![1],
            merkle_proof: Vec::new(),
        },
        P2pMessage::SyncRangeRequest {
            root: Hash32::ZERO,
            shard_id: 0,
            start_key: Hash32([0x02; 32]),
            end_key: Hash32([0x01; 32]),
            max_items: 1,
            max_bytes: 1_024,
        },
    ];
    for msg in &invalid_guarded {
        assert!(
            msg.try_encode().is_err(),
            "expected try_encode error: {msg:?}"
        );
        let mut out = vec![0xde, 0xad];
        assert!(msg.try_encode_into(&mut out).is_err());
        assert_eq!(out, vec![0xde, 0xad], "out must stay untouched on error");
        assert!(P2pMessage::decode(&msg.encode()).is_none());
    }

    // `DA-P5-6`: SyncPageItems and SyncRangeItems reserve framing + SessionCipher AEAD (24 B)
    // overhead inside `MAX_FRAGMENTED_PACKET_BYTES`.
    const {
        assert!(
            fields::MAX_SYNC_PAGE_SINGLE_ITEM_BYTES + SYNC_PAGE_HEADER_BYTES + 24
                <= crate::MAX_FRAGMENTED_PACKET_BYTES
        );
        assert!(
            fields::MAX_SYNC_RANGE_SINGLE_ITEM_BYTES + 42 + MAX_SYNC_BOUNDARY_PROOF_BYTES + 24
                <= crate::MAX_FRAGMENTED_PACKET_BYTES
        );
    }
}
