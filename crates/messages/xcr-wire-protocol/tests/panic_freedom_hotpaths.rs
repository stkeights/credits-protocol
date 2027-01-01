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

//! Zero-unsafe adversarial panic-freedom regression suite for core protocol hot paths:
//! - constant-time comparison (`xcr_crypto::ct_eq_slice`)
//! - wide-product consensus arithmetic (`U256::mul_u128_wide`, `U256::mul_div_floor_saturating`)
//! - denomination and fee arithmetic (`Amount::checked_add`, `Amount::checked_sub`, `FeeSplit::compute`)
//! - outer transport & frame decoders (`WireFrame::decode`, `Xq02Header::decode`, `FragmentHeader::parse`)

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use xcr_crypto::ct_eq_slice;
use xcr_primitives::{Amount, FeeSplit, U256};
use xcr_wire_protocol::transport_frame::{
    FRAG_AUTH_MAGIC, FRAG_CHUNK_BYTES, FRAG_MAGIC, FragmentCookies, FragmentHeader, QUIC_UDP_MAGIC,
    Xq02Header, encode_xqf2_fragment, encode_xqf3_fragment,
};
use xcr_wire_protocol::{ChannelTag, WIRE_MAGIC, WireFrame};

fn assert_no_unwind<T>(label: &str, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| panic!("hot path `{label}` panicked on boundary/adversarial input"))
}

#[test]
fn hotpath_ct_eq_slice_edge_and_mismatch_lengths_never_panic() {
    let buffers: [&[u8]; 6] = [&[], &[0], &[0xff], &[0xaa; 32], &[0xaa; 33], &[0x55; 1024]];
    for a in buffers {
        for b in buffers {
            let eq = assert_no_unwind("ct_eq_slice", || ct_eq_slice(a, b));
            assert_eq!(eq, a == b);
        }
    }
}

#[test]
fn hotpath_u256_and_amount_fee_arithmetic_extreme_boundaries_never_panic() {
    let edges = [
        0u128,
        1,
        2,
        3,
        999,
        10_000,
        u64::MAX as u128,
        (u64::MAX as u128) + 1,
        u128::MAX / 2,
        u128::MAX - 1,
        u128::MAX,
    ];

    for &a in &edges {
        let amt_a = Amount::from_bits(a);
        let split = assert_no_unwind("FeeSplit::compute", || FeeSplit::compute(amt_a));
        let conserved = split
            .burned
            .checked_add(split.worker_reward)
            .and_then(|s| s.checked_add(split.endurance_deposit));
        assert_eq!(conserved, Some(amt_a));
        assert_eq!(split.total, amt_a);

        for &b in &edges {
            let amt_b = Amount::from_bits(b);
            let _ = assert_no_unwind("Amount::checked_add", || amt_a.checked_add(amt_b));
            let _ = assert_no_unwind("Amount::checked_sub", || amt_a.checked_sub(amt_b));

            let wide = assert_no_unwind("U256::mul_u128_wide", || U256::mul_u128_wide(a, b));
            assert_eq!(wide.is_zero(), a == 0 || b == 0);

            for &d in &edges {
                let q = assert_no_unwind("U256::mul_div_floor_saturating", || {
                    U256::mul_div_floor_saturating(a, b, d)
                });
                if d == 0 {
                    assert_eq!(q, 0);
                }
            }
        }
    }
}

#[test]
fn hotpath_wire_frame_xq02_and_fragment_decoders_never_panic_on_hostile_bytes() {
    let valid_frame = WireFrame {
        channel: ChannelTag::P2pEncryptedMesh,
        payload: b"credits-hotpath-payload".to_vec(),
    };
    let valid_frame_bytes = valid_frame.try_encode().expect("valid frame encodes");

    let valid_xq02 = Xq02Header {
        connection_id: 0x0102_0304_0506_0708,
        packet_number: 42,
        frame: valid_frame,
    };
    let valid_xq02_bytes = valid_xq02.try_encode().expect("valid xq02 encodes");

    let full_chunk = vec![0x42u8; FRAG_CHUNK_BYTES];
    let valid_xqf2 = encode_xqf2_fragment(
        FragmentCookies {
            echo: [0x11; 8],
            ret: [0x22; 8],
        },
        7,
        0,
        2,
        &full_chunk,
    )
    .expect("valid xqf2");
    let valid_xqf3 = encode_xqf3_fragment(&[0x11u8; 32], 7, 1, 2, b"part1").expect("valid xqf3");

    let mut samples: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![0xff; 4],
        vec![0xff; 64],
        WIRE_MAGIC.to_vec(),
        QUIC_UDP_MAGIC.to_vec(),
        FRAG_MAGIC.to_vec(),
        FRAG_AUTH_MAGIC.to_vec(),
    ];

    // Crafted length-bomb headers for each decoder.
    let mut frame_bomb = Vec::new();
    frame_bomb.extend_from_slice(&WIRE_MAGIC);
    frame_bomb.push(1); // version
    frame_bomb.push(ChannelTag::P2pEncryptedMesh as u8);
    frame_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    frame_bomb.extend_from_slice(&[0u8; 8]);
    samples.push(frame_bomb);

    let mut xq02_bomb = Vec::new();
    xq02_bomb.extend_from_slice(&QUIC_UDP_MAGIC);
    xq02_bomb.push(0x01);
    xq02_bomb.extend_from_slice(&u64::MAX.to_le_bytes());
    xq02_bomb.extend_from_slice(&u64::MAX.to_le_bytes());
    xq02_bomb.extend_from_slice(&[0xff; 20]);
    samples.push(xq02_bomb);

    // Every prefix and single-byte flip of all valid frames/headers.
    for seed in [
        &valid_frame_bytes,
        &valid_xq02_bytes,
        &valid_xqf2,
        &valid_xqf3,
    ] {
        for cut in 0..=seed.len() {
            samples.push(seed[..cut].to_vec());
        }
        let mut with_extra = seed.clone();
        with_extra.push(0x00);
        samples.push(with_extra);

        for idx in 0..seed.len() {
            let mut flipped = seed.clone();
            flipped[idx] ^= 0xff;
            samples.push(flipped);
        }
    }

    // Deterministic pseudo-random adversarial payloads of varying lengths.
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    for len in 0..=128 {
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            buf.push(rng as u8);
        }
        samples.push(buf);
    }

    for input in &samples {
        let _ = assert_no_unwind("WireFrame::decode", || WireFrame::decode(input));
        let _ = assert_no_unwind("Xq02Header::decode", || Xq02Header::decode(input));
        let _ = assert_no_unwind("FragmentHeader::parse", || FragmentHeader::parse(input));
    }

    // Sanity check valid round-trips succeed.
    assert_eq!(
        WireFrame::decode(&valid_frame_bytes).as_ref(),
        Some(&valid_xq02.frame)
    );
    assert_eq!(Xq02Header::decode(&valid_xq02_bytes), Some(valid_xq02));
    assert!(FragmentHeader::parse(&valid_xqf2).is_some());
    assert!(FragmentHeader::parse(&valid_xqf3).is_some());
}
