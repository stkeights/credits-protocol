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

//! Frozen canonical hex golden vectors for non-table codecs in `xcr-codec`:
//! `xpsbt`, `bech32m`, and `lz77` framed payloads.

use xcr_codec::bech32m::{decode_bech32m, encode_bech32m};
use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_codec::lz77::{CODEC_LZ77, CODEC_RAW, decode_framed_payload, encode_framed_payload};
use xcr_codec::xpsbt::{
    TAG_PARTIAL_SIG, TAG_SHARD_HINT, TAG_UNSIGNED_TX, XPSBT_VERSION_V1, Xpsbt, XpsbtEntry,
};

#[test]
fn frozen_golden_hex_vector_xpsbt() {
    const EXPECTED_HEX: &str = "5850534254010301000004deadbeef0200010102aabb080000020700";

    let psbt = Xpsbt {
        version: XPSBT_VERSION_V1,
        entries: vec![
            XpsbtEntry {
                tag: TAG_UNSIGNED_TX,
                key: Vec::new(),
                value: vec![0xde, 0xad, 0xbe, 0xef],
            },
            XpsbtEntry {
                tag: TAG_PARTIAL_SIG,
                key: vec![0x01],
                value: vec![0xaa, 0xbb],
            },
            XpsbtEntry {
                tag: TAG_SHARD_HINT,
                key: Vec::new(),
                value: vec![0x07, 0x00],
            },
        ],
    };

    let encoded = psbt.encode().expect("xpsbt encode");
    assert_eq!(hex_encode(&encoded), EXPECTED_HEX);

    let wire = hex_decode(EXPECTED_HEX).expect("valid hex");
    let decoded = Xpsbt::decode(&wire, 16).expect("xpsbt decode");
    assert_eq!(decoded, psbt);
    assert_eq!(hex_encode(&decoded.encode().unwrap()), EXPECTED_HEX);
}

#[test]
fn frozen_golden_hex_vector_lz77_framed_payload() {
    const EXPECTED_RAW_HEX: &str = "00637265646974732d7863722d32303237";
    const EXPECTED_LZ77_HEX: &str = "01085843522d323032372dbb0800";

    // Uncompressed framed path (`CODEC_RAW = 0x00`).
    let raw_in = b"credits-xcr-2027";
    let framed_raw = encode_framed_payload(raw_in, false);
    assert_eq!(framed_raw[0], CODEC_RAW);
    assert_eq!(hex_encode(&framed_raw), EXPECTED_RAW_HEX);
    let wire_raw = hex_decode(EXPECTED_RAW_HEX).expect("valid raw hex");
    let dec_raw = decode_framed_payload(&wire_raw, 1024).expect("decode raw framed");
    assert_eq!(dec_raw, raw_in);
    assert_eq!(
        hex_encode(&encode_framed_payload(&dec_raw, false)),
        EXPECTED_RAW_HEX
    );

    // Compressed framed path (`CODEC_LZ77 = 0x01`).
    let comp_in = b"XCR-2027-".repeat(8);
    let framed_lz = encode_framed_payload(&comp_in, true);
    assert_eq!(framed_lz[0], CODEC_LZ77);
    assert_eq!(hex_encode(&framed_lz), EXPECTED_LZ77_HEX);
    let wire_lz = hex_decode(EXPECTED_LZ77_HEX).expect("valid lz77 hex");
    let dec_lz = decode_framed_payload(&wire_lz, 1024).expect("decode lz77 framed");
    assert_eq!(dec_lz, comp_in);
    assert_eq!(
        hex_encode(&encode_framed_payload(&dec_lz, true)),
        EXPECTED_LZ77_HEX
    );
}

#[test]
fn frozen_golden_vector_bech32m() {
    const DATA_HEX: &str = "0123456789abcdef";
    const EXPECTED_BECH32M: &str = "xcr1qy352euf40x77r7spnw";

    let data = hex_decode(DATA_HEX).expect("valid hex");
    let encoded = encode_bech32m("xcr", &data).expect("bech32m encode");
    assert_eq!(encoded, EXPECTED_BECH32M);

    let (hrp, decoded) = decode_bech32m(EXPECTED_BECH32M).expect("bech32m decode");
    assert_eq!(hrp, "xcr");
    assert_eq!(hex_encode(&decoded), DATA_HEX);
    assert_eq!(
        encode_bech32m(&hrp, &decoded).expect("re-encode bech32m"),
        EXPECTED_BECH32M
    );
}
